//! The kernel's cleanup work on one CPU (§8.2, `fos-lwt2`, `docs/spec/sched.md`).
//!
//! Whoever opens a region takes a place for its cleanup: so much work, so long after the
//! close. The place is given only if the floor can do everything that was accepted in time,
//! even when all regions close at once. So a close is never refused.

use core::cmp::Reverse;

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

use crate::{
    CpuId, FINALIZER_CEILING_DEN, FINALIZER_CEILING_NUM, FINALIZER_FLOOR_DEN, FINALIZER_FLOOR_NUM,
    GroupId, MAX_PRIORITY, RegionId, SchedError,
};

/// After this time a finalizer lets others run and goes on later.
pub const FINALIZER_SLICE_NS: u64 = 500_000;

/// How long a CPU may take no interrupt `[TARGET]`.
pub const MASKED_NS: u64 = 50_000;

/// Accepted work begins at most this long after the close: the floor may have to rest from a
/// slice that has just begun, and the interrupt that ends the rest may come late.
pub const FINALIZER_DELAY_NS: u64 =
    FINALIZER_SLICE_NS * FINALIZER_FLOOR_DEN / FINALIZER_FLOOR_NUM + MASKED_NS;

/// A cleanup ends within one of these times after the close.
pub const FINALIZER_WINDOWS_NS: [u64; 9] = {
    let mut windows = [10_000_000; 9];
    let mut at = 1;
    while at < windows.len() {
        windows[at] = 2 * windows[at - 1];
        at += 1;
    }
    windows
};

/// One part in this many of each floor belongs to the kernel's own services. The groups have
/// the rest, by their weights.
pub const SYSTEM_PART: u64 = 4;

/// What the cleanup of a region can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizerWork {
    pub region: RegionId,
    /// Whose part of the floor it takes. `None` is a service of the kernel.
    pub group: Option<GroupId>,
    pub work_ns: u64,
    /// The place in [`FINALIZER_WINDOWS_NS`].
    pub window: usize,
    /// No other CPU can do it.
    pub pinned: bool,
}

/// The right to one cleanup. It is spent when the cleanup is done or given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizerTicket {
    pub cpu: CpuId,
    place: usize,
    generation: u64,
}

/// A slice of cleanup that the caller runs now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct FinalizerRun {
    pub ticket: FinalizerTicket,
    pub region: RegionId,
    pub began_ns: u64,
    /// At most. Then it reports, also if the region is not clean yet.
    pub run_ns: u64,
}

struct Place {
    generation: u64,
    work: Option<FinalizerWork>,
    closed: bool,
}

/// The region of this place has closed. It stays here until it is clean and paid for.
struct Due {
    place: usize,
    deadline_ns: u64,
    priority: u8,
    left_ns: u64,
    /// What the part of its group has not paid for yet. Less than `left_ns` if the floor served
    /// others first, more if it served this one first.
    owed_ns: u64,
    clean: bool,
    runs: Option<Slice>,
}

impl Due {
    fn waits(&self) -> bool {
        !self.clean && self.runs.is_none()
    }
}

/// A slice that runs, and what it counts against.
#[derive(Clone, Copy)]
struct Slice {
    began_ns: u64,
    floor: bool,
    ceiling: bool,
    /// Another CPU runs it.
    away: bool,
}

/// The accepted work of a group on this CPU.
#[derive(Clone, Copy, Default)]
struct Account {
    weight: u64,
    /// Of regions that are open, for each window.
    held_ns: [u64; FINALIZER_WINDOWS_NS.len()],
    settled_ns: u64,
    /// Time that has passed since then and paid for less than one ns of work.
    rest: u128,
}

/// See the module.
#[derive(Default)]
pub struct FinalizerLane {
    cpu: CpuId,
    places: FallibleVec<Place>,
    free: FallibleVec<usize>,
    system: Account,
    groups: FallibleVec<(GroupId, Account)>,
    weights: u64,
    /// The earliest deadline first, and among equals the first close.
    due: FallibleVec<Due>,
    /// The next slices of the floor and under the ceiling begin no earlier.
    floor_from_ns: u64,
    ceiling_from_ns: u64,
}

fn at_mut<T>(list: &mut FallibleVec<T>, at: usize) -> &mut T {
    list.get_mut(at)
        .expect("a ticket or a search in this list named this entry")
}

/// Whole ns of service and the fraction to carry into the next interval.
/// The rate is work / wall. For the 1/10 floor and 1/4 system share, work
/// is at most 3 times a u64 weight and wall at most 40 times a u64 sum.
/// Multiplying by the full elapsed time can overflow even u128. Divide the
/// high word first and carry its remainder into the low word. Both partial
/// numerators fit in 103 bits. No ns or fractional credit gets rounded up.
fn service(elapsed: u64, work: u128, wall: u128, rest: u128) -> (u128, u128) {
    let high = u128::from(elapsed >> 32) * work;
    let low = u128::from(elapsed as u32) * work + rest + ((high % wall) << 32);
    (((high / wall) << 32) + low / wall, low % wall)
}

impl FinalizerLane {
    pub fn new(cpu: CpuId) -> Self {
        Self {
            cpu,
            ..Self::default()
        }
    }

    /// Room for so many more regions. A refusal changes nothing.
    pub fn add_places(&mut self, count: usize, budget: &mut AllocBudget) -> Result<(), SchedError> {
        let all = self.places.len() + count;
        self.places.try_reserve(count, budget)?;
        self.free.try_reserve(all - self.free.len(), budget)?;
        self.due.try_reserve(all - self.due.len(), budget)?;
        for place in self.places.len()..all {
            let empty = Place {
                generation: 1,
                work: None,
                closed: false,
            };
            self.places.try_push(empty, budget)?;
            self.free.try_push(place, budget)?;
        }
        Ok(())
    }

    /// Room for one more region.
    pub fn make_room(&mut self, budget: &mut AllocBudget) -> Result<(), SchedError> {
        if self.free.is_empty() {
            self.add_places(1, budget)?;
        }
        Ok(())
    }

    /// Whether another group of this weight leaves every accepted cleanup its time, and
    /// memory for it.
    pub fn admits_group(
        &mut self,
        weight: u64,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        if weight == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        let all = self
            .weights
            .checked_add(weight)
            .ok_or(SchedError::InvalidCapacity)?;
        for at in 0..self.groups.len() {
            let (id, _) = self.groups.as_slice()[at];
            self.settle(Some(id), now_ns);
            if !self.fits(Some(id), all, now_ns, 0) {
                return Err(SchedError::FinalizerOvercommitted);
            }
        }
        Ok(self.groups.try_reserve_exact(1, budget)?)
    }

    /// Add a group that [`Self::admits_group`] has let in.
    pub fn add_group(&mut self, id: GroupId, weight: u64, now_ns: u64) {
        // Fractions are in units of the old weight sum. Discard them
        // only once every CPU and allocation has accepted the change.
        for at in 0..self.groups.len() {
            at_mut(&mut self.groups, at).1.rest = 0;
        }
        let place = self.groups.as_slice().partition_point(|(g, _)| *g < id);
        let account = Account {
            weight,
            settled_ns: now_ns,
            ..Account::default()
        };
        self.groups
            .try_insert(place, (id, account), &mut AllocBudget::unlimited())
            .expect("the group has been let in with room for it");
        self.weights += weight;
    }

    /// Take a place for the cleanup of a region that opens. Only the group that asks for more
    /// than its own part of the floor is refused.
    pub fn reserve(
        &mut self,
        work: FinalizerWork,
        now_ns: u64,
    ) -> Result<FinalizerTicket, SchedError> {
        let window = *FINALIZER_WINDOWS_NS
            .get(work.window)
            .filter(|_| work.work_ns != 0)
            .ok_or(SchedError::InvalidCapacity)?;
        self.settle(work.group, now_ns);
        if self.free.is_empty() {
            self.settle(None, now_ns);
            for at in 0..self.groups.len() {
                self.settle(Some(self.groups.as_slice()[at].0), now_ns);
            }
        }
        let place = *self.free.as_slice().last().ok_or(SchedError::OutOfMemory)?;
        let account = self.account(work.group).ok_or(SchedError::InvalidGroup)?;
        let held = &mut account.held_ns[work.window];
        let before = *held;
        *held = before
            .checked_add(work.work_ns)
            .ok_or(SchedError::FinalizerOvercommitted)?;
        if !self.fits(work.group, self.weights, now_ns, window) {
            self.hold(&work, before);
            return Err(SchedError::FinalizerOvercommitted);
        }
        let _ = self.free.pop();
        let entry = at_mut(&mut self.places, place);
        (entry.work, entry.closed) = (Some(work), false);
        Ok(FinalizerTicket {
            cpu: self.cpu,
            place,
            generation: entry.generation,
        })
    }

    /// What was reserved for a region that is still open.
    pub fn held(&self, ticket: FinalizerTicket) -> Result<FinalizerWork, SchedError> {
        let entry = self
            .places
            .get(ticket.place)
            .filter(|entry| entry.generation == ticket.generation && ticket.cpu == self.cpu);
        entry
            .filter(|entry| !entry.closed)
            .and_then(|entry| entry.work)
            .ok_or(SchedError::DuplicateTicketDebit)
    }

    /// Another CPU may clean the region after all.
    pub fn unpin(&mut self, ticket: FinalizerTicket) {
        if self.held(ticket).is_ok()
            && let Some(work) = &mut at_mut(&mut self.places, ticket.place).work
        {
            work.pinned = false;
        }
    }

    /// The region needs no cleanup, or another CPU has a place for it now.
    pub fn release(&mut self, ticket: FinalizerTicket) -> Result<FinalizerWork, SchedError> {
        let work = self.held(ticket)?;
        self.unhold(&work);
        self.spend(ticket.place);
        self.give_back(ticket.place);
        Ok(work)
    }

    /// The region closes. Its cleanup has a deadline from now on.
    pub fn close(
        &mut self,
        ticket: FinalizerTicket,
        priority: u8,
        now_ns: u64,
    ) -> Result<(), SchedError> {
        if priority > MAX_PRIORITY {
            return Err(SchedError::InvalidPriority);
        }
        let work = self.held(ticket)?;
        self.settle(work.group, now_ns);
        self.unhold(&work);
        at_mut(&mut self.places, ticket.place).closed = true;
        let deadline_ns = now_ns.saturating_add(FINALIZER_WINDOWS_NS[work.window]);
        let due = Due {
            place: ticket.place,
            deadline_ns,
            priority,
            left_ns: work.work_ns,
            owed_ns: work.work_ns,
            clean: false,
            runs: None,
        };
        let earlier = |other: &Due| other.deadline_ns <= deadline_ns;
        let at = self.due.as_slice().partition_point(earlier);
        self.due
            .try_insert(at, due, &mut AllocBudget::unlimited())
            .expect("every place comes with room in this list");
        Ok(())
    }

    /// Someone of this priority waits for the cleanup.
    pub fn raise(&mut self, ticket: FinalizerTicket, priority: u8) -> Result<(), SchedError> {
        if priority > MAX_PRIORITY {
            return Err(SchedError::InvalidPriority);
        }
        let at = self.due_at(ticket)?;
        let due = at_mut(&mut self.due, at);
        due.priority = due.priority.max(priority);
        Ok(())
    }

    /// The slice to run before a thread of priority `runs`, or on a CPU without one. The floor
    /// follows the deadlines. Above it the highest priority comes first, below the ceiling and
    /// not before a thread of a higher priority. A CPU without a thread takes no rest, but the
    /// floor has its slices there as well, because time pays for them (see [`Self::settle`]).
    pub fn next(&mut self, now_ns: u64, runs: Option<u8>) -> Option<FinalizerRun> {
        let floor = now_ns >= self.floor_from_ns;
        let place = if floor {
            self.first_due()?
        } else {
            let (at, priority) = self.most_urgent(false)?;
            let allowed = now_ns >= self.ceiling_from_ns;
            runs.is_none_or(|level| priority >= level && allowed)
                .then_some(at)?
        };
        let slice = Slice {
            began_ns: now_ns,
            floor,
            ceiling: runs.is_some(),
            away: false,
        };
        Some(self.begin(place, slice))
    }

    /// A slice for another CPU that has nothing to do. It makes no rest here longer.
    pub fn next_for_idle(&mut self, now_ns: u64) -> Option<FinalizerRun> {
        let (at, _) = self.most_urgent(true)?;
        let slice = Slice {
            began_ns: now_ns,
            floor: false,
            ceiling: false,
            away: true,
        };
        let mut run = self.begin(at, slice);
        // It keeps nobody here from the floor.
        run.run_ns = self.most(at);
        Some(run)
    }

    /// The slice is over after `ran_ns`. `done` means that the region is clean.
    pub fn ran(&mut self, run: FinalizerRun, ran_ns: u64, done: bool) -> Result<(), SchedError> {
        let (at, slice) = self.running(run)?;
        let end_ns = run.began_ns.saturating_add(ran_ns);
        let group = self.group_of(&self.due.as_slice()[at]);
        self.settle(group, end_ns);
        // Others may have left the list.
        let at = self.due_at(run.ticket)?;
        let due = at_mut(&mut self.due, at);
        due.runs = None;
        let did = ran_ns.min(due.left_ns);
        due.left_ns -= did;
        if !slice.floor {
            // Nobody's part of the floor paid for this. But the floor may have had nothing else
            // to do while another CPU had this region, and time pays the parts all the same. So
            // what the floor could have done meanwhile stays on the account.
            let floor = ran_ns.saturating_mul(FINALIZER_FLOOR_NUM);
            let missed = if slice.away {
                floor.div_ceil(FINALIZER_FLOOR_DEN)
            } else {
                0
            };
            due.owed_ns = due.owed_ns.saturating_sub(did.saturating_sub(missed));
        }
        due.clean = done;
        if done {
            // It needs no more, and nobody pays for that.
            due.owed_ns = due.owed_ns.saturating_sub(due.left_ns);
            due.left_ns = 0;
        }
        // The rest that the floor takes begins when it could have run, so a late interrupt
        // costs it nothing. No more than that counts: a CPU that was away for longer does not
        // catch up, and neither does a floor that nobody needed.
        if slice.floor {
            let rest = ran_ns.saturating_mul(FINALIZER_FLOOR_DEN) / FINALIZER_FLOOR_NUM;
            let from = run.began_ns.saturating_sub(MASKED_NS);
            self.floor_from_ns = self.floor_from_ns.max(from).saturating_add(rest);
        }
        if slice.ceiling {
            let rest = ran_ns.saturating_mul(FINALIZER_CEILING_DEN);
            let from = self.ceiling_from_ns.max(run.began_ns);
            self.ceiling_from_ns = from.saturating_add(rest.div_ceil(FINALIZER_CEILING_NUM));
        }
        if done {
            self.spend(run.ticket.place);
            self.settle(group, end_ns);
        }
        Ok(())
    }

    /// When a CPU that runs at this priority has to ask [`Self::next`] again.
    pub fn next_look_ns(&self, now_ns: u64, runs: Option<u8>) -> Option<u64> {
        let (_, priority) = self.most_urgent(false)?;
        let Some(level) = runs else {
            return Some(now_ns);
        };
        let from = if priority >= level {
            self.floor_from_ns.min(self.ceiling_from_ns)
        } else {
            self.floor_from_ns
        };
        Some(from.max(now_ns))
    }

    /// Closed regions that wait for a slice.
    pub fn waiting(&self) -> usize {
        self.due.as_slice().iter().filter(|due| due.waits()).count()
    }

    /// Closed regions that another CPU could clean.
    pub fn has_work_for_others(&self) -> bool {
        self.most_urgent(true).is_some()
    }

    /// Whether [`Self::ran`] takes a report of this slice.
    pub fn takes(&self, run: FinalizerRun) -> Result<(), SchedError> {
        self.running(run).map(|_| ())
    }

    /// Whether this lane still has to clean the region: it is open and has a place here, or it
    /// has closed and is not clean yet.
    pub fn cleans(&self, region: RegionId) -> bool {
        let is_for = |entry: &Place| entry.work.is_some_and(|work| work.region == region);
        let mut places = self.places.as_slice().iter();
        let mut due = self.due.as_slice().iter();
        places.any(|entry| !entry.closed && is_for(entry))
            || due.any(|due| !due.clean && is_for(&self.places.as_slice()[due.place]))
    }

    /// Every place is free, held or due, and the sums of the held work are right.
    pub fn adds_up(&self) -> bool {
        let places = self.places.as_slice();
        let open = |place: &&Place| place.work.is_some() && !place.closed;
        let held = |group: Option<GroupId>, window: usize| -> u64 {
            let work = places.iter().filter(open).filter_map(|place| place.work);
            let work = work.filter(|work| (work.group, work.window) == (group, window));
            work.map(|work| work.work_ns).sum()
        };
        let sums = |group: Option<GroupId>, account: &Account| {
            let mut sums = account.held_ns.iter().enumerate();
            sums.all(|(window, &sum)| sum == held(group, window))
        };
        let mut groups = self.groups.as_slice().iter();
        places.iter().filter(open).count() + self.free.len() + self.due.len() == places.len()
            && sums(None, &self.system)
            && groups.all(|(id, account)| sums(Some(*id), account))
    }

    fn account(&mut self, group: Option<GroupId>) -> Option<&mut Account> {
        let Some(id) = group else {
            return Some(&mut self.system);
        };
        let groups = self.groups.as_slice();
        let place = groups.binary_search_by_key(&id, |(g, _)| *g).ok()?;
        self.groups.get_mut(place).map(|(_, account)| account)
    }

    fn hold(&mut self, work: &FinalizerWork, held_ns: u64) {
        if let Some(account) = self.account(work.group) {
            account.held_ns[work.window] = held_ns;
        }
    }

    fn unhold(&mut self, work: &FinalizerWork) {
        if let Some(account) = self.account(work.group) {
            account.held_ns[work.window] -= work.work_ns;
        }
    }

    fn running(&self, run: FinalizerRun) -> Result<(usize, Slice), SchedError> {
        let at = self.due_at(run.ticket)?;
        let slice = self.due.as_slice()[at].runs;
        let slice = slice.filter(|slice| slice.began_ns == run.began_ns);
        Ok((at, slice.ok_or(SchedError::WrongState)?))
    }

    /// Its ticket is out of date from now on.
    fn spend(&mut self, place: usize) {
        at_mut(&mut self.places, place).generation += 1;
    }

    fn give_back(&mut self, place: usize) {
        at_mut(&mut self.places, place).work = None;
        self.free
            .try_push(place, &mut AllocBudget::unlimited())
            .expect("every place comes with room in this list");
    }

    fn due_at(&self, ticket: FinalizerTicket) -> Result<usize, SchedError> {
        let entry = self.places.get(ticket.place);
        let known =
            entry.is_some_and(|e| e.generation == ticket.generation && ticket.cpu == self.cpu);
        let mut due = self.due.as_slice().iter();
        due.position(|due| known && due.place == ticket.place)
            .ok_or(SchedError::DuplicateTicketDebit)
    }

    /// Work beyond what was reserved comes last. It has no claim to the floor.
    fn first_due(&self) -> Option<usize> {
        let due = self.due.as_slice();
        due.iter()
            .position(|due| due.waits() && due.left_ns != 0)
            .or_else(|| due.iter().position(Due::waits))
    }

    fn most_urgent(&self, elsewhere: bool) -> Option<(usize, u8)> {
        let pinned = |due: &Due| {
            let work = self.places.as_slice()[due.place].work;
            work.is_some_and(|work| work.pinned)
        };
        let due = self.due.as_slice().iter().enumerate();
        due.filter(|(_, due)| due.waits() && !(elsewhere && pinned(due)))
            .max_by_key(|(at, due)| (due.priority, Reverse(*at)))
            .map(|(at, due)| (at, due.priority))
    }

    /// The longest slice of this one.
    fn most(&self, at: usize) -> u64 {
        match self.due.as_slice()[at].left_ns {
            0 => FINALIZER_SLICE_NS,
            left => left.min(FINALIZER_SLICE_NS),
        }
    }

    fn begin(&mut self, at: usize, slice: Slice) -> FinalizerRun {
        // Whoever is first for the floor waits for no slice of another one.
        let run_ns = match self.floor_from_ns.saturating_sub(slice.began_ns) {
            0 => self.most(at),
            left => self.most(at).min(left),
        };
        let due = at_mut(&mut self.due, at);
        due.runs = Some(slice);
        let entry = &self.places.as_slice()[due.place];
        FinalizerRun {
            ticket: FinalizerTicket {
                cpu: self.cpu,
                place: due.place,
                generation: entry.generation,
            },
            region: entry.work.map_or(0, |work| work.region),
            began_ns: slice.began_ns,
            run_ns,
        }
    }

    /// The part of the floor of a group when the weights of all add up to `weights`: so many
    /// ns of work in so many ns.
    fn part(&self, group: Option<GroupId>, weights: u64) -> (u128, u128) {
        let floor = u128::from(FINALIZER_FLOOR_NUM);
        let wall = u128::from(FINALIZER_FLOOR_DEN);
        let system = u128::from(SYSTEM_PART);
        let Some(id) = group else {
            return (floor, wall * system);
        };
        let groups = self.groups.as_slice();
        let place = groups.binary_search_by_key(&id, |(g, _)| *g);
        let weight = place.map_or(0, |place| groups[place].1.weight);
        (
            floor * (system - 1) * u128::from(weight),
            wall * system * u128::from(weights),
        )
    }

    fn group_of(&self, due: &Due) -> Option<GroupId> {
        let work = self.places.as_slice()[due.place].work;
        work.and_then(|work| work.group)
    }

    /// Time has passed, and the part of the group has paid for work with it, as if it served
    /// nobody else. The floor serves the earliest deadline of all groups. As long as each part
    /// alone would be in time, so is the floor. For that, what it did early for one group must
    /// still cost the part of that group, with the same deadline: another one waited meanwhile.
    /// Time pays the parts also while the floor does nothing. So whoever cleans in its place has
    /// to leave as much on the account as the floor would have done.
    fn settle(&mut self, group: Option<GroupId>, now_ns: u64) {
        let (work, wall) = self.part(group, self.weights);
        let Some(account) = self.account(group) else {
            return;
        };
        let passed = now_ns.saturating_sub(account.settled_ns);
        account.settled_ns = account.settled_ns.max(now_ns);
        let (mut paid, rest) = service(passed, work, wall, account.rest);
        account.rest = rest;
        let (mut owes, mut at) = (false, 0);
        while at < self.due.len() {
            if self.group_of(&self.due.as_slice()[at]) != group {
                at += 1;
                continue;
            }
            let due = at_mut(&mut self.due, at);
            let part = paid.min(due.owed_ns.into());
            due.owed_ns -= part as u64;
            paid -= part;
            owes |= due.owed_ns != 0;
            if due.clean && due.owed_ns == 0 {
                let place = due.place;
                self.due
                    .try_remove_range(at..at + 1)
                    .expect("this is the place where it was found");
                self.give_back(place);
            } else {
                at += 1;
            }
        }
        if !owes && let Some(account) = self.account(group) {
            account.rest = 0;
        }
    }

    /// Whether the part of a group can do all of its work with a deadline `least_ns` from now
    /// or later, if every region closes now. Call [`Self::settle`] first.
    fn fits(&self, group: Option<GroupId>, weights: u64, now_ns: u64, least_ns: u64) -> bool {
        let (work, wall) = self.part(group, weights);
        let groups = self.groups.as_slice();
        let account = match group {
            None => &self.system,
            Some(id) => match groups.binary_search_by_key(&id, |(g, _)| *g) {
                Ok(place) => &groups[place].1,
                Err(_) => return false,
            },
        };
        let rest = if weights == self.weights {
            account.rest
        } else {
            0
        };
        let in_time = |window: u64, demand: u128| {
            // Compare whole ns. Cross-multiplying an oversized request can
            // wrap to zero even though the group has no room for it.
            let room = window.saturating_sub(FINALIZER_DELAY_NS);
            window < least_ns || demand <= service(room, work, wall, rest).0
        };
        let due = self.due.as_slice().iter();
        let mut due = due
            .filter(|due| due.owed_ns != 0 && self.group_of(due) == group)
            .map(|due| (due.deadline_ns.saturating_sub(now_ns), due.owed_ns))
            .peekable();
        let mut demand = 0;
        for (&window, &held) in FINALIZER_WINDOWS_NS.iter().zip(&account.held_ns) {
            while let Some((left, owed)) = due.next_if(|(left, _)| *left < window) {
                demand += u128::from(owed);
                if !in_time(left, demand) {
                    return false;
                }
            }
            demand += u128::from(held);
            if held != 0 && !in_time(window, demand) {
                return false;
            }
        }
        due.all(|(left, owed)| {
            demand += u128::from(owed);
            in_time(left, demand)
        })
    }
}
