//! The steps that several CPUs take (`docs/spec/nucleus-objects.md`, "Several
//! processors", `fos-twuo4`). A region can have more members than its first one, a
//! cancel goes from region to region, a member that exits gives back what it holds one
//! by one, and a region is gone when nobody names it. The other rules are those of
//! [`Model::step`].

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Account, Budget, CancelKind, CancelRequest, CancelSubReason, Cleanup, Decision, GuestId,
    Holder, Model, ObligationKind, Op, Payer, Phase, ROOT, Refusal, Region, Reply, Ticket, Traffic,
};

pub mod consumers;
pub mod objects;

/// A member of a region. The first one, with index 0, comes with the region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub region: Region,
    pub index: usize,
}

impl Member {
    pub const fn first(region: Region) -> Self {
        Self { region, index: 0 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Here,
    /// It exits and has no rights any more.
    Leaving,
    Gone,
}

/// A request and whether there was a fault among those that it stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    pub request: CancelRequest,
    pub fault: bool,
    /// The time for the cleanup is up.
    pub over: bool,
}

impl Told {
    pub fn new(request: CancelRequest) -> Self {
        Self {
            request,
            fault: request.sub_reason == Some(CancelSubReason::ComponentFault),
            over: false,
        }
    }

    pub fn join(self, other: Self) -> Self {
        Self {
            request: self.request.strengthen(other.request),
            fault: self.fault || other.fault,
            over: self.over || other.over,
        }
    }

    /// What those below hear of it.
    pub fn below(self) -> Self {
        Self {
            request: self.request.for_descendant(),
            ..self
        }
    }
}

/// What only these steps know. The other campaigns leave it empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Several {
    /// A member that is missing here is the first one and has never left.
    lives: BTreeMap<Member, Life>,
    /// The members of guests and permits that do not belong to a first one.
    guests: BTreeMap<usize, usize>,
    permits: BTreeMap<Ticket, usize>,
    /// What those below a region have to hear of the requests that it has heard.
    below: BTreeMap<Region, Told>,
    heard: BTreeMap<Region, Told>,
    /// Until when the drain of a region may last, and with it that of each region below.
    cutoffs: BTreeMap<Region, u64>,
    /// How many threads the kernel has ended in a region and how many stays there it has cut
    /// short, because its time was up.
    forced: BTreeMap<Region, u64>,
    /// Regions whose name the parent holds and pays for.
    named: BTreeSet<Region>,
    pub(crate) gone: BTreeSet<Region>,
    tables: Vec<objects::Table>,
    things: Vec<objects::Thing>,
    cells: Vec<consumers::Cell>,
    consumers: Vec<consumers::Consumer>,
}

impl Several {
    pub(crate) fn guest(&self, guest: usize) -> usize {
        self.guests.get(&guest).copied().unwrap_or(0)
    }

    pub(crate) fn permit(&self, permit: Ticket) -> usize {
        self.permits.get(&permit).copied().unwrap_or(0)
    }
}

impl Model {
    pub fn life(&self, who: Member) -> Life {
        let missing = if who.index == 0 {
            Life::Here
        } else {
            Life::Gone
        };
        self.0.several.lives.get(&who).copied().unwrap_or(missing)
    }

    /// The members of a region that are still in its list.
    pub fn members(&self, region: Region) -> Vec<Member> {
        let lives = self.0.several.lives.keys();
        let more = lives.filter(|who| who.region == region && who.index != 0);
        let all = std::iter::once(Member::first(region)).chain(more.copied());
        all.filter(|&who| self.life(who) != Life::Gone).collect()
    }

    /// Those of them that do not exit.
    fn staying(&self, region: Region) -> usize {
        let members = self.members(region).into_iter();
        members.filter(|&who| self.life(who) == Life::Here).count()
    }

    pub fn is_gone(&self, region: Region) -> bool {
        self.0.several.gone.contains(&region)
    }

    /// Whether the parent holds the name.
    pub fn is_kept(&self, region: Region) -> bool {
        self.0.several.named.contains(&region)
    }

    /// How many names it has: its parent's one or the root's own, and the objects that stand
    /// for it.
    pub fn names(&self, region: Region) -> usize {
        let things = self.things().iter();
        let things =
            things.filter(|t| t.region == Some(region) && t.condition != objects::Condition::Gone);
        usize::from(region == ROOT || self.is_kept(region)) + things.count()
    }

    /// Nobody can ask for a closed region without a name.
    fn forget(&mut self, region: Region) {
        if self.0.accounts[region].phase == Phase::Closed && self.names(region) == 0 {
            self.0.several.gone.insert(region);
        }
    }

    pub fn children(&self, region: Region) -> Vec<Region> {
        let accounts = self.0.accounts.iter().enumerate();
        let live = accounts.filter(|(_, a)| a.parent == Some(region) && a.phase != Phase::Closed);
        live.map(|(id, _)| id).collect()
    }

    /// Its own charges, and for each child the larger of its guarantee and load.
    pub fn load(&self, region: Region) -> u64 {
        let account = &self.0.accounts[region];
        let below = self.children(region).into_iter().map(|child| {
            let guarantee = self.0.accounts[child].grant.memory_guarantee;
            self.load(child).max(guarantee)
        });
        account.memory_local + below.sum::<u64>()
    }

    /// Whether the time of a region is up, so that only the kernel may still act there.
    pub fn is_over(&self, region: Region) -> bool {
        let account = self.0.accounts.get(region);
        account.is_some_and(|a| a.phase == Phase::Draining && a.cleanup == Cleanup::Expired)
    }

    pub fn cutoff(&self, region: Region) -> Option<u64> {
        self.0.several.cutoffs.get(&region).copied()
    }

    /// Whether those below a region have no time any more. That is so when its own time is up, and
    /// when its cutoff passes after its own threads have all gone.
    pub fn is_late(&self, region: Region) -> bool {
        let account = self.0.accounts.get(region);
        let drains = account.is_some_and(|a| a.phase == Phase::Draining);
        let cutoff = self.cutoff(region);
        self.is_over(region) || (drains && cutoff.is_some_and(|cutoff| cutoff <= self.0.now))
    }

    pub fn forced(&self, region: Region) -> u64 {
        self.0.several.forced.get(&region).copied().unwrap_or(0)
    }

    pub fn leaked(&self, region: Region) -> usize {
        let tickets = self.0.tickets.iter();
        let leaked = tickets.filter(|t| t.owner == region && t.decision == Decision::Leaked);
        leaked.count()
    }

    pub fn unsettled(&self, region: Region) -> usize {
        let tickets = self.0.tickets.iter();
        let open = tickets.filter(|t| t.owner == region && t.decision == Decision::Reserved);
        open.count()
    }

    /// The member is one of this region and may act.
    fn acting(&self, who: Member) -> Result<(), Refusal> {
        match self.life(who) {
            Life::Here => Ok(()),
            Life::Leaving => Err(Refusal::Closing),
            Life::Gone => Err(Refusal::Stale),
        }
    }

    pub(crate) fn here(&self, who: Member) -> Result<(), Refusal> {
        self.acting(who)?;
        if self.top_of(who).is_some() {
            return Err(Refusal::Busy);
        }
        Ok(())
    }

    fn working(&mut self, who: Member) -> Result<&mut Account, Refusal> {
        self.open(who.region)?;
        self.here(who)?;
        Ok(&mut self.0.accounts[who.region])
    }

    /// The kernel opens a region without a handle. The parent pays for the name.
    pub fn open_below(
        &mut self,
        who: Member,
        grant: Budget,
        grace: Option<u64>,
    ) -> Result<Region, Refusal> {
        self.working(who)?;
        let Reply::Child(child) = self.carve_named(who.region, grant, grace, 1)? else {
            unreachable!("a carve answers with the child")
        };
        self.0.several.named.insert(child);
        Ok(child)
    }

    /// The same, and an object stands for the new region. The owner of its first handle pays
    /// for both. The answer has the number of the object too. For `seen` see [`Self::pass`].
    pub fn open_with_handle(
        &mut self,
        who: Member,
        grant: Budget,
        grace: Option<u64>,
        to: objects::Goal,
        seen: bool,
    ) -> Result<(Region, usize, crate::Handle), Refusal> {
        let mut after = self.clone();
        let mut thing = objects::Thing::for_region(to.owner);
        after.may_own(to.table, to.owner, seen)?;
        after.working(who)?;
        after.may_make(who, to.table, &thing, to.mask)?;
        after.free_slot(to.table)?;
        let Reply::Child(child) = after.carve_named(who.region, grant, grace, 0)? else {
            unreachable!("a carve answers with the child")
        };
        thing.region = Some(child);
        let (object, handle) =
            after.make_now(to.table, thing, to.mask, objects::Marks::default())?;
        *self = after;
        Ok((child, object, handle))
    }

    pub fn give_up(&mut self, region: Region) -> Result<(), Refusal> {
        let parent = self.account(region)?.parent;
        let parent = parent.filter(|_| self.is_kept(region));
        let parent = parent.ok_or(Refusal::Denied)?;
        self.0.accounts[parent].memory_local -= 1;
        self.0.several.named.remove(&region);
        self.forget(region);
        Ok(())
    }

    pub fn join(&mut self, region: Region) -> Result<Member, Refusal> {
        self.open(region)?;
        let lives = self.0.several.lives.keys();
        let last = lives
            .filter(|who| who.region == region)
            .map(|who| who.index);
        let who = Member {
            region,
            index: last.max().unwrap_or(0) + 1,
        };
        self.0.several.lives.insert(who, Life::Here);
        Ok(who)
    }

    pub fn spend(
        &mut self,
        who: Member,
        cost: u64,
        cpu: u64,
        traffic: Traffic,
    ) -> Result<(), Refusal> {
        spend(self.working(who)?, cost, cpu, traffic)
    }

    pub fn spend_as_guest(
        &mut self,
        guest: GuestId,
        cpu: u64,
        traffic: Traffic,
    ) -> Result<(), Refusal> {
        spend(self.guest_payer(guest)?, 0, cpu, traffic)
    }

    pub fn spend_cleanup(&mut self, who: Member, cpu: u64) -> Result<(), Refusal> {
        self.account(who.region)?;
        self.here(who)?;
        self.spend_grace(who.region, cpu)
    }

    pub fn enter(&mut self, who: Member, region: Region) -> Result<GuestId, Refusal> {
        self.open(who.region)?;
        self.acting(who)?;
        let outer = self.top_of(who);
        let Reply::Entered(guest) = self.enter_guest(who.region, region, outer)? else {
            unreachable!("an entry answers with the guest")
        };
        self.0.several.guests.insert(guest.0, who.index);
        Ok(guest)
    }

    pub fn leave(&mut self, guest: GuestId) -> Result<(), Refusal> {
        let home = self.current_guest(guest)?.home;
        let index = self.0.several.guest(guest.0);
        let who = Member {
            region: home,
            index,
        };
        self.acting(who)?;
        self.step(Op::LeaveGuest(guest)).map(drop)
    }

    /// The time of a region is up, so the kernel ends the present stay of a thread there. That
    /// spends the unit for its teardown, and the thread goes on where it was before.
    pub fn cut_short(&mut self, guest: GuestId) -> Result<(), Refusal> {
        let stay = self.current_guest(guest)?;
        let (home, region) = (stay.home, stay.region);
        let index = self.0.several.guest(guest.0);
        self.acting(Member {
            region: home,
            index,
        })?;
        if !self.is_over(region) {
            return Err(Refusal::WrongPhase);
        }
        self.0.accounts[region].charge_teardown(1);
        self.retire_guest(guest.0);
        *self.0.several.forced.entry(region).or_default() += 1;
        Ok(())
    }

    pub fn reserve(&mut self, who: Member, amount: u64) -> Result<Ticket, Refusal> {
        let payer = self.working(who)?;
        let escrow = payer.escrow.checked_add(amount).ok_or(Refusal::Exhausted)?;
        payer.admit(amount, 1)?;
        payer.escrow = escrow;
        let ticket = self.0.tickets.len();
        self.0.tickets.push(crate::Reservation {
            owner: who.region,
            holder: Holder::SoleMember(who.region),
            kind: ObligationKind::SemaphorePermit,
            amount,
            decision: Decision::Reserved,
        });
        self.0.several.permits.insert(ticket, who.index);
        Ok(ticket)
    }

    pub fn queue_turn(&mut self, who: Member) -> Result<Ticket, Refusal> {
        self.working(who)?;
        self.add_turn(who.region, Payer::Member(who.region))
    }

    /// The request reaches this region alone. Those below hear of it in steps of their own.
    pub fn cancel_one(&mut self, region: Region, request: CancelRequest) -> Result<(), Refusal> {
        if region == ROOT && request.kind == CancelKind::User {
            return Err(Refusal::Denied);
        }
        if self.account(region)?.phase == Phase::Closed {
            return Err(Refusal::WrongPhase);
        }
        self.hear(region, Told::new(request));
        Ok(())
    }

    /// The parent tells a region what those below it have to hear.
    pub fn tell(&mut self, region: Region) -> Result<(), Refusal> {
        let parent = self.account(region)?.parent.ok_or(Refusal::Denied)?;
        self.account(parent)?;
        if let Some(told) = self.to_pass_on(parent) {
            self.0.several.heard.insert(region, told);
            self.hear(region, told);
        }
        Ok(())
    }

    fn hear(&mut self, region: Region, told: Told) {
        let account = &mut self.0.accounts[region];
        if account.phase == Phase::Closed {
            return;
        }
        account.request_cancel(told.request);
        if let Some(rest) = account.cpu_grace.filter(|&rest| told.fault && rest != 0) {
            account.cpu_grace = Some(0);
            account.cpu_free += rest;
            let pending = matches!(account.cleanup, Cleanup::PendingUntil(_));
            if account.phase == Phase::Draining && pending {
                account.cleanup = Cleanup::Expired;
            }
        }
        // The parent has no time left, so this region has none either. Whoever has finished
        // needs none. Guests alone have none without a grace.
        let none = told.over || account.cpu_grace == Some(0);
        if none && account.phase == Phase::Draining && account.cleanup != Cleanup::Finished {
            account.cleanup = Cleanup::Expired;
        }
        let below = &mut self.0.several.below;
        let new = told.below();
        let joined = below.get(&region).map_or(new, |old| old.join(new));
        below.insert(region, joined);
    }

    /// What those below a region have to hear now. With the time of the region theirs is up, too.
    fn to_pass_on(&self, region: Region) -> Option<Told> {
        let requests = self.0.several.below.get(&region).copied();
        if !self.is_late(region) {
            return requests;
        }
        let over = Told {
            over: true,
            ..Told::new(self.0.accounts[region].active_cancel()?)
        };
        let over = over.below();
        Some(requests.map_or(over, |requests| requests.join(over)))
    }

    /// What the parent of this region has told it.
    pub fn told(&self, region: Region) -> Option<Told> {
        self.0.several.heard.get(&region).copied()
    }

    /// Whether somebody has to look at this region at `then`, when nothing else happens:
    /// it is not in the same state any more as just before, or those below have no time any more.
    pub fn turns_at(&self, region: Region, then: u64) -> bool {
        let state = |now| {
            let mut later = self.clone();
            let moved = later.step(Op::AdvanceTo(now)).is_ok();
            let account = &later.0.accounts[region];
            let below = later.is_late(region) && !later.children(region).is_empty();
            moved.then_some((account.phase, account.cleanup, below))
        };
        then > self.0.now && state(then - 1) != state(then)
    }

    /// Everything below this region has heard at least what this one has to pass on. A cancel
    /// that began further down since then has a walk of its own.
    pub fn has_told_all(&self, region: Region) -> bool {
        let below = self.to_pass_on(region);
        below.is_none_or(|told| self.have_heard(region, told))
    }

    fn have_heard(&self, region: Region, told: Told) -> bool {
        self.children(region).into_iter().all(|child| {
            let heard = self.0.several.heard.get(&child);
            heard.is_some_and(|heard| heard.join(told) == *heard)
                && self.have_heard(child, told.below())
        })
    }

    /// A region drains only when everything below it has been told. With a grace it never drains
    /// without a cutoff, and that refusal waits for nobody. If the region has heard that the time
    /// above it is up, the drain has none from the start.
    pub fn drain(&mut self, region: Region, until: Option<u64>) -> Result<(), Refusal> {
        let account = self.account(region)?;
        let never = until.is_none() && account.cpu_grace.is_some();
        if account.phase == Phase::Closing && !never && !self.has_told_all(region) {
            return Err(Refusal::Busy);
        }
        let drain = until.map_or(Op::Drain(region), |until| Op::DrainUntil(region, until));
        self.step(drain)?;
        if let Some(until) = until {
            self.0.several.cutoffs.insert(region, until);
        }
        if self.told(region).is_some_and(|told| told.over) {
            self.0.accounts[region].cleanup = Cleanup::Expired;
        }
        Ok(())
    }

    /// Somebody outside says that the time for the cleanup is up. Nobody may say so of a region
    /// with a grace, except when only guests are left, who cannot spend it.
    pub fn expire(&mut self, region: Region) -> Result<(), Refusal> {
        let cleanup = self.account(region)?.cleanup;
        if matches!(cleanup, Cleanup::GuestsUntil(_)) {
            self.0.accounts[region].cleanup = Cleanup::Expired;
            return Ok(());
        }
        self.step(Op::ExpireDrain(region)).map(drop)
    }

    /// Whether a member can go now, and until when the drain waits if it is the last.
    fn may_leave(&self, region: Region) -> Result<Option<u64>, Refusal> {
        let account = self.account(region)?;
        match (account.phase, account.cleanup) {
            (Phase::Draining, Cleanup::PendingUntil(until)) => Ok(Some(until)),
            (Phase::Finalizing | Phase::Closed, _) => Err(Refusal::WrongPhase),
            _ if self.staying(region) > 1 && !account.cleanup.fenced() => Ok(None),
            _ => Err(Refusal::WrongPhase),
        }
    }

    pub fn finish(&mut self, who: Member) -> Result<(), Refusal> {
        self.may_leave(who.region)?;
        self.acting(who)?;
        let last = self.members(who.region).len() == 1;
        if self.permit_of(who).is_some()
            || self.top_of(who).is_some()
            || (last && self.has_reservations(who.region))
        {
            return Err(Refusal::Busy);
        }
        self.left(who);
        Ok(())
    }

    /// A member exits. First its rights end. When the time of the region is up, it is the kernel
    /// that ends it, and then the last one may go, too.
    pub fn exit(&mut self, who: Member) -> Result<(), Refusal> {
        let forced = self.is_over(who.region);
        if !forced {
            self.may_leave(who.region)?;
        }
        self.acting(who)?;
        self.0.several.lives.insert(who, Life::Leaving);
        if forced {
            *self.0.several.forced.entry(who.region).or_default() += 1;
        }
        Ok(())
    }

    /// The latest stay of a member that exits ends.
    pub fn returned(&mut self, who: Member) -> Result<(), Refusal> {
        let guest = self.top_of(who).filter(|_| self.life(who) == Life::Leaving);
        let guest = guest.ok_or(Refusal::WrongPhase)?;
        let region = self.0.guests[guest].region;
        self.0.accounts[region].charge_teardown(1);
        self.retire_guest(guest);
        Ok(())
    }

    /// The latest permit of a member that exits is a leak.
    pub fn leak(&mut self, who: Member) -> Result<Ticket, Refusal> {
        let ready = self.life(who) == Life::Leaving && self.top_of(who).is_none();
        let permit = self.permit_of(who).filter(|_| ready);
        let permit = permit.ok_or(Refusal::WrongPhase)?;
        let ticket = &mut self.0.tickets[permit];
        ticket.decision = Decision::Leaked;
        let payer = &mut self.0.accounts[ticket.owner];
        payer.escrow -= ticket.amount;
        payer.free += ticket.amount;
        payer.charge_teardown(1);
        Ok(permit)
    }

    /// Nothing is left of a member that exits.
    pub fn exited(&mut self, who: Member) -> Result<(), Refusal> {
        let holds = self.permit_of(who).is_some() || self.top_of(who).is_some();
        if holds || self.life(who) != Life::Leaving {
            return Err(Refusal::WrongPhase);
        }
        self.left(who);
        Ok(())
    }

    fn left(&mut self, who: Member) {
        self.0.several.lives.insert(who, Life::Gone);
        let alone = self.members(who.region).is_empty();
        let visitors = self.has_visitors(who.region);
        let cleanup = &mut self.0.accounts[who.region].cleanup;
        if let Cleanup::PendingUntil(until) = *cleanup
            && alone
        {
            *cleanup = if visitors {
                Cleanup::GuestsUntil(until)
            } else {
                Cleanup::Finished
            };
        }
    }

    fn permit_of(&self, who: Member) -> Option<Ticket> {
        self.0.tickets.iter().enumerate().rposition(|(id, t)| {
            t.decision == Decision::Reserved
                && t.holder == Holder::SoleMember(who.region)
                && self.0.several.permit(id) == who.index
        })
    }

    /// [`Op::Finalize`] knows only the first member, and nobody can end that one there. So it
    /// refuses each region whose time is up. Here the kernel ends all members and guests first.
    pub fn finalize(&mut self, region: Region) -> Result<(), Refusal> {
        let waits = self.account(region)?.phase == Phase::Draining;
        let members = self.members(region).len();
        if self.is_over(region) {
            if members != 0 || self.has_visitors(region) {
                return Err(Refusal::ForcedFinalizationRequired);
            }
            if !self.children(region).is_empty() || self.has_reservations(region) {
                return Err(Refusal::Busy);
            }
            self.0.accounts[region].phase = Phase::Finalizing;
            return Ok(());
        }
        if waits && (members > 1 || self.staying(region) < members) {
            return Err(Refusal::Busy);
        }
        self.step(Op::Finalize(region)).map(drop)
    }

    pub fn close(&mut self, region: Region) -> Result<(), Refusal> {
        let account = self.account(region)?;
        let ready = account.phase == Phase::Finalizing && account.parent.is_some();
        let mut named = self.0.several.named.iter();
        let named = named.any(|&child| self.0.accounts[child].parent == Some(region));
        let held = self.holdings(region);
        let left = held.names + held.things + held.consumers;
        if ready && (named || left != 0) {
            return Err(Refusal::Busy);
        }
        self.step(Op::Close(region))?;
        self.forget(region);
        Ok(())
    }
}

/// Spend all of it or nothing.
fn spend(account: &mut Account, cost: u64, cpu: u64, traffic: Traffic) -> Result<(), Refusal> {
    let mut after = account.clone();
    after.charge(traffic)?;
    after.debit(cost, cpu)?;
    after.spent += cost;
    after.cpu_spent += cpu;
    *account = after;
    Ok(())
}
