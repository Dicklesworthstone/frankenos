//! Observational checks. Never call a model transition to compute an expectation.
use fos_reference::{
    CancelKind, CancelRequest, CancelSubReason, Cleanup, Decision, Guest, GuestId, Holder,
    ObligationKind, Op, Payer, Phase, ROOT, Refusal, Region, Reply, State, Ticket, Traffic,
    grace_cap,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Executor(crate::cpu::Stop),
    RefusalMutated,
    Ownership,
    Authority,
    Rights,
    Quiescence,
    Settlement,
    ObligationLeaked {
        ticket: Ticket,
        kind: ObligationKind,
        holder: Holder,
        region: Region,
        amount: u64,
    },
    Budget,
    Clock,
    Phase,
    UnexpectedReply,
}

// Whether any entry still names the object. A home pays for no other (`fos-1zh46`).
fn named(s: &State, object: usize) -> bool {
    s.entries.values().any(|entry| entry.object == object)
}

// Reconstruct local units from ownership. Each child passes up only its
// excess over its carved share. A candidate entry move changes both owners
// before we check any limit, including the common ancestor's.
fn memory(s: &State, candidate: Option<(Region, u64, Option<Region>)>) -> Result<(), Fault> {
    let mut demand = vec![0_u128; s.accounts.len()];
    for entry in s.entries.values() {
        *demand.get_mut(entry.owner).ok_or(Fault::Ownership)? += 1;
    }
    for (id, object) in s.objects.iter().enumerate() {
        let home = s.accounts.get(object.home).ok_or(Fault::Ownership)?;
        if home.phase != Phase::Closed && named(s, id) {
            demand[object.home] += 1;
        }
    }
    for (a, &used) in s.accounts.iter().zip(&demand) {
        if used != u128::from(a.memory_local) {
            return Err(Fault::Budget);
        }
    }
    if let Some((dest, units, source)) = candidate {
        if let Some(owner) = source {
            demand[owner] = demand[owner].checked_sub(1).ok_or(Fault::Budget)?;
        }
        demand[dest] += u128::from(units);
    }
    let mut carved = vec![0_u128; s.accounts.len()];
    for (id, a) in s.accounts.iter().enumerate().rev() {
        if a.phase == Phase::Closed {
            if a.memory_unassigned != 0 || demand[id] != 0 || carved[id] != 0 {
                return Err(Fault::Budget);
            }
            continue;
        }
        let grant = u128::from(a.grant.memory_guarantee);
        let share = u128::from(a.memory_unassigned);
        let excess = demand[id].saturating_sub(share);
        if share + carved[id] != grant || grant + excess > u128::from(a.grant.memory_limit) {
            return Err(Fault::Budget);
        }
        if let Some(parent) = a.parent {
            if parent >= id {
                return Err(Fault::Ownership);
            }
            carved[parent] += grant;
            demand[parent] += excess;
        }
    }
    Ok(())
}

// Keep this decomposition independent of the model's arithmetic.
fn counters(t: Traffic) -> [u128; 4] {
    [t.io_bytes, t.io_ops, t.network_bytes, t.audit_bytes].map(u128::from)
}

fn traffic_fits(request: Traffic, available: Traffic) -> Result<(), Refusal> {
    if counters(request)
        .into_iter()
        .zip(counters(available))
        .any(|(need, free)| need > free)
    {
        return Err(Refusal::Exhausted);
    }
    Ok(())
}

// Check eligibility against the previous observation only. In particular, a
// service that refuses every operation must not pass by leaving state intact.
fn admission(s: &State, op: Op) -> Result<(), Refusal> {
    use Refusal::*;
    let account = |id: usize| s.accounts.get(id).ok_or(NoRegion);
    let fits = |id, units, source| memory(s, Some((id, units, source))).map_err(|_| Exhausted);
    let capacity = |id, units| {
        let a = account(id)?;
        if a.cpu_protected.is_some() && a.cpu_free < units {
            return Err(Exhausted);
        }
        Ok(())
    };
    let user_cleanup = |state| matches!(state, Cleanup::Untimed | Cleanup::PendingUntil(_));
    let outstanding = |id| {
        s.tickets
            .iter()
            .any(|t| t.owner == id && t.decision == Decision::Reserved)
    };
    let open = |id| match account(id)?.phase {
        Phase::Open => Ok(()),
        _ => Err(Closing),
    };
    let at_home = |id| {
        if s.guests.iter().any(|g| g.home == id && g.active) {
            return Err(Busy);
        }
        Ok(())
    };
    match op {
        Op::AdvanceTo(now) => {
            if now < s.now {
                return Err(ClockRegression);
            }
        }
        Op::CarveBudget(id, request) | Op::CarveWithGrace(id, request, _) => {
            open(id)?;
            at_home(id)?;
            let parent = account(id)?;
            if request.deadline.min(parent.grant.deadline) <= s.now {
                return Err(DeadlineElapsed);
            }
            let grace = match op {
                Op::CarveWithGrace(_, _, units) => units,
                _ => 0,
            };
            if request.cost > parent.free
                || request.cpu > parent.cpu_free
                || request.memory_guarantee > request.memory_limit.min(parent.grant.memory_limit)
                || (request.memory_guarantee != 0
                    && u128::from(request.memory_guarantee) + u128::from(parent.memory_local)
                        > u128::from(parent.memory_unassigned))
                || u128::from(grace) + u128::from(parent.cpu_protected.is_some())
                    > u128::from(request.cpu)
            {
                return Err(Exhausted);
            }
            if request.memory_guarantee != 0 {
                fits(id, request.memory_guarantee, None)?;
            }
            traffic_fits(request.traffic, parent.traffic_free)?;
        }
        Op::SpendCleanup(id, n) => {
            at_home(id)?;
            let a = account(id)?;
            match (a.phase, a.cleanup, a.cpu_grace) {
                (Phase::Draining, Cleanup::PendingUntil(_), Some(units)) => {
                    if n > units {
                        return Err(Exhausted);
                    }
                }
                _ => return Err(WrongPhase),
            }
        }
        Op::SpendCpu(id, n) => {
            open(id)?;
            at_home(id)?;
            if n > account(id)?.cpu_free {
                return Err(Exhausted);
            }
        }
        Op::Charge(id, amount) => {
            open(id)?;
            at_home(id)?;
            traffic_fits(amount, account(id)?.traffic_free)?;
        }
        Op::EnterGuest { home, region } => {
            open(home)?;
            open(region)?;
            let target = account(region)?;
            if home == region || target.cpu_protected.is_none() {
                return Err(Denied);
            }
            let mut parent = None;
            for frame in s.guests.iter().filter(|g| g.active && g.home == home) {
                open(frame.region)?;
                parent = Some(frame.region);
            }
            if parent.is_some() && parent != target.parent {
                return Err(Denied);
            }
            capacity(region, 1)?;
        }
        Op::QueueService(Payer::Member(id)) => {
            open(id)?;
            at_home(id)?;
            if account(id)?.cpu_protected.is_none() {
                return Err(Denied);
            }
            capacity(id, 1)?;
        }
        Op::SpendGuestCpu(GuestId(id), _)
        | Op::QueueService(Payer::Guest(GuestId(id)))
        | Op::ChargeGuest(GuestId(id), _)
        | Op::LeaveGuest(GuestId(id)) => {
            let guest = s.guests.get(id).filter(|g| g.active).ok_or(Stale)?;
            // A later active entry of another home never blocks this return.
            if s.guests[id + 1..]
                .iter()
                .any(|g| g.active && g.home == guest.home)
            {
                return Err(Busy);
            }
            if matches!(op, Op::LeaveGuest(_)) {
                if account(guest.home)?.cleanup == Cleanup::Expired {
                    return Err(Closing);
                }
            } else {
                open(guest.home)?;
                open(guest.region)?;
                let payer = account(guest.region)?;
                if matches!(op, Op::QueueService(_)) {
                    if payer.cpu_protected.is_none() {
                        return Err(Denied);
                    }
                    capacity(guest.region, 1)?;
                } else if let Op::ChargeGuest(_, amount) = op {
                    traffic_fits(amount, payer.traffic_free)?;
                } else if let Op::SpendGuestCpu(_, n) = op
                    && n > payer.cpu_free
                {
                    return Err(Exhausted);
                }
            }
        }
        Op::Carve(id, n) | Op::Spend(id, n) | Op::Reserve(id, n) => {
            open(id)?;
            at_home(id)?;
            if matches!(op, Op::Carve(..)) {
                let parent = account(id)?;
                if parent.grant.deadline <= s.now {
                    return Err(DeadlineElapsed);
                }
                if parent.cpu_protected.is_some() {
                    // Cost-only carves request no CPU for the new region.
                    return Err(Exhausted);
                }
            }
            if matches!(op, Op::Reserve(..)) {
                capacity(id, 1)?;
            }
            if n > account(id)?.free {
                return Err(Exhausted);
            }
        }
        Op::FinishService(id) | Op::AbandonService(id) => {
            let t = s.tickets.get(id).ok_or(NoTicket)?;
            if t.kind != ObligationKind::ServiceTurn {
                return Err(Denied);
            }
            if t.decision != Decision::Reserved {
                return Err(Settled);
            }
        }
        Op::Commit(id) | Op::Abort(id) => {
            let t = s.tickets.get(id).ok_or(NoTicket)?;
            if t.kind != ObligationKind::SemaphorePermit {
                return Err(Denied);
            }
            if t.decision != Decision::Reserved {
                return Err(Settled);
            }
            let owner = account(t.owner)?;
            let can_abort = match owner.phase {
                Phase::Open => true,
                Phase::Closing => owner.cpu_grace.is_none(),
                Phase::Draining => user_cleanup(owner.cleanup),
                Phase::Finalizing | Phase::Closed => false,
            };
            if matches!(op, Op::Commit(_)) {
                open(t.owner)?;
            } else if !can_abort {
                return Err(Closing);
            }
            at_home(t.owner)?;
        }
        Op::Cancel(ROOT) => return Err(Denied),
        Op::Cancel(id) => open(id)?,
        Op::CancelWith {
            region,
            kind,
            sub_reason: _,
        } => {
            if region == ROOT && kind == CancelKind::User {
                return Err(Denied);
            }
            if account(region)?.phase == Phase::Closed {
                return Err(WrongPhase);
            }
        }
        Op::Create(id, _) => {
            open(id)?;
            at_home(id)?;
            capacity(id, 2)?;
            fits(id, 2, None)?;
        }
        Op::FinishCleanup(id) | Op::ExitMember(id) => {
            let a = account(id)?;
            if a.phase != Phase::Draining || !matches!(a.cleanup, Cleanup::PendingUntil(_)) {
                return Err(WrongPhase);
            }
            if matches!(op, Op::FinishCleanup(_)) {
                at_home(id)?;
                if outstanding(id) {
                    return Err(Busy);
                }
            }
        }
        Op::ExpireDrain(id) => {
            let a = account(id)?;
            if a.phase != Phase::Draining
                || !(user_cleanup(a.cleanup) || matches!(a.cleanup, Cleanup::GuestsUntil(_)))
                || a.cpu_grace.is_some()
            {
                return Err(WrongPhase);
            }
        }
        Op::Drain(id) | Op::DrainUntil(id, _) | Op::Finalize(id) | Op::Close(id) => {
            match (op, account(id)?.phase) {
                (Op::Close(ROOT), Phase::Finalizing) => return Err(Denied),
                (Op::Drain(_), Phase::Closing) if account(id)?.cpu_grace.is_none() => {}
                (Op::DrainUntil(..), Phase::Closing) | (Op::Close(_), Phase::Finalizing) => {}
                (Op::Finalize(_), Phase::Draining) => {
                    match account(id)?.cleanup {
                        Cleanup::Expired => return Err(ForcedFinalizationRequired),
                        Cleanup::PendingUntil(_) | Cleanup::GuestsUntil(_) => return Err(Busy),
                        Cleanup::Untimed | Cleanup::Finished => {}
                    }
                    if s.accounts
                        .iter()
                        .any(|a| a.parent == Some(id) && a.phase != Phase::Closed)
                        || outstanding(id)
                        || s.guests
                            .iter()
                            .any(|g| g.active && (g.region == id || g.home == id))
                    {
                        return Err(Busy);
                    }
                }
                _ => return Err(WrongPhase),
            }
        }
        Op::Read(h)
        | Op::Write(h, _)
        | Op::Duplicate(h, _)
        | Op::Transfer(h, _)
        | Op::Rehome(h)
        | Op::Release(h)
        | Op::Revoke(h) => {
            let src = s
                .entries
                .get(&h.slot)
                .filter(|e| e.generation == h.generation)
                .ok_or(Stale)?;
            // A live owner can discard even a revoked object. Once that
            // owner finalizes, its remaining entries belong to the finalizer.
            let (bit, cleanup) = match op {
                Op::Read(_) => (1, true),
                Op::Write(..) => (2, true),
                Op::Duplicate(..) => (4, false),
                Op::Revoke(_) => (8, true),
                Op::Transfer(..) => (16, false),
                Op::Rehome(_) => (32, false),
                _ => {
                    let owner = account(src.owner)?;
                    return match owner.phase {
                        Phase::Closing if owner.cpu_grace.is_some() => Err(Closing),
                        Phase::Open | Phase::Closing | Phase::Draining
                            if user_cleanup(owner.cleanup) =>
                        {
                            at_home(src.owner)
                        }
                        _ => Err(Closing),
                    };
                }
            };
            let obj = s.objects.get(src.object).ok_or(Stale)?;
            if obj.revoked {
                return Err(Revoked);
            }
            for id in [src.owner, obj.home] {
                let a = account(id)?;
                if !user_cleanup(a.cleanup)
                    || (a.phase != Phase::Open && !(cleanup && a.phase == Phase::Draining))
                {
                    return Err(Closing);
                }
            }
            if src.rights.bits() & bit == 0 {
                return Err(Denied);
            }
            at_home(src.owner)?;
            if let Op::Transfer(_, dest) = op {
                open(dest)?;
                if dest != src.owner {
                    capacity(dest, 1)?;
                    fits(dest, 1, Some(src.owner))?;
                }
            } else if matches!(op, Op::Duplicate(..)) {
                capacity(src.owner, 1)?;
                fits(src.owner, 1, None)?;
            } else if matches!(op, Op::Rehome(_)) && src.owner != obj.home {
                capacity(src.owner, 1)?;
                fits(src.owner, 1, Some(obj.home))?;
            }
        }
    }
    Ok(())
}

fn is_descendant(s: &State, mut id: usize, ancestor: usize) -> Result<bool, Fault> {
    while id > ancestor {
        let parent = s
            .accounts
            .get(id)
            .and_then(|a| a.parent)
            .filter(|&p| p < id)
            .ok_or(Fault::Ownership)?;
        if parent == ancestor {
            return Ok(true);
        }
        id = parent;
    }
    Ok(false)
}

fn incoming_cancel(s: &State, id: usize, op: Op) -> Result<Option<CancelRequest>, Fault> {
    let old = s.accounts.get(id).ok_or(Fault::Ownership)?;
    if old.phase == Phase::Closed {
        return Ok(None);
    }
    match op {
        Op::AdvanceTo(tick) if tick >= old.grant.deadline => {
            Ok(Some(CancelRequest::of(CancelKind::Deadline)))
        }
        Op::Cancel(root) => {
            if id == root {
                Ok(Some(CancelRequest::of(CancelKind::User)))
            } else if is_descendant(s, id, root)? {
                Ok(Some(CancelRequest::of(CancelKind::ParentCancelled)))
            } else {
                Ok(None)
            }
        }
        Op::CancelWith {
            region: root,
            kind,
            sub_reason,
        } => {
            let req = CancelRequest::new(kind, sub_reason);
            if id == root {
                Ok(Some(req))
            } else if is_descendant(s, id, root)? {
                Ok(Some(req.for_descendant()))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

// Walk the parent chain independently of the model's topological propagation.
fn next_phase(
    s: &State,
    id: usize,
    op: Op,
) -> Result<(Phase, Option<CancelKind>, Option<CancelSubReason>), Fault> {
    let old = s.accounts.get(id).ok_or(Fault::Ownership)?;
    if let Some(req) = incoming_cancel(s, id, op)? {
        let phase = if old.phase == Phase::Open {
            Phase::Closing
        } else {
            old.phase
        };
        let merged = old.active_cancel().map_or(req, |prev| prev.strengthen(req));
        return Ok((phase, Some(merged.kind), merged.sub_reason));
    }
    match op {
        Op::Drain(target) | Op::DrainUntil(target, _) if id == target => {
            return Ok((Phase::Draining, old.first_cancel, old.cancel_sub_reason));
        }
        Op::Finalize(target) if id == target => {
            return Ok((Phase::Finalizing, old.first_cancel, old.cancel_sub_reason));
        }
        Op::Close(target) if id == target => {
            return Ok((Phase::Closed, old.first_cancel, old.cancel_sub_reason));
        }
        _ => {}
    }
    Ok((old.phase, old.first_cancel, old.cancel_sub_reason))
}

// Rebuild the protected balance from the census, including revoked objects that
// somebody still names. Never take the model's reported reserve as the close cost.
fn teardown_units(s: &State, id: Region) -> u128 {
    if s.accounts[id].phase == Phase::Closed {
        return 0;
    }
    let objects = s.objects.iter().enumerate();
    let objects = objects.filter(|(at, o)| o.home == id && named(s, *at));
    let objects = objects.count();
    let entries = s.entries.values().filter(|e| e.owner == id).count();
    let obligations = s
        .tickets
        .iter()
        .filter(|t| t.owner == id && t.decision == Decision::Reserved)
        .count();
    let guests = s
        .guests
        .iter()
        .filter(|g| g.active && g.region == id)
        .count();
    1 + objects as u128 + entries as u128 + obligations as u128 + guests as u128
}

fn check_guests(
    before: &State,
    op: Op,
    reply: Result<Reply, Refusal>,
    after: &State,
) -> Result<(), Fault> {
    let old_len = before.guests.len();
    if let (Op::EnterGuest { home, region }, Ok(Reply::Entered(id))) = (op, reply) {
        if id != GuestId(old_len)
            || after.guests.len() != old_len + 1
            || after.guests.last()
                != Some(&Guest {
                    home,
                    region,
                    active: true,
                })
        {
            return Err(Fault::Ownership);
        }
    } else if after.guests.len() != old_len {
        return Err(Fault::Quiescence);
    }
    for (index, (old, new)) in before.guests.iter().zip(&after.guests).enumerate() {
        if old.home != new.home || old.region != new.region {
            return Err(Fault::Ownership);
        }
        let retired = match (op, reply) {
            (Op::LeaveGuest(GuestId(id)), Ok(_)) => id == index,
            (Op::ExitMember(home), Ok(_)) => old.home == home,
            _ => false,
        };
        if new.active != (old.active && !retired) {
            return Err(Fault::Quiescence);
        }
    }
    for guest in after.guests.iter().filter(|g| g.active) {
        for id in [guest.home, guest.region] {
            let account = after.accounts.get(id).ok_or(Fault::Ownership)?;
            if matches!(account.phase, Phase::Finalizing | Phase::Closed)
                || (id == guest.home
                    && matches!(account.cleanup, Cleanup::Finished | Cleanup::GuestsUntil(_)))
            {
                return Err(Fault::Quiescence);
            }
        }
    }
    Ok(())
}

pub fn check(
    before: &State,
    op: Op,
    reply: Result<Reply, Refusal>,
    after: &State,
) -> Result<(), Fault> {
    if reply.is_err() && before != after {
        return Err(Fault::RefusalMutated);
    }
    let funded = before
        .accounts
        .first()
        .ok_or(Fault::Ownership)?
        .cpu_protected
        .is_some();
    match (admission(before, op), reply) {
        (Err(expected), Err(actual)) if actual == expected => {}
        (_, Err(_)) => return Err(Fault::UnexpectedReply),
        (Err(why), Ok(_)) => {
            return Err(match why {
                Refusal::Busy | Refusal::ForcedFinalizationRequired => Fault::Quiescence,
                Refusal::NoTicket | Refusal::Settled => Fault::Settlement,
                Refusal::WrongPhase | Refusal::Closing => Fault::Phase,
                Refusal::Exhausted | Refusal::DeadlineElapsed => Fault::Budget,
                Refusal::ClockRegression => Fault::Clock,
                _ => Fault::Authority,
            });
        }
        (Ok(()), Ok(value)) => check_access(before, op, value, after)?,
    }
    check_guests(before, op, reply, after)?;
    let expected_tick = match (op, reply) {
        (Op::AdvanceTo(tick), Ok(_)) => tick,
        _ => before.now,
    };
    if after.now != expected_tick {
        return Err(Fault::Clock);
    }
    let allocated = match reply {
        Ok(Reply::Handle(h)) => Some(h),
        _ => None,
    };
    let slots = before.generations.len();
    let appended = allocated.is_some_and(|h| h.slot == slots);
    if after.generations.len() != slots + usize::from(appended) {
        return Err(Fault::Authority);
    }
    for (slot, &generation) in after.generations.iter().enumerate() {
        let previous = before.generations.get(slot).copied().unwrap_or(0);
        let issued = allocated.is_some_and(|h| h.slot == slot);
        if previous.checked_add(u64::from(issued)) != Some(generation) {
            return Err(Fault::Authority);
        }
    }
    let mut abandoned = 0;
    let mut first_leak = None;
    for (i, previous) in before.tickets.iter().enumerate() {
        let t = after.tickets.get(i).ok_or(Fault::Settlement)?;
        let expected = match op {
            Op::Commit(n) if n == i && reply.is_ok() => Decision::Committed,
            Op::Abort(n) if n == i && reply.is_ok() => Decision::Aborted,
            Op::FinishService(n) if n == i && reply.is_ok() => Decision::Retired,
            Op::AbandonService(n) if n == i && reply.is_ok() => Decision::Leaked,
            Op::ExitMember(region)
                if reply.is_ok()
                    && previous.owner == region
                    && previous.holder == Holder::SoleMember(region)
                    && previous.decision == Decision::Reserved =>
            {
                abandoned += 1;
                Decision::Leaked
            }
            _ => previous.decision,
        };
        let owner = match (t.kind, t.holder) {
            (ObligationKind::SemaphorePermit, Holder::SoleMember(id)) => id,
            (ObligationKind::ServiceTurn, Holder::Scheduler(Payer::Member(id))) => id,
            (ObligationKind::ServiceTurn, Holder::Scheduler(Payer::Guest(GuestId(id)))) => {
                before.guests.get(id).ok_or(Fault::Settlement)?.region
            }
            _ => return Err(Fault::Settlement),
        };
        if owner != t.owner
            || previous.owner != t.owner
            || previous.holder != t.holder
            || previous.kind != t.kind
            || previous.amount != t.amount
            || t.decision != expected
            || (previous.decision != Decision::Reserved && previous != t)
        {
            return Err(Fault::Settlement);
        }
        if expected == Decision::Leaked && first_leak.is_none() {
            first_leak = Some(Fault::ObligationLeaked {
                ticket: i,
                kind: t.kind,
                holder: t.holder,
                region: t.owner,
                amount: t.amount,
            });
        }
    }
    if let Ok(Reply::Exited { leaked }) = reply
        && leaked != abandoned
    {
        return Err(Fault::Settlement);
    }
    let new_ticket = matches!(op, Op::Reserve(..) | Op::QueueService(_)) && reply.is_ok();
    if after.tickets.len() != before.tickets.len() + usize::from(new_ticket) {
        return Err(Fault::Settlement);
    }
    if let (Op::QueueService(payer), Ok(Reply::Queued(id))) = (op, reply) {
        let owner = match payer {
            Payer::Member(home) => home,
            Payer::Guest(GuestId(index)) => before.guests[index].region,
        };
        let t = after.tickets.last().ok_or(Fault::Settlement)?;
        if id != before.tickets.len()
            || t.holder != Holder::Scheduler(payer)
            || t.kind != ObligationKind::ServiceTurn
            || (t.owner, t.amount, t.decision) != (owner, 0, Decision::Reserved)
        {
            return Err(Fault::Settlement);
        }
    }
    if let (Op::Reserve(owner, amount), Ok(Reply::Permit(id))) = (op, reply) {
        let t = after.tickets.last().ok_or(Fault::Settlement)?;
        if id != before.tickets.len()
            || t.holder != Holder::SoleMember(owner)
            || t.kind != ObligationKind::SemaphorePermit
            || (t.owner, t.amount, t.decision) != (owner, amount, Decision::Reserved)
        {
            return Err(Fault::Settlement);
        }
    }
    let carve = match (op, reply) {
        (Op::Carve(parent, cost), Ok(_)) => Some((parent, cost, 0, u8::MAX, u64::MAX)),
        (Op::CarveBudget(parent, b) | Op::CarveWithGrace(parent, b, _), Ok(_)) => {
            Some((parent, b.cost, b.cpu, b.priority_ceiling, b.deadline))
        }
        _ => None,
    };
    if after.accounts.len() != before.accounts.len() + usize::from(carve.is_some()) {
        return Err(Fault::Ownership);
    }
    if let Some((parent, cost, cpu, ceiling, deadline)) = carve {
        let child = after.accounts.last().ok_or(Fault::Ownership)?;
        if reply != Ok(Reply::Child(before.accounts.len()))
            || child.parent != Some(parent)
            || child.phase != Phase::Open
            || child.first_cancel.is_some()
            || child.cancel_sub_reason.is_some()
            || child.cleanup != Cleanup::Untimed
        {
            return Err(Fault::Ownership);
        }
        let limit = before.accounts.get(parent).ok_or(Fault::Ownership)?.grant;
        let (guarantee, requested_limit, traffic) = match op {
            Op::CarveBudget(_, b) | Op::CarveWithGrace(_, b, _) => {
                (b.memory_guarantee, b.memory_limit, b.traffic)
            }
            _ => (0, u64::MAX, Traffic::ZERO),
        };
        let grace = match op {
            Op::CarveWithGrace(_, _, n) => Some(n),
            _ => None,
        };
        if (child.free, child.grant.cost) != (cost, cost)
            || child.grant.cpu != cpu
            || child.grant.traffic != traffic
            || child.traffic_free != traffic
            || child.traffic_spent != Traffic::ZERO
            || child.grant.memory_guarantee != guarantee
            || child.grant.memory_limit != requested_limit.min(limit.memory_limit)
            || child.initial_cpu_grace != grace
            || child.cpu_grace != grace
            || u128::from(child.cpu_free) + u128::from(grace.unwrap_or(0)) + u128::from(funded)
                != u128::from(cpu)
            || child.grant.priority_ceiling != ceiling.min(limit.priority_ceiling)
            || child.grant.deadline != deadline.min(limit.deadline)
        {
            return Err(Fault::Budget);
        }
    }
    for (id, a) in after.accounts.iter().enumerate() {
        if a.cpu_protected.map(u128::from) != funded.then(|| teardown_units(after, id)) {
            return Err(Fault::Budget);
        }
        if a.parent.is_some_and(|p| p >= id) || (id != 0 && a.parent.is_none()) {
            return Err(Fault::Ownership);
        }
        let children = after
            .accounts
            .iter()
            .filter(|c| c.parent == Some(id) && c.phase != Phase::Closed);
        let outstanding = after
            .tickets
            .iter()
            .filter(|t| t.owner == id && t.decision == Decision::Reserved);
        if a.phase == Phase::Closed
            && (a.free != 0
                || a.cpu_free != 0
                || a.traffic_free != Traffic::ZERO
                || a.cpu_grace.is_some()
                || a.escrow != 0
                || children.clone().next().is_some()
                || outstanding.clone().next().is_some()
                || after.entries.values().any(|h| h.owner == id)
                || after.objects.iter().any(|o| o.home == id && !o.revoked))
        {
            return Err(Fault::Quiescence);
        }
        if let Some(old) = before.accounts.get(id) {
            if old.parent != a.parent
                || old.grant != a.grant
                || old.initial_cpu_grace != a.initial_cpu_grace
            {
                return Err(Fault::Ownership);
            }
            if old.phase == Phase::Closed && old != a {
                return Err(Fault::Quiescence);
            }
            // A balanced total alone cannot distinguish ordinary CPU from
            // encumbered grace. Cleanup, severity-shortening cancellation, and
            // retirement may reduce grace; nothing may ever lengthen it.
            let incoming_req = if reply.is_ok() {
                incoming_cancel(before, id, op)?
            } else {
                None
            };
            let expected_grace = match (op, reply) {
                (Op::SpendCleanup(target, n), Ok(_)) if id == target => Some(
                    old.cpu_grace
                        .and_then(|v| v.checked_sub(n))
                        .ok_or(Fault::Budget)?,
                ),
                (Op::Close(target), Ok(_)) if id == target => None,
                _ => match (incoming_req, old.initial_cpu_grace, old.cpu_grace) {
                    (Some(req), Some(initial), Some(rem)) => Some(rem.min(grace_cap(initial, req))),
                    _ => old.cpu_grace,
                },
            };
            if a.cpu_grace != expected_grace {
                return Err(Fault::Budget);
            }
            // check_guests already verified every departure against the old
            // frames. Derive the deadline from the old account alone.
            let visiting = || after.guests.iter().any(|g| g.active && g.region == id);
            let expired_by_severity = incoming_req.is_some()
                && expected_grace == Some(0)
                && old.phase == Phase::Draining
                && matches!(old.cleanup, Cleanup::PendingUntil(_));
            let cleanup = match (op, reply) {
                _ if expired_by_severity => Cleanup::Expired,
                (Op::SpendCleanup(target, _), Ok(_))
                    if id == target && expected_grace == Some(0) =>
                {
                    Cleanup::Expired
                }
                (Op::DrainUntil(target, due), Ok(_))
                    if id == target && due > before.now && old.cpu_grace != Some(0) =>
                {
                    Cleanup::PendingUntil(due)
                }
                (Op::DrainUntil(target, _) | Op::ExpireDrain(target), Ok(_)) if id == target => {
                    Cleanup::Expired
                }
                (Op::FinishCleanup(target) | Op::ExitMember(target), Ok(_)) if id == target => {
                    let Cleanup::PendingUntil(due) = old.cleanup else {
                        return Err(Fault::Phase);
                    };
                    if visiting() {
                        Cleanup::GuestsUntil(due)
                    } else {
                        Cleanup::Finished
                    }
                }
                (Op::LeaveGuest(_) | Op::ExitMember(_), Ok(_))
                    if matches!(old.cleanup, Cleanup::GuestsUntil(_)) && !visiting() =>
                {
                    Cleanup::Finished
                }
                (Op::AdvanceTo(now), Ok(_)) if matches!(old.cleanup, Cleanup::PendingUntil(due) | Cleanup::GuestsUntil(due) if due <= now) => {
                    Cleanup::Expired
                }
                _ => old.cleanup,
            };
            if a.cleanup != cleanup
                || (reply.is_ok()
                    && (a.phase, a.first_cancel, a.cancel_sub_reason)
                        != next_phase(before, id, op)?)
            {
                return Err(Fault::Phase);
            }
        }
        if a.phase != Phase::Closed {
            // Reconstruct both sides in wider arithmetic, including zero-cost tickets.
            let held: u128 = outstanding.map(|t| u128::from(t.amount)).sum();
            let carved: u128 = children.clone().map(|c| u128::from(c.grant.cost)).sum();
            let cpu: u128 = children.clone().map(|c| u128::from(c.grant.cpu)).sum();
            let mut used = counters(a.traffic_spent);
            for charge in children.map(|c| c.grant.traffic).chain([a.traffic_free]) {
                for (total, units) in used.iter_mut().zip(counters(charge)) {
                    *total += units;
                }
            }
            if held != u128::from(a.escrow)
                || used != counters(a.grant.traffic)
                || held + carved + u128::from(a.free) + u128::from(a.spent)
                    != u128::from(a.grant.cost)
                || cpu
                    + u128::from(a.cpu_free)
                    + u128::from(a.cpu_grace.unwrap_or(0))
                    + u128::from(a.cpu_protected.unwrap_or(0))
                    + u128::from(a.cpu_spent)
                    != u128::from(a.grant.cpu)
            {
                return Err(Fault::Budget);
            }
        }
    }
    // Entry custody changes on transfer. Object homes move only via explicit Op::Rehome.
    if after.objects.len()
        != before.objects.len() + usize::from(matches!(op, Op::Create(..)) && reply.is_ok())
    {
        return Err(Fault::Ownership);
    }
    for (id, object) in after.objects.iter().enumerate() {
        if object.home >= after.accounts.len() {
            return Err(Fault::Ownership);
        }
        if let Some(old) = before.objects.get(id) {
            let expected_home = match (op, reply) {
                (Op::Rehome(h), Ok(_))
                    if before.entries.get(&h.slot).is_some_and(|e| e.object == id) =>
                {
                    before.entries[&h.slot].owner
                }
                _ => old.home,
            };
            if object.home != expected_home {
                return Err(Fault::Ownership);
            }
            let revoked = old.revoked
                || matches!((op, reply), (Op::Close(r), Ok(_)) if r == old.home)
                || matches!((op, reply), (Op::Revoke(h), Ok(_)) if before.entries.get(&h.slot).is_some_and(|e| e.object == id));
            if object.revoked != revoked {
                return Err(Fault::Authority);
            }
            let expected = match (op, reply) {
                (Op::Write(h, value), Ok(_))
                    if before.entries.get(&h.slot).is_some_and(|e| e.object == id) =>
                {
                    value
                }
                _ => old.value,
            };
            if object.value != expected {
                return Err(Fault::UnexpectedReply);
            }
        }
    }
    for (slot, entry) in &before.entries {
        let removed = reply.is_ok()
            && match op {
                Op::Release(h) | Op::Transfer(h, _) => {
                    h.slot == *slot && h.generation == entry.generation
                }
                Op::Close(id) => entry.owner == id,
                _ => false,
            };
        if after.entries.contains_key(slot) == removed {
            return Err(Fault::Ownership);
        }
    }
    for (&slot, h) in &after.entries {
        if after.generations.get(slot) != Some(&h.generation)
            || h.generation == 0
            || h.object >= after.objects.len()
            || h.owner >= after.accounts.len()
        {
            return Err(Fault::Ownership);
        }
        if let Some(old) = before.entries.get(&slot) {
            if old != h {
                return Err(Fault::Rights);
            }
        } else if before
            .generations
            .get(slot)
            .is_some_and(|g| *g >= h.generation)
            || !matches!(reply, Ok(Reply::Handle(new)) if new.slot == slot && new.generation == h.generation)
        {
            return Err(Fault::Authority);
        }
    }
    memory(after, None)?;
    // Conservation alone misses charging the wrong payer or treating a refund
    // as spend. Reconstruct the allowed spend delta, independently of free cost.
    let close_charge = match (op, reply) {
        (Op::Close(id), Ok(_)) if funded => teardown_units(before, id),
        _ => 0,
    };
    for (i, old) in before.accounts.iter().enumerate() {
        let billed = match (op, reply) {
            (Op::Charge(id, amount), Ok(_)) if id == i => amount,
            (Op::ChargeGuest(GuestId(id), amount), Ok(_)) if before.guests[id].region == i => {
                amount
            }
            (Op::Close(id), Ok(_)) if before.accounts[id].parent == Some(i) => {
                before.accounts[id].traffic_spent
            }
            _ => Traffic::ZERO,
        };
        let mut expected = counters(old.traffic_spent);
        for (total, units) in expected.iter_mut().zip(counters(billed)) {
            *total += units;
        }
        if expected != counters(after.accounts[i].traffic_spent) {
            return Err(Fault::Budget);
        }
        let (cost, cpu) = match (op, reply) {
            (Op::Spend(id, n), Ok(_)) if id == i => (n, 0),
            (Op::SpendCpu(id, n) | Op::SpendCleanup(id, n), Ok(_)) if id == i => (0, u128::from(n)),
            (Op::SpendGuestCpu(GuestId(id), n), Ok(_)) if before.guests[id].region == i => {
                (0, u128::from(n))
            }
            (Op::ExitMember(id), Ok(_)) if funded => {
                let units = if id == i {
                    abandoned as u128
                } else {
                    before
                        .guests
                        .iter()
                        .filter(|g| g.active && g.home == id && g.region == i)
                        .count() as u128
                };
                (0, units)
            }
            (Op::Close(id), Ok(_)) if id == i => (0, close_charge),
            (Op::AbandonService(id), Ok(_)) if funded && before.tickets[id].owner == i => (0, 1),
            (Op::Commit(id), Ok(_)) if before.tickets[id].owner == i => {
                (before.tickets[id].amount, 0)
            }
            (Op::Close(id), Ok(_)) if before.accounts.get(id).and_then(|a| a.parent) == Some(i) => {
                let child = &before.accounts[id];
                (child.spent, u128::from(child.cpu_spent) + close_charge)
            }
            _ => (0, 0),
        };
        // A home that is ending spends the teardown unit of an object that loses its last
        // entry in another region. Any other home gets the unit back.
        let ending = funded
            && old.phase == Phase::Finalizing
            && after.accounts[i].phase == Phase::Finalizing;
        let lost = before.objects.iter().enumerate();
        let lost = lost.filter(|(at, o)| o.home == i && named(before, *at) && !named(after, *at));
        let cpu = cpu + if ending { lost.count() as u128 } else { 0 };
        if old.spent.checked_add(cost) != Some(after.accounts[i].spent)
            || u128::from(old.cpu_spent) + cpu != u128::from(after.accounts[i].cpu_spent)
        {
            return Err(Fault::Budget);
        }
    }
    // First validate the recovery itself. A missing refund or a forged decision
    // must be distinguishable from a correctly observed holder fault.
    match first_leak {
        Some(fault) => Err(fault),
        None => Ok(()),
    }
}

fn check_access(before: &State, op: Op, reply: Reply, after: &State) -> Result<(), Fault> {
    match (op, reply) {
        (Op::ExitMember(_), Reply::Exited { .. })
        | (Op::EnterGuest { .. }, Reply::Entered(_))
        | (Op::Carve(..) | Op::CarveBudget(..) | Op::CarveWithGrace(..), Reply::Child(_))
        | (Op::Reserve(..), Reply::Permit(_))
        | (Op::QueueService(_), Reply::Queued(_))
        | (Op::Create(..) | Op::Duplicate(..) | Op::Transfer(..), Reply::Handle(_))
        | (Op::Read(_), Reply::Value(_))
        | (
            Op::AdvanceTo(_)
            | Op::Rehome(_)
            | Op::Release(_)
            | Op::Write(..)
            | Op::Revoke(_)
            | Op::Commit(_)
            | Op::Abort(_)
            | Op::FinishService(_)
            | Op::AbandonService(_)
            | Op::Spend(..)
            | Op::SpendCpu(..)
            | Op::Charge(..)
            | Op::SpendGuestCpu(..)
            | Op::ChargeGuest(..)
            | Op::LeaveGuest(_)
            | Op::SpendCleanup(..)
            | Op::Cancel(_)
            | Op::CancelWith { .. }
            | Op::Drain(_)
            | Op::DrainUntil(..)
            | Op::FinishCleanup(_)
            | Op::ExpireDrain(_)
            | Op::Finalize(_)
            | Op::Close(_),
            Reply::Done,
        ) => {}
        _ => return Err(Fault::UnexpectedReply),
    }
    if let Op::Create(owner, value) = op {
        let Reply::Handle(target) = reply else {
            return Err(Fault::UnexpectedReply);
        };
        let entry = after.entries.get(&target.slot).ok_or(Fault::Authority)?;
        let obj = after.objects.get(entry.object).ok_or(Fault::Ownership)?;
        if entry.object != before.objects.len()
            || entry.owner != owner
            || obj.home != owner
            || obj.value != value
            || obj.revoked
            || entry.generation != target.generation
            || entry.rights.bits() != 63
            || before
                .accounts
                .get(owner)
                .is_none_or(|a| a.phase != Phase::Open)
        {
            return Err(Fault::Ownership);
        }
    }
    let h = match op {
        Op::Read(h) | Op::Duplicate(h, _) | Op::Transfer(h, _) => h,
        _ => return Ok(()),
    };
    let src = before.entries.get(&h.slot).ok_or(Fault::Authority)?;
    let object = before.objects.get(src.object).ok_or(Fault::Authority)?;
    if matches!(op, Op::Read(_)) && reply != Reply::Value(object.value) {
        return Err(Fault::UnexpectedReply);
    }
    if let Op::Transfer(_, owner) = op {
        let Reply::Handle(target) = reply else {
            return Err(Fault::UnexpectedReply);
        };
        let dst = after.entries.get(&target.slot).ok_or(Fault::Authority)?;
        if before
            .accounts
            .get(owner)
            .is_none_or(|a| a.phase != Phase::Open)
            || before.entries.contains_key(&target.slot)
            || dst.owner != owner
            || dst.generation != target.generation
            || dst.object != src.object
            || dst.rights != src.rights
        {
            return Err(Fault::Rights);
        }
    }
    if let Op::Duplicate(_, mask) = op {
        let Reply::Handle(target) = reply else {
            return Err(Fault::UnexpectedReply);
        };
        let dst = after.entries.get(&target.slot).ok_or(Fault::Authority)?;
        if before.entries.contains_key(&target.slot)
            || dst.object != src.object
            || dst.owner != src.owner
            || dst.generation != target.generation
            || dst.rights.bits() != src.rights.bits() & mask.bits()
        {
            return Err(Fault::Rights);
        }
    }
    Ok(())
}
