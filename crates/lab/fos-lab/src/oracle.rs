//! Observational checks. Never call a model transition to compute an expectation.
use fos_reference::{Decision, Op, Phase, ROOT, Refusal, Reply, State};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Executor(crate::cpu::Stop),
    RefusalMutated,
    Ownership,
    Authority,
    Rights,
    Quiescence,
    Settlement,
    Budget,
    Phase,
    UnexpectedReply,
}

// Check eligibility against the previous observation only. In particular, a
// service that refuses every operation must not pass by leaving state intact.
fn admission(s: &State, op: Op) -> Result<(), Refusal> {
    use Refusal::*;
    let account = |id: usize| s.accounts.get(id).ok_or(NoRegion);
    let open = |id| match account(id)?.phase {
        Phase::Open => Ok(()),
        _ => Err(Closing),
    };
    match op {
        Op::Carve(id, n) | Op::Spend(id, n) | Op::Reserve(id, n) => {
            open(id)?;
            if n > account(id)?.free {
                return Err(Exhausted);
            }
        }
        Op::Commit(id) | Op::Abort(id) => {
            let t = s.tickets.get(id).ok_or(NoTicket)?;
            if t.decision != Decision::Reserved {
                return Err(Settled);
            }
            if matches!(op, Op::Commit(_)) {
                open(t.owner)?;
            }
        }
        Op::Cancel(ROOT) => return Err(Denied),
        Op::Cancel(id) | Op::Create(id, _) => open(id)?,
        Op::Drain(id) | Op::Finalize(id) | Op::Close(id) => match (op, account(id)?.phase) {
            (Op::Drain(_), Phase::Closing) | (Op::Close(_), Phase::Finalizing) => {}
            (Op::Finalize(_), Phase::Draining) => {
                if s.accounts
                    .iter()
                    .any(|a| a.parent == Some(id) && a.phase != Phase::Closed)
                    || s.tickets
                        .iter()
                        .any(|t| t.owner == id && t.decision == Decision::Reserved)
                {
                    return Err(Busy);
                }
            }
            _ => return Err(WrongPhase),
        },
        Op::Read(h)
        | Op::Write(h, _)
        | Op::Duplicate(h, _)
        | Op::Transfer(h, _)
        | Op::Release(h)
        | Op::Revoke(h) => {
            let src = s
                .entries
                .get(&h.slot)
                .filter(|e| e.generation == h.generation)
                .ok_or(Stale)?;
            // Release remains legal after whole-object or home revocation.
            let (bit, cleanup) = match op {
                Op::Read(_) => (1, true),
                Op::Write(..) => (2, true),
                Op::Duplicate(..) => (4, false),
                Op::Revoke(_) => (8, true),
                Op::Transfer(..) => (16, false),
                _ => return Ok(()),
            };
            let obj = s.objects.get(src.object).ok_or(Stale)?;
            if obj.revoked {
                return Err(Revoked);
            }
            for id in [src.owner, obj.home] {
                let phase = account(id)?.phase;
                if phase != Phase::Open && !(cleanup && phase == Phase::Draining) {
                    return Err(Closing);
                }
            }
            if src.rights.bits() & bit == 0 {
                return Err(Denied);
            }
            if let Op::Transfer(_, dest) = op {
                open(dest)?;
            }
        }
    }
    Ok(())
}

// Walk the parent chain independently of the model's topological propagation.
fn next_phase(s: &State, id: usize, op: Op) -> Result<Phase, Fault> {
    let old = s.accounts.get(id).ok_or(Fault::Ownership)?.phase;
    match op {
        Op::Cancel(root) if old == Phase::Open => {
            let mut cursor = id;
            while cursor > root {
                let parent = s
                    .accounts
                    .get(cursor)
                    .and_then(|a| a.parent)
                    .filter(|&p| p < cursor)
                    .ok_or(Fault::Ownership)?;
                cursor = parent;
            }
            if cursor == root {
                return Ok(Phase::Closing);
            }
        }
        Op::Drain(target) if id == target => return Ok(Phase::Draining),
        Op::Finalize(target) if id == target => return Ok(Phase::Finalizing),
        Op::Close(target) if id == target => return Ok(Phase::Closed),
        _ => {}
    }
    Ok(old)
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
    match (admission(before, op), reply) {
        (Err(expected), Err(actual)) if actual == expected => {}
        (_, Err(_)) => return Err(Fault::UnexpectedReply),
        (Err(why), Ok(_)) => {
            return Err(match why {
                Refusal::Busy => Fault::Quiescence,
                Refusal::NoTicket | Refusal::Settled => Fault::Settlement,
                Refusal::WrongPhase | Refusal::Closing => Fault::Phase,
                Refusal::Exhausted => Fault::Budget,
                _ => Fault::Authority,
            });
        }
        (Ok(()), Ok(value)) => check_access(before, op, value, after)?,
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
    for (i, previous) in before.tickets.iter().enumerate() {
        let t = after.tickets.get(i).ok_or(Fault::Settlement)?;
        let expected = match op {
            Op::Commit(n) if n == i && reply.is_ok() => Decision::Committed,
            Op::Abort(n) if n == i && reply.is_ok() => Decision::Aborted,
            _ => previous.decision,
        };
        if previous.owner != t.owner
            || previous.amount != t.amount
            || t.decision != expected
            || (previous.decision != Decision::Reserved && previous != t)
        {
            return Err(Fault::Settlement);
        }
    }
    let new_ticket = matches!(op, Op::Reserve(..)) && reply.is_ok();
    if after.tickets.len() != before.tickets.len() + usize::from(new_ticket) {
        return Err(Fault::Settlement);
    }
    if let (Op::Reserve(owner, amount), Ok(Reply::Permit(id))) = (op, reply) {
        let t = after.tickets.last().ok_or(Fault::Settlement)?;
        if id != before.tickets.len()
            || (t.owner, t.amount, t.decision) != (owner, amount, Decision::Reserved)
        {
            return Err(Fault::Settlement);
        }
    }
    let new_child = matches!(op, Op::Carve(..)) && reply.is_ok();
    if after.accounts.len() != before.accounts.len() + usize::from(new_child) {
        return Err(Fault::Ownership);
    }
    if let (Op::Carve(parent, grant), Ok(result)) = (op, reply) {
        let child = after.accounts.last().ok_or(Fault::Ownership)?;
        if result != Reply::Child(before.accounts.len())
            || child.parent != Some(parent)
            || child.phase != Phase::Open
            || (child.free, child.grant) != (grant, grant)
        {
            return Err(Fault::Ownership);
        }
    }
    for (id, a) in after.accounts.iter().enumerate() {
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
                || a.escrow != 0
                || children.clone().next().is_some()
                || outstanding.clone().next().is_some()
                || after.entries.values().any(|h| h.owner == id)
                || after.objects.iter().any(|o| o.home == id && !o.revoked))
        {
            return Err(Fault::Quiescence);
        }
        if let Some(old) = before.accounts.get(id) {
            if old.parent != a.parent || old.grant != a.grant {
                return Err(Fault::Ownership);
            }
            if old.phase == Phase::Closed && old != a {
                return Err(Fault::Quiescence);
            }
            if reply.is_ok() && a.phase != next_phase(before, id, op)? {
                return Err(Fault::Phase);
            }
        }
        if a.phase != Phase::Closed {
            // Reconstruct both sides in wider arithmetic, including zero-cost tickets.
            let held: u128 = outstanding.map(|t| u128::from(t.amount)).sum();
            let carved: u128 = children.map(|c| u128::from(c.grant)).sum();
            if held != u128::from(a.escrow)
                || held + carved + u128::from(a.free) + u128::from(a.spent) != u128::from(a.grant)
            {
                return Err(Fault::Budget);
            }
        }
    }
    // Entry custody changes on transfer. Object homes never change implicitly.
    if after.objects.len()
        != before.objects.len() + usize::from(matches!(op, Op::Create(..)) && reply.is_ok())
    {
        return Err(Fault::Ownership);
    }
    for (id, object) in after.objects.iter().enumerate() {
        if object.home >= after.accounts.len()
            || before
                .objects
                .get(id)
                .is_some_and(|old| old.home != object.home)
        {
            return Err(Fault::Ownership);
        }
        if let Some(old) = before.objects.get(id) {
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
    // Conservation alone misses charging the wrong payer or treating a refund
    // as spend. Reconstruct the allowed spend delta, independently of free cost.
    for (i, old) in before.accounts.iter().enumerate() {
        let delta = match (op, reply) {
            (Op::Spend(id, n), Ok(_)) if id == i => n,
            (Op::Commit(id), Ok(_)) if before.tickets[id].owner == i => before.tickets[id].amount,
            (Op::Close(id), Ok(_)) if before.accounts.get(id).and_then(|a| a.parent) == Some(i) => {
                before.accounts[id].spent
            }
            _ => 0,
        };
        if old.spent.checked_add(delta) != Some(after.accounts[i].spent) {
            return Err(Fault::Budget);
        }
    }
    Ok(())
}

fn check_access(before: &State, op: Op, reply: Reply, after: &State) -> Result<(), Fault> {
    match (op, reply) {
        (Op::Carve(..), Reply::Child(_))
        | (Op::Reserve(..), Reply::Permit(_))
        | (Op::Create(..) | Op::Duplicate(..) | Op::Transfer(..), Reply::Handle(_))
        | (Op::Read(_), Reply::Value(_))
        | (
            Op::Release(_)
            | Op::Write(..)
            | Op::Revoke(_)
            | Op::Commit(_)
            | Op::Abort(_)
            | Op::Spend(..)
            | Op::Cancel(_)
            | Op::Drain(_)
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
            || entry.rights.bits() != 31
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
