//! Observational checks. Never call a model transition to compute an expectation.
use fos_reference::{Decision, Op, Phase, Refusal, Reply, State};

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

pub fn check(
    before: &State,
    op: Op,
    reply: Result<Reply, Refusal>,
    after: &State,
) -> Result<(), Fault> {
    if reply.is_err() && before != after {
        return Err(Fault::RefusalMutated);
    }
    if let Ok(value) = reply {
        check_access(before, op, value, after)?;
        if let Op::Commit(id) | Op::Abort(id) = op {
            let t = before.tickets.get(id).ok_or(Fault::Settlement)?;
            if t.decision != Decision::Reserved
                || (matches!(op, Op::Commit(_))
                    && before.accounts.get(t.owner).map(|a| a.phase) != Some(Phase::Open))
            {
                return Err(Fault::Settlement);
            }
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
            if old.phase != a.phase
                && !matches!(
                    (old.phase, a.phase, op),
                    (Phase::Open, Phase::Closing, Op::Cancel(_))
                        | (Phase::Closing, Phase::Draining, Op::Drain(_))
                        | (Phase::Draining, Phase::Finalizing, Op::Finalize(_))
                        | (Phase::Finalizing, Phase::Closed, Op::Close(_))
                )
            {
                return Err(Fault::Phase);
            }
            if old.phase == Phase::Closed && old != a {
                return Err(Fault::Quiescence);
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
    if let Op::Release(h) = op {
        // Releasing a revoked entry is legal, releasing a stale generation isn't.
        if before.entries.get(&h.slot).map(|e| e.generation) != Some(h.generation) {
            return Err(Fault::Authority);
        }
        if reply != Reply::Done {
            return Err(Fault::UnexpectedReply);
        }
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
    let (h, bit) = match op {
        Op::Read(h) => (h, 1),
        Op::Write(h, _) => (h, 2),
        Op::Duplicate(h, _) => (h, 4),
        Op::Revoke(h) => (h, 8),
        Op::Transfer(h, _) => (h, 16),
        _ => return Ok(()),
    };
    let src = before.entries.get(&h.slot).ok_or(Fault::Authority)?;
    let object = before.objects.get(src.object).ok_or(Fault::Authority)?;
    let cleanup = matches!(op, Op::Read(_) | Op::Write(..) | Op::Revoke(_));
    if h.generation != src.generation
        || src.rights.bits() & bit == 0
        || object.revoked
        || [src.owner, object.home].iter().any(|&id| {
            before
                .accounts
                .get(id)
                .is_none_or(|a| a.phase != Phase::Open && !(cleanup && a.phase == Phase::Draining))
        })
    {
        return Err(Fault::Authority);
    }
    match op {
        Op::Read(_) if reply != Reply::Value(object.value) => return Err(Fault::UnexpectedReply),
        Op::Write(..) | Op::Revoke(_) if reply != Reply::Done => {
            return Err(Fault::UnexpectedReply);
        }
        _ => {}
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
