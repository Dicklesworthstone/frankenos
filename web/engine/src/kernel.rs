//! The kernel's region and object code, in lockstep with the reference model.
use crate::json::JsonValue;
use crate::{Reply, list, n, name, num, obj, s};
use fos_lab::oracle;
use fos_reference::{Decision, Entry, Handle, Op, Phase, Refusal, Reply as Done, Rights, State};
use fos_refine::{DifferentialPair, objects_v1_schedule};
use std::collections::BTreeMap;

fn arg(items: &[JsonValue], i: usize) -> Result<u64, String> {
    items
        .get(i)
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| format!("operand {i} is missing"))
}

fn parse(item: &JsonValue) -> Result<Op, String> {
    let items = item.as_array().ok_or("an operation is a list")?;
    let verb = items
        .first()
        .and_then(JsonValue::as_str)
        .ok_or("an operation starts with a name")?;
    let at = |i: usize| arg(items, i);
    let id = |i: usize| {
        arg(items, i)
            .and_then(|v| usize::try_from(v).map_err(|_| format!("operand {i} is out of range")))
    };
    let handle = || -> Result<Handle, String> {
        Ok(Handle {
            slot: id(1)?,
            generation: at(2)?,
        })
    };
    Ok(match verb {
        "carve" => Op::Carve(id(1)?, at(2)?),
        "spend" => Op::Spend(id(1)?, at(2)?),
        "reserve" => Op::Reserve(id(1)?, at(2)?),
        "commit" => Op::Commit(id(1)?),
        "abort" => Op::Abort(id(1)?),
        "create" => Op::Create(id(1)?, at(2)?),
        "duplicate" => Op::Duplicate(handle()?, Rights::READ),
        "transfer" => Op::Transfer(handle()?, id(3)?),
        "read" => Op::Read(handle()?),
        "write" => Op::Write(handle()?, at(3)?),
        "revoke" => Op::Revoke(handle()?),
        "release" => Op::Release(handle()?),
        "cancel" => Op::Cancel(id(1)?),
        "drain" => Op::Drain(id(1)?),
        "finalize" => Op::Finalize(id(1)?),
        "close" => Op::Close(id(1)?),
        other => return Err(format!("unknown operation {other}")),
    })
}

fn phase(p: Phase) -> u64 {
    match p {
        Phase::Open => 0,
        Phase::Closing => 1,
        Phase::Draining => 2,
        Phase::Finalizing => 3,
        Phase::Closed => 4,
    }
}

fn decision(d: Decision) -> u64 {
    match d {
        Decision::Reserved => 0,
        Decision::Committed => 1,
        _ => 2,
    }
}

fn rows<T>(items: impl IntoIterator<Item = T>, row: impl Fn(T) -> Vec<JsonValue>) -> JsonValue {
    JsonValue::Array(
        items
            .into_iter()
            .map(|item| JsonValue::Array(row(item)))
            .collect(),
    )
}

fn state(st: &State) -> JsonValue {
    // [parent or -1, phase, grant, free, spent, held]
    let regions = rows(&st.accounts, |a| {
        vec![
            a.parent.map_or(JsonValue::Int(-1), |p| n(p as u64)),
            n(phase(a.phase)),
            n(a.grant.cost),
            n(a.free),
            n(a.spent),
            n(a.escrow),
        ]
    });
    // [region, amount, 0 held | 1 committed | 2 aborted]
    let tickets = rows(&st.tickets, |t| {
        vec![n(t.owner as u64), n(t.amount), n(decision(t.decision))]
    });
    // [slot, generation, region, object, rights]
    let handles = rows(&st.entries, |(slot, e)| {
        vec![
            n(*slot as u64),
            n(e.generation),
            n(e.owner as u64),
            n(e.object as u64),
            n(u64::from(e.rights.bits())),
        ]
    });
    // [region, value, revoked]
    let objects = rows(&st.objects, |o| {
        vec![n(o.home as u64), n(o.value), JsonValue::Bool(o.revoked)]
    });
    obj(vec![
        ("regions", regions),
        ("tickets", tickets),
        ("handles", handles),
        ("objects", objects),
    ])
}

/// Runs a list of operations through the kernel code and the model. Returns the state after each
/// one from `from` onward. A disagreement between the two is an error.
pub fn script(req: &JsonValue) -> Reply {
    let mut pair = DifferentialPair::new_cost(num(req, "grant")?, 4096)?;
    let from =
        usize::try_from(num(req, "from").unwrap_or(0)).map_err(|_| "from is out of range")?;
    let mut steps = Vec::new();
    for (i, item) in list(req, "ops")?.iter().enumerate() {
        let result = pair
            .step_checked(0, i, parse(item)?, false)
            .map_err(|d| format!("kernel and model disagree at step {i}: {}", d.detail))?;
        if i < from {
            continue;
        }
        let mut out = vec![("state", state(pair.reference.state()))];
        match result {
            Err(refusal) => out.push(("refused", s(name(&refusal)))),
            Ok(Done::Child(id)) => out.push(("region", n(id as u64))),
            Ok(Done::Permit(id)) => out.push(("ticket", n(id as u64))),
            Ok(Done::Handle(h)) => out.push((
                "handle",
                JsonValue::Array(vec![n(h.slot as u64), n(h.generation)]),
            )),
            Ok(Done::Value(v)) => out.push(("value", n(v))),
            Ok(_) => {}
        }
        steps.push(obj(out));
    }
    Ok(vec![("steps", JsonValue::Array(steps))])
}

/// Seeded schedules of 64 operations: every reply and every state compared, every step checked.
pub fn campaign(req: &JsonValue) -> Reply {
    let (first, count) = (num(req, "first")?, num(req, "count")?);
    let end = first
        .checked_add(count)
        .ok_or_else(|| "seed range overflows u64".to_owned())?;
    let page = u32::try_from(num(req, "page")?).map_err(|_| "page size is out of range")?;
    let mut accepted = 0u64;
    let mut refused = BTreeMap::<String, u64>::new();
    for seed in first..end {
        let mut pair = DifferentialPair::new_cost(64, page)?;
        for (i, op) in objects_v1_schedule(seed).into_iter().enumerate() {
            match pair.step_checked(seed, i, op, false) {
                Ok(Ok(_)) => accepted += 1,
                Ok(Err(r)) => *refused.entry(name(&r)).or_default() += 1,
                Err(d) => return Err(format!("seed {seed}, step {i}: {}", d.detail)),
            }
        }
    }
    let refused = refused.into_iter().map(|(k, v)| (k, n(v))).collect();
    Ok(vec![
        ("accepted", n(accepted)),
        ("refused", JsonValue::Object(refused)),
    ])
}

type Observed = (State, Op, Result<Done, Refusal>, State);

fn last_step(ops: &[Op]) -> Result<Observed, String> {
    let mut pair = DifferentialPair::new_cost(64, 4096)?;
    let mut last = None;
    for (i, op) in ops.iter().enumerate() {
        let before = pair.reference.state().clone();
        let reply = pair.step_checked(0, i, *op, false).map_err(|d| d.detail)?;
        last = Some((before, *op, reply, pair.reference.state().clone()));
    }
    last.ok_or_else(|| "no operations".to_owned())
}

/// A kind of damage: its name, the steps before it, and what it does to the state after them.
type Defect<'a> = (&'a str, &'a [Op], fn(&mut State));

/// Damages the state after a correct step, one way at a time, and asks the checker about each.
pub fn defects() -> Reply {
    let first = Handle {
        slot: 0,
        generation: 1,
    };
    let stop = [
        Op::Carve(0, 12),
        Op::Create(1, 7),
        Op::Spend(1, 3),
        Op::Cancel(1),
        Op::Drain(1),
        Op::Finalize(1),
        Op::Close(1),
    ];
    let hold = [Op::Carve(0, 12), Op::Reserve(1, 4), Op::Commit(0)];
    let give = [
        Op::Carve(0, 12),
        Op::Create(1, 7),
        Op::Duplicate(first, Rights::READ),
    ];
    let over = [Op::Carve(0, 12), Op::Spend(1, 99)];
    let cases: [Defect; 5] = [
        ("refund", &stop, |st| st.accounts[0].free += 1),
        ("orphan", &stop, |st| {
            let left = Entry {
                owner: 1,
                object: 0,
                generation: 1,
                rights: Rights::ALL,
            };
            st.entries.insert(0, left);
        }),
        ("permit", &hold, |st| {
            st.tickets[0].decision = Decision::Reserved;
        }),
        ("rights", &give, |st| {
            if let Some(entry) = st.entries.get_mut(&1) {
                entry.rights = Rights::ALL;
            }
        }),
        ("mutate", &over, |st| st.accounts[1].free -= 1),
    ];
    let mut out = Vec::new();
    for (id, ops, damage) in cases {
        let (before, op, reply, after) = last_step(ops)?;
        let clean = oracle::check(&before, op, reply, &after).is_ok();
        let mut broken = after;
        damage(&mut broken);
        let fault = oracle::check(&before, op, reply, &broken).err();
        out.push(obj(vec![
            ("id", s(id)),
            ("clean", JsonValue::Bool(clean)),
            ("fault", fault.map_or(JsonValue::Null, |f| s(name(&f)))),
        ]));
    }
    Ok(vec![("cases", JsonValue::Array(out))])
}
