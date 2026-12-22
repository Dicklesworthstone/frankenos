//! `NUC.02` step commands (`fos-yvfi6`): each prints `{"check":..,"steps":[[step,observed],..]}`
//! and judges nothing. `scripts/test_nuc02_e2e.py` compares the steps with tables written from
//! the funding rules, so a wrong refusal or balance shows as the first differing step.

use std::fmt::Write as _;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{HandleValue, RegionId, RegionPhase};
use fos_nucleus_region::{
    Budget, ROOT_REGION, RegionError, RegionOp, RegionReply, RegionRuntime, TicketId, Traffic,
};

pub(crate) struct Steps {
    check: &'static str,
    steps: Vec<(String, String)>,
}

impl Steps {
    pub(crate) fn note(&mut self, step: &str, observed: impl core::fmt::Debug) {
        self.text(step, format!("{observed:?}"));
    }

    pub(crate) fn text(&mut self, step: &str, observed: String) {
        self.steps.push((step.into(), observed));
    }

    fn print(&self) {
        let mut out = format!("{{\"check\":{:?},\"steps\":[", self.check);
        for (i, (step, observed)) in self.steps.iter().enumerate() {
            let sep = if i == 0 { "" } else { "," };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "{sep}[{step:?},{observed:?}]");
        }
        out.push_str("]}");
        println!("{out}");
    }
}

/// Runs a step command. An error ends the trace with an `aborted` step, so the script
/// still sees how far the run got.
pub(crate) fn run_steps(
    check: &'static str,
    body: impl FnOnce(&mut Steps) -> Result<(), String>,
) -> Result<(), String> {
    let mut steps = Steps {
        check,
        steps: Vec::new(),
    };
    if let Err(error) = body(&mut steps) {
        steps.text("aborted", error);
    }
    steps.print();
    Ok(())
}

fn traffic(io_bytes: u64, io_ops: u64) -> Traffic {
    Traffic {
        io_bytes,
        io_ops,
        network_bytes: 0,
        audit_bytes: 0,
    }
}

fn grant(cost: u64, cpu: u64, memory_guarantee: u64) -> Budget {
    Budget {
        cost,
        cpu,
        traffic: traffic(10, 1),
        memory_guarantee,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    }
}

fn balances(rt: &RegionRuntime, id: RegionId) -> String {
    let Some(a) = rt.accounts().get(id) else {
        return "missing".into();
    };
    format!(
        "{:?} free={} cpu={} reserve={} mem={} io={}/{}",
        a.phase,
        a.free,
        a.cpu_free,
        a.cpu_protected
            .map_or_else(|| "none".into(), |r| r.to_string()),
        a.memory_unassigned,
        a.traffic_free.io_bytes,
        a.traffic_free.io_ops
    )
}

fn child(reply: &Result<RegionReply, RegionError>) -> Result<RegionId, String> {
    match reply {
        Ok(RegionReply::Child(id)) => Ok(*id),
        other => Err(format!("expected a child, got {other:?}")),
    }
}

/// `fos-7t7q`: close reserve before publication, refusal without a child or moved
/// grant, no child from a closing parent, and a child counted until it is closed.
fn close_reserve(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let root = Budget {
        cost: 12,
        cpu: 6,
        traffic: traffic(100, 10),
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(
        root,
        true,
        fos_frame_sync::PAGE_SIZE as u32,
        &mut b,
    )
    .map_err(|e| format!("{e:?}"))?;
    s.text("root", balances(&rt, ROOT_REGION));
    let reply = rt.step(RegionOp::CarveBudget(ROOT_REGION, grant(6, 5, 2)), &mut b);
    let p = child(&reply);
    s.note("carve p", reply);
    let p = p?;
    s.text("root after p", balances(&rt, ROOT_REGION));
    s.text("p", balances(&rt, p));
    let reply = rt.step(RegionOp::CarveBudget(p, grant(1, 4, 0)), &mut b);
    let c = child(&reply);
    s.note("carve c", reply);
    let c = c?;
    s.text("p after c", balances(&rt, p));
    s.text("c", balances(&rt, c));

    let tree = rt.accounts().to_vec();
    let mut no_traffic = grant(1, 0, 0);
    no_traffic.traffic = Traffic::ZERO;
    for (step, op) in [
        (
            "carve cpu 1 from p",
            RegionOp::CarveBudget(p, grant(1, 1, 0)),
        ),
        ("carve cpu 0 from p", RegionOp::CarveBudget(p, no_traffic)),
        (
            "carve guarantee 1 from p",
            RegionOp::CarveBudget(
                p,
                Budget {
                    memory_guarantee: 1,
                    ..no_traffic
                },
            ),
        ),
        (
            "carve with grace from p",
            RegionOp::CarveWithGrace(p, no_traffic, 0),
        ),
        ("carve cost 1 from p", RegionOp::Carve(p, 1)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.note("tree unchanged", rt.accounts() == &tree[..]);

    s.note("cancel p", rt.step(RegionOp::Cancel(p), &mut b));
    let closing = rt.accounts().to_vec();
    s.note(
        "carve from closing c",
        rt.step(RegionOp::CarveBudget(c, grant(1, 1, 0)), &mut b),
    );
    s.note(
        "carve from closing p",
        rt.step(RegionOp::CarveBudget(p, grant(1, 1, 0)), &mut b),
    );
    s.note(
        "tree unchanged while closing",
        rt.accounts() == &closing[..],
    );

    for (step, op) in [
        ("drain p", RegionOp::Drain(p)),
        ("finalize p, c open", RegionOp::Finalize(p)),
        ("drain c", RegionOp::Drain(c)),
        ("finalize p, c draining", RegionOp::Finalize(p)),
        ("finalize c", RegionOp::Finalize(c)),
        ("finalize p, c finalizing", RegionOp::Finalize(p)),
        ("close c", RegionOp::Close(c)),
        ("finalize p", RegionOp::Finalize(p)),
        ("close p", RegionOp::Close(p)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("root after close", balances(&rt, ROOT_REGION));
    s.text("p closed", balances(&rt, p));
    s.text("c closed", balances(&rt, c));
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

fn terms(rt: &RegionRuntime, id: RegionId) -> String {
    let carved: u64 = rt
        .accounts()
        .iter()
        .filter(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
        .map(|c| c.grant.cost)
        .sum();
    let Some(a) = rt.accounts().get(id) else {
        return "missing".into();
    };
    format!(
        "free={} escrow={} spent={} carved={carved}",
        a.free, a.escrow, a.spent
    )
}

fn ticket(reply: &Result<RegionReply, RegionError>) -> Result<TicketId, String> {
    match reply {
        Ok(RegionReply::Permit(t)) => Ok(*t),
        other => Err(format!("expected a permit, got {other:?}")),
    }
}

/// `fos-u2qg`: carved, reserved, free and spent after every action; refusals,
/// one settlement per ticket, exact exhaustion, and cancel after a partial spend.
fn carve_spend(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, fos_frame_sync::PAGE_SIZE as u32, &mut b)
        .map_err(|e| format!("{e:?}"))?;
    s.text("root", terms(&rt, ROOT_REGION));
    let reply = rt.step(RegionOp::Carve(ROOT_REGION, 5), &mut b);
    let c = child(&reply);
    s.note("carve 5 of 12", reply);
    let c = c?;
    s.text("root after carve", terms(&rt, ROOT_REGION));
    s.note("carve 8", rt.step(RegionOp::Carve(ROOT_REGION, 8), &mut b));
    s.text("root after refusal", terms(&rt, ROOT_REGION));
    let reply = rt.step(RegionOp::Carve(c, 2), &mut b);
    let g = child(&reply);
    s.note("carve 2 from c", reply);
    let g = g?;
    s.text("c", terms(&rt, c));
    s.text("g", terms(&rt, g));

    let reply = rt.step(RegionOp::Reserve(c, 2), &mut b);
    let t0 = ticket(&reply);
    s.note("reserve 2", reply);
    let t0 = t0?;
    s.text("c reserved", terms(&rt, c));
    s.note("reserve 2 more", rt.step(RegionOp::Reserve(c, 2), &mut b));
    s.text("c after refusal", terms(&rt, c));
    s.note("abort", rt.step(RegionOp::Abort(t0), &mut b));
    s.text("c aborted", terms(&rt, c));
    s.note("abort again", rt.step(RegionOp::Abort(t0), &mut b));
    s.note("commit aborted", rt.step(RegionOp::Commit(t0), &mut b));
    s.text("c after duplicates", terms(&rt, c));
    let t1 = ticket(&rt.step(RegionOp::Reserve(c, 1), &mut b))?;
    s.note("commit", rt.step(RegionOp::Commit(t1), &mut b));
    s.text("c committed", terms(&rt, c));
    s.note("commit again", rt.step(RegionOp::Commit(t1), &mut b));
    s.note("abort committed", rt.step(RegionOp::Abort(t1), &mut b));
    s.text("c after duplicates 2", terms(&rt, c));

    s.note("spend 1", rt.step(RegionOp::Spend(c, 1), &mut b));
    s.note("spend 2 of 1", rt.step(RegionOp::Spend(c, 2), &mut b));
    s.note("spend last 1", rt.step(RegionOp::Spend(c, 1), &mut b));
    s.text("c exhausted", terms(&rt, c));
    s.note(
        "spend past exhaustion",
        rt.step(RegionOp::Spend(c, 1), &mut b),
    );

    let t2 = ticket(&rt.step(RegionOp::Reserve(g, 1), &mut b))?;
    s.note("spend g 1", rt.step(RegionOp::Spend(g, 1), &mut b));
    s.text("g partly spent", terms(&rt, g));
    s.note("cancel c", rt.step(RegionOp::Cancel(c), &mut b));
    s.note(
        "g first cancel",
        rt.accounts().get(g).and_then(|a| a.first_cancel),
    );
    for (step, op) in [
        ("drain g", RegionOp::Drain(g)),
        ("finalize g, ticket live", RegionOp::Finalize(g)),
        ("abort g ticket", RegionOp::Abort(t2)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("g after abort", terms(&rt, g));
    for (step, op) in [
        ("finalize g", RegionOp::Finalize(g)),
        ("close g", RegionOp::Close(g)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("c after g closed", terms(&rt, c));
    for (step, op) in [
        ("drain c", RegionOp::Drain(c)),
        ("finalize c", RegionOp::Finalize(c)),
        ("close c", RegionOp::Close(c)),
        ("abort g ticket again", RegionOp::Abort(t2)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("root after close", terms(&rt, ROOT_REGION));
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

fn closing(rt: &RegionRuntime, id: RegionId) -> String {
    let Some(a) = rt.accounts().get(id) else {
        return "missing".into();
    };
    format!(
        "{:?} {:?} free={} escrow={} cpu={} reserve={} grace={} cpu_spent={}",
        a.phase,
        a.cleanup,
        a.free,
        a.escrow,
        a.cpu_free,
        a.cpu_protected
            .map_or_else(|| "none".into(), |r| r.to_string()),
        a.cpu_grace.map_or_else(|| "none".into(), |r| r.to_string()),
        a.cpu_spent
    )
}

/// `fos-8s40`: cooperative close with a live ticket and a held guest. Cleanup read,
/// write and revoke work in Draining while admission stays fenced; the ticket holds
/// cleanup until it is aborted during drain; the guest holds finalization until it
/// leaves; protected funds pay the cleanup; every hold settles once.
fn held_guest_close(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let root = Budget {
        cost: 20,
        cpu: 12,
        traffic: traffic(100, 10),
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(
        root,
        true,
        fos_frame_sync::PAGE_SIZE as u32,
        &mut b,
    )
    .map_err(|e| format!("{e:?}"))?;
    let grant = Budget {
        cost: 8,
        cpu: 8,
        traffic: traffic(10, 1),
        memory_guarantee: 2,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let reply = rt.step(RegionOp::CarveWithGrace(ROOT_REGION, grant, 2), &mut b);
    let c = child(&reply);
    s.note("carve c with grace 2", reply);
    let c = c?;
    s.text("c", closing(&rt, c));
    let reply = rt.step(RegionOp::Create(c, 41), &mut b);
    let h = match &reply {
        Ok(RegionReply::Handle(h)) => Ok(*h),
        other => Err(format!("expected a handle, got {other:?}")),
    };
    s.note("create in c", reply);
    let h = h?;
    let t = ticket(&rt.step(RegionOp::Reserve(c, 1), &mut b))?;
    let reply = rt.step(
        RegionOp::EnterGuest {
            home: ROOT_REGION,
            region: c,
        },
        &mut b,
    );
    let g = match &reply {
        Ok(RegionReply::Entered(g)) => Ok(*g),
        other => Err(format!("expected a guest, got {other:?}")),
    };
    s.note("enter guest", reply);
    let g = g?;
    s.text("c with object, ticket and guest", closing(&rt, c));
    for (step, op) in [
        ("cancel c", RegionOp::Cancel(c)),
        ("drain without deadline", RegionOp::Drain(c)),
        ("drain until 50", RegionOp::DrainUntil(c, 50)),
        ("carve from draining c", RegionOp::Carve(c, 1)),
        ("cleanup read", RegionOp::Read(h)),
        ("cleanup write", RegionOp::Write(h, 42)),
        ("cleanup read again", RegionOp::Read(h)),
        ("reserve in draining c", RegionOp::Reserve(c, 1)),
        ("commit in draining c", RegionOp::Commit(t)),
        ("spend cleanup 1", RegionOp::SpendCleanup(c, 1)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("c draining", closing(&rt, c));
    for (step, op) in [
        ("finalize, cleanup pending", RegionOp::Finalize(c)),
        ("finish cleanup, ticket live", RegionOp::FinishCleanup(c)),
        ("cleanup revoke", RegionOp::Revoke(h)),
        ("read revoked", RegionOp::Read(h)),
        ("abort during drain", RegionOp::Abort(t)),
        ("finish cleanup", RegionOp::FinishCleanup(c)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("c cleanup finished", closing(&rt, c));
    for (step, op) in [
        ("finalize, guest held", RegionOp::Finalize(c)),
        ("leave guest", RegionOp::LeaveGuest(g)),
        ("finalize", RegionOp::Finalize(c)),
        ("abort again", RegionOp::Abort(t)),
        ("close", RegionOp::Close(c)),
        ("read after close", RegionOp::Read(h)),
        ("carve from closed c", RegionOp::Carve(c, 1)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("c closed", closing(&rt, c));
    s.text("root", closing(&rt, ROOT_REGION));
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

fn handle(reply: &Result<RegionReply, RegionError>) -> Result<HandleValue, String> {
    match reply {
        Ok(RegionReply::Handle(h)) => Ok(*h),
        other => Err(format!("expected a handle, got {other:?}")),
    }
}

/// `fos-5f7m`: a ticket left live at member exit is reported as a leak in the reply,
/// the census and the tombstone; an object homed in the closing region is revoked for
/// its other holder. After the close, stale handles, late admissions, double
/// settlement and a transfer into the closed region are refused with no accounting
/// change, and the transfer's source keeps its handle.
fn resurrection(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(30, fos_frame_sync::PAGE_SIZE as u32, &mut b)
        .map_err(|e| format!("{e:?}"))?;
    let a = child(&rt.step(RegionOp::Carve(ROOT_REGION, 6), &mut b))?;
    let t = ticket(&rt.step(RegionOp::Reserve(a, 2), &mut b))?;
    let h = handle(&rt.step(RegionOp::Create(a, 5), &mut b))?;
    let x = handle(&rt.step(RegionOp::Create(a, 7), &mut b))?;
    let reply = rt.step(RegionOp::Transfer(x, ROOT_REGION), &mut b);
    let held = handle(&reply);
    s.note("transfer a's object to root", reply);
    let held = held?;
    s.note(
        "root reads a's object",
        rt.step(RegionOp::Read(held), &mut b),
    );
    let root_obj = handle(&rt.step(RegionOp::Create(ROOT_REGION, 9), &mut b))?;
    s.note("census before close", rt.census());
    for (step, op) in [
        ("cancel a", RegionOp::Cancel(a)),
        ("drain a until 10", RegionOp::DrainUntil(a, 10)),
        ("finish cleanup, ticket live", RegionOp::FinishCleanup(a)),
        ("member exits with the ticket live", RegionOp::ExitMember(a)),
        ("finalize a", RegionOp::Finalize(a)),
        ("close a", RegionOp::Close(a)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    let tomb = rt.accounts().get(a).and_then(|acc| acc.tombstone);
    s.note("tombstone outcome", tomb.map(|t| t.outcome));
    s.note("tombstone leaks", tomb.map(|t| t.leaked_obligations));
    s.note("tombstone cost spent", tomb.map(|t| t.final_cost_spent));
    s.note("census after close", rt.census());
    s.note(
        "root reads a's revoked object",
        rt.step(RegionOp::Read(held), &mut b),
    );

    let tree = rt.accounts().to_vec();
    let census = rt.census();
    for (step, op) in [
        ("read stale handle", RegionOp::Read(h)),
        ("write stale handle", RegionOp::Write(h, 1)),
        ("abort settled ticket", RegionOp::Abort(t)),
        ("commit settled ticket", RegionOp::Commit(t)),
        ("carve from closed a", RegionOp::Carve(a, 1)),
        ("reserve in closed a", RegionOp::Reserve(a, 1)),
        ("spend in closed a", RegionOp::Spend(a, 1)),
        ("create in closed a", RegionOp::Create(a, 3)),
        (
            "guest into closed a",
            RegionOp::EnterGuest {
                home: ROOT_REGION,
                region: a,
            },
        ),
        ("cancel closed a", RegionOp::Cancel(a)),
        ("drain closed a", RegionOp::Drain(a)),
        ("close closed a", RegionOp::Close(a)),
        ("transfer into closed a", RegionOp::Transfer(root_obj, a)),
        ("source keeps its handle", RegionOp::Read(root_obj)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.note("tree unchanged", rt.accounts() == &tree[..]);
    s.note("census unchanged", rt.census() == census);
    s.text("root", terms(&rt, ROOT_REGION));
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

fn funded_root(b: &mut AllocBudget) -> Result<RegionRuntime, String> {
    let root = Budget {
        cost: 30,
        cpu: 30,
        traffic: traffic(100, 10),
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    RegionRuntime::with_budget(root, true, fos_frame_sync::PAGE_SIZE as u32, b)
        .map_err(|e| format!("{e:?}"))
}

fn guest(reply: &Result<RegionReply, RegionError>) -> Result<fos_nucleus_region::GuestId, String> {
    match reply {
        Ok(RegionReply::Entered(g)) => Ok(*g),
        other => Err(format!("expected a guest, got {other:?}")),
    }
}

/// `fos-we21`: home membership, guest presence and obligation custody stay separate.
/// A member visiting elsewhere cannot spend at home; a nested guest needs the outer
/// region as parent; closing a region refuses new guests but keeps every existing
/// guest's way out, each guest leaves exactly once, and members of unrelated regions
/// keep their homes.
fn guest_transitions(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let mut rt = funded_root(&mut b)?;
    let mut carve = |parent, cost, cpu| {
        child(&rt.step(RegionOp::CarveBudget(parent, grant(cost, cpu, 0)), &mut b))
    };
    let a = carve(ROOT_REGION, 4, 6)?;
    let r = carve(ROOT_REGION, 8, 12)?;
    let c = carve(r, 4, 6)?;
    let u = carve(ROOT_REGION, 4, 6)?;
    let reply = rt.step(RegionOp::EnterGuest { home: a, region: r }, &mut b);
    let g0 = guest(&reply);
    s.note("a visits r", reply);
    let g0 = g0?;
    s.note(
        "a visits u while in r",
        rt.step(RegionOp::EnterGuest { home: a, region: u }, &mut b),
    );
    let reply = rt.step(RegionOp::EnterGuest { home: a, region: c }, &mut b);
    let g1 = guest(&reply);
    s.note("a visits c inside r", reply);
    let g1 = g1?;
    let reply = rt.step(RegionOp::EnterGuest { home: u, region: r }, &mut b);
    let gu = guest(&reply);
    s.note("u visits r", reply);
    let gu = gu?;
    s.note(
        "a spends at home while away",
        rt.step(RegionOp::Spend(a, 1), &mut b),
    );
    s.note("active guests", rt.census().active_guests);

    s.note("cancel r", rt.step(RegionOp::Cancel(r), &mut b));
    s.note(
        "c first cancel",
        rt.accounts().get(c).and_then(|x| x.first_cancel),
    );
    s.note(
        "new guest into closing c",
        rt.step(RegionOp::EnterGuest { home: u, region: c }, &mut b),
    );
    s.note(
        "new guest into closing r",
        rt.step(
            RegionOp::EnterGuest {
                home: ROOT_REGION,
                region: r,
            },
            &mut b,
        ),
    );
    s.note(
        "drain c until 10",
        rt.step(RegionOp::DrainUntil(c, 10), &mut b),
    );
    s.note(
        "c's last member exits with a inside",
        rt.step(RegionOp::ExitMember(c), &mut b),
    );
    s.note(
        "finalize c with a inside",
        rt.step(RegionOp::Finalize(c), &mut b),
    );
    s.note(
        "outer guest leaves first",
        rt.step(RegionOp::LeaveGuest(g0), &mut b),
    );
    s.note(
        "inner guest leaves",
        rt.step(RegionOp::LeaveGuest(g1), &mut b),
    );
    s.note(
        "inner guest leaves again",
        rt.step(RegionOp::LeaveGuest(g1), &mut b),
    );
    s.note(
        "outer guest leaves",
        rt.step(RegionOp::LeaveGuest(g0), &mut b),
    );
    s.note(
        "outer guest leaves again",
        rt.step(RegionOp::LeaveGuest(g0), &mut b),
    );
    s.note("u leaves r", rt.step(RegionOp::LeaveGuest(gu), &mut b));
    s.note("active guests after leaving", rt.census().active_guests);
    s.note("a spends at home", rt.step(RegionOp::Spend(a, 1), &mut b));
    s.note("u spends at home", rt.step(RegionOp::Spend(u, 1), &mut b));
    for (step, op) in [
        ("finalize c", RegionOp::Finalize(c)),
        ("close c", RegionOp::Close(c)),
        ("drain r", RegionOp::Drain(r)),
        ("finalize r", RegionOp::Finalize(r)),
        ("close r", RegionOp::Close(r)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("a", terms(&rt, a));
    s.text("u", terms(&rt, u));
    s.note(
        "a and u open",
        (rt.accounts()[a].phase, rt.accounts()[u].phase),
    );
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

/// `fos-r8g6`: abort and commit race on each ticket in both orders and exactly one
/// wins; the totals balance; a member exiting with a reservation outstanding is
/// reported as a leak naming the ticket, its owner and its amount.
fn settle_once(s: &mut Steps) -> Result<(), String> {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, fos_frame_sync::PAGE_SIZE as u32, &mut b)
        .map_err(|e| format!("{e:?}"))?;
    let a = child(&rt.step(RegionOp::Carve(ROOT_REGION, 6), &mut b))?;
    let t0 = ticket(&rt.step(RegionOp::Reserve(a, 2), &mut b))?;
    let t1 = ticket(&rt.step(RegionOp::Reserve(a, 3), &mut b))?;
    s.text("a with two tickets", terms(&rt, a));
    s.note("abort t0", rt.step(RegionOp::Abort(t0), &mut b));
    s.note(
        "commit t0 after abort",
        rt.step(RegionOp::Commit(t0), &mut b),
    );
    s.note("commit t1", rt.step(RegionOp::Commit(t1), &mut b));
    s.note(
        "abort t1 after commit",
        rt.step(RegionOp::Abort(t1), &mut b),
    );
    s.text("a settled", terms(&rt, a));
    let t2 = ticket(&rt.step(RegionOp::Reserve(a, 1), &mut b))?;
    s.text("a with t2 outstanding", terms(&rt, a));
    for (step, op) in [
        ("cancel a", RegionOp::Cancel(a)),
        ("drain a until 10", RegionOp::DrainUntil(a, 10)),
        ("member exits with t2 outstanding", RegionOp::ExitMember(a)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.note("leak records", rt.leak_faults());
    s.note("t2 decision", rt.obligations().get(t2).map(|t| t.decision));
    s.note("abort leaked t2", rt.step(RegionOp::Abort(t2), &mut b));
    for (step, op) in [
        ("finalize a", RegionOp::Finalize(a)),
        ("close a", RegionOp::Close(a)),
    ] {
        s.note(step, rt.step(op, &mut b));
    }
    s.text("root", terms(&rt, ROOT_REGION));
    s.note("invariants", rt.verify_invariants());
    Ok(())
}

pub const CASES: &str =
    "close-reserve|carve-spend|held-guest-close|resurrection|guest-transitions|settle-once";

pub fn run(case: &str) -> Result<(), String> {
    match case {
        "close-reserve" => run_steps("close-reserve", close_reserve),
        "carve-spend" => run_steps("carve-spend", carve_spend),
        "held-guest-close" => run_steps("held-guest-close", held_guest_close),
        "resurrection" => run_steps("resurrection", resurrection),
        "guest-transitions" => run_steps("guest-transitions", guest_transitions),
        "settle-once" => run_steps("settle-once", settle_once),
        _ => Err(format!("usage: fos-nucleus-region nuc02 <{CASES}>")),
    }
}
