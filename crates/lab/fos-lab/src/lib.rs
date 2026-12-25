//! A deterministic reference campaign. No native service or Nucleus code runs here.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod cpu;
pub mod crashpack;
pub mod devices;
pub mod objects;
pub mod oracle;
pub mod qemu_capture;
pub mod services;

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Mutex;

use fos_reference::{
    Budget, Cleanup, Decision, GuestId, Handle, Model, Op, Phase, ROOT, Refusal, Reply, Rights,
    State, Traffic,
};
use fos_seam::{Backend, Clock, Evidence};
use oracle::Fault;

/// The concrete producer never leaves this crate.
pub struct Simulated(());

fn simulated<T>(value: T) -> Evidence<Simulated, T> {
    Evidence::issue(&Simulated(()), value)
}

#[derive(Default)]
struct Time(u64);

impl Backend for Time {
    type Origin = Simulated;
    type Cx = ();
}

impl Clock for Time {
    fn now(&self) -> Evidence<Simulated, u64> {
        simulated(self.0)
    }
}

impl Time {
    fn tick(&mut self) {
        self.0 = self.0.checked_add(1).expect("virtual clock exhausted");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub step: u64,
    pub op: Op,
    pub fault: Fault,
}

// Keep the full operation and fault for diagnostics without carrying both
// inline through every successful step of a campaign.
type Run<T> = Result<T, Box<Failure>>;

struct Driver {
    model: Model,
    clock: Time,
    trace: String,
    record_budget: bool,
}

impl Driver {
    fn apply(&mut self, op: Op, expected: Result<Reply, Refusal>) -> Run<()> {
        let before = self.model.state().clone();
        let actual = self.model.step(op);
        self.observe(&before, None, op, actual, actual == expected)
    }

    /// The service performs the debit. Check its observed delta against the
    /// hand-worked charge without issuing a second operation on the model.
    fn service<T: std::fmt::Debug + PartialEq>(
        &mut self,
        name: &str,
        charge: Op,
        expected: Result<T, fos_seam::Failure>,
        run: impl FnOnce(&mut Model) -> Evidence<Simulated, Result<T, fos_seam::Failure>>,
    ) -> Run<()> {
        let before = self.model.state().clone();
        let result = run(&mut self.model);
        let decision = match result.value() {
            Ok(_) => Ok(Reply::Done),
            Err(fos_seam::Failure::Exhausted) => Err(Refusal::Exhausted),
            Err(fos_seam::Failure::Cancelled) => Err(Refusal::Closing),
            Err(_) => Err(Refusal::Denied),
        };
        write!(self.trace, "service={name} result={:?} ", result.value()).expect("string write");
        self.observe(&before, None, charge, decision, result.value() == &expected)
    }

    fn observe(
        &mut self,
        before: &State,
        snapshot: Option<&State>,
        op: Op,
        actual: Result<Reply, Refusal>,
        expected: bool,
    ) -> Run<()> {
        self.clock.tick();
        let step = *self.clock.now().value();
        let state = snapshot.unwrap_or_else(|| self.model.state());
        let at = |fault| Box::new(Failure { step, op, fault });
        oracle::check(before, op, actual, state).map_err(at)?;
        if !expected {
            return Err(at(Fault::UnexpectedReply));
        }
        // Record model coordinates in creation order. BTreeMap slot order is stable.
        write!(self.trace, "{step} {op:?} {actual:?}").expect("string write");
        if self.record_budget {
            write!(self.trace, " now={}", state.now).expect("string write");
        }
        for (i, a) in state.accounts.iter().enumerate() {
            let children: u64 = state
                .accounts
                .iter()
                .filter(|c| c.parent == Some(i) && c.phase != Phase::Closed)
                .map(|c| c.grant.cost)
                .sum();
            write!(
                self.trace,
                " r{i}={:?}/{}/{}/{}/{}/{}",
                a.phase, a.grant.cost, a.free, children, a.escrow, a.spent
            )
            .expect("string write");
            if self.record_budget {
                write!(
                    self.trace,
                    " cpu={}/{}/{} ceiling={} deadline={} grace={:?} cause={:?} cleanup={:?} expired={}",
                    a.grant.cpu,
                    a.cpu_free,
                    a.cpu_spent,
                    a.grant.priority_ceiling,
                    a.grant.deadline,
                    a.cpu_grace,
                    a.first_cancel,
                    a.cleanup,
                    a.cleanup == Cleanup::Expired
                )
                .expect("string write");
                if let Some(units) = a.cpu_protected {
                    write!(self.trace, " protected={units}").expect("string write");
                }
            }
        }
        if self.record_budget {
            for (i, a) in state.accounts.iter().enumerate() {
                if a.grant.traffic != Traffic::ZERO {
                    write!(self.trace, " traffic{i}=").expect("string write");
                    for (prefix, t) in [
                        ("", a.grant.traffic),
                        ("/", a.traffic_free),
                        ("/", a.traffic_spent),
                    ] {
                        write!(
                            self.trace,
                            "{prefix}{},{},{},{}",
                            t.io_bytes, t.io_ops, t.network_bytes, t.audit_bytes
                        )
                        .expect("string write");
                    }
                }
                if a.grant.memory_guarantee != 0 || a.grant.memory_limit != u64::MAX {
                    write!(
                        self.trace,
                        " mem{i}={}/{}/{}/{}",
                        a.grant.memory_guarantee,
                        a.grant.memory_limit,
                        a.memory_unassigned,
                        a.memory_local
                    )
                    .expect("string write");
                }
            }
        }
        for (i, t) in state.tickets.iter().enumerate() {
            write!(
                self.trace,
                " t{i}={:?}/{}/{}",
                t.decision, t.owner, t.amount
            )
            .expect("string write");
            if self.record_budget {
                write!(self.trace, " kind={:?} holder={:?}", t.kind, t.holder)
                    .expect("string write");
            }
        }
        for (i, g) in state.guests.iter().enumerate() {
            write!(
                self.trace,
                " guest{i}=home:{}/region:{}/active:{}",
                g.home, g.region, g.active
            )
            .expect("string write");
        }
        for (&i, h) in &state.entries {
            write!(
                self.trace,
                " h{i}={}/{}/{}/{}",
                h.generation,
                h.owner,
                h.object,
                h.rights.bits()
            )
            .expect("string write");
        }
        for (i, object) in state.objects.iter().enumerate() {
            write!(
                self.trace,
                " o{i}={}/{}/{}",
                object.home, object.value, object.revoked
            )
            .expect("string write");
        }
        self.trace.push('\n');
        Ok(())
    }
}

/// Freeze the schedule before creating the model, independently of model replies.
fn schedule(seed: u64) -> [Op; 3] {
    let mut cancel = [Op::Cancel(1), Op::Drain(1)].into_iter();
    cpu::pair_schedule(seed).map(|id| {
        if id == 1 {
            Op::Commit(0)
        } else {
            cancel.next().expect("two cancellation turns")
        }
    })
}

/// Frozen Appendix A.5 requests (frame number, byte length, writable).
/// Frames 11 and 21 hold the kernel header and completion entries.
pub const BUFFER_REQUESTS: [(u64, u32, bool); 8] = [
    (10, 4 << 10, true),
    (10, (4 << 10) + 1, true),
    (20, 16 << 10, true),
    (20, (16 << 10) + 1, true),
    (20, (16 << 10) + 1, false),
    (11, 1, true),
    (21, 1, true),
    (22, 1, true),
];

/// Independent interval model. Only successful registrations allocate a slot.
/// Compare half-open byte spans directly, without production PFN rounding.
pub fn buffer_slots(page_size: u32) -> [Option<usize>; BUFFER_REQUESTS.len()] {
    let bytes = u64::from(page_size);
    let mut next = 0;
    BUFFER_REQUESTS.map(|(frame, len, writable)| {
        let start = frame * bytes;
        let end = start + u64::from(len);
        if writable
            && [11_u64, 21]
                .into_iter()
                .any(|p| start < (p + 1) * bytes && p * bytes < end)
        {
            None
        } else {
            let slot = next;
            next += 1;
            Some(slot)
        }
    })
}

fn execute(order: [Op; 3], page_size: u32) -> Run<String> {
    use Op::*;
    let mut d = Driver {
        model: Model::new(12),
        clock: Time::default(),
        trace: String::new(),
        record_budget: false,
    };
    let original = Handle {
        slot: 0,
        generation: 1,
    };
    let alias = Handle {
        slot: 1,
        generation: 1,
    };
    let done = Ok(Reply::Done);
    d.apply(Carve(ROOT, 5), Ok(Reply::Child(1)))?;
    d.apply(Carve(ROOT, 8), Err(Refusal::Exhausted))?;
    d.apply(Spend(1, 2), done)?;
    d.apply(Create(1, 17), Ok(Reply::Handle(original)))?;
    d.apply(Duplicate(original, Rights::READ), Ok(Reply::Handle(alias)))?;
    d.apply(Write(alias, 44), Err(Refusal::Denied))?;
    d.apply(Read(alias), Ok(Reply::Value(17)))?;
    d.apply(Reserve(1, 1), Ok(Reply::Permit(0)))?;

    let committed = order[0] == Commit(0);
    let script = order.map(|op| usize::from(op == Commit(0)));
    let shared = Mutex::new(&mut d);
    let failure = Mutex::new(None);
    let turns = cpu::run(2, &script, |cpu| {
        let apply = |op, expected| {
            let mut first = failure.lock().expect("observer");
            if first.is_none() {
                *first = shared.lock().expect("driver").apply(op, expected).err();
            }
        };
        if cpu.id() == 0 {
            apply(Cancel(1), done);
            cpu.yield_now()?;
            apply(Drain(1), done);
        } else {
            apply(
                Commit(0),
                if committed {
                    done
                } else {
                    Err(Refusal::Closing)
                },
            );
        }
        Ok(())
    });
    if let Some(f) = failure.into_inner().expect("observer") {
        return Err(f);
    }
    let turns = turns.map_err(|cause| Failure {
        step: d.clock.0,
        op: order[0],
        fault: Fault::Executor(cause),
    })?;
    writeln!(d.trace, "cpu={turns:?}").expect("string write");
    if !committed {
        d.apply(Finalize(1), Err(Refusal::Busy))?;
        d.apply(Abort(0), done)?;
    }
    d.apply(Abort(0), Err(Refusal::Settled))?;
    d.apply(Finalize(1), done)?;
    d.apply(Close(1), done)?;
    d.apply(Read(alias), Err(Refusal::Stale))?;
    let s = d.model.state();
    let parent = &s.accounts[ROOT];
    let answer = if committed {
        (9, 3, Decision::Committed)
    } else {
        (10, 2, Decision::Aborted)
    };
    if (parent.free, parent.spent, s.tickets[0].decision) != answer
        || s.accounts[1].phase != Phase::Closed
        || !s.entries.is_empty()
    {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: Read(alias),
            fault: Fault::UnexpectedReply,
        }));
    }
    writeln!(
        d.trace,
        "end free={} spent={} child=Closed",
        parent.free, parent.spent
    )
    .expect("string write");
    // Separate from the closed child's abstract 12-unit cost ledger.
    for ((pfn, len, writable), slot) in BUFFER_REQUESTS.into_iter().zip(buffer_slots(page_size)) {
        writeln!(
            d.trace,
            "register pfn={pfn} len={len} writable={writable} slot={slot:?}"
        )
        .expect("string write");
    }
    Ok(d.trace)
}

fn validate_tree(tree: &str) -> Result<(), String> {
    if tree != "unbound" && (tree.len() != 40 || !tree.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("expected a Git tree ID or unbound".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settlement {
    EarlyCommit,
    Rollback,
    ExpiredDrain,
    GraceReturned,
    GraceExhausted,
    MemberExit,
    AbandonedPermit,
    FundedClose,
    FundedExpiry,
}

fn budget_case(case: Settlement, ticks: [u64; 4], model: Model) -> Run<String> {
    use Op::*;
    let [start, before, due, cutoff] = ticks;
    let funded = matches!(case, Settlement::FundedClose | Settlement::FundedExpiry);
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let done = Ok(Reply::Done);
    let request = Budget {
        cpu: if funded { 6 } else { 4 },
        priority_ceiling: 9,
        deadline: 70,
        ..Budget::cost(5)
    };
    let source = Handle {
        slot: 0,
        generation: 1,
    };
    let alias = Handle {
        slot: 1,
        generation: 1,
    };
    d.apply(AdvanceTo(start), done)?;
    let metered = funded
        || matches!(
            case,
            Settlement::GraceReturned
                | Settlement::GraceExhausted
                | Settlement::MemberExit
                | Settlement::AbandonedPermit
        );
    let carve = if metered {
        CarveWithGrace(ROOT, request, 2)
    } else {
        CarveBudget(ROOT, request)
    };
    d.apply(carve, Ok(Reply::Child(1)))?;
    for (cost, cpu) in [(8, 1), (1, 3)] {
        d.apply(
            CarveBudget(
                ROOT,
                Budget {
                    cost,
                    cpu,
                    ..request
                },
            ),
            Err(Refusal::Exhausted),
        )?;
    }
    d.apply(Create(1, 17), Ok(Reply::Handle(source)))?;
    d.apply(Transfer(source, ROOT), Ok(Reply::Handle(alias)))?;
    d.apply(AdvanceTo(before), done)?;
    d.apply(Spend(1, 2), done)?;
    d.apply(SpendCpu(1, 1), done)?;
    d.apply(Reserve(1, 1), Ok(Reply::Permit(0)))?;
    if funded {
        // Even a zero-cost permit needs a teardown unit of its own.
        d.apply(Reserve(1, 0), Err(Refusal::Exhausted))?;
    }
    if case == Settlement::EarlyCommit {
        d.apply(Commit(0), done)?;
    }
    d.apply(AdvanceTo(due), done)?;
    let refused = if case == Settlement::EarlyCommit {
        Refusal::Settled
    } else {
        Refusal::Closing
    };
    d.apply(Commit(0), Err(refused))?;
    d.apply(DrainUntil(1, 72), done)?;
    d.apply(Read(alias), Ok(Reply::Value(17)))?;
    if metered {
        d.apply(SpendCleanup(1, 1), done)?;
    }
    let exhausted = matches!(case, Settlement::GraceExhausted | Settlement::FundedExpiry);
    if exhausted {
        d.apply(SpendCleanup(1, 1), done)?;
        d.apply(Abort(0), Err(Refusal::Closing))?;
        d.apply(Read(alias), Err(Refusal::Closing))?;
        d.apply(Finalize(1), Err(Refusal::ForcedFinalizationRequired))?;
    }
    if matches!(
        case,
        Settlement::Rollback
            | Settlement::GraceReturned
            | Settlement::MemberExit
            | Settlement::FundedClose
    ) {
        d.apply(Abort(0), done)?;
    }
    let stranded = exhausted || case == Settlement::ExpiredDrain;
    if !stranded {
        if matches!(
            case,
            Settlement::MemberExit | Settlement::AbandonedPermit | Settlement::FundedClose
        ) {
            // Zero leaks is the acceptance criterion for a clean run. The oracle
            // checks the observed count and reports abandonment before this comparison.
            d.apply(ExitMember(1), Ok(Reply::Exited { leaked: 0 }))?;
        } else {
            d.apply(FinishCleanup(1), done)?;
        }
        d.apply(Finalize(1), done)?;
        d.apply(Close(1), done)?;
        d.apply(Read(alias), Err(Refusal::Revoked))?;
    }
    d.apply(AdvanceTo(cutoff), done)?;
    if stranded {
        // The cutoff fences a pending member and cannot reopen an expired one.
        d.apply(Abort(0), Err(Refusal::Closing))?;
        d.apply(Read(alias), Err(Refusal::Closing))?;
        d.apply(Finalize(1), Err(Refusal::ForcedFinalizationRequired))?;
    }
    d.apply(Release(alias), done)?;
    let s = d.model.state();
    let root = &s.accounts[ROOT];
    let child = &s.accounts[1];
    let observed = (
        root.free,
        root.cpu_free,
        root.spent,
        root.cpu_spent,
        child.phase,
        child.escrow,
        s.tickets[0].decision,
    );
    let expected = match case {
        Settlement::EarlyCommit => (9, 5, 3, 1, Phase::Closed, 0, Decision::Committed),
        Settlement::Rollback => (10, 5, 2, 1, Phase::Closed, 0, Decision::Aborted),
        Settlement::GraceReturned | Settlement::MemberExit | Settlement::AbandonedPermit => {
            (10, 4, 2, 2, Phase::Closed, 0, Decision::Aborted)
        }
        Settlement::FundedClose => (10, 4, 2, 4, Phase::Closed, 0, Decision::Aborted),
        Settlement::ExpiredDrain | Settlement::GraceExhausted | Settlement::FundedExpiry => {
            (7, 2, 0, 0, Phase::Draining, 1, Decision::Reserved)
        }
    };
    let protection = (root.cpu_protected, child.cpu_protected);
    let expected_protection = match case {
        Settlement::FundedClose => (Some(1), Some(0)),
        // The region itself and the permit. Nobody has the object any more.
        Settlement::FundedExpiry => (Some(1), Some(2)),
        _ => (None, None),
    };
    if observed != expected || protection != expected_protection {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: Release(alias),
            fault: Fault::Budget,
        }));
    }
    Ok(d.trace)
}

fn guest_drain(model: Model, [start, before, due, cutoff]: [u64; 4]) -> Run<String> {
    use Op::*;
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let done = Ok(Reply::Done);
    let grant = |cpu| Budget {
        cpu,
        deadline: 70,
        ..Budget::cost(0)
    };
    let enter = |region| EnterGuest { home: ROOT, region };
    let (outer, inner) = (GuestId(0), GuestId(1));
    d.apply(AdvanceTo(start), done)?;
    d.apply(CarveBudget(ROOT, grant(6)), Ok(Reply::Child(1)))?;
    d.apply(CarveBudget(1, grant(3)), Ok(Reply::Child(2)))?;
    d.apply(AdvanceTo(before), done)?;
    d.apply(enter(1), Ok(Reply::Entered(outer)))?;
    d.apply(SpendGuestCpu(outer, 1), done)?;
    d.apply(enter(2), Ok(Reply::Entered(inner)))?;
    d.apply(LeaveGuest(outer), Err(Refusal::Busy))?;
    d.apply(SpendGuestCpu(inner, 1), done)?;
    d.apply(SpendGuestCpu(inner, 1), Err(Refusal::Exhausted))?;
    d.apply(AdvanceTo(due), done)?;
    d.apply(enter(2), Err(Refusal::Closing))?;
    d.apply(SpendGuestCpu(inner, 1), Err(Refusal::Closing))?;
    d.apply(Drain(1), done)?;
    d.apply(Drain(2), done)?;
    d.apply(Finalize(2), Err(Refusal::Busy))?;
    d.apply(LeaveGuest(inner), done)?;
    d.apply(LeaveGuest(inner), Err(Refusal::Stale))?;
    d.apply(Finalize(2), done)?;
    d.apply(Close(2), done)?;
    d.apply(Finalize(1), Err(Refusal::Busy))?;
    d.apply(LeaveGuest(outer), done)?;
    d.apply(Finalize(1), done)?;
    d.apply(Close(1), done)?;
    d.apply(AdvanceTo(cutoff), done)?;
    d.apply(SpendCpu(ROOT, 1), done)?;
    let state = d.model.state();
    let root = &state.accounts[ROOT];
    if (root.cpu_free, root.cpu_protected, root.cpu_spent) != (3, Some(1), 5)
        || state.guests.len() != 2
        || state.guests.iter().any(|g| g.active)
        || state.accounts[1..].iter().any(|a| a.phase != Phase::Closed)
    {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: SpendCpu(ROOT, 1),
            fault: Fault::Quiescence,
        }));
    }
    Ok(d.trace)
}

fn guest_cutoff(model: Model, [start, before, due, cutoff]: [u64; 4], late: bool) -> Run<String> {
    use Op::*;
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let done = Ok(Reply::Done);
    let grant = Budget {
        cpu: 3,
        deadline: 70,
        ..Budget::cost(0)
    };
    let guest = GuestId(0);
    d.apply(AdvanceTo(start), done)?;
    d.apply(CarveWithGrace(ROOT, grant, 1), Ok(Reply::Child(1)))?;
    d.apply(AdvanceTo(before), done)?;
    d.apply(
        EnterGuest {
            home: ROOT,
            region: 1,
        },
        Ok(Reply::Entered(guest)),
    )?;
    d.apply(AdvanceTo(due), done)?;
    d.apply(DrainUntil(1, cutoff), done)?;
    d.apply(FinishCleanup(1), done)?;
    d.apply(Finalize(1), Err(Refusal::Busy))?;
    let mut race = [LeaveGuest(guest), AdvanceTo(cutoff)];
    if late {
        race.reverse();
    }
    for op in race {
        d.apply(op, done)?;
    }
    if late {
        d.apply(Finalize(1), Err(Refusal::ForcedFinalizationRequired))?;
    } else {
        d.apply(Finalize(1), done)?;
        d.apply(Close(1), done)?;
    }
    Ok(d.trace)
}

fn memory_pressure(model: Model, [start, before, due, cutoff]: [u64; 4]) -> Run<String> {
    use Op::*;
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let child = Budget {
        cpu: 5,
        memory_guarantee: 2,
        memory_limit: 7,
        deadline: 70,
        ..Budget::cost(0)
    };
    let done = Ok(Reply::Done);
    let h = |slot| Handle {
        slot,
        generation: 1,
    };
    d.apply(AdvanceTo(start), done)?;
    d.apply(CarveBudget(ROOT, child), Ok(Reply::Child(1)))?;
    d.apply(
        CarveBudget(
            ROOT,
            Budget {
                deadline: 72,
                memory_limit: 4,
                ..child
            },
        ),
        Ok(Reply::Child(2)),
    )?;
    d.apply(
        CarveBudget(
            ROOT,
            Budget {
                cpu: 1,
                memory_guarantee: 1,
                ..child
            },
        ),
        Err(Refusal::Exhausted),
    )?;
    d.apply(AdvanceTo(before), done)?;
    d.apply(Create(1, 77), Ok(Reply::Handle(h(0))))?;
    d.apply(Duplicate(h(0), Rights::ALL), Ok(Reply::Handle(h(1))))?;
    d.apply(Create(2, 22), Ok(Reply::Handle(h(2))))?;
    // Both moves fit the destination. Only the first fits the parent.
    d.apply(Transfer(h(1), 2), Ok(Reply::Handle(h(3))))?;
    d.apply(Transfer(h(0), 2), Err(Refusal::Exhausted))?;
    d.apply(Read(h(0)), Ok(Reply::Value(77)))?;
    d.apply(Release(h(2)), done)?;
    d.apply(
        Transfer(h(0), 2),
        Ok(Reply::Handle(Handle {
            slot: 1,
            generation: 2,
        })),
    )?;
    for op in [AdvanceTo(due), Drain(1), Finalize(1), Close(1)] {
        d.apply(op, done)?;
    }
    d.apply(Read(h(3)), Err(Refusal::Revoked))?;
    d.apply(Release(h(3)), done)?;
    for op in [AdvanceTo(cutoff), Drain(2), Finalize(2), Close(2)] {
        d.apply(op, done)?;
    }
    Ok(d.trace)
}

fn traffic(io_bytes: u64, io_ops: u64, network_bytes: u64, audit_bytes: u64) -> Traffic {
    Traffic {
        io_bytes,
        io_ops,
        network_bytes,
        audit_bytes,
    }
}

fn traffic_case(model: Model, [start, before, due, cutoff]: [u64; 4]) -> Run<String> {
    use Op::*;
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let grant = |cpu, traffic| Budget {
        cpu,
        traffic,
        deadline: due,
        ..Budget::cost(0)
    };
    let done = Ok(Reply::Done);
    d.apply(AdvanceTo(start), done)?;
    d.apply(
        CarveBudget(ROOT, grant(6, traffic(16, 6, 12, 8))),
        Ok(Reply::Child(1)),
    )?;
    d.apply(
        CarveBudget(1, grant(3, traffic(10, 3, 6, 4))),
        Ok(Reply::Child(2)),
    )?;
    d.apply(AdvanceTo(before), done)?;
    d.apply(Charge(1, traffic(3, 1, 2, 1)), done)?;
    let guest = GuestId(0);
    d.apply(
        EnterGuest {
            home: ROOT,
            region: 2,
        },
        Ok(Reply::Entered(guest)),
    )?;
    let first = traffic(4, 1, 3, 2);
    d.apply(Charge(ROOT, first), Err(Refusal::Busy))?;
    d.apply(ChargeGuest(guest, first), done)?;
    // Only the audit charge is short. All other counters must still fit the retry.
    d.apply(
        ChargeGuest(guest, traffic(6, 2, 3, 3)),
        Err(Refusal::Exhausted),
    )?;
    d.apply(ChargeGuest(guest, traffic(6, 2, 3, 2)), done)?;
    d.apply(AdvanceTo(due), done)?;
    d.apply(ChargeGuest(guest, first), Err(Refusal::Closing))?;
    d.apply(LeaveGuest(guest), done)?;
    for id in [2, 1] {
        for op in [Drain(id), Finalize(id), Close(id)] {
            d.apply(op, done)?;
        }
    }
    d.apply(AdvanceTo(cutoff), done)?;
    let root = &d.model.state().accounts[ROOT];
    if root.traffic_free != traffic(7, 4, 6, 5) || root.traffic_spent != traffic(13, 4, 8, 5) {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: AdvanceTo(cutoff),
            fault: Fault::Budget,
        }));
    }
    Ok(d.trace)
}

fn service_traffic(model: Model, [start, before, due, cutoff]: [u64; 4]) -> Run<String> {
    use crate::services::{File, Payer, Services, Stream};
    use Op::*;
    use fos_seam::{Failure::Exhausted, Network, Request, Storage};
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let done = Ok(Reply::Done);
    let grant = Budget {
        cpu: 2,
        deadline: due,
        traffic: traffic(5, 3, 3, 0),
        ..Budget::cost(0)
    };
    d.apply(AdvanceTo(start), done)?;
    d.apply(CarveBudget(ROOT, grant), Ok(Reply::Child(1)))?;
    let frame = GuestId(0);
    d.apply(
        EnterGuest {
            home: ROOT,
            region: 1,
        },
        Ok(Reply::Entered(frame)),
    )?;
    d.apply(AdvanceTo(before), done)?;
    let file = File::default();
    let (tx, rx) = Stream::pair();
    let cx = Request::new(8);
    let payer = Payer::Guest(frame);
    let io = |n| ChargeGuest(frame, traffic(n, 1, 0, 0));
    let wire = |n| ChargeGuest(frame, traffic(0, 0, n, 0));
    d.service("write", io(3), Ok(3), |m| {
        Services::metered(0, m, payer).write_at(&cx, &file, 0, b"abc")
    })?;
    d.service("sync", io(0), Ok(()), |m| {
        Services::metered(0, m, payer).sync(&cx, &file)
    })?;
    d.service("write", io(3), Err(Exhausted), |m| {
        Services::metered(0, m, payer).write_at(&cx, &file, 0, b"XYZ")
    })?;
    d.service("write", io(2), Ok(2), |m| {
        Services::metered(0, m, payer).write_at(&cx, &file, 0, b"XY")
    })?;
    d.service("sync", io(0), Err(Exhausted), |m| {
        Services::metered(0, m, payer).sync(&cx, &file)
    })?;
    d.service("send", wire(4), Err(Exhausted), |m| {
        Services::metered(0, m, payer).send(&cx, &tx, b"wire")
    })?;
    d.service("send", wire(3), Ok(3), |m| {
        Services::metered(0, m, payer).send(&cx, &tx, b"pkt")
    })?;
    d.apply(AdvanceTo(due), done)?;
    d.service("send", wire(1), Err(fos_seam::Failure::Cancelled), |m| {
        Services::metered(0, m, payer).send(&cx, &tx, b"!")
    })?;
    for op in [
        LeaveGuest(frame),
        Drain(1),
        Finalize(1),
        Close(1),
        AdvanceTo(cutoff),
    ] {
        d.apply(op, done)?;
    }
    file.crash();
    d.trace.push_str("event=crash\n");
    let home = Payer::Member(ROOT);
    let mut dst = [0xcc; 4];
    let read = Charge(ROOT, traffic(3, 1, 0, 0));
    d.service("read", read, Ok(3), |m| {
        Services::metered(0, m, home).read_at(&cx, &file, 0, &mut dst)
    })?;
    if &dst != b"abc\xcc" {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: read,
            fault: Fault::UnexpectedReply,
        }));
    }
    writeln!(d.trace, "read={dst:?}").expect("string write");
    let mut dst = [0xcc; 4];
    let receive = Charge(ROOT, traffic(0, 0, 3, 0));
    d.service("receive", receive, Ok(3), |m| {
        Services::metered(0, m, home).receive(&cx, &rx, &mut dst)
    })?;
    if &dst != b"pkt\xcc" {
        return Err(Box::new(Failure {
            step: d.clock.0,
            op: receive,
            fault: Fault::UnexpectedReply,
        }));
    }
    writeln!(d.trace, "receive={dst:?}").expect("string write");
    Ok(d.trace)
}

fn queued_service(model: Model, [start, before, due, cutoff]: [u64; 4]) -> Run<String> {
    use crate::services::{File, LabTurn, Payer, Services};
    use Op::*;
    use fos_seam::{Pending, Request, Storage, Submit};
    let mut d = Driver {
        model,
        clock: Time::default(),
        trace: String::new(),
        record_budget: true,
    };
    let done = Ok(Reply::Done);
    let child = Budget {
        cpu: 3,
        deadline: due,
        traffic: traffic(2, 2, 0, 0),
        ..Budget::cost(0)
    };
    let frame = GuestId(0);
    d.apply(AdvanceTo(start), done)?;
    d.apply(CarveBudget(ROOT, child), Ok(Reply::Child(1)))?;
    d.apply(
        EnterGuest {
            home: ROOT,
            region: 1,
        },
        Ok(Reply::Entered(frame)),
    )?;
    d.apply(AdvanceTo(before), done)?;
    let payer = Payer::Guest(frame);
    let file = File::default();
    let cx = Request::new(1);
    d.service(
        "write",
        ChargeGuest(frame, traffic(1, 1, 0, 0)),
        Ok(1),
        |m| Services::metered(0, m, payer).write_at(&cx, &file, 0, b"A"),
    )?;

    // The ticket holds the mutable model until completion. Save the actual
    // intermediate states so the checker can inspect every transition.
    let initial = d.model.state().clone();
    let mut backend = Services::metered(0, &mut d.model, payer);
    let mut job = LabTurn.submit(&mut backend, &cx, |s, cx| s.write_at(cx, &file, 0, b"B"));
    let fail = |step, op, fault| Box::new(Failure { step, op, fault });
    let id = job
        .ticket_id()
        .ok_or_else(|| fail(6, QueueService(payer), Fault::Settlement))?;
    let queued = job
        .pending_state()
        .ok_or_else(|| fail(6, QueueService(payer), Fault::Settlement))?;
    job.advance_to(due)
        .map_err(|_| fail(7, AdvanceTo(due), Fault::Clock))?;
    let expired = job
        .pending_state()
        .ok_or_else(|| fail(7, AdvanceTo(due), Fault::Settlement))?;
    job.run();
    let result = job
        .try_complete()
        .map_err(|_| fail(8, FinishService(0), Fault::Settlement))?;
    drop(backend);
    d.observe(
        &initial,
        Some(&queued),
        QueueService(payer),
        Ok(Reply::Queued(id)),
        id == 0,
    )?;
    d.observe(&queued, Some(&expired), AdvanceTo(due), done, true)?;
    write!(d.trace, "service=write result={:?} ", result.value()).expect("string write");
    d.observe(
        &expired,
        None,
        FinishService(0),
        done,
        result.value() == &Err(fos_seam::Failure::Cancelled),
    )?;
    d.apply(FinishService(0), Err(Refusal::Settled))?;
    for op in [
        LeaveGuest(frame),
        Drain(1),
        Finalize(1),
        Close(1),
        AdvanceTo(cutoff),
    ] {
        d.apply(op, done)?;
    }
    let mut dst = [0];
    let read = Charge(ROOT, traffic(1, 1, 0, 0));
    d.service("read", read, Ok(1), |m| {
        Services::metered(0, m, Payer::Member(ROOT)).read_at(&cx, &file, 0, &mut dst)
    })?;
    if &dst != b"A" {
        return Err(fail(d.clock.0, read, Fault::UnexpectedReply));
    }
    writeln!(d.trace, "read={dst:?}").expect("string write");
    Ok(d.trace)
}

/// Run all normal scenarios. A fault injection cannot substitute for a clean run.
pub fn budget_campaign(tree: &str) -> Result<Evidence<Simulated, String>, String> {
    let (mut trace, ticks) = run_budgets(
        tree,
        &[
            Settlement::EarlyCommit,
            Settlement::Rollback,
            Settlement::ExpiredDrain,
            Settlement::GraceReturned,
            Settlement::GraceExhausted,
            Settlement::MemberExit,
            Settlement::FundedClose,
            Settlement::FundedExpiry,
        ],
    )?;
    let label = format!("budgets-v1 Simulated tree={tree} case=GuestDrain");
    let model = Model::with_funded_close(Budget {
        cpu: 9,
        ..Budget::cost(0)
    })
    .map_err(|e| format!("{label} root: {e:?}"))?;
    trace.push_str("case=GuestDrain\n");
    trace.push_str(&guest_drain(model, ticks).map_err(|e| format!("{label} {e:?}"))?);
    for (name, late) in [("GuestReturned", false), ("GuestExpired", true)] {
        let label = format!("budgets-v1 Simulated tree={tree} case={name}");
        let model = Model::with_funded_close(Budget {
            cpu: 4,
            ..Budget::cost(0)
        })
        .map_err(|e| format!("{label} root: {e:?}"))?;
        writeln!(trace, "case={name}").expect("string write");
        trace.push_str(&guest_cutoff(model, ticks, late).map_err(|e| format!("{label} {e:?}"))?);
    }
    let label = format!("budgets-v1 Simulated tree={tree} case=MemoryPressure");
    let model = Model::with_funded_close(Budget {
        cpu: 12,
        memory_guarantee: 4,
        memory_limit: 5,
        ..Budget::cost(0)
    })
    .map_err(|e| format!("{label} root: {e:?}"))?;
    trace.push_str("case=MemoryPressure\n");
    trace.push_str(&memory_pressure(model, ticks).map_err(|e| format!("{label} {e:?}"))?);
    let label = format!("budgets-v1 Simulated tree={tree} case=Traffic");
    let model = Model::with_funded_close(Budget {
        cpu: 9,
        traffic: traffic(20, 8, 14, 10),
        ..Budget::cost(0)
    })
    .map_err(|e| format!("{label} root: {e:?}"))?;
    trace.push_str("case=Traffic\n");
    trace.push_str(&traffic_case(model, ticks).map_err(|e| format!("{label} {e:?}"))?);
    let label = format!("budgets-v1 Simulated tree={tree} case=ServiceTraffic");
    let model = Model::with_funded_close(Budget {
        cpu: 3,
        traffic: traffic(8, 4, 6, 0),
        ..Budget::cost(0)
    })
    .map_err(|e| format!("{label} root: {e:?}"))?;
    trace.push_str("case=ServiceTraffic\n");
    trace.push_str(&service_traffic(model, ticks).map_err(|e| format!("{label} {e:?}"))?);
    let label = format!("budgets-v1 Simulated tree={tree} case=QueuedService");
    let model = Model::with_funded_close(Budget {
        cpu: 4,
        traffic: traffic(3, 3, 0, 0),
        ..Budget::cost(0)
    })
    .map_err(|e| format!("{label} root: {e:?}"))?;
    trace.push_str("case=QueuedService\n");
    trace.push_str(&queued_service(model, ticks).map_err(|e| format!("{label} {e:?}"))?);
    Ok(simulated(trace))
}

/// Omit just the rollback from MemberExit. The same observer must stop the run.
pub fn budget_leak(tree: &str) -> Result<Evidence<Simulated, String>, String> {
    run_budgets(tree, &[Settlement::AbandonedPermit])?;
    Err(format!(
        "budgets-v1 Simulated tree={tree} undetected permit leak"
    ))
}

fn run_budgets(tree: &str, cases: &[Settlement]) -> Result<(String, [u64; 4]), String> {
    validate_tree(tree)?;
    let turns = cpu::run(1, &[0; 4], |cpu| {
        cpu.sleep_until(69)?;
        cpu.sleep_until(70)?;
        cpu.sleep_until(72)
    })
    .map_err(|e| format!("budget timer failed: {e:?}"))?;
    let ticks: [u64; 4] = std::array::from_fn(|i| turns[i].tick);
    if ticks != [0, 69, 70, 72] {
        return Err(format!("unexpected budget ticks {ticks:?}"));
    }
    let mut trace = format!("budgets-v1 Simulated tree={tree}\ncpu={turns:?}\n");
    for &case in cases {
        writeln!(trace, "case={case:?}").expect("string write");
        let root = Budget {
            cpu: 6,
            priority_ceiling: 4,
            deadline: 90,
            ..Budget::cost(12)
        };
        let model = if matches!(case, Settlement::FundedClose | Settlement::FundedExpiry) {
            Model::with_funded_close(Budget { cpu: 9, ..root })
        } else {
            Model::with_budget(root)
        }
        .map_err(|e| format!("budgets-v1 Simulated tree={tree} case={case:?} root: {e:?}"))?;
        trace.push_str(
            &budget_case(case, ticks, model)
                .map_err(|e| format!("budgets-v1 Simulated tree={tree} case={case:?} {e:?}"))?,
        );
    }
    Ok((trace, ticks))
}

/// Re-run the fixed timer inputs and compare every observation, including EOF.
pub fn replay_budgets(record: &str, tree: &str) -> Result<(), String> {
    let expected = budget_campaign(tree)?;
    compare_trace("budget", record, expected.value())
}

fn compare_trace(profile: &str, record: &str, expected: &str) -> Result<(), String> {
    let mut actual = record.split_inclusive('\n');
    let mut wanted = expected.split_inclusive('\n');
    let mut line = 1;
    loop {
        match (wanted.next(), actual.next()) {
            (None, None) => return Ok(()),
            (Some(a), Some(b)) if a == b => line += 1,
            _ => return Err(format!("{profile} replay diverged at line {line}")),
        }
    }
}

/// Run all seeds, retaining one full trace per distinct schedule and profile.
/// The caller can supply a source-tree identifier for attribution, never certification.
pub fn campaign(tree: &str) -> Result<Evidence<Simulated, String>, String> {
    validate_tree(tree)?;
    let mut output = format!("spark-v1 Simulated tree={tree}\n");
    for page in [4096, 16384] {
        let mut seen = BTreeSet::new();
        for seed in 0..64 {
            let order = schedule(seed);
            let run = || {
                execute(order, page).map_err(|f| format!("page={page} seed={seed} {order:?} {f:?}"))
            };
            let trace = run()?;
            if trace != run()? {
                return Err(format!("unstable replay at page={page} seed={seed}"));
            }
            let order = format!("{order:?}");
            if seen.insert(order.clone()) {
                writeln!(output, "page={page} seed={seed} schedule={order}").expect("string write");
                output.push_str(&trace);
            }
        }
        if seen.len() != 3 {
            return Err(format!("page={page} covered {} of 3 orders", seen.len()));
        }
    }
    output.push_str("Simulated seeds=64 profiles=2 schedules=6 replay=identical\n");
    Ok(simulated(output))
}

/// Replay recorded turns directly. Separately check the seed attribution, profile
/// order and completeness so a trace with a missing hard case cannot verify.
pub fn replay(record: &str, expected_tree: &str) -> Result<(), String> {
    use Op::{Cancel, Commit, Drain};
    let mut lines = record.split_inclusive('\n').enumerate();
    let header = format!("spark-v1 Simulated tree={expected_tree}\n");
    validate_tree(expected_tree)?;
    if lines.next() != Some((0, header.as_str())) {
        return Err("wrong tree or missing spark-v1 header".into());
    }
    let legal = [
        [Cancel(1), Drain(1), Commit(0)],
        [Cancel(1), Commit(0), Drain(1)],
        [Commit(0), Cancel(1), Drain(1)],
    ];
    for page in [4096, 16384] {
        let mut seen = BTreeSet::new();
        for seed in 0..64 {
            let turns = cpu::pair_schedule(seed);
            if !seen.insert(turns) {
                continue;
            }
            let (line, recorded) = lines.next().ok_or("missing schedule")?;
            let order = legal
                .iter()
                .find(|order| recorded == format!("page={page} seed={seed} schedule={order:?}\n"))
                .ok_or_else(|| format!("invalid schedule at line {}", line + 1))?;
            if order.map(|op| usize::from(op == Commit(0))) != turns {
                return Err(format!("schedule disagrees with seed at line {}", line + 1));
            }
            let trace =
                execute(*order, page).map_err(|e| format!("page={page} seed={seed} {e:?}"))?;
            for expected in trace.split_inclusive('\n') {
                let (line, observed) = lines.next().ok_or("truncated trace")?;
                if observed != expected {
                    return Err(format!("replay diverged at line {}", line + 1));
                }
            }
        }
        if seen.len() != legal.len() {
            return Err("incomplete schedule coverage".into());
        }
    }
    if lines.next().map(|(_, s)| s)
        != Some("Simulated seeds=64 profiles=2 schedules=6 replay=identical\n")
        || lines.next().is_some()
    {
        return Err("missing or malformed end of campaign".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_clock_follows_the_shared_contract() {
        let mut clock = Time::default();
        assert_eq!(fos_seam::check_clock(&mut clock, Time::tick), Ok(()));
        assert_eq!(*clock.now().value(), 8);
    }
}
