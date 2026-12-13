//! A deterministic reference campaign. No native service or Nucleus code runs here.
#![forbid(unsafe_code)]

pub mod cpu;
pub mod objects;
pub mod oracle;
pub mod services;

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Mutex;

use fos_reference::{Decision, Handle, Model, Op, Phase, ROOT, Refusal, Reply, Rights};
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

struct Driver {
    model: Model,
    clock: Time,
    trace: String,
}

impl Driver {
    fn apply(&mut self, op: Op, expected: Result<Reply, Refusal>) -> Result<(), Failure> {
        let before = self.model.state().clone();
        self.clock.tick();
        let step = *self.clock.now().value();
        let actual = self.model.step(op);
        let state = self.model.state();
        let at = |fault| Failure { step, op, fault };
        oracle::check(&before, op, actual, state).map_err(at)?;
        if actual != expected {
            return Err(at(Fault::UnexpectedReply));
        }
        // Record model coordinates in creation order. BTreeMap slot order is stable.
        write!(self.trace, "{step} {op:?} {actual:?}").expect("string write");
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
        }
        for (i, t) in state.tickets.iter().enumerate() {
            write!(
                self.trace,
                " t{i}={:?}/{}/{}",
                t.decision, t.owner, t.amount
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

fn execute(order: [Op; 3]) -> Result<String, Failure> {
    use Op::*;
    let mut d = Driver {
        model: Model::new(12),
        clock: Time::default(),
        trace: String::new(),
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
        return Err(Failure {
            step: d.clock.0,
            op: Read(alias),
            fault: Fault::UnexpectedReply,
        });
    }
    writeln!(
        d.trace,
        "end free={} spent={} child=Closed",
        parent.free, parent.spent
    )
    .expect("string write");
    Ok(d.trace)
}

/// Run all seeds, retaining one full trace per distinct schedule and profile.
/// The caller can supply a source-tree identifier for attribution, never certification.
pub fn campaign(tree: &str) -> Result<Evidence<Simulated, String>, String> {
    if tree != "unbound" && (tree.len() != 40 || !tree.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("expected a Git tree ID or unbound".into());
    }
    let mut output = format!("spark-v1 Simulated tree={tree}\n");
    for page in [4096, 16384] {
        let mut seen = BTreeSet::new();
        for seed in 0..64 {
            let order = schedule(seed);
            let run =
                || execute(order).map_err(|f| format!("page={page} seed={seed} {order:?} {f:?}"));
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
    if (expected_tree != "unbound"
        && (expected_tree.len() != 40 || !expected_tree.bytes().all(|b| b.is_ascii_hexdigit())))
        || lines.next() != Some((0, header.as_str()))
    {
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
            let trace = execute(*order).map_err(|e| format!("page={page} seed={seed} {e:?}"))?;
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
