//! Deterministic model exploration. Generate an entire input before observing any reply.
use crate::{Simulated, cpu::draw, oracle, simulated};
use fos_reference::{Decision, Handle, Model, Op, Phase, ROOT, Refusal, Rights};
use fos_seam::Evidence;
use std::fmt::Write;

const SEEDS: u64 = 16_384;
const STEPS: usize = 64;

fn schedule(mut seed: u64) -> [Op; STEPS] {
    use Op::*;
    let mut next = || draw(&mut seed);
    let mut mask = Rights::READ;
    for bit in [Rights::WRITE, Rights::TRANSFER, Rights::REVOKE] {
        if next() & 1 != 0 {
            mask = mask.with(bit);
        }
    }
    let original = Handle {
        slot: 0,
        generation: 1,
    };
    let alias = Handle {
        slot: 1,
        generation: 1,
    };
    let foreign = Handle {
        slot: 2,
        generation: 1,
    };
    let reused = Handle {
        slot: 0,
        generation: 2,
    };
    let mut ops = vec![
        Carve(ROOT, 8 + next() % 9),
        Carve(ROOT, 8),
        Carve(1, 4),
        Create(1, next()),
        Duplicate(original, mask),
        Transfer(original, 2),
        Create(3, next()),
        Reserve(3, 1 + next() % 4),
        Reserve(2, 0),
    ];
    // Keep the transferred reference until the first close. Contest its object
    // via the alias, and independently race the nested ticket with cancellation.
    let start = ops.len();
    ops.extend([
        Commit(0),
        Cancel(1),
        Write(alias, next()),
        Transfer(alias, 3),
        Revoke(alias),
        Read(original),
    ]);
    for _ in 0..34 {
        let id = 1 + (next() % 4) as usize;
        let h = [
            original,
            alias,
            reused,
            Handle {
                slot: 3,
                generation: 1,
            },
        ][(next() % 4) as usize];
        ops.push(match next() % 14 {
            0 => Create(id, next()),
            1 => Duplicate(h, mask),
            2 => Release(h),
            3 => Transfer(h, id),
            4 => Write(h, next()),
            5 => Spend(id, next() % 10),
            6 => Reserve(id, u64::MAX),
            7 => Abort(2),
            8 => Cancel(ROOT),
            9 => Close(id),
            10 => Revoke(h),
            11 => Read(foreign),
            _ => Read(h),
        });
    }
    for i in (start + 1..ops.len()).rev() {
        ops.swap(i, start + (next() % (i - start + 1) as u64) as usize);
    }
    ops.extend([
        Drain(1),
        Drain(3),
        Finalize(1),
        Abort(0),
        Finalize(3),
        Close(3),
    ]);
    let home = [Finalize(1), Close(1)];
    let receiver = [
        Cancel(2),
        Drain(2),
        Finalize(2),
        Abort(1),
        Finalize(2),
        Close(2),
    ];
    if next() & 1 == 0 {
        ops.extend(home);
        ops.push(Read(foreign));
        ops.extend(receiver);
    } else {
        ops.extend(receiver);
        ops.push(Read(foreign));
        ops.extend(home);
    }
    ops.try_into().expect("objects-v1 schedule length")
}

/// A single seed prints each reply. The full corpus counts observed outcomes,
/// including the difference between a revoked foreign object and a stale slot.
pub fn campaign(tree: &str, seed: Option<u64>) -> Result<Evidence<Simulated, String>, String> {
    crate::validate_tree(tree)?;
    let seeds = seed.map_or(0..=SEEDS - 1, |n| n..=n);
    let selection = seed.map_or_else(|| "corpus".into(), |n| format!("seed={n}"));
    let mut output =
        format!("objects-v1 Simulated subject=fos-reference tree={tree} {selection}\n");
    let (mut runs, mut passed, mut refused, mut committed, mut home_first) = (0, 0, 0, 0, 0);
    for n in seeds {
        let ops = schedule(n);
        let mut model = Model::new(32);
        let mut first_closed = None;
        for (i, &op) in ops.iter().enumerate() {
            let before = model.state().clone();
            let reply = model.step(op);
            let after = model.state();
            let step = i + 1;
            let failure = |why| {
                format!(
                    "objects-v1 seed={n} step={step} {why} prefix={:?} reply={reply:?} before={before:?} after={after:?}",
                    &ops[..step]
                )
            };
            oracle::check(&before, op, reply, after)
                .map_err(|fault| failure(format!("{fault:?}")))?;
            if seed.is_some() {
                writeln!(output, "seed={n} step={step} {op:?} {reply:?}").expect("string write");
            }
            if reply.is_ok() {
                passed += 1;
                if let Op::Close(id @ (1 | 2)) = op {
                    first_closed.get_or_insert(id);
                }
            } else {
                refused += 1;
            }
            if first_closed.is_some() && matches!(op, Op::Read(_)) {
                let expected = if first_closed == Some(1) {
                    Refusal::Revoked
                } else {
                    Refusal::Stale
                };
                if reply != Err(expected) {
                    return Err(failure("foreign reference survived retirement".into()));
                }
                home_first += u64::from(first_closed == Some(1));
            }
        }
        let state = model.state();
        if !state.entries.is_empty()
            || state.accounts[1..].iter().any(|a| a.phase != Phase::Closed)
            || state
                .tickets
                .iter()
                .any(|t| t.decision == Decision::Reserved)
        {
            return Err(format!("seed={n} incomplete retirement {state:?}"));
        }
        committed += u64::from(state.tickets[0].decision == Decision::Committed);
        runs += 1;
    }
    let aborted = runs - committed;
    let receiver_first = runs - home_first;
    let steps = passed + refused;
    if seed.is_none()
        && (runs != SEEDS
            || steps != SEEDS * STEPS as u64
            || [
                passed,
                refused,
                committed,
                aborted,
                home_first,
                receiver_first,
            ]
            .contains(&0))
    {
        return Err("objects-v1 incomplete outcome coverage".into());
    }
    writeln!(output, "seeds={runs} steps={steps} accepted={passed} refused={refused} committed={committed} aborted={aborted} home_first={home_first} receiver_first={receiver_first}").expect("string write");
    Ok(simulated(output))
}

/// The caller selects both inputs. A recording cannot choose its own seed.
pub fn replay(record: &str, tree: &str, seed: u64) -> Result<(), String> {
    let expected = campaign(tree, Some(seed))?;
    crate::compare_trace("object", record, expected.value())
}
