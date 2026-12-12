use fos_lab::cpu::{Boundary, Interrupt::*, Stop, Turn, pair_schedule, run};
use std::collections::BTreeSet;
use std::sync::Mutex;

#[test]
fn seeded_four_cpu_execution_replays_each_boundary_and_deadline() {
    use fos_lab::cpu::{Cpu, explore};
    let work = |cpu: &mut Cpu| {
        cpu.yield_now()?;
        let due = 50 + cpu.id() as u64;
        cpu.sleep_until(due)?;
        assert_eq!(cpu.tick(), due);
        Ok(())
    };
    let mut orders = BTreeSet::new();
    for seed in 0..16 {
        let trace = explore(4, seed, 12, work).unwrap();
        assert_eq!(trace.len(), 12);
        let recorded: Vec<_> = trace.iter().map(|turn| turn.cpu).collect();
        assert_eq!(run(4, &recorded, work).unwrap(), trace);
        assert_eq!(explore(4, seed, 12, work).unwrap(), trace);
        orders.insert(recorded);
    }
    assert!(orders.len() > 1);
    assert_eq!(explore(4, 0, 11, work), Err(Stop::TurnLimit));
}

#[test]
fn virtual_time_never_reuses_the_last_tick() {
    let result = run(1, &[0, 0, 0], |cpu| {
        cpu.sleep_until(u64::MAX)?;
        assert_eq!(cpu.tick(), u64::MAX);
        cpu.yield_now()?;
        panic!("clock must stop the CPU before it can run again");
    });
    assert_eq!(result, Err(Stop::ClockExhausted));
}

#[derive(Default)]
struct WaitQueue {
    ready: bool,
    sleeping: bool,
}

fn run_wake(order: &[usize], broken: bool) -> (Vec<Turn>, bool) {
    let queue = Mutex::new(WaitQueue::default());
    let trace = run(2, order, |cpu| {
        if cpu.id() == 0 {
            // Take the observation before the yield. A real stack-local value
            // must survive while CPU 1 publishes readiness.
            let observed = queue.lock().unwrap().ready;
            cpu.yield_now()?;
            let mut q = queue.lock().unwrap();
            if !observed && (broken || !q.ready) {
                q.sleeping = true;
            }
        } else {
            let mut q = queue.lock().unwrap();
            q.ready = true;
            q.sleeping = false;
        }
        Ok(())
    })
    .unwrap();
    let q = queue.into_inner().unwrap();
    assert!(q.ready);
    (trace, q.sleeping)
}

#[test]
fn discover_and_replay_lost_wakeup_then_verify_the_recheck() {
    let mut orders = BTreeSet::new();
    for seed in 0..64 {
        let order = pair_schedule(seed);
        let (trace, stranded) = run_wake(&order, true);
        let recorded: Vec<_> = trace.iter().map(|t| t.cpu).collect();
        assert_eq!(recorded, order);
        assert_eq!(stranded, order == [0, 1, 0]);
        assert_eq!(run_wake(&recorded, true), (trace.clone(), stranded));
        assert_eq!(run_wake(&recorded, false), (trace, false));
        orders.insert(order);
    }
    assert_eq!(orders.len(), 3);
}

#[test]
fn actual_same_stack_reentrancy_masking_and_priority() {
    let held = Mutex::new(());
    run(1, &[0], |cpu| {
        let original = std::thread::current().id();
        let lock = held.lock().unwrap();
        assert!(cpu.inject(Irq(1), |cpu| {
            assert_eq!(std::thread::current().id(), original);
            assert!(
                held.try_lock().is_err(),
                "must catch re-entry on a held lock"
            );
            assert!(!cpu.inject(Irq(1), |_| unreachable!())?);
            assert!(cpu.inject(Irq(2), |_| Ok(()))?);
            cpu.mask(true);
            assert!(!cpu.inject(Irq(3), |_| unreachable!())?);
            assert!(cpu.inject(Nmi, |cpu| {
                assert!(!cpu.inject(Nmi, |_| unreachable!())?);
                Ok(())
            })?);
            Ok(())
        })?);
        cpu.mask(true);
        assert!(!cpu.inject(Irq(4), |_| unreachable!())?);
        drop(lock);
        cpu.mask(false);
        assert!(cpu.inject(Irq(4), |_| {
            assert!(held.try_lock().is_ok());
            Ok(())
        })?);
        Ok(())
    })
    .unwrap();
}

#[test]
fn jump_to_timer_deadlines_and_fail_closed_on_invalid_replay() {
    let timer = |cpu: &mut fos_lab::cpu::Cpu| cpu.sleep_until([90, 50][cpu.id()]);
    let trace = run(2, &[0, 1, 1, 0], timer).unwrap();
    assert_eq!(
        trace.iter().map(|t| t.tick).collect::<Vec<_>>(),
        [0, 1, 50, 90]
    );
    assert_eq!(trace[2].boundary, Boundary::Exit);
    assert_eq!(run(2, &[0, 1, 0], timer), Err(Stop::Sleeping));
    assert_eq!(run(2, &[0], timer), Err(Stop::Incomplete));
    assert_eq!(run(1, &[0, 0], |_| Ok(())), Err(Stop::AlreadyExited));
    assert_eq!(run(1, &[1], timer), Err(Stop::InvalidCpu));
}

#[test]
fn nesting_limit_restores_the_interrupted_cpu_on_error() {
    fn nested(cpu: &mut fos_lab::cpu::Cpu, level: u8) -> Result<(), Stop> {
        cpu.inject(Irq(level), |cpu| nested(cpu, level + 1))?;
        Ok(())
    }
    run(1, &[0], |cpu| {
        assert_eq!(nested(cpu, 1), Err(Stop::NestingLimit));
        assert!(cpu.inject(Irq(1), |_| Ok(()))?);
        Ok(())
    })
    .unwrap();
}
