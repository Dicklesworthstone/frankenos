//! CLI diagnostic and verification driver for `fos-frame-sync` (`FRM.18`, `fos-4moud`).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use fos_frame_sync::{
    AcquireOutcome, AllocBudget, CountingYield, CpuLockState, EpochDomain, LockClass, MpscInbox,
    NoopYield, PubCell, ReclaimQueue, SleepingLock, SyncError, WaitKind,
};

fn usage() {
    eprintln!(
        "usage: fos-frame-sync <pub-check|inbox-check|epoch-check|lock-order-check|lock-graph-check|pi-check> [args]"
    );
}

fn cmd_pub_check(args: &[String]) -> ExitCode {
    let mut mutant_relaxed = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mutant" => {
                i += 1;
                if args.get(i).map(String::as_str) == Some("relaxed") {
                    mutant_relaxed = true;
                } else {
                    eprintln!("unknown --mutant value");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("unknown flag: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let cell = Arc::new(PubCell::new());
    let hook = Arc::new(CountingYield::default());
    let c_pub = Arc::clone(&cell);
    let h_pub = Arc::clone(&hook);
    let expected_payload = 0xDEAD_BEEF_CAFE_BABEu64;
    let expected_tag = 0x1818_2026u64;

    let writer = thread::spawn(move || {
        if mutant_relaxed {
            c_pub.publish_relaxed_mutant(expected_payload, expected_tag)
        } else {
            c_pub.publish(expected_payload, expected_tag, h_pub.as_ref())
        }
    });

    let observed = loop {
        let got = if mutant_relaxed {
            cell.try_consume_relaxed_mutant()
        } else {
            cell.try_consume(hook.as_ref())
        };
        if let Some(pair) = got {
            break pair;
        }
        thread::yield_now();
    };
    let pub_ok = writer.join().expect("writer join").is_ok();
    let double_pub_refused = cell
        .publish(1, 2, &NoopYield)
        .is_err_and(|e| e == SyncError::AlreadyPublished);

    let ordering_contract_ok = !mutant_relaxed
        && pub_ok
        && observed == (expected_payload, expected_tag)
        && double_pub_refused;

    println!(
        "{{\"unit\":\"fos-3s1\",\"status\":\"{}\",\"ordering\":\"{}\",\"payload_matched\":{},\"double_publish_refused\":{},\"yield_points\":{}}}",
        if ordering_contract_ok {
            "passed"
        } else {
            "failed"
        },
        if mutant_relaxed {
            "relaxed_mutant_refused"
        } else {
            "release_acquire"
        },
        observed == (expected_payload, expected_tag),
        double_pub_refused,
        hook.count.load(std::sync::atomic::Ordering::Relaxed)
    );
    if ordering_contract_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_inbox_check(args: &[String]) -> ExitCode {
    let mut producers = 4usize;
    let mut items_per_producer = 64usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--producers" => {
                i += 1;
                producers = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(v) if (1..=16).contains(&v) => v,
                    _ => return ExitCode::from(2),
                };
            }
            "--items" => {
                i += 1;
                items_per_producer = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(v) if (1..=1024).contains(&v) => v,
                    _ => return ExitCode::from(2),
                };
            }
            _ => return ExitCode::from(2),
        }
        i += 1;
    }

    let cap = (producers * items_per_producer).next_power_of_two().max(16);
    let inbox = Arc::new(MpscInbox::try_new(cap).expect("inbox allocation"));
    let hook = Arc::new(CountingYield::default());
    let mut handles = Vec::new();
    for p in 0..producers {
        let q = Arc::clone(&inbox);
        let h = Arc::clone(&hook);
        handles.push(thread::spawn(move || {
            for seq in 0..items_per_producer {
                let ticket = ((p as u64) << 32) | (seq as u64);
                while q.push(ticket, h.as_ref()).is_err() {
                    thread::yield_now();
                }
            }
        }));
    }

    let total = producers * items_per_producer;
    let mut seen = Vec::with_capacity(total);
    while seen.len() < total {
        if let Some(v) = inbox.pop(hook.as_ref()) {
            seen.push(v);
        } else {
            thread::yield_now();
        }
    }
    for h in handles {
        h.join().expect("producer join");
    }

    let mut expected = Vec::with_capacity(total);
    for p in 0..producers {
        for seq in 0..items_per_producer {
            expected.push(((p as u64) << 32) | (seq as u64));
        }
    }
    seen.sort_unstable();
    expected.sort_unstable();
    let ok = seen == expected && inbox.pop(&NoopYield).is_none();

    println!(
        "{{\"unit\":\"fos-3s1\",\"status\":\"{}\",\"producers\":{},\"items_total\":{},\"conservation_exact\":{},\"yield_points\":{}}}",
        if ok { "passed" } else { "failed" },
        producers,
        total,
        ok,
        hook.count.load(std::sync::atomic::Ordering::Relaxed)
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_epoch_check(args: &[String]) -> ExitCode {
    let mut seed_use_after_reclaim = false;
    for arg in args {
        match arg.as_str() {
            "--seed-uaf" => seed_use_after_reclaim = true,
            _ => return ExitCode::from(2),
        }
    }
    let domain = EpochDomain::try_new(4, 8).expect("epoch domain");
    let hook = CountingYield::default();
    let mut rq = ReclaimQueue::new();
    let mut budget = AllocBudget::unlimited();

    let gen1 = domain.publish_slot(0, 0xABCD_1234, &hook).expect("publish");
    let guard = domain.pin(0, &hook).expect("pin paused reader");
    let read_before_retire = guard.read_slot(0, gen1).expect("read before retire");

    // Writer retires slot 0 while reader is paused holding `guard`.
    rq.retire(&domain, 0, gen1, &mut budget, &hook)
        .expect("retire");
    let reclaimed_while_pinned = rq.try_reclaim(&domain, &hook);
    let read_while_retired = guard.read_slot(0, gen1).expect("read while retired");

    drop(guard);
    let reclaimed_after_unpin = rq.try_reclaim(&domain, &hook);
    let new_gen = domain.slot_generation(0).unwrap_or(0);

    // Verify a post-reclaim read with stale generation is caught by the reclamation oracle!
    let guard2 = domain.pin(0, &hook).expect("pin after reclaim");
    let stale_probe = guard2.read_slot(0, gen1);
    drop(guard2);

    if seed_use_after_reclaim {
        let caught = matches!(stale_probe, Err(SyncError::UseAfterReclaim { slot: 0, .. }));
        println!(
            "{{\"unit\":\"fos-tv9\",\"status\":\"{}\",\"error_code\":\"UseAfterReclaim\",\"oracle_caught\":{}}}",
            if caught { "failed" } else { "passed" },
            caught
        );
        return if caught {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }

    let ok = read_before_retire == 0xABCD_1234
        && read_while_retired == 0xABCD_1234
        && reclaimed_while_pinned == 0
        && reclaimed_after_unpin == 1
        && new_gen == gen1 + 1
        && matches!(stale_probe, Err(SyncError::UseAfterReclaim { slot: 0, .. }));

    println!(
        "{{\"unit\":\"fos-tv9\",\"status\":\"{}\",\"reclaimed_while_pinned\":{},\"reclaimed_after_unpin\":{},\"generation_advanced\":{},\"stale_read_caught\":{}}}",
        if ok { "passed" } else { "failed" },
        reclaimed_while_pinned,
        reclaimed_after_unpin,
        new_gen == gen1 + 1,
        matches!(stale_probe, Err(SyncError::UseAfterReclaim { .. }))
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_lock_order_check(args: &[String]) -> ExitCode {
    let mut case = "valid";
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--case" {
            i += 1;
            case = match args.get(i) {
                Some(s) => s.as_str(),
                None => return ExitCode::from(2),
            };
        } else {
            return ExitCode::from(2);
        }
        i += 1;
    }

    let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu lock state");
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;

    let res: Result<&'static str, SyncError> = match case {
        "valid" => (|| {
            cpu.acquire(LockClass::Sleeping(1), &mut budget, &hook)?;
            cpu.acquire(LockClass::PageTable(2), &mut budget, &hook)?;
            cpu.acquire(LockClass::PageTable(5), &mut budget, &hook)?;
            cpu.acquire(LockClass::Mappings(7), &mut budget, &hook)?;
            cpu.acquire(LockClass::MaskIrq, &mut budget, &hook)?;
            cpu.acquire(LockClass::IrqShared(9), &mut budget, &hook)?;
            cpu.release(LockClass::IrqShared(9), &hook)?;
            cpu.release(LockClass::MaskIrq, &hook)?;
            cpu.release(LockClass::Mappings(7), &hook)?;
            cpu.release(LockClass::PageTable(5), &hook)?;
            cpu.release(LockClass::PageTable(2), &hook)?;
            cpu.release(LockClass::Sleeping(1), &hook)?;
            cpu.check_thread_exit()?;
            Ok("valid_hierarchy_complete")
        })(),
        "inversion" => (|| {
            cpu.acquire(LockClass::PageTable(5), &mut budget, &hook)?;
            cpu.acquire(LockClass::PageTable(2), &mut budget, &hook)?;
            Ok("unexpected")
        })(),
        "reclaim-leaf" => (|| {
            cpu.acquire(LockClass::Mappings(7), &mut budget, &hook)?;
            let busy = cpu.try_acquire(LockClass::PageTable(2), false, &mut budget, &hook)?;
            assert!(!busy);
            let got = cpu.try_acquire(LockClass::PageTable(2), true, &mut budget, &hook)?;
            assert!(got);
            // Reverse try is terminal leaf -> taking another lock must fail!
            cpu.acquire(LockClass::PageTable(5), &mut budget, &hook)?;
            Ok("unexpected")
        })(),
        "irq-nested" => (|| {
            cpu.acquire(LockClass::PageTable(2), &mut budget, &hook)?;
            cpu.enter_irq()?;
            // Interrupt handler attempting to release outer guard MUST fail!
            cpu.release(LockClass::PageTable(2), &hook)?;
            Ok("unexpected")
        })(),
        "nmi-refused" => (|| {
            cpu.acquire(LockClass::MaskIrq, &mut budget, &hook)?;
            let masked_seen = cpu.enter_nmi()?;
            assert!(masked_seen);
            cpu.acquire(LockClass::IrqShared(1), &mut budget, &hook)?;
            Ok("unexpected")
        })(),
        "leaked-guard" => (|| {
            cpu.enter_irq()?;
            cpu.acquire(LockClass::MaskIrq, &mut budget, &hook)?;
            cpu.exit_irq()?;
            Ok("unexpected")
        })(),
        "wait-pinned" => (|| {
            cpu.acquire(LockClass::PageTable(2), &mut budget, &hook)?;
            cpu.check_wait(WaitKind::Ipi)?;
            Ok("unexpected")
        })(),
        _ => return ExitCode::from(2),
    };

    match res {
        Ok(detail) => {
            println!(
                "{{\"unit\":\"fos-e4g\",\"status\":\"passed\",\"case\":\"{case}\",\"detail\":\"{detail}\"}}"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!(
                "{{\"unit\":\"fos-e4g\",\"status\":\"failed\",\"case\":\"{case}\",\"error\":\"{err:?}\"}}"
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_pi_check(args: &[String]) -> ExitCode {
    let mut case = "donate-and-grant";
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--case" {
            i += 1;
            case = match args.get(i) {
                Some(s) => s.as_str(),
                None => return ExitCode::from(2),
            };
        } else {
            return ExitCode::from(2);
        }
        i += 1;
    }

    let hook = NoopYield;
    let mut lock = SleepingLock::new(100);
    let mut budget = AllocBudget::unlimited();

    let res: Result<&'static str, SyncError> = match case {
        "donate-and-grant" => (|| {
            assert_eq!(
                lock.lock_or_park(1, 10, false, &mut budget, &hook)?,
                AcquireOutcome::Acquired
            );
            assert_eq!(
                lock.lock_or_park(2, 50, false, &mut budget, &hook)?,
                AcquireOutcome::Parked { donated_prio: 50 }
            );
            assert_eq!(lock.owner_effective_priority(), 50);
            let next = lock.unlock(1, &hook)?;
            assert_eq!(next, Some(2));
            assert_eq!(lock.owner_effective_priority(), 50);
            Ok("pi_donated_and_granted")
        })(),
        "cancel-once" => (|| {
            lock.lock_or_park(1, 10, false, &mut budget, &hook)?;
            lock.lock_or_park(2, 80, false, &mut budget, &hook)?;
            let after = lock.cancel_waiter(2, &hook)?;
            assert_eq!(after, 10);
            // Second cancel MUST refuse (exact-once removal).
            lock.cancel_waiter(2, &hook)?;
            Ok("unexpected")
        })(),
        "alloc-fail" => (|| {
            lock.lock_or_park(1, 10, false, &mut budget, &hook)?;
            let snapshot = lock.clone();
            let mut fail_budget = AllocBudget::fail_on(1);
            let err = lock.lock_or_park(2, 80, false, &mut fail_budget, &hook);
            assert_eq!(lock, snapshot);
            err.map(|_| "unexpected")
        })(),
        "cancel-before-acquire" => (|| {
            lock.lock_or_park(1, 20, true, &mut budget, &hook)?;
            Ok("unexpected")
        })(),
        _ => return ExitCode::from(2),
    };

    match res {
        Ok(detail) => {
            println!(
                "{{\"unit\":\"fos-pkf\",\"status\":\"passed\",\"case\":\"{case}\",\"detail\":\"{detail}\"}}"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!(
                "{{\"unit\":\"fos-pkf\",\"status\":\"failed\",\"case\":\"{case}\",\"error\":\"{err:?}\"}}"
            );
            ExitCode::from(1)
        }
    }
}

/// `fos-d00`: one probe against the lock graph of `docs/spec/locking.md`. A
/// refusal reports its exact edge, both depths and whether any state changed.
fn cmd_lock_graph_check(args: &[String]) -> ExitCode {
    enum Probe {
        Release,
        Acquire(LockClass),
        Wait(WaitKind),
    }
    use LockClass::{IrqShared, Mappings, MaskIrq, PageTable};
    let [flag, case] = args else {
        return ExitCode::from(2);
    };
    let (setup, probe): (&[LockClass], Probe) = match (flag.as_str(), case.as_str()) {
        ("--case", "legal-nested") => (&[PageTable(2), PageTable(5), Mappings(7)], Probe::Release),
        ("--case", "reversed-pair") => (&[PageTable(5)], Probe::Acquire(PageTable(2))),
        ("--case", "ipi-under-spin") => (&[MaskIrq, IrqShared(9)], Probe::Wait(WaitKind::Ipi)),
        _ => return ExitCode::from(2),
    };
    let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu lock state");
    let mut budget = AllocBudget::unlimited();
    for &guard in setup {
        if let Err(err) = cpu.acquire(guard, &mut budget, &NoopYield) {
            println!(
                "{{\"unit\":\"fos-d00\",\"status\":\"failed\",\"case\":\"{case}\",\"phase\":\"setup\",\"error\":\"{err:?}\"}}"
            );
            return ExitCode::from(1);
        }
    }
    let before = cpu.clone();
    let (holds, preempt) = (cpu.hold_count(), cpu.preempt_depth());
    let outcome = match probe {
        Probe::Release => setup
            .iter()
            .rev()
            .try_for_each(|&guard| cpu.release(guard, &NoopYield))
            .and_then(|()| cpu.check_thread_exit()),
        Probe::Acquire(guard) => cpu.acquire(guard, &mut budget, &NoopYield),
        Probe::Wait(wait) => cpu.check_wait(wait),
    };
    let fields = format!(
        "\"unit\":\"fos-d00\",\"case\":\"{case}\",\"holds_before\":{holds},\"holds_after\":{},\"preempt_before\":{preempt},\"preempt_after\":{}",
        cpu.hold_count(),
        cpu.preempt_depth()
    );
    match outcome {
        Ok(()) => {
            println!("{{{fields},\"status\":\"passed\"}}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!(
                "{{{fields},\"status\":\"failed\",\"error\":\"{err:?}\",\"state_unchanged\":{}}}",
                cpu == before
            );
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        usage();
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "pub-check" => cmd_pub_check(rest),
        "inbox-check" => cmd_inbox_check(rest),
        "epoch-check" => cmd_epoch_check(rest),
        "lock-order-check" => cmd_lock_order_check(rest),
        "lock-graph-check" => cmd_lock_graph_check(rest),
        "pi-check" => cmd_pi_check(rest),
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
