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

/// CPUs that wait for their turn, or for the first one, leave when another CPU fails or panics.
#[test]
fn a_cpu_that_fails_or_panics_lets_the_others_go() {
    use fos_lab::cpu::explore;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, mpsc::channel};
    use std::{panic, thread, time::Duration};

    for (at, panics) in [(0, false), (0, true), (9, false), (9, true)] {
        let inside = Arc::new(AtomicUsize::new(0));
        let (tell, told) = channel();
        let count = Arc::clone(&inside);
        let late = Arc::new(AtomicUsize::new(0));
        let turns = Arc::clone(&late);
        thread::spawn(move || {
            let over = AtomicBool::new(false);
            let ran = panic::catch_unwind(|| {
                explore(3, 5, 100, |cpu| {
                    struct Inside<'a>(&'a AtomicUsize);
                    impl Drop for Inside<'_> {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, SeqCst);
                        }
                    }
                    count.fetch_add(1, SeqCst);
                    let _inside = Inside(&count);
                    loop {
                        // Nobody gets a turn after the one that ends the run.
                        turns.fetch_add(usize::from(over.load(SeqCst)), SeqCst);
                        if cpu.id() == 0 && cpu.tick() >= at {
                            over.store(true, SeqCst);
                            assert!(!panics, "planned");
                            return Err(Stop::NestingLimit);
                        }
                        cpu.yield_now()?;
                    }
                })
            });
            tell.send(ran.map_err(|_| "panicked")).unwrap();
        });
        // Only a run that hangs takes this long.
        let ran = told.recv_timeout(Duration::from_secs(60));
        let ran = ran.expect("a CPU waits for ever");
        assert_eq!(ran.is_err(), panics, "tick {at}");
        assert!(panics || ran == Ok(Err(Stop::NestingLimit)));
        assert_eq!(
            (inside.load(SeqCst), late.load(SeqCst)),
            (0, 0),
            "tick {at}"
        );
    }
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

#[test]
fn unified_timer_io_and_cpu_wake_explore_both_orders_and_replay_exact() {
    use fos_lab::cpu::scheduler::{
        Decision, EventKind, EventOutcome, SchedulerStop, explore_unified, replay_unified,
    };

    let scenario = |seed: u64| {
        explore_unified(
            1,
            seed,
            32,
            |sched| {
                sched.schedule_timer(1, 50, |_, h| h.note("timer-1"))?;
                sched.schedule_io(1, 50, |tick, h| {
                    h.note("io-1")?;
                    h.schedule_task_wake(1, tick, |_, h2| h2.note("wake-1"))?;
                    h.wake_cpu(0, tick)?;
                    Ok(())
                })
            },
            |cpu| {
                cpu.scheduler().note("cpu0-park")?;
                cpu.park()?;
                cpu.scheduler().note("cpu0-resumed")?;
                Ok(())
            },
        )
    };

    let mut timer_first_seed = None;
    let mut io_first_seed = None;
    let mut timer_before_cpu_wake = false;
    let mut cpu_wake_before_timer = false;

    for seed in 0..32 {
        let run1 = scenario(seed).unwrap();
        let run2 = scenario(seed).unwrap();
        assert_eq!(run1, run2);
        assert_eq!(run1.seed, seed);
        assert_eq!(run1.format_trace(), run2.format_trace());

        // Exact replay on the recorded decision script must match identically.
        let replayed = replay_unified(
            1,
            seed,
            &run1,
            |sched| {
                sched.schedule_timer(1, 50, |_, h| h.note("timer-1"))?;
                sched.schedule_io(1, 50, |tick, h| {
                    h.note("io-1")?;
                    h.schedule_task_wake(1, tick, |_, h2| h2.note("wake-1"))?;
                    h.wake_cpu(0, tick)?;
                    Ok(())
                })
            },
            |cpu| {
                cpu.scheduler().note("cpu0-park")?;
                cpu.park()?;
                cpu.scheduler().note("cpu0-resumed")?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(replayed, run1);

        let pos_timer = run1
            .decisions
            .iter()
            .position(|d| d.chosen == EventKind::RuntimeTimer(1))
            .unwrap();
        let pos_io = run1
            .decisions
            .iter()
            .position(|d| d.chosen == EventKind::IoCompletion(1))
            .unwrap();
        let pos_cpu_resume = run1
            .decisions
            .iter()
            .rposition(|d| d.chosen == EventKind::Cpu(0))
            .unwrap();
        if pos_timer < pos_io {
            timer_first_seed.get_or_insert(seed);
            timer_before_cpu_wake = true;
        } else {
            io_first_seed.get_or_insert(seed);
            if pos_cpu_resume < pos_timer {
                cpu_wake_before_timer = true;
            }
        }
    }

    assert!(timer_first_seed.is_some(), "must observe timer before I/O");
    assert!(io_first_seed.is_some(), "must observe I/O before timer");
    assert!(
        timer_before_cpu_wake && cpu_wake_before_timer,
        "must explore both timer-before-CPU-wake and CPU-wake-before-timer orders"
    );

    // Negative control: splice a foreign wake between valid events -> rejected at that exact index.
    let good = scenario(io_first_seed.unwrap()).unwrap();
    let mut spliced = good.clone();
    spliced.decisions.insert(
        2,
        Decision {
            step: 2,
            tick: good.decisions[2].tick,
            eligible: good.decisions[2].eligible.clone(),
            chosen: EventKind::TaskWake(999),
            outcome: EventOutcome::TaskWoken,
            notes: vec![],
        },
    );
    let err = replay_unified(
        1,
        io_first_seed.unwrap(),
        &spliced,
        |sched| {
            sched.schedule_timer(1, 50, |_, h| h.note("timer-1"))?;
            sched.schedule_io(1, 50, |tick, h| {
                h.note("io-1")?;
                h.schedule_task_wake(1, tick, |_, h2| h2.note("wake-1"))?;
                h.wake_cpu(0, tick)?;
                Ok(())
            })
        },
        |cpu| {
            cpu.scheduler().note("cpu0-park")?;
            cpu.park()?;
            cpu.scheduler().note("cpu0-resumed")?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, SchedulerStop::ReplayMismatch { step: 2, .. }),
        "expected exact step-2 mismatch, got {err:?}"
    );
}

#[test]
fn unified_rejects_a_swapped_ready_wake_before_dispatch() {
    use fos_lab::cpu::scheduler::{
        EventKind, SchedulerHandle, SchedulerStop, explore_unified, replay_unified,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    // At tick zero the CPU wins against wake 1. Swap just the deadlines.
    // Both wakes are ready at tick one, so every later decision can agree.
    let setup = |first, second| {
        move |h: &SchedulerHandle| {
            h.schedule_task_wake(1, first, |_, _| Ok(()))?;
            h.schedule_task_wake(2, second, |_, _| Ok(()))
        }
    };
    let good = explore_unified(1, 2, 3, setup(0, 1), |_| Ok(())).unwrap();
    assert_eq!(good.decisions[0].chosen, EventKind::Cpu(0));
    assert_eq!(
        good.decisions[0].eligible,
        [EventKind::Cpu(0), EventKind::TaskWake(1)]
    );
    assert!(
        good.format_trace()
            .contains("tick=0 eligible=2 ready=cpu:0,wake:1 chosen=cpu:0")
    );
    assert_eq!(
        replay_unified(1, 2, &good, setup(0, 1), |_| Ok(())),
        Ok(good.clone())
    );
    let dispatched = AtomicBool::new(false);
    let changed = replay_unified(1, 2, &good, setup(1, 0), |_| {
        dispatched.store(true, Ordering::Relaxed);
        Ok(())
    });
    assert!(
        matches!(changed, Err(SchedulerStop::ReplayMismatch { step: 0, .. })),
        "{changed:?}"
    );
    assert!(!dispatched.load(Ordering::Relaxed));
}

#[test]
fn unified_failure_revokes_saved_handles_and_drops_pending_actions() {
    use fos_lab::cpu::scheduler::{SchedulerStop, explore_unified};
    use std::sync::Arc;

    for fail_in_setup in [true, false] {
        let marker = Arc::new(());
        let pending = Arc::downgrade(&marker);
        let mut saved = None;
        let failed = explore_unified(
            1,
            2,
            4,
            |h| {
                saved = Some(h.clone());
                let retained = h.clone();
                h.schedule_timer(7, 20, move |_, _| {
                    drop((retained, marker));
                    Ok(())
                })?;
                if fail_in_setup {
                    return Err(SchedulerStop::Cpu(Stop::Incomplete));
                }
                h.schedule_io(8, 1, |_, _| Err(SchedulerStop::Cpu(Stop::Incomplete)))
            },
            |_| Ok(()),
        );
        assert_eq!(failed, Err(SchedulerStop::Cpu(Stop::Incomplete)));
        let handle = saved.unwrap();
        assert_eq!(handle.runner_probe().active_count(), 0);
        assert!(matches!(
            handle.note("after failure"),
            Err(SchedulerStop::ForeignRunner { holder: None, .. })
        ));
        assert!(
            pending.upgrade().is_none(),
            "undispatched callback kept its capture alive"
        );
    }
}

#[test]
fn unified_single_runner_rejects_extra_concurrent_host_participant() {
    use fos_lab::cpu::scheduler::{EventKind, SchedulerStop, UnifiedCpu, explore_unified};

    // The extra participant never opts in to any check: it only performs an
    // ordinary scheduler call while CPU 0 holds the baton. Its error is
    // discarded, so the run itself must fail.
    let scenario = |rogue: bool| {
        move |cpu: &mut UnifiedCpu| {
            let handle = cpu.scheduler().clone();
            if rogue {
                let refused = std::thread::spawn(move || handle.note("rogue"))
                    .join()
                    .unwrap();
                assert!(matches!(refused, Err(SchedulerStop::ForeignRunner { .. })));
            }
            cpu.scheduler().note("cpu0")?;
            cpu.yield_now()
        }
    };
    let setup = |s: &fos_lab::cpu::scheduler::SchedulerHandle| {
        s.schedule_timer(1, 1, |_, h| h.note("timer-1"))
    };

    let control = explore_unified(1, 7, 8, setup, scenario(false)).unwrap();
    let notes: Vec<_> = control.decisions.iter().flat_map(|d| &d.notes).collect();
    assert_eq!(notes, ["cpu0", "timer-1"]);
    let err = explore_unified(1, 7, 8, setup, scenario(true)).unwrap_err();
    assert_eq!(
        err,
        SchedulerStop::ForeignRunner {
            operation: "note",
            holder: Some(EventKind::Cpu(0)),
        }
    );
}

#[test]
fn unified_foreign_thread_cannot_suspend_a_borrowed_cpu() {
    use fos_lab::cpu::scheduler::{EventKind, SchedulerStop, UnifiedCpu, explore_unified};

    // Borrowing the CPU is enough to reach its suspension channel without
    // ever calling a SchedulerHandle method. Ignore the thread's result.
    for operation in ["yield", "sleep", "park"] {
        let result = explore_unified(
            1,
            7,
            3,
            |_| Ok(()),
            |cpu: &mut UnifiedCpu| {
                std::thread::scope(|scope| {
                    let _ = scope
                        .spawn(|| match operation {
                            "yield" => cpu.yield_now(),
                            "sleep" => cpu.sleep_until(9),
                            _ => cpu.park(),
                        })
                        .join()
                        .unwrap();
                });
                Ok(())
            },
        );
        assert_eq!(
            result,
            Err(SchedulerStop::ForeignRunner {
                operation: "suspend",
                holder: Some(EventKind::Cpu(0)),
            }),
            "{operation}"
        );
    }
}

fn check_shootdown_authority() {
    use fos_lab::cpu::mmu::{Asid, MmuError, MmuModel, Perms, PhysFrame, VirtPage};
    let (a, b, p, f, g) = (Asid(3), Asid(4), VirtPage(6), PhysFrame(7), PhysFrame(8));
    let make = || {
        let mut m = MmuModel::new(3);
        m.map_initial(a, p, f, Perms::RW).unwrap();
        m
    };
    let mut m = make();
    m.write_user(1, a, p, 3, 91).unwrap();
    m.read_user(2, a, p, 3).unwrap();
    let t = m.bbm_begin(a, p, &[0, 0]).unwrap();
    m.ack_shootdown(0, t).unwrap();
    let omitted = m.bbm_publish_replacement(t, g, Perms::RO);

    let mut m = make();
    let t = m.bbm_begin(a, p, &[0]).unwrap();
    m.ack_shootdown(0, t).unwrap();
    m.bbm_publish_replacement(t, g, Perms::RW).unwrap();
    m.write_user(0, a, p, 3, 31).unwrap();
    let late_ack = m.ack_shootdown(0, t);
    let pending = m.pending_stores(0);
    let next = m.bbm_begin(a, p, &[0]).unwrap();
    let _ = m.read_user(2, a, p, 3);
    let stale_publish = m.bbm_publish_replacement(t, f, Perms::RW);
    let parked = m.parked_faults(2).to_vec();

    let mut other = make();
    other.write_user(0, a, p, 3, 42).unwrap();
    other.drain_store_buffer(0).unwrap();
    let remap = other.map_initial(a, p, g, Perms::RO);
    let theft = other.map_initial(b, p, f, Perms::RW);
    let mut racing = make();
    racing.map_initial(b, p, g, Perms::RW).unwrap();
    let first = racing.bbm_begin(a, p, &[0]).unwrap();
    racing.write_user(1, b, p, 0, 17).unwrap();
    let foreign = racing.ack_shootdown(1, first);
    racing.ack_shootdown(0, first).unwrap();
    racing.write_user(0, b, p, 1, 23).unwrap();
    let duplicate = racing.ack_shootdown(0, first);
    let second = racing.bbm_begin(b, p, &[]).unwrap();
    let active_page = racing.map_initial(a, p, PhysFrame(9), Perms::RO);
    let active_frame = racing.map_initial(Asid(5), p, f, Perms::RW);
    let contested = racing.bbm_publish_replacement(first, g, Perms::RO);
    assert_eq!(
        (
            omitted,
            late_ack,
            pending,
            stale_publish,
            parked,
            remap.is_err(),
            theft.is_err(),
            other.read_phys(f, 3)
        ),
        (
            Err(MmuError::PrematurePublication {
                ticket_id: 1,
                unacked_cores: vec![1, 2]
            }),
            Err(MmuError::UnknownShootdown(t)),
            1,
            Err(MmuError::UnknownShootdown(t)),
            vec![(a, p)],
            true,
            true,
            Some(42)
        )
    );
    for result in [foreign, duplicate] {
        assert!(result.is_err());
    }
    assert_eq!((racing.pending_stores(0), racing.pending_stores(1)), (1, 1));
    assert!(active_page.is_err() && active_frame.is_err() && contested.is_err());
    // Rejections must not spend a ticket or a generation.
    assert_eq!(racing.bbm_publish_replacement(first, f, Perms::RO), Ok(3));
    racing.ack_shootdown(1, second).unwrap();
    racing.ack_shootdown(0, second).unwrap();
    assert_eq!(
        (racing.read_phys(g, 0), racing.read_phys(g, 1)),
        (Some(17), Some(23))
    );
    assert!(
        racing
            .bbm_publish_replacement(second, f, Perms::RW)
            .is_err()
    );
    assert_eq!(racing.bbm_publish_replacement(second, g, Perms::RO), Ok(4));
    assert_eq!(racing.read_user(2, b, p, 0), Ok(0));
    m.ack_shootdown(0, next).unwrap();
    assert_eq!(m.read_phys(g, 3), Some(31));
    m.bbm_publish_replacement(next, f, Perms::RO).unwrap();
    assert_eq!(m.read_user(2, a, p, 3), Ok(0));

    // A fault late in the buffer must leave the entire acknowledgement
    // uncommitted, even when the first store still belongs to a live frame.
    let mut mixed = make();
    let generation = mixed.map_initial(b, p, g, Perms::RW).unwrap();
    mixed.write_user(1, a, p, 0, 17).unwrap();
    mixed.write_user(1, b, p, 1, 23).unwrap();
    let retiring = mixed.bbm_begin(b, p, &[1]).unwrap();
    let reused = mixed
        .premature_publish_mutant(retiring, g, Perms::RO)
        .unwrap();
    let valid = mixed.bbm_begin(a, p, &[1]).unwrap();
    for _ in 0..2 {
        assert_eq!(
            mixed.ack_shootdown(1, valid),
            Err(MmuError::StaleTranslationAccess {
                core: 1,
                asid: b,
                page: p,
                frame: g,
                cached_gen: generation,
                live_gen: reused,
            })
        );
        assert_eq!(
            (mixed.pending_stores(1), mixed.read_phys(f, 0)),
            (2, Some(0))
        );
        assert_eq!(mixed.read_user(1, a, p, 0), Ok(17));
        assert_eq!(
            mixed.bbm_publish_replacement(valid, f, Perms::RO),
            Err(MmuError::PrematurePublication {
                ticket_id: valid,
                unacked_cores: vec![1]
            })
        );
    }
}

#[test]
fn mmu_break_before_make_fences_stale_tlb_and_parks_competing_fault() {
    check_shootdown_authority();
    use fos_lab::cpu::mmu::{
        Asid, MAX_STORE_BUFFER, MmuError, MmuModel, Perms, PhysFrame, VirtPage,
    };

    let mut mmu = MmuModel::new(3);
    let asid = Asid(1);
    let page = VirtPage(4);
    let old_frame = PhysFrame(10);
    let new_frame = PhysFrame(20);

    // W^X must be rejected before any mapping is published.
    assert_eq!(
        mmu.map_initial(
            asid,
            page,
            old_frame,
            Perms {
                read: true,
                write: true,
                exec: true,
            }
        ),
        Err(MmuError::WriteExecuteViolation { asid, page })
    );

    mmu.map_initial(asid, page, old_frame, Perms::RW).unwrap();
    // Both core 0 and core 1 cache the writable translation.
    assert_eq!(mmu.read_user(0, asid, page, 0), Ok(0));
    mmu.write_user(1, asid, page, 0, 0xAB).unwrap();
    // Same-core store-buffer forwarding sees 0xAB; remote core 0 still sees 0x00 until drain.
    assert_eq!(mmu.read_user(1, asid, page, 0), Ok(0xAB));
    assert_eq!(mmu.read_user(0, asid, page, 0), Ok(0x00));
    assert_eq!(mmu.pending_stores(1), 1);

    // Break phase writes Invalid descriptor; fresh core 2 parks cleanly on competing fault.
    let ticket = mmu.bbm_begin(asid, page, &[0, 1]).unwrap();
    assert_eq!(
        mmu.read_user(2, asid, page, 0),
        Err(MmuError::ParkedOnInvalidDescriptor {
            core: 2,
            asid,
            page,
        })
    );
    assert_eq!(mmu.parked_faults(2), &[(asid, page)]);

    // Core 0 acknowledges, while core 1 delays its remote shootdown ack.
    mmu.ack_shootdown(0, ticket).unwrap();
    assert_eq!(
        mmu.bbm_publish_replacement(ticket, new_frame, Perms::RW),
        Err(MmuError::PrematurePublication {
            ticket_id: ticket,
            unacked_cores: vec![1],
        })
    );

    // Once core 1 drains its store buffer and invalidates its TLB, replacement publishes cleanly.
    mmu.ack_shootdown(1, ticket).unwrap();
    assert_eq!(mmu.pending_stores(1), 0);
    assert_eq!(mmu.read_phys(old_frame, 0), Some(0xAB));
    mmu.bbm_publish_replacement(ticket, new_frame, Perms::RW)
        .unwrap();

    // Publication releases the parked fault, which then retries against the
    // replacement; core 1 also observes it (fresh zeroed frame).
    assert_eq!(mmu.parked_faults(2), &[]);
    assert_eq!(mmu.read_user(2, asid, page, 0), Ok(0x00));
    assert_eq!(mmu.read_user(1, asid, page, 0), Ok(0x00));

    // Bounded store buffer enforces its capacity ceiling.
    for i in 0..MAX_STORE_BUFFER {
        mmu.write_user(2, asid, page, i, i as u8).unwrap();
    }
    assert_eq!(
        mmu.write_user(2, asid, page, 0, 0xFF),
        Err(MmuError::StoreBufferFull { core: 2 })
    );
}

#[test]
fn mmu_premature_publication_mutant_catches_stale_translation_at_access() {
    use fos_lab::cpu::mmu::{Asid, MmuError, MmuModel, Perms, PhysFrame, VirtPage};

    let mut mmu = MmuModel::new(2);
    let asid = Asid(7);
    let page = VirtPage(2);
    let old_frame = PhysFrame(100);
    let new_frame = PhysFrame(200);

    let g1 = mmu.map_initial(asid, page, old_frame, Perms::RW).unwrap();
    // Core 1 caches the writable translation and buffers one write before BBM.
    mmu.write_user(1, asid, page, 3, 0x42).unwrap();
    let ticket = mmu.bbm_begin(asid, page, &[0, 1]).unwrap();
    mmu.ack_shootdown(0, ticket).unwrap();

    // Mutant publishes replacement and reassigns old_frame WITHOUT core 1's shootdown ack.
    mmu.premature_publish_mutant(ticket, new_frame, Perms::RW)
        .unwrap();

    // Checking interpreter catches core 1's stale translation IMMEDIATELY at the access (FOS-INV-27).
    let access_err = mmu.write_user(1, asid, page, 4, 0x99).unwrap_err();
    assert!(
        matches!(
            access_err,
            MmuError::StaleTranslationAccess {
                core: 1,
                frame,
                cached_gen,
                ..
            } if frame == old_frame && cached_gen == g1
        ),
        "expected immediate stale-translation detection on access, got {access_err:?}"
    );

    // Reclaim the retired frame in a different address space. A current
    // translation must not forward the previous owner's buffered byte.
    let next = Asid(8);
    let live_gen = mmu.map_initial(next, page, old_frame, Perms::RW).unwrap();
    assert_eq!(
        mmu.read_user(1, next, page, 3),
        Err(MmuError::StaleTranslationAccess {
            core: 1,
            asid,
            page,
            frame: old_frame,
            cached_gen: g1,
            live_gen,
        })
    );
    assert_eq!(mmu.read_user(0, next, page, 3), Ok(0));

    // Draining core 1's pre-existing buffered write against the reassigned frame also faults immediately.
    let drain_err = mmu.drain_one_store(1).unwrap_err();
    assert_eq!(mmu.read_phys(old_frame, 3), Some(0));
    assert_eq!(mmu.pending_stores(1), 1);
    assert_eq!(mmu.drain_one_store(1), Err(drain_err.clone()));
    assert!(
        matches!(
            drain_err,
            MmuError::StaleTranslationAccess {
                core: 1,
                frame,
                cached_gen,
                ..
            } if frame == old_frame && cached_gen == g1
        ),
        "expected stale-translation detection on buffered store drain, got {drain_err:?}"
    );

    // MMU-W11-1: Core 1 must NOT be able to write over or mask its stale buffered write
    // to reclaimed `old_frame` (at the same or another offset), nor read another byte of
    // `old_frame` cleanly while the stale write remains queued.
    let expected_stale = MmuError::StaleTranslationAccess {
        core: 1,
        asid,
        page,
        frame: old_frame,
        cached_gen: g1,
        live_gen,
    };
    assert_eq!(
        mmu.write_user(1, next, page, 3, 0x77),
        Err(expected_stale.clone())
    );
    assert_eq!(
        mmu.write_user(1, next, page, 4, 0x88),
        Err(expected_stale.clone())
    );
    assert_eq!(mmu.read_user(1, next, page, 4), Err(expected_stale));
    assert_eq!(mmu.pending_stores(1), 1);
    // Positive control: clean Core 0 writes and forwards normally on the reclaimed frame.
    mmu.write_user(0, next, page, 3, 0x55).unwrap();
    assert_eq!(mmu.read_user(0, next, page, 3), Ok(0x55));

    // MMU-W11-2: `bbm_begin` on a reclaimed frame MUST fence any core still holding an
    // undrained buffered write targeting that physical frame under a previous `(asid, page)`,
    // even when that core has never cached `(next, page)` in its TLB and `target_cores` is empty.
    let mut fence_case = MmuModel::new(2);
    let fg1 = fence_case
        .map_initial(asid, page, old_frame, Perms::RW)
        .unwrap();
    fence_case.write_user(1, asid, page, 3, 0x42).unwrap();
    let ft1 = fence_case.bbm_begin(asid, page, &[0, 1]).unwrap();
    fence_case.ack_shootdown(0, ft1).unwrap();
    fence_case
        .premature_publish_mutant(ft1, new_frame, Perms::RW)
        .unwrap();
    let fg_reclaimed = fence_case
        .map_initial(next, page, old_frame, Perms::RW)
        .unwrap();
    let ft2 = fence_case.bbm_begin(next, page, &[]).unwrap();
    assert_eq!(
        fence_case.bbm_publish_replacement(ft2, old_frame, Perms::RO),
        Err(MmuError::PrematurePublication {
            ticket_id: ft2,
            unacked_cores: vec![1],
        })
    );
    assert_eq!(
        fence_case.ack_shootdown(1, ft2),
        Err(MmuError::StaleTranslationAccess {
            core: 1,
            asid,
            page,
            frame: old_frame,
            cached_gen: fg1,
            live_gen: fg_reclaimed,
        })
    );
    assert_eq!(fence_case.pending_stores(1), 1);

    // Positive control: once Core 1 properly acked the first shootdown before reclamation,
    // a subsequent break on `(next, page)` with no holders publishes cleanly.
    let mut clean_case = MmuModel::new(2);
    clean_case
        .map_initial(asid, page, old_frame, Perms::RW)
        .unwrap();
    clean_case.write_user(1, asid, page, 3, 0x42).unwrap();
    let ct1 = clean_case.bbm_begin(asid, page, &[0, 1]).unwrap();
    clean_case.ack_shootdown(0, ct1).unwrap();
    clean_case.ack_shootdown(1, ct1).unwrap();
    clean_case
        .bbm_publish_replacement(ct1, new_frame, Perms::RW)
        .unwrap();
    clean_case
        .map_initial(next, page, old_frame, Perms::RW)
        .unwrap();
    let ct2 = clean_case.bbm_begin(next, page, &[]).unwrap();
    assert!(
        clean_case
            .bbm_publish_replacement(ct2, old_frame, Perms::RO)
            .is_ok()
    );
}

#[test]
fn irq_nested_yield_site_saves_state_delivers_deferred_and_catches_reentrant_lock() {
    use fos_lab::cpu::locking::{Guard, Violation};
    use std::sync::Mutex;

    let delivered_order = Mutex::new(Vec::new());
    run(1, &[0, 0], |cpu| {
        cpu.enter(Guard::PageTable(1))?;
        let ran = cpu.yield_with_irq(Some(Irq(2)), |cpu| {
            delivered_order.lock().unwrap().push("irq2-enter");
            // Higher-priority IRQ nests synchronously on the same stack.
            assert!(cpu.post_irq(Irq(5), |cpu| {
                delivered_order.lock().unwrap().push("irq5");
                cpu.mask(true);
                // Masked IRQ is deferred rather than lost or delivered early.
                assert!(!cpu.post_irq(Irq(4), |_| unreachable!())?);
                assert_eq!(cpu.deferred_irqs(), &[4]);
                Ok(())
            })?);
            // Mask state must be restored to false upon returning from Irq(5) to Irq(2).
            assert!(!cpu.is_masked());
            assert_eq!(cpu.active_interrupt(), Some(Irq(2)));
            // Deferred Irq(4) has higher priority than active Irq(2) and is now eligible!
            let drained = cpu.drain_deferred(|_, prio| {
                assert_eq!(prio, 4);
                delivered_order.lock().unwrap().push("irq4-deferred");
                Ok(())
            })?;
            assert_eq!(drained, 1);

            // The handler re-enters the interrupt-unsafe PageTable(1) that the
            // interrupted code holds: a deterministic diagnostic, not a hang.
            assert_eq!(
                cpu.enter(Guard::PageTable(1)),
                Err(Stop::Lock(Violation::Context(Guard::PageTable(1))))
            );
            delivered_order.lock().unwrap().push("irq2-exit");
            Ok(())
        })?;
        assert!(ran);
        assert_eq!(cpu.active_interrupt(), None);
        assert!(!cpu.is_masked());

        // Mask before posting Irq(3), verify deferred, then unmask and prove deferred delivery.
        cpu.mask(true);
        assert!(!cpu.post_irq(Irq(3), |_| unreachable!())?);
        assert_eq!(cpu.deferred_irqs(), &[3]);
        cpu.mask(false);
        let drained_base = cpu.drain_deferred(|_, prio| {
            assert_eq!(prio, 3);
            delivered_order.lock().unwrap().push("irq3-after-unmask");
            Ok(())
        })?;
        assert_eq!(drained_base, 1);
        cpu.leave(Guard::PageTable(1))?;

        let trace = cpu.irq_trace();
        assert_eq!(trace.len(), 4);
        assert_eq!(trace[0].request, Irq(2));
        assert_eq!(trace[0].interrupted, None);
        assert_eq!(trace[0].held_guards, 1);
        assert_eq!(trace[1].request, Irq(5));
        assert_eq!(trace[1].interrupted, Some(Irq(2)));
        assert!(!trace[1].saved_masked);
        assert_eq!(trace[2].request, Irq(4));
        assert_eq!(trace[2].interrupted, Some(Irq(2)));
        assert_eq!(trace[3].request, Irq(3));
        assert_eq!(trace[3].interrupted, None);
        Ok(())
    })
    .unwrap();

    assert_eq!(
        *delivered_order.lock().unwrap(),
        vec![
            "irq2-enter",
            "irq5",
            "irq4-deferred",
            "irq2-exit",
            "irq3-after-unmask"
        ]
    );
}

fn check_copy_boundaries() {
    use fos_lab::cpu::dpor::{
        AccessMode, ConflictRecord, OrderingKind, SharedUserBuffer, conflicts, copy_snapshot_once,
        find_double_fetch,
    };
    let read = ConflictRecord {
        step: 0,
        actor: 0,
        object: 7,
        incarnation: 2,
        start: u64::MAX,
        len: 1,
        mode: AccessMode::Read,
        ordering: OrderingKind::Relaxed,
    };
    let write = ConflictRecord {
        step: 1,
        actor: 1,
        mode: AccessMode::Write,
        ..read
    };
    let refetch = ConflictRecord { step: 2, ..read };
    let wide = ConflictRecord {
        start: 0,
        len: 4,
        ..read
    };
    let empty = ConflictRecord {
        start: 2,
        len: 0,
        ..write
    };
    let snapshot =
        |bytes, ceiling| copy_snapshot_once(&mut SharedUserBuffer::new(7, 2, bytes, None), ceiling);
    for n in 0..4 {
        assert!(snapshot(vec![0; n], 8).is_err());
    }
    assert!(snapshot(vec![2, 0, 0, 0, 1], 8).is_err());
    let largest = std::panic::catch_unwind(|| snapshot(vec![1, 0, 0, 0, 9], usize::MAX));
    assert_eq!(
        (
            conflicts(&read, &write),
            find_double_fetch(&[read, write, refetch]).is_some(),
            conflicts(&wide, &empty),
            find_double_fetch(&[wide, empty, ConflictRecord { step: 2, ..wide }]).is_some(),
            largest.ok(),
        ),
        (true, true, false, false, Some(Ok(vec![9])))
    );
}

fn check_reduced_histories() {
    use fos_lab::cpu::dpor::{AccessMode::*, OrderingKind, StepSpec, compare_exhaustive_vs_dpor};
    let read = StepSpec {
        actor: 0,
        object: 1,
        incarnation: 1,
        start: 0,
        len: 1,
        mode: Read,
        ordering: OrderingKind::Relaxed,
        write_byte: None,
    };
    let write = StepSpec {
        actor: 1,
        mode: Write,
        write_byte: Some(7),
        ..read
    };
    let compare = |a, b| compare_exhaustive_vs_dpor(&[a], &[b], &[0, 0]).unwrap();
    let race = compare(read, write);
    let values: BTreeSet<_> = race
        .reduced_outcomes
        .iter()
        .map(|history| history.reads[0][0][0])
        .collect();
    assert_eq!(values, BTreeSet::from([0, 7]));
    assert_eq!(race.reduced_outcomes, race.exhaustive_outcomes);
    for history in &race.exhaustive_outcomes {
        assert_eq!(history.objects[&(1, 1)], [7, 0]);
    }
    for other in [
        StepSpec {
            incarnation: 2,
            ..write
        },
        StepSpec { object: 2, ..write },
    ] {
        let separate = compare(read, other);
        assert_eq!(separate.reduced_schedules, [vec![0, 1]]);
        assert_eq!(separate.exhaustive_outcomes, separate.reduced_outcomes);
        for history in &separate.reduced_outcomes {
            assert_eq!(history.reads[0], [vec![0]]);
            assert_eq!(history.objects.len(), 2);
        }
    }
    for mode in [UnknownAlias, TimerOrExternal, AtomicSync] {
        let barrier = StepSpec {
            mode,
            start: 1,
            object: 2,
            ..read
        };
        assert_eq!(
            compare(barrier, write).reduced_schedules,
            [vec![0, 1], vec![1, 0]]
        );
    }
    for invalid in [
        StepSpec { actor: 1, ..read },
        StepSpec {
            start: u64::MAX,
            ..read
        },
        StepSpec {
            write_byte: Some(1),
            ..read
        },
        StepSpec {
            mode: Write,
            ..read
        },
    ] {
        assert!(compare_exhaustive_vs_dpor(&[invalid], &[write], &[0]).is_err());
    }

    // Independent oracle: identify a class by the relative order of each
    // dependent cross-actor pair, even if both stores write the same byte.
    let all = [
        [0, 0, 1, 1],
        [0, 1, 0, 1],
        [0, 1, 1, 0],
        [1, 0, 0, 1],
        [1, 0, 1, 0],
        [1, 1, 0, 0],
    ];
    for bits in 0u16..256 {
        let step = |n: u16| {
            let op = if bits & (1 << n) == 0 { read } else { write };
            StepSpec {
                actor: usize::from(n / 2),
                start: u64::from((bits >> (4 + n)) & 1),
                ..op
            }
        };
        let left = [step(0), step(1)];
        let right = [step(2), step(3)];
        let result = compare_exhaustive_vs_dpor(&left, &right, &[0, 0]).unwrap();
        assert_eq!(result.exhaustive_schedules, all);
        let classes = |orders: &[Vec<usize>]| -> BTreeSet<_> {
            orders
                .iter()
                .map(|order| {
                    let mut signature = 0;
                    for (i, a) in left.iter().enumerate() {
                        for (j, b) in right.iter().enumerate() {
                            if a.start == b.start
                                && (a.mode == Write || b.mode == Write)
                                && order[..=i + j].iter().filter(|&&cpu| cpu == 0).count() > i
                            {
                                signature |= 1 << (2 * i + j);
                            }
                        }
                    }
                    signature
                })
                .collect()
        };
        let expected = classes(&result.exhaustive_schedules);
        assert_eq!(classes(&result.reduced_schedules), expected, "input {bits}");
        assert_eq!(
            result.reduced_schedules.len(),
            expected.len(),
            "input {bits}"
        );
        assert_eq!(
            result.reduced_outcomes, result.exhaustive_outcomes,
            "input {bits}"
        );
    }
}

#[test]
fn dpor_conflict_reduction_and_hostile_copy_boundary_double_fetch() {
    check_copy_boundaries();
    check_reduced_histories();
    use fos_lab::cpu::dpor::{
        AccessMode, CopyFaultPlan, CopyViolation, OrderingKind, SharedUserBuffer, StepSpec,
        compare_exhaustive_vs_dpor, copy_double_fetch, copy_snapshot_once, find_double_fetch,
    };

    // 1. Disjoint reads admit DPOR reduction with identical outcome set.
    let r0 = [
        StepSpec {
            actor: 0,
            object: 1,
            incarnation: 1,
            start: 0,
            len: 4,
            mode: AccessMode::Read,
            ordering: OrderingKind::Relaxed,
            write_byte: None,
        },
        StepSpec {
            actor: 0,
            object: 1,
            incarnation: 1,
            start: 0,
            len: 4,
            mode: AccessMode::Write,
            ordering: OrderingKind::Release,
            write_byte: Some(0x11),
        },
    ];
    let r1 = [StepSpec {
        actor: 1,
        object: 1,
        incarnation: 1,
        start: 4,
        len: 4,
        mode: AccessMode::Write,
        ordering: OrderingKind::Release,
        write_byte: Some(0x22),
    }];
    let disjoint = compare_exhaustive_vs_dpor(&r0, &r1, &[0; 8]).unwrap();
    assert_eq!(disjoint.exhaustive_schedules.len(), 3);
    assert_eq!(disjoint.reduced_schedules.len(), 1);
    assert_eq!(disjoint.reduced_outcomes, disjoint.exhaustive_outcomes);

    // 2. Overlapping writes retain BOTH conflicting schedules.
    let w0 = [StepSpec {
        actor: 0,
        object: 1,
        incarnation: 1,
        start: 0,
        len: 4,
        mode: AccessMode::Write,
        ordering: OrderingKind::Release,
        write_byte: Some(0xAA),
    }];
    let w1 = [StepSpec {
        actor: 1,
        object: 1,
        incarnation: 1,
        start: 2,
        len: 4,
        mode: AccessMode::Write,
        ordering: OrderingKind::Release,
        write_byte: Some(0xBB),
    }];
    let overlap = compare_exhaustive_vs_dpor(&w0, &w1, &[0; 8]).unwrap();
    assert_eq!(overlap.exhaustive_schedules.len(), 2);
    assert_eq!(overlap.reduced_schedules.len(), 2);
    assert_eq!(overlap.reduced_outcomes.len(), 2);

    // 3. UnknownAlias conservatively retains both schedules.
    let u0 = [StepSpec {
        actor: 0,
        object: 1,
        incarnation: 1,
        start: 0,
        len: 4,
        mode: AccessMode::UnknownAlias,
        ordering: OrderingKind::Relaxed,
        write_byte: None,
    }];
    let u1 = [StepSpec {
        actor: 1,
        object: 2,
        incarnation: 1,
        start: 0,
        len: 4,
        mode: AccessMode::Read,
        ordering: OrderingKind::Relaxed,
        write_byte: None,
    }];
    let alias = compare_exhaustive_vs_dpor(&u0, &u1, &[0; 8]).unwrap();
    assert_eq!(alias.reduced_schedules.len(), 2);

    // 4. A hostile writer changes the shared length at each yield point in turn.
    // Oracle, independent of either subject: a copy never exceeds `MAX`, and a
    // rejected length is the one the writer installed.
    const MAX: usize = 8;
    let mut initial = vec![0u8; 40];
    initial[0..4].copy_from_slice(&4u32.to_le_bytes());
    initial[4..8].copy_from_slice(b"good");
    let plan = |at_yield| CopyFaultPlan {
        at_yield,
        target_offset: 0,
        replacement_bytes: 32u32.to_le_bytes().to_vec(),
    };
    type Subject = fn(&mut SharedUserBuffer, usize) -> Result<Vec<u8>, CopyViolation>;
    let run = |subject: Subject, fault| {
        let mut shared = SharedUserBuffer::new(9, 1, initial.clone(), fault);
        let out = subject(&mut shared, MAX);
        (out, find_double_fetch(shared.trace()), shared.trace().len())
    };
    let rejected = Err(CopyViolation::LengthExceedsBound {
        observed_len: 32,
        max_len: MAX,
    });

    let mut witnesses = Vec::new();
    for at in 0..3 {
        let (out, found, _) = run(copy_double_fetch, Some(plan(at)));
        let overflowed = out.as_ref().is_ok_and(|bytes| bytes.len() > MAX);
        assert!(out == rejected || out == Ok(b"good".to_vec()) || overflowed);
        // The checker flags exactly the schedules whose copy broke the bound.
        assert_eq!(found.is_some(), overflowed, "yield {at}: {out:?} {found:?}");
        witnesses.extend(found.map(|f| (at, f)));

        let (out, found, _) = run(copy_snapshot_once, Some(plan(at)));
        assert!(
            out == rejected || out == Ok(b"good".to_vec()),
            "yield {at}: {out:?}"
        );
        assert_eq!(found, None);
    }
    // Only the write between validation and the second fetch breaks the copy.
    let [(at, witness)] = witnesses[..] else {
        panic!("expected one double-fetch witness, got {witnesses:?}");
    };
    assert_eq!(at, 1);
    let [validation, mutation, refetch] = witness.schedule();
    assert_eq!(
        (validation.mode, mutation.mode, refetch.mode),
        (AccessMode::Read, AccessMode::Write, AccessMode::Read)
    );
    assert_eq!((validation.actor, mutation.actor, refetch.actor), (0, 1, 0));
    let (_, _, full_len) = run(copy_double_fetch, Some(plan(at)));
    assert!(
        witness.schedule().len() < full_len,
        "schedule was not minimized"
    );

    // The minimized schedule reproduces from a clean fixture, and vanishes
    // without the hostile write.
    assert_eq!(run(copy_double_fetch, Some(plan(at))).1, Some(witness));
    assert_eq!(
        run(copy_double_fetch, None),
        (Ok(b"good".to_vec()), None, 3)
    );
}

#[test]
fn terminal_nmi_abandons_paired_carrier_without_running_drop() {
    use std::process::Command;

    use std::collections::BTreeMap;

    // The supervisor runs each disposable process and judges its counted receipt.
    let run = |mode: &str, holds: usize| -> BTreeMap<String, String> {
        let out = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .args(["nmi-abandon", mode, &holds.to_string()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let line = stdout.strip_suffix('\n').unwrap();
        assert!(
            !line.contains('\n'),
            "{mode}: one receipt line expected, got {stdout:?}"
        );
        assert!(out.stderr.is_empty());
        let mut fields = BTreeMap::new();
        for kv in line.strip_prefix("nmi-v1 ").unwrap().split(' ') {
            let (k, v) = kv.split_once('=').unwrap();
            assert!(fields.insert(k.to_owned(), v.to_owned()).is_none());
        }
        assert_eq!(fields["holds"], holds.to_string());
        fields
    };
    let count = |r: &BTreeMap<String, String>, k: &str| r[k].parse::<usize>().unwrap();
    // Qualification for abandonment, judged outside the child: no destructor,
    // one return to core and none to the component, every hold retired, the
    // carrier left parked and nothing runnable.
    let abandons_cleanly = |r: &BTreeMap<String, String>, holds: usize| {
        count(r, "drops") == 0
            && count(r, "core_resumes") == 1
            && count(r, "component_returns") == 0
            && count(r, "retired_holds") == holds
            && count(r, "abandoned_carriers") == 1
            && count(r, "runnable_carriers") == 0
            && count(r, "core_retired") == holds
            && r["exact_holds"] == "true"
    };

    assert!(abandons_cleanly(&run("--terminal-nmi", 0), 0));
    assert!(abandons_cleanly(&run("--terminal-nmi", 4096), 4096));

    for holds in [3, 5] {
        // Ordinary-return control: the component resumes once and drops its sentinel once.
        let normal = run("--control-normal", holds);
        assert_eq!(
            (count(&normal, "drops"), count(&normal, "core_resumes")),
            (1, 0)
        );
        assert_eq!(count(&normal, "component_returns"), 1);
        assert_eq!(count(&normal, "retired_holds"), holds);
        assert_eq!(count(&normal, "abandoned_carriers"), 0);
        assert_eq!(count(&normal, "core_retired"), 0);
        assert_eq!(normal["mode"], "normal");
        assert_eq!(normal["interrupt"], "Irq(5)");
        assert_eq!(normal["saved_masked"], "false");
        assert_eq!(normal["exact_holds"], "true");
        assert!(!abandons_cleanly(&normal, holds));

        let nmi = run("--terminal-nmi", holds);
        assert!(
            abandons_cleanly(&nmi, holds),
            "terminal NMI receipt {nmi:?}"
        );

        // Seeded defect: the core resumes the abandoned stack after taking over.
        let mutant = run("--unwind-mutant", holds);
        assert_eq!(count(&mutant, "drops"), 1);
        assert_eq!(count(&mutant, "component_returns"), 1);
        assert!(
            !abandons_cleanly(&mutant, holds),
            "mutant must be rejected: {mutant:?}"
        );
        let duplicate = run("--duplicate-hold-mutant", holds);
        assert_eq!(duplicate["exact_holds"], "false");
        assert_eq!(count(&duplicate, "core_retired"), holds);
        assert_eq!(count(&duplicate, "retired_holds"), holds);
        assert!(!abandons_cleanly(&duplicate, holds));
        assert_eq!(nmi["mode"], "terminal-nmi");
        assert_eq!(mutant["mode"], "unwind-mutant");
        assert_eq!(duplicate["mode"], "duplicate-hold-mutant");
        for r in [&nmi, &mutant, &duplicate] {
            assert_eq!(r["interrupt"], "Nmi");
            assert_eq!(r["saved_masked"], "true");
            assert_eq!(r["nested_refused"], "true");
        }
        for r in [&normal, &nmi, &mutant, &duplicate] {
            assert_eq!(count(r, "cpu"), 0);
            assert_eq!(count(r, "tick"), 1);
            assert_eq!(count(r, "depth"), 1);
            assert_eq!(count(r, "armed"), 1);
        }
    }
}

/// Both programs start the disposable process, and each must answer to the byte
/// (`fos-hzn3v`). The answers are written out here, so a change that both
/// programs share fails as well.
#[test]
fn nmi_child_answers_to_the_byte_in_both_programs() {
    use std::process::Command;

    let refused = |why: &str| (Some(1), String::new(), format!("Error: \"{why}\"\n"));
    let abandoned = |holds: usize| {
        let receipt = format!(
            "nmi-v1 mode=terminal-nmi holds={holds} drops=0 core_resumes=1 component_returns=0 \
             retired_holds={holds} abandoned_carriers=1 runnable_carriers=0 core_retired={holds} \
             exact_holds=true armed=1 cpu=0 tick=1 interrupt=Nmi depth=1 saved_masked=true \
             nested_refused=true\n"
        );
        (Some(0), receipt, String::new())
    };
    let excess = || refused("hold count exceeds 4096");
    let cases = [
        ("--terminal-nmi", "0", abandoned(0)),
        ("--terminal-nmi", "4096", abandoned(4096)),
        ("--terminal-nmi", "4097", excess()),
        ("--control-normal", "4097", excess()),
        ("--unwind-mutant", "4097", excess()),
        ("--duplicate-hold-mutant", "4097", excess()),
        ("--terminal-nmi", "abc", refused("expected a hold count")),
        (
            "--duplicate-hold-mutant",
            "1",
            refused("duplicate hold requires at least two entries"),
        ),
        ("--resume", "3", refused("unknown nmi-abandon mode")),
    ];
    let programs: [fn() -> Command; 2] = [
        || Command::new(env!("CARGO_BIN_EXE_fos-lab")),
        || Command::new(env!("CARGO_BIN_EXE_spark-replay")),
    ];
    for program in programs {
        for (mode, holds, answer) in &cases {
            let mut child = program();
            let out = child.args(["nmi-abandon", mode, holds]).output().unwrap();
            let said = (
                out.status.code(),
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            );
            assert_eq!(said, *answer, "{child:?}");
        }
    }
}

fn check_seeded_observations() {
    use fos_lab::cpu::scheduler::{
        EventKind, SchedulerHandle, SchedulerStop, UnifiedRun, explore_unified, replay_unified,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // After CPU 0 exits, two timers tie at tick 40. Either order finishes
    // at 41 with the same final note. Count actual callback entries.
    let fired = Arc::new(AtomicUsize::new(0));
    let setup = |h: &SchedulerHandle| {
        h.note("boot")?;
        for id in [1, 2] {
            let count = Arc::clone(&fired);
            h.schedule_timer(id, 40, move |_, h| {
                count.fetch_add(1, Ordering::Relaxed);
                h.note(format!("timer-{id}"))?;
                h.note("done")
            })?;
        }
        Ok(())
    };
    let record = |seed| explore_unified(1, seed, 3, setup, |_| Ok(())).unwrap();
    let good = record(0);
    assert_eq!(good.setup_notes, ["boot"]);
    assert_eq!(good.decisions[1].chosen, EventKind::RuntimeTimer(1));
    assert_eq!(good.decisions[1].notes, ["timer-1", "done"]);
    assert_eq!(good.decisions[2].notes, ["timer-2", "done"]);
    assert_eq!(good.final_tick(), Some(41));
    let alternate = record(1);
    assert_eq!(alternate.decisions[1].chosen, EventKind::RuntimeTimer(2));
    assert_eq!(alternate.decisions[1].eligible, good.decisions[1].eligible);
    assert_eq!(alternate.final_tick(), good.final_tick());
    for run in [&good, &alternate] {
        assert_eq!(
            replay_unified(1, run.seed, run, setup, |_| Ok(())).unwrap(),
            *run
        );
    }

    // Even a seed producing identical decisions must be rejected before setup.
    let identical = record(2);
    assert_eq!(identical.decisions, good.decisions);
    assert!(matches!(
        replay_unified(1, 0, &identical, |_| panic!("foreign setup"), |_| Ok(())),
        Err(SchedulerStop::ReplayMismatch { step: 0, .. })
    ));
    let reject = |run: &UnifiedRun, at, calls, reason: &str| {
        fired.store(0, Ordering::Relaxed);
        let error = replay_unified(1, 0, run, setup, |_| Ok(())).unwrap_err();
        let SchedulerStop::ReplayMismatch { step, detail } = error else {
            panic!("wrong failure: {error:?}");
        };
        assert_eq!(step, at);
        assert!(detail.contains(reason), "{detail}");
        assert!(!detail.contains("private-marker"));
        assert_eq!(fired.load(Ordering::Relaxed), calls);
    };
    let mut spliced = good.clone();
    spliced.decisions = alternate.decisions;
    reject(&spliced, 1, 0, "chosen=timer:1");

    let mut changed = good.clone();
    changed.setup_notes.clear();
    reject(&changed, 0, 0, "setup observation 0");
    for (notes, position) in [
        (vec!["done", "timer-1"], "observation 0"),
        (vec!["timer-1"], "observation 1"),
        (vec!["timer-1", "private-marker"], "observation 1"),
        (vec!["timer-1", "done", "done"], "observation 2"),
    ] {
        let mut changed = good.clone();
        changed.decisions[1].notes = notes.into_iter().map(String::from).collect();
        // A second bad choice cannot hide the earlier observation defect.
        changed.decisions[2].chosen = EventKind::Cpu(0);
        reject(&changed, 1, 1, position);
    }
    let mut terminal = good.clone();
    terminal.decisions[2].notes.pop();
    reject(&terminal, 2, 2, "observation 1");
    let mut extra = good.clone();
    extra.decisions.push(good.decisions[2].clone());
    reject(&extra, 3, 2, "truncated replay");
}

#[test]
fn replay_rejects_dropped_duplicated_reordered_and_foreign_seed_events() {
    use fos_lab::cpu::scheduler::{
        Decision, EventKind, EventOutcome, SchedulerStop, explore_unified, replay_unified,
    };

    let setup = |sched: &fos_lab::cpu::scheduler::SchedulerHandle| {
        sched.schedule_timer(1, 20, |_, h| h.note("t1"))?;
        sched.schedule_timer(2, 20, |_, h| h.note("t2"))?;
        sched.schedule_io(1, 20, |t, h| {
            h.note("io1")?;
            h.wake_cpu(0, t)?;
            Ok(())
        })
    };
    let work = |cpu: &mut fos_lab::cpu::scheduler::UnifiedCpu| {
        cpu.park()?;
        cpu.scheduler().note("cpu0-done")?;
        Ok(())
    };

    let good = explore_unified(1, 3, 16, setup, work).unwrap();
    assert_eq!(replay_unified(1, 3, &good, setup, work), Ok(good.clone()));

    // Keep every boundary identical but change what the CPU observed.
    // The parked CPU's first note differs, so no later turn may run.
    let resumed = std::sync::atomic::AtomicBool::new(false);
    let changed = replay_unified(1, 3, &good, setup, |cpu| {
        cpu.scheduler().note("unexpected")?;
        cpu.park()?;
        resumed.store(true, std::sync::atomic::Ordering::Relaxed);
        cpu.scheduler().note("cpu0-done")
    });
    assert!(
        matches!(changed, Err(SchedulerStop::ReplayMismatch { step: 0, .. }))
            && !resumed.load(std::sync::atomic::Ordering::Relaxed),
        "changed observations accepted={}, CPU resumed={}",
        changed.is_ok(),
        resumed.load(std::sync::atomic::Ordering::Relaxed)
    );

    // 1. Drop an interior event -> rejected at that index.
    let mut dropped = good.clone();
    dropped.decisions.remove(2);
    let err_drop = replay_unified(1, 3, &dropped, setup, work).unwrap_err();
    assert!(matches!(
        err_drop,
        SchedulerStop::ReplayMismatch { step: 2, .. }
    ));

    // 2. Drop the final event -> rejected as truncated at the terminal index.
    let mut truncated = good.clone();
    truncated.decisions.pop();
    let last_idx = truncated.decisions.len();
    let err_trunc = replay_unified(1, 3, &truncated, setup, work).unwrap_err();
    assert!(matches!(
        err_trunc,
        SchedulerStop::ReplayMismatch { step, .. } if step == last_idx
    ));

    // 3. Duplicate step 1 at step 2 -> rejected at step 2.
    let mut duplicated = good.clone();
    let mut dup = duplicated.decisions[1].clone();
    dup.step = 2;
    duplicated.decisions.insert(2, dup);
    let err_dup = replay_unified(1, 3, &duplicated, setup, work).unwrap_err();
    assert!(matches!(
        err_dup,
        SchedulerStop::ReplayMismatch { step: 2, .. }
    ));

    // 4. Reorder steps 1 and 2 -> rejected at step 1.
    let mut reordered = good.clone();
    reordered.decisions.swap(1, 2);
    reordered.decisions[1].step = 1;
    reordered.decisions[2].step = 2;
    let err_reord = replay_unified(1, 3, &reordered, setup, work).unwrap_err();
    assert!(matches!(
        err_reord,
        SchedulerStop::ReplayMismatch { step: 1, .. }
    ));

    // 5. Splice an ineligible event between valid events.
    let mut foreign = good.clone();
    foreign.decisions.insert(
        2,
        Decision {
            step: 2,
            tick: good.decisions[2].tick,
            eligible: good.decisions[2].eligible.clone(),
            chosen: EventKind::TaskWake(777),
            outcome: EventOutcome::TaskWoken,
            notes: vec![],
        },
    );
    let err_foreign = replay_unified(1, 3, &foreign, setup, work).unwrap_err();
    assert!(matches!(
        err_foreign,
        SchedulerStop::ReplayMismatch { step: 2, .. }
    ));
    check_seeded_observations();
}

#[test]
fn bounded_preemptions_find_the_race_and_false_independence_loses_an_outcome() {
    use fos_lab::cpu::dpor::{
        AccessMode::*, ConflictRecord, OrderingKind, StepSpec, compare_bounded_preemptions,
        compare_exhaustive_vs_dpor, compare_exhaustive_vs_reduction, conflicts, preemptions,
    };
    // Hand-computed (LAB.05 §29.4): a switch away from an actor with a step left is forced.
    assert_eq!(preemptions(&[], [0, 0]), Some(0));
    assert_eq!(preemptions(&[0, 0, 1], [2, 1]), Some(0));
    assert_eq!(preemptions(&[1, 0, 0], [2, 1]), Some(0));
    assert_eq!(preemptions(&[0, 1, 0], [2, 1]), Some(1));
    assert_eq!(preemptions(&[0, 1, 1, 0], [2, 2]), Some(1));
    assert_eq!(preemptions(&[0, 1, 0, 1], [2, 2]), Some(2));
    // Malformed orders fail closed: an unknown actor, or an actor run past its length.
    assert_eq!(preemptions(&[0, 2], [1, 1]), None);
    assert_eq!(preemptions(&[0, 0], [1, 1]), None);

    let read = StepSpec {
        actor: 0,
        object: 1,
        incarnation: 1,
        start: 0,
        len: 1,
        mode: Read,
        ordering: OrderingKind::Relaxed,
        write_byte: None,
    };
    let write = |actor, start, len, byte| StepSpec {
        actor,
        start,
        len,
        mode: Write,
        write_byte: Some(byte),
        ..read
    };
    let binomial = |n: usize, k: usize| (0..k).fold(1, |acc, i| acc * (n - i) / (i + 1));

    // 1. The bounded set is exactly full enumeration filtered by the bound, with no
    //    duplicates: zero preemptions leaves only the serial orders, and a large
    //    enough bound keeps all C(m+n, m) interleavings.
    for (m, n) in [(0, 0), (0, 2), (1, 1), (2, 1), (2, 2), (3, 2), (3, 3)] {
        let left = vec![read; m];
        let right = vec![StepSpec { actor: 1, ..read }; n];
        for bound in 0..=6 {
            let run = compare_bounded_preemptions(&left, &right, &[0], bound).unwrap();
            assert_eq!(run.exhaustive_schedules.len(), binomial(m + n, m));
            let want: BTreeSet<Vec<usize>> = run
                .exhaustive_schedules
                .iter()
                .filter(|order| preemptions(order, [m, n]).is_some_and(|p| p <= bound))
                .cloned()
                .collect();
            let got: BTreeSet<Vec<usize>> = run.schedules.iter().cloned().collect();
            assert_eq!(
                got.len(),
                run.schedules.len(),
                "duplicate schedule m={m} n={n}"
            );
            assert_eq!(got, want, "m={m} n={n} bound={bound}");
            if bound == 0 && m > 0 && n > 0 {
                let serial = |first: usize, a: usize, b: usize| {
                    [vec![first; a], vec![1 - first; b]].concat()
                };
                assert_eq!(got, BTreeSet::from([serial(0, m, n), serial(1, n, m)]));
            }
            if bound >= 2 * m.min(n) {
                assert_eq!(got.len(), binomial(m + n, m), "m={m} n={n} bound={bound}");
            }
        }
    }

    // 2. A known race needs exactly one preemption. Actor 0 writes 1 then reads;
    //    actor 1 writes 2. Only 0,1,0 lets actor 0 read 2. Bound 0 misses that
    //    outcome and names it; bound 1 reaches every outcome.
    let racer = [write(0, 0, 1, 1), read];
    let rival = [write(1, 0, 1, 2)];
    let serial_only = compare_bounded_preemptions(&racer, &rival, &[0], 0).unwrap();
    let missed = serial_only.missing();
    assert_eq!(
        missed.len(),
        1,
        "bound 0 outcomes {:?}",
        serial_only.outcomes
    );
    assert_eq!(missed[0].reads[0], [vec![2]]);
    assert_eq!(missed[0].objects[&(1, 1)], [2]);
    let one = compare_bounded_preemptions(&racer, &rival, &[0], 1).unwrap();
    assert!(
        one.missing().is_empty(),
        "bound 1 missed {:?}",
        one.missing()
    );
    let first: BTreeSet<_> = serial_only.schedules.iter().collect();
    let witness: Vec<_> = one
        .schedules
        .iter()
        .filter(|s| !first.contains(s))
        .collect();
    assert_eq!(
        witness,
        [&vec![0, 1, 0]],
        "the race's first preempted schedule"
    );

    // 3. Two overlapping writes are dependent. The conservative relation keeps both
    //    orders; a seeded relation that marks them independent drops 1,0 and loses
    //    the history it alone reaches. The comparison with full enumeration names it.
    fn false_independence(a: &ConflictRecord, b: &ConflictRecord) -> bool {
        let both_write = a.mode == Write && b.mode == Write;
        !(both_write && a.actor != b.actor) && conflicts(a, b)
    }
    let first_write = [write(0, 0, 2, 1)];
    let second_write = [write(1, 1, 2, 2)];
    let sound = compare_exhaustive_vs_dpor(&first_write, &second_write, &[0, 0, 0]).unwrap();
    assert_eq!(sound.reduced_schedules.len(), 2);
    assert!(
        sound.lost().is_empty(),
        "sound relation lost {:?}",
        sound.lost()
    );
    let defect = compare_exhaustive_vs_reduction(
        &first_write,
        &second_write,
        &[0, 0, 0],
        false_independence,
    )
    .unwrap();
    assert_eq!(defect.reduced_schedules, [vec![0, 1]]);
    let lost = defect.lost();
    assert_eq!(lost.len(), 1, "expected one lost history, got {lost:?}");
    assert_eq!(lost[0].objects[&(1, 1)], [1, 1, 2], "the 1,0 order's bytes");
    // The bounded search never reduces: even bound 0 keeps both dependent orders.
    let bounded = compare_bounded_preemptions(&first_write, &second_write, &[0, 0, 0], 0).unwrap();
    assert!(
        bounded.missing().is_empty(),
        "bound 0 missed {:?}",
        bounded.missing()
    );
}

#[test]
fn pct_priorities_demotions_single_participant_and_early_exit() {
    use fos_lab::cpu::{
        Chooser, ChooserError, Priority, ScheduleMode, explore_with_mode, required_pct_runs,
    };

    // 1. Validate depth & K bounds: only d=1 and d=2 admitted; K >= 1 required.
    assert_eq!(
        ScheduleMode::pct(0, 10),
        Err(ChooserError::UnsupportedDepth(0))
    );
    assert_eq!(
        ScheduleMode::pct(3, 10),
        Err(ChooserError::UnsupportedDepth(3))
    );
    assert_eq!(ScheduleMode::pct(2, 0), Err(ChooserError::ZeroMaxSteps));
    assert_eq!(required_pct_runs(2, 32, 2), Some(192));
    assert_eq!(required_pct_runs(4, 32, 2), Some(384));
    assert_eq!(required_pct_runs(4, 32, 3), None);
    assert_eq!(required_pct_runs(0, 32, 2), None);
    assert_eq!(
        explore_with_mode(
            2,
            ScheduleMode::Pct {
                depth: 3,
                max_steps: 8
            },
            0,
            16,
            |_| Ok(())
        ),
        Err(Stop::InvalidScheduleMode)
    );

    // 2. Initial priorities & demotion step invariants.
    let mode = ScheduleMode::pct(2, 12).unwrap();
    let mut first_winners = BTreeSet::new();
    let mut demotion_steps_seen = BTreeSet::new();
    for seed in 0..64u64 {
        let mut chooser = Chooser::<usize>::new(mode, seed).unwrap();
        assert_eq!(chooser.demotion_steps().len(), 1);
        let d_step = chooser.demotion_steps()[0];
        assert!((1..=12).contains(&d_step));
        demotion_steps_seen.insert(d_step);
        chooser.register_all(0..4);
        assert_eq!(chooser.participants_seen(), 4);

        let keys: BTreeSet<u64> = (0..4)
            .map(|id| {
                let p = chooser.priority_of(id).unwrap();
                assert_eq!(p.tier, Priority::TIER_INITIAL);
                p.key
            })
            .collect();
        assert_eq!(keys.len(), 4, "all initial priorities must be distinct");

        let top = (0..4)
            .max_by_key(|&id| chooser.priority_of(id).unwrap())
            .unwrap();
        first_winners.insert(top);
        assert_eq!(chooser.choose(&[0, 1, 2, 3]), Some(top));

        // Run `top` until `d_step`, verifying it stays ahead before demotion and
        // drops strictly below every remaining tier-2 peer at `d_step`.
        for step in 1..=d_step {
            let picked = chooser.choose(&[0, 1, 2, 3]).unwrap();
            assert_eq!(picked, top);
            chooser.finish_step(picked, false);
            if step < d_step {
                assert_eq!(
                    chooser.priority_of(top).unwrap().tier,
                    Priority::TIER_INITIAL
                );
            } else {
                assert_eq!(
                    chooser.priority_of(top).unwrap().tier,
                    Priority::TIER_DEMOTED
                );
            }
        }
        let after = chooser.choose(&[0, 1, 2, 3]).unwrap();
        assert_ne!(after, top, "demoted participant must yield to tier-2 peers");
    }
    assert_eq!(
        first_winners.len(),
        4,
        "every participant must lead under some seed"
    );
    assert_eq!(
        demotion_steps_seen.len(),
        12,
        "demotion steps must span 1..=K"
    );

    // 3. Single participant (n = 1): runs to completion in both modes even when demoted.
    for mode in [ScheduleMode::Uniform, ScheduleMode::pct(2, 4).unwrap()] {
        for seed in 0..16u64 {
            let res = explore_with_mode(1, mode, seed, 16, |cpu| {
                cpu.yield_now()?;
                cpu.yield_now()?;
                Ok(())
            })
            .unwrap();
            assert_eq!(res.participants, 1);
            assert_eq!(res.turns.len(), 3);
            assert!(res.turns.iter().all(|t| t.cpu == 0));
            assert!(!res.exceeded_max_steps);
        }
    }

    // 4. Early exit: highest-priority participant finishes in 1 turn, next highest
    //    immediately takes over, and demotion still triggers cleanly on later turns.
    for seed in 0..32u64 {
        let mut chooser = Chooser::<usize>::new(ScheduleMode::pct(2, 6).unwrap(), seed).unwrap();
        chooser.register_all(0..3);
        let mut order: Vec<usize> = (0..3).collect();
        order.sort_by_key(|&id| std::cmp::Reverse(chooser.priority_of(id).unwrap()));
        let fast = order[0];
        let res = explore_with_mode(3, ScheduleMode::pct(2, 6).unwrap(), seed, 16, |cpu| {
            if cpu.id() == fast {
                return Ok(());
            }
            cpu.yield_now()?;
            Ok(())
        })
        .unwrap();
        assert_eq!(res.turns.len(), 5);
        assert_eq!(res.turns[0].cpu, fast);
        assert_eq!(res.turns[0].boundary, Boundary::Exit);
        assert_eq!(res.turns[1].cpu, order[1]);
        assert!(!res.exceeded_max_steps);
    }
}

#[test]
fn pct_spin_wait_finishes_and_turn_limit_is_inconclusive() {
    use fos_lab::cpu::{
        Chooser, PctCampaignReport, Priority, ScheduleMode, explore_with_mode,
        scheduler::{explore_unified_with_mode, replay_unified_with_mode},
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Spin-wait program: CPU 0 spins until CPU 1 sets `ready = true`.
    //    Even when CPU 0 starts with HIGHER priority than CPU 1, spin_yield lowers
    //    CPU 0 to tier 0 so CPU 1 runs and completes the program cleanly.
    let mode = ScheduleMode::pct(2, 16).unwrap();
    let mut cpu0_started_first = 0usize;
    for seed in 0..64u64 {
        let ready = AtomicBool::new(false);
        let run = explore_with_mode(2, mode, seed, 32, |cpu| {
            if cpu.id() == 0 {
                while !ready.load(Ordering::SeqCst) {
                    cpu.spin_yield()?;
                }
            } else {
                cpu.yield_now()?;
                ready.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("spin-wait seed={seed} failed to finish: {e:?}"));
        assert!(ready.load(Ordering::SeqCst));
        if run.turns[0].cpu == 0 {
            cpu0_started_first += 1;
            assert_eq!(run.turns[0].boundary, Boundary::SpinYield);
            assert_eq!(
                run.turns[1].cpu, 1,
                "spin_yield must immediately yield to CPU 1"
            );
        }
    }
    assert!(
        cpu0_started_first > 0,
        "must exercise seeds where spinner leads"
    );

    // 2. Same spin-wait program through the unified scheduler (`UnifiedCpu::spin_yield`).
    for seed in 0..16u64 {
        let ready = AtomicBool::new(false);
        let run = explore_unified_with_mode(
            2,
            mode,
            seed,
            32,
            |_| Ok(()),
            |cpu| {
                if cpu.id() == 0 {
                    while !ready.load(Ordering::SeqCst) {
                        cpu.spin_yield()?;
                    }
                } else {
                    cpu.yield_now()?;
                    ready.store(true, Ordering::SeqCst);
                }
                Ok(())
            },
        )
        .unwrap_or_else(|e| panic!("unified spin-wait seed={seed} failed: {e:?}"));
        assert!(ready.load(Ordering::SeqCst));
        let ready_replay = AtomicBool::new(false);
        let replayed = replay_unified_with_mode(
            2,
            mode,
            seed,
            &run,
            |_| Ok(()),
            |cpu| {
                if cpu.id() == 0 {
                    while !ready_replay.load(Ordering::SeqCst) {
                        cpu.spin_yield()?;
                    }
                } else {
                    cpu.yield_now()?;
                    ready_replay.store(true, Ordering::SeqCst);
                }
                Ok(())
            },
        )
        .unwrap_or_else(|e| panic!("unified spin-wait replay seed={seed} failed: {e:?}"));
        assert_eq!(replayed, run);
    }

    // 3. Demotion never raises a spin-lowered participant back above tier 0.
    let mut ch = Chooser::<usize>::new(ScheduleMode::pct(2, 1).unwrap(), 7).unwrap();
    assert_eq!(ch.demotion_steps(), &[1]);
    ch.register_all(0..2);
    ch.finish_step(0, true);
    assert_eq!(ch.priority_of(0).unwrap().tier, Priority::TIER_SPIN);

    // 4. True livelock hits Stop::TurnLimit => inconclusive, NEVER a pass, and
    //    invalidates any depth claim.
    let livelock = explore_with_mode(2, mode, 0, 12, |cpu| {
        loop {
            cpu.spin_yield()?;
        }
    });
    assert_eq!(livelock, Err(Stop::TurnLimit));

    // 5. Campaign depth-claim gate checks:
    //    - Inconclusive run => no depth claimed
    //    - Long run (steps > K) => no depth claimed (though defect in long run still counts)
    //    - Insufficient runs (< 3*n*K) => no depth claimed
    //    - Planted defect missed => no depth claimed
    let base = PctCampaignReport {
        name: "gate-check".to_owned(),
        participants: 2,
        configured_k: 10,
        target_depth: 2,
        uniform_runs: 256,
        pct_runs: 60,
        required_pct_runs: Some(60),
        max_observed_steps: 10,
        long_runs: 0,
        inconclusive_runs: 0,
        defects_found_in_long_runs: 0,
        planted_defect_uniform_hits: 0,
        planted_defect_pct_hits: 4,
    };
    assert_eq!(base.claimed_depth(), Some(2));
    assert_eq!(
        PctCampaignReport {
            inconclusive_runs: 1,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            long_runs: 1,
            max_observed_steps: 11,
            defects_found_in_long_runs: 1,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            pct_runs: 59,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            planted_defect_pct_hits: 0,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            defects_found_in_long_runs: 1,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            required_pct_runs: Some(59),
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            required_pct_runs: None,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    // PCT-W11-1: inconsistent report counts (0 observed steps or hits > runs) must fail closed.
    assert_eq!(
        PctCampaignReport {
            max_observed_steps: 0,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            planted_defect_pct_hits: 61,
            ..base.clone()
        }
        .claimed_depth(),
        None
    );
    assert_eq!(
        PctCampaignReport {
            planted_defect_uniform_hits: 257,
            ..base
        }
        .claimed_depth(),
        None
    );
}

#[test]
fn pct_small_two_cpu_exhaustive_schedules_and_bound_holds() {
    use fos_lab::cpu::{ScheduleMode, depth_probability_bound, explore_with_mode};

    // Part A: Enumerate ALL C(3, 1) = 3 schedules of a 2-CPU, K=3 program
    // (CPU 0 has 2 turns, CPU 1 has 1 turn) and verify exact PCT d=2 distribution
    // over all (2! * 3) = 6 (priority_order, demote_step) states meets 1/(n*K) = 1/6.
    let mut exact_counts = std::collections::BTreeMap::<Vec<usize>, usize>::new();
    for p0_higher in [true, false] {
        for demote_step in 1..=3usize {
            let mut rem = [2usize, 1usize];
            let mut prio = if p0_higher { [3u8, 2u8] } else { [2u8, 3u8] };
            let mut sched = Vec::new();
            for step in 1..=3usize {
                let chosen = match (rem[0] > 0, rem[1] > 0) {
                    (true, true) => usize::from(prio[1] > prio[0]),
                    (true, false) => 0,
                    (false, true) => 1,
                    (false, false) => unreachable!(),
                };
                sched.push(chosen);
                rem[chosen] -= 1;
                if step == demote_step {
                    prio[chosen] = 1;
                }
            }
            *exact_counts.entry(sched).or_default() += 1;
        }
    }
    assert_eq!(exact_counts.len(), 3, "must enumerate all 3 schedules");
    assert_eq!(
        exact_counts[&vec![0, 1, 0]],
        1,
        "exact probability 1/6 = 1/(n*K)"
    );
    assert_eq!(exact_counts[&vec![0, 0, 1]], 2);
    assert_eq!(exact_counts[&vec![1, 0, 0]], 3);
    // Drive the same 2-CPU K=3 program through production `explore_with_mode` (`Chooser`)
    // so Part A validates the live PCT scheduler, not just the closed-form expectation (`#1`).
    let k3_mode = ScheduleMode::pct(2, 3).unwrap();
    let k3_bound = depth_probability_bound(2, 3, 2).unwrap();
    assert!((k3_bound - (1.0 / 6.0)).abs() < 1e-12);
    let mut k3_observed = std::collections::BTreeMap::<Vec<usize>, usize>::new();
    let k3_trials = 600u64;
    for seed in 0..k3_trials {
        let run = explore_with_mode(2, k3_mode, seed, 16, |cpu| {
            if cpu.id() == 0 {
                cpu.yield_now()?;
            }
            Ok(())
        })
        .unwrap();
        assert!(!run.exceeded_max_steps);
        let order: Vec<usize> = run.turns.iter().map(|t| t.cpu).collect();
        assert!(
            exact_counts.contains_key(&order),
            "unexpected K=3 schedule from production Chooser: {order:?}"
        );
        *k3_observed.entry(order).or_default() += 1;
    }
    assert_eq!(
        k3_observed.len(),
        3,
        "production Chooser must explore all 3 K=3 schedules: {k3_observed:?}"
    );
    let rare_hits = k3_observed[&vec![0, 1, 0]];
    assert!(
        (rare_hits as f64 / k3_trials as f64) >= 0.10,
        "production PCT d=2 rate for [0,1,0] ({rare_hits}/{k3_trials}) fell unreasonably far below 1/6"
    );

    // Part B: 2-CPU program small enough to list EVERY schedule (CPU 0: 3 turns,
    // CPU 1: 2 turns => K = 5, C(5,2) = 10 total schedules).
    let mut all_schedules = Vec::new();
    fn list_schedules(r0: usize, r1: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if r0 == 0 && r1 == 0 {
            out.push(cur.clone());
            return;
        }
        if r0 > 0 {
            cur.push(0);
            list_schedules(r0 - 1, r1, cur, out);
            cur.pop();
        }
        if r1 > 0 {
            cur.push(1);
            list_schedules(r0, r1 - 1, cur, out);
            cur.pop();
        }
    }
    list_schedules(3, 2, &mut Vec::new(), &mut all_schedules);
    assert_eq!(all_schedules.len(), 10);

    // Depth-2 defect: CPU 0 begins before CPU 1 runs, then CPU 1 runs both of its
    // turns to completion before CPU 0 finishes ([0, 1, 1, 0, 0] or [0, 0, 1, 1, 0]).
    let is_defect = |order: &[usize]| {
        let first_0 = order.iter().position(|&c| c == 0).unwrap();
        let last_0 = order.iter().rposition(|&c| c == 0).unwrap();
        let first_1 = order.iter().position(|&c| c == 1).unwrap();
        let last_1 = order.iter().rposition(|&c| c == 1).unwrap();
        first_0 < first_1 && last_1 < last_0 && (last_1 - first_1 == 1)
    };
    let defect_schedules: Vec<&Vec<usize>> =
        all_schedules.iter().filter(|s| is_defect(s)).collect();
    assert_eq!(
        defect_schedules,
        vec![&vec![0, 0, 1, 1, 0], &vec![0, 1, 1, 0, 0]]
    );

    let bound = depth_probability_bound(2, 5, 2).unwrap();
    assert!((bound - 0.1).abs() < 1e-12);
    let mode = ScheduleMode::pct(2, 5).unwrap();
    let trials = 1000u64;
    let mut hits = 0usize;
    for seed in 0..trials {
        let run = explore_with_mode(2, mode, seed, 16, |cpu| {
            let yields = if cpu.id() == 0 { 2 } else { 1 };
            for _ in 0..yields {
                cpu.yield_now()?;
            }
            Ok(())
        })
        .unwrap();
        assert!(!run.exceeded_max_steps);
        let order: Vec<usize> = run.turns.iter().map(|t| t.cpu).collect();
        assert!(all_schedules.contains(&order));
        hits += usize::from(is_defect(&order));
    }
    let measured = hits as f64 / trials as f64;
    assert!(
        measured >= bound,
        "measured PCT rate {measured:.4} ({hits}/{trials}) fell below bound {bound:.4}"
    );
}

#[test]
fn pct_unified_scheduler_counts_all_participants_and_replays_mode() {
    use fos_lab::cpu::ScheduleMode;
    use fos_lab::cpu::scheduler::{
        SchedulerStop, explore_unified, explore_unified_with_mode, replay_unified,
        replay_unified_with_mode,
    };

    let setup = |sched: &fos_lab::cpu::scheduler::SchedulerHandle| {
        sched.schedule_timer(1, 50, |_, h| h.note("t1"))?;
        sched.schedule_io(1, 50, |t, h| {
            h.note("io1")?;
            h.schedule_task_wake(1, t, |_, h2| h2.note("w1"))?;
            h.wake_cpu(0, t)?;
            Ok(())
        })
    };
    let work = |cpu: &mut fos_lab::cpu::scheduler::UnifiedCpu| {
        cpu.park()?;
        cpu.scheduler().note("done")
    };

    let pct = ScheduleMode::pct(2, 8).unwrap();
    let pct_run = explore_unified_with_mode(1, pct, 11, 16, setup, work).unwrap();
    assert_eq!(pct_run.mode, pct);
    // 1 CPU + 1 timer + 1 io + 1 dynamic task wake = 4 participants in `n`.
    assert_eq!(pct_run.participants, 4);
    assert!(!pct_run.exceeded_max_steps);
    assert!(
        pct_run
            .replay_cmd()
            .contains("--mode pct --depth 2 --max-steps 8 --seed 11")
    );

    // Exact replay with matching mode & seed succeeds.
    assert_eq!(
        replay_unified_with_mode(1, pct, 11, &pct_run, setup, work),
        Ok(pct_run.clone())
    );
    // Replaying a PCT recording under Uniform mode MUST fail closed at step 0.
    assert!(matches!(
        replay_unified(1, 11, &pct_run, setup, work),
        Err(SchedulerStop::ReplayMismatch { step: 0, .. })
    ));

    // Legacy Uniform run replay command explicitly records `--mode uniform`.
    let uni_run = explore_unified(1, 11, 16, setup, work).unwrap();
    assert_eq!(uni_run.mode, ScheduleMode::Uniform);
    assert_eq!(uni_run.participants, 4);
    assert!(uni_run.replay_cmd().contains("--mode uniform --seed 11"));
    assert_eq!(replay_unified(1, 11, &uni_run, setup, work), Ok(uni_run));

    check_unified_probe_precedence_and_metadata_replay();
}

fn check_unified_probe_precedence_and_metadata_replay() {
    use fos_lab::cpu::ScheduleMode;
    use fos_lab::cpu::scheduler::{
        EventKind, SchedulerStop, explore_unified, explore_unified_with_mode,
        replay_unified_with_mode,
    };

    // Single-runner violation must never be masked by a subsequent callback error.
    let cpu_masked = explore_unified(
        1,
        7,
        8,
        |_| Ok(()),
        |cpu| {
            let handle = cpu.scheduler().clone();
            let refused = std::thread::spawn(move || handle.note("rogue"))
                .join()
                .unwrap();
            assert!(matches!(refused, Err(SchedulerStop::ForeignRunner { .. })));
            Err(SchedulerStop::Cpu(Stop::Incomplete))
        },
    )
    .unwrap_err();
    assert_eq!(
        cpu_masked,
        SchedulerStop::ForeignRunner {
            operation: "note",
            holder: Some(EventKind::Cpu(0)),
        }
    );

    let setup_masked = explore_unified(
        1,
        7,
        8,
        |h| {
            let handle = h.clone();
            let refused = std::thread::spawn(move || handle.note("rogue-setup"))
                .join()
                .unwrap();
            assert!(matches!(refused, Err(SchedulerStop::ForeignRunner { .. })));
            Err(SchedulerStop::Cpu(Stop::Incomplete))
        },
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        setup_masked,
        SchedulerStop::ForeignRunner {
            operation: "note",
            holder: None,
        }
    );

    let timer_masked = explore_unified(
        1,
        7,
        8,
        |h| {
            h.schedule_timer(1, 5, |_, h2| {
                let handle = h2.clone();
                let refused = std::thread::spawn(move || handle.note("rogue-timer"))
                    .join()
                    .unwrap();
                assert!(matches!(refused, Err(SchedulerStop::ForeignRunner { .. })));
                Err(SchedulerStop::Cpu(Stop::Incomplete))
            })
        },
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        timer_masked,
        SchedulerStop::ForeignRunner {
            operation: "note",
            holder: Some(EventKind::RuntimeTimer(1)),
        }
    );

    // Replay must verify participants and exceeded_max_steps metadata fail-closed.
    let tight_pct = ScheduleMode::pct(2, 1).unwrap();
    let setup = |h: &fos_lab::cpu::scheduler::SchedulerHandle| {
        h.schedule_timer(1, 5, |_, h2| h2.note("t1"))
    };
    let long_run = explore_unified_with_mode(1, tight_pct, 3, 8, setup, |_| Ok(())).unwrap();
    assert_eq!(long_run.participants, 2);
    assert!(long_run.exceeded_max_steps);
    assert_eq!(
        replay_unified_with_mode(1, tight_pct, 3, &long_run, setup, |_| Ok(())),
        Ok(long_run.clone())
    );

    let mut forged_participants = long_run.clone();
    forged_participants.participants = 1;
    let err_part =
        replay_unified_with_mode(1, tight_pct, 3, &forged_participants, setup, |_| Ok(()))
            .unwrap_err();
    assert!(matches!(
        err_part,
        SchedulerStop::ReplayMismatch { step, ref detail }
            if step == long_run.decisions.len() && detail.contains("participants")
    ));

    let mut forged_bound = long_run.clone();
    forged_bound.exceeded_max_steps = false;
    let err_bound =
        replay_unified_with_mode(1, tight_pct, 3, &forged_bound, setup, |_| Ok(())).unwrap_err();
    assert!(matches!(
        err_bound,
        SchedulerStop::ReplayMismatch { step, ref detail }
            if step == long_run.decisions.len() && detail.contains("exceeded_max_steps")
    ));

    // SCHED-W11-1: `RunnerProbe::enter` must use atomic 0->1 CAS so rejected concurrent
    // callers never transiently inflate `active_count()` above 1 or poison subsequent entries.
    let probe = fos_lab::cpu::scheduler::RunnerProbe::default();
    let guard = probe.enter(EventKind::Cpu(0)).unwrap();
    assert_eq!(probe.active_count(), 1);
    let intruder = probe.clone();
    let refused = std::thread::spawn(move || intruder.enter(EventKind::RuntimeTimer(1)))
        .join()
        .unwrap();
    assert!(matches!(
        refused,
        Err(SchedulerStop::ConcurrentRunner {
            active: 2,
            participant: EventKind::RuntimeTimer(1),
        })
    ));
    assert_eq!(probe.active_count(), 1);
    assert_eq!(
        probe.violation(),
        Some(SchedulerStop::ConcurrentRunner {
            active: 2,
            participant: EventKind::RuntimeTimer(1),
        })
    );
    drop(guard);
    assert_eq!(probe.active_count(), 0);
    // Positive control: a fresh legitimate entry succeeds cleanly after the holder releases.
    let guard2 = probe.enter(EventKind::Cpu(0)).unwrap();
    assert_eq!(probe.active_count(), 1);
    drop(guard2);
    assert_eq!(probe.active_count(), 0);

    // End-to-end negative control: a discarded concurrent `enter` inside a CPU turn fails the run.
    let concurrent_masked = explore_unified(
        1,
        7,
        8,
        |_| Ok(()),
        |cpu| {
            let refused = cpu
                .scheduler()
                .runner_probe()
                .enter(EventKind::RuntimeTimer(9));
            assert!(matches!(
                refused,
                Err(SchedulerStop::ConcurrentRunner {
                    active: 2,
                    participant: EventKind::RuntimeTimer(9),
                })
            ));
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(
        concurrent_masked,
        SchedulerStop::ConcurrentRunner {
            active: 2,
            participant: EventKind::RuntimeTimer(9),
        }
    );
}
