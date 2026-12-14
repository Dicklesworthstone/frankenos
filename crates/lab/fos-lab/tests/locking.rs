use fos_lab::cpu::locking::{Guard::*, Violation::*, Wait::*};
use fos_lab::cpu::{Boundary, Cpu, Interrupt::*, Stop, Stop::Lock, run};

#[test]
fn cursor_reentry_and_reverse_edges_preserve_the_outer_guard() {
    run(1, &[0], |cpu| {
        cpu.enter(PageTable(2))?;
        cpu.enter(PageTable(5))?;
        cpu.enter(Mappings(7))?;
        assert_eq!(
            cpu.try_enter(PageTable(2), true),
            Err(Lock(Order {
                held: PageTable(2),
                requested: PageTable(2),
            }))
        );
        assert_eq!(
            cpu.leave(PageTable(5)),
            Err(Lock(Release {
                top: Some(Mappings(7)),
                requested: PageTable(5),
            }))
        );
        assert_eq!(cpu.preempt_depth(), 3);
        cpu.leave(Mappings(7))?;
        cpu.leave(PageTable(5))?;
        cpu.leave(PageTable(2))?;
        for (held, requested) in [
            (Mappings(7), PageTable(2)),
            (PageTable(5), PageTable(2)),
            (PageTable(2), PageTable(2)),
        ] {
            cpu.enter(held)?;
            assert_eq!(cpu.enter(requested), Err(Lock(Order { held, requested })));
            assert_eq!(cpu.preempt_depth(), 1);
            cpu.leave(held)?;
            assert_eq!(cpu.preempt_depth(), 0);
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn reclaim_skips_busy_tables_and_a_successful_try_is_a_leaf() {
    run(1, &[0], |cpu| {
        cpu.enter(Mappings(7))?;
        assert!(!cpu.try_enter(PageTable(2), false)?);
        assert_eq!(cpu.preempt_depth(), 1);
        assert!(cpu.try_enter(PageTable(2), true)?);
        assert_eq!(
            cpu.try_enter(PageTable(5), true),
            Err(Lock(Order {
                held: PageTable(2),
                requested: PageTable(5),
            }))
        );
        cpu.leave(PageTable(2))?;
        cpu.leave(Mappings(7))?;
        cpu.check_wait(Ipi)
    })
    .unwrap();
}

#[test]
fn a_simulator_cut_preserves_the_cursor_but_parking_requires_release() {
    let replay = || {
        run(2, &[0, 1, 0, 0], |cpu| {
            if cpu.id() == 1 {
                return cpu.check_wait(Ipi);
            }
            cpu.enter(Preempt)?;
            cpu.enter(PageTable(2))?;
            cpu.yield_now()?;
            assert_eq!(cpu.preempt_depth(), 2);
            assert_eq!(
                cpu.check_wait(Ipi),
                Err(Lock(WouldBlock(Ipi, Some(PageTable(2)))))
            );
            assert_eq!(
                cpu.sleep_until(12),
                Err(Lock(WouldBlock(Sleep, Some(PageTable(2)))))
            );
            cpu.leave(PageTable(2))?;
            assert_eq!(
                cpu.check_wait(Ipi),
                Err(Lock(WouldBlock(Ipi, Some(Preempt))))
            );
            cpu.leave(Preempt)?;
            cpu.check_wait(Ipi)?;
            cpu.enter(Sleeping(3))?;
            assert_eq!(
                cpu.check_wait(Component),
                Err(Lock(WouldBlock(Component, Some(Sleeping(3)))))
            );
            cpu.sleep_until(12)?;
            cpu.leave(Sleeping(3))?;
            cpu.check_wait(Component)
        })
        .unwrap()
    };
    let turns = replay();
    assert_eq!(turns, replay());
    assert_eq!(turns[2].boundary, Boundary::SleepUntil(12));
    assert_eq!(turns[3].tick, 12);
}

fn drain_at_limit(cpu: &mut Cpu, level: u8) -> Result<(), Stop> {
    assert!(cpu.inject(Irq(level), |cpu| {
        if level < 8 {
            return drain_at_limit(cpu, level + 1);
        }
        cpu.mask(true);
        for priority in [1, 10, 9] {
            assert!(!cpu.post_irq(Irq(priority), |_| unreachable!())?);
        }
        cpu.mask(false);
        assert_eq!(
            cpu.drain_deferred(|_, _| unreachable!()),
            Err(Stop::NestingLimit)
        );
        assert_eq!(cpu.active_interrupt(), Some(Irq(8)));
        Ok(())
    })?);
    Ok(())
}

fn check_deferred_return() {
    let replay = || {
        run(1, &[0, 0], |cpu| {
            drain_at_limit(cpu, 1)?;
            let pending = cpu.deferred_irqs().to_vec();
            cpu.enter(MaskIrq)?;
            let guarded = cpu.is_masked();
            assert!(cpu.inject(Nmi, |cpu| {
                cpu.mask(true);
                Ok(())
            })?);
            let saved = cpu.irq_trace().last().unwrap().saved_masked;
            cpu.mask(true);
            cpu.enter(MaskIrq)?;
            cpu.mask(false);
            cpu.leave(MaskIrq)?;
            cpu.mask(true);
            cpu.leave(MaskIrq)?;
            assert_eq!(
                (pending, guarded, saved, cpu.is_masked()),
                (vec![1, 10, 9], true, true, false),
            );
            cpu.mask(true);
            cpu.enter(MaskIrq)?;
            cpu.mask(false);
            cpu.leave(MaskIrq)?;
            assert!(cpu.is_masked());
            assert_eq!(cpu.drain_deferred(|_, _| unreachable!())?, 0);
            cpu.mask(false);
            cpu.yield_now()?;
            // Failure after entry must not resurrect an already delivered IRQ.
            let mut delivered = Vec::new();
            assert_eq!(
                cpu.drain_deferred(|cpu, priority| {
                    delivered.push(priority);
                    assert_eq!(cpu.deferred_irqs(), &[1, 9]);
                    assert_eq!(cpu.drain_deferred(|_, _| unreachable!())?, 0);
                    cpu.mask(true);
                    Err(Stop::NestingLimit)
                }),
                Err(Stop::NestingLimit)
            );
            assert!(!cpu.is_masked());
            assert_eq!(cpu.active_interrupt(), None);
            assert_eq!(
                cpu.drain_deferred(|cpu, priority| {
                    assert_eq!(cpu.active_interrupt(), Some(Irq(priority)));
                    delivered.push(priority);
                    Ok(())
                })?,
                2
            );
            assert!(cpu.deferred_irqs().is_empty());
            assert_eq!(delivered, [10, 9, 1]);
            assert_eq!(cpu.irq_trace().len(), 12);
            Ok(())
        })
        .unwrap()
    };
    assert_eq!(replay(), replay());
}

#[test]
fn nested_masks_and_interrupt_frames_protect_interrupted_guards() {
    check_deferred_return();
    run(1, &[0], |cpu| {
        cpu.enter(PageTable(2))?;
        assert!(cpu.inject(Irq(1), |cpu| {
            assert_eq!(
                cpu.leave(PageTable(2)),
                Err(Lock(Release {
                    top: Some(PageTable(2)),
                    requested: PageTable(2),
                }))
            );
            assert_eq!(cpu.enter(PageTable(2)), Err(Lock(Context(PageTable(2)))));
            assert_eq!(cpu.enter(IrqShared(1)), Err(Lock(Context(IrqShared(1)))));
            cpu.enter(MaskIrq)?;
            cpu.enter(MaskIrq)?;
            cpu.leave(MaskIrq)?;
            assert!(!cpu.inject(Irq(2), |_| unreachable!())?);
            cpu.enter(IrqShared(1))?;
            assert!(cpu.inject(Nmi, |cpu| {
                assert_eq!(cpu.enter(IrqShared(1)), Err(Lock(Context(IrqShared(1)))));
                assert_eq!(
                    cpu.check_wait(Ipi),
                    Err(Lock(WouldBlock(Ipi, Some(IrqShared(1)))))
                );
                Ok(())
            })?);
            cpu.leave(IrqShared(1))?;
            cpu.leave(MaskIrq)?;
            assert!(cpu.inject(Irq(2), |_| Ok(()))?);
            Ok(())
        })?);
        cpu.leave(PageTable(2))?;
        cpu.mask(true);
        cpu.enter(MaskIrq)?;
        cpu.leave(MaskIrq)?;
        assert!(!cpu.inject(Irq(1), |_| unreachable!())?);
        cpu.mask(false);
        cpu.check_wait(Sleep)
    })
    .unwrap();
}

#[test]
fn thieves_only_try_and_never_hold_two_queues() {
    run(2, &[0, 1], |cpu| {
        let local = RunQueue(cpu.id());
        let peer = RunQueue(1 - cpu.id());
        cpu.enter(local)?;
        assert_eq!(
            cpu.try_enter(peer, true),
            Err(Lock(Order {
                held: local,
                requested: peer,
            }))
        );
        cpu.leave(local)?;
        assert_eq!(cpu.enter(peer), Err(Lock(Context(peer))));
        assert!(!cpu.try_enter(peer, false)?);
        assert!(cpu.try_enter(peer, true)?);
        cpu.leave(peer)
    })
    .unwrap();
}

#[test]
fn leaked_guards_stop_at_the_first_return_boundary() {
    assert_eq!(
        run(1, &[0], |cpu| cpu.enter(PageTable(2))),
        Err(Lock(Leaked(PageTable(2))))
    );
    assert_eq!(
        run(1, &[0], |cpu| {
            cpu.inject(Irq(1), |cpu| cpu.enter(MaskIrq))?;
            unreachable!()
        }),
        Err(Lock(Leaked(MaskIrq)))
    );
}
