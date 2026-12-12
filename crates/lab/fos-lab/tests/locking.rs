use fos_lab::cpu::locking::{Guard::*, Violation::*, Wait::*};
use fos_lab::cpu::{Boundary, Interrupt::*, Stop::Lock, run};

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

#[test]
fn nested_masks_and_interrupt_frames_protect_interrupted_guards() {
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
