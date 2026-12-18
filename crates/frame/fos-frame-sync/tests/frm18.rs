//! Unit and weak-memory Miri tests for `fos-frame-sync` (`FRM.18`, `fos-4moud`).
//! All tests in this file run cleanly under both normal `cargo test` AND pinned Miri
//! with `-Zmiri-weak-memory-emulation`.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use fos_frame_sync::{
    AcquireOutcome, AllocBudget, CountingYield, CpuLockState, EpochDomain, LockClass, MpscInbox,
    NoopYield, PubCell, ReclaimQueue, SleepingLock, SyncError, WaitKind,
};

#[test]
fn fos_3s1_release_acquire_publication_and_mpsc_inbox_conservation() {
    // Multi-round Release/Acquire payload publication across real threads (Miri weak-memory safe).
    let hook = Arc::new(CountingYield::default());
    for round in 0u64..8 {
        let cell = Arc::new(PubCell::new());
        let c_pub = Arc::clone(&cell);
        let h_pub = Arc::clone(&hook);
        let payload = 0xA5A5_0000_0000_0001u64.wrapping_add(round * 17);
        let tag = 0x100 + round;
        let writer = thread::spawn(move || c_pub.publish(payload, tag, h_pub.as_ref()));
        let got = loop {
            if let Some(pair) = cell.try_consume(hook.as_ref()) {
                break pair;
            }
            thread::yield_now();
        };
        assert_eq!(writer.join().expect("join writer"), Ok(()));
        assert_eq!(got, (payload, tag));
        assert_eq!(
            cell.publish(0, 0, &NoopYield),
            Err(SyncError::AlreadyPublished)
        );
    }

    // Concurrent dual-publisher race: exactly one wins, payload/tag never tear!
    let race_cell = Arc::new(PubCell::new());
    let c1 = Arc::clone(&race_cell);
    let c2 = Arc::clone(&race_cell);
    let h1 = Arc::clone(&hook);
    let h2 = Arc::clone(&hook);
    let t1 = thread::spawn(move || c1.publish(0x1111_1111, 0xAAAA, h1.as_ref()));
    let t2 = thread::spawn(move || c2.publish(0x2222_2222, 0xBBBB, h2.as_ref()));
    let got_race = loop {
        if let Some(pair) = race_cell.try_consume(hook.as_ref()) {
            break pair;
        }
        thread::yield_now();
    };
    let r1 = t1.join().expect("join t1");
    let r2 = t2.join().expect("join t2");
    assert!(
        (r1.is_ok() && r2 == Err(SyncError::AlreadyPublished))
            || (r2.is_ok() && r1 == Err(SyncError::AlreadyPublished))
    );
    if r1.is_ok() {
        assert_eq!(got_race, (0x1111_1111, 0xAAAA));
    } else {
        assert_eq!(got_race, (0x2222_2222, 0xBBBB));
    }

    // Lock-free MPSC wake inbox with 2 concurrent producers + 1 consumer under weak memory.
    let inbox = Arc::new(MpscInbox::try_new(16).expect("inbox"));
    let items_per_prod = 12usize;
    let mut producers = Vec::new();
    for p in 0usize..2 {
        let q = Arc::clone(&inbox);
        let h = Arc::clone(&hook);
        producers.push(thread::spawn(move || {
            for seq in 0..items_per_prod {
                let ticket = ((p as u64) << 16) | (seq as u64);
                while q.push(ticket, h.as_ref()).is_err() {
                    thread::yield_now();
                }
            }
        }));
    }

    let mut received = Vec::with_capacity(2 * items_per_prod);
    while received.len() < 2 * items_per_prod {
        if let Some(t) = inbox.pop(hook.as_ref()) {
            received.push(t);
        } else {
            thread::yield_now();
        }
    }
    for p in producers {
        p.join().expect("join producer");
    }
    received.sort_unstable();
    let mut expected = Vec::new();
    for p in 0usize..2 {
        for seq in 0..items_per_prod {
            expected.push(((p as u64) << 16) | (seq as u64));
        }
    }
    expected.sort_unstable();
    assert_eq!(received, expected);
    assert_eq!(inbox.pop(&NoopYield), None);
    assert!(hook.count.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

#[test]
fn fos_e4g_irq_safe_locks_nested_delivery_and_nmi_controls() {
    let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu");
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;

    // IrqShared requires effective IRQ mask before acquisition.
    assert_eq!(
        cpu.acquire(LockClass::IrqShared(1), &mut budget, &hook),
        Err(SyncError::LockContextRefused(LockClass::IrqShared(1)))
    );

    // Nested MaskIrq saves and restores explicit mask bit cleanly.
    assert!(!cpu.effective_irq_masked());
    cpu.acquire(LockClass::MaskIrq, &mut budget, &hook)
        .expect("outer mask");
    assert!(cpu.effective_irq_masked());
    cpu.acquire(LockClass::IrqShared(1), &mut budget, &hook)
        .expect("irq shared");
    // Cannot take a second IrqShared leaf lock.
    assert_eq!(
        cpu.acquire(LockClass::IrqShared(2), &mut budget, &hook),
        Err(SyncError::LockOrderViolation {
            held: LockClass::IrqShared(1),
            requested: LockClass::IrqShared(2),
        })
    );

    // While IRQs are masked (MaskIrq + IrqShared), normal IRQ delivery MUST be refused,
    // while NMI STILL enters and observes effective_irq_masked() == true.
    assert_eq!(cpu.enter_irq(), Err(SyncError::IrqMasked));
    assert_eq!(cpu.enter_nmi(), Ok(true));
    assert_eq!(
        cpu.acquire(LockClass::MaskIrq, &mut budget, &hook),
        Err(SyncError::LockContextRefused(LockClass::MaskIrq))
    );
    assert_eq!(
        cpu.acquire(LockClass::IrqShared(3), &mut budget, &hook),
        Err(SyncError::LockContextRefused(LockClass::IrqShared(3)))
    );
    cpu.exit_nmi().expect("exit nmi");

    // Unwind outer mask+irq guards and confirm explicit mask restored to false.
    cpu.release(LockClass::IrqShared(1), &hook)
        .expect("rel irq");
    cpu.release(LockClass::MaskIrq, &hook).expect("rel mask");
    assert!(!cpu.effective_irq_masked());

    // Nested IRQ delivery interrupting an unmasked PageTable guard: handler cannot release
    // outer guard, cannot take VM/queue locks, and cannot leak a guard on interrupt return.
    cpu.acquire(LockClass::PageTable(2), &mut budget, &hook)
        .expect("outer pt");
    cpu.enter_irq().expect("irq 1");
    assert_eq!(
        cpu.release(LockClass::PageTable(2), &hook),
        Err(SyncError::ReleaseWrongFrame {
            guard_frame: 0,
            current_frame: 1,
        })
    );
    assert_eq!(
        cpu.acquire(LockClass::PageTable(5), &mut budget, &hook),
        Err(SyncError::LockContextRefused(LockClass::PageTable(5)))
    );
    cpu.acquire(LockClass::MaskIrq, &mut budget, &hook)
        .expect("nested irq mask");
    assert_eq!(cpu.enter_irq(), Err(SyncError::IrqMasked));
    assert_eq!(
        cpu.exit_irq(),
        Err(SyncError::LeakedGuard(LockClass::MaskIrq))
    );
    cpu.release(LockClass::MaskIrq, &hook)
        .expect("release nested mask");
    cpu.exit_irq().expect("clean irq exit");
    cpu.release(LockClass::PageTable(2), &hook).expect("rel pt");
    cpu.check_thread_exit().expect("clean exit");

    // Verify IRQ nesting limit (8) refuses 9th entry without corrupting depth.
    for _ in 0..8 {
        cpu.enter_irq().expect("nest irq");
    }
    assert_eq!(
        cpu.enter_irq(),
        Err(SyncError::IrqNestingOverflow { max_depth: 8 })
    );
    assert_eq!(cpu.irq_depth(), 8);
    for _ in 0..8 {
        cpu.exit_irq().expect("unnest irq");
    }
    assert_eq!(cpu.irq_depth(), 0);

    // Reject max_irq_depth values whose nested IRQ+NMI stack could wrap `frame_depth() as u8`.
    assert_eq!(
        CpuLockState::try_new(0, 8, u8::MAX),
        Err(SyncError::InvalidCapacity)
    );
    assert_eq!(
        CpuLockState::try_new(0, 8, u8::MAX - 1),
        Err(SyncError::InvalidCapacity)
    );
}

#[test]
fn fos_tv9_epoch_reclamation_oracle_and_lock_order_refusals() {
    // 1. Cross-thread paused ReadGuard vs writer retire/reclaim race under Miri.
    let domain = Arc::new(EpochDomain::try_new(4, 4).expect("domain"));
    let hook = Arc::new(CountingYield::default());
    let gen0 = domain
        .publish_slot(0, 0xCAFE_0001, hook.as_ref())
        .expect("publish");

    let guard = domain.pin(0, hook.as_ref()).expect("pin reader 0");
    assert_eq!(guard.read_slot(0, gen0), Ok(0xCAFE_0001));
    assert!(guard.belongs_to(&domain));

    // A duplicate/concurrent publish_slot against a LIVE slot MUST fail closed without
    // corrupting the live slot's payload!
    assert_eq!(
        domain.publish_slot(0, 0xBAD0_DEAD, hook.as_ref()),
        Err(SyncError::SlotNotLive { slot: 0 })
    );
    assert_eq!(guard.read_slot(0, gen0), Ok(0xCAFE_0001));

    // Writer retires slot 0 in another thread while reader 0 stays pinned.
    let dom_w = Arc::clone(&domain);
    let hook_w = Arc::clone(&hook);
    let mut rq = thread::spawn(move || {
        let mut rq = ReclaimQueue::new();
        let mut budget = AllocBudget::unlimited();
        rq.retire(&dom_w, 0, gen0, &mut budget, hook_w.as_ref())
            .expect("retire");
        let early = rq.try_reclaim(&dom_w, hook_w.as_ref());
        assert_eq!(
            early, 0,
            "must not reclaim while paused ReadGuard holds epoch"
        );
        rq
    })
    .join()
    .expect("writer join");

    // Paused reader MUST still observe the retired (not freed!) payload cleanly.
    assert_eq!(guard.read_slot(0, gen0), Ok(0xCAFE_0001));
    assert_eq!(domain.slot_is_free(0), Some(false));
    drop(guard);

    // After paused guard drops, reclamation succeeds and bumps generation.
    assert_eq!(rq.try_reclaim(&domain, hook.as_ref()), 1);
    assert_eq!(domain.slot_is_free(0), Some(true));
    assert_eq!(domain.slot_generation(0), Some(gen0 + 1));

    // Any stale read against reclaimed slot fails closed with UseAfterReclaim.
    let g2 = domain.pin(0, hook.as_ref()).expect("re-pin");
    assert!(matches!(
        g2.read_slot(0, gen0),
        Err(SyncError::UseAfterReclaim { slot: 0, .. })
    ));
    drop(g2);

    // Passing a foreign EpochDomain with fewer slots to try_reclaim must neither panic OOB
    // nor falsely drop/count the pending retirement from the real domain.
    let gen3 = domain
        .publish_slot(3, 0xBEEF_0003, hook.as_ref())
        .expect("publish slot 3");
    let mut rq_foreign = ReclaimQueue::new();
    let mut b_foreign = AllocBudget::unlimited();
    rq_foreign
        .retire(&domain, 3, gen3, &mut b_foreign, hook.as_ref())
        .expect("retire slot 3");
    let smaller_foreign = EpochDomain::try_new(1, 2).expect("small foreign domain");
    assert_eq!(rq_foreign.try_reclaim(&smaller_foreign, hook.as_ref()), 0);
    assert_eq!(rq_foreign.pending_len(), 1);
    assert_eq!(rq_foreign.try_reclaim(&domain, hook.as_ref()), 1);
    assert_eq!(rq_foreign.pending_len(), 0);

    // 2. Lock-order graph (`docs/spec/locking.md`): 2 -> 5 -> list(7) valid; inversions refused.
    let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu");
    let mut budget = AllocBudget::unlimited();
    cpu.acquire(LockClass::PageTable(2), &mut budget, &NoopYield)
        .expect("pt 2");
    assert_eq!(
        cpu.acquire(LockClass::PageTable(2), &mut budget, &NoopYield),
        Err(SyncError::LockOrderViolation {
            held: LockClass::PageTable(2),
            requested: LockClass::PageTable(2),
        })
    );
    cpu.acquire(LockClass::PageTable(5), &mut budget, &NoopYield)
        .expect("pt 5");
    assert_eq!(
        cpu.acquire(LockClass::PageTable(3), &mut budget, &NoopYield),
        Err(SyncError::LockOrderViolation {
            held: LockClass::PageTable(5),
            requested: LockClass::PageTable(3),
        })
    );
    cpu.acquire(LockClass::Mappings(7), &mut budget, &NoopYield)
        .expect("mappings 7");
    assert_eq!(
        cpu.check_wait(WaitKind::Ipi),
        Err(SyncError::WouldBlock {
            wait: WaitKind::Ipi,
            blocker: Some(LockClass::Mappings(7)),
        })
    );
    cpu.release(LockClass::Mappings(7), &NoopYield)
        .expect("rel m");
    cpu.release(LockClass::PageTable(5), &NoopYield)
        .expect("rel 5");
    cpu.release(LockClass::PageTable(2), &NoopYield)
        .expect("rel 2");
    cpu.check_wait(WaitKind::Ipi)
        .expect("wait allowed once released");

    // Opportunistic reclaim: busy skip leaves hold list unchanged; success is terminal leaf.
    cpu.acquire(LockClass::Mappings(7), &mut budget, &NoopYield)
        .expect("reclaim m");
    assert_eq!(
        cpu.try_acquire(LockClass::PageTable(2), false, &mut budget, &NoopYield),
        Ok(false)
    );
    assert_eq!(cpu.hold_count(), 1);
    assert_eq!(
        cpu.try_acquire(LockClass::PageTable(2), true, &mut budget, &NoopYield),
        Ok(true)
    );
    assert_eq!(
        cpu.acquire(LockClass::IrqShared(1), &mut budget, &NoopYield),
        Err(SyncError::LockContextRefused(LockClass::IrqShared(1)))
    );
    assert_eq!(
        cpu.acquire(LockClass::PageTable(5), &mut budget, &NoopYield),
        Err(SyncError::LockOrderViolation {
            held: LockClass::Mappings(7),
            requested: LockClass::PageTable(5),
        })
    );
    assert_eq!(
        cpu.try_acquire(LockClass::PageTable(5), true, &mut budget, &NoopYield),
        Err(SyncError::LockOrderViolation {
            held: LockClass::PageTable(2),
            requested: LockClass::PageTable(5),
        })
    );
    cpu.release(LockClass::PageTable(2), &NoopYield)
        .expect("rel rev");
    cpu.release(LockClass::Mappings(7), &NoopYield)
        .expect("rel m");

    // RunQueue: thief may only try_acquire; never hold two run queues.
    assert_eq!(
        cpu.acquire(LockClass::RunQueue(1), &mut budget, &NoopYield),
        Err(SyncError::LockContextRefused(LockClass::RunQueue(1)))
    );
    assert_eq!(
        cpu.try_acquire(LockClass::RunQueue(1), true, &mut budget, &NoopYield),
        Ok(true)
    );
    assert_eq!(
        cpu.acquire(LockClass::RunQueue(0), &mut budget, &NoopYield),
        Err(SyncError::LockOrderViolation {
            held: LockClass::RunQueue(1),
            requested: LockClass::RunQueue(0),
        })
    );
    cpu.release(LockClass::RunQueue(1), &NoopYield)
        .expect("rel rq");

    let mut source = CpuLockState::try_new(1, 1, 1).unwrap();
    let remote = LockClass::RunQueue(1);
    let local = LockClass::RunQueue(0);
    let mut calls = 0;
    source.acquire(remote, &mut budget, &NoopYield).unwrap();
    assert_eq!(
        cpu.try_take_remote(&source, &mut budget, &NoopYield, || {
            calls += 1;
            true
        }),
        Ok(false)
    );
    source.release(remote, &NoopYield).unwrap();
    for nth in 1..=2 {
        assert_eq!(
            cpu.try_take_remote(&source, &mut AllocBudget::fail_on(nth), &NoopYield, || {
                calls += 1;
                true
            }),
            Err(SyncError::AllocFailed)
        );
        assert_eq!(cpu.hold_count(), 0);
    }
    assert_eq!(calls, 0);
    assert_eq!(
        cpu.try_take_remote(&source, &mut budget, &NoopYield, || false),
        Ok(false)
    );
    assert_eq!(cpu.hold_count(), 0);
    assert_eq!(
        cpu.try_take_remote(&source, &mut budget, &NoopYield, || true),
        Ok(true)
    );
    assert_eq!(cpu.hold_count(), 1);
    cpu.release(local, &NoopYield).unwrap();
    assert_eq!(cpu.hold_count(), 0);
}

#[test]
fn fos_pkf_allocator_failure_injection_cancellation_and_pi_donation() {
    let hook = NoopYield;

    // 1. Allocator failure injection on hold-list insertion preserves pre-op state exactly.
    let mut cpu = CpuLockState::try_new(0, 8, 8).expect("cpu");
    let before_cpu = cpu.clone();
    let mut fail_budget = AllocBudget::fail_on(1);
    assert_eq!(
        cpu.acquire(LockClass::PageTable(2), &mut fail_budget, &hook),
        Err(SyncError::AllocFailed)
    );
    assert_eq!(cpu, before_cpu);

    // 2. Cancellation before acquire refused; cancellation inside critical section refused
    //    and delivered cleanly after release.
    let mut ok_budget = AllocBudget::unlimited();
    cpu.request_cancel();
    assert_eq!(
        cpu.acquire(LockClass::PageTable(2), &mut ok_budget, &hook),
        Err(SyncError::CancelledBeforeAcquire)
    );
    cpu.clear_cancel();
    cpu.acquire(LockClass::PageTable(2), &mut ok_budget, &hook)
        .expect("acquire");
    cpu.request_cancel();
    assert_eq!(
        cpu.poll_cancel_boundary(),
        Err(SyncError::CannotCancelInsideCriticalSection)
    );
    cpu.release(LockClass::PageTable(2), &hook)
        .expect("release");
    assert_eq!(
        cpu.poll_cancel_boundary(),
        Err(SyncError::CancelledBeforeAcquire)
    );

    // 3. SleepingLock priority inheritance + allocation failure rollback + exact-once cancel.
    let mut slock = SleepingLock::new(42);
    assert_eq!(
        slock.lock_or_park(1, 10, false, &mut ok_budget, &hook),
        Ok(AcquireOutcome::Acquired)
    );
    let snap = slock.clone();
    let mut fail_wait = AllocBudget::fail_on(1);
    assert_eq!(
        slock.lock_or_park(2, 90, false, &mut fail_wait, &hook),
        Err(SyncError::AllocFailed)
    );
    assert_eq!(slock, snap);

    assert_eq!(
        slock.lock_or_park(2, 90, false, &mut ok_budget, &hook),
        Ok(AcquireOutcome::Parked { donated_prio: 90 })
    );
    assert_eq!(
        slock.lock_or_park(3, 50, false, &mut ok_budget, &hook),
        Ok(AcquireOutcome::Parked { donated_prio: 90 })
    );
    assert_eq!(slock.owner_effective_priority(), 90);
    // Cancel highest waiter -> effective priority drops cleanly to next highest (50).
    assert_eq!(slock.cancel_waiter(2, &hook), Ok(50));
    // Second cancel of thread 2 is refused (exact-once removal).
    assert_eq!(slock.cancel_waiter(2, &hook), Err(SyncError::NotWaiting(2)));
    assert_eq!(slock.owner_effective_priority(), 50);
    // Non-owner unlock refused.
    assert_eq!(
        slock.unlock(99, &hook),
        Err(SyncError::NotOwner {
            expected: Some(1),
            actual: 99,
        })
    );
    // Owner unlock grants to thread 3.
    assert_eq!(slock.unlock(1, &hook), Ok(Some(3)));
    assert_eq!(slock.owner(), Some(3));
    assert_eq!(slock.owner_effective_priority(), 50);
    assert_eq!(slock.unlock(3, &hook), Ok(None));
    assert_eq!(slock.owner(), None);
}

#[test]
fn fos_lmq_capacity_backpressure_and_reclaim_budget_failure() {
    // Verify fail-closed inbox capacity & full backpressure.
    assert_eq!(
        MpscInbox::try_new(0).err(),
        Some(SyncError::InvalidCapacity)
    );
    assert_eq!(
        MpscInbox::try_new(3).err(),
        Some(SyncError::InvalidCapacity)
    );
    let mut inbox = MpscInbox::try_new(2).expect("cap 2");
    assert_eq!(inbox.push(11, &NoopYield), Ok(()));
    assert_eq!(inbox.push(22, &NoopYield), Ok(()));
    assert_eq!(inbox.front(), Some((0, 11)));
    assert_eq!(inbox.push(33, &NoopYield), Err(SyncError::InboxFull));
    assert_eq!(inbox.pop(&NoopYield), Some(11));
    assert_eq!(inbox.push(33, &NoopYield), Ok(()));
    assert_eq!(inbox.pop(&NoopYield), Some(22));
    assert_eq!(inbox.pop(&NoopYield), Some(33));
    assert_eq!(inbox.pop(&NoopYield), None);
    let pos = inbox.post(11, &NoopYield).unwrap();
    assert_eq!(inbox.front(), Some((pos, 11)));
    assert_eq!(inbox.published_at(0), None);
    assert_eq!(inbox.pop(&NoopYield), Some(11));
    assert_eq!(inbox.published_at(pos), None);

    // Verify ReclaimQueue::retire allocation failure leaves slot LIVE and untouched.
    let domain = EpochDomain::try_new(2, 2).expect("dom");
    let gen0 = domain.publish_slot(0, 777, &NoopYield).expect("pub");
    let mut rq = ReclaimQueue::new();
    let mut fail = AllocBudget::fail_on(1);
    assert_eq!(
        rq.retire(&domain, 0, gen0, &mut fail, &NoopYield),
        Err(SyncError::AllocFailed)
    );
    assert_eq!(rq.pending_len(), 0);
    let g = domain.pin(0, &NoopYield).expect("pin");
    assert_eq!(g.read_slot(0, gen0), Ok(777));
}

/// `fos-d00`: the lock graph of `docs/spec/locking.md`, replayed with the exact
/// edges and depths that the lab observer's own scenarios assert
/// (`crates/lab/fos-lab/tests/locking.rs`), so the two encodings cannot drift.
/// Every refusal happens before any wait and leaves the CPU state unchanged.
#[test]
fn fos_d00_lab_lock_graph_edges_hold_on_frame_sync() {
    use LockClass::{IrqShared, Mappings, MaskIrq, PageTable, Preempt, Sleeping};
    let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu");
    let mut budget = AllocBudget::unlimited();
    let refused = |cpu: &CpuLockState,
                   result: Result<(), SyncError>,
                   expected: SyncError,
                   before: &CpuLockState| {
        assert_eq!(result, Err(expected));
        assert_eq!(cpu, before, "a refusal changed state: {expected:?}");
    };

    // Legal nested acquisition: page keys 2 and 5, then list 7.
    for guard in [PageTable(2), PageTable(5), Mappings(7)] {
        cpu.acquire(guard, &mut budget, &NoopYield)
            .expect("legal edge");
    }
    assert_eq!((cpu.hold_count(), cpu.preempt_depth()), (3, 3));
    let before = cpu.clone();
    let r = cpu
        .try_acquire(PageTable(2), true, &mut budget, &NoopYield)
        .map(|_| ());
    refused(
        &cpu,
        r,
        SyncError::LockOrderViolation {
            held: PageTable(2),
            requested: PageTable(2),
        },
        &before,
    );
    let r = cpu.release(PageTable(5), &NoopYield);
    refused(
        &cpu,
        r,
        SyncError::ReleaseMismatch {
            top: Some(Mappings(7)),
            requested: PageTable(5),
        },
        &before,
    );
    for guard in [Mappings(7), PageTable(5), PageTable(2)] {
        cpu.release(guard, &NoopYield).expect("release in reverse");
    }

    // The reversed pairs and reentry: list -> 2, 5 -> 2 and 2 -> 2.
    for (held, requested) in [
        (Mappings(7), PageTable(2)),
        (PageTable(5), PageTable(2)),
        (PageTable(2), PageTable(2)),
    ] {
        cpu.acquire(held, &mut budget, &NoopYield).expect("outer");
        let before = cpu.clone();
        let r = cpu.acquire(requested, &mut budget, &NoopYield).map(|_| ());
        refused(
            &cpu,
            r,
            SyncError::LockOrderViolation { held, requested },
            &before,
        );
        assert_eq!(cpu.preempt_depth(), 1);
        cpu.release(held, &NoopYield).expect("outer release");
        assert_eq!(cpu.preempt_depth(), 0);
    }

    // Opportunistic reclaim: a busy try changes nothing, a successful try is a leaf.
    cpu.acquire(Mappings(7), &mut budget, &NoopYield)
        .expect("reclaim list");
    let before = cpu.clone();
    assert_eq!(
        cpu.try_acquire(PageTable(2), false, &mut budget, &NoopYield),
        Ok(false)
    );
    assert_eq!(cpu, before);
    assert_eq!(
        cpu.try_acquire(PageTable(2), true, &mut budget, &NoopYield),
        Ok(true)
    );
    let before = cpu.clone();
    let r = cpu
        .try_acquire(PageTable(5), true, &mut budget, &NoopYield)
        .map(|_| ());
    refused(
        &cpu,
        r,
        SyncError::LockOrderViolation {
            held: PageTable(2),
            requested: PageTable(5),
        },
        &before,
    );
    cpu.release(PageTable(2), &NoopYield).expect("leaf");
    cpu.release(Mappings(7), &NoopYield).expect("list");
    assert_eq!(cpu.check_wait(WaitKind::Ipi), Ok(()));

    // An IPI (remote acknowledgement) wait is refused under any guard, until the last release.
    for (guards, blocker) in [
        (&[MaskIrq, IrqShared(9)][..], IrqShared(9)),
        (&[Preempt, PageTable(2)][..], PageTable(2)),
        (&[Preempt][..], Preempt),
        (&[Sleeping(3)][..], Sleeping(3)),
    ] {
        for &guard in guards {
            cpu.acquire(guard, &mut budget, &NoopYield).expect("guard");
        }
        let before = cpu.clone();
        let r = cpu.check_wait(WaitKind::Ipi);
        refused(
            &cpu,
            r,
            SyncError::WouldBlock {
                wait: WaitKind::Ipi,
                blocker: Some(blocker),
            },
            &before,
        );
        for &guard in guards.iter().rev() {
            cpu.release(guard, &NoopYield).expect("unwind");
        }
    }
    assert_eq!(cpu.check_wait(WaitKind::Ipi), Ok(()));

    // Sleeping waits: refused under a spin guard, allowed while holding only a sleeping lock.
    cpu.acquire(PageTable(2), &mut budget, &NoopYield)
        .expect("spin");
    assert_eq!(
        cpu.check_wait(WaitKind::Sleep),
        Err(SyncError::WouldBlock {
            wait: WaitKind::Sleep,
            blocker: Some(PageTable(2))
        })
    );
    cpu.release(PageTable(2), &NoopYield).expect("spin release");
    cpu.acquire(Sleeping(3), &mut budget, &NoopYield)
        .expect("sleeping first");
    assert_eq!(cpu.check_wait(WaitKind::Sleep), Ok(()));
    assert_eq!(
        cpu.check_wait(WaitKind::Component),
        Err(SyncError::WouldBlock {
            wait: WaitKind::Component,
            blocker: Some(Sleeping(3))
        })
    );
    cpu.release(Sleeping(3), &NoopYield)
        .expect("sleeping release");
    assert_eq!(cpu.check_thread_exit(), Ok(()));
}
