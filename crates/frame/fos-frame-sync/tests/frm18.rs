//! Unit and weak-memory Miri tests for `fos-frame-sync` (`FRM.18`, `fos-4moud`).
//! All tests in this file run cleanly under both normal `cargo test` AND pinned Miri
//! with `-Zmiri-weak-memory-emulation`.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use fos_frame_sync::{
    AcquireOutcome, AllocBudget, AlreadyMaskedIrq, AtomicIrqMask, CountingYield, CpuLockState,
    EpochDomain, IrqMask, IrqSpinMutex, IrqSpinMutexGuard, IrqSpinMutexSet, LockClass, MpscInbox,
    NoopYield, OnceSlot, PubCell, ReclaimQueue, SleepingLock, SyncError, TURNS_PER_PLACE, WaitKind,
};

/// Everybody offers a value, one gets in, and nobody sees a part of it. Under Miri
/// an order too weak to hand the value on is a data race and ends the test.
#[test]
fn fos_twuo4_a_slot_is_filled_once_and_read_by_all() {
    // Compiles only while a slot of something that must not be shared, or not be
    // moved, cannot be shared either: a second implementation would make `_` ambiguous.
    trait NotShared<A> {
        const YES: bool = true;
    }
    struct Shared;
    impl<T: ?Sized> NotShared<()> for T {}
    impl<T: ?Sized + Sync> NotShared<Shared> for T {}
    const { assert!(<OnceSlot<std::cell::Cell<u8>> as NotShared<_>>::YES) };
    const { assert!(<OnceSlot<std::sync::MutexGuard<'static, u8>> as NotShared<_>>::YES) };

    const CPUS: usize = 3;
    for round in 0..16 {
        let slot = OnceSlot::new();
        let kept = Arc::new(());
        let filled: usize = thread::scope(|scope| {
            let all: [_; CPUS] = std::array::from_fn(|cpu| {
                let (slot, kept) = (&slot, kept.clone());
                scope.spawn(move || {
                    let mine = vec![cpu + round; 8];
                    let first = slot.set((mine, kept)).is_ok();
                    while slot.get().is_none() {
                        thread::yield_now();
                    }
                    let (seen, _) = slot.get().expect("it stays");
                    assert_eq!(seen.len(), 8);
                    assert!(seen.iter().all(|&one| one == seen[0]));
                    assert!(!first || seen[0] == cpu + round);
                    usize::from(first)
                })
            });
            all.map(|one| one.join().unwrap()).iter().sum()
        });
        assert_eq!(filled, 1);
        // The refused values are gone, and the kept one goes with the slot.
        assert_eq!(Arc::strong_count(&kept), 2);
        drop(slot);
        assert_eq!(Arc::strong_count(&kept), 1);
    }
    assert!(OnceSlot::<u8>::default().get().is_none());
}

/// Plain data behind the owning lock. Under Miri a second one inside, or an
/// order too weak to hand the data on, is a data race and ends the test.
#[test]
fn fos_8jmrg_an_owning_lock_lends_its_data_to_one_at_a_time() {
    // Compiles only while a guard can neither move to another CPU nor be
    // shared with one: a second implementation would make `_` ambiguous.
    trait StaysHere<A> {
        const YES: bool = true;
    }
    struct Moves;
    struct Shared;
    impl<T: ?Sized> StaysHere<()> for T {}
    impl<T: ?Sized + Send> StaysHere<Moves> for T {}
    impl<T: ?Sized + Sync> StaysHere<Shared> for T {}
    type Guard = IrqSpinMutexGuard<'static, u64, AlreadyMaskedIrq>;
    const { assert!(<Guard as StaysHere<_>>::YES) };

    const CPUS: usize = 3;
    const ROUNDS: usize = 24;
    // By order of arrival, and by a race of everyone who waits.
    for turns in [TURNS_PER_PLACE, 0] {
        let mut shared = IrqSpinMutex::new(8, (Vec::new(), 0u64)).with_turns_per_place(turns);
        assert_eq!(shared.raw().lock_id(), 8);
        shared.get_mut().1 = 100;
        thread::scope(|scope| {
            for cpu in 0..CPUS {
                let shared = &shared;
                scope.spawn(move || {
                    for round in 0..ROUNDS {
                        let mut data = if (cpu + round) % 3 == 0 {
                            loop {
                                if let Some(guard) = shared.try_lock(cpu, &AlreadyMaskedIrq) {
                                    break guard;
                                }
                                thread::yield_now();
                            }
                        } else {
                            shared.lock(cpu, &AlreadyMaskedIrq, &NoopYield)
                        };
                        assert_eq!(shared.raw().holder_cpu(), Some(cpu));
                        assert!(shared.try_lock(cpu, &AlreadyMaskedIrq).is_none());
                        assert_eq!(data.0.len() as u64 + 100, data.1);
                        data.0.push((cpu, round));
                        data.1 += 1;
                    }
                });
            }
        });
        let stats = shared.raw().stats();
        assert!(!shared.raw().is_locked());
        assert_eq!(
            (stats.acquires, stats.irq_violations),
            ((CPUS * ROUNDS) as u64, 0)
        );
        let (history, count) = shared.into_inner();
        assert_eq!(count, 100 + (CPUS * ROUNDS) as u64);
        for cpu in 0..CPUS {
            let own = history.iter().filter(|entry| entry.0 == cpu);
            assert!(own.map(|entry| entry.1).eq(0..ROUNDS));
        }
    }
}

/// A set takes several locks, lends what they protect and frees them, the last one first.
/// Under Miri a lock that is free too early is a data race or a second borrow.
#[test]
fn fos_twuo4_a_set_lends_what_its_locks_protect_until_it_frees_them() {
    // As with a guard: it can neither move to another CPU nor be shared with one.
    trait StaysHere<A> {
        const YES: bool = true;
    }
    struct Moves;
    struct Shared;
    impl<T: ?Sized> StaysHere<()> for T {}
    impl<T: ?Sized + Send> StaysHere<Moves> for T {}
    impl<T: ?Sized + Sync> StaysHere<Shared> for T {}
    type Set = IrqSpinMutexSet<'static, u64, AlreadyMaskedIrq, 2>;
    const { assert!(<Set as StaysHere<_>>::YES) };

    const CPUS: usize = 3;
    const ROUNDS: usize = 12;
    let mutexes: [_; 4] = std::array::from_fn(|id| IrqSpinMutex::new(id as u64, Vec::new()));
    let work = |cpu: usize, round: usize| {
        let found = round.is_multiple_of(3);
        let mask = AtomicIrqMask::new(found);
        let mut set = IrqSpinMutexSet::<_, _, 3>::new(cpu, &mask);
        let left_out = (cpu + round) % 4;
        for (id, mutex) in mutexes.iter().enumerate() {
            assert!(id == left_out || set.lock(mutex, &NoopYield));
        }
        let left_out = &mutexes[left_out];
        assert!(
            !set.lock(left_out, &NoopYield),
            "there is no room for a fourth"
        );
        assert!(set.get_mut(left_out).is_none(), "nobody has taken this one");
        set.for_each_mut(|value| value.push(cpu));
        if round.is_multiple_of(2) {
            let mut before = u64::MAX;
            for left in (0..3).rev() {
                assert!(mask.is_masked());
                let mut last = 0;
                assert!(set.unlock_last(|lock| {
                    assert_eq!(lock.holder_cpu(), Some(cpu));
                    last = lock.lock_id();
                }));
                assert!(last < before, "{last} came before {before}");
                assert!(set.get_mut(&mutexes[last as usize]).is_none());
                assert_eq!(mask.is_masked(), left != 0 || found);
                before = last;
            }
            assert!(!set.unlock_last(|_| unreachable!("the set is empty")));
        }
        drop(set);
        assert_eq!(mask.is_masked(), found);
    };
    thread::scope(|scope| {
        for cpu in 0..CPUS {
            scope.spawn(move || (0..ROUNDS).for_each(|round| work(cpu, round)));
        }
    });
    let mut values = 0;
    for mutex in mutexes {
        assert!(!mutex.raw().is_locked());
        assert_eq!(mutex.raw().stats().irq_violations, 0);
        values += mutex.into_inner().len();
    }
    assert_eq!(values, 3 * CPUS * ROUNDS);

    // Planted-negative: re-locking a mutex already held in the same set fails closed
    // (`false`) instead of self-deadlocking the CPU with IRQs masked.
    let dup_mask = AtomicIrqMask::new(false);
    let dup_a = IrqSpinMutex::new(50, 10u64);
    let dup_b = IrqSpinMutex::new(51, 20u64);
    {
        let mut dup_set = IrqSpinMutexSet::<_, _, 3>::new(0, &dup_mask);
        assert!(dup_set.lock(&dup_a, &NoopYield));
        assert!(dup_mask.is_masked());
        assert!(!dup_set.lock(&dup_a, &NoopYield));
        assert!(dup_set.lock(&dup_b, &NoopYield));
        assert!(!dup_set.lock(&dup_b, &NoopYield));
        *dup_set.get_mut(&dup_a).expect("held a") += 1;
        *dup_set.get_mut(&dup_b).expect("held b") += 2;
        assert_eq!(dup_a.raw().stats().acquires, 1);
        assert_eq!(dup_b.raw().stats().acquires, 1);
    }
    assert!(!dup_mask.is_masked());
    assert_eq!((dup_a.into_inner(), dup_b.into_inner()), (11, 22));
}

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
    let refused = |r: Result<(), SyncError>| {
        matches!(
            r,
            Err(SyncError::AlreadyPublished | SyncError::PublishInProgress)
        )
    };
    assert!((r1.is_ok() && refused(r2)) || (r2.is_ok() && refused(r1)));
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

    // Passing a foreign EpochDomain (smaller OR same-sized with a pinned reader on a
    // higher epoch) to try_reclaim must neither panic OOB nor prematurely free the
    // foreign domain's retired slot under a live ReadGuard.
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
    let peer_foreign = EpochDomain::try_new(2, 4).expect("same-size foreign domain");
    let mut peer_rq = ReclaimQueue::new();
    for step in 0..4u64 {
        let g = peer_foreign
            .publish_slot(0, 0x1000 + step, hook.as_ref())
            .expect("advance peer epoch");
        peer_rq
            .retire(&peer_foreign, 0, g, &mut b_foreign, hook.as_ref())
            .expect("retire peer epoch");
        assert_eq!(peer_rq.try_reclaim(&peer_foreign, hook.as_ref()), 1);
    }
    let peer_gen3 = peer_foreign
        .publish_slot(3, 0xFACE_B00C, hook.as_ref())
        .expect("publish peer slot 3");
    assert_eq!(peer_gen3, gen3);
    let peer_guard = peer_foreign.pin(0, hook.as_ref()).expect("pin peer reader");
    peer_rq
        .retire(&peer_foreign, 3, peer_gen3, &mut b_foreign, hook.as_ref())
        .expect("retire peer slot 3 under pinned reader");
    assert_eq!(rq_foreign.try_reclaim(&peer_foreign, hook.as_ref()), 0);
    assert_eq!(rq_foreign.pending_len(), 1);
    assert_eq!(peer_guard.read_slot(3, peer_gen3), Ok(0xFACE_B00C));
    drop(peer_guard);
    assert_eq!(peer_rq.try_reclaim(&peer_foreign, hook.as_ref()), 1);
    assert_eq!(rq_foreign.try_reclaim(&domain, hook.as_ref()), 1);
    assert_eq!(rq_foreign.pending_len(), 0);

    // Stale retire racing with retire+reclaim+republish at the yield point MUST fail
    // atomically with StaleGeneration without retiring the newly published generation!
    struct RepublishAtRetire<'a> {
        domain: &'a EpochDomain,
        slot: usize,
        old_gen: u64,
        fired: std::sync::atomic::AtomicBool,
    }
    impl fos_frame_sync::YieldHook for RepublishAtRetire<'_> {
        fn yield_at(&self, point: &'static str) {
            if point == "epoch_retire_slot"
                && !self.fired.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let mut inner_rq = ReclaimQueue::new();
                let mut inner_budget = AllocBudget::unlimited();
                inner_rq
                    .retire(
                        self.domain,
                        self.slot,
                        self.old_gen,
                        &mut inner_budget,
                        &NoopYield,
                    )
                    .expect("concurrent retire");
                assert_eq!(inner_rq.try_reclaim(self.domain, &NoopYield), 1);
                let new_gen = self
                    .domain
                    .publish_slot(self.slot, 0xF00D_2222, &NoopYield)
                    .expect("concurrent republish");
                assert_eq!(new_gen, self.old_gen + 1);
            }
        }
    }
    let gen2 = domain
        .publish_slot(2, 0xF00D_1111, &NoopYield)
        .expect("publish slot 2");
    let racer = RepublishAtRetire {
        domain: &domain,
        slot: 2,
        old_gen: gen2,
        fired: std::sync::atomic::AtomicBool::new(false),
    };
    let mut rq_race = ReclaimQueue::new();
    let mut b_race = AllocBudget::unlimited();
    assert_eq!(
        rq_race.retire(&domain, 2, gen2, &mut b_race, &racer),
        Err(SyncError::StaleGeneration {
            slot: 2,
            expected_gen: gen2,
            actual_gen: gen2 + 1,
        })
    );
    assert_eq!(rq_race.pending_len(), 0);
    // The republished slot at gen2 + 1 MUST still be live (not mistakenly retired).
    let g_race = domain.pin(0, &NoopYield).expect("pin after race");
    assert_eq!(g_race.read_slot(2, gen2 + 1), Ok(0xF00D_2222));
    drop(g_race);
    rq_race
        .retire(&domain, 2, gen2 + 1, &mut b_race, &NoopYield)
        .expect("retire live gen2+1 succeeds");
    assert_eq!(rq_race.try_reclaim(&domain, &NoopYield), 1);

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
    // One failed allocation is not a full heap: the first mode recovers, the second does not.
    let answers = |mut budget: AllocBudget| [(); 4].map(|()| budget.charge().is_ok());
    assert_eq!(answers(AllocBudget::fail_on(2)), [true, false, true, true]);
    assert_eq!(
        answers(AllocBudget::fail_from(2)),
        [true, false, false, false]
    );
    // Regression: counter exhaustion at `usize::MAX` fails closed instead of silently
    // saturating and granting uncounted allocations.
    let mut near_max = AllocBudget {
        allocations: usize::MAX - 1,
        fail_at: None,
        lasting: false,
    };
    assert_eq!(near_max.charge(), Ok(()));
    assert_eq!(near_max.allocations, usize::MAX);
    assert_eq!(near_max.charge(), Err(SyncError::AllocFailed));
    assert_eq!(near_max.allocations, usize::MAX);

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
    let inbox = MpscInbox::try_new(2).expect("cap 2");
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

/// `docs/spec/nucleus-objects.md`: two objects at most, then regions from the deepest up, and
/// nothing else beneath them. `locking.rs` in `fos-lab` checks the same pairs.
#[test]
fn fos_twuo4_objects_come_before_regions_and_each_by_ascending_place() {
    use LockClass::{IrqShared, MaskIrq, Object, PageTable, Region, RunQueue};
    let mut cpu = CpuLockState::try_new(0, 8, 4).expect("cpu");
    let budget = &mut AllocBudget::unlimited();
    let start = [MaskIrq, Object(3), Object(4), Region(1), Region(7)];
    for guard in start.into_iter().chain([Region(9)]) {
        cpu.acquire(guard, budget, &NoopYield).expect("in order");
    }
    cpu.release(Region(9), &NoopYield).expect("the last one");
    let before = cpu.clone();
    for requested in [
        Object(4),
        Object(5),
        IrqShared(1),
        RunQueue(0),
        PageTable(1),
        Region(7),
        Region(5),
    ] {
        let refused = cpu.acquire(requested, budget, &NoopYield);
        let Err(SyncError::LockOrderViolation { held, .. }) = refused else {
            panic!("{requested:?}: {refused:?}");
        };
        assert!(start.contains(&held));
        assert_eq!(cpu, before);
    }
    for guard in start.into_iter().rev() {
        cpu.release(guard, &NoopYield).expect("in reverse");
    }
    for guard in [MaskIrq, Object(3), Object(4)] {
        cpu.acquire(guard, budget, &NoopYield).expect("in order");
    }
    let third = SyncError::LockOrderViolation {
        held: Object(4),
        requested: Object(5),
    };
    assert_eq!(cpu.acquire(Object(5), budget, &NoopYield), Err(third));
    for guard in [Object(4), Object(3), MaskIrq] {
        cpu.release(guard, &NoopYield).expect("in reverse");
    }
    for (held, requested) in [
        (Object(4), Object(4)),
        (Object(4), Object(3)),
        (Region(7), Object(8)),
        (Region(7), Region(6)),
        (Region(7), IrqShared(1)),
        (IrqShared(1), Region(7)),
        (IrqShared(1), Object(1)),
    ] {
        cpu.acquire(MaskIrq, budget, &NoopYield).expect("mask");
        cpu.acquire(held, budget, &NoopYield).expect("the first");
        assert_eq!(
            cpu.acquire(requested, budget, &NoopYield),
            Err(SyncError::LockOrderViolation { held, requested })
        );
        cpu.release(held, &NoopYield).expect("the first");
        cpu.release(MaskIrq, &NoopYield).expect("mask");
    }
    // Interrupts must be off, and no handler takes one.
    for guard in [Object(1), Region(1)] {
        let refused = Err(SyncError::LockContextRefused(guard));
        assert_eq!(cpu.acquire(guard, budget, &NoopYield), refused);
        cpu.enter_irq().expect("interrupt");
        cpu.acquire(MaskIrq, budget, &NoopYield).expect("mask");
        assert_eq!(cpu.acquire(guard, budget, &NoopYield), refused);
        cpu.release(MaskIrq, &NoopYield).expect("mask");
        cpu.exit_irq().expect("return");
        cpu.acquire(MaskIrq, budget, &NoopYield).expect("mask");
        cpu.acquire(guard, budget, &NoopYield).expect("in order");
        assert_eq!(
            cpu.check_wait(WaitKind::Ipi),
            Err(SyncError::WouldBlock {
                wait: WaitKind::Ipi,
                blocker: Some(guard)
            })
        );
        assert_eq!(cpu.enter_irq(), Err(SyncError::IrqMasked));
        cpu.release(guard, &NoopYield).expect("in reverse");
        cpu.release(MaskIrq, &NoopYield).expect("mask");
    }
}

/// `fos-e4g`: same-CPU interrupt delivery injected on each side of preempt, mask,
/// acquire, release and restore, for a caller entering unmasked and one entering
/// masked. A delivered handler finds the protected lock refused (no recursion
/// through it) and leaves no guard; an NMI always enters and sees the true mask.
/// Every level returns the exact incoming mask and depths, so a caller entering
/// masked leaves masked. A mismatch names its first differing step.
#[test]
fn fos_e4g_delivery_on_each_side_of_mask_acquire_release_restore() {
    use LockClass::{IrqShared, MaskIrq, Preempt};
    type State = (bool, usize, usize, u8);
    type Step = (
        &'static str,
        Result<(), SyncError>,
        Result<bool, SyncError>,
        State,
    );
    fn probe(label: &'static str, cpu: &mut CpuLockState, budget: &mut AllocBudget) -> Step {
        let irq = cpu.enter_irq().map(|()| {
            assert_eq!(
                cpu.acquire(IrqShared(1), budget, &NoopYield),
                Err(SyncError::LockContextRefused(IrqShared(1)))
            );
            cpu.exit_irq().expect("handler leaves no guard");
        });
        let nmi = cpu.enter_nmi();
        assert_eq!(
            cpu.acquire(MaskIrq, budget, &NoopYield),
            Err(SyncError::LockContextRefused(MaskIrq))
        );
        cpu.exit_nmi().expect("nmi exit");
        let state = (
            cpu.effective_irq_masked(),
            cpu.hold_count(),
            cpu.preempt_depth(),
            cpu.frame_depth(),
        );
        (label, irq, nmi, state)
    }

    for m in [false, true] {
        let mut cpu = CpuLockState::try_new(0, 16, 8).expect("cpu");
        let mut budget = AllocBudget::unlimited();
        cpu.set_explicit_irq_mask(m);
        let mut observed = vec![probe("entry", &mut cpu, &mut budget)];
        for (label, guard) in [
            ("preempt", Preempt),
            ("mask", MaskIrq),
            ("acquire", IrqShared(1)),
        ] {
            cpu.acquire(guard, &mut budget, &NoopYield).expect(label);
            observed.push(probe(label, &mut cpu, &mut budget));
        }
        for (label, guard) in [
            ("release", IrqShared(1)),
            ("restore", MaskIrq),
            ("unpreempt", Preempt),
        ] {
            cpu.release(guard, &NoopYield).expect(label);
            observed.push(probe(label, &mut cpu, &mut budget));
        }

        let off = Err(SyncError::IrqMasked);
        let open = if m { off } else { Ok(()) };
        let expected: Vec<Step> = vec![
            ("entry", open, Ok(m), (m, 0, 0, 0)),
            ("preempt", open, Ok(m), (m, 1, 1, 0)),
            ("mask", off, Ok(true), (true, 2, 1, 0)),
            ("acquire", off, Ok(true), (true, 3, 2, 0)),
            ("release", off, Ok(true), (true, 2, 1, 0)),
            ("restore", open, Ok(m), (m, 1, 1, 0)),
            ("unpreempt", open, Ok(m), (m, 0, 0, 0)),
        ];
        assert_eq!(observed, expected, "caller entering masked={m}");
        assert_eq!(cpu.check_thread_exit(), Ok(()));
    }
}

/// `fos-tv9`: two readers pin before the retire and one of them is delayed; a
/// third pins after it. At every step the writer tries to reclaim the node and
/// to reuse it. The oracle is the expected table, written from the spec with no
/// epoch arithmetic: while any reader pinned before the retire is live, nothing
/// is reclaimed, reuse is refused and each of them still reads the original
/// payload. When the last leaves, the node is reclaimed and reused once under
/// the next generation, though the later reader is still pinned.
#[test]
fn fos_tv9_no_reuse_before_the_last_pre_retire_guard_leaves() {
    use fos_frame_sync::ReadGuard;
    type Step = (
        &'static str,
        usize,
        Result<u64, SyncError>,
        Vec<Result<u64, SyncError>>,
    );
    const ORIGINAL: u64 = 0xCAFE_0001;
    const REUSED: u64 = 0xCAFE_0002;
    fn attempt(
        label: &'static str,
        rq: &mut ReclaimQueue,
        domain: &EpochDomain,
        live: &[ReadGuard<'_>],
        token: u64,
    ) -> Step {
        let reclaimed = rq.try_reclaim(domain, &NoopYield);
        let reuse = domain.publish_slot(0, REUSED, &NoopYield);
        let reads = live.iter().map(|g| g.read_slot(0, token)).collect();
        (label, reclaimed, reuse, reads)
    }

    let domain = EpochDomain::try_new(4, 2).expect("domain");
    let mut budget = AllocBudget::unlimited();
    let mut rq = ReclaimQueue::new();
    let token = domain
        .publish_slot(0, ORIGINAL, &NoopYield)
        .expect("publish");
    let mut live = vec![
        domain.pin(0, &NoopYield).expect("reader 0"),
        domain.pin(1, &NoopYield).expect("reader 1, delayed"),
    ];
    rq.retire(&domain, 0, token, &mut budget, &NoopYield)
        .expect("retire");
    let later = domain
        .pin(2, &NoopYield)
        .expect("reader 2 pins after the retire");

    let mut observed = vec![attempt("retired", &mut rq, &domain, &live, token)];
    drop(live.remove(0));
    observed.push(attempt("reader 0 left", &mut rq, &domain, &live, token));
    drop(live.remove(0));
    observed.push(attempt(
        "delayed reader left",
        &mut rq,
        &domain,
        &live,
        token,
    ));

    let refused = Err(SyncError::SlotNotLive { slot: 0 });
    let expected: Vec<Step> = vec![
        ("retired", 0, refused, vec![Ok(ORIGINAL); 2]),
        ("reader 0 left", 0, refused, vec![Ok(ORIGINAL)]),
        ("delayed reader left", 1, Ok(token + 1), vec![]),
    ];
    assert_eq!(observed, expected);
    assert_eq!(later.read_slot(0, token + 1), Ok(REUSED));
    assert_eq!(
        later.read_slot(0, token),
        Err(SyncError::StaleGeneration {
            slot: 0,
            expected_gen: token,
            actual_gen: token + 1,
        })
    );

    // Concurrent 3-thread weak-memory regression: a post-retire reader racing
    // against reclaim + cross-thread republish must never observe the new
    // generation's payload (or zeroed reclaim sentinel) under the old token.
    for round in 0u64..8 {
        let orig = ORIGINAL + round;
        let reused = REUSED + round;
        let dom = Arc::new(EpochDomain::try_new(2, 1).expect("domain"));
        let tok = dom.publish_slot(0, orig, &NoopYield).expect("publish");
        let mut rqueue = ReclaimQueue::new();
        let mut b = AllocBudget::unlimited();
        rqueue
            .retire(&dom, 0, tok, &mut b, &NoopYield)
            .expect("retire");
        let reader_guard = dom.pin(0, &NoopYield).expect("post-retire pin");

        let d_rec = Arc::clone(&dom);
        let reclaimer = thread::spawn(move || rqueue.try_reclaim(&d_rec, &NoopYield));

        let d_pub = Arc::clone(&dom);
        let republisher = thread::spawn(move || {
            loop {
                match d_pub.publish_slot(0, reused, &NoopYield) {
                    Ok(gen_id) => break gen_id,
                    Err(SyncError::SlotNotLive { .. }) => thread::yield_now(),
                    Err(other) => panic!("unexpected publish_slot error: {other:?}"),
                }
            }
        });

        for _ in 0..4 {
            match reader_guard.read_slot(0, tok) {
                Ok(val) => assert_eq!(
                    val, orig,
                    "post-read validation leaked foreign payload {val:#x} under old token {tok}"
                ),
                Err(SyncError::UseAfterReclaim { .. } | SyncError::StaleGeneration { .. }) => {}
                Err(other) => panic!("unexpected read_slot error: {other:?}"),
            }
            thread::yield_now();
        }

        assert_eq!(reclaimer.join().expect("join reclaimer"), 1);
        assert_eq!(republisher.join().expect("join republisher"), tok + 1);
        drop(reader_guard);
    }
}

/// `fos-pkf`: a cancel requested inside a protected section is recorded at once but
/// observed only at the first poll after the whole region unwinds, never under a
/// spin lock or `PreemptGuard`, with IRQs masked (by a guard or on entry) or in an
/// interrupt handler (`docs/spec/locking.md`, Failures). Every exit balances the
/// hold, preempt and frame depths. Refused insertions inside the region, from an
/// allocation failure or a full hold list, publish no partial entry.
#[test]
fn fos_pkf_deferred_cancel_is_observed_only_after_the_protected_region() {
    use LockClass::{IrqShared, Mappings, MaskIrq, PageTable, Preempt};
    let inside = Err(SyncError::CannotCancelInsideCriticalSection);
    let cancelled = Err(SyncError::CancelledBeforeAcquire);
    let mut budget = AllocBudget::unlimited();
    for guards in [
        vec![PageTable(2)],
        vec![PageTable(2), PageTable(5)],
        vec![Preempt],
        vec![MaskIrq],
        vec![MaskIrq, IrqShared(1)],
    ] {
        let mut cpu = CpuLockState::try_new(0, 8, 8).expect("cpu");
        for &guard in &guards {
            cpu.acquire(guard, &mut budget, &NoopYield).expect("enter");
        }
        cpu.request_cancel();
        let mut polls = vec![cpu.poll_cancel_boundary()];
        for &guard in guards.iter().rev() {
            cpu.release(guard, &NoopYield).expect("unwind");
            polls.push(cpu.poll_cancel_boundary());
        }
        let mut expected = vec![inside; guards.len()];
        expected.push(cancelled);
        assert_eq!(polls, expected, "{guards:?}");
        let before = cpu.clone();
        assert_eq!(
            cpu.acquire(PageTable(2), &mut budget, &NoopYield),
            cancelled
        );
        assert_eq!(cpu, before);
        let depths = (cpu.hold_count(), cpu.preempt_depth(), cpu.frame_depth());
        assert_eq!(depths, (0, 0, 0), "{guards:?}");
    }

    // A handler is not the cancelled thread: it never observes the request.
    let mut cpu = CpuLockState::try_new(0, 8, 8).expect("cpu");
    cpu.request_cancel();
    cpu.enter_irq().expect("irq");
    assert_eq!(cpu.poll_cancel_boundary(), inside);
    cpu.acquire(MaskIrq, &mut budget, &NoopYield)
        .expect("handler work goes on");
    cpu.release(MaskIrq, &NoopYield).expect("handler unmask");
    cpu.exit_irq().expect("irq exit");
    assert_eq!(cpu.poll_cancel_boundary(), cancelled);

    // A caller entering masked is inside a protected region until it unmasks:
    // neither poll_cancel_boundary nor acquire may deliver cancellation while masked.
    let mut cpu = CpuLockState::try_new(0, 8, 8).expect("cpu");
    cpu.set_explicit_irq_mask(true);
    cpu.request_cancel();
    assert_eq!(cpu.poll_cancel_boundary(), inside);
    cpu.acquire(IrqShared(1), &mut budget, &NoopYield)
        .expect("acquire under explicit IRQ mask must defer cancel");
    cpu.release(IrqShared(1), &NoopYield)
        .expect("release under explicit IRQ mask");
    cpu.set_explicit_irq_mask(false);
    assert_eq!(cpu.poll_cancel_boundary(), cancelled);
    assert_eq!(
        cpu.acquire(PageTable(2), &mut budget, &NoopYield),
        cancelled
    );

    // Refused insertions inside the region publish no partial entry.
    let mut cpu = CpuLockState::try_new(0, 2, 8).expect("cpu");
    cpu.acquire(PageTable(2), &mut budget, &NoopYield)
        .expect("outer");
    let before = cpu.clone();
    assert_eq!(
        cpu.acquire(PageTable(5), &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SyncError::AllocFailed)
    );
    assert_eq!(cpu, before);
    cpu.acquire(PageTable(5), &mut budget, &NoopYield)
        .expect("inner");
    let before = cpu.clone();
    assert_eq!(
        cpu.acquire(Mappings(7), &mut budget, &NoopYield),
        Err(SyncError::HoldListFull)
    );
    assert_eq!(cpu, before);
    cpu.release(PageTable(5), &NoopYield)
        .expect("inner release");
    cpu.release(PageTable(2), &NoopYield)
        .expect("outer release");
    assert_eq!(cpu.check_thread_exit(), Ok(()));

    checked_irq_spin_guard_unlock_rejects_wrong_cpu_and_non_lifo_without_corrupting_holds();
}

fn checked_irq_spin_guard_unlock_rejects_wrong_cpu_and_non_lifo_without_corrupting_holds() {
    use fos_frame_sync::IrqSpinLock;

    let mut budget = AllocBudget::unlimited();
    let lock_a = IrqSpinLock::new(11, 0u64);
    let lock_b = IrqSpinLock::new(11, 0u64);
    let mask0 = AtomicIrqMask::new(false);
    let mask1 = AtomicIrqMask::new(false);
    let mut cpu0 = CpuLockState::try_new(0, 8, 8).expect("cpu0");
    let mut cpu1 = CpuLockState::try_new(1, 8, 8).expect("cpu1");

    let g0 = lock_a
        .lock_with_cpu_state(&mut cpu0, &mask0, &mut budget, &NoopYield)
        .expect("cpu0 lock");
    let g1 = lock_b
        .lock_with_cpu_state(&mut cpu1, &mask1, &mut budget, &NoopYield)
        .expect("cpu1 lock");

    // Cross-CPU unlock must fail closed with NotOwner and leave cpu1's holds intact.
    assert_eq!(
        g0.unlock(&mut cpu1, &NoopYield),
        Err(SyncError::NotOwner {
            expected: Some(0),
            actual: 1,
        })
    );
    assert_eq!(cpu1.hold_count(), 2);
    assert!(mask1.is_masked());
    // cpu1 still releases its own guard cleanly.
    assert_eq!(g1.unlock(&mut cpu1, &NoopYield), Ok(()));
    assert_eq!(cpu1.hold_count(), 0);
    assert!(!mask1.is_masked());

    // Non-LIFO unlock (inner Preempt guard still held above IrqShared) fails closed without
    // popping the inner Preempt guard or partially mutating CpuLockState.
    let mut cpu2 = CpuLockState::try_new(2, 8, 8).expect("cpu2");
    let mask2 = AtomicIrqMask::new(false);
    let g2 = lock_a
        .lock_with_cpu_state(&mut cpu2, &mask2, &mut budget, &NoopYield)
        .expect("cpu2 lock");
    cpu2.acquire(LockClass::Preempt, &mut budget, &NoopYield)
        .expect("nested preempt");
    let before = cpu2.clone();
    assert_eq!(
        g2.unlock(&mut cpu2, &NoopYield),
        Err(SyncError::ReleaseMismatch {
            top: Some(LockClass::Preempt),
            requested: LockClass::IrqShared(11),
        })
    );
    assert_eq!(cpu2, before);
}
