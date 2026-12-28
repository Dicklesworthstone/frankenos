//! Unit, property-model, failure-injection, and concurrent Miri tests for
//! `fos-nucleus-collections` (`NUC.21`, `fos-4sup2`).
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use fos_frame_sync::{AllocBudget, CountingYield, NoopYield, SyncError};
use fos_nucleus_collections::slots::{
    Chain, ChainRoom, MAX_CHUNKS, Own, Room, Slots, chunk_len, chunk_of,
};
use fos_nucleus_collections::{
    CollectionError, FallibleMap, FallibleVec, RadixDirectory, RadixWriter,
};

fn next(state: &mut u64) -> usize {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*state >> 33) as usize
}

#[test]
fn fos_twuo4_slots_hand_out_the_lowest_and_never_move() {
    // The chunks follow one another without a gap, up to the last slot that has a number.
    let mut base = 0;
    for chunk in 0..MAX_CHUNKS {
        for at in [0, 1, chunk_len(chunk) / 2, chunk_len(chunk) - 1] {
            assert_eq!(chunk_of(base + at), (chunk, at));
        }
        base += chunk_len(chunk);
    }
    assert_eq!(chunk_of(base), (MAX_CHUNKS, 0));
    assert!(base < u32::MAX as usize);

    let budget = &mut AllocBudget::unlimited();
    let (mut slots, mut state) = (Slots::<u64>::new(), 7);
    let mut model = std::collections::BTreeSet::new();
    let (mut chunks, mut written) = (0, BTreeMap::new());
    // Up to the last chunk, then nearly empty, then up again, in random order each time.
    let (full, all) = if cfg!(miri) { (22, 3) } else { (90, 4) };
    for (round, target) in [full, 3, full, 0, 15].into_iter().enumerate() {
        while model.len() != target {
            let up = model.len() < target;
            if up != next(&mut state).is_multiple_of(4) {
                if let Some(number) = slots.wants(1) {
                    assert_eq!((number, model.len()), (chunks, slots.len()));
                    let mut room = Room::try_new(number, budget).unwrap();
                    // Another CPU was faster: the second room changes nothing.
                    let mut late = Room::try_new(number, budget).unwrap();
                    slots.grow(&mut room);
                    slots.grow(&mut late);
                    chunks += 1;
                }
                let free = (0..).find(|slot| !model.contains(slot)).unwrap();
                let slot = slots.take().unwrap();
                assert_eq!(slot, free);
                assert!(model.insert(slot));
                // What lay there before is still there.
                let value = slots.get_mut(slot).unwrap();
                assert_eq!(*value, written.get(&slot).copied().unwrap_or(0));
                *value = (round * 1000 + slot) as u64;
                written.insert(slot, *value);
            } else if let Some(&slot) = model.iter().nth(next(&mut state) % model.len().max(1)) {
                model.remove(&slot);
                slots.give(slot);
                slots.give(slot);
            }
            assert_eq!(slots.len(), model.len());
            let free = (0..chunks).map(chunk_len).sum::<usize>() - model.len();
            for wanted in [0, 1, 2, free, free + 1] {
                let missing = (wanted > free).then_some(chunks);
                assert_eq!(slots.wants(wanted), missing);
            }
        }
        let seen: Vec<_> = slots.iter().map(|(slot, &value)| (slot, value)).collect();
        let want: Vec<_> = model.iter().map(|slot| (*slot, written[slot])).collect();
        assert_eq!(seen, want);
        assert!((0..400).all(|slot| slots.is_taken(slot) == model.contains(&slot)));
    }
    assert_eq!(chunks, all);
    slots.give(100_000);
    assert!(
        slots
            .get(chunk_len(0) + chunk_len(1) + chunk_len(2) + chunk_len(3))
            .is_none()
    );

    // Every refused allocation leaves the slots as they are.
    for nth in 1..=4 {
        let room = Room::<u64>::try_new(1, &mut AllocBudget::fail_on(nth));
        assert_eq!(
            room.err(),
            (nth < 4).then_some(CollectionError::AllocFailed)
        );
    }
    let beyond = Room::<u64>::try_new(MAX_CHUNKS, budget);
    assert_eq!(beyond.err(), Some(CollectionError::SlotsExhausted));

    // Planted-negative: out-of-range chunk indices and `usize::MAX` slot queries must never
    // panic with shift/multiply overflow or out-of-bounds indexing.
    assert_eq!(chunk_len((usize::BITS / 2) as usize), 0);
    assert_eq!(chunk_len(usize::MAX), 0);
    assert!(!slots.is_taken(usize::MAX));
    assert!(slots.get(usize::MAX).is_none());
    assert!(slots.get_mut(usize::MAX).is_none());
    slots.give(usize::MAX);
    assert_eq!(slots.len(), model.len());
}

#[test]
fn fos_twuo4_a_chain_keeps_order_and_numbers() {
    let budget = &mut AllocBudget::unlimited();
    let (mut chain, mut state) = (Chain::<usize>::new(), 11);
    let mut model: Vec<(usize, usize)> = Vec::new();
    assert_eq!(chain.push_front(1), Err(1));
    for step in 0..if cfg!(miri) { 400 } else { 20_000 } {
        let pick = next(&mut state);
        let at = pick / 8 % model.len().max(1);
        match pick % 8 {
            0..=2 if model.len() < 60 => {
                if let Some(number) = chain.wants(1) {
                    chain.grow(&mut ChainRoom::try_new(number, budget).unwrap());
                }
                let slot = chain.push_front(step).unwrap();
                assert!(model.iter().all(|&(other, _)| other != slot));
                model.insert(0, (slot, step));
            }
            3 | 4 if !model.is_empty() => {
                let (slot, value) = model.remove(at);
                assert_eq!(chain.remove(slot), Some(value));
                assert_eq!(chain.remove(slot), None);
                assert_eq!(chain.get(slot), None);
                chain.move_to_back(slot);
                chain.move_to_front(slot);
            }
            5 if !model.is_empty() => {
                let moved = model.remove(at);
                model.push(moved);
                chain.move_to_back(moved.0);
            }
            6 if !model.is_empty() => {
                let moved = model.remove(at);
                model.insert(0, moved);
                chain.move_to_front(moved.0);
            }
            7 if !model.is_empty() => {
                model[at].1 += 1;
                *chain.get_mut(model[at].0).unwrap() += 1;
            }
            _ => {}
        }
        assert_eq!(chain.len(), model.len());
        assert_eq!(
            chain.front().map(|(slot, &value)| (slot, value)),
            model.first().copied()
        );
        if step % 16 == 0 {
            let seen: Vec<_> = chain.iter().map(|(slot, &value)| (slot, value)).collect();
            assert_eq!(seen, model);
        }
    }
    assert!(!chain.is_empty());
}

#[test]
fn fos_c6l_fallible_vec_and_map_match_std_models_and_rollback_on_alloc_failure() {
    // 1. Property test FallibleVec against std::vec::Vec.
    let mut fvec = FallibleVec::new();
    let mut std_vec = Vec::new();
    let mut budget = AllocBudget::unlimited();
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..200 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        match (state >> 61) % 4 {
            0 | 1 => {
                let v = state & 0xFFFF;
                fvec.try_push(v, &mut budget).expect("push");
                std_vec.push(v);
            }
            2 => {
                assert_eq!(fvec.pop(), std_vec.pop());
            }
            _ => {
                if !std_vec.is_empty() {
                    let idx = ((state >> 16) as usize) % std_vec.len();
                    assert_eq!(
                        fvec.try_swap_remove(idx).expect("swap_remove"),
                        std_vec.swap_remove(idx)
                    );
                }
            }
        }
        assert_eq!(fvec.as_slice(), std_vec.as_slice());
    }

    // 2. Property test FallibleMap against std::collections::BTreeMap.
    let mut fmap = FallibleMap::new();
    let mut model = BTreeMap::new();
    for _ in 0..250 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let key = ((state >> 32) % 48) as u32;
        let val = state & 0xFFFF_FFFF;
        match (state >> 60) % 3 {
            0 | 1 => {
                assert_eq!(
                    fmap.try_insert(key, val, &mut budget).expect("insert"),
                    model.insert(key, val)
                );
            }
            _ => {
                assert_eq!(fmap.remove(&key), model.remove(&key));
            }
        }
        assert_eq!(fmap.get(&key), model.get(&key));
    }
    let expected_pairs: Vec<(u32, u64)> = model.into_iter().collect();
    assert_eq!(fmap.as_slice(), expected_pairs.as_slice());
    // A map that is cleared forgets its pairs. The same pairs fit again without memory.
    let room = fmap.capacity();
    fmap.clear();
    assert_eq!((fmap.len(), fmap.capacity()), (0, room));
    assert_eq!(fmap.get(&expected_pairs[0].0), None);
    let mut none = AllocBudget::fail_on(1);
    for &(key, val) in expected_pairs.iter().rev() {
        assert_eq!(fmap.try_insert(key, val, &mut none), Ok(None));
    }
    assert_eq!(fmap.as_slice(), expected_pairs.as_slice());

    // 3. Exhaustive allocation-failure injection at every allocation site preserves pre-op snapshot!
    for fail_at in 1..=6 {
        let mut fv = FallibleVec::new();
        let mut vb = AllocBudget::fail_on(fail_at);
        let mut hit_oom = false;
        for i in 0u64..130 {
            let snap = fv.clone();
            if fv.try_push(i, &mut vb) == Err(CollectionError::AllocFailed) {
                assert_eq!(fv, snap, "FallibleVec mutated on OOM at site {fail_at}");
                hit_oom = true;
                break;
            }
        }
        assert!(hit_oom, "expected OOM at allocation site {fail_at}");

        let mut fm = FallibleMap::new();
        let mut mb = AllocBudget::fail_on(fail_at);
        let mut hit_map_oom = false;
        for i in 0u32..130 {
            let snap = fm.clone();
            if fm.try_insert(i, u64::from(i), &mut mb) == Err(CollectionError::AllocFailed) {
                assert_eq!(fm, snap, "FallibleMap mutated on OOM at site {fail_at}");
                hit_map_oom = true;
                break;
            }
        }
        assert!(hit_map_oom, "expected OOM at map allocation site {fail_at}");
    }

    // 4. Atomic extend_from_slice failure leaves FallibleVec completely untouched (no partial copy).
    let mut fv = FallibleVec::try_with_capacity(2, &mut AllocBudget::unlimited()).expect("cap 2");
    fv.try_push(10, &mut AllocBudget::unlimited()).expect("p1");
    let snap = fv.clone();
    let mut fail = AllocBudget::fail_on(1);
    assert_eq!(
        fv.try_extend_from_slice(&[20, 30, 40], &mut fail),
        Err(CollectionError::AllocFailed)
    );
    assert_eq!(fv, snap);

    // An exact reservation leaves no room to spare. A refused one changes nothing.
    let mut exact = FallibleVec::new();
    for len in 1..=5 {
        let mut refuse = AllocBudget::fail_on(1);
        assert_eq!(
            exact.try_reserve_exact(1, &mut refuse),
            Err(CollectionError::AllocFailed)
        );
        assert_eq!((exact.len(), exact.capacity()), (len - 1, len - 1));
        let mut budget = AllocBudget::unlimited();
        exact.try_reserve_exact(1, &mut budget).expect("reserve");
        exact
            .try_reserve_exact(1, &mut budget)
            .expect("there is room");
        exact.try_push(len, &mut budget).expect("push");
        assert_eq!((exact.capacity(), budget.allocations), (len, 1));
    }

    // A successful reservation funds the entire batch. A refusal cannot
    // even change capacity, and ordered compaction needs no new storage.
    let capacity = fv.capacity();
    assert_eq!(
        fv.try_reserve(8, &mut AllocBudget::fail_on(1)),
        Err(CollectionError::AllocFailed)
    );
    assert_eq!((fv.as_slice(), fv.capacity()), (&[10][..], capacity));
    fv.try_reserve(4, &mut AllocBudget::unlimited())
        .expect("reserve");
    let mut no_growth = AllocBudget::fail_on(1);
    fv.try_extend_from_slice(&[20, 30, 40], &mut no_growth)
        .unwrap();
    fv.try_push(50, &mut no_growth).unwrap();
    assert_eq!(no_growth.allocations, 0);
    assert_eq!(
        fv.try_remove_range(2..6),
        Err(CollectionError::IndexOutOfBounds)
    );
    assert_eq!(fv.as_slice(), &[10, 20, 30, 40, 50]);
    fv.try_remove_range(1..3).unwrap();
    assert_eq!(fv.as_slice(), &[10, 40, 50]);

    let mut model = fv.as_slice().to_vec();
    for (index, value) in [(0, 0), (2, 30), (5, 60)] {
        model.insert(index, value);
        fv.try_insert(index, value, &mut budget).unwrap();
        assert_eq!(fv.as_slice(), model);
    }
    while fv.len() < fv.capacity() {
        fv.try_push(70, &mut budget).unwrap();
    }
    let full = fv.clone();
    let mut fail = AllocBudget::fail_on(1);
    assert_eq!(
        fv.try_insert(fv.len() + 1, 20, &mut fail),
        Err(CollectionError::IndexOutOfBounds)
    );
    assert_eq!(fail.allocations, 0);
    assert_eq!(
        fv.try_insert(2, 20, &mut fail),
        Err(CollectionError::AllocFailed)
    );
    assert_eq!(fv, full);
}

#[test]
fn fos_e6n_radix_tree_concurrent_lookup_reclamation_and_linearizable_model() {
    let mut budget = AllocBudget::unlimited();
    let dir = Arc::new(RadixDirectory::try_new(256, 4, 64, &mut budget).expect("dir"));
    let mut writer = RadixWriter::try_for_directory(&dir, &mut budget).expect("writer");
    let hook = Arc::new(CountingYield::default());
    let mut model = BTreeMap::new();

    // Sparse insert at key 131 (root bucket 2, leaf offset 3) activates exactly 1 leaf bucket!
    assert_eq!(dir.allocated_leaf_count(), 0);
    assert_eq!(
        writer
            .try_insert(&dir, 131, 0x9999, &mut budget, hook.as_ref())
            .expect("sparse ins 131"),
        None
    );
    assert_eq!(dir.allocated_leaf_count(), 1);
    model.insert(131usize, 0x9999u64);

    // Insert into root bucket 0 as well -> 2 leaves allocated.
    assert_eq!(
        writer
            .try_insert(&dir, 3, 0x1111, &mut budget, hook.as_ref())
            .expect("ins 3"),
        None
    );
    assert_eq!(dir.allocated_leaf_count(), 2);
    model.insert(3usize, 0x1111u64);

    // Pause reader 0 BEFORE writer replaces key 3, proving reader 0 never hits UseAfterReclaim
    // AND writer does not collide with reader 0!
    let paused = dir.pin(0, hook.as_ref()).expect("pin reader 0");
    assert_eq!(dir.lookup(&paused, 3, hook.as_ref()), Ok(Some(0x1111)));

    // Replace key 3 while reader 0 is pinned -> old slot stays retired (not reclaimed!).
    assert_eq!(
        writer
            .try_insert(&dir, 3, 0x2222, &mut budget, hook.as_ref())
            .expect("replace 3"),
        Some(0x1111)
    );
    model.insert(3, 0x2222);
    assert_eq!(writer.reclaim(&dir, hook.as_ref()), 0);
    assert_eq!(writer.pending_reclaim_len(), 1);
    assert_eq!(dir.lookup(&paused, 3, hook.as_ref()), Ok(Some(0x2222)));
    drop(paused);

    // Once paused reader exits, reclamation frees the retired slot and advances generation!
    assert_eq!(writer.reclaim(&dir, hook.as_ref()), 1);
    assert_eq!(writer.pending_reclaim_len(), 0);

    // Multi-threaded Miri-safe concurrent lookup + mutation + delete + slot reuse.
    let done = Arc::new(AtomicBool::new(false));
    let d_r = Arc::clone(&dir);
    let h_r = Arc::clone(&hook);
    let f_r = Arc::clone(&done);
    let reader_thread = thread::spawn(move || -> Result<usize, CollectionError> {
        let mut obs = 0usize;
        while !f_r.load(Ordering::Acquire) {
            let guard = d_r.pin(1, h_r.as_ref())?;
            for k in 0..8 {
                let _ = d_r.lookup(&guard, k, h_r.as_ref())?;
                obs += 1;
            }
            drop(guard);
            thread::yield_now();
        }
        Ok(obs)
    });

    for round in 1u64..=4 {
        for k in 0..8 {
            if (k as u64 + round).is_multiple_of(2) {
                let _ = writer
                    .remove(&dir, k, &mut budget, hook.as_ref())
                    .expect("remove");
                model.remove(&k);
            } else {
                let val = round * 1000 + (k as u64);
                let _ = writer
                    .try_insert(&dir, k, val, &mut budget, hook.as_ref())
                    .expect("insert");
                model.insert(k, val);
            }
        }
        let _ = writer.reclaim(&dir, hook.as_ref());
        thread::yield_now();
    }

    done.store(true, Ordering::Release);
    let reads = reader_thread
        .join()
        .expect("reader join")
        .expect("zero reclamation oracle violations");
    assert!(reads > 0 || hook.count.load(Ordering::Relaxed) > 0);

    // Final quiescent equality with independent sequential BTreeMap model.
    let _ = writer.reclaim(&dir, &NoopYield);
    let guard = dir.pin(0, &NoopYield).expect("final pin");
    for k in 0..8 {
        assert_eq!(
            dir.lookup(&guard, k, &NoopYield).expect("lookup"),
            model.get(&k).copied()
        );
    }
    drop(guard);
    assert_eq!(writer.pending_reclaim_len(), 0);
}

#[test]
fn fos_4sup2_radix_oom_rollback_and_key_bounds_refused() {
    let mut budget = AllocBudget::unlimited();
    let dir = RadixDirectory::try_new(128, 2, 8, &mut budget).expect("dir");
    let other_dir = RadixDirectory::try_new(128, 2, 8, &mut budget).expect("other dir");
    let mut writer = RadixWriter::try_for_directory(&dir, &mut budget).expect("writer");

    // Cross-directory mismatch MUST fail closed with DirectoryMismatch!
    assert_eq!(
        writer.try_insert(&other_dir, 1, 42, &mut budget, &NoopYield),
        Err(CollectionError::DirectoryMismatch)
    );
    assert_eq!(
        writer.remove(&other_dir, 1, &mut budget, &NoopYield),
        Err(CollectionError::DirectoryMismatch)
    );

    // Out-of-range key refused fail-closed.
    assert_eq!(
        writer.try_insert(&dir, 128, 99, &mut budget, &NoopYield),
        Err(CollectionError::KeyOutOfRange)
    );
    let guard = dir.pin(0, &NoopYield).expect("pin");
    assert_eq!(
        dir.lookup(&guard, 128, &NoopYield),
        Err(CollectionError::KeyOutOfRange)
    );
    drop(guard);

    // OOM during lazy leaf activation leaves allocated_leaf_count at 0!
    let mut fail_leaf = AllocBudget::fail_on(1);
    assert_eq!(
        writer.try_insert(&dir, 1, 555, &mut fail_leaf, &NoopYield),
        Err(CollectionError::AllocFailed)
    );
    assert_eq!(dir.allocated_leaf_count(), 0);

    // Insert key 1, then inject OOM on replace and on remove -> tree stays unchanged!
    assert_eq!(
        writer.try_insert(&dir, 1, 555, &mut budget, &NoopYield),
        Ok(None)
    );
    let mut fail = AllocBudget::fail_on(1);
    assert_eq!(
        writer.try_insert(&dir, 1, 666, &mut fail, &NoopYield),
        Err(CollectionError::AllocFailed)
    );
    let mut fail_rm = AllocBudget::fail_on(1);
    assert_eq!(
        writer.remove(&dir, 1, &mut fail_rm, &NoopYield),
        Err(CollectionError::AllocFailed)
    );
    let g2 = dir.pin(0, &NoopYield).expect("pin 2");
    assert_eq!(dir.lookup(&g2, 1, &NoopYield), Ok(Some(555)));

    // A ReadGuard pinned on another RadixDirectory MUST be rejected fail-closed so
    // lookup can never read from a foreign EpochDomain without pinning `dir.domain`!
    let foreign_guard = other_dir.pin(0, &NoopYield).expect("foreign pin");
    assert_eq!(
        dir.lookup(&foreign_guard, 1, &NoopYield),
        Err(CollectionError::DirectoryMismatch)
    );

    // Single-writer exclusivity: binding a second writer to `dir` MUST be refused fail-closed
    // (before charging budget), both while `writer` is live and after dropping it, whereas a
    // failed OOM attempt on an unclaimed directory must NOT permanently poison it!
    let mut no_charge = AllocBudget::fail_on(1);
    assert!(matches!(
        RadixWriter::try_for_directory(&dir, &mut no_charge),
        Err(CollectionError::DirectoryMismatch)
    ));
    assert_eq!(no_charge.allocations, 0);
    drop(writer);
    assert!(matches!(
        RadixWriter::try_for_directory(&dir, &mut budget),
        Err(CollectionError::DirectoryMismatch)
    ));

    let fresh_dir = RadixDirectory::try_new(128, 2, 8, &mut budget).expect("fresh dir");
    let mut oom_writer = AllocBudget::fail_on(1);
    assert!(matches!(
        RadixWriter::try_for_directory(&fresh_dir, &mut oom_writer),
        Err(CollectionError::AllocFailed)
    ));
    let mut fresh_writer =
        RadixWriter::try_for_directory(&fresh_dir, &mut budget).expect("retry after OOM succeeds");
    assert_eq!(
        fresh_writer.try_insert(&fresh_dir, 0, 777, &mut budget, &NoopYield),
        Ok(None)
    );

    // Planted-negative: invalid `max_readers` (0 or > 256) must fail closed with InvalidCapacity
    // BEFORE charging AllocBudget or allocating root/leaf arrays.
    for bad_readers in [0usize, 257] {
        let mut strict_budget = AllocBudget::fail_on(1);
        assert_eq!(
            RadixDirectory::try_new(128, bad_readers, 8, &mut strict_budget).err(),
            Some(CollectionError::Sync(SyncError::InvalidCapacity))
        );
        assert_eq!(strict_budget.allocations, 0);
    }
}

/// Counts its own drops, so a test can prove no value is lost or dropped twice.
#[derive(Debug)]
struct Counted {
    id: u32,
    drops: Rc<Cell<u32>>,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

const OFFERED: u32 = 24;

/// Offers `OFFERED` counted values through `offer`. A refusal must hand back the
/// offered value, change no contents and drop nothing. Returns the growth
/// charges made and the refusals seen; every value must drop exactly once.
fn offer_all<C>(
    fail_at: Option<usize>,
    mut offer: impl FnMut(&mut C, Counted, &mut AllocBudget) -> Result<(), (CollectionError, Counted)>,
    ids: impl Fn(&C) -> Vec<u32>,
) -> (usize, usize)
where
    C: Default,
{
    let drops = Rc::new(Cell::new(0));
    let mut container = C::default();
    let mut budget = AllocBudget {
        fail_at,
        ..AllocBudget::unlimited()
    };
    let mut returned = Vec::new();
    for id in 0..OFFERED {
        let before = ids(&container);
        let value = Counted {
            id,
            drops: Rc::clone(&drops),
        };
        if let Err((error, value)) = offer(&mut container, value, &mut budget) {
            assert_eq!(error, CollectionError::AllocFailed, "fail_at {fail_at:?}");
            assert_eq!(value.id, id, "fail_at {fail_at:?}: another value came back");
            assert_eq!(
                ids(&container),
                before,
                "fail_at {fail_at:?}: contents changed"
            );
            assert_eq!(
                drops.get(),
                0,
                "fail_at {fail_at:?}: a refusal dropped a value"
            );
            returned.push(value);
        }
    }
    let stored = ids(&container).len();
    assert_eq!(stored + returned.len(), OFFERED as usize);
    assert_eq!(drops.get(), 0);
    drop(container);
    let refusals = returned.len();
    drop(returned);
    assert_eq!(
        drops.get(),
        OFFERED,
        "fail_at {fail_at:?}: drops not conserved"
    );
    (budget.allocations, refusals)
}

/// Refusing every growth point in turn: one refusal per point, none past the last.
fn sweep<C: Default>(
    name: &str,
    offer: impl Fn(&mut C, Counted, &mut AllocBudget) -> Result<(), (CollectionError, Counted)>,
    ids: impl Fn(&C) -> Vec<u32>,
) {
    let (charges, refusals) = offer_all(None, &offer, &ids);
    assert_eq!(refusals, 0);
    assert!(charges >= 3, "{name}: only {charges} growth points");
    for fail_at in 1..=charges + 2 {
        let (_, refusals) = offer_all(Some(fail_at), &offer, &ids);
        assert_eq!(
            refusals,
            usize::from(fail_at <= charges),
            "{name} fail_at {fail_at}"
        );
    }
}

#[test]
fn fos_c6l_refused_values_return_to_the_caller_and_every_value_drops_once() {
    let vec_ids = |v: &FallibleVec<Counted>| v.as_slice().iter().map(|c| c.id).collect();
    sweep(
        "push",
        |v: &mut FallibleVec<Counted>, c, b| v.try_push_owned(c, b).map_err(|r| (r.error, r.value)),
        vec_ids,
    );
    sweep(
        "insert at front",
        |v: &mut FallibleVec<Counted>, c, b| {
            v.try_insert_owned(0, c, b).map_err(|r| (r.error, r.value))
        },
        vec_ids,
    );
    // New keys in descending order, so every insertion shifts the stored pairs.
    let map_ids = |m: &FallibleMap<u32, Counted>| m.as_slice().iter().map(|(_, c)| c.id).collect();
    sweep(
        "map insert",
        |m: &mut FallibleMap<u32, Counted>, c, b| {
            let key = u32::MAX - c.id;
            match m.try_insert_owned(key, c, b) {
                Ok(None) => Ok(()),
                Ok(Some(_)) => panic!("key {key} was already present"),
                Err(refused) => {
                    assert_eq!(refused.value.0, key);
                    Err((refused.error, refused.value.1))
                }
            }
        },
        map_ids,
    );

    let drops = Rc::new(Cell::new(0));
    let counted = |id| Counted {
        id,
        drops: Rc::clone(&drops),
    };
    // An index past the end is refused before any charge, and the value comes back.
    let mut fv = FallibleVec::new();
    let mut budget = AllocBudget::fail_on(1);
    let refused = fv.try_insert_owned(1, counted(7), &mut budget).unwrap_err();
    assert_eq!(
        (
            refused.error,
            refused.value.id,
            budget.allocations,
            fv.len()
        ),
        (CollectionError::IndexOutOfBounds, 7, 0, 0)
    );
    drop(refused);
    assert_eq!(drops.get(), 1);
    // Updating a key allocates nothing and hands back the replaced value.
    let mut map = FallibleMap::new();
    map.try_insert_owned(5, counted(1), &mut AllocBudget::unlimited())
        .unwrap();
    let mut no_growth = AllocBudget::fail_on(1);
    let old = map
        .try_insert_owned(5, counted(2), &mut no_growth)
        .unwrap()
        .expect("replaced value");
    assert_eq!((old.id, drops.get(), no_growth.allocations), (1, 1, 0));
    drop(old);
    assert_eq!((map.get(&5).map(|c| c.id), drops.get()), (Some(2), 2));
    // The plain forms drop exactly the refused value and nothing else.
    fv.try_push(counted(3), &mut AllocBudget::unlimited())
        .unwrap();
    let full = fv.capacity() - fv.len();
    for id in 0..full as u32 {
        fv.try_push(counted(10 + id), &mut AllocBudget::fail_on(1))
            .unwrap();
    }
    assert_eq!(
        fv.try_push(counted(99), &mut AllocBudget::fail_on(1)),
        Err(CollectionError::AllocFailed)
    );
    assert_eq!(drops.get(), 3);
    for key in 10..(10 + map.capacity() - map.len()) as u32 {
        map.try_insert(key, counted(key), &mut AllocBudget::fail_on(1))
            .unwrap();
    }
    let full = map.len();
    assert!(matches!(
        map.try_insert(6, counted(98), &mut AllocBudget::fail_on(1)),
        Err(CollectionError::AllocFailed)
    ));
    assert_eq!((drops.get(), map.len()), (4, full));
    let stored = (fv.len() + map.len()) as u32;
    drop((fv, map));
    assert_eq!(drops.get(), 4 + stored);

    // Drop conservation for `Own<Counted>` and `Chain<Counted>` (refused OOM, full chain,
    // relinking moves, removal, and final drop).
    let slot_drops = Rc::new(Cell::new(0));
    let mk = |id| Counted {
        id,
        drops: Rc::clone(&slot_drops),
    };
    assert_eq!(
        Own::try_new(mk(1), &mut AllocBudget::fail_on(1)).err(),
        Some(CollectionError::AllocFailed)
    );
    assert_eq!(slot_drops.get(), 1);
    let own = Own::try_new(mk(2), &mut AllocBudget::unlimited()).unwrap();
    assert_eq!(own.id, 2);
    assert_eq!(slot_drops.get(), 1);
    drop(own);
    assert_eq!(slot_drops.get(), 2);

    let mut chain: Chain<Counted> = Chain::new();
    let returned = chain.push_front(mk(3)).unwrap_err();
    assert_eq!((returned.id, slot_drops.get()), (3, 2));
    drop(returned);
    assert_eq!(slot_drops.get(), 3);
    let mut room = ChainRoom::try_new(0, &mut AllocBudget::unlimited()).unwrap();
    chain.grow(&mut room);
    let s0 = chain.push_front(mk(4)).unwrap();
    let s1 = chain.push_front(mk(5)).unwrap();
    chain.move_to_back(s1);
    chain.move_to_front(s1);
    assert_eq!(slot_drops.get(), 3);
    let removed = chain.remove(s0).unwrap();
    assert_eq!((removed.id, slot_drops.get()), (4, 3));
    drop(removed);
    assert_eq!(slot_drops.get(), 4);
    drop(chain);
    assert_eq!(slot_drops.get(), 5);
}
