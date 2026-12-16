//! Unit, property-model, failure-injection, and concurrent Miri tests for
//! `fos-nucleus-collections` (`NUC.21`, `fos-4sup2`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use fos_frame_sync::{AllocBudget, CountingYield, NoopYield};
use fos_nucleus_collections::{
    CollectionError, FallibleMap, FallibleVec, RadixDirectory, RadixWriter,
};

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
}
