//! CLI diagnostic and verification driver for `fos-nucleus-collections` (`NUC.21`, `fos-4sup2`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use fos_frame_sync::{AllocBudget, CountingYield, NoopYield};
use fos_nucleus_collections::{
    CollectionError, FallibleMap, FallibleVec, RadixDirectory, RadixWriter,
};

fn usage() {
    eprintln!(
        "usage: fos-nucleus-collections <vec-check|map-check|radix-check|alloc-fail-sweep|refusal-check>"
    );
}

fn cmd_vec_check() -> ExitCode {
    let mut fvec = FallibleVec::new();
    let mut model = Vec::new();
    let mut budget = AllocBudget::unlimited();
    for i in 0u64..128 {
        if fvec.try_push(i * 3 + 1, &mut budget).is_err() {
            return ExitCode::from(1);
        }
        model.push(i * 3 + 1);
    }
    let slice = [901u64, 902, 903];
    if fvec.try_extend_from_slice(&slice, &mut budget).is_err() {
        return ExitCode::from(1);
    }
    model.extend_from_slice(&slice);
    let popped = fvec.pop();
    let m_popped = model.pop();
    let Ok(sw) = fvec.try_swap_remove(5) else {
        return ExitCode::from(1);
    };
    let m_sw = model.swap_remove(5);
    let oob_refused = fvec.try_swap_remove(9999) == Err(CollectionError::IndexOutOfBounds);

    let ok = fvec.as_slice() == model.as_slice() && popped == m_popped && sw == m_sw && oob_refused;
    println!(
        "{{\"unit\":\"fos-c6l\",\"status\":\"{}\",\"len\":{},\"model_equal\":{},\"oob_refused\":{}}}",
        if ok { "passed" } else { "failed" },
        fvec.len(),
        fvec.as_slice() == model.as_slice(),
        oob_refused
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_map_check() -> ExitCode {
    let mut fmap = FallibleMap::new();
    let mut model = BTreeMap::new();
    let mut budget = AllocBudget::unlimited();
    let mut state = 0x5EED_CAFE_1234_5678u64;
    for _ in 0..300 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let op = (state >> 60) % 3;
        let key = ((state >> 32) % 64) as u32;
        let val = state & 0xFFFF_FFFF;
        match op {
            0 | 1 => {
                let Ok(r1) = fmap.try_insert(key, val, &mut budget) else {
                    println!(
                        "{{\"unit\":\"fos-c6l\",\"status\":\"failed\",\"reason\":\"unexpected_insert_error\"}}"
                    );
                    return ExitCode::from(1);
                };
                let r2 = model.insert(key, val);
                if r1 != r2 {
                    println!(
                        "{{\"unit\":\"fos-c6l\",\"status\":\"failed\",\"reason\":\"insert_divergence\"}}"
                    );
                    return ExitCode::from(1);
                }
            }
            _ => {
                if fmap.remove(&key) != model.remove(&key) {
                    println!(
                        "{{\"unit\":\"fos-c6l\",\"status\":\"failed\",\"reason\":\"remove_divergence\"}}"
                    );
                    return ExitCode::from(1);
                }
            }
        }
    }
    let pairs: Vec<(u32, u64)> = model.into_iter().collect();
    let ok = fmap.as_slice() == pairs.as_slice();
    println!(
        "{{\"unit\":\"fos-c6l\",\"status\":\"{}\",\"entries\":{},\"btree_model_equal\":{}}}",
        if ok { "passed" } else { "failed" },
        fmap.len(),
        ok
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_alloc_fail_sweep() -> ExitCode {
    let mut vec_rollbacks = 0usize;
    let mut map_rollbacks = 0usize;
    for fail_step in 1..=12 {
        let mut fvec = FallibleVec::new();
        let mut budget = AllocBudget::fail_on(fail_step);
        let mut rolled_back = false;
        for i in 0u64..40 {
            let snap = fvec.clone();
            if fvec.try_push(i, &mut budget) == Err(CollectionError::AllocFailed) {
                if fvec != snap {
                    println!(
                        "{{\"unit\":\"fos-c6l\",\"status\":\"failed\",\"reason\":\"vec_dirty_on_oom\"}}"
                    );
                    return ExitCode::from(1);
                }
                rolled_back = true;
                break;
            }
        }
        if rolled_back {
            vec_rollbacks += 1;
        }

        let mut fmap = FallibleMap::new();
        let mut mbudget = AllocBudget::fail_on(fail_step);
        let mut map_rb = false;
        for i in 0u32..40 {
            let snap = fmap.clone();
            if fmap.try_insert(i, u64::from(i) * 10, &mut mbudget)
                == Err(CollectionError::AllocFailed)
            {
                if fmap != snap {
                    println!(
                        "{{\"unit\":\"fos-c6l\",\"status\":\"failed\",\"reason\":\"map_dirty_on_oom\"}}"
                    );
                    return ExitCode::from(1);
                }
                map_rb = true;
                break;
            }
        }
        if map_rb {
            map_rollbacks += 1;
        }
    }

    // Prove overwrite of existing map key performs ZERO allocations (fail_on(1) succeeds!).
    let mut fmap = FallibleMap::new();
    let mut ok_b = AllocBudget::unlimited();
    fmap.try_insert(7u32, 100u64, &mut ok_b)
        .expect("seed insert with unlimited budget");
    let mut zero_b = AllocBudget::fail_on(1);
    let update_zero_alloc =
        fmap.try_insert(7u32, 200u64, &mut zero_b) == Ok(Some(100u64)) && zero_b.allocations == 0;

    let ok = vec_rollbacks > 0 && map_rollbacks > 0 && update_zero_alloc;
    println!(
        "{{\"unit\":\"fos-c6l\",\"status\":\"{}\",\"vec_rollbacks\":{},\"map_rollbacks\":{},\"update_zero_alloc\":{}}}",
        if ok { "passed" } else { "failed" },
        vec_rollbacks,
        map_rollbacks,
        update_zero_alloc
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_radix_check() -> ExitCode {
    let mut budget = AllocBudget::unlimited();
    let dir = Arc::new(RadixDirectory::try_new(256, 4, 128, &mut budget).expect("dir"));
    let mut writer = RadixWriter::try_for_directory(&dir, &mut budget).expect("writer");
    let hook = Arc::new(CountingYield::default());
    let mut model: BTreeMap<usize, u64> = BTreeMap::new();

    // Seed keys across two sparse root buckets (0..8 and 192..200).
    let keys: [usize; 16] = [
        0, 1, 2, 3, 4, 5, 6, 7, 192, 193, 194, 195, 196, 197, 198, 199,
    ];
    for &k in &keys {
        let v = (k as u64) * 100 + 1;
        writer
            .try_insert(&dir, k, v, &mut budget, hook.as_ref())
            .expect("seed insert");
        model.insert(k, v);
    }

    // Concurrent lock-free readers verifying every observed value is valid for that exact key!
    // Synchronize startup so both reader threads are live before round 1 begins, and require
    // at least one pass per reader so scheduler latency can never yield zero concurrent reads.
    let done = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(std::sync::Barrier::new(3));
    let mut readers = Vec::new();
    for reader_id in 1usize..=2 {
        let d = Arc::clone(&dir);
        let h = Arc::clone(&hook);
        let flag = Arc::clone(&done);
        let barrier = Arc::clone(&start_barrier);
        readers.push(thread::spawn(move || -> Result<usize, CollectionError> {
            let mut reads = 0usize;
            barrier.wait();
            loop {
                let guard = d.pin(reader_id, h.as_ref())?;
                for &k in &keys {
                    if let Some(v) = d.lookup(&guard, k, h.as_ref())? {
                        let is_seed = v == (k as u64) * 100 + 1;
                        let is_round = v >= 10_000
                            && (1..=8).contains(&(v / 10_000))
                            && (v % 10_000) == (k as u64);
                        if !is_seed && !is_round {
                            return Err(CollectionError::KeyOutOfRange);
                        }
                    }
                    reads += 1;
                }
                drop(guard);
                if flag.load(Ordering::Acquire) {
                    break;
                }
                thread::yield_now();
            }
            Ok(reads)
        }));
    }
    start_barrier.wait();

    for round in 1u64..=8 {
        for &k in &keys {
            if (k as u64 + round).is_multiple_of(3) {
                let _ = writer
                    .remove(&dir, k, &mut budget, hook.as_ref())
                    .expect("remove");
                model.remove(&k);
            } else {
                let v = round * 10_000 + (k as u64);
                let _ = writer
                    .try_insert(&dir, k, v, &mut budget, hook.as_ref())
                    .expect("update");
                model.insert(k, v);
            }
        }
        let _ = writer.reclaim(&dir, hook.as_ref());
        thread::yield_now();
    }

    done.store(true, Ordering::Release);
    let mut total_reads = 0usize;
    for r in readers {
        match r.join().expect("reader join") {
            Ok(n) => total_reads += n,
            Err(err) => {
                println!("{{\"unit\":\"fos-e6n\",\"status\":\"failed\",\"error\":\"{err:?}\"}}");
                return ExitCode::from(1);
            }
        }
    }

    // Final quiescent check against independent BTreeMap sequential model.
    let _ = writer.reclaim(&dir, &NoopYield);
    let guard = dir.pin(0, &NoopYield).expect("final pin");
    for &k in &keys {
        let got = dir.lookup(&guard, k, &NoopYield).expect("final lookup");
        let exp = model.get(&k).copied();
        if got != exp {
            println!(
                "{{\"unit\":\"fos-e6n\",\"status\":\"failed\",\"key\":{k},\"mismatch\":true}}"
            );
            return ExitCode::from(1);
        }
    }
    drop(guard);

    let _ = writer.reclaim(&dir, &NoopYield);
    let ok =
        total_reads > 0 && writer.pending_reclaim_len() == 0 && dir.allocated_leaf_count() == 2;
    println!(
        "{{\"unit\":\"fos-e6n\",\"status\":\"{}\",\"concurrent_reads\":{},\"pending_reclaim\":{},\"allocated_leaves\":{},\"model_equal\":true}}",
        if ok { "passed" } else { "failed" },
        total_reads,
        writer.pending_reclaim_len(),
        dir.allocated_leaf_count()
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Negative control (`fos-ee4`): operations that must be refused. Each result
/// is printed as observed, never judged here, so the harness compares it with
/// its own expectations and an unexpected success fails the run.
fn cmd_refusal_check() -> ExitCode {
    let mut budget = AllocBudget::unlimited();
    let (Ok(dir), Ok(other)) = (
        RadixDirectory::try_new(128, 1, 2, &mut budget),
        RadixDirectory::try_new(128, 1, 2, &mut budget),
    ) else {
        return ExitCode::from(1);
    };
    let Ok(mut writer) = RadixWriter::try_for_directory(&dir, &mut budget) else {
        return ExitCode::from(1);
    };
    let mut seen: Vec<(&str, String)> = Vec::new();
    let mut note = |case, observed: String| seen.push((case, observed));
    note(
        "radix_key_out_of_range",
        format!(
            "{:?}",
            writer.try_insert(&dir, 128, 1, &mut budget, &NoopYield)
        ),
    );
    note(
        "radix_foreign_directory_insert",
        format!(
            "{:?}",
            writer.try_insert(&other, 1, 1, &mut budget, &NoopYield)
        ),
    );
    note(
        "radix_first_insert",
        format!(
            "{:?}",
            writer.try_insert(&dir, 1, 0x11, &mut budget, &NoopYield)
        ),
    );
    // A reader pinned before the replacement keeps the old slot from reuse.
    let Ok(guard) = dir.pin(0, &NoopYield) else {
        return ExitCode::from(1);
    };
    note(
        "radix_foreign_directory_lookup",
        format!("{:?}", other.lookup(&guard, 1, &NoopYield)),
    );
    note(
        "radix_replace_while_pinned",
        format!(
            "{:?}",
            writer.try_insert(&dir, 1, 0x12, &mut budget, &NoopYield)
        ),
    );
    note(
        "radix_reclaim_while_pinned",
        format!("{}", writer.reclaim(&dir, &NoopYield)),
    );
    note(
        "radix_new_key_while_slot_held",
        format!(
            "{:?}",
            writer.try_insert(&dir, 2, 0x21, &mut budget, &NoopYield)
        ),
    );
    note(
        "radix_pinned_lookup",
        format!("{:?}", dir.lookup(&guard, 1, &NoopYield)),
    );
    drop(guard);
    note(
        "radix_reclaim_after_unpin",
        format!("{}", writer.reclaim(&dir, &NoopYield)),
    );
    note(
        "radix_new_key_after_reclaim",
        format!(
            "{:?}",
            writer.try_insert(&dir, 2, 0x21, &mut budget, &NoopYield)
        ),
    );
    let mut fv: FallibleVec<u64> = FallibleVec::new();
    note(
        "vec_insert_past_end",
        format!("{:?}", fv.try_insert_owned(1, 42, &mut budget)),
    );
    while fv.len() < fv.capacity().max(1) {
        if fv.try_push(0, &mut budget).is_err() {
            return ExitCode::from(1);
        }
    }
    let full = fv.len();
    note(
        "vec_push_refused",
        format!("{:?}", fv.try_push_owned(7, &mut AllocBudget::fail_on(1))),
    );
    note("vec_len_unchanged", format!("{}", fv.len() == full));
    let mut fmap: FallibleMap<u32, u64> = FallibleMap::new();
    while fmap.len() < fmap.capacity().max(1) {
        let key = fmap.len() as u32;
        if fmap.try_insert(key, 0, &mut budget).is_err() {
            return ExitCode::from(1);
        }
    }
    note(
        "map_insert_refused",
        format!(
            "{:?}",
            fmap.try_insert_owned(900, 90, &mut AllocBudget::fail_on(1))
        ),
    );
    let fields: Vec<String> = seen
        .iter()
        .map(|(case, observed)| format!("\"{case}\":\"{}\"", observed.replace('"', "'")))
        .collect();
    println!(
        "{{\"unit\":\"fos-ee4\",\"observed\":{{{}}}}}",
        fields.join(",")
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("refusal-check") => cmd_refusal_check(),
        Some("vec-check") => cmd_vec_check(),
        Some("map-check") => cmd_map_check(),
        Some("radix-check") => cmd_radix_check(),
        Some("alloc-fail-sweep") => cmd_alloc_fail_sweep(),
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
