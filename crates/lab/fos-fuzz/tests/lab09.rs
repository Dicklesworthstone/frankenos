//! LAB.09 G0 unit and readiness tests covering fos-4rf and fos-2ii.
#![forbid(unsafe_code)]

use fos_fuzz::boot_info::{
    BootInfoCoverage, encode_boot_info, parse_boot_info, seeded_overflowing_extent_bytes,
    valid_boot_info,
};
use fos_fuzz::handle_ops::{
    HandleOpsCoverage, encode_handle_ops, parse_and_replay_handle_ops,
    seeded_stale_generation_bytes, valid_handle_ops_stream,
};
use fos_fuzz::minimize::{
    TargetKind, classify_failure, frozen_g0_corpus, minimize_failure, route_target,
};

#[test]
fn final_efi_map_owns_each_bootstrap_frame_once() {
    use fos_boot::memory_map::{BootRam, Exit, exit_with_map, free_frames};
    use std::collections::BTreeSet;

    // One boot CPU. The first key goes stale when firmware reserves two pages.
    // The two maps have different descriptor strides and neither is sorted.
    let trace = fos_lab::cpu::run(1, &[0, 0, 0], |cpu| {
        let page = 4096u64;
        let base = 0x4000_0000;
        let encode = |bytes: &mut [u8], stride: usize, rows: &[(u32, u64, u64, u64)]| {
            for (desc, &(kind, first, count, attr)) in bytes.chunks_exact_mut(stride).zip(rows) {
                desc.fill(0);
                desc[..4].copy_from_slice(&kind.to_le_bytes());
                desc[8..16].copy_from_slice(&(base + first * page).to_le_bytes());
                desc[24..32].copy_from_slice(&count.to_le_bytes());
                desc[32..40].copy_from_slice(&attr.to_le_bytes());
            }
            stride * rows.len()
        };
        let rows = [
            (7, 64, 2, 8),
            (2, 3, 2, 8),
            (7, 0, 3, 8),
            (0, 5, 59, 8),
            (7, 66, 1, 8 | (1 << 63)),
            (7, 67, 1, 0),
            (7, 131071, 2, 8),
        ];
        let mut bytes = [0; 512];
        let mut calls = 0;
        let (map, stride) = exit_with_map(
            &mut bytes,
            |buf| {
                calls += 1;
                if calls == 1 {
                    Some((encode(buf, 40, &[(7, 0, 66, 8)]), 40, 19))
                } else {
                    Some((encode(buf, 48, &rows), 48, 20))
                }
            },
            |key| match key {
                19 => Exit::StaleKey,
                20 => Exit::Done,
                _ => panic!("unexpected key"),
            },
        )
        .unwrap();
        assert_eq!((calls, stride), (2, 48));
        let loader = base + 3 * page..base + 5 * page;
        let mut pool = free_frames(
            map,
            stride,
            BootRam::ArmVirt,
            core::slice::from_ref(&loader),
        )
        .unwrap();
        let expected: BTreeSet<_> = [0, 1, 2, 64, 65, 131071]
            .map(|index| base + index * page)
            .into();
        let census = |seen: &[u64]| {
            seen.len() == expected.len()
                && seen.iter().copied().collect::<BTreeSet<_>>() == expected
        };
        for _ in 0..2 {
            let mut live = Vec::new();
            while let Some(frame) = pool.allocate() {
                live.push(frame);
                assert!(live.len() <= expected.len());
            }
            let mut seen: Vec<_> = live.iter().map(|f| f.address()).collect();
            assert!(census(&seen));
            seen[1] = seen[0];
            assert!(!census(&seen), "duplicate owner hid a missing page");
            seen[1] = base + 3 * page;
            assert!(!census(&seen), "loader memory was reclaimed");
            cpu.yield_now()?;
            drop(live.swap_remove(2));
            let returned = pool.allocate().unwrap();
            assert_eq!(returned.address(), base + 2 * page);
            assert!(pool.allocate().is_none());
        }
        assert_eq!(pool.census_twice(), Ok(6));
        let mut overlap = rows;
        overlap[1].1 = 2;
        let len = encode(&mut bytes, 48, &overlap);
        assert!(free_frames(&bytes[..len], 48, BootRam::ArmVirt, &[]).is_err());
        let mut reclaimed = rows;
        reclaimed[1].0 = 7;
        let len = encode(&mut bytes, 48, &reclaimed);
        assert_eq!(
            free_frames(&bytes[..len], 48, BootRam::ArmVirt, &[loader]).err(),
            Some("live_boot_memory")
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(trace.len(), 3);
}

#[test]
fn fos_4rf_valid_4k_and_16k_boot_info_and_valid_handle_ops_pass() {
    let mut bcov = BootInfoCoverage::default();
    for granule in [4096u32, 16384u32] {
        let orig = valid_boot_info(granule);
        let bytes = encode_boot_info(&orig);
        assert_eq!(route_target(&bytes), Some(TargetKind::BootInfo));
        let parsed = parse_boot_info(&bytes, &mut bcov).expect("valid BootInfo must parse");
        assert_eq!(parsed, orig);
    }
    assert!(bcov.branches_hit() >= 2);

    let mut hcov = HandleOpsCoverage::default();
    let stream = valid_handle_ops_stream();
    let bytes = encode_handle_ops(&stream);
    assert_eq!(route_target(&bytes), Some(TargetKind::HandleOps));
    let summary =
        parse_and_replay_handle_ops(&bytes, &mut hcov).expect("valid HandleOp stream must pass");
    assert_eq!(summary.ops_executed, 5);
    assert_eq!(summary.remaining_budget, 10);
    assert_eq!(summary.live_handles, 1);
}

#[test]
fn fos_4rf_overflowing_extent_and_stale_generation_route_to_distinct_parsers() {
    let boot_seed = seeded_overflowing_extent_bytes();
    let handle_seed = seeded_stale_generation_bytes();

    assert_eq!(route_target(&boot_seed), Some(TargetKind::BootInfo));
    assert_eq!(route_target(&handle_seed), Some(TargetKind::HandleOps));

    let boot_cls =
        classify_failure(TargetKind::BootInfo, &boot_seed).expect("overflowing extent must fail");
    assert_eq!(boot_cls.target, TargetKind::BootInfo);
    assert_eq!(boot_cls.error_code, "ExtentOverflow");

    let handle_cls = classify_failure(TargetKind::HandleOps, &handle_seed)
        .expect("stale handle generation must fail");
    assert_eq!(handle_cls.target, TargetKind::HandleOps);
    assert_eq!(handle_cls.error_code, "StaleHandleGeneration");

    assert_ne!(boot_cls.replay_digest, handle_cls.replay_digest);
}

#[test]
fn fos_2ii_padded_defects_minimize_preserving_classification_and_replay_digest() {
    // 1. Add 128 bytes of padding to overflowing BootInfo extent defect.
    let raw_boot = seeded_overflowing_extent_bytes();
    let orig_boot_cls = classify_failure(TargetKind::BootInfo, &raw_boot).expect("seed must fail");
    let mut padded_boot = raw_boot.clone();
    padded_boot.extend_from_slice(&[0xefu8; 128]);
    let padded_boot_cls =
        classify_failure(TargetKind::BootInfo, &padded_boot).expect("padded seed must fail");
    assert_eq!(padded_boot_cls.error_code, "ExtentOverflow");
    assert_eq!(padded_boot_cls.replay_digest, orig_boot_cls.replay_digest);

    let min_boot =
        minimize_failure(TargetKind::BootInfo, &padded_boot).expect("minimization must succeed");
    assert!(
        min_boot.minimized_len < raw_boot.len(),
        "minimizer must shrink irrelevant extents + cmdline + padding: {} vs {}",
        min_boot.minimized_len,
        raw_boot.len()
    );
    assert_eq!(min_boot.classification.error_code, "ExtentOverflow");
    assert_eq!(
        min_boot.classification.replay_digest,
        orig_boot_cls.replay_digest
    );

    // 2. Add 96 bytes of padding to stale handle generation defect.
    let raw_handle = seeded_stale_generation_bytes();
    let orig_handle_cls =
        classify_failure(TargetKind::HandleOps, &raw_handle).expect("seed must fail");
    let mut padded_handle = raw_handle.clone();
    padded_handle.extend_from_slice(&[0x55u8; 96]);
    let min_handle = minimize_failure(TargetKind::HandleOps, &padded_handle)
        .expect("handle minimization must succeed");
    assert!(min_handle.minimized_len <= raw_handle.len());
    assert!(min_handle.minimized_len < padded_handle.len());
    assert_eq!(
        min_handle.classification.error_code,
        "StaleHandleGeneration"
    );
    assert_eq!(
        min_handle.classification.replay_digest,
        orig_handle_cls.replay_digest
    );
}

#[test]
fn frozen_corpus_covers_both_targets_deterministically() {
    let corpus = frozen_g0_corpus();
    assert_eq!(corpus.len(), 5);
    let has_boot = corpus.iter().any(|(_, t, _, _)| *t == TargetKind::BootInfo);
    let has_handle = corpus
        .iter()
        .any(|(_, t, _, _)| *t == TargetKind::HandleOps);
    assert!(has_boot && has_handle);
}

#[test]
fn pass1_fresh_eyes_regressions_boot_info_and_handle_ops() {
    use fos_fuzz::handle_ops::{HANDLE_OPS_VERSION, HandleOp, HandleOpStream, OpCode, RIGHTS_ALL};

    // 1. Unaligned kernel_base rejected (UnalignedKernelOrBootFs).
    let mut bcov = BootInfoCoverage::default();
    let mut unaligned = valid_boot_info(4096);
    unaligned.kernel_base += 128;
    let err = parse_boot_info(&encode_boot_info(&unaligned), &mut bcov)
        .expect_err("unaligned kernel_base must fail");
    assert_eq!(err.code, "UnalignedKernelOrBootFs");

    // 2. Overlapping kernel and bootfs rejected (KernelBootFsOverlap).
    let mut overlapping = valid_boot_info(4096);
    overlapping.bootfs_base = overlapping.kernel_base + 4096;
    let err2 = parse_boot_info(&encode_boot_info(&overlapping), &mut bcov)
        .expect_err("overlapping kernel/bootfs must fail");
    assert_eq!(err2.code, "KernelBootFsOverlap");

    // 3. Full 64-bit Spend value > u32::MAX does NOT silently truncate!
    let mut hcov = HandleOpsCoverage::default();
    let big_spend = HandleOpStream {
        version: HANDLE_OPS_VERSION,
        initial_budget: 1u64 << 33,
        ops: vec![HandleOp {
            opcode: OpCode::Spend,
            slot: 0,
            generation: 0,
            rights: 0,
            value: (1u64 << 32) + 5,
        }],
    };
    let sum = parse_and_replay_handle_ops(&encode_handle_ops(&big_spend), &mut hcov)
        .expect("64-bit spend within budget must succeed");
    assert_eq!(sum.remaining_budget, (1u64 << 32) - 5);

    // 4. Zero-rights Create fails closed (does NOT silently grant RIGHTS_ALL).
    let zero_rights = HandleOpStream {
        version: HANDLE_OPS_VERSION,
        initial_budget: 10,
        ops: vec![
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 1,
                rights: 0,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Read,
                slot: 0,
                generation: 1,
                rights: 0,
                value: 0,
            },
        ],
    };
    let err3 = parse_and_replay_handle_ops(&encode_handle_ops(&zero_rights), &mut hcov)
        .expect_err("zero-rights handle must refuse Read");
    assert_eq!(err3.code, "RightsEscalation");

    // 5. Overwriting a live slot fails closed (SlotAlreadyLive).
    let overwrite_live = HandleOpStream {
        version: HANDLE_OPS_VERSION,
        initial_budget: 10,
        ops: vec![
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 1,
                rights: RIGHTS_ALL,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 2,
                rights: RIGHTS_ALL,
                value: 0,
            },
        ],
    };
    let err4 = parse_and_replay_handle_ops(&encode_handle_ops(&overwrite_live), &mut hcov)
        .expect_err("creating on live slot must fail");
    assert_eq!(err4.code, "SlotAlreadyLive");
}
