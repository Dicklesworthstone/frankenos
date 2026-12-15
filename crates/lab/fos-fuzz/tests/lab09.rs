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
fn el0_gateway_requires_lower_el_fault_yield_and_checked_exit() {
    use fos_boot::nucleus::{UserImage, UserStep, UserTrap, run};
    let image = UserImage {
        program: 0x4100_0000,
        gateway: 0x4100_1000,
        stack: 0x4110_1000,
        info: 0x4120_0000,
    };
    let top = image.stack + 4096;
    let fault = UserTrap {
        pc: image.program,
        sp: top,
        status: 0,
        syndrome: 0x9200_000f,
        far: image.info,
        value: image.info,
    };
    let yielded = UserTrap {
        pc: image.gateway + 4,
        sp: top - 16,
        status: 0,
        syndrome: 0x5600_0000,
        far: 0,
        value: 42,
    };
    let exited = UserTrap {
        pc: image.gateway + 12,
        sp: top,
        value: 0,
        ..yielded
    };
    let expected = [UserStep::Isolation, UserStep::Start, UserStep::Return];
    for (index, trap) in [fault, yielded, exited].into_iter().enumerate() {
        let step = expected[index];
        assert!(image.accepts(step, trap));
        for malformed in [
            UserTrap {
                pc: trap.pc + 4,
                ..trap
            },
            UserTrap {
                pc: u64::MAX,
                ..trap
            },
            UserTrap {
                sp: trap.sp - 8,
                ..trap
            },
            UserTrap { status: 5, ..trap },
            UserTrap {
                status: 0x80,
                ..trap
            },
            UserTrap {
                syndrome: trap.syndrome ^ 1,
                ..trap
            },
            UserTrap {
                value: trap.value ^ 1,
                ..trap
            },
        ] {
            assert!(!image.accepts(step, malformed));
        }
    }
    assert!(!image.accepts(
        UserStep::Isolation,
        UserTrap {
            far: image.stack,
            ..fault
        }
    ));
    assert!(!image.accepts(
        UserStep::Start,
        UserTrap {
            pc: image.program + 4,
            ..yielded
        }
    ));
    for drop_at in 0..=3 {
        let expected_calls = (drop_at + 1).min(3);
        let trace = fos_lab::cpu::run(1, &[0; 4][..=expected_calls], |cpu| {
            let mut index = 0;
            let mut marker = String::new();
            let mut visits = [0; 2];
            let mut user = |step| {
                cpu.yield_now().map_err(|_| "reason=lab_schedule")?;
                assert_eq!(step, expected[index]);
                let trap = [fault, yielded, exited][index];
                index += 1;
                if index - 1 == drop_at || !image.accepts(step, trap) {
                    return Err("reason=bad_user_trap");
                }
                Ok(())
            };
            let result = run(
                2048,
                &mut |id| {
                    visits[id] += 1;
                    Ok(visits[id])
                },
                &mut marker,
                None,
                Some(&mut user),
            );
            if drop_at == 3 {
                result.unwrap();
                assert!(marker.ends_with(" el0=1 isolated=1 svc=2 returned=1 exited=1"));
            } else {
                assert_eq!(result, Err("reason=bad_user_trap"));
                assert!(marker.is_empty());
            }
            assert_eq!(index, expected_calls);
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), expected_calls + 1);
    }
}

#[test]
fn each_boot_worker_needs_its_own_unmapped_lower_guard() {
    use fos_lab::cpu::mmu::{Asid, MmuError, MmuModel, Perms, PhysFrame, VirtPage};
    let asid = Asid(0);
    for corrupt in [None, Some(0), Some(1)] {
        let mut mmu = MmuModel::new(1);
        for worker in 0..2 {
            let guard = 0x41000 + worker * 5;
            for page in guard..guard + 5 {
                if page != guard || corrupt == Some(worker) {
                    mmu.map_initial(asid, VirtPage(page), PhysFrame(page), Perms::RW)
                        .unwrap();
                }
            }
        }
        let mut faults = 0;
        for worker in 0..2 {
            let guard = 0x41000 + worker * 5;
            let page = VirtPage(guard);
            let result = mmu.read_user(0, asid, page, 0);
            if corrupt == Some(worker) {
                assert_eq!(result, Ok(0));
            } else {
                assert_eq!(
                    result,
                    Err(MmuError::ParkedOnInvalidDescriptor {
                        core: 0,
                        asid,
                        page
                    })
                );
                faults += 1;
            }
            for data in guard + 1..guard + 5 {
                mmu.write_user(0, asid, VirtPage(data), 0, data as u8)
                    .unwrap();
            }
        }
        assert_eq!(faults == 2, corrupt.is_none());
        assert_eq!(mmu.drain_store_buffer(0), Ok(8));
        for data in (0x41001..0x4100a).filter(|&p| p != 0x41005) {
            assert_eq!(mmu.read_phys(PhysFrame(data), 0), Some(data as u8));
        }
    }
}

#[test]
fn nucleus_boot_requires_live_resumes_and_balanced_accounting() {
    use fos_boot::nucleus::{PageRuns, run};
    let pages = PageRuns::new();
    assert_eq!(pages.take(0, 1), None);
    assert_eq!(pages.take(4096, 8192), None);
    assert_eq!(pages.take(usize::MAX, 8), None);
    assert_eq!(pages.take(1, 1), Some(0));
    assert_eq!(pages.take(4097, 8), Some(4096));
    assert_eq!(pages.take(61 * 4096, 4096), Some(12288));
    assert_eq!(pages.take(1, 1), None);
    pages.release(4096, 4097);
    assert_eq!(pages.take(3 * 4096, 8), None);
    assert_eq!(pages.take(8192, 8), Some(4096));
    pages.release(0, 1);
    pages.release(4096, 8192);
    pages.release(12288, 61 * 4096);
    assert!(pages.empty());
    assert_eq!(pages.take(64 * 4096, 4096), Some(0));
    pages.release(0, 64 * 4096);
    assert!(pages.empty());

    let trace = fos_lab::cpu::run(1, &[0, 0, 0, 0, 0], |cpu| {
        let mut order = Vec::new();
        let mut visits = [0; 2];
        let mut dispatch = |worker: usize| {
            cpu.yield_now().map_err(|_| "reason=lab_schedule")?;
            order.push(worker);
            visits[worker] += 1;
            Ok(visits[worker])
        };
        let mut marker = String::new();
        run(2048, &mut dispatch, &mut marker, None, None).unwrap();
        assert_eq!(order, [0, 1, 0, 1]);
        assert_eq!(marker, " root=1 workers=2 turns=4 resumes=2 idle=1");
        Ok(())
    })
    .unwrap();
    assert_eq!(trace.len(), 5);
    for fault in 0..4 {
        let mut marker = String::new();
        let mut calls = 0;
        let result = run(
            2048,
            &mut |_| {
                let turn = calls;
                calls += 1;
                if turn == fault {
                    Err("reason=timer_lost")
                } else {
                    Ok(turn / 2 + 1)
                }
            },
            &mut marker,
            None,
            None,
        );
        assert_eq!(result, Err("reason=timer_lost"));
        assert_eq!(calls, fault + 1);
        assert!(marker.is_empty());
    }
    let mut marker = String::new();
    assert!(run(0, &mut |_| panic!(), &mut marker, None, None).is_err());
    assert!(run(2048, &mut |_| panic!(), &mut marker, Some(1), None).is_err());
    assert!(run(2048, &mut |_| Ok(1), &mut marker, None, None).is_err());
    assert!(run(2048, &mut |_| Ok(2), &mut marker, None, None).is_err());
    assert!(marker.is_empty());
}

#[test]
fn kernel_load_rejects_corrupt_segments_before_copy() {
    use fos_boot::kernel::{Architecture, KernelImage, Permissions};
    for (arch, machine, code) in [
        (Architecture::X86_64, 62, [0xc3, 0, 0, 0]),
        (Architecture::Aarch64, 183, [0xc0, 0x03, 0x5f, 0xd6]),
    ] {
        // Independent two-segment ELF with a hole and a BSS tail.
        let mut image = vec![0; 0x1003];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        for (offset, value) in [
            (16, 3),
            (18, machine),
            (20, 1),
            (25, 1),
            (32, 64),
            (52, 64),
            (54, 56),
            (56, 2),
        ] {
            image[offset] = value;
        }
        for (off, flags, file, va, size) in
            [(64, 5, 0u64, 0u64, 0x104u64), (120, 6, 0x1000, 0x2000, 3)]
        {
            image[off] = 1;
            image[off + 4] = flags;
            for (i, n) in [(8, file), (16, va), (32, size), (40, 4096), (48, 4096)] {
                image[off + i..off + i + 8].copy_from_slice(&n.to_le_bytes());
            }
        }
        image[0x100..0x104].copy_from_slice(&code);
        image[0x1000..].copy_from_slice(b"fos");
        let trace = fos_lab::cpu::run(1, &[0, 0], |cpu| {
            let mut dest = vec![0xcc; 0x3001];
            let parsed = KernelImage::parse(&image, arch).unwrap();
            assert_eq!((parsed.entry_offset(), parsed.span()), (0x100, 0x3000));
            assert_eq!(parsed.segments()[0].permissions, Permissions::ReadExecute);
            assert_eq!(parsed.segments()[1].permissions, Permissions::ReadWrite);
            assert!(parsed.stage(&mut dest[..0x2fff]).is_err());
            assert!(dest.iter().all(|&x| x == 0xcc));
            cpu.yield_now()?;
            parsed.stage(&mut dest).unwrap();
            assert_eq!(&dest[..0x104], &image[..0x104]);
            assert!(dest[0x104..0x2000].iter().all(|&x| x == 0));
            assert_eq!(&dest[0x2000..0x2003], b"fos");
            assert!(dest[0x2003..0x3000].iter().all(|&x| x == 0));
            assert_eq!(dest[0x3000], 0xcc);
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), 2);
        for len in 0..image.len() {
            assert!(KernelImage::parse(&image[..len], arch).is_err());
        }
        let other = match arch {
            Architecture::Aarch64 => Architecture::X86_64,
            Architecture::X86_64 => Architecture::Aarch64,
        };
        assert!(KernelImage::parse(&image, other).is_err());
        // Distinguish actual integer wrap from a large but representable span.
        for (at, value, reason) in [
            (32, u64::MAX - 7, "elf_table"),
            (128, u64::MAX - 4095, "elf_data"),
            (136, u64::MAX - 4095, "elf_span"),
            (160, u64::MAX, "elf_span"),
            (160, u64::MAX - 0x2000, "elf_span"),
            (160, 512 << 20, "elf_span"),
        ] {
            let mut damaged = image.clone();
            damaged[at..at + 8].copy_from_slice(&value.to_le_bytes());
            assert_eq!(KernelImage::parse(&damaged, arch).err(), Some(reason));
        }
        // No byte overlap, but a single page would require both W and X.
        let mut shared_page = image.clone();
        shared_page[104..112].copy_from_slice(&0x104u64.to_le_bytes());
        shared_page[128..136].copy_from_slice(&0x800u64.to_le_bytes());
        shared_page[136..144].copy_from_slice(&0x800u64.to_le_bytes());
        assert_eq!(
            KernelImage::parse(&shared_page, arch).err(),
            Some("elf_segment")
        );
        for (at, bad) in [
            (4, 1),
            (5, 2),
            (16, 2),
            (18, 0),
            (25, 0),
            (24, 4),
            (25, 0x20),
            (39, 0xff),
            (54, 55),
            (56, 0),
            (56, 65),
            (68, 7),
            (68, 6),
            (120, 2),
            (120, 3),
            (124, 7),
            (128, 1),
            (135, 0xff),
            (137, 0),
            (143, 0xff),
            (159, 0xff),
            (161, 0),
            (167, 0xff),
            (169, 0x11),
        ] {
            let mut damaged = image.clone();
            damaged[at] = bad;
            assert!(KernelImage::parse(&damaged, arch).is_err(), "offset {at}");
        }
        if arch == Architecture::Aarch64 {
            image[96] = 3;
            assert_eq!(KernelImage::parse(&image, arch).err(), Some("elf_entry"));
            image[96] = 4;
            image[24] = 1;
            assert!(KernelImage::parse(&image, arch).is_err());
        }
    }
}

#[test]
fn boot_info_store_requires_a_permission_fault() {
    use fos_lab::cpu::mmu::{Asid, MmuError, MmuModel, Perms, PhysFrame, VirtPage};
    let asid = Asid(0);
    let page = VirtPage(0x40100);
    let frame = PhysFrame(page.0);
    // Exercise the permission oracle, including store buffering. The native
    // probes separately establish the actual supervisor fault syndromes.
    for perms in [Some(Perms::RO), Some(Perms::RW), None] {
        let mut mmu = MmuModel::new(1);
        if let Some(p) = perms {
            mmu.map_initial(asid, page, frame, p).unwrap();
        }
        let before = mmu.read_user(0, asid, page, 0);
        let result = mmu.write_user(0, asid, page, 0, 0xa5);
        let drained = mmu.drain_store_buffer(0).unwrap();
        let protected = before == Ok(0)
            && result
                == Err(MmuError::PermissionFault {
                    core: 0,
                    asid,
                    page,
                })
            && drained == 0
            && mmu.read_phys(frame, 0) == Some(0);
        assert_eq!(protected, perms == Some(Perms::RO));
        if perms == Some(Perms::RW) {
            assert_eq!((drained, mmu.read_phys(frame, 0)), (1, Some(0xa5)));
        }
    }
}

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
        assert!(pool.excludes_boot_page(base + 3 * page));
        for address in &expected {
            assert!(!pool.excludes_boot_page(*address));
        }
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
