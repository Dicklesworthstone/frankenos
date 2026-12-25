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
    use fos_boot::nucleus::{BootPages, UserImage, UserProgram, UserStep, UserStop, UserTrap, run};
    let image = UserImage {
        program: 0x4100_0000,
        gateway: 0x4100_1000,
        stack: 0x4110_1000,
        info: 0x4120_0000,
        boot_file: false,
    };
    let top = image.stack + 4096;
    let fault = UserTrap {
        pc: image.program,
        sp: top,
        status: 0,
        syndrome: 0x9200_000f,
        far: image.info,
        value: image.info,
        mask: 0,
        regs: [0; 31],
    };
    let yielded = UserTrap {
        pc: image.gateway + 160 + 4,
        sp: top - 16,
        status: 0,
        syndrome: 0x5600_0000,
        far: 0,
        value: 42,
        mask: 0,
        regs: [0; 31],
    };
    // A new table starts at generation one, independent of the retired
    // slot zero in the supervisor's table. Its copy occupies slot one.
    let handle = 1u64 << 32;
    let copy = handle | 1;
    let duplicate = UserTrap {
        pc: image.gateway + 32 + 4,
        value: handle,
        mask: 1,
        ..yielded
    };
    let close = UserTrap {
        pc: image.gateway + 16 + 4,
        value: handle,
        ..yielded
    };
    let replace = UserTrap {
        pc: image.gateway + 48 + 4,
        sp: top - 64,
        value: copy,
        ..close
    };
    let stale_copy = UserTrap {
        pc: close.pc,
        ..replace
    };
    let replacement = (2u64 << 32) | 1;
    let close_replacement = UserTrap {
        sp: top - 48,
        value: replacement,
        ..close
    };
    let retry = UserTrap {
        sp: top - 32,
        ..close
    };
    let exited = UserTrap {
        pc: image.gateway + 144 + 4,
        sp: top,
        value: 0,
        ..yielded
    };
    let expected = [
        UserStep::Isolation,
        UserStep::Start { handle },
        UserStep::AfterYield { handle },
        UserStep::AfterDuplicate { handle: copy },
        UserStep::AfterReplace {
            old: copy,
            handle: replacement,
        },
        UserStep::AfterStaleCopy {
            handle: replacement,
        },
        UserStep::AfterDuplicateClose { handle },
        UserStep::AfterClose { handle },
        UserStep::AfterBadHandle,
    ];
    let traps = [
        fault,
        yielded,
        duplicate,
        replace,
        stale_copy,
        close_replacement,
        close,
        retry,
        exited,
    ];
    for (index, trap) in traps.into_iter().enumerate() {
        let step = expected[index];
        assert!(image.accepts(step, trap));
        if step != UserStep::Isolation {
            for mask in [trap.mask ^ 1, 3, 5, u64::MAX] {
                assert!(!image.accepts(step, UserTrap { mask, ..trap }));
            }
        }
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
        UserStep::Start { handle },
        UserTrap {
            pc: image.program + 4,
            ..yielded
        }
    ));
    // Corrupt Frame's observation *after* the architecture-specific checks.
    // Even a different page with a valid stub at the same offset must fail.
    #[derive(Clone, Copy)]
    enum Fault {
        Lost,
        WrongRoot,
        Remapped,
        InsideStub,
        Swapped,
        WrongGeneration,
        WrongSlot,
        MissingHandle,
        OtherHandle,
        WrongMask,
        None,
    }
    let mut cases = vec![(0, Fault::Lost), (0, Fault::WrongMask)];
    for at in 1..expected.len() {
        for defect in [
            Fault::Lost,
            Fault::WrongRoot,
            Fault::Remapped,
            Fault::InsideStub,
            Fault::Swapped,
            Fault::WrongMask,
        ] {
            cases.push((at, defect));
        }
        if (2..expected.len() - 1).contains(&at) {
            for defect in [
                Fault::WrongGeneration,
                Fault::WrongSlot,
                Fault::MissingHandle,
                Fault::OtherHandle,
            ] {
                cases.push((at, defect));
            }
        }
    }
    cases.push((expected.len(), Fault::None));
    for (at, defect) in cases {
        let expected_calls = (at + 1).min(expected.len());
        let trace = fos_lab::cpu::run(1, &[0; 10][..=expected_calls], |cpu| {
            let mut index = 0;
            let mut marker = String::new();
            let mut visits = [0; 2];
            let mut user = |step| {
                cpu.yield_now().map_err(|_| "reason=lab_schedule")?;
                assert_eq!(step, expected[index]);
                let trap = traps[index];
                index += 1;
                if !image.accepts(step, trap) {
                    return Err("reason=bad_user_trap");
                }
                let mut stop = UserStop {
                    root: 0x4300_0000,
                    gateway: image.gateway,
                    handle: step.handle_operand(trap.value),
                    mask: trap.mask,
                    instruction: if step == UserStep::Isolation {
                        trap.pc
                    } else {
                        trap.pc - 4
                    },
                };
                if index - 1 == at {
                    match defect {
                        Fault::Lost => return Err("reason=bad_user_trap"),
                        Fault::WrongRoot => stop.root += 4096,
                        Fault::InsideStub => stop.instruction += 1,
                        Fault::Remapped => {
                            stop.gateway += 4096;
                            stop.instruction += 4096;
                        }
                        Fault::Swapped => {
                            stop.instruction = if step == expected[1] {
                                exited.pc - 4
                            } else {
                                yielded.pc - 4
                            };
                        }
                        Fault::WrongGeneration => stop.handle += 1 << 32,
                        Fault::WrongSlot => stop.handle ^= 1,
                        Fault::MissingHandle => stop.handle = 0,
                        Fault::OtherHandle => {
                            stop.handle = if stop.handle == copy { handle } else { copy }
                        }
                        Fault::WrongMask => stop.mask |= 2,
                        Fault::None => unreachable!(),
                    }
                }
                Ok(stop)
            };
            let result = run(
                2048,
                &mut |id| {
                    visits[id] += 1;
                    Ok(visits[id])
                },
                &mut marker,
                None,
                Some(UserProgram {
                    enter: &mut user,
                    handoff: None,
                }),
            );
            if matches!(defect, Fault::None) {
                result.unwrap();
                assert!(marker.ends_with(concat!(
                    " user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2",
                    " returned=1 exited=1 retired=1"
                )));
            } else {
                let reason = if matches!(defect, Fault::Lost) {
                    "reason=bad_user_trap"
                } else {
                    "reason=user_gateway"
                };
                assert_eq!(result, Err(reason));
                assert!(marker.is_empty());
            }
            assert_eq!(index, expected_calls);
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), expected_calls + 1);
    }

    // Feed Nucleus the same signed inputs used in the AArch64 guest. Keep
    // the bare path above so a missing archive can never count as a read.
    let output = std::process::Command::new("python3")
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts"))
        .args(["-B", "-c", "import sys, check_frm01 as f\nfor b in f.staging_files('aarch64').values(): sys.stdout.buffer.write(len(b).to_bytes(2, 'little') + b)"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut bytes = output.stdout.as_slice();
    let [wire, kernel, archive, signed, cold] = core::array::from_fn(|_| {
        let (prefix, rest) = bytes.split_first_chunk().unwrap();
        let (part, tail) = rest.split_at(u16::from_le_bytes(*prefix) as usize);
        bytes = tail;
        part
    });
    assert!(bytes.is_empty());
    let mut scratch = [0; 4096];
    // All original payloads and the G0 signature still match. Dropping
    // either delegation or splicing a different statement must stop staging.
    for length in [240, 375, 376, 447, 448, 511] {
        assert_eq!(
            fos_boot::boot_info::Staging::verify(
                wire,
                true,
                kernel,
                archive,
                &signed[..length],
                cold
            )
            .err(),
            Some("reason=release_framing")
        );
    }
    let mut substituted = signed.to_vec();
    substituted[416] ^= 1;
    assert_eq!(
        fos_boot::boot_info::Staging::verify(wire, true, kernel, archive, &substituted, cold).err(),
        Some("reason=release_signature")
    );
    let mut altered = cold.to_vec();
    altered[32] ^= 1;
    assert_eq!(
        fos_boot::boot_info::Staging::verify(wire, true, kernel, archive, signed, &altered).err(),
        Some("reason=journal_mac")
    );
    let (input, seal) =
        fos_boot::boot_info::Staging::verify(wire, true, kernel, archive, signed, cold)
            .unwrap()
            .prepare(&mut scratch)
            .unwrap();
    let mut pages = BootPages::EMPTY;
    pages.install(Some(input)).unwrap();
    let store = UserTrap {
        pc: image.program + 320,
        syndrome: 0x9200_004f,
        far: top + 4096,
        value: top + 4096,
        ..fault
    };
    assert!(!image.accepts(UserStep::BootFile, store));
    let image = UserImage {
        boot_file: true,
        ..image
    };
    assert!(image.accepts(UserStep::BootFile, store));
    for bad in [
        UserTrap {
            pc: store.pc + 4,
            ..store
        },
        UserTrap {
            sp: store.sp - 16,
            ..store
        },
        UserTrap {
            far: image.info,
            ..store
        },
        UserTrap {
            value: image.info,
            ..store
        },
        UserTrap {
            syndrome: fault.syndrome,
            ..store
        },
        UserTrap {
            syndrome: 0x9600_004f,
            ..store
        },
    ] {
        assert!(!image.accepts(UserStep::BootFile, bad));
    }
    let sequence = [
        (expected[0], fault),
        (UserStep::BootFile, store),
        (expected[1], yielded),
        (expected[2], duplicate),
        (expected[3], replace),
        (expected[4], stale_copy),
        (expected[5], close_replacement),
        (expected[6], close),
        (expected[7], retry),
        (expected[8], exited),
    ];
    for defect in [
        Fault::Lost,
        Fault::WrongRoot,
        Fault::Remapped,
        Fault::Swapped,
        Fault::None,
    ] {
        let count = if matches!(defect, Fault::None) {
            sequence.len()
        } else {
            2
        };
        let trace = fos_lab::cpu::run(1, &[0; 11][..=count], |cpu| {
            let mut visits = [0; 2];
            let mut marker = String::new();
            let mut calls = sequence.into_iter();
            let mut enter = |step| {
                cpu.yield_now().map_err(|_| "reason=lab_schedule")?;
                let (want, trap) = calls.next().unwrap();
                assert_eq!(step, want);
                assert!(image.accepts(step, trap));
                let mut stop = UserStop {
                    root: 0x4300_0000,
                    gateway: image.gateway,
                    instruction: match step {
                        UserStep::Isolation | UserStep::BootFile => trap.pc,
                        _ => trap.pc - 4,
                    },
                    handle: step.handle_operand(trap.value),
                    mask: trap.mask,
                };
                if step == UserStep::BootFile {
                    match defect {
                        Fault::Lost => return Err("reason=lost_store"),
                        Fault::WrongRoot => stop.root += 4096,
                        Fault::Remapped => stop.gateway += 4096,
                        Fault::Swapped => stop.instruction = fault.pc,
                        _ => {}
                    }
                }
                Ok(stop)
            };
            let result = run(
                2048,
                &mut |id| {
                    visits[id] += 1;
                    Ok(visits[id])
                },
                &mut marker,
                None,
                Some(UserProgram {
                    enter: &mut enter,
                    handoff: Some((&seal, &pages)),
                }),
            );
            assert_eq!(calls.len(), sequence.len() - count);
            if matches!(defect, Fault::None) {
                result.unwrap();
                assert!(marker.starts_with(" elf=1 bootfs=1 file=1 root=1"));
                assert!(marker.ends_with(" returned=1 exited=1 retired=1"));
            } else {
                assert!(marker.is_empty());
                assert_eq!(
                    result,
                    Err(if matches!(defect, Fault::Lost) {
                        "reason=lost_store"
                    } else {
                        "reason=user_gateway"
                    })
                );
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), count + 1);
    }
    pages.archive[4096] ^= 1;
    let mut marker = String::new();
    assert_eq!(
        run(
            2048,
            &mut |_| panic!("worker before verification"),
            &mut marker,
            None,
            Some(UserProgram {
                enter: &mut |_| panic!("user before verification"),
                handoff: Some((&seal, &pages)),
            })
        ),
        Err("reason=bootfs_digest")
    );
    assert!(marker.is_empty());
}

fn user_grant_and_retirement_must_succeed_before_ready() {
    use fos_boot::nucleus::{UserProgram, UserStep, UserStop, run};
    // Reserve both child entries before invalidating the root's slot.
    let boot = |pages, fail_at, with_user: bool| {
        let mut visits = [0; 2];
        let mut entries = 0;
        let mut marker = String::new();
        let mut enter = |step: UserStep| {
            entries += 1;
            let gateway = 0x4100_1000;
            let instruction = match step {
                UserStep::Isolation => 0x4100_0000,
                UserStep::Start { .. } => gateway + 160,
                UserStep::AfterYield { .. } => gateway + 32,
                UserStep::AfterDuplicate { .. } => gateway + 48,
                UserStep::AfterReplace { .. }
                | UserStep::AfterStaleCopy { .. }
                | UserStep::AfterDuplicateClose { .. }
                | UserStep::AfterClose { .. } => gateway + 16,
                UserStep::AfterBadHandle => gateway + 144,
                UserStep::BootFile => panic!("no file was supplied"),
            };
            Ok(UserStop {
                root: 0x4300_0000,
                gateway,
                instruction,
                handle: step.handle_operand(match step {
                    UserStep::AfterDuplicate { .. } | UserStep::AfterReplace { .. } => {
                        (1u64 << 32) | 1
                    }
                    UserStep::AfterStaleCopy { .. } => (2u64 << 32) | 1,
                    _ => 1u64 << 32,
                }),
                mask: u64::from(matches!(step, UserStep::AfterYield { .. })),
            })
        };
        let result = run(
            pages,
            &mut |id| {
                visits[id] += 1;
                Ok(visits[id])
            },
            &mut marker,
            fail_at,
            with_user.then_some(UserProgram {
                enter: &mut enter,
                handoff: None,
            }),
        );
        (result, visits, entries, marker)
    };
    let (result, visits, entries, marker) = boot(2, None, false);
    assert_eq!((result, visits, entries), (Ok(()), [2, 2], 0));
    assert_eq!(marker, " root=1 workers=2 turns=4 resumes=2 idle=1");
    for pages in [2, 3] {
        assert_eq!(
            boot(pages, None, true),
            (Err("reason=nucleus_region"), [2, 2], 0, String::new())
        );
    }
    // Fail each allocation of a boot in turn. None may leave a marker, also if it fails when the
    // thread's exit has been observed. The program's region is retired without memory (plan §7.5,
    // `fos-gmu0o.19`), so after the last entry only the scheduler can be refused some.
    let mut late_failure = false;
    let mut timer_admission_failed = false;
    for nth in 1..=128 {
        let (result, visits, entries, marker) = boot(4, Some(nth), true);
        if result.is_ok() {
            assert_eq!((visits, entries), ([2, 2], 9));
            assert!(marker.ends_with(" exited=1 retired=1"));
            assert!(late_failure, "no allocation after the last entry");
            assert!(timer_admission_failed, "no fallible boot timer admission");
            return;
        }
        assert!(marker.is_empty(), "allocation {nth}");
        if result == Err("reason=nucleus_timer") {
            assert_eq!((visits, entries), ([0, 0], 0), "allocation {nth}");
            timer_admission_failed = true;
        }
        if entries == 9 {
            assert_eq!(result, Err("reason=nucleus_schedule"), "allocation {nth}");
            late_failure = true;
        }
    }
    panic!("never reached a fully funded boot");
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

fn exercise_boot_heap(base: usize) {
    use core::alloc::Layout;
    use fos_boot::nucleus::{BootHeap, HEAP_PAGES, HEAP_SIZE, HeapBudget};

    let small = Layout::from_size_align(7, 32).unwrap();
    let full = Layout::from_size_align(HEAP_SIZE, 4096).unwrap();
    let mut heap = BootHeap::disabled();
    assert_eq!(heap.allocate(small), None);
    for bad in [0, base + 1, usize::MAX - 4095] {
        assert_eq!(
            heap.start(bad, HeapBudget::unlimited()),
            Err("reason=heap_range")
        );
    }
    heap.start(base, HeapBudget::unlimited()).unwrap();
    assert_eq!(
        heap.start(base, HeapBudget::unlimited()),
        Err("reason=heap_reentry")
    );
    for layout in [
        Layout::from_size_align(0, 1).unwrap(),
        Layout::from_size_align(1, 8192).unwrap(),
        Layout::from_size_align(HEAP_SIZE + 1, 1).unwrap(),
    ] {
        assert_eq!(heap.allocate(layout), None);
    }
    let a = heap.allocate(small).unwrap();
    let b = heap.allocate(small).unwrap();
    assert_eq!(
        (a, b, heap.available_pages()),
        (base, base + 32, HEAP_PAGES - 1)
    );
    heap.deallocate(a, small);
    assert_eq!(heap.allocate(small), Some(a));
    let large = Layout::from_size_align(HEAP_SIZE - 4096, 4096).unwrap();
    let rest = heap.allocate(large).unwrap();
    assert_eq!((rest, heap.available_pages()), (base + 4096, 0));
    assert_eq!(
        heap.allocate(Layout::from_size_align(2048, 1).unwrap()),
        None
    );
    heap.deallocate(rest, large);
    heap.deallocate(a, small);
    heap.deallocate(b, small);
    // A cached slab must yield to an allocation of the whole window.
    assert_eq!(heap.allocate(full), Some(base));
    assert_eq!(heap.allocate(small), None);
    heap.deallocate(base, full);
    assert_eq!(heap.finish(), Ok(true));
    assert_eq!(heap.available_pages(), HEAP_PAGES);
    assert_eq!(heap.allocate(small), None);

    // With no spare page or refill credit the matching cached slot is
    // still usable. An eager drain here would destroy usable capacity.
    let mut cached = BootHeap::disabled();
    cached
        .start(base, HeapBudget::with_refill_limit(1))
        .unwrap();
    let one = cached.allocate(small).unwrap();
    let others = cached.allocate(large).unwrap();
    cached.deallocate(one, small);
    assert_eq!(cached.available_pages(), 0);
    assert_eq!(cached.allocate(small), Some(one));
    cached.deallocate(one, small);
    cached.deallocate(others, large);
    assert_eq!(cached.finish(), Ok(true));

    let mut unused = BootHeap::disabled();
    unused.start(base, HeapBudget::unlimited()).unwrap();
    assert_eq!(unused.finish(), Ok(false));
    assert_eq!(
        unused.start(base, HeapBudget::unlimited()),
        Err("reason=heap_reentry")
    );

    for fail_at in 1..=8 {
        let mut heap = BootHeap::disabled();
        heap.start(base, HeapBudget::fail_on_refill(fail_at))
            .unwrap();
        let mut live = Vec::new();
        for (i, size) in [16, 32, 64, 128, 256, 512, 1024, 2048]
            .into_iter()
            .enumerate()
        {
            let layout = Layout::from_size_align(size, size).unwrap();
            let before = heap.available_pages();
            if i + 1 == fail_at {
                assert_eq!(heap.allocate(layout), None);
                assert_eq!(heap.available_pages(), before);
                continue;
            }
            let addr = heap.allocate(layout).unwrap();
            assert_eq!(addr, base + 4096 * live.len());
            live.push((addr, layout));
        }
        for (addr, layout) in live {
            heap.deallocate(addr, layout);
        }
        assert_eq!(heap.finish(), Ok(true));
        assert_eq!(heap.available_pages(), HEAP_PAGES);
    }
}

#[test]
fn nucleus_boot_requires_live_resumes_and_balanced_accounting() {
    use fos_boot::nucleus::{PageRuns, run};
    check_idle_timer_wakeups();
    check_timer_storage_reuse();
    check_boot_timer_coalescing();
    check_periodic_wakes_across_wheel_wrap();
    check_finalizer_order();
    check_region_timer_retirement();
    check_cutoff_funding();
    check_remote_wake_transfer();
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

    user_grant_and_retirement_must_succeed_before_ready();
}

// Leave two live timers in a warmed destination while repeatedly replacing
// the third. No clock advance or idle sweep can help recover its storage.
fn check_timer_storage_reuse() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::RegionRuntime;
    use fos_nucleus_sched::timer::{TimerError, WHEEL_TICK_NS};
    use fos_nucleus_sched::{CpuTopology, SchedError, Scheduler};

    for ticks in [1_u64, 255, 256, 1 << 16, 1 << 24, 1 << 32] {
        let trace = fos_lab::cpu::run(1, &[0; 2], |cpu| {
            let mut b = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(1, 4096, &mut b).unwrap();
            let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
            s.bind_regions(&mut regions).unwrap();
            let at = ticks * WHEEL_TICK_NS;
            s.arm_timer(0, 0, 1, at + 2, 0, &mut b).unwrap();
            let mut handle = s.arm_timer(0, 0, 2, at, 0, &mut b).unwrap();
            s.arm_timer(0, 0, 3, at + 1, 0, &mut b).unwrap();
            let mut fixed = AllocBudget::fail_on(1);
            for generation in 1..=64 {
                let old = handle;
                s.cancel_timer(old).unwrap();
                assert_eq!(s.compute_next_deadline(0), Ok(Some(at + 1)));
                handle = s
                    .arm_timer(0, 0, 2, at, 0, &mut fixed)
                    .unwrap_or_else(|e| panic!("ticks={ticks} generation={generation} {e:?}"));
                assert_eq!(
                    s.cancel_timer(old),
                    Err(SchedError::Timer(TimerError::StaleHandle))
                );
                assert_eq!(s.compute_next_deadline(0), Ok(Some(at)));
                assert_eq!(s.take_timer_packet(0, 0), Ok(None));
            }
            assert_eq!(fixed.allocations, 0);
            cpu.sleep_until(at + 2)?;
            s.on_timer_tick(0, cpu.tick(), &mut b, &NoopYield).unwrap();
            for (seq, key) in [(1, 2), (2, 3), (3, 1)] {
                let p = s.take_timer_packet(0, 0).unwrap().unwrap();
                assert_eq!((p.seq, p.key, p.edge_count), (seq, key, 1), "ticks={ticks}");
            }
            assert_eq!(s.take_timer_packet(0, 0), Ok(None));
            assert_eq!(s.compute_next_deadline(0), Ok(None));
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), 2);
    }
}

// The boot CPU has exactly four interrupts. Without the half-slice slack
// it would need eight. Drive both paths from the computed idle wakeups.
fn check_boot_timer_coalescing() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::RegionRuntime;
    use fos_nucleus_sched::timer::PeriodicTimer;
    use fos_nucleus_sched::{CpuTopology, DEFAULT_TIMESLICE_NS, Scheduler};

    let half = DEFAULT_TIMESLICE_NS / 2;
    for slack in [half, 0] {
        let wakes = if slack == 0 { 8 } else { 4 };
        let trace = fos_lab::cpu::run(1, &[0; 9][..=wakes], |cpu| {
            let mut b = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(1, 4096, &mut b).unwrap();
            let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
            s.bind_regions(&mut regions).unwrap();
            for turn in 1..=4 {
                let at = turn * DEFAULT_TIMESLICE_NS;
                s.arm_timer(0, 0, at, at, 0, &mut b).unwrap();
            }
            let timer = PeriodicTimer {
                first_deadline_ns: half,
                period_ns: half.try_into().unwrap(),
                slack_ns: slack,
            };
            let handle = s.arm_periodic_timer(0, 0, 0, timer, &mut b).unwrap();
            let mut sequence = 0;
            let edges = if slack == 0 { 1 } else { 2 };
            for wake in 1..=wakes {
                let at = wake as u64 * edges * half;
                assert_eq!(s.compute_next_deadline(0), Ok(Some(at)));
                cpu.sleep_until(at)?;
                s.on_timer_tick(0, cpu.tick(), &mut b, &NoopYield).unwrap();
                // The four one-shots occupy slots 0..4. With zero slack
                // the periodic edge ties a one-shot and loses on slot.
                // With slack its first outstanding edge precedes the tie.
                let first = at - (edges - 1) * half;
                let mut expected = vec![(first, 4, 0, edges)];
                if at.is_multiple_of(DEFAULT_TIMESLICE_NS) {
                    let slot = at / DEFAULT_TIMESLICE_NS - 1;
                    expected.push((at, slot, at, 1));
                }
                expected.sort_unstable();
                for (_, _, key, count) in expected {
                    let p = s.take_timer_packet(0, 0).unwrap().unwrap();
                    sequence += count;
                    assert_eq!(
                        (p.key, p.edge_count, p.seq),
                        (key, count, sequence),
                        "slack={slack} wake={wake}"
                    );
                }
                assert_eq!(s.take_timer_packet(0, 0), Ok(None));
            }
            assert_eq!(sequence, 12);
            assert_eq!(s.compute_next_deadline(0), Ok(Some(9 * half)));
            s.cancel_timer(handle).unwrap();
            assert_eq!(s.compute_next_deadline(0), Ok(None));
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), wakes + 1);
    }
}

// NUC.10: let the scheduler choose when the virtual CPU will run again.
fn check_periodic_wakes_across_wheel_wrap() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::RegionRuntime;
    use fos_nucleus_sched::port::{PortPacket, Signals, TriggerMode};
    use fos_nucleus_sched::timer::{PeriodicTimer, WHEEL_TICK_NS};
    use fos_nucleus_sched::{CpuTopology, Scheduler};

    // Delay the first sample through several expiries. One path deliberately
    // consumes an edge packet behind the observer's back.
    for seed in 0..8_u64 {
        for lose_packet in [false, true] {
            let samples = [254, 269 + seed, 280, 305];
            let trace = fos_lab::cpu::run(1, &[0; 5], |cpu| {
                let mut budget = AllocBudget::unlimited();
                let mut regions = RegionRuntime::new_cost(1, 4096, &mut budget).unwrap();
                let mut sched =
                    Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
                sched.bind_regions(&mut regions).unwrap();
                let mut handles = Vec::new();
                let mut model = Vec::new();
                for (slot, (first, period)) in [(255, 5 + seed), (256, 7), (255, 9)]
                    .into_iter()
                    .enumerate()
                {
                    let key = 10 + slot as u64;
                    let timer = PeriodicTimer {
                        first_deadline_ns: first * WHEEL_TICK_NS,
                        period_ns: (period * WHEEL_TICK_NS).try_into().unwrap(),
                        slack_ns: 0,
                    };
                    handles.push(
                        sched
                            .arm_periodic_timer(0, 0, key, timer, &mut budget)
                            .unwrap(),
                    );
                    // Explicitly enumerate individual edges beyond the last
                    // sample so the model can also predict the next wake.
                    for at in (first..=320).step_by(period as usize) {
                        model.push((at, slot, key));
                    }
                }
                model.sort_unstable();
                let mut seq = 0;
                for (step, tick) in samples.into_iter().enumerate() {
                    cpu.sleep_until(tick * WHEEL_TICK_NS)?;
                    let now = cpu.tick();
                    sched
                        .on_timer_tick(0, now, &mut budget, &NoopYield)
                        .unwrap();
                    let mut expected = Vec::new();
                    while let Some(&(_, slot, key)) = model.first().filter(|e| e.0 <= tick) {
                        let before = model.len();
                        model.retain(|&(at, id, _)| id != slot || at > tick);
                        let edge_count = (before - model.len()) as u64;
                        seq += edge_count;
                        expected.push(PortPacket {
                            key,
                            seq,
                            trigger: TriggerMode::EdgeTriggered,
                            edge_count,
                            observed: Signals::SIGNALLED,
                        });
                    }
                    if step == 1 && lose_packet {
                        sched.take_timer_packet(0, 0).unwrap().unwrap();
                    }
                    let mut observed = Vec::new();
                    while let Some(packet) = sched.take_timer_packet(0, 0).unwrap() {
                        observed.push(packet);
                    }
                    if step == 1 && lose_packet {
                        assert_eq!(observed, expected[1..], "seed={seed} step={step}");
                        assert_ne!(observed, expected);
                    } else {
                        assert_eq!(observed, expected, "seed={seed} step={step}");
                    }
                    if step == 2 {
                        sched.cancel_timer(handles[1]).unwrap();
                        model.retain(|&(_, slot, _)| slot != 1);
                    }
                    assert_eq!(
                        sched.compute_next_deadline(0),
                        Ok(Some(model[0].0 * WHEEL_TICK_NS)),
                        "seed={seed} step={step}"
                    );
                }
                assert_eq!(sched.cancel_region_timers(0), 2);
                assert_eq!(sched.compute_next_deadline(0), Ok(None));
                Ok(())
            })
            .unwrap();
            assert_eq!(trace.len(), 5);
        }
    }
}

// The model derives the expected order directly from the inputs. A missing
// wakeup must fail here, never silently end the lab schedule early.
fn check_idle_timer_wakeups() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::{RegionOp, RegionReply, RegionRuntime};
    use fos_nucleus_sched::port::{PortPacket, Signals, TriggerMode};
    use fos_nucleus_sched::timer::WHEEL_TICK_NS;
    use fos_nucleus_sched::{CpuTopology, DispatchAction, SchedError, Scheduler};

    for seed in 0..8_u64 {
        let trace = fos_lab::cpu::run(1, &[0; 4], |cpu| {
            let mut budget = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(1, 4096, &mut budget).unwrap();
            assert_eq!(
                regions.step(RegionOp::Carve(0, 1), &mut budget),
                Ok(RegionReply::Child(1))
            );
            let mut sched =
                Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
            sched.bind_regions(&mut regions).unwrap();
            let mut model = Vec::new();
            let mut handles = Vec::new();
            for slot in 0..8_u64 {
                let tick = 255 + ((slot ^ seed) % 3);
                let key = 100 + slot;
                let deadline = tick * WHEEL_TICK_NS;
                handles.push(
                    sched
                        .arm_timer(0, 1, key, deadline, 0, &mut budget)
                        .unwrap(),
                );
                model.push((deadline, slot, key));
            }
            let cancelled = handles[seed as usize];
            sched.cancel_timer(cancelled).unwrap();
            let replacement = 256 * WHEEL_TICK_NS;
            sched
                .arm_timer(0, 1, 900, replacement, 0, &mut budget)
                .unwrap();
            assert!(sched.cancel_timer(cancelled).is_err(), "seed={seed}");
            model[seed as usize] = (replacement, seed, 900);
            model.sort_unstable();

            let mut action = sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
            let mut seq = 0;
            for batch in model.chunk_by(|a, b| a.0 == b.0) {
                let DispatchAction::Idle {
                    next_deadline_ns: Some(shot),
                    ..
                } = action
                else {
                    panic!("seed={seed} expected wake {}, got {action:?}", batch[0].0);
                };
                assert_eq!(shot, batch[0].0, "seed={seed}");
                assert_eq!(sched.take_timer_packet(0, 1).unwrap(), None);
                cpu.sleep_until(shot)?;
                let now = cpu.tick();
                if seq == 0 {
                    // Fail the first near-heap promotion at the first wake.
                    // Retry on the very same wheel and virtual CPU.
                    assert_eq!(
                        sched.on_timer_tick(0, now, &mut AllocBudget::fail_on(1), &NoopYield),
                        Err(SchedError::OutOfMemory),
                        "seed={seed}"
                    );
                    assert_eq!(sched.compute_next_deadline(0), Ok(Some(shot)));
                    assert_eq!(sched.regions().unwrap().now(), 0);
                    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
                }
                let tick = sched
                    .on_timer_tick(0, now, &mut budget, &NoopYield)
                    .unwrap();
                assert_eq!(tick.charged_ns, 0);
                action = tick.action;
                for &(deadline, slot, key) in batch {
                    seq += 1;
                    assert_eq!(now, deadline);
                    let expected = PortPacket {
                        key,
                        seq,
                        trigger: TriggerMode::OneShot,
                        edge_count: 1,
                        observed: Signals::SIGNALLED,
                    };
                    assert_eq!(
                        sched.take_timer_packet(0, 1).unwrap(),
                        Some(expected),
                        "seed={seed} now={now} slot={slot}"
                    );
                }
                assert_eq!(sched.take_timer_packet(0, 1).unwrap(), None);
            }
            assert_eq!(seq, 8);
            assert_eq!(
                action,
                DispatchAction::Idle {
                    from: None,
                    next_deadline_ns: None
                }
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            trace.iter().map(|turn| turn.tick).collect::<Vec<_>>(),
            [
                0,
                255 * WHEEL_TICK_NS,
                256 * WHEEL_TICK_NS,
                257 * WHEEL_TICK_NS
            ]
        );
    }
}

// An idle CPU cleans four regions. The floor takes the earliest deadline, and after that the
// highest priority comes first, then the earlier deadline. Drive each completion on the
// virtual clock and vary the arrival order independently.
fn check_finalizer_order() {
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_sched::finalizers::FinalizerWork;
    use fos_nucleus_sched::{CpuTopology, SchedError, Scheduler};

    for seed in 0..4 {
        let trace = fos_lab::cpu::run(1, &[0; 5], |cpu| {
            let mut b = AllocBudget::unlimited();
            let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
            let mut batch = [(1, 2, 2), (2, 2, 1), (3, 4, 3), (4, 3, 0)];
            batch.rotate_left(seed);
            let mut refused = 0;
            for (region, priority, window) in batch {
                let work = FinalizerWork {
                    region,
                    group: None,
                    work_ns: 1,
                    window,
                    pinned: false,
                };
                // The lane makes room for several regions at once.
                let ticket = match s.reserve_finalizer(0, work, &mut AllocBudget::fail_on(1)) {
                    Err(SchedError::OutOfMemory) => {
                        refused += 1;
                        s.reserve_finalizer(0, work, &mut b).unwrap()
                    }
                    got => got.unwrap(),
                };
                s.close_finalizer(ticket, priority).unwrap();
            }
            assert_ne!(refused, 0, "seed={seed}: nothing needed memory");
            for (region, finish) in [(4, 1), (3, 2), (2, 3), (1, 4)] {
                let run = s.next_finalizer(0).unwrap().unwrap();
                assert_eq!(run.region, region, "seed={seed}");
                s.finalizer_ran(0, run, run.run_ns, true, &mut b).unwrap();
                cpu.sleep_until(finish)?;
                assert_eq!(s.cpu(0).unwrap().now_ns, cpu.tick());
            }
            assert_eq!(s.next_finalizer(0), Ok(None));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            trace.iter().map(|t| t.tick).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
    }
}

// CPU 0 parks, CPU 1 fills the inbox, CPU 0 drains, then CPU 1 takes
// the ready thread. Keep the lab's borrow guard local to each turn.
fn check_remote_wake_transfer() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_sched::{
        BudgetMode, CpuTopology, DispatchAction, ExhaustionPolicy, LaneKind, SchedError, Scheduler,
        SchedulerOracle, ThreadSpec,
    };
    use std::sync::Mutex;

    // The last two turns retry a refused yield on CPU 1 after CPU 0
    // has checked the incumbent and tried to find work of its own.
    let schedule = [0, 1, 2, 0, 1, 0, 1, 0];
    for direct in [false, true] {
        let mut budget = AllocBudget::unlimited();
        let mut cpus = [
            CpuTopology::uniform(0, 0, 0),
            CpuTopology::uniform(1, 0, 0),
            CpuTopology::uniform(2, 0, 0),
        ];
        cpus[0].capacity = 512;
        cpus[1].capacity = 1536;
        cpus[2].leased_to = Some(2);
        let mut sched = Scheduler::try_new(&cpus, 2, &mut budget).unwrap();
        sched.add_group(1, 100, Some(1), &mut budget).unwrap();
        sched.add_group(2, 100, None, &mut budget).unwrap();
        sched
            .spawn_thread(
                ThreadSpec {
                    id: 7,
                    home_region: 1,
                    group: 1,
                    base_priority: 4,
                    budget_ceiling: 7,
                    lane: LaneKind::Ready,
                    deadline_ns: None,
                    cancel_severity: 0,
                    initial_cpu: 0,
                    home_node: 0,
                    pinned: false,
                    budget: BudgetMode::Own {
                        remaining_ns: 1001,
                        exhaustion: ExhaustionPolicy::Throttle,
                    },
                },
                &mut budget,
                &NoopYield,
            )
            .unwrap();
        let state = Mutex::new(sched);
        let turns = fos_lab::cpu::run(3, &schedule, |cpu| {
            let mut budget = AllocBudget::unlimited();
            if cpu.id() == 2 {
                // The wake is published, but CPU 0 has not drained it.
                // Even an exact slot generation cannot change the lease.
                let mut s = state.lock().unwrap();
                let pending = s.thread(7).unwrap().clone();
                assert_eq!(
                    s.direct_dispatch_slot(2, 7, 0, 4, &mut budget, &NoopYield),
                    Err(SchedError::WrongState)
                );
                assert_eq!(s.thread(7).unwrap(), &pending);
                assert_eq!(s.cpu(2).unwrap().current, None);
                SchedulerOracle::verify(&s).unwrap();
                return Ok(());
            }
            if cpu.id() == 0 {
                {
                    let mut s = state.lock().unwrap();
                    s.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
                    // Half a nominal unit follows the thread through the
                    // blocked wake, remote handoff and refused local yield.
                    assert_eq!(s.compute_next_deadline(0), Ok(Some(2002)));
                    let half = s.on_timer_tick(0, 1, &mut budget, &NoopYield).unwrap();
                    assert_eq!(half.charged_ns, 0);
                    assert_eq!(
                        s.block_current(0, false, &mut budget, &NoopYield),
                        Ok((7, None))
                    );
                }
                cpu.yield_now()?;
                {
                    let mut s = state.lock().unwrap();
                    assert_eq!(
                        s.drain_inbox(0, &mut AllocBudget::fail_on(1), &NoopYield),
                        Err(SchedError::OutOfMemory)
                    );
                    assert_eq!(s.drain_inbox(0, &mut budget, &NoopYield), Ok(1));
                    assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[7]);
                    SchedulerOracle::verify(&s).unwrap();
                }
                cpu.yield_now()?;
                for generation in [5, 8] {
                    if generation == 8 {
                        cpu.yield_now()?;
                    }
                    let mut s = state.lock().unwrap();
                    assert!(matches!(
                        s.dispatch_cpu(0, &mut budget, &NoopYield),
                        Ok(DispatchAction::Idle { .. })
                    ));
                    assert_eq!(s.cpu(1).unwrap().current, Some(7));
                    assert_eq!(s.compute_next_deadline(1), Ok(Some(667)));
                    let slot = s.group(1).unwrap().slots.slots.as_slice()[0];
                    assert_eq!((slot.generation, slot.occupant), (generation, Some(7)));
                    SchedulerOracle::verify(&s).unwrap();
                }
            } else {
                {
                    let mut s = state.lock().unwrap();
                    for generation in [2, 3] {
                        assert_eq!(s.wake_remote(7, &NoopYield), Ok((0, true, generation)));
                    }
                    assert_eq!(s.wake_remote(7, &NoopYield), Err(SchedError::InboxFull));
                }
                cpu.yield_now()?;
                let mut s = state.lock().unwrap();
                let transfer = |s: &mut Scheduler, budget: &mut AllocBudget| {
                    if direct {
                        // Initial generation 1, acquisition 2, release 3, acknowledgement 4.
                        s.direct_dispatch_slot(1, 7, 0, 4, budget, &NoopYield)
                    } else {
                        s.dispatch_cpu(1, budget, &NoopYield)
                    }
                };
                assert_eq!(
                    transfer(&mut s, &mut AllocBudget::fail_on(2)),
                    Err(SchedError::OutOfMemory)
                );
                assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[7]);
                SchedulerOracle::verify(&s).unwrap();
                assert!(matches!(
                    transfer(&mut s, &mut budget),
                    Ok(DispatchAction::Switch { to: 7, .. })
                ));
                let slot = s.group(1).unwrap().slots.slots.as_slice()[0];
                assert_eq!((slot.generation, slot.occupant), (5, Some(7)));
                // CPU 1 has never enqueued a thread. Refuse the first
                // queue growth after acquiring the local lock.
                assert_eq!(
                    s.yield_current(1, 7, &mut AllocBudget::fail_on(2), &NoopYield),
                    Err(SchedError::OutOfMemory)
                );
                drop(s);
                cpu.yield_now()?;
                let mut s = state.lock().unwrap();
                assert!(matches!(
                    s.yield_current(1, 7, &mut budget, &NoopYield),
                    Ok(DispatchAction::Switch {
                        from: Some(7),
                        to: 7,
                        ..
                    })
                ));
                // 1/2 + 666 * 3/2 = 999 1/2. One more ns spends exactly
                // the remaining 1 1/2 units, independent of tick partition.
                if direct {
                    let partial = s.on_timer_tick(1, 666, &mut budget, &NoopYield).unwrap();
                    assert_eq!(partial.charged_ns, 999);
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(turns.iter().map(|t| t.cpu).collect::<Vec<_>>(), schedule);
        let mut s = state.into_inner().unwrap();
        let last = s.on_timer_tick(1, 667, &mut budget, &NoopYield).unwrap();
        assert_eq!(last.charged_ns, if direct { 2 } else { 1001 });
        assert!(matches!(
            last.action,
            DispatchAction::Idle { from: Some(7), .. }
        ));
        assert_eq!(s.thread(7).unwrap().total_runtime_ns, 1001);
        assert_eq!(s.cpu(1).unwrap().total_dispatched_ns, 667);
        SchedulerOracle::verify(&s).unwrap();
    }
}

// At the same sample the child loses its grant and the parent is owed a
// packet. Try each placement with no spare allocations, then a late sample
// whose cancelled generation alone would exhaust the port sequence.
fn check_cutoff_funding() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::{Budget, CancelKind, RegionOp, RegionReply, RegionRuntime};
    use fos_nucleus_sched::timer::{PeriodicTimer, WHEEL_TICK_NS};
    use fos_nucleus_sched::{CpuTopology, Scheduler};

    for at in [
        3,
        8 * WHEEL_TICK_NS,
        (1 << 32) * WHEEL_TICK_NS,
        u64::MAX - 1,
    ] {
        let trace = fos_lab::cpu::run(1, &[0; 3], |cpu| {
            let mut b = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(3, 4096, &mut b).unwrap();
            let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
            s.bind_regions(&mut regions).unwrap();
            let grant = Budget {
                deadline: at,
                ..Budget::cost(1)
            };
            assert_eq!(
                s.region_step(RegionOp::CarveBudget(0, grant), &mut b),
                Ok(RegionReply::Child(1))
            );
            // Warm the delivery buffer and leave a child packet unread.
            s.arm_timer(0, 1, 7, 1, 0, &mut b).unwrap();
            cpu.sleep_until(1)?;
            s.on_timer_tick(0, cpu.tick(), &mut b, &NoopYield).unwrap();
            let timer = PeriodicTimer {
                first_deadline_ns: if at == u64::MAX - 1 { 0 } else { at },
                period_ns: 1.try_into().unwrap(),
                slack_ns: 0,
            };
            for key in 0..8 {
                s.arm_periodic_timer(0, 1, key, timer, &mut b).unwrap();
            }
            s.arm_timer(0, 0, 7, at, 0, &mut b).unwrap();
            cpu.sleep_until(at)?;
            let mut fixed = AllocBudget::fail_on(1);
            let shot = s.on_timer_tick(0, cpu.tick(), &mut fixed, &NoopYield);
            assert!(shot.is_ok(), "cutoff {at} failed: {shot:?}");
            assert_eq!(fixed.allocations, 0);
            let tree = s.regions().unwrap();
            assert_eq!(tree.now(), at);
            assert_eq!(
                tree.core.account(1).unwrap().first_cancel,
                Some(CancelKind::Deadline)
            );
            assert_eq!(s.cancel_region_timers(1), 0);
            let packet = s.take_timer_packet(0, 0).unwrap().unwrap();
            assert_eq!((packet.key, packet.seq, packet.edge_count), (7, 2, 1));
            assert_eq!(s.take_timer_packet(0, 0), Ok(None));
            assert_eq!(s.compute_next_deadline(0), Ok(None));
            Ok(())
        })
        .unwrap();
        assert_eq!(trace.len(), 3);
    }
}

// Use the real NUC.02 tree and deadline sampler. Leave a descendant's
// packet unread and another of its timers armed across parent cancellation.
fn check_region_timer_retirement() {
    use fos_frame_sync::{AllocBudget, NoopYield};
    use fos_nucleus_region::{
        Budget, CancelKind, RegionError, RegionOp, RegionReply, RegionRuntime,
    };
    use fos_nucleus_sched::{CpuTopology, DispatchAction, SchedError, Scheduler};

    for explicit in [false, true] {
        let trace = fos_lab::cpu::run(1, &[0; 4], |cpu| {
            let mut budget = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(6, 4096, &mut budget).unwrap();
            let mut sched =
                Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
            sched.bind_regions(&mut regions).unwrap();
            let grant = Budget {
                deadline: 20,
                ..Budget::cost(3)
            };
            for (op, child) in [
                (RegionOp::CarveBudget(0, grant), 1),
                (RegionOp::Carve(1, 2), 2),
                (RegionOp::Carve(0, 3), 3),
            ] {
                assert_eq!(
                    sched.region_step(op, &mut budget),
                    Ok(RegionReply::Child(child))
                );
            }
            for (region, deadline) in [(2, 10), (3, 10), (1, 40), (2, 50), (3, 30)] {
                sched
                    .arm_timer(0, region, 7, deadline, 0, &mut budget)
                    .unwrap();
            }
            for expected in [10, 20, 30] {
                let DispatchAction::Idle {
                    next_deadline_ns: Some(shot),
                    ..
                } = sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap()
                else {
                    panic!("missing wake at {expected}, explicit={explicit}");
                };
                assert_eq!(shot, expected);
                cpu.sleep_until(shot)?;
                assert_eq!(cpu.tick(), expected);
                if explicit && expected == 20 {
                    // The request linearizes just before sampling the cutoff.
                    sched.region_step(RegionOp::Cancel(1), &mut budget).unwrap();
                }
                sched
                    .on_timer_tick(0, expected, &mut budget, &NoopYield)
                    .unwrap();
                if expected == 20 {
                    // Under Plan §7.7 severity ordering, Deadline (severity 1) strengthens earlier
                    // User (severity 0) on region 1, while ParentCancelled (severity 4) on child 2
                    // outranks Deadline (severity 1).
                    for (id, cause) in [(2, CancelKind::ParentCancelled), (1, CancelKind::Deadline)]
                    {
                        let tree = sched.regions().unwrap();
                        let expected_cause = if explicit {
                            cause
                        } else {
                            CancelKind::Deadline
                        };
                        assert_eq!(
                            tree.core.account(id).unwrap().first_cancel,
                            Some(expected_cause)
                        );
                        assert_eq!(sched.cancel_region_timers(id), 0);
                        for op in [
                            RegionOp::Drain(id),
                            RegionOp::Finalize(id),
                            RegionOp::Close(id),
                        ] {
                            assert_eq!(sched.region_step(op, &mut budget), Ok(RegionReply::Done));
                        }
                        assert_eq!(
                            sched.arm_timer(0, id, 7, 21, 0, &mut budget),
                            Err(SchedError::Region(RegionError::Closing))
                        );
                    }
                    assert_eq!(sched.regions().unwrap().closed_events().len(), 2);
                } else {
                    let packet = sched.take_timer_packet(0, 3).unwrap().unwrap();
                    assert_eq!(
                        (packet.key, packet.seq),
                        (7, if expected == 10 { 2 } else { 3 })
                    );
                }
                assert_eq!(sched.take_timer_packet(0, 3), Ok(None));
                sched.regions().unwrap().verify_invariants().unwrap();
            }
            assert_eq!(sched.compute_next_deadline(0), Ok(None));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            trace.iter().map(|turn| turn.tick).collect::<Vec<_>>(),
            [0, 10, 20, 30]
        );
    }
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
    use fos_boot::memory_map::{BootRam, Exit, exit_with_map, free_frames_into};
    use fos_frame_mm::BootFrames;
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
            (7, 262143, 2, 8),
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
        let pool = Box::new(BootFrames::empty());
        free_frames_into(
            &pool,
            map,
            stride,
            BootRam::ArmVirt,
            core::slice::from_ref(&loader),
        )
        .unwrap();
        let expected: BTreeSet<_> = [0, 1, 2, 64, 65, 131071, 131072, 262143]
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
        assert_eq!(pool.census_twice(), Ok(expected.len()));
        let scratch = Box::new(BootFrames::empty());
        let mut overlap = rows;
        overlap[1].1 = 2;
        let len = encode(&mut bytes, 48, &overlap);
        assert!(free_frames_into(&scratch, &bytes[..len], 48, BootRam::ArmVirt, &[]).is_err());
        let mut reclaimed = rows;
        reclaimed[1].0 = 7;
        let len = encode(&mut bytes, 48, &reclaimed);
        assert_eq!(
            free_frames_into(&scratch, &bytes[..len], 48, BootRam::ArmVirt, &[loader]).err(),
            Some("live_boot_memory")
        );
        // A reserved gap splits 64 free pages into two unusable halves.
        let len = encode(
            &mut bytes,
            48,
            &[(7, 0, 32, 8), (2, 32, 1, 8), (7, 33, 32, 8)],
        );
        free_frames_into(&scratch, &bytes[..len], 48, BootRam::ArmVirt, &[]).unwrap();
        assert!(!scratch.prepare_heap(|_, _| true));
        assert_eq!(scratch.available(), 64);

        // Reserve [5, 69) across two bitmap words and leave the final three
        // pages available. Neither an unmapped span nor an unaudited pool
        // can reach the allocator.
        let len = encode(&mut bytes, 48, &[(2, 0, 5, 8), (7, 5, 67, 8)]);
        let start = base + 5 * page;
        for leak in [false, true] {
            free_frames_into(&scratch, &bytes[..len], 48, BootRam::ArmVirt, &[]).unwrap();
            let pool = &scratch;
            assert!(!pool.prepare_heap(|addr, _| addr != start));
            assert!(pool.prepare_heap(|addr, n| addr != start || n == 64 * page));
            assert_eq!(
                pool.with_heap::<()>(|_, _| panic!()),
                Err("reason=heap_busy")
            );
            assert_eq!(pool.census_twice(), Ok(67));
            let held = pool.allocate().unwrap();
            assert_eq!(
                pool.with_heap::<()>(|_, _| panic!()),
                Err("reason=heap_busy")
            );
            drop(held);
            let result = pool.with_heap(|addr, free| {
                assert_eq!((addr, free, pool.available()), (start, 3, 3));
                assert_eq!(pool.allocate().unwrap().address(), base + 69 * page);
                if leak {
                    use fos_boot::nucleus::{BootHeap, HeapBudget};
                    let mut heap = BootHeap::disabled();
                    heap.start(addr as usize, HeapBudget::unlimited())?;
                    assert!(heap.allocate(core::alloc::Layout::new::<usize>()).is_some());
                    heap.finish()?;
                } else {
                    exercise_boot_heap(addr as usize);
                }
                Ok(())
            });
            if leak {
                assert_eq!(result, Err("reason=heap_leak"));
                assert_eq!(pool.available(), 3);
                assert_eq!(pool.census_twice(), Err("outstanding_boot_frame"));
            } else {
                assert_eq!(result, Ok(()));
                assert_eq!(pool.available(), 67);
                assert_eq!(
                    pool.with_heap::<()>(|_, _| panic!()),
                    Err("reason=heap_unplanned")
                );
                assert_eq!(pool.census_twice(), Ok(67));
            }
        }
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

    // 3. FUZ-2: Minimizing a routable TruncatedHeader seed must keep its 8-byte magic prefix
    // so `route_target` still routes the minimized seed to the original parser.
    let mut trunc_boot = raw_boot[..12].to_vec();
    trunc_boot.extend_from_slice(&[0xaa; 4]);
    assert_eq!(route_target(&trunc_boot), Some(TargetKind::BootInfo));
    let min_trunc =
        minimize_failure(TargetKind::BootInfo, &trunc_boot).expect("truncated seed minimizes");
    assert_eq!(min_trunc.classification.error_code, "TruncatedHeader");
    assert_eq!(min_trunc.minimized_len, 8);
    assert_eq!(
        route_target(&min_trunc.minimized_bytes),
        Some(TargetKind::BootInfo)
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

    // 6. FUZ-1: Fatal timer/scheduler/region errors must never alias to modeled refusals.
    assert_eq!(
        fos_fuzz::nuc10::to_ref_timer_err(fos_nucleus_sched::timer::TimerError::OutOfMemory),
        None
    );
    assert_eq!(
        fos_fuzz::nuc10::to_ref_timer_err(
            fos_nucleus_sched::timer::TimerError::InvariantViolation("boom")
        ),
        None
    );
    assert_eq!(
        fos_fuzz::nuc10::to_ref_sched_err(fos_nucleus_sched::SchedError::OutOfMemory),
        None
    );
    assert_eq!(
        fos_fuzz::nuc10::to_ref_sched_err(fos_nucleus_sched::SchedError::WrongState),
        None
    );
    assert_eq!(
        fos_fuzz::nuc10::to_ref_sched_err(fos_nucleus_sched::SchedError::Region(
            fos_nucleus_region::RegionError::LockOrderViolation
        )),
        None
    );
}
