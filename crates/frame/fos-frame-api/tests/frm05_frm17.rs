//! `FRM.05` (`fos-zyju8`: `fos-b8s5`, `fos-5oti`, `fos-lpmw`, `fos-0pmt`, `fos-okdo`,
//! `fos-hmyw`) and `FRM.17` (`fos-2b2f`) unit & negative-control test suite.
//!
//! Pure safe Rust over `fos_frame_api::{mmu, seam}` covering both `4 KiB` and `16 KiB`
//! granules, generation-bound retirement tokens, x86_64 PCID LRU rollover, Arm ASID
//! pinning/rollover/BBM, parked/offline CPU wake retirement, separate `sync_icache_for_exec`,
//! huge-page BBM splits with parked readers on subpage 500, and the Simulated Frame seam
//! conformance vectors with unchanged-ownership hand trace.

use fos_frame_api::Provenance;
use fos_frame_api::mmu::{
    AsidSpace, CpuLifecycle, Granule, KERNEL_ONLY_ROOT, MappingFrameKind, MmuError, PROBE_NEW,
    PROBE_OLD, PageTable, PcidSpace, Perm, ProbeCpu, ProbeGate, ProbeOwner, ProbePage, ProbeReport,
    RootId, ShootdownDomain, SplitOutcome, SubpageRead, TaskLoss, TaskReport, TaskTurn,
    USER_VA_LIMIT_48,
};
use fos_frame_api::seam::{
    BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RO_EXEC_16K,
    DIGEST_LEAF_RW_NX_4K, DivergenceReason, FrameSeamBackend, SEAM_VECTORS, SeamOutcome,
    SeamRefusal, SeamVector, SeededDefect, SimulatedFrameBackend, UnsupportedVector,
    compare_backends, expected_common_outcome,
};
use fos_frame_api::space::{
    ENTRIES, Machine, Over, PageNumber, Sealed, Space, Spaces, Words, read_bytes, write_bytes,
};
use fos_frame_api::trap::CallReport;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

/// A huge page and a small one never share an address or a frame, whichever
/// came first and also while the first is being broken.
#[test]
fn fos_zyju8_a_mapping_inside_or_around_another_is_refused() {
    for granule in [Granule::Page4K, Granule::Page16K] {
        let (page, block) = (granule.page_bytes(), granule.huge_bytes());
        let (va, pa) = (4 * block, 64 * block);
        let map = |pt: &mut PageTable, va, pa, huge| {
            let before = pt.census();
            let mapped = pt.map_new(va, pa, Perm::Read, MappingFrameKind::UserAnon, huge);
            assert_eq!(mapped.is_err(), pt.census() == before, "{va:#x} {pa:#x}");
            mapped.map(|_| ())
        };
        let taken = Err(MmuError::BreakBeforeMakeRequired);
        let owned = Err(MmuError::FrameAlreadyMapped);
        for at in [0, page, block / 2, block - page] {
            // A small page in a huge one, then a huge one around a small one.
            for (first, second) in [(true, false), (false, true)] {
                let offset = |huge: bool| if huge { 0 } else { at };
                let (old, new) = (offset(first), offset(second));
                let mut pt = PageTable::new(RootId(7), granule).unwrap();
                map(&mut pt, va + old, pa + old, first).unwrap();
                let far = 8 * block;
                assert_eq!(map(&mut pt, va + new, pa + far + new, second), taken);
                assert_eq!(map(&mut pt, va + far + new, pa + new, second), owned);

                let token = pt.break_entry(va + old).unwrap();
                assert_eq!(map(&mut pt, va + new, pa + far + new, second), taken);
                assert_eq!(map(&mut pt, va + far + new, pa + new, second), owned);
                pt.retire_token(&token, 0).unwrap();
                map(&mut pt, va + new, pa + new, second).unwrap();
            }
        }

        // What only touches is free, up to the last address and the last frame.
        let mut pt = PageTable::new(RootId(7), granule).unwrap();
        let (last_va, last_pa) = (USER_VA_LIMIT_48 - block, 0_u64.wrapping_sub(block));
        for (va, pa, huge) in [
            (va, pa, true),
            (va - page, pa - page, false),
            (va + block, pa + block, false),
            (last_va, last_pa, true),
            (last_va - page, last_pa - page, false),
            (0, 0, true),
        ] {
            map(&mut pt, va, pa, huge).unwrap();
        }
        assert_eq!(map(&mut pt, last_va + page, 2 * block, false), taken);
        assert_eq!(map(&mut pt, 2 * block, last_pa + page, false), owned);
    }
}

#[test]
fn fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k() {
    assert_eq!(
        PageTable::new(KERNEL_ONLY_ROOT, Granule::Page4K).err(),
        Some(MmuError::KernelRootReserved)
    );

    for granule in [Granule::Page4K, Granule::Page16K] {
        let mut pt = PageTable::new(RootId(7), granule).expect("user root");
        let page = granule.page_bytes();
        let va0 = 0x0010_0000;
        let pa0 = 0x4010_0000;
        let pa1 = pa0 + page;

        // Invalid transitions must fail closed and leave OwnershipCensus untouched.
        let initial = pt.census();
        assert_eq!(initial.mapped_frames, 0);
        assert_eq!(initial.quarantined_frames, 0);

        assert_eq!(
            pt.map_new(
                USER_VA_LIMIT_48,
                pa0,
                Perm::Read,
                MappingFrameKind::UserAnon,
                false
            ),
            Err(MmuError::NonCanonicalOrKernelVa)
        );
        assert_eq!(
            pt.map_new(va0 + 1, pa0, Perm::Read, MappingFrameKind::UserAnon, false),
            Err(MmuError::MisalignedAddress)
        );
        assert_eq!(
            pt.map_new(va0, pa0 + 7, Perm::Read, MappingFrameKind::UserAnon, false),
            Err(MmuError::MisalignedAddress)
        );
        assert_eq!(
            pt.map_new(va0, pa0, Perm::None, MappingFrameKind::UserAnon, false),
            Err(MmuError::EmptyPermission)
        );
        assert_eq!(
            pt.map_new(
                va0,
                pa0,
                Perm::ReadWrite,
                MappingFrameKind::PageTable,
                false
            ),
            Err(MmuError::ForbiddenFrameKind)
        );
        assert_eq!(
            pt.map_new(va0, pa0, Perm::Read, MappingFrameKind::KernelPrivate, false),
            Err(MmuError::ForbiddenFrameKind)
        );
        assert_eq!(
            pt.map_new(
                va0,
                pa0,
                Perm::ReadExec,
                MappingFrameKind::UserDevice,
                false
            ),
            Err(MmuError::DeviceCannotExecute)
        );
        assert_eq!(pt.census(), initial);

        // Install valid mapping gen 1.
        let e1 = pt
            .map_new(va0, pa0, Perm::ReadWrite, MappingFrameKind::UserAnon, false)
            .expect("valid mapping g1");
        assert_eq!(e1.mapping_gen(), 1);
        assert_eq!(e1.granule(), granule);
        assert!(e1.perm().is_writable() && !e1.perm().is_executable());
        assert_eq!(pt.lookup(va0), Some(e1));

        // Direct overwrite without Break-Before-Make fails with unchanged ownership.
        let before_overwrite = pt.census();
        assert_eq!(
            pt.map_new(va0, pa1, Perm::Read, MappingFrameKind::UserAnon, false),
            Err(MmuError::BreakBeforeMakeRequired)
        );
        assert_eq!(
            pt.map_new(
                va0 + page,
                pa0,
                Perm::Read,
                MappingFrameKind::UserAnon,
                false
            ),
            Err(MmuError::FrameAlreadyMapped)
        );
        assert_eq!(pt.census(), before_overwrite);

        // Break g1 -> quarantined frame cannot be reused until shootdown ACKs complete.
        let tok_g1 = pt.break_entry(va0).expect("break g1");
        assert_eq!(tok_g1.mapping_gen(), 1);
        assert_eq!(pt.lookup(va0), None);
        assert_eq!(pt.census().mapped_frames, 0);
        assert_eq!(pt.census().quarantined_frames, 1);

        // Premature retirement with unacked remote CPU mask fails closed.
        let early = pt.retire_token(&tok_g1, 0b10);
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            let (pending, observed) = match &early {
                Err(MmuError::PendingRemoteAcks { remaining_mask }) => (*remaining_mask, "pending"),
                _ => (0, "other"),
            };
            println!("row=g1-observation {run} retire-early-{page} 1 {pending} {observed}");
        }
        assert_eq!(
            early,
            Err(MmuError::PendingRemoteAcks {
                remaining_mask: 0b10
            })
        );
        assert_eq!(pt.census().quarantined_frames, 1);

        // Complete retirement of g1.
        let after = pt.retire_token(&tok_g1, 0);
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            println!(
                "row=g1-observation {run} retire-acked-{page} 1 {} reclaimed-{}",
                pt.census().quarantined_frames,
                after == Ok(pa0),
            );
        }
        assert_eq!(after, Ok(pa0));
        assert_eq!(pt.census().quarantined_frames, 0);

        // Reusing tok_g1 on an empty slot fails closed.
        assert_eq!(
            pt.retire_token(&tok_g1, 0),
            Err(MmuError::StaleRetirementToken {
                expected_gen: 0,
                provided_gen: 1,
            })
        );

        // Install g2 and break g2; attempting to retire g2 with tok_g1 MUST fail closed (fos-b8s5).
        let e2 = pt
            .map_new(
                va0,
                pa1,
                Perm::ReadExec,
                MappingFrameKind::UserSealed,
                false,
            )
            .expect("valid mapping g2");
        assert_eq!(e2.mapping_gen(), 2);
        let tok_g2 = pt.break_entry(va0).expect("break g2");
        let before_stale = pt.census();
        assert_eq!(
            pt.retire_token(&tok_g1, 0),
            Err(MmuError::StaleRetirementToken {
                expected_gen: 2,
                provided_gen: 1,
            })
        );
        assert_eq!(pt.census(), before_stale);

        // Foreign root token is refused fail-closed.
        let mut foreign = PageTable::new(RootId(9), granule).expect("foreign root");
        assert_eq!(
            foreign.retire_token(&tok_g2, 0),
            Err(MmuError::ForeignRetirementToken)
        );

        // Correct tok_g2 retires cleanly.
        assert_eq!(pt.retire_token(&tok_g2, 0), Ok(pa1));
        assert_eq!(pt.census().quarantined_frames, 0);
    }
}

#[test]
fn fos_5oti_x86_pcid_ownership_lru_rollover_and_sentinel_guard() {
    assert_eq!(PcidSpace::validate_user_non_global(false), Ok(()));
    assert_eq!(
        PcidSpace::validate_user_non_global(true),
        Err(MmuError::GlobalBitForbidden)
    );

    // Normal mode: 2 user PCIDs (1 and 2) on CPU 0; PCID 0 reserved for kernel-only root.
    let mut pcids = PcidSpace::new(2, 2).expect("pcid space");
    assert_eq!(pcids.active_pcid(0), Ok(0));
    let k = pcids
        .switch_root(0, KERNEL_ONLY_ROOT, 0, false)
        .expect("kernel root");
    assert_eq!(k.pcid, 0);

    let r1 = pcids.switch_root(0, RootId(1), 1, false).expect("root 1");
    assert_eq!(r1.pcid, 1);
    pcids
        .cache_sentinel(0, 0x0010_0000, 0x5E11_1111)
        .expect("cache r1 sentinel");

    let r2 = pcids.switch_root(0, RootId(2), 1, false).expect("root 2");
    assert_eq!(r2.pcid, 2);
    pcids
        .cache_sentinel(0, 0x0010_0000, 0x5E22_2222)
        .expect("cache r2 sentinel");

    // Switching to RootId(3) forces LRU eviction of RootId(1)'s PCID 1 with mandatory flush.
    let r3 = pcids.switch_root(0, RootId(3), 1, false).expect("root 3");
    assert_eq!(r3.pcid, 1);
    assert!(r3.recycled_and_flushed);
    assert_eq!(r3.evicted_root, Some(RootId(1)));
    assert_eq!(pcids.flushes, 1);
    assert_eq!(
        pcids.probe_sentinel(0, 0x0010_0000, RootId(3), 0x5E33_3333),
        Ok(0x5E33_3333)
    );

    // Negative control (fos-5oti): recycle PCID 1 while prior owner's sentinel remains cached!
    let mut buggy = PcidSpace::new(2, 2).expect("buggy pcid space");
    buggy.switch_root(0, RootId(1), 1, false).unwrap();
    buggy
        .cache_sentinel(0, 0x0010_0000, 0xCAFE_BEEF)
        .expect("cache sentinel");
    buggy.switch_root(0, RootId(2), 1, false).unwrap();
    let rec = buggy
        .switch_root(0, RootId(3), 1, true)
        .expect("buggy recycle");
    assert_eq!(rec.pcid, 1);
    assert!(!rec.recycled_and_flushed);
    assert_eq!(
        buggy.probe_sentinel(0, 0x0010_0000, RootId(3), 0x3333),
        Err(MmuError::StaleTlbSentinel {
            cpu: 0,
            pcid: 1,
            leaked_root: RootId(1),
            expected_root: RootId(3),
            leaked_sentinel: 0xCAFE_BEEF,
        })
    );
}

#[test]
fn fos_lpmw_arm_asid_rollover_pinning_bbm_and_secret_guard() {
    assert_eq!(
        AsidSpace::validate_bbm_transition(true, false, false),
        Err(MmuError::BreakBeforeMakeRequired)
    );
    assert_eq!(
        AsidSpace::validate_bbm_transition(true, true, false),
        Err(MmuError::BreakBeforeMakeRequired)
    );
    assert_eq!(AsidSpace::validate_bbm_transition(true, true, true), Ok(()));
    assert_eq!(
        AsidSpace::validate_bbm_transition(false, false, false),
        Ok(())
    );

    // 2 CPUs, max_asid = 3 (ASIDs 1..=3). Pin RootId(10) on CPU 1 while CPU 0 exhausts ASIDs.
    let mut asids = AsidSpace::new(2, 3).expect("asid space");
    let c1 = asids
        .switch_root(1, RootId(10), false)
        .expect("cpu1 root10");
    assert_eq!(c1.asid, 1);

    let c0_a = asids
        .switch_root(0, RootId(20), false)
        .expect("cpu0 root20");
    assert_eq!(c0_a.asid, 2);
    asids
        .cache_secret(0, 0x0020_0000, 0x5EC2_0020)
        .expect("warm secret");

    let c0_b = asids
        .switch_root(0, RootId(30), false)
        .expect("cpu0 root30");
    assert_eq!(c0_b.asid, 3);

    // Exhausting ASIDs triggers rollover: global flush + CPU 1's RootId(10) pinned at ASID 1,
    // CPU 0's RootId(40) gets ASID 2 with ZERO stale secret from RootId(20).
    let c0_c = asids.switch_root(0, RootId(40), false).expect("rollover");
    assert!(c0_c.rollover_occurred);
    assert_eq!(c0_c.asid_gen, 2);
    assert_eq!(c0_c.pinned_active_cpus, 1);
    assert_eq!(asids.active_asid(1), Ok(1));
    assert_eq!(c0_c.asid, 2);
    assert_eq!(asids.rollovers, 1);
    assert_eq!(asids.global_flushes, 1);
    assert_eq!(
        asids.probe_secret(0, 0x0020_0000, RootId(40), 0x4040),
        Ok(0x4040)
    );

    // Negative control (fos-lpmw): omit rollover flush -> warm secret from RootId(20) leaks!
    let mut buggy = AsidSpace::new(2, 3).expect("buggy asid space");
    buggy.switch_root(1, RootId(10), false).unwrap();
    buggy.switch_root(0, RootId(20), false).unwrap();
    buggy.cache_secret(0, 0x0020_0000, 0x5EC2_0020).unwrap();
    buggy.switch_root(0, RootId(30), false).unwrap();
    let leak_switch = buggy.switch_root(0, RootId(40), true).unwrap();
    assert!(leak_switch.rollover_occurred);
    assert_eq!(leak_switch.asid, 2);
    assert_eq!(
        buggy.probe_secret(0, 0x0020_0000, RootId(40), 0x4040),
        Err(MmuError::CrossRootAsidLeak {
            cpu: 0,
            asid: 2,
            leaked_root: RootId(20),
            expected_root: RootId(40),
        })
    );
}

#[test]
fn fos_0pmt_parked_and_offline_cpu_retirement_on_wake() {
    let mut dom = ShootdownDomain::new(3, RootId(5), 0x0010_0000, 0x0020_0000).expect("domain");
    assert_eq!(dom.access_data(0, 0x0010_0000), Ok(0xAA));
    assert_eq!(dom.access_data(1, 0x0010_0000), Ok(0xAA));

    // Park CPU 1 onto safe KERNEL_ONLY_ROOT and take CPU 2 offline before invalidation.
    dom.park_cpu(1).expect("park cpu 1");
    assert_eq!(
        dom.cpu_state(1),
        Ok(CpuLifecycle::ParkedIdle {
            safe_root_installed: true,
            barrier_done: true,
            last_root: RootId(5),
            last_gen: 1,
        })
    );
    dom.offline_cpu(2).expect("offline cpu 2");

    // Invalidate data_va: only active CPU 0 needs an immediate IPI/shootdown ACK.
    let mask = dom.invalidate_data(0xBB).expect("invalidate");
    assert_eq!(mask, 0b001);
    dom.ack_data_shootdown(0).expect("ack cpu 0");
    assert_eq!(dom.pending_shootdown_mask(), 0);
    assert_eq!(dom.access_data(0, 0x0010_0000), Ok(0xBB));

    // Parked CPU 1 wakes cleanly -> entry barrier detects stale gen 1 < 2 and flushes.
    assert_eq!(dom.wake_cpu(1, false), Ok(true));
    assert_eq!(dom.wake_flushes, 1);
    assert_eq!(dom.access_data(1, 0x0010_0000), Ok(0xBB));

    // Rejoining offline CPU 2 also flushes before use.
    assert_eq!(dom.wake_cpu(2, false), Ok(true));
    assert_eq!(dom.access_data(2, 0x0010_0000), Ok(0xBB));

    // Negative control (fos-0pmt): park CPU 1, invalidate, wake WITHOUT flush -> stale access caught!
    dom.park_cpu(1).unwrap();
    let mask2 = dom.invalidate_data(0xCC).unwrap();
    assert_eq!(mask2, 0b101);
    dom.ack_data_shootdown(0).unwrap();
    dom.ack_data_shootdown(2).unwrap();
    assert_eq!(dom.wake_cpu(1, true), Ok(false));
    assert_eq!(
        dom.access_data(1, 0x0010_0000),
        Err(MmuError::StaleTranslationOnWake {
            cpu: 1,
            cached_gen: 2,
            live_gen: 3,
        })
    );
}

#[test]
fn fos_okdo_separate_icache_publication_across_cores() {
    let mut dom = ShootdownDomain::new(2, RootId(5), 0x0010_0000, 0x0020_0000).expect("domain");

    // Core 0 writes code under a writable alias.
    let gen1 = dom
        .write_code_on_cpu(0, 0x0020_0000, 0xD503_201F)
        .expect("write code");
    assert_eq!(gen1, 1);

    // Fetching while writable alias is still live fails closed.
    assert_eq!(
        dom.fetch_instruction(1, 0x0020_0000),
        Err(MmuError::WritableAliasActive)
    );

    // Retire code writer -> emits WriterRetirementEvidence.
    let ev1 = dom
        .retire_code_writer(0, 0x0020_0000)
        .expect("retire writer");
    assert_eq!(ev1.code_gen(), 1);
    assert_eq!(ev1.exec_gen(), 1);

    // Syncing CPU 0 alone certifies CPU 0 ONLY; CPU 1 MUST still fail closed (fos-okdo).
    dom.sync_icache_for_exec(0, ev1).expect("sync cpu 0");
    assert_eq!(dom.fetch_instruction(0, 0x0020_0000), Ok(0xD503_201F));
    assert_eq!(
        dom.fetch_instruction(1, 0x0020_0000),
        Err(MmuError::StaleInstructionCache {
            cpu: 1,
            required_exec_gen: 1,
            synced_exec_gen: 0,
        })
    );

    // Once CPU 1 completes sync_icache_for_exec, fetch succeeds with exact bytes.
    dom.sync_icache_for_exec(1, ev1).expect("sync cpu 1");
    assert_eq!(dom.fetch_instruction(1, 0x0020_0000), Ok(0xD503_201F));

    // A second write invalidates old evidence; passing ev1 after retiring gen 2 fails closed.
    let _gen2 = dom
        .write_code_on_cpu(0, 0x0020_0000, 0xD65F_03C0)
        .expect("write gen 2");
    let ev2 = dom
        .retire_code_writer(0, 0x0020_0000)
        .expect("retire gen 2");
    assert_eq!(
        dom.sync_icache_for_exec(1, ev1),
        Err(MmuError::StaleWriterEvidence)
    );
    assert_eq!(
        dom.fetch_instruction(1, 0x0020_0000),
        Err(MmuError::StaleInstructionCache {
            cpu: 1,
            required_exec_gen: 2,
            synced_exec_gen: 1,
        })
    );
    dom.sync_icache_for_exec(1, ev2).expect("sync gen 2");
    assert_eq!(dom.fetch_instruction(1, 0x0020_0000), Ok(0xD65F_03C0));
}

#[test]
fn fos_hmyw_huge_page_split_bbm_delayed_ack_and_parked_reader() {
    for granule in [Granule::Page4K, Granule::Page16K] {
        let mut dom = ShootdownDomain::new(3, RootId(8), 0x0010_0000, 0x0020_0000).expect("domain");
        let huge_va = granule.huge_bytes();

        // Lock-held IPI wait is refused fail-closed (§9.6).
        assert_eq!(
            dom.begin_huge_split(huge_va, granule, true, 0x500_DEAD),
            Err(MmuError::LockHeldAcrossShootdown)
        );

        let (split_gen, targets) = dom
            .begin_huge_split(huge_va, granule, false, 0x500_C0DE)
            .expect("begin split");
        assert_eq!(targets, 0b111);

        // Concurrent reader on CPU 2 reads subpage 500 mid-split -> MUST park, never hole!
        assert_eq!(
            dom.read_split_subpage(2, huge_va, 500),
            Ok(SubpageRead::ParkedOnSplitting { split_gen })
        );

        // Missing fence or stale generation ACK fails closed.
        assert_eq!(
            dom.ack_huge_split(0, split_gen, false),
            Err(MmuError::MissingPendingFence)
        );
        assert_eq!(
            dom.ack_huge_split(0, split_gen + 99, true),
            Err(MmuError::StaleShootdownAck)
        );

        // CPU 0 and CPU 2 ack; CPU 1 is delayed -> premature finish MUST fail!
        assert_eq!(dom.ack_huge_split(0, split_gen, true), Ok(0b110));
        assert_eq!(dom.ack_huge_split(2, split_gen, true), Ok(0b010));
        assert_eq!(
            dom.finish_huge_split(split_gen, false),
            Err(MmuError::PendingRemoteAcks {
                remaining_mask: 0b010
            })
        );
        // Duplicate ACK from CPU 0 is rejected.
        assert_eq!(
            dom.ack_huge_split(0, split_gen, true),
            Err(MmuError::StaleShootdownAck)
        );

        // Final delayed ACK from CPU 1 arrives -> split rolls forward and wakes CPU 2.
        assert_eq!(dom.ack_huge_split(1, split_gen, true), Ok(0));
        let done = dom
            .finish_huge_split(split_gen, false)
            .expect("finish split");
        assert_eq!(done.outcome, SplitOutcome::RolledForward);
        assert_eq!(done.woken_readers_mask, 0b100);
        assert_eq!(
            dom.read_split_subpage(2, huge_va, 500),
            Ok(SubpageRead::Value(0x500_C0DE))
        );

        // Requester death still honors the exact same ACK barrier before restoring original.
        let (gen2, _) = dom
            .begin_huge_split(huge_va * 2, granule, false, 0x999)
            .expect("second split");
        dom.mark_split_requester_dead().unwrap();
        assert_eq!(
            dom.finish_huge_split(gen2, true),
            Err(MmuError::PendingRemoteAcks {
                remaining_mask: 0b111
            })
        );
        for cpu in 0..3 {
            dom.ack_huge_split(cpu, gen2, true).unwrap();
        }
        let restored = dom.finish_huge_split(gen2, true).expect("restore");
        assert_eq!(restored.outcome, SplitOutcome::RestoredOriginal);
    }
}

#[test]
fn fos_2b2f_simulated_frame_seam_vectors_and_unchanged_ownership_hand_trace() {
    let mut sim = SimulatedFrameBackend::new();
    assert_eq!(sim.kind(), BackendKind::Simulated);
    assert_eq!(sim.provenance(), Provenance::Simulated);

    // Independent hand trace of every frozen vector on the Simulated backend.
    let expected = [
        (
            SeamVector::LeafRoExec4K,
            SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K),
        ),
        (
            SeamVector::LeafRwNx4K,
            SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K),
        ),
        (
            SeamVector::LeafDeviceMmio4K,
            SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K),
        ),
        (
            SeamVector::RefuseWx4K,
            SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
        ),
        (
            SeamVector::RefuseMisaligned4K,
            SeamOutcome::Refused(SeamRefusal::MisalignedAddress),
        ),
        (
            SeamVector::RefuseForbiddenFrameKind,
            SeamOutcome::Refused(SeamRefusal::ForbiddenFrameKind),
        ),
        (
            SeamVector::RefuseUserNonCanonicalPc,
            SeamOutcome::Refused(SeamRefusal::NonCanonicalOrPrivilegedPc),
        ),
        (
            SeamVector::RefuseOffGatewaySyscall,
            SeamOutcome::Refused(SeamRefusal::OffGatewayTrap),
        ),
        (
            SeamVector::RefuseBreakBeforeMakeOverwrite,
            SeamOutcome::Refused(SeamRefusal::BreakBeforeMakeRequired),
        ),
        (
            SeamVector::RefuseStaleRetirementToken,
            SeamOutcome::Refused(SeamRefusal::StaleRetirementToken),
        ),
        (
            SeamVector::Granule16KLeafRoExec,
            SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_16K),
        ),
        (
            SeamVector::HardwareMteTagCheck,
            SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck),
        ),
    ];
    assert_eq!(expected.len(), SEAM_VECTORS.len());
    for (vec, want) in expected {
        assert_eq!(sim.run_vector(vec), want, "vector {}", vec.name());
        if let Some(common_want) = expected_common_outcome(vec) {
            assert_eq!(common_want, want, "expected_common_outcome {}", vec.name());
        }
    }

    // Every seeded defect on SimulatedFrameBackend must produce a visibly wrong outcome at its target vector.
    for (defect, target_vec, good) in [
        (
            SeededDefect::AllowWx4K,
            SeamVector::RefuseWx4K,
            SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
        ),
        (
            SeededDefect::MutateOwnershipOnRefusal,
            SeamVector::RefuseForbiddenFrameKind,
            SeamOutcome::Refused(SeamRefusal::ForbiddenFrameKind),
        ),
        (
            SeededDefect::ClaimMteSupported,
            SeamVector::HardwareMteTagCheck,
            SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck),
        ),
        (
            SeededDefect::Misclassify16K,
            SeamVector::Granule16KLeafRoExec,
            SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_16K),
        ),
        (
            SeededDefect::AllowOffGatewaySyscall,
            SeamVector::RefuseOffGatewaySyscall,
            SeamOutcome::Refused(SeamRefusal::OffGatewayTrap),
        ),
    ] {
        let mut buggy = SimulatedFrameBackend::with_seeded_defect(defect);
        assert_ne!(buggy.run_vector(target_vec), good, "defect {defect:?}");
    }

    // Adapter helper to verify compare_backends catches invalid identity, unexpected Unsupported,
    // and simultaneous shared contract violations across all three backends.
    struct StubBackend {
        kind: BackendKind,
        inner: SimulatedFrameBackend,
        override_vec: Option<(SeamVector, SeamOutcome)>,
    }
    impl FrameSeamBackend for StubBackend {
        fn kind(&self) -> BackendKind {
            self.kind
        }
        fn provenance(&self) -> Provenance {
            Provenance::Simulated
        }
        fn run_vector(&mut self, vector: SeamVector) -> SeamOutcome {
            if let Some((v, out)) = self.override_vec
                && v == vector
            {
                return out;
            }
            if self.kind == BackendKind::X86_64 && vector == SeamVector::Granule16KLeafRoExec {
                return SeamOutcome::Unsupported(UnsupportedVector::Granule16K);
            }
            self.inner.run_vector(vector)
        }
    }

    // Invalid backend identity (passing Simulated in the X86_64 slot) fails closed.
    let bad_id = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut SimulatedFrameBackend::new(),
        &mut StubBackend {
            kind: BackendKind::Aarch64,
            inner: SimulatedFrameBackend::new(),
            override_vec: None,
        },
    );
    assert!(!bad_id.is_conformant());
    assert_eq!(
        bad_id.first_divergence.unwrap().reason,
        DivergenceReason::InvalidBackendIdentity
    );

    // Unexpected Unsupported on a required 4 KiB vector fails closed.
    let bad_unsup = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut StubBackend {
            kind: BackendKind::X86_64,
            inner: SimulatedFrameBackend::new(),
            override_vec: Some((
                SeamVector::LeafRoExec4K,
                SeamOutcome::Unsupported(UnsupportedVector::Granule16K),
            )),
        },
        &mut StubBackend {
            kind: BackendKind::Aarch64,
            inner: SimulatedFrameBackend::new(),
            override_vec: None,
        },
    );
    assert!(!bad_unsup.is_conformant());
    assert_eq!(
        bad_unsup.first_divergence.unwrap().reason,
        DivergenceReason::UnexpectedUnsupportedOnRequiredBackend
    );

    // Shared contract violation: even if ALL THREE backends simultaneously agree on the SAME
    // wrong outcome (e.g., all return SupportedOk(0xDEAD) on RefuseWx4K), compare_backends
    // MUST reject it as SharedContractViolation instead of calling it conformant!
    let shared_bad = compare_backends(
        &mut SimulatedFrameBackend::with_seeded_defect(SeededDefect::AllowWx4K),
        &mut StubBackend {
            kind: BackendKind::X86_64,
            inner: SimulatedFrameBackend::with_seeded_defect(SeededDefect::AllowWx4K),
            override_vec: None,
        },
        &mut StubBackend {
            kind: BackendKind::Aarch64,
            inner: SimulatedFrameBackend::with_seeded_defect(SeededDefect::AllowWx4K),
            override_vec: None,
        },
    );
    assert!(!shared_bad.is_conformant());
    let sdiv = shared_bad.first_divergence.unwrap();
    assert_eq!(sdiv.vector, SeamVector::RefuseWx4K);
    assert_eq!(sdiv.reason, DivergenceReason::SharedContractViolation);
}

/// The step a model processor leaves out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Omit {
    Nothing,
    /// The others acknowledge without dropping their translation.
    Invalidate,
    /// The written code stays in the owner's data cache.
    Publish,
    /// The processors run what they fetched before.
    Synchronize,
    /// A task finds the vector register as the processor has it.
    Restore,
    /// A task that leaves a processor takes the integer register only.
    Save,
}

/// The probe address on a machine whose processors keep stale copies until
/// told otherwise.
#[derive(Default)]
struct Shared {
    page: Option<ProbePage>,
    /// The code as written, and as an instruction fetch finds it.
    written: u32,
    fetchable: u32,
    /// Each processor's cached translation and fetched code.
    cached: [Option<ProbePage>; 8],
    fetched: [Option<u32>; 8],
    faults: u32,
    /// The integer and the vector register of each processor, and as each task
    /// left them.
    register: [[u32; 2]; 8],
    saved: [[u32; 2]; 2],
    /// Whether processors interrupt each other after the tasks, which one
    /// finds something wrong when it is interrupted, and the parts they took:
    /// the interrupted one, then the one whose part it is.
    interrupts: bool,
    wrong: Option<u32>,
    parts: Vec<(u32, u32)>,
}

/// `LIVE`: x86, where each processor drops its own translation. Otherwise
/// Arm, where the owner's broadcast drops them all.
struct Model<'a, const LIVE: bool> {
    shared: &'a Mutex<Shared>,
    cpu: usize,
    omit: Omit,
}

/// What a use of the address gives where the hardware would fault.
const FAULT: u32 = u32::MAX;

impl<const LIVE: bool> Model<'_, LIVE> {
    fn translate(&self, shared: &mut Shared) -> Option<ProbePage> {
        if shared.cached[self.cpu].is_none() {
            shared.cached[self.cpu] = shared.page;
        }
        shared.cached[self.cpu]
    }
}

impl<const LIVE: bool> ProbeCpu for Model<'_, LIVE> {
    fn load(&mut self) -> u32 {
        let mut shared = self.shared.lock().unwrap();
        match self.translate(&mut shared) {
            Some(ProbePage::Old) => PROBE_OLD,
            Some(ProbePage::New) => PROBE_NEW,
            _ => {
                shared.faults += 1;
                FAULT
            }
        }
    }

    fn call(&mut self) -> u32 {
        let mut shared = self.shared.lock().unwrap();
        if self.translate(&mut shared) != Some(ProbePage::CodeExecute) {
            shared.faults += 1;
            return FAULT;
        }
        let code = shared.fetchable;
        *shared.fetched[self.cpu].get_or_insert(code)
    }

    fn invalidate(&mut self) {
        if LIVE && self.omit != Omit::Invalidate {
            self.shared.lock().unwrap().cached[self.cpu] = None;
        }
    }

    fn synchronize(&mut self) {
        if self.omit != Omit::Synchronize {
            self.shared.lock().unwrap().fetched[self.cpu] = None;
        }
    }

    const RESIDUES: &'static [TaskLoss] = &[TaskLoss::Integer, TaskLoss::Vector];

    /// A task counts its turns in both registers, from numbers of its own.
    fn task(&mut self, turn: TaskTurn) -> Option<TaskLoss> {
        let task = turn.task()?;
        let mut shared = self.shared.lock().unwrap();
        if self.translate(&mut shared) != Some(ProbePage::Tasks) {
            shared.faults += 1;
            return Some(TaskLoss::Trap);
        }
        let new = |task: usize| [task as u32 * 1000 + 100, task as u32 * 1000 + 600];
        let mut state = if turn.first() {
            new(task)
        } else {
            shared.saved[task]
        };
        match turn.damage() {
            None => {}
            Some(TaskLoss::Integer) => state[0] = new(1 - task)[0],
            Some(TaskLoss::Vector) => state[1] = new(1 - task)[1],
            Some(other) => panic!("{other:?} is no residue here"),
        }
        let registers = &mut shared.register[self.cpu];
        registers[0] = state[0];
        if self.omit != Omit::Restore {
            registers[1] = state[1];
        }
        if registers[0] / 1000 != task as u32 {
            return Some(TaskLoss::Integer);
        }
        if registers[1] != registers[0] + 500 {
            return Some(TaskLoss::Vector);
        }
        *registers = registers.map(|value| value + 1);
        let left = *registers;
        shared.saved[task] = [
            left[0],
            if self.omit == Omit::Save {
                state[1]
            } else {
                left[1]
            },
        ];
        None
    }

    fn interrupt(&mut self, id: u32, victim: u32) -> bool {
        let mut shared = self.shared.lock().unwrap();
        if self.translate(&mut shared) != Some(ProbePage::Tasks) {
            shared.faults += 1;
        }
        shared.parts.push((victim, id));
        id != victim || shared.wrong != Some(victim)
    }

    fn relax(&mut self) {
        let dead = self.shared.is_poisoned();
        assert!(!dead, "a processor panicked, so nobody answers for it");
        std::thread::yield_now();
    }
}

impl<const LIVE: bool> ProbeOwner for Model<'_, LIVE> {
    const REPLACES_LIVE: bool = LIVE;

    fn interrupts(&self) -> bool {
        self.shared.lock().unwrap().interrupts
    }

    fn map(&mut self, page: ProbePage) -> bool {
        let mut shared = self.shared.lock().unwrap();
        shared.page = (page != ProbePage::Unmapped).then_some(page);
        shared.cached[self.cpu] = None;
        if !LIVE && self.omit != Omit::Invalidate {
            shared.cached = [None; 8];
        }
        true
    }

    fn write_code(&mut self, value: u32) {
        let mut shared = self.shared.lock().unwrap();
        assert_eq!(self.translate(&mut shared), Some(ProbePage::CodeWrite));
        shared.written = value;
    }

    fn publish_code(&mut self) {
        if self.omit != Omit::Publish {
            let mut shared = self.shared.lock().unwrap();
            shared.fetchable = shared.written;
        }
    }

    /// Only a call from the page of the tasks is a stub's.
    fn stray_call(&mut self) -> CallReport {
        let page = self.shared.lock().unwrap().page;
        one_call(page == Some(ProbePage::Tasks))
    }
}

/// One stray call that is refused, and one stub's call that is taken or not.
fn one_call(taken: bool) -> CallReport {
    CallReport::new([true].into_iter(), [taken].into_iter())
}

/// Turns no healthy run needs, even on a busy host.
const PATIENCE: u64 = 1 << 32;

/// Run the probe on `cpus` threads, and count the faults.
fn probe<const LIVE: bool>(cpus: u32, omit: Omit) -> (ProbeReport, u32) {
    let shared = Mutex::new(Shared::default());
    let gate = ProbeGate::new();
    let side = |cpu: u32| Model::<LIVE> {
        shared: &shared,
        cpu: cpu as usize,
        omit,
    };
    let report = std::thread::scope(|scope| {
        for cpu in 1..cpus {
            let (gate, mut side) = (&gate, side(cpu));
            scope.spawn(move || gate.follow(&mut side, PATIENCE));
        }
        gate.run(&mut side(0), cpus - 1, PATIENCE)
    });
    let shared = shared.into_inner().unwrap();
    assert_eq!(shared.page, None, "the address leads nowhere afterwards");
    (report, shared.faults)
}

#[test]
fn fos_zyju8_probe_names_each_omitted_step_on_every_cpu_count() {
    for cpus in [1, 2, 4, 8] {
        let good = ProbeReport {
            cpus,
            expected: cpus,
            first: cpus,
            cached: Some(cpus - 1),
            fresh: cpus,
            code_first: cpus,
            code_fresh: cpus,
            retired: true,
            tasks: TaskReport {
                cpus,
                turns: TaskTurn::count(cpus),
                expected: TaskTurn::count(cpus),
                lost: None,
                seeded: 2,
                caught: 2,
                retired: true,
            },
            calls: one_call(true),
        };
        // A probe that failed moves no task and makes no call.
        let failed = ProbeReport {
            tasks: TaskReport::default(),
            calls: CallReport::default(),
            ..good
        };
        let arm = ProbeReport {
            cached: None,
            ..good
        };
        assert!(good.passed() && arm.passed());
        assert_eq!(probe::<true>(cpus, Omit::Nothing), (good, 0));
        assert_eq!(probe::<false>(cpus, Omit::Nothing), (arm, 0));

        // Only the owner reads the new frame. The code is not tried: a stale
        // translation would lead a call to data.
        let stale = ProbeReport {
            fresh: 1,
            code_first: 0,
            code_fresh: 0,
            ..failed
        };
        let stale_arm = ProbeReport {
            cached: None,
            ..stale
        };
        if cpus > 1 {
            assert!(!stale.passed() && !stale_arm.passed());
            assert_eq!(probe::<true>(cpus, Omit::Invalidate), (stale, 0));
            assert_eq!(probe::<false>(cpus, Omit::Invalidate), (stale_arm, 0));
        }

        // The translations are right in both of these, and the code is not:
        // never published, or published and not fetched again.
        let unpublished = ProbeReport {
            code_first: 0,
            code_fresh: 0,
            ..failed
        };
        let unsynchronized = ProbeReport {
            code_fresh: 0,
            ..failed
        };
        assert!(!unpublished.passed() && !unsynchronized.passed());
        assert_eq!(probe::<true>(cpus, Omit::Publish), (unpublished, 0));
        assert_eq!(probe::<true>(cpus, Omit::Synchronize), (unsynchronized, 0));
    }
}

#[test]
fn fos_zyju8_probe_leaves_the_address_alone_when_a_processor_is_missing() {
    let shared = Mutex::new(Shared::default());
    let side = |cpu: usize| Model::<true> {
        shared: &shared,
        cpu,
        omit: Omit::Nothing,
    };

    // One of two never joins: the run is complete for those present, and is
    // no pass. The late one then does nothing.
    let gate = ProbeGate::new();
    let report = gate.run(&mut side(0), 1, 10);
    assert_eq!((report.cpus, report.expected), (1, 2));
    assert!(report.retired && !report.passed());
    gate.follow(&mut side(1), PATIENCE);
    assert_eq!(shared.lock().unwrap().cached, [None; 8]);
    assert_eq!(shared.lock().unwrap().faults, 0);

    // One joins and never answers: the first page stays mapped, because that
    // processor may still use it.
    let gate = ProbeGate::new();
    gate.follow(&mut side(1), 0);
    let report = gate.run(&mut side(0), 1, 10);
    assert_eq!((report.cpus, report.expected), (2, 2));
    assert!(!report.retired && !report.passed());
    assert_eq!(report.first, 0);
    assert_eq!(shared.lock().unwrap().page, Some(ProbePage::Old));
}

#[test]
fn fos_zyju8_probe_line_says_what_failed() {
    let good = probe::<true>(4, Omit::Nothing).0;
    assert_eq!(
        good.to_string(),
        "cpus=4 expected_cpus=4 first=4 cached=3 fresh=4 code_first=4 code_fresh=4 retired=1 ok"
    );
    let stale = probe::<false>(4, Omit::Invalidate).0;
    assert_eq!(
        stale.to_string(),
        "cpus=4 expected_cpus=4 first=4 cached=none fresh=1 code_first=0 code_fresh=0 retired=1 fail"
    );
}

#[test]
fn fos_zpsb_two_tasks_visit_every_processor_and_never_meet() {
    for cpus in 1..=128 {
        let mut ran = vec![[0; 2]; cpus as usize];
        for turn in 0..TaskTurn::count(cpus) {
            let mut on = [0; 2];
            for cpu in 0..cpus {
                let turn = TaskTurn {
                    turn,
                    cpu,
                    cpus,
                    residue: None,
                };
                if let Some(task) = turn.task() {
                    on[task] += 1;
                    ran[cpu as usize][task] += 1;
                }
            }
            // One processor holds one task at a time.
            assert_eq!(on[0] + on[1], cpus.min(2), "cpus={cpus} turn={turn}");
        }
        assert!(ran.iter().all(|&both| both == [2, 2]), "cpus={cpus}");
    }
}

#[test]
fn fos_zpsb_a_register_that_is_not_moved_is_found() {
    for cpus in [1, 2, 4, 8] {
        let expected = TaskTurn::count(cpus);
        // Never loaded shows at once, never saved when a task runs again.
        for (omit, turns) in [
            (Omit::Restore, 0),
            (Omit::Save, if cpus == 1 { 2 } else { 1 }),
        ] {
            let (report, faults) = probe::<true>(cpus, omit);
            // The probe of the mapping is not concerned.
            assert!(report.passed() && !report.tasks.passed());
            let (cpu, loss) = report.tasks.lost.unwrap();
            assert_eq!((loss, faults), (TaskLoss::Vector, 0), "{omit:?}");
            // The first of the two processors that ran a task in that turn.
            let on = |cpu| TaskTurn {
                turn: turns,
                cpu,
                cpus,
                residue: None,
            };
            assert!(cpu < cpus && on(cpu).task().is_some());
            let lost = TaskReport {
                cpus,
                turns,
                expected,
                lost: Some((cpu, TaskLoss::Vector)),
                seeded: 2,
                caught: 0,
                retired: true,
            };
            assert_eq!(report.tasks, lost);
            assert_eq!(
                lost.to_string(),
                format!(
                    "tasks=2 cpus={cpus} turns={turns} expected_turns={expected} \
                     lost=vector:cpu{cpu} seeded=2 caught=0 retired=1 fail"
                )
            );
        }
    }
    let good = probe::<false>(4, Omit::Nothing).0.tasks;
    assert!(good.passed());
    assert_eq!(
        good.to_string(),
        "tasks=2 cpus=4 turns=8 expected_turns=8 lost=none seeded=2 caught=2 retired=1 ok"
    );
    // A task that would not notice a loss is no witness, and nothing that ran
    // is no pass.
    for no_pass in [
        TaskReport { caught: 1, ..good },
        TaskReport {
            seeded: 0,
            caught: 0,
            ..good
        },
        TaskReport { turns: 7, ..good },
        TaskReport {
            retired: false,
            ..good
        },
        TaskReport::default(),
    ] {
        assert!(!no_pass.passed(), "{no_pass}");
        assert!(no_pass.to_string().ends_with(" fail"));
    }
}

/// A run that takes something away does so in one turn only, from a task that
/// ran before where there is a second processor.
#[test]
fn fos_zpsb_a_seeded_loss_reaches_one_turn() {
    for cpus in [1, 2, 5] {
        for turn in 0..4 {
            let at = TaskTurn {
                turn,
                cpu: 0,
                cpus,
                residue: Some(TaskLoss::Control),
            };
            let now = (turn == 1).then_some(TaskLoss::Control);
            assert_eq!(at.damage(), now);
            assert_eq!(at.first(), turn == 0 || (cpus == 1 && turn == 1));
            let none = TaskTurn {
                residue: None,
                ..at
            };
            assert_eq!(none.damage(), None);
        }
    }
}

#[test]
fn fos_n1sn_the_owner_is_interrupted_last_and_only_when_the_other_was_sound() {
    let run = |cpus: u32, interrupts: bool, wrong: Option<u32>| {
        let shared = Mutex::new(Shared {
            interrupts,
            wrong,
            ..Shared::default()
        });
        let gate = ProbeGate::new();
        let side = |cpu: u32| Model::<true> {
            shared: &shared,
            cpu: cpu as usize,
            omit: Omit::Nothing,
        };
        let report = std::thread::scope(|scope| {
            for cpu in 1..cpus {
                let (gate, mut side) = (&gate, side(cpu));
                scope.spawn(move || gate.follow(&mut side, PATIENCE));
            }
            gate.run(&mut side(0), cpus - 1, PATIENCE)
        });
        assert!(report.passed() && report.tasks.passed());
        let mut shared = shared.into_inner().unwrap();
        assert_eq!(shared.faults, 0);
        // Those of one round come in any order.
        shared
            .parts
            .chunk_by_mut(|a, b| a.0 == b.0)
            .for_each(<[_]>::sort_unstable);
        (shared.parts, shared.page)
    };
    for cpus in [2, 4, 8] {
        let round = |victim| (0..cpus).map(move |id| (victim, id));
        let both: Vec<_> = round(1).chain(round(0)).collect();
        assert_eq!(run(cpus, true, None), (both.clone(), None));
        assert_eq!(run(cpus, false, None), (vec![], None));
        // The page stays where a processor may still use it.
        let first: Vec<_> = round(1).collect();
        assert_eq!(run(cpus, true, Some(1)), (first, Some(ProbePage::Tasks)));
        assert_eq!(run(cpus, true, Some(0)), (both, Some(ProbePage::Tasks)));
    }
    // Nobody is there to send any.
    assert_eq!(run(1, true, None), (vec![], None));
}

/// Bytes at every place and of every length up to three words, against a plain array.
#[test]
fn fos_gmu0o_3_3_bytes_of_a_page_are_where_they_belong() {
    const PAGE: usize = ENTRIES * 8;
    let page: Words = [const { AtomicU64::new(0) }; ENTRIES];
    let mut plain = [0u8; PAGE];
    let mut next = 1u8;
    for at in (0..32).chain(PAGE - 32..=PAGE) {
        for len in (0..=24).filter(|len| at + len <= PAGE) {
            let mut bytes = [0; 24];
            for byte in &mut bytes[..len] {
                *byte = next;
                next = next % 251 + 1;
            }
            write_bytes(&page, at, &bytes[..len]);
            plain[at..at + len].copy_from_slice(&bytes[..len]);
            let mut all = [0; PAGE];
            read_bytes(&page, 0, &mut all);
            assert!(all == plain, "{len} bytes at {at}");
            let mut back = [0xEE; 24];
            read_bytes(&page, at, &mut back[..len]);
            assert_eq!(back[..len], bytes[..len], "{len} bytes at {at}");
            assert!(back[len..].iter().all(|&byte| byte == 0xEE));
        }
    }

    // Nothing is behind the page, neither to write nor to read.
    write_bytes(&page, PAGE - 9, &[7; 24]);
    let mut back = [0xEE; 24];
    read_bytes(&page, PAGE - 9, &mut back);
    assert_eq!((&back[..9], &back[9..]), (&[7; 9][..], &[0xEE; 15][..]));
    write_bytes(&page, PAGE + 3, &[9; 24]);
    read_bytes(&page, PAGE + 3, &mut back);
    assert_eq!((&back[..9], &back[9..]), (&[7; 9][..], &[0xEE; 15][..]));

    // `Spaces::above` must never let `Over::Top` touch kernel-half PML4 slots (`>= own_entries()`).
    struct HalfMachine {
        pages: Vec<Words>,
        records: Vec<AtomicU64>,
        free: Mutex<Vec<u32>>,
        sealed: Sealed,
    }
    impl HalfMachine {
        fn new(count: u32) -> Self {
            Self {
                pages: (0..count)
                    .map(|_| [const { AtomicU64::new(0) }; ENTRIES])
                    .collect(),
                records: (0..count).map(|_| AtomicU64::new(0)).collect(),
                free: Mutex::new((0..count).rev().collect()),
                sealed: Sealed::new(),
            }
        }
    }
    impl Machine for HalfMachine {
        fn pages(&self) -> u32 {
            self.pages.len() as u32
        }
        fn record(&self, page: PageNumber) -> &AtomicU64 {
            &self.records[page.0 as usize]
        }
        fn take(&self) -> Option<PageNumber> {
            let page = PageNumber(self.free.lock().unwrap().pop()?);
            for w in &self.pages[page.0 as usize] {
                w.store(0, std::sync::atomic::Ordering::SeqCst);
            }
            Some(page)
        }
        fn give(&self, page: PageNumber) {
            self.free.lock().unwrap().push(page.0);
        }
        fn address(&self, page: PageNumber) -> u64 {
            u64::from(page.0 + 1) * 4096
        }
        fn page_at(&self, address: u64) -> Option<PageNumber> {
            let idx = (address / 4096).checked_sub(1)?;
            (idx < self.pages.len() as u64).then_some(PageNumber(idx as u32))
        }
        fn words(&self, page: PageNumber) -> &Words {
            &self.pages[page.0 as usize]
        }
        fn publish(&self) {}
        fn leaf(&self, address: u64, _perm: Perm) -> u64 {
            address | 1
        }
        fn table(&self, address: u64) -> u64 {
            address | 1
        }
        fn furnish(&self, top: PageNumber) {
            // Populate one kernel-half slot (`256`) and leave `257` zeroed to prove bounds check
            // rejects kernel-half indices even when the slot word is 0.
            self.pages[top.0 as usize][256].store(0xDEAD_0001, std::sync::atomic::Ordering::SeqCst);
        }
        fn own_entries(&self) -> usize {
            256
        }
        fn sealed(&self) -> &Sealed {
            &self.sealed
        }
        fn seal(&self, _page: PageNumber) {}
        fn unseal(&self, _page: PageNumber) {}
        fn drop_kernel_translations(&self, _cpu: usize, _pause: &mut dyn FnMut()) {}
        fn say_inside(&self, _cpu: usize, _space: Option<usize>) {}
        fn is_visited(&self, _space: usize) -> bool {
            false
        }
        fn await_exits(&self, _space: usize, _pause: &mut dyn FnMut()) {}
        fn drop_translations(&self, _cpu: usize, _space: usize, _pause: &mut dyn FnMut()) {}
    }

    let spaces = Spaces::new(HalfMachine::new(4), [Space::empty()]);
    assert!(spaces.open(0));
    let mut tbl = spaces.take_table().unwrap();
    // Kernel-half PML4 indices (256 occupied, 257 empty, 511 top) MUST all be refused!
    spaces.link(Over::Top(0), 256, &mut tbl);
    spaces.link(Over::Top(0), 257, &mut tbl);
    spaces.link(Over::Top(0), ENTRIES - 1, &mut tbl);
    assert_eq!(spaces.census().refused, 3);
    // Highest valid user-half index (`255`) succeeds, unlinks, flushes, and closes cleanly.
    spaces.link(Over::Top(0), 255, &mut tbl);
    assert_eq!(spaces.census().refused, 3);
    spaces.unlink(Over::Top(0), 255, &mut tbl);
    spaces.flush(0, 0, &mut || {});
    spaces.give_table(tbl);
    spaces.close(0, 0, &mut || {});
    let final_census = spaces.census();
    assert_eq!((final_census.tables, final_census.refused), (0, 3));
}
