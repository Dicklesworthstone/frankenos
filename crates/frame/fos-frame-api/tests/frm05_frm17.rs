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
    AsidSpace, CpuLifecycle, Granule, KERNEL_ONLY_ROOT, MappingFrameKind, MmuError, PageTable,
    PcidSpace, Perm, RootId, ShootdownDomain, SplitOutcome, SubpageRead, USER_VA_LIMIT_48,
};
use fos_frame_api::seam::{
    BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RO_EXEC_16K,
    DIGEST_LEAF_RW_NX_4K, FrameSeamBackend, SEAM_VECTORS, SeamOutcome, SeamRefusal, SeamVector,
    SeededDefect, SimulatedFrameBackend, UnsupportedVector,
};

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
        assert_eq!(
            pt.retire_token(&tok_g1, 0b10),
            Err(MmuError::PendingRemoteAcks {
                remaining_mask: 0b10
            })
        );
        assert_eq!(pt.census().quarantined_frames, 1);

        // Complete retirement of g1.
        assert_eq!(pt.retire_token(&tok_g1, 0), Ok(pa0));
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
    }

    // Seeded defects must produce visibly distinct wrong outcomes.
    let mut bad_wx = SimulatedFrameBackend::with_seeded_defect(SeededDefect::AllowWx4K);
    assert_ne!(
        bad_wx.run_vector(SeamVector::RefuseWx4K),
        SeamOutcome::Refused(SeamRefusal::WritableAndExecutable)
    );
    let mut bad_mte = SimulatedFrameBackend::with_seeded_defect(SeededDefect::ClaimMteSupported);
    assert_ne!(
        bad_mte.run_vector(SeamVector::HardwareMteTagCheck),
        SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
    );
}
