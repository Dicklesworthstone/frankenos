//! Unit, concurrency, Miri weak-memory, and fuzz suite for `NUC.01` (`fos-zkltf`).
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{
    AtomicRevocationObject, CellDrainState, Cleanup, CleanupPlace, ConsumerKind, ConsumerSpec,
    CreateOptions, DeriveOptions, DescriptorAliasManager, DescriptorError, EntryFlags, HandleSlot,
    HandleTable, HandleTableSnapshot, HandleValue, LinearizationEvent, MAX_REVOCATION_CHAIN_DEPTH,
    ObjectError, ObjectGeneration, ObjectKind, ObjectManager, RegionPhase, RevokeOutcome, Rights,
    SimpleRegionLedger, SlotGeneration, SlotState, TicketClaimant, TransferSpec,
};

#[cfg(miri)]
const RACE_MAPPINGS: usize = 48;
#[cfg(not(miri))]
const RACE_MAPPINGS: usize = 5_000;

#[cfg(miri)]
const FUZZ_STEPS: usize = 250;
#[cfg(not(miri))]
const FUZZ_STEPS: usize = 12_000;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// `fos-vet` + `fos-s4e`: object kinds, generation-safe slot reuse, exhaustion boundary, and restore.
#[test]
fn fos_vet_s4e_object_kinds_slot_generation_exhaustion_and_restore() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 2, 2, &mut budget).unwrap();

    // Non-allowlist kinds reject REHOME; non-sealed objects reject EXECUTE (FOS-INV-03).
    let mut bad_rehome = CreateOptions::value_cell(10);
    bad_rehome.initial_rights = Rights::REHOME;
    assert_eq!(
        mgr.create_object(&mut ledger, table, 0, bad_rehome, None, &mut budget),
        Err(ObjectError::NotRehomeable)
    );
    let mut bad_exec = CreateOptions::memory_object(10, 0);
    bad_exec.initial_rights = Rights::READ.union(Rights::EXECUTE);
    assert_eq!(
        mgr.create_object(&mut ledger, table, 0, bad_exec, None, &mut budget),
        Err(ObjectError::ExecuteDenied)
    );
    // Sealed executable MemoryObject MAY mint EXECUTE at creation.
    let mut sealed_exec = CreateOptions::memory_object(10, 0);
    sealed_exec.sealed_executable = true;
    sealed_exec.initial_rights = Rights::READ.union(Rights::EXECUTE);
    let h0_g1 = mgr
        .create_object(&mut ledger, table, 0, sealed_exec, None, &mut budget)
        .unwrap();
    assert_eq!(h0_g1, HandleValue::new(0, 1));
    assert_eq!(mgr.objects()[0].generation.0, 1);

    // Release slot 0 -> high-water gen stays 1 -> reuse bumps slot gen to 2 while new object gen is 1.
    mgr.release(&mut ledger, table, h0_g1, &mut budget).unwrap();
    assert_eq!(
        mgr.read_value(&ledger, table, h0_g1),
        Err(ObjectError::StaleHandle)
    );
    let h0_g2 = mgr
        .create_object(
            &mut ledger,
            table,
            0,
            CreateOptions::value_cell(20),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(h0_g2, HandleValue::new(0, 2));
    assert_eq!(mgr.objects()[1].generation.0, 1);
    assert_eq!(
        mgr.read_value(&ledger, table, h0_g1),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.read_value(&ledger, table, h0_g2), Ok(20));

    // Releasing at max_generation=2 retires slot 0 permanently.
    mgr.release(&mut ledger, table, h0_g2, &mut budget).unwrap();
    assert_eq!(
        mgr.table(table).unwrap().slots()[0].state,
        SlotState::RetiredExhausted
    );

    // Next allocation must land in slot 1 (never reuse retired slot 0).
    let h1_g1 = mgr
        .create_object(
            &mut ledger,
            table,
            0,
            CreateOptions::value_cell(30),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(h1_g1, HandleValue::new(1, 1));

    // Snapshot & restore preserves retired slot 0 and rejects corrupted/wrapping snapshots.
    let mut snap = mgr.snapshot_table(table, &mut budget).unwrap();
    let restored = mgr.restore_table(&ledger, &snap, &mut budget).unwrap();
    assert_eq!(mgr.table(restored).unwrap().retired_exhausted_count(), 1);

    let mut bad_slots = fos_nucleus_collections::FallibleVec::new();
    bad_slots
        .try_push(
            HandleSlot {
                high_water_generation: 3,
                state: SlotState::Empty,
            },
            &mut budget,
        )
        .unwrap();
    let bad_snap = HandleTableSnapshot {
        process_id: 1,
        max_slots: 2,
        max_generation: 2,
        slots: bad_slots,
    };
    assert_eq!(
        HandleTable::restore(&bad_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // Exhaust slot 1 on restored table -> further allocation fails closed with SlotsExhausted.
    mgr.release(&mut ledger, restored, h1_g1, &mut budget)
        .unwrap();
    let h1_g2 = mgr
        .create_object(
            &mut ledger,
            restored,
            0,
            CreateOptions::value_cell(40),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(h1_g2, HandleValue::new(1, 2));
    mgr.release(&mut ledger, restored, h1_g2, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.create_object(
            &mut ledger,
            restored,
            0,
            CreateOptions::value_cell(50),
            None,
            &mut budget,
        ),
        Err(ObjectError::SlotsExhausted)
    );

    // Restoring a snapshot where an Empty slot sits at max_generation automatically retires it.
    let mut boundary_slots = fos_nucleus_collections::FallibleVec::new();
    boundary_slots
        .try_push(
            HandleSlot {
                high_water_generation: 2,
                state: SlotState::Empty,
            },
            &mut budget,
        )
        .unwrap();
    snap.slots = boundary_slots;
    snap.max_slots = 1;
    let boundary_table = HandleTable::restore(&snap, &mut budget).unwrap();
    assert_eq!(boundary_table.retired_exhausted_count(), 1);
    assert_eq!(boundary_table.slots()[0].state, SlotState::RetiredExhausted);
}

/// `fos-07u` + `fos-umt`: pre-state admissibility order, type/rights checks, monotone
/// duplication, atomic replace, cross-region transfer preserving home, and OOM rollback.
#[test]
fn fos_07u_umt_lookup_order_attenuation_transfer_and_oom_rollback() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let peer = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 32, u64::MAX, &mut budget).unwrap();

    let h = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(123, 1),
            None,
            &mut budget,
        )
        .unwrap();

    // Wrong kind rejected cleanly after live/phase checks.
    assert_eq!(
        mgr.authorize(&ledger, table, h, Some(ObjectKind::Socket), Rights::READ),
        Err(ObjectError::WrongObjectKind)
    );

    // Duplicate with mask attempting to mint EXECUTE fails to add EXECUTE (strict intersection).
    let ro = mgr
        .duplicate(
            &mut ledger,
            table,
            h,
            Rights::READ.union(Rights::TRANSFER).union(Rights::EXECUTE),
            &mut budget,
        )
        .unwrap();
    let ro_entry = mgr.table(table).unwrap().lookup_raw(ro).unwrap();
    assert_eq!(ro_entry.rights, Rights::READ.union(Rights::TRANSFER));
    assert_eq!(
        mgr.write_value(&ledger, table, ro, 999),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(mgr.read_value(&ledger, table, ro), Ok(123));

    // Transfer to peer moves entry charge (1 mem, 1 teardown) without moving object home.
    let moved = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: ro,
                dst_table: table,
                dst_region: peer,
                mask: None,
            },
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.read_value(&ledger, table, ro),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.objects()[0].home, home);
    assert_eq!(ledger.region(peer).unwrap().memory_local, 1);
    assert_eq!(ledger.region(home).unwrap().memory_local, 3); // 1 obj + 1 page + 1 orig slot

    // Pre-state admissibility order: Draining allows cleanup READ/WRITE/REVOKE, blocks TRANSFER/DUPLICATE.
    ledger.set_phase(peer, RegionPhase::Draining).unwrap();
    assert_eq!(mgr.read_value(&ledger, table, moved), Ok(123));
    assert_eq!(
        mgr.transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: moved,
                dst_table: table,
                dst_region: home,
                mask: None,
            },
            &mut budget,
        ),
        Err(ObjectError::RegionClosing)
    );
    ledger.set_cleanup_fenced(peer, true).unwrap();
    assert_eq!(
        mgr.read_value(&ledger, table, moved),
        Err(ObjectError::RegionClosing)
    );
    ledger.set_cleanup_fenced(peer, false).unwrap();
    ledger.set_phase(peer, RegionPhase::Open).unwrap();

    // Atomic handle_replace advances generation and retires old handle.
    let replaced = mgr
        .replace(&mut ledger, table, moved, Rights::READ, &mut budget)
        .unwrap();
    assert_ne!(replaced, moved);
    assert_eq!(
        mgr.read_value(&ledger, table, moved),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.read_value(&ledger, table, replaced), Ok(123));

    // One-shot / non-duplicable / non-transferable kinds enforce §A.3 restrictions.
    let mut keeper_opts = CreateOptions::value_cell(0);
    keeper_opts.kind = ObjectKind::PtyKeeper;
    keeper_opts.initial_rights = Rights::DUPLICATE;
    assert_eq!(
        mgr.create_object(&mut ledger, table, home, keeper_opts, None, &mut budget),
        Err(ObjectError::RightsDenied)
    );
    keeper_opts.initial_rights = Rights::INSPECT;
    let keeper_h = mgr
        .create_object(&mut ledger, table, home, keeper_opts, None, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.duplicate(&mut ledger, table, keeper_h, Rights::INSPECT, &mut budget),
        Err(ObjectError::RightsDenied)
    );

    // Injected OOM on first allocation rolls back completely with zero state/budget drift.
    let mut oom = AllocBudget::fail_on(1);
    let snap_home = ledger.region(home).unwrap().clone();
    let obj_count_before = mgr.objects().len();
    let table2 = mgr.create_table(2, 16, u64::MAX, &mut budget).unwrap();
    assert_eq!(
        mgr.create_object(
            &mut ledger,
            table2,
            home,
            CreateOptions::value_cell(55),
            None,
            &mut oom,
        ),
        Err(ObjectError::OutOfMemory)
    );
    assert_eq!(ledger.region(home).unwrap(), &snap_home);
    assert_eq!(mgr.objects().len(), obj_count_before);
    assert_eq!(mgr.table(table2).unwrap().occupied_count(), 0);
}

/// `fos-58i` + `fos-heu`: bounded selective revocation chain (depth 4), `UNMAPS` requirement,
/// sticky `RETIRED` signal, stalled DMA quarantine, whole-object revocation, and 3-way closer race.
#[test]
fn fos_58i_heu_selective_and_whole_object_revocation_and_concurrent_race() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(128, 128, 300, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 64, 64, 128, &mut budget).unwrap();
    let borrower = ledger.open_child(0, 1, 64, 64, 128, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 64, u64::MAX, &mut budget).unwrap();

    let root_h = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(88, 2),
            None,
            &mut budget,
        )
        .unwrap();

    // Non-UNMAPS cell cannot authorize persistent mappings/DMA (§7.2).
    let (no_unmap_h, _no_unmap_rev) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            root_h,
            Rights::DEFAULT_REHOMEABLE,
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: no_unmap_h,
                consumer_region: borrower,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::UnmapsRequired)
    );

    // Derive to MAX_REVOCATION_CHAIN_DEPTH (4) with UNMAPS; 5th fails with RevocationDepthExceeded.
    let mut cur = root_h;
    let mut revokers = Vec::new();
    for depth in 1..=MAX_REVOCATION_CHAIN_DEPTH {
        let (next_h, rev_h) = mgr
            .derive_revocable(
                &mut ledger,
                table,
                cur,
                Rights::DEFAULT_REHOMEABLE,
                DeriveOptions { unmaps: true },
                &mut budget,
            )
            .unwrap();
        let entry = mgr.table(table).unwrap().lookup_raw(next_h).unwrap();
        assert_eq!(entry.revocation_chain.len(), depth);
        assert!(!entry.rights.contains(Rights::REHOME));
        cur = next_h;
        revokers.push(rev_h);
    }
    assert_eq!(
        mgr.derive_revocable(
            &mut ledger,
            table,
            cur,
            Rights::READ,
            DeriveOptions { unmaps: true },
            &mut budget,
        ),
        Err(ObjectError::RevocationDepthExceeded)
    );

    // Register 2 consumers through depth-4 handle: one normal mapping, one stalled DMA.
    let c_map = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: cur,
                consumer_region: borrower,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();
    let c_dma = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: cur,
                consumer_region: borrower,
                kind: ConsumerKind::DeviceDma,
                dma_stalled: true,
            },
            &mut budget,
        )
        .unwrap();

    // Revoke depth-2 ancestor cell: fences immediately, tears down c_map, stays Draining for stalled c_dma!
    let outcome1 = mgr
        .revoke_cell(&mut ledger, table, revokers[1], 16, &mut budget)
        .unwrap();
    assert_eq!(outcome1, RevokeOutcome::Draining);
    assert!(!mgr.revoker_is_retired(&ledger, table, revokers[1]).unwrap());
    assert_eq!(
        mgr.read_value(&ledger, table, cur),
        Err(ObjectError::Revoked)
    );
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: cur,
                consumer_region: borrower,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::Revoked)
    );
    assert_eq!(mgr.read_value(&ledger, table, root_h), Ok(88));
    assert!(!mgr.consumers()[c_map].active);
    assert_eq!(
        mgr.consumers()[c_map].ticket_claimant,
        Some(TicketClaimant::SelectiveRevoke)
    );
    assert!(mgr.consumers()[c_dma].active);

    // Retrying revoke_cell while DMA is still stalled preserves quarantine (never false Retired).
    assert_eq!(
        mgr.revoke_cell(&mut ledger, table, revokers[1], 16, &mut budget),
        Ok(RevokeOutcome::Draining)
    );
    assert!(!mgr.revoker_is_retired(&ledger, table, revokers[1]).unwrap());

    // Quiesce DMA and drain -> transitions to sticky RETIRED, zero surviving consumers on cell!
    mgr.quiesce_consumer_dma(c_dma).unwrap();
    assert_eq!(
        mgr.revoke_cell(&mut ledger, table, revokers[1], 16, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert!(mgr.revoker_is_retired(&ledger, table, revokers[1]).unwrap());
    let rev1_obj_id = mgr
        .table(table)
        .unwrap()
        .lookup_raw(revokers[1])
        .unwrap()
        .object_id;
    let rev1_cell_id = mgr.objects()[rev1_obj_id].revoker_target_cell.unwrap();
    assert_eq!(mgr.cells()[rev1_cell_id].state, CellDrainState::Retired);
    assert_eq!(mgr.census().active_consumers_on_revoked_cells, 0);

    // Multi-threaded Miri weak-memory race: publish_grant vs whole_object_revoke vs
    // selective_revoke vs consumer_close across RACE_MAPPINGS (5,000 native / 48 Miri).
    let atomic = Arc::new(AtomicRevocationObject::try_new(RACE_MAPPINGS, &mut budget).unwrap());
    let half = RACE_MAPPINGS / 2;
    for s in 0..half {
        atomic.publish_grant(s, 1, s % 8 == 0).unwrap();
    }
    let a_pub = Arc::clone(&atomic);
    let a_rev = Arc::clone(&atomic);
    let a_sel = Arc::clone(&atomic);
    let a_con = Arc::clone(&atomic);

    let t1 = thread::spawn(move || {
        let mut ok = 0usize;
        for s in half..RACE_MAPPINGS {
            match a_pub.publish_grant(s, 1, false) {
                Ok(_) => ok += 1,
                Err(ObjectError::Revoked) => {}
                Err(e) => panic!("unexpected publish error: {e:?}"),
            }
        }
        ok
    });
    let t2 = thread::spawn(move || a_rev.revoke_whole_object());
    let t3 = thread::spawn(move || a_sel.revoke_selective());
    let t4 = thread::spawn(move || a_con.consumer_close_range(0, RACE_MAPPINGS));

    let pub_ok = t1.join().unwrap();
    let (gen_after, c_home, _) = t2.join().unwrap();
    let (_, c_sel) = t3.join().unwrap();
    let c_con = t4.join().unwrap();

    for s in 0..half {
        atomic.quiesce_dma(s);
    }
    let (drain_gen, c_drain, stalled_after) = atomic.revoke_whole_object();
    let (final_sel, c_sel2) = atomic.revoke_selective();

    let (tot_pub, tot_claimed) = atomic.totals();
    assert_eq!(gen_after, 2);
    assert_eq!(drain_gen, 2);
    assert_eq!(stalled_after, 0);
    assert_eq!(atomic.remaining_active_mappings(), 0);
    assert_eq!(tot_pub, half + pub_ok);
    assert_eq!(tot_claimed, tot_pub);
    assert_eq!(c_home + c_sel + c_con + c_drain + c_sel2, tot_pub);
    assert_eq!(final_sel, RevokeOutcome::Retired);
    assert!(atomic.cell_retired());
}

/// `fos-574`: atomic `object_rehome` (ascending lock order, unfunded refusal, consumer debit
/// invariance, pinned/custody/revocation-cell denial) separated from `handle_rehome`.
#[test]
fn fos_574_object_rehome_and_handle_rehome_separation() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let parent = ledger.open_child(0, 9, 32, 32, 32, &mut budget).unwrap();
    let child_a = ledger
        .open_child(parent, 9, 12, 12, 12, &mut budget)
        .unwrap();
    let poor_b = ledger.open_child(parent, 9, 2, 2, 2, &mut budget).unwrap();
    let rich_c = ledger
        .open_child(parent, 9, 12, 12, 12, &mut budget)
        .unwrap();
    let other_proc = ledger.open_child(0, 99, 12, 12, 12, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(9, 32, u64::MAX, &mut budget).unwrap();

    let mem = mgr
        .create_object(
            &mut ledger,
            table,
            child_a,
            CreateOptions::memory_object(7, 3),
            None,
            &mut budget,
        )
        .unwrap();

    // Register a foreign mapping funded by `poor_b` (1 mem + 1 teardown).
    // Object rehome MUST NOT shift `poor_b`'s consumer debit (§7.5)!
    let _cid = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: mem,
                consumer_region: poor_b,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();
    let poor_b_mem_before = ledger.region(poor_b).unwrap().memory_local;
    let poor_b_prot_before = ledger.region(poor_b).unwrap().cpu_protected;

    // Unfunded object_rehome -> BudgetExhausted with zero state change.
    assert_eq!(
        mgr.object_rehome(&mut ledger, table, mem, poor_b, &mut budget),
        Err(ObjectError::BudgetExhausted)
    );
    assert_eq!(mgr.objects()[0].home, child_a);

    // Pinned object denies REHOME even at creation.
    let mut pinned_opts = CreateOptions::memory_object(1, 0);
    pinned_opts.pinned = true;
    assert_eq!(
        mgr.create_object(&mut ledger, table, child_a, pinned_opts, None, &mut budget),
        Err(ObjectError::NotRehomeable)
    );

    // Funded object_rehome from child_a -> rich_c moves 4 mem + 1 teardown; poor_b debit unchanged!
    let a_mem_before = ledger.region(child_a).unwrap().memory_local;
    mgr.object_rehome(&mut ledger, table, mem, rich_c, &mut budget)
        .unwrap();
    assert_eq!(mgr.objects()[0].home, rich_c);
    assert_eq!(
        ledger.region(child_a).unwrap().memory_local,
        a_mem_before - 4
    );
    assert_eq!(ledger.region(rich_c).unwrap().memory_local, 4);
    assert_eq!(
        ledger.region(poor_b).unwrap().memory_local,
        poor_b_mem_before
    );
    assert_eq!(
        ledger.region(poor_b).unwrap().cpu_protected,
        poor_b_prot_before
    );

    // Reverse rehome rich_c -> child_a exercises descending `(src > dst)` ascending-lock ordering!
    mgr.object_rehome(&mut ledger, table, mem, child_a, &mut budget)
        .unwrap();
    assert_eq!(mgr.objects()[0].home, child_a);
    assert_eq!(ledger.region(rich_c).unwrap().memory_local, 0);

    // handle_rehome: requires ACCEPT_ENTRY on a surviving open same-process ancestor,
    // rejects non-ancestors, rejects other-process regions, and rejects borrowed/custody/one-shot entries.
    let parent_reg_h = mgr
        .create_object(
            &mut ledger,
            table,
            parent,
            CreateOptions {
                kind: ObjectKind::Region,
                initial_rights: Rights::ACCEPT_ENTRY,
                initial_value: 0,
                page_charge: 0,
                label: 0,
                pinned: false,
                custody_bound: false,
                sealed_executable: false,
                entry_flags: EntryFlags::ordinary(),
            },
            Some(parent),
            &mut budget,
        )
        .unwrap();
    let other_proc_reg_h = mgr
        .create_object(
            &mut ledger,
            table,
            other_proc,
            CreateOptions {
                kind: ObjectKind::Region,
                initial_rights: Rights::ACCEPT_ENTRY,
                initial_value: 0,
                page_charge: 0,
                label: 0,
                pinned: false,
                custody_bound: false,
                sealed_executable: false,
                entry_flags: EntryFlags::ordinary(),
            },
            Some(other_proc),
            &mut budget,
        )
        .unwrap();

    assert_eq!(
        mgr.handle_rehome(&mut ledger, table, mem, other_proc_reg_h, &mut budget),
        Err(ObjectError::EntryNotRehomeable)
    );

    let mut borrowed_opts = CreateOptions::value_cell(9);
    borrowed_opts.entry_flags.borrowed = true;
    let borrowed_h = mgr
        .create_object(
            &mut ledger,
            table,
            child_a,
            borrowed_opts,
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.handle_rehome(&mut ledger, table, borrowed_h, parent_reg_h, &mut budget),
        Err(ObjectError::EntryNotRehomeable)
    );

    // Eligible entry promotes ONLY its 1-unit slot liability from child_a to parent,
    // leaving object home at child_a and preserving slot generation!
    let orig_gen = mem.generation;
    mgr.handle_rehome(&mut ledger, table, mem, parent_reg_h, &mut budget)
        .unwrap();
    let promoted = mgr.table(table).unwrap().lookup_raw(mem).unwrap();
    assert_eq!(promoted.owner, parent);
    assert_eq!(promoted.slot_generation, orig_gen);
    assert_eq!(mgr.objects()[0].home, child_a);
    assert!(
        mgr.events()
            .iter()
            .any(|e| matches!(e, LinearizationEvent::HandleRehomed { .. }))
    );
    assert!(
        mgr.events()
            .iter()
            .any(|e| matches!(e, LinearizationEvent::ObjectRehomed { .. }))
    );
}

/// `fos-93u`: randomized capability-monotonicity, authority-trace, and census fuzz campaign.
#[test]
fn fos_93u_fuzz_handle_calls_finds_no_rights_gain_and_preserves_census() {
    let mut budget = AllocBudget::unlimited();
    let mut rng = SplitMix64(0xCAFE_BEEF_0001);
    let mut ledger = SimpleRegionLedger::new_root(1024, 1024, 2048, true, &mut budget).unwrap();
    let r1 = ledger.open_child(0, 1, 256, 256, 512, &mut budget).unwrap();
    let r2 = ledger.open_child(0, 1, 256, 256, 512, &mut budget).unwrap();
    let regions = [0usize, r1, r2];

    let mut mgr = ObjectManager::new(false);
    let table = mgr.create_table(1, 256, u64::MAX, &mut budget).unwrap();
    let mut live: Vec<(HandleValue, Rights)> = Vec::new();
    let mut revokers: Vec<HandleValue> = Vec::new();

    for _ in 0..FUZZ_STEPS {
        match rng.next_u64() % 7 {
            0 => {
                let r = regions[(rng.next_u64() as usize) % regions.len()];
                let mask = Rights::from_bits(rng.next_u64() & Rights::DEFAULT_REHOMEABLE.bits());
                let mut opts = CreateOptions::memory_object(rng.next_u64(), 0);
                opts.initial_rights = mask;
                if let Ok(h) = mgr.create_object(&mut ledger, table, r, opts, None, &mut budget) {
                    let actual = mgr.table(table).unwrap().lookup_raw(h).unwrap().rights;
                    assert!(actual.is_subset_of(mask));
                    assert!(!actual.contains(Rights::EXECUTE));
                    live.push((h, actual));
                }
            }
            1 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let req = Rights::from_bits(rng.next_u64());
                if let Ok(nh) = mgr.duplicate(&mut ledger, table, h, req, &mut budget) {
                    let actual = mgr.table(table).unwrap().lookup_raw(nh).unwrap().rights;
                    assert!(actual.is_subset_of(parent_rights));
                    assert!(actual.is_subset_of(req));
                    live.push((nh, actual));
                }
            }
            2 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let dst = regions[(rng.next_u64() as usize) % regions.len()];
                let req = Rights::from_bits(rng.next_u64());
                if let Ok(nh) = mgr.transfer(
                    &mut ledger,
                    TransferSpec {
                        src_table: table,
                        handle: h,
                        dst_table: table,
                        dst_region: dst,
                        mask: Some(req),
                    },
                    &mut budget,
                ) {
                    let actual = mgr.table(table).unwrap().lookup_raw(nh).unwrap().rights;
                    assert!(actual.is_subset_of(parent_rights));
                    assert!(actual.is_subset_of(req));
                    live[idx] = (nh, actual);
                }
            }
            3 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let req = Rights::from_bits(rng.next_u64());
                let unmaps = (rng.next_u64() & 1) == 1;
                if let Ok((dh, rh)) = mgr.derive_revocable(
                    &mut ledger,
                    table,
                    h,
                    req,
                    DeriveOptions { unmaps },
                    &mut budget,
                ) {
                    let entry = mgr.table(table).unwrap().lookup_raw(dh).unwrap();
                    assert!(entry.rights.is_subset_of(parent_rights));
                    assert!(!entry.rights.contains(Rights::REHOME));
                    assert!(entry.revocation_chain.len() <= MAX_REVOCATION_CHAIN_DEPTH);
                    live.push((dh, entry.rights));
                    revokers.push(rh);
                }
            }
            4 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live[idx];
                let r = regions[(rng.next_u64() as usize) % regions.len()];
                let _ = mgr.register_consumer(
                    &mut ledger,
                    ConsumerSpec {
                        table_id: table,
                        handle: h,
                        consumer_region: r,
                        kind: ConsumerKind::Mapping,
                        dma_stalled: false,
                    },
                    &mut budget,
                );
            }
            5 if !revokers.is_empty() => {
                let idx = (rng.next_u64() as usize) % revokers.len();
                let _ = mgr.revoke_cell(&mut ledger, table, revokers[idx], 64, &mut budget);
            }
            6 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live.swap_remove(idx);
                let _ = mgr.revoke_whole_object(&mut ledger, table, h, 64, &mut budget);
                let _ = mgr.release(&mut ledger, table, h, &mut budget);
            }
            _ => {}
        }
    }

    assert_eq!(
        mgr.read_value(&ledger, table, HandleValue::new(999, 1)),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(
        mgr.read_value(&ledger, table, HandleValue::new(0, 999_999)),
        Err(ObjectError::StaleHandle)
    );

    let census = mgr.census();
    assert_eq!(census.active_consumers_on_revoked_objects, 0);
    assert_eq!(census.active_consumers_on_revoked_cells, 0);
    assert_eq!(census.unclaimed_tickets_on_removed_consumers, 0);
    let _ = SlotGeneration(1);
}

/// Pass-1 fresh-eyes regression suite:
/// - `register_consumer(IoBuffer)` refused when owner or home is `Draining`
/// - `replace` advances generation in-place on a 1-slot full table, and fails closed at boundary
/// - `clean_region` reports `InUse` (never false `Retired`) while DMA is stalled
#[test]
fn pass1_fresh_eyes_regressions_replace_io_buffer_drain_and_stalled_region_retire() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let peer = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let full_table = mgr.create_table(1, 1, 2, &mut budget).unwrap();
    let h1 = mgr
        .create_object(
            &mut ledger,
            full_table,
            home,
            CreateOptions::memory_object(99, 0),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(h1, HandleValue::new(0, 1));

    // In-place replace works even though the 1-slot table is 100% occupied!
    let h2 = mgr
        .replace(
            &mut ledger,
            full_table,
            h1,
            Rights::READ.union(Rights::DMA_READ),
            &mut budget,
        )
        .unwrap();
    assert_eq!(h2, HandleValue::new(0, 2));
    assert_eq!(
        mgr.read_value(&ledger, full_table, h1),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.read_value(&ledger, full_table, h2), Ok(99));

    // Replacing again at max_generation=2 with no other free slot fails closed without consuming h2!
    assert_eq!(
        mgr.replace(&mut ledger, full_table, h2, Rights::READ, &mut budget),
        Err(ObjectError::SlotsExhausted)
    );
    assert_eq!(mgr.read_value(&ledger, full_table, h2), Ok(99));

    // IoBuffer registration MUST fail closed when home is Draining (no new authority during drain!).
    ledger.set_phase(home, RegionPhase::Draining).unwrap();
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: full_table,
                handle: h2,
                consumer_region: peer,
                kind: ConsumerKind::IoBuffer,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::RegionClosing)
    );
    ledger.set_phase(home, RegionPhase::Open).unwrap();

    // Stalled DMA keeps the cleanup of the region at its consumers until DMA quiesces!
    let mut place = CleanupPlace::Start;
    let dma_id = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: full_table,
                handle: h2,
                consumer_region: peer,
                kind: ConsumerKind::DeviceDma,
                dma_stalled: true,
            },
            &mut budget,
        )
        .unwrap();
    // 1 base region teardown unit + (1 object, 1 teardown) + (1 handle, 1 teardown).
    let home_pre = ledger.region(home).unwrap();
    assert_eq!(home_pre.memory_local, 2);
    assert_eq!(home_pre.cpu_protected, 3);
    assert_eq!(home_pre.cpu_spent, 0);
    // A region is cleaned up in Finalizing only, and what it ends with there is spent.
    ledger.set_phase(home, RegionPhase::Finalizing).unwrap();
    assert_eq!(
        mgr.clean_region(&mut ledger, home, &mut place, usize::MAX, &mut budget),
        Ok(Cleanup::InUse)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 1);
    // Retiring `home`'s handle while DMA is still stalled must release the handle's `memory_local`
    // and spend its prepaid teardown unit once without leaking or double-charging on retry.
    let home_draining = ledger.region(home).unwrap();
    assert_eq!(home_draining.memory_local, 1);
    assert_eq!(home_draining.cpu_protected, 2);
    assert_eq!(home_draining.cpu_spent, 1);

    mgr.quiesce_consumer_dma(dma_id).unwrap();
    assert_eq!(
        mgr.clean_region(&mut ledger, home, &mut place, usize::MAX, &mut budget),
        Ok(Cleanup::Retired)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);
    // With its last consumer the object itself is gone, and the home pays only for its own end.
    let home_retired = ledger.region(home).unwrap();
    assert_eq!(home_retired.memory_local, 0);
    assert_eq!(home_retired.cpu_protected, 1);
    assert_eq!(home_retired.cpu_spent, 2);

    // Pass-2 fresh-eyes regressions:
    // 1. Corrupt RetiredExhausted snapshot with high_water < max_generation MUST fail closed.
    let mut bad_retired_slots = fos_nucleus_collections::FallibleVec::new();
    bad_retired_slots
        .try_push(
            HandleSlot {
                high_water_generation: 1,
                state: SlotState::RetiredExhausted,
            },
            &mut budget,
        )
        .unwrap();
    let bad_retired_snap = HandleTableSnapshot {
        process_id: 1,
        max_slots: 1,
        max_generation: 5,
        slots: bad_retired_slots,
    };
    assert_eq!(
        HandleTable::restore(&bad_retired_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 2. ObjectManager::restore_table validates dangling object_id and reconciles refcount.
    let t_ref = mgr.create_table(1, 4, u64::MAX, &mut budget).unwrap();
    let h_ref = mgr
        .create_object(
            &mut ledger,
            t_ref,
            peer,
            CreateOptions::value_cell(1234),
            None,
            &mut budget,
        )
        .unwrap();
    let ref_oid = mgr
        .table(t_ref)
        .unwrap()
        .lookup_raw(h_ref)
        .unwrap()
        .object_id;
    assert_eq!(mgr.objects()[ref_oid].refcount, 1);
    let good_snap = mgr.snapshot_table(t_ref, &mut budget).unwrap();
    let restored_t = mgr.restore_table(&ledger, &good_snap, &mut budget).unwrap();
    assert_eq!(mgr.objects()[ref_oid].refcount, 2);
    mgr.release(&mut ledger, restored_t, h_ref, &mut budget)
        .unwrap();
    // Releasing restored copy drops refcount 2 -> 1 without prematurely retiring live object in t_ref!
    assert_eq!(mgr.objects()[ref_oid].refcount, 1);
    assert!(!mgr.objects()[ref_oid].retired);

    let mut dangling_snap = good_snap;
    if let SlotState::Occupied(ref mut entry) = dangling_snap.slots.get_mut(0).unwrap().state {
        entry.object_id = 9999;
    }
    assert_eq!(
        mgr.restore_table(&ledger, &dangling_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 3. ObjectKind::Region requires a valid existing region_target; non-Region rejects region_target.
    let reg_opts = CreateOptions {
        kind: ObjectKind::Region,
        initial_rights: Rights::INSPECT,
        initial_value: 0,
        page_charge: 0,
        label: 0,
        pinned: false,
        custody_bound: false,
        sealed_executable: false,
        entry_flags: EntryFlags::ordinary(),
    };
    assert_eq!(
        mgr.create_object(&mut ledger, t_ref, peer, reg_opts, None, &mut budget),
        Err(ObjectError::NoRegion)
    );
    assert_eq!(
        mgr.create_object(&mut ledger, t_ref, peer, reg_opts, Some(9999), &mut budget),
        Err(ObjectError::NoRegion)
    );
    assert_eq!(
        mgr.create_object(
            &mut ledger,
            t_ref,
            peer,
            CreateOptions::value_cell(1),
            Some(peer),
            &mut budget,
        ),
        Err(ObjectError::WrongObjectKind)
    );

    // Pass-3 fresh-eyes regressions:
    // 1. Releasing the last handle while a consumer is active defers retirement until the last
    //    consumer drains, then retires the object and emits `FinalReferenceRetired` once.
    let t_p3 = mgr.create_table(1, 8, u64::MAX, &mut budget).unwrap();
    let h_p3 = mgr
        .create_object(
            &mut ledger,
            t_p3,
            peer,
            CreateOptions::memory_object(42, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let p3_oid = mgr.table(t_p3).unwrap().lookup_raw(h_p3).unwrap().object_id;
    let _p3_c = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: t_p3,
                handle: h_p3,
                consumer_region: peer,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();
    let retired_snap_before_release = mgr.snapshot_table(t_p3, &mut budget).unwrap();
    mgr.release(&mut ledger, t_p3, h_p3, &mut budget).unwrap();
    assert_eq!(mgr.objects()[p3_oid].refcount, 0);
    assert_eq!(mgr.objects()[p3_oid].active_consumers, 1);
    assert!(!mgr.objects()[p3_oid].retired);
    assert_eq!(
        mgr.teardown_region_consumers(&mut ledger, peer, 8, &mut budget),
        Ok(1)
    );
    assert_eq!(mgr.objects()[p3_oid].active_consumers, 0);
    assert!(mgr.objects()[p3_oid].retired);
    assert!(mgr.events().iter().any(|e| matches!(
        e,
        LinearizationEvent::FinalReferenceRetired { object_id, home }
            if *object_id == p3_oid && *home == peer
    )));

    // 2. Restoring a snapshot referencing an already-retired (even unrevoked) object MUST fail
    //    closed with `InvalidSnapshot` instead of resurrecting a live handle to retired memory.
    assert_eq!(
        mgr.restore_table(&ledger, &retired_snap_before_release, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 3. Restoring a snapshot whose revocation chain references a cell belonging to a different
    //    object MUST fail closed with `InvalidSnapshot`.
    let h_a = mgr
        .create_object(
            &mut ledger,
            t_p3,
            peer,
            CreateOptions::memory_object(11, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let h_b = mgr
        .create_object(
            &mut ledger,
            t_p3,
            peer,
            CreateOptions::memory_object(22, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let (h_a_der, _rev_a) = mgr
        .derive_revocable(
            &mut ledger,
            t_p3,
            h_a,
            Rights::READ,
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    let a_cell_id = mgr
        .table(t_p3)
        .unwrap()
        .lookup_raw(h_a_der)
        .unwrap()
        .revocation_chain
        .as_slice()[0];
    let mut cross_cell_snap = mgr.snapshot_table(t_p3, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) =
        cross_cell_snap.slots.get_mut(h_b.slot).unwrap().state
    {
        entry.revocation_chain = entry.revocation_chain.try_push(a_cell_id).unwrap();
    }
    assert_eq!(
        mgr.restore_table(&ledger, &cross_cell_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 4. `AtomicRevocationObject::is_grant_live` returns false once a grant is closed by consumer.
    let atomic_live = AtomicRevocationObject::try_new(2, &mut budget).unwrap();
    atomic_live.publish_grant(0, 1, false).unwrap();
    assert!(atomic_live.is_grant_live(0, 1));
    assert_eq!(atomic_live.consumer_close_range(0, 1), 1);
    assert!(!atomic_live.is_grant_live(0, 1));

    // Pass-4 fresh-eyes regressions:
    // `ObjectManager::restore_table` MUST reject snapshots that smuggle forbidden capability
    // rights (`EXECUTE` on non-sealed object, `REHOME` on revocable/non-allowlisted object, or
    // `DUPLICATE` on a one-shot/non-duplicable kind).
    let mut exec_smuggle = mgr.snapshot_table(t_p3, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) = exec_smuggle.slots.get_mut(h_a.slot).unwrap().state
    {
        entry.rights = entry.rights.union(Rights::EXECUTE);
    }
    assert_eq!(
        mgr.restore_table(&ledger, &exec_smuggle, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );
    let mut rehome_smuggle = mgr.snapshot_table(t_p3, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) =
        rehome_smuggle.slots.get_mut(h_a_der.slot).unwrap().state
    {
        entry.rights = entry.rights.union(Rights::REHOME);
    }
    assert_eq!(
        mgr.restore_table(&ledger, &rehome_smuggle, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // Pass-5 fresh-eyes regressions:
    // 1. DEC-25 / FOS-INV-03 (W^X): sealed executables reject WRITE/MAP_WRITE/DMA_WRITE at
    //    creation and on snapshot restore, and non-MemoryObject rejects sealed_executable=true.
    let p5_region = ledger.open_child(0, 1, 24, 24, 24, &mut budget).unwrap();
    let t_p5 = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    for bad_write in [Rights::WRITE, Rights::MAP_WRITE, Rights::DMA_WRITE] {
        let mut wx = CreateOptions::memory_object(1, 0);
        wx.sealed_executable = true;
        wx.initial_rights = Rights::READ.union(Rights::EXECUTE).union(bad_write);
        assert_eq!(
            mgr.create_object(&mut ledger, t_p5, p5_region, wx, None, &mut budget),
            Err(ObjectError::ExecuteDenied)
        );
        let mut sealed_w = CreateOptions::memory_object(1, 0);
        sealed_w.sealed_executable = true;
        sealed_w.initial_rights = Rights::READ.union(bad_write);
        assert_eq!(
            mgr.create_object(&mut ledger, t_p5, p5_region, sealed_w, None, &mut budget),
            Err(ObjectError::ExecuteDenied)
        );
    }
    let mut bad_kind_sealed = CreateOptions::value_cell(1);
    bad_kind_sealed.sealed_executable = true;
    bad_kind_sealed.initial_rights = Rights::READ;
    assert_eq!(
        mgr.create_object(
            &mut ledger,
            t_p5,
            p5_region,
            bad_kind_sealed,
            None,
            &mut budget
        ),
        Err(ObjectError::ExecuteDenied)
    );

    let mut clean_exec = CreateOptions::memory_object(7, 0);
    clean_exec.sealed_executable = true;
    clean_exec.initial_rights = Rights::READ.union(Rights::EXECUTE);
    let h_exec = mgr
        .create_object(&mut ledger, t_p5, p5_region, clean_exec, None, &mut budget)
        .unwrap();
    let mut wx_snap = mgr.snapshot_table(t_p5, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) = wx_snap.slots.get_mut(h_exec.slot).unwrap().state {
        entry.rights = entry.rights.union(Rights::MAP_WRITE);
    }
    assert_eq!(
        mgr.restore_table(&ledger, &wx_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 2. Snapshot restore MUST reject revocation-chain ancestor stripping (e.g., removing a
    //    revoked outer cell from `[C1, C2]` to resurrect `[C2]`) and stripped confinement flags.
    let h_p5_mem = mgr
        .create_object(
            &mut ledger,
            t_p5,
            p5_region,
            CreateOptions::memory_object(19, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let (h_outer, rev_outer) = mgr
        .derive_revocable(
            &mut ledger,
            t_p5,
            h_p5_mem,
            Rights::READ
                .union(Rights::DUPLICATE)
                .union(Rights::DERIVE_REVOCABLE),
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    let (h_inner, _rev_inner) = mgr
        .derive_revocable(
            &mut ledger,
            t_p5,
            h_outer,
            Rights::READ,
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    let inner_cell_id = mgr
        .table(t_p5)
        .unwrap()
        .lookup_raw(h_inner)
        .unwrap()
        .revocation_chain
        .as_slice()[1];
    assert_eq!(
        mgr.revoke_cell(&mut ledger, t_p5, rev_outer, 8, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    let mut stripped_chain = mgr.snapshot_table(t_p5, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) =
        stripped_chain.slots.get_mut(h_inner.slot).unwrap().state
    {
        entry.revocation_chain = fos_nucleus_object::RevocationChain::empty()
            .try_push(inner_cell_id)
            .unwrap();
    }
    assert_eq!(
        mgr.restore_table(&ledger, &stripped_chain, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 3. EntryFlags confinement: nondelegable/one_shot/borrowed/per_activation/custody_bound
    //    cannot bypass confinement via duplicate, derive_revocable, transfer, duplicate_to, or
    //    snapshot flag stripping.
    let t_other = mgr.create_table(2, 8, u64::MAX, &mut budget).unwrap();
    let mut nondeleg_opts = CreateOptions::value_cell(55);
    nondeleg_opts.entry_flags.nondelegable = true;
    nondeleg_opts.initial_rights = Rights::MODEL_ALL.union(Rights::DERIVE_REVOCABLE);
    let h_nondeleg = mgr
        .create_object(
            &mut ledger,
            t_p5,
            p5_region,
            nondeleg_opts,
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.duplicate(&mut ledger, t_p5, h_nondeleg, Rights::READ, &mut budget),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        mgr.derive_revocable(
            &mut ledger,
            t_p5,
            h_nondeleg,
            Rights::READ,
            DeriveOptions { unmaps: false },
            &mut budget
        ),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        mgr.transfer(
            &mut ledger,
            TransferSpec {
                src_table: t_p5,
                handle: h_nondeleg,
                dst_table: t_other,
                dst_region: p5_region,
                mask: None,
            },
            &mut budget
        ),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        mgr.duplicate_to(
            &mut ledger,
            TransferSpec {
                src_table: t_p5,
                handle: h_nondeleg,
                dst_table: t_other,
                dst_region: p5_region,
                mask: None,
            },
            &mut budget
        ),
        Err(ObjectError::RightsDenied)
    );

    let mut custody_opts = CreateOptions::value_cell(66);
    custody_opts.custody_bound = true;
    let h_custody = mgr
        .create_object(
            &mut ledger,
            t_p5,
            p5_region,
            custody_opts,
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.transfer(
            &mut ledger,
            TransferSpec {
                src_table: t_p5,
                handle: h_custody,
                dst_table: t_other,
                dst_region: p5_region,
                mask: None,
            },
            &mut budget
        ),
        Err(ObjectError::RightsDenied)
    );
    let mut stripped_flag = mgr.snapshot_table(t_p5, &mut budget).unwrap();
    if let SlotState::Occupied(ref mut entry) =
        stripped_flag.slots.get_mut(h_custody.slot).unwrap().state
    {
        entry.flags.custody_bound = false;
    }
    assert_eq!(
        mgr.restore_table(&ledger, &stripped_flag, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // Pass-7 fresh-eyes regressions (OBJ-1..OBJ-5):
    {
        let mut ledger = SimpleRegionLedger::new_root(128, 128, 128, true, &mut budget).unwrap();
        let mut mgr = ObjectManager::new(true);
        let r_p7_home = ledger.open_child(0, 7, 32, 32, 32, &mut budget).unwrap();
        let r_p7_peer = ledger.open_child(0, 7, 32, 32, 32, &mut budget).unwrap();
        let t_p7_home = mgr.create_table(7, 16, u64::MAX, &mut budget).unwrap();
        let t_p7_peer = mgr.create_table(7, 16, u64::MAX, &mut budget).unwrap();

        // OBJ-1: DMA-stalled consumer ahead of unstalled mapping must not starve max_teardown_steps=1.
        let h_dma_obj = mgr
            .create_object(
                &mut ledger,
                t_p7_home,
                r_p7_home,
                CreateOptions::memory_object(701, 0),
                None,
                &mut budget,
            )
            .unwrap();
        let (h_dma_der, rev_dma_cell) = mgr
            .derive_revocable(
                &mut ledger,
                t_p7_home,
                h_dma_obj,
                Rights::READ.union(Rights::MAP_READ).union(Rights::DMA_READ),
                DeriveOptions { unmaps: true },
                &mut budget,
            )
            .unwrap();
        let c_stalled = mgr
            .register_consumer(
                &mut ledger,
                ConsumerSpec {
                    table_id: t_p7_home,
                    handle: h_dma_der,
                    consumer_region: r_p7_peer,
                    kind: ConsumerKind::DeviceDma,
                    dma_stalled: true,
                },
                &mut budget,
            )
            .unwrap();
        let _c_unstalled = mgr
            .register_consumer(
                &mut ledger,
                ConsumerSpec {
                    table_id: t_p7_home,
                    handle: h_dma_der,
                    consumer_region: r_p7_peer,
                    kind: ConsumerKind::Mapping,
                    dma_stalled: false,
                },
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.revoke_cell(&mut ledger, t_p7_home, rev_dma_cell, 1, &mut budget),
            Ok(RevokeOutcome::Draining)
        );
        // Unstalled mapping behind c_stalled MUST have been torn down in 1 step!
        assert_eq!(mgr.census().active_consumers_on_revoked_cells, 1);
        let _c_unstalled_whole = mgr
            .register_consumer(
                &mut ledger,
                ConsumerSpec {
                    table_id: t_p7_home,
                    handle: h_dma_obj,
                    consumer_region: r_p7_peer,
                    kind: ConsumerKind::Mapping,
                    dma_stalled: false,
                },
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.teardown_region_consumers(&mut ledger, r_p7_peer, 1, &mut budget),
            Ok(1)
        );
        let _c_unstalled_whole2 = mgr
            .register_consumer(
                &mut ledger,
                ConsumerSpec {
                    table_id: t_p7_home,
                    handle: h_dma_obj,
                    consumer_region: r_p7_peer,
                    kind: ConsumerKind::Mapping,
                    dma_stalled: false,
                },
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.revoke_whole_object(&mut ledger, t_p7_home, h_dma_obj, 1, &mut budget),
            Ok(RevokeOutcome::Draining)
        );
        assert_eq!(mgr.census().active_consumers_on_revoked_objects, 1);
        mgr.quiesce_consumer_dma(c_stalled).unwrap();
        assert_eq!(
            mgr.revoke_cell(&mut ledger, t_p7_home, rev_dma_cell, 1, &mut budget),
            Ok(RevokeOutcome::Retired)
        );
        assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);

        // OBJ-3: `object_rehome` must refuse EntryFlags-confined handles (borrowed/nondelegable).
        let mut b_rehome_opts = CreateOptions::memory_object(702, 0);
        b_rehome_opts.entry_flags.borrowed = true;
        let h_b_rehome = mgr
            .create_object(
                &mut ledger,
                t_p7_home,
                r_p7_home,
                b_rehome_opts,
                None,
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.object_rehome(&mut ledger, t_p7_home, h_b_rehome, r_p7_peer, &mut budget),
            Err(ObjectError::NotRehomeable)
        );
        let mut nd_rehome_opts = CreateOptions::memory_object(703, 0);
        nd_rehome_opts.entry_flags.nondelegable = true;
        let h_nd_rehome = mgr
            .create_object(
                &mut ledger,
                t_p7_home,
                r_p7_home,
                nd_rehome_opts,
                None,
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.object_rehome(&mut ledger, t_p7_home, h_nd_rehome, r_p7_peer, &mut budget),
            Err(ObjectError::NotRehomeable)
        );

        // OBJ-4: `revoke_cell` on an ancestor cell must also fence and retire descendant cells.
        let h_tree = mgr
            .create_object(
                &mut ledger,
                t_p7_home,
                r_p7_home,
                CreateOptions::memory_object(704, 0),
                None,
                &mut budget,
            )
            .unwrap();
        let (h_c1, rev_c1) = mgr
            .derive_revocable(
                &mut ledger,
                t_p7_home,
                h_tree,
                Rights::READ
                    .union(Rights::MAP_READ)
                    .union(Rights::DUPLICATE)
                    .union(Rights::DERIVE_REVOCABLE),
                DeriveOptions { unmaps: true },
                &mut budget,
            )
            .unwrap();
        let (h_c2, rev_c2) = mgr
            .derive_revocable(
                &mut ledger,
                t_p7_home,
                h_c1,
                Rights::READ.union(Rights::MAP_READ),
                DeriveOptions { unmaps: true },
                &mut budget,
            )
            .unwrap();
        let _c_desc = mgr
            .register_consumer(
                &mut ledger,
                ConsumerSpec {
                    table_id: t_p7_home,
                    handle: h_c2,
                    consumer_region: r_p7_peer,
                    kind: ConsumerKind::Mapping,
                    dma_stalled: false,
                },
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            mgr.revoke_cell(&mut ledger, t_p7_home, rev_c1, 8, &mut budget),
            Ok(RevokeOutcome::Retired)
        );
        assert_eq!(mgr.revoker_is_retired(&ledger, t_p7_home, rev_c1), Ok(true));
        assert_eq!(mgr.revoker_is_retired(&ledger, t_p7_home, rev_c2), Ok(true));

        // OBJ-5: releasing a `restore_table` handle must NOT refund uncharged region accounting.
        let h_snap_src = mgr
            .create_object(
                &mut ledger,
                t_p7_peer,
                r_p7_peer,
                CreateOptions::value_cell(705),
                None,
                &mut budget,
            )
            .unwrap();
        let snap_p7 = mgr.snapshot_table(t_p7_peer, &mut budget).unwrap();
        let t_p7_restored = mgr.restore_table(&ledger, &snap_p7, &mut budget).unwrap();
        let mem_before_restored_rel = ledger.region(r_p7_peer).unwrap().memory_local;
        let td_before_restored_rel = ledger.region(r_p7_peer).unwrap().cpu_protected;
        mgr.release(&mut ledger, t_p7_restored, h_snap_src, &mut budget)
            .unwrap();
        assert_eq!(
            ledger.region(r_p7_peer).unwrap().memory_local,
            mem_before_restored_rel
        );
        assert_eq!(
            ledger.region(r_p7_peer).unwrap().cpu_protected,
            td_before_restored_rel
        );
        // The last handle gives back its own unit and the one of the object.
        mgr.release(&mut ledger, t_p7_peer, h_snap_src, &mut budget)
            .unwrap();
        assert_eq!(
            ledger.region(r_p7_peer).unwrap().memory_local,
            mem_before_restored_rel - 2
        );
        assert_eq!(
            ledger.region(r_p7_peer).unwrap().cpu_protected,
            td_before_restored_rel - 2
        );

        // OBJ-2: `clean_region` must NOT mark an object retired while foreign handles live.
        let h_foreign_src = mgr
            .create_object(
                &mut ledger,
                t_p7_home,
                r_p7_home,
                CreateOptions::value_cell(706),
                None,
                &mut budget,
            )
            .unwrap();
        let oid_foreign = mgr
            .table(t_p7_home)
            .unwrap()
            .lookup_raw(h_foreign_src)
            .unwrap()
            .object_id;
        let h_foreign_peer = mgr
            .duplicate_to(
                &mut ledger,
                TransferSpec {
                    src_table: t_p7_home,
                    handle: h_foreign_src,
                    dst_table: t_p7_peer,
                    dst_region: r_p7_peer,
                    mask: Some(Rights::READ),
                },
                &mut budget,
            )
            .unwrap();
        ledger
            .set_phase(r_p7_home, RegionPhase::Finalizing)
            .unwrap();
        let mut place = CleanupPlace::Start;
        assert_eq!(
            mgr.clean_region(&mut ledger, r_p7_home, &mut place, usize::MAX, &mut budget),
            Ok(Cleanup::Retired)
        );
        assert_eq!(mgr.objects()[oid_foreign].refcount, 1);
        assert!(!mgr.objects()[oid_foreign].retired);
        assert!(
        !mgr.events().iter().any(|e| matches!(
            e,
            LinearizationEvent::FinalReferenceRetired { object_id, .. } if *object_id == oid_foreign
        )),
        "FinalReferenceRetired must not fire while foreign handle is still held"
    );
        mgr.release(&mut ledger, t_p7_peer, h_foreign_peer, &mut budget)
            .unwrap();
        assert_eq!(mgr.objects()[oid_foreign].refcount, 0);
        assert!(mgr.objects()[oid_foreign].retired);
        assert_eq!(
        mgr.events()
            .iter()
            .filter(|e| matches!(
                e,
                LinearizationEvent::FinalReferenceRetired { object_id, .. } if *object_id == oid_foreign
            ))
            .count(),
        1
    );
    }
}

/// `fos-vet`: two holders and one object through transfer, close and final
/// retirement. The entry owner moves to the receiver while the home stays, and
/// a bare object ID or another table's handle number names nothing.
#[test]
fn fos_vet_two_holders_trace_transfer_close_and_retirement_and_bare_ids_grant_nothing() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let receiver = ledger.open_child(0, 2, 16, 16, 16, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let table_a = mgr.create_table(1, 8, u64::MAX, &mut budget).unwrap();
    let table_b = mgr.create_table(2, 8, u64::MAX, &mut budget).unwrap();
    let stranger = mgr.create_table(3, 8, u64::MAX, &mut budget).unwrap();
    let charges = |ledger: &SimpleRegionLedger| {
        [home, receiver].map(|region| ledger.region(region).unwrap().memory_local)
    };
    let all = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER);
    let send = Rights::READ.union(Rights::TRANSFER);

    let mut opts = CreateOptions::value_cell(7);
    opts.initial_rights = all;
    let a1 = mgr
        .create_object(&mut ledger, table_a, home, opts, None, &mut budget)
        .unwrap();
    let object = mgr
        .table(table_a)
        .unwrap()
        .lookup_raw(a1)
        .unwrap()
        .object_id;
    // One unit for the object and one for each entry, all charged to the home.
    assert_eq!(charges(&ledger), [2, 0]);

    // Holder B has no entry yet: neither the object ID nor A's handle number
    // reaches the object through B's table.
    for bare in [HandleValue::new(object, 1), a1] {
        assert_eq!(
            mgr.read_value(&ledger, table_b, bare),
            Err(ObjectError::StaleHandle)
        );
    }

    let a2 = mgr
        .duplicate(&mut ledger, table_a, a1, send, &mut budget)
        .unwrap();
    assert_eq!(charges(&ledger), [3, 0]);
    let b1 = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table_a,
                handle: a2,
                dst_table: table_b,
                dst_region: receiver,
                mask: Some(Rights::READ),
            },
            &mut budget,
        )
        .unwrap();

    // The entry owner changed and its charge moved; the home did not.
    let received = mgr.table(table_b).unwrap().lookup_raw(b1).unwrap();
    assert_eq!((received.owner, received.rights), (receiver, Rights::READ));
    assert_eq!(mgr.objects()[object].home, home);
    assert_eq!(charges(&ledger), [2, 1]);
    assert_eq!(mgr.read_value(&ledger, table_b, b1), Ok(7));
    assert_eq!(
        mgr.write_value(&ledger, table_b, b1, 8),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        mgr.read_value(&ledger, table_a, a2),
        Err(ObjectError::StaleHandle)
    );

    // A table that never received the object gets nothing from any number
    // naming it: the object ID, either holder's handle, or a retired handle.
    for bare in [
        HandleValue::new(object, 0),
        HandleValue::new(object, 1),
        a1,
        a2,
        b1,
    ] {
        assert_eq!(
            mgr.read_value(&ledger, stranger, bare),
            Err(ObjectError::StaleHandle)
        );
        assert_eq!(
            mgr.duplicate(&mut ledger, stranger, bare, Rights::READ, &mut budget),
            Err(ObjectError::StaleHandle)
        );
        assert_eq!(
            mgr.revoke_whole_object(&mut ledger, stranger, bare, 8, &mut budget),
            Err(ObjectError::StaleHandle)
        );
    }
    assert!(!mgr.objects()[object].revoked);

    mgr.release(&mut ledger, table_a, a1, &mut budget).unwrap();
    assert!(!mgr.objects()[object].retired, "B still holds a reference");
    assert_eq!(mgr.read_value(&ledger, table_b, b1), Ok(7));
    mgr.release(&mut ledger, table_b, b1, &mut budget).unwrap();
    assert!(mgr.objects()[object].retired);
    // Nobody can reach the object any more, so the home has back what it cost.
    assert_eq!(charges(&ledger), [0, 0]);
    assert_eq!(
        mgr.release(&mut ledger, table_b, b1, &mut budget),
        Err(ObjectError::StaleHandle)
    );

    let expected = [
        LinearizationEvent::ObjectCreated {
            object_id: object,
            kind: ObjectKind::ValueCell,
            home,
            generation: ObjectGeneration(1),
            handle: a1,
            rights: all,
            memory_charge: 1,
        },
        LinearizationEvent::HandlePublished {
            table_id: table_a,
            handle: a2,
            object_id: object,
            owner: home,
            rights: send,
            revocation_depth: 0,
        },
        LinearizationEvent::HandleTransferred {
            src_table: table_a,
            old_handle: a2,
            dst_table: table_b,
            new_handle: b1,
            object_id: object,
            old_owner: home,
            new_owner: receiver,
            home,
        },
        LinearizationEvent::HandleReleased {
            table_id: table_a,
            handle: a1,
            object_id: object,
            owner: home,
        },
        LinearizationEvent::HandleReleased {
            table_id: table_b,
            handle: b1,
            object_id: object,
            owner: receiver,
        },
        LinearizationEvent::FinalReferenceRetired {
            object_id: object,
            home,
        },
    ];
    let observed = mgr.events();
    if let Some(step) =
        (0..expected.len().max(observed.len())).find(|&i| expected.get(i) != observed.get(i))
    {
        panic!(
            "fos-vet trace first differs at step {step}: expected {:?}, observed {:?}\nobserved trace: {observed:#?}",
            expected.get(step),
            observed.get(step)
        );
    }
}

/// `fos-s4e` + `fos-umt`: an old key cannot close its slot's replacement, a send
/// refused for missing `TRANSFER` or for a full table moves nothing, and a sent
/// derived handle stays revocable.
#[test]
fn fos_s4e_umt_old_keys_refused_sends_and_sent_revocation_chains() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let receiver = ledger.open_child(0, 2, 16, 16, 16, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 8, u64::MAX, &mut budget).unwrap();
    let roomy = mgr.create_table(2, 4, u64::MAX, &mut budget).unwrap();
    let full = mgr.create_table(3, 1, u64::MAX, &mut budget).unwrap();

    let old = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::value_cell(1),
            None,
            &mut budget,
        )
        .unwrap();
    mgr.release(&mut ledger, table, old, &mut budget).unwrap();
    let new = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::value_cell(2),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(new.slot, old.slot);
    assert_eq!(
        mgr.release(&mut ledger, table, old, &mut budget),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.read_value(&ledger, table, new), Ok(2));

    let read_only = mgr
        .duplicate(&mut ledger, table, new, Rights::READ, &mut budget)
        .unwrap();
    let sendable = mgr
        .duplicate(
            &mut ledger,
            table,
            new,
            Rights::READ.union(Rights::TRANSFER),
            &mut budget,
        )
        .unwrap();
    mgr.create_object(
        &mut ledger,
        full,
        receiver,
        CreateOptions::value_cell(0),
        None,
        &mut budget,
    )
    .unwrap();
    let state = |mgr: &ObjectManager, ledger: &SimpleRegionLedger| {
        (
            [home, receiver].map(|r| ledger.region(r).unwrap().clone()),
            [table, roomy, full].map(|t| mgr.table(t).unwrap().slots().to_vec()),
            mgr.events().len(),
        )
    };
    let before = state(&mgr, &ledger);
    for (handle, dst_table, refusal) in [
        (read_only, roomy, ObjectError::RightsDenied),
        (sendable, full, ObjectError::SlotsExhausted),
    ] {
        let spec = TransferSpec {
            src_table: table,
            handle,
            dst_table,
            dst_region: receiver,
            mask: None,
        };
        assert_eq!(mgr.transfer(&mut ledger, spec, &mut budget), Err(refusal));
        assert_eq!(state(&mgr, &ledger), before, "{refusal:?} moved something");
        assert_eq!(mgr.read_value(&ledger, table, handle), Ok(2));
    }

    // A sent derived handle keeps its revocation chain: revoking the cell
    // reaches the recipient, and the undelegated handle keeps working.
    let mut opts = CreateOptions::value_cell(3);
    opts.initial_rights = Rights::READ
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER)
        .union(Rights::DERIVE_REVOCABLE);
    let root = mgr
        .create_object(&mut ledger, table, home, opts, None, &mut budget)
        .unwrap();
    let (derived, revoker) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            root,
            Rights::READ.union(Rights::TRANSFER),
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    let sent = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: derived,
                dst_table: roomy,
                dst_region: receiver,
                mask: None,
            },
            &mut budget,
        )
        .unwrap();
    let chain = mgr
        .table(roomy)
        .unwrap()
        .lookup_raw(sent)
        .unwrap()
        .revocation_chain;
    assert_eq!(chain.as_slice().len(), 1);
    assert_eq!(
        mgr.revoke_cell(&mut ledger, table, revoker, 8, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert_eq!(
        mgr.read_value(&ledger, roomy, sent),
        Err(ObjectError::Revoked)
    );
    assert_eq!(mgr.read_value(&ledger, table, root), Ok(3));
}

/// `fos-58i` + `fos-574`: repeated selective revokes share one fence and the
/// drain claims each ticket once while a sibling derivative stays usable; a
/// rehome refused for funds or a closing destination changes neither ledger,
/// and opposite-direction rehomes end in the same ledgers in either order.
#[test]
fn fos_58i_574_one_fence_sibling_survives_and_rehomes_are_atomic_and_order_free() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let other = ledger.open_child(0, 2, 16, 16, 16, &mut budget).unwrap();
    let poor = ledger.open_child(0, 3, 2, 2, 2, &mut budget).unwrap();
    let closing = ledger.open_child(0, 4, 16, 16, 16, &mut budget).unwrap();
    ledger.set_phase(closing, RegionPhase::Draining).unwrap();
    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    let root = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(88, 2),
            None,
            &mut budget,
        )
        .unwrap();
    let [(derived, revoker), (sibling, _)] = [0, 1].map(|_| {
        mgr.derive_revocable(
            &mut ledger,
            table,
            root,
            Rights::DEFAULT_REHOMEABLE,
            DeriveOptions { unmaps: true },
            &mut budget,
        )
        .unwrap()
    });
    let dma = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: derived,
                consumer_region: other,
                kind: ConsumerKind::DeviceDma,
                dma_stalled: true,
            },
            &mut budget,
        )
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
            Ok(RevokeOutcome::Draining)
        );
    }
    assert_eq!(
        mgr.read_value(&ledger, table, derived),
        Err(ObjectError::Revoked)
    );
    assert_eq!(mgr.read_value(&ledger, table, sibling), Ok(88));
    mgr.quiesce_consumer_dma(dma).unwrap();
    for _ in 0..2 {
        assert_eq!(
            mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
            Ok(RevokeOutcome::Retired)
        );
    }
    let count =
        |want: fn(&LinearizationEvent) -> bool| mgr.events().iter().filter(|e| want(e)).count();
    assert_eq!(
        count(|e| matches!(e, LinearizationEvent::CellRevoked { .. })),
        1
    );
    assert_eq!(
        count(|e| matches!(e, LinearizationEvent::ConsumerTornDown { .. })),
        1
    );
    assert_eq!(mgr.read_value(&ledger, table, sibling), Ok(88));

    let regions = [home, other, poor, closing];
    let before = regions.map(|r| ledger.region(r).unwrap().clone());
    for (to, refusal) in [
        (poor, ObjectError::BudgetExhausted),
        (closing, ObjectError::RegionClosing),
    ] {
        assert_eq!(
            mgr.object_rehome(&mut ledger, table, root, to, &mut budget),
            Err(refusal)
        );
        assert_eq!(regions.map(|r| ledger.region(r).unwrap().clone()), before);
        assert_eq!(mgr.objects()[0].home, home);
    }
    // A funded rehome moves the object's memory (record and two pages) and its
    // teardown unit together; entries stay charged to their owners.
    let liability = |ledger: &SimpleRegionLedger| {
        [home, other].map(|r| {
            let r = ledger.region(r).unwrap();
            (r.memory_local, r.cpu_protected)
        })
    };
    let [(home_mem, home_td), (other_mem, other_td)] = liability(&ledger);
    mgr.object_rehome(&mut ledger, table, root, other, &mut budget)
        .unwrap();
    assert_eq!(
        liability(&ledger),
        [(home_mem - 3, home_td - 1), (other_mem + 3, other_td + 1)]
    );

    // Opposite-direction rehomes from identical states, in both orders.
    let finals = [[0, 1], [1, 0]].map(|order| {
        let mut budget = AllocBudget::unlimited();
        let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
        let a = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
        let b = ledger.open_child(0, 2, 16, 16, 16, &mut budget).unwrap();
        let mut mgr = ObjectManager::new(true);
        let table = mgr.create_table(1, 8, u64::MAX, &mut budget).unwrap();
        let moves = [(a, 2, b), (b, 1, a)].map(|(from, pages, to)| {
            let handle = mgr
                .create_object(
                    &mut ledger,
                    table,
                    from,
                    CreateOptions::memory_object(1, pages),
                    None,
                    &mut budget,
                )
                .unwrap();
            (handle, to)
        });
        let total = |l: &SimpleRegionLedger| {
            [a, b]
                .map(|r| l.region(r).unwrap())
                .iter()
                .map(|r| (r.memory_local, r.cpu_protected))
                .fold((0, 0), |acc, x| (acc.0 + x.0, acc.1 + x.1))
        };
        let total_before = total(&ledger);
        for index in order {
            let (handle, to) = moves[index];
            mgr.object_rehome(&mut ledger, table, handle, to, &mut budget)
                .unwrap();
        }
        assert_eq!(total(&ledger), total_before);
        (
            [a, b].map(|r| ledger.region(r).unwrap().clone()),
            mgr.objects().iter().map(|o| o.home).collect::<Vec<_>>(),
        )
    });
    assert_eq!(finals[0], finals[1]);
    assert_eq!(finals[0].1, vec![2, 1]);
}

/// `fos-heu`: whole-object revocation against handle and consumer publication
/// in both orders, and the same for the atomic grant table. Published first,
/// the grant and its mapping are revoked and torn down; fenced first,
/// publication is refused and leaves no slot, consumer, grant or charge.
#[test]
fn fos_heu_publication_and_whole_object_fence_in_both_orders() {
    for fence_first in [false, true] {
        let mut budget = AllocBudget::unlimited();
        let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
        let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
        let other = ledger.open_child(0, 2, 16, 16, 16, &mut budget).unwrap();
        let mut mgr = ObjectManager::new(true);
        let table = mgr.create_table(1, 8, u64::MAX, &mut budget).unwrap();
        let h = mgr
            .create_object(
                &mut ledger,
                table,
                home,
                CreateOptions::memory_object(5, 1),
                None,
                &mut budget,
            )
            .unwrap();
        let spec = ConsumerSpec {
            table_id: table,
            handle: h,
            consumer_region: other,
            kind: ConsumerKind::Mapping,
            dma_stalled: false,
        };
        let footprint = |mgr: &ObjectManager, ledger: &SimpleRegionLedger| {
            (
                [home, other].map(|r| ledger.region(r).unwrap().clone()),
                mgr.table(table).unwrap().occupied_count(),
                mgr.consumers().len(),
            )
        };
        if fence_first {
            assert_eq!(
                mgr.revoke_whole_object(&mut ledger, table, h, 8, &mut budget),
                Ok(RevokeOutcome::Retired)
            );
            let fenced = footprint(&mgr, &ledger);
            assert_eq!(
                mgr.duplicate(&mut ledger, table, h, Rights::READ, &mut budget),
                Err(ObjectError::Revoked)
            );
            assert_eq!(
                mgr.register_consumer(&mut ledger, spec, &mut budget),
                Err(ObjectError::Revoked)
            );
            assert_eq!(footprint(&mgr, &ledger), fenced);
        } else {
            let dup = mgr
                .duplicate(&mut ledger, table, h, Rights::READ, &mut budget)
                .unwrap();
            let consumer = mgr
                .register_consumer(&mut ledger, spec, &mut budget)
                .unwrap();
            assert_eq!(
                mgr.revoke_whole_object(&mut ledger, table, h, 8, &mut budget),
                Ok(RevokeOutcome::Retired)
            );
            assert_eq!(
                mgr.read_value(&ledger, table, dup),
                Err(ObjectError::Revoked)
            );
            assert!(!mgr.consumers()[consumer].active);
            assert_eq!(mgr.census().active_consumers_total, 0);
        }
        assert_eq!(mgr.objects()[0].generation, ObjectGeneration(2));
    }

    // The atomic grant table, both orders. After the fence no grant is
    // published at either generation, and none is left unclaimed.
    let mut budget = AllocBudget::unlimited();
    let grants = AtomicRevocationObject::try_new(2, &mut budget).unwrap();
    assert_eq!(grants.publish_grant(0, 1, false), Ok(1));
    assert_eq!(grants.revoke_whole_object(), (2, 1, 0));
    assert_eq!(grants.totals(), (1, 1));
    let grants = AtomicRevocationObject::try_new(2, &mut budget).unwrap();
    assert_eq!(grants.revoke_whole_object(), (2, 0, 0));
    for (slot, generation) in [(0, 1), (1, 2)] {
        assert_eq!(
            grants.publish_grant(slot, generation, false),
            Err(ObjectError::Revoked)
        );
    }
    assert_eq!(grants.totals(), (0, 0));
    assert_eq!(grants.remaining_active_mappings(), 0);
    assert!(grants.cell_retired());
}

/// `fos-574`: an entry promotion that the ancestor cannot fund is refused with no
/// state change. The ancestor pays one teardown unit for the slot it accepts, and
/// the promotion succeeds once one unit is free. Every count below follows from
/// the charge rules: a region keeps 1 teardown unit as its close reserve, a child
/// takes its CPU grant from the parent, and an object and its entry each charge
/// 1 memory and 1 teardown unit.
#[test]
fn fos_574_unfunded_entry_promotion_is_refused_without_state_change() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let parent = ledger.open_child(0, 9, 32, 32, 9, &mut budget).unwrap();
    let child = ledger
        .open_child(parent, 9, 12, 12, 4, &mut budget)
        .unwrap();
    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(9, 8, u64::MAX, &mut budget).unwrap();
    let accept = CreateOptions {
        kind: ObjectKind::Region,
        initial_rights: Rights::ACCEPT_ENTRY,
        initial_value: 0,
        page_charge: 0,
        label: 0,
        pinned: false,
        custody_bound: false,
        sealed_executable: false,
        entry_flags: EntryFlags::ordinary(),
    };
    let parent_h = mgr
        .create_object(
            &mut ledger,
            table,
            parent,
            accept,
            Some(parent),
            &mut budget,
        )
        .unwrap();
    let filler = mgr
        .create_object(
            &mut ledger,
            table,
            parent,
            CreateOptions::value_cell(1),
            None,
            &mut budget,
        )
        .unwrap();
    let entry = mgr
        .create_object(
            &mut ledger,
            table,
            child,
            CreateOptions::value_cell(5),
            None,
            &mut budget,
        )
        .unwrap();
    let reserve = |ledger: &SimpleRegionLedger, r| {
        let rec = ledger.region(r).unwrap();
        (rec.memory_local, rec.cpu_free, rec.cpu_protected)
    };
    // Parent: 9 - 1 reserve - 4 to the child - 2 region handle - 2 filler = 0 free.
    let parent_full = (2 + 2, 9 - 1 - 4 - 2 - 2, 1 + 2 + 2);
    // Child: 4 - 1 reserve - 2 for the entry's object and slot = 1 free.
    let child_before = (2, 4 - 1 - 2, 1 + 2);
    assert_eq!(reserve(&ledger, parent), parent_full);
    assert_eq!(reserve(&ledger, child), child_before);

    let events = mgr.events().len();
    assert_eq!(
        mgr.handle_rehome(&mut ledger, table, entry, parent_h, &mut budget),
        Err(ObjectError::BudgetExhausted)
    );
    assert_eq!(
        mgr.table(table).unwrap().lookup_raw(entry).unwrap().owner,
        child
    );
    assert_eq!(reserve(&ledger, parent), parent_full);
    assert_eq!(reserve(&ledger, child), child_before);
    assert_eq!(mgr.events().len(), events);

    // Releasing the filler frees its slot and, with the last handle, the object: two units.
    // The promotion then moves the slot's 1 + 1 from child to parent and nothing else.
    mgr.release(&mut ledger, table, filler, &mut budget)
        .unwrap();
    assert_eq!(reserve(&ledger, parent), (2, 2, 3));
    mgr.handle_rehome(&mut ledger, table, entry, parent_h, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.table(table).unwrap().lookup_raw(entry).unwrap().owner,
        parent
    );
    assert_eq!(reserve(&ledger, parent), (3, 1, 4));
    assert_eq!(reserve(&ledger, child), (1, 2, 2));
    assert_eq!(mgr.read_value(&ledger, table, entry), Ok(5));

    // `fos-37ycc` (NUC.01 G2): Linux descriptor aliases (`dup`/`dup2`, `fork`/`exec`, `SCM_RIGHTS`)
    // including OOM rollback sweep, revocation through every alias, and stale-slot refusal.
    verify_fos_37ycc_descriptor_aliases_unit_suite();
}

/// One step in the life of an object. `held` keeps the handles it makes.
fn object_step(
    step: usize,
    mgr: &mut ObjectManager,
    ledger: &mut SimpleRegionLedger,
    [parent, home, other]: [usize; 3],
    held: &mut Vec<HandleValue>,
    out: &mut AllocBudget,
) -> Result<(), ObjectError> {
    const TABLE: usize = 0;
    let send = |handle| TransferSpec {
        src_table: TABLE,
        handle,
        dst_table: TABLE,
        dst_region: other,
        mask: None,
    };
    match step {
        0 => {
            let accept = CreateOptions {
                kind: ObjectKind::Region,
                initial_rights: Rights::ACCEPT_ENTRY,
                ..CreateOptions::value_cell(0)
            };
            held.push(mgr.create_object(ledger, TABLE, parent, accept, Some(parent), out)?);
        }
        1 => {
            let memory = CreateOptions::memory_object(7, 1);
            held.push(mgr.create_object(ledger, TABLE, home, memory, None, out)?);
        }
        2 => {
            let mask = Rights::DEFAULT_REHOMEABLE;
            held.push(mgr.duplicate(ledger, TABLE, held[1], mask, out)?);
        }
        3 => held[2] = mgr.replace(ledger, TABLE, held[2], Rights::DEFAULT_REHOMEABLE, out)?,
        4 => held[2] = mgr.transfer(ledger, send(held[2]), out)?,
        5 => held.push(mgr.duplicate_to(ledger, send(held[1]), out)?),
        6 => {
            let (mask, options) = (Rights::DEFAULT_REHOMEABLE, DeriveOptions { unmaps: true });
            let made = mgr.derive_revocable(ledger, TABLE, held[1], mask, options, out)?;
            held.extend([made.0, made.1]);
        }
        7 => {
            let mapping = ConsumerSpec {
                table_id: TABLE,
                handle: held[4],
                consumer_region: other,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            };
            mgr.register_consumer(ledger, mapping, out)?;
        }
        8 => {
            let done = mgr.revoke_cell(ledger, TABLE, held[5], 8, out)?;
            assert_eq!(done, RevokeOutcome::Retired);
        }
        9 => mgr.object_rehome(ledger, TABLE, held[1], other, out)?,
        10 => mgr.handle_rehome(ledger, TABLE, held[1], held[0], out)?,
        11 => mgr.release(ledger, TABLE, held[2], out)?,
        12 => {
            let cell = CreateOptions::value_cell(5);
            held.push(mgr.create_object(ledger, TABLE, home, cell, None, out)?);
        }
        13 => {
            let done = mgr.revoke_whole_object(ledger, TABLE, held[6], 8, out)?;
            assert_eq!(done, RevokeOutcome::Retired);
        }
        14 => mgr.release(ledger, TABLE, held[6], out)?,
        _ => {
            let mut place = CleanupPlace::Start;
            let done = mgr.clean_region(ledger, other, &mut place, usize::MAX, out)?;
            assert_eq!(done, Cleanup::Retired);
        }
    }
    Ok(())
}

/// `fos-gmu0o.19`: an event that finds no memory is counted, and the step that it tells of still
/// counts. A step refused for lack of memory changes nothing and leaves no event.
#[test]
fn fos_gmu0o_19_lost_object_events_are_counted() {
    const STEPS: usize = 16;
    let b = &mut AllocBudget::unlimited();
    // The events so far after each step, all of them in order, the lost ones and the objects.
    let mut live = |out: &mut AllocBudget| {
        let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, b).unwrap();
        let parent = ledger.open_child(0, 1, 40, 40, 40, b).unwrap();
        let home = ledger.open_child(parent, 1, 16, 16, 16, b).unwrap();
        let other = ledger.open_child(parent, 1, 8, 8, 8, b).unwrap();
        let regions = [parent, home, other];
        let mut mgr = ObjectManager::new(true);
        assert_eq!(mgr.create_table(1, 32, u64::MAX, b), Ok(0));
        let (mut held, mut so_far) = (Vec::new(), Vec::new());
        for step in 0..STEPS {
            let told = |mgr: &ObjectManager| mgr.events().len() as u64 + mgr.events_dropped();
            let before = told(&mgr);
            match object_step(step, &mut mgr, &mut ledger, regions, &mut held, out) {
                Err(ObjectError::OutOfMemory) => {
                    assert_eq!(told(&mgr), before, "step {step}");
                    object_step(step, &mut mgr, &mut ledger, regions, &mut held, b).unwrap();
                }
                done => done.unwrap(),
            }
            so_far.push(told(&mgr));
        }
        let kinds = mgr.events().iter().map(std::mem::discriminant);
        let objects = mgr.objects().to_vec();
        (
            so_far,
            kinds.collect::<Vec<_>>(),
            mgr.events_dropped(),
            objects,
        )
    };
    let (counts, all, 0, objects) = live(&mut AllocBudget::unlimited()) else {
        panic!("lost an event with memory left");
    };
    let kinds: std::collections::HashSet<_> = all.iter().collect();
    assert_eq!(kinds.len(), 11, "every kind of event");
    let mut most_lost = 0;
    for nth in 1.. {
        let mut reached = false;
        for mut out in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
            let (counted, kept, lost, after) = live(&mut out);
            assert_eq!(counted, counts, "allocation {nth}");
            // What is left is in order.
            let mut rest = all.iter();
            assert!(kept.iter().all(|kind| rest.any(|other| other == kind)));
            assert_eq!(after, objects, "allocation {nth}");
            most_lost = most_lost.max(lost);
            reached |= out.allocations >= nth;
        }
        if !reached {
            break;
        }
    }
    assert!(most_lost > 1, "{most_lost}");
}

/// `fos-1zh46`: once nobody can reach an object, its home has back what the object cost, exactly
/// once and with the pages, whichever handle or consumer was the last one. A home that is ending
/// gets back the memory and has spent the unit of time. One that has closed is left alone.
#[test]
fn fos_1zh46_an_object_out_of_reach_costs_its_home_nothing() {
    let all = usize::MAX;
    let b = &mut AllocBudget::unlimited();
    for (funded, pages) in [(false, 0), (true, 0), (false, 3), (true, 3)] {
        let (home, peer) = (1, 2);
        // An object in `home` with one handle, and the books of both regions without it.
        let make = || {
            let b = &mut AllocBudget::unlimited();
            let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, funded, b).unwrap();
            for process in [1, 2] {
                ledger.open_child(0, process, 16, 16, 16, b).unwrap();
            }
            let before = [home, peer].map(|r| ledger.region(r).unwrap().clone());
            let mut mgr = ObjectManager::new(true);
            let table = mgr.create_table(1, 8, u64::MAX, b).unwrap();
            let options = CreateOptions::memory_object(7, pages);
            let made = mgr.create_object(&mut ledger, table, home, options, None, b);
            (ledger, mgr, table, made.unwrap(), before)
        };
        let book = |ledger: &SimpleRegionLedger, r| ledger.region(r).unwrap().clone();
        let object = 1 + pages;
        let to_peer = |table, handle| TransferSpec {
            src_table: table,
            handle,
            dst_table: table,
            dst_region: peer,
            mask: None,
        };
        let used_by_peer = |table, handle| ConsumerSpec {
            table_id: table,
            handle,
            consumer_region: peer,
            kind: ConsumerKind::IoBuffer,
            dma_stalled: false,
        };

        // The last of two handles is released, revoked or not.
        for revoked in [false, true] {
            let (mut ledger, mut mgr, table, first, before) = make();
            let second = mgr.duplicate(&mut ledger, table, first, Rights::READ, b);
            if revoked {
                mgr.revoke_whole_object(&mut ledger, table, first, all, b)
                    .unwrap();
            }
            mgr.release(&mut ledger, table, first, b).unwrap();
            assert_eq!(book(&ledger, home).memory_local, object + 1);
            mgr.release(&mut ledger, table, second.unwrap(), b).unwrap();
            assert_eq!([home, peer].map(|r| book(&ledger, r)), before);
        }

        // The region that has the last handle ends.
        let (mut ledger, mut mgr, table, first, before) = make();
        mgr.transfer(&mut ledger, to_peer(table, first), b).unwrap();
        assert_eq!(book(&ledger, home).memory_local, object);
        ledger.set_phase(peer, RegionPhase::Finalizing).unwrap();
        let place = &mut CleanupPlace::Start;
        let cleaned = mgr.clean_region(&mut ledger, peer, place, all, b);
        assert_eq!(cleaned, Ok(Cleanup::Retired));
        assert_eq!(book(&ledger, home), before[0]);
        let ended = book(&ledger, peer);
        assert_eq!(
            (ended.memory_local, ended.cpu_spent),
            (0, u64::from(funded))
        );

        // A consumer is the last one, revoked before it goes or not.
        for revoked in [false, true] {
            let (mut ledger, mut mgr, table, first, before) = make();
            mgr.register_consumer(&mut ledger, used_by_peer(table, first), b)
                .unwrap();
            if revoked {
                mgr.revoke_whole_object(&mut ledger, table, first, 0, b)
                    .unwrap();
            }
            mgr.release(&mut ledger, table, first, b).unwrap();
            assert_eq!(book(&ledger, home).memory_local, object);
            let ended = mgr.teardown_region_consumers(&mut ledger, peer, all, b);
            assert_eq!(ended, Ok(1));
            assert_eq!(book(&ledger, home), before[0]);
            let ended = mgr.teardown_region_consumers(&mut ledger, peer, all, b);
            assert_eq!(ended, Ok(0));
            assert_eq!(book(&ledger, home), before[0]);
        }

        // The home ends when a consumer of the other region is all that is left. The end of the
        // home revokes the object, for which nobody has a handle, and has it paid back once.
        let (mut ledger, mut mgr, table, first, before) = make();
        mgr.register_consumer(&mut ledger, used_by_peer(table, first), b)
            .unwrap();
        mgr.release(&mut ledger, table, first, b).unwrap();
        assert_eq!(book(&ledger, home).memory_local, object);
        ledger.set_phase(home, RegionPhase::Finalizing).unwrap();
        let place = &mut CleanupPlace::Start;
        let cleaned = mgr.clean_region(&mut ledger, home, place, all, b);
        assert_eq!(cleaned, Ok(Cleanup::Retired));
        assert!(mgr.objects()[0].revoked);
        let settled = [home, peer].map(|r| book(&ledger, r));
        assert_eq!(
            (settled[0].memory_local, settled[0].cpu_spent),
            (0, u64::from(funded))
        );
        assert_eq!(settled[1].memory_local, before[1].memory_local);
        let ended = mgr.teardown_region_consumers(&mut ledger, peer, all, b);
        assert_eq!(ended, Ok(0));
        assert_eq!([home, peer].map(|r| book(&ledger, r)), settled);

        // The home ends first. It pays for the object while the other region has the handle.
        for closed in [false, true] {
            let (mut ledger, mut mgr, table, first, before) = make();
            let moved = mgr.transfer(&mut ledger, to_peer(table, first), b).unwrap();
            ledger.set_phase(home, RegionPhase::Finalizing).unwrap();
            let place = &mut CleanupPlace::Start;
            let cleaned = mgr.clean_region(&mut ledger, home, place, all, b);
            assert_eq!(cleaned, Ok(Cleanup::Retired));
            let held = book(&ledger, home);
            assert_eq!((held.memory_local, held.cpu_spent), (object, 0));
            if closed {
                ledger.set_phase(home, RegionPhase::Closed).unwrap();
            }
            let last = book(&ledger, home);
            mgr.release(&mut ledger, table, moved, b).unwrap();
            assert_eq!(book(&ledger, peer), before[1]);
            let after = book(&ledger, home);
            if closed {
                assert_eq!(after, last);
            } else {
                assert_eq!(after.memory_local, 0);
                assert_eq!(after.cpu_free, last.cpu_free);
                assert_eq!(after.cpu_spent, u64::from(funded));
            }
        }

        // The home ends with the last handle: two units of time are spent, and its own is left.
        let (mut ledger, mut mgr, table, first, before) = make();
        ledger.set_phase(home, RegionPhase::Finalizing).unwrap();
        let place = &mut CleanupPlace::Start;
        let cleaned = mgr.clean_region(&mut ledger, home, place, all, b);
        assert_eq!(cleaned, Ok(Cleanup::Retired));
        let after = book(&ledger, home);
        assert_eq!(after.memory_local, 0);
        assert_eq!(after.cpu_spent, 2 * u64::from(funded));
        assert_eq!(after.cpu_protected, before[0].cpu_protected);
        assert!(mgr.table(table).unwrap().lookup_raw(first).is_err());
    }
}

/// Three regions with handles and consumers on each other's objects, in two tables.
fn tangle(seed: u64) -> (SimpleRegionLedger, ObjectManager, Vec<(usize, HandleValue)>) {
    let b = &mut AllocBudget::unlimited();
    let mut rng = SplitMix64(seed);
    let mut ledger = SimpleRegionLedger::new_root(4096, 4096, 4096, true, b).unwrap();
    let mut mgr = ObjectManager::new(false);
    for region in 1..=3 {
        assert_eq!(ledger.open_child(0, 1, 512, 512, 512, b), Ok(region));
    }
    for table in 0..2 {
        assert_eq!(mgr.create_table(1, 24, u64::MAX, b), Ok(table));
    }
    let mut held: Vec<(usize, HandleValue)> = Vec::new();
    for _ in 0..60 {
        let mut below = |limit: usize| rng.next_u64() as usize % limit;
        let (region, table) = (1 + below(3), below(2));
        let what = below(9);
        let made = held.get(below(held.len().max(1))).copied();
        let mask = Rights::DEFAULT_REHOMEABLE;
        match (what, made) {
            (0 | 1, _) | (_, None) => {
                let memory = CreateOptions::memory_object(7, 1);
                let made = mgr.create_object(&mut ledger, table, region, memory, None, b);
                held.extend(made.map(|handle| (table, handle)));
            }
            (2 | 3, Some((src_table, handle))) => {
                let spec = TransferSpec {
                    src_table,
                    handle,
                    dst_table: table,
                    dst_region: region,
                    mask: None,
                };
                let made = mgr.duplicate_to(&mut ledger, spec, b);
                held.extend(made.map(|handle| (table, handle)));
            }
            (4, Some((table, handle))) => {
                let options = DeriveOptions { unmaps: true };
                let made = mgr.derive_revocable(&mut ledger, table, handle, mask, options, b);
                held.extend(made.map(|made| (table, made.0)));
            }
            (5..=7, Some((table_id, handle))) => {
                let kinds = [
                    ConsumerKind::Mapping,
                    ConsumerKind::IoBuffer,
                    ConsumerKind::DeviceDma,
                ];
                let kind = kinds[below(3)];
                let spec = ConsumerSpec {
                    table_id,
                    handle,
                    consumer_region: region,
                    kind,
                    dma_stalled: kind == ConsumerKind::DeviceDma && below(2) == 0,
                };
                assert_ne!(
                    mgr.register_consumer(&mut ledger, spec, b),
                    Err(ObjectError::OutOfMemory)
                );
            }
            (_, Some((table, handle))) => {
                // It may be gone already.
                assert_ne!(
                    mgr.release(&mut ledger, table, handle, b),
                    Err(ObjectError::OutOfMemory)
                );
            }
        }
    }
    (ledger, mgr, held)
}

/// Count everything again and say what is wrong. `ended` has nothing left but the charge of its
/// objects.
fn tangle_fault(ledger: &SimpleRegionLedger, mgr: &ObjectManager, ended: usize) -> Option<String> {
    let mut entries = Vec::new();
    for table in 0..2 {
        for slot in mgr.table(table).unwrap().slots() {
            if let SlotState::Occupied(entry) = slot.state {
                entries.push(entry);
            }
        }
    }
    let home = |object: usize| mgr.objects()[object].home;
    if entries.iter().any(|entry| entry.owner == ended) {
        return Some("a handle is left".into());
    }
    for (id, object) in mgr.objects().iter().enumerate() {
        let handles = entries.iter().filter(|entry| entry.object_id == id).count();
        let uses = |c: &&fos_nucleus_object::ForeignConsumer| c.active && c.object_id == id;
        let consumers = mgr.consumers().iter().filter(uses).count();
        if (object.refcount, object.active_consumers) != (handles, consumers) {
            return Some(format!("object {id} counts wrong"));
        }
        if object.retired != (handles == 0 && consumers == 0) {
            return Some(format!("object {id}: retired is {}", object.retired));
        }
        if object.home == ended && !object.revoked {
            return Some(format!("object {id} is not revoked"));
        }
    }
    for (id, cell) in mgr.cells().iter().enumerate() {
        if home(cell.object_id) == ended && cell.state != CellDrainState::Retired {
            return Some(format!("cell {id} is {:?}", cell.state));
        }
    }
    // A home pays for an object as long as somebody has a handle or uses it.
    let paid = |id: usize| {
        let mut uses = mgr.consumers().iter();
        entries.iter().any(|entry| entry.object_id == id)
            || uses.any(|c| c.active && c.object_id == id)
    };
    for region in 1..=3 {
        let homes = mgr.objects().iter().enumerate();
        let homes = homes.filter(|(id, object)| object.home == region && paid(*id));
        let objects = homes.clone().count();
        let handles = entries.iter().filter(|e| e.owner == region).count();
        let has =
            |c: &&fos_nucleus_object::ForeignConsumer| c.active && c.consumer_region == region;
        let consumers = mgr.consumers().iter().filter(has).count();
        if region == ended && consumers != 0 {
            return Some("a consumer is left".into());
        }
        let account = ledger.region(region).unwrap();
        // One more unit of time ends the region itself.
        let time = (objects + handles + consumers + 1) as u64;
        let memory = time - 1 + homes.map(|(_, o)| o.page_charge).sum::<u64>();
        if (account.memory_local, account.cpu_protected) != (memory, time) {
            return Some(format!(
                "region {region} pays for the wrong number: {account:?}"
            ));
        }
    }
    None
}

/// What has to be there after `ended` was cleaned and nobody else did anything, told from what
/// was there before. Everything of others stays as it was.
fn tangle_differs(before: &ObjectManager, after: &ObjectManager, ended: usize) -> Option<String> {
    let home = |object: usize| before.objects()[object].home;
    for table in 0..2 {
        let [old, new] = [before, after].map(|mgr| mgr.table(table).unwrap().slots());
        for (slot, (old, new)) in old.iter().zip(new).enumerate() {
            let ends = matches!(old.state, SlotState::Occupied(entry) if entry.owner == ended);
            let wrong = if ends {
                matches!(new.state, SlotState::Occupied(_))
            } else {
                old != new
            };
            if wrong {
                return Some(format!("slot {slot} of table {table} is {new:?}"));
            }
        }
    }
    for (id, (old, new)) in before.objects().iter().zip(after.objects()).enumerate() {
        let voided = u64::from(old.home == ended && !old.revoked);
        let expected = (old.revoked || voided == 1, old.generation.0 + voided);
        if (new.revoked, new.generation.0) != expected {
            return Some(format!("object {id} is {new:?}"));
        }
    }
    for (old, new) in before.cells().iter().zip(after.cells()) {
        let expected = match old.state {
            _ if home(old.object_id) == ended => CellDrainState::Retired,
            CellDrainState::Draining if new.active_consumers == 0 => CellDrainState::Retired,
            state => state,
        };
        if new.state != expected {
            return Some(format!("cell is {new:?}"));
        }
    }
    for (old, new) in before.consumers().iter().zip(after.consumers()) {
        let expected = if !old.active {
            (false, old.ticket_claimant)
        } else if old.consumer_region == ended {
            (false, Some(TicketClaimant::ConsumerClose))
        } else if home(old.object_id) == ended {
            (false, Some(TicketClaimant::HomeClose))
        } else {
            (true, None)
        };
        if (new.active, new.ticket_claimant) != expected {
            return Some(format!("consumer is {new:?}"));
        }
    }
    None
}

/// The cleanup of a region goes one place at a time. Others go on meanwhile, and what they do
/// neither keeps it from its end nor brings the region anything back.
#[test]
fn fos_gmu0o_3_11_others_do_not_hold_up_a_cleanup() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(512, 512, 512, true, &mut budget).unwrap();
    let ends = ledger.open_child(0, 1, 64, 64, 64, &mut budget).unwrap();
    let other = ledger.open_child(0, 1, 256, 256, 256, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let table = mgr
        .create_table(1, usize::MAX, u64::MAX, &mut budget)
        .unwrap();
    let new = |mgr: &mut ObjectManager, ledger: &mut SimpleRegionLedger, home| {
        let object = CreateOptions::memory_object(1, 0);
        let mut budget = AllocBudget::unlimited();
        mgr.create_object(ledger, table, home, object, None, &mut budget)
            .unwrap()
    };
    let handle = new(&mut mgr, &mut ledger, ends);
    let spec = ConsumerSpec {
        table_id: table,
        handle,
        consumer_region: other,
        kind: ConsumerKind::DeviceDma,
        dma_stalled: true,
    };
    let device = mgr
        .register_consumer(&mut ledger, spec, &mut budget)
        .unwrap();
    let mapping = ConsumerSpec {
        kind: ConsumerKind::Mapping,
        dma_stalled: false,
        ..spec
    };
    mgr.register_consumer(&mut ledger, mapping, &mut budget)
        .unwrap();
    let slow = mgr
        .register_consumer(&mut ledger, spec, &mut budget)
        .unwrap();
    let before = mgr.snapshot_table(table, &mut budget).unwrap();
    ledger.set_phase(ends, RegionPhase::Finalizing).unwrap();
    assert!(!mgr.is_clean_behind(ends, CleanupPlace::Clean));

    // Another region gets a new handle in the same table for each place.
    let mut place = CleanupPlace::Start;
    let mut slices = 0;
    while !matches!(place, CleanupPlace::Consumer { next: 1, .. }) {
        let got = mgr.clean_region(&mut ledger, ends, &mut place, 1, &mut budget);
        assert_eq!(got, Ok(Cleanup::More), "{place:?}");
        new(&mut mgr, &mut ledger, other);
        assert!(mgr.is_clean_behind(ends, place), "{place:?}");
        slices += 1;
        assert!(slices < 100, "the table grows as fast as the cleanup goes");
    }
    // The first device finishes when the cleanup is past it, and the second one after that.
    for (finishes, then, left) in [(device, Cleanup::InUse, 1), (slow, Cleanup::Retired, 0)] {
        mgr.quiesce_consumer_dma(finishes).unwrap();
        assert!(mgr.is_clean_behind(ends, place), "{place:?}");
        let got = mgr.clean_region(&mut ledger, ends, &mut place, usize::MAX, &mut budget);
        assert_eq!(got, Ok(then));
        let active = mgr.consumers().iter().filter(|consumer| consumer.active);
        assert_eq!(active.count(), left);
    }
    assert!(mgr.is_clean_behind(ends, place));

    // A table from before that would bring the handle back.
    assert_eq!(
        mgr.restore_table(&ledger, &before, &mut budget),
        Err(ObjectError::RegionClosing)
    );
    assert!(mgr.table(1).is_err(), "there is still one table");

    // Out-of-bounds caller-crafted CleanupPlace values must never panic in clean_region.
    for mut bad_place in [
        CleanupPlace::Handle {
            table: 99,
            slot: 0,
            slots: 4,
            end: 100,
        },
        CleanupPlace::Cell { next: 99, end: 100 },
        CleanupPlace::Consumer {
            next: 99,
            end: 100,
            busy: None,
        },
        CleanupPlace::Consumer {
            next: 100,
            end: 100,
            busy: Some(99),
        },
    ] {
        assert_eq!(
            mgr.clean_region(&mut ledger, ends, &mut bad_place, usize::MAX, &mut budget),
            Ok(Cleanup::Retired)
        );
    }

    // Normal retirement (closing the sole handle without revocation) must NOT count as live_objects.
    let before_census = mgr.census();
    let h_retire = mgr
        .create_object(
            &mut ledger,
            table,
            other,
            CreateOptions::memory_object(9001, 0),
            None,
            &mut budget,
        )
        .unwrap();
    assert_eq!(mgr.census().live_objects, before_census.live_objects + 1);
    mgr.release(&mut ledger, table, h_retire, &mut budget)
        .unwrap();
    let after_census = mgr.census();
    assert_eq!(after_census.live_objects, before_census.live_objects);
    assert_eq!(
        after_census.retired_objects,
        before_census.retired_objects + 1
    );

    // Whoever could begin to revoke the object through a cell must be able to end it, once the
    // device has finished.
    let h_orig = mgr
        .create_object(
            &mut ledger,
            table,
            other,
            CreateOptions::memory_object(9002, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let (h_der_rev, _cell_rev) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            h_orig,
            Rights::READ.union(Rights::REVOKE),
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .unwrap();
    let stalled_c = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: h_orig,
                consumer_region: other,
                kind: ConsumerKind::DeviceDma,
                dma_stalled: true,
            },
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, h_der_rev, 8, &mut budget),
        Ok(RevokeOutcome::Draining)
    );
    mgr.quiesce_consumer_dma(stalled_c).unwrap();
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, h_der_rev, 8, &mut budget),
        Ok(RevokeOutcome::Retired)
    );

    // But not if a revoker took that cell, or one above it, before the object or after it.
    for (cell_first, above) in [(true, false), (true, true), (false, false), (false, true)] {
        let object = new(&mut mgr, &mut ledger, other);
        let rights = Rights::DEFAULT_REHOMEABLE;
        let options = DeriveOptions { unmaps: false };
        let mut derive = |mgr: &mut ObjectManager, from| {
            mgr.derive_revocable(&mut ledger, table, from, rights, options, &mut budget)
                .unwrap()
        };
        let (upper, upper_revoker) = derive(&mut mgr, object);
        let (lower, lower_revoker) = derive(&mut mgr, upper);
        let revoker = if above { upper_revoker } else { lower_revoker };
        let used = ConsumerSpec {
            handle: object,
            ..spec
        };
        let device = mgr
            .register_consumer(&mut ledger, used, &mut budget)
            .unwrap();
        if cell_first {
            mgr.revoke_cell(&mut ledger, table, revoker, 8, &mut budget)
                .unwrap();
        }
        let mut end = |mgr: &mut ObjectManager, ledger: &mut SimpleRegionLedger, handle| {
            mgr.revoke_whole_object(ledger, table, handle, 8, &mut budget)
        };
        let draining = Ok(RevokeOutcome::Draining);
        assert_eq!(end(&mut mgr, &mut ledger, object), draining);
        if !cell_first {
            assert_eq!(end(&mut mgr, &mut ledger, lower), draining);
            let budget = &mut AllocBudget::unlimited();
            mgr.revoke_cell(&mut ledger, table, revoker, 8, budget)
                .unwrap();
        }
        // The upper handle stays good if only the lower cell was revoked.
        let refused = Err(ObjectError::Revoked);
        assert_eq!(end(&mut mgr, &mut ledger, lower), refused);
        let expect = if above { refused } else { draining };
        assert_eq!(end(&mut mgr, &mut ledger, upper), expect);
        mgr.quiesce_consumer_dma(device).unwrap();
        let retired = Ok(RevokeOutcome::Retired);
        assert_eq!(end(&mut mgr, &mut ledger, object), retired);
    }
}

/// `fos-gmu0o.3.11`: a region cleaned in slices ends like one that is cleaned at once. A slice
/// does no more than its steps, and nobody gets hold of what is behind it.
#[test]
fn fos_gmu0o_3_11_a_region_is_cleaned_in_slices() {
    let b = &mut AllocBudget::unlimited();
    let (mut stops, mut stalled, mut refused, mut let_go) = ([0; 4], 0, 0, 0);
    for seed in 0..if cfg!(miri) { 12 } else { 3_000 } {
        let mut rng = SplitMix64(!seed);
        let ends = 1 + seed as usize % 3;
        let (mut ledger, mut mgr, held) = tangle(seed);
        let (mut ledger_once, mut once, _) = tangle(seed);
        let (_, before, _) = tangle(seed);
        let slots = |table| before.table(table).unwrap().slots().len();
        let lists = before.objects().len() + before.cells().len() + before.consumers().len();
        let (places, mut looks) = (slots(0) + slots(1) + lists, 0);
        for ledger in [&mut ledger, &mut ledger_once] {
            ledger.set_phase(ends, RegionPhase::Finalizing).unwrap();
        }
        let others_act = seed % 2 == 1;
        let (mut place, mut place_once) = (CleanupPlace::Start, CleanupPlace::Start);
        for last in [false, true] {
            let all = usize::MAX;
            let at_once = once.clean_region(&mut ledger_once, ends, &mut place_once, all, b);
            let in_slices = loop {
                let steps = rng.next_u64() as usize % 4;
                looks += steps;
                let events = mgr.events().len();
                let done = mgr
                    .clean_region(&mut ledger, ends, &mut place, steps, b)
                    .unwrap();
                // A consumer can be the last one of its object, which makes two.
                assert!(mgr.events().len() - events <= 2 * steps, "seed {seed}");
                assert!(mgr.is_clean_behind(ends, place), "seed {seed}: {place:?}");
                let mut cells = mgr.cells().iter();
                let early =
                    cells.any(|c| c.state == CellDrainState::Retired && c.active_consumers > 0);
                assert!(!early, "seed {seed}: a cell retires while it is used");
                if done != Cleanup::More {
                    break done;
                }
                stops[match place {
                    CleanupPlace::Start | CleanupPlace::Handle { .. } => 0,
                    CleanupPlace::Object { .. } => 1,
                    CleanupPlace::Cell { .. } => 2,
                    _ => 3,
                }] += 1;
                if !others_act || held.is_empty() {
                    continue;
                }
                let (table_id, handle) = held[rng.next_u64() as usize % held.len()];
                let Ok(entry) = mgr.table(table_id).unwrap().lookup_raw(handle) else {
                    continue;
                };
                if entry.owner == ends || mgr.objects()[entry.object_id].home == ends {
                    let spec = ConsumerSpec {
                        table_id,
                        handle,
                        consumer_region: 1 + ends % 3,
                        kind: ConsumerKind::Mapping,
                        dma_stalled: false,
                    };
                    mgr.register_consumer(&mut ledger, spec, b).unwrap_err();
                    refused += 1;
                } else {
                    mgr.release(&mut ledger, table_id, handle, b).unwrap();
                    let_go += 1;
                }
            };
            assert_eq!(Ok(in_slices), at_once, "seed {seed}");
            if in_slices == Cleanup::Retired {
                break;
            }
            assert!(!last, "seed {seed}: no device works any more");
            stalled += 1;
            for mgr in [&mut mgr, &mut once] {
                let waits = |c: &fos_nucleus_object::ForeignConsumer| c.active && c.dma_stalled;
                let ids: Vec<_> = mgr.consumers().iter().filter(|c| waits(c)).collect();
                for id in ids.iter().map(|c| c.id).collect::<Vec<_>>() {
                    mgr.quiesce_consumer_dma(id).unwrap();
                }
            }
        }
        assert_eq!(place, CleanupPlace::Clean);
        assert_eq!(tangle_fault(&ledger, &mgr, ends), None, "seed {seed}");
        assert_eq!(tangle_fault(&ledger_once, &once, ends), None, "seed {seed}");
        assert!(
            looks >= places,
            "seed {seed}: {places} places in {looks} steps"
        );
        assert_eq!(tangle_differs(&before, &once, ends), None, "seed {seed}");
        if !others_act {
            assert_eq!(tangle_differs(&before, &mgr, ends), None, "seed {seed}");
            assert_eq!(mgr.events(), once.events(), "seed {seed}");
        }
    }
    println!(
        "Simulated: slices stopped at {stops:?} handles, objects, cells and consumers, {stalled} \
         devices at work, {refused} refused, {let_go} let go meanwhile"
    );
    // A campaign that never stops somewhere shows nothing about that place.
    assert!(stops.iter().all(|&stops| stops > 0) && stalled > 0 && refused > 0 && let_go > 0);
}

fn verify_fos_37ycc_descriptor_aliases_unit_suite() {
    // 1. OOM rollback sweep on `fork_process`: failing at every allocation site leaves child
    //    region memory_local == 0, child handle table empty, and parent untouched.
    for fail_at in 1..=10 {
        let mut init_budget = AllocBudget::unlimited();
        let mut ledger =
            SimpleRegionLedger::new_root(128, 128, 128, true, &mut init_budget).unwrap();
        let r_parent = ledger
            .open_child(0, 1, 32, 0, 32, &mut init_budget)
            .unwrap();
        let r_child = ledger
            .open_child(0, 2, 32, 0, 32, &mut init_budget)
            .unwrap();
        let mut mgr = ObjectManager::new(false);
        let t_parent = mgr.create_table(1, 16, u64::MAX, &mut init_budget).unwrap();
        let t_child = mgr.create_table(2, 16, u64::MAX, &mut init_budget).unwrap();
        let mut dm = DescriptorAliasManager::new();
        let p_parent = dm
            .create_process(&mgr, 1, t_parent, r_parent, 16, &mut init_budget)
            .unwrap();
        let h0 = mgr
            .create_object(
                &mut ledger,
                t_parent,
                r_parent,
                CreateOptions::memory_object(10, 1),
                None,
                &mut init_budget,
            )
            .unwrap();
        let h1 = mgr
            .create_object(
                &mut ledger,
                t_parent,
                r_parent,
                CreateOptions::memory_object(20, 1),
                None,
                &mut init_budget,
            )
            .unwrap();
        let fd0 = dm
            .install_handle(&mgr, p_parent, h0, false, &mut init_budget)
            .unwrap();
        let _fd0_dup = dm
            .dup(&mgr, &ledger, p_parent, fd0, true, &mut init_budget)
            .unwrap();
        let _fd1 = dm
            .install_handle(&mgr, p_parent, h1, false, &mut init_budget)
            .unwrap();

        let mut oom_budget = AllocBudget::fail_on(fail_at);
        let res = dm.fork_process(
            &mut mgr,
            &mut ledger,
            p_parent,
            2,
            t_child,
            r_child,
            &mut oom_budget,
        );
        dm.verify_invariants().unwrap();
        match res {
            Ok(_) => {
                assert_eq!(ledger.region(r_child).unwrap().memory_local, 2);
                break;
            }
            Err(DescriptorError::Object(ObjectError::OutOfMemory)) => {
                assert_eq!(ledger.region(r_child).unwrap().memory_local, 0);
                assert_eq!(mgr.table(t_child).unwrap().occupied_count(), 0);
                assert_eq!(dm.read_fd(&mgr, &ledger, p_parent, fd0), Ok(10));
            }
            other => panic!("unexpected fork OOM result at fail_at={fail_at}: {other:?}"),
        }
    }

    // 2. Non-duplicable object kind (`Lease`) and non-transferable handle refuse `dup`/`SCM_RIGHTS`.
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(128, 128, 128, true, &mut budget).unwrap();
    let r_a = ledger.open_child(0, 1, 32, 0, 32, &mut budget).unwrap();
    let r_b = ledger.open_child(0, 2, 32, 0, 32, &mut budget).unwrap();
    let r_fl = ledger.open_child(0, 3, 32, 0, 32, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let t_a = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    let t_b = mgr.create_table(2, 16, u64::MAX, &mut budget).unwrap();
    let t_fl = mgr.create_table(3, 16, u64::MAX, &mut budget).unwrap();
    let mut dm = DescriptorAliasManager::new();
    let p_a = dm
        .create_process(&mgr, 1, t_a, r_a, 8, &mut budget)
        .unwrap();
    let p_b = dm
        .create_process(&mgr, 2, t_b, r_b, 8, &mut budget)
        .unwrap();
    let chan = dm
        .create_scm_channel(&mgr, t_fl, r_fl, 2, &mut budget)
        .unwrap();

    let mut lease_opts = CreateOptions::value_cell(1);
    lease_opts.kind = ObjectKind::Lease;
    lease_opts.initial_rights = Rights::READ;
    let h_lease = mgr
        .create_object(&mut ledger, t_a, r_a, lease_opts, None, &mut budget)
        .unwrap();
    let fd_lease = dm
        .install_handle(&mgr, p_a, h_lease, false, &mut budget)
        .unwrap();
    assert_eq!(
        dm.dup(&mgr, &ledger, p_a, fd_lease, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    assert_eq!(
        dm.scm_send_fd(
            &mut mgr,
            &mut ledger,
            chan,
            p_a,
            fd_lease,
            None,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    dm.close_fd(&mut mgr, &mut ledger, p_a, fd_lease, &mut budget)
        .unwrap();

    // 3. Full `dup2` self-alias preserves `cloexec`, and `dup2` into another slot sharing the SAME
    //    OFD keeps exact refcount while updating `cloexec` and bumping slot generation.
    let h_mem = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::memory_object(314, 1),
            None,
            &mut budget,
        )
        .unwrap();
    let f0 = dm
        .install_handle(&mgr, p_a, h_mem, false, &mut budget)
        .unwrap();
    let f1 = dm.dup(&mgr, &ledger, p_a, f0, false, &mut budget).unwrap();
    let ofd = dm.ofd_id(p_a, f0).unwrap();
    assert_eq!(dm.ofd_refcount(ofd), Some(2));
    assert_eq!(
        dm.dup2(&mut mgr, &mut ledger, p_a, f0, f1, true, &mut budget),
        Ok(f1)
    );
    assert_eq!(dm.ofd_refcount(ofd), Some(2));
    assert_eq!(dm.get_cloexec(p_a, f1), Ok(true));
    assert_eq!(dm.fd_generation(p_a, f1), Some(2));

    // 4. `SCM_RIGHTS` delivery stripping TRANSFER delivers READ-only without wedging the channel,
    //    then send while live + whole-object revoke while in flight + stale-flight close.
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        p_a,
        f0,
        Some(Rights::READ),
        &mut budget,
    )
    .unwrap();
    let f_ro = dm
        .scm_recv_fd(&mut mgr, &mut ledger, chan, p_b, false, &mut budget)
        .unwrap();
    assert_eq!(dm.read_fd(&mgr, &ledger, p_b, f_ro), Ok(314));
    assert_eq!(dm.rights_fd(&mgr, &ledger, p_b, f_ro), Ok(Rights::READ));
    assert_eq!(
        dm.scm_send_fd(&mut mgr, &mut ledger, chan, p_b, f_ro, None, &mut budget),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    dm.close_fd(&mut mgr, &mut ledger, p_b, f_ro, &mut budget)
        .unwrap();

    dm.scm_send_fd(&mut mgr, &mut ledger, chan, p_a, f0, None, &mut budget)
        .unwrap();
    assert_eq!(dm.scm_in_flight(chan), Ok(1));
    assert_eq!(
        dm.revoke_whole_fd(&mut mgr, &mut ledger, p_a, f0, 8, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert_eq!(
        dm.scm_recv_fd(&mut mgr, &mut ledger, chan, p_b, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::Revoked))
    );
    assert_eq!(dm.scm_in_flight(chan), Ok(0));
    assert_eq!(ledger.region(r_fl).unwrap().memory_local, 0);
    // Closing inert revoked aliases succeeds and makes raw handle stale.
    dm.close_fd(&mut mgr, &mut ledger, p_a, f0, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f1, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.read_value(&ledger, t_a, h_mem),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(
        dm.read_fd(&mgr, &ledger, p_a, f0),
        Err(DescriptorError::BadFd)
    );
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan, &mut budget),
        Ok(0)
    );
    assert_eq!(dm.verify_invariants(), Ok(()));

    // Pass-4 regression: `scm_close_channel` with queued entries must fail closed WITHOUT marking
    // the channel closed if the flight region is fenced/finalizing, preserving invariants.
    let h_keep = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::memory_object(77, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let f_keep = dm
        .install_handle(&mgr, p_a, h_keep, false, &mut budget)
        .unwrap();
    // Pass-5 regression: wrapping the same live Nucleus handle into a second OFD must fail closed
    // so closing one fd cannot release the underlying handle out from under the other OFD.
    assert_eq!(
        dm.install_handle(&mgr, p_a, h_keep, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    let chan2 = dm
        .create_scm_channel(&mgr, t_fl, r_fl, 2, &mut budget)
        .unwrap();
    dm.scm_send_fd(&mut mgr, &mut ledger, chan2, p_a, f_keep, None, &mut budget)
        .unwrap();
    ledger.set_cleanup_fenced(r_fl, true).unwrap();
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan2, &mut budget),
        Err(DescriptorError::Object(ObjectError::RegionClosing))
    );
    assert_eq!(dm.scm_in_flight(chan2), Ok(1));
    assert_eq!(dm.verify_invariants(), Ok(()));
    ledger.set_cleanup_fenced(r_fl, false).unwrap();
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan2, &mut budget),
        Ok(1)
    );
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_keep, &mut budget)
        .unwrap();
    assert_eq!(dm.verify_invariants(), Ok(()));

    // Pass-6 regressions (Doctrine C12):
    // 1. `dup` and `dup2` MUST refuse `one_shot` and `nondelegable` handles just like `ObjectManager::duplicate`.
    // 2. `scm_send_fd` MUST refuse `borrowed`/`per_activation`/`custody_bound` handles even when
    //    the channel's flight table and region alias the sender's table and region.
    let mut oneshot_opts = CreateOptions::memory_object(88, 0);
    oneshot_opts.entry_flags.one_shot = true;
    let h_oneshot = mgr
        .create_object(&mut ledger, t_a, r_a, oneshot_opts, None, &mut budget)
        .unwrap();
    let f_oneshot = dm
        .install_handle(&mgr, p_a, h_oneshot, false, &mut budget)
        .unwrap();
    assert_eq!(
        dm.dup(&mgr, &ledger, p_a, f_oneshot, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    assert_eq!(
        dm.dup2(&mut mgr, &mut ledger, p_a, f_oneshot, 4, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );

    let mut nondeleg_opts = CreateOptions::memory_object(89, 0);
    nondeleg_opts.entry_flags.nondelegable = true;
    let h_nondeleg = mgr
        .create_object(&mut ledger, t_a, r_a, nondeleg_opts, None, &mut budget)
        .unwrap();
    let f_nondeleg = dm
        .install_handle(&mgr, p_a, h_nondeleg, false, &mut budget)
        .unwrap();
    assert_eq!(
        dm.dup(&mgr, &ledger, p_a, f_nondeleg, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    assert_eq!(
        dm.dup2(
            &mut mgr,
            &mut ledger,
            p_a,
            f_nondeleg,
            4,
            false,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );

    let mut borrowed_opts = CreateOptions::memory_object(90, 0);
    borrowed_opts.entry_flags.borrowed = true;
    let h_borrowed = mgr
        .create_object(&mut ledger, t_a, r_a, borrowed_opts, None, &mut budget)
        .unwrap();
    let f_borrowed = dm
        .install_handle(&mgr, p_a, h_borrowed, false, &mut budget)
        .unwrap();
    let chan_same_scope = dm
        .create_scm_channel(&mgr, t_a, r_a, 2, &mut budget)
        .unwrap();
    assert_eq!(
        dm.scm_send_fd(
            &mut mgr,
            &mut ledger,
            chan_same_scope,
            p_a,
            f_borrowed,
            None,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::RightsDenied))
    );
    assert_eq!(dm.scm_in_flight(chan_same_scope), Ok(0));
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan_same_scope, &mut budget),
        Ok(0)
    );

    dm.close_fd(&mut mgr, &mut ledger, p_a, f_oneshot, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_nondeleg, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_borrowed, &mut budget)
        .unwrap();
    assert_eq!(dm.verify_invariants(), Ok(()));

    // Pass-7 descriptor regressions (OBJ-6, OBJ-7, OBJ-8):
    // OBJ-6: `scm_recv_fd` on a revoked in-flight handle with busy flight_region must NOT pop/leak.
    let h_scm_p7 = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::value_cell(770),
            None,
            &mut budget,
        )
        .unwrap();
    let f_scm_p7 = dm
        .install_handle(&mgr, p_a, h_scm_p7, false, &mut budget)
        .unwrap();
    let chan_p7 = dm
        .create_scm_channel(&mgr, t_fl, r_fl, 2, &mut budget)
        .unwrap();
    let fl_mem_before = ledger.region(r_fl).unwrap().memory_local;
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan_p7,
        p_a,
        f_scm_p7,
        None,
        &mut budget,
    )
    .unwrap();
    assert_eq!(ledger.region(r_fl).unwrap().memory_local, fl_mem_before + 1);
    mgr.revoke_whole_object(&mut ledger, t_a, h_scm_p7, 8, &mut budget)
        .unwrap();
    ledger.set_member_away(r_fl, true).unwrap();
    assert_eq!(
        dm.scm_recv_fd(&mut mgr, &mut ledger, chan_p7, p_b, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    assert_eq!(dm.scm_in_flight(chan_p7), Ok(1));
    ledger.set_member_away(r_fl, false).unwrap();
    assert_eq!(
        dm.scm_recv_fd(&mut mgr, &mut ledger, chan_p7, p_b, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::Revoked))
    );
    assert_eq!(dm.scm_in_flight(chan_p7), Ok(0));
    assert_eq!(ledger.region(r_fl).unwrap().memory_local, fl_mem_before);
    dm.scm_close_channel(&mut mgr, &mut ledger, chan_p7, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_scm_p7, &mut budget)
        .unwrap();

    // OBJ-7: `fork_process` rejects away or cleanup-fenced child_region up front with zero leaks.
    let h_fork_p7 = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::value_cell(771),
            None,
            &mut budget,
        )
        .unwrap();
    let f_fork_p7 = dm
        .install_handle(&mgr, p_a, h_fork_p7, false, &mut budget)
        .unwrap();
    let r_child_p7 = ledger.open_child(0, 77, 16, 16, 16, &mut budget).unwrap();
    let t_child_p7 = mgr.create_table(77, 8, u64::MAX, &mut budget).unwrap();
    ledger.set_member_away(r_child_p7, true).unwrap();
    assert_eq!(
        dm.fork_process(
            &mut mgr,
            &mut ledger,
            p_a,
            77,
            t_child_p7,
            r_child_p7,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    assert_eq!(ledger.region(r_child_p7).unwrap().memory_local, 0);
    ledger.set_member_away(r_child_p7, false).unwrap();
    ledger.set_cleanup_fenced(r_child_p7, true).unwrap();
    assert_eq!(
        dm.fork_process(
            &mut mgr,
            &mut ledger,
            p_a,
            77,
            t_child_p7,
            r_child_p7,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::RegionClosing))
    );
    assert_eq!(ledger.region(r_child_p7).unwrap().memory_local, 0);
    ledger.set_cleanup_fenced(r_child_p7, false).unwrap();

    // OBJ-8: `close_fd`/`dup2` enforce release admissibility even when OFD refcount > 1,
    // and `exec_cloexec` pre-validates all cloexec slots atomically before closing any.
    let f_shared_dup = dm
        .dup(&mgr, &ledger, p_a, f_fork_p7, true, &mut budget)
        .unwrap();
    let h_other_reg = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_child_p7,
            CreateOptions::value_cell(772),
            None,
            &mut budget,
        )
        .unwrap();
    let f_other_cloexec = dm
        .install_handle(&mgr, p_a, h_other_reg, true, &mut budget)
        .unwrap();
    ledger.set_member_away(r_a, true).unwrap();
    assert_eq!(
        dm.close_fd(&mut mgr, &mut ledger, p_a, f_shared_dup, &mut budget),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    assert_eq!(
        dm.dup2(
            &mut mgr,
            &mut ledger,
            p_a,
            f_other_cloexec,
            f_shared_dup,
            false,
            &mut budget
        ),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    // `exec_cloexec` has two cloexec fds (`f_shared_dup` in away `r_a`, `f_other_cloexec` in home `r_child_p7`).
    // It MUST fail closed with Busy and leave BOTH fds open!
    assert_eq!(
        dm.exec_cloexec(&mut mgr, &mut ledger, p_a, &mut budget),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    assert_eq!(dm.read_fd(&mgr, &ledger, p_a, f_other_cloexec), Ok(772));
    ledger.set_member_away(r_a, false).unwrap();
    assert_eq!(
        dm.exec_cloexec(&mut mgr, &mut ledger, p_a, &mut budget),
        Ok(2)
    );
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_fork_p7, &mut budget)
        .unwrap();

    // OBJ-9: `scm_close_channel` must pre-validate EVERY queued in-flight handle atomically
    // before releasing or popping any entry, so a stale second entry never half-drains the channel.
    let h_scm_a = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::value_cell(901),
            None,
            &mut budget,
        )
        .unwrap();
    let h_scm_b = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::value_cell(902),
            None,
            &mut budget,
        )
        .unwrap();
    let f_scm_a = dm
        .install_handle(&mgr, p_a, h_scm_a, false, &mut budget)
        .unwrap();
    let f_scm_b = dm
        .install_handle(&mgr, p_a, h_scm_b, false, &mut budget)
        .unwrap();
    let t_fl_p9 = mgr.create_table(909, 4, u64::MAX, &mut budget).unwrap();
    let chan_p9 = dm
        .create_scm_channel(&mgr, t_fl_p9, r_fl, 2, &mut budget)
        .unwrap();
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan_p9,
        p_a,
        f_scm_a,
        None,
        &mut budget,
    )
    .unwrap();
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan_p9,
        p_a,
        f_scm_b,
        None,
        &mut budget,
    )
    .unwrap();
    // Release the second in-flight handle out-of-band so slot 0 stays live while slot 1 is stale.
    mgr.release(&mut ledger, t_fl_p9, HandleValue::new(1, 1), &mut budget)
        .unwrap();
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan_p9, &mut budget),
        Err(DescriptorError::Object(ObjectError::StaleHandle))
    );
    // Both queue slots remain intact and the first in-flight handle is still live and readable!
    assert_eq!(dm.scm_in_flight(chan_p9), Ok(2));
    assert_eq!(
        mgr.read_value(&ledger, t_fl_p9, HandleValue::new(0, 1)),
        Ok(901)
    );
    // Receiving the healthy head succeeds, then the stale tail is retired cleanly, and close finishes.
    let f_recv_a = dm
        .scm_recv_fd(&mut mgr, &mut ledger, chan_p9, p_b, false, &mut budget)
        .unwrap();
    assert_eq!(dm.read_fd(&mgr, &ledger, p_b, f_recv_a), Ok(901));
    assert_eq!(
        dm.scm_recv_fd(&mut mgr, &mut ledger, chan_p9, p_b, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::StaleHandle))
    );
    assert_eq!(
        dm.scm_close_channel(&mut mgr, &mut ledger, chan_p9, &mut budget),
        Ok(0)
    );
    dm.close_fd(&mut mgr, &mut ledger, p_b, f_recv_a, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_scm_a, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_scm_b, &mut budget)
        .unwrap();
    assert_eq!(dm.verify_invariants(), Ok(()));
    pane5_descriptor_ensure_slot_oom_and_scm_aliasing_and_max_fds();
}

fn pane5_descriptor_ensure_slot_oom_and_scm_aliasing_and_max_fds() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(128, 128, 128, true, &mut budget).unwrap();
    let r_a = ledger.open_child(0, 1, 32, 0, 32, &mut budget).unwrap();
    let r_b = ledger.open_child(0, 2, 32, 0, 32, &mut budget).unwrap();
    let mut mgr = ObjectManager::new(true);
    let t_a = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    let t_b = mgr.create_table(2, 16, u64::MAX, &mut budget).unwrap();
    let mut dm = DescriptorAliasManager::new();

    // Negative: on 64-bit, `max_fds` above `u32::MAX + 1` must fail closed instead of
    // silently truncating `Fd = u32` later.
    #[cfg(target_pointer_width = "64")]
    assert_eq!(
        dm.create_process(&mgr, 99, t_a, r_a, (u32::MAX as usize) + 2, &mut budget),
        Err(DescriptorError::FdTableFull)
    );

    let p_a = dm
        .create_process(&mgr, 1, t_a, r_a, 32, &mut budget)
        .unwrap();
    let p_b = dm
        .create_process(&mgr, 2, t_b, r_b, 8, &mut budget)
        .unwrap();
    let h0 = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::memory_object(42, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let f0 = dm
        .install_handle(&mgr, p_a, h0, false, &mut budget)
        .unwrap();
    let ofd0 = dm.ofd_id(p_a, f0).unwrap();

    // Planted negative: `dup2` growing slots across multiple reallocations under OOM must
    // fail atomically without partially mutating slot state or refcounts; positive retry succeeds.
    assert_eq!(
        dm.dup2(
            &mut mgr,
            &mut ledger,
            p_a,
            f0,
            24,
            true,
            &mut AllocBudget::fail_on(1)
        ),
        Err(DescriptorError::Object(ObjectError::OutOfMemory))
    );
    assert_eq!(dm.ofd_refcount(ofd0), Some(1));
    assert_eq!(dm.fd_generation(p_a, 3), None);
    assert_eq!(dm.fd_generation(p_a, 24), None);
    assert_eq!(dm.verify_invariants(), Ok(()));
    assert_eq!(
        dm.dup2(&mut mgr, &mut ledger, p_a, f0, 24, true, &mut budget),
        Ok(24)
    );
    assert_eq!(dm.ofd_refcount(ofd0), Some(2));
    dm.close_fd(&mut mgr, &mut ledger, p_a, 24, &mut budget)
        .unwrap();

    // Planted negative: when an SCM_RIGHTS channel's flight_table aliases `p_a`'s table `t_a`,
    // `install_handle` MUST reject wrapping the in-flight handle into an OFD so closing the fd
    // cannot release the handle out from under the channel.
    let chan_same_table = dm
        .create_scm_channel(&mgr, t_a, r_a, 2, &mut budget)
        .unwrap();
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan_same_table,
        p_a,
        f0,
        None,
        &mut budget,
    )
    .unwrap();
    // `h0` occupied slot 0 in `t_a`; the duplicated in-flight handle sits in slot 1 of `t_a`.
    let flight_handle = HandleValue::new(1, 1);
    assert_eq!(
        dm.install_handle(&mgr, p_a, flight_handle, false, &mut budget),
        Err(DescriptorError::Object(ObjectError::Busy))
    );
    assert_eq!(dm.verify_invariants(), Ok(()));

    // Positive: a distinct live handle in the same table installs cleanly, and the queued
    // flight handle still delivers intact to `p_b`.
    let h_distinct = mgr
        .create_object(
            &mut ledger,
            t_a,
            r_a,
            CreateOptions::memory_object(99, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let f_distinct = dm
        .install_handle(&mgr, p_a, h_distinct, false, &mut budget)
        .unwrap();
    assert_eq!(dm.read_fd(&mgr, &ledger, p_a, f_distinct), Ok(99));
    let f_recv = dm
        .scm_recv_fd(
            &mut mgr,
            &mut ledger,
            chan_same_table,
            p_b,
            false,
            &mut budget,
        )
        .unwrap();
    assert_eq!(dm.read_fd(&mgr, &ledger, p_b, f_recv), Ok(42));
    dm.scm_close_channel(&mut mgr, &mut ledger, chan_same_table, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_b, f_recv, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f_distinct, &mut budget)
        .unwrap();
    dm.close_fd(&mut mgr, &mut ledger, p_a, f0, &mut budget)
        .unwrap();
    assert_eq!(dm.verify_invariants(), Ok(()));
}

#[test]
fn revoke_whole_object_resumes_draining_and_rejects_revoker_handle() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(256, 256, 512, true, &mut budget).unwrap();
    let r_home = ledger.open_child(0, 1, 64, 64, 128, &mut budget).unwrap();
    let r_peer = ledger.open_child(0, 2, 64, 64, 128, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    let root = mgr
        .create_object(
            &mut ledger,
            table,
            r_home,
            CreateOptions::memory_object(11, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let readonly = mgr
        .duplicate(&mut ledger, table, root, Rights::READ, &mut budget)
        .unwrap();
    let (_derived, revoker) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            root,
            Rights::READ.union(Rights::MAP_READ),
            DeriveOptions { unmaps: true },
            &mut budget,
        )
        .unwrap();
    // `revoke_whole_object` MUST refuse a `Revoker` handle instead of revoking the Revoker object.
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, revoker, 8, &mut budget),
        Err(ObjectError::WrongObjectKind)
    );
    assert_eq!(mgr.revoker_is_retired(&ledger, table, revoker), Ok(false));

    // Direct stalled consumer on `root`: first call returns Draining; retry after quiescing MUST
    // succeed and complete teardown instead of failing with `ObjectError::Revoked`.
    let c_stalled = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: root,
                consumer_region: r_peer,
                kind: ConsumerKind::DeviceDma,
                dma_stalled: true,
            },
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, root, 8, &mut budget),
        Ok(RevokeOutcome::Draining)
    );
    // A non-REVOKE handle cannot resume drain.
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, readonly, 8, &mut budget),
        Err(ObjectError::Revoked)
    );
    mgr.quiesce_consumer_dma(c_stalled).unwrap();
    assert_eq!(
        mgr.revoke_whole_object(&mut ledger, table, root, 8, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);
}

#[test]
fn register_consumer_enforces_kind_and_confinement_flags() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(256, 256, 512, true, &mut budget).unwrap();
    let r_home = ledger.open_child(0, 1, 64, 64, 128, &mut budget).unwrap();
    let r_peer = ledger.open_child(0, 2, 64, 64, 128, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(false);
    let table = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();

    // Region handle cannot back a persistent consumer.
    let region_opts = CreateOptions {
        kind: ObjectKind::Region,
        initial_rights: Rights::READ
            .union(Rights::MAP_READ)
            .union(Rights::ACCEPT_ENTRY),
        initial_value: 0,
        page_charge: 0,
        label: 0,
        pinned: false,
        custody_bound: false,
        sealed_executable: false,
        entry_flags: EntryFlags::ordinary(),
    };
    let h_region = mgr
        .create_object(
            &mut ledger,
            table,
            r_home,
            region_opts,
            Some(r_home),
            &mut budget,
        )
        .unwrap();
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: h_region,
                consumer_region: r_home,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::WrongObjectKind)
    );

    // One-shot handle cannot register a persistent consumer even in its own region.
    let mut oneshot_opts = CreateOptions::memory_object(1, 0);
    oneshot_opts.entry_flags.one_shot = true;
    let h_oneshot = mgr
        .create_object(&mut ledger, table, r_home, oneshot_opts, None, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: h_oneshot,
                consumer_region: r_home,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::RightsDenied)
    );

    // Confined (borrowed/nondelegable/custody_bound) handle cannot register a foreign consumer.
    let mut confined_opts = CreateOptions::memory_object(2, 0);
    confined_opts.entry_flags.borrowed = true;
    let h_confined = mgr
        .create_object(&mut ledger, table, r_home, confined_opts, None, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: h_confined,
                consumer_region: r_peer,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        ),
        Err(ObjectError::RightsDenied)
    );
}

#[test]
fn restore_table_rejects_zero_refcount_closing_home_and_forged_kind_rights() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(256, 256, 512, true, &mut budget).unwrap();
    let r_home = ledger.open_child(0, 1, 64, 64, 128, &mut budget).unwrap();
    let r_peer = ledger.open_child(0, 2, 64, 64, 128, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(false);
    let t_home = mgr.create_table(1, 16, u64::MAX, &mut budget).unwrap();
    let t_peer = mgr.create_table(2, 16, u64::MAX, &mut budget).unwrap();

    // 1. Zero-refcount object with a lingering consumer must NOT have handle authority resurrected.
    let h_zero = mgr
        .create_object(
            &mut ledger,
            t_home,
            r_home,
            CreateOptions::memory_object(7, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let _c = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: t_home,
                handle: h_zero,
                consumer_region: r_peer,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();
    let snap_zero = mgr.snapshot_table(t_home, &mut budget).unwrap();
    mgr.release(&mut ledger, t_home, h_zero, &mut budget)
        .unwrap();
    assert_eq!(
        mgr.restore_table(&ledger, &snap_zero, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 2. Forged ACCEPT_ENTRY on a non-Region object and forged rights on a Revoker object fail closed.
    let h_mem = mgr
        .create_object(
            &mut ledger,
            t_home,
            r_home,
            CreateOptions::memory_object(8, 0),
            None,
            &mut budget,
        )
        .unwrap();
    let mut snap_accept = mgr.snapshot_table(t_home, &mut budget).unwrap();
    for i in 0..snap_accept.slots.len() {
        if let Some(slot) = snap_accept.slots.get_mut(i)
            && let SlotState::Occupied(ref mut entry) = slot.state
        {
            entry.rights = entry.rights.union(Rights::ACCEPT_ENTRY);
        }
    }
    assert_eq!(
        mgr.restore_table(&ledger, &snap_accept, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 3. Object whose `obj.home` is Draining/Closing cannot gain restored handles via peer table.
    let h_xfer = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: t_home,
                handle: h_mem,
                dst_table: t_peer,
                dst_region: r_peer,
                mask: Some(Rights::READ),
            },
            &mut budget,
        )
        .unwrap();
    let _ = h_xfer;
    let snap_peer = mgr.snapshot_table(t_peer, &mut budget).unwrap();
    ledger.set_phase(r_home, RegionPhase::Draining).unwrap();
    assert_eq!(
        mgr.restore_table(&ledger, &snap_peer, &mut budget),
        Err(ObjectError::RegionClosing)
    );
}
