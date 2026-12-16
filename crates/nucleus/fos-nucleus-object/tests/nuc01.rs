//! Unit, concurrency, Miri weak-memory, and fuzz suite for `NUC.01` (`fos-zkltf`).
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{
    AtomicRevocationObject, CellDrainState, ConsumerKind, ConsumerSpec, CreateOptions,
    DeriveOptions, EntryFlags, HandleSlot, HandleTable, HandleTableSnapshot, HandleValue,
    LinearizationEvent, MAX_REVOCATION_CHAIN_DEPTH, ObjectError, ObjectKind, ObjectManager,
    RegionPhase, RevokeOutcome, Rights, SimpleRegionLedger, SlotGeneration, SlotState,
    TicketClaimant, TransferSpec,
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
    let restored = mgr.restore_table(&snap, &mut budget).unwrap();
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
/// - `retire_region_objects` reports `Draining` (never false `Retired`) while DMA is stalled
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

    // Stalled DMA keeps `retire_region_objects` in `Draining` until DMA quiesces!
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
    assert_eq!(
        mgr.retire_region_objects(&mut ledger, home, 16, &mut budget),
        Ok(RevokeOutcome::Draining)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 1);

    mgr.quiesce_consumer_dma(dma_id).unwrap();
    assert_eq!(
        mgr.retire_region_objects(&mut ledger, home, 16, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);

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
    let restored_t = mgr.restore_table(&good_snap, &mut budget).unwrap();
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
        mgr.restore_table(&dangling_snap, &mut budget),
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
    let p3_oid = mgr
        .table(t_p3)
        .unwrap()
        .lookup_raw(h_p3)
        .unwrap()
        .object_id;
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
        mgr.restore_table(&retired_snap_before_release, &mut budget),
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
    if let SlotState::Occupied(ref mut entry) = cross_cell_snap.slots.get_mut(h_b.slot).unwrap().state
    {
        entry.revocation_chain = entry.revocation_chain.try_push(a_cell_id).unwrap();
    }
    assert_eq!(
        mgr.restore_table(&cross_cell_snap, &mut budget),
        Err(ObjectError::InvalidSnapshot)
    );

    // 4. `AtomicRevocationObject::is_grant_live` returns false once a grant is closed by consumer.
    let atomic_live = AtomicRevocationObject::try_new(2, &mut budget).unwrap();
    atomic_live.publish_grant(0, 1, false).unwrap();
    assert!(atomic_live.is_grant_live(0, 1));
    assert_eq!(atomic_live.consumer_close_range(0, 1), 1);
    assert!(!atomic_live.is_grant_live(0, 1));
}
