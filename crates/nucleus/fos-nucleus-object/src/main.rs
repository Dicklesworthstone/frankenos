//! Runnable CLI harness for `NUC.01` (`fos-zkltf`, `fos-27m`).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{
    AtomicRevocationObject, ConsumerKind, ConsumerSpec, CreateOptions, DeriveOptions, EntryFlags,
    HandleSlot, HandleTableSnapshot, HandleValue, LinearizationEvent, MAX_REVOCATION_CHAIN_DEPTH,
    ObjectError, ObjectKind, ObjectManager, RegionId, RegionPhase, RevokeOutcome, Rights,
    SimpleRegionLedger, SlotState, TableId, TransferSpec,
};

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

/// Exact `fos-zkltf` scripted object-lifetime scenario:
/// Cross-region transfer -> narrow rights -> revoke while recipient paused ->
/// retry stale/revoked handle -> observe first failed lookup, unchanged payload,
/// and final home and slot charges.
fn cmd_scenario() -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget)
        .map_err(|e| format!("root ledger failed: {e:?}"))?;
    let home_region = ledger
        .open_child(0, 1, 16, 16, 16, &mut budget)
        .map_err(|e| format!("home child failed: {e:?}"))?;
    let recv_region = ledger
        .open_child(0, 1, 16, 16, 16, &mut budget)
        .map_err(|e| format!("recv child failed: {e:?}"))?;

    let mut mgr = ObjectManager::new(true);
    let table = mgr
        .create_table(1, 32, u64::MAX, &mut budget)
        .map_err(|e| format!("table failed: {e:?}"))?;

    let orig = mgr
        .create_object(
            &mut ledger,
            table,
            home_region,
            CreateOptions::memory_object(42, 2),
            None,
            &mut budget,
        )
        .map_err(|e| format!("create failed: {e:?}"))?;

    // Duplicate and attenuate to READ + TRANSFER (drop WRITE and REHOME).
    let attenuated = mgr
        .duplicate(
            &mut ledger,
            table,
            orig,
            Rights::READ.union(Rights::TRANSFER),
            &mut budget,
        )
        .map_err(|e| format!("duplicate failed: {e:?}"))?;

    // Transfer attenuated handle from home_region to recv_region; object home remains home_region.
    let transferred = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: attenuated,
                dst_table: table,
                dst_region: recv_region,
                mask: None,
            },
            &mut budget,
        )
        .map_err(|e| format!("transfer failed: {e:?}"))?;

    // Denied write through attenuated transferred handle leaves payload 42 intact.
    let write_denied = mgr.write_value(&ledger, table, transferred, 999);
    if write_denied != Err(ObjectError::RightsDenied) {
        return Err(format!(
            "expected RightsDenied on write, got {write_denied:?}"
        ));
    }
    let val_before = mgr
        .read_value(&ledger, table, transferred)
        .map_err(|e| format!("read before revoke failed: {e:?}"))?;
    if val_before != 42 {
        return Err(format!("expected payload 42, got {val_before}"));
    }

    // Pause recipient member (away as guest), revoke whole object from home.
    ledger
        .set_member_away(recv_region, true)
        .map_err(|e| format!("pause recv failed: {e:?}"))?;
    let rev_outcome = mgr
        .revoke_whole_object(&mut ledger, table, orig, 64, &mut budget)
        .map_err(|e| format!("revoke failed: {e:?}"))?;
    if rev_outcome != RevokeOutcome::Retired {
        return Err(format!("expected Retired, got {rev_outcome:?}"));
    }

    // Resume recipient and retry stale/revoked handle AND old source slot.
    ledger
        .set_member_away(recv_region, false)
        .map_err(|e| format!("resume recv failed: {e:?}"))?;
    let first_failed_lookup = mgr.read_value(&ledger, table, transferred);
    if first_failed_lookup != Err(ObjectError::Revoked) {
        return Err(format!(
            "expected Revoked on transferred handle, got {first_failed_lookup:?}"
        ));
    }
    let old_slot_lookup = mgr.read_value(&ledger, table, attenuated);
    if old_slot_lookup != Err(ObjectError::StaleHandle) {
        return Err(format!(
            "expected StaleHandle on source slot, got {old_slot_lookup:?}"
        ));
    }

    // Payload unchanged, home retains object+page+orig-slot charge, recv retains 1 slot charge until release.
    let payload_after = mgr.objects()[0].value;
    let home_mem_before_release = ledger.region(home_region).unwrap().memory_local;
    let recv_mem_before_release = ledger.region(recv_region).unwrap().memory_local;
    if payload_after != 42 || home_mem_before_release != 4 || recv_mem_before_release != 1 {
        return Err(format!(
            "unexpected charges before release: payload={payload_after} home={home_mem_before_release} recv={recv_mem_before_release}"
        ));
    }

    // Recipient can still release its inert revoked entry.
    mgr.release(&mut ledger, table, transferred, &mut budget)
        .map_err(|e| format!("release revoked entry failed: {e:?}"))?;
    let recv_mem_after = ledger.region(recv_region).unwrap().memory_local;
    let census = mgr.census();
    if recv_mem_after != 0 || census.active_consumers_on_revoked_objects != 0 {
        return Err(format!(
            "unexpected post-release state: recv_mem={recv_mem_after} census={census:?}"
        ));
    }

    println!(
        "{{\"check\":\"scenario\",\"status\":\"passed\",\"first_failed_lookup\":\"Revoked\",\"old_slot_lookup\":\"StaleHandle\",\"payload_unchanged\":{payload_after},\"home_memory_charge\":{home_mem_before_release},\"recv_slot_charge_before_release\":{recv_mem_before_release},\"recv_slot_charge_after_release\":{recv_mem_after},\"revoked_object_mappings\":{}}}",
        census.active_consumers_on_revoked_objects
    );
    Ok(())
}

/// Race whole-object revocation, selective revocation, and consumer close with
/// concurrent grant publication and stalled DMA (`fos-heu`, `fos-58i`, §7.5).
fn cmd_revocation_race(mappings: usize) -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let shared = Arc::new(
        AtomicRevocationObject::try_new(mappings, &mut budget)
            .map_err(|e| format!("atomic obj failed: {e:?}"))?,
    );

    let half = mappings / 2;
    for slot in 0..half {
        let stalled = slot % 8 == 0;
        shared
            .publish_grant(slot, 1, stalled)
            .map_err(|e| format!("pre-publish {slot} failed: {e:?}"))?;
    }

    let pub_obj = Arc::clone(&shared);
    let rev_obj = Arc::clone(&shared);
    let sel_obj = Arc::clone(&shared);
    let con_obj = Arc::clone(&shared);

    let t_pub = thread::spawn(move || {
        let mut published = 0usize;
        let mut rejected = 0usize;
        for slot in half..mappings {
            match pub_obj.publish_grant(slot, 1, false) {
                Ok(_) => published += 1,
                Err(ObjectError::Revoked) => rejected += 1,
                Err(e) => panic!("unexpected publish error: {e:?}"),
            }
        }
        (published, rejected)
    });
    let t_rev = thread::spawn(move || rev_obj.revoke_whole_object());
    let t_sel = thread::spawn(move || sel_obj.revoke_selective());
    let t_con = thread::spawn(move || con_obj.consumer_close_range(0, mappings));

    let (pub_ok, pub_rej) = t_pub.join().map_err(|_| "publisher panicked".to_string())?;
    let (new_gen, rev_claimed, rev_stalled) =
        t_rev.join().map_err(|_| "revoker panicked".to_string())?;
    let (sel_outcome, sel_claimed) = t_sel.join().map_err(|_| "selective panicked".to_string())?;
    let con_claimed = t_con.join().map_err(|_| "consumer panicked".to_string())?;

    if half > 0 && shared.remaining_active_mappings() > 0 && shared.cell_retired() {
        return Err("cell falsely marked retired while stalled DMA remained".into());
    }

    for slot in 0..half {
        shared.quiesce_dma(slot);
    }
    let (drain_gen, drain_claimed, drain_stalled) = shared.revoke_whole_object();
    let (final_sel_outcome, final_sel_claimed) = shared.revoke_selective();

    let (total_published, total_claimed) = shared.totals();
    let remaining = shared.remaining_active_mappings();
    let sum_claims = rev_claimed + sel_claimed + con_claimed + drain_claimed + final_sel_claimed;

    if new_gen != 2
        || drain_gen != 2
        || drain_stalled != 0
        || remaining != 0
        || total_published != half + pub_ok
        || total_claimed != total_published
        || sum_claims != total_published
        || final_sel_outcome != RevokeOutcome::Retired
        || !shared.cell_retired()
    {
        return Err(format!(
            "race invariant violated: gen={new_gen} pub={total_published} claimed={total_claimed} sum={sum_claims} rem={remaining} sel={final_sel_outcome:?}"
        ));
    }

    for slot in 0..mappings {
        if shared.is_grant_live(slot, 1) {
            return Err(format!("grant at slot {slot} still live after revocation"));
        }
    }

    println!(
        "{{\"check\":\"revocation-race\",\"status\":\"passed\",\"mappings\":{mappings},\"published\":{total_published},\"rejected_during_race\":{pub_rej},\"claimed_once\":{total_claimed},\"rev_stalled_observed\":{rev_stalled},\"initial_sel_outcome\":\"{sel_outcome:?}\",\"remaining_active\":{remaining},\"sticky_retired\":true}}"
    );
    Ok(())
}

/// Exercise `object_rehome`, unfunded `BUDGET_EXHAUSTED`, revocation-cell `REHOME` denial,
/// non-allowlist denial, and separate `handle_rehome` (`fos-574`, §7.3, §A.3).
fn cmd_rehome() -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget)
        .map_err(|e| format!("root failed: {e:?}"))?;
    let proc_parent = ledger
        .open_child(0, 7, 40, 40, 40, &mut budget)
        .map_err(|e| format!("proc_parent failed: {e:?}"))?;
    let home_a = ledger
        .open_child(proc_parent, 7, 10, 10, 10, &mut budget)
        .map_err(|e| format!("home_a failed: {e:?}"))?;
    let poor_b = ledger
        .open_child(proc_parent, 7, 2, 2, 2, &mut budget)
        .map_err(|e| format!("poor_b failed: {e:?}"))?;
    let rich_c = ledger
        .open_child(proc_parent, 7, 10, 10, 10, &mut budget)
        .map_err(|e| format!("rich_c failed: {e:?}"))?;

    let mut mgr = ObjectManager::new(true);
    let table = mgr
        .create_table(7, 32, u64::MAX, &mut budget)
        .map_err(|e| format!("table failed: {e:?}"))?;

    let mem_h = mgr
        .create_object(
            &mut ledger,
            table,
            home_a,
            CreateOptions::memory_object(77, 3),
            None,
            &mut budget,
        )
        .map_err(|e| format!("create mem failed: {e:?}"))?;

    let before_a = ledger.region(home_a).unwrap().clone();
    let before_b = ledger.region(poor_b).unwrap().clone();
    let unfunded = mgr.object_rehome(&mut ledger, table, mem_h, poor_b, &mut budget);
    if unfunded != Err(ObjectError::BudgetExhausted) {
        return Err(format!("expected BudgetExhausted, got {unfunded:?}"));
    }
    if ledger.region(home_a).unwrap() != &before_a || ledger.region(poor_b).unwrap() != &before_b {
        return Err("unfunded rehome mutated ledger".into());
    }

    let (lent_h, _rev_h) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            mem_h,
            Rights::DEFAULT_REHOMEABLE,
            DeriveOptions { unmaps: true },
            &mut budget,
        )
        .map_err(|e| format!("derive failed: {e:?}"))?;
    if mgr.object_rehome(&mut ledger, table, lent_h, rich_c, &mut budget)
        != Err(ObjectError::RightsDenied)
    {
        return Err("lent handle unexpectedly allowed REHOME".into());
    }

    mgr.object_rehome(&mut ledger, table, mem_h, rich_c, &mut budget)
        .map_err(|e| format!("funded rehome failed: {e:?}"))?;
    if mgr.objects()[0].home != rich_c {
        return Err("object home did not update to rich_c".into());
    }

    // Cross-process ancestor (root process_id=0) MUST refuse handle_rehome.
    let reg_opts = CreateOptions {
        kind: ObjectKind::Region,
        initial_rights: Rights::ACCEPT_ENTRY.union(Rights::INSPECT),
        initial_value: 0,
        page_charge: 0,
        label: 0,
        pinned: false,
        custody_bound: false,
        sealed_executable: false,
        entry_flags: EntryFlags::ordinary(),
    };
    let root_reg_h = mgr
        .create_object(&mut ledger, table, 0, reg_opts, Some(0), &mut budget)
        .map_err(|e| format!("root reg handle failed: {e:?}"))?;
    if mgr.handle_rehome(&mut ledger, table, mem_h, root_reg_h, &mut budget)
        != Err(ObjectError::EntryNotRehomeable)
    {
        return Err("cross-process handle_rehome unexpectedly succeeded".into());
    }

    // Same-process ancestor (`proc_parent`) succeeds and moves ONLY slot liability, preserving object home.
    let parent_reg_h = mgr
        .create_object(
            &mut ledger,
            table,
            proc_parent,
            reg_opts,
            Some(proc_parent),
            &mut budget,
        )
        .map_err(|e| format!("parent reg handle failed: {e:?}"))?;
    let entry_before = mgr.table(table).unwrap().lookup_raw(mem_h).unwrap();
    mgr.handle_rehome(&mut ledger, table, mem_h, parent_reg_h, &mut budget)
        .map_err(|e| format!("handle_rehome failed: {e:?}"))?;
    let entry_after = mgr.table(table).unwrap().lookup_raw(mem_h).unwrap();
    if entry_before.owner != home_a
        || entry_after.owner != proc_parent
        || mgr.objects()[0].home != rich_c
    {
        return Err("handle_rehome violated slot/object ownership separation".into());
    }

    println!(
        "{{\"check\":\"rehome\",\"status\":\"passed\",\"unfunded_refused\":\"BudgetExhausted\",\"lent_rehome_denied\":true,\"cross_process_handle_rehome_denied\":true,\"object_home\":{rich_c},\"entry_owner_after_handle_rehome\":{proc_parent}}}"
    );
    Ok(())
}

/// Exercise slot generation exhaustion and retirement across snapshot/restore (`fos-s4e`).
fn cmd_gen_exhaust() -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, false, &mut budget)
        .map_err(|e| format!("root failed: {e:?}"))?;
    let mut mgr = ObjectManager::new(true);
    let table = mgr
        .create_table(1, 2, 2, &mut budget)
        .map_err(|e| format!("table failed: {e:?}"))?;

    let h0_g1 = mgr
        .create_object(
            &mut ledger,
            table,
            0,
            CreateOptions::value_cell(1),
            None,
            &mut budget,
        )
        .map_err(|e| format!("h0_g1 failed: {e:?}"))?;
    mgr.release(&mut ledger, table, h0_g1, &mut budget)
        .map_err(|e| format!("rel h0_g1 failed: {e:?}"))?;
    let h0_g2 = mgr
        .create_object(
            &mut ledger,
            table,
            0,
            CreateOptions::value_cell(2),
            None,
            &mut budget,
        )
        .map_err(|e| format!("h0_g2 failed: {e:?}"))?;
    mgr.release(&mut ledger, table, h0_g2, &mut budget)
        .map_err(|e| format!("rel h0_g2 failed: {e:?}"))?;

    let h1_g1 = mgr
        .create_object(
            &mut ledger,
            table,
            0,
            CreateOptions::value_cell(3),
            None,
            &mut budget,
        )
        .map_err(|e| format!("h1_g1 failed: {e:?}"))?;
    if h1_g1 != HandleValue::new(1, 1) {
        return Err(format!("expected slot 1 gen 1, got {h1_g1:?}"));
    }

    let snap = mgr
        .snapshot_table(table, &mut budget)
        .map_err(|e| format!("snapshot failed: {e:?}"))?;
    let restored = mgr
        .restore_table(&snap, &mut budget)
        .map_err(|e| format!("restore failed: {e:?}"))?;
    mgr.release(&mut ledger, restored, h1_g1, &mut budget)
        .map_err(|e| format!("rel restored h1_g1 failed: {e:?}"))?;
    let h1_g2 = mgr
        .create_object(
            &mut ledger,
            restored,
            0,
            CreateOptions::value_cell(4),
            None,
            &mut budget,
        )
        .map_err(|e| format!("h1_g2 failed: {e:?}"))?;
    mgr.release(&mut ledger, restored, h1_g2, &mut budget)
        .map_err(|e| format!("rel h1_g2 failed: {e:?}"))?;

    let exhausted = mgr.create_object(
        &mut ledger,
        restored,
        0,
        CreateOptions::value_cell(5),
        None,
        &mut budget,
    );
    if exhausted != Err(ObjectError::SlotsExhausted) {
        return Err(format!("expected SlotsExhausted, got {exhausted:?}"));
    }

    println!(
        "{{\"check\":\"gen-exhaust\",\"status\":\"passed\",\"retired_exhausted_slots\":{},\"allocation_after_exhaustion\":\"SlotsExhausted\"}}",
        mgr.table(restored).unwrap().retired_exhausted_count()
    );
    Ok(())
}

/// Deterministic seeded fuzz of handle calls asserting zero rights gain (FOS-INV-03),
/// authority enforcement (FOS-INV-02), chain depth bound, and census invariants (`fos-93u`).
fn cmd_fuzz_rights(steps: usize, seed: u64) -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let mut rng = SplitMix64(seed);
    let mut ledger = SimpleRegionLedger::new_root(1024, 1024, 2048, true, &mut budget)
        .map_err(|e| format!("root failed: {e:?}"))?;
    let r1 = ledger
        .open_child(0, 1, 256, 256, 512, &mut budget)
        .map_err(|e| format!("r1 failed: {e:?}"))?;
    let r2 = ledger
        .open_child(0, 1, 256, 256, 512, &mut budget)
        .map_err(|e| format!("r2 failed: {e:?}"))?;
    let regions = [0usize, r1, r2];

    let mut mgr = ObjectManager::new(false);
    let table = mgr
        .create_table(1, 512, u64::MAX, &mut budget)
        .map_err(|e| format!("table failed: {e:?}"))?;

    let mut live: Vec<(HandleValue, Rights)> = Vec::new();
    let mut revokers: Vec<HandleValue> = Vec::new();
    let mut accepted = 0usize;
    let mut refused = 0usize;

    for _ in 0..steps {
        let op = rng.next_u64() % 8;
        match op {
            0 => {
                let r = regions[(rng.next_u64() as usize) % regions.len()];
                let mask = Rights::from_bits(rng.next_u64() & Rights::DEFAULT_REHOMEABLE.bits());
                let mut opts = CreateOptions::memory_object(rng.next_u64(), 0);
                opts.initial_rights = mask;
                match mgr.create_object(&mut ledger, table, r, opts, None, &mut budget) {
                    Ok(h) => {
                        let actual = mgr.table(table).unwrap().lookup_raw(h).unwrap().rights;
                        if !actual.is_subset_of(mask) || actual.contains(Rights::EXECUTE) {
                            return Err("rights gain on create".into());
                        }
                        live.push((h, actual));
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            1 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let req = Rights::from_bits(rng.next_u64());
                match mgr.duplicate(&mut ledger, table, h, req, &mut budget) {
                    Ok(nh) => {
                        let actual = mgr.table(table).unwrap().lookup_raw(nh).unwrap().rights;
                        if !actual.is_subset_of(parent_rights) || !actual.is_subset_of(req) {
                            return Err(format!(
                                "FOS-INV-03 violation: parent={parent_rights:?} req={req:?} actual={actual:?}"
                            ));
                        }
                        live.push((nh, actual));
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            2 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let dst = regions[(rng.next_u64() as usize) % regions.len()];
                let req = Rights::from_bits(rng.next_u64());
                match mgr.transfer(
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
                    Ok(nh) => {
                        let actual = mgr.table(table).unwrap().lookup_raw(nh).unwrap().rights;
                        if !actual.is_subset_of(parent_rights) || !actual.is_subset_of(req) {
                            return Err("FOS-INV-03 violation on transfer".into());
                        }
                        live[idx] = (nh, actual);
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            3 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, parent_rights) = live[idx];
                let req = Rights::from_bits(rng.next_u64());
                let unmaps = (rng.next_u64() & 1) == 1;
                match mgr.derive_revocable(
                    &mut ledger,
                    table,
                    h,
                    req,
                    DeriveOptions { unmaps },
                    &mut budget,
                ) {
                    Ok((dh, rh)) => {
                        let entry = mgr.table(table).unwrap().lookup_raw(dh).unwrap();
                        if !entry.rights.is_subset_of(parent_rights)
                            || entry.rights.contains(Rights::REHOME)
                            || entry.revocation_chain.len() > MAX_REVOCATION_CHAIN_DEPTH
                        {
                            return Err("derive_revocable invariant violation".into());
                        }
                        live.push((dh, entry.rights));
                        revokers.push(rh);
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            4 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live[idx];
                let r = regions[(rng.next_u64() as usize) % regions.len()];
                match mgr.register_consumer(
                    &mut ledger,
                    ConsumerSpec {
                        table_id: table,
                        handle: h,
                        consumer_region: r,
                        kind: ConsumerKind::Mapping,
                        dma_stalled: false,
                    },
                    &mut budget,
                ) {
                    Ok(_) => accepted += 1,
                    Err(_) => refused += 1,
                }
            }
            5 if !revokers.is_empty() => {
                let idx = (rng.next_u64() as usize) % revokers.len();
                let rh = revokers[idx];
                match mgr.revoke_cell(&mut ledger, table, rh, 64, &mut budget) {
                    Ok(_) => accepted += 1,
                    Err(_) => refused += 1,
                }
            }
            6 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live[idx];
                match mgr.revoke_whole_object(&mut ledger, table, h, 64, &mut budget) {
                    Ok(_) => accepted += 1,
                    Err(_) => refused += 1,
                }
            }
            7 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live.swap_remove(idx);
                match mgr.release(&mut ledger, table, h, &mut budget) {
                    Ok(()) => accepted += 1,
                    Err(_) => refused += 1,
                }
            }
            _ => {}
        }
    }

    let census = mgr.census();
    if census.active_consumers_on_revoked_objects != 0
        || census.active_consumers_on_revoked_cells != 0
        || census.unclaimed_tickets_on_removed_consumers != 0
    {
        return Err(format!("census violation after fuzz: {census:?}"));
    }

    println!(
        "{{\"check\":\"fuzz-rights\",\"status\":\"passed\",\"steps\":{steps},\"seed\":{seed},\"accepted\":{accepted},\"refused\":{refused},\"revoked_object_mappings\":0,\"rights_gains\":0}}"
    );
    Ok(())
}

/// Steps printed as observed, never judged here: the harness compares them with
/// its own table and names the first one that differs (`fos-vet`, `fos-s4e`,
/// `fos-07u`, `fos-umt`).
#[derive(Default)]
struct Steps(Vec<(&'static str, String)>);

impl Steps {
    fn note(&mut self, step: &'static str, observed: impl core::fmt::Debug) {
        self.0.push((step, format!("{observed:?}")));
    }

    fn text(&mut self, step: &'static str, observed: String) {
        self.0.push((step, observed));
    }

    fn print(&self, check: &str) {
        let rows: Vec<String> = self
            .0
            .iter()
            .map(|(step, observed)| format!("[{step:?},{observed:?}]"))
            .collect();
        println!("{{\"check\":\"{check}\",\"steps\":[{}]}}", rows.join(","));
    }
}

/// Runs a step command and prints its steps even when it stops early: the
/// error becomes a final `aborted` step, which no expected table contains.
fn run_steps(check: &str, body: fn(&mut Steps) -> Result<(), String>) -> Result<(), String> {
    let mut steps = Steps::default();
    if let Err(err) = body(&mut steps) {
        steps.text("aborted", err);
    }
    steps.print(check);
    Ok(())
}

fn fail(what: &str, err: ObjectError) -> String {
    format!("{what}: {err:?}")
}

/// Root region 0, home region 1 and receiver region 2, each with room to spare.
struct Fixture {
    budget: AllocBudget,
    ledger: SimpleRegionLedger,
    home: RegionId,
    receiver: RegionId,
    mgr: ObjectManager,
}

fn fixture() -> Result<Fixture, String> {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget)
        .map_err(|e| fail("root ledger", e))?;
    let home = ledger
        .open_child(0, 1, 16, 16, 16, &mut budget)
        .map_err(|e| fail("home region", e))?;
    let receiver = ledger
        .open_child(0, 2, 16, 16, 16, &mut budget)
        .map_err(|e| fail("receiver region", e))?;
    Ok(Fixture {
        budget,
        ledger,
        home,
        receiver,
        mgr: ObjectManager::new(true),
    })
}

fn charges(ledger: &SimpleRegionLedger, regions: [RegionId; 2]) -> [u64; 2] {
    regions.map(|r| ledger.region(r).map_or(u64::MAX, |r| r.memory_local))
}

fn object_of(mgr: &ObjectManager, table: TableId, handle: HandleValue) -> Result<usize, String> {
    mgr.table(table)
        .and_then(|t| t.lookup_raw(handle))
        .map(|e| e.object_id)
        .map_err(|e| fail("entry", e))
}

fn slot_states(mgr: &ObjectManager, table: TableId) -> Vec<&'static str> {
    mgr.table(table).map_or(Vec::new(), |t| {
        t.slots()
            .iter()
            .map(|s| match s.state {
                SlotState::Empty => "Empty",
                SlotState::Occupied(_) => "Occupied",
                SlotState::RetiredExhausted => "RetiredExhausted",
            })
            .collect()
    })
}

/// Live entries naming `object`, per table.
fn holders(mgr: &ObjectManager, tables: &[TableId], object: usize) -> Vec<usize> {
    tables
        .iter()
        .map(|&t| {
            mgr.table(t).map_or(0, |t| {
                t.slots()
                    .iter()
                    .filter(|s| matches!(s.state, SlotState::Occupied(e) if e.object_id == object))
                    .count()
            })
        })
        .collect()
}

/// `fos-vet`: two holders and one object through transfer, close and final
/// retirement, with bare-ID lookups from a table that never held the object.
fn lifetime_trace(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let mut tables = [0usize; 3];
    for (process, table) in (1u64..).zip(tables.iter_mut()) {
        *table = mgr
            .create_table(process, 8, u64::MAX, &mut budget)
            .map_err(|e| fail("table", e))?;
    }
    let [table_a, table_b, stranger] = tables;

    let mut opts = CreateOptions::value_cell(7);
    opts.initial_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER);
    let a1 = mgr
        .create_object(&mut ledger, table_a, home, opts, None, &mut budget)
        .map_err(|e| fail("create", e))?;
    steps.text(
        "a_creates",
        format!("{a1:?} charges={:?}", charges(&ledger, [home, receiver])),
    );
    let object = object_of(&mgr, table_a, a1)?;
    steps.note(
        "b_reads_object_id",
        mgr.read_value(&ledger, table_b, HandleValue::new(object, 1)),
    );
    let a2 = mgr
        .duplicate(
            &mut ledger,
            table_a,
            a1,
            Rights::READ.union(Rights::TRANSFER),
            &mut budget,
        )
        .map_err(|e| fail("duplicate", e))?;
    steps.text(
        "a_duplicates",
        format!("{a2:?} charges={:?}", charges(&ledger, [home, receiver])),
    );
    steps.note(
        "b_reads_a_handle_number",
        mgr.read_value(&ledger, table_b, a2),
    );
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
        .map_err(|e| fail("transfer", e))?;
    let entry = mgr
        .table(table_b)
        .and_then(|t| t.lookup_raw(b1))
        .map_err(|e| fail("received entry", e))?;
    steps.text(
        "a_transfers_to_b",
        format!(
            "{b1:?} owner={} home={} rights={:?} charges={:?}",
            entry.owner,
            mgr.objects()
                .get(entry.object_id)
                .map_or(usize::MAX, |o| o.home),
            entry.rights,
            charges(&ledger, [home, receiver])
        ),
    );
    steps.note("b_reads", mgr.read_value(&ledger, table_b, b1));
    steps.note("b_writes", mgr.write_value(&ledger, table_b, b1, 8));
    steps.note("a_reads_sent_handle", mgr.read_value(&ledger, table_a, a2));
    let mut stranger_results: Vec<String> = Vec::new();
    for bare in [
        HandleValue::new(object, 0),
        HandleValue::new(object, 1),
        a1,
        a2,
        b1,
    ] {
        stranger_results.push(format!("{:?}", mgr.read_value(&ledger, stranger, bare)));
        stranger_results.push(format!(
            "{:?}",
            mgr.duplicate(&mut ledger, stranger, bare, Rights::READ, &mut budget)
        ));
        stranger_results.push(format!(
            "{:?}",
            mgr.revoke_whole_object(&mut ledger, stranger, bare, 8, &mut budget)
        ));
    }
    stranger_results.dedup();
    steps.text("stranger_uses_every_number", stranger_results.join(","));
    let retired = |mgr: &ObjectManager| mgr.objects().get(object).map(|o| (o.revoked, o.retired));
    steps.note("object_revoked_retired", retired(&mgr));
    let released = mgr.release(&mut ledger, table_a, a1, &mut budget);
    steps.text(
        "a_releases",
        format!(
            "{released:?} {:?} charges={:?}",
            retired(&mgr),
            charges(&ledger, [home, receiver])
        ),
    );
    steps.note(
        "b_reads_after_a_closed",
        mgr.read_value(&ledger, table_b, b1),
    );
    let released = mgr.release(&mut ledger, table_b, b1, &mut budget);
    steps.text(
        "b_releases",
        format!(
            "{released:?} {:?} charges={:?}",
            retired(&mgr),
            charges(&ledger, [home, receiver])
        ),
    );
    steps.note(
        "b_releases_again",
        mgr.release(&mut ledger, table_b, b1, &mut budget),
    );
    for event in mgr.events() {
        steps.text("event", format!("{event:?}"));
    }
    Ok(())
}

/// `fos-s4e`: release and reuse one slot, then exhaust it. The old key can
/// neither read, close nor duplicate the replacement, and a restored table
/// never brings back a lineage past the generation limit.
fn slot_reuse(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        mut mgr,
        ..
    } = fixture()?;
    let table = mgr
        .create_table(1, 2, 2, &mut budget)
        .map_err(|e| fail("table", e))?;
    let mut create = |mgr: &mut ObjectManager, ledger: &mut SimpleRegionLedger, value| {
        mgr.create_object(
            ledger,
            table,
            home,
            CreateOptions::value_cell(value),
            None,
            &mut budget,
        )
    };
    let old = create(&mut mgr, &mut ledger, 10).map_err(|e| fail("create", e))?;
    steps.note("create", old);
    let mut scratch = AllocBudget::unlimited();
    steps.note(
        "release",
        mgr.release(&mut ledger, table, old, &mut scratch),
    );
    let new = create(&mut mgr, &mut ledger, 20).map_err(|e| fail("reuse", e))?;
    steps.note("create_reuses_slot", new);
    steps.note("old_key_reads", mgr.read_value(&ledger, table, old));
    steps.note(
        "old_key_closes",
        mgr.release(&mut ledger, table, old, &mut scratch),
    );
    steps.note(
        "old_key_duplicates",
        mgr.duplicate(&mut ledger, table, old, Rights::READ, &mut scratch),
    );
    steps.note("replacement_reads", mgr.read_value(&ledger, table, new));
    let object = object_of(&mgr, table, new)?;
    steps.note(
        "replacement_object_generation",
        mgr.objects().get(object).map(|o| o.generation),
    );
    steps.note(
        "replacement_closes",
        mgr.release(&mut ledger, table, new, &mut scratch),
    );
    steps.note("slots_after_limit", slot_states(&mgr, table));
    steps.note(
        "create_skips_retired_slot",
        create(&mut mgr, &mut ledger, 30),
    );
    steps.note("create_when_exhausted", create(&mut mgr, &mut ledger, 40));
    steps.note(
        "old_keys_read",
        [old, new].map(|h| mgr.read_value(&ledger, table, h)),
    );
    let snap = mgr
        .snapshot_table(table, &mut scratch)
        .map_err(|e| fail("snapshot", e))?;
    let restored = mgr
        .restore_table(&snap, &mut scratch)
        .map_err(|e| fail("restore", e))?;
    steps.note("restored_slots", slot_states(&mgr, restored));
    for (step, high_water) in [
        ("restore_counter_past_limit", 3),
        ("restore_counter_at_limit", 2),
    ] {
        let mut slots = FallibleVec::new();
        for slot in [
            HandleSlot {
                high_water_generation: high_water,
                state: SlotState::Empty,
            },
            HandleSlot {
                high_water_generation: 0,
                state: SlotState::Empty,
            },
        ] {
            slots
                .try_push(slot, &mut scratch)
                .map_err(|e| format!("snapshot slots: {e:?}"))?;
        }
        let forged = HandleTableSnapshot {
            process_id: 1,
            max_slots: 2,
            max_generation: 2,
            slots,
        };
        let result = mgr.restore_table(&forged, &mut scratch);
        steps.text(
            step,
            match result {
                Ok(id) => format!("Ok {:?}", slot_states(&mgr, id)),
                Err(err) => format!("Err({err:?})"),
            },
        );
    }
    Ok(())
}

/// `fos-07u`: a write with read-only authority, a wrong-kind operation and use
/// after revoke each get their own refusal, with a legal read as a control
/// and the payload unchanged.
fn lookup_checks(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        mut mgr,
        ..
    } = fixture()?;
    let table = mgr
        .create_table(1, 8, u64::MAX, &mut budget)
        .map_err(|e| fail("table", e))?;
    let mut opts = CreateOptions::value_cell(123);
    opts.initial_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::REVOKE);
    let full = mgr
        .create_object(&mut ledger, table, home, opts, None, &mut budget)
        .map_err(|e| fail("create", e))?;
    let object = object_of(&mgr, table, full)?;
    let read_only = mgr
        .duplicate(&mut ledger, table, full, Rights::READ, &mut budget)
        .map_err(|e| fail("duplicate", e))?;
    let closed = mgr
        .duplicate(&mut ledger, table, full, Rights::READ, &mut budget)
        .map_err(|e| fail("duplicate", e))?;
    mgr.release(&mut ledger, table, closed, &mut budget)
        .map_err(|e| fail("release", e))?;
    let kind_check = |mgr: &ObjectManager, ledger: &SimpleRegionLedger, handle| {
        mgr.authorize(
            ledger,
            table,
            handle,
            Some(ObjectKind::Socket),
            Rights::READ,
        )
        .map(|_| ())
    };
    steps.note(
        "read_only_writes",
        mgr.write_value(&ledger, table, read_only, 999),
    );
    steps.note("wrong_kind", kind_check(&mgr, &ledger, full));
    steps.note("closed_key_reads", mgr.read_value(&ledger, table, closed));
    steps.note("control_read", mgr.read_value(&ledger, table, read_only));
    steps.note(
        "revoke",
        mgr.revoke_whole_object(&mut ledger, table, full, 8, &mut budget),
    );
    steps.note(
        "read_after_revoke",
        mgr.read_value(&ledger, table, read_only),
    );
    steps.note(
        "write_after_revoke",
        mgr.write_value(&ledger, table, full, 5),
    );
    steps.note(
        "read_only_writes_after_revoke",
        mgr.write_value(&ledger, table, read_only, 999),
    );
    steps.note(
        "wrong_kind_after_revoke",
        kind_check(&mgr, &ledger, read_only),
    );
    steps.note(
        "closed_key_after_revoke",
        mgr.read_value(&ledger, table, closed),
    );
    steps.note("payload", mgr.objects().get(object).map(|o| o.value));
    Ok(())
}

/// `fos-umt`: a duplicate asking for more rights, a send without `TRANSFER` and
/// a send to a full table gain nothing and lose nothing; a valid send leaves
/// one live recipient, keeps the home and carries the revocation chain.
fn attenuation(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let mut tables = [0usize; 3];
    for ((process, slots), table) in (1u64..).zip([8, 1, 4]).zip(tables.iter_mut()) {
        *table = mgr
            .create_table(process, slots, u64::MAX, &mut budget)
            .map_err(|e| fail("table", e))?;
    }
    let [table_a, table_b, table_c] = tables;
    let regions = [home, receiver];
    let mut opts = CreateOptions::value_cell(5);
    opts.initial_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER)
        .union(Rights::DERIVE_REVOCABLE);
    let a1 = mgr
        .create_object(&mut ledger, table_a, home, opts, None, &mut budget)
        .map_err(|e| fail("create", e))?;
    let object = object_of(&mgr, table_a, a1)?;
    let rights_of = |mgr: &ObjectManager, table, handle| {
        mgr.table(table)
            .and_then(|t| t.lookup_raw(handle))
            .map(|e| e.rights)
    };
    let wide = mgr
        .duplicate(
            &mut ledger,
            table_a,
            a1,
            Rights::READ
                .union(Rights::TRANSFER)
                .union(Rights::REVOKE)
                .union(Rights::REHOME)
                .union(Rights::EXECUTE),
            &mut budget,
        )
        .map_err(|e| fail("duplicate", e))?;
    steps.note("duplicate_asks_for_more", rights_of(&mgr, table_a, wide));
    let read_only = mgr
        .duplicate(&mut ledger, table_a, a1, Rights::READ, &mut budget)
        .map_err(|e| fail("duplicate", e))?;
    steps.text(
        "before_sends",
        format!(
            "charges={:?} holders={:?}",
            charges(&ledger, regions),
            holders(&mgr, &tables, object)
        ),
    );
    let send = |mgr: &mut ObjectManager,
                ledger: &mut SimpleRegionLedger,
                budget: &mut AllocBudget,
                handle,
                dst_table,
                mask| {
        mgr.transfer(
            ledger,
            TransferSpec {
                src_table: table_a,
                handle,
                dst_table,
                dst_region: receiver,
                mask,
            },
            budget,
        )
    };
    steps.note(
        "send_without_transfer",
        send(&mut mgr, &mut ledger, &mut budget, read_only, table_b, None),
    );
    steps.text(
        "after_refused_send",
        format!(
            "source={:?} charges={:?} holders={:?}",
            mgr.read_value(&ledger, table_a, read_only),
            charges(&ledger, regions),
            holders(&mgr, &tables, object)
        ),
    );
    let filler = mgr
        .create_object(
            &mut ledger,
            table_b,
            receiver,
            CreateOptions::value_cell(0),
            None,
            &mut budget,
        )
        .map_err(|e| fail("filler", e))?;
    steps.note(
        "send_to_full_table",
        send(&mut mgr, &mut ledger, &mut budget, wide, table_b, None),
    );
    steps.text(
        "after_full_refusal",
        format!(
            "source={:?} charges={:?} holders={:?}",
            mgr.read_value(&ledger, table_a, wide),
            charges(&ledger, regions),
            holders(&mgr, &tables, object)
        ),
    );
    mgr.release(&mut ledger, table_b, filler, &mut budget)
        .map_err(|e| fail("release filler", e))?;
    let b1 = send(
        &mut mgr,
        &mut ledger,
        &mut budget,
        wide,
        table_b,
        Some(Rights::READ.union(Rights::WRITE)),
    )
    .map_err(|e| fail("send", e))?;
    steps.text(
        "send",
        format!(
            "{b1:?} rights={:?} source={:?} charges={:?} holders={:?}",
            rights_of(&mgr, table_b, b1),
            mgr.read_value(&ledger, table_a, wide),
            charges(&ledger, regions),
            holders(&mgr, &tables, object)
        ),
    );
    let (derived, revoker) = mgr
        .derive_revocable(
            &mut ledger,
            table_a,
            a1,
            Rights::READ.union(Rights::TRANSFER),
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .map_err(|e| fail("derive", e))?;
    let c1 = send(&mut mgr, &mut ledger, &mut budget, derived, table_c, None)
        .map_err(|e| fail("derived send", e))?;
    steps.note(
        "derived_send_chain_depth",
        mgr.table(table_c)
            .and_then(|t| t.lookup_raw(c1))
            .map(|e| e.revocation_chain.as_slice().len()),
    );
    steps.note(
        "revoke_cell",
        mgr.revoke_cell(&mut ledger, table_a, revoker, 8, &mut budget),
    );
    steps.note(
        "derived_recipient_reads",
        mgr.read_value(&ledger, table_c, c1),
    );
    steps.note(
        "direct_recipient_reads",
        mgr.read_value(&ledger, table_b, b1),
    );
    steps.note("home", mgr.objects().get(object).map(|o| o.home));
    Ok(())
}

/// `fos-58i`: a derivative held by a paused member is revoked twice while its
/// DMA consumer is stalled. Both calls see one fence, no new use succeeds, the
/// drain retires the cell once, and an independent sibling keeps working.
fn selective_drain(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let table = mgr
        .create_table(1, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table", e))?;
    let holder = mgr
        .create_table(2, 8, u64::MAX, &mut budget)
        .map_err(|e| fail("holder table", e))?;
    let root = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(88, 2),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create", e))?;
    let mut derive = |mgr: &mut ObjectManager, ledger: &mut SimpleRegionLedger| {
        mgr.derive_revocable(
            ledger,
            table,
            root,
            Rights::DEFAULT_REHOMEABLE,
            DeriveOptions { unmaps: true },
            &mut budget,
        )
    };
    let (paused, revoker) = derive(&mut mgr, &mut ledger).map_err(|e| fail("derive", e))?;
    let (sibling, _) = derive(&mut mgr, &mut ledger).map_err(|e| fail("derive sibling", e))?;
    let held = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: paused,
                dst_table: holder,
                dst_region: receiver,
                mask: None,
            },
            &mut budget,
        )
        .map_err(|e| fail("transfer", e))?;
    let consumer = |table_id, handle, kind, dma_stalled| ConsumerSpec {
        table_id,
        handle,
        consumer_region: receiver,
        kind,
        dma_stalled,
    };
    let mapping = mgr
        .register_consumer(
            &mut ledger,
            consumer(holder, held, ConsumerKind::Mapping, false),
            &mut budget,
        )
        .map_err(|e| fail("mapping", e))?;
    let dma = mgr
        .register_consumer(
            &mut ledger,
            consumer(holder, held, ConsumerKind::DeviceDma, true),
            &mut budget,
        )
        .map_err(|e| fail("dma", e))?;
    ledger
        .set_member_away(receiver, true)
        .map_err(|e| fail("pause", e))?;
    let fences = |mgr: &ObjectManager| {
        mgr.events()
            .iter()
            .filter(|e| matches!(e, LinearizationEvent::CellRevoked { .. }))
            .count()
    };
    steps.note(
        "first_revoke",
        mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
    );
    steps.note(
        "second_revoke",
        mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
    );
    steps.note(
        "retired_signal",
        mgr.revoker_is_retired(&ledger, table, revoker),
    );
    steps.note("fence_events", fences(&mgr));
    steps.note("paused_holder_reads", mgr.read_value(&ledger, holder, held));
    ledger
        .set_member_away(receiver, false)
        .map_err(|e| fail("resume", e))?;
    steps.note(
        "resumed_holder_reads",
        mgr.read_value(&ledger, holder, held),
    );
    steps.note(
        "resumed_holder_maps",
        mgr.register_consumer(
            &mut ledger,
            consumer(holder, held, ConsumerKind::Mapping, false),
            &mut budget,
        ),
    );
    steps.note(
        "resumed_holder_derives",
        mgr.derive_revocable(
            &mut ledger,
            holder,
            held,
            Rights::READ,
            DeriveOptions { unmaps: true },
            &mut budget,
        ),
    );
    steps.note("sibling_reads", mgr.read_value(&ledger, table, sibling));
    steps.note(
        "sibling_maps",
        mgr.register_consumer(
            &mut ledger,
            consumer(table, sibling, ConsumerKind::Mapping, false),
            &mut budget,
        )
        .map(|_| ()),
    );
    let active =
        |mgr: &ObjectManager| [mapping, dma].map(|c| mgr.consumers().get(c).map(|c| c.active));
    steps.note("consumers_active", active(&mgr));
    steps.note("quiesce", mgr.quiesce_consumer_dma(dma));
    steps.note(
        "third_revoke",
        mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
    );
    steps.note(
        "fourth_revoke",
        mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
    );
    steps.note(
        "retired_signal_after_drain",
        mgr.revoker_is_retired(&ledger, table, revoker),
    );
    steps.note("consumers_active_after_drain", active(&mgr));
    steps.note("fence_events_after_drain", fences(&mgr));
    steps.note(
        "teardowns",
        [mapping, dma].map(|c| {
            mgr.events()
                .iter()
                .filter(|e| matches!(e, LinearizationEvent::ConsumerTornDown { consumer_id, .. } if *consumer_id == c))
                .count()
        }),
    );
    steps.note(
        "sibling_reads_after",
        mgr.read_value(&ledger, table, sibling),
    );
    steps.note("root_reads", mgr.read_value(&ledger, table, root));
    Ok(())
}

/// Memory and protected teardown units per region.
fn liabilities<const N: usize>(
    ledger: &SimpleRegionLedger,
    regions: [RegionId; N],
) -> [(u64, u64); N] {
    regions.map(|r| {
        ledger
            .region(r)
            .map_or((u64::MAX, u64::MAX), |r| (r.memory_local, r.cpu_protected))
    })
}

/// Objects X (home 1, two pages) and Y (home 2, one page) rehomed in opposite
/// directions in `order`; returns the final homes and liabilities.
fn opposite_moves(order: [usize; 2]) -> Result<String, String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let table = mgr
        .create_table(1, 8, u64::MAX, &mut budget)
        .map_err(|e| fail("table", e))?;
    let mut moves = [(home, 2, receiver), (receiver, 1, home)].map(|(from, pages, to)| {
        mgr.create_object(
            &mut ledger,
            table,
            from,
            CreateOptions::memory_object(1, pages),
            None,
            &mut budget,
        )
        .map(|h| (h, to))
    });
    let before = liabilities(&ledger, [home, receiver]);
    for index in order {
        let (handle, to) = core::mem::replace(&mut moves[index], Err(ObjectError::Busy))
            .map_err(|e| fail("create", e))?;
        mgr.object_rehome(&mut ledger, table, handle, to, &mut budget)
            .map_err(|e| fail("rehome", e))?;
    }
    let after = liabilities(&ledger, [home, receiver]);
    let total = |l: [(u64, u64); 2]| (l[0].0 + l[1].0, l[0].1 + l[1].1);
    let homes: Vec<RegionId> = mgr.objects().iter().map(|o| o.home).collect();
    Ok(format!(
        "homes={homes:?} before={before:?} after={after:?} totals={:?}->{:?}",
        total(before),
        total(after)
    ))
}

/// `fos-574`: refused rehomes (unfunded, closing destination, no `REHOME`,
/// revocation-derived, custody-bound) change neither ledger; opposite-direction
/// moves in either order end in the same ledgers with total liability kept;
/// a moved object keeps every handle's restrictions.
fn rehome_moves(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let poor = ledger
        .open_child(0, 3, 2, 2, 2, &mut budget)
        .map_err(|e| fail("poor region", e))?;
    let closing = ledger
        .open_child(0, 4, 16, 16, 16, &mut budget)
        .map_err(|e| fail("closing region", e))?;
    ledger
        .set_phase(closing, RegionPhase::Draining)
        .map_err(|e| fail("drain", e))?;
    let regions = [home, receiver, poor, closing];
    let table = mgr
        .create_table(1, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table", e))?;
    let x = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(1, 2),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create", e))?;
    let read_only = mgr
        .duplicate(&mut ledger, table, x, Rights::READ, &mut budget)
        .map_err(|e| fail("duplicate", e))?;
    let (derived, _) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            x,
            Rights::DEFAULT_REHOMEABLE,
            DeriveOptions { unmaps: false },
            &mut budget,
        )
        .map_err(|e| fail("derive", e))?;
    let before = liabilities(&ledger, regions);
    steps.note("before", before);
    let mut rehome = |mgr: &mut ObjectManager, ledger: &mut SimpleRegionLedger, handle, to| {
        mgr.object_rehome(ledger, table, handle, to, &mut budget)
    };
    steps.note("unfunded", rehome(&mut mgr, &mut ledger, x, poor));
    steps.note(
        "closing_destination",
        rehome(&mut mgr, &mut ledger, x, closing),
    );
    steps.note(
        "without_rehome_right",
        rehome(&mut mgr, &mut ledger, read_only, receiver),
    );
    steps.note(
        "revocation_derived",
        rehome(&mut mgr, &mut ledger, derived, receiver),
    );
    let mut bound = CreateOptions::memory_object(1, 0);
    bound.custody_bound = true;
    steps.note(
        "custody_bound_with_rehome",
        mgr.create_object(
            &mut ledger,
            table,
            home,
            bound,
            None,
            &mut AllocBudget::unlimited(),
        ),
    );
    steps.text(
        "after_refusals",
        format!(
            "unchanged={} home={:?}",
            liabilities(&ledger, regions) == before,
            mgr.objects().first().map(|o| o.home)
        ),
    );
    steps.note("move", rehome(&mut mgr, &mut ledger, x, receiver));
    steps.note("after_move", liabilities(&ledger, regions));
    steps.note(
        "read_only_after_move",
        (
            mgr.table(table)
                .and_then(|t| t.lookup_raw(read_only))
                .map(|e| e.rights),
            mgr.read_value(&ledger, table, read_only),
            mgr.write_value(&ledger, table, read_only, 9),
        ),
    );
    steps.note(
        "derived_after_move",
        (
            mgr.table(table)
                .and_then(|t| t.lookup_raw(derived))
                .map(|e| e.revocation_chain.as_slice().len()),
            mgr.read_value(&ledger, table, derived),
        ),
    );
    steps.text("x_then_y", opposite_moves([0, 1])?);
    steps.text("y_then_x", opposite_moves([1, 0])?);
    Ok(())
}

/// `fos-heu`: whole-object revocation against grant publication, both orders,
/// for handles and consumers and for the atomic grant table. A grant published
/// first is revoked by the fence; a fence first refuses publication and leaves
/// no slot, consumer or charge behind.
fn grant_race(steps: &mut Steps) -> Result<(), String> {
    for fence_first in [false, true] {
        let Fixture {
            mut budget,
            mut ledger,
            home,
            receiver,
            mut mgr,
        } = fixture()?;
        let table = mgr
            .create_table(1, 8, u64::MAX, &mut budget)
            .map_err(|e| fail("table", e))?;
        let h = mgr
            .create_object(
                &mut ledger,
                table,
                home,
                CreateOptions::memory_object(5, 1),
                None,
                &mut budget,
            )
            .map_err(|e| fail("create", e))?;
        let spec = ConsumerSpec {
            table_id: table,
            handle: h,
            consumer_region: receiver,
            kind: ConsumerKind::Mapping,
            dma_stalled: false,
        };
        let footprint = |mgr: &ObjectManager, ledger: &SimpleRegionLedger| {
            (
                liabilities(ledger, [home, receiver]),
                mgr.table(table).map_or(usize::MAX, |t| t.occupied_count()),
                mgr.consumers().len(),
            )
        };
        if fence_first {
            steps.note(
                "fence_first_revoke",
                mgr.revoke_whole_object(&mut ledger, table, h, 8, &mut budget),
            );
            let fenced = footprint(&mgr, &ledger);
            steps.note(
                "fence_first_duplicate",
                mgr.duplicate(&mut ledger, table, h, Rights::READ, &mut budget),
            );
            steps.note(
                "fence_first_map",
                mgr.register_consumer(&mut ledger, spec, &mut budget),
            );
            steps.note(
                "fence_first_nothing_left",
                footprint(&mgr, &ledger) == fenced,
            );
        } else {
            let dup = mgr
                .duplicate(&mut ledger, table, h, Rights::READ, &mut budget)
                .map_err(|e| fail("duplicate", e))?;
            let consumer = mgr
                .register_consumer(&mut ledger, spec, &mut budget)
                .map_err(|e| fail("map", e))?;
            steps.note(
                "publish_first_revoke",
                mgr.revoke_whole_object(&mut ledger, table, h, 8, &mut budget),
            );
            steps.note(
                "publish_first_grant_reads",
                mgr.read_value(&ledger, table, dup),
            );
            steps.note(
                "publish_first_consumer_active",
                mgr.consumers().get(consumer).map(|c| c.active),
            );
            let census = mgr.census();
            steps.note(
                "publish_first_census",
                (
                    census.active_consumers_total,
                    census.active_consumers_on_revoked_objects,
                ),
            );
        }
        steps.note(
            if fence_first {
                "fence_first_generation"
            } else {
                "publish_first_generation"
            },
            mgr.objects().first().map(|o| o.generation),
        );
    }

    let mut budget = AllocBudget::unlimited();
    let grants =
        AtomicRevocationObject::try_new(2, &mut budget).map_err(|e| fail("grant table", e))?;
    steps.note(
        "atomic_publish_first_grant",
        grants.publish_grant(0, 1, false),
    );
    steps.note("atomic_publish_first_revoke", grants.revoke_whole_object());
    steps.note(
        "atomic_publish_first_state",
        (
            grants.is_grant_live(0, 1),
            grants.totals(),
            grants.remaining_active_mappings(),
            grants.cell_retired(),
        ),
    );
    let grants =
        AtomicRevocationObject::try_new(2, &mut budget).map_err(|e| fail("grant table", e))?;
    steps.note("atomic_fence_first_revoke", grants.revoke_whole_object());
    steps.note(
        "atomic_fence_first_grants",
        [
            grants.publish_grant(0, 1, false),
            grants.publish_grant(1, 2, false),
        ],
    );
    steps.note(
        "atomic_fence_first_state",
        (
            [grants.is_grant_live(0, 1), grants.is_grant_live(1, 2)],
            grants.totals(),
            grants.remaining_active_mappings(),
            grants.cell_retired(),
        ),
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("lifetime-trace") => run_steps("lifetime-trace", lifetime_trace),
        Some("slot-reuse") => run_steps("slot-reuse", slot_reuse),
        Some("lookup-checks") => run_steps("lookup-checks", lookup_checks),
        Some("attenuation") => run_steps("attenuation", attenuation),
        Some("selective-drain") => run_steps("selective-drain", selective_drain),
        Some("rehome-moves") => run_steps("rehome-moves", rehome_moves),
        Some("grant-race") => run_steps("grant-race", grant_race),
        Some("scenario") => cmd_scenario(),
        Some("revocation-race") => {
            let n = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(5_000);
            cmd_revocation_race(n)
        }
        Some("rehome") => cmd_rehome(),
        Some("gen-exhaust") => cmd_gen_exhaust(),
        Some("fuzz-rights") => {
            let steps = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10_000);
            let seed = args
                .get(3)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0x5EED_0001);
            cmd_fuzz_rights(steps, seed)
        }
        _ => Err(
            "usage: fos-nucleus-object <lifetime-trace|slot-reuse|lookup-checks|attenuation|selective-drain|rehome-moves|grant-race|scenario|revocation-race [N]|rehome|gen-exhaust|fuzz-rights [steps] [seed]>"
                .into(),
        ),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
