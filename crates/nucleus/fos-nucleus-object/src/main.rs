//! Runnable CLI harness for `NUC.01` (`fos-zkltf`, `fos-27m`).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{
    AtomicRevocationObject, ConsumerKind, ConsumerSpec, CreateOptions, DeriveOptions, EntryFlags,
    HandleValue, MAX_REVOCATION_CHAIN_DEPTH, ObjectError, ObjectKind, ObjectManager, RevokeOutcome,
    Rights, SimpleRegionLedger, TransferSpec,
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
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
            "usage: fos-nucleus-object <scenario|revocation-race [N]|rehome|gen-exhaust|fuzz-rights [steps] [seed]>"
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
