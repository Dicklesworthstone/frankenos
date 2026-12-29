//! Runnable CLI harness for `NUC.01` (`fos-zkltf`, `fos-27m`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{
    AtomicRevocationObject, CleanupPlace, ConsumerKind, ConsumerSpec, CreateOptions, DeriveOptions,
    DescriptorAliasManager, DescriptorError, EntryFlags, Fd, HandleSlot, HandleTableSnapshot,
    HandleValue, LinearizationEvent, MAX_REVOCATION_CHAIN_DEPTH, ObjectError, ObjectKind,
    ObjectManager, RegionId, RegionPhase, RevokeOutcome, Rights, SimpleRegionLedger, SlotState,
    TableId, TransferSpec,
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
    if mappings == 0 {
        return Err("revocation-race requires mappings >= 1".into());
    }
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
                Err(e) => return Err(format!("unexpected publish error: {e:?}")),
            }
        }
        Ok((published, rejected))
    });
    let t_rev = thread::spawn(move || rev_obj.revoke_whole_object());
    let t_sel = thread::spawn(move || sel_obj.revoke_selective());
    let t_con = thread::spawn(move || con_obj.consumer_close_range(0, mappings));

    let published = t_pub.join().map_err(|_| "publisher panicked".to_string())?;
    let (pub_ok, pub_rej) = published?;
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
        .restore_table(&ledger, &snap, &mut budget)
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
    if steps == 0 {
        return Err("fuzz-rights requires steps >= 1".into());
    }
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
                match mgr.revoke_cell(&mut ledger, table, rh, usize::MAX, &mut budget) {
                    Ok(RevokeOutcome::Retired) => accepted += 1,
                    Ok(RevokeOutcome::Draining) => {
                        return Err("revoke_cell left draining unstalled consumers".into());
                    }
                    Err(_) => refused += 1,
                }
            }
            6 if !live.is_empty() => {
                let idx = (rng.next_u64() as usize) % live.len();
                let (h, _) = live[idx];
                match mgr.revoke_whole_object(&mut ledger, table, h, usize::MAX, &mut budget) {
                    Ok(RevokeOutcome::Retired) => accepted += 1,
                    Ok(RevokeOutcome::Draining) => {
                        return Err("revoke_whole_object left draining unstalled consumers".into());
                    }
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

fn fail(what: &str, err: impl std::fmt::Debug) -> String {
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
        .restore_table(&ledger, &snap, &mut scratch)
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
        let result = mgr.restore_table(&ledger, &forged, &mut scratch);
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

/// `fos-37ycc` (G2): intra-process `dup` / `dup2` / `FD_CLOEXEC` / slot-reuse / revocation
/// lifecycle repeating `fos-vet`, `fos-s4e`, and `fos-07u` through Linux descriptor aliases.
fn descriptor_dup_lifecycle(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let table_a = mgr
        .create_table(1, 8, u64::MAX, &mut budget)
        .map_err(|e| fail("table_a", e))?;
    let mut dm = DescriptorAliasManager::new();
    let proc_a = dm
        .create_process(&mgr, 1, table_a, home, 8, &mut budget)
        .map_err(|e| fail("proc_a", e))?;

    let h0 = mgr
        .create_object(
            &mut ledger,
            table_a,
            home,
            CreateOptions::memory_object(42, 1),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create", e))?;
    let fd0 = dm
        .install_handle(&mgr, proc_a, h0, false, &mut budget)
        .map_err(|e| fail("install", e))?;
    let ofd0 = dm.ofd_id(proc_a, fd0).map_err(|e| fail("ofd", e))?;

    let fd1 = dm
        .dup(&mgr, &ledger, proc_a, fd0, false, &mut budget)
        .map_err(|e| fail("dup", e))?;
    steps.text(
        "dup_alias",
        format!(
            "fd={fd1} same_raw={} refcount={:?} charges={:?}",
            dm.raw_handle(proc_a, fd1) == Ok(h0),
            dm.ofd_refcount(ofd0),
            charges(&ledger, [home, receiver])
        ),
    );

    let fd2 = dm
        .dup2(&mut mgr, &mut ledger, proc_a, fd0, 2, true, &mut budget)
        .map_err(|e| fail("dup2", e))?;
    let noop_fd0 = dm
        .dup2(&mut mgr, &mut ledger, proc_a, fd0, fd0, true, &mut budget)
        .map_err(|e| fail("dup2_noop", e))?;
    steps.text(
        "dup2_and_noop",
        format!(
            "fd2={fd2} cloexec2={:?} noop={noop_fd0} cloexec0={:?} refcount={:?}",
            dm.get_cloexec(proc_a, fd2),
            dm.get_cloexec(proc_a, fd0),
            dm.ofd_refcount(ofd0)
        ),
    );

    dm.close_fd(&mut mgr, &mut ledger, proc_a, fd0, &mut budget)
        .map_err(|e| fail("close fd0", e))?;
    steps.text(
        "close_fd0_siblings_live",
        format!(
            "fd0={:?} fd1={:?} fd2={:?} refcount={:?} charges={:?}",
            dm.read_fd(&mgr, &ledger, proc_a, fd0),
            dm.read_fd(&mgr, &ledger, proc_a, fd1),
            dm.read_fd(&mgr, &ledger, proc_a, fd2),
            dm.ofd_refcount(ofd0),
            charges(&ledger, [home, receiver])
        ),
    );

    let fd0_reused = dm
        .dup(&mgr, &ledger, proc_a, fd1, false, &mut budget)
        .map_err(|e| fail("dup reuse", e))?;
    steps.text(
        "fd0_reused",
        format!(
            "fd={fd0_reused} gen={:?} refcount={:?}",
            dm.fd_generation(proc_a, fd0_reused),
            dm.ofd_refcount(ofd0)
        ),
    );

    // Overwrite an occupied fd via dup2 -> releases displaced target handle (StaleHandle).
    let h_victim = mgr
        .create_object(
            &mut ledger,
            table_a,
            home,
            CreateOptions::value_cell(99),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create victim", e))?;
    let fd3 = dm
        .install_handle(&mgr, proc_a, h_victim, false, &mut budget)
        .map_err(|e| fail("install victim", e))?;
    let _ = dm
        .dup2(&mut mgr, &mut ledger, proc_a, fd1, fd3, false, &mut budget)
        .map_err(|e| fail("dup2 overwrite", e))?;
    steps.text(
        "dup2_overwrites_target",
        format!(
            "fd3={:?} displaced_raw={:?} refcount={:?}",
            dm.read_fd(&mgr, &ledger, proc_a, fd3),
            mgr.read_value(&ledger, table_a, h_victim),
            dm.ofd_refcount(ofd0)
        ),
    );

    // exec_cloexec closes only fd2 (cloexec=true).
    let closed_exec = dm
        .exec_cloexec(&mut mgr, &mut ledger, proc_a, &mut budget)
        .map_err(|e| fail("exec_cloexec", e))?;
    steps.text(
        "exec_cloexec",
        format!(
            "closed={closed_exec} fd2={:?} fd0={:?} fd1={:?} fd3={:?}",
            dm.read_fd(&mgr, &ledger, proc_a, fd2),
            dm.read_fd(&mgr, &ledger, proc_a, fd0_reused),
            dm.read_fd(&mgr, &ledger, proc_a, fd1),
            dm.read_fd(&mgr, &ledger, proc_a, fd3),
        ),
    );

    // Whole-object revoke through fd0 fences EVERY intra-process dup alias and blocks further dup.
    let revoke_res = dm.revoke_whole_fd(&mut mgr, &mut ledger, proc_a, fd0_reused, 16, &mut budget);
    steps.note("revoke_whole", revoke_res);
    steps.text(
        "revoked_aliases",
        format!(
            "fd0={:?} fd1={:?} fd3_write={:?} dup_revoked={:?}",
            dm.read_fd(&mgr, &ledger, proc_a, fd0_reused),
            dm.read_fd(&mgr, &ledger, proc_a, fd1),
            dm.write_fd(&mut mgr, &ledger, proc_a, fd3, 77),
            dm.dup(&mgr, &ledger, proc_a, fd1, false, &mut budget),
        ),
    );

    for fd in [fd0_reused, fd1, fd3] {
        dm.close_fd(&mut mgr, &mut ledger, proc_a, fd, &mut budget)
            .map_err(|e| fail("close remaining", e))?;
    }
    steps.text(
        "final_close_and_stale",
        format!(
            "raw_h0={:?} fd1={:?} refcount={:?} retired={} invariants={:?}",
            mgr.read_value(&ledger, table_a, h0),
            dm.read_fd(&mgr, &ledger, proc_a, fd1),
            dm.ofd_refcount(ofd0),
            mgr.objects()[0].retired,
            dm.verify_invariants()
        ),
    );

    // Bounded handle-slot generation exhaustion (max_gen=2) through descriptor open/close reuse.
    let lim_table = mgr
        .create_table(2, 2, 2, &mut budget)
        .map_err(|e| fail("lim_table", e))?;
    let proc_lim = dm
        .create_process(&mgr, 2, lim_table, receiver, 4, &mut budget)
        .map_err(|e| fail("proc_lim", e))?;
    let g1 = mgr
        .create_object(
            &mut ledger,
            lim_table,
            receiver,
            CreateOptions::value_cell(11),
            None,
            &mut budget,
        )
        .map_err(|e| fail("g1", e))?;
    let lfd1 = dm
        .install_handle(&mgr, proc_lim, g1, false, &mut budget)
        .map_err(|e| fail("lfd1", e))?;
    dm.close_fd(&mut mgr, &mut ledger, proc_lim, lfd1, &mut budget)
        .map_err(|e| fail("close lfd1", e))?;
    let g2 = mgr
        .create_object(
            &mut ledger,
            lim_table,
            receiver,
            CreateOptions::value_cell(22),
            None,
            &mut budget,
        )
        .map_err(|e| fail("g2", e))?;
    let lfd2 = dm
        .install_handle(&mgr, proc_lim, g2, false, &mut budget)
        .map_err(|e| fail("lfd2", e))?;
    dm.close_fd(&mut mgr, &mut ledger, proc_lim, lfd2, &mut budget)
        .map_err(|e| fail("close lfd2", e))?;
    let g3 = mgr
        .create_object(
            &mut ledger,
            lim_table,
            receiver,
            CreateOptions::value_cell(33),
            None,
            &mut budget,
        )
        .map_err(|e| fail("g3", e))?;
    steps.text(
        "slot_exhaustion_via_fd",
        format!(
            "g1={g1:?} g2={g2:?} g3={g3:?} old_reads=[{:?}, {:?}]",
            mgr.read_value(&ledger, lim_table, g1),
            mgr.read_value(&ledger, lim_table, g2),
        ),
    );
    Ok(())
}

/// `fos-37ycc` (G2): `fork` inheritance + `exec` `FD_CLOEXEC` + atomic rollback + selective
/// revocation + home-region close across parent and child descriptor tables.
fn descriptor_fork_inheritance(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let poor = ledger
        .open_child(0, 3, 1, 0, 16, &mut budget)
        .map_err(|e| fail("poor", e))?;
    let table_parent = mgr
        .create_table(1, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_parent", e))?;
    let table_child = mgr
        .create_table(2, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_child", e))?;
    let table_poor = mgr
        .create_table(3, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_poor", e))?;

    let mut dm = DescriptorAliasManager::new();
    let parent = dm
        .create_process(&mgr, 1, table_parent, home, 16, &mut budget)
        .map_err(|e| fail("parent", e))?;

    let h_root = mgr
        .create_object(
            &mut ledger,
            table_parent,
            home,
            CreateOptions::memory_object(77, 1),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create", e))?;
    let p_fd0 = dm
        .install_handle(&mgr, parent, h_root, false, &mut budget)
        .map_err(|e| fail("p_fd0", e))?;
    let p_fd1 = dm
        .dup(&mgr, &ledger, parent, p_fd0, true, &mut budget)
        .map_err(|e| fail("p_fd1", e))?;
    let (p_fd2_der, revoker) = dm
        .derive_revocable_fd(
            &mut mgr,
            &mut ledger,
            parent,
            p_fd0,
            Rights::READ
                .union(Rights::DUPLICATE)
                .union(Rights::TRANSFER)
                .union(Rights::MAP_READ),
            DeriveOptions { unmaps: true },
            false,
            &mut budget,
        )
        .map_err(|e| fail("derive_fd", e))?;
    let h_sib = mgr
        .duplicate(
            &mut ledger,
            table_parent,
            h_root,
            Rights::READ
                .union(Rights::DUPLICATE)
                .union(Rights::TRANSFER),
            &mut budget,
        )
        .map_err(|e| fail("dup sib", e))?;
    let p_fd3_sib = dm
        .install_handle(&mgr, parent, h_sib, false, &mut budget)
        .map_err(|e| fail("p_fd3", e))?;

    // Negative control: fork into unfunded poor region rolls back atomically with zero leakage.
    let poor_fork = dm.fork_process(
        &mut mgr,
        &mut ledger,
        parent,
        3,
        table_poor,
        poor,
        &mut budget,
    );
    steps.text(
        "unfunded_fork_rollback",
        format!(
            "res={poor_fork:?} poor_mem={} table_poor_occupied={}",
            ledger.region(poor).unwrap().memory_local,
            mgr.table(table_poor).unwrap().occupied_count()
        ),
    );

    // Fork into funded child process.
    let child = dm
        .fork_process(
            &mut mgr,
            &mut ledger,
            parent,
            2,
            table_child,
            receiver,
            &mut budget,
        )
        .map_err(|e| fail("fork child", e))?;
    let child_ofd0 = dm.ofd_id(child, p_fd0).map_err(|e| fail("c_ofd0", e))?;
    let child_ofd1 = dm.ofd_id(child, p_fd1).map_err(|e| fail("c_ofd1", e))?;
    let child_raw0 = dm.raw_handle(child, p_fd0).map_err(|e| fail("c_raw0", e))?;
    let child_raw2 = dm
        .raw_handle(child, p_fd2_der)
        .map_err(|e| fail("c_raw2", e))?;
    let child_raw3 = dm
        .raw_handle(child, p_fd3_sib)
        .map_err(|e| fail("c_raw3", e))?;
    steps.text(
        "child_inherited",
        format!(
            "shared_ofd={} rc={:?} cloexec1={:?} der_depth={:?} der_write={:?} child_mem={}",
            child_ofd0 == child_ofd1,
            dm.ofd_refcount(child_ofd0),
            dm.get_cloexec(child, p_fd1),
            dm.revocation_depth_fd(&mgr, &ledger, child, p_fd2_der),
            dm.write_fd(&mut mgr, &ledger, child, p_fd2_der, 999),
            ledger.region(receiver).unwrap().memory_local
        ),
    );

    // Child registers a persistent Mapping consumer through inherited derived fd2.
    let _child_map = dm
        .register_consumer_fd(
            &mut mgr,
            &mut ledger,
            child,
            p_fd2_der,
            ConsumerKind::Mapping,
            false,
            &mut budget,
        )
        .map_err(|e| fail("child map", e))?;

    // Parent closes p_fd0 & p_fd1 -> parent raw handle stale, child fd0/fd1 still live.
    dm.close_fd(&mut mgr, &mut ledger, parent, p_fd0, &mut budget)
        .map_err(|e| fail("close p_fd0", e))?;
    dm.close_fd(&mut mgr, &mut ledger, parent, p_fd1, &mut budget)
        .map_err(|e| fail("close p_fd1", e))?;
    steps.text(
        "parent_closed_child_live",
        format!(
            "parent_fd0={:?} parent_raw={:?} child_fd0={:?} child_fd1={:?}",
            dm.read_fd(&mgr, &ledger, parent, p_fd0),
            mgr.read_value(&ledger, table_parent, h_root),
            dm.read_fd(&mgr, &ledger, child, p_fd0),
            dm.read_fd(&mgr, &ledger, child, p_fd1),
        ),
    );

    // Child exec closes cloexec fd1 while keeping fd0, fd2, fd3.
    let child_exec_closed = dm
        .exec_cloexec(&mut mgr, &mut ledger, child, &mut budget)
        .map_err(|e| fail("child exec", e))?;
    steps.text(
        "child_exec_cloexec",
        format!(
            "closed={child_exec_closed} fd1={:?} fd0={:?}",
            dm.read_fd(&mgr, &ledger, child, p_fd1),
            dm.read_fd(&mgr, &ledger, child, p_fd0)
        ),
    );

    // Pause child, selectively revoke cell via parent's revoker, resume child.
    ledger
        .set_member_away(receiver, true)
        .map_err(|e| fail("pause child", e))?;
    let sel_outcome = mgr
        .revoke_cell(&mut ledger, table_parent, revoker, 16, &mut budget)
        .map_err(|e| fail("revoke_cell", e))?;
    ledger
        .set_member_away(receiver, false)
        .map_err(|e| fail("resume child", e))?;
    steps.text(
        "selective_revoke_child",
        format!(
            "outcome={sel_outcome:?} fd2_read={:?} fd2_dup={:?} sib_fd0={:?} sib_fd3={:?} cell_active={}",
            dm.read_fd(&mgr, &ledger, child, p_fd2_der),
            dm.dup(&mgr, &ledger, child, p_fd2_der, false, &mut budget),
            dm.read_fd(&mgr, &ledger, child, p_fd0),
            dm.read_fd(&mgr, &ledger, child, p_fd3_sib),
            mgr.census().active_consumers_on_revoked_cells
        ),
    );

    // Home region close invalidates child's remaining inherited aliases (fd0, fd3).
    ledger
        .set_phase(home, RegionPhase::Finalizing)
        .map_err(|e| fail("home finalizing", e))?;
    let mut place = CleanupPlace::Start;
    let home_retire = mgr
        .clean_region(&mut ledger, home, &mut place, usize::MAX, &mut budget)
        .map_err(|e| fail("home retire", e))?;
    ledger
        .set_phase(home, RegionPhase::Closed)
        .map_err(|e| fail("home closed", e))?;
    steps.text(
        "home_close_fences_child",
        format!(
            "retire={home_retire:?} fd0={:?} fd3={:?}",
            dm.read_fd(&mgr, &ledger, child, p_fd0),
            dm.read_fd(&mgr, &ledger, child, p_fd3_sib),
        ),
    );

    // Child closes all three inert fds -> refunds all child charges and retires every raw handle.
    for fd in [p_fd0, p_fd2_der, p_fd3_sib] {
        dm.close_fd(&mut mgr, &mut ledger, child, fd, &mut budget)
            .map_err(|e| fail("child close", e))?;
    }
    steps.text(
        "child_cleanup_stale",
        format!(
            "child_mem={} raw=[{:?}, {:?}, {:?}] invariants={:?}",
            ledger.region(receiver).unwrap().memory_local,
            mgr.read_value(&ledger, table_child, child_raw0),
            mgr.read_value(&ledger, table_child, child_raw2),
            mgr.read_value(&ledger, table_child, child_raw3),
            dm.verify_invariants()
        ),
    );
    Ok(())
}

/// `fos-37ycc` (G2): `AF_UNIX` `SCM_RIGHTS` cross-process descriptor passing, `TRANSFER`
/// enforcement, send-then-close in-flight survival, in-flight revocation, full-table rollback,
/// unread channel-close cleanup, and home-close revocation across delivered aliases.
fn descriptor_scm_rights(steps: &mut Steps) -> Result<(), String> {
    let Fixture {
        mut budget,
        mut ledger,
        home,
        receiver,
        mut mgr,
    } = fixture()?;
    let stranger_reg = ledger
        .open_child(0, 3, 16, 0, 8, &mut budget)
        .map_err(|e| fail("stranger_reg", e))?;
    let flight_reg = ledger
        .open_child(0, 4, 16, 0, 8, &mut budget)
        .map_err(|e| fail("flight_reg", e))?;
    let table_a = mgr
        .create_table(1, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_a", e))?;
    let table_b = mgr
        .create_table(2, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_b", e))?;
    let table_c = mgr
        .create_table(3, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("table_c", e))?;
    let flight_table = mgr
        .create_table(4, 16, u64::MAX, &mut budget)
        .map_err(|e| fail("flight_table", e))?;

    let mut dm = DescriptorAliasManager::new();
    let proc_a = dm
        .create_process(&mgr, 1, table_a, home, 16, &mut budget)
        .map_err(|e| fail("proc_a", e))?;
    let proc_b = dm
        .create_process(&mgr, 2, table_b, receiver, 16, &mut budget)
        .map_err(|e| fail("proc_b", e))?;
    let proc_full = dm
        .create_process(&mgr, 3, table_c, stranger_reg, 0, &mut budget)
        .map_err(|e| fail("proc_full", e))?;
    let chan = dm
        .create_scm_channel(&mgr, flight_table, flight_reg, 2, &mut budget)
        .map_err(|e| fail("chan", e))?;

    let h0 = mgr
        .create_object(
            &mut ledger,
            table_a,
            home,
            CreateOptions::memory_object(55, 1),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create h0", e))?;
    let fd0 = dm
        .install_handle(&mgr, proc_a, h0, false, &mut budget)
        .map_err(|e| fail("fd0", e))?;

    // C12 negative control: descriptor lacking TRANSFER cannot be sent via SCM_RIGHTS.
    let h_notx = mgr
        .duplicate(
            &mut ledger,
            table_a,
            h0,
            Rights::READ.union(Rights::DUPLICATE),
            &mut budget,
        )
        .map_err(|e| fail("dup notx", e))?;
    let fd_notx = dm
        .install_handle(&mgr, proc_a, h_notx, false, &mut budget)
        .map_err(|e| fail("fd_notx", e))?;
    let refused_send = dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        proc_a,
        fd_notx,
        None,
        &mut budget,
    );
    steps.text(
        "send_without_transfer",
        format!(
            "res={refused_send:?} in_flight={:?}",
            dm.scm_in_flight(chan)
        ),
    );
    dm.close_fd(&mut mgr, &mut ledger, proc_a, fd_notx, &mut budget)
        .map_err(|e| fail("close fd_notx", e))?;

    // Send with attenuation, then sender closes its own fd while descriptor is in flight.
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        proc_a,
        fd0,
        Some(
            Rights::READ
                .union(Rights::DUPLICATE)
                .union(Rights::TRANSFER)
                .union(Rights::MAP_READ),
        ),
        &mut budget,
    )
    .map_err(|e| fail("scm_send", e))?;
    dm.close_fd(&mut mgr, &mut ledger, proc_a, fd0, &mut budget)
        .map_err(|e| fail("close sender fd0", e))?;
    steps.text(
        "sender_closed_in_flight",
        format!(
            "sender_fd0={:?} sender_raw={:?} in_flight={:?} flight_mem={}",
            dm.read_fd(&mgr, &ledger, proc_a, fd0),
            mgr.read_value(&ledger, table_a, h0),
            dm.scm_in_flight(chan),
            ledger.region(flight_reg).unwrap().memory_local
        ),
    );

    // Negative control: full receiver fd table leaves in-flight descriptor intact.
    let full_recv = dm.scm_recv_fd(&mut mgr, &mut ledger, chan, proc_full, false, &mut budget);
    steps.text(
        "full_receiver_preserves_flight",
        format!("res={full_recv:?} in_flight={:?}", dm.scm_in_flight(chan)),
    );

    // Receiver B receives attenuated fd with MSG_CMSG_CLOEXEC, dup's it, and maps it.
    let fd_b = dm
        .scm_recv_fd(&mut mgr, &mut ledger, chan, proc_b, true, &mut budget)
        .map_err(|e| fail("scm_recv", e))?;
    let raw_b = dm.raw_handle(proc_b, fd_b).map_err(|e| fail("raw_b", e))?;
    let fd_b2 = dm
        .dup(&mgr, &ledger, proc_b, fd_b, false, &mut budget)
        .map_err(|e| fail("dup b", e))?;
    let _map_b = dm
        .register_consumer_fd(
            &mut mgr,
            &mut ledger,
            proc_b,
            fd_b2,
            ConsumerKind::Mapping,
            false,
            &mut budget,
        )
        .map_err(|e| fail("map_b", e))?;
    steps.text(
        "delivered_attenuated",
        format!(
            "fd_b={fd_b} cloexec={:?} read={:?} write={:?} flight_mem={} recv_mem={} obj_home={}",
            dm.get_cloexec(proc_b, fd_b),
            dm.read_fd(&mgr, &ledger, proc_b, fd_b),
            dm.write_fd(&mut mgr, &ledger, proc_b, fd_b, 99),
            ledger.region(flight_reg).unwrap().memory_local,
            ledger.region(receiver).unwrap().memory_local,
            mgr.objects()[0].home
        ),
    );

    // In-flight selective revocation: revoke cell while fd sits queued in AF_UNIX channel.
    let h1 = mgr
        .create_object(
            &mut ledger,
            table_a,
            home,
            CreateOptions::memory_object(88, 1),
            None,
            &mut budget,
        )
        .map_err(|e| fail("create h1", e))?;
    let fd_h1 = dm
        .install_handle(&mgr, proc_a, h1, false, &mut budget)
        .map_err(|e| fail("fd_h1", e))?;
    let (fd_h1_der, revoker1) = dm
        .derive_revocable_fd(
            &mut mgr,
            &mut ledger,
            proc_a,
            fd_h1,
            Rights::READ
                .union(Rights::DUPLICATE)
                .union(Rights::TRANSFER),
            DeriveOptions { unmaps: true },
            false,
            &mut budget,
        )
        .map_err(|e| fail("derive h1", e))?;
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        proc_a,
        fd_h1_der,
        None,
        &mut budget,
    )
    .map_err(|e| fail("send h1_der", e))?;
    let _ = mgr
        .revoke_cell(&mut ledger, table_a, revoker1, 16, &mut budget)
        .map_err(|e| fail("revoke in-flight", e))?;
    let recv_revoked = dm.scm_recv_fd(&mut mgr, &mut ledger, chan, proc_b, false, &mut budget);
    steps.text(
        "in_flight_revocation_rejected",
        format!(
            "res={recv_revoked:?} in_flight={:?} flight_mem={}",
            dm.scm_in_flight(chan),
            ledger.region(flight_reg).unwrap().memory_local
        ),
    );

    // Unread in-flight descriptor is cleanly released when AF_UNIX channel closes.
    dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        proc_a,
        fd_h1,
        None,
        &mut budget,
    )
    .map_err(|e| fail("send h1", e))?;
    let released_on_close = dm
        .scm_close_channel(&mut mgr, &mut ledger, chan, &mut budget)
        .map_err(|e| fail("close chan", e))?;
    let send_closed = dm.scm_send_fd(
        &mut mgr,
        &mut ledger,
        chan,
        proc_a,
        fd_h1,
        None,
        &mut budget,
    );
    steps.text(
        "channel_close_drains_flight",
        format!(
            "released={released_on_close} flight_mem={} send_after_close={send_closed:?}",
            ledger.region(flight_reg).unwrap().memory_local
        ),
    );

    // Home close fences proc B's delivered SCM_RIGHTS aliases and tears down B's mapping.
    ledger
        .set_phase(home, RegionPhase::Finalizing)
        .map_err(|e| fail("home fin", e))?;
    let mut place = CleanupPlace::Start;
    let retire_res = mgr
        .clean_region(&mut ledger, home, &mut place, usize::MAX, &mut budget)
        .map_err(|e| fail("home retire", e))?;
    ledger
        .set_phase(home, RegionPhase::Closed)
        .map_err(|e| fail("home closed", e))?;
    steps.text(
        "home_close_fences_scm_aliases",
        format!(
            "retire={retire_res:?} fd_b={:?} fd_b2={:?} active_revoked_maps={}",
            dm.read_fd(&mgr, &ledger, proc_b, fd_b),
            dm.read_fd(&mgr, &ledger, proc_b, fd_b2),
            mgr.census().active_consumers_on_revoked_objects
        ),
    );

    dm.close_fd(&mut mgr, &mut ledger, proc_b, fd_b, &mut budget)
        .map_err(|e| fail("close fd_b", e))?;
    dm.close_fd(&mut mgr, &mut ledger, proc_b, fd_b2, &mut budget)
        .map_err(|e| fail("close fd_b2", e))?;
    steps.text(
        "receiver_cleanup_stale",
        format!(
            "recv_mem={} raw_b={:?} fd_b={:?} invariants={:?}",
            ledger.region(receiver).unwrap().memory_local,
            mgr.read_value(&ledger, table_b, raw_b),
            dm.read_fd(&mgr, &ledger, proc_b, fd_b),
            dm.verify_invariants()
        ),
    );
    Ok(())
}

/// `fos-37ycc` (G2): deterministic randomized multi-process alias campaign across `dup`, `dup2`,
/// `exec_cloexec`, `fork_process`, `SCM_RIGHTS`, selective & whole-object revocation, verifying
/// zero rights gains, zero active mappings on revoked objects, and strict stale-handle refusal.
fn cmd_descriptor_alias_fuzz(steps: usize, seed: u64) -> Result<(), String> {
    if steps == 0 {
        return Err("descriptor-alias-fuzz requires steps >= 1".into());
    }
    let mut rng = SplitMix64(seed);
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(1024, 1024, 1024, true, &mut budget)
        .map_err(|e| fail("root", e))?;
    let r_a = ledger
        .open_child(0, 1, 256, 64, 256, &mut budget)
        .map_err(|e| fail("r_a", e))?;
    let r_b = ledger
        .open_child(0, 2, 256, 64, 256, &mut budget)
        .map_err(|e| fail("r_b", e))?;
    let r_flight = ledger
        .open_child(0, 3, 256, 64, 256, &mut budget)
        .map_err(|e| fail("r_flight", e))?;

    let mut mgr = ObjectManager::new(false);
    let t_a = mgr
        .create_table(1, 64, u64::MAX, &mut budget)
        .map_err(|e| fail("t_a", e))?;
    let t_b = mgr
        .create_table(2, 64, u64::MAX, &mut budget)
        .map_err(|e| fail("t_b", e))?;
    let t_flight = mgr
        .create_table(3, 64, u64::MAX, &mut budget)
        .map_err(|e| fail("t_flight", e))?;

    let mut dm = DescriptorAliasManager::new();
    let p_a = dm
        .create_process(&mgr, 1, t_a, r_a, 16, &mut budget)
        .map_err(|e| fail("p_a", e))?;
    let p_b = dm
        .create_process(&mgr, 2, t_b, r_b, 16, &mut budget)
        .map_err(|e| fail("p_b", e))?;
    let chan = dm
        .create_scm_channel(&mgr, t_flight, r_flight, 8, &mut budget)
        .map_err(|e| fail("chan", e))?;

    let mut procs = vec![(p_a, t_a, r_a), (p_b, t_b, r_b)];
    let mut revokers: Vec<(TableId, HandleValue)> = Vec::new();
    let mut closed_raws: Vec<(TableId, HandleValue)> = Vec::new();
    let mut accepted = 0usize;
    let mut refused = 0usize;
    let mut stale_refusals = 0usize;
    let mut revoked_refusals = 0usize;
    let mut rights_gains = 0usize;
    let mut forks = 0usize;
    let mut scm_transfers = 0usize;
    let mut next_pid = 10u64;

    let base_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER)
        .union(Rights::REVOKE)
        .union(Rights::DERIVE_REVOCABLE)
        .union(Rights::MAP_READ);

    for step in 0..steps {
        let p_idx = (rng.next_u64() as usize) % procs.len();
        let (proc_id, table_id, reg_id) = procs[p_idx];
        let fd = (rng.next_u64() % 16) as Fd;
        let op = rng.next_u64() % 12;

        match op {
            0 => {
                // Create object + install as fd.
                let mut opts = CreateOptions::memory_object(step as u64, 0);
                opts.initial_rights = base_rights;
                match mgr.create_object(&mut ledger, table_id, reg_id, opts, None, &mut budget) {
                    Ok(hv) => {
                        match dm.install_handle(
                            &mgr,
                            proc_id,
                            hv,
                            (rng.next_u64() & 1) == 1,
                            &mut budget,
                        ) {
                            Ok(_) => accepted += 1,
                            Err(_) => {
                                mgr.release(&mut ledger, table_id, hv, &mut budget)
                                    .map_err(|e| format!("release failed fuzz handle: {e:?}"))?;
                                refused += 1;
                            }
                        }
                    }
                    Err(_) => refused += 1,
                }
            }
            1 => {
                // dup
                let before_rights = dm.rights_fd(&mgr, &ledger, proc_id, fd).ok();
                match dm.dup(
                    &mgr,
                    &ledger,
                    proc_id,
                    fd,
                    (rng.next_u64() & 1) == 1,
                    &mut budget,
                ) {
                    Ok(new_fd) => {
                        accepted += 1;
                        if let (Some(br), Ok(ar)) =
                            (before_rights, dm.rights_fd(&mgr, &ledger, proc_id, new_fd))
                            && !ar.is_subset_of(br)
                        {
                            rights_gains += 1;
                        }
                    }
                    Err(DescriptorError::Object(ObjectError::Revoked)) => {
                        refused += 1;
                        revoked_refusals += 1;
                    }
                    Err(DescriptorError::BadFd) => {
                        refused += 1;
                        stale_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            2 => {
                // dup2
                let target_fd = (rng.next_u64() % 16) as Fd;
                let displaced_raw = dm.raw_handle(proc_id, target_fd).ok();
                let displaced_ofd = dm.ofd_id(proc_id, target_fd).ok();
                let displaced_rc = displaced_ofd.and_then(|o| dm.ofd_refcount(o)).unwrap_or(0);
                match dm.dup2(
                    &mut mgr,
                    &mut ledger,
                    proc_id,
                    fd,
                    target_fd,
                    (rng.next_u64() & 1) == 1,
                    &mut budget,
                ) {
                    Ok(_) => {
                        accepted += 1;
                        if fd != target_fd
                            && displaced_rc == 1
                            && let Some(hv) = displaced_raw
                            && dm.ofd_id(proc_id, target_fd).ok() != displaced_ofd
                        {
                            closed_raws.push((table_id, hv));
                        }
                    }
                    Err(DescriptorError::Object(ObjectError::Revoked)) => {
                        refused += 1;
                        revoked_refusals += 1;
                    }
                    Err(DescriptorError::BadFd) => {
                        refused += 1;
                        stale_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            3 => {
                // close_fd and record retired raw handle for stale-slot probe.
                let raw = dm.raw_handle(proc_id, fd).ok();
                let rc = dm
                    .ofd_id(proc_id, fd)
                    .ok()
                    .and_then(|o| dm.ofd_refcount(o))
                    .unwrap_or(0);
                match dm.close_fd(&mut mgr, &mut ledger, proc_id, fd, &mut budget) {
                    Ok(()) => {
                        accepted += 1;
                        if rc == 1
                            && let Some(hv) = raw
                        {
                            closed_raws.push((table_id, hv));
                        }
                    }
                    Err(DescriptorError::BadFd) => {
                        refused += 1;
                        stale_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            4 => {
                // exec_cloexec
                match dm.exec_cloexec(&mut mgr, &mut ledger, proc_id, &mut budget) {
                    Ok(n) if n > 0 => accepted += 1,
                    Ok(_) => {}
                    Err(_) => refused += 1,
                }
            }
            5 => {
                // fork_process (bounded to keep total processes small)
                if procs.len() < 8 {
                    let pid = next_pid;
                    next_pid += 1;
                    if let Ok(ct) = mgr.create_table(pid, 64, u64::MAX, &mut budget) {
                        match dm.fork_process(
                            &mut mgr,
                            &mut ledger,
                            proc_id,
                            pid,
                            ct,
                            r_b,
                            &mut budget,
                        ) {
                            Ok(cp) => {
                                procs.push((cp, ct, r_b));
                                forks += 1;
                                accepted += 1;
                            }
                            Err(DescriptorError::Object(ObjectError::Revoked)) => {
                                refused += 1;
                                revoked_refusals += 1;
                            }
                            Err(_) => refused += 1,
                        }
                    }
                }
            }
            6 => {
                // scm_send_fd with attenuated mask
                let mask = Rights::from_bits(rng.next_u64() & base_rights.bits());
                match dm.scm_send_fd(
                    &mut mgr,
                    &mut ledger,
                    chan,
                    proc_id,
                    fd,
                    Some(mask),
                    &mut budget,
                ) {
                    Ok(()) => accepted += 1,
                    Err(DescriptorError::Object(ObjectError::Revoked)) => {
                        refused += 1;
                        revoked_refusals += 1;
                    }
                    Err(DescriptorError::BadFd) => {
                        refused += 1;
                        stale_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            7 => {
                // scm_recv_fd
                match dm.scm_recv_fd(
                    &mut mgr,
                    &mut ledger,
                    chan,
                    proc_id,
                    (rng.next_u64() & 1) == 1,
                    &mut budget,
                ) {
                    Ok(rec_fd) => {
                        accepted += 1;
                        scm_transfers += 1;
                        if let Ok(r) = dm.rights_fd(&mgr, &ledger, proc_id, rec_fd)
                            && !r.is_subset_of(base_rights)
                        {
                            rights_gains += 1;
                        }
                    }
                    Err(DescriptorError::Object(ObjectError::Revoked)) => {
                        refused += 1;
                        revoked_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            8 => {
                // derive_revocable_fd
                let before_rights = dm.rights_fd(&mgr, &ledger, proc_id, fd).ok();
                let mask = Rights::from_bits(rng.next_u64() & base_rights.bits());
                match dm.derive_revocable_fd(
                    &mut mgr,
                    &mut ledger,
                    proc_id,
                    fd,
                    mask,
                    DeriveOptions { unmaps: true },
                    false,
                    &mut budget,
                ) {
                    Ok((der_fd, rev_h)) => {
                        accepted += 1;
                        revokers.push((table_id, rev_h));
                        if let (Some(br), Ok(ar)) =
                            (before_rights, dm.rights_fd(&mgr, &ledger, proc_id, der_fd))
                            && (!ar.is_subset_of(br) || ar.contains(Rights::REHOME))
                        {
                            rights_gains += 1;
                        }
                    }
                    Err(DescriptorError::Object(ObjectError::Revoked)) => {
                        refused += 1;
                        revoked_refusals += 1;
                    }
                    Err(DescriptorError::BadFd) => {
                        refused += 1;
                        stale_refusals += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            9 => {
                // revoke (selective or whole-object)
                if !revokers.is_empty() && (rng.next_u64() & 1) == 0 {
                    let idx = (rng.next_u64() as usize) % revokers.len();
                    let (rt, rh) = revokers[idx];
                    match mgr.revoke_cell(&mut ledger, rt, rh, usize::MAX, &mut budget) {
                        Ok(RevokeOutcome::Retired) => accepted += 1,
                        Ok(RevokeOutcome::Draining) => {
                            return Err(format!(
                                "step {step}: revoke_cell left draining unstalled consumers"
                            ));
                        }
                        Err(_) => refused += 1,
                    }
                } else {
                    match dm.revoke_whole_fd(
                        &mut mgr,
                        &mut ledger,
                        proc_id,
                        fd,
                        usize::MAX,
                        &mut budget,
                    ) {
                        Ok(RevokeOutcome::Retired) => accepted += 1,
                        Ok(RevokeOutcome::Draining) => {
                            return Err(format!(
                                "step {step}: revoke_whole_fd left draining unstalled consumers"
                            ));
                        }
                        Err(DescriptorError::Object(ObjectError::Revoked)) => {
                            refused += 1;
                            revoked_refusals += 1;
                        }
                        Err(DescriptorError::BadFd) => {
                            refused += 1;
                            stale_refusals += 1;
                        }
                        Err(_) => refused += 1,
                    }
                }
            }
            10 => {
                // read_fd / register_consumer_fd
                if (rng.next_u64() & 3) == 0 {
                    match dm.register_consumer_fd(
                        &mut mgr,
                        &mut ledger,
                        proc_id,
                        fd,
                        ConsumerKind::Mapping,
                        false,
                        &mut budget,
                    ) {
                        Ok(_) => accepted += 1,
                        Err(DescriptorError::Object(ObjectError::Revoked)) => {
                            refused += 1;
                            revoked_refusals += 1;
                        }
                        Err(DescriptorError::BadFd) => {
                            refused += 1;
                            stale_refusals += 1;
                        }
                        Err(_) => refused += 1,
                    }
                } else {
                    match dm.read_fd(&mgr, &ledger, proc_id, fd) {
                        Ok(_) => accepted += 1,
                        Err(DescriptorError::Object(ObjectError::Revoked)) => {
                            refused += 1;
                            revoked_refusals += 1;
                        }
                        Err(DescriptorError::BadFd) => {
                            refused += 1;
                            stale_refusals += 1;
                        }
                        Err(_) => refused += 1,
                    }
                }
            }
            _ => {
                // Probe previously retired raw handle -> MUST fail with StaleHandle.
                if let Some(&(ct, ch)) = closed_raws.last() {
                    match mgr.read_value(&ledger, ct, ch) {
                        Err(ObjectError::StaleHandle) => {
                            refused += 1;
                            stale_refusals += 1;
                        }
                        other => {
                            return Err(format!(
                                "closed raw handle {ch:?} unexpectedly returned {other:?}"
                            ));
                        }
                    }
                }
            }
        }

        dm.verify_invariants()
            .map_err(|e| format!("step {step}: descriptor invariant failed: {e:?}"))?;
        let census = mgr.census();
        if census.active_consumers_on_revoked_objects != 0
            || census.active_consumers_on_revoked_cells != 0
        {
            return Err(format!(
                "step {step}: active consumer survived revocation: {census:?}"
            ));
        }
    }

    let _closed_flight = dm
        .scm_close_channel(&mut mgr, &mut ledger, chan, &mut budget)
        .map_err(|e| format!("close fuzz scm channel: {e:?}"))?;
    dm.verify_invariants()
        .map_err(|e| format!("final descriptor invariant failed: {e:?}"))?;
    let census = mgr.census();
    if rights_gains != 0 {
        return Err(format!(
            "descriptor-alias-fuzz detected {rights_gains} rights gain(s)"
        ));
    }
    if census.active_consumers_on_revoked_objects != 0
        || census.active_consumers_on_revoked_cells != 0
        || census.unclaimed_tickets_on_removed_consumers != 0
    {
        return Err(format!(
            "descriptor-alias-fuzz final census invariant failed: {census:?}"
        ));
    }
    println!(
        "{{\"check\":\"descriptor-alias-fuzz\",\"status\":\"passed\",\"steps\":{steps},\"seed\":{seed},\"accepted\":{accepted},\"refused\":{refused},\"forks\":{forks},\"scm_transfers\":{scm_transfers},\"stale_refusals\":{stale_refusals},\"revoked_refusals\":{revoked_refusals},\"rights_gains\":{rights_gains},\"revoked_object_mappings\":{},\"revoked_cell_mappings\":{}}}",
        census.active_consumers_on_revoked_objects, census.active_consumers_on_revoked_cells
    );
    Ok(())
}

fn parse_optional_usize(
    args: &[String],
    idx: usize,
    name: &str,
    default: usize,
) -> Result<usize, String> {
    match args.get(idx) {
        None => Ok(default),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid {name} argument: {raw:?}")),
    }
}

fn parse_optional_u64(
    args: &[String],
    idx: usize,
    name: &str,
    default: u64,
) -> Result<u64, String> {
    match args.get(idx) {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("invalid {name} argument: {raw:?}")),
    }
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
        Some("descriptor-dup-lifecycle") => {
            run_steps("descriptor-dup-lifecycle", descriptor_dup_lifecycle)
        }
        Some("descriptor-fork-inheritance") => {
            run_steps("descriptor-fork-inheritance", descriptor_fork_inheritance)
        }
        Some("descriptor-scm-rights") => run_steps("descriptor-scm-rights", descriptor_scm_rights),
        Some("descriptor-alias-fuzz") => {
            parse_optional_usize(&args, 2, "steps", 2_000).and_then(|steps| {
                parse_optional_u64(&args, 3, "seed", 0x37CC_2026)
                    .and_then(|seed| cmd_descriptor_alias_fuzz(steps, seed))
            })
        }
        Some("scenario") => cmd_scenario(),
        Some("revocation-race") => {
            parse_optional_usize(&args, 2, "mappings", 5_000).and_then(cmd_revocation_race)
        }
        Some("rehome") => cmd_rehome(),
        Some("gen-exhaust") => cmd_gen_exhaust(),
        Some("fuzz-rights") => parse_optional_usize(&args, 2, "steps", 10_000).and_then(|steps| {
            parse_optional_u64(&args, 3, "seed", 0x5EED_0001)
                .and_then(|seed| cmd_fuzz_rights(steps, seed))
        }),
        _ => Err(
            "usage: fos-nucleus-object <lifetime-trace|slot-reuse|lookup-checks|attenuation|selective-drain|rehome-moves|grant-race|descriptor-dup-lifecycle|descriptor-fork-inheritance|descriptor-scm-rights|descriptor-alias-fuzz [steps] [seed]|scenario|revocation-race [N]|rehome|gen-exhaust|fuzz-rights [steps] [seed]>"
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
