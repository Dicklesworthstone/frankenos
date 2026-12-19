//! `STA.01 G1` (`fos-k1tm3`: `fos-dy9e`, `fos-coi0`, `fos-5iim`, `fos-uh8b`,
//! `fos-cvnm`, `fos-1zpm`, `fos-dfr3`):
//! Witness Append-Only BLAKE3 Hash-Chained Log, Atomic Dual-Slot Commitments,
//! Dual-Area Checkpoint Rotation, Mixed-Label Filtered Reads, Boot-Journal
//! Anchoring & Power-Loss Recovery (`§20.1`, `§20.9`, `DEC-41`, `FOS-INV-14`,
//! `FOS-INV-17`, `FOS-INV-37`):
//! - Refuses forged producer principals on framed appends and flags any corrupted
//!   preceding hash (`fos-dy9e`, `FOS-INV-14`).
//! - Withholds `Sync` acknowledgement until every lower sequence AND the covering
//!   atomic commitment slot are durable (`fos-coi0`, `FOS-INV-37`).
//! - Detects damaged peer commitment slots with lost possible successors and
//!   demands independent repair evidence instead of silently accepting a shorter
//!   valid log (`fos-5iim`, `FOS-INV-17`).
//! - Protects unresolved intent obligations across interrupted alternate checkpoint
//!   publication and blocks segment reclamation until recovered (`fos-uh8b`).
//! - Excludes hidden-label payloads on bounded filtered reads and validates warm
//!   boot-journal sealed-head anchoring (`fos-cvnm`).
//! - Rolls forward a unique eligible flushed group above the last commitment slot
//!   after power loss, recovering it exactly once (`fos-1zpm`).
//! - Protects non-borrowable reserve capacity for containment records when an
//!   ordinary region exhausts its Witness budget (`S14`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::bootfs::blake3_hash;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

const DOMAIN_WITNESS_REC: &[u8] = b"fos.witness.record.v1\0";
const DOMAIN_WITNESS_SLOT: &[u8] = b"fos.witness.slot.v1\0";

pub const WITNESS_PAYLOAD_MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessError {
    OutOfMemory,
    InvalidConfig,
    ForgedProducerPrincipal,
    InvalidSequence,
    PrefixNotStable,
    IntegrityBrokenChain { seq: u64 },
    IntegrityRepairRequired,
    UnresolvedIntentPinned { intent_id: u64 },
    RegionBudgetExhausted,
    ReserveExhausted,
    BootJournalMismatch,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DurabilityClass {
    Async = 0,
    Batched = 1,
    Sync = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessKind {
    Ordinary,
    EffectIntent(u64),
    EffectReceipt(u64),
    Containment,
    GapRecord(u64),
}

/// Canonical framed Witness record (`§20.1`, `FOS-INV-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessRecord {
    pub seq: u64,
    pub segment_id: u64,
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
    pub producer_principal: u64,
    pub zone_id: u64,
    pub region_id: u64,
    pub label_conf: u64,
    pub durability: DurabilityClass,
    pub kind: WitnessKind,
    pub payload_len: u8,
    pub payload: [u8; WITNESS_PAYLOAD_MAX],
    /// Simulated storage state: flushed to raw volume log vs buffered volatile.
    pub flushed: bool,
    pub sync_acknowledged: bool,
    pub reclaimed: bool,
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let end = pos.saturating_add(src.len()).min(buf.len());
    let n = end - *pos;
    buf[*pos..end].copy_from_slice(&src[..n]);
    *pos = end;
}

/// Compute domain-separated BLAKE3-256 record hash over canonical envelope fields (`FOS-INV-14`).
pub fn hash_witness_record(rec: &WitnessRecord) -> [u8; 32] {
    let mut buf = [0u8; 256];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_WITNESS_REC);
    push_bytes(&mut buf, &mut p, &rec.seq.to_le_bytes());
    push_bytes(&mut buf, &mut p, &rec.segment_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &rec.prev_hash);
    push_bytes(&mut buf, &mut p, &rec.producer_principal.to_le_bytes());
    push_bytes(&mut buf, &mut p, &rec.zone_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &rec.region_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &rec.label_conf.to_le_bytes());
    push_bytes(&mut buf, &mut p, &[rec.durability as u8]);
    match rec.kind {
        WitnessKind::Ordinary => push_bytes(&mut buf, &mut p, &[0]),
        WitnessKind::EffectIntent(id) => {
            push_bytes(&mut buf, &mut p, &[1]);
            push_bytes(&mut buf, &mut p, &id.to_le_bytes());
        }
        WitnessKind::EffectReceipt(id) => {
            push_bytes(&mut buf, &mut p, &[2]);
            push_bytes(&mut buf, &mut p, &id.to_le_bytes());
        }
        WitnessKind::Containment => push_bytes(&mut buf, &mut p, &[3]),
        WitnessKind::GapRecord(cnt) => {
            push_bytes(&mut buf, &mut p, &[4]);
            push_bytes(&mut buf, &mut p, &cnt.to_le_bytes());
        }
    }
    let plen = usize::from(rec.payload_len).min(WITNESS_PAYLOAD_MAX);
    push_bytes(&mut buf, &mut p, &[plen as u8]);
    push_bytes(&mut buf, &mut p, &rec.payload[..plen]);
    blake3_hash(&buf[..p])
}

/// Atomic dual-slot commitment record (`fos-coi0`, `fos-5iim`, `fos-1zpm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitSlot {
    pub slot_gen: u64,
    pub committed_seq: u64,
    pub head_hash: [u8; 32],
    pub digest: [u8; 32],
    pub valid_written: bool,
    pub damaged: bool,
}

impl CommitSlot {
    const fn empty() -> Self {
        Self {
            slot_gen: 0,
            committed_seq: 0,
            head_hash: [0u8; 32],
            digest: [0u8; 32],
            valid_written: false,
            damaged: false,
        }
    }

    fn compute_digest(slot_gen: u64, committed_seq: u64, head_hash: [u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 96];
        let mut p = 0usize;
        push_bytes(&mut buf, &mut p, DOMAIN_WITNESS_SLOT);
        push_bytes(&mut buf, &mut p, &slot_gen.to_le_bytes());
        push_bytes(&mut buf, &mut p, &committed_seq.to_le_bytes());
        push_bytes(&mut buf, &mut p, &head_hash);
        blake3_hash(&buf[..p])
    }

    fn is_intact(&self) -> bool {
        self.valid_written
            && !self.damaged
            && self.digest == Self::compute_digest(self.slot_gen, self.committed_seq, self.head_hash)
    }
}

/// Dual-area recoverable checkpoint (`fos-uh8b`).
pub const CHECKPOINT_INTENT_CAP: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointArea {
    pub generation: u64,
    pub covered_seq: u64,
    pub head_hash: [u8; 32],
    pub unresolved_count: usize,
    pub unresolved_intents: [u64; CHECKPOINT_INTENT_CAP],
    pub complete: bool,
}

impl CheckpointArea {
    const fn empty() -> Self {
        Self {
            generation: 0,
            covered_seq: 0,
            head_hash: [0u8; 32],
            unresolved_count: 0,
            unresolved_intents: [0u64; CHECKPOINT_INTENT_CAP],
            complete: false,
        }
    }
}

/// Boot-journal warm vs cold anchor (`fos-cvnm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootJournalAnchor {
    pub warm_head_hash: [u8; 32],
    pub warm_seq: u64,
    pub cold_head_hash: [u8; 32],
    pub cold_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RegionQuota {
    region_id: u64,
    ordinary_limit: usize,
    ordinary_used: usize,
}

/// Filtered read output (`fos-cvnm`): hidden records are omitted completely (zero payload leak!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilteredRecordView {
    pub seq: u64,
    pub label_conf: u64,
    pub payload_len: u8,
    pub payload: [u8; WITNESS_PAYLOAD_MAX],
}

/// Power-loss recovery report (`fos-1zpm`, `fos-5iim`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered_seq: u64,
    pub rolled_forward_count: u64,
    pub head_hash: [u8; 32],
}

/// `STA.01 G1` Witness Authenticated Log Engine (`FOS-INV-14`, `FOS-INV-17`, `FOS-INV-37`).
pub struct WitnessStore {
    authorized_producer: u64,
    ordinary_capacity: usize,
    reserve_capacity: usize,
    ordinary_used: usize,
    reserve_used: usize,
    next_seq: u64,
    current_segment: u64,
    head_hash: [u8; 32],
    records: FallibleVec<WitnessRecord>,
    /// Dual atomic commitment slots (`slot[0]`, `slot[1]`) alternating per publish!
    commit_slots: [CommitSlot; 2],
    next_slot_gen: u64,
    /// Dual checkpoint areas (`area[0]`, `area[1]`) alternating per rotation (`fos-uh8b`)!
    checkpoints: [CheckpointArea; 2],
    next_ckpt_gen: u64,
    journal: BootJournalAnchor,
    quotas: FallibleVec<RegionQuota>,
}

impl WitnessStore {
    pub fn new(authorized_producer: u64, ordinary_capacity: usize, reserve_capacity: usize) -> Self {
        Self {
            authorized_producer,
            ordinary_capacity,
            reserve_capacity,
            ordinary_used: 0,
            reserve_used: 0,
            next_seq: 1,
            current_segment: 1,
            head_hash: [0u8; 32],
            records: FallibleVec::new(),
            commit_slots: [CommitSlot::empty(), CommitSlot::empty()],
            next_slot_gen: 1,
            checkpoints: [CheckpointArea::empty(), CheckpointArea::empty()],
            next_ckpt_gen: 1,
            journal: BootJournalAnchor {
                warm_head_hash: [0u8; 32],
                warm_seq: 0,
                cold_head_hash: [0u8; 32],
                cold_seq: 0,
            },
            quotas: FallibleVec::new(),
        }
    }

    pub const fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub const fn boot_journal(&self) -> BootJournalAnchor {
        self.journal
    }

    pub fn advance_segment(&mut self) {
        self.current_segment += 1;
    }

    pub fn register_region_quota(
        &mut self,
        region_id: u64,
        ordinary_limit: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), WitnessError> {
        if self.quotas.as_slice().iter().any(|q| q.region_id == region_id) {
            return Err(WitnessError::InvalidConfig);
        }
        self.quotas
            .try_push(
                RegionQuota {
                    region_id,
                    ordinary_limit,
                    ordinary_used: 0,
                },
                budget,
            )
            .map_err(|_| WitnessError::OutOfMemory)
    }

    /// `fos-dy9e` + `S14`: Append a framed record.
    /// - Refuses impersonation if `authenticated_caller != claimed_producer` OR `claimed_producer != authorized_producer`!
    /// - Ordinary records cannot consume the non-borrowable containment reserve!
    #[allow(clippy::too_many_arguments)]
    pub fn append_framed(
        &mut self,
        authenticated_caller: u64,
        claimed_producer: u64,
        zone_id: u64,
        region_id: u64,
        label_conf: u64,
        durability: DurabilityClass,
        kind: WitnessKind,
        payload: &[u8],
        flush_now: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, WitnessError> {
        if authenticated_caller != claimed_producer || claimed_producer != self.authorized_producer
        {
            return Err(WitnessError::ForgedProducerPrincipal);
        }
        if payload.len() > WITNESS_PAYLOAD_MAX {
            return Err(WitnessError::InvalidConfig);
        }
        let is_containment = matches!(kind, WitnessKind::Containment | WitnessKind::GapRecord(_));
        if is_containment {
            if self.reserve_used >= self.reserve_capacity {
                return Err(WitnessError::ReserveExhausted);
            }
        } else {
            if self.ordinary_used >= self.ordinary_capacity {
                return Err(WitnessError::RegionBudgetExhausted);
            }
            if let Some(qpos) = self
                .quotas
                .as_slice()
                .iter()
                .position(|q| q.region_id == region_id)
                && self.quotas.as_slice()[qpos].ordinary_used
                    >= self.quotas.as_slice()[qpos].ordinary_limit
            {
                return Err(WitnessError::RegionBudgetExhausted);
            }
        }

        let seq = self.next_seq;
        let mut pbuf = [0u8; WITNESS_PAYLOAD_MAX];
        pbuf[..payload.len()].copy_from_slice(payload);
        let mut rec = WitnessRecord {
            seq,
            segment_id: self.current_segment,
            prev_hash: self.head_hash,
            record_hash: [0u8; 32],
            producer_principal: claimed_producer,
            zone_id,
            region_id,
            label_conf,
            durability,
            kind,
            payload_len: payload.len() as u8,
            payload: pbuf,
            flushed: flush_now,
            sync_acknowledged: false,
            reclaimed: false,
        };
        rec.record_hash = hash_witness_record(&rec);
        self.records
            .try_push(rec, budget)
            .map_err(|_| WitnessError::OutOfMemory)?;

        if is_containment {
            self.reserve_used += 1;
        } else {
            self.ordinary_used += 1;
            if let Some(qpos) = self
                .quotas
                .as_slice()
                .iter()
                .position(|q| q.region_id == region_id)
                && let Some(qm) = self.quotas.get_mut(qpos)
            {
                qm.ordinary_used += 1;
            }
        }
        self.head_hash = rec.record_hash;
        self.next_seq += 1;
        Ok(seq)
    }

    /// Flush a specific sequence record to the raw volume (`fos-coi0`, `fos-1zpm`).
    pub fn flush_record(&mut self, seq: u64) -> Result<(), WitnessError> {
        let pos = self
            .records
            .as_slice()
            .iter()
            .position(|r| r.seq == seq && !r.reclaimed)
            .ok_or(WitnessError::InvalidSequence)?;
        if let Some(rm) = self.records.get_mut(pos) {
            rm.flushed = true;
        }
        Ok(())
    }

    fn contiguous_flushed_prefix(&self) -> (u64, [u8; 32]) {
        let mut last_seq = 0u64;
        let mut last_hash = [0u8; 32];
        for r in self.records.as_slice() {
            if r.reclaimed {
                last_seq = r.seq;
                last_hash = r.record_hash;
                continue;
            }
            if !r.flushed {
                break;
            }
            last_seq = r.seq;
            last_hash = r.record_hash;
        }
        (last_seq, last_hash)
    }

    /// `fos-coi0` + `fos-cvnm`: Publish the next alternating atomic commitment slot covering the
    /// largest contiguous flushed prefix (and update the warm boot-journal sealed head!).
    pub fn publish_commit_slot(&mut self, update_warm_journal: bool) -> Result<u64, WitnessError> {
        let (flushed_seq, flushed_hash) = self.contiguous_flushed_prefix();
        if flushed_seq == 0 {
            return Err(WitnessError::PrefixNotStable);
        }
        let slot_gen = self.next_slot_gen;
        let idx = ((slot_gen - 1) as usize) % 2;
        self.commit_slots[idx] = CommitSlot {
            slot_gen,
            committed_seq: flushed_seq,
            head_hash: flushed_hash,
            digest: CommitSlot::compute_digest(slot_gen, flushed_seq, flushed_hash),
            valid_written: true,
            damaged: false,
        };
        self.next_slot_gen += 1;
        if update_warm_journal {
            self.journal.warm_seq = flushed_seq;
            self.journal.warm_head_hash = flushed_hash;
        }
        Ok(flushed_seq)
    }

    fn debit_popped_record(&mut self, rec: &WitnessRecord) {
        if rec.reclaimed {
            return;
        }
        let is_containment =
            matches!(rec.kind, WitnessKind::Containment | WitnessKind::GapRecord(_));
        if is_containment {
            self.reserve_used = self.reserve_used.saturating_sub(1);
        } else {
            self.ordinary_used = self.ordinary_used.saturating_sub(1);
            if let Some(qpos) = self
                .quotas
                .as_slice()
                .iter()
                .position(|q| q.region_id == rec.region_id)
                && let Some(qm) = self.quotas.get_mut(qpos)
            {
                qm.ordinary_used = qm.ordinary_used.saturating_sub(1);
            }
        }
    }

    fn highest_intact_slot(&self) -> Option<CommitSlot> {
        self.commit_slots
            .iter()
            .filter(|s| s.is_intact())
            .max_by_key(|s| s.slot_gen)
            .copied()
    }

    fn has_damaged_commit_slot(&self) -> bool {
        self.commit_slots
            .iter()
            .any(|s| s.valid_written && !s.is_intact())
    }

    /// `fos-coi0` (`FOS-INV-37`): Acknowledge a `Sync` append ONLY if EVERY lower sequence `1..=seq`
    /// is flushed AND the highest intact published commitment slot covers `>= seq`!
    pub fn acknowledge_sync(&mut self, seq: u64) -> Result<(), WitnessError> {
        if seq == 0 {
            return Err(WitnessError::InvalidSequence);
        }
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let (flushed_prefix, _) = self.contiguous_flushed_prefix();
        let highest_slot = self.highest_intact_slot().map_or(0, |s| s.committed_seq);
        if flushed_prefix < seq || highest_slot < seq {
            return Err(WitnessError::PrefixNotStable);
        }
        let pos = self
            .records
            .as_slice()
            .iter()
            .position(|r| r.seq == seq && !r.reclaimed)
            .ok_or(WitnessError::InvalidSequence)?;
        if self.records.as_slice()[pos].durability != DurabilityClass::Sync {
            return Err(WitnessError::InvalidConfig);
        }
        if let Some(rm) = self.records.get_mut(pos) {
            rm.sync_acknowledged = true;
        }
        Ok(())
    }

    /// Fault injection (`fos-dy9e`): Corrupt a stored record's `prev_hash` or payload byte on disk!
    pub fn inject_corrupt_record_hash(&mut self, seq: u64) -> Result<(), WitnessError> {
        let pos = self
            .records
            .as_slice()
            .iter()
            .position(|r| r.seq == seq)
            .ok_or(WitnessError::InvalidSequence)?;
        if let Some(rm) = self.records.get_mut(pos) {
            rm.prev_hash[0] ^= 0xFF;
        }
        Ok(())
    }

    /// Fault injection (`fos-5iim`): Damage the alternate peer commitment slot while dropping its
    /// possible successor group (`> intact_slot.committed_seq`) to simulate a torn/dishonest tail!
    pub fn inject_damage_peer_slot_and_lose_tail(&mut self, slot_idx: usize) -> Result<(), WitnessError> {
        if slot_idx >= 2 {
            return Err(WitnessError::InvalidConfig);
        }
        self.commit_slots[slot_idx].damaged = true;
        self.commit_slots[slot_idx].valid_written = true;
        // Drop any records strictly above the remaining intact slot!
        let surviving = self.commit_slots[1 - slot_idx];
        let cutoff = if surviving.is_intact() {
            surviving.committed_seq
        } else {
            0
        };
        while let Some(&last) = self.records.as_slice().last() {
            if last.seq > cutoff {
                if let Some(popped) = self.records.pop() {
                    self.debit_popped_record(&popped);
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Verify unbroken BLAKE3 hash chain across all non-reclaimed records (`fos-dy9e`, `FOS-INV-14`)!
    pub fn verify_chain(&self) -> Result<u64, WitnessError> {
        let mut expected_prev = [0u8; 32];
        let mut last_seq = 0u64;
        for r in self.records.as_slice() {
            if r.seq != last_seq.saturating_add(1) {
                return Err(WitnessError::IntegrityBrokenChain { seq: r.seq });
            }
            if r.reclaimed {
                expected_prev = r.record_hash;
                last_seq = r.seq;
                continue;
            }
            if r.prev_hash != expected_prev {
                return Err(WitnessError::IntegrityBrokenChain { seq: r.seq });
            }
            if hash_witness_record(r) != r.record_hash {
                return Err(WitnessError::IntegrityBrokenChain { seq: r.seq });
            }
            expected_prev = r.record_hash;
            last_seq = r.seq;
        }
        Ok(last_seq)
    }

    /// `fos-1zpm` + `fos-5iim` (`FOS-INV-17`): Recover after power loss!
    /// - If a peer commitment slot is damaged (`fos-5iim`), refuses silent fallback to a shorter
    ///   chain and returns `Err(WitnessError::IntegrityRepairRequired)`!
    /// - Drops unflushed volatile tail above the contiguous flushed prefix (rolling back accounting),
    ///   verifies the full hash chain and latest intact commitment slot's `head_hash`, and rolls
    ///   forward ANY unique eligible flushed contiguous tail groups above the latest slot
    ///   (`fos-1zpm`), publishing a covering commitment slot so it is recovered EXACTLY ONCE!
    pub fn recover_after_power_loss(&mut self) -> Result<RecoveryReport, WitnessError> {
        // 1. Check for damaged commitment slot (`fos-5iim`: NEVER silently accept shorter chain!).
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let best_slot = self.highest_intact_slot();
        let committed_seq = best_slot.map_or(0, |s| s.committed_seq);
        let (flushed_seq, flushed_hash) = self.contiguous_flushed_prefix();
        if flushed_seq < committed_seq {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        // 2. Discard any un-flushed volatile records strictly above `flushed_seq` (with exact quota rollback)!
        while let Some(&last) = self.records.as_slice().last() {
            if last.seq > flushed_seq {
                if let Some(popped) = self.records.pop() {
                    self.debit_popped_record(&popped);
                }
            } else {
                break;
            }
        }
        // 3. Verify cryptographic chain integrity across all surviving flushed records (`fos-dy9e`)!
        let _ = self.verify_chain()?;
        // 4. Verify the surviving chain matches the latest intact commitment slot's exact `head_hash`!
        if let Some(slot) = best_slot {
            let slot_rec = self
                .records
                .as_slice()
                .iter()
                .find(|r| r.seq == slot.committed_seq)
                .ok_or(WitnessError::IntegrityRepairRequired)?;
            if slot_rec.record_hash != slot.head_hash {
                return Err(WitnessError::IntegrityRepairRequired);
            }
        }
        let rolled_forward = flushed_seq.saturating_sub(committed_seq);
        if rolled_forward > 0 {
            let _ = self.publish_commit_slot(true)?;
        }
        self.head_hash = flushed_hash;
        self.next_seq = flushed_seq + 1;
        Ok(RecoveryReport {
            recovered_seq: flushed_seq,
            rolled_forward_count: rolled_forward,
            head_hash: flushed_hash,
        })
    }

    fn collect_unresolved_intents_up_to(
        &self,
        max_seq: u64,
    ) -> Result<([u64; CHECKPOINT_INTENT_CAP], usize), WitnessError> {
        let mut out = [0u64; CHECKPOINT_INTENT_CAP];
        let mut count = 0usize;
        for r in self.records.as_slice() {
            if r.seq > max_seq {
                break;
            }
            if let WitnessKind::EffectIntent(iid) = r.kind {
                let resolved = self.records.as_slice().iter().any(|o| {
                    o.flushed && o.seq <= max_seq && o.kind == WitnessKind::EffectReceipt(iid)
                });
                if !resolved && !out[..count].contains(&iid) {
                    if count >= out.len() {
                        return Err(WitnessError::InvalidConfig);
                    }
                    out[count] = iid;
                    count += 1;
                }
            }
        }
        Ok((out, count))
    }

    /// `fos-uh8b`: Publish a checkpoint into the alternate area. If `interrupt_mid_publish == true`,
    /// leaves the alternate area incomplete (`complete = false`) while preserving the prior complete
    /// checkpoint area intact! Refuses to cover uncommitted or unflushed sequences!
    pub fn rotate_checkpoint(
        &mut self,
        cover_seq: u64,
        interrupt_mid_publish: bool,
    ) -> Result<usize, WitnessError> {
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let (flushed_seq, _) = self.contiguous_flushed_prefix();
        let committed_seq = self.highest_intact_slot().map_or(0, |s| s.committed_seq);
        if cover_seq == 0 || cover_seq > flushed_seq || cover_seq > committed_seq {
            return Err(WitnessError::PrefixNotStable);
        }
        let head = self
            .records
            .as_slice()
            .iter()
            .find(|r| r.seq == cover_seq)
            .map(|r| r.record_hash)
            .ok_or(WitnessError::InvalidSequence)?;
        let (unresolved, cnt) = self.collect_unresolved_intents_up_to(cover_seq)?;
        let ckpt_gen = self.next_ckpt_gen;
        let idx = ((ckpt_gen - 1) as usize) % 2;
        self.checkpoints[idx] = CheckpointArea {
            generation: ckpt_gen,
            covered_seq: cover_seq,
            head_hash: head,
            unresolved_count: cnt,
            unresolved_intents: unresolved,
            complete: !interrupt_mid_publish,
        };
        if !interrupt_mid_publish {
            self.next_ckpt_gen += 1;
        }
        Ok(cnt)
    }

    /// `fos-uh8b`: Recover active unresolved intents from the highest complete checkpoint area PLUS
    /// any pinned non-reclaimed segments!
    pub fn recover_unresolved_intents(&self) -> ([u64; CHECKPOINT_INTENT_CAP], usize) {
        let mut out = [0u64; CHECKPOINT_INTENT_CAP];
        let mut cnt = 0usize;
        if let Some(best) = self
            .checkpoints
            .iter()
            .filter(|c| c.complete)
            .max_by_key(|c| c.generation)
        {
            for &iid in &best.unresolved_intents[..best.unresolved_count] {
                if !self
                    .records
                    .as_slice()
                    .iter()
                    .any(|r| r.flushed && r.kind == WitnessKind::EffectReceipt(iid))
                    && cnt < out.len()
                {
                    out[cnt] = iid;
                    cnt += 1;
                }
            }
        }
        // Also scan any non-reclaimed segments for intents not yet in a complete checkpoint!
        for r in self.records.as_slice() {
            if r.reclaimed {
                continue;
            }
            if let WitnessKind::EffectIntent(iid) = r.kind {
                let resolved = self
                    .records
                    .as_slice()
                    .iter()
                    .any(|o| o.flushed && o.kind == WitnessKind::EffectReceipt(iid));
                if !resolved && !out[..cnt].contains(&iid) && cnt < out.len() {
                    out[cnt] = iid;
                    cnt += 1;
                }
            }
        }
        (out, cnt)
    }

    /// `fos-uh8b`: Reclaim records in `segment_id` — STRICTLY REFUSED if any record in `segment_id`
    /// is uncommitted/unflushed OR if any unresolved intent in `segment_id` is NOT safely captured
    /// in a COMPLETE checkpoint area!
    pub fn reclaim_segment(&mut self, segment_id: u64) -> Result<usize, WitnessError> {
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let committed_seq = self.highest_intact_slot().map_or(0, |s| s.committed_seq);
        let best_complete = self
            .checkpoints
            .iter()
            .filter(|c| c.complete)
            .max_by_key(|c| c.generation)
            .copied();
        for r in self.records.as_slice() {
            if !r.reclaimed && r.segment_id == segment_id {
                if !r.flushed || r.seq > committed_seq {
                    return Err(WitnessError::PrefixNotStable);
                }
                if let WitnessKind::EffectIntent(iid) = r.kind {
                    let resolved = self.records.as_slice().iter().any(|o| {
                        o.flushed
                            && o.seq <= committed_seq
                            && o.kind == WitnessKind::EffectReceipt(iid)
                    });
                    if !resolved {
                        let captured = best_complete.is_some_and(|c| {
                            c.covered_seq >= r.seq
                                && c.unresolved_intents[..c.unresolved_count].contains(&iid)
                        });
                        if !captured {
                            return Err(WitnessError::UnresolvedIntentPinned { intent_id: iid });
                        }
                    }
                }
            }
        }
        let mut count = 0usize;
        for i in 0..self.records.len() {
            let rec_copy = self.records.as_slice()[i];
            if !rec_copy.reclaimed && rec_copy.segment_id == segment_id {
                self.debit_popped_record(&rec_copy);
                if let Some(rm) = self.records.get_mut(i) {
                    rm.reclaimed = true;
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// `fos-cvnm`: Read mixed-label stream through a capability bounded to `reader_clearance_conf`!
    /// Strictly EXCLUDES records whose confidentiality exceeds clearance (zero hidden payloads leaked!).
    pub fn read_filtered(
        &self,
        reader_clearance_conf: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<FilteredRecordView>, WitnessError> {
        let mut out = FallibleVec::new();
        for r in self.records.as_slice() {
            if r.reclaimed {
                continue;
            }
            if (r.label_conf & !reader_clearance_conf) == 0 {
                out.try_push(
                    FilteredRecordView {
                        seq: r.seq,
                        label_conf: r.label_conf,
                        payload_len: r.payload_len,
                        payload: r.payload,
                    },
                    budget,
                )
                .map_err(|_| WitnessError::OutOfMemory)?;
            }
        }
        Ok(out)
    }

    /// `fos-cvnm`: Verify ONLY the warm boot-journal carries the matching sealed head!
    pub fn verify_warm_journal_anchor(&self) -> Result<(), WitnessError> {
        let best_slot = self
            .commit_slots
            .iter()
            .filter(|s| s.is_intact())
            .max_by_key(|s| s.slot_gen)
            .ok_or(WitnessError::BootJournalMismatch)?;
        if self.journal.warm_seq != best_slot.committed_seq
            || self.journal.warm_head_hash != best_slot.head_hash
            || self.journal.cold_head_hash == self.journal.warm_head_hash
        {
            return Err(WitnessError::BootJournalMismatch);
        }
        Ok(())
    }

    pub fn verify_invariants(&self) -> Result<(), WitnessError> {
        let _ = self.verify_chain()?;
        if self.ordinary_used > self.ordinary_capacity || self.reserve_used > self.reserve_capacity
        {
            return Err(WitnessError::InvariantViolation(
                "Witness ordinary or reserve capacity exceeded",
            ));
        }
        let highest_slot = self
            .commit_slots
            .iter()
            .filter(|s| s.is_intact())
            .map(|s| s.committed_seq)
            .max()
            .unwrap_or(0);
        for r in self.records.as_slice() {
            if r.sync_acknowledged && (!r.flushed || r.seq > highest_slot) {
                return Err(WitnessError::InvariantViolation(
                    "acknowledged Sync exceeds flushed/committed frontier (FOS-INV-37)",
                ));
            }
        }
        Ok(())
    }
}
