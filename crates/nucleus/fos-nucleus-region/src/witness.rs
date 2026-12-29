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
const DOMAIN_WITNESS_SLOT_V2: &[u8] = b"fos.witness.slot.mmr.v1\0";
const DOMAIN_MMR_LEAF: &[u8] = b"fos.witness.mmr.leaf.v1\0";
const DOMAIN_MMR_NODE: &[u8] = b"fos.witness.mmr.node.v1\0";
const DOMAIN_MMR_PEAKBAG: &[u8] = b"fos.witness.mmr.peakbag.v1\0";
const DOMAIN_MMR_FRONTIER: &[u8] = b"fos.witness.mmr.frontier.v1\0";
const DOMAIN_MMR_ROOT: &[u8] = b"fos.witness.mmr.root.v1\0";

pub const WITNESS_PAYLOAD_MAX: usize = 64;
pub const MMR_MAX_PEAKS: usize = 64;
pub const MMR_MAX_CONSISTENCY_NODES: usize = 128;
pub const MMR_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_WITNESS_STREAM_ID: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessError {
    OutOfMemory,
    InvalidConfig,
    CheckpointCapacityExceeded,
    ForgedProducerPrincipal,
    InvalidSequence,
    PrefixNotStable,
    FrontierNotFlushed,
    IntegrityBrokenChain { seq: u64 },
    IntegrityRepairRequired,
    UnresolvedIntentPinned { intent_id: u64 },
    RegionBudgetExhausted,
    ReserveExhausted,
    BootJournalMismatch,
    StreamMismatch,
    InvalidMmrHeight,
    TruncatedFrontier,
    MmrRootMismatch,
    InvalidMmrProof,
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
    pub flush_group_id: u64,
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

/// One ordered MMR peak `(height, hash)` (`§20.1`, `fos-gmu0o.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrPeak {
    pub height: u8,
    pub hash: [u8; 32],
}

impl MmrPeak {
    pub const fn empty() -> Self {
        Self {
            height: 0,
            hash: [0u8; 32],
        }
    }
}

/// Authenticated MMR frontier written and flushed BEFORE its covering commitment slot (`§20.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrFrontier {
    pub schema_version: u32,
    pub stream_id: u64,
    pub leaf_count: u64,
    pub peak_count: usize,
    pub peaks: [MmrPeak; MMR_MAX_PEAKS],
    pub frontier_hash: [u8; 32],
    pub mmr_root: [u8; 32],
}

impl MmrFrontier {
    pub fn empty(stream_id: u64) -> Self {
        let (frontier_hash, mmr_root) = mmr_compute_frontier_and_root_unchecked(stream_id, 0, &[]);
        Self {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id,
            leaf_count: 0,
            peak_count: 0,
            peaks: [MmrPeak::empty(); MMR_MAX_PEAKS],
            frontier_hash,
            mmr_root,
        }
    }

    pub fn peaks_slice(&self) -> &[MmrPeak] {
        &self.peaks[..self.peak_count.min(MMR_MAX_PEAKS)]
    }
}

/// One sibling step in an MMR inclusion proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrSibling {
    pub height: u8,
    pub is_right: bool,
    pub hash: [u8; 32],
}

impl MmrSibling {
    pub const fn empty() -> Self {
        Self {
            height: 0,
            is_right: false,
            hash: [0u8; 32],
        }
    }
}

/// Compact O(log N) inclusion proof of `leaf_index` in `(stream_id, leaf_count, mmr_root)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrInclusionProof {
    pub schema_version: u32,
    pub stream_id: u64,
    pub leaf_index: u64,
    pub leaf_count: u64,
    pub sibling_count: usize,
    pub siblings: [MmrSibling; MMR_MAX_PEAKS],
    pub peak_count: usize,
    pub peaks: [MmrPeak; MMR_MAX_PEAKS],
}

/// One suffix covering subtree node `(height, index_at_height, hash)` for MMR consistency proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrConsistencyNode {
    pub height: u8,
    pub index: u64,
    pub hash: [u8; 32],
}

impl MmrConsistencyNode {
    pub const fn empty() -> Self {
        Self {
            height: 0,
            index: 0,
            hash: [0u8; 32],
        }
    }
}

/// Compact O(log N) append-only consistency proof from `old_count` to `new_count`, valid even after
/// truncating leaves strictly below `old_count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmrConsistencyProof {
    pub schema_version: u32,
    pub stream_id: u64,
    pub old_count: u64,
    pub new_count: u64,
    pub old_peak_count: usize,
    pub old_peaks: [MmrPeak; MMR_MAX_PEAKS],
    pub witness_count: usize,
    pub witness_nodes: [MmrConsistencyNode; MMR_MAX_CONSISTENCY_NODES],
}

/// Domain-separated BLAKE3-256 MMR leaf hash (`height = 0`, `stream_id`, `leaf_index`, `record_hash`).
pub fn mmr_hash_leaf(stream_id: u64, leaf_index: u64, record_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 96];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_MMR_LEAF);
    push_bytes(&mut buf, &mut p, &stream_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &[0u8]);
    push_bytes(&mut buf, &mut p, &leaf_index.to_le_bytes());
    push_bytes(&mut buf, &mut p, record_hash);
    blake3_hash(&buf[..p])
}

/// Domain-separated BLAKE3-256 MMR internal node hash (`height >= 1`, `stream_id`, `left`, `right`).
pub fn mmr_hash_node(stream_id: u64, height: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 128];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_MMR_NODE);
    push_bytes(&mut buf, &mut p, &stream_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &[height]);
    push_bytes(&mut buf, &mut p, left);
    push_bytes(&mut buf, &mut p, right);
    blake3_hash(&buf[..p])
}

fn mmr_hash_peak_bag_step(
    stream_id: u64,
    leaf_count: u64,
    peak_idx: u64,
    height: u8,
    left_peak: &[u8; 32],
    right_acc: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 128];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_MMR_PEAKBAG);
    push_bytes(&mut buf, &mut p, &stream_id.to_le_bytes());
    push_bytes(&mut buf, &mut p, &leaf_count.to_le_bytes());
    push_bytes(&mut buf, &mut p, &peak_idx.to_le_bytes());
    push_bytes(&mut buf, &mut p, &[height]);
    push_bytes(&mut buf, &mut p, left_peak);
    push_bytes(&mut buf, &mut p, right_acc);
    blake3_hash(&buf[..p])
}

fn mmr_compute_frontier_and_root_unchecked(
    stream_id: u64,
    leaf_count: u64,
    peaks: &[MmrPeak],
) -> ([u8; 32], [u8; 32]) {
    let mut fbuf = [0u8; 2240];
    let mut fp = 0usize;
    push_bytes(&mut fbuf, &mut fp, DOMAIN_MMR_FRONTIER);
    push_bytes(&mut fbuf, &mut fp, &stream_id.to_le_bytes());
    push_bytes(&mut fbuf, &mut fp, &leaf_count.to_le_bytes());
    push_bytes(&mut fbuf, &mut fp, &(peaks.len() as u64).to_le_bytes());
    for pk in peaks {
        push_bytes(&mut fbuf, &mut fp, &[pk.height]);
        push_bytes(&mut fbuf, &mut fp, &pk.hash);
    }
    let frontier_hash = blake3_hash(&fbuf[..fp]);

    let bagged = if let Some(last) = peaks.last() {
        let mut acc = last.hash;
        let mut idx = peaks.len().saturating_sub(1);
        while idx > 0 {
            idx -= 1;
            let pk = peaks[idx];
            acc = mmr_hash_peak_bag_step(
                stream_id, leaf_count, idx as u64, pk.height, &pk.hash, &acc,
            );
        }
        acc
    } else {
        [0u8; 32]
    };

    let mut rbuf = [0u8; 128];
    let mut rp = 0usize;
    push_bytes(&mut rbuf, &mut rp, DOMAIN_MMR_ROOT);
    push_bytes(&mut rbuf, &mut rp, &stream_id.to_le_bytes());
    push_bytes(&mut rbuf, &mut rp, &leaf_count.to_le_bytes());
    push_bytes(&mut rbuf, &mut rp, &bagged);
    push_bytes(&mut rbuf, &mut rp, &frontier_hash);
    let root = blake3_hash(&rbuf[..rp]);
    (frontier_hash, root)
}

/// Validate descending peak heights against the binary decomposition of `leaf_count`
/// and compute `(frontier_hash, mmr_root)`.
pub fn mmr_compute_frontier_and_root(
    stream_id: u64,
    leaf_count: u64,
    peaks: &[MmrPeak],
) -> Result<([u8; 32], [u8; 32]), WitnessError> {
    let expected_peaks = leaf_count.count_ones() as usize;
    if peaks.len() < expected_peaks {
        return Err(WitnessError::TruncatedFrontier);
    }
    if peaks.len() > expected_peaks || peaks.len() > MMR_MAX_PEAKS {
        return Err(WitnessError::InvalidMmrProof);
    }
    let mut reconstructed = 0u64;
    let mut prev_h: Option<u8> = None;
    for pk in peaks {
        if pk.height >= 64 {
            return Err(WitnessError::InvalidMmrHeight);
        }
        if let Some(ph) = prev_h
            && pk.height >= ph
        {
            return Err(WitnessError::InvalidMmrHeight);
        }
        let span = 1u64 << pk.height;
        if (leaf_count & span) == 0 {
            return Err(WitnessError::InvalidMmrHeight);
        }
        reconstructed = reconstructed
            .checked_add(span)
            .ok_or(WitnessError::InvalidMmrProof)?;
        prev_h = Some(pk.height);
    }
    if reconstructed != leaf_count {
        return Err(WitnessError::TruncatedFrontier);
    }
    Ok(mmr_compute_frontier_and_root_unchecked(
        stream_id, leaf_count, peaks,
    ))
}

/// Independent full-tree MMR oracle (`§20.1`): builds every level bottom-up from raw record hashes.
pub fn compute_mmr_full_tree(
    stream_id: u64,
    record_hashes: &[[u8; 32]],
    budget: &mut AllocBudget,
) -> Result<MmrFrontier, WitnessError> {
    let leaf_count = record_hashes.len() as u64;
    if leaf_count == 0 {
        return Ok(MmrFrontier::empty(stream_id));
    }
    let mut level: FallibleVec<[u8; 32]> = FallibleVec::new();
    for (idx, rh) in record_hashes.iter().enumerate() {
        level
            .try_push(mmr_hash_leaf(stream_id, idx as u64, rh), budget)
            .map_err(|_| WitnessError::OutOfMemory)?;
    }
    let mut asc_peaks = [MmrPeak::empty(); MMR_MAX_PEAKS];
    let mut asc_count = 0usize;
    let mut height = 0u8;
    while !level.is_empty() {
        let len = level.len();
        if (len & 1) == 1 {
            if asc_count >= MMR_MAX_PEAKS {
                return Err(WitnessError::InvalidMmrHeight);
            }
            asc_peaks[asc_count] = MmrPeak {
                height,
                hash: level.as_slice()[len - 1],
            };
            asc_count += 1;
        }
        let pairs = len / 2;
        if pairs == 0 {
            break;
        }
        let next_h = height
            .checked_add(1)
            .ok_or(WitnessError::InvalidMmrHeight)?;
        let mut next_level: FallibleVec<[u8; 32]> = FallibleVec::new();
        for pair_idx in 0..pairs {
            let left = &level.as_slice()[pair_idx * 2];
            let right = &level.as_slice()[pair_idx * 2 + 1];
            next_level
                .try_push(mmr_hash_node(stream_id, next_h, left, right), budget)
                .map_err(|_| WitnessError::OutOfMemory)?;
        }
        level = next_level;
        height = next_h;
    }
    // Reverse ascending peaks into canonical descending peak order (MSB -> LSB of leaf_count).
    let mut peaks = [MmrPeak::empty(); MMR_MAX_PEAKS];
    for i in 0..asc_count {
        peaks[i] = asc_peaks[asc_count - 1 - i];
    }
    let (frontier_hash, mmr_root) =
        mmr_compute_frontier_and_root(stream_id, leaf_count, &peaks[..asc_count])?;
    Ok(MmrFrontier {
        schema_version: MMR_SCHEMA_VERSION,
        stream_id,
        leaf_count,
        peak_count: asc_count,
        peaks,
        frontier_hash,
        mmr_root,
    })
}

/// Verify an MMR inclusion proof against `(stream_id, expected_leaf_count, expected_root)`.
pub fn verify_mmr_inclusion_proof(
    stream_id: u64,
    record_hash: &[u8; 32],
    expected_leaf_count: u64,
    expected_root: &[u8; 32],
    proof: &MmrInclusionProof,
) -> Result<(), WitnessError> {
    if proof.schema_version != MMR_SCHEMA_VERSION {
        return Err(WitnessError::InvalidMmrProof);
    }
    if proof.stream_id != stream_id {
        return Err(WitnessError::StreamMismatch);
    }
    if expected_leaf_count == 0
        || proof.leaf_count != expected_leaf_count
        || proof.leaf_index >= expected_leaf_count
    {
        return Err(WitnessError::InvalidMmrProof);
    }
    let expected_peak_count = expected_leaf_count.count_ones() as usize;
    if proof.peak_count < expected_peak_count {
        return Err(WitnessError::TruncatedFrontier);
    }
    if proof.peak_count > expected_peak_count || proof.peak_count > MMR_MAX_PEAKS {
        return Err(WitnessError::InvalidMmrProof);
    }
    // Locate the peak owning `proof.leaf_index` in descending height order.
    let mut offset = 0u64;
    let mut peak_slot = 0usize;
    let mut target_slot: Option<(usize, u8)> = None;
    for bit in (0u8..64u8).rev() {
        let span = 1u64 << bit;
        if (expected_leaf_count & span) != 0 {
            let end = offset
                .checked_add(span)
                .ok_or(WitnessError::InvalidMmrProof)?;
            if proof.leaf_index >= offset && proof.leaf_index < end {
                target_slot = Some((peak_slot, bit));
            }
            offset = end;
            peak_slot += 1;
        }
    }
    let (slot_idx, target_h) = target_slot.ok_or(WitnessError::InvalidMmrProof)?;
    if proof.sibling_count != usize::from(target_h) || proof.sibling_count > MMR_MAX_PEAKS {
        return Err(WitnessError::InvalidMmrHeight);
    }
    let mut cur = mmr_hash_leaf(stream_id, proof.leaf_index, record_hash);
    for step in 0..proof.sibling_count {
        let sib = proof.siblings[step];
        if sib.height != step as u8 {
            return Err(WitnessError::InvalidMmrHeight);
        }
        let expected_right = ((proof.leaf_index >> step) & 1) == 0;
        if sib.is_right != expected_right {
            return Err(WitnessError::InvalidMmrProof);
        }
        let next_h = (step + 1) as u8;
        cur = if sib.is_right {
            mmr_hash_node(stream_id, next_h, &cur, &sib.hash)
        } else {
            mmr_hash_node(stream_id, next_h, &sib.hash, &cur)
        };
    }
    if proof.peaks[slot_idx].height != target_h {
        return Err(WitnessError::InvalidMmrHeight);
    }
    if proof.peaks[slot_idx].hash != cur {
        return Err(WitnessError::MmrRootMismatch);
    }
    let (_, computed_root) = mmr_compute_frontier_and_root(
        stream_id,
        expected_leaf_count,
        &proof.peaks[..proof.peak_count],
    )?;
    if &computed_root != expected_root {
        return Err(WitnessError::MmrRootMismatch);
    }
    Ok(())
}

/// Verify an MMR append-only consistency proof from `(old_count, old_root)` to `(new_count, new_root)`.
pub fn verify_mmr_consistency_proof(
    stream_id: u64,
    old_count: u64,
    old_root: &[u8; 32],
    new_count: u64,
    new_root: &[u8; 32],
    proof: &MmrConsistencyProof,
) -> Result<(), WitnessError> {
    if proof.schema_version != MMR_SCHEMA_VERSION {
        return Err(WitnessError::InvalidMmrProof);
    }
    if proof.stream_id != stream_id {
        return Err(WitnessError::StreamMismatch);
    }
    if old_count == 0
        || old_count > new_count
        || proof.old_count != old_count
        || proof.new_count != new_count
        || proof.old_peak_count > MMR_MAX_PEAKS
        || proof.witness_count > MMR_MAX_CONSISTENCY_NODES
    {
        return Err(WitnessError::InvalidMmrProof);
    }
    let (_, computed_old_root) = mmr_compute_frontier_and_root(
        stream_id,
        old_count,
        &proof.old_peaks[..proof.old_peak_count],
    )?;
    if &computed_old_root != old_root {
        return Err(WitnessError::MmrRootMismatch);
    }

    let mut stack = [MmrPeak::empty(); MMR_MAX_PEAKS + 2];
    let mut sp = proof.old_peak_count;
    stack[..sp].copy_from_slice(&proof.old_peaks[..sp]);
    let mut pos = old_count;

    for w in &proof.witness_nodes[..proof.witness_count] {
        if pos >= new_count {
            return Err(WitnessError::InvalidMmrProof);
        }
        let rem = new_count - pos;
        let max_fit_h = 63 - rem.leading_zeros();
        let aligned_h = pos.trailing_zeros();
        let expected_h = max_fit_h.min(aligned_h) as u8;
        let expected_idx = pos >> expected_h;
        if w.height != expected_h {
            return Err(WitnessError::InvalidMmrHeight);
        }
        if w.index != expected_idx {
            return Err(WitnessError::InvalidMmrProof);
        }
        if sp >= stack.len() {
            return Err(WitnessError::InvalidMmrProof);
        }
        stack[sp] = MmrPeak {
            height: w.height,
            hash: w.hash,
        };
        sp += 1;
        while sp >= 2 && stack[sp - 2].height == stack[sp - 1].height {
            let right = stack[sp - 1];
            let left = stack[sp - 2];
            let next_h = left
                .height
                .checked_add(1)
                .ok_or(WitnessError::InvalidMmrHeight)?;
            stack[sp - 2] = MmrPeak {
                height: next_h,
                hash: mmr_hash_node(stream_id, next_h, &left.hash, &right.hash),
            };
            sp -= 1;
        }
        let step = 1u64
            .checked_shl(u32::from(w.height))
            .ok_or(WitnessError::InvalidMmrHeight)?;
        pos = pos.checked_add(step).ok_or(WitnessError::InvalidMmrProof)?;
    }

    if pos != new_count {
        return Err(WitnessError::TruncatedFrontier);
    }
    let (_, computed_new_root) = mmr_compute_frontier_and_root(stream_id, new_count, &stack[..sp])?;
    if &computed_new_root != new_root {
        return Err(WitnessError::MmrRootMismatch);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MmrStoredNode {
    height: u8,
    index: u64,
    hash: [u8; 32],
}

/// Incremental `#![no_std]` BLAKE3 MMR engine with framed proof-node storage and prefix truncation
/// (`§20.1`, `fos-gmu0o.5`).
pub struct MmrEngine {
    stream_id: u64,
    leaf_count: u64,
    truncation_horizon: u64,
    peak_count: usize,
    peaks: [MmrPeak; MMR_MAX_PEAKS],
    frontier_hash: [u8; 32],
    mmr_root: [u8; 32],
    nodes: FallibleVec<MmrStoredNode>,
}

impl MmrEngine {
    pub fn new(stream_id: u64) -> Self {
        let f = MmrFrontier::empty(stream_id);
        Self {
            stream_id,
            leaf_count: 0,
            truncation_horizon: 0,
            peak_count: 0,
            peaks: f.peaks,
            frontier_hash: f.frontier_hash,
            mmr_root: f.mmr_root,
            nodes: FallibleVec::new(),
        }
    }

    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub const fn truncation_horizon(&self) -> u64 {
        self.truncation_horizon
    }

    pub fn stored_node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn frontier(&self) -> MmrFrontier {
        MmrFrontier {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id: self.stream_id,
            leaf_count: self.leaf_count,
            peak_count: self.peak_count,
            peaks: self.peaks,
            frontier_hash: self.frontier_hash,
            mmr_root: self.mmr_root,
        }
    }

    fn lookup_node(&self, height: u8, index: u64) -> Option<[u8; 32]> {
        self.nodes
            .as_slice()
            .iter()
            .rev()
            .find(|n| n.height == height && n.index == index)
            .map(|n| n.hash)
    }

    /// Append one ordered record hash, merging equal-height adjacent peaks and recording framed
    /// proof nodes (`§20.1`).
    pub fn append_leaf(
        &mut self,
        record_hash: &[u8; 32],
        budget: &mut AllocBudget,
    ) -> Result<MmrFrontier, WitnessError> {
        let idx = self.leaf_count;
        let next_count = idx.checked_add(1).ok_or(WitnessError::InvalidMmrProof)?;
        if self.peak_count >= MMR_MAX_PEAKS {
            return Err(WitnessError::InvalidMmrHeight);
        }
        let merges = idx.trailing_ones() as usize;
        self.nodes
            .try_reserve(1 + merges, budget)
            .map_err(|_| WitnessError::OutOfMemory)?;
        let leaf_hash = mmr_hash_leaf(self.stream_id, idx, record_hash);
        self.nodes
            .try_push(
                MmrStoredNode {
                    height: 0,
                    index: idx,
                    hash: leaf_hash,
                },
                budget,
            )
            .map_err(|_| WitnessError::OutOfMemory)?;
        self.peaks[self.peak_count] = MmrPeak {
            height: 0,
            hash: leaf_hash,
        };
        self.peak_count += 1;
        while self.peak_count >= 2
            && self.peaks[self.peak_count - 2].height == self.peaks[self.peak_count - 1].height
        {
            let right = self.peaks[self.peak_count - 1];
            let left = self.peaks[self.peak_count - 2];
            let parent_h = left
                .height
                .checked_add(1)
                .ok_or(WitnessError::InvalidMmrHeight)?;
            let parent_idx = idx >> parent_h;
            let parent_hash = mmr_hash_node(self.stream_id, parent_h, &left.hash, &right.hash);
            self.nodes
                .try_push(
                    MmrStoredNode {
                        height: parent_h,
                        index: parent_idx,
                        hash: parent_hash,
                    },
                    budget,
                )
                .map_err(|_| WitnessError::OutOfMemory)?;
            self.peaks[self.peak_count - 2] = MmrPeak {
                height: parent_h,
                hash: parent_hash,
            };
            self.peak_count -= 1;
        }
        self.leaf_count = next_count;
        let (fhash, root) = mmr_compute_frontier_and_root(
            self.stream_id,
            self.leaf_count,
            &self.peaks[..self.peak_count],
        )?;
        self.frontier_hash = fhash;
        self.mmr_root = root;
        Ok(self.frontier())
    }

    /// Reconstruct the authenticated frontier at any historical head `head_count`
    /// (`truncation_horizon <= head_count <= leaf_count`).
    pub fn frontier_at(&self, head_count: u64) -> Result<MmrFrontier, WitnessError> {
        if head_count < self.truncation_horizon || head_count > self.leaf_count {
            return Err(WitnessError::InvalidMmrProof);
        }
        if head_count == 0 {
            return Ok(MmrFrontier::empty(self.stream_id));
        }
        let mut peaks = [MmrPeak::empty(); MMR_MAX_PEAKS];
        let mut pk_count = 0usize;
        let mut offset = 0u64;
        for bit in (0u8..64u8).rev() {
            let span = 1u64 << bit;
            if (head_count & span) != 0 {
                let hash = self
                    .lookup_node(bit, offset >> bit)
                    .ok_or(WitnessError::TruncatedFrontier)?;
                peaks[pk_count] = MmrPeak { height: bit, hash };
                pk_count += 1;
                offset = offset
                    .checked_add(span)
                    .ok_or(WitnessError::InvalidMmrProof)?;
            }
        }
        let (frontier_hash, mmr_root) =
            mmr_compute_frontier_and_root(self.stream_id, head_count, &peaks[..pk_count])?;
        Ok(MmrFrontier {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id: self.stream_id,
            leaf_count: head_count,
            peak_count: pk_count,
            peaks,
            frontier_hash,
            mmr_root,
        })
    }

    /// Truncate raw leaves and internal proof nodes strictly inside `[0, new_horizon)` while
    /// retaining ONLY the compact covering peaks of `[0, new_horizon)` (<= 64 hashes) and nodes
    /// spanning `>= new_horizon`. Every retained record `>= new_horizon` remains provable against
    /// every old signed head `> leaf_index` (`fos-gmu0o.5`).
    pub fn truncate_prefix(
        &mut self,
        new_horizon: u64,
        budget: &mut AllocBudget,
    ) -> Result<usize, WitnessError> {
        if new_horizon < self.truncation_horizon || new_horizon > self.leaf_count {
            return Err(WitnessError::InvalidMmrProof);
        }
        if new_horizon == self.truncation_horizon {
            return Ok(0);
        }
        // Identify the exact minimal covering peaks of `[0, new_horizon)`.
        let mut keep_peaks = [(0u8, 0u64); MMR_MAX_PEAKS];
        let mut keep_count = 0usize;
        let mut offset = 0u64;
        for bit in (0u8..64u8).rev() {
            let span = 1u64 << bit;
            if (new_horizon & span) != 0 {
                let idx = offset >> bit;
                if self.lookup_node(bit, idx).is_none() {
                    return Err(WitnessError::TruncatedFrontier);
                }
                keep_peaks[keep_count] = (bit, idx);
                keep_count += 1;
                offset = offset
                    .checked_add(span)
                    .ok_or(WitnessError::InvalidMmrProof)?;
            }
        }
        let mut retained: FallibleVec<MmrStoredNode> = FallibleVec::new();
        let mut dropped = 0usize;
        for &node in self.nodes.as_slice() {
            let span = 1u64
                .checked_shl(u32::from(node.height))
                .ok_or(WitnessError::InvalidMmrHeight)?;
            let start = node
                .index
                .checked_mul(span)
                .ok_or(WitnessError::InvalidMmrProof)?;
            let end = start
                .checked_add(span)
                .ok_or(WitnessError::InvalidMmrProof)?;
            let is_covering_peak = keep_peaks[..keep_count]
                .iter()
                .any(|&(h, idx)| h == node.height && idx == node.index);
            if end > new_horizon || is_covering_peak {
                retained
                    .try_push(node, budget)
                    .map_err(|_| WitnessError::OutOfMemory)?;
            } else {
                dropped += 1;
            }
        }
        self.nodes = retained;
        self.truncation_horizon = new_horizon;
        Ok(dropped)
    }

    /// Build a compact inclusion proof for `leaf_index` against any historical or current head
    /// `head_count` (`truncation_horizon <= leaf_index < head_count <= leaf_count`).
    pub fn inclusion_proof_at(
        &self,
        leaf_index: u64,
        head_count: u64,
    ) -> Result<MmrInclusionProof, WitnessError> {
        if leaf_index < self.truncation_horizon
            || leaf_index >= head_count
            || head_count > self.leaf_count
        {
            return Err(WitnessError::InvalidMmrProof);
        }
        let front = self.frontier_at(head_count)?;
        let mut offset = 0u64;
        let mut target_h: Option<u8> = None;
        for pk in front.peaks_slice() {
            let span = 1u64 << pk.height;
            let end = offset
                .checked_add(span)
                .ok_or(WitnessError::InvalidMmrProof)?;
            if leaf_index >= offset && leaf_index < end {
                target_h = Some(pk.height);
                break;
            }
            offset = end;
        }
        let peak_h = target_h.ok_or(WitnessError::InvalidMmrProof)?;
        let mut siblings = [MmrSibling::empty(); MMR_MAX_PEAKS];
        for (step, slot) in siblings.iter_mut().enumerate().take(usize::from(peak_h)) {
            let h = step as u8;
            let node_idx = leaf_index >> h;
            let sib_idx = node_idx ^ 1;
            let is_right = (node_idx & 1) == 0;
            let sib_hash = self
                .lookup_node(h, sib_idx)
                .ok_or(WitnessError::TruncatedFrontier)?;
            *slot = MmrSibling {
                height: h,
                is_right,
                hash: sib_hash,
            };
        }
        Ok(MmrInclusionProof {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id: self.stream_id,
            leaf_index,
            leaf_count: head_count,
            sibling_count: usize::from(peak_h),
            siblings,
            peak_count: front.peak_count,
            peaks: front.peaks,
        })
    }

    /// Build a compact append-only consistency proof from `old_count` to `new_count`
    /// (`truncation_horizon <= old_count <= new_count <= leaf_count`).
    pub fn consistency_proof_between(
        &self,
        old_count: u64,
        new_count: u64,
    ) -> Result<MmrConsistencyProof, WitnessError> {
        if old_count == 0
            || old_count < self.truncation_horizon
            || old_count > new_count
            || new_count > self.leaf_count
        {
            return Err(WitnessError::InvalidMmrProof);
        }
        let old_front = self.frontier_at(old_count)?;
        let mut witness_nodes = [MmrConsistencyNode::empty(); MMR_MAX_CONSISTENCY_NODES];
        let mut wcount = 0usize;
        let mut pos = old_count;
        while pos < new_count {
            let rem = new_count - pos;
            let max_fit_h = 63 - rem.leading_zeros();
            let aligned_h = pos.trailing_zeros();
            let h = max_fit_h.min(aligned_h) as u8;
            let idx = pos >> h;
            let hash = self
                .lookup_node(h, idx)
                .ok_or(WitnessError::TruncatedFrontier)?;
            if wcount >= MMR_MAX_CONSISTENCY_NODES {
                return Err(WitnessError::InvalidMmrProof);
            }
            witness_nodes[wcount] = MmrConsistencyNode {
                height: h,
                index: idx,
                hash,
            };
            wcount += 1;
            pos = pos
                .checked_add(1u64 << h)
                .ok_or(WitnessError::InvalidMmrProof)?;
        }
        Ok(MmrConsistencyProof {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id: self.stream_id,
            old_count,
            new_count,
            old_peak_count: old_front.peak_count,
            old_peaks: old_front.peaks,
            witness_count: wcount,
            witness_nodes,
        })
    }

    /// Roll back any uncommitted suffix strictly above `target_count` in-place (zero allocation,
    /// safe on crash recovery).
    pub fn rollback_in_place(&mut self, target_count: u64) -> Result<MmrFrontier, WitnessError> {
        if target_count < self.truncation_horizon || target_count > self.leaf_count {
            return Err(WitnessError::InvalidMmrProof);
        }
        let target_front = self.frontier_at(target_count)?;
        let mut write_idx = 0usize;
        let total = self.nodes.len();
        for read_idx in 0..total {
            let node = self.nodes.as_slice()[read_idx];
            let span = 1u64
                .checked_shl(u32::from(node.height))
                .ok_or(WitnessError::InvalidMmrHeight)?;
            let end = node
                .index
                .checked_mul(span)
                .and_then(|s| s.checked_add(span))
                .ok_or(WitnessError::InvalidMmrProof)?;
            if end <= target_count {
                if write_idx != read_idx
                    && let Some(slot) = self.nodes.get_mut(write_idx)
                {
                    *slot = node;
                }
                write_idx += 1;
            }
        }
        while self.nodes.len() > write_idx {
            let _ = self.nodes.pop();
        }
        self.leaf_count = target_count;
        self.peak_count = target_front.peak_count;
        self.peaks = target_front.peaks;
        self.frontier_hash = target_front.frontier_hash;
        self.mmr_root = target_front.mmr_root;
        Ok(target_front)
    }

    /// Roll back any uncommitted suffix strictly above `target_count` (used on crash recovery).
    pub fn rollback_to(
        &mut self,
        target_count: u64,
        _budget: &mut AllocBudget,
    ) -> Result<MmrFrontier, WitnessError> {
        self.rollback_in_place(target_count)
    }
}

/// Atomic dual-slot commitment record (`fos-coi0`, `fos-5iim`, `fos-1zpm`, `fos-gmu0o.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitSlot {
    pub slot_gen: u64,
    pub stream_id: u64,
    pub committed_seq: u64,
    pub head_hash: [u8; 32],
    pub leaf_count: u64,
    pub mmr_root: [u8; 32],
    pub frontier_hash: [u8; 32],
    /// `false` for legacy pre-MMR logs opened without an authenticated MMR commitment (`fos-gmu0o.5`).
    pub has_mmr_root: bool,
    pub digest: [u8; 32],
    pub valid_written: bool,
    pub damaged: bool,
}

impl CommitSlot {
    const fn empty() -> Self {
        Self {
            slot_gen: 0,
            stream_id: DEFAULT_WITNESS_STREAM_ID,
            committed_seq: 0,
            head_hash: [0u8; 32],
            leaf_count: 0,
            mmr_root: [0u8; 32],
            frontier_hash: [0u8; 32],
            has_mmr_root: false,
            digest: [0u8; 32],
            valid_written: false,
            damaged: false,
        }
    }

    fn from_frontier(slot_gen: u64, head_hash: [u8; 32], front: &MmrFrontier) -> Self {
        Self {
            slot_gen,
            stream_id: front.stream_id,
            committed_seq: front.leaf_count,
            head_hash,
            leaf_count: front.leaf_count,
            mmr_root: front.mmr_root,
            frontier_hash: front.frontier_hash,
            has_mmr_root: true,
            digest: Self::compute_mmr_digest(
                slot_gen,
                front.stream_id,
                front.leaf_count,
                head_hash,
                front.leaf_count,
                front.mmr_root,
                front.frontier_hash,
            ),
            valid_written: true,
            damaged: false,
        }
    }

    fn compute_legacy_digest(slot_gen: u64, committed_seq: u64, head_hash: [u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 96];
        let mut p = 0usize;
        push_bytes(&mut buf, &mut p, DOMAIN_WITNESS_SLOT);
        push_bytes(&mut buf, &mut p, &slot_gen.to_le_bytes());
        push_bytes(&mut buf, &mut p, &committed_seq.to_le_bytes());
        push_bytes(&mut buf, &mut p, &head_hash);
        blake3_hash(&buf[..p])
    }

    fn compute_mmr_digest(
        slot_gen: u64,
        stream_id: u64,
        committed_seq: u64,
        head_hash: [u8; 32],
        leaf_count: u64,
        mmr_root: [u8; 32],
        frontier_hash: [u8; 32],
    ) -> [u8; 32] {
        let mut buf = [0u8; 192];
        let mut p = 0usize;
        push_bytes(&mut buf, &mut p, DOMAIN_WITNESS_SLOT_V2);
        push_bytes(&mut buf, &mut p, &MMR_SCHEMA_VERSION.to_le_bytes());
        push_bytes(&mut buf, &mut p, &slot_gen.to_le_bytes());
        push_bytes(&mut buf, &mut p, &stream_id.to_le_bytes());
        push_bytes(&mut buf, &mut p, &committed_seq.to_le_bytes());
        push_bytes(&mut buf, &mut p, &head_hash);
        push_bytes(&mut buf, &mut p, &leaf_count.to_le_bytes());
        push_bytes(&mut buf, &mut p, &mmr_root);
        push_bytes(&mut buf, &mut p, &frontier_hash);
        blake3_hash(&buf[..p])
    }

    fn is_intact(&self) -> bool {
        if !self.valid_written || self.damaged {
            return false;
        }
        if self.has_mmr_root {
            self.digest
                == Self::compute_mmr_digest(
                    self.slot_gen,
                    self.stream_id,
                    self.committed_seq,
                    self.head_hash,
                    self.leaf_count,
                    self.mmr_root,
                    self.frontier_hash,
                )
        } else {
            self.digest
                == Self::compute_legacy_digest(self.slot_gen, self.committed_seq, self.head_hash)
        }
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

/// Outcome of a ring-bounded append (`fos-gmu0o.5`: forced overflow records a gap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingAppendOutcome {
    Appended(u64),
    OverflowDropped { total_dropped: u64 },
}

/// Power-loss recovery report (`fos-1zpm`, `fos-5iim`, `fos-gmu0o.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered_seq: u64,
    pub rolled_forward_count: u64,
    pub head_hash: [u8; 32],
    pub has_mmr_root: bool,
    pub mmr_root: [u8; 32],
    pub repaired_torn_slot: bool,
    pub media_fault_recorded: bool,
    pub repaired_slot_gen: u64,
}

/// `STA.01 G1` Witness Authenticated Log Engine (`FOS-INV-14`, `FOS-INV-17`, `FOS-INV-37`).
pub struct WitnessStore {
    stream_id: u64,
    authorized_producer: u64,
    ordinary_capacity: usize,
    reserve_capacity: usize,
    ordinary_used: usize,
    reserve_used: usize,
    next_seq: u64,
    current_segment: u64,
    head_hash: [u8; 32],
    records: FallibleVec<WitnessRecord>,
    /// Versioned BLAKE3 MMR over ordered record hashes (`§20.1`, `fos-gmu0o.5`).
    mmr: MmrEngine,
    /// Last persisted & flushed frontier written to the raw proof stream BEFORE the commitment slot.
    persisted_frontier: Option<MmrFrontier>,
    frontier_flushed_seq: u64,
    /// Dual atomic commitment slots (`slot[0]`, `slot[1]`) alternating per publish!
    commit_slots: [CommitSlot; 2],
    current_flush_group: u64,
    media_fault_count: u64,
    ring_capacity: usize,
    ring_overflow_dropped: u64,
    /// Dual checkpoint areas (`area[0]`, `area[1]`) alternating per rotation (`fos-uh8b`)!
    checkpoints: [CheckpointArea; 2],
    next_ckpt_gen: u64,
    journal: BootJournalAnchor,
    quotas: FallibleVec<RegionQuota>,
}

impl WitnessStore {
    pub fn new(
        authorized_producer: u64,
        ordinary_capacity: usize,
        reserve_capacity: usize,
    ) -> Self {
        Self::new_for_stream(
            DEFAULT_WITNESS_STREAM_ID,
            authorized_producer,
            ordinary_capacity,
            reserve_capacity,
        )
    }

    pub fn new_for_stream(
        stream_id: u64,
        authorized_producer: u64,
        ordinary_capacity: usize,
        reserve_capacity: usize,
    ) -> Self {
        Self {
            stream_id,
            authorized_producer,
            ordinary_capacity,
            reserve_capacity,
            ordinary_used: 0,
            reserve_used: 0,
            next_seq: 1,
            current_segment: 1,
            head_hash: [0u8; 32],
            records: FallibleVec::new(),
            mmr: MmrEngine::new(stream_id),
            persisted_frontier: None,
            frontier_flushed_seq: 0,
            commit_slots: [CommitSlot::empty(), CommitSlot::empty()],
            current_flush_group: 1,
            media_fault_count: 0,
            ring_capacity: usize::MAX,
            ring_overflow_dropped: 0,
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

    pub const fn stream_id(&self) -> u64 {
        self.stream_id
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

    pub fn mmr_frontier(&self) -> MmrFrontier {
        self.mmr.frontier()
    }

    pub fn mmr_frontier_at(&self, seq: u64) -> Result<MmrFrontier, WitnessError> {
        self.mmr.frontier_at(seq)
    }

    pub fn mmr_inclusion_proof_at(
        &self,
        seq: u64,
        head_seq: u64,
    ) -> Result<MmrInclusionProof, WitnessError> {
        if seq == 0 {
            return Err(WitnessError::InvalidSequence);
        }
        self.mmr.inclusion_proof_at(seq - 1, head_seq)
    }

    pub fn mmr_consistency_proof(
        &self,
        old_seq: u64,
        new_seq: u64,
    ) -> Result<MmrConsistencyProof, WitnessError> {
        self.mmr.consistency_proof_between(old_seq, new_seq)
    }

    pub fn record_hash_at(&self, seq: u64) -> Option<[u8; 32]> {
        self.records
            .as_slice()
            .iter()
            .find(|r| r.seq == seq && !r.reclaimed)
            .map(|r| r.record_hash)
    }

    /// Returns the committed MMR root if the highest intact commitment slot carries one; returns
    /// `None` for pre-MMR legacy logs (`fos-gmu0o.5`).
    pub fn committed_mmr_root(&self) -> Option<[u8; 32]> {
        self.highest_intact_slot()
            .filter(|s| s.has_mmr_root)
            .map(|s| s.mmr_root)
    }

    pub fn has_mmr_root(&self) -> bool {
        self.committed_mmr_root().is_some()
    }

    pub const fn media_fault_count(&self) -> u64 {
        self.media_fault_count
    }

    pub const fn ring_overflow_dropped(&self) -> u64 {
        self.ring_overflow_dropped
    }

    pub fn set_ring_capacity(&mut self, cap: usize) -> Result<(), WitnessError> {
        if cap == 0 {
            return Err(WitnessError::InvalidConfig);
        }
        self.ring_capacity = cap;
        Ok(())
    }

    /// Close the current flush group so subsequent flushed records belong to a distinct group.
    pub fn seal_flush_group(&mut self) {
        self.current_flush_group = self.current_flush_group.saturating_add(1);
    }

    /// Inspect the stored records slice (non-reclaimed + reclaimed) for crash-cut verification.
    pub fn records_slice(&self) -> &[WitnessRecord] {
        self.records.as_slice()
    }

    /// Append a record subject to the bounded non-Sync staging ring (`fos-gmu0o.5`).
    /// When the staging ring is full for an unflushed Async/Batched record, drops it without
    /// consuming containment reserve and records a pending overflow count; the next accepted
    /// write or `flush_pending_gap_record` emits a framed `WitnessKind::GapRecord(dropped)`
    /// into the hash chain and MMR using the non-borrowable reserve!
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_ring_bound(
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
    ) -> Result<RingAppendOutcome, WitnessError> {
        if authenticated_caller != claimed_producer || claimed_producer != self.authorized_producer
        {
            return Err(WitnessError::ForgedProducerPrincipal);
        }
        let pending_ring = self
            .records
            .as_slice()
            .iter()
            .filter(|r| !r.reclaimed && !r.flushed && r.durability != DurabilityClass::Sync)
            .count();
        if !flush_now
            && durability != DurabilityClass::Sync
            && !matches!(kind, WitnessKind::Containment | WitnessKind::GapRecord(_))
            && pending_ring >= self.ring_capacity
        {
            self.ring_overflow_dropped = self.ring_overflow_dropped.saturating_add(1);
            return Ok(RingAppendOutcome::OverflowDropped {
                total_dropped: self.ring_overflow_dropped,
            });
        }
        if self.ring_overflow_dropped > 0 {
            let _ = self.flush_pending_gap_record(
                authenticated_caller,
                claimed_producer,
                zone_id,
                region_id,
                flush_now,
                budget,
            )?;
        }
        let seq = self.append_framed(
            authenticated_caller,
            claimed_producer,
            zone_id,
            region_id,
            label_conf,
            durability,
            kind,
            payload,
            flush_now,
            budget,
        )?;
        Ok(RingAppendOutcome::Appended(seq))
    }

    /// Emit a framed `WitnessKind::GapRecord(dropped)` from the non-borrowable containment
    /// reserve whenever prior ring overflows occurred (`fos-gmu0o.5`).
    pub fn flush_pending_gap_record(
        &mut self,
        authenticated_caller: u64,
        claimed_producer: u64,
        zone_id: u64,
        region_id: u64,
        flush_now: bool,
        budget: &mut AllocBudget,
    ) -> Result<Option<u64>, WitnessError> {
        let dropped = self.ring_overflow_dropped;
        if dropped == 0 {
            return Ok(None);
        }
        let seq = self.append_framed(
            authenticated_caller,
            claimed_producer,
            zone_id,
            region_id,
            0,
            DurabilityClass::Sync,
            WitnessKind::GapRecord(dropped),
            b"ring-overflow-gap",
            flush_now,
            budget,
        )?;
        self.ring_overflow_dropped = 0;
        Ok(Some(seq))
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
        if self
            .quotas
            .as_slice()
            .iter()
            .any(|q| q.region_id == region_id)
        {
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
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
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
            flush_group_id: if flush_now {
                self.current_flush_group
            } else {
                0
            },
            sync_acknowledged: false,
            reclaimed: false,
        };
        rec.record_hash = hash_witness_record(&rec);
        self.records
            .try_push(rec, budget)
            .map_err(|_| WitnessError::OutOfMemory)?;
        if let Err(err) = self.mmr.append_leaf(&rec.record_hash, budget) {
            let _ = self.records.pop();
            return Err(err);
        }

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
        if flush_now {
            let (flushed_seq, _) = self.contiguous_flushed_prefix();
            if flushed_seq > self.frontier_flushed_seq {
                let front = self.mmr.frontier_at(flushed_seq)?;
                self.persisted_frontier = Some(front);
                self.frontier_flushed_seq = flushed_seq;
            }
        }
        Ok(seq)
    }

    /// Flush a specific sequence record and advance the proof frontier if contiguous (`fos-coi0`, `fos-1zpm`).
    pub fn flush_record(&mut self, seq: u64) -> Result<(), WitnessError> {
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let pos = self
            .records
            .as_slice()
            .iter()
            .position(|r| r.seq == seq && !r.reclaimed)
            .ok_or(WitnessError::InvalidSequence)?;
        if let Some(rm) = self.records.get_mut(pos) {
            rm.flushed = true;
            if rm.flush_group_id == 0 {
                rm.flush_group_id = self.current_flush_group;
            }
        }
        let (flushed_seq, _) = self.contiguous_flushed_prefix();
        if flushed_seq > self.frontier_flushed_seq {
            let front = self.mmr.frontier_at(flushed_seq)?;
            self.persisted_frontier = Some(front);
            self.frontier_flushed_seq = flushed_seq;
        }
        Ok(())
    }

    /// Explicitly write and flush the MMR frontier + proof nodes for the contiguous flushed prefix
    /// BEFORE publishing the covering commitment slot (`§20.1`, `fos-gmu0o.5`).
    pub fn flush_frontier_prefix(&mut self) -> Result<MmrFrontier, WitnessError> {
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let (flushed_seq, _) = self.contiguous_flushed_prefix();
        if flushed_seq == 0 {
            return Err(WitnessError::PrefixNotStable);
        }
        let front = self.mmr.frontier_at(flushed_seq)?;
        self.persisted_frontier = Some(front);
        self.frontier_flushed_seq = flushed_seq;
        Ok(front)
    }

    /// Fault injection (`fos-gmu0o.5`): rewind persisted frontier flush mark to prove
    /// `publish_commit_slot` refuses to commit before the frontier is durable!
    pub fn inject_unflushed_frontier(&mut self, flushed_seq: u64) {
        self.frontier_flushed_seq = flushed_seq;
    }

    /// Fault injection (`fos-gmu0o.5`): corrupt the persisted frontier's root so recovery
    /// recomputation must detect and reject it!
    pub fn inject_corrupt_persisted_frontier(&mut self) -> Result<(), WitnessError> {
        let pf = self
            .persisted_frontier
            .as_mut()
            .ok_or(WitnessError::PrefixNotStable)?;
        pf.mmr_root[0] ^= 0xFF;
        Ok(())
    }

    /// Fault injection (`fos-gmu0o.5`): drop one peak from the persisted frontier so recovery
    /// recomputation must detect and reject the truncated frontier!
    pub fn inject_truncated_persisted_frontier(&mut self) -> Result<(), WitnessError> {
        let pf = self
            .persisted_frontier
            .as_mut()
            .ok_or(WitnessError::PrefixNotStable)?;
        if pf.peak_count == 0 {
            return Err(WitnessError::InvalidConfig);
        }
        pf.peak_count -= 1;
        Ok(())
    }

    /// Reclaim/truncate MMR nodes strictly below the contiguous reclaimed record prefix while
    /// retaining compact prefix peaks so retained records still verify against old signed heads!
    pub fn truncate_reclaimed_mmr_prefix(
        &mut self,
        budget: &mut AllocBudget,
    ) -> Result<(u64, usize), WitnessError> {
        let mut horizon = 0u64;
        for r in self.records.as_slice() {
            if r.reclaimed && r.seq == horizon.saturating_add(1) {
                horizon = r.seq;
            } else {
                break;
            }
        }
        let dropped = self.mmr.truncate_prefix(horizon, budget)?;
        Ok((horizon, dropped))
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

    /// Publication and crash recovery must agree on the same group boundary.
    /// A retry must not join two separately sealed groups after a refusal.
    fn check_successor_group(&self, committed: u64, flushed: u64) -> Result<(), WitnessError> {
        let mut group = None;
        let mut end = committed;
        for record in self.records.as_slice() {
            if record.seq <= committed || record.seq > flushed {
                continue;
            }
            if record.seq != end.saturating_add(1)
                || record.flush_group_id == 0
                || group.is_some_and(|id| id != record.flush_group_id)
            {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            group = Some(record.flush_group_id);
            end = record.seq;
        }
        if end != flushed {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        Ok(())
    }

    /// A repair writes S + 2 into the peer of S. Both generations then have
    /// the same parity. Only their physical positions identify the safe target.
    fn next_commit_slot(&self, flushed_seq: u64) -> Result<(usize, u64), WitnessError> {
        let mut target = 0;
        let mut generation = None;
        let mut committed = 0;
        for (index, slot) in self.commit_slots.iter().enumerate() {
            if !slot.valid_written {
                continue;
            }
            if !slot.is_intact() || Some(slot.slot_gen) == generation {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            if Some(slot.slot_gen) > generation {
                generation = Some(slot.slot_gen);
                committed = slot.committed_seq;
                target = 1 - index;
            }
        }
        self.check_successor_group(committed, flushed_seq)?;
        // A damaged payload can leave both the recorded hashes and the MMR
        // intact. Check the bytes before either slot or the journal moves.
        self.verified_prefix(flushed_seq)?;
        let next = generation
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(WitnessError::IntegrityRepairRequired)?;
        Ok((target, next))
    }

    /// Select the physical destination and exact slot for a storage barrier.
    /// This leaves the readable prefix and Sync coverage unchanged.
    pub fn prepare_commit_slot(&self) -> Result<(usize, CommitSlot), WitnessError> {
        let (flushed_seq, flushed_hash) = self.contiguous_flushed_prefix();
        if flushed_seq == 0 {
            return Err(WitnessError::PrefixNotStable);
        }
        if self.frontier_flushed_seq < flushed_seq {
            return Err(WitnessError::FrontierNotFlushed);
        }
        let persisted = self
            .persisted_frontier
            .ok_or(WitnessError::FrontierNotFlushed)?;
        let expected_front = self.mmr.frontier_at(flushed_seq)?;
        if persisted.leaf_count != flushed_seq || persisted != expected_front {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let (idx, slot_gen) = self.next_commit_slot(flushed_seq)?;
        Ok((
            idx,
            CommitSlot::from_frontier(slot_gen, flushed_hash, &expected_front),
        ))
    }

    /// Publish the verified contiguous prefix and optionally advance the warm journal.
    pub fn publish_commit_slot(&mut self, update_warm_journal: bool) -> Result<u64, WitnessError> {
        let (idx, slot) = self.prepare_commit_slot()?;
        // The first publication needs a surviving predecessor too. Write it
        // before the first commitment, never as a guess during recovery.
        if slot.slot_gen == 1 && !self.commit_slots[1 - idx].valid_written {
            self.commit_slots[1 - idx] =
                CommitSlot::from_frontier(0, [0; 32], &MmrFrontier::empty(self.stream_id));
        }
        self.commit_slots[idx] = slot;
        self.current_flush_group = self.current_flush_group.saturating_add(1);
        if update_warm_journal {
            self.journal.warm_seq = slot.committed_seq;
            self.journal.warm_head_hash = slot.head_hash;
        }
        Ok(slot.committed_seq)
    }

    /// Publish a pre-MMR legacy commitment slot (`has_mmr_root = false`) to exercise legacy log
    /// opening compatibility (`fos-gmu0o.5`: old logs still open and report no MMR root).
    pub fn publish_legacy_commit_slot(
        &mut self,
        update_warm_journal: bool,
    ) -> Result<u64, WitnessError> {
        let (flushed_seq, flushed_hash) = self.contiguous_flushed_prefix();
        if flushed_seq == 0 {
            return Err(WitnessError::PrefixNotStable);
        }
        let (idx, slot_gen) = self.next_commit_slot(flushed_seq)?;
        // Legacy import is one-way. Clearing the proof here after an
        // upgrade would invalidate every outstanding Sync acknowledgement.
        if self.has_mmr_root() {
            return Err(WitnessError::InvalidConfig);
        }
        self.persisted_frontier = None;
        self.frontier_flushed_seq = 0;
        self.commit_slots[idx] = CommitSlot {
            slot_gen,
            stream_id: self.stream_id,
            committed_seq: flushed_seq,
            head_hash: flushed_hash,
            leaf_count: 0,
            mmr_root: [0u8; 32],
            frontier_hash: [0u8; 32],
            has_mmr_root: false,
            digest: CommitSlot::compute_legacy_digest(slot_gen, flushed_seq, flushed_hash),
            valid_written: true,
            damaged: false,
        };
        self.current_flush_group = self.current_flush_group.saturating_add(1);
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
        let is_containment = matches!(
            rec.kind,
            WitnessKind::Containment | WitnessKind::GapRecord(_)
        );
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

    /// Check the stored commitment against the recovered records and proof
    /// nodes. A reclaimed record still carries its hash. Only the initial
    /// commitment can cover the empty stream.
    fn verified_frontier(&self, slot: CommitSlot) -> Result<Option<MmrFrontier>, WitnessError> {
        let head = if slot.committed_seq == 0 {
            if slot.slot_gen != 0 || !slot.has_mmr_root {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            [0; 32]
        } else {
            self.records
                .as_slice()
                .iter()
                .find(|r| r.seq == slot.committed_seq)
                .ok_or(WitnessError::IntegrityRepairRequired)?
                .record_hash
        };
        if head != slot.head_hash || (slot.committed_seq != 0 && slot.slot_gen == 0) {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        if !slot.has_mmr_root {
            return Ok(None);
        }
        let committed = self
            .mmr
            .frontier_at(slot.committed_seq)
            .map_err(|_| WitnessError::IntegrityRepairRequired)?;
        if slot.stream_id != self.stream_id
            || slot.leaf_count != slot.committed_seq
            || slot.mmr_root != committed.mmr_root
            || slot.frontier_hash != committed.frontier_hash
        {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        Ok(Some(committed))
    }

    /// A provisional frontier may be ahead of the commitment. Verify both
    /// prefixes independently, including after reopening a legacy stream.
    fn verified_slot(&self) -> Result<Option<CommitSlot>, WitnessError> {
        if self.has_damaged_commit_slot() {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let Some(slot) = self.highest_intact_slot() else {
            return Ok(None);
        };
        if self.contiguous_flushed_prefix().0 < slot.committed_seq {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let Some(committed) = self.verified_frontier(slot)? else {
            return Ok(Some(slot));
        };
        if self.frontier_flushed_seq < slot.committed_seq {
            return Err(WitnessError::FrontierNotFlushed);
        }
        let persisted = self
            .persisted_frontier
            .ok_or(WitnessError::FrontierNotFlushed)?;
        let expected = if persisted.leaf_count == slot.committed_seq {
            committed
        } else {
            self.mmr.frontier_at(persisted.leaf_count)?
        };
        if persisted.leaf_count != self.frontier_flushed_seq || persisted != expected {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        Ok(Some(slot))
    }

    fn sync_prefix(&self) -> Result<u64, WitnessError> {
        Ok(self
            .verified_slot()?
            .filter(|slot| slot.has_mmr_root)
            .map_or(0, |slot| slot.committed_seq))
    }

    fn verified_prefix(&self, cut: u64) -> Result<&[WitnessRecord], WitnessError> {
        let count = usize::try_from(cut).map_err(|_| WitnessError::IntegrityRepairRequired)?;
        let prefix = self
            .records
            .as_slice()
            .get(..count)
            .ok_or(WitnessError::IntegrityRepairRequired)?;
        Self::verify_records(prefix)?;
        Ok(prefix)
    }

    /// Validate the entire published prefix before exposing any of it. Even
    /// a reader with low clearance depends on the links through hidden rows.
    fn verified_snapshot(&self) -> Result<(Option<CommitSlot>, &[WitnessRecord]), WitnessError> {
        let slot = self.verified_slot()?;
        let records = self.verified_prefix(slot.map_or(0, |s| s.committed_seq))?;
        Ok((slot, records))
    }

    /// Projection and reclamation require the proof after legacy import.
    fn committed_records(&self) -> Result<&[WitnessRecord], WitnessError> {
        let (slot, records) = self.verified_snapshot()?;
        if slot.is_some_and(|s| !s.has_mmr_root) {
            return Err(WitnessError::PrefixNotStable);
        }
        Ok(records)
    }

    /// A genesis-based projector needs the bytes of every covered record.
    pub(crate) fn projection_prefix(&self) -> Result<&[WitnessRecord], WitnessError> {
        let prefix = self.committed_records()?;
        if prefix.iter().any(|record| record.reclaimed) {
            return Err(WitnessError::PrefixNotStable);
        }
        Ok(prefix)
    }

    /// `fos-coi0` (`FOS-INV-37`): Acknowledge a `Sync` append ONLY if EVERY lower sequence `1..=seq`
    /// is flushed AND the highest intact published commitment slot covers `>= seq`!
    pub fn acknowledge_sync(&mut self, seq: u64) -> Result<(), WitnessError> {
        if seq == 0 {
            return Err(WitnessError::InvalidSequence);
        }
        if self.sync_prefix()? < seq {
            return Err(WitnessError::PrefixNotStable);
        }
        // The slot and proof nodes can still agree after a record was
        // damaged. Never acknowledge a successor of a broken chain.
        self.verify_chain()?;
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

    /// Fault injection (`§20.1` torn peer slot): Damage the alternate peer commitment slot
    /// WITHOUT dropping the surviving flushed tail group, simulating a mid-write power loss on
    /// the peer slot while its covering group + frontier are already durable!
    pub fn inject_torn_peer_slot_preserving_group(
        &mut self,
        slot_idx: usize,
    ) -> Result<(), WitnessError> {
        if slot_idx >= 2 {
            return Err(WitnessError::InvalidConfig);
        }
        self.commit_slots[slot_idx].damaged = true;
        self.commit_slots[slot_idx].valid_written = true;
        Ok(())
    }

    /// Fault injection (`fos-5iim`): Damage the alternate peer commitment slot while dropping its
    /// possible successor group (`> intact_slot.committed_seq`) to simulate a torn/dishonest tail!
    pub fn inject_damage_peer_slot_and_lose_tail(
        &mut self,
        slot_idx: usize,
    ) -> Result<(), WitnessError> {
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
        Self::verify_records(self.records.as_slice())
    }

    fn verify_records(records: &[WitnessRecord]) -> Result<u64, WitnessError> {
        let mut expected_prev = [0u8; 32];
        let mut last_seq = 0u64;
        for r in records {
            if last_seq.checked_add(1) != Some(r.seq) {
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

    /// `fos-1zpm` + `fos-5iim` + Plan `§20.1` (`FOS-INV-17`): Recover after power loss!
    /// - If both slots are damaged, refuses with `IntegrityRepairRequired`.
    /// - If one peer commitment slot is damaged (`§20.1` recovery table):
    ///   - When EXACTLY ONE complete, publication-eligible flushed group with matching flushed
    ///     frontier follows the intact slot `S`, repairs the damaged slot by rebuilding its
    ///     commitment, recording the media fault, and writing generation `S + 2`.
    ///   - With zero groups (`fos-5iim`, possible lost successor), multiple ambiguous groups,
    ///     or missing/corrupt frontier, refuses with `IntegrityRepairRequired` (NEVER falls back
    ///     silently to an older slot).
    /// - Discards unflushed volatile tail above the contiguous flushed prefix, verifies the full
    ///   BLAKE3 hash chain and recomputes the MMR from scratch before trusting any frontier, and
    ///   rolls forward any unique eligible flushed tail above the latest intact slot exactly once.
    pub fn recover_after_power_loss(&mut self) -> Result<RecoveryReport, WitnessError> {
        // 1. Inspect dual commitment slots per Plan §20.1 recovery table.
        let mut damaged_count = 0usize;
        let mut damaged_idx = 0usize;
        for (idx, s) in self.commit_slots.iter().enumerate() {
            if s.valid_written && !s.is_intact() {
                damaged_count += 1;
                damaged_idx = idx;
            }
        }
        if damaged_count >= 2 {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let best_slot = self.highest_intact_slot();
        let committed_seq = best_slot.map_or(0, |s| s.committed_seq);
        let (flushed_seq, flushed_hash) = self.contiguous_flushed_prefix();
        if flushed_seq < committed_seq {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        if damaged_count == 0
            && flushed_seq == committed_seq
            && best_slot.is_some_and(|s| s.has_mmr_root)
            && (self.persisted_frontier.is_none() || self.frontier_flushed_seq < committed_seq)
        {
            return Err(WitnessError::FrontierNotFlushed);
        }
        if damaged_count == 1 {
            // Plan §20.1: repair ONLY when an intact peer slot S exists AND exactly one complete,
            // publication-eligible flushed group with flushed frontier strictly follows it!
            let Some(_) = best_slot else {
                return Err(WitnessError::IntegrityRepairRequired);
            };
            if flushed_seq <= committed_seq {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            let Some(pf) = self.persisted_frontier else {
                return Err(WitnessError::IntegrityRepairRequired);
            };
            if pf.leaf_count != flushed_seq || self.frontier_flushed_seq < flushed_seq {
                return Err(WitnessError::IntegrityRepairRequired);
            }
        }
        self.check_successor_group(committed_seq, flushed_seq)?;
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
        let _ = self
            .mmr
            .rollback_in_place(flushed_seq)
            .map_err(|_| WitnessError::IntegrityRepairRequired)?;
        // 3. Verify cryptographic chain integrity across all surviving flushed records (`fos-dy9e`)!
        let _ = self.verify_chain()?;
        // 4. Recompute count, frontier, and MMR root from scratch over surviving record hashes
        //    (stack-only, zero allocation) BEFORE trusting any recovered frontier (`fos-gmu0o.5`)!
        let base_horizon = self.mmr.truncation_horizon();
        let base_front = self
            .mmr
            .frontier_at(base_horizon)
            .map_err(|_| WitnessError::IntegrityRepairRequired)?;
        let mut rec_peaks = base_front.peaks;
        let mut rec_pk_count = base_front.peak_count;
        let mut rec_count = base_horizon;
        for r in self.records.as_slice() {
            if r.seq <= base_horizon {
                continue;
            }
            if r.seq != rec_count.saturating_add(1) {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            let leaf_hash = mmr_hash_leaf(self.stream_id, rec_count, &r.record_hash);
            if rec_pk_count >= MMR_MAX_PEAKS {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            rec_peaks[rec_pk_count] = MmrPeak {
                height: 0,
                hash: leaf_hash,
            };
            rec_pk_count += 1;
            while rec_pk_count >= 2
                && rec_peaks[rec_pk_count - 2].height == rec_peaks[rec_pk_count - 1].height
            {
                let right = rec_peaks[rec_pk_count - 1];
                let left = rec_peaks[rec_pk_count - 2];
                let parent_h = left
                    .height
                    .checked_add(1)
                    .ok_or(WitnessError::IntegrityRepairRequired)?;
                rec_peaks[rec_pk_count - 2] = MmrPeak {
                    height: parent_h,
                    hash: mmr_hash_node(self.stream_id, parent_h, &left.hash, &right.hash),
                };
                rec_pk_count -= 1;
            }
            rec_count = r.seq;
        }
        if rec_count != flushed_seq {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let (recomputed_fhash, recomputed_root) =
            mmr_compute_frontier_and_root(self.stream_id, rec_count, &rec_peaks[..rec_pk_count])
                .map_err(|_| WitnessError::IntegrityRepairRequired)?;
        let engine_front = self.mmr.frontier();
        if engine_front.leaf_count != rec_count
            || engine_front.frontier_hash != recomputed_fhash
            || engine_front.mmr_root != recomputed_root
        {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        if let Some(pf) = self.persisted_frontier {
            if pf.schema_version != MMR_SCHEMA_VERSION
                || pf.stream_id != self.stream_id
                || pf.leaf_count < committed_seq
                || pf.leaf_count > flushed_seq
            {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            let (re_fhash, re_root) =
                mmr_compute_frontier_and_root(self.stream_id, pf.leaf_count, pf.peaks_slice())
                    .map_err(|_| WitnessError::IntegrityRepairRequired)?;
            if re_fhash != pf.frontier_hash || re_root != pf.mmr_root {
                return Err(WitnessError::IntegrityRepairRequired);
            }
            let expected_pf = self
                .mmr
                .frontier_at(pf.leaf_count)
                .map_err(|_| WitnessError::IntegrityRepairRequired)?;
            if pf != expected_pf {
                return Err(WitnessError::IntegrityRepairRequired);
            }
        }
        // 5. Verify the surviving chain AND recomputed MMR match the latest intact commitment slot!
        let mut slot_has_mmr = false;
        let mut recovered_mmr_root = [0u8; 32];
        if let Some(slot) = best_slot
            && let Some(front) = self.verified_frontier(slot)?
        {
            slot_has_mmr = true;
            recovered_mmr_root = front.mmr_root;
        }
        let rolled_forward = flushed_seq.saturating_sub(committed_seq);
        let mut repaired_torn_slot = false;
        let mut media_fault_recorded = false;
        let mut repaired_slot_gen = 0u64;
        if damaged_count == 1 {
            let good = best_slot.ok_or(WitnessError::IntegrityRepairRequired)?;
            let new_gen = good
                .slot_gen
                .checked_add(2)
                .ok_or(WitnessError::IntegrityRepairRequired)?;
            self.media_fault_count = self.media_fault_count.saturating_add(1);
            self.commit_slots[damaged_idx] =
                CommitSlot::from_frontier(new_gen, flushed_hash, &engine_front);
            self.current_flush_group = self.current_flush_group.saturating_add(1);
            self.journal.warm_seq = flushed_seq;
            self.journal.warm_head_hash = flushed_hash;
            slot_has_mmr = true;
            recovered_mmr_root = recomputed_root;
            repaired_torn_slot = true;
            media_fault_recorded = true;
            repaired_slot_gen = new_gen;
        } else if rolled_forward > 0 {
            let front = self.flush_frontier_prefix()?;
            let _ = self.publish_commit_slot(true)?;
            slot_has_mmr = true;
            recovered_mmr_root = front.mmr_root;
        }
        self.head_hash = flushed_hash;
        self.next_seq = flushed_seq + 1;
        Ok(RecoveryReport {
            recovered_seq: flushed_seq,
            rolled_forward_count: rolled_forward,
            head_hash: flushed_hash,
            has_mmr_root: slot_has_mmr,
            mmr_root: recovered_mmr_root,
            repaired_torn_slot,
            media_fault_recorded,
            repaired_slot_gen,
        })
    }

    fn checkpoint_for(&self, committed: &[WitnessRecord]) -> Result<CheckpointArea, WitnessError> {
        let Some(checkpoint) = self
            .checkpoints
            .iter()
            .filter(|c| c.complete)
            .max_by_key(|c| c.generation)
        else {
            return Ok(CheckpointArea::empty());
        };
        let head = committed
            .iter()
            .find(|r| r.seq == checkpoint.covered_seq)
            .ok_or(WitnessError::IntegrityRepairRequired)?;
        if head.record_hash != checkpoint.head_hash
            || checkpoint.unresolved_count > CHECKPOINT_INTENT_CAP
        {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        Ok(*checkpoint)
    }

    fn unresolved_at(
        checkpoint: &CheckpointArea,
        prefix: &[WitnessRecord],
    ) -> Result<([u64; CHECKPOINT_INTENT_CAP], usize), WitnessError> {
        // Only the checkpoint can speak for reclaimed records. An older
        // cut could lose the only remaining copy of an unsettled operation.
        let start =
            usize::try_from(checkpoint.covered_seq).map_err(|_| WitnessError::InvalidSequence)?;
        let tail = prefix.get(start..).ok_or(WitnessError::InvalidSequence)?;
        if tail.iter().any(|r| r.reclaimed) {
            return Err(WitnessError::IntegrityRepairRequired);
        }
        let mut out = [0u64; CHECKPOINT_INTENT_CAP];
        let mut count = 0usize;
        // Bound the outstanding list at the requested cut. A receipt in
        // the same batch can settle an intent before it needs a slot.
        let mut retain = |id, later: &[WitnessRecord]| -> Result<(), WitnessError> {
            if !out[..count].contains(&id)
                && !later
                    .iter()
                    .any(|r| r.kind == WitnessKind::EffectReceipt(id))
            {
                *out.get_mut(count)
                    .ok_or(WitnessError::CheckpointCapacityExceeded)? = id;
                count += 1;
            }
            Ok(())
        };
        for &id in &checkpoint.unresolved_intents[..checkpoint.unresolved_count] {
            retain(id, tail)?;
        }
        for (i, r) in tail.iter().enumerate() {
            if let WitnessKind::EffectIntent(id) = r.kind {
                retain(id, &tail[i + 1..])?;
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
        let committed = self.committed_records()?;
        let checkpoint = self.checkpoint_for(committed)?;
        let cut = usize::try_from(cover_seq).map_err(|_| WitnessError::PrefixNotStable)?;
        let prefix = committed.get(..cut).ok_or(WitnessError::PrefixNotStable)?;
        let head = prefix
            .last()
            .ok_or(WitnessError::PrefixNotStable)?
            .record_hash;
        let (unresolved, cnt) = Self::unresolved_at(&checkpoint, prefix)?;
        let ckpt_gen = self.next_ckpt_gen;
        let next = ckpt_gen
            .checked_add(1)
            .ok_or(WitnessError::IntegrityRepairRequired)?;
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
            self.next_ckpt_gen = next;
        }
        Ok(cnt)
    }

    /// Recover every unresolved intent at the verified commitment. A
    /// flushed receipt above that cut cannot release an operation yet.
    pub fn recover_unresolved_intents(
        &self,
    ) -> Result<([u64; CHECKPOINT_INTENT_CAP], usize), WitnessError> {
        let committed = self.committed_records()?;
        Self::unresolved_at(&self.checkpoint_for(committed)?, committed)
    }

    /// Reclaim only a fully checkpointed segment. Validate all records and
    /// intent pins before releasing any quota.
    pub fn reclaim_segment(&mut self, segment_id: u64) -> Result<usize, WitnessError> {
        let committed = self.committed_records()?;
        let committed_seq = committed.last().map_or(0, |r| r.seq);
        let checkpoint = self.checkpoint_for(committed)?;
        for r in self.records.as_slice() {
            if !r.reclaimed && r.segment_id == segment_id {
                if !r.flushed || r.seq > committed_seq {
                    return Err(WitnessError::PrefixNotStable);
                }
                if let WitnessKind::EffectIntent(iid) = r.kind {
                    let resolved = committed
                        .iter()
                        .any(|o| o.seq > r.seq && o.kind == WitnessKind::EffectReceipt(iid));
                    if !resolved {
                        let captured = checkpoint.covered_seq >= r.seq
                            && checkpoint.unresolved_intents[..checkpoint.unresolved_count]
                                .contains(&iid);
                        if !captured {
                            return Err(WitnessError::UnresolvedIntentPinned { intent_id: iid });
                        }
                    }
                }
                if r.seq > checkpoint.covered_seq {
                    return Err(WitnessError::PrefixNotStable);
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

    /// Return published records within the reader's clearance. Legacy streams
    /// remain readable after verifying the chain through their sealed head.
    pub fn read_filtered(
        &self,
        reader_clearance_conf: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<FilteredRecordView>, WitnessError> {
        let (_, records) = self.verified_snapshot()?;
        let mut out = FallibleVec::new();
        for r in records {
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

    /// Check the warm journal against the same verified prefix as a reader.
    pub fn verify_warm_journal_anchor(&self) -> Result<(), WitnessError> {
        let (slot, _) = self.verified_snapshot()?;
        let best_slot = slot.ok_or(WitnessError::BootJournalMismatch)?;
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
        let covered = self.sync_prefix()?;
        for r in self.records.as_slice() {
            if r.sync_acknowledged && (!r.flushed || r.seq > covered) {
                return Err(WitnessError::InvariantViolation(
                    "acknowledged Sync exceeds flushed/committed frontier (FOS-INV-37)",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn mmr_append_leaf_is_atomic_on_oom_during_merge() {
        let mut budget = AllocBudget::unlimited();
        let mut mmr = MmrEngine::new(1);
        for i in 0..7u8 {
            mmr.append_leaf(&[i; 32], &mut budget).unwrap();
        }
        mmr.truncate_prefix(6, &mut budget).unwrap();
        let before = mmr.frontier();
        let mut fail_first = AllocBudget::fail_on(1);
        assert_eq!(
            mmr.append_leaf(&[7u8; 32], &mut fail_first),
            Err(WitnessError::OutOfMemory)
        );
        assert_eq!(mmr.frontier(), before);
        // Subsequent append with funding must succeed cleanly without peak corruption.
        let after = mmr.append_leaf(&[7u8; 32], &mut budget).unwrap();
        assert_eq!(after.leaf_count, 8);
    }
}
