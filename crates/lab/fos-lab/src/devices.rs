//! `LAB.03` G1 (`fos-mmz`, `fos-uwx`, plan §29.2, §11.11, `FOS-INV-16`, `FOS-INV-31`):
//! Deterministic simulated block device and simulated network link with fault plans,
//! independent durable-prefix storage recovery oracle, and exact replay verification.
//!
//! All observations emitted here are strictly `Simulated` (Doctrine C4 & C5).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Deterministic 64-bit FNV-1a checksum used for journaled block integrity and trace digests.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Deterministic xorshift64* PRNG for seeded fault replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedRng(u64);

impl SeedRng {
    pub const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    OutOfBoundsLba(usize),
    InvalidBlockSize { expected: usize, got: usize },
    DeviceDisappeared,
    CorruptedBlockChecksum { lba: usize },
    CompletionDropped,
    LinkDown,
    BadPacketChecksum { seq: u64 },
}

/// Fault plan applied by `SimulatedBlockDevice` (§29.2, `fos-mmz`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockFaultPlan {
    /// Tear the last unflushed write at `split_offset` bytes on crash and drop its completion.
    pub tear_last_unflushed_at: Option<usize>,
    /// Reorder staged unflushed writes prior to a crash or flush barrier.
    pub reorder_unflushed_writes: bool,
    /// Drop the flush completion notification (caller must treat flush outcome as uncertain!).
    pub drop_next_flush_completion: bool,
    /// Inject a single-bit flip at `(lba, byte_offset, xor_mask)` on raw disk media.
    pub bit_flip: Option<(usize, usize, u8)>,
    /// Simulate abrupt device disappearance (subsequent I/O fails closed).
    pub disappear_after_writes: Option<usize>,
}

/// One framed, checksummed block record written through the WAL/atomic-prefix layer.
/// Layout: `[magic: 4B][epoch: 8B][seq: 8B][crc64: 8B][payload: block_size - 28 B]`.
const FRAME_HEADER_LEN: usize = 28;
const FRAME_MAGIC: [u8; 4] = *b"FOSB";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWrite {
    pub seq: u64,
    pub epoch: u64,
    pub lba: usize,
    pub framed_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedBlock<'a> {
    pub epoch: u64,
    pub seq: u64,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushOutcome {
    Committed { epoch: u64 },
    CompletionLost { epoch_attempted: u64 },
}

/// Deterministic simulated block device with volatile write-back cache, barrier flushes,
/// and crash/tear/reorder/bit-flip fault injection (`fos-mmz`, §29.2).
#[derive(Clone, Debug)]
pub struct SimulatedBlockDevice {
    block_size: usize,
    sector_count: usize,
    /// Authoritative raw disk media (may hold torn or bit-flipped bytes after a fault).
    media: Vec<Vec<u8>>,
    /// Snapshot of writes that actually reached media at a flush barrier.
    last_flushed_media: Vec<Vec<u8>>,
    /// Volatile write-back queue of unflushed writes.
    staged: Vec<PendingWrite>,
    next_seq: u64,
    next_epoch: u64,
    committed_epoch: u64,
    committed_epochs: BTreeSet<u64>,
    total_writes: usize,
    disappeared: bool,
    pub fault_plan: BlockFaultPlan,
    /// Sequence numbers of staged writes whose completion was dropped on power loss.
    pub dropped_completions: Vec<u64>,
    /// Attempted flush epochs whose completion notification was lost.
    pub dropped_flush_epochs: Vec<u64>,
    pub trace: Vec<String>,
}

impl SimulatedBlockDevice {
    pub fn new(sector_count: usize, block_size: usize, fault_plan: BlockFaultPlan) -> Self {
        assert!(block_size >= 64, "block_size must be at least 64 bytes");
        let empty = vec![0u8; block_size];
        Self {
            block_size,
            sector_count,
            media: vec![empty.clone(); sector_count],
            last_flushed_media: vec![empty; sector_count],
            staged: Vec::new(),
            next_seq: 1,
            next_epoch: 1,
            committed_epoch: 0,
            committed_epochs: BTreeSet::new(),
            total_writes: 0,
            disappeared: false,
            fault_plan,
            dropped_completions: Vec::new(),
            dropped_flush_epochs: Vec::new(),
            trace: Vec::new(),
        }
    }

    pub fn payload_capacity(&self) -> usize {
        self.block_size - FRAME_HEADER_LEN
    }

    pub fn committed_epoch(&self) -> u64 {
        self.committed_epoch
    }

    /// Verify and decode a raw sector directly from disk media (`fos-mmz`).
    /// Returns `Err(DeviceError::CorruptedBlockChecksum { lba })` if the raw sector on media
    /// was torn or bit-flipped (distinct from an unwritten all-zero sector, which returns `Ok(None)`).
    pub fn raw_read_verified(&self, lba: usize) -> Result<Option<DecodedBlock<'_>>, DeviceError> {
        let raw = self.raw_sector(lba)?;
        if raw.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        Self::decode_frame(raw)
            .map(|(epoch, seq, payload)| {
                Some(DecodedBlock {
                    epoch,
                    seq,
                    payload,
                })
            })
            .ok_or(DeviceError::CorruptedBlockChecksum { lba })
    }

    fn encode_frame(&self, epoch: u64, seq: u64, payload: &[u8]) -> Result<Vec<u8>, DeviceError> {
        let cap = self.payload_capacity();
        if payload.len() != cap {
            return Err(DeviceError::InvalidBlockSize {
                expected: cap,
                got: payload.len(),
            });
        }
        let mut buf = Vec::with_capacity(self.block_size);
        buf.extend_from_slice(&FRAME_MAGIC);
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&seq.to_le_bytes());
        let mut crc_input = Vec::with_capacity(16 + cap);
        crc_input.extend_from_slice(&epoch.to_le_bytes());
        crc_input.extend_from_slice(&seq.to_le_bytes());
        crc_input.extend_from_slice(payload);
        let crc = fnv1a64(&crc_input);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(payload);
        Ok(buf)
    }

    fn decode_frame(raw: &[u8]) -> Option<(u64, u64, &[u8])> {
        if raw.len() < FRAME_HEADER_LEN || raw[..4] != FRAME_MAGIC {
            return None;
        }
        let epoch = u64::from_le_bytes(raw[4..12].try_into().ok()?);
        let seq = u64::from_le_bytes(raw[12..20].try_into().ok()?);
        let stored_crc = u64::from_le_bytes(raw[20..28].try_into().ok()?);
        let payload = &raw[FRAME_HEADER_LEN..];
        let mut crc_input = Vec::with_capacity(16 + payload.len());
        crc_input.extend_from_slice(&epoch.to_le_bytes());
        crc_input.extend_from_slice(&seq.to_le_bytes());
        crc_input.extend_from_slice(payload);
        if fnv1a64(&crc_input) != stored_crc {
            return None;
        }
        Some((epoch, seq, payload))
    }

    pub fn raw_sector(&self, lba: usize) -> Result<&[u8], DeviceError> {
        if self.disappeared {
            return Err(DeviceError::DeviceDisappeared);
        }
        self.media
            .get(lba)
            .map(Vec::as_slice)
            .ok_or(DeviceError::OutOfBoundsLba(lba))
    }

    /// Stage a write into the volatile device write-back cache (not yet durable!).
    pub fn write_block(&mut self, lba: usize, payload: &[u8]) -> Result<u64, DeviceError> {
        if self.disappeared {
            return Err(DeviceError::DeviceDisappeared);
        }
        if lba >= self.sector_count {
            return Err(DeviceError::OutOfBoundsLba(lba));
        }
        if let Some(limit) = self.fault_plan.disappear_after_writes
            && self.total_writes >= limit
        {
            self.disappeared = true;
            self.trace.push("device_disappeared".to_string());
            return Err(DeviceError::DeviceDisappeared);
        }
        let seq = self.next_seq;
        let next_epoch = self.next_epoch;
        let framed = self.encode_frame(next_epoch, seq, payload)?;
        self.next_seq += 1;
        self.staged.push(PendingWrite {
            seq,
            epoch: next_epoch,
            lba,
            framed_bytes: framed,
        });
        self.total_writes += 1;
        self.trace
            .push(format!("stage seq={seq} epoch={next_epoch} lba={lba}"));
        Ok(seq)
    }

    /// An honest barrier persists every staged write before replying.
    pub fn flush(&mut self) -> Result<FlushOutcome, DeviceError> {
        self.flush_losing_writes_to(&[])
    }

    /// Model a dishonest barrier (§18.12). The caller sees the same success
    /// as a normal flush, but every pending write to a selected LBA vanishes.
    /// Read raw media to determine which version survived.
    pub fn flush_losing_writes_to(&mut self, lost: &[usize]) -> Result<FlushOutcome, DeviceError> {
        if self.disappeared {
            return Err(DeviceError::DeviceDisappeared);
        }
        if let Some(&lba) = lost.iter().find(|&&lba| lba >= self.sector_count) {
            return Err(DeviceError::OutOfBoundsLba(lba));
        }
        let attempted_epoch = self.next_epoch;
        if self.fault_plan.drop_next_flush_completion {
            self.fault_plan.drop_next_flush_completion = false;
            self.dropped_flush_epochs.push(attempted_epoch);
            self.trace
                .push(format!("flush_completion_lost epoch={attempted_epoch}"));
            return Ok(FlushOutcome::CompletionLost {
                epoch_attempted: attempted_epoch,
            });
        }
        if !lost.is_empty() {
            self.staged.retain(|w| {
                if lost.contains(&w.lba) {
                    self.trace.push(format!(
                        "flush_lost epoch={attempted_epoch} seq={} lba={}",
                        w.seq, w.lba
                    ));
                    return false;
                }
                true
            });
        }
        if self.fault_plan.reorder_unflushed_writes {
            self.staged.reverse();
            self.trace
                .push(format!("reorder_staged count={}", self.staged.len()));
            // Reorder across distinct LBAs without letting an earlier write clobber a
            // newer write to the same LBA within the same flush barrier.
            let mut applied = BTreeSet::new();
            for w in self.staged.drain(..) {
                if applied.insert(w.lba) {
                    self.media[w.lba] = w.framed_bytes.clone();
                    self.last_flushed_media[w.lba] = w.framed_bytes;
                }
            }
        } else {
            for w in self.staged.drain(..) {
                self.media[w.lba] = w.framed_bytes.clone();
                self.last_flushed_media[w.lba] = w.framed_bytes;
            }
        }
        self.committed_epoch = attempted_epoch;
        self.committed_epochs.insert(attempted_epoch);
        self.next_epoch = attempted_epoch.saturating_add(1);
        self.trace
            .push(format!("flush_committed epoch={attempted_epoch}"));
        Ok(FlushOutcome::Committed {
            epoch: attempted_epoch,
        })
    }

    /// Inject power loss (`fos-mmz`):
    /// - Optionally reorders staged unflushed writes.
    /// - Tears the last unflushed block at `split_offset` bytes AND drops its completion.
    /// - Optionally flips a media bit (`bit_flip`).
    /// - Returns the list of LBA sectors whose raw media is torn/corrupted before WAL recovery.
    pub fn inject_power_loss(&mut self) -> Vec<usize> {
        if self.disappeared {
            return Vec::new();
        }
        let mut candidates = Vec::new();
        let had_staged = !self.staged.is_empty();
        if let Some(last) = self.staged.pop() {
            // Drop completion for the torn last unflushed write (`fos-mmz`)!
            self.dropped_completions.push(last.seq);
            if let Some(split) = self.fault_plan.tear_last_unflushed_at {
                let cut = split.min(self.block_size);
                if cut > 0 {
                    // Preserve old durable tail while overwriting only the prefix `[0..cut]` -> torn block!
                    let mut torn = self.media[last.lba].clone();
                    torn[..cut].copy_from_slice(&last.framed_bytes[..cut]);
                    self.media[last.lba] = torn;
                    if cut < self.block_size {
                        candidates.push(last.lba);
                    }
                    self.trace.push(format!(
                        "torn_write seq={} lba={} cut={cut}",
                        last.seq, last.lba
                    ));
                }
            }
        }
        // If write reordering is enabled, persist one earlier unflushed write out-of-order onto
        // raw media with an uncommitted epoch (`> committed_epoch`) while dropping its completion
        // and any other unflushed writes, proving recovery rejects uncommitted reordered epochs!
        if self.fault_plan.reorder_unflushed_writes
            && let Some(reordered) = self.staged.pop()
        {
            self.dropped_completions.push(reordered.seq);
            self.media[reordered.lba] = reordered.framed_bytes;
            self.trace.push(format!(
                "crash_reordered_uncommitted_media seq={} epoch={} lba={}",
                reordered.seq, reordered.epoch, reordered.lba
            ));
        }
        // Any remaining staged unflushed writes vanish on power loss without completion.
        for lost in self.staged.drain(..) {
            self.dropped_completions.push(lost.seq);
        }
        if had_staged {
            // Permanently burn the crashed uncommitted epoch so a post-crash flush cannot
            // reuse its epoch number and resurrect crashed media writes.
            self.next_epoch = self.next_epoch.saturating_add(1);
        }
        if let Some((lba, off, mask)) = self.fault_plan.bit_flip
            && mask != 0
            && lba < self.sector_count
            && off < self.block_size
        {
            self.media[lba][off] ^= mask;
            if !candidates.contains(&lba) {
                candidates.push(lba);
            }
            self.trace
                .push(format!("bit_flip lba={lba} off={off} mask={mask:#x}"));
        }
        candidates
            .into_iter()
            .filter(|&lba| {
                let raw = &self.media[lba];
                !raw.iter().all(|&b| b == 0) && Self::decode_frame(raw).is_none()
            })
            .collect()
    }

    /// Recover the logical durable prefix after power loss by validating every sector's
    /// frame checksum & committed epoch (`committed_epochs`), falling back to the last
    /// durable barrier image for any torn/uncommitted/bit-flipped sector (`fos-mmz`).
    pub fn recover_durable_prefix(&self) -> Result<BTreeMap<usize, Vec<u8>>, DeviceError> {
        if self.disappeared {
            return Err(DeviceError::DeviceDisappeared);
        }
        let mut recovered = BTreeMap::new();
        for lba in 0..self.sector_count {
            let raw = &self.media[lba];
            let valid_current = Self::decode_frame(raw)
                .filter(|&(epoch, _, _)| self.committed_epochs.contains(&epoch))
                .map(|(_, _, payload)| payload.to_vec());
            if let Some(payload) = valid_current {
                recovered.insert(lba, payload);
            } else if let Some((epoch, _, payload)) =
                Self::decode_frame(&self.last_flushed_media[lba])
                && self.committed_epochs.contains(&epoch)
            {
                // Torn/unflushed or corrupted media sector rolls back cleanly to durable barrier!
                recovered.insert(lba, payload.to_vec());
            }
        }
        Ok(recovered)
    }
}

/// Independent durable-prefix reference model (`fos-mmz`): tracks ONLY committed flush
/// barriers completely independently of `SimulatedBlockDevice`.
#[derive(Clone, Debug, Default)]
pub struct DurablePrefixOracle {
    pending: BTreeMap<usize, Vec<u8>>,
    durable: BTreeMap<usize, Vec<u8>>,
    committed_epoch: u64,
}

impl DurablePrefixOracle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_write(&mut self, lba: usize, payload: &[u8]) {
        self.pending.insert(lba, payload.to_vec());
    }

    /// Discard volatile uncommitted writes upon power loss so subsequent flushes
    /// cannot resurrect pre-crash pending sectors.
    pub fn record_power_loss(&mut self) {
        self.pending.clear();
    }

    pub fn record_flush_committed(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for (lba, data) in pending {
            self.durable.insert(lba, data);
        }
        self.committed_epoch += 1;
    }

    /// Verify recovered storage image matches the independent durable prefix byte-for-byte.
    pub fn verify_recovery(&self, recovered: &BTreeMap<usize, Vec<u8>>) -> Result<(), String> {
        if recovered.len() != self.durable.len() {
            return Err(format!(
                "durable prefix length mismatch: expected {} blocks, observed {}",
                self.durable.len(),
                recovered.len()
            ));
        }
        for (&lba, expected) in &self.durable {
            match recovered.get(&lba) {
                Some(obs) if obs == expected => {}
                Some(obs) => {
                    return Err(format!(
                        "durable prefix mismatch at lba={lba}: expected crc={:#x}, observed crc={:#x}",
                        fnv1a64(expected),
                        fnv1a64(obs)
                    ));
                }
                None => {
                    return Err(format!("committed durable block missing at lba={lba}"));
                }
            }
        }
        Ok(())
    }
}

/// Network fault plan (`fos-uwx`, §29.2): packet drop, duplicate, pair reorder, corruption,
/// delayed IRQ, and link flap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetFaultPlan {
    pub drop_seq: Option<u64>,
    pub duplicate_seq: Option<u64>,
    pub reorder_pair: Option<(u64, u64)>,
    pub corrupt_seq: Option<(u64, usize, u8)>,
    pub delay_irq_for_seq: Option<(u64, u64)>,
    pub link_flap_window: Option<(u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetPacket {
    pub seq: u64,
    pub sent_tick: u64,
    pub payload: Vec<u8>,
    pub checksum: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerObservation {
    pub delivery_order: usize,
    pub seq: u64,
    pub deliver_tick: u64,
    pub irq_tick: u64,
    pub accepted: bool,
    pub payload_crc: u64,
}

/// Deterministic simulated network link (`fos-uwx`, §29.2) verifying exact peer observation
/// and delivery-order determinism across seeded replays under packet reordering + delayed IRQs.
#[derive(Clone, Debug)]
pub struct SimulatedNetLink {
    seed: u64,
    now_tick: u64,
    fault_plan: NetFaultPlan,
    in_flight: Vec<(u64, u64, NetPacket)>, // (deliver_tick, irq_tick, packet)
    delivered: Vec<PeerObservation>,
}

impl SimulatedNetLink {
    pub fn new(seed: u64, fault_plan: NetFaultPlan) -> Self {
        Self {
            seed,
            now_tick: 0,
            fault_plan,
            in_flight: Vec::new(),
            delivered: Vec::new(),
        }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn observations(&self) -> &[PeerObservation] {
        &self.delivered
    }

    pub fn send(&mut self, seq: u64, sent_tick: u64, payload: Vec<u8>) -> Result<(), DeviceError> {
        self.now_tick = self.now_tick.max(sent_tick);
        if let Some((down, up)) = self.fault_plan.link_flap_window
            && sent_tick >= down
            && sent_tick < up
        {
            return Err(DeviceError::LinkDown);
        }
        if self.fault_plan.drop_seq == Some(seq) {
            return Ok(());
        }
        let checksum = fnv1a64(&payload);
        let mut pkt = NetPacket {
            seq,
            sent_tick,
            payload,
            checksum,
        };
        if let Some((cseq, off, mask)) = self.fault_plan.corrupt_seq
            && cseq == seq
            && off < pkt.payload.len()
        {
            pkt.payload[off] ^= mask;
        }
        let mut deliver_tick = sent_tick.saturating_add(1);
        let irq_delay = match self.fault_plan.delay_irq_for_seq {
            Some((dseq, extra)) if dseq == seq => extra,
            _ => 0,
        };
        if let Some((first, second)) = self.fault_plan.reorder_pair {
            if seq == first {
                deliver_tick = sent_tick.saturating_add(4);
                for (s_dt, _, s_pkt) in &self.in_flight {
                    if s_pkt.seq == second && deliver_tick <= *s_dt {
                        deliver_tick = s_dt.saturating_add(2);
                    }
                }
            } else if seq == second {
                deliver_tick = sent_tick.saturating_add(1);
                // Guarantee `first` (and any duplicate copy of `first`) arrives strictly after
                // `second` (and any duplicate copy of `second`) while preserving duplicate spacing.
                let target_dt = if self.fault_plan.duplicate_seq == Some(second) {
                    deliver_tick.saturating_add(1)
                } else {
                    deliver_tick
                };
                if self
                    .in_flight
                    .iter()
                    .any(|(dt, _, p)| p.seq == first && *dt <= target_dt)
                {
                    let min_first_dt = target_dt.saturating_add(2);
                    let bump = self
                        .in_flight
                        .iter()
                        .filter(|(_, _, p)| p.seq == first)
                        .map(|(dt, _, _)| min_first_dt.saturating_sub(*dt))
                        .max()
                        .unwrap_or(0);
                    for (f_dt, f_it, f_pkt) in &mut self.in_flight {
                        if f_pkt.seq == first {
                            *f_dt = f_dt.saturating_add(bump);
                            *f_it = f_it.saturating_add(bump);
                        }
                    }
                }
            }
        }
        let irq_tick = deliver_tick.saturating_add(irq_delay);
        self.in_flight.push((deliver_tick, irq_tick, pkt.clone()));
        if self.fault_plan.duplicate_seq == Some(seq) {
            self.in_flight.push((
                deliver_tick.saturating_add(1),
                irq_tick.saturating_add(1),
                pkt,
            ));
        }
        Ok(())
    }

    /// Deliver all in-flight packets in deterministic `(irq_tick, deliver_tick, seq)` order.
    pub fn drain_all(&mut self) -> &[PeerObservation] {
        self.in_flight
            .sort_by_key(|(dt, it, pkt)| (*it, *dt, pkt.seq));
        let queued = std::mem::take(&mut self.in_flight);
        for (deliver_tick, irq_tick, pkt) in queued {
            let actual_crc = fnv1a64(&pkt.payload);
            let accepted = actual_crc == pkt.checksum;
            let order = self.delivered.len();
            self.delivered.push(PeerObservation {
                delivery_order: order,
                seq: pkt.seq,
                deliver_tick,
                irq_tick,
                accepted,
                payload_crc: actual_crc,
            });
        }
        &self.delivered
    }
}

/// Compare two deterministic network replay traces for bit-for-bit identical peer observations
/// and delivery order (`fos-uwx`).
pub fn verify_net_replay_parity(
    expected: &[PeerObservation],
    replayed: &[PeerObservation],
) -> Result<(), String> {
    if expected.len() != replayed.len() {
        return Err(format!(
            "net replay length diverged: expected {}, replayed {}",
            expected.len(),
            replayed.len()
        ));
    }
    for (idx, (a, b)) in expected.iter().zip(replayed.iter()).enumerate() {
        if a != b {
            return Err(format!(
                "net replay diverged at step {idx}: expected {a:?}, observed {b:?}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn durable_prefix_oracle_discards_unflushed_writes_on_power_loss() {
        let mut oracle = DurablePrefixOracle::new();
        oracle.record_write(0, b"blk0");
        oracle.record_flush_committed();
        oracle.record_write(1, b"lost_unflushed");
        oracle.record_power_loss();
        oracle.record_write(2, b"blk2");
        oracle.record_flush_committed();

        let mut recovered = BTreeMap::new();
        recovered.insert(0, b"blk0".to_vec());
        recovered.insert(2, b"blk2".to_vec());
        assert!(oracle.verify_recovery(&recovered).is_ok());

        recovered.insert(1, b"lost_unflushed".to_vec());
        assert!(
            oracle.verify_recovery(&recovered).is_err(),
            "oracle must reject resurrected pre-crash uncommitted block"
        );
    }
}
