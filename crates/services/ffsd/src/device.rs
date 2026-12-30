//! `ByteDevice` abstraction, `ReservedDrainPool` (zero-allocation dirty-RAM drain `fos-gknz`),
//! `CutRecorderDevice` (`STO.10` `fos-iyxc`), `HostedImageDevice`, and `ReplicaTopology`
//! (`fos-8het`) for `ffsd` (`STO.05` & `STO.10` G1).

use depotd::blake3_hex;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const BLOCK_SIZE: usize = 4096;
pub const TOTAL_BLOCKS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FfsdError {
    OutOfBounds(u64),
    InjectedWriteError {
        lba: u64,
        page_version: u64,
    },
    UncoveredWriteError {
        lba: u64,
        page_version: u64,
    },
    ActivationCancelled(String),
    StaleMountGeneration {
        expected: u64,
        observed: u64,
    },
    TxNotFound(String),
    TxAborted(String),
    TxAlreadyPublished(String),
    CorruptSuperblock(String),
    CorruptJournal(String),
    SameDeviceReplicaForbidden(String),
    CorpusMismatch(String),
    OmittedCutPoint(usize),
    OracleViolation(String),
    /// The change needs a block that another open preparation holds, or lost a race for one.
    Conflict(String),
    /// A decided change may or may not survive a restart. The volume serves nothing until it is
    /// opened again.
    Stopped(String),
    /// A Unix-domain socket path exceeds the operating system's `sockaddr_un.sun_path` limit.
    SocketPathTooLong {
        path: String,
        len: usize,
        limit: usize,
    },
    /// A requested path, parent directory, or directory entry does not exist.
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for FfsdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SocketPathTooLong { path, len, limit } => write!(
                f,
                "Unix socket path `{path}` is {len} bytes, exceeding this system's {limit}-byte limit (sockaddr_un.sun_path); choose a shorter --sock path"
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for FfsdError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRegion {
    Superblock,
    JournalData,
    JournalCommitMarker,
    HomeSector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordedOp {
    WriteBlock {
        seq: usize,
        lba: u64,
        region: BlockRegion,
        data: Vec<u8>,
    },
    Flush {
        seq: usize,
    },
}

/// Core `ByteDevice` abstraction (`plan §18.6`).
pub trait ByteDevice {
    fn device_id(&self) -> &str;
    fn block_count(&self) -> u64;
    fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FfsdError>;
    fn write_block(
        &mut self,
        lba: u64,
        region: BlockRegion,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), FfsdError>;
    fn sync(&mut self) -> Result<(), FfsdError>;
    fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError>;
}

/// Deterministic simulated block device separating volatile write cache from durable platter
/// and recording every numbered write and flush for exhaustive `STO.10` crash-cut replay.
#[derive(Clone, Debug)]
pub struct SimByteDevice {
    device_id: String,
    volatile: Vec<[u8; BLOCK_SIZE]>,
    durable: Vec<[u8; BLOCK_SIZE]>,
    history: Vec<RecordedOp>,
    next_seq: usize,
    /// When true, `sync()` returns Ok(()) WITHOUT persisting volatile writes (dishonest primary!).
    dishonest_drop_flushes: bool,
    /// Optional single-shot write error on a specific LBA (`fos-h3x2`).
    fail_write_lba: Option<u64>,
}

impl SimByteDevice {
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            volatile: vec![[0u8; BLOCK_SIZE]; TOTAL_BLOCKS],
            durable: vec![[0u8; BLOCK_SIZE]; TOTAL_BLOCKS],
            history: Vec::new(),
            next_seq: 1,
            dishonest_drop_flushes: false,
            fail_write_lba: None,
        }
    }

    pub fn from_durable_image(
        device_id: impl Into<String>,
        image: &[u8],
    ) -> Result<Self, FfsdError> {
        if image.len() != TOTAL_BLOCKS * BLOCK_SIZE {
            return Err(FfsdError::CorruptSuperblock(
                "invalid image byte length".into(),
            ));
        }
        let mut dev = Self::new(device_id);
        for blk in 0..TOTAL_BLOCKS {
            let start = blk * BLOCK_SIZE;
            dev.durable[blk].copy_from_slice(&image[start..start + BLOCK_SIZE]);
            dev.volatile[blk].copy_from_slice(&image[start..start + BLOCK_SIZE]);
        }
        Ok(dev)
    }

    pub fn set_dishonest_drop_flushes(&mut self, drop_flushes: bool) {
        self.dishonest_drop_flushes = drop_flushes;
    }

    pub fn inject_write_error_on(&mut self, lba: u64) {
        self.fail_write_lba = Some(lba);
    }

    pub fn history(&self) -> &[RecordedOp] {
        &self.history
    }

    /// Simulate sudden power loss: volatile cache is wiped back to durable state!
    pub fn crash_power_cut(&mut self) {
        for blk in 0..TOTAL_BLOCKS {
            self.volatile[blk] = self.durable[blk];
        }
    }

    /// Materialize the exact post-crash disk image after replaying ops `1..=cut_seq`,
    /// with independent persistence flags for journal data, commit marker, and home sectors
    /// (`STO.10` `fos-iyxc`) plus optional torn-sector half-write on the cut op!
    pub fn materialize_cut(
        initial_image: &[u8],
        history: &[RecordedOp],
        cut_seq: usize,
        persist_journal_data: bool,
        persist_commit_marker: bool,
        persist_home_sectors: bool,
        tear_last_write: bool,
    ) -> Result<Vec<u8>, FfsdError> {
        if cut_seq > history.len() {
            return Err(FfsdError::OutOfBounds(cut_seq as u64));
        }
        let mut dev = Self::from_durable_image("cut-replay", initial_image)?;
        let mut pending: Vec<(usize, BlockRegion, &[u8], bool)> = Vec::new();
        for (idx_op, op) in history[..cut_seq].iter().enumerate() {
            match op {
                RecordedOp::WriteBlock {
                    lba, region, data, ..
                } => {
                    let idx = usize::try_from(*lba).map_err(|_| FfsdError::OutOfBounds(*lba))?;
                    if idx >= TOTAL_BLOCKS {
                        return Err(FfsdError::OutOfBounds(*lba));
                    }
                    if data.len() != BLOCK_SIZE {
                        return Err(FfsdError::Io(format!(
                            "recorded write to lba {lba} has {} bytes, expected {BLOCK_SIZE}",
                            data.len()
                        )));
                    }
                    let is_torn = tear_last_write && idx_op + 1 == cut_seq;
                    pending.push((idx, *region, data.as_slice(), is_torn));
                }
                RecordedOp::Flush { .. } => {
                    for (idx, _, data, _) in std::mem::take(&mut pending) {
                        dev.durable[idx].copy_from_slice(data);
                    }
                }
            }
        }
        // Apply unflushed pending writes in chronological order when their region persists.
        for (idx, region, data, is_torn) in pending {
            let persists = match region {
                BlockRegion::Superblock => true,
                BlockRegion::JournalData => persist_journal_data,
                BlockRegion::JournalCommitMarker => persist_commit_marker,
                BlockRegion::HomeSector => persist_home_sectors,
            };
            if persists {
                if is_torn {
                    // Torn multi-sector write: only first 512 bytes land before power cuts!
                    dev.durable[idx][..512].copy_from_slice(&data[..512]);
                } else {
                    dev.durable[idx].copy_from_slice(data);
                }
            }
        }
        dev.crash_power_cut();
        dev.snapshot_durable_bytes()
    }
}

impl ByteDevice for SimByteDevice {
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn block_count(&self) -> u64 {
        TOTAL_BLOCKS as u64
    }

    fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FfsdError> {
        let idx = lba as usize;
        let blk = self.volatile.get(idx).ok_or(FfsdError::OutOfBounds(lba))?;
        out.copy_from_slice(blk);
        Ok(())
    }

    fn write_block(
        &mut self,
        lba: u64,
        region: BlockRegion,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), FfsdError> {
        if self.fail_write_lba == Some(lba) {
            self.fail_write_lba = None;
            return Err(FfsdError::InjectedWriteError {
                lba,
                page_version: 0,
            });
        }
        let idx = lba as usize;
        let slot = self
            .volatile
            .get_mut(idx)
            .ok_or(FfsdError::OutOfBounds(lba))?;
        slot.copy_from_slice(data);
        self.history.push(RecordedOp::WriteBlock {
            seq: self.next_seq,
            lba,
            region,
            data: data.to_vec(),
        });
        self.next_seq += 1;
        Ok(())
    }

    fn sync(&mut self) -> Result<(), FfsdError> {
        self.history.push(RecordedOp::Flush { seq: self.next_seq });
        self.next_seq += 1;
        if self.dishonest_drop_flushes {
            // Dishonest primary acknowledges sync WITHOUT flushing volatile cache to durable media!
            return Ok(());
        }
        for blk in 0..TOTAL_BLOCKS {
            self.durable[blk] = self.volatile[blk];
        }
        Ok(())
    }

    fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError> {
        let mut out = Vec::with_capacity(TOTAL_BLOCKS * BLOCK_SIZE);
        for blk in &self.durable {
            out.extend_from_slice(blk);
        }
        Ok(out)
    }
}

/// Real on-disk disposable image file `ByteDevice` (`Hosted` embedding for `fos-mhng`).
pub struct HostedImageDevice {
    device_id: String,
    path: PathBuf,
}

impl HostedImageDevice {
    pub fn create(device_id: impl Into<String>, path: &Path) -> Result<Self, FfsdError> {
        let mut f = File::create(path).map_err(|e| FfsdError::Io(e.to_string()))?;
        let zeros = vec![0u8; TOTAL_BLOCKS * BLOCK_SIZE];
        f.write_all(&zeros)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
        Ok(Self {
            device_id: device_id.into(),
            path: path.to_path_buf(),
        })
    }

    pub fn open_existing(device_id: impl Into<String>, path: &Path) -> Result<Self, FfsdError> {
        if !path.is_file() {
            return Err(FfsdError::Io(format!("missing image {}", path.display())));
        }
        Ok(Self {
            device_id: device_id.into(),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ByteDevice for HostedImageDevice {
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn block_count(&self) -> u64 {
        TOTAL_BLOCKS as u64
    }

    fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FfsdError> {
        if lba >= TOTAL_BLOCKS as u64 {
            return Err(FfsdError::OutOfBounds(lba));
        }
        let mut f = File::open(&self.path).map_err(|e| FfsdError::Io(e.to_string()))?;
        f.seek(SeekFrom::Start(lba * BLOCK_SIZE as u64))
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        f.read_exact(out)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        Ok(())
    }

    fn write_block(
        &mut self,
        lba: u64,
        _region: BlockRegion,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), FfsdError> {
        if lba >= TOTAL_BLOCKS as u64 {
            return Err(FfsdError::OutOfBounds(lba));
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        f.seek(SeekFrom::Start(lba * BLOCK_SIZE as u64))
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        f.write_all(data)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        Ok(())
    }

    fn sync(&mut self) -> Result<(), FfsdError> {
        let f = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
        Ok(())
    }

    fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError> {
        std::fs::read(&self.path).map_err(|e| FfsdError::Io(e.to_string()))
    }
}

/// Pre-allocated fixed-slot working set for zero-allocation dirty-RAM drain (`fos-gknz`).
pub struct ReservedDrainPool {
    slots: Vec<[u8; BLOCK_SIZE]>,
    allocations_during_drain: u64,
    recursive_reclaim_depth: u64,
    draining: bool,
}

impl ReservedDrainPool {
    pub fn preallocate(slot_count: usize) -> Self {
        Self {
            slots: vec![[0u8; BLOCK_SIZE]; slot_count.max(1)],
            allocations_during_drain: 0,
            recursive_reclaim_depth: 0,
            draining: false,
        }
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub fn begin_drain(&mut self) -> Result<(), FfsdError> {
        if self.draining {
            self.recursive_reclaim_depth += 1;
            return Err(FfsdError::OracleViolation(
                "recursive reclaim entered during reserved dirty drain".into(),
            ));
        }
        self.draining = true;
        self.allocations_during_drain = 0;
        Ok(())
    }

    pub fn slot_mut(&mut self, idx: usize) -> &mut [u8; BLOCK_SIZE] {
        let s = idx % self.slots.len();
        &mut self.slots[s]
    }

    pub fn end_drain(&mut self) -> (u64, u64) {
        self.draining = false;
        (self.allocations_during_drain, self.recursive_reclaim_depth)
    }
}

/// Paired primary/replica device topology enforcing independent physical failure domains (`fos-8het`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaAudit {
    pub primary_device_id: String,
    pub replica_device_id: String,
    pub independent_domains: bool,
    pub durability_credit_granted: bool,
    pub primary_digest: String,
    pub replica_digest: String,
}

pub fn audit_replica_placement(
    primary: &SimByteDevice,
    replica: &SimByteDevice,
) -> Result<ReplicaAudit, FfsdError> {
    let primary_bytes = primary.snapshot_durable_bytes()?;
    let replica_bytes = replica.snapshot_durable_bytes()?;
    let independent = primary.device_id() != replica.device_id();
    if !independent {
        return Err(FfsdError::SameDeviceReplicaForbidden(format!(
            "replica shares physical device `{}` with primary; durability credit refused",
            primary.device_id()
        )));
    }
    Ok(ReplicaAudit {
        primary_device_id: primary.device_id().to_string(),
        replica_device_id: replica.device_id().to_string(),
        independent_domains: true,
        durability_credit_granted: true,
        primary_digest: blake3_hex(&primary_bytes),
        replica_digest: blake3_hex(&replica_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_slice(image: &[u8], lba: usize) -> &[u8] {
        let start = lba * BLOCK_SIZE;
        &image[start..start + BLOCK_SIZE]
    }

    #[test]
    fn materialize_cut_preserves_lba_write_order_and_tears_over_prior_pending_write() {
        let initial = vec![0u8; TOTAL_BLOCKS * BLOCK_SIZE];

        // 1. A later non-persisting write to the same LBA must not erase an earlier persisting write.
        let mut dev1 = SimByteDevice::new("sim-mixed-region");
        dev1.write_block(4, BlockRegion::JournalData, &[0x11; BLOCK_SIZE])
            .expect("write journal block");
        dev1.write_block(4, BlockRegion::HomeSector, &[0x22; BLOCK_SIZE])
            .expect("write home block");
        let cut1 =
            SimByteDevice::materialize_cut(&initial, dev1.history(), 2, true, false, false, false)
                .expect("materialize mixed-region cut");
        assert_eq!(block_slice(&cut1, 4), &[0x11; BLOCK_SIZE]);

        // 2. A torn last write tears over the prior persisting pending write, not clean disk.
        let mut dev2 = SimByteDevice::new("sim-torn-pending");
        dev2.write_block(5, BlockRegion::JournalData, &[0xAA; BLOCK_SIZE])
            .expect("first journal write");
        dev2.write_block(5, BlockRegion::JournalData, &[0xBB; BLOCK_SIZE])
            .expect("second journal write");
        let cut2 =
            SimByteDevice::materialize_cut(&initial, dev2.history(), 2, true, false, false, true)
                .expect("materialize torn cut");
        let blk5 = block_slice(&cut2, 5);
        assert_eq!(&blk5[..512], &[0xBB; 512]);
        assert_eq!(&blk5[512..], &[0xAA; BLOCK_SIZE - 512]);

        // 3. When the earlier pending write did not persist, the torn write tears over durable disk.
        let mut dev3 = SimByteDevice::new("sim-torn-unpersisted-prior");
        dev3.write_block(6, BlockRegion::HomeSector, &[0xCC; BLOCK_SIZE])
            .expect("unpersisted home write");
        dev3.write_block(6, BlockRegion::JournalData, &[0xDD; BLOCK_SIZE])
            .expect("persisted journal write");
        let cut3 =
            SimByteDevice::materialize_cut(&initial, dev3.history(), 2, true, false, false, true)
                .expect("materialize torn cut with unpersisted prior");
        let blk6 = block_slice(&cut3, 6);
        assert_eq!(&blk6[..512], &[0xDD; 512]);
        assert_eq!(&blk6[512..], &[0x00; BLOCK_SIZE - 512]);
    }

    #[test]
    fn materialize_cut_refuses_out_of_bounds_cut_seq_and_invalid_write_length() {
        let initial = vec![0u8; TOTAL_BLOCKS * BLOCK_SIZE];
        let mut dev = SimByteDevice::new("sim-bounds");
        dev.write_block(1, BlockRegion::JournalData, &[0x55; BLOCK_SIZE])
            .expect("write block");

        let zero =
            SimByteDevice::materialize_cut(&initial, dev.history(), 0, true, true, true, true)
                .expect("cut_seq 0 returns initial image");
        assert_eq!(zero, initial);

        assert_eq!(
            SimByteDevice::materialize_cut(&initial, dev.history(), 2, true, true, true, false),
            Err(FfsdError::OutOfBounds(2))
        );

        for bad_len in [0, 128, BLOCK_SIZE - 1, BLOCK_SIZE + 1] {
            let bad_history = vec![RecordedOp::WriteBlock {
                seq: 1,
                lba: 2,
                region: BlockRegion::JournalData,
                data: vec![0xAB; bad_len],
            }];
            let err =
                SimByteDevice::materialize_cut(&initial, &bad_history, 1, true, true, true, false)
                    .expect_err("non-BLOCK_SIZE write must return Err instead of panicking");
            assert!(
                matches!(err, FfsdError::Io(_)),
                "expected FfsdError::Io for len={bad_len}, got {err:?}"
            );
        }
    }
}
