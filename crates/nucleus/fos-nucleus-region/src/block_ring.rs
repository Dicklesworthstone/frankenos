//! `STO.01 G1` (`fos-4prdv`: `fos-lnzf`, `fos-bvm7`, `fos-gla2`, `fos-r8vi`, `fos-cg3i`):
//! `blockd` Volume Capabilities, CRC32-Verified GPT Partition Parser, Fixed Numeric
//! Submission/Completion Ring Protocol, Per-Core Shards, Budget Admission, Cross-Shard
//! Flush Ordering, and Driver-Loss Writer Fencing & Retirement Quarantine
//! (`§18.2`, `§11.5`, `§11.12`, `DEC-13`, `FOS-INV-02`, `FOS-INV-07`, `FOS-INV-19`,
//! `FOS-INV-24`, `FOS-INV-25`):
//! - Parses real IEEE CRC32-checked GPT headers and partition tables and enforces
//!   generation-bound volume capabilities so slot reuse refuses retired generations even
//!   inside the new range, while forbidding second overlapping writers (`fos-lnzf`).
//! - Fixed SQE/CQE ring protocol enforcing exact LBA range bounds (2-block read at last
//!   permitted block returns `OutOfRange` with exact `user_data` and untouched destination
//!   buffer!), region I/O budget admission (`Throttled`), and `Cleanup > Deadline > Normal`
//!   dispatch ordering (`fos-bvm7`).
//! - Per-core shard write tracking holding volume `Flush` completions until every shard with
//!   delayed persistence confirms media stability, matching every completion to its exact
//!   `user_data` (`fos-gla2`).
//! - Driver-loss fencing refusing new submissions and successor writer admission until all
//!   in-flight transfers are proven retired (or quarantining the volume on uncertain
//!   retirement) (`fos-r8vi`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Fixed simulated block size (64 bytes per block in compact deterministic lab fixtures).
pub const SIM_BLOCK_BYTES: usize = 64;

/// Where a `blockd` runtime's blocks live (`fos-g5l9f`: the DRV.03 driver
/// hosted in STO.01). The runtime keeps every check: volume generations,
/// exclusive writers, budgets, priority, shard flush holds and driver-loss
/// fencing. A backend only moves whole blocks of `N` bytes at absolute LBAs
/// the runtime has already bounded by [`BlockBackend::blocks`].
pub trait BlockBackend<const N: usize> {
    /// Device size in blocks.
    fn blocks(&self) -> u64;
    /// Read `dst.len()` blocks from `abs_lba`.
    fn read_blocks(&mut self, abs_lba: u64, dst: &mut [[u8; N]]) -> Result<(), BlockStatus>;
    /// Write `src` from `abs_lba`. `Ok` means the blocks are durable.
    fn write_blocks(&mut self, abs_lba: u64, src: &[[u8; N]]) -> Result<(), BlockStatus>;
}

/// The in-memory disk of the lab fixtures: every write is durable at once.
pub struct SimDisk<const N: usize = SIM_BLOCK_BYTES> {
    media: FallibleVec<[u8; N]>,
}

impl<const N: usize> SimDisk<N> {
    /// A zeroed disk of `blocks` blocks.
    pub fn try_new(blocks: u64, budget: &mut AllocBudget) -> Result<Self, BlockError> {
        let count = usize::try_from(blocks).map_err(|_| BlockError::InvalidConfig)?;
        let mut media =
            FallibleVec::try_with_capacity(count, budget).map_err(|_| BlockError::OutOfMemory)?;
        for _ in 0..count {
            media
                .try_push([0u8; N], budget)
                .map_err(|_| BlockError::OutOfMemory)?;
        }
        Ok(Self { media })
    }

    fn range(&self, abs_lba: u64, len: usize) -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(abs_lba).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.media.len()).then_some(start..end)
    }
}

impl<const N: usize> BlockBackend<N> for SimDisk<N> {
    fn blocks(&self) -> u64 {
        self.media.len() as u64
    }

    fn read_blocks(&mut self, abs_lba: u64, dst: &mut [[u8; N]]) -> Result<(), BlockStatus> {
        let range = self
            .range(abs_lba, dst.len())
            .ok_or(BlockStatus::OutOfRange)?;
        dst.copy_from_slice(&self.media.as_slice()[range]);
        Ok(())
    }

    fn write_blocks(&mut self, abs_lba: u64, src: &[[u8; N]]) -> Result<(), BlockStatus> {
        let range = self
            .range(abs_lba, src.len())
            .ok_or(BlockStatus::OutOfRange)?;
        for (i, block) in range.zip(src) {
            if let Some(slot) = self.media.get_mut(i) {
                *slot = *block;
            }
        }
        Ok(())
    }
}

/// Volume capability rights bits (`§18.2`).
pub const VOL_RIGHT_READ: u32 = 1 << 0;
pub const VOL_RIGHT_WRITE: u32 = 1 << 1;
pub const VOL_RIGHT_FLUSH: u32 = 1 << 2;
pub const VOL_RIGHT_DISCARD: u32 = 1 << 3;
pub const VOL_RIGHT_ADMIN: u32 = 1 << 4;

/// SQE flags (`docs/spec/block-ring.md`).
pub const SQE_FLAG_FUA: u8 = 1 << 0;
pub const SQE_FLAG_PREFLUSH: u8 = 1 << 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockOp {
    Read = 1,
    Write = 2,
    Flush = 3,
    Discard = 4,
    WriteZeroes = 5,
    Info = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum IoPriority {
    Cleanup = 0,
    Deadline = 1,
    Normal = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockStatus {
    Ok = 0,
    MediaError = 1,
    OutOfRange = 2,
    Denied = 3,
    Cancelled = 4,
    Throttled = 5,
    DeviceGone = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EvidenceProvenance {
    Simulated = 0,
    Native = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    OutOfMemory,
    InvalidConfig,
    InvalidGpt,
    OverlappingPartition,
    VolumeSlotInvalid,
    VolumeGenerationStale,
    ExclusiveWriterConflict,
    DriverFencedOrQuarantined,
    OutstandingTransferNotRetired,
    InvalidRegion,
    InvalidShard,
    InvalidTransfer,
    InvariantViolation(&'static str),
    /// The backend refused a write that a persistence confirmation needed.
    Backend(BlockStatus),
}

/// Fixed numeric Submission Queue Entry (`docs/spec/block-ring.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockSqe {
    pub op: BlockOp,
    pub flags: u8,
    pub priority: IoPriority,
    pub volume_slot: u16,
    pub volume_gen: u64,
    pub lba: u64,
    pub blocks: u32,
    pub region_id: u64,
    pub trace_id: u64,
    pub user_data: u64,
}

/// Fixed numeric Completion Queue Entry (`docs/spec/block-ring.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCqe {
    pub user_data: u64,
    pub status: BlockStatus,
    pub error_lba: u64,
    pub bytes_transferred: u32,
    pub provenance: EvidenceProvenance,
}

// ============================================================================
// 1. Real IEEE CRC32 + GPT Partition Table Parser (`fos-lnzf`, `§18.2`)
// ============================================================================

pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";

/// Standard IEEE 802.3 / GPT CRC32 (`0xEDB88320` reflected polynomial, zero external crates).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptPartitionSpec {
    pub slot_index: u16,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
}

impl GptPartitionSpec {
    pub const fn block_count(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba) + 1
    }
}

/// Build a valid CRC32-signed minimal GPT buffer (`[header(92B) | entries(N*128B)]`) for fixtures.
pub fn build_gpt_fixture(
    total_blocks: u64,
    parts: &[GptPartitionSpec],
    budget: &mut AllocBudget,
) -> Result<FallibleVec<u8>, BlockError> {
    if total_blocks < 8 || parts.is_empty() || parts.len() > 16 {
        return Err(BlockError::InvalidGpt);
    }
    let num_entries = parts.len() as u32;
    let entry_size = 128u32;
    let total_len = 92 + (num_entries as usize) * (entry_size as usize);
    let mut buf =
        FallibleVec::try_with_capacity(total_len, budget).map_err(|_| BlockError::OutOfMemory)?;
    for _ in 0..total_len {
        buf.try_push(0u8, budget)
            .map_err(|_| BlockError::OutOfMemory)?;
    }

    let put = |v: &mut FallibleVec<u8>, off: usize, src: &[u8]| {
        for (i, &b) in src.iter().enumerate() {
            if let Some(slot) = v.get_mut(off + i) {
                *slot = b;
            }
        }
    };

    // Write partition entries starting at offset 92.
    for (idx, p) in parts.iter().enumerate() {
        let base = 92 + idx * 128;
        put(&mut buf, base, &p.type_guid);
        put(&mut buf, base + 16, &p.unique_guid);
        put(&mut buf, base + 32, &p.first_lba.to_le_bytes());
        put(&mut buf, base + 40, &p.last_lba.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&buf.as_slice()[92..total_len]);

    // Write 92-byte UEFI GPT header at offset 0.
    put(&mut buf, 0, &GPT_SIGNATURE);
    put(&mut buf, 8, &0x0001_0000u32.to_le_bytes()); // revision 1.0
    put(&mut buf, 12, &92u32.to_le_bytes()); // header size
    put(&mut buf, 16, &0u32.to_le_bytes()); // header CRC placeholder
    put(&mut buf, 24, &1u64.to_le_bytes()); // my LBA
    put(&mut buf, 32, &(total_blocks - 1).to_le_bytes()); // alternate LBA
    put(&mut buf, 40, &2u64.to_le_bytes()); // first usable LBA
    put(&mut buf, 48, &(total_blocks - 2).to_le_bytes()); // last usable LBA
    put(&mut buf, 72, &2u64.to_le_bytes()); // partition entry LBA
    put(&mut buf, 80, &num_entries.to_le_bytes());
    put(&mut buf, 84, &entry_size.to_le_bytes());
    put(&mut buf, 88, &entries_crc.to_le_bytes());

    let hdr_crc = crc32_ieee(&buf.as_slice()[0..92]);
    put(&mut buf, 16, &hdr_crc.to_le_bytes());
    Ok(buf)
}

fn rd_u32(b: &[u8], off: usize) -> Result<u32, BlockError> {
    let s = b.get(off..off + 4).ok_or(BlockError::InvalidGpt)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(b: &[u8], off: usize) -> Result<u64, BlockError> {
    let s = b.get(off..off + 8).ok_or(BlockError::InvalidGpt)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Pure slice-based GPT parser (`fos-lnzf`): verifies signature, header CRC32, entry array CRC32,
/// usable LBA bounds, and disjoint partition ranges without any I/O!
pub fn parse_gpt_slice(
    raw: &[u8],
    device_blocks: u64,
    budget: &mut AllocBudget,
) -> Result<FallibleVec<GptPartitionSpec>, BlockError> {
    if raw.len() < 92 || raw[0..8] != GPT_SIGNATURE {
        return Err(BlockError::InvalidGpt);
    }
    let hdr_size = rd_u32(raw, 12)? as usize;
    if hdr_size != 92 {
        return Err(BlockError::InvalidGpt);
    }
    let stored_hdr_crc = rd_u32(raw, 16)?;
    let mut hdr_copy = [0u8; 92];
    hdr_copy.copy_from_slice(&raw[0..92]);
    hdr_copy[16..20].copy_from_slice(&[0, 0, 0, 0]);
    if crc32_ieee(&hdr_copy) != stored_hdr_crc {
        return Err(BlockError::InvalidGpt);
    }
    let first_usable = rd_u64(raw, 40)?;
    let last_usable = rd_u64(raw, 48)?;
    if first_usable < 2 || first_usable > last_usable || last_usable >= device_blocks {
        return Err(BlockError::InvalidGpt);
    }
    let num_entries = rd_u32(raw, 80)? as usize;
    let entry_size = rd_u32(raw, 84)? as usize;
    let stored_entries_crc = rd_u32(raw, 88)?;
    if num_entries == 0 || entry_size < 128 || num_entries > 128 {
        return Err(BlockError::InvalidGpt);
    }
    let entries_len = num_entries
        .checked_mul(entry_size)
        .ok_or(BlockError::InvalidGpt)?;
    let entries_end = 92usize
        .checked_add(entries_len)
        .ok_or(BlockError::InvalidGpt)?;
    if entries_end > raw.len() {
        return Err(BlockError::InvalidGpt);
    }
    if crc32_ieee(&raw[92..entries_end]) != stored_entries_crc {
        return Err(BlockError::InvalidGpt);
    }

    let mut parsed: FallibleVec<GptPartitionSpec> = FallibleVec::new();
    for idx in 0..num_entries {
        let off = 92 + idx * entry_size;
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&raw[off..off + 16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&raw[off + 16..off + 32]);
        let first_lba = rd_u64(raw, off + 32)?;
        let last_lba = rd_u64(raw, off + 40)?;
        if first_lba < first_usable || last_lba > last_usable || first_lba > last_lba {
            return Err(BlockError::InvalidGpt);
        }
        for prev in parsed.as_slice() {
            if first_lba <= prev.last_lba && prev.first_lba <= last_lba {
                return Err(BlockError::OverlappingPartition);
            }
        }
        parsed
            .try_push(
                GptPartitionSpec {
                    slot_index: idx as u16,
                    type_guid,
                    unique_guid,
                    first_lba,
                    last_lba,
                },
                budget,
            )
            .map_err(|_| BlockError::OutOfMemory)?;
    }
    Ok(parsed)
}

/// Read the primary GPT from `backend` (`fos-op9q`): the header at LBA 1 and
/// the entry array where it says, then [`parse_gpt_slice`]. The header must
/// name itself at LBA 1 and an array of 1 to 128 entries of 128 bytes that
/// starts at LBA 2 or later and ends at or before its first usable block, so
/// the read is bounded before anything is allocated. A backend refusal is
/// [`BlockError::Backend`].
pub fn read_gpt<const N: usize, B: BlockBackend<N>>(
    backend: &mut B,
    budget: &mut AllocBudget,
) -> Result<FallibleVec<GptPartitionSpec>, BlockError> {
    let mut block = [[0u8; N]];
    backend
        .read_blocks(1, &mut block)
        .map_err(BlockError::Backend)?;
    let header = block[0];
    let entries = rd_u32(&header, 80)? as usize;
    let entry_lba = rd_u64(&header, 72)?;
    if rd_u64(&header, 24)? != 1
        || rd_u32(&header, 84)? != 128
        || !(1..=128).contains(&entries)
        || entry_lba < 2
    {
        return Err(BlockError::InvalidGpt);
    }
    let bytes = entries * 128;
    let blocks = bytes.div_ceil(N) as u64;
    let end = entry_lba
        .checked_add(blocks)
        .ok_or(BlockError::InvalidGpt)?;
    if end > rd_u64(&header, 40)? {
        return Err(BlockError::InvalidGpt);
    }
    let mut raw =
        FallibleVec::try_with_capacity(92 + bytes, budget).map_err(|_| BlockError::OutOfMemory)?;
    let fixed = header.get(..92).ok_or(BlockError::InvalidGpt)?;
    raw.try_extend_from_slice(fixed, budget)
        .map_err(|_| BlockError::OutOfMemory)?;
    for lba in entry_lba..end {
        backend
            .read_blocks(lba, &mut block)
            .map_err(BlockError::Backend)?;
        let take = (92 + bytes - raw.len()).min(N);
        raw.try_extend_from_slice(&block[0][..take], budget)
            .map_err(|_| BlockError::OutOfMemory)?;
    }
    parse_gpt_slice(raw.as_slice(), backend.blocks(), budget)
}

// ============================================================================
// 2. `blockd` Volume Table, Per-Core Shards, Flush Ordering & Fencing
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeCapability {
    pub boot_gen: u64,
    pub device_id: u64,
    pub slot_index: u16,
    pub volume_gen: u64,
    pub start_lba: u64,
    pub block_count: u64,
    pub rights: u32,
    pub writer_owner_id: Option<u64>,
    pub active: bool,
    pub revoked: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RegionIoBudget {
    region_id: u64,
    ops_limit: u64,
    ops_used: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverState {
    Active { driver_gen: u64 },
    LostFencing { fenced_driver_gen: u64 },
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightTransfer<const N: usize = SIM_BLOCK_BYTES> {
    pub transfer_id: u64,
    pub shard_id: usize,
    pub driver_gen: u64,
    pub volume_slot: u16,
    pub volume_gen: u64,
    pub abs_lba: u64,
    pub user_data: u64,
    pub is_write: bool,
    pub payload: [u8; N],
    pub write_acked_to_host: bool,
    pub persisted_on_media: bool,
    pub retired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeldFlush {
    shard_id: usize,
    volume_slot: u16,
    volume_gen: u64,
    user_data: u64,
    completed: bool,
}

/// `STO.01 G1` `blockd` Runtime (`FOS-INV-02`, `FOS-INV-07`, `FOS-INV-19`, `FOS-INV-24`, `FOS-INV-25`),
/// over `N`-byte blocks on backend `B` (the lab's [`SimDisk`] by default).
pub struct BlockDeviceRuntime<const N: usize = SIM_BLOCK_BYTES, B = SimDisk<N>> {
    boot_gen: u64,
    device_id: u64,
    device_blocks: u64,
    shard_count: usize,
    driver_state: DriverState,
    next_volume_gen: u64,
    next_transfer_id: u64,
    media_error_lba: Option<u64>,
    backend: B,
    volumes: FallibleVec<VolumeCapability>,
    budgets: FallibleVec<RegionIoBudget>,
    transfers: FallibleVec<InFlightTransfer<N>>,
    held_flushes: FallibleVec<HeldFlush>,
    completions: FallibleVec<BlockCqe>,
    dispatch_priority_log: FallibleVec<(IoPriority, u64)>,
}

impl BlockDeviceRuntime {
    pub fn try_new(
        boot_gen: u64,
        device_id: u64,
        device_blocks: u64,
        shard_count: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, BlockError> {
        if device_blocks < 4 || shard_count == 0 {
            return Err(BlockError::InvalidConfig);
        }
        let disk = SimDisk::try_new(device_blocks, budget)?;
        Self::with_backend(boot_gen, device_id, disk, shard_count)
    }

    pub fn seed_block(&mut self, abs_lba: u64, bytes: [u8; SIM_BLOCK_BYTES]) -> Result<(), BlockError> {
        self.backend
            .write_blocks(abs_lba, &[bytes])
            .map_err(|_| BlockError::InvalidConfig)
    }

    pub fn read_raw_block(&self, abs_lba: u64) -> Result<[u8; SIM_BLOCK_BYTES], BlockError> {
        self.backend
            .media
            .as_slice()
            .get(abs_lba as usize)
            .copied()
            .ok_or(BlockError::InvalidConfig)
    }

    /// Order a batch of pending SQEs strictly `Cleanup > Deadline > Normal` (`FOS-INV-25`, `§18.2`).
    pub fn sort_dispatch_batch(batch: &mut [BlockSqe]) {
        // Stable insertion sort by `priority` (zero allocation!).
        for i in 1..batch.len() {
            let mut j = i;
            while j > 0 && batch[j].priority < batch[j - 1].priority {
                batch.swap(j, j - 1);
                j -= 1;
            }
        }
    }
}

impl<const N: usize, B: BlockBackend<N>> BlockDeviceRuntime<N, B> {
    /// A runtime over `backend`, whose size is the device size.
    pub fn with_backend(
        boot_gen: u64,
        device_id: u64,
        backend: B,
        shard_count: usize,
    ) -> Result<Self, BlockError> {
        let device_blocks = backend.blocks();
        if device_blocks < 4 || shard_count == 0 || N == 0 {
            return Err(BlockError::InvalidConfig);
        }
        Ok(Self {
            boot_gen,
            device_id,
            device_blocks,
            shard_count,
            driver_state: DriverState::Active { driver_gen: 1 },
            next_volume_gen: 1,
            next_transfer_id: 1,
            media_error_lba: None,
            backend,
            volumes: FallibleVec::new(),
            budgets: FallibleVec::new(),
            transfers: FallibleVec::new(),
            held_flushes: FallibleVec::new(),
            completions: FallibleVec::new(),
            dispatch_priority_log: FallibleVec::new(),
        })
    }

    pub const fn driver_state(&self) -> DriverState {
        self.driver_state
    }

    /// The backend, for inspection.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    pub fn completions(&self) -> &[BlockCqe] {
        self.completions.as_slice()
    }

    pub fn dispatch_priority_log(&self) -> &[(IoPriority, u64)] {
        self.dispatch_priority_log.as_slice()
    }

    pub fn set_media_error_lba(&mut self, lba: Option<u64>) {
        self.media_error_lba = lba;
    }

    pub fn register_region_budget(
        &mut self,
        region_id: u64,
        ops_limit: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), BlockError> {
        if self
            .budgets
            .as_slice()
            .iter()
            .any(|b| b.region_id == region_id)
        {
            return Err(BlockError::InvalidRegion);
        }
        self.budgets
            .try_push(
                RegionIoBudget {
                    region_id,
                    ops_limit,
                    ops_used: 0,
                },
                budget,
            )
            .map_err(|_| BlockError::OutOfMemory)
    }

    fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
        let a_end = a_start.saturating_add(a_len);
        let b_end = b_start.saturating_add(b_len);
        a_start < b_end && b_start < a_end
    }

    fn has_unretired_transfers(&self) -> bool {
        self.transfers.as_slice().iter().any(|t| !t.retired)
    }

    /// `fos-lnzf` + `fos-r8vi`: Mint or replace a volume capability at `slot_index`!
    /// - Reusing a slot ALWAYS retires the old entry and assigns a strictly higher `volume_gen`!
    /// - Refuses any `VOL_RIGHT_WRITE` grant overlapping an existing live writer (including
    ///   whole-device aliases!) with `ExclusiveWriterConflict`!
    /// - Refuses any writer admission while driver is fenced/quarantined OR any prior transfer
    ///   remains unretired (`fos-r8vi`)!
    #[allow(clippy::too_many_arguments)]
    pub fn mint_or_replace_volume(
        &mut self,
        slot_index: u16,
        start_lba: u64,
        block_count: u64,
        rights: u32,
        writer_owner_id: Option<u64>,
        budget: &mut AllocBudget,
    ) -> Result<VolumeCapability, BlockError> {
        if !matches!(self.driver_state, DriverState::Active { .. }) {
            return Err(BlockError::DriverFencedOrQuarantined);
        }
        let end_lba = start_lba
            .checked_add(block_count)
            .ok_or(BlockError::InvalidConfig)?;
        if block_count == 0 || end_lba > self.device_blocks {
            return Err(BlockError::InvalidConfig);
        }
        let wants_write = (rights & VOL_RIGHT_WRITE) != 0;
        if wants_write && self.has_unretired_transfers() {
            return Err(BlockError::OutstandingTransferNotRetired);
        }
        // Check overlap against every OTHER active volume that holds WRITE (including whole-device alias!).
        if wants_write {
            for v in self.volumes.as_slice() {
                if v.active
                    && !v.revoked
                    && v.slot_index != slot_index
                    && (v.rights & VOL_RIGHT_WRITE) != 0
                    && Self::ranges_overlap(start_lba, block_count, v.start_lba, v.block_count)
                {
                    return Err(BlockError::ExclusiveWriterConflict);
                }
            }
        }
        // Check if reusing an existing active slot: retire old generation!
        if let Some(pos) = self
            .volumes
            .as_slice()
            .iter()
            .position(|v| v.slot_index == slot_index && v.active)
        {
            let prev = self.volumes.as_slice()[pos];
            if prev.quarantined {
                return Err(BlockError::DriverFencedOrQuarantined);
            }
            if let Some(vm) = self.volumes.get_mut(pos) {
                vm.active = false;
                vm.revoked = true;
            }
        }
        let vol_gen = self.next_volume_gen;
        let cap = VolumeCapability {
            boot_gen: self.boot_gen,
            device_id: self.device_id,
            slot_index,
            volume_gen: vol_gen,
            start_lba,
            block_count,
            rights,
            writer_owner_id,
            active: true,
            revoked: false,
            quarantined: false,
        };
        self.volumes
            .try_push(cap, budget)
            .map_err(|_| BlockError::OutOfMemory)?;
        self.next_volume_gen += 1;
        Ok(cap)
    }

    fn lookup_active_volume(&self, slot_index: u16, volume_gen: u64) -> Result<VolumeCapability, BlockStatus> {
        if !matches!(self.driver_state, DriverState::Active { .. }) {
            return Err(BlockStatus::DeviceGone);
        }
        let Some(v) = self
            .volumes
            .as_slice()
            .iter()
            .find(|v| v.slot_index == slot_index && v.active)
            .copied()
        else {
            return Err(BlockStatus::Denied);
        };
        if v.quarantined {
            return Err(BlockStatus::DeviceGone);
        }
        if v.revoked || v.volume_gen != volume_gen {
            return Err(BlockStatus::Denied);
        }
        Ok(v)
    }

    fn charge_region_budget(&mut self, region_id: u64, priority: IoPriority) -> Result<(), BlockStatus> {
        if let Some(bpos) = self
            .budgets
            .as_slice()
            .iter()
            .position(|b| b.region_id == region_id)
        {
            let b = self.budgets.as_slice()[bpos];
            // Cleanup work bypasses ordinary throttle so cancellation/drain completes (`FOS-INV-25`)!
            if priority != IoPriority::Cleanup && b.ops_used >= b.ops_limit {
                return Err(BlockStatus::Throttled);
            }
            if let Some(bm) = self.budgets.get_mut(bpos) {
                bm.ops_used += 1;
            }
        }
        Ok(())
    }

    fn push_cqe(
        &mut self,
        user_data: u64,
        status: BlockStatus,
        error_lba: u64,
        bytes: u32,
        budget: &mut AllocBudget,
    ) -> Result<BlockCqe, BlockError> {
        let cqe = BlockCqe {
            user_data,
            status,
            error_lba,
            bytes_transferred: bytes,
            provenance: EvidenceProvenance::Simulated,
        };
        self.completions
            .try_push(cqe, budget)
            .map_err(|_| BlockError::OutOfMemory)?;
        Ok(cqe)
    }

    /// `fos-bvm7` + `fos-lnzf`: Submit a bounded read SQE into `dest_buf`.
    /// On `OutOfRange` (e.g., 2-block read starting at last permitted block!), returns a CQE with
    /// `BlockStatus::OutOfRange`, exact original `sqe.user_data`, and leaves `dest_buf` UNTOUCHED!
    pub fn submit_read(
        &mut self,
        shard_id: usize,
        sqe: BlockSqe,
        dest_buf: &mut [u8],
        budget: &mut AllocBudget,
    ) -> Result<BlockCqe, BlockError> {
        if shard_id >= self.shard_count || sqe.op != BlockOp::Read {
            return Err(BlockError::InvalidShard);
        }
        let vol = match self.lookup_active_volume(sqe.volume_slot, sqe.volume_gen) {
            Ok(v) => v,
            Err(st) => return self.push_cqe(sqe.user_data, st, 0, 0, budget),
        };
        if (vol.rights & VOL_RIGHT_READ) == 0 {
            return self.push_cqe(sqe.user_data, BlockStatus::Denied, 0, 0, budget);
        }
        if let Err(st) = self.charge_region_budget(sqe.region_id, sqe.priority) {
            return self.push_cqe(sqe.user_data, st, 0, 0, budget);
        }
        // Strict range check BEFORE touching `dest_buf` (`FOS-INV-02`, `fos-bvm7`)!
        let end_rel = match sqe.lba.checked_add(u64::from(sqe.blocks)) {
            Some(e) if sqe.blocks > 0 && e <= vol.block_count => e,
            _ => return self.push_cqe(sqe.user_data, BlockStatus::OutOfRange, sqe.lba, 0, budget),
        };
        let byte_len = (sqe.blocks as usize)
            .checked_mul(N)
            .ok_or(BlockError::InvalidConfig)?;
        if dest_buf.len() < byte_len {
            return self.push_cqe(sqe.user_data, BlockStatus::OutOfRange, sqe.lba, 0, budget);
        }
        for blk_i in 0..(sqe.blocks as u64) {
            let abs_lba = vol.start_lba + sqe.lba + blk_i;
            if self.media_error_lba == Some(abs_lba) {
                return self.push_cqe(
                    sqe.user_data,
                    BlockStatus::MediaError,
                    sqe.lba + blk_i,
                    0,
                    budget,
                );
            }
        }
        let dest = &mut dest_buf[..byte_len];
        if let Err(status) = self
            .backend
            .read_blocks(vol.start_lba + sqe.lba, dest.as_chunks_mut::<N>().0)
        {
            // No device byte stays behind from a refused read.
            dest.fill(0);
            return self.push_cqe(sqe.user_data, device_status(status), sqe.lba, 0, budget);
        }
        let _ = end_rel;
        self.dispatch_priority_log
            .try_push((sqe.priority, sqe.user_data), budget)
            .map_err(|_| BlockError::OutOfMemory)?;
        self.push_cqe(sqe.user_data, BlockStatus::Ok, 0, byte_len as u32, budget)
    }

    /// `fos-gla2` + `fos-r8vi`: Submit a single-block write SQE on `shard_id`.
    /// - If `delay_persistence == true`: acknowledges write completion to host while leaving the
    ///   transfer `persisted_on_media = false`, so any volume `Flush` on ANY shard MUST wait!
    /// - If `leave_in_flight == true`: transfer stays unretired in hardware (`retired = false`)
    ///   to test driver-loss writer fencing (`fos-r8vi`)!
    #[allow(clippy::too_many_arguments)]
    pub fn submit_write_block(
        &mut self,
        shard_id: usize,
        sqe: BlockSqe,
        src_block: [u8; N],
        delay_persistence: bool,
        leave_in_flight: bool,
        budget: &mut AllocBudget,
    ) -> Result<(Option<u64>, Option<BlockCqe>), BlockError> {
        if shard_id >= self.shard_count || sqe.op != BlockOp::Write {
            return Err(BlockError::InvalidShard);
        }
        let driver_gen = match self.driver_state {
            DriverState::Active { driver_gen } => driver_gen,
            _ => {
                let cqe = BlockCqe {
                    user_data: sqe.user_data,
                    status: BlockStatus::DeviceGone,
                    error_lba: 0,
                    bytes_transferred: 0,
                    provenance: EvidenceProvenance::Simulated,
                };
                self.completions
                    .try_push(cqe, budget)
                    .map_err(|_| BlockError::OutOfMemory)?;
                return Ok((None, Some(cqe)));
            }
        };
        let vol = match self.lookup_active_volume(sqe.volume_slot, sqe.volume_gen) {
            Ok(v) => v,
            Err(st) => {
                let cqe = BlockCqe {
                    user_data: sqe.user_data,
                    status: st,
                    error_lba: 0,
                    bytes_transferred: 0,
                    provenance: EvidenceProvenance::Simulated,
                };
                self.completions
                    .try_push(cqe, budget)
                    .map_err(|_| BlockError::OutOfMemory)?;
                return Ok((None, Some(cqe)));
            }
        };
        if (vol.rights & VOL_RIGHT_WRITE) == 0 {
            let cqe = BlockCqe {
                user_data: sqe.user_data,
                status: BlockStatus::Denied,
                error_lba: 0,
                bytes_transferred: 0,
                provenance: EvidenceProvenance::Simulated,
            };
            self.completions
                .try_push(cqe, budget)
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok((None, Some(cqe)));
        }
        if let Err(st) = self.charge_region_budget(sqe.region_id, sqe.priority) {
            let cqe = BlockCqe {
                user_data: sqe.user_data,
                status: st,
                error_lba: 0,
                bytes_transferred: 0,
                provenance: EvidenceProvenance::Simulated,
            };
            self.completions
                .try_push(cqe, budget)
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok((None, Some(cqe)));
        }
        if sqe.blocks != 1 || sqe.lba >= vol.block_count {
            let cqe = BlockCqe {
                user_data: sqe.user_data,
                status: BlockStatus::OutOfRange,
                error_lba: sqe.lba,
                bytes_transferred: 0,
                provenance: EvidenceProvenance::Simulated,
            };
            self.completions
                .try_push(cqe, budget)
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok((None, Some(cqe)));
        }
        let abs_lba = vol.start_lba + sqe.lba;
        let tid = self.next_transfer_id;
        let persisted_now = !delay_persistence && !leave_in_flight;
        let retired_now = !leave_in_flight;
        let ack_now = !leave_in_flight && ((sqe.flags & SQE_FLAG_FUA) == 0 || persisted_now);
        if persisted_now && let Err(status) = self.backend.write_blocks(abs_lba, &[src_block]) {
            // The device answered: nothing is in flight, and nothing is durable.
            let cqe = self.push_cqe(sqe.user_data, device_status(status), sqe.lba, 0, budget)?;
            return Ok((None, Some(cqe)));
        }
        self.transfers
            .try_push(
                InFlightTransfer {
                    transfer_id: tid,
                    shard_id,
                    driver_gen,
                    volume_slot: vol.slot_index,
                    volume_gen: vol.volume_gen,
                    abs_lba,
                    user_data: sqe.user_data,
                    is_write: true,
                    payload: src_block,
                    write_acked_to_host: ack_now,
                    persisted_on_media: persisted_now,
                    retired: retired_now,
                },
                budget,
            )
            .map_err(|_| BlockError::OutOfMemory)?;
        self.next_transfer_id += 1;

        self.dispatch_priority_log
            .try_push((sqe.priority, sqe.user_data), budget)
            .map_err(|_| BlockError::OutOfMemory)?;

        if ack_now {
            let cqe = BlockCqe {
                user_data: sqe.user_data,
                status: BlockStatus::Ok,
                error_lba: 0,
                bytes_transferred: N as u32,
                provenance: EvidenceProvenance::Simulated,
            };
            self.completions
                .try_push(cqe, budget)
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok((Some(tid), Some(cqe)));
        }
        Ok((Some(tid), None))
    }

    /// `fos-gla2`: Submit a volume `Flush` on `shard_id`!
    /// If ANY shard still has an unpersisted write on `(volume_slot, volume_gen)`, HOLDS the Flush
    /// completion (`Ok(None)`) until all delayed shards confirm stability!
    pub fn submit_flush(
        &mut self,
        shard_id: usize,
        sqe: BlockSqe,
        budget: &mut AllocBudget,
    ) -> Result<Option<BlockCqe>, BlockError> {
        if shard_id >= self.shard_count || sqe.op != BlockOp::Flush {
            return Err(BlockError::InvalidShard);
        }
        let vol = match self.lookup_active_volume(sqe.volume_slot, sqe.volume_gen) {
            Ok(v) => v,
            Err(st) => {
                let cqe = BlockCqe {
                    user_data: sqe.user_data,
                    status: st,
                    error_lba: 0,
                    bytes_transferred: 0,
                    provenance: EvidenceProvenance::Simulated,
                };
                self.completions
                    .try_push(cqe, budget)
                    .map_err(|_| BlockError::OutOfMemory)?;
                return Ok(Some(cqe));
            }
        };
        if (vol.rights & VOL_RIGHT_FLUSH) == 0 {
            let cqe = BlockCqe {
                user_data: sqe.user_data,
                status: BlockStatus::Denied,
                error_lba: 0,
                bytes_transferred: 0,
                provenance: EvidenceProvenance::Simulated,
            };
            self.completions
                .try_push(cqe, budget)
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok(Some(cqe));
        }
        let unpersisted = self.transfers.as_slice().iter().any(|t| {
            t.is_write
                && t.volume_slot == vol.slot_index
                && t.volume_gen == vol.volume_gen
                && !t.persisted_on_media
        });
        if unpersisted {
            self.held_flushes
                .try_push(
                    HeldFlush {
                        shard_id,
                        volume_slot: vol.slot_index,
                        volume_gen: vol.volume_gen,
                        user_data: sqe.user_data,
                        completed: false,
                    },
                    budget,
                )
                .map_err(|_| BlockError::OutOfMemory)?;
            return Ok(None);
        }
        let cqe = BlockCqe {
            user_data: sqe.user_data,
            status: BlockStatus::Ok,
            error_lba: 0,
            bytes_transferred: 0,
            provenance: EvidenceProvenance::Simulated,
        };
        self.completions
            .try_push(cqe, budget)
            .map_err(|_| BlockError::OutOfMemory)?;
        Ok(Some(cqe))
    }

    /// `fos-gla2`: Confirm media persistence for delayed transfer `transfer_id`, releasing any
    /// held FUA write completion and held volume `Flush` completions once every shard for that
    /// volume is stable!
    pub fn confirm_shard_persistence(
        &mut self,
        transfer_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<usize, BlockError> {
        if !matches!(self.driver_state, DriverState::Active { .. }) {
            return Err(BlockError::DriverFencedOrQuarantined);
        }
        let pos = self
            .transfers
            .as_slice()
            .iter()
            .position(|t| t.transfer_id == transfer_id)
            .ok_or(BlockError::InvalidTransfer)?;
        let t = self.transfers.as_slice()[pos];
        // A refused write changes nothing here: the transfer stays unpersisted
        // and every flush it holds stays held.
        self.backend
            .write_blocks(t.abs_lba, &[t.payload])
            .map_err(BlockError::Backend)?;
        if !t.write_acked_to_host {
            self.completions
                .try_push(
                    BlockCqe {
                        user_data: t.user_data,
                        status: BlockStatus::Ok,
                        error_lba: 0,
                        bytes_transferred: N as u32,
                        provenance: EvidenceProvenance::Simulated,
                    },
                    budget,
                )
                .map_err(|_| BlockError::OutOfMemory)?;
        }
        if let Some(tm) = self.transfers.get_mut(pos) {
            tm.write_acked_to_host = true;
            tm.persisted_on_media = true;
            tm.retired = true;
        }
        let mut released = 0usize;
        for i in 0..self.held_flushes.len() {
            let hf = self.held_flushes.as_slice()[i];
            if hf.completed
                || hf.volume_slot != t.volume_slot
                || hf.volume_gen != t.volume_gen
            {
                continue;
            }
            let still_unpersisted = self.transfers.as_slice().iter().any(|x| {
                x.is_write
                    && x.volume_slot == hf.volume_slot
                    && x.volume_gen == hf.volume_gen
                    && !x.persisted_on_media
            });
            if !still_unpersisted {
                self.completions
                    .try_push(
                        BlockCqe {
                            user_data: hf.user_data,
                            status: BlockStatus::Ok,
                            error_lba: 0,
                            bytes_transferred: 0,
                            provenance: EvidenceProvenance::Simulated,
                        },
                        budget,
                    )
                    .map_err(|_| BlockError::OutOfMemory)?;
                if let Some(hfm) = self.held_flushes.get_mut(i) {
                    hfm.completed = true;
                }
                released += 1;
            }
        }
        Ok(released)
    }

    /// `fos-r8vi` (`§18.2`, `§11.12`): Lose the block driver with work in flight!
    /// Immediately fences new submissions and revokes all derived volume capabilities!
    pub fn inject_driver_loss(&mut self) -> Result<u64, BlockError> {
        let DriverState::Active { driver_gen } = self.driver_state else {
            return Err(BlockError::DriverFencedOrQuarantined);
        };
        self.driver_state = DriverState::LostFencing {
            fenced_driver_gen: driver_gen,
        };
        for i in 0..self.volumes.len() {
            if self.volumes.as_slice()[i].active
                && let Some(vm) = self.volumes.get_mut(i)
            {
                vm.revoked = true;
            }
        }
        Ok(driver_gen)
    }

    /// `fos-r8vi`: Prove hardware retirement of in-flight transfer `transfer_id` (or quarantine on
    /// uncertain retirement when `retirement_proven == false`!).
    pub fn resolve_fenced_transfer(
        &mut self,
        transfer_id: u64,
        retirement_proven: bool,
    ) -> Result<(), BlockError> {
        let pos = self
            .transfers
            .as_slice()
            .iter()
            .position(|t| t.transfer_id == transfer_id)
            .ok_or(BlockError::InvalidTransfer)?;
        let t = self.transfers.as_slice()[pos];
        if !retirement_proven {
            // Uncertain retirement -> quarantine affected volume AND driver (`§18.2`, `§11.12`)!
            self.driver_state = DriverState::Quarantined;
            for i in 0..self.volumes.len() {
                if self.volumes.as_slice()[i].slot_index == t.volume_slot
                    && let Some(vm) = self.volumes.get_mut(i)
                {
                    vm.quarantined = true;
                }
            }
            return Err(BlockError::DriverFencedOrQuarantined);
        }
        if let Some(tm) = self.transfers.get_mut(pos) {
            tm.retired = true;
        }
        Ok(())
    }

    /// `fos-r8vi`: Admit a restarted successor driver ONLY AFTER the old writer is fenced AND
    /// EVERY outstanding hardware transfer has been proven retired!
    pub fn admit_successor_driver(&mut self) -> Result<u64, BlockError> {
        let DriverState::LostFencing { fenced_driver_gen } = self.driver_state else {
            return Err(BlockError::DriverFencedOrQuarantined);
        };
        if self.has_unretired_transfers() {
            return Err(BlockError::OutstandingTransferNotRetired);
        }
        let next_gen = fenced_driver_gen + 1;
        self.driver_state = DriverState::Active {
            driver_gen: next_gen,
        };
        Ok(next_gen)
    }

    pub fn verify_invariants(&self) -> Result<(), BlockError> {
        // 1. At-most-one active non-revoked WRITE holder per overlapping LBA range!
        let vs = self.volumes.as_slice();
        for (i, a) in vs.iter().enumerate() {
            if !a.active || a.revoked || (a.rights & VOL_RIGHT_WRITE) == 0 {
                continue;
            }
            for b in &vs[(i + 1)..] {
                if b.active
                    && !b.revoked
                    && (b.rights & VOL_RIGHT_WRITE) != 0
                    && Self::ranges_overlap(a.start_lba, a.block_count, b.start_lba, b.block_count)
                {
                    return Err(BlockError::InvariantViolation(
                        "two active writers overlap on same LBA range (§18.2)",
                    ));
                }
            }
        }
        // 2. No completed Flush may precede an unpersisted write on the same volume!
        for hf in self.held_flushes.as_slice() {
            if hf.completed {
                let unpersisted = self.transfers.as_slice().iter().any(|t| {
                    t.is_write
                        && t.volume_slot == hf.volume_slot
                        && t.volume_gen == hf.volume_gen
                        && !t.persisted_on_media
                });
                if unpersisted {
                    return Err(BlockError::InvariantViolation(
                        "volume flush completed before delayed shard confirmed stability (fos-gla2)",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// A backend refusal as `blockd` reports it: a device that is gone stays
/// gone, and anything else is a media error at the request's first block.
fn device_status(status: BlockStatus) -> BlockStatus {
    match status {
        BlockStatus::DeviceGone => BlockStatus::DeviceGone,
        _ => BlockStatus::MediaError,
    }
}
