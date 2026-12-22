//! Recovery credit binding, block-boundary provenance inspection, write/flush trace
//! observation, and fail-closed recovery evidence judge (`STO.05` `fos-0268x`, `STO.10` `fos-vptb5`).
//!
//! Ensures model-only booleans (`FRNKEXT4`) can NEVER grant real-root, independent-recovery,
//! or served-campaign credit, while retaining every model check with its own explicit verdict
//! and binding served-filesystem recovery credit strictly to the actual backend, on-disk
//! block-boundary format, image lineage, mount generation, operation ID, serving PID, block
//! owner failure domain, observed write/flush cut sequence, and independent read-only reader.
#![forbid(unsafe_code)]

use crate::device::{BLOCK_SIZE, FfsdError};
use crate::ext4::{EXT4_MAGIC_OFFSET, EXT4_SUPER_MAGIC};
use crate::ext4_fs::{
    BGDT_BLOCK, BLOCK_BITMAP_BLOCK, EXT4_BLOCKS_PER_GROUP, EXT4_FEATURE_INCOMPAT_EXTENTS,
    EXT4_FEATURE_INCOMPAT_FILETYPE, EXT4_FEATURE_RO_COMPAT_LARGE_FILE, EXT4_INODE_SIZE,
    EXT4_INODES_PER_GROUP, EXT4_MAGIC, EXT4_SB_OFFSET, INODE_BITMAP_BLOCK, INODE_TABLE_START_BLOCK,
    MIN_VOLUME_BLOCKS,
};
use crate::server::json_escape;
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Selected filesystem backend identity derived directly from code under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendEngine {
    /// Modeled `FRNKEXT4` journaled image engine (`crates/services/ffsd/src/ext4.rs`).
    ModelFrnkExt4,
    /// Real 4 KiB extent-based ext4 engine (`crates/services/ffsd/src/ext4_fs.rs`).
    ServedExt4Fs,
    /// Future native `ffs-core` backend behind `blockd` (`fos-by1f` / `UCR-37`).
    FfsCoreExt4,
}

impl BackendEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ModelFrnkExt4 => "ffsd-model-frnkext4",
            Self::ServedExt4Fs => "ffsd-ext4-fs",
            Self::FfsCoreExt4 => "ffs-core-ext4",
        }
    }

    pub fn expected_format_id(self) -> &'static str {
        match self {
            Self::ModelFrnkExt4 => "model-frnkext4",
            Self::ServedExt4Fs | Self::FfsCoreExt4 => "ext4-extent-4k-0xef53",
        }
    }

    pub fn expected_features(self) -> &'static str {
        match self {
            Self::ModelFrnkExt4 => "frnkext4-journal-ring-blake3,no-ext4-bgdt",
            Self::ServedExt4Fs => "extents,filetype,large_file,single-group-4k,no-journal",
            Self::FfsCoreExt4 => "extents,filetype,large_file,jbd2,ucr37",
        }
    }

    pub fn is_model_only(self) -> bool {
        matches!(self, Self::ModelFrnkExt4)
    }

    /// Passing the hosted server or model engine alone can NEVER qualify the G1 root.
    pub fn can_qualify_g1_root(self, embedding: EmbeddingKind) -> bool {
        matches!((self, embedding), (Self::FfsCoreExt4, EmbeddingKind::Native))
    }
}

/// Execution embedding separating Simulated, Hosted, and Native evidence (Doctrine C5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddingKind {
    Simulated,
    Hosted,
    Native,
}

impl EmbeddingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "Simulated",
            Self::Hosted => "Hosted",
            Self::Native => "Native",
        }
    }
}

/// Persistence behavior profile of a served ext4 backing adapter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PersistenceProfile {
    /// Honest durable persistence: write dirty blocks and `File::sync_all()`.
    #[default]
    HonestSyncAll,
    /// Dishonest primary: acknowledges mutations from volatile state without flushing durable platter.
    DishonestDropFlushes,
    /// Skipped flush: records block writes with outstanding sync debt and omits the flush barrier.
    SkipFlush,
}

impl PersistenceProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HonestSyncAll => "honest",
            Self::DishonestDropFlushes => "dishonest-drop-flush",
            Self::SkipFlush => "skip-flush",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "honest" | "honest-sync-all" => Some(Self::HonestSyncAll),
            "dishonest-drop-flush" | "dishonest" => Some(Self::DishonestDropFlushes),
            "skip-flush" => Some(Self::SkipFlush),
            _ => None,
        }
    }
}

/// Independent block-boundary inspection result derived purely from raw disk bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectedBlockFormat {
    ModelFrnkExt4 {
        mount_gen: u64,
        block_size: u32,
        block_count: u32,
        total_bytes: usize,
    },
    StandardExt4Extent4k {
        block_count: u32,
        inode_count: u32,
        volume_name: String,
        uuid_hex: String,
        feature_compat: u32,
        feature_incompat: u32,
        feature_ro_compat: u32,
        total_bytes: usize,
    },
    UnknownOrCorrupt {
        reason: String,
        total_bytes: usize,
    },
}

impl DetectedBlockFormat {
    pub fn format_id(&self) -> &'static str {
        match self {
            Self::ModelFrnkExt4 { .. } => "model-frnkext4",
            Self::StandardExt4Extent4k { .. } => "ext4-extent-4k-0xef53",
            Self::UnknownOrCorrupt { .. } => "unknown-or-corrupt",
        }
    }

    pub fn geometry_tag(&self) -> String {
        match self {
            Self::ModelFrnkExt4 {
                block_size,
                block_count,
                total_bytes,
                ..
            } => format!("model-frnkext4:bs={block_size}:blocks={block_count}:bytes={total_bytes}"),
            Self::StandardExt4Extent4k {
                block_count,
                inode_count,
                total_bytes,
                ..
            } => format!(
                "ext4-extent-4k:bs={BLOCK_SIZE}:blocks={block_count}:inodes={inode_count}:bytes={total_bytes}"
            ),
            Self::UnknownOrCorrupt { total_bytes, .. } => {
                format!("unknown:bytes={total_bytes}")
            }
        }
    }

    pub fn features_string(&self) -> String {
        match self {
            Self::ModelFrnkExt4 { .. } => {
                BackendEngine::ModelFrnkExt4.expected_features().to_owned()
            }
            Self::StandardExt4Extent4k {
                feature_compat,
                feature_incompat,
                feature_ro_compat,
                ..
            } => {
                let mut parts = Vec::new();
                if (*feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) != 0 {
                    parts.push("extents");
                }
                if (*feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE) != 0 {
                    parts.push("filetype");
                }
                if (*feature_ro_compat & EXT4_FEATURE_RO_COMPAT_LARGE_FILE) != 0 {
                    parts.push("large_file");
                }
                parts.push("single-group-4k");
                if (*feature_compat & 0x0004) != 0 {
                    parts.push("jbd2");
                } else {
                    parts.push("no-journal");
                }
                parts.join(",")
            }
            Self::UnknownOrCorrupt { .. } => "unknown".to_owned(),
        }
    }
}

/// Independently inspect raw image bytes at the block boundary without calling either
/// `Ext4Volume::open_bytes` or `recover_ext4_image`.
pub fn inspect_block_boundary(raw: &[u8]) -> DetectedBlockFormat {
    if raw.len() < BLOCK_SIZE * 2 || !raw.len().is_multiple_of(BLOCK_SIZE) {
        return DetectedBlockFormat::UnknownOrCorrupt {
            reason: format!("unaligned or truncated image length {}", raw.len()),
            total_bytes: raw.len(),
        };
    }
    let block_count = (raw.len() / BLOCK_SIZE) as u32;
    let sb_blk = &raw[0..BLOCK_SIZE];

    // Check modeled `FRNKEXT4` header first (block 0 bytes 0..8).
    if &sb_blk[0..8] == b"FRNKEXT4" {
        let magic = u16::from_le_bytes([sb_blk[EXT4_MAGIC_OFFSET], sb_blk[EXT4_MAGIC_OFFSET + 1]]);
        if magic != EXT4_SUPER_MAGIC {
            return DetectedBlockFormat::UnknownOrCorrupt {
                reason: format!("FRNKEXT4 header with bad magic 0x{magic:04x}"),
                total_bytes: raw.len(),
            };
        }
        let mount_gen = u64::from_le_bytes(sb_blk[8..16].try_into().unwrap_or([0u8; 8]));
        let block_size = u32::from_le_bytes(sb_blk[16..20].try_into().unwrap_or([0u8; 4]));
        return DetectedBlockFormat::ModelFrnkExt4 {
            mount_gen,
            block_size,
            block_count,
            total_bytes: raw.len(),
        };
    }

    // Check standard 4 KiB extent-based ext4 superblock at offset 1024 + BGDT in block 1.
    let sb = &sb_blk[EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
    let magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
    if magic != EXT4_MAGIC {
        return DetectedBlockFormat::UnknownOrCorrupt {
            reason: format!("invalid ext4 superblock magic 0x{magic:04x}"),
            total_bytes: raw.len(),
        };
    }
    let sb_inodes = u32::from_le_bytes(sb[0x00..0x04].try_into().unwrap_or([0u8; 4]));
    let sb_blocks = u32::from_le_bytes(sb[0x04..0x08].try_into().unwrap_or([0u8; 4]));
    let first_data_block = u32::from_le_bytes(sb[0x14..0x18].try_into().unwrap_or([0u8; 4]));
    let log_block_size = u32::from_le_bytes(sb[0x18..0x1C].try_into().unwrap_or([0u8; 4]));
    let blocks_per_group = u32::from_le_bytes(sb[0x20..0x24].try_into().unwrap_or([0u8; 4]));
    let inodes_per_group = u32::from_le_bytes(sb[0x28..0x2C].try_into().unwrap_or([0u8; 4]));
    let inode_size = usize::from(u16::from_le_bytes([sb[0x58], sb[0x59]]));
    let feature_compat = u32::from_le_bytes(sb[0x5C..0x60].try_into().unwrap_or([0u8; 4]));
    let feature_incompat = u32::from_le_bytes(sb[0x60..0x64].try_into().unwrap_or([0u8; 4]));
    let feature_ro_compat = u32::from_le_bytes(sb[0x64..0x68].try_into().unwrap_or([0u8; 4]));
    let supported_incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS;

    if block_count < MIN_VOLUME_BLOCKS
        || log_block_size != 2
        || first_data_block != 0
        || sb_blocks != block_count
        || sb_inodes != EXT4_INODES_PER_GROUP
        || blocks_per_group != EXT4_BLOCKS_PER_GROUP
        || inodes_per_group != EXT4_INODES_PER_GROUP
        || inode_size != EXT4_INODE_SIZE
        || feature_incompat != supported_incompat
        || (feature_ro_compat & !EXT4_FEATURE_RO_COMPAT_LARGE_FILE) != 0
        || (feature_compat & 0x0004) != 0
    {
        return DetectedBlockFormat::UnknownOrCorrupt {
            reason: format!(
                "unsupported ext4 geometry blocks={sb_blocks}/{block_count} inodes={sb_inodes} log_bs={log_block_size} isize={inode_size} incompat=0x{feature_incompat:x}"
            ),
            total_bytes: raw.len(),
        };
    }

    let bg = &raw[(BGDT_BLOCK as usize) * BLOCK_SIZE..(BGDT_BLOCK as usize + 1) * BLOCK_SIZE];
    let bg_bb = u32::from_le_bytes(bg[0x00..0x04].try_into().unwrap_or([0u8; 4]));
    let bg_ib = u32::from_le_bytes(bg[0x04..0x08].try_into().unwrap_or([0u8; 4]));
    let bg_it = u32::from_le_bytes(bg[0x08..0x0C].try_into().unwrap_or([0u8; 4]));
    if bg_bb != BLOCK_BITMAP_BLOCK || bg_ib != INODE_BITMAP_BLOCK || bg_it != INODE_TABLE_START_BLOCK
    {
        return DetectedBlockFormat::UnknownOrCorrupt {
            reason: format!("unexpected BGDT pointers bb={bg_bb} ib={bg_ib} it={bg_it}"),
            total_bytes: raw.len(),
        };
    }

    let name_end = sb[0x78..0x88].iter().position(|&b| b == 0).unwrap_or(16);
    let volume_name = String::from_utf8_lossy(&sb[0x78..0x78 + name_end]).to_string();
    let uuid_hex = crate::server::encode_hex(&sb[0x68..0x78]);

    DetectedBlockFormat::StandardExt4Extent4k {
        block_count: sb_blocks,
        inode_count: sb_inodes,
        volume_name,
        uuid_hex,
        feature_compat,
        feature_incompat,
        feature_ro_compat,
        total_bytes: raw.len(),
    }
}

/// Kind of recorded block-boundary event emitted by a serving adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceEventKind {
    WriteBlock,
    Flush,
}

impl TraceEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WriteBlock => "write_block",
            Self::Flush => "flush",
        }
    }
}

/// One attributed block write or flush boundary observed directly from the serving adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTraceEvent {
    pub seq: usize,
    pub kind: TraceEventKind,
    pub lba: Option<u64>,
    pub byte_len: usize,
    pub pre_block_digest: Option<String>,
    pub post_block_digest: Option<String>,
    /// Full 4 KiB post-write bytes retained in memory (and hex-encoded in JSONL trace files)
    /// so any observed cut `1..=N` can be materialized and checked independently.
    pub post_block_bytes: Option<Vec<u8>>,
    pub flushed_durably: bool,
    pub sync_debt: usize,
    pub op_id: String,
    pub client_id: String,
    pub op_name: String,
    pub mount_gen: u64,
    pub owner_pid: u32,
    pub block_owner_device_id: String,
    pub durable_prefix_digest: String,
}

impl BlockTraceEvent {
    pub fn canonical_chain_input(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.seq,
            self.kind.as_str(),
            self.lba.map_or_else(|| "-".to_owned(), |v| v.to_string()),
            self.byte_len,
            self.pre_block_digest.as_deref().unwrap_or("-"),
            self.post_block_digest.as_deref().unwrap_or("-"),
            self.flushed_durably,
            self.sync_debt,
            self.op_id,
            self.client_id,
            self.op_name,
            self.mount_gen,
            self.owner_pid,
            self.block_owner_device_id,
            self.durable_prefix_digest,
        )
    }

    pub fn to_jsonl_line(&self, include_block_hex: bool) -> String {
        let mut out = format!(
            "{{\"record\":\"event\",\"seq\":{},\"kind\":\"{}\",\"byte_len\":{},\"flushed_durably\":{},\"sync_debt\":{},\"op_id\":\"{}\",\"client_id\":\"{}\",\"op_name\":\"{}\",\"mount_gen\":{},\"owner_pid\":{},\"device_id\":\"{}\",\"durable_prefix_digest\":\"{}\"",
            self.seq,
            self.kind.as_str(),
            self.byte_len,
            self.flushed_durably,
            self.sync_debt,
            json_escape(&self.op_id),
            json_escape(&self.client_id),
            json_escape(&self.op_name),
            self.mount_gen,
            self.owner_pid,
            json_escape(&self.block_owner_device_id),
            json_escape(&self.durable_prefix_digest),
        );
        if let Some(lba) = self.lba {
            out.push_str(&format!(",\"lba\":{lba}"));
        }
        if let Some(ref pre) = self.pre_block_digest {
            out.push_str(&format!(",\"pre_block_digest\":\"{}\"", json_escape(pre)));
        }
        if let Some(ref post) = self.post_block_digest {
            out.push_str(&format!(",\"post_block_digest\":\"{}\"", json_escape(post)));
        }
        if include_block_hex && let Some(ref bytes) = self.post_block_bytes {
            out.push_str(&format!(
                ",\"post_block_hex\":\"{}\"",
                crate::server::encode_hex(bytes)
            ));
        }
        out.push('}');
        out
    }
}

/// Complete observed write/flush stream bound to a specific serving adapter instance & base image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedBlockStream {
    pub source_revision: String,
    pub engine: BackendEngine,
    pub features: String,
    pub transport: String,
    pub embedding: EmbeddingKind,
    pub persistence_profile: PersistenceProfile,
    pub format_id: String,
    pub geometry_tag: String,
    pub owner_pid: u32,
    pub block_owner_device_id: String,
    pub mount_gen: u64,
    pub base_image_digest: String,
    pub events: Vec<BlockTraceEvent>,
    pub stream_digest: String,
}

impl ObservedBlockStream {
    pub fn recompute_stream_digest(&self) -> String {
        let mut acc = format!(
            "HEADER|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            self.source_revision,
            self.engine.as_str(),
            self.features,
            self.transport,
            self.embedding.as_str(),
            self.persistence_profile.as_str(),
            self.format_id,
            self.geometry_tag,
            self.owner_pid,
            self.block_owner_device_id,
            self.mount_gen,
            self.base_image_digest,
        );
        for ev in &self.events {
            acc.push_str(&ev.canonical_chain_input());
            acc.push('\n');
        }
        blake3_hex(acc.as_bytes())
    }

    pub fn write_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.kind == TraceEventKind::WriteBlock)
            .count()
    }

    pub fn flush_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.kind == TraceEventKind::Flush)
            .count()
    }

    pub fn current_sync_debt(&self) -> usize {
        self.events.last().map_or(0, |e| e.sync_debt)
    }

    pub fn header_jsonl_line(&self) -> String {
        format!(
            "{{\"record\":\"header\",\"source_revision\":\"{}\",\"engine\":\"{}\",\"features\":\"{}\",\"transport\":\"{}\",\"embedding\":\"{}\",\"persistence_profile\":\"{}\",\"format\":\"{}\",\"geometry\":\"{}\",\"owner_pid\":{},\"device_id\":\"{}\",\"mount_gen\":{},\"base_image_digest\":\"{}\"}}",
            json_escape(&self.source_revision),
            json_escape(self.engine.as_str()),
            json_escape(&self.features),
            json_escape(&self.transport),
            json_escape(self.embedding.as_str()),
            json_escape(self.persistence_profile.as_str()),
            json_escape(&self.format_id),
            json_escape(&self.geometry_tag),
            self.owner_pid,
            json_escape(&self.block_owner_device_id),
            self.mount_gen,
            json_escape(&self.base_image_digest),
        )
    }

    /// Deterministically materialize the EXACT durable disk bytes at observed cut `cut_index`
    /// (`0..=self.events.len()`) starting from `base_image_bytes`, verifying BOTH the per-LBA
    /// `pre_block_digest` -> `post_block_digest` causal chain AND every intermediate
    /// `durable_prefix_digest` so an earlier spliced write can NEVER hide behind a later overwrite.
    pub fn materialize_durable_cut(
        &self,
        base_image_bytes: &[u8],
        cut_index: usize,
    ) -> Result<Vec<u8>, FfsdError> {
        if cut_index > self.events.len() {
            return Err(FfsdError::OutOfBounds(cut_index as u64));
        }
        if base_image_bytes.len() < BLOCK_SIZE || !base_image_bytes.len().is_multiple_of(BLOCK_SIZE)
        {
            return Err(FfsdError::CorruptSuperblock(
                "invalid base image length for cut materialization".into(),
            ));
        }
        let mut durable = base_image_bytes.to_vec();
        let mut volatile = base_image_bytes.to_vec();
        let mut pending: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut durable_digest = blake3_hex(&durable);
        for ev in self.events.iter().take(cut_index) {
            match ev.kind {
                TraceEventKind::WriteBlock => {
                    let Some(lba) = ev.lba else {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} missing LBA",
                            ev.seq
                        )));
                    };
                    let Some(ref bytes) = ev.post_block_bytes else {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} missing block payload for cut replay",
                            ev.seq
                        )));
                    };
                    if bytes.len() != BLOCK_SIZE {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} invalid block payload length {}",
                            ev.seq,
                            bytes.len()
                        )));
                    }
                    let start = (lba as usize)
                        .checked_mul(BLOCK_SIZE)
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    if start + BLOCK_SIZE > durable.len() {
                        return Err(FfsdError::OutOfBounds(lba));
                    }
                    let expected_pre = blake3_hex(&volatile[start..start + BLOCK_SIZE]);
                    if ev.pre_block_digest.as_deref() != Some(expected_pre.as_str()) {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} pre_block_digest chain broken at lba {lba}",
                            ev.seq
                        )));
                    }
                    if blake3_hex(bytes) != ev.post_block_digest.as_deref().unwrap_or("") {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} payload digest mismatch",
                            ev.seq
                        )));
                    }
                    if ev.durable_prefix_digest != durable_digest {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} durable_prefix_digest mismatch",
                            ev.seq
                        )));
                    }
                    volatile[start..start + BLOCK_SIZE].copy_from_slice(bytes);
                    pending.insert(start, bytes.clone());
                }
                TraceEventKind::Flush => {
                    if ev.flushed_durably {
                        for (start, blk) in std::mem::take(&mut pending) {
                            durable[start..start + BLOCK_SIZE].copy_from_slice(&blk);
                        }
                        durable_digest = blake3_hex(&durable);
                    }
                    if ev.durable_prefix_digest != durable_digest {
                        return Err(FfsdError::OracleViolation(format!(
                            "flush event {} durable_prefix_digest mismatch",
                            ev.seq
                        )));
                    }
                }
            }
        }
        Ok(durable)
    }

    /// Compute the exact `blake3_hex` durable image digest for every cut `1..=self.events.len()`
    /// in one linear pass (isomorphic to calling [`Self::materialize_durable_cut`] for each cut).
    pub fn durable_cut_digests_all(
        &self,
        base_image_bytes: &[u8],
    ) -> Result<Vec<String>, FfsdError> {
        if base_image_bytes.len() < BLOCK_SIZE || !base_image_bytes.len().is_multiple_of(BLOCK_SIZE)
        {
            return Err(FfsdError::CorruptSuperblock(
                "invalid base image length for cut materialization".into(),
            ));
        }
        let mut durable = base_image_bytes.to_vec();
        let mut volatile = base_image_bytes.to_vec();
        let mut pending: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut durable_digest = blake3_hex(&durable);
        let mut digests = Vec::with_capacity(self.events.len());
        for ev in &self.events {
            match ev.kind {
                TraceEventKind::WriteBlock => {
                    let Some(lba) = ev.lba else {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} missing LBA",
                            ev.seq
                        )));
                    };
                    let Some(ref bytes) = ev.post_block_bytes else {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} missing block payload for cut replay",
                            ev.seq
                        )));
                    };
                    if bytes.len() != BLOCK_SIZE {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} invalid block payload length {}",
                            ev.seq,
                            bytes.len()
                        )));
                    }
                    let start = (lba as usize)
                        .checked_mul(BLOCK_SIZE)
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    if start + BLOCK_SIZE > durable.len() {
                        return Err(FfsdError::OutOfBounds(lba));
                    }
                    let expected_pre = blake3_hex(&volatile[start..start + BLOCK_SIZE]);
                    if ev.pre_block_digest.as_deref() != Some(expected_pre.as_str()) {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} pre_block_digest chain broken at lba {lba}",
                            ev.seq
                        )));
                    }
                    if blake3_hex(bytes) != ev.post_block_digest.as_deref().unwrap_or("") {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} payload digest mismatch",
                            ev.seq
                        )));
                    }
                    if ev.durable_prefix_digest != durable_digest {
                        return Err(FfsdError::OracleViolation(format!(
                            "write event {} durable_prefix_digest mismatch",
                            ev.seq
                        )));
                    }
                    volatile[start..start + BLOCK_SIZE].copy_from_slice(bytes);
                    pending.insert(start, bytes.clone());
                }
                TraceEventKind::Flush => {
                    if ev.flushed_durably && !pending.is_empty() {
                        for (start, blk) in std::mem::take(&mut pending) {
                            durable[start..start + BLOCK_SIZE].copy_from_slice(&blk);
                        }
                        durable_digest = blake3_hex(&durable);
                    }
                    if ev.durable_prefix_digest != durable_digest {
                        return Err(FfsdError::OracleViolation(format!(
                            "flush event {} durable_prefix_digest mismatch",
                            ev.seq
                        )));
                    }
                }
            }
            digests.push(durable_digest.clone());
        }
        Ok(digests)
    }
}

/// Live write/flush observer attached to `Ext4Volume` so every serving adapter mutation
/// emits attributed block-boundary events without changing the durable ext4 format.
#[derive(Clone, Debug)]
pub struct BlockTraceRecorder {
    stream: ObservedBlockStream,
    trace_file_path: Option<PathBuf>,
    include_block_hex: bool,
    pending_unflushed: usize,
    durable_image_digest: String,
}

impl BlockTraceRecorder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source_revision: impl Into<String>,
        engine: BackendEngine,
        transport: impl Into<String>,
        embedding: EmbeddingKind,
        persistence_profile: PersistenceProfile,
        block_owner_device_id: impl Into<String>,
        mount_gen: u64,
        base_image_bytes: &[u8],
        trace_file_path: Option<PathBuf>,
        include_block_hex: bool,
    ) -> Result<Self, FfsdError> {
        let detected = inspect_block_boundary(base_image_bytes);
        let base_digest = blake3_hex(base_image_bytes);
        let mut stream = ObservedBlockStream {
            source_revision: source_revision.into(),
            engine,
            features: detected.features_string(),
            transport: transport.into(),
            embedding,
            persistence_profile,
            format_id: detected.format_id().to_owned(),
            geometry_tag: detected.geometry_tag(),
            owner_pid: std::process::id(),
            block_owner_device_id: block_owner_device_id.into(),
            mount_gen,
            base_image_digest: base_digest.clone(),
            events: Vec::new(),
            stream_digest: String::new(),
        };
        stream.stream_digest = stream.recompute_stream_digest();

        if let Some(ref path) = trace_file_path {
            let mut f = File::create(path).map_err(|e| FfsdError::Io(e.to_string()))?;
            writeln!(f, "{}", stream.header_jsonl_line())
                .map_err(|e| FfsdError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
        }

        Ok(Self {
            stream,
            trace_file_path,
            include_block_hex,
            pending_unflushed: 0,
            durable_image_digest: base_digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_write_block(
        &mut self,
        lba: u64,
        pre_block: &[u8; BLOCK_SIZE],
        post_block: &[u8; BLOCK_SIZE],
        op_id: &str,
        client_id: &str,
        op_name: &str,
        mount_gen: u64,
    ) -> Result<(), FfsdError> {
        self.pending_unflushed += 1;
        let ev = BlockTraceEvent {
            seq: self.stream.events.len() + 1,
            kind: TraceEventKind::WriteBlock,
            lba: Some(lba),
            byte_len: BLOCK_SIZE,
            pre_block_digest: Some(blake3_hex(pre_block)),
            post_block_digest: Some(blake3_hex(post_block)),
            post_block_bytes: Some(post_block.to_vec()),
            flushed_durably: false,
            sync_debt: self.pending_unflushed,
            op_id: op_id.to_owned(),
            client_id: client_id.to_owned(),
            op_name: op_name.to_owned(),
            mount_gen,
            owner_pid: self.stream.owner_pid,
            block_owner_device_id: self.stream.block_owner_device_id.clone(),
            durable_prefix_digest: self.durable_image_digest.clone(),
        };
        self.append_event(ev)
    }

    pub fn record_flush(
        &mut self,
        flushed_durably: bool,
        new_durable_digest: String,
        op_id: &str,
        client_id: &str,
        op_name: &str,
        mount_gen: u64,
    ) -> Result<(), FfsdError> {
        if flushed_durably {
            self.pending_unflushed = 0;
            self.durable_image_digest = new_durable_digest;
        }
        let ev = BlockTraceEvent {
            seq: self.stream.events.len() + 1,
            kind: TraceEventKind::Flush,
            lba: None,
            byte_len: 0,
            pre_block_digest: None,
            post_block_digest: None,
            post_block_bytes: None,
            flushed_durably,
            sync_debt: self.pending_unflushed,
            op_id: op_id.to_owned(),
            client_id: client_id.to_owned(),
            op_name: op_name.to_owned(),
            mount_gen,
            owner_pid: self.stream.owner_pid,
            block_owner_device_id: self.stream.block_owner_device_id.clone(),
            durable_prefix_digest: self.durable_image_digest.clone(),
        };
        self.append_event(ev)
    }

    fn append_event(&mut self, ev: BlockTraceEvent) -> Result<(), FfsdError> {
        if let Some(ref path) = self.trace_file_path {
            let mut f = OpenOptions::new()
                .append(true)
                .open(path)
                .map_err(|e| FfsdError::Io(e.to_string()))?;
            writeln!(f, "{}", ev.to_jsonl_line(self.include_block_hex))
                .map_err(|e| FfsdError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
        }
        self.stream.events.push(ev);
        self.stream.stream_digest = self.stream.recompute_stream_digest();
        Ok(())
    }

    pub fn stream(&self) -> &ObservedBlockStream {
        &self.stream
    }

    pub fn durable_image_digest(&self) -> &str {
        &self.durable_image_digest
    }

    pub fn sync_debt(&self) -> usize {
        self.pending_unflushed
    }

    pub fn trace_file_path(&self) -> Option<&Path> {
        self.trace_file_path.as_deref()
    }
}

/// Classification of the reader that inspected the cut image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderKind {
    /// Same implementation / copy of the producer decoder (NEVER counts as independent!).
    ProducerDecoder,
    /// Separate-process clean-room read-only ext4 parser over raw disk bytes.
    CrossProcessSpecObserver,
    /// Real external `e2fsprogs` (`e2fsck -fn` + `debugfs`) read-only verification.
    ExternalE2fsprogs,
    /// Real external kernel read-only mount (`mount -o ro,noload`).
    ExternalKernelMount,
}

impl ReaderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProducerDecoder => "producer_decoder",
            Self::CrossProcessSpecObserver => "cross_process_spec_observer",
            Self::ExternalE2fsprogs => "external_e2fsprogs",
            Self::ExternalKernelMount => "external_kernel_mount",
        }
    }

    pub fn is_independent(self) -> bool {
        !matches!(self, Self::ProducerDecoder)
    }

    pub fn is_external_tool(self) -> bool {
        matches!(self, Self::ExternalE2fsprogs | Self::ExternalKernelMount)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Passed,
    Failed,
    DidNotRun,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::DidNotRun => "did_not_run",
        }
    }
}

/// Output from a recovery reader bound to a specific image digest and source revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentReaderReport {
    pub reader_kind: ReaderKind,
    pub reader_tool: String,
    pub status: CheckStatus,
    pub reason: Option<String>,
    pub source_revision: String,
    pub image_digest: String,
    pub detected_format: String,
    pub structural_valid: bool,
    pub recovered_files: BTreeMap<String, Vec<u8>>,
}

/// Bounded offline research comparison limits (`fos-0268x` AC #8 — never silent truncation).
pub const MAX_OFFLINE_ATTEMPTS: usize = 32;
pub const MAX_OFFLINE_TRACE_EVENTS: usize = 64;
pub const MAX_OFFLINE_PREFIXES: usize = 64;

/// Outcome of an independently observed client attempt (`fos-0268x` AC #5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientAttemptOutcome {
    /// First successful execution that committed a new logical effect.
    #[default]
    Applied,
    /// Exact idempotent retry reusing the original result with zero new effect.
    ReplayedRetry,
    /// Rejected `IDEMPOTENCY_CONFLICT` (same key, changed request) with zero mutation.
    Conflict,
    /// Rejected `STALE_GENERATION` with zero mutation.
    StaleGeneration,
    /// Other refusal with zero mutation.
    Refused,
}

impl ClientAttemptOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::ReplayedRetry => "replayed_retry",
            Self::Conflict => "conflict",
            Self::StaleGeneration => "stale_generation",
            Self::Refused => "refused",
        }
    }
}

/// One client-observed acknowledged mutation or attempt bound to `(mount_gen, client_id, op_id)`
/// and its full request parameters (`fos-0268x` AC #4-#5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAckRecord {
    pub op_id: String,
    pub client_id: String,
    pub mount_gen: u64,
    pub path: String,
    pub expected_content: Option<Vec<u8>>,
    pub sync_acknowledged: bool,
    pub op_name: Option<String>,
    pub dst_path: Option<String>,
    pub byte_len: Option<usize>,
    pub flags: String,
    pub outcome: ClientAttemptOutcome,
    pub invoke_order: Option<u64>,
    pub complete_order: Option<u64>,
}

impl ClientAckRecord {
    /// Construct a standard file-write acknowledgement record.
    pub fn file_write(
        op_id: impl Into<String>,
        client_id: impl Into<String>,
        mount_gen: u64,
        path: impl Into<String>,
        content: Vec<u8>,
        sync_acknowledged: bool,
    ) -> Self {
        let len = content.len();
        Self {
            op_id: op_id.into(),
            client_id: client_id.into(),
            mount_gen,
            path: path.into(),
            expected_content: Some(content),
            sync_acknowledged,
            op_name: Some("write".to_owned()),
            dst_path: None,
            byte_len: Some(len),
            flags: String::new(),
            outcome: ClientAttemptOutcome::Applied,
            invoke_order: None,
            complete_order: None,
        }
    }

    /// Construct a rename (`mv`) acknowledgement record (`src -> dst`).
    pub fn rename(
        op_id: impl Into<String>,
        client_id: impl Into<String>,
        mount_gen: u64,
        src_path: impl Into<String>,
        dst_path: impl Into<String>,
        sync_acknowledged: bool,
    ) -> Self {
        Self {
            op_id: op_id.into(),
            client_id: client_id.into(),
            mount_gen,
            path: src_path.into(),
            expected_content: None,
            sync_acknowledged,
            op_name: Some("mv".to_owned()),
            dst_path: Some(dst_path.into()),
            byte_len: Some(0),
            flags: String::new(),
            outcome: ClientAttemptOutcome::Applied,
            invoke_order: None,
            complete_order: None,
        }
    }

    /// Construct an explicit `fsync` acknowledgement record (retained even when changing no file).
    pub fn fsync(op_id: impl Into<String>, client_id: impl Into<String>, mount_gen: u64) -> Self {
        Self {
            op_id: op_id.into(),
            client_id: client_id.into(),
            mount_gen,
            path: String::new(),
            expected_content: None,
            sync_acknowledged: true,
            op_name: Some("fsync".to_owned()),
            dst_path: None,
            byte_len: Some(0),
            flags: String::new(),
            outcome: ClientAttemptOutcome::Applied,
            invoke_order: None,
            complete_order: None,
        }
    }

    pub fn effective_byte_len(&self) -> usize {
        self.byte_len
            .unwrap_or_else(|| self.expected_content.as_ref().map_or(0, Vec::len))
    }

    pub fn content_digest(&self) -> Option<String> {
        self.expected_content.as_deref().map(blake3_hex)
    }

    /// Full canonical joint tuple used for exact multiset comparison and V2 receipt binding.
    /// Never leaks raw payload bytes (uses BLAKE3 digest + length).
    pub fn canonical_joint_tuple(&self, resolved_op_name: &str) -> String {
        let dst = self.dst_path.as_deref().unwrap_or("-");
        let dig = self.content_digest().unwrap_or_else(|| "-".to_owned());
        let len = self.effective_byte_len();
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.mount_gen,
            self.client_id,
            self.op_id,
            resolved_op_name,
            self.path,
            dst,
            dig,
            len,
            self.flags,
        )
    }
}

/// Independently captured client call log bound to a specific serving instance and workload
/// boundary (`fos-0268x` AC #4-#8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentClientLog {
    pub source_revision: String,
    pub run_id: String,
    pub serving_instance_id: String,
    pub device_id: String,
    pub mount_gen: u64,
    pub owner_pid: u32,
    /// True only when the independent capture proves the complete workload boundary
    /// (including earlier cuts and absence of extra unlogged dispatches).
    pub workload_boundary_complete: bool,
    /// Enforce bounded offline comparison caps (<=32 attempts, <=64 trace events, <=64 prefixes).
    pub enforce_bounded_caps: bool,
    pub calls: Vec<ClientAckRecord>,
}

/// One retained logical effect in View 1 (Historical Logical Ledger).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalEffect {
    pub mount_gen: u64,
    pub client_id: String,
    pub op_id: String,
    pub op_name: String,
    pub path: String,
    pub dst_path: Option<String>,
    pub content_digest: Option<String>,
    pub byte_len: usize,
    pub flags: String,
    pub first_seq: usize,
    pub last_seq: usize,
    pub sync_acknowledged: bool,
}

impl HistoricalEffect {
    pub fn canonical_joint_tuple(&self) -> String {
        let dst = self.dst_path.as_deref().unwrap_or("-");
        let dig = self.content_digest.as_deref().unwrap_or("-");
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.mount_gen,
            self.client_id,
            self.op_id,
            self.op_name,
            self.path,
            dst,
            dig,
            self.byte_len,
            self.flags,
        )
    }
}

/// Result of partial-order / concurrent operation linearization verification (`fos-vptb5` AC #9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcurrentOrderResult {
    pub status: CheckStatus,
    pub commuted_independent_pair: bool,
    pub overlapping_same_path: bool,
    pub legal_linearizations_matching: usize,
    pub distinct_possible_namespaces: usize,
    pub chosen_order: Vec<(String, String)>,
    pub reason: Option<String>,
}

/// Optional replica evidence for dishonest-primary survival checks (`fos-8het`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaEvidence {
    pub device_id: String,
    pub recovered_files: BTreeMap<String, Vec<u8>>,
    pub structural_valid: bool,
}

/// Per-cut recovery evidence required for `served_campaign_credit` (`fos-3uj6m.1`).
/// Every executed cut `1..=N` MUST carry its own materialized image digest and independent
/// reader result; a bare list of cut numbers cannot earn campaign credit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedCutEvidence {
    pub cut_index: usize,
    pub image_digest: String,
    pub reader_kind: ReaderKind,
    pub reader_tool: String,
    pub status: CheckStatus,
    pub structural_valid: bool,
}

/// Complete evidence bundle submitted to [`evaluate_recovery_evidence`].
#[derive(Clone, Debug)]
pub struct RecoveryEvidenceBundle<'a> {
    pub declared_source_revision: String,
    pub declared_engine: BackendEngine,
    pub declared_features: String,
    pub declared_transport: String,
    pub declared_embedding: EmbeddingKind,
    pub declared_format: String,
    pub declared_geometry: String,
    pub declared_mount_gen: u64,
    pub declared_owner_pid: u32,
    pub declared_serving_instance_id: Option<String>,
    pub declared_run_id: Option<String>,
    pub base_image_bytes: &'a [u8],
    pub cut_image_bytes: &'a [u8],
    pub stream: &'a ObservedBlockStream,
    pub cut_index: usize,
    /// Legacy bare cut index list. Claiming cuts here without matching per-cut image digests
    /// and independent reader results in [`Self::executed_cuts`] is refused (`UnprovenCutClaim`).
    pub executed_cut_indices: Option<Vec<usize>>,
    /// Per-cut materialized image digest and independent reader evidence required for
    /// `served_campaign_credit` (`1..=N` bijection, `fos-3uj6m.1`).
    pub executed_cuts: Option<Vec<ExecutedCutEvidence>>,
    pub acknowledged_ops: Vec<ClientAckRecord>,
    /// Optional separately captured independent client call log for full two-view historical
    /// ledger + ordered namespace projection & workload-boundary proof (`fos-0268x` AC #4-#8).
    pub independent_client_log: Option<IndependentClientLog>,
    pub reader_report: Option<IndependentReaderReport>,
    pub replica: Option<ReplicaEvidence>,
    /// Optional receipt digest asserted by caller; recomputed directly from raw bytes and stream
    /// so tampering with a receipt alone can NEVER flip a rejected image to eligible.
    pub asserted_receipt_digest: Option<String>,
}

/// Typed rejection / denial reason produced by the recovery judge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    ModelOnlySubjectCannotGrantRealCredit,
    HostedServerAloneCannotQualifyG1Root,
    SourceRevisionMismatch { expected: String, observed: String },
    EngineMismatch { expected: String, observed: String },
    FeatureMismatch { expected: String, observed: String },
    TransportMismatch { expected: String, observed: String },
    EmbeddingMismatch { expected: String, observed: String },
    BlockBoundaryFormatMismatch { declared: String, detected: String },
    GeometryMismatch { declared: String, detected: String },
    BaseImageLineageMismatch { expected: String, observed: String },
    StreamDigestTampered,
    MountGenerationMismatch { expected: u64, observed: u64 },
    OwnerPidMismatch { expected: u32, observed: u32 },
    ServingInstanceOrRunMismatch { expected: String, observed: String },
    OperationIdUnobserved { op_id: String },
    ClientOperationUnobserved { client_id: String, op_id: String },
    FutureOperationAtEarlierCut {
        client_id: String,
        op_id: String,
        op_first_seq: usize,
        cut_index: usize,
    },
    DuplicateAcknowledgedOperation { client_id: String, op_id: String },
    OperationKindMismatch {
        client_id: String,
        op_id: String,
        declared: String,
        observed: String,
    },
    UnaccountedObservedEffect {
        client_id: String,
        op_id: String,
        op_name: String,
    },
    JointRelationMismatch { detail: String },
    RetryOrRefusalMutatedState {
        client_id: String,
        op_id: String,
        detail: String,
    },
    DroppedHistoricalEffect { expected: usize, observed: usize },
    WorkloadBoundaryIncomplete { detail: String },
    ResourceCapExceeded { detail: String },
    ZeroObservedEvents,
    InvalidCutIndex { cut_index: usize, total_events: usize },
    DurablePrefixMismatch { expected: String, observed: String },
    MissingOrDuplicateCut {
        expected_cuts: usize,
        missing_cuts: Vec<usize>,
        duplicate_cuts: Vec<usize>,
    },
    UnprovenCutClaim {
        claimed_cuts: usize,
        evidenced_cuts: usize,
    },
    LostAcknowledgedWrite { op_id: String, path: String },
    SkippedFlushDebtOutstanding { sync_debt: usize },
    DishonestFlushWithoutIndependentReplica,
    SameDomainReplicaForbidden { device_id: String },
    MissingIndependentReader { detail: String },
    ProducerDecoderNotIndependent { reader_tool: String },
    ReaderImageDigestMismatch { expected: String, observed: String },
    ReaderFormatMismatch { expected: String, observed: String },
    ReaderStructuralFailure { detail: String },
    TamperedReceiptDigest { expected: String, asserted: String },
}

/// Structured verdict separating model verdicts, hosted served recovery credit, independent
/// reader credit, served campaign credit, and G1 root qualification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryJudgment {
    pub status: CheckStatus,
    pub model_only_subject: bool,
    pub hosted_served_recovery_credit: bool,
    pub independent_recovery_credit: bool,
    pub external_e2fsprogs_credit: bool,
    pub served_campaign_credit: bool,
    pub all_calls_proven: bool,
    pub workload_boundary_complete: bool,
    pub g1_root_qualified: bool,
    pub observed_event_count: usize,
    pub historical_effect_count: usize,
    pub historical_fsync_count: usize,
    pub projected_visible_file_count: usize,
    pub computed_base_digest: String,
    pub computed_cut_digest: String,
    pub computed_receipt_digest: String,
    pub computed_receipt_v2_digest: String,
    pub rejections: Vec<RejectionReason>,
}

impl RecoveryJudgment {
    pub fn first_mismatch(&self) -> Option<String> {
        self.rejections.first().map(|r| format!("{r:?}"))
    }
}

/// Compute V1 receipt digest (retained for versioned compatibility comparisons).
pub fn compute_evidence_receipt_digest(
    base_image_bytes: &[u8],
    cut_image_bytes: &[u8],
    stream_digest: &str,
    cut_index: usize,
    reader: Option<&IndependentReaderReport>,
) -> String {
    let base_d = blake3_hex(base_image_bytes);
    let cut_d = blake3_hex(cut_image_bytes);
    let reader_part = match reader {
        Some(r) => format!(
            "{}:{}:{}:{}:{}",
            r.reader_kind.as_str(),
            r.status.as_str(),
            r.image_digest,
            r.structural_valid,
            r.recovered_files.len()
        ),
        None => "none".to_owned(),
    };
    blake3_hex(
        format!("FOS-STO-RECEIPT-V1|{base_d}|{cut_d}|{stream_digest}|{cut_index}|{reader_part}")
            .as_bytes(),
    )
}

/// Compute V2 receipt digest binding validated acknowledgements, backend, source, embedding,
/// cut coverage, and distinct reader identity (`fos-0268x` AC #4, #6, #7).
pub fn compute_evidence_receipt_digest_v2(bundle: &RecoveryEvidenceBundle<'_>) -> String {
    let base_d = blake3_hex(bundle.base_image_bytes);
    let cut_d = blake3_hex(bundle.cut_image_bytes);
    let stream_d = bundle.stream.recompute_stream_digest();
    let reader_part = match &bundle.reader_report {
        Some(r) => format!(
            "{}:{}:{}:{}:{}:{}:{}",
            r.reader_kind.as_str(),
            r.reader_tool,
            r.source_revision,
            r.status.as_str(),
            r.image_digest,
            r.structural_valid,
            r.recovered_files.len()
        ),
        None => "none".to_owned(),
    };
    let mut ack_tuples: Vec<String> = bundle
        .acknowledged_ops
        .iter()
        .map(|a| {
            let op_n = a.op_name.as_deref().unwrap_or("unspecified");
            format!(
                "{}|{}|{}",
                a.canonical_joint_tuple(op_n),
                a.sync_acknowledged,
                a.outcome.as_str()
            )
        })
        .collect();
    ack_tuples.sort();
    let acks_part = ack_tuples.join(";");
    let cuts_part = match (&bundle.executed_cuts, &bundle.executed_cut_indices) {
        (Some(evs), _) => {
            let mut rows: Vec<String> = evs
                .iter()
                .map(|e| {
                    format!(
                        "{}:{}:{}:{}:{}",
                        e.cut_index,
                        e.image_digest,
                        e.reader_kind.as_str(),
                        e.status.as_str(),
                        e.structural_valid
                    )
                })
                .collect();
            rows.sort();
            format!("evidenced:{}", rows.join(","))
        }
        (None, Some(cs)) => {
            let mut sorted = cs.clone();
            sorted.sort_unstable();
            format!(
                "unproven:{}",
                sorted
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        (None, None) => "none".to_owned(),
    };
    blake3_hex(
        format!(
            "FOS-STO-RECEIPT-V2|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            bundle.declared_source_revision,
            bundle.declared_engine.as_str(),
            bundle.declared_features,
            bundle.declared_transport,
            bundle.declared_embedding.as_str(),
            bundle.declared_format,
            bundle.declared_geometry,
            bundle.declared_mount_gen,
            bundle.declared_owner_pid,
            bundle.stream.block_owner_device_id,
            base_d,
            cut_d,
            stream_d,
            bundle.cut_index,
            cuts_part,
            reader_part,
            acks_part,
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug)]
struct TraceOpSpan {
    op_name: String,
    first_seq: usize,
    last_seq: usize,
}

fn is_file_mutating_op(op_name: &str) -> bool {
    matches!(op_name, "write" | "append" | "mv" | "rm")
}

fn apply_effect_to_namespace(ns: &mut BTreeMap<String, Vec<u8>>, rec: &ClientAckRecord, op_name: &str) {
    match op_name {
        "write" => {
            if let Some(ref bytes) = rec.expected_content {
                ns.insert(rec.path.clone(), bytes.clone());
            }
        }
        "append" => {
            if let Some(ref bytes) = rec.expected_content {
                ns.entry(rec.path.clone()).or_default().extend_from_slice(bytes);
            }
        }
        "mv" => {
            if let Some(ref dst) = rec.dst_path {
                if let Some(data) = ns.remove(&rec.path) {
                    ns.insert(dst.clone(), data);
                } else if let Some(ref bytes) = rec.expected_content {
                    ns.insert(dst.clone(), bytes.clone());
                }
            }
        }
        "rm" => {
            ns.remove(&rec.path);
        }
        _ => {}
    }
}

/// Evaluate concurrent client operations under externally observed completion-before-invocation
/// partial order (`fos-0268x` Notes & `fos-vptb5` AC #9).
pub fn evaluate_concurrent_partial_order(
    calls: &[ClientAckRecord],
    observed_files: &BTreeMap<String, Vec<u8>>,
    trace_order: Option<&[(String, String)]>,
) -> ConcurrentOrderResult {
    let n = calls.len();
    if n == 0 {
        return ConcurrentOrderResult {
            status: if observed_files.is_empty() {
                CheckStatus::Passed
            } else {
                CheckStatus::Failed
            },
            commuted_independent_pair: false,
            overlapping_same_path: false,
            legal_linearizations_matching: usize::from(observed_files.is_empty()),
            distinct_possible_namespaces: 1,
            chosen_order: Vec::new(),
            reason: if observed_files.is_empty() {
                None
            } else {
                Some("nonempty_namespace_with_zero_calls".to_owned())
            },
        };
    }
    if n > 7 {
        return ConcurrentOrderResult {
            status: CheckStatus::DidNotRun,
            commuted_independent_pair: false,
            overlapping_same_path: false,
            legal_linearizations_matching: 0,
            distinct_possible_namespaces: 0,
            chosen_order: Vec::new(),
            reason: Some("partial_order_enumeration_cap_exceeded".to_owned()),
        };
    }

    // Precedence edge `i -> j` iff `calls[i].complete_order < calls[j].invoke_order`.
    let mut must_precede = vec![vec![false; n]; n];
    for (i, row) in must_precede.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            if i == j {
                continue;
            }
            if let (Some(ci), Some(ij)) = (calls[i].complete_order, calls[j].invoke_order)
                && ci < ij
            {
                *cell = true;
            }
        }
    }

    // Detect whether any concurrent pair shares a path vs disjoint commuting paths.
    let mut commuted_independent_pair = false;
    let mut overlapping_same_path = false;
    for i in 0..n {
        for j in (i + 1)..n {
            if must_precede[i][j] || must_precede[j][i] {
                continue;
            }
            let mut pi: BTreeSet<&str> = BTreeSet::new();
            if !calls[i].path.is_empty() {
                pi.insert(calls[i].path.as_str());
            }
            if let Some(ref d) = calls[i].dst_path {
                pi.insert(d.as_str());
            }
            let mut pj: BTreeSet<&str> = BTreeSet::new();
            if !calls[j].path.is_empty() {
                pj.insert(calls[j].path.as_str());
            }
            if let Some(ref d) = calls[j].dst_path {
                pj.insert(d.as_str());
            }
            if pi.is_disjoint(&pj) {
                commuted_independent_pair = true;
            } else {
                overlapping_same_path = true;
            }
        }
    }

    // Enumerate all topological linearizations of `must_precede`.
    let mut all_orders: Vec<Vec<usize>> = Vec::new();
    let mut cur = Vec::with_capacity(n);
    let mut used = vec![false; n];
    fn dfs_topo(
        n: usize,
        must_precede: &[Vec<bool>],
        used: &mut [bool],
        cur: &mut Vec<usize>,
        out: &mut Vec<Vec<usize>>,
    ) {
        if cur.len() == n {
            out.push(cur.clone());
            return;
        }
        for i in 0..n {
            if used[i] {
                continue;
            }
            let blocked = (0..n).any(|p| !used[p] && must_precede[p][i]);
            if !blocked {
                used[i] = true;
                cur.push(i);
                dfs_topo(n, must_precede, used, cur, out);
                cur.pop();
                used[i] = false;
            }
        }
    }
    dfs_topo(n, &must_precede, &mut used, &mut cur, &mut all_orders);

    let mut distinct_ns: BTreeSet<BTreeMap<String, Vec<u8>>> = BTreeSet::new();
    let mut matching_orders: Vec<Vec<usize>> = Vec::new();
    for ord in &all_orders {
        let mut ns = BTreeMap::new();
        for &idx in ord {
            let op_n = calls[idx].op_name.as_deref().unwrap_or("write");
            apply_effect_to_namespace(&mut ns, &calls[idx], op_n);
        }
        if &ns == observed_files {
            matching_orders.push(ord.clone());
        }
        distinct_ns.insert(ns);
    }

    if matching_orders.is_empty() {
        return ConcurrentOrderResult {
            status: CheckStatus::Failed,
            commuted_independent_pair,
            overlapping_same_path,
            legal_linearizations_matching: 0,
            distinct_possible_namespaces: distinct_ns.len(),
            chosen_order: Vec::new(),
            reason: Some("partial_order_violation:observed_namespace_unreachable_under_legal_linearizations".to_owned()),
        };
    }

    // If an independent trace order witness is given, require it to be a legal linearization that
    // produces the observed namespace!
    if let Some(witness) = trace_order {
        let matched_witness = matching_orders.iter().find(|ord| {
            let keys: Vec<(String, String)> = ord
                .iter()
                .map(|&idx| (calls[idx].client_id.clone(), calls[idx].op_id.clone()))
                .collect();
            keys.as_slice() == witness
        });
        return match matched_witness {
            Some(ord) => ConcurrentOrderResult {
                status: CheckStatus::Passed,
                commuted_independent_pair,
                overlapping_same_path,
                legal_linearizations_matching: matching_orders.len(),
                distinct_possible_namespaces: distinct_ns.len(),
                chosen_order: ord
                    .iter()
                    .map(|&idx| (calls[idx].client_id.clone(), calls[idx].op_id.clone()))
                    .collect(),
                reason: None,
            },
            None => ConcurrentOrderResult {
                status: CheckStatus::Failed,
                commuted_independent_pair,
                overlapping_same_path,
                legal_linearizations_matching: matching_orders.len(),
                distinct_possible_namespaces: distinct_ns.len(),
                chosen_order: Vec::new(),
                reason: Some("trace_order_violates_partial_order_or_observed_namespace".to_owned()),
            },
        };
    }

    // Without an independent trace order witness:
    // - If all legal linearizations yield the SAME unique namespace (commuting disjoint writes!),
    //   accept cleanly.
    // - If overlapping same-path writes admit MULTIPLE distinct namespaces without an independent
    //   order witness, return bounded `DidNotRun` (`unresolved_concurrent_overlap`)!
    if distinct_ns.len() > 1 && overlapping_same_path {
        return ConcurrentOrderResult {
            status: CheckStatus::DidNotRun,
            commuted_independent_pair,
            overlapping_same_path,
            legal_linearizations_matching: matching_orders.len(),
            distinct_possible_namespaces: distinct_ns.len(),
            chosen_order: Vec::new(),
            reason: Some("unresolved_concurrent_overlap_requires_independent_order_witness".to_owned()),
        };
    }

    let chosen = matching_orders[0]
        .iter()
        .map(|&idx| (calls[idx].client_id.clone(), calls[idx].op_id.clone()))
        .collect();
    ConcurrentOrderResult {
        status: CheckStatus::Passed,
        commuted_independent_pair,
        overlapping_same_path,
        legal_linearizations_matching: matching_orders.len(),
        distinct_possible_namespaces: distinct_ns.len(),
        chosen_order: chosen,
        reason: None,
    }
}

/// Fail-closed recovery evidence join & credit judge (`fos-0268x` + `fos-vptb5`).
pub fn evaluate_recovery_evidence(bundle: &RecoveryEvidenceBundle<'_>) -> RecoveryJudgment {
    let mut rejections = Vec::new();
    let computed_base_digest = blake3_hex(bundle.base_image_bytes);
    let computed_cut_digest = blake3_hex(bundle.cut_image_bytes);
    let recomputed_stream_digest = bundle.stream.recompute_stream_digest();
    let computed_receipt_digest = compute_evidence_receipt_digest(
        bundle.base_image_bytes,
        bundle.cut_image_bytes,
        &recomputed_stream_digest,
        bundle.cut_index,
        bundle.reader_report.as_ref(),
    );
    let computed_receipt_v2_digest = compute_evidence_receipt_digest_v2(bundle);

    if let Some(ref asserted) = bundle.asserted_receipt_digest {
        let matches_v2 = asserted == &computed_receipt_v2_digest;
        let matches_v1 = asserted == &computed_receipt_digest;
        if !matches_v2 && !matches_v1 {
            rejections.push(RejectionReason::TamperedReceiptDigest {
                expected: computed_receipt_v2_digest.clone(),
                asserted: asserted.clone(),
            });
        }
    }

    // 1. Re-verify stream integrity and provenance header fields against declared identity.
    if bundle.stream.stream_digest != recomputed_stream_digest {
        rejections.push(RejectionReason::StreamDigestTampered);
    }
    if bundle.declared_source_revision.is_empty()
        || bundle.stream.source_revision != bundle.declared_source_revision
    {
        rejections.push(RejectionReason::SourceRevisionMismatch {
            expected: bundle.declared_source_revision.clone(),
            observed: bundle.stream.source_revision.clone(),
        });
    }
    if bundle.stream.engine != bundle.declared_engine {
        rejections.push(RejectionReason::EngineMismatch {
            expected: bundle.declared_engine.as_str().to_owned(),
            observed: bundle.stream.engine.as_str().to_owned(),
        });
    }
    if bundle.stream.features != bundle.declared_features {
        rejections.push(RejectionReason::FeatureMismatch {
            expected: bundle.declared_features.clone(),
            observed: bundle.stream.features.clone(),
        });
    }
    if bundle.stream.transport != bundle.declared_transport {
        rejections.push(RejectionReason::TransportMismatch {
            expected: bundle.declared_transport.clone(),
            observed: bundle.stream.transport.clone(),
        });
    }
    if bundle.stream.embedding != bundle.declared_embedding {
        rejections.push(RejectionReason::EmbeddingMismatch {
            expected: bundle.declared_embedding.as_str().to_owned(),
            observed: bundle.stream.embedding.as_str().to_owned(),
        });
    }
    if bundle.stream.mount_gen != bundle.declared_mount_gen {
        rejections.push(RejectionReason::MountGenerationMismatch {
            expected: bundle.declared_mount_gen,
            observed: bundle.stream.mount_gen,
        });
    }
    if bundle.stream.owner_pid != bundle.declared_owner_pid {
        rejections.push(RejectionReason::OwnerPidMismatch {
            expected: bundle.declared_owner_pid,
            observed: bundle.stream.owner_pid,
        });
    }
    if bundle.stream.base_image_digest != computed_base_digest {
        rejections.push(RejectionReason::BaseImageLineageMismatch {
            expected: computed_base_digest.clone(),
            observed: bundle.stream.base_image_digest.clone(),
        });
    }

    // 2. Independently confirm backend format, features, and geometry at the block boundary
    //    on BOTH base_image_bytes and cut_image_bytes (catches same-size FRNKEXT4 <-> ext4 swaps!).
    let base_detected = inspect_block_boundary(bundle.base_image_bytes);
    let cut_detected = inspect_block_boundary(bundle.cut_image_bytes);
    let engine_expected_fmt = bundle.declared_engine.expected_format_id();

    if bundle.declared_format != engine_expected_fmt
        || base_detected.format_id() != bundle.declared_format
        || cut_detected.format_id() != bundle.declared_format
        || bundle.stream.format_id != bundle.declared_format
    {
        rejections.push(RejectionReason::BlockBoundaryFormatMismatch {
            declared: format!(
                "declared={} engine_expected={} stream={}",
                bundle.declared_format, engine_expected_fmt, bundle.stream.format_id
            ),
            detected: format!(
                "base={} cut={}",
                base_detected.format_id(),
                cut_detected.format_id()
            ),
        });
    }
    if base_detected.geometry_tag() != bundle.declared_geometry
        || cut_detected.geometry_tag() != bundle.declared_geometry
        || bundle.stream.geometry_tag != bundle.declared_geometry
    {
        rejections.push(RejectionReason::GeometryMismatch {
            declared: bundle.declared_geometry.clone(),
            detected: format!(
                "base={} cut={} stream={}",
                base_detected.geometry_tag(),
                cut_detected.geometry_tag(),
                bundle.stream.geometry_tag
            ),
        });
    }
    if base_detected.features_string() != bundle.declared_features
        || cut_detected.features_string() != bundle.declared_features
    {
        rejections.push(RejectionReason::FeatureMismatch {
            expected: bundle.declared_features.clone(),
            observed: format!(
                "base={} cut={}",
                base_detected.features_string(),
                cut_detected.features_string()
            ),
        });
    }

    // 3. Verify observed event count, per-event attribution, monotonic sequence numbers,
    //    and partition trace spans strictly into `observed_spans` (`events[0..cut_index]`)
    //    vs `future_spans` (`events[cut_index..]`) keyed by `(mount_gen, client_id, op_id)`.
    let total_events = bundle.stream.events.len();
    if total_events == 0 {
        rejections.push(RejectionReason::ZeroObservedEvents);
    }
    let effective_cut = bundle.cut_index.min(total_events);
    let mut observed_spans: BTreeMap<(u64, String, String), TraceOpSpan> = BTreeMap::new();
    let mut future_spans: BTreeMap<(u64, String, String), TraceOpSpan> = BTreeMap::new();
    let mut last_durable_flush_seq: usize = 0;

    for (idx, ev) in bundle.stream.events.iter().enumerate() {
        if ev.seq != idx + 1 {
            rejections.push(RejectionReason::StreamDigestTampered);
            break;
        }
        if ev.mount_gen != bundle.declared_mount_gen {
            rejections.push(RejectionReason::MountGenerationMismatch {
                expected: bundle.declared_mount_gen,
                observed: ev.mount_gen,
            });
            break;
        }
        if ev.owner_pid != bundle.declared_owner_pid {
            rejections.push(RejectionReason::OwnerPidMismatch {
                expected: bundle.declared_owner_pid,
                observed: ev.owner_pid,
            });
            break;
        }
        if ev.block_owner_device_id != bundle.stream.block_owner_device_id {
            rejections.push(RejectionReason::BaseImageLineageMismatch {
                expected: bundle.stream.block_owner_device_id.clone(),
                observed: ev.block_owner_device_id.clone(),
            });
            break;
        }
        let key = (ev.mount_gen, ev.client_id.clone(), ev.op_id.clone());
        if ev.seq <= effective_cut {
            if ev.kind == TraceEventKind::Flush && ev.flushed_durably {
                last_durable_flush_seq = ev.seq;
            }
            observed_spans
                .entry(key)
                .and_modify(|sp| {
                    sp.last_seq = ev.seq;
                })
                .or_insert_with(|| TraceOpSpan {
                    op_name: ev.op_name.clone(),
                    first_seq: ev.seq,
                    last_seq: ev.seq,
                });
        } else if !observed_spans.contains_key(&key) {
            future_spans
                .entry(key)
                .and_modify(|sp| {
                    sp.last_seq = ev.seq;
                })
                .or_insert_with(|| TraceOpSpan {
                    op_name: ev.op_name.clone(),
                    first_seq: ev.seq,
                    last_seq: ev.seq,
                });
        }
    }

    // 4. Verify durable prefix lineage: replaying `stream[0..cut_index]` from `base_image_bytes`
    //    MUST yield the exact BLAKE3 digest of `cut_image_bytes` (catches spliced traces and
    //    equal-user-bytes images with a different durable prefix!).
    if bundle.cut_index > total_events {
        rejections.push(RejectionReason::InvalidCutIndex {
            cut_index: bundle.cut_index,
            total_events,
        });
    } else if total_events > 0 {
        match bundle
            .stream
            .materialize_durable_cut(bundle.base_image_bytes, bundle.cut_index)
        {
            Ok(replayed_durable) => {
                let replayed_digest = blake3_hex(&replayed_durable);
                if replayed_digest != computed_cut_digest {
                    rejections.push(RejectionReason::DurablePrefixMismatch {
                        expected: replayed_digest,
                        observed: computed_cut_digest.clone(),
                    });
                }
                if bundle.cut_index > 0 {
                    let ev_prefix = &bundle.stream.events[bundle.cut_index - 1].durable_prefix_digest;
                    if ev_prefix != &computed_cut_digest {
                        rejections.push(RejectionReason::DurablePrefixMismatch {
                            expected: ev_prefix.clone(),
                            observed: computed_cut_digest.clone(),
                        });
                    }
                }
            }
            Err(_) => {
                rejections.push(RejectionReason::DurablePrefixMismatch {
                    expected: "replayable-durable-prefix".to_owned(),
                    observed: computed_cut_digest.clone(),
                });
            }
        }
    }

    // 5. Two-view historical logical ledger + ordered namespace projection (`fos-0268x` AC #4-#8,
    //    `fos-vptb5` AC #4-#9).
    let mut historical_ledger: Vec<HistoricalEffect> = Vec::new();
    let mut expected_namespace: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut historical_fsync_count: usize = 0;
    let mut use_projected_namespace = false;
    let mut workload_boundary_complete = false;
    let mut boundary_incomplete_dnr = false;
    let mut cap_exceeded_dnr = false;

    if let Some(ref client_log) = bundle.independent_client_log {
        // 5a. Partition identity binding (source, run, serving instance, device, mount_gen, PID).
        //     Never infer principal or run identity from a client label or PID alone!
        if client_log.source_revision != bundle.declared_source_revision {
            rejections.push(RejectionReason::SourceRevisionMismatch {
                expected: bundle.declared_source_revision.clone(),
                observed: client_log.source_revision.clone(),
            });
        }
        if client_log.device_id != bundle.stream.block_owner_device_id {
            rejections.push(RejectionReason::BaseImageLineageMismatch {
                expected: bundle.stream.block_owner_device_id.clone(),
                observed: client_log.device_id.clone(),
            });
        }
        if client_log.mount_gen != bundle.declared_mount_gen {
            rejections.push(RejectionReason::MountGenerationMismatch {
                expected: bundle.declared_mount_gen,
                observed: client_log.mount_gen,
            });
        }
        if client_log.owner_pid != bundle.declared_owner_pid {
            rejections.push(RejectionReason::OwnerPidMismatch {
                expected: bundle.declared_owner_pid,
                observed: client_log.owner_pid,
            });
        }
        if let Some(ref exp_inst) = bundle.declared_serving_instance_id
            && &client_log.serving_instance_id != exp_inst
        {
            rejections.push(RejectionReason::ServingInstanceOrRunMismatch {
                expected: exp_inst.clone(),
                observed: client_log.serving_instance_id.clone(),
            });
        }
        if let Some(ref exp_run) = bundle.declared_run_id
            && &client_log.run_id != exp_run
        {
            rejections.push(RejectionReason::ServingInstanceOrRunMismatch {
                expected: exp_run.clone(),
                observed: client_log.run_id.clone(),
            });
        }

        // 5b. Bounded offline research comparison caps (no silent truncation!).
        if client_log.enforce_bounded_caps {
            if client_log.calls.len() > MAX_OFFLINE_ATTEMPTS {
                cap_exceeded_dnr = true;
                rejections.push(RejectionReason::ResourceCapExceeded {
                    detail: format!(
                        "attempts {} > max {}",
                        client_log.calls.len(),
                        MAX_OFFLINE_ATTEMPTS
                    ),
                });
            }
            if total_events > MAX_OFFLINE_TRACE_EVENTS {
                cap_exceeded_dnr = true;
                rejections.push(RejectionReason::ResourceCapExceeded {
                    detail: format!(
                        "trace_events {} > max {}",
                        total_events, MAX_OFFLINE_TRACE_EVENTS
                    ),
                });
            }
            let declared_prefix_count = bundle
                .executed_cuts
                .as_ref()
                .map(Vec::len)
                .or_else(|| bundle.executed_cut_indices.as_ref().map(Vec::len));
            if let Some(cuts_len) = declared_prefix_count
                && cuts_len > MAX_OFFLINE_PREFIXES
            {
                cap_exceeded_dnr = true;
                rejections.push(RejectionReason::ResourceCapExceeded {
                    detail: format!("prefixes {} > max {}", cuts_len, MAX_OFFLINE_PREFIXES),
                });
            }
        }

        // 5c. Build View 1 (Historical Logical Ledger) & View 2 (Ordered Namespace Projection)
        //     from independently captured calls, validating retries, conflicts, stale gens, and
        //     fsyncs against the trace spans at `cut_index`.
        let mut applied_by_partition: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
        let mut logged_span_keys: BTreeSet<(u64, String, String)> = BTreeSet::new();
        let mut ledger_with_rec: Vec<(HistoricalEffect, ClientAckRecord)> = Vec::new();

        for call in &client_log.calls {
            let op_n = call.op_name.as_deref().unwrap_or("write").to_owned();
            let part_key = (call.client_id.clone(), call.op_id.clone());
            let req_sig = call.canonical_joint_tuple(&op_n);

            match call.outcome {
                ClientAttemptOutcome::Applied => {
                    if call.mount_gen != bundle.declared_mount_gen {
                        rejections.push(RejectionReason::MountGenerationMismatch {
                            expected: bundle.declared_mount_gen,
                            observed: call.mount_gen,
                        });
                        continue;
                    }
                    if applied_by_partition.contains_key(&part_key) {
                        rejections.push(RejectionReason::DuplicateAcknowledgedOperation {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                        });
                        continue;
                    }
                    applied_by_partition.insert(part_key, (op_n.clone(), req_sig));

                    let span_key = (call.mount_gen, call.client_id.clone(), call.op_id.clone());
                    logged_span_keys.insert(span_key.clone());

                    if let Some(span) = observed_spans.get(&span_key) {
                        if span.op_name != op_n {
                            rejections.push(RejectionReason::OperationKindMismatch {
                                client_id: call.client_id.clone(),
                                op_id: call.op_id.clone(),
                                declared: op_n.clone(),
                                observed: span.op_name.clone(),
                            });
                            continue;
                        }
                        let durable_at_cut = match bundle.stream.persistence_profile {
                            PersistenceProfile::HonestSyncAll => {
                                span.last_seq <= last_durable_flush_seq
                            }
                            PersistenceProfile::DishonestDropFlushes
                            | PersistenceProfile::SkipFlush => true,
                        };
                        if durable_at_cut {
                            if op_n == "fsync" {
                                historical_fsync_count += 1;
                            }
                            let eff = HistoricalEffect {
                                mount_gen: call.mount_gen,
                                client_id: call.client_id.clone(),
                                op_id: call.op_id.clone(),
                                op_name: op_n.clone(),
                                path: call.path.clone(),
                                dst_path: call.dst_path.clone(),
                                content_digest: call.content_digest(),
                                byte_len: call.effective_byte_len(),
                                flags: call.flags.clone(),
                                first_seq: span.first_seq,
                                last_seq: span.last_seq,
                                sync_acknowledged: call.sync_acknowledged,
                            };
                            ledger_with_rec.push((eff, call.clone()));
                        }
                    } else if future_spans.contains_key(&span_key) {
                        // Legitimate future call after `cut_index`: excluded from cut-`cut_index`
                        // historical ledger & projection.
                    } else {
                        rejections.push(RejectionReason::ClientOperationUnobserved {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                        });
                    }
                }
                ClientAttemptOutcome::ReplayedRetry => {
                    match applied_by_partition.get(&part_key) {
                        Some((_, orig_sig)) if orig_sig == &req_sig => {}
                        Some(_) => {
                            rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                                client_id: call.client_id.clone(),
                                op_id: call.op_id.clone(),
                                detail: "replayed_retry_request_differs_from_original".to_owned(),
                            });
                        }
                        None => {
                            rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                                client_id: call.client_id.clone(),
                                op_id: call.op_id.clone(),
                                detail: "replayed_retry_without_prior_applied_effect".to_owned(),
                            });
                        }
                    }
                }
                ClientAttemptOutcome::Conflict => {
                    match applied_by_partition.get(&part_key) {
                        Some((_, orig_sig)) if orig_sig != &req_sig => {}
                        _ => {
                            rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                                client_id: call.client_id.clone(),
                                op_id: call.op_id.clone(),
                                detail: "conflict_requires_prior_applied_different_request"
                                    .to_owned(),
                            });
                        }
                    }
                }
                ClientAttemptOutcome::StaleGeneration => {
                    if call.mount_gen == bundle.declared_mount_gen {
                        rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                            detail: "stale_generation_attempt_matches_current_mount_gen".to_owned(),
                        });
                    }
                    let bad_key = (call.mount_gen, call.client_id.clone(), call.op_id.clone());
                    if observed_spans.contains_key(&bad_key) || future_spans.contains_key(&bad_key)
                    {
                        rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                            detail: "stale_generation_emitted_trace_events".to_owned(),
                        });
                    }
                }
                ClientAttemptOutcome::Refused => {
                    let bad_key = (call.mount_gen, call.client_id.clone(), call.op_id.clone());
                    if !applied_by_partition.contains_key(&part_key)
                        && (observed_spans.contains_key(&bad_key)
                            || future_spans.contains_key(&bad_key))
                    {
                        rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                            detail: "refused_attempt_emitted_trace_events".to_owned(),
                        });
                    }
                }
            }
        }

        // Order View 1 strictly by authoritative trace execution order (`first_seq`) and project View 2!
        ledger_with_rec.sort_by_key(|(eff, _)| (eff.first_seq, eff.last_seq));
        for (eff, rec) in &ledger_with_rec {
            apply_effect_to_namespace(&mut expected_namespace, rec, &eff.op_name);
            historical_ledger.push(eff.clone());
        }
        use_projected_namespace = true;

        // Check for any unlogged extra mutating dispatches in the trace at `<= cut_index`!
        for (span_key, span) in &observed_spans {
            if is_file_mutating_op(&span.op_name) && !logged_span_keys.contains(span_key) {
                rejections.push(RejectionReason::UnaccountedObservedEffect {
                    client_id: span_key.1.clone(),
                    op_id: span_key.2.clone(),
                    op_name: span.op_name.clone(),
                });
            }
        }

        // 5d. Validate the ENTIRE declared `acknowledged_ops` relation as an exact full-joint-tuple
        //     multiset against View 1 (`historical_ledger`) — rejecting empty/duplicated/swapped/
        //     dropped declarations and future ops at earlier cuts!
        let mut expected_file_tuples: BTreeMap<String, usize> = BTreeMap::new();
        let mut expected_all_tuples: BTreeMap<String, usize> = BTreeMap::new();
        for eff in &historical_ledger {
            let tup = eff.canonical_joint_tuple();
            *expected_all_tuples.entry(tup.clone()).or_insert(0) += 1;
            if is_file_mutating_op(&eff.op_name) {
                *expected_file_tuples.entry(tup).or_insert(0) += 1;
            }
        }

        let mut declared_file_tuples: BTreeMap<String, usize> = BTreeMap::new();
        let mut seen_ack_keys: BTreeSet<(u64, String, String)> = BTreeSet::new();
        for ack in &bundle.acknowledged_ops {
            if ack.mount_gen != bundle.declared_mount_gen {
                rejections.push(RejectionReason::MountGenerationMismatch {
                    expected: bundle.declared_mount_gen,
                    observed: ack.mount_gen,
                });
                continue;
            }
            let key = (ack.mount_gen, ack.client_id.clone(), ack.op_id.clone());
            if !seen_ack_keys.insert(key.clone()) {
                rejections.push(RejectionReason::DuplicateAcknowledgedOperation {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                });
                continue;
            }
            if let Some(fspan) = future_spans.get(&key) {
                rejections.push(RejectionReason::FutureOperationAtEarlierCut {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                    op_first_seq: fspan.first_seq,
                    cut_index: bundle.cut_index,
                });
                continue;
            }
            let Some(span) = observed_spans.get(&key) else {
                rejections.push(RejectionReason::ClientOperationUnobserved {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                });
                continue;
            };
            let decl_op = ack.op_name.as_deref().unwrap_or(span.op_name.as_str());
            if decl_op != span.op_name {
                rejections.push(RejectionReason::OperationKindMismatch {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                    declared: decl_op.to_owned(),
                    observed: span.op_name.clone(),
                });
                continue;
            }
            let tup = ack.canonical_joint_tuple(decl_op);
            if !expected_all_tuples.contains_key(&tup) {
                rejections.push(RejectionReason::JointRelationMismatch {
                    detail: format!(
                        "unmatched_joint_record:client={} op={} kind={} path={}",
                        ack.client_id, ack.op_id, decl_op, ack.path
                    ),
                });
                continue;
            }
            if is_file_mutating_op(decl_op) {
                *declared_file_tuples.entry(tup).or_insert(0) += 1;
            }
        }

        let expected_file_count: usize = expected_file_tuples.values().sum();
        let declared_file_count: usize = declared_file_tuples.values().sum();
        if declared_file_tuples != expected_file_tuples {
            if declared_file_count < expected_file_count {
                rejections.push(RejectionReason::DroppedHistoricalEffect {
                    expected: expected_file_count,
                    observed: declared_file_count,
                });
            } else {
                rejections.push(RejectionReason::JointRelationMismatch {
                    detail: format!(
                        "joint_multiset_mismatch:expected_effects={expected_file_count}:declared_effects={declared_file_count}"
                    ),
                });
            }
        }

        if client_log.workload_boundary_complete {
            workload_boundary_complete = !cap_exceeded_dnr;
        } else {
            boundary_incomplete_dnr = true;
            rejections.push(RejectionReason::WorkloadBoundaryIncomplete {
                detail: "independent client log did not prove complete workload boundary"
                    .to_owned(),
            });
        }
    } else {
        // Fallback when no `independent_client_log` is supplied: STILL enforce strict
        // `(mount_gen, client_id, op_id)` span join, future-cut rejection, duplicate rejection,
        // operation kind matching, and complete coverage of observed file-mutating spans!
        let mut seen_ack_keys: BTreeSet<(u64, String, String)> = BTreeSet::new();
        for ack in &bundle.acknowledged_ops {
            if ack.mount_gen != bundle.declared_mount_gen {
                rejections.push(RejectionReason::MountGenerationMismatch {
                    expected: bundle.declared_mount_gen,
                    observed: ack.mount_gen,
                });
            }
            let key = (ack.mount_gen, ack.client_id.clone(), ack.op_id.clone());
            if !seen_ack_keys.insert(key.clone()) {
                rejections.push(RejectionReason::DuplicateAcknowledgedOperation {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                });
                continue;
            }
            if let Some(fspan) = future_spans.get(&key) {
                rejections.push(RejectionReason::FutureOperationAtEarlierCut {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                    op_first_seq: fspan.first_seq,
                    cut_index: bundle.cut_index,
                });
                continue;
            }
            let Some(span) = observed_spans.get(&key) else {
                // Keep compatibility with `OperationIdUnobserved` when `op_id` is completely
                // absent across all clients, while reporting `ClientOperationUnobserved` when
                // the `op_id` existed only under a DIFFERENT client!
                let any_client_had_op = observed_spans.keys().any(|(_, _, o)| o == &ack.op_id)
                    || future_spans.keys().any(|(_, _, o)| o == &ack.op_id);
                if any_client_had_op {
                    rejections.push(RejectionReason::ClientOperationUnobserved {
                        client_id: ack.client_id.clone(),
                        op_id: ack.op_id.clone(),
                    });
                } else {
                    rejections.push(RejectionReason::OperationIdUnobserved {
                        op_id: ack.op_id.clone(),
                    });
                }
                continue;
            };
            if let Some(ref decl_op) = ack.op_name {
                if decl_op != &span.op_name {
                    rejections.push(RejectionReason::OperationKindMismatch {
                        client_id: ack.client_id.clone(),
                        op_id: ack.op_id.clone(),
                        declared: decl_op.clone(),
                        observed: span.op_name.clone(),
                    });
                }
            } else if ack.expected_content.is_some()
                && matches!(span.op_name.as_str(), "mkdir" | "fsync" | "rm" | "rmdir")
            {
                rejections.push(RejectionReason::OperationKindMismatch {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                    declared: "file_write_or_rename".to_owned(),
                    observed: span.op_name.clone(),
                });
            }
            if ack.dst_path.is_some() && span.op_name != "mv" {
                rejections.push(RejectionReason::OperationKindMismatch {
                    client_id: ack.client_id.clone(),
                    op_id: ack.op_id.clone(),
                    declared: "mv".to_owned(),
                    observed: span.op_name.clone(),
                });
            }
            // Even without `independent_client_log` or `op_name`, verify that at the durable
            // flush closing this span, `ack.path` actually exists with `expected_content`!
            // Catches swapping two genuine op_ids (e.g. `op-wr-hello` <-> `op-mv-second`) directly
            // from the raw block stream without false-positiving on identical-byte overwrites.
            if bundle.declared_engine != BackendEngine::ModelFrnkExt4
                && bundle.stream.persistence_profile == PersistenceProfile::HonestSyncAll
                && ack.sync_acknowledged
                && let Some(ref exp_bytes) = ack.expected_content
            {
                let span_flush_cut = bundle
                    .stream
                    .events
                    .iter()
                    .take(effective_cut)
                    .find(|e| {
                        e.seq >= span.last_seq
                            && e.kind == TraceEventKind::Flush
                            && e.flushed_durably
                    })
                    .map(|e| e.seq);
                if let Some(fc) = span_flush_cut
                    && let Ok(span_bytes) = bundle
                        .stream
                        .materialize_durable_cut(bundle.base_image_bytes, fc)
                    && let Ok(span_vol) = crate::ext4_fs::Ext4Volume::open_bytes(&span_bytes)
                    && span_vol.read_file(&ack.path).ok().as_deref() != Some(exp_bytes.as_slice())
                {
                    rejections.push(RejectionReason::JointRelationMismatch {
                        detail: format!(
                            "span_block_effect_mismatch:client={} op={} path={} flush_cut={}",
                            ack.client_id, ack.op_id, ack.path, fc
                        ),
                    });
                }
            }
        }

        // Every observed file-mutating span in `events[0..cut_index]` MUST be accounted for!
        let mut observed_file_spans = 0usize;
        for (span_key, span) in &observed_spans {
            if span.op_name == "fsync" {
                historical_fsync_count += 1;
            }
            if is_file_mutating_op(&span.op_name) {
                observed_file_spans += 1;
                if !seen_ack_keys.contains(span_key) {
                    rejections.push(RejectionReason::UnaccountedObservedEffect {
                        client_id: span_key.1.clone(),
                        op_id: span_key.2.clone(),
                        op_name: span.op_name.clone(),
                    });
                }
            }
        }
        if observed_file_spans > 0 && bundle.acknowledged_ops.is_empty() {
            rejections.push(RejectionReason::DroppedHistoricalEffect {
                expected: observed_file_spans,
                observed: 0,
            });
        }
    }

    // 6. Verify exhaustive cut coverage against the ACTUAL observed event denominator (NEVER 65!)
    //    using per-cut materialized image digests and independent reader results (`fos-3uj6m.1`).
    //    Bare cut index ranges without per-cut evidence are refused (`UnprovenCutClaim`).
    let mut campaign_cuts_complete = false;
    let mut cut_reader_missing_dnr = false;
    if total_events > 0 {
        match (&bundle.executed_cuts, &bundle.executed_cut_indices) {
            (None, Some(indices)) if !indices.is_empty() => {
                rejections.push(RejectionReason::UnprovenCutClaim {
                    claimed_cuts: indices.len(),
                    evidenced_cuts: 0,
                });
            }
            (Some(cut_evidences), maybe_indices) => {
                if let Some(indices) = maybe_indices
                    && indices.len() != cut_evidences.len()
                {
                    rejections.push(RejectionReason::UnprovenCutClaim {
                        claimed_cuts: indices.len(),
                        evidenced_cuts: cut_evidences.len(),
                    });
                }
                let mut seen = BTreeSet::new();
                let mut dupes = Vec::new();
                let mut all_evidences_ok = true;
                let expected_cut_digests = bundle
                    .stream
                    .durable_cut_digests_all(bundle.base_image_bytes);
                for ev in cut_evidences {
                    let c = ev.cut_index;
                    if c == 0 || c > total_events || !seen.insert(c) {
                        dupes.push(c);
                        all_evidences_ok = false;
                        continue;
                    }
                    if !ev.reader_kind.is_independent() {
                        all_evidences_ok = false;
                        rejections.push(RejectionReason::ProducerDecoderNotIndependent {
                            reader_tool: ev.reader_tool.clone(),
                        });
                        continue;
                    }
                    if ev.status == CheckStatus::DidNotRun {
                        all_evidences_ok = false;
                        cut_reader_missing_dnr = true;
                        rejections.push(RejectionReason::MissingIndependentReader {
                            detail: format!("cut {c}: {} did not run", ev.reader_tool),
                        });
                        continue;
                    }
                    if ev.status != CheckStatus::Passed || !ev.structural_valid {
                        all_evidences_ok = false;
                        rejections.push(RejectionReason::ReaderStructuralFailure {
                            detail: format!(
                                "cut {c}: independent reader reported invalid structure"
                            ),
                        });
                        continue;
                    }
                    match &expected_cut_digests {
                        Ok(digests) => {
                            let expected_digest = &digests[c - 1];
                            if ev.image_digest != *expected_digest {
                                all_evidences_ok = false;
                                rejections.push(RejectionReason::ReaderImageDigestMismatch {
                                    expected: expected_digest.clone(),
                                    observed: ev.image_digest.clone(),
                                });
                            }
                        }
                        Err(_) => {
                            all_evidences_ok = false;
                            rejections.push(RejectionReason::DurablePrefixMismatch {
                                expected: format!("valid_materialization_cut_{c}"),
                                observed: "stream_replay_error".to_owned(),
                            });
                        }
                    }
                }
                let missing: Vec<usize> = (1..=total_events)
                    .filter(|c| !seen.contains(c))
                    .collect();
                if !missing.is_empty() || !dupes.is_empty() {
                    rejections.push(RejectionReason::MissingOrDuplicateCut {
                        expected_cuts: total_events,
                        missing_cuts: missing,
                        duplicate_cuts: dupes,
                    });
                } else if all_evidences_ok
                    && maybe_indices
                        .as_ref()
                        .is_none_or(|idx| idx.len() == cut_evidences.len())
                {
                    campaign_cuts_complete = true;
                }
            }
            _ => {}
        }
    }

    // 7. Verify persistence profile, sync debt, and replica failure-domain rules (`fos-8het`).
    let cut_sync_debt = if bundle.cut_index == 0 {
        0
    } else if bundle.cut_index <= total_events {
        bundle.stream.events[bundle.cut_index - 1].sync_debt
    } else {
        bundle.stream.current_sync_debt()
    };

    let mut replica_covered_dishonest_primary = false;
    if let Some(ref replica) = bundle.replica {
        if replica.device_id == bundle.stream.block_owner_device_id {
            rejections.push(RejectionReason::SameDomainReplicaForbidden {
                device_id: replica.device_id.clone(),
            });
        } else if replica.structural_valid {
            let all_ack_preserved = if use_projected_namespace {
                replica.recovered_files == expected_namespace
            } else {
                bundle.acknowledged_ops.iter().all(|ack| {
                    if !ack.sync_acknowledged {
                        return true;
                    }
                    match &ack.expected_content {
                        Some(exp) => replica.recovered_files.get(&ack.path) == Some(exp),
                        None => !replica.recovered_files.contains_key(&ack.path),
                    }
                })
            };
            replica_covered_dishonest_primary = all_ack_preserved;
        }
    }

    match bundle.stream.persistence_profile {
        PersistenceProfile::HonestSyncAll => {
            if cut_sync_debt > 0 && bundle.acknowledged_ops.iter().any(|a| a.sync_acknowledged) {
                rejections.push(RejectionReason::SkippedFlushDebtOutstanding {
                    sync_debt: cut_sync_debt,
                });
            }
        }
        PersistenceProfile::SkipFlush => {
            if cut_sync_debt > 0 {
                rejections.push(RejectionReason::SkippedFlushDebtOutstanding {
                    sync_debt: cut_sync_debt,
                });
            }
        }
        PersistenceProfile::DishonestDropFlushes => {
            if !replica_covered_dishonest_primary {
                rejections.push(RejectionReason::DishonestFlushWithoutIndependentReplica);
            }
        }
    }

    // 8. Verify independent recovery reader binding & recovered namespace/content!
    let mut reader_missing_did_not_run = false;
    let mut reader_independent_ok = false;
    let mut reader_external_ok = false;

    match &bundle.reader_report {
        None => {
            reader_missing_did_not_run = true;
            rejections.push(RejectionReason::MissingIndependentReader {
                detail: "no recovery reader report supplied".into(),
            });
        }
        Some(reader) => {
            if !reader.reader_kind.is_independent() {
                rejections.push(RejectionReason::ProducerDecoderNotIndependent {
                    reader_tool: reader.reader_tool.clone(),
                });
            } else if reader.status == CheckStatus::DidNotRun {
                reader_missing_did_not_run = true;
                rejections.push(RejectionReason::MissingIndependentReader {
                    detail: reader
                        .reason
                        .clone()
                        .unwrap_or_else(|| format!("{} did not run", reader.reader_tool)),
                });
            } else {
                if reader.source_revision != bundle.declared_source_revision {
                    rejections.push(RejectionReason::SourceRevisionMismatch {
                        expected: bundle.declared_source_revision.clone(),
                        observed: reader.source_revision.clone(),
                    });
                }
                if reader.image_digest != computed_cut_digest {
                    rejections.push(RejectionReason::ReaderImageDigestMismatch {
                        expected: computed_cut_digest.clone(),
                        observed: reader.image_digest.clone(),
                    });
                }
                if reader.detected_format != bundle.declared_format {
                    rejections.push(RejectionReason::ReaderFormatMismatch {
                        expected: bundle.declared_format.clone(),
                        observed: reader.detected_format.clone(),
                    });
                }
                if reader.status != CheckStatus::Passed || !reader.structural_valid {
                    rejections.push(RejectionReason::ReaderStructuralFailure {
                        detail: reader
                            .reason
                            .clone()
                            .unwrap_or_else(|| "independent reader reported invalid structure".into()),
                    });
                } else if use_projected_namespace {
                    // Compare against View 2 (Ordered Namespace Projection — handles overwrites
                    // and renames without wrongly requiring a superseded old file at its old path!).
                    let mut ns_ok = true;
                    for (path, exp_bytes) in &expected_namespace {
                        if reader.recovered_files.get(path) != Some(exp_bytes)
                            && !replica_covered_dishonest_primary
                        {
                            ns_ok = false;
                            rejections.push(RejectionReason::LostAcknowledgedWrite {
                                op_id: "projected_namespace".to_owned(),
                                path: path.clone(),
                            });
                        }
                    }
                    for obs_path in reader.recovered_files.keys() {
                        if !expected_namespace.contains_key(obs_path)
                            && !replica_covered_dishonest_primary
                        {
                            ns_ok = false;
                            rejections.push(RejectionReason::LostAcknowledgedWrite {
                                op_id: "unexpected_visible_path".to_owned(),
                                path: obs_path.clone(),
                            });
                        }
                    }
                    if ns_ok {
                        reader_independent_ok = true;
                        reader_external_ok = reader.reader_kind.is_external_tool();
                    }
                } else {
                    let mut all_present = true;
                    for ack in &bundle.acknowledged_ops {
                        if !ack.sync_acknowledged {
                            continue;
                        }
                        let matched = match &ack.expected_content {
                            Some(exp) => reader.recovered_files.get(&ack.path) == Some(exp),
                            None => !reader.recovered_files.contains_key(&ack.path),
                        };
                        if !matched && !replica_covered_dishonest_primary {
                            all_present = false;
                            rejections.push(RejectionReason::LostAcknowledgedWrite {
                                op_id: ack.op_id.clone(),
                                path: ack.path.clone(),
                            });
                        }
                    }
                    if all_present {
                        reader_independent_ok = true;
                        reader_external_ok = reader.reader_kind.is_external_tool();
                    }
                }
            }
        }
    }

    // 9. Enforce subject/embedding credit ceilings and workload-boundary discipline!
    //    A definite contradiction ALWAYS remains `Failed` even if reader/boundary/cap is missing!
    let model_only_subject = bundle.declared_engine.is_model_only();
    if model_only_subject {
        rejections.push(RejectionReason::ModelOnlySubjectCannotGrantRealCredit);
    }
    let can_qualify_g1 = bundle
        .declared_engine
        .can_qualify_g1_root(bundle.declared_embedding);

    let has_hard_violation = rejections.iter().any(|r| {
        !matches!(
            r,
            RejectionReason::HostedServerAloneCannotQualifyG1Root
                | RejectionReason::MissingIndependentReader { .. }
                | RejectionReason::ZeroObservedEvents
                | RejectionReason::WorkloadBoundaryIncomplete { .. }
                | RejectionReason::ResourceCapExceeded { .. }
        )
    });

    let hosted_served_recovery_credit =
        !model_only_subject && !has_hard_violation && total_events > 0;
    let independent_recovery_credit =
        hosted_served_recovery_credit && reader_independent_ok && !reader_missing_did_not_run;
    let external_e2fsprogs_credit = independent_recovery_credit && reader_external_ok;
    let all_calls_proven = independent_recovery_credit
        && workload_boundary_complete
        && !boundary_incomplete_dnr
        && !cap_exceeded_dnr;
    let served_campaign_credit = independent_recovery_credit
        && campaign_cuts_complete
        && !boundary_incomplete_dnr
        && !cap_exceeded_dnr;
    let g1_root_qualified = can_qualify_g1 && served_campaign_credit && external_e2fsprogs_credit;

    if !can_qualify_g1 && !model_only_subject {
        rejections.push(RejectionReason::HostedServerAloneCannotQualifyG1Root);
    }

    let status = if has_hard_violation {
        CheckStatus::Failed
    } else if total_events == 0
        || reader_missing_did_not_run
        || cut_reader_missing_dnr
        || boundary_incomplete_dnr
        || cap_exceeded_dnr
    {
        CheckStatus::DidNotRun
    } else {
        CheckStatus::Passed
    };

    let historical_effect_count = if use_projected_namespace {
        historical_ledger
            .iter()
            .filter(|e| is_file_mutating_op(&e.op_name))
            .count()
    } else {
        observed_spans
            .values()
            .filter(|s| is_file_mutating_op(&s.op_name))
            .count()
    };
    let projected_visible_file_count = if use_projected_namespace {
        expected_namespace.len()
    } else {
        bundle
            .reader_report
            .as_ref()
            .map_or(0, |r| r.recovered_files.len())
    };

    RecoveryJudgment {
        status,
        model_only_subject,
        hosted_served_recovery_credit,
        independent_recovery_credit,
        external_e2fsprogs_credit,
        served_campaign_credit,
        all_calls_proven,
        workload_boundary_complete,
        g1_root_qualified,
        observed_event_count: total_events,
        historical_effect_count,
        historical_fsync_count,
        projected_visible_file_count,
        computed_base_digest,
        computed_cut_digest,
        computed_receipt_digest,
        computed_receipt_v2_digest,
        rejections,
    }
}
