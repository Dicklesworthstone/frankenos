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

/// One client-observed acknowledged mutation bound to `(op_id, mount_gen, client_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAckRecord {
    pub op_id: String,
    pub client_id: String,
    pub mount_gen: u64,
    pub path: String,
    pub expected_content: Option<Vec<u8>>,
    pub sync_acknowledged: bool,
}

/// Optional replica evidence for dishonest-primary survival checks (`fos-8het`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaEvidence {
    pub device_id: String,
    pub recovered_files: BTreeMap<String, Vec<u8>>,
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
    pub base_image_bytes: &'a [u8],
    pub cut_image_bytes: &'a [u8],
    pub stream: &'a ObservedBlockStream,
    pub cut_index: usize,
    /// Optional executed cut sequence for campaign coverage verification (`1..=N` bijection).
    pub executed_cut_indices: Option<Vec<usize>>,
    pub acknowledged_ops: Vec<ClientAckRecord>,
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
    BlockBoundaryFormatMismatch { declared: String, detected: String },
    GeometryMismatch { declared: String, detected: String },
    BaseImageLineageMismatch { expected: String, observed: String },
    StreamDigestTampered,
    MountGenerationMismatch { expected: u64, observed: u64 },
    OwnerPidMismatch { expected: u32, observed: u32 },
    OperationIdUnobserved { op_id: String },
    ZeroObservedEvents,
    InvalidCutIndex { cut_index: usize, total_events: usize },
    DurablePrefixMismatch { expected: String, observed: String },
    MissingOrDuplicateCut {
        expected_cuts: usize,
        missing_cuts: Vec<usize>,
        duplicate_cuts: Vec<usize>,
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
    pub g1_root_qualified: bool,
    pub observed_event_count: usize,
    pub computed_base_digest: String,
    pub computed_cut_digest: String,
    pub computed_receipt_digest: String,
    pub rejections: Vec<RejectionReason>,
}

impl RecoveryJudgment {
    pub fn first_mismatch(&self) -> Option<String> {
        self.rejections.first().map(|r| format!("{r:?}"))
    }
}

/// Compute the deterministic cryptographic receipt digest directly over the raw image bytes,
/// observed block stream digest, cut index, and independent reader outcome.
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

    if let Some(ref asserted) = bundle.asserted_receipt_digest
        && asserted != &computed_receipt_digest
    {
        rejections.push(RejectionReason::TamperedReceiptDigest {
            expected: computed_receipt_digest.clone(),
            asserted: asserted.clone(),
        });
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

    // 3. Verify observed event count, per-event attribution, and monotonic sequence numbers.
    let total_events = bundle.stream.events.len();
    if total_events == 0 {
        rejections.push(RejectionReason::ZeroObservedEvents);
    }
    let mut observed_ops: BTreeSet<&str> = BTreeSet::new();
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
        observed_ops.insert(ev.op_id.as_str());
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

    // 5. Verify every acknowledged client op_id was genuinely observed in the block stream
    //    at the declared mount generation.
    for ack in &bundle.acknowledged_ops {
        if ack.mount_gen != bundle.declared_mount_gen {
            rejections.push(RejectionReason::MountGenerationMismatch {
                expected: bundle.declared_mount_gen,
                observed: ack.mount_gen,
            });
        }
        if !observed_ops.contains(ack.op_id.as_str()) {
            rejections.push(RejectionReason::OperationIdUnobserved {
                op_id: ack.op_id.clone(),
            });
        }
    }

    // 6. Verify exhaustive cut coverage against the ACTUAL observed event denominator (NEVER 65!),
    //    rejecting any omitted cut even when compensated by a duplicate cut index!
    let mut campaign_cuts_complete = false;
    if let Some(ref cuts) = bundle.executed_cut_indices {
        if total_events == 0 {
            // Already recorded ZeroObservedEvents.
        } else {
            let mut seen = BTreeSet::new();
            let mut dupes = Vec::new();
            for &c in cuts {
                if c == 0 || c > total_events || !seen.insert(c) {
                    dupes.push(c);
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
            } else {
                campaign_cuts_complete = true;
            }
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
            // Check whether independent-domain replica preserved every acknowledged synced write.
            let all_ack_preserved = bundle.acknowledged_ops.iter().all(|ack| {
                if !ack.sync_acknowledged {
                    return true;
                }
                match &ack.expected_content {
                    Some(exp) => replica.recovered_files.get(&ack.path) == Some(exp),
                    None => !replica.recovered_files.contains_key(&ack.path),
                }
            });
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
                } else {
                    // Check every acknowledged synced write against recovered files (unless an
                    // independent-domain replica explicitly covered a dishonest primary!).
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

    // 9. Enforce subject/embedding credit ceilings!
    let model_only_subject = bundle.declared_engine.is_model_only();
    if model_only_subject {
        rejections.push(RejectionReason::ModelOnlySubjectCannotGrantRealCredit);
    }
    let can_qualify_g1 = bundle
        .declared_engine
        .can_qualify_g1_root(bundle.declared_embedding);

    // Check whether any hard integrity/binding violation occurred (excluding the G1 ceiling
    // and missing-reader / zero-events `DidNotRun` conditions).
    let has_hard_violation = rejections.iter().any(|r| {
        !matches!(
            r,
            RejectionReason::HostedServerAloneCannotQualifyG1Root
                | RejectionReason::MissingIndependentReader { .. }
                | RejectionReason::ZeroObservedEvents
        )
    });

    let hosted_served_recovery_credit =
        !model_only_subject && !has_hard_violation && total_events > 0;
    let independent_recovery_credit =
        hosted_served_recovery_credit && reader_independent_ok && !reader_missing_did_not_run;
    let external_e2fsprogs_credit = independent_recovery_credit && reader_external_ok;
    let served_campaign_credit = independent_recovery_credit && campaign_cuts_complete;
    let g1_root_qualified = can_qualify_g1 && served_campaign_credit && external_e2fsprogs_credit;

    if !can_qualify_g1 && !model_only_subject {
        rejections.push(RejectionReason::HostedServerAloneCannotQualifyG1Root);
    }

    let status = if has_hard_violation {
        CheckStatus::Failed
    } else if total_events == 0 || reader_missing_did_not_run {
        CheckStatus::DidNotRun
    } else {
        CheckStatus::Passed
    };

    RecoveryJudgment {
        status,
        model_only_subject,
        hosted_served_recovery_credit,
        independent_recovery_credit,
        external_e2fsprogs_credit,
        served_campaign_credit,
        g1_root_qualified,
        observed_event_count: total_events,
        computed_base_digest,
        computed_cut_digest,
        computed_receipt_digest,
        rejections,
    }
}
