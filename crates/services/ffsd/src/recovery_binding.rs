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
use crate::ext4::{EXT4_MAGIC_OFFSET, EXT4_SUPER_MAGIC, JOURNAL_SLOTS, JOURNAL_START_LBA};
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

const STREAM_DIGEST_V2_TAG: &str = "FOS-STO-STREAM-V2";
const RECEIPT_V1_LEN_TAG: &str = "FOS-STO-RECEIPT-V1-LEN";
const RECEIPT_V3_TAG: &str = "FOS-STO-RECEIPT-V3";

fn push_len_field(buf: &mut String, val: &str) {
    use std::fmt::Write as _;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = write!(buf, "{}:{val};", val.len());
}

fn push_len_opt(buf: &mut String, val: Option<&str>) {
    match val {
        Some(v) => {
            buf.push_str("1:");
            push_len_field(buf, v);
        }
        None => buf.push_str("0:;"),
    }
}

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
        matches!(
            (self, embedding),
            (Self::FfsCoreExt4, EmbeddingKind::Native)
        )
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
        let min_frnk_bytes = BLOCK_SIZE * (JOURNAL_START_LBA as usize + JOURNAL_SLOTS);
        if raw.len() < min_frnk_bytes {
            return DetectedBlockFormat::UnknownOrCorrupt {
                reason: format!(
                    "truncated FRNKEXT4 image: {} bytes < minimum {} bytes for {} journal slots",
                    raw.len(),
                    min_frnk_bytes,
                    JOURNAL_SLOTS
                ),
                total_bytes: raw.len(),
            };
        }
        let magic = u16::from_le_bytes([sb_blk[EXT4_MAGIC_OFFSET], sb_blk[EXT4_MAGIC_OFFSET + 1]]);
        if magic != EXT4_SUPER_MAGIC {
            return DetectedBlockFormat::UnknownOrCorrupt {
                reason: format!("FRNKEXT4 header with bad magic 0x{magic:04x}"),
                total_bytes: raw.len(),
            };
        }
        let mount_gen = u64::from_le_bytes(sb_blk[8..16].try_into().unwrap_or([0u8; 8]));
        let block_size = u32::from_le_bytes(sb_blk[16..20].try_into().unwrap_or([0u8; 4]));
        if block_size as usize != BLOCK_SIZE {
            return DetectedBlockFormat::UnknownOrCorrupt {
                reason: format!("FRNKEXT4 header with unsupported block_size {block_size}"),
                total_bytes: raw.len(),
            };
        }
        let expected_mac = blake3_hex(&sb_blk[..2048]);
        let stored_mac = std::str::from_utf8(&sb_blk[2048..2048 + expected_mac.len()]);
        if stored_mac != Ok(expected_mac.as_str()) {
            return DetectedBlockFormat::UnknownOrCorrupt {
                reason: "FRNKEXT4 superblock BLAKE3 MAC mismatch".into(),
                total_bytes: raw.len(),
            };
        }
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
    if bg_bb != BLOCK_BITMAP_BLOCK
        || bg_ib != INODE_BITMAP_BLOCK
        || bg_it != INODE_TABLE_START_BLOCK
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
        let mut out = String::new();
        push_len_field(&mut out, &self.seq.to_string());
        push_len_field(&mut out, self.kind.as_str());
        let lba_str = self.lba.map(|v| v.to_string());
        push_len_opt(&mut out, lba_str.as_deref());
        push_len_field(&mut out, &self.byte_len.to_string());
        push_len_opt(&mut out, self.pre_block_digest.as_deref());
        push_len_opt(&mut out, self.post_block_digest.as_deref());
        push_len_field(&mut out, if self.flushed_durably { "1" } else { "0" });
        push_len_field(&mut out, &self.sync_debt.to_string());
        push_len_field(&mut out, &self.op_id);
        push_len_field(&mut out, &self.client_id);
        push_len_field(&mut out, &self.op_name);
        push_len_field(&mut out, &self.mount_gen.to_string());
        push_len_field(&mut out, &self.owner_pid.to_string());
        push_len_field(&mut out, &self.block_owner_device_id);
        push_len_field(&mut out, &self.durable_prefix_digest);
        out
    }

    fn canonical_chain_input_v1_legacy(&self) -> String {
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
        let mut acc = String::new();
        push_len_field(&mut acc, STREAM_DIGEST_V2_TAG);
        push_len_field(&mut acc, &self.source_revision);
        push_len_field(&mut acc, self.engine.as_str());
        push_len_field(&mut acc, &self.features);
        push_len_field(&mut acc, &self.transport);
        push_len_field(&mut acc, self.embedding.as_str());
        push_len_field(&mut acc, self.persistence_profile.as_str());
        push_len_field(&mut acc, &self.format_id);
        push_len_field(&mut acc, &self.geometry_tag);
        push_len_field(&mut acc, &self.owner_pid.to_string());
        push_len_field(&mut acc, &self.block_owner_device_id);
        push_len_field(&mut acc, &self.mount_gen.to_string());
        push_len_field(&mut acc, &self.base_image_digest);
        push_len_field(&mut acc, &self.events.len().to_string());
        for ev in &self.events {
            let line = ev.canonical_chain_input();
            push_len_field(&mut acc, &line);
        }
        format!("v2:{}", blake3_hex(acc.as_bytes()))
    }

    fn recompute_stream_digest_v1_legacy(&self) -> String {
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
            acc.push_str(&ev.canonical_chain_input_v1_legacy());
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
                    let start = usize::try_from(lba)
                        .ok()
                        .and_then(|b| b.checked_mul(BLOCK_SIZE))
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    let end = start
                        .checked_add(BLOCK_SIZE)
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    if end > durable.len() {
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
                    let start = usize::try_from(lba)
                        .ok()
                        .and_then(|b| b.checked_mul(BLOCK_SIZE))
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    let end = start
                        .checked_add(BLOCK_SIZE)
                        .ok_or(FfsdError::OutOfBounds(lba))?;
                    if end > durable.len() {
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
        let next_pending = self.pending_unflushed + 1;
        let ev = BlockTraceEvent {
            seq: self.stream.events.len() + 1,
            kind: TraceEventKind::WriteBlock,
            lba: Some(lba),
            byte_len: BLOCK_SIZE,
            pre_block_digest: Some(blake3_hex(pre_block)),
            post_block_digest: Some(blake3_hex(post_block)),
            post_block_bytes: Some(post_block.to_vec()),
            flushed_durably: false,
            sync_debt: next_pending,
            op_id: op_id.to_owned(),
            client_id: client_id.to_owned(),
            op_name: op_name.to_owned(),
            mount_gen,
            owner_pid: self.stream.owner_pid,
            block_owner_device_id: self.stream.block_owner_device_id.clone(),
            durable_prefix_digest: self.durable_image_digest.clone(),
        };
        self.append_event(ev)?;
        self.pending_unflushed = next_pending;
        Ok(())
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
        let next_pending = if flushed_durably {
            0
        } else {
            self.pending_unflushed
        };
        let next_durable = if flushed_durably {
            new_durable_digest
        } else {
            self.durable_image_digest.clone()
        };
        let ev = BlockTraceEvent {
            seq: self.stream.events.len() + 1,
            kind: TraceEventKind::Flush,
            lba: None,
            byte_len: 0,
            pre_block_digest: None,
            post_block_digest: None,
            post_block_bytes: None,
            flushed_durably,
            sync_debt: next_pending,
            op_id: op_id.to_owned(),
            client_id: client_id.to_owned(),
            op_name: op_name.to_owned(),
            mount_gen,
            owner_pid: self.stream.owner_pid,
            block_owner_device_id: self.stream.block_owner_device_id.clone(),
            durable_prefix_digest: next_durable.clone(),
        };
        self.append_event(ev)?;
        self.pending_unflushed = next_pending;
        self.durable_image_digest = next_durable;
        Ok(())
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

    /// Full length-prefixed canonical joint tuple used for exact multiset comparison and
    /// receipt binding. Never leaks raw payload bytes (uses BLAKE3 digest + length).
    pub fn canonical_joint_tuple(&self, resolved_op_name: &str) -> String {
        let dig = self.content_digest();
        let len = self.effective_byte_len().to_string();
        let mut out = String::new();
        push_len_field(&mut out, &self.mount_gen.to_string());
        push_len_field(&mut out, &self.client_id);
        push_len_field(&mut out, &self.op_id);
        push_len_field(&mut out, resolved_op_name);
        push_len_field(&mut out, &self.path);
        push_len_opt(&mut out, self.dst_path.as_deref());
        push_len_opt(&mut out, dig.as_deref());
        push_len_field(&mut out, &len);
        push_len_field(&mut out, &self.flags);
        out
    }

    fn canonical_joint_tuple_legacy(&self, resolved_op_name: &str) -> String {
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
        let len = self.byte_len.to_string();
        let mut out = String::new();
        push_len_field(&mut out, &self.mount_gen.to_string());
        push_len_field(&mut out, &self.client_id);
        push_len_field(&mut out, &self.op_id);
        push_len_field(&mut out, &self.op_name);
        push_len_field(&mut out, &self.path);
        push_len_opt(&mut out, self.dst_path.as_deref());
        push_len_opt(&mut out, self.content_digest.as_deref());
        push_len_field(&mut out, &len);
        push_len_field(&mut out, &self.flags);
        out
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
    SourceRevisionMismatch {
        expected: String,
        observed: String,
    },
    EngineMismatch {
        expected: String,
        observed: String,
    },
    FeatureMismatch {
        expected: String,
        observed: String,
    },
    TransportMismatch {
        expected: String,
        observed: String,
    },
    EmbeddingMismatch {
        expected: String,
        observed: String,
    },
    BlockBoundaryFormatMismatch {
        declared: String,
        detected: String,
    },
    GeometryMismatch {
        declared: String,
        detected: String,
    },
    BaseImageLineageMismatch {
        expected: String,
        observed: String,
    },
    StreamDigestTampered,
    MountGenerationMismatch {
        expected: u64,
        observed: u64,
    },
    OwnerPidMismatch {
        expected: u32,
        observed: u32,
    },
    ServingInstanceOrRunMismatch {
        expected: String,
        observed: String,
    },
    OperationIdUnobserved {
        op_id: String,
    },
    ClientOperationUnobserved {
        client_id: String,
        op_id: String,
    },
    FutureOperationAtEarlierCut {
        client_id: String,
        op_id: String,
        op_first_seq: usize,
        cut_index: usize,
    },
    DuplicateAcknowledgedOperation {
        client_id: String,
        op_id: String,
    },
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
    JointRelationMismatch {
        detail: String,
    },
    RetryOrRefusalMutatedState {
        client_id: String,
        op_id: String,
        detail: String,
    },
    DroppedHistoricalEffect {
        expected: usize,
        observed: usize,
    },
    WorkloadBoundaryIncomplete {
        detail: String,
    },
    ResourceCapExceeded {
        detail: String,
    },
    ZeroObservedEvents,
    InvalidCutIndex {
        cut_index: usize,
        total_events: usize,
    },
    DurablePrefixMismatch {
        expected: String,
        observed: String,
    },
    MissingOrDuplicateCut {
        expected_cuts: usize,
        missing_cuts: Vec<usize>,
        duplicate_cuts: Vec<usize>,
    },
    UnprovenCutClaim {
        claimed_cuts: usize,
        evidenced_cuts: usize,
    },
    LostAcknowledgedWrite {
        op_id: String,
        path: String,
    },
    SkippedFlushDebtOutstanding {
        sync_debt: usize,
    },
    DishonestFlushWithoutIndependentReplica,
    SameDomainReplicaForbidden {
        device_id: String,
    },
    MissingIndependentReader {
        detail: String,
    },
    ProducerDecoderNotIndependent {
        reader_tool: String,
    },
    ReaderImageDigestMismatch {
        expected: String,
        observed: String,
    },
    ReaderFormatMismatch {
        expected: String,
        observed: String,
    },
    ReaderStructuralFailure {
        detail: String,
    },
    TamperedReceiptDigest {
        expected: String,
        asserted: String,
    },
    UnsupportedLegacyDigestVersion {
        kind: &'static str,
        detail: String,
    },
    UncheckedOperationEvidence {
        detail: String,
    },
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

/// Compute length-prefixed V1-compatible receipt digest.
pub fn compute_evidence_receipt_digest(
    base_image_bytes: &[u8],
    cut_image_bytes: &[u8],
    stream_digest: &str,
    cut_index: usize,
    reader: Option<&IndependentReaderReport>,
) -> String {
    let base_d = blake3_hex(base_image_bytes);
    let cut_d = blake3_hex(cut_image_bytes);
    let mut acc = String::new();
    push_len_field(&mut acc, RECEIPT_V1_LEN_TAG);
    push_len_field(&mut acc, &base_d);
    push_len_field(&mut acc, &cut_d);
    push_len_field(&mut acc, stream_digest);
    push_len_field(&mut acc, &cut_index.to_string());
    match reader {
        Some(r) => {
            push_len_field(&mut acc, "some");
            push_len_field(&mut acc, r.reader_kind.as_str());
            push_len_field(&mut acc, r.status.as_str());
            push_len_field(&mut acc, &r.image_digest);
            push_len_field(&mut acc, if r.structural_valid { "1" } else { "0" });
            push_len_field(&mut acc, &r.recovered_files.len().to_string());
        }
        None => push_len_field(&mut acc, "none"),
    }
    format!("v1len:{}", blake3_hex(acc.as_bytes()))
}

fn compute_evidence_receipt_digest_v1_legacy(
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

/// Compute versioned length-prefixed receipt digest binding validated acknowledgements,
/// backend, source, embedding, cut coverage, and distinct reader identity (`fos-0268x` AC #4, #6, #7).
pub fn compute_evidence_receipt_digest_v2(bundle: &RecoveryEvidenceBundle<'_>) -> String {
    let base_d = blake3_hex(bundle.base_image_bytes);
    let cut_d = blake3_hex(bundle.cut_image_bytes);
    let stream_d = bundle.stream.recompute_stream_digest();
    let mut acc = String::new();
    push_len_field(&mut acc, RECEIPT_V3_TAG);
    push_len_field(&mut acc, &bundle.declared_source_revision);
    push_len_field(&mut acc, bundle.declared_engine.as_str());
    push_len_field(&mut acc, &bundle.declared_features);
    push_len_field(&mut acc, &bundle.declared_transport);
    push_len_field(&mut acc, bundle.declared_embedding.as_str());
    push_len_field(&mut acc, &bundle.declared_format);
    push_len_field(&mut acc, &bundle.declared_geometry);
    push_len_field(&mut acc, &bundle.declared_mount_gen.to_string());
    push_len_field(&mut acc, &bundle.declared_owner_pid.to_string());
    push_len_opt(&mut acc, bundle.declared_serving_instance_id.as_deref());
    push_len_opt(&mut acc, bundle.declared_run_id.as_deref());
    push_len_field(&mut acc, &bundle.stream.block_owner_device_id);
    push_len_field(&mut acc, &base_d);
    push_len_field(&mut acc, &cut_d);
    push_len_field(&mut acc, &stream_d);
    push_len_field(&mut acc, &bundle.cut_index.to_string());
    match (&bundle.executed_cuts, &bundle.executed_cut_indices) {
        (Some(evs), maybe_indices) => {
            push_len_field(&mut acc, "evidenced");
            let mut rows: Vec<String> = evs
                .iter()
                .map(|e| {
                    let mut row = String::new();
                    push_len_field(&mut row, &e.cut_index.to_string());
                    push_len_field(&mut row, &e.image_digest);
                    push_len_field(&mut row, e.reader_kind.as_str());
                    push_len_field(&mut row, &e.reader_tool);
                    push_len_field(&mut row, e.status.as_str());
                    push_len_field(&mut row, if e.structural_valid { "1" } else { "0" });
                    row
                })
                .collect();
            rows.sort();
            push_len_field(&mut acc, &rows.len().to_string());
            for row in rows {
                push_len_field(&mut acc, &row);
            }
            match maybe_indices {
                Some(cs) => {
                    push_len_field(&mut acc, "indices_some");
                    let mut sorted = cs.clone();
                    sorted.sort_unstable();
                    push_len_field(&mut acc, &sorted.len().to_string());
                    for c in sorted {
                        push_len_field(&mut acc, &c.to_string());
                    }
                }
                None => push_len_field(&mut acc, "indices_none"),
            }
        }
        (None, Some(cs)) => {
            push_len_field(&mut acc, "unproven");
            let mut sorted = cs.clone();
            sorted.sort_unstable();
            push_len_field(&mut acc, &sorted.len().to_string());
            for c in sorted {
                push_len_field(&mut acc, &c.to_string());
            }
        }
        (None, None) => push_len_field(&mut acc, "none"),
    }
    match &bundle.independent_client_log {
        Some(log) => {
            push_len_field(&mut acc, "client_log_some");
            push_len_field(&mut acc, &log.source_revision);
            push_len_field(&mut acc, &log.run_id);
            push_len_field(&mut acc, &log.serving_instance_id);
            push_len_field(&mut acc, &log.device_id);
            push_len_field(&mut acc, &log.mount_gen.to_string());
            push_len_field(&mut acc, &log.owner_pid.to_string());
            push_len_field(
                &mut acc,
                if log.workload_boundary_complete { "1" } else { "0" },
            );
            push_len_field(
                &mut acc,
                if log.enforce_bounded_caps { "1" } else { "0" },
            );
            push_len_field(&mut acc, &log.calls.len().to_string());
            for c in &log.calls {
                let op_n = c.op_name.as_deref().unwrap_or("unspecified");
                push_len_field(&mut acc, &c.canonical_joint_tuple(op_n));
                push_len_field(&mut acc, if c.sync_acknowledged { "1" } else { "0" });
                push_len_field(&mut acc, c.outcome.as_str());
            }
        }
        None => push_len_field(&mut acc, "client_log_none"),
    }
    match &bundle.replica {
        Some(rep) => {
            push_len_field(&mut acc, "replica_some");
            push_len_field(&mut acc, &rep.device_id);
            push_len_field(&mut acc, if rep.structural_valid { "1" } else { "0" });
            push_len_field(&mut acc, &rep.recovered_files.len().to_string());
            for (path, bytes) in &rep.recovered_files {
                push_len_field(&mut acc, path);
                push_len_field(&mut acc, &blake3_hex(bytes));
            }
        }
        None => push_len_field(&mut acc, "replica_none"),
    }
    match &bundle.reader_report {
        Some(r) => {
            push_len_field(&mut acc, "some");
            push_len_field(&mut acc, r.reader_kind.as_str());
            push_len_field(&mut acc, &r.reader_tool);
            push_len_field(&mut acc, &r.source_revision);
            push_len_field(&mut acc, &r.detected_format);
            push_len_field(&mut acc, r.status.as_str());
            push_len_field(&mut acc, &r.image_digest);
            push_len_field(&mut acc, if r.structural_valid { "1" } else { "0" });
            push_len_field(&mut acc, &r.recovered_files.len().to_string());
            for (path, bytes) in &r.recovered_files {
                push_len_field(&mut acc, path);
                push_len_field(&mut acc, &blake3_hex(bytes));
            }
        }
        None => push_len_field(&mut acc, "none"),
    }
    let mut ack_tuples: Vec<String> = bundle
        .acknowledged_ops
        .iter()
        .map(|a| {
            let op_n = a.op_name.as_deref().unwrap_or("unspecified");
            let mut item = String::new();
            push_len_field(&mut item, &a.canonical_joint_tuple(op_n));
            push_len_field(&mut item, if a.sync_acknowledged { "1" } else { "0" });
            push_len_field(&mut item, a.outcome.as_str());
            item
        })
        .collect();
    ack_tuples.sort();
    push_len_field(&mut acc, &ack_tuples.len().to_string());
    for item in ack_tuples {
        push_len_field(&mut acc, &item);
    }
    format!("v3:{}", blake3_hex(acc.as_bytes()))
}

fn compute_evidence_receipt_digest_v2_legacy(bundle: &RecoveryEvidenceBundle<'_>) -> String {
    let base_d = blake3_hex(bundle.base_image_bytes);
    let cut_d = blake3_hex(bundle.cut_image_bytes);
    let stream_d = bundle.stream.recompute_stream_digest_v1_legacy();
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
                a.canonical_joint_tuple_legacy(op_n),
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

/// Apply one logical effect to the projected namespace; returns `false` when the record lacked
/// expected content (or a known source projection for `mv`) so the judge marks it unchecked.
fn apply_effect_to_namespace(
    ns: &mut BTreeMap<String, Vec<u8>>,
    rec: &ClientAckRecord,
    op_name: &str,
) -> bool {
    match op_name {
        "write" => {
            if let Some(ref bytes) = rec.expected_content {
                ns.insert(rec.path.clone(), bytes.clone());
                true
            } else {
                false
            }
        }
        "append" => {
            if let Some(ref bytes) = rec.expected_content {
                ns.entry(rec.path.clone())
                    .or_default()
                    .extend_from_slice(bytes);
                true
            } else {
                false
            }
        }
        "mv" => {
            if let Some(ref dst) = rec.dst_path {
                if let Some(data) = ns.remove(&rec.path) {
                    ns.insert(dst.clone(), data);
                    true
                } else {
                    let src_prefix = format!("{}/", rec.path.trim_end_matches('/'));
                    let dst_base = dst.trim_end_matches('/');
                    let moved_children: Vec<(String, Vec<u8>)> = ns
                        .keys()
                        .filter(|k| k.starts_with(&src_prefix))
                        .cloned()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .filter_map(|old_k| {
                            let tail = old_k.strip_prefix(&src_prefix)?.to_owned();
                            let v = ns.remove(&old_k)?;
                            Some((format!("{dst_base}/{tail}"), v))
                        })
                        .collect();
                    if !moved_children.is_empty() {
                        for (new_k, v) in moved_children {
                            ns.insert(new_k, v);
                        }
                        true
                    } else if let Some(ref bytes) = rec.expected_content {
                        ns.insert(dst.clone(), bytes.clone());
                        true
                    } else {
                        false
                    }
                }
            } else {
                false
            }
        }
        "rm" => {
            ns.remove(&rec.path);
            true
        }
        _ => true,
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

    // Reject impossible self-contradictory intervals (`invoke_order > complete_order`) and
    // fail closed (`DidNotRun`) when any operation lacks the expected content/destination
    // needed to project its effect onto the namespace.
    for call in calls {
        if let (Some(inv), Some(comp)) = (call.invoke_order, call.complete_order)
            && inv > comp
        {
            return ConcurrentOrderResult {
                status: CheckStatus::Failed,
                commuted_independent_pair: false,
                overlapping_same_path: false,
                legal_linearizations_matching: 0,
                distinct_possible_namespaces: 0,
                chosen_order: Vec::new(),
                reason: Some("invalid_call_interval:invoke_order_after_complete_order".to_owned()),
            };
        }
        let op_n = call.op_name.as_deref().unwrap_or("write");
        if (matches!(op_n, "write" | "append") && call.expected_content.is_none())
            || (op_n == "mv" && call.dst_path.is_none())
        {
            return ConcurrentOrderResult {
                status: CheckStatus::DidNotRun,
                commuted_independent_pair: false,
                overlapping_same_path: false,
                legal_linearizations_matching: 0,
                distinct_possible_namespaces: 0,
                chosen_order: Vec::new(),
                reason: Some(
                    "unchecked_operation_missing_expected_content_or_dst".to_owned(),
                ),
            };
        }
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
    let mut any_unchecked = false;
    for ord in &all_orders {
        let mut ns = BTreeMap::new();
        let mut order_checked = true;
        for &idx in ord {
            let op_n = calls[idx].op_name.as_deref().unwrap_or("write");
            if !apply_effect_to_namespace(&mut ns, &calls[idx], op_n) {
                order_checked = false;
                any_unchecked = true;
                break;
            }
        }
        if !order_checked {
            continue;
        }
        if &ns == observed_files {
            matching_orders.push(ord.clone());
        }
        distinct_ns.insert(ns);
    }

    if distinct_ns.is_empty() && any_unchecked {
        return ConcurrentOrderResult {
            status: CheckStatus::DidNotRun,
            commuted_independent_pair,
            overlapping_same_path,
            legal_linearizations_matching: 0,
            distinct_possible_namespaces: 0,
            chosen_order: Vec::new(),
            reason: Some("unchecked_operation_missing_expected_content_or_source".to_owned()),
        };
    }

    if matching_orders.is_empty() {
        return ConcurrentOrderResult {
            status: CheckStatus::Failed,
            commuted_independent_pair,
            overlapping_same_path,
            legal_linearizations_matching: 0,
            distinct_possible_namespaces: distinct_ns.len(),
            chosen_order: Vec::new(),
            reason: Some(
                "partial_order_violation:observed_namespace_unreachable_under_legal_linearizations"
                    .to_owned(),
            ),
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
            reason: Some(
                "unresolved_concurrent_overlap_requires_independent_order_witness".to_owned(),
            ),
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
            let legacy_stream = bundle.stream.recompute_stream_digest_v1_legacy();
            let legacy_v1 = compute_evidence_receipt_digest_v1_legacy(
                bundle.base_image_bytes,
                bundle.cut_image_bytes,
                &legacy_stream,
                bundle.cut_index,
                bundle.reader_report.as_ref(),
            );
            let legacy_v1_cur_stream = compute_evidence_receipt_digest_v1_legacy(
                bundle.base_image_bytes,
                bundle.cut_image_bytes,
                &recomputed_stream_digest,
                bundle.cut_index,
                bundle.reader_report.as_ref(),
            );
            let legacy_v2 = compute_evidence_receipt_digest_v2_legacy(bundle);
            if asserted == &legacy_v1
                || asserted == &legacy_v1_cur_stream
                || asserted == &legacy_v2
            {
                rejections.push(RejectionReason::UnsupportedLegacyDigestVersion {
                    kind: "receipt_digest",
                    detail: "legacy unprefixed receipt digest version is unsupported; recompute with length-prefixed receipt format".into(),
                });
            } else {
                rejections.push(RejectionReason::TamperedReceiptDigest {
                    expected: computed_receipt_v2_digest.clone(),
                    asserted: asserted.clone(),
                });
            }
        }
    }

    // 1. Re-verify stream integrity and provenance header fields against declared identity.
    if bundle.stream.stream_digest != recomputed_stream_digest {
        if bundle.stream.stream_digest == bundle.stream.recompute_stream_digest_v1_legacy() {
            rejections.push(RejectionReason::UnsupportedLegacyDigestVersion {
                kind: "stream_digest",
                detail: "legacy V1 unprefixed stream_digest is unsupported; recompute with FOS-STO-STREAM-V2".into(),
            });
        } else {
            rejections.push(RejectionReason::StreamDigestTampered);
        }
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

    let mut actual_pending_writes: usize = 0;
    let mut actual_cut_sync_debt: usize = 0;
    for (idx, ev) in bundle.stream.events.iter().enumerate() {
        if ev.seq != idx + 1 {
            rejections.push(RejectionReason::StreamDigestTampered);
            break;
        }
        match ev.kind {
            TraceEventKind::WriteBlock => {
                actual_pending_writes = actual_pending_writes.saturating_add(1);
            }
            TraceEventKind::Flush => {
                if ev.flushed_durably {
                    actual_pending_writes = 0;
                }
            }
        }
        if ev.sync_debt != actual_pending_writes {
            rejections.push(RejectionReason::StreamDigestTampered);
            break;
        }
        if ev.seq == effective_cut {
            actual_cut_sync_debt = actual_pending_writes;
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
            let mut mixed_op = None;
            observed_spans
                .entry(key.clone())
                .and_modify(|sp| {
                    if sp.op_name != ev.op_name {
                        mixed_op = Some((sp.op_name.clone(), ev.op_name.clone()));
                    }
                    sp.last_seq = ev.seq;
                })
                .or_insert_with(|| TraceOpSpan {
                    op_name: ev.op_name.clone(),
                    first_seq: ev.seq,
                    last_seq: ev.seq,
                });
            if let Some((first_op, second_op)) = mixed_op {
                rejections.push(RejectionReason::OperationKindMismatch {
                    client_id: key.1,
                    op_id: key.2,
                    declared: first_op,
                    observed: second_op,
                });
            }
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
                    let ev_prefix =
                        &bundle.stream.events[bundle.cut_index - 1].durable_prefix_digest;
                    if ev_prefix != &computed_cut_digest {
                        rejections.push(RejectionReason::DurablePrefixMismatch {
                            expected: ev_prefix.clone(),
                            observed: computed_cut_digest.clone(),
                        });
                    }
                }
                // Also validate post-cut stream tail events when `executed_cuts` is absent so
                // corrupt OOB LBAs or missing post_block_bytes after `cut_index` fail closed (M13).
                if bundle.cut_index < total_events && bundle.executed_cuts.is_none() {
                    if let Ok(all_digests) = bundle
                        .stream
                        .durable_cut_digests_all(bundle.base_image_bytes)
                    {
                        for (idx, ev) in bundle.stream.events.iter().enumerate().skip(bundle.cut_index)
                        {
                            if ev.durable_prefix_digest != all_digests[idx] {
                                rejections.push(RejectionReason::DurablePrefixMismatch {
                                    expected: all_digests[idx].clone(),
                                    observed: ev.durable_prefix_digest.clone(),
                                });
                                break;
                            }
                        }
                    } else {
                        rejections.push(RejectionReason::DurablePrefixMismatch {
                            expected: "replayable-full-stream-tail".to_owned(),
                            observed: "stream_tail_replay_error".to_owned(),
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
    let mut unchecked_evidence_dnr = false;
    let mut no_log_observed_file_spans = 0usize;
    let mut no_log_verified_sync_ack_count = 0usize;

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
        let mut applied_by_partition: BTreeMap<(String, String), (String, String)> =
            BTreeMap::new();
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
                ClientAttemptOutcome::ReplayedRetry => match applied_by_partition.get(&part_key) {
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
                },
                ClientAttemptOutcome::Conflict => match applied_by_partition.get(&part_key) {
                    Some((_, orig_sig)) if orig_sig != &req_sig => {}
                    _ => {
                        rejections.push(RejectionReason::RetryOrRefusalMutatedState {
                            client_id: call.client_id.clone(),
                            op_id: call.op_id.clone(),
                            detail: "conflict_requires_prior_applied_different_request".to_owned(),
                        });
                    }
                },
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
            if !apply_effect_to_namespace(&mut expected_namespace, rec, &eff.op_name) {
                unchecked_evidence_dnr = true;
                rejections.push(RejectionReason::UncheckedOperationEvidence {
                    detail: format!(
                        "{} record {}:{} lacks expected_content for namespace verification",
                        eff.op_name, eff.client_id, eff.op_id
                    ),
                });
            }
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
                if let Some(fc) = span_flush_cut {
                    let matched = bundle
                        .stream
                        .materialize_durable_cut(bundle.base_image_bytes, fc)
                        .ok()
                        .and_then(|span_bytes| {
                            crate::ext4_fs::Ext4Volume::open_bytes(&span_bytes).ok()
                        })
                        .and_then(|span_vol| {
                            if let Some(ref dst) = ack.dst_path {
                                if dst != &ack.path && span_vol.read_file(&ack.path).is_ok() {
                                    return Some(false);
                                }
                                span_vol
                                    .read_file(dst)
                                    .ok()
                                    .map(|got| got.as_slice() == exp_bytes.as_slice())
                            } else {
                                span_vol
                                    .read_file(&ack.path)
                                    .ok()
                                    .map(|got| got.as_slice() == exp_bytes.as_slice())
                            }
                        })
                        .unwrap_or(false);
                    if !matched {
                        rejections.push(RejectionReason::JointRelationMismatch {
                            detail: format!(
                                "span_block_effect_mismatch:client={} op={} path={} flush_cut={}",
                                ack.client_id, ack.op_id, ack.path, fc
                            ),
                        });
                    }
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
        no_log_observed_file_spans = observed_file_spans;
        // Without an independent client log, every file-mutating acknowledgement must carry
        // verifiable expected content (or be an explicit `rm` checking absence), and at least
        // one sync-acknowledged file-mutating op must be verified when file mutations were
        // observed. Non-file ops (`fsync`/`mkdir`/`rmdir`) MUST NOT satisfy this guard (C1).
        let mut verified_sync_ack_count = 0usize;
        let mut saw_unsynced_file_ack = false;
        for ack in &bundle.acknowledged_ops {
            let key = (ack.mount_gen, ack.client_id.clone(), ack.op_id.clone());
            let resolved_op = ack
                .op_name
                .as_deref()
                .or_else(|| observed_spans.get(&key).map(|s| s.op_name.as_str()));
            if !ack.sync_acknowledged {
                if resolved_op.is_some_and(is_file_mutating_op) {
                    saw_unsynced_file_ack = true;
                }
                continue;
            }
            let is_file_op = resolved_op.is_some_and(is_file_mutating_op);
            let needs_expected_content = matches!(resolved_op, Some("write" | "append" | "mv"))
                || ack.dst_path.is_some();
            if needs_expected_content && ack.expected_content.is_none() {
                unchecked_evidence_dnr = true;
                rejections.push(RejectionReason::UncheckedOperationEvidence {
                    detail: format!(
                        "{} ack {}:{} lacks expected_content without independent_client_log",
                        resolved_op.unwrap_or("unspecified"),
                        ack.client_id,
                        ack.op_id
                    ),
                });
            } else if is_file_op {
                if resolved_op == Some("rm")
                    && (ack.expected_content.is_some() || ack.dst_path.is_some())
                {
                    unchecked_evidence_dnr = true;
                    rejections.push(RejectionReason::UncheckedOperationEvidence {
                        detail: format!(
                            "rm ack {}:{} carries unexpected content/dst_path",
                            ack.client_id, ack.op_id
                        ),
                    });
                } else {
                    verified_sync_ack_count += 1;
                }
            } else if resolved_op == Some("fsync") && saw_unsynced_file_ack {
                unchecked_evidence_dnr = true;
                rejections.push(RejectionReason::UncheckedOperationEvidence {
                    detail: format!(
                        "synced fsync {}:{} follows an unverified sync_acknowledged=false file op",
                        ack.client_id, ack.op_id
                    ),
                });
            }
        }
        no_log_verified_sync_ack_count = verified_sync_ack_count;
        if observed_file_spans > 0 && verified_sync_ack_count == 0 && !bundle.acknowledged_ops.is_empty()
        {
            unchecked_evidence_dnr = true;
            rejections.push(RejectionReason::UncheckedOperationEvidence {
                detail: "no sync-acknowledged file operations had expected content to verify"
                    .to_owned(),
            });
        }
    }

    // 6. Verify exhaustive cut coverage against the ACTUAL observed event denominator (NEVER 65!)
    //    using per-cut materialized image digests and independent reader results (`fos-3uj6m.1`).
    //    Bare cut index ranges without per-cut evidence are refused (`UnprovenCutClaim`).
    let mut campaign_cuts_complete = false;
    let mut cut_reader_missing_dnr = false;
    let mut all_cuts_external_tool = true;
    if total_events > 0 {
        match (&bundle.executed_cuts, &bundle.executed_cut_indices) {
            (None, Some(indices)) if !indices.is_empty() => {
                rejections.push(RejectionReason::UnprovenCutClaim {
                    claimed_cuts: indices.len(),
                    evidenced_cuts: 0,
                });
            }
            (Some(cut_evidences), maybe_indices) => {
                let mut seen = BTreeSet::new();
                let mut dupes = Vec::new();
                let mut all_evidences_ok = true;
                let expected_cut_digests = bundle
                    .stream
                    .durable_cut_digests_all(bundle.base_image_bytes);
                for ev in cut_evidences {
                    if !ev.reader_kind.is_external_tool() {
                        all_cuts_external_tool = false;
                    }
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
                let mut indices_match = true;
                if let Some(indices) = maybe_indices {
                    let claimed: BTreeSet<usize> = indices.iter().copied().collect();
                    if indices.len() != cut_evidences.len() || claimed != seen {
                        indices_match = false;
                        rejections.push(RejectionReason::UnprovenCutClaim {
                            claimed_cuts: indices.len(),
                            evidenced_cuts: cut_evidences.len(),
                        });
                    }
                }
                let missing: Vec<usize> =
                    (1..=total_events).filter(|c| !seen.contains(c)).collect();
                if !missing.is_empty() || !dupes.is_empty() {
                    rejections.push(RejectionReason::MissingOrDuplicateCut {
                        expected_cuts: total_events,
                        missing_cuts: missing,
                        duplicate_cuts: dupes,
                    });
                } else if all_evidences_ok && indices_match {
                    campaign_cuts_complete = true;
                }
            }
            _ => {}
        }
    }

    // 7. Verify persistence profile, sync debt, and replica failure-domain rules (`fos-8het`).
    if bundle.cut_index > total_events {
        actual_cut_sync_debt = actual_pending_writes;
    }
    let reported_cut_sync_debt = if bundle.cut_index == 0 {
        0
    } else if bundle.cut_index <= total_events {
        bundle.stream.events[bundle.cut_index - 1].sync_debt
    } else {
        bundle.stream.current_sync_debt()
    };
    let cut_sync_debt = reported_cut_sync_debt.max(actual_cut_sync_debt);
    let any_sync_acknowledged = bundle.acknowledged_ops.iter().any(|a| a.sync_acknowledged)
        || bundle
            .independent_client_log
            .as_ref()
            .is_some_and(|l| l.calls.iter().any(|c| c.sync_acknowledged));

    let mut replica_covered_dishonest_primary = false;
    if let Some(ref replica) = bundle.replica {
        if replica.device_id.trim().is_empty()
            || bundle.stream.block_owner_device_id.trim().is_empty()
            || replica.device_id.trim() == bundle.stream.block_owner_device_id.trim()
        {
            rejections.push(RejectionReason::SameDomainReplicaForbidden {
                device_id: replica.device_id.clone(),
            });
        } else if bundle.stream.persistence_profile == PersistenceProfile::DishonestDropFlushes
            && replica.structural_valid
            && !unchecked_evidence_dnr
        {
            let all_ack_preserved = if use_projected_namespace {
                replica.recovered_files == expected_namespace
            } else {
                (no_log_observed_file_spans == 0 || no_log_verified_sync_ack_count > 0)
                    && bundle.acknowledged_ops.iter().any(|a| a.sync_acknowledged)
                    && bundle.acknowledged_ops.iter().all(|ack| {
                        if !ack.sync_acknowledged {
                            return true;
                        }
                        let key = (ack.mount_gen, ack.client_id.clone(), ack.op_id.clone());
                        let resolved_op = ack
                            .op_name
                            .as_deref()
                            .or_else(|| observed_spans.get(&key).map(|s| s.op_name.as_str()));
                        if resolved_op.is_some_and(|op| !is_file_mutating_op(op)) {
                            return true;
                        }
                        match (&ack.expected_content, &ack.dst_path) {
                            (Some(exp), Some(dst)) => {
                                (dst == &ack.path
                                    || !replica.recovered_files.contains_key(&ack.path))
                                    && replica.recovered_files.get(dst) == Some(exp)
                            }
                            (Some(exp), None) => replica.recovered_files.get(&ack.path) == Some(exp),
                            (None, Some(_)) => false,
                            (None, None) => !replica.recovered_files.contains_key(&ack.path),
                        }
                    })
            };
            replica_covered_dishonest_primary = all_ack_preserved;
        }
    }

    match bundle.stream.persistence_profile {
        PersistenceProfile::HonestSyncAll => {
            if cut_sync_debt > 0 && any_sync_acknowledged {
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
                        detail: reader.reason.clone().unwrap_or_else(|| {
                            "independent reader reported invalid structure".into()
                        }),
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
                        let key = (ack.mount_gen, ack.client_id.clone(), ack.op_id.clone());
                        let resolved_op = ack
                            .op_name
                            .as_deref()
                            .or_else(|| observed_spans.get(&key).map(|s| s.op_name.as_str()));
                        if resolved_op.is_some_and(|op| !is_file_mutating_op(op)) {
                            continue;
                        }
                        let matched = match (&ack.expected_content, &ack.dst_path) {
                            (Some(exp), Some(dst)) => {
                                (dst == &ack.path
                                    || !reader.recovered_files.contains_key(&ack.path))
                                    && reader.recovered_files.get(dst) == Some(exp)
                            }
                            (Some(exp), None) => reader.recovered_files.get(&ack.path) == Some(exp),
                            (None, Some(_)) => false,
                            (None, None) => !reader.recovered_files.contains_key(&ack.path),
                        };
                        if !matched && !replica_covered_dishonest_primary {
                            all_present = false;
                            if ack.expected_content.is_some() || ack.dst_path.is_none() {
                                rejections.push(RejectionReason::LostAcknowledgedWrite {
                                    op_id: ack.op_id.clone(),
                                    path: ack.dst_path.clone().unwrap_or_else(|| ack.path.clone()),
                                });
                            }
                        }
                    }
                    if all_present && !unchecked_evidence_dnr {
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
                | RejectionReason::UncheckedOperationEvidence { .. }
        )
    });

    let hosted_served_recovery_credit =
        !model_only_subject && !has_hard_violation && !unchecked_evidence_dnr && total_events > 0;
    let independent_recovery_credit =
        hosted_served_recovery_credit && reader_independent_ok && !reader_missing_did_not_run;
    let external_e2fsprogs_credit =
        independent_recovery_credit && reader_external_ok && all_cuts_external_tool;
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
        || unchecked_evidence_dnr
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4_fs::Ext4Volume;

    #[test]
    fn trace_recorder_io_error_does_not_corrupt_sync_debt_or_durable_prefix() {
        let vol = Ext4Volume::format_memory(64, "RECIO").expect("format");
        let base_bytes = vol.to_bytes();
        let base_digest = blake3_hex(&base_bytes);

        let trace_path = PathBuf::from(format!("/tmp/fos-recio-{}.jsonl", std::process::id()));
        let moved_path = PathBuf::from(format!("/tmp/fos-recio-{}.moved", std::process::id()));
        struct Clean2(PathBuf, PathBuf);
        impl Drop for Clean2 {
            fn drop(&mut self) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort test temp cleanup"
                )]
                let _ = std::fs::remove_file(&self.0);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort test temp cleanup"
                )]
                let _ = std::fs::remove_file(&self.1);
            }
        }
        let _clean = Clean2(trace_path.clone(), moved_path.clone());

        let mut rec = BlockTraceRecorder::new(
            "rev-test",
            BackendEngine::ServedExt4Fs,
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-io",
            1,
            &base_bytes,
            Some(trace_path.clone()),
            true,
        )
        .expect("new recorder");

        let pre = [0u8; BLOCK_SIZE];
        let post1 = [0x11u8; BLOCK_SIZE];
        let post2 = [0x22u8; BLOCK_SIZE];
        rec.record_write_block(13, &pre, &post1, "op-1", "c1", "write", 1)
            .expect("write 1");
        assert_eq!(rec.sync_debt(), 1);

        // Move the trace file away so append fails deterministically (even under root).
        std::fs::rename(&trace_path, &moved_path).expect("move trace file");

        assert!(
            rec.record_write_block(14, &pre, &post2, "op-fail-w", "c1", "write", 1)
                .is_err(),
            "missing trace file must fail record_write_block"
        );
        assert_eq!(
            rec.sync_debt(),
            1,
            "failed record_write_block must not corrupt pending_unflushed"
        );
        assert_eq!(rec.stream().events.len(), 1);

        assert!(
            rec.record_flush(true, "blake3:phantom".into(), "op-fail-f", "c1", "write", 1)
                .is_err(),
            "missing trace file must fail record_flush"
        );
        assert_eq!(
            rec.sync_debt(),
            1,
            "failed record_flush must not clear pending_unflushed"
        );
        assert_eq!(
            rec.durable_image_digest(),
            base_digest,
            "failed record_flush must not advance durable_image_digest"
        );

        std::fs::rename(&moved_path, &trace_path).expect("restore trace file");
        rec.record_write_block(14, &pre, &post2, "op-2", "c1", "write", 1)
            .expect("write 2 after restore");
        assert_eq!(rec.sync_debt(), 2);
        assert_eq!(rec.stream().events.last().unwrap().sync_debt, 2);
        assert_eq!(
            rec.stream().events.last().unwrap().durable_prefix_digest,
            base_digest
        );
    }

    #[test]
    fn evaluate_recovery_evidence_rejects_corrupt_intermediate_span_flush_cut() {
        let mut vol = Ext4Volume::format_memory(64, "SPANBAD").expect("format");
        let base_bytes = vol.to_bytes();
        vol.write_file("/a.txt", b"GOOD-A").expect("write a");
        let good_bytes = vol.to_bytes();

        let base_blk0: [u8; BLOCK_SIZE] = base_bytes[0..BLOCK_SIZE].try_into().unwrap();
        let good_blk0: [u8; BLOCK_SIZE] = good_bytes[0..BLOCK_SIZE].try_into().unwrap();
        let mut corrupt_blk0 = base_blk0;
        corrupt_blk0[EXT4_SB_OFFSET + 0x38] = 0x00;
        corrupt_blk0[EXT4_SB_OFFSET + 0x39] = 0x00;

        let mut corrupt_img = base_bytes.clone();
        corrupt_img[0..BLOCK_SIZE].copy_from_slice(&corrupt_blk0);

        let mut rec = BlockTraceRecorder::new(
            "rev-span",
            BackendEngine::ServedExt4Fs,
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-span",
            1,
            &base_bytes,
            None,
            true,
        )
        .expect("recorder");

        // op-1 writes a corrupt superblock and flushes -> intermediate cut is unopenable ext4!
        rec.record_write_block(0, &base_blk0, &corrupt_blk0, "op-1", "c1", "write", 1)
            .expect("w1");
        rec.record_flush(true, blake3_hex(&corrupt_img), "op-1", "c1", "write", 1)
            .expect("f1");

        // op-2 restores all blocks to `good_bytes` so the final cut looks valid ext4.
        for blk_idx in 0..(good_bytes.len() / BLOCK_SIZE) {
            let off = blk_idx * BLOCK_SIZE;
            let prev: [u8; BLOCK_SIZE] = corrupt_img[off..off + BLOCK_SIZE].try_into().unwrap();
            let post: [u8; BLOCK_SIZE] = good_bytes[off..off + BLOCK_SIZE].try_into().unwrap();
            if prev != post {
                rec.record_write_block(blk_idx as u64, &prev, &post, "op-2", "c1", "write", 1)
                    .expect("w2");
            }
        }
        assert_ne!(corrupt_blk0, good_blk0);
        rec.record_flush(true, blake3_hex(&good_bytes), "op-2", "c1", "write", 1)
            .expect("f2");

        let stream = rec.stream().clone();
        let det = inspect_block_boundary(&base_bytes);
        let mut recovered = BTreeMap::new();
        recovered.insert("/a.txt".to_owned(), b"GOOD-A".to_vec());
        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-span".to_owned(),
            image_digest: blake3_hex(&good_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: recovered,
        };
        let bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-span".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det.format_id().to_owned(),
            declared_geometry: det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &base_bytes,
            cut_image_bytes: &good_bytes,
            stream: &stream,
            cut_index: stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![
                ClientAckRecord::file_write("op-1", "c1", 1, "/a.txt", b"GOOD-A".to_vec(), true),
                ClientAckRecord::file_write("op-2", "c1", 1, "/a.txt", b"GOOD-A".to_vec(), true),
            ],
            independent_client_log: None,
            reader_report: Some(reader),
            replica: None,
            asserted_receipt_digest: None,
        };

        let judgment = evaluate_recovery_evidence(&bundle);
        assert_eq!(
            judgment.status,
            CheckStatus::Failed,
            "corrupt intermediate span flush cut must fail closed, got: {judgment:?}"
        );
        assert!(
            judgment
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::JointRelationMismatch { .. })),
            "expected JointRelationMismatch for corrupt span flush cut, got: {:?}",
            judgment.rejections
        );

        // Under HonestSyncAll, an independent replica must NEVER mask LostAcknowledgedWrite
        // on a primary whose cut image lost the file.
        let mut honest_vol = Ext4Volume::format_memory(64, "HONEST1").expect("format");
        let h_base = honest_vol.to_bytes();
        honest_vol
            .attach_observer(
                "rev-honest",
                "unix-socket",
                EmbeddingKind::Hosted,
                PersistenceProfile::HonestSyncAll,
                "dev-primary",
                1,
                None,
                true,
            )
            .expect("attach");
        honest_vol.set_active_op("op-h1".into(), "c1".into(), "write".into(), 1);
        honest_vol.write_file("/a.txt", b"GOOD-A").expect("write");
        honest_vol.clear_active_op();
        let h_cut = honest_vol.to_bytes();
        let h_stream = honest_vol.trace_recorder().expect("rec").stream().clone();
        let h_det = inspect_block_boundary(&h_base);
        let lost_primary_reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-honest".to_owned(),
            image_digest: blake3_hex(&h_cut),
            detected_format: h_det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::new(),
        };
        let mut repl_files = BTreeMap::new();
        repl_files.insert("/a.txt".to_owned(), b"GOOD-A".to_vec());
        let honest_lost_bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-honest".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: h_det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: h_det.format_id().to_owned(),
            declared_geometry: h_det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &h_base,
            cut_image_bytes: &h_cut,
            stream: &h_stream,
            cut_index: h_stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![ClientAckRecord::file_write(
                "op-h1",
                "c1",
                1,
                "/a.txt",
                b"GOOD-A".to_vec(),
                true,
            )],
            independent_client_log: None,
            reader_report: Some(lost_primary_reader),
            replica: Some(ReplicaEvidence {
                device_id: "dev-replica".to_owned(),
                recovered_files: repl_files,
                structural_valid: true,
            }),
            asserted_receipt_digest: None,
        };
        let j_honest_lost = evaluate_recovery_evidence(&honest_lost_bundle);
        assert_eq!(
            j_honest_lost.status,
            CheckStatus::Failed,
            "HonestSyncAll primary losing a write must fail even when a replica has the file: {j_honest_lost:?}"
        );
        assert!(
            !j_honest_lost.hosted_served_recovery_credit
                && !j_honest_lost.independent_recovery_credit,
            "lost HonestSyncAll primary must earn zero recovery credit: {j_honest_lost:?}"
        );
        assert!(
            j_honest_lost
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::LostAcknowledgedWrite { .. })),
            "expected LostAcknowledgedWrite on HonestSyncAll primary: {:?}",
            j_honest_lost.rejections
        );

        // Under DishonestDropFlushes, blank replica device_id must be rejected and a rename
        // replica must satisfy the destination path (not the stale pre-rename source path).
        let mut mv_vol = Ext4Volume::format_memory(64, "DISHMV").expect("format");
        mv_vol.write_file("/src.txt", b"RENAMED").expect("seed");
        let mv_base = mv_vol.to_bytes();
        mv_vol
            .attach_observer(
                "rev-dmv",
                "unix-socket",
                EmbeddingKind::Hosted,
                PersistenceProfile::DishonestDropFlushes,
                "dev-dish-prim",
                1,
                None,
                true,
            )
            .expect("attach");
        mv_vol.set_active_op("op-dmv".into(), "c1".into(), "mv".into(), 1);
        mv_vol.rename("/src.txt", "/dst.txt").expect("rename");
        mv_vol.clear_active_op();
        let mv_stream = mv_vol.trace_recorder().expect("rec").stream().clone();
        let mv_det = inspect_block_boundary(&mv_base);
        let mut mv_ack = ClientAckRecord::rename("op-dmv", "c1", 1, "/src.txt", "/dst.txt", true);
        mv_ack.expected_content = Some(b"RENAMED".to_vec());
        let mv_reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-dmv".to_owned(),
            image_digest: blake3_hex(&mv_base),
            detected_format: mv_det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::from([("/src.txt".to_owned(), b"RENAMED".to_vec())]),
        };
        let mut dish_mv_bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-dmv".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: mv_det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: mv_det.format_id().to_owned(),
            declared_geometry: mv_det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &mv_base,
            cut_image_bytes: &mv_base,
            stream: &mv_stream,
            cut_index: mv_stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![mv_ack],
            independent_client_log: None,
            reader_report: Some(mv_reader),
            replica: Some(ReplicaEvidence {
                device_id: "   ".to_owned(),
                recovered_files: BTreeMap::from([("/dst.txt".to_owned(), b"RENAMED".to_vec())]),
                structural_valid: true,
            }),
            asserted_receipt_digest: None,
        };
        let j_blank_id = evaluate_recovery_evidence(&dish_mv_bundle);
        assert_eq!(j_blank_id.status, CheckStatus::Failed);
        assert!(
            j_blank_id
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::SameDomainReplicaForbidden { .. })),
            "blank replica device_id must fail closed: {:?}",
            j_blank_id.rejections
        );
        dish_mv_bundle.replica = Some(ReplicaEvidence {
            device_id: "dev-dish-repl".to_owned(),
            recovered_files: BTreeMap::from([("/src.txt".to_owned(), b"RENAMED".to_vec())]),
            structural_valid: true,
        });
        let j_stale_src = evaluate_recovery_evidence(&dish_mv_bundle);
        assert_eq!(
            j_stale_src.status,
            CheckStatus::Failed,
            "replica holding pre-rename source instead of destination must fail: {j_stale_src:?}"
        );
        dish_mv_bundle.replica = Some(ReplicaEvidence {
            device_id: "dev-dish-repl".to_owned(),
            recovered_files: BTreeMap::from([("/dst.txt".to_owned(), b"RENAMED".to_vec())]),
            structural_valid: true,
        });
        let j_good_dst = evaluate_recovery_evidence(&dish_mv_bundle);
        assert_eq!(
            j_good_dst.status,
            CheckStatus::Passed,
            "independent replica holding renamed destination must pass under DishonestDropFlushes: {j_good_dst:?}"
        );
    }

    #[test]
    fn inspect_block_boundary_rejects_hostile_frnkext4_invalid_block_size() {
        let mut hostile = vec![0u8; BLOCK_SIZE * 2];
        hostile[0..8].copy_from_slice(b"FRNKEXT4");
        hostile[8..16].copy_from_slice(&1u64.to_le_bytes());
        // Hostile block_size = 0 (must be 4096) with valid 0xEF53 magic.
        hostile[16..20].copy_from_slice(&0u32.to_le_bytes());
        hostile[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2]
            .copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());

        let det0 = inspect_block_boundary(&hostile);
        assert!(
            matches!(det0, DetectedBlockFormat::UnknownOrCorrupt { .. }),
            "FRNKEXT4 with block_size=0 must be UnknownOrCorrupt, got: {det0:?}"
        );

        hostile[16..20].copy_from_slice(&512u32.to_le_bytes());
        let det512 = inspect_block_boundary(&hostile);
        assert!(
            matches!(det512, DetectedBlockFormat::UnknownOrCorrupt { .. }),
            "FRNKEXT4 with block_size=512 must be UnknownOrCorrupt, got: {det512:?}"
        );
    }

    #[test]
    fn rename_ack_without_expected_content_or_log_returns_did_not_run_without_credit() {
        let mut vol = Ext4Volume::format_memory(64, "LOSTMV").expect("format");
        vol.write_file("/src.txt", b"VALUABLE").expect("seed src");
        let base_bytes = vol.to_bytes();
        vol.attach_observer(
            "rev-mv",
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-mv",
            1,
            None,
            true,
        )
        .expect("attach observer");
        vol.set_active_op("op-mv".into(), "c1".into(), "mv".into(), 1);
        vol.rename("/src.txt", "/dst.txt").expect("rename");
        vol.clear_active_op();
        let cut_bytes = vol.to_bytes();
        let stream = vol.trace_recorder().expect("rec").stream().clone();
        let det = inspect_block_boundary(&base_bytes);

        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-mv".to_owned(),
            image_digest: blake3_hex(&cut_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::new(),
        };
        let bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-mv".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det.format_id().to_owned(),
            declared_geometry: det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &base_bytes,
            cut_image_bytes: &cut_bytes,
            stream: &stream,
            cut_index: stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![ClientAckRecord::rename(
                "op-mv", "c1", 1, "/src.txt", "/dst.txt", true,
            )],
            independent_client_log: None,
            reader_report: Some(reader),
            replica: None,
            asserted_receipt_digest: None,
        };

        let judgment = evaluate_recovery_evidence(&bundle);
        assert_eq!(
            judgment.status,
            CheckStatus::DidNotRun,
            "rename ack without expected_content or log must return DidNotRun: {judgment:?}"
        );
        assert!(
            !judgment.hosted_served_recovery_credit
                && !judgment.independent_recovery_credit
                && !judgment.served_campaign_credit,
            "unchecked rename must earn zero recovery credit: {judgment:?}"
        );
        assert!(
            judgment
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::UncheckedOperationEvidence { .. })),
            "expected UncheckedOperationEvidence, got: {:?}",
            judgment.rejections
        );

        // Supplying expected_content on the rename ack with a matching destination reader
        // must verify the renamed destination (not the removed source) at span flush cut.
        let mut checked_mv = ClientAckRecord::rename("op-mv", "c1", 1, "/src.txt", "/dst.txt", true);
        checked_mv.expected_content = Some(b"VALUABLE".to_vec());
        let checked_reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-mv".to_owned(),
            image_digest: blake3_hex(&cut_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::from([("/dst.txt".to_owned(), b"VALUABLE".to_vec())]),
        };
        let mut checked_bundle = bundle;
        checked_bundle.acknowledged_ops = vec![checked_mv];
        checked_bundle.reader_report = Some(checked_reader);
        let j_checked_mv = evaluate_recovery_evidence(&checked_bundle);
        assert_eq!(
            j_checked_mv.status,
            CheckStatus::Passed,
            "rename ack with expected_content must verify destination at span flush cut: {j_checked_mv:?}"
        );

        // Concurrent partial-order judge must fail closed on hollow writes, unchecked renames,
        // and self-contradictory `invoke_order > complete_order` intervals.
        let hollow_call = ClientAckRecord {
            op_id: "op-h".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: 1,
            path: "/hollow.txt".to_owned(),
            expected_content: None,
            sync_acknowledged: true,
            op_name: Some("write".to_owned()),
            dst_path: None,
            byte_len: Some(0),
            flags: String::new(),
            outcome: ClientAttemptOutcome::Applied,
            invoke_order: Some(1),
            complete_order: Some(2),
        };
        let r_hollow = evaluate_concurrent_partial_order(&[hollow_call], &BTreeMap::new(), None);
        assert_eq!(
            r_hollow.status,
            CheckStatus::DidNotRun,
            "hollow write must not silently pass partial-order check: {r_hollow:?}"
        );
        let lone_mv = ClientAckRecord::rename("op-m", "c1", 1, "/old", "/new", true);
        let r_lone_mv = evaluate_concurrent_partial_order(&[lone_mv], &BTreeMap::new(), None);
        assert_eq!(
            r_lone_mv.status,
            CheckStatus::DidNotRun,
            "unchecked rename of unseeded source must return DidNotRun: {r_lone_mv:?}"
        );
        let mut bad_interval =
            ClientAckRecord::file_write("op-bad", "c1", 1, "/x", b"x".to_vec(), true);
        bad_interval.invoke_order = Some(5);
        bad_interval.complete_order = Some(2);
        let r_bad_interval = evaluate_concurrent_partial_order(
            &[bad_interval],
            &BTreeMap::from([("/x".to_owned(), b"x".to_vec())]),
            None,
        );
        assert_eq!(
            r_bad_interval.status,
            CheckStatus::Failed,
            "invoke_order > complete_order must fail closed: {r_bad_interval:?}"
        );
    }

    #[test]
    fn write_ack_without_expected_content_returns_did_not_run_without_all_calls_proven() {
        let mut vol = Ext4Volume::format_memory(64, "NONEWR").expect("format");
        let base_bytes = vol.to_bytes();
        vol.attach_observer(
            "rev-nw",
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-nw",
            1,
            None,
            true,
        )
        .expect("attach observer");
        vol.set_active_op("op-w1".into(), "c1".into(), "write".into(), 1);
        vol.write_file("/data.txt", b"IMPORTANT").expect("write");
        vol.clear_active_op();
        let cut_bytes = vol.to_bytes();
        let stream = vol.trace_recorder().expect("rec").stream().clone();
        let det = inspect_block_boundary(&base_bytes);

        let hollow_write = ClientAckRecord {
            op_id: "op-w1".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: 1,
            path: "/data.txt".to_owned(),
            expected_content: None,
            sync_acknowledged: true,
            op_name: Some("write".to_owned()),
            dst_path: None,
            byte_len: Some(0),
            flags: String::new(),
            outcome: ClientAttemptOutcome::Applied,
            invoke_order: None,
            complete_order: None,
        };
        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-nw".to_owned(),
            image_digest: blake3_hex(&cut_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::new(),
        };
        let bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-nw".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det.format_id().to_owned(),
            declared_geometry: det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: Some("inst-1".to_owned()),
            declared_run_id: Some("run-1".to_owned()),
            base_image_bytes: &base_bytes,
            cut_image_bytes: &cut_bytes,
            stream: &stream,
            cut_index: stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![hollow_write.clone()],
            independent_client_log: Some(IndependentClientLog {
                source_revision: "rev-nw".to_owned(),
                run_id: "run-1".to_owned(),
                serving_instance_id: "inst-1".to_owned(),
                device_id: "dev-nw".to_owned(),
                mount_gen: 1,
                owner_pid: std::process::id(),
                workload_boundary_complete: true,
                enforce_bounded_caps: true,
                calls: vec![hollow_write],
            }),
            reader_report: Some(reader),
            replica: None,
            asserted_receipt_digest: None,
        };

        let judgment = evaluate_recovery_evidence(&bundle);
        assert_eq!(
            judgment.status,
            CheckStatus::DidNotRun,
            "write ack missing expected_content must return DidNotRun: {judgment:?}"
        );
        assert!(
            !judgment.hosted_served_recovery_credit
                && !judgment.independent_recovery_credit
                && !judgment.all_calls_proven,
            "hollow write must earn zero credit: {judgment:?}"
        );
    }

    #[test]
    fn unsynced_acks_with_sync_debt_return_did_not_run_without_credit() {
        let vol = Ext4Volume::format_memory(64, "DEBT").expect("format");
        let base_bytes = vol.to_bytes();
        let mut rec = BlockTraceRecorder::new(
            "rev-debt",
            BackendEngine::ServedExt4Fs,
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-debt",
            1,
            &base_bytes,
            None,
            true,
        )
        .expect("recorder");
        let pre: [u8; BLOCK_SIZE] = base_bytes[13 * BLOCK_SIZE..14 * BLOCK_SIZE]
            .try_into()
            .unwrap();
        let post = [0x42u8; BLOCK_SIZE];
        rec.record_write_block(13, &pre, &post, "op-unflushed", "c1", "write", 1)
            .expect("write");
        let stream = rec.stream().clone();
        let det = inspect_block_boundary(&base_bytes);

        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-debt".to_owned(),
            image_digest: blake3_hex(&base_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::new(),
        };
        let bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-debt".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det.format_id().to_owned(),
            declared_geometry: det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &base_bytes,
            cut_image_bytes: &base_bytes,
            stream: &stream,
            cut_index: stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![ClientAckRecord::file_write(
                "op-unflushed",
                "c1",
                1,
                "/lost.txt",
                b"LOST".to_vec(),
                false,
            )],
            independent_client_log: None,
            reader_report: Some(reader),
            replica: None,
            asserted_receipt_digest: None,
        };

        let judgment = evaluate_recovery_evidence(&bundle);
        assert_eq!(
            judgment.status,
            CheckStatus::DidNotRun,
            "stream with zero verified sync_acknowledged ops must return DidNotRun: {judgment:?}"
        );
        assert!(
            !judgment.hosted_served_recovery_credit && !judgment.independent_recovery_credit,
            "unverified stream must earn zero recovery credit: {judgment:?}"
        );
    }

    #[test]
    fn stream_digest_and_joint_tuple_prevent_delimiter_collisions_and_refuse_legacy_v1_digest() {
        let mut vol = Ext4Volume::format_memory(64, "PIPE").expect("format");
        let base_bytes = vol.to_bytes();
        vol.attach_observer(
            "rev-p",
            "unix-socket",
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-p",
            1,
            None,
            true,
        )
        .expect("attach");
        vol.set_active_op("op1|c1".into(), "c2".into(), "write".into(), 1);
        vol.write_file("/a.txt", b"VAL").expect("write");
        vol.clear_active_op();
        let cut_bytes = vol.to_bytes();
        let stream1 = vol.trace_recorder().expect("rec").stream().clone();

        let mut stream2 = stream1.clone();
        for ev in &mut stream2.events {
            ev.op_id = "op1".to_owned();
            ev.client_id = "c1|c2".to_owned();
        }
        stream2.stream_digest = stream2.recompute_stream_digest();

        assert_ne!(
            stream1.stream_digest, stream2.stream_digest,
            "length-prefixed V2 stream_digest must separate distinct (op_id, client_id) attributions"
        );
        assert!(
            stream1.stream_digest.starts_with("v2:blake3:"),
            "new stream_digest must carry explicit v2 version tag: {}",
            stream1.stream_digest
        );

        let ack1 = ClientAckRecord::file_write("op1|c1", "c2", 1, "/a.txt", b"VAL".to_vec(), true);
        let ack2 = ClientAckRecord::file_write("op1", "c1|c2", 1, "/a.txt", b"VAL".to_vec(), true);
        assert_ne!(
            ack1.canonical_joint_tuple("write"),
            ack2.canonical_joint_tuple("write"),
            "length-prefixed canonical_joint_tuple must separate pipe-containing fields"
        );

        // Passing a legacy V1 unprefixed stream_digest must be refused with
        // UnsupportedLegacyDigestVersion rather than misclassified as StreamDigestTampered.
        let det = inspect_block_boundary(&base_bytes);
        let mut files = BTreeMap::new();
        files.insert("/a.txt".to_owned(), b"VAL".to_vec());
        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-p".to_owned(),
            image_digest: blake3_hex(&cut_bytes),
            detected_format: det.format_id().to_owned(),
            structural_valid: true,
            recovered_files: files,
        };
        let mut legacy_stream = stream1.clone();
        legacy_stream.stream_digest = legacy_stream.recompute_stream_digest_v1_legacy();
        let legacy_stream_bundle = RecoveryEvidenceBundle {
            declared_source_revision: "rev-p".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det.format_id().to_owned(),
            declared_geometry: det.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: None,
            declared_run_id: None,
            base_image_bytes: &base_bytes,
            cut_image_bytes: &cut_bytes,
            stream: &legacy_stream,
            cut_index: legacy_stream.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![ack1.clone()],
            independent_client_log: None,
            reader_report: Some(reader.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        let j_leg_stream = evaluate_recovery_evidence(&legacy_stream_bundle);
        assert_eq!(j_leg_stream.status, CheckStatus::Failed);
        assert!(
            j_leg_stream.rejections.iter().any(|r| matches!(
                r,
                RejectionReason::UnsupportedLegacyDigestVersion {
                    kind: "stream_digest",
                    ..
                }
            )),
            "legacy V1 stream_digest must report UnsupportedLegacyDigestVersion: {:?}",
            j_leg_stream.rejections
        );

        // Passing a legacy unprefixed receipt digest must also report UnsupportedLegacyDigestVersion.
        let mut cur_bundle = legacy_stream_bundle;
        cur_bundle.stream = &stream1;
        cur_bundle.reader_report = Some(reader);
        cur_bundle.acknowledged_ops = vec![ack1];
        let legacy_v2_rcpt = compute_evidence_receipt_digest_v2_legacy(&cur_bundle);
        cur_bundle.asserted_receipt_digest = Some(legacy_v2_rcpt);
        let j_leg_rcpt = evaluate_recovery_evidence(&cur_bundle);
        assert_eq!(j_leg_rcpt.status, CheckStatus::Failed);
        assert!(
            j_leg_rcpt.rejections.iter().any(|r| matches!(
                r,
                RejectionReason::UnsupportedLegacyDigestVersion {
                    kind: "receipt_digest",
                    ..
                }
            )),
            "legacy V2 receipt digest must report UnsupportedLegacyDigestVersion: {:?}",
            j_leg_rcpt.rejections
        );

        // Batch F2 regressions (C1, M10, M11, M12, M15):
        // C1: no-log mode with [write(sync=false), fsync(sync=true)] + empty recovered_files
        // must NOT pass or grant recovery credit.
        let mut vol_c1 = Ext4Volume::format_memory(64, "C1BYP").expect("format c1");
        let base_c1 = vol_c1.to_bytes();
        vol_c1.attach_observer(
            "rev-c1".into(),
            "unix-socket".into(),
            EmbeddingKind::Hosted,
            PersistenceProfile::HonestSyncAll,
            "dev-c1".into(),
            1,
            None,
            true,
        );
        vol_c1.set_active_op("op-w1".into(), "c1".into(), "write".into(), 1);
        vol_c1.write_file("/crit.txt", b"VALUABLE").expect("write");
        vol_c1.clear_active_op();
        vol_c1.set_active_op("op-f1".into(), "c1".into(), "fsync".into(), 1);
        vol_c1.sync().expect("fsync");
        vol_c1.clear_active_op();
        let stream_c1 = vol_c1.trace_recorder().expect("rec").snapshot();
        let cut_c1 = vol_c1.to_bytes();
        let det_c1 = inspect_block_boundary(&cut_c1);
        let reader_c1 = IndependentReaderReport {
            reader_kind: ReaderKind::ExternalE2fsprogs,
            reader_tool: "e2fsck+debugfs".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-c1".to_owned(),
            image_digest: blake3_hex(&cut_c1),
            detected_format: det_c1.format_id().to_owned(),
            structural_valid: true,
            recovered_files: BTreeMap::new(),
        };
        let mut w_unsynced =
            ClientAckRecord::file_write(1, "c1", "op-w1", "/crit.txt", b"VALUABLE".to_vec(), false);
        w_unsynced.expected_content = None;
        let fsync_ack = ClientAckRecord {
            mount_gen: 1,
            client_id: "c1".to_owned(),
            op_id: "op-f1".to_owned(),
            op_name: Some("fsync".to_owned()),
            path: String::new(),
            dst_path: None,
            expected_content: None,
            byte_len: Some(0),
            flags: String::new(),
            sync_acknowledged: true,
            outcome: ClientAttemptOutcome::Applied,
            invoke_seq: None,
            complete_seq: None,
        };
        let b_c1 = RecoveryEvidenceBundle {
            declared_source_revision: "rev-c1".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det_c1.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: det_c1.format_id().to_owned(),
            declared_geometry: det_c1.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: std::process::id(),
            declared_serving_instance_id: Some("srv-1".to_owned()),
            declared_run_id: Some("run-1".to_owned()),
            base_image_bytes: &base_c1,
            cut_image_bytes: &cut_c1,
            stream: &stream_c1,
            cut_index: stream_c1.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: vec![w_unsynced, fsync_ack],
            independent_client_log: None,
            reader_report: Some(reader_c1.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        let j_c1 = evaluate_recovery_evidence(&b_c1);
        assert_ne!(j_c1.status, CheckStatus::Passed);
        assert!(!j_c1.hosted_served_recovery_credit);
        assert!(!j_c1.independent_recovery_credit);

        // M10: blank block_owner_device_id with non-empty replica must fail SameDomainReplicaForbidden.
        let mut blank_stream = stream_c1.clone();
        blank_stream.block_owner_device_id = "   ".to_owned();
        blank_stream.persistence_profile = PersistenceProfile::DishonestDropFlushes;
        blank_stream.stream_digest = blank_stream.recompute_stream_digest();
        let mut b_m10 = b_c1.clone();
        b_m10.stream = &blank_stream;
        b_m10.replica = Some(ReplicaEvidence {
            device_id: "nvme1n1".to_owned(),
            recovered_files: BTreeMap::new(),
            structural_valid: true,
        });
        let j_m10 = evaluate_recovery_evidence(&b_m10);
        assert_eq!(j_m10.status, CheckStatus::Failed);
        assert!(
            j_m10
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::SameDomainReplicaForbidden { .. }))
        );

        // M11: compute_evidence_receipt_digest_v2 changes when serving_instance_id or recovered_files content changes.
        let d_base = compute_evidence_receipt_digest_v2(&b_c1);
        let mut b_m11 = b_c1.clone();
        b_m11.declared_serving_instance_id = Some("srv-2".to_owned());
        assert_ne!(d_base, compute_evidence_receipt_digest_v2(&b_m11));
        let mut r_mut = reader_c1;
        r_mut.recovered_files.insert("/crit.txt".to_owned(), b"OTHER".to_vec());
        let mut b_m11_f = b_c1.clone();
        b_m11_f.reader_report = Some(r_mut);
        assert_ne!(d_base, compute_evidence_receipt_digest_v2(&b_m11_f));

        // M15: apply_effect_to_namespace relocates directory descendants on directory rename.
        let mut ns = BTreeMap::new();
        ns.insert("/d1/sub/f.txt".to_owned(), b"hello".to_vec());
        let mv_dir = ClientAckRecord {
            mount_gen: 1,
            client_id: "c1".to_owned(),
            op_id: "mv-dir".to_owned(),
            op_name: Some("mv".to_owned()),
            path: "/d1/sub".to_owned(),
            dst_path: Some("/d2/sub".to_owned()),
            expected_content: None,
            byte_len: None,
            flags: String::new(),
            sync_acknowledged: true,
            outcome: ClientAttemptOutcome::Applied,
            invoke_seq: None,
            complete_seq: None,
        };
        assert!(apply_effect_to_namespace(&mut ns, "mv", &mv_dir));
        assert!(!ns.contains_key("/d1/sub/f.txt"));
        assert_eq!(ns.get("/d2/sub/f.txt").map(Vec::as_slice), Some(b"hello".as_slice()));
    }

    #[test]
    fn inspect_block_boundary_rejects_corrupt_mac_and_truncated_frnkext4() {
        use crate::device::{ByteDevice, SimByteDevice};
        use crate::ext4::{format_ext4_root, recover_ext4_image};

        let mut dev = SimByteDevice::new("audit-frnk");
        format_ext4_root(&mut dev, 7).expect("format frnkext4");
        let good = dev.snapshot_durable_bytes().expect("snapshot");
        assert!(recover_ext4_image(&good).is_ok());
        assert!(matches!(
            inspect_block_boundary(&good),
            DetectedBlockFormat::ModelFrnkExt4 { mount_gen: 7, .. }
        ));

        let mut bad_mac = good.clone();
        bad_mac[2048..2060].fill(b'X');
        assert!(recover_ext4_image(&bad_mac).is_err());
        let det_mac = inspect_block_boundary(&bad_mac);
        assert!(
            matches!(det_mac, DetectedBlockFormat::UnknownOrCorrupt { .. }),
            "inspect_block_boundary must reject FRNKEXT4 with corrupted superblock MAC: {det_mac:?}"
        );

        let truncated = good[..BLOCK_SIZE * 2].to_vec();
        assert!(recover_ext4_image(&truncated).is_err());
        let det_trunc = inspect_block_boundary(&truncated);
        assert!(
            matches!(det_trunc, DetectedBlockFormat::UnknownOrCorrupt { .. }),
            "inspect_block_boundary must reject 2-block truncated FRNKEXT4 image: {det_trunc:?}"
        );
    }
}
