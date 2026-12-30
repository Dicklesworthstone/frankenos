//! Real Linux-interoperable ext4 filesystem formatter, mountable volume, POSIX file/dir
//! operations, and independent structural `fsck` oracle (`STO.05` / Reality Check §4C & Priority 4).
//!
//! On-disk layout follows the published ext4 specification for a 4 KiB-block single-group
//! extent-based volume (`s_log_block_size = 2`, `s_inode_size = 256`,
//! `EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS`,
//! `EXT4_FEATURE_RO_COMPAT_LARGE_FILE`) so standard Linux `e2fsck -fn`, `debugfs`, and
//! `mount -t ext4` understand images produced by `ffsd` directly.
#![forbid(unsafe_code)]

use crate::device::{BLOCK_SIZE, FfsdError};
use crate::recovery_binding::{
    BackendEngine, BlockTraceRecorder, EmbeddingKind, PersistenceProfile,
};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const EXT4_SB_OFFSET: usize = 1024;
pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXT4_VALID_FS: u16 = 1;
pub const EXT4_ERRORS_CONTINUE: u16 = 1;
pub const EXT4_OS_LINUX: u32 = 0;
pub const EXT4_DYNAMIC_REV: u32 = 1;
pub const EXT4_GOOD_OLD_FIRST_INO: u32 = 11;
pub const EXT4_ROOT_INO: u32 = 2;
pub const EXT4_JOURNAL_INO: u32 = 8;
pub const EXT4_INODE_SIZE: usize = 256;
pub const EXT4_INODES_PER_GROUP: u32 = 128;
pub const EXT4_BLOCKS_PER_GROUP: u32 = (BLOCK_SIZE as u32) * 8; // 32,768 blocks per 4 KiB bitmap
pub const EXT4_EXTRA_ISIZE: u16 = 32;

pub const EXT4_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
pub const EXT4_FEATURE_COMPAT_EXT_ATTR: u32 = 0x0008;
pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;

pub const EXT4_INDEX_FL: u32 = 0x0000_1000;
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
pub const EXT4_MAX_INLINE_EXTENTS: usize = 4;
/// Maximum initialized leaf extent length in ext4 (`ee_len > 32768` marks unwritten extents).
pub const EXT4_MAX_INIT_EXTENT_LEN: u16 = 32_768;

pub const EXT4_S_IFREG: u16 = 0x8000;
pub const EXT4_S_IFDIR: u16 = 0x4000;
pub const EXT4_MODE_FILE: u16 = EXT4_S_IFREG | 0o644;
pub const EXT4_MODE_DIR: u16 = EXT4_S_IFDIR | 0o755;

pub const EXT4_FT_REG_FILE: u8 = 1;
pub const EXT4_FT_DIR: u8 = 2;

pub const BGDT_BLOCK: u32 = 1;
pub const BLOCK_BITMAP_BLOCK: u32 = 2;
pub const INODE_BITMAP_BLOCK: u32 = 3;
pub const INODE_TABLE_START_BLOCK: u32 = 4;
pub const INODE_TABLE_BLOCKS: u32 =
    (EXT4_INODES_PER_GROUP * (EXT4_INODE_SIZE as u32)) / (BLOCK_SIZE as u32); // 8 blocks (4..12)
pub const FIRST_DATA_BLOCK_NUM: u32 = INODE_TABLE_START_BLOCK + INODE_TABLE_BLOCKS; // 12
pub const MIN_VOLUME_BLOCKS: u32 = 32;
pub const MAX_VOLUME_BLOCKS: u32 = EXT4_BLOCKS_PER_GROUP;
pub const DEFAULT_VOLUME_BLOCKS: u32 = 256; // 1 MiB
/// The smallest journal that ext4 accepts (`mke2fs(8)`).
pub const MIN_JOURNAL_BLOCKS: u32 = 1024;

const DETERMINISTIC_EPOCH: u32 = 1_765_900_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    /// A symbolic link or a special file. `ffsd` names it, and neither follows nor opens it.
    /// The local engine makes and accepts none.
    Other,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "dir",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4Stat {
    pub ino: u32,
    pub kind: EntryKind,
    pub mode: u16,
    pub size: u64,
    pub links: u16,
    pub blocks_512: u32,
    pub extent_count: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4DirEntry {
    pub ino: u32,
    pub kind: EntryKind,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4FsckReport {
    pub volume_name: String,
    pub block_count: u32,
    pub inode_count: u32,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
    pub reachable_files: usize,
    pub reachable_dirs: usize,
    pub valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    logical_block: u32,
    len: u16,
    phys_start: u32,
}

#[derive(Clone, Copy, Debug)]
enum DirInsertPlan {
    ExistingBlock(u32),
    GrowBlock {
        new_blk: u32,
        next_logical: u32,
        new_size: u32,
        new_blocks_512: u32,
        merge_into_last: bool,
    },
}

#[derive(Clone, Copy, Debug)]
struct DirLink {
    child_ino: u32,
    file_type: u8,
    links_delta: u16,
}

#[derive(Clone, Debug)]
struct InodeDisk {
    mode: u16,
    uid: u16,
    size: u32,
    atime: u32,
    ctime: u32,
    mtime: u32,
    dtime: u32,
    gid: u16,
    links_count: u16,
    blocks_512: u32,
    flags: u32,
    extents: Vec<Extent>,
    /// Original 256-byte on-disk inode image so re-encoding preserves high UID/GID,
    /// `i_generation`, extra timestamps, and inline xattrs (`0xA0..0x100`).
    raw: [u8; EXT4_INODE_SIZE],
}

impl InodeDisk {
    fn is_dir(&self) -> bool {
        (self.mode & 0xF000) == EXT4_S_IFDIR
    }

    fn is_reg(&self) -> bool {
        (self.mode & 0xF000) == EXT4_S_IFREG
    }

    fn phys_blocks(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for ext in &self.extents {
            for off in 0..u32::from(ext.len) {
                out.push(ext.phys_start + off);
            }
        }
        out
    }

    fn encode(&self) -> Result<[u8; EXT4_INODE_SIZE], FfsdError> {
        if self.extents.len() > EXT4_MAX_INLINE_EXTENTS {
            return Err(FfsdError::Io(
                "file exceeds inline ext4 extent capacity (4 contiguous runs)".into(),
            ));
        }
        let mut buf = self.raw;
        put_u16(&mut buf, 0x00, self.mode);
        put_u16(&mut buf, 0x02, self.uid);
        put_u32(&mut buf, 0x04, self.size);
        put_u32(&mut buf, 0x08, self.atime);
        put_u32(&mut buf, 0x0C, self.ctime);
        put_u32(&mut buf, 0x10, self.mtime);
        put_u32(&mut buf, 0x14, self.dtime);
        put_u16(&mut buf, 0x18, self.gid);
        put_u16(&mut buf, 0x1A, self.links_count);
        put_u32(&mut buf, 0x1C, self.blocks_512);
        put_u32(&mut buf, 0x20, self.flags);

        // `i_block` (offset 0x28..0x64): standard ext4 extent header + leaf extents.
        buf[0x28..0x64].fill(0);
        let eb = 0x28;
        put_u16(&mut buf, eb, EXT4_EXTENT_MAGIC);
        put_u16(&mut buf, eb + 2, self.extents.len() as u16);
        put_u16(&mut buf, eb + 4, EXT4_MAX_INLINE_EXTENTS as u16);
        put_u16(&mut buf, eb + 6, 0); // depth = 0 (leaf)
        put_u32(&mut buf, eb + 8, 0); // generation = 0
        for (idx, ext) in self.extents.iter().enumerate() {
            let off = eb + 12 + idx * 12;
            put_u32(&mut buf, off, ext.logical_block);
            put_u16(&mut buf, off + 4, ext.len);
            put_u16(&mut buf, off + 6, 0);
            put_u32(&mut buf, off + 8, ext.phys_start);
        }

        if get_u16(&buf, 0x80) == 0 {
            put_u16(&mut buf, 0x80, EXT4_EXTRA_ISIZE);
        }
        Ok(buf)
    }

    fn decode(buf: &[u8]) -> Result<Self, FfsdError> {
        if buf.len() < EXT4_INODE_SIZE {
            return Err(FfsdError::CorruptSuperblock("truncated ext4 inode".into()));
        }
        let mut raw = [0u8; EXT4_INODE_SIZE];
        raw.copy_from_slice(&buf[..EXT4_INODE_SIZE]);
        let mode = get_u16(buf, 0x00);
        let uid = get_u16(buf, 0x02);
        let size = get_u32(buf, 0x04);
        let atime = get_u32(buf, 0x08);
        let ctime = get_u32(buf, 0x0C);
        let mtime = get_u32(buf, 0x10);
        let dtime = get_u32(buf, 0x14);
        let gid = get_u16(buf, 0x18);
        let links_count = get_u16(buf, 0x1A);
        let blocks_512 = get_u32(buf, 0x1C);
        let flags = get_u32(buf, 0x20);

        let mut extents = Vec::new();
        if (flags & EXT4_EXTENTS_FL) == 0 {
            return Err(FfsdError::CorruptSuperblock(format!(
                "unsupported non-extent ext4 inode (flags=0x{flags:08x})"
            )));
        }
        if (flags & EXT4_INDEX_FL) != 0 {
            return Err(FfsdError::CorruptSuperblock(format!(
                "unsupported HTree indexed ext4 directory (flags=0x{flags:08x})"
            )));
        }
        if get_u32(buf, 0x68) != 0 || get_u16(buf, 0x76) != 0 {
            return Err(FfsdError::CorruptSuperblock(
                "unsupported external ext4 xattr block (i_file_acl != 0)".into(),
            ));
        }
        let is_reg = (mode & 0xF000) == EXT4_S_IFREG;
        if is_reg && get_u32(buf, 0x6C) != 0 {
            return Err(FfsdError::CorruptSuperblock(
                "unsupported 64-bit ext4 file size (i_size_high != 0)".into(),
            ));
        }
        {
            let eb = 0x28;
            let magic = get_u16(buf, eb);
            if magic != EXT4_EXTENT_MAGIC {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "bad ext4 extent magic 0x{magic:04x}"
                )));
            }
            let entries = usize::from(get_u16(buf, eb + 2));
            let max_entries = usize::from(get_u16(buf, eb + 4));
            let depth = get_u16(buf, eb + 6);
            if depth != 0 || max_entries != EXT4_MAX_INLINE_EXTENTS || entries > max_entries {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "unsupported ext4 extent header depth={depth} entries={entries} max={max_entries}"
                )));
            }
            let mut prev_logical_end = 0u32;
            for idx in 0..entries {
                let off = eb + 12 + idx * 12;
                let logical_block = get_u32(buf, off);
                let len = get_u16(buf, off + 4);
                let start_hi = get_u16(buf, off + 6);
                let phys_start = get_u32(buf, off + 8);
                if start_hi != 0 || len == 0 || len > EXT4_MAX_INIT_EXTENT_LEN {
                    return Err(FfsdError::CorruptSuperblock(
                        "invalid extent start_hi, zero length, or unwritten extent".into(),
                    ));
                }
                let Some(logical_end) = logical_block.checked_add(u32::from(len)) else {
                    return Err(FfsdError::CorruptSuperblock(
                        "extent logical block range overflows u32".into(),
                    ));
                };
                if logical_block < prev_logical_end {
                    return Err(FfsdError::CorruptSuperblock(
                        "ext4 extents are unsorted or overlapping".into(),
                    ));
                }
                if phys_start.checked_add(u32::from(len)).is_none() {
                    return Err(FfsdError::CorruptSuperblock(
                        "extent physical block range overflows u32".into(),
                    ));
                }
                prev_logical_end = logical_end;
                extents.push(Extent {
                    logical_block,
                    len,
                    phys_start,
                });
            }
        }
        Ok(Self {
            mode,
            uid,
            size,
            atime,
            ctime,
            mtime,
            dtime,
            gid,
            links_count,
            blocks_512,
            flags,
            extents,
            raw,
        })
    }
}

/// Mountable, Linux-interoperable ext4 filesystem backed either by an on-disk image file
/// (with `File::sync_all()` durability across reboots) or an in-memory buffer.
pub struct Ext4Volume {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    backing_path: Option<PathBuf>,
    _write_lock: Option<File>,
    dirty_blocks: BTreeSet<u32>,
    block_count: u32,
    inode_count: u32,
    clock: u32,
    persistence_profile: PersistenceProfile,
    durable_blocks: Option<Vec<[u8; BLOCK_SIZE]>>,
    last_written_blocks: Option<Vec<[u8; BLOCK_SIZE]>>,
    trace_recorder: Option<BlockTraceRecorder>,
    active_op: Option<(String, String, String, u64)>,
    validated_for_write: bool,
    stopped: Option<String>,
}

impl Ext4Volume {
    /// Format a brand-new standard 4 KiB-block ext4 image in memory.
    pub fn format_memory(block_count: u32, volume_name: &str) -> Result<Self, FfsdError> {
        if !(MIN_VOLUME_BLOCKS..=MAX_VOLUME_BLOCKS).contains(&block_count) {
            return Err(FfsdError::CorruptSuperblock(format!(
                "block_count {block_count} out of supported range {MIN_VOLUME_BLOCKS}..={MAX_VOLUME_BLOCKS}"
            )));
        }
        let mut vol = Self {
            blocks: vec![[0u8; BLOCK_SIZE]; block_count as usize],
            backing_path: None,
            _write_lock: None,
            dirty_blocks: BTreeSet::new(),
            block_count,
            inode_count: EXT4_INODES_PER_GROUP,
            clock: DETERMINISTIC_EPOCH,
            persistence_profile: PersistenceProfile::HonestSyncAll,
            durable_blocks: None,
            last_written_blocks: None,
            trace_recorder: None,
            active_op: None,
            validated_for_write: true,
            stopped: None,
        };
        vol.initialize_fresh_ext4(volume_name)?;
        vol.dirty_blocks.clear();
        Ok(vol)
    }

    /// Create and format a brand-new standard ext4 disk image at `path` and durably sync it.
    pub fn create_file(
        path: &Path,
        block_count: u32,
        volume_name: &str,
    ) -> Result<Self, FfsdError> {
        let mut vol = Self::format_memory(block_count, volume_name)?;
        vol.write_new_file(path)?;
        vol.backing_path = Some(path.to_path_buf());
        vol.dirty_blocks.clear();
        Ok(vol)
    }

    /// Create an ext4 image with a journal at `path` and durably sync it. FrankenFS serves it
    /// ([`crate::ffs_core_volume`]). This engine writes no journal, so it refuses the image.
    pub fn create_journaled_file(
        path: &Path,
        block_count: u32,
        journal_blocks: u32,
        volume_name: &str,
    ) -> Result<Ext4FsckReport, FfsdError> {
        let mut vol = Self::format_memory(block_count, volume_name)?;
        vol.add_journal(journal_blocks)?;
        let report = vol.fsck_validate()?;
        vol.write_new_file(path)?;
        Ok(report)
    }

    fn write_new_file(&self, path: &Path) -> Result<(), FfsdError> {
        let io = |e: std::io::Error| FfsdError::Io(e.to_string());
        let mut f = File::create(path).map_err(io)?;
        for blk in &self.blocks {
            f.write_all(blk).map_err(io)?;
        }
        f.sync_all().map_err(io)
    }

    /// Open and mount an existing ext4 disk image from `path`, validating superblock & geometry.
    pub fn open_file(path: &Path) -> Result<Self, FfsdError> {
        let f = File::open(path).map_err(|e| FfsdError::Io(e.to_string()))?;
        let max_bytes = (MAX_VOLUME_BLOCKS as u64) * (BLOCK_SIZE as u64);
        let file_len = f
            .metadata()
            .map_err(|e| FfsdError::Io(e.to_string()))?
            .len();
        if file_len > max_bytes {
            return Err(FfsdError::CorruptSuperblock(format!(
                "ext4 image exceeds single-group bound ({file_len} > {max_bytes} bytes)"
            )));
        }
        let mut raw = Vec::new();
        f.take(max_bytes + 1)
            .read_to_end(&mut raw)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        let mut vol = Self::open_bytes(&raw)?;
        vol.backing_path = Some(path.to_path_buf());
        Ok(vol)
    }

    fn validate_for_write(&self) -> Result<(), FfsdError> {
        match self.fsck_validate() {
            Ok(report) if report.valid => Ok(()),
            Ok(_) => Err(FfsdError::OracleViolation(
                "refusing to open damaged ext4 volume for writing: fsck_validate reported invalid volume; run e2fsck on a copy before writing".into(),
            )),
            Err(fault) => Err(FfsdError::OracleViolation(format!(
                "refusing to open damaged ext4 volume for writing ({fault}); run e2fsck on a copy before writing"
            ))),
        }
    }

    fn running(&self) -> Result<(), FfsdError> {
        match &self.stopped {
            Some(why) => Err(FfsdError::Stopped(why.clone())),
            None => Ok(()),
        }
    }

    fn stop(&mut self, why: String) -> FfsdError {
        self.stopped = Some(why.clone());
        FfsdError::Stopped(why)
    }

    fn ensure_validated_for_write(&mut self) -> Result<(), FfsdError> {
        self.running()?;
        if self.validated_for_write {
            return Ok(());
        }
        self.validate_for_write()?;
        self.validated_for_write = true;
        Ok(())
    }

    /// Open an existing ext4 disk image for writing after acquiring an exclusive file lock
    /// and running `fsck_validate()`. Refuses damaged or concurrently locked volumes before
    /// any write so live blocks or inodes are never reallocated or cross-linked.
    pub fn open_file_for_write(path: &Path) -> Result<Self, FfsdError> {
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        lock_file.try_lock().map_err(|e| {
            FfsdError::Io(format!(
                "ext4 image `{}` is already locked for writing: {e}",
                path.display()
            ))
        })?;
        let mut vol = Self::open_file(path)?;
        vol.ensure_validated_for_write()?;
        vol._write_lock = Some(lock_file);
        Ok(vol)
    }

    /// Mount an existing ext4 image buffer for writing after running `fsck_validate()`.
    pub fn open_bytes_for_write(raw: &[u8]) -> Result<Self, FfsdError> {
        let mut vol = Self::open_bytes(raw)?;
        vol.ensure_validated_for_write()?;
        Ok(vol)
    }

    /// Mount an existing ext4 image from raw bytes, validating superblock & geometry.
    pub fn open_bytes(raw: &[u8]) -> Result<Self, FfsdError> {
        Self::open_bytes_inner(raw, false)
    }

    /// Run read-only structural `fsck_validate()` directly over raw ext4 image bytes,
    /// including journaled images (without exposing a mutable `Ext4Volume` handle).
    pub fn fsck_bytes(raw: &[u8]) -> Result<Ext4FsckReport, FfsdError> {
        Self::open_bytes_inner(raw, true)?.fsck_validate()
    }

    fn open_bytes_inner(raw: &[u8], allow_journal: bool) -> Result<Self, FfsdError> {
        if raw.len() < (MIN_VOLUME_BLOCKS as usize) * BLOCK_SIZE
            || !raw.len().is_multiple_of(BLOCK_SIZE)
        {
            return Err(FfsdError::CorruptSuperblock(format!(
                "invalid ext4 image byte length {}",
                raw.len()
            )));
        }
        let block_count = (raw.len() / BLOCK_SIZE) as u32;
        if block_count > MAX_VOLUME_BLOCKS {
            return Err(FfsdError::CorruptSuperblock(format!(
                "ext4 image exceeds single-group bound ({block_count} > {MAX_VOLUME_BLOCKS})"
            )));
        }
        let mut blocks = Vec::with_capacity(block_count as usize);
        for b in 0..(block_count as usize) {
            let mut arr = [0u8; BLOCK_SIZE];
            arr.copy_from_slice(&raw[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE]);
            blocks.push(arr);
        }
        let sb = &blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        let magic = get_u16(sb, 0x38);
        if magic != EXT4_MAGIC {
            return Err(FfsdError::CorruptSuperblock(format!(
                "invalid ext4 superblock magic 0x{magic:04x}"
            )));
        }
        let log_block_size = get_u32(sb, 0x18);
        let sb_blocks = get_u32(sb, 0x04);
        let sb_inodes = get_u32(sb, 0x00);
        let first_data_block = get_u32(sb, 0x14);
        let blocks_per_group = get_u32(sb, 0x20);
        let inodes_per_group = get_u32(sb, 0x28);
        let inode_size = usize::from(get_u16(sb, 0x58));
        let feature_compat = get_u32(sb, 0x5C);
        let feature_incompat = get_u32(sb, 0x60);
        let feature_ro_compat = get_u32(sb, 0x64);
        let supported_incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS;
        if log_block_size != 2
            || first_data_block != 0
            || sb_blocks != block_count
            || sb_inodes != EXT4_INODES_PER_GROUP
            || blocks_per_group != EXT4_BLOCKS_PER_GROUP
            || inodes_per_group != EXT4_INODES_PER_GROUP
            || inode_size != EXT4_INODE_SIZE
            || feature_incompat != supported_incompat
            || (feature_ro_compat & !EXT4_FEATURE_RO_COMPAT_LARGE_FILE) != 0
            || (!allow_journal && (feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0)
        {
            return Err(FfsdError::CorruptSuperblock(format!(
                "unsupported ext4 geometry blocks={sb_blocks}/{block_count} inodes={sb_inodes} log_bs={log_block_size} isize={inode_size} compat={feature_compat:#x} incompat={feature_incompat:#x} ro_compat={feature_ro_compat:#x}"
            )));
        }
        let bg = &blocks[BGDT_BLOCK as usize];
        if get_u32(bg, 0x00) != BLOCK_BITMAP_BLOCK
            || get_u32(bg, 0x04) != INODE_BITMAP_BLOCK
            || get_u32(bg, 0x08) != INODE_TABLE_START_BLOCK
        {
            return Err(FfsdError::CorruptSuperblock(
                "unsupported ext4 BGDT block bitmap, inode bitmap, or inode table layout".into(),
            ));
        }
        let wtime = get_u32(sb, 0x30).max(DETERMINISTIC_EPOCH);
        Ok(Self {
            blocks,
            backing_path: None,
            _write_lock: None,
            dirty_blocks: BTreeSet::new(),
            block_count,
            inode_count: sb_inodes,
            clock: wtime,
            persistence_profile: PersistenceProfile::HonestSyncAll,
            durable_blocks: None,
            last_written_blocks: None,
            trace_recorder: None,
            active_op: None,
            validated_for_write: false,
            stopped: None,
        })
    }

    /// Attach a block-boundary persistence observer & persistence profile to this volume
    /// without altering the durable on-disk ext4 format (`fos-0268x` / `fos-vptb5`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_observer(
        &mut self,
        source_revision: impl Into<String>,
        transport: impl Into<String>,
        embedding: EmbeddingKind,
        persistence_profile: PersistenceProfile,
        device_id: impl Into<String>,
        mount_gen: u64,
        trace_path: Option<PathBuf>,
        include_block_hex: bool,
    ) -> Result<(), FfsdError> {
        let base_bytes = self.to_bytes();
        let recorder = BlockTraceRecorder::new(
            source_revision,
            BackendEngine::ServedExt4Fs,
            transport,
            embedding,
            persistence_profile,
            device_id,
            mount_gen,
            &base_bytes,
            trace_path,
            include_block_hex,
        )?;
        self.persistence_profile = persistence_profile;
        self.durable_blocks = Some(self.blocks.clone());
        self.last_written_blocks = Some(self.blocks.clone());
        self.trace_recorder = Some(recorder);
        Ok(())
    }

    pub fn set_active_op(
        &mut self,
        op_id: String,
        client_id: String,
        op_name: String,
        mount_gen: u64,
    ) {
        self.active_op = Some((op_id, client_id, op_name, mount_gen));
    }

    pub fn clear_active_op(&mut self) {
        self.active_op = None;
    }

    pub fn trace_recorder(&self) -> Option<&BlockTraceRecorder> {
        self.trace_recorder.as_ref()
    }

    pub fn persistence_profile(&self) -> PersistenceProfile {
        self.persistence_profile
    }

    /// Return the exact durable platter bytes (diverges from `to_bytes()` under dishonest or
    /// skipped-flush persistence profiles to reflect true power-cut survival).
    pub fn snapshot_durable_bytes(&self) -> Vec<u8> {
        let src = self.durable_blocks.as_deref().unwrap_or(&self.blocks);
        let mut out = Vec::with_capacity(src.len() * BLOCK_SIZE);
        for blk in src {
            out.extend_from_slice(blk);
        }
        out
    }

    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    pub fn block_count(&self) -> u32 {
        self.block_count
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blocks.len() * BLOCK_SIZE);
        for blk in &self.blocks {
            out.extend_from_slice(blk);
        }
        out
    }

    /// Flush all modified blocks to the backing disk file and issue `sync_all()`.
    /// When an observer is attached, records every block write and flush boundary in order.
    /// After a failed sync, marks the volume stopped so no further reads, writes, or syncs proceed.
    pub fn sync(&mut self) -> Result<(), FfsdError> {
        self.running()?;
        if let Err(err) = self.sync_inner() {
            return Err(self.stop(format!(
                "sync failed; volume stopped until reopened: {err}"
            )));
        }
        Ok(())
    }

    fn sync_inner(&mut self) -> Result<(), FfsdError> {
        let dirty: Vec<u32> = self.dirty_blocks.iter().copied().collect();
        let explicit_fsync = self
            .active_op
            .as_ref()
            .is_some_and(|(_, _, op_name, _)| op_name == "fsync");

        if self.trace_recorder.is_none() {
            let Some(path) = self.backing_path.as_ref() else {
                self.dirty_blocks.clear();
                return Ok(());
            };
            if dirty.is_empty() {
                return Ok(());
            }
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| FfsdError::Io(e.to_string()))?;
            for &blk_idx in &dirty {
                f.seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                    .map_err(|e| FfsdError::Io(e.to_string()))?;
                f.write_all(&self.blocks[blk_idx as usize])
                    .map_err(|e| FfsdError::Io(e.to_string()))?;
            }
            f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
            self.dirty_blocks.clear();
            return Ok(());
        }

        if dirty.is_empty() && !explicit_fsync {
            return Ok(());
        }

        let (op_id, client_id, op_name, mount_gen) = self.active_op.clone().unwrap_or_else(|| {
            (
                "internal-sync".to_owned(),
                "internal".to_owned(),
                "sync".to_owned(),
                1,
            )
        });

        // 1. Record every dirty block write boundary in deterministic ascending LBA order.
        for &blk_idx in &dirty {
            let idx = blk_idx as usize;
            let pre_blk = self
                .last_written_blocks
                .as_ref()
                .map_or(self.blocks[idx], |b| b[idx]);
            let post_blk = self.blocks[idx];
            if let Some(ref mut rec) = self.trace_recorder {
                rec.record_write_block(
                    u64::from(blk_idx),
                    &pre_blk,
                    &post_blk,
                    &op_id,
                    &client_id,
                    &op_name,
                    mount_gen,
                )?;
            }
            if let Some(ref mut last) = self.last_written_blocks {
                last[idx] = post_blk;
            }
        }

        // 2. Apply persistence profile flush semantics without altering ext4 on-disk format.
        match self.persistence_profile {
            PersistenceProfile::HonestSyncAll => {
                if let Some(path) = self.backing_path.as_ref() {
                    let mut f = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(path)
                        .map_err(|e| FfsdError::Io(e.to_string()))?;
                    for &blk_idx in &dirty {
                        f.seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                            .map_err(|e| FfsdError::Io(e.to_string()))?;
                        f.write_all(&self.blocks[blk_idx as usize])
                            .map_err(|e| FfsdError::Io(e.to_string()))?;
                    }
                    f.sync_all().map_err(|e| FfsdError::Io(e.to_string()))?;
                }
                if let Some(ref mut durable) = self.durable_blocks {
                    for &blk_idx in &dirty {
                        durable[blk_idx as usize] = self.blocks[blk_idx as usize];
                    }
                }
                let new_durable_digest = blake3_hex(&self.snapshot_durable_bytes());
                if let Some(ref mut rec) = self.trace_recorder {
                    rec.record_flush(
                        true,
                        new_durable_digest,
                        &op_id,
                        &client_id,
                        &op_name,
                        mount_gen,
                    )?;
                }
            }
            PersistenceProfile::DishonestDropFlushes => {
                // Acknowledge flush to volatile server WITHOUT persisting to durable backing file!
                let unchanged_digest = blake3_hex(&self.snapshot_durable_bytes());
                if let Some(ref mut rec) = self.trace_recorder {
                    rec.record_flush(
                        false,
                        unchanged_digest,
                        &op_id,
                        &client_id,
                        &op_name,
                        mount_gen,
                    )?;
                }
            }
            PersistenceProfile::SkipFlush => {
                // Omit flush barrier altogether, leaving outstanding sync_debt > 0 and durable platter unchanged.
            }
        }
        self.dirty_blocks.clear();
        Ok(())
    }

    fn initialize_fresh_ext4(&mut self, volume_name: &str) -> Result<(), FfsdError> {
        // 1. Block bitmap (block 2): reserve metadata blocks 0..12 + root dir block 12,
        //    and pad bits `block_count..32768` to 1 per ext4 convention.
        for b in 0..=FIRST_DATA_BLOCK_NUM {
            self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, true);
        }
        for b in self.block_count..EXT4_BLOCKS_PER_GROUP {
            self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, true);
        }

        // 2. Inode bitmap (block 3): reserve ext4 special inodes 1..=10 (bits 0..10),
        //    and pad bits `inode_count..32768` to 1.
        for ino in 1..EXT4_GOOD_OLD_FIRST_INO {
            self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, true);
        }
        for bit in self.inode_count..EXT4_BLOCKS_PER_GROUP {
            self.set_bitmap_bit(INODE_BITMAP_BLOCK, bit, true);
        }

        let free_blocks = self.block_count - (FIRST_DATA_BLOCK_NUM + 1);
        let free_inodes = self.inode_count - (EXT4_GOOD_OLD_FIRST_INO - 1);

        // 3. Superblock at block 0, byte offset 1024.
        let mut uuid = [0u8; 16];
        let hash_hex =
            blake3_hex(format!("frankenos-ext4:{volume_name}:{}", self.block_count).as_bytes());
        let raw_hex = hash_hex.strip_prefix("blake3:").unwrap_or(&hash_hex);
        for (i, dst) in uuid.iter_mut().enumerate() {
            let pair = &raw_hex[i * 2..i * 2 + 2];
            *dst = u8::from_str_radix(pair, 16).unwrap_or(0xA5);
        }
        uuid[6] = (uuid[6] & 0x0F) | 0x40; // UUIDv4
        uuid[8] = (uuid[8] & 0x3F) | 0x80; // RFC 4122 variant

        {
            let sb = &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
            put_u32(sb, 0x00, self.inode_count);
            put_u32(sb, 0x04, self.block_count);
            put_u32(sb, 0x08, 0); // s_r_blocks_count_lo
            put_u32(sb, 0x0C, free_blocks);
            put_u32(sb, 0x10, free_inodes);
            put_u32(sb, 0x14, 0); // s_first_data_block = 0 for 4 KiB blocks
            put_u32(sb, 0x18, 2); // s_log_block_size = 2 (4096)
            put_u32(sb, 0x1C, 2); // s_log_cluster_size = 2
            put_u32(sb, 0x20, EXT4_BLOCKS_PER_GROUP);
            put_u32(sb, 0x24, EXT4_BLOCKS_PER_GROUP);
            put_u32(sb, 0x28, self.inode_count);
            put_u32(sb, 0x2C, 0); // s_mtime
            put_u32(sb, 0x30, self.clock); // s_wtime
            put_u16(sb, 0x34, 0); // s_mnt_count
            put_u16(sb, 0x36, u16::MAX); // s_max_mnt_count
            put_u16(sb, 0x38, EXT4_MAGIC);
            put_u16(sb, 0x3A, EXT4_VALID_FS);
            put_u16(sb, 0x3C, EXT4_ERRORS_CONTINUE);
            put_u16(sb, 0x3E, 0); // s_minor_rev_level
            put_u32(sb, 0x40, self.clock); // s_lastcheck
            put_u32(sb, 0x44, 0); // s_checkinterval
            put_u32(sb, 0x48, EXT4_OS_LINUX);
            put_u32(sb, 0x4C, EXT4_DYNAMIC_REV);
            put_u16(sb, 0x50, 0); // s_def_resuid
            put_u16(sb, 0x52, 0); // s_def_resgid
            put_u32(sb, 0x54, EXT4_GOOD_OLD_FIRST_INO);
            put_u16(sb, 0x58, EXT4_INODE_SIZE as u16);
            put_u16(sb, 0x5A, 0); // s_block_group_nr
            put_u32(sb, 0x5C, 0); // s_feature_compat
            put_u32(
                sb,
                0x60,
                EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS,
            );
            put_u32(sb, 0x64, EXT4_FEATURE_RO_COMPAT_LARGE_FILE);
            sb[0x68..0x78].copy_from_slice(&uuid);
            let name_bytes = volume_name.as_bytes();
            let copy_len = name_bytes.len().min(16);
            sb[0x78..0x78 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
            put_u32(sb, 0x108, self.clock); // s_mkfs_time
            put_u16(sb, 0x15C, EXT4_EXTRA_ISIZE);
            put_u16(sb, 0x15E, EXT4_EXTRA_ISIZE);
        }
        self.dirty_blocks.insert(0);

        // 4. Block Group Descriptor Table (block 1, group 0 at offset 0).
        {
            let bg = &mut self.blocks[BGDT_BLOCK as usize];
            put_u32(bg, 0x00, BLOCK_BITMAP_BLOCK);
            put_u32(bg, 0x04, INODE_BITMAP_BLOCK);
            put_u32(bg, 0x08, INODE_TABLE_START_BLOCK);
            put_u16(bg, 0x0C, free_blocks as u16);
            put_u16(bg, 0x0E, free_inodes as u16);
            put_u16(bg, 0x10, 1); // root directory `/`
        }
        self.dirty_blocks.insert(BGDT_BLOCK);

        // 5. Root directory `/` (inode 2, data block 12 containing `.` and `..`).
        let root_inode = InodeDisk {
            mode: EXT4_MODE_DIR,
            uid: 0,
            size: BLOCK_SIZE as u32,
            atime: self.clock,
            ctime: self.clock,
            mtime: self.clock,
            dtime: 0,
            gid: 0,
            links_count: 2,
            blocks_512: (BLOCK_SIZE / 512) as u32,
            flags: EXT4_EXTENTS_FL,
            extents: vec![Extent {
                logical_block: 0,
                len: 1,
                phys_start: FIRST_DATA_BLOCK_NUM,
            }],
            raw: [0u8; EXT4_INODE_SIZE],
        };
        self.write_inode(EXT4_ROOT_INO, &root_inode)?;
        self.init_dir_block(FIRST_DATA_BLOCK_NUM, EXT4_ROOT_INO, EXT4_ROOT_INO);
        Ok(())
    }

    /// Give a fresh volume an empty journal: inode 8, which no directory names, in one run of blocks.
    fn add_journal(&mut self, journal_blocks: u32) -> Result<(), FfsdError> {
        if !(MIN_JOURNAL_BLOCKS..self.block_count).contains(&journal_blocks) {
            return Err(FfsdError::Io(format!(
                "a journal needs {MIN_JOURNAL_BLOCKS} blocks or more and must fit in the {} of the image, not {journal_blocks}",
                self.block_count
            )));
        }
        let extents = self.alloc_blocks(journal_blocks as usize)?;
        // Unlike the rest of ext4, a journal is big-endian.
        let journal = &mut self.blocks[extents[0].phys_start as usize];
        for (at, value) in [
            (0x00, 0xC03B_3998), // h_magic
            (0x04, 4),           // h_blocktype: superblock, version 2
            (0x0C, BLOCK_SIZE as u32),
            (0x10, journal_blocks), // s_maxlen
            (0x14, 1),              // s_first: the log starts after this block
            (0x18, 1),              // s_sequence
            (0x1C, 0),              // s_start: nothing to recover
            (0x40, 1),              // s_nr_users
        ] {
            journal[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
        }
        let inode = InodeDisk {
            mode: EXT4_S_IFREG | 0o600,
            uid: 0,
            size: journal_blocks * BLOCK_SIZE as u32,
            atime: self.clock,
            ctime: self.clock,
            mtime: self.clock,
            dtime: 0,
            gid: 0,
            links_count: 1,
            blocks_512: journal_blocks * (BLOCK_SIZE / 512) as u32,
            flags: EXT4_EXTENTS_FL,
            extents,
            raw: [0u8; EXT4_INODE_SIZE],
        };
        self.write_inode(EXT4_JOURNAL_INO, &inode)?;
        let sb = &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        // Who mounts the image keeps extended attributes, some of them in a block of their own. Without
        // the feature `e2fsck` takes such a block for damage.
        let features = EXT4_FEATURE_COMPAT_HAS_JOURNAL | EXT4_FEATURE_COMPAT_EXT_ATTR;
        put_u32(sb, 0x5C, features);
        put_u32(sb, 0xE0, EXT4_JOURNAL_INO); // s_journal_inum
        self.sync_counters(0);
        Ok(())
    }

    fn init_dir_block(&mut self, blk_num: u32, self_ino: u32, parent_ino: u32) {
        let blk = &mut self.blocks[blk_num as usize];
        blk.fill(0);
        // Entry 0: "." (12 bytes)
        put_u32(blk, 0, self_ino);
        put_u16(blk, 4, 12);
        blk[6] = 1;
        blk[7] = EXT4_FT_DIR;
        blk[8] = b'.';
        // Entry 1: ".." (rest of 4 KiB block: 4084 bytes)
        put_u32(blk, 12, parent_ino);
        put_u16(blk, 16, (BLOCK_SIZE - 12) as u16);
        blk[18] = 2;
        blk[19] = EXT4_FT_DIR;
        blk[20] = b'.';
        blk[21] = b'.';
        self.dirty_blocks.insert(blk_num);
    }

    fn get_bitmap_bit(&self, bitmap_blk: u32, idx: u32) -> bool {
        let byte_idx = (idx / 8) as usize;
        let bit = 1u8 << (idx % 8);
        (self.blocks[bitmap_blk as usize][byte_idx] & bit) != 0
    }

    fn set_bitmap_bit(&mut self, bitmap_blk: u32, idx: u32, val: bool) {
        let byte_idx = (idx / 8) as usize;
        let bit = 1u8 << (idx % 8);
        if val {
            self.blocks[bitmap_blk as usize][byte_idx] |= bit;
        } else {
            self.blocks[bitmap_blk as usize][byte_idx] &= !bit;
        }
        self.dirty_blocks.insert(bitmap_blk);
    }

    fn count_free_blocks(&self) -> u32 {
        (0..self.block_count)
            .filter(|&b| !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b))
            .count() as u32
    }

    fn count_free_inodes(&self) -> u32 {
        (0..self.inode_count)
            .filter(|&i| !self.get_bitmap_bit(INODE_BITMAP_BLOCK, i))
            .count() as u32
    }

    fn sync_counters(&mut self, used_dirs_delta: i32) {
        let free_blocks = self.count_free_blocks();
        let free_inodes = self.count_free_inodes();
        self.clock = self.clock.saturating_add(1);
        {
            let sb = &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
            put_u32(sb, 0x0C, free_blocks);
            put_u32(sb, 0x10, free_inodes);
            put_u32(sb, 0x30, self.clock);
        }
        self.dirty_blocks.insert(0);
        {
            let bg = &mut self.blocks[BGDT_BLOCK as usize];
            put_u16(bg, 0x0C, free_blocks as u16);
            put_u16(bg, 0x0E, free_inodes as u16);
            let cur_dirs = i32::from(get_u16(bg, 0x10));
            let next_dirs = (cur_dirs + used_dirs_delta).max(0) as u16;
            put_u16(bg, 0x10, next_dirs);
        }
        self.dirty_blocks.insert(BGDT_BLOCK);
    }

    fn find_free_inode(&self) -> Result<u32, FfsdError> {
        for ino in EXT4_GOOD_OLD_FIRST_INO..=self.inode_count {
            if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
                return Ok(ino);
            }
        }
        Err(FfsdError::Io("ext4 out of free inodes".into()))
    }

    fn free_inode(&mut self, ino: u32) -> Result<(), FfsdError> {
        if ino < EXT4_GOOD_OLD_FIRST_INO || ino > self.inode_count {
            return Err(FfsdError::CorruptSuperblock(format!(
                "refusing to free reserved/invalid inode {ino}"
            )));
        }
        let zeroed = [0u8; EXT4_INODE_SIZE];
        let (blk, off) = self.inode_location(ino)?;
        self.blocks[blk as usize][off..off + EXT4_INODE_SIZE].copy_from_slice(&zeroed);
        self.dirty_blocks.insert(blk);
        self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, false);
        Ok(())
    }

    fn find_free_blocks(
        &self,
        count: usize,
        exclude: &BTreeSet<u32>,
    ) -> Result<Vec<Extent>, FfsdError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let is_free = |b: u32| !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b) && !exclude.contains(&b);
        // Prefer a single contiguous run first so files stay compact in 1 extent
        // (bounded to `EXT4_MAX_INIT_EXTENT_LEN` so `ee_len` never sets the unwritten bit).
        if count <= usize::from(EXT4_MAX_INIT_EXTENT_LEN) {
            let mut run_start = None;
            let mut run_len = 0usize;
            for b in (FIRST_DATA_BLOCK_NUM + 1)..self.block_count {
                if is_free(b) {
                    if run_start.is_none() {
                        run_start = Some(b);
                    }
                    run_len += 1;
                    if run_len == count {
                        let start = run_start.unwrap();
                        return Ok(vec![Extent {
                            logical_block: 0,
                            len: count as u16,
                            phys_start: start,
                        }]);
                    }
                } else {
                    run_start = None;
                    run_len = 0;
                }
            }
        }

        // Fall back to coalesced multi-extent allocation (up to 4 inline extents).
        let mut extents: Vec<Extent> = Vec::new();
        let mut allocated = 0u32;
        let mut b = FIRST_DATA_BLOCK_NUM + 1;
        while b < self.block_count && (allocated as usize) < count {
            if !is_free(b) {
                b += 1;
                continue;
            }
            let start = b;
            let mut len = 0u16;
            while b < self.block_count
                && is_free(b)
                && len < EXT4_MAX_INIT_EXTENT_LEN
                && ((allocated as usize) + usize::from(len)) < count
            {
                len += 1;
                b += 1;
            }
            extents.push(Extent {
                logical_block: allocated,
                len,
                phys_start: start,
            });
            if extents.len() > EXT4_MAX_INLINE_EXTENTS {
                return Err(FfsdError::Io(
                    "ext4 fragmented beyond 4 inline extents".into(),
                ));
            }
            allocated += u32::from(len);
        }
        if (allocated as usize) < count {
            return Err(FfsdError::Io("ext4 out of free data blocks".into()));
        }
        Ok(extents)
    }

    fn alloc_blocks(&mut self, count: usize) -> Result<Vec<Extent>, FfsdError> {
        let extents = self.find_free_blocks(count, &BTreeSet::new())?;
        for ext in &extents {
            for off in 0..u32::from(ext.len) {
                let x = ext.phys_start + off;
                self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, x, true);
                self.blocks[x as usize].fill(0);
                self.dirty_blocks.insert(x);
            }
        }
        Ok(extents)
    }

    fn set_extents_bitmap(&mut self, extents: &[Extent], used: bool) {
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b > FIRST_DATA_BLOCK_NUM && b < self.block_count {
                    self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, used);
                }
            }
        }
    }

    fn zero_extents_blocks(&mut self, extents: &[Extent]) {
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b > FIRST_DATA_BLOCK_NUM && b < self.block_count {
                    self.blocks[b as usize].fill(0);
                    self.dirty_blocks.insert(b);
                }
            }
        }
    }

    fn free_extents(&mut self, extents: &[Extent]) {
        self.zero_extents_blocks(extents);
        self.set_extents_bitmap(extents, false);
    }

    fn inode_location(&self, ino: u32) -> Result<(u32, usize), FfsdError> {
        if ino == 0 || ino > self.inode_count {
            return Err(FfsdError::CorruptSuperblock(format!(
                "inode {ino} out of bounds 1..={}",
                self.inode_count
            )));
        }
        let idx = (ino - 1) as usize;
        let inodes_per_block = BLOCK_SIZE / EXT4_INODE_SIZE;
        let blk = INODE_TABLE_START_BLOCK + (idx / inodes_per_block) as u32;
        let off = (idx % inodes_per_block) * EXT4_INODE_SIZE;
        Ok((blk, off))
    }

    fn read_inode(&self, ino: u32) -> Result<InodeDisk, FfsdError> {
        // Bounds-check `ino` BEFORE indexing the inode bitmap so corrupt directory entries
        // with `ino == 0` or `ino > inode_count` fail closed instead of panicking.
        let (blk, off) = self.inode_location(ino)?;
        if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
            return Err(FfsdError::Io(format!("inode {ino} is not allocated")));
        }
        let raw = &self.blocks[blk as usize][off..off + EXT4_INODE_SIZE];
        let mode = get_u16(raw, 0x00);
        let dtime = get_u32(raw, 0x14);
        let links_count = get_u16(raw, 0x1A);
        if mode == 0 || dtime != 0 || links_count == 0 {
            return Err(FfsdError::CorruptSuperblock(format!(
                "inode {ino} is inactive or deleted (mode=0x{mode:04x}, dtime={dtime}, links_count={links_count})"
            )));
        }
        let inode = InodeDisk::decode(raw)?;
        for ext in &inode.extents {
            let end = ext
                .phys_start
                .checked_add(u32::from(ext.len))
                .ok_or_else(|| {
                    FfsdError::CorruptSuperblock(format!("inode {ino} extent block overflow"))
                })?;
            if ext.phys_start < FIRST_DATA_BLOCK_NUM || end > self.block_count {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "inode {ino} references out-of-range extent blocks {}..{end} (volume blocks={})",
                    ext.phys_start, self.block_count
                )));
            }
        }
        Ok(inode)
    }

    fn write_inode(&mut self, ino: u32, inode: &InodeDisk) -> Result<(), FfsdError> {
        let (blk, off) = self.inode_location(ino)?;
        let encoded = inode.encode()?;
        self.blocks[blk as usize][off..off + EXT4_INODE_SIZE].copy_from_slice(&encoded);
        self.dirty_blocks.insert(blk);
        Ok(())
    }

    fn read_dir_entries_from_inode(&self, dir_ino: u32) -> Result<Vec<Ext4DirEntry>, FfsdError> {
        let inode = self.read_inode(dir_ino)?;
        if !inode.is_dir() {
            return Err(FfsdError::Io(format!("inode {dir_ino} is not a directory")));
        }
        let mut entries = Vec::new();
        for blk_num in inode.phys_blocks() {
            let blk = &self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(
                        "truncated ext4_dir_entry_2 header".into(),
                    ));
                }
                let ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let name_len = usize::from(blk[off + 6]);
                let file_type = blk[off + 7];
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    )));
                }
                if ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(FfsdError::CorruptSuperblock(
                            "invalid ext4_dir_entry_2 name_len".into(),
                        ));
                    }
                    let name = std::str::from_utf8(&blk[off + 8..off + 8 + name_len])
                        .map_err(|_| {
                            FfsdError::CorruptSuperblock("non-utf8 dir entry name".into())
                        })?
                        .to_string();
                    if name.contains('/') || name.contains('\0') {
                        return Err(FfsdError::CorruptSuperblock(format!(
                            "illegal character in ext4_dir_entry_2 name `{name}`"
                        )));
                    }
                    let kind = match file_type {
                        EXT4_FT_DIR => EntryKind::Directory,
                        EXT4_FT_REG_FILE => EntryKind::File,
                        _ => EntryKind::Other,
                    };
                    entries.push(Ext4DirEntry { ino, kind, name });
                }
                off += rec_len;
            }
        }
        Ok(entries)
    }

    fn lookup_in_dir(&self, dir_ino: u32, name: &str) -> Result<Option<Ext4DirEntry>, FfsdError> {
        let entries = self.read_dir_entries_from_inode(dir_ino)?;
        Ok(entries.into_iter().find(|e| e.name == name))
    }

    fn find_dir_entry_offset(
        &self,
        dir_ino: u32,
        target: &str,
    ) -> Result<Option<(u32, usize)>, FfsdError> {
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(FfsdError::Io(format!("inode {dir_ino} is not a directory")));
        }
        for blk_num in dir_inode.phys_blocks() {
            let blk = &self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(
                        "truncated ext4_dir_entry_2 header".into(),
                    ));
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let name_len = usize::from(blk[off + 6]);
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    )));
                }
                if cur_ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err(FfsdError::CorruptSuperblock(
                            "invalid ext4_dir_entry_2 name_len".into(),
                        ));
                    }
                    if &blk[off + 8..off + 8 + name_len] == target.as_bytes() {
                        return Ok(Some((blk_num, off)));
                    }
                }
                off += rec_len;
            }
        }
        Ok(None)
    }

    fn plan_dir_insert(
        &self,
        dir_ino: u32,
        name: &str,
        exclude: &BTreeSet<u32>,
    ) -> Result<DirInsertPlan, FfsdError> {
        validate_name(name)?;
        let need = aligned_rec_len(name.len());
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(FfsdError::Io(format!("inode {dir_ino} is not a directory")));
        }
        for blk_num in dir_inode.phys_blocks() {
            let blk = &self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(
                        "truncated ext4_dir_entry_2 header".into(),
                    ));
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let cur_name_len = usize::from(blk[off + 6]);
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    )));
                }
                if cur_ino != 0 && (cur_name_len == 0 || 8 + cur_name_len > rec_len) {
                    return Err(FfsdError::CorruptSuperblock(
                        "invalid ext4_dir_entry_2 name_len".into(),
                    ));
                }
                if (cur_ino == 0 && rec_len >= need)
                    || (cur_ino != 0 && rec_len >= aligned_rec_len(cur_name_len) + need)
                {
                    return Ok(DirInsertPlan::ExistingBlock(blk_num));
                }
                off += rec_len;
            }
        }

        if !dir_inode.size.is_multiple_of(BLOCK_SIZE as u32) {
            return Err(FfsdError::CorruptSuperblock(
                "corrupt directory inode size not aligned to block size".into(),
            ));
        }
        let new_size = dir_inode
            .size
            .checked_add(BLOCK_SIZE as u32)
            .ok_or_else(|| FfsdError::Io("directory inode size overflow".into()))?;
        let new_blocks_512 = dir_inode
            .blocks_512
            .checked_add((BLOCK_SIZE / 512) as u32)
            .ok_or_else(|| FfsdError::Io("directory inode blocks_512 overflow".into()))?;
        let next_logical = dir_inode.size / (BLOCK_SIZE as u32);
        if let Some(last) = dir_inode.extents.last() {
            let last_end = last
                .logical_block
                .checked_add(u32::from(last.len))
                .ok_or_else(|| {
                    FfsdError::CorruptSuperblock("directory extent logical range overflow".into())
                })?;
            if next_logical < last_end {
                return Err(FfsdError::CorruptSuperblock(
                    "corrupt directory extents exceed inode size".into(),
                ));
            }
        }
        let new_extents = self.find_free_blocks(1, exclude)?;
        let new_blk = new_extents[0].phys_start;
        let merge_into_last = dir_inode.extents.last().is_some_and(|last| {
            last.logical_block.checked_add(u32::from(last.len)) == Some(next_logical)
                && last.phys_start.checked_add(u32::from(last.len)) == Some(new_blk)
                && last.len < EXT4_MAX_INIT_EXTENT_LEN
        });
        if !merge_into_last && dir_inode.extents.len() >= EXT4_MAX_INLINE_EXTENTS {
            return Err(FfsdError::Io(
                "directory exceeded inline extent capacity".into(),
            ));
        }
        Ok(DirInsertPlan::GrowBlock {
            new_blk,
            next_logical,
            new_size,
            new_blocks_512,
            merge_into_last,
        })
    }

    fn stage_grown_dir_block(&mut self, new_blk: u32, child_ino: u32, name: &str, file_type: u8) {
        let blk = &mut self.blocks[new_blk as usize];
        blk.fill(0);
        put_u32(blk, 0, child_ino);
        put_u16(blk, 4, BLOCK_SIZE as u16);
        blk[6] = name.len() as u8;
        blk[7] = file_type;
        blk[8..8 + name.len()].copy_from_slice(name.as_bytes());
        self.dirty_blocks.insert(new_blk);
    }

    fn insert_into_existing_dir_block(
        &mut self,
        blk_num: u32,
        name: &str,
        child_ino: u32,
        file_type: u8,
    ) -> Result<(), FfsdError> {
        let need = aligned_rec_len(name.len());
        let blk = &mut self.blocks[blk_num as usize];
        let mut off = 0usize;
        while off < BLOCK_SIZE {
            if off + 8 > BLOCK_SIZE {
                return Err(FfsdError::CorruptSuperblock(
                    "truncated ext4_dir_entry_2 header".into(),
                ));
            }
            let cur_ino = get_u32(blk, off);
            let rec_len = usize::from(get_u16(blk, off + 4));
            let cur_name_len = usize::from(blk[off + 6]);
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                )));
            }
            if cur_ino != 0 && (cur_name_len == 0 || 8 + cur_name_len > rec_len) {
                return Err(FfsdError::CorruptSuperblock(
                    "invalid ext4_dir_entry_2 name_len".into(),
                ));
            }
            if cur_ino == 0 && rec_len >= need {
                let rem = rec_len - need;
                let use_len = if rem >= 8 { need } else { rec_len };
                put_u32(blk, off, child_ino);
                put_u16(blk, off + 4, use_len as u16);
                blk[off + 6] = name.len() as u8;
                blk[off + 7] = file_type;
                blk[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
                if rem >= 8 {
                    let next_off = off + use_len;
                    put_u32(blk, next_off, 0);
                    put_u16(blk, next_off + 4, rem as u16);
                    blk[next_off + 6] = 0;
                    blk[next_off + 7] = 0;
                }
                self.dirty_blocks.insert(blk_num);
                return Ok(());
            } else if cur_ino != 0 {
                let actual = aligned_rec_len(cur_name_len);
                if rec_len >= actual + need {
                    let new_off = off + actual;
                    let new_len = rec_len - actual;
                    put_u16(blk, off + 4, actual as u16);
                    put_u32(blk, new_off, child_ino);
                    put_u16(blk, new_off + 4, new_len as u16);
                    blk[new_off + 6] = name.len() as u8;
                    blk[new_off + 7] = file_type;
                    blk[new_off + 8..new_off + 8 + name.len()].copy_from_slice(name.as_bytes());
                    self.dirty_blocks.insert(blk_num);
                    return Ok(());
                }
            }
            off += rec_len;
        }
        Err(FfsdError::CorruptSuperblock(format!(
            "planned directory block {blk_num} no longer has room for `{name}`"
        )))
    }

    fn commit_dir_insert(
        &mut self,
        dir_ino: u32,
        name: &str,
        link: DirLink,
        plan: &DirInsertPlan,
    ) -> Result<(), FfsdError> {
        match *plan {
            DirInsertPlan::ExistingBlock(blk_num) => {
                self.insert_into_existing_dir_block(blk_num, name, link.child_ino, link.file_type)?;
                if link.links_delta > 0 {
                    let mut dir_inode = self.read_inode(dir_ino)?;
                    dir_inode.links_count = dir_inode.links_count.saturating_add(link.links_delta);
                    dir_inode.mtime = self.clock;
                    dir_inode.ctime = self.clock;
                    self.write_inode(dir_ino, &dir_inode)?;
                }
            }
            DirInsertPlan::GrowBlock {
                new_blk,
                next_logical,
                new_size,
                new_blocks_512,
                merge_into_last,
            } => {
                self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, new_blk, true);
                let mut dir_inode = self.read_inode(dir_ino)?;
                if merge_into_last {
                    let last = dir_inode.extents.last_mut().ok_or_else(|| {
                        FfsdError::CorruptSuperblock("missing directory extent to extend".into())
                    })?;
                    last.len += 1;
                } else {
                    dir_inode.extents.push(Extent {
                        logical_block: next_logical,
                        len: 1,
                        phys_start: new_blk,
                    });
                }
                dir_inode.size = new_size;
                dir_inode.blocks_512 = new_blocks_512;
                dir_inode.links_count = dir_inode.links_count.saturating_add(link.links_delta);
                dir_inode.mtime = self.clock;
                dir_inode.ctime = self.clock;
                self.write_inode(dir_ino, &dir_inode)?;
            }
        }
        Ok(())
    }

    fn reclaim_replaced_inode(
        &mut self,
        old_ino: u32,
        mut old_inode: InodeDisk,
    ) -> Result<(), FfsdError> {
        if old_inode.links_count > 1 {
            old_inode.links_count -= 1;
            old_inode.ctime = self.clock;
            self.write_inode(old_ino, &old_inode)?;
        } else {
            self.free_extents(&old_inode.extents);
            self.free_inode(old_ino)?;
        }
        Ok(())
    }

    fn remove_dir_entry(&mut self, dir_ino: u32, name: &str) -> Result<(u32, u8), FfsdError> {
        if name == "." || name == ".." {
            return Err(FfsdError::Io("cannot remove `.` or `..`".into()));
        }
        let dir_inode = self.read_inode(dir_ino)?;
        for blk_num in dir_inode.phys_blocks() {
            let blk = &mut self.blocks[blk_num as usize];
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(
                        "truncated ext4_dir_entry_2 header".into(),
                    ));
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let name_len = usize::from(blk[off + 6]);
                let file_type = blk[off + 7];
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(FfsdError::CorruptSuperblock(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    )));
                }
                if cur_ino != 0 && (name_len == 0 || 8 + name_len > rec_len) {
                    return Err(FfsdError::CorruptSuperblock(
                        "invalid ext4_dir_entry_2 name_len".into(),
                    ));
                }
                if cur_ino != 0 && &blk[off + 8..off + 8 + name_len] == name.as_bytes() {
                    if let Some(p_off) = prev_off {
                        let p_len = usize::from(get_u16(blk, p_off + 4));
                        put_u16(blk, p_off + 4, (p_len + rec_len) as u16);
                    } else {
                        put_u32(blk, off, 0);
                        blk[off + 6] = 0;
                        blk[off + 7] = 0;
                    }
                    self.dirty_blocks.insert(blk_num);
                    return Ok((cur_ino, file_type));
                }
                prev_off = Some(off);
                off += rec_len;
            }
        }
        Err(FfsdError::NotFound(format!("entry `{name}` not found")))
    }

    fn resolve_path(&self, path: &str) -> Result<u32, FfsdError> {
        let comps = split_path(path)?;
        let mut cur = EXT4_ROOT_INO;
        for c in comps {
            let entry = self
                .lookup_in_dir(cur, c)?
                .ok_or_else(|| FfsdError::NotFound(format!("path not found: {path}")))?;
            cur = entry.ino;
        }
        Ok(cur)
    }

    fn resolve_parent<'a>(&self, path: &'a str) -> Result<(u32, &'a str), FfsdError> {
        let comps = split_path(path)?;
        let Some((&leaf, parents)) = comps.split_last() else {
            return Err(FfsdError::Io("cannot target root `/` directly".into()));
        };
        let mut cur = EXT4_ROOT_INO;
        for c in parents {
            let entry = self.lookup_in_dir(cur, c)?.ok_or_else(|| {
                FfsdError::NotFound(format!("parent directory missing for {path}"))
            })?;
            if entry.kind != EntryKind::Directory {
                return Err(FfsdError::Io(format!("`{c}` is not a directory")));
            }
            cur = entry.ino;
        }
        Ok((cur, leaf))
    }

    /// Create a directory (parent must already exist), flushing the unreferenced child dir block
    /// ahead of the inode, bitmaps, and parent directory entry so every mid-sync cut either hides
    /// the name, exposes the complete new directory, or fails closed in `read_inode`.
    pub fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError> {
        self.ensure_validated_for_write()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        if self.lookup_in_dir(parent_ino, name)?.is_some() {
            return Err(FfsdError::Io(format!("path already exists: {path}")));
        }
        let new_ino = self.find_free_inode()?;
        let data_extents = self.find_free_blocks(1, &BTreeSet::new())?;
        let dir_blk = data_extents[0].phys_start;
        let mut exclude = BTreeSet::new();
        exclude.insert(dir_blk);
        let insert_plan = self.plan_dir_insert(parent_ino, name, &exclude)?;

        // Phase 1: durably stage the unreferenced child dir block and any grown parent dir block
        // before writing the new inode or publishing bitmaps/links so the Phase-1 boundary never
        // leaves an unattached active inode in the inode table.
        self.init_dir_block(dir_blk, new_ino, parent_ino);
        if let DirInsertPlan::GrowBlock { new_blk, .. } = insert_plan {
            self.stage_grown_dir_block(new_blk, new_ino, name, EXT4_FT_DIR);
        }
        self.sync()?;

        // Phase 2: write the child inode, mark allocations, publish the parent directory entry,
        // and update counters.
        let dir_inode = InodeDisk {
            mode: EXT4_MODE_DIR,
            uid: 0,
            size: BLOCK_SIZE as u32,
            atime: self.clock,
            ctime: self.clock,
            mtime: self.clock,
            dtime: 0,
            gid: 0,
            links_count: 2,
            blocks_512: (BLOCK_SIZE / 512) as u32,
            flags: EXT4_EXTENTS_FL,
            extents: data_extents.clone(),
            raw: [0u8; EXT4_INODE_SIZE],
        };
        self.write_inode(new_ino, &dir_inode)?;
        self.set_bitmap_bit(INODE_BITMAP_BLOCK, new_ino - 1, true);
        self.set_extents_bitmap(&data_extents, true);
        self.commit_dir_insert(
            parent_ino,
            name,
            DirLink {
                child_ino: new_ino,
                file_type: EXT4_FT_DIR,
                links_delta: 1,
            },
            &insert_plan,
        )?;
        self.sync_counters(1);
        self.sync()?;
        Ok(new_ino)
    }

    /// Create a directory and all missing intermediate directories (`mkdir -p`).
    pub fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError> {
        self.ensure_validated_for_write()?;
        let comps = split_path(path)?;
        let mut cur = EXT4_ROOT_INO;
        let mut built = String::new();
        for c in comps {
            built.push('/');
            built.push_str(c);
            match self.lookup_in_dir(cur, c)? {
                Some(e) if e.kind == EntryKind::Directory => cur = e.ino,
                Some(_) => {
                    return Err(FfsdError::Io(format!(
                        "`{built}` already exists as a regular file"
                    )));
                }
                None => cur = self.mkdir(&built)?,
            }
        }
        Ok(cur)
    }

    /// Create or replace a regular file's bytes with ordered flushes so mid-sync cuts preserve
    /// complete old or new contents (data blocks flushed before inode, bitmaps, and directory link
    /// on create, with `read_inode` refusing inactive/deleted slots; copy-on-write data flushed
    /// before inode switch and old-block scrub on overwrite; refuses with no-space before writing
    /// when disjoint replacement blocks do not fit).
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
        self.ensure_validated_for_write()?;
        if data.len() > (self.block_count as usize) * BLOCK_SIZE {
            return Err(FfsdError::Io("file exceeds ext4 volume size".into()));
        }
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        let blocks_needed = data.len().div_ceil(BLOCK_SIZE);

        if let Some(existing) = self.lookup_in_dir(parent_ino, name)? {
            if existing.kind != EntryKind::File {
                return Err(FfsdError::Io(format!("`{path}` is a directory")));
            }
            if existing.ino < EXT4_GOOD_OLD_FIRST_INO {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "refusing to overwrite reserved inode {} at `{path}`",
                    existing.ino
                )));
            }
            let mut inode = self.read_inode(existing.ino)?;
            if !inode.is_reg() {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "`{path}` inode {} is not a regular file",
                    existing.ino
                )));
            }
            let old_extents = inode.extents.clone();
            let new_extents = self.find_free_blocks(blocks_needed, &BTreeSet::new())?;

            // Phase 1: write replacement data to disjoint free blocks before switching inode.
            if !new_extents.is_empty() {
                self.write_data_into_extents(&new_extents, data);
                self.sync()?;
            }

            // Phase 2: switch inode to durable replacement extents and update bitmaps/counters
            // while leaving old data blocks unzeroed until the switch is durable.
            self.set_extents_bitmap(&old_extents, false);
            self.set_extents_bitmap(&new_extents, true);
            inode.size = data.len() as u32;
            inode.blocks_512 = (blocks_needed * (BLOCK_SIZE / 512)) as u32;
            inode.mtime = self.clock;
            inode.ctime = self.clock;
            inode.extents = new_extents;
            self.write_inode(existing.ino, &inode)?;
            self.sync_counters(0);
            self.sync()?;

            // Phase 3: scrub now-unreferenced old blocks after the inode switch is durable.
            if !old_extents.is_empty() {
                self.zero_extents_blocks(&old_extents);
                self.sync()?;
            }
            Ok(existing.ino)
        } else {
            let new_ino = self.find_free_inode()?;
            let new_extents = self.find_free_blocks(blocks_needed, &BTreeSet::new())?;
            let mut exclude = BTreeSet::new();
            for ext in &new_extents {
                for off in 0..u32::from(ext.len) {
                    exclude.insert(ext.phys_start + off);
                }
            }
            let insert_plan = self.plan_dir_insert(parent_ino, name, &exclude)?;

            // Phase 1: durably write unreferenced file data and any grown parent directory block
            // before writing the new inode or updating bitmaps/links so the Phase-1 boundary never
            // leaves an unattached active inode in the inode table.
            self.write_data_into_extents(&new_extents, data);
            if let DirInsertPlan::GrowBlock { new_blk, .. } = insert_plan {
                self.stage_grown_dir_block(new_blk, new_ino, name, EXT4_FT_REG_FILE);
            }
            if !self.dirty_blocks.is_empty() {
                self.sync()?;
            }

            // Phase 2: write the new inode, mark allocations, publish the parent directory entry,
            // and update counters.
            let inode = InodeDisk {
                mode: EXT4_MODE_FILE,
                uid: 0,
                size: data.len() as u32,
                atime: self.clock,
                ctime: self.clock,
                mtime: self.clock,
                dtime: 0,
                gid: 0,
                links_count: 1,
                blocks_512: (blocks_needed * (BLOCK_SIZE / 512)) as u32,
                flags: EXT4_EXTENTS_FL,
                extents: new_extents.clone(),
                raw: [0u8; EXT4_INODE_SIZE],
            };
            self.write_inode(new_ino, &inode)?;
            self.set_bitmap_bit(INODE_BITMAP_BLOCK, new_ino - 1, true);
            self.set_extents_bitmap(&new_extents, true);
            self.commit_dir_insert(
                parent_ino,
                name,
                DirLink {
                    child_ino: new_ino,
                    file_type: EXT4_FT_REG_FILE,
                    links_delta: 0,
                },
                &insert_plan,
            )?;
            self.sync_counters(0);
            self.sync()?;
            Ok(new_ino)
        }
    }

    /// Append bytes to an existing file (or create it if missing).
    /// Fails closed on corrupt/unreadable existing files instead of silently overwriting them.
    pub fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, FfsdError> {
        self.ensure_validated_for_write()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        let mut buf = if self.lookup_in_dir(parent_ino, name)?.is_some() {
            self.read_file(path)?
        } else {
            Vec::new()
        };
        buf.extend_from_slice(suffix);
        self.write_file(path, &buf)
    }

    fn write_data_into_extents(&mut self, extents: &[Extent], data: &[u8]) {
        let mut offset = 0usize;
        for ext in extents {
            for b_off in 0..u32::from(ext.len) {
                let blk_num = ext.phys_start + b_off;
                let blk = &mut self.blocks[blk_num as usize];
                blk.fill(0);
                let rem = data.len().saturating_sub(offset);
                let take = rem.min(BLOCK_SIZE);
                if take > 0 {
                    blk[..take].copy_from_slice(&data[offset..offset + take]);
                    offset += take;
                }
                self.dirty_blocks.insert(blk_num);
            }
        }
    }

    /// Read a regular file's exact bytes from its ext4 extent tree.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError> {
        self.running()?;
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        if !inode.is_reg() {
            return Err(FfsdError::Io(format!("`{path}` is not a regular file")));
        }
        let max_bytes = (self.block_count as usize) * BLOCK_SIZE;
        let total = inode.size as usize;
        if total > max_bytes {
            return Err(FfsdError::CorruptSuperblock(format!(
                "inode {ino} size {total} exceeds volume capacity {max_bytes}"
            )));
        }
        let mut out = vec![0u8; total];
        for ext in &inode.extents {
            for off in 0..u32::from(ext.len) {
                let Some(byte_start) = usize::try_from(ext.logical_block + off)
                    .ok()
                    .and_then(|b| b.checked_mul(BLOCK_SIZE))
                else {
                    continue;
                };
                if byte_start >= total {
                    break;
                }
                let take = (total - byte_start).min(BLOCK_SIZE);
                let phys_blk = (ext.phys_start + off) as usize;
                out[byte_start..byte_start + take].copy_from_slice(&self.blocks[phys_blk][..take]);
            }
        }
        Ok(out)
    }

    /// List entries of a directory (excluding `.` and `..`, sorted by name).
    pub fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError> {
        self.running()?;
        let ino = self.resolve_path(path)?;
        let mut entries: Vec<Ext4DirEntry> = self
            .read_dir_entries_from_inode(ino)?
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Return inode metadata (`stat`) for a file or directory.
    pub fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError> {
        self.running()?;
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        let kind = if inode.is_dir() {
            EntryKind::Directory
        } else if inode.is_reg() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        Ok(Ext4Stat {
            ino,
            kind,
            mode: inode.mode,
            size: u64::from(inode.size),
            links: inode.links_count,
            blocks_512: inode.blocks_512,
            extent_count: inode.extents.len() as u16,
        })
    }

    /// Remove a regular file, flushing directory-entry detachment before reclaiming the inode
    /// and data blocks so no mid-sync cut exposes a dangling name or zeroed payload.
    pub fn unlink(&mut self, path: &str) -> Result<(), FfsdError> {
        self.ensure_validated_for_write()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        let Some(entry) = self.lookup_in_dir(parent_ino, name)? else {
            return Err(FfsdError::NotFound(format!("no such file: {path}")));
        };
        if entry.kind == EntryKind::Directory {
            return Err(FfsdError::Io(format!("`{path}` is a directory; use rmdir")));
        }
        if entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(FfsdError::CorruptSuperblock(format!(
                "refusing to unlink reserved inode {} at `{path}`",
                entry.ino
            )));
        }
        let inode = self.read_inode(entry.ino)?;
        if !inode.is_reg() {
            return Err(FfsdError::CorruptSuperblock(format!(
                "`{path}` inode {} is not a regular file",
                entry.ino
            )));
        }
        // Phase 1: durably remove the directory entry while inode and data remain intact.
        let _ = self.remove_dir_entry(parent_ino, name)?;
        self.sync()?;

        // Phase 2: reclaim now-unreferenced inode/extents and update counters.
        self.reclaim_replaced_inode(entry.ino, inode)?;
        self.sync_counters(0);
        self.sync()?;
        Ok(())
    }

    /// Remove an empty directory, flushing parent-entry detachment before reclaiming its inode
    /// and directory blocks.
    pub fn rmdir(&mut self, path: &str) -> Result<(), FfsdError> {
        self.ensure_validated_for_write()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        let Some(entry) = self.lookup_in_dir(parent_ino, name)? else {
            return Err(FfsdError::NotFound(format!("no such directory: {path}")));
        };
        if entry.kind != EntryKind::Directory {
            return Err(FfsdError::Io(format!("`{path}` is not a directory")));
        }
        if entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(FfsdError::CorruptSuperblock(format!(
                "refusing to rmdir reserved inode {} at `{path}`",
                entry.ino
            )));
        }
        let inode = self.read_inode(entry.ino)?;
        if !inode.is_dir() {
            return Err(FfsdError::CorruptSuperblock(format!(
                "`{path}` inode {} is not a directory",
                entry.ino
            )));
        }
        let children = self.read_dir_entries_from_inode(entry.ino)?;
        if children.iter().any(|e| e.name != "." && e.name != "..") {
            return Err(FfsdError::Io(format!("directory not empty: {path}")));
        }
        // Phase 1: durably detach the directory from its parent first.
        let _ = self.remove_dir_entry(parent_ino, name)?;
        self.sync()?;

        // Phase 2: reclaim directory blocks/inode and update parent link count & counters.
        self.free_extents(&inode.extents);
        self.free_inode(entry.ino)?;
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_sub(1);
        self.write_inode(parent_ino, &parent)?;
        self.sync_counters(-1);
        self.sync()?;
        Ok(())
    }

    /// Rename/move a file or directory with ordered flushes so every mid-sync cut keeps at least
    /// one of the old or new names readable with complete contents (link/retarget `dst` durably
    /// before removing `src`, and reclaim any replaced destination only after `dst` points away).
    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), FfsdError> {
        self.running()?;
        let (src_parent, src_name) = self.resolve_parent(src)?;
        let (dst_parent, dst_name) = self.resolve_parent(dst)?;
        validate_name(dst_name)?;
        let Some(src_entry) = self.lookup_in_dir(src_parent, src_name)? else {
            return Err(FfsdError::NotFound(format!("source not found: {src}")));
        };
        if src_entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(FfsdError::CorruptSuperblock(format!(
                "refusing to rename reserved inode {} at `{src}`",
                src_entry.ino
            )));
        }
        let mut src_inode = self.read_inode(src_entry.ino)?;
        if (src_entry.kind == EntryKind::Directory && !src_inode.is_dir())
            || (src_entry.kind == EntryKind::File && !src_inode.is_reg())
        {
            return Err(FfsdError::CorruptSuperblock(format!(
                "source `{src}` inode {} mode mismatches directory entry type",
                src_entry.ino
            )));
        }
        if src_parent == dst_parent && src_name == dst_name {
            return Ok(());
        }
        // Prevent moving a directory inside its own subtree (cycle-safe on corrupt `..`).
        if src_entry.kind == EntryKind::Directory {
            let mut walk = dst_parent;
            let mut seen = BTreeSet::new();
            loop {
                if walk == src_entry.ino {
                    return Err(FfsdError::Io(
                        "cannot move directory into its own descendant".into(),
                    ));
                }
                if !seen.insert(walk) {
                    return Err(FfsdError::CorruptSuperblock(
                        "directory `..` cycle detected during rename".into(),
                    ));
                }
                if walk == EXT4_ROOT_INO {
                    break;
                }
                let parent_entry = self
                    .lookup_in_dir(walk, "..")?
                    .ok_or_else(|| FfsdError::CorruptSuperblock("missing `..` entry".into()))?;
                walk = parent_entry.ino;
            }
        }
        let file_type = match src_entry.kind {
            EntryKind::Directory => EXT4_FT_DIR,
            EntryKind::File => EXT4_FT_REG_FILE,
            EntryKind::Other => {
                return Err(FfsdError::Io(format!("`{src}` is a special file")));
            }
        };
        let dotdot_loc = if src_entry.kind == EntryKind::Directory && src_parent != dst_parent {
            Some(
                self.find_dir_entry_offset(src_entry.ino, "..")?
                    .ok_or_else(|| {
                        FfsdError::CorruptSuperblock("missing `..` entry in moved directory".into())
                    })?,
            )
        } else {
            None
        };
        let (src_blk, _) = self
            .find_dir_entry_offset(src_parent, src_name)?
            .ok_or_else(|| FfsdError::CorruptSuperblock("missing source directory entry".into()))?;
        let orig_src_links = src_inode.links_count;

        if let Some(existing_dst) = self.lookup_in_dir(dst_parent, dst_name)? {
            if existing_dst.ino == src_entry.ino {
                // POSIX rename(2): if old and new refer to the same inode, do nothing.
                return Ok(());
            }
            self.ensure_validated_for_write()?;
            if existing_dst.kind == EntryKind::Directory {
                return Err(FfsdError::Io(format!(
                    "cannot overwrite existing directory `{dst}`"
                )));
            }
            if src_entry.kind == EntryKind::Directory {
                return Err(FfsdError::Io(format!(
                    "cannot replace regular file `{dst}` with directory"
                )));
            }
            if existing_dst.ino < EXT4_GOOD_OLD_FIRST_INO {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "refusing to overwrite reserved inode {} at `{dst}`",
                    existing_dst.ino
                )));
            }
            let old_inode = self.read_inode(existing_dst.ino)?;
            if !old_inode.is_reg() {
                return Err(FfsdError::CorruptSuperblock(format!(
                    "destination `{dst}` inode {} is not a regular file",
                    existing_dst.ino
                )));
            }
            let (dst_blk, dst_off) = self
                .find_dir_entry_offset(dst_parent, dst_name)?
                .ok_or_else(|| {
                    FfsdError::CorruptSuperblock("missing destination directory entry".into())
                })?;

            if src_blk == dst_blk {
                // Same 4 KiB directory block: retarget `dst` and drop `src` together in one
                // single-block flush before reclaiming the replaced destination inode/extents.
                put_u32(&mut self.blocks[dst_blk as usize], dst_off, src_entry.ino);
                self.dirty_blocks.insert(dst_blk);
                let _ = self.remove_dir_entry(src_parent, src_name)?;
                self.sync()?;

                self.reclaim_replaced_inode(existing_dst.ino, old_inode)?;
                self.sync_counters(0);
                self.sync()?;
            } else {
                // Distinct directory blocks: bump source link count, retarget `dst` durably,
                // then remove `src`, then drop the extra link count and reclaim `old_inode`.
                src_inode.links_count = orig_src_links.saturating_add(1);
                src_inode.ctime = self.clock;
                self.write_inode(src_entry.ino, &src_inode)?;
                self.sync()?;

                put_u32(&mut self.blocks[dst_blk as usize], dst_off, src_entry.ino);
                self.dirty_blocks.insert(dst_blk);
                self.sync()?;

                let _ = self.remove_dir_entry(src_parent, src_name)?;
                self.sync()?;

                src_inode.links_count = orig_src_links;
                src_inode.ctime = self.clock;
                self.write_inode(src_entry.ino, &src_inode)?;
                self.reclaim_replaced_inode(existing_dst.ino, old_inode)?;
                self.sync_counters(0);
                self.sync()?;
            }
            return Ok(());
        }

        // Pre-plan destination insertion before mutating any block so ENOSPC or extent-limit
        // failure on growing `dst_parent` leaves the volume completely untouched.
        self.ensure_validated_for_write()?;
        let insert_plan = self.plan_dir_insert(dst_parent, dst_name, &BTreeSet::new())?;
        let same_block_rename = src_parent == dst_parent
            && matches!(insert_plan, DirInsertPlan::ExistingBlock(dst_blk) if dst_blk == src_blk);

        if same_block_rename {
            // Single-block rename within the same directory: insert `dst` and remove `src` inside
            // the same 4 KiB block; counters only bump `s_wtime`.
            self.commit_dir_insert(
                dst_parent,
                dst_name,
                DirLink {
                    child_ino: src_entry.ino,
                    file_type,
                    links_delta: 0,
                },
                &insert_plan,
            )?;
            let _ = self.remove_dir_entry(src_parent, src_name)?;
            self.sync_counters(0);
            self.sync()?;
            return Ok(());
        }

        // Distinct directory blocks (cross-directory or multi-block same-directory):
        // Phase 1: stage any grown destination directory block and (for regular files) bump
        // `links_count` before adding the second directory entry.
        if let DirInsertPlan::GrowBlock { new_blk, .. } = insert_plan {
            self.stage_grown_dir_block(new_blk, src_entry.ino, dst_name, file_type);
        }
        if src_entry.kind == EntryKind::File {
            src_inode.links_count = orig_src_links.saturating_add(1);
            src_inode.ctime = self.clock;
            self.write_inode(src_entry.ino, &src_inode)?;
        }
        if !self.dirty_blocks.is_empty() {
            self.sync()?;
        }

        // Phase 2: durably publish the destination entry before removing the source entry.
        self.commit_dir_insert(
            dst_parent,
            dst_name,
            DirLink {
                child_ino: src_entry.ino,
                file_type,
                links_delta: 0,
            },
            &insert_plan,
        )?;
        self.sync()?;

        // Phase 3: durably remove the source entry now that destination is present on disk.
        let _ = self.remove_dir_entry(src_parent, src_name)?;
        self.sync()?;

        // Phase 4: restore link count, update moved directory `..` / parent link counts, and
        // flush final superblock/BGDT counters.
        if src_entry.kind == EntryKind::File {
            src_inode.links_count = orig_src_links;
            src_inode.ctime = self.clock;
            self.write_inode(src_entry.ino, &src_inode)?;
        }
        if let Some((dotdot_blk, dotdot_off)) = dotdot_loc {
            put_u32(
                &mut self.blocks[dotdot_blk as usize],
                dotdot_off,
                dst_parent,
            );
            self.dirty_blocks.insert(dotdot_blk);
            let mut old_p = self.read_inode(src_parent)?;
            old_p.links_count = old_p.links_count.saturating_sub(1);
            self.write_inode(src_parent, &old_p)?;
            let mut new_p = self.read_inode(dst_parent)?;
            new_p.links_count = new_p.links_count.saturating_add(1);
            self.write_inode(dst_parent, &new_p)?;
        }
        self.sync_counters(0);
        self.sync()?;
        Ok(())
    }

    /// Independent structural ext4 `fsck` oracle validating superblock, BGDT, block/inode
    /// bitmaps, zero double-allocated blocks, extent bounds, directory `.`/`..` links, and
    /// exact link/free counters!
    pub fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError> {
        self.running()?;
        let sb = &self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        if get_u16(sb, 0x38) != EXT4_MAGIC {
            return Err(FfsdError::CorruptSuperblock("bad magic".into()));
        }
        let sb_state = get_u16(sb, 0x3A);
        if sb_state != EXT4_VALID_FS {
            return Err(FfsdError::OracleViolation(format!(
                "superblock s_state=0x{sb_state:04x} is not cleanly unmounted (expected EXT4_VALID_FS=1)"
            )));
        }
        let sb_inodes = get_u32(sb, 0x00);
        let sb_blocks = get_u32(sb, 0x04);
        let sb_free_blocks = get_u32(sb, 0x0C);
        let sb_free_inodes = get_u32(sb, 0x10);
        let bg = &self.blocks[BGDT_BLOCK as usize];
        let bg_free_blocks = u32::from(get_u16(bg, 0x0C));
        let bg_free_inodes = u32::from(get_u16(bg, 0x0E));
        let bg_used_dirs = get_u16(bg, 0x10);

        if sb_blocks != self.block_count || sb_inodes != self.inode_count {
            return Err(FfsdError::OracleViolation(
                "superblock block/inode count mismatch".into(),
            ));
        }
        if sb_free_blocks != bg_free_blocks || sb_free_inodes != bg_free_inodes {
            return Err(FfsdError::OracleViolation(
                "superblock and BGDT free counters disagree".into(),
            ));
        }

        // Walk reachable tree from root `/` (inode 2).
        let mut claimed_blocks: BTreeSet<u32> = (0..FIRST_DATA_BLOCK_NUM).collect();
        let has_journal = (get_u32(sb, 0x5C) & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0;
        let journal_inum = get_u32(sb, 0xE0);
        if journal_inum != 0 && !has_journal {
            return Err(FfsdError::OracleViolation(format!(
                "superblock sets s_journal_inum={journal_inum} without EXT4_FEATURE_COMPAT_HAS_JOURNAL"
            )));
        }
        if has_journal {
            if journal_inum != EXT4_JOURNAL_INO {
                return Err(FfsdError::OracleViolation(format!(
                    "unsupported s_journal_inum={journal_inum}"
                )));
            }
            let jinode = self.read_inode(EXT4_JOURNAL_INO)?;
            if !jinode.is_reg() {
                return Err(FfsdError::OracleViolation(
                    "journal inode is not a regular file".into(),
                ));
            }
            if jinode.dtime != 0 {
                return Err(FfsdError::OracleViolation(
                    "journal inode has non-zero i_dtime".into(),
                ));
            }
            if jinode.links_count != 1 {
                return Err(FfsdError::OracleViolation(format!(
                    "journal inode links_count {} != 1",
                    jinode.links_count
                )));
            }
            let jpblocks = jinode.phys_blocks();
            if jpblocks.is_empty() {
                return Err(FfsdError::OracleViolation(
                    "journal inode has zero allocated blocks".into(),
                ));
            }
            let mut expected_logical = 0u32;
            for ext in &jinode.extents {
                if ext.logical_block != expected_logical || ext.len == 0 {
                    return Err(FfsdError::OracleViolation(format!(
                        "journal inode has non-contiguous extent at logical {} (expected {})",
                        ext.logical_block, expected_logical
                    )));
                }
                expected_logical = expected_logical
                    .checked_add(u32::from(ext.len))
                    .ok_or_else(|| {
                        FfsdError::OracleViolation("journal inode extent logical overflow".into())
                    })?;
            }
            let expected_jbytes = u32::try_from(jpblocks.len() * BLOCK_SIZE).unwrap_or(u32::MAX);
            if jinode.size != expected_jbytes {
                return Err(FfsdError::OracleViolation(format!(
                    "journal inode size {} != expected {}",
                    jinode.size, expected_jbytes
                )));
            }
            let expected_jblocks_512 =
                u32::try_from(jpblocks.len() * (BLOCK_SIZE / 512)).unwrap_or(u32::MAX);
            if jinode.blocks_512 != expected_jblocks_512 {
                return Err(FfsdError::OracleViolation(format!(
                    "journal inode i_blocks_lo {} != expected {}",
                    jinode.blocks_512, expected_jblocks_512
                )));
            }
            for &blk in &jpblocks {
                if blk <= FIRST_DATA_BLOCK_NUM || blk >= self.block_count {
                    return Err(FfsdError::OracleViolation(format!(
                        "journal inode references out-of-range block {blk}"
                    )));
                }
                if !claimed_blocks.insert(blk) {
                    return Err(FfsdError::OracleViolation(format!(
                        "double-allocated journal block {blk}"
                    )));
                }
            }
            let jsb = &self.blocks[jpblocks[0] as usize];
            let j_magic = u32::from_be_bytes([jsb[0x00], jsb[0x01], jsb[0x02], jsb[0x03]]);
            let j_blocktype = u32::from_be_bytes([jsb[0x04], jsb[0x05], jsb[0x06], jsb[0x07]]);
            let j_blocksize = u32::from_be_bytes([jsb[0x0C], jsb[0x0D], jsb[0x0E], jsb[0x0F]]);
            let j_maxlen = u32::from_be_bytes([jsb[0x10], jsb[0x11], jsb[0x12], jsb[0x13]]);
            if j_magic != 0xC03B_3998
                || !matches!(j_blocktype, 3 | 4)
                || j_blocksize != BLOCK_SIZE as u32
                || j_maxlen != jpblocks.len() as u32
            {
                return Err(FfsdError::OracleViolation(format!(
                    "invalid JBD2 superblock header (magic=0x{j_magic:08x}, type={j_blocktype}, bsize={j_blocksize}, maxlen={j_maxlen}, blocks={})",
                    jpblocks.len()
                )));
            }
        }
        let mut claimed_inodes: BTreeSet<u32> = (1..EXT4_GOOD_OLD_FIRST_INO).collect();
        let mut expected_links: BTreeMap<u32, u32> = BTreeMap::new();
        let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
        let mut reachable_files = 0usize;
        let mut reachable_dirs = 0usize;

        let mut stack: Vec<(u32, u32)> = vec![(EXT4_ROOT_INO, EXT4_ROOT_INO)];
        while let Some((dir_ino, expected_parent)) = stack.pop() {
            if !visited_dirs.insert(dir_ino) {
                return Err(FfsdError::OracleViolation(format!(
                    "directory cycle detected at inode {dir_ino}"
                )));
            }
            reachable_dirs += 1;
            claimed_inodes.insert(dir_ino);
            let inode = self.read_inode(dir_ino)?;
            if !inode.is_dir() {
                return Err(FfsdError::OracleViolation(format!(
                    "expected directory inode {dir_ino}"
                )));
            }
            if inode.dtime != 0 {
                return Err(FfsdError::OracleViolation(format!(
                    "live directory inode {dir_ino} has non-zero i_dtime {}",
                    inode.dtime
                )));
            }
            let dir_pblocks = inode.phys_blocks();
            let mut expected_dir_logical = 0u32;
            for ext in &inode.extents {
                if ext.logical_block != expected_dir_logical {
                    return Err(FfsdError::OracleViolation(format!(
                        "directory inode {dir_ino} has non-contiguous logical extent {} (expected {expected_dir_logical})",
                        ext.logical_block
                    )));
                }
                expected_dir_logical = expected_dir_logical
                    .checked_add(u32::from(ext.len))
                    .ok_or_else(|| {
                        FfsdError::OracleViolation(format!(
                            "directory inode {dir_ino} logical extent overflow"
                        ))
                    })?;
            }
            if u32::try_from(dir_pblocks.len() * (BLOCK_SIZE / 512)).unwrap_or(u32::MAX)
                != inode.blocks_512
            {
                return Err(FfsdError::OracleViolation(format!(
                    "directory inode {dir_ino} i_blocks_lo mismatch"
                )));
            }
            if (inode.size as usize) != dir_pblocks.len() * BLOCK_SIZE {
                return Err(FfsdError::OracleViolation(format!(
                    "directory inode {dir_ino} size mismatch"
                )));
            }
            for blk in dir_pblocks {
                if blk < FIRST_DATA_BLOCK_NUM || blk >= self.block_count {
                    return Err(FfsdError::OracleViolation(format!(
                        "directory inode {dir_ino} references out-of-range block {blk}"
                    )));
                }
                if !claimed_blocks.insert(blk) {
                    return Err(FfsdError::OracleViolation(format!(
                        "double-allocated block {blk}"
                    )));
                }
            }
            let entries = self.read_dir_entries_from_inode(dir_ino)?;
            let mut saw_dot = false;
            let mut saw_dotdot = false;
            let mut seen_names: BTreeSet<String> = BTreeSet::new();
            for e in entries {
                if !seen_names.insert(e.name.clone()) {
                    return Err(FfsdError::OracleViolation(format!(
                        "duplicate directory entry `{}` in inode {dir_ino}",
                        e.name
                    )));
                }
                if e.name == "." {
                    if e.ino != dir_ino || e.kind != EntryKind::Directory {
                        return Err(FfsdError::OracleViolation("bad `.` target".into()));
                    }
                    saw_dot = true;
                    let cnt = expected_links.entry(dir_ino).or_insert(0);
                    *cnt = cnt.checked_add(1).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("inode {dir_ino} link count overflow"))
                    })?;
                } else if e.name == ".." {
                    if e.ino != expected_parent || e.kind != EntryKind::Directory {
                        return Err(FfsdError::OracleViolation("bad `..` target".into()));
                    }
                    saw_dotdot = true;
                    let cnt = expected_links.entry(expected_parent).or_insert(0);
                    *cnt = cnt.checked_add(1).ok_or_else(|| {
                        FfsdError::OracleViolation(format!(
                            "inode {expected_parent} link count overflow"
                        ))
                    })?;
                } else {
                    let cnt = expected_links.entry(e.ino).or_insert(0);
                    *cnt = cnt.checked_add(1).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("inode {} link count overflow", e.ino))
                    })?;
                    match e.kind {
                        EntryKind::Directory => {
                            if e.ino < EXT4_GOOD_OLD_FIRST_INO {
                                return Err(FfsdError::OracleViolation(format!(
                                    "directory entry `{}` points to reserved inode {}",
                                    e.name, e.ino
                                )));
                            }
                            if !claimed_inodes.insert(e.ino) {
                                return Err(FfsdError::OracleViolation(format!(
                                    "duplicate directory inode reference {}",
                                    e.ino
                                )));
                            }
                            stack.push((e.ino, dir_ino));
                        }
                        EntryKind::Other => {
                            return Err(FfsdError::OracleViolation(format!(
                                "directory entry `{}` is a special file",
                                e.name
                            )));
                        }
                        EntryKind::File => {
                            if e.ino < EXT4_GOOD_OLD_FIRST_INO {
                                return Err(FfsdError::OracleViolation(format!(
                                    "file entry `{}` points to reserved inode {}",
                                    e.name, e.ino
                                )));
                            }
                            let finode = self.read_inode(e.ino)?;
                            if !finode.is_reg() {
                                return Err(FfsdError::OracleViolation(format!(
                                    "file entry points to non-regular inode {}",
                                    e.ino
                                )));
                            }
                            if finode.dtime != 0 {
                                return Err(FfsdError::OracleViolation(format!(
                                    "live file inode {} has non-zero i_dtime {}",
                                    e.ino, finode.dtime
                                )));
                            }
                            if claimed_inodes.insert(e.ino) {
                                reachable_files += 1;
                                let max_file_bytes =
                                    u64::from(self.block_count) * (BLOCK_SIZE as u64);
                                if u64::from(finode.size) > max_file_bytes {
                                    return Err(FfsdError::OracleViolation(format!(
                                        "file inode {} size {} exceeds volume capacity {}",
                                        e.ino, finode.size, max_file_bytes
                                    )));
                                }
                                let max_logical = finode.size.div_ceil(BLOCK_SIZE as u32);
                                for ext in &finode.extents {
                                    let end_logical =
                                        ext.logical_block.checked_add(u32::from(ext.len));
                                    if end_logical.is_none_or(|end| end > max_logical) {
                                        return Err(FfsdError::OracleViolation(format!(
                                            "file inode {} initialized extent [{}, +{}) exceeds EOF ({} bytes)",
                                            e.ino, ext.logical_block, ext.len, finode.size
                                        )));
                                    }
                                }
                                let pblocks = finode.phys_blocks();
                                if u32::try_from(pblocks.len() * (BLOCK_SIZE / 512))
                                    .unwrap_or(u32::MAX)
                                    != finode.blocks_512
                                {
                                    return Err(FfsdError::OracleViolation(format!(
                                        "inode {} i_blocks_lo mismatch",
                                        e.ino
                                    )));
                                }
                                for blk in pblocks {
                                    if blk <= FIRST_DATA_BLOCK_NUM || blk >= self.block_count {
                                        return Err(FfsdError::OracleViolation(format!(
                                            "file inode {} references out-of-range block {blk}",
                                            e.ino
                                        )));
                                    }
                                    if !claimed_blocks.insert(blk) {
                                        return Err(FfsdError::OracleViolation(format!(
                                            "double-allocated data block {blk}"
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !saw_dot || !saw_dotdot {
                return Err(FfsdError::OracleViolation(format!(
                    "directory inode {dir_ino} missing `.` or `..`"
                )));
            }
        }

        // Verify exact block bitmap match (zero leaked blocks, zero unallocated claimed blocks)
        // and that padding bits beyond `block_count` remain set per ext4 convention.
        for b in 0..self.block_count {
            let bit = self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b);
            let claimed = claimed_blocks.contains(&b);
            if bit != claimed {
                return Err(FfsdError::OracleViolation(format!(
                    "block bitmap mismatch at block {b}: bitmap={bit} reachable={claimed}"
                )));
            }
        }
        for b in self.block_count..EXT4_BLOCKS_PER_GROUP {
            if !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b) {
                return Err(FfsdError::OracleViolation(format!(
                    "block bitmap padding bit {b} is clear"
                )));
            }
        }
        // Verify exact inode bitmap match, padding bits, unallocated inode table cleanliness,
        // and link counts!
        for ino in 1..=self.inode_count {
            let bit = self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1);
            let claimed = claimed_inodes.contains(&ino);
            if bit != claimed {
                return Err(FfsdError::OracleViolation(format!(
                    "inode bitmap mismatch at inode {ino}: bitmap={bit} reachable={claimed}"
                )));
            }
            if !bit && ino >= EXT4_GOOD_OLD_FIRST_INO {
                let (blk, off) = self.inode_location(ino)?;
                let raw_ino = &self.blocks[blk as usize][off..off + EXT4_INODE_SIZE];
                let raw_mode = get_u16(raw_ino, 0x00);
                let raw_dtime = get_u32(raw_ino, 0x14);
                if raw_mode != 0 && raw_dtime == 0 {
                    return Err(FfsdError::OracleViolation(format!(
                        "unallocated inode {ino} is active in inode table (mode=0x{raw_mode:04x}, dtime=0)"
                    )));
                }
            }
        }
        for bit in self.inode_count..EXT4_BLOCKS_PER_GROUP {
            if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, bit) {
                return Err(FfsdError::OracleViolation(format!(
                    "inode bitmap padding bit {bit} is clear"
                )));
            }
        }
        for (&ino, &exp_links) in &expected_links {
            let inode = self.read_inode(ino)?;
            if u32::from(inode.links_count) != exp_links {
                return Err(FfsdError::OracleViolation(format!(
                    "inode {ino} link count mismatch: on-disk={} expected={exp_links}",
                    inode.links_count
                )));
            }
        }
        if usize::from(bg_used_dirs) != reachable_dirs {
            return Err(FfsdError::OracleViolation(format!(
                "bg_used_dirs_count_lo mismatch: on-disk={bg_used_dirs} expected={reachable_dirs}"
            )));
        }
        let actual_free_blocks = self.count_free_blocks();
        let actual_free_inodes = self.count_free_inodes();
        if sb_free_blocks != actual_free_blocks || sb_free_inodes != actual_free_inodes {
            return Err(FfsdError::OracleViolation(format!(
                "free counter mismatch: sb=({sb_free_blocks},{sb_free_inodes}) actual=({actual_free_blocks},{actual_free_inodes})"
            )));
        }

        let name_end = sb[0x78..0x88].iter().position(|&b| b == 0).unwrap_or(16);
        let volume_name = String::from_utf8_lossy(&sb[0x78..0x78 + name_end]).to_string();

        Ok(Ext4FsckReport {
            volume_name,
            block_count: self.block_count,
            inode_count: self.inode_count,
            free_blocks: actual_free_blocks,
            free_inodes: actual_free_inodes,
            used_dirs: u32::from(bg_used_dirs),
            reachable_files,
            reachable_dirs,
            valid: true,
        })
    }
}

pub(crate) fn split_path(path: &str) -> Result<Vec<&str>, FfsdError> {
    if !path.starts_with('/') {
        return Err(FfsdError::Io(format!(
            "ext4 path must be absolute: `{path}`"
        )));
    }
    let mut out = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            out.pop();
            continue;
        }
        validate_name(seg)?;
        out.push(seg);
    }
    Ok(out)
}

fn validate_name(name: &str) -> Result<(), FfsdError> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains(['/', '\0'])
    {
        return Err(FfsdError::Io(format!("invalid ext4 entry name `{name}`")));
    }
    Ok(())
}

fn aligned_rec_len(name_len: usize) -> usize {
    (8 + name_len + 3) & !3
}

fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
