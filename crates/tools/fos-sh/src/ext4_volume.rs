//! Standalone zero-dependency standard Linux-interoperable ext4 disk-image client for `fos-sh`.
//!
//! Uses the exact same published 4 KiB-block single-group extent-based ext4 on-disk layout as
//! `ffsd::ext4_fs` (`s_log_block_size = 2`, `s_inode_size = 256`,
//! `EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS`,
//! `EXT4_FEATURE_RO_COMPAT_LARGE_FILE`) so images created by `ffsd ext4-format` or `fos-sh`
//! interoperate bit-for-bit with each other and with standard Linux `e2fsck -fn`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const BLOCK_SIZE: usize = 4096;
pub const EXT4_SB_OFFSET: usize = 1024;
/// Byte offset of `s_state` inside the 1024-byte ext4 superblock (`EXT4_SB_OFFSET + 0x3A`)
/// per the published ext4 on-disk layout specification.
pub const EXT4_SB_STATE_OFFSET: usize = 0x3A;
pub const EXT4_MAGIC: u16 = 0xEF53;
/// `s_state` bit `0x0001` ("Unmounted cleanly") per the published ext4 on-disk layout specification.
pub const EXT4_VALID_FS: u16 = 0x0001;
/// `s_state` bit `0x0002` ("Errors detected") per the published ext4 on-disk layout specification.
pub const EXT4_ERROR_FS: u16 = 0x0002;
/// `s_state` bit `0x0004` ("Orphans being recovered") per the published ext4 on-disk layout specification.
pub const EXT4_ORPHAN_FS: u16 = 0x0004;
pub const EXT4_ERRORS_CONTINUE: u16 = 1;
pub const EXT4_OS_LINUX: u32 = 0;
pub const EXT4_DYNAMIC_REV: u32 = 1;
pub const EXT4_GOOD_OLD_FIRST_INO: u32 = 11;
pub const EXT4_ROOT_INO: u32 = 2;
pub const EXT4_GOOD_OLD_INODE_SIZE: usize = 128;
pub const EXT4_INODE_SIZE: usize = 256;
pub const EXT4_INODES_PER_GROUP: u32 = 128;
pub const EXT4_BLOCKS_PER_GROUP: u32 = (BLOCK_SIZE as u32) * 8;
pub const EXT4_EXTRA_ISIZE: u16 = 32;

pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;

pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
pub const EXT4_MAX_INLINE_EXTENTS: usize = 4;
/// Maximum initialized leaf extent length in ext4 (`ee_len > 32768` marks unwritten extents).
pub const EXT4_MAX_INIT_EXTENT_LEN: u16 = 32_768;

pub const EXT4_S_IFIFO: u16 = 0x1000;
pub const EXT4_S_IFCHR: u16 = 0x2000;
pub const EXT4_S_IFDIR: u16 = 0x4000;
pub const EXT4_S_IFBLK: u16 = 0x6000;
pub const EXT4_S_IFREG: u16 = 0x8000;
pub const EXT4_S_IFLNK: u16 = 0xA000;
pub const EXT4_S_IFSOCK: u16 = 0xC000;
pub const EXT4_MODE_FILE: u16 = EXT4_S_IFREG | 0o644;
pub const EXT4_MODE_DIR: u16 = EXT4_S_IFDIR | 0o755;

pub const EXT4_FT_UNKNOWN: u8 = 0;
pub const EXT4_FT_REG_FILE: u8 = 1;
pub const EXT4_FT_DIR: u8 = 2;
pub const EXT4_FT_CHRDEV: u8 = 3;
pub const EXT4_FT_BLKDEV: u8 = 4;
pub const EXT4_FT_FIFO: u8 = 5;
pub const EXT4_FT_SOCK: u8 = 6;
pub const EXT4_FT_SYMLINK: u8 = 7;

pub const BGDT_BLOCK: u32 = 1;
pub const BLOCK_BITMAP_BLOCK: u32 = 2;
pub const INODE_BITMAP_BLOCK: u32 = 3;
pub const INODE_TABLE_START_BLOCK: u32 = 4;
pub const INODE_TABLE_BLOCKS: u32 =
    (EXT4_INODES_PER_GROUP * (EXT4_INODE_SIZE as u32)) / (BLOCK_SIZE as u32);
pub const FIRST_DATA_BLOCK_NUM: u32 = INODE_TABLE_START_BLOCK + INODE_TABLE_BLOCKS;
pub const MIN_VOLUME_BLOCKS: u32 = 32;
pub const MAX_VOLUME_BLOCKS: u32 = EXT4_BLOCKS_PER_GROUP;
pub const DEFAULT_VOLUME_BLOCKS: u32 = 256;

const DETERMINISTIC_EPOCH: u32 = 1_765_900_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    /// Valid ext4 entry kind (`0` or `3`..=`7`: char/block device, FIFO, socket, or symlink)
    /// that can be listed and checked but is refused if read as a regular file or traversed.
    Special(u8),
}

fn mode_to_entry_kind(mode: u16) -> EntryKind {
    match mode & 0xF000 {
        EXT4_S_IFDIR => EntryKind::Directory,
        EXT4_S_IFREG => EntryKind::File,
        EXT4_S_IFCHR => EntryKind::Special(EXT4_FT_CHRDEV),
        EXT4_S_IFBLK => EntryKind::Special(EXT4_FT_BLKDEV),
        EXT4_S_IFIFO => EntryKind::Special(EXT4_FT_FIFO),
        EXT4_S_IFSOCK => EntryKind::Special(EXT4_FT_SOCK),
        EXT4_S_IFLNK => EntryKind::Special(EXT4_FT_SYMLINK),
        _ => EntryKind::Special(EXT4_FT_UNKNOWN),
    }
}

fn file_type_matches_mode(file_type: u8, mode: u16) -> bool {
    let mt = mode & 0xF000;
    match file_type {
        EXT4_FT_UNKNOWN => matches!(
            mt,
            EXT4_S_IFREG
                | EXT4_S_IFDIR
                | EXT4_S_IFCHR
                | EXT4_S_IFBLK
                | EXT4_S_IFIFO
                | EXT4_S_IFSOCK
                | EXT4_S_IFLNK
        ),
        EXT4_FT_REG_FILE => mt == EXT4_S_IFREG,
        EXT4_FT_DIR => mt == EXT4_S_IFDIR,
        EXT4_FT_CHRDEV => mt == EXT4_S_IFCHR,
        EXT4_FT_BLKDEV => mt == EXT4_S_IFBLK,
        EXT4_FT_FIFO => mt == EXT4_S_IFIFO,
        EXT4_FT_SOCK => mt == EXT4_S_IFSOCK,
        EXT4_FT_SYMLINK => mt == EXT4_S_IFLNK,
        _ => false,
    }
}

struct RawDirEntry {
    ino: u32,
    file_type: u8,
    kind: EntryKind,
    name: String,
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
    pub used_dirs: u16,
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
    /// Original on-disk bytes for this inode (128 or 256 bytes, etc.) so `encode` overlays only
    /// the fields this writer models and preserves every unknown byte.
    raw: Vec<u8>,
}

impl InodeDisk {
    fn fresh_raw(inode_size: usize) -> Vec<u8> {
        let mut raw = vec![0u8; inode_size];
        if inode_size >= 0x82 {
            put_u16(&mut raw, 0x80, EXT4_EXTRA_ISIZE);
        }
        raw
    }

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

    fn encode(&self) -> Result<Vec<u8>, String> {
        if self.extents.len() > EXT4_MAX_INLINE_EXTENTS {
            return Err("file exceeds inline ext4 extent capacity (4 contiguous runs)".into());
        }
        if self.raw.len() < EXT4_GOOD_OLD_INODE_SIZE {
            return Err("truncated ext4 inode".into());
        }
        let mut buf = self.raw.clone();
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

        let eb = 0x28;
        put_u16(&mut buf, eb, EXT4_EXTENT_MAGIC);
        put_u16(&mut buf, eb + 2, self.extents.len() as u16);
        let existing_max = usize::from(get_u16(&buf, eb + 4));
        if existing_max == 0 || existing_max < self.extents.len() {
            put_u16(&mut buf, eb + 4, EXT4_MAX_INLINE_EXTENTS as u16);
        }
        put_u16(&mut buf, eb + 6, 0);
        for (idx, ext) in self.extents.iter().enumerate() {
            let off = eb + 12 + idx * 12;
            put_u32(&mut buf, off, ext.logical_block);
            put_u16(&mut buf, off + 4, ext.len);
            put_u16(&mut buf, off + 6, 0);
            put_u32(&mut buf, off + 8, ext.phys_start);
        }

        Ok(buf)
    }

    fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < EXT4_GOOD_OLD_INODE_SIZE {
            return Err("truncated ext4 inode".into());
        }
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
        let file_acl = get_u32(buf, 0x68);
        if file_acl != 0 {
            return Err(format!(
                "unsupported ext4 external extended attribute block (i_file_acl_lo={file_acl})"
            ));
        }

        let mode_type = mode & 0xF000;
        let is_reg = mode_type == EXT4_S_IFREG;
        let is_special = matches!(
            mode_type,
            EXT4_S_IFCHR | EXT4_S_IFBLK | EXT4_S_IFIFO | EXT4_S_IFSOCK | EXT4_S_IFLNK
        );
        let mut extents = Vec::new();
        if (flags & EXT4_EXTENTS_FL) == 0 {
            let inline_special =
                is_special && blocks_512 == 0 && (mode_type != EXT4_S_IFLNK || size < 60);
            if !inline_special {
                return Err(format!(
                    "unsupported non-extent ext4 inode (flags=0x{flags:08x})"
                ));
            }
        } else {
            if is_reg && get_u32(buf, 0x6C) != 0 {
                return Err("unsupported 64-bit ext4 file size (i_size_high != 0)".into());
            }
            let eb = 0x28;
            let magic = get_u16(buf, eb);
            if magic != EXT4_EXTENT_MAGIC {
                return Err(format!("bad ext4 extent magic 0x{magic:04x}"));
            }
            let entries = usize::from(get_u16(buf, eb + 2));
            let max_entries = usize::from(get_u16(buf, eb + 4));
            let depth = get_u16(buf, eb + 6);
            if depth != 0
                || max_entries == 0
                || max_entries > EXT4_MAX_INLINE_EXTENTS
                || entries > EXT4_MAX_INLINE_EXTENTS
                || entries > max_entries
            {
                return Err(format!(
                    "unsupported ext4 extent header depth={depth} entries={entries} max={max_entries}"
                ));
            }
            let mut prev_logical_end = 0u32;
            for idx in 0..entries {
                let off = eb + 12 + idx * 12;
                let logical_block = get_u32(buf, off);
                let len = get_u16(buf, off + 4);
                let start_hi = get_u16(buf, off + 6);
                let phys_start = get_u32(buf, off + 8);
                if start_hi != 0 || len == 0 || len > EXT4_MAX_INIT_EXTENT_LEN {
                    return Err("invalid extent start_hi, zero length, or unwritten extent".into());
                }
                let Some(logical_end) = logical_block.checked_add(u32::from(len)) else {
                    return Err("extent logical block range overflows u32".into());
                };
                if logical_block < prev_logical_end {
                    return Err("ext4 extents are unsorted or overlapping".into());
                }
                if phys_start.checked_add(u32::from(len)).is_none() {
                    return Err("extent physical block range overflows u32".into());
                }
                prev_logical_end = logical_end;
                extents.push(Extent {
                    logical_block,
                    len,
                    phys_start,
                });
            }
            for i in 0..extents.len() {
                let a_start = extents[i].phys_start;
                let a_end = a_start + u32::from(extents[i].len);
                for ext_b in &extents[i + 1..] {
                    let b_start = ext_b.phys_start;
                    let b_end = b_start + u32::from(ext_b.len);
                    if a_start < b_end && b_start < a_end {
                        return Err("ext4 extents overlap physically".into());
                    }
                }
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
            raw: buf.to_vec(),
        })
    }
}

/// Map a typed ext4 image refusal prefix to its plan Appendix D.2 exit code
/// (`IMAGE_BUSY` / `IMAGE_STALE` = 4 conflict, `OUTCOME_UNKNOWN` = 11, `IMAGE_UNCLEAN` = 14
/// integrity).
pub fn ext4_error_exit_code(err: &str) -> Option<i32> {
    match err.split(':').next().unwrap_or_default().trim() {
        "IMAGE_BUSY" | "IMAGE_STALE" => Some(4),
        "OUTCOME_UNKNOWN" => Some(11),
        "IMAGE_UNCLEAN" => Some(14),
        _ => None,
    }
}

/// An image file that is locked until this value is dropped. The lock belongs to the open file, and a child that
/// another thread has just forked shares that file until its `exec`. So closing the file does not end the lock for
/// certain, and it is given back by name.
#[derive(Debug)]
struct LockedImage(File);

impl LockedImage {
    fn exclusive(file: File, path: &Path) -> Result<Self, String> {
        acquire_exclusive_lock(&file, path).map(|()| Self(file))
    }

    fn shared(file: File, path: &Path) -> Result<Self, String> {
        acquire_shared_lock(&file, path).map(|()| Self(file))
    }
}

impl Deref for LockedImage {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl DerefMut for LockedImage {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Drop for LockedImage {
    fn drop(&mut self) {
        // If this fails, closing the file is what is left.
        drop(self.0.unlock());
    }
}

#[cfg(unix)]
fn open_nonblock_flag() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0004 // O_NONBLOCK
    }
    #[cfg(target_os = "linux")]
    {
        0x0800 // O_NONBLOCK
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

fn open_image_file_nonblock(path: &Path, writable: bool) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if writable {
        opts.write(true);
    }
    #[cfg(unix)]
    opts.custom_flags(open_nonblock_flag());
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "ext4 image {} is not a regular file",
            path.display()
        ));
    }
    Ok(file)
}

fn acquire_exclusive_lock(file: &File, path: &Path) -> Result<(), String> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(format!(
            "IMAGE_BUSY: ext4 image {} is already open in another session",
            path.display()
        )),
        Err(TryLockError::Error(e)) => Err(format!("lock ext4 image {}: {e}", path.display())),
    }
}

fn acquire_shared_lock(file: &File, path: &Path) -> Result<(), String> {
    match file.try_lock_shared() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(format!(
            "IMAGE_BUSY: ext4 image {} is currently open for writing in another session",
            path.display()
        )),
        Err(TryLockError::Error(e)) => {
            Err(format!("shared-lock ext4 image {}: {e}", path.display()))
        }
    }
}

fn read_locked_bytes(file: &mut File) -> Result<Vec<u8>, String> {
    let max_bytes = (MAX_VOLUME_BLOCKS as u64) * (BLOCK_SIZE as u64);
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    if file_len > max_bytes {
        return Err(format!(
            "ext4 image exceeds single-group bound ({file_len} > {max_bytes} bytes)"
        ));
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    Read::by_ref(file)
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    Ok(raw)
}

#[cfg(unix)]
fn file_dev_ino(file: &File) -> Option<(u64, u64)> {
    file.metadata().ok().map(|m| (m.dev(), m.ino()))
}

fn check_path_matches_dev_ino(
    path: &Path,
    #[cfg(unix)] dev_ino: Option<(u64, u64)>,
) -> Result<(), String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("ext4 image {}: {e}", path.display()))?;
    #[cfg(unix)]
    if let Some((dev, ino)) = dev_ino
        && (meta.dev(), meta.ino()) != (dev, ino)
    {
        return Err(format!(
            "ext4 image {} was replaced on disk",
            path.display()
        ));
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

fn check_volume_state(vol: &Ext4Volume, path: &Path) -> Result<(), String> {
    let s_state = get_u16(
        &vol.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024],
        EXT4_SB_STATE_OFFSET,
    );
    let needs_check = (s_state & EXT4_VALID_FS) == 0
        || (s_state & EXT4_ERROR_FS) != 0
        || (s_state & EXT4_ORPHAN_FS) != 0;
    if needs_check {
        let findings = vol.fsck_structural_findings();
        if !findings.is_empty() {
            let count = findings.len();
            let noun = if count == 1 { "finding" } else { "findings" };
            return Err(format!(
                "IMAGE_UNCLEAN: ext4 image {} requires consistency check (s_state={s_state:#06x}; {count} {noun}; first: {})",
                path.display(),
                findings[0]
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiskWriteOp {
    ClearValidFlag,
    WriteBlock { block: u32, valid_fs: Option<bool> },
    SetValidFlag,
    SyncAll,
}

#[cfg(test)]
fn block_write_op(blk_idx: u32, bytes: &[u8; BLOCK_SIZE]) -> DiskWriteOp {
    let valid_fs = (blk_idx == 0).then(|| {
        (get_u16(
            &bytes[EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024],
            EXT4_SB_STATE_OFFSET,
        ) & EXT4_VALID_FS)
            != 0
    });
    DiskWriteOp::WriteBlock {
        block: blk_idx,
        valid_fs,
    }
}

#[derive(Debug)]
pub(crate) enum CreateFileError {
    AlreadyExists(String),
    Other(String),
}

#[derive(Debug)]
struct Ext4SessionInner {
    path: PathBuf,
    file: LockedImage,
    dirty_marked: bool,
    write_failed: bool,
    completed_writes: u64,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
    #[cfg(test)]
    fail_after_blocks: Option<usize>,
    #[cfg(test)]
    fail_on_block_sync: bool,
    #[cfg(test)]
    fail_on_clear_flag_sync: bool,
    #[cfg(test)]
    disk_ops: Option<Arc<Mutex<Vec<DiskWriteOp>>>>,
}

#[cfg(test)]
impl Ext4SessionInner {
    fn record_disk_op(&self, op: DiskWriteOp) {
        if let Some(log) = &self.disk_ops {
            log.lock().unwrap_or_else(|p| p.into_inner()).push(op);
        }
    }
}

/// Exclusive lock and clean-unmount state for a writable ext4 image session.
///
/// Acquires `File::try_lock` directly on the image file (no sidecar lock file), clears
/// `EXT4_VALID_FS` in `s_state` before the first write, and restores it on clean drop.
/// A session that never writes modifies zero bytes of the image. Once any write fails between
/// the first dirty block and the final `sync_all`, this session refuses all further reads,
/// writes, and syncs with `IMAGE_UNCLEAN` and leaves `EXT4_VALID_FS` cleared on drop.
#[derive(Debug)]
pub struct Ext4ImageSession {
    inner: Mutex<Ext4SessionInner>,
}

impl Ext4ImageSession {
    /// Open an ext4 image exclusively for a writable session, refusing `IMAGE_BUSY` if another
    /// session holds a lock and running full consistency validation (`IMAGE_UNCLEAN`) if
    /// `EXT4_VALID_FS` is cleared or `EXT4_ERROR_FS` / `EXT4_ORPHAN_FS` is set.
    pub fn open(path: &Path) -> Result<(Arc<Self>, Ext4Volume), String> {
        Self::open_impl(
            path,
            #[cfg(test)]
            None,
        )
    }

    fn open_impl(
        path: &Path,
        #[cfg(test)] before_lock: Option<&mut dyn FnMut()>,
    ) -> Result<(Arc<Self>, Ext4Volume), String> {
        let file = open_image_file_nonblock(path, true)?;
        #[cfg(test)]
        if let Some(hook) = before_lock {
            hook();
        }
        let mut file = LockedImage::exclusive(file, path)?;
        #[cfg(unix)]
        let dev_ino = file_dev_ino(&file);
        check_path_matches_dev_ino(
            path,
            #[cfg(unix)]
            dev_ino,
        )?;
        let raw = read_locked_bytes(&mut file)?;
        let mut vol = Ext4Volume::open_bytes(&raw)?;
        check_volume_state(&vol, path)?;
        let session = Arc::new(Self {
            inner: Mutex::new(Ext4SessionInner {
                path: path.to_path_buf(),
                #[cfg(unix)]
                dev_ino,
                #[cfg(test)]
                fail_after_blocks: None,
                #[cfg(test)]
                fail_on_block_sync: false,
                #[cfg(test)]
                fail_on_clear_flag_sync: false,
                #[cfg(test)]
                disk_ops: None,
                file,
                dirty_marked: false,
                write_failed: false,
                completed_writes: 0,
            }),
        });
        vol.backing = Ext4Backing::Writer {
            session: Arc::clone(&session),
            write_gen: 0,
        };
        Ok((session, vol))
    }

    pub(crate) fn create_new(
        path: &Path,
        block_count: u32,
        volume_name: &str,
    ) -> Result<(Arc<Self>, Ext4Volume), CreateFileError> {
        Self::create_new_impl(
            path,
            block_count,
            volume_name,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
            #[cfg(test)]
            None,
        )
    }

    /// A new file of this call in `dir`, for an image that has no name yet. A process that died
    /// may have left such a file there, and in a container the next one often has the same process
    /// number. So a name that is taken means the next one, and that file is left alone.
    fn create_unnamed(dir: &Path) -> Result<(PathBuf, File), String> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        const TRIES: usize = 1000;
        for _ in 0..TRIES {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".fos-image.tmp.{}.{n}", std::process::id()));
            let mut new = OpenOptions::new();
            match new.read(true).write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Err(format!(
            "{TRIES} files `.fos-image.tmp.*` of earlier processes are in the way in {}",
            dir.display()
        ))
    }

    fn write_initial_blocks(
        file: &mut File,
        blocks: &[[u8; BLOCK_SIZE]],
        #[cfg(test)] disk_ops: Option<&Arc<Mutex<Vec<DiskWriteOp>>>>,
    ) -> Result<(), std::io::Error> {
        for (idx, blk) in blocks.iter().enumerate() {
            file.write_all(blk)?;
            #[cfg(test)]
            if let Some(log) = disk_ops {
                log.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(block_write_op(idx as u32, blk));
            }
            #[cfg(not(test))]
            let _ = idx;
        }
        file.sync_all()?;
        #[cfg(test)]
        if let Some(log) = disk_ops {
            log.lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(DiskWriteOp::SyncAll);
        }
        Ok(())
    }

    fn create_new_impl(
        path: &Path,
        block_count: u32,
        volume_name: &str,
        #[cfg(test)] disk_ops: Option<Arc<Mutex<Vec<DiskWriteOp>>>>,
        #[cfg(test)] before_publish: Option<&mut dyn FnMut()>,
        #[cfg(test)] fail_hard_link: Option<std::io::ErrorKind>,
    ) -> Result<(Arc<Self>, Ext4Volume), CreateFileError> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(CreateFileError::AlreadyExists(format!(
                "ext4 image {} already exists",
                path.display()
            )));
        }
        let mut vol =
            Ext4Volume::format_memory(block_count, volume_name).map_err(CreateFileError::Other)?;
        // Carry a cleared `EXT4_VALID_FS` from the first byte written to disk until all blocks
        // are synced and the creator session closes cleanly.
        {
            let sb = &mut vol.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
            let cleared = get_u16(sb, EXT4_SB_STATE_OFFSET) & !EXT4_VALID_FS;
            put_u16(sb, EXT4_SB_STATE_OFFSET, cleared);
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (tmp_path, f) = Self::create_unnamed(parent).map_err(CreateFileError::Other)?;
        let mut f = match LockedImage::exclusive(f, &tmp_path) {
            Ok(locked) => locked,
            Err(e) => {
                drop(std::fs::remove_file(&tmp_path));
                return Err(CreateFileError::Other(e));
            }
        };
        #[cfg(unix)]
        let mut dev_ino = file_dev_ino(&f);
        let write_res = Self::write_initial_blocks(
            &mut f,
            &vol.blocks,
            #[cfg(test)]
            disk_ops.as_ref(),
        );
        if let Err(e) = write_res {
            drop(std::fs::remove_file(&tmp_path));
            return Err(CreateFileError::Other(e.to_string()));
        }
        #[cfg(test)]
        if let Some(hook) = before_publish {
            hook();
        }
        // Publish atomically and exclusively while keeping the exclusive file lock held on the
        // exact same inode so concurrent openers never observe a 0-byte or unlocked image.
        let link_res = {
            #[cfg(test)]
            let injected =
                fail_hard_link.map(|k| std::io::Error::new(k, "injected hard_link refusal"));
            #[cfg(not(test))]
            let injected: Option<std::io::Error> = None;
            match injected {
                Some(err) => Err(err),
                None => std::fs::hard_link(&tmp_path, path),
            }
        };
        drop(std::fs::remove_file(&tmp_path));
        match link_res {
            Ok(()) => {
                check_path_matches_dev_ino(
                    path,
                    #[cfg(unix)]
                    dev_ino,
                )
                .map_err(CreateFileError::Other)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CreateFileError::AlreadyExists(format!(
                    "ext4 image {} already exists",
                    path.display()
                )));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                // Filesystems without hard links (such as exFAT or VM shared folders) fall back
                // to creating the target directly under its exclusive lock without ever replacing
                // an existing file.
                drop(f);
                let direct = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|err| {
                        if err.kind() == std::io::ErrorKind::AlreadyExists {
                            CreateFileError::AlreadyExists(format!(
                                "ext4 image {} already exists",
                                path.display()
                            ))
                        } else {
                            CreateFileError::Other(err.to_string())
                        }
                    })?;
                #[cfg(unix)]
                let direct_dev_ino = file_dev_ino(&direct);
                let mut direct = match LockedImage::exclusive(direct, path) {
                    Ok(locked) => locked,
                    Err(err) => {
                        if check_path_matches_dev_ino(
                            path,
                            #[cfg(unix)]
                            direct_dev_ino,
                        )
                        .is_ok()
                        {
                            drop(std::fs::remove_file(path));
                        }
                        return Err(CreateFileError::Other(err));
                    }
                };
                check_path_matches_dev_ino(
                    path,
                    #[cfg(unix)]
                    direct_dev_ino,
                )
                .map_err(CreateFileError::Other)?;
                if let Err(err) = Self::write_initial_blocks(
                    &mut direct,
                    &vol.blocks,
                    #[cfg(test)]
                    disk_ops.as_ref(),
                ) {
                    if check_path_matches_dev_ino(
                        path,
                        #[cfg(unix)]
                        direct_dev_ino,
                    )
                    .is_ok()
                    {
                        drop(std::fs::remove_file(path));
                    }
                    return Err(CreateFileError::Other(err.to_string()));
                }
                f = direct;
                #[cfg(unix)]
                {
                    dev_ino = direct_dev_ino;
                }
            }
            Err(e) => return Err(CreateFileError::Other(e.to_string())),
        }
        if let Ok(dir) = File::open(parent) {
            drop(dir.sync_all());
        }
        let session = Arc::new(Self {
            inner: Mutex::new(Ext4SessionInner {
                path: path.to_path_buf(),
                #[cfg(unix)]
                dev_ino,
                #[cfg(test)]
                fail_after_blocks: None,
                #[cfg(test)]
                fail_on_block_sync: false,
                #[cfg(test)]
                fail_on_clear_flag_sync: false,
                #[cfg(test)]
                disk_ops,
                file: f,
                dirty_marked: true,
                write_failed: false,
                completed_writes: 0,
            }),
        });
        vol.backing = Ext4Backing::Writer {
            session: Arc::clone(&session),
            write_gen: 0,
        };
        vol.dirty_data_blocks.clear();
        vol.dirty_meta_blocks.clear();
        vol.freed_blocks_to_zero.clear();
        Ok((session, vol))
    }

    #[cfg(test)]
    pub(crate) fn set_fail_after_blocks(&self, limit: Option<usize>) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_after_blocks = limit;
    }

    #[cfg(test)]
    pub(crate) fn set_fail_on_block_sync(&self, fail: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_on_block_sync = fail;
    }

    #[cfg(test)]
    pub(crate) fn set_fail_on_clear_flag_sync(&self, fail: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_on_clear_flag_sync = fail;
    }

    #[cfg(test)]
    pub(crate) fn attach_disk_log(&self, log: Arc<Mutex<Vec<DiskWriteOp>>>) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .disk_ops = Some(log);
    }

    fn ensure_not_failed(inner: &Ext4SessionInner) -> Result<(), String> {
        if inner.write_failed {
            return Err(format!(
                "IMAGE_UNCLEAN: ext4 image {} cannot be used because an earlier write broke off",
                inner.path.display()
            ));
        }
        Ok(())
    }

    fn ensure_write_gen(inner: &Ext4SessionInner, expected_gen: u64) -> Result<(), String> {
        if inner.completed_writes != expected_gen {
            return Err(format!(
                "IMAGE_STALE: ext4 volume for {} was read at write {} but session is at write {}",
                inner.path.display(),
                expected_gen,
                inner.completed_writes
            ));
        }
        Ok(())
    }

    fn ensure_current(&self, expected_gen: u64) -> Result<(), String> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_not_failed(&inner)?;
        Self::ensure_write_gen(&inner, expected_gen)
    }

    /// Permanently mark this session as failed so no further reads, writes, or checks succeed
    /// and `Drop` leaves `EXT4_VALID_FS` cleared on disk.
    pub(crate) fn mark_failed(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .write_failed = true;
    }

    /// Mark that this session finished recovering an unclean image so clean `Drop` restores
    /// `EXT4_VALID_FS` even when recovery required zero additional block writes.
    pub(crate) fn mark_needs_clean_close(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .dirty_marked = true;
    }

    /// Update the recorded mount path after a same-file remount has succeeded completely.
    pub(crate) fn set_path(&self, path: PathBuf) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).path = path;
    }

    fn path_matches_session(inner: &Ext4SessionInner) -> Result<(), String> {
        check_path_matches_dev_ino(
            &inner.path,
            #[cfg(unix)]
            inner.dev_ino,
        )
    }

    fn sync_file(inner: &Ext4SessionInner) -> Result<(), std::io::Error> {
        inner.file.sync_all()?;
        #[cfg(test)]
        inner.record_disk_op(DiskWriteOp::SyncAll);
        Ok(())
    }

    /// If `path` resolves to the same file already locked by this session (by device and inode on
    /// Unix), re-read the volume without releasing the lock or mutating the stored path until the
    /// caller finishes mounting. Returns `Ok(None)` if `path` names a different file.
    pub(crate) fn reopen_if_same_file(
        self: &Arc<Self>,
        path: &Path,
    ) -> Result<Option<Ext4Volume>, String> {
        self.reopen_if_same_file_impl(
            path,
            #[cfg(test)]
            None,
        )
    }

    fn reopen_if_same_file_impl(
        self: &Arc<Self>,
        path: &Path,
        #[cfg(test)] before_verify: Option<&mut dyn FnMut()>,
    ) -> Result<Option<Ext4Volume>, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(unix)]
        let same = inner
            .dev_ino
            .zip(std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino())))
            .is_some_and(|(a, b)| a == b);
        #[cfg(not(unix))]
        let same = inner.path == path;
        if !same {
            return Ok(None);
        }
        Self::ensure_not_failed(&inner)?;
        #[cfg(test)]
        if let Some(hook) = before_verify {
            hook();
        }
        check_path_matches_dev_ino(
            path,
            #[cfg(unix)]
            inner.dev_ino,
        )?;
        let raw = read_locked_bytes(&mut inner.file)?;
        let mut vol = Ext4Volume::open_bytes(&raw)?;
        vol.backing = Ext4Backing::Writer {
            session: Arc::clone(self),
            write_gen: inner.completed_writes,
        };
        Ok(Some(vol))
    }

    fn read_volume(self: &Arc<Self>) -> Result<Ext4Volume, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_not_failed(&inner)?;
        Self::path_matches_session(&inner)?;
        let raw = read_locked_bytes(&mut inner.file)?;
        let mut vol = Ext4Volume::open_bytes(&raw)?;
        vol.backing = Ext4Backing::Writer {
            session: Arc::clone(self),
            write_gen: inner.completed_writes,
        };
        Ok(vol)
    }

    /// Flush the session's own locked file to stable storage and return a fresh volume view.
    /// Refuses `IMAGE_UNCLEAN` if an earlier write in this session broke off.
    pub fn sync_and_read_volume(self: &Arc<Self>) -> Result<Ext4Volume, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_not_failed(&inner)?;
        Self::path_matches_session(&inner)?;
        #[cfg(test)]
        if inner.fail_on_block_sync {
            inner.write_failed = true;
            return Err(format!(
                "sync {}: injected I/O error on sync_all",
                inner.path.display()
            ));
        }
        if let Err(e) = Self::sync_file(&inner) {
            inner.write_failed = true;
            return Err(format!("sync {}: {e}", inner.path.display()));
        }
        let raw = read_locked_bytes(&mut inner.file)?;
        let mut vol = Ext4Volume::open_bytes(&raw)?;
        vol.backing = Ext4Backing::Writer {
            session: Arc::clone(self),
            write_gen: inner.completed_writes,
        };
        Ok(vol)
    }

    /// Persist a single operation in power-cut-safe three-phase order:
    /// 1. Newly allocated data / directory blocks (unreferenced on disk) + `sync_all`.
    /// 2. Metadata in ascending block order: superblock (`0`), BGDT (`1`), block bitmap (`2`),
    ///    inode bitmap (`3`), inode table (`4..`), modified directories + `sync_all`.
    /// 3. Zeroes over blocks freed by Phase 2 + `sync_all`.
    ///
    /// A freed block is never zeroed or reused before Phase 2 metadata is durable on disk.
    /// `EXT4_VALID_FS` stays cleared from before Phase 1 until clean session drop. Any error
    /// once changes exist in memory — including `path_matches_session`, `seek`, or `read_exact`
    /// before the first byte hits disk — ends the session until the image is reopened.
    ///
    /// Before Phase 2 nothing on disk refers to the change, so an error means that it did not
    /// happen. An error from then on is `OUTCOME_UNKNOWN`.
    fn write_dirty_blocks(
        &self,
        blocks: &mut [[u8; BLOCK_SIZE]],
        dirty_data: &BTreeSet<u32>,
        dirty_meta: &BTreeSet<u32>,
        freed_to_zero: &BTreeSet<u32>,
        expected_gen: u64,
    ) -> Result<u64, String> {
        let mut may_be_there = false;
        self.write_in_phases(
            blocks,
            [dirty_data, dirty_meta, freed_to_zero],
            expected_gen,
            &mut may_be_there,
        )
        .map_err(|e| {
            if may_be_there {
                format!("OUTCOME_UNKNOWN: the change may be on the image: {e}")
            } else {
                e
            }
        })
    }

    /// Sets `may_be_there` before the first write that the change needs to be seen.
    fn write_in_phases(
        &self,
        blocks: &mut [[u8; BLOCK_SIZE]],
        [dirty_data, dirty_meta, freed_to_zero]: [&BTreeSet<u32>; 3],
        expected_gen: u64,
        may_be_there: &mut bool,
    ) -> Result<u64, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::ensure_not_failed(&inner)?;
        Self::ensure_write_gen(&inner, expected_gen)?;
        if dirty_data.is_empty() && dirty_meta.is_empty() && freed_to_zero.is_empty() {
            return Ok(inner.completed_writes);
        }
        debug_assert!(
            dirty_data.is_disjoint(dirty_meta)
                && dirty_data.is_disjoint(freed_to_zero)
                && dirty_meta.is_disjoint(freed_to_zero),
            "ext4 dirty/freed block sets overlap: data={dirty_data:?} meta={dirty_meta:?} freed={freed_to_zero:?}"
        );
        // Once the volume differs from disk in memory, any error out of `write_dirty_blocks`
        // (including `path_matches_session`, `seek`, or `read_exact` before writing any byte)
        // permanently ends this session so mutated memory and sets can never be reused.
        inner.write_failed = true;
        Self::path_matches_session(&inner)?;
        let sb_state_pos = (EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET) as u64;
        if !inner.dirty_marked {
            let mut state_bytes = [0u8; 2];
            inner
                .file
                .seek(SeekFrom::Start(sb_state_pos))
                .map_err(|e| e.to_string())?;
            inner
                .file
                .read_exact(&mut state_bytes)
                .map_err(|e| e.to_string())?;
            let cur_state = u16::from_le_bytes(state_bytes);
            let dirty_state = cur_state & !EXT4_VALID_FS;
            if dirty_state != cur_state {
                // `open_bytes` refuses `METADATA_CSUM` (`feature_ro_compat` bit `0x0400`), so no
                // opened image carries a superblock checksum to update alongside `s_state`.
                inner
                    .file
                    .seek(SeekFrom::Start(sb_state_pos))
                    .map_err(|e| e.to_string())?;
                inner
                    .file
                    .write_all(&dirty_state.to_le_bytes())
                    .map_err(|e| e.to_string())?;
                #[cfg(test)]
                inner.record_disk_op(DiskWriteOp::ClearValidFlag);
                #[cfg(test)]
                if inner.fail_on_clear_flag_sync {
                    return Err("injected I/O error on ClearValidFlag sync_all".into());
                }
                Self::sync_file(&inner).map_err(|e| e.to_string())?;
            }
            inner.dirty_marked = true;
        }
        // Keep `EXT4_VALID_FS` cleared in block 0 for as long as this writer remains open,
        // without clearing `EXT4_ERROR_FS` (0x0002) or `EXT4_ORPHAN_FS` (0x0004).
        let sb = &mut blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        let cleared = get_u16(sb, EXT4_SB_STATE_OFFSET) & !EXT4_VALID_FS;
        put_u16(sb, EXT4_SB_STATE_OFFSET, cleared);

        #[cfg(test)]
        let mut written = 0usize;

        // Phase 1: write all newly allocated (currently unreferenced) data and directory blocks.
        if !dirty_data.is_empty() {
            for &blk_idx in dirty_data {
                #[cfg(test)]
                if inner
                    .fail_after_blocks
                    .is_some_and(|limit| written >= limit)
                {
                    return Err(format!(
                        "injected I/O error after writing {written} dirty blocks"
                    ));
                }
                inner
                    .file
                    .seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                    .map_err(|e| e.to_string())?;
                inner
                    .file
                    .write_all(&blocks[blk_idx as usize])
                    .map_err(|e| e.to_string())?;
                #[cfg(test)]
                {
                    inner.record_disk_op(block_write_op(blk_idx, &blocks[blk_idx as usize]));
                    written += 1;
                }
            }
            #[cfg(test)]
            if dirty_meta.is_empty() && freed_to_zero.is_empty() && inner.fail_on_block_sync {
                return Err("injected I/O error on final sync_all".into());
            }
            Self::sync_file(&inner).map_err(|e| e.to_string())?;
        }

        // Phase 2: write metadata in ascending block order (SB 0, BGDT 1, block bitmap 2,
        // inode bitmap 3, inode table, modified directories) and sync before touching freed blocks.
        *may_be_there = true;
        if !dirty_meta.is_empty() {
            for &blk_idx in dirty_meta {
                #[cfg(test)]
                if inner
                    .fail_after_blocks
                    .is_some_and(|limit| written >= limit)
                {
                    return Err(format!(
                        "injected I/O error after writing {written} dirty blocks"
                    ));
                }
                inner
                    .file
                    .seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                    .map_err(|e| e.to_string())?;
                inner
                    .file
                    .write_all(&blocks[blk_idx as usize])
                    .map_err(|e| e.to_string())?;
                #[cfg(test)]
                {
                    inner.record_disk_op(block_write_op(blk_idx, &blocks[blk_idx as usize]));
                    written += 1;
                }
            }
            #[cfg(test)]
            if freed_to_zero.is_empty() && inner.fail_on_block_sync {
                return Err("injected I/O error on final sync_all".into());
            }
            Self::sync_file(&inner).map_err(|e| e.to_string())?;
        }

        // Phase 3: zero blocks freed by Phase 2 only after the metadata freeing them is durable.
        if !freed_to_zero.is_empty() {
            for &blk_idx in freed_to_zero {
                #[cfg(test)]
                if inner
                    .fail_after_blocks
                    .is_some_and(|limit| written >= limit)
                {
                    return Err(format!(
                        "injected I/O error after writing {written} dirty blocks"
                    ));
                }
                blocks[blk_idx as usize].fill(0);
                inner
                    .file
                    .seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                    .map_err(|e| e.to_string())?;
                inner
                    .file
                    .write_all(&blocks[blk_idx as usize])
                    .map_err(|e| e.to_string())?;
                #[cfg(test)]
                {
                    inner.record_disk_op(block_write_op(blk_idx, &blocks[blk_idx as usize]));
                    written += 1;
                }
            }
            #[cfg(test)]
            if inner.fail_on_block_sync {
                return Err("injected I/O error on final sync_all".into());
            }
            Self::sync_file(&inner).map_err(|e| e.to_string())?;
        }

        inner.completed_writes = inner.completed_writes.saturating_add(1);
        inner.write_failed = false;
        Ok(inner.completed_writes)
    }
}

impl Drop for Ext4ImageSession {
    fn drop(&mut self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        // Only `write_dirty_blocks` and `create_new` write to disk, and `write_dirty_blocks` holds
        // `write_failed == true` from before the first dirty block until after all blocks and
        // `sync_all()` succeed. After any write error `EXT4_VALID_FS` stays cleared so the next
        // opener checks the image.
        if !inner.dirty_marked || inner.write_failed {
            return;
        }
        if Self::path_matches_session(&inner).is_err() {
            return;
        }
        let sb_state_pos = (EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET) as u64;
        let mut state_bytes = [0u8; 2];
        if inner.file.seek(SeekFrom::Start(sb_state_pos)).is_ok()
            && inner.file.read_exact(&mut state_bytes).is_ok()
        {
            // Restore only `EXT4_VALID_FS` (0x0001); keep `EXT4_ERROR_FS` (0x0002) and
            // `EXT4_ORPHAN_FS` (0x0004) intact if they were set.
            let clean_state = u16::from_le_bytes(state_bytes) | EXT4_VALID_FS;
            if inner.file.seek(SeekFrom::Start(sb_state_pos)).is_ok()
                && inner.file.write_all(&clean_state.to_le_bytes()).is_ok()
            {
                #[cfg(test)]
                inner.record_disk_op(DiskWriteOp::SetValidFlag);
                // Every dirty block was already synced in `write_dirty_blocks` or `create_new`,
                // so ignoring a `sync_all` error here can only leave `EXT4_VALID_FS` cleared or
                // set on an already-durable image.
                drop(Self::sync_file(&inner));
            }
        }
    }
}

enum Ext4Backing {
    Memory,
    Writer {
        session: Arc<Ext4ImageSession>,
        write_gen: u64,
    },
    ReadOnly {
        _shared_lock: LockedImage,
    },
}

pub struct Ext4Volume {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    backing: Ext4Backing,
    dirty_data_blocks: BTreeSet<u32>,
    dirty_meta_blocks: BTreeSet<u32>,
    freed_blocks_to_zero: BTreeSet<u32>,
    block_count: u32,
    inode_count: u32,
    inode_size: usize,
    clock: u32,
}

impl Ext4Volume {
    fn ensure_session_healthy(&self) -> Result<(), String> {
        if let Ext4Backing::Writer { session, write_gen } = &self.backing {
            session.ensure_current(*write_gen)?;
        }
        Ok(())
    }

    fn ensure_writable(&self) -> Result<(), String> {
        match &self.backing {
            Ext4Backing::ReadOnly { .. } => Err("EACCES: ext4 image opened read-only".into()),
            Ext4Backing::Memory => Ok(()),
            Ext4Backing::Writer { session, write_gen } => session.ensure_current(*write_gen),
        }
    }

    /// True if the superblock on this volume currently has `EXT4_VALID_FS` set.
    pub(crate) fn is_marked_clean(&self) -> bool {
        let sb = &self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        (get_u16(sb, EXT4_SB_STATE_OFFSET) & EXT4_VALID_FS) != 0
    }

    fn inode_table_blocks(&self) -> u32 {
        (self.inode_count * (self.inode_size as u32)) / (BLOCK_SIZE as u32)
    }

    fn first_data_block_num(&self) -> u32 {
        INODE_TABLE_START_BLOCK + self.inode_table_blocks()
    }

    pub fn format_memory(block_count: u32, volume_name: &str) -> Result<Self, String> {
        if !(MIN_VOLUME_BLOCKS..=MAX_VOLUME_BLOCKS).contains(&block_count) {
            return Err(format!(
                "block_count {block_count} out of range {MIN_VOLUME_BLOCKS}..={MAX_VOLUME_BLOCKS}"
            ));
        }
        let mut vol = Self {
            blocks: vec![[0u8; BLOCK_SIZE]; block_count as usize],
            backing: Ext4Backing::Memory,
            dirty_data_blocks: BTreeSet::new(),
            dirty_meta_blocks: BTreeSet::new(),
            freed_blocks_to_zero: BTreeSet::new(),
            block_count,
            inode_count: EXT4_INODES_PER_GROUP,
            inode_size: EXT4_INODE_SIZE,
            clock: DETERMINISTIC_EPOCH,
        };
        vol.initialize_fresh_ext4(volume_name)?;
        vol.dirty_data_blocks.clear();
        vol.dirty_meta_blocks.clear();
        vol.freed_blocks_to_zero.clear();
        Ok(vol)
    }

    pub fn create_file(path: &Path, block_count: u32, volume_name: &str) -> Result<Self, String> {
        Ext4ImageSession::create_new(path, block_count, volume_name)
            .map(|(_session, vol)| vol)
            .map_err(|e| match e {
                CreateFileError::AlreadyExists(msg) | CreateFileError::Other(msg) => msg,
            })
    }

    /// Open an ext4 image exclusively for reading and writing. Refuses with `IMAGE_BUSY` if
    /// another session holds a lock, and runs consistency validation (`IMAGE_UNCLEAN`) if
    /// `EXT4_VALID_FS` is cleared.
    pub fn open_file(path: &Path) -> Result<Self, String> {
        let (_session, vol) = Ext4ImageSession::open(path)?;
        Ok(vol)
    }

    /// Open an ext4 image for reading only under a shared lock (`File::try_lock_shared`).
    /// Never takes a write lock and never modifies `EXT4_VALID_FS` or any other byte, refuses
    /// with `IMAGE_BUSY` while a writer session holds the exclusive lock, and checks consistency
    /// (`IMAGE_UNCLEAN`) if `EXT4_VALID_FS` is cleared or `EXT4_ERROR_FS`/`EXT4_ORPHAN_FS` is set.
    pub fn open_file_read_only(path: &Path) -> Result<Self, String> {
        Self::open_file_read_only_impl(
            path,
            #[cfg(test)]
            None,
        )
    }

    fn open_file_read_only_impl(
        path: &Path,
        #[cfg(test)] before_lock: Option<&mut dyn FnMut()>,
    ) -> Result<Self, String> {
        let file = open_image_file_nonblock(path, false)?;
        #[cfg(test)]
        if let Some(hook) = before_lock {
            hook();
        }
        let mut file = LockedImage::shared(file, path)?;
        #[cfg(unix)]
        let dev_ino = file_dev_ino(&file);
        check_path_matches_dev_ino(
            path,
            #[cfg(unix)]
            dev_ino,
        )?;
        let raw = read_locked_bytes(&mut file)?;
        let mut vol = Self::open_bytes(&raw)?;
        check_volume_state(&vol, path)?;
        vol.backing = Ext4Backing::ReadOnly { _shared_lock: file };
        Ok(vol)
    }

    /// Re-read an ext4 image through an already locked [`Ext4ImageSession`].
    pub fn open_with_session(session: Arc<Ext4ImageSession>) -> Result<Self, String> {
        session.read_volume()
    }

    pub fn open_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < (MIN_VOLUME_BLOCKS as usize) * BLOCK_SIZE
            || !raw.len().is_multiple_of(BLOCK_SIZE)
        {
            return Err(format!("invalid ext4 image byte length {}", raw.len()));
        }
        let block_count = (raw.len() / BLOCK_SIZE) as u32;
        if block_count > MAX_VOLUME_BLOCKS {
            return Err(format!(
                "ext4 image exceeds single-group bound ({block_count} > {MAX_VOLUME_BLOCKS})"
            ));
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
            return Err(format!("invalid ext4 superblock magic 0x{magic:04x}"));
        }
        let log_block_size = get_u32(sb, 0x18);
        let sb_blocks = get_u32(sb, 0x04);
        let sb_inodes = get_u32(sb, 0x00);
        let first_data_block = get_u32(sb, 0x14);
        let blocks_per_group = get_u32(sb, 0x20);
        let inodes_per_group = get_u32(sb, 0x28);
        let rev_level = get_u32(sb, 0x4C);
        let first_ino = get_u32(sb, 0x54);
        let inode_size = usize::from(get_u16(sb, 0x58));
        let feature_incompat = get_u32(sb, 0x60);
        let supported_incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS;
        // This writer keeps no journal, checksum or index in step with its changes, so it takes only
        // the features that its own formatter sets.
        let (feature_compat, feature_ro_compat) = (get_u32(sb, 0x5C), get_u32(sb, 0x64));
        if log_block_size != 2
            || first_data_block != 0
            || sb_blocks != block_count
            || sb_inodes != EXT4_INODES_PER_GROUP
            || blocks_per_group != EXT4_BLOCKS_PER_GROUP
            || inodes_per_group != EXT4_INODES_PER_GROUP
            || rev_level != EXT4_DYNAMIC_REV
            || first_ino != EXT4_GOOD_OLD_FIRST_INO
            || inode_size != EXT4_INODE_SIZE
            || feature_incompat != supported_incompat
            || feature_compat != 0
            || feature_ro_compat & !EXT4_FEATURE_RO_COMPAT_LARGE_FILE != 0
        {
            return Err(format!(
                "unsupported ext4 geometry blocks={sb_blocks}/{block_count} inodes={sb_inodes} log_bs={log_block_size} rev={rev_level} first_ino={first_ino} isize={inode_size} incompat={feature_incompat:#x} compat={feature_compat:#x} ro_compat={feature_ro_compat:#x}"
            ));
        }
        let bg = &blocks[BGDT_BLOCK as usize];
        if get_u32(bg, 0x00) != BLOCK_BITMAP_BLOCK
            || get_u32(bg, 0x04) != INODE_BITMAP_BLOCK
            || get_u32(bg, 0x08) != INODE_TABLE_START_BLOCK
        {
            return Err(
                "unsupported ext4 BGDT block bitmap, inode bitmap, or inode table layout".into(),
            );
        }
        let per_blk = BLOCK_SIZE / inode_size;
        for ino in 1..=sb_inodes {
            if ino != EXT4_ROOT_INO && ino < EXT4_GOOD_OLD_FIRST_INO {
                continue;
            }
            let bit = (ino - 1) as usize;
            let allocated =
                (blocks[INODE_BITMAP_BLOCK as usize][bit / 8] & (1u8 << (bit % 8))) != 0;
            if !allocated {
                continue;
            }
            let blk = (INODE_TABLE_START_BLOCK as usize) + bit / per_blk;
            let off = (bit % per_blk) * inode_size;
            let inode_slice = &blocks[blk][off..off + inode_size];
            let file_acl = get_u32(inode_slice, 0x68);
            if file_acl != 0 {
                return Err(format!(
                    "unsupported ext4 external extended attribute block (i_file_acl_lo={file_acl}) in inode {ino}"
                ));
            }
            if (get_u32(inode_slice, 0x20) & EXT4_EXTENTS_FL) != 0
                && get_u16(inode_slice, 0x28) == EXT4_EXTENT_MAGIC
            {
                let eh_max = usize::from(get_u16(inode_slice, 0x28 + 4));
                if eh_max == 0 || eh_max > EXT4_MAX_INLINE_EXTENTS {
                    return Err(format!(
                        "unsupported ext4 extent header max={eh_max} in inode {ino}"
                    ));
                }
            }
        }
        let wtime = get_u32(sb, 0x30).max(DETERMINISTIC_EPOCH);
        Ok(Self {
            blocks,
            backing: Ext4Backing::Memory,
            dirty_data_blocks: BTreeSet::new(),
            dirty_meta_blocks: BTreeSet::new(),
            freed_blocks_to_zero: BTreeSet::new(),
            block_count,
            inode_count: sb_inodes,
            inode_size,
            clock: wtime,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blocks.len() * BLOCK_SIZE);
        for blk in &self.blocks {
            out.extend_from_slice(blk);
        }
        out
    }

    pub fn sync(&mut self) -> Result<(), String> {
        self.ensure_writable()?;
        debug_assert!(
            self.dirty_data_blocks.is_disjoint(&self.dirty_meta_blocks)
                && self
                    .dirty_data_blocks
                    .is_disjoint(&self.freed_blocks_to_zero)
                && self
                    .dirty_meta_blocks
                    .is_disjoint(&self.freed_blocks_to_zero),
            "ext4 dirty/freed block sets overlap: data={:?} meta={:?} freed={:?}",
            self.dirty_data_blocks,
            self.dirty_meta_blocks,
            self.freed_blocks_to_zero
        );
        match &mut self.backing {
            Ext4Backing::Memory => {
                for &blk_idx in &self.freed_blocks_to_zero {
                    self.blocks[blk_idx as usize].fill(0);
                }
            }
            Ext4Backing::Writer { session, write_gen } => {
                let next_gen = session.write_dirty_blocks(
                    &mut self.blocks,
                    &self.dirty_data_blocks,
                    &self.dirty_meta_blocks,
                    &self.freed_blocks_to_zero,
                    *write_gen,
                )?;
                *write_gen = next_gen;
            }
            Ext4Backing::ReadOnly { .. } => {
                return Err("EACCES: ext4 image opened read-only".into());
            }
        }
        self.dirty_data_blocks.clear();
        self.dirty_meta_blocks.clear();
        self.freed_blocks_to_zero.clear();
        Ok(())
    }

    fn initialize_fresh_ext4(&mut self, volume_name: &str) -> Result<(), String> {
        let first_data = self.first_data_block_num();
        for b in 0..=first_data {
            self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, true);
        }
        for b in self.block_count..EXT4_BLOCKS_PER_GROUP {
            self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, true);
        }
        for ino in 1..EXT4_GOOD_OLD_FIRST_INO {
            self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, true);
        }
        for bit in self.inode_count..EXT4_BLOCKS_PER_GROUP {
            self.set_bitmap_bit(INODE_BITMAP_BLOCK, bit, true);
        }

        let free_blocks = self.block_count - (first_data + 1);
        let free_inodes = self.inode_count - (EXT4_GOOD_OLD_FIRST_INO - 1);
        let uuid = deterministic_uuid_v4(volume_name, self.block_count);

        {
            let sb = &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
            put_u32(sb, 0x00, self.inode_count);
            put_u32(sb, 0x04, self.block_count);
            put_u32(sb, 0x08, 0);
            put_u32(sb, 0x0C, free_blocks);
            put_u32(sb, 0x10, free_inodes);
            put_u32(sb, 0x14, 0);
            put_u32(sb, 0x18, 2);
            put_u32(sb, 0x1C, 2);
            put_u32(sb, 0x20, EXT4_BLOCKS_PER_GROUP);
            put_u32(sb, 0x24, EXT4_BLOCKS_PER_GROUP);
            put_u32(sb, 0x28, self.inode_count);
            put_u32(sb, 0x2C, 0);
            put_u32(sb, 0x30, self.clock);
            put_u16(sb, 0x34, 0);
            put_u16(sb, 0x36, u16::MAX);
            put_u16(sb, 0x38, EXT4_MAGIC);
            put_u16(sb, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS);
            put_u16(sb, 0x3C, EXT4_ERRORS_CONTINUE);
            put_u16(sb, 0x3E, 0);
            put_u32(sb, 0x40, self.clock);
            put_u32(sb, 0x44, 0);
            put_u32(sb, 0x48, EXT4_OS_LINUX);
            put_u32(sb, 0x4C, EXT4_DYNAMIC_REV);
            put_u16(sb, 0x50, 0);
            put_u16(sb, 0x52, 0);
            put_u32(sb, 0x54, EXT4_GOOD_OLD_FIRST_INO);
            put_u16(sb, 0x58, EXT4_INODE_SIZE as u16);
            put_u16(sb, 0x5A, 0);
            put_u32(sb, 0x5C, 0);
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
            put_u32(sb, 0x108, self.clock);
            put_u16(sb, 0x15C, EXT4_EXTRA_ISIZE);
            put_u16(sb, 0x15E, EXT4_EXTRA_ISIZE);
        }
        self.dirty_meta_blocks.insert(0);

        {
            let bg = &mut self.blocks[BGDT_BLOCK as usize];
            put_u32(bg, 0x00, BLOCK_BITMAP_BLOCK);
            put_u32(bg, 0x04, INODE_BITMAP_BLOCK);
            put_u32(bg, 0x08, INODE_TABLE_START_BLOCK);
            put_u16(bg, 0x0C, free_blocks as u16);
            put_u16(bg, 0x0E, free_inodes as u16);
            put_u16(bg, 0x10, 1);
        }
        self.dirty_meta_blocks.insert(BGDT_BLOCK);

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
                phys_start: first_data,
            }],
            raw: InodeDisk::fresh_raw(self.inode_size),
        };
        self.write_inode(EXT4_ROOT_INO, &root_inode)?;
        self.init_dir_block(first_data, EXT4_ROOT_INO, EXT4_ROOT_INO);
        Ok(())
    }

    fn init_dir_block(&mut self, blk_num: u32, self_ino: u32, parent_ino: u32) {
        let blk = &mut self.blocks[blk_num as usize];
        blk.fill(0);
        put_u32(blk, 0, self_ino);
        put_u16(blk, 4, 12);
        blk[6] = 1;
        blk[7] = EXT4_FT_DIR;
        blk[8] = b'.';
        put_u32(blk, 12, parent_ino);
        put_u16(blk, 16, (BLOCK_SIZE - 12) as u16);
        blk[18] = 2;
        blk[19] = EXT4_FT_DIR;
        blk[20] = b'.';
        blk[21] = b'.';
        self.dirty_data_blocks.insert(blk_num);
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
        self.dirty_meta_blocks.insert(bitmap_blk);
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
        self.dirty_meta_blocks.insert(0);
        {
            let bg = &mut self.blocks[BGDT_BLOCK as usize];
            put_u16(bg, 0x0C, free_blocks as u16);
            put_u16(bg, 0x0E, free_inodes as u16);
            let cur_dirs = i32::from(get_u16(bg, 0x10));
            let next_dirs = (cur_dirs + used_dirs_delta).max(0) as u16;
            put_u16(bg, 0x10, next_dirs);
        }
        self.dirty_meta_blocks.insert(BGDT_BLOCK);
    }

    fn alloc_inode(&mut self) -> Result<u32, String> {
        for ino in EXT4_GOOD_OLD_FIRST_INO..=self.inode_count {
            if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
                self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, true);
                return Ok(ino);
            }
        }
        Err("ext4 out of free inodes".into())
    }

    fn free_inode(&mut self, ino: u32) -> Result<(), String> {
        if ino < EXT4_GOOD_OLD_FIRST_INO || ino > self.inode_count {
            return Err(format!("refusing to free reserved/invalid inode {ino}"));
        }
        let (blk, off) = self.inode_location(ino)?;
        self.blocks[blk as usize][off..off + self.inode_size].fill(0);
        self.dirty_meta_blocks.insert(blk);
        self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, false);
        Ok(())
    }

    fn alloc_blocks(&mut self, count: usize) -> Result<Vec<Extent>, String> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let first_file_data = self.first_data_block_num();
        if count <= usize::from(EXT4_MAX_INIT_EXTENT_LEN) {
            let mut run_start = None;
            let mut run_len = 0usize;
            for b in first_file_data..self.block_count {
                if !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b) {
                    if run_start.is_none() {
                        run_start = Some(b);
                    }
                    run_len += 1;
                    if run_len == count {
                        let start = run_start.unwrap();
                        for x in start..start + (count as u32) {
                            self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, x, true);
                            self.blocks[x as usize].fill(0);
                            self.dirty_data_blocks.insert(x);
                        }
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

        let mut extents: Vec<Extent> = Vec::new();
        let mut allocated = 0u32;
        let mut b = first_file_data;
        while b < self.block_count && (allocated as usize) < count {
            if self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b) {
                b += 1;
                continue;
            }
            let start = b;
            let mut len = 0u16;
            while b < self.block_count
                && !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b)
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
                return Err("ext4 fragmented beyond 4 inline extents".into());
            }
            allocated += u32::from(len);
        }
        if (allocated as usize) < count {
            return Err("ext4 out of free data blocks".into());
        }
        for ext in &extents {
            for off in 0..u32::from(ext.len) {
                let x = ext.phys_start + off;
                self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, x, true);
                self.blocks[x as usize].fill(0);
                self.dirty_data_blocks.insert(x);
            }
        }
        Ok(extents)
    }

    fn set_extents_bitmap(&mut self, extents: &[Extent], used: bool) {
        let first_data = self.first_data_block_num();
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b >= first_data && b < self.block_count {
                    self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, used);
                }
            }
        }
    }

    /// Free existing on-disk extents by clearing their block-bitmap bits in Phase 2 and queuing
    /// their blocks to be zeroed in Phase 3 ONLY after the metadata freeing them is synced.
    fn free_extents_deferred(&mut self, extents: &[Extent]) {
        let first_data = self.first_data_block_num();
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b >= first_data && b < self.block_count {
                    self.freed_blocks_to_zero.insert(b);
                }
            }
        }
        self.set_extents_bitmap(extents, false);
    }

    /// Roll back freshly allocated blocks that were never synced to disk on a pre-sync error.
    fn rollback_unwritten_extents(&mut self, extents: &[Extent]) {
        let first_data = self.first_data_block_num();
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b >= first_data && b < self.block_count {
                    self.blocks[b as usize].fill(0);
                    self.dirty_data_blocks.remove(&b);
                }
            }
        }
        self.set_extents_bitmap(extents, false);
    }

    fn inode_location(&self, ino: u32) -> Result<(u32, usize), String> {
        if ino == 0 || ino > self.inode_count {
            return Err(format!(
                "inode {ino} out of bounds 1..={}",
                self.inode_count
            ));
        }
        let idx = (ino - 1) as usize;
        let inodes_per_block = BLOCK_SIZE / self.inode_size;
        let blk = INODE_TABLE_START_BLOCK + (idx / inodes_per_block) as u32;
        let off = (idx % inodes_per_block) * self.inode_size;
        Ok((blk, off))
    }

    fn read_inode_raw(&self, ino: u32) -> Result<InodeDisk, String> {
        // Bounds-check `ino` BEFORE indexing the inode bitmap so corrupt directory entries
        // with `ino == 0` or `ino > inode_count` fail closed instead of panicking.
        let (blk, off) = self.inode_location(ino)?;
        if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
            return Err(format!("inode {ino} is not allocated"));
        }
        let inode = InodeDisk::decode(&self.blocks[blk as usize][off..off + self.inode_size])?;
        let first_data = self.first_data_block_num();
        for ext in &inode.extents {
            let end = ext
                .phys_start
                .checked_add(u32::from(ext.len))
                .ok_or_else(|| format!("inode {ino} extent block overflow"))?;
            if ext.phys_start < first_data || end > self.block_count {
                return Err(format!(
                    "inode {ino} references out-of-range extent blocks {}..{end} (volume blocks={})",
                    ext.phys_start, self.block_count
                ));
            }
        }
        Ok(inode)
    }

    fn read_inode(&self, ino: u32) -> Result<InodeDisk, String> {
        let inode = self.read_inode_raw(ino)?;
        let valid_type = matches!(
            inode.mode & 0xF000,
            EXT4_S_IFREG
                | EXT4_S_IFDIR
                | EXT4_S_IFLNK
                | EXT4_S_IFCHR
                | EXT4_S_IFBLK
                | EXT4_S_IFIFO
                | EXT4_S_IFSOCK
        );
        if !valid_type {
            return Err(format!(
                "inode {ino} has invalid file type mode 0x{:04x}",
                inode.mode
            ));
        }
        if inode.dtime != 0 {
            return Err(format!("inode {ino} is deleted (i_dtime={})", inode.dtime));
        }
        if inode.links_count == 0 {
            return Err(format!("inode {ino} has zero link count"));
        }
        Ok(inode)
    }

    fn write_inode(&mut self, ino: u32, inode: &InodeDisk) -> Result<(), String> {
        let (blk, off) = self.inode_location(ino)?;
        let encoded = inode.encode()?;
        if encoded.len() != self.inode_size {
            return Err(format!(
                "encoded inode length {} disagrees with volume inode_size {}",
                encoded.len(),
                self.inode_size
            ));
        }
        self.blocks[blk as usize][off..off + self.inode_size].copy_from_slice(&encoded);
        self.dirty_meta_blocks.insert(blk);
        Ok(())
    }

    fn resolve_unknown_entry_kind(&self, ino: u32) -> EntryKind {
        let Ok((blk, off)) = self.inode_location(ino) else {
            return EntryKind::Special(EXT4_FT_UNKNOWN);
        };
        if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
            return EntryKind::Special(EXT4_FT_UNKNOWN);
        }
        let mode = get_u16(&self.blocks[blk as usize][off..off + self.inode_size], 0x00);
        mode_to_entry_kind(mode)
    }

    fn read_raw_dir_entries_from_inode(&self, dir_ino: u32) -> Result<Vec<RawDirEntry>, String> {
        let inode = self.read_inode(dir_ino)?;
        self.read_raw_dir_entries_from_inode_disk(dir_ino, &inode)
    }

    fn read_raw_dir_entries_from_inode_disk(
        &self,
        dir_ino: u32,
        inode: &InodeDisk,
    ) -> Result<Vec<RawDirEntry>, String> {
        if !inode.is_dir() {
            return Err(format!("inode {dir_ino} is not a directory"));
        }
        let mut entries = Vec::new();
        for blk_num in inode.phys_blocks() {
            let blk = &self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err("truncated ext4_dir_entry_2 header".into());
                }
                let ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let name_len = usize::from(blk[off + 6]);
                let file_type = blk[off + 7];
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    ));
                }
                if ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err("invalid ext4_dir_entry_2 name_len".into());
                    }
                    let name = std::str::from_utf8(&blk[off + 8..off + 8 + name_len])
                        .map_err(|_| "non-utf8 dir entry name".to_string())?
                        .to_string();
                    if name.contains('/') || name.contains('\0') {
                        return Err(format!("invalid ext4 dir entry name `{name}`"));
                    }
                    let kind = match file_type {
                        EXT4_FT_UNKNOWN => self.resolve_unknown_entry_kind(ino),
                        EXT4_FT_DIR => EntryKind::Directory,
                        EXT4_FT_REG_FILE => EntryKind::File,
                        EXT4_FT_CHRDEV | EXT4_FT_BLKDEV | EXT4_FT_FIFO | EXT4_FT_SOCK
                        | EXT4_FT_SYMLINK => EntryKind::Special(file_type),
                        other => {
                            return Err(format!(
                                "invalid ext4_dir_entry_2 file_type={other} for `{name}` in directory inode {dir_ino}"
                            ));
                        }
                    };
                    entries.push(RawDirEntry {
                        ino,
                        file_type,
                        kind,
                        name,
                    });
                }
                off += rec_len;
            }
        }
        Ok(entries)
    }

    fn read_dir_entries_from_inode(&self, dir_ino: u32) -> Result<Vec<Ext4DirEntry>, String> {
        Ok(self
            .read_raw_dir_entries_from_inode(dir_ino)?
            .into_iter()
            .map(|e| Ext4DirEntry {
                ino: e.ino,
                kind: e.kind,
                name: e.name,
            })
            .collect())
    }

    fn lookup_in_dir(&self, dir_ino: u32, name: &str) -> Result<Option<Ext4DirEntry>, String> {
        let entries = self.read_dir_entries_from_inode(dir_ino)?;
        Ok(entries.into_iter().find(|e| e.name == name))
    }

    fn find_dir_entry_offset(
        &self,
        dir_ino: u32,
        target: &str,
    ) -> Result<Option<(u32, usize)>, String> {
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(format!("inode {dir_ino} is not a directory"));
        }
        for blk_num in dir_inode.phys_blocks() {
            let blk = &self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err("truncated ext4_dir_entry_2 header".into());
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                let name_len = usize::from(blk[off + 6]);
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    ));
                }
                if cur_ino != 0 {
                    if name_len == 0 || 8 + name_len > rec_len {
                        return Err("invalid ext4_dir_entry_2 name_len".into());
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

    fn insert_dir_entry(
        &mut self,
        dir_ino: u32,
        name: &str,
        child_ino: u32,
        file_type: u8,
    ) -> Result<(), String> {
        validate_name(name)?;
        let need = aligned_rec_len(name.len());
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(format!("inode {dir_ino} is not a directory"));
        }
        for blk_num in dir_inode.phys_blocks() {
            let blk = &mut self.blocks[blk_num as usize];
            let mut off = 0usize;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err("truncated ext4_dir_entry_2 header".into());
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    ));
                }
                let cur_name_len = usize::from(blk[off + 6]);
                if cur_ino != 0 && (cur_name_len == 0 || 8 + cur_name_len > rec_len) {
                    return Err("invalid ext4_dir_entry_2 name_len".into());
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
                    self.dirty_meta_blocks.insert(blk_num);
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
                        self.dirty_meta_blocks.insert(blk_num);
                        return Ok(());
                    }
                }
                off += rec_len;
            }
        }

        if !dir_inode.size.is_multiple_of(BLOCK_SIZE as u32) {
            return Err("corrupt directory inode size not aligned to block size".into());
        }
        let new_size = dir_inode
            .size
            .checked_add(BLOCK_SIZE as u32)
            .ok_or_else(|| "directory inode size overflow".to_string())?;
        let new_blocks_512 = dir_inode
            .blocks_512
            .checked_add((BLOCK_SIZE / 512) as u32)
            .ok_or_else(|| "directory inode blocks_512 overflow".to_string())?;
        let next_logical = dir_inode.size / (BLOCK_SIZE as u32);
        if let Some(last) = dir_inode.extents.last() {
            let last_end = last
                .logical_block
                .checked_add(u32::from(last.len))
                .ok_or_else(|| "directory extent logical range overflow".to_string())?;
            if next_logical < last_end {
                return Err("corrupt directory extents exceed inode size".into());
            }
        }
        let prev_dirty_meta = self.dirty_meta_blocks.clone();
        let new_extents = self.alloc_blocks(1)?;
        let new_blk = new_extents[0].phys_start;
        if let Some(last) = dir_inode.extents.last_mut()
            && last.logical_block.checked_add(u32::from(last.len)) == Some(next_logical)
            && last.phys_start.checked_add(u32::from(last.len)) == Some(new_blk)
            && last.len < EXT4_MAX_INIT_EXTENT_LEN
        {
            last.len += 1;
        } else {
            if dir_inode.extents.len() >= EXT4_MAX_INLINE_EXTENTS {
                self.rollback_unwritten_extents(&new_extents);
                self.dirty_meta_blocks = prev_dirty_meta;
                return Err("directory exceeded inline extent capacity".into());
            }
            dir_inode.extents.push(Extent {
                logical_block: next_logical,
                len: 1,
                phys_start: new_blk,
            });
        }
        dir_inode.size = new_size;
        dir_inode.blocks_512 = new_blocks_512;
        dir_inode.mtime = self.clock;
        dir_inode.ctime = self.clock;

        let blk = &mut self.blocks[new_blk as usize];
        blk.fill(0);
        put_u32(blk, 0, child_ino);
        put_u16(blk, 4, BLOCK_SIZE as u16);
        blk[6] = name.len() as u8;
        blk[7] = file_type;
        blk[8..8 + name.len()].copy_from_slice(name.as_bytes());
        self.dirty_data_blocks.insert(new_blk);
        self.write_inode(dir_ino, &dir_inode)?;
        Ok(())
    }

    fn remove_dir_entry(&mut self, dir_ino: u32, name: &str) -> Result<(u32, u8), String> {
        if name == "." || name == ".." {
            return Err("cannot remove `.` or `..`".into());
        }
        let dir_inode = self.read_inode(dir_ino)?;
        for blk_num in dir_inode.phys_blocks() {
            let blk = &mut self.blocks[blk_num as usize];
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err("truncated ext4_dir_entry_2 header".into());
                }
                let cur_ino = get_u32(blk, off);
                let rec_len = usize::from(get_u16(blk, off + 4));
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(format!(
                        "invalid ext4_dir_entry_2 rec_len={rec_len} at off={off}"
                    ));
                }
                let name_len = usize::from(blk[off + 6]);
                let file_type = blk[off + 7];
                if cur_ino != 0 && (name_len == 0 || 8 + name_len > rec_len) {
                    return Err("invalid ext4_dir_entry_2 name_len".into());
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
                    self.dirty_meta_blocks.insert(blk_num);
                    return Ok((cur_ino, file_type));
                }
                prev_off = Some(off);
                off += rec_len;
            }
        }
        Err(format!("entry `{name}` not found"))
    }

    fn resolve_path(&self, path: &str) -> Result<u32, String> {
        let comps = split_path(path)?;
        let mut cur = EXT4_ROOT_INO;
        for c in comps {
            let entry = self
                .lookup_in_dir(cur, c)?
                .ok_or_else(|| format!("path not found: {path}"))?;
            cur = entry.ino;
        }
        Ok(cur)
    }

    fn resolve_parent<'a>(&self, path: &'a str) -> Result<(u32, &'a str), String> {
        let comps = split_path(path)?;
        let Some((&leaf, parents)) = comps.split_last() else {
            return Err("cannot target root `/` directly".into());
        };
        let mut cur = EXT4_ROOT_INO;
        for c in parents {
            let entry = self
                .lookup_in_dir(cur, c)?
                .ok_or_else(|| format!("parent directory missing for {path}"))?;
            if entry.kind != EntryKind::Directory {
                return Err(format!("`{c}` is not a directory"));
            }
            cur = entry.ino;
        }
        Ok((cur, leaf))
    }

    pub fn mkdir(&mut self, path: &str) -> Result<u32, String> {
        self.ensure_writable()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        if self.lookup_in_dir(parent_ino, name)?.is_some() {
            return Err(format!("path already exists: {path}"));
        }
        let parent_before = self.read_inode(parent_ino)?;
        let Some(next_parent_links) = parent_before.links_count.checked_add(1) else {
            return Err(format!(
                "EMLINK: parent directory link count overflow for `{path}` (max {})",
                u16::MAX
            ));
        };
        let prev_dirty_meta = self.dirty_meta_blocks.clone();
        let new_ino = self.alloc_inode()?;
        let data_extents = match self.alloc_blocks(1) {
            Ok(e) => e,
            Err(err) => {
                self.free_inode(new_ino)?;
                self.dirty_meta_blocks = prev_dirty_meta;
                return Err(err);
            }
        };
        let dir_blk = data_extents[0].phys_start;
        self.init_dir_block(dir_blk, new_ino, parent_ino);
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
            extents: data_extents,
            raw: InodeDisk::fresh_raw(self.inode_size),
        };
        self.write_inode(new_ino, &dir_inode)?;
        if let Err(err) = self.insert_dir_entry(parent_ino, name, new_ino, EXT4_FT_DIR) {
            self.rollback_unwritten_extents(&dir_inode.extents);
            self.free_inode(new_ino)?;
            self.dirty_meta_blocks = prev_dirty_meta;
            return Err(err);
        }
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = next_parent_links;
        parent.mtime = self.clock;
        parent.ctime = self.clock;
        self.write_inode(parent_ino, &parent)?;
        self.sync_counters(1);
        self.sync()?;
        Ok(new_ino)
    }

    pub fn mkdir_p(&mut self, path: &str) -> Result<u32, String> {
        self.ensure_writable()?;
        let comps = split_path(path)?;
        let mut cur = EXT4_ROOT_INO;
        let mut built = String::new();
        for c in comps {
            built.push('/');
            built.push_str(c);
            match self.lookup_in_dir(cur, c)? {
                Some(e) if e.kind == EntryKind::Directory => cur = e.ino,
                Some(e) if e.kind == EntryKind::File => {
                    return Err(format!("`{built}` already exists as a regular file"));
                }
                Some(_) => return Err(format!("`{built}` already exists and is not a directory")),
                None => cur = self.mkdir(&built)?,
            }
        }
        Ok(cur)
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, String> {
        self.ensure_writable()?;
        if data.len() > (self.block_count as usize) * BLOCK_SIZE {
            return Err("file exceeds ext4 volume size".into());
        }
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        let blocks_needed = data.len().div_ceil(BLOCK_SIZE);

        let ino = if let Some(existing) = self.lookup_in_dir(parent_ino, name)? {
            if existing.kind == EntryKind::Directory {
                return Err(format!("`{path}` is a directory"));
            }
            if existing.kind != EntryKind::File {
                return Err(format!("`{path}` is not a regular file"));
            }
            if existing.ino < EXT4_GOOD_OLD_FIRST_INO {
                return Err(format!(
                    "refusing to overwrite reserved inode {} at `{path}`",
                    existing.ino
                ));
            }
            let mut inode = self.read_inode(existing.ino)?;
            if !inode.is_reg() {
                return Err(format!(
                    "`{path}` inode {} is not a regular file",
                    existing.ino
                ));
            }
            // Out-of-place allocation only: if there is not enough free space for the new
            // version beside the old one, fail closed as full disk and change nothing.
            let new_extents = self.alloc_blocks(blocks_needed)?;
            let old_extents = std::mem::take(&mut inode.extents);
            self.free_extents_deferred(&old_extents);
            self.write_data_into_extents(&new_extents, data);
            inode.size = data.len() as u32;
            inode.blocks_512 = (blocks_needed * (BLOCK_SIZE / 512)) as u32;
            inode.mtime = self.clock;
            inode.ctime = self.clock;
            inode.extents = new_extents;
            self.write_inode(existing.ino, &inode)?;
            existing.ino
        } else {
            let prev_dirty_meta = self.dirty_meta_blocks.clone();
            let new_ino = self.alloc_inode()?;
            let new_extents = match self.alloc_blocks(blocks_needed) {
                Ok(e) => e,
                Err(err) => {
                    self.free_inode(new_ino)?;
                    self.dirty_meta_blocks = prev_dirty_meta;
                    return Err(err);
                }
            };
            self.write_data_into_extents(&new_extents, data);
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
                extents: new_extents,
                raw: InodeDisk::fresh_raw(self.inode_size),
            };
            self.write_inode(new_ino, &inode)?;
            if let Err(err) = self.insert_dir_entry(parent_ino, name, new_ino, EXT4_FT_REG_FILE) {
                self.rollback_unwritten_extents(&inode.extents);
                self.free_inode(new_ino)?;
                self.dirty_meta_blocks = prev_dirty_meta;
                return Err(err);
            }
            new_ino
        };
        self.sync_counters(0);
        self.sync()?;
        Ok(ino)
    }

    pub fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, String> {
        self.ensure_writable()?;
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
                self.dirty_data_blocks.insert(blk_num);
            }
        }
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        self.ensure_session_healthy()?;
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        if !inode.is_reg() {
            return Err(format!("`{path}` is not a regular file"));
        }
        let max_bytes = (self.block_count as usize) * BLOCK_SIZE;
        let total = inode.size as usize;
        if total > max_bytes {
            return Err(format!(
                "inode {ino} size {total} exceeds volume capacity {max_bytes}"
            ));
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

    pub fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, String> {
        self.ensure_session_healthy()?;
        let ino = self.resolve_path(path)?;
        let mut entries: Vec<Ext4DirEntry> = self
            .read_dir_entries_from_inode(ino)?
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn stat(&self, path: &str) -> Result<Ext4Stat, String> {
        self.ensure_session_healthy()?;
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        let kind = mode_to_entry_kind(inode.mode);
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

    pub fn inode_mtime(&self, path: &str) -> Result<u32, String> {
        self.ensure_session_healthy()?;
        let ino = self.resolve_path(path)?;
        Ok(self.read_inode(ino)?.mtime)
    }

    /// Set the access, change and modification time of an inode. Only their bytes change, so
    /// what this shell does not know of an inode stays.
    pub fn set_mtime(&mut self, path: &str, timestamp: u32) -> Result<(), String> {
        self.ensure_writable()?;
        let ino = self.resolve_path(path)?;
        self.read_inode(ino)?;
        let (blk, off) = self.inode_location(ino)?;
        let inode_size = self.inode_size;
        let inode = &mut self.blocks[blk as usize][off..off + inode_size];
        for at in [0x08, 0x0C, 0x10] {
            put_u32(inode, at, timestamp);
        }
        // `i_extra_isize` says how much of the second half is in use. The nanoseconds and high
        // bits of the three times are there.
        if inode_size >= 0x82 {
            let used = 0x80 + usize::from(get_u16(inode, 0x80));
            for at in [0x84, 0x88, 0x8C] {
                if at + 4 <= used.min(inode_size) {
                    put_u32(inode, at, 0);
                }
            }
        }
        self.dirty_meta_blocks.insert(blk);
        self.clock = self.clock.max(timestamp);
        put_u32(
            &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024],
            0x30,
            self.clock,
        );
        self.dirty_meta_blocks.insert(0);
        self.sync()?;
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), String> {
        self.ensure_writable()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        let Some(entry) = self.lookup_in_dir(parent_ino, name)? else {
            return Err(format!("no such file: {path}"));
        };
        if entry.kind == EntryKind::Directory {
            return Err(format!("`{path}` is a directory; use rmdir"));
        }
        if entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(format!(
                "refusing to unlink reserved inode {} at `{path}`",
                entry.ino
            ));
        }
        let mut inode = self.read_inode(entry.ino)?;
        if !inode.is_reg() {
            return Err(format!(
                "`{path}` inode {} is not a regular file",
                entry.ino
            ));
        }
        let _ = self.remove_dir_entry(parent_ino, name)?;
        if inode.links_count > 1 {
            inode.links_count -= 1;
            inode.ctime = self.clock;
            self.write_inode(entry.ino, &inode)?;
        } else {
            self.free_extents_deferred(&inode.extents);
            self.free_inode(entry.ino)?;
        }
        self.sync_counters(0);
        self.sync()?;
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), String> {
        self.ensure_writable()?;
        let (parent_ino, name) = self.resolve_parent(path)?;
        let Some(entry) = self.lookup_in_dir(parent_ino, name)? else {
            return Err(format!("no such directory: {path}"));
        };
        if entry.kind != EntryKind::Directory {
            return Err(format!("`{path}` is not a directory"));
        }
        if entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(format!(
                "refusing to rmdir reserved inode {} at `{path}`",
                entry.ino
            ));
        }
        let inode = self.read_inode(entry.ino)?;
        if !inode.is_dir() {
            return Err(format!("`{path}` inode {} is not a directory", entry.ino));
        }
        let children = self.read_dir_entries_from_inode(entry.ino)?;
        if children.iter().any(|e| e.name != "." && e.name != "..") {
            return Err(format!("directory not empty: {path}"));
        }
        let _ = self.remove_dir_entry(parent_ino, name)?;
        self.free_extents_deferred(&inode.extents);
        self.free_inode(entry.ino)?;
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_sub(1);
        self.write_inode(parent_ino, &parent)?;
        self.sync_counters(-1);
        self.sync()?;
        Ok(())
    }

    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), String> {
        self.ensure_writable()?;
        let (src_parent, src_name) = self.resolve_parent(src)?;
        let (dst_parent, dst_name) = self.resolve_parent(dst)?;
        validate_name(dst_name)?;
        let Some(src_entry) = self.lookup_in_dir(src_parent, src_name)? else {
            return Err(format!("source not found: {src}"));
        };
        if src_entry.ino < EXT4_GOOD_OLD_FIRST_INO {
            return Err(format!(
                "refusing to rename reserved inode {} at `{src}`",
                src_entry.ino
            ));
        }
        let src_inode = self.read_inode(src_entry.ino)?;
        if (src_entry.kind == EntryKind::Directory && !src_inode.is_dir())
            || (src_entry.kind == EntryKind::File && !src_inode.is_reg())
        {
            return Err(format!(
                "source `{src}` inode {} mode mismatches directory entry type",
                src_entry.ino
            ));
        }
        if src_parent == dst_parent && src_name == dst_name {
            return Ok(());
        }
        if src_entry.kind == EntryKind::Directory {
            let mut walk = dst_parent;
            let mut seen = BTreeSet::new();
            loop {
                if walk == src_entry.ino {
                    return Err("cannot move directory into its own descendant".into());
                }
                if !seen.insert(walk) {
                    return Err("directory `..` cycle detected during rename".into());
                }
                if walk == EXT4_ROOT_INO {
                    break;
                }
                let parent_entry = self
                    .lookup_in_dir(walk, "..")?
                    .ok_or_else(|| "missing `..` entry".to_string())?;
                walk = parent_entry.ino;
            }
        }
        let file_type = match src_entry.kind {
            EntryKind::Directory => EXT4_FT_DIR,
            EntryKind::File => EXT4_FT_REG_FILE,
            EntryKind::Special(_) => {
                return Err(format!("source `{src}` has unsupported ext4 entry type"));
            }
        };
        let dotdot_loc = if src_entry.kind == EntryKind::Directory && src_parent != dst_parent {
            Some(
                self.find_dir_entry_offset(src_entry.ino, "..")?
                    .ok_or_else(|| "missing `..` entry in moved directory".to_string())?,
            )
        } else {
            None
        };
        let next_dst_parent_links = if dotdot_loc.is_some() {
            let dst_p = self.read_inode(dst_parent)?;
            Some(dst_p.links_count.checked_add(1).ok_or_else(|| {
                format!(
                    "EMLINK: destination directory link count overflow for `{dst}` (max {})",
                    u16::MAX
                )
            })?)
        } else {
            None
        };
        let replaced_dst = if let Some(existing_dst) = self.lookup_in_dir(dst_parent, dst_name)? {
            if existing_dst.ino == src_entry.ino {
                // POSIX rename(2): if old and new refer to the same inode, do nothing.
                return Ok(());
            }
            if existing_dst.kind == EntryKind::Directory {
                return Err(format!("cannot overwrite existing directory `{dst}`"));
            }
            if src_entry.kind == EntryKind::Directory {
                return Err(format!(
                    "cannot replace regular file `{dst}` with directory"
                ));
            }
            if existing_dst.ino < EXT4_GOOD_OLD_FIRST_INO {
                return Err(format!(
                    "refusing to overwrite reserved inode {} at `{dst}`",
                    existing_dst.ino
                ));
            }
            let old_inode = self.read_inode(existing_dst.ino)?;
            if !old_inode.is_reg() {
                return Err(format!(
                    "destination `{dst}` inode {} is not a regular file",
                    existing_dst.ino
                ));
            }
            let (dst_blk, dst_off) = self
                .find_dir_entry_offset(dst_parent, dst_name)?
                .ok_or_else(|| "missing destination directory entry".to_string())?;
            put_u32(&mut self.blocks[dst_blk as usize], dst_off, src_entry.ino);
            self.dirty_meta_blocks.insert(dst_blk);
            Some((existing_dst.ino, old_inode))
        } else {
            // Insert destination entry BEFORE unlinking source so ENOSPC or extent-limit
            // failure on growing `dst_parent` never orphans `src_entry.ino`!
            self.insert_dir_entry(dst_parent, dst_name, src_entry.ino, file_type)?;
            None
        };
        let _ = self.remove_dir_entry(src_parent, src_name)?;
        if let Some((old_ino, mut old_inode)) = replaced_dst {
            if old_inode.links_count > 1 {
                old_inode.links_count -= 1;
                old_inode.ctime = self.clock;
                self.write_inode(old_ino, &old_inode)?;
            } else {
                self.free_extents_deferred(&old_inode.extents);
                self.free_inode(old_ino)?;
            }
        }
        if let Some((dotdot_blk, dotdot_off)) = dotdot_loc {
            put_u32(
                &mut self.blocks[dotdot_blk as usize],
                dotdot_off,
                dst_parent,
            );
            self.dirty_meta_blocks.insert(dotdot_blk);
            let mut old_p = self.read_inode(src_parent)?;
            old_p.links_count = old_p.links_count.saturating_sub(1);
            self.write_inode(src_parent, &old_p)?;
            let mut new_p = self.read_inode(dst_parent)?;
            new_p.links_count = next_dst_parent_links.unwrap_or(new_p.links_count);
            self.write_inode(dst_parent, &new_p)?;
        }
        self.sync_counters(0);
        self.sync()?;
        Ok(())
    }

    fn fsck_inspect_inner(&self, check_state_flags: bool) -> (Ext4FsckReport, Vec<String>) {
        let mut findings = Vec::new();
        let sb = &self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        let name_end = sb[0x78..0x88].iter().position(|&b| b == 0).unwrap_or(16);
        let volume_name = String::from_utf8_lossy(&sb[0x78..0x78 + name_end]).to_string();
        let sb_inodes = get_u32(sb, 0x00);
        let sb_blocks = get_u32(sb, 0x04);
        let sb_r_blocks = get_u32(sb, 0x08);
        let sb_free_blocks = get_u32(sb, 0x0C);
        let sb_free_inodes = get_u32(sb, 0x10);
        let sb_log_block_size = get_u32(sb, 0x18);
        let sb_log_cluster_size = get_u32(sb, 0x1C);
        let sb_blocks_per_group = get_u32(sb, 0x20);
        let sb_clusters_per_group = get_u32(sb, 0x24);
        let sb_state = get_u16(sb, EXT4_SB_STATE_OFFSET);
        let sb_last_orphan = get_u32(sb, 0xE8);
        let bg = &self.blocks[BGDT_BLOCK as usize];
        let bg_free_blocks = u32::from(get_u16(bg, 0x0C));
        let bg_free_inodes = u32::from(get_u16(bg, 0x0E));
        let bg_used_dirs = get_u16(bg, 0x10);

        if let Err(err) = self.ensure_session_healthy() {
            findings.push(err);
            let report = Ext4FsckReport {
                volume_name,
                block_count: self.block_count,
                inode_count: self.inode_count,
                free_blocks: 0,
                free_inodes: 0,
                used_dirs: bg_used_dirs,
                reachable_files: 0,
                reachable_dirs: 0,
                valid: false,
            };
            return (report, findings);
        }

        if get_u16(sb, 0x38) != EXT4_MAGIC {
            findings.push("bad magic".into());
            let report = Ext4FsckReport {
                volume_name,
                block_count: self.block_count,
                inode_count: self.inode_count,
                free_blocks: 0,
                free_inodes: 0,
                used_dirs: bg_used_dirs,
                reachable_files: 0,
                reachable_dirs: 0,
                valid: false,
            };
            return (report, findings);
        }

        if sb_blocks != self.block_count || sb_inodes != self.inode_count {
            findings.push("superblock block/inode count mismatch".into());
        }
        if sb_r_blocks > sb_blocks {
            findings.push(format!(
                "superblock s_r_blocks_count_lo ({sb_r_blocks}) exceeds s_blocks_count_lo ({sb_blocks})"
            ));
        }
        if sb_log_cluster_size != sb_log_block_size {
            findings.push(format!(
                "superblock s_log_cluster_size ({sb_log_cluster_size}) disagrees with s_log_block_size ({sb_log_block_size})"
            ));
        }
        if sb_clusters_per_group != sb_blocks_per_group {
            findings.push(format!(
                "superblock s_clusters_per_group ({sb_clusters_per_group}) disagrees with s_blocks_per_group ({sb_blocks_per_group})"
            ));
        }
        if sb_last_orphan != 0 {
            findings.push(format!(
                "superblock s_last_orphan ({sb_last_orphan}) indicates unrecovered orphan inode list"
            ));
        }
        if check_state_flags {
            if (sb_state & EXT4_ERROR_FS) != 0 {
                findings.push("superblock s_state has EXT4_ERROR_FS set".into());
            }
            if (sb_state & EXT4_ORPHAN_FS) != 0 {
                findings.push("superblock s_state has EXT4_ORPHAN_FS set".into());
            }
        }
        if sb_free_blocks != bg_free_blocks || sb_free_inodes != bg_free_inodes {
            findings.push("superblock and BGDT free counters disagree".into());
        }

        let first_data = self.first_data_block_num();
        let mut claimed_blocks: BTreeSet<u32> = (0..first_data).collect();
        let mut claimed_inodes: BTreeSet<u32> = (1..EXT4_GOOD_OLD_FIRST_INO).collect();
        let mut validated_non_dir_modes: BTreeMap<u32, u16> = BTreeMap::new();
        let mut expected_links: BTreeMap<u32, u64> = BTreeMap::new();
        let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
        let mut queued_dirs: BTreeSet<u32> = BTreeSet::from([EXT4_ROOT_INO]);
        let mut reported_dir_cycles: BTreeSet<u32> = BTreeSet::new();
        let mut reachable_files = 0usize;
        let mut reachable_dirs = 0usize;

        let mut stack: Vec<(u32, u32)> = vec![(EXT4_ROOT_INO, EXT4_ROOT_INO)];
        while let Some((dir_ino, expected_parent)) = stack.pop() {
            if !visited_dirs.insert(dir_ino) {
                continue;
            }
            reachable_dirs = reachable_dirs.saturating_add(1);
            claimed_inodes.insert(dir_ino);
            let inode = match self.read_inode_raw(dir_ino) {
                Ok(inode) => inode,
                Err(err) => {
                    findings.push(err);
                    continue;
                }
            };
            if !inode.is_dir() {
                findings.push(format!("expected directory inode {dir_ino}"));
                continue;
            }
            if inode.dtime != 0 {
                findings.push(format!(
                    "in-use directory inode {dir_ino} has non-zero i_dtime={}",
                    inode.dtime
                ));
            }
            if self.inode_size >= 0x82 {
                let extra_isize = get_u16(&inode.raw, 0x80);
                let max_extra = self.inode_size - EXT4_GOOD_OLD_INODE_SIZE;
                if usize::from(extra_isize) > max_extra || (extra_isize & 3) != 0 {
                    findings.push(format!(
                        "directory inode {dir_ino} has invalid i_extra_isize={extra_isize}"
                    ));
                }
            }
            let mut expected_logical = 0u32;
            for ext in &inode.extents {
                if ext.logical_block != expected_logical {
                    findings.push(format!(
                        "directory inode {dir_ino} extent hole or offset mismatch: logical_block={} expected={expected_logical}",
                        ext.logical_block
                    ));
                    break;
                }
                match ext.logical_block.checked_add(u32::from(ext.len)) {
                    Some(next) => expected_logical = next,
                    None => {
                        findings.push(format!("directory inode {dir_ino} extent logical overflow"));
                        break;
                    }
                }
            }
            let dir_pblocks = inode.phys_blocks();
            if u32::try_from(dir_pblocks.len().saturating_mul(BLOCK_SIZE / 512)).unwrap_or(u32::MAX)
                != inode.blocks_512
            {
                findings.push(format!("directory inode {dir_ino} i_blocks_lo mismatch"));
            }
            if (inode.size as usize) != dir_pblocks.len().saturating_mul(BLOCK_SIZE) {
                findings.push(format!("directory inode {dir_ino} size mismatch"));
            }
            if let Some(&blk0_num) = dir_pblocks.first()
                && blk0_num >= first_data
                && blk0_num < self.block_count
            {
                let blk0 = &self.blocks[blk0_num as usize];
                let first_ino = get_u32(blk0, 0);
                let first_rec = usize::from(get_u16(blk0, 4));
                let first_nlen = usize::from(blk0[6]);
                let first_ft = blk0[7];
                let dot_ok = first_ino == dir_ino
                    && first_rec >= 12
                    && first_rec.is_multiple_of(4)
                    && first_rec < BLOCK_SIZE
                    && first_nlen == 1
                    && (first_ft == EXT4_FT_DIR || first_ft == EXT4_FT_UNKNOWN)
                    && blk0[8] == b'.';
                if !dot_ok {
                    findings.push(format!(
                        "directory inode {dir_ino} entry 0 of block 0 must be `.`"
                    ));
                } else {
                    let off2 = first_rec;
                    let dotdot_ok = if off2 + 12 <= BLOCK_SIZE {
                        let sec_ino = get_u32(blk0, off2);
                        let sec_rec = usize::from(get_u16(blk0, off2 + 4));
                        let sec_nlen = usize::from(blk0[off2 + 6]);
                        let sec_ft = blk0[off2 + 7];
                        sec_ino == expected_parent
                            && sec_rec >= 12
                            && sec_rec.is_multiple_of(4)
                            && off2 + sec_rec <= BLOCK_SIZE
                            && sec_nlen == 2
                            && (sec_ft == EXT4_FT_DIR || sec_ft == EXT4_FT_UNKNOWN)
                            && &blk0[off2 + 8..off2 + 10] == b".."
                    } else {
                        false
                    };
                    if !dotdot_ok {
                        findings.push(format!(
                            "directory inode {dir_ino} entry 1 of block 0 must be `..`"
                        ));
                    }
                }
            }
            for blk in dir_pblocks {
                if blk < first_data || blk >= self.block_count {
                    findings.push(format!(
                        "directory inode {dir_ino} references out-of-range block {blk}"
                    ));
                } else if !claimed_blocks.insert(blk) {
                    findings.push(format!("double-allocated block {blk}"));
                }
            }
            let entries = match self.read_raw_dir_entries_from_inode_disk(dir_ino, &inode) {
                Ok(entries) => entries,
                Err(err) => {
                    findings.push(err);
                    continue;
                }
            };
            let mut saw_dot = false;
            let mut saw_dotdot = false;
            let mut seen_names: BTreeSet<String> = BTreeSet::new();
            for (idx, e) in entries.into_iter().enumerate() {
                if !seen_names.insert(e.name.clone()) {
                    findings.push(format!(
                        "duplicate directory entry `{}` in inode {dir_ino}",
                        e.name
                    ));
                }
                if e.name == "." {
                    if idx != 0 {
                        findings.push(format!(
                            "misplaced `.` entry at index {idx} in directory inode {dir_ino}"
                        ));
                    }
                    if e.kind != EntryKind::Directory {
                        findings.push(format!("bad `.` file_type in directory inode {dir_ino}"));
                    }
                    if e.ino != dir_ino {
                        findings.push("bad `.` target".into());
                    }
                    saw_dot = true;
                    let count = expected_links.entry(dir_ino).or_insert(0);
                    *count = count.saturating_add(1);
                } else if e.name == ".." {
                    if idx != 1 {
                        findings.push(format!(
                            "misplaced `..` entry at index {idx} in directory inode {dir_ino}"
                        ));
                    }
                    if e.kind != EntryKind::Directory {
                        findings.push(format!("bad `..` file_type in directory inode {dir_ino}"));
                    }
                    if e.ino != expected_parent {
                        findings.push("bad `..` target".into());
                    }
                    saw_dotdot = true;
                    let count = expected_links.entry(expected_parent).or_insert(0);
                    *count = count.saturating_add(1);
                } else {
                    let count = expected_links.entry(e.ino).or_insert(0);
                    *count = count.saturating_add(1);
                    match e.kind {
                        EntryKind::Directory => {
                            if e.ino != EXT4_ROOT_INO && e.ino < EXT4_GOOD_OLD_FIRST_INO {
                                findings.push(format!(
                                    "directory entry `{}` references reserved inode {}",
                                    e.name, e.ino
                                ));
                                continue;
                            }
                            if queued_dirs.insert(e.ino) {
                                stack.push((e.ino, dir_ino));
                            } else if reported_dir_cycles.insert(e.ino) {
                                findings
                                    .push(format!("directory cycle detected at inode {}", e.ino));
                            }
                        }
                        EntryKind::File | EntryKind::Special(_) => {
                            if e.ino < EXT4_GOOD_OLD_FIRST_INO {
                                findings.push(format!(
                                    "directory entry `{}` references reserved inode {}",
                                    e.name, e.ino
                                ));
                                continue;
                            }
                            if let Some(&mode) = validated_non_dir_modes.get(&e.ino) {
                                if !file_type_matches_mode(e.file_type, mode) {
                                    findings.push(format!(
                                        "directory entry `{}` file_type={} disagrees with inode {} mode 0x{mode:04x}",
                                        e.name, e.file_type, e.ino
                                    ));
                                }
                                continue;
                            }
                            let newly_claimed = claimed_inodes.insert(e.ino);
                            let einode = match self.read_inode_raw(e.ino) {
                                Ok(einode) => einode,
                                Err(err) => {
                                    if err.contains(&format!("inode {}", e.ino)) {
                                        findings.push(err);
                                    } else {
                                        findings.push(format!("inode {}: {err}", e.ino));
                                    }
                                    continue;
                                }
                            };
                            if !file_type_matches_mode(e.file_type, einode.mode) {
                                findings.push(format!(
                                    "directory entry `{}` file_type={} disagrees with inode {} mode 0x{:04x}",
                                    e.name, e.file_type, e.ino, einode.mode
                                ));
                                continue;
                            }
                            if !newly_claimed {
                                continue;
                            }
                            if einode.is_reg() {
                                reachable_files = reachable_files.saturating_add(1);
                            }
                            if einode.dtime != 0 {
                                findings.push(format!(
                                    "in-use file inode {} has non-zero i_dtime={}",
                                    e.ino, einode.dtime
                                ));
                            }
                            if self.inode_size >= 0x82 {
                                let extra_isize = get_u16(&einode.raw, 0x80);
                                let max_extra = self.inode_size - EXT4_GOOD_OLD_INODE_SIZE;
                                if usize::from(extra_isize) > max_extra || (extra_isize & 3) != 0 {
                                    findings.push(format!(
                                        "file inode {} has invalid i_extra_isize={extra_isize}",
                                        e.ino
                                    ));
                                }
                            }
                            let mode_type = einode.mode & 0xF000;
                            let i_size_high = get_u32(&einode.raw, 0x6C);
                            let has_extents_fl = (einode.flags & EXT4_EXTENTS_FL) != 0;
                            if einode.is_reg() {
                                let max_file_blocks =
                                    u64::from(einode.size).div_ceil(BLOCK_SIZE as u64);
                                for ext in &einode.extents {
                                    let ext_end = u64::from(ext.logical_block) + u64::from(ext.len);
                                    if ext_end > max_file_blocks {
                                        findings.push(format!(
                                            "file inode {} extent {}..{ext_end} exceeds i_size ({} bytes)",
                                            e.ino, ext.logical_block, einode.size
                                        ));
                                        break;
                                    }
                                }
                                let pblocks = einode.phys_blocks();
                                if u32::try_from(pblocks.len().saturating_mul(BLOCK_SIZE / 512))
                                    .unwrap_or(u32::MAX)
                                    != einode.blocks_512
                                {
                                    findings.push(format!("inode {} i_blocks_lo mismatch", e.ino));
                                }
                                for blk in pblocks {
                                    if blk < first_data || blk >= self.block_count {
                                        findings.push(format!(
                                            "file inode {} references out-of-range block {blk}",
                                            e.ino
                                        ));
                                    } else if !claimed_blocks.insert(blk) {
                                        findings.push(format!("double-allocated data block {blk}"));
                                    }
                                }
                            } else if mode_type == EXT4_S_IFLNK {
                                if einode.size == 0 {
                                    findings
                                        .push(format!("symlink inode {} has zero i_size", e.ino));
                                }
                                if i_size_high != 0 {
                                    findings.push(format!(
                                        "symlink inode {} has non-zero i_size_high={i_size_high}",
                                        e.ino
                                    ));
                                }
                                if !has_extents_fl {
                                    if einode.size >= 60 {
                                        findings.push(format!(
                                            "inline symlink inode {} i_size ({}) must be less than 60 bytes",
                                            e.ino, einode.size
                                        ));
                                    } else if einode.size > 0
                                        && einode.raw[0x28..0x28 + (einode.size as usize)]
                                            .contains(&0)
                                    {
                                        findings.push(format!(
                                            "inline symlink inode {} target bytes missing or contain NUL",
                                            e.ino
                                        ));
                                    }
                                    if einode.blocks_512 != 0 {
                                        findings
                                            .push(format!("inode {} i_blocks_lo mismatch", e.ino));
                                    }
                                } else {
                                    let needed_blocks =
                                        u64::from(einode.size).div_ceil(BLOCK_SIZE as u64);
                                    let mut expected_logical = 0u64;
                                    let mut contiguous_ok = true;
                                    for ext in &einode.extents {
                                        if u64::from(ext.logical_block) != expected_logical {
                                            findings.push(format!(
                                                "symlink inode {} extent hole or offset mismatch: logical_block={} expected={expected_logical}",
                                                e.ino, ext.logical_block
                                            ));
                                            contiguous_ok = false;
                                            break;
                                        }
                                        expected_logical =
                                            expected_logical.saturating_add(u64::from(ext.len));
                                    }
                                    if contiguous_ok && expected_logical != needed_blocks {
                                        findings.push(format!(
                                            "symlink inode {} extents cover {expected_logical} blocks, expected {needed_blocks} for i_size={}",
                                            e.ino, einode.size
                                        ));
                                    }
                                    let pblocks = einode.phys_blocks();
                                    if u32::try_from(pblocks.len().saturating_mul(BLOCK_SIZE / 512))
                                        .unwrap_or(u32::MAX)
                                        != einode.blocks_512
                                    {
                                        findings
                                            .push(format!("inode {} i_blocks_lo mismatch", e.ino));
                                    }
                                    let mut all_blocks_valid = true;
                                    for &blk in &pblocks {
                                        if blk < first_data || blk >= self.block_count {
                                            all_blocks_valid = false;
                                            findings.push(format!(
                                                "symlink inode {} references out-of-range block {blk}",
                                                e.ino
                                            ));
                                        } else if !claimed_blocks.insert(blk) {
                                            findings
                                                .push(format!("double-allocated data block {blk}"));
                                        }
                                    }
                                    if contiguous_ok
                                        && all_blocks_valid
                                        && expected_logical == needed_blocks
                                        && einode.size > 0
                                    {
                                        let mut remaining = einode.size as usize;
                                        for &blk in &pblocks {
                                            let take = remaining.min(BLOCK_SIZE);
                                            if self.blocks[blk as usize][..take].contains(&0) {
                                                findings.push(format!(
                                                    "symlink inode {} target bytes missing or contain NUL",
                                                    e.ino
                                                ));
                                                break;
                                            }
                                            remaining -= take;
                                            if remaining == 0 {
                                                break;
                                            }
                                        }
                                    }
                                }
                            } else {
                                if einode.size != 0 || i_size_high != 0 {
                                    findings.push(format!(
                                        "special inode {} must have zero size (i_size={}, i_size_high={i_size_high})",
                                        e.ino, einode.size
                                    ));
                                }
                                if has_extents_fl || !einode.extents.is_empty() {
                                    findings.push(format!(
                                        "special inode {} must not have extents (flags=0x{:08x}, extents={})",
                                        e.ino,
                                        einode.flags,
                                        einode.extents.len()
                                    ));
                                }
                                if einode.blocks_512 != 0 {
                                    findings.push(format!(
                                        "special inode {} must have zero blocks (i_blocks_lo={})",
                                        e.ino, einode.blocks_512
                                    ));
                                }
                            }
                            validated_non_dir_modes.insert(e.ino, einode.mode);
                        }
                    }
                }
            }
            if !saw_dot || !saw_dotdot {
                findings.push(format!("directory inode {dir_ino} missing `.` or `..`"));
            }
        }

        for b in 0..self.block_count {
            let bit = self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b);
            let claimed = claimed_blocks.contains(&b);
            if bit != claimed {
                findings.push(format!(
                    "block bitmap mismatch at block {b}: bitmap={bit} reachable={claimed}"
                ));
            }
        }
        for b in self.block_count..EXT4_BLOCKS_PER_GROUP {
            if !self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b) {
                findings.push(format!("block bitmap padding bit {b} is unset"));
                break;
            }
        }
        for ino in 1..=self.inode_count {
            let bit = self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1);
            let claimed = claimed_inodes.contains(&ino);
            if bit != claimed {
                findings.push(format!(
                    "inode bitmap mismatch at inode {ino}: bitmap={bit} reachable={claimed}"
                ));
            }
        }
        for bit in self.inode_count..EXT4_BLOCKS_PER_GROUP {
            if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, bit) {
                findings.push(format!("inode bitmap padding bit {bit} is unset"));
                break;
            }
        }
        for (&ino, &exp_links) in &expected_links {
            match self.read_inode_raw(ino) {
                Ok(inode) => {
                    if u64::from(inode.links_count) != exp_links {
                        findings.push(format!(
                            "inode {ino} link count mismatch: on-disk={} expected={exp_links}",
                            inode.links_count
                        ));
                    }
                }
                Err(err) => findings.push(err),
            }
        }
        if usize::from(bg_used_dirs) != reachable_dirs {
            findings.push(format!(
                "bg_used_dirs_count_lo mismatch: on-disk={bg_used_dirs} expected={reachable_dirs}"
            ));
        }
        let actual_free_blocks = self.count_free_blocks();
        let actual_free_inodes = self.count_free_inodes();
        if sb_free_blocks != actual_free_blocks || sb_free_inodes != actual_free_inodes {
            findings.push(format!(
                "free counter mismatch: sb=({sb_free_blocks},{sb_free_inodes}) actual=({actual_free_blocks},{actual_free_inodes})"
            ));
        }

        let report = Ext4FsckReport {
            volume_name,
            block_count: self.block_count,
            inode_count: self.inode_count,
            free_blocks: actual_free_blocks,
            free_inodes: actual_free_inodes,
            used_dirs: bg_used_dirs,
            reachable_files,
            reachable_dirs,
            valid: findings.is_empty(),
        };
        (report, findings)
    }

    fn fsck_structural_findings(&self) -> Vec<String> {
        self.fsck_inspect_inner(false).1
    }

    /// Return every consistency finding discovered across the ext4 image (including
    /// `EXT4_ERROR_FS` and `EXT4_ORPHAN_FS` superblock flags and ended-session failures).
    pub fn fsck_findings(&self) -> Vec<String> {
        self.fsck_inspect_inner(true).1
    }

    pub fn fsck_validate(&self) -> Result<Ext4FsckReport, String> {
        self.ensure_session_healthy()?;
        let (report, findings) = self.fsck_inspect_inner(true);
        if let Some(first) = findings.into_iter().next() {
            return Err(first);
        }
        Ok(report)
    }
}

fn deterministic_uuid_v4(volume_name: &str, block_count: u32) -> [u8; 16] {
    let mut h1: u64 = 0xCBF2_9CE4_8422_2325;
    let mut h2: u64 = 0x8422_2325_CBF2_9CE4;
    for &b in volume_name.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01B3);
        h2 = h2.wrapping_add(u64::from(b)).rotate_left(13);
        h2 = h2.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    h1 ^= u64::from(block_count);
    h2 ^= u64::from(block_count).rotate_left(17);
    let mut uuid = [0u8; 16];
    uuid[0..8].copy_from_slice(&h1.to_le_bytes());
    uuid[8..16].copy_from_slice(&h2.to_le_bytes());
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;
    uuid
}

fn split_path(path: &str) -> Result<Vec<&str>, String> {
    if !path.starts_with('/') {
        return Err(format!("ext4 path must be absolute: `{path}`"));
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

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains(['/', '\0'])
    {
        return Err(format!("invalid ext4 entry name `{name}`"));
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Decoding an inode with all unknown bytes set, changing only `size`, and
    /// re-encoding must leave every byte outside `0x04..0x08` identical for both 128- and
    /// 256-byte inodes.
    #[test]
    fn inode_encode_preserves_unknown_bytes_for_128_and_256() {
        for inode_size in [EXT4_GOOD_OLD_INODE_SIZE, EXT4_INODE_SIZE] {
            for (is_dir, mode) in [(false, EXT4_MODE_FILE), (true, EXT4_MODE_DIR)] {
                let mut before = vec![0u8; inode_size];
                for (idx, byte) in before.iter_mut().enumerate() {
                    *byte = (idx.wrapping_mul(37).wrapping_add(11) as u8) | 1;
                }
                put_u16(&mut before, 0x00, mode);
                put_u32(&mut before, 0x04, 123);
                // Keep unknown flag bits set alongside `EXT4_EXTENTS_FL`.
                let flags = get_u32(&before, 0x20) | EXT4_EXTENTS_FL;
                put_u32(&mut before, 0x20, flags);
                // External extended attribute blocks (`i_file_acl_lo`) are refused on decode.
                put_u32(&mut before, 0x68, 0);
                if !is_dir {
                    // Regular files require `i_size_high == 0`; directories keep `i_dir_acl` non-zero.
                    put_u32(&mut before, 0x6C, 0);
                }
                // Populate a valid 1-entry inline extent header while keeping `eh_generation`
                // (`0x30..0x34`) and unused extent slots (`0x40..0x64`) non-zero.
                let eb = 0x28;
                put_u16(&mut before, eb, EXT4_EXTENT_MAGIC);
                put_u16(&mut before, eb + 2, 1);
                put_u16(&mut before, eb + 4, EXT4_MAX_INLINE_EXTENTS as u16);
                put_u16(&mut before, eb + 6, 0);
                let ext0 = eb + 12;
                put_u32(&mut before, ext0, 0);
                put_u16(&mut before, ext0 + 4, 1);
                put_u16(&mut before, ext0 + 6, 0);
                put_u32(&mut before, ext0 + 8, 20);
                if inode_size >= 0x82 {
                    // Non-default `i_extra_isize` (36 instead of 32) must also survive untouched.
                    put_u16(&mut before, 0x80, 36);
                }

                let mut decoded = InodeDisk::decode(&before).expect("decode populated inode");
                decoded.size = 456;
                let after = decoded.encode().expect("encode updated inode");

                assert_eq!(after.len(), inode_size);
                assert_eq!(&after[0x04..0x08], &456u32.to_le_bytes());
                let changed: Vec<usize> = (0..inode_size)
                    .filter(|&i| !(0x04..0x08).contains(&i) && before[i] != after[i])
                    .collect();
                assert!(
                    changed.is_empty(),
                    "inode_size={inode_size} is_dir={is_dir}: unexpected byte changes outside size: {changed:?}"
                );
            }
        }

        // Refusal: an inode buffer shorter than 128 bytes is rejected.
        let truncated = vec![0xFFu8; EXT4_GOOD_OLD_INODE_SIZE - 1];
        assert!(InodeDisk::decode(&truncated).is_err());
    }

    fn test_read_s_state(path: &Path) -> u16 {
        let bytes = std::fs::read(path).expect("read image bytes");
        let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    }

    fn test_write_s_state(path: &Path, val: u16) {
        let mut bytes = std::fs::read(path).expect("read image bytes");
        let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
        bytes[off..off + 2].copy_from_slice(&val.to_le_bytes());
        std::fs::write(path, &bytes).expect("write image bytes");
    }

    /// Repair 1 (#60285): an I/O error in the middle of writing dirty blocks must leave
    /// `EXT4_VALID_FS` cleared on drop so the next open runs `fsck_findings()`, rather than
    /// marking a half-written image clean.
    #[test]
    fn failed_mid_write_keeps_valid_fs_cleared_and_forces_check_on_reopen() {
        let img = std::env::temp_dir().join(format!(
            "fos-ext4-mid-write-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img));
        {
            let mut vol = Ext4Volume::create_file(&img, 64, "midfail").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        assert_ne!(test_read_s_state(&img) & EXT4_VALID_FS, 0);

        // 1. Fail after writing Phase 1 data block + block 0 (superblock counters updated)
        //    before BGDT/bitmaps/inodes: on drop `EXT4_VALID_FS` must stay cleared, and reopen
        //    must fail closed with `IMAGE_UNCLEAN` without writing anything.
        {
            let mut vol = Ext4Volume::open_file(&img).expect("open for mid-write fault");
            if let Ext4Backing::Writer { ref session, .. } = vol.backing {
                session.inner.lock().unwrap().fail_after_blocks = Some(2);
            }
            let err = vol
                .write_file("/half.txt", b"half-written")
                .expect_err("injected mid-write fault must fail");
            assert!(err.contains("injected I/O error"), "{err}");
        }
        assert_eq!(
            test_read_s_state(&img) & EXT4_VALID_FS,
            0,
            "drop after failed mid-write must leave EXT4_VALID_FS cleared"
        );
        let torn_bytes = std::fs::read(&img).expect("read torn bytes");
        let reopen_err = Ext4Volume::open_file(&img)
            .err()
            .expect("reopen after partial write must refuse with IMAGE_UNCLEAN");
        assert!(
            reopen_err.starts_with("IMAGE_UNCLEAN:")
                && reopen_err.contains("findings")
                && reopen_err.contains("superblock and BGDT free counters disagree"),
            "unexpected reopen error: {reopen_err:?}"
        );
        assert_eq!(
            std::fs::read(&img).expect("read after refusal"),
            torn_bytes,
            "IMAGE_UNCLEAN refusal must write zero bytes"
        );

        // 2. Fail before block 0 is written (right after clearing `EXT4_VALID_FS`): on drop the
        //    flag stays cleared; reopen runs fsck, finds the image consistent, and recovers.
        let img2 = std::env::temp_dir().join(format!(
            "fos-ext4-zero-write-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img2));
        {
            let mut vol = Ext4Volume::create_file(&img2, 64, "zerofail").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        {
            let mut vol = Ext4Volume::open_file(&img2).expect("open for pre-block fault");
            if let Ext4Backing::Writer { ref session, .. } = vol.backing {
                session.inner.lock().unwrap().fail_after_blocks = Some(0);
            }
            assert!(vol.write_file("/none.txt", b"none").is_err());
        }
        assert_eq!(
            test_read_s_state(&img2) & EXT4_VALID_FS,
            0,
            "drop after failed write must leave EXT4_VALID_FS cleared"
        );
        {
            let mut vol = Ext4Volume::open_file(&img2).expect("consistent image recovers");
            vol.write_file("/ok.txt", b"ok").expect("write ok");
        }
        assert_ne!(
            test_read_s_state(&img2) & EXT4_VALID_FS,
            0,
            "later clean sync and close restores EXT4_VALID_FS"
        );

        drop(std::fs::remove_file(&img));
        drop(std::fs::remove_file(&img2));
    }

    /// Repair 2 (#60285): `s_state` bits `EXT4_ERROR_FS` (0x0002) and `EXT4_ORPHAN_FS` (0x0004),
    /// as well as cleared `EXT4_VALID_FS`, must all force consistency validation on open, and
    /// closing cleanly must never clear `0x0002` or `0x0004`.
    #[test]
    fn s_state_error_and_orphan_bits_trigger_check_and_survive_close() {
        let img =
            std::env::temp_dir().join(format!("fos-ext4-sstate-bits-{}.ext4", std::process::id()));
        drop(std::fs::remove_file(&img));
        {
            let mut vol = Ext4Volume::create_file(&img, 64, "sstate").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        let clean_bytes = std::fs::read(&img).expect("read clean bytes");

        for (label, state_bits) in [
            ("unclean", 0u16),
            ("valid_plus_error", EXT4_VALID_FS | EXT4_ERROR_FS),
            ("valid_plus_orphan", EXT4_VALID_FS | EXT4_ORPHAN_FS),
            (
                "valid_plus_error_and_orphan",
                EXT4_VALID_FS | EXT4_ERROR_FS | EXT4_ORPHAN_FS,
            ),
        ] {
            // A. With a planted inconsistency, all three check conditions refuse with
            //    `IMAGE_UNCLEAN` and write zero bytes.
            let mut broken = clean_bytes.clone();
            let sb_state = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
            broken[sb_state..sb_state + 2].copy_from_slice(&state_bits.to_le_bytes());
            let bg_dirs_off = BLOCK_SIZE + 0x10;
            broken[bg_dirs_off..bg_dirs_off + 2].copy_from_slice(&99u16.to_le_bytes());
            std::fs::write(&img, &broken).expect("write broken image");

            let err = Ext4Volume::open_file(&img)
                .err()
                .unwrap_or_else(|| panic!("{label}: inconsistent image must refuse"));
            assert!(
                err.starts_with("IMAGE_UNCLEAN:")
                    && err.contains("1 finding")
                    && err.contains("bg_used_dirs_count_lo mismatch"),
                "{label}: unexpected error {err:?}"
            );
            assert_eq!(
                std::fs::read(&img).expect("read after refusal"),
                broken,
                "{label}: refusal must write zero bytes"
            );

            // B. On a consistent image, open succeeds, write succeeds, and clean close restores
            //    `EXT4_VALID_FS` while preserving `EXT4_ERROR_FS` and `EXT4_ORPHAN_FS`.
            std::fs::write(&img, &clean_bytes).expect("restore clean image");
            test_write_s_state(&img, state_bits);
            {
                let mut vol = Ext4Volume::open_file(&img)
                    .unwrap_or_else(|e| panic!("{label}: consistent image must open: {e}"));
                vol.write_file("/touch.txt", label.as_bytes())
                    .expect("write consistent image");
            }
            let after_state = test_read_s_state(&img);
            let expected_after = state_bits | EXT4_VALID_FS;
            assert_eq!(
                after_state, expected_after,
                "{label}: close must set EXT4_VALID_FS without clearing 0x0002/0x0004 (got {after_state:#06x}, want {expected_after:#06x})"
            );
        }

        drop(std::fs::remove_file(&img));
    }

    /// After an error between the first block write and
    /// the final `sync_all`, the same `Ext4Volume` and session must refuse every later read,
    /// write, check (`fsck_validate`/`fsck_findings`), empty-dirty `sync()`, `reopen_if_same_file`,
    /// and `sync_and_read_volume` with `IMAGE_UNCLEAN` ("an earlier write broke off") and leave
    /// `EXT4_VALID_FS` cleared on drop. A `sync_all` error in `sync_and_read_volume` also ends
    /// the session.
    #[test]
    fn failed_write_ends_session_for_same_volume_and_sync_failure() {
        // A. Mid-block write failure (after Phase 1 data block + Phase 2 superblock block 0):
        //    clearing the fault hook must leave the session permanently ended for EVERY operation.
        let img = std::env::temp_dir().join(format!(
            "fos-ext4-same-vol-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img));
        {
            let mut vol = Ext4Volume::create_file(&img, 64, "samevol").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        {
            let (session, mut vol) = Ext4ImageSession::open(&img).expect("open session");
            session.set_fail_after_blocks(Some(2));
            let first = vol
                .write_file("/half.txt", b"half")
                .expect_err("mid-write must fail");
            assert!(first.contains("injected I/O error"), "{first}");

            // Remove the fault injector: the session is permanently ended and must refuse
            // every write, read, check, empty-dirty sync, and reopen on the open volume/session.
            session.set_fail_after_blocks(None);
            let check_ended = |label: &str, err: String| {
                assert!(
                    err.starts_with("IMAGE_UNCLEAN:") && err.contains("earlier write broke off"),
                    "{label}: unexpected error: {err:?}"
                );
                assert_eq!(ext4_error_exit_code(&err), Some(14), "{label}");
            };

            check_ended(
                "retry write_file",
                vol.write_file("/heal.txt", b"no")
                    .expect_err("later write on same volume must refuse"),
            );
            check_ended(
                "retry mkdir",
                vol.mkdir("/d")
                    .expect_err("mkdir on ended session must refuse"),
            );
            check_ended(
                "retry mkdir_p",
                vol.mkdir_p("/d/sub")
                    .expect_err("mkdir_p on ended session must refuse"),
            );
            check_ended(
                "retry append_file",
                vol.append_file("/seed.txt", b"more")
                    .expect_err("append_file on ended session must refuse"),
            );
            check_ended(
                "retry set_mtime",
                vol.set_mtime("/seed.txt", 1_770_000_000)
                    .expect_err("set_mtime on ended session must refuse"),
            );
            check_ended(
                "retry unlink",
                vol.unlink("/seed.txt")
                    .expect_err("unlink on ended session must refuse"),
            );
            check_ended(
                "retry rmdir",
                vol.rmdir("/seed.txt")
                    .expect_err("rmdir on ended session must refuse"),
            );
            check_ended(
                "retry rename",
                vol.rename("/seed.txt", "/moved.txt")
                    .expect_err("rename on ended session must refuse"),
            );
            // Empty-dirty `vol.sync()` must also refuse (catches early-return on empty dirty sets).
            vol.dirty_data_blocks.clear();
            vol.dirty_meta_blocks.clear();
            vol.freed_blocks_to_zero.clear();
            check_ended(
                "empty-dirty sync",
                vol.sync()
                    .expect_err("empty-dirty sync on ended session must refuse"),
            );
            check_ended(
                "reopen_if_same_file",
                session
                    .reopen_if_same_file(&img)
                    .err()
                    .expect("reopen_if_same_file on ended session must refuse"),
            );
            // An already open `Ext4Volume` must refuse every read and fsck method too.
            check_ended(
                "read_file /seed.txt",
                vol.read_file("/seed.txt")
                    .expect_err("read_file on ended session must refuse"),
            );
            check_ended(
                "read_file /half.txt",
                vol.read_file("/half.txt")
                    .expect_err("read_file of unpersisted bytes must refuse"),
            );
            check_ended(
                "list_dir /",
                vol.list_dir("/")
                    .expect_err("list_dir on ended session must refuse"),
            );
            check_ended(
                "stat /seed.txt",
                vol.stat("/seed.txt")
                    .expect_err("stat on ended session must refuse"),
            );
            check_ended(
                "inode_mtime /seed.txt",
                vol.inode_mtime("/seed.txt")
                    .expect_err("inode_mtime on ended session must refuse"),
            );
            check_ended(
                "fsck_validate",
                vol.fsck_validate()
                    .expect_err("fsck_validate on ended session must refuse"),
            );
            let findings = vol.fsck_findings();
            assert_eq!(findings.len(), 1, "fsck_findings: {findings:?}");
            check_ended("fsck_findings[0]", findings[0].clone());

            check_ended(
                "open_with_session",
                Ext4Volume::open_with_session(Arc::clone(&session))
                    .err()
                    .expect("read_volume after failed write must refuse"),
            );
            check_ended(
                "sync_and_read_volume",
                session
                    .sync_and_read_volume()
                    .err()
                    .expect("sync_and_read_volume after failed write must refuse"),
            );
        }
        assert_eq!(
            test_read_s_state(&img) & EXT4_VALID_FS,
            0,
            "drop after ended session must keep EXT4_VALID_FS cleared"
        );
        let reopen = Ext4Volume::open_file(&img)
            .err()
            .expect("reopen of torn image must refuse IMAGE_UNCLEAN");
        assert!(reopen.starts_with("IMAGE_UNCLEAN:"), "{reopen:?}");

        // B. Error on the final `sync_all()` after all dirty blocks were written also ends
        //    the session permanently and leaves `EXT4_VALID_FS` cleared on drop.
        let img2 = std::env::temp_dir().join(format!(
            "fos-ext4-final-sync-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img2));
        {
            let mut vol = Ext4Volume::create_file(&img2, 64, "syncfail").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        {
            let (session, mut vol) = Ext4ImageSession::open(&img2).expect("open session 2");
            session.set_fail_on_block_sync(true);
            let err = vol
                .write_file("/unsynced.txt", b"unsynced")
                .expect_err("final sync_all failure must fail");
            assert!(err.contains("final sync_all"), "{err}");

            session.set_fail_on_block_sync(false);
            let after_sync_err = vol
                .write_file("/again.txt", b"no")
                .expect_err("session must stay ended after final sync_all error");
            assert!(
                after_sync_err.starts_with("IMAGE_UNCLEAN:")
                    && after_sync_err.contains("earlier write broke off"),
                "unexpected after_sync_err: {after_sync_err:?}"
            );
        }
        assert_eq!(
            test_read_s_state(&img2) & EXT4_VALID_FS,
            0,
            "drop after final sync_all failure must keep EXT4_VALID_FS cleared"
        );

        // C. `sync_and_read_volume` hitting a `sync_all` error also sets `write_failed = true`,
        //    ending the session and keeping `EXT4_VALID_FS` cleared on drop.
        let img3 = std::env::temp_dir().join(format!(
            "fos-ext4-sync-read-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img3));
        {
            let mut vol = Ext4Volume::create_file(&img3, 64, "syncreadfail").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        {
            let (session, mut vol) = Ext4ImageSession::open(&img3).expect("open session 3");
            vol.write_file("/ok.txt", b"ok").expect("first clean write");
            session.set_fail_on_block_sync(true);
            let err = session
                .sync_and_read_volume()
                .err()
                .expect("sync_and_read_volume must fail on sync_all error");
            assert!(err.contains("sync_all"), "{err:?}");
            session.set_fail_on_block_sync(false);
            let after = vol
                .read_file("/ok.txt")
                .expect_err("session must stay ended after sync_and_read_volume failure");
            assert!(
                after.starts_with("IMAGE_UNCLEAN:") && after.contains("earlier write broke off"),
                "{after:?}"
            );
        }
        assert_eq!(
            test_read_s_state(&img3) & EXT4_VALID_FS,
            0,
            "drop after sync_and_read_volume failure must keep EXT4_VALID_FS cleared"
        );

        // D. Failing `sync_all` right after clearing `EXT4_VALID_FS` (before Phase 1) also
        //    permanently ends the session and keeps `EXT4_VALID_FS` cleared on drop.
        let img4 = std::env::temp_dir().join(format!(
            "fos-ext4-clear-flag-sync-fail-{}.ext4",
            std::process::id()
        ));
        drop(std::fs::remove_file(&img4));
        {
            let mut vol = Ext4Volume::create_file(&img4, 64, "clearfail").expect("create ext4");
            vol.write_file("/seed.txt", b"seed").expect("seed");
        }
        {
            let (session, mut vol) = Ext4ImageSession::open(&img4).expect("open session 4");
            session.set_fail_on_clear_flag_sync(true);
            let err = vol
                .write_file("/never.txt", b"never")
                .expect_err("ClearValidFlag sync_all failure must fail");
            assert!(err.contains("ClearValidFlag sync_all"), "{err:?}");
            session.set_fail_on_clear_flag_sync(false);
            let after_w = vol
                .write_file("/again.txt", b"no")
                .expect_err("session must stay ended after ClearValidFlag sync error");
            assert!(
                after_w.starts_with("IMAGE_UNCLEAN:")
                    && after_w.contains("earlier write broke off"),
                "{after_w:?}"
            );
            let after_r = vol
                .read_file("/seed.txt")
                .expect_err("reads must also fail after ClearValidFlag sync error");
            assert!(
                after_r.starts_with("IMAGE_UNCLEAN:")
                    && after_r.contains("earlier write broke off"),
                "{after_r:?}"
            );
        }
        assert_eq!(
            test_read_s_state(&img4) & EXT4_VALID_FS,
            0,
            "drop after ClearValidFlag sync failure must keep EXT4_VALID_FS cleared"
        );

        drop(std::fs::remove_file(&img));
        drop(std::fs::remove_file(&img2));
        drop(std::fs::remove_file(&img3));
        drop(std::fs::remove_file(&img4));
    }

    /// The exact three-phase disk write/sync order
    /// (clear flag -> sync -> Phase 1 new data -> sync -> Phase 2 SB/BGDT/bitmaps/inodes/dirs ->
    /// sync -> Phase 3 freed-block zeroes -> sync -> set flag -> sync), that `create_new_impl`
    /// writes block 0 with `EXT4_VALID_FS = false` at `WriteBlock(0)` itself, and that a SECOND
    /// write (overwrite) in the same session still enforces every phase barrier when `dirty_marked`
    /// is already `true`.
    #[test]
    fn disk_write_order_enforces_every_sync_barrier_and_clean_create() {
        // 1. `create_new_impl`: writes block 0 with `EXT4_VALID_FS = false`, syncs all blocks,
        //    keeps `EXT4_VALID_FS` cleared while open, then sets flag + syncs on clean drop.
        let img =
            std::env::temp_dir().join(format!("fos-ext4-write-order-{}.ext4", std::process::id()));
        drop(std::fs::remove_file(&img));
        let create_log = Arc::new(Mutex::new(Vec::new()));
        {
            let (_session, vol) = Ext4ImageSession::create_new_impl(
                &img,
                64,
                "order",
                Some(Arc::clone(&create_log)),
                None,
                None,
            )
            .expect("create with log");
            assert_eq!(
                test_read_s_state(&img) & EXT4_VALID_FS,
                0,
                "newly created image must carry cleared EXT4_VALID_FS until closed"
            );
            drop(vol);
        }
        assert_ne!(
            test_read_s_state(&img) & EXT4_VALID_FS,
            0,
            "clean drop of created image must set EXT4_VALID_FS"
        );
        {
            let ops = create_log.lock().unwrap();
            assert_eq!(ops.len(), 67, "unexpected create op count: {ops:?}");
            assert_eq!(
                ops[0],
                DiskWriteOp::WriteBlock {
                    block: 0,
                    valid_fs: Some(false)
                },
                "create_new_impl must write block 0 itself with EXT4_VALID_FS cleared"
            );
            for (idx, op) in ops.iter().enumerate().take(64).skip(1) {
                assert_eq!(
                    *op,
                    DiskWriteOp::WriteBlock {
                        block: idx as u32,
                        valid_fs: None
                    }
                );
            }
            assert_eq!(ops[64], DiskWriteOp::SyncAll);
            assert_eq!(ops[65], DiskWriteOp::SetValidFlag);
            assert_eq!(ops[66], DiskWriteOp::SyncAll);
        }

        // 2. Open existing clean image, perform write #1 (new file) AND write #2 (overwrite that
        //    frees the old data block while `dirty_marked` is already true), and close cleanly.
        let write_log = Arc::new(Mutex::new(Vec::new()));
        {
            let (session, mut vol) = Ext4ImageSession::open(&img).expect("open clean image");
            session.attach_disk_log(Arc::clone(&write_log));

            vol.write_file("/hello.txt", b"first-version")
                .expect("write #1");
            assert_eq!(
                test_read_s_state(&img) & EXT4_VALID_FS,
                0,
                "EXT4_VALID_FS must remain cleared while writer is open"
            );
            let after_first = write_log.lock().unwrap().clone();
            // Expected sequence for write #1 (new 1-block file):
            //   ClearValidFlag, SyncAll,
            //   WriteBlock(data1), SyncAll,
            //   WriteBlock(0 valid=false), WriteBlock(1), WriteBlock(2), WriteBlock(3),
            //   WriteBlock(4), WriteBlock(12), SyncAll
            assert_eq!(
                after_first[0],
                DiskWriteOp::ClearValidFlag,
                "{after_first:?}"
            );
            assert_eq!(after_first[1], DiskWriteOp::SyncAll, "{after_first:?}");
            let data1 = match after_first[2] {
                DiskWriteOp::WriteBlock {
                    block,
                    valid_fs: None,
                } if block > FIRST_DATA_BLOCK_NUM => block,
                other => panic!("expected Phase 1 data block write first, got {other:?}"),
            };
            assert_eq!(
                after_first[3],
                DiskWriteOp::SyncAll,
                "Phase 1 must sync before Phase 2 metadata: {after_first:?}"
            );
            let meta1 = &after_first[4..after_first.len() - 1];
            assert_eq!(
                meta1[0],
                DiskWriteOp::WriteBlock {
                    block: 0,
                    valid_fs: Some(false)
                },
                "Phase 2 must start with block 0 carrying cleared EXT4_VALID_FS: {meta1:?}"
            );
            let meta1_blocks: Vec<u32> = meta1
                .iter()
                .map(|op| match op {
                    DiskWriteOp::WriteBlock { block, .. } => *block,
                    other => panic!("expected WriteBlock in Phase 2, got {other:?}"),
                })
                .collect();
            assert_eq!(meta1_blocks, vec![0, 1, 2, 3, 4, FIRST_DATA_BLOCK_NUM]);
            assert_eq!(
                *after_first.last().unwrap(),
                DiskWriteOp::SyncAll,
                "Phase 2 must end with SyncAll: {after_first:?}"
            );

            // Write #2 in the SAME session (`dirty_marked` already `true`): overwrite `/hello.txt`
            // allocates a brand new block `data2 != data1`, syncs it, writes metadata + sync,
            // and ONLY THEN zeroes `data1` + sync.
            write_log.lock().unwrap().clear();
            vol.write_file("/hello.txt", b"second-version")
                .expect("write #2");
            let second_ops = write_log.lock().unwrap().clone();
            assert!(
                !second_ops.contains(&DiskWriteOp::ClearValidFlag),
                "second write should not re-clear already-cleared flag: {second_ops:?}"
            );
            let data2 = match second_ops[0] {
                DiskWriteOp::WriteBlock {
                    block,
                    valid_fs: None,
                } if block > FIRST_DATA_BLOCK_NUM && block != data1 => block,
                other => panic!("write #2 must allocate new block != {data1}, got {other:?}"),
            };
            assert_eq!(
                second_ops[1],
                DiskWriteOp::SyncAll,
                "write #2 Phase 1 must sync even when dirty_marked is true: {second_ops:?}"
            );
            // Phase 2 metadata: SB 0, BGDT 1, block bitmap 2, inode table 4 -> SyncAll
            assert_eq!(
                second_ops[2..7],
                [
                    DiskWriteOp::WriteBlock {
                        block: 0,
                        valid_fs: Some(false)
                    },
                    DiskWriteOp::WriteBlock {
                        block: 1,
                        valid_fs: None
                    },
                    DiskWriteOp::WriteBlock {
                        block: 2,
                        valid_fs: None
                    },
                    DiskWriteOp::WriteBlock {
                        block: 4,
                        valid_fs: None
                    },
                    DiskWriteOp::SyncAll,
                ],
                "write #2 Phase 2 order/sync wrong: {second_ops:?}"
            );
            // Phase 3: zero old `data1` -> SyncAll
            assert_eq!(
                second_ops[7..],
                [
                    DiskWriteOp::WriteBlock {
                        block: data1,
                        valid_fs: None
                    },
                    DiskWriteOp::SyncAll,
                ],
                "write #2 Phase 3 must zero freed block {data1} after Phase 2 sync: {second_ops:?}"
            );
            assert_ne!(data1, data2);
            // Verify Phase 3 actually wrote all-zero bytes over freed `data1` on disk.
            let raw_after_overwrite = std::fs::read(&img).expect("read img after overwrite");
            assert_eq!(
                &raw_after_overwrite
                    [(data1 as usize) * BLOCK_SIZE..(data1 as usize + 1) * BLOCK_SIZE],
                &[0u8; BLOCK_SIZE],
                "Phase 3 must zero freed block {data1} on disk"
            );

            // Write #3: `rename` onto an existing file must commit metadata + SyncAll BEFORE
            // zeroing the replaced destination's data block + SyncAll.
            vol.write_file("/src_ren.txt", b"source-payload")
                .expect("seed src_ren");
            vol.write_file("/dst_ren.txt", b"replaced-payload")
                .expect("seed dst_ren");
            let dst_blk = vol
                .read_inode(
                    vol.lookup_in_dir(EXT4_ROOT_INO, "dst_ren.txt")
                        .unwrap()
                        .unwrap()
                        .ino,
                )
                .unwrap()
                .phys_blocks()[0];
            write_log.lock().unwrap().clear();
            vol.rename("/src_ren.txt", "/dst_ren.txt")
                .expect("rename onto existing");
            let ren_ops = write_log.lock().unwrap().clone();
            let ren_syncs: Vec<usize> = ren_ops
                .iter()
                .enumerate()
                .filter_map(|(idx, op)| (*op == DiskWriteOp::SyncAll).then_some(idx))
                .collect();
            assert_eq!(
                ren_syncs.len(),
                2,
                "rename onto existing needs Phase 2 + Phase 3 syncs: {ren_ops:?}"
            );
            assert_eq!(
                &ren_ops[ren_syncs[0] + 1..],
                &[
                    DiskWriteOp::WriteBlock {
                        block: dst_blk,
                        valid_fs: None
                    },
                    DiskWriteOp::SyncAll,
                ],
                "rename Phase 3 must zero replaced block {dst_blk} only after Phase 2 sync: {ren_ops:?}"
            );
            let raw_after_ren = std::fs::read(&img).expect("read img after rename");
            assert_eq!(
                &raw_after_ren
                    [(dst_blk as usize) * BLOCK_SIZE..(dst_blk as usize + 1) * BLOCK_SIZE],
                &[0u8; BLOCK_SIZE],
                "rename Phase 3 must write all zeroes to {dst_blk}"
            );

            // Write #4: `unlink` commits metadata + SyncAll BEFORE zeroing the unlinked block.
            let unl_blk = vol
                .read_inode(
                    vol.lookup_in_dir(EXT4_ROOT_INO, "dst_ren.txt")
                        .unwrap()
                        .unwrap()
                        .ino,
                )
                .unwrap()
                .phys_blocks()[0];
            write_log.lock().unwrap().clear();
            vol.unlink("/dst_ren.txt").expect("unlink dst_ren");
            let unl_ops = write_log.lock().unwrap().clone();
            let unl_syncs: Vec<usize> = unl_ops
                .iter()
                .enumerate()
                .filter_map(|(idx, op)| (*op == DiskWriteOp::SyncAll).then_some(idx))
                .collect();
            assert_eq!(
                unl_syncs.len(),
                2,
                "unlink needs Phase 2 + Phase 3 syncs: {unl_ops:?}"
            );
            assert_eq!(
                &unl_ops[unl_syncs[0] + 1..],
                &[
                    DiskWriteOp::WriteBlock {
                        block: unl_blk,
                        valid_fs: None
                    },
                    DiskWriteOp::SyncAll,
                ],
                "unlink Phase 3 must zero {unl_blk} after Phase 2 sync: {unl_ops:?}"
            );
            let raw_after_unl = std::fs::read(&img).expect("read img after unlink");
            assert_eq!(
                &raw_after_unl
                    [(unl_blk as usize) * BLOCK_SIZE..(unl_blk as usize + 1) * BLOCK_SIZE],
                &[0u8; BLOCK_SIZE],
                "unlink Phase 3 must write all zeroes to {unl_blk}"
            );

            // Write #5: `rmdir` commits metadata + SyncAll BEFORE zeroing the removed dir block.
            vol.mkdir("/gone_dir").expect("mkdir gone_dir");
            let dir_blk = vol
                .read_inode(
                    vol.lookup_in_dir(EXT4_ROOT_INO, "gone_dir")
                        .unwrap()
                        .unwrap()
                        .ino,
                )
                .unwrap()
                .phys_blocks()[0];
            write_log.lock().unwrap().clear();
            vol.rmdir("/gone_dir").expect("rmdir gone_dir");
            let rmd_ops = write_log.lock().unwrap().clone();
            let rmd_syncs: Vec<usize> = rmd_ops
                .iter()
                .enumerate()
                .filter_map(|(idx, op)| (*op == DiskWriteOp::SyncAll).then_some(idx))
                .collect();
            assert_eq!(
                rmd_syncs.len(),
                2,
                "rmdir needs Phase 2 + Phase 3 syncs: {rmd_ops:?}"
            );
            assert_eq!(
                &rmd_ops[rmd_syncs[0] + 1..],
                &[
                    DiskWriteOp::WriteBlock {
                        block: dir_blk,
                        valid_fs: None
                    },
                    DiskWriteOp::SyncAll,
                ],
                "rmdir Phase 3 must zero dir block {dir_blk} after Phase 2 sync: {rmd_ops:?}"
            );
            let raw_after_rmd = std::fs::read(&img).expect("read img after rmdir");
            assert_eq!(
                &raw_after_rmd
                    [(dir_blk as usize) * BLOCK_SIZE..(dir_blk as usize + 1) * BLOCK_SIZE],
                &[0u8; BLOCK_SIZE],
                "rmdir Phase 3 must write all zeroes to {dir_blk}"
            );

            write_log.lock().unwrap().clear();
        }
        assert_ne!(test_read_s_state(&img) & EXT4_VALID_FS, 0);
        let drop_ops = write_log.lock().unwrap().clone();
        assert_eq!(
            drop_ops,
            vec![DiskWriteOp::SetValidFlag, DiskWriteOp::SyncAll],
            "clean drop must finish with SetValidFlag -> SyncAll: {drop_ops:?}"
        );

        drop(std::fs::remove_file(&img));
    }

    /// `InodeDisk::decode` and `Ext4Volume::open_bytes` reject
    /// `eh_max == 0` and every `eh_max > 4` (`5`, `6`, `u16::MAX`) for both files and directories.
    #[test]
    fn inode_decode_refuses_eh_max_above_four() {
        for mode in [EXT4_MODE_FILE, EXT4_MODE_DIR] {
            for bad_max in [0u16, 5u16, 6u16, u16::MAX] {
                let mut raw = InodeDisk::fresh_raw(EXT4_INODE_SIZE);
                put_u16(&mut raw, 0x00, mode);
                put_u32(&mut raw, 0x20, EXT4_EXTENTS_FL);
                put_u16(&mut raw, 0x28, EXT4_EXTENT_MAGIC);
                put_u16(&mut raw, 0x28 + 2, 0);
                put_u16(&mut raw, 0x28 + 4, bad_max);
                put_u16(&mut raw, 0x28 + 6, 0);
                let err = InodeDisk::decode(&raw)
                    .err()
                    .unwrap_or_else(|| panic!("mode={mode:#x} eh_max={bad_max} must be refused"));
                assert!(
                    err.contains(&format!("max={bad_max}")),
                    "mode={mode:#x} bad_max={bad_max}: {err:?}"
                );
            }
            // Non-zero extent tree depth (depth=1 with valid max=4, entries=0) must be refused.
            let mut bad_depth = InodeDisk::fresh_raw(EXT4_INODE_SIZE);
            put_u16(&mut bad_depth, 0x00, mode);
            put_u32(&mut bad_depth, 0x20, EXT4_EXTENTS_FL);
            put_u16(&mut bad_depth, 0x28, EXT4_EXTENT_MAGIC);
            put_u16(&mut bad_depth, 0x28 + 2, 0);
            put_u16(&mut bad_depth, 0x28 + 4, 4);
            put_u16(&mut bad_depth, 0x28 + 6, 1);
            let depth_err = InodeDisk::decode(&bad_depth)
                .err()
                .unwrap_or_else(|| panic!("mode={mode:#x} depth=1 must be refused"));
            assert!(
                depth_err.contains("depth=1"),
                "mode={mode:#x}: {depth_err:?}"
            );
            // `entries > max_entries` within `1..=4` (entries=3, max=2) must be refused.
            let mut bad_entries = InodeDisk::fresh_raw(EXT4_INODE_SIZE);
            put_u16(&mut bad_entries, 0x00, mode);
            put_u32(&mut bad_entries, 0x20, EXT4_EXTENTS_FL);
            put_u16(&mut bad_entries, 0x28, EXT4_EXTENT_MAGIC);
            put_u16(&mut bad_entries, 0x28 + 2, 3);
            put_u16(&mut bad_entries, 0x28 + 4, 2);
            put_u16(&mut bad_entries, 0x28 + 6, 0);
            let entries_err = InodeDisk::decode(&bad_entries)
                .err()
                .unwrap_or_else(|| panic!("mode={mode:#x} entries=3 max=2 must be refused"));
            assert!(
                entries_err.contains("entries=3") && entries_err.contains("max=2"),
                "mode={mode:#x}: {entries_err:?}"
            );
        }

        // Also verify `open_bytes` refuses `eh_max == 0` and `eh_max == 6` on both root dir and
        // regular file inodes on disk.
        let mut vol = Ext4Volume::format_memory(64, "ehmax").expect("format");
        let f_ino = vol.write_file("/empty.txt", b"").expect("create empty");
        let base = vol.to_bytes();
        let inode_off = |ino: u32| -> usize {
            (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE
        };
        for target_ino in [EXT4_ROOT_INO, f_ino] {
            for bad_max in [0u16, 5u16, 6u16] {
                let mut tampered = base.clone();
                let off = inode_off(target_ino);
                put_u16(&mut tampered, off + 0x28 + 4, bad_max);
                let err = Ext4Volume::open_bytes(&tampered)
                    .err()
                    .unwrap_or_else(|| panic!("open_bytes ino={target_ino} eh_max={bad_max}"));
                assert!(
                    err.contains(&format!("max={bad_max}")),
                    "ino={target_ino} bad_max={bad_max}: {err:?}"
                );
            }
        }
    }

    /// A child that another thread has just forked has the open file of the image until its `exec`, like the clones
    /// here. The image is free again when its session or volume is gone, and not only after that.
    #[test]
    fn a_closed_image_is_free_while_a_forked_child_still_has_its_file() {
        let base = std::env::temp_dir().join(format!("fos-ext4-forked-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");
        let img = base.join("a.ext4");

        let (session, vol) = Ext4ImageSession::create_new(&img, 64, "forked").expect("create");
        let of_writer = session.inner.lock().unwrap().file.try_clone().unwrap();
        // While the session lives, the image is taken.
        assert!(Ext4Volume::open_file_read_only(&img).is_err());
        drop((session, vol));
        let vol = Ext4Volume::open_file_read_only(&img).expect("read after the writer is gone");
        let Ext4Backing::ReadOnly { _shared_lock: file } = &vol.backing else {
            panic!("the volume is not read-only");
        };
        let of_reader = file.try_clone().unwrap();
        assert!(Ext4Volume::open_file(&img).is_err());
        drop(vol);
        let vol = Ext4Volume::open_file(&img).expect("write after the reader is gone");
        drop((vol, of_writer, of_reader));
        drop(std::fs::remove_dir_all(&base));
    }

    /// `Ext4ImageSession::open`, `Ext4Volume::open_file_read_only`, and
    /// `Ext4ImageSession::create_new` all re-check the path after acquiring their lock so an
    /// atomic rename between `open` and `try_lock` fails closed instead of operating on the
    /// replaced inode.
    #[cfg(unix)]
    #[test]
    fn session_open_refuses_image_replaced_before_lock() {
        let base = std::env::temp_dir().join(format!("fos-ext4-open-race-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");

        // 1. `Ext4ImageSession::open_impl`
        let img = base.join("a.ext4");
        let replacement = base.join("b.ext4");
        {
            let mut v1 = Ext4Volume::create_file(&img, 64, "old").expect("create old");
            v1.write_file("/which.txt", b"old").expect("write old");
        }
        {
            let mut v2 = Ext4Volume::create_file(&replacement, 64, "new").expect("create new");
            v2.write_file("/which.txt", b"new").expect("write new");
        }
        let mut replace_before_lock = || {
            std::fs::rename(&replacement, &img).expect("atomic replace before lock");
        };
        let err = Ext4ImageSession::open_impl(&img, Some(&mut replace_before_lock))
            .err()
            .expect("open must fail when path is replaced before acquiring lock");
        assert!(
            err.contains("was replaced on disk"),
            "unexpected open race error: {err:?}"
        );
        let opened = Ext4Volume::open_file(&img).expect("open replacement");
        assert_eq!(opened.read_file("/which.txt").unwrap(), b"new");
        drop(opened);

        // 2. `Ext4Volume::open_file_read_only_impl`
        let ro_img = base.join("ro_a.ext4");
        let ro_repl = base.join("ro_b.ext4");
        {
            let mut v1 = Ext4Volume::create_file(&ro_img, 64, "roold").expect("create ro old");
            v1.write_file("/which.txt", b"ro-old")
                .expect("write ro old");
        }
        {
            let mut v2 = Ext4Volume::create_file(&ro_repl, 64, "ronew").expect("create ro new");
            v2.write_file("/which.txt", b"ro-new")
                .expect("write ro new");
        }
        let mut replace_ro = || {
            std::fs::rename(&ro_repl, &ro_img).expect("atomic replace before shared lock");
        };
        let ro_err = Ext4Volume::open_file_read_only_impl(&ro_img, Some(&mut replace_ro))
            .err()
            .expect("open_file_read_only must fail when path is replaced before shared lock");
        assert!(
            ro_err.contains("was replaced on disk"),
            "unexpected ro race error: {ro_err:?}"
        );
        let ro_opened = Ext4Volume::open_file_read_only(&ro_img).expect("open ro replacement");
        assert_eq!(ro_opened.read_file("/which.txt").unwrap(), b"ro-new");
        drop(ro_opened);

        // 3. `Ext4ImageSession::create_new_impl`: if another writer creates `create_img` before
        //    atomic hard-link publication, `create_new_impl` returns `AlreadyExists`, removes its
        //    temporary staging file, and leaves the winner's image untouched.
        let create_img = base.join("create_a.ext4");
        let create_repl = base.join("create_b.ext4");
        {
            let mut v = Ext4Volume::create_file(&create_repl, 64, "crnew").expect("create cr repl");
            v.write_file("/which.txt", b"cr-new").expect("write cr new");
        }
        let repl_bytes = std::fs::read(&create_repl).expect("snapshot create repl");
        let mut publish_race = || {
            assert!(
                !create_img.exists(),
                "create_new must not expose a 0-byte file at destination before publish"
            );
            std::fs::rename(&create_repl, &create_img).expect("atomic place during create_new");
        };
        match Ext4ImageSession::create_new_impl(
            &create_img,
            64,
            "crold",
            None,
            Some(&mut publish_race),
            None,
        ) {
            Err(CreateFileError::AlreadyExists(_)) => {}
            Ok(_) => panic!("create_new must return AlreadyExists on publish race"),
            Err(CreateFileError::Other(msg)) => {
                panic!("expected AlreadyExists on publish race, got Other: {msg}")
            }
        }
        assert_eq!(
            std::fs::read(&create_img).expect("read winner after create_new race"),
            repl_bytes,
            "create_new publish race must leave winner bytes untouched"
        );
        let leftover_tmps: Vec<String> = std::fs::read_dir(&base)
            .expect("read base")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "create_new publish race must clean up its temp file: {leftover_tmps:?}"
        );

        drop(std::fs::remove_dir_all(&base));
    }

    fn snapshot_tree(vol: &Ext4Volume) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec!["/".to_string()];
        while let Some(dir) = stack.pop() {
            for e in vol.list_dir(&dir).expect("list_dir in snapshot") {
                let child = if dir == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{dir}/{}", e.name)
                };
                match e.kind {
                    EntryKind::Directory => {
                        out.insert(format!("{child}/"), Vec::new());
                        stack.push(child);
                    }
                    EntryKind::File => {
                        let bytes = vol.read_file(&child).expect("read_file in snapshot");
                        out.insert(child, bytes);
                    }
                    EntryKind::Special(ft) => {
                        out.insert(format!("{child}?ft={ft}"), Vec::new());
                    }
                }
            }
        }
        out
    }

    /// Power cut with arbitrary disk write reordering inside every phase of:
    ///   1. a new file
    ///   2. an overwrite that grows
    ///   3. an overwrite that shrinks (both to 1 block and to 0 bytes)
    ///   4. an overwrite of several blocks (same block count)
    ///   5. a removal (`unlink` and `rmdir`)
    ///   6. a new directory (`mkdir`)
    ///   7. `rename` inside one directory (both 2-block growth and single-block atomic update)
    ///   8. `rename` across two directories (both regular file and subdirectory)
    ///   9. `rename` onto an existing file
    ///
    /// Between two `SyncAll` barriers a real disk may persist any subset of that phase's blocks
    /// in any order. For each phase (`1..=8` blocks, at most `256` subsets) we construct EVERY
    /// subset image from the `before` and `after` bytes with `EXT4_VALID_FS == 0` (all earlier
    /// phases whole, nothing of later phases) and verify it is either refused as `IMAGE_UNCLEAN`
    /// (changing zero bytes on both read-only and writable open) or opens with EVERY file and
    /// directory equal to exact `old_tree` or exact `new_tree` (never zeroed, stale, or mixed).
    /// Also verify second writable open + clean recovery restoring `EXT4_VALID_FS`, live injected
    /// sequential cuts, and full-disk refusal changing zero bytes (no reuse in place).
    #[test]
    fn power_cut_after_every_block_write_preserves_old_or_new_and_no_in_place_reuse() {
        let base = std::env::temp_dir().join(format!("fos-ext4-powercut-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir powercut base");

        let seed_img = base.join("seed.ext4");
        {
            let mut vol = Ext4Volume::create_file(&seed_img, 64, "pwrcut").expect("create seed");
            vol.write_file("/untouched.txt", b"constant-sentinel-bytes")
                .expect("seed untouched");
            vol.write_file("/grow.txt", &vec![0x11u8; 3000])
                .expect("seed grow");
            vol.write_file("/shrink.txt", &vec![0x22u8; BLOCK_SIZE * 2 + 500])
                .expect("seed shrink");
            vol.write_file("/shrink0.txt", &vec![0x33u8; BLOCK_SIZE + 123])
                .expect("seed shrink0");
            let mut multi_old = vec![0u8; BLOCK_SIZE * 3];
            for (idx, b) in multi_old.iter_mut().enumerate() {
                *b = ((idx / BLOCK_SIZE) as u8).wrapping_add(0x40);
            }
            vol.write_file("/multi.bin", &multi_old)
                .expect("seed multi");
            vol.write_file("/rm.bin", &vec![0x55u8; BLOCK_SIZE + 777])
                .expect("seed rm");
            vol.mkdir("/empty").expect("seed empty dir");

            // Fill `/same_dir` block 0 to within 4 bytes (`.` 12 + `..` 12 + 15*256 + 20 + 208 = 4092)
            // using empty padding files (0 data blocks) so renaming `src_file.txt` -> `dst_file.txt`
            // allocates directory block 1 in Phase 1 and updates block 0 + inode + bitmaps in Phase 2.
            vol.mkdir("/same_dir").expect("seed same_dir");
            for i in 0..15usize {
                vol.write_file(&format!("/same_dir/pad_{i:02}_{}", "p".repeat(241)), b"")
                    .expect("seed same_dir pad");
            }
            vol.write_file("/same_dir/src_file.txt", b"same-dir-rename-payload")
                .expect("seed same_dir src");
            vol.write_file(&format!("/same_dir/pad_tail_{}", "q".repeat(191)), b"")
                .expect("seed same_dir tail");
            assert_eq!(
                vol.stat("/same_dir").expect("stat same_dir").size,
                BLOCK_SIZE as u64,
                "/same_dir must start as exactly 1 directory block"
            );

            vol.write_file("/same_1blk.txt", b"single-block-same-dir-rename")
                .expect("seed same_1blk");

            vol.mkdir("/dir_a").expect("seed dir_a");
            vol.mkdir("/dir_b").expect("seed dir_b");
            vol.write_file("/dir_a/cross.txt", b"cross-dir-file-payload")
                .expect("seed cross.txt");
            vol.mkdir("/dir_a/sub_dir").expect("seed sub_dir");
            vol.write_file("/dir_a/sub_dir/inside.txt", b"inside-moved-subdir")
                .expect("seed inside.txt");

            vol.write_file("/ren_src.txt", b"rename-overwrite-source-bytes")
                .expect("seed ren_src");
            vol.write_file("/ren_dst.txt", &vec![0x66u8; BLOCK_SIZE + 321])
                .expect("seed ren_dst");
        }
        let seed_bytes = std::fs::read(&seed_img).expect("read seed bytes");
        let old_tree = {
            let ro = Ext4Volume::open_file_read_only(&seed_img).expect("open seed ro");
            snapshot_tree(&ro)
        };

        let new_file_data: Vec<u8> = (0..(BLOCK_SIZE + 1900)).map(|i| (i % 251) as u8).collect();
        let grow_new_data: Vec<u8> = (0..(BLOCK_SIZE * 2 + 1700))
            .map(|i| ((i * 7) % 251) as u8)
            .collect();
        let shrink_new_data: Vec<u8> = vec![0x9Au8; 300];
        let mut multi_new_data = vec![0u8; BLOCK_SIZE * 3];
        for (idx, b) in multi_new_data.iter_mut().enumerate() {
            *b = ((idx / BLOCK_SIZE) as u8).wrapping_add(0xA0);
        }

        type OpFn = Box<dyn Fn(&mut Ext4Volume) -> Result<(), String>>;
        let ops: Vec<(&str, OpFn)> = vec![
            (
                "new_file",
                Box::new({
                    let d = new_file_data.clone();
                    move |v| v.write_file("/new.txt", &d).map(|_| ())
                }),
            ),
            (
                "overwrite_grow",
                Box::new({
                    let d = grow_new_data.clone();
                    move |v| v.write_file("/grow.txt", &d).map(|_| ())
                }),
            ),
            (
                "overwrite_shrink",
                Box::new({
                    let d = shrink_new_data.clone();
                    move |v| v.write_file("/shrink.txt", &d).map(|_| ())
                }),
            ),
            (
                "overwrite_shrink_zero",
                Box::new(|v| v.write_file("/shrink0.txt", b"").map(|_| ())),
            ),
            (
                "overwrite_multi_block",
                Box::new({
                    let d = multi_new_data.clone();
                    move |v| v.write_file("/multi.bin", &d).map(|_| ())
                }),
            ),
            ("remove_file", Box::new(|v| v.unlink("/rm.bin"))),
            ("remove_dir", Box::new(|v| v.rmdir("/empty"))),
            ("new_dir", Box::new(|v| v.mkdir("/newdir").map(|_| ()))),
            (
                "rename_same_dir",
                Box::new(|v| v.rename("/same_dir/src_file.txt", "/same_dir/dst_file.txt")),
            ),
            (
                "rename_cross_dir",
                Box::new(|v| v.rename("/dir_a/cross.txt", "/dir_b/cross.txt")),
            ),
            (
                "rename_cross_dir_sub",
                Box::new(|v| v.rename("/dir_a/sub_dir", "/dir_b/sub_dir")),
            ),
            (
                "rename_onto_existing",
                Box::new(|v| v.rename("/ren_src.txt", "/ren_dst.txt")),
            ),
        ];

        let clear_valid_flag = |buf: &mut [u8]| {
            let pos = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
            let cur = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
            let cleared = cur & !EXT4_VALID_FS;
            buf[pos..pos + 2].copy_from_slice(&cleared.to_le_bytes());
        };
        let copy_block = |dst: &mut [u8], src: &[u8], blk: u32| {
            let start = (blk as usize) * BLOCK_SIZE;
            dst[start..start + BLOCK_SIZE].copy_from_slice(&src[start..start + BLOCK_SIZE]);
        };
        let extract_phases = |label: &str, ops_log: &[DiskWriteOp]| -> Vec<Vec<u32>> {
            let mut phases: Vec<Vec<u32>> = Vec::new();
            let mut cur_phase: Vec<u32> = Vec::new();
            for entry in ops_log {
                match entry {
                    DiskWriteOp::WriteBlock { block, .. } => {
                        assert!(
                            !cur_phase.contains(block),
                            "{label}: block {block} written twice in one phase"
                        );
                        cur_phase.push(*block);
                    }
                    DiskWriteOp::SyncAll => {
                        if !cur_phase.is_empty() {
                            phases.push(std::mem::take(&mut cur_phase));
                        }
                    }
                    DiskWriteOp::ClearValidFlag | DiskWriteOp::SetValidFlag => {}
                }
            }
            assert!(
                cur_phase.is_empty(),
                "{label}: trailing unsynced writes in disk log: {cur_phase:?}"
            );
            assert!(
                !phases.is_empty(),
                "{label}: expected at least one synced write phase"
            );
            let mut seen_across_phases = BTreeSet::new();
            for (pidx, phase) in phases.iter().enumerate() {
                assert!(
                    !phase.is_empty() && phase.len() <= 8,
                    "{label} phase {pidx}: expected 1..=8 blocks, got {} ({phase:?})",
                    phase.len()
                );
                for &blk in phase {
                    assert!(
                        seen_across_phases.insert(blk),
                        "{label}: block {blk} written in multiple phases ({phases:?})"
                    );
                }
            }
            phases
        };

        let work_img = base.join("work.ext4");
        for (label, op) in ops {
            // 1. Run once cleanly to record the exact phases from `disk_log` and `after_bytes`.
            std::fs::write(&work_img, &seed_bytes).expect("reset work_img");
            let log = Arc::new(Mutex::new(Vec::new()));
            {
                let (session, mut vol) = Ext4ImageSession::open(&work_img).expect("open measure");
                session.attach_disk_log(Arc::clone(&log));
                op(&mut vol).expect("clean measure op");
            }
            let after_bytes = std::fs::read(&work_img).expect("read clean after bytes");
            let phases = extract_phases(label, &log.lock().unwrap());
            let new_tree = {
                let ro = Ext4Volume::open_file_read_only(&work_img).expect("open clean new");
                assert!(ro.fsck_validate().expect("clean new fsck").valid);
                snapshot_tree(&ro)
            };
            assert_ne!(old_tree, new_tree, "{label}: op must change tree");
            if label == "rename_same_dir" {
                let ro = Ext4Volume::open_file_read_only(&work_img).expect("open same_dir new");
                assert_eq!(
                    ro.stat("/same_dir").expect("stat same_dir after").size,
                    (BLOCK_SIZE * 2) as u64,
                    "rename_same_dir must span 2 directory blocks"
                );
            }

            let mut saw_old = false;
            let mut saw_unclean = false;
            let mut saw_new = false;
            let mut verified_recovery_old = false;
            let mut verified_recovery_new = false;

            // 2. For every phase, test EVERY subset of its blocks (all earlier phases whole,
            //    nothing of any later phase, EXT4_VALID_FS cleared as before clean close).
            let mut prior_blocks: Vec<u32> = Vec::new();
            for (pidx, phase) in phases.iter().enumerate() {
                let subset_count = 1usize << phase.len();
                for mask in 0..subset_count {
                    let mut cut_bytes = seed_bytes.clone();
                    for &b in &prior_blocks {
                        copy_block(&mut cut_bytes, &after_bytes, b);
                    }
                    let mut subset_blocks: Vec<u32> = Vec::new();
                    for (bit, &b) in phase.iter().enumerate() {
                        if (mask & (1usize << bit)) != 0 {
                            copy_block(&mut cut_bytes, &after_bytes, b);
                            subset_blocks.push(b);
                        }
                    }
                    clear_valid_flag(&mut cut_bytes);
                    std::fs::write(&work_img, &cut_bytes).expect("write subset cut image");
                    assert_eq!(
                        test_read_s_state(&work_img) & EXT4_VALID_FS,
                        0,
                        "{label} phase={pidx} subset={subset_blocks:?}: EXT4_VALID_FS must stay cleared"
                    );

                    // A. Read-only open: either refused `IMAGE_UNCLEAN` (0 bytes changed) or
                    //    every file & dir is EXACTLY `old_tree` or EXACTLY `new_tree`.
                    let ro_outcome = match Ext4Volume::open_file_read_only(&work_img) {
                        Err(e) => {
                            assert!(
                                e.starts_with("IMAGE_UNCLEAN:"),
                                "{label} phase={pidx} subset={subset_blocks:?}: expected IMAGE_UNCLEAN, got {e:?}"
                            );
                            assert_eq!(
                                std::fs::read(&work_img).expect("read after ro refusal"),
                                cut_bytes,
                                "{label} phase={pidx} subset={subset_blocks:?}: ro refusal must change zero bytes"
                            );
                            saw_unclean = true;
                            None
                        }
                        Ok(ro) => {
                            assert!(
                                ro.fsck_validate().expect("ro fsck after subset cut").valid,
                                "{label} phase={pidx} subset={subset_blocks:?}"
                            );
                            let tree = snapshot_tree(&ro);
                            let is_old = tree == old_tree;
                            let is_new = tree == new_tree;
                            assert!(
                                is_old || is_new,
                                "{label} phase={pidx} prior={prior_blocks:?} subset={subset_blocks:?}: opened unclean image had a mixed tree!"
                            );
                            if is_old {
                                saw_old = true;
                            } else {
                                saw_new = true;
                            }
                            assert_eq!(
                                std::fs::read(&work_img).expect("read after ro ok"),
                                cut_bytes,
                                "{label} phase={pidx} subset={subset_blocks:?}: ro open must change zero bytes"
                            );
                            Some((is_old, tree))
                        }
                    };

                    // B. Writable open must agree with read-only open (refuse with 0 bytes
                    //    changed, or see exact same tree; plus full write+close recovery on old/new).
                    match ro_outcome {
                        None => {
                            let w_err = Ext4ImageSession::open(&work_img)
                                .err()
                                .expect("writable open on unclean subset must also refuse");
                            assert!(
                                w_err.starts_with("IMAGE_UNCLEAN:"),
                                "{label} phase={pidx} subset={subset_blocks:?}: writable open expected IMAGE_UNCLEAN, got {w_err:?}"
                            );
                            assert_eq!(
                                std::fs::read(&work_img).expect("read after writable refusal"),
                                cut_bytes,
                                "{label} phase={pidx} subset={subset_blocks:?}: writable refusal must change zero bytes"
                            );
                        }
                        Some((is_old, expected_tree)) => {
                            let need_write_recovery = if is_old {
                                !verified_recovery_old
                            } else {
                                !verified_recovery_new
                            };
                            {
                                let (_s2, mut v2) = Ext4ImageSession::open(&work_img)
                                    .expect("writable open on consistent subset must succeed");
                                assert_eq!(
                                    snapshot_tree(&v2),
                                    expected_tree,
                                    "{label} phase={pidx} subset={subset_blocks:?}: writable open must see exact same tree"
                                );
                                if need_write_recovery {
                                    v2.write_file("/after_cut.txt", b"clean-recovery")
                                        .expect("write after recovery");
                                }
                            }
                            if need_write_recovery {
                                if is_old {
                                    verified_recovery_old = true;
                                } else {
                                    verified_recovery_new = true;
                                }
                                assert_ne!(
                                    test_read_s_state(&work_img) & EXT4_VALID_FS,
                                    0,
                                    "{label} phase={pidx} subset={subset_blocks:?}: clean end of second open must restore EXT4_VALID_FS"
                                );
                                let verify = Ext4Volume::open_file_read_only(&work_img)
                                    .expect("verify after second close");
                                assert!(verify.fsck_validate().expect("verify fsck").valid);
                                let mut expected_after = expected_tree;
                                expected_after.insert(
                                    "/after_cut.txt".to_string(),
                                    b"clean-recovery".to_vec(),
                                );
                                assert_eq!(
                                    snapshot_tree(&verify),
                                    expected_after,
                                    "{label} phase={pidx} subset={subset_blocks:?}: final tree after second open/close mismatch"
                                );
                            }
                        }
                    }
                }
                prior_blocks.extend(phase.iter().copied());
            }

            assert!(
                saw_old && saw_unclean && saw_new,
                "{label}: expected to observe old ({saw_old}), unclean ({saw_unclean}), and new ({saw_new}) subset cuts"
            );
            assert!(
                verified_recovery_old && verified_recovery_new,
                "{label}: expected clean write recovery from both old and new cuts"
            );
        }

        // 2b. Single-block atomic same-dir rename (`/same_1blk.txt` -> `/same_1blk_moved.txt`):
        //     updates one directory block atomically, so every subset is exact old or exact new.
        {
            std::fs::write(&work_img, &seed_bytes).expect("reset for 1-blk rename");
            let log = Arc::new(Mutex::new(Vec::new()));
            {
                let (session, mut vol) = Ext4ImageSession::open(&work_img).expect("open 1-blk");
                session.attach_disk_log(Arc::clone(&log));
                vol.rename("/same_1blk.txt", "/same_1blk_moved.txt")
                    .expect("1-blk same-dir rename");
            }
            let after_bytes = std::fs::read(&work_img).expect("read 1-blk after");
            let phases = extract_phases("rename_same_dir_1blk", &log.lock().unwrap());
            let new_tree = {
                let ro = Ext4Volume::open_file_read_only(&work_img).expect("open 1-blk new");
                assert!(ro.fsck_validate().expect("1-blk fsck").valid);
                snapshot_tree(&ro)
            };
            let mut saw_old = false;
            let mut saw_new = false;
            let mut prior_blocks: Vec<u32> = Vec::new();
            for phase in &phases {
                for mask in 0usize..(1usize << phase.len()) {
                    let mut cut_bytes = seed_bytes.clone();
                    for &b in &prior_blocks {
                        copy_block(&mut cut_bytes, &after_bytes, b);
                    }
                    for (bit, &b) in phase.iter().enumerate() {
                        if (mask & (1usize << bit)) != 0 {
                            copy_block(&mut cut_bytes, &after_bytes, b);
                        }
                    }
                    clear_valid_flag(&mut cut_bytes);
                    std::fs::write(&work_img, &cut_bytes).expect("write 1-blk subset");
                    match Ext4Volume::open_file_read_only(&work_img) {
                        Err(e) => {
                            assert!(e.starts_with("IMAGE_UNCLEAN:"), "1-blk err={e:?}");
                            assert_eq!(std::fs::read(&work_img).unwrap(), cut_bytes);
                        }
                        Ok(ro) => {
                            let tree = snapshot_tree(&ro);
                            assert!(
                                tree == old_tree || tree == new_tree,
                                "rename_same_dir_1blk produced a mixed tree"
                            );
                            if tree == old_tree {
                                saw_old = true;
                            } else {
                                saw_new = true;
                            }
                        }
                    }
                }
                prior_blocks.extend(phase.iter().copied());
            }
            assert!(saw_old && saw_new, "1-blk rename must observe old and new");
        }

        // 2c. Live injected sequential fault cuts on `overwrite_grow` still exercise
        //     `fail_after_blocks` and `fail_on_block_sync` directly through `write_dirty_blocks`.
        {
            std::fs::write(&work_img, &seed_bytes).expect("reset injected grow");
            let log = Arc::new(Mutex::new(Vec::new()));
            {
                let (session, mut vol) = Ext4ImageSession::open(&work_img).expect("open grow");
                session.attach_disk_log(Arc::clone(&log));
                vol.write_file("/grow.txt", &grow_new_data)
                    .expect("clean grow");
            }
            let grow_new_tree = {
                let ro = Ext4Volume::open_file_read_only(&work_img).expect("open grow new");
                snapshot_tree(&ro)
            };
            let total_writes = log
                .lock()
                .unwrap()
                .iter()
                .filter(|x| matches!(x, DiskWriteOp::WriteBlock { .. }))
                .count();
            for cut in 0..=total_writes {
                std::fs::write(&work_img, &seed_bytes).expect("restore seed for injected cut");
                {
                    let (session, mut vol) =
                        Ext4ImageSession::open(&work_img).expect("open injected cut");
                    if cut < total_writes {
                        session.set_fail_after_blocks(Some(cut));
                    } else {
                        session.set_fail_on_block_sync(true);
                    }
                    let err = vol
                        .write_file("/grow.txt", &grow_new_data)
                        .expect_err("injected cut must fail");
                    assert!(err.contains("injected I/O error"), "cut={cut}: {err}");
                }
                assert_eq!(test_read_s_state(&work_img) & EXT4_VALID_FS, 0);
                match Ext4Volume::open_file_read_only(&work_img) {
                    Err(e) => assert!(e.starts_with("IMAGE_UNCLEAN:"), "cut={cut}: {e}"),
                    Ok(ro) => {
                        let t = snapshot_tree(&ro);
                        assert!(t == old_tree || t == grow_new_tree, "cut={cut} mixed tree");
                    }
                }
            }
        }

        // 3. Full disk: no reuse in place! Create a 32-block image where `/target.bin` owns 2
        //    blocks and only 1 free block remains (so `free + old = 3 >= 2`, which old in-place
        //    reuse accepted, while out-of-place refuses and changes zero bytes).
        let full_img = base.join("no_reuse.ext4");
        {
            let mut vol = Ext4Volume::create_file(&full_img, 32, "noreuse").expect("create 32");
            let old_target: Vec<u8> = (0..(BLOCK_SIZE + 500)).map(|i| (i % 199) as u8).collect();
            vol.write_file("/target.bin", &old_target)
                .expect("write 2-block target");
            let free = vol.fsck_validate().expect("fsck pre-fill").free_blocks as usize;
            assert!(free >= 2);
            // Consume all but 1 free block so 1 free block remains (< 2 blocks needed).
            let filler = vec![0x77u8; (free - 1) * BLOCK_SIZE];
            vol.write_file("/filler.bin", &filler)
                .expect("leave exactly 1 free block");
            assert_eq!(vol.fsck_validate().expect("fsck 1 free").free_blocks, 1);
        }
        let full_before = std::fs::read(&full_img).expect("snapshot full_img");
        {
            let mut vol = Ext4Volume::open_file(&full_img).expect("open full_img");
            let err = vol
                .write_file("/target.bin", &vec![0xEEu8; BLOCK_SIZE + 500])
                .expect_err("overwrite with insufficient free blocks beside old must refuse");
            assert!(
                err.contains("out of free data blocks"),
                "unexpected full-disk error: {err:?}"
            );
            // In-RAM volume is untouched and clean.
            let old_target: Vec<u8> = (0..(BLOCK_SIZE + 500)).map(|i| (i % 199) as u8).collect();
            assert_eq!(vol.read_file("/target.bin").unwrap(), old_target);
            assert!(vol.fsck_validate().expect("fsck after full refusal").valid);
        }
        assert_eq!(
            std::fs::read(&full_img).expect("read full_img after refusal"),
            full_before,
            "full-disk refusal must change zero bytes on disk"
        );

        drop(std::fs::remove_dir_all(&base));
    }

    /// All six concrete image kinds that `e2fsck -fn` rejects under the
    /// published ext4 format must be refused by `Ext4Volume::open_bytes` / `fsck_validate()`.
    #[test]
    fn fsck_rejects_all_six_e2fsck_invalid_image_kinds() {
        let mut base_vol = Ext4Volume::format_memory(64, "f4test").expect("format f4");
        let seed_ino = base_vol
            .write_file("/seed.txt", b"seed-data")
            .expect("seed file");
        let empty_ino = base_vol.write_file("/empty.txt", b"").expect("empty file");
        assert!(base_vol.fsck_validate().expect("clean base").valid);
        let clean = base_vol.to_bytes();

        let inode_off = |ino: u32| -> usize {
            (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE
        };
        let root_blk = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
        let assert_rejected = |label: &str, img: &[u8], needle: &str| {
            let err = Ext4Volume::open_bytes(img)
                .and_then(|v| v.fsck_validate())
                .err()
                .unwrap_or_else(|| panic!("{label}: invalid image must be rejected"));
            assert!(
                err.contains(needle),
                "{label}: expected error containing {needle:?}, got {err:?}"
            );
        };

        // Kind 1: Mismatched or out-of-range directory entry `file_type` (`7` = SYMLINK on a
        //         regular file, `8` / `255` invalid kind, or `.` = REG_FILE). Valid `0` (UNKNOWN)
        //         and matching `3..=7` entries are covered positively in their own test.
        let seed_name_pos = clean[root_blk..root_blk + BLOCK_SIZE]
            .windows(8)
            .position(|w| w == b"seed.txt")
            .expect("find seed.txt in root dir");
        for bad_ft in [EXT4_FT_SYMLINK, 8u8, 255u8] {
            let mut img = clean.clone();
            img[root_blk + seed_name_pos - 1] = bad_ft;
            assert_rejected(&format!("kind1_ft_{bad_ft}"), &img, "file_type");
        }
        {
            let mut img = clean.clone();
            img[root_blk + 7] = EXT4_FT_REG_FILE;
            assert_rejected("kind1_dot_ft", &img, "entry 0 of block 0 must be `.`");
        }

        // Kind 2: In-use allocated inode with `i_dtime != 0` (root dir and regular file).
        for (label, target_ino) in [
            ("kind2_root_dtime", EXT4_ROOT_INO),
            ("kind2_file_dtime", seed_ino),
        ] {
            let mut img = clean.clone();
            put_u32(&mut img, inode_off(target_ino) + 0x14, 1);
            assert_rejected(label, &img, "i_dtime=1");
        }

        // Kind 3: Unset padding bits at end of block bitmap or inode bitmap.
        {
            let mut img = clean.clone();
            let b_off = (BLOCK_BITMAP_BLOCK as usize) * BLOCK_SIZE + (64 / 8);
            img[b_off] &= !(1u8 << (64 % 8));
            assert_rejected(
                "kind3_block_bitmap_pad",
                &img,
                "block bitmap padding bit 64",
            );
        }
        {
            let mut img = clean.clone();
            let i_off = (INODE_BITMAP_BLOCK as usize) * BLOCK_SIZE + (128 / 8);
            img[i_off] &= !(1u8 << (128 % 8));
            assert_rejected(
                "kind3_inode_bitmap_pad",
                &img,
                "inode bitmap padding bit 128",
            );
        }

        // Kind 4: Directory extent with non-zero `logical_block` (hole/past EOF), file extent
        //         past EOF, and empty regular file with `eh_max == 0`.
        {
            let mut img = clean.clone();
            put_u32(&mut img, inode_off(EXT4_ROOT_INO) + 0x28 + 12, 10);
            assert_rejected(
                "kind4_dir_logical_10",
                &img,
                "extent hole or offset mismatch",
            );
        }
        {
            let mut img = clean.clone();
            put_u32(&mut img, inode_off(seed_ino) + 0x28 + 12, 1);
            assert_rejected("kind4_file_past_eof", &img, "exceeds i_size");
        }
        {
            let mut img = clean.clone();
            put_u16(&mut img, inode_off(empty_ino) + 0x28 + 4, 0);
            assert_rejected("kind4_empty_eh_max_0", &img, "max=0");
        }

        // Kind 5: `.` and `..` not at entries 0 and 1 of directory block 0 (entry `/seed.txt`
        //         moved to offset 0 before `.` and `..`, AND leading deleted `ino == 0` entry).
        {
            let mut img = clean.clone();
            let blk = &mut img[root_blk..root_blk + BLOCK_SIZE];
            blk.fill(0);
            // Place `seed.txt` (rec_len 16) at offset 0, `.` at 16, `..` at 28, `empty.txt` at 40.
            put_u32(blk, 0, seed_ino);
            put_u16(blk, 4, 16);
            blk[6] = 8;
            blk[7] = EXT4_FT_REG_FILE;
            blk[8..16].copy_from_slice(b"seed.txt");
            put_u32(blk, 16, EXT4_ROOT_INO);
            put_u16(blk, 20, 12);
            blk[22] = 1;
            blk[23] = EXT4_FT_DIR;
            blk[24] = b'.';
            put_u32(blk, 28, EXT4_ROOT_INO);
            put_u16(blk, 32, 12);
            blk[34] = 2;
            blk[35] = EXT4_FT_DIR;
            blk[36..38].copy_from_slice(b"..");
            put_u32(blk, 40, empty_ino);
            put_u16(blk, 44, (BLOCK_SIZE - 40) as u16);
            blk[46] = 9;
            blk[47] = EXT4_FT_REG_FILE;
            blk[48..57].copy_from_slice(b"empty.txt");
            assert_rejected(
                "kind5_misplaced_dot_dotdot",
                &img,
                "entry 0 of block 0 must be `.`",
            );
        }
        {
            let mut img = clean.clone();
            let blk = &mut img[root_blk..root_blk + BLOCK_SIZE];
            blk.fill(0);
            // Leading deleted entry (`ino = 0, rec_len = 8`) before `.` and `..`.
            put_u32(blk, 0, 0);
            put_u16(blk, 4, 8);
            put_u32(blk, 8, EXT4_ROOT_INO);
            put_u16(blk, 12, 12);
            blk[14] = 1;
            blk[15] = EXT4_FT_DIR;
            blk[16] = b'.';
            put_u32(blk, 20, EXT4_ROOT_INO);
            put_u16(blk, 24, 12);
            blk[26] = 2;
            blk[27] = EXT4_FT_DIR;
            blk[28..30].copy_from_slice(b"..");
            put_u32(blk, 32, seed_ino);
            put_u16(blk, 36, 16);
            blk[38] = 8;
            blk[39] = EXT4_FT_REG_FILE;
            blk[40..48].copy_from_slice(b"seed.txt");
            put_u32(blk, 48, empty_ino);
            put_u16(blk, 52, (BLOCK_SIZE - 48) as u16);
            blk[54] = 9;
            blk[55] = EXT4_FT_REG_FILE;
            blk[56..65].copy_from_slice(b"empty.txt");
            assert_rejected(
                "kind5_leading_deleted",
                &img,
                "entry 0 of block 0 must be `.`",
            );
        }
        {
            let mut img = clean.clone();
            let blk = &mut img[root_blk..root_blk + BLOCK_SIZE];
            blk.fill(0);
            // Valid `.` at entry 0, but `seed.txt` at entry 1 and `..` misplaced to entry 2.
            put_u32(blk, 0, EXT4_ROOT_INO);
            put_u16(blk, 4, 12);
            blk[6] = 1;
            blk[7] = EXT4_FT_DIR;
            blk[8] = b'.';
            put_u32(blk, 12, seed_ino);
            put_u16(blk, 16, 16);
            blk[18] = 8;
            blk[19] = EXT4_FT_REG_FILE;
            blk[20..28].copy_from_slice(b"seed.txt");
            put_u32(blk, 28, EXT4_ROOT_INO);
            put_u16(blk, 32, 12);
            blk[34] = 2;
            blk[35] = EXT4_FT_DIR;
            blk[36..38].copy_from_slice(b"..");
            put_u32(blk, 40, empty_ino);
            put_u16(blk, 44, (BLOCK_SIZE - 40) as u16);
            blk[46] = 9;
            blk[47] = EXT4_FT_REG_FILE;
            blk[48..57].copy_from_slice(b"empty.txt");
            assert_rejected(
                "kind5_misplaced_dotdot",
                &img,
                "entry 1 of block 0 must be `..`",
            );
        }

        // Kind 6: Corrupt unchecked superblock / extra-inode / state fields.
        {
            let mut img = clean.clone();
            put_u32(&mut img, EXT4_SB_OFFSET + 0x08, 999_999);
            assert_rejected("kind6_r_blocks", &img, "s_r_blocks_count_lo");
        }
        {
            let mut img = clean.clone();
            put_u32(&mut img, EXT4_SB_OFFSET + 0x1C, 99);
            assert_rejected("kind6_log_cluster_size", &img, "s_log_cluster_size");
        }
        {
            let mut img = clean.clone();
            put_u32(&mut img, EXT4_SB_OFFSET + 0x24, 0);
            assert_rejected("kind6_clusters_per_group", &img, "s_clusters_per_group");
        }
        {
            let mut img = clean.clone();
            put_u32(&mut img, EXT4_SB_OFFSET + 0xE8, 11);
            assert_rejected("kind6_last_orphan", &img, "s_last_orphan");
        }
        {
            let mut img = clean.clone();
            put_u16(&mut img, inode_off(seed_ino) + 0x80, 0xFFFF);
            assert_rejected("kind6_extra_isize", &img, "i_extra_isize");
        }
        for (label, target_ino) in [
            ("kind6_extra_isize_misaligned_file", seed_ino),
            ("kind6_extra_isize_misaligned_root", EXT4_ROOT_INO),
        ] {
            let mut img = clean.clone();
            put_u16(&mut img, inode_off(target_ino) + 0x80, 33);
            assert_rejected(label, &img, "i_extra_isize=33");
        }
        {
            let mut img = clean.clone();
            put_u16(
                &mut img,
                EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET,
                EXT4_VALID_FS | EXT4_ERROR_FS,
            );
            assert_rejected("kind6_error_fs", &img, "EXT4_ERROR_FS");
        }
        {
            let mut img = clean.clone();
            put_u16(
                &mut img,
                EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET,
                EXT4_VALID_FS | EXT4_ORPHAN_FS,
            );
            assert_rejected("kind6_orphan_fs", &img, "EXT4_ORPHAN_FS");
        }
    }

    /// `reopen_if_same_file` must NOT overwrite `inner.path` before
    /// verifying that the candidate path still points to the held inode, so a symlink swapped
    /// mid-remount fails closed without poisoning the held session.
    #[cfg(unix)]
    #[test]
    fn reopen_if_same_file_does_not_corrupt_session_path_on_race() {
        let base =
            std::env::temp_dir().join(format!("fos-ext4-reopen-race-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");
        let a = base.join("a.ext4");
        let b = base.join("b.ext4");
        let link = base.join("s.ext4");
        {
            let mut va = Ext4Volume::create_file(&a, 64, "imga").expect("create a");
            va.write_file("/who.txt", b"a").expect("write a");
        }
        {
            let mut vb = Ext4Volume::create_file(&b, 64, "imgb").expect("create b");
            vb.write_file("/who.txt", b"b").expect("write b");
        }
        std::os::unix::fs::symlink(&a, &link).expect("symlink s -> a");

        let (session, mut vol) = Ext4ImageSession::open(&a).expect("open a");
        // Verify that a same-file reopen NEVER releases the exclusive lock mid-call.
        let mut check_lock_held_mid_reopen = || {
            let busy = Ext4Volume::open_file(&a)
                .err()
                .expect("exclusive lock must stay held during reopen_if_same_file");
            assert!(busy.starts_with("IMAGE_BUSY:"), "{busy:?}");
        };
        let reopened = session
            .reopen_if_same_file_impl(&a, Some(&mut check_lock_held_mid_reopen))
            .expect("same-file reopen must succeed")
            .expect("same-file reopen must return Some(vol)");
        assert_eq!(reopened.read_file("/who.txt").unwrap(), b"a");
        drop(reopened);

        // Passing a DIFFERENT image returns `Ok(None)` without mutating `inner.path`.
        assert!(
            session
                .reopen_if_same_file(&b)
                .expect("different file must return Ok(None)")
                .is_none(),
            "reopen_if_same_file on a different image must return None"
        );
        assert_eq!(session.inner.lock().unwrap().path, a);

        // Passing a symlink to the SAME file returns `Ok(Some(_))` WITHOUT overwriting `inner.path`.
        let reopened_link = session
            .reopen_if_same_file(&link)
            .expect("same-file symlink reopen must succeed")
            .expect("same-file symlink reopen must return Some(vol)");
        assert_eq!(reopened_link.read_file("/who.txt").unwrap(), b"a");
        drop(reopened_link);
        assert_eq!(
            session.inner.lock().unwrap().path,
            a,
            "reopen_if_same_file itself must leave inner.path unchanged until caller commits mount"
        );

        // Verify that `sync_and_read_volume` actually invokes `sync_all()` on the locked file.
        let sync_log = Arc::new(Mutex::new(Vec::new()));
        session.attach_disk_log(Arc::clone(&sync_log));
        let synced_vol = session
            .sync_and_read_volume()
            .expect("sync_and_read_volume");
        assert_eq!(synced_vol.read_file("/who.txt").unwrap(), b"a");
        drop(synced_vol);
        assert_eq!(
            *sync_log.lock().unwrap(),
            vec![DiskWriteOp::SyncAll],
            "sync_and_read_volume must execute SyncAll on the locked file"
        );

        let mut swap_symlink = || {
            let tmp_link = base.join("s_tmp.ext4");
            std::os::unix::fs::symlink(&b, &tmp_link).expect("symlink tmp -> b");
            std::fs::rename(&tmp_link, &link).expect("atomic swap s -> b");
        };
        let err = session
            .reopen_if_same_file_impl(&link, Some(&mut swap_symlink))
            .err()
            .expect("swapped symlink remount must fail");
        assert!(err.contains("was replaced on disk"), "{err:?}");

        // The held session's stored path must STILL be `a`, so writes/syncs/close on `a` succeed.
        assert_eq!(session.inner.lock().unwrap().path, a);
        vol.write_file("/after.txt", b"still-a")
            .expect("held session must keep working after failed remount");

        // Reopen and sync_and_read_volume AFTER completed writes (`completed_writes > 0`) must
        // carry the session's current write generation so the returned handles remain writable.
        let mut reopened_after = session
            .reopen_if_same_file(&a)
            .expect("reopen_if_same_file after completed write")
            .expect("same file must return Some");
        reopened_after
            .write_file("/via_reopen.txt", b"reopen-ok")
            .expect("reopened handle after write must accept writes");
        let stale_old_read = vol
            .read_file("/after.txt")
            .expect_err("older handle must refuse reads once reopened handle wrote");
        assert!(
            stale_old_read.starts_with("IMAGE_STALE:"),
            "{stale_old_read:?}"
        );
        assert_eq!(ext4_error_exit_code(&stale_old_read), Some(4));

        let mut synced_after = session
            .sync_and_read_volume()
            .expect("sync_and_read_volume after completed writes");
        synced_after
            .write_file("/via_sync_read.txt", b"sync-read-ok")
            .expect("sync_and_read_volume handle after write must accept writes");
        drop((reopened_after, synced_after, vol, session));

        let verify = Ext4Volume::open_file_read_only(&a).expect("reopen a cleanly");
        assert_eq!(verify.read_file("/after.txt").unwrap(), b"still-a");
        assert_eq!(verify.read_file("/via_reopen.txt").unwrap(), b"reopen-ok");
        assert_eq!(
            verify.read_file("/via_sync_read.txt").unwrap(),
            b"sync-read-ok"
        );
        assert_ne!(test_read_s_state(&a) & EXT4_VALID_FS, 0);
        drop(verify);

        // After an I/O error fails a session, both `reopen_if_same_file` and
        // `sync_and_read_volume` must refuse with `IMAGE_UNCLEAN`.
        let (fail_session, mut fail_vol) = Ext4ImageSession::open(&a).expect("reopen a rw");
        fail_session.set_fail_after_blocks(Some(1));
        assert!(
            fail_vol.write_file("/boom.txt", b"boom").is_err(),
            "injected I/O error must fail write"
        );
        let reopen_err = fail_session
            .reopen_if_same_file(&a)
            .err()
            .expect("reopen_if_same_file on failed session must refuse");
        assert!(
            reopen_err.starts_with("IMAGE_UNCLEAN:"),
            "expected IMAGE_UNCLEAN from reopen_if_same_file, got {reopen_err:?}"
        );
        let sync_read_err = fail_session
            .sync_and_read_volume()
            .err()
            .expect("sync_and_read_volume on failed session must refuse");
        assert!(
            sync_read_err.starts_with("IMAGE_UNCLEAN:"),
            "expected IMAGE_UNCLEAN from sync_and_read_volume, got {sync_read_err:?}"
        );
        drop((fail_vol, fail_session));
        drop(std::fs::remove_dir_all(&base));
    }

    /// Any error out of `Ext4Volume::sync` / `write_dirty_blocks` — including
    /// `path_matches_session` before the first byte hits disk — ends the session so mutated RAM
    /// sets cannot reuse a still-live block or zero a newly written file. Nothing written leaves
    /// `EXT4_VALID_FS` as it was on disk and reopening shows the old tree.
    #[cfg(unix)]
    #[test]
    fn pre_write_sync_error_ends_session_for_every_mutator_and_prevents_block_reuse() {
        let base =
            std::env::temp_dir().join(format!("fos-ext4-prewrite-sync-err-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");

        type MutFn = Box<dyn Fn(&mut Ext4Volume) -> Result<(), String>>;
        let ops: Vec<(&str, MutFn)> = vec![
            ("unlink", Box::new(|v| v.unlink("/a.txt"))),
            (
                "overwrite_existing",
                Box::new(|v| v.write_file("/a.txt", b"replaced-a").map(|_| ())),
            ),
            (
                "write_new_file",
                Box::new(|v| v.write_file("/brand_new.txt", b"new-payload").map(|_| ())),
            ),
            (
                "append_file",
                Box::new(|v| v.append_file("/a.txt", b"-more").map(|_| ())),
            ),
            (
                "rename_onto_file",
                Box::new(|v| v.rename("/src.txt", "/a.txt")),
            ),
            ("mkdir", Box::new(|v| v.mkdir("/newdir").map(|_| ()))),
            ("mkdir_p", Box::new(|v| v.mkdir_p("/p/q").map(|_| ()))),
            ("rmdir", Box::new(|v| v.rmdir("/empty"))),
            (
                "set_mtime",
                Box::new(|v| v.set_mtime("/a.txt", 1_780_000_000)),
            ),
        ];

        for (label, op) in ops {
            let img = base.join(format!("{label}.ext4"));
            let tmp = base.join(format!("{label}.moved.ext4"));
            {
                let mut seed = Ext4Volume::create_file(&img, 64, "preerr").expect("create seed");
                seed.write_file("/a.txt", b"old-a-payload").expect("seed a");
                seed.write_file("/src.txt", b"src-payload")
                    .expect("seed src");
                seed.mkdir("/empty").expect("seed empty");
            }
            let before_bytes = std::fs::read(&img).expect("snapshot before");
            let before_tree = {
                let ro = Ext4Volume::open_file_read_only(&img).expect("open ro before");
                snapshot_tree(&ro)
            };
            assert_ne!(test_read_s_state(&img) & EXT4_VALID_FS, 0);

            {
                let mut vol = Ext4Volume::open_file(&img).expect("open rw");
                std::fs::rename(&img, &tmp).expect("move image away");
                let err = op(&mut vol)
                    .expect_err("mutation with moved path must fail at path_matches_session");
                assert!(
                    err.contains("No such file")
                        || err.contains("was replaced on disk")
                        || err.contains("ext4 image"),
                    "{label}: unexpected pre-write error: {err:?}"
                );
                // Move the exact same file back: the session must stay permanently ended so a
                // second write cannot reuse block 13 or zero `/b.txt` in Phase 3.
                std::fs::rename(&tmp, &img).expect("move image back");
                assert_ne!(
                    test_read_s_state(&img) & EXT4_VALID_FS,
                    0,
                    "{label}: no byte was written so EXT4_VALID_FS on disk must stay set"
                );
                let second_w = vol
                    .write_file("/b.txt", b"live-b")
                    .expect_err("second write on ended session must refuse IMAGE_UNCLEAN");
                assert!(
                    second_w.starts_with("IMAGE_UNCLEAN:")
                        && second_w.contains("earlier write broke off"),
                    "{label}: unexpected second write error: {second_w:?}"
                );
                let second_r = vol
                    .read_file("/a.txt")
                    .expect_err("read on ended session must refuse IMAGE_UNCLEAN");
                assert!(
                    second_r.starts_with("IMAGE_UNCLEAN:")
                        && second_r.contains("earlier write broke off"),
                    "{label}: unexpected read error: {second_r:?}"
                );
                let second_fsck = vol
                    .fsck_validate()
                    .expect_err("fsck_validate on ended session must refuse IMAGE_UNCLEAN");
                assert!(
                    second_fsck.starts_with("IMAGE_UNCLEAN:")
                        && second_fsck.contains("earlier write broke off"),
                    "{label}: unexpected fsck error: {second_fsck:?}"
                );
                for (mlabel, merr) in [
                    ("list_dir", vol.list_dir("/").unwrap_err()),
                    ("stat", vol.stat("/a.txt").unwrap_err()),
                    ("inode_mtime", vol.inode_mtime("/a.txt").unwrap_err()),
                ] {
                    assert!(
                        merr.starts_with("IMAGE_UNCLEAN:")
                            && merr.contains("earlier write broke off"),
                        "{label}/{mlabel}: unexpected error: {merr:?}"
                    );
                }
                let ended_findings = vol.fsck_findings();
                assert!(
                    ended_findings
                        .iter()
                        .any(|f| f.starts_with("IMAGE_UNCLEAN:")
                            && f.contains("earlier write broke off")),
                    "{label}: fsck_findings must report IMAGE_UNCLEAN: {ended_findings:?}"
                );
            }

            // Drop wrote nothing; disk bytes and clean flag match before, and reopening shows
            // the exact old tree; writing `/b.txt` on the fresh handle preserves its payload.
            assert_eq!(
                std::fs::read(&img).expect("read after drop"),
                before_bytes,
                "{label}: failed pre-write sync must change zero bytes on disk"
            );
            {
                let mut reopened = Ext4Volume::open_file(&img).expect("reopen clean old image");
                assert_eq!(
                    snapshot_tree(&reopened),
                    before_tree,
                    "{label}: reopened image must show exact old tree"
                );
                reopened
                    .write_file("/b.txt", b"live-b")
                    .expect("write /b.txt on fresh session");
                assert_eq!(
                    reopened.read_file("/b.txt").expect("read /b.txt"),
                    b"live-b",
                    "{label}: /b.txt must never come back empty/zeroed"
                );
            }
            let verify = Ext4Volume::open_file_read_only(&img).expect("verify final");
            assert!(verify.fsck_validate().expect("final fsck").valid);
            assert_eq!(verify.read_file("/b.txt").expect("final /b.txt"), b"live-b");
        }

        drop(std::fs::remove_dir_all(&base));
    }

    /// A session counts its completed writes and every `Ext4Volume` keeps the count it was read
    /// at; a write through a stale handle is refused before the first byte hits disk (preventing
    /// both Phase 1 overwrite of a live block and resurrection of unlinked/zeroed files).
    #[test]
    fn stale_second_volume_handle_is_refused_before_first_byte() {
        let base =
            std::env::temp_dir().join(format!("fos-ext4-stale-handle-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");

        // Sequence 1: v1 writes `/new1.txt`, then stale v2 attempts to write `/new2.txt` with a
        // Phase-1 power-cut hook armed; v2 must fail before writing a single block, leaving
        // `/new1.txt` intact and the session healthy.
        let img1 = base.join("seq1.ext4");
        drop(Ext4Volume::create_file(&img1, 64, "stale1").expect("create seq1"));
        {
            let (s, mut v1) = Ext4ImageSession::open(&img1).expect("open seq1");
            let mut v2 = Ext4Volume::open_with_session(Arc::clone(&s)).expect("open v2");
            v1.write_file("/new1.txt", b"secret-v1")
                .expect("v1 write new1");
            let after_v1_bytes = std::fs::read(&img1).expect("snapshot after v1");
            let log = Arc::new(Mutex::new(Vec::new()));
            s.attach_disk_log(Arc::clone(&log));
            s.set_fail_after_blocks(Some(1));

            let err = v2
                .write_file("/new2.txt", b"CORRUPT-V2")
                .expect_err("stale v2 write must be refused before Phase 1");
            assert!(err.starts_with("IMAGE_STALE:"), "unexpected err: {err:?}");
            assert_eq!(ext4_error_exit_code(&err), Some(4));
            assert!(
                log.lock().unwrap().is_empty(),
                "stale v2 must write zero blocks to disk: {:?}",
                log.lock().unwrap()
            );
            assert_eq!(
                std::fs::read(&img1).expect("bytes after stale v2"),
                after_v1_bytes,
                "stale v2 refusal must change zero bytes on disk"
            );

            // Every other write and every read/fsck method on stale v2 must also refuse
            // `IMAGE_STALE` (exit code 4).
            let check_stale = |label: &str, e: String| {
                assert!(e.starts_with("IMAGE_STALE:"), "{label}: {e:?}");
                assert_eq!(ext4_error_exit_code(&e), Some(4), "{label}: {e:?}");
            };
            check_stale("v2 read_file", v2.read_file("/new1.txt").unwrap_err());
            check_stale("v2 list_dir", v2.list_dir("/").unwrap_err());
            check_stale("v2 stat", v2.stat("/new1.txt").unwrap_err());
            check_stale("v2 inode_mtime", v2.inode_mtime("/new1.txt").unwrap_err());
            check_stale("v2 fsck_validate", v2.fsck_validate().unwrap_err());
            let stale_findings = v2.fsck_findings();
            assert_eq!(stale_findings.len(), 1, "{stale_findings:?}");
            check_stale("v2 fsck_findings", stale_findings[0].clone());
            check_stale("v2 unlink", v2.unlink("/new1.txt").unwrap_err());
            check_stale("v2 rename", v2.rename("/new1.txt", "/x.txt").unwrap_err());
            check_stale("v2 mkdir", v2.mkdir("/d").unwrap_err());
            check_stale("v2 mkdir_p", v2.mkdir_p("/d/sub").unwrap_err());
            check_stale("v2 mkdir_p existing root", v2.mkdir_p("/").unwrap_err());
            check_stale("v2 rmdir", v2.rmdir("/d").unwrap_err());
            check_stale(
                "v2 set_mtime",
                v2.set_mtime("/new1.txt", 1_780_000_000).unwrap_err(),
            );
            check_stale(
                "v2 append_file",
                v2.append_file("/new1.txt", b"x").unwrap_err(),
            );
            check_stale("v2 sync", v2.sync().unwrap_err());
            assert!(log.lock().unwrap().is_empty());

            // Even if a concurrent caller reached `write_dirty_blocks` directly with the older
            // generation, it is refused before the first byte and leaves the session healthy.
            let mut dummy_blocks = v2.blocks.clone();
            let mut dummy_meta = BTreeSet::new();
            dummy_meta.insert(0);
            let direct_err = s
                .write_dirty_blocks(
                    &mut dummy_blocks,
                    &BTreeSet::new(),
                    &dummy_meta,
                    &BTreeSet::new(),
                    0,
                )
                .expect_err("direct write_dirty_blocks with older gen must refuse");
            assert!(
                direct_err.starts_with("IMAGE_STALE:"),
                "unexpected direct err: {direct_err:?}"
            );
            assert_eq!(ext4_error_exit_code(&direct_err), Some(4));
            assert!(log.lock().unwrap().is_empty());

            // Empty no-op `sync()`, refused writes, and `reopen_if_same_file` do not bump
            // `completed_writes`, so the current handle `v1` stays usable.
            s.set_fail_after_blocks(None);
            v1.sync().expect("empty no-op sync keeps v1 current");
            assert!(v1.write_file("/no_such_dir/x.txt", b"x").is_err());
            assert!(v1.unlink("/no_such_file.txt").is_err());
            let _reopened = s
                .reopen_if_same_file(&img1)
                .expect("reopen_if_same_file")
                .expect("same file");

            // After a refused `sync()`, a handle holding uncommitted in-memory writes must never
            // hand out bytes that never reached disk.
            let mut v_raced = Ext4Volume::open_with_session(Arc::clone(&s)).expect("open v_raced");
            let ghost_ino = v_raced.alloc_inode().expect("alloc ghost ino");
            let ghost_ext = v_raced.alloc_blocks(1).expect("alloc ghost blk");
            let ghost_blk = ghost_ext[0].phys_start as usize;
            v_raced.blocks[ghost_blk][..13].copy_from_slice(b"never-on-disk");
            let ghost_inode = InodeDisk {
                mode: EXT4_MODE_FILE,
                uid: 0,
                size: 13,
                atime: 1,
                ctime: 1,
                mtime: 1,
                dtime: 0,
                gid: 0,
                links_count: 1,
                blocks_512: (BLOCK_SIZE / 512) as u32,
                flags: EXT4_EXTENTS_FL,
                extents: ghost_ext,
                raw: InodeDisk::fresh_raw(v_raced.inode_size),
            };
            v_raced
                .write_inode(ghost_ino, &ghost_inode)
                .expect("write ghost inode");
            v_raced
                .insert_dir_entry(EXT4_ROOT_INO, "ghost.txt", ghost_ino, EXT4_FT_REG_FILE)
                .expect("insert ghost dir entry");

            v1.write_file("/v1_still_ok.txt", b"ok").expect(
                "current v1 handle remains usable after stale v2, no-op sync, and refused writes",
            );
            check_stale("v_raced sync", v_raced.sync().unwrap_err());
            check_stale(
                "v_raced read ghost",
                v_raced.read_file("/ghost.txt").unwrap_err(),
            );
            check_stale("v_raced list_dir", v_raced.list_dir("/").unwrap_err());
            check_stale(
                "v_raced stat ghost",
                v_raced.stat("/ghost.txt").unwrap_err(),
            );
            check_stale(
                "v_raced inode_mtime ghost",
                v_raced.inode_mtime("/ghost.txt").unwrap_err(),
            );
            check_stale(
                "v_raced fsck_validate",
                v_raced.fsck_validate().unwrap_err(),
            );
            let raced_findings = v_raced.fsck_findings();
            assert_eq!(raced_findings.len(), 1, "{raced_findings:?}");
            check_stale("v_raced fsck_findings", raced_findings[0].clone());
        }
        assert_ne!(
            test_read_s_state(&img1) & EXT4_VALID_FS,
            0,
            "session closes cleanly after refusing stale v2"
        );
        {
            let ro = Ext4Volume::open_file_read_only(&img1).expect("reopen seq1");
            assert!(ro.fsck_validate().expect("seq1 fsck").valid);
            assert_eq!(ro.read_file("/new1.txt").unwrap(), b"secret-v1");
            assert_eq!(ro.read_file("/v1_still_ok.txt").unwrap(), b"ok");
            assert!(ro.read_file("/new2.txt").is_err());
        }

        // Sequence 2: v1 unlinks `/old.txt` (zeroing its block); stale v2 attempts a write that
        // would otherwise push its old directory/bitmap back and resurrect `/old.txt` pointing to
        // zeroes. v2 must be refused and `/old.txt` must stay deleted.
        let img2 = base.join("seq2.ext4");
        {
            let mut seed = Ext4Volume::create_file(&img2, 64, "stale2").expect("create seq2");
            seed.write_file("/old.txt", b"old-secret-data")
                .expect("seed old");
        }
        {
            let (s, mut v1) = Ext4ImageSession::open(&img2).expect("open seq2");
            let mut v2 = Ext4Volume::open_with_session(Arc::clone(&s)).expect("open v2 seq2");
            v1.unlink("/old.txt").expect("v1 unlink old");
            let after_unlink_bytes = std::fs::read(&img2).expect("snapshot after unlink");

            let err = v2
                .write_file("/other.txt", b"other")
                .expect_err("stale v2 write after v1 unlink must be refused");
            assert!(err.starts_with("IMAGE_STALE:"), "{err:?}");
            assert_eq!(
                std::fs::read(&img2).expect("bytes after stale v2 seq2"),
                after_unlink_bytes
            );
            v1.write_file("/kept.txt", b"kept")
                .expect("v1 continues cleanly");
        }
        {
            let ro = Ext4Volume::open_file_read_only(&img2).expect("reopen seq2");
            assert!(ro.fsck_validate().expect("seq2 fsck").valid);
            assert!(
                ro.read_file("/old.txt").is_err(),
                "/old.txt must stay deleted and never resurrect pointing to zeroes"
            );
            assert_eq!(ro.read_file("/kept.txt").unwrap(), b"kept");
        }

        drop(std::fs::remove_dir_all(&base));
    }

    /// Valid ext4 entries of kind `0` (`UNKNOWN`) and `3..=7` (devices, FIFO, socket, symlinks)
    /// and valid hard-linked files (`links_count == name count`) open, list, and pass `fsck`;
    /// reading an unreadable kind is refused per entry, kind `>= 8` is damage, and hard links
    /// disagreeing with `links_count` are still refused.
    #[test]
    fn other_tool_entry_kinds_and_hard_links_open_list_and_pass_fsck() {
        let base =
            std::env::temp_dir().join(format!("fos-ext4-other-tools-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir");

        // Start from a clean volume with a regular file `/reg_ft0`, a subdir `/dir_ft0`, and a
        // regular file `/hl1` (which we will hard-link to `/hl2`), plus placeholder regular files
        // whose inodes/dir-entries we convert into real ext4 symlinks/devices/FIFO/socket.
        let mut vol = Ext4Volume::format_memory(64, "tools").expect("format");
        let reg_ft0_ino = vol.write_file("/reg_ft0", b"reg-ok").expect("reg_ft0");
        let dir_ft0_ino = vol.mkdir("/dir_ft0").expect("dir_ft0");
        let hl_ino = vol.write_file("/hl1", b"shared-bytes").expect("hl1");
        let fast_lnk_ino = vol.write_file("/fast_lnk", b"").expect("fast_lnk");
        let long_lnk_target =
            b"/a/very/long/symlink/target/path/that/exceeds/sixty/bytes/in/ext4/format!";
        let long_lnk_ino = vol
            .write_file("/long_lnk", long_lnk_target)
            .expect("long_lnk");
        let chr_ino = vol.write_file("/dev_chr", b"").expect("dev_chr");
        let blk_ino = vol.write_file("/dev_blk", b"").expect("dev_blk");
        let fifo_ino = vol.write_file("/my_fifo", b"").expect("my_fifo");
        let sock_ino = vol.write_file("/my_sock", b"").expect("my_sock");
        // Insert a second directory entry `/hl2` pointing to `hl_ino` and bump `hl_ino.links_count`.
        vol.insert_dir_entry(EXT4_ROOT_INO, "hl2", hl_ino, EXT4_FT_REG_FILE)
            .expect("insert hl2");
        let mut hl_inode = vol.read_inode(hl_ino).expect("read hl");
        hl_inode.links_count = 2;
        vol.write_inode(hl_ino, &hl_inode).expect("write hl");

        let mut raw = vol.to_bytes();
        let inode_off = |ino: u32| -> usize {
            (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE
        };
        let root_blk = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
        let patch_root_ft = |buf: &mut [u8], name: &[u8], ft: u8| {
            let pos = buf[root_blk..root_blk + BLOCK_SIZE]
                .windows(name.len())
                .position(|w| w == name)
                .unwrap_or_else(|| panic!("find {:?} in root dir", std::str::from_utf8(name)));
            buf[root_blk + pos - 1] = ft;
        };

        // 1. Kind 0 (`EXT4_FT_UNKNOWN`) on regular file, subdir, and subdir's `.` / `..`.
        patch_root_ft(&mut raw, b"reg_ft0", EXT4_FT_UNKNOWN);
        patch_root_ft(&mut raw, b"dir_ft0", EXT4_FT_UNKNOWN);
        let dir_ft0_blk = vol.read_inode(dir_ft0_ino).unwrap().phys_blocks()[0] as usize;
        raw[dir_ft0_blk * BLOCK_SIZE + 7] = EXT4_FT_UNKNOWN; // `.`
        raw[dir_ft0_blk * BLOCK_SIZE + 19] = EXT4_FT_UNKNOWN; // `..`

        // 2. Fast inline symlink (`EXT4_S_IFLNK`, flags=0, blocks_512=0, inline target in i_block).
        {
            let off = inode_off(fast_lnk_ino);
            put_u16(&mut raw, off, EXT4_S_IFLNK | 0o777);
            put_u32(&mut raw, off + 0x04, 7);
            put_u32(&mut raw, off + 0x1C, 0);
            put_u32(&mut raw, off + 0x20, 0); // no EXT4_EXTENTS_FL
            raw[off + 0x28..off + 0x28 + 60].fill(0);
            raw[off + 0x28..off + 0x28 + 7].copy_from_slice(b"reg_ft0");
            patch_root_ft(&mut raw, b"fast_lnk", EXT4_FT_SYMLINK);
        }
        // 3. Extent-backed long symlink (`EXT4_S_IFLNK`, keeps EXT4_EXTENTS_FL + 1 data block).
        {
            let off = inode_off(long_lnk_ino);
            put_u16(&mut raw, off, EXT4_S_IFLNK | 0o777);
            patch_root_ft(&mut raw, b"long_lnk", EXT4_FT_SYMLINK);
        }
        // 4. Char device (3), block device (4), FIFO (5), socket (6) — all non-extent, 0 blocks.
        for (ino, name, mode, ft) in [
            (
                chr_ino,
                b"dev_chr".as_slice(),
                EXT4_S_IFCHR | 0o600,
                EXT4_FT_CHRDEV,
            ),
            (
                blk_ino,
                b"dev_blk".as_slice(),
                EXT4_S_IFBLK | 0o600,
                EXT4_FT_BLKDEV,
            ),
            (
                fifo_ino,
                b"my_fifo".as_slice(),
                EXT4_S_IFIFO | 0o644,
                EXT4_FT_FIFO,
            ),
            (
                sock_ino,
                b"my_sock".as_slice(),
                EXT4_S_IFSOCK | 0o755,
                EXT4_FT_SOCK,
            ),
        ] {
            let off = inode_off(ino);
            put_u16(&mut raw, off, mode);
            put_u32(&mut raw, off + 0x04, 0);
            put_u32(&mut raw, off + 0x1C, 0);
            put_u32(&mut raw, off + 0x20, 0);
            raw[off + 0x28..off + 0x28 + 60].fill(0);
            patch_root_ft(&mut raw, name, ft);
        }

        // Write unclean (`EXT4_VALID_FS = 0`) image to disk so BOTH `open_file` and
        // `open_file_read_only` execute full structural validation.
        let img = base.join("other_tools.ext4");
        let mut unclean_raw = raw.clone();
        put_u16(&mut unclean_raw, EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET, 0);
        std::fs::write(&img, &unclean_raw).expect("write unclean other_tools image");

        let check_vol = |ro_vol: &Ext4Volume| {
            assert!(
                ro_vol.fsck_validate().expect("fsck must pass").valid,
                "valid ext4 kinds 0, 3..=7 and valid hard links must pass fsck"
            );
            let entries = ro_vol.list_dir("/").expect("list_dir / must succeed");
            assert_eq!(entries.len(), 10, "all 10 entries must list: {entries:?}");
            assert_eq!(ro_vol.read_file("/reg_ft0").unwrap(), b"reg-ok");
            assert_eq!(ro_vol.read_file("/hl1").unwrap(), b"shared-bytes");
            assert_eq!(ro_vol.read_file("/hl2").unwrap(), b"shared-bytes");
            assert_eq!(ro_vol.stat("/reg_ft0").unwrap().ino, reg_ft0_ino);
            assert_eq!(ro_vol.stat("/dir_ft0").unwrap().kind, EntryKind::Directory);
            assert_eq!(
                ro_vol.stat("/fast_lnk").unwrap().kind,
                EntryKind::Special(EXT4_FT_SYMLINK)
            );
            assert_eq!(
                ro_vol.stat("/long_lnk").unwrap().kind,
                EntryKind::Special(EXT4_FT_SYMLINK)
            );
            assert_eq!(
                ro_vol.stat("/dev_chr").unwrap().kind,
                EntryKind::Special(EXT4_FT_CHRDEV)
            );
            assert_eq!(
                ro_vol.stat("/dev_blk").unwrap().kind,
                EntryKind::Special(EXT4_FT_BLKDEV)
            );
            assert_eq!(
                ro_vol.stat("/my_fifo").unwrap().kind,
                EntryKind::Special(EXT4_FT_FIFO)
            );
            assert_eq!(
                ro_vol.stat("/my_sock").unwrap().kind,
                EntryKind::Special(EXT4_FT_SOCK)
            );
            // Reading any unsupported entry kind is refused per entry, not for the whole dir.
            for special in [
                "/fast_lnk",
                "/long_lnk",
                "/dev_chr",
                "/dev_blk",
                "/my_fifo",
                "/my_sock",
            ] {
                let err = ro_vol
                    .read_file(special)
                    .expect_err("reading special entry must be refused");
                assert!(
                    err.contains("not a regular file"),
                    "{special}: unexpected err {err:?}"
                );
            }
        };

        {
            let v_mem = Ext4Volume::open_bytes(&raw).expect("open_bytes clean");
            check_vol(&v_mem);
        }
        {
            let v_ro = Ext4Volume::open_file_read_only(&img).expect("open_file_read_only unclean");
            check_vol(&v_ro);
        }
        {
            let v_rw = Ext4Volume::open_file(&img).expect("open_file unclean");
            check_vol(&v_rw);
        }

        // Negative 1: two names for one inode whose `links_count` is 1 (mismatch) IS damage.
        {
            let mut bad_links = raw.clone();
            put_u16(&mut bad_links, inode_off(hl_ino) + 0x1A, 1);
            let err = Ext4Volume::open_bytes(&bad_links)
                .and_then(|v| v.fsck_validate())
                .expect_err("mismatched links_count on hard link must fail fsck");
            assert!(err.contains("link count mismatch"), "{err:?}");
        }

        // Negative 2: kind 8 and up IS damage (both `list_dir` and `fsck_validate` refuse).
        for bad_ft in [8u8, 9u8, 255u8] {
            let mut bad_kind = raw.clone();
            patch_root_ft(&mut bad_kind, b"reg_ft0", bad_ft);
            let vol_bad = Ext4Volume::open_bytes(&bad_kind).expect("open_bytes");
            let list_err = vol_bad
                .list_dir("/")
                .expect_err("file_type >= 8 must fail list_dir");
            assert!(
                list_err.contains(&format!("file_type={bad_ft}")),
                "{list_err:?}"
            );
            let fsck_err = vol_bad
                .fsck_validate()
                .expect_err("file_type >= 8 must fail fsck");
            assert!(
                fsck_err.contains(&format!("file_type={bad_ft}")),
                "{fsck_err:?}"
            );
        }

        // Mutations on hard-linked files: overwrite updates both names, renaming onto the second
        // name of the same inode is a POSIX no-op, replacing one link preserves the surviving link,
        // and unlinking one link keeps the other link's bytes intact; special entries refuse writes.
        let hl_img = base.join("hard_links_rw.ext4");
        std::fs::write(&hl_img, &raw).expect("write hard_links_rw");
        {
            let mut rw = Ext4Volume::open_file(&hl_img).expect("open hard_links_rw");
            rw.write_file("/hl1", b"updated-shared-payload")
                .expect("overwrite hard-linked /hl1");
            assert_eq!(rw.read_file("/hl1").unwrap(), b"updated-shared-payload");
            assert_eq!(rw.read_file("/hl2").unwrap(), b"updated-shared-payload");
            assert_eq!(rw.stat("/hl1").unwrap().links, 2);
            assert!(rw.fsck_validate().expect("fsck after hl overwrite").valid);

            rw.rename("/hl1", "/hl2")
                .expect("rename onto second name of same inode is no-op");
            assert_eq!(rw.read_file("/hl1").unwrap(), b"updated-shared-payload");
            assert_eq!(rw.read_file("/hl2").unwrap(), b"updated-shared-payload");
            assert_eq!(rw.stat("/hl1").unwrap().links, 2);
            assert!(
                rw.fsck_validate()
                    .expect("fsck after same-inode rename")
                    .valid
            );

            rw.write_file("/replacement.txt", b"replacement-data")
                .expect("write replacement");
            rw.rename("/replacement.txt", "/hl2")
                .expect("rename over one hard link");
            assert_eq!(rw.read_file("/hl1").unwrap(), b"updated-shared-payload");
            assert_eq!(rw.stat("/hl1").unwrap().links, 1);
            assert_eq!(rw.read_file("/hl2").unwrap(), b"replacement-data");
            assert_eq!(rw.stat("/hl2").unwrap().links, 1);
            assert!(
                rw.fsck_validate()
                    .expect("fsck after rename over hl2")
                    .valid
            );

            assert!(rw.unlink("/my_sock").is_err());
            assert!(rw.rename("/my_sock", "/moved_sock").is_err());
            rw.write_file("/over_sock_src.txt", b"cannot-replace-sock")
                .expect("write over_sock_src");
            let dst_sock_err = rw
                .rename("/over_sock_src.txt", "/my_sock")
                .expect_err("rename over a special entry destination must refuse");
            assert!(
                dst_sock_err.contains("not a regular file"),
                "unexpected rename-over-socket error: {dst_sock_err:?}"
            );
            assert!(
                rw.fsck_validate()
                    .expect("fsck after special refusals")
                    .valid
            );
        }
        // Unlinking one link of a fresh two-link file preserves the surviving link's bytes on disk.
        let hl_unlink_img = base.join("hard_links_unlink.ext4");
        std::fs::write(&hl_unlink_img, &raw).expect("write hard_links_unlink");
        {
            let mut rw = Ext4Volume::open_file(&hl_unlink_img).expect("open hard_links_unlink");
            rw.unlink("/hl1").expect("unlink one hard link");
            assert!(rw.read_file("/hl1").is_err());
            assert_eq!(rw.read_file("/hl2").unwrap(), b"shared-bytes");
            assert_eq!(rw.stat("/hl2").unwrap().links, 1);
            assert!(rw.fsck_validate().expect("fsck after unlink hl1").valid);
        }
        {
            let ro = Ext4Volume::open_file_read_only(&hl_unlink_img).expect("reopen hl_unlink");
            assert_eq!(ro.read_file("/hl2").unwrap(), b"shared-bytes");
            assert!(ro.fsck_validate().expect("fsck reopened hl_unlink").valid);
        }

        drop(std::fs::remove_dir_all(&base));
    }

    /// `fsck_validate` and `fsck_findings` reject invalid special and symlink inodes (naming the
    /// inode number), while clean-marked opens stay lenient and valid special/symlink inodes pass.
    #[test]
    fn fsck_rejects_invalid_special_and_symlink_inodes() {
        let mut vol = Ext4Volume::format_memory(64, "specfsck").expect("format");
        let chr_ino = vol.write_file("/dev_chr", b"").expect("chr");
        let blk_ino = vol.write_file("/dev_blk", b"").expect("blk");
        let fifo_ino = vol.write_file("/my_fifo", b"").expect("fifo");
        let sock_ino = vol.write_file("/my_sock", b"").expect("sock");
        let fast_lnk_ino = vol.write_file("/fast_lnk", b"").expect("fast_lnk");
        let long_target =
            b"/a/very/long/symlink/target/path/that/exceeds/sixty/bytes/in/ext4/format!";
        let long_lnk_ino = vol.write_file("/long_lnk", long_target).expect("long_lnk");
        let short_ext_lnk_ino = vol
            .write_file("/short_ext_lnk", b"reg_ft0")
            .expect("short_ext_lnk");
        let raw_with_payload_ino = vol
            .write_file("/sock_blk", b"should-not-be-on-socket")
            .expect("sock_blk");
        let empty_ext_ino = vol
            .write_file("/empty_ext_lnk", b"")
            .expect("empty_ext_lnk");

        let mut base_raw = vol.to_bytes();
        let inode_off = |ino: u32| -> usize {
            (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE
        };
        let root_blk = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
        let patch_root_ft = |buf: &mut [u8], name: &[u8], ft: u8| {
            let pos = buf[root_blk..root_blk + BLOCK_SIZE]
                .windows(name.len())
                .position(|w| w == name)
                .unwrap_or_else(|| panic!("find {:?} in root dir", std::str::from_utf8(name)));
            buf[root_blk + pos - 1] = ft;
        };

        for (ino, name, mode, ft) in [
            (
                chr_ino,
                b"dev_chr".as_slice(),
                EXT4_S_IFCHR | 0o600,
                EXT4_FT_CHRDEV,
            ),
            (
                blk_ino,
                b"dev_blk".as_slice(),
                EXT4_S_IFBLK | 0o600,
                EXT4_FT_BLKDEV,
            ),
            (
                fifo_ino,
                b"my_fifo".as_slice(),
                EXT4_S_IFIFO | 0o644,
                EXT4_FT_FIFO,
            ),
            (
                sock_ino,
                b"my_sock".as_slice(),
                EXT4_S_IFSOCK | 0o755,
                EXT4_FT_SOCK,
            ),
        ] {
            let off = inode_off(ino);
            put_u16(&mut base_raw, off, mode);
            put_u32(&mut base_raw, off + 0x04, 0);
            put_u32(&mut base_raw, off + 0x1C, 0);
            put_u32(&mut base_raw, off + 0x20, 0);
            base_raw[off + 0x28..off + 0x28 + 60].fill(0);
            patch_root_ft(&mut base_raw, name, ft);
        }
        {
            let off = inode_off(fast_lnk_ino);
            put_u16(&mut base_raw, off, EXT4_S_IFLNK | 0o777);
            put_u32(&mut base_raw, off + 0x04, 7);
            put_u32(&mut base_raw, off + 0x1C, 0);
            put_u32(&mut base_raw, off + 0x20, 0);
            base_raw[off + 0x28..off + 0x28 + 60].fill(0);
            base_raw[off + 0x28..off + 0x28 + 7].copy_from_slice(b"reg_ft0");
            patch_root_ft(&mut base_raw, b"fast_lnk", EXT4_FT_SYMLINK);
        }
        {
            let off = inode_off(long_lnk_ino);
            put_u16(&mut base_raw, off, EXT4_S_IFLNK | 0o777);
            patch_root_ft(&mut base_raw, b"long_lnk", EXT4_FT_SYMLINK);
        }
        {
            let off = inode_off(short_ext_lnk_ino);
            put_u16(&mut base_raw, off, EXT4_S_IFLNK | 0o777);
            patch_root_ft(&mut base_raw, b"short_ext_lnk", EXT4_FT_SYMLINK);
        }
        // Baseline with valid devices, FIFO, socket, inline symlink, long symlink, and short
        // extent-backed symlink must pass fsck cleanly.
        assert!(
            Ext4Volume::open_bytes(&base_raw)
                .expect("open baseline")
                .fsck_validate()
                .expect("baseline fsck")
                .valid
        );

        let assert_fsck_names_inode = |label: &str, bytes: &[u8], ino: u32| {
            let v = Ext4Volume::open_bytes(bytes).expect("clean-marked open must stay lenient");
            let findings = v.fsck_findings();
            let err = v
                .fsck_validate()
                .err()
                .unwrap_or_else(|| panic!("{label}: fsck must reject"));
            let needle = format!("inode {ino}");
            assert!(
                findings.iter().any(|f| f.contains(&needle)) && err.contains(&needle),
                "{label}: expected finding naming `{needle}`, err={err:?} findings={findings:?}"
            );
        };

        // 1. Device/FIFO/socket with non-zero low i_size or non-zero i_size_high.
        for (label, ino) in [
            ("chr_size", chr_ino),
            ("blk_size", blk_ino),
            ("fifo_size", fifo_ino),
            ("sock_size", sock_ino),
        ] {
            let mut img = base_raw.clone();
            put_u32(&mut img, inode_off(ino) + 0x04, 123);
            assert_fsck_names_inode(label, &img, ino);

            let mut img_hi = base_raw.clone();
            put_u32(&mut img_hi, inode_off(ino) + 0x6C, 1);
            assert_fsck_names_inode(&format!("{label}_high"), &img_hi, ino);
        }

        // 2. Socket with EXT4_EXTENTS_FL and an allocated data block.
        {
            let mut img = base_raw.clone();
            put_u16(
                &mut img,
                inode_off(raw_with_payload_ino),
                EXT4_S_IFSOCK | 0o755,
            );
            patch_root_ft(&mut img, b"sock_blk", EXT4_FT_SOCK);
            assert_fsck_names_inode("sock_with_extent_block", &img, raw_with_payload_ino);
        }

        // 3. Socket with EXT4_EXTENTS_FL set even with zero extents/blocks.
        {
            let mut img = base_raw.clone();
            put_u16(&mut img, inode_off(empty_ext_ino), EXT4_S_IFSOCK | 0o755);
            patch_root_ft(&mut img, b"empty_ext_lnk", EXT4_FT_SOCK);
            assert_fsck_names_inode("sock_with_empty_extents_fl", &img, empty_ext_ino);
        }

        // 4. Fast inline symlink with size=0, i_size_high!=0, or missing/zeroed target bytes.
        {
            let mut img = base_raw.clone();
            put_u32(&mut img, inode_off(fast_lnk_ino) + 0x04, 0);
            assert_fsck_names_inode("fast_lnk_zero_size", &img, fast_lnk_ino);

            let mut img_hi = base_raw.clone();
            put_u32(&mut img_hi, inode_off(fast_lnk_ino) + 0x6C, 1);
            assert_fsck_names_inode("fast_lnk_size_high", &img_hi, fast_lnk_ino);

            let mut img_nul = base_raw.clone();
            let off = inode_off(fast_lnk_ino);
            img_nul[off + 0x28..off + 0x28 + 60].fill(0);
            assert_fsck_names_inode("fast_lnk_zeroed_target", &img_nul, fast_lnk_ino);
        }

        // 5. Extent-backed symlink with 0 extents and size > 0, or size = 0.
        {
            let mut img = base_raw.clone();
            let off = inode_off(empty_ext_ino);
            put_u16(&mut img, off, EXT4_S_IFLNK | 0o777);
            put_u32(&mut img, off + 0x04, 100);
            patch_root_ft(&mut img, b"empty_ext_lnk", EXT4_FT_SYMLINK);
            assert_fsck_names_inode("ext_lnk_zero_extents_nonzero_size", &img, empty_ext_ino);

            let mut img_zero = base_raw.clone();
            put_u16(&mut img_zero, off, EXT4_S_IFLNK | 0o777);
            put_u32(&mut img_zero, off + 0x04, 0);
            patch_root_ft(&mut img_zero, b"empty_ext_lnk", EXT4_FT_SYMLINK);
            assert_fsck_names_inode("ext_lnk_zero_size", &img_zero, empty_ext_ino);
        }

        // 6. Extent-backed symlink with hole (size > covered blocks or leading logical offset > 0),
        //    non-zero i_size_high, or zeroed target block.
        {
            let off = inode_off(long_lnk_ino);
            let mut img_short = base_raw.clone();
            put_u32(&mut img_short, off + 0x04, (BLOCK_SIZE as u32) * 2);
            assert_fsck_names_inode("long_lnk_missing_second_block", &img_short, long_lnk_ino);

            let mut img_hole = base_raw.clone();
            put_u32(&mut img_hole, off + 0x04, (BLOCK_SIZE as u32) * 2);
            put_u32(&mut img_hole, off + 0x28 + 12, 1);
            assert_fsck_names_inode("long_lnk_leading_hole", &img_hole, long_lnk_ino);

            let mut img_hi = base_raw.clone();
            put_u32(&mut img_hi, off + 0x6C, 1);
            assert_fsck_names_inode("long_lnk_size_high", &img_hi, long_lnk_ino);

            let mut img_nul = base_raw.clone();
            let data_blk = get_u32(&img_nul, off + 0x28 + 12 + 8) as usize;
            img_nul[data_blk * BLOCK_SIZE..data_blk * BLOCK_SIZE + long_target.len()].fill(0);
            assert_fsck_names_inode("long_lnk_zeroed_target", &img_nul, long_lnk_ino);

            // Perturb `i_blocks_lo` independently on an extent-backed symlink and on a
            // non-extent special inode.
            let mut img_lnk_blocks = base_raw.clone();
            put_u32(&mut img_lnk_blocks, off + 0x1C, 16);
            assert_fsck_names_inode("long_lnk_blocks_mismatch", &img_lnk_blocks, long_lnk_ino);

            let mut img_sock_blocks = base_raw.clone();
            put_u32(&mut img_sock_blocks, inode_off(sock_ino) + 0x1C, 8);
            assert_fsck_names_inode("sock_nonzero_blocks", &img_sock_blocks, sock_ino);
        }

        // 7. Inline symlink boundary: 59 bytes is valid, 60 bytes inline is rejected, and
        //    a 60-byte extent-backed symlink is valid.
        {
            let mut img_59 = base_raw.clone();
            let off = inode_off(fast_lnk_ino);
            put_u32(&mut img_59, off + 0x04, 59);
            img_59[off + 0x28..off + 0x28 + 60].fill(0);
            img_59[off + 0x28..off + 0x28 + 59].fill(b'a');
            assert!(
                Ext4Volume::open_bytes(&img_59)
                    .expect("open 59-byte inline symlink")
                    .fsck_validate()
                    .expect("59-byte inline symlink must pass fsck")
                    .valid
            );

            let mut img_60 = base_raw.clone();
            put_u32(&mut img_60, off + 0x04, 60);
            img_60[off + 0x28..off + 0x28 + 60].fill(b'b');
            assert_fsck_names_inode("fast_lnk_60_bytes_inline", &img_60, fast_lnk_ino);

            let mut img_60_ext = base_raw.clone();
            let loff = inode_off(long_lnk_ino);
            put_u32(&mut img_60_ext, loff + 0x04, 60);
            let data_blk = get_u32(&img_60_ext, loff + 0x28 + 12 + 8) as usize;
            img_60_ext[data_blk * BLOCK_SIZE..data_blk * BLOCK_SIZE + BLOCK_SIZE].fill(0);
            img_60_ext[data_blk * BLOCK_SIZE..data_blk * BLOCK_SIZE + 60].fill(b'c');
            assert!(
                Ext4Volume::open_bytes(&img_60_ext)
                    .expect("open 60-byte extent symlink")
                    .fsck_validate()
                    .expect("60-byte extent symlink must pass fsck")
                    .valid
            );
        }

        // 8. Non-root regular file and slow symlink allocated on `FIRST_DATA_BLOCK_NUM`
        //    (when root directory sits on another data block) must open, pass fsck, and free
        //    and reallocate cleanly; double-allocation with root dir is still rejected.
        {
            let mut v = Ext4Volume::format_memory(64, "firstdata").expect("format firstdata");
            let file_ino = v
                .write_file("/at_first.txt", b"payload-at-first-data")
                .expect("write file");
            let slnk_target =
                b"/a/very/long/symlink/target/living/directly/on/first/data/block/twelve!!";
            let slnk_ino = v.write_file("/lnk_first", slnk_target).expect("write slnk");
            let mut raw0 = v.to_bytes();
            let root_off_ino = inode_off(EXT4_ROOT_INO);
            let file_off_ino = inode_off(file_ino);
            let slnk_off_ino = inode_off(slnk_ino);
            // Patch `slnk_ino` into a valid extent-backed slow symlink.
            put_u16(&mut raw0, slnk_off_ino, EXT4_S_IFLNK | 0o777);
            patch_root_ft(&mut raw0, b"lnk_first", EXT4_FT_SYMLINK);

            let swap_blocks_in_image = |img: &mut [u8], ino_a: u32, ino_b: u32| {
                let off_a = inode_off(ino_a) + 0x28 + 12 + 8;
                let off_b = inode_off(ino_b) + 0x28 + 12 + 8;
                let blk_a = get_u32(img, off_a) as usize;
                let blk_b = get_u32(img, off_b) as usize;
                assert_ne!(blk_a, blk_b);
                let mut tmp = vec![0u8; BLOCK_SIZE];
                tmp.copy_from_slice(&img[blk_a * BLOCK_SIZE..(blk_a + 1) * BLOCK_SIZE]);
                let b_bytes = img[blk_b * BLOCK_SIZE..(blk_b + 1) * BLOCK_SIZE].to_vec();
                img[blk_a * BLOCK_SIZE..(blk_a + 1) * BLOCK_SIZE].copy_from_slice(&b_bytes);
                img[blk_b * BLOCK_SIZE..(blk_b + 1) * BLOCK_SIZE].copy_from_slice(&tmp);
                put_u32(img, off_a, blk_b as u32);
                put_u32(img, off_b, blk_a as u32);
            };

            // Regular file at `FIRST_DATA_BLOCK_NUM`.
            let mut img_file12 = raw0.clone();
            swap_blocks_in_image(&mut img_file12, EXT4_ROOT_INO, file_ino);
            assert_eq!(
                get_u32(&img_file12, file_off_ino + 0x28 + 12 + 8),
                FIRST_DATA_BLOCK_NUM
            );
            let opened_f12 = Ext4Volume::open_bytes(&img_file12).expect("open file at first_data");
            assert_eq!(
                opened_f12
                    .read_file("/at_first.txt")
                    .expect("read at_first"),
                b"payload-at-first-data"
            );
            assert!(
                opened_f12
                    .fsck_validate()
                    .expect("fsck file at first_data")
                    .valid
            );

            // Unlinking and reallocating a file whose block was `FIRST_DATA_BLOCK_NUM` must
            // keep the block bitmap clean and allow reusing `FIRST_DATA_BLOCK_NUM`.
            let tmp_dir =
                std::env::temp_dir().join(format!("fos-ext4-first-data-{}", std::process::id()));
            drop(std::fs::remove_dir_all(&tmp_dir));
            std::fs::create_dir_all(&tmp_dir).expect("mkdir first-data");
            let img_path = tmp_dir.join("file12.ext4");
            std::fs::write(&img_path, &img_file12).expect("write file12.ext4");
            {
                let mut rw = Ext4Volume::open_file(&img_path).expect("open file12 rw");
                rw.unlink("/at_first.txt")
                    .expect("unlink file at first_data");
                assert!(
                    rw.fsck_validate()
                        .expect("fsck after unlinking file at first_data")
                        .valid
                );
                let reused_ino = rw
                    .write_file("/reused.txt", b"reused-block-12")
                    .expect("allocate after freeing first_data");
                let reused_blk =
                    rw.read_inode(reused_ino).expect("read reused").extents[0].phys_start;
                assert_eq!(
                    reused_blk, FIRST_DATA_BLOCK_NUM,
                    "allocator should reuse freed FIRST_DATA_BLOCK_NUM"
                );
                assert!(
                    rw.fsck_validate()
                        .expect("fsck after reusing first_data")
                        .valid
                );
            }
            drop(std::fs::remove_dir_all(&tmp_dir));

            // Slow symlink at `FIRST_DATA_BLOCK_NUM`.
            let mut img_lnk12 = raw0.clone();
            swap_blocks_in_image(&mut img_lnk12, EXT4_ROOT_INO, slnk_ino);
            assert_eq!(
                get_u32(&img_lnk12, slnk_off_ino + 0x28 + 12 + 8),
                FIRST_DATA_BLOCK_NUM
            );
            assert!(
                Ext4Volume::open_bytes(&img_lnk12)
                    .expect("open slow symlink at first_data")
                    .fsck_validate()
                    .expect("fsck slow symlink at first_data")
                    .valid
            );

            // Double-allocating `FIRST_DATA_BLOCK_NUM` (both root dir and regular file) must
            // still be refused.
            let mut img_double = raw0.clone();
            assert_eq!(
                get_u32(&img_double, root_off_ino + 0x28 + 12 + 8),
                FIRST_DATA_BLOCK_NUM
            );
            put_u32(
                &mut img_double,
                file_off_ino + 0x28 + 12 + 8,
                FIRST_DATA_BLOCK_NUM,
            );
            let dbl_v = Ext4Volume::open_bytes(&img_double).expect("open double-alloc image");
            let dbl_err = dbl_v
                .fsck_validate()
                .expect_err("double-allocated first_data must fail fsck");
            assert!(
                dbl_err.contains("double-allocated"),
                "expected double-allocated finding, got {dbl_err:?}"
            );
        }
    }

    /// `format_memory` starts with empty dirty and freed block sets, matching `create_new_impl`.
    #[test]
    fn format_memory_starts_with_empty_dirty_and_freed_sets() {
        let vol = Ext4Volume::format_memory(64, "cleanmem").expect("format_memory");
        assert!(vol.dirty_data_blocks.is_empty());
        assert!(vol.dirty_meta_blocks.is_empty());
        assert!(vol.freed_blocks_to_zero.is_empty());
    }

    #[test]
    fn create_new_falls_back_when_hard_link_is_unsupported_or_denied() {
        let base =
            std::env::temp_dir().join(format!("fos-ext4-hardlink-fallback-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&base));
        std::fs::create_dir_all(&base).expect("mkdir base");

        for (label, kind) in [
            ("unsupported", std::io::ErrorKind::Unsupported),
            ("denied", std::io::ErrorKind::PermissionDenied),
        ] {
            // 1. Fresh path: fallback creates a clean, readable ext4 image and leaves no temp file.
            let fresh = base.join(format!("fresh-{label}.ext4"));
            {
                let (_sess, mut vol) = Ext4ImageSession::create_new_impl(
                    &fresh,
                    64,
                    "fallback",
                    None,
                    None,
                    Some(kind),
                )
                .unwrap_or_else(|e| panic!("{label}: fallback create_new failed: {e:?}"));
                vol.write_file("/hello.txt", b"fallback-ok")
                    .expect("write through fallback session");
            }
            let reopened = Ext4Volume::open_file_read_only(&fresh).expect("reopen fallback image");
            assert!(reopened.is_marked_clean());
            assert_eq!(reopened.read_file("/hello.txt").unwrap(), b"fallback-ok");
            assert!(reopened.fsck_validate().expect("fsck fallback").valid);
            drop(reopened);

            // 2. Existing target raced in before publish: fallback returns AlreadyExists and
            //    never replaces or removes the existing target.
            let raced = base.join(format!("raced-{label}.ext4"));
            let staged_winner = base.join(format!("winner-{label}.ext4"));
            {
                let mut w =
                    Ext4Volume::create_file(&staged_winner, 64, "winner").expect("create winner");
                w.write_file("/keep.txt", b"winner-bytes")
                    .expect("write winner");
            }
            let winner_bytes = std::fs::read(&staged_winner).expect("read winner");
            let mut place_winner = || {
                std::fs::rename(&staged_winner, &raced).expect("place winner before publish");
            };
            match Ext4ImageSession::create_new_impl(
                &raced,
                64,
                "loser",
                None,
                Some(&mut place_winner),
                Some(kind),
            ) {
                Err(CreateFileError::AlreadyExists(_)) => {}
                Err(other) => panic!("{label}: expected AlreadyExists, got {other:?}"),
                Ok(_) => panic!("{label}: expected AlreadyExists, got a new volume"),
            }
            assert_eq!(
                std::fs::read(&raced).expect("read preserved winner"),
                winner_bytes,
                "{label}: fallback must never modify an existing target"
            );
        }

        let leftovers: Vec<String> = std::fs::read_dir(&base)
            .expect("read_dir")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.contains(".tmp.").then_some(n)
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        drop(std::fs::remove_dir_all(&base));
    }
}
