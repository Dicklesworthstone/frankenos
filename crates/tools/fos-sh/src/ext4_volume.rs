//! Standalone zero-dependency standard Linux-interoperable ext4 disk-image client for `fos-sh`.
//!
//! Uses the exact same published 4 KiB-block single-group extent-based ext4 on-disk layout as
//! `ffsd::ext4_fs` (`s_log_block_size = 2`, `s_inode_size = 256`,
//! `EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS`,
//! `EXT4_FEATURE_RO_COMPAT_LARGE_FILE`) so images created by `ffsd ext4-format` or `fos-sh`
//! interoperate bit-for-bit with each other and with standard Linux `e2fsck -fn`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const BLOCK_SIZE: usize = 4096;
pub const EXT4_SB_OFFSET: usize = 1024;
pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXT4_VALID_FS: u16 = 1;
pub const EXT4_ERRORS_CONTINUE: u16 = 1;
pub const EXT4_OS_LINUX: u32 = 0;
pub const EXT4_DYNAMIC_REV: u32 = 1;
pub const EXT4_GOOD_OLD_FIRST_INO: u32 = 11;
pub const EXT4_ROOT_INO: u32 = 2;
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

    fn encode(&self) -> Result<[u8; EXT4_INODE_SIZE], String> {
        if self.extents.len() > EXT4_MAX_INLINE_EXTENTS {
            return Err("file exceeds inline ext4 extent capacity (4 contiguous runs)".into());
        }
        let mut buf = [0u8; EXT4_INODE_SIZE];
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
        put_u16(&mut buf, eb + 4, EXT4_MAX_INLINE_EXTENTS as u16);
        put_u16(&mut buf, eb + 6, 0);
        put_u32(&mut buf, eb + 8, 0);
        for (idx, ext) in self.extents.iter().enumerate() {
            let off = eb + 12 + idx * 12;
            put_u32(&mut buf, off, ext.logical_block);
            put_u16(&mut buf, off + 4, ext.len);
            put_u16(&mut buf, off + 6, 0);
            put_u32(&mut buf, off + 8, ext.phys_start);
        }

        put_u16(&mut buf, 0x80, EXT4_EXTRA_ISIZE);
        Ok(buf)
    }

    fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < EXT4_INODE_SIZE {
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

        let mut extents = Vec::new();
        if (flags & EXT4_EXTENTS_FL) == 0 {
            return Err(format!(
                "unsupported non-extent ext4 inode (flags=0x{flags:08x})"
            ));
        }
        let is_reg = (mode & 0xF000) == EXT4_S_IFREG;
        if is_reg && get_u32(buf, 0x6C) != 0 {
            return Err("unsupported 64-bit ext4 file size (i_size_high != 0)".into());
        }
        {
            let eb = 0x28;
            let magic = get_u16(buf, eb);
            if magic != EXT4_EXTENT_MAGIC {
                return Err(format!("bad ext4 extent magic 0x{magic:04x}"));
            }
            let entries = usize::from(get_u16(buf, eb + 2));
            let max_entries = usize::from(get_u16(buf, eb + 4));
            let depth = get_u16(buf, eb + 6);
            if depth != 0 || entries > EXT4_MAX_INLINE_EXTENTS || entries > max_entries {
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
        })
    }
}

pub struct Ext4Volume {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    backing_path: Option<PathBuf>,
    dirty_blocks: BTreeSet<u32>,
    block_count: u32,
    inode_count: u32,
    clock: u32,
}

impl Ext4Volume {
    pub fn format_memory(block_count: u32, volume_name: &str) -> Result<Self, String> {
        if !(MIN_VOLUME_BLOCKS..=MAX_VOLUME_BLOCKS).contains(&block_count) {
            return Err(format!(
                "block_count {block_count} out of range {MIN_VOLUME_BLOCKS}..={MAX_VOLUME_BLOCKS}"
            ));
        }
        let mut vol = Self {
            blocks: vec![[0u8; BLOCK_SIZE]; block_count as usize],
            backing_path: None,
            dirty_blocks: BTreeSet::new(),
            block_count,
            inode_count: EXT4_INODES_PER_GROUP,
            clock: DETERMINISTIC_EPOCH,
        };
        vol.initialize_fresh_ext4(volume_name)?;
        Ok(vol)
    }

    pub fn create_file(path: &Path, block_count: u32, volume_name: &str) -> Result<Self, String> {
        let mut vol = Self::format_memory(block_count, volume_name)?;
        let mut f = File::create(path).map_err(|e| e.to_string())?;
        for blk in &vol.blocks {
            f.write_all(blk).map_err(|e| e.to_string())?;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        vol.backing_path = Some(path.to_path_buf());
        vol.dirty_blocks.clear();
        Ok(vol)
    }

    pub fn open_file(path: &Path) -> Result<Self, String> {
        let f = File::open(path).map_err(|e| e.to_string())?;
        let max_bytes = (MAX_VOLUME_BLOCKS as u64) * (BLOCK_SIZE as u64);
        let file_len = f.metadata().map_err(|e| e.to_string())?.len();
        if file_len > max_bytes {
            return Err(format!(
                "ext4 image exceeds single-group bound ({file_len} > {max_bytes} bytes)"
            ));
        }
        let mut raw = Vec::new();
        f.take(max_bytes + 1)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        let mut vol = Self::open_bytes(&raw)?;
        vol.backing_path = Some(path.to_path_buf());
        Ok(vol)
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
            || inode_size != EXT4_INODE_SIZE
            || feature_incompat != supported_incompat
            || feature_compat != 0
            || feature_ro_compat & !EXT4_FEATURE_RO_COMPAT_LARGE_FILE != 0
        {
            return Err(format!(
                "unsupported ext4 geometry blocks={sb_blocks}/{block_count} inodes={sb_inodes} log_bs={log_block_size} isize={inode_size} incompat={feature_incompat:#x} compat={feature_compat:#x} ro_compat={feature_ro_compat:#x}"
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
        let wtime = get_u32(sb, 0x30).max(DETERMINISTIC_EPOCH);
        Ok(Self {
            blocks,
            backing_path: None,
            dirty_blocks: BTreeSet::new(),
            block_count,
            inode_count: sb_inodes,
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
        let Some(path) = self.backing_path.as_ref() else {
            self.dirty_blocks.clear();
            return Ok(());
        };
        if self.dirty_blocks.is_empty() {
            return Ok(());
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        for &blk_idx in &self.dirty_blocks {
            f.seek(SeekFrom::Start(u64::from(blk_idx) * (BLOCK_SIZE as u64)))
                .map_err(|e| e.to_string())?;
            f.write_all(&self.blocks[blk_idx as usize])
                .map_err(|e| e.to_string())?;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        self.dirty_blocks.clear();
        Ok(())
    }

    fn initialize_fresh_ext4(&mut self, volume_name: &str) -> Result<(), String> {
        for b in 0..=FIRST_DATA_BLOCK_NUM {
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

        let free_blocks = self.block_count - (FIRST_DATA_BLOCK_NUM + 1);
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
            put_u16(sb, 0x3A, EXT4_VALID_FS);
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
        self.dirty_blocks.insert(0);

        {
            let bg = &mut self.blocks[BGDT_BLOCK as usize];
            put_u32(bg, 0x00, BLOCK_BITMAP_BLOCK);
            put_u32(bg, 0x04, INODE_BITMAP_BLOCK);
            put_u32(bg, 0x08, INODE_TABLE_START_BLOCK);
            put_u16(bg, 0x0C, free_blocks as u16);
            put_u16(bg, 0x0E, free_inodes as u16);
            put_u16(bg, 0x10, 1);
        }
        self.dirty_blocks.insert(BGDT_BLOCK);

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
        };
        self.write_inode(EXT4_ROOT_INO, &root_inode)?;
        self.init_dir_block(FIRST_DATA_BLOCK_NUM, EXT4_ROOT_INO, EXT4_ROOT_INO);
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
        let zeroed = [0u8; EXT4_INODE_SIZE];
        let (blk, off) = self.inode_location(ino)?;
        self.blocks[blk as usize][off..off + EXT4_INODE_SIZE].copy_from_slice(&zeroed);
        self.dirty_blocks.insert(blk);
        self.set_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1, false);
        Ok(())
    }

    fn alloc_blocks(&mut self, count: usize) -> Result<Vec<Extent>, String> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if count <= usize::from(EXT4_MAX_INIT_EXTENT_LEN) {
            let mut run_start = None;
            let mut run_len = 0usize;
            for b in (FIRST_DATA_BLOCK_NUM + 1)..self.block_count {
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
                            self.dirty_blocks.insert(x);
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
        let mut b = FIRST_DATA_BLOCK_NUM + 1;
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

    fn free_extents(&mut self, extents: &[Extent]) {
        for ext in extents {
            for off in 0..u32::from(ext.len) {
                let b = ext.phys_start + off;
                if b > FIRST_DATA_BLOCK_NUM && b < self.block_count {
                    self.blocks[b as usize].fill(0);
                    self.dirty_blocks.insert(b);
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
        let inodes_per_block = BLOCK_SIZE / EXT4_INODE_SIZE;
        let blk = INODE_TABLE_START_BLOCK + (idx / inodes_per_block) as u32;
        let off = (idx % inodes_per_block) * EXT4_INODE_SIZE;
        Ok((blk, off))
    }

    fn read_inode(&self, ino: u32) -> Result<InodeDisk, String> {
        // Bounds-check `ino` BEFORE indexing the inode bitmap so corrupt directory entries
        // with `ino == 0` or `ino > inode_count` fail closed instead of panicking.
        let (blk, off) = self.inode_location(ino)?;
        if !self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1) {
            return Err(format!("inode {ino} is not allocated"));
        }
        let inode = InodeDisk::decode(&self.blocks[blk as usize][off..off + EXT4_INODE_SIZE])?;
        let min_block = if ino == EXT4_ROOT_INO {
            FIRST_DATA_BLOCK_NUM
        } else {
            FIRST_DATA_BLOCK_NUM + 1
        };
        for ext in &inode.extents {
            let end = ext
                .phys_start
                .checked_add(u32::from(ext.len))
                .ok_or_else(|| format!("inode {ino} extent block overflow"))?;
            if ext.phys_start < min_block || end > self.block_count {
                return Err(format!(
                    "inode {ino} references out-of-range extent blocks {}..{end} (volume blocks={})",
                    ext.phys_start, self.block_count
                ));
            }
        }
        Ok(inode)
    }

    fn write_inode(&mut self, ino: u32, inode: &InodeDisk) -> Result<(), String> {
        let (blk, off) = self.inode_location(ino)?;
        let encoded = inode.encode()?;
        self.blocks[blk as usize][off..off + EXT4_INODE_SIZE].copy_from_slice(&encoded);
        self.dirty_blocks.insert(blk);
        Ok(())
    }

    fn read_dir_entries_from_inode(&self, dir_ino: u32) -> Result<Vec<Ext4DirEntry>, String> {
        let inode = self.read_inode(dir_ino)?;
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
                        EXT4_FT_DIR => EntryKind::Directory,
                        EXT4_FT_REG_FILE => EntryKind::File,
                        _ => {
                            let child = self.read_inode(ino)?;
                            if child.is_dir() {
                                EntryKind::Directory
                            } else {
                                EntryKind::File
                            }
                        }
                    };
                    entries.push(Ext4DirEntry { ino, kind, name });
                }
                off += rec_len;
            }
        }
        Ok(entries)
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
                self.free_extents(&new_extents);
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
        self.dirty_blocks.insert(new_blk);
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
                    self.dirty_blocks.insert(blk_num);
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
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        if self.lookup_in_dir(parent_ino, name)?.is_some() {
            return Err(format!("path already exists: {path}"));
        }
        let new_ino = self.alloc_inode()?;
        let data_extents = match self.alloc_blocks(1) {
            Ok(e) => e,
            Err(err) => {
                self.free_inode(new_ino)?;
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
        };
        self.write_inode(new_ino, &dir_inode)?;
        if let Err(err) = self.insert_dir_entry(parent_ino, name, new_ino, EXT4_FT_DIR) {
            self.free_extents(&dir_inode.extents);
            self.free_inode(new_ino)?;
            return Err(err);
        }
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_add(1);
        parent.mtime = self.clock;
        parent.ctime = self.clock;
        self.write_inode(parent_ino, &parent)?;
        self.sync_counters(1);
        self.sync()?;
        Ok(new_ino)
    }

    pub fn mkdir_p(&mut self, path: &str) -> Result<u32, String> {
        let comps = split_path(path)?;
        let mut cur = EXT4_ROOT_INO;
        let mut built = String::new();
        for c in comps {
            built.push('/');
            built.push_str(c);
            match self.lookup_in_dir(cur, c)? {
                Some(e) if e.kind == EntryKind::Directory => cur = e.ino,
                Some(_) => return Err(format!("`{built}` already exists as a regular file")),
                None => cur = self.mkdir(&built)?,
            }
        }
        Ok(cur)
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, String> {
        if data.len() > (self.block_count as usize) * BLOCK_SIZE {
            return Err("file exceeds ext4 volume size".into());
        }
        let (parent_ino, name) = self.resolve_parent(path)?;
        validate_name(name)?;
        let blocks_needed = data.len().div_ceil(BLOCK_SIZE);

        let ino = if let Some(existing) = self.lookup_in_dir(parent_ino, name)? {
            if existing.kind != EntryKind::File {
                return Err(format!("`{path}` is a directory"));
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
            let old_extents = std::mem::take(&mut inode.extents);
            let old_blocks_count: usize = old_extents.iter().map(|e| usize::from(e.len)).sum();
            let new_extents = match self.alloc_blocks(blocks_needed) {
                Ok(exts) => {
                    self.free_extents(&old_extents);
                    exts
                }
                Err(err) => {
                    if blocks_needed > (self.count_free_blocks() as usize) + old_blocks_count {
                        return Err(err);
                    }
                    let mut saved_old = Vec::with_capacity(old_blocks_count);
                    for ext in &old_extents {
                        for off in 0..u32::from(ext.len) {
                            let b = ext.phys_start + off;
                            saved_old.push((b, self.blocks[b as usize]));
                        }
                    }
                    self.set_extents_bitmap(&old_extents, false);
                    match self.alloc_blocks(blocks_needed) {
                        Ok(exts) => {
                            let reused: BTreeSet<u32> = exts
                                .iter()
                                .flat_map(|ext| {
                                    (0..u32::from(ext.len)).map(move |off| ext.phys_start + off)
                                })
                                .collect();
                            for (b, _) in saved_old {
                                if b > FIRST_DATA_BLOCK_NUM
                                    && b < self.block_count
                                    && !reused.contains(&b)
                                {
                                    self.blocks[b as usize].fill(0);
                                    self.dirty_blocks.insert(b);
                                }
                            }
                            exts
                        }
                        Err(_) => {
                            for (b, bytes) in saved_old {
                                self.blocks[b as usize] = bytes;
                                self.set_bitmap_bit(BLOCK_BITMAP_BLOCK, b, true);
                            }
                            return Err(err);
                        }
                    }
                }
            };
            self.write_data_into_extents(&new_extents, data);
            inode.size = data.len() as u32;
            inode.blocks_512 = (blocks_needed * (BLOCK_SIZE / 512)) as u32;
            inode.mtime = self.clock;
            inode.ctime = self.clock;
            inode.extents = new_extents;
            self.write_inode(existing.ino, &inode)?;
            existing.ino
        } else {
            let new_ino = self.alloc_inode()?;
            let new_extents = match self.alloc_blocks(blocks_needed) {
                Ok(e) => e,
                Err(err) => {
                    self.free_inode(new_ino)?;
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
            };
            self.write_inode(new_ino, &inode)?;
            if let Err(err) = self.insert_dir_entry(parent_ino, name, new_ino, EXT4_FT_REG_FILE) {
                self.free_extents(&inode.extents);
                self.free_inode(new_ino)?;
                return Err(err);
            }
            new_ino
        };
        self.sync_counters(0);
        self.sync()?;
        Ok(ino)
    }

    pub fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, String> {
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

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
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
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        let kind = if inode.is_dir() {
            EntryKind::Directory
        } else {
            EntryKind::File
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

    pub fn inode_mtime(&self, path: &str) -> Result<u32, String> {
        let ino = self.resolve_path(path)?;
        Ok(self.read_inode(ino)?.mtime)
    }

    /// Set the access, change and modification time of an inode. Only their bytes change, so
    /// what this shell does not know of an inode stays.
    pub fn set_mtime(&mut self, path: &str, timestamp: u32) -> Result<(), String> {
        let ino = self.resolve_path(path)?;
        self.read_inode(ino)?;
        let (blk, off) = self.inode_location(ino)?;
        let inode = &mut self.blocks[blk as usize][off..off + EXT4_INODE_SIZE];
        for at in [0x08, 0x0C, 0x10] {
            put_u32(inode, at, timestamp);
        }
        // `i_extra_isize` says how much of the second half is in use. The nanoseconds and high
        // bits of the three times are there.
        let used = 0x80 + usize::from(get_u16(inode, 0x80));
        for at in [0x84, 0x88, 0x8C] {
            if at + 4 <= used.min(EXT4_INODE_SIZE) {
                put_u32(inode, at, 0);
            }
        }
        self.dirty_blocks.insert(blk);
        self.clock = self.clock.max(timestamp);
        put_u32(
            &mut self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024],
            0x30,
            self.clock,
        );
        self.dirty_blocks.insert(0);
        self.sync()?;
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), String> {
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
            self.free_extents(&inode.extents);
            self.free_inode(entry.ino)?;
        }
        self.sync_counters(0);
        self.sync()?;
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), String> {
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
        self.free_extents(&inode.extents);
        self.free_inode(entry.ino)?;
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_sub(1);
        self.write_inode(parent_ino, &parent)?;
        self.sync_counters(-1);
        self.sync()?;
        Ok(())
    }

    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), String> {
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
        };
        let dotdot_loc = if src_entry.kind == EntryKind::Directory && src_parent != dst_parent {
            Some(
                self.find_dir_entry_offset(src_entry.ino, "..")?
                    .ok_or_else(|| "missing `..` entry in moved directory".to_string())?,
            )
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
            self.dirty_blocks.insert(dst_blk);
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
                self.free_extents(&old_inode.extents);
                self.free_inode(old_ino)?;
            }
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

    pub fn fsck_validate(&self) -> Result<Ext4FsckReport, String> {
        let sb = &self.blocks[0][EXT4_SB_OFFSET..EXT4_SB_OFFSET + 1024];
        if get_u16(sb, 0x38) != EXT4_MAGIC {
            return Err("bad magic".into());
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
            return Err("superblock block/inode count mismatch".into());
        }
        if sb_free_blocks != bg_free_blocks || sb_free_inodes != bg_free_inodes {
            return Err("superblock and BGDT free counters disagree".into());
        }

        let mut claimed_blocks: BTreeSet<u32> = (0..FIRST_DATA_BLOCK_NUM).collect();
        let mut claimed_inodes: BTreeSet<u32> = (1..EXT4_GOOD_OLD_FIRST_INO).collect();
        let mut expected_links: BTreeMap<u32, u16> = BTreeMap::new();
        let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
        let mut reachable_files = 0usize;
        let mut reachable_dirs = 0usize;

        let mut stack: Vec<(u32, u32)> = vec![(EXT4_ROOT_INO, EXT4_ROOT_INO)];
        while let Some((dir_ino, expected_parent)) = stack.pop() {
            if !visited_dirs.insert(dir_ino) {
                return Err(format!("directory cycle detected at inode {dir_ino}"));
            }
            reachable_dirs += 1;
            claimed_inodes.insert(dir_ino);
            let inode = self.read_inode(dir_ino)?;
            if !inode.is_dir() {
                return Err(format!("expected directory inode {dir_ino}"));
            }
            let dir_pblocks = inode.phys_blocks();
            if u32::try_from(dir_pblocks.len() * (BLOCK_SIZE / 512)).unwrap_or(u32::MAX)
                != inode.blocks_512
            {
                return Err(format!("directory inode {dir_ino} i_blocks_lo mismatch"));
            }
            if (inode.size as usize) != dir_pblocks.len() * BLOCK_SIZE {
                return Err(format!("directory inode {dir_ino} size mismatch"));
            }
            for blk in dir_pblocks {
                if blk < FIRST_DATA_BLOCK_NUM || blk >= self.block_count {
                    return Err(format!(
                        "directory inode {dir_ino} references out-of-range block {blk}"
                    ));
                }
                if !claimed_blocks.insert(blk) {
                    return Err(format!("double-allocated block {blk}"));
                }
            }
            let entries = self.read_dir_entries_from_inode(dir_ino)?;
            let mut saw_dot = false;
            let mut saw_dotdot = false;
            let mut seen_names: BTreeSet<String> = BTreeSet::new();
            for e in entries {
                if !seen_names.insert(e.name.clone()) {
                    return Err(format!(
                        "duplicate directory entry `{}` in inode {dir_ino}",
                        e.name
                    ));
                }
                if e.name == "." {
                    if e.ino != dir_ino {
                        return Err("bad `.` target".into());
                    }
                    saw_dot = true;
                    *expected_links.entry(dir_ino).or_insert(0) += 1;
                } else if e.name == ".." {
                    if e.ino != expected_parent {
                        return Err("bad `..` target".into());
                    }
                    saw_dotdot = true;
                    *expected_links.entry(expected_parent).or_insert(0) += 1;
                } else {
                    *expected_links.entry(e.ino).or_insert(0) += 1;
                    match e.kind {
                        EntryKind::Directory => stack.push((e.ino, dir_ino)),
                        EntryKind::File => {
                            reachable_files += 1;
                            if !claimed_inodes.insert(e.ino) {
                                return Err(format!("duplicate file inode reference {}", e.ino));
                            }
                            let finode = self.read_inode(e.ino)?;
                            if !finode.is_reg() {
                                return Err(format!(
                                    "file entry points to non-regular inode {}",
                                    e.ino
                                ));
                            }
                            let pblocks = finode.phys_blocks();
                            if u32::try_from(pblocks.len() * (BLOCK_SIZE / 512)).unwrap_or(u32::MAX)
                                != finode.blocks_512
                            {
                                return Err(format!("inode {} i_blocks_lo mismatch", e.ino));
                            }
                            for blk in pblocks {
                                if blk <= FIRST_DATA_BLOCK_NUM || blk >= self.block_count {
                                    return Err(format!(
                                        "file inode {} references out-of-range block {blk}",
                                        e.ino
                                    ));
                                }
                                if !claimed_blocks.insert(blk) {
                                    return Err(format!("double-allocated data block {blk}"));
                                }
                            }
                        }
                    }
                }
            }
            if !saw_dot || !saw_dotdot {
                return Err(format!("directory inode {dir_ino} missing `.` or `..`"));
            }
        }

        for b in 0..self.block_count {
            let bit = self.get_bitmap_bit(BLOCK_BITMAP_BLOCK, b);
            let claimed = claimed_blocks.contains(&b);
            if bit != claimed {
                return Err(format!(
                    "block bitmap mismatch at block {b}: bitmap={bit} reachable={claimed}"
                ));
            }
        }
        for ino in 1..=self.inode_count {
            let bit = self.get_bitmap_bit(INODE_BITMAP_BLOCK, ino - 1);
            let claimed = claimed_inodes.contains(&ino);
            if bit != claimed {
                return Err(format!(
                    "inode bitmap mismatch at inode {ino}: bitmap={bit} reachable={claimed}"
                ));
            }
        }
        for (&ino, &exp_links) in &expected_links {
            let inode = self.read_inode(ino)?;
            if inode.links_count != exp_links {
                return Err(format!(
                    "inode {ino} link count mismatch: on-disk={} expected={exp_links}",
                    inode.links_count
                ));
            }
        }
        if usize::from(bg_used_dirs) != reachable_dirs {
            return Err(format!(
                "bg_used_dirs_count_lo mismatch: on-disk={bg_used_dirs} expected={reachable_dirs}"
            ));
        }
        let actual_free_blocks = self.count_free_blocks();
        let actual_free_inodes = self.count_free_inodes();
        if sb_free_blocks != actual_free_blocks || sb_free_inodes != actual_free_inodes {
            return Err(format!(
                "free counter mismatch: sb=({sb_free_blocks},{sb_free_inodes}) actual=({actual_free_blocks},{actual_free_inodes})"
            ));
        }

        let name_end = sb[0x78..0x88].iter().position(|&b| b == 0).unwrap_or(16);
        let volume_name = String::from_utf8_lossy(&sb[0x78..0x78 + name_end]).to_string();

        Ok(Ext4FsckReport {
            volume_name,
            block_count: self.block_count,
            inode_count: self.inode_count,
            free_blocks: actual_free_blocks,
            free_inodes: actual_free_inodes,
            used_dirs: bg_used_dirs,
            reachable_files,
            reachable_dirs,
            valid: true,
        })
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
