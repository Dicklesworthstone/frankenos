//! `STO.10 G1` (`fos-iyxc`, `fos-zhab`, `fos-vt0q`, plan §§18.12, 18.14):
//! Streaming 10-thread crash-point campaign on real journaled ext4 images served by `FfsCoreVolume`.
//!
//! Memory discipline (per mail 59129):
//! - Keeps ONLY ONE 16 MiB base image (`Arc<Vec<u8>>`).
//! - Never stores materialized cut images or block overlays in any list or map: each worker builds
//!   ONE sparse 4 KiB `BlockOverlay` from a lightweight `CutSpec`, evaluates it, and drops it
//!   immediately. With 10 worker threads, at most 10–20 tiny overlays exist at once.
//! - Caches ONLY 32-byte BLAKE3 digests (and tiny `ObservedTree`s) for already-seen images.
//! - Counts all planned cuts and estimates bytes per check BEFORE building the first cut image,
//!   refusing above a fixed safety ceiling (`MAX_PLANNED_CUTS_PER_WORKLOAD`).
//! - Includes a 1,000-iteration `FfsCoreVolume` open/replay/drop RSS leak probe.
//!
//! External oracles: `e2fsck -fn` and `debugfs` (`ls -p` + `dump`) judge every distinct recovered
//! image independently of `ffs-core`; `ffs-core` readback is checked separately.
//! Evidence here is `Hosted`; Linux kernel mount in QEMU is not run and is reported explicitly.
#![forbid(unsafe_code)]

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_error::FfsError;
use ffs_types::ByteOffset;
use ffsd::crash_states::{EXHAUSTIVE_WRITE_LIMIT, INNER_SECTOR_BOUNDARIES, SECTOR_SIZE};
use ffsd::device::BLOCK_SIZE;
use ffsd::ext4_fs::EntryKind;
use ffsd::ffs_core_volume::{Change, FfsCoreVolume};
use ffsd::server::ServedVolume;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const WORKERS: usize = 10;
const LARGE_GROUP_SAMPLE_SEED: u64 = 0x5701_000A_u64;
const LARGE_GROUP_SAMPLE_SIZE: usize = 32;
const MAX_PLANNED_CUTS_PER_WORKLOAD: usize = 50_000;
const MAX_RSS_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB peak HWM ceiling (well below 2 GiB target)
const IMAGE_BYTES: u64 = 16 << 20; // 16 MiB with 4 MiB JBD2 journal
const IMAGE_BLOCKS: usize = (IMAGE_BYTES as usize) / BLOCK_SIZE;
const BITMAP_WORDS: usize = IMAGE_BLOCKS / 64;
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_COMMIT_BLOCK: u32 = 2;
const EXT4_SUPER_OFFSET: usize = 1024;
const EXT4_MAGIC: u16 = 0xEF53;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

/// Keeps the 1,000-open RSS leak probe isolated from 10-thread campaign allocations so its
/// `/proc/self/status` `VmRSS` delta measures only `FfsCoreVolume` itself.
static MEM_PROBE_GATE: Mutex<()> = Mutex::new(());

// ── Process memory instrumentation (`/proc/self/status` on Linux) ────────

#[derive(Clone, Copy, Debug, Default)]
struct MemStats {
    vm_rss_kb: Option<u64>,
    vm_hwm_kb: Option<u64>,
}

fn read_proc_mem() -> MemStats {
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        let mut stats = MemStats::default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                stats.vm_rss_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                stats.vm_hwm_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            }
        }
        return stats;
    }
    let pid = std::process::id().to_string();
    let vm_rss_kb = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8_lossy(&out.stdout).trim().parse().ok());
    MemStats {
        vm_rss_kb,
        vm_hwm_kb: None,
    }
}

// ── External tools & scratch directories ─────────────────────────────────

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ffsd-sto10j-{tag}-{}-{n}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("private scratch directory");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_tool(names: &[&str], label: &str) -> String {
    for cand in names {
        if Command::new(cand).arg("-V").output().is_ok() {
            return (*cand).to_owned();
        }
    }
    panic!("DID NOT RUN: `{label}` binary is required on PATH or /sbin:/usr/sbin");
}

fn tool_mkfs() -> String {
    find_tool(
        &["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "mkfs.ext4"],
        "mkfs.ext4",
    )
}

fn tool_e2fsck() -> String {
    find_tool(&["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"], "e2fsck")
}

fn tool_debugfs() -> String {
    find_tool(
        &["/sbin/debugfs", "/usr/sbin/debugfs", "debugfs"],
        "debugfs",
    )
}

fn format_journaled_ext4_bytes() -> Arc<Vec<u8>> {
    let mkfs = tool_mkfs();
    let scratch = Scratch::new("mkfs");
    let img = scratch.path("base.ext4");
    let f = fs::File::create(&img).expect("create base image");
    f.set_len(IMAGE_BYTES).expect("size base image");
    drop(f);
    let out = Command::new(&mkfs)
        .args([
            "-q", "-F", "-b", "4096", "-I", "256", "-N", "512", "-J", "size=4", "-L", "STO10J",
        ])
        .arg(&img)
        .output()
        .unwrap_or_else(|e| panic!("DID NOT RUN: {mkfs}: {e}"));
    assert!(
        out.status.success(),
        "mkfs.ext4 failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Arc::new(fs::read(&img).expect("read formatted base image"))
}

type BaseJournaledImage = (Arc<Vec<u8>>, Arc<BTreeSet<u64>>);

fn base_journaled_image() -> BaseJournaledImage {
    static BASE: OnceLock<BaseJournaledImage> = OnceLock::new();
    let (img, jblocks) = BASE.get_or_init(|| {
        let img = format_journaled_ext4_bytes();
        let jb = Arc::new(locate_journal_blocks(&img));
        (img, jb)
    });
    (Arc::clone(img), Arc::clone(jblocks))
}

// ── Independent ext4 journal-block locator ───────────────────────────────

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Decode ext4 `ext4_extent.ee_len`: values `<= 0x8000` (32,768) are initialized extents
/// of length `raw_len`; values `> 0x8000` are unwritten extents of length `raw_len - 0x8000`.
fn decode_ext4_extent_len(raw_len: u16) -> u64 {
    if raw_len <= 0x8000 {
        u64::from(raw_len)
    } else {
        u64::from(raw_len - 0x8000)
    }
}

fn walk_extent_node(img: &[u8], node: &[u8], out: &mut BTreeSet<u64>) {
    assert!(node.len() >= 12, "extent node shorter than 12-byte header");
    assert_eq!(
        le_u16(node, 0),
        EXT4_EXTENT_MAGIC,
        "bad extent header magic"
    );
    let entries = usize::from(le_u16(node, 2));
    assert!(
        12 + entries * 12 <= node.len(),
        "extent entries ({entries}) exceed node length {}",
        node.len()
    );
    let depth = le_u16(node, 6);
    if depth == 0 {
        for i in 0..entries {
            let off = 12 + i * 12;
            let raw_len = le_u16(node, off + 4);
            let len = decode_ext4_extent_len(raw_len);
            let start_hi = u64::from(le_u16(node, off + 6));
            let start_lo = u64::from(le_u32(node, off + 8));
            let phys = (start_hi << 32) | start_lo;
            for b in 0..len {
                out.insert(phys + b);
            }
        }
    } else {
        for i in 0..entries {
            let off = 12 + i * 12;
            let leaf_lo = u64::from(le_u32(node, off + 4));
            let leaf_hi = u64::from(le_u16(node, off + 8));
            let child_blk = usize::try_from((leaf_hi << 32) | leaf_lo)
                .expect("extent child block overflows usize");
            let start = child_blk
                .checked_mul(BLOCK_SIZE)
                .expect("extent child block offset overflow");
            let end = start
                .checked_add(BLOCK_SIZE)
                .expect("extent child block end overflow");
            assert!(
                end <= img.len(),
                "extent child block {child_blk} out of bounds for image len {}",
                img.len()
            );
            walk_extent_node(img, &img[start..end], out);
        }
    }
}

fn locate_journal_blocks(img: &[u8]) -> BTreeSet<u64> {
    let sb = &img[EXT4_SUPER_OFFSET..EXT4_SUPER_OFFSET + 1024];
    assert_eq!(le_u16(sb, 0x38), EXT4_MAGIC, "not an ext4 image");
    let log_bs = le_u32(sb, 0x18);
    assert_eq!(
        1024usize.checked_shl(log_bs),
        Some(BLOCK_SIZE),
        "expected 4 KiB ext4 blocks"
    );
    let inode_size = usize::from(le_u16(sb, 0x58));
    let inodes_per_group =
        usize::try_from(le_u32(sb, 0x28)).expect("s_inodes_per_group overflows usize");
    assert!(inodes_per_group >= 1, "missing s_inodes_per_group");
    let journal_inum = usize::try_from(le_u32(sb, 0xE0)).expect("s_journal_inum overflows usize");
    assert!(journal_inum >= 1, "missing s_journal_inum in superblock");
    let incompat = le_u32(sb, 0x60);
    let desc_size = if (incompat & 0x80) != 0 {
        usize::from(le_u16(sb, 0xFE)).max(32)
    } else {
        32
    };
    let group = (journal_inum - 1) / inodes_per_group;
    let idx_in_group = (journal_inum - 1) % inodes_per_group;
    let bg_off = BLOCK_SIZE
        .checked_add(
            group
                .checked_mul(desc_size)
                .expect("block group descriptor offset overflow"),
        )
        .expect("block group descriptor offset overflow");
    let bg = &img[bg_off..bg_off + desc_size];
    let itable_lo = u64::from(le_u32(bg, 0x08));
    let itable_hi = if desc_size >= 64 {
        u64::from(le_u32(bg, 0x28))
    } else {
        0
    };
    let itable_blk =
        usize::try_from((itable_hi << 32) | itable_lo).expect("itable_blk overflows usize");
    let ino_off = itable_blk
        .checked_mul(BLOCK_SIZE)
        .and_then(|base| base.checked_add(idx_in_group.checked_mul(inode_size)?))
        .expect("journal inode offset overflow");
    let ino = &img[ino_off..ino_off + inode_size];
    let flags = le_u32(ino, 0x20);
    let mut blocks = BTreeSet::new();
    if (flags & EXT4_EXTENTS_FL) != 0 {
        walk_extent_node(img, &ino[0x28..0x64], &mut blocks);
    } else {
        for i in 0..12 {
            let b = u64::from(le_u32(ino, 0x28 + i * 4));
            if b != 0 {
                blocks.insert(b);
            }
        }
        let ind = usize::try_from(le_u32(ino, 0x28 + 12 * 4)).expect("ind block overflows usize");
        if ind != 0 {
            let start = ind.checked_mul(BLOCK_SIZE).expect("ind offset overflow");
            assert!(
                start
                    .checked_add(BLOCK_SIZE)
                    .is_some_and(|e| e <= img.len()),
                "indirect block {ind} out of bounds"
            );
            for off in (0..BLOCK_SIZE).step_by(4) {
                let b = u64::from(le_u32(img, start + off));
                if b != 0 {
                    blocks.insert(b);
                }
            }
        }
        let dind = usize::try_from(le_u32(ino, 0x28 + 13 * 4)).expect("dind block overflows usize");
        if dind != 0 {
            let dstart = dind.checked_mul(BLOCK_SIZE).expect("dind offset overflow");
            assert!(
                dstart
                    .checked_add(BLOCK_SIZE)
                    .is_some_and(|e| e <= img.len()),
                "double-indirect block {dind} out of bounds"
            );
            for doff in (0..BLOCK_SIZE).step_by(4) {
                let ind_blk =
                    usize::try_from(le_u32(img, dstart + doff)).expect("ind_blk overflows usize");
                if ind_blk != 0 {
                    let start = ind_blk
                        .checked_mul(BLOCK_SIZE)
                        .expect("ind_blk offset overflow");
                    assert!(
                        start
                            .checked_add(BLOCK_SIZE)
                            .is_some_and(|e| e <= img.len()),
                        "indirect child block {ind_blk} out of bounds"
                    );
                    for off in (0..BLOCK_SIZE).step_by(4) {
                        let b = u64::from(le_u32(img, start + off));
                        if b != 0 {
                            blocks.insert(b);
                        }
                    }
                }
            }
        }
    }
    assert!(
        blocks.len() >= 1024,
        "expected >=1024 journal blocks, found {}",
        blocks.len()
    );
    blocks
}

// ── Sparse copy-on-write 4 KiB BlockOverlay (zero 16 MiB clones per cut) ─

#[derive(Clone, Debug)]
struct CowBlock {
    bytes: Arc<[u8; BLOCK_SIZE]>,
    hash: [u8; 32],
}

impl CowBlock {
    fn from_slice(slice: &[u8]) -> Self {
        let mut arr = [0u8; BLOCK_SIZE];
        arr.copy_from_slice(slice);
        let hash = *blake3::hash(&arr).as_bytes();
        Self {
            bytes: Arc::new(arr),
            hash,
        }
    }
}

#[derive(Clone)]
struct BlockOverlay {
    base: Arc<Vec<u8>>,
    /// 512-byte bitset for O(1) fast-path unmodified block reads (no `BTreeMap` lookup).
    present: [u64; BITMAP_WORDS],
    /// Modified 4 KiB blocks differing from `base` (canonicalized on write, COW via `Arc`).
    blocks: BTreeMap<usize, CowBlock>,
}

impl BlockOverlay {
    fn new(base: Arc<Vec<u8>>) -> Self {
        assert_eq!(base.len(), IMAGE_BYTES as usize, "expected 16 MiB base");
        Self {
            base,
            present: [0u64; BITMAP_WORDS],
            blocks: BTreeMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.base.len()
    }

    #[inline]
    fn has_block(&self, blk: usize) -> bool {
        (self.present[blk >> 6] & (1u64 << (blk & 63))) != 0
    }

    #[inline]
    fn set_block_bit(&mut self, blk: usize) {
        self.present[blk >> 6] |= 1u64 << (blk & 63);
    }

    #[inline]
    fn clear_block_bit(&mut self, blk: usize) {
        self.present[blk >> 6] &= !(1u64 << (blk & 63));
    }

    fn read_slice(&self, at: usize, out: &mut [u8]) -> Result<(), FfsError> {
        let end = at.checked_add(out.len()).ok_or_else(io_err)?;
        if end > self.base.len() {
            return Err(io_err());
        }
        let mut pos = 0usize;
        while pos < out.len() {
            let abs = at + pos;
            let blk = abs / BLOCK_SIZE;
            let in_blk = abs % BLOCK_SIZE;
            let take = (BLOCK_SIZE - in_blk).min(out.len() - pos);
            if self.has_block(blk) {
                let cb = &self.blocks[&blk];
                out[pos..pos + take].copy_from_slice(&cb.bytes[in_blk..in_blk + take]);
            } else {
                out[pos..pos + take].copy_from_slice(&self.base[abs..abs + take]);
            }
            pos += take;
        }
        Ok(())
    }

    fn write_aligned_block(&mut self, blk: usize, cb: CowBlock) -> Result<(), FfsError> {
        if blk >= IMAGE_BLOCKS {
            return Err(io_err());
        }
        let bstart = blk * BLOCK_SIZE;
        if cb.bytes[..] == self.base[bstart..bstart + BLOCK_SIZE] {
            self.blocks.remove(&blk);
            self.clear_block_bit(blk);
        } else {
            self.blocks.insert(blk, cb);
            self.set_block_bit(blk);
        }
        Ok(())
    }

    fn write_slice(&mut self, at: usize, data: &[u8]) -> Result<(), FfsError> {
        let end = at.checked_add(data.len()).ok_or_else(io_err)?;
        if end > self.base.len() {
            return Err(io_err());
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let abs = at + pos;
            let blk = abs / BLOCK_SIZE;
            let in_blk = abs % BLOCK_SIZE;
            let take = (BLOCK_SIZE - in_blk).min(data.len() - pos);
            let bstart = blk * BLOCK_SIZE;
            let entry = self.blocks.entry(blk).or_insert_with(|| {
                let mut arr = [0u8; BLOCK_SIZE];
                arr.copy_from_slice(&self.base[bstart..bstart + BLOCK_SIZE]);
                CowBlock {
                    bytes: Arc::new(arr),
                    hash: [0u8; 32],
                }
            });
            Arc::make_mut(&mut entry.bytes)[in_blk..in_blk + take]
                .copy_from_slice(&data[pos..pos + take]);
            if entry.bytes[..] == self.base[bstart..bstart + BLOCK_SIZE] {
                self.blocks.remove(&blk);
                self.clear_block_bit(blk);
            } else {
                entry.hash = *blake3::hash(&entry.bytes[..]).as_bytes();
                self.set_block_bit(blk);
            }
            pos += take;
        }
        Ok(())
    }

    /// Exact canonical image digest: identical iff the full 16 MiB images are byte-identical.
    fn canonical_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"FOS-OVERLAY-V2\0");
        h.update(&(self.base.len() as u64).to_le_bytes());
        h.update(&(self.blocks.len() as u64).to_le_bytes());
        for (&blk, cb) in &self.blocks {
            h.update(&(blk as u64).to_le_bytes());
            h.update(&cb.hash);
        }
        *h.finalize().as_bytes()
    }

    /// Canonical digest of all non-journal blocks (used to deduplicate identical replay write
    /// traces over identical filesystem states when only unreferenced dead journal blocks differ).
    fn home_digest(&self, journal_blocks: &BTreeSet<u64>) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"FOS-HOME-V1\0");
        h.update(&(self.base.len() as u64).to_le_bytes());
        for (&blk, cb) in &self.blocks {
            if !journal_blocks.contains(&(blk as u64)) {
                h.update(&(blk as u64).to_le_bytes());
                h.update(&cb.hash);
            }
        }
        *h.finalize().as_bytes()
    }

    fn write_to_file(&self, path: &Path) -> Result<(), String> {
        let mut f = fs::File::create(path).map_err(|e| format!("create tmp img: {e}"))?;
        let mut cursor_blk = 0usize;
        for (&blk, cb) in &self.blocks {
            if blk > cursor_blk {
                let start = cursor_blk * BLOCK_SIZE;
                let end = blk * BLOCK_SIZE;
                f.write_all(&self.base[start..end])
                    .map_err(|e| format!("write tmp img: {e}"))?;
            }
            f.write_all(&cb.bytes[..])
                .map_err(|e| format!("write tmp img: {e}"))?;
            cursor_blk = blk + 1;
        }
        if cursor_blk < IMAGE_BLOCKS {
            let start = cursor_blk * BLOCK_SIZE;
            f.write_all(&self.base[start..])
                .map_err(|e| format!("write tmp img: {e}"))?;
        }
        Ok(())
    }
}

// ── Recording ByteDevice & write-kind classification ─────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum WriteKind {
    JournalData,
    CommitMarker,
    HomeSector,
}

#[derive(Clone, Debug)]
enum WritePayload {
    Aligned(CowBlock),
    Raw(Vec<u8>),
}

impl WritePayload {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Aligned(cb) => &cb.bytes[..],
            Self::Raw(v) => v.as_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

#[derive(Clone, Debug)]
enum DiskEvent {
    Write {
        seq: usize,
        at: usize,
        payload: WritePayload,
        kind: WriteKind,
    },
    Sync {
        seq: usize,
    },
}

impl DiskEvent {
    fn seq(&self) -> usize {
        match *self {
            Self::Write { seq, .. } | Self::Sync { seq } => seq,
        }
    }
}

fn classify_write(journal_blocks: &BTreeSet<u64>, at: usize, bytes: &[u8]) -> WriteKind {
    let blk = (at / BLOCK_SIZE) as u64;
    if !journal_blocks.contains(&blk) {
        return WriteKind::HomeSector;
    }
    if at.is_multiple_of(BLOCK_SIZE)
        && bytes.len() >= 8
        && be_u32(bytes, 0) == JBD2_MAGIC
        && be_u32(bytes, 4) == JBD2_COMMIT_BLOCK
    {
        return WriteKind::CommitMarker;
    }
    WriteKind::JournalData
}

struct DiskState {
    volatile: BlockOverlay,
    durable: BlockOverlay,
    events: Vec<DiskEvent>,
    journal_blocks: Arc<BTreeSet<u64>>,
    dishonest_drop_flushes: bool,
    broken: bool,
}

#[derive(Clone)]
struct RecordingDisk(Arc<Mutex<DiskState>>);

impl RecordingDisk {
    fn from_overlay(overlay: BlockOverlay, journal_blocks: Arc<BTreeSet<u64>>) -> Self {
        Self(Arc::new(Mutex::new(DiskState {
            durable: overlay.clone(),
            volatile: overlay,
            events: Vec::new(),
            journal_blocks,
            dishonest_drop_flushes: false,
            broken: false,
        })))
    }

    fn new(base: Arc<Vec<u8>>, journal_blocks: Arc<BTreeSet<u64>>) -> Self {
        Self::from_overlay(BlockOverlay::new(base), journal_blocks)
    }

    fn set_dishonest_drop_flushes(&self, drop_flushes: bool) {
        self.0.lock().expect("disk").dishonest_drop_flushes = drop_flushes;
    }

    fn clear_events_and_snapshot_base(&self) -> BlockOverlay {
        let mut st = self.0.lock().expect("disk");
        st.events.clear();
        st.durable.clone()
    }

    fn event_len(&self) -> usize {
        self.0.lock().expect("disk").events.len()
    }

    fn events(&self) -> Vec<DiskEvent> {
        self.0.lock().expect("disk").events.clone()
    }

    fn durable_overlay(&self) -> BlockOverlay {
        self.0.lock().expect("disk").durable.clone()
    }
}

fn io_err() -> FfsError {
    FfsError::Io(std::io::ErrorKind::UnexpectedEof.into())
}

impl ByteDevice for RecordingDisk {
    fn len_bytes(&self) -> u64 {
        self.0.lock().expect("disk").volatile.len() as u64
    }

    fn read_exact_at(&self, _cx: &Cx, at: ByteOffset, buf: &mut [u8]) -> ffs_error::Result<()> {
        let start = usize::try_from(at.0).map_err(|_| io_err())?;
        let st = self.0.lock().expect("disk");
        st.volatile.read_slice(start, buf)
    }

    fn write_all_at(&self, _cx: &Cx, at: ByteOffset, buf: &[u8]) -> ffs_error::Result<()> {
        let start = usize::try_from(at.0).map_err(|_| io_err())?;
        let mut st = self.0.lock().expect("disk");
        if st.broken {
            return Err(io_err());
        }
        st.volatile.write_slice(start, buf)?;

        if start.is_multiple_of(BLOCK_SIZE) && buf.len().is_multiple_of(BLOCK_SIZE) {
            for (idx, chunk) in buf.chunks(BLOCK_SIZE).enumerate() {
                let off = start + idx * BLOCK_SIZE;
                let seq = st.events.len() + 1;
                let kind = classify_write(&st.journal_blocks, off, chunk);
                st.events.push(DiskEvent::Write {
                    seq,
                    at: off,
                    payload: WritePayload::Aligned(CowBlock::from_slice(chunk)),
                    kind,
                });
            }
        } else {
            let seq = st.events.len() + 1;
            let kind = classify_write(&st.journal_blocks, start, buf);
            st.events.push(DiskEvent::Write {
                seq,
                at: start,
                payload: WritePayload::Raw(buf.to_vec()),
                kind,
            });
        }
        Ok(())
    }

    fn sync(&self, _cx: &Cx) -> ffs_error::Result<()> {
        let mut st = self.0.lock().expect("disk");
        if st.broken {
            return Err(io_err());
        }
        let seq = st.events.len() + 1;
        st.events.push(DiskEvent::Sync { seq });
        if !st.dishonest_drop_flushes {
            st.durable = st.volatile.clone();
        }
        Ok(())
    }
}

// ── Independent external readers (`e2fsck -fn` + `debugfs ls -p / dump`) ─

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ObservedTree {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
}

fn read_via_ffs_core(volume: &FfsCoreVolume) -> Result<ObservedTree, String> {
    let mut out = ObservedTree::default();
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        let path = if dir.is_empty() { "/" } else { dir.as_str() };
        let entries = volume
            .list_dir(path)
            .map_err(|e| format!("ffs-core list_dir({path}): {e}"))?;
        for e in entries {
            let full = format!("{dir}/{}", e.name);
            if full == "/lost+found" {
                continue;
            }
            match e.kind {
                EntryKind::Directory => {
                    out.dirs.insert(full.clone());
                    stack.push(full);
                }
                EntryKind::File => {
                    let bytes = volume
                        .read_file(&full)
                        .map_err(|err| format!("ffs-core read_file({full}): {err}"))?;
                    out.files.insert(full, bytes);
                }
                EntryKind::Other => {
                    return Err(format!("ffs-core unexpected special entry `{full}`"));
                }
            }
        }
    }
    Ok(out)
}

fn check_debugfs_stderr(stderr: &[u8]) -> Result<(), String> {
    let text = String::from_utf8_lossy(stderr);
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with("debugfs ") {
            return Err(format!("debugfs stderr: {t}"));
        }
    }
    Ok(())
}

/// Independently check `recovered` with external `e2fsck -fn` and extract every directory and
/// regular file using external `debugfs` (`ls -p` + batched `dump`).
fn inspect_with_e2fsck_and_debugfs(
    e2fsck: &str,
    debugfs: &str,
    recovered: &BlockOverlay,
) -> Result<ObservedTree, String> {
    let scratch = Scratch::new("ext");
    let img_path = scratch.path("recovered.ext4");
    recovered.write_to_file(&img_path)?;

    let chk = Command::new(e2fsck)
        .args(["-f", "-n"])
        .arg(&img_path)
        .output()
        .map_err(|e| format!("DID NOT RUN: {e2fsck}: {e}"))?;
    let chk_out = String::from_utf8_lossy(&chk.stdout);
    let chk_err = String::from_utf8_lossy(&chk.stderr);
    if !chk.status.success() || chk_out.contains("Fix? no") {
        return Err(format!(
            "clause(a): e2fsck -fn failed (status={:?}): stdout={} stderr={}",
            chk.status.code(),
            chk_out.trim(),
            chk_err.trim()
        ));
    }

    let mut tree = ObservedTree::default();
    let mut dirs_to_list = vec![String::new()];
    let mut file_paths = Vec::new();

    while let Some(rel) = dirs_to_list.pop() {
        let target = if rel.is_empty() { "/" } else { rel.as_str() };
        let cmd = format!("ls -p {target}");
        let ls = Command::new(debugfs)
            .args(["-R", &cmd])
            .arg(&img_path)
            .output()
            .map_err(|e| format!("DID NOT RUN: {debugfs}: {e}"))?;
        if !ls.status.success() {
            return Err(format!(
                "debugfs ls -p {target} failed: {}",
                String::from_utf8_lossy(&ls.stderr).trim()
            ));
        }
        check_debugfs_stderr(&ls.stderr)?;
        let out = String::from_utf8_lossy(&ls.stdout);
        for line in out.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('/') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('/').collect();
            if parts.len() < 7 {
                return Err(format!(
                    "debugfs ls -p {target} emitted malformed entry line: `{trimmed}`"
                ));
            }
            let ino_str = parts[1];
            let mode_str = parts[2];
            let name = parts[5];
            if ino_str == "0"
                || name.is_empty()
                || name == "."
                || name == ".."
                || (rel.is_empty() && (name == "lost+found" || name == ".ffs-publication"))
            {
                continue;
            }
            let mode = u32::from_str_radix(mode_str, 8)
                .map_err(|e| format!("debugfs bad mode `{mode_str}` for `{name}`: {e}"))?;
            let full = format!("{rel}/{name}");
            match mode & 0o170000 {
                0o040000 => {
                    tree.dirs.insert(full.clone());
                    dirs_to_list.push(full);
                }
                0o100000 => {
                    file_paths.push(full);
                }
                other => {
                    return Err(format!(
                        "debugfs unexpected file type 0o{other:o} at `{full}`"
                    ));
                }
            }
        }
    }

    if !file_paths.is_empty() {
        let mut script = String::new();
        let mut dump_targets = Vec::with_capacity(file_paths.len());
        for (idx, path) in file_paths.iter().enumerate() {
            let out_file = scratch.path(&format!("dump_{idx}.bin"));
            script.push_str(&format!("dump {path} {}\n", out_file.display()));
            dump_targets.push((path.clone(), out_file));
        }
        let script_path = scratch.path("dump.cmds");
        fs::write(&script_path, &script).map_err(|e| format!("write dump script: {e}"))?;
        let dbg = Command::new(debugfs)
            .args(["-f"])
            .arg(&script_path)
            .arg(&img_path)
            .output()
            .map_err(|e| format!("DID NOT RUN: {debugfs}: {e}"))?;
        if !dbg.status.success() {
            return Err(format!(
                "debugfs dump failed: {}",
                String::from_utf8_lossy(&dbg.stderr).trim()
            ));
        }
        check_debugfs_stderr(&dbg.stderr)?;
        for (path, out_file) in dump_targets {
            let bytes = fs::read(&out_file)
                .map_err(|e| format!("read dumped file `{path}` ({}): {e}", out_file.display()))?;
            tree.files.insert(path, bytes);
        }
    }

    Ok(tree)
}

// ── Independent file-identity CrashContractModel (§18.12 clauses (a)-(f)) ─

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileId(u64);

#[derive(Clone, Debug, PartialEq, Eq)]
enum WorkloadOp {
    Mkdir { path: String },
    Write { path: String, data: Vec<u8> },
    Append { path: String, data: Vec<u8> },
    Truncate { path: String, len: u64 },
    Rename { from: String, to: String },
    Unlink { path: String },
    Rmdir { path: String },
    Sync,
}

#[derive(Clone, Debug, Default)]
struct LogicalSnapshot {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, (FileId, Vec<u8>)>,
}

impl LogicalSnapshot {
    fn file_bytes_by_id(&self, id: FileId) -> Option<&Vec<u8>> {
        self.files
            .values()
            .find_map(|(fid, bytes)| (*fid == id).then_some(bytes))
    }
}

#[derive(Clone, Debug)]
struct RenameOverRecord {
    op_idx: usize,
    dst_path: String,
    old_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
}

/// Independent crash-contract model (shares zero code with `ffsd` or `ffs-core`).
#[derive(Clone, Debug)]
struct CrashContractModel {
    snapshots: Vec<LogicalSnapshot>,
    file_created_at: BTreeMap<FileId, usize>,
    next_file_id: u64,
    rename_overs: Vec<RenameOverRecord>,
}

impl CrashContractModel {
    fn new() -> Self {
        Self {
            snapshots: vec![LogicalSnapshot::default()],
            file_created_at: BTreeMap::new(),
            next_file_id: 1,
            rename_overs: Vec::new(),
        }
    }

    fn apply(&mut self, op: &WorkloadOp) -> usize {
        let mut next = self.snapshots.last().expect("initial snapshot").clone();
        let op_idx = self.snapshots.len();
        match op {
            WorkloadOp::Mkdir { path } => {
                next.dirs.insert(path.clone());
            }
            WorkloadOp::Write { path, data } => {
                if let Some((_, bytes)) = next.files.get_mut(path) {
                    *bytes = data.clone();
                } else {
                    let fid = FileId(self.next_file_id);
                    self.next_file_id += 1;
                    self.file_created_at.insert(fid, op_idx);
                    next.files.insert(path.clone(), (fid, data.clone()));
                }
            }
            WorkloadOp::Append { path, data } => {
                if let Some((_, bytes)) = next.files.get_mut(path) {
                    bytes.extend_from_slice(data);
                } else {
                    let fid = FileId(self.next_file_id);
                    self.next_file_id += 1;
                    self.file_created_at.insert(fid, op_idx);
                    next.files.insert(path.clone(), (fid, data.clone()));
                }
            }
            WorkloadOp::Truncate { path, len } => {
                let (_, bytes) = next
                    .files
                    .get_mut(path)
                    .expect("model truncate target must exist");
                let new_len = usize::try_from(*len).expect("model truncate len fits usize");
                bytes.resize(new_len, 0);
            }
            WorkloadOp::Rename { from, to } => {
                if let Some((src_id, src_bytes)) = next.files.remove(from) {
                    if let Some((_, old_bytes)) = next.files.remove(to) {
                        self.rename_overs.push(RenameOverRecord {
                            op_idx,
                            dst_path: to.clone(),
                            old_bytes,
                            new_bytes: src_bytes.clone(),
                        });
                    }
                    next.files.insert(to.clone(), (src_id, src_bytes));
                } else if next.dirs.remove(from) {
                    let prefix = format!("{from}/");
                    let moved_dirs: Vec<String> = next
                        .dirs
                        .iter()
                        .filter(|d| d.starts_with(&prefix))
                        .cloned()
                        .collect();
                    for d in moved_dirs {
                        next.dirs.remove(&d);
                        next.dirs.insert(format!("{to}{}", &d[from.len()..]));
                    }
                    next.dirs.insert(to.clone());

                    let moved_files: Vec<(String, (FileId, Vec<u8>))> = next
                        .files
                        .iter()
                        .filter(|(p, _)| p.starts_with(&prefix))
                        .map(|(p, v)| (p.clone(), v.clone()))
                        .collect();
                    for (p, v) in moved_files {
                        next.files.remove(&p);
                        next.files.insert(format!("{to}{}", &p[from.len()..]), v);
                    }
                } else {
                    panic!("model rename source `{from}` does not exist");
                }
            }
            WorkloadOp::Unlink { path } => {
                next.files
                    .remove(path)
                    .expect("model unlink target must exist");
            }
            WorkloadOp::Rmdir { path } => {
                assert!(
                    next.dirs.remove(path),
                    "model rmdir target `{path}` must exist"
                );
            }
            WorkloadOp::Sync => {}
        }
        self.snapshots.push(next);
        op_idx
    }

    fn allowed_bytes_for_file(
        &self,
        fid: FileId,
        synced_op_idx: usize,
        issued_op_idx: usize,
    ) -> Vec<&Vec<u8>> {
        let created = self.file_created_at[&fid];
        let lower = created.max(synced_op_idx);
        let mut allowed = Vec::new();
        for snap in &self.snapshots[lower..=issued_op_idx] {
            if let Some(bytes) = snap.file_bytes_by_id(fid)
                && !allowed.contains(&bytes)
            {
                allowed.push(bytes);
            }
        }
        allowed
    }

    fn verify_cut(
        &self,
        synced_op_idx: usize,
        issued_op_idx: usize,
        observed: &ObservedTree,
    ) -> Result<usize, String> {
        for r in &self.rename_overs {
            if r.op_idx > synced_op_idx && r.op_idx <= issued_op_idx {
                let later_snaps = self
                    .snapshots
                    .get((r.op_idx + 1)..=issued_op_idx)
                    .unwrap_or(&[]);
                let later_removed = later_snaps
                    .iter()
                    .any(|s| !s.files.contains_key(&r.dst_path));
                let mut later_allowed: Vec<&Vec<u8>> = Vec::new();
                for s in later_snaps {
                    if let Some((_, bytes)) = s.files.get(&r.dst_path)
                        && !later_allowed.contains(&bytes)
                    {
                        later_allowed.push(bytes);
                    }
                }
                match observed.files.get(&r.dst_path) {
                    None if !later_removed => {
                        return Err(format!(
                            "clause(d): rename over existing `{}` vanished (neither old nor new)",
                            r.dst_path
                        ));
                    }
                    Some(got)
                        if *got != r.old_bytes
                            && *got != r.new_bytes
                            && !later_allowed.contains(&got) =>
                    {
                        return Err(format!(
                            "clause(d/e): rename over existing `{}` exposed unwritten/mixed bytes (len={})",
                            r.dst_path,
                            got.len()
                        ));
                    }
                    _ => {}
                }
            }
        }

        let mut content_failure: Option<String> = None;

        for p in synced_op_idx..=issued_op_idx {
            let snap = &self.snapshots[p];
            if observed.dirs != snap.dirs {
                continue;
            }
            let expected_paths: BTreeSet<&String> = snap.files.keys().collect();
            let observed_paths: BTreeSet<&String> = observed.files.keys().collect();
            if observed_paths != expected_paths {
                continue;
            }

            let mut mismatch = None;
            for (path, (fid, _)) in &snap.files {
                let got = &observed.files[path];
                let allowed = self.allowed_bytes_for_file(*fid, synced_op_idx, issued_op_idx);
                if !allowed.contains(&got) {
                    let ever_written_to_file = self.snapshots
                        [self.file_created_at[fid]..=issued_op_idx]
                        .iter()
                        .any(|s| s.file_bytes_by_id(*fid) == Some(got));
                    if ever_written_to_file {
                        mismatch = Some(format!(
                            "clause(b): `{path}` ({fid:?}) regressed below synced frontier op {synced_op_idx} (got len={})",
                            got.len()
                        ));
                    } else {
                        mismatch = Some(format!(
                            "clause(e): `{path}` ({fid:?}) exposed bytes never written to this file (got len={}, allowed lens={:?})",
                            got.len(),
                            allowed.iter().map(|v| v.len()).collect::<Vec<_>>()
                        ));
                    }
                    break;
                }
            }
            if let Some(err) = mismatch {
                content_failure = Some(err);
                continue;
            }
            return Ok(p);
        }

        if let Some(err) = content_failure {
            return Err(err);
        }

        for (earlier, snap) in self.snapshots.iter().enumerate().take(synced_op_idx) {
            let exp_paths: BTreeSet<&String> = snap.files.keys().collect();
            let obs_paths: BTreeSet<&String> = observed.files.keys().collect();
            if observed.dirs == snap.dirs && obs_paths == exp_paths {
                return Err(format!(
                    "clause(b): recovered namespace regressed to op {earlier} < acknowledged synced op {synced_op_idx}"
                ));
            }
        }
        Err(format!(
            "clause(c): recovered namespace (dirs={:?}, files={:?}) is not any allowed prefix in {synced_op_idx}..={issued_op_idx}",
            observed.dirs,
            observed.files.keys().collect::<Vec<_>>()
        ))
    }
}

// ── Frozen W1–W4 corpus (`fos-zhab`) ─────────────────────────────────────

#[derive(Clone, Debug)]
struct JournalWorkload {
    name: &'static str,
    ops: Vec<WorkloadOp>,
}

#[derive(Clone, Debug)]
struct FrozenJournalCorpus {
    workloads: Vec<JournalWorkload>,
}

fn pattern_bytes(len: usize, seed_mul: u32, seed_add: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (((i.wrapping_mul(seed_mul).wrapping_add(seed_add)) & 0xFE) | 1) as u8)
        .collect()
}

impl FrozenJournalCorpus {
    fn canonical_g1() -> Self {
        let w1 = JournalWorkload {
            name: "create_write_fsync_unsynced",
            ops: vec![
                WorkloadOp::Mkdir { path: "/d".into() },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/d/a".into(),
                    data: pattern_bytes(6000, 17, 3),
                },
                WorkloadOp::Write {
                    path: "/d/b".into(),
                    data: pattern_bytes(128, 29, 7),
                },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/d/a".into(),
                    data: pattern_bytes(6000, 41, 11),
                },
                WorkloadOp::Write {
                    path: "/d/c".into(),
                    data: pattern_bytes(256, 53, 19),
                },
                WorkloadOp::Sync,
            ],
        };

        let w2 = JournalWorkload {
            name: "rename_over_existing_and_cross_dir",
            ops: vec![
                WorkloadOp::Mkdir { path: "/d1".into() },
                WorkloadOp::Sync,
                WorkloadOp::Mkdir { path: "/d2".into() },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/d1/src".into(),
                    data: pattern_bytes(5000, 13, 5),
                },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/d1/dst".into(),
                    data: pattern_bytes(5000, 7, 99),
                },
                WorkloadOp::Sync,
                WorkloadOp::Rename {
                    from: "/d1/src".into(),
                    to: "/d1/dst".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/d2/dst2".into(),
                    data: pattern_bytes(5000, 23, 71),
                },
                WorkloadOp::Sync,
                WorkloadOp::Rename {
                    from: "/d1/dst".into(),
                    to: "/d2/dst2".into(),
                },
                WorkloadOp::Sync,
            ],
        };

        let w3 = JournalWorkload {
            name: "truncate_shrink_extend_append",
            ops: vec![
                WorkloadOp::Write {
                    path: "/log".into(),
                    data: pattern_bytes(6000, 31, 9),
                },
                WorkloadOp::Sync,
                WorkloadOp::Truncate {
                    path: "/log".into(),
                    len: 500,
                },
                WorkloadOp::Sync,
                WorkloadOp::Truncate {
                    path: "/log".into(),
                    len: 4500,
                },
                WorkloadOp::Sync,
                WorkloadOp::Append {
                    path: "/log".into(),
                    data: pattern_bytes(256, 37, 13),
                },
                WorkloadOp::Sync,
                WorkloadOp::Truncate {
                    path: "/log".into(),
                    len: 0,
                },
                WorkloadOp::Sync,
            ],
        };

        let w4 = JournalWorkload {
            name: "unlink_recreate_and_folders",
            ops: vec![
                WorkloadOp::Mkdir { path: "/p".into() },
                WorkloadOp::Sync,
                WorkloadOp::Mkdir {
                    path: "/p/sub".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/p/sub/f".into(),
                    data: pattern_bytes(5000, 43, 21),
                },
                WorkloadOp::Sync,
                WorkloadOp::Rename {
                    from: "/p/sub".into(),
                    to: "/p/moved".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Unlink {
                    path: "/p/moved/f".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Rmdir {
                    path: "/p/moved".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Mkdir {
                    path: "/p/moved".into(),
                },
                WorkloadOp::Sync,
                WorkloadOp::Write {
                    path: "/p/moved/f".into(),
                    data: pattern_bytes(5000, 59, 33),
                },
                WorkloadOp::Sync,
            ],
        };

        Self {
            workloads: vec![w1, w2, w3, w4],
        }
    }

    fn digest(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"FOS-STO10-JOURNAL-CORPUS-V1\0");
        h.update(&(self.workloads.len() as u64).to_le_bytes());
        for w in &self.workloads {
            h.update(&(w.name.len() as u64).to_le_bytes());
            h.update(w.name.as_bytes());
            h.update(&(w.ops.len() as u64).to_le_bytes());
            for op in &w.ops {
                match op {
                    WorkloadOp::Mkdir { path } => {
                        h.update(b"MK");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                    }
                    WorkloadOp::Write { path, data } => {
                        h.update(b"WR");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                        h.update(&(data.len() as u64).to_le_bytes());
                        h.update(data);
                    }
                    WorkloadOp::Append { path, data } => {
                        h.update(b"AP");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                        h.update(&(data.len() as u64).to_le_bytes());
                        h.update(data);
                    }
                    WorkloadOp::Truncate { path, len } => {
                        h.update(b"TR");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                        h.update(&len.to_le_bytes());
                    }
                    WorkloadOp::Rename { from, to } => {
                        h.update(b"MV");
                        h.update(&(from.len() as u64).to_le_bytes());
                        h.update(from.as_bytes());
                        h.update(&(to.len() as u64).to_le_bytes());
                        h.update(to.as_bytes());
                    }
                    WorkloadOp::Unlink { path } => {
                        h.update(b"RM");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                    }
                    WorkloadOp::Rmdir { path } => {
                        h.update(b"RD");
                        h.update(&(path.len() as u64).to_le_bytes());
                        h.update(path.as_bytes());
                    }
                    WorkloadOp::Sync => {
                        h.update(b"SY");
                    }
                }
            }
        }
        format!("blake3:{}", h.finalize().to_hex())
    }
}

// ── Streaming 10-thread campaign runner (zero retained images) ───────────

#[derive(Clone, Debug)]
struct OpSpan {
    op_idx: usize,
    is_sync: bool,
    start_seq: usize,
    end_seq: usize,
}

#[derive(Clone, Debug)]
struct SampleRecord {
    group_index: usize,
    pending_writes: usize,
    sampled: usize,
    seed: u64,
}

#[derive(Clone, Debug, Default)]
struct KindStats {
    journal_data_writes: usize,
    commit_marker_writes: usize,
    home_sector_writes: usize,
    only_missing_journal_data_cuts: usize,
    only_missing_commit_marker_cuts: usize,
    only_missing_home_sector_cuts: usize,
}

#[derive(Clone, Debug)]
struct WorkloadPlan {
    numbered_events: usize,
    planned_prefix_cuts: usize,
    planned_subset_cuts: usize,
    planned_torn_cuts: usize,
    planned_isolated_kind_cuts: usize,
    total_planned_cuts: usize,
    estimated_bytes_per_check: usize,
}

#[derive(Clone, Debug)]
struct WorkloadReport {
    name: &'static str,
    event_count: usize,
    numbered_cuts_executed: usize,
    total_cuts_generated: usize,
    distinct_pre_recovery: usize,
    distinct_recovered: usize,
    replay_cuts_generated: usize,
    replay_distinct_inspected: usize,
    kinds: KindStats,
    samples: Vec<SampleRecord>,
}

/// Compact description of ONE flush group (stores indices into `events`, never full images).
struct FlushGroup {
    base_overlay: BlockOverlay,
    write_event_indices: Vec<usize>,
}

/// Compact description of ONE synced window for isolated-kind drop cuts.
struct SyncWindow {
    base_overlay: BlockOverlay,
    start_event_idx: usize,
    end_event_idx: usize,
}

/// Lightweight cut recipe (~48 bytes, ZERO image bytes retained!).
enum CutRecipe {
    Prefix {
        group_idx: usize,
        count: usize,
    },
    SubsetMask {
        group_idx: usize,
        mask: u64,
    },
    SampledSubset {
        group_idx: usize,
        indices: Vec<usize>,
    },
    Torn {
        group_idx: usize,
        write_pos: usize,
        sectors_kept: usize,
        others_present: bool,
    },
    FlushAfter {
        group_idx: usize,
    },
    IsolatedDrop {
        window_idx: usize,
        drop_kind: WriteKind,
    },
}

struct CutJob {
    tag: String,
    synced_op_idx: usize,
    issued_op_idx: usize,
    recipe: CutRecipe,
}

impl CutJob {
    fn materialize(
        &self,
        events: &[DiskEvent],
        groups: &[FlushGroup],
        windows: &[SyncWindow],
    ) -> BlockOverlay {
        match &self.recipe {
            CutRecipe::Prefix { group_idx, count } => {
                let g = &groups[*group_idx];
                let mut img = g.base_overlay.clone();
                for &ev_idx in &g.write_event_indices[..*count] {
                    apply_event_write(&mut img, &events[ev_idx]);
                }
                img
            }
            CutRecipe::SubsetMask { group_idx, mask } => {
                let g = &groups[*group_idx];
                let mut img = g.base_overlay.clone();
                for (i, &ev_idx) in g.write_event_indices.iter().enumerate() {
                    if ((mask >> i) & 1) != 0 {
                        apply_event_write(&mut img, &events[ev_idx]);
                    }
                }
                img
            }
            CutRecipe::SampledSubset { group_idx, indices } => {
                let g = &groups[*group_idx];
                let mut img = g.base_overlay.clone();
                for &i in indices {
                    apply_event_write(&mut img, &events[g.write_event_indices[i]]);
                }
                img
            }
            CutRecipe::Torn {
                group_idx,
                write_pos,
                sectors_kept,
                others_present,
            } => {
                let g = &groups[*group_idx];
                let mut img = g.base_overlay.clone();
                if *others_present {
                    for (j, &ev_idx) in g.write_event_indices.iter().enumerate() {
                        if j != *write_pos {
                            apply_event_write(&mut img, &events[ev_idx]);
                        }
                    }
                }
                apply_torn_event_write(
                    &mut img,
                    &events[g.write_event_indices[*write_pos]],
                    *sectors_kept,
                );
                img
            }
            CutRecipe::FlushAfter { group_idx } => {
                let g = &groups[*group_idx];
                let mut img = g.base_overlay.clone();
                for &ev_idx in &g.write_event_indices {
                    apply_event_write(&mut img, &events[ev_idx]);
                }
                img
            }
            CutRecipe::IsolatedDrop {
                window_idx,
                drop_kind,
            } => {
                let w = &windows[*window_idx];
                let mut img = w.base_overlay.clone();
                for ev in &events[w.start_event_idx..w.end_event_idx] {
                    if let DiskEvent::Write { kind, .. } = ev
                        && kind != drop_kind
                    {
                        apply_event_write(&mut img, ev);
                    }
                }
                img
            }
        }
    }
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn apply_event_write(overlay: &mut BlockOverlay, ev: &DiskEvent) {
    if let DiskEvent::Write { at, payload, .. } = ev {
        match payload {
            WritePayload::Aligned(cb) => overlay
                .write_aligned_block(*at / BLOCK_SIZE, cb.clone())
                .expect("apply aligned write"),
            WritePayload::Raw(bytes) => overlay.write_slice(*at, bytes).expect("apply raw write"),
        }
    }
}

fn apply_torn_event_write(overlay: &mut BlockOverlay, ev: &DiskEvent, sectors_kept: usize) {
    if let DiskEvent::Write { at, payload, .. } = ev {
        let bytes = payload.as_slice();
        let keep = (sectors_kept * SECTOR_SIZE).min(bytes.len());
        overlay
            .write_slice(*at, &bytes[..keep])
            .expect("apply torn write");
    }
}

fn replay_trace_digest(events: &[DiskEvent]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FOS-REPLAY-TRACE-V1\0");
    h.update(&(events.len() as u64).to_le_bytes());
    for ev in events {
        match ev {
            DiskEvent::Write { at, payload, .. } => {
                let bytes = payload.as_slice();
                h.update(b"W");
                h.update(&(*at as u64).to_le_bytes());
                h.update(&(bytes.len() as u64).to_le_bytes());
                h.update(bytes);
            }
            DiskEvent::Sync { .. } => {
                h.update(b"S");
            }
        }
    }
    *h.finalize().as_bytes()
}

fn record_workload(
    base_formatted: Arc<Vec<u8>>,
    journal_blocks: Arc<BTreeSet<u64>>,
    workload: &JournalWorkload,
    dishonest_drop_flushes: bool,
) -> (
    BlockOverlay,
    Vec<DiskEvent>,
    Vec<OpSpan>,
    CrashContractModel,
) {
    let disk = RecordingDisk::new(base_formatted, journal_blocks);
    let mut vol = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open fresh image");
    let base = disk.clear_events_and_snapshot_base();
    if dishonest_drop_flushes {
        disk.set_dishonest_drop_flushes(true);
    }

    let mut model = CrashContractModel::new();
    let mut spans = Vec::with_capacity(workload.ops.len());

    for op in &workload.ops {
        let start_seq = disk.event_len();
        let is_sync = matches!(op, WorkloadOp::Sync);
        let cx = vol.request_cx();
        match op {
            WorkloadOp::Mkdir { path } => {
                let p = vol
                    .prepare(
                        &cx,
                        &[Change::Mkdir {
                            path,
                            parents: false,
                        }],
                    )
                    .expect("prepare mkdir");
                vol.publish(p).expect("publish mkdir");
            }
            WorkloadOp::Write { path, data } => {
                let p = vol
                    .prepare(&cx, &[Change::Write { path, data }])
                    .expect("prepare write");
                vol.publish(p).expect("publish write");
            }
            WorkloadOp::Append { path, data } => {
                let p = vol
                    .prepare(&cx, &[Change::Append { path, data }])
                    .expect("prepare append");
                vol.publish(p).expect("publish append");
            }
            WorkloadOp::Truncate { path, len } => {
                let p = vol
                    .prepare_truncate(&cx, path, *len)
                    .expect("prepare truncate");
                vol.publish(p).expect("publish truncate");
            }
            WorkloadOp::Rename { from, to } => {
                let p = vol
                    .prepare(&cx, &[Change::Rename { from, to }])
                    .expect("prepare rename");
                vol.publish(p).expect("publish rename");
            }
            WorkloadOp::Unlink { path } => {
                let p = vol
                    .prepare(&cx, &[Change::Unlink { path }])
                    .expect("prepare unlink");
                vol.publish(p).expect("publish unlink");
            }
            WorkloadOp::Rmdir { path } => {
                let p = vol
                    .prepare(&cx, &[Change::Rmdir { path }])
                    .expect("prepare rmdir");
                vol.publish(p).expect("publish rmdir");
            }
            WorkloadOp::Sync => {
                vol.sync().expect("sync");
            }
        }
        let end_seq = disk.event_len();
        let op_idx = model.apply(op);
        spans.push(OpSpan {
            op_idx,
            is_sync,
            start_seq,
            end_seq,
        });
    }
    drop(vol);
    let events = disk.events();
    (base, events, spans, model)
}

fn plan_workload_budget(events: &[DiskEvent], spans: &[OpSpan]) -> WorkloadPlan {
    let mut planned_subset_cuts = 0usize;
    let mut planned_torn_cuts = 0usize;
    let mut pending = 0usize;
    let mut touched_blocks: BTreeSet<usize> = BTreeSet::new();

    for ev in events {
        match ev {
            DiskEvent::Write { at, payload, .. } => {
                pending += 1;
                let start_blk = at / BLOCK_SIZE;
                let end_blk = (at + payload.len()).div_ceil(BLOCK_SIZE);
                for b in start_blk..end_blk {
                    touched_blocks.insert(b);
                }
            }
            DiskEvent::Sync { .. } => {
                if pending <= EXHAUSTIVE_WRITE_LIMIT {
                    planned_subset_cuts += 1usize << pending;
                } else {
                    planned_subset_cuts += LARGE_GROUP_SAMPLE_SIZE;
                }
                planned_torn_cuts += pending * INNER_SECTOR_BOUNDARIES * 2;
                pending = 0;
            }
        }
    }
    if pending > 0 {
        if pending <= EXHAUSTIVE_WRITE_LIMIT {
            planned_subset_cuts += 1usize << pending;
        } else {
            planned_subset_cuts += LARGE_GROUP_SAMPLE_SIZE;
        }
        planned_torn_cuts += pending * INNER_SECTOR_BOUNDARIES * 2;
    }

    let mut planned_isolated_kind_cuts = 0usize;
    let mut prev_end = 0usize;
    for sp in spans {
        if !sp.is_sync {
            continue;
        }
        let win = &events[prev_end..sp.end_seq];
        let has_jd = win.iter().any(|e| {
            matches!(
                e,
                DiskEvent::Write {
                    kind: WriteKind::JournalData,
                    ..
                }
            )
        });
        let has_cm = win.iter().any(|e| {
            matches!(
                e,
                DiskEvent::Write {
                    kind: WriteKind::CommitMarker,
                    ..
                }
            )
        });
        let has_hs = win.iter().any(|e| {
            matches!(
                e,
                DiskEvent::Write {
                    kind: WriteKind::HomeSector,
                    ..
                }
            )
        });
        if has_jd && has_cm && has_hs {
            planned_isolated_kind_cuts += 3;
        }
        prev_end = sp.end_seq;
    }

    let planned_prefix_cuts = events.len();
    let total_planned_cuts =
        planned_prefix_cuts + planned_subset_cuts + planned_torn_cuts + planned_isolated_kind_cuts;
    let estimated_bytes_per_check = touched_blocks.len().max(1) * BLOCK_SIZE * 2;

    WorkloadPlan {
        numbered_events: events.len(),
        planned_prefix_cuts,
        planned_subset_cuts,
        planned_torn_cuts,
        planned_isolated_kind_cuts,
        total_planned_cuts,
        estimated_bytes_per_check,
    }
}

fn synced_frontier_at(spans: &[OpSpan], seq_inclusive: usize) -> usize {
    spans
        .iter()
        .filter(|s| s.is_sync && s.end_seq <= seq_inclusive)
        .map(|s| s.op_idx)
        .max()
        .unwrap_or(0)
}

fn issued_frontier_at(spans: &[OpSpan], seq_inclusive: usize, synced_floor: usize) -> usize {
    spans
        .iter()
        .filter(|s| s.start_seq < seq_inclusive)
        .map(|s| s.op_idx)
        .max()
        .unwrap_or(0)
        .max(synced_floor)
}

struct CampaignCfg<'a> {
    base_formatted: Arc<Vec<u8>>,
    journal_blocks: Arc<BTreeSet<u64>>,
    e2fsck: &'a str,
    debugfs: &'a str,
    omit_numbered_cut: Option<usize>,
    replay_filter: Option<&'a str>,
    workers: usize,
}

type ReplayPathKey = ([u8; 32], [u8; 32]);

/// Shared digest-only cache across worker threads: NEVER stores images or block overlays.
#[derive(Default)]
struct SharedDigestCache {
    seen_pre: HashMap<[u8; 32], [u8; 32]>,
    seen_recovered: HashMap<[u8; 32], ObservedTree>,
    seen_replay_paths: HashMap<ReplayPathKey, Vec<[u8; 32]>>,
    double_trees_by_pre: HashMap<[u8; 32], Vec<[u8; 32]>>,
    seen_double: HashMap<[u8; 32], [u8; 32]>,
    replay_cuts_generated: usize,
}

struct WorkerCtx<'a> {
    workload_name: &'static str,
    journal_blocks: Arc<BTreeSet<u64>>,
    e2fsck: &'a str,
    debugfs: &'a str,
    model: &'a CrashContractModel,
    cache: &'a Mutex<SharedDigestCache>,
}

impl WorkerCtx<'_> {
    fn inspect_recovered_cached(
        &self,
        tag: &str,
        rec_digest: [u8; 32],
        rec_overlay: &BlockOverlay,
    ) -> Result<ObservedTree, String> {
        if let Some(tree) = self
            .cache
            .lock()
            .expect("cache")
            .seen_recovered
            .get(&rec_digest)
            .cloned()
        {
            return Ok(tree);
        }
        // Run external `e2fsck -fn` + `debugfs` OUTSIDE the lock so all 10 threads run in parallel.
        let tree = inspect_with_e2fsck_and_debugfs(self.e2fsck, self.debugfs, rec_overlay)
            .map_err(|e| format!("FOS_STO10_REPLAY={}:{tag}: {e}", self.workload_name))?;
        self.cache
            .lock()
            .expect("cache")
            .seen_recovered
            .entry(rec_digest)
            .or_insert_with(|| tree.clone());
        Ok(tree)
    }

    fn evaluate_double_crash_cut(
        &self,
        c2_overlay: BlockOverlay,
        tag: &str,
        synced_op_idx: usize,
        issued_op_idx: usize,
    ) -> Result<[u8; 32], String> {
        let pre_dig = c2_overlay.canonical_digest();
        let cached = {
            let mut c = self.cache.lock().expect("cache");
            c.replay_cuts_generated += 1;
            c.seen_double
                .get(&pre_dig)
                .copied()
                .and_then(|rd| c.seen_recovered.get(&rd).cloned().map(|t| (rd, t)))
        };
        let (rec_dig, dbg_tree) = if let Some((rd, tree)) = cached {
            drop(c2_overlay);
            (rd, tree)
        } else {
            let d3 = RecordingDisk::from_overlay(c2_overlay, Arc::clone(&self.journal_blocks));
            let vol = FfsCoreVolume::open(Box::new(d3.clone()), 3).map_err(|e| {
                format!(
                    "FOS_STO10_REPLAY={}:{tag}: double-crash FfsCoreVolume::open(gen=3) failed: {e}",
                    self.workload_name
                )
            })?;
            let ffs_tree = read_via_ffs_core(&vol)
                .map_err(|e| format!("FOS_STO10_REPLAY={}:{tag}: {e}", self.workload_name))?;
            drop(vol);
            let rec_overlay = d3.durable_overlay();
            let rec_dig = rec_overlay.canonical_digest();
            let tree = self.inspect_recovered_cached(tag, rec_dig, &rec_overlay)?;
            drop(rec_overlay);
            if tree != ffs_tree {
                return Err(format!(
                    "FOS_STO10_REPLAY={}:{tag}: double-crash debugfs disagrees with ffs-core",
                    self.workload_name
                ));
            }
            self.cache
                .lock()
                .expect("cache")
                .seen_double
                .insert(pre_dig, rec_dig);
            (rec_dig, tree)
        };
        self.model
            .verify_cut(synced_op_idx, issued_op_idx, &dbg_tree)
            .map_err(|e| {
                format!(
                    "FOS_STO10_REPLAY={}:{tag} (synced={synced_op_idx}, issued={issued_op_idx}): {e}",
                    self.workload_name
                )
            })?;
        Ok(rec_dig)
    }

    fn verify_cached_double_trees(
        &self,
        tag: &str,
        synced_op_idx: usize,
        issued_op_idx: usize,
        rec_digs: &[[u8; 32]],
    ) -> Result<(), String> {
        if rec_digs.is_empty() {
            return Ok(());
        }
        let trees: Vec<ObservedTree> = {
            let c = self.cache.lock().expect("cache");
            rec_digs
                .iter()
                .filter_map(|rd| c.seen_recovered.get(rd).cloned())
                .collect()
        };
        for tree in &trees {
            self.model
                .verify_cut(synced_op_idx, issued_op_idx, tree)
                .map_err(|e| {
                    format!(
                        "FOS_STO10_REPLAY={}:{tag}+cached-double (synced={synced_op_idx}, issued={issued_op_idx}): {e}",
                        self.workload_name
                    )
                })?;
        }
        Ok(())
    }

    fn evaluate_job(
        &self,
        job: &CutJob,
        events: &[DiskEvent],
        groups: &[FlushGroup],
        windows: &[SyncWindow],
    ) -> Result<(), String> {
        let pre_overlay = job.materialize(events, groups, windows);
        let pre_dig = pre_overlay.canonical_digest();

        let (cached_tree, cached_doubles) = {
            let c = self.cache.lock().expect("cache");
            let tree = c
                .seen_pre
                .get(&pre_dig)
                .and_then(|rd| c.seen_recovered.get(rd).cloned());
            let doubles = c.double_trees_by_pre.get(&pre_dig).cloned();
            (tree, doubles)
        };

        let dbg_tree = if let Some(tree) = cached_tree {
            drop(pre_overlay);
            if let Some(doubles) = cached_doubles {
                self.verify_cached_double_trees(
                    &job.tag,
                    job.synced_op_idx,
                    job.issued_op_idx,
                    &doubles,
                )?;
            }
            tree
        } else {
            let rd =
                RecordingDisk::from_overlay(pre_overlay.clone(), Arc::clone(&self.journal_blocks));
            let vol = FfsCoreVolume::open(Box::new(rd.clone()), 2).map_err(|e| {
                format!(
                    "FOS_STO10_REPLAY={}:{}: FfsCoreVolume::open failed: {e}",
                    self.workload_name, job.tag
                )
            })?;
            let ffs_tree = read_via_ffs_core(&vol)
                .map_err(|e| format!("FOS_STO10_REPLAY={}:{}: {e}", self.workload_name, job.tag))?;
            drop(vol);

            let replay_events = rd.events();
            let has_replay_writes = replay_events
                .iter()
                .any(|e| matches!(e, DiskEvent::Write { .. }));
            let (rec_overlay, rec_dig) = if has_replay_writes {
                let rec = rd.durable_overlay();
                let dig = rec.canonical_digest();
                (rec, dig)
            } else {
                (pre_overlay.clone(), pre_dig)
            };
            let home_dig = rec_overlay.home_digest(&self.journal_blocks);
            let tree = self.inspect_recovered_cached(&job.tag, rec_dig, &rec_overlay)?;
            drop(rec_overlay);

            if tree != ffs_tree {
                return Err(format!(
                    "FOS_STO10_REPLAY={}:{}: independent debugfs tree disagrees with ffs-core readback",
                    self.workload_name, job.tag
                ));
            }

            let replay_key = (home_dig, replay_trace_digest(&replay_events));
            let cached_replay_doubles = if has_replay_writes {
                let mut c = self.cache.lock().expect("cache");
                c.seen_pre.insert(pre_dig, rec_dig);
                if let Some(existing) = c.seen_replay_paths.get(&replay_key).cloned() {
                    c.double_trees_by_pre.insert(pre_dig, existing.clone());
                    Some(existing)
                } else {
                    None
                }
            } else {
                let mut c = self.cache.lock().expect("cache");
                c.seen_pre.insert(pre_dig, rec_dig);
                None
            };

            if let Some(existing_doubles) = cached_replay_doubles {
                self.verify_cached_double_trees(
                    &job.tag,
                    job.synced_op_idx,
                    job.issued_op_idx,
                    &existing_doubles,
                )?;
            } else if has_replay_writes {
                let mut double_rec_set: BTreeSet<[u8; 32]> = BTreeSet::new();
                let mut replay_durable = pre_overlay.clone();
                let mut replay_pending: Vec<&DiskEvent> = Vec::new();
                for (ridx, rev) in replay_events.iter().enumerate() {
                    let rseq = ridx + 1;
                    match rev {
                        DiskEvent::Write { .. } => {
                            replay_pending.push(rev);
                            let mut c2 = replay_durable.clone();
                            for w in &replay_pending {
                                apply_event_write(&mut c2, w);
                            }
                            let d_rec = self.evaluate_double_crash_cut(
                                c2,
                                &format!("{}+replay-w{rseq}", job.tag),
                                job.synced_op_idx,
                                job.issued_op_idx,
                            )?;
                            double_rec_set.insert(d_rec);

                            let mut base_before_r = replay_durable.clone();
                            for w in &replay_pending[..replay_pending.len() - 1] {
                                apply_event_write(&mut base_before_r, w);
                            }
                            for sectors in 1..=INNER_SECTOR_BOUNDARIES {
                                let mut torn = base_before_r.clone();
                                apply_torn_event_write(&mut torn, rev, sectors);
                                let t_rec = self.evaluate_double_crash_cut(
                                    torn,
                                    &format!("{}+replay-w{rseq}-s{sectors}", job.tag),
                                    job.synced_op_idx,
                                    job.issued_op_idx,
                                )?;
                                double_rec_set.insert(t_rec);
                            }
                        }
                        DiskEvent::Sync { .. } => {
                            for w in replay_pending.drain(..) {
                                apply_event_write(&mut replay_durable, w);
                            }
                        }
                    }
                }
                let double_vec: Vec<[u8; 32]> = double_rec_set.into_iter().collect();
                let mut c = self.cache.lock().expect("cache");
                c.seen_replay_paths.insert(replay_key, double_vec.clone());
                c.double_trees_by_pre.insert(pre_dig, double_vec);
            }
            drop(pre_overlay);
            tree
        };

        self.model
            .verify_cut(job.synced_op_idx, job.issued_op_idx, &dbg_tree)
            .map_err(|e| {
                format!(
                    "FOS_STO10_REPLAY={}:{} (synced={}, issued={}): {e}",
                    self.workload_name, job.tag, job.synced_op_idx, job.issued_op_idx
                )
            })?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct GroupJobSpec {
    group_idx: usize,
    synced_op_idx: usize,
    issued_op_idx: usize,
}

struct GroupEmitOut<'a> {
    jobs: &'a mut Vec<CutJob>,
    kinds: &'a mut KindStats,
    samples: &'a mut Vec<SampleRecord>,
}

fn emit_group_subset_and_torn_jobs(
    spec: GroupJobSpec,
    events: &[DiskEvent],
    write_indices: &[usize],
    out: &mut GroupEmitOut<'_>,
) {
    let gidx = spec.group_idx;
    let m = write_indices.len();
    if m <= EXHAUSTIVE_WRITE_LIMIT {
        for mask in 0..(1u64 << m) {
            let mut present_kinds = [false; 3];
            let mut missing_kinds = [false; 3];
            for (i, &ev_idx) in write_indices.iter().enumerate() {
                let ki = match events[ev_idx] {
                    DiskEvent::Write {
                        kind: WriteKind::JournalData,
                        ..
                    } => 0,
                    DiskEvent::Write {
                        kind: WriteKind::CommitMarker,
                        ..
                    } => 1,
                    DiskEvent::Write {
                        kind: WriteKind::HomeSector,
                        ..
                    } => 2,
                    DiskEvent::Sync { .. } => continue,
                };
                if ((mask >> i) & 1) != 0 {
                    present_kinds[ki] = true;
                } else {
                    missing_kinds[ki] = true;
                }
            }
            if missing_kinds[0] && !present_kinds[0] && present_kinds[1] && present_kinds[2] {
                out.kinds.only_missing_journal_data_cuts += 1;
            }
            if missing_kinds[1] && !present_kinds[1] && present_kinds[0] && present_kinds[2] {
                out.kinds.only_missing_commit_marker_cuts += 1;
            }
            if missing_kinds[2] && !present_kinds[2] && present_kinds[0] && present_kinds[1] {
                out.kinds.only_missing_home_sector_cuts += 1;
            }
            out.jobs.push(CutJob {
                tag: format!("grp{gidx}-sub{mask}"),
                synced_op_idx: spec.synced_op_idx,
                issued_op_idx: spec.issued_op_idx,
                recipe: CutRecipe::SubsetMask {
                    group_idx: gidx,
                    mask,
                },
            });
        }
    } else {
        let mut chosen: BTreeSet<Vec<usize>> = BTreeSet::new();
        chosen.insert(Vec::new());
        chosen.insert((0..m).collect());
        let mut rng = LARGE_GROUP_SAMPLE_SEED ^ ((gidx as u64).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut attempts = 0usize;
        while chosen.len() < LARGE_GROUP_SAMPLE_SIZE && attempts < LARGE_GROUP_SAMPLE_SIZE * 16 {
            attempts += 1;
            let mut picked = Vec::new();
            let mut word = 0u64;
            for i in 0..m {
                if (i & 63) == 0 {
                    word = splitmix64_next(&mut rng);
                }
                if ((word >> (i & 63)) & 1) != 0 {
                    picked.push(i);
                }
            }
            chosen.insert(picked);
        }
        out.samples.push(SampleRecord {
            group_index: gidx,
            pending_writes: m,
            sampled: chosen.len(),
            seed: LARGE_GROUP_SAMPLE_SEED,
        });
        for (sidx, indices) in chosen.into_iter().enumerate() {
            out.jobs.push(CutJob {
                tag: format!("grp{gidx}-sample{sidx}"),
                synced_op_idx: spec.synced_op_idx,
                issued_op_idx: spec.issued_op_idx,
                recipe: CutRecipe::SampledSubset {
                    group_idx: gidx,
                    indices,
                },
            });
        }
    }

    for (i, &ev_idx) in write_indices.iter().enumerate() {
        let wseq = events[ev_idx].seq();
        for others_present in [false, true] {
            let mode = if others_present { "all" } else { "none" };
            for sectors in 1..=INNER_SECTOR_BOUNDARIES {
                out.jobs.push(CutJob {
                    tag: format!("grp{gidx}-tear-w{wseq}-s{sectors}-{mode}"),
                    synced_op_idx: spec.synced_op_idx,
                    issued_op_idx: spec.issued_op_idx,
                    recipe: CutRecipe::Torn {
                        group_idx: gidx,
                        write_pos: i,
                        sectors_kept: sectors,
                        others_present,
                    },
                });
            }
        }
    }
}

fn run_workload_campaign(
    cfg: &CampaignCfg<'_>,
    workload: &JournalWorkload,
) -> Result<WorkloadReport, String> {
    let (base, events, spans, model) = record_workload(
        Arc::clone(&cfg.base_formatted),
        Arc::clone(&cfg.journal_blocks),
        workload,
        false,
    );

    // Mail 59129 #2: count cuts and estimate bytes BEFORE building the first cut image!
    let plan = plan_workload_budget(&events, &spans);
    eprintln!(
        "sto10_journal plan workload={} events={} planned_cuts={} (prefix={}, subsets={}, torn={}, isolated={}) est_bytes_per_check={} workers={} base_bytes={}",
        workload.name,
        plan.numbered_events,
        plan.total_planned_cuts,
        plan.planned_prefix_cuts,
        plan.planned_subset_cuts,
        plan.planned_torn_cuts,
        plan.planned_isolated_kind_cuts,
        plan.estimated_bytes_per_check,
        cfg.workers,
        base.len()
    );
    if plan.total_planned_cuts > MAX_PLANNED_CUTS_PER_WORKLOAD {
        return Err(format!(
            "refused workload `{}` before building images: planned {} cuts > safety limit {MAX_PLANNED_CUTS_PER_WORKLOAD}",
            workload.name, plan.total_planned_cuts
        ));
    }
    if let Some(omit_seq) = cfg.omit_numbered_cut
        && (omit_seq == 0 || omit_seq > events.len())
    {
        return Err(format!(
            "OmittedCutPoint({omit_seq}): invalid omit_numbered_cut for workload `{}` ({} events)",
            workload.name,
            events.len()
        ));
    }

    let mut kinds = KindStats::default();
    for ev in &events {
        if let DiskEvent::Write { kind, .. } = ev {
            match kind {
                WriteKind::JournalData => kinds.journal_data_writes += 1,
                WriteKind::CommitMarker => kinds.commit_marker_writes += 1,
                WriteKind::HomeSector => kinds.home_sector_writes += 1,
            }
        }
    }

    // Build compact flush-group bases and lightweight `CutJob` recipes (ZERO cut images stored!).
    let mut groups: Vec<FlushGroup> = Vec::new();
    let mut jobs: Vec<CutJob> = Vec::with_capacity(plan.total_planned_cuts);
    let mut covered_numbered_seqs: BTreeSet<usize> = BTreeSet::new();
    let mut samples = Vec::new();

    let mut durable_through_last_sync = base.clone();
    let mut cur_write_indices: Vec<usize> = Vec::new();
    let mut group_start_seq = 1usize;

    for (idx, ev) in events.iter().enumerate() {
        let seq = idx + 1;
        assert_eq!(ev.seq(), seq);
        if cfg.omit_numbered_cut == Some(seq) {
            if let DiskEvent::Sync { .. } = ev {
                let mut next_durable = durable_through_last_sync.clone();
                for &widx in &cur_write_indices {
                    apply_event_write(&mut next_durable, &events[widx]);
                }
                groups.push(FlushGroup {
                    base_overlay: durable_through_last_sync,
                    write_event_indices: std::mem::take(&mut cur_write_indices),
                });
                durable_through_last_sync = next_durable;
                group_start_seq = seq + 1;
            } else {
                cur_write_indices.push(idx);
            }
            continue;
        }
        covered_numbered_seqs.insert(seq);

        match ev {
            DiskEvent::Write { .. } => {
                cur_write_indices.push(idx);
                let gidx = groups.len();
                let synced_before = synced_frontier_at(&spans, group_start_seq - 1);
                let issued = issued_frontier_at(&spans, seq, synced_before);
                jobs.push(CutJob {
                    tag: format!("cut-w{seq}"),
                    synced_op_idx: synced_before,
                    issued_op_idx: issued,
                    recipe: CutRecipe::Prefix {
                        group_idx: gidx,
                        count: cur_write_indices.len(),
                    },
                });
            }
            DiskEvent::Sync { .. } => {
                let gidx = groups.len();
                let synced_before = synced_frontier_at(&spans, group_start_seq - 1);
                let issued_in_group = issued_frontier_at(&spans, seq, synced_before);

                let mut emit_out = GroupEmitOut {
                    jobs: &mut jobs,
                    kinds: &mut kinds,
                    samples: &mut samples,
                };
                emit_group_subset_and_torn_jobs(
                    GroupJobSpec {
                        group_idx: gidx,
                        synced_op_idx: synced_before,
                        issued_op_idx: issued_in_group,
                    },
                    &events,
                    &cur_write_indices,
                    &mut emit_out,
                );

                let synced_at_flush = synced_frontier_at(&spans, seq);
                let issued_at_flush = issued_frontier_at(&spans, seq, synced_at_flush);
                jobs.push(CutJob {
                    tag: format!("cut-f{seq}"),
                    synced_op_idx: synced_at_flush,
                    issued_op_idx: issued_at_flush,
                    recipe: CutRecipe::FlushAfter { group_idx: gidx },
                });

                let mut next_durable = durable_through_last_sync.clone();
                for &widx in &cur_write_indices {
                    apply_event_write(&mut next_durable, &events[widx]);
                }
                groups.push(FlushGroup {
                    base_overlay: durable_through_last_sync,
                    write_event_indices: std::mem::take(&mut cur_write_indices),
                });
                durable_through_last_sync = next_durable;
                group_start_seq = seq + 1;
            }
        }
    }
    if !cur_write_indices.is_empty() {
        let gidx = groups.len();
        let synced_before = synced_frontier_at(&spans, group_start_seq - 1);
        let issued_in_group = issued_frontier_at(&spans, events.len(), synced_before);
        let mut emit_out = GroupEmitOut {
            jobs: &mut jobs,
            kinds: &mut kinds,
            samples: &mut samples,
        };
        emit_group_subset_and_torn_jobs(
            GroupJobSpec {
                group_idx: gidx,
                synced_op_idx: synced_before,
                issued_op_idx: issued_in_group,
            },
            &events,
            &cur_write_indices,
            &mut emit_out,
        );
        groups.push(FlushGroup {
            base_overlay: durable_through_last_sync,
            write_event_indices: cur_write_indices,
        });
    }

    // Build compact synced-window bases for isolated-kind-missing cuts.
    let mut windows: Vec<SyncWindow> = Vec::new();
    let mut prev_sync_op_end = 0usize;
    let mut prev_sync_op_idx = 0usize;
    let mut window_base = base;
    for sp in &spans {
        if !sp.is_sync {
            continue;
        }
        let win_end = sp.end_seq;
        if win_end > prev_sync_op_end {
            let win_events = &events[prev_sync_op_end..win_end];
            let has_jd = win_events.iter().any(|e| {
                matches!(
                    e,
                    DiskEvent::Write {
                        kind: WriteKind::JournalData,
                        ..
                    }
                )
            });
            let has_cm = win_events.iter().any(|e| {
                matches!(
                    e,
                    DiskEvent::Write {
                        kind: WriteKind::CommitMarker,
                        ..
                    }
                )
            });
            let has_hs = win_events.iter().any(|e| {
                matches!(
                    e,
                    DiskEvent::Write {
                        kind: WriteKind::HomeSector,
                        ..
                    }
                )
            });
            let mut next_win_base = window_base.clone();
            for ev in win_events {
                apply_event_write(&mut next_win_base, ev);
            }
            if has_jd && has_cm && has_hs {
                let widx = windows.len();
                windows.push(SyncWindow {
                    base_overlay: window_base,
                    start_event_idx: prev_sync_op_end,
                    end_event_idx: win_end,
                });
                for drop_kind in [
                    WriteKind::JournalData,
                    WriteKind::CommitMarker,
                    WriteKind::HomeSector,
                ] {
                    let label = match drop_kind {
                        WriteKind::JournalData => {
                            kinds.only_missing_journal_data_cuts += 1;
                            "drop-jdata"
                        }
                        WriteKind::CommitMarker => {
                            kinds.only_missing_commit_marker_cuts += 1;
                            "drop-commit"
                        }
                        WriteKind::HomeSector => {
                            kinds.only_missing_home_sector_cuts += 1;
                            "drop-home"
                        }
                    };
                    jobs.push(CutJob {
                        tag: format!("op{}-{label}", sp.op_idx),
                        synced_op_idx: prev_sync_op_idx,
                        issued_op_idx: sp.op_idx,
                        recipe: CutRecipe::IsolatedDrop {
                            window_idx: widx,
                            drop_kind,
                        },
                    });
                }
            }
            window_base = next_win_base;
        }
        prev_sync_op_end = win_end;
        prev_sync_op_idx = sp.op_idx;
    }

    // Coverage check (`fos-iyxc`): fail closed if ANY numbered write or flush cut was omitted!
    for seq in 1..=events.len() {
        if !covered_numbered_seqs.contains(&seq) {
            return Err(format!(
                "OmittedCutPoint({seq}): workload `{}` omitted numbered cut {seq} of {}",
                workload.name,
                events.len()
            ));
        }
    }

    if let Some(filter) = cfg.replay_filter {
        let base_filter = filter.split("+replay-").next().unwrap_or(filter);
        jobs.retain(|j| format!("{}:{}", workload.name, j.tag) == base_filter);
    }
    let total_cuts_generated = jobs.len();

    // Stream all cut jobs across `cfg.workers` threads using a dynamic work queue so slow
    // replay-expanding cuts never leave other workers idle.
    let cache = Mutex::new(SharedDigestCache::default());
    let ctx = WorkerCtx {
        workload_name: workload.name,
        journal_blocks: Arc::clone(&cfg.journal_blocks),
        e2fsck: cfg.e2fsck,
        debugfs: cfg.debugfs,
        model: &model,
        cache: &cache,
    };

    let worker_count = cfg.workers.max(1);
    let next_job = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let jobs_ref = &jobs;
            let events_ref = &events;
            let groups_ref = &groups;
            let windows_ref = &windows;
            let ctx_ref = &ctx;
            let next_ref = &next_job;
            handles.push(scope.spawn(move || -> Result<(), String> {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= jobs_ref.len() {
                        break;
                    }
                    ctx_ref.evaluate_job(&jobs_ref[idx], events_ref, groups_ref, windows_ref)?;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().expect("campaign worker panicked")?;
        }
        Ok::<(), String>(())
    })?;

    let final_cache = cache.into_inner().expect("cache");
    Ok(WorkloadReport {
        name: workload.name,
        event_count: events.len(),
        numbered_cuts_executed: covered_numbered_seqs.len(),
        total_cuts_generated,
        distinct_pre_recovery: final_cache.seen_pre.len(),
        distinct_recovered: final_cache.seen_recovered.len(),
        replay_cuts_generated: final_cache.replay_cuts_generated,
        replay_distinct_inspected: final_cache.seen_double.len(),
        kinds,
        samples,
    })
}

// ── `registries/thresholds.toml` `[sto10_crash_corpus]` reader ───────────

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredCorpusRow {
    workload_count: usize,
    corpus_digest: String,
    min_numbered_cuts: usize,
    max_exhaustive_writes_per_group: usize,
    large_group_sample_size: usize,
    sample_seed: u64,
}

fn read_registered_corpus_row() -> Option<RegisteredCorpusRow> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../../registries/thresholds.toml");
    let raw = fs::read_to_string(&path).ok()?;
    let idx = raw.find("[sto10_crash_corpus]")?;
    let section = &raw[idx..];
    let end = section[1..]
        .find("\n[")
        .map_or(section.len(), |off| off + 1);
    let body = &section[..end];
    let mut workload_count = None;
    let mut corpus_digest = None;
    let mut min_numbered_cuts = None;
    let mut max_exhaustive_writes_per_group = None;
    let mut large_group_sample_size = None;
    let mut sample_seed = None;
    for line in body.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("workload_count = ") {
            workload_count = v.trim().parse().ok();
        } else if let Some(v) = t.strip_prefix("corpus_digest = ") {
            corpus_digest = Some(v.trim().trim_matches('"').to_owned());
        } else if let Some(v) = t.strip_prefix("min_numbered_cuts = ") {
            min_numbered_cuts = v.trim().parse().ok();
        } else if let Some(v) = t.strip_prefix("max_exhaustive_writes_per_group = ") {
            max_exhaustive_writes_per_group = v.trim().parse().ok();
        } else if let Some(v) = t.strip_prefix("large_group_sample_size = ") {
            large_group_sample_size = v.trim().parse().ok();
        } else if let Some(v) = t.strip_prefix("sample_seed = ") {
            let s = v.trim().trim_matches('"');
            sample_seed = if let Some(hex) = s.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                s.parse().ok()
            };
        }
    }
    Some(RegisteredCorpusRow {
        workload_count: workload_count?,
        corpus_digest: corpus_digest?,
        min_numbered_cuts: min_numbered_cuts?,
        max_exhaustive_writes_per_group: max_exhaustive_writes_per_group?,
        large_group_sample_size: large_group_sample_size?,
        sample_seed: sample_seed?,
    })
}

// ── Tests ────────────────────────────────────────────────────────────────

#[test]
fn fos_iyxc_truncate_works_and_refuses_dir_missing_and_over_limit() {
    let (base, jblocks) = base_journaled_image();
    let disk = RecordingDisk::new(base, Arc::clone(&jblocks));
    let mut vol = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open");

    let initial = pattern_bytes(6000, 11, 5);
    vol.mkdir("/dir").expect("mkdir /dir");
    vol.write_file("/dir/f", &initial).expect("write /dir/f");
    let limit = vol.max_file_bytes();

    let _ = disk.clear_events_and_snapshot_base();
    assert!(
        vol.truncate("/dir", 0).is_err(),
        "truncate on a directory must be refused"
    );
    assert!(
        vol.truncate("/dir/missing", 10).is_err(),
        "truncate on a missing file must be refused"
    );
    assert!(
        vol.truncate("/dir/f", limit + 1).is_err(),
        "truncate above volume limit must be refused"
    );
    assert!(
        vol.truncate("/dir/f", u64::MAX).is_err(),
        "truncate with u64::MAX must be refused"
    );
    assert!(
        vol.truncate("/", 0).is_err(),
        "truncate on root `/` must be refused"
    );
    assert!(
        vol.truncate("/.ffs-publication", 0).is_err(),
        "truncate on reserved publication file must be refused"
    );
    assert_eq!(
        disk.event_len(),
        0,
        "refused truncates must not write or sync any disk block"
    );

    let e2fsck = tool_e2fsck();
    let debugfs = tool_debugfs();

    vol.truncate("/dir/f", 500).expect("shrink to 500");
    assert_eq!(vol.read_file("/dir/f").unwrap(), &initial[..500]);

    vol.truncate("/dir/f", 4500).expect("extend to 4500");
    let mut expected = initial[..500].to_vec();
    expected.resize(4500, 0);
    assert_eq!(vol.read_file("/dir/f").unwrap(), expected);

    drop(vol);
    let tree = inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &disk.durable_overlay())
        .expect("e2fsck + debugfs after shrink/extend");
    assert_eq!(tree.files.get("/dir/f"), Some(&expected));

    let mut vol2 =
        FfsCoreVolume::open(Box::new(disk.clone()), 2).expect("reopen after shrink/extend");
    vol2.truncate("/dir/f", 0).expect("truncate to 0");
    assert!(vol2.read_file("/dir/f").unwrap().is_empty());
    drop(vol2);
    let tree2 = inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &disk.durable_overlay())
        .expect("e2fsck + debugfs after truncate to 0");
    assert_eq!(tree2.files.get("/dir/f"), Some(&Vec::new()));
}

/// Mail 59129 #3: verify `FfsCoreVolume::open` + replay + drop 1,000 times does not leak RSS.
#[test]
fn fos_iyxc_ffscore_open_replay_drop_1000_rss_stays_bounded() {
    let _gate = MEM_PROBE_GATE.lock().expect("mem probe gate");
    let (base, jblocks) = base_journaled_image();
    let corpus = FrozenJournalCorpus::canonical_g1();
    let (w1_base, w1_events, _, _) =
        record_workload(base, Arc::clone(&jblocks), &corpus.workloads[0], false);

    let mut probe_overlay = w1_base;
    let mut found_replay = false;
    for ev in &w1_events {
        apply_event_write(&mut probe_overlay, ev);
        if matches!(
            ev,
            DiskEvent::Write {
                kind: WriteKind::CommitMarker,
                ..
            }
        ) {
            let check_rd = RecordingDisk::from_overlay(probe_overlay.clone(), Arc::clone(&jblocks));
            let vol = FfsCoreVolume::open(Box::new(check_rd.clone()), 2).expect("probe open");
            drop(vol);
            if check_rd
                .events()
                .iter()
                .any(|e| matches!(e, DiskEvent::Write { .. }))
            {
                found_replay = true;
                break;
            }
        }
    }
    assert!(
        found_replay,
        "expected a cut image that triggers JBD2 replay"
    );

    for _ in 0..50 {
        let rd = RecordingDisk::from_overlay(probe_overlay.clone(), Arc::clone(&jblocks));
        let vol = FfsCoreVolume::open(Box::new(rd), 2).expect("warmup open");
        let _ = read_via_ffs_core(&vol).expect("warmup read");
    }
    let after_warmup = read_proc_mem();
    let started = Instant::now();

    for _ in 0..1000 {
        let rd = RecordingDisk::from_overlay(probe_overlay.clone(), Arc::clone(&jblocks));
        let vol = FfsCoreVolume::open(Box::new(rd), 2).expect("loop open");
        let _ = read_via_ffs_core(&vol).expect("loop read");
    }
    let elapsed = started.elapsed();
    let after_1000 = read_proc_mem();

    eprintln!(
        "sto10_journal leak_probe_1000: elapsed_s={:.2} warmup_rss_kb={:?} end_rss_kb={:?} hwm_kb={:?}",
        elapsed.as_secs_f64(),
        after_warmup.vm_rss_kb,
        after_1000.vm_rss_kb,
        after_1000.vm_hwm_kb
    );
    let w = after_warmup
        .vm_rss_kb
        .expect("did-not-run: process RSS unavailable for warmup measurement");
    let e = after_1000
        .vm_rss_kb
        .expect("did-not-run: process RSS unavailable after 1,000 cycles");
    let delta_kb = e.saturating_sub(w);
    assert!(
        delta_kb < 32 * 1024,
        "FfsCoreVolume leaked {delta_kb} KiB across 1,000 open/replay/drop cycles (warmup={w} KiB, end={e} KiB)"
    );
}

/// Full G1 W1–W4 streaming crash-cut campaign on 10 worker threads (<60s target, <=1 GiB HWM).
#[test]
fn fos_iyxc_journaled_crash_campaign_w1_to_w4_with_tears_and_replay_cuts() {
    let _gate = MEM_PROBE_GATE.lock().expect("mem probe gate");
    let started = Instant::now();
    let e2fsck = tool_e2fsck();
    let debugfs = tool_debugfs();
    let (base, jblocks) = base_journaled_image();
    let corpus = FrozenJournalCorpus::canonical_g1();
    let replay_filter = std::env::var("FOS_STO10_REPLAY").ok();

    let cfg = CampaignCfg {
        base_formatted: Arc::clone(&base),
        journal_blocks: Arc::clone(&jblocks),
        e2fsck: &e2fsck,
        debugfs: &debugfs,
        omit_numbered_cut: None,
        replay_filter: replay_filter.as_deref(),
        workers: WORKERS,
    };

    let mut reports = Vec::with_capacity(corpus.workloads.len());
    for w in &corpus.workloads {
        let rep = run_workload_campaign(&cfg, w)
            .unwrap_or_else(|e| panic!("journaled crash campaign failed: {e}"));
        reports.push(rep);
    }

    let mut tot_events = 0usize;
    let mut tot_cuts = 0usize;
    let mut tot_pre = 0usize;
    let mut tot_rec = 0usize;
    let mut tot_replay_cuts = 0usize;
    let mut tot_replay_dist = 0usize;
    let mut tot_jd = 0usize;
    let mut tot_cm = 0usize;
    let mut tot_hs = 0usize;
    let mut tot_drop_jd = 0usize;
    let mut tot_drop_cm = 0usize;
    let mut tot_drop_hs = 0usize;

    for r in &reports {
        assert_eq!(r.numbered_cuts_executed, r.event_count);
        tot_events += r.event_count;
        tot_cuts += r.total_cuts_generated;
        tot_pre += r.distinct_pre_recovery;
        tot_rec += r.distinct_recovered;
        tot_replay_cuts += r.replay_cuts_generated;
        tot_replay_dist += r.replay_distinct_inspected;
        tot_jd += r.kinds.journal_data_writes;
        tot_cm += r.kinds.commit_marker_writes;
        tot_hs += r.kinds.home_sector_writes;
        tot_drop_jd += r.kinds.only_missing_journal_data_cuts;
        tot_drop_cm += r.kinds.only_missing_commit_marker_cuts;
        tot_drop_hs += r.kinds.only_missing_home_sector_cuts;
        let sample_desc: Vec<String> = r
            .samples
            .iter()
            .map(|s| {
                format!(
                    "grp{}({}/2^{} seed=0x{:x})",
                    s.group_index, s.sampled, s.pending_writes, s.seed
                )
            })
            .collect();
        eprintln!(
            "sto10_journal workload={} events={} cuts={} distinct_pre={} distinct_rec={} replay_cuts={} replay_distinct={} writes(jd={},cm={},hs={}) isolated_missing(jd={},cm={},hs={}) samples=[{}]",
            r.name,
            r.event_count,
            r.total_cuts_generated,
            r.distinct_pre_recovery,
            r.distinct_recovered,
            r.replay_cuts_generated,
            r.replay_distinct_inspected,
            r.kinds.journal_data_writes,
            r.kinds.commit_marker_writes,
            r.kinds.home_sector_writes,
            r.kinds.only_missing_journal_data_cuts,
            r.kinds.only_missing_commit_marker_cuts,
            r.kinds.only_missing_home_sector_cuts,
            sample_desc.join(", ")
        );
    }

    let elapsed = started.elapsed();
    let mem = read_proc_mem();
    eprintln!(
        "sto10_journal summary: embedding=Hosted corpus_digest={} workloads={} numbered_events={} total_cuts={} distinct_pre={} distinct_rec={} replay_cuts={} replay_distinct={} writes(jd={},cm={},hs={}) isolated_missing(jd={},cm={},hs={}) elapsed_s={:.2} rss_kb={:?} hwm_kb={:?} not_covered=[extended_attributes, allocate, hard_links, linux_kernel_mount_in_qemu_lane(did_not_run)]",
        corpus.digest(),
        corpus.workloads.len(),
        tot_events,
        tot_cuts,
        tot_pre,
        tot_rec,
        tot_replay_cuts,
        tot_replay_dist,
        tot_jd,
        tot_cm,
        tot_hs,
        tot_drop_jd,
        tot_drop_cm,
        tot_drop_hs,
        elapsed.as_secs_f64(),
        mem.vm_rss_kb,
        mem.vm_hwm_kb
    );

    #[cfg(target_os = "linux")]
    let hwm_kb = mem
        .vm_hwm_kb
        .expect("Linux /proc/self/status VmHWM must be readable for peak RSS gate");
    #[cfg(target_os = "linux")]
    assert!(
        hwm_kb * 1024 <= MAX_RSS_BYTES,
        "W1-W4 peak RSS ({hwm_kb} KiB) exceeded 1 GiB ceiling"
    );
    #[cfg(not(target_os = "linux"))]
    if let Some(rss_kb) = mem.vm_hwm_kb.or(mem.vm_rss_kb) {
        assert!(
            rss_kb * 1024 <= MAX_RSS_BYTES,
            "W1-W4 RSS ({rss_kb} KiB) exceeded 1 GiB ceiling"
        );
    }
    // A replay name that no workload has would otherwise check nothing and pass.
    assert!(
        tot_cuts > 0,
        "FOS_STO10_REPLAY={replay_filter:?} names no cut of these workloads"
    );
    if replay_filter.is_none() {
        let reg = read_registered_corpus_row()
            .expect("registries/thresholds.toml must declare [sto10_crash_corpus]");
        assert_eq!(reports.len(), reg.workload_count);
        assert_eq!(corpus.digest(), reg.corpus_digest);
        assert!(
            tot_events >= reg.min_numbered_cuts,
            "numbered cuts {tot_events} < registered floor {}",
            reg.min_numbered_cuts
        );
        assert!(tot_pre > 0 && tot_rec > 0);
        assert!(
            tot_jd > 0 && tot_cm > 0 && tot_hs > 0,
            "expected all three write kinds (jd={tot_jd}, cm={tot_cm}, hs={tot_hs})"
        );
        assert!(
            tot_drop_jd > 0 && tot_drop_cm > 0 && tot_drop_hs > 0,
            "expected isolated-missing cuts for every write kind (jd={tot_drop_jd}, cm={tot_drop_cm}, hs={tot_drop_hs})"
        );
        assert!(
            tot_replay_cuts > 0 && tot_replay_dist > 0,
            "expected second power-failure cuts during journal recovery itself"
        );
    }
}

#[test]
fn fos_zhab_journaled_corpus_matches_frozen_spec_and_catches_tampering() {
    let corpus = FrozenJournalCorpus::canonical_g1();
    let expected_digest = corpus.digest();
    assert_eq!(corpus.workloads.len(), 4);
    assert!(expected_digest.starts_with("blake3:"));

    let reg = read_registered_corpus_row()
        .expect("registries/thresholds.toml must declare [sto10_crash_corpus]");
    assert_eq!(reg.workload_count, corpus.workloads.len());
    assert_eq!(reg.corpus_digest, expected_digest);
    assert!(reg.min_numbered_cuts > 0);
    assert_eq!(reg.max_exhaustive_writes_per_group, EXHAUSTIVE_WRITE_LIMIT);
    assert_eq!(reg.large_group_sample_size, LARGE_GROUP_SAMPLE_SIZE);
    assert_eq!(reg.sample_seed, LARGE_GROUP_SAMPLE_SEED);

    let mut shortened = corpus.clone();
    shortened.workloads.pop();
    assert_ne!(shortened.workloads.len(), reg.workload_count);
    assert_ne!(shortened.digest(), reg.corpus_digest);

    let mut altered = corpus;
    if let WorkloadOp::Write { ref mut data, .. } = altered.workloads[0].ops[2] {
        data[0] ^= 0xFF;
    } else {
        panic!("unexpected W1 op shape");
    }
    assert_ne!(altered.digest(), reg.corpus_digest);
}

#[test]
fn fos_iyxc_seeded_mistakes_fail_for_their_own_reasons() {
    let e2fsck = tool_e2fsck();
    let debugfs = tool_debugfs();
    let (base, jblocks) = base_journaled_image();
    let corpus = FrozenJournalCorpus::canonical_g1();

    // 1a. Seeded mistake: dishonest primary acknowledges sync without persisting to durable
    //     storage -> power cut recovers base image cleanly under e2fsck, then fails clause(b)!
    {
        let disk = RecordingDisk::new(Arc::clone(&base), Arc::clone(&jblocks));
        let mut vol = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open dishonest");
        let _ = disk.clear_events_and_snapshot_base();
        disk.set_dishonest_drop_flushes(true);

        let mut model = CrashContractModel::new();
        let cx = vol.request_cx();
        let p = vol
            .prepare(
                &cx,
                &[Change::Mkdir {
                    path: "/d",
                    parents: false,
                }],
            )
            .expect("prepare");
        vol.publish(p).expect("publish");
        vol.sync().expect("dishonest sync returns Ok");
        let op1 = model.apply(&WorkloadOp::Mkdir { path: "/d".into() });
        let synced = model.apply(&WorkloadOp::Sync);
        assert_eq!(synced, op1 + 1);
        drop(vol);

        let d2 = RecordingDisk::from_overlay(disk.durable_overlay(), Arc::clone(&jblocks));
        let v2 = FfsCoreVolume::open(Box::new(d2.clone()), 2).expect("reopen after dishonest cut");
        drop(v2);
        let tree = inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &d2.durable_overlay())
            .expect("durable base image is structurally clean ext4");
        let dishonest_err = model
            .verify_cut(synced, synced, &tree)
            .expect_err("dishonest primary losing acknowledged sync MUST fail clause(b)");
        assert!(
            dishonest_err.contains("clause(b)"),
            "expected clause(b) failure for dishonest flush, got: {dishonest_err}"
        );
    }

    // 1b. Seeded mistake: server replies without calling `sync()` before reply -> clause(b)!
    {
        let disk = RecordingDisk::new(Arc::clone(&base), Arc::clone(&jblocks));
        let mut vol = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open skip-sync");
        let _ = disk.clear_events_and_snapshot_base();

        let mut model = CrashContractModel::new();
        let cx = vol.request_cx();
        let p = vol
            .prepare(
                &cx,
                &[Change::Write {
                    path: "/unsynced_reply.txt",
                    data: b"must-not-vanish",
                }],
            )
            .expect("prepare");
        vol.publish(p).expect("publish without sync");
        model.apply(&WorkloadOp::Write {
            path: "/unsynced_reply.txt".into(),
            data: b"must-not-vanish".to_vec(),
        });
        let falsely_acked = model.apply(&WorkloadOp::Sync);
        drop(vol);

        let d2 = RecordingDisk::from_overlay(disk.durable_overlay(), Arc::clone(&jblocks));
        let v2 = FfsCoreVolume::open(Box::new(d2.clone()), 2).expect("reopen after skip-sync");
        drop(v2);
        let tree = inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &d2.durable_overlay())
            .expect("durable image is structurally clean ext4");
        let skip_err = model
            .verify_cut(falsely_acked, falsely_acked, &tree)
            .expect_err("skipped sync before reply MUST fail clause(b)");
        assert!(
            skip_err.contains("clause(b)"),
            "expected clause(b) failure for skipped sync before reply, got: {skip_err}"
        );
    }

    // 2. Seeded mistake: one numbered cut left out -> OmittedCutPoint(1).
    let omitted_cfg = CampaignCfg {
        base_formatted: Arc::clone(&base),
        journal_blocks: Arc::clone(&jblocks),
        e2fsck: &e2fsck,
        debugfs: &debugfs,
        omit_numbered_cut: Some(1),
        replay_filter: None,
        workers: 1,
    };
    let omitted_err = run_workload_campaign(&omitted_cfg, &corpus.workloads[0])
        .expect_err("omitted cut 1 MUST fail coverage");
    assert!(
        omitted_err.contains("OmittedCutPoint(1)"),
        "expected OmittedCutPoint(1), got: {omitted_err}"
    );

    // 3. Seeded mistake: rename applied before its data on a real ext4 image -> clause(d/e).
    //    Commit `/d1/src` -> `/d1/dst` on a real ext4 volume, strip the non-journal data block
    //    write for `src_data` (zeroing it while leaving rename metadata intact so `e2fsck -fn`
    //    still accepts the image), and prove `debugfs` + `CrashContractModel` reject it!
    {
        let disk = RecordingDisk::new(Arc::clone(&base), Arc::clone(&jblocks));
        let mut vol = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open rename seed");
        let _ = disk.clear_events_and_snapshot_base();

        let old_dst = pattern_bytes(5000, 7, 99);
        let src_data = pattern_bytes(5000, 13, 5);
        let mut m_rename = CrashContractModel::new();

        vol.mkdir("/d1").expect("mkdir /d1");
        m_rename.apply(&WorkloadOp::Mkdir { path: "/d1".into() });
        vol.write_file("/d1/dst", &old_dst).expect("write /d1/dst");
        m_rename.apply(&WorkloadOp::Write {
            path: "/d1/dst".into(),
            data: old_dst,
        });
        vol.sync().expect("sync dst");
        let synced = m_rename.apply(&WorkloadOp::Sync);

        let cx = vol.request_cx();
        let p1 = vol
            .prepare(
                &cx,
                &[Change::Write {
                    path: "/d1/src",
                    data: &src_data,
                }],
            )
            .expect("prepare write /d1/src");
        vol.publish(p1).expect("publish write /d1/src");
        let p2 = vol
            .prepare(
                &cx,
                &[Change::Rename {
                    from: "/d1/src",
                    to: "/d1/dst",
                }],
            )
            .expect("prepare rename");
        vol.publish(p2).expect("publish rename");
        vol.sync().expect("sync write+rename");
        m_rename.apply(&WorkloadOp::Write {
            path: "/d1/src".into(),
            data: src_data.clone(),
        });
        let issued = m_rename.apply(&WorkloadOp::Rename {
            from: "/d1/src".into(),
            to: "/d1/dst".into(),
        });
        drop(vol);

        // Locate the regular-file home data block containing `&src_data[..BLOCK_SIZE]` and zero it
        // to model the rename metadata arriving on disk before its file data block.
        let mut bad_img = disk.durable_overlay();
        let data_blks: Vec<usize> = bad_img
            .blocks
            .iter()
            .filter_map(|(&blk, cb)| {
                (!jblocks.contains(&(blk as u64)) && cb.bytes[..] == src_data[..BLOCK_SIZE])
                    .then_some(blk)
            })
            .collect();
        assert!(
            !data_blks.is_empty(),
            "expected to locate home data block for renamed `/d1/dst`"
        );
        let zeros = [0u8; BLOCK_SIZE];
        for blk in data_blks {
            bad_img
                .write_slice(blk * BLOCK_SIZE, &zeros)
                .expect("zero data block");
        }

        let bad_disk = RecordingDisk::from_overlay(bad_img, Arc::clone(&jblocks));
        let bad_vol = FfsCoreVolume::open(Box::new(bad_disk.clone()), 2).expect("open bad rename");
        drop(bad_vol);
        let bad_tree =
            inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &bad_disk.durable_overlay())
                .expect("rename-before-data image is structurally clean ext4");
        let rename_err = m_rename
            .verify_cut(synced, issued, &bad_tree)
            .expect_err("rename applied before its data MUST fail model");
        assert!(
            rename_err.contains("clause(d/e)"),
            "expected clause(d/e) failure for rename-before-data, got: {rename_err}"
        );
    }

    // 4. Seeded mistake: replay stops one committed record early -> clause(b).
    //    First prove that a real cut image holding a committed journal record (home sectors
    //    dropped) IS recovered by real `FfsCoreVolume::open` and passes `verify_cut`; then prove
    //    that stopping replay one committed record early leaves the pre-replay home state (valid
    //    ext4) and fails `verify_cut` with `clause(b)`.
    {
        let (w2_base, w2_events, w2_spans, w2_model) = record_workload(
            Arc::clone(&base),
            Arc::clone(&jblocks),
            &corpus.workloads[1],
            false,
        );
        let sync_spans: Vec<&OpSpan> = w2_spans.iter().filter(|s| s.is_sync).collect();
        assert!(sync_spans.len() >= 3);
        let prev_sync = sync_spans[1];
        let next_sync = sync_spans[2];

        let mut pre_replay_home = w2_base;
        for ev in &w2_events[..prev_sync.end_seq] {
            apply_event_write(&mut pre_replay_home, ev);
        }

        // Build cut with journal data + commit marker up through the last CommitMarker of
        // `next_sync` (dropping the post-commit home checkpoint AND post-checkpoint journal clear).
        let window = &w2_events[prev_sync.end_seq..next_sync.end_seq];
        let last_commit_pos = window
            .iter()
            .rposition(|ev| {
                matches!(
                    ev,
                    DiskEvent::Write {
                        kind: WriteKind::CommitMarker,
                        ..
                    }
                )
            })
            .expect("expected CommitMarker in next_sync window");
        let mut committed_in_journal_only = pre_replay_home.clone();
        for ev in &window[..=last_commit_pos] {
            apply_event_write(&mut committed_in_journal_only, ev);
        }

        // Real replay recovers the committed record and passes `verify_cut(next_sync, next_sync)`.
        let real_disk =
            RecordingDisk::from_overlay(committed_in_journal_only, Arc::clone(&jblocks));
        let real_vol =
            FfsCoreVolume::open(Box::new(real_disk.clone()), 2).expect("open real replay");
        drop(real_vol);
        assert!(
            real_disk
                .events()
                .iter()
                .any(|e| matches!(e, DiskEvent::Write { .. })),
            "expected real FfsCoreVolume::open to replay the committed journal record"
        );
        let real_tree =
            inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &real_disk.durable_overlay())
                .expect("full replay yields valid ext4");
        w2_model
            .verify_cut(next_sync.op_idx, next_sync.op_idx, &real_tree)
            .expect("full replay must recover the committed record");

        // Buggy replay stopping one committed record early leaves the pre-replay home state.
        let early_disk = RecordingDisk::from_overlay(pre_replay_home, Arc::clone(&jblocks));
        let early_vol = FfsCoreVolume::open(Box::new(early_disk.clone()), 2).expect("open early");
        drop(early_vol);
        let early_tree =
            inspect_with_e2fsck_and_debugfs(&e2fsck, &debugfs, &early_disk.durable_overlay())
                .expect("early-stopped image is structurally valid ext4");
        let early_err = w2_model
            .verify_cut(next_sync.op_idx, next_sync.op_idx, &early_tree)
            .expect_err("replay stopping one committed record early MUST fail clause(b)");
        assert!(
            early_err.contains("clause(b)"),
            "expected clause(b) failure for early-stopped replay, got: {early_err}"
        );
    }

    verify_sto10_journal_harness_hardening(
        &e2fsck,
        &debugfs,
        &base,
        &jblocks,
        &corpus.workloads[0],
    );
}

fn verify_sto10_journal_harness_hardening(
    e2fsck: &str,
    debugfs: &str,
    base: &Arc<Vec<u8>>,
    jblocks: &Arc<BTreeSet<u64>>,
    workload0: &JournalWorkload,
) {
    // 1. Ext4 extent length decoding: raw_len == 0x8000 is 32,768 initialized blocks, NOT 0!
    assert_eq!(decode_ext4_extent_len(0), 0);
    assert_eq!(decode_ext4_extent_len(1), 1);
    assert_eq!(decode_ext4_extent_len(0x8000), 32_768);
    assert_eq!(decode_ext4_extent_len(0x8001), 1);
    assert_eq!(decode_ext4_extent_len(0xFFFF), 32_767);

    let mut leaf = [0u8; 24];
    leaf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    leaf[2..4].copy_from_slice(&1u16.to_le_bytes());
    leaf[4..6].copy_from_slice(&1u16.to_le_bytes());
    leaf[6..8].copy_from_slice(&0u16.to_le_bytes());
    leaf[12 + 4..12 + 6].copy_from_slice(&0x8000u16.to_le_bytes());
    leaf[12 + 8..12 + 12].copy_from_slice(&100u32.to_le_bytes());
    let mut extent_blocks = BTreeSet::new();
    walk_extent_node(&[], &leaf, &mut extent_blocks);
    assert_eq!(extent_blocks.len(), 32_768);
    assert!(extent_blocks.contains(&100) && extent_blocks.contains(&32_867));

    // 2. CrashContractModel::verify_cut handles rename-over followed by same-window unlink
    //    without false-failing valid post-unlink states, while still rejecting genuine
    //    clause(d) vanish and clause(d/e) corrupt-byte violations.
    let mut m = CrashContractModel::new();
    m.apply(&WorkloadOp::Write {
        path: "/dst".into(),
        data: b"OLD-DST".to_vec(),
    });
    let synced = m.apply(&WorkloadOp::Sync);
    m.apply(&WorkloadOp::Write {
        path: "/src".into(),
        data: b"NEW-SRC".to_vec(),
    });
    let ren_idx = m.apply(&WorkloadOp::Rename {
        from: "/src".into(),
        to: "/dst".into(),
    });
    let unlink_idx = m.apply(&WorkloadOp::Unlink {
        path: "/dst".into(),
    });
    // Without later unlink (issued = ren_idx): missing `/dst` MUST fail clause(d).
    let vanished = ObservedTree::default();
    let vanish_err = m
        .verify_cut(synced, ren_idx, &vanished)
        .expect_err("missing rename-over dst must fail clause(d)");
    assert!(vanish_err.contains("clause(d)"), "{vanish_err}");
    // With later unlink in the same window (issued = unlink_idx): empty tree is valid at unlink_idx.
    assert_eq!(
        m.verify_cut(synced, unlink_idx, &vanished).unwrap(),
        unlink_idx
    );
    // Corrupt bytes at `/dst` MUST still fail clause(d/e) even when later unlink exists.
    let mut corrupt = ObservedTree::default();
    corrupt
        .files
        .insert("/dst".into(), b"CORRUPT-BYTES".to_vec());
    let corrupt_err = m
        .verify_cut(synced, unlink_idx, &corrupt)
        .expect_err("corrupt rename-over bytes must fail clause(d/e)");
    assert!(corrupt_err.contains("clause(d/e)"), "{corrupt_err}");

    // 3. Trailing unflushed writes are included in both plan_workload_budget and job emission.
    let trailing_events = vec![
        DiskEvent::Write {
            seq: 1,
            at: 0,
            payload: WritePayload::Raw(vec![0xAA; BLOCK_SIZE]),
            kind: WriteKind::HomeSector,
        },
        DiskEvent::Write {
            seq: 2,
            at: BLOCK_SIZE,
            payload: WritePayload::Raw(vec![0xBB; BLOCK_SIZE]),
            kind: WriteKind::HomeSector,
        },
    ];
    let plan = plan_workload_budget(&trailing_events, &[]);
    assert_eq!(plan.planned_prefix_cuts, 2);
    assert_eq!(plan.planned_subset_cuts, 4);
    assert_eq!(plan.planned_torn_cuts, 2 * INNER_SECTOR_BOUNDARIES * 2);

    let mut emitted_jobs = Vec::new();
    let mut emitted_kinds = KindStats::default();
    let mut emitted_samples = Vec::new();
    let mut out = GroupEmitOut {
        jobs: &mut emitted_jobs,
        kinds: &mut emitted_kinds,
        samples: &mut emitted_samples,
    };
    emit_group_subset_and_torn_jobs(
        GroupJobSpec {
            group_idx: 0,
            synced_op_idx: 0,
            issued_op_idx: 1,
        },
        &trailing_events,
        &[0, 1],
        &mut out,
    );
    assert_eq!(emitted_jobs.len(), 4 + 2 * INNER_SECTOR_BOUNDARIES * 2);
    assert!(emitted_samples.is_empty());

    // 4. Out-of-range omit_numbered_cut fails closed with OmittedCutPoint instead of passing!
    for bad_omit in [0usize, 999_999usize] {
        let cfg = CampaignCfg {
            base_formatted: Arc::clone(base),
            journal_blocks: Arc::clone(jblocks),
            e2fsck,
            debugfs,
            omit_numbered_cut: Some(bad_omit),
            replay_filter: None,
            workers: 1,
        };
        let err = run_workload_campaign(&cfg, workload0)
            .expect_err("out-of-range omit_numbered_cut must fail closed");
        assert!(
            err.contains(&format!("OmittedCutPoint({bad_omit})")),
            "expected OmittedCutPoint({bad_omit}), got: {err}"
        );
    }

    // 5. Out-of-range ByteOffset::MAX on RecordingDisk fails cleanly without wrapping.
    let disk = RecordingDisk::new(Arc::clone(base), Arc::clone(jblocks));
    let rt = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let cx = rt.request_cx_with_budget(asupersync::Budget::INFINITE);
    let mut buf = [0u8; 8];
    assert!(
        disk.read_exact_at(&cx, ByteOffset(u64::MAX), &mut buf)
            .is_err()
    );
    assert!(disk.write_all_at(&cx, ByteOffset(u64::MAX), &buf).is_err());
}
