//! `STO.02 G1` (`fos-23osp`: `fos-ayma`, `fos-omq9`, `fos-7imd`):
//! Boot filesystem (`bootfs`) deterministic archive format, in-kernel `#![no_std]`
//! reader, pure-Rust scalar BLAKE3 per-page verification, sealed-object W^X mapping
//! enforcement (`FOS-INV-11`, `FOS-INV-22`), and block-backed evicted-page reread
//! verification (`§18.3`, `§6.4`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub const BOOTFS_MAGIC: [u8; 8] = *b"FOSBFS01";
pub const BOOTFS_VERSION: u32 = 1;
/// Fixed on-disk `FOSBFS01` BLAKE3 digest block size (independent of CPU page granule).
pub const BOOTFS_BLOCK_BYTES: usize = 4096;
/// Alias for [`BOOTFS_BLOCK_BYTES`] preserved for archive readers.
pub const BOOTFS_PAGE_SIZE: usize = BOOTFS_BLOCK_BYTES;
pub const BOOTFS_HEADER_LEN: usize = 64;
pub const BLAKE3_OUT_LEN: usize = 32;

/// Permitted sealed bootfs mode bits (`FOS-INV-11`: W^X — NEVER writable!).
pub const MODE_READ: u16 = 0x0001;
pub const MODE_EXEC: u16 = 0x0002;
pub const MODE_WRITE: u16 = 0x0004;

// ---------------------------------------------------------------------------
// Self-contained `#![no_std]` scalar BLAKE3 (2021-11-02 specification)
// ---------------------------------------------------------------------------

const B3_BLOCK_LEN: usize = 64;
const B3_CHUNK_LEN: usize = 1024;
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;

const B3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const B3_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

#[inline]
fn b3_round(s: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn b3_permute(m: &mut [u32; 16]) {
    let mut out = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = m[B3_PERM[i]];
        i += 1;
    }
    *m = out;
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        len,
        flags,
    ];
    let mut m = *block_words;
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    b3_permute(&mut m);
    b3_round(&mut s, &m);
    let mut i = 0;
    while i < 8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
        i += 1;
    }
    s
}

#[inline]
fn b3_first8(s: [u32; 16]) -> [u32; 8] {
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

fn b3_words(bytes: &[u8; B3_BLOCK_LEN]) -> [u32; 16] {
    let mut w = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let base = i * 4;
        w[i] = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        i += 1;
    }
    w
}

#[derive(Clone, Copy)]
struct B3Out {
    cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Out {
    fn cv(&self) -> [u32; 8] {
        b3_first8(b3_compress(
            &self.cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_digest(&self) -> [u8; BLAKE3_OUT_LEN] {
        let words = b3_compress(
            &self.cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | B3_ROOT,
        );
        let mut out = [0u8; BLAKE3_OUT_LEN];
        let mut i = 0;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
            i += 1;
        }
        out
    }
}

fn b3_parent_out(left: [u32; 8], right: [u32; 8]) -> B3Out {
    let mut w = [0u32; 16];
    w[..8].copy_from_slice(&left);
    w[8..].copy_from_slice(&right);
    B3Out {
        cv: B3_IV,
        block_words: w,
        counter: 0,
        block_len: B3_BLOCK_LEN as u32,
        flags: B3_PARENT,
    }
}

/// Incremental pure `#![no_std]` BLAKE3 hasher (zero external crates, exact flat streaming).
pub struct Blake3Hasher {
    cv_stack: [[u32; 8]; 54],
    cv_len: usize,
    chunk_cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; B3_BLOCK_LEN],
    block_len: usize,
    blocks_compressed: u8,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    pub const fn new() -> Self {
        Self {
            cv_stack: [[0u32; 8]; 54],
            cv_len: 0,
            chunk_cv: B3_IV,
            chunk_counter: 0,
            block: [0u8; B3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if (self.blocks_compressed as usize) * B3_BLOCK_LEN + self.block_len == B3_CHUNK_LEN {
                let start = if self.blocks_compressed == 0 {
                    B3_CHUNK_START
                } else {
                    0
                };
                let out = B3Out {
                    cv: self.chunk_cv,
                    block_words: b3_words(&self.block),
                    counter: self.chunk_counter,
                    block_len: self.block_len as u32,
                    flags: start | B3_CHUNK_END,
                };
                let mut new_cv = out.cv();
                let total_chunks = self.chunk_counter + 1;
                let mut t = total_chunks;
                while t & 1 == 0 {
                    self.cv_len -= 1;
                    new_cv = b3_parent_out(self.cv_stack[self.cv_len], new_cv).cv();
                    t >>= 1;
                }
                self.cv_stack[self.cv_len] = new_cv;
                self.cv_len += 1;
                self.chunk_cv = B3_IV;
                self.chunk_counter = total_chunks;
                self.block = [0u8; B3_BLOCK_LEN];
                self.block_len = 0;
                self.blocks_compressed = 0;
            }
            if self.block_len == B3_BLOCK_LEN {
                let start = if self.blocks_compressed == 0 {
                    B3_CHUNK_START
                } else {
                    0
                };
                self.chunk_cv = b3_first8(b3_compress(
                    &self.chunk_cv,
                    &b3_words(&self.block),
                    self.chunk_counter,
                    B3_BLOCK_LEN as u32,
                    start,
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; B3_BLOCK_LEN];
                self.block_len = 0;
            }
            let take = (B3_BLOCK_LEN - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    pub fn finalize(&self) -> [u8; BLAKE3_OUT_LEN] {
        let start = if self.blocks_compressed == 0 {
            B3_CHUNK_START
        } else {
            0
        };
        let mut out = B3Out {
            cv: self.chunk_cv,
            block_words: b3_words(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: start | B3_CHUNK_END,
        };
        let mut rem = self.cv_len;
        while rem > 0 {
            rem -= 1;
            out = b3_parent_out(self.cv_stack[rem], out.cv());
        }
        out.root_digest()
    }
}

/// Pure `#![no_std]`, zero-dependency BLAKE3 32-byte digest (`§18.3`).
pub fn blake3_hash(input: &[u8]) -> [u8; BLAKE3_OUT_LEN] {
    let mut h = Blake3Hasher::new();
    h.update(input);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Bootfs Types, Deterministic Builder & In-Kernel Reader (`STO.02`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootfsError {
    OutOfMemory,
    BadMagic,
    UnsupportedVersion,
    InvalidHeader,
    InvalidPath,
    UnsortedOrDuplicatePath,
    WritableModeForbidden,
    MalformedOffset,
    MisalignedBody,
    OverlappingBody,
    RootDigestMismatch,
    FileHashMismatch,
    PageHashMismatch,
    FileNotFound,
    PageOutOfRange,
    SealedObjectImmutable,
    InvariantViolation(&'static str),
}

/// Failure evidence record retained whenever bootfs refuses malformed or tampered bytes (`C8`).
/// Pre-mount failures report `seq == 0`; mounted-archive verification failures assign a
/// strictly increasing `seq >= 1` that advances even under OOM so dropped records leave an
/// observable sequence gap (`fos-gmu0o.19`, plan §7.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootfsEvidenceRecord {
    pub seq: u64,
    pub error: BootfsError,
    pub entry_index: u32,
    pub page_index: u32,
    pub observed_digest_prefix: u64,
    pub expected_digest_prefix: u64,
}

/// Count of bootfs verification-failure evidence records lost under memory exhaustion, grouped
/// by failure kind (`fos-gmu0o.19`, plan §7.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootfsEvidenceLostCounts {
    pub file_hash_mismatch: u64,
    pub page_hash_mismatch: u64,
    pub trailing_padding_nonzero: u64,
}

impl BootfsEvidenceLostCounts {
    pub const fn total(&self) -> u64 {
        self.file_hash_mismatch + self.page_hash_mismatch + self.trailing_padding_nonzero
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootfsEvidenceKind {
    FileHashMismatch,
    PageHashMismatch,
    TrailingPaddingNonZero,
}

fn digest_prefix(d: &[u8; BLAKE3_OUT_LEN]) -> u64 {
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

fn ct_eq_32(a: &[u8; BLAKE3_OUT_LEN], b: &[u8; BLAKE3_OUT_LEN]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < BLAKE3_OUT_LEN {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Input entry for deterministic `build_bootfs` (`fos-ayma`).
#[derive(Clone, Copy, Debug)]
pub struct BootfsInput<'a> {
    pub path: &'a str,
    pub mode: u16,
    pub body: &'a [u8],
}

/// Deterministically built bootfs image plus its manifest-pinned root digest (`fos-ayma`).
#[derive(Debug)]
pub struct BuiltBootfs {
    pub image: FallibleVec<u8>,
    pub root_digest: [u8; BLAKE3_OUT_LEN],
}

fn validate_path(path: &str) -> Result<(), BootfsError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 || bytes[0] != b'/' || bytes.contains(&0) {
        return Err(BootfsError::InvalidPath);
    }
    for seg in path.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(BootfsError::InvalidPath);
        }
    }
    Ok(())
}

fn validate_sealed_mode(mode: u16) -> Result<(), BootfsError> {
    if (mode & MODE_WRITE) != 0 {
        return Err(BootfsError::WritableModeForbidden);
    }
    if (mode & !(MODE_READ | MODE_EXEC)) != 0 || mode == 0 {
        return Err(BootfsError::WritableModeForbidden);
    }
    Ok(())
}

fn hash_padded_page(slice: &[u8]) -> [u8; BLAKE3_OUT_LEN] {
    let mut page = [0u8; BOOTFS_PAGE_SIZE];
    let n = slice.len().min(BOOTFS_PAGE_SIZE);
    page[..n].copy_from_slice(&slice[..n]);
    blake3_hash(&page)
}

fn compute_file_hash(page_hashes: &[[u8; BLAKE3_OUT_LEN]]) -> [u8; BLAKE3_OUT_LEN] {
    match page_hashes.len() {
        0 => blake3_hash(&[]),
        1 => page_hashes[0],
        _ => {
            // Exact flat-list BLAKE3 over arbitrary-length page hash tables (`§18.3`).
            let mut h = Blake3Hasher::new();
            for ph in page_hashes {
                h.update(ph);
            }
            h.finalize()
        }
    }
}

/// Build a canonical, deterministic `bootfs` archive from arbitrary-order inputs (`fos-ayma`).
/// Shuffling `inputs` produces byte-for-byte IDENTICAL archive bytes, sorted tables, 4 KiB-aligned
/// bodies, and manifest root digest!
pub fn build_bootfs(
    inputs: &[BootfsInput<'_>],
    budget: &mut AllocBudget,
) -> Result<BuiltBootfs, BootfsError> {
    // 1. Sort input indices lexicographically by path bytes (insertion sort, zero external crates!).
    let mut order: FallibleVec<usize> = FallibleVec::try_with_capacity(inputs.len(), budget)
        .map_err(|_| BootfsError::OutOfMemory)?;
    for (idx, inp) in inputs.iter().enumerate() {
        validate_path(inp.path)?;
        validate_sealed_mode(inp.mode)?;
        order
            .try_push(idx, budget)
            .map_err(|_| BootfsError::OutOfMemory)?;
    }
    // Insertion sort on `order` by `inputs[idx].path.as_bytes()`!
    let n = order.len();
    for i in 1..n {
        let mut j = i;
        while j > 0 {
            let left_idx = order.as_slice()[j - 1];
            let right_idx = order.as_slice()[j];
            let cmp = inputs[left_idx]
                .path
                .as_bytes()
                .cmp(inputs[right_idx].path.as_bytes());
            if cmp == core::cmp::Ordering::Equal {
                return Err(BootfsError::UnsortedOrDuplicatePath);
            }
            if cmp == core::cmp::Ordering::Greater {
                if let Some(a) = order.get_mut(j - 1) {
                    *a = right_idx;
                }
                if let Some(b) = order.get_mut(j) {
                    *b = left_idx;
                }
                j -= 1;
            } else {
                break;
            }
        }
    }

    // 2. Compute layout sizes and per-page hashes.
    // Table record fixed part: path_len(2) + mode(2) + hash_start(4) + page_count(4) +
    //   body_offset(8) + body_len(8) + file_hash(32) = 60 bytes + path_len bytes.
    const ENTRY_FIXED_LEN: usize = 60;
    let mut table_bytes = 0usize;
    let mut total_pages = 0usize;
    for &idx in order.as_slice() {
        let inp = inputs[idx];
        table_bytes = table_bytes
            .checked_add(ENTRY_FIXED_LEN + inp.path.len())
            .ok_or(BootfsError::MalformedOffset)?;
        let pages = inp.body.len().div_ceil(BOOTFS_PAGE_SIZE);
        total_pages = total_pages
            .checked_add(pages)
            .ok_or(BootfsError::MalformedOffset)?;
    }
    let page_hashes_offset = (BOOTFS_HEADER_LEN + table_bytes) as u64;
    let page_hashes_bytes = total_pages
        .checked_mul(BLAKE3_OUT_LEN)
        .ok_or(BootfsError::MalformedOffset)? as u64;
    let raw_meta_end = page_hashes_offset
        .checked_add(page_hashes_bytes)
        .ok_or(BootfsError::MalformedOffset)?;
    let bodies_offset = raw_meta_end
        .div_ceil(BOOTFS_PAGE_SIZE as u64)
        .checked_mul(BOOTFS_PAGE_SIZE as u64)
        .ok_or(BootfsError::MalformedOffset)?;
    let total_body_bytes = (total_pages as u64)
        .checked_mul(BOOTFS_PAGE_SIZE as u64)
        .ok_or(BootfsError::MalformedOffset)?;
    let total_size = bodies_offset
        .checked_add(total_body_bytes)
        .ok_or(BootfsError::MalformedOffset)?;

    let mut image = FallibleVec::try_with_capacity(total_size as usize, budget)
        .map_err(|_| BootfsError::OutOfMemory)?;
    for _ in 0..(total_size as usize) {
        image
            .try_push(0u8, budget)
            .map_err(|_| BootfsError::OutOfMemory)?;
    }

    // Helper to copy a byte slice into `image` at offset.
    let write_at = |img: &mut FallibleVec<u8>, off: usize, src: &[u8]| {
        for (i, &b) in src.iter().enumerate() {
            if let Some(slot) = img.get_mut(off + i) {
                *slot = b;
            }
        }
    };

    // 3. Write 64-byte header.
    write_at(&mut image, 0, &BOOTFS_MAGIC);
    write_at(&mut image, 8, &BOOTFS_VERSION.to_le_bytes());
    write_at(&mut image, 12, &(BOOTFS_PAGE_SIZE as u32).to_le_bytes());
    write_at(&mut image, 16, &(order.len() as u32).to_le_bytes());
    write_at(&mut image, 20, &(BOOTFS_HEADER_LEN as u32).to_le_bytes());
    write_at(&mut image, 24, &page_hashes_offset.to_le_bytes());
    write_at(&mut image, 32, &bodies_offset.to_le_bytes());
    write_at(&mut image, 40, &total_size.to_le_bytes());
    // bytes 48..64 remain zero (flags=0, reserved=0).

    // 4. Write sorted table entries, flat per-page BLAKE3 hashes, and 4 KiB-aligned bodies!
    let mut tbl_cursor = BOOTFS_HEADER_LEN;
    let mut hash_idx = 0u32;
    let mut body_cursor = bodies_offset;

    for &idx in order.as_slice() {
        let inp = inputs[idx];
        let page_count = inp.body.len().div_ceil(BOOTFS_PAGE_SIZE) as u32;
        let mut per_file_hashes: FallibleVec<[u8; BLAKE3_OUT_LEN]> =
            FallibleVec::try_with_capacity(page_count as usize, budget)
                .map_err(|_| BootfsError::OutOfMemory)?;
        for p in 0..(page_count as usize) {
            let start = p * BOOTFS_PAGE_SIZE;
            let end = (start + BOOTFS_PAGE_SIZE).min(inp.body.len());
            let slice = &inp.body[start..end];
            let ph = hash_padded_page(slice);
            per_file_hashes
                .try_push(ph, budget)
                .map_err(|_| BootfsError::OutOfMemory)?;
            let h_off = (page_hashes_offset as usize) + ((hash_idx as usize) + p) * BLAKE3_OUT_LEN;
            write_at(&mut image, h_off, &ph);
            let b_off = (body_cursor as usize) + p * BOOTFS_PAGE_SIZE;
            write_at(&mut image, b_off, slice);
        }
        let file_hash = compute_file_hash(per_file_hashes.as_slice());

        write_at(
            &mut image,
            tbl_cursor,
            &(inp.path.len() as u16).to_le_bytes(),
        );
        write_at(&mut image, tbl_cursor + 2, &inp.mode.to_le_bytes());
        write_at(&mut image, tbl_cursor + 4, &hash_idx.to_le_bytes());
        write_at(&mut image, tbl_cursor + 8, &page_count.to_le_bytes());
        write_at(&mut image, tbl_cursor + 12, &body_cursor.to_le_bytes());
        write_at(
            &mut image,
            tbl_cursor + 20,
            &(inp.body.len() as u64).to_le_bytes(),
        );
        write_at(&mut image, tbl_cursor + 28, &file_hash);
        write_at(&mut image, tbl_cursor + 60, inp.path.as_bytes());

        tbl_cursor += ENTRY_FIXED_LEN + inp.path.len();
        hash_idx += page_count;
        body_cursor += u64::from(page_count) * (BOOTFS_PAGE_SIZE as u64);
    }

    let root_digest = blake3_hash(&image.as_slice()[..(bodies_offset as usize)]);
    Ok(BuiltBootfs { image, root_digest })
}

#[derive(Debug)]
struct ParsedEntry {
    path: FallibleVec<u8>,
    mode: u16,
    hash_start: u32,
    page_count: u32,
    body_offset: u64,
    body_len: u64,
    file_hash: [u8; BLAKE3_OUT_LEN],
}

/// Sealed memory object handle exposed by `BootfsArchive::open_sealed` (`FOS-INV-11`, `FOS-INV-22`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedBootfsObject {
    pub entry_index: u32,
    pub mode: u16,
    pub body_offset: u64,
    pub body_len: u64,
    pub page_count: u32,
    pub file_hash: [u8; BLAKE3_OUT_LEN],
}

impl SealedBootfsObject {
    /// W^X invariant check (`FOS-INV-11`): sealed bootfs objects are NEVER writable!
    pub const fn is_wx_clean(&self) -> bool {
        (self.mode & MODE_WRITE) == 0 && (self.mode & (MODE_READ | MODE_EXEC)) != 0
    }

    pub const fn try_write(&self) -> Result<(), BootfsError> {
        Err(BootfsError::SealedObjectImmutable)
    }

    pub const fn try_truncate(&self) -> Result<(), BootfsError> {
        Err(BootfsError::SealedObjectImmutable)
    }
}

/// Verified in-kernel `bootfs` mount supporting lazy per-page & block-reread BLAKE3 checking!
#[derive(Debug)]
pub struct BootfsArchive {
    root_digest: [u8; BLAKE3_OUT_LEN],
    bodies_offset: u64,
    total_size: u64,
    entries: FallibleVec<ParsedEntry>,
    page_hashes: FallibleVec<[u8; BLAKE3_OUT_LEN]>,
    evidence: FallibleVec<BootfsEvidenceRecord>,
    next_evidence_seq: u64,
    lost_evidence: BootfsEvidenceLostCounts,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

impl BootfsArchive {
    /// Mount and validate a `bootfs` archive against `expected_root_digest` (`fos-omq9`, `§18.3`).
    /// Structural header, offset, alignment, overlap, path-sort and W^X checks run FIRST, followed
    /// by strict BLAKE3 root-digest verification (`FOS-INV-22`). Any rejection returns both the
    /// typed error and a structured `BootfsEvidenceRecord`!
    pub fn mount(
        image: &[u8],
        expected_root_digest: Option<[u8; BLAKE3_OUT_LEN]>,
        budget: &mut AllocBudget,
    ) -> Result<Self, (BootfsError, BootfsEvidenceRecord)> {
        let mk_ev = |error: BootfsError, entry: u32, page: u32, obs: u64, exp: u64| {
            (
                error,
                BootfsEvidenceRecord {
                    seq: 0,
                    error,
                    entry_index: entry,
                    page_index: page,
                    observed_digest_prefix: obs,
                    expected_digest_prefix: exp,
                },
            )
        };
        if image.len() < BOOTFS_HEADER_LEN {
            return Err(mk_ev(BootfsError::InvalidHeader, 0, 0, 0, 0));
        }
        if image[0..8] != BOOTFS_MAGIC {
            return Err(mk_ev(BootfsError::BadMagic, 0, 0, 0, 0));
        }
        let version = read_u32(image, 8).unwrap_or(0);
        if version != BOOTFS_VERSION {
            return Err(mk_ev(BootfsError::UnsupportedVersion, 0, 0, 0, 0));
        }
        let page_size = read_u32(image, 12).unwrap_or(0) as usize;
        let entry_count = read_u32(image, 16).unwrap_or(0);
        let table_offset = read_u32(image, 20).unwrap_or(0) as usize;
        let page_hashes_offset = read_u64(image, 24).unwrap_or(0);
        let bodies_offset = read_u64(image, 32).unwrap_or(0);
        let total_size = read_u64(image, 40).unwrap_or(0);
        let flags_and_res_nonzero = image[48..64].iter().any(|&b| b != 0);

        if page_size != BOOTFS_PAGE_SIZE
            || table_offset != BOOTFS_HEADER_LEN
            || flags_and_res_nonzero
            || total_size != (image.len() as u64)
            || page_hashes_offset < (table_offset as u64)
            || bodies_offset < page_hashes_offset
            || bodies_offset > total_size
        {
            return Err(mk_ev(BootfsError::InvalidHeader, 0, 0, 0, 0));
        }
        if !bodies_offset.is_multiple_of(BOOTFS_PAGE_SIZE as u64) {
            return Err(mk_ev(BootfsError::MisalignedBody, 0, 0, 0, 0));
        }

        // Bound `entry_count` against the on-disk table span BEFORE allocating `entries`
        // so a malformed header with a huge `entry_count` fails closed without OOM DoS!
        let table_span = page_hashes_offset - (table_offset as u64);
        if u64::from(entry_count)
            .checked_mul(60)
            .is_none_or(|min_bytes| min_bytes > table_span)
        {
            return Err(mk_ev(BootfsError::MalformedOffset, 0, 0, 0, 0));
        }

        // Parse and validate every table record's offsets, alignment, W^X mode, and sort order!
        let mut entries: FallibleVec<ParsedEntry> =
            FallibleVec::try_with_capacity(entry_count as usize, budget)
                .map_err(|_| mk_ev(BootfsError::OutOfMemory, 0, 0, 0, 0))?;
        let mut cursor = table_offset;
        let mut expected_hash_idx = 0u32;
        let mut prev_body_end = bodies_offset;

        for ei in 0..entry_count {
            if cursor + 60 > (page_hashes_offset as usize) {
                return Err(mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0));
            }
            let path_len = read_u16(image, cursor).unwrap_or(0) as usize;
            let mode = read_u16(image, cursor + 2).unwrap_or(0);
            let hash_start = read_u32(image, cursor + 4).unwrap_or(0);
            let page_count = read_u32(image, cursor + 8).unwrap_or(0);
            let body_offset = read_u64(image, cursor + 12).unwrap_or(0);
            let body_len = read_u64(image, cursor + 20).unwrap_or(0);
            let mut file_hash = [0u8; BLAKE3_OUT_LEN];
            file_hash.copy_from_slice(&image[cursor + 28..cursor + 60]);
            let path_end = cursor
                .checked_add(60)
                .and_then(|v| v.checked_add(path_len))
                .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0))?;
            if path_end > (page_hashes_offset as usize) {
                return Err(mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0));
            }
            let path_bytes = &image[cursor + 60..path_end];
            let path_str = core::str::from_utf8(path_bytes)
                .map_err(|_| mk_ev(BootfsError::InvalidPath, ei, 0, 0, 0))?;
            validate_path(path_str).map_err(|e| mk_ev(e, ei, 0, 0, 0))?;
            validate_sealed_mode(mode).map_err(|e| mk_ev(e, ei, 0, 0, 0))?;

            if let Some(prev) = entries.as_slice().last()
                && path_bytes <= prev.path.as_slice()
            {
                return Err(mk_ev(BootfsError::UnsortedOrDuplicatePath, ei, 0, 0, 0));
            }

            let expected_pages = body_len.div_ceil(BOOTFS_PAGE_SIZE as u64);
            if u64::from(page_count) != expected_pages || hash_start != expected_hash_idx {
                return Err(mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0));
            }
            if !body_offset.is_multiple_of(BOOTFS_PAGE_SIZE as u64) {
                return Err(mk_ev(BootfsError::MisalignedBody, ei, 0, 0, 0));
            }
            let span_bytes = u64::from(page_count)
                .checked_mul(BOOTFS_PAGE_SIZE as u64)
                .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0))?;
            let body_end = body_offset
                .checked_add(span_bytes)
                .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0))?;
            if body_offset < bodies_offset || body_end > total_size {
                return Err(mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0));
            }
            if body_offset < prev_body_end {
                return Err(mk_ev(BootfsError::OverlappingBody, ei, 0, 0, 0));
            }
            if body_offset > prev_body_end {
                return Err(mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0));
            }

            let mut owned_path = FallibleVec::try_with_capacity(path_len, budget)
                .map_err(|_| mk_ev(BootfsError::OutOfMemory, ei, 0, 0, 0))?;
            owned_path
                .try_extend_from_slice(path_bytes, budget)
                .map_err(|_| mk_ev(BootfsError::OutOfMemory, ei, 0, 0, 0))?;
            entries
                .try_push(
                    ParsedEntry {
                        path: owned_path,
                        mode,
                        hash_start,
                        page_count,
                        body_offset,
                        body_len,
                        file_hash,
                    },
                    budget,
                )
                .map_err(|_| mk_ev(BootfsError::OutOfMemory, ei, 0, 0, 0))?;
            expected_hash_idx = expected_hash_idx
                .checked_add(page_count)
                .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, ei, 0, 0, 0))?;
            prev_body_end = body_end;
            cursor = path_end;
        }
        if cursor != (page_hashes_offset as usize) {
            return Err(mk_ev(BootfsError::MalformedOffset, entry_count, 0, 0, 0));
        }

        // Verify per-page hash table fits cleanly inside `[page_hashes_offset, bodies_offset]`!
        let hash_bytes_need = (expected_hash_idx as usize)
            .checked_mul(BLAKE3_OUT_LEN)
            .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, 0, 0, 0, 0))?;
        let hash_end = (page_hashes_offset as usize)
            .checked_add(hash_bytes_need)
            .ok_or_else(|| mk_ev(BootfsError::MalformedOffset, 0, 0, 0, 0))?;
        if hash_end > (bodies_offset as usize) {
            return Err(mk_ev(BootfsError::MalformedOffset, 0, 0, 0, 0));
        }
        // Reject excess alignment padding (>= 1 page), non-zero alignment padding, or trailing
        // unreferenced bytes after final body (`FOS-INV-22`)!
        if (bodies_offset as usize).saturating_sub(hash_end) >= BOOTFS_PAGE_SIZE
            || image[hash_end..(bodies_offset as usize)]
                .iter()
                .any(|&b| b != 0)
            || prev_body_end != total_size
        {
            return Err(mk_ev(BootfsError::MalformedOffset, entry_count, 0, 0, 0));
        }

        // Verify manifest root digest over `image[0..bodies_offset]` (`FOS-INV-22`)!
        let actual_root = blake3_hash(&image[..(bodies_offset as usize)]);
        if let Some(exp) = expected_root_digest
            && !ct_eq_32(&actual_root, &exp)
        {
            return Err(mk_ev(
                BootfsError::RootDigestMismatch,
                0,
                0,
                digest_prefix(&actual_root),
                digest_prefix(&exp),
            ));
        }

        let mut page_hashes = FallibleVec::try_with_capacity(expected_hash_idx as usize, budget)
            .map_err(|_| mk_ev(BootfsError::OutOfMemory, 0, 0, 0, 0))?;
        for i in 0..(expected_hash_idx as usize) {
            let off = (page_hashes_offset as usize) + i * BLAKE3_OUT_LEN;
            let mut h = [0u8; BLAKE3_OUT_LEN];
            h.copy_from_slice(&image[off..off + BLAKE3_OUT_LEN]);
            page_hashes
                .try_push(h, budget)
                .map_err(|_| mk_ev(BootfsError::OutOfMemory, 0, 0, 0, 0))?;
        }

        Ok(Self {
            root_digest: actual_root,
            bodies_offset,
            total_size,
            entries,
            page_hashes,
            evidence: FallibleVec::new(),
            next_evidence_seq: 1,
            lost_evidence: BootfsEvidenceLostCounts::default(),
        })
    }

    pub const fn root_digest(&self) -> [u8; BLAKE3_OUT_LEN] {
        self.root_digest
    }

    pub const fn bodies_offset(&self) -> u64 {
        self.bodies_offset
    }

    pub const fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn evidence(&self) -> &[BootfsEvidenceRecord] {
        self.evidence.as_slice()
    }

    /// Next monotonic failure-evidence sequence number; advances even when OOM drops a record so
    /// gaps remain visible (`fos-gmu0o.19`, plan §7.10).
    pub const fn next_evidence_seq(&self) -> u64 {
        self.next_evidence_seq
    }

    /// Count of failure-evidence records lost under memory exhaustion, grouped by kind.
    pub const fn lost_evidence_counts(&self) -> BootfsEvidenceLostCounts {
        self.lost_evidence
    }

    /// Pre-reserve evidence slots before verifying pages under a tight memory budget.
    pub fn try_reserve_evidence(
        &mut self,
        additional: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), BootfsError> {
        self.evidence
            .try_reserve(additional, budget)
            .map_err(|_| BootfsError::OutOfMemory)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_evidence(
        &mut self,
        kind: BootfsEvidenceKind,
        error: BootfsError,
        entry_index: u32,
        page_index: u32,
        observed_digest_prefix: u64,
        expected_digest_prefix: u64,
        budget: &mut AllocBudget,
    ) {
        let seq = self.next_evidence_seq;
        self.next_evidence_seq = self.next_evidence_seq.saturating_add(1);
        if self
            .evidence
            .try_push(
                BootfsEvidenceRecord {
                    seq,
                    error,
                    entry_index,
                    page_index,
                    observed_digest_prefix,
                    expected_digest_prefix,
                },
                budget,
            )
            .is_err()
        {
            match kind {
                BootfsEvidenceKind::FileHashMismatch => {
                    self.lost_evidence.file_hash_mismatch =
                        self.lost_evidence.file_hash_mismatch.saturating_add(1);
                }
                BootfsEvidenceKind::PageHashMismatch => {
                    self.lost_evidence.page_hash_mismatch =
                        self.lost_evidence.page_hash_mismatch.saturating_add(1);
                }
                BootfsEvidenceKind::TrailingPaddingNonZero => {
                    self.lost_evidence.trailing_padding_nonzero = self
                        .lost_evidence
                        .trailing_padding_nonzero
                        .saturating_add(1);
                }
            }
        }
    }

    /// Open a sealed file by path: verifies the entry's page-hash slice matches `entry.file_hash`
    /// BEFORE returning the `SealedBootfsObject` (`§18.3`).
    pub fn open_sealed(
        &mut self,
        path: &str,
        budget: &mut AllocBudget,
    ) -> Result<SealedBootfsObject, BootfsError> {
        let pos = self
            .entries
            .as_slice()
            .binary_search_by(|e| e.path.as_slice().cmp(path.as_bytes()))
            .map_err(|_| BootfsError::FileNotFound)?;
        let (entry_mode, body_offset, body_len, page_count, expected_hash, computed) = {
            let e = &self.entries.as_slice()[pos];
            let start = e.hash_start as usize;
            let end = start + (e.page_count as usize);
            let computed = compute_file_hash(&self.page_hashes.as_slice()[start..end]);
            (
                e.mode,
                e.body_offset,
                e.body_len,
                e.page_count,
                e.file_hash,
                computed,
            )
        };
        if !ct_eq_32(&computed, &expected_hash) {
            self.record_evidence(
                BootfsEvidenceKind::FileHashMismatch,
                BootfsError::FileHashMismatch,
                pos as u32,
                0,
                digest_prefix(&computed),
                digest_prefix(&expected_hash),
                budget,
            );
            return Err(BootfsError::FileHashMismatch);
        }
        Ok(SealedBootfsObject {
            entry_index: pos as u32,
            mode: entry_mode,
            body_offset,
            body_len,
            page_count,
            file_hash: expected_hash,
        })
    }

    /// Lazy per-page BLAKE3 verification on fault-in OR evicted-page block reread (`fos-omq9`, `§18.3`).
    /// Never exposes bytes on mismatch; records failure evidence or advances the lost-evidence
    /// counter and sequence number under OOM (`fos-gmu0o.19`)!
    pub fn verify_and_fault_page<'a>(
        &mut self,
        obj: &SealedBootfsObject,
        page_index: u32,
        page_bytes: &'a [u8; BOOTFS_PAGE_SIZE],
        budget: &mut AllocBudget,
    ) -> Result<&'a [u8], BootfsError> {
        let (expected, body_len) = {
            let e = self
                .entries
                .as_slice()
                .get(obj.entry_index as usize)
                .ok_or(BootfsError::FileNotFound)?;
            if e.file_hash != obj.file_hash
                || e.body_offset != obj.body_offset
                || e.body_len != obj.body_len
                || e.page_count != obj.page_count
                || e.mode != obj.mode
            {
                return Err(BootfsError::FileNotFound);
            }
            if page_index >= e.page_count {
                return Err(BootfsError::PageOutOfRange);
            }
            (
                self.page_hashes.as_slice()[(e.hash_start + page_index) as usize],
                e.body_len,
            )
        };
        let actual = blake3_hash(page_bytes);
        if !ct_eq_32(&actual, &expected) {
            self.record_evidence(
                BootfsEvidenceKind::PageHashMismatch,
                BootfsError::PageHashMismatch,
                obj.entry_index,
                page_index,
                digest_prefix(&actual),
                digest_prefix(&expected),
                budget,
            );
            return Err(BootfsError::PageHashMismatch);
        }
        let valid_len = ((body_len as usize)
            .saturating_sub((page_index as usize) * BOOTFS_PAGE_SIZE))
        .min(BOOTFS_PAGE_SIZE);
        if page_bytes[valid_len..].iter().any(|&b| b != 0) {
            self.record_evidence(
                BootfsEvidenceKind::TrailingPaddingNonZero,
                BootfsError::PageHashMismatch,
                obj.entry_index,
                page_index,
                digest_prefix(&actual),
                digest_prefix(&expected),
                budget,
            );
            return Err(BootfsError::PageHashMismatch);
        }
        Ok(&page_bytes[..valid_len])
    }

    /// Fault a page directly from an in-memory early bootfs slice, verifying BLAKE3 first!
    pub fn fault_page_from_image(
        &mut self,
        obj: &SealedBootfsObject,
        page_index: u32,
        image: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<[u8; BOOTFS_PAGE_SIZE], BootfsError> {
        let e = self
            .entries
            .as_slice()
            .get(obj.entry_index as usize)
            .ok_or(BootfsError::FileNotFound)?;
        if e.file_hash != obj.file_hash
            || e.body_offset != obj.body_offset
            || e.body_len != obj.body_len
            || e.page_count != obj.page_count
            || e.mode != obj.mode
        {
            return Err(BootfsError::FileNotFound);
        }
        if page_index >= e.page_count {
            return Err(BootfsError::PageOutOfRange);
        }
        let off = (e.body_offset as usize) + (page_index as usize) * BOOTFS_PAGE_SIZE;
        let slice = image
            .get(off..off + BOOTFS_PAGE_SIZE)
            .ok_or(BootfsError::MalformedOffset)?;
        let mut page = [0u8; BOOTFS_PAGE_SIZE];
        page.copy_from_slice(slice);
        let _verified = self.verify_and_fault_page(obj, page_index, &page, budget)?;
        Ok(page)
    }

    /// Independent W^X, table monotonicity, and evidence-accounting audit (`STO.02`, `fos-gmu0o.19`).
    pub fn verify_wx_audit(&self) -> Result<(), BootfsError> {
        for e in self.entries.as_slice() {
            if (e.mode & MODE_WRITE) != 0 || (e.mode & (MODE_READ | MODE_EXEC)) == 0 {
                return Err(BootfsError::InvariantViolation("bootfs entry violated W^X"));
            }
            if !e.body_offset.is_multiple_of(BOOTFS_PAGE_SIZE as u64) {
                return Err(BootfsError::InvariantViolation("unaligned bootfs body"));
            }
        }
        let mut prev_seq = 0u64;
        for ev in self.evidence.as_slice() {
            if ev.seq <= prev_seq || ev.seq >= self.next_evidence_seq {
                return Err(BootfsError::InvariantViolation(
                    "bootfs evidence sequence numbers are non-monotonic or out of bounds",
                ));
            }
            prev_seq = ev.seq;
        }
        let accounted = (self.evidence.len() as u64).saturating_add(self.lost_evidence.total());
        if accounted != self.next_evidence_seq.saturating_sub(1) {
            return Err(BootfsError::InvariantViolation(
                "bootfs evidence records plus lost counters do not match sequence counter",
            ));
        }
        Ok(())
    }
}
