//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation FIPS 180-4
//! SHA-256, RFC 2104 HMAC-SHA256, and RFC 5869 HKDF-SHA256 primitives, plus
//! constant-time comparison and safe-Rust secret wiping helpers.

use core::fmt;

pub const DIGEST_LEN: usize = 32;
pub const BLOCK_LEN: usize = 64;

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Constant-time byte-slice equality (returns `false` immediately only on length mismatch).
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time all-zero check for secret keys, nonces, and wiped buffers.
#[inline]
pub fn ct_is_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

/// Safe-Rust secret overwrite helper.
///
/// Honest non-claim boundary: under `#![forbid(unsafe_code)]`, safe Rust cannot
/// issue `core::ptr::write_volatile` or an inline compiler barrier. This helper
/// zeroes the buffer in place, passes it through `core::hint::black_box`, and
/// issues an atomic `SeqCst` compiler fence; hard dead-store-elimination
/// guarantees for live kernel frames live in the ledgered `fos-sys-mem`
/// boundary crate (Doctrine #1).
#[inline(never)]
pub fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&mut *buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
pub(crate) fn wipe_u32s(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(&mut *buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
pub(crate) fn wipe_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(&mut *buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; BLOCK_LEN],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: IV,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (slot, chunk) in w[..16].iter_mut().zip(chunks) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
        wipe_u32s(&mut w);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (BLOCK_LEN - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == BLOCK_LEN {
                Self::compress(&mut self.state, &self.block);
                wipe_bytes(&mut self.block);
                self.block_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<BLOCK_LEN>();
        for blk in chunks {
            Self::compress(&mut self.state, blk);
        }
        if !rem.is_empty() {
            self.block[..rem.len()].copy_from_slice(rem);
            self.block_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > BLOCK_LEN - 8 {
            self.block[self.block_len..BLOCK_LEN].fill(0);
            Self::compress(&mut self.state, &self.block);
            self.block.fill(0);
        } else {
            self.block[self.block_len..BLOCK_LEN - 8].fill(0);
        }

        self.block[BLOCK_LEN - 8..BLOCK_LEN].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.block);

        let mut out = [0u8; DIGEST_LEN];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        wipe_bytes(&mut self.block);
        wipe_u32s(&mut self.state);
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.block);
        wipe_u32s(&mut self.state);
        self.block_len = 0;
    }
}

pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Streaming RFC 2104 HMAC-SHA256 with zero heap allocation.
pub struct HmacSha256 {
    inner: Sha256,
    outer_pad: [u8; BLOCK_LEN],
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let mut digest = sha256(key);
            key_block[..DIGEST_LEN].copy_from_slice(&digest);
            wipe_bytes(&mut digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut inner_pad = [0x36u8; BLOCK_LEN];
        let mut outer_pad = [0x5cu8; BLOCK_LEN];
        for i in 0..BLOCK_LEN {
            inner_pad[i] ^= key_block[i];
            outer_pad[i] ^= key_block[i];
        }
        wipe_bytes(&mut key_block);

        let mut inner = Sha256::new();
        inner.update(&inner_pad);
        wipe_bytes(&mut inner_pad);

        Self { inner, outer_pad }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let mut inner_hash = self.inner.clone().finalize();
        let mut outer = Sha256::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_hash);
        wipe_bytes(&mut inner_hash);
        wipe_bytes(&mut self.outer_pad);
        outer.finalize()
    }
}

impl Drop for HmacSha256 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.outer_pad);
        wipe_bytes(&mut self.inner.block);
        wipe_u32s(&mut self.inner.state);
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HkdfError {
    OutputTooLong,
}

impl fmt::Display for HkdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutputTooLong => "HkdfOutputTooLong",
        })
    }
}

/// RFC 5869 §2.2 HKDF-Extract with SHA-256 (multi-slice IKM for zero-alloc callers).
pub fn hkdf_extract_slices(salt: &[u8], ikm_slices: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let zero_salt = [0u8; DIGEST_LEN];
    let effective_salt = if salt.is_empty() { &zero_salt } else { salt };
    let mut mac = HmacSha256::new(effective_salt);
    for slice in ikm_slices {
        mac.update(slice);
    }
    mac.finalize()
}

/// RFC 5869 §2.2 HKDF-Extract with SHA-256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; DIGEST_LEN] {
    hkdf_extract_slices(salt, &[ikm])
}

/// RFC 5869 §2.3 HKDF-Expand with SHA-256 into a caller-supplied slice
/// (multi-slice info for zero-alloc HPKE `LabeledExpand`).
pub fn hkdf_expand_slices(
    prk: &[u8; DIGEST_LEN],
    info_slices: &[&[u8]],
    out: &mut [u8],
) -> Result<(), HkdfError> {
    if out.len() > 255 * DIGEST_LEN {
        return Err(HkdfError::OutputTooLong);
    }
    let mut prev = [0u8; DIGEST_LEN];
    let mut has_prev = false;
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < out.len() {
        let mut mac = HmacSha256::new(prk);
        if has_prev {
            mac.update(&prev);
        }
        for slice in info_slices {
            mac.update(slice);
        }
        mac.update(&[counter]);
        prev = mac.finalize();
        has_prev = true;

        let take = (out.len() - written).min(DIGEST_LEN);
        out[written..written + take].copy_from_slice(&prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
    wipe_bytes(&mut prev);
    Ok(())
}

/// RFC 5869 §2.3 HKDF-Expand with SHA-256.
pub fn hkdf_expand(prk: &[u8; DIGEST_LEN], info: &[u8], out: &mut [u8]) -> Result<(), HkdfError> {
    hkdf_expand_slices(prk, &[info], out)
}
