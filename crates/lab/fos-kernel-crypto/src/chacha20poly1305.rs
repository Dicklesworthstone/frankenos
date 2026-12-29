//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation RFC 8439
//! ChaCha20, Poly1305, and AEAD_CHACHA20_POLY1305 scalar reference primitives
//! (Plan §6.10, §19.6, §31.5, §32.5).

use core::fmt;

use crate::sha256::{ct_eq, wipe_bytes, wipe_u32s, wipe_u64s};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AeadError {
    MessageTooLong,
    AuthenticationFailed,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MessageTooLong => "AeadMessageTooLong",
            Self::AuthenticationFailed => "AeadAuthenticationFailed",
        })
    }
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// RFC 8439 §2.3 ChaCha20 block function.
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let mut initial = [
        CHACHA_CONSTANTS[0],
        CHACHA_CONSTANTS[1],
        CHACHA_CONSTANTS[2],
        CHACHA_CONSTANTS[3],
        read_u32_le(key, 0),
        read_u32_le(key, 4),
        read_u32_le(key, 8),
        read_u32_le(key, 12),
        read_u32_le(key, 16),
        read_u32_le(key, 20),
        read_u32_le(key, 24),
        read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0),
        read_u32_le(nonce, 4),
        read_u32_le(nonce, 8),
    ];

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    wipe_u32s(&mut working);
    wipe_u32s(&mut initial);
    out
}

/// RFC 8439 §2.4 ChaCha20 XOR stream cipher, rejecting 32-bit block-counter wrap.
pub fn chacha20_xor(
    key: &[u8; KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) -> Result<(), AeadError> {
    if data.is_empty() {
        return Ok(());
    }
    let blocks_needed = (data.len() as u64).div_ceil(64);
    let max_blocks = (u32::MAX as u64) - (initial_counter as u64) + 1;
    if blocks_needed > max_blocks {
        return Err(AeadError::MessageTooLong);
    }

    let mut counter = initial_counter;
    let mut off = 0usize;
    while off < data.len() {
        let mut keystream = chacha20_block(key, counter, nonce);
        let take = (data.len() - off).min(64);
        for i in 0..take {
            data[off + i] ^= keystream[i];
        }
        wipe_bytes(&mut keystream);
        off += take;
        if off < data.len() {
            counter = counter.checked_add(1).ok_or(AeadError::MessageTooLong)?;
        }
    }
    Ok(())
}

/// Streaming RFC 8439 §2.5 Poly1305 authenticator in radix `2^26` (`5 x 26 = 130` bits).
pub struct Poly1305 {
    r: [u64; 5],
    s5: [u64; 4],
    pad: [u8; 16],
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

const MASK26: u64 = (1u64 << 26) - 1;

impl Poly1305 {
    pub fn new(one_time_key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&one_time_key[..16]);
        // RFC 8439 §2.5 clamping:
        r_bytes[3] &= 0x0f;
        r_bytes[7] &= 0x0f;
        r_bytes[11] &= 0x0f;
        r_bytes[15] &= 0x0f;
        r_bytes[4] &= 0xfc;
        r_bytes[8] &= 0xfc;
        r_bytes[12] &= 0xfc;

        let t0 = read_u32_le(&r_bytes, 0) as u64;
        let t1 = read_u32_le(&r_bytes, 4) as u64;
        let t2 = read_u32_le(&r_bytes, 8) as u64;
        let t3 = read_u32_le(&r_bytes, 12) as u64;

        let r0 = t0 & MASK26;
        let r1 = ((t0 >> 26) | (t1 << 6)) & MASK26;
        let r2 = ((t1 >> 20) | (t2 << 12)) & MASK26;
        let r3 = ((t2 >> 14) | (t3 << 18)) & MASK26;
        let r4 = (t3 >> 8) & MASK26;
        wipe_bytes(&mut r_bytes);

        let mut pad = [0u8; 16];
        pad.copy_from_slice(&one_time_key[16..32]);

        Self {
            r: [r0, r1, r2, r3, r4],
            s5: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            pad,
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = read_u32_le(block, 0) as u64;
        let t1 = read_u32_le(block, 4) as u64;
        let t2 = read_u32_le(block, 8) as u64;
        let t3 = read_u32_le(block, 12) as u64;

        let h0 = self.h[0] + (t0 & MASK26);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & MASK26);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & MASK26);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & MASK26);
        let h4 = self.h[4] + (t3 >> 8) + hibit;

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s5;

        // Every product fits easily in u64 (max ~5 * 2^27 * 2^26 * 5 < 2^59 < 2^64).
        let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        d0 &= MASK26;
        d1 += c;
        c = d1 >> 26;
        d1 &= MASK26;
        d2 += c;
        c = d2 >> 26;
        d2 &= MASK26;
        d3 += c;
        c = d3 >> 26;
        d3 &= MASK26;
        d4 += c;
        c = d4 >> 26;
        d4 &= MASK26;
        d0 += c * 5;
        c = d0 >> 26;
        d0 &= MASK26;
        d1 += c;

        self.h = [d0, d1, d2, d3, d4];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let mut blk = self.buf;
                self.process_block(&blk, 1u64 << 24);
                wipe_bytes(&mut blk);
                wipe_bytes(&mut self.buf);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<16>();
        for blk in chunks {
            self.process_block(blk, 1u64 << 24);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Append zero padding to the next 16-byte boundary (RFC 8439 §2.8 `pad16`).
    pub fn pad_to_16(&mut self) {
        if self.buf_len > 0 {
            const ZEROS: [u8; 16] = [0u8; 16];
            let rem = 16 - self.buf_len;
            self.update(&ZEROS[..rem]);
        }
    }

    pub fn finalize(mut self) -> [u8; TAG_LEN] {
        if self.buf_len > 0 {
            let mut last = [0u8; 16];
            last[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            last[self.buf_len] = 1;
            self.process_block(&last, 0);
            wipe_bytes(&mut last);
            self.buf_len = 0;
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        // Full carry propagation
        let mut c = h1 >> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;

        // Constant-time conditional subtraction of p = 2^130 - 5:
        // Compute g = h + 5 - 2^130; if no borrow (bit 63 == 0), select g else h.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= MASK26;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= MASK26;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= MASK26;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= MASK26;
        let g4 = (h4 + c).wrapping_sub(1u64 << 26);

        let mask = core::hint::black_box(g4 >> 63).wrapping_sub(1);
        let inv_mask = !mask;
        h0 = (h0 & inv_mask) | (g0 & mask);
        h1 = (h1 & inv_mask) | (g1 & mask);
        h2 = (h2 & inv_mask) | (g2 & mask);
        h3 = (h3 & inv_mask) | (g3 & mask);
        h4 = (h4 & inv_mask) | (g4 & mask);

        // Assemble low 128 bits of h and add pad modulo 2^128.
        let h_u128 = (h0 as u128)
            | ((h1 as u128) << 26)
            | ((h2 as u128) << 52)
            | ((h3 as u128) << 78)
            | ((h4 as u128) << 104);
        let pad_u128 = u128::from_le_bytes(self.pad);
        let tag = h_u128.wrapping_add(pad_u128).to_le_bytes();

        wipe_bytes(&mut self.pad);
        wipe_bytes(&mut self.buf);
        wipe_u64s(&mut self.r);
        wipe_u64s(&mut self.s5);
        wipe_u64s(&mut self.h);
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.pad);
        wipe_bytes(&mut self.buf);
        wipe_u64s(&mut self.r);
        wipe_u64s(&mut self.s5);
        wipe_u64s(&mut self.h);
        self.buf_len = 0;
    }
}

pub fn poly1305_mac(one_time_key: &[u8; 32], message: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = Poly1305::new(one_time_key);
    mac.update(message);
    mac.finalize()
}

fn validate_aad_len(aad_slices: &[&[u8]]) -> Result<u64, AeadError> {
    let mut aad_len = 0u64;
    for slice in aad_slices {
        aad_len = aad_len
            .checked_add(slice.len() as u64)
            .ok_or(AeadError::MessageTooLong)?;
    }
    Ok(aad_len)
}

fn compute_aead_tag(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad_slices: &[&[u8]],
    ciphertext: &[u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    let aad_len = validate_aad_len(aad_slices)?;

    let mut otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    wipe_bytes(&mut otk_block);

    let mut mac = Poly1305::new(&otk);
    wipe_bytes(&mut otk);

    for slice in aad_slices {
        mac.update(slice);
    }
    mac.pad_to_16();

    mac.update(ciphertext);
    mac.pad_to_16();

    mac.update(&aad_len.to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    Ok(mac.finalize())
}

/// RFC 8439 §2.8 AEAD_CHACHA20_POLY1305 in-place encryption with multi-slice AAD.
pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad_slices: &[&[u8]],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    let _ = validate_aad_len(aad_slices)?;
    chacha20_xor(key, 1, nonce, buffer)?;
    compute_aead_tag(key, nonce, aad_slices, buffer)
}

/// RFC 8439 §2.8 AEAD_CHACHA20_POLY1305 in-place authenticated decryption.
///
/// Verifies the 16-byte Poly1305 tag in constant time BEFORE decrypting.
/// On authentication failure, wipes `buffer` to zeroes and never releases
/// unverified plaintext.
pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad_slices: &[&[u8]],
    buffer: &mut [u8],
    expected_tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let computed_tag = match compute_aead_tag(key, nonce, aad_slices, buffer) {
        Ok(tag) => tag,
        Err(err) => {
            wipe_bytes(buffer);
            return Err(err);
        }
    };
    if !ct_eq(&computed_tag, expected_tag) {
        wipe_bytes(buffer);
        return Err(AeadError::AuthenticationFailed);
    }
    if let Err(err) = chacha20_xor(key, 1, nonce, buffer) {
        wipe_bytes(buffer);
        return Err(err);
    }
    Ok(())
}
