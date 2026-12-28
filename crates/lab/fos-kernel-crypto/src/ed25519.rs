//! Pure `#![no_std]`, `#![forbid(unsafe_code)]` strict RFC 8032 Ed25519 signature
//! verification over `GF(2^255 - 19)` and extended twisted Edwards coordinates.

use core::fmt;

use crate::sha256::ct_eq;
use crate::sha512::Sha512;

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element modulo `p = 2^255 - 19` in radix `2^51` (`5 x 51 = 255` bits).
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

// RFC 8032 §5.1 curve and field constants modulo p = 2^255 - 19:
// d = -121665 / 121666 mod p
const D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);
// 2 * d mod p
const TWO_D: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);
// sqrt(-1) = 2^((p - 1) / 4) mod p
const SQRT_M1: Fe = Fe([
    0x61b274a0ea0b0,
    0x0d5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
]);
// Base point B = (BX, BY) with BY = 4/5 mod p and positive (even) BX.
const BX: Fe = Fe([
    0x62d608f25d51a,
    0x412a4b4f6592a,
    0x75b7171a4b31d,
    0x1ff60527118fe,
    0x216936d3cd6e5,
]);
const BY: Fe = Fe([
    0x6666666666658,
    0x4cccccccccccc,
    0x1999999999999,
    0x3333333333333,
    0x6666666666666,
]);

// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian u64 limbs).
const L_U64: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

impl Fe {
    #[inline]
    fn reduce(mut h: [u64; 5]) -> Self {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        Fe(h)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p so every limb subtraction stays non-negative for reduced inputs (< 2^52).
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PN: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce([
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_PN) - rhs.0[1],
            (self.0[2] + TWO_PN) - rhs.0[2],
            (self.0[3] + TWO_PN) - rhs.0[3],
            (self.0[4] + TWO_PN) - rhs.0[4],
        ])
    }

    #[inline]
    fn neg(self) -> Self {
        FE_ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        let mut c = t0 >> 51;
        t0 &= mask;
        t1 += c;
        c = t1 >> 51;
        t1 &= mask;
        t2 += c;
        c = t2 >> 51;
        t2 &= mask;
        t3 += c;
        c = t3 >> 51;
        t3 &= mask;
        t4 += c;
        c = t4 >> 51;
        t4 &= mask;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= mask;
        t1 += c;

        Fe([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow_22523(self) -> Self {
        // Binary representation of 2^252 - 3 (bits 0..252): bit 1 is 0, all others are 1.
        let mut acc = FE_ONE;
        let mut base = self;
        for bit in 0..252u32 {
            if bit != 1 {
                acc = acc.mul(base);
            }
            base = base.square();
        }
        acc
    }

    fn to_bytes(self) -> [u8; 32] {
        // Full carry propagation into canonical [0, p - 1].
        let mut h = Self::reduce(self.0).0;
        // Second carry pass guarantees h[i] <= MASK51 for all i.
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;

        // Conditional subtraction of p = 2^255 - 19: check if h + 19 >= 2^255.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        // q is 0 or 1. If q == 1, add 19 and drop top carry (equivalent to subtracting p).
        h[0] += 19 * q;
        let mut carry = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += carry;
        carry = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += carry;
        carry = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += carry;
        carry = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += carry;
        h[4] &= MASK51;

        // Pack 5 x 51-bit limbs into 32 little-endian bytes.
        let mut out = [0u8; 32];
        let mut bit_pos = 0usize;
        for limb in h {
            for b in 0..51usize {
                if ((limb >> b) & 1) != 0 {
                    out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
                }
                bit_pos += 1;
            }
        }
        out
    }

    /// Decode a 255-bit little-endian integer (with bit 255 cleared) and strictly
    /// reject non-canonical values `>= 2^255 - 19`.
    fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        let mut clean = *bytes;
        clean[31] &= 0x7f;

        // Canonical check: value must be strictly less than p = 2^255 - 19.
        // In little-endian bytes, p is [0xed, 0xff, ..., 0xff, 0x7f].
        let p_bytes: [u8; 32] = [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        let mut is_less = false;
        for i in (0..32).rev() {
            if clean[i] < p_bytes[i] {
                is_less = true;
                break;
            }
            if clean[i] > p_bytes[i] {
                return None;
            }
        }
        if !is_less {
            return None;
        }

        let mut h = [0u64; 5];
        for bit_pos in 0..255usize {
            let bit = ((clean[bit_pos / 8] >> (bit_pos % 8)) & 1) as u64;
            h[bit_pos / 51] |= bit << (bit_pos % 51);
        }
        Some(Fe(h))
    }

    fn eq_canonical(self, rhs: Self) -> bool {
        ct_eq(&self.to_bytes(), &rhs.to_bytes())
    }
}

/// Extended homogeneous twisted Edwards point `(X : Y : Z : T)` where
/// `x = X/Z`, `y = Y/Z`, `xy = T/Z`.
#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    fn identity() -> Self {
        Self {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ONE,
            t: FE_ZERO,
        }
    }

    fn base() -> Self {
        Self {
            x: BX,
            y: BY,
            z: FE_ONE,
            t: BX.mul(BY),
        }
    }

    /// Unified complete point addition on Ed25519 (RFC 8032 §5.1.4).
    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(TWO_D).mul(other.t);
        let d = self.z.add(self.z).mul(other.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::identity();
        let mut base = self;
        for byte in scalar_le {
            for bit in 0..8u8 {
                if ((byte >> bit) & 1) != 0 {
                    acc = acc.add(base);
                }
                base = base.add(base);
            }
        }
        acc
    }

    fn equals(self, other: Self) -> bool {
        self.x.mul(other.z).eq_canonical(other.x.mul(self.z))
            && self.y.mul(other.z).eq_canonical(other.y.mul(self.z))
    }

    /// Return `true` iff `self` lies in the 8-torsion subgroup `E[8]` (`[8]P == O`).
    fn is_small_order(self) -> bool {
        let p2 = self.add(self);
        let p4 = p2.add(p2);
        let p8 = p4.add(p4);
        p8.equals(Self::identity())
    }

    /// Strict RFC 8032 §5.1.3 point decompression.
    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let y = Fe::from_bytes_canonical(bytes)?;
        let y2 = y.square();
        let u = y2.sub(FE_ONE);
        let v = D.mul(y2).add(FE_ONE);

        let v2 = v.square();
        let v3 = v2.mul(v);
        let v7 = v3.square().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow_22523());

        let vx2 = v.mul(x.square());
        if !vx2.eq_canonical(u) {
            if vx2.eq_canonical(u.neg()) {
                x = x.mul(SQRT_M1);
            } else {
                return None;
            }
        }

        let x_bytes = x.to_bytes();
        let x_is_zero = x_bytes.iter().all(|&b| b == 0);
        if x_is_zero && sign == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != sign {
            x = x.neg();
        }

        Some(Self {
            x,
            y,
            z: FE_ONE,
            t: x.mul(y),
        })
    }
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Strictly require `0 <= s < L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let limbs = [
        read_u64_le(s, 0),
        read_u64_le(s, 8),
        read_u64_le(s, 16),
        read_u64_le(s, 24),
    ];
    for i in (0..4).rev() {
        if limbs[i] < L_U64[i] {
            return true;
        }
        if limbs[i] > L_U64[i] {
            return false;
        }
    }
    false
}

/// Exact 512-bit little-endian integer reduction modulo `L`.
fn reduce_mod_l(hash: &[u8; 64]) -> [u8; 32] {
    // Bit-by-bit shift-and-subtract modulo L (253-bit modulus fits in 4 u64 limbs + 1 carry bit).
    let mut rem = [0u64; 5];
    for byte_idx in (0..64).rev() {
        let byte = hash[byte_idx];
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            // rem = (rem << 1) | bit
            let mut carry = bit;
            for limb in &mut rem {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            // If rem >= L, subtract L.
            let ge = if rem[4] > 0 {
                true
            } else {
                let mut is_ge = true;
                for i in (0..4).rev() {
                    if rem[i] > L_U64[i] {
                        is_ge = true;
                        break;
                    }
                    if rem[i] < L_U64[i] {
                        is_ge = false;
                        break;
                    }
                }
                is_ge
            };
            if ge {
                let mut borrow = 0u64;
                for i in 0..4 {
                    let (d1, b1) = rem[i].overflowing_sub(L_U64[i]);
                    let (d2, b2) = d1.overflowing_sub(borrow);
                    rem[i] = d2;
                    borrow = (b1 as u64) + (b2 as u64);
                }
                rem[4] = rem[4].wrapping_sub(borrow);
            }
        }
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&rem[i].to_le_bytes());
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    InvalidPublicKey,
    NonCanonicalScalar,
    InvalidSignaturePoint,
    SignatureMismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKey => "InvalidPublicKey",
            Self::NonCanonicalScalar => "NonCanonicalScalar",
            Self::InvalidSignaturePoint => "InvalidSignaturePoint",
            Self::SignatureMismatch => "SignatureMismatch",
        })
    }
}

/// Strictly verify an RFC 8032 Ed25519 signature (`[S]B == R + [k]A`).
pub fn verify(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), VerifyError> {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);

    if !scalar_is_canonical(&s_bytes) {
        return Err(VerifyError::NonCanonicalScalar);
    }
    let a_point = ExtPoint::decompress(public_key).ok_or(VerifyError::InvalidPublicKey)?;
    if a_point.is_small_order() {
        return Err(VerifyError::InvalidPublicKey);
    }
    let r_point = ExtPoint::decompress(&r_bytes).ok_or(VerifyError::InvalidSignaturePoint)?;
    if r_point.is_small_order() {
        return Err(VerifyError::InvalidSignaturePoint);
    }

    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let k = reduce_mod_l(&hasher.finalize());

    let lhs = ExtPoint::base().scalar_mul(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul(&k));
    if lhs.equals(rhs) {
        Ok(())
    } else {
        Err(VerifyError::SignatureMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Here a borrow runs on through whole words. No digest that anybody can find does that, so
    /// signatures cannot test it.
    #[test]
    fn reducing_borrows_through_whole_words() {
        const ONES: u64 = u64::MAX;
        for rest in [[0; 4], [ONES, ONES, 0, 0], [ONES, ONES, ONES, 0]] {
            let (mut sum, mut wanted, mut carry) = ([0; 64], [0; 32], 0);
            for i in 0..4 {
                let word = u128::from(L_U64[i]) + u128::from(rest[i]) + carry;
                carry = word >> 64;
                sum[i * 8..][..8].copy_from_slice(&(word as u64).to_le_bytes());
                wanted[i * 8..][..8].copy_from_slice(&rest[i].to_le_bytes());
            }
            assert_eq!(reduce_mod_l(&sum), wanted);
        }
    }
}
