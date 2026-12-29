//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation RFC 7748
//! X25519 Montgomery ladder over `GF(2^255 - 19)` for RFC 9180 HPKE DHKEM.

use core::fmt;

use crate::sha256::{ct_is_zero, wipe_bytes, wipe_u64s};

pub const KEY_LEN: usize = 32;

const MASK51: u64 = (1u64 << 51) - 1;
// RFC 7748 §5 constant: a24 = (486662 - 2) / 4 = 121665
const A24: u128 = 121_665;

/// RFC 7748 §5 X25519 basepoint `u = 9`.
pub const BASEPOINT: [u8; KEY_LEN] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum X25519Error {
    /// RFC 7748 §6.1 / RFC 9180 §7.1.4: all-zero shared secret from low-order point.
    LowOrderPoint,
}

impl fmt::Display for X25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LowOrderPoint => "X25519LowOrderPoint",
        })
    }
}

/// Field element modulo `p = 2^255 - 19` in radix `2^51` (`5 x 51 = 255` bits).
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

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
    fn mul_a24(self) -> Self {
        let mask = MASK51 as u128;
        let mut t0 = (self.0[0] as u128) * A24;
        let mut t1 = (self.0[1] as u128) * A24;
        let mut t2 = (self.0[2] as u128) * A24;
        let mut t3 = (self.0[3] as u128) * A24;
        let mut t4 = (self.0[4] as u128) * A24;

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

    #[inline]
    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Constant-time Fermat inversion `self^(p - 2) = self^(2^255 - 21) mod p`.
    fn invert(self) -> Self {
        let t0 = self.square();
        let t1 = t0.square().square();
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.square();
        let t5 = t2.mul(t4);
        let t6 = t5.pow2k(5);
        let t7 = t6.mul(t5);
        let t8 = t7.pow2k(10);
        let t9 = t8.mul(t7);
        let t10 = t9.pow2k(20);
        let t11 = t10.mul(t9);
        let t12 = t11.pow2k(10);
        let t13 = t12.mul(t7);
        let t14 = t13.pow2k(50);
        let t15 = t14.mul(t13);
        let t16 = t15.pow2k(100);
        let t17 = t16.mul(t15);
        let t18 = t17.pow2k(50);
        let t19 = t18.mul(t13);
        let t20 = t19.pow2k(5);
        t20.mul(t3)
    }

    /// Constant-time conditional swap: swaps `a` and `b` iff `swap == 1`.
    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(core::hint::black_box(swap & 1));
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }

    /// RFC 7748 §5 u-coordinate decoding: masks bit 255 and reduces any value
    /// in `[0, 2^255 - 1]` modulo `p = 2^255 - 19` (accepting non-canonical `u >= p`).
    fn from_bytes_rfc7748(bytes: &[u8; KEY_LEN]) -> Self {
        let mut clean = *bytes;
        clean[31] &= 0x7f;

        let load64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                clean[off],
                clean[off + 1],
                clean[off + 2],
                clean[off + 3],
                clean[off + 4],
                clean[off + 5],
                clean[off + 6],
                clean[off + 7],
            ])
        };

        let h0 = load64(0) & MASK51;
        let h1 = (load64(6) >> 3) & MASK51;
        let h2 = (load64(12) >> 6) & MASK51;
        let h3 = (load64(19) >> 1) & MASK51;
        let h4 = (load64(24) >> 12) & MASK51;
        Self::reduce([h0, h1, h2, h3, h4])
    }

    /// Constant-time canonical little-endian serialization into `[0, p - 1]`.
    fn to_bytes(self) -> [u8; KEY_LEN] {
        let mut h = Self::reduce(self.0).0;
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

        // Constant-time conditional subtraction of p = 2^255 - 19.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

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

        let mut out = [0u8; KEY_LEN];
        let mut bit_pos = 0usize;
        for limb in h {
            for b in 0..51usize {
                let bit = ((limb >> b) & 1) as u8;
                out[bit_pos / 8] |= bit << (bit_pos % 8);
                bit_pos += 1;
            }
        }
        out
    }
}

/// Raw RFC 7748 §5 X25519 scalar multiplication (including scalar clamping).
///
/// Prefer [`diffie_hellman`] for key agreement so low-order all-zero outputs are
/// rejected per RFC 7748 §6.1 / RFC 9180 §7.1.4.
pub fn x25519_raw(scalar: &[u8; KEY_LEN], u_coord: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes_rfc7748(u_coord);
    let mut x_2 = FE_ONE;
    let mut z_2 = FE_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FE_ONE;
    let mut swap = 0u64;

    for t in (0..255usize).rev() {
        let k_t = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub(z_2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);
    wipe_bytes(&mut k);

    let mut inv = z_2.invert();
    let mut prod = x_2.mul(inv);
    let out = prod.to_bytes();
    wipe_u64s(&mut x_2.0);
    wipe_u64s(&mut z_2.0);
    wipe_u64s(&mut x_3.0);
    wipe_u64s(&mut z_3.0);
    wipe_u64s(&mut inv.0);
    wipe_u64s(&mut prod.0);
    out
}

/// Derive the X25519 public key `X25519(secret, 9)`.
pub fn public_key(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    x25519_raw(secret, &BASEPOINT)
}

/// RFC 7748 §6.1 X25519 Diffie-Hellman key agreement, rejecting all-zero
/// low-order shared secrets in constant time.
pub fn diffie_hellman(
    secret: &[u8; KEY_LEN],
    peer_public: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], X25519Error> {
    let mut shared = x25519_raw(secret, peer_public);
    if ct_is_zero(&shared) {
        wipe_bytes(&mut shared);
        Err(X25519Error::LowOrderPoint)
    } else {
        Ok(shared)
    }
}
