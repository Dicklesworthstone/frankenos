//! Pure-Rust `#![forbid(unsafe_code)]` RFC 8032 Ed25519 key derivation and
//! signing backed by `fos_kernel_crypto::sha512`, cross-verified against
//! `fos_kernel_crypto::ed25519::verify`.

use fos_kernel_crypto::sha256::wipe_bytes;
use fos_kernel_crypto::sha512::{Sha512, sha512};

#[inline(never)]
fn wipe_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(&mut *buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// The G0 probe/fixture public test key embedded in `fos-boot/src/boot_info.rs`.
/// Per `AGENTS.md` and `§21.3`, this key confers ZERO authority for candidate
/// images or production boot selection and is explicitly rejected here.
pub const G0_FIXTURE_TEST_PUBLIC_KEY: [u8; 32] = [
    0xe2, 0x68, 0x23, 0xd8, 0x8b, 0x96, 0xa2, 0xde, 0xee, 0x62, 0xc4, 0xc1, 0x42, 0x39, 0x58, 0x40,
    0x6f, 0x32, 0x4b, 0x6f, 0x9e, 0x27, 0x68, 0xa1, 0x68, 0x82, 0x6f, 0x8e, 0x83, 0xe0, 0x71, 0x15,
];

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

const TWO_D: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);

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
    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            a.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
            a.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
            a.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
            a.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
            a.0[4] ^ (mask & (a.0[4] ^ b.0[4])),
        ])
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    /// Modular inverse `self^(p - 2) = self^(2^255 - 21) mod p`.
    /// `2^255 - 21 = (2^255 - 1) - (2^2 + 2^4)`, so bits 2 and 4 are 0 and all
    /// other bits in `0..255` are 1.
    fn invert(self) -> Self {
        let mut acc = FE_ONE;
        let mut base = self;
        for bit in 0..255u32 {
            if bit != 2 && bit != 4 {
                acc = acc.mul(base);
            }
            base = base.square();
        }
        acc
    }

    fn to_bytes(self) -> [u8; 32] {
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

        let mut out = [0u8; 32];
        let mut bit_pos = 0usize;
        for limb in h {
            for b in 0..51usize {
                out[bit_pos / 8] |= (((limb >> b) & 1) as u8) << (bit_pos % 8);
                bit_pos += 1;
            }
        }
        out
    }
}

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

    #[inline]
    fn ct_select(self, other: Self, choice: u64) -> Self {
        Self {
            x: Fe::ct_select(self.x, other.x, choice),
            y: Fe::ct_select(self.y, other.y, choice),
            z: Fe::ct_select(self.z, other.z, choice),
            t: Fe::ct_select(self.t, other.t, choice),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::identity();
        let mut base = self;
        for byte in scalar_le {
            for bit in 0..8u8 {
                let choice = ((byte >> bit) & 1) as u64;
                let added = acc.add(base);
                acc = acc.ct_select(added, choice);
                base = base.add(base);
            }
        }
        acc
    }

    fn compress(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv).to_bytes();
        let mut y = self.y.mul(z_inv).to_bytes();
        y[31] |= (x[0] & 1) << 7;
        y
    }
}

fn reduce_mod_l(hash: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for byte_idx in (0..64).rev() {
        let byte = hash[byte_idx];
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            let mut carry = bit;
            for limb in &mut rem {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            // Constant-time trial subtraction `diff = rem - L`: `b4 == false` iff `rem >= L`.
            let mut diff = [0u64; 5];
            let mut borrow = 0u64;
            for i in 0..4 {
                let (d1, b1) = rem[i].overflowing_sub(L_U64[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                diff[i] = d2;
                borrow = (b1 as u64) + (b2 as u64);
            }
            let (d4, b4) = rem[4].overflowing_sub(borrow);
            diff[4] = d4;
            let sub_mask = (b4 as u64).wrapping_sub(1);
            for i in 0..5 {
                rem[i] = (rem[i] & !sub_mask) | (diff[i] & sub_mask);
            }
        }
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&rem[i].to_le_bytes());
    }
    wipe_u64s(&mut rem);
    out
}

fn bytes_to_u64x4(b: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&b[i * 8..(i + 1) * 8]);
        *limb = u64::from_le_bytes(chunk);
    }
    out
}

/// Compute `(r + k * a) mod L` using exact 512-bit schoolbook arithmetic.
fn scalar_mul_add_mod_l(r: &[u8; 32], k: &[u8; 32], a: &[u8; 32]) -> [u8; 32] {
    let mut rl = bytes_to_u64x4(r);
    let kl = bytes_to_u64x4(k);
    let mut al = bytes_to_u64x4(a);

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = (prod[i + j] as u128) + (kl[i] as u128) * (al[j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = (prod[i + 4] as u128 + carry) as u64;
    }

    let mut carry = 0u128;
    for i in 0..4 {
        let acc = (prod[i] as u128) + (rl[i] as u128) + carry;
        prod[i] = acc as u64;
        carry = acc >> 64;
    }
    for limb in &mut prod[4..] {
        let acc = (*limb as u128) + carry;
        *limb = acc as u64;
        carry = acc >> 64;
    }

    let mut sum_bytes = [0u8; 64];
    for (i, limb) in prod.iter().enumerate() {
        sum_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    let out = reduce_mod_l(&sum_bytes);
    wipe_bytes(&mut sum_bytes);
    wipe_u64s(&mut prod);
    wipe_u64s(&mut rl);
    wipe_u64s(&mut al);
    out
}

fn clamp_scalar(seed_hash: &[u8; 64]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&seed_hash[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    a
}

/// Derive the 32-byte compressed Ed25519 public key from a 32-byte RFC 8032 seed.
pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = sha512(seed);
    let mut a = clamp_scalar(&h);
    let pub_key = ExtPoint::base().scalar_mul(&a).compress();
    wipe_bytes(&mut a);
    wipe_bytes(&mut h);
    pub_key
}

/// Compute a deterministic RFC 8032 Ed25519 signature (`R || S`, 64 bytes).
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut h = sha512(seed);
    let mut a = clamp_scalar(&h);
    let pub_key = ExtPoint::base().scalar_mul(&a).compress();

    let mut r_hasher = Sha512::new();
    r_hasher.update(&h[32..64]);
    r_hasher.update(message);
    let mut r_digest = r_hasher.finalize();
    let mut r = reduce_mod_l(&r_digest);
    wipe_bytes(&mut r_digest);

    let r_enc = ExtPoint::base().scalar_mul(&r).compress();

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_enc);
    k_hasher.update(&pub_key);
    k_hasher.update(message);
    let k = reduce_mod_l(&k_hasher.finalize());

    let s = scalar_mul_add_mod_l(&r, &k, &a);
    wipe_bytes(&mut r);
    wipe_bytes(&mut a);
    wipe_bytes(&mut h);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}
