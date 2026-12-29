//! The processor's floating-point and vector instructions.
//!
//! Vectors are worked on as two 64-bit halves, one lane at a time. Single-precision arithmetic goes
//! through double precision, which rounds to the same result for every operation but fused
//! multiply-add, and that one is done in its own precision. A signalling NaN is taken for a quiet one.
use crate::cpu::{Cpu, Done, Trap, bit, field, sext};
use crate::memory::Memory;

const BAD: Trap = Trap::Undefined;

#[inline(always)]
const fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}
#[inline(always)]
fn halves(v: u128) -> [u64; 2] {
    [v as u64, (v >> 64) as u64]
}
#[inline(always)]
fn whole(h: [u64; 2]) -> u128 {
    u128::from(h[1]) << 64 | u128::from(h[0])
}

/// Lane `i` of lanes `8 << size` bits wide.
#[inline(always)]
fn lane(v: u128, size: u32, i: u32) -> u64 {
    let bits = 8 << size;
    let at = i * bits;
    halves(v)[(at / 64) as usize & 1] >> (at % 64) & mask(bits)
}
#[inline(always)]
fn put(v: &mut u128, size: u32, i: u32, x: u64) {
    let bits = 8 << size;
    let at = i * bits;
    let mut h = halves(*v);
    let half = &mut h[(at / 64) as usize & 1];
    *half = *half & !(mask(bits) << (at % 64)) | (x & mask(bits)) << (at % 64);
    *v = whole(h);
}

/// `f` on each lane of the low `total` bits. The rest of the result is zero.
#[inline(always)]
fn each3(
    a: u128,
    b: u128,
    d: u128,
    size: u32,
    total: u32,
    f: impl Fn(u64, u64, u64) -> u64,
) -> u128 {
    let bits = 8 << size;
    let m = mask(bits);
    let (a, b, d) = (halves(a), halves(b), halves(d));
    let mut out = [0; 2];
    for at in (0..total).step_by(bits as usize) {
        let (h, s) = ((at / 64) as usize & 1, at % 64);
        out[h] |= (f(a[h] >> s & m, b[h] >> s & m, d[h] >> s & m) & m) << s;
    }
    whole(out)
}
#[inline(always)]
fn each2(a: u128, b: u128, size: u32, total: u32, f: impl Fn(u64, u64) -> u64) -> u128 {
    each3(a, b, 0, size, total, |x, y, _| f(x, y))
}
#[inline(always)]
fn each(a: u128, size: u32, total: u32, f: impl Fn(u64) -> u64) -> u128 {
    each3(a, 0, 0, size, total, |x, _, _| f(x))
}
/// `f` on neighbouring lanes of `b:a`.
fn pairs(a: u128, b: u128, size: u32, total: u32, f: impl Fn(u64, u64) -> u64) -> u128 {
    let n = total / (8 << size);
    let mut out = 0;
    for i in 0..n {
        let (v, j) = if i < n / 2 {
            (a, 2 * i)
        } else {
            (b, 2 * i - n)
        };
        put(&mut out, size, i, f(lane(v, size, j), lane(v, size, j + 1)));
    }
    out
}
/// `v` as a signed or unsigned number of `8 << size` bits.
#[inline(always)]
fn number(v: u64, size: u32, unsigned: bool) -> i128 {
    if unsigned {
        v.into()
    } else {
        (sext(v, 8 << size) as i64).into()
    }
}
/// `v` held to what `8 << size` bits can say.
fn saturate(v: i128, size: u32, unsigned: bool) -> u64 {
    let bits = 8 << size;
    let (low, high) = if unsigned {
        (0, (1 << bits) - 1)
    } else {
        (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
    };
    v.clamp(low, high) as u64
}
#[inline(always)]
fn all(yes: bool) -> u64 {
    if yes { u64::MAX } else { 0 }
}

/* ---------- Floating point ---------- */

/// `size` is 2 for single and 3 for double precision.
#[inline(always)]
fn real(v: u64, size: u32) -> f64 {
    if size == 3 {
        f64::from_bits(v)
    } else {
        f32::from_bits(v as u32).into()
    }
}
/// Every NaN comes out as Arm's default one. The sign and payload that WebAssembly gives a NaN depend
/// on the processor under the browser.
#[inline(always)]
fn bits_of(v: f64, size: u32) -> u64 {
    if v.is_nan() {
        if size == 3 { 0x7FF8 << 48 } else { 0x7FC0_0000 }
    } else if size == 3 {
        v.to_bits()
    } else {
        (v as f32).to_bits().into()
    }
}
fn fused(a: u64, b: u64, c: u64, size: u32) -> u64 {
    let v = if size == 3 {
        f64::from_bits(a).mul_add(f64::from_bits(b), f64::from_bits(c))
    } else {
        let [a, b, c] = [a, b, c].map(|v| f32::from_bits(v as u32));
        a.mul_add(b, c).into()
    };
    bits_of(v, size)
}
/// `FMULX`: a product in which zero times infinity is two.
fn extended_product(a: f64, b: f64) -> f64 {
    if a == 0.0 && b.is_infinite() || a.is_infinite() && b == 0.0 {
        2f64.copysign(a.signum() * b.signum())
    } else {
        a * b
    }
}
fn negate(v: u64, size: u32) -> u64 {
    v ^ 1 << ((8 << size) - 1)
}
fn larger(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        if a.is_sign_positive() { a } else { b }
    } else {
        a.max(b)
    }
}
fn smaller(a: f64, b: f64) -> f64 {
    -larger(-a, -b)
}
/// Rounding modes: 0 nearest even, 1 up, 2 down, 3 to zero, 4 nearest with ties away.
fn round(v: f64, mode: u32) -> f64 {
    match mode {
        0 => v.round_ties_even(),
        1 => v.ceil(),
        2 => v.floor(),
        3 => v.trunc(),
        _ => v.round(),
    }
}
fn to_integer(v: f64, wide: bool, unsigned: bool) -> u64 {
    match (wide, unsigned) {
        (true, true) => v as u64,
        (true, false) => v as i64 as u64,
        (false, true) => (v as u32).into(),
        (false, false) => (v as i32 as u32).into(),
    }
}
/// An integer, divided by `2^fraction`, as a real of `size`.
fn from_integer(v: u64, wide: bool, unsigned: bool, size: u32, fraction: u32) -> u64 {
    let v = match (wide, unsigned) {
        (true, true) => i128::from(v),
        (true, false) => i128::from(v as i64),
        (false, true) => i128::from(v as u32),
        (false, false) => i128::from(v as i32),
    };
    let scale = (-(fraction as f64)).exp2();
    if size == 3 {
        (v as f64 * scale).to_bits()
    } else {
        (v as f32 * scale as f32).to_bits().into()
    }
}
/// The real an 8-bit immediate stands for.
fn immediate(imm: u32, size: u32) -> u64 {
    let (sign, b, low) = (u64::from(imm >> 7), imm >> 6 & 1, u64::from(imm & 0x3F));
    if size == 3 {
        sign << 63 | (if b == 0 { 0x100 } else { 0x0FF }) << 54 | low << 48
    } else {
        sign << 31 | (if b == 0 { 0x20 } else { 0x1F }) << 25 | low << 19
    }
}
fn compare(a: f64, b: f64) -> u8 {
    match a.partial_cmp(&b) {
        None => 0b0011,
        Some(std::cmp::Ordering::Less) => 0b1000,
        Some(std::cmp::Ordering::Equal) => 0b0110,
        Some(std::cmp::Ordering::Greater) => 0b0010,
    }
}
fn half_to_real(h: u16) -> f64 {
    let (sign, exp, frac) = (h >> 15, h >> 10 & 31, f64::from(h & 0x3FF));
    let v = match exp {
        0 => frac * (-24f64).exp2(),
        31 if frac == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        e => (1024.0 + frac) * (f64::from(e) - 25.0).exp2(),
    };
    if sign == 0 { v } else { -v }
}

/* ---------- Decoding ---------- */

pub fn step(c: &mut Cpu, w: u32) -> Done {
    let q = bit(w, 30);
    match (field(w, 31, 29), field(w, 28, 24)) {
        (0 | 4, 0b11110) => scalar(c, w),
        (0, 0b11111) => fused_scalar(c, w),
        (0..=3, 0b01110) => arithmetic(c, w, if q { 128 } else { 64 }),
        (0..=3, 0b01111) => constant(c, w, if q { 128 } else { 64 }),
        (2 | 3, 0b11110) => arithmetic(c, w, 0),
        (2 | 3, 0b11111) => constant(c, w, 0),
        _ => Err(BAD),
    }
}

fn fused_scalar(c: &mut Cpu, w: u32) -> Done {
    let size = 2 + field(w, 23, 22);
    if size > 3 {
        return Err(BAD);
    }
    let v = |at: u32| c.v[(w >> at & 31) as usize] as u64;
    let (n, m, mut a) = (v(5), v(16), v(10));
    let (o1, o0) = (bit(w, 21), bit(w, 15));
    let n = if o1 != o0 { negate(n, size) } else { n };
    if o1 {
        a = negate(a, size);
    }
    let r = fused(n, m, a, size);
    c.v[(w & 31) as usize] = r.into();
    Ok(())
}

fn scalar(c: &mut Cpu, w: u32) -> Done {
    let (rd, rn) = ((w & 31) as usize, field(w, 9, 5));
    let (kind, wide) = (field(w, 23, 22), bit(w, 31));
    let n = c.v[rn as usize];
    let size = 2 + kind;
    if !bit(w, 21) {
        // To and from fixed point.
        let fraction = 64 - field(w, 15, 10);
        match (field(w, 20, 16), size) {
            (op @ (2 | 3), 2 | 3) => {
                c.v[rd] = from_integer(c.reg(rn), wide, op == 3, size, fraction).into();
            }
            (op @ (0b11000 | 0b11001), 2 | 3) => {
                let v = real(n as u64, size) * f64::from(fraction).exp2();
                c.set(rd as u32, to_integer(v, wide, op & 1 == 1));
            }
            _ => return Err(BAD),
        }
        return Ok(());
    }
    if field(w, 15, 10) == 0 {
        let op = field(w, 18, 16);
        match (kind, field(w, 20, 19), op) {
            (0, 0, 6) if !wide => c.set(rd as u32, (n as u32).into()),
            (0, 0, 7) if !wide => c.v[rd] = (c.reg(rn) as u32).into(),
            (1, 0, 6) if wide => c.set(rd as u32, n as u64),
            (1, 0, 7) if wide => c.v[rd] = c.reg(rn).into(),
            (2, 1, 6) if wide => c.set(rd as u32, (n >> 64) as u64),
            (2, 1, 7) if wide => c.v[rd] = whole([c.v[rd] as u64, c.reg(rn)]),
            (0 | 1, 0, 2 | 3) => {
                c.v[rd] = from_integer(c.reg(rn), wide, op == 3, size, 0).into();
            }
            (0 | 1, mode, 0 | 1) | (0 | 1, mode @ 0, 4 | 5) => {
                let mode = if op >= 4 { 4 } else { mode };
                let v = round(real(n as u64, size), mode);
                c.set(rd as u32, to_integer(v, wide, op & 1 == 1));
            }
            _ => return Err(BAD),
        }
        return Ok(());
    }
    if wide || (size > 3 && !(kind == 3 && field(w, 14, 10) == 16)) {
        return Err(BAD);
    }
    let m = c.v[field(w, 20, 16) as usize] as u64;
    let n = n as u64;
    let (x, y) = (real(n, size.min(3)), real(m, size.min(3)));
    let r = match field(w, 11, 10) {
        2 => match field(w, 15, 12) {
            0 => x * y,
            1 => x / y,
            2 => x + y,
            3 => x - y,
            4 => larger(x, y),
            5 => smaller(x, y),
            6 => x.max(y),
            7 => x.min(y),
            8 => -(x * y),
            _ => return Err(BAD),
        },
        3 => {
            let v = if c.holds(field(w, 15, 12)) { n } else { m };
            c.v[rd] = (v & mask(8 << size)).into();
            return Ok(());
        }
        1 => {
            c.flags = if c.holds(field(w, 15, 12)) {
                compare(x, y)
            } else {
                field(w, 3, 0) as u8
            };
            return Ok(());
        }
        _ if bit(w, 12) => {
            c.v[rd] = immediate(field(w, 20, 13), size).into();
            return Ok(());
        }
        _ if bit(w, 13) => {
            c.flags = compare(x, if bit(w, 3) { 0.0 } else { y });
            return Ok(());
        }
        _ => {
            let low = n & mask(8 << size.min(3));
            let sign = 1 << ((8 << size.min(3)) - 1);
            let v = match (field(w, 20, 15), kind) {
                (0, 0 | 1) => low,
                (1, 0 | 1) => low & !sign,
                (2, 0 | 1) => low ^ sign,
                (3, 0 | 1) => bits_of(x.sqrt(), size),
                (4, 1) => bits_of(x, 2),
                (5, 0) => bits_of(x, 3),
                (4, 3) => bits_of(half_to_real(n as u16), 2),
                (5, 3) => bits_of(half_to_real(n as u16), 3),
                (op @ 8..=12, 0 | 1) => bits_of(round(x, op - 8), size),
                (14 | 15, 0 | 1) => bits_of(round(x, 0), size),
                _ => return Err(BAD),
            };
            c.v[rd] = v.into();
            return Ok(());
        }
    };
    c.v[rd] = bits_of(r, size).into();
    Ok(())
}

/// The vector groups without an immediate. `total` is 0 for their scalar forms.
fn arithmetic(c: &mut Cpu, w: u32, total: u32) -> Done {
    let (rd, u, size) = ((w & 31) as usize, bit(w, 29), field(w, 23, 22));
    let (n, m) = (c.v[field(w, 9, 5) as usize], c.v[field(w, 20, 16) as usize]);
    let d = c.v[rd];
    let one = total == 0;
    if !bit(w, 21) {
        return rearrange(c, w, total);
    }
    c.v[rd] = if bit(w, 10) {
        let op = field(w, 15, 11);
        let real_op = op >= 24;
        let lanes = if real_op { 2 + (size & 1) } else { size };
        // Not every operation has a scalar form, and one 64-bit lane is no vector.
        let exists = match (one, real_op) {
            (true, true) => matches!((op, u), (26 | 29, true) | (27, false) | (28, _)),
            (true, false) => {
                matches!(op, 1 | 5 | 9 | 11) || size == 3 && matches!(op, 6..=8 | 10 | 16 | 17)
            }
            (false, _) => lanes < 3 || total == 128 || op == 3,
        };
        if !exists || one && op == 26 && size < 2 {
            return Err(BAD);
        }
        let total = if one { 8 << lanes } else { total };
        if real_op {
            real_same(u, op, size, (n, m, d), total)?
        } else {
            same(u, op, size, (n, m, d), total)?
        }
    } else if !bit(w, 11) {
        if one {
            return Err(BAD);
        }
        different(u, field(w, 15, 12), size, (n, m, d), total == 128)?
    } else {
        match field(w, 20, 17) {
            0 => misc(u, field(w, 16, 12), size, (n, d), total)?,
            8 if one => pair(u, field(w, 16, 12), size, n)?,
            8 => across(u, field(w, 16, 12), size, n, total)?.into(),
            _ => return Err(BAD),
        }
    };
    Ok(())
}

fn rearrange(c: &mut Cpu, w: u32, total: u32) -> Done {
    let (rd, u, size) = ((w & 31) as usize, bit(w, 29), field(w, 23, 22));
    let rn = field(w, 9, 5);
    let (n, m) = (c.v[rn as usize], c.v[field(w, 20, 16) as usize]);
    if size == 0 && bit(w, 10) && !bit(w, 15) {
        // Copies between lanes and registers.
        let imm = field(w, 20, 16);
        let size = imm.trailing_zeros();
        if size > 3 {
            return Err(BAD);
        }
        let (at, op) = (imm >> (size + 1), field(w, 14, 11));
        let v = lane(n, size, at);
        match (op, u) {
            (0, false) if total == 0 => c.v[rd] = v.into(),
            (0, false) => c.v[rd] = each(0, size, total, |_| v),
            (1, false) if total != 0 => {
                let v = c.reg(rn);
                c.v[rd] = each(0, size, total, |_| v);
            }
            (3, false) if total == 128 => {
                let v = c.reg(rn);
                put(&mut c.v[rd], size, at, v);
            }
            (5, false) if total != 0 => {
                let v = sext(v, 8 << size);
                c.set(rd as u32, if total == 128 { v } else { v & mask(32) });
            }
            (7, false) if total != 0 => c.set(rd as u32, v),
            (_, true) if total == 128 => {
                let v = lane(n, size, op >> size);
                put(&mut c.v[rd], size, at, v);
            }
            _ => return Err(BAD),
        }
        return Ok(());
    }
    if total == 0 || bit(w, 15) || bit(w, 10) {
        return Err(BAD);
    }
    let count = total / 8;
    if u {
        // EXT.
        let from = field(w, 14, 11);
        if from >= count {
            return Err(BAD);
        }
        let mut out = 0;
        for i in 0..count {
            let j = from + i;
            let b = if j < count {
                lane(n, 0, j)
            } else {
                lane(m, 0, j - count)
            };
            put(&mut out, 0, i, b);
        }
        c.v[rd] = out;
        return Ok(());
    }
    if !bit(w, 11) {
        // TBL and TBX.
        let tables = field(w, 14, 13) + 1;
        let mut out = if bit(w, 12) { c.v[rd] } else { 0 };
        for i in 0..count {
            let j = lane(m, 0, i) as u32;
            if j < 16 * tables {
                let table = c.v[((rn + j / 16) & 31) as usize];
                put(&mut out, 0, i, lane(table, 0, j % 16));
            }
        }
        c.v[rd] = if total == 128 {
            out
        } else {
            out & u128::from(u64::MAX)
        };
        return Ok(());
    }
    let lanes = total / (8 << size);
    if lanes < 2 {
        return Err(BAD);
    }
    let (op, second) = (field(w, 13, 12), field(w, 14, 14));
    let mut out = 0;
    for i in 0..lanes {
        let (v, j) = match op {
            1 if i < lanes / 2 => (n, 2 * i + second),
            1 => (m, 2 * i - lanes + second),
            2 => (if i & 1 == 0 { n } else { m }, i & !1 | second),
            3 => (if i & 1 == 0 { n } else { m }, i / 2 + second * lanes / 2),
            _ => return Err(BAD),
        };
        put(&mut out, size, i, lane(v, size, j));
    }
    c.v[rd] = out;
    Ok(())
}

fn shifted(v: i128, by: i32, rounds: bool) -> i128 {
    if by >= 0 {
        v << by.min(64)
    } else {
        let by = (-by).min(100) as u32;
        (v + if rounds { 1 << (by - 1) } else { 0 }) >> by
    }
}

fn same(
    u: bool,
    op: u32,
    size: u32,
    (n, m, d): (u128, u128, u128),
    total: u32,
) -> Result<u128, Trap> {
    let num = |v| number(v, size, u);
    let two =
        |f: &dyn Fn(i128, i128) -> i128| each2(n, m, size, total, |a, b| f(num(a), num(b)) as u64);
    Ok(match (op, u) {
        (0, _) => two(&|a, b| (a + b) >> 1),
        (2, _) => two(&|a, b| (a + b + 1) >> 1),
        (4, _) => two(&|a, b| (a - b) >> 1),
        (1, _) => each2(n, m, size, total, |a, b| saturate(num(a) + num(b), size, u)),
        (5, _) => each2(n, m, size, total, |a, b| saturate(num(a) - num(b), size, u)),
        (3, _) => {
            let v = match (u, size) {
                (false, 0) => n & m,
                (false, 1) => n & !m,
                (false, 2) => n | m,
                (false, _) => n | !m,
                (true, 0) => n ^ m,
                (true, 1) => n & d | m & !d,
                (true, 2) => n & m | d & !m,
                (true, _) => n & !m | d & m,
            };
            if total == 128 {
                v
            } else {
                v & u128::from(u64::MAX)
            }
        }
        (6, _) => each2(n, m, size, total, |a, b| all(num(a) > num(b))),
        (7, _) => each2(n, m, size, total, |a, b| all(num(a) >= num(b))),
        (8 | 10, _) => each2(n, m, size, total, |a, b| {
            shifted(num(a), i32::from(b as i8), op == 10) as u64
        }),
        (9 | 11, _) => each2(n, m, size, total, |a, b| {
            let (a, by) = (num(a), i32::from(b as i8));
            // A shift by a whole lane or more leaves nothing in range but zero.
            let v = if by >= 64 {
                a.saturating_mul(1 << 64)
            } else {
                shifted(a, by, op == 11)
            };
            saturate(v, size, u)
        }),
        (12, _) => two(&|a, b| a.max(b)),
        (13, _) => two(&|a, b| a.min(b)),
        (14, _) => two(&|a, b| (a - b).abs()),
        (15, _) => each3(n, m, d, size, total, |a, b, d| {
            d.wrapping_add((num(a) - num(b)).unsigned_abs() as u64)
        }),
        (16, false) => each2(n, m, size, total, u64::wrapping_add),
        (16, true) => each2(n, m, size, total, u64::wrapping_sub),
        (17, false) => each2(n, m, size, total, |a, b| all(a & b != 0)),
        (17, true) => each2(n, m, size, total, |a, b| all(a == b)),
        (18, false) => each3(n, m, d, size, total, |a, b, d| {
            d.wrapping_add(a.wrapping_mul(b))
        }),
        (18, true) => each3(n, m, d, size, total, |a, b, d| {
            d.wrapping_sub(a.wrapping_mul(b))
        }),
        (19, false) => each2(n, m, size, total, u64::wrapping_mul),
        (20, _) => pairs(n, m, size, total, |a, b| num(a).max(num(b)) as u64),
        (21, _) => pairs(n, m, size, total, |a, b| num(a).min(num(b)) as u64),
        (23, false) => pairs(n, m, size, total, u64::wrapping_add),
        _ => return Err(BAD),
    })
}

fn real_same(
    u: bool,
    op: u32,
    size: u32,
    (n, m, d): (u128, u128, u128),
    total: u32,
) -> Result<u128, Trap> {
    let (second, size) = (size >= 2, 2 + (size & 1));
    let r = |v| real(v, size);
    let two =
        |f: fn(f64, f64) -> f64| each2(n, m, size, total, |a, b| bits_of(f(r(a), r(b)), size));
    let test = |f: fn(f64, f64) -> bool| each2(n, m, size, total, |a, b| all(f(r(a), r(b))));
    let pair =
        |f: fn(f64, f64) -> f64| pairs(n, m, size, total, |a, b| bits_of(f(r(a), r(b)), size));
    Ok(match (u, second, op) {
        (false, false, 24) => two(f64::max),
        (false, true, 24) => two(f64::min),
        (false, false, 25) => each3(n, m, d, size, total, |a, b, d| fused(a, b, d, size)),
        (false, true, 25) => each3(n, m, d, size, total, |a, b, d| {
            fused(negate(a, size), b, d, size)
        }),
        (false, false, 26) => two(|a, b| a + b),
        (false, true, 26) => two(|a, b| a - b),
        (false, false, 27) => two(extended_product),
        (true, false, 27) => two(|a, b| a * b),
        (false, false, 28) => test(|a, b| a == b),
        (true, false, 28) => test(|a, b| a >= b),
        (true, true, 28) => test(|a, b| a > b),
        (true, false, 29) => test(|a, b| a.abs() >= b.abs()),
        (true, true, 29) => test(|a, b| a.abs() > b.abs()),
        (false, false, 30) => two(larger),
        (false, true, 30) => two(smaller),
        (true, false, 24) => pair(f64::max),
        (true, true, 24) => pair(f64::min),
        (true, false, 26) => pair(|a, b| a + b),
        (true, true, 26) => two(|a, b| (a - b).abs()),
        (true, false, 30) => pair(larger),
        (true, true, 30) => pair(smaller),
        (true, false, 31) => two(|a, b| a / b),
        _ => return Err(BAD),
    })
}

/// Results twice or half as wide as an operand. `high` picks the upper half of the narrow side.
fn different(
    u: bool,
    op: u32,
    size: u32,
    (n, m, d): (u128, u128, u128),
    high: bool,
) -> Result<u128, Trap> {
    if size == 3 {
        return Err(BAD);
    }
    let count = 8 >> size;
    let skip = if high { count } else { 0 };
    if let 4 | 6 = op {
        let mut out = if high { d } else { 0 };
        let rounds = if u { 1 << ((8 << size) - 1) } else { 0 };
        for i in 0..count {
            let (a, b) = (lane(n, size + 1, i), lane(m, size + 1, i));
            let v = if op == 4 {
                a.wrapping_add(b)
            } else {
                a.wrapping_sub(b)
            };
            put(
                &mut out,
                size,
                i + skip,
                v.wrapping_add(rounds) >> (8 << size),
            );
        }
        return Ok(out);
    }
    let mut out = 0;
    for i in 0..count {
        let b = number(lane(m, size, i + skip), size, u);
        let a = if let 1 | 3 = op {
            number(lane(n, size + 1, i), size + 1, u)
        } else {
            number(lane(n, size, i + skip), size, u)
        };
        let old = i128::from(lane(d, size + 1, i));
        let v = match op {
            0 | 1 => a + b,
            2 | 3 => a - b,
            5 => old + (a - b).abs(),
            7 => (a - b).abs(),
            8 => old + a * b,
            10 => old - a * b,
            12 => a * b,
            _ => return Err(BAD),
        };
        put(&mut out, size + 1, i, v as u64);
    }
    Ok(out)
}

fn misc(u: bool, op: u32, size: u32, (n, d): (u128, u128), total: u32) -> Result<u128, Trap> {
    let high = total == 128;
    let one = total == 0;
    let real_op = matches!(op, 12..=15 | 22..=31);
    let lanes = if real_op { 2 + (size & 1) } else { size };
    let total = if one { 8 << lanes } else { total };
    let signed = |v| sext(v, 8 << size) as i64;
    let test = |f: fn(i64) -> bool| each(n, size, total, |a| all(f(signed(a))));
    if real_op {
        return real_misc(u, op, size, (n, d), total, high);
    }
    Ok(match (op, u) {
        (0, _) | (1, false) => {
            // Reverses the lanes in each 64, 32 or 16 bits.
            let within = match (op, u) {
                (0, false) => 64,
                (0, true) => 32,
                _ => 16,
            };
            if within <= 8 << size {
                return Err(BAD);
            }
            let turn = within / (8 << size) - 1;
            let mut out = 0;
            for i in 0..total / (8 << size) {
                put(&mut out, size, i ^ turn, lane(n, size, i));
            }
            out
        }
        (2 | 6, _) if !one && size < 3 => {
            let mut out = 0;
            for i in 0..total / (16 << size) {
                let sum = number(lane(n, size, 2 * i), size, u)
                    + number(lane(n, size, 2 * i + 1), size, u);
                let old = if op == 6 { lane(d, size + 1, i) } else { 0 };
                put(&mut out, size + 1, i, old.wrapping_add(sum as u64));
            }
            out
        }
        (4, false) if !one && size < 3 => each(n, size, total, |a| {
            let a = signed(a);
            u64::from((a ^ a >> 63).leading_zeros()) - (64 - (8 << size)) - 1
        }),
        (4, true) if !one && size < 3 => each(n, size, total, |a| {
            u64::from(a.leading_zeros()) - (64 - (8 << size))
        }),
        (5, false) => each(n, 0, total, |a| a.count_ones().into()),
        (5, true) if size == 0 => each(n, 3, total, |a| !a),
        (5, true) => each(n, 0, total, |a| u64::from((a as u8).reverse_bits())),
        (8, false) => test(|a| a > 0),
        (8, true) => test(|a| a >= 0),
        (9, false) => test(|a| a == 0),
        (9, true) => test(|a| a <= 0),
        (10, false) => test(|a| a < 0),
        (11, false) => each(n, size, total, |a| signed(a).unsigned_abs()),
        (11, true) => each(n, size, total, u64::wrapping_neg),
        (18 | 20, _) if size < 3 => {
            let count = if one { 1 } else { 8 >> size };
            let mut out = if high { d } else { 0 };
            for i in 0..count {
                let v = lane(n, size + 1, i);
                let v = match (op, u) {
                    (18, false) => v,
                    (18, true) => saturate(number(v, size + 1, false), size, true),
                    _ => saturate(number(v, size + 1, u), size, u),
                };
                put(&mut out, size, i + if high { count } else { 0 }, v);
            }
            out
        }
        (19, true) if !one && size < 3 => widen(n, size, 8 << size, true, high),
        _ => return Err(BAD),
    })
}

/// The lower or upper lanes, twice as wide and shifted left.
fn widen(n: u128, size: u32, by: u32, unsigned: bool, high: bool) -> u128 {
    let count = 8 >> size;
    let mut out = 0;
    for i in 0..count {
        let v = number(
            lane(n, size, i + if high { count } else { 0 }),
            size,
            unsigned,
        );
        put(&mut out, size + 1, i, (v << by) as u64);
    }
    out
}

fn real_misc(
    u: bool,
    op: u32,
    size: u32,
    (n, d): (u128, u128),
    total: u32,
    high: bool,
) -> Result<u128, Trap> {
    let (second, size) = (size >= 2, 2 + (size & 1));
    let to = |f: &dyn Fn(f64) -> f64| each(n, size, total, |a| bits_of(f(real(a, size)), size));
    let test = |f: fn(f64) -> bool| each(n, size, total, |a| all(f(real(a, size))));
    let whole_number = |mode| {
        each(n, size, total, |a| {
            to_integer(round(real(a, size), mode), size == 3, u)
        })
    };
    Ok(match (op, u, second) {
        (12, false, true) => test(|a| a > 0.0),
        (12, true, true) => test(|a| a >= 0.0),
        (13, false, true) => test(|a| a == 0.0),
        (13, true, true) => test(|a| a <= 0.0),
        (14, false, true) => test(|a| a < 0.0),
        (15, false, true) => each(n, size, total, |a| a & mask((8 << size) - 1)),
        (15, true, true) => each(n, size, total, |a| negate(a, size)),
        // Between double and single precision.
        (22, false, false) if size == 3 => {
            let mut out = if high { d } else { 0 };
            for i in 0..2 {
                let v = bits_of(f64::from_bits(lane(n, 3, i)), 2);
                put(&mut out, 2, i + if high { 2 } else { 0 }, v);
            }
            out
        }
        (23, false, false) if size == 3 => {
            let at = if high { 2 } else { 0 };
            whole([0, 1].map(|i| real(lane(n, 2, at + i), 2).to_bits()))
        }
        (24, false, false) | (25, true, _) => to(&|a| round(a, 0)),
        (24, false, true) => to(&|a| round(a, 1)),
        (25, false, false) => to(&|a| round(a, 2)),
        (25, false, true) => to(&|a| round(a, 3)),
        (24, true, false) => to(&|a| round(a, 4)),
        (26, _, false) => whole_number(0),
        (26, _, true) => whole_number(1),
        (27, _, false) => whole_number(2),
        (27, _, true) => whole_number(3),
        (28, _, false) => whole_number(4),
        (29, _, false) => each(n, size, total, |a| from_integer(a, size == 3, u, size, 0)),
        (31, true, true) => to(&f64::sqrt),
        _ => return Err(BAD),
    })
}

/// The scalar forms that join two lanes.
fn pair(u: bool, op: u32, size: u32, n: u128) -> Result<u128, Trap> {
    if (u, op, size) == (false, 27, 3) {
        return Ok(lane(n, 3, 0).wrapping_add(lane(n, 3, 1)).into());
    }
    let (second, size) = (size >= 2, 2 + (size & 1));
    let (a, b) = (real(lane(n, size, 0), size), real(lane(n, size, 1), size));
    let v = match (u, op, second) {
        (true, 12, false) => a.max(b),
        (true, 12, true) => a.min(b),
        (true, 13, false) => a + b,
        (true, 15, false) => larger(a, b),
        (true, 15, true) => smaller(a, b),
        _ => return Err(BAD),
    };
    Ok(bits_of(v, size).into())
}

fn across(u: bool, op: u32, size: u32, n: u128, total: u32) -> Result<u64, Trap> {
    if size >= 3 {
        return Err(BAD);
    }
    let count = total / (8 << size);
    let lanes = (0..count).map(|i| number(lane(n, size, i), size, u));
    let v = match (op, u) {
        (3, _) => return Ok(lanes.sum::<i128>() as u64 & mask(16 << size)),
        (10, _) => lanes.max(),
        (26, _) => lanes.min(),
        (27, false) => Some(lanes.sum()),
        _ => None,
    };
    v.map(|v| v as u64 & mask(8 << size)).ok_or(BAD)
}

/// The vector groups with a constant or one lane as an operand. `total` is 0 for scalar forms.
fn constant(c: &mut Cpu, w: u32, total: u32) -> Done {
    let (rd, u) = ((w & 31) as usize, bit(w, 29));
    let n = c.v[field(w, 9, 5) as usize];
    let d = c.v[rd];
    if !bit(w, 10) {
        c.v[rd] = by_lane(c, w, (n, d), total)?;
        return Ok(());
    }
    if bit(w, 23) {
        return Err(BAD);
    }
    let (immh, op) = (field(w, 22, 19), field(w, 15, 11));
    if immh == 0 {
        if total == 0 {
            return Err(BAD);
        }
        // The half-precision form is a later extension.
        if bit(w, 11) {
            return Err(BAD);
        }
        let imm = field(w, 18, 16) << 5 | field(w, 9, 5);
        let (kind, v) = (field(w, 15, 12), u64::from(imm));
        let (kind, v) = match kind {
            0..=7 => (kind & 1, (v << (8 * (kind >> 1))) * 0x1_0000_0001),
            8..=11 => (
                kind & 1,
                (v << (8 * (kind >> 1 & 1))) * 0x0001_0001_0001_0001,
            ),
            12 => (2, (v << 8 | 0xFF) * 0x1_0000_0001),
            13 => (2, (v << 16 | 0xFFFF) * 0x1_0000_0001),
            14 if !u => (3, v * 0x0101_0101_0101_0101),
            14 => (
                3,
                (0..8).fold(0, |a, i| a | ((v >> i & 1) * 0xFF) << (8 * i)),
            ),
            _ if !u => (3, immediate(imm, 2) * 0x1_0000_0001),
            _ => (3, immediate(imm, 3)),
        };
        let v = if u && kind < 3 { !v } else { v };
        let v = whole([v, v]);
        let v = match (kind, u) {
            (1, false) => d | v,
            (1, true) => d & v,
            _ => v,
        };
        c.v[rd] = if total == 128 {
            v
        } else {
            v & u128::from(u64::MAX)
        };
        return Ok(());
    }
    let size = immh.ilog2();
    let bits = 8 << size;
    let imm = field(w, 22, 16);
    let (right, left) = (2 * bits - imm, imm - bits);
    let high = total == 128;
    let one = total == 0;
    let total = if one { bits } else { total };
    let num = |v| number(v, size, u);
    c.v[rd] = match (op, u) {
        (0, _) => each(n, size, total, |a| (num(a) >> right) as u64),
        (4, _) => each(n, size, total, |a| {
            shifted(num(a), -(right as i32), true) as u64
        }),
        (2, _) => each3(n, 0, d, size, total, |a, _, d| {
            d.wrapping_add((num(a) >> right) as u64)
        }),
        (6, _) => each3(n, 0, d, size, total, |a, _, d| {
            d.wrapping_add(shifted(num(a), -(right as i32), true) as u64)
        }),
        (8, true) => each3(n, 0, d, size, total, |a, _, d| {
            let keep = if right >= 64 { 0 } else { mask(bits) >> right };
            d & !keep | if right >= 64 { 0 } else { a >> right }
        }),
        (10, false) => each(n, size, total, |a| a << left),
        (10, true) => each3(n, 0, d, size, total, |a, _, d| d & mask(left) | a << left),
        (14, _) => each(n, size, total, |a| saturate(num(a) << left, size, u)),
        (16..=19, _) if size < 3 => {
            let count = if one { 1 } else { 8 >> size };
            let mut out = if high { d } else { 0 };
            for i in 0..count {
                let v = lane(n, size + 1, i);
                // Only the unsigned-to-unsigned forms read the lane as unsigned.
                let v = number(v, size + 1, (op < 18) != u);
                let v = shifted(v, -(right as i32), op & 1 == 1);
                let v = match (op, u) {
                    (16 | 17, false) => v as u64,
                    _ => saturate(v, size, u),
                };
                put(&mut out, size, i + if high { count } else { 0 }, v);
            }
            out
        }
        (20, _) if size < 3 && !one => widen(n, size, left, u, high),
        (28, _) if size > 1 => each(n, size, total, |a| {
            from_integer(a, size == 3, u, size, right)
        }),
        (31, _) if size > 1 => each(n, size, total, |a| {
            to_integer(real(a, size) * f64::from(right).exp2(), size == 3, u)
        }),
        _ => return Err(BAD),
    };
    Ok(())
}

fn by_lane(c: &Cpu, w: u32, (n, d): (u128, u128), total: u32) -> Result<u128, Trap> {
    let (u, size, op) = (bit(w, 29), field(w, 23, 22), field(w, 15, 12));
    let (l, m, h) = (field(w, 21, 21), field(w, 20, 20), field(w, 11, 11));
    let one = total == 0;
    if let 1 | 5 | 9 = op {
        // With `u` the first two are complex-number instructions, a later extension.
        if size < 2 || u && op != 9 {
            return Err(BAD);
        }
        let at = if size == 2 { h << 1 | l } else { h };
        let y = lane(c.v[field(w, 20, 16) as usize], size, at);
        let total = if one { 8 << size } else { total };
        return Ok(each3(n, 0, d, size, total, |a, _, d| match op {
            1 => fused(a, y, d, size),
            5 => fused(negate(a, size), y, d, size),
            _ if u => bits_of(extended_product(real(a, size), real(y, size)), size),
            _ => bits_of(real(a, size) * real(y, size), size),
        }));
    }
    let (at, rm) = match size {
        1 => (h << 2 | l << 1 | m, field(w, 19, 16)),
        2 => (h << 1 | l, field(w, 20, 16)),
        _ => return Err(BAD),
    };
    if one {
        return Err(BAD);
    }
    let y = lane(c.v[rm as usize], size, at);
    let every = each(0, size, 128, |_| y);
    match (op, u) {
        (0, true) => same(false, 18, size, (n, every, d), total),
        (4, true) => same(true, 18, size, (n, every, d), total),
        (8, false) => same(false, 19, size, (n, every, d), total),
        (2, _) => different(u, 8, size, (n, every, d), total == 128),
        (6, _) => different(u, 10, size, (n, every, d), total == 128),
        (10, _) => different(u, 12, size, (n, every, d), total == 128),
        _ => Err(BAD),
    }
}

/* ---------- Loads and stores of whole structures ---------- */

pub fn structures(c: &mut Cpu, m: &mut Memory, w: u32) -> Done {
    let (rt, rn, rm) = (field(w, 4, 0), field(w, 9, 5), field(w, 20, 16));
    let (q, load, size) = (bit(w, 30), bit(w, 22), field(w, 11, 10));
    let base = c.x.get(rn as usize).copied().unwrap_or(c.sp);
    let mut at = base;
    let next = |r: u32, by: u32| ((r + by) & 31) as usize;
    if bit(w, 31) {
        return Err(BAD);
    }
    if !bit(w, 24) {
        let (registers, together) = match field(w, 15, 12) {
            0b0000 => (4, 4),
            0b0010 => (4, 1),
            0b0100 => (3, 3),
            0b0110 => (3, 1),
            0b0111 => (1, 1),
            0b1000 => (2, 2),
            0b1010 => (2, 1),
            _ => return Err(BAD),
        };
        let lanes = (if q { 16 } else { 8 }) >> size;
        if load {
            let mut loaded = [0u128; 4];
            for group in 0..registers / together {
                for i in 0..lanes {
                    for r in 0..together {
                        let v = read(m, at, size)?;
                        put(&mut loaded[(group + r) as usize], size, i, v);
                        at = at.wrapping_add(1 << size);
                    }
                }
            }
            for r in 0..registers {
                c.v[next(rt, r)] = loaded[r as usize];
            }
        } else {
            for group in 0..registers / together {
                for i in 0..lanes {
                    for r in 0..together {
                        let r = next(rt, group + r);
                        write(m, at, size, lane(c.v[r], size, i))?;
                        at = at.wrapping_add(1 << size);
                    }
                }
            }
        }
    } else {
        let op = field(w, 15, 13);
        let together = (op & 1) << 1 | field(w, 21, 21);
        let every = op >> 1 == 3;
        let index = u32::from(q) << 3 | field(w, 12, 12) << 2 | size;
        let (size, index) = match op >> 1 {
            0 => (0, index),
            1 => (1, index >> 1),
            2 if size & 1 == 0 => (2, index >> 2),
            2 => (3, index >> 3),
            _ => (size, 0),
        };
        if load {
            let mut loaded: [u128; 4] = std::array::from_fn(|r| c.v[next(rt, r as u32)]);
            for r in 0..=together {
                let v = read(m, at, size)?;
                if every {
                    loaded[r as usize] = each(0, size, if q { 128 } else { 64 }, |_| v);
                } else {
                    put(&mut loaded[r as usize], size, index, v);
                }
                at = at.wrapping_add(1 << size);
            }
            for r in 0..=together {
                c.v[next(rt, r)] = loaded[r as usize];
            }
        } else if every {
            return Err(BAD);
        } else {
            for r in 0..=together {
                let r = next(rt, r);
                write(m, at, size, lane(c.v[r], size, index))?;
                at = at.wrapping_add(1 << size);
            }
        }
    }
    if bit(w, 23) {
        let to = if rm == 31 {
            at
        } else {
            base.wrapping_add(c.reg(rm))
        };
        match c.x.get_mut(rn as usize) {
            Some(x) => *x = to,
            None => c.sp = to,
        }
    }
    Ok(())
}

fn read(m: &Memory, at: u64, size: u32) -> Result<u64, Trap> {
    Cpu::load_sized(m, at, size)
}
fn write(m: &mut Memory, at: u64, size: u32, v: u64) -> Done {
    Cpu::store_sized(m, at, size, v)
}
