//! An Arm64 processor in user mode, for the kernel to run Linux programs on inside a browser tab.
//!
//! It covers the A64 integer set, the scalar floating-point set and the vector instructions that
//! compilers emit for ordinary static programs. Anything else stops the program, as an undefined
//! instruction does on hardware. Memory is the kernel's 16 MiB window: each page has the access the
//! kernel gave it, and every load, store and fetch is checked against it.
use crate::simd;

pub const PAGE: usize = 4096;
pub const BLOCK: usize = 512 * PAGE;
pub const BLOCKS: usize = 8;
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const EXEC: u8 = 4;

/// Why an instruction did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// `SVC #0`.
    Call,
    Undefined,
    /// This address may not be used that way.
    Memory(u64),
}
pub type Done = Result<(), Trap>;

/// One program's memory: 2 MiB blocks, present once the program names a page in them.
#[derive(Clone, Default)]
pub struct Memory {
    pub base: u64,
    pub blocks: [Option<Vec<u8>>; BLOCKS],
    /// The access of each page. Nothing is both writable and executable.
    pub access: Vec<u8>,
}

impl Memory {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            blocks: Default::default(),
            access: vec![0; BLOCK / PAGE * BLOCKS],
        }
    }

    /// The bytes of `len` at `va`, if they lie in one page with this access.
    #[inline(always)]
    fn at(&self, va: u64, len: usize, need: u8) -> Option<(usize, usize)> {
        let off = va.wrapping_sub(self.base) as usize;
        let page = off / PAGE;
        let ok = off % PAGE + len <= PAGE && self.access.get(page).is_some_and(|a| a & need != 0);
        ok.then_some((off / BLOCK, off % BLOCK))
    }

    #[inline(always)]
    pub fn load<const N: usize>(&self, va: u64, need: u8) -> Result<[u8; N], Trap> {
        if let Some((block, at)) = self.at(va, N, need)
            && let Some(Some(bytes)) = self.blocks.get(block)
            && let Some(bytes) = bytes.get(at..at + N)
            && let Ok(bytes) = bytes.try_into()
        {
            return Ok(bytes);
        }
        self.load_across(va, need)
    }

    #[cold]
    fn load_across<const N: usize>(&self, va: u64, need: u8) -> Result<[u8; N], Trap> {
        let mut out = [0; N];
        if va as usize % PAGE + N <= PAGE {
            return Err(Trap::Memory(va));
        }
        for (i, b) in out.iter_mut().enumerate() {
            let at = va.wrapping_add(i as u64);
            *b = self.load::<1>(at, need)?[0];
        }
        Ok(out)
    }

    #[inline(always)]
    pub fn store<const N: usize>(&mut self, va: u64, src: [u8; N]) -> Done {
        if let Some((block, at)) = self.at(va, N, WRITE)
            && let Some(Some(bytes)) = self.blocks.get_mut(block)
            && let Some(bytes) = bytes.get_mut(at..at + N)
        {
            bytes.copy_from_slice(&src);
            return Ok(());
        }
        self.store_across(va, src)
    }

    #[cold]
    fn store_across<const N: usize>(&mut self, va: u64, src: [u8; N]) -> Done {
        if va as usize % PAGE + N <= PAGE {
            return Err(Trap::Memory(va));
        }
        // Neither page may be touched unless both may.
        for end in [va, va.wrapping_add(N as u64 - 1)] {
            self.at(end, 1, WRITE).ok_or(Trap::Memory(end))?;
        }
        for (i, b) in src.into_iter().enumerate() {
            self.store(va.wrapping_add(i as u64), [b])?;
        }
        Ok(())
    }

    /// Copies out of the window, whatever its pages' access.
    pub fn peek(&self, off: usize, dst: &mut [u8]) {
        for (i, chunk) in split(off, dst.len()) {
            if let Some(Some(b)) = self.blocks.get(chunk.0) {
                dst[i..i + chunk.2].copy_from_slice(&b[chunk.1..chunk.1 + chunk.2]);
            } else {
                dst[i..i + chunk.2].fill(0);
            }
        }
    }

    /// Copies into the window, whatever its pages' access, adding the blocks it needs.
    pub fn poke(&mut self, off: usize, src: &[u8]) {
        for (i, (block, at, len)) in split(off, src.len()) {
            if let Some(slot) = self.blocks.get_mut(block) {
                let b = slot.get_or_insert_with(|| vec![0; BLOCK]);
                b[at..at + len].copy_from_slice(&src[i..i + len]);
            }
        }
    }
}

/// The pieces of `len` bytes from `off`, each in one block: where it is in the bytes, then its
/// block, its place there and its length.
fn split(off: usize, len: usize) -> impl Iterator<Item = (usize, (usize, usize, usize))> {
    let mut done = 0;
    std::iter::from_fn(move || {
        let at = off + done;
        let n = (BLOCK - at % BLOCK).min(len - done);
        let piece = (done, (at / BLOCK, at % BLOCK, n));
        done += n;
        (n > 0).then_some(piece)
    })
}

#[derive(Clone)]
pub struct Cpu {
    /// X0..X30. Register 31 is the zero register or the stack pointer, as the instruction says.
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// N, Z, C and V in bits 3 to 0.
    pub flags: u8,
    pub v: [u128; 32],
    pub fpcr: u32,
    pub fpsr: u32,
    pub thread: u64,
    /// The address and bytes of the last exclusive load.
    pub exclusive: Option<(u64, u128)>,
    /// Instructions completed.
    pub count: u64,
}

impl Default for Cpu {
    fn default() -> Self {
        Self {
            x: [0; 31],
            sp: 0,
            pc: 0,
            flags: 0,
            v: [0; 32],
            fpcr: 0,
            fpsr: 0,
            thread: 0,
            exclusive: None,
            count: 0,
        }
    }
}

#[inline(always)]
pub const fn field(w: u32, high: u32, low: u32) -> u32 {
    (w >> low) & ((1 << (high - low + 1)) - 1)
}
#[inline(always)]
pub const fn bit(w: u32, at: u32) -> bool {
    w >> at & 1 != 0
}
#[inline(always)]
pub const fn sext(v: u64, bits: u32) -> u64 {
    (((v << (64 - bits)) as i64) >> (64 - bits)) as u64
}
#[inline(always)]
const fn width(v: u64, wide: bool) -> u64 {
    if wide { v } else { v as u32 as u64 }
}
#[inline(always)]
const fn low(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

/// The value a logical immediate stands for.
fn bitmask(n: u32, imms: u32, immr: u32, wide: bool) -> Option<u64> {
    let len = 31u32.checked_sub(((n << 6) | (!imms & 0x3F)).leading_zeros())?;
    if len < 1 || (!wide && n != 0) {
        return None;
    }
    let size = 1 << len;
    let levels = size - 1;
    let (s, r) = (imms & levels, immr & levels);
    if s == levels {
        return None;
    }
    let ones = low(s + 1);
    let turned = if r == 0 {
        ones
    } else {
        (ones >> r) | (ones << (size - r))
    } & low(size);
    let mut out = turned;
    let mut at = size;
    while at < 64 {
        out |= out << at;
        at *= 2;
    }
    Some(width(out, wide))
}

impl Cpu {
    #[inline(always)]
    pub fn reg(&self, r: u32) -> u64 {
        self.x.get(r as usize).copied().unwrap_or(0)
    }
    #[inline(always)]
    pub fn set(&mut self, r: u32, v: u64) {
        if let Some(x) = self.x.get_mut(r as usize) {
            *x = v;
        }
    }
    #[inline(always)]
    fn reg_sp(&self, r: u32) -> u64 {
        self.x.get(r as usize).copied().unwrap_or(self.sp)
    }
    #[inline(always)]
    fn set_sp(&mut self, r: u32, v: u64) {
        match self.x.get_mut(r as usize) {
            Some(x) => *x = v,
            None => self.sp = v,
        }
    }

    pub fn holds(&self, cond: u32) -> bool {
        let f = self.flags;
        let (n, z, c, v) = (f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0);
        let is = match cond >> 1 {
            0 => z,
            1 => c,
            2 => n,
            3 => v,
            4 => c && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => return true,
        };
        is != (cond & 1 != 0)
    }

    /// `a + b + carry`, and the flags it sets.
    #[inline(always)]
    fn add(a: u64, b: u64, carry: bool, wide: bool) -> (u64, u8) {
        if wide {
            let (s, c1) = a.overflowing_add(b);
            let (s, c2) = s.overflowing_add(carry.into());
            let v = (!(a ^ b) & (a ^ s)) >> 63;
            let f = ((s >> 63) as u8) << 3 | u8::from(s == 0) << 2 | u8::from(c1 | c2) << 1;
            (s, f | v as u8)
        } else {
            let (a, b) = (a as u32, b as u32);
            let (s, c1) = a.overflowing_add(b);
            let (s, c2) = s.overflowing_add(carry.into());
            let v = (!(a ^ b) & (a ^ s)) >> 31;
            let f = ((s >> 31) as u8) << 3 | u8::from(s == 0) << 2 | u8::from(c1 | c2) << 1;
            (s.into(), f | v as u8)
        }
    }

    #[inline(always)]
    fn logic_flags(v: u64, wide: bool) -> u8 {
        let top = if wide { v >> 63 } else { v >> 31 & 1 };
        (top as u8) << 3 | u8::from(v == 0) << 2
    }

    #[inline(always)]
    fn shift(v: u64, kind: u32, by: u32, wide: bool) -> u64 {
        if wide {
            match kind {
                0 => v << by,
                1 => v >> by,
                2 => ((v as i64) >> by) as u64,
                _ => v.rotate_right(by),
            }
        } else {
            let v = v as u32;
            let r = match kind {
                0 => v << by,
                1 => v >> by,
                2 => ((v as i32) >> by) as u32,
                _ => v.rotate_right(by),
            };
            r.into()
        }
    }

    fn extend(v: u64, option: u32, by: u32) -> u64 {
        let v = match option {
            0 => v as u8 as u64,
            1 => v as u16 as u64,
            2 => v as u32 as u64,
            4 => v as i8 as u64,
            5 => v as i16 as u64,
            6 => v as i32 as u64,
            _ => v,
        };
        v << by
    }

    /// Runs until a trap, or `fuel` instructions.
    pub fn run(&mut self, m: &mut Memory, fuel: u64) -> Option<Trap> {
        for _ in 0..fuel {
            let word = match m.load::<4>(self.pc, EXEC) {
                Ok(b) => u32::from_le_bytes(b),
                Err(trap) => return Some(trap),
            };
            if let Err(trap) = self.step(m, word) {
                return Some(trap);
            }
            self.count += 1;
        }
        None
    }

    #[inline(always)]
    pub fn step(&mut self, m: &mut Memory, w: u32) -> Done {
        match field(w, 28, 25) {
            0b1000 | 0b1001 => self.immediate(w)?,
            0b1010 | 0b1011 => return self.branch(m, w),
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.memory(m, w)?,
            0b0101 | 0b1101 => self.register(w)?,
            0b0111 | 0b1111 => simd::step(self, w)?,
            _ => return Err(Trap::Undefined),
        }
        self.pc = self.pc.wrapping_add(4);
        Ok(())
    }

    #[inline(always)]
    fn immediate(&mut self, w: u32) -> Done {
        let wide = bit(w, 31);
        let (rd, rn) = (field(w, 4, 0), field(w, 9, 5));
        match field(w, 25, 23) {
            0 | 1 => {
                let imm = sext(u64::from(field(w, 23, 5) << 2 | field(w, 30, 29)), 21);
                let at = if wide {
                    (self.pc & !0xFFF).wrapping_add(imm << 12)
                } else {
                    self.pc.wrapping_add(imm)
                };
                self.set(rd, at);
            }
            2 => {
                let imm = u64::from(field(w, 21, 10)) << (12 * field(w, 22, 22));
                let sub = bit(w, 30);
                let (r, f) = Self::add(self.reg_sp(rn), if sub { !imm } else { imm }, sub, wide);
                if bit(w, 29) {
                    self.flags = f;
                    self.set(rd, r);
                } else {
                    self.set_sp(rd, r);
                }
            }
            4 => {
                let imm = bitmask(field(w, 22, 22), field(w, 15, 10), field(w, 21, 16), wide)
                    .ok_or(Trap::Undefined)?;
                let a = self.reg(rn);
                let r = match field(w, 30, 29) {
                    0 | 3 => a & imm,
                    1 => a | imm,
                    _ => a ^ imm,
                };
                let r = width(r, wide);
                if field(w, 30, 29) == 3 {
                    self.flags = Self::logic_flags(r, wide);
                    self.set(rd, r);
                } else {
                    self.set_sp(rd, r);
                }
            }
            5 => {
                let at = 16 * field(w, 22, 21);
                if !wide && at > 16 {
                    return Err(Trap::Undefined);
                }
                let imm = u64::from(field(w, 20, 5)) << at;
                let r = match field(w, 30, 29) {
                    0 => !imm,
                    2 => imm,
                    3 => self.reg(rd) & !(0xFFFF << at) | imm,
                    _ => return Err(Trap::Undefined),
                };
                self.set(rd, width(r, wide));
            }
            6 => {
                let (r, s) = (field(w, 21, 16), field(w, 15, 10));
                let size = if wide { 64 } else { 32 };
                if bit(w, 22) != wide || r >= size || s >= size {
                    return Err(Trap::Undefined);
                }
                let src = width(self.reg(rn), wide);
                // The field, how wide it is, and where it goes.
                let (value, bits, to) = if s >= r {
                    (src >> r, s - r + 1, 0)
                } else {
                    (src, s + 1, size - r)
                };
                let value = value & low(bits);
                let out = match field(w, 30, 29) {
                    0 => sext(value, bits) << to,
                    1 => self.reg(rd) & !(low(bits) << to) | value << to,
                    2 => value << to,
                    _ => return Err(Trap::Undefined),
                };
                self.set(rd, width(out, wide));
            }
            7 => {
                let by = field(w, 15, 10);
                if bit(w, 22) != wide || field(w, 30, 29) != 0 || bit(w, 21) || (!wide && by > 31) {
                    return Err(Trap::Undefined);
                }
                let (high, lo) = (self.reg(rn), self.reg(field(w, 20, 16)));
                let r = if wide {
                    ((u128::from(high) << 64 | u128::from(lo)) >> by) as u64
                } else {
                    ((high << 32 | lo as u32 as u64) >> by) as u32 as u64
                };
                self.set(rd, r);
            }
            _ => return Err(Trap::Undefined),
        }
        Ok(())
    }

    #[inline(always)]
    fn branch(&mut self, m: &mut Memory, w: u32) -> Done {
        let next = self.pc.wrapping_add(4);
        let here = self.pc;
        let near = |imm: u32, bits: u32| here.wrapping_add(sext(u64::from(imm), bits) << 2);
        if field(w, 30, 26) == 0b00101 {
            let to = near(field(w, 25, 0), 26);
            if bit(w, 31) {
                self.x[30] = next;
            }
            self.pc = to;
            return Ok(());
        }
        let taken = match field(w, 30, 25) {
            0b011010 => {
                let v = width(self.reg(field(w, 4, 0)), bit(w, 31));
                (v == 0) != bit(w, 24)
            }
            0b011011 => {
                let at = field(w, 31, 31) << 5 | field(w, 23, 19);
                let set = self.reg(field(w, 4, 0)) >> at & 1 != 0;
                self.pc = if set == bit(w, 24) {
                    near(field(w, 18, 5), 14)
                } else {
                    next
                };
                return Ok(());
            }
            0b101010 if !bit(w, 31) && !bit(w, 24) && !bit(w, 4) => self.holds(field(w, 3, 0)),
            0b101011 if bit(w, 31) => {
                let to = self.reg(field(w, 9, 5));
                match (field(w, 24, 21), field(w, 20, 10), field(w, 4, 0)) {
                    (0 | 2, 0b11111_000000, 0) => self.pc = to,
                    (1, 0b11111_000000, 0) => {
                        self.x[30] = next;
                        self.pc = to;
                    }
                    _ => return Err(Trap::Undefined),
                }
                return Ok(());
            }
            0b101010 if w == 0xD400_0001 => {
                self.pc = next;
                return Err(Trap::Call);
            }
            0b101010 if w >> 22 == 0b11_0101_0100 => {
                self.system(m, w)?;
                false
            }
            _ => return Err(Trap::Undefined),
        };
        self.pc = if taken {
            near(field(w, 23, 5), 19)
        } else {
            next
        };
        Ok(())
    }

    fn system(&mut self, m: &mut Memory, w: u32) -> Done {
        let rt = field(w, 4, 0);
        // Hints, then barriers.
        if w & 0xFFFF_F01F == 0xD503_201F {
            return Ok(());
        }
        if w & 0xFFFF_F01F == 0xD503_301F {
            if field(w, 7, 5) == 2 {
                self.exclusive = None;
            }
            return Ok(());
        }
        let name = field(w, 20, 5);
        if bit(w, 21) {
            let v = match name {
                0xDE82 => self.thread,
                0xDA10 => u64::from(self.flags) << 28,
                0xDA20 => self.fpcr.into(),
                0xDA21 => self.fpsr.into(),
                // 64-byte cache lines, and DC ZVA clears 64 bytes.
                0xD801 => 0x8444_C004,
                0xD807 => 4,
                0xDF00 => 1_000_000_000,
                0xDF02 => self.count,
                _ => return Err(Trap::Undefined),
            };
            self.set(rt, v);
            return Ok(());
        }
        let v = self.reg(rt);
        match name {
            0xDE82 => self.thread = v,
            0xDA10 => self.flags = (v >> 28) as u8 & 15,
            0xDA20 => self.fpcr = v as u32,
            0xDA21 => self.fpsr = v as u32,
            // DC ZVA. The other cache operations have nothing to do.
            0x5BA1 => {
                let at = v & !63;
                for i in 0..4 {
                    m.store(at + 16 * i, [0; 16])?;
                }
            }
            0x5BD1 | 0x5BD9 | 0x5BE1 | 0x5BF1 | 0x5BA9 => {}
            _ => return Err(Trap::Undefined),
        }
        Ok(())
    }

    #[inline(always)]
    fn register(&mut self, w: u32) -> Done {
        let wide = bit(w, 31);
        let (rd, rn, rm) = (field(w, 4, 0), field(w, 9, 5), field(w, 20, 16));
        if !bit(w, 28) {
            if !bit(w, 24) {
                let by = field(w, 15, 10);
                if !wide && by > 31 {
                    return Err(Trap::Undefined);
                }
                let mut b = Self::shift(self.reg(rm), field(w, 23, 22), by, wide);
                if bit(w, 21) {
                    b = !b;
                }
                let a = self.reg(rn);
                let op = field(w, 30, 29);
                let r = width(
                    match op {
                        0 | 3 => a & b,
                        1 => a | b,
                        _ => a ^ b,
                    },
                    wide,
                );
                if op == 3 {
                    self.flags = Self::logic_flags(r, wide);
                }
                self.set(rd, r);
                return Ok(());
            }
            let sub = bit(w, 30);
            let sets = bit(w, 29);
            let (a, b) = if bit(w, 21) {
                let by = field(w, 12, 10);
                if by > 4 || field(w, 23, 22) != 0 {
                    return Err(Trap::Undefined);
                }
                (
                    self.reg_sp(rn),
                    Self::extend(self.reg(rm), field(w, 15, 13), by),
                )
            } else {
                let (kind, by) = (field(w, 23, 22), field(w, 15, 10));
                if kind == 3 || (!wide && by > 31) {
                    return Err(Trap::Undefined);
                }
                (self.reg(rn), Self::shift(self.reg(rm), kind, by, wide))
            };
            let (r, f) = Self::add(a, if sub { !b } else { b }, sub, wide);
            if sets {
                self.flags = f;
            }
            if bit(w, 21) && !sets {
                self.set_sp(rd, r);
            } else {
                self.set(rd, r);
            }
            return Ok(());
        }
        let r = match field(w, 24, 21) {
            0b0000 if field(w, 15, 10) == 0 => {
                let b = self.reg(rm);
                let b = if bit(w, 30) { !b } else { b };
                let (r, f) = Self::add(self.reg(rn), b, self.flags & 2 != 0, wide);
                if bit(w, 29) {
                    self.flags = f;
                }
                r
            }
            0b0010 if bit(w, 29) && !bit(w, 10) && !bit(w, 4) => {
                self.flags = if self.holds(field(w, 15, 12)) {
                    let b = if bit(w, 11) {
                        u64::from(rm)
                    } else {
                        self.reg(rm)
                    };
                    let sub = bit(w, 30);
                    Self::add(self.reg(rn), if sub { !b } else { b }, sub, wide).1
                } else {
                    field(w, 3, 0) as u8
                };
                return Ok(());
            }
            0b0100 if !bit(w, 29) && !bit(w, 11) => {
                if self.holds(field(w, 15, 12)) {
                    self.reg(rn)
                } else {
                    let b = self.reg(rm);
                    match (bit(w, 30), bit(w, 10)) {
                        (false, false) => b,
                        (false, true) => b.wrapping_add(1),
                        (true, false) => !b,
                        (true, true) => b.wrapping_neg(),
                    }
                }
            }
            // With another second register these are pointer authentication, which this processor lacks.
            0b0110 if bit(w, 30) && rm == 0 && !bit(w, 29) => self.one_source(w, wide)?,
            0b0110 if field(w, 30, 29) == 0 => self.two_sources(w, wide)?,
            op @ 0b1000.. => {
                let (a, b, c) = (self.reg(rn), self.reg(rm), self.reg(field(w, 14, 10)));
                let sub = bit(w, 15);
                let sum = |p: u64| {
                    if sub {
                        c.wrapping_sub(p)
                    } else {
                        c.wrapping_add(p)
                    }
                };
                match op & 7 {
                    0 => sum(a.wrapping_mul(b)),
                    1 if wide => sum((a as i32 as i64).wrapping_mul(b as i32 as i64) as u64),
                    2 if wide => ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64,
                    5 if wide => sum(u64::from(a as u32) * u64::from(b as u32)),
                    6 if wide => ((u128::from(a) * u128::from(b)) >> 64) as u64,
                    _ => return Err(Trap::Undefined),
                }
            }
            _ => return Err(Trap::Undefined),
        };
        self.set(rd, width(r, wide));
        Ok(())
    }

    fn one_source(&self, w: u32, wide: bool) -> Result<u64, Trap> {
        let a = self.reg(field(w, 9, 5));
        Ok(match (field(w, 15, 10), wide) {
            (0, true) => a.reverse_bits(),
            (0, false) => (a as u32).reverse_bits().into(),
            (1, _) => (a >> 8 & 0x00FF_00FF_00FF_00FF) | (a & 0x00FF_00FF_00FF_00FF) << 8,
            (2, true) => a.swap_bytes().rotate_left(32),
            (2, false) => (a as u32).swap_bytes().into(),
            (3, true) => a.swap_bytes(),
            (4, true) => a.leading_zeros().into(),
            (4, false) => (a as u32).leading_zeros().into(),
            (5, true) => u64::from((a ^ ((a as i64) >> 63) as u64).leading_zeros()).wrapping_sub(1),
            (5, false) => {
                let a = a as u32;
                u64::from((a ^ ((a as i32) >> 31) as u32).leading_zeros()).wrapping_sub(1)
            }
            _ => return Err(Trap::Undefined),
        })
    }

    fn two_sources(&self, w: u32, wide: bool) -> Result<u64, Trap> {
        let (a, b) = (self.reg(field(w, 9, 5)), self.reg(field(w, 20, 16)));
        let (a32, b32) = (a as u32, b as u32);
        let by = if wide { b as u32 & 63 } else { b32 & 31 };
        Ok(match field(w, 15, 10) {
            2 if wide => a.checked_div(b).unwrap_or(0),
            2 => a32.checked_div(b32).unwrap_or(0).into(),
            3 if wide => {
                let (a, b) = (a as i64, b as i64);
                if b == 0 { 0 } else { a.wrapping_div(b) as u64 }
            }
            3 => {
                let (a, b) = (a32 as i32, b32 as i32);
                if b == 0 {
                    0
                } else {
                    a.wrapping_div(b) as u32 as u64
                }
            }
            op @ 8..=11 => Self::shift(a, op - 8, by, wide),
            op @ 16..=23 => {
                let poly = if op & 4 == 0 {
                    0xEDB8_8320u32
                } else {
                    0x82F6_3B78
                };
                let bytes = b.to_le_bytes();
                let n = 1usize << (op & 3);
                if (n == 8) != wide {
                    return Err(Trap::Undefined);
                }
                let crc = bytes.iter().take(n).fold(a32, |crc, &byte| {
                    (0..8).fold(crc ^ u32::from(byte), |c, _| {
                        c >> 1 ^ if c & 1 != 0 { poly } else { 0 }
                    })
                });
                crc.into()
            }
            _ => return Err(Trap::Undefined),
        })
    }

    /* ---------- Loads and stores ---------- */

    #[inline(always)]
    pub fn load_sized(m: &Memory, at: u64, size: u32) -> Result<u64, Trap> {
        Ok(match size {
            0 => m.load::<1>(at, READ)?[0].into(),
            1 => u16::from_le_bytes(m.load(at, READ)?).into(),
            2 => u32::from_le_bytes(m.load(at, READ)?).into(),
            _ => u64::from_le_bytes(m.load(at, READ)?),
        })
    }

    #[inline(always)]
    pub fn store_sized(m: &mut Memory, at: u64, size: u32, v: u64) -> Done {
        match size {
            0 => m.store(at, [v as u8]),
            1 => m.store(at, (v as u16).to_le_bytes()),
            2 => m.store(at, (v as u32).to_le_bytes()),
            _ => m.store(at, v.to_le_bytes()),
        }
    }

    pub fn load_vector(&mut self, m: &Memory, at: u64, size: u32, rt: u32) -> Done {
        self.v[rt as usize & 31] = match size {
            4 => u128::from_le_bytes(m.load(at, READ)?),
            _ => Self::load_sized(m, at, size)?.into(),
        };
        Ok(())
    }

    pub fn store_vector(&self, m: &mut Memory, at: u64, size: u32, rt: u32) -> Done {
        let v = self.v[rt as usize & 31];
        match size {
            4 => m.store(at, v.to_le_bytes()),
            _ => Self::store_sized(m, at, size, v as u64),
        }
    }

    #[inline(always)]
    fn memory(&mut self, m: &mut Memory, w: u32) -> Done {
        match field(w, 29, 27) {
            0b111 => self.single(m, w),
            0b101 => self.pair(m, w),
            0b011 if !bit(w, 24) => {
                let at = self
                    .pc
                    .wrapping_add(sext(u64::from(field(w, 23, 5)), 19) << 2);
                let rt = field(w, 4, 0);
                match (bit(w, 26), field(w, 31, 30)) {
                    (true, size @ 0..=2) => self.load_vector(m, at, size + 2, rt),
                    (false, size @ 0..=1) => {
                        let v = Self::load_sized(m, at, size + 2)?;
                        self.set(rt, v);
                        Ok(())
                    }
                    (false, 2) => {
                        let v = Self::load_sized(m, at, 2)?;
                        self.set(rt, sext(v, 32));
                        Ok(())
                    }
                    (false, _) => Ok(()),
                    _ => Err(Trap::Undefined),
                }
            }
            0b001 if bit(w, 26) => simd::structures(self, m, w),
            0b001 if field(w, 26, 24) == 0 => self.ordered(m, w),
            _ => Err(Trap::Undefined),
        }
    }

    #[inline(always)]
    fn single(&mut self, m: &mut Memory, w: u32) -> Done {
        let (rt, rn) = (field(w, 4, 0), field(w, 9, 5));
        let (mut size, vector, opc) = (field(w, 31, 30), bit(w, 26), field(w, 23, 22));
        if vector && opc & 2 != 0 {
            if size != 0 {
                return Err(Trap::Undefined);
            }
            size = 4;
        }
        let base = self.reg_sp(rn);
        let mut back = None;
        let at = if bit(w, 24) {
            base.wrapping_add(u64::from(field(w, 21, 10)) << size)
        } else if bit(w, 21) {
            match field(w, 11, 10) {
                2 => {
                    let by = if bit(w, 12) { size } else { 0 };
                    base.wrapping_add(Self::extend(
                        self.reg(field(w, 20, 16)),
                        field(w, 15, 13),
                        by,
                    ))
                }
                0 if !vector => return self.atomic(m, w),
                _ => return Err(Trap::Undefined),
            }
        } else {
            let imm = sext(u64::from(field(w, 20, 12)), 9);
            match field(w, 11, 10) {
                0 | 2 => base.wrapping_add(imm),
                1 => {
                    back = Some(base.wrapping_add(imm));
                    base
                }
                _ => {
                    let at = base.wrapping_add(imm);
                    back = Some(at);
                    at
                }
            }
        };
        if vector {
            if opc & 1 != 0 {
                self.load_vector(m, at, size, rt)?;
            } else {
                self.store_vector(m, at, size, rt)?;
            }
        } else {
            match opc {
                0 => Self::store_sized(m, at, size, self.reg(rt))?,
                1 => {
                    let v = Self::load_sized(m, at, size)?;
                    self.set(rt, v);
                }
                // PRFM.
                2 if size == 3 => {}
                2 | 3 if size < 3 && !(opc == 3 && size == 2) => {
                    let v = sext(Self::load_sized(m, at, size)?, 8 << size);
                    self.set(rt, width(v, opc == 2));
                }
                _ => return Err(Trap::Undefined),
            }
        }
        if let Some(at) = back {
            self.set_sp(rn, at);
        }
        Ok(())
    }

    #[inline(always)]
    fn pair(&mut self, m: &mut Memory, w: u32) -> Done {
        let (rt, rt2, rn) = (field(w, 4, 0), field(w, 14, 10), field(w, 9, 5));
        let (opc, vector) = (field(w, 31, 30), bit(w, 26));
        let size = match (vector, opc) {
            (true, 0..=2) => 2 + opc,
            (false, 0 | 1) => 2,
            (false, 2) => 3,
            _ => return Err(Trap::Undefined),
        };
        let imm = sext(u64::from(field(w, 21, 15)), 7) << size;
        let base = self.reg_sp(rn);
        let moved = base.wrapping_add(imm);
        let (at, back) = match field(w, 24, 23) {
            1 => (base, Some(moved)),
            3 => (moved, Some(moved)),
            _ => (moved, None),
        };
        let second = at.wrapping_add(1 << size);
        match (bit(w, 22), vector) {
            (true, true) => {
                self.load_vector(m, at, size, rt)?;
                self.load_vector(m, second, size, rt2)?;
            }
            (false, true) => {
                self.store_vector(m, at, size, rt)?;
                self.store_vector(m, second, size, rt2)?;
            }
            (true, false) => {
                let (mut a, mut b) = (
                    Self::load_sized(m, at, size)?,
                    Self::load_sized(m, second, size)?,
                );
                if opc == 1 {
                    (a, b) = (sext(a, 32), sext(b, 32));
                }
                self.set(rt, a);
                self.set(rt2, b);
            }
            (false, false) => {
                if opc == 1 {
                    return Err(Trap::Undefined);
                }
                Self::store_sized(m, at, size, self.reg(rt))?;
                Self::store_sized(m, second, size, self.reg(rt2))?;
            }
        }
        if let Some(at) = back {
            self.set_sp(rn, at);
        }
        Ok(())
    }

    /// Exclusive, acquire and release accesses, and compare-and-swap.
    fn ordered(&mut self, m: &mut Memory, w: u32) -> Done {
        let (rt, rn, rs, rt2) = (
            field(w, 4, 0),
            field(w, 9, 5),
            field(w, 20, 16),
            field(w, 14, 10),
        );
        let (size, load) = (field(w, 31, 30), bit(w, 22));
        let at = self.reg_sp(rn);
        match (bit(w, 23), bit(w, 21)) {
            (false, false) if load => {
                let v = Self::load_sized(m, at, size)?;
                self.exclusive = Some((at, v.into()));
                self.set(rt, v);
            }
            (false, false) => {
                // Nothing else runs between a load and its store, so the bytes say whether they changed.
                let held =
                    self.exclusive.take() == Some((at, Self::load_sized(m, at, size)?.into()));
                if held {
                    Self::store_sized(m, at, size, self.reg(rt))?;
                }
                self.set(rs, u64::from(!held));
            }
            (false, true) if size >= 2 => {
                let second = at.wrapping_add(1 << size);
                let (a, b) = (
                    Self::load_sized(m, at, size)?,
                    Self::load_sized(m, second, size)?,
                );
                let both = u128::from(b) << 64 | u128::from(a);
                if load {
                    self.exclusive = Some((at, both));
                    self.set(rt, a);
                    self.set(rt2, b);
                } else {
                    let held = self.exclusive.take() == Some((at, both));
                    if held {
                        Self::store_sized(m, at, size, self.reg(rt))?;
                        Self::store_sized(m, second, size, self.reg(rt2))?;
                    }
                    self.set(rs, u64::from(!held));
                }
            }
            (true, false) if load => {
                let v = Self::load_sized(m, at, size)?;
                self.set(rt, v);
            }
            (true, false) => Self::store_sized(m, at, size, self.reg(rt))?,
            (true, true) => {
                let old = Self::load_sized(m, at, size)?;
                if old == self.reg(rs) & low(8 << size) {
                    Self::store_sized(m, at, size, self.reg(rt))?;
                }
                self.set(rs, old);
            }
            _ => return Err(Trap::Undefined),
        }
        Ok(())
    }

    /// `LDADD`, `SWP` and their relations.
    fn atomic(&mut self, m: &mut Memory, w: u32) -> Done {
        let (size, bits) = (field(w, 31, 30), 8 << field(w, 31, 30));
        let at = self.reg_sp(field(w, 9, 5));
        let old = Self::load_sized(m, at, size)?;
        let by = self.reg(field(w, 20, 16)) & low(bits);
        let signed = |v: u64| sext(v, bits) as i64;
        let new = match (bit(w, 15), field(w, 14, 12)) {
            (true, 0) => by,
            (false, 0) => old.wrapping_add(by),
            (false, 1) => old & !by,
            (false, 2) => old ^ by,
            (false, 3) => old | by,
            (false, 4) => signed(old).max(signed(by)) as u64,
            (false, 5) => signed(old).min(signed(by)) as u64,
            (false, 6) => old.max(by),
            (false, 7) => old.min(by),
            _ => return Err(Trap::Undefined),
        };
        Self::store_sized(m, at, size, new)?;
        self.set(field(w, 4, 0), old);
        Ok(())
    }
}
