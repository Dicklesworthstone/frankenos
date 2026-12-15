//! `FRM.10` (`fos-op9q`): PCI discovery over ECAM, safe and bounded.
//!
//! The MCFG table names each ECAM window. Function enumeration and the BAR
//! sizing protocol run over [`ConfigSpace`], which Frame implements with
//! volatile access to the uncached ECAM mapping and the lab implements with a
//! bus model. Nothing here touches memory directly.
#![no_std]
#![forbid(unsafe_code)]

pub const MAX_ECAM: usize = 8;
const MCFG_HEADER: usize = 44;
const MCFG_ENTRY: usize = 16;

/// One function's address on its segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Function {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// 32-bit configuration access at a dword-aligned offset below 4096.
pub trait ConfigSpace {
    fn read32(&mut self, f: Function, offset: u16) -> u32;
    fn write32(&mut self, f: Function, offset: u16, value: u32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciError {
    Signature,
    Checksum,
    Length,
    TooManyWindows,
    EcamBase(u64),
    BusRange { start: u8, end: u8 },
    ReservedBarType(usize),
    UpperHalfMissing(usize),
    BarSize(usize),
    BarAlignment(usize),
    BarWraps(usize),
    Unassigned(usize),
    NotType0(Function),
}

/// One ECAM window from the MCFG table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecam {
    /// Address of `start_bus`'s first configuration page. MCFG names bus
    /// 0's address even when the range starts later; `parse_mcfg` adds the
    /// offset.
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl Ecam {
    /// The physical address of `offset` in `f`'s 4 KiB configuration page.
    pub fn address(&self, f: Function, offset: u16) -> Option<u64> {
        if f.bus < self.start_bus
            || f.bus > self.end_bus
            || f.device > 31
            || f.function > 7
            || offset > 0xFFC
            || !offset.is_multiple_of(4)
        {
            return None;
        }
        let page = (u64::from(f.bus - self.start_bus) << 20)
            | (u64::from(f.device) << 15)
            | (u64::from(f.function) << 12);
        self.base.checked_add(page | u64::from(offset))
    }

    /// Bytes the window spans: 1 MiB per bus.
    pub fn span(&self) -> u64 {
        (u64::from(self.end_bus - self.start_bus) + 1) << 20
    }
}

fn le<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

/// Parse an ACPI MCFG table: signature, length, checksum, then 16-byte
/// allocations of base, segment and bus range.
pub fn parse_mcfg(table: &[u8]) -> Result<([Option<Ecam>; MAX_ECAM], usize), PciError> {
    if table.get(..4) != Some(b"MCFG".as_slice()) {
        return Err(PciError::Signature);
    }
    let len = le::<4>(table, 4)
        .map(u32::from_le_bytes)
        .ok_or(PciError::Length)? as usize;
    if len < MCFG_HEADER || !(len - MCFG_HEADER).is_multiple_of(MCFG_ENTRY) {
        return Err(PciError::Length);
    }
    let body = table.get(..len).ok_or(PciError::Length)?;
    if body.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) != 0 {
        return Err(PciError::Checksum);
    }
    let count = (len - MCFG_HEADER) / MCFG_ENTRY;
    if count > MAX_ECAM {
        return Err(PciError::TooManyWindows);
    }
    let mut out = [None; MAX_ECAM];
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let at = MCFG_HEADER + i * MCFG_ENTRY;
        let raw = le::<8>(body, at)
            .map(u64::from_le_bytes)
            .ok_or(PciError::Length)?;
        let segment = le::<2>(body, at + 8)
            .map(u16::from_le_bytes)
            .ok_or(PciError::Length)?;
        let start_bus = *body.get(at + 10).ok_or(PciError::Length)?;
        let end_bus = *body.get(at + 11).ok_or(PciError::Length)?;
        if start_bus > end_bus {
            return Err(PciError::BusRange {
                start: start_bus,
                end: end_bus,
            });
        }
        // MCFG gives bus 0's address. The mapped window starts `start_bus`
        // MiB later, must be 1 MiB aligned, nonzero, and must not wrap.
        let base = raw
            .checked_add(u64::from(start_bus) << 20)
            .filter(|b| *b != 0 && raw.is_multiple_of(1 << 20))
            .ok_or(PciError::EcamBase(raw))?;
        let ecam = Ecam {
            base,
            segment,
            start_bus,
            end_bus,
        };
        if base.checked_add(ecam.span()).is_none() {
            return Err(PciError::EcamBase(raw));
        }
        *slot = Some(ecam);
    }
    Ok((out, count))
}

/// A present function's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Present {
    pub at: Function,
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub header: u8,
}

/// Every present function on `ecam`'s buses, in address order, into `out`.
/// Returns how many were found; more than `out` holds are counted but not
/// stored.
pub fn enumerate(cfg: &mut impl ConfigSpace, ecam: &Ecam, out: &mut [Option<Present>]) -> usize {
    let mut found = 0;
    for bus in ecam.start_bus..=ecam.end_bus {
        for device in 0..32 {
            for function in 0..8 {
                let at = Function {
                    bus,
                    device,
                    function,
                };
                let id = cfg.read32(at, 0);
                if id & 0xFFFF == 0xFFFF {
                    if function == 0 {
                        break;
                    }
                    continue;
                }
                let class = cfg.read32(at, 8) >> 8;
                let header = (cfg.read32(at, 0x0C) >> 16) as u8;
                if let Some(slot) = out.get_mut(found) {
                    *slot = Some(Present {
                        at,
                        vendor: id as u16,
                        device: (id >> 16) as u16,
                        class,
                        header,
                    });
                }
                found += 1;
                // Only function 0 says whether functions 1-7 exist.
                if function == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    found
}

/// The first 256 bytes of a function's configuration space.
pub fn config_bytes(cfg: &mut impl ConfigSpace, f: Function) -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *chunk = cfg.read32(f, (i * 4) as u16).to_le_bytes();
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub base: u64,
    pub len: u64,
    pub memory: bool,
    pub prefetchable: bool,
}

const COMMAND: u16 = 0x04;
const DECODE: u32 = 0b11;

fn probe(cfg: &mut impl ConfigSpace, f: Function, offset: u16) -> (u32, u32) {
    let original = cfg.read32(f, offset);
    cfg.write32(f, offset, u32::MAX);
    let mask = cfg.read32(f, offset);
    cfg.write32(f, offset, original);
    (original, mask)
}

/// Size the six BARs of a type 0 function with decoding disabled, restoring
/// every register. A BAR that reads back no size bits is absent.
pub fn size_bars(cfg: &mut impl ConfigSpace, f: Function) -> Result<[Option<Bar>; 6], PciError> {
    if (cfg.read32(f, 0x0C) >> 16) as u8 & 0x7F != 0 {
        return Err(PciError::NotType0(f));
    }
    // The status half is write-one-to-clear: write zeros there so pending
    // error bits survive.
    let command = cfg.read32(f, COMMAND) & 0xFFFF;
    cfg.write32(f, COMMAND, command & !DECODE);
    let sized = size_with_decode_off(cfg, f);
    cfg.write32(f, COMMAND, command);
    sized
}

fn size_with_decode_off(
    cfg: &mut impl ConfigSpace,
    f: Function,
) -> Result<[Option<Bar>; 6], PciError> {
    let mut bars = [None; 6];
    let mut i = 0;
    while i < 6 {
        let offset = 0x10 + 4 * i as u16;
        let (original, mask) = probe(cfg, f, offset);
        let index = i;
        i += 1;
        if original & 1 == 1 {
            let size_bits = mask & !0x3;
            if size_bits == 0 {
                continue;
            }
            // A 16-bit I/O decoder reads 0 in the upper half.
            let size_bits = if size_bits & 0xFFFF_0000 == 0 {
                size_bits | 0xFFFF_0000
            } else {
                size_bits
            };
            let len = u64::from((!size_bits).wrapping_add(1));
            let base = u64::from(original & !0x3);
            let bar = check(index, base, len, false, false)?;
            if let Some(slot) = bars.get_mut(index) {
                *slot = Some(bar);
            }
            continue;
        }
        let kind = (original >> 1) & 0b11;
        let prefetchable = original & 0x8 != 0;
        // The base, the size bits read back, and the bits above a 32-bit
        // BAR's width, which decode as ones.
        let (base, raw, above) = match kind {
            0 => (
                u64::from(original & !0xF),
                u64::from(mask & !0xF),
                0xFFFF_FFFF_0000_0000,
            ),
            2 => {
                if i >= 6 {
                    return Err(PciError::UpperHalfMissing(index));
                }
                let (high, high_mask) = probe(cfg, f, offset + 4);
                i += 1;
                (
                    (u64::from(high) << 32) | u64::from(original & !0xF),
                    (u64::from(high_mask) << 32) | u64::from(mask & !0xF),
                    0,
                )
            }
            _ => return Err(PciError::ReservedBarType(index)),
        };
        if raw == 0 {
            continue;
        }
        let len = (!(raw | above)).wrapping_add(1);
        let bar = check(index, base, len, true, prefetchable)?;
        if let Some(slot) = bars.get_mut(index) {
            *slot = Some(bar);
        }
    }
    Ok(bars)
}

fn check(
    index: usize,
    base: u64,
    len: u64,
    memory: bool,
    prefetchable: bool,
) -> Result<Bar, PciError> {
    if len == 0 || !len.is_power_of_two() {
        return Err(PciError::BarSize(index));
    }
    if base == 0 {
        return Err(PciError::Unassigned(index));
    }
    if !base.is_multiple_of(len) {
        return Err(PciError::BarAlignment(index));
    }
    if base.checked_add(len).is_none() {
        return Err(PciError::BarWraps(index));
    }
    Ok(Bar {
        base,
        len,
        memory,
        prefetchable,
    })
}
