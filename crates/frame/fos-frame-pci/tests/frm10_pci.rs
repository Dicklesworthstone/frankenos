//! `FRM.10` PCI discovery against a bus model laid out as QEMU's q35 and
//! virt machines lay out a virtio-rng-pci function. The model enforces that
//! BARs are sized only with decoding disabled and that every register is
//! restored. Simulated evidence only.

use fos_frame_pci::{
    Bar, ConfigSpace, Ecam, Function, MAX_ECAM, PciError, Present, config_bytes, enumerate,
    parse_mcfg, size_bars,
};
use std::collections::BTreeMap;

/// A memory BAR's writable bits for a power-of-two size.
fn mem_mask(len: u64) -> u64 {
    !(len - 1)
}

#[derive(Clone)]
struct Func {
    regs: [u32; 64],
    /// Writable bits of each BAR register; the type bits never change.
    bar_writable: [u32; 6],
    /// A hostile device: the size probe of this BAR reads back this mask.
    lie: Option<(usize, u32)>,
    lying: bool,
}

impl Func {
    fn new(vendor: u16, device: u16, class: u32, header: u8) -> Self {
        let mut regs = [0u32; 64];
        regs[0] = u32::from(vendor) | (u32::from(device) << 16);
        // Status: capability list and a pending master abort. Command: bus
        // master, memory and I/O decode.
        regs[1] = 0x2010_0007;
        regs[2] = (class << 8) | 1;
        regs[3] = u32::from(header) << 16;
        Self {
            regs,
            bar_writable: [0; 6],
            lie: None,
            lying: false,
        }
    }

    fn io_bar(mut self, i: usize, base: u32, len: u32) -> Self {
        self.regs[4 + i] = base | 1;
        self.bar_writable[i] = !(len - 1) & !0x3 & 0xFFFF;
        self
    }

    fn mem32(mut self, i: usize, base: u32, len: u64) -> Self {
        self.regs[4 + i] = base;
        self.bar_writable[i] = mem_mask(len) as u32 & !0xF;
        self
    }

    fn mem64(mut self, i: usize, base: u64, len: u64, prefetch: bool) -> Self {
        let flags = 0b100 | if prefetch { 0x8 } else { 0 };
        self.regs[4 + i] = (base as u32) | flags;
        self.regs[5 + i] = (base >> 32) as u32;
        let mask = mem_mask(len);
        self.bar_writable[i] = mask as u32 & !0xF;
        self.bar_writable[i + 1] = (mask >> 32) as u32;
        self
    }
}

#[derive(Default)]
struct Bus {
    funcs: BTreeMap<Function, Func>,
    reads: usize,
    violations: Vec<String>,
}

impl ConfigSpace for Bus {
    fn read32(&mut self, f: Function, offset: u16) -> u32 {
        self.reads += 1;
        if !offset.is_multiple_of(4) {
            self.violations.push(format!("misaligned read {offset:#x}"));
        }
        let reg = usize::from(offset / 4);
        let Some(func) = self.funcs.get_mut(&f) else {
            return u32::MAX;
        };
        match func.lie {
            Some((bar, mask)) if func.lying && reg == 4 + bar => {
                func.lying = false;
                mask
            }
            _ => func.regs.get(reg).copied().unwrap_or(u32::MAX),
        }
    }

    fn write32(&mut self, f: Function, offset: u16, value: u32) {
        let Some(func) = self.funcs.get_mut(&f) else {
            self.violations.push(format!("write to absent {f:?}"));
            return;
        };
        let reg = usize::from(offset / 4);
        match reg {
            1 => {
                // Status error bits are write-one-to-clear and the rest are
                // read-only; command takes the low half.
                let status = (func.regs[1] >> 16) & !(value >> 16 & STATUS_RW1C);
                func.regs[1] = (status << 16) | (value & 0xFFFF);
            }
            4..=9 => {
                if func.regs[1] & 0b11 != 0 {
                    self.violations
                        .push(format!("BAR {} written with decode on", reg - 4));
                }
                if value == u32::MAX && func.lie.map(|(bar, _)| 4 + bar) == Some(reg) {
                    func.lying = true;
                    return;
                }
                let w = func.bar_writable[reg - 4];
                func.regs[reg] = (value & w) | (func.regs[reg] & !w);
            }
            _ => self
                .violations
                .push(format!("unexpected write {offset:#x}")),
        }
    }
}

const STATUS_RW1C: u32 = 0xF900;

const RNG: Function = Function {
    bus: 0,
    device: 3,
    function: 0,
};

/// QEMU q35 with a host bridge, a multifunction device and a modern
/// virtio-rng-pci whose BAR4 sits above 4 GiB.
fn q35() -> Bus {
    let mut bus = Bus::default();
    let at = |bus, device, function| Function {
        bus,
        device,
        function,
    };
    bus.funcs
        .insert(at(0, 0, 0), Func::new(0x8086, 0x29C0, 0x06_00_00, 0));
    bus.funcs
        .insert(at(0, 1, 0), Func::new(0x1234, 0x1111, 0x03_00_00, 0x80));
    bus.funcs
        .insert(at(0, 1, 2), Func::new(0x1234, 0x1112, 0x03_80_00, 0));
    bus.funcs.insert(
        RNG,
        Func::new(0x1AF4, 0x1044, 0x00_FF_00, 0)
            .mem32(1, 0xFEB0_0000, 0x1000)
            .mem64(4, 0x80_0000_0000, 0x4000, true),
    );
    // A stray function behind a single-function device: never scanned.
    bus.funcs
        .insert(at(0, 3, 1), Func::new(0xDEAD, 0xBEEF, 0, 0));
    bus.funcs
        .insert(at(2, 0, 0), Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
    bus
}

fn mcfg(entries: &[(u64, u16, u8, u8)]) -> Vec<u8> {
    let len = 44 + 16 * entries.len();
    let mut t = vec![0u8; len];
    t[..4].copy_from_slice(b"MCFG");
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    t[8] = 1;
    for (i, &(base, segment, start, end)) in entries.iter().enumerate() {
        let at = 44 + 16 * i;
        t[at..at + 8].copy_from_slice(&base.to_le_bytes());
        t[at + 8..at + 10].copy_from_slice(&segment.to_le_bytes());
        t[at + 10] = start;
        t[at + 11] = end;
    }
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

#[test]
fn frm10_mcfg_names_ecam_windows() {
    let (windows, n) = parse_mcfg(&mcfg(&[(0xB000_0000, 0, 0, 255)])).unwrap();
    let q35 = Ecam {
        base: 0xB000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    };
    assert_eq!((n, windows[0]), (1, Some(q35)));
    assert_eq!(q35.span(), 256 << 20);
    let rng_cap = q35.address(RNG, 0x40).unwrap();
    assert_eq!(rng_cap, 0xB000_0000 + (3 << 15) + 0x40);
    let partial = Ecam {
        base: 0x40_1000_0000,
        segment: 1,
        start_bus: 0x10,
        end_bus: 0x1F,
    };
    let f = Function {
        bus: 0x11,
        device: 31,
        function: 7,
    };
    assert_eq!(
        partial.address(f, 0xFFC),
        Some(0x40_1000_0000 + (1 << 20) + (31 << 15) + (7 << 12) + 0xFFC)
    );
    for (f, offset) in [
        (
            Function {
                bus: 0x0F,
                device: 0,
                function: 0,
            },
            0,
        ),
        (
            Function {
                bus: 0x20,
                device: 0,
                function: 0,
            },
            0,
        ),
        (
            Function {
                bus: 0x10,
                device: 32,
                function: 0,
            },
            0,
        ),
        (
            Function {
                bus: 0x10,
                device: 0,
                function: 8,
            },
            0,
        ),
        (
            Function {
                bus: 0x10,
                device: 0,
                function: 0,
            },
            0x1000,
        ),
        (
            Function {
                bus: 0x10,
                device: 0,
                function: 0,
            },
            2,
        ),
    ] {
        assert_eq!(partial.address(f, offset), None, "{f:?} {offset:#x}");
    }

    let mut bad_sum = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    bad_sum[50] ^= 1;
    let mut short = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    short[4] = 50;
    let mut wrong = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    wrong[0] = b'X';
    let mut truncated = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    truncated.truncate(50);
    let cases: [(&str, Vec<u8>, PciError); 8] = [
        ("signature", wrong, PciError::Signature),
        ("checksum", bad_sum, PciError::Checksum),
        ("partial entry", short, PciError::Length),
        ("table shorter than its length", truncated, PciError::Length),
        (
            "bus range reversed",
            mcfg(&[(0xB000_0000, 0, 9, 3)]),
            PciError::BusRange { start: 9, end: 3 },
        ),
        (
            "unaligned base",
            mcfg(&[(0xB000_8000, 0, 0, 0)]),
            PciError::EcamBase(0xB000_8000),
        ),
        ("zero base", mcfg(&[(0, 0, 0, 0)]), PciError::EcamBase(0)),
        (
            "too many windows",
            mcfg(&[(0xB000_0000, 0, 0, 0); MAX_ECAM + 1]),
            PciError::TooManyWindows,
        ),
    ];
    for (name, table, want) in cases {
        assert_eq!(parse_mcfg(&table).err(), Some(want), "{name}");
    }
    // Firmware may hand over a larger mapping: bytes past the length are
    // neither checksummed nor parsed.
    let mut mapped = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    mapped.extend_from_slice(&[0x5A; 20]);
    assert_eq!(parse_mcfg(&mapped).unwrap().1, 1);
    let wraps = mcfg(&[(0xFFFF_FFFF_FFF0_0000, 0, 0, 1)]);
    assert_eq!(
        parse_mcfg(&wraps).err(),
        Some(PciError::EcamBase(0xFFFF_FFFF_FFF0_0000))
    );
}

#[test]
fn frm10_partial_bus_ranges_start_at_their_first_bus() {
    // MCFG names bus 0's address; buses 0x10..=0x1F start 16 MiB later.
    let (windows, n) = parse_mcfg(&mcfg(&[(0x40_0000_0000, 1, 0x10, 0x1F)])).unwrap();
    let want = Ecam {
        base: 0x40_0100_0000,
        segment: 1,
        start_bus: 0x10,
        end_bus: 0x1F,
    };
    assert_eq!((n, windows[0]), (1, Some(want)));
    let first = Function {
        bus: 0x10,
        device: 0,
        function: 0,
    };
    let last = Function {
        bus: 0x1F,
        device: 31,
        function: 7,
    };
    // Every address is the one bus 0's base implies, and none leaves the window.
    assert_eq!(want.address(first, 0), Some(0x40_0000_0000 + (0x10 << 20)));
    assert_eq!(
        want.address(last, 0xFFC),
        Some(0x40_0000_0000 + (0x1F << 20) + (31 << 15) + (7 << 12) + 0xFFC)
    );
    assert_eq!(want.base + want.span(), 0x40_0000_0000 + (0x20 << 20));
    // A zero raw base is fine when the range starts past bus 0.
    let (low, _) = parse_mcfg(&mcfg(&[(0, 0, 0x80, 0x80)])).unwrap();
    assert_eq!(low[0].map(|e| e.base), Some(0x80 << 20));
    // The offset itself, or the end past it, may overflow: both are refused
    // with the table's raw value, including an offset that would wrap to a
    // plausible low window.
    let top = 0xFFFF_FFFF_FFF0_0000;
    for (raw, start, end) in [
        (top, 1, 1),
        (top, 2, 2),
        (top - (0x10 << 20), 0x10, 0x10),
        (top - (0xF << 20), 0x10, 0x10),
    ] {
        assert_eq!(
            parse_mcfg(&mcfg(&[(raw, 0, start, end)])).err(),
            Some(PciError::EcamBase(raw)),
            "{raw:#x} buses {start}..={end}"
        );
    }
    // The last window that ends below 2^64 still parses.
    let (fit, _) = parse_mcfg(&mcfg(&[(top - (0x11 << 20), 0, 0x10, 0x10)])).unwrap();
    assert_eq!(fit[0].map(|e| e.base), Some(top - (1 << 20)));
}

#[test]
fn frm10_enumeration_follows_multifunction_rules() {
    let mut bus = q35();
    let ecam = Ecam {
        base: 0xB000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 2,
    };
    let mut out = [None; 8];
    let n = enumerate(&mut bus, &ecam, &mut out);
    let found: Vec<(Function, u16, u16)> = out
        .iter()
        .flatten()
        .map(|p| (p.at, p.vendor, p.device))
        .collect();
    let at = |bus, device, function| Function {
        bus,
        device,
        function,
    };
    assert_eq!(
        found,
        vec![
            (at(0, 0, 0), 0x8086, 0x29C0),
            (at(0, 1, 0), 0x1234, 0x1111),
            (at(0, 1, 2), 0x1234, 0x1112),
            (at(0, 3, 0), 0x1AF4, 0x1044),
            (at(2, 0, 0), 0x1AF4, 0x1042),
        ]
    );
    assert_eq!(n, 5);
    let rng: &Present = out[3].as_ref().unwrap();
    assert_eq!((rng.class, rng.header), (0x00_FF_00, 0));
    // A full table still reports the count.
    let mut two = [None; 2];
    assert_eq!(enumerate(&mut bus, &ecam, &mut two), 5);
    assert_eq!(two[1].map(|p| p.at), Some(at(0, 1, 0)));
    // The scan is bounded: absent function 0 skips the other seven.
    let before = bus.reads;
    let empty = Ecam {
        base: 0xB000_0000,
        segment: 0,
        start_bus: 5,
        end_bus: 5,
    };
    assert_eq!(enumerate(&mut bus, &empty, &mut out), 0);
    assert_eq!(bus.reads - before, 32);
    assert_eq!(bus.violations, Vec::<String>::new());
}

#[test]
fn frm10_bar_sizing_restores_every_register() {
    let mut bus = q35();
    let before = bus.funcs[&RNG].regs;
    let bars = size_bars(&mut bus, RNG).unwrap();
    let mmio = |base, len, prefetchable| {
        Some(Bar {
            base,
            len,
            memory: true,
            prefetchable,
        })
    };
    assert_eq!(
        bars,
        [
            None,
            mmio(0xFEB0_0000, 0x1000, false),
            None,
            None,
            mmio(0x80_0000_0000, 0x4000, true),
            None
        ]
    );
    assert_eq!(bus.funcs[&RNG].regs, before, "BARs and command restored");
    assert_eq!(bus.violations, Vec::<String>::new());
    // Configuration bytes feed the virtio parser unchanged.
    let bytes = config_bytes(&mut bus, RNG);
    assert_eq!(&bytes[..4], &[0xF4, 0x1A, 0x44, 0x10]);
    assert_eq!(
        &bytes[8..12],
        &[0x01, 0x00, 0xFF, 0x00],
        "revision and class"
    );
    assert_eq!(bytes[0x14..0x18], 0xFEB0_0000u32.to_le_bytes(), "BAR1");
    // A multifunction type 0 function sizes like any other.
    let multi = Function {
        bus: 0,
        device: 1,
        function: 0,
    };
    assert_eq!(size_bars(&mut bus, multi), Ok([None; 6]));
    // A transitional device's legacy I/O BAR is sized too, as I/O.
    let mut legacy = Bus::default();
    legacy.funcs.insert(
        RNG,
        Func::new(0x1AF4, 0x1005, 0x00_FF_00, 0)
            .io_bar(0, 0xC000, 0x20)
            .mem32(1, 0xFEB0_0000, 0x1000),
    );
    let bars = size_bars(&mut legacy, RNG).unwrap();
    assert_eq!(
        bars[0],
        Some(Bar {
            base: 0xC000,
            len: 0x20,
            memory: false,
            prefetchable: false
        })
    );
    assert_eq!(legacy.violations, Vec::<String>::new());
}

#[test]
fn frm10_hostile_bars_are_refused_and_restored() {
    let rng = || Func::new(0x1AF4, 0x1044, 0x00_FF_00, 0);
    let mut odd = rng().mem32(1, 0xFEB0_0000, 0x1000);
    odd.bar_writable[1] = 0xFFFF_E7F0;
    let mut reserved = rng();
    reserved.regs[4 + 2] = 0xFE00_0002;
    reserved.bar_writable[2] = 0xFFFF_F000;
    // Honest registers cannot hold an unaligned base: the device must lie
    // about its size on the all-ones probe.
    let mut unaligned = rng().mem32(1, 0xFEB0_1000, 0x1000);
    unaligned.lie = Some((1, 0xFFFF_E000));
    let mut no_size = rng().mem32(1, 0xFEB0_0000, 0x1000);
    no_size.lie = Some((1, 0x0000_0000));
    let cases: [(&str, Func, PciError); 6] = [
        ("size not a power of two", odd, PciError::BarSize(1)),
        (
            "base unaligned to size",
            unaligned,
            PciError::BarAlignment(1),
        ),
        (
            "unassigned",
            rng().mem32(1, 0, 0x1000),
            PciError::Unassigned(1),
        ),
        (
            "64-bit in the last slot",
            rng().mem32(5, 0xFE00_0004, 0x1000),
            PciError::UpperHalfMissing(5),
        ),
        ("reserved type", reserved, PciError::ReservedBarType(2)),
        (
            "wraps",
            rng().mem64(4, 0xFFFF_FFFF_FFFF_C000, 0x4000, false),
            PciError::BarWraps(4),
        ),
    ];
    for (name, func, want) in cases {
        let mut bus = Bus::default();
        let before = func.regs;
        bus.funcs.insert(RNG, func);
        assert_eq!(size_bars(&mut bus, RNG).err(), Some(want), "{name}");
        assert_eq!(bus.funcs[&RNG].regs, before, "{name}: everything restored");
        assert_eq!(bus.violations, Vec::<String>::new(), "{name}");
    }
    // A BAR that reads back no size bits is absent, not an error.
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, no_size);
    assert_eq!(size_bars(&mut bus, RNG).unwrap()[1], None);
    let mut bridge = Bus::default();
    bridge
        .funcs
        .insert(RNG, Func::new(0x8086, 0x1234, 0x06_04_00, 1));
    assert_eq!(
        size_bars(&mut bridge, RNG).err(),
        Some(PciError::NotType0(RNG))
    );
}
