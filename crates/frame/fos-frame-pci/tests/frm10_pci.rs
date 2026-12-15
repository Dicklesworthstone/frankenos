//! `FRM.10` PCI discovery against a bus model laid out as QEMU's q35 and
//! virt machines lay out a virtio-rng-pci function. The model enforces that
//! BARs are sized only with decoding disabled and that every register is
//! restored. Simulated evidence only.

use fos_frame_pci::{
    Bar, COMMAND_BUS_MASTER, COMMAND_INTX_DISABLE, COMMAND_IO, COMMAND_MEMORY, ConfigRead,
    ConfigSpace, Ecam, Function, Isolation, MAX_ECAM, PciError, Present, config_bytes,
    discover_mcfg, enumerate, isolation, parse_mcfg, requester_id, set_command, size_bars,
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
    /// Command bits hardwired to the given values: (mask, value).
    stuck: (u32, u32),
    /// Removed from the bus by its next command write.
    vanish: bool,
    /// Extended configuration space from 0x100; anything else reads 0.
    ext: BTreeMap<u16, u32>,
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
            stuck: (0, 0),
            vanish: false,
            ext: BTreeMap::new(),
        }
    }

    /// A bridge on `primary` forwarding `secondary` through `subordinate`.
    fn bridge(primary: u8, secondary: u8, subordinate: u8) -> Self {
        let mut b = Self::new(0x8086, 0x2448, 0x06_04_00, 1);
        b.regs[6] =
            u32::from(primary) | (u32::from(secondary) << 8) | (u32::from(subordinate) << 16);
        b
    }

    /// A PCI Express capability at 0x40 with this device/port type.
    fn express(mut self, port: u8, flr: bool) -> Self {
        self.regs[13] = 0x40;
        self.regs[16] = 0x10 | (u32::from((port << 4) | 2) << 16);
        self.regs[17] = if flr { 1 << 28 } else { 0 };
        self
    }

    /// An ACS extended capability at 0x100 with these control bits set.
    fn acs(mut self, control: u32) -> Self {
        self.ext.insert(0x100, 0x0001_000D);
        self.ext.insert(0x104, 0x7F | (control << 16));
        self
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
    writes: usize,
    violations: Vec<String>,
}

impl ConfigRead for Bus {
    fn read32(&mut self, f: Function, offset: u16) -> u32 {
        self.reads += 1;
        if !offset.is_multiple_of(4) {
            self.violations.push(format!("misaligned read {offset:#x}"));
        }
        let reg = usize::from(offset / 4);
        let Some(func) = self.funcs.get_mut(&f) else {
            return u32::MAX;
        };
        if offset >= 0x100 {
            return func.ext.get(&offset).copied().unwrap_or(0);
        }
        match func.lie {
            Some((bar, mask)) if func.lying && reg == 4 + bar => {
                func.lying = false;
                mask
            }
            _ => func.regs.get(reg).copied().unwrap_or(u32::MAX),
        }
    }
}

impl ConfigSpace for Bus {
    fn write32(&mut self, f: Function, offset: u16, value: u32) {
        self.writes += 1;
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
                let (mask, fixed) = func.stuck;
                let command = (value & 0xFFFF & !mask) | (fixed & mask);
                func.regs[1] = (status << 16) | command;
                if func.vanish {
                    self.funcs.remove(&f);
                }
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

#[test]
fn frm10_command_changes_only_named_bits_and_reads_back() {
    let mut bus = q35();
    // The model starts with I/O, memory and bus master on, and a pending
    // master abort in the status half.
    assert_eq!(bus.funcs[&RNG].regs[1], 0x2010_0007);
    let steps = [
        (COMMAND_BUS_MASTER, false, 0x0003),
        (COMMAND_BUS_MASTER, false, 0x0003),
        (COMMAND_IO | COMMAND_MEMORY, false, 0x0000),
        (COMMAND_MEMORY, true, 0x0002),
        (COMMAND_BUS_MASTER | COMMAND_INTX_DISABLE, true, 0x0406),
        (COMMAND_INTX_DISABLE, false, 0x0006),
    ];
    for (bits, on, want) in steps {
        assert_eq!(
            set_command(&mut bus, RNG, bits, on),
            Ok(want),
            "{bits:#x} {on}"
        );
        // Only the command changed: the master abort is still pending.
        assert_eq!(bus.funcs[&RNG].regs[1], 0x2010_0000 | u32::from(want));
    }
    // Bits outside the four named ones, or none, are refused before any
    // access.
    let (reads, writes) = (bus.reads, bus.writes);
    for bits in [0, 1 << 3, 1 << 6, 1 << 8, 0xFFFF] {
        assert_eq!(
            set_command(&mut bus, RNG, bits, true),
            Err(PciError::CommandBits(bits))
        );
    }
    assert_eq!((bus.reads, bus.writes), (reads, writes));
    // An absent function is refused without a write.
    let absent = Function {
        bus: 0,
        device: 9,
        function: 0,
    };
    assert_eq!(
        set_command(&mut bus, absent, COMMAND_BUS_MASTER, false),
        Err(PciError::Absent(absent))
    );
    assert_eq!(bus.writes, writes);
    assert_eq!(bus.violations, Vec::<String>::new());
}

#[test]
fn frm10_command_readback_must_show_the_change() {
    // Bus mastering hardwired on: clearing it is refused, because the
    // function can still issue DMA.
    let mut bus = q35();
    bus.funcs.get_mut(&RNG).unwrap().stuck = (0x4, 0x4);
    assert_eq!(
        set_command(&mut bus, RNG, COMMAND_BUS_MASTER, false),
        Err(PciError::CommandStuck {
            at: RNG,
            wanted: 0x0003,
            read: 0x0007,
        })
    );
    // Hardwired off: setting it is refused too.
    bus.funcs.get_mut(&RNG).unwrap().stuck = (0x4, 0);
    assert_eq!(
        set_command(&mut bus, RNG, COMMAND_BUS_MASTER, true),
        Err(PciError::CommandStuck {
            at: RNG,
            wanted: 0x0007,
            read: 0x0003,
        })
    );
    // A bit outside the change may move (this device forces the interrupt
    // disable on at any command write): the change still took, and the call
    // returns what the register now holds.
    bus.funcs.get_mut(&RNG).unwrap().stuck = (0x400, 0x400);
    assert_eq!(
        set_command(&mut bus, RNG, COMMAND_MEMORY, false),
        Ok(0x0401)
    );
    // A function removed by the write reads back all ones: absent, not
    // changed.
    bus.funcs.get_mut(&RNG).unwrap().vanish = true;
    assert_eq!(
        set_command(&mut bus, RNG, COMMAND_BUS_MASTER, false),
        Err(PciError::Absent(RNG))
    );
    assert_eq!(bus.violations, Vec::<String>::new());
}

const ROOT_PORT: u8 = 4;
const UPSTREAM: u8 = 5;
const DOWNSTREAM: u8 = 6;
const PCIE_TO_PCI: u8 = 7;
const INTEGRATED: u8 = 9;
/// ACS source validation, request and completion redirect, upstream
/// forwarding.
const PORT_ACS: u32 = 0b1_1101;

fn at(bus: u8, device: u8, function: u8) -> Function {
    Function {
        bus,
        device,
        function,
    }
}

fn window() -> Ecam {
    Ecam {
        base: 0xB000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 15,
    }
}

fn present(bus: &mut Bus) -> Vec<Present> {
    let mut out = [None; 32];
    let n = enumerate(bus, &window(), &mut out);
    out[..n].iter().map(|p| p.unwrap()).collect()
}

/// Every enumerated function's isolation facts; configuration is only read.
fn derive(bus: &mut Bus) -> Result<Vec<Isolation>, PciError> {
    let found = present(bus);
    let mut out = [None; 32];
    let writes = bus.writes;
    let n = isolation(bus, &window(), &found, &mut out)?;
    assert_eq!(bus.writes, writes, "reads only");
    assert_eq!(n, found.len());
    Ok(out[..n].iter().map(|i| i.unwrap()).collect())
}

/// DRV.01's rule (`shares_isolation_dependency`), closed transitively: the
/// sets of functions that must be granted together, in address order.
fn groups(facts: &[Isolation]) -> Vec<Vec<Function>> {
    let shares = |a: &Isolation, b: &Isolation| {
        a.requester_id == b.requester_id
            || a.reset_domain == b.reset_domain
            || (a.peer_group == b.peer_group && (!a.acs_isolated || !b.acs_isolated))
    };
    let mut label: Vec<usize> = (0..facts.len()).collect();
    for i in 0..facts.len() {
        for j in 0..facts.len() {
            if shares(&facts[i], &facts[j]) && label[i] != label[j] {
                let (keep, merge) = (label[i].min(label[j]), label[i].max(label[j]));
                label
                    .iter_mut()
                    .filter(|l| **l == merge)
                    .for_each(|l| *l = keep);
            }
        }
    }
    let mut out: BTreeMap<usize, Vec<Function>> = BTreeMap::new();
    for (l, fact) in label.iter().zip(facts) {
        out.entry(*l).or_default().push(fact.at);
    }
    out.into_values().collect()
}

fn fact(facts: &[Isolation], f: Function) -> Isolation {
    *facts.iter().find(|i| i.at == f).unwrap()
}

/// q35 as QEMU builds it: virtio-blk, -net and -rng on the root bus, and
/// the ICH9 LPC, SATA and SMBus functions of device 0x1F.
fn q35_virtio() -> Bus {
    let mut bus = Bus::default();
    bus.funcs
        .insert(at(0, 0, 0), Func::new(0x8086, 0x29C0, 0x06_00_00, 0));
    for (device, id) in [(2, 0x1042), (3, 0x1041), (4, 0x1044)] {
        bus.funcs
            .insert(at(0, device, 0), Func::new(0x1AF4, id, 0x01_00_00, 0));
    }
    bus.funcs
        .insert(at(0, 0x1F, 0), Func::new(0x8086, 0x2918, 0x06_01_00, 0x80));
    bus.funcs
        .insert(at(0, 0x1F, 2), Func::new(0x8086, 0x2922, 0x01_06_01, 0));
    bus.funcs
        .insert(at(0, 0x1F, 3), Func::new(0x8086, 0x2930, 0x0C_05_00, 0));
    bus
}

#[test]
fn frm10_isolation_keeps_q35_virtio_functions_apart() {
    assert_eq!(requester_id(at(0x12, 0x1F, 7)), 0x12FF);
    assert_eq!(requester_id(at(0, 2, 0)), 0x0010);
    // Out-of-range device and function numbers never reach the bus field.
    assert_eq!(requester_id(at(0, 0x20, 8)), 0);
    let facts = derive(&mut q35_virtio()).unwrap();
    assert_eq!(
        fact(&facts, at(0, 2, 0)),
        Isolation {
            at: at(0, 2, 0),
            requester_id: 0x0010,
            reset_domain: 0x0010,
            peer_group: 0x0010,
            acs_isolated: true,
        }
    );
    // Device 0x1F has several functions, none able to reset alone or
    // enforcing ACS: one reset and one peer group.
    assert_eq!(
        fact(&facts, at(0, 0x1F, 3)),
        Isolation {
            at: at(0, 0x1F, 3),
            requester_id: 0x00FB,
            reset_domain: 0x00F8,
            peer_group: 0x00F8,
            acs_isolated: false,
        }
    );
    assert_eq!(
        groups(&facts),
        vec![
            vec![at(0, 0, 0)],
            vec![at(0, 2, 0)],
            vec![at(0, 3, 0)],
            vec![at(0, 4, 0)],
            vec![at(0, 0x1F, 0), at(0, 0x1F, 2), at(0, 0x1F, 3)],
        ]
    );
    // An unprogrammed bridge (secondary bus 0) leads nowhere and changes
    // nothing.
    let mut bus = q35_virtio();
    bus.funcs.insert(at(0, 0x15, 0), Func::bridge(0, 0, 0));
    let with = derive(&mut bus).unwrap();
    assert_eq!(fact(&with, at(0, 2, 0)), fact(&facts, at(0, 2, 0)));
}

/// Root ports with and without ACS, a switch below one of them whose third
/// downstream port enforces ACS only if `third_acs`, and a PCIe-to-PCI
/// bridge with two conventional devices.
fn ports(third_acs: bool) -> Bus {
    let mut bus = Bus::default();
    let endpoint = || Func::new(0x1B36, 0x0010, 0x01_08_02, 0).express(0, true);
    let mut put = |f: Function, func: Func| {
        bus.funcs.insert(f, func);
    };
    put(at(0, 0, 0), Func::new(0x8086, 0x29C0, 0x06_00_00, 0));
    put(
        at(0, 0x10, 0),
        Func::bridge(0, 1, 1)
            .express(ROOT_PORT, false)
            .acs(PORT_ACS),
    );
    put(
        at(0, 0x11, 0),
        Func::bridge(0, 2, 2).express(ROOT_PORT, false),
    );
    // Without upstream forwarding, ACS does not isolate.
    put(
        at(0, 0x12, 0),
        Func::bridge(0, 3, 3)
            .express(ROOT_PORT, false)
            .acs(PORT_ACS & !0b1_0000),
    );
    put(
        at(0, 0x13, 0),
        Func::bridge(0, 4, 8)
            .express(ROOT_PORT, false)
            .acs(PORT_ACS),
    );
    // ACS on a bridge that is not a root port proves nothing.
    put(
        at(0, 0x14, 0),
        Func::bridge(0, 9, 10)
            .express(PCIE_TO_PCI, false)
            .acs(PORT_ACS),
    );
    put(at(1, 0, 0), endpoint());
    put(at(2, 0, 0), endpoint());
    put(at(3, 0, 0), endpoint());
    put(at(4, 0, 0), Func::bridge(4, 5, 8).express(UPSTREAM, false));
    for (device, secondary, acs) in [(0, 6, true), (1, 7, true), (2, 8, third_acs)] {
        let port = Func::bridge(5, secondary, secondary).express(DOWNSTREAM, false);
        put(
            at(5, device, 0),
            if acs { port.acs(PORT_ACS) } else { port },
        );
        put(at(secondary, 0, 0), endpoint());
    }
    put(at(9, 1, 0), Func::new(0x8086, 0x100E, 0x02_00_00, 0));
    put(at(9, 2, 0), Func::new(0x8086, 0x100E, 0x02_00_00, 0));
    put(at(9, 3, 0), Func::bridge(9, 10, 10));
    put(at(10, 0, 0), Func::new(0x8086, 0x100E, 0x02_00_00, 0));
    bus
}

#[test]
fn frm10_isolation_follows_ports_and_acs() {
    let facts = derive(&mut ports(true)).unwrap();
    // Below a root port enforcing ACS, through a switch whose downstream
    // ports all enforce it: the root port's peer group, isolated.
    assert_eq!(
        fact(&facts, at(6, 0, 0)),
        Isolation {
            at: at(6, 0, 0),
            requester_id: 0x0600,
            reset_domain: 0x0600,
            peer_group: 0x0098,
            acs_isolated: true,
        }
    );
    // Behind the PCIe-to-PCI bridge: its requester ID and reset, and the
    // peer group of every root-bus bridge without ACS, the lowest of them
    // (0x11) naming it.
    assert_eq!(
        fact(&facts, at(9, 2, 0)),
        Isolation {
            at: at(9, 2, 0),
            requester_id: 0x00A0,
            reset_domain: 0x00A0,
            peer_group: 0x0088,
            acs_isolated: false,
        }
    );
    // Below a second conventional bridge: still the topmost one's.
    assert_eq!(
        fact(&facts, at(10, 0, 0)),
        Isolation {
            at: at(10, 0, 0),
            requester_id: 0x00A0,
            reset_domain: 0x00A0,
            peer_group: 0x0088,
            acs_isolated: false,
        }
    );
    assert_eq!(
        (
            fact(&facts, at(2, 0, 0)).acs_isolated,
            fact(&facts, at(3, 0, 0)).acs_isolated
        ),
        (false, false)
    );
    let mut isolated = vec![
        vec![at(0, 0, 0)],
        vec![at(0, 0x10, 0)],
        vec![
            at(0, 0x11, 0),
            at(0, 0x14, 0),
            at(2, 0, 0),
            at(3, 0, 0),
            at(9, 1, 0),
            at(9, 2, 0),
            at(9, 3, 0),
            at(10, 0, 0),
        ],
        vec![at(0, 0x12, 0)],
        vec![at(0, 0x13, 0)],
        vec![at(1, 0, 0)],
    ];
    let switch = [
        at(4, 0, 0),
        at(5, 0, 0),
        at(5, 1, 0),
        at(5, 2, 0),
        at(6, 0, 0),
        at(7, 0, 0),
        at(8, 0, 0),
    ];
    let mut want = isolated.clone();
    want.extend(switch.iter().map(|f| vec![*f]));
    assert_eq!(groups(&facts), want);
    // One downstream port without ACS lets its device reach the rest of
    // the root port's subtree: all of it is granted together.
    let facts = derive(&mut ports(false)).unwrap();
    assert!(!fact(&facts, at(8, 0, 0)).acs_isolated);
    assert!(fact(&facts, at(7, 0, 0)).acs_isolated);
    isolated[4].extend(switch);
    assert_eq!(groups(&facts), isolated);
}

#[test]
fn frm10_isolation_splits_a_device_only_with_reset_and_acs() {
    let device = |flr1: bool, acs1: u32| {
        let mut bus = Bus::default();
        bus.funcs.insert(
            at(0, 5, 0),
            Func::new(0x1B36, 0x0010, 0x01_08_02, 0x80)
                .express(INTEGRATED, true)
                .acs(0b1100),
        );
        bus.funcs.insert(
            at(0, 5, 1),
            Func::new(0x1B36, 0x0010, 0x01_08_02, 0)
                .express(INTEGRATED, flr1)
                .acs(acs1),
        );
        derive(&mut bus).unwrap()
    };
    // Each function resets alone and enforces request and completion
    // redirect: apart.
    let facts = device(true, 0b1100);
    assert_eq!(
        fact(&facts, at(0, 5, 1)),
        Isolation {
            at: at(0, 5, 1),
            requester_id: 0x0029,
            reset_domain: 0x0029,
            peer_group: 0x0028,
            acs_isolated: true,
        }
    );
    assert_eq!(groups(&facts).len(), 2);
    // One function without function-level reset makes the device one reset.
    let facts = device(false, 0b1100);
    assert_eq!(fact(&facts, at(0, 5, 1)).reset_domain, 0x0028);
    assert_eq!(groups(&facts), vec![vec![at(0, 5, 0), at(0, 5, 1)]]);
    // One function without completion redirect can reach the other.
    let facts = device(true, PORT_ACS & !0b1000);
    assert!(!fact(&facts, at(0, 5, 1)).acs_isolated);
    assert_eq!(groups(&facts), vec![vec![at(0, 5, 0), at(0, 5, 1)]]);
}

#[test]
fn frm10_isolation_refuses_an_unknown_topology() {
    let behind = |bridges: &[(Function, Func)], child: Function| {
        let mut bus = Bus::default();
        for (f, func) in bridges {
            bus.funcs.insert(*f, func.clone());
        }
        bus.funcs
            .insert(child, Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
        bus
    };
    // A bridge missing from what was enumerated: its devices' bus has no
    // way up.
    let mut bus = behind(&[(at(0, 0x10, 0), Func::bridge(0, 3, 3))], at(3, 0, 0));
    let found: Vec<Present> = present(&mut bus)
        .into_iter()
        .filter(|p| p.at.bus != 0)
        .collect();
    let mut out = [None; 4];
    assert_eq!(
        isolation(&mut bus, &window(), &found, &mut out),
        Err(PciError::Topology(at(3, 0, 0)))
    );
    // Two bridges claiming one bus.
    let mut bus = behind(
        &[
            (at(0, 0x10, 0), Func::bridge(0, 3, 3)),
            (at(0, 0x11, 0), Func::bridge(0, 3, 3)),
        ],
        at(3, 0, 0),
    );
    assert_eq!(derive(&mut bus), Err(PciError::Topology(at(0, 0x11, 0))));
    // A bridge claiming a bus before its own: a loop.
    let mut bus = behind(
        &[
            (at(0, 0x10, 0), Func::bridge(0, 3, 3)),
            (at(3, 0, 0), Func::bridge(3, 2, 2)),
        ],
        at(2, 0, 0),
    );
    assert_eq!(derive(&mut bus), Err(PciError::Topology(at(3, 0, 0))));
    // Capability lists that loop are walked a bounded number of times and
    // prove nothing: a bridge whose list never reaches the PCI Express
    // capability is conventional, and a root port whose extended list never
    // reaches ACS does not isolate.
    let mut looping = Func::bridge(0, 3, 3);
    looping.regs[13] = 0x40;
    looping.regs[16] = 0x09 | (0x40 << 8);
    let mut no_acs = Func::bridge(0, 4, 4).express(ROOT_PORT, false);
    no_acs.ext.insert(0x100, 0x0001 | (1 << 16) | (0x100 << 20));
    let mut bus = behind(
        &[(at(0, 0x10, 0), looping), (at(0, 0x11, 0), no_acs)],
        at(3, 0, 0),
    );
    bus.funcs
        .insert(at(4, 0, 0), Func::new(0x1AF4, 0x1041, 0x02_00_00, 0));
    let facts = derive(&mut bus).unwrap();
    assert_eq!(fact(&facts, at(3, 0, 0)).requester_id, 0x0080);
    assert!(!fact(&facts, at(4, 0, 0)).acs_isolated);
    // Lists are followed past other capabilities: the PCI Express
    // capability behind power management, ACS behind AER.
    let mut late = Func::bridge(0, 3, 3);
    late.regs[13] = 0x40;
    late.regs[16] = 0x01 | (0x50 << 8);
    late.regs[20] = 0x10 | (u32::from((ROOT_PORT << 4) | 2) << 16);
    late.ext.insert(0x100, 0x0001 | (1 << 16) | (0x140 << 20));
    late.ext.insert(0x140, 0x0001_000D);
    late.ext.insert(0x144, 0x7F | (PORT_ACS << 16));
    // A capability pointer is ignored when the status register says there
    // is no list: conventional.
    let mut unlisted = Func::bridge(0, 4, 4)
        .express(ROOT_PORT, false)
        .acs(PORT_ACS);
    unlisted.regs[1] &= !(0x10 << 16);
    // A multi-function CardBus bridge forwards too: conventional.
    let mut cardbus = Func::bridge(0, 5, 5);
    cardbus.regs[3] = 0x82 << 16;
    let mut bus = behind(
        &[
            (at(0, 0x10, 0), late),
            (at(0, 0x11, 0), unlisted),
            (at(0, 0x12, 0), cardbus),
        ],
        at(3, 0, 0),
    );
    bus.funcs
        .insert(at(4, 0, 0), Func::new(0x1AF4, 0x1041, 0x02_00_00, 0));
    bus.funcs
        .insert(at(5, 0, 0), Func::new(0x1AF4, 0x1041, 0x02_00_00, 0));
    let facts = derive(&mut bus).unwrap();
    assert_eq!(
        fact(&facts, at(3, 0, 0)),
        Isolation {
            at: at(3, 0, 0),
            requester_id: 0x0300,
            reset_domain: 0x0300,
            peer_group: 0x0080,
            acs_isolated: true,
        }
    );
    assert_eq!(
        (
            fact(&facts, at(4, 0, 0)).requester_id,
            fact(&facts, at(5, 0, 0)).requester_id
        ),
        (0x0088, 0x0090)
    );
    // More functions than room: the first ones only.
    let mut bus = q35_virtio();
    let found = present(&mut bus);
    let mut out = [None; 2];
    assert_eq!(isolation(&mut bus, &window(), &found, &mut out), Ok(2));
    assert_eq!(out[1].map(|i| i.at), Some(at(0, 2, 0)));
}

/// An ACPI system description table with a valid checksum.
fn sdt(signature: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let len = 36 + body.len();
    let mut t = vec![0u8; len];
    t[..4].copy_from_slice(signature);
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    t[8] = 1;
    t[36..].copy_from_slice(body);
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

/// An ACPI 2.0 RSDP naming `xsdt`, both checksums valid.
fn rsdp(xsdt: u64, revision: u8) -> Vec<u8> {
    let mut r = vec![0u8; 36];
    r[..8].copy_from_slice(b"RSD PTR ");
    r[15] = revision;
    r[20..24].copy_from_slice(&36u32.to_le_bytes());
    r[24..32].copy_from_slice(&xsdt.to_le_bytes());
    let first = r[..20].iter().fold(0u8, |s, b| s.wrapping_add(*b));
    r[8] = 0u8.wrapping_sub(first);
    let all = r.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    r[32] = 0u8.wrapping_sub(all);
    r
}

const RSDP_AT: u64 = 0x000F_0000;
const XSDT_AT: u64 = 0x7FE0_0000;

/// Firmware memory holding tables at their addresses; every read is logged.
/// A read running past a table returns what there is, as a careless reader
/// would: discovery must notice the short slice.
struct Firmware {
    tables: BTreeMap<u64, Vec<u8>>,
    asked: std::cell::RefCell<Vec<(u64, usize)>>,
}

impl Firmware {
    /// q35's shape: FACP, APIC, the given tables (MCFGs), then WAET.
    fn q35(middle: &[Vec<u8>]) -> Self {
        let mut tables = BTreeMap::new();
        let mut listed = vec![
            (0x7FE1_0000, sdt(b"FACP", &[0; 100])),
            (0x7FE2_0000, sdt(b"APIC", &[0; 40])),
        ];
        for (i, t) in middle.iter().enumerate() {
            listed.push((0x7FE3_0000 + 0x1000 * i as u64, t.clone()));
        }
        listed.push((0x7FE4_0000, sdt(b"WAET", &[0; 4])));
        let body: Vec<u8> = listed.iter().flat_map(|(at, _)| at.to_le_bytes()).collect();
        tables.insert(XSDT_AT, sdt(b"XSDT", &body));
        tables.insert(RSDP_AT, rsdp(XSDT_AT, 2));
        tables.extend(listed);
        Self {
            tables,
            asked: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn discover(&self) -> Result<([Option<Ecam>; MAX_ECAM], usize), PciError> {
        discover_mcfg(RSDP_AT, |at, len| {
            self.asked.borrow_mut().push((at, len));
            let t = self.tables.get(&at)?;
            t.get(..len.min(t.len()))
        })
    }
}

#[test]
fn frm10_mcfg_found_through_rsdp_and_xsdt() {
    let q35 = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    let fw = Firmware::q35(std::slice::from_ref(&q35));
    let (windows, n) = fw.discover().unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        windows[0],
        Some(Ecam {
            base: 0xB000_0000,
            segment: 0,
            start_bus: 0,
            end_bus: 255,
        })
    );
    // Other tables are read only as far as their headers.
    let asked = fw.asked.borrow().clone();
    assert!(asked.contains(&(0x7FE1_0000, 36)));
    assert!(
        asked
            .iter()
            .all(|&(at, len)| at != 0x7FE1_0000 || len == 36)
    );
    assert!(asked.contains(&(0x7FE3_0000, q35.len())));
    // No MCFG: no windows. Two disjoint segments: both.
    assert_eq!(Firmware::q35(&[]).discover().map(|(_, n)| n), Ok(0));
    let two = mcfg(&[(0xB000_0000, 0, 0, 255), (0xC000_0000, 1, 0, 255)]);
    assert_eq!(Firmware::q35(&[two]).discover().map(|(_, n)| n), Ok(2));
    // One region split at bus 128: the windows touch in pages and buses but
    // share neither, in either order.
    for halves in [[(0, 127), (128, 255)], [(128, 255), (0, 127)]] {
        let split = mcfg(&halves.map(|(start, end)| (0xB000_0000, 0, start, end)));
        let (windows, n) = Firmware::q35(&[split]).discover().unwrap();
        assert_eq!(n, 2);
        let low = windows.iter().flatten().find(|w| w.start_bus == 0).unwrap();
        let high = windows
            .iter()
            .flatten()
            .find(|w| w.start_bus == 128)
            .unwrap();
        assert_eq!(low.base + low.span(), high.base);
    }
}

#[test]
fn frm10_mcfg_discovery_refuses_bad_tables() {
    let q35 = mcfg(&[(0xB000_0000, 0, 0, 255)]);
    // A second MCFG and an empty one.
    for middle in [vec![q35.clone(), q35.clone()], vec![mcfg(&[])]] {
        assert_eq!(
            Firmware::q35(&middle).discover(),
            Err(PciError::EcamAmbiguous)
        );
    }
    // One shared bus (127) on segment 0, and one shared MiB of pages across
    // segments, each in either order.
    for pair in [
        [(0xB000_0000, 0, 0, 127), (0xC000_0000, 0, 127, 255)],
        [(0xB000_0000, 0, 0, 15), (0xB0F0_0000, 1, 0, 15)],
    ] {
        for order in [pair, [pair[1], pair[0]]] {
            let table = mcfg(&order);
            assert_eq!(parse_mcfg(&table).err(), Some(PciError::EcamAmbiguous));
            assert_eq!(
                Firmware::q35(&[table]).discover(),
                Err(PciError::EcamAmbiguous)
            );
        }
    }
    let mut bad = q35.clone();
    bad[50] ^= 1;
    assert_eq!(Firmware::q35(&[bad]).discover(), Err(PciError::Checksum));
    // The RSDP: signature, ACPI 1.0, both checksums, length, and absence.
    let with_rsdp = |r: Vec<u8>| {
        let mut fw = Firmware::q35(std::slice::from_ref(&q35));
        fw.tables.insert(RSDP_AT, r);
        fw.discover()
    };
    let mut sig = rsdp(XSDT_AT, 2);
    sig[0] = b'X';
    assert_eq!(with_rsdp(sig), Err(PciError::Signature));
    assert_eq!(with_rsdp(rsdp(XSDT_AT, 0)), Err(PciError::AcpiRevision(0)));
    let mut first = rsdp(XSDT_AT, 2);
    first[9] = first[9].wrapping_add(1);
    first[33] = first[33].wrapping_sub(1); // the full sum holds, the first 20 bytes' does not
    assert_eq!(with_rsdp(first), Err(PciError::Checksum));
    let mut extended = rsdp(XSDT_AT, 2);
    extended[33] ^= 1;
    assert_eq!(with_rsdp(extended), Err(PciError::Checksum));
    let mut long = rsdp(XSDT_AT, 2);
    long[20] = 40;
    assert_eq!(with_rsdp(long), Err(PciError::Length));
    assert_eq!(with_rsdp(vec![0; 20]), Err(PciError::Unreadable(RSDP_AT)));
    // The XSDT: signature, checksum, entry count and shape, length bounds,
    // short reads, and entries naming nothing.
    let with_xsdt = |x: Vec<u8>| {
        let mut fw = Firmware::q35(std::slice::from_ref(&q35));
        fw.tables.insert(XSDT_AT, x);
        fw.discover()
    };
    let entries =
        |n: usize| -> Vec<u8> { (0..n).flat_map(|_| 0x7FE1_0000u64.to_le_bytes()).collect() };
    assert_eq!(
        with_xsdt(sdt(b"RSDT", &entries(1))),
        Err(PciError::Signature)
    );
    let mut sum = sdt(b"XSDT", &entries(1));
    sum[40] ^= 1;
    assert_eq!(with_xsdt(sum), Err(PciError::Checksum));
    assert_eq!(with_xsdt(sdt(b"XSDT", &[])), Err(PciError::Length));
    assert_eq!(with_xsdt(sdt(b"XSDT", &[0; 12])), Err(PciError::Length));
    assert_eq!(
        with_xsdt(sdt(b"XSDT", &entries(257))),
        Err(PciError::Length)
    );
    for claimed in [35u32, (1 << 20) + 1] {
        let mut x = sdt(b"XSDT", &entries(1));
        x[4..8].copy_from_slice(&claimed.to_le_bytes());
        assert_eq!(with_xsdt(x), Err(PciError::Length), "{claimed}");
    }
    let mut short = sdt(b"XSDT", &entries(1));
    short[4..8].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(with_xsdt(short), Err(PciError::Unreadable(XSDT_AT)));
    // A table whose range would wrap is refused before the reader is asked.
    let top = u64::MAX - 0x10;
    let mut wraps = Firmware::q35(std::slice::from_ref(&q35));
    wraps
        .tables
        .insert(XSDT_AT, sdt(b"XSDT", &top.to_le_bytes()));
    wraps.tables.insert(top, sdt(b"WAET", &[0; 4]));
    assert_eq!(wraps.discover(), Err(PciError::Unreadable(top)));
    assert!(wraps.asked.borrow().iter().all(|&(at, _)| at != top));
    // Address 0 names no table, even where a reader would return bytes.
    let mut zero = Firmware::q35(std::slice::from_ref(&q35));
    zero.tables
        .insert(XSDT_AT, sdt(b"XSDT", &0u64.to_le_bytes()));
    zero.tables.insert(0, sdt(b"WAET", &[0; 4]));
    assert_eq!(zero.discover(), Err(PciError::Unreadable(0)));
    assert_eq!(
        with_xsdt(sdt(b"XSDT", &0x1234_0000u64.to_le_bytes())),
        Err(PciError::Unreadable(0x1234_0000))
    );
}
