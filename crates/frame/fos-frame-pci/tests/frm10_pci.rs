//! `FRM.10` PCI discovery against a bus model laid out as QEMU's q35 and
//! virt machines lay out a virtio-rng-pci function. The model enforces that
//! BARs are sized only with decoding disabled and that every register is
//! restored. Simulated evidence only.

use fos_frame_pci::{
    Arp, Bar, CAP_MSI, COMMAND_BUS_MASTER, COMMAND_INTX_DISABLE, COMMAND_IO, COMMAND_MEMORY,
    CONSOLE_PAGES, Capabilities, CapabilityError, Claim, ClaimError, ConfigRead, ConfigSpace,
    Console, DISK_PAGES, Delivered, Device, Disk, Ecam, Function, Isolation, Lent, LentConsole,
    LentNic, MAX_CAPABILITIES, MAX_ECAM, MAX_FUNCTIONS, Msi, Msix, MsixRange, MsixRoute, NIC_PAGES,
    Nic, PageAccess, PciError, Port, Present, Printed, QuiesceError, RouteError, SECTOR,
    VIRTIO_BLK, VIRTIO_CONSOLE, VIRTIO_NET, VectorAllocError, Volume, Written, allocate_vectors,
    capabilities, claim, config_bytes, discover_mcfg, enumerate, fnv1a64, isolation,
    msi_capability, msix_placement, parse_mcfg, quiesce, requester_id, set_command, size_bars,
    write_arp, write_caps, write_claim, write_console_claim, write_data, write_irq, write_nic,
    write_printed, write_quiesce, write_read, write_volume,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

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
    /// How many command writes land before `stuck` holds.
    stuck_from: usize,
    command_writes: usize,
    /// Removed from the bus by its next command write.
    vanish: bool,
    /// Extended configuration space from 0x100; anything else reads 0.
    ext: BTreeMap<u16, u32>,
    /// The MSI-X capability's dword and the bits of it a write changes.
    msix: Option<(u16, u32)>,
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
            stuck_from: 0,
            command_writes: 0,
            vanish: false,
            ext: BTreeMap::new(),
            msix: None,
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
                let (mask, fixed) = if func.command_writes >= func.stuck_from {
                    func.stuck
                } else {
                    (0, 0)
                };
                func.command_writes += 1;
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
            _ => match func.msix {
                Some((at, w)) if offset == at => {
                    func.regs[reg] = (value & w) | (func.regs[reg] & !w)
                }
                _ => self
                    .violations
                    .push(format!("unexpected write {offset:#x}")),
            },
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
    // Inverted bus range (`start_bus > end_bus`) must return 0 rather than underflow-panicking.
    assert_eq!(
        Ecam {
            base: 0xB000_0000,
            segment: 0,
            start_bus: 5,
            end_bus: 2,
        }
        .span(),
        0
    );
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
    // `distinct` refuses caller-constructed reversed or wrapping windows without panicking.
    assert_eq!(
        fos_frame_pci::distinct(&[Some(Ecam {
            base: 0xB000_0000,
            segment: 0,
            start_bus: 4,
            end_bus: 2,
        })]),
        Err(PciError::BusRange { start: 4, end: 2 })
    );
    assert_eq!(
        fos_frame_pci::distinct(&[Some(Ecam {
            base: 0xFFFF_FFFF_FFF0_0000,
            segment: 0,
            start_bus: 0,
            end_bus: 1,
        })]),
        Err(PciError::EcamBase(0xFFFF_FFFF_FFF0_0000))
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
    // Memory decoding that will not switch off: no BAR is probed.
    let mut decoding = rng().mem32(1, 0xFEB0_0000, 0x1000);
    decoding.stuck = (0x2, 0x2);
    let cases: [(&str, Func, PciError); 7] = [
        (
            "decoding stuck on",
            decoding,
            PciError::CommandStuck {
                at: RNG,
                wanted: 0x0004,
                read: 0x0006,
            },
        ),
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
    // A function gone at the write that switches decoding off is reported
    // gone, and nothing more is written to it.
    let mut gone = Bus::default();
    let mut vanishing = rng().mem32(1, 0xFEB0_0000, 0x1000);
    vanishing.vanish = true;
    gone.funcs.insert(RNG, vanishing);
    assert_eq!(size_bars(&mut gone, RNG), Err(PciError::Absent(RNG)));
    assert_eq!(gone.violations, Vec::<String>::new());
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
    // An absent function reports Absent rather than NotType0.
    let mut empty = Bus::default();
    assert_eq!(size_bars(&mut empty, RNG), Err(PciError::Absent(RNG)));
    assert_eq!(empty.writes, 0);
    // Overlapping memory BARs on the same function are refused and restored.
    let overlap_mem = rng()
        .mem32(1, 0xFEB0_0000, 0x2000)
        .mem32(2, 0xFEB0_1000, 0x1000);
    let before = overlap_mem.regs;
    let mut overlap_bus = Bus::default();
    overlap_bus.funcs.insert(RNG, overlap_mem);
    assert_eq!(
        size_bars(&mut overlap_bus, RNG),
        Err(PciError::BarOverlap(2))
    );
    assert_eq!(overlap_bus.funcs[&RNG].regs, before);
    assert!(overlap_bus.violations.is_empty());
    // Overlapping assigned I/O BARs are refused too, while memory+I/O at the same address are distinct.
    let overlap_io = rng().io_bar(0, 0xC000, 0x40).io_bar(1, 0xC020, 0x20);
    let mut io_bus = Bus::default();
    io_bus.funcs.insert(RNG, overlap_io);
    assert_eq!(size_bars(&mut io_bus, RNG), Err(PciError::BarOverlap(1)));
    verify_hostile_io_and_mid_probe_vanish();
}

fn verify_hostile_io_and_mid_probe_vanish() {
    let rng = || Func::new(0x1AF4, 0x1044, 0x00_FF_00, 0);

    // Planted-negative: I/O BAR with reserved bit 1 set (`0b11`) must be refused and restored.
    let mut bad_io_bit1 = rng();
    bad_io_bit1.regs[4] = 0xC003;
    bad_io_bit1.bar_writable[0] = 0xFFE0;
    let before = bad_io_bit1.regs;
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, bad_io_bit1);
    assert_eq!(size_bars(&mut bus, RNG), Err(PciError::ReservedBarType(0)));
    assert_eq!(bus.funcs[&RNG].regs, before);
    assert!(bus.violations.is_empty());

    // Planted-negative: I/O BAR with hardwired non-zero upper bits (`0x0002_FFE0` size mask)
    // is not a valid power-of-two decoder and must fail closed with `BarSize(0)`.
    let mut io_bad_upper = rng();
    io_bad_upper.regs[4] = 0x0002_C001;
    io_bad_upper.bar_writable[0] = 0xFFE0;
    let before = io_bad_upper.regs;
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, io_bad_upper);
    assert_eq!(size_bars(&mut bus, RNG), Err(PciError::BarSize(0)));
    assert_eq!(bus.funcs[&RNG].regs, before);
    assert!(bus.violations.is_empty());

    // Planted-negative: 16-bit I/O decoder whose base exceeds 64 KiB (hostile probe returns
    // 16-bit mask `0x0000_FFE1` despite upper-half base `0x0002_C001`) must fail closed.
    let mut io16_over = rng();
    io16_over.regs[4] = 0x0002_C001;
    io16_over.bar_writable[0] = 0xFFE0;
    io16_over.lie = Some((0, 0xFFE1));
    let before = io16_over.regs;
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, io16_over);
    assert_eq!(size_bars(&mut bus, RNG), Err(PciError::BarWraps(0)));
    assert_eq!(bus.funcs[&RNG].regs, before);
    assert!(bus.violations.is_empty());

    // Planted-negative: 16-bit I/O BAR whose `base + len` wraps past 64 KiB (hostile probe
    // returns 64-byte mask `0x0000_FFC1` at `base = 0xFFE0`, so `0xFFE0 + 0x40 > 0x1_0000`)
    // must fail closed with `BarWraps(0)` and restore cleanly.
    let mut io16_wrap = rng();
    io16_wrap.regs[4] = 0xFFE1;
    io16_wrap.bar_writable[0] = 0xFFC0;
    io16_wrap.lie = Some((0, 0xFFC1));
    let before = io16_wrap.regs;
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, io16_wrap);
    assert_eq!(size_bars(&mut bus, RNG), Err(PciError::BarWraps(0)));
    assert_eq!(bus.funcs[&RNG].regs, before);
    assert!(bus.violations.is_empty());

    // Positive: 32-bit I/O decoder above 64 KiB sizes cleanly.
    let mut io32 = rng();
    io32.regs[4] = 0x0002_C001;
    io32.bar_writable[0] = 0xFFFF_FFE0;
    let mut bus = Bus::default();
    bus.funcs.insert(RNG, io32);
    assert_eq!(
        size_bars(&mut bus, RNG).unwrap()[0],
        Some(Bar {
            base: 0x0002_C000,
            len: 0x20,
            memory: false,
            prefetchable: false,
        })
    );

    // Planted-negative: device vanishing mid-`size_bars` (at BAR0 or at 64-bit BAR4 upper half)
    // must report `Absent(RNG)` without fabricating an I/O BAR at `0xFFFF_FFFC` or writing to an
    // absent function.
    struct VanishAtOffset {
        bus: Bus,
        target: Function,
        trigger_offset: u16,
        vanished: bool,
    }
    impl ConfigRead for VanishAtOffset {
        fn read32(&mut self, f: Function, offset: u16) -> u32 {
            if f == self.target && offset == self.trigger_offset && !self.vanished {
                self.bus.funcs.remove(&f);
                self.vanished = true;
            }
            self.bus.read32(f, offset)
        }
    }
    impl ConfigSpace for VanishAtOffset {
        fn write32(&mut self, f: Function, offset: u16, value: u32) {
            self.bus.write32(f, offset, value);
        }
    }

    for (trigger_offset, func) in [
        (0x10u16, rng().mem32(1, 0xFEB0_0000, 0x1000)),
        (0x24u16, rng().mem64(4, 0x80_0000_0000, 0x4000, true)),
    ] {
        let mut bus = Bus::default();
        bus.funcs.insert(RNG, func);
        let mut cfg = VanishAtOffset {
            bus,
            target: RNG,
            trigger_offset,
            vanished: false,
        };
        assert_eq!(
            size_bars(&mut cfg, RNG),
            Err(PciError::Absent(RNG)),
            "vanish at {trigger_offset:#x}"
        );
        assert!(
            cfg.bus.violations.is_empty(),
            "unexpected writes after vanish at {trigger_offset:#x}: {:?}",
            cfg.bus.violations
        );
    }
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

/// Physical ECAM accesses through `window()` onto the bus model. An address
/// outside the window fails the test.
fn physical(bus: &RefCell<Bus>) -> (impl FnMut(u64) -> u32 + '_, impl FnMut(u64, u32) + '_) {
    let decode = |addr: u64| {
        let w = window();
        let off = addr
            .checked_sub(w.base)
            .filter(|&o| o < w.span())
            .expect("access outside the window");
        let f = at(
            w.start_bus + (off >> 20) as u8,
            ((off >> 15) & 31) as u8,
            ((off >> 12) & 7) as u8,
        );
        (f, (off & 0xFFF) as u16)
    };
    (
        move |addr| {
            let (f, offset) = decode(addr);
            bus.borrow_mut().read32(f, offset)
        },
        move |addr, value| {
            let (f, offset) = decode(addr);
            bus.borrow_mut().write32(f, offset, value);
        },
    )
}

#[test]
fn frm10_quiesce_clears_bus_mastering_on_every_function_reached() {
    // Every function the scan reaches gets one command write: bus master
    // off, decoding and the pending master abort kept. The stray function
    // behind a single-function device is never reached.
    let cell = RefCell::new(q35());
    let found = present(&mut cell.borrow_mut());
    let (read, write) = physical(&cell);
    assert_eq!(
        quiesce(&[None, Some(window())], read, write),
        Ok(found.len())
    );
    let bus = cell.into_inner();
    for (f, func) in &bus.funcs {
        let reached = found.iter().any(|p| p.at == *f);
        let want = if reached { 0x2010_0003 } else { 0x2010_0007 };
        assert_eq!(func.regs[1], want, "{f:?}");
    }
    assert_eq!(bus.writes, found.len());
    assert_eq!(bus.violations, Vec::<String>::new());

    // Bus mastering that stays on, and a function gone at its write, are
    // each refused; the first in scan order is reported and the pass goes
    // on to the functions after it.
    let mut bus = q35();
    bus.funcs.get_mut(&RNG).unwrap().stuck = (0x4, 0x4);
    bus.funcs.get_mut(&at(2, 0, 0)).unwrap().vanish = true;
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    let stuck = PciError::CommandStuck {
        at: RNG,
        wanted: 0x0003,
        read: 0x0007,
    };
    assert_eq!(
        quiesce(&[Some(window())], read, write),
        Err(QuiesceError::Command(stuck))
    );
    let bus = cell.into_inner();
    assert!(!bus.funcs.contains_key(&at(2, 0, 0)));
    assert_eq!(bus.funcs[&at(0, 1, 2)].regs[1], 0x2010_0003);
    let mut bus = q35();
    bus.funcs.get_mut(&at(2, 0, 0)).unwrap().vanish = true;
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    assert_eq!(
        quiesce(&[Some(window())], read, write),
        Err(QuiesceError::Command(PciError::Absent(at(2, 0, 0))))
    );

    // Each window reaches only its own buses, and the counts add up.
    let bus0 = Ecam {
        end_bus: 0,
        ..window()
    };
    let rest = Ecam {
        base: window().base + (1 << 20),
        start_bus: 1,
        ..window()
    };
    let cell = RefCell::new(q35());
    let (read, write) = physical(&cell);
    assert_eq!(quiesce(&[Some(bus0)], read, write), Ok(found.len() - 1));
    assert_eq!(cell.borrow().funcs[&at(2, 0, 0)].regs[1], 0x2010_0007);
    let (read, write) = physical(&cell);
    assert_eq!(
        quiesce(&[Some(bus0), None, Some(rest)], read, write),
        Ok(found.len())
    );
    assert_eq!(cell.borrow().funcs[&at(2, 0, 0)].regs[1], 0x2010_0003);
    let (read, write) = physical(&cell);
    assert_eq!(quiesce(&[None, None], read, write), Ok(0));

    // A window holding more functions than the list: every listed function
    // is cleared and the one past the limit is reported unreached.
    for (functions, want) in [
        (MAX_FUNCTIONS, Ok(MAX_FUNCTIONS)),
        (MAX_FUNCTIONS + 1, Err(QuiesceError::Full(window()))),
    ] {
        let mut crowded = Bus::default();
        for n in 0..functions as u8 {
            crowded.funcs.insert(
                at(n / 32, n % 32, 0),
                Func::new(0x1AF4, 0x1001, 0x01_00_00, 0),
            );
        }
        let cell = RefCell::new(crowded);
        let (read, write) = physical(&cell);
        assert_eq!(quiesce(&[Some(window())], read, write), want);
        let on: Vec<Function> = cell
            .borrow()
            .funcs
            .iter()
            .filter(|(_, func)| func.regs[1] & 0x4 != 0)
            .map(|(&f, _)| f)
            .collect();
        let unreached = if want.is_ok() {
            vec![]
        } else {
            vec![at(2, 0, 0)]
        };
        assert_eq!(on, unreached);
    }

    // The closing line and its reasons.
    let mut line = String::new();
    write_quiesce(&mut line, "x86_64", "a-1", Ok(7)).unwrap();
    write_quiesce(&mut line, "aarch64", "b.2", Err("bus_master_stuck")).unwrap();
    assert_eq!(
        line,
        "FOS_PCI:quiesce arch=x86_64 attempt=a-1 functions=7 bus_master=0 ok\n\
         FOS_PCI:quiesce arch=aarch64 attempt=b.2 reason=bus_master_stuck fail\n"
    );
    let long = "x".repeat(65);
    for bad in ["", "a b", long.as_str()] {
        assert!(write_quiesce(&mut line, "x86_64", bad, Ok(0)).is_err());
    }
    for (error, reason) in [
        (QuiesceError::Full(window()), "inventory_full"),
        (QuiesceError::Command(stuck), "bus_master_stuck"),
        (
            QuiesceError::Command(PciError::Absent(RNG)),
            "function_vanished",
        ),
        (
            QuiesceError::Command(PciError::CommandBits(8)),
            "command_refused",
        ),
    ] {
        assert_eq!(error.reason(), reason);
    }
}

/// A transitional virtio-blk as Arm's virt leaves it after the bus-master
/// clear: I/O BAR0 at bus address 0, BAR1 below 4 GiB, BAR4 at 512 GiB, I/O
/// decoding on and memory decoding off.
fn virt_blk() -> Func {
    let mut blk = Func::new(0x1AF4, 0x1001, 0x01_00_00, 0)
        .io_bar(0, 0, 0x40)
        .mem32(1, 0x1000_0000, 0x1000)
        .mem64(4, 0x80_0000_0000, 0x4000, true);
    blk.regs[1] = 0x2010_0001;
    blk
}

fn regs(bus: &Bus) -> BTreeMap<Function, [u32; 64]> {
    bus.funcs.iter().map(|(&f, func)| (f, func.regs)).collect()
}

/// Configuration dwords as the bytes [`config_bytes`] reads.
fn bytes(regs: &[u32; 64]) -> [u8; 256] {
    let mut out = [0; 256];
    for (chunk, reg) in out.chunks_mut(4).zip(regs) {
        chunk.copy_from_slice(&reg.to_le_bytes());
    }
    out
}

#[test]
fn frm10_claim_sizes_maps_and_decodes_the_first_virtio_blk() {
    // The first disk in window order is sized with decoding off, offered
    // memory BAR by memory BAR, and given memory decoding; bus mastering
    // stays off and every BAR keeps its value. A later disk is untouched.
    let blk = at(0, 1, 0);
    let mut bus = Bus::default();
    bus.funcs
        .insert(at(0, 0, 0), Func::new(0x1B36, 0x0008, 0x06_00_00, 0));
    bus.funcs.insert(blk, virt_blk());
    bus.funcs.insert(at(3, 0, 0), virt_blk());
    let before = regs(&bus);
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    let mut offered = Vec::new();
    let remap = |bar: &Bar| {
        offered.push(*bar);
        (bar.base >= 1 << 39).then_some(0x7F_C000_0000)
    };
    let result = claim(&[None, Some(window())], &VIRTIO_BLK, read, write, remap);
    let bar = |base, len, memory, prefetchable| {
        Some(Bar {
            base,
            len,
            memory,
            prefetchable,
        })
    };
    let bars = [
        bar(0, 0x40, false, false),
        bar(0x1000_0000, 0x1000, true, false),
        None,
        None,
        bar(0x80_0000_0000, 0x4000, true, true),
        None,
    ];
    let want = Claim {
        ecam: window(),
        function: Present {
            at: blk,
            vendor: 0x1AF4,
            device: 0x1001,
            class: 0x01_00_00,
            header: 0,
        },
        bars,
        mapped: [None, None, None, None, Some(0x7F_C000_0000), None],
        command: 0x0003,
        config: bytes(&{
            let mut decoded = virt_blk().regs;
            decoded[1] = 0x2010_0003;
            decoded
        }),
        // The status register names a list, but its pointer is 0.
        capabilities: Capabilities::NONE,
        msix: None,
    };
    assert_eq!(result, Ok(Some(want)));
    assert_eq!(offered, [bars[1].unwrap(), bars[4].unwrap()]);
    let bus = cell.into_inner();
    assert_eq!(bus.violations, Vec::<String>::new());
    let mut changed = before.clone();
    changed.get_mut(&blk).unwrap()[1] = 0x2010_0003;
    assert_eq!(regs(&bus), changed);

    // Windows are searched in their order: the disk on a later bus first.
    let rest = Ecam {
        base: window().base + (1 << 20),
        start_bus: 1,
        ..window()
    };
    let bus0 = Ecam {
        end_bus: 0,
        ..window()
    };
    let mut bus = Bus::default();
    bus.funcs.insert(blk, virt_blk());
    bus.funcs.insert(at(3, 0, 0), virt_blk());
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    let found = claim(&[Some(rest), Some(bus0)], &VIRTIO_BLK, read, write, |b| {
        Some(b.base)
    });
    assert_eq!(found.unwrap().unwrap().function.at, at(3, 0, 0));
    assert_eq!(cell.borrow().funcs[&blk].regs[1], 0x2010_0001);
    // A window without the disk is passed over for the next.
    let mut bus = Bus::default();
    bus.funcs.insert(at(3, 0, 0), virt_blk());
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    let later = claim(&[Some(bus0), Some(rest)], &VIRTIO_BLK, read, write, |b| {
        Some(b.base)
    });
    assert_eq!(later.unwrap().unwrap().function.at, at(3, 0, 0));

    // The modern ID is taken too; other virtio functions are not.
    let mut bus = q35();
    bus.funcs.insert(
        at(2, 0, 0),
        virt_blk().mem64(4, 0xC0_0000_0000, 0x4000, true),
    );
    bus.funcs.get_mut(&at(2, 0, 0)).unwrap().regs[0] = 0x1042_1AF4;
    let cell = RefCell::new(bus);
    let (read, write) = physical(&cell);
    let modern = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
        Some(b.base)
    });
    let modern = modern.unwrap().unwrap();
    assert_eq!(
        (modern.function.at, modern.function.device),
        (at(2, 0, 0), 0x1042)
    );
    assert_eq!(cell.borrow().funcs[&RNG].regs[1], 0x2010_0007);

    // No disk: nothing written, nothing offered.
    let cell = RefCell::new(q35_virtio());
    cell.borrow_mut()
        .funcs
        .retain(|_, f| ![0x1001_1AF4, 0x1042_1AF4].contains(&f.regs[0]));
    let (read, write) = physical(&cell);
    let none = claim(&[Some(window())], &VIRTIO_BLK, read, write, |_| {
        panic!("offered a BAR")
    });
    assert_eq!((none, cell.borrow().writes), (Ok(None), 0));

    // Each refusal leaves every register as it was: no BAR maps (q35's
    // disk has none, or the arch maps neither), sizing refuses, or the
    // device keeps memory decoding off.
    let unassigned = virt_blk().mem32(1, 0, 0x1000);
    let mut deaf = virt_blk();
    deaf.stuck = (0x2, 0x0);
    let stuck = PciError::CommandStuck {
        at: blk,
        wanted: 0x0003,
        read: 0x0001,
    };
    for (name, func, map, want) in [
        ("no BAR maps", virt_blk(), false, ClaimError::Unmapped),
        (
            "memory BAR at 0",
            unassigned,
            true,
            ClaimError::Bars(PciError::Unassigned(1)),
        ),
        ("decoding stays off", deaf, true, ClaimError::Decode(stuck)),
    ] {
        let mut bus = Bus::default();
        bus.funcs.insert(blk, func);
        let before = regs(&bus);
        let cell = RefCell::new(bus);
        let (read, write) = physical(&cell);
        let mut offered = 0;
        let result = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
            offered += 1;
            map.then_some(b.base)
        });
        assert_eq!(result, Err(want), "{name}");
        let bus = cell.into_inner();
        assert_eq!(regs(&bus), before, "{name}");
        assert_eq!(bus.violations, Vec::<String>::new(), "{name}");
        let sized = !matches!(want, ClaimError::Bars(_));
        assert_eq!(offered, if sized { 2 } else { 0 }, "{name}");
    }
    let cell = RefCell::new(q35());
    let (read, write) = physical(&cell);
    let bare = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
        Some(b.base)
    });
    assert_eq!(bare, Err(ClaimError::Unmapped));

    // Past the listing limit a disk may be missed: refused, unless one of
    // the listed functions is the disk. At the limit nothing is missed.
    let mut full = Bus::default();
    for n in 0..MAX_FUNCTIONS as u8 {
        full.funcs.insert(
            at(n / 32, n % 32, 0),
            Func::new(0x1AF4, 0x1005, 0x00_FF_00, 0),
        );
    }
    let cell = RefCell::new(full);
    let (read, write) = physical(&cell);
    let none = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
        Some(b.base)
    });
    assert_eq!(none, Ok(None));
    for (first_is_disk, want_full) in [(false, true), (true, false)] {
        let mut crowded = Bus::default();
        for n in 0..=MAX_FUNCTIONS as u8 {
            crowded.funcs.insert(
                at(n / 32, n % 32, 0),
                Func::new(0x1AF4, 0x1005, 0x00_FF_00, 0),
            );
        }
        if first_is_disk {
            crowded.funcs.insert(at(0, 0, 0), virt_blk());
        }
        let cell = RefCell::new(crowded);
        let (read, write) = physical(&cell);
        let result = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
            Some(b.base)
        });
        assert_eq!(result == Err(ClaimError::Full(window())), want_full);
        assert_eq!(result.is_ok(), !want_full);
    }

    // The line: memory BARs only, with where the CPU reaches each.
    let mut line = String::new();
    write_claim(&mut line, "aarch64", "a-1", Ok(Some(&want))).unwrap();
    write_claim(&mut line, "x86_64", "b.2", Ok(None)).unwrap();
    write_claim(&mut line, "x86_64", "c", Err("bars_unmapped")).unwrap();
    assert_eq!(
        line,
        "FOS_PCI:claim arch=aarch64 attempt=a-1 at=0000:00:01.0 id=1af4:1001 \
         bar1=0x10000000+0x1000@none bar4=0x8000000000+0x4000@0x7fc0000000 command=0x0003 ok\n\
         FOS_PCI:claim arch=x86_64 attempt=b.2 at=none ok\n\
         FOS_PCI:claim arch=x86_64 attempt=c reason=bars_unmapped fail\n"
    );
    let long = "x".repeat(65);
    for bad in ["", "a b", long.as_str()] {
        let mut out = String::new();
        assert!(write_claim(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    // The longest line six 32-bit BARs make fits the 384-byte marker buffer.
    let widest = Claim {
        ecam: Ecam {
            segment: 0xFFFF,
            ..window()
        },
        function: Present {
            at: at(255, 31, 7),
            ..want.function
        },
        bars: [bar(0x8000_0000, 0x8000_0000, true, false); 6],
        mapped: [Some(0x8000_0000); 6],
        command: 0xFFFF,
        config: [0xFF; 256],
        capabilities: Capabilities::NONE,
        msix: None,
    };
    let mut out = String::new();
    write_claim(&mut out, "aarch64", &"y".repeat(64), Ok(Some(&widest))).unwrap();
    assert!(out.len() <= 384, "{}", out.len());
    for (error, reason) in [
        (ClaimError::Full(window()), "inventory_full"),
        (ClaimError::Bars(PciError::Unassigned(1)), "bars_refused"),
        (ClaimError::Unmapped, "bars_unmapped"),
        (ClaimError::Decode(stuck), "decode_stuck"),
        (
            ClaimError::Decode(PciError::Absent(blk)),
            "function_vanished",
        ),
        (
            ClaimError::Decode(PciError::CommandBits(8)),
            "command_refused",
        ),
    ] {
        assert_eq!(error.reason(), reason);
    }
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

    // Regression N36 (Bug 2.1): Multifunction root-bus bridges where one sibling lacks ACS
    // must NOT allow the ACS-enabled sibling's downstream subtree to escape into a separate
    // IOMMU isolation group (PCIe Base Spec §6.12.1.1 internal P2P bypass).
    let mut mf_bus = Bus::default();
    let mut rp0 = Func::bridge(0, 1, 1).express(ROOT_PORT, true);
    rp0.regs[3] |= 0x0080_0000; // multifunction bit on header type
    mf_bus.funcs.insert(at(0, 0x1C, 0), rp0);
    mf_bus.funcs.insert(
        at(0, 0x1C, 1),
        Func::bridge(0, 2, 2).express(ROOT_PORT, true).acs(PORT_ACS),
    );
    mf_bus
        .funcs
        .insert(at(1, 0, 0), Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
    mf_bus
        .funcs
        .insert(at(2, 0, 0), Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
    let mf_facts = derive(&mut mf_bus).unwrap();
    assert!(!fact(&mf_facts, at(1, 0, 0)).acs_isolated);
    assert!(!fact(&mf_facts, at(2, 0, 0)).acs_isolated);
    assert_eq!(
        fact(&mf_facts, at(1, 0, 0)).peer_group,
        fact(&mf_facts, at(2, 0, 0)).peer_group
    );
    assert_eq!(
        groups(&mf_facts),
        vec![vec![
            at(0, 0x1C, 0),
            at(0, 0x1C, 1),
            at(1, 0, 0),
            at(2, 0, 0),
        ]]
    );

    // Non-ACS multifunction root-bus endpoint + ACS root port sibling + unrelated non-ACS bridge:
    // endpoint and downstream device must stay grouped together.
    let mut mf_ep_bus = Bus::default();
    mf_ep_bus.funcs.insert(
        at(0, 0x10, 0),
        Func::bridge(0, 3, 3).express(ROOT_PORT, true),
    );
    mf_ep_bus.funcs.insert(
        at(0, 0x1C, 0),
        Func::new(0x1B36, 0x0010, 0x01_08_02, 0x80).express(INTEGRATED, true),
    );
    mf_ep_bus.funcs.insert(
        at(0, 0x1C, 1),
        Func::bridge(0, 1, 1).express(ROOT_PORT, true).acs(PORT_ACS),
    );
    mf_ep_bus
        .funcs
        .insert(at(1, 0, 0), Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
    mf_ep_bus
        .funcs
        .insert(at(3, 0, 0), Func::new(0x1AF4, 0x1042, 0x01_00_00, 0));
    let mf_ep_facts = derive(&mut mf_ep_bus).unwrap();
    assert!(!fact(&mf_ep_facts, at(0, 0x1C, 0)).acs_isolated);
    assert!(!fact(&mf_ep_facts, at(1, 0, 0)).acs_isolated);
    assert_eq!(
        fact(&mf_ep_facts, at(0, 0x1C, 0)).peer_group,
        fact(&mf_ep_facts, at(1, 0, 0)).peer_group
    );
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

    // Truncated EXT_ACS at 0xFFC (where `at + 4 == 0x1000` reads `u32::MAX` out of bounds)
    // and truncated CAP_PCIE at 0xFC (where `at + 4 == 0x100` has bit 28 set) must fail closed.
    let mut hostile = Bus::default();
    hostile.funcs.insert(
        at(0, 5, 0),
        Func::new(0x1B36, 0x0010, 0x01_08_02, 0x80)
            .express(INTEGRATED, true)
            .acs(0b1100),
    );
    let mut f1 = Func::new(0x1B36, 0x0010, 0x01_08_02, 0);
    f1.regs[13] = 0xFC;
    f1.regs[63] = 0x10 | (u32::from((INTEGRATED << 4) | 2) << 16);
    // Extended header at 0x100 has bit 28 set (next = 0xFFC) and points to truncated ACS at 0xFFC.
    f1.ext.insert(0x100, (0xFFC << 20) | 0x0001_0001);
    f1.ext.insert(0xFFC, 0x0001_000D);
    f1.ext.insert(0x1000, u32::MAX);
    hostile.funcs.insert(at(0, 5, 1), f1);
    let facts = derive(&mut hostile).unwrap();
    assert!(!fact(&facts, at(0, 5, 1)).acs_isolated);
    assert_eq!(fact(&facts, at(0, 5, 1)).reset_domain, 0x0028);
    assert_eq!(groups(&facts), vec![vec![at(0, 5, 0), at(0, 5, 1)]]);

    // ACS Direct Translated P2P Enable (bit 6) allows translated P2P bypass and must fail ACS isolation.
    let facts_direct_p2p = device(true, PORT_ACS | (1 << 6));
    assert!(!fact(&facts_direct_p2p, at(0, 5, 0)).acs_isolated);
    assert_eq!(
        groups(&facts_direct_p2p),
        vec![vec![at(0, 5, 0), at(0, 5, 1)]]
    );
    verify_vanished_function_isolation_fail_closed();
}

fn verify_vanished_function_isolation_fail_closed() {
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
            .express(INTEGRATED, true)
            .acs(0b1100),
    );
    let found = present(&mut bus);
    assert_eq!(found.len(), 2);

    // Positive baseline: both functions present with FLR + ACS split into separate domains.
    let mut out = [None; 4];
    let n = isolation(&mut bus, &window(), &found, &mut out).unwrap();
    let base: Vec<Isolation> = out[..n].iter().flatten().copied().collect();
    assert!(fact(&base, at(0, 5, 1)).acs_isolated);
    assert_eq!(fact(&base, at(0, 5, 1)).reset_domain, 0x0029);

    // Planted-negative 1: `00:05.1` vanishes after enumeration -> must fail closed (grouped
    // to head reset domain and not ACS-isolated).
    bus.funcs.remove(&at(0, 5, 1));
    let mut out = [None; 4];
    let n = isolation(&mut bus, &window(), &found, &mut out).unwrap();
    let one_gone: Vec<Isolation> = out[..n].iter().flatten().copied().collect();
    assert!(!fact(&one_gone, at(0, 5, 1)).acs_isolated);
    assert_eq!(fact(&one_gone, at(0, 5, 1)).reset_domain, 0x0028);

    // Planted-negative 2: both functions vanish -> neither may report FLR split or ACS isolation.
    bus.funcs.remove(&at(0, 5, 0));
    let mut out = [None; 4];
    let n = isolation(&mut bus, &window(), &found, &mut out).unwrap();
    let both_gone: Vec<Isolation> = out[..n].iter().flatten().copied().collect();
    for f in [at(0, 5, 0), at(0, 5, 1)] {
        assert!(!fact(&both_gone, f).acs_isolated);
        assert_eq!(fact(&both_gone, f).reset_domain, 0x0028);
    }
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
    // A vanished bridge returning u32::MAX at offset 0x18 must fail closed with Absent
    // rather than decoding secondary bus 0xFF.
    let mut vanished = behind(
        &[(at(0, 0x10, 0), Func::bridge(0, 0xFF, 0xFF))],
        at(0xFF, 0, 0),
    );
    let wide_ecam = Ecam {
        end_bus: 0xFF,
        ..window()
    };
    let mut vanished_slots = [None; 4];
    let n = enumerate(&mut vanished, &wide_ecam, &mut vanished_slots);
    let vanished_present: Vec<Present> = vanished_slots[..n].iter().flatten().copied().collect();
    assert_eq!(vanished_present.len(), 2);
    vanished.funcs.get_mut(&at(0, 0x10, 0)).unwrap().regs[6] = u32::MAX;
    let mut vanished_out = [None; 4];
    assert_eq!(
        isolation(
            &mut vanished,
            &wide_ecam,
            &vanished_present,
            &mut vanished_out
        ),
        Err(PciError::Absent(at(0, 0x10, 0)))
    );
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
    verify_null_rsdp_and_xsdt_refused(&q35);
}

fn verify_null_rsdp_and_xsdt_refused(q35: &[u8]) {
    let q35_owned = q35.to_vec();
    // Planted-negative 1: null `rsdp = 0` must fail closed without invoking the reader.
    let mut null_rsdp = Firmware::q35(std::slice::from_ref(&q35_owned));
    null_rsdp.tables.insert(0, rsdp(XSDT_AT, 2));
    assert_eq!(
        discover_mcfg(0, |at, len| {
            null_rsdp.asked.borrow_mut().push((at, len));
            let t = null_rsdp.tables.get(&at)?;
            t.get(..len.min(t.len()))
        }),
        Err(PciError::Unreadable(0))
    );
    assert!(null_rsdp.asked.borrow().is_empty());

    // Planted-negative 2: valid RSDP naming `xsdt_address = 0` must fail closed without
    // reading physical address 0 even if a permissive reader maps bytes there.
    let mut null_xsdt = Firmware::q35(std::slice::from_ref(&q35_owned));
    null_xsdt.tables.insert(RSDP_AT, rsdp(0, 2));
    null_xsdt
        .tables
        .insert(0, sdt(b"XSDT", &0x7FE3_0000u64.to_le_bytes()));
    assert_eq!(null_xsdt.discover(), Err(PciError::Unreadable(0)));
    assert!(null_xsdt.asked.borrow().iter().all(|&(at, _)| at != 0));
}

/// Frame's side of a loan as a model: configuration dwords in the window go
/// to the bus; any other register is device memory, logged; lent pages are
/// byte arrays.
#[derive(Default)]
struct Seen {
    mmio: Vec<(u64, u8, Option<u32>)>,
    pages: BTreeMap<u64, [u8; 4096]>,
    page_log: Vec<(u64, String)>,
    /// Configuration writes in the window, in order.
    config: Vec<(u64, u32)>,
    /// Device memory that holds what is written, such as an MSI-X table;
    /// a frozen address ignores writes.
    memory: BTreeMap<u64, u32>,
    frozen: BTreeSet<u64>,
    /// What waiting for the routed interrupt returns, and how often it was
    /// asked.
    irqs: Option<u64>,
    waits: usize,
}

struct ModelPort<'b> {
    read: Box<dyn FnMut(u64) -> u32 + 'b>,
    write: Box<dyn FnMut(u64, u32) + 'b>,
    seen: &'b RefCell<Seen>,
}

fn model<'b>(bus: &'b RefCell<Bus>, seen: &'b RefCell<Seen>) -> ModelPort<'b> {
    let (read, write) = physical(bus);
    ModelPort {
        read: Box::new(read),
        write: Box::new(write),
        seen,
    }
}

fn seen(extra: &[u64]) -> RefCell<Seen> {
    RefCell::new(Seen {
        pages: LENT
            .iter()
            .chain(extra)
            .map(|&pa| (pa, [0xAA; 4096]))
            .collect(),
        ..Seen::default()
    })
}

impl Port for ModelPort<'_> {
    fn register(&mut self, va: u64, len: u8, store: Option<u32>) -> u32 {
        let w = window();
        if (w.base..w.base + w.span()).contains(&va) {
            assert_eq!(len, 4);
            return match store {
                None => (self.read)(va),
                Some(value) => {
                    self.seen.borrow_mut().config.push((va, value));
                    (self.write)(va, value);
                    0
                }
            };
        }
        let mut seen = self.seen.borrow_mut();
        seen.mmio.push((va, len, store));
        if seen.memory.contains_key(&va) {
            match store {
                Some(value) if !seen.frozen.contains(&va) => {
                    seen.memory.insert(va, value);
                }
                Some(_) => {}
                None => return seen.memory[&va],
            }
            return 0;
        }
        0x5A5A_5A5A >> (32 - 8 * u32::from(len))
    }

    fn wait_interrupt(&mut self) -> Option<u64> {
        let mut seen = self.seen.borrow_mut();
        seen.waits += 1;
        seen.irqs
    }

    fn page(&mut self, va: u64, access: PageAccess<'_>) {
        let base = va & !0xFFF;
        let at = (va - base) as usize;
        let mut seen = self.seen.borrow_mut();
        let page = seen.pages.get_mut(&base).expect("page not lent");
        let kind = match access {
            PageAccess::Read(out) => {
                out.copy_from_slice(&page[at..at + out.len()]);
                "read"
            }
            PageAccess::Write(bytes) => {
                page[at..at + bytes.len()].copy_from_slice(bytes);
                "write"
            }
            PageAccess::Release(value) => {
                page[at..at + 2].copy_from_slice(&value.to_le_bytes());
                "release"
            }
            PageAccess::Acquire(out) => {
                *out = u16::from_le_bytes([page[at], page[at + 1]]);
                "acquire"
            }
        };
        seen.page_log.push((va, kind.to_string()));
    }
}

const LENT: [u64; DISK_PAGES] = [
    0x4000_0000,
    0x4000_3000,
    0x4000_1000,
    0x7000_0000,
    0x7000_6000,
];

/// The claimed virt disk, BAR4 remapped and BAR1 left unmapped.
fn lent_claim(blk: Function) -> Claim {
    let bar = |base, len, memory| {
        Some(Bar {
            base,
            len,
            memory,
            prefetchable: false,
        })
    };
    Claim {
        ecam: window(),
        function: Present {
            at: blk,
            vendor: 0x1AF4,
            device: 0x1001,
            class: 0x01_00_00,
            header: 0,
        },
        bars: [
            bar(0, 0x40, false),
            bar(0x1000_0000, 0x1000, true),
            None,
            None,
            bar(0x80_0000_0000, 0x4000, true),
            None,
        ],
        mapped: [None, None, None, None, Some(0x7F_C000_0000), None],
        command: 0x0003,
        config: [0; 256],
        capabilities: Capabilities::NONE,
        msix: None,
    }
}

#[test]
fn frm10_lent_disk_checks_every_access_and_ends_with_bus_mastering_off() {
    let blk = at(0, 1, 0);
    let mut bus = Bus::default();
    let mut decoded = virt_blk();
    decoded.regs[1] = 0x2010_0003;
    bus.funcs.insert(blk, decoded);
    let cell = RefCell::new(bus);
    let record = seen(&[0x4000_2000]);
    let model = || model(&cell, &record);
    let claimed = lent_claim(blk);

    // Pages must be non-zero, aligned, distinct and end below 2^64.
    for pages in [
        [0, LENT[1], LENT[2], LENT[3], LENT[4]],
        [LENT[0] + 8, LENT[1], LENT[2], LENT[3], LENT[4]],
        [LENT[0], LENT[1], LENT[0], LENT[3], LENT[4]],
        [LENT[0], LENT[1], LENT[2], LENT[3], LENT[3]],
        [LENT[0], LENT[1], LENT[2], LENT[3], !0xFFF],
    ] {
        assert!(Lent::new(claimed, pages, model()).is_none());
    }
    assert!(record.borrow().page_log.is_empty());
    let mut lent = Lent::new(claimed, LENT, model()).unwrap();
    assert_eq!(lent.claim(), &claimed);
    assert_eq!(lent.pages(), LENT);

    // Registers: inside a mapped memory BAR, aligned to a size of 1, 2 or 4.
    assert_eq!(lent.read(0x80_0000_0010, 4), Some(0x5A5A_5A5A));
    assert_eq!(lent.read(0x80_0000_3FFF, 1), Some(0x5A));
    assert_eq!(lent.write(0x80_0000_3FFE, 2, 0xFFFF), Some(()));
    assert_eq!(lent.write(0x80_0000_0000, 1, 0xFF), Some(()));
    for (pa, len) in [
        (0x80_0000_3FFE, 4),
        (0x80_0000_4000, 1),
        (0x7F_FFFF_FFFC, 4),
        (0x80_0000_0011, 4),
        (0x80_0000_0011, 2),
        (0x80_0000_0010, 3),
        (0x80_0000_0010, 8),
        (0x80_0000_0010, 0),
        (0x1000_0000, 4),
        (0x10, 4),
        (u64::MAX - 1, 2),
    ] {
        assert_eq!(lent.read(pa, len), None, "{pa:#x}+{len}");
        assert_eq!(lent.write(pa, len, 0), None, "{pa:#x}+{len}");
    }
    assert_eq!(lent.write(0x80_0000_0000, 1, 0x100), None);
    assert_eq!(lent.write(0x80_0000_0000, 2, 0x1_0000), None);
    assert!(claimed.reaches(0x80_0000_0000, 0x4000));
    assert!(!claimed.reaches(0x80_0000_0000, 0x4001));
    assert!(!claimed.reaches(0x80_0000_0000, 0));
    assert!(!claimed.reaches(0x1000_0000, 4));
    assert!(!claimed.reaches(u64::MAX, 2));

    // Pages: inside one lent page; u16 accesses aligned.
    let mut got = [0xEEu8; 16];
    assert_eq!(lent.page_read(LENT[1] + 0xFF0, &mut got), Some(()));
    assert_eq!(got, [0; 16], "lent pages start zeroed");
    assert_eq!(lent.page_write(LENT[1] + 0xFFE, &[1, 2]), Some(()));
    assert_eq!(lent.store_u16_release(LENT[3] + 2, 0xBEEF), Some(()));
    assert_eq!(lent.load_u16_acquire(LENT[3] + 2), Some(0xBEEF));
    assert_eq!(lent.page_read(LENT[3] + 2, &mut got[..2]), Some(()));
    assert_eq!(got[..2], [0xEF, 0xBE]);
    for (pa, len) in [
        (LENT[1] + 0xFFF, 2),
        // Two adjacent lent pages are still two pages.
        (LENT[0] + 0xFFF, 2),
        (LENT[3] + 0x1000, 1),
        // Regression N36 (Bug 2.2): zero-length access right at page + PAGE must be refused.
        (LENT[1] + 0x1000, 0),
        (LENT[3] + 0x1000, 0),
        (0x4000_2000, 1),
        (LENT[0] - 1, 1),
        (u64::MAX, 1),
    ] {
        assert_eq!(lent.page_read(pa, &mut got[..len]), None, "{pa:#x}");
        assert_eq!(lent.page_write(pa, &got[..len]), None, "{pa:#x}");
    }
    assert_eq!(lent.store_u16_release(LENT[3] + 1, 1), None);
    assert_eq!(lent.load_u16_acquire(LENT[3] + 1), None);
    assert_eq!(lent.store_u16_release(LENT[3] + 0xFFF, 1), None);

    // Bus mastering by readback; only the command register changes.
    let before = regs(&cell.borrow());
    assert_eq!(lent.bus_master(true), Ok(()));
    assert_eq!(regs(&cell.borrow())[&blk][1], 0x2010_0007);
    let sector = [0x33u8; SECTOR];
    lent.record_volume(Ok((2048, 6144, &sector, Some(79))));
    assert_eq!(lent.volume(), Err("bus_master_on"), "before closing");
    assert_eq!(lent.data(), Err("bus_master_on"), "before closing");
    assert_eq!(lent.close(), Err("not_read"));
    assert_eq!(lent.data(), Err("not_written"));
    let record = [0x44u8; SECTOR];
    lent.record_data(Ok(Some((8192, 1024, &record))));
    let written = Written {
        first: 8192,
        blocks: 1024,
        digest: fnv1a64(&record),
    };
    assert_eq!(lent.data(), Ok(Some(written)));
    lent.record_data(Ok(None));
    assert_eq!(lent.data(), Ok(None));
    lent.record_data(Err("data_flush"));
    assert_eq!(lent.data(), Err("data_flush"));
    assert_eq!(regs(&cell.borrow()), before, "closing clears bus mastering");
    let volume = Volume {
        first: 2048,
        blocks: 6144,
        digest: fnv1a64(&sector),
        bootfs: Some(79),
    };
    assert_eq!(lent.volume(), Ok(volume));
    lent.record(Ok((8192, &sector)));
    assert_eq!(lent.close(), Ok((8192, fnv1a64(&sector))));
    lent.record(Err("probe_timeout"));
    assert_eq!(lent.close(), Err("probe_timeout"));
    lent.record_volume(Err("volume_gpt"));
    assert_eq!(lent.volume(), Err("volume_gpt"));

    // Poisoned: nothing more reaches the device or the pages, and bus
    // mastering can only be cleared. Re-enabling bus mastering after a prior
    // close must also clear the stopped latch so `volume`/`data` fail closed
    // while DMA is live.
    lent.bus_master(true).unwrap();
    assert_eq!(
        lent.volume(),
        Err("bus_master_on"),
        "after re-enabling bus master"
    );
    assert_eq!(
        lent.data(),
        Err("bus_master_on"),
        "after re-enabling bus master"
    );
    lent.poison();
    let writes = cell.borrow().writes;
    assert!(lent.bus_master(true).is_err());
    assert_eq!(cell.borrow().writes, writes);
    assert_eq!(lent.read(0x80_0000_0010, 4), None);
    assert_eq!(lent.write(0x80_0000_0010, 4, 0), None);
    assert_eq!(lent.page_read(LENT[0], &mut got[..1]), None);
    assert_eq!(lent.page_write(LENT[0], &[1]), None);
    assert_eq!(lent.store_u16_release(LENT[0], 1), None);
    assert_eq!(lent.load_u16_acquire(LENT[0]), None);
    assert_eq!(lent.close(), Err("pages_poisoned"));
    assert_eq!(lent.volume(), Err("pages_poisoned"));
    assert_eq!(lent.data(), Err("pages_poisoned"));
    assert_eq!(regs(&cell.borrow()), before);

    // A function whose bus mastering will not clear keeps the loan failed.
    cell.borrow_mut().funcs.get_mut(&blk).unwrap().stuck =
        (u32::from(COMMAND_BUS_MASTER), u32::from(COMMAND_BUS_MASTER));
    let mut stuck = Lent::new(claimed, LENT, model()).unwrap();
    assert_eq!(stuck.volume(), Err("bus_master_on"));
    stuck.record(Ok((8192, &sector)));
    stuck.record_volume(Ok((2048, 6144, &sector, None)));
    stuck.record_data(Ok(Some((8192, 1024, &record))));
    assert_eq!(stuck.close(), Err("bus_master_on"));
    assert_eq!(stuck.volume(), Err("bus_master_on"));
    assert_eq!(stuck.data(), Err("bus_master_on"));
    // Failed teardown latches poison so the wedged DMA-capable loan cannot be reused.
    assert!(stuck.bus_master(true).is_err());
    assert_eq!(stuck.read(0x80_0000_0010, 4), None);
    assert_eq!(stuck.page_read(LENT[0], &mut got[..1]), None);
    drop((lent, stuck));
    assert_eq!(cell.into_inner().violations, Vec::<String>::new());
}

#[test]
fn frm10_lent_disk_reaches_only_what_it_checked() {
    // Every raw access the port sees is one the loan allowed: zeroing at
    // lending, then exactly the accesses asked for, at the remapped address.
    let blk = at(0, 1, 0);
    // An I/O BAR is never reached, even with an address beside it.
    let mut io = lent_claim(blk);
    io.bars[0] = Some(Bar {
        base: 0x1000,
        len: 0x40,
        memory: false,
        prefetchable: false,
    });
    io.mapped[0] = Some(0x1000);
    assert!(!io.reaches(0x1000, 4));
    assert_eq!(io.register(0x1000, 4), None);
    assert_eq!(io.register(0x80_0000_1000, 4), Some(0x7F_C000_1000));
    let mut bus = Bus::default();
    bus.funcs.insert(blk, virt_blk());
    let cell = RefCell::new(bus);
    let record = seen(&[0x4000_2000]);
    let mut lent = Lent::new(lent_claim(blk), LENT, model(&cell, &record)).unwrap();
    lent.read(0x80_0000_1000, 2);
    lent.write(0x80_0000_3000, 4, 7);
    lent.read(0x1000_0000, 4);
    lent.load_u16_acquire(LENT[2] + 4);
    let mut out = [0; 4];
    lent.page_read(LENT[0] + 0x100, &mut out);
    lent.page_write(0x4000_2000, &[1]);
    drop(lent);
    let port = record.into_inner();
    assert_eq!(
        port.mmio,
        [(0x7F_C000_1000, 2, None), (0x7F_C000_3000, 4, Some(7))]
    );
    let zeroing: Vec<(u64, String)> = LENT
        .iter()
        .flat_map(|&pa| (0..8).map(move |i| (pa + i * SECTOR as u64, "write".to_string())))
        .collect();
    assert_eq!(port.page_log[..40], zeroing[..]);
    assert_eq!(
        port.page_log[40..],
        [
            (LENT[2] + 4, "acquire".to_string()),
            (LENT[0] + 0x100, "read".to_string())
        ]
    );
    assert!(LENT.iter().all(|pa| port.pages[pa] == [0; 4096]));
    assert_eq!(port.pages[&0x4000_2000], [0xAA; 4096]);
}

#[test]
fn frm10_lent_function_traps_a_doorbell_sharing_an_msix_page() {
    // virt's disk with its MSI-X table (5 vectors) at BAR4's start and its
    // pending bits at 0x800: a doorbell at 0x100 shares their page.
    let blk = at(0, 1, 0);
    let mut c = lent_claim(blk);
    c.mapped[1] = Some(0x1000_0000);
    let bar4 = 0x80_0000_0000;
    c.msix = Some(Msix {
        at: 0x98,
        control: 4,
        vectors: 5,
        table: range(4, 0, 80),
        pba: range(4, 0x800, 8),
    });
    let reached = |pa: u64, len: u8| c.register(pa, len).map(|va| va - 0x7F_C000_0000);
    // The doorbell and every register beside the two structures are reached,
    // through the same check as any other.
    for (pa, len) in [
        (0x100, 4),
        (0x50, 4),
        (0x50, 1),
        (0x7FC, 4),
        (0x808, 4),
        (0xFFC, 4),
    ] {
        assert_eq!(reached(bar4 + pa, len), Some(pa), "{pa:#x}");
    }
    // No byte of the table or of the pending bits is: not its first, not its
    // last, not one a wider register only overlaps.
    for (pa, len) in [
        (0, 1),
        (0, 4),
        (0x4C, 4),
        (0x4F, 1),
        (0x4E, 2),
        (0x800, 4),
        (0x804, 4),
        (0x807, 1),
    ] {
        assert_eq!(reached(bar4 + pa, len), None, "{pa:#x}");
    }
    // The structures are kept only in their own BAR: BAR1's first bytes are
    // reached.
    assert_eq!(c.register(0x1000_0000, 4), Some(0x1000_0000));
    let mut in_bar1 = c;
    in_bar1.msix = in_bar1.msix.map(|m| Msix {
        table: range(1, 0, 80),
        ..m
    });
    assert_eq!(in_bar1.register(0x1000_0000, 4), None);
    assert_eq!(in_bar1.register(bar4, 4), Some(0x7F_C000_0000));
    // Placement keeps both 8-byte aligned; a claim built by hand off that
    // boundary still keeps a register from reaching into one.
    let mut odd = c;
    odd.msix = odd.msix.map(|m| Msix {
        pba: range(4, 0x802, 8),
        ..m
    });
    assert_eq!(odd.register(bar4 + 0x800, 4), None);
    assert_eq!(odd.register(bar4 + 0x7FC, 4), Some(0x7F_C000_07FC));
    // Were the structure's BAR gone, nothing would be reached.
    let mut gone = c;
    gone.bars[4] = None;
    assert_eq!(gone.register(0x1000_0000, 4), None);
    // Through the loan the doorbell write reaches the device; the table and
    // pending bits never reach the port, read or write.
    let mut bus = Bus::default();
    bus.funcs.insert(blk, virt_blk());
    let cell = RefCell::new(bus);
    let record = seen(&[]);
    let mut lent = Lent::new(c, LENT, model(&cell, &record)).unwrap();
    assert_eq!(lent.write(bar4 + 0x100, 2, 1), Some(()));
    assert_eq!(lent.write(bar4 + 0xC, 4, 1), None);
    assert_eq!(lent.read(bar4 + 0x800, 4), None);
    assert_eq!(lent.write(bar4 + 0x800, 4, 0), None);
    drop(lent);
    assert_eq!(record.into_inner().mmio, [(0x7F_C000_0100, 2, Some(1))]);
}

/// virt's disk with QEMU's MSI-X (5 vectors, table at BAR1's start, the
/// enable and function-mask bits writable), the table at reset (every entry
/// masked) where Frame maps it, and its claim.
fn msix_disk(blk: Function) -> (Func, BTreeMap<u64, u32>, Claim) {
    let mut config = [0u8; 256];
    qemu_caps(&mut config, 5);
    let mut func = with_config(virt_blk(), &config);
    func.msix = Some((0x98, 0xC000_0000));
    let reset = (0..5u64)
        .flat_map(|entry| {
            (0..4u64).map(move |dword| (MSIX_TABLE + entry * 16 + dword * 4, u32::from(dword == 3)))
        })
        .collect();
    let mut c = lent_claim(blk);
    c.config = config;
    c.capabilities = capabilities(&config).unwrap();
    c.msix = msix_placement(&config, &c.capabilities, &c.bars).unwrap();
    (func, reset, c)
}

/// Where Frame maps the disk's MSI-X table: BAR1, to itself.
const MSIX_TABLE: u64 = 0x1000_0000;

#[test]
fn frm10_loan_routes_one_msix_entry_and_masks_it_again_at_close() {
    let blk = at(0, 1, 0);
    let route = MsixRoute {
        entry: 2,
        address: 0xFEE0_0000,
        data: 0x40,
    };
    let entry = MSIX_TABLE + 2 * 16;
    let cap = window().address(blk, 0x98).unwrap();
    // A fresh loan of the disk, its bus and what its port saw.
    let fresh = |tweak: &dyn Fn(&mut Func, &mut Seen)| {
        let (mut func, reset, c) = msix_disk(blk);
        let port = seen(&[]);
        {
            let mut port = port.borrow_mut();
            port.memory = reset;
            port.irqs = Some(1);
            tweak(&mut func, &mut port);
        }
        let mut bus = Bus::default();
        bus.funcs.insert(blk, func);
        (RefCell::new(bus), port, c)
    };
    let control = |bus: &RefCell<Bus>| bus.borrow().funcs[&blk].regs[0x98 / 4] >> 16;
    let reset = msix_disk(blk).1;

    let (bus, seen, c) = fresh(&|_, _| {});
    assert_eq!(c.msix.unwrap().vectors, 5);
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    // Nothing routed: the borrower polls and never asks the port to wait.
    assert_eq!((lent.msix_entry(), lent.wait_interrupt()), (None, None));
    // No such entry, or a table the CPU cannot address, touches nothing.
    let past = MsixRoute { entry: 5, ..route };
    assert_eq!(lent.route_msix(MSIX_TABLE, past), Err(RouteError::NoEntry));
    assert_eq!(
        lent.route_msix(u64::MAX - 40, route),
        Err(RouteError::NoEntry)
    );
    assert_eq!(lent.route_msix(0, route), Err(RouteError::NoEntry));
    assert_eq!(
        lent.route_msix(MSIX_TABLE + 2, route),
        Err(RouteError::NoEntry)
    );
    assert!(seen.borrow().mmio.is_empty() && seen.borrow().config.is_empty());
    assert_eq!(control(&bus), 4);
    lent.route_msix(MSIX_TABLE, route).unwrap();
    // MSI-X on with the function masked, then the function unmasked; the
    // entry masked before its message is written, unmasked last.
    assert_eq!(
        seen.borrow().config,
        [(cap, 0xC004_8411), (cap, 0x8004_8411)]
    );
    assert_eq!(control(&bus), 0x8004);
    assert_eq!(
        seen.borrow().mmio,
        [
            (entry + 12, 4, None),
            (entry + 12, 4, Some(1)),
            (entry + 12, 4, None),
            (entry, 4, Some(0xFEE0_0000)),
            (entry, 4, None),
            (entry + 4, 4, Some(0)),
            (entry + 4, 4, None),
            (entry + 8, 4, Some(0x40)),
            (entry + 8, 4, None),
            (entry + 12, 4, None),
            (entry + 12, 4, Some(0)),
            (entry + 12, 4, None),
        ]
    );
    let mut routed = reset.clone();
    routed.extend([
        (entry, 0xFEE0_0000),
        (entry + 4, 0),
        (entry + 8, 0x40),
        (entry + 12, 0),
    ]);
    assert_eq!(seen.borrow().memory, routed);
    assert_eq!((lent.msix_entry(), lent.routed()), (Some(2), Some(route)));
    // Routed once: a second route is busy and touches nothing.
    let before = seen.borrow().mmio.len();
    assert_eq!(lent.route_msix(MSIX_TABLE, route), Err(RouteError::Busy));
    assert_eq!(seen.borrow().mmio.len(), before);
    // The borrower waits through the port and learns the count.
    assert_eq!(lent.wait_interrupt(), Some(1));
    assert_eq!(seen.borrow().waits, 1);
    // Closing switches bus mastering off, masks the entry and switches MSI-X
    // off; afterwards nothing is routed and nothing waits.
    lent.bus_master(true).unwrap();
    assert_eq!(lent.close(), Err("not_read"));
    assert_eq!(bus.borrow().funcs[&blk].regs[1] & 4, 0);
    assert_eq!(control(&bus), 4);
    assert_eq!(seen.borrow().memory[&(entry + 12)], 1);
    assert_eq!((lent.msix_entry(), lent.wait_interrupt()), (None, None));
    assert_eq!(seen.borrow().waits, 1);

    // A poisoned loan never waits.
    let (bus, seen, c) = fresh(&|_, _| {});
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    lent.route_msix(MSIX_TABLE, route).unwrap();
    lent.poison();
    assert_eq!(lent.wait_interrupt(), None);
    assert_eq!(seen.borrow().waits, 0);
    // Without MSI-X there is no entry to route.
    let (bus, seen, mut c) = fresh(&|_, _| {});
    c.msix = None;
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(lent.route_msix(MSIX_TABLE, route), Err(RouteError::NoEntry));
    // Bus mastering already on: busy, nothing written.
    let (bus, seen, c) = fresh(&|_, _| {});
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    lent.bus_master(true).unwrap();
    let configured = seen.borrow().config.len();
    assert_eq!(lent.route_msix(MSIX_TABLE, route), Err(RouteError::Busy));
    assert!(seen.borrow().mmio.is_empty());
    assert_eq!((seen.borrow().config.len(), control(&bus)), (configured, 4));

    // Refusals leave the entry masked and MSI-X off.
    let (bus, seen, c) = fresh(&|f, _| f.msix = Some((0x98, 0)));
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Control {
            wanted: 0xC004,
            read: 4
        })
    );
    assert_eq!(
        (seen.borrow().memory.clone(), control(&bus)),
        (reset.clone(), 4)
    );
    assert_eq!(lent.msix_entry(), None);
    let (bus, seen, c) = fresh(&|_, seen| {
        seen.frozen.insert(entry + 8);
    });
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Entry {
            offset: 8,
            wanted: 0x40,
            read: 0
        })
    );
    assert_eq!((seen.borrow().memory[&(entry + 12)], control(&bus)), (1, 4));
    assert_eq!(lent.msix_entry(), None);
    // An entry whose mask will not clear is refused, masked again.
    let (bus, seen, c) = fresh(&|_, seen| {
        seen.frozen.insert(MSIX_TABLE + 2 * 16 + 12);
    });
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Entry {
            offset: 12,
            wanted: 0,
            read: 1
        })
    );
    assert_eq!(control(&bus), 4);
    // MSI-X that will not switch off at close is reported, with bus
    // mastering off and the entry masked all the same.
    let (bus, seen, c) = fresh(&|_, _| {});
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    lent.route_msix(MSIX_TABLE, route).unwrap();
    bus.borrow_mut().funcs.get_mut(&blk).unwrap().msix = Some((0x98, 0));
    lent.bus_master(true).unwrap();
    assert_eq!(lent.close(), Err("msix_on"));
    assert_eq!(bus.borrow().funcs[&blk].regs[1] & 4, 0);
    assert_eq!(
        (seen.borrow().memory[&(entry + 12)], control(&bus)),
        (1, 0x8004)
    );
    // Bus mastering that will not switch off is reported, with the entry
    // masked and MSI-X off all the same.
    let (bus, seen, c) = fresh(&|_, _| {});
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    lent.route_msix(MSIX_TABLE, route).unwrap();
    bus.borrow_mut().funcs.get_mut(&blk).unwrap().stuck = (4, 4);
    assert_eq!(lent.close(), Err("bus_master_on"));
    assert_eq!((seen.borrow().memory[&(entry + 12)], control(&bus)), (1, 4));
    // An all-ones (`u32::MAX`) MSI-X capability readback (vanished/unresponsive
    // function) must fail closed rather than falsely matching `ENABLE | MASK`.
    let (bus, seen, c) = fresh(&|f, _| {
        f.regs[0x98 / 4] = u32::MAX;
        f.msix = Some((0x98, 0));
    });
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert!(matches!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Control { read: u16::MAX, .. })
    ));
    assert_eq!(lent.msix_entry(), None);
    // Detached/non-decoding BAR returning `u32::MAX` on MSI-X vector control must fail closed
    // (never treat `0xFFFF_FFFF` as masked), and a failed `msix_off` rollback poisons the loan
    // so DMA (`bus_master(true)`) is refused (`FOS-INV-13`).
    let (bus, seen, c) = fresh(&|_, seen| {
        seen.memory.insert(entry + 12, u32::MAX);
        seen.frozen.insert(entry + 12);
    });
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Entry {
            offset: 12,
            wanted: 1,
            read: u32::MAX,
        })
    );
    assert_eq!(
        lent.bus_master(true),
        Err(PciError::CommandBits(COMMAND_BUS_MASTER))
    );
    assert_eq!(lent.close(), Err("pages_poisoned"));
    // Failed rollback after a later write error (vector control frozen unmasked at 0) also poisons the loan.
    let (bus, seen, c) = fresh(&|_, seen| {
        seen.memory.insert(entry + 12, 0);
        seen.frozen.insert(entry + 12);
    });
    let mut lent = Lent::new(c, LENT, model(&bus, &seen)).unwrap();
    assert_eq!(
        lent.route_msix(MSIX_TABLE, route),
        Err(RouteError::Entry {
            offset: 12,
            wanted: 1,
            read: 0,
        })
    );
    assert_eq!(
        lent.bus_master(true),
        Err(PciError::CommandBits(COMMAND_BUS_MASTER))
    );
    assert_eq!(lent.close(), Err("pages_poisoned"));
    verify_msix_io_bar_and_unaligned_route_refused(blk);
}

fn verify_msix_io_bar_and_unaligned_route_refused(blk: Function) {
    // Planted-negative 1: `Claim::touches_msix` must fail closed when the MSI-X BAR slot
    // is a non-memory I/O BAR rather than a memory BAR.
    let (func, reset, mut bad_claim) = msix_disk(blk);
    let msix_bar_idx = usize::from(bad_claim.msix.unwrap().table.bar);
    let mapped_bar = bad_claim.bars[4].unwrap();
    assert!(bad_claim.register(mapped_bar.base, 4).is_some());
    bad_claim.bars[msix_bar_idx] = Some(Bar {
        base: 0xC000,
        len: 0x1000,
        memory: false,
        prefetchable: false,
    });
    assert_eq!(bad_claim.register(mapped_bar.base, 4), None);

    // Planted-negative 2: `route_msix` must refuse null or non-dword-aligned message addresses
    // before touching MSI-X control or table registers.
    let (_, _, c) = msix_disk(blk);
    let port = seen(&[]);
    port.borrow_mut().memory = reset;
    let mut bus = Bus::default();
    bus.funcs.insert(blk, func);
    let bus = RefCell::new(bus);
    let mut lent = Lent::new(c, LENT, model(&bus, &port)).unwrap();
    for bad_addr in [0u64, 0xFEE0_0001, 0xFEE0_0002, 0xFEE0_0003] {
        assert_eq!(
            lent.route_msix(
                MSIX_TABLE,
                MsixRoute {
                    entry: 0,
                    address: bad_addr,
                    data: 0x40,
                }
            ),
            Err(RouteError::NoEntry),
            "addr={bad_addr:#x}"
        );
    }
    assert!(port.borrow().mmio.is_empty() && port.borrow().config.is_empty());
}

#[test]
fn frm10_irq_line_names_the_routed_entry_its_vector_and_deliveries() {
    let c = lent_claim(at(0, 4, 0));
    let d = Delivered {
        entry: 0,
        vector: 0x40,
        deliveries: 1,
    };
    let mut line = String::new();
    write_irq(&mut line, "x86_64", "a-1", Ok(Some((&c, d)))).unwrap();
    write_irq(&mut line, "aarch64", "b.2", Ok(None)).unwrap();
    write_irq(&mut line, "x86_64", "c", Err("msix_control")).unwrap();
    assert_eq!(
        line,
        "FOS_PCI:irq arch=x86_64 attempt=a-1 at=0000:00:04.0 entry=0 vector=0x40 deliveries=1 ok\n\
         FOS_PCI:irq arch=aarch64 attempt=b.2 at=none ok\n\
         FOS_PCI:irq arch=x86_64 attempt=c reason=msix_control fail\n"
    );
    for bad in ["", "has space", &"x".repeat(65)] {
        assert!(write_irq(&mut String::new(), "x86_64", bad, Ok(None)).is_err());
    }
    assert_eq!(
        [
            RouteError::NoEntry,
            RouteError::Busy,
            RouteError::Control { wanted: 0, read: 0 },
            RouteError::Entry {
                offset: 0,
                wanted: 0,
                read: 0
            },
        ]
        .map(RouteError::reason),
        ["msix_entry", "msix_busy", "msix_control", "msix_readback"]
    );
}

const NIC_LENT: [u64; NIC_PAGES] = [
    0x4000_0000,
    0x4000_3000,
    0x4000_1000,
    0x7000_0000,
    0x4000_4000,
    0x4000_6000,
    0x4000_5000,
    0x7000_1000,
    0x4000_7000,
    0x7000_3000,
    0x4000_2000,
];

/// The claimed virt network function: the disk's claim with a network
/// function's identity.
fn nic_claim(net: Function) -> Claim {
    let mut c = lent_claim(net);
    c.function.device = 0x1000;
    c.function.class = 0x02_00_00;
    c
}

#[test]
fn frm10_lent_nic_takes_its_pages_and_ends_with_bus_mastering_off() {
    assert_eq!(VIRTIO_NET, [(0x1AF4, 0x1000), (0x1AF4, 0x1041)]);
    let net = at(0, 1, 0);
    let mut bus = Bus::default();
    let mut decoded = virt_blk();
    decoded.regs[1] = 0x2010_0003;
    bus.funcs.insert(net, decoded);
    let cell = RefCell::new(bus);
    let record = seen(&NIC_LENT[4..]);
    let model = || model(&cell, &record);
    let claimed = nic_claim(net);

    // All pages must be non-zero, aligned and distinct.
    for (i, pa) in [(10, NIC_LENT[0]), (7, NIC_LENT[7] + 8), (4, 0)] {
        let mut pages = NIC_LENT;
        pages[i] = pa;
        assert!(
            LentNic::new(claimed, pages, model()).is_none(),
            "{i}: {pa:#x}"
        );
    }
    assert!(record.borrow().page_log.is_empty());
    let mut nic = LentNic::new(claimed, NIC_LENT, model()).unwrap();
    assert_eq!(Device::claim(&nic), &claimed);
    assert_eq!(Nic::pages(&nic), NIC_LENT);
    // Every page is zeroed when lent, the last as much as the first.
    let mut got = [0xEEu8; 16];
    assert_eq!(nic.page_read(NIC_LENT[10] + 0xFF0, &mut got), Some(()));
    assert_eq!(got, [0; 16]);
    assert_eq!(nic.page_write(NIC_LENT[6], &[1]), Some(()));
    assert_eq!(nic.page_read(0x7000_2000, &mut got[..1]), None);

    // What the borrower learned, only once bus mastering is confirmed off.
    let before = regs(&cell.borrow());
    assert_eq!(nic.bus_master(true), Ok(()));
    assert_eq!(nic.close(), Err("not_resolved"));
    assert_eq!(regs(&cell.borrow()), before, "closing clears bus mastering");
    let arp = Arp {
        mac: [0x52, 0x54, 0, 0xAA, 0xBB, 0xCC],
        ip: [10, 0, 2, 15],
        gateway: [10, 0, 2, 2],
        gateway_mac: [0x52, 0x55, 10, 0, 2, 2],
    };
    nic.record_arp(Ok(arp));
    assert_eq!(nic.close(), Ok(arp));
    nic.record_arp(Err("net_reply"));
    assert_eq!(nic.close(), Err("net_reply"));
    nic.bus_master(true).unwrap();
    nic.poison();
    assert_eq!(nic.read(0x80_0000_0010, 4), None);
    assert_eq!(nic.page_read(NIC_LENT[4], &mut got[..1]), None);
    assert_eq!(nic.close(), Err("pages_poisoned"));
    assert_eq!(regs(&cell.borrow()), before);

    // A function whose bus mastering will not clear keeps the loan failed.
    cell.borrow_mut().funcs.get_mut(&net).unwrap().stuck =
        (u32::from(COMMAND_BUS_MASTER), u32::from(COMMAND_BUS_MASTER));
    let mut stuck = LentNic::new(claimed, NIC_LENT, model()).unwrap();
    stuck.record_arp(Ok(arp));
    assert_eq!(stuck.close(), Err("bus_master_on"));
    drop((nic, stuck));
    let port = record.into_inner();
    let zeroing: Vec<(u64, String)> = NIC_LENT
        .iter()
        .flat_map(|&pa| (0..8).map(move |i| (pa + i * SECTOR as u64, "write".to_string())))
        .collect();
    assert_eq!(port.page_log[..NIC_PAGES * 8], zeroing[..]);
    assert_eq!(cell.into_inner().violations, Vec::<String>::new());
}

#[test]
fn frm10_nic_and_arp_lines_name_the_function_and_the_gateway() {
    let c = nic_claim(at(0, 1, 0));
    let mut out = String::new();
    write_nic(&mut out, "aarch64", "n-1", Ok(Some(&c))).unwrap();
    write_nic(&mut out, "x86_64", "n-2", Ok(None)).unwrap();
    write_nic(&mut out, "x86_64", "n-3", Err("bars_unmapped")).unwrap();
    let arp = Arp {
        mac: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x0F],
        ip: [10, 0, 2, 15],
        gateway: [255, 0, 2, 2],
        gateway_mac: [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02],
    };
    write_arp(&mut out, "aarch64", "a-1", Ok(Some((&c, arp)))).unwrap();
    write_arp(&mut out, "x86_64", "a-2", Ok(None)).unwrap();
    write_arp(&mut out, "x86_64", "a-3", Err("net_reply")).unwrap();
    assert_eq!(
        out,
        "FOS_PCI:nic arch=aarch64 attempt=n-1 at=0000:00:01.0 id=1af4:1000 \
         bar1=0x10000000+0x1000@none bar4=0x8000000000+0x4000@0x7fc0000000 command=0x0003 ok\n\
         FOS_PCI:nic arch=x86_64 attempt=n-2 at=none ok\n\
         FOS_PCI:nic arch=x86_64 attempt=n-3 reason=bars_unmapped fail\n\
         FOS_PCI:arp arch=aarch64 attempt=a-1 at=0000:00:01.0 mac=de:ad:be:ef:00:0f \
         ip=10.0.2.15 gateway=255.0.2.2 gateway_mac=52:55:0a:00:02:02 ok\n\
         FOS_PCI:arp arch=x86_64 attempt=a-2 at=none ok\n\
         FOS_PCI:arp arch=x86_64 attempt=a-3 reason=net_reply fail\n"
    );
    // The disk's claim line keeps its own tag.
    let mut out = String::new();
    write_claim(&mut out, "x86_64", "c", Ok(None)).unwrap();
    assert_eq!(out, "FOS_PCI:claim arch=x86_64 attempt=c at=none ok\n");
    for bad in ["", "a b"] {
        let mut out = String::new();
        assert!(write_nic(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(write_arp(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    let widest = Arp {
        mac: [0xFF; 6],
        ip: [255; 4],
        gateway: [255; 4],
        gateway_mac: [0xFF; 6],
    };
    let mut out = String::new();
    write_arp(&mut out, "aarch64", &"y".repeat(64), Ok(Some((&c, widest)))).unwrap();
    assert!(out.len() <= 384, "{}", out.len());
}

const CONSOLE_LENT: [u64; CONSOLE_PAGES] = [0x4000_6000, 0x4000_4000, 0x7000_3000, 0x4000_7000];

/// The claimed virt console: the disk's claim with a console's identity.
fn console_claim(con: Function) -> Claim {
    let mut c = lent_claim(con);
    c.function.device = 0x1003;
    c.function.class = 0x07_80_00;
    c
}

#[test]
fn frm10_lent_console_takes_four_pages_and_records_what_it_printed() {
    assert_eq!(VIRTIO_CONSOLE, [(0x1AF4, 0x1003), (0x1AF4, 0x1043)]);
    let con = at(0, 2, 0);
    let mut bus = Bus::default();
    let mut decoded = virt_blk();
    decoded.regs[1] = 0x2010_0003;
    bus.funcs.insert(con, decoded);
    let cell = RefCell::new(bus);
    let record = seen(&CONSOLE_LENT);
    let model = || model(&cell, &record);
    let claimed = console_claim(con);

    // All four pages must be non-zero, aligned and distinct.
    for (i, pa) in [(3, CONSOLE_LENT[0]), (3, CONSOLE_LENT[3] + 8), (0, 0)] {
        let mut pages = CONSOLE_LENT;
        pages[i] = pa;
        assert!(
            LentConsole::new(claimed, pages, model()).is_none(),
            "{i}: {pa:#x}"
        );
    }
    assert!(record.borrow().page_log.is_empty());
    let mut console = LentConsole::new(claimed, CONSOLE_LENT, model()).unwrap();
    assert_eq!(Device::claim(&console), &claimed);
    assert_eq!(Console::pages(&console), CONSOLE_LENT);
    let mut got = [0xEEu8; 16];
    assert_eq!(
        console.page_read(CONSOLE_LENT[3] + 0xFF0, &mut got),
        Some(())
    );
    assert_eq!(got, [0; 16]);
    // The disk's pages are not the console's.
    assert_eq!(console.page_read(LENT[0], &mut got[..1]), None);

    // What the borrower printed, only once bus mastering is confirmed off.
    let before = regs(&cell.borrow());
    assert_eq!(console.bus_master(true), Ok(()));
    assert_eq!(console.close(), Err("not_printed"));
    assert_eq!(regs(&cell.borrow()), before, "closing clears bus mastering");
    let line = b"FOS_CONSOLE:line arch=x86_64 attempt=c-1 ok\n";
    console.record_printed(Ok(line));
    let printed = Printed {
        bytes: 44,
        digest: fnv1a64(line),
    };
    assert_eq!(console.close(), Ok(printed));
    assert_ne!(printed.digest, fnv1a64(&line[..43]));
    console.record_printed(Err("console_refused"));
    assert_eq!(console.close(), Err("console_refused"));
    console.bus_master(true).unwrap();
    console.poison();
    assert_eq!(console.read(0x80_0000_0010, 4), None);
    assert_eq!(console.page_read(CONSOLE_LENT[0], &mut got[..1]), None);
    assert_eq!(console.close(), Err("pages_poisoned"));
    assert_eq!(regs(&cell.borrow()), before);

    // A console whose bus mastering will not clear keeps the loan failed.
    cell.borrow_mut().funcs.get_mut(&con).unwrap().stuck =
        (u32::from(COMMAND_BUS_MASTER), u32::from(COMMAND_BUS_MASTER));
    let mut stuck = LentConsole::new(claimed, CONSOLE_LENT, model()).unwrap();
    stuck.record_printed(Ok(line));
    assert_eq!(stuck.close(), Err("bus_master_on"));
    drop((console, stuck));
    let port = record.into_inner();
    let zeroing: Vec<(u64, String)> = CONSOLE_LENT
        .iter()
        .flat_map(|&pa| (0..8).map(move |i| (pa + i * SECTOR as u64, "write".to_string())))
        .collect();
    assert_eq!(port.page_log[..32], zeroing[..]);
    assert_eq!(cell.into_inner().violations, Vec::<String>::new());
}

#[test]
fn frm10_console_and_printed_lines_name_the_function_and_the_bytes() {
    let c = console_claim(at(0, 3, 0));
    let mut out = String::new();
    write_console_claim(&mut out, "x86_64", "k-1", Ok(Some(&c))).unwrap();
    write_console_claim(&mut out, "aarch64", "k-2", Ok(None)).unwrap();
    write_console_claim(&mut out, "aarch64", "k-3", Err("not_quiesced")).unwrap();
    let printed = Printed {
        bytes: 46,
        digest: 0x0123_4567_89AB_CDEF,
    };
    write_printed(&mut out, "x86_64", "p-1", Ok(Some((&c, printed)))).unwrap();
    write_printed(&mut out, "aarch64", "p-2", Ok(None)).unwrap();
    write_printed(&mut out, "aarch64", "p-3", Err("console_refused")).unwrap();
    assert_eq!(
        out,
        "FOS_PCI:console arch=x86_64 attempt=k-1 at=0000:00:03.0 id=1af4:1003 \
         bar1=0x10000000+0x1000@none bar4=0x8000000000+0x4000@0x7fc0000000 command=0x0003 ok\n\
         FOS_PCI:console arch=aarch64 attempt=k-2 at=none ok\n\
         FOS_PCI:console arch=aarch64 attempt=k-3 reason=not_quiesced fail\n\
         FOS_PCI:printed arch=x86_64 attempt=p-1 at=0000:00:03.0 bytes=46 \
         fnv1a64=0123456789abcdef ok\n\
         FOS_PCI:printed arch=aarch64 attempt=p-2 at=none ok\n\
         FOS_PCI:printed arch=aarch64 attempt=p-3 reason=console_refused fail\n"
    );
    for bad in ["", "a b", &"z".repeat(65)] {
        let mut out = String::new();
        assert!(write_console_claim(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(write_printed(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    let widest = Printed {
        bytes: u64::MAX,
        digest: u64::MAX,
    };
    let mut out = String::new();
    write_printed(&mut out, "aarch64", &"y".repeat(64), Ok(Some((&c, widest)))).unwrap();
    assert!(out.len() <= 384, "{}", out.len());
}

#[test]
fn frm10_read_line_names_the_disk_its_capacity_and_digest() {
    assert_eq!(fnv1a64(b""), 0xCBF2_9CE4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xAF63_DC4C_8601_EC8C);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_F739_67E8);
    let c = lent_claim(at(0, 2, 0));
    let mut out = String::new();
    write_read(
        &mut out,
        "x86_64",
        "a",
        Ok(Some((&c, 8192, 0x0123_4567_89AB_CDEF))),
    )
    .unwrap();
    write_read(&mut out, "aarch64", "b.2", Ok(None)).unwrap();
    write_read(&mut out, "x86_64", "c", Err("probe_timeout")).unwrap();
    assert_eq!(
        out,
        "FOS_PCI:read arch=x86_64 attempt=a at=0000:00:02.0 sector=0 capacity=8192 \
         fnv1a64=0123456789abcdef ok\n\
         FOS_PCI:read arch=aarch64 attempt=b.2 at=none ok\n\
         FOS_PCI:read arch=x86_64 attempt=c reason=probe_timeout fail\n"
    );
    for bad in ["", "a b"] {
        let mut out = String::new();
        assert!(write_read(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    let mut out = String::new();
    write_read(
        &mut out,
        "aarch64",
        &"y".repeat(64),
        Ok(Some((&c, u64::MAX, u64::MAX))),
    )
    .unwrap();
    assert!(out.len() <= 384, "{}", out.len());
    verify_nvme_simulator_and_fault_controls();
}

#[test]
fn frm10_volume_line_names_the_partition_and_what_blockd_refused() {
    let c = lent_claim(at(0, 2, 0));
    let mut out = String::new();
    let read = Volume {
        first: 2048,
        blocks: 6144,
        digest: 0x0123_4567_89AB_CDEF,
        bootfs: Some(79),
    };
    write_volume(&mut out, "x86_64", "a", Ok(Some((&c, read)))).unwrap();
    let unsealed = Volume {
        bootfs: None,
        ..read
    };
    write_volume(&mut out, "x86_64", "d", Ok(Some((&c, unsealed)))).unwrap();
    write_volume(&mut out, "aarch64", "b.2", Ok(None)).unwrap();
    write_volume(&mut out, "x86_64", "c", Err("volume_no_esp")).unwrap();
    assert_eq!(
        out,
        "FOS_PCI:volume arch=x86_64 attempt=a at=0000:00:02.0 esp=2048+6144 \
         fnv1a64=0123456789abcdef beyond=out_of_range write=denied bootfs=79 ok\n\
         FOS_PCI:volume arch=x86_64 attempt=d at=0000:00:02.0 esp=2048+6144 \
         fnv1a64=0123456789abcdef beyond=out_of_range write=denied bootfs=unsealed ok\n\
         FOS_PCI:volume arch=aarch64 attempt=b.2 at=none ok\n\
         FOS_PCI:volume arch=x86_64 attempt=c reason=volume_no_esp fail\n"
    );
    for bad in ["", "a b"] {
        let mut out = String::new();
        assert!(write_volume(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    let mut out = String::new();
    write_volume(
        &mut out,
        "aarch64",
        &"y".repeat(64),
        Ok(Some((
            &c,
            Volume {
                first: u64::MAX,
                blocks: u64::MAX,
                digest: u64::MAX,
                bootfs: Some(u64::MAX),
            },
        ))),
    )
    .unwrap();
    assert!(out.len() <= 384, "{}", out.len());
}

#[test]
fn frm10_write_line_names_the_data_partition_and_its_held_flush() {
    let c = lent_claim(at(0, 2, 0));
    let mut out = String::new();
    let w = Written {
        first: 8192,
        blocks: 1024,
        digest: 0x0123_4567_89AB_CDEF,
    };
    write_data(&mut out, "x86_64", "a", Ok(Some((&c, Some(w))))).unwrap();
    write_data(&mut out, "x86_64", "d", Ok(Some((&c, None)))).unwrap();
    write_data(&mut out, "aarch64", "b.2", Ok(None)).unwrap();
    write_data(&mut out, "x86_64", "c", Err("data_flush")).unwrap();
    assert_eq!(
        out,
        "FOS_PCI:write arch=x86_64 attempt=a at=0000:00:02.0 data=8192+1024 \
         fnv1a64=0123456789abcdef flush=held_until_persisted readback=match beyond=out_of_range ok\n\
         FOS_PCI:write arch=x86_64 attempt=d at=0000:00:02.0 data=none ok\n\
         FOS_PCI:write arch=aarch64 attempt=b.2 at=none ok\n\
         FOS_PCI:write arch=x86_64 attempt=c reason=data_flush fail\n"
    );
    for bad in ["", "a b"] {
        let mut out = String::new();
        assert!(write_data(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    let mut out = String::new();
    let widest = Written {
        first: u64::MAX,
        blocks: u64::MAX,
        digest: u64::MAX,
    };
    write_data(
        &mut out,
        "aarch64",
        &"y".repeat(64),
        Ok(Some((&c, Some(widest)))),
    )
    .unwrap();
    assert!(out.len() <= 384, "{}", out.len());
}

/// Capabilities as QEMU builds them for a virtio function: MSI-X at 0x98 with
/// `vectors` entries, its table at BAR1 + 0 and pending bits at BAR1 + 0x800,
/// then the PCI_CFG, notify, device, ISR and common vendor capabilities down
/// to 0x40.
fn qemu_caps(config: &mut [u8; 256], vectors: u16) {
    config[0x06] |= 0x10;
    config[0x34] = 0x98;
    let [c0, c1] = (vectors - 1).to_le_bytes();
    config[0x98..0xA4].copy_from_slice(&[0x11, 0x84, c0, c1, 1, 0, 0, 0, 1, 8, 0, 0]);
    for (at, next, len, kind) in [
        (0x84usize, 0x70u8, 0x14u8, 5u8),
        (0x70, 0x60, 0x14, 2),
        (0x60, 0x50, 0x10, 4),
        (0x50, 0x40, 0x10, 3),
        (0x40, 0, 0x10, 1),
    ] {
        config[at..at + 4].copy_from_slice(&[0x09, next, len, kind]);
    }
}

/// `f` with the status register's capability bit and every byte from 0x34
/// on taken from `config`.
fn with_config(mut f: Func, config: &[u8; 256]) -> Func {
    for (reg, chunk) in f.regs.iter_mut().zip(config.chunks(4)).skip(13) {
        *reg = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    f.regs[1] |= u32::from(config[6] & 0x10) << 16;
    f
}

/// virt's disk: I/O BAR0, BAR1 below 4 GiB, BAR4 64-bit at 512 GiB.
fn msix_bars() -> [Option<Bar>; 6] {
    let bar = |base, len, memory| {
        Some(Bar {
            base,
            len,
            memory,
            prefetchable: false,
        })
    };
    [
        bar(0, 0x40, false),
        bar(0x1000_0000, 0x1000, true),
        None,
        None,
        bar(0x80_0000_0000, 0x4000, true),
        None,
    ]
}

/// A change to configuration bytes and the claim refusal it must cause.
type Damage = (fn(&mut [u8; 256]), &'static str);

fn msix_table(config: &mut [u8; 256], word: u32) {
    config[0x9C..0xA0].copy_from_slice(&word.to_le_bytes());
}

fn msix_pba(config: &mut [u8; 256], word: u32) {
    config[0xA0..0xA4].copy_from_slice(&word.to_le_bytes());
}

fn range(bar: u8, offset: u32, len: u32) -> MsixRange {
    MsixRange { bar, offset, len }
}

#[test]
fn frm10_caps_walk_the_list_in_order_and_refuse_hostile_pointers() {
    let mut config = [0u8; 256];
    qemu_caps(&mut config, 3);
    let caps = capabilities(&config).unwrap();
    assert_eq!(
        caps.iter().collect::<Vec<_>>(),
        [
            (0x98, 0x11),
            (0x84, 0x09),
            (0x70, 0x09),
            (0x60, 0x09),
            (0x50, 0x09),
            (0x40, 0x09)
        ]
    );
    assert_eq!(caps.len(), 6);
    // Without the status bit there is no list, whatever the pointer says.
    let mut off = config;
    off[0x06] &= !0x10;
    assert_eq!(capabilities(&off), Ok(Capabilities::NONE));
    assert!(Capabilities::NONE.is_empty());
    // A first pointer of 0 is an empty list.
    let mut empty = config;
    empty[0x34] = 0;
    assert_eq!(capabilities(&empty), Ok(Capabilities::NONE));
    // The low two bits of every pointer are masked.
    let mut low = config;
    low[0x34] = 0x9B;
    low[0x99] = 0x87;
    assert_eq!(capabilities(&low), Ok(caps));
    // A CardBus bridge's list starts at 0x14, multi-function or not; a
    // bridge's at 0x34 still.
    let mut cardbus = config;
    cardbus[0x0E] = 0x82;
    cardbus[0x14] = 0x84;
    let offsets = |c: &Capabilities| c.iter().map(|(at, _)| at).collect::<Vec<_>>();
    assert_eq!(
        offsets(&capabilities(&cardbus).unwrap()),
        [0x84, 0x70, 0x60, 0x50, 0x40]
    );
    let mut bridge = config;
    bridge[0x0E] = 0x01;
    bridge[0x14] = 0x84;
    assert_eq!(capabilities(&bridge), Ok(caps));
    // A pointer into the header is refused, first or later.
    for (at, value) in [
        (0x34usize, 0x3Cu8),
        (0x34, 0x04),
        (0x41, 0x20),
        (0x41, 0x3F),
    ] {
        let mut bad = config;
        bad[at] = value;
        assert_eq!(
            capabilities(&bad),
            Err(CapabilityError::Pointer(value & 0xFC)),
            "{at:#x}={value:#x}"
        );
    }
    // A list that returns to an entry it passed is refused, itself included.
    let mut back = config;
    back[0x41] = 0x84;
    assert_eq!(capabilities(&back), Err(CapabilityError::Loop(0x84)));
    let mut own = config;
    own[0x99] = 0x98;
    assert_eq!(capabilities(&own), Err(CapabilityError::Loop(0x98)));
    // Every dword from 0x40 to 0xFC, chained, is the most a list holds.
    let mut full = [0u8; 256];
    full[0x06] = 0x10;
    full[0x34] = 0x40;
    for at in (0x40..0x100).step_by(4) {
        full[at] = 0x09;
        full[at + 1] = if at == 0xFC { 0 } else { (at + 4) as u8 };
    }
    let all = capabilities(&full).unwrap();
    assert_eq!(all.len(), MAX_CAPABILITIES);
    assert_eq!(all.iter().last(), Some((0xFC, 0x09)));
    full[0xFD] = 0x40;
    assert_eq!(capabilities(&full), Err(CapabilityError::Loop(0x40)));
}

#[test]
fn frm10_msix_places_the_table_and_pending_bits_inside_their_bars() {
    let bars = msix_bars();
    let mut config = [0u8; 256];
    qemu_caps(&mut config, 3);
    let place = |config: &[u8; 256]| msix_placement(config, &capabilities(config).unwrap(), &bars);
    assert_eq!(
        place(&config),
        Ok(Some(Msix {
            at: 0x98,
            control: 2,
            vectors: 3,
            table: range(1, 0, 48),
            pba: range(1, 0x800, 8),
        }))
    );
    // Enable and function mask are kept as read; the table size is 11 bits.
    let mut masked = config;
    masked[0x9B] = 0xC0;
    let m = place(&masked).unwrap().unwrap();
    assert_eq!((m.control, m.vectors), (0xC002, 3));
    // 2048 vectors: a 32 KiB table and 256 bytes of pending bits.
    let mut wide = bars;
    wide[4] = Some(Bar {
        base: 0x80_0000_0000,
        len: 0x1_0000,
        memory: true,
        prefetchable: true,
    });
    let mut most = config;
    most[0x9A..0x9C].copy_from_slice(&0x07FFu16.to_le_bytes());
    msix_table(&mut most, 4);
    msix_pba(&mut most, 0x8004);
    let caps = capabilities(&most).unwrap();
    assert_eq!(
        msix_placement(&most, &caps, &wide),
        Ok(Some(Msix {
            at: 0x98,
            control: 0x7FF,
            vectors: 2048,
            table: range(4, 0, 0x8000),
            pba: range(4, 0x8000, 256),
        }))
    );
    assert_eq!(
        msix_placement(&most, &caps, &bars),
        Err(CapabilityError::MsixOutside)
    );
    // Each may end at its BAR's last byte, not past it, nor wrap.
    let mut end = config;
    msix_table(&mut end, 0xFD0 | 1);
    assert_eq!(place(&end).unwrap().unwrap().table, range(1, 0xFD0, 48));
    msix_table(&mut end, 0xFD8 | 1);
    assert_eq!(place(&end), Err(CapabilityError::MsixOutside));
    let mut pend = config;
    msix_pba(&mut pend, 0xFF8 | 1);
    assert_eq!(place(&pend).unwrap().unwrap().pba, range(1, 0xFF8, 8));
    for word in [0x1000 | 1, 0xFFFF_FFF8 | 1] {
        msix_pba(&mut pend, word);
        assert_eq!(place(&pend), Err(CapabilityError::MsixOutside));
    }
    // A reserved BAR number, the I/O BAR, an empty BAR and the upper half of
    // a 64-bit BAR are refused, for the table and for the pending bits.
    for bir in [7u8, 6, 0, 2, 5] {
        let mut bad = config;
        msix_table(&mut bad, u32::from(bir));
        assert_eq!(place(&bad), Err(CapabilityError::MsixBar(bir)), "{bir}");
        let mut bad = config;
        msix_pba(&mut bad, 0x800 | u32::from(bir));
        assert_eq!(place(&bad), Err(CapabilityError::MsixBar(bir)), "{bir}");
    }
    // Side by side, either way round, but not over each other, nor at one
    // offset in one BAR.
    let mut beside = config;
    msix_pba(&mut beside, 0x30 | 1);
    assert_eq!(place(&beside).unwrap().unwrap().pba, range(1, 0x30, 8));
    msix_pba(&mut beside, 0x28 | 1);
    assert_eq!(place(&beside), Err(CapabilityError::MsixOverlap));
    msix_pba(&mut beside, 1);
    assert_eq!(place(&beside), Err(CapabilityError::MsixOverlap));
    let mut after = config;
    msix_table(&mut after, 0x808 | 1);
    assert_eq!(place(&after).unwrap().unwrap().table, range(1, 0x808, 48));
    msix_table(&mut after, 0x7F8 | 1);
    assert_eq!(place(&after), Err(CapabilityError::MsixOverlap));
    // The same offset in two BARs is apart when their bus intervals are disjoint,
    // but refused as MsixOverlap when two distinct BARs alias the same bus address range.
    let mut apart = config;
    msix_pba(&mut apart, 4);
    assert_eq!(place(&apart).unwrap().unwrap().pba, range(4, 0, 8));
    let mut aliased = bars;
    aliased[4] = aliased[1];
    assert_eq!(
        msix_placement(&apart, &capabilities(&apart).unwrap(), &aliased),
        Err(CapabilityError::MsixOverlap)
    );
    // A second MSI-X capability is refused; without one there is none.
    let mut second = config;
    second[0x41] = 0xE0;
    second.copy_within(0x98..0xA4, 0xE0);
    second[0xE1] = 0;
    assert_eq!(place(&second), Err(CapabilityError::SecondMsix(0xE0)));
    let mut none = config;
    none[0x34] = 0x84;
    assert_eq!(place(&none), Ok(None));
    // Its 12 bytes must lie inside the 256: at 0xF4 they do, at 0xF8 not.
    let mut last = none;
    last[0x41] = 0xF4;
    last.copy_within(0x98..0xA4, 0xF4);
    last[0xF5] = 0;
    assert_eq!(place(&last).unwrap().unwrap().at, 0xF4);
    let mut past = none;
    past[0x41] = 0xF8;
    past.copy_within(0x98..0xA0, 0xF8);
    past[0xF9] = 0;
    assert_eq!(place(&past), Err(CapabilityError::Truncated(0xF8)));
}

#[test]
fn frm10_claim_places_msix_and_refuses_a_function_it_cannot_place() {
    let blk = at(0, 1, 0);
    let run = |func: Func| {
        let mut bus = Bus::default();
        bus.funcs.insert(blk, func);
        let before = regs(&bus);
        let cell = RefCell::new(bus);
        let (read, write) = physical(&cell);
        let result = claim(&[Some(window())], &VIRTIO_BLK, read, write, |b| {
            Some(b.base)
        });
        let bus = cell.into_inner();
        assert_eq!(bus.violations, Vec::<String>::new());
        (result, before, regs(&bus))
    };
    let mut config = [0u8; 256];
    qemu_caps(&mut config, 3);
    // QEMU's layout: the claim keeps the list and where MSI-X lies.
    let (result, _, _) = run(with_config(virt_blk(), &config));
    let c = result.unwrap().unwrap();
    assert_eq!(c.capabilities, capabilities(&config).unwrap());
    assert_eq!(
        c.msix,
        Some(Msix {
            at: 0x98,
            control: 2,
            vectors: 3,
            table: range(1, 0, 48),
            pba: range(1, 0x800, 8),
        })
    );
    assert_eq!(c.command & COMMAND_MEMORY, COMMAND_MEMORY);
    // A list it cannot walk, or MSI-X it cannot place, refuses the claim
    // with memory decoding back off and every register as it was.
    let damages: [Damage; 7] = [
        (|c| c[0x41] = 0x84, "caps_loop"),
        (|c| c[0x34] = 0x3C, "caps_pointer"),
        (|c| msix_table(c, 0xFD8 | 1), "msix_outside"),
        (|c| msix_pba(c, 0x800 | 2), "msix_bar"),
        (|c| msix_pba(c, 0x28 | 1), "msix_overlap"),
        (
            |c| {
                c[0x41] = 0xE0;
                c.copy_within(0x98..0xA4, 0xE0);
                c[0xE1] = 0;
            },
            "msix_second",
        ),
        (
            |c| {
                c[0x34] = 0x84;
                c[0x41] = 0xF8;
                c.copy_within(0x98..0xA0, 0xF8);
                c[0xF9] = 0;
            },
            "msix_truncated",
        ),
    ];
    for (damage, reason) in damages {
        let mut bad = config;
        damage(&mut bad);
        let (result, before, after) = run(with_config(virt_blk(), &bad));
        assert_eq!(result.map_err(ClaimError::reason), Err(reason));
        assert_eq!(after, before, "{reason}");
    }
    // Decoding that will not go back off is reported as such: it holds from
    // the fourth command write, after sizing and decoding on.
    let mut stuck = with_config(virt_blk(), &{
        let mut bad = config;
        bad[0x41] = 0x84;
        bad
    });
    stuck.stuck = (0x2, 0x2);
    stuck.stuck_from = 3;
    let (result, _, _) = run(stuck);
    assert_eq!(result.map_err(ClaimError::reason), Err("decode_stuck"));
}

#[test]
fn frm10_caps_line_names_the_capability_ids_and_msix_placement() {
    let mut c = lent_claim(at(0, 4, 0));
    qemu_caps(&mut c.config, 5);
    c.capabilities = capabilities(&c.config).unwrap();
    c.msix = msix_placement(&c.config, &c.capabilities, &c.bars).unwrap();
    let mut plain = c;
    plain.function.at = at(0, 6, 0);
    plain.config[0x34] = 0x84;
    plain.capabilities = capabilities(&plain.config).unwrap();
    plain.msix = None;
    let bare = lent_claim(at(0, 5, 0));
    let mut split = c;
    split.function.at = at(0, 7, 0);
    msix_pba(&mut split.config, 4);
    split.msix = msix_placement(&split.config, &split.capabilities, &split.bars).unwrap();
    let mut line = String::new();
    write_caps(&mut line, "x86_64", "a-1", Ok(Some(&c))).unwrap();
    write_caps(&mut line, "x86_64", "a-2", Ok(Some(&split))).unwrap();
    write_caps(&mut line, "aarch64", "b.2", Ok(Some(&bare))).unwrap();
    write_caps(&mut line, "aarch64", "b.3", Ok(Some(&plain))).unwrap();
    write_caps(&mut line, "x86_64", "c", Ok(None)).unwrap();
    write_caps(&mut line, "x86_64", "d", Err("msix_outside")).unwrap();
    assert_eq!(
        line,
        "FOS_PCI:caps arch=x86_64 attempt=a-1 at=0000:00:04.0 caps=11,09,09,09,09,09 \
         msix=5 table=bar1+0x0 pba=bar1+0x800 ok\n\
         FOS_PCI:caps arch=x86_64 attempt=a-2 at=0000:00:07.0 caps=11,09,09,09,09,09 \
         msix=5 table=bar1+0x0 pba=bar4+0x0 ok\n\
         FOS_PCI:caps arch=aarch64 attempt=b.2 at=0000:00:05.0 caps=none msix=none ok\n\
         FOS_PCI:caps arch=aarch64 attempt=b.3 at=0000:00:06.0 caps=09,09,09,09,09 msix=none ok\n\
         FOS_PCI:caps arch=x86_64 attempt=c at=none ok\n\
         FOS_PCI:caps arch=x86_64 attempt=d reason=msix_outside fail\n"
    );
    let long = "x".repeat(65);
    for bad in ["", "a b", long.as_str()] {
        let mut out = String::new();
        assert!(write_caps(&mut out, "x86_64", bad, Ok(None)).is_err());
        assert!(out.is_empty());
    }
    // The widest line, 48 capabilities and 2048 vectors at the largest
    // offsets, fits the 384-byte marker buffer.
    let mut widest = lent_claim(at(255, 31, 7));
    widest.ecam.segment = 0xFFFF;
    let mut full = [0u8; 256];
    full[0x06] = 0x10;
    full[0x34] = 0x40;
    for at in (0x40..0x100).step_by(4) {
        full[at] = 0xFF;
        full[at + 1] = if at == 0xFC { 0 } else { (at + 4) as u8 };
    }
    widest.capabilities = capabilities(&full).unwrap();
    widest.msix = Some(Msix {
        at: 0xFC,
        control: 0xFFFF,
        vectors: 2048,
        table: range(5, 0xFFFF_FFF8, 0x8000),
        pba: range(5, 0xFFFF_FFF8, 256),
    });
    let mut out = String::new();
    write_caps(&mut out, "aarch64", &"y".repeat(64), Ok(Some(&widest))).unwrap();
    assert!(out.len() <= 384, "{}", out.len());
    // Each refusal names itself on the claim line.
    for (error, reason) in [
        (CapabilityError::Pointer(0x3C), "caps_pointer"),
        (CapabilityError::Loop(0x40), "caps_loop"),
        (CapabilityError::Truncated(0xF8), "msix_truncated"),
        (CapabilityError::SecondMsix(0xE0), "msix_second"),
        (CapabilityError::MsixBar(6), "msix_bar"),
        (CapabilityError::MsixOutside, "msix_outside"),
        (CapabilityError::MsixOverlap, "msix_overlap"),
    ] {
        assert_eq!(error.reason(), reason);
        assert_eq!(ClaimError::Capabilities(error).reason(), reason);
    }
}

/// Fault-injection modes for the pure-safe `FakeNvme` controller simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NvmeFault {
    None,
    StuckInitialReset,
    FatalOnEnable,
    EnableTimeout,
    BadCqeCid,
    BadCqeSqid,
    BadCqeSqhd,
    NonZeroCqeStatus,
    DropCompletion,
    ZeroNamespaces,
    ZeroNsze,
    UnsupportedLbads,
    NonZeroMetadata,
    StuckTeardownReset,
}

/// Pure-safe simulated PCIe NVMe controller implementing `fos_frame_pci::Port`
/// over real DMA pages + ECAM config space + BAR0 registers. Strictly asserts
/// read-only opcodes and upstream bridge bus-mastering before servicing DMA.
struct FakeNvme<'a> {
    ecam: Ecam,
    nvme_fn: Function,
    bridges: Vec<Function>,
    bar0: u64,
    bus: &'a RefCell<Bus>,
    pages: BTreeMap<u64, [u8; 4096]>,
    cap: u64,
    vs: u32,
    intms: u32,
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    iosq: u64,
    iocq: u64,
    asq_head: u16,
    acq_tail: u16,
    acq_phase: u16,
    iosq_head: u16,
    iocq_tail: u16,
    iocq_phase: u16,
    model: [u8; 40],
    sectors: u64,
    lbads: u8,
    disk: BTreeMap<u64, Vec<u8>>,
    fault: NvmeFault,
    saw_num_queues: bool,
    saw_shutdown: std::rc::Rc<std::cell::Cell<bool>>,
    final_cc: std::rc::Rc<std::cell::Cell<u32>>,
    commands_handled: usize,
    drop_io_lba: Option<u64>,
    dropped_once: std::rc::Rc<std::cell::Cell<bool>>,
    saw_io_after_drop: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<'a> FakeNvme<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ecam: Ecam,
        nvme_fn: Function,
        bridges: Vec<Function>,
        bar0: u64,
        bus: &'a RefCell<Bus>,
        page_addrs: [u64; fos_frame_pci::nvme::NVME_PAGES],
        lbads: u8,
        sector0: Vec<u8>,
    ) -> Self {
        let mut pages = BTreeMap::new();
        for pa in page_addrs {
            pages.insert(pa, [0xCC; 4096]);
        }
        let mut model = [b' '; 40];
        let name = b"QEMU NVMe Ctrl";
        model[..name.len()].copy_from_slice(name);
        // CAP: MQES=63 (64 entries), CQR=1, TO=20, DSTRD=0, CSS=1 (NVM), MPSMIN=0, MPSMAX=0.
        let cap = 63u64 | (1u64 << 16) | (20u64 << 24) | (1u64 << 37);
        let mut disk = BTreeMap::new();
        disk.insert(0, sector0);
        Self {
            ecam,
            nvme_fn,
            bridges,
            bar0,
            bus,
            pages,
            cap,
            vs: 0x0001_0400, // NVMe 1.4.0
            intms: 0,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: 0,
            acq: 0,
            iosq: 0,
            iocq: 0,
            asq_head: 0,
            acq_tail: 0,
            acq_phase: 1,
            iosq_head: 0,
            iocq_tail: 0,
            iocq_phase: 1,
            model,
            sectors: 10240,
            lbads,
            disk,
            fault: NvmeFault::None,
            saw_num_queues: false,
            saw_shutdown: std::rc::Rc::new(std::cell::Cell::new(false)),
            final_cc: std::rc::Rc::new(std::cell::Cell::new(0)),
            commands_handled: 0,
            drop_io_lba: None,
            dropped_once: std::rc::Rc::new(std::cell::Cell::new(false)),
            saw_io_after_drop: std::rc::Rc::new(std::cell::Cell::new(false)),
        }
    }

    fn dma_allowed(&self) -> bool {
        let bus = self.bus.borrow();
        let ep_ok = bus
            .funcs
            .get(&self.nvme_fn)
            .is_some_and(|f| (f.regs[1] & u32::from(COMMAND_BUS_MASTER)) != 0);
        let bridges_ok = self.bridges.iter().all(|b| {
            bus.funcs
                .get(b)
                .is_some_and(|f| (f.regs[1] & u32::from(COMMAND_BUS_MASTER)) != 0)
        });
        ep_ok && bridges_ok
    }

    fn read_dma(&self, pa: u64, len: usize) -> Option<Vec<u8>> {
        let base = pa & !0xFFF;
        let off = (pa & 0xFFF) as usize;
        let page = self.pages.get(&base)?;
        Some(page.get(off..off + len)?.to_vec())
    }

    fn write_dma(&mut self, pa: u64, bytes: &[u8]) {
        let base = pa & !0xFFF;
        let off = (pa & 0xFFF) as usize;
        if let Some(page) = self.pages.get_mut(&base)
            && let Some(dst) = page.get_mut(off..off + bytes.len())
        {
            dst.copy_from_slice(bytes);
        }
    }

    fn post_cqe(&mut self, admin: bool, cid: u16, status_code: u16) {
        if self.fault == NvmeFault::DropCompletion {
            return;
        }
        let depth = if admin {
            ((self.aqa >> 16) & 0xFFF) as u16 + 1
        } else {
            ((self.aqa & 0xFFF) as u16) + 1
        };
        let (cq_pa, tail, phase, sq_head, sq_id) = if admin {
            (
                self.acq,
                &mut self.acq_tail,
                &mut self.acq_phase,
                self.asq_head,
                0u16,
            )
        } else {
            (
                self.iocq,
                &mut self.iocq_tail,
                &mut self.iocq_phase,
                self.iosq_head,
                1u16,
            )
        };
        let out_sqid = if self.fault == NvmeFault::BadCqeSqid {
            sq_id ^ 1
        } else {
            sq_id
        };
        let out_sqhd = if self.fault == NvmeFault::BadCqeSqhd {
            depth
        } else {
            sq_head
        };
        let out_cid = if self.fault == NvmeFault::BadCqeCid {
            cid ^ 1
        } else {
            cid
        };
        let out_sc = if self.fault == NvmeFault::NonZeroCqeStatus {
            2
        } else {
            status_code
        };
        let status_phase = (out_sc << 1) | (*phase & 1);
        let mut cqe = [0u8; 16];
        cqe[8..10].copy_from_slice(&out_sqhd.to_le_bytes());
        cqe[10..12].copy_from_slice(&out_sqid.to_le_bytes());
        cqe[12..14].copy_from_slice(&out_cid.to_le_bytes());
        cqe[14..16].copy_from_slice(&status_phase.to_le_bytes());
        let addr = cq_pa + u64::from(*tail) * 16;
        *tail += 1;
        if *tail >= depth {
            *tail = 0;
            *phase ^= 1;
        }
        self.write_dma(addr, &cqe);
    }

    fn process_admin(&mut self, new_tail: u16) {
        if !self.dma_allowed() {
            // Mirror real PCIe Root Port dropping upstream DMA TLPs when BME=0.
            return;
        }
        let depth = (self.aqa & 0xFFF) as u16 + 1;
        while self.asq_head != new_tail {
            let sqe_pa = self.asq + u64::from(self.asq_head) * 64;
            let sqe = self.read_dma(sqe_pa, 64).expect("admin sqe in lent page");
            self.asq_head = (self.asq_head + 1) % depth;
            self.commands_handled += 1;
            let cdw0 = u32::from_le_bytes(sqe[0..4].try_into().unwrap());
            let opcode = (cdw0 & 0xFF) as u8;
            let cid = (cdw0 >> 16) as u16;
            let nsid = u32::from_le_bytes(sqe[4..8].try_into().unwrap());
            let prp1 = u64::from_le_bytes(sqe[24..32].try_into().unwrap());
            let cdw10 = u32::from_le_bytes(sqe[40..44].try_into().unwrap());
            let cdw11 = u32::from_le_bytes(sqe[44..48].try_into().unwrap());
            match opcode {
                0x06 => {
                    // Identify
                    let cns = cdw10 & 0xFF;
                    let mut buf = [0u8; 4096];
                    if cns == 1 {
                        buf[24..64].copy_from_slice(&self.model);
                        let nn = if self.fault == NvmeFault::ZeroNamespaces {
                            0u32
                        } else {
                            1u32
                        };
                        buf[516..520].copy_from_slice(&nn.to_le_bytes());
                        self.write_dma(prp1, &buf);
                        self.post_cqe(true, cid, 0);
                    } else if cns == 0 && nsid == 1 {
                        let nsze = if self.fault == NvmeFault::ZeroNsze {
                            0u64
                        } else {
                            self.sectors
                        };
                        buf[0..8].copy_from_slice(&nsze.to_le_bytes());
                        buf[25] = 0; // NLBAF = 0 (1 format)
                        buf[26] = 0; // FLBAS = 0
                        let ms: u16 = if self.fault == NvmeFault::NonZeroMetadata {
                            8
                        } else {
                            0
                        };
                        let lbads = if self.fault == NvmeFault::UnsupportedLbads {
                            13
                        } else {
                            self.lbads
                        };
                        buf[128..130].copy_from_slice(&ms.to_le_bytes());
                        buf[130] = lbads;
                        self.write_dma(prp1, &buf);
                        self.post_cqe(true, cid, 0);
                    } else {
                        self.post_cqe(true, cid, 2);
                    }
                }
                0x09 => {
                    // Set Features: ONLY volatile Number of Queues (FID=0x07, SV=0, 1 SQ + 1 CQ).
                    assert_eq!(cdw10, 0x07, "only volatile FID=0x07 allowed");
                    assert_eq!(cdw11, 0, "request 1 SQ + 1 CQ");
                    self.saw_num_queues = true;
                    self.post_cqe(true, cid, 0);
                }
                0x05 => {
                    // Strict NVMe 1.x (Samsung PM951) contract: Set Features (0x07) precedes IOCQ.
                    assert!(
                        self.saw_num_queues,
                        "Set Features (Number of Queues) must precede Create I/O CQ"
                    );
                    // Create I/O CQ 1
                    assert_eq!(cdw10 & 0xFFFF, 1);
                    assert_eq!(cdw11 & 1, 1);
                    self.iocq = prp1;
                    self.iocq_tail = 0;
                    self.iocq_phase = 1;
                    self.post_cqe(true, cid, 0);
                }
                0x01 => {
                    // Create I/O SQ 1
                    assert_eq!(cdw10 & 0xFFFF, 1);
                    assert_eq!(cdw11, (1 << 16) | 1);
                    self.iosq = prp1;
                    self.iosq_head = 0;
                    self.post_cqe(true, cid, 0);
                }
                other => panic!("forbidden admin opcode {other:#x}"),
            }
        }
    }

    fn process_io(&mut self, new_tail: u16) {
        if !self.dma_allowed() {
            return;
        }
        let depth = (self.aqa & 0xFFF) as u16 + 1;
        while self.iosq_head != new_tail {
            let sqe_pa = self.iosq + u64::from(self.iosq_head) * 64;
            let sqe = self.read_dma(sqe_pa, 64).expect("io sqe in lent page");
            self.iosq_head = (self.iosq_head + 1) % depth;
            self.commands_handled += 1;
            let cdw0 = u32::from_le_bytes(sqe[0..4].try_into().unwrap());
            let opcode = (cdw0 & 0xFF) as u8;
            let cid = (cdw0 >> 16) as u16;
            let nsid = u32::from_le_bytes(sqe[4..8].try_into().unwrap());
            let prp1 = u64::from_le_bytes(sqe[24..32].try_into().unwrap());
            let slba_lo = u32::from_le_bytes(sqe[40..44].try_into().unwrap());
            let slba_hi = u32::from_le_bytes(sqe[44..48].try_into().unwrap());
            let cdw12 = u32::from_le_bytes(sqe[48..52].try_into().unwrap());
            if opcode != 0x02 {
                // Strictly read-only invariant: NEVER accept write/flush/trim!
                panic!("forbidden non-read io opcode {opcode:#x}");
            }
            assert_eq!(nsid, 1);
            let slba = u64::from(slba_lo) | (u64::from(slba_hi) << 32);
            assert_eq!(cdw12 & 0xFFFF, 0);
            if self.dropped_once.get() {
                self.saw_io_after_drop.set(true);
            }
            if self.drop_io_lba == Some(slba) {
                self.dropped_once.set(true);
                continue;
            }
            if slba >= self.sectors {
                self.post_cqe(false, cid, 0x80);
                continue;
            }
            let lba_len = 1usize << self.lbads;
            let data = self
                .disk
                .get(&slba)
                .cloned()
                .unwrap_or_else(|| vec![0u8; lba_len]);
            self.write_dma(prp1, &data);
            self.post_cqe(false, cid, 0);
        }
    }
}

impl Port for FakeNvme<'_> {
    fn register(&mut self, va: u64, len: u8, store: Option<u32>) -> u32 {
        // ECAM configuration window access (4-byte aligned).
        if va >= self.ecam.base && va < self.ecam.base + self.ecam.span() {
            let delta = va - self.ecam.base;
            let f = Function {
                bus: self.ecam.start_bus + (delta >> 20) as u8,
                device: ((delta >> 15) & 0x1F) as u8,
                function: ((delta >> 12) & 0x7) as u8,
            };
            let off = (delta & 0xFFC) as u16;
            assert_eq!(len, 4);
            let mut bus = self.bus.borrow_mut();
            return match store {
                Some(v) => {
                    bus.write32(f, off, v);
                    0
                }
                None => bus.read32(f, off),
            };
        }
        assert_eq!(len, 4);
        let off = va
            .checked_sub(self.bar0)
            .expect("register inside NVMe BAR0");
        let stride = 4u64 << ((self.cap >> 32) & 0xF);
        match (off, store) {
            (0x00, None) => self.cap as u32,
            (0x04, None) => (self.cap >> 32) as u32,
            (0x08, None) => self.vs,
            (0x0C, Some(v)) => {
                self.intms |= v;
                0
            }
            (0x14, None) => self.cc,
            (0x14, Some(v)) => {
                let prev_en = (self.cc & 1) != 0;
                self.cc = v;
                self.final_cc.set(v);
                let shn = (v >> 14) & 0b11;
                if shn == 1 && (v & 1) != 0 {
                    self.saw_shutdown.set(true);
                    self.csts = (self.csts & !(0b11 << 2)) | (0b10 << 2);
                } else if (v & 1) == 0 {
                    // Disable/reset request.
                    if (self.fault == NvmeFault::StuckInitialReset && prev_en)
                        || (self.fault == NvmeFault::StuckTeardownReset
                            && self.commands_handled > 0)
                    {
                        self.csts |= 1;
                    } else {
                        self.csts &= !0xF;
                        self.asq_head = 0;
                        self.acq_tail = 0;
                        self.acq_phase = 1;
                        self.iosq_head = 0;
                        self.iocq_tail = 0;
                        self.iocq_phase = 1;
                    }
                } else if !prev_en {
                    // Enable transition 0 -> 1.
                    match self.fault {
                        NvmeFault::FatalOnEnable => self.csts |= 2,
                        NvmeFault::EnableTimeout => {}
                        _ => self.csts |= 1,
                    }
                }
                0
            }
            (0x1C, None) => self.csts,
            (0x24, Some(v)) => {
                self.aqa = v;
                0
            }
            (0x28, Some(v)) => {
                self.asq = (self.asq & 0xFFFF_FFFF_0000_0000) | u64::from(v);
                0
            }
            (0x2C, Some(v)) => {
                self.asq = (self.asq & 0xFFFF_FFFF) | (u64::from(v) << 32);
                0
            }
            (0x30, Some(v)) => {
                self.acq = (self.acq & 0xFFFF_FFFF_0000_0000) | u64::from(v);
                0
            }
            (0x34, Some(v)) => {
                self.acq = (self.acq & 0xFFFF_FFFF) | (u64::from(v) << 32);
                0
            }
            (0x1000, Some(v)) => {
                self.process_admin(v as u16);
                0
            }
            (o, Some(_)) if o == 0x1000 + stride => 0,
            (o, Some(v)) if o == 0x1000 + 2 * stride => {
                self.process_io(v as u16);
                0
            }
            (o, Some(_)) if o == 0x1000 + 3 * stride => 0,
            other => panic!("unexpected FakeNvme MMIO access {other:?}"),
        }
    }

    fn page(&mut self, va: u64, access: PageAccess<'_>) {
        let base = va & !0xFFF;
        let off = (va & 0xFFF) as usize;
        let page = self.pages.get_mut(&base).expect("DMA page inside loan");
        match access {
            PageAccess::Read(out) => out.copy_from_slice(&page[off..off + out.len()]),
            PageAccess::Write(bytes) => page[off..off + bytes.len()].copy_from_slice(bytes),
            PageAccess::Release(val) => page[off..off + 2].copy_from_slice(&val.to_le_bytes()),
            PageAccess::Acquire(out) => {
                *out = u16::from_le_bytes([page[off], page[off + 1]]);
            }
        }
    }
}

fn verify_nvme_simulator_and_fault_controls() {
    use fos_frame_pci::nvme::{
        GPT_TYPE_ESP, GPT_TYPE_FOS_DATA, GPT_TYPE_LINUX_ROOT_X64, MAX_OS_ID_LEN, NVME_PAGES,
        NvmeFsSummary, NvmeGptSummary, NvmeProbe, crc32_ieee, digest_matches_fnv1a64,
        probe_readonly, probe_readonly_bounded, write_nvme_fs, write_nvme_gpt, write_nvme_probe,
    };
    use fos_frame_pci::{LentNvme, NVME_CLASS, claim_nvme};

    const ECAM_BASE: u64 = 0xB000_0000;
    const NVME_BAR0: u64 = 0xC0_0000_0000;
    const PAGES: [u64; NVME_PAGES] = [
        0x5000_0000,
        0x5000_1000,
        0x5000_2000,
        0x5000_3000,
        0x5000_4000,
    ];
    let ecam = Ecam {
        base: ECAM_BASE,
        segment: 0,
        start_bus: 0,
        end_bus: 2,
    };
    let windows = [Some(ecam)];

    let build_bus_and_claim = |behind_bridge: bool, with_msix: bool| {
        let mut bus = Bus::default();
        bus.funcs
            .insert(at(0, 0, 0), Func::new(0x8086, 0x29C0, 0x06_00_00, 0));
        let nvme_fn = if behind_bridge {
            bus.funcs.insert(at(0, 0x1C, 0), Func::bridge(0, 1, 1));
            at(1, 0, 0)
        } else {
            at(0, 4, 0)
        };
        let mut nv = Func::new(0x1B36, 0x0010, NVME_CLASS, 0).mem64(0, NVME_BAR0, 0x4000, false);
        if with_msix {
            // Match QEMU NVMe: MSI-X table at BAR0+0x2000 (16 vectors), PBA at BAR0+0x3000.
            let mut cfg = [0u8; 256];
            cfg[0x06] = 0x10;
            cfg[0x34] = 0x60;
            cfg[0x60] = 0x11;
            cfg[0x61] = 0x00;
            cfg[0x62] = 15; // 16 vectors
            cfg[0x64..0x68].copy_from_slice(&0x2000u32.to_le_bytes()); // BAR0 + 0x2000
            cfg[0x68..0x6C].copy_from_slice(&0x3000u32.to_le_bytes()); // BAR0 + 0x3000
            nv = with_config(nv, &cfg);
            nv.msix = Some((0x60, 0xC000_0000));
        }
        bus.funcs.insert(nvme_fn, nv);
        let cell = RefCell::new(bus);
        let rd = |addr: u64| {
            let d = addr - ECAM_BASE;
            let f = Function {
                bus: (d >> 20) as u8,
                device: ((d >> 15) & 0x1F) as u8,
                function: ((d >> 12) & 0x7) as u8,
            };
            cell.borrow_mut().read32(f, (d & 0xFFC) as u16)
        };
        let wr = |addr: u64, val: u32| {
            let d = addr - ECAM_BASE;
            let f = Function {
                bus: (d >> 20) as u8,
                device: ((d >> 15) & 0x1F) as u8,
                function: ((d >> 12) & 0x7) as u8,
            };
            cell.borrow_mut().write32(f, (d & 0xFFC) as u16, val);
        };
        assert!(quiesce(&windows, rd, wr).is_ok());
        let claimed = claim_nvme(&windows, rd, wr, |bar| Some(bar.base))
            .unwrap()
            .expect("NVMe claimed");
        assert!(cell.borrow().violations.is_empty());
        (cell, nvme_fn, claimed)
    };

    // 1. Happy path on Bus 0 with MSI-X at BAR0+0x2000 and 512-byte MBR sector 0.
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        assert_eq!(nc.bridges, [None; 4]);
        // MSI-X table at 0x2000 must stay trapped while doorbells at 0x1000..0x1010 are reachable.
        assert_eq!(nc.claim.register(NVME_BAR0 + 0x2000, 4), None);
        assert!(nc.claim.register(NVME_BAR0 + 0x1000, 4).is_some());

        let mut sec0 = vec![0x33u8; 512];
        sec0[510] = 0x55;
        sec0[511] = 0xAA;
        let expected_digest = fnv1a64(&sec0);
        let sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            sec0.clone(),
        );
        let saw_shutdown = sim.saw_shutdown.clone();
        let final_cc = sim.final_cc.clone();
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        let closed = loan.close().unwrap();
        assert_eq!(probe, closed);
        assert!(saw_shutdown.get(), "normal shutdown must execute");
        assert_eq!(final_cc.get() & 1, 0, "CC.EN must be cleared after probe");
        assert_eq!(probe.ver_major, 1);
        assert_eq!(probe.ver_minor, 4);
        assert_eq!(probe.model_str(), "QEMU_NVMe_Ctrl");
        assert_eq!(probe.namespaces, 1);
        assert_eq!(probe.sectors, 10240);
        assert_eq!(probe.lba_bytes, 512);
        assert!(probe.mbr_sig);
        assert_eq!(probe.sector0_digest, expected_digest);
        assert!(digest_matches_fnv1a64(&sec0, probe.sector0_digest));
        // Bus mastering must be off after close.
        assert_eq!(
            cell.borrow().funcs[&nvme_fn].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0
        );

        // Marker formatting + invalid attempt refusal + 384-byte line budget.
        let mut line = String::new();
        write_nvme_probe(&mut line, "x86_64", "a-1", &nc.claim, Ok(probe)).unwrap();
        write_nvme_probe(&mut line, "x86_64", "a-2", &nc.claim, Err("nvme_cfs")).unwrap();
        assert_eq!(
            line,
            format!(
                "FOS_NVME:probe arch=x86_64 attempt=a-1 at=0000:00:04.0 id=1b36:0010 \
                 ver=1.4 model=QEMU_NVMe_Ctrl ns=1 sectors=10240 lba_bytes=512 mbr=1 \
                 sector0_fnv1a64={expected_digest:016x} ok\n\
                 FOS_NVME:probe arch=x86_64 attempt=a-2 at=0000:00:04.0 id=1b36:0010 \
                 reason=nvme_cfs fail\n"
            )
        );
        assert!(
            write_nvme_probe(&mut String::new(), "x86_64", "bad id", &nc.claim, Ok(probe)).is_err()
        );
        let mut widest = String::new();
        let wide_probe = NvmeProbe {
            ver_major: u16::MAX,
            ver_minor: u8::MAX,
            model: [b'X'; 24],
            model_len: 24,
            namespaces: u32::MAX,
            sectors: u64::MAX,
            lba_bytes: 4096,
            mbr_sig: true,
            sector0_digest: u64::MAX,
            gpt: Ok(None),
            fs: None,
        };
        write_nvme_probe(
            &mut widest,
            "aarch64",
            &"y".repeat(64),
            &nc.claim,
            Ok(wide_probe),
        )
        .unwrap();
        assert!(widest.len() <= 384, "{}", widest.len());
        assert_eq!(probe.gpt, Ok(None));
        let mut widest_gpt = String::new();
        let wide_gpt = NvmeGptSummary {
            parts: u16::MAX,
            esp: Some((u64::MAX, u64::MAX)),
            esp_boot_sig: true,
            esp_digest: Some(u64::MAX),
            data: Some((u64::MAX, u64::MAX)),
            linux: Some((u64::MAX, u64::MAX)),
            ext4_magic: true,
            ext4_block_size: 65536,
        };
        write_nvme_gpt(
            &mut widest_gpt,
            "aarch64",
            &"y".repeat(64),
            &nc.claim,
            Ok(Some(wide_gpt)),
        )
        .unwrap();
        assert!(widest_gpt.len() <= 384, "{}", widest_gpt.len());
        let mut widest_fs = String::new();
        let wide_fs = NvmeFsSummary {
            fat_bits: 32,
            cfg_bytes: Some(u32::MAX),
            cfg_digest: Some(u64::MAX),
            efi_bytes: Some(u32::MAX),
            ext4_ino: Some(u32::MAX),
            osrel_bytes: Some(u32::MAX),
            osrel_digest: Some(u64::MAX),
            os_id: [b'z'; MAX_OS_ID_LEN],
            os_id_len: MAX_OS_ID_LEN as u8,
            error: Some("ext4_symlink_loop"),
        };
        write_nvme_fs(
            &mut widest_fs,
            "aarch64",
            &"y".repeat(64),
            &nc.claim,
            wide_fs,
        )
        .unwrap();
        assert!(widest_fs.len() <= 384, "{}", widest_fs.len());
    }

    // 2. Behind a PCIe Root Port (00:1c.0 -> 01:00.0) with 4096-byte LBA, pre-enabled
    //    controller (UEFI handoff state), AND MQES=1 (queue depth 2 phase wraparound!).
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(true, true);
        let root_port = at(0, 0x1C, 0);
        assert_eq!(nc.bridges, [Some(root_port), None, None, None]);
        // Root port BME must be 0 after quiesce.
        assert_eq!(
            cell.borrow().funcs[&root_port].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0
        );
        let sec0_4k: Vec<u8> = (0..4096).map(|i| (i * 7 + 3) as u8).collect();
        let expected_4k = fnv1a64(&sec0_4k);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            PAGES,
            12,
            sec0_4k,
        );
        // Simulate MQES=1 (depth 2 -> forces phase bit wraparound across 4 admin commands)
        // and UEFI leaving CC.EN=1, CSTS.RDY=1 on entry.
        sim.cap = (sim.cap & !0xFFFF) | 1;
        sim.cc = 1;
        sim.csts = 1;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(probe.lba_bytes, 4096);
        assert!(!probe.mbr_sig);
        assert_eq!(probe.sector0_digest, expected_4k);
        assert_eq!(loan.close(), Ok(probe));
        // Both endpoint AND upstream Root Port MUST have BUS_MASTER=0 after close!
        assert_eq!(
            cell.borrow().funcs[&nvme_fn].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0
        );
        assert_eq!(
            cell.borrow().funcs[&root_port].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0
        );
        // Negative control: if bridge list were withheld while controller sits behind root port,
        // DMA is blocked by bridge BME=0 and probe must fail closed with nvme_cmd_timeout.
        let sim_blocked = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            vec![0; 512],
        );
        let mut loan_blocked =
            LentNvme::with_bridges(nc.claim, [None; 4], PAGES, sim_blocked).unwrap();
        assert_eq!(
            probe_readonly_bounded(&mut loan_blocked, 16),
            Err("nvme_cmd_timeout")
        );
        assert_eq!(loan_blocked.close(), Err("nvme_cmd_timeout"));
    }

    // 3. Structural & CAP rejection controls.
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, false);
        let mut wrong_class = nc.claim;
        wrong_class.function.class = 0x01_08_01;
        let sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            vec![0; 512],
        );
        let mut loan = LentNvme::with_bridges(wrong_class, [None; 4], PAGES, sim).unwrap();
        assert_eq!(probe_readonly_bounded(&mut loan, 16), Err("nvme_class"));
        assert_eq!(loan.close(), Err("nvme_class"));

        let mut small_bar = nc.claim;
        small_bar.bars[0].as_mut().unwrap().len = 0x1000;
        let sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            vec![0; 512],
        );
        let mut loan = LentNvme::with_bridges(small_bar, [None; 4], PAGES, sim).unwrap();
        assert_eq!(probe_readonly_bounded(&mut loan, 16), Err("nvme_bar0"));
        assert_eq!(loan.close(), Err("nvme_bar0"));

        for (bad_cap, expected_err) in [
            (0u64, "nvme_cap_absent"),
            (1u64 << 37, "nvme_mqes"),
            (63u64 | (1u64 << 37) | (1u64 << 48), "nvme_mpsmin"),
            (63u64, "nvme_css"),
            (63u64 | (1u64 << 37) | (7u64 << 32), "nvme_dstrd"),
        ] {
            let mut sim = FakeNvme::new(
                ecam,
                nvme_fn,
                vec![],
                NVME_BAR0,
                &cell,
                PAGES,
                9,
                vec![0; 512],
            );
            sim.cap = bad_cap;
            let mut loan = LentNvme::with_bridges(nc.claim, [None; 4], PAGES, sim).unwrap();
            assert_eq!(probe_readonly_bounded(&mut loan, 16), Err(expected_err));
            assert_eq!(loan.close(), Err(expected_err));
        }
    }

    // 4. Runtime fault-injection matrix (every fault must fail closed & leave BME=0).
    for (fault, pre_enable, expected_probe_err, expected_close_err) in [
        (
            NvmeFault::StuckInitialReset,
            true,
            "nvme_reset_timeout",
            "nvme_reset_timeout",
        ),
        (NvmeFault::FatalOnEnable, false, "nvme_cfs", "nvme_cfs"),
        (
            NvmeFault::EnableTimeout,
            false,
            "nvme_enable_timeout",
            "nvme_enable_timeout",
        ),
        (NvmeFault::BadCqeCid, false, "nvme_cqe_cid", "nvme_cqe_cid"),
        (
            NvmeFault::NonZeroCqeStatus,
            false,
            "nvme_cqe_status",
            "nvme_cqe_status",
        ),
        (
            NvmeFault::DropCompletion,
            false,
            "nvme_cmd_timeout",
            "nvme_cmd_timeout",
        ),
        (
            NvmeFault::ZeroNamespaces,
            false,
            "nvme_no_namespaces",
            "nvme_no_namespaces",
        ),
        (NvmeFault::ZeroNsze, false, "nvme_ns_empty", "nvme_ns_empty"),
        (
            NvmeFault::UnsupportedLbads,
            false,
            "nvme_lba_size",
            "nvme_lba_size",
        ),
        (
            NvmeFault::NonZeroMetadata,
            false,
            "nvme_lba_meta",
            "nvme_lba_meta",
        ),
        (NvmeFault::StuckTeardownReset, false, "", "pages_poisoned"),
    ] {
        let (cell, nvme_fn, nc) = build_bus_and_claim(true, true);
        let root_port = at(0, 0x1C, 0);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            vec![0x5A; 512],
        );
        sim.fault = fault;
        if pre_enable {
            sim.cc = 1;
            sim.csts = 1;
        }
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let res = probe_readonly_bounded(&mut loan, 16);
        if expected_probe_err.is_empty() {
            assert!(res.is_ok(), "{fault:?}: {res:?}");
        } else {
            assert_eq!(res, Err(expected_probe_err), "{fault:?}");
        }
        assert_eq!(loan.close(), Err(expected_close_err), "{fault:?}");
        // Even on fatal errors and poisoned loans, BOTH endpoint and bridge BME MUST be 0!
        assert_eq!(
            cell.borrow().funcs[&nvme_fn].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0,
            "endpoint BME stuck on {fault:?}"
        );
        assert_eq!(
            cell.borrow().funcs[&root_port].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0,
            "bridge BME stuck on {fault:?}"
        );
    }

    // 5. Real multi-LBA GPT CRC32 + ESP + DATA + Linux ext4 superblock tests
    //    (both 512 B and 4096 B native LBAs) plus seeded corruption controls.
    let build_gpt_disk = |lba_bytes: usize,
                          sectors: u64,
                          entries: &[([u8; 16], u64, u64)],
                          ext4_magic: u16,
                          corrupt_hdr: bool,
                          corrupt_arr: bool|
     -> (BTreeMap<u64, Vec<u8>>, u64) {
        let mut disk: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut sec0 = vec![0u8; lba_bytes];
        sec0[510] = 0x55;
        sec0[511] = 0xAA;
        disk.insert(0, sec0);

        let num_entries = 128u32;
        let entry_size = 128u32;
        let mut arr = vec![0u8; (num_entries * entry_size) as usize];
        for (i, &(guid, first, last)) in entries.iter().enumerate() {
            let off = i * entry_size as usize;
            arr[off..off + 16].copy_from_slice(&guid);
            arr[off + 16..off + 32].fill((i + 1) as u8);
            arr[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            arr[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
        }
        let arr_crc = crc32_ieee(&arr);
        if corrupt_arr {
            arr[0] ^= 0x01;
        }
        for (blk_idx, chunk) in arr.chunks(lba_bytes).enumerate() {
            let mut blk = vec![0u8; lba_bytes];
            blk[..chunk.len()].copy_from_slice(chunk);
            disk.insert(2 + blk_idx as u64, blk);
        }

        let arr_blocks = arr.len().div_ceil(lba_bytes) as u64;
        let mut hdr = vec![0u8; lba_bytes];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&(sectors - 1).to_le_bytes());
        hdr[40..48].copy_from_slice(&(2 + arr_blocks).to_le_bytes());
        hdr[48..56].copy_from_slice(&(sectors - 2 - arr_blocks).to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
        hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
        hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        if corrupt_hdr {
            hdr[56] ^= 0x80;
        }
        disk.insert(1, hdr);

        // Populate ESP first block (FAT BPB signature 0x55 0xAA) and Linux ext4 superblock.
        let mut esp_blk = vec![0x22u8; lba_bytes];
        esp_blk[510] = 0x55;
        esp_blk[511] = 0xAA;
        let esp_digest = fnv1a64(&esp_blk);
        if let Some(&(_, esp_first, _)) = entries.iter().find(|e| e.0 == GPT_TYPE_ESP) {
            disk.insert(esp_first, esp_blk);
        }
        if let Some(&(_, lx_first, _)) = entries.iter().find(|e| e.0 == GPT_TYPE_LINUX_ROOT_X64) {
            let sb_lba = lx_first + (1024 / lba_bytes as u64);
            let sb_off = 1024 % lba_bytes;
            let mut sb_blk = vec![0u8; lba_bytes];
            sb_blk[sb_off + 24..sb_off + 28].copy_from_slice(&2u32.to_le_bytes()); // 4096 B blocks
            sb_blk[sb_off + 56..sb_off + 58].copy_from_slice(&ext4_magic.to_le_bytes());
            disk.insert(sb_lba, sb_blk);
        }
        (disk, esp_digest)
    };

    // Valid IEEE CRC32 golden check ("123456789" -> 0xCBF43926).
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    // 5a. 512 B & 4096 B valid GPT with ESP + FrankenOS DATA + Linux Root x86-64 ext4.
    for (lbads, lba_bytes) in [(9u8, 512usize), (12u8, 4096usize)] {
        let (cell, nvme_fn, nc) = build_bus_and_claim(true, true);
        let root_port = at(0, 0x1C, 0);
        let (disk, esp_digest) = build_gpt_disk(
            lba_bytes,
            10240,
            &[
                (GPT_TYPE_ESP, 2048, 4095),
                (GPT_TYPE_FOS_DATA, 4096, 5119),
                (GPT_TYPE_LINUX_ROOT_X64, 5120, 9215),
            ],
            0xEF53,
            false,
            false,
        );
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            PAGES,
            lbads,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let g = probe.gpt.unwrap().expect("GPT parsed");
        assert_eq!(g.parts, 3);
        assert_eq!(g.esp, Some((2048, 2048)));
        assert!(g.esp_boot_sig);
        assert_eq!(g.esp_digest, Some(esp_digest));
        assert_eq!(g.data, Some((4096, 1024)));
        assert_eq!(g.linux, Some((5120, 4096)));
        assert!(g.ext4_magic);
        assert_eq!(g.ext4_block_size, 4096);

        let mut gpt_line = String::new();
        write_nvme_gpt(&mut gpt_line, "x86_64", "g1", &nc.claim, Ok(Some(g))).unwrap();
        assert_eq!(
            gpt_line,
            format!(
                "FOS_NVME:gpt arch=x86_64 attempt=g1 at=0000:01:00.0 parts=3 esp=2048+2048 \
                 esp_sig=1 esp_fnv1a64={esp_digest:016x} data=4096+1024 linux=5120+4096 \
                 ext4=1 ext4_bs=4096 ok\n"
            )
        );
    }

    // 5b. Seeded GPT corruption controls: header CRC, array CRC, out-of-bounds, bad ext4 magic.
    for (case, entries, magic, corrupt_hdr, corrupt_arr, want) in [
        (
            "hdr_crc",
            vec![(GPT_TYPE_ESP, 2048, 4095)],
            0xEF53u16,
            true,
            false,
            Err("gpt_header_crc"),
        ),
        (
            "arr_crc",
            vec![(GPT_TYPE_ESP, 2048, 4095)],
            0xEF53u16,
            false,
            true,
            Err("gpt_array_crc"),
        ),
        (
            "bounds",
            vec![(GPT_TYPE_ESP, 2048, 10239)],
            0xEF53u16,
            false,
            false,
            Err("gpt_bounds"),
        ),
        (
            "bad_ext4",
            vec![(GPT_TYPE_LINUX_ROOT_X64, 5120, 9215)],
            0xEF54u16,
            false,
            false,
            Ok(Some(NvmeGptSummary {
                parts: 1,
                esp: None,
                esp_boot_sig: false,
                esp_digest: None,
                data: None,
                linux: Some((5120, 4096)),
                ext4_magic: false,
                ext4_block_size: 0,
            })),
        ),
    ] {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let (disk, _) = build_gpt_disk(512, 10240, &entries, magic, corrupt_hdr, corrupt_arr);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        assert_eq!(probe.gpt, want, "case {case}");
    }

    // 6. Full read-only NVMe FAT16/FAT32 ESP + multi-group 64-bit ext4 (depth-1 extent
    //    tree + Arch/Omarchy fast symlink + classic ext2 direct blocks) + 6 seeded
    //    filesystem corruption controls across 512 B and 4096 B native LBAs.
    let write_part_bytes = |disk: &mut BTreeMap<u64, Vec<u8>>,
                            lba_bytes: usize,
                            part_first: u64,
                            byte_off: u64,
                            data: &[u8]| {
        let mut written = 0usize;
        while written < data.len() {
            let cur = byte_off + written as u64;
            let lba = part_first + cur / (lba_bytes as u64);
            let off = (cur % (lba_bytes as u64)) as usize;
            let take = (lba_bytes - off).min(data.len() - written);
            let blk = disk.entry(lba).or_insert_with(|| vec![0u8; lba_bytes]);
            blk[off..off + take].copy_from_slice(&data[written..written + take]);
            written += take;
        }
    };

    let fat_dir_entry = |name83: &[u8; 11], attr: u8, first_clus: u32, size: u32| -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(name83);
        e[11] = attr;
        e[20..22].copy_from_slice(&((first_clus >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(first_clus as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    };

    let ext4_dir_block = |entries: &[(u32, u8, &[u8])]| -> Vec<u8> {
        let mut blk = vec![0u8; 4096];
        let mut off = 0usize;
        for (i, &(ino, ftype, name)) in entries.iter().enumerate() {
            let raw_len = (8 + name.len()).div_ceil(4) * 4;
            let rec_len = if i + 1 == entries.len() {
                4096 - off
            } else {
                raw_len
            };
            blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
            blk[off + 4..off + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
            blk[off + 6] = name.len() as u8;
            blk[off + 7] = ftype;
            blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
            off += rec_len;
        }
        blk
    };

    let make_ext4_inode = |mode: u16, size: u32, flags: u32, i_block: &[u8; 60]| -> [u8; 256] {
        let mut raw = [0u8; 256];
        raw[0..2].copy_from_slice(&mode.to_le_bytes());
        raw[4..8].copy_from_slice(&size.to_le_bytes());
        raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        raw[0x28..0x64].copy_from_slice(i_block);
        raw
    };

    let inline_extent_leaf = |entries: &[(u32, u16, u64)]| -> [u8; 60] {
        let mut b = [0u8; 60];
        b[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        b[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        b[4..6].copy_from_slice(&4u16.to_le_bytes());
        b[6..8].copy_from_slice(&0u16.to_le_bytes());
        for (i, &(ee_block, ee_len, pstart)) in entries.iter().enumerate() {
            let o = 12 + i * 12;
            b[o..o + 4].copy_from_slice(&ee_block.to_le_bytes());
            b[o + 4..o + 6].copy_from_slice(&ee_len.to_le_bytes());
            b[o + 6..o + 8].copy_from_slice(&((pstart >> 32) as u16).to_le_bytes());
            b[o + 8..o + 12].copy_from_slice(&(pstart as u32).to_le_bytes());
        }
        b
    };

    // 6a. FAT16 ESP (multi-cluster BOOT.CFG + FOS-BOOT.EFI) + multi-group 64-bit ext4
    //     with depth-1 extent tree and Arch/Omarchy fast symlink `/etc/os-release -> ../usr/lib/os-release`,
    //     verified across BOTH 512 B and 4096 B native NVMe LBAs.
    let cfg_payload: Vec<u8> = b"attempt=omarchy-native-1\n# multi-cluster padding "
        .iter()
        .copied()
        .chain(std::iter::repeat_n(b'X', 600))
        .chain(b"\n".iter().copied())
        .collect();
    let osrel_payload = b"NAME=\"Omarchy Linux\"\nID_LIKE=arch\nID=omarchy\nVERSION_ID=2026\n";
    let expected_cfg_digest = fnv1a64(&cfg_payload);
    let expected_osrel_digest = fnv1a64(osrel_payload);

    let build_full_fs_disk = |lba_bytes: usize| -> BTreeMap<u64, Vec<u8>> {
        let esp_first = 2048u64;
        let esp_blocks = if lba_bytes == 512 { 6144u64 } else { 768u64 }; // 3 MiB
        let lx_first = esp_first + esp_blocks;
        let lx_blocks = if lba_bytes == 512 { 1024u64 } else { 128u64 }; // 512 KiB = 128 * 4 KiB blocks
        let total_sectors = lx_first + lx_blocks + 64;
        let (mut disk, _) = build_gpt_disk(
            lba_bytes,
            total_sectors,
            &[
                (GPT_TYPE_ESP, esp_first, esp_first + esp_blocks - 1),
                (GPT_TYPE_LINUX_ROOT_X64, lx_first, lx_first + lx_blocks - 1),
            ],
            0xEF53,
            false,
            false,
        );

        // Populate valid FAT16 BPB (6144 * 512 B sectors = 6063 clusters in FAT16 range).
        let mut bpb = [0u8; 512];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sec
        bpb[13] = 1; // sec_per_clus
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes()); // rsvd_sec_cnt
        bpb[16] = 2; // num_fats
        bpb[17..19].copy_from_slice(&512u16.to_le_bytes()); // root_ent_cnt -> 32 secs
        bpb[19..21].copy_from_slice(&6144u16.to_le_bytes()); // tot_sec_16
        bpb[22..24].copy_from_slice(&24u16.to_le_bytes()); // fat_sz_16
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        write_part_bytes(&mut disk, lba_bytes, esp_first, 0, &bpb);

        // FAT16 table at byte offset 512: clusters 2=/EFI, 3=/EFI/FOS, 4->5=BOOT.CFG, 6=FOS-BOOT.EFI.
        let mut fat_entries = [0u16; 16];
        fat_entries[0] = 0xFFF8;
        fat_entries[1] = 0xFFFF;
        fat_entries[2] = 0xFFFF;
        fat_entries[3] = 0xFFFF;
        fat_entries[4] = 5;
        fat_entries[5] = 0xFFFF;
        fat_entries[6] = 0xFFFF;
        let fat_raw: Vec<u8> = fat_entries.iter().flat_map(|v| v.to_le_bytes()).collect();
        write_part_bytes(&mut disk, lba_bytes, esp_first, 512, &fat_raw);

        let root_off = (1 + 2 * 24) * 512u64;
        let data_off = (1 + 2 * 24 + 32) * 512u64;
        write_part_bytes(
            &mut disk,
            lba_bytes,
            esp_first,
            root_off,
            &fat_dir_entry(b"EFI        ", 0x10, 2, 0),
        );
        let mut efi_dir = Vec::new();
        efi_dir.extend_from_slice(&fat_dir_entry(b"FOS        ", 0x10, 3, 0));
        write_part_bytes(&mut disk, lba_bytes, esp_first, data_off, &efi_dir);

        let mut fos_dir = Vec::new();
        fos_dir.extend_from_slice(&fat_dir_entry(
            b"BOOT    CFG",
            0x20,
            4,
            cfg_payload.len() as u32,
        ));
        fos_dir.extend_from_slice(&fat_dir_entry(b"FOS-BOOTEFI", 0x20, 6, 949_248));
        write_part_bytes(&mut disk, lba_bytes, esp_first, data_off + 512, &fos_dir);
        write_part_bytes(
            &mut disk,
            lba_bytes,
            esp_first,
            data_off + 2 * 512,
            &cfg_payload[..512],
        );
        write_part_bytes(
            &mut disk,
            lba_bytes,
            esp_first,
            data_off + 3 * 512,
            &cfg_payload[512..],
        );

        // Populate 2-group 64-bit ext4 (128 * 4 KiB blocks, 64 blocks/group, 32 inodes/group, desc_size=64).
        let mut sb = [0u8; 512];
        sb[0..4].copy_from_slice(&64u32.to_le_bytes()); // s_inodes_count
        sb[4..8].copy_from_slice(&128u32.to_le_bytes()); // s_blocks_count_lo
        sb[20..24].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 -> 4096 B
        sb[32..36].copy_from_slice(&64u32.to_le_bytes()); // s_blocks_per_group
        sb[40..44].copy_from_slice(&32u32.to_le_bytes()); // s_inodes_per_group
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // s_rev_level = 1
        sb[88..90].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size = 256
        sb[96..100].copy_from_slice(&(0x0002u32 | 0x0040 | 0x0080).to_le_bytes()); // FILETYPE|EXTENTS|64BIT
        sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes()); // s_desc_size = 64
        write_part_bytes(&mut disk, lba_bytes, lx_first, 1024, &sb);

        // BGDT at block 1: Group 0 inode table at block 4, Group 1 inode table at block 68.
        let mut bgdt = [0u8; 128];
        bgdt[8..12].copy_from_slice(&4u32.to_le_bytes());
        bgdt[64 + 8..64 + 12].copy_from_slice(&68u32.to_le_bytes());
        write_part_bytes(&mut disk, lba_bytes, lx_first, 4096, &bgdt);

        let write_inode = |disk: &mut BTreeMap<u64, Vec<u8>>, ino: u32, raw: &[u8; 256]| {
            let group = (ino - 1) / 32;
            let idx = (ino - 1) % 32;
            let tbl_blk = if group == 0 { 4u64 } else { 68u64 };
            let off = tbl_blk * 4096 + u64::from(idx) * 256;
            write_part_bytes(disk, lba_bytes, lx_first, off, raw);
        };

        // Group 0: inode 2 = `/` (block 10), inode 12 = `/etc` (block 11), inode 13 = fast symlink `/etc/os-release`.
        write_inode(
            &mut disk,
            2,
            &make_ext4_inode(
                0x41ED,
                4096,
                0x0008_0000,
                &inline_extent_leaf(&[(0, 1, 10)]),
            ),
        );
        write_part_bytes(
            &mut disk,
            lba_bytes,
            lx_first,
            10 * 4096,
            &ext4_dir_block(&[
                (2, 2, b"."),
                (2, 2, b".."),
                (12, 2, b"etc"),
                (33, 2, b"usr"),
            ]),
        );

        write_inode(
            &mut disk,
            12,
            &make_ext4_inode(
                0x41ED,
                4096,
                0x0008_0000,
                &inline_extent_leaf(&[(0, 1, 11)]),
            ),
        );
        write_part_bytes(
            &mut disk,
            lba_bytes,
            lx_first,
            11 * 4096,
            &ext4_dir_block(&[(12, 2, b"."), (2, 2, b".."), (13, 7, b"os-release")]),
        );

        let mut sym_block = [0u8; 60];
        let sym_target = b"../usr/lib/os-release";
        sym_block[..sym_target.len()].copy_from_slice(sym_target);
        write_inode(
            &mut disk,
            13,
            &make_ext4_inode(0xA1FF, sym_target.len() as u32, 0, &sym_block),
        );

        // Group 1: inode 33 = `/usr` (block 74), inode 34 = `/usr/lib` (block 75),
        //          inode 35 = `/usr/lib/os-release` using DEPTH-1 extent tree (index -> block 76 -> data block 77).
        write_inode(
            &mut disk,
            33,
            &make_ext4_inode(
                0x41ED,
                4096,
                0x0008_0000,
                &inline_extent_leaf(&[(0, 1, 74)]),
            ),
        );
        write_part_bytes(
            &mut disk,
            lba_bytes,
            lx_first,
            74 * 4096,
            &ext4_dir_block(&[(33, 2, b"."), (2, 2, b".."), (34, 2, b"lib")]),
        );

        write_inode(
            &mut disk,
            34,
            &make_ext4_inode(
                0x41ED,
                4096,
                0x0008_0000,
                &inline_extent_leaf(&[(0, 1, 75)]),
            ),
        );
        write_part_bytes(
            &mut disk,
            lba_bytes,
            lx_first,
            75 * 4096,
            &ext4_dir_block(&[(34, 2, b"."), (33, 2, b".."), (35, 1, b"os-release")]),
        );

        let mut depth1_root = [0u8; 60];
        depth1_root[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        depth1_root[2..4].copy_from_slice(&1u16.to_le_bytes()); // eh_entries = 1
        depth1_root[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
        depth1_root[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1
        depth1_root[12..16].copy_from_slice(&0u32.to_le_bytes()); // ei_block = 0
        depth1_root[16..20].copy_from_slice(&76u32.to_le_bytes()); // ei_leaf_lo = 76
        write_inode(
            &mut disk,
            35,
            &make_ext4_inode(
                0x81A4,
                osrel_payload.len() as u32,
                0x0008_0000,
                &depth1_root,
            ),
        );

        // External leaf extent node at block 76 pointing to data block 77.
        let mut ext_leaf_blk = [0u8; 64];
        ext_leaf_blk[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        ext_leaf_blk[2..4].copy_from_slice(&1u16.to_le_bytes());
        ext_leaf_blk[4..6].copy_from_slice(&340u16.to_le_bytes());
        ext_leaf_blk[6..8].copy_from_slice(&0u16.to_le_bytes());
        ext_leaf_blk[12..16].copy_from_slice(&0u32.to_le_bytes());
        ext_leaf_blk[16..18].copy_from_slice(&1u16.to_le_bytes());
        ext_leaf_blk[20..24].copy_from_slice(&77u32.to_le_bytes());
        write_part_bytes(&mut disk, lba_bytes, lx_first, 76 * 4096, &ext_leaf_blk);
        write_part_bytes(&mut disk, lba_bytes, lx_first, 77 * 4096, osrel_payload);
        disk
    };

    for (lbads, lba_bytes) in [(9u8, 512usize), (12u8, 4096usize)] {
        let (cell, nvme_fn, nc) = build_bus_and_claim(true, true);
        let root_port = at(0, 0x1C, 0);
        let disk = build_full_fs_disk(lba_bytes);
        let total_sectors = if lba_bytes == 512 {
            2048 + 6144 + 1024 + 64
        } else {
            2048 + 768 + 128 + 64
        };
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            PAGES,
            lbads,
            disk[&0].clone(),
        );
        sim.sectors = total_sectors;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("FS summary present");
        assert_eq!(fs.fat_bits, 16, "lba={lba_bytes}");
        assert_eq!(fs.cfg_bytes, Some(cfg_payload.len() as u32));
        assert_eq!(fs.cfg_digest, Some(expected_cfg_digest));
        assert_eq!(fs.efi_bytes, Some(949_248));
        assert_eq!(fs.ext4_ino, Some(35));
        assert_eq!(fs.osrel_bytes, Some(osrel_payload.len() as u32));
        assert_eq!(fs.osrel_digest, Some(expected_osrel_digest));
        assert_eq!(fs.os_id_str(), "omarchy");
        assert_eq!(fs.error, None);

        let mut fs_line = String::new();
        write_nvme_fs(&mut fs_line, "x86_64", "g1", &nc.claim, fs).unwrap();
        assert_eq!(
            fs_line,
            format!(
                "FOS_NVME:fs arch=x86_64 attempt=g1 at=0000:01:00.0 fat=16 \
                 cfg_bytes={} cfg_fnv1a64={expected_cfg_digest:016x} efi_bytes=949248 \
                 ext4_ino=35 osrel_bytes={} osrel_fnv1a64={expected_osrel_digest:016x} \
                 os_id=omarchy ok\n",
                cfg_payload.len(),
                osrel_payload.len()
            )
        );
    }

    // 6b. FAT32 ESP (66,000 clusters, cluster-chained root dir -> /EFI/BOOT/BOOTX64.EFI + BOOT.CFG)
    //     + classic ext2 direct-block /etc/os-release (quoted `ID="arch"`).
    {
        let esp_first = 2048u64;
        let esp_blocks = 70_000u64;
        let lx_first = esp_first + esp_blocks;
        let lx_blocks = 512u64;
        let total_sectors = lx_first + lx_blocks + 64;
        let (mut disk, _) = build_gpt_disk(
            512,
            total_sectors,
            &[
                (GPT_TYPE_ESP, esp_first, esp_first + esp_blocks - 1),
                (GPT_TYPE_LINUX_ROOT_X64, lx_first, lx_first + lx_blocks - 1),
            ],
            0xEF53,
            false,
            false,
        );
        // FAT32 BPB: rsvd=32, num_fats=2, fat_sz_32=560 -> first_data=1152, clusters=68848 >= 65525.
        let mut bpb = [0u8; 512];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
        bpb[13] = 1;
        bpb[14..16].copy_from_slice(&32u16.to_le_bytes());
        bpb[16] = 2;
        bpb[32..36].copy_from_slice(&(esp_blocks as u32).to_le_bytes());
        bpb[36..40].copy_from_slice(&560u32.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_clus = 2
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        write_part_bytes(&mut disk, 512, esp_first, 0, &bpb);

        let fat_base = 32 * 512u64;
        let data_base = (32 + 2 * 560) * 512u64;
        // Root dir cluster 2 -> 3 (so lookup traverses a FAT32 chain), 4=/EFI, 5=/EFI/BOOT, 6=BOOT.CFG.
        for (c, val) in [
            (2u64, 3u32),
            (3, 0x0FFF_FFFF),
            (4, 0x0FFF_FFFF),
            (5, 0x0FFF_FFFF),
            (6, 0x0FFF_FFFF),
        ] {
            write_part_bytes(
                &mut disk,
                512,
                esp_first,
                fat_base + c * 4,
                &val.to_le_bytes(),
            );
        }
        // Fill cluster 2 with deleted entries so lookup must follow cluster 2 -> cluster 3!
        let mut del_clus = [0u8; 512];
        for slot in 0..16 {
            del_clus[slot * 32] = 0xE5;
        }
        write_part_bytes(&mut disk, 512, esp_first, data_base, &del_clus);
        write_part_bytes(
            &mut disk,
            512,
            esp_first,
            data_base + 512,
            &fat_dir_entry(b"EFI        ", 0x10, 4, 0),
        );
        write_part_bytes(
            &mut disk,
            512,
            esp_first,
            data_base + 2 * 512,
            &fat_dir_entry(b"BOOT       ", 0x10, 5, 0),
        );
        let fat32_cfg = b"attempt=fat32-test\n";
        let mut boot_dir = Vec::new();
        boot_dir.extend_from_slice(&fat_dir_entry(b"BOOTX64 EFI", 0x20, 7, 777_777));
        boot_dir.extend_from_slice(&fat_dir_entry(
            b"BOOT    CFG",
            0x20,
            6,
            fat32_cfg.len() as u32,
        ));
        write_part_bytes(&mut disk, 512, esp_first, data_base + 3 * 512, &boot_dir);
        write_part_bytes(&mut disk, 512, esp_first, data_base + 4 * 512, fat32_cfg);

        // Classic ext2 rev-0 (128 B inodes, direct i_block[0] without EXTENTS_FL).
        let mut sb = [0u8; 128];
        sb[0..4].copy_from_slice(&32u32.to_le_bytes());
        sb[4..8].copy_from_slice(&64u32.to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes());
        sb[32..36].copy_from_slice(&64u32.to_le_bytes());
        sb[40..44].copy_from_slice(&32u32.to_le_bytes());
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        write_part_bytes(&mut disk, 512, lx_first, 1024, &sb);
        let mut bgd = [0u8; 32];
        bgd[8..12].copy_from_slice(&4u32.to_le_bytes());
        write_part_bytes(&mut disk, 512, lx_first, 4096, &bgd);

        let ext2_direct = |blk: u32| -> [u8; 60] {
            let mut b = [0u8; 60];
            b[0..4].copy_from_slice(&blk.to_le_bytes());
            b
        };
        let arch_osrel = b"ID=\"arch\"\n";
        write_part_bytes(
            &mut disk,
            512,
            lx_first,
            4 * 4096 + 128,
            &make_ext4_inode(0x41ED, 4096, 0, &ext2_direct(10))[..128],
        );
        write_part_bytes(
            &mut disk,
            512,
            lx_first,
            10 * 4096,
            &ext4_dir_block(&[(2, 2, b"."), (12, 2, b"etc")]),
        );
        write_part_bytes(
            &mut disk,
            512,
            lx_first,
            4 * 4096 + 11 * 128,
            &make_ext4_inode(0x41ED, 4096, 0, &ext2_direct(11))[..128],
        );
        write_part_bytes(
            &mut disk,
            512,
            lx_first,
            11 * 4096,
            &ext4_dir_block(&[(12, 2, b"."), (13, 1, b"os-release")]),
        );
        write_part_bytes(
            &mut disk,
            512,
            lx_first,
            4 * 4096 + 12 * 128,
            &make_ext4_inode(0x81A4, arch_osrel.len() as u32, 0, &ext2_direct(12))[..128],
        );
        write_part_bytes(&mut disk, 512, lx_first, 12 * 4096, arch_osrel);

        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = total_sectors;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("FAT32+ext2 summary");
        assert_eq!(fs.fat_bits, 32);
        assert_eq!(fs.cfg_bytes, Some(fat32_cfg.len() as u32));
        assert_eq!(fs.cfg_digest, Some(fnv1a64(fat32_cfg)));
        assert_eq!(fs.efi_bytes, Some(777_777));
        assert_eq!(fs.ext4_ino, Some(13));
        assert_eq!(fs.os_id_str(), "arch");
        assert_eq!(fs.error, None);
    }

    // 6c. Six seeded filesystem corruption & security controls (all fail closed).
    for (label, mutate, expected_err) in [
        (
            "fat_loop",
            (|disk: &mut BTreeMap<u64, Vec<u8>>| {
                // Self-loop FAT16 cluster 4 -> 4 on multi-cluster BOOT.CFG.
                let blk = disk.get_mut(&(2048 + 1)).unwrap();
                blk[8..10].copy_from_slice(&4u16.to_le_bytes());
            }) as fn(&mut BTreeMap<u64, Vec<u8>>),
            "fat_loop",
        ),
        (
            "fat_bounds",
            |disk| {
                // Out-of-range cluster pointer 0x7FFF on BOOT.CFG.
                let blk = disk.get_mut(&(2048 + 1)).unwrap();
                blk[8..10].copy_from_slice(&0x7FFFu16.to_le_bytes());
            },
            "fat_bounds",
        ),
        (
            "ext4_extent",
            |disk| {
                // Corrupt external extent leaf magic at block 76 (`0xF30A` -> `0xF30B`).
                let lx_first = 2048 + 6144;
                let blk = disk.get_mut(&(lx_first + 76 * 8)).unwrap();
                blk[0] ^= 0x01;
            },
            "ext4_extent",
        ),
        (
            "ext4_bounds",
            |disk| {
                // Corrupt external extent leaf physical start block 77 -> 9999 (>= total_blocks 128).
                let lx_first = 2048 + 6144;
                let blk = disk.get_mut(&(lx_first + 76 * 8)).unwrap();
                blk[20..24].copy_from_slice(&9999u32.to_le_bytes());
            },
            "ext4_bounds",
        ),
        (
            "ext4_dir",
            |disk| {
                // Malicious rec_len = 0 in root directory block 10 (must not loop).
                let lx_first = 2048 + 6144;
                let blk = disk.get_mut(&(lx_first + 10 * 8)).unwrap();
                blk[4..6].copy_from_slice(&0u16.to_le_bytes());
            },
            "ext4_dir",
        ),
        (
            "ext4_symlink_loop",
            |disk| {
                // Self-referential symlink `/etc/os-release -> /etc/os-release`.
                let lx_first = 2048 + 6144;
                // Inode 13 is index 12 in Group 0 inode table (block 4), offset 12 * 256 = 3072 = 6 * 512.
                let lba = lx_first + 4 * 8 + 6;
                let blk = disk.get_mut(&lba).unwrap();
                let target = b"/etc/os-release";
                blk[4..8].copy_from_slice(&(target.len() as u32).to_le_bytes());
                blk[0x28..0x28 + target.len()].copy_from_slice(target);
            },
            "ext4_symlink_loop",
        ),
    ] {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let mut disk = build_full_fs_disk(512);
        mutate(&mut disk);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = 2048 + 6144 + 1024 + 64;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("FS summary present");
        assert_eq!(fs.error, Some(expected_err), "case {label}");
    }

    // 6d. Intermediate directory symlink (`/etc` -> `usr/lib`, resolving `/etc/os-release`
    //     to `/usr/lib/os-release`) and ext2 slow block-backed symlink (`<= 60` bytes with
    //     `i_blocks > 0`) plus strict 64-bit `s_desc_size` rejection.
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let mut disk = build_full_fs_disk(512);
        let lx_first = 2048 + 6144;
        // Turn inode 12 (`/etc`) into a fast symlink pointing to `usr/lib`!
        let mut etc_sym = [0u8; 60];
        let etc_target = b"usr/lib";
        etc_sym[..etc_target.len()].copy_from_slice(etc_target);
        let etc_raw = make_ext4_inode(0xA1FF, etc_target.len() as u32, 0, &etc_sym);
        write_part_bytes(&mut disk, 512, lx_first, 4 * 4096 + 11 * 256, &etc_raw);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = 2048 + 6144 + 1024 + 64;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("intermediate symlink FS summary");
        assert_eq!(fs.ext4_ino, Some(35));
        assert_eq!(fs.os_id_str(), "omarchy");
        assert_eq!(fs.error, None);
    }
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let mut disk = build_full_fs_disk(512);
        let lx_first = 2048 + 6144;
        // Make inode 13 (`/etc/os-release`) a non-extent slow symlink (<= 60 B, `i_blocks = 8`,
        // target stored in data block 14 rather than inline in `i_block`).
        let target = b"../usr/lib/os-release";
        let mut direct_blk = [0u8; 60];
        direct_blk[0..4].copy_from_slice(&14u32.to_le_bytes());
        let mut slow_raw = make_ext4_inode(0xA1FF, target.len() as u32, 0, &direct_blk);
        slow_raw[0x1C..0x20].copy_from_slice(&8u32.to_le_bytes()); // i_blocks_lo = 8 (1 * 4 KiB)
        write_part_bytes(&mut disk, 512, lx_first, 4 * 4096 + 12 * 256, &slow_raw);
        write_part_bytes(&mut disk, 512, lx_first, 14 * 4096, target);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = 2048 + 6144 + 1024 + 64;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("slow <=60B symlink FS summary");
        assert_eq!(fs.ext4_ino, Some(35));
        assert_eq!(fs.os_id_str(), "omarchy");
        assert_eq!(fs.error, None);
    }
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let mut disk = build_full_fs_disk(512);
        let lx_first = 2048 + 6144;
        // Corrupt 64-bit ext4 `s_desc_size` to non-power-of-two 48: must fail closed (`ext4_super`).
        write_part_bytes(&mut disk, 512, lx_first, 1024 + 0xFE, &48u16.to_le_bytes());
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = 2048 + 6144 + 1024 + 64;
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("bad desc_size summary");
        assert_eq!(fs.error, Some("ext4_super"));
    }
    // PCI-6 regression: an NVMe transport/timeout error during FAT ESP inspection must abort
    // `inspect_fs_readonly` immediately without issuing further DMA onto a desynchronized queue.
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        let disk = build_full_fs_disk(512);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            disk[&0].clone(),
        );
        sim.sectors = 2048 + 6144 + 1024 + 64;
        sim.disk = disk;
        sim.drop_io_lba = Some(2048 + 49); // FAT16 root dir LBA: read inside inspect_fat_esp_readonly -> nvme_timeout
        let saw_io_after_drop = sim.saw_io_after_drop.clone();
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe = probe_readonly_bounded(&mut loan, 16).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("transport-aborted FS summary");
        assert_eq!(fs.error, Some("nvme_cmd_timeout"));
        assert_eq!(fs.ext4_ino, None);
        assert_eq!(fs.os_id_str(), "none");
        assert!(
            !saw_io_after_drop.get(),
            "inspect_fs_readonly must not submit ext4 I/O after FAT NVMe transport timeout"
        );
    }
    // Wave F14a regressions: residual UEFI MSI-X is cleared before INTMS/CC.EN, stuck MSI-X
    // fails closed with `nvme_msix`, and repeated probes zero stale CQ phase pages cleanly.
    {
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        // Simulate UEFI leaving MSI-X Enable | Function Mask set.
        cell.borrow_mut().funcs.get_mut(&nvme_fn).unwrap().regs[0x60 / 4] |= 0xC000_0000;
        let sec0 = vec![0xA5u8; 512];
        let sim = FakeNvme::new(ecam, nvme_fn, vec![], NVME_BAR0, &cell, PAGES, 9, sec0);
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        let probe1 = probe_readonly(&mut loan).unwrap();
        // MSI-X Enable and Function Mask must both be cleared.
        assert_eq!(
            cell.borrow().funcs[&nvme_fn].regs[0x60 / 4] & 0xC000_0000,
            0
        );
        // Second probe on the same loan sees previously written CQ pages and must still succeed.
        let probe2 = probe_readonly(&mut loan).unwrap();
        assert_eq!(probe1, probe2);
        assert_eq!(loan.close(), Ok(probe2));

        // Stuck MSI-X Enable must fail closed before enabling DMA.
        let (cell, nvme_fn, nc) = build_bus_and_claim(false, true);
        {
            let mut bus = cell.borrow_mut();
            let f = bus.funcs.get_mut(&nvme_fn).unwrap();
            f.regs[0x60 / 4] |= 0x8000_0000;
            f.msix = Some((0x60, 0));
        }
        let sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            PAGES,
            9,
            vec![0; 512],
        );
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, PAGES, sim).unwrap();
        assert_eq!(probe_readonly_bounded(&mut loan, 16), Err("nvme_msix"));
        assert_eq!(loan.close(), Err("nvme_msix"));
    }

    verify_nvme_audit_regressions(ecam, PAGES);
}

fn verify_nvme_audit_regressions(ecam: Ecam, pages: [u64; fos_frame_pci::nvme::NVME_PAGES]) {
    use fos_frame_pci::nvme::{
        GPT_TYPE_ESP, GPT_TYPE_LINUX_ROOT_X64, crc32_ieee, probe_readonly, probe_readonly_bounded,
    };
    use fos_frame_pci::{LentNvme, claim_nvme};

    const NVME_BAR0: u64 = 0xFE80_0000;
    let build_nvme = |behind_bridge: bool| {
        let mut bus = Bus::default();
        let nvme_fn = if behind_bridge {
            let rp = Func::bridge(0, 1, 1)
                .express(ROOT_PORT, false)
                .acs(PORT_ACS);
            bus.funcs.insert(at(0, 0x1C, 0), rp);
            at(1, 0, 0)
        } else {
            at(0, 4, 0)
        };
        let mut nvme = Func::new(0x1B36, 0x0010, 0x01_08_02, 0).mem64(0, NVME_BAR0, 0x4000, false);
        nvme.regs[1] = 0x0010_0000;
        nvme.regs[13] = 0x60;
        nvme.regs[0x60 / 4] = 0x0003_0011;
        nvme.regs[0x64 / 4] = 0x2000;
        nvme.regs[0x68 / 4] = 0x3000;
        nvme.msix = Some((0x60, 0xC000_0000));
        bus.funcs.insert(nvme_fn, nvme);
        let cell = RefCell::new(bus);
        let (read, write) = physical(&cell);
        assert!(quiesce(&[Some(ecam)], read, write).is_ok());
        let (read, write) = physical(&cell);
        let nc = claim_nvme(&[Some(ecam)], read, write, |bar| Some(bar.base))
            .unwrap()
            .expect("NVMe claimed");
        assert!(cell.borrow().violations.is_empty());
        (cell, nvme_fn, nc)
    };

    // 1. Early `probe_inner` rollback: when endpoint `bus_master(true)` fails after
    //    `enable_bridges()`, upstream bridge bus mastering must be cleared immediately
    //    (even before `loan.close()`).
    {
        let (cell, nvme_fn, nc) = build_nvme(true);
        let root_port = at(0, 0x1C, 0);
        cell.borrow_mut().funcs.get_mut(&nvme_fn).unwrap().stuck = (4, 0);
        let sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![root_port],
            NVME_BAR0,
            &cell,
            pages,
            9,
            vec![0; 512],
        );
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        assert_eq!(
            probe_readonly_bounded(&mut loan, 16),
            Err("nvme_bus_master")
        );
        assert_eq!(
            cell.borrow().funcs[&root_port].regs[1] & u32::from(COMMAND_BUS_MASTER),
            0,
            "bridge BME must roll back immediately on endpoint bus_master(true) failure"
        );
        assert_eq!(loan.close(), Err("nvme_bus_master"));
    }

    let make_gpt = |first_usable: u64,
                    last_usable: u64,
                    alt_lba: u64,
                    entries: &[([u8; 16], u64, u64)]|
     -> BTreeMap<u64, Vec<u8>> {
        let mut disk: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut sec0 = vec![0u8; 512];
        sec0[510] = 0x55;
        sec0[511] = 0xAA;
        disk.insert(0, sec0);

        let mut arr = vec![0u8; 128 * 128];
        for (i, &(guid, first, last)) in entries.iter().enumerate() {
            let off = i * 128;
            arr[off..off + 16].copy_from_slice(&guid);
            arr[off + 16..off + 32].fill((i + 1) as u8);
            arr[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            arr[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
        }
        let arr_crc = crc32_ieee(&arr);
        for (blk_idx, chunk) in arr.chunks(512).enumerate() {
            disk.insert(2 + blk_idx as u64, chunk.to_vec());
        }
        let mut hdr = vec![0u8; 512];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
        hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let hdr_crc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        disk.insert(1, hdr);
        disk
    };

    // 2. GPT layout & partition-overlap controls (all CRC32-valid headers/arrays).
    for (case, first_usable, last_usable, alt_lba, entries, want_err) in [
        (
            "entry_array_overlaps_usable",
            2u64,
            10000u64,
            10239u64,
            vec![(GPT_TYPE_ESP, 2048, 4095)],
            "gpt_layout",
        ),
        (
            "alt_lba_inside_usable",
            34u64,
            10000u64,
            5000u64,
            vec![(GPT_TYPE_ESP, 2048, 4095)],
            "gpt_layout",
        ),
        (
            "overlapping_partitions",
            34u64,
            10000u64,
            10239u64,
            vec![
                (GPT_TYPE_ESP, 2048, 4095),
                (GPT_TYPE_LINUX_ROOT_X64, 4000, 6000),
            ],
            "gpt_bounds",
        ),
        (
            "overlapping_partitions_past_16",
            34u64,
            10000u64,
            10239u64,
            {
                let mut parts = Vec::new();
                for i in 0u64..16 {
                    let start = 100 + i * 20;
                    parts.push(([0xAA; 16], start, start + 9));
                }
                // Partitions #17 and #18 overlap outside the first 16 entries.
                parts.push(([0xBB; 16], 2000, 2100));
                parts.push(([0xCC; 16], 2050, 2150));
                parts
            },
            "gpt_bounds",
        ),
    ] {
        let (cell, nvme_fn, nc) = build_nvme(false);
        let disk = make_gpt(first_usable, last_usable, alt_lba, &entries);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            pages,
            9,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        assert_eq!(probe.gpt, Err(want_err), "gpt case {case}");
    }

    let write_part = |disk: &mut BTreeMap<u64, Vec<u8>>, part_first: u64, off: u64, data: &[u8]| {
        let mut written = 0usize;
        while written < data.len() {
            let cur = off + written as u64;
            let lba = part_first + cur / 512;
            let lo = (cur % 512) as usize;
            let take = (512 - lo).min(data.len() - written);
            let blk = disk.entry(lba).or_insert_with(|| vec![0u8; 512]);
            blk[lo..lo + take].copy_from_slice(&data[written..written + take]);
            written += take;
        }
    };

    // 3a. ext4 inode table spilling past `total_blocks * block_size` into trailing partition
    //     slack must fail closed with `ext4_bounds`.
    {
        let lx_first = 2048u64;
        let lx_blocks = 1024u64; // 512 KiB partition, while ext4 declares only 64 * 4 KiB = 256 KiB
        let (cell, nvme_fn, nc) = build_nvme(false);
        let mut disk = make_gpt(
            34,
            10000,
            10239,
            &[(GPT_TYPE_LINUX_ROOT_X64, lx_first, lx_first + lx_blocks - 1)],
        );
        let mut sb = [0u8; 512];
        sb[0..4].copy_from_slice(&32u32.to_le_bytes()); // inodes_count = 32
        sb[4..8].copy_from_slice(&64u32.to_le_bytes()); // total_blocks = 64 (fs_bytes = 256 KiB)
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // block_size = 4096
        sb[32..36].copy_from_slice(&64u32.to_le_bytes()); // blocks_per_group = 64
        sb[40..44].copy_from_slice(&32u32.to_le_bytes()); // inodes_per_group = 32
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes());
        sb[88..90].copy_from_slice(&256u16.to_le_bytes()); // inode_size = 256
        write_part(&mut disk, lx_first, 1024, &sb);

        // Place Group 0 inode table at the very last block (block 63): inode 2 fits inside
        // block 63, while inode 20 (offset 19 * 256 = 4864) spills into block 64 (slack!).
        let mut bgd = [0u8; 32];
        bgd[8..12].copy_from_slice(&63u32.to_le_bytes());
        write_part(&mut disk, lx_first, 4096, &bgd);

        let mut root_ino = [0u8; 256];
        root_ino[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
        root_ino[4..8].copy_from_slice(&4096u32.to_le_bytes());
        root_ino[0x28..0x2C].copy_from_slice(&10u32.to_le_bytes()); // direct block 10
        write_part(&mut disk, lx_first, 63 * 4096 + 256, &root_ino);

        let mut root_dir = vec![0u8; 4096];
        root_dir[0..4].copy_from_slice(&20u32.to_le_bytes()); // "etc" -> inode 20
        root_dir[4..6].copy_from_slice(&4096u16.to_le_bytes());
        root_dir[6] = 3;
        root_dir[7] = 2;
        root_dir[8..11].copy_from_slice(b"etc");
        write_part(&mut disk, lx_first, 10 * 4096, &root_dir);

        // Seed a fake directory inode in partition slack at block 64 so an unchecked reader
        // would read it without error.
        let mut slack_ino = [0u8; 256];
        slack_ino[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
        write_part(&mut disk, lx_first, 63 * 4096 + 19 * 256, &slack_ino);

        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            pages,
            9,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("ext4 inode slack summary");
        assert_eq!(fs.error, Some("ext4_bounds"));
    }

    // 3b. ext4 BGDT descriptor spilling past `total_blocks * block_size` into partition slack
    //     must fail closed with `ext4_bounds`.
    {
        let lx_first = 2048u64;
        let lx_blocks = 1024u64; // 512 KiB partition, while ext4 declares 5 * 1 KiB = 5120 B
        let (cell, nvme_fn, nc) = build_nvme(false);
        let mut disk = make_gpt(
            34,
            10000,
            10239,
            &[(GPT_TYPE_LINUX_ROOT_X64, lx_first, lx_first + lx_blocks - 1)],
        );
        let mut sb = [0u8; 512];
        sb[0..4].copy_from_slice(&8u32.to_le_bytes()); // inodes_count = 8
        sb[4..8].copy_from_slice(&5u32.to_le_bytes()); // total_blocks = 5 (fs_bytes = 5120)
        sb[20..24].copy_from_slice(&1u32.to_le_bytes()); // first_data_block = 1
        sb[24..28].copy_from_slice(&0u32.to_le_bytes()); // block_size = 1024
        sb[32..36].copy_from_slice(&1u32.to_le_bytes()); // blocks_per_group = 1 -> 4 groups
        sb[40..44].copy_from_slice(&2u32.to_le_bytes()); // inodes_per_group = 2
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes());
        sb[88..90].copy_from_slice(&128u16.to_le_bytes());
        sb[96..100].copy_from_slice(&0x0080u32.to_le_bytes()); // 64BIT
        sb[0xFE..0x100].copy_from_slice(&1024u16.to_le_bytes()); // desc_size = 1024
        write_part(&mut disk, lx_first, 1024, &sb);

        // Group 0 descriptor at byte 2048..3072 points to inode table block 3 (inside fs_bytes).
        let mut bgd0 = [0u8; 64];
        bgd0[8..12].copy_from_slice(&3u32.to_le_bytes());
        write_part(&mut disk, lx_first, 2048, &bgd0);

        // Group 3 descriptor lies at byte 2048 + 3 * 1024 = 5120..6144 (outside fs_bytes = 5120,
        // inside partition slack!). Seed a valid-looking descriptor there.
        let mut bgd3 = [0u8; 64];
        bgd3[8..12].copy_from_slice(&3u32.to_le_bytes());
        write_part(&mut disk, lx_first, 5120, &bgd3);

        // Root inode 2 (group 0, idx 1 -> offset 3072 + 128) points to dir block 4.
        let mut root_ino = [0u8; 128];
        root_ino[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
        root_ino[4..8].copy_from_slice(&1024u32.to_le_bytes());
        root_ino[0x28..0x2C].copy_from_slice(&4u32.to_le_bytes());
        write_part(&mut disk, lx_first, 3072 + 128, &root_ino);

        // Root dir points "etc" -> inode 7 (group 3 -> BGDT descriptor spills past fs_bytes).
        let mut root_dir = vec![0u8; 1024];
        root_dir[0..4].copy_from_slice(&7u32.to_le_bytes());
        root_dir[4..6].copy_from_slice(&1024u16.to_le_bytes());
        root_dir[6] = 3;
        root_dir[7] = 2;
        root_dir[8..11].copy_from_slice(b"etc");
        write_part(&mut disk, lx_first, 4 * 1024, &root_dir);

        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            pages,
            9,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("ext4 bgdt slack summary");
        assert_eq!(fs.error, Some("ext4_bounds"));
    }

    // 6. CQE SQID and SQHD validation must fail closed without accepting mismatched completions.
    for (fault, want_err) in [
        (NvmeFault::BadCqeSqid, "nvme_cqe_sqid"),
        (NvmeFault::BadCqeSqhd, "nvme_cqe_sqhd"),
    ] {
        let (cell, nvme_fn, nc) = build_nvme(false);
        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            pages,
            9,
            vec![0; 512],
        );
        sim.fault = fault;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        assert_eq!(probe_readonly_bounded(&mut loan, 32), Err(want_err));
        assert_eq!(loan.close(), Err(want_err));
    }

    // 7. ext4 unsupported s_feature_incompat (e.g. RECOVER=0x4, INLINE_DATA=0x8000) must fail closed.
    for bad_incompat in [0x0004u32, 0x8000u32] {
        let (cell, nvme_fn, nc) = build_nvme(false);
        let lx_first = 2048u64;
        let lx_blocks = 1024u64;
        let mut disk = make_gpt(
            34,
            4095,
            4096,
            &[(GPT_TYPE_LINUX_ROOT_X64, lx_first, lx_first + lx_blocks - 1)],
        );
        let mut sb = vec![0u8; 512];
        sb[0..4].copy_from_slice(&64u32.to_le_bytes());
        sb[4..8].copy_from_slice(&128u32.to_le_bytes());
        sb[24..28].copy_from_slice(&2u32.to_le_bytes());
        sb[32..36].copy_from_slice(&64u32.to_le_bytes());
        sb[40..44].copy_from_slice(&32u32.to_le_bytes());
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes());
        sb[88..90].copy_from_slice(&256u16.to_le_bytes());
        sb[96..100].copy_from_slice(&(0x0002u32 | 0x0040 | bad_incompat).to_le_bytes());
        disk.insert(lx_first + 2, sb);

        let mut sim = FakeNvme::new(
            ecam,
            nvme_fn,
            vec![],
            NVME_BAR0,
            &cell,
            pages,
            9,
            disk[&0].clone(),
        );
        sim.disk = disk;
        let mut loan = LentNvme::with_bridges(nc.claim, nc.bridges, pages, sim).unwrap();
        let probe = probe_readonly(&mut loan).unwrap();
        assert_eq!(loan.close(), Ok(probe));
        let fs = probe.fs.expect("ext4 incompat summary");
        assert_eq!(fs.error, Some("ext4_incompat"));
    }

    // 8. Vanished COMMAND register (u32::MAX) before write must refuse without writing garbage.
    {
        struct VanishingCmd {
            writes: usize,
        }
        impl ConfigRead for VanishingCmd {
            fn read32(&mut self, _f: Function, offset: u16) -> u32 {
                match offset {
                    0x00 => 0x1042_1AF4,
                    0x04 => u32::MAX,
                    0x0C => 0,
                    _ => 0,
                }
            }
        }
        impl ConfigSpace for VanishingCmd {
            fn write32(&mut self, _f: Function, _offset: u16, _value: u32) {
                self.writes += 1;
            }
        }
        let target = at(0, 7, 0);
        let mut cfg = VanishingCmd { writes: 0 };
        assert_eq!(
            set_command(&mut cfg, target, COMMAND_MEMORY, true),
            Err(PciError::Absent(target))
        );
        assert_eq!(size_bars(&mut cfg, target), Err(PciError::Absent(target)));
        assert_eq!(cfg.writes, 0);
    }
}

#[test]
fn frm10_msi_capability_parses_all_variants_and_refuses_hostile_configs() {
    let make_msi = |at: u8, control: u16, addr: u64, data: u16| {
        let mut cfg = [0u8; 256];
        cfg[0x06] = 0x10; // Status: Capabilities List
        cfg[0x34] = at;
        let idx = usize::from(at);
        cfg[idx] = CAP_MSI;
        cfg[idx + 1] = 0;
        cfg[idx + 2..idx + 4].copy_from_slice(&control.to_le_bytes());
        if idx + 8 <= 256 {
            cfg[idx + 4..idx + 8].copy_from_slice(&(addr as u32).to_le_bytes());
        }
        let addr64 = (control & (1 << 7)) != 0;
        if addr64 {
            if idx + 12 <= 256 {
                cfg[idx + 8..idx + 12].copy_from_slice(&((addr >> 32) as u32).to_le_bytes());
            }
            if idx + 14 <= 256 {
                cfg[idx + 12..idx + 14].copy_from_slice(&data.to_le_bytes());
            }
        } else if idx + 10 <= 256 {
            cfg[idx + 8..idx + 10].copy_from_slice(&data.to_le_bytes());
        }
        cfg
    };

    // Absent MSI capability returns Ok(None).
    let mut no_msi = [0u8; 256];
    qemu_caps(&mut no_msi, 4);
    assert_eq!(
        msi_capability(&no_msi, &capabilities(&no_msi).unwrap()),
        Ok(None)
    );

    // All 4 structure layouts (32/64-bit x non-PVM/PVM) and all valid MMC counts (0..=5 -> 1..=32).
    for (addr64, pvm, expected_len) in [
        (false, false, 12u8),
        (true, false, 16u8),
        (false, true, 20u8),
        (true, true, 24u8),
    ] {
        for mmc in 0u16..=5 {
            let ctl =
                (mmc << 1) | (if addr64 { 1 << 7 } else { 0 }) | (if pvm { 1 << 8 } else { 0 });
            let raw_addr = if addr64 {
                0x0000_0004_FEE0_0003u64
            } else {
                0xFEE0_0003u64
            };
            let cfg = make_msi(0x50, ctl, raw_addr, 0x4042);
            let caps = capabilities(&cfg).unwrap();
            let parsed = msi_capability(&cfg, &caps).unwrap().unwrap();
            assert_eq!(
                parsed,
                Msi {
                    at: 0x50,
                    control: ctl,
                    vectors: 1u8 << mmc,
                    addr64,
                    per_vector_mask: pvm,
                    message_address: raw_addr & !0x3,
                    message_data: 0x4042,
                    len: expected_len,
                }
            );
            // Exact end-of-config boundary fits; 4 bytes later is truncated.
            let max_at = (256 - usize::from(expected_len)) as u8;
            let exact = make_msi(max_at, ctl, raw_addr, 0x4042);
            assert!(
                msi_capability(&exact, &capabilities(&exact).unwrap())
                    .unwrap()
                    .is_some()
            );
            if max_at < 0xFC {
                let over = make_msi(max_at + 4, ctl, raw_addr, 0x4042);
                assert_eq!(
                    msi_capability(&over, &capabilities(&over).unwrap()),
                    Err(CapabilityError::MsiTruncated(max_at + 4))
                );
            }
        }
    }

    // Reserved MMC values 6 and 7 are refused.
    for mmc in [6u16, 7u16] {
        let cfg = make_msi(0x60, mmc << 1, 0xFEE0_0000, 0x41);
        assert_eq!(
            msi_capability(&cfg, &capabilities(&cfg).unwrap()),
            Err(CapabilityError::MsiReservedCount(0x60))
        );
    }

    // Duplicate MSI capability is refused.
    let mut dup = make_msi(0x50, 0, 0xFEE0_0000, 0x41);
    dup[0x51] = 0x70;
    dup[0x70] = CAP_MSI;
    assert_eq!(
        msi_capability(&dup, &capabilities(&dup).unwrap()),
        Err(CapabilityError::SecondMsi(0x70))
    );

    // Verify all CapabilityError::reason() strings for MSI additions.
    assert_eq!(CapabilityError::SecondMsi(0x70).reason(), "msi_second");
    assert_eq!(
        CapabilityError::MsiTruncated(0xF8).reason(),
        "msi_truncated"
    );
    assert_eq!(
        CapabilityError::MsiReservedCount(0x60).reason(),
        "msi_vectors"
    );

    // allocate_vectors boundary checks and atomic reverse rollback on mid-batch error.
    let mut released = Vec::new();
    let res = allocate_vectors::<4, Vec<u16>, u16, &'static str>(
        &mut released,
        4,
        4,
        |_, idx| {
            if idx == 3 {
                Err("pool_exhausted")
            } else {
                Ok(0x40 + idx as u16)
            }
        },
        |log, v| log.push(v),
    );
    assert_eq!(res, Err(VectorAllocError::Allocator("pool_exhausted")));
    assert_eq!(released, vec![0x42, 0x41, 0x40]);

    let mut unit_ctx = ();
    assert_eq!(
        allocate_vectors::<4, (), u16, ()>(&mut unit_ctx, 4, 0, |_, _| Ok(0), |_, _| {}),
        Err(VectorAllocError::ZeroRequested)
    );
    assert_eq!(
        allocate_vectors::<4, (), u16, ()>(&mut unit_ctx, 2, 3, |_, _| Ok(0), |_, _| {}),
        Err(VectorAllocError::ExceedsCapability {
            requested: 3,
            available: 2
        })
    );
    assert_eq!(
        allocate_vectors::<2, (), u16, ()>(&mut unit_ctx, 8, 3, |_, _| Ok(0), |_, _| {}),
        Err(VectorAllocError::ExceedsCapacity {
            requested: 3,
            capacity: 2
        })
    );
}

#[test]
fn frm10_capabilities_msi_and_msix_parsers_are_fuzz_clean() {
    // Deterministic xorshift64* PRNG fuzzing 16,384 adversarial 256-byte PCI configuration
    // spaces and randomized BAR layouts across capabilities(), msi_capability(), and
    // msix_placement(). Proves zero panics and structural postconditions on every Ok output.
    let mut state: u64 = 0xF05F_0010_C0DE_CAFE;
    let mut next_u64 = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    let mut ok_caps = 0usize;
    let mut err_caps = 0usize;
    let mut ok_msi = 0usize;
    let mut err_msi = 0usize;
    let mut ok_msix = 0usize;
    let mut err_msix = 0usize;

    for iter in 0..16_384usize {
        let mut cfg = [0u8; 256];
        for chunk in cfg.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&next_u64().to_le_bytes());
        }
        // Bias half the iterations toward enabling the capability list and planting
        // realistic MSI / MSI-X / cyclic / header-pointer structures so every error and
        // success branch gets dense exercise.
        if iter % 2 == 0 {
            cfg[0x06] |= 0x10;
            if iter % 4 == 0 {
                let first = (0x40 + ((next_u64() as u8) % 44) * 4) & 0xFC;
                cfg[0x34] = first;
                let mut cur = first;
                let hops = (next_u64() % 6) as usize;
                for h in 0..hops {
                    let id = match (next_u64() % 5) as u8 {
                        0 => CAP_MSI,
                        1 => 0x11,
                        2 => 0x09,
                        3 => 0x10,
                        _ => (next_u64() & 0xFF) as u8,
                    };
                    let nxt = if h + 1 == hops {
                        0
                    } else {
                        (next_u64() as u8) & 0xFC
                    };
                    cfg[usize::from(cur)] = id;
                    cfg[usize::from(cur) + 1] = nxt;
                    if iter % 8 == 0 && id == 0x11 && usize::from(cur) + 12 <= 256 {
                        // Seed plausible MSI-X control/table/pba fields so both valid
                        // placements and boundary overlap/outside faults get dense exercise.
                        let vec_ctl = (next_u64() as u16) & 0x001F;
                        cfg[usize::from(cur) + 2..usize::from(cur) + 4]
                            .copy_from_slice(&vec_ctl.to_le_bytes());
                        let tbar = (next_u64() as u32) % 6;
                        let pbar = (next_u64() as u32) % 6;
                        let toff = ((next_u64() as u32) & 0x07F8) | tbar;
                        let poff = (0x0800 | ((next_u64() as u32) & 0x07F8)) | pbar;
                        cfg[usize::from(cur) + 4..usize::from(cur) + 8]
                            .copy_from_slice(&toff.to_le_bytes());
                        cfg[usize::from(cur) + 8..usize::from(cur) + 12]
                            .copy_from_slice(&poff.to_le_bytes());
                    }
                    if nxt < 0x40 {
                        break;
                    }
                    cur = nxt;
                }
            }
        }

        // Build randomized BAR table (mix of absent, I/O, small and large memory BARs,
        // occasionally aliased).
        let mut bars = [None; 6];
        for (i, slot) in bars.iter_mut().enumerate() {
            let r = next_u64();
            if r & 3 != 0 {
                let len = 1u64 << (12 + (r >> 2) % 8);
                let base = if r & (1 << 10) != 0 {
                    0xFE00_0000 + (i as u64) * 0x0010_0000
                } else {
                    0xFE00_0000
                };
                *slot = Some(Bar {
                    memory: (r & (1 << 11)) != 0,
                    prefetchable: false,
                    base,
                    len,
                });
            }
        }

        match capabilities(&cfg) {
            Ok(caps) => {
                ok_caps += 1;
                assert!(caps.len() <= MAX_CAPABILITIES);
                let mut seen = BTreeSet::new();
                for (at, _) in caps.iter() {
                    assert!(at >= 0x40 && at % 4 == 0);
                    assert!(seen.insert(at));
                }
                match msi_capability(&cfg, &caps) {
                    Ok(Some(m)) => {
                        ok_msi += 1;
                        assert!(m.vectors.is_power_of_two() && m.vectors <= 32);
                        assert!(matches!(m.len, 12 | 16 | 20 | 24));
                        assert!(usize::from(m.at) + usize::from(m.len) <= 256);
                        assert_eq!(m.message_address & 0x3, 0);
                    }
                    Ok(None) => {}
                    Err(_) => err_msi += 1,
                }
                match msix_placement(&cfg, &caps, &bars) {
                    Ok(Some(x)) => {
                        ok_msix += 1;
                        assert!((1..=2048).contains(&x.vectors));
                        let tb = bars[usize::from(x.table.bar)].unwrap();
                        let pb = bars[usize::from(x.pba.bar)].unwrap();
                        assert!(tb.memory && pb.memory);
                        assert!(u64::from(x.table.offset) + u64::from(x.table.len) <= tb.len);
                        assert!(u64::from(x.pba.offset) + u64::from(x.pba.len) <= pb.len);
                        let ts = u128::from(tb.base) + u128::from(x.table.offset);
                        let te = ts + u128::from(x.table.len);
                        let ps = u128::from(pb.base) + u128::from(x.pba.offset);
                        let pe = ps + u128::from(x.pba.len);
                        assert!(te <= ps || pe <= ts);
                    }
                    Ok(None) => {}
                    Err(_) => err_msix += 1,
                }
            }
            Err(_) => err_caps += 1,
        }
    }

    // Ensure the fuzz corpus actually exercised both positive and negative paths of all 3 parsers.
    assert!(ok_caps > 1000 && err_caps > 1000, "{ok_caps}/{err_caps}");
    assert!(ok_msi > 100 && err_msi > 50, "{ok_msi}/{err_msi}");
    assert!(ok_msix > 10 && err_msix > 100, "{ok_msix}/{err_msix}");
}
