//! `NUC.19` transport (`fos-qyv5`): scenarios 23–28 of `docs/spec/virtio.md`
//! against a modern virtio-pci device model laid out as QEMU lays out its
//! virtio devices. The model checks every access against the virtio 1.2
//! §3.1.1 order and natural alignment. Simulated evidence only: it makes no
//! claim about QEMU itself or Frame's MMIO path.

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::Rights;
use fos_nucleus_region::virtio_pci::{
    Bar, CFG_COMMON, CFG_DEVICE, CFG_ISR, CFG_NOTIFY, CONFIG_TRIES, PciError, RESET_POLLS, Regs,
    Rings, STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FAILED, STATUS_FEATURES_OK,
    Width, Window, parse, verified,
};
use fos_nucleus_region::virtqueue_guard::{
    MsixWindow, TransportMode, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_RING_INDIRECT_DESC,
    VIRTIO_F_RING_PACKED, VIRTIO_F_VERSION_1, VirtioDeviceClass,
};

const BAR4: u64 = 0xFE00_0000;
const BAR1: u64 = 0xFEB0_0000;
const COMMON: u64 = BAR4;
const ISR: u64 = BAR4 + 0x1000;
const DEVICE: u64 = BAR4 + 0x2000;
const NOTIFY: u64 = BAR4 + 0x3000;
const MULT: u32 = 4;

const F_SEG_MAX: u64 = 1 << 2;
const F_FLUSH: u64 = 1 << 9;
const F_MQ: u64 = 1 << 12;
const F_DISCARD: u64 = 1 << 13;
const F_EVENT_IDX: u64 = 1 << 29;
const OFFERED: u64 = VIRTIO_F_VERSION_1
    | VIRTIO_F_ACCESS_PLATFORM
    | VIRTIO_F_RING_INDIRECT_DESC
    | VIRTIO_F_RING_PACKED
    | F_EVENT_IDX
    | F_SEG_MAX
    | F_FLUSH
    | F_MQ
    | F_DISCARD;

fn bars() -> [Option<Bar>; 6] {
    let mut b = [None; 6];
    // The legacy I/O BAR of a transitional device: never touched.
    b[0] = Some(Bar {
        base: 0xC000,
        len: 0x40,
        memory: false,
    });
    b[1] = Some(Bar {
        base: BAR1,
        len: 0x1000,
        memory: true,
    });
    b[4] = Some(Bar {
        base: BAR4,
        len: 0x4000,
        memory: true,
    });
    b
}

fn vendor_cap(kind: u8, bar: u8, offset: u32, len: u32, extra: Option<u32>) -> Vec<u8> {
    let cap_len = if extra.is_some() { 20 } else { 16 };
    let mut c = vec![0x09, 0, cap_len, kind, bar, 0, 0, 0];
    c.extend(offset.to_le_bytes());
    c.extend(len.to_le_bytes());
    if let Some(word) = extra {
        c.extend(word.to_le_bytes());
    }
    c
}

/// MSI-X with its table at BAR1 + 0 and its PBA at BAR1 + 0x800.
fn msix_cap(vectors: u16) -> Vec<u8> {
    let mut c = vec![0x11, 0];
    c.extend((vectors - 1).to_le_bytes());
    c.extend(1u32.to_le_bytes());
    c.extend((0x800u32 | 1).to_le_bytes());
    c
}

/// QEMU's modern layout: MSI-X, then common, ISR, device and notify windows
/// 4 KiB apart in one 16 KiB BAR, then the `PCI_CFG` capability.
fn qemu_caps() -> Vec<Vec<u8>> {
    vec![
        msix_cap(3),
        vendor_cap(1, 4, 0, 0x1000, None),
        vendor_cap(3, 4, 0x1000, 0x1000, None),
        vendor_cap(4, 4, 0x2000, 0x1000, None),
        vendor_cap(2, 4, 0x3000, 0x1000, Some(MULT)),
        vendor_cap(5, 0, 0, 0, Some(0)),
    ]
}

/// Configuration space with `caps` chained from 0x40, dword aligned.
fn config(device: u16, revision: u8, caps: &[Vec<u8>]) -> Vec<u8> {
    let mut c = vec![0u8; 256];
    c[0..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
    c[2..4].copy_from_slice(&device.to_le_bytes());
    c[6] = 0x10;
    c[8] = revision;
    let mut at = 0x40;
    let mut prev: Option<usize> = None;
    for cap in caps {
        match prev {
            None => c[0x34] = at as u8,
            Some(p) => c[p + 1] = at as u8,
        }
        c[at..at + cap.len()].copy_from_slice(cap);
        c[at + 1] = 0;
        prev = Some(at);
        at = (at + cap.len() + 3) & !3;
    }
    c
}

/// Offset of the `n`th capability `config` chained.
fn cap_at(c: &[u8], n: usize) -> usize {
    let mut at = usize::from(c[0x34]);
    for _ in 0..n {
        at = usize::from(c[at + 1]);
    }
    at
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Queue {
    max: u16,
    size: u16,
    enable: u16,
    notify_off: u16,
    desc: u64,
    driver: u64,
    device: u64,
}

#[derive(Default)]
struct Faults {
    reset_reads: u32,
    reset_stuck: bool,
    refuse_features_ok: bool,
    drop_ack: u64,
    needs_reset: bool,
    churn: u32,
    keep_enabled: bool,
}

/// A modern virtio-blk function. Hostile behaviour comes only from `faults`.
struct Dev {
    status: u8,
    resetting: Option<u32>,
    reset_done: bool,
    offered: u64,
    dfsel: u32,
    drsel: u32,
    driver: [u32; 2],
    wrote_features: bool,
    acked: Option<u64>,
    qsel: u16,
    queues: Vec<Queue>,
    generation: u8,
    capacity: u64,
    faults: Faults,
    violations: Vec<String>,
}

impl Dev {
    fn new(offered: u64) -> Self {
        let queue = |max, notify_off| Queue {
            max,
            size: max,
            notify_off,
            ..Queue::default()
        };
        Self {
            status: 0,
            resetting: None,
            reset_done: false,
            offered,
            dfsel: 0,
            drsel: 0,
            driver: [0; 2],
            wrote_features: false,
            acked: None,
            qsel: 0,
            queues: vec![queue(256, 0), queue(256, 1), queue(0, 2)],
            generation: 0,
            capacity: 0x20_0000,
            faults: Faults::default(),
            violations: Vec::new(),
        }
    }

    fn violation(&mut self, what: String) {
        self.violations.push(what);
    }

    fn finish_reset(&mut self) {
        self.status = 0;
        self.resetting = None;
        self.reset_done = true;
        self.driver = [0; 2];
        self.wrote_features = false;
        self.acked = None;
        let keep = self.faults.keep_enabled;
        for q in &mut self.queues {
            (q.size, q.desc, q.driver, q.device) = (q.max, 0, 0, 0);
            if !keep {
                q.enable = 0;
            }
        }
    }

    fn queue(&mut self) -> Option<&mut Queue> {
        self.queues.get_mut(usize::from(self.qsel))
    }

    fn needs_features_ok(&mut self, what: &str) {
        if self.status & STATUS_FEATURES_OK == 0 {
            self.violation(format!("{what} before FEATURES_OK"));
        }
    }

    fn read_status(&mut self) -> u32 {
        if let Some(left) = self.resetting {
            if left == 0 {
                self.finish_reset();
                return 0;
            }
            if !self.faults.reset_stuck {
                self.resetting = Some(left - 1);
            }
            return u32::from(self.status | STATUS_ACKNOWLEDGE);
        }
        let mut s = self.status;
        if self.faults.needs_reset && s & STATUS_DRIVER_OK != 0 {
            s |= 0x40;
        }
        u32::from(s)
    }

    fn write_status(&mut self, v: u8) {
        if v == 0 {
            self.resetting = Some(self.faults.reset_reads);
            return;
        }
        if !self.reset_done || self.resetting.is_some() {
            self.violation(format!("status {v:#x} before reset completed"));
        }
        if v & self.status != self.status {
            self.violation(format!("status {v:#x} clears bits of {:#x}", self.status));
        }
        let mut v = v;
        let added = v & !self.status;
        if added & STATUS_DRIVER != 0 && v & STATUS_ACKNOWLEDGE == 0 {
            self.violation("DRIVER without ACKNOWLEDGE".into());
        }
        if added & STATUS_FEATURES_OK != 0 {
            if !self.wrote_features {
                self.violation("FEATURES_OK before the acknowledgement".into());
            }
            let ack = u64::from(self.driver[0]) | (u64::from(self.driver[1]) << 32);
            if self.faults.refuse_features_ok || ack & !self.offered != 0 {
                v &= !STATUS_FEATURES_OK;
            } else {
                self.acked = Some(ack);
            }
        }
        if added & STATUS_DRIVER_OK != 0 && v & STATUS_FEATURES_OK == 0 {
            self.violation("DRIVER_OK without FEATURES_OK".into());
        }
        self.status = v;
    }

    fn common_read(&mut self, off: u64) -> (Width, u32) {
        match off {
            0x04 => {
                let half = match self.dfsel {
                    0 => self.offered as u32,
                    1 => (self.offered >> 32) as u32,
                    _ => 0,
                };
                (Width::B4, half)
            }
            0x0C => {
                let sel = (self.drsel & 1) as usize;
                let drop = (self.faults.drop_ack >> (32 * sel)) as u32;
                (Width::B4, self.driver[sel] & !drop)
            }
            0x12 => (Width::B2, self.queues.len() as u32),
            0x14 => (Width::B1, self.read_status()),
            0x15 => (Width::B1, u32::from(self.generation)),
            0x18 => (Width::B2, self.queue().map_or(0, |q| u32::from(q.size))),
            0x1C => (Width::B2, self.queue().map_or(0, |q| u32::from(q.enable))),
            0x1E => (
                Width::B2,
                self.queue().map_or(0, |q| u32::from(q.notify_off)),
            ),
            _ => {
                self.violation(format!("read of common {off:#x}"));
                (Width::B4, 0)
            }
        }
    }

    fn common_write(&mut self, off: u64, v: u32) -> Width {
        if !self.reset_done && off != 0x14 {
            self.violation(format!("write to common {off:#x} before reset"));
        }
        match off {
            0x00 => {
                self.dfsel = v;
                Width::B4
            }
            0x08 => {
                self.drsel = v;
                Width::B4
            }
            0x0C => {
                if self.status & STATUS_DRIVER == 0 {
                    self.violation("acknowledgement before DRIVER".into());
                }
                if self.status & STATUS_FEATURES_OK != 0 {
                    self.violation("acknowledgement after FEATURES_OK".into());
                }
                self.driver[(self.drsel & 1) as usize] = v;
                self.wrote_features = true;
                Width::B4
            }
            0x14 => {
                self.write_status(v as u8);
                Width::B1
            }
            0x16 => {
                self.qsel = v as u16;
                Width::B2
            }
            0x18 | 0x1C => {
                self.needs_features_ok("queue setup");
                let enable = off == 0x1C;
                let size_ok = |q: &Queue| v != 0 && v <= u32::from(q.max) && v.is_power_of_two();
                match self.queue() {
                    Some(q) if enable => q.enable = v as u16,
                    Some(q) if size_ok(q) => q.size = v as u16,
                    _ => self.violation(format!("bad queue write {off:#x}={v}")),
                }
                Width::B2
            }
            0x20..=0x37 => {
                self.needs_features_ok("queue address");
                let high = off % 8 == 4;
                let Some(q) = self.queue() else {
                    self.violation("address for an absent queue".into());
                    return Width::B4;
                };
                let field = match off & !7 {
                    0x20 => &mut q.desc,
                    0x28 => &mut q.driver,
                    _ => &mut q.device,
                };
                *field = if high {
                    (*field & 0xFFFF_FFFF) | (u64::from(v) << 32)
                } else {
                    (*field & !0xFFFF_FFFF) | u64::from(v)
                };
                Width::B4
            }
            _ => {
                self.violation(format!("write to read-only or unknown common {off:#x}"));
                Width::B4
            }
        }
    }

    /// Capacity at device offset 0; every read may change it (`churn`).
    fn config_read(&mut self, off: u64, width: Width) -> u32 {
        let bytes = self.capacity.to_le_bytes();
        let mut v = 0u32;
        for i in 0..width.bytes() {
            let byte = bytes.get((off + i) as usize).copied().unwrap_or(0);
            v |= u32::from(byte) << (8 * i);
        }
        if self.faults.churn > 0 {
            self.faults.churn -= 1;
            self.capacity += 1;
            self.generation = self.generation.wrapping_add(1);
        }
        v
    }
}

impl Regs for Dev {
    fn read(&mut self, pa: u64, width: Width) -> u32 {
        if !pa.is_multiple_of(width.bytes()) {
            self.violation(format!("misaligned read at {pa:#x}"));
        }
        if (COMMON..COMMON + 0x38).contains(&pa) {
            let (want, v) = self.common_read(pa - COMMON);
            if want != width {
                self.violation(format!("{width:?} read of common {:#x}", pa - COMMON));
            }
            v
        } else if (DEVICE..DEVICE + 0x1000).contains(&pa) {
            self.config_read(pa - DEVICE, width)
        } else {
            self.violation(format!("read outside the control windows at {pa:#x}"));
            0
        }
    }

    fn write(&mut self, pa: u64, width: Width, value: u32) {
        if !pa.is_multiple_of(width.bytes()) {
            self.violation(format!("misaligned write at {pa:#x}"));
        }
        if (COMMON..COMMON + 0x38).contains(&pa) {
            let want = self.common_write(pa - COMMON, value);
            if want != width {
                self.violation(format!("{width:?} write of common {:#x}", pa - COMMON));
            }
        } else {
            self.violation(format!("write outside common at {pa:#x}"));
        }
    }
}

fn rings(page: u64) -> Rings {
    Rings {
        desc: page << 12,
        driver: (page + 1) << 12,
        device: (page + 2) << 12,
    }
}

#[test]
fn nuc19_transport_parses_qemu_layout_and_refuses_hostile_capabilities() {
    let good = config(0x1042, 1, &qemu_caps());
    let layout = parse(&good, &bars()).unwrap();
    assert_eq!(layout.class, VirtioDeviceClass::Block);
    assert_eq!(
        layout.common,
        Window {
            pa: COMMON,
            len: 0x1000
        }
    );
    assert_eq!(
        layout.isr,
        Window {
            pa: ISR,
            len: 0x1000
        }
    );
    assert_eq!(
        layout.device,
        Some(Window {
            pa: DEVICE,
            len: 0x1000
        })
    );
    assert_eq!(
        (layout.notify, layout.notify_multiplier),
        (
            Window {
                pa: NOTIFY,
                len: 0x1000
            },
            MULT
        )
    );
    let msix = MsixWindow {
        table_pa: BAR1,
        table_len: 48,
        pba_pa: BAR1 + 0x800,
        pba_len: 8,
    };
    assert_eq!(layout.msix, Some(msix));
    assert_eq!(layout.pci_cfg, Some(cap_at(&good, 5)));
    let protected: Vec<u64> = layout.protected().iter().map(|w| w.pa).collect();
    assert_eq!(protected, vec![BAR1, BAR1 + 0x800, COMMON, ISR, DEVICE]);
    // A transitional block device is driven through the same modern windows.
    assert_eq!(
        parse(&config(0x1001, 0, &qemu_caps()), &bars())
            .unwrap()
            .common,
        layout.common
    );
    // A later common window is an alias: protected, never preferred.
    let mut aliased = qemu_caps();
    aliased.push(vendor_cap(1, 1, 0xC00, 0x100, None));
    let alias = parse(&config(0x1042, 1, &aliased), &bars()).unwrap();
    assert_eq!(alias.common, layout.common);
    assert_eq!(
        alias.protected().last(),
        Some(&Window {
            pa: BAR1 + 0xC00,
            len: 0x100
        })
    );

    let with = |i: usize, cap: Vec<u8>| {
        let mut caps = qemu_caps();
        caps[i] = cap;
        config(0x1042, 1, &caps)
    };
    let mut looped = good.clone();
    let last = cap_at(&good, 5);
    looped[last + 1] = 0x40;
    let mut low = good.clone();
    low[cap_at(&good, 2) + 1] = 0x20;
    let mut no_list = good.clone();
    no_list[6] = 0;
    let mut not_virtio = good.clone();
    not_virtio[0..2].copy_from_slice(&0x8086u16.to_le_bytes());
    let mut short_cap = qemu_caps();
    short_cap[1][2] = 12;
    let mut too_many: Vec<Vec<u8>> = (0..8).map(|_| msix_cap(1)).collect();
    too_many.push(vendor_cap(1, 4, 0, 0x1000, None));
    let notify_at = cap_at(&good, 4);
    type Case = (&'static str, Vec<u8>, PciError);
    let cases: [Case; 24] = [
        ("not virtio", not_virtio, PciError::NotVirtio),
        (
            "9p is uncovered",
            config(0x1049, 1, &qemu_caps()),
            PciError::Uncovered(0x1049),
        ),
        (
            "balloon is uncovered",
            config(0x1002, 0, &qemu_caps()),
            PciError::Uncovered(0x1002),
        ),
        (
            "modern ID, revision 0",
            config(0x1042, 0, &qemu_caps()),
            PciError::NotModern,
        ),
        ("no capability list", no_list, PciError::NoCapabilities),
        ("capability loop", looped, PciError::CapabilityLoop),
        (
            "pointer into the header",
            low,
            PciError::CapabilityTruncated(0x20),
        ),
        (
            "notify cut off",
            good[..notify_at + 12].to_vec(),
            PciError::CapabilityTruncated(notify_at),
        ),
        (
            "short capability",
            config(0x1042, 1, &short_cap),
            PciError::CapabilityTruncated(cap_at(&good, 1)),
        ),
        (
            "BAR index 6",
            with(1, vendor_cap(1, 6, 0, 0x1000, None)),
            PciError::BadBar(6),
        ),
        (
            "absent BAR",
            with(1, vendor_cap(1, 2, 0, 0x1000, None)),
            PciError::BadBar(2),
        ),
        (
            "I/O BAR",
            with(1, vendor_cap(1, 0, 0, 0x40, None)),
            PciError::IoBar(0),
        ),
        (
            "window past its BAR",
            with(3, vendor_cap(4, 4, 0x3800, 0x1000, None)),
            PciError::OutsideBar(4),
        ),
        (
            "wrapping window",
            with(3, vendor_cap(4, 4, u32::MAX, u32::MAX, None)),
            PciError::OutsideBar(4),
        ),
        (
            "short common",
            with(1, vendor_cap(1, 4, 0, 0x30, None)),
            PciError::ShortWindow(CFG_COMMON),
        ),
        (
            "short notify",
            with(4, vendor_cap(2, 4, 0x3000, 1, Some(4))),
            PciError::ShortWindow(CFG_NOTIFY),
        ),
        (
            "no common",
            with(1, vec![0x01, 0, 0, 0]),
            PciError::Missing(CFG_COMMON),
        ),
        (
            "no notify",
            with(4, vec![0x01, 0, 0, 0]),
            PciError::Missing(CFG_NOTIFY),
        ),
        (
            "MSI-X table past BAR",
            with(0, msix_cap(300)),
            PciError::OutsideBar(1),
        ),
        (
            "too many windows",
            config(0x1042, 1, &too_many),
            PciError::TooManyWindows,
        ),
        // Control windows reaching the MSI-X table (BAR1 + 0, 48 bytes) or
        // PBA (BAR1 + 0x800, 8 bytes), each by as little as one byte.
        (
            "notify over the table",
            with(4, vendor_cap(2, 1, 0x2F, 0x100, Some(MULT))),
            PciError::OverlapsMsix(CFG_NOTIFY),
        ),
        (
            "common over the PBA",
            with(1, vendor_cap(1, 1, 0x7C8, 0x40, None)),
            PciError::OverlapsMsix(CFG_COMMON),
        ),
        (
            "ISR on the PBA's last byte",
            with(2, vendor_cap(3, 1, 0x807, 1, None)),
            PciError::OverlapsMsix(CFG_ISR),
        ),
        (
            "device inside the table",
            with(3, vendor_cap(4, 1, 0, 0x10, None)),
            PciError::OverlapsMsix(CFG_DEVICE),
        ),
    ];
    for (name, bytes, want) in cases {
        assert_eq!(parse(&bytes, &bars()).err(), Some(want), "{name}");
    }
}

#[test]
fn nuc19_transport_start_follows_virtio_order() {
    let layout = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    let mut dev = Dev::new(OFFERED);
    // A device mid-use, slow to reset.
    dev.status = 0x0F;
    dev.reset_done = true;
    dev.faults.reset_reads = 5;
    let mut started = layout.start(&mut dev, u64::MAX).unwrap();
    let want = OFFERED & verified(VirtioDeviceClass::Block);
    assert_eq!(started.features, want);
    assert_eq!(
        want,
        VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | F_SEG_MAX | F_FLUSH
    );
    assert_eq!(
        dev.acked,
        Some(want),
        "the device latched exactly the acknowledgement"
    );
    let notify0 = started.setup_queue(&mut dev, 0, 128, rings(0x100)).unwrap();
    let notify1 = started.setup_queue(&mut dev, 1, 256, rings(0x200)).unwrap();
    assert_eq!((notify0, notify1), (NOTIFY, NOTIFY + u64::from(MULT)));
    started.driver_ok(&mut dev).unwrap();
    let running = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK;
    assert_eq!((dev.status, started.status()), (running, running));
    let r = rings(0x100);
    let q0 = Queue {
        max: 256,
        size: 128,
        enable: 1,
        notify_off: 0,
        desc: r.desc,
        driver: r.driver,
        device: r.device,
    };
    assert_eq!(dev.queues[0], q0);
    assert_eq!(dev.violations, Vec::<String>::new());
    // The driver's own request narrows the acknowledgement further.
    let mut narrow = Dev::new(OFFERED);
    let s = layout
        .start(&mut narrow, VIRTIO_F_VERSION_1 | F_FLUSH | F_DISCARD)
        .unwrap();
    assert_eq!(
        (s.features, narrow.acked),
        (
            VIRTIO_F_VERSION_1 | F_FLUSH,
            Some(VIRTIO_F_VERSION_1 | F_FLUSH)
        )
    );
    assert_eq!(narrow.violations, Vec::<String>::new());
}

#[test]
fn nuc19_transport_hostile_device_ends_failed() {
    let layout = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    // Reset that never completes: refused before the sequence begins.
    let mut stuck = Dev::new(OFFERED);
    stuck.faults.reset_stuck = true;
    stuck.faults.reset_reads = 1;
    assert_eq!(
        layout.start(&mut stuck, u64::MAX).err(),
        Some(PciError::ResetTimeout)
    );
    assert_eq!(stuck.status & (STATUS_ACKNOWLEDGE | STATUS_FAILED), 0);
    let mut slow = Dev::new(OFFERED);
    slow.faults.reset_reads = RESET_POLLS - 1;
    assert!(
        layout.start(&mut slow, u64::MAX).is_ok(),
        "the bound is the poll count"
    );

    type Start = (&'static str, fn(&mut Dev), PciError);
    let starts: [Start; 3] = [
        (
            "no VERSION_1",
            |d| d.offered &= !VIRTIO_F_VERSION_1,
            PciError::MissingVersion1,
        ),
        (
            "a dropped acknowledged bit",
            |d| d.faults.drop_ack = F_FLUSH,
            PciError::FeatureReadback {
                wrote: VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | F_SEG_MAX | F_FLUSH,
                read: VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | F_SEG_MAX,
            },
        ),
        (
            "FEATURES_OK refused",
            |d| d.faults.refuse_features_ok = true,
            PciError::FeaturesRejected,
        ),
    ];
    for (name, inject, want) in starts {
        let mut dev = Dev::new(OFFERED);
        inject(&mut dev);
        assert_eq!(layout.start(&mut dev, u64::MAX).err(), Some(want), "{name}");
        assert_ne!(dev.status & STATUS_FAILED, 0, "{name}: FAILED written");
        assert_eq!(dev.acked, None, "{name}");
        assert_eq!(dev.violations, Vec::<String>::new(), "{name}");
    }

    type Setup = (&'static str, fn(&mut Dev), u16, u16, Rings, PciError);
    let r = rings(0x100);
    let setups: [Setup; 7] = [
        (
            "index past num_queues",
            |_| {},
            5,
            64,
            r,
            PciError::QueueUnavailable(5),
        ),
        (
            "queue with no slots",
            |_| {},
            2,
            64,
            r,
            PciError::QueueUnavailable(2),
        ),
        (
            "size not a power of two",
            |_| {},
            0,
            96,
            r,
            PciError::QueueSize {
                asked: 96,
                max: 256,
            },
        ),
        (
            "size past the maximum",
            |_| {},
            0,
            512,
            r,
            PciError::QueueSize {
                asked: 512,
                max: 256,
            },
        ),
        (
            "misaligned descriptors",
            |_| {},
            0,
            64,
            Rings {
                desc: r.desc + 8,
                ..r
            },
            PciError::Misaligned,
        ),
        (
            "still enabled after reset",
            |d| {
                d.faults.keep_enabled = true;
                d.queues[0].enable = 1;
            },
            0,
            64,
            r,
            PciError::QueueEnabled(0),
        ),
        (
            "notify past the window",
            |d| d.queues[1].notify_off = 0x400,
            1,
            64,
            r,
            PciError::NotifyOutsideWindow(0x1000),
        ),
    ];
    for (name, inject, index, size, rings, want) in setups {
        let mut dev = Dev::new(OFFERED);
        inject(&mut dev);
        let mut started = layout.start(&mut dev, u64::MAX).unwrap();
        let got = started.setup_queue(&mut dev, index, size, rings);
        assert_eq!(got.err(), Some(want), "{name}");
        assert_ne!(dev.status & STATUS_FAILED, 0, "{name}: FAILED written");
        // Nothing more on this start.
        assert_eq!(
            started.setup_queue(&mut dev, 0, 64, rings).err(),
            Some(PciError::Failed)
        );
        assert_eq!(started.driver_ok(&mut dev).err(), Some(PciError::Failed));
        assert_eq!(started.guard(&mut dev, false).err(), Some(PciError::Failed));
        assert_eq!(dev.violations, Vec::<String>::new(), "{name}");
    }

    let mut dev = Dev::new(OFFERED);
    dev.faults.needs_reset = true;
    let mut started = layout.start(&mut dev, u64::MAX).unwrap();
    started.setup_queue(&mut dev, 0, 64, rings(0x100)).unwrap();
    assert_eq!(
        started.driver_ok(&mut dev).err(),
        Some(PciError::NeedsReset)
    );
    assert_ne!(dev.status & STATUS_FAILED, 0);
    // The next start begins with reset and succeeds.
    dev.faults.needs_reset = false;
    assert!(layout.start(&mut dev, u64::MAX).is_ok());
    assert_eq!(dev.violations, Vec::<String>::new());
}

#[test]
fn nuc19_transport_config_snapshot_is_consistent() {
    let layout = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    let mut dev = Dev::new(OFFERED);
    let started = layout.start(&mut dev, u64::MAX).unwrap();
    // The capacity crosses a 32-bit boundary while its halves are read: a
    // snapshot without the generation check would be 0x1_FFFF_FFFF.
    dev.capacity = 0xFFFF_FFFF;
    dev.faults.churn = 2;
    let halves = [(0, Width::B4), (4, Width::B4)];
    let mut out = [0u32; 2];
    started.read_config(&mut dev, &halves, &mut out).unwrap();
    let got = u64::from(out[0]) | (u64::from(out[1]) << 32);
    assert_eq!((got, dev.capacity), (0x1_0000_0001, 0x1_0000_0001));
    // A device that changes on every read is refused after the bound, and
    // the refusal changes nothing.
    dev.faults.churn = u32::MAX;
    let before = dev.status;
    let got = started.read_config(&mut dev, &halves, &mut out);
    assert_eq!(got, Err(PciError::ConfigUnstable));
    assert_eq!(u32::MAX - dev.faults.churn, 2 * CONFIG_TRIES);
    assert_eq!(dev.status, before);
    dev.faults.churn = 0;
    for (fields, len) in [
        (&[(0x1000u64, Width::B4)][..], 1),
        (&[(2, Width::B4)][..], 1),
        (&[(0x0FFE, Width::B4)][..], 1),
        (&halves[..], 1),
    ] {
        let mut out = vec![0u32; len];
        let got = started.read_config(&mut dev, fields, &mut out);
        assert_eq!(got, Err(PciError::ConfigOutsideWindow), "{fields:?}");
    }
    // Entropy has no device window.
    let mut rng_caps = qemu_caps();
    rng_caps.remove(3);
    let rng = parse(&config(0x1044, 1, &rng_caps), &bars()).unwrap();
    assert_eq!(rng.device, None);
    let mut rdev = Dev::new(VIRTIO_F_VERSION_1);
    let s = rng.start(&mut rdev, u64::MAX).unwrap();
    assert_eq!(
        s.read_config(&mut rdev, &[(0, Width::B1)], &mut [0]),
        Err(PciError::ConfigOutsideWindow)
    );
    assert_eq!(dev.violations, Vec::<String>::new());
}

#[test]
fn nuc19_transport_delegation_respects_both_granules() {
    let layout = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    // The notify window has a 4 KiB page of its own, but its 16 KiB page
    // also holds the common, ISR and device windows.
    assert!(layout.delegable(NOTIFY, 0x1000, 4096));
    assert!(!layout.delegable(NOTIFY, 0x1000, 16384));
    for (name, pa, len) in [
        ("common", COMMON, 0x38),
        ("ISR", ISR, 1),
        ("device", DEVICE + 0x10, 4),
        ("MSI-X table", BAR1, 48),
        ("PBA", BAR1 + 0x800, 8),
        ("a window ending in the table's page", BAR1 - 0x10, 0x20),
    ] {
        assert!(!layout.delegable(pa, len, 4096), "{name}");
        assert!(!layout.delegable(pa, len, 16384), "{name}");
    }
    // Unrelated memory is delegable at both granules; nonsense is not.
    assert!(layout.delegable(0xFE10_0000, 0x1000, 16384));
    assert!(!layout.delegable(0xFE10_0000, 0, 4096));
    assert!(!layout.delegable(0xFE10_0000, 0x1000, 1000));
    assert!(!layout.delegable(0xFE10_0000, 0x1000, 2048));
    assert!(!layout.delegable(u64::MAX - 0x10, 0x100, 4096));
    // With the notify window alone in a 16 KiB-aligned BAR it is delegable
    // at both granules.
    let mut split = bars();
    split[2] = Some(Bar {
        base: 0xFD00_0000,
        len: 0x4000,
        memory: true,
    });
    let mut caps = qemu_caps();
    caps[4] = vendor_cap(2, 2, 0, 0x4000, Some(MULT));
    let apart = parse(&config(0x1042, 1, &caps), &split).unwrap();
    assert!(apart.delegable(0xFD00_0000, 0x4000, 16384));
}

#[test]
fn nuc19_transport_feeds_the_guard() {
    let layout = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    let mut dev = Dev::new(OFFERED);
    let mut started = layout.start(&mut dev, u64::MAX).unwrap();
    assert_ne!(started.features & VIRTIO_F_ACCESS_PLATFORM, 0);
    let translated = started.guard(&mut dev, true).unwrap();
    assert_eq!(translated.mode(), TransportMode::TranslatedIommu);
    let mut guard = started.guard(&mut dev, false).unwrap();
    assert_eq!(guard.mode(), TransportMode::GuardedSplit);
    assert_eq!(guard.negotiated_features(), started.features);
    // The guard owns the rings; the transport programs exactly its frames.
    let mut budget = AllocBudget::unlimited();
    let rw = Rights::READ.union(Rights::WRITE);
    for (handle, pfn) in [(1u64, 0x300u64), (2, 0x301), (3, 0x302)] {
        guard
            .register_buffer(handle, pfn, 4096, rw, false, false, &mut budget)
            .unwrap();
    }
    guard
        .create_guarded_queue(0, 128, 1, 2, 3, &mut budget)
        .unwrap();
    let q = guard.queue(0).unwrap();
    let rings = Rings {
        desc: q.desc_pfn << 12,
        driver: q.avail_pfn << 12,
        device: q.used_pfn << 12,
    };
    started.setup_queue(&mut dev, 0, q.size, rings).unwrap();
    started.driver_ok(&mut dev).unwrap();
    assert_eq!((dev.queues[0].desc, dev.queues[0].size), (0x300 << 12, 128));
    assert_eq!(dev.violations, Vec::<String>::new());
    // Without ACCESS_PLATFORM the guard stays in guarded mode even over an
    // enforcing backend.
    let mut plain = Dev::new(OFFERED);
    let s = layout.start(&mut plain, !VIRTIO_F_ACCESS_PLATFORM).unwrap();
    assert_eq!(
        s.guard(&mut plain, true).unwrap().mode(),
        TransportMode::GuardedSplit
    );
    // Without MSI-X the guard cannot exclude the table: refused.
    let mut caps = qemu_caps();
    caps.remove(0);
    let bare = parse(&config(0x1042, 1, &caps), &bars()).unwrap();
    let mut bdev = Dev::new(OFFERED);
    let s = bare.start(&mut bdev, u64::MAX).unwrap();
    assert_eq!(s.guard(&mut bdev, false).err(), Some(PciError::NoMsix));
}

/// `fos-rl8q`: a doorbell sharing the MSI-X table's page parses, but is never
/// delegable at either granule: only Nucleus rings it. One byte lower it would
/// overlap the table, and the layout is refused.
#[test]
fn nuc19_transport_doorbell_beside_msix_is_never_delegated() {
    let mut caps = qemu_caps();
    // The three-vector table ends at BAR1 + 0x30; the doorbell starts there.
    caps[4] = vendor_cap(2, 1, 0x30, 0x100, Some(MULT));
    // Every other window touching a table or PBA edge is accepted too.
    caps[2] = vendor_cap(3, 1, 0x808, 1, None);
    caps[3] = vendor_cap(4, 1, 0x7F0, 0x10, None);
    let layout = parse(&config(0x1042, 1, &caps), &bars()).unwrap();
    assert_eq!(
        layout.notify,
        Window {
            pa: BAR1 + 0x30,
            len: 0x100,
        }
    );
    for granule in [4096, 16384] {
        assert!(!layout.delegable(layout.notify.pa, layout.notify.len, granule));
    }
    // The control: QEMU's own doorbell, alone in its page, is delegable.
    let qemu = parse(&config(0x1042, 1, &qemu_caps()), &bars()).unwrap();
    assert!(qemu.delegable(qemu.notify.pa, qemu.notify.len, 4096));
    // Nucleus still programs the queue and learns the doorbell address,
    // which lies past the table in the shared page.
    let mut dev = Dev::new(OFFERED);
    let mut started = layout.start(&mut dev, u64::MAX).unwrap();
    let doorbell = started.setup_queue(&mut dev, 1, 256, rings(0x400)).unwrap();
    assert_eq!(doorbell, BAR1 + 0x30 + u64::from(MULT));
    assert_eq!(dev.violations, Vec::<String>::new());
    // The table and PBA themselves stay protected at both granules.
    for granule in [4096, 16384] {
        assert!(!layout.delegable(BAR1, 0x30, granule));
        assert!(!layout.delegable(BAR1 + 0x800, 8, granule));
    }

    // Regression (virtio_pci): read_config rejects u64-overflowing offsets without wrapping device.pa.
    let mut out = [0u32; 1];
    assert_eq!(
        started.read_config(&mut dev, &[(u64::MAX, Width::B1)], &mut out),
        Err(PciError::ConfigOutsideWindow)
    );
    assert_eq!(
        started.read_config(&mut dev, &[(u64::MAX - 3, Width::B4)], &mut out),
        Err(PciError::ConfigOutsideWindow)
    );

    // Regression (drv_framework): unclaimed/quarantined DMA alloc and crash guards, plus
    // topology-change-during-quarantine preserves isolation-group closure and retires both peers.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::drv_framework::{DmaDir, DriverFramework, DrvError, SlotOwner};

        let mut alloc = AllocBudget::unlimited();
        let mut fw = DriverFramework::new();
        fw.discover_function(10, 0x0200, 1, 7, true, 2, &mut alloc)
            .unwrap();
        fw.discover_function(11, 0x0201, 1, 7, true, 2, &mut alloc)
            .unwrap();
        // Unclaimed function cannot allocate DMA slots or be crashed/quarantined.
        assert_eq!(
            fw.alloc_dma_slot(1, 10, 0x100, &mut alloc),
            Err(DrvError::SlotOwnershipViolation)
        );
        assert_eq!(
            fw.crash_and_quarantine(10, &mut alloc),
            Err(DrvError::InvalidConfig)
        );

        let tg1 = fw.topology_gen();
        fw.admit_isolation_group(&[10, 11], tg1).unwrap();
        fw.alloc_dma_slot(10, 10, 0x100, &mut alloc).unwrap();
        fw.alloc_dma_slot(11, 11, 0x200, &mut alloc).unwrap();
        fw.sync_for_device(10, 10, DmaDir::ToDevice).unwrap();
        fw.sync_for_device(11, 11, DmaDir::FromDevice).unwrap();

        let _ = fw.crash_and_quarantine(10, &mut alloc).unwrap();
        // Already-quarantined function refuses duplicate crash or new DMA slot allocation.
        assert_eq!(
            fw.crash_and_quarantine(10, &mut alloc),
            Err(DrvError::RetirementNotProven)
        );
        assert_eq!(
            fw.alloc_dma_slot(12, 10, 0x300, &mut alloc),
            Err(DrvError::SlotOwnershipViolation)
        );

        // Topology change while quarantined: reset MUST retire BOTH peers, clear quarantine
        // without splitting the isolation group or restoring bus_mastering, and return TopologyStale!
        let tg2 = fw.on_topology_change();
        assert_eq!(
            fw.trusted_reset_and_restore_routing(10, true, true, true, true, true, &mut alloc),
            Err(DrvError::TopologyStale)
        );
        fw.release_quarantined_slot(10).unwrap();
        fw.release_quarantined_slot(11).unwrap();
        assert_eq!(fw.dma_slot(10).unwrap().owner, SlotOwner::Allocator);
        assert_eq!(fw.dma_slot(11).unwrap().owner, SlotOwner::Allocator);
        assert!(!fw.function(10).unwrap().bus_mastering);
        assert!(!fw.function(11).unwrap().bus_mastering);
        assert_eq!(fw.function(10).unwrap().domain_id, None);
        assert_eq!(fw.function(11).unwrap().domain_id, None);
        fw.verify_invariants().unwrap();
        // Re-admission under new topology_gen now succeeds cleanly across both functions.
        fw.admit_isolation_group(&[10, 11], tg2).unwrap();
        fw.verify_invariants().unwrap();
    }

    // Regression (channel): transferred handle label-flow enforcement, quarantined tombstone
    // restart unblocking server stack, and zero-sized shared ring upgrade rejection.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_object::{ObjectKind, Rights};
        use fos_nucleus_region::CancelKind;
        use fos_nucleus_region::channel::{
            ChannelError, HandleTransferItem, IpcRuntime, ReceiveScope, SealedDispatcherProfile,
            SharedRingMode, SharedRingUpgradeRequest, ThreadConfig,
        };
        use fos_nucleus_region::cx::{LabelSet, PrincipalRef};

        let mut alloc = AllocBudget::unlimited();
        let mut ipc = IpcRuntime::new(1);
        let low_label = LabelSet::new(0, 8, 0, 1);
        let secret_label = LabelSet::new(0xFF, 8, 0, 1);
        let mk_cfg = |slot: u32, reg: usize, disp: Option<SealedDispatcherProfile>| ThreadConfig {
            principal: PrincipalRef {
                slot,
                generation: 1,
                stable_id: 100 + u64::from(slot),
            },
            home_region: reg,
            cpu_id: 0,
            affinity_mask: 0xFF,
            security_tag: 1,
            smt_sibling_tag: Some(1),
            team_id: 1,
            lease_epoch: 1,
            priority: 5,
            budget_cost: 500,
            budget_cpu: 5000,
            label: low_label,
            dispatcher: disp,
        };
        let disp = SealedDispatcherProfile {
            adopt_on_receive: true,
            recovery_unit_id: 1,
            supervisor_continuation: 0xD000,
            reserved_grace_cpu: 5,
            supervisory_grace_window: 100,
        };
        let t_a = ipc.spawn_thread(mk_cfg(1, 1, None), &mut alloc).unwrap();
        let t_b = ipc.spawn_thread(mk_cfg(2, 2, Some(disp)), &mut alloc).unwrap();
        let (ep_a, ep_b) = ipc.create_channel(t_a, t_b, 8, 4096, 8, &mut alloc).unwrap();

        // 1. Secret-labeled handle cannot be transferred to a low-labeled peer via send/call/reply.
        let secret_h = ipc
            .insert_handle(
                t_a,
                ObjectKind::File,
                Rights::READ.union(Rights::TRANSFER),
                secret_label,
                &mut alloc,
            )
            .unwrap();
        let xfer = [HandleTransferItem {
            handle: secret_h,
            requested_rights: Rights::READ,
        }];
        assert_eq!(
            ipc.channel_send_one_way(None, ep_a, b"leak", &xfer, &mut alloc),
            Err(ChannelError::LabelFlowDenied)
        );
        assert_eq!(
            ipc.channel_call(ep_a, b"leak-call", &xfer, 1000, &mut alloc),
            Err(ChannelError::LabelFlowDenied)
        );
        assert!(ipc.inspect_handle(t_a, secret_h).is_ok());

        let secret_srv_h = ipc
            .insert_handle(
                t_b,
                ObjectKind::File,
                Rights::READ.union(Rights::TRANSFER),
                secret_label,
                &mut alloc,
            )
            .unwrap();
        let (cid, _) = ipc.channel_call(ep_a, b"ping", &[], 1000, &mut alloc).unwrap();
        let msg = ipc.channel_receive(ep_b, &mut alloc).unwrap().unwrap();
        let rtok = msg.reply_token.unwrap();
        assert_eq!(
            ipc.channel_reply(
                t_b,
                rtok,
                b"leak-reply",
                &[HandleTransferItem {
                    handle: secret_srv_h,
                    requested_rights: Rights::READ,
                }],
                &mut alloc,
            ),
            Err(ChannelError::LabelFlowDenied)
        );
        ipc.channel_reply(t_b, rtok, b"ok", &[], &mut alloc).unwrap();
        assert!(ipc.call_terminal(cid).unwrap().is_some());

        // 2. Quarantined tombstone restart pops active_stack so server is not permanently wedged.
        ipc.register_private_release_key(t_b, 0xCAFE, &mut alloc)
            .unwrap();
        ipc.park_receive(t_b, ReceiveScope::Endpoint(ep_b)).unwrap();
        let (cid2, _) = ipc
            .channel_call(ep_a, b"work", &[], 1000, &mut alloc)
            .unwrap();
        let msg2 = ipc.channel_receive(ep_b, &mut alloc).unwrap().unwrap();
        let act_idx = msg2.direct_activation.unwrap().index;
        ipc.cancel_call(cid2, CancelKind::User).unwrap();
        let (tomb_id, _) = ipc.enter_fenced_cleanup(t_b, act_idx, &mut alloc).unwrap();
        // Exceeding reserved_grace_cpu (5) quarantines and restarts the server cleanly.
        assert_eq!(
            ipc.tombstone_private_release(t_b, tomb_id, 0xCAFE, 10),
            Err(ChannelError::BudgetExhausted)
        );
        assert_eq!(ipc.thread_quarantined_restarts(t_b).unwrap(), 1);
        assert_eq!(ipc.current_activation(t_b).unwrap(), None);
        // Restarted server thread can still send normally.
        assert!(ipc.channel_send_one_way(None, ep_b, b"recovered", &[], &mut alloc).is_ok());

        // 3. Zero-sized shared ring upgrade is rejected.
        let zero_req = SharedRingUpgradeRequest {
            schema_hash: 1,
            max_messages: 0,
            max_bytes: 4096,
            pairing_nonce: 42,
            mode: SharedRingMode::Ordinary,
            peer_named_in_manifest: true,
            admitted_explicit_multi_level: false,
        };
        assert_eq!(
            ipc.ring_channel_upgrade(ep_a, zero_req),
            Err(ChannelError::UpgradeParameterMismatch)
        );
        let zero_bytes_req = SharedRingUpgradeRequest {
            max_messages: 8,
            max_bytes: 0,
            ..zero_req
        };
        assert_eq!(
            ipc.ring_channel_upgrade(ep_a, zero_bytes_req),
            Err(ChannelError::UpgradeParameterMismatch)
        );
        ipc.verify_invariants().unwrap();
    }
}
