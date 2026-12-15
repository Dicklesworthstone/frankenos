//! `NUC.19` byte-level ring publication against a device that reads only
//! ring bytes: it never sees the guard's bookkeeping. An eager device
//! consumes the moment `avail.idx` is released, so a chain that is not fully
//! written by then is caught. Simulated evidence only.

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::Rights;
use fos_nucleus_region::virtio_pci::{Bar, PciError, Regs, Width, parse};
use fos_nucleus_region::virtio_ring_io::{
    AVAIL_F_NO_INTERRUPT, ProbeError, ProbeFrames, Reaped, RingIoError, RingMemory, SECTOR,
    harvest_entropy, init_rings, publish, read_sector, reap, write_console,
};
use fos_nucleus_region::virtqueue_guard::{
    DmaDirection, GuardDescRequest, GuardError, MsixWindow, VIRTIO_F_VERSION_1, VirtioDeviceClass,
    VirtqueueGuard,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

const DESC: u64 = 0x30_0000;
const AVAIL: u64 = 0x30_1000;
const USED: u64 = 0x30_2000;
const DATA: u64 = 0x40_0000;
const HEADER: u64 = 0x50_0000;
const SIZE: u16 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlkFault {
    None,
    /// Complete with `VIRTIO_BLK_S_IOERR`.
    IoErr,
    /// Never write the status byte.
    SkipStatus,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    /// Advance `used.idx` by two for one completion.
    Jump,
    /// Report a head outside the ring.
    BadId,
    /// Report the chain's second descriptor instead of its head.
    Interior,
    /// Claim one byte more than the writable capacity.
    Overlong,
    /// Report the previous chain's head again instead of the new one.
    Duplicate,
}

struct Device {
    eager: bool,
    fault: Fault,
    /// Bytes the device writes per chain, at most the writable capacity.
    want: u32,
    last_avail: u16,
    used_idx: u16,
    last_id: Option<u32>,
    /// Each chain the device walked: (address, length, flags, next).
    chains: Vec<Vec<(u64, u32, u16, u16)>>,
    /// A virtio-blk disk instead of an entropy source.
    disk: Option<Vec<u8>>,
    /// A virtio console: bytes the device read from transmit buffers.
    console: Option<Vec<u8>>,
    blk_fault: BlkFault,
    /// Completions held back for out-of-order delivery.
    held: Vec<(u32, u32)>,
    hold: bool,
    violations: Vec<String>,
}

struct Machine {
    mem: BTreeMap<u64, u8>,
    dev: Device,
    /// Device-readable and device-writable windows.
    dma: Vec<(u64, u64, bool)>,
    releases: usize,
    bus: Transport,
}

impl Machine {
    fn new(eager: bool, fault: Fault) -> Self {
        Self {
            mem: BTreeMap::new(),
            dev: Device {
                eager,
                fault,
                want: 32,
                last_avail: 0,
                used_idx: 0,
                last_id: None,
                disk: None,
                console: None,
                blk_fault: BlkFault::None,
                chains: Vec::new(),
                held: Vec::new(),
                hold: false,
                violations: Vec::new(),
            },
            dma: vec![(DATA, 4096, true), (HEADER, 4096, false)],
            releases: 0,
            bus: Transport::default(),
        }
    }

    fn get(&self, pa: u64, n: usize) -> Vec<u8> {
        (0..n as u64)
            .map(|i| *self.mem.get(&(pa + i)).unwrap_or(&0))
            .collect()
    }

    fn put(&mut self, pa: u64, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            self.mem.insert(pa + i as u64, *b);
        }
    }

    fn u16_at(&self, pa: u64) -> u16 {
        let b = self.get(pa, 2);
        u16::from_le_bytes([b[0], b[1]])
    }

    /// Consume every newly available chain, as a device would: only ring
    /// bytes, only through DMA windows.
    fn consume(&mut self) {
        let idx = self.u16_at(AVAIL + 2);
        while self.dev.last_avail != idx {
            let at = AVAIL + 4 + 2 * u64::from(self.dev.last_avail % SIZE);
            let head = self.u16_at(at);
            self.dev.last_avail = self.dev.last_avail.wrapping_add(1);
            let mut cursor = head;
            let mut walked = Vec::new();
            let (mut capacity, mut written, mut seen_write) = (0u32, 0u32, false);
            loop {
                if cursor >= SIZE || walked.len() >= usize::from(SIZE) {
                    self.dev.violations.push(format!("bad chain from {head}"));
                    break;
                }
                let d = self.get(DESC + 16 * u64::from(cursor), 16);
                let addr = u64::from_le_bytes(d[..8].try_into().unwrap());
                let len = u32::from_le_bytes(d[8..12].try_into().unwrap());
                let flags = u16::from_le_bytes([d[12], d[13]]);
                let next = u16::from_le_bytes([d[14], d[15]]);
                walked.push((addr, len, flags, next));
                let write = flags & 2 != 0;
                let inside = self.dma.iter().any(|&(base, n, w)| {
                    w == write && addr >= base && addr + u64::from(len) <= base + n
                });
                if !inside || len == 0 {
                    self.dev
                        .violations
                        .push(format!("DMA outside windows: {addr:#x}+{len}"));
                }
                if seen_write && !write {
                    self.dev.violations.push("readable after writable".into());
                }
                if write {
                    seen_write = true;
                    capacity += len;
                }
                if !write && let Some(out) = self.dev.console.as_mut() {
                    out.extend(self.mem.range(addr..addr + u64::from(len)).map(|(_, b)| *b));
                }
                if write && self.dev.disk.is_none() {
                    let n = len.min(self.dev.want - written);
                    let fill: Vec<u8> = (0..n)
                        .map(|i| (head as u32 * 7 + written + i) as u8)
                        .collect();
                    self.put(addr, &fill);
                    written += n;
                }
                if flags & 1 == 0 {
                    break;
                }
                cursor = next;
            }
            if let Some(disk) = self.dev.disk.clone() {
                written = self.serve_block(&walked, &disk);
            }
            let id = match self.dev.fault {
                Fault::BadId => u32::from(SIZE) + 3,
                // The second slot of this chain, read from the head's link.
                Fault::Interior if walked.len() > 1 => u32::from(walked[0].3),
                Fault::Duplicate => self.dev.last_id.unwrap_or(u32::from(head)),
                _ => u32::from(head),
            };
            self.dev.last_id = Some(id);
            self.dev.chains.push(walked);
            let len = match self.dev.fault {
                Fault::Overlong => capacity + 1,
                _ => written,
            };
            if self.dev.hold {
                self.dev.held.push((id, len));
            } else {
                self.complete(id, len);
            }
        }
    }

    /// A virtio-blk request: readable header, writable data, writable
    /// status. Returns the bytes written.
    fn serve_block(&mut self, walked: &[(u64, u32, u16, u16)], disk: &[u8]) -> u32 {
        let [hdr, data, status] = walked else {
            self.dev
                .violations
                .push(format!("block chain of {}", walked.len()));
            return 0;
        };
        let h = self.get(hdr.0, 16);
        let kind = u32::from_le_bytes(h[..4].try_into().unwrap());
        let sector = u64::from_le_bytes(h[8..].try_into().unwrap()) as usize;
        let shape = hdr.1 == 16 && hdr.2 & 2 == 0 && data.1 == 512 && status.1 == 1;
        if !shape || kind != 0 {
            self.dev
                .violations
                .push(format!("block request {kind} {walked:x?}"));
        }
        let fits = (sector + 1) * 512 <= disk.len();
        let ok = fits && self.dev.blk_fault != BlkFault::IoErr;
        if ok {
            self.put(data.0, &disk[sector * 512..(sector + 1) * 512]);
        }
        if self.dev.blk_fault != BlkFault::SkipStatus {
            self.put(status.0, &[if ok { 0 } else { 1 }]);
        }
        if ok { 513 } else { 1 }
    }

    fn complete(&mut self, id: u32, len: u32) {
        let slot = self.dev.used_idx % SIZE;
        let mut elem = id.to_le_bytes().to_vec();
        elem.extend_from_slice(&len.to_le_bytes());
        self.put(USED + 4 + 8 * u64::from(slot), &elem);
        self.dev.used_idx = self.dev.used_idx.wrapping_add(match self.dev.fault {
            Fault::Jump => 2,
            _ => 1,
        });
        let idx = self.dev.used_idx.to_le_bytes();
        self.put(USED + 2, &idx);
    }

    /// Deliver held completions, last first.
    fn release_held_reversed(&mut self) {
        while let Some((id, len)) = self.dev.held.pop() {
            self.complete(id, len);
        }
    }
}

impl RingMemory for Machine {
    fn write(&mut self, pa: u64, bytes: &[u8]) {
        self.put(pa, bytes);
    }

    fn read(&mut self, pa: u64, out: &mut [u8]) {
        out.copy_from_slice(&self.get(pa, out.len()));
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) {
        self.put(pa, &value.to_le_bytes());
        self.releases += 1;
        if pa == AVAIL + 2 && self.dev.eager {
            self.consume();
        }
    }

    fn load_u16_acquire(&mut self, pa: u64) -> u16 {
        self.u16_at(pa)
    }
}

fn guard() -> (VirtqueueGuard, AllocBudget) {
    let mut g = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Entropy,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        MsixWindow {
            table_pa: 0xFEB0_0000,
            table_len: 0x1000,
            pba_pa: 0xFEB0_0800,
            pba_len: 0x800,
        },
        1,
    )
    .unwrap();
    let mut budget = AllocBudget::unlimited();
    let rw = Rights::READ.union(Rights::WRITE);
    for (h, pa, rights) in [
        (1u64, DESC, rw),
        (2, AVAIL, rw),
        (3, USED, rw),
        (4, DATA, rw),
        (5, HEADER, Rights::READ),
    ] {
        g.register_buffer(h, pa >> 12, 4096, rights, false, false, &mut budget)
            .unwrap();
    }
    g.create_guarded_queue(0, SIZE, 1, 2, 3, &mut budget)
        .unwrap();
    (g, budget)
}

fn harvest(offset: u64) -> GuardDescRequest {
    GuardDescRequest {
        buf_handle: 4,
        offset,
        len: 64,
        direction: DmaDirection::DeviceWrite,
    }
}

#[test]
fn nuc19_ring_io_entropy_round_trip_wraps_the_ring() {
    let (mut g, mut budget) = guard();
    let mut m = Machine::new(true, Fault::None);
    // Stale ring headers: initialization must establish every field.
    m.put(AVAIL, &[0xAB; 4]);
    m.put(USED, &[0xCD; 4]);
    init_rings(&g, &mut m, 0).unwrap();
    assert_eq!(m.u16_at(AVAIL), AVAIL_F_NO_INTERRUPT);
    assert_eq!(
        (m.u16_at(AVAIL + 2), m.u16_at(USED), m.u16_at(USED + 2)),
        (0, 0, 0)
    );
    for round in 0..3 * u64::from(SIZE) {
        let offset = (round % 4) * 64;
        // Alternate one- and two-descriptor chains so heads do not repeat
        // with the ring's period.
        let halves = [
            GuardDescRequest {
                len: 32,
                ..harvest(offset)
            },
            GuardDescRequest {
                offset: offset + 32,
                len: 32,
                ..harvest(offset)
            },
        ];
        let whole = [harvest(offset)];
        let chain: &[GuardDescRequest] = if round % 2 == 0 { &whole } else { &halves };
        let (head, generation) = publish(&mut g, &mut m, 0, chain, &mut budget).unwrap();
        let got = reap(&mut g, &mut m, 0, &mut budget).unwrap();
        assert_eq!(
            got,
            Some(Reaped {
                head,
                generation,
                written: 32
            }),
            "round {round}"
        );
        let mut bytes = [0u8; 32];
        m.read(DATA + offset, &mut bytes);
        let want: Vec<u8> = (0..32u32)
            .map(|i| (u32::from(head) * 7 + i) as u8)
            .collect();
        assert_eq!(bytes.to_vec(), want, "round {round}: the device's bytes");
        assert_eq!(reap(&mut g, &mut m, 0, &mut budget), Ok(None));
        let walked = m.dev.chains.last().unwrap();
        let shape: Vec<(u64, u32, u16)> = walked.iter().map(|w| (w.0, w.1, w.2)).collect();
        let want_shape = if round % 2 == 0 {
            vec![(DATA + offset, 64, 2)]
        } else {
            vec![(DATA + offset, 32, 3), (DATA + offset + 32, 32, 2)]
        };
        assert_eq!(shape, want_shape, "round {round}");
    }
    let q = g.queue(0).unwrap();
    assert_eq!((q.avail_idx, q.used_idx, q.in_flight), (24, 24, 0));
    assert_eq!(m.u16_at(AVAIL + 2), 24);
    assert_eq!(m.dev.violations, Vec::<String>::new());
    // One release store per publication: no early or extra publication.
    assert_eq!(m.releases, 24);
}

#[test]
fn nuc19_ring_io_publishes_exactly_the_guard_chain() {
    let (mut g, mut budget) = guard();
    let mut m = Machine::new(false, Fault::None);
    m.dev.want = 513;
    init_rings(&g, &mut m, 0).unwrap();
    // A block-shaped chain: readable header, writable data and status.
    let chain = |base: u64| {
        [
            GuardDescRequest {
                buf_handle: 5,
                offset: base,
                len: 16,
                direction: DmaDirection::DeviceRead,
            },
            GuardDescRequest {
                buf_handle: 4,
                offset: base * 64,
                len: 512,
                direction: DmaDirection::DeviceWrite,
            },
            GuardDescRequest {
                buf_handle: 4,
                offset: base * 64 + 512,
                len: 1,
                direction: DmaDirection::DeviceWrite,
            },
        ]
    };
    let mut heads = Vec::new();
    for base in [0u64, 16] {
        heads.push(publish(&mut g, &mut m, 0, &chain(base), &mut budget).unwrap());
    }
    // Nothing was consumed yet: the device sees both on its next pass and
    // completes them in reverse order.
    assert_eq!(reap(&mut g, &mut m, 0, &mut budget), Ok(None));
    m.dev.hold = true;
    m.consume();
    m.release_held_reversed();
    for (i, base) in [0u64, 16].into_iter().enumerate() {
        let walked = &m.dev.chains[i];
        let addrs: Vec<(u64, u32, u16)> = walked.iter().map(|w| (w.0, w.1, w.2)).collect();
        assert_eq!(
            addrs,
            vec![
                (HEADER + base, 16, 1),
                (DATA + base * 64, 512, 3),
                (DATA + base * 64 + 512, 1, 2)
            ],
            "chain {i}"
        );
        assert_eq!(walked[0].0, HEADER + base);
    }
    let first = reap(&mut g, &mut m, 0, &mut budget).unwrap().unwrap();
    let second = reap(&mut g, &mut m, 0, &mut budget).unwrap().unwrap();
    assert_eq!(
        (first.head, second.head, first.written),
        (heads[1].0, heads[0].0, 513)
    );
    assert_eq!(
        (first.generation, second.generation),
        (heads[1].1, heads[0].1)
    );
    // Freed slots are reused without touching the device's view of live ones.
    let again = publish(&mut g, &mut m, 0, &chain(32), &mut budget).unwrap();
    m.dev.hold = false;
    m.consume();
    assert_eq!(
        reap(&mut g, &mut m, 0, &mut budget)
            .unwrap()
            .map(|r| r.head),
        Some(again.0)
    );
    assert_eq!(m.dev.violations, Vec::<String>::new());
    assert_eq!(g.queue(0).unwrap().in_flight, 0);
}

#[test]
fn nuc19_ring_io_hostile_device_quarantines_and_frees_nothing() {
    let cases = [
        (Fault::Jump, GuardError::UsedIndexJump),
        (Fault::BadId, GuardError::StaleDescriptorIndex),
        (Fault::Interior, GuardError::StaleDescriptorIndex),
        (Fault::Overlong, GuardError::UsedOverlong),
    ];
    for (fault, want) in cases {
        let (mut g, mut budget) = guard();
        let mut m = Machine::new(true, fault);
        init_rings(&g, &mut m, 0).unwrap();
        let two = [harvest(0), harvest(64)];
        publish(&mut g, &mut m, 0, &two, &mut budget).unwrap();
        let before = g.queue(0).unwrap();
        assert_eq!(
            reap(&mut g, &mut m, 0, &mut budget),
            Err(RingIoError::Guard(want)),
            "{fault:?}"
        );
        let q = g.queue(0).unwrap();
        assert!(q.quarantined, "{fault:?}");
        assert_eq!(
            (q.in_flight, q.free_descriptors, q.used_idx),
            (before.in_flight, before.free_descriptors, before.used_idx),
            "{fault:?}: nothing freed"
        );
        let releases = m.releases;
        assert_eq!(
            publish(&mut g, &mut m, 0, &[harvest(128)], &mut budget),
            Err(RingIoError::Guard(GuardError::QueueQuarantined)),
            "{fault:?}"
        );
        assert_eq!(m.releases, releases, "{fault:?}: nothing published");
    }
    // A duplicate report: the first completion is accepted; reporting that
    // freed head again for the next chain is refused.
    let (mut g, mut budget) = guard();
    let mut m = Machine::new(true, Fault::Duplicate);
    init_rings(&g, &mut m, 0).unwrap();
    let (head, _) = publish(&mut g, &mut m, 0, &[harvest(0)], &mut budget).unwrap();
    assert_eq!(
        reap(&mut g, &mut m, 0, &mut budget)
            .unwrap()
            .map(|r| r.head),
        Some(head)
    );
    let (next, _) = publish(&mut g, &mut m, 0, &[harvest(64)], &mut budget).unwrap();
    assert_ne!(next, head, "FIFO reuse keeps the freed slot cold");
    assert_eq!(
        reap(&mut g, &mut m, 0, &mut budget),
        Err(RingIoError::Guard(GuardError::StaleDescriptorIndex))
    );
    let q = g.queue(0).unwrap();
    assert!(q.quarantined);
    assert_eq!(q.in_flight, 1, "the live chain stays live");
}

#[test]
fn nuc19_ring_io_refusals_write_nothing() {
    let (mut g, mut budget) = guard();
    let mut m = Machine::new(true, Fault::None);
    init_rings(&g, &mut m, 0).unwrap();
    let snapshot = m.mem.clone();
    let refused = [
        (vec![], GuardError::InvalidChainShape),
        (vec![harvest(4090)], GuardError::ExtentOutOfBounds),
        (
            vec![GuardDescRequest {
                buf_handle: 5,
                offset: 0,
                len: 16,
                direction: DmaDirection::DeviceWrite,
            }],
            GuardError::ReversedDmaDirection,
        ),
        (
            vec![
                harvest(0),
                GuardDescRequest {
                    buf_handle: 5,
                    offset: 0,
                    len: 16,
                    direction: DmaDirection::DeviceRead,
                },
            ],
            GuardError::InvalidChainShape,
        ),
        (
            vec![harvest(0), harvest(32)],
            GuardError::DuplicateOrInteriorPublication,
        ),
        (
            vec![GuardDescRequest {
                buf_handle: 9,
                ..harvest(0)
            }],
            GuardError::BufferHandleInvalid,
        ),
    ];
    for (chain, want) in refused {
        assert_eq!(
            publish(&mut g, &mut m, 0, &chain, &mut budget),
            Err(RingIoError::Guard(want)),
            "{want:?}"
        );
    }
    assert_eq!(
        publish(&mut g, &mut m, 7, &[harvest(0)], &mut budget),
        Err(RingIoError::Guard(GuardError::InvalidConfig))
    );
    assert_eq!(
        reap(&mut g, &mut m, 7, &mut budget),
        Err(RingIoError::NoQueue(7))
    );
    assert_eq!(init_rings(&g, &mut m, 7), Err(RingIoError::NoQueue(7)));
    assert!(m.mem == snapshot, "refusals wrote nothing");
    assert_eq!((m.releases, m.dev.chains.len()), (0, 0));
    // Idle: nothing reported, nothing changes.
    assert_eq!(reap(&mut g, &mut m, 0, &mut budget), Ok(None));
    assert_eq!(g.queue(0).unwrap().in_flight, 0);
    // A full ring refuses before writing anything.
    m.dev.eager = false;
    for i in 0..u64::from(SIZE) {
        publish(&mut g, &mut m, 0, &[harvest(i * 64)], &mut budget).unwrap();
    }
    let full = m.mem.clone();
    assert_eq!(
        publish(
            &mut g,
            &mut m,
            0,
            &[GuardDescRequest {
                offset: 0,
                len: 16,
                ..harvest(0)
            }],
            &mut budget
        ),
        Err(RingIoError::Guard(GuardError::QueueFull))
    );
    assert!(m.mem == full);
}

// The modern virtio-pci registers of a virtio-rng function, laid out as
// QEMU lays them out in BAR4. Notify runs the ring device above.
const BAR4: u64 = 0xFE00_0000;
const OFFERED: u64 = (1 << 32) | (1 << 28) | (1 << 29);

#[derive(Default)]
struct Transport {
    status: u32,
    device_select: u32,
    driver_select: u32,
    driver_features: u64,
    size: u32,
    enable: u32,
    rings: [u64; 3],
    resets: u32,
    notifies: u32,
    /// Resets from this one on never complete.
    stuck_from: Option<u32>,
    reject_features: bool,
    silent: bool,
    /// A capacity in sectors larger than the backing disk.
    claimed_capacity: Option<u64>,
    /// Queues the function offers; 0 means 1.
    queues: u32,
    selected: u32,
    unexpected: Vec<String>,
}

impl Machine {
    fn reg_read(&mut self, pa: u64, width: Width) -> u32 {
        let b = &self.bus;
        match (pa - BAR4, width) {
            (0x04, Width::B4) => (OFFERED >> (32 * b.device_select)) as u32,
            (0x0C, Width::B4) => (b.driver_features >> (32 * b.driver_select)) as u32,
            (0x12, Width::B2) => b.queues.max(1),
            (0x14, Width::B1) => b.status,
            (0x15, Width::B1) => 0,
            (0x18, Width::B2) => b.size,
            (0x1C, Width::B2) => b.enable,
            (0x1E, Width::B2) => 0,
            (0x2000, Width::B4) => self.capacity() as u32,
            (0x2004, Width::B4) => (self.capacity() >> 32) as u32,
            (off, w) => {
                self.bus.unexpected.push(format!("read {off:#x} {w:?}"));
                0
            }
        }
    }

    fn capacity(&self) -> u64 {
        let backing = self.dev.disk.as_ref().map_or(0, |d| (d.len() / 512) as u64);
        self.bus.claimed_capacity.unwrap_or(backing)
    }

    fn reg_write(&mut self, pa: u64, width: Width, value: u32) {
        let half = |old: u64, select: u32, value: u32| {
            let shift = 32 * select;
            (old & !(0xFFFF_FFFFu64 << shift)) | (u64::from(value) << shift)
        };
        let b = &mut self.bus;
        match (pa - BAR4, width) {
            (0x00, Width::B4) => b.device_select = value,
            (0x08, Width::B4) => b.driver_select = value,
            (0x0C, Width::B4) => {
                b.driver_features = half(b.driver_features, b.driver_select, value)
            }
            (0x14, Width::B1) if value == 0 => {
                b.resets += 1;
                let stuck = b.stuck_from.is_some_and(|n| b.resets >= n);
                b.status = if stuck { 1 } else { 0 };
                b.size = u32::from(SIZE);
                b.enable = 0;
                b.rings = [0; 3];
                self.dev.last_avail = 0;
                self.dev.used_idx = 0;
            }
            (0x14, Width::B1) => {
                let bad = b.driver_features & !OFFERED != 0 || b.reject_features;
                b.status = if bad { value & !0x08 } else { value };
            }
            (0x16, Width::B2) => {
                if value >= b.queues.max(1) {
                    b.unexpected.push(format!("queue select {value}"));
                }
                b.selected = value;
            }
            (0x18, Width::B2) => b.size = value,
            (0x1C, Width::B2) => b.enable = value,
            (off @ 0x20..=0x37, Width::B4) => {
                let ring = usize::from(((off - 0x20) / 8) as u8);
                b.rings[ring] = half(b.rings[ring], ((off % 8) / 4) as u32, value);
            }
            (0x3000, Width::B2) => {
                b.notifies += 1;
                let live = b.status & 0x04 != 0 && b.enable == 1 && value == b.selected;
                // A console transmits only on port 0's transmit queue.
                let wrong_queue = self.dev.console.is_some() && b.selected != 1;
                if b.rings != [DESC, AVAIL, USED]
                    || b.size != u32::from(SIZE)
                    || !live
                    || wrong_queue
                {
                    b.unexpected
                        .push(format!("notify with {:x?} size {}", b.rings, b.size));
                }
                if !b.silent {
                    self.consume();
                }
            }
            (off, w) => b
                .unexpected
                .push(format!("write {off:#x} {w:?} {value:#x}")),
        }
    }
}

/// Registers and DMA memory of one machine, as two handles.
struct Hw(Rc<RefCell<Machine>>);

impl Regs for Hw {
    fn read(&mut self, pa: u64, width: Width) -> u32 {
        self.0.borrow_mut().reg_read(pa, width)
    }

    fn write(&mut self, pa: u64, width: Width, value: u32) {
        self.0.borrow_mut().reg_write(pa, width, value);
    }
}

impl RingMemory for Hw {
    fn write(&mut self, pa: u64, bytes: &[u8]) {
        self.0.borrow_mut().put(pa, bytes);
    }

    fn read(&mut self, pa: u64, out: &mut [u8]) {
        out.copy_from_slice(&self.0.borrow().get(pa, out.len()));
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) {
        let mut m = self.0.borrow_mut();
        m.put(pa, &value.to_le_bytes());
        m.releases += 1;
    }

    fn load_u16_acquire(&mut self, pa: u64) -> u16 {
        self.0.borrow().u16_at(pa)
    }
}

fn vendor_cap(kind: u8, offset: u32, extra: Option<u32>) -> Vec<u8> {
    let mut c = vec![
        0x09,
        0,
        if extra.is_some() { 20 } else { 16 },
        kind,
        4,
        0,
        0,
        0,
    ];
    c.extend(offset.to_le_bytes());
    c.extend(0x1000u32.to_le_bytes());
    c.extend(extra.map(u32::to_le_bytes).unwrap_or_default());
    c
}

/// Configuration space of a modern function at QEMU's layout.
fn rng_config(device: u16, msix: bool) -> Vec<u8> {
    let mut caps = vec![
        vendor_cap(1, 0, None),
        vendor_cap(3, 0x1000, None),
        vendor_cap(4, 0x2000, None),
        vendor_cap(2, 0x3000, Some(4)),
    ];
    if msix {
        let mut c = vec![0x11, 0, 1, 0];
        c.extend(1u32.to_le_bytes());
        c.extend(0x801u32.to_le_bytes());
        caps.insert(0, c);
    }
    let mut c = vec![0u8; 256];
    c[0..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
    c[2..4].copy_from_slice(&device.to_le_bytes());
    c[6] = 0x10;
    c[8] = 1;
    let mut at = 0x40;
    for (i, cap) in caps.iter().enumerate() {
        if i == 0 {
            c[0x34] = at as u8;
        }
        c[at..at + cap.len()].copy_from_slice(cap);
        let next = at + ((cap.len() + 3) & !3);
        c[at + 1] = if i + 1 < caps.len() { next as u8 } else { 0 };
        at = next;
    }
    c
}

fn rng_bars() -> [Option<Bar>; 6] {
    let mut b = [None; 6];
    b[1] = Some(Bar {
        base: 0xFEB0_0000,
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

const FRAMES: ProbeFrames = ProbeFrames {
    desc: DESC,
    avail: AVAIL,
    used: USED,
    buffer: DATA,
};

fn probe(
    machine: Machine,
    device: u16,
    msix: bool,
    frames: ProbeFrames,
    out: &mut [u8],
) -> (Result<usize, ProbeError>, Machine) {
    let layout = parse(&rng_config(device, msix), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = harvest_entropy(&layout, &mut regs, &mut mem, frames, out, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

#[test]
fn nuc19_entropy_probe_end_to_end() {
    let mut out = [0xEEu8; 32];
    let (got, m) = probe(
        Machine::new(false, Fault::None),
        0x1044,
        true,
        FRAMES,
        &mut out,
    );
    assert_eq!(got, Ok(32));
    let want: Vec<u8> = (0..32u8).collect();
    assert_eq!(out.to_vec(), want, "exactly the device's bytes");
    let b = &m.bus;
    assert_eq!(
        b.driver_features,
        1 << 32,
        "only VERSION_1: no event index or indirect"
    );
    assert_eq!(
        (b.notifies, b.resets, b.status, b.enable),
        (1, 2, 0, 0),
        "reset after use"
    );
    assert_eq!(b.unexpected, Vec::<String>::new());
    assert_eq!(m.dev.chains, vec![vec![(DATA, 32, 2, 0)]]);
    assert_eq!(m.dev.violations, Vec::<String>::new());
    assert_eq!(m.u16_at(AVAIL), AVAIL_F_NO_INTERRUPT);

    // QEMU's q35 presents the transitional ID 0x1005 on the root bus; only
    // its modern capabilities are used.
    let mut out = [0u8; 32];
    let (got, m) = probe(
        Machine::new(false, Fault::None),
        0x1005,
        true,
        FRAMES,
        &mut out,
    );
    assert_eq!((got, m.bus.unexpected.len()), (Ok(32), 0));

    // A short harvest returns what was written and leaves the rest alone.
    let mut short = Machine::new(false, Fault::None);
    short.dev.want = 16;
    let mut out = [0xEEu8; 32];
    let (got, _) = probe(short, 0x1044, true, FRAMES, &mut out);
    assert_eq!(got, Ok(16));
    assert_eq!((out[15], out[16]), (15, 0xEE));
}

#[test]
fn nuc19_entropy_probe_fails_closed() {
    // Every failure after start still resets the device before returning.
    let silent = Machine {
        bus: Transport {
            silent: true,
            ..Transport::default()
        },
        ..Machine::new(false, Fault::None)
    };
    let reject = Machine {
        bus: Transport {
            reject_features: true,
            ..Transport::default()
        },
        ..Machine::new(false, Fault::None)
    };
    let cases: [(&str, Machine, bool, Result<usize, ProbeError>); 4] = [
        ("never completes", silent, true, Err(ProbeError::Timeout)),
        (
            "overlong completion",
            Machine::new(false, Fault::Overlong),
            true,
            Err(ProbeError::Ring(RingIoError::Guard(
                GuardError::UsedOverlong,
            ))),
        ),
        (
            "refuses FEATURES_OK",
            reject,
            true,
            Err(ProbeError::Transport(PciError::FeaturesRejected)),
        ),
        (
            "no MSI-X",
            Machine::new(false, Fault::None),
            false,
            Err(ProbeError::Transport(PciError::NoMsix)),
        ),
    ];
    for (name, machine, msix, want) in cases {
        let mut out = [0u8; 32];
        let (got, m) = probe(machine, 0x1044, msix, FRAMES, &mut out);
        assert_eq!(got, want, "{name}");
        assert_eq!(
            (m.bus.status, m.bus.enable),
            (0, 0),
            "{name}: reset before returning"
        );
        assert_eq!(m.bus.unexpected, Vec::<String>::new(), "{name}");
    }
    // A device that never confirms the final reset poisons the frames, even
    // though the harvest itself succeeded.
    let stuck = Machine {
        bus: Transport {
            stuck_from: Some(2),
            ..Transport::default()
        },
        ..Machine::new(false, Fault::None)
    };
    let mut out = [0u8; 32];
    assert_eq!(
        probe(stuck, 0x1044, true, FRAMES, &mut out).0,
        Err(ProbeError::FramesPoisoned)
    );

    // Refusals before start touch no register.
    let unaligned = ProbeFrames {
        buffer: DATA + 8,
        ..FRAMES
    };
    let refusals: [(u16, ProbeFrames, usize, ProbeError); 4] = [
        (
            0x1042,
            FRAMES,
            32,
            ProbeError::WrongDevice(VirtioDeviceClass::Block),
        ),
        (0x1044, FRAMES, 0, ProbeError::Request(0)),
        (0x1044, FRAMES, 4097, ProbeError::Request(4097)),
        (0x1044, unaligned, 32, ProbeError::Unaligned(DATA + 8)),
    ];
    for (device, frames, len, want) in refusals {
        let mut out = vec![0u8; len];
        let (got, m) = probe(
            Machine::new(false, Fault::None),
            device,
            true,
            frames,
            &mut out,
        );
        assert_eq!(got, Err(want));
        assert_eq!(
            (m.bus.resets, m.mem.len()),
            (0, 0),
            "{want:?}: nothing touched"
        );
    }
}

fn disk(sectors: usize) -> Vec<u8> {
    (0..sectors * 512)
        .map(|i| ((i / 512) as u8).wrapping_mul(31) ^ (i as u8))
        .collect()
}

fn block(blk_fault: BlkFault) -> Machine {
    let mut m = Machine::new(false, Fault::None);
    m.dev.disk = Some(disk(8));
    m.dev.blk_fault = blk_fault;
    // The probe's buffer frame holds the readable header too.
    m.dma.push((DATA, 4096, false));
    m
}

fn read(
    machine: Machine,
    device: u16,
    sector: u64,
    out: &mut [u8; SECTOR],
) -> (Result<u64, ProbeError>, Machine) {
    let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = read_sector(&layout, &mut regs, &mut mem, FRAMES, sector, out, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

#[test]
fn nuc19_block_probe_reads_a_sector() {
    for device in [0x1042, 0x1001] {
        let mut out = [0u8; SECTOR];
        let (got, m) = read(block(BlkFault::None), device, 5, &mut out);
        assert_eq!(got, Ok(8), "{device:#x}: capacity in sectors");
        assert_eq!(
            out.to_vec(),
            disk(8)[5 * 512..6 * 512].to_vec(),
            "{device:#x}"
        );
        assert_eq!(
            m.dev.chains,
            vec![vec![
                (DATA + 1024, 16, 1, 1),
                (DATA, 512, 3, 2),
                (DATA + 1040, 1, 2, 0)
            ]],
            "{device:#x}: header readable, then data and status writable"
        );
        assert_eq!(m.dev.violations, Vec::<String>::new());
        let b = &m.bus;
        assert_eq!(
            (b.notifies, b.resets, b.status),
            (1, 2, 0),
            "{device:#x}: reset after use"
        );
        assert_eq!(b.unexpected, Vec::<String>::new());
    }
}

#[test]
fn nuc19_block_probe_fails_closed() {
    let cases = [
        (
            "past the end",
            block(BlkFault::None),
            8,
            Err(ProbeError::Beyond {
                sector: 8,
                capacity: 8,
            }),
        ),
        (
            "I/O error",
            block(BlkFault::IoErr),
            2,
            Err(ProbeError::BlockStatus(1)),
        ),
        (
            "status never written",
            block(BlkFault::SkipStatus),
            2,
            Err(ProbeError::BlockStatus(0xFF)),
        ),
    ];
    for (name, machine, sector, want) in cases {
        let mut out = [0xEEu8; SECTOR];
        let (got, m) = read(machine, 0x1042, sector, &mut out);
        assert_eq!(got, want, "{name}");
        assert!(
            out.iter().all(|&b| b == 0xEE),
            "{name}: no data without OK status"
        );
        assert_eq!(
            (m.bus.status, m.bus.enable),
            (0, 0),
            "{name}: reset before returning"
        );
    }
    // A capacity past 2^32 sectors is read as both halves.
    let big = (1u64 << 32) + 8;
    let mut huge = block(BlkFault::None);
    huge.bus.claimed_capacity = Some(big);
    let mut out = [0u8; SECTOR];
    assert_eq!(read(huge, 0x1042, 5, &mut out).0, Ok(big));
    let mut huge = block(BlkFault::None);
    huge.bus.claimed_capacity = Some(big);
    assert_eq!(
        read(huge, 0x1042, big, &mut out).0,
        Err(ProbeError::Beyond {
            sector: big,
            capacity: big
        })
    );
    // Past the end publishes nothing at all.
    let mut out = [0u8; SECTOR];
    let (_, m) = read(block(BlkFault::None), 0x1042, 9, &mut out);
    assert_eq!((m.dev.chains.len(), m.bus.notifies), (0, 0));
    // The wrong device type touches no register.
    let (got, m) = read(block(BlkFault::None), 0x1044, 0, &mut out);
    assert_eq!(
        got,
        Err(ProbeError::WrongDevice(VirtioDeviceClass::Entropy))
    );
    assert_eq!(m.bus.resets, 0);
}

fn console(fault: Fault, queues: u32) -> Machine {
    let mut m = Machine::new(false, fault);
    m.dev.console = Some(Vec::new());
    m.bus.queues = queues;
    // The probe's buffer frame is read by the device here.
    m.dma.push((DATA, 4096, false));
    m
}

fn write(machine: Machine, device: u16, bytes: &[u8]) -> (Result<(), ProbeError>, Machine) {
    let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = write_console(&layout, &mut regs, &mut mem, FRAMES, bytes, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

#[test]
fn nuc19_console_probe_writes_port0() {
    for device in [0x1043, 0x1003] {
        let (got, m) = write(console(Fault::None, 2), device, b"fos: ready\n");
        assert_eq!(got, Ok(()), "{device:#x}");
        assert_eq!(
            m.dev.console.as_deref(),
            Some(&b"fos: ready\n"[..]),
            "{device:#x}"
        );
        assert_eq!(
            m.dev.chains,
            vec![vec![(DATA, 11, 0, 0)]],
            "{device:#x}: one readable buffer"
        );
        let b = &m.bus;
        assert_eq!(
            (b.selected, b.notifies, b.resets, b.status),
            (1, 1, 2, 0),
            "{device:#x}: transmit queue, then reset"
        );
        assert_eq!(b.unexpected, Vec::<String>::new(), "{device:#x}");
        assert_eq!(m.dev.violations, Vec::<String>::new());
    }
    // A device that claims to have written into a transmit buffer is refused,
    // and a function without a transmit queue fails start.
    let (got, m) = write(console(Fault::Overlong, 2), 0x1043, b"x");
    assert_eq!(
        got,
        Err(ProbeError::Ring(RingIoError::Guard(
            GuardError::UsedOverlong
        )))
    );
    assert_eq!(m.bus.status, 0);
    let (got, m) = write(console(Fault::None, 1), 0x1043, b"x");
    assert_eq!(
        got,
        Err(ProbeError::Transport(PciError::QueueUnavailable(1)))
    );
    assert_eq!((m.bus.status, m.bus.notifies), (0, 0));
    // Refusals before start touch no register.
    for (device, len, want) in [
        (0x1043, 0, ProbeError::Request(0)),
        (0x1043, 4097, ProbeError::Request(4097)),
        (
            0x1044,
            1,
            ProbeError::WrongDevice(VirtioDeviceClass::Entropy),
        ),
    ] {
        let (got, m) = write(console(Fault::None, 2), device, &vec![b'x'; len]);
        assert_eq!(got, Err(want));
        assert_eq!(m.bus.resets, 0, "{want:?}");
    }
}
