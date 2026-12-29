//! `DRV.02` second lab increment: the driver-owned split ring of
//! `docs/spec/virtio.md` item 5 against a device model that reads the
//! available ring and walks descriptors from the bytes in device memory.
//! Simulated evidence about the ring and the model only.

use fos_drv_virtio::ring::{
    AVAIL_F_NO_INTERRUPT, BoundedRingQueue, BufferRegion, DESC_F_NEXT, DESC_F_WRITE, Desc, Dma,
    Layout, RingAnomaly, RingError, RingQueue, SplitRing, USED_F_NO_NOTIFY,
};
use fos_drv_virtio::{
    BLK_F_FLUSH, Buffer, Completion, Direction, Disk, DiskInfo, F_VERSION_1, Kind, MAX_CHAIN,
    MemError, Memory, Outcome, Queue, QueueError, S_OK, SECTOR, Segment, T_FLUSH, T_IN, T_OUT,
    Token,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

/// A flat device address space. `fail_at` makes one write fail.
struct Bus {
    mem: Vec<u8>,
    fail_at: Option<u64>,
}

impl Bus {
    fn new() -> Self {
        Self {
            mem: vec![0; 1 << 20],
            fail_at: None,
        }
    }
    fn u16(&self, addr: u64) -> u16 {
        let a = addr as usize;
        u16::from_le_bytes([self.mem[a], self.mem[a + 1]])
    }
    fn put(&mut self, addr: u64, bytes: &[u8]) {
        let a = addr as usize;
        self.mem[a..a + bytes.len()].copy_from_slice(bytes);
    }
}

impl Dma for Bus {
    fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        let end = addr.checked_add(bytes.len() as u64).ok_or(MemError)?;
        if self.fail_at.is_some_and(|f| addr <= f && f < end) || end > self.mem.len() as u64 {
            return Err(MemError);
        }
        self.put(addr, bytes);
        Ok(())
    }
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        let a = addr as usize;
        out.copy_from_slice(self.mem.get(a..a + out.len()).ok_or(MemError)?);
        Ok(())
    }
}

const LAYOUT: Layout = Layout {
    size: 8,
    desc: 0x1000,
    avail: 0x2000,
    used: 0x3000,
};

/// The device side of a split ring, reading only device memory.
struct Device {
    layout: Layout,
    last_avail: u16,
    used_idx: u16,
}

impl Device {
    fn new(layout: Layout) -> Self {
        Self {
            layout,
            last_avail: 0,
            used_idx: 0,
        }
    }

    /// Walk a chain from `head` in the descriptor table.
    fn walk(&self, bus: &Bus, head: u16) -> Result<Vec<Desc>, String> {
        let mut out = Vec::new();
        let mut index = head;
        loop {
            if index >= self.layout.size || out.len() >= usize::from(self.layout.size) {
                return Err(format!("bad or cyclic chain from {head}"));
            }
            let at = (self.layout.desc + 16 * u64::from(index)) as usize;
            let d = &bus.mem[at..at + 16];
            let flags = u16::from_le_bytes([d[12], d[13]]);
            let desc = Desc {
                addr: u64::from_le_bytes(d[..8].try_into().unwrap()),
                len: u32::from_le_bytes(d[8..12].try_into().unwrap()),
                writable: flags & DESC_F_WRITE != 0,
            };
            if out.last().is_some_and(|p: &Desc| p.writable) && !desc.writable {
                return Err("readable after writable".into());
            }
            out.push(desc);
            if flags & DESC_F_NEXT == 0 {
                return Ok(out);
            }
            index = u16::from_le_bytes([d[14], d[15]]);
        }
    }

    fn pop(&mut self, bus: &Bus) -> Option<(u16, Vec<Desc>)> {
        if bus.u16(self.layout.avail + 2) == self.last_avail {
            return None;
        }
        let slot = u64::from(self.last_avail % self.layout.size);
        let head = bus.u16(self.layout.avail + 4 + 2 * slot);
        self.last_avail = self.last_avail.wrapping_add(1);
        Some((head, self.walk(bus, head).expect("well-formed chain")))
    }

    fn complete(&mut self, bus: &mut Bus, id: u32, len: u32) {
        let slot = u64::from(self.used_idx % self.layout.size);
        let mut element = [0u8; 8];
        element[..4].copy_from_slice(&id.to_le_bytes());
        element[4..].copy_from_slice(&len.to_le_bytes());
        bus.put(self.layout.used + 4 + 8 * slot, &element);
        self.used_idx = self.used_idx.wrapping_add(1);
        bus.put(self.layout.used + 2, &self.used_idx.to_le_bytes());
    }
}

fn desc(addr: u64, len: u32, writable: bool) -> Desc {
    Desc {
        addr,
        len,
        writable,
    }
}

fn setup() -> (Bus, SplitRing, Device) {
    let mut bus = Bus::new();
    let ring = SplitRing::new(&mut bus, LAYOUT).unwrap();
    (bus, ring, Device::new(LAYOUT))
}

#[test]
fn drv02_ring_geometry_and_round_trip() {
    let mut bus = Bus::new();
    let bad = [
        Layout { size: 0, ..LAYOUT },
        Layout { size: 6, ..LAYOUT },
        Layout {
            size: 512,
            ..LAYOUT
        },
        Layout {
            desc: 0x1008,
            ..LAYOUT
        },
        Layout {
            avail: 0x2001,
            ..LAYOUT
        },
        Layout {
            used: 0x3002,
            ..LAYOUT
        },
        Layout {
            avail: 0x1040,
            ..LAYOUT
        }, // overlaps the descriptor table
        Layout {
            used: u64::MAX - 3,
            ..LAYOUT
        },
        Layout { desc: 0, ..LAYOUT },
        Layout { avail: 0, ..LAYOUT },
        Layout { used: 0, ..LAYOUT },
    ];
    for layout in bad {
        assert_eq!(
            SplitRing::new(&mut bus, layout).unwrap_err(),
            RingError::Geometry,
            "{layout:?}"
        );
    }
    // Polled-mode avail.flags (AVAIL_F_NO_INTERRUPT) round-trips, rejects unknown bits,
    // toggles via set_interrupts, and survives reset.
    assert_eq!(
        SplitRing::new_with_flags(&mut bus, LAYOUT, 2).unwrap_err(),
        RingError::Geometry
    );
    let mut polled = SplitRing::new_with_flags(&mut bus, LAYOUT, AVAIL_F_NO_INTERRUPT).unwrap();
    assert_eq!(polled.avail_flags(), AVAIL_F_NO_INTERRUPT);
    assert_eq!(bus.u16(LAYOUT.avail), AVAIL_F_NO_INTERRUPT);
    polled.reset(&mut bus).unwrap();
    assert_eq!(bus.u16(LAYOUT.avail), AVAIL_F_NO_INTERRUPT);
    polled.set_interrupts(&mut bus, true).unwrap();
    assert_eq!(bus.u16(LAYOUT.avail), 0);
    polled.set_interrupts(&mut bus, false).unwrap();
    assert_eq!(bus.u16(LAYOUT.avail), AVAIL_F_NO_INTERRUPT);
    let (mut bus, mut ring, mut dev) = setup();
    let shapes = [
        vec![desc(0x8000, 16, false)],
        vec![desc(0x8000, 16, false), desc(0x9000, 1, true)],
        vec![
            desc(0x8000, 16, false),
            desc(0x8100, 512, false),
            desc(0x9000, 4096, true),
            desc(0xA000, 1, true),
        ],
    ];
    for shape in &shapes {
        let token = ring.submit(&mut bus, shape).unwrap();
        let (head, seen) = dev.pop(&bus).unwrap();
        assert_eq!(&seen, shape);
        let writable: u32 = shape.iter().filter(|d| d.writable).map(|d| d.len).sum();
        dev.complete(&mut bus, u32::from(head), writable);
        assert_eq!(
            ring.reap(&bus),
            Ok(Some(Completion {
                token,
                written: writable
            }))
        );
        assert_eq!(ring.reap(&bus), Ok(None));
        assert!(ring.census());
    }
    assert_eq!((ring.in_flight(), ring.free_descriptors()), (0, 8));
}

#[test]
fn drv02_out_of_order_completion_never_reuses_live_descriptors() {
    // The case that a slot choice by available index gets wrong.
    let (mut bus, mut ring, mut dev) = setup();
    let two = |base: u64| vec![desc(base, 16, false), desc(base + 0x100, 8, true)];
    let a = ring.submit(&mut bus, &two(0x8000)).unwrap();
    let b = ring.submit(&mut bus, &two(0x9000)).unwrap();
    let (head_a, chain_a) = dev.pop(&bus).unwrap();
    let (head_b, _) = dev.pop(&bus).unwrap();
    dev.complete(&mut bus, u32::from(head_b), 8);
    assert_eq!(ring.reap(&bus).unwrap().unwrap().token, b);
    // Three more chains: the free list hands out never-used descriptors
    // before B's, oldest first, and never A's.
    let mut heads = Vec::new();
    for base in [0xA000, 0xB000, 0xC000] {
        ring.submit(&mut bus, &two(base)).unwrap();
        heads.push(dev.pop(&bus).unwrap().0);
        assert!(ring.census());
    }
    assert_eq!(heads, vec![4, 6, head_b]);
    assert_eq!(
        dev.walk(&bus, head_a).unwrap(),
        chain_a,
        "A's chain changed while live"
    );
    dev.complete(&mut bus, u32::from(head_a), 8);
    assert_eq!(ring.reap(&bus).unwrap().unwrap().token, a);
    assert!(ring.census());
}

#[test]
fn drv02_hostile_used_ring_stops_the_queue() {
    type Inject = fn(&mut Bus, &mut Device, u16);
    type Case = (&'static str, Inject, fn(RingAnomaly) -> bool);
    let cases: [Case; 6] = [
        (
            "index jump",
            |bus, dev, head| {
                dev.complete(bus, u32::from(head), 1);
                dev.complete(bus, u32::from(head), 1);
            },
            |a| {
                a == RingAnomaly::IndexJump {
                    advanced: 2,
                    in_flight: 1,
                }
            },
        ),
        (
            "bad id",
            |bus, dev, _| dev.complete(bus, 8, 1),
            |a| a == RingAnomaly::BadId(8),
        ),
        (
            "interior index",
            |bus, dev, head| dev.complete(bus, u32::from(head) + 1, 1),
            |a| matches!(a, RingAnomaly::NotHead(_)),
        ),
        (
            "free index",
            |bus, dev, _| dev.complete(bus, 7, 1),
            |a| a == RingAnomaly::NotHead(7),
        ),
        (
            "overlong",
            |bus, dev, head| dev.complete(bus, u32::from(head), 9),
            |a| {
                matches!(
                    a,
                    RingAnomaly::Overlong {
                        len: 9,
                        capacity: 8,
                        ..
                    }
                )
            },
        ),
        (
            "duplicate",
            |bus, dev, head| {
                dev.complete(bus, u32::from(head), 8);
                dev.complete(bus, u32::from(head), 8);
            },
            |a| a == RingAnomaly::NotHead(0),
        ),
    ];
    for (name, inject, expect) in cases {
        let (mut bus, mut ring, mut dev) = setup();
        let chain = [desc(0x8000, 16, false), desc(0x9000, 8, true)];
        ring.submit(&mut bus, &chain).unwrap();
        let (head, _) = dev.pop(&bus).unwrap();
        if name == "duplicate" {
            // Keep a second chain in flight so the jump check passes.
            ring.submit(&mut bus, &chain).unwrap();
        }
        inject(&mut bus, &mut dev, head);
        let mut result = ring.reap(&bus);
        while let Ok(Some(_)) = result {
            result = ring.reap(&bus);
        }
        let anomaly = result.expect_err(name);
        assert!(expect(anomaly), "{name}: {anomaly:?}");
        assert_eq!(ring.stopped(), Some(anomaly));
        assert_eq!(ring.reap(&bus), Err(anomaly));
        // The stop holds even if the device then rewrites a valid element.
        let (slot, live) = if name == "duplicate" {
            (1u16, 2u32)
        } else {
            (0, 0)
        };
        let mut element = [0u8; 8];
        element[..4].copy_from_slice(&live.to_le_bytes());
        bus.put(LAYOUT.used + 4 + 8 * u64::from(slot), &element);
        bus.put(LAYOUT.used + 2, &(slot + 1).to_le_bytes());
        assert_eq!(ring.reap(&bus), Err(anomaly), "{name}: stop not sticky");
        assert_eq!(ring.submit(&mut bus, &chain), Err(QueueError::Refused));
        assert!(ring.census(), "{name}: nothing it named was freed");
    }
}

#[test]
fn drv02_refused_submissions_publish_nothing() {
    let (mut bus, mut ring, _) = setup();
    let r = |a, l| desc(a, l, false);
    let w = |a, l| desc(a, l, true);
    let refused: [Vec<Desc>; 5] = [
        vec![],
        vec![r(0x8000, 0)],
        vec![w(0x8000, 8), r(0x9000, 8)],
        vec![r(u64::MAX - 1, 8)],
        vec![r(0x8000, 8); MAX_CHAIN + 1],
    ];
    for chain in refused {
        assert_eq!(ring.submit(&mut bus, &chain), Err(QueueError::Refused));
        assert_eq!((bus.u16(LAYOUT.avail + 2), ring.free_descriptors()), (0, 8));
    }
    assert_eq!(
        ring.submit(&mut bus, &[r(0x8000, 8); 9]),
        Err(QueueError::Full)
    );
    // A memory failure part way through a chain returns every descriptor.
    ring.submit(&mut bus, &[r(0x8000, 8); 3]).unwrap();
    bus.fail_at = Some(LAYOUT.desc + 16 * 4);
    assert_eq!(
        ring.submit(&mut bus, &[r(0x8000, 8); 3]),
        Err(QueueError::Refused)
    );
    assert_eq!((bus.u16(LAYOUT.avail + 2), ring.free_descriptors()), (1, 5));
    assert!(ring.census());
    bus.fail_at = None;
    ring.submit(&mut bus, &[r(0x8000, 8); 5]).unwrap();
    assert_eq!(ring.free_descriptors(), 0);
    assert!(ring.census());
    // Kick suppression follows used.flags.
    assert!(ring.needs_kick(&bus));
    bus.put(LAYOUT.used, &USED_F_NO_NOTIFY.to_le_bytes());
    assert!(!ring.needs_kick(&bus));
}

#[test]
fn drv02_wraparound_differential() {
    let (mut bus, mut ring, mut dev) = setup();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    // Token to the chain submitted, and popped heads not yet completed.
    let mut submitted: BTreeMap<Token, Vec<Desc>> = BTreeMap::new();
    let mut popped: Vec<(u16, Vec<Desc>)> = Vec::new();
    let mut completed = 0u32;
    for step in 0..200_000u32 {
        if next() % 2 == 0 {
            let len = (next() % 4 + 1) as usize;
            let chain: Vec<Desc> = (0..len)
                .map(|i| desc(0x8000 + u64::from(step) * 64 + i as u64, 4, i + 1 == len))
                .collect();
            match ring.submit(&mut bus, &chain) {
                Ok(token) => {
                    submitted.insert(token, chain);
                }
                Err(e) => assert!(e == QueueError::Full && ring.free_descriptors() < len),
            }
            while let Some(p) = dev.pop(&bus) {
                popped.push(p);
            }
        } else if !popped.is_empty() {
            let (head, chain) = popped.swap_remove((next() % popped.len() as u64) as usize);
            dev.complete(&mut bus, u32::from(head), 4);
            let done = ring.reap(&bus).unwrap().unwrap();
            assert_eq!(submitted.remove(&done.token), Some(chain), "step {step}");
            completed += 1;
        }
        assert!(ring.census(), "step {step}");
        assert_eq!(usize::from(ring.in_flight()), submitted.len());
    }
    assert!(
        completed > u32::from(u16::MAX),
        "indices wrapped: {completed}"
    );
}

/// Driver buffers at fixed device addresses, shared by the disk and the ring.
#[derive(Clone)]
struct Shared(Rc<RefCell<Bus>>);

const IOVA_STEP: u64 = 0x1_0000;

fn iova(buffer: Buffer) -> Option<u64> {
    (buffer.0 < 4).then(|| 0x4_0000 + u64::from(buffer.0) * IOVA_STEP)
}

impl Memory for Shared {
    fn write(&mut self, buffer: Buffer, offset: u64, bytes: &[u8]) -> Result<(), MemError> {
        let base = iova(buffer).ok_or(MemError)?;
        self.0.borrow_mut().write(base + offset, bytes)
    }
    fn read(&self, buffer: Buffer, offset: u64, out: &mut [u8]) -> Result<(), MemError> {
        let base = iova(buffer).ok_or(MemError)?;
        self.0.borrow().read(base + offset, out)
    }
}

impl Dma for Shared {
    fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        self.0.borrow_mut().write(addr, bytes)
    }
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        self.0.borrow().read(addr, out)
    }
}

/// A virtio-blk backend over the byte-level device: write-through sectors.
fn serve_blk(bus: &mut Bus, chain: &[Desc], disk: &mut [u8]) -> u32 {
    let h = chain[0];
    let at = h.addr as usize;
    let kind = u32::from_le_bytes(bus.mem[at..at + 4].try_into().unwrap());
    let sector = u64::from_le_bytes(bus.mem[at + 8..at + 16].try_into().unwrap()) as usize;
    let (status, data) = chain[1..].split_last().unwrap();
    let mut pos = sector * SECTOR as usize;
    let mut written = 1;
    for d in data {
        let (a, n) = (d.addr as usize, d.len as usize);
        match kind {
            T_IN => {
                bus.mem[a..a + n].copy_from_slice(&disk[pos..pos + n]);
                written += d.len;
            }
            T_OUT => disk[pos..pos + n].copy_from_slice(&bus.mem[a..a + n]),
            _ => {}
        }
        pos += n;
    }
    assert!(matches!(kind, T_IN | T_OUT | T_FLUSH));
    bus.put(status.addr, &[S_OK]);
    written
}

type Iova = fn(Buffer) -> Option<u64>;

fn rq<'a>(ring: &'a mut SplitRing, dma: &'a mut Shared) -> RingQueue<'a, Shared, Iova> {
    RingQueue { ring, dma, iova }
}

#[test]
fn drv02_disk_over_split_ring_end_to_end() {
    let shared = Shared(Rc::new(RefCell::new(Bus::new())));
    let (mut dma, mut mem) = (shared.clone(), shared.clone());
    let mut ring = SplitRing::new(&mut dma, LAYOUT).unwrap();
    let mut dev = Device::new(LAYOUT);
    let mut config = vec![0u8; 8];
    config[..8].copy_from_slice(&64u64.to_le_bytes());
    let info = DiskInfo::new(F_VERSION_1 | BLK_F_FLUSH, &config).unwrap();
    let (header, data) = (Buffer(0), Buffer(1));
    let mut disk = Disk::new(info, header, 2).unwrap();
    let mut image = vec![0u8; 64 * SECTOR as usize];
    let bytes: Vec<u8> = (0..1024).map(|i| (i * 7) as u8).collect();
    Memory::write(&mut mem, data, 0, &bytes).unwrap();
    let d = |offset, len| fos_drv_virtio::Data {
        buffer: data,
        offset,
        len,
    };
    let w = disk
        .write(
            &mut rq(&mut ring, &mut dma),
            &mut mem,
            10,
            &[d(0, 512), d(512, 512)],
        )
        .unwrap();
    let f = disk.flush(&mut rq(&mut ring, &mut dma), &mut mem).unwrap();
    // Both slots are busy, so a third request waits.
    let busy = disk.read(&mut rq(&mut ring, &mut dma), &mut mem, 10, &[d(4096, 1024)]);
    assert!(busy.is_err());
    let mut done = Vec::new();
    loop {
        let popped = dev.pop(&shared.0.borrow());
        let Some((head, chain)) = popped else { break };
        let written = serve_blk(&mut shared.0.borrow_mut(), &chain, &mut image);
        dev.complete(&mut shared.0.borrow_mut(), u32::from(head), written);
    }
    while let Some(c) = ring.reap(&dma).unwrap() {
        done.push(disk.complete(&mem, c).unwrap());
    }
    assert_eq!(
        done.iter()
            .map(|x| (x.req, x.kind, x.outcome))
            .collect::<Vec<_>>(),
        vec![(w, Kind::Write, Outcome::Ok), (f, Kind::Flush, Outcome::Ok)]
    );
    assert_eq!(&image[10 * 512..12 * 512], &bytes[..]);
    let r = disk
        .read(&mut rq(&mut ring, &mut dma), &mut mem, 10, &[d(4096, 1024)])
        .unwrap();
    let (head, chain) = dev.pop(&shared.0.borrow()).unwrap();
    let written = serve_blk(&mut shared.0.borrow_mut(), &chain, &mut image);
    dev.complete(&mut shared.0.borrow_mut(), u32::from(head), written);
    let c = ring.reap(&dma).unwrap().unwrap();
    assert_eq!(disk.complete(&mem, c).unwrap().req, r);
    let mut back = vec![0u8; 1024];
    Memory::read(&mem, data, 4096, &mut back).unwrap();
    assert_eq!(back, bytes);
    assert!(ring.census() && disk.census());
}

#[test]
fn drv02_reset_forgets_chains_but_never_reuses_tokens() {
    let (mut bus, mut ring, mut dev) = setup();
    let chain = [desc(0x8000, 16, false), desc(0x9000, 1, true)];
    let before: Vec<Token> = (0..3)
        .map(|_| ring.submit(&mut bus, &chain).unwrap())
        .collect();
    // The device completes the first chain, but is reset before the driver
    // reaps it: the completion goes with the rings.
    let (head, _) = dev.pop(&bus).unwrap();
    dev.complete(&mut bus, u32::from(head), 1);
    ring.reset(&mut bus).unwrap();
    assert_eq!((ring.in_flight(), ring.free_descriptors()), (0, 8));
    assert_eq!(ring.reap(&bus), Ok(None));
    assert!(ring.census());
    // The reset device starts from index 0; the ring's tokens do not.
    let mut dev = Device::new(LAYOUT);
    let after = ring.submit(&mut bus, &chain).unwrap();
    assert!(before.iter().all(|t| t.0 < after.0), "{before:?} {after:?}");
    let (head, _) = dev.pop(&bus).unwrap();
    dev.complete(&mut bus, u32::from(head), 1);
    assert_eq!(
        ring.reap(&bus),
        Ok(Some(Completion {
            token: after,
            written: 1
        }))
    );
    // Descriptors overlapping the ring's own DMA regions (`desc`/`avail`/`used`) must be refused
    // before publishing or consuming any descriptor slots.
    for addr in [LAYOUT.desc, LAYOUT.avail, LAYOUT.used] {
        assert_eq!(
            ring.submit(&mut bus, &[desc(addr, 16, true)]),
            Err(QueueError::Refused)
        );
        assert_eq!((ring.in_flight(), ring.free_descriptors()), (0, 8));
    }
    // Null descriptor IOVA (`addr == 0`) must be refused without consuming descriptors.
    assert_eq!(
        ring.submit(&mut bus, &[desc(0, 16, true)]),
        Err(QueueError::Refused)
    );
    assert_eq!((ring.in_flight(), ring.free_descriptors()), (0, 8));
    // BoundedRingQueue enforces per-buffer byte bounds and write permission before publishing.
    let region = |buf: Buffer| match buf.0 {
        0 => Some(BufferRegion {
            iova: 0x8000,
            len: 64,
            writable: false,
        }),
        1 => Some(BufferRegion {
            iova: 0x9000,
            len: 64,
            writable: true,
        }),
        2 => Some(BufferRegion {
            iova: 0,
            len: 64,
            writable: true,
        }),
        3 => Some(BufferRegion {
            iova: u64::MAX - 16,
            len: 64,
            writable: true,
        }),
        _ => None,
    };
    let mut bq = BoundedRingQueue {
        ring: &mut ring,
        dma: &mut bus,
        region,
    };
    // Null region IOVA and wrapping region end refused before publishing.
    for bad_buf in [Buffer(2), Buffer(3)] {
        assert_eq!(
            bq.submit(&[Segment {
                buffer: bad_buf,
                offset: 0,
                len: 8,
                direction: Direction::DeviceWrite,
            }]),
            Err(QueueError::Refused)
        );
    }
    // DeviceWrite into read-only Buffer(0) refused.
    assert_eq!(
        bq.submit(&[Segment {
            buffer: Buffer(0),
            offset: 0,
            len: 16,
            direction: Direction::DeviceWrite,
        }]),
        Err(QueueError::Refused)
    );
    // Out-of-bounds offset + len refused.
    assert_eq!(
        bq.submit(&[Segment {
            buffer: Buffer(1),
            offset: 48,
            len: 32,
            direction: Direction::DeviceWrite,
        }]),
        Err(QueueError::Refused)
    );
    // Unmapped buffer refused.
    assert_eq!(
        bq.submit(&[Segment {
            buffer: Buffer(9),
            offset: 0,
            len: 8,
            direction: Direction::DeviceRead,
        }]),
        Err(QueueError::Refused)
    );
    // Valid read + write chain succeeds.
    assert!(
        bq.submit(&[
            Segment {
                buffer: Buffer(0),
                offset: 0,
                len: 16,
                direction: Direction::DeviceRead,
            },
            Segment {
                buffer: Buffer(1),
                offset: 0,
                len: 64,
                direction: Direction::DeviceWrite,
            },
        ])
        .is_ok()
    );
    assert!(ring.census());
}
