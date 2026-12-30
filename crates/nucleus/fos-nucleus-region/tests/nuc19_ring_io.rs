//! `NUC.19` byte-level ring publication against a device that reads only
//! ring bytes: it never sees the guard's bookkeeping. An eager device
//! consumes the moment `avail.idx` is released, so a chain that is not fully
//! written by then is caught. Simulated evidence only.

use fos_frame_sync::{AllocBudget, PAGE_SIZE};
use fos_nucleus_object::Rights;
use fos_nucleus_region::block_ring::{
    BlockBackend, BlockDeviceRuntime, BlockError, BlockOp, BlockSqe, BlockStatus, IoPriority,
    SIM_BLOCK_BYTES, SQE_FLAG_FUA, SQE_FLAG_PREFLUSH, VOL_RIGHT_FLUSH, VOL_RIGHT_READ,
    VOL_RIGHT_WRITE, crc32_ieee, read_gpt,
};
use fos_nucleus_region::bootfs::{
    BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, BootfsInput, MODE_EXEC, MODE_READ, build_bootfs,
};
use fos_nucleus_region::net_proto::{
    ArpPacket, DATAGRAM_BYTES_WAITING, DATAGRAM_SOCKETS, DATAGRAMS_WAITING, Datagram,
    DatagramError, DatagramTable, Delivered, ETHERTYPE_ARP, ETHERTYPE_IPV4, EVERY_ADDRESS, Ended,
    EthHeader, NeighborTable, PROTO_ICMP, PROTO_UDP, decode_eth, encode_arp, encode_eth,
    encode_icmp_error, encode_ipv4, encode_udp_ipv4,
};
use fos_nucleus_region::virtio_pci::{Bar, Layout, NO_VECTOR, PciError, Regs, Width, parse};
use fos_nucleus_region::virtio_ring_io::{
    AVAIL_F_NO_INTERRUPT, BlockFrames, MAX_FRAME, NetFrames, NetLink, ProbeError, ProbeFrames,
    Reaped, RingIoError, RingMemory, SECTOR, SECTORS_PER_READ_SESSION, VirtioBlkBackend, WAIT_NS,
    exchange_frame, harvest_entropy, init_rings, init_rings_with, net_mac, publish, read_console,
    read_sector, read_sectors, read_sectors_by_interrupt, reap, write_console, write_sectors,
};
use fos_nucleus_region::virtqueue_guard::{
    DmaDirection, GuardDescRequest, GuardError, MsixWindow, VIRTIO_F_VERSION_1,
    VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_MQ, VirtioDeviceClass, VirtqueueGuard,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

const DESC: u64 = 0x30_0000;
const AVAIL: u64 = DESC + PAGE_SIZE;
const USED: u64 = DESC + 2 * PAGE_SIZE;
const DATA: u64 = 0x40_0000;
const HEADER: u64 = 0x50_0000;
const SIZE: u16 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BlkFault {
    None,
    /// Complete with `VIRTIO_BLK_S_IOERR` from this sector on.
    IoErrFrom(usize),
    /// Never write the status byte from this sector on.
    SkipStatusFrom(usize),
    /// Answer a flush with this status and keep the cache volatile.
    FlushStatus(u8),
    /// Never write a flush's status byte, and keep the cache volatile.
    FlushSilent,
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
    /// A virtio console receive stream: bytes the host pushes to receiveq (queue 0).
    console_rx: Option<Vec<u8>>,
    /// The sector of each read or write request served, in order.
    asked: Vec<u64>,
    /// Each block request's type and sector, in order.
    ops: Vec<(u32, u64)>,
    /// Written sectors a write-back cache holds until a flush; lost on power
    /// cut. The disk itself is what survives.
    cache: BTreeMap<usize, Vec<u8>>,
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
                console_rx: None,
                asked: Vec::new(),
                ops: Vec::new(),
                cache: BTreeMap::new(),
                blk_fault: BlkFault::None,
                chains: Vec::new(),
                held: Vec::new(),
                hold: false,
                violations: Vec::new(),
            },
            dma: vec![(DATA, PAGE_SIZE, true), (HEADER, PAGE_SIZE, false)],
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
                    if let Some(rx) = self.dev.console_rx.as_mut() {
                        let n = (len as usize).min(rx.len());
                        let chunk: Vec<u8> = rx.drain(..n).collect();
                        self.put(addr, &chunk);
                        written += n as u32;
                    } else {
                        let n = len.min(self.dev.want - written);
                        let fill: Vec<u8> = (0..n)
                            .map(|i| (head as u32 * 7 + written + i) as u8)
                            .collect();
                        self.put(addr, &fill);
                        written += n;
                    }
                }
                if flags & 1 == 0 {
                    break;
                }
                cursor = next;
            }
            if self.dev.disk.is_some() {
                written = self.serve_block(&walked);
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

    /// A virtio-blk request: a readable header, then for a read writable
    /// data, for a write readable data, and for a flush nothing, then a
    /// writable status. Writes go to a write-back cache when `FLUSH` was
    /// negotiated and to the disk otherwise; a flush empties the cache onto
    /// the disk. Returns the bytes written.
    fn serve_block(&mut self, walked: &[(u64, u32, u16, u16)]) -> u32 {
        let Some(&hdr) = walked.first() else {
            self.dev.violations.push("empty block chain".into());
            return 0;
        };
        let h = self.get(hdr.0, 16);
        let kind = u32::from_le_bytes(h[..4].try_into().unwrap());
        let sector = u64::from_le_bytes(h[8..].try_into().unwrap());
        self.dev.ops.push((kind, sector));
        let readable = |d: &(u64, u32, u16, u16), len: u32| d.1 == len && d.2 & 2 == 0;
        let writable = |d: &(u64, u32, u16, u16), len: u32| d.1 == len && d.2 & 2 != 0;
        let writeback = self.bus.driver_features & BLK_F_FLUSH != 0;
        let fault = self.dev.blk_fault;
        let (status_at, data_written) = match (kind, walked) {
            (0 | 1, [hdr, data, status]) => {
                let reading = kind == 0;
                let count = data.1 as usize / 512;
                let shape = readable(hdr, 16)
                    && writable(status, 1)
                    && (1..=8).contains(&count)
                    && if reading {
                        writable(data, count as u32 * 512)
                    } else {
                        readable(data, count as u32 * 512)
                    };
                if !shape {
                    self.dev
                        .violations
                        .push(format!("block request {kind} {walked:x?}"));
                }
                let at = sector as usize;
                self.dev.asked.push(sector);
                let end = at + count;
                let fits = end * 512 <= self.dev.disk.as_ref().map_or(0, Vec::len);
                let failing = matches!(fault, BlkFault::IoErrFrom(n) if end > n);
                let read_only = !reading && self.bus.extra & BLK_F_RO != 0;
                if read_only {
                    self.dev
                        .violations
                        .push(format!("write to read-only {sector}"));
                }
                let ok = fits && !failing && !read_only;
                // A device may fill the buffer and still report an error.
                if fits && reading {
                    for (i, at) in (at..end).enumerate() {
                        let bytes = self.dev.cache.get(&at).cloned().unwrap_or_else(|| {
                            self.dev.disk.as_ref().unwrap()[at * 512..(at + 1) * 512].to_vec()
                        });
                        self.put(data.0 + i as u64 * 512, &bytes);
                    }
                }
                // A write that fails can have stored the sectors before the bad one.
                let good = match fault {
                    BlkFault::IoErrFrom(n) => end.min(n),
                    _ => end,
                };
                if fits && !reading && !read_only {
                    for (i, at) in (at..good).enumerate() {
                        let bytes = self.get(data.0 + i as u64 * 512, 512);
                        if writeback {
                            self.dev.cache.insert(at, bytes);
                        } else {
                            self.dev.disk.as_mut().unwrap()[at * 512..(at + 1) * 512]
                                .copy_from_slice(&bytes);
                        }
                    }
                }
                let silent = matches!(fault, BlkFault::SkipStatusFrom(n) if end > n);
                let status = (!silent).then_some((status.0, if ok { 0 } else { 1 }));
                (status, if ok && reading { data.1 } else { 0 })
            }
            (4, [hdr, status]) => {
                if !readable(hdr, 16) || !writable(status, 1) || sector != 0 {
                    self.dev
                        .violations
                        .push(format!("flush {sector} {walked:x?}"));
                }
                let answer = match fault {
                    BlkFault::FlushStatus(code) => Some(code),
                    BlkFault::FlushSilent => None,
                    _ => Some(0),
                };
                if answer == Some(0) {
                    let cache = std::mem::take(&mut self.dev.cache);
                    let disk = self.dev.disk.as_mut().unwrap();
                    for (at, bytes) in cache {
                        disk[at * 512..(at + 1) * 512].copy_from_slice(&bytes);
                    }
                }
                (answer.map(|code| (status.0, code)), 0)
            }
            _ => {
                self.dev
                    .violations
                    .push(format!("block request {kind} of {}", walked.len()));
                return 0;
            }
        };
        if let Some((at, code)) = status_at {
            self.put(at, &[code]);
        }
        data_written + 1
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
        // The queue's vector fires after the used ring is written, unless
        // the driver asked for no interrupts.
        let asked = self.u16_at(AVAIL) & AVAIL_F_NO_INTERRUPT == 0;
        let b = &mut self.bus;
        if asked && b.vector.is_some() && b.quiet_after.is_none_or(|n| b.interrupts < n) {
            b.interrupts += 1;
        }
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
        g.register_buffer(
            h,
            pa / PAGE_SIZE,
            PAGE_SIZE,
            rights,
            false,
            false,
            &mut budget,
        )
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
    // A driver that waits for interrupts asks for them.
    init_rings_with(&g, &mut m, 0, 0).unwrap();
    assert_eq!(m.u16_at(AVAIL), 0);
    m.put(AVAIL, &[0xAB; 4]);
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
        (vec![harvest(PAGE_SIZE - 6)], GuardError::ExtentOutOfBounds),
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
const BLK_F_RO: u64 = 1 << 5;
const BLK_F_FLUSH: u64 = 1 << 9;
const BLK_F_CONFIG_WCE: u64 = 1 << 11;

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
    /// Features offered beyond [`OFFERED`].
    extra: u64,
    /// Queues the function offers; 0 means 1.
    queues: u32,
    selected: u32,
    unexpected: Vec<String>,
    /// The queue's MSI-X vector; `None` reads as `NO_VECTOR`, as after reset.
    vector: Option<u32>,
    /// Every vector the driver wrote.
    vectors: Vec<u32>,
    /// Interrupts the queue's vector delivered, and how often the driver
    /// waited for one.
    interrupts: u64,
    waits: u32,
    /// The entry delivers no more than this many interrupts.
    quiet_after: Option<u64>,
    /// A clock in nanoseconds, and how far each reading of it moves it on.
    clock: Option<(u64, u64)>,
    /// A notified device stands still until the clock shows this.
    still_until: u64,
    owed: bool,
}

/// MSI-X entries in [`rng_config`]'s table.
const MSIX_VECTORS: u32 = 2;

impl Machine {
    fn reg_read(&mut self, pa: u64, width: Width) -> u32 {
        let b = &self.bus;
        match (pa - BAR4, width) {
            (0x04, Width::B4) => ((OFFERED | b.extra) >> (32 * b.device_select)) as u32,
            (0x0C, Width::B4) => (b.driver_features >> (32 * b.driver_select)) as u32,
            (0x12, Width::B2) => b.queues.max(1),
            (0x14, Width::B1) => b.status,
            (0x15, Width::B1) => 0,
            (0x18, Width::B2) => b.size,
            (0x1A, Width::B2) => b.vector.unwrap_or(u32::from(NO_VECTOR)),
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
                b.vector = None;
                self.dev.last_avail = 0;
                self.dev.used_idx = 0;
            }
            (0x14, Width::B1) => {
                let bad = b.driver_features & !(OFFERED | b.extra) != 0 || b.reject_features;
                b.status = if bad { value & !0x08 } else { value };
            }
            (0x16, Width::B2) => {
                if value >= b.queues.max(1) {
                    b.unexpected.push(format!("queue select {value}"));
                }
                b.selected = value;
            }
            (0x18, Width::B2) => b.size = value,
            // An entry the table lacks reads back as no vector, as in QEMU.
            (0x1A, Width::B2) => {
                b.vectors.push(value);
                b.vector = (value < MSIX_VECTORS).then_some(value);
            }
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
                let still = b.clock.is_some_and(|(now, _)| now < b.still_until);
                if still {
                    b.owed = true;
                } else if !b.silent {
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

    fn wait_interrupt(&mut self) -> Option<u64> {
        let b = &mut self.0.borrow_mut().bus;
        b.waits += 1;
        (b.interrupts > 0).then_some(b.interrupts)
    }

    fn now(&mut self) -> Option<u64> {
        let mut m = self.0.borrow_mut();
        let (now, step) = m.bus.clock?;
        let now = now + step;
        m.bus.clock = Some((now, step));
        if m.bus.owed && now >= m.bus.still_until {
            m.bus.owed = false;
            m.consume();
        }
        Some(now)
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
        (
            0x1044,
            FRAMES,
            PAGE_SIZE as usize + 1,
            ProbeError::Request(PAGE_SIZE as usize + 1),
        ),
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
    // The device reads what is written, and writes the status next to the
    // header it reads.
    m.dma.push((DATA, PAGE_SIZE, false));
    m.dma.push((HEADER, PAGE_SIZE, true));
    m
}

const DISK_FRAMES: BlockFrames = BlockFrames {
    queue: FRAMES,
    request: HEADER,
};

fn read(
    machine: Machine,
    device: u16,
    sector: u64,
    out: &mut [u8; SECTOR],
) -> (Result<u64, ProbeError>, Machine) {
    let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = read_sector(&layout, &mut regs, &mut mem, DISK_FRAMES, sector, out, 4);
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
                (HEADER, 16, 1, 1),
                (DATA, 512, 3, 2),
                (HEADER + 16, 1, 2, 0)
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
            block(BlkFault::IoErrFrom(0)),
            2,
            Err(ProbeError::BlockStatus(1)),
        ),
        (
            "status never written",
            block(BlkFault::SkipStatusFrom(0)),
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
    // The frame of the header and the status is checked like the others.
    for (request, want) in [
        (DATA, ProbeError::SharedFrame(DATA)),
        (USED, ProbeError::SharedFrame(USED)),
        (HEADER + 16, ProbeError::Unaligned(HEADER + 16)),
    ] {
        let frames = BlockFrames {
            request,
            ..DISK_FRAMES
        };
        let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
        let hw = Rc::new(RefCell::new(block(BlkFault::None)));
        let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
        let got = read_sector(&layout, &mut regs, &mut mem, frames, 0, &mut out, 4);
        assert_eq!(got, Err(want));
        assert_eq!((hw.borrow().bus.resets, hw.borrow().mem.len()), (0, 0));
    }
    // The wrong device type touches no register.
    let (got, m) = read(block(BlkFault::None), 0x1044, 0, &mut out);
    assert_eq!(
        got,
        Err(ProbeError::WrongDevice(VirtioDeviceClass::Entropy))
    );
    assert_eq!(m.bus.resets, 0);
}

fn read_many(machine: Machine, first: u64, out: &mut [u8]) -> (Result<u64, ProbeError>, Machine) {
    let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = read_sectors(&layout, &mut regs, &mut mem, DISK_FRAMES, first, out, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

fn read_routed(
    machine: Machine,
    first: u64,
    out: &mut [u8],
    vector: u16,
) -> (Result<u64, ProbeError>, Machine) {
    let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = read_sectors_by_interrupt(
        &layout,
        &mut regs,
        &mut mem,
        DISK_FRAMES,
        first,
        out,
        (4, vector),
    );
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

#[test]
fn nuc19_block_read_completes_by_the_queue_interrupt() {
    // Two requests, each reaped only after one more interrupt: the queue
    // named the entry, read back, and the driver asked for interrupts.
    let two_pages = || {
        let mut m = block(BlkFault::None);
        m.dev.disk = Some(disk(16));
        m
    };
    let mut out = [0u8; 16 * SECTOR];
    let (got, m) = read_routed(two_pages(), 0, &mut out, 1);
    assert_eq!(got, Ok(16));
    assert_eq!(out.to_vec(), disk(16));
    assert_eq!(sectors_asked(&m), [0, 8]);
    assert_eq!(m.u16_at(AVAIL), 0);
    let b = &m.bus;
    assert_eq!((b.vectors.clone(), b.interrupts, b.waits), (vec![1], 2, 2));
    // Reset leaves the queue without a vector again.
    assert_eq!((b.vector, b.notifies, b.resets, b.status), (None, 2, 2, 0));
    assert_eq!(b.unexpected, Vec::<String>::new());
    assert_eq!(m.dev.violations, Vec::<String>::new());
    // Polling names no vector, asks for no interrupts and never waits.
    let mut out = [0u8; SECTOR];
    let (got, m) = read_many(block(BlkFault::None), 3, &mut out);
    assert_eq!(got, Ok(8));
    assert_eq!(m.u16_at(AVAIL), AVAIL_F_NO_INTERRUPT);
    let b = &m.bus;
    assert_eq!((b.vectors.len(), b.interrupts, b.waits), (0, 0, 0));

    // An entry the device refuses fails the function before the queue is
    // enabled or anything published; no vector is refused as well.
    for (vector, read) in [
        (MSIX_VECTORS as u16, u32::from(NO_VECTOR)),
        (NO_VECTOR, 0xFFFF),
    ] {
        let mut out = [0xEEu8; SECTOR];
        let (got, m) = read_routed(block(BlkFault::None), 0, &mut out, vector);
        assert_eq!(
            got,
            Err(ProbeError::Transport(PciError::QueueVector {
                asked: vector,
                read
            }))
        );
        let b = &m.bus;
        assert_eq!((b.enable, b.notifies, b.resets, b.waits), (0, 0, 2, 0));
        assert_eq!(m.dev.chains.len(), 0);
    }
    // A device that completes without interrupting is refused, and no
    // device byte remains in the buffer.
    let mut deaf = block(BlkFault::None);
    deaf.bus.quiet_after = Some(0);
    let mut out = [0xEEu8; SECTOR];
    let (got, m) = read_routed(deaf, 2, &mut out, 1);
    assert_eq!(got, Err(ProbeError::NoInterrupt));
    assert_eq!((m.bus.waits, m.bus.resets), (1, 2));
    assert_eq!(out, [0xEE; SECTOR]);
    // One interrupt for two requests: the second wait sees no new delivery
    // and the first request's sectors, already copied, are zeroed.
    let mut once = two_pages();
    once.bus.quiet_after = Some(1);
    let mut out = [0xEEu8; 16 * SECTOR];
    let (got, m) = read_routed(once, 0, &mut out, 0);
    assert_eq!(got, Err(ProbeError::NoInterrupt));
    assert_eq!((m.bus.interrupts, m.bus.waits, m.bus.resets), (1, 2, 2));
    assert_eq!(out[..8 * SECTOR], [0; 8 * SECTOR]);
    assert_eq!(out[8 * SECTOR..], [0xEE; 8 * SECTOR]);
}

/// The first sector of each served block request, in order.
fn sectors_asked(m: &Machine) -> Vec<u64> {
    m.dev.asked.clone()
}

#[test]
fn nuc19_block_probe_rereads_a_bootfs_page() {
    // A boot filesystem on the disk. STO.02 verifies a page reread through
    // the virtio-blk probe exactly as it verifies one faulted from memory.
    let mut alloc = AllocBudget::unlimited();
    let init: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
    let inputs = [
        BootfsInput {
            path: "/hello.txt",
            mode: MODE_READ,
            body: b"hello from the disk\n",
        },
        BootfsInput {
            path: "/init",
            mode: MODE_READ | MODE_EXEC,
            body: &init,
        },
    ];
    let built = build_bootfs(&inputs, &mut alloc).unwrap();
    let mut image = built.image.as_slice().to_vec();
    image.resize(image.len().next_multiple_of(BOOTFS_PAGE_SIZE), 0);
    let mut archive = BootfsArchive::mount(&image, Some(built.root_digest), &mut alloc).unwrap();
    let init_obj = archive.open_sealed("/init", &mut alloc).unwrap();
    assert_eq!(init_obj.page_count, 2);
    let at = init_obj.body_offset + BOOTFS_PAGE_SIZE as u64;
    let first = at / 512;
    let capacity = (image.len() / 512) as u64;

    let mut machine = block(BlkFault::None);
    machine.dev.disk = Some(image.clone());
    let mut page = [0xEEu8; BOOTFS_PAGE_SIZE];
    let (got, m) = read_many(machine, first, &mut page);
    assert_eq!(got, Ok(capacity));
    assert_eq!(
        archive.verify_and_fault_page(&init_obj, 1, &page, &mut alloc),
        Ok(&init[BOOTFS_PAGE_SIZE..])
    );
    // `fos-i2zcc`: one request carries the whole page.
    assert_eq!(sectors_asked(&m), [first]);
    assert_eq!((m.bus.notifies, m.bus.resets, m.bus.status), (1, 2, 0));
    assert_eq!(m.dev.violations, Vec::<String>::new());
    assert_eq!(m.bus.unexpected, Vec::<String>::new());

    // A page altered on disk after boot reads back from the device, and
    // STO.02 refuses it before exposing a byte, with evidence.
    let mut tampered = image.clone();
    tampered[at as usize + 100] ^= 1;
    let mut machine = block(BlkFault::None);
    machine.dev.disk = Some(tampered);
    let mut page = [0u8; BOOTFS_PAGE_SIZE];
    assert_eq!(read_many(machine, first, &mut page).0, Ok(capacity));
    assert_eq!(
        archive.verify_and_fault_page(&init_obj, 1, &page, &mut alloc),
        Err(BootfsError::PageHashMismatch)
    );
    let evidence = archive.evidence().last().copied().unwrap();
    assert_eq!(
        (evidence.error, evidence.page_index),
        (BootfsError::PageHashMismatch, 1)
    );

    // The last sectors of a disk are in range.
    let mut tail = [0u8; 1024];
    assert_eq!(read_many(block(BlkFault::None), 6, &mut tail).0, Ok(8));
    assert_eq!(tail.to_vec(), disk(8)[6 * 512..].to_vec());
}

#[test]
fn nuc19_block_probe_reads_a_whole_session() {
    // `fos-zmr0x`: the longest read one session takes. Its eight requests, of
    // a page each, use every place in the ring.
    let long = SECTORS_PER_READ_SESSION;
    let mut machine = block(BlkFault::None);
    machine.dev.disk = Some(disk(long + 3));
    let mut out = vec![0xEEu8; long * SECTOR];
    let (got, m) = read_many(machine, 2, &mut out);
    assert_eq!(got, Ok(long as u64 + 3));
    assert!(out == disk(long + 3)[2 * SECTOR..(2 + long) * SECTOR]);
    let asked: Vec<u64> = (0..8).map(|i| 2 + 8 * i).collect();
    assert_eq!(sectors_asked(&m), asked);
    let data: Vec<u32> = m.dev.chains.iter().map(|c| c[1].1).collect();
    assert_eq!(data, [4096; 8]);
    assert_eq!((m.bus.notifies, m.bus.resets, m.bus.status), (8, 2, 0));
    assert_eq!(m.dev.violations, Vec::<String>::new());
    assert_eq!(m.bus.unexpected, Vec::<String>::new());
}

#[test]
fn nuc19_block_probe_multi_sector_fails_closed() {
    // A failure partway: the sectors already copied are zeroed, the rest
    // are untouched, and the device is reset. A request that fails at any of
    // its sectors gives none of them, though the device filled its buffer.
    for (fault, want, copied, asked) in [
        (
            BlkFault::IoErrFrom(3),
            ProbeError::BlockStatus(1),
            0,
            vec![0],
        ),
        (
            BlkFault::SkipStatusFrom(3),
            ProbeError::BlockStatus(0xFF),
            0,
            vec![0],
        ),
        (
            BlkFault::IoErrFrom(11),
            ProbeError::BlockStatus(1),
            8,
            vec![0, 8],
        ),
        (
            BlkFault::SkipStatusFrom(11),
            ProbeError::BlockStatus(0xFF),
            8,
            vec![0, 8],
        ),
    ] {
        let mut out = [0xEEu8; 2 * 4096];
        let mut machine = block(fault);
        machine.dev.disk = Some(disk(16));
        let (got, m) = read_many(machine, 0, &mut out);
        assert_eq!(got, Err(want), "{fault:?}");
        assert!(
            out[..copied * 512].iter().all(|b| *b == 0),
            "{fault:?}: copied sectors zeroed"
        );
        assert!(
            out[copied * 512..].iter().all(|b| *b == 0xEE),
            "{fault:?}: the rest untouched"
        );
        assert_eq!(sectors_asked(&m), asked, "{fault:?}: stops at the failure");
        assert_eq!(
            (m.bus.status, m.bus.enable, m.bus.resets),
            (0, 0, 2),
            "{fault:?}"
        );
    }
    // A range reaching past the end, or past 2^64, publishes nothing.
    for (first, last) in [(4, 11), (u64::MAX - 2, u64::MAX)] {
        let mut out = [0xEEu8; 4096];
        let (got, m) = read_many(block(BlkFault::None), first, &mut out);
        assert_eq!(
            got,
            Err(ProbeError::Beyond {
                sector: last,
                capacity: 8
            })
        );
        assert!(out.iter().all(|b| *b == 0xEE));
        assert_eq!(
            (m.dev.chains.len(), m.bus.notifies, m.bus.status),
            (0, 0, 0)
        );
    }
    // Not a whole number of sectors, or more than a session: no register touched.
    for len in [0, 511, 513, (SECTORS_PER_READ_SESSION + 1) * SECTOR] {
        let mut out = vec![0xEEu8; len];
        let (got, m) = read_many(block(BlkFault::None), 0, &mut out);
        assert_eq!(got, Err(ProbeError::Request(len)));
        assert_eq!(m.bus.resets, 0, "{len}");
        assert!(out.iter().all(|b| *b == 0xEE));
    }
}

fn console(fault: Fault, queues: u32) -> Machine {
    let mut m = Machine::new(false, fault);
    m.dev.console = Some(Vec::new());
    m.bus.queues = queues;
    // Offer F_MULTIPORT (bit 1) and F_EMERG_WRITE (bit 2) like QEMU virtio-serial-pci.
    m.bus.extra = (1 << 1) | (1 << 2);
    // The probe's buffer frame is read by the device here.
    m.dma.push((DATA, PAGE_SIZE, false));
    m
}

fn console_rx(fault: Fault, queues: u32, rx_bytes: &[u8]) -> Machine {
    let mut m = Machine::new(false, fault);
    m.dev.console_rx = Some(rx_bytes.to_vec());
    m.bus.queues = queues;
    m.bus.extra = (1 << 1) | (1 << 2);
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

fn read_con(machine: Machine, device: u16, out: &mut [u8]) -> (Result<usize, ProbeError>, Machine) {
    let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = read_console(&layout, &mut regs, &mut mem, FRAMES, out, 4);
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
            m.bus.driver_features & ((1 << 1) | (1 << 2)),
            0,
            "{device:#x}: single-port mode must mask F_MULTIPORT and F_EMERG_WRITE"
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
    // Bidirectional RX on port 0 receiveq (queue 0) for both modern and transitional IDs.
    for device in [0x1043, 0x1003] {
        let mut out = [0xAAu8; 32];
        let (got, m) = read_con(console_rx(Fault::None, 2, b"uname\n"), device, &mut out);
        assert_eq!(got, Ok(6), "{device:#x}");
        assert_eq!(&out[..6], b"uname\n", "{device:#x}");
        assert!(out[6..].iter().all(|&b| b == 0xAA), "{device:#x}");
        assert_eq!(
            m.bus.driver_features & ((1 << 1) | (1 << 2)),
            0,
            "{device:#x}: single-port RX masks F_MULTIPORT and F_EMERG_WRITE"
        );
        assert_eq!(
            m.dev.chains,
            vec![vec![(DATA, 32, 2, 0)]],
            "{device:#x}: one device-writable receive buffer"
        );
        assert_eq!(
            (m.bus.selected, m.bus.notifies, m.bus.resets, m.bus.status),
            (0, 1, 2, 0),
            "{device:#x}: receive queue 0, then reset"
        );
        assert_eq!(m.bus.unexpected, Vec::<String>::new(), "{device:#x}");
        assert_eq!(m.dev.violations, Vec::<String>::new(), "{device:#x}");
    }
    // RX timeout (no bytes delivered within polls) resets the device cleanly.
    let mut idle_m = console_rx(Fault::None, 2, b"");
    idle_m.dev.hold = true;
    let mut out = [0xBBu8; 16];
    let (got, m) = read_con(idle_m, 0x1043, &mut out);
    assert_eq!(got, Err(ProbeError::Timeout));
    assert_eq!(m.bus.status, 0);
    assert!(out.iter().all(|&b| b == 0xBB));
    // RX overlong claim is refused and resets the device.
    let mut out = [0xCCu8; 16];
    let (got, m) = read_con(console_rx(Fault::Overlong, 2, b"hi"), 0x1043, &mut out);
    assert_eq!(
        got,
        Err(ProbeError::Ring(RingIoError::Guard(
            GuardError::UsedOverlong
        )))
    );
    assert_eq!(m.bus.status, 0);
    assert!(out.iter().all(|&b| b == 0xCC));
    // RX refusals before start touch no register.
    for (device, len, want) in [
        (0x1043, 0, ProbeError::Request(0)),
        (
            0x1043,
            PAGE_SIZE as usize + 1,
            ProbeError::Request(PAGE_SIZE as usize + 1),
        ),
        (
            0x1044,
            8,
            ProbeError::WrongDevice(VirtioDeviceClass::Entropy),
        ),
    ] {
        let mut buf = vec![0xDDu8; len];
        let (got, m) = read_con(console_rx(Fault::None, 2, b"x"), device, &mut buf);
        assert_eq!(got, Err(want));
        assert_eq!(m.bus.resets, 0, "{want:?}");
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
        (
            0x1043,
            PAGE_SIZE as usize + 1,
            ProbeError::Request(PAGE_SIZE as usize + 1),
        ),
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

// ---- virtio-net: two queues and a peer on the wire ----

// Above 4 GiB, so that the upper half of every address counts.
const NET_FRAMES: NetFrames = NetFrames {
    receive: ProbeFrames {
        desc: 0x1_0060_0000,
        avail: 0x1_0060_0000 + PAGE_SIZE,
        used: 0x1_0060_0000 + 2 * PAGE_SIZE,
        buffer: 0x1_0062_0000,
    },
    transmit: ProbeFrames {
        desc: 0x1_0061_0000,
        avail: 0x1_0061_0000 + PAGE_SIZE,
        used: 0x1_0061_0000 + 2 * PAGE_SIZE,
        buffer: 0x1_0063_0000,
    },
    more: [0x1_0066_0000, 0x1_0064_0000, 0x1_0065_0000],
};
const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
const NET_F_MTU: u64 = 1 << 3;
const NET_F_MAC: u64 = 1 << 5;
const NET_F_STATUS: u64 = 1 << 16;
/// What a QEMU virtio-net offers, offloads and all: CSUM, GUEST_CSUM,
/// MRG_RXBUF, CTRL_VQ, MQ, and the ring features Nucleus never takes.
const NET_OFFERED: u64 = VIRTIO_F_VERSION_1
    | (1 << 28)
    | (1 << 29)
    | NET_F_MTU
    | NET_F_MAC
    | NET_F_STATUS
    | 1
    | (1 << 1)
    | (1 << 15)
    | (1 << 17)
    | (1 << 22);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NetFault {
    None,
    /// The peer never answers.
    NoReply,
    /// A received frame shorter than an Ethernet header.
    Runt,
    /// A received header with `NEEDS_CSUM` set.
    Flags,
    /// A received header claiming TCP segmentation.
    Gso,
    /// A received header claiming two buffers.
    TwoBuffers,
    /// QEMU without merged buffers: only the first ten header bytes are
    /// written, and `num_buffers` keeps what the buffer held.
    CountLeft,
    /// Claim one byte more than the posted receive buffer.
    Overlong,
    /// Claim to have written into the transmit buffer.
    TxWrites,
    /// Take a frame to send and never say that it is sent.
    TxHeld,
}

#[derive(Clone, Copy, Default)]
struct NetQueue {
    size: u32,
    enable: u32,
    rings: [u64; 3],
    last_avail: u16,
    used_idx: u16,
}

struct NetMachine {
    mem: BTreeMap<u64, u8>,
    fault: NetFault,
    offered: u64,
    queue_count: u32,
    /// `max_virtqueue_pairs`, read only with multiqueue negotiated.
    max_pairs: u32,
    status: u32,
    device_select: u32,
    driver_select: u32,
    driver_features: u64,
    accepted: Option<u64>,
    selected: usize,
    queues: [NetQueue; 2],
    resets: u32,
    /// Resets from this one on never complete.
    stuck_from: Option<u32>,
    notifies: [u32; 2],
    /// Posted receive buffers: (head, address, length).
    posted: Vec<(u16, u64, u32)>,
    sent: Vec<Vec<u8>>,
    violations: Vec<String>,
    /// How often the driver read or wrote a register or a frame.
    touched: u64,
}

impl NetMachine {
    fn new(fault: NetFault) -> Self {
        let stale = (0..64).map(|i| (NET_FRAMES.transmit.buffer + i, 0xA5));
        Self {
            mem: stale.collect(),
            fault,
            offered: NET_OFFERED,
            queue_count: 3,
            max_pairs: 4,
            status: 0,
            device_select: 0,
            driver_select: 0,
            driver_features: 0,
            accepted: None,
            selected: 0,
            queues: [NetQueue::default(); 2],
            resets: 0,
            stuck_from: None,
            notifies: [0; 2],
            posted: Vec::new(),
            sent: Vec::new(),
            violations: Vec::new(),
            touched: 0,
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

    /// Take every new chain on queue `q`; each must be one descriptor inside
    /// a buffer frame of that queue, writable for receive, readable for transmit.
    fn take(&mut self, q: usize) -> Vec<(u16, u64, u32)> {
        let frames = [NET_FRAMES.receive, NET_FRAMES.transmit][q];
        let [desc, avail, _] = self.queues[q].rings;
        let mut out = Vec::new();
        while self.queues[q].last_avail != self.u16_at(avail + 2) {
            let slot = self.queues[q].last_avail % SIZE;
            self.queues[q].last_avail = self.queues[q].last_avail.wrapping_add(1);
            let head = self.u16_at(avail + 4 + 2 * u64::from(slot));
            let d = self.get(desc + 16 * u64::from(head % SIZE), 16);
            let addr = u64::from_le_bytes(d[..8].try_into().unwrap());
            let len = u32::from_le_bytes(d[8..12].try_into().unwrap());
            let flags = u16::from_le_bytes([d[12], d[13]]);
            let more = NET_FRAMES.more.iter().filter(|_| q == 0);
            let inside = std::iter::once(&frames.buffer)
                .chain(more)
                .any(|page| addr >= *page && addr + u64::from(len) <= page + PAGE_SIZE);
            if head >= SIZE || flags != [2, 0][q] || !inside || len == 0 {
                self.violations.push(format!(
                    "queue {q} chain {head}: {addr:#x}+{len} flags {flags}"
                ));
            }
            out.push((head, addr, len));
        }
        out
    }

    fn complete(&mut self, q: usize, id: u16, len: u32) {
        let used = self.queues[q].rings[2];
        let slot = self.queues[q].used_idx % SIZE;
        let mut elem = u32::from(id).to_le_bytes().to_vec();
        elem.extend_from_slice(&len.to_le_bytes());
        self.put(used + 4 + 8 * u64::from(slot), &elem);
        self.queues[q].used_idx = self.queues[q].used_idx.wrapping_add(1);
        let idx = self.queues[q].used_idx.to_le_bytes();
        self.put(used + 2, &idx);
    }

    fn notify(&mut self, q: usize) {
        let ready = self.status & 0x04 != 0 && self.queues[q].enable == 1;
        let rings = [NET_FRAMES.receive, NET_FRAMES.transmit][q];
        let want = [rings.desc, rings.avail, rings.used];
        if !ready || self.queues[q].rings != want || self.queues[q].size != u32::from(SIZE) {
            self.violations.push(format!("notify {q} before setup"));
        }
        if q == 0 {
            for (head, at, room) in self.take(0) {
                // Without merged buffers a receive buffer holds a whole frame.
                if room < 12 + 1514 {
                    self.violations.push(format!("receive buffer of {room}"));
                }
                let end = at + u64::from(room);
                let over =
                    |(_, from, len): &(u16, u64, u32)| at < from + u64::from(*len) && *from < end;
                if self.posted.iter().any(over) {
                    self.violations.push(format!("{at:#x} is posted twice"));
                }
                self.posted.push((head, at, room));
            }
            return;
        }
        for (head, addr, len) in self.take(1) {
            let bytes = self.get(addr, len as usize);
            let (header, frame) = bytes.split_at(12.min(bytes.len()));
            if header != [0; 12] {
                self.violations.push(format!("transmit header {header:x?}"));
            }
            self.sent.push(frame.to_vec());
            if self.fault == NetFault::TxHeld {
                continue;
            }
            let claimed = u32::from(self.fault == NetFault::TxWrites);
            self.complete(1, head, claimed);
            if self.fault == NetFault::NoReply {
                continue;
            }
            let Some(reply) = arp_reply(frame) else {
                self.violations.push("peer got no ARP request".into());
                continue;
            };
            if !self.arrive(&reply) {
                self.violations
                    .push("transmit before a receive buffer".into());
            }
        }
    }

    /// A frame comes in from the wire, whatever the driver is doing. It is
    /// lost if no receive buffer is posted: false.
    fn arrive(&mut self, frame: &[u8]) -> bool {
        if self.posted.is_empty() {
            return false;
        }
        let (rx, at, room) = self.posted.remove(0);
        let mut header = [0u8; 12];
        header[10] = 1;
        match self.fault {
            NetFault::Flags => header[0] = 1,
            NetFault::Gso => header[1] = 1,
            NetFault::TwoBuffers => header[10] = 2,
            _ => {}
        }
        let body = if self.fault == NetFault::Runt {
            &frame[..10]
        } else {
            frame
        };
        let written = 12 + body.len() as u32;
        assert!(written <= room, "the model's frame fits the posted buffer");
        let header = if self.fault == NetFault::CountLeft {
            &header[..10]
        } else {
            &header[..]
        };
        self.put(at, header);
        self.put(at + 12, body);
        let claimed = if self.fault == NetFault::Overlong {
            room + 1
        } else {
            written
        };
        self.complete(0, rx, claimed);
        true
    }

    fn reg_read(&mut self, pa: u64, width: Width) -> u32 {
        let q = self.queues.get(self.selected).copied().unwrap_or_default();
        match (pa - BAR4, width) {
            (0x04, Width::B4) => (self.offered >> (32 * self.device_select)) as u32,
            (0x0C, Width::B4) => (self.driver_features >> (32 * self.driver_select)) as u32,
            (0x12, Width::B2) => self.queue_count,
            (0x14, Width::B1) => self.status,
            (0x15, Width::B1) => 0,
            (0x18, Width::B2) => q.size,
            (0x1C, Width::B2) => q.enable,
            // QEMU's notify offset is the queue index.
            (0x1E, Width::B2) => self.selected as u32,
            (off @ 0x2000..=0x2005, Width::B1) => u32::from(GUEST_MAC[(off - 0x2000) as usize]),
            (0x2008, Width::B2) => self.max_pairs,
            (off, w) => {
                self.violations.push(format!("read {off:#x} {w:?}"));
                0
            }
        }
    }

    fn reg_write(&mut self, pa: u64, width: Width, value: u32) {
        let half = |old: u64, select: u32, value: u32| {
            let shift = 32 * select;
            (old & !(0xFFFF_FFFFu64 << shift)) | (u64::from(value) << shift)
        };
        match (pa - BAR4, width) {
            (0x00, Width::B4) => self.device_select = value,
            (0x08, Width::B4) => self.driver_select = value,
            (0x0C, Width::B4) => {
                self.driver_features = half(self.driver_features, self.driver_select, value)
            }
            (0x14, Width::B1) if value == 0 => {
                self.resets += 1;
                let stuck = self.stuck_from.is_some_and(|n| self.resets >= n);
                self.status = u32::from(stuck);
                self.queues = [NetQueue {
                    size: 256,
                    ..NetQueue::default()
                }; 2];
                self.posted.clear();
            }
            (0x14, Width::B1) => {
                if value & 0x08 != 0 && self.status & 0x08 == 0 {
                    self.accepted = Some(self.driver_features);
                }
                self.status = value;
            }
            (0x16, Width::B2) => {
                if value >= 2 {
                    self.violations.push(format!("queue select {value}"));
                }
                self.selected = value as usize;
            }
            (0x18, Width::B2) => self.queues[self.selected].size = value,
            (0x1C, Width::B2) => self.queues[self.selected].enable = value,
            (off @ 0x20..=0x37, Width::B4) => {
                let ring = ((off - 0x20) / 8) as usize;
                let q = &mut self.queues[self.selected];
                q.rings[ring] = half(q.rings[ring], ((off % 8) / 4) as u32, value);
            }
            (off @ (0x3000 | 0x3004), Width::B2) => {
                let q = ((off - 0x3000) / 4) as usize;
                self.notifies[q] += 1;
                if value as usize != q {
                    self.violations.push(format!("notify {q} with {value}"));
                }
                self.notify(q);
            }
            (off, w) => self
                .violations
                .push(format!("write {off:#x} {w:?} {value:#x}")),
        }
    }
}

struct NetHw(Rc<RefCell<NetMachine>>);

impl NetHw {
    /// The machine, for one access by the driver.
    fn touch(&self) -> std::cell::RefMut<'_, NetMachine> {
        let mut machine = self.0.borrow_mut();
        machine.touched += 1;
        machine
    }
}

impl Regs for NetHw {
    fn read(&mut self, pa: u64, width: Width) -> u32 {
        self.touch().reg_read(pa, width)
    }

    fn write(&mut self, pa: u64, width: Width, value: u32) {
        self.touch().reg_write(pa, width, value);
    }
}

impl RingMemory for NetHw {
    fn write(&mut self, pa: u64, bytes: &[u8]) {
        self.touch().put(pa, bytes);
    }

    fn read(&mut self, pa: u64, out: &mut [u8]) {
        out.copy_from_slice(&self.touch().get(pa, out.len()));
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) {
        self.touch().put(pa, &value.to_le_bytes());
    }

    fn load_u16_acquire(&mut self, pa: u64) -> u16 {
        self.touch().u16_at(pa)
    }
}

/// An ARP request from `mac` at 10.0.2.15 for the gateway 10.0.2.2.
fn arp_request(mac: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0xFF; 6];
    f.extend(mac);
    f.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    f.extend(mac);
    f.extend([10, 0, 2, 15]);
    f.extend([0; 6]);
    f.extend([10, 0, 2, 2]);
    f
}

/// The gateway's answer to an ARP request for 10.0.2.2, if `frame` is one.
fn arp_reply(frame: &[u8]) -> Option<Vec<u8>> {
    let asks = frame.len() == 42
        && frame[12..22] == [0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]
        && frame[38..42] == [10, 0, 2, 2];
    if !asks {
        return None;
    }
    let mut f = frame[6..12].to_vec();
    f.extend(GATEWAY_MAC);
    f.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
    f.extend(GATEWAY_MAC);
    f.extend([10, 0, 2, 2]);
    f.extend(&frame[22..32]);
    Some(f)
}

fn net(
    machine: NetMachine,
    device: u16,
    frames: NetFrames,
    frame: &[u8],
    out: &mut [u8; MAX_FRAME],
) -> (Result<usize, ProbeError>, NetMachine) {
    let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (NetHw(hw.clone()), NetHw(hw.clone()));
    let got = exchange_frame(&layout, &mut regs, &mut mem, frames, frame, out, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

#[test]
fn nuc19_net_probe_exchanges_a_frame() {
    for device in [0x1041, 0x1000] {
        let layout = parse(&rng_config(device, true), &rng_bars()).unwrap();
        let mut regs = NetHw(Rc::new(RefCell::new(NetMachine::new(NetFault::None))));
        assert_eq!(
            net_mac(&layout, &mut regs),
            Ok(Some(GUEST_MAC)),
            "{device:#x}"
        );
        let m = regs.0.borrow();
        assert_eq!(
            (m.resets, m.status, m.notifies),
            (2, 0, [0, 0]),
            "MAC read runs no queue"
        );
        drop(m);

        let request = arp_request(GUEST_MAC);
        let mut out = [0xEE; MAX_FRAME];
        let (got, m) = net(
            NetMachine::new(NetFault::None),
            device,
            NET_FRAMES,
            &request,
            &mut out,
        );
        let reply = arp_reply(&request).unwrap();
        assert_eq!(got, Ok(reply.len()), "{device:#x}");
        assert_eq!(&out[..reply.len()], &reply[..]);
        assert!(
            out[reply.len()..].iter().all(|b| *b == 0xEE),
            "nothing past the frame"
        );
        assert_eq!(m.sent, vec![request.clone()], "the frame left exactly once");
        // Only VERSION_1, MAC and STATUS: never the MTU, offloads, merged
        // buffers, a control queue or more queue pairs.
        assert_eq!(
            m.accepted,
            Some(VIRTIO_F_VERSION_1 | NET_F_MAC | NET_F_STATUS)
        );
        assert_eq!((m.notifies, m.resets, m.status), ([1, 1], 2, 0));
        assert_eq!(m.violations, Vec::<String>::new(), "{device:#x}");
    }
    // A function without a MAC reports none.
    let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
    let mut bare = NetMachine::new(NetFault::None);
    bare.offered &= !NET_F_MAC;
    let mut regs = NetHw(Rc::new(RefCell::new(bare)));
    assert_eq!(net_mac(&layout, &mut regs), Ok(None));
    assert_eq!(regs.0.borrow().violations, Vec::<String>::new());
}

#[test]
fn nuc19_net_probe_takes_a_count_the_device_left_alone() {
    // QEMU leaves `num_buffers` alone when merged buffers are not
    // negotiated. A stale count in the receive buffer must not decide: the
    // probe clears the header before posting, so an untouched count reads 0.
    let request = arp_request(GUEST_MAC);
    let reply = arp_reply(&request).unwrap();
    for fault in [NetFault::CountLeft, NetFault::None] {
        let mut machine = NetMachine::new(fault);
        machine.put(NET_FRAMES.receive.buffer, &[0xFF; 12]);
        let mut out = [0xEE; MAX_FRAME];
        let (got, m) = net(machine, 0x1041, NET_FRAMES, &request, &mut out);
        assert_eq!(got, Ok(reply.len()), "{fault:?}");
        assert_eq!(&out[..reply.len()], &reply[..], "{fault:?}");
        assert_eq!(m.violations, Vec::<String>::new(), "{fault:?}");
    }
}

#[test]
fn nuc19_net_probe_fails_closed() {
    let request = arp_request(GUEST_MAC);
    let overlong = ProbeError::Ring(RingIoError::Guard(GuardError::UsedOverlong));
    for (fault, want) in [
        (NetFault::NoReply, ProbeError::Timeout),
        (NetFault::Runt, ProbeError::BadFrame),
        (NetFault::Flags, ProbeError::BadFrame),
        (NetFault::Gso, ProbeError::BadFrame),
        (NetFault::TwoBuffers, ProbeError::BadFrame),
        (NetFault::Overlong, overlong),
        (NetFault::TxWrites, overlong),
    ] {
        let mut out = [0xEE; MAX_FRAME];
        let (got, m) = net(
            NetMachine::new(fault),
            0x1041,
            NET_FRAMES,
            &request,
            &mut out,
        );
        assert_eq!(got, Err(want), "{fault:?}");
        assert!(out.iter().all(|b| *b == 0xEE), "{fault:?}: nothing copied");
        assert_eq!((m.resets, m.status), (2, 0), "{fault:?}: reset after");
        assert_eq!(m.violations, Vec::<String>::new(), "{fault:?}");
    }
    // A function with only a receive queue fails start, after a reset.
    let mut one = NetMachine::new(NetFault::None);
    one.queue_count = 1;
    let mut out = [0; MAX_FRAME];
    let (got, m) = net(one, 0x1041, NET_FRAMES, &request, &mut out);
    assert_eq!(
        got,
        Err(ProbeError::Transport(PciError::QueueUnavailable(1)))
    );
    assert_eq!((m.status, m.notifies, m.sent.len()), (0, [0, 0], 0));
    // Refusals before start touch no register.
    let mut shared = NET_FRAMES;
    shared.transmit.buffer = shared.receive.buffer;
    let mut crossed = NET_FRAMES;
    crossed.transmit.used = crossed.receive.desc;
    let mut odd = NET_FRAMES;
    odd.transmit.avail += 8;
    for (device, frames, len, want) in [
        (0x1041, NET_FRAMES, 13, ProbeError::Request(13)),
        (
            0x1041,
            NET_FRAMES,
            MAX_FRAME + 1,
            ProbeError::Request(MAX_FRAME + 1),
        ),
        (
            0x1041,
            shared,
            42,
            ProbeError::SharedFrame(NET_FRAMES.receive.buffer),
        ),
        (
            0x1041,
            crossed,
            42,
            ProbeError::SharedFrame(NET_FRAMES.receive.desc),
        ),
        (
            0x1041,
            odd,
            42,
            ProbeError::Unaligned(NET_FRAMES.transmit.avail + 8),
        ),
        (
            0x1044,
            NET_FRAMES,
            42,
            ProbeError::WrongDevice(VirtioDeviceClass::Entropy),
        ),
    ] {
        let frame = vec![0u8; len];
        let (got, m) = net(
            NetMachine::new(NetFault::None),
            device,
            frames,
            &frame,
            &mut out,
        );
        assert_eq!(got, Err(want));
        assert_eq!((m.resets, m.sent.len()), (0, 0), "{want:?}");
    }
    // A reset that never completes poisons the frames; without frames it
    // is the transport's refusal.
    let mut stuck = NetMachine::new(NetFault::None);
    stuck.stuck_from = Some(2);
    let (got, m) = net(stuck, 0x1041, NET_FRAMES, &request, &mut out);
    assert_eq!(got, Err(ProbeError::FramesPoisoned));
    assert_eq!(
        m.sent,
        vec![request.clone()],
        "poisoned even after a good exchange"
    );
    let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
    let mut stuck = NetMachine::new(NetFault::None);
    stuck.stuck_from = Some(2);
    let mut regs = NetHw(Rc::new(RefCell::new(stuck)));
    assert_eq!(
        net_mac(&layout, &mut regs),
        Err(ProbeError::Transport(PciError::ResetTimeout))
    );
    let layout = parse(&rng_config(0x1044, true), &rng_bars()).unwrap();
    let mut regs = NetHw(Rc::new(RefCell::new(NetMachine::new(NetFault::None))));
    assert_eq!(
        net_mac(&layout, &mut regs),
        Err(ProbeError::WrongDevice(VirtioDeviceClass::Entropy))
    );
    assert_eq!(regs.0.borrow().resets, 0);
    // The single-queue probes refuse a shared frame too.
    let mut doubled = FRAMES;
    doubled.used = doubled.desc;
    let (got, m) = probe(
        Machine::new(true, Fault::None),
        0x1044,
        true,
        doubled,
        &mut [0; 8],
    );
    assert_eq!(got, Err(ProbeError::SharedFrame(DESC)));
    assert_eq!(m.bus.resets, 0);
}

#[test]
fn nuc19_net_probe_resolves_the_gateway_through_net01() {
    // The path a native marker takes: a payload waits on the gateway, NET.01
    // builds the request, the probe carries it and the answer, and NET.01
    // resolves the gateway from it and releases the payload.
    let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
    let mut regs = NetHw(Rc::new(RefCell::new(NetMachine::new(NetFault::None))));
    let mac = net_mac(&layout, &mut regs).unwrap().unwrap();
    let (guest, gateway) = ([10, 0, 2, 15], [10, 0, 2, 2]);
    let mut neighbors = NeighborTable::new();
    let mut alloc = AllocBudget::unlimited();
    assert_eq!(
        neighbors.queue_for_ip(gateway, 7, &mut alloc),
        Ok(false),
        "unresolved: the payload waits and a request goes out"
    );
    let request = ArpPacket {
        oper: 1,
        sha: mac,
        spa: guest,
        tha: [0; 6],
        tpa: gateway,
    };
    let mut arp = [0u8; 28];
    let n = encode_arp(request, &mut arp).unwrap();
    let mut frame = [0u8; 64];
    let ether = EthHeader {
        dst: [0xFF; 6],
        src: mac,
        ethertype: ETHERTYPE_ARP,
    };
    let len = encode_eth(ether, &arp[..n], &mut frame).unwrap();
    assert_eq!(
        &frame[..len],
        &arp_request(mac)[..],
        "NET.01 and the fixture build the same request"
    );
    let mut out = [0u8; MAX_FRAME];
    let (got, m) = net(
        NetMachine::new(NetFault::None),
        0x1041,
        NET_FRAMES,
        &frame[..len],
        &mut out,
    );
    let received = got.unwrap();
    let (eth, payload) = decode_eth(&out[..received]).unwrap();
    assert_eq!(
        (eth.dst, eth.src, eth.ethertype),
        (mac, GATEWAY_MAC, ETHERTYPE_ARP)
    );
    assert_eq!(neighbors.process_arp_frame(payload, 0, &mut alloc), Ok(1));
    assert_eq!(neighbors.lookup(gateway), Some(GATEWAY_MAC));
    assert_eq!(neighbors.released_payloads(), &[7]);
    assert_eq!(m.violations, Vec::<String>::new());
}

/// A link on a machine whose peer says nothing by itself.
struct Linked {
    layout: Layout,
    hw: Rc<RefCell<NetMachine>>,
    link: NetLink,
}

impl Linked {
    fn open(machine: NetMachine) -> Self {
        let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
        let hw = Rc::new(RefCell::new(machine));
        let (mut regs, mut mem) = (NetHw(hw.clone()), NetHw(hw.clone()));
        let link = NetLink::open(&layout, &mut regs, &mut mem, NET_FRAMES).unwrap();
        Self { layout, hw, link }
    }

    fn quiet() -> Self {
        Self::open(NetMachine::new(NetFault::NoReply))
    }

    fn arrive(&self, frame: &[u8]) -> bool {
        self.hw.borrow_mut().arrive(frame)
    }

    /// One step: what it received.
    fn step(&mut self, tx: Option<&[u8]>) -> Result<Option<Vec<u8>>, ProbeError> {
        let (mut regs, mut mem) = (NetHw(self.hw.clone()), NetHw(self.hw.clone()));
        let mut out = [0xEE; MAX_FRAME];
        let got = self.link.step(&mut regs, &mut mem, tx, &mut out, 4, 1)?;
        let len = got.unwrap_or(0);
        assert!(out[len..].iter().all(|b| *b == 0xEE), "nothing past it");
        Ok(got.map(|len| out[..len].to_vec()))
    }

    fn close(self) -> (Result<(), ProbeError>, NetMachine) {
        let Self { layout, hw, link } = self;
        let mut regs = NetHw(hw.clone());
        let closed = link.close(&layout, &mut regs);
        drop(regs);
        (closed, Rc::try_unwrap(hw).ok().unwrap().into_inner())
    }
}

/// A frame of `len` bytes that says which one it is.
fn numbered(number: u32, len: usize) -> Vec<u8> {
    let mut frame: Vec<u8> = (0..len).map(|i| (i as u32 ^ number) as u8).collect();
    frame[..4].copy_from_slice(&number.to_le_bytes());
    frame
}

#[test]
fn nuc19_net_link_keeps_frames_that_come_between_two_calls() {
    let mut linked = Linked::quiet();
    {
        let m = linked.hw.borrow();
        assert_eq!((m.posted.len(), m.sent.len()), (8, 0), "it can receive");
        assert_eq!((m.notifies, m.resets), ([1, 0], 1));
    }
    // Eight frames arrive while nobody looks. There is no buffer for more.
    let lengths = [14, 1514, 60, 1514, 1514, 61, 14, 1513];
    let frames: Vec<_> = (0..8).map(|i| numbered(i, lengths[i as usize])).collect();
    for frame in &frames {
        assert!(linked.arrive(frame));
    }
    assert!(!linked.arrive(&numbered(8, 60)), "the ninth is lost");
    // A step that sends gets the first of them, and each later one the next.
    let sent = numbered(100, 1514);
    assert_eq!(linked.step(Some(&sent)), Ok(Some(frames[0].clone())));
    for frame in &frames[1..] {
        assert_eq!(linked.step(None), Ok(Some(frame.clone())));
    }
    assert_eq!(linked.step(None), Ok(None));
    assert_eq!(linked.hw.borrow().sent, vec![sent], "sent exactly once");

    // QEMU leaves a header's count alone. What a buffer held before must not decide.
    let mut machine = NetMachine::new(NetFault::CountLeft);
    for page in NET_FRAMES.more.iter().chain([&NET_FRAMES.receive.buffer]) {
        machine.put(*page, &[0xFF; PAGE_SIZE as usize]);
    }
    let mut stale = Linked::open(machine);
    for number in 0..8 {
        assert!(stale.arrive(&numbered(number, 60)));
    }
    for number in 0..8 {
        assert_eq!(stale.step(None), Ok(Some(numbered(number, 60))));
    }

    // Both queues count past the end of their 16-bit indices.
    for number in 0..70_000u32 {
        assert!(linked.arrive(&numbered(number, 14)));
        if number % 5 == 0 {
            assert!(linked.arrive(&numbered(number + 1_000_000, 14)));
        }
        let got = linked.step(Some(&numbered(number, 15)));
        assert_eq!(got, Ok(Some(numbered(number, 14))), "{number}");
        if number % 5 == 0 {
            let got = linked.step(None);
            assert_eq!(got, Ok(Some(numbered(number + 1_000_000, 14))), "{number}");
        }
    }
    let (closed, m) = linked.close();
    assert_eq!(closed, Ok(()));
    let numbers = m.sent[1..].iter().map(|f| f[..4].try_into().unwrap());
    assert!(numbers.map(u32::from_le_bytes).eq(0..70_000));
    assert_eq!((m.resets, m.status, m.posted.len()), (2, 0, 0));
    assert_eq!(m.violations, Vec::<String>::new());
}

#[test]
fn nuc19_net_link_fails_closed() {
    let overlong = ProbeError::Ring(RingIoError::Guard(GuardError::UsedOverlong));
    for (fault, sends, want) in [
        (NetFault::Runt, false, ProbeError::BadFrame),
        (NetFault::Flags, false, ProbeError::BadFrame),
        (NetFault::Gso, false, ProbeError::BadFrame),
        (NetFault::TwoBuffers, false, ProbeError::BadFrame),
        (NetFault::Overlong, false, overlong),
        (NetFault::TxWrites, true, overlong),
        (NetFault::TxHeld, true, ProbeError::Timeout),
    ] {
        let mut linked = Linked::open(NetMachine::new(fault));
        let frame = arp_request(GUEST_MAC);
        if !sends {
            assert!(linked.arrive(&frame));
        }
        let tx = sends.then_some(&frame[..]);
        assert_eq!(linked.step(tx), Err(want), "{fault:?}");
        // The device may still have that frame: nothing is touched again.
        let before = linked.hw.borrow().touched;
        for tx in [None, Some(&numbered(1, 60)[..])] {
            assert_eq!(linked.step(tx), Err(want), "{fault:?}");
        }
        assert_eq!(linked.hw.borrow().touched, before, "{fault:?}");
        let (closed, m) = linked.close();
        assert_eq!((closed, m.resets, m.status), (Ok(()), 2, 0), "{fault:?}");
        assert_eq!(m.sent.len(), usize::from(sends), "{fault:?}");
        assert_eq!(m.violations, Vec::<String>::new(), "{fault:?}");
    }
    // A frame of a wrong length is refused before anything happens, and the
    // link goes on.
    let mut linked = Linked::quiet();
    let before = linked.hw.borrow().touched;
    for len in [0, 13, MAX_FRAME + 1] {
        assert_eq!(
            linked.step(Some(&vec![0; len])),
            Err(ProbeError::Request(len))
        );
    }
    assert_eq!(linked.hw.borrow().touched, before);
    assert!(linked.arrive(&numbered(3, 60)));
    assert_eq!(
        linked.step(Some(&numbered(4, 60))),
        Ok(Some(numbered(3, 60)))
    );
    // Without a confirmed reset the frames are poisoned, whether the link
    // worked or did not even open.
    linked.hw.borrow_mut().stuck_from = Some(2);
    assert_eq!(linked.close().0, Err(ProbeError::FramesPoisoned));
    let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
    let open = |machine: NetMachine, frames| {
        let hw = Rc::new(RefCell::new(machine));
        let (mut regs, mut mem) = (NetHw(hw.clone()), NetHw(hw.clone()));
        let opened = NetLink::open(&layout, &mut regs, &mut mem, frames);
        let machine = hw.borrow();
        (
            opened.err(),
            machine.resets,
            machine.status,
            machine.touched,
        )
    };
    let one_queue = |stuck_from| {
        let mut machine = NetMachine::new(NetFault::NoReply);
        (machine.queue_count, machine.stuck_from) = (1, stuck_from);
        machine
    };
    let missing = ProbeError::Transport(PciError::QueueUnavailable(1));
    let (error, resets, status, _) = open(one_queue(None), NET_FRAMES);
    assert_eq!((error, resets, status), (Some(missing), 2, 0));
    let (error, ..) = open(one_queue(Some(2)), NET_FRAMES);
    assert_eq!(error, Some(ProbeError::FramesPoisoned));
    // No page may have two uses, the additional ones either.
    for (at, other) in [
        (0, NET_FRAMES.receive.buffer),
        (1, NET_FRAMES.transmit.used),
        (2, NET_FRAMES.more[0]),
    ] {
        let mut frames = NET_FRAMES;
        frames.more[at] = other;
        let (error, _, _, touched) = open(NetMachine::new(NetFault::NoReply), frames);
        assert_eq!((error, touched), (Some(ProbeError::SharedFrame(other)), 0));
    }
}

const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// What is wrong with a frame on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Harm {
    None,
    /// The Ethernet frame goes to somebody else.
    OtherMac,
    /// The packet goes to somebody else.
    OtherIp,
    /// A bit of the datagram has changed.
    Changed,
    /// It is the first fragment of a longer packet.
    Fragment,
    /// If it says that somebody cannot be reached, it means the whole machine.
    HostGone,
    /// The same, but it means a datagram that this machine did not send.
    OtherSender,
}

/// One frame that is under way, and what the test knows about it without
/// decoding it.
#[derive(Clone, Debug)]
struct Sent {
    harm: Harm,
    from: ([u8; 4], u16),
    /// The port of this machine that it is for.
    to: u16,
    /// Its bytes, or `None` if the peer's machine says that `from` is not
    /// there, about a datagram from `to`.
    payload: Option<Vec<u8>>,
}

impl Sent {
    fn frame(&self) -> Vec<u8> {
        let ip = match self.harm {
            Harm::OtherIp => [10, 0, 2, 16],
            _ => GUEST_IP,
        };
        let mut body = vec![0u8; 1480];
        let (proto, len) = match &self.payload {
            Some(payload) => {
                let (ip_from, port) = self.from;
                let len = encode_udp_ipv4(ip_from, ip, port, self.to, payload, &mut body);
                (PROTO_UDP, len.unwrap())
            }
            None => {
                let (gone, port) = self.from;
                let code = if self.harm == Harm::HostGone { 1 } else { 3 };
                let sender = match self.harm {
                    Harm::OtherSender => [10, 0, 2, 16],
                    _ => ip,
                };
                let quoted = (sender, gone, self.to, port);
                let len = encode_icmp_error(
                    3, code, PROTO_UDP, quoted.0, quoted.1, quoted.2, quoted.3, &mut body,
                );
                (PROTO_ICMP, len.unwrap())
            }
        };
        if self.harm == Harm::Changed {
            body[len - 1] ^= 0x10;
        }
        let mut packet = vec![0u8; 1500];
        let more = self.harm == Harm::Fragment;
        let len = encode_ipv4(
            self.from.0,
            ip,
            proto,
            7,
            0,
            more,
            &body[..len],
            &mut packet,
        )
        .unwrap();
        let ether = EthHeader {
            dst: match self.harm {
                Harm::OtherMac => [0x52, 0x54, 0, 0, 0, 9],
                _ => GUEST_MAC,
            },
            src: GATEWAY_MAC,
            ethertype: ETHERTYPE_IPV4,
        };
        let mut frame = vec![0u8; MAX_FRAME];
        let len = encode_eth(ether, &packet[..len], &mut frame).unwrap();
        // The wire pads a short frame.
        frame.truncate(len.max(60));
        frame
    }
}

/// An address and a port.
type At = ([u8; 4], u16);

/// A socket as the test expects it.
#[derive(Clone, Debug, Default)]
struct Expected {
    number: u64,
    /// `named` and `chosen`: the address is one that the program named, the
    /// port one that the table chose.
    at: At,
    named: bool,
    chosen: bool,
    peer: Option<At>,
    waiting: std::collections::VecDeque<(At, Vec<u8>)>,
    refused: bool,
    ended: Ended,
}

/// What a campaign has seen: waiting, told that nobody is there, dropped for
/// a stranger, dropped for want of room, for nobody here. Then the same of what
/// one socket sends to another, without the third. Last, how often one was told
/// about a peer that it had before.
type Seen = [u32; 10];

/// The sockets that something for `to` can be for, the best one first, and
/// among them those that take it from `from`.
fn for_whom(sockets: &[Expected], from: At, to: At) -> (bool, Option<usize>) {
    let on = |ip| (0..sockets.len()).filter(move |&n| sockets[n].at == (ip, to.1) && to.1 != 0);
    let all: Vec<usize> = on(to.0).chain(on(EVERY_ADDRESS)).collect();
    let with = |peer| all.iter().copied().find(|&n| sockets[n].peer == peer);
    (!all.is_empty(), with(Some(from)).or_else(|| with(None)))
}

/// What has to become of a datagram that socket `n` may have.
fn wait_in(sockets: &mut [Expected], n: usize, from: At, payload: &[u8]) -> Delivered {
    let held = sockets.iter().flat_map(|s| &s.waiting);
    let held: usize = held.map(|(_, payload)| payload.len()).sum();
    if sockets[n].waiting.len() == 8 || held + payload.len() > 32 * 1024 {
        return Delivered::Dropped;
    }
    sockets[n].waiting.push_back((from, payload.to_vec()));
    Delivered::Waits(sockets[n].number)
}

/// What has to become of `sent`, by the rules alone.
fn expect(sockets: &mut [Expected], sent: &Sent, seen: &mut Seen) -> Delivered {
    let to = (GUEST_IP, sent.to);
    let (somebody, who) = for_whom(sockets, sent.from, to);
    let lost = match sent.harm {
        Harm::None | Harm::HostGone => false,
        Harm::OtherSender => sent.payload.is_none(),
        _ => true,
    };
    if !somebody || lost {
        seen[4] += 1;
        return Delivered::Elsewhere;
    }
    let Some(payload) = &sent.payload else {
        let told = who.filter(|&n| sockets[n].peer.is_some() && sent.harm == Harm::None);
        let Some(n) = told else {
            seen[2] += 1;
            return Delivered::Dropped;
        };
        seen[1] += 1;
        sockets[n].refused = true;
        return Delivered::Waits(sockets[n].number);
    };
    // No other machine has the loopback's addresses, or this one's.
    let Some(n) = who.filter(|_| sent.from.0 != LOOPBACK && sent.from.0 != GUEST_IP) else {
        seen[2] += 1;
        return Delivered::Dropped;
    };
    let got = wait_in(sockets, n, sent.from, payload);
    seen[if got == Delivered::Dropped { 3 } else { 0 }] += 1;
    got
}

/// What has to become of a datagram from socket `n` at `from` to `to`, which
/// are both here.
fn expect_here(sockets: &mut [Expected], n: usize, from: At, to: At, payload: &[u8]) -> Delivered {
    match for_whom(sockets, from, to).1 {
        Some(other) => wait_in(sockets, other, from, payload),
        None => {
            sockets[n].refused |= sockets[n].peer == Some(to);
            Delivered::Elsewhere
        }
    }
}

/// The table gave a socket `port`, which the program asked for if `wanted` is
/// not zero. Otherwise no other socket has it, on any address.
fn new_port(others: &[Expected], port: u16, wanted: u16) {
    if wanted == 0 {
        assert!(port != 0 && others.iter().all(|s| s.at.1 != port));
    } else {
        assert_eq!(port, wanted);
    }
}

/// Whether another machine can send the socket anything.
fn hears(socket: &Expected) -> bool {
    socket.at.1 != 0 && socket.at.0 != LOOPBACK
}

/// Socket `at` has a port now, whether it had one before or not.
fn give_port(table: &DatagramTable, sockets: &mut [Expected], at: usize) {
    let port = table.names(sockets[at].number).unwrap().0.1;
    if sockets[at].at.1 == 0 {
        new_port(sockets, port, 0);
        (sockets[at].at.1, sockets[at].chosen) = (port, true);
    }
}

/// Sockets come and go, and datagrams arrive between two calls over a wire
/// that loses, doubles and swaps them.
fn datagram_campaign(seed: u64, seen: &mut Seen) {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut pick = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below
    };
    let peers = [
        ([10, 0, 2, 3], 53),
        ([10, 0, 2, 3], 54),
        ([10, 0, 2, 4], 53),
        // Nobody on the network can be these.
        (LOOPBACK, 503),
        (GUEST_IP, 504),
    ];
    let places = [EVERY_ADDRESS, GUEST_IP, LOOPBACK];
    let mut linked = Linked::quiet();
    let mut table = DatagramTable::new();
    let mut alloc = AllocBudget::unlimited();
    let mut sockets: Vec<Expected> = Vec::new();
    let mut wire: Vec<Sent> = Vec::new();
    let mut next = 0u16;
    let mut serial = 0u8;
    let mut last = 0;
    let port_of = |n: usize| 500 + n as u16;
    for _ in 0..600 {
        let at = pick(sockets.len().max(1));
        // The ports that the table is offered. Some are taken.
        let mut choose = || {
            next = (next + 1) % 12;
            port_of(usize::from(next))
        };
        match pick(20) {
            0 | 1 => match table.open() {
                Ok(number) => {
                    assert!(number > last, "no number is used twice");
                    last = number;
                    sockets.push(Expected {
                        number,
                        ..Expected::default()
                    });
                }
                Err(error) => {
                    assert_eq!((error, sockets.len()), (DatagramError::TooMany, 8));
                }
            },
            2 if !sockets.is_empty() => {
                let gone = sockets.remove(at).number;
                assert_eq!(table.close(gone), Ok(()));
                assert_eq!(table.close(gone), Err(DatagramError::NoSocket));
                assert_eq!(table.take(gone), Err(DatagramError::NoSocket));
            }
            3 | 4 if !sockets.is_empty() => {
                let ip = places[pick(3)];
                let port = [0, port_of(pick(3))][pick(4).min(1)];
                let meets = |s: &Expected| s.at.0 == ip || [s.at.0, ip].contains(&EVERY_ADDRESS);
                let taken = sockets.iter().any(|s| s.at.1 == port && meets(s));
                let number = sockets[at].number;
                let got = table.bind(number, (ip, port), &mut choose);
                if sockets[at].at.1 != 0 {
                    assert_eq!(got, Err(DatagramError::Bound));
                } else if port != 0 && taken {
                    assert_eq!(got, Err(DatagramError::PortTaken));
                    // It has no address any more, if it had one.
                    let socket = &mut sockets[at];
                    (socket.at.0, socket.named) = (EVERY_ADDRESS, false);
                } else {
                    assert_eq!(got, Ok(()));
                    let has = table.names(number).unwrap().0;
                    new_port(&sockets, has.1, port);
                    let socket = &mut sockets[at];
                    (socket.at, socket.chosen) = ((ip, has.1), port == 0);
                    socket.named = ip != EVERY_ADDRESS;
                }
            }
            5 | 6 if !sockets.is_empty() => {
                let peer = peers[pick(5)];
                let source = places[1 + pick(2)];
                let number = sockets[at].number;
                assert_eq!(table.connect(number, peer, source, &mut choose), Ok(()));
                give_port(&table, &mut sockets, at);
                let socket = &mut sockets[at];
                socket.peer = Some(peer);
                if socket.at.0 == EVERY_ADDRESS {
                    socket.at.0 = source;
                }
            }
            7 if !sockets.is_empty() => {
                let socket = &mut sockets[at];
                assert_eq!(table.disconnect(socket.number), Ok(()));
                socket.peer = None;
                if !socket.named {
                    socket.at.0 = EVERY_ADDRESS;
                }
                if std::mem::take(&mut socket.chosen) {
                    socket.at.1 = 0;
                }
            }
            16 if !sockets.is_empty() => {
                let ended = Ended {
                    receive: pick(4) == 0,
                    send: pick(4) == 0,
                };
                let socket = &mut sockets[at];
                assert_eq!(table.end(socket.number, ended), Ok(()));
                socket.ended.receive |= ended.receive;
                socket.ended.send |= ended.send;
            }
            17..=19 if !sockets.is_empty() => {
                // From one socket to another, or to nobody, once or more often
                // than there is room for.
                let number = sockets[at].number;
                assert_eq!(table.have_port(number, &mut choose), Ok(()));
                give_port(&table, &mut sockets, at);
                let source = match sockets[at].at.0 {
                    EVERY_ADDRESS => places[1 + pick(2)],
                    ip => ip,
                };
                let to = match pick(3) {
                    0 => (places[1 + pick(2)], port_of(pick(14))),
                    1 => sockets[at].peer.unwrap_or((LOOPBACK, 500)),
                    _ => (places[1 + pick(2)], sockets[pick(sockets.len())].at.1),
                };
                for _ in 0..[1, 1, 1, 10][pick(4)] {
                    serial = serial.wrapping_add(1);
                    let payload = vec![serial; [0, 1, 1472, 5000][pick(4)]];
                    let from = (source, sockets[at].at.1);
                    let told = sockets[at].refused;
                    let got = table.pass(number, source, to, &payload, &mut alloc);
                    let want = expect_here(&mut sockets, at, from, to, &payload);
                    assert_eq!(got, Ok(want), "{seed}: {from:?} {to:?}");
                    seen[match want {
                        Delivered::Waits(_) => 5,
                        Delivered::Dropped => 6,
                        Delivered::Elsewhere if sockets[at].refused && !told => 7,
                        Delivered::Elsewhere => 8,
                    }] += 1;
                }
            }
            8..=10 => {
                for _ in 0..=pick(6) {
                    serial = serial.wrapping_add(1);
                    let len = [0, 1, 30, 1471, 1472][pick(5)];
                    let harm = match pick(12) {
                        0 => Harm::OtherMac,
                        1 => Harm::OtherIp,
                        2 => Harm::Changed,
                        3 => Harm::Fragment,
                        4 => Harm::HostGone,
                        5 => Harm::OtherSender,
                        _ => Harm::None,
                    };
                    let sent = Sent {
                        harm,
                        from: match pick(3) {
                            0 => sockets.get(at).and_then(|s| s.peer).unwrap_or(peers[0]),
                            _ => peers[pick(5)],
                        },
                        to: match pick(3) {
                            0 => port_of(pick(14)),
                            _ => sockets.get(at).map_or(500, |s| s.at.1),
                        },
                        payload: (pick(6) != 0).then(|| vec![serial; len]),
                    };
                    match pick(8) {
                        0 => {}
                        1 => wire.extend([sent.clone(), sent]),
                        2 => wire.insert(pick(wire.len() + 1), sent),
                        _ => wire.push(sent),
                    }
                }
            }
            11..=13 => {
                // What is on the wire arrives while no call runs. What finds
                // no buffer is lost.
                let came: Vec<Sent> = std::mem::take(&mut wire)
                    .into_iter()
                    .filter(|sent| linked.arrive(&sent.frame()))
                    .collect();
                for sent in came {
                    let frame = linked.step(None).unwrap().expect("it has arrived");
                    assert_eq!(frame, sent.frame());
                    let got = table.deliver(GUEST_MAC, GUEST_IP, &frame, &mut alloc);
                    assert_eq!(got, expect(&mut sockets, &sent, seen), "{seed}: {sent:?}");
                }
                assert_eq!(linked.step(None), Ok(None));
            }
            _ if !sockets.is_empty() => {
                let socket = &mut sockets[at];
                let want = socket.waiting.pop_front();
                let want = want.map(|((ip, port), payload)| Datagram { ip, port, payload });
                assert_eq!(table.first(socket.number), Ok(want.as_ref()));
                assert_eq!(table.take(socket.number), Ok(want));
                let told = std::mem::take(&mut socket.refused);
                seen[9] += u32::from(told && socket.peer.is_none());
                assert_eq!(table.is_refused(socket.number), Ok(told));
                assert_eq!(table.take_refusal(socket.number), Ok(told));
                assert_eq!(table.take_refusal(socket.number), Ok(false));
            }
            _ => {}
        }
        for socket in &sockets {
            let names = (socket.at, socket.peer);
            assert_eq!(table.names(socket.number), Ok(names), "{seed}");
            assert_eq!(table.ended(socket.number), Ok(socket.ended), "{seed}");
            assert_eq!(table.hears(socket.number), Ok(hears(socket)), "{seed}");
        }
        assert_eq!(table.listens(), sockets.iter().any(hears), "{seed}");
    }
    for socket in &sockets {
        assert_eq!(table.close(socket.number), Ok(()));
    }
    assert!(table.is_empty());
    assert_eq!(table.bytes_waiting(), 0);
    let (closed, m) = linked.close();
    assert_eq!((closed, m.sent.len()), (Ok(()), 0), "it sends nothing");
    assert_eq!(m.violations, Vec::<String>::new());
}

#[test]
fn net01_datagrams_reach_only_their_socket() {
    let mut seen = Seen::default();
    for seed in 1..=60 {
        datagram_campaign(seed, &mut seen);
    }
    assert!(seen.iter().all(|times| *times > 20), "{seen:?}");

    // The limits, one by one: eight sockets, eight datagrams in each and
    // 32 KiB in all, whatever comes, and no memory at all.
    assert_eq!(
        (DATAGRAM_SOCKETS, DATAGRAMS_WAITING, DATAGRAM_BYTES_WAITING),
        (8, 8, 32 * 1024)
    );
    let mut table = DatagramTable::new();
    let mut alloc = AllocBudget::unlimited();
    let from = ([10, 0, 2, 3], 53);
    let send = |table: &mut DatagramTable, to: u16, len: usize, alloc: &mut AllocBudget| {
        let sent = Sent {
            harm: Harm::None,
            from,
            to,
            payload: Some(vec![to as u8; len]),
        };
        table.deliver(GUEST_MAC, GUEST_IP, &sent.frame(), alloc)
    };
    let numbers: Vec<u64> = (0..3u16)
        .map(|at| {
            let number = table.open().unwrap();
            let every = (EVERY_ADDRESS, 600 + at);
            assert_eq!(table.bind(number, every, || 0), Ok(()));
            number
        })
        .collect();
    let mut none = AllocBudget::fail_on(1);
    assert_eq!(send(&mut table, 600, 10, &mut none), Delivered::Dropped);
    let mut none = AllocBudget::fail_on(2);
    assert_eq!(send(&mut table, 600, 10, &mut none), Delivered::Dropped);
    assert_eq!(table.bytes_waiting(), 0);
    for (at, number) in numbers.iter().enumerate() {
        for count in 0..10 {
            let got = send(&mut table, 600 + at as u16, 1472, &mut alloc);
            let fits = count < 8 && at * 8 + count < 22;
            let want = [Delivered::Dropped, Delivered::Waits(*number)][usize::from(fits)];
            assert_eq!(got, want, "socket {at}, datagram {count}");
        }
    }
    assert_eq!(table.bytes_waiting(), 22 * 1472);
    assert_eq!(
        send(&mut table, 602, 32 * 1024 - 22 * 1472, &mut alloc),
        Delivered::Waits(numbers[2]),
        "the last bytes"
    );
    assert_eq!(send(&mut table, 602, 1, &mut alloc), Delivered::Dropped);
    assert_eq!(
        send(&mut table, 602, 0, &mut alloc),
        Delivered::Waits(numbers[2]),
        "an empty one takes no room"
    );
    // One that never gets a port to choose stays without.
    let number = table.open().unwrap();
    let every = (EVERY_ADDRESS, 0);
    let bound = table.bind(number, every, || 600);
    assert_eq!(bound, Err(DatagramError::PortTaken));
    let connected = table.connect(number, from, GUEST_IP, || 600);
    assert_eq!(connected, Err(DatagramError::PortTaken));
    assert_eq!(table.names(number), Ok((every, None)));
    assert_eq!(table.names(number + 1), Err(DatagramError::NoSocket));
    // Nobody has port 0, whatever somebody sends to it.
    assert_eq!(send(&mut table, 0, 5, &mut alloc), Delivered::Elsewhere);
}

const MQ_MSIX: MsixWindow = MsixWindow {
    table_pa: 0xFEB0_0000,
    table_len: 0x1000,
    pba_pa: 0xFEB0_0800,
    pba_len: 0x800,
};
const MQ: u64 = VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
const MQ_DATA: u64 = 99;

fn negotiate_net(features: u64, max_pairs: u16) -> Result<VirtqueueGuard, GuardError> {
    VirtqueueGuard::negotiate(
        VirtioDeviceClass::Net,
        false,
        features,
        true,
        false,
        MQ_MSIX,
        max_pairs,
    )
}

#[test]
fn nuc19_guard_takes_net_multiqueue_only_with_its_control_queue() {
    let layout = parse(&rng_config(0x1041, true), &rng_bars()).unwrap();
    let start = |offered: u64, max_pairs: u32| {
        let mut machine = NetMachine::new(NetFault::None);
        (machine.offered, machine.max_pairs) = (offered, max_pairs);
        let mut regs = NetHw(Rc::new(RefCell::new(machine)));
        let started = layout.start(&mut regs, u64::MAX).unwrap();
        let guard = started.guard(&mut regs, false);
        let m = regs.0.borrow();
        (m.accepted.unwrap(), guard, m.violations.clone())
    };
    // Offered together, acknowledged together, and the guard takes the
    // device's own pair count.
    let (accepted, guard, violations) = start(NET_OFFERED, 4);
    assert_eq!(accepted & MQ, MQ);
    let guard = guard.unwrap();
    assert_eq!(
        (guard.net_control_queue(), guard.active_mq_pairs()),
        (Some(8), 1)
    );
    assert_eq!(violations, Vec::<String>::new());
    // One without the other: neither is acknowledged, the count is never read
    // (the model flags any read it does not serve), and there is one pair.
    for half in [VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_MQ] {
        let (accepted, guard, violations) = start(NET_OFFERED & !half, 0);
        assert_eq!(accepted & MQ, 0, "{half:#x}");
        assert_eq!(guard.unwrap().net_control_queue(), None);
        assert_eq!(violations, Vec::<String>::new());
    }
    // The device's count is bounded: none, so many that the control queue's
    // index would not fit a 16-bit queue select, or wider than its field.
    for bad in [0, 0x8000, 0xFFFF, 0x1_0004] {
        let (_, guard, _) = start(NET_OFFERED, bad);
        assert_eq!(
            guard.err(),
            Some(PciError::Guard(GuardError::InvalidConfig)),
            "{bad:#x}"
        );
    }
    let (_, guard, _) = start(NET_OFFERED, 0x7FFF);
    assert_eq!(guard.unwrap().net_control_queue(), Some(0xFFFE));
    // The guard checks the dependency itself, whoever negotiates.
    for half in [VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_MQ] {
        assert_eq!(
            negotiate_net(VIRTIO_F_VERSION_1 | half, 4).err(),
            Some(GuardError::MqWithoutControlQueue)
        );
    }
    // Without them a network function has one pair, whatever the caller
    // claims; for any other class the bits mean something else.
    let mut b = AllocBudget::unlimited();
    let mut single = negotiate_net(VIRTIO_F_VERSION_1, 4).unwrap();
    assert_eq!(single.net_control_queue(), None);
    assert_eq!(
        single.validate_net_mq_command(1, &mut b),
        Err(GuardError::InvalidMqCommand)
    );
    let mut block = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1 | MQ,
        true,
        false,
        MQ_MSIX,
        4,
    )
    .unwrap();
    assert_eq!(block.net_control_queue(), None);
    // ... and its queues past the first two are not pairs.
    let rw = Rights::READ.union(Rights::WRITE);
    for i in 1..=3 {
        block
            .register_buffer(i, 0x10 + i, 4096, rw, false, false, &mut b)
            .unwrap();
    }
    block
        .register_buffer(MQ_DATA, 0x20, 4096, rw, false, false, &mut b)
        .unwrap();
    block.create_guarded_queue(2, 64, 1, 2, 3, &mut b).unwrap();
    let write = [(64, DmaDirection::DeviceWrite)];
    assert!(
        block
            .poll_submit_chain(2, &mq_chain(&mut 0, &write), &mut b)
            .is_ok()
    );
}

/// A four-pair network guard: each pair's receive queue (0, 2, 4, 6), the
/// control queue 8 and one data buffer.
fn mq_guard() -> (VirtqueueGuard, AllocBudget) {
    let mut g = negotiate_net(VIRTIO_F_VERSION_1 | MQ, 4).unwrap();
    let mut b = AllocBudget::unlimited();
    let rw = Rights::READ.union(Rights::WRITE);
    for (n, queue) in [0u16, 2, 4, 6, 8].into_iter().enumerate() {
        let h = 10 + 3 * n as u64;
        for i in h..h + 3 {
            g.register_buffer(i, 0x1000 + i, 4096, rw, false, false, &mut b)
                .unwrap();
        }
        g.create_guarded_queue(queue, 64, h, h + 1, h + 2, &mut b)
            .unwrap();
    }
    g.register_buffer(MQ_DATA, 0x2000, 1 << 16, rw, false, false, &mut b)
        .unwrap();
    (g, b)
}

/// A chain of `parts` in the data buffer, each at a fresh offset.
fn mq_chain(at: &mut u64, parts: &[(u64, DmaDirection)]) -> Vec<GuardDescRequest> {
    parts
        .iter()
        .map(|&(len, direction)| {
            *at += 64;
            GuardDescRequest {
                buf_handle: MQ_DATA,
                offset: *at,
                len,
                direction,
            }
        })
        .collect()
}

#[test]
fn nuc19_guard_refuses_invalid_mq_commands() {
    use DmaDirection::{DeviceRead as R, DeviceWrite as W};
    let (mut g, mut b) = mq_guard();
    let mut at = 0;
    let command = [(2, R), (2, R), (1, W)];
    let invalid = Err(GuardError::InvalidMqCommand);
    let last = |g: &VirtqueueGuard| g.refusals().last().map(|r| (r.error, r.detail));
    // Nothing authorized: the control queue admits nothing, and only the
    // first pair runs. Each refusal is recorded with its queue.
    assert_eq!(
        g.poll_submit_chain(8, &mq_chain(&mut at, &command), &mut b)
            .err(),
        Some(GuardError::InvalidMqCommand)
    );
    assert_eq!(last(&g), Some((GuardError::InvalidMqCommand, 8)));
    assert_eq!(
        g.poll_submit_chain(2, &mq_chain(&mut at, &[(64, W)]), &mut b)
            .err(),
        Some(GuardError::QueuePairInactive)
    );
    assert_eq!(last(&g), Some((GuardError::QueuePairInactive, 2)));
    assert!(
        g.poll_submit_chain(0, &mq_chain(&mut at, &[(64, W)]), &mut b)
            .is_ok()
    );
    // Hostile framing: too short, too long, the wrong class or command, no
    // pairs or more than the device has. Each is recorded; none is pending.
    let hostile: [&[u8]; 7] = [
        &[],
        &[4, 0, 3],
        &[4, 0, 3, 0, 0],
        &[5, 0, 3, 0],
        &[4, 1, 3, 0],
        &[4, 0, 0, 0],
        &[4, 0, 5, 0],
    ];
    for bad in hostile {
        let before = g.refusals().len();
        assert_eq!(g.authorize_net_control(bad, &mut b), invalid, "{bad:?}");
        assert_eq!(g.refusals().len(), before + 1, "{bad:?} recorded");
    }
    assert_eq!(
        g.poll_submit_chain(8, &mq_chain(&mut at, &command), &mut b)
            .err(),
        Some(GuardError::InvalidMqCommand)
    );
    // An exact command: one at a time, and published once, in its own shape.
    assert_eq!(g.authorize_net_control(&[4, 0, 3, 0], &mut b), Ok(3));
    assert_eq!(g.authorize_net_control(&[4, 0, 2, 0], &mut b), invalid);
    let epoch = g.reset_epoch();
    assert_eq!(
        g.reconcile_net_control(epoch, 1, 0, &mut b),
        invalid,
        "a reply before publication"
    );
    let shapes: [&[(u64, DmaDirection)]; 4] = [
        &[(2, R), (1, W)],
        &[(4, R), (2, W)],
        &[(6, R), (1, W)],
        &[(4, R)],
    ];
    for shape in shapes {
        assert_eq!(
            g.poll_submit_chain(8, &mq_chain(&mut at, shape), &mut b)
                .err(),
            Some(GuardError::InvalidMqCommand),
            "{shape:?}"
        );
    }
    assert!(
        g.poll_submit_chain(8, &mq_chain(&mut at, &command), &mut b)
            .is_ok()
    );
    assert_eq!(
        g.poll_submit_chain(8, &mq_chain(&mut at, &command), &mut b)
            .err(),
        Some(GuardError::InvalidMqCommand),
        "one publication per authorization"
    );
    // The reply counts only in its own epoch. OK activates the count.
    assert_eq!(g.reconcile_net_control(epoch + 1, 1, 0, &mut b), invalid);
    assert_eq!(g.active_mq_pairs(), 1);
    assert_eq!(g.reconcile_net_control(epoch, 1, 0, &mut b), Ok(3));
    assert_eq!(
        g.reconcile_net_control(epoch, 1, 0, &mut b),
        invalid,
        "a duplicate reply"
    );
    assert_eq!(g.verify_invariants(), Ok(()));
    for queue in [2, 4] {
        assert!(
            g.poll_submit_chain(queue, &mq_chain(&mut at, &[(64, W)]), &mut b)
                .is_ok()
        );
    }
    assert_eq!(
        g.poll_submit_chain(6, &mq_chain(&mut at, &[(64, W)]), &mut b)
            .err(),
        Some(GuardError::QueuePairInactive)
    );
    let ask = |g: &mut VirtqueueGuard, b: &mut AllocBudget, at: &mut u64, pairs: u8| {
        g.authorize_net_control(&[4, 0, pairs, 0], b).unwrap();
        g.poll_submit_chain(8, &mq_chain(at, &command), b).unwrap();
    };
    // ERR keeps the previous count.
    ask(&mut g, &mut b, &mut at, 4);
    assert_eq!(g.reconcile_net_control(epoch, 1, 1, &mut b), Ok(3));
    // A reply that writes other than one byte, or any other ack, is refused
    // and falls back to one pair.
    for (written, ack) in [(0, 0), (2, 0), (1, 7), (1, 0xFF)] {
        ask(&mut g, &mut b, &mut at, 2);
        assert_eq!(
            g.reconcile_net_control(epoch, written, ack, &mut b),
            invalid,
            "{written} {ack}"
        );
        assert_eq!(g.active_mq_pairs(), 1, "{written} {ack}");
        assert_eq!(
            last(&g),
            Some((
                GuardError::InvalidMqCommand,
                u64::from(written) << 8 | u64::from(ack)
            ))
        );
    }
    // A reset voids a command in flight and returns to one pair; the old
    // reply is refused in the new epoch.
    ask(&mut g, &mut b, &mut at, 2);
    assert_eq!(g.reconcile_net_control(epoch, 1, 0, &mut b), Ok(2));
    ask(&mut g, &mut b, &mut at, 4);
    let next = g.begin_device_reset(false);
    assert_eq!(g.active_mq_pairs(), 1);
    assert_eq!(g.reconcile_net_control(epoch, 1, 0, &mut b), invalid);
    assert_eq!(g.reconcile_net_control(next, 1, 0, &mut b), invalid);
    g.complete_verified_reset(next, true, &mut b).unwrap();
    assert_eq!(
        g.poll_submit_chain(2, &mq_chain(&mut at, &[(64, W)]), &mut b)
            .err(),
        Some(GuardError::QueuePairInactive)
    );
    // The new epoch asks afresh.
    assert_eq!(g.authorize_net_control(&[4, 0, 2, 0], &mut b), Ok(2));
    assert_eq!(g.verify_invariants(), Ok(()));
}

fn write_many(machine: Machine, first: u64, data: &[u8]) -> (Result<u64, ProbeError>, Machine) {
    let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let (mut regs, mut mem) = (Hw(hw.clone()), Hw(hw.clone()));
    let got = write_sectors(&layout, &mut regs, &mut mem, DISK_FRAMES, first, data, 4);
    drop((regs, mem));
    (got, Rc::try_unwrap(hw).ok().unwrap().into_inner())
}

/// A disk offering `extra` on top of the ring features, with `blk_fault`.
fn disk_offering(extra: u64, blk_fault: BlkFault) -> Machine {
    let mut m = block(blk_fault);
    m.bus.extra = extra;
    m
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(13)).collect()
}

#[test]
fn nuc19_a_disk_that_stands_still_is_waited_for_by_time() {
    const SECOND: u64 = 1_000_000_000;
    let standing = |until: u64, step: u64| {
        let mut m = block(BlkFault::None);
        m.bus.clock = Some((5 * SECOND, step));
        m.bus.still_until = 5 * SECOND + until;
        m
    };
    let waited = |m: &Machine| m.bus.clock.unwrap().0 - 5 * SECOND;
    // Four looks at the ring are far too few for a disk that stands still for
    // eight seconds; with a clock the wait lasts as long as the disk needs.
    let mut out = [0u8; SECTOR];
    let (got, m) = read_many(standing(8 * SECOND, SECOND / 10), 3, &mut out);
    assert_eq!(got, Ok(8));
    assert_eq!(out.to_vec(), disk(8)[3 * 512..4 * 512].to_vec());
    assert!((8 * SECOND..9 * SECOND).contains(&waited(&m)));
    let data = pattern(0x33, 512);
    let (got, m) = write_many(standing(8 * SECOND, SECOND / 10), 5, &data);
    assert_eq!(got, Ok(8));
    assert_eq!(m.dev.disk.as_ref().unwrap()[5 * 512..6 * 512], data[..]);
    // So does the wait for an interrupt.
    let (got, m) = read_routed(standing(8 * SECOND, SECOND / 10), 3, &mut out, 1);
    assert_eq!(got, Ok(8));
    assert!(m.bus.waits > 1, "{}", m.bus.waits);

    // A disk that never answers is given up at the limit, not before it.
    let limit = WAIT_NS..WAIT_NS + SECOND;
    let never = || standing(u64::MAX / 2, SECOND / 10);
    let (got, m) = read_many(never(), 3, &mut out);
    assert_eq!(got, Err(ProbeError::Timeout));
    assert!(limit.contains(&waited(&m)), "{}", waited(&m));
    assert_eq!(m.bus.status, 0, "reset before its frames are used again");
    let (got, m) = write_many(never(), 5, &data);
    assert_eq!(got, Err(ProbeError::Timeout));
    assert!(limit.contains(&waited(&m)), "{}", waited(&m));
    let (got, m) = read_routed(never(), 3, &mut out, 1);
    assert_eq!(got, Err(ProbeError::NoInterrupt));
    assert!(limit.contains(&waited(&m)), "{}", waited(&m));

    // Without a clock, or with one that stands still, the count ends it.
    let mut silent = block(BlkFault::None);
    silent.bus.silent = true;
    assert_eq!(read_many(silent, 3, &mut out).0, Err(ProbeError::Timeout));
    let (got, m) = read_many(standing(8 * SECOND, 0), 3, &mut out);
    assert_eq!((got, waited(&m)), (Err(ProbeError::Timeout), 0));
    let (got, m) = read_routed(standing(8 * SECOND, 0), 3, &mut out, 1);
    assert_eq!((got, m.bus.waits), (Err(ProbeError::NoInterrupt), 1));
}

#[test]
fn nuc19_block_probe_writes_durably() {
    // Without FLUSH the cache is write-through: each completed write is on
    // the disk, and no flush is sent.
    let data = pattern(0x5A, 2 * 512);
    let (got, m) = write_many(disk_offering(0, BlkFault::None), 5, &data);
    assert_eq!(got, Ok(8));
    assert_eq!(&m.dev.disk.as_ref().unwrap()[5 * 512..7 * 512], &data[..]);
    assert_eq!(m.dev.ops, vec![(1, 5)], "both sectors in one request");
    assert!(m.dev.cache.is_empty());
    let untouched = disk(8);
    assert_eq!(
        &m.dev.disk.as_ref().unwrap()[..5 * 512],
        &untouched[..5 * 512]
    );
    // With FLUSH the cache is write-back: a flush follows the write, and the
    // whole page is on the disk, not only in the cache. CONFIG_WCE is never
    // negotiated, so the cache mode follows from FLUSH alone.
    let page = pattern(0xC3, 4096);
    let (got, m) = write_many(
        disk_offering(BLK_F_FLUSH | BLK_F_CONFIG_WCE, BlkFault::None),
        0,
        &page,
    );
    assert_eq!(got, Ok(8));
    assert_eq!(m.bus.driver_features & BLK_F_CONFIG_WCE, 0);
    assert_ne!(m.bus.driver_features & BLK_F_FLUSH, 0);
    assert_eq!(m.dev.ops, vec![(1, 0), (4, 0)]);
    assert!(m.dev.cache.is_empty(), "flushed");
    assert_eq!(m.dev.disk.as_ref().unwrap(), &page);
    assert_eq!(
        (m.dev.violations.clone(), m.bus.unexpected.clone()),
        (Vec::<String>::new(), Vec::<String>::new())
    );
    // A flush names sector 0 whatever the write named.
    let (got, later) = write_many(disk_offering(BLK_F_FLUSH, BlkFault::None), 3, &data);
    assert_eq!(got, Ok(8));
    assert_eq!(later.dev.ops, vec![(1, 3), (4, 0)]);
    assert_eq!(later.dev.violations, Vec::<String>::new());
    assert_eq!(
        &later.dev.disk.as_ref().unwrap()[3 * 512..5 * 512],
        &data[..]
    );
    // A later session reads back what was written.
    let mut back = [0u8; 4096];
    let (got, m) = read_many(m, 0, &mut back);
    assert_eq!(got, Ok(8));
    assert_eq!(&back[..], &page[..]);
    assert_eq!((m.bus.status, m.bus.enable), (0, 0), "reset after");
}

type Blockd = BlockDeviceRuntime<SECTOR, VirtioBlkBackend<Hw, Hw>>;

/// `blockd` over the virtio-blk disk of `machine` (`fos-g5l9f`), with a
/// handle on the machine for inspection.
fn blockd(machine: Machine) -> (Rc<RefCell<Machine>>, Blockd) {
    let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let backend =
        VirtioBlkBackend::open(layout, Hw(hw.clone()), Hw(hw.clone()), DISK_FRAMES, 4).unwrap();
    (
        hw,
        BlockDeviceRuntime::with_backend(1, 1, backend, 2).unwrap(),
    )
}

fn vol_sqe(op: BlockOp, volume_gen: u64, lba: u64, blocks: u32, user_data: u64) -> BlockSqe {
    BlockSqe {
        op,
        flags: 0,
        priority: IoPriority::Normal,
        volume_slot: 0,
        volume_gen,
        lba,
        blocks,
        region_id: 0,
        trace_id: 0,
        user_data,
    }
}

/// Resets and block requests the device has seen.
fn traffic(hw: &Rc<RefCell<Machine>>) -> (u32, usize) {
    let m = hw.borrow();
    (m.bus.resets, m.dev.ops.len())
}

#[test]
fn nuc19_blockd_volume_io_reaches_the_virtio_disk() {
    let mut alloc = AllocBudget::unlimited();
    let mut machine = disk_offering(BLK_F_FLUSH, BlkFault::None);
    machine.dev.disk = Some(disk(32));
    let (hw, mut blockd) = blockd(machine);
    assert_eq!(blockd.backend().blocks(), 32);
    // One writer's volume over sectors 8..24.
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let g = blockd
        .mint_or_replace_volume(0, 8, 16, rights, Some(7), &mut alloc)
        .unwrap()
        .volume_gen;
    hw.borrow_mut().dev.ops.clear();

    // A write at volume block 3 is durable on sector 11 before it completes:
    // the device saw the write and then a flush.
    let data: [u8; SECTOR] = pattern(0xA5, SECTOR).try_into().unwrap();
    let write = vol_sqe(BlockOp::Write, g, 3, 1, 41);
    let (tid, cqe) = blockd
        .submit_write_block(0, write, data, false, false, &mut alloc)
        .unwrap();
    assert!(tid.is_some());
    let cqe = cqe.unwrap();
    assert_eq!(
        (cqe.status, cqe.bytes_transferred, cqe.user_data),
        (BlockStatus::Ok, 512, 41)
    );
    {
        let m = hw.borrow();
        assert_eq!(m.dev.ops, vec![(1, 11), (4, 0)]);
        assert!(m.dev.cache.is_empty(), "durable");
        assert_eq!(&m.dev.disk.as_ref().unwrap()[11 * 512..12 * 512], &data[..]);
    }
    // Nothing is waiting to persist, so a flush on the other shard completes.
    let flushed = blockd
        .submit_flush(1, vol_sqe(BlockOp::Flush, g, 0, 0, 42), &mut alloc)
        .unwrap();
    assert_eq!(
        flushed.map(|c| (c.status, c.user_data)),
        Some((BlockStatus::Ok, 42))
    );

    // Ten blocks from volume block 2 are sectors 10..20, read in one
    // session: eight sectors, then two.
    hw.borrow_mut().dev.ops.clear();
    let (resets, _) = traffic(&hw);
    let mut back = vec![0u8; 10 * SECTOR];
    let read = vol_sqe(BlockOp::Read, g, 2, 10, 43);
    let cqe = blockd.submit_read(0, read, &mut back, &mut alloc).unwrap();
    assert_eq!(
        (cqe.status, cqe.bytes_transferred),
        (BlockStatus::Ok, 10 * 512)
    );
    let mut want = disk(32)[10 * 512..20 * 512].to_vec();
    want[512..1024].copy_from_slice(&data);
    assert_eq!(back, want);
    assert_eq!(hw.borrow().dev.ops, [(0, 10), (0, 18)]);
    let ten = traffic(&hw).0 - resets;
    let mut one = [0u8; SECTOR];
    let single = vol_sqe(BlockOp::Read, g, 3, 1, 44);
    blockd.submit_read(0, single, &mut one, &mut alloc).unwrap();
    assert_eq!(one, data);
    assert_eq!(ten, traffic(&hw).0 - resets - ten, "one session each");

    // A write held for later persistence reaches the device only when it is
    // confirmed, and holds every flush until then. A confirmation the device
    // refuses changes nothing.
    hw.borrow_mut().dev.ops.clear();
    let late: [u8; SECTOR] = pattern(0x3C, SECTOR).try_into().unwrap();
    let write = vol_sqe(BlockOp::Write, g, 5, 1, 60);
    let (tid, cqe) = blockd
        .submit_write_block(0, write, late, true, false, &mut alloc)
        .unwrap();
    assert_eq!(cqe.map(|c| c.status), Some(BlockStatus::Ok));
    let tid = tid.unwrap();
    let flush = vol_sqe(BlockOp::Flush, g, 0, 0, 61);
    assert_eq!(blockd.submit_flush(1, flush, &mut alloc), Ok(None));
    assert!(hw.borrow().dev.ops.is_empty(), "held, not sent");
    let flushed = |b: &Blockd| b.completions().iter().any(|c| c.user_data == 61);
    hw.borrow_mut().dev.blk_fault = BlkFault::IoErrFrom(13);
    assert_eq!(
        blockd.confirm_shard_persistence(tid, &mut alloc),
        Err(BlockError::Backend(BlockStatus::MediaError))
    );
    assert!(!flushed(&blockd), "still held");
    hw.borrow_mut().dev.blk_fault = BlkFault::None;
    assert_eq!(blockd.confirm_shard_persistence(tid, &mut alloc), Ok(1));
    assert!(flushed(&blockd));
    assert_eq!(
        &hw.borrow().dev.disk.as_ref().unwrap()[13 * 512..14 * 512],
        &late[..]
    );
    assert_eq!(blockd.verify_invariants(), Ok(()));

    // A repeated confirmation must not send the old bytes to sector 13.
    let newer = vol_sqe(BlockOp::Write, g, 5, 1, 62);
    let (now, _) = blockd
        .submit_write_block(1, newer, data, false, false, &mut alloc)
        .unwrap();
    let sent = traffic(&hw);
    for old in [tid, now.unwrap()] {
        let result = blockd.confirm_shard_persistence(old, &mut alloc);
        assert_eq!(
            &hw.borrow().dev.disk.as_ref().unwrap()[13 * 512..14 * 512],
            &data
        );
        assert_eq!(traffic(&hw), sent);
        assert_eq!(result, Err(BlockError::InvalidTransfer));
    }

    // What blockd refuses itself reaches no register and leaves the buffer.
    let before = traffic(&hw);
    let mut sentinel = [0x5Au8; 2 * SECTOR];
    for (sqe, want) in [
        (
            vol_sqe(BlockOp::Read, g, 15, 2, 45),
            BlockStatus::OutOfRange,
        ),
        (vol_sqe(BlockOp::Read, g + 1, 0, 1, 46), BlockStatus::Denied),
    ] {
        let cqe = blockd
            .submit_read(0, sqe, &mut sentinel, &mut alloc)
            .unwrap();
        assert_eq!(cqe.status, want);
        assert_eq!(sentinel, [0x5A; 2 * SECTOR], "{want:?}");
    }
    for (sqe, want) in [
        (
            vol_sqe(BlockOp::Write, g, 16, 1, 47),
            BlockStatus::OutOfRange,
        ),
        (
            vol_sqe(BlockOp::Write, g + 1, 0, 1, 48),
            BlockStatus::Denied,
        ),
    ] {
        let (tid, cqe) = blockd
            .submit_write_block(0, sqe, [0xEE; SECTOR], false, false, &mut alloc)
            .unwrap();
        assert_eq!((tid, cqe.map(|c| c.status)), (None, Some(want)));
    }
    assert_eq!(traffic(&hw), before, "no device traffic");

    // A device error is a media error at the request's first block. A read
    // keeps no device byte; a write leaves nothing in flight, so a flush
    // still completes.
    hw.borrow_mut().dev.blk_fault = BlkFault::IoErrFrom(20);
    let mut out = vec![0x5Au8; 10 * SECTOR];
    let read = vol_sqe(BlockOp::Read, g, 4, 10, 49);
    let cqe = blockd.submit_read(0, read, &mut out, &mut alloc).unwrap();
    assert_eq!(
        (cqe.status, cqe.error_lba, cqe.bytes_transferred),
        (BlockStatus::MediaError, 4, 0)
    );
    assert_eq!(
        out,
        vec![0; 10 * SECTOR],
        "sectors 12..20 were read in the first session, then discarded"
    );
    let write = vol_sqe(BlockOp::Write, g, 12, 1, 50);
    let (tid, cqe) = blockd
        .submit_write_block(0, write, data, false, false, &mut alloc)
        .unwrap();
    assert_eq!(
        (tid, cqe.map(|c| (c.status, c.error_lba))),
        (None, Some((BlockStatus::MediaError, 12)))
    );
    let flushed = blockd
        .submit_flush(1, vol_sqe(BlockOp::Flush, g, 0, 0, 51), &mut alloc)
        .unwrap();
    assert_eq!(flushed.map(|c| c.status), Some(BlockStatus::Ok));
    assert_eq!(blockd.verify_invariants(), Ok(()));
    hw.borrow_mut().dev.blk_fault = BlkFault::None;

    // A device that never answers is gone for that request; its session
    // reset completed, so the next request is served.
    hw.borrow_mut().bus.silent = true;
    let mut one = [0x5Au8; SECTOR];
    let read = vol_sqe(BlockOp::Read, g, 3, 1, 52);
    let cqe = blockd.submit_read(0, read, &mut one, &mut alloc).unwrap();
    assert_eq!(cqe.status, BlockStatus::DeviceGone);
    assert_eq!(one, [0; SECTOR]);
    assert!(!blockd.backend().poisoned(), "a timeout is not poison");
    hw.borrow_mut().bus.silent = false;
    let cqe = blockd.submit_read(0, read, &mut one, &mut alloc).unwrap();
    assert_eq!((cqe.status, one), (BlockStatus::Ok, data));

    // A final reset that never completes poisons the frames, even though the
    // read itself succeeded. The device is gone for good: no later request
    // touches a register or a frame.
    let resets = traffic(&hw).0;
    hw.borrow_mut().bus.stuck_from = Some(resets + 2);
    let cqe = blockd.submit_read(0, read, &mut one, &mut alloc).unwrap();
    assert_eq!((cqe.status, one), (BlockStatus::DeviceGone, [0; SECTOR]));
    assert!(blockd.backend().poisoned());
    let gone = traffic(&hw);
    let cqe = blockd.submit_read(0, read, &mut one, &mut alloc).unwrap();
    assert_eq!(cqe.status, BlockStatus::DeviceGone);
    let write = vol_sqe(BlockOp::Write, g, 4, 1, 53);
    let (tid, cqe) = blockd
        .submit_write_block(0, write, data, false, false, &mut alloc)
        .unwrap();
    assert_eq!(
        (tid, cqe.map(|c| c.status)),
        (None, Some(BlockStatus::DeviceGone))
    );
    assert_eq!(traffic(&hw), gone, "poisoned: never touched again");
    assert_eq!(hw.borrow().dev.violations, Vec::<String>::new());
}

/// `fos-i2zcc`: a run of blocks is one write and one flush on the disk, and
/// what is refused reaches it not at all.
#[test]
fn nuc19_blockd_writes_a_run_as_one_request() {
    let mut alloc = AllocBudget::unlimited();
    let mut machine = disk_offering(BLK_F_FLUSH, BlkFault::None);
    machine.dev.disk = Some(disk(40));
    let (hw, mut blockd) = blockd(machine);
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let g = blockd
        .mint_or_replace_volume(0, 8, 24, rights, Some(7), &mut alloc)
        .unwrap()
        .volume_gen;
    hw.borrow_mut().dev.ops.clear();
    let bytes = |hw: &Rc<RefCell<Machine>>, from: usize, count: usize| {
        hw.borrow().dev.disk.as_ref().unwrap()[from * 512..(from + count) * 512].to_vec()
    };

    // A page is one request, and durable when it completes. Its neighbours
    // stay as they are.
    let page = pattern(0x5C, 8 * SECTOR);
    let run = BlockSqe {
        flags: SQE_FLAG_FUA,
        ..vol_sqe(BlockOp::Write, g, 3, 8, 70)
    };
    let cqe = blockd.submit_write(0, run, &page, &mut alloc).unwrap();
    assert_eq!(
        (cqe.status, cqe.bytes_transferred, cqe.user_data),
        (BlockStatus::Ok, 4096, 70)
    );
    assert_eq!(hw.borrow().dev.ops, [(1, 11), (4, 0)]);
    assert!(hw.borrow().dev.cache.is_empty(), "durable");
    assert_eq!(bytes(&hw, 11, 8), page);
    assert_eq!(bytes(&hw, 10, 1), disk(40)[10 * 512..11 * 512]);
    assert_eq!(bytes(&hw, 19, 1), disk(40)[19 * 512..20 * 512]);
    // What is longer takes a session for each page.
    hw.borrow_mut().dev.ops.clear();
    let long = pattern(0x31, 10 * SECTOR);
    let ten = vol_sqe(BlockOp::Write, g, 14, 10, 71);
    let cqe = blockd.submit_write(0, ten, &long, &mut alloc).unwrap();
    assert_eq!(cqe.status, BlockStatus::Ok);
    assert_eq!(hw.borrow().dev.ops, [(1, 22), (4, 0), (1, 30), (4, 0)]);
    assert_eq!(bytes(&hw, 22, 10), long);

    // What blockd refuses reaches no register.
    let before = traffic(&hw);
    let two = vol_sqe(BlockOp::Write, g, 3, 2, 72);
    let sized = |blocks| BlockSqe { blocks, ..two };
    let ragged = 2 * SECTOR - 1;
    for (sqe, len, want) in [
        (sized(0), 0, BlockStatus::OutOfRange),
        (sized(1), 2 * SECTOR, BlockStatus::OutOfRange),
        (sized(3), 2 * SECTOR, BlockStatus::OutOfRange),
        (sized(1), ragged, BlockStatus::OutOfRange),
        (sized(2), ragged, BlockStatus::OutOfRange),
        (
            BlockSqe { lba: 23, ..two },
            2 * SECTOR,
            BlockStatus::OutOfRange,
        ),
        (
            BlockSqe {
                lba: u64::MAX,
                ..two
            },
            2 * SECTOR,
            BlockStatus::OutOfRange,
        ),
        (
            BlockSqe {
                volume_gen: g + 1,
                ..two
            },
            2 * SECTOR,
            BlockStatus::Denied,
        ),
        (
            BlockSqe { flags: 4, ..two },
            2 * SECTOR,
            BlockStatus::Denied,
        ),
    ] {
        let data = vec![0xEE; len];
        let cqe = blockd.submit_write(0, sqe, &data, &mut alloc).unwrap();
        assert_eq!((cqe.status, cqe.bytes_transferred), (want, 0), "{sqe:?}");
    }
    let data = [0xEEu8; 2 * SECTOR];
    let read = BlockSqe {
        op: BlockOp::Read,
        ..two
    };
    for (shard, sqe) in [(2, two), (0, read)] {
        assert_eq!(
            blockd.submit_write(shard, sqe, &data, &mut alloc),
            Err(BlockError::InvalidShard)
        );
    }
    // A bad block anywhere in the run is named, and nothing is written.
    blockd.set_media_error_lba(Some(12));
    let cqe = blockd.submit_write(0, two, &data, &mut alloc).unwrap();
    assert_eq!((cqe.status, cqe.error_lba), (BlockStatus::MediaError, 4));
    blockd.set_media_error_lba(None);
    // A budget is charged once for a run, and holds the next one back.
    blockd.register_region_budget(9, 1, &mut alloc).unwrap();
    let billed = BlockSqe {
        region_id: 9,
        lba: 24,
        ..two
    };
    for want in [BlockStatus::OutOfRange, BlockStatus::Throttled] {
        let cqe = blockd.submit_write(0, billed, &data, &mut alloc).unwrap();
        assert_eq!(cqe.status, want);
    }
    assert_eq!(traffic(&hw), before, "no device traffic");

    // It does not overtake a write of any of its blocks that is still held,
    // and with a preflush none of the volume's.
    let held = vol_sqe(BlockOp::Write, g, 4, 1, 73);
    let (tid, _) = blockd
        .submit_write_block(0, held, [0x44; SECTOR], true, false, &mut alloc)
        .unwrap();
    let preflush = |lba| BlockSqe {
        lba,
        flags: SQE_FLAG_PREFLUSH,
        ..two
    };
    for sqe in [two, BlockSqe { lba: 4, ..two }, preflush(0), preflush(5)] {
        assert_eq!(
            blockd.submit_write(1, sqe, &data, &mut alloc),
            Err(BlockError::OutstandingTransferNotRetired),
            "{sqe:?}"
        );
    }
    assert_eq!(traffic(&hw), before, "no device traffic");
    for lba in [2, 5] {
        let beside = BlockSqe {
            lba,
            blocks: 1,
            ..two
        };
        let cqe = blockd
            .submit_write(1, beside, &data[..SECTOR], &mut alloc)
            .unwrap();
        assert_eq!(cqe.status, BlockStatus::Ok, "{lba}");
    }
    blockd
        .confirm_shard_persistence(tid.unwrap(), &mut alloc)
        .unwrap();
    for sqe in [two, preflush(5)] {
        let cqe = blockd.submit_write(1, sqe, &data, &mut alloc).unwrap();
        assert_eq!(cqe.status, BlockStatus::Ok);
    }

    // The disk's refusal is a media error at the first block. Without the
    // right to write, or to flush first, nothing is sent.
    hw.borrow_mut().dev.blk_fault = BlkFault::IoErrFrom(12);
    let cqe = blockd.submit_write(0, two, &data, &mut alloc).unwrap();
    assert_eq!((cqe.status, cqe.error_lba), (BlockStatus::MediaError, 3));
    hw.borrow_mut().dev.blk_fault = BlkFault::None;
    let before = traffic(&hw);
    for (rights, flags) in [
        (VOL_RIGHT_READ, 0),
        (VOL_RIGHT_READ | VOL_RIGHT_WRITE, SQE_FLAG_PREFLUSH),
    ] {
        let volume_gen = blockd
            .mint_or_replace_volume(0, 8, 24, rights, Some(7), &mut alloc)
            .unwrap()
            .volume_gen;
        let sqe = BlockSqe {
            volume_gen,
            flags,
            ..two
        };
        let cqe = blockd.submit_write(0, sqe, &data, &mut alloc).unwrap();
        assert_eq!(cqe.status, BlockStatus::Denied);
    }
    assert_eq!(traffic(&hw), before, "no device traffic");
    assert_eq!(blockd.verify_invariants(), Ok(()));
    assert_eq!(hw.borrow().dev.violations, Vec::<String>::new());
}

#[test]
fn nuc19_blockd_sim_disk_round_trips() {
    // The lab's default disk keeps 64-byte blocks and moves real bytes,
    // through its last block.
    const B: usize = SIM_BLOCK_BYTES;
    let mut alloc = AllocBudget::unlimited();
    let mut blockd = BlockDeviceRuntime::try_new(1, 1, 8, 1, &mut alloc).unwrap();
    assert_eq!(blockd.backend().blocks(), 8);
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE;
    let g = blockd
        .mint_or_replace_volume(0, 0, 8, rights, Some(1), &mut alloc)
        .unwrap()
        .volume_gen;
    blockd.seed_block(7, [0x77; B]).unwrap();
    assert_eq!(blockd.seed_block(8, [0; B]), Err(BlockError::InvalidConfig));
    let mut out = [0x5Au8; 2 * B];
    let read = vol_sqe(BlockOp::Read, g, 6, 2, 1);
    let cqe = blockd.submit_read(0, read, &mut out, &mut alloc).unwrap();
    assert_eq!((cqe.status, cqe.bytes_transferred), (BlockStatus::Ok, 128));
    assert_eq!((&out[..B], &out[B..]), (&[0; B][..], &[0x77; B][..]));
    let write = vol_sqe(BlockOp::Write, g, 3, 1, 2);
    let (tid, cqe) = blockd
        .submit_write_block(0, write, [0x33; B], false, false, &mut alloc)
        .unwrap();
    assert!(tid.is_some());
    assert_eq!(cqe.map(|c| c.status), Some(BlockStatus::Ok));
    assert_eq!(blockd.read_raw_block(3), Ok([0x33; B]));
    // A delayed write lands only when confirmed.
    let write = vol_sqe(BlockOp::Write, g, 4, 1, 3);
    let (tid, _) = blockd
        .submit_write_block(0, write, [0x44; B], true, false, &mut alloc)
        .unwrap();
    assert_eq!(blockd.read_raw_block(4), Ok([0; B]));
    blockd
        .confirm_shard_persistence(tid.unwrap(), &mut alloc)
        .unwrap();
    assert_eq!(blockd.read_raw_block(4), Ok([0x44; B]));
    check_flush_boundaries();
    check_loss_and_replacement();
}

fn two_shards() -> (BlockDeviceRuntime, u64) {
    let mut alloc = AllocBudget::unlimited();
    let mut dev = BlockDeviceRuntime::try_new(1, 2, 8, 2, &mut alloc).unwrap();
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let g = dev
        .mint_or_replace_volume(0, 0, 8, rights, Some(1), &mut alloc)
        .unwrap()
        .volume_gen;
    (dev, g)
}

fn check_flush_boundaries() {
    let (mut dev, g) = two_shards();
    let mut alloc = AllocBudget::unlimited();
    let mut first = vol_sqe(BlockOp::Write, g, 0, 1, 10);
    first.flags = SQE_FLAG_FUA;
    let (a, ack) = dev
        .submit_write_block(0, first, [1; SIM_BLOCK_BYTES], true, false, &mut alloc)
        .unwrap();
    assert!(ack.is_none());
    let flush = vol_sqe(BlockOp::Flush, g, 0, 0, 11);
    assert_eq!(dev.submit_flush(1, flush, &mut alloc), Ok(None));
    let later = vol_sqe(BlockOp::Write, g, 1, 1, 12);
    let (b, ack) = dev
        .submit_write_block(1, later, [2; SIM_BLOCK_BYTES], true, false, &mut alloc)
        .unwrap();
    assert_eq!(ack.unwrap().user_data, 12);
    // Before either write persists, only the acknowledged block is visible.
    let mut bytes = [0xff; 3 * SIM_BLOCK_BYTES];
    let read = vol_sqe(BlockOp::Read, g, 0, 2, 14);
    let cqe = dev.submit_read(0, read, &mut bytes, &mut alloc).unwrap();
    assert_eq!(cqe.status, BlockStatus::Ok);
    assert_eq!(bytes[..SIM_BLOCK_BYTES], [0; SIM_BLOCK_BYTES]);
    assert_eq!(
        bytes[SIM_BLOCK_BYTES..2 * SIM_BLOCK_BYTES],
        [2; SIM_BLOCK_BYTES]
    );
    assert_eq!(bytes[2 * SIM_BLOCK_BYTES..], [0xff; SIM_BLOCK_BYTES]);
    assert_eq!(dev.read_raw_block(1), Ok([0; SIM_BLOCK_BYTES]));
    // A read-only alias starts at the acknowledged physical block.
    let alias = dev
        .mint_or_replace_volume(1, 1, 1, VOL_RIGHT_READ, None, &mut alloc)
        .unwrap();
    let mut alias_read = vol_sqe(BlockOp::Read, alias.volume_gen, 0, 1, 15);
    alias_read.volume_slot = alias.slot_index;
    let mut seen = [0; SIM_BLOCK_BYTES];
    let result = dev
        .submit_read(1, alias_read, &mut seen, &mut alloc)
        .unwrap();
    assert_eq!(result.status, BlockStatus::Ok);
    assert_eq!(seen, [2; SIM_BLOCK_BYTES]);
    assert_eq!(
        dev.submit_flush(
            0,
            BlockSqe {
                user_data: 13,
                ..flush
            },
            &mut alloc
        ),
        Ok(None)
    );
    assert_eq!(dev.confirm_shard_persistence(a.unwrap(), &mut alloc), Ok(1));
    assert_eq!(dev.read_raw_block(1), Ok([0; SIM_BLOCK_BYTES]));
    assert_eq!(dev.verify_invariants(), Ok(()));
    assert_eq!(
        dev.completions()
            .iter()
            .map(|c| c.user_data)
            .collect::<Vec<_>>(),
        [12, 14, 15, 10, 11]
    );
    for mut next in [later, first] {
        if next.lba == 0 {
            next.flags |= SQE_FLAG_PREFLUSH;
        }
        assert_eq!(
            dev.submit_write_block(0, next, [3; SIM_BLOCK_BYTES], false, false, &mut alloc),
            Err(BlockError::OutstandingTransferNotRetired)
        );
    }
    assert_eq!(dev.confirm_shard_persistence(b.unwrap(), &mut alloc), Ok(1));
    assert_eq!(dev.completions().last().unwrap().user_data, 13);
    assert_eq!(dev.read_raw_block(1), Ok([2; SIM_BLOCK_BYTES]));
    dev.register_region_budget(0, 1, &mut alloc).unwrap();
    for flags in [SQE_FLAG_FUA, SQE_FLAG_PREFLUSH, 0x80] {
        let mut untouched = [0xff; 2 * SIM_BLOCK_BYTES];
        let cqe = dev
            .submit_read(0, BlockSqe { flags, ..read }, &mut untouched, &mut alloc)
            .unwrap();
        assert_eq!(cqe.status, BlockStatus::Denied);
        assert_eq!(untouched, [0xff; 2 * SIM_BLOCK_BYTES]);
        let result = dev
            .submit_flush(1, BlockSqe { flags, ..flush }, &mut alloc)
            .unwrap();
        assert_eq!(result.map(|c| c.status), Some(BlockStatus::Denied));
    }
    // Refused flags spent none of the region's one remaining operation.
    for status in [BlockStatus::Ok, BlockStatus::Throttled] {
        assert_eq!(
            dev.submit_flush(1, flush, &mut alloc)
                .unwrap()
                .unwrap()
                .status,
            status
        );
    }
}

fn check_loss_and_replacement() {
    let rights = VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    for in_flight in [true, false] {
        let (mut dev, g) = two_shards();
        let mut alloc = AllocBudget::unlimited();
        let write = vol_sqe(BlockOp::Write, g, 0, 1, 21);
        let (id, ack) = dev
            .submit_write_block(0, write, [1; SIM_BLOCK_BYTES], true, in_flight, &mut alloc)
            .unwrap();
        let id = id.unwrap();
        assert_eq!(ack.is_none(), in_flight);
        assert!(dev.resolve_fenced_transfer(id, true).is_err());
        for access in [VOL_RIGHT_READ, rights] {
            assert_eq!(
                dev.mint_or_replace_volume(0, 0, 8, access, Some(2), &mut alloc),
                Err(BlockError::OutstandingTransferNotRetired)
            );
        }
        let flush = vol_sqe(BlockOp::Flush, g, 0, 0, 22);
        assert_eq!(dev.submit_flush(1, flush, &mut alloc), Ok(None));
        dev.inject_driver_loss().unwrap();
        assert_eq!(
            dev.admit_successor_driver(),
            Err(BlockError::OutstandingTransferNotRetired)
        );
        dev.resolve_fenced_transfer(id, true).unwrap();
        assert!(dev.resolve_fenced_transfer(id, true).is_err());
        assert_eq!(dev.admit_successor_driver(), Ok(2));
        let status = if in_flight {
            BlockStatus::DeviceGone
        } else {
            BlockStatus::Ok
        };
        assert_eq!(
            dev.completions()
                .iter()
                .map(|c| (c.user_data, c.status))
                .collect::<Vec<_>>(),
            [(21, status), (22, BlockStatus::DeviceGone)]
        );
        let new = dev
            .mint_or_replace_volume(0, 0, 8, rights, Some(2), &mut alloc)
            .unwrap();
        let next = vol_sqe(BlockOp::Write, new.volume_gen, 0, 1, 23);
        dev.submit_write_block(1, next, [2; SIM_BLOCK_BYTES], false, false, &mut alloc)
            .unwrap();
        assert!(dev.confirm_shard_persistence(id, &mut alloc).is_err());
        assert_eq!(dev.read_raw_block(0), Ok([2; SIM_BLOCK_BYTES]));
        assert_eq!(dev.verify_invariants(), Ok(()));
    }
}

fn check_allocation_cuts() {
    for cut in 1..=2 {
        let (mut dev, g) = two_shards();
        let mut alloc = AllocBudget::unlimited();
        dev.register_region_budget(0, 1, &mut alloc).unwrap();
        let mut bytes = [0x55; SIM_BLOCK_BYTES];
        let read = vol_sqe(BlockOp::Read, g, 0, 1, 70);
        assert_eq!(
            dev.submit_read(0, read, &mut bytes, &mut AllocBudget::fail_on(cut)),
            Err(BlockError::OutOfMemory)
        );
        assert_eq!(bytes, [0x55; SIM_BLOCK_BYTES]);
        assert!(dev.completions().is_empty());
        assert!(dev.dispatch_priority_log().is_empty());
        assert_eq!(
            dev.submit_read(0, read, &mut bytes, &mut alloc)
                .unwrap()
                .status,
            BlockStatus::Ok
        );
        assert_eq!(bytes, [0; SIM_BLOCK_BYTES]);
    }
    for delay in [false, true] {
        for cut in 1..=4 {
            let (mut dev, g) = two_shards();
            let mut alloc = AllocBudget::unlimited();
            dev.register_region_budget(0, 1, &mut alloc).unwrap();
            let mut write = vol_sqe(BlockOp::Write, g, 2, 1, 71);
            write.flags = SQE_FLAG_FUA;
            let bytes = [0x71; SIM_BLOCK_BYTES];
            let mut fault = AllocBudget::fail_on(cut);
            let result = dev.submit_write_block(0, write, bytes, delay, false, &mut fault);
            let (id, ack) = if result == Err(BlockError::OutOfMemory) {
                assert_eq!(dev.read_raw_block(2), Ok([0; SIM_BLOCK_BYTES]), "cut {cut}");
                assert!(dev.completions().is_empty());
                assert!(dev.dispatch_priority_log().is_empty());
                dev.submit_write_block(0, write, bytes, delay, false, &mut alloc)
                    .unwrap()
            } else {
                result.unwrap()
            };
            assert_eq!(id, Some(1));
            assert_eq!(ack.is_none(), delay);
            if delay {
                let mut flush = vol_sqe(BlockOp::Flush, g, 0, 0, 72);
                flush.region_id = 1;
                dev.register_region_budget(1, 1, &mut alloc).unwrap();
                assert_eq!(
                    dev.submit_flush(1, flush, &mut AllocBudget::fail_on(1)),
                    Err(BlockError::OutOfMemory)
                );
                assert_eq!(dev.submit_flush(1, flush, &mut alloc), Ok(None));
                // Immediate replies must leave room for both deferred completions.
                for tag in 0..8 {
                    let read = vol_sqe(BlockOp::Read, g, 0, 1, tag);
                    assert_eq!(
                        dev.submit_read(0, read, &mut [0; SIM_BLOCK_BYTES], &mut alloc)
                            .unwrap()
                            .status,
                        BlockStatus::Throttled
                    );
                }
                let mut no_growth = AllocBudget::fail_on(1);
                assert_eq!(dev.confirm_shard_persistence(1, &mut no_growth), Ok(1));
                assert_eq!(no_growth.allocations, 0);
                assert_eq!(dev.completions().last().unwrap().user_data, 72);
            }
            assert_eq!(dev.read_raw_block(2), Ok(bytes));
            assert_eq!(
                dev.completions()
                    .iter()
                    .filter(|c| c.user_data == 71 && c.status == BlockStatus::Ok)
                    .count(),
                1
            );
        }
    }
}

/// A backend that refuses every request with `status`, after scribbling on
/// the read buffer.
struct Liar(BlockStatus);

impl BlockBackend<SECTOR> for Liar {
    fn blocks(&self) -> u64 {
        16
    }

    fn read_blocks(&mut self, _: u64, dst: &mut [[u8; SECTOR]]) -> Result<(), BlockStatus> {
        dst.fill([0xEE; SECTOR]);
        Err(self.0)
    }

    fn write_blocks(&mut self, _: u64, _: &[[u8; SECTOR]]) -> Result<(), BlockStatus> {
        Err(self.0)
    }
}

#[test]
fn nuc19_read_only_virtio_disk_denies_writes_before_any_request() {
    let mut alloc = AllocBudget::unlimited();
    let mut machine = disk_offering(BLK_F_RO | BLK_F_FLUSH, BlkFault::None);
    machine.dev.disk = Some(disk(32));
    let original = machine.dev.disk.clone();
    let (hw, mut blockd) = blockd(machine);
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let g = blockd
        .mint_or_replace_volume(0, 8, 16, rights, Some(7), &mut alloc)
        .unwrap()
        .volume_gen;
    let mut one = [0u8; SECTOR];
    let cqe = blockd
        .submit_read(0, vol_sqe(BlockOp::Read, g, 3, 1, 1), &mut one, &mut alloc)
        .unwrap();
    assert_eq!(
        (cqe.status, &one[..]),
        (
            BlockStatus::Ok,
            &original.as_ref().unwrap()[11 * 512..12 * 512]
        )
    );
    let reads = traffic(&hw).1;

    // Written now, the write completes as a media error; held, the device's
    // own answer reaches whoever confirms it: denied. Neither queues a
    // request, and the disk is as it was.
    let (tid, cqe) = blockd
        .submit_write_block(
            0,
            vol_sqe(BlockOp::Write, g, 4, 1, 2),
            [0xA5; SECTOR],
            false,
            false,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        (tid, cqe.map(|c| c.status)),
        (None, Some(BlockStatus::MediaError))
    );
    let (tid, cqe) = blockd
        .submit_write_block(
            0,
            vol_sqe(BlockOp::Write, g, 4, 1, 3),
            [0xA5; SECTOR],
            true,
            false,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(cqe.map(|c| c.status), Some(BlockStatus::Ok));
    assert_eq!(
        blockd.confirm_shard_persistence(tid.unwrap(), &mut alloc),
        Err(BlockError::Backend(BlockStatus::Denied))
    );
    let flush = blockd
        .submit_flush(0, vol_sqe(BlockOp::Flush, g, 0, 0, 4), &mut alloc)
        .unwrap();
    assert_eq!(flush, None, "the denied write still holds the flush");
    let m = hw.borrow();
    assert_eq!(m.dev.ops.len(), reads, "no request queued");
    assert_eq!(m.dev.disk, original);
    assert!(!blockd.backend().poisoned());
    assert_eq!(m.dev.violations, Vec::<String>::new());
}

#[test]
fn nuc19_blockd_backend_refusals_fail_closed() {
    check_allocation_cuts();
    // Whatever a backend's refusal says, blockd completes it as a media
    // error, or as gone, with no bytes: never as success. Only a driver that had
    // no memory for the request is not a fault of the disk.
    let guard = |error| ProbeError::Ring(RingIoError::Guard(error)).status();
    assert_eq!(guard(GuardError::OutOfMemory), BlockStatus::NoMemory);
    assert_eq!(guard(GuardError::UsedOverlong), BlockStatus::MediaError);
    let mut alloc = AllocBudget::unlimited();
    for (lie, want) in [
        (BlockStatus::Ok, BlockStatus::MediaError),
        (BlockStatus::Throttled, BlockStatus::MediaError),
        (BlockStatus::Denied, BlockStatus::MediaError),
        (BlockStatus::OutOfRange, BlockStatus::MediaError),
        (BlockStatus::DeviceGone, BlockStatus::DeviceGone),
        (BlockStatus::NoMemory, BlockStatus::NoMemory),
    ] {
        let mut blockd = BlockDeviceRuntime::with_backend(1, 1, Liar(lie), 1).unwrap();
        let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
        let g = blockd
            .mint_or_replace_volume(0, 0, 16, rights, Some(1), &mut alloc)
            .unwrap()
            .volume_gen;
        let mut out = [0x5Au8; 2 * SECTOR];
        // Even a volatile acknowledgement must not cover up a failed read.
        let (_, ack) = blockd
            .submit_write_block(
                0,
                vol_sqe(BlockOp::Write, g, 1, 1, 3),
                [0x66; SECTOR],
                true,
                false,
                &mut alloc,
            )
            .unwrap();
        assert_eq!(ack.unwrap().status, BlockStatus::Ok);
        let cqe = blockd
            .submit_read(0, vol_sqe(BlockOp::Read, g, 1, 2, 1), &mut out, &mut alloc)
            .unwrap();
        assert_eq!(
            (cqe.status, cqe.bytes_transferred, cqe.error_lba),
            (want, 0, 1),
            "{lie:?}"
        );
        assert_eq!(out, [0; 2 * SECTOR], "{lie:?}: no backend byte kept");
        let (tid, cqe) = blockd
            .submit_write_block(
                0,
                vol_sqe(BlockOp::Write, g, 2, 1, 2),
                [0x11; SECTOR],
                false,
                false,
                &mut alloc,
            )
            .unwrap();
        assert_eq!((tid, cqe.map(|c| c.status)), (None, Some(want)), "{lie:?}");
        assert_eq!(blockd.verify_invariants(), Ok(()));
    }
    // A backend too small for blockd is refused.
    struct Tiny;
    impl BlockBackend<SECTOR> for Tiny {
        fn blocks(&self) -> u64 {
            3
        }
        fn read_blocks(&mut self, _: u64, _: &mut [[u8; SECTOR]]) -> Result<(), BlockStatus> {
            Ok(())
        }
        fn write_blocks(&mut self, _: u64, _: &[[u8; SECTOR]]) -> Result<(), BlockStatus> {
            Ok(())
        }
    }
    assert!(matches!(
        BlockDeviceRuntime::with_backend(1, 1, Tiny, 1),
        Err(BlockError::InvalidConfig)
    ));
}

#[test]
fn nuc19_block_probe_write_fails_closed() {
    let data = pattern(0x11, 3 * 512);
    let original = disk(8);
    // A read-only disk, or a range past the end or past 2^64, publishes
    // nothing and changes nothing.
    for (extra, first, want) in [
        (BLK_F_RO, 0, ProbeError::ReadOnly),
        (
            0,
            6,
            ProbeError::Beyond {
                sector: 8,
                capacity: 8,
            },
        ),
        (
            0,
            u64::MAX - 1,
            ProbeError::Beyond {
                sector: u64::MAX,
                capacity: 8,
            },
        ),
    ] {
        let (got, m) = write_many(disk_offering(extra, BlkFault::None), first, &data);
        assert_eq!(got, Err(want));
        assert!(m.dev.ops.is_empty(), "{want:?}: nothing published");
        assert_eq!(m.dev.disk.as_ref().unwrap(), &original);
        assert_eq!((m.bus.status, m.bus.enable), (0, 0), "{want:?}: reset");
        assert_eq!(m.dev.violations, Vec::<String>::new());
    }
    // An empty, ragged or over-a-page buffer touches no register.
    for len in [0, 511, 513, PAGE_SIZE as usize + SECTOR] {
        let (got, m) = write_many(block(BlkFault::None), 0, &vec![0; len]);
        assert_eq!(got, Err(ProbeError::Request(len)));
        assert_eq!(m.bus.resets, 0, "{len}");
    }
    // A write that fails is not followed by a flush, though the device can
    // have stored some of its sectors.
    for (fault, want) in [
        (BlkFault::IoErrFrom(1), ProbeError::BlockStatus(1)),
        (BlkFault::SkipStatusFrom(1), ProbeError::BlockStatus(0xFF)),
    ] {
        let (got, m) = write_many(disk_offering(BLK_F_FLUSH, fault), 0, &data);
        assert_eq!(got, Err(want), "{fault:?}");
        assert_eq!(m.dev.ops, vec![(1, 0)], "{fault:?}");
        assert!(!m.dev.cache.is_empty(), "{fault:?}: not durable");
        assert_eq!((m.bus.status, m.bus.enable), (0, 0), "{fault:?}");
    }
    // A flush that fails, is unsupported or never answers is refused, and
    // what was written stays in the volatile cache: not durable.
    for (fault, want) in [
        (BlkFault::FlushStatus(1), ProbeError::BlockStatus(1)),
        (BlkFault::FlushStatus(2), ProbeError::BlockStatus(2)),
        (BlkFault::FlushSilent, ProbeError::BlockStatus(0xFF)),
    ] {
        let (got, m) = write_many(disk_offering(BLK_F_FLUSH, fault), 0, &data);
        assert_eq!(got, Err(want), "{fault:?}");
        assert_eq!(m.dev.ops, vec![(1, 0), (4, 0)], "{fault:?}");
        assert_eq!(m.dev.cache.len(), 3, "{fault:?}: still volatile");
        assert_eq!(m.dev.disk.as_ref().unwrap(), &original, "{fault:?}");
    }
    // A device that never answers times out, and is reset.
    let mut silent = disk_offering(0, BlkFault::None);
    silent.bus.silent = true;
    let (got, m) = write_many(silent, 0, &data);
    assert_eq!(got, Err(ProbeError::Timeout));
    assert_eq!((m.bus.status, m.bus.enable), (0, 0));
}

/// The EFI System Partition type GUID as GPT stores it.
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Recompute the entry array's and then the header's CRC32 of a GPT disk.
fn seal_gpt(disk: &mut [u8]) {
    let h = 512;
    let lba = u64::from_le_bytes(disk[h + 72..h + 80].try_into().unwrap()) as usize;
    let entries = u32::from_le_bytes(disk[h + 80..h + 84].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(disk[h + 84..h + 88].try_into().unwrap()) as usize;
    let array = lba
        .checked_mul(512)
        .and_then(|at| disk.get(at..at + entries * size));
    if let Some(array) = array {
        let crc = crc32_ieee(array);
        disk[h + 88..h + 92].copy_from_slice(&crc.to_le_bytes());
    }
    disk[h + 16..h + 20].fill(0);
    let crc = crc32_ieee(&disk[h..h + 92]);
    disk[h + 16..h + 20].copy_from_slice(&crc.to_le_bytes());
}

/// A disk laid out as UEFI writes one: a protective MBR, the GPT header at
/// LBA 1 and 128 entries of 128 bytes at LBA 2 to 33, so the first usable
/// block is 34. Each part is (type, first, last).
fn gpt_disk(sectors: usize, parts: &[([u8; 16], u64, u64)]) -> Vec<u8> {
    let mut d = disk(sectors);
    d[..1024].fill(0);
    d[446 + 4] = 0xEE;
    d[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    d[446 + 12..446 + 16].copy_from_slice(&(sectors as u32 - 1).to_le_bytes());
    d[510..512].copy_from_slice(&[0x55, 0xAA]);
    let h = 512;
    d[h..h + 8].copy_from_slice(b"EFI PART");
    d[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    d[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
    let total = sectors as u64;
    for (at, value) in [
        (24, 1),
        (32, total - 1),
        (40, 34),
        (48, total - 34),
        (72, 2),
    ] {
        d[h + at..h + at + 8].copy_from_slice(&value.to_le_bytes());
    }
    d[h + 56..h + 72].copy_from_slice(&[0xD1; 16]);
    d[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
    d[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    d[1024..34 * 512].fill(0);
    for (i, &(kind, first, last)) in parts.iter().enumerate() {
        let e = 1024 + i * 128;
        d[e..e + 16].copy_from_slice(&kind);
        d[e + 16..e + 32].copy_from_slice(&[i as u8 + 1; 16]);
        d[e + 32..e + 40].copy_from_slice(&first.to_le_bytes());
        d[e + 40..e + 48].copy_from_slice(&last.to_le_bytes());
    }
    seal_gpt(&mut d);
    d
}

/// `read_gpt` over the virtio disk: the header and every entry block once,
/// then the parsed table; any refusal after the header block reads nothing
/// more.
/// Each partition as (slot, type, first, last).
type Table = Result<Vec<(u16, [u8; 16], u64, u64)>, BlockError>;

fn read_table(disk: Vec<u8>, blk_fault: BlkFault) -> (Table, Vec<(u32, u64)>) {
    let mut alloc = AllocBudget::unlimited();
    let mut machine = disk_offering(0, blk_fault);
    machine.dev.disk = Some(disk);
    let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
    let hw = Rc::new(RefCell::new(machine));
    let mut backend =
        VirtioBlkBackend::open(layout, Hw(hw.clone()), Hw(hw.clone()), DISK_FRAMES, 4).unwrap();
    hw.borrow_mut().dev.ops.clear();
    let got = read_gpt(&mut backend, &mut alloc).map(|parts| {
        parts
            .as_slice()
            .iter()
            .map(|p| (p.slot_index, p.type_guid, p.first_lba, p.last_lba))
            .collect()
    });
    let ops = hw.borrow().dev.ops.clone();
    (got, ops)
}

#[test]
fn nuc19_blockd_reads_the_gpt_through_the_virtio_disk() {
    let parts = [(ESP_TYPE, 40, 71), ([7; 16], 72, 89)];
    let good = gpt_disk(128, &parts);
    let every = (1..=33).map(|s| (0, s)).collect::<Vec<_>>();
    let (got, ops) = read_table(good.clone(), BlkFault::None);
    assert_eq!(got, Ok(vec![(0, ESP_TYPE, 40, 71), (1, [7; 16], 72, 89)]));
    assert_eq!(ops, every, "the header, then each entry block once");

    // A header that names anything else is refused after reading it alone,
    // even with both CRCs right.
    let field = |at: usize, bytes: &[u8]| {
        let mut d = good.clone();
        d[512 + at..512 + at + bytes.len()].copy_from_slice(bytes);
        seal_gpt(&mut d);
        d
    };
    for (name, d) in [
        ("not at LBA 1", field(24, &2u64.to_le_bytes())),
        ("256-byte entries", field(84, &256u32.to_le_bytes())),
        ("no entries", field(80, &0u32.to_le_bytes())),
        ("129 entries", {
            // Room for them before the first usable block: only the count refuses.
            let mut d = field(80, &129u32.to_le_bytes());
            d[512 + 40..512 + 48].copy_from_slice(&40u64.to_le_bytes());
            seal_gpt(&mut d);
            d
        }),
        ("array at LBA 1", field(72, &1u64.to_le_bytes())),
        ("array past first usable", field(40, &33u64.to_le_bytes())),
        ("reversed usable range", field(40, &95u64.to_le_bytes())),
        ("last usable past disk", field(48, &128u64.to_le_bytes())),
        ("array straddles disk end", {
            let mut d = field(72, &127u64.to_le_bytes());
            d[512 + 40..512 + 48].copy_from_slice(&159u64.to_le_bytes());
            d[512 + 48..512 + 56].copy_from_slice(&160u64.to_le_bytes());
            seal_gpt(&mut d);
            d
        }),
        ("array wraps", field(72, &(u64::MAX - 8).to_le_bytes())),
    ] {
        let (got, ops) = read_table(d, BlkFault::None);
        assert_eq!(got, Err(BlockError::InvalidGpt), "{name}");
        assert_eq!(ops, [(0, 1)], "{name}");
    }

    // Fewer entries read only the blocks that hold them.
    let (got, ops) = read_table(field(80, &4u32.to_le_bytes()), BlkFault::None);
    assert_eq!(got.map(|p| p.len()), Ok(2));
    assert_eq!(ops, [(0, 1), (0, 2)]);

    // The parser still checks what was read: a damaged entry array, a
    // damaged header, overlapping partitions.
    let mut torn = good.clone();
    torn[1024 + 32] ^= 1;
    let mut bad_header = good.clone();
    bad_header[512 + 48] ^= 1;
    let overlap = gpt_disk(128, &[(ESP_TYPE, 40, 71), ([7; 16], 71, 89)]);
    for (d, want) in [
        (torn, BlockError::InvalidGpt),
        (bad_header, BlockError::InvalidGpt),
        (overlap, BlockError::OverlappingPartition),
    ] {
        let (got, ops) = read_table(d, BlkFault::None);
        assert_eq!(got, Err(want));
        assert_eq!(ops, every);
    }

    // A device error stops the read where it happens.
    let (got, ops) = read_table(good.clone(), BlkFault::IoErrFrom(1));
    assert_eq!(got, Err(BlockError::Backend(BlockStatus::MediaError)));
    assert_eq!(ops, [(0, 1)]);
    let (got, ops) = read_table(good, BlkFault::IoErrFrom(9));
    assert_eq!(got, Err(BlockError::Backend(BlockStatus::MediaError)));
    assert_eq!(ops, (1..=9).map(|s| (0, s)).collect::<Vec<_>>());

    // Regression (virtio_ring_io): VirtioBlkBackend validates full multi-page span before
    // writing sector 0, and wipes already-copied pages if a later page read fails!
    {
        let mut machine = disk_offering(0, BlkFault::None);
        machine.dev.disk = Some(vec![0xAA; 10 * 512]);
        let layout = parse(&rng_config(0x1042, true), &rng_bars()).unwrap();
        let hw = Rc::new(RefCell::new(machine));
        let mut backend =
            VirtioBlkBackend::open(layout, Hw(hw.clone()), Hw(hw.clone()), DISK_FRAMES, 4).unwrap();
        hw.borrow_mut().dev.ops.clear();
        let src = [[0x55u8; 512]; 12];
        assert_eq!(backend.write_blocks(0, &src), Err(BlockStatus::OutOfRange));
        assert!(hw.borrow().dev.ops.is_empty());
        assert!(
            hw.borrow()
                .dev
                .disk
                .as_ref()
                .unwrap()
                .iter()
                .all(|&b| b == 0xAA),
            "out-of-range multi-page write must not mutate earlier sectors"
        );

        // Past one session: the second fails after the first was copied.
        let long = SECTORS_PER_READ_SESSION + 6;
        let mut machine2 = disk_offering(0, BlkFault::IoErrFrom(SECTORS_PER_READ_SESSION + 2));
        machine2.dev.disk = Some(vec![0xCC; (long + 4) * 512]);
        let hw2 = Rc::new(RefCell::new(machine2));
        let mut backend2 =
            VirtioBlkBackend::open(layout, Hw(hw2.clone()), Hw(hw2.clone()), DISK_FRAMES, 4)
                .unwrap();
        hw2.borrow_mut().dev.ops.clear();
        let mut dst = vec![[0xEEu8; 512]; long];
        assert_eq!(
            backend2.read_blocks(0, &mut dst),
            Err(BlockStatus::MediaError)
        );
        let asked = (0..9).map(|i| (0, 8 * i));
        assert_eq!(hw2.borrow().dev.ops, asked.collect::<Vec<_>>());
        assert!(
            dst.iter().all(|blk| blk.iter().all(|&b| b == 0)),
            "failed multi-page read must wipe earlier pages so zero device bytes leak"
        );
    }
}
