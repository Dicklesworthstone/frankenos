//! The virtual machine's disk, console and network card.
//!
//! Each is a modern virtio PCI function with its registers and rings where QEMU puts them. The
//! kernel's own drivers find the capabilities, negotiate features, publish descriptors and wait on
//! the used ring exactly as they do under QEMU.
use crate::trace;
use fos_frame_pci::{
    Arp, Bar, CONSOLE_PAGES, Capabilities, Claim, Console, DISK_PAGES, DataWrite, Device, Disk,
    Ecam, Function, NIC_PAGES, Nic, PciError, Present, SECTOR, VolumeRead, capabilities,
    msix_placement,
};
use std::collections::VecDeque;
use std::io::{BufRead, Read, Write};

const PAGE: usize = 4096;
const BAR: u64 = 0xFE00_0000;
const VERSION_1: u64 = 1 << 32;
const BLK_FLUSH: u64 = 1 << 9;
const NET_MAC: u64 = 1 << 5;
const NET_STATUS: u64 = 1 << 16;
const GUEST: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const GATEWAY: [u8; 6] = [0x52, 0x55, 10, 0, 2, 2];

/// What stands behind the registers.
pub enum Kind {
    Disk(Vec<u8>),
    /// The last line written, for the host to see how the program ended.
    Console(String),
    /// Frames on their way to the guest.
    Network(VecDeque<Vec<u8>>),
}

#[derive(Clone, Copy, Default)]
struct Queue {
    size: u32,
    enable: u32,
    /// Descriptors, available ring, used ring.
    rings: [u64; 3],
    taken: u16,
    done: u16,
}

pub struct Virtio {
    pub kind: Kind,
    claim: Claim,
    pages: Vec<u8>,
    base: u64,
    config: Vec<u8>,
    offered: u64,
    accepted: u64,
    selects: [u32; 2],
    status: u32,
    selected: usize,
    queues: [Queue; 2],
    poisoned: bool,
}

/// One buffer of a request: its address, length, and whether the device may write it.
type Buffer = (u64, usize, bool);

fn vendor(kind: u8, offset: u32, notify: Option<u32>) -> Vec<u8> {
    let len = if notify.is_some() { 20 } else { 16 };
    let mut c = vec![0x09, 0, len, kind, 4, 0, 0, 0];
    c.extend(offset.to_le_bytes());
    c.extend(0x1000u32.to_le_bytes());
    c.extend(notify.map(u32::to_le_bytes).unwrap_or_default());
    c
}

fn claim(id: u16, slot: u8, base: u64) -> Claim {
    let mut config = [0u8; 256];
    config[..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
    config[2..4].copy_from_slice(&id.to_le_bytes());
    config[6] = 0x10;
    config[8] = 1;
    config[0x34] = 0x40;
    // Two MSI-X entries in BAR 1, with their pending bits half a page on.
    let msix = vec![0x11, 0, 1, 0, 1, 0, 0, 0, 1, 8, 0, 0];
    let caps = [
        msix,
        vendor(1, 0, None),
        vendor(3, 0x1000, None),
        vendor(4, 0x2000, None),
        vendor(2, 0x3000, Some(4)),
    ];
    let mut at = 0x40;
    for (i, cap) in caps.iter().enumerate() {
        config[at..at + cap.len()].copy_from_slice(cap);
        let next = at + cap.len();
        config[at + 1] = if i + 1 < caps.len() { next as u8 } else { 0 };
        at = next;
    }
    let mut bars = [None; 6];
    bars[1] = Some(Bar {
        base: base + 0x8000,
        len: 0x1000,
        memory: true,
        prefetchable: false,
    });
    bars[4] = Some(Bar {
        base,
        len: 0x4000,
        memory: true,
        prefetchable: true,
    });
    let mut mapped = [None; 6];
    mapped[1] = Some(base + 0x8000);
    mapped[4] = Some(base);
    let capabilities = capabilities(&config).unwrap_or(Capabilities::NONE);
    Claim {
        ecam: Ecam {
            base: 0xB000_0000,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        },
        function: Present {
            at: Function {
                bus: 0,
                device: slot,
                function: 0,
            },
            vendor: 0x1AF4,
            device: id,
            class: 0,
            header: 0,
        },
        bars,
        mapped,
        command: 2,
        config,
        msix: msix_placement(&config, &capabilities, &bars).unwrap_or(None),
        capabilities,
    }
}

impl Virtio {
    fn new(kind: Kind, id: u16, slot: u8, pages: usize, config: Vec<u8>, offered: u64) -> Self {
        Self {
            kind,
            claim: claim(id, slot, BAR + u64::from(slot) * 0x1_0000),
            pages: vec![0; pages * PAGE],
            base: 0x1000_0000 + u64::from(slot) * 0x10_0000,
            config,
            offered: offered | VERSION_1,
            accepted: 0,
            selects: [0; 2],
            status: 0,
            selected: 0,
            queues: [Queue::default(); 2],
            poisoned: false,
        }
    }

    pub fn disk(image: Vec<u8>) -> Self {
        let sectors = (image.len() / SECTOR) as u64;
        let config = sectors.to_le_bytes().to_vec();
        Self::new(Kind::Disk(image), 0x1042, 1, DISK_PAGES, config, BLK_FLUSH)
    }

    pub fn console() -> Self {
        Self::new(
            Kind::Console(String::new()),
            0x1043,
            2,
            CONSOLE_PAGES,
            vec![0; 12],
            0,
        )
    }

    pub fn network() -> Self {
        let mut config = GUEST.to_vec();
        config.extend([1, 0]);
        let kind = Kind::Network(VecDeque::new());
        Self::new(kind, 0x1041, 3, NIC_PAGES, config, NET_MAC | NET_STATUS)
    }

    fn page_list<const N: usize>(&self) -> [u64; N] {
        std::array::from_fn(|i| self.base + (i * PAGE) as u64)
    }

    fn bytes(&self, at: u64, len: usize) -> Option<&[u8]> {
        let at = usize::try_from(at.checked_sub(self.base)?).ok()?;
        self.pages.get(at..at.checked_add(len)?)
    }

    fn bytes_mut(&mut self, at: u64, len: usize) -> Option<&mut [u8]> {
        let at = usize::try_from(at.checked_sub(self.base)?).ok()?;
        self.pages.get_mut(at..at.checked_add(len)?)
    }

    fn half(&self, at: u64) -> Option<u16> {
        self.bytes(at, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn register(&mut self, off: u64, len: u8) -> Option<u32> {
        let q = self.queues[self.selected & 1];
        Some(match off {
            0x04 => (self.offered >> (32 * self.selects[0].min(1))) as u32,
            0x0C => (self.accepted >> (32 * self.selects[1].min(1))) as u32,
            0x12 => 2,
            0x14 => self.status,
            0x15 => 0,
            0x18 => q.size,
            0x1A => 0xFFFF,
            0x1C => q.enable,
            // Each queue has its own doorbell.
            0x1E => self.selected as u32,
            0x1000 => 0,
            0x2000..=0x2FFF => {
                if len == 0 || len > 4 {
                    return None;
                }
                let at = (off - 0x2000) as usize;
                let byte = |i| u32::from(self.config.get(at + i).copied().unwrap_or(0));
                (0..usize::from(len)).fold(0, |v, i| v | byte(i) << (8 * i))
            }
            _ => return None,
        })
    }

    fn set_register(&mut self, off: u64, v: u32) -> Option<()> {
        let half = |old: u64, high: bool| {
            let shift = if high { 32 } else { 0 };
            old & !(0xFFFF_FFFF << shift) | u64::from(v) << shift
        };
        match off {
            0x00 => self.selects[0] = v,
            0x08 => self.selects[1] = v,
            0x0C => self.accepted = half(self.accepted, self.selects[1] == 1),
            0x14 if v == 0 => {
                self.status = 0;
                self.queues = [Queue {
                    size: 256,
                    ..Queue::default()
                }; 2];
            }
            // A feature that was not offered cannot be accepted.
            0x14 if self.accepted & !self.offered != 0 => self.status = v & !8,
            0x14 => self.status = v,
            0x16 => self.selected = v.min(1) as usize,
            0x18 => self.queues[self.selected].size = v,
            0x1A => {}
            0x1C => self.queues[self.selected].enable = v,
            0x20..=0x37 => {
                let ring = &mut self.queues[self.selected].rings[((off - 0x20) / 8) as usize];
                *ring = half(*ring, off % 8 == 4);
            }
            0x3000..=0x3FFF => self.notified(v.min(1) as usize)?,
            _ => return None,
        }
        Some(())
    }

    /// The next request the driver made available on `q`: its head and buffers.
    fn take(&mut self, q: usize) -> Option<(u16, Vec<Buffer>)> {
        let Queue {
            size, rings, taken, ..
        } = self.queues[q];
        if size == 0 || self.half(rings[1].checked_add(2)?)? == taken {
            return None;
        }
        let avail_off = 4u64.checked_add(2u64.checked_mul(u64::from(u32::from(taken) % size))?)?;
        let head = self.half(rings[1].checked_add(avail_off)?)?;
        let (mut at, mut chain) = (head, Vec::new());
        let mut terminated = false;
        while chain.len() < size as usize {
            if u32::from(at) >= size {
                return None;
            }
            let desc_addr = rings[0].checked_add(16u64.checked_mul(u64::from(at))?)?;
            let d = self.bytes(desc_addr, 16)?;
            let addr = u64::from_le_bytes(d[..8].try_into().ok()?);
            let len = usize::try_from(u32::from_le_bytes(d[8..12].try_into().ok()?)).ok()?;
            let flags = u16::from_le_bytes([d[12], d[13]]);
            at = u16::from_le_bytes([d[14], d[15]]);
            chain.push((addr, len, flags & 2 != 0));
            if flags & 1 == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return None;
        }
        self.queues[q].taken = taken.wrapping_add(1);
        Some((head, chain))
    }

    fn complete(&mut self, q: usize, head: u16, written: usize) -> Option<()> {
        let Queue {
            size, rings, done, ..
        } = self.queues[q];
        if size == 0 {
            return None;
        }
        let written = u32::try_from(written).ok()?;
        let used_off = 4u64.checked_add(8u64.checked_mul(u64::from(u32::from(done) % size))?)?;
        let slot = rings[2].checked_add(used_off)?;
        let entry = [u32::from(head), written].map(u32::to_le_bytes);
        self.bytes_mut(slot, 8)?
            .copy_from_slice(entry.as_flattened());
        let done = done.wrapping_add(1);
        self.bytes_mut(rings[2].checked_add(2)?, 2)?
            .copy_from_slice(&done.to_le_bytes());
        self.queues[q].done = done;
        Some(())
    }

    fn notified(&mut self, q: usize) -> Option<()> {
        match self.kind {
            Kind::Disk(_) => {
                while let Some((head, chain)) = self.take(0) {
                    let written = self.serve_disk(&chain)?;
                    self.complete(0, head, written)?;
                }
            }
            Kind::Console(_) if q == 1 => {
                while let Some((head, chain)) = self.take(1) {
                    self.print(&chain)?;
                    self.complete(1, head, 0)?;
                }
            }
            Kind::Console(_) => {
                while let Some((head, chain)) = self.take(0) {
                    // The machine sleeps here until someone types a line.
                    let &(at, len, true) = chain.first()? else {
                        return None;
                    };
                    trace::rest();
                    let mut line = Vec::new();
                    let mut input = std::io::stdin().lock().take(len as u64);
                    if input.read_until(b'\n', &mut line).is_err() || line.is_empty() {
                        trace::end();
                    }
                    self.bytes_mut(at, line.len())?.copy_from_slice(&line);
                    self.complete(0, head, line.len())?;
                }
            }
            Kind::Network(_) => {
                while q == 1
                    && let Some((head, chain)) = self.take(1)
                {
                    let mut frame = Vec::new();
                    for &(at, len, _) in &chain {
                        frame.extend(self.bytes(at, len)?);
                    }
                    self.complete(1, head, 0)?;
                    let reply = frame.get(12..).and_then(answer);
                    if let (Kind::Network(waiting), Some(reply)) = (&mut self.kind, reply) {
                        waiting.push_back(reply);
                    }
                }
                self.deliver()?;
            }
        }
        Some(())
    }

    /// A header of kind and sector, then the data, then a status byte.
    fn serve_disk(&mut self, chain: &[Buffer]) -> Option<usize> {
        if chain.len() < 2 {
            return None;
        }
        let (&(head, 16, false), &(status, 1, true)) = (chain.first()?, chain.last()?) else {
            return None;
        };
        let h = self.bytes(head, 16)?;
        let kind = u32::from_le_bytes(h[..4].try_into().ok()?);
        let sector_u64 = u64::from_le_bytes(h[8..].try_into().ok()?);
        let sector = usize::try_from(sector_u64).ok()?;
        let sector_off = usize::try_from(sector_u64.checked_mul(SECTOR as u64)?).ok()?;
        let base = self.base;
        let Self {
            kind: Kind::Disk(image),
            pages,
            ..
        } = self
        else {
            return None;
        };
        let mut written = 0usize;
        let mut at = sector_off;
        for &(addr, len, writable) in &chain[1..chain.len() - 1] {
            let from = usize::try_from(addr.checked_sub(base)?).ok()?;
            let from_end = from.checked_add(len)?;
            let at_end = at.checked_add(len)?;
            let memory = pages.get_mut(from..from_end)?;
            let media = image.get_mut(at..at_end)?;
            match kind {
                0 => {
                    if !writable {
                        return None;
                    }
                    memory.copy_from_slice(media);
                    written = written.checked_add(len)?;
                }
                1 => {
                    if writable {
                        return None;
                    }
                    media.copy_from_slice(memory);
                }
                _ => {}
            }
            at = at_end;
        }
        match kind {
            0 => trace::disk_read(sector, written / SECTOR),
            1 => {
                trace::disk_write(sector);
                // The last record of a block of the audit log is the one this write added.
                let block = image.get(sector_off..sector_off.checked_add(SECTOR)?)?;
                let mut records = block
                    .chunks(64)
                    .skip(1)
                    .filter(|r| r.starts_with(b"FOSWIT01"));
                if block.starts_with(b"FOSWITS1")
                    && let Some(record) = records.next_back()
                {
                    trace::audit(record);
                }
            }
            4 => trace::disk_flush(),
            _ => {}
        }
        self.bytes_mut(status, 1)?[0] = if kind == 0 || kind == 1 || kind == 4 {
            0
        } else {
            2
        };
        written.checked_add(1)
    }

    fn print(&mut self, chain: &[Buffer]) -> Option<()> {
        for &(at, len, _) in chain {
            let text = self.bytes(at, len)?.to_vec();
            let mut out = std::io::stdout();
            out.write_all(&text).and_then(|()| out.flush()).ok()?;
            if let Kind::Console(last) = &mut self.kind {
                last.push_str(&String::from_utf8_lossy(&text));
                let keep = last.trim_end().rfind('\n').map_or(0, |i| i + 1);
                last.drain(..keep);
            }
        }
        Some(())
    }

    fn deliver(&mut self) -> Option<()> {
        while matches!(&self.kind, Kind::Network(w) if !w.is_empty()) {
            let Some((head, chain)) = self.take(0) else {
                break;
            };
            let &(at, len, true) = chain.first()? else {
                return None;
            };
            let n = {
                let Kind::Network(waiting) = &self.kind else {
                    return None;
                };
                12usize.checked_add(waiting.front()?.len())?
            };
            if n > len || self.bytes(at, n).is_none() {
                return None;
            }
            let Kind::Network(waiting) = &mut self.kind else {
                return None;
            };
            let frame = waiting.pop_front()?;
            let memory = self.bytes_mut(at, n)?;
            memory[..12].fill(0);
            memory[12..].copy_from_slice(&frame);
            self.complete(0, head, n)?;
        }
        Some(())
    }
}

/// The other end of the cable: a gateway that answers ARP, and behind it, at every address, a UDP
/// service that says how many bytes it got. Every TCP connection is refused.
fn answer(frame: &[u8]) -> Option<Vec<u8>> {
    match frame.get(12..14)? {
        [0x08, 0x06] if frame.get(38..42)? == [10, 0, 2, 2] => {
            let mut f = frame[6..12].to_vec();
            f.extend(GATEWAY);
            f.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
            f.extend(GATEWAY);
            f.extend([10, 0, 2, 2]);
            f.extend(&frame[22..32]);
            Some(f)
        }
        [0x08, 0x00] => {
            let (ip, to) = (frame.get(14..)?, frame.get(30..34)?);
            let size = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            let packet = ip.get(usize::from(ip[0] & 15) * 4..size)?;
            let (from, port) = (packet.get(..2)?, packet.get(2..4)?);
            match ip[9] {
                17 => {
                    let size = usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
                    let payload = packet.get(8..size)?;
                    trace::sent(to, port, payload);
                    let text = format!("received {} bytes", payload.len());
                    let mut u = [port, from].concat();
                    u.extend(((8 + text.len()) as u16).to_be_bytes());
                    // No checksum, as IPv4 allows.
                    u.extend([0, 0]);
                    u.extend(text.bytes());
                    back(frame, 17, &u)
                }
                6 => {
                    let head = packet.get(..20)?;
                    let payload = packet.get(usize::from(head[12] >> 4) * 4..)?;
                    let (open, reset) = (head[13] & 2 != 0, head[13] & 4 != 0);
                    if reset {
                        return None;
                    }
                    trace::sent(to, port, payload);
                    let seen = u32::from_be_bytes([head[4], head[5], head[6], head[7]])
                        .wrapping_add(payload.len() as u32)
                        .wrapping_add(u32::from(open));
                    let mut t = [port, from, &[0; 4]].concat();
                    t.extend(seen.to_be_bytes());
                    // Five words of header, with RST and ACK set.
                    t.extend([0x50, 0x14, 0, 0, 0, 0, 0, 0]);
                    let sum = checksum(&[to, &ip[12..16], &[0, 6, 0, 20], &t].concat());
                    t[16..18].copy_from_slice(&sum);
                    back(frame, 6, &t)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// An IPv4 packet to the sender of `frame`, from the address the frame was for.
fn back(frame: &[u8], protocol: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut h = vec![0x45, 0];
    h.extend(((20 + body.len()) as u16).to_be_bytes());
    h.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
    h.extend(frame.get(30..34)?);
    h.extend(frame.get(26..30)?);
    let sum = checksum(&h);
    h[10..12].copy_from_slice(&sum);
    Some([&frame[6..12], &GATEWAY, &[0x08, 0x00], &h, body].concat())
}

/// The Internet checksum of an even number of bytes.
fn checksum(bytes: &[u8]) -> [u8; 2] {
    let sum = bytes
        .as_chunks()
        .0
        .iter()
        .map(|&word| u32::from(u16::from_be_bytes(word)))
        .sum::<u32>();
    let sum = (sum & 0xFFFF) + (sum >> 16);
    (!((sum & 0xFFFF) + (sum >> 16)) as u16).to_be_bytes()
}

impl Device for Virtio {
    fn claim(&self) -> &Claim {
        &self.claim
    }
    fn read(&mut self, pa: u64, len: u8) -> Option<u32> {
        let off = self
            .claim
            .register(pa, len)?
            .checked_sub(self.claim.bars[4]?.base)?;
        self.register(off, len).filter(|_| !self.poisoned)
    }
    fn write(&mut self, pa: u64, len: u8, value: u32) -> Option<()> {
        let off = self
            .claim
            .register(pa, len)?
            .checked_sub(self.claim.bars[4]?.base)?;
        if self.poisoned {
            return None;
        }
        self.set_register(off, value)
    }
    fn page_read(&mut self, pa: u64, out: &mut [u8]) -> Option<()> {
        out.copy_from_slice(self.bytes(pa, out.len())?);
        Some(())
    }
    fn page_write(&mut self, pa: u64, bytes: &[u8]) -> Option<()> {
        self.bytes_mut(pa, bytes.len())?.copy_from_slice(bytes);
        Some(())
    }
    fn store_u16_release(&mut self, pa: u64, value: u16) -> Option<()> {
        self.page_write(pa, &value.to_le_bytes())
    }
    fn load_u16_acquire(&mut self, pa: u64) -> Option<u16> {
        self.half(pa)
    }
    fn bus_master(&mut self, _on: bool) -> Result<(), PciError> {
        Ok(())
    }
    fn poison(&mut self) {
        self.poisoned = true;
    }
}

impl Disk for Virtio {
    fn pages(&self) -> [u64; DISK_PAGES] {
        self.page_list()
    }
    fn record(&mut self, _read: Result<(u64, &[u8; SECTOR]), &'static str>) {}
    fn record_volume(&mut self, _volume: VolumeRead<'_>) {}
    fn record_data(&mut self, _data: DataWrite<'_>) {}
}
impl Console for Virtio {
    fn pages(&self) -> [u64; CONSOLE_PAGES] {
        self.page_list()
    }
    fn record_printed(&mut self, _printed: Result<&[u8], &'static str>) {}
}
impl Nic for Virtio {
    fn pages(&self) -> [u64; NIC_PAGES] {
        self.page_list()
    }
    fn record_arp(&mut self, _arp: Result<Arp, &'static str>) {}
}
