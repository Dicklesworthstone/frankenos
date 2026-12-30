//! Driver-owned split virtqueue for translated mode (§11.3 path 1; virtio 1.2
//! §2.7). In guarded mode Nucleus owns the rings and this module is unused.
//!
//! The ring keeps everything it relies on in private state: which descriptors
//! are free, each chain's links, length and writable capacity. It writes
//! descriptors and the available ring, release-publishes `avail.idx`, and
//! reads from device memory only `used.idx`, used elements and `used.flags`,
//! each validated before use. Free descriptors are reused oldest first, so a
//! just-completed head is the last one handed out again: the protocol returns
//! only head ids, and a late duplicate that names a reused head cannot be told
//! from a real completion.

use crate::{
    Buffer, Completion, Direction, MAX_CHAIN, MemError, Queue, QueueError, Segment, Token,
};

pub const DESC_F_NEXT: u16 = 1;
pub const DESC_F_WRITE: u16 = 2;
/// Available-ring flag: the driver polls and wants no interrupts (virtio 1.2 §2.7.6).
pub const AVAIL_F_NO_INTERRUPT: u16 = 1;
pub const USED_F_NO_NOTIFY: u16 = 1;
/// The largest queue this increment supports (virtio allows 32768).
pub const MAX_QUEUE: usize = 256;

/// Device-visible queue memory, addressed as the device addresses it.
pub trait Dma {
    fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), MemError>;
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError>;
    /// Store `avail.idx`. Native implementations use a release store after
    /// the descriptor and ring writes; the lab is sequential.
    fn publish(&mut self, addr: u64, value: u16) -> Result<(), MemError> {
        self.write(addr, &value.to_le_bytes())
    }
    /// Load `used.idx` with acquire ordering before reading used elements.
    fn acquire(&self, addr: u64) -> Result<u16, MemError> {
        let mut b = [0; 2];
        self.read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    /// Full StoreLoad (Dekker) barrier ordered between driver flag/index stores
    /// and subsequent device flag/index reads (virtio 1.2 §§2.7.7–2.7.8).
    /// Sequential lab/mock implementations may leave this as a no-op; native
    /// shared-memory implementations must issue a full memory barrier.
    fn fence(&self) {}
}

/// One descriptor: a device address range, device-writable or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub writable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingAnomaly {
    /// `used.idx` advanced by more than the chains in flight.
    IndexJump {
        advanced: u16,
        in_flight: u16,
    },
    /// A used element names an index outside the queue.
    BadId(u32),
    /// A used element names a free or interior descriptor.
    NotHead(u16),
    Overlong {
        head: u16,
        len: u32,
        capacity: u32,
    },
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    Geometry,
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chain {
    len: u16,
    writable: u32,
    token: Token,
}

/// Byte offsets of the three areas in device address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

impl Layout {
    pub fn desc_bytes(self) -> u64 {
        16 * u64::from(self.size)
    }
    /// Flags, index, ring and `used_event`.
    pub fn avail_bytes(self) -> u64 {
        6 + 2 * u64::from(self.size)
    }
    /// Flags, index, ring and `avail_event`.
    pub fn used_bytes(self) -> u64 {
        6 + 8 * u64::from(self.size)
    }

    fn overlaps_ring(self, addr: u64, len: u64) -> bool {
        ranges_overlap(addr, len, self.desc, self.desc_bytes())
            || ranges_overlap(addr, len, self.avail, self.avail_bytes())
            || ranges_overlap(addr, len, self.used, self.used_bytes())
    }
}

#[derive(Debug)]
pub struct SplitRing {
    layout: Layout,
    avail_flags: u16,
    /// Free descriptor indices, oldest first: `free[(head + i) % size]`.
    free: [u16; MAX_QUEUE],
    free_head: usize,
    free_len: usize,
    /// Private copy of each descriptor's `next` link.
    next: [u16; MAX_QUEUE],
    chains: [Option<Chain>; MAX_QUEUE],
    avail_idx: u16,
    last_used: u16,
    in_flight: u16,
    tokens: u64,
    stopped: Option<RingAnomaly>,
}

/// Saturating, so a range past the end of the address space still compares;
/// the overflow itself is refused separately.
fn ranges_overlap(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    a < b.saturating_add(b_len) && b < a.saturating_add(a_len)
}

impl SplitRing {
    /// Check the geometry and zero both rings' flags and indices before the
    /// queue is enabled.
    pub fn new(dma: &mut impl Dma, layout: Layout) -> Result<Self, RingError> {
        Self::new_with_flags(dma, layout, 0)
    }

    /// Like [`SplitRing::new`], configuring `avail.flags` (0 for interrupts or
    /// [`AVAIL_F_NO_INTERRUPT`] for polled queues) before the queue is enabled.
    pub fn new_with_flags(
        dma: &mut impl Dma,
        layout: Layout,
        avail_flags: u16,
    ) -> Result<Self, RingError> {
        if avail_flags & !AVAIL_F_NO_INTERRUPT != 0 {
            return Err(RingError::Geometry);
        }
        let size = usize::from(layout.size);
        let Layout {
            desc, avail, used, ..
        } = layout;
        let ends = [
            desc.checked_add(layout.desc_bytes()),
            avail.checked_add(layout.avail_bytes()),
            used.checked_add(layout.used_bytes()),
        ];
        let areas = [
            (desc, layout.desc_bytes()),
            (avail, layout.avail_bytes()),
            (used, layout.used_bytes()),
        ];
        let disjoint = (0..3).all(|i| {
            (i + 1..3).all(|j| !ranges_overlap(areas[i].0, areas[i].1, areas[j].0, areas[j].1))
        });
        if !layout.size.is_power_of_two()
            || size > MAX_QUEUE
            || desc == 0
            || avail == 0
            || used == 0
            || !desc.is_multiple_of(16)
            || !avail.is_multiple_of(2)
            || !used.is_multiple_of(4)
            || ends.iter().any(Option::is_none)
            || !disjoint
        {
            return Err(RingError::Geometry);
        }
        let [f0, f1] = avail_flags.to_le_bytes();
        dma.write(avail, &[f0, f1, 0, 0])
            .and_then(|()| dma.write(used, &[0; 4]))
            .map_err(|MemError| RingError::Memory)?;
        let mut free = [0u16; MAX_QUEUE];
        for (i, slot) in free.iter_mut().enumerate().take(size) {
            *slot = i as u16;
        }
        Ok(Self {
            layout,
            avail_flags,
            free,
            free_head: 0,
            free_len: size,
            next: [0; MAX_QUEUE],
            chains: [None; MAX_QUEUE],
            avail_idx: 0,
            last_used: 0,
            in_flight: 0,
            tokens: 1,
            stopped: None,
        })
    }

    /// Update `avail.flags` (`AVAIL_F_NO_INTERRUPT` cleared when `enabled` is true,
    /// set when false) so callers can switch between polled and interrupt-driven modes.
    pub fn set_interrupts(&mut self, dma: &mut impl Dma, enabled: bool) -> Result<(), RingError> {
        if self.stopped.is_some() {
            return Err(RingError::Memory);
        }
        let flags = if enabled { 0 } else { AVAIL_F_NO_INTERRUPT };
        dma.write(self.layout.avail, &flags.to_le_bytes())
            .map_err(|MemError| RingError::Memory)?;
        dma.fence();
        self.avail_flags = flags;
        Ok(())
    }

    pub const fn avail_flags(&self) -> u16 {
        self.avail_flags
    }

    /// Rebuild the rings in place after the device was reset: flags and
    /// indices zeroed, every descriptor free and every chain forgotten.
    /// Tokens keep counting, so a completion from before the reset never
    /// names a chain submitted after it.
    pub fn reset(&mut self, dma: &mut impl Dma) -> Result<(), RingError> {
        let tokens = self.tokens;
        let flags = self.avail_flags;
        *self = Self::new_with_flags(dma, self.layout, flags)?;
        self.tokens = tokens;
        Ok(())
    }

    pub const fn layout(&self) -> Layout {
        self.layout
    }

    pub const fn in_flight(&self) -> u16 {
        self.in_flight
    }

    pub const fn free_descriptors(&self) -> usize {
        self.free_len
    }

    pub const fn stopped(&self) -> Option<RingAnomaly> {
        self.stopped
    }

    fn size(&self) -> usize {
        usize::from(self.layout.size)
    }

    fn take_free(&mut self) -> u16 {
        let index = self.free[self.free_head];
        self.free_head = (self.free_head + 1) % self.size();
        self.free_len -= 1;
        index
    }

    fn give_free(&mut self, index: u16) {
        let at = (self.free_head + self.free_len) % self.size();
        self.free[at] = index;
        self.free_len += 1;
    }

    /// Publish one chain: descriptors, one available entry, then `avail.idx`.
    /// Readable descriptors must precede writable ones. A refusal publishes
    /// nothing and returns every descriptor it took.
    pub fn submit(&mut self, dma: &mut impl Dma, chain: &[Desc]) -> Result<Token, QueueError> {
        let first_writable = chain.iter().position(|d| d.writable).unwrap_or(chain.len());
        let shape_ok = !chain.is_empty()
            && chain.len() <= MAX_CHAIN
            && chain.iter().all(|d| d.len != 0)
            && chain[first_writable..].iter().all(|d| d.writable)
            && chain.iter().all(|d| {
                d.addr != 0
                    && d.addr.checked_add(u64::from(d.len)).is_some()
                    && !self.layout.overlaps_ring(d.addr, u64::from(d.len))
            });
        let writable: u64 = chain
            .iter()
            .filter(|d| d.writable)
            .map(|d| u64::from(d.len))
            .sum();
        if self.stopped.is_some() || !shape_ok || writable > u64::from(u32::MAX) {
            return Err(QueueError::Refused);
        }
        if chain.len() > self.free_len {
            return Err(QueueError::Full);
        }
        let next_tokens = self.tokens.checked_add(1).ok_or(QueueError::Refused)?;
        let mut taken = [0u16; MAX_CHAIN];
        for slot in taken.iter_mut().take(chain.len()) {
            *slot = self.take_free();
        }
        let taken = &taken[..chain.len()];
        if self.write_chain(dma, chain, taken).is_err() {
            // Nothing was published: return the descriptors, oldest first.
            let mut back = [0u16; MAX_CHAIN];
            back[..taken.len()].copy_from_slice(taken);
            self.unwind(&back[..taken.len()]);
            return Err(QueueError::Refused);
        }
        let head = taken[0];
        let token = Token(self.tokens);
        self.tokens = next_tokens;
        self.chains[usize::from(head)] = Some(Chain {
            len: chain.len() as u16,
            writable: writable as u32,
            token,
        });
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.in_flight += 1;
        Ok(token)
    }

    /// Return descriptors taken by a failed submission to the front of the
    /// free list, in their original order.
    fn unwind(&mut self, taken: &[u16]) {
        let size = self.size();
        for &index in taken.iter().rev() {
            self.free_head = (self.free_head + size - 1) % size;
            self.free[self.free_head] = index;
            self.free_len += 1;
        }
    }

    fn write_chain(
        &mut self,
        dma: &mut impl Dma,
        chain: &[Desc],
        taken: &[u16],
    ) -> Result<(), MemError> {
        for (i, (d, &index)) in chain.iter().zip(taken).enumerate() {
            let next = taken.get(i + 1).copied();
            let mut flags = if d.writable { DESC_F_WRITE } else { 0 };
            if next.is_some() {
                flags |= DESC_F_NEXT;
            }
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&d.addr.to_le_bytes());
            bytes[8..12].copy_from_slice(&d.len.to_le_bytes());
            bytes[12..14].copy_from_slice(&flags.to_le_bytes());
            bytes[14..].copy_from_slice(&next.unwrap_or(0).to_le_bytes());
            dma.write(self.layout.desc + 16 * u64::from(index), &bytes)?;
            self.next[usize::from(index)] = next.unwrap_or(0);
        }
        let slot = u64::from(self.avail_idx % self.layout.size);
        dma.write(self.layout.avail + 4 + 2 * slot, &taken[0].to_le_bytes())?;
        dma.publish(self.layout.avail + 2, self.avail_idx.wrapping_add(1))
    }

    fn stop(&mut self, anomaly: RingAnomaly) -> RingAnomaly {
        self.stopped = Some(anomaly);
        anomaly
    }

    /// Take the next used element, if any. Any anomaly stops the queue until
    /// the device is reset and the ring rebuilt; nothing it names is freed.
    pub fn reap(&mut self, dma: &impl Dma) -> Result<Option<Completion>, RingAnomaly> {
        if let Some(anomaly) = self.stopped {
            return Err(anomaly);
        }
        let Ok(seen) = dma.acquire(self.layout.used + 2) else {
            return Err(self.stop(RingAnomaly::Memory));
        };
        let advanced = seen.wrapping_sub(self.last_used);
        if advanced == 0 {
            return Ok(None);
        }
        if advanced > self.in_flight {
            return Err(self.stop(RingAnomaly::IndexJump {
                advanced,
                in_flight: self.in_flight,
            }));
        }
        let slot = u64::from(self.last_used % self.layout.size);
        let mut element = [0u8; 8];
        if dma
            .read(self.layout.used + 4 + 8 * slot, &mut element)
            .is_err()
        {
            return Err(self.stop(RingAnomaly::Memory));
        }
        let id = u32::from_le_bytes([element[0], element[1], element[2], element[3]]);
        let len = u32::from_le_bytes([element[4], element[5], element[6], element[7]]);
        if id >= u32::from(self.layout.size) {
            return Err(self.stop(RingAnomaly::BadId(id)));
        }
        let head = id as u16;
        let Some(chain) = self.chains[usize::from(head)] else {
            return Err(self.stop(RingAnomaly::NotHead(head)));
        };
        if len > chain.writable {
            return Err(self.stop(RingAnomaly::Overlong {
                head,
                len,
                capacity: chain.writable,
            }));
        }
        let mut index = head;
        for _ in 0..chain.len {
            self.give_free(index);
            index = self.next[usize::from(index)];
        }
        self.chains[usize::from(head)] = None;
        self.in_flight -= 1;
        self.last_used = self.last_used.wrapping_add(1);
        Ok(Some(Completion {
            token: chain.token,
            written: len,
        }))
    }

    /// Whether the device asked to be notified (`used.flags`). A read
    /// failure answers yes: a spurious notification is harmless.
    pub fn needs_kick(&self, dma: &impl Dma) -> bool {
        dma.fence();
        let mut flags = [0u8; 2];
        dma.read(self.layout.used, &mut flags).is_err()
            || u16::from_le_bytes(flags) & USED_F_NO_NOTIFY == 0
    }

    /// Descriptor conservation: every index is free exactly once or in
    /// exactly one live chain, and the in-flight count matches.
    pub fn census(&self) -> bool {
        let size = self.size();
        let mut seen = [0u8; MAX_QUEUE];
        for i in 0..self.free_len {
            seen[usize::from(self.free[(self.free_head + i) % size])] += 1;
        }
        let mut live = 0u16;
        for (head, chain) in self.chains[..size].iter().enumerate() {
            let Some(chain) = chain else { continue };
            live += 1;
            let mut index = head as u16;
            for _ in 0..chain.len {
                seen[usize::from(index)] += 1;
                index = self.next[usize::from(index)];
            }
        }
        live == self.in_flight && seen[..size].iter().all(|&n| n == 1)
    }
}

/// Translated mode: a split ring as a [`Disk`](crate::Disk)'s queue. `iova`
/// gives the device address at which the IOMMU mapping placed each driver
/// buffer; a buffer without one is refused.
pub struct RingQueue<'a, D: Dma, F: Fn(Buffer) -> Option<u64>> {
    pub ring: &'a mut SplitRing,
    pub dma: &'a mut D,
    pub iova: F,
}

impl<D: Dma, F: Fn(Buffer) -> Option<u64>> Queue for RingQueue<'_, D, F> {
    fn submit(&mut self, chain: &[Segment]) -> Result<Token, QueueError> {
        if chain.len() > MAX_CHAIN {
            return Err(QueueError::Refused);
        }
        let mut descs = [Desc {
            addr: 0,
            len: 0,
            writable: false,
        }; MAX_CHAIN];
        for (desc, seg) in descs.iter_mut().zip(chain) {
            let base = (self.iova)(seg.buffer).ok_or(QueueError::Refused)?;
            if base == 0 {
                return Err(QueueError::Refused);
            }
            let addr = base.checked_add(seg.offset).ok_or(QueueError::Refused)?;
            if addr.checked_add(u64::from(seg.len)).is_none() {
                return Err(QueueError::Refused);
            }
            *desc = Desc {
                addr,
                len: seg.len,
                writable: seg.direction == Direction::DeviceWrite,
            };
        }
        self.ring.submit(self.dma, &descs[..chain.len()])
    }
}

/// One admitted DMA buffer region in translated mode: base IOVA, byte length,
/// and whether the device is allowed to write into it (`FOS-INV-24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferRegion {
    pub iova: u64,
    pub len: u64,
    pub writable: bool,
}

/// Translated-mode split-ring queue that checks every segment against its
/// registered [`BufferRegion`] bounds and write permission before publishing.
pub struct BoundedRingQueue<'a, D: Dma, F: Fn(Buffer) -> Option<BufferRegion>> {
    pub ring: &'a mut SplitRing,
    pub dma: &'a mut D,
    pub region: F,
}

impl<D: Dma, F: Fn(Buffer) -> Option<BufferRegion>> Queue for BoundedRingQueue<'_, D, F> {
    fn submit(&mut self, chain: &[Segment]) -> Result<Token, QueueError> {
        if chain.len() > MAX_CHAIN {
            return Err(QueueError::Refused);
        }
        let mut descs = [Desc {
            addr: 0,
            len: 0,
            writable: false,
        }; MAX_CHAIN];
        for (desc, seg) in descs.iter_mut().zip(chain) {
            let reg = (self.region)(seg.buffer).ok_or(QueueError::Refused)?;
            if reg.iova == 0 || reg.iova.checked_add(reg.len).is_none() {
                return Err(QueueError::Refused);
            }
            let writable = seg.direction == Direction::DeviceWrite;
            if writable && !reg.writable {
                return Err(QueueError::Refused);
            }
            let seg_end = seg
                .offset
                .checked_add(u64::from(seg.len))
                .ok_or(QueueError::Refused)?;
            if seg_end > reg.len {
                return Err(QueueError::Refused);
            }
            let addr = reg
                .iova
                .checked_add(seg.offset)
                .ok_or(QueueError::Refused)?;
            *desc = Desc {
                addr,
                len: seg.len,
                writable,
            };
        }
        self.ring.submit(self.dma, &descs[..chain.len()])
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::MemError;

    struct ZeroDma;
    impl Dma for ZeroDma {
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), MemError> {
            Ok(())
        }
        fn read(&self, _: u64, out: &mut [u8]) -> Result<(), MemError> {
            out.fill(0);
            Ok(())
        }
    }

    #[test]
    fn ring_queue_refuses_null_base_iova_even_with_nonzero_offset() {
        let layout = Layout {
            size: 4,
            desc: 0x1000,
            avail: 0x2000,
            used: 0x3000,
        };
        let mut dma = ZeroDma;
        let mut ring = SplitRing::new(&mut dma, layout).unwrap();
        let mut rq = RingQueue {
            ring: &mut ring,
            dma: &mut dma,
            iova: |_| Some(0),
        };
        let seg = Segment {
            buffer: Buffer(1),
            offset: 4096,
            len: 64,
            direction: Direction::DeviceRead,
        };
        assert_eq!(rq.submit(&[seg]), Err(QueueError::Refused));
    }
}
