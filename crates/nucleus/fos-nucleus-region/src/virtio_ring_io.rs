//! `NUC.19` byte-level split-ring publication for the virtqueue guard (`fos-sv7a`, §11.3).
//!
//! The guard decides which descriptors exist. This module copies exactly what
//! it authorized into the ring frames and reads back what the device wrote,
//! through [`RingMemory`]: Frame implements it with volatile access to the
//! uncached ring frames, and the lab with a byte-level device. Ordering is
//! the split-ring contract: descriptors and the available entry are visible
//! before the release store of `avail.idx`, and the used element is read only
//! after the acquire load of `used.idx`.

use crate::virtio_pci::{Layout, PciError, Regs, Rings, Width};
use crate::virtqueue_guard::{
    DmaDirection, GuardDescRequest, GuardError, MAX_CHAIN_LEN, RingDesc, VirtioDeviceClass,
    VirtqueueGuard,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_object::Rights;

/// Available-ring flag: the driver polls and wants no interrupt.
pub const AVAIL_F_NO_INTERRUPT: u16 = 1;
const PAGE: u64 = 4096;
const DESC_BYTES: u64 = 16;
const USED_ELEM_BYTES: u64 = 8;
/// Offset of `ring[0]` in both the available and the used ring.
const RING_START: u64 = 4;
const IDX: u64 = 2;

/// Physical-memory access to ring frames and DMA buffers.
pub trait RingMemory {
    fn write(&mut self, pa: u64, bytes: &[u8]);
    fn read(&mut self, pa: u64, out: &mut [u8]);
    /// Store `value` little-endian after every earlier write is visible to
    /// the device.
    fn store_u16_release(&mut self, pa: u64, value: u16);
    /// Load a little-endian `u16`; later reads observe what the device wrote
    /// before it.
    fn load_u16_acquire(&mut self, pa: u64) -> u16;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingIoError {
    Guard(GuardError),
    NoQueue(u16),
    /// The guard accepted a chain it then could not describe. The slots stay
    /// taken until reset; the device never sees them.
    ChainLost(u16),
}

impl From<GuardError> for RingIoError {
    fn from(e: GuardError) -> Self {
        Self::Guard(e)
    }
}

/// A completion the device reported and the guard accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reaped {
    pub head: u16,
    pub generation: u64,
    pub written: u32,
}

/// Ring addresses of a guarded queue.
#[derive(Clone, Copy, Debug)]
struct Frames {
    desc: u64,
    avail: u64,
    used: u64,
    size: u16,
    avail_idx: u16,
    used_idx: u16,
}

fn frames(guard: &VirtqueueGuard, queue_id: u16) -> Result<Frames, RingIoError> {
    let q = guard
        .queue(queue_id)
        .ok_or(RingIoError::NoQueue(queue_id))?;
    let pa = |pfn: u64| pfn.checked_mul(PAGE).ok_or(RingIoError::NoQueue(queue_id));
    Ok(Frames {
        desc: pa(q.desc_pfn)?,
        avail: pa(q.avail_pfn)?,
        used: pa(q.used_pfn)?,
        size: q.size,
        avail_idx: q.avail_idx,
        used_idx: q.used_idx,
    })
}

/// Write both ring headers before the queue is enabled: the driver polls, so
/// it asks for no interrupts, and both indices start where the guard's do.
pub fn init_rings(
    guard: &VirtqueueGuard,
    mem: &mut impl RingMemory,
    queue_id: u16,
) -> Result<(), RingIoError> {
    let f = frames(guard, queue_id)?;
    mem.write(f.avail, &AVAIL_F_NO_INTERRUPT.to_le_bytes());
    mem.write(f.avail + IDX, &f.avail_idx.to_le_bytes());
    mem.write(f.used, &0u16.to_le_bytes());
    mem.write(f.used + IDX, &f.used_idx.to_le_bytes());
    Ok(())
}

/// A split-ring descriptor as the device reads it: address, length, flags
/// and next, little-endian.
fn encode(e: &RingDesc) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    let fields = e
        .addr
        .to_le_bytes()
        .into_iter()
        .chain(e.len.to_le_bytes())
        .chain(e.flags.to_le_bytes())
        .chain(e.next.to_le_bytes());
    for (dst, src) in bytes.iter_mut().zip(fields) {
        *dst = src;
    }
    bytes
}

/// Have the guard validate `chain`, then publish exactly the descriptors it
/// authorized. Returns the chain head and generation; the caller notifies.
pub fn publish(
    guard: &mut VirtqueueGuard,
    mem: &mut impl RingMemory,
    queue_id: u16,
    chain: &[GuardDescRequest],
    budget: &mut AllocBudget,
) -> Result<(u16, u64), RingIoError> {
    let (head, generation) = guard.poll_submit_chain(queue_id, chain, budget)?;
    let f = frames(guard, queue_id)?;
    let mut entries = [RingDesc::default(); MAX_CHAIN_LEN];
    let n = guard
        .chain_entries(queue_id, head, &mut entries)
        .ok_or(RingIoError::ChainLost(head))?;
    for e in entries.iter().take(n) {
        mem.write(f.desc + DESC_BYTES * u64::from(e.slot), &encode(e));
    }
    // The guard already counted this chain: its entry is the one before the
    // new index.
    let entry = f.avail_idx.wrapping_sub(1) % f.size;
    mem.write(
        f.avail + RING_START + 2 * u64::from(entry),
        &head.to_le_bytes(),
    );
    mem.store_u16_release(f.avail + IDX, f.avail_idx);
    Ok((head, generation))
}

/// Take one completion from the used ring if the device reported one. A
/// hostile element quarantines the queue in the guard and frees nothing.
pub fn reap(
    guard: &mut VirtqueueGuard,
    mem: &mut impl RingMemory,
    queue_id: u16,
    budget: &mut AllocBudget,
) -> Result<Option<Reaped>, RingIoError> {
    let f = frames(guard, queue_id)?;
    let device_idx = mem.load_u16_acquire(f.used + IDX);
    if device_idx == f.used_idx {
        return Ok(None);
    }
    let slot = f.used_idx % f.size;
    let mut elem = [0u8; 8];
    mem.read(
        f.used + RING_START + USED_ELEM_BYTES * u64::from(slot),
        &mut elem,
    );
    let [i0, i1, i2, i3, l0, l1, l2, l3] = elem;
    let id = u32::from_le_bytes([i0, i1, i2, i3]);
    let written = u32::from_le_bytes([l0, l1, l2, l3]);
    let generation = guard.reap_used_element(queue_id, device_idx, id, written, None, budget)?;
    Ok(Some(Reaped {
        head: id as u16,
        generation,
        written,
    }))
}

/// Queue size for the entropy probe.
pub const PROBE_QUEUE_SIZE: u16 = 8;

/// Zeroed, page-aligned frames the caller owns: the three rings and one
/// buffer. They are safe to reuse only after [`harvest_entropy`] returns
/// anything but [`ProbeError::FramesPoisoned`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeFrames {
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub buffer: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    NotEntropy,
    /// The request must be 1 to 4096 bytes.
    Request(usize),
    Unaligned(u64),
    Transport(PciError),
    Ring(RingIoError),
    Timeout,
    /// Reset was not confirmed: the device may still write the frames, so
    /// they must never be reused.
    FramesPoisoned,
}

impl From<PciError> for ProbeError {
    fn from(e: PciError) -> Self {
        Self::Transport(e)
    }
}

impl From<RingIoError> for ProbeError {
    fn from(e: RingIoError) -> Self {
        Self::Ring(e)
    }
}

impl From<GuardError> for ProbeError {
    fn from(e: GuardError) -> Self {
        Self::Ring(RingIoError::Guard(e))
    }
}

/// Harvest up to `out.len()` bytes from a virtio entropy device through the
/// guard: start, one queue, one device-writable buffer, a bounded number of
/// polls, and always a reset before returning. Returns the bytes written.
/// They are uncredited: a caller may mix them into a pool but never count
/// them as entropy (plan §11.4).
pub fn harvest_entropy(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: ProbeFrames,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, ProbeError> {
    if layout.class != VirtioDeviceClass::Entropy {
        return Err(ProbeError::NotEntropy);
    }
    if out.is_empty() || out.len() as u64 > PAGE {
        return Err(ProbeError::Request(out.len()));
    }
    for pa in [frames.desc, frames.avail, frames.used, frames.buffer] {
        if !pa.is_multiple_of(PAGE) {
            return Err(ProbeError::Unaligned(pa));
        }
    }
    let harvested = harvest_once(layout, regs, mem, frames, out, polls);
    // Whatever happened, the device must stop touching the frames.
    match layout.reset(regs) {
        Ok(()) => harvested,
        Err(_) => Err(ProbeError::FramesPoisoned),
    }
}

fn harvest_once(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: ProbeFrames,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, ProbeError> {
    let mut started = layout.start(regs, u64::MAX)?;
    let mut guard = started.guard(false, 1)?;
    let mut budget = AllocBudget::unlimited();
    let rw = Rights::READ.union(Rights::WRITE);
    let regions = [frames.desc, frames.avail, frames.used, frames.buffer];
    for (handle, pa) in (1u64..).zip(regions) {
        guard.register_buffer(handle, pa / PAGE, PAGE, rw, false, false, &mut budget)?;
    }
    guard.create_guarded_queue(0, PROBE_QUEUE_SIZE, 1, 2, 3, &mut budget)?;
    init_rings(&guard, mem, 0)?;
    let rings = Rings {
        desc: frames.desc,
        driver: frames.avail,
        device: frames.used,
    };
    let notify = started.setup_queue(regs, 0, PROBE_QUEUE_SIZE, rings)?;
    started.driver_ok(regs)?;
    let request = GuardDescRequest {
        buf_handle: 4,
        offset: 0,
        len: out.len() as u64,
        direction: DmaDirection::DeviceWrite,
    };
    publish(&mut guard, mem, 0, &[request], &mut budget)?;
    regs.write(notify, Width::B2, 0);
    for _ in 0..polls {
        if let Some(done) = reap(&mut guard, mem, 0, &mut budget)? {
            let n = done.written as usize;
            let filled = out.get_mut(..n).ok_or(ProbeError::Request(n))?;
            mem.read(frames.buffer, filled);
            return Ok(n);
        }
    }
    Err(ProbeError::Timeout)
}
