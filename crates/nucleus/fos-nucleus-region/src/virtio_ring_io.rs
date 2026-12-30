//! `NUC.19` byte-level split-ring publication for the virtqueue guard (`fos-sv7a`, §11.3).
//!
//! The guard decides which descriptors exist. This module copies exactly what
//! it authorized into the ring frames and reads back what the device wrote,
//! through [`RingMemory`]: Frame implements it with volatile access to the
//! uncached ring frames, and the lab with a byte-level device. Ordering is
//! the split-ring contract: descriptors and the available entry are visible
//! before the release store of `avail.idx`, and the used element is read only
//! after the acquire load of `used.idx`.

use crate::block_ring::{BlockBackend, BlockStatus};
use crate::virtio_pci::{Layout, PciError, Regs, Rings, Started, Width};
use crate::virtqueue_guard::{
    DmaDirection, GuardDescRequest, GuardError, MAX_CHAIN_LEN, RingDesc, VIRTIO_NET_F_CTRL_VQ,
    VIRTIO_NET_F_MQ, VirtioDeviceClass, VirtqueueGuard,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_object::Rights;

/// Available-ring flag: the driver polls and wants no interrupt.
pub const AVAIL_F_NO_INTERRUPT: u16 = 1;
const PAGE: u64 = fos_frame_sync::PAGE_SIZE;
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
    let page = guard.page_size();
    let pa = |pfn: u64| pfn.checked_mul(page).ok_or(RingIoError::NoQueue(queue_id));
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
    init_rings_with(guard, mem, queue_id, AVAIL_F_NO_INTERRUPT)
}

/// [`init_rings`] with the driver ring's flags: 0 when the driver waits for
/// the queue's interrupt.
pub fn init_rings_with(
    guard: &VirtqueueGuard,
    mem: &mut impl RingMemory,
    queue_id: u16,
    flags: u16,
) -> Result<(), RingIoError> {
    let f = frames(guard, queue_id)?;
    mem.write(f.avail, &flags.to_le_bytes());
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

/// Queue size for the Nucleus probes.
pub const PROBE_QUEUE_SIZE: u16 = 8;

/// Zeroed, page-aligned, distinct frames the caller owns for one queue: the
/// three rings and one buffer. They are safe to reuse only after a probe
/// returns anything but [`ProbeError::FramesPoisoned`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeFrames {
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub buffer: u64,
}

impl ProbeFrames {
    const fn all(self) -> [u64; 4] {
        [self.desc, self.avail, self.used, self.buffer]
    }
}

/// Frames for a block session: a queue's rings and one frame of data, and a
/// frame of its own for a request's header and status byte. So one request can
/// carry a whole page (`fos-i2zcc`). The same rules hold for it as for the
/// others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockFrames {
    pub queue: ProbeFrames,
    pub request: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The function is not the device type the probe drives.
    WrongDevice(VirtioDeviceClass),
    /// The request must be 1 to 4096 bytes.
    Request(usize),
    Unaligned(u64),
    /// The same frame was named twice: the device could write one ring or
    /// buffer over another.
    SharedFrame(u64),
    Transport(PciError),
    Ring(RingIoError),
    Timeout,
    /// The queue's MSI-X entry delivered no new interrupt for a request the
    /// driver waited on.
    NoInterrupt,
    /// The sector lies at or past the disk's capacity.
    Beyond {
        sector: u64,
        capacity: u64,
    },
    /// The block device completed with this status byte instead of OK.
    BlockStatus(u8),
    /// The disk offers `RO`: nothing is written.
    ReadOnly,
    /// A received frame was shorter than an Ethernet header, or its header
    /// claimed an offload or more than one buffer.
    BadFrame,
    /// Reset was not confirmed: the device may still write the frames, so
    /// they must never be reused.
    FramesPoisoned,
}

impl ProbeError {
    /// What `blockd` hears of a request to the disk that ended like this.
    pub const fn status(self) -> BlockStatus {
        match self {
            Self::FramesPoisoned | Self::Timeout => BlockStatus::DeviceGone,
            Self::ReadOnly => BlockStatus::Denied,
            Self::Ring(RingIoError::Guard(GuardError::OutOfMemory)) => BlockStatus::NoMemory,
            _ => BlockStatus::MediaError,
        }
    }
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

/// One queue of a session: its index, notify address and buffer handle.
#[derive(Clone, Copy)]
struct Lane {
    queue: u16,
    notify: u64,
    buffer: u64,
}

/// What a probe drives: the device type, the features it asks for, and its
/// queues, each over its own frames.
struct Plan<'a, const N: usize> {
    class: VirtioDeviceClass,
    requested: u64,
    lanes: [(u16, ProbeFrames); N],
    /// Frames of the session that are no queue's own.
    more: &'a [u64],
    /// The MSI-X entry every queue names, when the driver waits for
    /// interrupts instead of polling.
    vector: Option<u16>,
}

/// How long a request may take where there is a clock (`fos-w6o81`). A host
/// may hold a disk still for seconds; a count of looks at the ring lasts as
/// long as the processor is slow.
pub const WAIT_NS: u64 = 30_000_000_000;
/// Looks at a ring between two readings of the clock.
const LOOKS_PER_READING: u32 = 1 << 16;

/// What is left of one wait: time, or looks while no clock moves.
struct Patience {
    start: Option<u64>,
    last: Option<u64>,
    left: u32,
}

impl Patience {
    fn start(regs: &mut impl Regs, left: u32) -> Self {
        let start = regs.now();
        Self {
            start,
            last: start,
            left,
        }
    }

    /// Whether the wait is over after `looks` more. A clock that is missing,
    /// or that stood still since the last reading, costs the looks instead.
    fn spent(&mut self, regs: &mut impl Regs, looks: u32) -> bool {
        let now = regs.now();
        match (self.start, now) {
            (Some(start), Some(at)) if now > self.last => {
                self.last = now;
                at.saturating_sub(start) >= WAIT_NS
            }
            _ => {
                self.left = self.left.saturating_sub(looks);
                self.left == 0
            }
        }
    }
}

/// One started function with its queues running under the guard.
struct Session<const N: usize> {
    started: Started,
    guard: VirtqueueGuard,
    lanes: [Lane; N],
    budget: AllocBudget,
    /// Waiting for interrupts: the deliveries counted so far.
    interrupts: Option<u64>,
}

impl<const N: usize> Session<N> {
    /// The guard's handle for frame `at` of [`Plan::more`], after the lanes' own.
    const fn more(at: usize) -> u64 {
        4 * N as u64 + 1 + at as u64
    }

    /// Start, take the guard in guarded split mode (no IOMMU on this path,
    /// so descriptors carry physical addresses), register each lane's frames,
    /// set up and enable its queue, then set `DRIVER_OK`. Every other queue
    /// stays disabled.
    fn open(
        layout: &Layout,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        plan: &Plan<'_, N>,
    ) -> Result<Self, ProbeError> {
        let mut started = layout.start(regs, plan.requested)?;
        let mut guard = started.guard(regs, false)?;
        let mut budget = AllocBudget::unlimited();
        let rw = Rights::READ.union(Rights::WRITE);
        for (at, pa) in plan.more.iter().enumerate() {
            let (handle, page) = (Self::more(at), pa / PAGE);
            guard.register_buffer(handle, page, PAGE, rw, false, false, &mut budget)?;
        }
        let unset = Lane {
            queue: 0,
            notify: 0,
            buffer: 0,
        };
        let mut lanes = [unset; N];
        let firsts = (1u64..).step_by(4);
        let page = guard.page_size();
        for ((lane, &(queue, frames)), first) in lanes.iter_mut().zip(&plan.lanes).zip(firsts) {
            let handles = [first, first + 1, first + 2, first + 3];
            for (handle, pa) in handles.into_iter().zip(frames.all()) {
                guard.register_buffer(handle, pa / page, page, rw, false, false, &mut budget)?;
            }
            let [desc, avail, used, buffer] = handles;
            guard.create_guarded_queue(queue, PROBE_QUEUE_SIZE, desc, avail, used, &mut budget)?;
            let flags = match plan.vector {
                Some(_) => 0,
                None => AVAIL_F_NO_INTERRUPT,
            };
            init_rings_with(&guard, mem, queue, flags)?;
            let rings = Rings {
                desc: frames.desc,
                driver: frames.avail,
                device: frames.used,
            };
            let notify =
                started.setup_queue_routed(regs, queue, PROBE_QUEUE_SIZE, rings, plan.vector)?;
            *lane = Lane {
                queue,
                notify,
                buffer,
            };
        }
        started.driver_ok(regs)?;
        Ok(Self {
            started,
            guard,
            lanes,
            budget,
            interrupts: plan.vector.map(|_| 0),
        })
    }

    /// Publish one chain on `lane` and notify its queue.
    fn submit(
        &mut self,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        lane: Lane,
        chain: &[GuardDescRequest],
    ) -> Result<(), ProbeError> {
        publish(&mut self.guard, mem, lane.queue, chain, &mut self.budget)?;
        regs.write(lane.notify, Width::B2, u32::from(lane.queue));
        Ok(())
    }

    /// Poll `lane` for its completion, for [`WAIT_NS`] or, without a clock,
    /// `polls` times; when waiting for interrupts, only after one more has
    /// been delivered.
    fn wait(
        &mut self,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        lane: Lane,
        polls: u32,
    ) -> Result<Reaped, ProbeError> {
        if let Some(seen) = self.interrupts {
            let mut patience = Patience::start(regs, 1);
            self.interrupts = loop {
                match regs.wait_interrupt() {
                    Some(delivered) if delivered > seen => break Some(delivered),
                    _ if patience.spent(regs, 1) => return Err(ProbeError::NoInterrupt),
                    _ => {}
                }
            };
        }
        let mut patience = Patience::start(regs, polls);
        while patience.left > 0 {
            let looks = patience.left.min(LOOKS_PER_READING);
            for _ in 0..looks {
                if let Some(done) = reap(&mut self.guard, mem, lane.queue, &mut self.budget)? {
                    return Ok(done);
                }
            }
            if patience.spent(regs, looks) {
                break;
            }
        }
        Err(ProbeError::Timeout)
    }

    fn exchange(
        &mut self,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        lane: Lane,
        chain: &[GuardDescRequest],
        polls: u32,
    ) -> Result<Reaped, ProbeError> {
        self.submit(regs, mem, lane, chain)?;
        self.wait(regs, mem, lane, polls)
    }
}

/// Check the device type and frames, and open a session. One that does not
/// open is reset.
fn start_session<const N: usize>(
    layout: &Layout,
    plan: &Plan<'_, N>,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
) -> Result<Session<N>, ProbeError> {
    if layout.class != plan.class {
        return Err(ProbeError::WrongDevice(layout.class));
    }
    let lanes = || plan.lanes.iter().flat_map(|(_, f)| f.all());
    let frames = || lanes().chain(plan.more.iter().copied());
    for (seen, pa) in frames().enumerate() {
        if !pa.is_multiple_of(PAGE) {
            return Err(ProbeError::Unaligned(pa));
        }
        if frames().take(seen).any(|earlier| earlier == pa) {
            return Err(ProbeError::SharedFrame(pa));
        }
    }
    match Session::open(layout, regs, mem, plan) {
        Ok(session) => Ok(session),
        Err(error) => {
            end_session(layout, regs)?;
            Err(error)
        }
    }
}

/// Reset the device: it must stop touching the frames.
fn end_session(layout: &Layout, regs: &mut impl Regs) -> Result<(), ProbeError> {
    layout.reset(regs).map_err(|_| ProbeError::FramesPoisoned)
}

/// Run `body` on an open session, and always reset before returning.
fn with_session<const N: usize, T, R: Regs, M: RingMemory>(
    layout: &Layout,
    plan: Plan<'_, N>,
    regs: &mut R,
    mem: &mut M,
    body: impl FnOnce(&mut Session<N>, &mut R, &mut M) -> Result<T, ProbeError>,
) -> Result<T, ProbeError> {
    let mut session = start_session(layout, &plan, regs, mem)?;
    let outcome = body(&mut session, regs, mem);
    end_session(layout, regs)?;
    outcome
}

fn device_write(buffer: u64, offset: u64, len: u64) -> GuardDescRequest {
    GuardDescRequest {
        buf_handle: buffer,
        offset,
        len,
        direction: DmaDirection::DeviceWrite,
    }
}

fn device_read(buffer: u64, offset: u64, len: u64) -> GuardDescRequest {
    GuardDescRequest {
        buf_handle: buffer,
        offset,
        len,
        direction: DmaDirection::DeviceRead,
    }
}

/// A plan with one queue.
const fn single(class: VirtioDeviceClass, queue: u16, frames: ProbeFrames) -> Plan<'static, 1> {
    Plan {
        class,
        requested: u64::MAX,
        lanes: [(queue, frames)],
        more: &[],
        vector: None,
    }
}

/// Harvest up to `out.len()` bytes from a virtio entropy device through the
/// guard: one device-writable request, a bounded number of polls, and always
/// a reset before returning. Returns the bytes written. They are uncredited:
/// a caller may mix them into a pool but never count them as entropy (plan
/// §11.4).
pub fn harvest_entropy(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: ProbeFrames,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, ProbeError> {
    if out.is_empty() || out.len() as u64 > PAGE {
        return Err(ProbeError::Request(out.len()));
    }
    let plan = single(VirtioDeviceClass::Entropy, 0, frames);
    with_session(layout, plan, regs, mem, |s, regs, mem| {
        let [lane] = s.lanes;
        let request = device_write(lane.buffer, 0, out.len() as u64);
        let done = s.exchange(regs, mem, lane, &[request], polls)?;
        let n = done.written as usize;
        let filled = out.get_mut(..n).ok_or(ProbeError::Request(n))?;
        mem.read(frames.buffer, filled);
        Ok(n)
    })
}

/// Bytes in a virtio-blk sector, the unit of `sector` and `capacity`.
pub const SECTOR: usize = 512;
/// Fixed single-request virtio-blk bounce-buffer byte cap (fits within every supported page granule).
const BLK_TRANSFER_CAP_BYTES: usize = 4096;
/// The most sectors one request carries: the data frame up to that cap.
const SECTORS_PER_REQUEST: usize = BLK_TRANSFER_CAP_BYTES / SECTOR;
/// Within the request frame: the header, then the status byte the device
/// writes.
const HEADER_AT: u64 = 0;
const STATUS_AT: u64 = 16;
const BLK_T_IN: u32 = 0;
const BLK_T_OUT: u32 = 1;
const BLK_T_FLUSH: u32 = 4;
const BLK_S_OK: u8 = 0;
const BLK_F_RO: u64 = 1 << 5;
const BLK_F_FLUSH: u64 = 1 << 9;
const BLK_F_CONFIG_WCE: u64 = 1 << 11;
/// Never `CONFIG_WCE`: without it the cache is write-back exactly when
/// `FLUSH` is negotiated (virtio 1.2 §5.2.5), so durability follows from the
/// negotiated bits alone.
const BLOCK_WRITE_REQUESTED: u64 = !BLK_F_CONFIG_WCE;
/// Written before submission, so a device that skips the status write is
/// never read as success.
const STATUS_UNSET: u8 = 0xFF;

/// The disk's capacity in sectors, as one configuration snapshot; the
/// range `first..first + count` must fit strictly within it without overflow.
fn block_capacity<const N: usize>(
    s: &Session<N>,
    regs: &mut impl Regs,
    first: u64,
    count: u64,
) -> Result<u64, ProbeError> {
    let mut halves = [0u32; 2];
    s.started
        .read_config(regs, &[(0, Width::B4), (4, Width::B4)], &mut halves)?;
    let [low, high] = halves;
    let capacity = u64::from(low) | (u64::from(high) << 32);
    if first.checked_add(count).is_none_or(|end| end > capacity) {
        return Err(ProbeError::Beyond {
            sector: first.saturating_add(count.saturating_sub(1)),
            capacity,
        });
    }
    Ok(capacity)
}

/// One virtio-blk request on a lane of a session whose request frame is at
/// `pa`: the header for `kind` and `sector`, the request's `data` if it has
/// any, and the status, preset to `0xFF` and required to be OK.
fn block_request<const N: usize>(
    s: &mut Session<N>,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    (lane, pa): (Lane, u64),
    (kind, sector): (u32, u64),
    data: Option<GuardDescRequest>,
    polls: u32,
) -> Result<(), ProbeError> {
    let mut header = [0u8; 16];
    for (dst, src) in header.iter_mut().zip(
        kind.to_le_bytes()
            .into_iter()
            .chain([0; 4])
            .chain(sector.to_le_bytes()),
    ) {
        *dst = src;
    }
    mem.write(pa + HEADER_AT, &header);
    mem.write(pa + STATUS_AT, &[STATUS_UNSET]);
    let request = Session::<N>::more(0);
    let head = device_read(request, HEADER_AT, 16);
    let tail = device_write(request, STATUS_AT, 1);
    let expected_written: u64 = match data {
        Some(d) if d.direction == DmaDirection::DeviceWrite => d.len.saturating_add(1),
        _ => 1,
    };
    let done = match data {
        Some(data) => s.exchange(regs, mem, lane, &[head, data, tail], polls)?,
        None => s.exchange(regs, mem, lane, &[head, tail], polls)?,
    };
    if done.written < 1 {
        return Err(ProbeError::BlockStatus(STATUS_UNSET));
    }
    let mut status = [STATUS_UNSET];
    mem.read(pa + STATUS_AT, &mut status);
    match status {
        [BLK_S_OK] => {
            if u64::from(done.written) != expected_written {
                return Err(ProbeError::BlockStatus(STATUS_UNSET));
            }
            Ok(())
        }
        [other] => Err(ProbeError::BlockStatus(other)),
    }
}

/// Write `data`, a whole number of sectors and at most one page, to a
/// virtio-blk disk from `first`, in one session through the guard, and make
/// it durable before returning `Ok`. `CONFIG_WCE` is never negotiated, so the
/// cache is write-back exactly when `FLUSH` is: then a flush follows the
/// write, otherwise a completed write is already durable (virtio 1.2
/// §5.2.5). A disk offering `RO`, or a range reaching past the capacity, is
/// refused before anything is published. All of it is one request: header and
/// data readable, status writable and preset to `0xFF`. The device may store
/// its sectors in any order. After a refusal, or a power cut before `Ok`, each
/// of them can be the old one or the new one. The device is always reset before
/// returning. Returns the capacity in sectors.
pub fn write_sectors(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: BlockFrames,
    first: u64,
    data: &[u8],
    polls: u32,
) -> Result<u64, ProbeError> {
    let bytes = data.len();
    let count = bytes / SECTOR;
    if count == 0 || !bytes.is_multiple_of(SECTOR) || count > SECTORS_PER_REQUEST {
        return Err(ProbeError::Request(bytes));
    }
    let plan = Plan {
        class: VirtioDeviceClass::Block,
        requested: BLOCK_WRITE_REQUESTED,
        lanes: [(0, frames.queue)],
        more: &[frames.request],
        vector: None,
    };
    with_session(layout, plan, regs, mem, |s, regs, mem| {
        let [lane] = s.lanes;
        let capacity = block_capacity(s, regs, first, count as u64)?;
        if s.started.features & BLK_F_RO != 0 {
            return Err(ProbeError::ReadOnly);
        }
        mem.write(frames.queue.buffer, data);
        let sent = Some(device_read(lane.buffer, 0, bytes as u64));
        let at = (lane, frames.request);
        block_request(s, regs, mem, at, (BLK_T_OUT, first), sent, polls)?;
        if s.started.features & BLK_F_FLUSH != 0 {
            block_request(s, regs, mem, at, (BLK_T_FLUSH, 0), None, polls)?;
        }
        Ok(capacity)
    })
}

/// Read one sector of a virtio-blk disk: [`read_sectors`] for one sector.
pub fn read_sector(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: BlockFrames,
    sector: u64,
    out: &mut [u8; SECTOR],
    polls: u32,
) -> Result<u64, ProbeError> {
    read_sectors(layout, regs, mem, frames, sector, out, polls)
}

/// Read consecutive sectors of a virtio-blk disk from `first` into `out`, a
/// whole number of sectors and at most [`SECTORS_PER_READ_SESSION`], in one
/// session through the guard. Each request carries up to
/// [`SECTORS_PER_REQUEST`]: header readable, data and status writable, the status
/// preset to `0xFF`, a bounded number of polls. A range reaching past the
/// capacity is refused before anything is published. A request's sectors are
/// copied only after its OK status; on any refusal no device byte remains in
/// `out`, because sectors already copied are zeroed. The device is always
/// reset before returning. Returns the capacity in sectors.
pub fn read_sectors(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: BlockFrames,
    first: u64,
    out: &mut [u8],
    polls: u32,
) -> Result<u64, ProbeError> {
    read_sectors_routed(layout, regs, mem, frames, first, out, (polls, None))
}

/// [`read_sectors`], with each completion signalled by MSI-X entry `vector`
/// instead of found by polling: the queue names the entry, read back, and the
/// driver asks for interrupts. Each request is reaped only after
/// [`Regs::wait_interrupt`] reports one more delivery, and is refused with
/// [`ProbeError::NoInterrupt`] otherwise. The entry must be routed to a CPU
/// interrupt before the call; the device reset at the end leaves the queue
/// without a vector again.
pub fn read_sectors_by_interrupt(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: BlockFrames,
    first: u64,
    out: &mut [u8],
    (polls, vector): (u32, u16),
) -> Result<u64, ProbeError> {
    read_sectors_routed(layout, regs, mem, frames, first, out, (polls, Some(vector)))
}

fn read_sectors_routed(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: BlockFrames,
    first: u64,
    out: &mut [u8],
    (polls, vector): (u32, Option<u16>),
) -> Result<u64, ProbeError> {
    let len = out.len();
    let (sectors, rest) = out.as_chunks_mut::<SECTOR>();
    if sectors.is_empty() || !rest.is_empty() || sectors.len() > SECTORS_PER_READ_SESSION {
        return Err(ProbeError::Request(len));
    }
    let count = sectors.len() as u64;
    let mut copied = 0;
    let plan = Plan {
        more: &[frames.request],
        vector,
        ..single(VirtioDeviceClass::Block, 0, frames.queue)
    };
    let outcome = with_session(layout, plan, regs, mem, |s, regs, mem| {
        let [lane] = s.lanes;
        let capacity = block_capacity(s, regs, first, count)?;
        let starts = (first..).step_by(SECTORS_PER_REQUEST);
        for (part, sector) in sectors.chunks_mut(SECTORS_PER_REQUEST).zip(starts) {
            let data = part.as_flattened_mut();
            let filled = Some(device_write(lane.buffer, 0, data.len() as u64));
            let at = (lane, frames.request);
            block_request(s, regs, mem, at, (BLK_T_IN, sector), filled, polls)?;
            mem.read(frames.queue.buffer, data);
            copied += data.len();
        }
        Ok(capacity)
    });
    if outcome.is_err()
        && let Some(stale) = out.get_mut(..copied)
    {
        stale.fill(0);
    }
    outcome
}

/// Sectors in one guarded read session: eight 4 KiB transfer windows (64 sectors / 32 KiB).
/// Starting a session costs more than several requests, so a long read shares one (`fos-zmr0x`).
pub const SECTORS_PER_READ_SESSION: usize = 8 * BLK_TRANSFER_CAP_BYTES / SECTOR;

/// A virtio-blk disk as a `blockd` backend (`fos-g5l9f`: DRV.03 hosted in
/// STO.01). Each call runs guarded sessions of [`read_sectors`], up to eight
/// pages each, or of [`write_sectors`], a page each, so a write is durable
/// when it returns. A device that never answers is gone. A device whose reset was not
/// confirmed has poisoned the frames: it is gone for good, and the backend
/// never touches its registers or frames again. A device that offers only
/// reading denies every write before a request is queued. Any other refusal
/// is a media error.
pub struct VirtioBlkBackend<R, M> {
    layout: Layout,
    regs: R,
    mem: M,
    frames: BlockFrames,
    polls: u32,
    capacity: u64,
    poisoned: bool,
}

impl<R: Regs, M: RingMemory> VirtioBlkBackend<R, M> {
    /// Open the disk: one read of sector 0 learns its capacity.
    pub fn open(
        layout: Layout,
        mut regs: R,
        mut mem: M,
        frames: BlockFrames,
        polls: u32,
    ) -> Result<Self, ProbeError> {
        let mut first = [0u8; SECTOR];
        let capacity = read_sectors(&layout, &mut regs, &mut mem, frames, 0, &mut first, polls)?;
        Ok(Self::with_capacity(
            layout, regs, mem, frames, polls, capacity,
        ))
    }

    /// The disk again, whose capacity an earlier [`Self::open`] has learnt.
    /// Nothing is sent. Each session still checks its sectors against the
    /// capacity that the device then reports.
    pub const fn with_capacity(
        layout: Layout,
        regs: R,
        mem: M,
        frames: BlockFrames,
        polls: u32,
        capacity: u64,
    ) -> Self {
        Self {
            layout,
            regs,
            mem,
            frames,
            polls,
            capacity,
            poisoned: false,
        }
    }

    /// Whether a reset went unconfirmed: the device may still write the
    /// frames, so their owner must never reuse them.
    pub const fn poisoned(&self) -> bool {
        self.poisoned
    }

    fn refused(&mut self, e: ProbeError) -> BlockStatus {
        self.poisoned |= e == ProbeError::FramesPoisoned;
        e.status()
    }

    /// The first sector of each session for `blocks` blocks from `abs_lba`.
    /// Validates the full span against `capacity` BEFORE running any session so
    /// multi-page out-of-range writes never mutate earlier sectors on disk.
    fn sessions(
        capacity: u64,
        abs_lba: u64,
        blocks: usize,
        per_session: usize,
    ) -> Result<impl Iterator<Item = u64>, BlockStatus> {
        let end = abs_lba
            .checked_add(blocks as u64)
            .ok_or(BlockStatus::OutOfRange)?;
        if end > capacity {
            return Err(BlockStatus::OutOfRange);
        }
        Ok((abs_lba..end).step_by(per_session))
    }
}

impl<R: Regs, M: RingMemory> BlockBackend<SECTOR> for VirtioBlkBackend<R, M> {
    fn blocks(&self) -> u64 {
        self.capacity
    }

    fn read_blocks(&mut self, abs_lba: u64, dst: &mut [[u8; SECTOR]]) -> Result<(), BlockStatus> {
        if self.poisoned {
            return Err(BlockStatus::DeviceGone);
        }
        let per = SECTORS_PER_READ_SESSION;
        let sessions = Self::sessions(self.capacity, abs_lba, dst.len(), per)?;
        for (first, part) in sessions.zip(dst.chunks_mut(per)) {
            let (regs, mem) = (&mut self.regs, &mut self.mem);
            let got = read_sectors(
                &self.layout,
                regs,
                mem,
                self.frames,
                first,
                part.as_flattened_mut(),
                self.polls,
            );
            if let Err(e) = got {
                // Wipe any earlier pages already copied so zero device bytes leak on refusal.
                dst.fill([0u8; SECTOR]);
                return Err(self.refused(e));
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, abs_lba: u64, src: &[[u8; SECTOR]]) -> Result<(), BlockStatus> {
        if self.poisoned {
            return Err(BlockStatus::DeviceGone);
        }
        let per = SECTORS_PER_REQUEST;
        let sessions = Self::sessions(self.capacity, abs_lba, src.len(), per)?;
        for (first, part) in sessions.zip(src.chunks(per)) {
            let (regs, mem) = (&mut self.regs, &mut self.mem);
            let got = write_sectors(
                &self.layout,
                regs,
                mem,
                self.frames,
                first,
                part.as_flattened(),
                self.polls,
            );
            if let Err(e) = got {
                return Err(self.refused(e));
            }
        }
        Ok(())
    }
}

/// Port 0's receive and transmit queues on a virtio console (virtio 1.2 §5.3.2).
const CONSOLE_RECEIVE: u16 = 0;
const CONSOLE_TRANSMIT: u16 = 1;
/// Never negotiate multiport (control queues 2/3) or emergency write: Nucleus
/// drives single-port port 0 directly on queues 0 and 1, so the host marks
/// port 0 open as soon as `DRIVER_OK` is set (virtio 1.2 §5.3.6).
const CONSOLE_F_MULTIPORT: u64 = 1 << 1;
const CONSOLE_F_EMERG_WRITE: u64 = 1 << 2;
const CONSOLE_REQUESTED: u64 = !(CONSOLE_F_MULTIPORT | CONSOLE_F_EMERG_WRITE);

/// Write `bytes` (1 to 4096) to port 0 of a virtio console through the guard:
/// one device-readable buffer on the transmit queue, a bounded number of
/// polls, and always a reset before returning. The device must write nothing
/// back; the guard refuses any claimed length as overlong.
pub fn write_console(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: ProbeFrames,
    bytes: &[u8],
    polls: u32,
) -> Result<(), ProbeError> {
    if bytes.is_empty() || bytes.len() as u64 > PAGE {
        return Err(ProbeError::Request(bytes.len()));
    }
    let plan = Plan {
        class: VirtioDeviceClass::Console,
        requested: CONSOLE_REQUESTED,
        lanes: [(CONSOLE_TRANSMIT, frames)],
        more: &[],
        vector: None,
    };
    with_session(layout, plan, regs, mem, |s, regs, mem| {
        let [lane] = s.lanes;
        mem.write(frames.buffer, bytes);
        let request = device_read(lane.buffer, 0, bytes.len() as u64);
        s.exchange(regs, mem, lane, &[request], polls)?;
        Ok(())
    })
}

/// Read up to `out.len()` bytes (1 to 4096) from port 0 of a virtio console
/// through the guard: one device-writable buffer on the receive queue, a
/// bounded number of polls, and always a reset before returning. Negotiates
/// single-port mode (masking `F_MULTIPORT` and `F_EMERG_WRITE`) so port 0 is
/// open on `DRIVER_OK`. Returns the byte count the device wrote, or
/// [`ProbeError::Timeout`] if no input arrived within `polls` (after a clean
/// device reset). Any claimed length beyond `out.len()` is refused as overlong.
pub fn read_console(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: ProbeFrames,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, ProbeError> {
    if out.is_empty() || out.len() as u64 > PAGE {
        return Err(ProbeError::Request(out.len()));
    }
    let plan = Plan {
        class: VirtioDeviceClass::Console,
        requested: CONSOLE_REQUESTED,
        lanes: [(CONSOLE_RECEIVE, frames)],
        more: &[],
        vector: None,
    };
    with_session(layout, plan, regs, mem, |s, regs, mem| {
        let [lane] = s.lanes;
        let request = device_write(lane.buffer, 0, out.len() as u64);
        let done = s.exchange(regs, mem, lane, &[request], polls)?;
        let written = usize::try_from(done.written)
            .map_err(|_| ProbeError::Ring(RingIoError::Guard(GuardError::UsedOverlong)))?;
        if written > out.len() {
            return Err(ProbeError::Ring(RingIoError::Guard(
                GuardError::UsedOverlong,
            )));
        }
        if written > 0 {
            mem.read(frames.buffer, &mut out[..written]);
        }
        Ok(written)
    })
}

/// virtio-net's first receive and transmit queues (virtio 1.2 §5.1.2).
const NET_RECEIVE: u16 = 0;
const NET_TRANSMIT: u16 = 1;
/// The header every frame carries once `VERSION_1` is negotiated.
const NET_HEADER: usize = 12;
/// An Ethernet header, the shortest frame either way.
const MIN_FRAME: usize = 14;
/// The longest frame without the MTU feature or offloads: a 14-byte header
/// and a 1500-byte payload, no FCS.
pub const MAX_FRAME: usize = 1514;
const NET_F_MTU: u64 = 1 << 3;
const NET_F_MAC: u64 = 1 << 5;
/// Never the MTU: it would let the device send frames past [`MAX_FRAME`].
/// Never the control queue or multiple pairs: the probe runs one pair.
const NET_REQUESTED: u64 = !(NET_F_MTU | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ);

/// Pages for received frames besides the receive queue's own buffer.
pub const NET_MORE_PAGES: usize = 3;

/// Frames for a network function: each queue's rings and buffer, and more
/// pages for what it receives, all distinct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFrames {
    pub receive: ProbeFrames,
    pub transmit: ProbeFrames,
    pub more: [u64; NET_MORE_PAGES],
}

/// Read a virtio-net function's MAC address, or `None` when it offers none:
/// start, one configuration snapshot, and always a reset. No queue runs and
/// no frame is touched, so a reset that is not confirmed returns the
/// transport's refusal.
pub fn net_mac(layout: &Layout, regs: &mut impl Regs) -> Result<Option<[u8; 6]>, ProbeError> {
    if layout.class != VirtioDeviceClass::Net {
        return Err(ProbeError::WrongDevice(layout.class));
    }
    let outcome = layout
        .start(regs, NET_REQUESTED)
        .map_err(ProbeError::from)
        .and_then(|started| {
            if started.features & NET_F_MAC == 0 {
                return Ok(None);
            }
            let fields = [0, 1, 2, 3, 4, 5].map(|offset| (offset, Width::B1));
            let mut mac = [0u32; 6];
            started.read_config(regs, &fields, &mut mac)?;
            Ok(Some(mac.map(|byte| byte as u8)))
        });
    // No frame was exposed, so a failed reset is the transport's to report.
    layout.reset(regs)?;
    outcome
}

/// Send one Ethernet frame (14 to 1514 bytes, no FCS) on a virtio-net
/// function and receive the first frame that arrives, through the guard: a
/// receive buffer posted before the transmit, each completion within a
/// bounded number of polls, and always a reset before returning. Returns the
/// received frame's length. No offload is negotiated, so a received header
/// must carry no flags and no segmentation. Merged buffers are never
/// negotiated either, so its buffer count is 1, or 0 where the device left
/// the count alone: QEMU then writes only the first ten header bytes, and the
/// header is cleared before the buffer is posted so a stale count cannot
/// pass.
pub fn exchange_frame(
    layout: &Layout,
    regs: &mut impl Regs,
    mem: &mut impl RingMemory,
    frames: NetFrames,
    frame: &[u8],
    out: &mut [u8; MAX_FRAME],
    polls: u32,
) -> Result<usize, ProbeError> {
    if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
        return Err(ProbeError::Request(frame.len()));
    }
    with_session(layout, net_plan(&frames), regs, mem, |s, regs, mem| {
        let [rx, tx] = s.lanes;
        mem.write(frames.receive.buffer, &[0; NET_HEADER]);
        let posted = device_write(rx.buffer, 0, (NET_HEADER + MAX_FRAME) as u64);
        s.submit(regs, mem, rx, &[posted])?;
        mem.write(frames.transmit.buffer, &[0; NET_HEADER]);
        mem.write(frames.transmit.buffer + NET_HEADER as u64, frame);
        let sent = device_read(tx.buffer, 0, (NET_HEADER + frame.len()) as u64);
        s.exchange(regs, mem, tx, &[sent], polls)?;
        let got = s.wait(regs, mem, rx, polls)?;
        let len = (got.written as usize)
            .checked_sub(NET_HEADER)
            .filter(|len| *len >= MIN_FRAME)
            .ok_or(ProbeError::BadFrame)?;
        let mut header = [0u8; NET_HEADER];
        mem.read(frames.receive.buffer, &mut header);
        let [flags, gso, _, _, _, _, _, _, _, _, lo, hi] = header;
        if flags != 0 || gso != 0 || u16::from_le_bytes([lo, hi]) > 1 {
            return Err(ProbeError::BadFrame);
        }
        let received = out.get_mut(..len).ok_or(ProbeError::BadFrame)?;
        mem.read(frames.receive.buffer + NET_HEADER as u64, received);
        Ok(len)
    })
}

/// The receive buffers of a [`NetLink`]: two in each of its receive pages, as
/// many as the queue has entries.
const NET_RX_SLOTS: usize = PROBE_QUEUE_SIZE as usize;
const NET_RX_SLOT_BYTES: u64 = PAGE / 2;
const _: () = assert!(NET_RX_SLOTS == 2 * (1 + NET_MORE_PAGES));

fn net_plan(frames: &NetFrames) -> Plan<'_, 2> {
    Plan {
        class: VirtioDeviceClass::Net,
        requested: NET_REQUESTED,
        lanes: [
            (NET_RECEIVE, frames.receive),
            (NET_TRANSMIT, frames.transmit),
        ],
        more: &frames.more,
        vector: None,
    }
}

/// A started network function that receives until [`Self::close`]
/// (`fos-no9pa`). It borrows nothing, so its owner can keep it from one call
/// to the next. Whoever loses it without closing it must treat its frames as
/// poisoned: the function still writes into them.
#[must_use = "the function writes into the frames until the link is closed"]
pub struct NetLink {
    session: Session<2>,
    frames: NetFrames,
    /// The chain that is posted over each receive buffer.
    posted: [Option<u16>; NET_RX_SLOTS],
    /// Why a step failed. The function may still have the frame of that step.
    failed: Option<ProbeError>,
}

impl NetLink {
    /// Start the function and post every receive buffer.
    pub fn open(
        layout: &Layout,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        frames: NetFrames,
    ) -> Result<Self, ProbeError> {
        let session = start_session(layout, &net_plan(&frames), regs, mem)?;
        let mut link = Self {
            session,
            frames,
            posted: [None; NET_RX_SLOTS],
            failed: None,
        };
        match link.post(regs, mem) {
            Ok(()) => Ok(link),
            Err(error) => {
                link.close(layout, regs)?;
                Err(error)
            }
        }
    }

    /// Reset the function. Without a confirmed reset the frames are poisoned.
    pub fn close(self, layout: &Layout, regs: &mut impl Regs) -> Result<(), ProbeError> {
        end_session(layout, regs)
    }

    /// Whether a step failed, so that every later one does too.
    #[must_use]
    pub const fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    /// Receive buffer `slot`: the guard's handle and the address of its page,
    /// and where in the page it starts.
    fn buffer(&self, slot: usize) -> (u64, u64, u64) {
        let [rx, _] = self.session.lanes;
        let offset = (slot % 2) as u64 * NET_RX_SLOT_BYTES;
        match (slot / 2).checked_sub(1) {
            None => (rx.buffer, self.frames.receive.buffer, offset),
            Some(at) => (Session::<2>::more(at), self.frames.more[at], offset),
        }
    }

    /// Post each receive buffer that the function does not have.
    fn post(&mut self, regs: &mut impl Regs, mem: &mut impl RingMemory) -> Result<(), ProbeError> {
        let [rx, _] = self.session.lanes;
        let mut any = false;
        for slot in 0..NET_RX_SLOTS {
            if self.posted[slot].is_some() {
                continue;
            }
            let (handle, page, offset) = self.buffer(slot);
            mem.write(page + offset, &[0; NET_HEADER]);
            let room = device_write(handle, offset, (NET_HEADER + MAX_FRAME) as u64);
            let Session { guard, budget, .. } = &mut self.session;
            let (head, _) = publish(guard, mem, rx.queue, &[room], budget)?;
            self.posted[slot] = Some(head);
            any = true;
        }
        if any {
            regs.write(rx.notify, Width::B2, u32::from(rx.queue));
        }
        Ok(())
    }

    /// Send `tx`, if there is one: a raw Ethernet II frame of 14 to 1514
    /// bytes without FCS. Then look for a received frame up to `rx_polls`
    /// times. Returns the length of what is in `rx_out` now, or `None`. After
    /// any other refusal than that of `tx`'s length, each later step returns
    /// the same refusal and touches nothing.
    pub fn step(
        &mut self,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        tx: Option<&[u8]>,
        rx_out: &mut [u8],
        tx_polls: u32,
        rx_polls: u32,
    ) -> Result<Option<usize>, ProbeError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if let Some(frame) = tx.filter(|frame| !(MIN_FRAME..=MAX_FRAME).contains(&frame.len())) {
            return Err(ProbeError::Request(frame.len()));
        }
        let done = self.run_step(regs, mem, tx, rx_out, tx_polls, rx_polls);
        self.failed = done.err();
        done
    }

    fn run_step(
        &mut self,
        regs: &mut impl Regs,
        mem: &mut impl RingMemory,
        tx: Option<&[u8]>,
        rx_out: &mut [u8],
        tx_polls: u32,
        rx_polls: u32,
    ) -> Result<Option<usize>, ProbeError> {
        self.post(regs, mem)?;
        let [rx, tx_lane] = self.session.lanes;
        if let Some(frame) = tx {
            let to = self.frames.transmit.buffer;
            mem.write(to, &[0; NET_HEADER]);
            mem.write(to + NET_HEADER as u64, frame);
            let sent = device_read(tx_lane.buffer, 0, (NET_HEADER + frame.len()) as u64);
            self.session
                .exchange(regs, mem, tx_lane, &[sent], tx_polls)?;
        }
        let mut got = None;
        for _ in 0..rx_polls {
            let Session { guard, budget, .. } = &mut self.session;
            got = reap(guard, mem, rx.queue, budget)?;
            if got.is_some() {
                break;
            }
        }
        let Some(reaped) = got else {
            return Ok(None);
        };
        let slot = self
            .posted
            .iter()
            .position(|head| *head == Some(reaped.head))
            .ok_or(ProbeError::BadFrame)?;
        self.posted[slot] = None;
        let len = (reaped.written as usize)
            .checked_sub(NET_HEADER)
            .filter(|len| *len >= MIN_FRAME)
            .ok_or(ProbeError::BadFrame)?;
        let (_, page, offset) = self.buffer(slot);
        let mut header = [0u8; NET_HEADER];
        mem.read(page + offset, &mut header);
        let [flags, gso, _, _, _, _, _, _, _, _, lo, hi] = header;
        if flags != 0 || gso != 0 || u16::from_le_bytes([lo, hi]) > 1 {
            return Err(ProbeError::BadFrame);
        }
        let received = rx_out.get_mut(..len).ok_or(ProbeError::BadFrame)?;
        mem.read(page + offset + NET_HEADER as u64, received);
        Ok(Some(len))
    }
}
