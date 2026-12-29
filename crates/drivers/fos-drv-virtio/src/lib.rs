//! Virtio block driver core (`DRV.02`/`DRV.03` first lab increment,
//! `docs/spec/virtio.md`). Feature selection, configuration parsing, truthful
//! durability reporting, request framing and completion validation.
//!
//! The core never touches a ring. It submits segment chains and receives
//! completions through [`Queue`], which in guarded mode is the Nucleus
//! virtqueue guard and in translated mode a driver-owned split ring. Request
//! headers and status bytes live in one driver buffer reached through
//! [`Memory`]. Every value the device wrote is checked before it is used.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod console;
pub mod net;
pub mod ring;

/// Transport feature bits (virtio 1.2 §6).
pub const F_INDIRECT_DESC: u64 = 1 << 28;
pub const F_EVENT_IDX: u64 = 1 << 29;
pub const F_VERSION_1: u64 = 1 << 32;
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;
pub const F_RING_PACKED: u64 = 1 << 34;

/// Block feature bits (virtio 1.2 §5.2.3).
pub const BLK_F_SIZE_MAX: u64 = 1 << 1;
pub const BLK_F_SEG_MAX: u64 = 1 << 2;
pub const BLK_F_GEOMETRY: u64 = 1 << 4;
pub const BLK_F_RO: u64 = 1 << 5;
pub const BLK_F_BLK_SIZE: u64 = 1 << 6;
pub const BLK_F_FLUSH: u64 = 1 << 9;
pub const BLK_F_TOPOLOGY: u64 = 1 << 10;
pub const BLK_F_CONFIG_WCE: u64 = 1 << 11;
pub const BLK_F_MQ: u64 = 1 << 12;
pub const BLK_F_DISCARD: u64 = 1 << 13;
pub const BLK_F_WRITE_ZEROES: u64 = 1 << 14;

/// Every bit this increment accepts when offered.
pub const ACCEPTED: u64 = F_VERSION_1
    | F_ACCESS_PLATFORM
    | BLK_F_SIZE_MAX
    | BLK_F_SEG_MAX
    | BLK_F_RO
    | BLK_F_BLK_SIZE
    | BLK_F_FLUSH
    | BLK_F_CONFIG_WCE;

/// Request types and status values (virtio 1.2 §5.2.6).
pub const T_IN: u32 = 0;
pub const T_OUT: u32 = 1;
pub const T_FLUSH: u32 = 4;
pub const T_GET_ID: u32 = 8;
pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;
/// Written before submission; a device that never writes status leaves it.
pub const STATUS_SENTINEL: u8 = 0xFF;

pub const SECTOR: u64 = 512;
pub const HEADER_LEN: u32 = 16;
pub const ID_LEN: u32 = 20;
/// Bytes per request slot in the header buffer: header, then status.
pub const SLOT_BYTES: u64 = 32;
pub const STATUS_OFFSET: u64 = 16;
pub const MAX_SLOTS: usize = 64;
/// Header and status plus data segments; matches the guard's chain bound.
pub const MAX_CHAIN: usize = 32;
const CONFIG_LEN_BASE: usize = 8;

/// A driver DMA buffer, named by the grant that admitted it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Buffer(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    DeviceRead,
    DeviceWrite,
}

/// One element of a chain, as the guard's `(handle, offset, length,
/// direction)` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub buffer: Buffer,
    pub offset: u64,
    pub len: u32,
    pub direction: Direction,
}

/// A caller data range for a read or write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data {
    pub buffer: Buffer,
    pub offset: u64,
    pub len: u32,
}

/// The queue's name for an accepted chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(pub u64);

/// A used element: the chain and the bytes the device says it wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub token: Token,
    pub written: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueError {
    Full,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemError;

/// Where a driver submits chains. A token names one submitted chain, and the
/// queue never hands it out again, across device resets included: a
/// completion delivered late, after a reset, then names no current chain and
/// is refused instead of freeing one.
pub trait Queue {
    fn submit(&mut self, chain: &[Segment]) -> Result<Token, QueueError>;
}

pub trait Memory {
    fn write(&mut self, buffer: Buffer, offset: u64, bytes: &[u8]) -> Result<(), MemError>;
    fn read(&self, buffer: Buffer, offset: u64, out: &mut [u8]) -> Result<(), MemError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMode {
    WriteThrough,
    WriteBack,
}

/// What the device is, from negotiated bits and configuration only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskInfo {
    /// In 512-byte sectors.
    pub capacity: u64,
    pub block: u32,
    pub read_only: bool,
    pub cache: CacheMode,
    pub flush: bool,
    /// Virtio-blk has no force-unit-access.
    pub fua: bool,
    /// None declared: the storage stack assumes any sector can tear.
    pub atomic_unit: Option<u32>,
    pub size_max: Option<u32>,
    pub seg_max: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anomaly {
    UnknownToken(Token),
    ShortLength { written: u32 },
    Overlong { written: u32, capacity: u32 },
    ShortRead { written: u32, expected: u32 },
    Unwritten,
    BadStatus(u8),
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskError {
    Unsupported,
    Config,
    Range,
    ReadOnly,
    Busy,
    Memory,
    Queue(QueueError),
    Stopped(Anomaly),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReqId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
    Flush,
    Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    IoError,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub req: ReqId,
    pub kind: Kind,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Free,
    Busy {
        req: ReqId,
        token: Token,
        kind: Kind,
        /// Bytes the device may write: data for reads and identity, plus status.
        writable: u32,
        /// Number of caller DMA ranges stored in `Disk::slot_data[slot]`.
        data_len: u8,
    },
}

const EMPTY_DATA: Data = Data {
    buffer: Buffer(0),
    offset: 0,
    len: 0,
};

/// Requests in flight on one queue: each slot is free or holds the token the
/// queue gave and the caller's value for it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Slots<T: Copy> {
    slots: [Option<(Token, T)>; MAX_SLOTS],
    count: usize,
}

impl<T: Copy> Slots<T> {
    pub(crate) fn new(count: usize) -> Option<Self> {
        (1..=MAX_SLOTS).contains(&count).then_some(Self {
            slots: [None; MAX_SLOTS],
            count,
        })
    }

    /// The first free slot.
    pub(crate) fn free(&self) -> Option<usize> {
        self.slots[..self.count].iter().position(Option::is_none)
    }

    pub(crate) fn fill(&mut self, slot: usize, token: Token, value: T) {
        self.slots[slot] = Some((token, value));
    }

    pub(crate) fn find(&self, token: Token) -> Option<(usize, T)> {
        self.slots[..self.count]
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.filter(|(t, _)| *t == token).map(|(_, v)| (i, v)))
    }

    pub(crate) fn release(&mut self, slot: usize) {
        self.slots[slot] = None;
    }

    pub(crate) fn busy(&self) -> usize {
        self.slots[..self.count].iter().flatten().count()
    }

    /// Hand every held value to `each` and free every slot.
    pub(crate) fn drain(&mut self, mut each: impl FnMut(T)) {
        for slot in &mut self.slots[..self.count] {
            if let Some((_, value)) = slot.take() {
                each(value);
            }
        }
    }

    pub(crate) fn tokens(&self) -> impl Iterator<Item = Token> + '_ {
        self.slots[..self.count].iter().flatten().map(|(t, _)| *t)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = T> + '_ {
        self.slots[..self.count].iter().flatten().map(|(_, v)| *v)
    }

    /// Tokens are unique and slots past the count are free.
    pub(crate) fn census(&self) -> bool {
        let unique = self
            .tokens()
            .enumerate()
            .all(|(i, a)| self.tokens().skip(i + 1).all(|b| b != a));
        unique && self.slots[self.count..].iter().all(Option::is_none)
    }
}

/// Whether two caller data ranges overlap in the same DMA buffer.
pub(crate) fn data_overlaps(a: Data, b: Data) -> bool {
    a.buffer == b.buffer
        && a.offset < b.offset.saturating_add(u64::from(b.len))
        && b.offset < a.offset.saturating_add(u64::from(a.len))
}

/// Feature selection: a subset of the offer, refused without `VERSION_1`.
pub fn select_features(offered: u64) -> Result<u64, DiskError> {
    if offered & F_VERSION_1 == 0 {
        return Err(DiskError::Unsupported);
    }
    Ok(offered & ACCEPTED)
}

fn le32(config: &[u8], at: usize) -> Option<u32> {
    let bytes = config.get(at..at + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

impl DiskInfo {
    /// Parse the device configuration under the negotiated features.
    pub fn new(features: u64, config: &[u8]) -> Result<Self, DiskError> {
        let has = |bit: u64| features & bit != 0;
        if !has(F_VERSION_1) || features & !ACCEPTED != 0 {
            return Err(DiskError::Unsupported);
        }
        let needed = if has(BLK_F_CONFIG_WCE) {
            33
        } else if has(BLK_F_BLK_SIZE) {
            24
        } else if has(BLK_F_SEG_MAX) {
            16
        } else if has(BLK_F_SIZE_MAX) {
            12
        } else {
            CONFIG_LEN_BASE
        };
        if config.len() < needed {
            return Err(DiskError::Config);
        }
        let capacity = u64::from(le32(config, 0).ok_or(DiskError::Config)?)
            | (u64::from(le32(config, 4).ok_or(DiskError::Config)?) << 32);
        let field = |bit: u64, at: usize| has(bit).then(|| le32(config, at)).flatten();
        let block = field(BLK_F_BLK_SIZE, 20).unwrap_or(SECTOR as u32);
        if !block.is_power_of_two() || !(512..=65_536).contains(&block) {
            return Err(DiskError::Config);
        }
        let size_max = field(BLK_F_SIZE_MAX, 8);
        let seg_max = field(BLK_F_SEG_MAX, 12);
        if size_max == Some(0) || seg_max == Some(0) {
            return Err(DiskError::Config);
        }
        // Virtio 1.2 §5.2.6: without CONFIG_WCE the cache is write-back after
        // reset if and only if FLUSH was negotiated.
        let write_back = if has(BLK_F_CONFIG_WCE) {
            match config[32] {
                0 => false,
                1 => true,
                _ => return Err(DiskError::Config),
            }
        } else {
            has(BLK_F_FLUSH)
        };
        Ok(Self {
            capacity,
            block,
            read_only: has(BLK_F_RO),
            cache: if write_back {
                CacheMode::WriteBack
            } else {
                CacheMode::WriteThrough
            },
            flush: has(BLK_F_FLUSH),
            fua: false,
            atomic_unit: None,
            size_max,
            seg_max,
        })
    }
}

/// One block device: its description, its slot buffer and its requests.
#[derive(Debug)]
pub struct Disk {
    info: DiskInfo,
    header: Buffer,
    slots: [Slot; MAX_SLOTS],
    slot_data: [[Data; MAX_CHAIN - 2]; MAX_SLOTS],
    count: usize,
    next: u64,
    stopped: Option<Anomaly>,
}

impl Disk {
    /// `slots` request slots in `header`, which must hold `slots * SLOT_BYTES`.
    pub fn new(info: DiskInfo, header: Buffer, slots: usize) -> Result<Self, DiskError> {
        if !info.block.is_power_of_two()
            || !(512..=65_536).contains(&info.block)
            || info.size_max == Some(0)
            || info.seg_max == Some(0)
        {
            return Err(DiskError::Config);
        }
        if slots == 0 || slots > MAX_SLOTS {
            return Err(DiskError::Range);
        }
        Ok(Self {
            info,
            header,
            slots: [Slot::Free; MAX_SLOTS],
            slot_data: [[EMPTY_DATA; MAX_CHAIN - 2]; MAX_SLOTS],
            count: slots,
            next: 1,
            stopped: None,
        })
    }

    pub const fn info(&self) -> DiskInfo {
        self.info
    }

    pub const fn stopped(&self) -> Option<Anomaly> {
        self.stopped
    }

    pub fn in_flight(&self) -> usize {
        self.slots[..self.count]
            .iter()
            .filter(|s| **s != Slot::Free)
            .count()
    }

    fn running(&self) -> Result<(), DiskError> {
        if let Some(anomaly) = self.stopped {
            return Err(DiskError::Stopped(anomaly));
        }
        Ok(())
    }

    pub fn read(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        sector: u64,
        data: &[Data],
    ) -> Result<ReqId, DiskError> {
        self.running()?;
        self.transfer(queue, mem, Kind::Read, sector, data)
    }

    pub fn write(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        sector: u64,
        data: &[Data],
    ) -> Result<ReqId, DiskError> {
        self.running()?;
        if self.info.read_only {
            return Err(DiskError::ReadOnly);
        }
        self.transfer(queue, mem, Kind::Write, sector, data)
    }

    pub fn flush(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
    ) -> Result<ReqId, DiskError> {
        self.running()?;
        if !self.info.flush {
            return Err(DiskError::Unsupported);
        }
        self.submit(queue, mem, Kind::Flush, 0, &[])
    }

    /// The 20-byte device identity into `id`.
    pub fn identify(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        id: Data,
    ) -> Result<ReqId, DiskError> {
        self.running()?;
        if id.buffer == self.header
            || id.len != ID_LEN
            || self.info.size_max.is_some_and(|max| id.len > max)
            || id.offset.checked_add(u64::from(id.len)).is_none()
        {
            return Err(DiskError::Range);
        }
        self.submit(queue, mem, Kind::Id, 0, &[id])
    }

    fn transfer(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        kind: Kind,
        sector: u64,
        data: &[Data],
    ) -> Result<ReqId, DiskError> {
        let segments_ok = !data.is_empty()
            && data.len() <= MAX_CHAIN - 2
            && self
                .info
                .seg_max
                .is_none_or(|max| data.len() <= max as usize)
            && data.iter().all(|d| {
                d.len != 0
                    && d.offset.checked_add(u64::from(d.len)).is_some()
                    && self.info.size_max.is_none_or(|max| d.len <= max)
            });
        let header_alias = data.iter().any(|d| d.buffer == self.header);
        let write_alias = kind == Kind::Read
            && data
                .iter()
                .enumerate()
                .any(|(i, &a)| data[i + 1..].iter().any(|&b| data_overlaps(a, b)));
        if !segments_ok || header_alias || write_alias {
            return Err(DiskError::Range);
        }
        let bytes: u64 = data.iter().map(|d| u64::from(d.len)).sum();
        let end = sector.checked_add(bytes / SECTOR);
        if !bytes.is_multiple_of(SECTOR)
            || bytes > u64::from(u32::MAX - 1)
            || end.is_none_or(|end| end > self.info.capacity)
        {
            return Err(DiskError::Range);
        }
        self.submit(queue, mem, kind, sector, data)
    }

    fn submit(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        kind: Kind,
        sector: u64,
        data: &[Data],
    ) -> Result<ReqId, DiskError> {
        if let Some(anomaly) = self.stopped {
            return Err(DiskError::Stopped(anomaly));
        }
        // Reject cross-request DMA aliasing whenever either the incoming request or an
        // in-flight request performs a device write into an overlapping caller range.
        let incoming_writes = matches!(kind, Kind::Read | Kind::Id);
        let cross_alias = self.slots[..self.count]
            .iter()
            .enumerate()
            .any(|(idx, s)| match s {
                Slot::Busy {
                    kind: live_kind,
                    data_len,
                    ..
                } => {
                    let live_writes = matches!(live_kind, Kind::Read | Kind::Id);
                    (incoming_writes || live_writes)
                        && self.slot_data[idx][..usize::from(*data_len)]
                            .iter()
                            .any(|&live| data.iter().any(|&req| data_overlaps(live, req)))
                }
                Slot::Free => false,
            });
        if cross_alias {
            return Err(DiskError::Range);
        }
        let slot = self.slots[..self.count]
            .iter()
            .position(|s| *s == Slot::Free)
            .ok_or(DiskError::Busy)?;
        let base = slot as u64 * SLOT_BYTES;
        let (kind_code, direction) = match kind {
            Kind::Read => (T_IN, Direction::DeviceWrite),
            Kind::Write => (T_OUT, Direction::DeviceRead),
            Kind::Flush => (T_FLUSH, Direction::DeviceRead),
            Kind::Id => (T_GET_ID, Direction::DeviceWrite),
        };
        let mut header = [0u8; HEADER_LEN as usize];
        header[..4].copy_from_slice(&kind_code.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        mem.write(self.header, base, &header)
            .and_then(|()| mem.write(self.header, base + STATUS_OFFSET, &[STATUS_SENTINEL]))
            .map_err(|MemError| DiskError::Memory)?;

        let mut chain = [Segment {
            buffer: self.header,
            offset: base,
            len: HEADER_LEN,
            direction: Direction::DeviceRead,
        }; MAX_CHAIN];
        for (at, d) in chain[1..].iter_mut().zip(data) {
            *at = Segment {
                buffer: d.buffer,
                offset: d.offset,
                len: d.len,
                direction,
            };
        }
        chain[data.len() + 1] = Segment {
            buffer: self.header,
            offset: base + STATUS_OFFSET,
            len: 1,
            direction: Direction::DeviceWrite,
        };
        let next_req = self.next.checked_add(1).ok_or(DiskError::Busy)?;
        let token = queue
            .submit(&chain[..data.len() + 2])
            .map_err(DiskError::Queue)?;
        if self.slots[..self.count]
            .iter()
            .any(|s| matches!(s, Slot::Busy { token: live, .. } if *live == token))
        {
            return Err(self.stop(Anomaly::UnknownToken(token)));
        }
        let device_data: u32 = match direction {
            Direction::DeviceWrite => data.iter().map(|d| d.len).sum(),
            Direction::DeviceRead => 0,
        };
        self.slot_data[slot] = [EMPTY_DATA; MAX_CHAIN - 2];
        for (dst, &src) in self.slot_data[slot].iter_mut().zip(data.iter()) {
            *dst = src;
        }
        let req = ReqId(self.next);
        self.next = next_req;
        self.slots[slot] = Slot::Busy {
            req,
            token,
            kind,
            writable: device_data + 1,
            data_len: data.len() as u8,
        };
        Ok(req)
    }

    /// Validate one completion and return its request's result. Any anomaly
    /// stops the disk until [`Disk::reset`]; the request's slot stays held.
    pub fn complete(&mut self, mem: &impl Memory, done: Completion) -> Result<Done, DiskError> {
        if let Some(anomaly) = self.stopped {
            return Err(DiskError::Stopped(anomaly));
        }
        let found = self.slots[..self.count]
            .iter()
            .position(|s| matches!(s, Slot::Busy { token, .. } if *token == done.token));
        let Some(index) = found else {
            return Err(self.stop(Anomaly::UnknownToken(done.token)));
        };
        let Slot::Busy {
            req,
            kind,
            writable,
            ..
        } = self.slots[index]
        else {
            return Err(self.stop(Anomaly::UnknownToken(done.token)));
        };
        if done.written == 0 {
            return Err(self.stop(Anomaly::ShortLength { written: 0 }));
        }
        if done.written > writable {
            return Err(self.stop(Anomaly::Overlong {
                written: done.written,
                capacity: writable,
            }));
        }
        let mut status = [0u8];
        if mem
            .read(
                self.header,
                index as u64 * SLOT_BYTES + STATUS_OFFSET,
                &mut status,
            )
            .is_err()
        {
            return Err(self.stop(Anomaly::Memory));
        }
        let outcome = match status[0] {
            S_OK => Outcome::Ok,
            S_IOERR => Outcome::IoError,
            S_UNSUPP => Outcome::Unsupported,
            STATUS_SENTINEL => return Err(self.stop(Anomaly::Unwritten)),
            other => return Err(self.stop(Anomaly::BadStatus(other))),
        };
        // A successful read or identity filled every byte it asked for.
        if outcome == Outcome::Ok && done.written != writable {
            return Err(self.stop(Anomaly::ShortRead {
                written: done.written,
                expected: writable,
            }));
        }
        self.slots[index] = Slot::Free;
        Ok(Done { req, kind, outcome })
    }

    fn stop(&mut self, anomaly: Anomaly) -> DiskError {
        self.stopped = Some(anomaly);
        DiskError::Stopped(anomaly)
    }

    /// After a proven device reset: release every slot and report each
    /// abandoned request, whose outcome is unknown.
    pub fn reset(&mut self, mut abandoned: impl FnMut(ReqId, Kind)) {
        for slot in &mut self.slots[..self.count] {
            if let Slot::Busy { req, kind, .. } = *slot {
                abandoned(req, kind);
            }
            *slot = Slot::Free;
        }
        self.stopped = None;
    }

    /// Slot conservation: in-flight tokens and request ids are unique.
    pub fn census(&self) -> bool {
        let busy = || {
            self.slots[..self.count].iter().filter_map(|s| match s {
                Slot::Busy { req, token, .. } => Some((*req, *token)),
                Slot::Free => None,
            })
        };
        busy()
            .enumerate()
            .all(|(i, (req, token))| busy().skip(i + 1).all(|(r, t)| r != req && t != token))
            && self.slots[self.count..].iter().all(|s| *s == Slot::Free)
    }
}

#[cfg(test)]
mod tests {
    use super::{Slots, Token};

    /// The census is falsifiable: a duplicated token and a stray slot past
    /// the count are each seen.
    #[test]
    fn slots_census_sees_duplicates_and_strays() {
        let mut slots = Slots::<u8>::new(3).unwrap();
        slots.fill(0, Token(1), 0);
        slots.fill(2, Token(2), 2);
        assert!(slots.census());
        slots.fill(1, Token(2), 1);
        assert!(!slots.census(), "a duplicated token");
        slots.release(1);
        slots.slots[3] = Some((Token(9), 9));
        assert!(!slots.census(), "a stray slot past the count");
        assert_eq!(slots.busy(), 2, "strays are outside the table");
        assert!(Slots::<u8>::new(0).is_none() && Slots::<u8>::new(super::MAX_SLOTS + 1).is_none());
    }

    struct StubQueue(u64);
    impl super::Queue for StubQueue {
        fn submit(&mut self, _chain: &[super::Segment]) -> Result<Token, super::QueueError> {
            let tok = Token(self.0);
            self.0 += 1;
            Ok(tok)
        }
    }
    struct StubMem;
    impl super::Memory for StubMem {
        fn read(&self, _: super::Buffer, _: u64, dst: &mut [u8]) -> Result<(), super::MemError> {
            dst.fill(0);
            Ok(())
        }
        fn write(&mut self, _: super::Buffer, _: u64, _: &[u8]) -> Result<(), super::MemError> {
            Ok(())
        }
    }

    #[test]
    fn disk_rejects_cross_request_dma_aliasing_header_write_and_identify_size_max() {
        use super::{Buffer, CacheMode, Data, Disk, DiskError, DiskInfo};
        let info = DiskInfo {
            capacity: 16,
            block: 512,
            read_only: false,
            cache: CacheMode::WriteThrough,
            flush: false,
            fua: false,
            atomic_unit: None,
            size_max: Some(16),
            seg_max: Some(8),
        };
        let hdr = Buffer(1);
        let buf = Buffer(2);
        let mut disk = Disk::new(info, hdr, 4).unwrap();
        let mut q = StubQueue(1);
        let mut mem = StubMem;

        // identify must enforce BLK_F_SIZE_MAX when size_max < 20.
        assert_eq!(
            disk.identify(
                &mut q,
                &mut mem,
                Data {
                    buffer: buf,
                    offset: 0,
                    len: 20
                }
            ),
            Err(DiskError::Range)
        );

        let info_ok = DiskInfo {
            size_max: Some(4096),
            ..info
        };
        let mut disk = Disk::new(info_ok, hdr, 4).unwrap();
        // Disk::write must reject self.header aliasing.
        assert_eq!(
            disk.write(
                &mut q,
                &mut mem,
                0,
                &[Data {
                    buffer: hdr,
                    offset: 0,
                    len: 512
                }]
            ),
            Err(DiskError::Range)
        );
        // Concurrent Read+Read and Read+Write on overlapping range must be rejected.
        let seg = Data {
            buffer: buf,
            offset: 0,
            len: 512,
        };
        assert!(disk.read(&mut q, &mut mem, 0, &[seg]).is_ok());
        assert_eq!(
            disk.read(&mut q, &mut mem, 1, &[seg]),
            Err(DiskError::Range)
        );
        assert_eq!(
            disk.write(&mut q, &mut mem, 1, &[seg]),
            Err(DiskError::Range)
        );
        // Write+Read on overlapping range must also be rejected, while disjoint Write+Write works.
        let seg2 = Data {
            buffer: buf,
            offset: 512,
            len: 512,
        };
        assert!(disk.write(&mut q, &mut mem, 2, &[seg2]).is_ok());
        assert_eq!(
            disk.read(&mut q, &mut mem, 3, &[seg2]),
            Err(DiskError::Range)
        );
    }
}
