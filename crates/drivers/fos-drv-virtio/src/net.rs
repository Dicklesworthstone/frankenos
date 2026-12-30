//! virtio-net core (`DRV.04` lab increments, `docs/spec/virtio.md` items 6–7;
//! virtio 1.2 §5.1).
//!
//! Each queue pair is one [`Nic`] with no offloads: every frame carries its
//! full checksums, and a header from the device that claims an offload,
//! segmentation or merged buffers is an anomaly. The control queue and
//! multiple queue pairs are accepted only together; [`Control`] asks the
//! device for more pairs, and until it acknowledges, only the first pair
//! runs.

use crate::{
    Buffer, Completion, Data, Direction, F_ACCESS_PLATFORM, F_VERSION_1, MemError, Memory, Queue,
    QueueError, Segment, Slots, Token, data_overlaps,
};

pub const NET_F_CSUM: u64 = 1 << 0;
pub const NET_F_GUEST_CSUM: u64 = 1 << 1;
pub const NET_F_MTU: u64 = 1 << 3;
pub const NET_F_MAC: u64 = 1 << 5;
pub const NET_F_GUEST_TSO4: u64 = 1 << 7;
pub const NET_F_HOST_TSO4: u64 = 1 << 11;
pub const NET_F_MRG_RXBUF: u64 = 1 << 15;
pub const NET_F_STATUS: u64 = 1 << 16;
pub const NET_F_CTRL_VQ: u64 = 1 << 17;
pub const NET_F_MQ: u64 = 1 << 22;

/// Every bit the driver accepts when offered.
pub const NET_ACCEPTED: u64 = F_VERSION_1
    | F_ACCESS_PLATFORM
    | NET_F_MAC
    | NET_F_STATUS
    | NET_F_MTU
    | NET_F_CTRL_VQ
    | NET_F_MQ;
/// Multiple pairs need the control queue: both or neither.
const MULTIQUEUE: u64 = NET_F_CTRL_VQ | NET_F_MQ;
/// The most pairs a device may report whose control queue index still fits
/// a 16-bit queue select (the specification allows up to `0x8000`).
pub const MAX_PAIRS: u16 = 0x7FFF;

/// The multiqueue control class and its one command (virtio 1.2 §5.1.6.5.5).
pub const CTRL_MQ: u8 = 4;
pub const CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
pub const CTRL_OK: u8 = 0;
pub const CTRL_ERR: u8 = 1;
/// Written before submission, so a device that never acknowledges cannot
/// pass as either answer.
const ACK_UNSET: u8 = 0xFF;
/// Bytes of the control scratch buffer: class, command, two-byte argument,
/// ack.
pub const CTRL_SCRATCH: u32 = 5;

pub const STATUS_LINK_UP: u16 = 1;
/// The version 1 header: flags, gso type, hdr len, gso size, csum start,
/// csum offset, num buffers.
pub const NET_HDR_LEN: u32 = 12;
pub const ETH_HDR_LEN: u32 = 14;
pub const DEFAULT_MTU: u16 = 1500;
pub const MIN_MTU: u16 = 68;
/// Stride of transmit header slots in the header buffer.
pub const TX_HDR_STRIDE: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetAnomaly {
    UnknownToken(Token),
    ShortFrame {
        written: u32,
    },
    Overlong {
        written: u32,
        capacity: u32,
    },
    MergedBuffers(u16),
    Segmented(u8),
    Flags(u8),
    TxWritten(u32),
    /// A control completion that wrote other than the one ack byte.
    CtrlWritten(u32),
    /// An ack that is neither OK nor ERR, including no ack at all.
    CtrlAck(u8),
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    Unsupported,
    Config,
    Range,
    LinkDown,
    Busy,
    Memory,
    /// The device answered a control command with `ERR`.
    Refused,
    Queue(QueueError),
    Stopped(NetAnomaly),
}

/// Feature selection: a subset of the offer, refused without `VERSION_1`.
/// The control queue and multiple pairs are taken together or not at all.
pub fn select_net_features(offered: u64) -> Result<u64, NetError> {
    if offered & F_VERSION_1 == 0 {
        return Err(NetError::Unsupported);
    }
    let chosen = offered & NET_ACCEPTED;
    if chosen & MULTIQUEUE == MULTIQUEUE {
        Ok(chosen)
    } else {
        Ok(chosen & !MULTIQUEUE)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NicInfo {
    pub mac: Option<[u8; 6]>,
    pub link_up: bool,
    pub mtu: u16,
    /// Queue pairs the device offers; 1 without `MQ`.
    pub max_pairs: u16,
    status: bool,
    control: bool,
}

impl NicInfo {
    pub fn new(features: u64, config: &[u8]) -> Result<Self, NetError> {
        let has = |bit: u64| features & bit != 0;
        let multiqueue = features & MULTIQUEUE;
        if !has(F_VERSION_1)
            || features & !NET_ACCEPTED != 0
            || (multiqueue != 0 && multiqueue != MULTIQUEUE)
        {
            return Err(NetError::Unsupported);
        }
        let needed = if has(NET_F_MTU) {
            12
        } else if has(NET_F_MQ) {
            10
        } else if has(NET_F_STATUS) {
            8
        } else if has(NET_F_MAC) {
            6
        } else {
            0
        };
        if config.len() < needed {
            return Err(NetError::Config);
        }
        let le16 = |at: usize| u16::from_le_bytes([config[at], config[at + 1]]);
        let mac = has(NET_F_MAC).then(|| {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&config[..6]);
            mac
        });
        let mtu = if has(NET_F_MTU) {
            le16(10)
        } else {
            DEFAULT_MTU
        };
        if mtu < MIN_MTU {
            return Err(NetError::Config);
        }
        let max_pairs = if has(NET_F_MQ) { le16(8) } else { 1 };
        if !(1..=MAX_PAIRS).contains(&max_pairs) {
            return Err(NetError::Config);
        }
        Ok(Self {
            mac,
            link_up: !has(NET_F_STATUS) || le16(6) & STATUS_LINK_UP != 0,
            mtu,
            max_pairs,
            status: has(NET_F_STATUS),
            control: has(NET_F_CTRL_VQ),
        })
    }

    /// The receive and transmit queue indices of pair `pair` (from 0).
    pub fn pair_queues(&self, pair: u16) -> Option<(u16, u16)> {
        let bound = self.max_pairs.min(MAX_PAIRS);
        (pair < bound).then(|| (2 * pair, 2 * pair + 1))
    }

    /// The control queue's index, after every pair's queues.
    pub fn control_queue(&self) -> Option<u16> {
        (self.control && (1..=MAX_PAIRS).contains(&self.max_pairs)).then(|| 2 * self.max_pairs)
    }

    /// Largest frame including the Ethernet header.
    pub fn max_frame(&self) -> u32 {
        ETH_HDR_LEN + u32::from(self.mtu)
    }

    /// Smallest receive buffer: header plus a full frame.
    pub fn rx_buffer(&self) -> u32 {
        NET_HDR_LEN + self.max_frame()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxId(pub u64);

/// A received frame: the posted buffer past the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub buffer: Data,
    pub frame: Data,
}

/// One network device with one receive and one transmit queue.
#[derive(Debug)]
pub struct Nic {
    info: NicInfo,
    header: Buffer,
    rx: Slots<Data>,
    tx: Slots<(TxId, Data)>,
    next: u64,
    stopped: Option<NetAnomaly>,
}

impl Nic {
    /// `tx_slots` transmit header slots in `header`, which must hold
    /// `tx_slots * TX_HDR_STRIDE` bytes.
    pub fn new(
        info: NicInfo,
        header: Buffer,
        rx_slots: usize,
        tx_slots: usize,
    ) -> Result<Self, NetError> {
        if info.mtu < MIN_MTU || !(1..=MAX_PAIRS).contains(&info.max_pairs) {
            return Err(NetError::Config);
        }
        let (Some(rx), Some(tx)) = (Slots::new(rx_slots), Slots::new(tx_slots)) else {
            return Err(NetError::Range);
        };
        Ok(Self {
            info,
            header,
            rx,
            tx,
            next: 1,
            stopped: None,
        })
    }

    pub const fn info(&self) -> NicInfo {
        self.info
    }

    pub const fn stopped(&self) -> Option<NetAnomaly> {
        self.stopped
    }

    pub fn posted(&self) -> usize {
        self.rx.busy()
    }

    pub fn sending(&self) -> usize {
        self.tx.busy()
    }

    /// A configuration change: re-read the link status when negotiated.
    pub fn set_status(&mut self, status: u16) {
        if self.info.status {
            self.info.link_up = status & STATUS_LINK_UP != 0;
        }
    }

    fn running(&self) -> Result<(), NetError> {
        self.stopped.map_or(Ok(()), |a| Err(NetError::Stopped(a)))
    }

    /// Post one receive buffer of at least [`NicInfo::rx_buffer`] bytes.
    ///
    /// Its header is cleared first. Without merged buffers a device may
    /// leave the buffer count alone (QEMU writes only the first ten header
    /// bytes), and the count must then read 0, never what the buffer held
    /// before. A queue refusal leaves the header cleared and nothing else
    /// changed; every other refusal comes before any write.
    pub fn post_rx(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        buffer: Data,
    ) -> Result<(), NetError> {
        self.running()?;
        if buffer.buffer == self.header
            || buffer.len < self.info.rx_buffer()
            || buffer.offset.checked_add(u64::from(buffer.len)).is_none()
            || self.rx.values().any(|live| data_overlaps(live, buffer))
            || self
                .tx
                .values()
                .any(|(_, frame)| data_overlaps(frame, buffer))
        {
            return Err(NetError::Range);
        }
        let slot = self.rx.free().ok_or(NetError::Busy)?;
        mem.write(buffer.buffer, buffer.offset, &[0; NET_HDR_LEN as usize])
            .map_err(|MemError| NetError::Memory)?;
        let chain = [Segment {
            buffer: buffer.buffer,
            offset: buffer.offset,
            len: buffer.len,
            direction: Direction::DeviceWrite,
        }];
        let token = queue.submit(&chain).map_err(NetError::Queue)?;
        if self.rx.find(token).is_some() {
            return Err(self.stop(NetAnomaly::UnknownToken(token)));
        }
        self.rx.fill(slot, token, buffer);
        Ok(())
    }

    /// Send one frame with an all-zero header: no offload, no segmentation.
    pub fn transmit(
        &mut self,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        frame: Data,
    ) -> Result<TxId, NetError> {
        self.running()?;
        if frame.buffer == self.header
            || !(ETH_HDR_LEN..=self.info.max_frame()).contains(&frame.len)
            || frame.offset.checked_add(u64::from(frame.len)).is_none()
            || self.rx.values().any(|live| data_overlaps(live, frame))
        {
            return Err(NetError::Range);
        }
        if !self.info.link_up {
            return Err(NetError::LinkDown);
        }
        let slot = self.tx.free().ok_or(NetError::Busy)?;
        let at = slot as u64 * TX_HDR_STRIDE;
        mem.write(self.header, at, &[0; NET_HDR_LEN as usize])
            .map_err(|MemError| NetError::Memory)?;
        let chain = [
            Segment {
                buffer: self.header,
                offset: at,
                len: NET_HDR_LEN,
                direction: Direction::DeviceRead,
            },
            Segment {
                buffer: frame.buffer,
                offset: frame.offset,
                len: frame.len,
                direction: Direction::DeviceRead,
            },
        ];
        let next_tx = self.next.checked_add(1).ok_or(NetError::Busy)?;
        let token = queue.submit(&chain).map_err(NetError::Queue)?;
        if self.tx.find(token).is_some() {
            return Err(self.stop(NetAnomaly::UnknownToken(token)));
        }
        let id = TxId(self.next);
        self.next = next_tx;
        self.tx.fill(slot, token, (id, frame));
        Ok(id)
    }

    fn stop(&mut self, anomaly: NetAnomaly) -> NetError {
        self.stopped = Some(anomaly);
        NetError::Stopped(anomaly)
    }

    /// Validate one receive completion and hand over its frame.
    pub fn complete_rx(&mut self, mem: &impl Memory, done: Completion) -> Result<Frame, NetError> {
        self.running()?;
        let Some((slot, buffer)) = self.rx.find(done.token) else {
            return Err(self.stop(NetAnomaly::UnknownToken(done.token)));
        };
        if done.written < NET_HDR_LEN + ETH_HDR_LEN {
            return Err(self.stop(NetAnomaly::ShortFrame {
                written: done.written,
            }));
        }
        let capacity = buffer.len.min(self.info.rx_buffer());
        if done.written > capacity {
            return Err(self.stop(NetAnomaly::Overlong {
                written: done.written,
                capacity,
            }));
        }
        let mut header = [0u8; NET_HDR_LEN as usize];
        if mem.read(buffer.buffer, buffer.offset, &mut header).is_err() {
            return Err(self.stop(NetAnomaly::Memory));
        }
        let (flags, gso) = (header[0], header[1]);
        // One buffer, or none counted where the device left the cleared
        // count alone: merged buffers were never negotiated.
        let buffers = u16::from_le_bytes([header[10], header[11]]);
        if buffers > 1 {
            return Err(self.stop(NetAnomaly::MergedBuffers(buffers)));
        }
        if gso != 0 {
            return Err(self.stop(NetAnomaly::Segmented(gso)));
        }
        if flags != 0 {
            return Err(self.stop(NetAnomaly::Flags(flags)));
        }
        self.rx.release(slot);
        Ok(Frame {
            buffer,
            frame: Data {
                buffer: buffer.buffer,
                offset: buffer.offset + u64::from(NET_HDR_LEN),
                len: done.written - NET_HDR_LEN,
            },
        })
    }

    /// Validate one transmit completion: the device writes nothing.
    pub fn complete_tx(&mut self, done: Completion) -> Result<TxId, NetError> {
        self.running()?;
        let Some((slot, (id, _))) = self.tx.find(done.token) else {
            return Err(self.stop(NetAnomaly::UnknownToken(done.token)));
        };
        if done.written != 0 {
            return Err(self.stop(NetAnomaly::TxWritten(done.written)));
        }
        self.tx.release(slot);
        Ok(id)
    }

    /// After a proven device reset: every posted buffer comes back unused,
    /// and every frame in flight is reported with unknown outcome.
    pub fn reset(&mut self, buffer: impl FnMut(Data), mut frame: impl FnMut(TxId)) {
        self.rx.drain(buffer);
        self.tx.drain(|(id, _)| frame(id));
        self.stopped = None;
    }

    /// Each queue's tokens are unique, and unused slots are free.
    pub fn census(&self) -> bool {
        self.rx.census() && self.tx.census()
    }
}

/// The control queue: one command at a time. Until the device acknowledges
/// a pair count, and again after every reset, only the first pair runs.
#[derive(Debug)]
pub struct Control {
    scratch: Buffer,
    pending: Option<(Token, u16)>,
    active: u16,
    stopped: Option<NetAnomaly>,
}

impl Control {
    /// `scratch` must hold [`CTRL_SCRATCH`] bytes.
    pub const fn new(scratch: Buffer) -> Self {
        Self {
            scratch,
            pending: None,
            active: 1,
            stopped: None,
        }
    }

    /// Pairs the device has acknowledged; 1 until then.
    pub const fn active_pairs(&self) -> u16 {
        self.active
    }

    pub const fn stopped(&self) -> Option<NetAnomaly> {
        self.stopped
    }

    /// Ask for `pairs` queue pairs, 1 up to the device's maximum.
    pub fn set_pairs(
        &mut self,
        info: &NicInfo,
        queue: &mut impl Queue,
        mem: &mut impl Memory,
        pairs: u16,
    ) -> Result<(), NetError> {
        if let Some(anomaly) = self.stopped {
            return Err(NetError::Stopped(anomaly));
        }
        if info.control_queue().is_none() {
            return Err(NetError::Unsupported);
        }
        if !(1..=info.max_pairs.min(MAX_PAIRS)).contains(&pairs) {
            return Err(NetError::Range);
        }
        if self.pending.is_some() {
            return Err(NetError::Busy);
        }
        let [lo, hi] = pairs.to_le_bytes();
        let command = [CTRL_MQ, CTRL_MQ_VQ_PAIRS_SET, lo, hi, ACK_UNSET];
        mem.write(self.scratch, 0, &command)
            .map_err(|MemError| NetError::Memory)?;
        let part = |offset: u64, len: u32, direction: Direction| Segment {
            buffer: self.scratch,
            offset,
            len,
            direction,
        };
        let chain = [
            part(0, 2, Direction::DeviceRead),
            part(2, 2, Direction::DeviceRead),
            part(4, 1, Direction::DeviceWrite),
        ];
        let token = queue.submit(&chain).map_err(NetError::Queue)?;
        self.pending = Some((token, pairs));
        Ok(())
    }

    fn stop(&mut self, anomaly: NetAnomaly) -> NetError {
        self.stopped = Some(anomaly);
        NetError::Stopped(anomaly)
    }

    /// The device's answer: the pairs now active, or [`NetError::Refused`]
    /// with the previous count still active.
    pub fn complete(&mut self, mem: &impl Memory, done: Completion) -> Result<u16, NetError> {
        if let Some(anomaly) = self.stopped {
            return Err(NetError::Stopped(anomaly));
        }
        let Some((_, pairs)) = self.pending.filter(|(token, _)| *token == done.token) else {
            return Err(self.stop(NetAnomaly::UnknownToken(done.token)));
        };
        if done.written != 1 {
            return Err(self.stop(NetAnomaly::CtrlWritten(done.written)));
        }
        let mut ack = [ACK_UNSET];
        if mem.read(self.scratch, 4, &mut ack).is_err() {
            return Err(self.stop(NetAnomaly::Memory));
        }
        let [ack] = ack;
        match ack {
            CTRL_OK => {
                self.pending = None;
                self.active = pairs;
                Ok(pairs)
            }
            CTRL_ERR => {
                self.pending = None;
                Err(NetError::Refused)
            }
            other => Err(self.stop(NetAnomaly::CtrlAck(other))),
        }
    }

    /// After a proven device reset: one pair again, and the count asked for
    /// in flight, if any, with unknown outcome.
    pub fn reset(&mut self) -> Option<u16> {
        self.active = 1;
        self.stopped = None;
        self.pending.take().map(|(_, pairs)| pairs)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct StubQueue(u64);
    impl Queue for StubQueue {
        fn submit(&mut self, _chain: &[Segment]) -> Result<Token, QueueError> {
            let tok = Token(self.0);
            self.0 += 1;
            Ok(tok)
        }
    }
    struct StubMem;
    impl Memory for StubMem {
        fn read(&self, _: Buffer, _: u64, dst: &mut [u8]) -> Result<(), MemError> {
            dst.fill(0);
            Ok(())
        }
        fn write(&mut self, _: Buffer, _: u64, _: &[u8]) -> Result<(), MemError> {
            Ok(())
        }
    }

    #[test]
    fn nic_rejects_tx_header_alias_and_cross_queue_rx_tx_overlap() {
        let info = NicInfo {
            mac: Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
            mtu: 1500,
            max_pairs: 1,
            link_up: true,
            status: true,
            control: false,
        };
        let hdr = Buffer(1);
        let buf = Buffer(2);
        let mut nic = Nic::new(info, hdr, 4, 4).unwrap();
        let mut rx_q = StubQueue(1);
        let mut tx_q = StubQueue(10);
        let mut mem = StubMem;

        assert_eq!(
            nic.transmit(
                &mut tx_q,
                &mut mem,
                Data {
                    buffer: hdr,
                    offset: 0,
                    len: 64
                }
            ),
            Err(NetError::Range)
        );
        let tx_frame = Data {
            buffer: buf,
            offset: 0,
            len: 64,
        };
        assert!(nic.transmit(&mut tx_q, &mut mem, tx_frame).is_ok());
        assert_eq!(
            nic.post_rx(
                &mut rx_q,
                &mut mem,
                Data {
                    buffer: buf,
                    offset: 0,
                    len: info.rx_buffer(),
                },
            ),
            Err(NetError::Range)
        );
        let rx_buf = Data {
            buffer: buf,
            offset: 4096,
            len: info.rx_buffer(),
        };
        assert!(nic.post_rx(&mut rx_q, &mut mem, rx_buf).is_ok());
        assert_eq!(
            nic.transmit(
                &mut tx_q,
                &mut mem,
                Data {
                    buffer: buf,
                    offset: 4096,
                    len: 64,
                },
            ),
            Err(NetError::Range)
        );
    }
}
