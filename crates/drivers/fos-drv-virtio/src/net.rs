//! Single-pair virtio-net core (`DRV.04` first lab increment,
//! `docs/spec/virtio.md` items 6–7; virtio 1.2 §5.1).
//!
//! One receive and one transmit queue, no offloads: every frame carries its
//! full checksums, and a header from the device that claims an offload,
//! segmentation or merged buffers is an anomaly. The control queue and
//! multiple queue pairs are masked until they can be qualified together
//! (§11.3).

use crate::{
    Buffer, Completion, Data, Direction, F_ACCESS_PLATFORM, F_VERSION_1, MemError, Memory, Queue,
    QueueError, Segment, Slots, Token,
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

/// Every bit this increment accepts when offered.
pub const NET_ACCEPTED: u64 =
    F_VERSION_1 | F_ACCESS_PLATFORM | NET_F_MAC | NET_F_STATUS | NET_F_MTU;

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
    ShortFrame { written: u32 },
    Overlong { written: u32, capacity: u32 },
    MergedBuffers(u16),
    Segmented(u8),
    Flags(u8),
    TxWritten(u32),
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
    Queue(QueueError),
    Stopped(NetAnomaly),
}

/// Feature selection: a subset of the offer, refused without `VERSION_1`.
pub fn select_net_features(offered: u64) -> Result<u64, NetError> {
    if offered & F_VERSION_1 == 0 {
        return Err(NetError::Unsupported);
    }
    Ok(offered & NET_ACCEPTED)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NicInfo {
    pub mac: Option<[u8; 6]>,
    pub link_up: bool,
    pub mtu: u16,
    status: bool,
}

impl NicInfo {
    pub fn new(features: u64, config: &[u8]) -> Result<Self, NetError> {
        let has = |bit: u64| features & bit != 0;
        if !has(F_VERSION_1) || features & !NET_ACCEPTED != 0 {
            return Err(NetError::Unsupported);
        }
        let needed = if has(NET_F_MTU) {
            12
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
        Ok(Self {
            mac,
            link_up: !has(NET_F_STATUS) || le16(6) & STATUS_LINK_UP != 0,
            mtu,
            status: has(NET_F_STATUS),
        })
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
    tx: Slots<TxId>,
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
    pub fn post_rx(&mut self, queue: &mut impl Queue, buffer: Data) -> Result<(), NetError> {
        self.running()?;
        if buffer.len < self.info.rx_buffer()
            || buffer.offset.checked_add(u64::from(buffer.len)).is_none()
        {
            return Err(NetError::Range);
        }
        let slot = self.rx.free().ok_or(NetError::Busy)?;
        let chain = [Segment {
            buffer: buffer.buffer,
            offset: buffer.offset,
            len: buffer.len,
            direction: Direction::DeviceWrite,
        }];
        let token = queue.submit(&chain).map_err(NetError::Queue)?;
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
        if !(ETH_HDR_LEN..=self.info.max_frame()).contains(&frame.len)
            || frame.offset.checked_add(u64::from(frame.len)).is_none()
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
        let token = queue.submit(&chain).map_err(NetError::Queue)?;
        let id = TxId(self.next);
        self.next += 1;
        self.tx.fill(slot, token, id);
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
        let buffers = u16::from_le_bytes([header[10], header[11]]);
        if buffers != 1 {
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
        let Some((slot, id)) = self.tx.find(done.token) else {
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
    pub fn reset(&mut self, buffer: impl FnMut(Data), frame: impl FnMut(TxId)) {
        self.rx.drain(buffer);
        self.tx.drain(frame);
        self.stopped = None;
    }

    /// Each queue's tokens are unique, and unused slots are free.
    pub fn census(&self) -> bool {
        self.rx.census() && self.tx.census()
    }
}
