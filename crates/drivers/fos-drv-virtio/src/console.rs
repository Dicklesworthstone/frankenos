//! Single-port virtio-console and virtio-rng cores (`DRV.02`,
//! `docs/spec/virtio.md` items 8–9; virtio 1.2 §§5.3, 5.4).
//!
//! Both devices fill caller buffers with untrusted bytes. The console also
//! writes caller bytes. Neither carries a header. Entropy is handed out only
//! as [`Uncredited`]: the pool may mix it in but never count it (§11.4).

use crate::{
    Completion, Data, Direction, F_ACCESS_PLATFORM, F_VERSION_1, Queue, QueueError, Segment, Slots,
    Token, data_overlaps,
};

pub const CONSOLE_F_SIZE: u64 = 1 << 0;
pub const CONSOLE_F_MULTIPORT: u64 = 1 << 1;
pub const CONSOLE_F_EMERG_WRITE: u64 = 1 << 2;
pub const CONSOLE_ACCEPTED: u64 = F_VERSION_1 | F_ACCESS_PLATFORM | CONSOLE_F_SIZE;
pub const RNG_ACCEPTED: u64 = F_VERSION_1 | F_ACCESS_PLATFORM;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamAnomaly {
    UnknownToken(Token),
    Overlong { written: u32, capacity: u32 },
    TxWritten(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    Unsupported,
    Config,
    Range,
    Busy,
    Queue(QueueError),
    Stopped(StreamAnomaly),
}

fn select(offered: u64, accepted: u64) -> Result<u64, StreamError> {
    if offered & F_VERSION_1 == 0 {
        return Err(StreamError::Unsupported);
    }
    Ok(offered & accepted)
}

/// Console feature selection: multiport and emergency write are masked.
pub fn select_console_features(offered: u64) -> Result<u64, StreamError> {
    select(offered, CONSOLE_ACCEPTED)
}

/// Entropy feature selection: the device defines no feature bits.
pub fn select_rng_features(offered: u64) -> Result<u64, StreamError> {
    select(offered, RNG_ACCEPTED)
}

fn check(features: u64, accepted: u64) -> Result<(), StreamError> {
    if features & F_VERSION_1 == 0 || features & !accepted != 0 {
        return Err(StreamError::Unsupported);
    }
    Ok(())
}

fn whole(data: Data) -> Result<(), StreamError> {
    if data.len == 0 || data.offset.checked_add(u64::from(data.len)).is_none() {
        return Err(StreamError::Range);
    }
    Ok(())
}

/// Device-writable buffers in flight and the sticky stop shared by both
/// devices.
#[derive(Debug)]
struct Inbound {
    rx: Slots<Data>,
    stopped: Option<StreamAnomaly>,
}

impl Inbound {
    fn new(slots: usize) -> Result<Self, StreamError> {
        let rx = Slots::new(slots).ok_or(StreamError::Range)?;
        Ok(Self { rx, stopped: None })
    }

    fn running(&self) -> Result<(), StreamError> {
        self.stopped
            .map_or(Ok(()), |a| Err(StreamError::Stopped(a)))
    }

    fn stop(&mut self, anomaly: StreamAnomaly) -> StreamError {
        self.stopped = Some(anomaly);
        StreamError::Stopped(anomaly)
    }

    fn post(&mut self, queue: &mut impl Queue, buffer: Data) -> Result<(), StreamError> {
        self.running()?;
        whole(buffer)?;
        if self.rx.values().any(|live| data_overlaps(live, buffer)) {
            return Err(StreamError::Range);
        }
        let slot = self.rx.free().ok_or(StreamError::Busy)?;
        let chain = [Segment {
            buffer: buffer.buffer,
            offset: buffer.offset,
            len: buffer.len,
            direction: Direction::DeviceWrite,
        }];
        let token = queue.submit(&chain).map_err(StreamError::Queue)?;
        if self.rx.find(token).is_some() {
            return Err(self.stop(StreamAnomaly::UnknownToken(token)));
        }
        self.rx.fill(slot, token, buffer);
        Ok(())
    }

    /// The filled prefix of the buffer: anywhere from empty to all of it.
    fn complete(&mut self, done: Completion) -> Result<Data, StreamError> {
        self.running()?;
        let Some((slot, buffer)) = self.rx.find(done.token) else {
            return Err(self.stop(StreamAnomaly::UnknownToken(done.token)));
        };
        if done.written > buffer.len {
            return Err(self.stop(StreamAnomaly::Overlong {
                written: done.written,
                capacity: buffer.len,
            }));
        }
        self.rx.release(slot);
        Ok(Data {
            len: done.written,
            ..buffer
        })
    }

    fn reset(&mut self, buffer: impl FnMut(Data)) {
        self.rx.drain(buffer);
        self.stopped = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WriteId(pub u64);

/// Port 0 of a virtio console: one receive and one transmit queue.
#[derive(Debug)]
pub struct Console {
    size: Option<(u16, u16)>,
    inbound: Inbound,
    tx: Slots<(WriteId, Data)>,
    next: u64,
}

impl Console {
    /// With `SIZE` negotiated, columns and rows are read from the
    /// configuration at offsets 0 and 2.
    pub fn new(
        features: u64,
        config: &[u8],
        rx_slots: usize,
        tx_slots: usize,
    ) -> Result<Self, StreamError> {
        check(features, CONSOLE_ACCEPTED)?;
        let size = if features & CONSOLE_F_SIZE == 0 {
            None
        } else {
            let [c0, c1, r0, r1, ..] = *config else {
                return Err(StreamError::Config);
            };
            Some((u16::from_le_bytes([c0, c1]), u16::from_le_bytes([r0, r1])))
        };
        Ok(Self {
            size,
            inbound: Inbound::new(rx_slots)?,
            tx: Slots::new(tx_slots).ok_or(StreamError::Range)?,
            next: 1,
        })
    }

    /// Columns and rows, when the device reports them.
    pub const fn size(&self) -> Option<(u16, u16)> {
        self.size
    }

    pub const fn stopped(&self) -> Option<StreamAnomaly> {
        self.inbound.stopped
    }

    pub fn posted(&self) -> usize {
        self.inbound.rx.busy()
    }

    pub fn writing(&self) -> usize {
        self.tx.busy()
    }

    /// Post one buffer for input.
    pub fn post(&mut self, queue: &mut impl Queue, buffer: Data) -> Result<(), StreamError> {
        self.inbound.running()?;
        if self
            .tx
            .values()
            .any(|(_, live_tx)| data_overlaps(live_tx, buffer))
        {
            return Err(StreamError::Range);
        }
        self.inbound.post(queue, buffer)
    }

    /// Send `bytes` as one readable segment.
    pub fn write(&mut self, queue: &mut impl Queue, bytes: Data) -> Result<WriteId, StreamError> {
        self.inbound.running()?;
        whole(bytes)?;
        if self
            .inbound
            .rx
            .values()
            .any(|live_rx| data_overlaps(live_rx, bytes))
        {
            return Err(StreamError::Range);
        }
        let slot = self.tx.free().ok_or(StreamError::Busy)?;
        let chain = [Segment {
            buffer: bytes.buffer,
            offset: bytes.offset,
            len: bytes.len,
            direction: Direction::DeviceRead,
        }];
        let next_write = self.next.checked_add(1).ok_or(StreamError::Busy)?;
        let token = queue.submit(&chain).map_err(StreamError::Queue)?;
        if self.tx.find(token).is_some() {
            return Err(self.inbound.stop(StreamAnomaly::UnknownToken(token)));
        }
        let id = WriteId(self.next);
        self.next = next_write;
        self.tx.fill(slot, token, (id, bytes));
        Ok(id)
    }

    /// The bytes the device wrote into a posted buffer.
    pub fn complete_rx(&mut self, done: Completion) -> Result<Data, StreamError> {
        self.inbound.complete(done)
    }

    /// A finished write: the device writes nothing back.
    pub fn complete_tx(&mut self, done: Completion) -> Result<WriteId, StreamError> {
        self.inbound.running()?;
        let Some((slot, (id, _))) = self.tx.find(done.token) else {
            return Err(self.inbound.stop(StreamAnomaly::UnknownToken(done.token)));
        };
        if done.written != 0 {
            return Err(self.inbound.stop(StreamAnomaly::TxWritten(done.written)));
        }
        self.tx.release(slot);
        Ok(id)
    }

    /// After a proven device reset: posted buffers come back unused, and
    /// writes in flight have unknown outcome.
    pub fn reset(&mut self, buffer: impl FnMut(Data), mut write: impl FnMut(WriteId)) {
        self.inbound.reset(buffer);
        self.tx.drain(|(id, _)| write(id));
    }

    pub fn census(&self) -> bool {
        self.inbound.rx.census() && self.tx.census()
    }
}

/// Bytes from the entropy device. They may be mixed into the pool but never
/// credited as independent entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uncredited(pub Data);

/// A virtio entropy device: one request queue.
#[derive(Debug)]
pub struct Entropy {
    inbound: Inbound,
}

impl Entropy {
    pub fn new(features: u64, slots: usize) -> Result<Self, StreamError> {
        check(features, RNG_ACCEPTED)?;
        Ok(Self {
            inbound: Inbound::new(slots)?,
        })
    }

    pub const fn stopped(&self) -> Option<StreamAnomaly> {
        self.inbound.stopped
    }

    pub fn pending(&self) -> usize {
        self.inbound.rx.busy()
    }

    /// Ask for up to `buffer.len` bytes.
    pub fn request(&mut self, queue: &mut impl Queue, buffer: Data) -> Result<(), StreamError> {
        self.inbound.post(queue, buffer)
    }

    /// The device may fill anywhere from none to all of the buffer.
    pub fn complete(&mut self, done: Completion) -> Result<Uncredited, StreamError> {
        self.inbound.complete(done).map(Uncredited)
    }

    pub fn reset(&mut self, buffer: impl FnMut(Data)) {
        self.inbound.reset(buffer);
    }

    pub fn census(&self) -> bool {
        self.inbound.rx.census()
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::Buffer;

    struct StubQueue(u64);
    impl Queue for StubQueue {
        fn submit(&mut self, _chain: &[Segment]) -> Result<Token, QueueError> {
            let tok = Token(self.0);
            self.0 += 1;
            Ok(tok)
        }
    }

    #[test]
    fn console_rejects_cross_queue_rx_tx_dma_aliasing() {
        let mut con = Console::new(F_VERSION_1, &[], 4, 4).unwrap();
        let mut rx_q = StubQueue(1);
        let mut tx_q = StubQueue(10);
        let range = Data {
            buffer: Buffer(7),
            offset: 0,
            len: 64,
        };
        assert!(con.write(&mut tx_q, range).is_ok());
        assert_eq!(con.post(&mut rx_q, range), Err(StreamError::Range));

        let range2 = Data {
            buffer: Buffer(7),
            offset: 128,
            len: 64,
        };
        assert!(con.post(&mut rx_q, range2).is_ok());
        assert_eq!(con.write(&mut tx_q, range2), Err(StreamError::Range));
    }
}
