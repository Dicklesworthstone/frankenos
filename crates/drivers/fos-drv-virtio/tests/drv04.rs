//! `DRV.04` first lab increment: the network scenarios of `docs/spec/virtio.md`
//! (14–18) against a test peer that reads every transmit header and frame from
//! memory and writes every received header and frame into posted buffers.
//! Simulated evidence about the driver core and the peer only.

use fos_drv_virtio::net::{
    ETH_HDR_LEN, NET_ACCEPTED, NET_F_CTRL_VQ, NET_F_GUEST_CSUM, NET_F_HOST_TSO4, NET_F_MAC,
    NET_F_MQ, NET_F_MRG_RXBUF, NET_F_MTU, NET_F_STATUS, NET_HDR_LEN, NetAnomaly, NetError, Nic,
    NicInfo, TX_HDR_STRIDE, TxId, select_net_features,
};
use fos_drv_virtio::{
    Buffer, Completion, Data, Direction, F_VERSION_1, MemError, Memory, Queue, QueueError, Segment,
    Token,
};
use std::collections::{BTreeMap, VecDeque};

const HEADER: Buffer = Buffer(0);
const FRAMES: Buffer = Buffer(1);
const RX_POOL: Buffer = Buffer(2);
const RX_LEN: u32 = 1526;
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

struct Mem {
    bufs: Vec<Vec<u8>>,
}

impl Memory for Mem {
    fn write(&mut self, buffer: Buffer, offset: u64, bytes: &[u8]) -> Result<(), MemError> {
        let buf = self.bufs.get_mut(buffer.0 as usize).ok_or(MemError)?;
        let at = offset as usize;
        buf.get_mut(at..at + bytes.len())
            .ok_or(MemError)?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn read(&self, buffer: Buffer, offset: u64, out: &mut [u8]) -> Result<(), MemError> {
        let buf = self.bufs.get(buffer.0 as usize).ok_or(MemError)?;
        let at = offset as usize;
        out.copy_from_slice(buf.get(at..at + out.len()).ok_or(MemError)?);
        Ok(())
    }
}

/// One virtqueue as the peer sees it: chains by token, in submission order.
#[derive(Default)]
struct Q {
    pending: BTreeMap<u64, Vec<Segment>>,
    next: u64,
    limit: usize,
}

impl Queue for Q {
    fn submit(&mut self, chain: &[Segment]) -> Result<Token, QueueError> {
        if self.pending.len() >= self.limit {
            return Err(QueueError::Full);
        }
        self.next += 1;
        self.pending.insert(self.next, chain.to_vec());
        Ok(Token(self.next))
    }
}

/// Header fields and lengths the peer writes wrong, for the hostile cases.
#[derive(Clone, Copy, Default)]
struct Faults {
    num_buffers: Option<u16>,
    gso: u8,
    flags: u8,
    rx_delta: i64,
    tx_written: u32,
}

struct Peer {
    rxq: Q,
    txq: Q,
    rx_used: VecDeque<Completion>,
    tx_used: VecDeque<Completion>,
    sent: Vec<Vec<u8>>,
    violations: Vec<String>,
    faults: Faults,
}

impl Peer {
    fn new() -> Self {
        Self {
            rxq: Q {
                limit: 64,
                ..Q::default()
            },
            txq: Q {
                limit: 64,
                ..Q::default()
            },
            rx_used: VecDeque::new(),
            tx_used: VecDeque::new(),
            sent: Vec::new(),
            violations: Vec::new(),
            faults: Faults::default(),
        }
    }

    /// Consume every transmit chain: header then frame, both readable.
    fn drain_tx(&mut self, mem: &Mem) {
        for (token, chain) in std::mem::take(&mut self.txq.pending) {
            let shape_ok = chain.len() == 2
                && chain.iter().all(|s| s.direction == Direction::DeviceRead)
                && chain[0].len == NET_HDR_LEN;
            if !shape_ok {
                self.violations
                    .push(format!("bad transmit chain {chain:?}"));
                continue;
            }
            let mut header = [0xAAu8; NET_HDR_LEN as usize];
            mem.read(chain[0].buffer, chain[0].offset, &mut header)
                .unwrap();
            if header != [0; NET_HDR_LEN as usize] {
                self.violations
                    .push(format!("nonzero transmit header {header:?}"));
            }
            let mut frame = vec![0; chain[1].len as usize];
            mem.read(chain[1].buffer, chain[1].offset, &mut frame)
                .unwrap();
            self.sent.push(frame);
            self.tx_used.push_back(Completion {
                token: Token(token),
                written: self.faults.tx_written,
            });
        }
    }

    /// Write one frame into the oldest posted receive buffer.
    fn deliver(&mut self, mem: &mut Mem, frame: &[u8]) {
        let (&token, chain) = self.rxq.pending.iter().next().expect("a posted buffer");
        let seg = chain[0];
        if chain.len() != 1 || seg.direction != Direction::DeviceWrite {
            self.violations.push(format!("bad receive chain {chain:?}"));
        }
        self.rxq.pending.remove(&token);
        let mut header = [0u8; NET_HDR_LEN as usize];
        header[0] = self.faults.flags;
        header[1] = self.faults.gso;
        header[10..].copy_from_slice(&self.faults.num_buffers.unwrap_or(1).to_le_bytes());
        mem.write(seg.buffer, seg.offset, &header).unwrap();
        mem.write(seg.buffer, seg.offset + u64::from(NET_HDR_LEN), frame)
            .unwrap();
        let written = i64::from(NET_HDR_LEN) + frame.len() as i64 + self.faults.rx_delta;
        self.rx_used.push_back(Completion {
            token: Token(token),
            written: written.max(0) as u32,
        });
    }

    /// Echo every sent frame back with the Ethernet addresses swapped.
    fn echo(&mut self, mem: &mut Mem) {
        for frame in std::mem::take(&mut self.sent) {
            let mut back = frame.clone();
            back[..6].copy_from_slice(&frame[6..12]);
            back[6..12].copy_from_slice(&frame[..6]);
            self.deliver(mem, &back);
        }
    }
}

fn config(status: u16, mtu: u16) -> Vec<u8> {
    let mut c = vec![0u8; 12];
    c[..6].copy_from_slice(&MAC);
    c[6..8].copy_from_slice(&status.to_le_bytes());
    c[10..12].copy_from_slice(&mtu.to_le_bytes());
    c
}

struct Rig {
    nic: Nic,
    peer: Peer,
    mem: Mem,
}

fn rig(features: u64, status: u16, rx_slots: usize, tx_slots: usize) -> Rig {
    let info = NicInfo::new(features, &config(status, 1500)).unwrap();
    Rig {
        nic: Nic::new(info, HEADER, rx_slots, tx_slots).unwrap(),
        peer: Peer::new(),
        mem: Mem {
            bufs: vec![
                // Garbage, so only the driver's own zeroing yields a zero header.
                vec![0xEE; tx_slots * TX_HDR_STRIDE as usize],
                vec![0; 16 * 2048],
                vec![0; 16 * RX_LEN as usize],
            ],
        },
    }
}

fn rx_buffer(i: u64) -> Data {
    Data {
        buffer: RX_POOL,
        offset: i * u64::from(RX_LEN),
        len: RX_LEN,
    }
}

/// An Ethernet frame of `len` bytes from our MAC with a recognisable payload.
fn frame(tag: u8, len: usize) -> Vec<u8> {
    let mut f: Vec<u8> = (0..len).map(|i| tag ^ (i as u8)).collect();
    f[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, tag]);
    f[6..12].copy_from_slice(&MAC);
    f
}

impl Rig {
    fn send(&mut self, slot: u64, bytes: &[u8]) -> TxId {
        let at = slot * 2048;
        self.mem.write(FRAMES, at, bytes).unwrap();
        let data = Data {
            buffer: FRAMES,
            offset: at,
            len: bytes.len() as u32,
        };
        self.nic
            .transmit(&mut self.peer.txq, &mut self.mem, data)
            .unwrap()
    }

    fn post(&mut self, range: std::ops::Range<u64>) {
        for i in range {
            self.nic.post_rx(&mut self.peer.rxq, rx_buffer(i)).unwrap();
        }
    }

    fn received(&mut self) -> Vec<(Data, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(c) = self.peer.rx_used.pop_front() {
            let got = self.nic.complete_rx(&self.mem, c).unwrap();
            let mut bytes = vec![0; got.frame.len as usize];
            self.mem
                .read(got.frame.buffer, got.frame.offset, &mut bytes)
                .unwrap();
            out.push((got.buffer, bytes));
        }
        assert!(self.nic.census());
        out
    }
}

const BASIC: u64 = F_VERSION_1 | NET_F_MAC | NET_F_STATUS | NET_F_MTU;

#[test]
fn drv04_features_and_configuration() {
    assert_eq!(select_net_features(u64::MAX), Ok(NET_ACCEPTED));
    assert_eq!(
        select_net_features(!F_VERSION_1),
        Err(NetError::Unsupported)
    );
    let chosen = select_net_features(u64::MAX).unwrap();
    for masked in [
        NET_F_GUEST_CSUM,
        NET_F_HOST_TSO4,
        NET_F_MRG_RXBUF,
        NET_F_CTRL_VQ,
        NET_F_MQ,
    ] {
        assert_eq!(chosen & masked, 0);
    }
    // Seeded: a selection that keeps the control queue is refused downstream.
    assert_eq!(
        NicInfo::new(chosen | NET_F_CTRL_VQ, &config(1, 1500)),
        Err(NetError::Unsupported)
    );
    let info = NicInfo::new(BASIC, &config(1, 9000)).unwrap();
    assert_eq!((info.mac, info.link_up, info.mtu), (Some(MAC), true, 9000));
    assert_eq!((info.max_frame(), info.rx_buffer()), (9014, 9026));
    // Fields not negotiated are not read: no MAC, link assumed up, MTU 1500.
    let bare = NicInfo::new(F_VERSION_1, &[]).unwrap();
    assert_eq!((bare.mac, bare.link_up, bare.mtu), (None, true, 1500));
    assert!(
        !NicInfo::new(F_VERSION_1 | NET_F_STATUS, &config(0, 1500))
            .unwrap()
            .link_up
    );
    assert_eq!(NicInfo::new(BASIC, &config(1, 67)), Err(NetError::Config));
    assert_eq!(
        NicInfo::new(BASIC, &config(1, 1500)[..10]),
        Err(NetError::Config)
    );
    assert_eq!(
        NicInfo::new(F_VERSION_1 | NET_F_MAC, &config(1, 1500)[..5]),
        Err(NetError::Config)
    );
}

#[test]
fn drv04_frames_exchange_with_test_peer() {
    let mut r = rig(BASIC, 1, 8, 4);
    r.post(0..4);
    let lens = [60, 1514, 14];
    let ids: Vec<_> = lens
        .iter()
        .enumerate()
        .map(|(i, &len)| r.send(i as u64, &frame(i as u8, len)))
        .collect();
    assert_eq!((r.nic.posted(), r.nic.sending()), (4, 3));
    r.peer.drain_tx(&r.mem);
    let done: Vec<_> = std::iter::from_fn(|| r.peer.tx_used.pop_front())
        .map(|c| r.nic.complete_tx(c).unwrap())
        .collect();
    assert_eq!(done, ids);
    r.peer.echo(&mut r.mem);
    let got = r.received();
    assert_eq!(got.len(), 3);
    for (i, (buffer, bytes)) in got.iter().enumerate() {
        let mut want = frame(i as u8, lens[i]);
        let (dst, src) = (want[..6].to_vec(), want[6..12].to_vec());
        want[..6].copy_from_slice(&src);
        want[6..12].copy_from_slice(&dst);
        assert_eq!(bytes, &want, "frame {i}");
        assert_eq!(*buffer, rx_buffer(i as u64), "each frame in its own buffer");
    }
    assert_eq!(r.peer.violations, Vec::<String>::new());
    assert_eq!((r.nic.posted(), r.nic.sending()), (1, 0));
    // Re-post the consumed buffers and exchange again.
    r.post(0..3);
    r.send(0, &frame(9, 100));
    r.peer.drain_tx(&r.mem);
    r.nic
        .complete_tx(r.peer.tx_used.pop_front().unwrap())
        .unwrap();
    r.peer.echo(&mut r.mem);
    // The oldest posted buffer (3) receives it.
    assert_eq!(r.received()[0].0, rx_buffer(3));
}

#[test]
fn drv04_hostile_peer_stops_the_device() {
    type Case = (&'static str, fn(&mut Rig), NetAnomaly);
    let cases: [Case; 8] = [
        (
            "unknown token",
            |r| {
                r.peer.rx_used.push_front(Completion {
                    token: Token(99),
                    written: 60,
                })
            },
            NetAnomaly::UnknownToken(Token(99)),
        ),
        (
            "short frame",
            |r| r.peer.faults.rx_delta = -60,
            NetAnomaly::ShortFrame { written: 12 },
        ),
        (
            "longer than buffer",
            |r| r.peer.faults.rx_delta = 1500,
            NetAnomaly::Overlong {
                written: 1572,
                capacity: 1526,
            },
        ),
        (
            "merged buffers",
            |r| r.peer.faults.num_buffers = Some(2),
            NetAnomaly::MergedBuffers(2),
        ),
        (
            "no buffer count",
            |r| r.peer.faults.num_buffers = Some(0),
            NetAnomaly::MergedBuffers(0),
        ),
        (
            "segmented",
            |r| r.peer.faults.gso = 1,
            NetAnomaly::Segmented(1),
        ),
        (
            "checksum flag",
            |r| r.peer.faults.flags = 1,
            NetAnomaly::Flags(1),
        ),
        (
            "transmit wrote",
            |r| r.peer.faults.tx_written = 4,
            NetAnomaly::TxWritten(4),
        ),
    ];
    for (name, inject, want) in cases {
        let mut r = rig(BASIC, 1, 4, 4);
        r.post(0..2);
        r.send(0, &frame(1, 60));
        inject(&mut r);
        r.peer.drain_tx(&r.mem);
        r.peer.echo(&mut r.mem);
        let tx = r.peer.tx_used.pop_front().unwrap();
        let mut stopped = r.nic.complete_tx(tx).err();
        if stopped.is_none() {
            while let Some(c) = r.peer.rx_used.pop_front() {
                if let Err(e) = r.nic.complete_rx(&r.mem, c) {
                    stopped = Some(e);
                    break;
                }
            }
        }
        assert_eq!(stopped, Some(NetError::Stopped(want)), "{name}");
        assert_eq!(r.nic.stopped(), Some(want));
        let again = r.nic.post_rx(&mut r.peer.rxq, rx_buffer(3));
        assert_eq!(again, Err(NetError::Stopped(want)), "{name}");
        let mut returned = 0;
        r.nic.reset(|_| returned += 1, |_| {});
        assert!(
            returned >= 1,
            "{name}: the anomalous buffer stays held until reset"
        );
        assert_eq!(
            (r.nic.stopped(), r.nic.posted(), r.nic.sending()),
            (None, 0, 0)
        );
    }
    // A buffer larger than needed still bounds a frame at 14 + MTU.
    let mut r = rig(BASIC, 1, 4, 4);
    let big = Data {
        len: 2048,
        ..rx_buffer(0)
    };
    r.nic.post_rx(&mut r.peer.rxq, big).unwrap();
    r.peer.deliver(&mut r.mem, &frame(5, 1600));
    let c = r.peer.rx_used.pop_front().unwrap();
    let want = NetAnomaly::Overlong {
        written: 1612,
        capacity: 1526,
    };
    assert_eq!(r.nic.complete_rx(&r.mem, c), Err(NetError::Stopped(want)));
}

#[test]
fn drv04_reset_returns_every_buffer_once() {
    let mut r = rig(BASIC, 1, 8, 4);
    r.post(0..3);
    let ids = [r.send(0, &frame(1, 64)), r.send(1, &frame(2, 64))];
    let mut buffers = Vec::new();
    let mut frames = Vec::new();
    r.nic.reset(|b| buffers.push(b), |id| frames.push(id));
    assert_eq!(buffers, vec![rx_buffer(0), rx_buffer(1), rx_buffer(2)]);
    assert_eq!(frames, ids.to_vec());
    assert_eq!((r.nic.posted(), r.nic.sending()), (0, 0));
    let mut again = Vec::new();
    r.nic.reset(|b| again.push(b), |_| panic!("no frame twice"));
    assert!(again.is_empty(), "nothing is returned twice");
    // The device was reset: fresh queues, and exchange resumes.
    r.peer = Peer::new();
    r.post(4..6);
    r.send(2, &frame(3, 80));
    r.peer.drain_tx(&r.mem);
    r.nic
        .complete_tx(r.peer.tx_used.pop_front().unwrap())
        .unwrap();
    r.peer.echo(&mut r.mem);
    let got = r.received();
    assert_eq!((got.len(), got[0].0), (1, rx_buffer(4)));
}

#[test]
fn drv04_refusals_change_nothing() {
    let mut r = rig(BASIC, 0, 2, 2);
    let short = Data {
        len: RX_LEN - 1,
        ..rx_buffer(0)
    };
    assert_eq!(r.nic.post_rx(&mut r.peer.rxq, short), Err(NetError::Range));
    let frame_at = |len| Data {
        buffer: FRAMES,
        offset: 0,
        len,
    };
    for len in [0, ETH_HDR_LEN - 1, 1515] {
        let got = r.nic.transmit(&mut r.peer.txq, &mut r.mem, frame_at(len));
        assert_eq!(got, Err(NetError::Range), "{len}");
    }
    // The link is down until a configuration change says otherwise.
    let got = r.nic.transmit(&mut r.peer.txq, &mut r.mem, frame_at(60));
    assert_eq!(got, Err(NetError::LinkDown));
    assert!(r.peer.txq.pending.is_empty() && r.peer.rxq.pending.is_empty());
    r.nic.set_status(1);
    r.nic
        .transmit(&mut r.peer.txq, &mut r.mem, frame_at(60))
        .unwrap();
    r.nic
        .transmit(&mut r.peer.txq, &mut r.mem, frame_at(60))
        .unwrap();
    let got = r.nic.transmit(&mut r.peer.txq, &mut r.mem, frame_at(60));
    assert_eq!(got, Err(NetError::Busy));
    r.post(0..2);
    assert_eq!(
        r.nic.post_rx(&mut r.peer.rxq, rx_buffer(2)),
        Err(NetError::Busy)
    );
    // A queue refusal leaves the slot free.
    let mut full = rig(BASIC, 1, 2, 2);
    full.peer.rxq.limit = 0;
    let got = full.nic.post_rx(&mut full.peer.rxq, rx_buffer(0));
    assert_eq!(got, Err(NetError::Queue(QueueError::Full)));
    assert_eq!(full.nic.posted(), 0);
    assert!(r.nic.census() && full.nic.census());
}
