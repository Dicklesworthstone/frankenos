//! `DRV.04` first lab increment: the network scenarios of `docs/spec/virtio.md`
//! (14–18) against a test peer that reads every transmit header and frame from
//! memory and writes every received header and frame into posted buffers.
//! Simulated evidence about the driver core and the peer only.

use fos_drv_virtio::net::{
    CTRL_MQ, CTRL_MQ_VQ_PAIRS_SET, CTRL_SCRATCH, Control, ETH_HDR_LEN, MAX_PAIRS, NET_ACCEPTED,
    NET_F_CTRL_VQ, NET_F_GUEST_CSUM, NET_F_HOST_TSO4, NET_F_MAC, NET_F_MQ, NET_F_MRG_RXBUF,
    NET_F_MTU, NET_F_STATUS, NET_HDR_LEN, NetAnomaly, NetError, Nic, NicInfo, TX_HDR_STRIDE, TxId,
    select_net_features,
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
    /// Write only the first ten header bytes, as QEMU does without merged
    /// buffers, leaving the count as the buffer held it.
    count_left: bool,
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
        let written_header = if self.faults.count_left {
            &header[..10]
        } else {
            &header[..]
        };
        mem.write(seg.buffer, seg.offset, written_header).unwrap();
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
                // Garbage too, so only the driver's clearing yields a count
                // of 0 where the peer leaves the count alone.
                vec![0xEE; 16 * RX_LEN as usize],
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
            self.nic
                .post_rx(&mut self.peer.rxq, &mut self.mem, rx_buffer(i))
                .unwrap();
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
    for masked in [NET_F_GUEST_CSUM, NET_F_HOST_TSO4, NET_F_MRG_RXBUF] {
        assert_eq!(chosen & masked, 0);
    }
    // The control queue and multiple pairs come together or not at all.
    assert_eq!(
        chosen & (NET_F_CTRL_VQ | NET_F_MQ),
        NET_F_CTRL_VQ | NET_F_MQ
    );
    for half in [NET_F_CTRL_VQ, NET_F_MQ] {
        let offered = BASIC | half;
        assert_eq!(select_net_features(offered), Ok(BASIC), "{half:#x}");
        // Seeded: a selection that keeps only one is refused downstream.
        assert_eq!(
            NicInfo::new(offered, &config(1, 1500)),
            Err(NetError::Unsupported)
        );
    }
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

const MULTI: u64 = BASIC | NET_F_CTRL_VQ | NET_F_MQ;
const SCRATCH: Buffer = Buffer(0);

fn config_mq(pairs: u16) -> Vec<u8> {
    let mut c = config(1, 1500);
    c[8..10].copy_from_slice(&pairs.to_le_bytes());
    c
}

fn scratch() -> Mem {
    Mem {
        bufs: vec![vec![0xEE; CTRL_SCRATCH as usize]],
    }
}

#[test]
fn drv04_multiqueue_layout() {
    let info = NicInfo::new(MULTI, &config_mq(4)).unwrap();
    assert_eq!(info.max_pairs, 4);
    assert_eq!(
        (0..5).map(|p| info.pair_queues(p)).collect::<Vec<_>>(),
        vec![Some((0, 1)), Some((2, 3)), Some((4, 5)), Some((6, 7)), None]
    );
    assert_eq!(info.control_queue(), Some(8), "after every pair's queues");
    // Without multiqueue: one pair and no control queue.
    let single = NicInfo::new(BASIC, &config(1, 1500)).unwrap();
    assert_eq!(
        (
            single.max_pairs,
            single.pair_queues(0),
            single.pair_queues(1)
        ),
        (1, Some((0, 1)), None)
    );
    assert_eq!(single.control_queue(), None);
    // The pair count must be at least one, and small enough that the control
    // queue's index fits a 16-bit queue select.
    for bad in [0, MAX_PAIRS + 1, u16::MAX] {
        assert_eq!(NicInfo::new(MULTI, &config_mq(bad)), Err(NetError::Config));
    }
    let widest = NicInfo::new(MULTI, &config_mq(MAX_PAIRS)).unwrap();
    assert_eq!(widest.control_queue(), Some(0xFFFE));
    // The pair count is read only when negotiated, and must be present.
    let no_mtu = MULTI & !NET_F_MTU;
    assert_eq!(
        NicInfo::new(no_mtu, &config_mq(2)[..10]).unwrap().max_pairs,
        2
    );
    assert_eq!(
        NicInfo::new(no_mtu, &config_mq(2)[..9]),
        Err(NetError::Config)
    );
}

#[test]
fn drv04_control_queue_sets_pairs() {
    let info = NicInfo::new(MULTI, &config_mq(4)).unwrap();
    let mut ctrl = Control::new(SCRATCH);
    let (mut q, mut mem) = (
        Q {
            limit: 4,
            ..Q::default()
        },
        scratch(),
    );
    assert_eq!(ctrl.active_pairs(), 1);
    ctrl.set_pairs(&info, &mut q, &mut mem, 3).unwrap();
    let (&token, chain) = q.pending.iter().next().unwrap();
    let part = |offset: u64, len: u32, direction: Direction| Segment {
        buffer: SCRATCH,
        offset,
        len,
        direction,
    };
    assert_eq!(
        chain,
        &vec![
            part(0, 2, Direction::DeviceRead),
            part(2, 2, Direction::DeviceRead),
            part(4, 1, Direction::DeviceWrite),
        ],
        "class and command, then the pair count, then the ack"
    );
    let mut sent = [0u8; 5];
    mem.read(SCRATCH, 0, &mut sent).unwrap();
    assert_eq!(sent, [CTRL_MQ, CTRL_MQ_VQ_PAIRS_SET, 3, 0, 0xFF]);
    // One command at a time, and only the first pair until it is acked.
    assert_eq!(
        ctrl.set_pairs(&info, &mut q, &mut mem, 2),
        Err(NetError::Busy)
    );
    assert_eq!(ctrl.active_pairs(), 1);
    mem.write(SCRATCH, 4, &[0]).unwrap();
    let done = |token: u64, written: u32| Completion {
        token: Token(token),
        written,
    };
    assert_eq!(ctrl.complete(&mem, done(token, 1)), Ok(3));
    assert_eq!(ctrl.active_pairs(), 3);
    // ERR leaves the previous count, and the queue stays usable.
    ctrl.set_pairs(&info, &mut q, &mut mem, 4).unwrap();
    mem.write(SCRATCH, 4, &[1]).unwrap();
    assert_eq!(ctrl.complete(&mem, done(q.next, 1)), Err(NetError::Refused));
    assert_eq!((ctrl.active_pairs(), ctrl.stopped()), (3, None));
    // A reset drops back to one pair and reports a command in flight.
    ctrl.set_pairs(&info, &mut q, &mut mem, 2).unwrap();
    assert_eq!(ctrl.reset(), Some(2));
    assert_eq!((ctrl.active_pairs(), ctrl.reset()), (1, None));
}

#[test]
fn drv04_control_queue_fails_closed() {
    let info = NicInfo::new(MULTI, &config_mq(4)).unwrap();
    let done = |token: u64, written: u32| Completion {
        token: Token(token),
        written,
    };
    // Each hostile answer stops the control queue until reset.
    for (ack, written, unknown, want) in [
        (Some(0u8), 1, true, NetAnomaly::UnknownToken(Token(99))),
        (Some(0), 0, false, NetAnomaly::CtrlWritten(0)),
        (Some(0), 2, false, NetAnomaly::CtrlWritten(2)),
        (None, 1, false, NetAnomaly::CtrlAck(0xFF)),
        (Some(7), 1, false, NetAnomaly::CtrlAck(7)),
    ] {
        let mut ctrl = Control::new(SCRATCH);
        let (mut q, mut mem) = (
            Q {
                limit: 4,
                ..Q::default()
            },
            scratch(),
        );
        ctrl.set_pairs(&info, &mut q, &mut mem, 2).unwrap();
        if let Some(ack) = ack {
            mem.write(SCRATCH, 4, &[ack]).unwrap();
        }
        let token = if unknown { 99 } else { q.next };
        assert_eq!(
            ctrl.complete(&mem, done(token, written)),
            Err(NetError::Stopped(want)),
            "{want:?}"
        );
        assert_eq!((ctrl.stopped(), ctrl.active_pairs()), (Some(want), 1));
        assert_eq!(
            ctrl.set_pairs(&info, &mut q, &mut mem, 2),
            Err(NetError::Stopped(want))
        );
        assert_eq!(
            ctrl.reset(),
            Some(2),
            "{want:?}: anomalous in-flight command must stay pending until reset"
        );
        assert_eq!(ctrl.stopped(), None);
    }
    // Refusals before submission write and submit nothing.
    let single = NicInfo::new(BASIC, &config(1, 1500)).unwrap();
    for (info, pairs, want) in [
        (info, 0, NetError::Range),
        (info, 5, NetError::Range),
        (single, 1, NetError::Unsupported),
    ] {
        let mut ctrl = Control::new(SCRATCH);
        let (mut q, mut mem) = (
            Q {
                limit: 4,
                ..Q::default()
            },
            scratch(),
        );
        assert_eq!(ctrl.set_pairs(&info, &mut q, &mut mem, pairs), Err(want));
        assert!(q.pending.is_empty());
        assert_eq!(mem.bufs[0], vec![0xEE; CTRL_SCRATCH as usize]);
    }
    // A full queue submits nothing and leaves no command pending.
    let mut ctrl = Control::new(SCRATCH);
    let (mut q, mut mem) = (Q::default(), scratch());
    assert!(matches!(
        ctrl.set_pairs(&info, &mut q, &mut mem, 2),
        Err(NetError::Queue(_))
    ));
    assert_eq!(ctrl.reset(), None);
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
    let cases: [Case; 7] = [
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
        let again = r.nic.post_rx(&mut r.peer.rxq, &mut r.mem, rx_buffer(3));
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
    r.nic.post_rx(&mut r.peer.rxq, &mut r.mem, big).unwrap();
    r.peer.deliver(&mut r.mem, &frame(5, 1600));
    let c = r.peer.rx_used.pop_front().unwrap();
    let want = NetAnomaly::Overlong {
        written: 1612,
        capacity: 1526,
    };
    assert_eq!(r.nic.complete_rx(&r.mem, c), Err(NetError::Stopped(want)));
}

#[test]
fn drv04_receive_takes_a_count_the_device_left_alone() {
    // QEMU without merged buffers writes ten header bytes and leaves the
    // count. Over a buffer that held garbage, the driver's own clearing is
    // what makes that count 0; a device writing 0 itself is taken too.
    for (count_left, num_buffers) in [(true, None), (false, Some(0)), (false, None)] {
        let mut r = rig(BASIC, 1, 2, 2);
        r.peer.faults.count_left = count_left;
        r.peer.faults.num_buffers = num_buffers;
        r.post(0..1);
        let sent = frame(7, 60);
        let id = r.send(0, &sent);
        r.peer.drain_tx(&r.mem);
        r.peer.echo(&mut r.mem);
        let tx = r.peer.tx_used.pop_front().unwrap();
        assert_eq!(r.nic.complete_tx(tx), Ok(id));
        let got = r.received();
        let mut back = sent.clone();
        back[..6].copy_from_slice(&sent[6..12]);
        back[6..12].copy_from_slice(&sent[..6]);
        assert_eq!(
            got,
            vec![(rx_buffer(0), back)],
            "{count_left} {num_buffers:?}"
        );
        assert!(r.peer.violations.is_empty() && r.nic.census());
    }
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
    assert_eq!(
        r.nic.post_rx(&mut r.peer.rxq, &mut r.mem, short),
        Err(NetError::Range)
    );
    // Nothing reaches the buffer before the checks pass.
    let mut header = [0; NET_HDR_LEN as usize];
    r.mem.read(RX_POOL, 0, &mut header).unwrap();
    assert_eq!(header, [0xEE; NET_HDR_LEN as usize]);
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
        r.nic.post_rx(&mut r.peer.rxq, &mut r.mem, rx_buffer(2)),
        Err(NetError::Busy)
    );
    // A queue refusal leaves the slot free.
    let mut full = rig(BASIC, 1, 2, 2);
    full.peer.rxq.limit = 0;
    let got = full
        .nic
        .post_rx(&mut full.peer.rxq, &mut full.mem, rx_buffer(0));
    assert_eq!(got, Err(NetError::Queue(QueueError::Full)));
    assert_eq!(full.nic.posted(), 0);
    assert!(r.nic.census() && full.nic.census());
    // Mutating public `NicInfo::max_pairs` past `MAX_PAIRS` must never overflow `u16` or alias
    // queue 0 in `pair_queues`, `control_queue`, or `Control::set_pairs`.
    let mut cfg = [0u8; 12];
    cfg[..6].copy_from_slice(&MAC);
    cfg[6..8].copy_from_slice(&1u16.to_le_bytes());
    cfg[8..10].copy_from_slice(&2u16.to_le_bytes());
    cfg[10..12].copy_from_slice(&1500u16.to_le_bytes());
    let mut info = NicInfo::new(
        F_VERSION_1 | NET_F_CTRL_VQ | NET_F_MQ | NET_F_STATUS | NET_F_MTU,
        &cfg,
    )
    .unwrap();
    info.max_pairs = 0x8000;
    assert_eq!(info.control_queue(), None);
    assert_eq!(info.pair_queues(0x8000), None);
    assert_eq!(info.pair_queues(MAX_PAIRS), None);
    assert_eq!(
        info.pair_queues(MAX_PAIRS - 1),
        Some((2 * (MAX_PAIRS - 1), 2 * (MAX_PAIRS - 1) + 1))
    );
    let mut ctrl = Control::new(HEADER);
    let mut q = Q {
        limit: 4,
        ..Q::default()
    };
    let mut mem = Mem {
        bufs: vec![vec![0; CTRL_SCRATCH as usize]],
    };
    assert_eq!(
        ctrl.set_pairs(&info, &mut q, &mut mem, 0x8000),
        Err(NetError::Unsupported)
    );
    // Nic::new must also reject mutated public NicInfo fields outside valid MTU / pair bounds.
    let mut bad_mtu = NicInfo::new(BASIC, &config(1, 1500)).unwrap();
    bad_mtu.mtu = 67;
    assert_eq!(
        Nic::new(bad_mtu, HEADER, 2, 2).err(),
        Some(NetError::Config)
    );
    let mut zero_pairs = NicInfo::new(BASIC, &config(1, 1500)).unwrap();
    zero_pairs.max_pairs = 0;
    assert_eq!(
        Nic::new(zero_pairs, HEADER, 2, 2).err(),
        Some(NetError::Config)
    );
    let mut mq_zero = NicInfo::new(
        F_VERSION_1 | NET_F_CTRL_VQ | NET_F_MQ | NET_F_STATUS | NET_F_MTU,
        &cfg,
    )
    .unwrap();
    mq_zero.max_pairs = 0;
    assert_eq!(mq_zero.control_queue(), None);
    assert_eq!(Nic::new(info, HEADER, 2, 2).err(), Some(NetError::Config));

    // Console::post must preserve sticky Stopped precedence even when buffer overlaps a live TX.
    {
        use fos_drv_virtio::console::{Console, StreamAnomaly, StreamError};
        let mut con = Console::new(F_VERSION_1, &[], 2, 2).unwrap();
        let mut cq = Q {
            limit: 4,
            ..Q::default()
        };
        let buf = Data {
            buffer: FRAMES,
            offset: 0,
            len: 64,
        };
        con.write(&mut cq, buf).unwrap();
        assert_eq!(
            con.complete_tx(Completion {
                token: Token(999),
                written: 0,
            }),
            Err(StreamError::Stopped(StreamAnomaly::UnknownToken(Token(
                999
            ))))
        );
        assert_eq!(
            con.post(&mut cq, buf),
            Err(StreamError::Stopped(StreamAnomaly::UnknownToken(Token(
                999
            ))))
        );
    }

    // SplitRing Dekker fence + set_interrupts refusal when ring is stopped.
    {
        use core::cell::Cell;
        use fos_drv_virtio::ring::{Dma, Layout, RingAnomaly, RingError, SplitRing};
        struct FenceDma {
            mem: [u8; 4096],
            fences: Cell<usize>,
        }
        impl Dma for FenceDma {
            fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
                let start = addr as usize;
                self.mem
                    .get_mut(start..start + bytes.len())
                    .ok_or(MemError)?
                    .copy_from_slice(bytes);
                Ok(())
            }
            fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError> {
                let start = addr as usize;
                out.copy_from_slice(self.mem.get(start..start + out.len()).ok_or(MemError)?);
                Ok(())
            }
            fn fence(&self) {
                self.fences.set(self.fences.get() + 1);
            }
        }
        let mut dma = FenceDma {
            mem: [0; 4096],
            fences: Cell::new(0),
        };
        let layout = Layout {
            size: 4,
            desc: 0x100,
            avail: 0x200,
            used: 0x300,
        };
        let mut ring = SplitRing::new(&mut dma, layout).unwrap();
        assert_eq!(dma.fences.get(), 0);
        let _ = ring.needs_kick(&dma);
        assert_eq!(dma.fences.get(), 1);
        ring.set_interrupts(&mut dma, false).unwrap();
        assert_eq!(dma.fences.get(), 2);
        // Trigger an IndexJump anomaly so the ring becomes stopped.
        dma.write(layout.used + 2, &1u16.to_le_bytes()).unwrap();
        assert_eq!(
            ring.reap(&dma),
            Err(RingAnomaly::IndexJump {
                advanced: 1,
                in_flight: 0,
            })
        );
        assert_eq!(ring.set_interrupts(&mut dma, true), Err(RingError::Memory));
    }
    // A queue returning a duplicate live token must quarantine Nic while keeping census intact.
    struct DupQueue;
    impl Queue for DupQueue {
        fn submit(&mut self, _chain: &[Segment]) -> Result<Token, QueueError> {
            Ok(Token(88))
        }
    }
    let mut dup_q = DupQueue;
    let mut dup_rx = rig(BASIC, 1, 4, 4);
    dup_rx
        .nic
        .post_rx(&mut dup_q, &mut dup_rx.mem, rx_buffer(0))
        .unwrap();
    assert_eq!(
        dup_rx
            .nic
            .post_rx(&mut dup_q, &mut dup_rx.mem, rx_buffer(1)),
        Err(NetError::Stopped(NetAnomaly::UnknownToken(Token(88))))
    );
    assert!(dup_rx.nic.census());
    let mut dup_tx = rig(BASIC, 1, 4, 4);
    dup_tx
        .nic
        .transmit(&mut dup_q, &mut dup_tx.mem, frame_at(60))
        .unwrap();
    assert_eq!(
        dup_tx
            .nic
            .transmit(&mut dup_q, &mut dup_tx.mem, frame_at(60)),
        Err(NetError::Stopped(NetAnomaly::UnknownToken(Token(88))))
    );
    assert!(dup_tx.nic.census());
}

#[test]
fn drv04_late_completion_after_reset_frees_nothing() {
    // The peer holds a frame and a filled receive buffer when the device is
    // reset, and their completions arrive only afterwards. Queues keep
    // counting tokens across a reset (the `Queue` contract), so each late
    // event names no current slot: it is refused, and the slots it could
    // have freed stay with their owners until the next reset returns each
    // once.
    for late_tx in [true, false] {
        let mut r = rig(BASIC, 1, 4, 4);
        r.post(0..1);
        let old = r.send(0, &frame(1, 64));
        r.peer.drain_tx(&r.mem);
        r.peer.deliver(&mut r.mem, &frame(9, 60));
        let tx = r.peer.tx_used.pop_front().unwrap();
        let rx = r.peer.rx_used.pop_front().unwrap();
        let (mut buffers, mut frames) = (Vec::new(), Vec::new());
        r.nic.reset(|b| buffers.push(b), |id| frames.push(id));
        assert_eq!((buffers, frames), (vec![rx_buffer(0)], vec![old]));
        // The reset device forgets its chains; its queues keep counting.
        r.peer.rxq.pending.clear();
        r.peer.txq.pending.clear();
        r.post(1..2);
        let current = r.send(1, &frame(2, 64));
        let (token, got) = if late_tx {
            (tx.token, r.nic.complete_tx(tx).err())
        } else {
            (rx.token, r.nic.complete_rx(&r.mem, rx).err())
        };
        let want = NetError::Stopped(NetAnomaly::UnknownToken(token));
        assert_eq!(got, Some(want), "late tx {late_tx}");
        assert_eq!((r.nic.posted(), r.nic.sending()), (1, 1), "nothing freed");
        let (mut buffers, mut frames) = (Vec::new(), Vec::new());
        r.nic.reset(|b| buffers.push(b), |id| frames.push(id));
        assert_eq!((buffers, frames), (vec![rx_buffer(1)], vec![current]));
        assert!(r.nic.census());
    }
    // Control: a queue that restarted its tokens would hand the late
    // completion the current frame's token, and the driver could not tell.
    let mut r = rig(BASIC, 1, 4, 4);
    r.send(0, &frame(1, 64));
    r.peer.drain_tx(&r.mem);
    let late = r.peer.tx_used.pop_front().unwrap();
    r.nic.reset(|_| {}, |_| {});
    r.peer = Peer::new();
    let current = r.send(1, &frame(2, 64));
    assert_eq!(r.nic.complete_tx(late), Ok(current));
    // Device-writable RX buffers aliasing HEADER or overlapping a live in-flight RX buffer
    // must be refused before clearing headers or submitting to the queue.
    let mut alias = rig(BASIC, 1, 4, 4);
    assert_eq!(
        alias.nic.post_rx(
            &mut alias.peer.rxq,
            &mut alias.mem,
            Data {
                buffer: HEADER,
                offset: 0,
                len: RX_LEN,
            },
        ),
        Err(NetError::Range)
    );
    alias
        .nic
        .post_rx(&mut alias.peer.rxq, &mut alias.mem, rx_buffer(0))
        .unwrap();
    assert_eq!(
        alias
            .nic
            .post_rx(&mut alias.peer.rxq, &mut alias.mem, rx_buffer(0)),
        Err(NetError::Range)
    );
    assert_eq!(
        alias.nic.post_rx(
            &mut alias.peer.rxq,
            &mut alias.mem,
            Data {
                buffer: RX_POOL,
                offset: 16,
                len: RX_LEN,
            },
        ),
        Err(NetError::Range)
    );
    assert_eq!(alias.nic.posted(), 1);
    assert!(alias.nic.census());
}
