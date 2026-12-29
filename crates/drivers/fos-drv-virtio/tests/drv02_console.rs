//! `DRV.02` console and entropy cores: scenarios 19–22 of
//! `docs/spec/virtio.md` against peers that write only into the buffers the
//! driver posted and read only the bytes it framed. Simulated evidence about
//! the cores and the peers only.

use fos_drv_virtio::console::{
    CONSOLE_ACCEPTED, CONSOLE_F_EMERG_WRITE, CONSOLE_F_MULTIPORT, CONSOLE_F_SIZE, Console, Entropy,
    RNG_ACCEPTED, StreamAnomaly, StreamError, Uncredited, WriteId, select_console_features,
    select_rng_features,
};
use fos_drv_virtio::{
    Buffer, Completion, Data, Direction, F_VERSION_1, Queue, QueueError, Segment, Token,
};
use std::collections::BTreeMap;

const OUT: Buffer = Buffer(0);
const IN: Buffer = Buffer(1);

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

fn q() -> Q {
    Q {
        limit: 64,
        ..Q::default()
    }
}

/// A peer over plain memory: it fills the oldest posted buffer and reads
/// every write chain in submission order.
struct Peer {
    mem: Vec<Vec<u8>>,
    rxq: Q,
    txq: Q,
    output: Vec<u8>,
    violations: Vec<String>,
}

impl Peer {
    fn new() -> Self {
        Self {
            mem: vec![vec![0; 4096], vec![0xEE; 4096]],
            rxq: q(),
            txq: q(),
            output: Vec::new(),
            violations: Vec::new(),
        }
    }

    /// Fill the oldest posted buffer with `bytes`, claiming `written`.
    fn fill(&mut self, bytes: &[u8], written: u32) -> Completion {
        let (&token, chain) = self.rxq.pending.iter().next().expect("a posted buffer");
        let seg = chain[0];
        if chain.len() != 1 || seg.direction != Direction::DeviceWrite {
            self.violations.push(format!("bad receive chain {chain:?}"));
        }
        self.rxq.pending.remove(&token);
        let at = seg.offset as usize;
        let room = bytes.len().min(seg.len as usize);
        self.mem[seg.buffer.0 as usize][at..at + room].copy_from_slice(&bytes[..room]);
        Completion {
            token: Token(token),
            written,
        }
    }

    fn type_in(&mut self, bytes: &[u8]) -> Completion {
        self.fill(bytes, bytes.len() as u32)
    }

    /// Read every write chain in order and complete each with `written`.
    fn drain_tx(&mut self, written: u32) -> Vec<Completion> {
        let mut done = Vec::new();
        for (token, chain) in std::mem::take(&mut self.txq.pending) {
            if chain.len() != 1 || chain[0].direction != Direction::DeviceRead {
                self.violations.push(format!("bad write chain {chain:?}"));
                continue;
            }
            let seg = chain[0];
            let at = seg.offset as usize;
            let bytes = &self.mem[seg.buffer.0 as usize][at..at + seg.len as usize];
            self.output.extend_from_slice(bytes);
            done.push(Completion {
                token: Token(token),
                written,
            });
        }
        done
    }

    fn bytes(&self, data: Data) -> Vec<u8> {
        let at = data.offset as usize;
        self.mem[data.buffer.0 as usize][at..at + data.len as usize].to_vec()
    }

    fn stage(&mut self, at: u64, bytes: &[u8]) -> Data {
        let start = at as usize;
        self.mem[OUT.0 as usize][start..start + bytes.len()].copy_from_slice(bytes);
        Data {
            buffer: OUT,
            offset: at,
            len: bytes.len() as u32,
        }
    }
}

fn input(i: u64, len: u32) -> Data {
    Data {
        buffer: IN,
        offset: i * 64,
        len,
    }
}

const CONSOLE: u64 = F_VERSION_1 | CONSOLE_F_SIZE;

#[test]
fn drv02_console_round_trip() {
    assert_eq!(select_console_features(u64::MAX), Ok(CONSOLE_ACCEPTED));
    assert_eq!(
        select_console_features(!F_VERSION_1),
        Err(StreamError::Unsupported)
    );
    let chosen = select_console_features(u64::MAX).unwrap();
    assert_eq!(chosen & (CONSOLE_F_MULTIPORT | CONSOLE_F_EMERG_WRITE), 0);
    for refused in [CONSOLE_F_MULTIPORT, CONSOLE_F_EMERG_WRITE] {
        let got = Console::new(CONSOLE | refused, &[80, 0, 24, 0], 4, 4);
        assert_eq!(got.err(), Some(StreamError::Unsupported));
    }
    assert_eq!(
        Console::new(CONSOLE, &[80, 0, 24], 4, 4).err(),
        Some(StreamError::Config)
    );
    // Without SIZE nothing is read and nothing is reported.
    assert_eq!(Console::new(F_VERSION_1, &[], 4, 4).unwrap().size(), None);

    let mut c = Console::new(CONSOLE, &[80, 0, 24, 0, 0xFF], 4, 4).unwrap();
    assert_eq!(c.size(), Some((80, 24)));
    let mut p = Peer::new();
    for i in 0..3 {
        c.post(&mut p.rxq, input(i, 16)).unwrap();
    }
    let hello = p.stage(0, b"hello ");
    let world = p.stage(100, b"world\n");
    let ids = [
        c.write(&mut p.txq, hello).unwrap(),
        c.write(&mut p.txq, world).unwrap(),
    ];
    assert_eq!((c.posted(), c.writing()), (3, 2));
    let done = p.drain_tx(0);
    let got: Vec<WriteId> = done
        .into_iter()
        .map(|d| c.complete_tx(d).unwrap())
        .collect();
    assert_eq!(got, ids);
    assert_eq!(p.output, b"hello world\n");

    // Input fills posted buffers in order; each read is exactly what the peer
    // wrote, the empty read included, and nothing past it.
    let typed: [&[u8]; 3] = [b"ls -l\r", b"", b"0123456789abcdef"];
    for (i, bytes) in typed.iter().enumerate() {
        let done = p.type_in(bytes);
        let data = c.complete_rx(done).unwrap();
        assert_eq!(data, input(i as u64, bytes.len() as u32), "read {i}");
        assert_eq!(p.bytes(data), *bytes);
    }
    assert_eq!((c.posted(), c.writing()), (0, 0));
    assert!(c.census());
    assert_eq!(p.violations, Vec::<String>::new());
}

#[test]
fn drv02_entropy_is_exact_and_uncredited() {
    assert_eq!(select_rng_features(u64::MAX), Ok(RNG_ACCEPTED));
    assert_eq!(
        select_rng_features(!F_VERSION_1),
        Err(StreamError::Unsupported)
    );
    assert_eq!(
        Entropy::new(F_VERSION_1 | 1, 4).err(),
        Some(StreamError::Unsupported)
    );
    let mut e = Entropy::new(F_VERSION_1, 4).unwrap();
    let mut p = Peer::new();
    for i in 0..3 {
        e.request(&mut p.rxq, input(i, 32)).unwrap();
    }
    assert_eq!(e.pending(), 3);
    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37) ^ 0x5A).collect();
    for (i, fill) in [32usize, 7, 0].into_iter().enumerate() {
        let done = p.type_in(&seed[..fill]);
        let Uncredited(data) = e.complete(done).unwrap();
        assert_eq!(data, input(i as u64, fill as u32), "harvest {i}");
        assert_eq!(p.bytes(data), &seed[..fill]);
    }
    assert_eq!(e.pending(), 0);
    assert!(e.census());
}

#[test]
fn drv02_console_and_entropy_hostile_peers_stop() {
    type Case = (
        &'static str,
        fn(&mut Console, &mut Peer) -> StreamError,
        StreamAnomaly,
    );
    let cases: [Case; 4] = [
        (
            "unknown input token",
            |c, _| {
                c.complete_rx(Completion {
                    token: Token(99),
                    written: 1,
                })
                .unwrap_err()
            },
            StreamAnomaly::UnknownToken(Token(99)),
        ),
        (
            "overlong input",
            |c, p| c.complete_rx(p.fill(b"xy", 17)).unwrap_err(),
            StreamAnomaly::Overlong {
                written: 17,
                capacity: 16,
            },
        ),
        (
            "write claims bytes",
            |c, p| c.complete_tx(p.drain_tx(3)[0]).unwrap_err(),
            StreamAnomaly::TxWritten(3),
        ),
        (
            "unknown write token",
            |c, _| {
                c.complete_tx(Completion {
                    token: Token(77),
                    written: 0,
                })
                .unwrap_err()
            },
            StreamAnomaly::UnknownToken(Token(77)),
        ),
    ];
    for (name, inject, want) in cases {
        let mut c = Console::new(CONSOLE, &[80, 0, 24, 0], 4, 4).unwrap();
        let mut p = Peer::new();
        c.post(&mut p.rxq, input(0, 16)).unwrap();
        c.post(&mut p.rxq, input(1, 16)).unwrap();
        let line = p.stage(0, b"boot\n");
        let id = c.write(&mut p.txq, line).unwrap();
        assert_eq!(inject(&mut c, &mut p), StreamError::Stopped(want), "{name}");
        assert_eq!(c.stopped(), Some(want));
        // Nothing more is accepted until reset.
        assert_eq!(
            c.post(&mut p.rxq, input(2, 16)),
            Err(StreamError::Stopped(want))
        );
        assert_eq!(c.write(&mut p.txq, line), Err(StreamError::Stopped(want)));
        let ok = Completion {
            token: Token(1),
            written: 0,
        };
        assert_eq!(c.complete_rx(ok), Err(StreamError::Stopped(want)), "{name}");
        let write_done = Completion {
            token: Token(1),
            written: 0,
        };
        let got = c.complete_tx(write_done);
        assert_eq!(
            got,
            Err(StreamError::Stopped(want)),
            "{name}: no write completes"
        );
        // Both buffers come back exactly once, the anomalous one included.
        let (mut buffers, mut writes) = (Vec::new(), Vec::new());
        c.reset(|b| buffers.push(b), |w| writes.push(w));
        assert_eq!(buffers, vec![input(0, 16), input(1, 16)], "{name}");
        assert_eq!(writes, vec![id], "{name}: the write stays held until reset");
        c.reset(|_| panic!("no buffer twice"), |_| panic!("no write twice"));
        assert_eq!((c.stopped(), c.posted(), c.writing()), (None, 0, 0));
        // Exchange resumes on a fresh device.
        let mut fresh = Peer::new();
        c.post(&mut fresh.rxq, input(3, 16)).unwrap();
        let done = fresh.type_in(b"ok");
        assert_eq!(c.complete_rx(done).unwrap().len, 2);
        assert!(c.census());
    }

    let entropy_cases: [(&str, u32, u32, StreamAnomaly); 2] = [
        (
            "unknown request token",
            99,
            1,
            StreamAnomaly::UnknownToken(Token(99)),
        ),
        (
            "overlong harvest",
            1,
            33,
            StreamAnomaly::Overlong {
                written: 33,
                capacity: 32,
            },
        ),
    ];
    for (name, token, written, want) in entropy_cases {
        let mut e = Entropy::new(F_VERSION_1, 2).unwrap();
        let mut p = Peer::new();
        e.request(&mut p.rxq, input(0, 32)).unwrap();
        let done = Completion {
            token: Token(u64::from(token)),
            written,
        };
        assert_eq!(e.complete(done), Err(StreamError::Stopped(want)), "{name}");
        assert_eq!(
            e.request(&mut p.rxq, input(1, 32)),
            Err(StreamError::Stopped(want))
        );
        let mut back = Vec::new();
        e.reset(|b| back.push(b));
        assert_eq!(back, vec![input(0, 32)], "{name}");
        assert_eq!((e.stopped(), e.pending()), (None, 0));
    }
}

#[test]
fn drv02_console_and_entropy_refusals_change_nothing() {
    for (rx, tx) in [(0, 1), (1, 0), (65, 1), (1, 65)] {
        let got = Console::new(F_VERSION_1, &[], rx, tx);
        assert_eq!(got.err(), Some(StreamError::Range), "{rx}/{tx}");
    }
    assert_eq!(Entropy::new(F_VERSION_1, 0).err(), Some(StreamError::Range));
    let mut c = Console::new(F_VERSION_1, &[], 2, 1).unwrap();
    let mut p = Peer::new();
    let empty = input(0, 0);
    let wraps = Data {
        buffer: IN,
        offset: u64::MAX,
        len: 1,
    };
    for bad in [empty, wraps] {
        assert_eq!(c.post(&mut p.rxq, bad), Err(StreamError::Range));
        assert_eq!(c.write(&mut p.txq, bad), Err(StreamError::Range));
    }
    assert!(p.rxq.pending.is_empty() && p.txq.pending.is_empty());
    c.post(&mut p.rxq, input(0, 8)).unwrap();
    c.post(&mut p.rxq, input(1, 8)).unwrap();
    assert_eq!(c.post(&mut p.rxq, input(2, 8)), Err(StreamError::Busy));
    let line = p.stage(0, b"x");
    c.write(&mut p.txq, line).unwrap();
    assert_eq!(c.write(&mut p.txq, line), Err(StreamError::Busy));
    assert_eq!((p.rxq.pending.len(), p.txq.pending.len()), (2, 1));
    // A queue refusal leaves every slot free.
    let mut e = Entropy::new(F_VERSION_1, 2).unwrap();
    let mut full = Peer::new();
    full.rxq.limit = 0;
    let got = e.request(&mut full.rxq, input(0, 8));
    assert_eq!(got, Err(StreamError::Queue(QueueError::Full)));
    assert_eq!(e.pending(), 0);
    let mut c2 = Console::new(F_VERSION_1, &[], 2, 2).unwrap();
    full.txq.limit = 0;
    assert_eq!(
        c2.write(&mut full.txq, line),
        Err(StreamError::Queue(QueueError::Full))
    );
    assert_eq!(c2.writing(), 0);
    // Duplicate in-flight token from a misbehaving queue must stop Console/Entropy without
    // corrupting the slot census.
    struct DupQueue;
    impl Queue for DupQueue {
        fn submit(&mut self, _chain: &[Segment]) -> Result<Token, QueueError> {
            Ok(Token(42))
        }
    }
    let mut dup_q = DupQueue;
    let mut c_dup = Console::new(F_VERSION_1, &[], 4, 4).unwrap();
    c_dup.post(&mut dup_q, input(0, 8)).unwrap();
    assert_eq!(
        c_dup.post(&mut dup_q, input(1, 8)),
        Err(StreamError::Stopped(StreamAnomaly::UnknownToken(Token(42))))
    );
    assert!(c_dup.census());
    let mut c_tx_dup = Console::new(F_VERSION_1, &[], 4, 4).unwrap();
    c_tx_dup.write(&mut dup_q, line).unwrap();
    assert_eq!(
        c_tx_dup.write(&mut dup_q, line),
        Err(StreamError::Stopped(StreamAnomaly::UnknownToken(Token(42))))
    );
    assert!(c_tx_dup.census());
    let mut e_dup = Entropy::new(F_VERSION_1, 4).unwrap();
    e_dup.request(&mut dup_q, input(0, 8)).unwrap();
    assert_eq!(
        e_dup.request(&mut dup_q, input(1, 8)),
        Err(StreamError::Stopped(StreamAnomaly::UnknownToken(Token(42))))
    );
    assert!(e_dup.census());
    // Overlapping live inbound buffers must be refused before submitting to the queue.
    let mut c_alias = Console::new(F_VERSION_1, &[], 4, 4).unwrap();
    let mut p_alias = Peer::new();
    c_alias.post(&mut p_alias.rxq, input(0, 16)).unwrap();
    assert_eq!(
        c_alias.post(
            &mut p_alias.rxq,
            Data {
                buffer: IN,
                offset: 8,
                len: 16,
            },
        ),
        Err(StreamError::Range)
    );
    assert_eq!(c_alias.posted(), 1);
    let mut e_alias = Entropy::new(F_VERSION_1, 4).unwrap();
    e_alias.request(&mut p_alias.rxq, input(0, 32)).unwrap();
    assert_eq!(
        e_alias.request(&mut p_alias.rxq, input(0, 16)),
        Err(StreamError::Range)
    );
    assert_eq!(e_alias.pending(), 1);
    assert!(c_alias.census() && e_alias.census());
    assert!(c.census() && e.census() && c2.census());
    assert_eq!(p.violations, Vec::<String>::new());
}
