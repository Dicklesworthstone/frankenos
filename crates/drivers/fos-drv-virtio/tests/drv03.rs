//! `DRV.02`/`DRV.03` first lab increment: the scenarios of `docs/spec/virtio.md`
//! against a virtio-blk device model that parses every chain from the bytes the
//! driver wrote. Simulated evidence about the driver core and the model only.

use fos_drv_virtio::{
    ACCEPTED, Anomaly, BLK_F_BLK_SIZE, BLK_F_CONFIG_WCE, BLK_F_FLUSH, BLK_F_MQ, BLK_F_RO,
    BLK_F_SEG_MAX, BLK_F_SIZE_MAX, Buffer, CacheMode, Completion, Data, Direction, Disk, DiskError,
    DiskInfo, Done, F_EVENT_IDX, F_INDIRECT_DESC, F_RING_PACKED, F_VERSION_1, Kind, MemError,
    Memory, Outcome, Queue, QueueError, ReqId, S_IOERR, S_OK, S_UNSUPP, SECTOR, SLOT_BYTES,
    STATUS_OFFSET, Segment, T_FLUSH, T_GET_ID, T_IN, T_OUT, Token, select_features,
};
use std::collections::{BTreeMap, VecDeque};

const HEADER: Buffer = Buffer(0);
const DATA: Buffer = Buffer(1);
const SECTORS: u64 = 64;
const S: usize = SECTOR as usize;

struct Mem {
    bufs: Vec<Vec<u8>>,
}

impl Memory for Mem {
    fn write(&mut self, buffer: Buffer, offset: u64, bytes: &[u8]) -> Result<(), MemError> {
        let buf = self.bufs.get_mut(buffer.0 as usize).ok_or(MemError)?;
        let at = usize::try_from(offset).map_err(|_| MemError)?;
        buf.get_mut(at..at + bytes.len())
            .ok_or(MemError)?
            .copy_from_slice(bytes);
        Ok(())
    }

    fn read(&self, buffer: Buffer, offset: u64, out: &mut [u8]) -> Result<(), MemError> {
        let buf = self.bufs.get(buffer.0 as usize).ok_or(MemError)?;
        let at = usize::try_from(offset).map_err(|_| MemError)?;
        out.copy_from_slice(buf.get(at..at + out.len()).ok_or(MemError)?);
        Ok(())
    }
}

/// Device-side faults for the hostile-completion and durability scenarios.
#[derive(Clone, Copy, Default)]
struct Faults {
    skip_status: bool,
    bad_status: Option<u8>,
    written_delta: i64,
    ack_flush_without_commit: bool,
}

/// What happens to unflushed write-back sectors at a power cut.
#[derive(Clone, Copy)]
enum Cut {
    LoseAll,
    KeepAll,
    /// Keep sector `n` when bit `n % 64` of the mask is set: a sector-granular tear.
    Tear(u64),
}

struct Model {
    write_back: bool,
    read_only: bool,
    durable: Vec<u8>,
    cache: BTreeMap<u64, Vec<u8>>,
    pending: BTreeMap<u64, Vec<Segment>>,
    next: u64,
    used: VecDeque<Completion>,
    violations: Vec<String>,
    faults: Faults,
    capacity_limit: usize,
}

impl Queue for Model {
    fn submit(&mut self, chain: &[Segment]) -> Result<Token, QueueError> {
        if self.pending.len() >= self.capacity_limit {
            return Err(QueueError::Full);
        }
        let token = self.next;
        self.next += 1;
        self.pending.insert(token, chain.to_vec());
        Ok(Token(token))
    }
}

impl Model {
    fn new(write_back: bool, read_only: bool) -> Self {
        Self {
            write_back,
            read_only,
            durable: vec![0; SECTORS as usize * S],
            cache: BTreeMap::new(),
            pending: BTreeMap::new(),
            next: 100,
            used: VecDeque::new(),
            violations: Vec::new(),
            faults: Faults::default(),
            capacity_limit: 256,
        }
    }

    fn sector(&self, n: u64) -> Vec<u8> {
        self.cache.get(&n).cloned().unwrap_or_else(|| {
            let at = n as usize * S;
            self.durable[at..at + S].to_vec()
        })
    }

    fn violate(&mut self, what: String) {
        self.violations.push(what);
    }

    /// Process one pending chain the way a device does: from memory.
    fn serve(&mut self, mem: &mut Mem, token: Token) {
        let chain = self.pending.remove(&token.0).expect("pending chain");
        for seg in &chain {
            let buf_len = mem.bufs.get(seg.buffer.0 as usize).map_or(0, Vec::len) as u64;
            if seg.len == 0 || seg.offset + u64::from(seg.len) > buf_len {
                self.violate(format!("segment outside its buffer: {seg:?}"));
            }
        }
        let first_writable = chain
            .iter()
            .position(|s| s.direction == Direction::DeviceWrite)
            .unwrap_or(chain.len());
        if chain[first_writable..]
            .iter()
            .any(|s| s.direction == Direction::DeviceRead)
        {
            self.violate("readable segment after a writable one".into());
        }
        let (head, rest) = chain.split_first().expect("non-empty chain");
        let (status, data) = rest.split_last().expect("status segment");
        if head.len != 16 || head.direction != Direction::DeviceRead {
            self.violate(format!("bad header segment {head:?}"));
        }
        if status.len != 1 || status.direction != Direction::DeviceWrite {
            self.violate(format!("bad status segment {status:?}"));
        }
        if !self.violations.is_empty() {
            return;
        }
        let mut header = [0u8; 16];
        mem.read(head.buffer, head.offset, &mut header).unwrap();
        let kind = u32::from_le_bytes(header[..4].try_into().unwrap());
        let sector = u64::from_le_bytes(header[8..].try_into().unwrap());
        let data_len: u64 = data.iter().map(|d| u64::from(d.len)).sum();
        let in_range = data_len.is_multiple_of(SECTOR) && sector + data_len / SECTOR <= SECTORS;
        let mut written = 1u32;
        let code = match kind {
            T_IN if data.iter().all(|d| d.direction == Direction::DeviceWrite) && in_range => {
                let mut n = sector;
                let mut bytes = Vec::new();
                while (bytes.len() as u64) < data_len {
                    bytes.extend(self.sector(n));
                    n += 1;
                }
                let mut at = 0;
                for d in data {
                    mem.write(d.buffer, d.offset, &bytes[at..at + d.len as usize])
                        .unwrap();
                    at += d.len as usize;
                }
                written += data_len as u32;
                S_OK
            }
            T_OUT if data.iter().all(|d| d.direction == Direction::DeviceRead) && in_range => {
                if self.read_only {
                    S_IOERR
                } else {
                    let mut bytes = Vec::new();
                    for d in data {
                        let mut part = vec![0; d.len as usize];
                        mem.read(d.buffer, d.offset, &mut part).unwrap();
                        bytes.extend(part);
                    }
                    for (i, chunk) in bytes.chunks(S).enumerate() {
                        let n = sector + i as u64;
                        if self.write_back {
                            self.cache.insert(n, chunk.to_vec());
                        } else {
                            let at = n as usize * S;
                            self.durable[at..at + S].copy_from_slice(chunk);
                        }
                    }
                    S_OK
                }
            }
            T_FLUSH if data.is_empty() && sector == 0 => {
                if !self.faults.ack_flush_without_commit {
                    for (n, bytes) in std::mem::take(&mut self.cache) {
                        let at = n as usize * S;
                        self.durable[at..at + S].copy_from_slice(&bytes);
                    }
                }
                S_OK
            }
            T_GET_ID if data.len() == 1 && data[0].len == 20 => {
                mem.write(data[0].buffer, data[0].offset, b"frankenos-model-0001")
                    .unwrap();
                written += 20;
                S_OK
            }
            T_IN | T_OUT | T_FLUSH | T_GET_ID => {
                if kind == T_IN {
                    written += data_len as u32;
                }
                S_IOERR
            }
            _ => S_UNSUPP,
        };
        if !self.faults.skip_status {
            let byte = self.faults.bad_status.unwrap_or(code);
            mem.write(status.buffer, status.offset, &[byte]).unwrap();
        }
        let written = i64::from(written) + self.faults.written_delta;
        self.used.push_back(Completion {
            token,
            written: written.max(0) as u32,
        });
    }

    fn serve_all(&mut self, mem: &mut Mem) {
        let tokens: Vec<_> = self.pending.keys().copied().collect();
        for t in tokens {
            self.serve(mem, Token(t));
        }
    }

    fn power_cut(&mut self, cut: Cut) {
        for (n, bytes) in std::mem::take(&mut self.cache) {
            let keep = match cut {
                Cut::LoseAll => false,
                Cut::KeepAll => true,
                Cut::Tear(mask) => mask >> (n % 64) & 1 == 1,
            };
            if keep {
                let at = n as usize * S;
                self.durable[at..at + S].copy_from_slice(&bytes);
            }
        }
    }
}

fn config(capacity: u64, blk_size: u32, writeback: u8) -> Vec<u8> {
    let mut c = vec![0u8; 40];
    c[..8].copy_from_slice(&capacity.to_le_bytes());
    c[8..12].copy_from_slice(&4096u32.to_le_bytes());
    c[12..16].copy_from_slice(&4u32.to_le_bytes());
    c[20..24].copy_from_slice(&blk_size.to_le_bytes());
    c[32] = writeback;
    c
}

struct Rig {
    disk: Disk,
    model: Model,
    mem: Mem,
}

fn rig(features: u64, slots: usize) -> Rig {
    let write_back = features & BLK_F_FLUSH != 0;
    let info = DiskInfo::new(features, &config(SECTORS, 512, u8::from(write_back))).unwrap();
    Rig {
        disk: Disk::new(info, HEADER, slots).unwrap(),
        model: Model::new(write_back, features & BLK_F_RO != 0),
        mem: Mem {
            bufs: vec![vec![0; slots * SLOT_BYTES as usize], vec![0; 64 * S]],
        },
    }
}

const BASIC: u64 = F_VERSION_1 | BLK_F_FLUSH | BLK_F_SEG_MAX | BLK_F_SIZE_MAX;

fn data(offset: usize, sectors: usize) -> Data {
    Data {
        buffer: DATA,
        offset: offset as u64,
        len: (sectors * S) as u32,
    }
}

impl Rig {
    fn write(&mut self, sector: u64, offset: usize, bytes: &[u8]) -> ReqId {
        self.mem.write(DATA, offset as u64, bytes).unwrap();
        let d = data(offset, bytes.len() / S);
        self.disk
            .write(&mut self.model, &mut self.mem, sector, &[d])
            .unwrap()
    }

    fn finish(&mut self) -> Vec<Done> {
        self.model.serve_all(&mut self.mem);
        let mut out = Vec::new();
        while let Some(c) = self.model.used.pop_front() {
            out.push(self.disk.complete(&self.mem, c).unwrap());
        }
        assert!(self.disk.census());
        assert_eq!(self.model.violations, Vec::<String>::new());
        out
    }

    fn read_back(&mut self, sector: u64, sectors: usize) -> Vec<u8> {
        let d = data(32 * S, sectors);
        self.disk
            .read(&mut self.model, &mut self.mem, sector, &[d])
            .unwrap();
        let done = self.finish();
        assert_eq!(done[0].outcome, Outcome::Ok);
        self.mem.bufs[1][32 * S..(32 + sectors) * S].to_vec()
    }
}

fn pattern(tag: u8, sectors: usize) -> Vec<u8> {
    (0..sectors * S)
        .map(|i| tag.wrapping_mul(31).wrapping_add(i as u8))
        .collect()
}

#[test]
fn drv03_feature_selection_and_durability_report() {
    assert_eq!(select_features(u64::MAX), Ok(ACCEPTED));
    assert_eq!(select_features(!F_VERSION_1), Err(DiskError::Unsupported));
    let chosen = select_features(u64::MAX).unwrap();
    for masked in [F_RING_PACKED, F_INDIRECT_DESC, F_EVENT_IDX, BLK_F_MQ] {
        assert_eq!(chosen & masked, 0);
    }
    // Seeded: a selection that keeps packed rings is refused downstream.
    let packed = chosen | F_RING_PACKED;
    assert_eq!(
        DiskInfo::new(packed, &config(8, 512, 0)).unwrap_err(),
        DiskError::Unsupported
    );

    // Cache mode from negotiated bits only (virtio 1.2 §5.2.6).
    let mode = |features: u64, writeback: u8| {
        DiskInfo::new(F_VERSION_1 | features, &config(8, 512, writeback))
            .map(|i| (i.cache, i.flush))
    };
    assert_eq!(mode(0, 1), Ok((CacheMode::WriteThrough, false)));
    assert_eq!(mode(BLK_F_FLUSH, 0), Ok((CacheMode::WriteBack, true)));
    assert_eq!(
        mode(BLK_F_FLUSH | BLK_F_CONFIG_WCE, 0),
        Ok((CacheMode::WriteThrough, true))
    );
    assert_eq!(
        mode(BLK_F_FLUSH | BLK_F_CONFIG_WCE, 1),
        Ok((CacheMode::WriteBack, true))
    );
    assert_eq!(mode(BLK_F_CONFIG_WCE, 2), Err(DiskError::Config));
    let info = DiskInfo::new(F_VERSION_1 | BLK_F_BLK_SIZE, &config(8, 4096, 0)).unwrap();
    assert_eq!(
        (info.capacity, info.block, info.fua, info.atomic_unit),
        (8, 4096, false, None)
    );
    for bad in [256, 3000, 1 << 17] {
        let got = DiskInfo::new(F_VERSION_1 | BLK_F_BLK_SIZE, &config(8, bad, 0));
        assert_eq!(got, Err(DiskError::Config), "{bad}");
    }
    assert_eq!(
        DiskInfo::new(F_VERSION_1 | BLK_F_CONFIG_WCE, &config(8, 512, 0)[..32]),
        Err(DiskError::Config)
    );

    // Flush is refused when the device does not offer it.
    let mut r = rig(F_VERSION_1, 4);
    assert_eq!(
        r.disk.flush(&mut r.model, &mut r.mem),
        Err(DiskError::Unsupported)
    );
}

#[test]
fn drv03_round_trip_frames_header_data_status() {
    for features in [F_VERSION_1, BASIC] {
        let mut r = rig(features, 4);
        let a = pattern(1, 3);
        r.write(5, 0, &a);
        // Two segments for one request.
        let b = pattern(2, 2);
        r.mem.write(DATA, 8 * S as u64, &b).unwrap();
        let split = [data(8 * S, 1), data(9 * S, 1)];
        r.disk.write(&mut r.model, &mut r.mem, 20, &split).unwrap();
        let done = r.finish();
        assert!(
            done.iter()
                .all(|d| d.outcome == Outcome::Ok && d.kind == Kind::Write)
        );
        assert_eq!(r.read_back(5, 3), a);
        assert_eq!(r.read_back(20, 2), b);
        if features & BLK_F_FLUSH != 0 {
            r.disk.flush(&mut r.model, &mut r.mem).unwrap();
            assert_eq!(r.finish()[0].kind, Kind::Flush);
        }
        let id = data(40 * S, 0);
        let id = Data { len: 20, ..id };
        r.disk.identify(&mut r.model, &mut r.mem, id).unwrap();
        assert_eq!(r.finish()[0].outcome, Outcome::Ok);
        assert_eq!(&r.mem.bufs[1][40 * S..40 * S + 20], b"frankenos-model-0001");
    }
}

#[test]
fn drv03_out_of_order_completion_reaches_each_request() {
    let mut r = rig(BASIC, 3);
    let reqs: Vec<_> = (0..3)
        .map(|i| r.write(i * 4, i as usize * 4 * S, &pattern(i as u8, 4)))
        .collect();
    // A fourth request waits for a slot.
    let extra = data(20 * S, 1);
    assert_eq!(
        r.disk.read(&mut r.model, &mut r.mem, 0, &[extra]),
        Err(DiskError::Busy)
    );
    let tokens: Vec<_> = r.model.pending.keys().rev().copied().collect();
    let mut seen = Vec::new();
    for (i, t) in tokens.into_iter().enumerate() {
        r.model.serve(&mut r.mem, Token(t));
        let c = r.model.used.pop_front().unwrap();
        let done = r.disk.complete(&r.mem, c).unwrap();
        seen.push(done.req);
        assert_eq!(r.disk.in_flight(), 2 - i);
        assert!(r.disk.census());
    }
    seen.reverse();
    assert_eq!(seen, reqs);
    for i in 0..3u64 {
        assert_eq!(r.read_back(i * 4, 4), pattern(i as u8, 4));
    }
}

#[test]
fn drv03_hostile_completions_stop_the_disk() {
    type Hostile = (&'static str, fn(&mut Rig), fn(Anomaly) -> bool);
    let cases: [Hostile; 7] = [
        (
            "unknown token",
            |r| {
                r.model.used.push_back(Completion {
                    token: Token(7),
                    written: 1,
                })
            },
            |a| a == Anomaly::UnknownToken(Token(7)),
        ),
        (
            "duplicate",
            |r| {
                r.model.serve_all(&mut r.mem);
                let c = *r.model.used.front().unwrap();
                r.model.used.push_back(c);
            },
            |a| matches!(a, Anomaly::UnknownToken(_)),
        ),
        (
            "zero length",
            |r| r.model.faults.written_delta = -1_000_000,
            |a| a == Anomaly::ShortLength { written: 0 },
        ),
        (
            "short read",
            |r| r.model.faults.written_delta = -1,
            |a| matches!(a, Anomaly::ShortRead { .. }),
        ),
        (
            "overlong",
            |r| r.model.faults.written_delta = 4,
            |a| matches!(a, Anomaly::Overlong { .. }),
        ),
        (
            "status never written",
            |r| r.model.faults.skip_status = true,
            |a| a == Anomaly::Unwritten,
        ),
        (
            "status out of range",
            |r| r.model.faults.bad_status = Some(7),
            |a| a == Anomaly::BadStatus(7),
        ),
    ];
    for (name, inject, expect) in cases {
        let mut r = rig(BASIC, 4);
        r.write(0, 0, &pattern(9, 1));
        r.finish();
        let first = r
            .disk
            .read(&mut r.model, &mut r.mem, 0, &[data(4 * S, 1)])
            .unwrap();
        inject(&mut r);
        r.model.serve_all(&mut r.mem);
        let mut stopped = None;
        while let Some(c) = r.model.used.pop_front() {
            if let Err(DiskError::Stopped(a)) = r.disk.complete(&r.mem, c) {
                stopped = Some(a);
                break;
            }
        }
        let anomaly = stopped.unwrap_or_else(|| panic!("{name}: accepted"));
        assert!(expect(anomaly), "{name}: {anomaly:?}");
        assert_eq!(r.disk.stopped(), Some(anomaly));
        // Nothing more is accepted until reset.
        let again = r.disk.read(&mut r.model, &mut r.mem, 0, &[data(4 * S, 1)]);
        assert_eq!(again, Err(DiskError::Stopped(anomaly)), "{name}");
        let mut abandoned = Vec::new();
        r.disk.reset(|req, kind| abandoned.push((req, kind)));
        // The anomalous request keeps its slot until reset; a duplicate
        // arrives after its request already completed.
        let held = if name == "duplicate" {
            vec![]
        } else {
            vec![(first, Kind::Read)]
        };
        assert_eq!(abandoned, held, "{name}");
        assert_eq!((r.disk.in_flight(), r.disk.stopped()), (0, None));
        r.model = Model::new(true, false);
        assert!(
            r.disk
                .read(&mut r.model, &mut r.mem, 0, &[data(4 * S, 1)])
                .is_ok()
        );
    }
}

#[test]
fn drv03_flush_bounds_what_a_power_cut_loses() {
    let a = pattern(1, 4);
    let b = pattern(2, 2);
    // Each sector after the cut holds its flushed value or a later write.
    let oracle = |m: &Model| {
        (0..4u64).all(|n| {
            let got = m.sector(n);
            let flushed = &a[n as usize * S..(n as usize + 1) * S];
            let later = (n < 2).then(|| &b[n as usize * S..(n as usize + 1) * S]);
            got == flushed || Some(got.as_slice()) == later
        })
    };
    for cut in [Cut::LoseAll, Cut::KeepAll, Cut::Tear(0b01), Cut::Tear(0b10)] {
        let mut r = rig(BASIC, 4);
        assert_eq!(r.disk.info().cache, CacheMode::WriteBack);
        r.write(0, 0, &a);
        r.finish();
        r.disk.flush(&mut r.model, &mut r.mem).unwrap();
        r.finish();
        r.write(0, 8 * S, &b);
        r.finish();
        r.model.power_cut(cut);
        assert!(oracle(&r.model));
    }
    // Seeded: a flush acknowledged without commit fails the durable prefix.
    let mut r = rig(BASIC, 4);
    r.model.faults.ack_flush_without_commit = true;
    r.write(0, 0, &a);
    r.finish();
    r.disk.flush(&mut r.model, &mut r.mem).unwrap();
    r.finish();
    r.model.power_cut(Cut::LoseAll);
    assert!(!oracle(&r.model));
    // A write-through device keeps every completed write.
    let mut r = rig(F_VERSION_1, 4);
    assert_eq!(r.disk.info().cache, CacheMode::WriteThrough);
    r.write(0, 0, &a);
    r.finish();
    r.model.power_cut(Cut::LoseAll);
    assert_eq!(r.read_back(0, 4), a);
}

#[test]
fn drv03_refusals_change_nothing() {
    let mut r = rig(BASIC, 2);
    let before = (r.disk.in_flight(), r.model.pending.len());
    let refusals: [(u64, Vec<Data>, DiskError); 6] = [
        (SECTORS - 1, vec![data(0, 2)], DiskError::Range),
        (u64::MAX, vec![data(0, 1)], DiskError::Range),
        (
            0,
            vec![Data {
                len: 100,
                ..data(0, 1)
            }],
            DiskError::Range,
        ),
        (0, vec![], DiskError::Range),
        (0, vec![data(0, 1); 5], DiskError::Range), // over seg_max 4
        (0, vec![data(0, 9)], DiskError::Range),    // over size_max 4 KiB, inside capacity
    ];
    for (sector, d, err) in refusals {
        assert_eq!(r.disk.read(&mut r.model, &mut r.mem, sector, &d), Err(err));
        assert_eq!(r.disk.write(&mut r.model, &mut r.mem, sector, &d), Err(err));
        assert_eq!((r.disk.in_flight(), r.model.pending.len()), before);
    }
    // A read-only device refuses writes before any framing.
    let mut ro = rig(F_VERSION_1 | BLK_F_RO, 2);
    let got = ro.disk.write(&mut ro.model, &mut ro.mem, 0, &[data(0, 1)]);
    assert_eq!(got, Err(DiskError::ReadOnly));
    assert!(ro.model.pending.is_empty());
    // A queue refusal leaves the slot free.
    r.model.capacity_limit = 0;
    let got = r.disk.read(&mut r.model, &mut r.mem, 0, &[data(0, 1)]);
    assert_eq!(got, Err(DiskError::Queue(QueueError::Full)));
    assert_eq!(r.disk.in_flight(), 0);
    assert!(r.disk.census());
    // The header and status bytes the device sees are the ones framed.
    r.model.capacity_limit = 8;
    r.disk
        .read(&mut r.model, &mut r.mem, 3, &[data(0, 1)])
        .unwrap();
    let chain = r.model.pending.values().next().unwrap().clone();
    let mut header = [0u8; 16];
    r.mem.read(HEADER, chain[0].offset, &mut header).unwrap();
    assert_eq!(u32::from_le_bytes(header[..4].try_into().unwrap()), T_IN);
    assert_eq!(u64::from_le_bytes(header[8..].try_into().unwrap()), 3);
    assert_eq!(chain[2].offset, chain[0].offset + STATUS_OFFSET);
    let mut status = [0u8];
    r.mem.read(HEADER, chain[2].offset, &mut status).unwrap();
    assert_eq!(status[0], fos_drv_virtio::STATUS_SENTINEL);
    // Regression: `identify` rejects offset+len overflow before framing or submission.
    let bad_id = Data {
        buffer: DATA,
        offset: u64::MAX - 5,
        len: fos_drv_virtio::ID_LEN,
    };
    assert_eq!(
        r.disk.identify(&mut r.model, &mut r.mem, bad_id),
        Err(DiskError::Range)
    );
    assert_eq!(r.disk.in_flight(), 1);
    // Quarantine (`DiskError::Stopped`) must take precedence over `ReadOnly`, `Unsupported`, and
    // `Range` on every submission method until `reset`.
    let mut stopped = rig(F_VERSION_1 | BLK_F_RO, 2);
    let rogue = Completion {
        token: Token(999),
        written: 1,
    };
    let expected = DiskError::Stopped(Anomaly::UnknownToken(Token(999)));
    assert_eq!(stopped.disk.complete(&stopped.mem, rogue), Err(expected));
    assert_eq!(
        stopped
            .disk
            .write(&mut stopped.model, &mut stopped.mem, 0, &[data(0, 1)]),
        Err(expected)
    );
    assert_eq!(
        stopped.disk.flush(&mut stopped.model, &mut stopped.mem),
        Err(expected)
    );
    assert_eq!(
        stopped.disk.identify(
            &mut stopped.model,
            &mut stopped.mem,
            Data {
                buffer: DATA,
                offset: 0,
                len: 0,
            }
        ),
        Err(expected)
    );
    assert_eq!(
        stopped
            .disk
            .read(&mut stopped.model, &mut stopped.mem, SECTORS, &[data(0, 1)]),
        Err(expected)
    );
    // Direct construction of invalid DiskInfo (bypassing DiskInfo::new) must fail closed in Disk::new.
    let valid_info = DiskInfo::new(F_VERSION_1, &config(SECTORS, 512, 0)).unwrap();
    for bad_info in [
        DiskInfo {
            block: 0,
            ..valid_info
        },
        DiskInfo {
            block: 3000,
            ..valid_info
        },
        DiskInfo {
            size_max: Some(0),
            ..valid_info
        },
        DiskInfo {
            seg_max: Some(0),
            ..valid_info
        },
    ] {
        assert_eq!(
            Disk::new(bad_info, HEADER, 2).err(),
            Some(DiskError::Config)
        );
    }
    // A queue returning a duplicate live token must quarantine Disk while keeping census intact.
    struct DupQueue;
    impl Queue for DupQueue {
        fn submit(&mut self, _chain: &[Segment]) -> Result<Token, QueueError> {
            Ok(Token(77))
        }
    }
    let mut dup_disk = Disk::new(valid_info, HEADER, 4).unwrap();
    let mut dup_mem = Mem {
        bufs: vec![vec![0; 4 * SLOT_BYTES as usize], vec![0; 4 * S]],
    };
    let mut dup_q = DupQueue;
    dup_disk
        .read(&mut dup_q, &mut dup_mem, 0, &[data(0, 1)])
        .unwrap();
    assert_eq!(
        dup_disk.read(&mut dup_q, &mut dup_mem, 1, &[data(S, 1)]),
        Err(DiskError::Stopped(Anomaly::UnknownToken(Token(77))))
    );
    // Device-writable reads/identify aliasing the private header buffer or overlapping
    // read segments must be refused before writing headers or submitting to the queue.
    let mut alias_disk = Disk::new(valid_info, HEADER, 4).unwrap();
    let mut alias_mem = Mem {
        bufs: vec![vec![0; 4 * SLOT_BYTES as usize], vec![0; 4 * S]],
    };
    let mut alias_q = Model::new(true, false);
    assert_eq!(
        alias_disk.identify(
            &mut alias_q,
            &mut alias_mem,
            Data {
                buffer: HEADER,
                offset: 0,
                len: fos_drv_virtio::ID_LEN,
            },
        ),
        Err(DiskError::Range)
    );
    assert_eq!(
        alias_disk.read(
            &mut alias_q,
            &mut alias_mem,
            0,
            &[Data {
                buffer: HEADER,
                offset: 0,
                len: S as u32,
            }],
        ),
        Err(DiskError::Range)
    );
    assert_eq!(
        alias_disk.read(
            &mut alias_q,
            &mut alias_mem,
            0,
            &[
                Data {
                    buffer: DATA,
                    offset: 0,
                    len: 256,
                },
                Data {
                    buffer: DATA,
                    offset: 128,
                    len: 256,
                },
            ],
        ),
        Err(DiskError::Range)
    );
    assert_eq!(alias_disk.in_flight(), 0);
    assert!(alias_disk.census());
    assert!(dup_disk.census());
}
