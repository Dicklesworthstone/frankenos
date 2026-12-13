//! The same caller and expectations run against both resource implementations.
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::net::{TcpListener, TcpStream};
use std::os::unix::{fs::OpenOptionsExt, net::UnixDatagram};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use fos_lab::{Simulated, services as sim};
use fos_seam::{
    Backend, Clock, Entropy, Evidence, Exit, Failure, Ipc, Message, Network, Pending, Process,
    Request, Storage, Submit, check_clock,
};
use fos_seam_hosted as host;
use host::Hosted;

const WAIT: Duration = Duration::from_secs(5);

#[test]
fn lab_polls_never_execute_a_pending_write() {
    let mut b = sim::Services::new(1);
    let file = sim::File::default();
    let cx = Request::new(1);
    let ticket = sim::LabTurn.submit(&mut b, &cx, |b, cx| b.write_at(cx, &file, 0, &[7]));
    let mut ticket = ticket.try_complete().err().unwrap();
    cx.cancel();
    ticket.run();
    ticket.run();
    let result = ticket.try_complete().ok().unwrap();
    assert_eq!(result.value(), &Err(Failure::Cancelled));
    assert_eq!(
        b.read_at(&Request::new(1), &file, 0, &mut [0]).value(),
        &Ok(0)
    );
}

#[test]
fn host_poll_is_pending_until_a_real_reply_arrives() {
    let mut b = host::Host::new().unwrap();
    // The first primitive also checks cancellation, so a typed error alone
    // would miss a callback that already started doing work.
    let cancelled = Request::new(0);
    cancelled.cancel();
    let mut entered = false;
    std::thread::scope(|scope| {
        let job = scope.submit(&mut b, &cancelled, |b, cx| {
            entered = true;
            b.fill(cx, &mut [])
        });
        let result = job.try_complete().ok().expect("immediate refusal");
        assert_eq!(result.value(), &Err(Failure::Cancelled));
    });
    assert!(!entered, "cancelled host callback ran before dispatch");

    let (endpoint, peer) = socket_pair();
    let cx = Request::new(FRAME.len());
    std::thread::scope(|scope| {
        let job = scope.submit(&mut b, &cx, move |b, cx| b.call(cx, &endpoint, FRAME));
        let mut request = [0; 17];
        assert_eq!(peer.recv(&mut request).unwrap(), FRAME.len());
        assert_eq!(&request[..16], &FRAME);
        let job = job.try_complete().err().unwrap();
        cx.cancel();
        assert_eq!(peer.send(&REPLY).unwrap(), REPLY.len());
        assert_eq!(wait_for_host(job).value(), &Ok(REPLY));
    });
}

fn wait_for_host<T>(mut job: host::InFlight<'_, T>) -> Evidence<Hosted, Result<T, Failure>> {
    let start = Instant::now();
    loop {
        match job.try_complete() {
            Ok(done) => return done,
            Err(pending) => job = pending,
        }
        assert!(start.elapsed() < WAIT);
        std::thread::yield_now();
    }
}

const FRAME: Message = *b"0123456789abcdef";
const REPLY: Message = *b"fedcba9876543210";
const EXPECTED: &[u8] = b"\0\0abXYefgh";

struct Resources<B: Storage + Network + Process + Ipc> {
    file: B::File,
    pair: (B::Connection, B::Connection),
    child: B::Child,
    endpoint: B::Endpoint,
}

fn exchange<B: Network<Cx = Request>>(
    backend: &mut B,
    tx: &B::Connection,
    rx: &B::Connection,
    bytes: Message,
) {
    let cx = Request::new(32);
    let mut remaining = &bytes[..];
    while !remaining.is_empty() {
        let n = *backend.send(&cx, tx, remaining).value().as_ref().unwrap();
        assert!((1..=remaining.len()).contains(&n));
        remaining = &remaining[n..];
    }
    let mut output = [0; 16];
    let mut remaining = &mut output[..];
    while !remaining.is_empty() {
        let limit = remaining.len().min(3);
        let n = *backend
            .receive(&cx, rx, &mut remaining[..limit])
            .value()
            .as_ref()
            .unwrap();
        assert!((1..=limit).contains(&n));
        remaining = &mut remaining[n..];
    }
    assert_eq!(output, bytes);
}

fn contracts<O, B>(
    b: &mut B,
    r: &Resources<B>,
    tick: impl FnMut(&mut B),
    finish: impl FnOnce(&mut B, &B::Child),
) where
    B: Backend<Origin = O, Cx = Request>
        + Clock
        + Entropy
        + Storage
        + Network
        + Process<Outcome = Exit>
        + Ipc<Frame = Message>,
{
    assert_eq!(check_clock(b, tick), Ok(()));
    let cx = Request::new(32);
    let cancelled = Request::new(0);
    cancelled.cancel();
    let small = Request::new(1);
    let mut out = [0x73; 32];
    let (tx, rx) = &r.pair;
    for (refused, error) in [
        (&cancelled, Failure::Cancelled),
        (&small, Failure::Exhausted),
    ] {
        assert_eq!(
            b.fill(refused, &mut out).value().as_ref().unwrap_err(),
            &error
        );
        assert_eq!(
            b.read_at(refused, &r.file, 0, &mut out)
                .value()
                .as_ref()
                .unwrap_err(),
            &error
        );
        assert_eq!(
            b.write_at(refused, &r.file, 0, b"bad")
                .value()
                .as_ref()
                .unwrap_err(),
            &error
        );
        assert_eq!(
            b.send(refused, tx, b"bad").value().as_ref().unwrap_err(),
            &error
        );
        assert_eq!(
            b.receive(refused, rx, &mut out)
                .value()
                .as_ref()
                .unwrap_err(),
            &error
        );
        assert_eq!(
            b.call(refused, &r.endpoint, FRAME)
                .value()
                .as_ref()
                .unwrap_err(),
            &error
        );
        assert_eq!(out, [0x73; 32]);
    }
    assert_eq!(
        b.sync(&cancelled, &r.file).value(),
        &Err(Failure::Cancelled)
    );
    assert_eq!(
        b.poll_exit(&cancelled, &r.child).value(),
        &Err(Failure::Cancelled)
    );

    let filled: Evidence<O, _> = b.fill(&cx, &mut out);
    assert_eq!(filled.value(), &Ok(()));
    assert_ne!(out, [0x73; 32]);
    assert_eq!(b.write_at(&cx, &r.file, 2, b"abcdefgh").value(), &Ok(8));
    assert_eq!(b.write_at(&cx, &r.file, 4, b"XY").value(), &Ok(2));
    assert_eq!(b.sync(&cx, &r.file).value(), &Ok(()));
    let mut read = [0xcc; 11];
    assert_eq!(b.read_at(&cx, &r.file, 0, &mut read).value(), &Ok(10));
    assert_eq!(&read[..10], EXPECTED);
    assert_eq!(read[10], 0xcc);
    assert_eq!(b.read_at(&cx, &r.file, 10, &mut read).value(), &Ok(0));

    exchange(b, tx, rx, FRAME);
    exchange(b, rx, tx, REPLY);
    assert_eq!(b.poll_exit(&cx, &r.child).value(), &Ok(None));
    finish(b, &r.child);
    for _ in 0..2 {
        assert_eq!(b.poll_exit(&cx, &r.child).value(), &Ok(Some(Exit::Code(0))));
    }
    assert_eq!(b.call(&cx, &r.endpoint, FRAME).value(), &Ok(REPLY));
    assert_eq!(
        b.call(&cx, &r.endpoint, FRAME).value(),
        &Err(Failure::Denied)
    );
}

#[test]
fn simulated_six_families_and_crash() {
    let mut b = sim::Services::new(42);
    let r = Resources::<sim::Services> {
        file: sim::File::default(),
        pair: sim::Stream::pair(),
        child: sim::Child::default(),
        endpoint: sim::Endpoint::new(|mut frame| {
            frame.reverse();
            Some(frame)
        }),
    };
    contracts::<Simulated, _>(
        &mut b,
        &r,
        |b| b.advance().unwrap(),
        |_, child| child.finish(Exit::Code(0)).unwrap(),
    );
    let cx = Request::new(32);
    assert_eq!(b.write_at(&cx, &r.file, 0, b"lost").value(), &Ok(4));
    cx.cancel();
    assert_eq!(b.sync(&cx, &r.file).value(), &Err(Failure::Cancelled));
    r.file.crash();
    let mut bytes = [0; 10];
    assert_eq!(
        b.read_at(&Request::new(10), &r.file, 0, &mut bytes).value(),
        &Ok(10)
    );
    assert_eq!(bytes, EXPECTED);
}

#[test]
fn simulated_entropy_replays_across_chunk_boundaries_and_refusals() {
    let mut a = sim::Services::new(4);
    let mut b = sim::Services::new(4);
    let mut x = [1; 32];
    let mut y = [2; 32];
    let cx = Request::new(32);
    assert_eq!(a.fill(&cx, &mut x).value(), &Ok(()));
    assert_eq!(
        b.fill(&Request::new(0), &mut y).value(),
        &Err(Failure::Exhausted)
    );
    for chunk in y.chunks_mut(5) {
        assert_eq!(b.fill(&cx, chunk).value(), &Ok(()));
    }
    assert_eq!(x, y);
}

#[test]
fn simulated_reply_loss_consumes_the_endpoint() {
    let mut b = sim::Services::new(7);
    let cx = Request::new(16);
    let endpoint = sim::Endpoint::new(|_| None);
    assert_eq!(
        b.call(&cx, &endpoint, FRAME).value(),
        &Err(Failure::Unknown)
    );
    assert_eq!(b.call(&cx, &endpoint, FRAME).value(), &Err(Failure::Denied));
}

struct Reap<'a>(&'a RefCell<Child>);

impl Drop for Reap<'_> {
    fn drop(&mut self) {
        // wait closes the parent's stdin pipe, releasing cat even on assertion failure.
        let _ = self.0.borrow_mut().wait();
    }
}

fn socket_pair() -> (host::Endpoint, UnixDatagram) {
    let (client, peer) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    peer.set_write_timeout(Some(WAIT)).unwrap();
    (host::Endpoint::new(client, WAIT).unwrap(), peer)
}

#[test]
fn hosted_six_families_and_file_reopen() {
    let mut b = host::Host::new().unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "fos-{}-{}",
        std::process::id(),
        now.as_nanos()
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let a = TcpStream::connect_timeout(&listener.local_addr().unwrap(), WAIT).unwrap();
    let (other, addr) = listener.accept().unwrap();
    assert_eq!(addr, a.local_addr().unwrap());
    let pair = (
        host::Stream::new(a, WAIT).unwrap(),
        host::Stream::new(other, WAIT).unwrap(),
    );
    let (endpoint, peer) = socket_pair();
    let child = RefCell::new(
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let r = Resources::<host::Host> {
        file,
        pair,
        child,
        endpoint,
    };
    let _cleanup = Reap(&r.child);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut request = [0; 17];
            assert_eq!(peer.recv(&mut request).unwrap(), FRAME.len());
            assert_eq!(request[..16], FRAME);
            assert_eq!(peer.send(&REPLY).unwrap(), REPLY.len());
        });
        contracts::<Hosted, _>(
            &mut b,
            &r,
            |_| {},
            |backend, child| {
                drop(child.borrow_mut().stdin.take());
                let start = Instant::now();
                while backend.poll_exit(&Request::new(0), child).value() == &Ok(None) {
                    assert!(start.elapsed() < WAIT);
                    std::thread::yield_now();
                }
            },
        );
    });
    assert_eq!(std::fs::read(path).unwrap(), EXPECTED);
    println!(
        "Hosted contract ran on {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
}

#[test]
fn simulated_stream_distinguishes_backpressure_empty_and_eof() {
    let mut b = sim::Services::new(3);
    let cx = Request::new(4097);
    let (tx, rx) = sim::Stream::pair();
    let mut input = [0; 4096];
    assert_eq!(
        b.receive(&cx, &rx, &mut input).value(),
        &Err(Failure::Unavailable)
    );
    assert_eq!(b.send(&cx, &tx, &[7; 4097]).value(), &Ok(4096));
    assert_eq!(b.send(&cx, &tx, &[8]).value(), &Err(Failure::Exhausted));
    drop(tx);
    assert_eq!(b.receive(&cx, &rx, &mut input).value(), &Ok(4096));
    assert_eq!(input, [7; 4096]);
    assert_eq!(b.receive(&cx, &rx, &mut input).value(), &Ok(0));
    assert_eq!(b.send(&cx, &rx, &[8]).value(), &Err(Failure::Unavailable));
}

#[test]
fn malformed_datagrams_never_count_as_success_or_allow_a_retry() {
    let mut b = host::Host::new().unwrap();
    let cx = Request::new(16);
    for len in [15, 17, 1024] {
        let (endpoint, peer) = socket_pair();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                assert_eq!(peer.recv(&mut [0; 17]).unwrap(), FRAME.len());
                assert_eq!(peer.send(&vec![1; len]).unwrap(), len);
            });
            assert_eq!(
                b.call(&cx, &endpoint, FRAME).value(),
                &Err(Failure::Unknown)
            );
            assert_eq!(b.call(&cx, &endpoint, FRAME).value(), &Err(Failure::Denied));
        });
    }
}
