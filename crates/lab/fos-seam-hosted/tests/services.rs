//! The same caller and expectations run against both resource implementations.
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::os::unix::{fs::OpenOptionsExt, net::UnixDatagram};
use std::process::{Child, Command, Stdio};
use std::sync::{RwLock, mpsc};
use std::time::{Duration, Instant, SystemTime};

use fos_lab::{Simulated, services as sim};
use fos_seam::{
    Backend, Clock, Entropy, Evidence, Exit, Failure, Ipc, Message, Network, Pending, Process,
    Request, Storage, Submit, check_clock,
};
use fos_seam_hosted as host;
use host::Hosted;

const WAIT: Duration = Duration::from_secs(5);

// A concurrently spawning child can briefly hold a copy of *every* test
// socket until exec closes it. Keep fork/exec outside the measured interval.
static CHILD_SPAWN: RwLock<()> = RwLock::new(());

trait Origin {
    const NAME: &'static str;
}

impl Origin for Hosted {
    const NAME: &'static str = "Hosted";
}

impl Origin for Simulated {
    const NAME: &'static str = "Simulated";
}

// Only report bounded states. Never print entropy, file data, or socket contents.
fn observe<O: Origin>(case: &str, step: usize, expected: &str, observed: &str) {
    println!(
        "row=service os={} origin={} case={case} step={step} expected={expected} observed={observed}",
        std::env::consts::OS,
        O::NAME
    );
    assert_eq!(observed, expected, "{case} step {step}");
}

fn family<O: Origin>(case: &str, state: &str, matches: bool) {
    observe::<O>(case, 0, state, if matches { state } else { "failed" });
}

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

    for (case, reply, expected) in [
        ("cancel_before", None, "cancelled"),
        ("cancel_after", Some(&REPLY[..]), "reply"),
        ("reply_first", Some(&REPLY[..]), "reply"),
        ("cancel_malformed", Some(&REPLY[..15]), "unknown"),
    ] {
        let _guard = CHILD_SPAWN.read().unwrap();
        let (client, peer) = UnixDatagram::pair().unwrap();
        #[cfg(target_os = "linux")]
        let id = socket_id(&client);
        let endpoint = host::Endpoint::new(client, WAIT).unwrap();
        peer.set_read_timeout(Some(WAIT)).unwrap();
        peer.set_write_timeout(Some(WAIT)).unwrap();
        let cx = Request::new(FRAME.len());
        let (release, parked) = mpsc::channel();
        let (ready, entered) = mpsc::channel();
        std::thread::scope(|scope| {
            let job = scope.submit(&mut b, &cx, move |b, cx| {
                ready.send(()).unwrap();
                parked.recv_timeout(WAIT).unwrap();
                b.call(cx, &endpoint, FRAME)
            });
            entered.recv_timeout(WAIT).unwrap();
            if reply.is_some() {
                release.send(()).unwrap();
                let mut request = [0; 17];
                assert_eq!(peer.recv(&mut request).unwrap(), FRAME.len());
                assert_eq!(&request[..16], &FRAME);
            }
            let poll = job.try_complete();
            observe::<Hosted>(
                case,
                0,
                "pending",
                if poll.is_err() { "pending" } else { "ready" },
            );
            let job = poll.err().unwrap();
            let finish = || match reply {
                Some(bytes) => assert_eq!(peer.send(bytes).unwrap(), bytes.len()),
                None => release.send(()).unwrap(),
            };
            if case == "reply_first" {
                // Race cancellation with delivery, before consuming the ticket.
                finish();
                cx.cancel();
            } else {
                cx.cancel();
                finish();
            }
            let result = wait_for_host(job);
            let actual = match result.value() {
                Ok(bytes) if *bytes == REPLY => "reply",
                Err(Failure::Cancelled) => "cancelled",
                Err(Failure::Unknown) => "unknown",
                _ => "unexpected",
            };
            observe::<Hosted>(case, 1, expected, actual);
            // Test before leaving the scope. The join and the endpoint drop
            // must already be complete when we observe a terminal result.
            #[cfg(target_os = "linux")]
            assert!(!socket_open(&id), "{case} retained a client descriptor");
            observe::<Hosted>(case, 2, "released", peer_state(&peer));
        });
    }
}

// Track the open socket, not the fd number, which another test can reuse.
#[cfg(target_os = "linux")]
fn socket_id(client: &UnixDatagram) -> std::path::PathBuf {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", client.as_raw_fd())).unwrap()
}

#[cfg(target_os = "linux")]
fn socket_open(id: &std::path::Path) -> bool {
    std::fs::read_dir("/proc/self/fd").unwrap().any(|entry| {
        match std::fs::read_link(entry.unwrap().path()) {
            Ok(link) => link == id,
            // An unrelated descriptor closed after read_dir.
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => panic!("cannot inspect test descriptors: {e}"),
        }
    })
}

fn peer_state(peer: &UnixDatagram) -> &'static str {
    peer.set_nonblocking(true).unwrap();
    let mut received = peer.recv(&mut [0; 17]);
    // Darwin reports a pending reset on close. Consuming it is not proof
    // of an empty queue, nor is a failed send alone proof of teardown.
    if cfg!(target_os = "macos")
        && received
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::ConnectionReset)
    {
        received = peer.recv(&mut [0; 17]);
    }
    match received {
        Ok(_) => return "extra_request",
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Err(_) => return "receive_error",
    }
    // On Darwin send can return EDESTADDRREQ after disconnect. Use the
    // portable getpeername result to distinguish that from a full queue.
    if cfg!(target_os = "macos") {
        return match (peer.peer_addr(), peer.send(&REPLY)) {
            (_, Ok(_)) => "retained",
            (Err(e), Err(_)) if e.kind() == ErrorKind::NotConnected => "released",
            _ => "send_error",
        };
    }
    match peer.send(&REPLY) {
        Ok(_) => "retained",
        Err(e) => match e.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::NotConnected | ErrorKind::BrokenPipe => {
                "released"
            }
            _ => "send_error",
        },
    }
}

#[test]
fn cleanup_probe_detects_a_surviving_socket_copy() {
    let _guard = CHILD_SPAWN.read().unwrap();
    let (client, peer) = UnixDatagram::pair().unwrap();
    #[cfg(target_os = "linux")]
    let id = socket_id(&client);
    let retained = client.try_clone().unwrap();
    drop(client);
    #[cfg(target_os = "linux")]
    assert!(socket_open(&id));
    observe::<Hosted>("probe", 0, "retained", peer_state(&peer));
    retained.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(retained.recv(&mut [0; 17]).unwrap(), REPLY.len());
    drop(retained);
    #[cfg(target_os = "linux")]
    assert!(!socket_open(&id));
    observe::<Hosted>("probe", 1, "released", peer_state(&peer));
    for (step, request) in [&FRAME[..], &[]].into_iter().enumerate() {
        let (client, peer) = UnixDatagram::pair().unwrap();
        assert_eq!(client.send(request).unwrap(), request.len());
        drop(client);
        observe::<Hosted>("probe", step + 2, "extra_request", peer_state(&peer));
    }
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
) -> Message {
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
    output
}

fn contracts<O: Origin, B>(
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
    match check_clock(b, tick) {
        Ok(()) => observe::<O>("clock", 0, "monotone", "monotone"),
        Err(step) => observe::<O>("clock", 0, "monotone", &format!("regressed_at_{step}")),
    }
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
    family::<O>(
        "entropy",
        "filled",
        filled.value() == &Ok(()) && out != [0x73; 32],
    );
    assert_eq!(b.write_at(&cx, &r.file, 2, b"abcdefgh").value(), &Ok(8));
    assert_eq!(b.write_at(&cx, &r.file, 4, b"XY").value(), &Ok(2));
    assert_eq!(b.sync(&cx, &r.file).value(), &Ok(()));
    let mut read = [0xcc; 11];
    assert_eq!(b.read_at(&cx, &r.file, 0, &mut read).value(), &Ok(10));
    assert_eq!(&read[..10], EXPECTED);
    assert_eq!(read[10], 0xcc);
    let eof = b.read_at(&cx, &r.file, 10, &mut read);
    family::<O>("storage", "eof", eof.value() == &Ok(0));

    assert_eq!(exchange(b, tx, rx, FRAME), FRAME);
    family::<O>("network", "roundtrip", exchange(b, rx, tx, REPLY) == REPLY);
    assert_eq!(b.poll_exit(&cx, &r.child).value(), &Ok(None));
    finish(b, &r.child);
    assert_eq!(b.poll_exit(&cx, &r.child).value(), &Ok(Some(Exit::Code(0))));
    let again = b.poll_exit(&cx, &r.child);
    family::<O>(
        "process",
        "exited",
        again.value() == &Ok(Some(Exit::Code(0))),
    );
    assert_eq!(b.call(&cx, &r.endpoint, FRAME).value(), &Ok(REPLY));
    let second = b.call(&cx, &r.endpoint, FRAME);
    family::<O>("ipc", "consumed", second.value() == &Err(Failure::Denied));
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
    // The machine executing the test can differ from the build worker.
    let path = std::env::temp_dir().join(format!("fos-{}-{}", std::process::id(), now.as_nanos()));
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
    // Regression: Stream::new must clear O_NONBLOCK so SO_RCVTIMEO/SO_SNDTIMEO actually wait.
    a.set_nonblocking(true).unwrap();
    other.set_nonblocking(true).unwrap();
    let pair = (
        host::Stream::new(a, WAIT).unwrap(),
        host::Stream::new(other, WAIT).unwrap(),
    );
    // Verify a previously-nonblocking socket waits for a delayed peer write instead of immediately
    // failing with EAGAIN/WouldBlock -> Failure::Unavailable.
    {
        let delayed_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client_sock =
            TcpStream::connect_timeout(&delayed_listener.local_addr().unwrap(), WAIT).unwrap();
        let (mut server_sock, _) = delayed_listener.accept().unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let stream = host::Stream::new(client_sock, WAIT).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                std::io::Write::write_all(&mut server_sock, b"ok").unwrap();
            });
            let mut buf = [0u8; 2];
            assert_eq!(
                b.receive(&Request::new(2), &stream, &mut buf).value(),
                &Ok(2)
            );
            assert_eq!(&buf, b"ok");
        });
    }
    let (endpoint, peer) = socket_pair();
    let spawn = CHILD_SPAWN.write().unwrap();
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
    drop(spawn);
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
    let reopened = std::fs::read(path).unwrap();
    observe::<Hosted>(
        "storage",
        1,
        "reopened",
        if reopened == EXPECTED {
            "reopened"
        } else {
            "corrupt"
        },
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
fn queued_datagram_cannot_acknowledge_a_new_request() {
    let _guard = CHILD_SPAWN.read().unwrap();
    let mut b = host::Host::new().unwrap();
    let cx = Request::new(FRAME.len());
    for (step, bytes) in [&REPLY[..], &[]].into_iter().enumerate() {
        let (endpoint, peer) = socket_pair();
        assert_eq!(peer.send(bytes).unwrap(), bytes.len());
        assert_eq!(b.call(&cx, &endpoint, FRAME).value(), &Err(Failure::Denied));
        assert_eq!(b.call(&cx, &endpoint, FRAME).value(), &Err(Failure::Denied));
        observe::<Hosted>("queued", step, "released", peer_state(&peer));
    }
}

#[test]
fn lost_reply_after_dispatch_is_unknown_and_consumes_the_endpoint() {
    let _guard = CHILD_SPAWN.read().unwrap();
    let mut b = host::Host::new().unwrap();
    let cx = Request::new(FRAME.len());
    let (client, peer) = UnixDatagram::pair().unwrap();
    let endpoint = host::Endpoint::new(client, Duration::from_millis(250)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut received = [0; 17];
            assert_eq!(peer.recv(&mut received).unwrap(), FRAME.len());
            assert_eq!(received[..16], FRAME);
            // Close without replying. The caller cannot infer non-execution.
        });
        let result = b.call(&cx, &endpoint, FRAME);
        let unknown = result.value() == &Err(Failure::Unknown);
        family::<Hosted>("lost_reply", "unknown", unknown);
        let retry = b.call(&cx, &endpoint, FRAME);
        let denied = retry.value() == &Err(Failure::Denied);
        observe::<Hosted>(
            "lost_reply",
            1,
            "consumed",
            if denied { "consumed" } else { "failed" },
        );
    });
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
