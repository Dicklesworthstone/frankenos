//! No endless wait and no lock held over slow work in `hosted-plane` (`#59575`).
//!
//! Every test uses at least two threads (or two processes), enforces its own
//! bounded timeout (<= 10 s), and names what stood still on failure.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

#[path = "person/terminal.rs"]
mod terminal;

use hosted_plane::bus::HostedServer;
use hosted_plane::confinement::{
    AdmittedBroker, BrokerObservation, EgressBroker, ObservingPeer, WorkerTargets,
    probe_live_host_confinement,
};
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::session;
use hosted_plane::witness::ProfileJail;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn temp_dir(tag: &str) -> CleanupDir {
    let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    // Keep path short so Unix-domain socket `sun_path` stays well under 104 bytes.
    let dir = PathBuf::from(format!("/tmp/fos-dl-{pid}-{n}-{tag}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    CleanupDir(dir)
}

struct FlockGuard(File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        drop(self.0.unlock());
    }
}

fn send_raw_nerve(sock: &Path, frame: &JsonValue, timeout: Duration) -> io::Result<JsonValue> {
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let line = format!("{}\n", frame.to_canonical_string());
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    let n = reader.read_line(&mut resp)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server closed socket without reply",
        ));
    }
    parse_json(resp.trim()).map_err(io::Error::other)
}

fn register_session(sock: &Path, principal: &str, secret: &str) {
    let reg = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val(format!("reg-{principal}"))),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val(principal)),
        ("session", JsonValue::str_val(secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("method", JsonValue::str_val("session.register")),
    ]);
    let reply = send_raw_nerve(sock, &reg, Duration::from_secs(3)).expect("register session");
    assert_eq!(
        reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "session.register failed for `{principal}`: {reply:?}"
    );
}

/// The broker's shutdown must not depend on the socket's path. A teardown that wakes the
/// listener by connecting to `broker.sock` waits for ever in `accept(2)` once that file is
/// unlinked, so `EgressBroker` keeps a wake descriptor of its own, as `HostedServer` does.
#[test]
fn egress_broker_shutdown_ends_when_its_socket_is_unlinked() {
    let dir = temp_dir("brk-unlink");
    let jail = ProfileJail::open(&dir.0).expect("open jail");
    let peer = ObservingPeer::start().expect("start peer");
    let report = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
    let broker = EgressBroker::start(&jail, report, peer.addr()).expect("start broker");

    // Warm the broker once so the listener thread is confirmed running and back in `accept(2)`.
    let warm = broker
        .call("warm-1", "confinement.probe", JsonValue::obj(vec![]))
        .expect("warm broker probe");
    assert_eq!(warm.get("ok").and_then(JsonValue::as_bool), Some(true));

    let sock = broker.socket_path().to_path_buf();
    fs::remove_file(&sock).expect("unlink broker.sock");

    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let res = broker.shutdown();
        drop(done_tx.send(res));
    });

    let outcome = done_rx.recv_timeout(Duration::from_secs(3));
    peer.shutdown();
    let res = outcome.expect(
        "EgressBroker::shutdown stood still for >3s after broker.sock was unlinked: listener thread stayed blocked in accept(2) because end_listener only connects by path without a cloned shutdown wake fd",
    );
    assert!(
        matches!(res, Ok(true)),
        "EgressBroker::shutdown must complete cleanly after unlink, got {res:?}"
    );
}

/// A `service-worker` that served one client at a time would leave `service.ping` without an
/// answer for as long as one client holds `s<region>.sock` with a partial frame.
#[test]
fn service_worker_answers_a_ping_beside_a_silent_client() {
    let dir = temp_dir("svc-silent");
    let jail = ProfileJail::open(&dir.0).expect("open jail");
    let server = HostedServer::start(jail).expect("start hosted server");
    {
        let mut st = server.state().lock().expect("lock state");
        st.faults_mut().service_worker_bin =
            Some(PathBuf::from(env!("CARGO_BIN_EXE_hosted-plane")));
    }

    let secret = session::new_secret().expect("secret");
    register_session(server.nerve_socket(), "alice", &secret);

    let start_req = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("req-svc-start")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("alice")),
        ("session", JsonValue::str_val(&secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", JsonValue::str_val("op-svc-start-1")),
        ("method", JsonValue::str_val("service.start")),
        (
            "args",
            JsonValue::obj(vec![("name", JsonValue::str_val("alpha"))]),
        ),
        ("deadline_ms", JsonValue::Int(5000)),
    ]);
    let start_reply = send_raw_nerve(server.nerve_socket(), &start_req, Duration::from_secs(6))
        .expect("service.start reply");
    assert_eq!(
        start_reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "service.start failed: {start_reply:?}"
    );
    let region_id = start_reply
        .get("data")
        .and_then(|d| d.get("region_id"))
        .and_then(JsonValue::as_str)
        .expect("region_id");
    let svc_sock = dir.0.join(format!("s{region_id}.sock"));
    assert!(svc_sock.exists(), "worker socket must exist");

    // Baseline ping proves the worker responds immediately before the stalled client connects.
    let warm_ping = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("req-ping-warm")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("alice")),
        ("session", JsonValue::str_val(&secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", JsonValue::str_val("op-ping-warm")),
        ("method", JsonValue::str_val("service.ping")),
        (
            "args",
            JsonValue::obj(vec![("name", JsonValue::str_val("alpha"))]),
        ),
        ("deadline_ms", JsonValue::Int(2000)),
    ]);
    let warm_reply = send_raw_nerve(server.nerve_socket(), &warm_ping, Duration::from_secs(3))
        .expect("warm service.ping");
    assert_eq!(
        warm_reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "baseline service.ping failed: {warm_reply:?}"
    );

    // Thread 1 opens `s<region>.sock`, sends one byte without `\n`, and stays open.
    let (conn_tx, conn_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let svc_sock_c = svc_sock.clone();
    let stalled_client = thread::spawn(move || {
        let mut stream = UnixStream::connect(&svc_sock_c).expect("connect to worker sock");
        stream.write_all(b"{").expect("write partial byte");
        stream.flush().expect("flush partial byte");
        conn_tx.send(()).unwrap();
        let _released = release_rx.recv_timeout(Duration::from_secs(5)).is_ok();
    });

    conn_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("stalled client must connect");
    thread::sleep(Duration::from_millis(50));

    // Thread 2 sends `service.ping` with a 1.5 s deadline while the silent client holds the worker.
    let ping_req = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("req-ping-stalled")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("alice")),
        ("session", JsonValue::str_val(&secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", JsonValue::str_val("op-ping-stalled")),
        ("method", JsonValue::str_val("service.ping")),
        (
            "args",
            JsonValue::obj(vec![("name", JsonValue::str_val("alpha"))]),
        ),
        ("deadline_ms", JsonValue::Int(1500)),
    ]);
    let started = Instant::now();
    let ping_reply = send_raw_nerve(server.nerve_socket(), &ping_req, Duration::from_secs(4));
    let elapsed = started.elapsed();

    drop(release_tx);
    stalled_client.join().expect("join stalled client");
    assert!(
        server.shutdown().expect("clean server shutdown"),
        "server sockets must be removed on shutdown"
    );

    let ok = ping_reply
        .as_ref()
        .is_ok_and(|v| v.get("ok").and_then(JsonValue::as_bool) == Some(true));
    assert!(
        ok,
        "service-worker stood still for {elapsed:?} in single-threaded read_line on a silent client, freezing service.ping until timeout: {ping_reply:?}"
    );
}

/// A client trickling one byte every 150 ms without `\n` must hit `service-worker`'s total
/// wall-clock deadline (~3 s) rather than extend the limit of a single read again and again.
#[test]
fn service_worker_trickling_client_hits_total_deadline() {
    let dir = temp_dir("svc-trickle");
    let jail = ProfileJail::open(&dir.0).expect("open jail");
    let server = HostedServer::start(jail).expect("start hosted server");
    {
        let mut st = server.state().lock().expect("lock state");
        st.faults_mut().service_worker_bin =
            Some(PathBuf::from(env!("CARGO_BIN_EXE_hosted-plane")));
    }

    let secret = session::new_secret().expect("secret");
    register_session(server.nerve_socket(), "alice", &secret);

    let start_req = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("req-trickle-start")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("alice")),
        ("session", JsonValue::str_val(&secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", JsonValue::str_val("op-trickle-start")),
        ("method", JsonValue::str_val("service.start")),
        (
            "args",
            JsonValue::obj(vec![("name", JsonValue::str_val("alpha"))]),
        ),
        ("deadline_ms", JsonValue::Int(5000)),
    ]);
    let start_reply = send_raw_nerve(server.nerve_socket(), &start_req, Duration::from_secs(6))
        .expect("service.start reply");
    assert_eq!(
        start_reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "service.start failed: {start_reply:?}"
    );
    let region_id = start_reply
        .get("data")
        .and_then(|d| d.get("region_id"))
        .and_then(JsonValue::as_str)
        .expect("region_id");
    let svc_sock = dir.0.join(format!("s{region_id}.sock"));

    let (done_tx, done_rx) = mpsc::channel();
    let svc_sock_c = svc_sock.clone();
    let trickler = thread::spawn(move || {
        let mut stream = UnixStream::connect(&svc_sock_c).expect("connect trickler");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("write timeout");
        let started = Instant::now();
        let mut closed = false;
        while started.elapsed() < Duration::from_secs(6) {
            if stream.write_all(b" ").is_err() {
                closed = true;
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        done_tx.send((started.elapsed(), closed)).unwrap();
    });

    let outcome = done_rx.recv_timeout(Duration::from_secs(7));
    trickler.join().expect("join trickler thread");
    assert!(
        server.shutdown().expect("clean server shutdown"),
        "server sockets must be removed on shutdown"
    );

    let (elapsed, closed) =
        outcome.expect("service-worker trickler test stood still past 7s watchdog");
    assert!(
        closed && elapsed < Duration::from_secs(5),
        "service-worker did not cut off trickling client at total deadline (closed={closed}, elapsed={elapsed:?})"
    );
}

/// `depot.publish` runs under the server's own locks. If it slept there for
/// `depotd::DEFAULT_STORE_LOCK_WAIT` while another process holds `<profile>/depot`, even a
/// read-only request on `oper.sock` would stand still. It must give up soon, say that nothing
/// was written, and let the read through.
#[test]
fn operator_read_is_answered_while_another_process_holds_the_depot() {
    let dir = temp_dir("depot-hold");
    let jail = ProfileJail::open(&dir.0).expect("open jail");
    let server = HostedServer::start(jail).expect("start hosted server");

    let alice_secret = session::new_secret().expect("alice secret");
    let op_secret = session::new_secret().expect("op secret");
    register_session(server.nerve_socket(), "alice", &alice_secret);
    let person = terminal::Terminal::beside(server.operator_socket());
    register_session(person.door(), "op", &op_secret);

    // Hold the exact OS flock (`<profile>/depot`) that `depotd::StoreLock` acquires.
    let depot_dir = dir.0.join("depot");
    assert!(depot_dir.is_dir(), "depot dir must exist after start");
    let depot_file = File::open(&depot_dir).expect("open depot dir");
    depot_file.try_lock().expect("acquire external depot flock");
    let depot_guard = FlockGuard(depot_file);

    let (pub_tx, pub_rx) = mpsc::channel();
    let nerve_sock = server.nerve_socket().to_path_buf();
    let alice_secret_c = alice_secret.clone();
    let publisher = thread::spawn(move || {
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("req-depot-pub")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("alice")),
            ("session", JsonValue::str_val(&alice_secret_c)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", JsonValue::str_val("op-depot-pub-1")),
            ("method", JsonValue::str_val("depot.publish")),
            (
                "args",
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("hosted_mvp")),
                    ("root_name", JsonValue::str_val("lock-test")),
                    ("content", JsonValue::str_val("payload")),
                ]),
            ),
            ("deadline_ms", JsonValue::Int(300)),
        ]);
        let started = Instant::now();
        let res = send_raw_nerve(&nerve_sock, &req, Duration::from_secs(8));
        drop(pub_tx.send((started.elapsed(), res)));
    });

    // Give `depot.publish` time to acquire Turn + state.lock() + stores.lock() and enter
    // `depotd::StoreLock::acquire`.
    thread::sleep(Duration::from_millis(150));

    let query_req = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("req-op-query")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("op")),
        ("session", JsonValue::str_val(&op_secret)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", JsonValue::str_val("op-query-1")),
        ("method", JsonValue::str_val("atlas.query")),
        ("args", JsonValue::obj(vec![])),
        ("deadline_ms", JsonValue::Int(1000)),
    ]);
    let started = Instant::now();
    let query_reply = send_raw_nerve(person.door(), &query_req, Duration::from_secs(3));
    let elapsed = started.elapsed();

    let pub_outcome = pub_rx.recv_timeout(Duration::from_secs(2));
    // Release `<profile>/depot` so any unfixed publisher exits cleanly without waiting 5 s.
    drop(depot_guard);
    publisher.join().expect("join publisher thread");
    assert!(
        server.shutdown().expect("clean server shutdown"),
        "server sockets must be removed on shutdown"
    );

    let ok = query_reply
        .as_ref()
        .is_ok_and(|v| v.get("ok").and_then(JsonValue::as_bool) == Some(true));
    assert!(
        ok && elapsed < Duration::from_millis(900),
        "operator atlas.query on oper.sock stood still for {elapsed:?} behind depot.publish holding Turn + state.lock() + stores.lock() across depotd::StoreLock::acquire: {query_reply:?}"
    );
    let (pub_elapsed, pub_res) =
        pub_outcome.expect("depot.publish did not return within 2s on held depot lock");
    let pub_reply = pub_res.expect("depot.publish reply must be readable JSON");
    assert_eq!(
        pub_reply.get("ok").and_then(JsonValue::as_bool),
        Some(false),
        "depot.publish must refuse while depot lock is held: {pub_reply:?}"
    );
    let err = pub_reply
        .get("error")
        .expect("depot.publish busy refusal must carry error object");
    assert_eq!(
        err.get("code").and_then(JsonValue::as_str),
        Some("WORKSPACE_BUSY"),
        "{pub_reply:?}"
    );
    assert_eq!(
        err.get("wrote").and_then(JsonValue::as_str),
        Some("none"),
        "{pub_reply:?}"
    );
    assert_eq!(
        err.get("retryable").and_then(JsonValue::as_bool),
        Some(true),
        "{pub_reply:?}"
    );
    assert!(
        pub_elapsed < Duration::from_millis(900),
        "depot.publish waited too long on held depot lock ({pub_elapsed:?}): {pub_reply:?}"
    );
}

/// With 32 silent clients the broker is full. Client #33 and the health probe of
/// `AdmittedBroker::observe()` must be told so at once, instead of standing in the accept
/// queue until their own time limits pass.
#[test]
fn egress_broker_refuses_at_once_when_silent_clients_fill_it() {
    let dir = temp_dir("brk-sat");
    let jail = ProfileJail::open(&dir.0).expect("open jail");
    let peer = ObservingPeer::start().expect("start peer");
    let report = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
    let broker = EgressBroker::start(&jail, report, peer.addr()).expect("start broker");
    let admitted = AdmittedBroker::admit(broker.socket_path()).expect("admit live broker");
    assert!(
        matches!(admitted.observe(), BrokerObservation::Running { .. }),
        "baseline broker observation must be Running"
    );

    // Hold all 32 worker slots with silent clients that never send a byte.
    let connect_retry = |sock: &Path| -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match UnixStream::connect(sock) {
                Ok(s) => return s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::yield_now();
                }
                Err(e) => panic!("connect {} failed: {e}", sock.display()),
            }
        }
    };
    let mut silent = Vec::with_capacity(32);
    for _ in 0..32 {
        silent.push(connect_retry(broker.socket_path()));
    }
    thread::sleep(Duration::from_millis(150));

    // Client #33 must be refused at once with a typed retryable `WORKSPACE_BUSY`
    // (`wrote: "none"`) envelope instead of waiting for a free slot.
    let (call_tx, call_rx) = mpsc::channel();
    let broker_sock = broker.socket_path().to_path_buf();
    let call_thread = thread::spawn(move || {
        let started = Instant::now();
        let res = (|| -> io::Result<JsonValue> {
            let mut stream = UnixStream::connect(&broker_sock)?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
            let req = JsonValue::obj(vec![
                ("request_id", JsonValue::str_val("c33")),
                ("method", JsonValue::str_val("confinement.probe")),
                ("args", JsonValue::obj(vec![])),
            ]);
            let line = format!("{}\n", req.to_canonical_string());
            // The broker may write its busy refusal and close before our write completes;
            // read the buffered refusal even if writing hits BrokenPipe.
            drop(stream.write_all(line.as_bytes()));
            drop(stream.flush());
            let mut resp = String::new();
            let n = BufReader::new(&stream).read_line(&mut resp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "broker closed socket without busy refusal",
                ));
            }
            parse_json(resp.trim()).map_err(io::Error::other)
        })();
        drop(call_tx.send((started.elapsed(), res)));
    });
    let call_result = call_rx.recv_timeout(Duration::from_secs(2));

    let api_busy = if call_result.is_ok() {
        Some(broker.call("c33-api", "confinement.probe", JsonValue::obj(vec![])))
    } else {
        None
    };

    let (obs_tx, obs_rx) = mpsc::channel();
    let admitted_for_probe = AdmittedBroker::admit(broker.socket_path());
    let probe_thread = thread::spawn(move || {
        let started = Instant::now();
        let obs = admitted.observe();
        drop(obs_tx.send((started.elapsed(), obs)));
    });
    let probe_result = obs_rx.recv_timeout(Duration::from_secs(4));

    // Close all 32 silent clients so broker workers exit immediately and teardown is instant.
    drop(silent);
    call_thread.join().expect("join call thread");
    probe_thread.join().expect("join probe thread");

    // Once slots free up, the broker serves probes cleanly again (allow a brief window
    // for the 32 worker threads to observe EOF and exit).
    let recover_deadline = Instant::now() + Duration::from_secs(2);
    let recovered = loop {
        let rep = broker
            .call("c34-after", "confinement.probe", JsonValue::obj(vec![]))
            .expect("probe after silent clients close");
        if rep.get("ok").and_then(JsonValue::as_bool) == Some(true)
            || Instant::now() >= recover_deadline
        {
            break rep;
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        recovered.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "broker did not recover after silent clients closed: {recovered:?}"
    );
    assert!(
        admitted_for_probe.is_err(),
        "admit while saturated must fail closed, not return Running"
    );

    assert!(
        broker.shutdown().expect("clean broker shutdown"),
        "broker socket must be removed on shutdown"
    );
    peer.shutdown();

    let (call_elapsed, call_res) = call_result.expect(
        "client #33 stood still for >2s behind 32 silent clients in EgressBroker::wait_for_room",
    );
    let busy_reply = call_res.expect("client #33 must receive a typed busy refusal JSON line");
    assert_eq!(
        busy_reply.get("ok").and_then(JsonValue::as_bool),
        Some(false),
        "{busy_reply:?}"
    );
    let err = busy_reply
        .get("error")
        .expect("client #33 refusal must carry error object");
    assert_eq!(
        err.get("code").and_then(JsonValue::as_str),
        Some("WORKSPACE_BUSY"),
        "{busy_reply:?}"
    );
    assert_eq!(
        err.get("wrote").and_then(JsonValue::as_str),
        Some("none"),
        "{busy_reply:?}"
    );
    assert_eq!(
        err.get("retryable").and_then(JsonValue::as_bool),
        Some(true),
        "{busy_reply:?}"
    );
    assert!(
        call_elapsed < Duration::from_millis(800),
        "client #33 waited {call_elapsed:?} instead of being refused at once: {busy_reply:?}"
    );

    let api_reply = api_busy
        .expect("c33-api check ran")
        .expect("EgressBroker::call must return typed WORKSPACE_BUSY envelope, not mismatch error");
    assert_eq!(
        api_reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_BUSY"),
        "{api_reply:?}"
    );

    let (elapsed, obs) = probe_result.expect(
        "AdmittedBroker::observe() stood still for >4s behind 32 silent clients in EgressBroker::wait_for_room",
    );
    assert!(
        matches!(obs, BrokerObservation::Unknown { .. }) && elapsed < Duration::from_millis(800),
        "AdmittedBroker::observe() must fail closed immediately on busy refusal instead of stalling for BROKER_PROBE_TIMEOUT (elapsed={elapsed:?}, obs={obs:?})"
    );
}
