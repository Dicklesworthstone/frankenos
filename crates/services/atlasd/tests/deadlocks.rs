//! No reader of `atlasd` waits for a busy copy while another one could answer (`#59575`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use atlasd::project::{FIXTURE, project};
use atlasd::query::Limits;
use atlasd::replicas::{Replicas, Watch};
use atlasd::store::Step;
use fsqlite::SqliteValue::Integer;
use hosted_plane::json::parse_json;

/// While every copy is busy, a reader must not bind itself to one of them. Here copy 0 stays
/// busy and copy 1 becomes free holding the wanted prefix, so the read has to run on copy 1 at
/// once instead of waiting for copy 0 until its deadline.
#[test]
fn a_read_runs_on_the_copy_that_becomes_free_first() {
    let record = parse_json(
        r#"{"seq":1,"kind":"principal.upsert","id":"p-alpha","pkind":"agent","name":"alpha","state":"active"}"#,
    )
    .expect("parse fixture record");
    let steps = project(&FIXTURE.start(), &[record]).expect("project fixture step");
    let batch: Arc<[Step]> = Arc::from(steps);
    let head = batch[0].cut.clone();
    let start = FIXTURE.start();

    let copies = Arc::new(Replicas::start(&FIXTURE, 2).expect("start 2 replicas"));

    let (c0_in_tx, c0_in_rx) = mpsc::channel();
    let (c0_go_tx, c0_go_rx) = mpsc::channel::<()>();
    let (c1_in_tx, c1_in_rx) = mpsc::channel();
    let (c1_go_tx, c1_go_rx) = mpsc::channel::<()>();

    let copies0 = Arc::clone(&copies);
    let batch0 = Arc::clone(&batch);
    let start0 = start.clone();
    let t0 = thread::spawn(move || {
        let watch: Watch = Box::new(move |at, _| {
            if at == 0 {
                c0_in_tx.send(()).unwrap();
                let _went = c0_go_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            }
        });
        copies0.apply(0, &start0, &batch0, watch)
    });

    let copies1 = Arc::clone(&copies);
    let batch1 = Arc::clone(&batch);
    let t1 = thread::spawn(move || {
        let watch: Watch = Box::new(move |at, _| {
            if at == 0 {
                c1_in_tx.send(()).unwrap();
                let _went = c1_go_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            }
        });
        copies1.apply(1, &start, &batch1, watch)
    });

    c0_in_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("copy 0 must enter apply");
    c1_in_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("copy 1 must enter apply");

    // Both copies are busy; `turn` starts at 0, so copy 0 is the reader's first choice.
    let (read_tx, read_rx) = mpsc::channel();
    let copies_r = Arc::clone(&copies);
    let head_r = head.clone();
    let reader = thread::spawn(move || {
        let limits = Limits {
            time: Duration::from_secs(2),
            ..Limits::default()
        };
        let started = Instant::now();
        let res = copies_r.read_limited(&head_r, "SELECT COUNT(*) FROM principals", limits);
        drop(read_tx.send((started.elapsed(), res)));
    });

    // Give the reader time to begin waiting, then let copy 1 finish and sit idle at `head`.
    thread::sleep(Duration::from_millis(100));
    drop(c1_go_tx);
    t1.join().expect("join copy 1").expect("apply on copy 1");

    let outcome = read_rx.recv_timeout(Duration::from_secs(4));

    // Release copy 0 so all worker threads exit cleanly before assertions.
    drop(c0_go_tx);
    t0.join().expect("join copy 0").expect("apply on copy 0");
    reader.join().expect("join reader");

    let (elapsed, read_res) = outcome.expect("reader thread timed out past 4s watchdog");
    assert!(
        matches!(read_res.as_deref(), Ok([row]) if row.as_slice() == [Integer(1)])
            && elapsed < Duration::from_millis(1500),
        "Replicas::read_limited stood still for {elapsed:?} waiting on busy copy 0 while copy 1 held cut {head} and sat idle: {read_res:?}"
    );
}
