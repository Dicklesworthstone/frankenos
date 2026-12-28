//! Times ordinary Linux calls (`fos-ooriy`, plan §30.2 `PL-syscall` and `PL-ipc`). The same file
//! runs in a FrankenOS guest and in a Linux guest on the same virtual machine, from the same ext4
//! volume, and `scripts/bench_guests.py` compares them. Nothing here knows which one it is on.
//!
//! One line for each sample: `bench NAME COUNT NANOSECONDS`. A wrong answer ends its cell, and then
//! the program fails. `run NAME` expects a wrong answer in that cell, so it has to fail.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::parent_id;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const OWN: &str = "/data/bin/bench";
const SCRATCH: &str = "/data/bench.tmp";
/// A batch is at least this long, so that reading the clock costs it nothing.
const BATCH: Duration = Duration::from_millis(10);
const SAMPLES: usize = 5;
const PAGE: usize = 4096;
const MAPPED: usize = 1 << 20;
/// The cell that expects a wrong answer.
static PLANTED: OnceLock<String> = OnceLock::new();

/// Time batches of `once`, each of which must answer `expected`. The batch doubles until it is long
/// enough. Those runs are not samples, and they fill the caches on both systems alike.
fn cell(name: &str, expected: u64, mut once: impl FnMut() -> io::Result<u64>) -> io::Result<()> {
    let expected = expected ^ u64::from(PLANTED.get().is_some_and(|planted| planted == name));
    let mut batch = |count: u64| -> io::Result<Duration> {
        let begun = Instant::now();
        let mut right = 0;
        for _ in 0..count {
            right += u64::from(once()? == expected);
        }
        let took = begun.elapsed();
        if right != count {
            return Err(io::Error::other(format!(
                "{name}: {right} of {count} are right"
            )));
        }
        Ok(took)
    };
    let mut count = 1;
    while batch(count)? < BATCH {
        count *= 2;
    }
    for _ in 0..SAMPLES {
        let took = batch(count)?.as_nanos();
        println!("bench {name} {count} {took}");
    }
    Ok(())
}

/// Work without a call. Both systems should need the same time for it: if not, the clocks or the
/// processors differ, and no other cell of that boot means anything.
fn compute() -> u64 {
    let mut state = black_box(0x9E37_79B9_7F4A_7C15_u64);
    for _ in 0..1000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
    }
    state
}

/// Memory that is new to the process: mapped, each page written once, and given back. The last byte
/// of each page has to be 0, whoever had the page before.
fn fresh_memory() -> u64 {
    let mut memory = vec![0_u8; MAPPED];
    for page in memory.chunks_mut(PAGE) {
        page[0] = 1;
    }
    black_box(&memory)
        .chunks(PAGE)
        .map(|page| u64::from(page[0]) + u64::from(page[PAGE - 1]))
        .sum()
}

/// One byte to a child over a pipe and back over another one.
fn pipes() -> io::Result<()> {
    let mut child = Command::new(OWN)
        .arg("echo")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let (Some(mut to), Some(mut from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(io::Error::other("no pipes"));
    };
    let mut byte = [7];
    cell("pipe_round_trip", 7, || {
        to.write_all(&byte)?;
        from.read_exact(&mut byte)?;
        Ok(u64::from(byte[0]))
    })?;
    drop(to);
    match child.wait()?.code() {
        Some(0) => Ok(()),
        code => Err(io::Error::other(format!("echo ended with {code:?}"))),
    }
}

/// Two threads that wake each other in turn.
fn threads() -> io::Result<()> {
    let turn = Arc::new((Mutex::new(0_u64), Condvar::new()));
    let theirs = Arc::clone(&turn);
    let poisoned = || io::Error::other("the other thread has died");
    let other = std::thread::Builder::new().spawn(move || {
        let (state, woken) = &*theirs;
        // Odd: this thread's turn. The highest value ends it.
        while let Ok(mut now) = woken.wait_while(state.lock().ok()?, |now| *now % 2 == 0) {
            if *now == u64::MAX {
                return Some(());
            }
            *now += 1;
            woken.notify_one();
        }
        None
    })?;
    let (state, woken) = &*turn;
    cell("futex_round_trip", 0, || {
        let mut now = state.lock().map_err(|_| poisoned())?;
        *now += 1;
        woken.notify_one();
        let now = woken
            .wait_while(now, |now| *now % 2 == 1)
            .map_err(|_| poisoned())?;
        Ok(*now % 2)
    })?;
    *state.lock().map_err(|_| poisoned())? = u64::MAX;
    woken.notify_one();
    other.join().ok().flatten().ok_or_else(poisoned)
}

fn stat() -> io::Result<()> {
    // As many bytes as there are to read.
    let size = fs::read(OWN)?.len() as u64;
    cell("stat", size, || Ok(fs::metadata(OWN)?.len()))
}

/// The second page of this program. Each call has to bring its first byte, and the last one all.
fn read() -> io::Result<()> {
    let whole = fs::read(OWN)?;
    let page = &whole[PAGE..2 * PAGE];
    let (file, mut buffer) = (File::open(OWN)?, [0; PAGE]);
    cell("read_4k", PAGE as u64, || {
        buffer[0] = !page[0];
        let got = file.read_at(black_box(&mut buffer), PAGE as u64)?;
        Ok(if buffer[0] == page[0] { got as u64 } else { 0 })
    })?;
    if buffer != page {
        return Err(io::Error::other("read_4k: other bytes than the file has"));
    }
    Ok(())
}

fn holds(name: &str, written: &[u8]) -> io::Result<()> {
    if fs::read(SCRATCH)? == written {
        return Ok(());
    }
    let what = format!("{name}: the file does not hold what was written");
    Err(io::Error::other(what))
}

/// The same block again and again. At first neither system promises that it is on the disk, then
/// both have to: a comparison counts only with the same promise on both sides (plan §30.1). Each
/// call writes another first byte, and after each cell the file has to hold what the last one wrote.
fn write() -> io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(SCRATCH)?;
    let mut buffer = [7_u8; PAGE];
    cell("write_4k", PAGE as u64, || {
        buffer[0] = buffer[0].wrapping_add(1);
        Ok(file.write_at(black_box(&buffer), 0)? as u64)
    })?;
    holds("write_4k", &buffer)?;
    cell("write_sync_4k", PAGE as u64, || {
        buffer[0] = buffer[0].wrapping_add(1);
        let written = file.write_at(black_box(&buffer), 0)?;
        file.sync_data()?;
        Ok(written as u64)
    })?;
    holds("write_sync_4k", &buffer)?;
    drop(file);
    fs::remove_file(SCRATCH)
}

/// Run every cell, also behind one that fails, and count those that do.
fn run() -> io::Result<()> {
    let parent = u64::from(parent_id());
    let own = std::process::id().to_string();
    let results = [
        cell("compute", compute(), || Ok(compute())),
        // Two readings, and the later one is not before the earlier.
        cell("clock_gettime", 1, || {
            Ok(u64::from(
                black_box(Instant::now()) <= black_box(Instant::now()),
            ))
        }),
        cell("getppid", parent, || Ok(u64::from(parent_id()))),
        stat(),
        cell("open_close", 1, || File::open(OWN).map(|_| 1)),
        read(),
        write(),
        cell(
            "map_touch_1m",
            (MAPPED / PAGE) as u64,
            || Ok(fresh_memory()),
        ),
        pipes(),
        threads(),
        // The child also says whether this process is its parent.
        cell("spawn_wait", 3, || {
            let code = Command::new(OWN).args(["leave", &own]).status()?.code();
            Ok(code.map_or(0, |code| code as u64))
        }),
    ];
    let mut failed = 0;
    for error in results.iter().filter_map(|result| result.as_ref().err()) {
        failed += 1;
        println!("bench failed: {error}");
    }
    // `write` is two cells.
    println!("bench done cells={} failed={failed}", results.len() + 1);
    if failed != 0 {
        return Err(io::Error::other(format!("{failed} of the cells")));
    }
    Ok(())
}

fn echo() -> io::Result<()> {
    let (mut from, mut to) = (
        io::stdin().lock(),
        File::from(io::stdout().as_fd().try_clone_to_owned()?),
    );
    let mut byte = [0];
    while from.read(&mut byte)? == 1 {
        to.write_all(&byte)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut words = std::env::args().skip(1);
    let (what, about) = (words.next(), words.next());
    let answer = match what.as_deref() {
        Some("echo") => echo(),
        Some("leave") => {
            let is_mine = about == Some(parent_id().to_string());
            return ExitCode::from(if is_mine { 3 } else { 4 });
        }
        _ => {
            if let Some(name) = about {
                PLANTED.get_or_init(|| name);
            }
            run()
        }
    };
    match answer {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            println!("bench failed: {error}");
            ExitCode::FAILURE
        }
    }
}
