//! An ordinary Linux program. Built for `x86_64-unknown-linux-musl` or
//! `aarch64-unknown-linux-musl`, the guest runs the unchanged file from its
//! ext4 volume (`fos-a5chj`). Nothing here knows about FrankenOS.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

/// The directory this program was loaded from, the first bytes of its own
/// file, and whether the last one is where its length says.
fn own_file() -> std::io::Result<String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir("/data/bin")? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let mut file = std::fs::File::open("/data/bin/hello")?;
    let mut head = [0; 4];
    file.read_exact(&mut head)?;
    let len = file.metadata()?.len();
    let at = file.seek(SeekFrom::End(-1))?;
    let rest = file.read(&mut [0; 8])?;
    Ok(format!(
        "{names:?} magic={head:?} whole={}",
        at + rest as u64 == len
    ))
}

/// A directory of 200 names, each for a file that holds the number the name
/// begins with, or that number less 100, and of longer names. Three files are
/// read and removed while the rest is still to be listed. The others stay, and
/// with them the directory (`fos-9xdjs.3`). Then its permissions change, more
/// often than a policy that counts to 64 would allow (`fos-bsitw`).
fn many_files() -> std::io::Result<String> {
    let dir = std::path::Path::new("/data/many");
    let (mut names, mut long, mut right) = (Vec::new(), Vec::new(), 0);
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.len() > 64 {
            long.push(name.len());
            continue;
        }
        let number = name[..3].parse::<usize>().unwrap_or(usize::MAX);
        if matches!(number, 50 | 60 | 150) {
            let path = dir.join(&name);
            let held = std::fs::read_to_string(&path)?;
            right += usize::from(held.parse() == Ok(number % 100));
            std::fs::remove_file(&path)?;
        }
        names.push(name);
    }
    names.sort();
    let all = (0..200)
        .map(|i| format!("{i:03}{}", "-".repeat(40)))
        .eq(names);
    let mut still = 0;
    for entry in std::fs::read_dir(dir)? {
        entry?;
        still += 1;
    }
    let rmdir = match std::fs::remove_dir(dir) {
        Ok(()) => "none".to_string(),
        Err(error) => error.kind().to_string(),
    };
    for i in 0..70 {
        std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700 | (i % 64)))?;
    }
    Ok(format!(
        "all={all} right={right} long={long:?} still={still} rmdir={rmdir:?}"
    ))
}

/// What the one service in reach answers, in two parts, to an upload that it
/// is slow to read. It says when it has it all. This side then marks where it
/// starts to sleep and where it wakes, and when asked tells its own time since
/// the start, which the service holds against its clock. Nobody listens on
/// the next port. The signed policy does not name the last two places. At the
/// second of them somebody listens, and must not hear of this (`fos-sqciw`).
fn tcp() -> std::io::Result<String> {
    let connect = |ip: [u8; 4], port: u16| TcpStream::connect(SocketAddr::from((ip, port)));
    let mut stream = connect([10, 0, 2, 2], 7)?;
    let upload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    stream.write_all(&upload)?;
    stream.read_exact(&mut [0])?;
    let begun = Instant::now();
    stream.write_all(b"<")?;
    std::thread::sleep(Duration::from_secs(1));
    let slept = begun.elapsed().as_secs();
    stream.write_all(b">")?;
    stream.read_exact(&mut [0])?;
    let reading = begun.elapsed().as_nanos() as u64;
    stream.write_all(&reading.to_le_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    let refusal = |ip, port| match connect(ip, port) {
        Ok(_) => "none".to_string(),
        Err(error) => error.kind().to_string(),
    };
    Ok(format!(
        "{answer:?} slept={slept} closed={:?} denied={:?}",
        refusal([10, 0, 2, 2], 8),
        [refusal([10, 0, 2, 99], 7), refusal([10, 0, 2, 2], 9)]
    ))
}

/// This file again, as a child that reads all of its input, adds one to each
/// byte, and exits with 7. Each way holds more than a pipe. The first child
/// comes from `posix_spawn`, which lends it this program's memory. For the
/// second, to be found in a path of its own, the standard library forks.
fn children() -> std::io::Result<String> {
    let input: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    let answer: Vec<u8> = input.iter().map(|byte| byte + 1).collect();
    let mut ends = Vec::new();
    for (name, path) in [("/data/bin/hello", "/"), ("hello", "/data:/data/bin")] {
        let mut command = Command::new(name);
        command.arg("child").env("ADD", "1").env("PATH", path);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn()?;
        // Dropped, so closed, once it is all written.
        let mut to = child.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
        to.write_all(&input)?;
        drop(to);
        let out = child.wait_with_output()?;
        ends.push((out.status.code(), out.stdout == answer));
    }
    let missing = match Command::new("/data/bin/none").spawn() {
        Ok(_) => "none".to_string(),
        Err(error) => error.kind().to_string(),
    };
    Ok(format!("{ends:?} missing={missing:?}"))
}

/// A child that sleeps for a second does not keep this program from a nap of
/// its own meanwhile. The next is killed in its sleep, and the last is still
/// asleep when this program ends.
fn naps() -> std::io::Result<String> {
    let begun = Instant::now();
    let mut child = Command::new("/data/bin/hello").arg("sleep").spawn()?;
    std::thread::sleep(Duration::from_millis(100));
    let first = child.try_wait()?.is_none();
    let code = child.wait()?.code();
    let later = begun.elapsed() >= Duration::from_secs(1);
    let mut child = Command::new("/data/bin/hello").arg("sleep").spawn()?;
    child.kill()?;
    let signal = child.wait()?.signal();
    Command::new("/data/bin/hello").arg("sleep").spawn()?;
    Ok(format!(
        "woke first={first} child={code:?} later={later} killed={signal:?}"
    ))
}

/// More than 2 MiB of numbers in the file itself, read-only: an xorshift
/// sequence, made when this program is compiled (`fos-1njuo`). Only just
/// more: every child of this program is this file again, read and hashed
/// whole at each spawn (`fos-zmr0x`).
const TABLE_LEN: usize = 528 * 1024;
#[allow(long_running_const_eval)]
static TABLE: [u32; TABLE_LEN] = {
    let mut table = [0; TABLE_LEN];
    let mut x = 0x9E37_79B9u32;
    let mut i = 0;
    while i < TABLE_LEN {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        table[i] = x;
        i += 1;
    }
    table
};
/// Words of a heap allocation of more than 2 MiB.
const HEAP_WORDS: usize = 270_000;
// Both stay above 2 MiB, or neither proves anything.
const _: () = assert!(TABLE_LEN * 4 > 2 << 20 && HEAP_WORDS * 8 > 2 << 20);

/// The sum of the table, and a hash of more than 2 MiB of heap that depends
/// on every word of it, each word made from the table. The heap is all zero
/// when it comes, and so is the next one after this one is given back: each
/// is read as memory, not as what the compiler knows of `calloc`.
fn large() -> (String, bool) {
    let numbers = std::hint::black_box(&TABLE);
    let table: u64 = numbers.iter().map(|&x| u64::from(x)).sum();
    let mut heap = std::hint::black_box(vec![0u64; HEAP_WORDS]);
    let zero = heap.iter().all(|&word| word == 0);
    for (i, word) in heap.iter_mut().enumerate() {
        *word = u64::from(numbers[i % TABLE_LEN]) * (i as u64 + 1);
    }
    let hash = heap
        .iter()
        .fold(0u64, |hash, &word| hash.rotate_left(5) ^ word);
    drop(heap);
    let again = std::hint::black_box(vec![0u64; HEAP_WORDS]);
    let again = again.iter().all(|&word| word == 0);
    (
        format!("table={table} heap={hash:016x} zero={zero} again={again}"),
        zero && again,
    )
}

/// Numbers that depend on every step before them, in integer and in
/// floating-point registers, with no call on the way.
fn work() -> String {
    let (mut whole, mut part) = (1u64, 0.5f64);
    for _ in 0..2_000_000 {
        whole ^= whole << 13;
        whole ^= whole >> 7;
        whole ^= whole << 17;
        part = part * 3.7 * (1.0 - part) + (whole >> 60) as f64 * 1e-9;
    }
    format!("{whole:x} {:x}", part.to_bits())
}

/// A child that computes for ever makes no call, and still this program wakes
/// up and kills it. Two more take turns at the same numbers as this one, and
/// neither disturbs the other's.
fn busy() -> std::io::Result<String> {
    let mut child = Command::new("/data/bin/hello").arg("spin").spawn()?;
    std::thread::sleep(Duration::from_millis(100));
    let first = child.try_wait()?.is_none();
    child.kill()?;
    let signal = child.wait()?.signal();
    let mut command = Command::new("/data/bin/hello");
    command.arg("work").stdout(Stdio::piped());
    let pair = [command.spawn()?, command.spawn()?];
    let alone = work();
    let mut same = Vec::new();
    for child in pair {
        same.push(child.wait_with_output()?.stdout == alone.as_bytes());
    }
    Ok(format!(
        "woke first={first} killed={signal:?} same={same:?}"
    ))
}

/// On a disk that refuses the blocks of two files (`fos-9xdjs.1`): the first
/// part is on the disk by the time `fsync` of the directory returns, and from
/// the second the program hears of the bytes that are lost. In between, no
/// call takes a path, so nothing but that `fsync` can have written the new
/// file.
fn lost() -> std::io::Result<String> {
    let dir = std::path::Path::new("/data/many");
    let mut write = std::fs::File::options();
    write.write(true);
    let whole = std::fs::File::open(dir)?;
    let mut bad = write.open(dir.join("bad"))?;
    let mut left = write.open(dir.join("left"))?;
    std::fs::rename(dir.join("old"), dir.join("moved"))?;
    std::fs::remove_file(dir.join("gone"))?;
    let mut new = std::fs::File::create(dir.join("new"))?;
    new.write_all(b"new")?;
    whole.sync_all()?;

    let errno = |file: &std::fs::File| match file.sync_all() {
        Ok(()) => 0,
        Err(error) => error.raw_os_error().unwrap_or(-1),
    };
    bad.write_all(b"lost")?;
    let (first, again) = (errno(&bad), errno(&bad));
    drop(bad);
    new.write_all(b"er")?;
    let other = errno(&new);
    left.write_all(b"left over")?;
    // Only the end of the program closes it.
    std::mem::forget(left);
    Ok(format!("first={first} again={again} other={other}"))
}

/// Change names in a directory that fills one sector and a part of the next
/// (fos-gmu0o.17): a new file, a longer name, a file saved through another
/// name, and a directory that is made, moved and removed. The harness looks
/// at the disk as a power cut after any of the writes would leave it.
fn cut() -> std::io::Result<String> {
    let dir = std::path::Path::new("/data/many");
    let long = |name: &str| dir.join(format!("{name:-<40}"));
    let save = |name: &str| {
        let mut file = std::fs::File::create(long(name))?;
        file.write_all(name.as_bytes())?;
        file.sync_all()
    };
    save("made")?;
    std::fs::rename(dir.join("old"), long("moved"))?;
    save("saved")?;
    std::fs::rename(long("saved"), dir.join("kept"))?;
    std::fs::create_dir(long("dir"))?;
    std::fs::rename(long("dir"), "/data/bin/dir")?;
    std::fs::remove_dir("/data/bin/dir")?;
    std::fs::remove_file(long("moved"))?;
    let kept = std::fs::read_to_string(dir.join("kept"))?;
    Ok(format!(
        "names={} kept={kept}",
        std::fs::read_dir(dir)?.count()
    ))
}

/// Make a tree of directories and remove it from the top (fos-wzf29). The
/// standard library removes each name through the descriptor of the directory
/// that holds it, and opens each directory below in the same way.
fn tree() -> std::io::Result<String> {
    let top = std::path::Path::new("/data/tree");
    std::fs::create_dir_all(top.join("a/b"))?;
    for name in ["leaf", "a/leaf", "a/b/leaf"] {
        std::fs::write(top.join(name), name)?;
    }
    let read = std::fs::read_to_string(top.join("a/b/leaf"))?;
    std::fs::remove_dir_all(top)?;
    Ok(format!("read={read} gone={}", !top.try_exists()?))
}

/// Under a policy that counts the changes to files and names no place to send
/// to (`fos-sqciw`). Nothing on this machine keeps an intent through a crash,
/// so each of these is refused before anything happens, and the file still
/// reads as it was.
fn limited() -> std::io::Result<String> {
    let dir = std::path::Path::new("/data/many");
    let errno = |done: std::io::Result<()>| match done {
        Ok(()) => 0,
        Err(error) => error.raw_os_error().unwrap_or(-1),
    };
    let mut file = std::fs::File::options()
        .write(true)
        .open(dir.join("kept"))?;
    file.write_all(b"new")?;
    let synced = errno(file.sync_all());
    drop(file);
    let service = SocketAddr::from(([10, 0, 2, 2], 7));
    let listener = TcpListener::bind(("0.0.0.0", 8080))?;
    let refused = [
        synced,
        errno(std::fs::create_dir(dir.join("dir"))),
        errno(std::fs::rename(dir.join("old"), dir.join("moved"))),
        errno(std::fs::remove_file(dir.join("old"))),
        errno(std::fs::set_permissions(
            dir,
            PermissionsExt::from_mode(0o700),
        )),
        errno(TcpStream::connect(service).map(drop)),
        errno(listener.accept().map(drop)),
    ];
    let policy = std::fs::read_to_string("/proc/self/warden")?;
    let told = ["intent_log=", "permits=", "intents=", "undurable_denies="]
        .map(|name| policy.lines().find(|line| line.starts_with(name)))
        .map(|line| line.unwrap_or("nothing"));
    let kept = std::fs::read_to_string(dir.join("kept"))?;
    Ok(format!(
        "refused={refused:?} kept={kept} {}",
        told.join(" ")
    ))
}

/// Connect to the one service in reach, send it a word, say so, and wait for
/// an answer. The service gives none before it has much more.
fn hold() -> std::io::Result<()> {
    let mut stream = TcpStream::connect(SocketAddr::from(([10, 0, 2, 2], 7)))?;
    stream.write_all(b"held")?;
    let mut out = std::io::stdout();
    out.write_all(b"sent")?;
    out.flush()?;
    stream.read_exact(&mut [0])
}

/// Kill a child that waits for an answer on the one connection that the policy
/// allows (`fos-sqciw`). Its use is spent and does not come back when it is
/// dead, so there is no second connection.
fn killed() -> std::io::Result<String> {
    let left = || {
        let policy = std::fs::read_to_string("/proc/self/warden")?;
        policy
            .lines()
            .find_map(|line| line.strip_prefix("net_uses_remaining="))
            .and_then(|uses| uses.parse::<u64>().ok())
            .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidData))
    };
    let mut uses = vec![left()?];
    let mut command = Command::new("/data/bin/hello");
    let mut child = command.arg("hold").stdout(Stdio::piped()).spawn()?;
    let mut said = [0; 4];
    let from = child.stdout.as_mut();
    from.ok_or(std::io::ErrorKind::BrokenPipe)?
        .read_exact(&mut said)?;
    uses.push(left()?);
    child.kill()?;
    let signal = child.wait()?.signal();
    uses.push(left()?);
    let next = TcpStream::connect(SocketAddr::from(([10, 0, 2, 2], 7)));
    let next = next.map_err(|error| error.raw_os_error());
    uses.push(left()?);
    Ok(format!(
        "sent={} signal={signal:?} uses={uses:?} next={:?}",
        said == *b"sent",
        next.err()
    ))
}

fn child() -> std::io::Result<()> {
    let add: u8 = std::env::var("ADD")
        .ok()
        .and_then(|add| add.parse().ok())
        .unwrap_or(0);
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes)?;
    for byte in &mut bytes {
        *byte += add;
    }
    let mut out = std::io::stdout();
    out.write_all(&bytes)?;
    out.flush()
}

/// Print what a part of the program found, and say whether it worked.
fn part(name: &str, found: std::io::Result<String>) -> bool {
    match &found {
        Ok(text) => println!("{name}: {text}"),
        Err(error) => println!("{name}: {error}"),
    }
    found.is_ok()
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("child") => return ExitCode::from(if child().is_ok() { 7 } else { 8 }),
        Some("sleep") => {
            std::thread::sleep(Duration::from_secs(1));
            return ExitCode::from(7);
        }
        Some("spin") => loop {
            std::hint::spin_loop();
        },
        Some("work") => {
            print!("{}", work());
            return ExitCode::SUCCESS;
        }
        // The other half, for another guest: one alone takes too long on a
        // busy host.
        Some("files") => {
            let files = part("many files", many_files());
            let time = part("naps", naps()) & part("busy", busy());
            return ExitCode::from(u8::from(!(files && time)));
        }
        Some("lost") => {
            return ExitCode::from(u8::from(!part("lost", lost())));
        }
        Some("cut") => {
            return ExitCode::from(u8::from(!part("cut", cut())));
        }
        Some("tree") => {
            return ExitCode::from(u8::from(!part("tree", tree())));
        }
        Some("limited") => {
            return ExitCode::from(u8::from(!part("limited", limited())));
        }
        Some("hold") => return ExitCode::from(if hold().is_ok() { 7 } else { 8 }),
        Some("killed") => {
            return ExitCode::from(u8::from(!part("killed", killed())));
        }
        _ => {}
    }
    let begun = Instant::now();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for word in "one fish two fish red fish blue fish".split(' ') {
        *counts.entry(word).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort();
    let roots: f64 = (1..=64).map(|n| f64::from(n).sqrt()).sum();
    let args: Vec<String> = std::env::args().collect();
    println!("hello from std: {counts:?} roots={roots:.6} args={args:?}");
    // Past the break and the first arenas, then back.
    let big: Vec<u64> = (0..16_384).collect();
    let sum: u64 = big.iter().sum();
    println!("heap sum={sum} monotonic={}", Instant::now() >= begun);
    let (large, fresh) = large();
    println!("big: {large}");
    let own = part("own file", own_file());
    let tcp = part("tcp", tcp());
    let children = part("children", children());
    if sum == 134_209_536 && counts.len() == 5 && fresh && own && tcp && children {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
