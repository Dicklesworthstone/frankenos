//! An ordinary Linux program. Built for `x86_64-unknown-linux-musl` or
//! `aarch64-unknown-linux-musl`, the guest runs the unchanged file from its
//! ext4 volume (`fos-a5chj`). Nothing here knows about FrankenOS.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{PipeReader, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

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
    for (mut command, path) in [
        (Command::new("/data/bin/hello"), "/"),
        (Command::new("hello"), "/data:/data/bin"),
    ] {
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
    // By the name that this program was given at its own start (`fos-6e1q9`).
    let own = std::env::args_os().next().unwrap_or_default();
    if own != "/data/bin/hello" {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut child = Command::new(own).arg("sleep").spawn()?;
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

/// Work in a directory while the one above it gets another name, and while it is
/// removed and another one gets its name. It is that directory all the while, not its
/// name (`fos-66wle`).
fn moved() -> std::io::Result<String> {
    use std::env::{current_dir, set_current_dir};
    let there = std::path::Path::new("/data/there/in");
    std::fs::create_dir_all("/data/here/in")?;
    set_current_dir("/data/here/in")?;
    std::fs::write("note", "kept")?;
    std::fs::rename("/data/here", "/data/there")?;
    let follows = current_dir()? == there && std::fs::read_to_string("note")? == "kept";
    std::fs::remove_file("note")?;
    std::fs::remove_dir(there)?;
    let path = current_dir().map_err(|error| error.kind());
    std::fs::create_dir(there)?;
    std::fs::write(there.join("other"), "")?;
    let refused = std::fs::File::create("note").map_err(|error| error.raw_os_error());
    let is_old = std::fs::metadata(".")?.nlink() == 0 && !std::fs::exists("other")?;
    set_current_dir("..")?;
    let out = current_dir()? == std::path::Path::new("/data/there");
    set_current_dir("/")?;
    std::fs::remove_dir_all("/data/there")?;
    Ok(format!(
        "follows={follows} path={:?} old={is_old} new={:?} out={out}",
        path.err(),
        refused.err().flatten()
    ))
}

/// Make links, read a file through them and start this program through two of them
/// (`fos-4l01l`). What `/data/links` has at the end stays, so that the host can find the
/// same on the disk.
fn links() -> std::io::Result<String> {
    use std::os::unix::fs::symlink;
    let dir = std::path::Path::new("/data/links");
    std::fs::create_dir(dir)?;
    let at = |name: &str| dir.join(name);
    std::fs::write(at("one"), "one")?;
    std::fs::hard_link(at("one"), at("two"))?;
    symlink("one", at("short"))?;
    // An inode has no room for a text like this one.
    symlink(format!("{}two", "../links/".repeat(8)), at("long"))?;
    symlink("../bin", at("bin"))?;
    symlink("bin/hello", at("hello"))?;
    let read = ["short", "long"].map(|name| std::fs::read_to_string(at(name)).ok());
    let mut hello = Command::new(at("hello"));
    let ran = hello.arg("child").stdin(Stdio::null()).status()?.code();

    // One name goes and the file stays. The link to that name leads nowhere until a
    // program makes a file through it.
    std::fs::remove_file(at("one"))?;
    let names = std::fs::metadata(at("two"))?.nlink();
    let none = std::fs::read(at("short")).map_err(|error| error.kind());
    std::fs::write(at("short"), "new")?;
    std::fs::rename(at("long"), at("moved"))?;
    std::fs::remove_file(at("bin"))?;
    symlink("x".repeat(300), at("gone"))?;
    std::fs::remove_file(at("gone"))?;
    Ok(format!(
        "read={read:?} ran={ran:?} names={names} none={:?} one={} real={}",
        none.err(),
        std::fs::read_to_string(at("one"))?,
        std::fs::canonicalize(at("moved"))?.display()
    ))
}

/// Go on with files whose name is gone (`fos-hs0yo.3`): one that is removed, one whose name another
/// file gets, and a new one that has no bytes yet when it is removed. Each of them is read, written
/// in its middle and past its end, and cut, and is longer than 32 KiB all the while.
fn nameless() -> std::io::Result<String> {
    use std::os::unix::fs::FileExt;
    let dir = std::path::Path::new("/data/gone");
    let at = |name: &str| dir.join(name);
    let text: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::create_dir(dir)?;
    std::fs::write(at("removed"), &text)?;
    std::fs::write(at("replaced"), &text)?;
    std::fs::write(at("other"), "other")?;
    let mut how = std::fs::File::options();
    how.read(true).write(true);
    let removed = how.open(at("removed"))?;
    let replaced = how.open(at("replaced"))?;
    let new = how.create_new(true).open(at("new"))?;
    std::fs::remove_file(at("removed"))?;
    std::fs::rename(at("other"), at("replaced"))?;
    std::fs::remove_file(at("new"))?;
    new.write_all_at(&text, 0)?;

    let holds = |file: &std::fs::File, want: &[u8]| -> std::io::Result<bool> {
        let (mut held, mut len) = (vec![0; want.len() + 1], 0);
        loop {
            match file.read_at(&mut held[len..], len as u64)? {
                0 => return Ok(&held[..len] == want),
                more => len += more,
            }
        }
    };
    let mut right = Vec::new();
    for file in [&removed, &replaced, &new] {
        let mut want = text.clone();
        let mut same = file.metadata()?.nlink() == 0 && holds(file, &want)?;
        for (start, part) in [(32_765, &b"middle"[..]), (50_000, b"past the end")] {
            file.write_all_at(part, start as u64)?;
            want.resize(want.len().max(start + part.len()), 0);
            want[start..][..part.len()].copy_from_slice(part);
        }
        same &= holds(file, &want)?;
        want.truncate(33_000);
        file.set_len(want.len() as u64)?;
        right.push(same & holds(file, &want)?);
    }
    let other = std::fs::read_to_string(at("replaced"))?;
    let names = std::fs::read_dir(dir)?.count();
    drop((removed, replaced, new));
    std::fs::remove_dir_all(dir)?;
    Ok(format!("right={right:?} other={other} names={names}"))
}

/// Give a new file one time before 1970 and one after 2038 and read them back
/// (`fos-k2d41`). It stays, so that the host can read the same ones from the
/// disk. The clock that Linux takes times from moves only every few
/// milliseconds, hence the naps.
fn dates() -> std::io::Result<String> {
    let nap = || std::thread::sleep(Duration::from_millis(20));
    let changed = |of: &std::fs::Metadata| (of.ctime(), of.ctime_nsec());
    let above = std::fs::metadata("/data")?;
    nap();
    let file = std::fs::File::create("/data/dated")?;
    let new = file.metadata()?;
    nap();
    let early = SystemTime::UNIX_EPOCH - Duration::from_secs(86_400) + Duration::from_nanos(1);
    let late = SystemTime::UNIX_EPOCH + Duration::new(4_589_934_592, 999_999_999);
    let times = std::fs::FileTimes::new();
    file.set_times(times.set_accessed(early).set_modified(late))?;
    let now = std::fs::metadata("/data/dated")?;
    let (read, written) = (
        (new.atime(), new.atime_nsec()),
        (new.mtime(), new.mtime_nsec()),
    );
    Ok(format!(
        "new={} read={}+{} written={}+{} later={} same={} above={}",
        read == written && written == changed(&new),
        now.atime(),
        now.atime_nsec(),
        now.mtime(),
        now.mtime_nsec(),
        changed(&new) < changed(&now),
        new.ino() == now.ino(),
        changed(&above) < changed(&std::fs::metadata("/data")?),
    ))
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

/// Connect to the one service in reach, send it a word, and wait for an answer,
/// which it does not give before it has much more. This says what it is about
/// to do, and what it has done.
fn hold() -> std::io::Result<()> {
    let mut out = std::io::stdout();
    let mut say = |word: &[u8]| out.write_all(word).and_then(|()| out.flush());
    say(b"asks")?;
    let mut stream = TcpStream::connect(SocketAddr::from(([10, 0, 2, 2], 7)))?;
    stream.write_all(b"held")?;
    say(b"sent")?;
    stream.read_exact(&mut [0])
}

/// A child in [`hold`] that has said `words`, and whether it waits after that.
fn holder(words: &str) -> std::io::Result<(Child, bool)> {
    let mut command = Command::new("/data/bin/hello");
    let mut child = command.arg("hold").stdout(Stdio::piped()).spawn()?;
    let mut said = vec![0; words.len()];
    let from = child.stdout.as_mut();
    from.ok_or(std::io::ErrorKind::BrokenPipe)?
        .read_exact(&mut said)?;
    let waits = said == words.as_bytes() && becomes(child.id(), 'S');
    Ok((child, waits))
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
    let (mut child, sent) = holder("askssent")?;
    uses.push(left()?);
    child.kill()?;
    let signal = child.wait()?.signal();
    uses.push(left()?);
    let next = TcpStream::connect(SocketAddr::from(([10, 0, 2, 2], 7)));
    let next = next.map_err(|error| error.raw_os_error());
    uses.push(left()?);
    Ok(format!(
        "sent={sent} signal={signal:?} uses={uses:?} next={:?}",
        next.err()
    ))
}

const MIB: usize = 1 << 20;

/// So many bytes are free on this machine.
fn free() -> std::io::Result<usize> {
    let text = std::fs::read_to_string("/proc/meminfo")?;
    text.lines()
        .find_map(|line| line.strip_prefix("MemFree:")?.strip_suffix(" kB"))
        .and_then(|amount| amount.trim().parse::<usize>().ok())
        .map(|amount| amount * 1024)
        .ok_or(std::io::ErrorKind::InvalidData.into())
}

/// Say that this program runs. Then write to `size` bytes, say so too, and keep
/// them until the input ends. They still have to be the same then.
fn fill(size: usize) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    let mut say = |word: &[u8]| out.write_all(word).and_then(|()| out.flush());
    say(b"runs")?;
    // Not zero, and none of the children beside this one has the same.
    let mark = (std::process::id() % 255) as u8 + 1;
    let bytes = std::hint::black_box(vec![mark; size]);
    say(b"full")?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    if std::hint::black_box(&bytes)
        .iter()
        .any(|&byte| byte != mark)
    {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// A child in [`fill`].
fn filler(size: usize, input: &PipeReader, output: Stdio) -> std::io::Result<Child> {
    let mut command = Command::new("/data/bin/hello");
    command.args(["fill", &size.to_string()]);
    command.stdin(input.try_clone()?).stdout(output).spawn()
}

/// Children take all memory that programs may have and keep it, but for less than
/// one more of them needs. That one starts, gets no page at some point, and ends
/// as if somebody had killed it. This program goes on, and the other children
/// find all bytes as they wrote them (`fos-gmu0o.3.3`). Afterwards all of it is
/// free again: the second time the same happens, and no less is left than after
/// the first.
fn exhaust() -> std::io::Result<String> {
    const MOST: usize = 6 * MIB;
    // A child starts with less than this, and with a little more than this it
    // still fits a small address space.
    const START: usize = 8 * MIB;
    let round = || {
        let (input, end) = std::io::pipe()?;
        // They keep their output open for as long as they live, so they share it.
        let (mut said, output) = std::io::pipe()?;
        let mut children = Vec::new();
        let mut full = true;
        while let size @ MIB.. = free()?.saturating_sub(START).min(MOST) {
            children.push(filler(size, &input, output.try_clone()?.into())?);
            let mut words = [0; 8];
            said.read_exact(&mut words)?;
            full &= words == *b"runsfull";
        }
        // This one has an output of its own, which ends with it.
        let mut last = filler(START + MIB, &input, Stdio::piped())?;
        let mut words = String::new();
        let output = last.stdout.take();
        output
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .read_to_string(&mut words)?;
        let signal = last.wait()?.signal();
        // The others still wait for the end of their input.
        for child in &mut children {
            full &= child.try_wait()?.is_none();
        }
        drop(end);
        for child in &mut children {
            full &= child.wait()?.code() == Some(7);
        }
        Ok::<_, std::io::Error>(((children.len(), full, words, signal), free()?))
    };
    let (first, before) = round()?;
    let (second, after) = round()?;
    let (many, full, words, signal) = &first;
    Ok(format!(
        "many={} full={full} last={words} killed={signal:?} same={} free={}",
        *many > 6,
        second == first,
        after >= before
    ))
}

const LOCKED: &str = "/data/locked";

/// This file again, as a child that does `what` with the locked file.
fn locker(what: &str) -> Command {
    let mut command = Command::new("/data/bin/hello");
    command.args(["locker", what]).stdin(Stdio::piped());
    command
}

/// What [`locker`] starts. A lock that somebody else holds is exit code 9.
fn lock_as(what: &str) -> std::io::Result<u8> {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(LOCKED)?;
    match what {
        "try" => match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Ok(9),
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        },
        "wait" => file.lock()?,
        // Until its input ends. Then its end gives the lock back.
        "hold" => {
            file.lock()?;
            println!("held");
            std::io::stdin().read_to_end(&mut Vec::new())?;
        }
        // Its child has the locked file as its output, and outlives it.
        _ => {
            file.lock()?;
            Command::new("/data/bin/hello")
                .arg("child")
                .env("ADD", "1")
                .stdout(file)
                .spawn()?;
        }
    }
    Ok(7)
}

/// Locks between processes, which the standard library takes with `flock`
/// (`fos-gmu0o.3.10`). While this program holds the file, a child is refused.
/// One that waits gets it when the holder unlocks, closes the file or ends.
/// The lock stays while any process has the open file, also after the one
/// that took it has ended.
fn locks() -> std::io::Result<String> {
    let open = || std::fs::File::options().read(true).write(true).open(LOCKED);
    let tried = || -> std::io::Result<_> { Ok(locker("try").spawn()?.wait()?.code()) };
    drop(std::fs::File::create(LOCKED)?);
    let free = tried()?;
    let held = open()?;
    held.lock()?;
    // It closes the same file, but not what holds the lock.
    drop(open()?);
    let refused = tried()?;

    // Each waiter has to be asleep before the lock is given back.
    let waits = |give_back: &mut dyn FnMut() -> std::io::Result<()>| -> std::io::Result<_> {
        let mut child = locker("wait").spawn()?;
        let slept = becomes(child.id(), 'S') && child.try_wait()?.is_none();
        give_back()?;
        Ok((slept, child.wait()?.code()))
    };
    let unlocked = waits(&mut || held.unlock())?;
    let mut again = Some(open()?);
    again.as_ref().map_or(Ok(()), std::fs::File::lock)?;
    let closed = waits(&mut || {
        drop(again.take());
        Ok(())
    })?;
    let mut holder = locker("hold").stdout(Stdio::piped()).spawn()?;
    let mut said = [0; 5];
    let mut out = holder.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
    out.read_exact(&mut said)?;
    let ended = waits(&mut || {
        drop(holder.stdin.take());
        holder.wait().map(|_| ())
    })?;

    let mut parent = locker("leave").spawn()?;
    let mut to = parent.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
    let left = parent.wait()?.code();
    let kept = tried()?;
    to.write_all(b"knbj")?;
    drop(to);
    held.lock()?;
    let wrote = std::fs::read_to_string(LOCKED)?;
    std::fs::remove_file(LOCKED)?;
    Ok(format!(
        "free={free:?} refused={refused:?} unlocked={unlocked:?} closed={closed:?} \
         ended={ended:?} left={left:?} kept={kept:?} wrote={wrote}"
    ))
}

/// The state of process `id` in its `stat`, or none once it is gone.
fn state(id: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// Whether process `id` gets into `wanted` within ten seconds.
fn becomes(id: u32, wanted: char) -> bool {
    (0..2_000).any(|_| {
        let there = state(id) == Some(wanted);
        if !there {
            std::thread::sleep(Duration::from_millis(5));
        }
        there
    })
}

/// The line of `/proc/self/maps` for the memory at `at`.
fn mapping(at: usize) -> std::io::Result<Option<String>> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let hex = |text: &str| usize::from_str_radix(text, 16).unwrap_or(0);
    let holds = |line: &&str| {
        let range = line
            .split(' ')
            .next()
            .and_then(|range| range.split_once('-'));
        range.is_some_and(|(from, to)| (hex(from)..hex(to)).contains(&at))
    };
    Ok(maps.lines().find(holds).map(str::to_string))
}

/// What `/proc`, `/sys` and `/dev` say, against what this program knows of
/// itself (`fos-9xdjs.2`). Every Linux gives this file the same answer, and
/// what does not hold is named.
fn zone() -> std::io::Result<String> {
    use std::fs::{File, read, read_dir, read_link, read_to_string};
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    let (mut right, mut wrong) = (0, Vec::new());
    let mut check = |name: &'static str, holds: bool| {
        if holds {
            right += 1;
        } else {
            wrong.push(name);
        }
    };
    let field = |text: &str, name: &str| -> String {
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        let value = line.and_then(|rest| rest.split_once(':'));
        value.map_or(String::new(), |(_, value)| value.trim().to_string())
    };
    let count = |list: &str| -> usize {
        let number = |text: &str| text.parse::<usize>().unwrap_or(0);
        let part = |part: &str| match part.split_once('-') {
            Some((from, to)) => number(to) + 1 - number(from),
            None => 1,
        };
        list.trim().split(',').map(part).sum()
    };
    let id = std::process::id();

    let exe = std::env::current_exe()?;
    let args: Vec<String> = std::env::args().collect();
    let name = exe.file_name().unwrap_or_default().to_string_lossy();
    check("exe", exe.as_os_str() == args[0].as_str());
    let line: Vec<u8> = args.iter().flat_map(|arg| arg.bytes().chain([0])).collect();
    check("cmdline", read("/proc/self/cmdline")? == line);

    // A file more, then a file less.
    let open = || Ok::<_, std::io::Error>(read_dir("/proc/self/fd")?.count());
    let before = open()?;
    let null = File::open("/dev/null")?;
    check("fd opened", open()? == before + 1);
    let link = read_link(format!("/proc/self/fd/{}", null.as_raw_fd()))?;
    check("fd link", link.as_os_str() == "/dev/null");
    drop(null);
    check("fd closed", open()? == before);

    let heap = std::hint::black_box(vec![1u8; 1 << 20]);
    let at = heap.as_ptr().addr();
    let line = mapping(at)?.unwrap_or_default();
    check("heap mapped", line.contains(" rw-p "));
    drop(heap);
    check("heap unmapped", mapping(at)?.is_none());
    let line = mapping((zone as *const ()).addr())?.unwrap_or_default();
    let code = line.contains(" r-xp ") && line.ends_with(&args[0]);
    check("code", code);
    let here = 0u8;
    let line = mapping((&raw const here).addr())?.unwrap_or_default();
    check(
        "stack",
        line.contains(" rw-p ") && line.ends_with("[stack]"),
    );
    let auxv = read("/proc/self/auxv")?;
    let word = |bytes: &[u8]| usize::from_ne_bytes(bytes.try_into().unwrap_or_default());
    let entries = || {
        let pairs = auxv.as_chunks::<16>().0.iter();
        pairs.map(|pair| (word(&pair[..8]), word(&pair[8..])))
    };
    let entry = |tag: usize| entries().find_map(|(own, value)| (own == tag).then_some(value));
    check(
        "auxv",
        entry(6) == Some(4096) && entries().next_back() == Some((0, 0)),
    );
    check(
        "entry",
        mapping(entry(9).unwrap_or(0))?.is_some_and(|line| line.contains(" r-xp ")),
    );

    // Its name, which it can change, and fifteen bytes of that stay.
    check(
        "comm",
        read_to_string("/proc/self/comm")?.trim_end() == name,
    );
    std::fs::write("/proc/self/comm", "renamed by itself")?;
    let renamed = "renamed by itse";
    check(
        "renamed",
        read_to_string("/proc/self/comm")? == format!("{renamed}\n"),
    );
    let status = read_to_string("/proc/self/status")?;
    let parent = std::os::unix::process::parent_id();
    let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self/comm")?);
    check("status name", field(&status, "Name") == renamed);
    check("status state", field(&status, "State") == "R (running)");
    check("status pid", field(&status, "Pid") == id.to_string());
    check("status ppid", field(&status, "PPid") == parent.to_string());
    check("status threads", field(&status, "Threads") == "1");
    let uids = field(&status, "Uid");
    check(
        "status uid",
        uids.split_whitespace().all(|uid| uid == owner.to_string()),
    );
    let stat = read_to_string("/proc/self/stat")?;
    let rest = stat.strip_prefix(&format!("{id} ({renamed}) R {parent} "));
    check(
        "stat",
        rest.is_some_and(|rest| rest.split(' ').count() == 48),
    );

    // The processors that this program may use, and those of the machine.
    let allowed = count(&field(&status, "Cpus_allowed_list"));
    check(
        "affinity",
        std::thread::available_parallelism()?.get() == allowed,
    );
    let cpus = |set: &str| {
        let list = read_to_string(format!("/sys/devices/system/cpu/{set}"))?;
        Ok::<_, std::io::Error>(count(&list))
    };
    let (online, present, possible) = (cpus("online")?, cpus("present")?, cpus("possible")?);
    check(
        "cpu lists",
        allowed <= online && online <= present && present <= possible,
    );
    let info = read_to_string("/proc/cpuinfo")?;
    let blocks = info.lines().filter(|line| line.starts_with("processor"));
    check("cpuinfo", blocks.count() == online);
    let info = read_to_string("/proc/meminfo")?;
    let bytes = |name: &str| -> u64 {
        let value = field(&info, name);
        value.trim_end_matches(" kB").parse().unwrap_or(0)
    };
    check(
        "meminfo",
        bytes("MemTotal") > bytes("MemFree") && bytes("MemFree") > 0,
    );
    let release = read_to_string("/proc/sys/kernel/osrelease")?;
    check(
        "osrelease",
        release.starts_with(|c: char| c.is_ascii_digit()) && release.ends_with('\n'),
    );

    let kind = |found: std::io::Result<()>| found.err().map(|error| error.kind());
    let none = kind(read("/proc/self/nothing").map(drop));
    check("not there", none == Some(ErrorKind::NotFound));
    let none = kind(read_dir("/proc/self/maps").map(drop));
    check("no directory", none == Some(ErrorKind::NotADirectory));
    let mut write = File::options();
    let none = kind(write.write(true).open("/proc/self/maps").map(drop));
    check(
        "not to be written",
        none == Some(ErrorKind::PermissionDenied),
    );

    let mut some = [1; 8];
    File::open("/dev/zero")?.read_exact(&mut some)?;
    check("zero", some == [0; 8]);
    let full = kind(write.open("/dev/full")?.write_all(b"x"));
    check("full", full == Some(ErrorKind::StorageFull));
    let mut other = [0; 8];
    File::open("/dev/random")?.read_exact(&mut some)?;
    File::open("/dev/urandom")?.read_exact(&mut other)?;
    check("random", some != other && some != [0; 8]);
    check(
        "shm",
        std::fs::metadata("/dev/shm")?.permissions().mode() == 0o41777,
    );
    check(
        "dev fd",
        read_link("/dev/fd")?.as_os_str() == "/proc/self/fd",
    );
    let (mut near, _far) = std::os::unix::net::UnixStream::pair()?;
    near.set_nonblocking(true)?;
    let empty = kind(near.read(&mut some).map(drop));
    check("nonblocking", empty == Some(ErrorKind::WouldBlock));

    // Start through the kernel's link to this program. The child's comm
    // comes from the name passed to exec, independently of argv[0].
    let mut child = Command::new("/proc/self/exe")
        .arg0(&exe)
        .arg("child")
        .stdin(Stdio::piped())
        .spawn()?;
    let of = |file: &str| read_to_string(format!("/proc/{}/{file}", child.id()));
    check("child waits", becomes(child.id(), 'S'));
    check("child comm", of("comm")?.trim_end() == "exe");
    check(
        "child exe",
        read_link(format!("/proc/{}/exe", child.id()))? == exe,
    );
    check(
        "child cmdline",
        of("cmdline")? == format!("{}\0child\0", args[0]),
    );
    check(
        "child ppid",
        field(&of("status")?, "PPid") == id.to_string(),
    );
    let child_id = child.id();
    child.kill()?;
    check("child ended", becomes(child_id, 'Z'));
    child.wait()?;
    check("child gone", state(child_id).is_none());
    Ok(format!("right={right} wrong={wrong:?}"))
}

/// Exchange datagrams with the harness, which is the whole network here
/// (`fos-no9pa`). Look a name up with the C library's own resolver, hear from
/// anybody and then only from a peer, lose what does not fit, find what came
/// during a sleep, hear once that nobody listens, and ask somebody whom the
/// zone's policy does not name.
fn datagrams() -> std::io::Result<String> {
    let gateway = |port| SocketAddr::from(([10, 0, 2, 2], port));
    let mut buffer = [0; 64];
    let mut heard = |socket: &UdpSocket| {
        let (size, from) = socket.recv_from(&mut buffer)?;
        let text = String::from_utf8_lossy(&buffer[..size]);
        std::io::Result::Ok(format!("{text}@{from}"))
    };
    let asked = |port, word: &[u8]| {
        let socket = UdpSocket::bind(("0.0.0.0", 0))?;
        socket.connect(gateway(port))?;
        socket.send(word)?;
        std::io::Result::Ok(socket)
    };
    let found: Vec<_> = ("example.test", 80).to_socket_addrs()?.collect();
    // Nobody is asked for this one. A real Linux may add the address of IPv6.
    let local: Vec<_> = ("localhost", 80)
        .to_socket_addrs()?
        .filter(SocketAddr::is_ipv4)
        .collect();

    let open = UdpSocket::bind(("0.0.0.0", 0))?;
    open.send_to(b"open", gateway(7))?;
    let open = [heard(&open)?, heard(&open)?];

    let peer = asked(7, b"peer")?;
    let own = peer.local_addr()?;
    let first = heard(&peer)?;
    peer.send(b"longer")?;
    let mut short = [0; 4];
    let size = peer.recv(&mut short)?;
    peer.set_nonblocking(true)?;
    let rest = heard(&peer).map_err(|error| error.kind());

    let burst = asked(8, b"late")?;
    std::thread::sleep(Duration::from_secs(1));
    let late = [heard(&burst)?, heard(&burst)?, heard(&burst)?];

    let nobody = asked(9, b"nobody")?;
    let refused = heard(&nobody).map_err(|error| error.kind());
    nobody.set_nonblocking(true)?;
    let again = heard(&nobody).map_err(|error| error.kind());
    let denied = asked(10, b"denied")
        .map(|_| ())
        .map_err(|error| error.kind());
    // The answer from 9 is in flight when 8 asks. Each peer sends its
    // eight bytes only once and checks which connection returns them.
    let (crossed, peeked) = {
        let mut first = TcpStream::connect(gateway(8))?;
        let mut second = TcpStream::connect(gateway(9))?;
        second.write_all(&[9])?;
        first.write_all(&[8])?;
        // Each challenge arrives as one segment. Looking at it twice
        // must neither release it nor take anything from the other peer.
        let (mut look, mut again) = ([0; 8], [0; 8]);
        let n = first.peek(&mut look)?;
        // If a peek consumed the challenge, fail on the first missing
        // byte instead of sleeping until the harness times out.
        first.set_nonblocking(true)?;
        let m = first.peek(&mut again)?;
        let (mut a, mut b) = ([0; 8], [0; 8]);
        first.read_exact(&mut a)?;
        first.set_nonblocking(false)?;
        second.read_exact(&mut b)?;
        first.write_all(&a)?;
        second.write_all(&b)?;
        let same = n == a.len() && m == n && look == a && again == a;
        (a != b, same)
    };
    // Port 7 never answers TCP. A child waits for it, and this program runs meanwhile
    // and kills it (`fos-zqnn7`).
    let (mut child, connects) = holder("asks")?;
    child.kill()?;
    let killed = child.wait()?.signal();
    Ok(format!(
        "found={found:?} local={local:?} open={open:?} own={} port={} peer={first} short={:?} rest={rest:?} \
         late={late:?} refused={refused:?} again={again:?} denied={denied:?} \
         crossed={crossed} peeked={peeked} connects={connects} killed={killed:?}",
        own.ip(),
        own.port() != 0,
        &short[..size]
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
        Some("locker") => {
            let what = std::env::args().nth(2).unwrap_or_default();
            return ExitCode::from(lock_as(&what).unwrap_or(8));
        }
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
            let zone = part("zone", zone());
            return ExitCode::from(u8::from(!(files && time && zone)));
        }
        Some("zone") => {
            return ExitCode::from(u8::from(!part("zone", zone())));
        }
        Some("lost") => {
            return ExitCode::from(u8::from(!part("lost", lost())));
        }
        Some("cut") => {
            return ExitCode::from(u8::from(!part("cut", cut())));
        }
        Some("tree") => {
            let tree = part("tree", tree()) & part("moved", moved()) & part("links", links());
            let tree = part("nameless", nameless()) && tree;
            let locks = part("locks", locks());
            return ExitCode::from(u8::from(!(part("dates", dates()) && locks && tree)));
        }
        Some("limited") => {
            return ExitCode::from(u8::from(!part("limited", limited())));
        }
        Some("hold") => return ExitCode::from(if hold().is_ok() { 7 } else { 8 }),
        Some("fill") => {
            let size = std::env::args().nth(2).and_then(|size| size.parse().ok());
            let done = size.map(fill);
            return ExitCode::from(if matches!(done, Some(Ok(()))) { 7 } else { 8 });
        }
        Some("exhaust") => {
            return ExitCode::from(u8::from(!part("exhaust", exhaust())));
        }
        Some("datagrams") => {
            return ExitCode::from(u8::from(!part("datagrams", datagrams())));
        }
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
