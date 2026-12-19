//! An ordinary Linux program. Built for `x86_64-unknown-linux-musl` or
//! `aarch64-unknown-linux-musl`, the guest runs the unchanged file from its
//! ext4 volume (`fos-a5chj`). Nothing here knows about FrankenOS.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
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

/// What the one service in reach answers, in two parts, to an upload that it
/// is slow to read. It says when it has it all, and times how long this side
/// then sleeps before it ends its half of the stream. Nobody listens on the
/// next port, and no policy allows the last address.
fn tcp() -> std::io::Result<String> {
    let connect = |ip: [u8; 4], port: u16| TcpStream::connect(SocketAddr::from((ip, port)));
    let mut stream = connect([10, 0, 2, 2], 7)?;
    let upload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    stream.write_all(&upload)?;
    stream.read_exact(&mut [0])?;
    let begun = Instant::now();
    std::thread::sleep(Duration::from_secs(1));
    let slept = begun.elapsed().as_secs();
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
        refusal([10, 0, 2, 99], 7)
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

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("child") => return ExitCode::from(if child().is_ok() { 7 } else { 8 }),
        Some("sleep") => {
            std::thread::sleep(Duration::from_secs(1));
            return ExitCode::from(7);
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
    let own = own_file();
    match &own {
        Ok(text) => println!("own file: {text}"),
        Err(error) => println!("own file: {error}"),
    }
    let tcp = tcp();
    match &tcp {
        Ok(text) => println!("tcp: {text}"),
        Err(error) => println!("tcp: {error}"),
    }
    let children = children();
    match &children {
        Ok(text) => println!("children: {text}"),
        Err(error) => println!("children: {error}"),
    }
    let naps = naps();
    match &naps {
        Ok(text) => println!("naps: {text}"),
        Err(error) => println!("naps: {error}"),
    }
    let done = own.is_ok() && tcp.is_ok() && children.is_ok() && naps.is_ok();
    if sum == 134_209_536 && counts.len() == 5 && done {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
