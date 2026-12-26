//! Interactive RUN.01 workload for a pinned, disposable REL.01 guest.
//! The same Linux ELF is exec'd for each app and each pipeline stage.
#![forbid(unsafe_code)]

use fos_sh::exec::text_counts;
use fos_sh::guest::{
    BUFFER, Command, Input, Job, MAX_LINE, Note, Notes, Process, checkpoint_id, save, transform,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command as Exec, Stdio};

const APP: &str = "/data/bin/desk";
const HELP: &str = "   WORK     run primes 10000    run file       inspect
   FILES    save NAME TEXT      ls             cat NAME    wc NAME
   SERVICE  start               ping 42        restart     stop
   JOBS     tree                cancel         reboot
   HISTORY  witness [filter]    atlas [cut]    help        quit";

struct Data;

impl Notes for Data {
    type File = File;

    fn create_new(&self, note: &Note) -> io::Result<File> {
        File::create_new(note.path())
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn read(&self, note: &Note) -> io::Result<String> {
        let mut line = String::new();
        File::open(note.path())?
            .take((MAX_LINE + 1) as u64)
            .read_to_string(&mut line)?;
        let text = line.strip_suffix('\n').ok_or(io::ErrorKind::InvalidData)?;
        if line.len() > MAX_LINE
            || text.trim().is_empty()
            || !text.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(line)
    }
}

fn inventory() -> io::Result<(u64, Vec<String>)> {
    let mut last = 0;
    let mut notes = Vec::new();
    for entry in fs::read_dir("/data")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(id) = checkpoint_id(name) {
            last = last.max(id);
        } else if let Some(note) = name.strip_prefix("note-").and_then(Note::named) {
            notes.push(note.name().to_owned());
        }
    }
    notes.sort_unstable();
    Ok((last, notes))
}

fn prime_count(limit: u32) -> usize {
    (2..=limit)
        .filter(|&n| !(2..).take_while(|&d| d * d <= n).any(|d| n % d == 0))
        .count()
}

fn file_info() -> io::Result<()> {
    let mut file = File::open(APP)?;
    let mut buf = [0; BUFFER];
    let mut size = 0;
    let mut sum = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n;
        sum += buf[..n].iter().map(|&v| u64::from(v)).sum::<u64>();
    }
    println!("file path={APP} bytes={size} sum={sum}");
    Ok(())
}

fn worker(generation: u64) -> io::Result<()> {
    let mut reader = io::stdin().lock();
    let mut buf = Vec::with_capacity(BUFFER);
    loop {
        buf.clear();
        let n = reader
            .by_ref()
            .take(BUFFER as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if !buf.ends_with(b"\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let line = std::str::from_utf8(&buf[..n - 1]).map_err(io::Error::other)?;
        let (id, value) = line.split_once(' ').ok_or(io::ErrorKind::InvalidData)?;
        if id != generation.to_string() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let n = value.parse().map_err(io::Error::other)?;
        writeln!(io::stdout(), "{generation} {}", transform(n, generation))?;
        io::stdout().flush()?;
    }
}

struct Worker(Child);
impl Process for Worker {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn stop_and_wait(&mut self) -> io::Result<()> {
        let status = match self.0.try_wait()? {
            Some(status) => status,
            None => match self.0.kill() {
                Ok(()) => self.0.wait()?,
                // The downstream process can finish on EOF between poll and kill.
                Err(e) => self.0.try_wait()?.ok_or(e)?,
            },
        };
        println!(
            "   reaped pid={} signal={} code={}",
            self.pid(),
            status.signal().unwrap_or(0),
            status.code().unwrap_or(-1)
        );
        Ok(())
    }
}

fn send(children: &mut [Worker], id: u64, n: u32) -> io::Result<String> {
    let writer = children
        .first_mut()
        .and_then(|p| p.0.stdin.as_mut())
        .ok_or(io::ErrorKind::BrokenPipe)?;
    writer.write_all(format!("{id} {n}\n").as_bytes())?;
    let reader = children
        .last_mut()
        .and_then(|p| p.0.stdout.as_mut())
        .ok_or(io::ErrorKind::BrokenPipe)?;
    let mut line = String::new();
    io::BufReader::new(reader.take(64)).read_line(&mut line)?;
    Ok(line)
}

fn spawn(job: &mut Job<Worker>) -> io::Result<()> {
    for _ in 0..job.region.active_stages() {
        let input = match job.children.last_mut() {
            Some(prev) => Stdio::from(prev.0.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?),
            None => Stdio::piped(),
        };
        let child = Exec::new(APP)
            .arg("worker")
            .arg(job.region.region_id.to_string())
            .stdin(input)
            .stdout(Stdio::piped())
            .spawn()?;
        job.children.push(Worker(child));
    }
    job.exchange(7, send)?;
    Ok(())
}

fn show(name: &str, job: &Job<Worker>) {
    let pids: Vec<_> = job.children.iter().map(Process::pid).collect();
    let r = &job.region;
    println!(
        "   {name} id={} ready={} pids={pids:?}",
        r.region_id,
        job.ready()
    );
    println!(
        "   stages={}/{} links={} reserved={}/{} bytes",
        r.active_stages(),
        r.budget.max_stages,
        r.open_pipes(),
        r.reserved_bytes(),
        r.budget.max_memory_bytes
    );
}

fn checkpoint(label: &str, generation: u64) -> io::Result<()> {
    // A real, Warden-mediated filesystem operation. Only the guest's own
    // Witness implementation can report whether it reached the journal.
    fs::create_dir(format!("/data/{label}-{generation}"))
}

#[derive(Default)]
struct Desk {
    next: u64,
    service: Option<Job<Worker>>,
    tree: Option<Job<Worker>>,
}

impl Desk {
    fn start(&mut self, tree: bool) -> io::Result<()> {
        let (slot, name, count) = if tree {
            (&mut self.tree, "tree", 2)
        } else {
            (&mut self.service, "service", 1)
        };
        if slot.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.next = self.next.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let job = slot.insert(Job::admit(self.next, count)?);
        if let Err(e) = spawn(job).and_then(|()| checkpoint(name, self.next)) {
            job.drain()?;
            *slot = None;
            return Err(e);
        }
        show(name, job);
        Ok(())
    }

    fn close(&mut self, tree: bool) -> io::Result<()> {
        let (slot, name) = if tree {
            (&mut self.tree, "cancel")
        } else {
            (&mut self.service, "stop")
        };
        let job = slot.as_mut().ok_or(io::ErrorKind::NotFound)?;
        let bytes = job.region.reserved_bytes();
        let id = job.region.region_id;
        job.drain()?;
        println!(
            "   {name} id={id} refunded={bytes} live={} links={} reserved={}",
            job.children.len(),
            job.region.open_pipes(),
            job.region.reserved_bytes()
        );
        *slot = None;
        checkpoint(name, id)
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let a = if self.tree.is_some() {
            self.close(true)
        } else {
            Ok(())
        };
        let b = if self.service.is_some() {
            self.close(false)
        } else {
            Ok(())
        };
        a.and(b)
    }

    fn run(&mut self, cmd: Command) -> io::Result<()> {
        match cmd {
            Command::Help => {
                println!("{HELP}");
                println!("   run primes N   count primes through N (2 to 100000)");
                println!("   run file       read this program from the ext4 disk");
                println!("   save plan a b  save a new note, then try cat plan or wc plan");
                println!("   ls             list notes on this disk");
                println!("   reboot         drain jobs and boot again on this disk");
                println!("   ping N         rotate N left 5 bits, XOR with service ID");
                println!("   restart        wait for the old PID, then start a replacement");
                println!("   tree           connect two workers and check their reply");
                println!("   cancel         reap both workers and release their buffers");
                println!("   inspect        compare shell reservations and kernel grants");
                println!("   witness stop   filter the retained journal by text");
                println!("   atlas 2        query the public view through event 2");
            }
            Command::List => {
                let (_, names) = inventory()?;
                for name in &names {
                    println!("   {name}");
                }
                println!("   notes={}", names.len());
            }
            Command::Cat(note) => print!("   {}", Data.read(&note)?),
            Command::Save(note, text) => {
                let n = save(&Data, &note, &text)?;
                println!(
                    "   saved name={} bytes={n} synced=1 readback=1",
                    note.name()
                );
            }
            Command::Start => self.start(false)?,
            Command::Tree => self.start(true)?,
            Command::Stop => self.close(false)?,
            Command::Cancel => self.close(true)?,
            Command::Restart => {
                self.close(false)?;
                self.start(false)?;
            }
            Command::Ping(n) => {
                let job = self
                    .service
                    .as_mut()
                    .filter(|j| j.ready())
                    .ok_or(io::ErrorKind::NotConnected)?;
                let reply = job.exchange(n, send)?;
                println!("   reply id/value={} input={n}", reply.trim_end());
            }
            Command::File | Command::Primes(_) | Command::Count(_) => {
                let mut app = Exec::new(APP);
                if let Command::Primes(n) = cmd {
                    app.arg("primes").arg(n.to_string());
                } else if let Command::Count(note) = cmd {
                    app.arg("wc").arg(note.name());
                } else {
                    app.arg("file");
                }
                let child = app.stdout(Stdio::piped()).spawn()?;
                let pid = child.id();
                let result = child.wait_with_output()?;
                let text = String::from_utf8(result.stdout).map_err(io::Error::other)?;
                if !result.status.success()
                    || text.len() > 256
                    || !text.ends_with('\n')
                    || text.lines().count() != 1
                {
                    return Err(io::Error::other("application failed"));
                }
                print!("   exec pid={pid} exit=0 {text}");
            }
            Command::Inspect => {
                println!("   SHELL JOBS   reservations count worker buffers");
                if let Some(job) = &self.service {
                    show("service", job);
                }
                if let Some(job) = &self.tree {
                    show("tree", job);
                }
                println!(
                    "   jobs={}",
                    usize::from(self.service.is_some()) + usize::from(self.tree.is_some())
                );
                for name in ["session", "mcp", "warden"] {
                    let text = proc_view(name)?;
                    println!("   {}   /proc/self/{name}", name.to_ascii_uppercase());
                    for line in text.lines() {
                        println!("     {line}");
                    }
                }
            }
            Command::Witness(term) => {
                let text = proc_view("witness")?;
                let mut count = 0;
                for row in text
                    .lines()
                    .filter(|r| term.as_ref().is_none_or(|t| r.contains(t)))
                {
                    println!("   {row}");
                    count += 1;
                }
                println!("   witness matched={count} scope=retained");
            }
            Command::Atlas(cut) => {
                let text = proc_view("atlas")?;
                if !text.lines().any(|v| v == "replay_match=1")
                    || !text.lines().any(|v| v == "invariants=ok")
                {
                    return Err(io::Error::other("Atlas replay incomplete"));
                }
                for row in text.lines() {
                    println!("   {row}");
                }
                if let Some(cut) = cut {
                    let mut dev = OpenOptions::new().read(true).write(true).open("/dev/mcp")?;
                    dev.write_all(format!("atlas_query 1 0 {cut}").as_bytes())?;
                    let mut answer = String::new();
                    dev.take(385).read_to_string(&mut answer)?;
                    if answer.len() > 384 || !answer.ends_with('\n') {
                        return Err(io::Error::other("Atlas query refused"));
                    }
                    if !answer.starts_with("OK atlas ") {
                        return Err(io::Error::other(atlas_refusal(&answer)));
                    }
                    print!("   {answer}");
                }
            }
            Command::Quit | Command::Reboot => self.shutdown()?,
        }
        Ok(())
    }
}

/// What a refused `atlas_query` says to a person, and what to ask instead.
fn atlas_refusal(answer: &str) -> String {
    let told = |name| {
        let word = answer.split(' ').find_map(|word| word.strip_prefix(name))?;
        word.trim_end().parse::<u64>().ok()
    };
    let why = answer.trim_end().split(' ').nth(1);
    match (why, told("from="), told("seq=")) {
        (Some("atlas_history_lost"), Some(from), Some(seq)) => format!(
            "the log no longer holds the records before {from}, so Atlas cannot tell; \
             ask for {from} to {seq}"
        ),
        (Some("atlas_cut_ahead"), Some(from), Some(seq)) => {
            format!("record {seq} is the newest; ask for {from} to {seq}")
        }
        _ => "Atlas query refused".into(),
    }
}

fn proc_view(name: &str) -> io::Result<String> {
    let mut text = String::new();
    File::open(format!("/proc/self/{name}"))?
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096
        || (text.is_empty() && name != "witness")
        || (!text.is_empty() && !text.ends_with('\n'))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn console() -> io::Result<()> {
    // Linux has no such page. Another error is an answer of FrankenOS, about a damaged log for example.
    if proc_view("witness").is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        return Err(io::Error::other("requires the FrankenOS guest"));
    }
    println!(
        "   F R A N K E N O S    /    {}    /    Graft",
        std::env::consts::ARCH
    );
    println!("   --------------------------------------------------------");
    println!("{HELP}");
    let mut input = Input::default();
    let mut buf = [0; 128];
    let mut desk = Desk {
        next: inventory()?.0,
        ..Desk::default()
    };
    print!("fos> ");
    io::stdout().flush()?;
    loop {
        // The virtio console returns zero on a quiet poll.
        let n = match io::stdin().read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                desk.shutdown()?;
                return Err(e);
            }
        };
        for command in input.feed(&buf[..n]) {
            match command {
                Some(Command::Quit | Command::Reboot) => {
                    desk.shutdown()?;
                    let action = if command == Some(Command::Reboot) {
                        "reboot"
                    } else {
                        "closed"
                    };
                    println!("   {action} jobs=0");
                    return Ok(());
                }
                Some(cmd) => {
                    if let Err(e) = desk.run(cmd) {
                        println!("   error: {e}");
                    }
                }
                None => println!("   error: invalid command (try help)"),
            }
            print!("fos> ");
            io::stdout().flush()?;
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("console") => console(),
        Some("worker") if args.len() == 2 => worker(args[1].parse().map_err(io::Error::other)?),
        Some("file") => file_info(),
        Some("wc") if args.len() == 2 => {
            let note = Note::named(&args[1]).ok_or(io::ErrorKind::InvalidInput)?;
            let (lines, words, bytes) = text_counts(&Data.read(&note)?);
            println!(
                "wc name={} lines={lines} words={words} bytes={bytes}",
                note.name()
            );
            Ok(())
        }
        Some("primes") if args.len() == 2 => {
            let n = args[1].parse().map_err(io::Error::other)?;
            println!("primes through={n} count={}", prime_count(n));
            Ok(())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
