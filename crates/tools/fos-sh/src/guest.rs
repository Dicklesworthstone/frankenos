//! RUN.01 console protocol and funded child ownership. The same state machine
//! accepts deterministic exit receipts in tests and actual wait results on Graft.
#![forbid(unsafe_code)]

use crate::job_region::{JobBudget, JobRegion, ReversibilityClass, StageSpec};
use std::io::{self, Write};

pub const BUFFER: usize = 4096;
pub const MAX_LINE: usize = 96;

#[derive(Debug, PartialEq, Eq)]
pub struct Note(String);

impl Note {
    pub fn named(name: &str) -> Option<Self> {
        ((1..=11).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then(|| Self(name.into()))
    }

    pub fn name(&self) -> &str {
        &self.0
    }

    pub fn path(&self) -> String {
        format!("/data/note-{}", self.0)
    }
}

pub trait Notes {
    type File: Write;
    fn create_new(&self, note: &Note) -> io::Result<Self::File>;
    fn sync(&self, file: &Self::File) -> io::Result<()>;
    fn read(&self, note: &Note) -> io::Result<String>;
}

pub fn save(notes: &impl Notes, note: &Note, text: &str) -> io::Result<usize> {
    if text.trim().is_empty()
        || text.len() >= MAX_LINE
        || !text.bytes().all(|b| (32..=126).contains(&b))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let line = format!("{text}\n");
    let mut file = notes.create_new(note)?;
    file.write_all(line.as_bytes())?;
    notes.sync(&file)?;
    drop(file);
    if notes.read(note)? != line {
        return Err(io::Error::other("note readback differs"));
    }
    Ok(line.len())
}

pub fn checkpoint_id(name: &str) -> Option<u64> {
    let (action, id) = name.split_once('-')?;
    if !matches!(action, "service" | "tree" | "cancel" | "stop") {
        return None;
    }
    number(id).map(u64::from)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Inspect,
    Primes(u32),
    File,
    Save(Note, String),
    List,
    Cat(Note),
    Count(Note),
    Start,
    Ping(u32),
    Restart,
    Stop,
    Tree,
    Cancel,
    Witness(Option<String>),
    Atlas(Option<u64>),
    Quit,
    Reboot,
}

fn number(s: &str) -> Option<u32> {
    s.bytes()
        .all(|c| c.is_ascii_digit())
        .then(|| s.parse().ok())?
}

pub fn parse(line: &str) -> Option<Command> {
    if line.len() > MAX_LINE || !line.bytes().all(|c| (32..=126).contains(&c)) {
        return None;
    }
    let words: Vec<_> = line.split_ascii_whitespace().collect();
    Some(match words.as_slice() {
        ["help"] => Command::Help,
        ["inspect"] => Command::Inspect,
        ["run", "primes", n] => Command::Primes(number(n).filter(|n| (2..=100_000).contains(n))?),
        ["run", "file"] => Command::File,
        ["save", name, _, ..] => {
            let tail = line
                .trim()
                .strip_prefix("save")?
                .trim_start()
                .strip_prefix(name)?
                .trim_start();
            Command::Save(Note::named(name)?, tail.into())
        }
        ["ls"] => Command::List,
        ["cat", name] => Command::Cat(Note::named(name)?),
        ["wc", name] => Command::Count(Note::named(name)?),
        ["reboot"] => Command::Reboot,
        ["start"] => Command::Start,
        ["ping", n] => Command::Ping(number(n)?),
        ["restart"] => Command::Restart,
        ["stop"] => Command::Stop,
        ["tree"] => Command::Tree,
        ["cancel"] => Command::Cancel,
        ["witness"] => Command::Witness(None),
        ["witness", term] if term.len() <= 32 => Command::Witness(Some(term.to_string())),
        ["atlas"] => Command::Atlas(None),
        ["atlas", cut] => Command::Atlas(Some(u64::from(number(cut)?))),
        ["quit"] => Command::Quit,
        _ => return None,
    })
}

/// A truncated prefix must never execute, even if it ends in a valid command.
#[derive(Default)]
pub struct Input {
    line: Vec<u8>,
    overflow: bool,
}

impl Input {
    pub fn feed<'a>(&'a mut self, bytes: &'a [u8]) -> impl Iterator<Item = Option<Command>> + 'a {
        bytes.iter().filter_map(|&byte| self.push(byte))
    }

    pub fn push(&mut self, byte: u8) -> Option<Option<Command>> {
        if byte != b'\n' {
            if self.line.len() < MAX_LINE {
                self.line.push(byte);
            } else {
                self.overflow = true;
            }
            return None;
        }
        let parsed = if self.overflow {
            None
        } else {
            std::str::from_utf8(&self.line).ok().and_then(parse)
        };
        self.line.clear();
        self.overflow = false;
        Some(parsed)
    }
}

/// Each stage must actually process the input. Include the generation to
/// prevent a delayed reply from a previous job satisfying a readiness check.
pub fn transform(n: u32, generation: u64) -> u32 {
    n.rotate_left(5) ^ generation as u32
}

pub trait Process {
    fn pid(&self) -> u32;
    fn stop_and_wait(&mut self) -> io::Result<()>;
}

pub struct Job<P> {
    pub region: JobRegion,
    pub children: Vec<P>,
    ready: bool,
    draining: bool,
}

impl<P: Process> Job<P> {
    pub fn admit(generation: u64, stages: usize) -> io::Result<Self> {
        let mut region = JobRegion::new(
            generation,
            JobBudget {
                max_stages: 2,
                max_pipes: 1,
                max_memory_bytes: (2 * BUFFER) as u64,
                cancel_cleanup_steps: 4,
            },
        );
        if !(1..=2).contains(&stages) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let plan = vec![
            StageSpec {
                name: "worker".into(),
                memory_bytes: BUFFER as u64,
                reversibility: ReversibilityClass::R1Reversible,
                warden_approved: false,
                blocked_reader: true,
                dry_run: false,
            };
            stages
        ];
        region.start_pipeline(&plan).map_err(io::Error::other)?;
        Ok(Self {
            region,
            children: Vec::with_capacity(stages),
            ready: false,
            draining: false,
        })
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn exchange(
        &mut self,
        input: u32,
        send: impl FnOnce(&mut [P], u64, u32) -> io::Result<String>,
    ) -> io::Result<String> {
        self.ready = false;
        if self.draining
            || self.children.is_empty()
            || self.children.len() != self.region.active_stages()
        {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let reply = send(&mut self.children, self.region.region_id, input)?;
        if !self.verify(input, &reply) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.ready = true;
        Ok(reply)
    }

    fn verify(&self, input: u32, reply: &str) -> bool {
        if self.draining
            || self.children.is_empty()
            || self.children.len() != self.region.active_stages()
        {
            return false;
        }
        let id = self.region.region_id;
        let expected = self.children.iter().fold(input, |n, _| transform(n, id));
        reply == format!("{id} {expected}\n")
    }

    pub fn drain(&mut self) -> io::Result<()> {
        self.ready = false;
        self.draining = true;
        // Retain every unreaped child, even if an earlier wait failed.
        let mut failure = None;
        self.children
            .retain_mut(|child| match child.stop_and_wait() {
                Ok(()) => false,
                Err(error) => {
                    failure = Some(error);
                    true
                }
            });
        if let Some(error) = failure {
            return Err(error);
        }
        self.region.cancel_and_drain();
        self.region.assert_quiescent().map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Disk {
        committed: RefCell<Option<Vec<u8>>>,
        fail_sync: bool,
        corrupt_read: bool,
    }

    impl Notes for Disk {
        type File = Vec<u8>;

        fn create_new(&self, _: &Note) -> io::Result<Self::File> {
            if self.committed.borrow().is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(Vec::new())
        }

        fn sync(&self, file: &Self::File) -> io::Result<()> {
            if self.fail_sync {
                return Err(io::Error::other("injected sync failure"));
            }
            self.committed.replace(Some(file.clone()));
            Ok(())
        }

        fn read(&self, _: &Note) -> io::Result<String> {
            let mut bytes = self
                .committed
                .borrow()
                .clone()
                .ok_or(io::ErrorKind::NotFound)?;
            if self.corrupt_read {
                bytes.pop();
            }
            String::from_utf8(bytes).map_err(io::Error::other)
        }
    }

    #[test]
    fn notes_require_sync_fresh_names_and_exact_readback() {
        let note = Note::named("plan_1").unwrap();
        assert_eq!(note.path(), "/data/note-plan_1");
        for bad in [
            "save ../bin bad",
            "save test  ",
            "wc /bin",
            "cat a/b",
            "cat abcdefghijkl",
            "reboot now",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(
            parse("save   plan_1  a  b"),
            Some(Command::Save(Note::named("plan_1").unwrap(), "a  b".into()))
        );
        let mut disk = Disk {
            fail_sync: true,
            ..Disk::default()
        };
        assert!(save(&disk, &note, "lost").is_err());
        assert!(disk.read(&note).is_err());
        disk.fail_sync = false;
        assert_eq!(save(&disk, &note, "a  b").unwrap(), 5);
        assert_eq!(
            save(&disk, &note, "changed").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(disk.read(&note).unwrap(), "a  b\n");
        assert_eq!(
            crate::exec::text_counts(&disk.read(&note).unwrap()),
            (1, 2, 5)
        );
        let damaged = Disk {
            corrupt_read: true,
            ..Disk::default()
        };
        assert!(save(&damaged, &note, "test").is_err());
        assert_eq!(checkpoint_id("tree-13"), Some(13));
        assert_eq!(checkpoint_id("note-42"), None);
        assert_eq!(checkpoint_id("stop-1x"), None);
    }

    struct Model(u32, bool);
    impl Process for Model {
        fn pid(&self) -> u32 {
            self.0
        }
        fn stop_and_wait(&mut self) -> io::Result<()> {
            if std::mem::take(&mut self.1) {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn split_input_never_runs_a_truncated_or_invalid_command() {
        let mut input = Input::default();
        let mut results = Vec::new();
        for part in [
            "run pri",
            "mes 97\n",
            "quit",
            &" ".repeat(MAX_LINE),
            "\nhelp\n",
        ] {
            results.extend(input.feed(part.as_bytes()));
        }
        assert_eq!(
            results,
            [Some(Command::Primes(97)), None, Some(Command::Help)]
        );
        assert_eq!(
            input.feed(b"help\nstart\npin").collect::<Vec<_>>(),
            [Some(Command::Help), Some(Command::Start)]
        );
        assert_eq!(
            input.feed(b"g 0\nquit\n").collect::<Vec<_>>(),
            [Some(Command::Ping(0)), Some(Command::Quit)]
        );
        for bad in [
            "quit;",
            "ping -4",
            "run primes 100001",
            "ping 4294967296",
            "stop now",
            "a\x1b",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn waits_and_generation_bind_replies_and_refunds() {
        let mut service = Job::admit(1, 1).unwrap();
        service.children.push(Model(43, true));
        let valid = |_: &mut [Model], _, _| Ok("1 33\n".to_string());
        service.exchange(1, valid).unwrap();
        assert!(service.ready());
        assert!(
            service
                .exchange(1, |_, _, _| Err(io::ErrorKind::BrokenPipe.into()))
                .is_err()
        );
        assert!(!service.ready());
        assert!(service.exchange(1, |_, _, _| Ok("2 33\n".into())).is_err());
        assert!(!service.ready());
        assert!(service.drain().is_err());
        assert!(service.exchange(1, valid).is_err());
        service.drain().unwrap();
        assert_eq!(service.region.reserved_bytes(), 0);
        let mut job = Job::admit(3, 2).unwrap();
        job.children.push(Model(41, true));
        assert!(!job.verify(1, "3 35\n"));
        job.children.push(Model(42, false));
        assert!(job.verify(1, "3 1123\n"));
        assert!(!job.verify(1, "2 1123\n"));
        assert!(!job.verify(1, "3 1124\n"));
        assert!(job.drain().is_err());
        assert_eq!(job.children[0].pid(), 41);
        assert_eq!(job.children.len(), 1);
        assert_eq!(job.region.reserved_bytes(), 8192);
        assert_eq!(job.region.open_pipes(), 1);
        job.drain().unwrap();
        assert!(job.children.is_empty());
        assert!(!job.verify(1, "3 1\n"));
        assert_eq!(job.region.active_reservations(), 0);
        assert_eq!(job.region.reserved_bytes(), 0);
        assert_eq!(job.region.open_pipes(), 0);
        assert!(Job::<Model>::admit(4, 3).is_err());
        let mut partial = Job::admit(4, 2).unwrap();
        partial.children.push(Model(43, false));
        partial.drain().unwrap();
        assert_eq!(partial.region.active_stages(), 0);
    }
}
