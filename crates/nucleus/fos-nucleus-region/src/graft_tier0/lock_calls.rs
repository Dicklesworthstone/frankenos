//! The locks that Linux programs hold on files, and the calls for them, decided
//! once for every embedding (`fos-gmu0o.3.10`, plan §14.2 and §18.4). The lab and
//! the booted guest each keep one table for a zone and say what a descriptor
//! names. Neither decides about a lock itself.
//!
//! There are three kinds. A record lock belongs to a process, a lock of an open
//! file (`F_OFD_SETLK`) to the opening, whoever shares it. Both are about bytes,
//! and meet each other. A `flock` belongs to the opening too, but is about the
//! whole file and meets only its own kind.
//!
//! Random sequences of these calls were asked of a running Linux, and the table
//! gave the same answers. It differs on purpose in one place, `is_deadlock`.

use super::file_calls::{Files, Kind};
use super::linux_abi::{
    Syscall,
    common::{
        errno::{EAGAIN, EBADF, EDEADLK, EINVAL, ENOLCK, EOVERFLOW},
        flock::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN},
        lock_place::{FLOCK_BYTES, L_LEN, L_PID, L_START, L_TYPE, L_WHENCE},
        lock_type::{F_RDLCK, F_UNLCK, F_WRLCK},
        record_lock::{F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLK, F_SETLKW},
        seek::{SEEK_CUR, SEEK_END, SEEK_SET},
    },
};
use fos_frame_sync::AllocBudget;
pub use fos_nucleus_collections::CollectionError;
use fos_nucleus_collections::FallibleVec;

/// The most locks that one table holds, so that a program cannot fill the
/// kernel's memory with them. One more is refused with `ENOLCK`.
pub const MAX_LOCKS: usize = 512;

/// The last byte that a file can have.
const END: u64 = i64::MAX as u64;

/// Who holds a lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    Process(u64),
    Opening(u64),
}

/// A lock that somebody holds or wants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lock {
    pub file: u64,
    pub owner: Owner,
    /// Whether it is a `flock`.
    pub whole: bool,
    /// Whether it keeps out those that only read, too.
    pub writes: bool,
    pub first: u64,
    pub last: u64,
}

impl Lock {
    fn is_like(&self, other: &Self) -> bool {
        self.file == other.file && self.whole == other.whole
    }

    /// Whether `other` is a lock of the same owner on the same file.
    fn goes_with(&self, other: &Self) -> bool {
        self.is_like(other) && self.owner == other.owner
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    /// Whether nobody can have one while somebody else holds the other.
    fn excludes(&self, other: &Self) -> bool {
        self.is_like(other)
            && self.owner != other.owner
            && (self.writes || other.writes)
            && self.overlaps(other)
    }
}

/// The locks of a zone.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Locks {
    /// Those of one owner on one file do not overlap. They stand together, by
    /// where they start, and the owner that has held some for longest is first.
    /// `F_GETLK` shows the first that is in the way.
    held: FallibleVec<Lock>,
}

impl Locks {
    pub const fn new() -> Self {
        Self {
            held: FallibleVec::new(),
        }
    }

    pub fn as_slice(&self) -> &[Lock] {
        self.held.as_slice()
    }

    /// The lock in the way of `wanted`, if there is one.
    pub fn in_the_way(&self, wanted: &Lock) -> Option<Lock> {
        let mut held = self.held.as_slice().iter();
        held.find(|held| held.excludes(wanted)).copied()
    }

    /// Take `wanted`, or say what is in the way. What its owner held of those
    /// bytes becomes part of it. An error changes nothing.
    pub fn take(
        &mut self,
        wanted: Lock,
        budget: &mut AllocBudget,
    ) -> Result<Option<Lock>, CollectionError> {
        // One lock comes, and one that it lies inside of becomes two.
        self.make_room(2, budget)?;
        if wanted.whole {
            if self.held.as_slice().contains(&wanted) {
                return Ok(None);
            }
            // The other sort of `flock` is given up first, even if the new one
            // is then refused (`flock(2)`).
            self.held.retain(|held| !held.goes_with(&wanted));
        }
        if let Some(held) = self.in_the_way(&wanted) {
            return Ok(Some(held));
        }
        let mut held = self.held.as_slice().iter();
        let own = held.position(|held| held.goes_with(&wanted));
        self.cut(&wanted, budget)?;
        // One that ends where this begins, or begins where it ends, is one with it.
        let mut wanted = wanted;
        self.held.retain(|held| {
            let joined = held.goes_with(&wanted)
                && held.writes == wanted.writes
                && (held.last + 1 == wanted.first || wanted.last + 1 == held.first);
            if joined {
                wanted.first = wanted.first.min(held.first);
                wanted.last = wanted.last.max(held.last);
            }
            !joined
        });
        // Behind those of its owner that start before it.
        let own = own.unwrap_or(self.held.len());
        let held = self.held.as_slice().iter().skip(own);
        let before = held.take_while(|held| held.goes_with(&wanted) && held.first < wanted.first);
        let at = own + before.count();
        self.held.try_insert(at, wanted, budget)?;
        Ok(None)
    }

    /// Give up what the owner of `freed` holds of its bytes. An error changes
    /// nothing.
    pub fn give_up(
        &mut self,
        freed: &Lock,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        let mut held = self.held.as_slice().iter();
        if held
            .any(|held| held.goes_with(freed) && held.first < freed.first && freed.last < held.last)
        {
            self.make_room(1, budget)?;
        }
        self.cut(freed, budget)
    }

    fn make_room(&mut self, more: usize, budget: &mut AllocBudget) -> Result<(), CollectionError> {
        if self.held.len() + more > MAX_LOCKS {
            return Err(CollectionError::AllocFailed);
        }
        self.held.try_reserve(more, budget)
    }

    /// [`Self::give_up`], with room for one more lock.
    fn cut(&mut self, freed: &Lock, budget: &mut AllocBudget) -> Result<(), CollectionError> {
        let mut behind = None;
        for at in 0..self.held.len() {
            let Some(held) = self.held.get_mut(at) else {
                break;
            };
            if !held.goes_with(freed) || !held.overlaps(freed) {
                continue;
            }
            if held.first < freed.first {
                if freed.last < held.last {
                    let first = freed.last + 1;
                    // Of one owner's, only one can reach over both ends.
                    behind = Some((at + 1, Lock { first, ..*held }));
                }
                held.last = freed.first - 1;
            } else if freed.last < held.last {
                held.first = freed.last + 1;
            }
        }
        // What still overlaps lies inside of it.
        self.held
            .retain(|held| !held.goes_with(freed) || !held.overlaps(freed));
        match behind {
            // Nothing was taken out if one lock reached over both ends.
            Some((at, behind)) => self.held.try_insert(at, behind, budget),
            None => Ok(()),
        }
    }

    /// `process` closed a descriptor of `file`, or ended. This ends its record
    /// locks there, whichever descriptor it took them with.
    pub fn closed(&mut self, process: u64, file: u64) {
        let owner = Owner::Process(process);
        self.held
            .retain(|held| held.owner != owner || held.file != file);
    }

    /// The last descriptor of `opening` is gone.
    pub fn ended(&mut self, opening: u64) {
        let owner = Owner::Opening(opening);
        self.held.retain(|held| held.owner != owner);
    }

    /// Whether the owner of `wanted` would wait for itself in the end, because
    /// one in the way of it waits for one that waits for it. `waits` are the
    /// locks that are waited for.
    ///
    /// As on Linux, only a process that asks for a record lock is told. What it
    /// has to wait for may belong to an opening, which waits as soon as one
    /// process does so with it. Linux misses some (`fcntl_locking(2)`), as when
    /// several locks are in the way. This finds them all.
    pub fn is_deadlock(
        &self,
        wanted: &Lock,
        waits: impl Iterator<Item = Lock> + Clone,
        budget: &mut AllocBudget,
    ) -> Result<bool, CollectionError> {
        if matches!(wanted.owner, Owner::Opening(_)) {
            return Ok(false);
        }
        // What has to be had before `wanted` can be, each once.
        let mut before = FallibleVec::new();
        before.try_push(*wanted, budget)?;
        let mut at = 0;
        while let Some(next) = before.get(at).copied() {
            at += 1;
            let held = self.held.as_slice().iter();
            for held in held.filter(|held| held.excludes(&next)) {
                if held.owner == wanted.owner {
                    return Ok(true);
                }
                for wait in waits.clone().filter(|wait| wait.owner == held.owner) {
                    if !before.as_slice().contains(&wait) {
                        before.try_push(wait, budget)?;
                    }
                }
            }
        }
        Ok(false)
    }
}

/// What a descriptor names, as far as its locks go.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opened {
    /// The same for every opening of a file, and for no other file of the zone.
    pub file: u64,
    /// The same for all descriptors that share an opening, and for no others.
    pub opening: u64,
}

/// The process that made the call, and the locks of its zone.
pub trait Locking: Files {
    fn process(&self) -> u64;

    /// What `fd` names. It is open, and not with `O_PATH`.
    fn opened(&self, fd: u32) -> Opened;

    fn locks(&mut self) -> (&mut Locks, &mut AllocBudget);

    /// Whether the caller would wait for itself, as [`Locks::is_deadlock`] says
    /// with what the other processes of the zone wait for.
    fn is_deadlock(&mut self, wanted: &Lock) -> Result<bool, CollectionError>;
}

/// What comes of a call of this group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Return(i64),
    /// The process waits until nothing is in the way of this lock, takes it, and
    /// the call returns 0. It must not be made again, for the bytes that it
    /// names may be others by then.
    Wait(Lock),
}

/// What comes of `call`, or `None` if it is not of this group.
pub fn answer<L: Locking>(
    caller: &mut L,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<Outcome>, L::Stop> {
    // All but the pointer are an `int`.
    let (fd, second) = (args[0] as u32, u64::from(args[1] as u32));
    let outcome = match (call, second) {
        (Syscall::Flock, op) => flock(caller, fd, op),
        (
            Syscall::Fcntl,
            F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW,
        ) => fcntl(caller, fd, second, args[2])?,
        _ => return Ok(None),
    };
    Ok(Some(outcome))
}

fn flock<L: Locking>(caller: &mut L, fd: u32, op: u64) -> Outcome {
    let kind = op & !LOCK_NB;
    // Linux takes some other operations, which `flock(2)` does not name.
    if !matches!(kind, LOCK_SH | LOCK_EX | LOCK_UN) {
        return Outcome::Return(-EINVAL);
    }
    if caller.open(fd).is_none() {
        return Outcome::Return(-EBADF);
    }
    let Opened { file, opening } = caller.opened(fd);
    let wanted = Lock {
        file,
        owner: Owner::Opening(opening),
        whole: true,
        writes: kind == LOCK_EX,
        first: 0,
        last: END,
    };
    if kind == LOCK_UN {
        return Outcome::Return(give_up(caller, &wanted));
    }
    take(caller, wanted, op & LOCK_NB == 0)
}

#[inline(never)]
fn fcntl<L: Locking>(caller: &mut L, fd: u32, cmd: u64, at: u64) -> Result<Outcome, L::Stop> {
    let refuse = |errno: i64| Ok(Outcome::Return(-errno));
    let Some(open) = caller.open(fd) else {
        return refuse(EBADF);
    };
    let mut raw = [0u8; FLOCK_BYTES];
    if let Err(errno) = caller.read(at, &mut raw)? {
        return Ok(Outcome::Return(errno));
    }
    let asks = matches!(cmd, F_GETLK | F_OFD_GETLK);
    let of_the_opening = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
    let kind = u64::from(u16::from_le_bytes(field(&raw, L_TYPE)));
    let known =
        matches!(kind, F_RDLCK | F_WRLCK) || kind == F_UNLCK && (!asks || cmd == F_OFD_GETLK);
    if asks && !known {
        return refuse(EINVAL);
    }
    let (place, size) = match open.kind {
        Kind::File | Kind::Dir => caller.place(fd),
        _ => (0, None),
    };
    let base = match u64::from(u16::from_le_bytes(field(&raw, L_WHENCE))) {
        SEEK_SET => 0,
        SEEK_CUR => place,
        // A file that is made when it is read has no size.
        SEEK_END => size.unwrap_or(0),
        _ => return refuse(EINVAL),
    };
    let start = i64::from_le_bytes(field(&raw, L_START));
    let len = i64::from_le_bytes(field(&raw, L_LEN));
    let (first, last) = match bytes(base, start, len) {
        Ok(range) => range,
        Err(errno) => return Ok(Outcome::Return(errno)),
    };
    if !known {
        return refuse(EINVAL);
    }
    // One can only lock out those that write if one can read, and those that
    // read if one can write.
    if !asks && (kind == F_RDLCK && open.reads.is_err() || kind == F_WRLCK && open.writes.is_err())
    {
        return refuse(EBADF);
    }
    if of_the_opening && field(&raw, L_PID) != [0; 4] {
        return refuse(EINVAL);
    }
    let Opened { file, opening } = caller.opened(fd);
    let wanted = Lock {
        file,
        owner: if of_the_opening {
            Owner::Opening(opening)
        } else {
            Owner::Process(caller.process())
        },
        whole: false,
        writes: kind == F_WRLCK,
        first,
        last,
    };
    if !asks {
        return Ok(if kind == F_UNLCK {
            Outcome::Return(give_up(caller, &wanted))
        } else {
            take(caller, wanted, matches!(cmd, F_SETLKW | F_OFD_SETLKW))
        });
    }
    let locks = caller.locks().0;
    let found = if kind == F_UNLCK {
        // The opening asks for its own.
        let mut held = locks.as_slice().iter();
        held.find(|held| held.goes_with(&wanted) && held.overlaps(&wanted))
            .copied()
    } else {
        locks.in_the_way(&wanted)
    };
    let mut put = |at: usize, bytes: &[u8]| raw[at..at + bytes.len()].copy_from_slice(bytes);
    if let Some(held) = found {
        let kind = if held.writes { F_WRLCK } else { F_RDLCK };
        put(L_TYPE, &(kind as u16).to_le_bytes());
        put(L_WHENCE, &(SEEK_SET as u16).to_le_bytes());
        put(L_START, &held.first.to_le_bytes());
        let len = if held.last == END {
            0
        } else {
            held.last - held.first + 1
        };
        put(L_LEN, &len.to_le_bytes());
        let process = match held.owner {
            Owner::Process(process) => process as u32,
            // No process holds it.
            Owner::Opening(_) => u32::MAX,
        };
        put(L_PID, &process.to_le_bytes());
    } else {
        // All else stays as it was.
        put(L_TYPE, &(F_UNLCK as u16).to_le_bytes());
    }
    let written = caller.write(at, &raw)?;
    Ok(Outcome::Return(written.map_or_else(|errno| errno, |()| 0)))
}

/// Take `wanted`, or say what the program is told that cannot have it now.
fn take<L: Locking>(caller: &mut L, wanted: Lock, waits: bool) -> Outcome {
    let (locks, budget) = caller.locks();
    Outcome::Return(match locks.take(wanted, budget) {
        Ok(None) => 0,
        Ok(Some(_)) if !waits => -EAGAIN,
        Ok(Some(_)) => match caller.is_deadlock(&wanted) {
            Ok(false) => return Outcome::Wait(wanted),
            Ok(true) => -EDEADLK,
            Err(_) => -ENOLCK,
        },
        Err(_) => -ENOLCK,
    })
}

fn give_up<L: Locking>(caller: &mut L, freed: &Lock) -> i64 {
    let (locks, budget) = caller.locks();
    locks.give_up(freed, budget).map_or(-ENOLCK, |()| 0)
}

fn field<const N: usize>(raw: &[u8; FLOCK_BYTES], at: usize) -> [u8; N] {
    core::array::from_fn(|byte| raw[at + byte])
}

/// The first and the last byte that a `struct flock` names, from `base` on. A
/// length of zero is up to the end of the longest file, and with one below zero
/// the bytes lie before the start.
fn bytes(base: u64, start: i64, len: i64) -> Result<(u64, u64), i64> {
    let start = start.checked_add_unsigned(base).ok_or(-EOVERFLOW)?;
    let first = if len < 0 {
        start.checked_add(len)
    } else {
        Some(start)
    };
    let first = first
        .filter(|_| start >= 0)
        .and_then(|first| u64::try_from(first).ok());
    let first = first.ok_or(-EINVAL)?;
    let last = match len {
        0 => END,
        1.. => start.checked_add(len - 1).ok_or(-EOVERFLOW)? as u64,
        // `first` is below it.
        _ => start as u64 - 1,
    };
    Ok((first, last))
}

#[cfg(test)]
mod tests {
    //! Processes on a running Linux made the calls of `tests/linux_locks.txt`,
    //! and what came of each is recorded there. Here the same calls are answered
    //! again, by what the lab and the booted guest share.

    use super::*;
    use crate::elf_loader::TargetIsa;
    use crate::graft_tier0::GraftExecFault;
    use crate::graft_tier0::calls::Program;
    use crate::graft_tier0::file_calls::{MAX_DIRECTORY, Open, Part, Sealed, Way};
    use crate::graft_tier0::linux_abi::common::errno::{EFAULT, EINTR};
    use crate::graft_tier0::linux_calls::Calls;
    use alloc::{
        collections::BTreeMap,
        format,
        string::{String, ToString},
        vec::Vec,
    };
    use core::{convert::Infallible, ops::RangeInclusive};

    const RECORDED: &str = include_str!("../../tests/linux_locks.txt");

    /// What descriptors share.
    struct Shared {
        file: u64,
        open: Open,
        place: u64,
        names: usize,
    }

    #[derive(Clone, Default)]
    struct Process {
        fds: BTreeMap<u32, u64>,
        /// Those that close on `execve`.
        closes: Vec<u32>,
        waits: Option<Lock>,
    }

    #[derive(Default)]
    struct Zone {
        processes: BTreeMap<u64, Process>,
        openings: BTreeMap<u64, Shared>,
        sizes: BTreeMap<u64, u64>,
        locks: Locks,
        opened: u64,
        /// The process that makes the call, and its `struct flock` at 0x1000.
        caller: u64,
        raw: [u8; FLOCK_BYTES],
        budget: AllocBudget,
    }

    impl Zone {
        fn new() -> Self {
            let processes = BTreeMap::from([(100, Process::default())]);
            Self {
                processes,
                caller: 100,
                ..Self::default()
            }
        }

        fn process(&mut self) -> &mut Process {
            self.processes.get_mut(&self.caller).unwrap()
        }

        fn id(&self, fd: u32) -> Option<u64> {
            self.processes[&self.caller].fds.get(&fd).copied()
        }

        /// Another descriptor of `opening`, which is `fd` or the lowest free one.
        fn name(&mut self, opening: u64, fd: Option<u32>) -> i64 {
            let fds = &mut self.process().fds;
            let fd = fd
                .or_else(|| (3..).find(|fd| !fds.contains_key(fd)))
                .unwrap();
            fds.insert(fd, opening);
            self.openings.get_mut(&opening).unwrap().names += 1;
            fd.into()
        }

        fn shut(&mut self, fd: u32) -> i64 {
            let caller = self.caller;
            let Some(id) = self.process().fds.remove(&fd) else {
                return -EBADF;
            };
            self.process().closes.retain(|closes| *closes != fd);
            let shared = self.openings.get_mut(&id).unwrap();
            shared.names -= 1;
            self.locks.closed(caller, shared.file);
            if shared.names == 0 {
                self.openings.remove(&id);
                self.locks.ended(id);
            }
            0
        }

        fn call(&mut self, call: Syscall, args: [u64; 3]) -> Option<i64> {
            let [fd, second, third] = args;
            let Ok(outcome) = answer(self, call, [fd, second, third, 0, 0, 0]);
            match outcome.unwrap() {
                Outcome::Return(value) => Some(value),
                Outcome::Wait(wanted) => {
                    self.process().waits = Some(wanted);
                    None
                }
            }
        }

        fn fcntl(&mut self, fd: i64, cmd: u64, told: [i64; 5]) -> Option<i64> {
            let mut raw = [0xA5; FLOCK_BYTES];
            let mut put = |at: usize, from: &[u8]| raw[at..at + from.len()].copy_from_slice(from);
            put(L_TYPE, &(told[0] as u16).to_le_bytes());
            put(L_WHENCE, &(told[1] as u16).to_le_bytes());
            put(L_START, &told[2].to_le_bytes());
            put(L_LEN, &told[3].to_le_bytes());
            put(L_PID, &(told[4] as u32).to_le_bytes());
            self.raw = raw;
            self.call(Syscall::Fcntl, [fd as u64, cmd, 0x1000])
        }

        /// What came of a line up to its ` = `, as it is recorded.
        fn step(&mut self, line: &str) -> String {
            let words: Vec<&str> = line.split(' ').collect();
            let number = |at: usize| words[at].parse::<i64>().unwrap();
            self.caller = 100 + number(0) as u64;
            let caller = self.caller;
            let fd = |at: usize| number(at) as u32;
            let value = match words[1] {
                "open" => {
                    self.opened += 1;
                    let (id, how) = (self.opened, words[3]);
                    let open = Open::new(Kind::File, how.contains('r'), how.contains('w'));
                    let file = u64::from(words[2].as_bytes()[0]);
                    let shared = Shared {
                        file,
                        open,
                        place: 0,
                        names: 0,
                    };
                    self.openings.insert(id, shared);
                    let fd = self.name(id, None);
                    if words.get(4) == Some(&"cloexec") {
                        self.process().closes.push(fd as u32);
                    }
                    Some(fd)
                }
                "dup" => Some(self.id(fd(2)).map_or(-EBADF, |id| self.name(id, None))),
                "dup2" => Some(match self.id(fd(2)) {
                    None => -EBADF,
                    Some(_) if fd(2) == fd(3) => number(3),
                    Some(id) => {
                        self.shut(fd(3));
                        self.name(id, Some(fd(3)))
                    }
                }),
                "close" => Some(self.shut(fd(2))),
                "seek" => Some(self.id(fd(2)).map_or(-EBADF, |id| {
                    self.openings.get_mut(&id).unwrap().place = number(3) as u64;
                    number(3)
                })),
                "size" => {
                    let file = self.openings[&self.id(fd(2)).unwrap()].file;
                    self.sizes.insert(file, number(3) as u64);
                    Some(0)
                }
                "fork" => {
                    let child = self.process().clone();
                    for id in child.fds.values() {
                        self.openings.get_mut(id).unwrap().names += 1;
                    }
                    self.processes.insert(100 + number(2) as u64, child);
                    Some(0)
                }
                "exec" => {
                    for fd in self.process().closes.clone() {
                        self.shut(fd);
                    }
                    Some(0)
                }
                "exit" => {
                    let fds: Vec<u32> = self.process().fds.keys().copied().collect();
                    for fd in fds {
                        self.shut(fd);
                    }
                    self.processes.remove(&caller);
                    Some(0)
                }
                "signal" => self.process().waits.take().map(|_| -EINTR),
                "flock" => self.call(Syscall::Flock, [number(2) as u64, number(3) as u64, 0]),
                "fcntl" => {
                    let (cmd, told) = (number(3) as u64, core::array::from_fn(|at| number(4 + at)));
                    let value = self.fcntl(number(2), cmd, told);
                    // What the manual does not name is nobody's to write.
                    assert_eq!(
                        (&self.raw[4..8], &self.raw[28..]),
                        (&[0xA5; 4][..], &[0xA5; 4][..])
                    );
                    if value == Some(0) && matches!(cmd, F_GETLK | F_OFD_GETLK) {
                        let word = |at| i16::from_le_bytes(field(&self.raw, at));
                        let long = |at| i64::from_le_bytes(field(&self.raw, at));
                        let pid = i32::from_le_bytes(field(&self.raw, L_PID));
                        let (kind, whence) = (word(L_TYPE), word(L_WHENCE));
                        let (start, len) = (long(L_START), long(L_LEN));
                        return format!("0 : {kind} {whence} {start} {len} {pid}");
                    }
                    value
                }
                other => panic!("{other}"),
            };
            value.map_or("waits".into(), |value| value.to_string())
        }
    }

    impl Program for Zone {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            TargetIsa::Aarch64
        }

        fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            if va != 0x1000 {
                return Ok(Err(-EFAULT));
            }
            into.copy_from_slice(&self.raw);
            Ok(Ok(()))
        }

        fn write(&mut self, _: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            self.raw.copy_from_slice(from);
            Ok(Ok(()))
        }
    }

    impl Files for Zone {
        fn open(&self, fd: u32) -> Option<Open> {
            Some(self.openings[&self.id(fd)?].open)
        }

        fn place(&self, fd: u32) -> (u64, Option<u64>) {
            let shared = &self.openings[&self.id(fd).unwrap()];
            let size = self.sizes.get(&shared.file).copied();
            (shared.place, Some(size.unwrap_or(0)))
        }

        fn set_place(&mut self, _: u32, _: u64) {
            unreachable!()
        }

        fn transfer(
            &mut self,
            _: u32,
            _: Way,
            _: Option<u64>,
            _: &[Part],
        ) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn resize(&mut self, _: u32, _: u64) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn sync(&mut self, _: u32) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn sync_all(&mut self) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn close_range(&mut self, _: RangeInclusive<u32>, _: bool) {
            unreachable!()
        }

        fn limit(&self) -> u32 {
            unreachable!()
        }

        fn reserved(&self, _: u32) -> bool {
            unreachable!()
        }

        fn flags(&self, _: u32) -> Option<u64> {
            unreachable!()
        }

        fn set_flags(&mut self, _: u32, _: u64) {
            unreachable!()
        }

        fn closes(&self, _: u32) -> bool {
            unreachable!()
        }

        fn set_closes(&mut self, _: u32, _: bool) {
            unreachable!()
        }

        fn copy(&mut self, _: u32, _: u32) -> Result<(), i64> {
            unreachable!()
        }

        fn refuse_control(&mut self, _: u64) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn sealed(&self, _: u32) -> Option<Sealed> {
            unreachable!()
        }

        fn seal(&mut self, _: u32, _: u64) -> Result<(), i64> {
            unreachable!()
        }

        fn open_nameless(&mut self, _: &[u8], _: (u16, u64), _: u64) -> Result<u32, i64> {
            unreachable!()
        }

        fn refuse_huge(&mut self) -> Result<i64, Infallible> {
            unreachable!()
        }

        fn directory(&self, _: &mut [u8; MAX_DIRECTORY]) -> Option<usize> {
            unreachable!()
        }

        fn open_pipe(&mut self, _: u64) -> Result<[u32; 2], i64> {
            unreachable!()
        }

        fn close(&mut self, _: u32) -> Option<i64> {
            unreachable!()
        }

        fn budget(&mut self) -> &mut AllocBudget {
            &mut self.budget
        }
    }

    impl Locking for Zone {
        fn process(&self) -> u64 {
            self.caller
        }

        fn opened(&self, fd: u32) -> Opened {
            let opening = self.id(fd).unwrap();
            let file = self.openings[&opening].file;
            Opened { file, opening }
        }

        fn locks(&mut self) -> (&mut Locks, &mut AllocBudget) {
            (&mut self.locks, &mut self.budget)
        }

        fn is_deadlock(&mut self, wanted: &Lock) -> Result<bool, CollectionError> {
            let waits = self.processes.values().filter_map(|process| process.waits);
            self.locks.is_deadlock(wanted, waits, &mut self.budget)
        }
    }

    /// How many calls of a recorded sequence were made, or the first of them that
    /// comes out differently.
    fn replay<'a>(lines: impl Iterator<Item = &'a str>) -> Result<usize, String> {
        let (mut zone, mut made) = (Zone::new(), 0);
        for line in lines {
            let mut parts = line.split(" | ");
            let (call, told) = parts.next().unwrap().split_once(" = ").unwrap();
            let own = zone.step(call);
            if own != told {
                return Err(format!("{line}: {own}"));
            }
            for went in parts {
                let (process, told) = went.split_once(" = ").unwrap();
                let process = 100 + process.parse::<u64>().unwrap();
                let waits = zone
                    .processes
                    .get_mut(&process)
                    .and_then(|own| own.waits.take());
                let wanted = waits.ok_or_else(|| format!("{line}: nobody waited"))?;
                if (zone.locks.take(wanted, &mut zone.budget), told) != (Ok(None), "0") {
                    return Err(format!("{line}: {process} still waits"));
                }
            }
            let mut waits = zone.processes.values().filter_map(|process| process.waits);
            if waits.any(|wanted| zone.locks.in_the_way(&wanted).is_none()) {
                return Err(format!("{line}: another one goes on"));
            }
            made += 1;
        }
        Ok(made)
    }

    fn sequences() -> impl Iterator<Item = Vec<&'static str>> {
        let calls =
            |part: &'static str| part.lines().filter(|line| !line.starts_with('#')).collect();
        let parts = RECORDED.split("\n\n").map(calls);
        parts.filter(|calls: &Vec<&str>| !calls.is_empty())
    }

    #[test]
    fn fos_gmu0o_3_10_the_lab_answers_on_locks_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let wrong = Calls::locks("/calls", "/more").wrong_in_the_lab(isa);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
        }
    }

    /// The lab runs one program at a time, so nothing could end such a wait.
    #[test]
    fn fos_gmu0o_3_10_the_lab_stops_a_program_that_waits_for_a_lock() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for whole in [false, true] {
                let fault = Calls::stopped_by_its_own_lock(isa, whole);
                assert_eq!(fault, Some(GraftExecFault::WaitsForLock), "{isa:?} {whole}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_10_this_linux_answers_on_locks_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::place_to_work;

            let place = place_to_work("locks", |_| true);
            let [first, second] = ["first", "second"].map(|name| place.join(name));
            let calls = Calls::locks(first.to_str().unwrap(), second.to_str().unwrap());
            let wrong = calls.wrong_on_this_linux("locks");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let removed = [first, second].map(|made| std::fs::remove_file(made).is_ok());
            assert_eq!(removed, [true; 2], "the program makes both files");
            std::fs::remove_dir(&place).unwrap();
        }
    }

    #[test]
    fn fos_gmu0o_3_10_the_check_notices_each_wrong_answer_on_locks() {
        Calls::locks("/calls", "/more").assert_each_mistake_shows(0);
    }

    #[test]
    fn fos_gmu0o_3_10_locks_are_as_linux_recorded_them() {
        let (mut asked, mut made) = (0, 0);
        for calls in sequences() {
            match replay(calls.iter().copied()) {
                Ok(count) => made += count,
                Err(wrong) => panic!("{wrong}\nin {calls:#?}"),
            }
            asked += 1;
        }
        assert_eq!((asked, made), (50, 357));
    }

    /// Whatever else had been recorded, the replay would not have agreed.
    #[test]
    fn fos_gmu0o_3_10_each_recorded_answer_can_fail() {
        for calls in sequences() {
            for (at, line) in calls.iter().enumerate() {
                let mut others = Vec::new();
                for (from, _) in line.match_indices([' ']) {
                    // Each word behind the first " = " is an answer.
                    let told = line.find(" = ").unwrap() + 2;
                    let word = line[from + 1..].split(' ').next().unwrap();
                    if from >= told && !matches!(word, "=" | ":" | "|") {
                        let after = &line[from + 1 + word.len()..];
                        others.push(format!("{} 7777{after}", &line[..from]));
                    }
                }
                assert!(!others.is_empty(), "{line}");
                if let Some((before, _)) = line.split_once(" | ") {
                    others.push(before.into());
                }
                for other in others {
                    let mut calls = calls.clone();
                    calls[at] = &other;
                    assert!(replay(calls.into_iter()).is_err(), "{other}");
                }
            }
        }
    }

    /// Nothing is lost of what a process holds when there is no room for more.
    #[test]
    fn fos_gmu0o_3_10_a_lock_that_finds_no_room_changes_nothing() {
        let mut zone = Zone::new();
        zone.step("0 open a rw");
        for at in 0.. {
            let before = zone.locks.clone();
            match zone.fcntl(3, F_SETLK, [1, 0, at * 2, 1, 0]) {
                Some(0) => assert_eq!(zone.locks.as_slice().len(), at as usize + 1),
                other => {
                    assert_eq!((other, &zone.locks), (Some(-ENOLCK), &before));
                    break;
                }
            }
        }
        // One place is left, for an unlock that makes two of one.
        assert_eq!(zone.locks.as_slice().len(), MAX_LOCKS - 1);
        assert_eq!(zone.fcntl(3, F_SETLK, [2, 0, 0, 3, 0]), Some(0));
        assert_eq!(zone.fcntl(3, F_SETLK, [1, 0, 5000, 10, 0]), Some(0));
        assert_eq!(zone.fcntl(3, F_SETLK, [2, 0, 5002, 1, 0]), Some(0));
        assert_eq!(zone.fcntl(3, F_SETLK, [2, 0, 5004, 1, 0]), Some(0));
        assert_eq!(zone.locks.as_slice().len(), MAX_LOCKS);
        let full = zone.locks.clone();
        assert_eq!(zone.fcntl(3, F_SETLK, [2, 0, 5006, 1, 0]), Some(-ENOLCK));
        assert_eq!(zone.call(Syscall::Flock, [3, LOCK_EX, 0]), Some(-ENOLCK));
        assert_eq!(zone.locks, full);
        assert_eq!(zone.fcntl(3, F_SETLK, [2, 0, 0, 0, 0]), Some(0));
        assert_eq!(zone.locks, Locks::default());
    }

    #[test]
    fn fos_gmu0o_3_10_a_lock_that_gets_no_memory_changes_nothing() {
        // What a call finds, and the call: a lock, two for one, a flock of the
        // other sort, a cut, and one that would wait.
        let cases = [
            ("0 open a rw", "0 fcntl 3 6 1 0 0 1 0"),
            (
                "0 open a rw\n0 fcntl 3 6 1 0 0 9 0",
                "0 fcntl 3 6 0 0 3 1 0",
            ),
            ("0 open a rw\n0 flock 3 1", "0 flock 3 2"),
            (
                "0 open a rw\n0 fcntl 3 6 1 0 0 9 0",
                "0 fcntl 3 6 2 0 3 1 0",
            ),
            (
                "0 open a rw\n0 fork 1\n0 fcntl 3 6 1 0 0 9 0",
                "1 fcntl 3 7 1 0 0 1 0",
            ),
        ];
        for (found, call) in cases {
            let zone = || {
                let mut zone = Zone::new();
                for line in found.lines() {
                    zone.step(line);
                }
                // A copy has room for what it holds and no more.
                zone.locks = zone.locks.clone();
                zone
            };
            let mut paid = zone();
            paid.budget = AllocBudget::unlimited();
            assert_ne!(paid.step(call), (-ENOLCK).to_string(), "{call}");
            assert!(paid.budget.allocations > 0, "{call}");
            for nth in 1..=paid.budget.allocations {
                let mut zone = zone();
                let before = zone.locks.clone();
                zone.budget = AllocBudget::fail_on(nth);
                assert_eq!(zone.step(call), (-ENOLCK).to_string(), "{call}, {nth}");
                assert_eq!(zone.locks, before, "{call}, {nth}");
            }
        }
    }

    /// Such calls are not in the record, for they leave it open what a process
    /// is told, or need another pointer.
    #[test]
    fn fos_gmu0o_3_10_the_other_arguments() {
        let mut zone = Zone::new();
        zone.step("0 open a rw");
        for (call, args, told) in [
            // A bad pointer comes after a bad descriptor, and the upper halves of
            // the other arguments are nobody's.
            (Syscall::Fcntl, [3, F_SETLK, 0], -EFAULT),
            (Syscall::Fcntl, [9, F_SETLK, 0], -EBADF),
            (Syscall::Flock, [3 | 1 << 32, LOCK_EX | 1 << 32, 0], 0),
            // Linux takes this one, which no manual names. See `docs/spec/graft.md`.
            (Syscall::Flock, [3, 32 | LOCK_SH, 0], -EINVAL),
        ] {
            assert_eq!(zone.call(call, args), Some(told), "{call:?} {args:?}");
        }
        let other = answer(&mut zone, Syscall::Fcntl, [3, 1, 0, 0, 0, 0]);
        assert_eq!(other, Ok(None), "not one of these commands");
    }
}
