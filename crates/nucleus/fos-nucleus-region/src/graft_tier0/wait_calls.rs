//! The Linux calls that wait for files, and the files that are made to be waited
//! for: a counter, a timer and a set of other files (`fos-6ne5g`, plan §14.2). They
//! are decided once for every embedding, which supplies [`Waiting`]: what each of its
//! open files shows, and how a process waits.
//!
//! What a file *shows* and what is *news* about it are two things. A file that shows
//! the same as before can have news, such as more bytes in a pipe that nobody has read.
//! An entry of a set stands in the queue of its set from the time that news with a bit
//! it asks for came, and it is given with what its file shows when the set is asked.
//! Whatever changes what a file shows has to say so with [`Sets::news`].
//!
//! All of this was asked of a running Linux. The questions and the answers are in
//! `linux_calls.rs`.

use super::calls::{from_sigset, from_timespec, to_timespec, to_timeval, waiting_clock};
use super::file_calls::{Files, Part, Way, part_by_part};
use super::linux_abi::{
    Syscall, aarch64,
    common::{
        epoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD},
        epoll_flag::{EPOLLET, EPOLLEXCLUSIVE, EPOLLONESHOT, EPOLLWAKEUP},
        errno::{EAGAIN, EBADF, EEXIST, EFAULT, EINVAL, ELOOP, ENOENT, ENOMEM, ENOSPC, EPERM},
        eventfd::EFD_SEMAPHORE,
        layout::{
            counter, fdset_word, itimerspec, kernel_sigset, pollfd, pselect6_sigarg, timespec,
            timeval,
        },
        open::{O_CLOEXEC, O_NONBLOCK},
        poll::{POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM},
        timerfd_flag::{TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET},
    },
    x86_64,
};
use crate::elf_loader::TargetIsa;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// What a file shows that can be read, and what one shows that takes more.
pub const READS: u32 = POLLIN | POLLRDNORM;
pub const WRITES: u32 = POLLOUT | POLLWRNORM;

/// These count whether a program asks for them or not.
const ALWAYS: u32 = POLLERR | POLLHUP;

/// A file that a program makes to wait for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Made {
    Counter(Counter),
    Timer(Timer),
    /// What is in it is in [`Sets`], under the number of its open file.
    Set,
}

impl Made {
    /// What it shows when the machine's clock shows `now`. [`Sets::shows`] says it of a
    /// set.
    pub fn shows(&self, now: u64) -> u32 {
        match self {
            Self::Counter(counter) => counter.shows(),
            Self::Timer(timer) if timer.expired(now) > 0 => POLLIN,
            Self::Timer(_) | Self::Set => 0,
        }
    }

    /// When the machine's clock shows this it shows something new, if only time is
    /// missing for that.
    pub fn next(&self, now: u64) -> Option<u64> {
        match self {
            Self::Timer(timer) => timer.next(now),
            Self::Counter(_) | Self::Set => None,
        }
    }

    /// The sets that it is in were told that it expired.
    pub fn rang(&mut self) {
        if let Self::Timer(timer) = self {
            timer.told = true;
        }
    }
}

/// The counter of an `eventfd`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counter {
    value: u64,
    /// A read takes one and not all (`EFD_SEMAPHORE`).
    one_by_one: bool,
}

impl Counter {
    pub const fn new(start: u32, one_by_one: bool) -> Self {
        Self {
            value: start as u64,
            one_by_one,
        }
    }

    /// Whether it can grow by `more`. The largest number of all is no value.
    pub fn takes(&self, more: u64) -> bool {
        let sum = self.value.checked_add(more);
        sum.is_some_and(|sum| sum < u64::MAX)
    }

    fn shows(&self) -> u32 {
        let reads = if self.value > 0 { POLLIN } else { 0 };
        let writes = if self.takes(1) { POLLOUT } else { 0 };
        reads | writes
    }

    fn take(&mut self) -> Option<u64> {
        let all = if self.one_by_one { 1 } else { self.value };
        let left = self.value.checked_sub(all).filter(|_| self.value > 0)?;
        self.value = left;
        Some(all)
    }
}

/// The timer of a `timerfd`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timer {
    /// What its clock shows when the machine's is at zero.
    base: u64,
    /// When its clock shows this, it expires, or it did and nobody has read that.
    next: Option<u64>,
    /// It expires again this long after that, if this is not 0.
    every: u64,
    /// The sets that it is in were told that it expired, and nobody has read it or set
    /// it since.
    told: bool,
}

impl Timer {
    pub const fn new(base: u64) -> Self {
        Self {
            base,
            next: None,
            every: 0,
            told: false,
        }
    }

    /// When the machine's clock shows this it expires, if it has not by `now`.
    fn next(&self, now: u64) -> Option<u64> {
        let next = self.next?.saturating_sub(self.base);
        (next > now).then_some(next)
    }

    /// How often it expired by `now` since somebody read that.
    fn expired(&self, now: u64) -> u64 {
        let over = self
            .next
            .and_then(|next| now.saturating_add(self.base).checked_sub(next));
        let again = |over: u64| over.checked_div(self.every).unwrap_or(0);
        over.map_or(0, |over| again(over).saturating_add(1))
    }

    fn take(&mut self, now: u64) -> Option<u64> {
        let times = Some(self.expired(now)).filter(|&times| times > 0)?;
        self.told = false;
        let more = times.saturating_mul(self.every);
        self.next = self
            .next
            .filter(|_| self.every > 0)
            .map(|next| next.saturating_add(more));
        Some(times)
    }

    /// Let it expire after `first`, or at `first` if that `is_a_time`, and never if
    /// that is 0.
    fn set(&mut self, (every, first): (u64, u64), is_a_time: bool, now: u64) {
        let from = if is_a_time {
            0
        } else {
            now.saturating_add(self.base)
        };
        self.next = (first > 0).then(|| from.saturating_add(first));
        self.every = every;
        self.told = false;
    }

    /// Its `itimerspec`: how often it expires, and how long until it does next.
    fn spec(&self, now: u64) -> [u8; itimerspec::STRIDE] {
        let now = now.saturating_add(self.base);
        let left = self.next.map_or(0, |next| match now.checked_sub(next) {
            None => next - now,
            Some(over) => over
                .checked_rem(self.every)
                .map_or(0, |over| self.every - over),
        });
        let mut wire = [0; itimerspec::STRIDE];
        itimerspec::IT_INTERVAL.write(&mut wire, to_timespec(self.every));
        itimerspec::IT_VALUE.write(&mut wire, to_timespec(left));
        wire
    }
}

/// The one of the timers in `files` that expired first, of those that have by `now` and
/// whose sets do not know it yet. [`Made::rang`] says that they do.
pub fn rings<'a>(files: impl Iterator<Item = (u64, &'a Made)>, now: u64) -> Option<u64> {
    let due = files.filter_map(|(file, made)| match made {
        Made::Timer(timer) if !timer.told && timer.expired(now) > 0 => {
            let first = timer.next.map(|at| at.saturating_sub(timer.base));
            Some((first, file))
        }
        _ => None,
    });
    due.min().map(|(_, file)| file)
}

/// The most entries that the sets of a zone have together. Linux has such a limit for
/// each user, and answers the same.
pub const MOST_ENTRIES: usize = 64;

/// The most sets of which each is in the next one (`epoll_ctl(2)`, `ELOOP`).
const MOST_SETS: usize = 5;

/// What an entry of a set is about: an open file under one of its numbers. Another
/// number of the same file can have its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    pub set: u64,
    pub file: u64,
    pub number: u32,
}

/// What a program says about an entry (`struct epoll_event`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Event {
    pub bits: u32,
    /// It gets this back.
    pub data: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    key: Key,
    /// Its file is a set itself.
    is_set: bool,
    asks: Event,
    /// It was asked for once and has been given (`EPOLLONESHOT`).
    spent: bool,
    /// Its place in the queue of its set, if it stands there.
    turn: Option<u64>,
}

impl Entry {
    /// News with one of these bits is news for it.
    fn wants(&self) -> u32 {
        if self.spent {
            0
        } else {
            self.asks.bits | ALWAYS
        }
    }
}

/// The first entry in the queue of a set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct First {
    at: usize,
    pub file: u64,
    /// It is given with these bits, as far as its file shows them, if that is any.
    pub wants: u32,
    pub data: u64,
}

/// The entries of all sets of a zone.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Sets {
    /// In the order they were added.
    entries: FallibleVec<Entry>,
    /// The next place in any queue.
    turns: u64,
}

impl Sets {
    pub const fn new() -> Self {
        Self {
            entries: FallibleVec::new(),
            turns: 0,
        }
    }

    fn position(&self, key: Key) -> Option<usize> {
        let mut entries = self.entries.as_slice().iter();
        entries.position(|entry| entry.key == key)
    }

    /// Put an open file, which `is_set` itself or not and shows `shown` now, in a set.
    pub fn add(
        &mut self,
        (key, is_set): (Key, bool),
        asks: Event,
        shown: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), i64> {
        if self.position(key).is_some() {
            return Err(-EEXIST);
        }
        if is_set && !self.can_hold(key.set, key.file) {
            return Err(-ELOOP);
        }
        if self.entries.len() >= MOST_ENTRIES {
            return Err(-ENOSPC);
        }
        let entry = Entry {
            key,
            is_set,
            asks,
            spent: false,
            turn: None,
        };
        let added = self.entries.try_push(entry, budget);
        added.map_err(|_| -ENOMEM)?;
        self.look(self.entries.len() - 1, shown);
        Ok(())
    }

    fn change(&mut self, key: Key, asks: Event, shown: u32) -> Result<(), i64> {
        let at = self.position(key).ok_or(-ENOENT)?;
        let entry = self.entries.get_mut(at).ok_or(-ENOENT)?;
        if entry.asks.bits & EPOLLEXCLUSIVE != 0 {
            return Err(-EINVAL);
        }
        (entry.asks, entry.spent) = (asks, false);
        self.look(at, shown);
        Ok(())
    }

    fn remove(&mut self, key: Key) -> Result<(), i64> {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.key != key);
        if self.entries.len() < before {
            Ok(())
        } else {
            Err(-ENOENT)
        }
    }

    /// The last descriptor of the open file `file` is gone. If that was a set, all that
    /// was in it goes too.
    pub fn closed(&mut self, file: u64) {
        let of_it = |key: &Key| key.set == file || key.file == file;
        self.entries.retain(|entry| !of_it(&entry.key));
    }

    /// Let a new or changed entry stand in the queue if its file shows `shown` and it
    /// asks for that.
    fn look(&mut self, at: usize, shown: u32) {
        let entry = self.entries.as_slice().get(at);
        if entry.is_some_and(|entry| entry.wants() & shown != 0) {
            let mut due = [false; MOST_ENTRIES];
            if let Some(due) = due.get_mut(at) {
                *due = true;
            }
            self.queue(due);
        }
    }

    /// There is news about the open file `file`, with these bits of `poll`.
    pub fn news(&mut self, file: u64, bits: u32) {
        let mut due = [false; MOST_ENTRIES];
        self.reaches(file, bits, &mut due);
        self.queue(due);
    }

    /// Mark the entries that news with `bits` about `file` reaches.
    fn reaches(&self, file: u64, bits: u32, due: &mut [bool; MOST_ENTRIES]) {
        for (entry, due) in self.entries.as_slice().iter().zip(due) {
            *due |= entry.key.file == file && entry.wants() & bits != 0;
        }
    }

    /// Let the entries that are `due` stand in their queues, the one that was added last
    /// first. That is news about each set that one of them is in, also if it stood there
    /// already. No set is in itself, so this ends.
    fn queue(&mut self, mut due: [bool; MOST_ENTRIES]) {
        let mut seen = [false; MOST_ENTRIES];
        while let Some(at) = due.iter().rposition(|&due| due) {
            due[at] = false;
            if seen[at] {
                continue;
            }
            seen[at] = true;
            let turn = self.turns;
            let Some(entry) = self.entries.get_mut(at) else {
                continue;
            };
            if entry.turn.is_none() {
                entry.turn = Some(turn);
                self.turns += 1;
            }
            let set = entry.key.set;
            self.reaches(set, READS, &mut due);
        }
    }

    /// What the set `set` shows, if each open file that is no set shows what `shown`
    /// says.
    pub fn shows(&self, set: u64, shown: impl Fn(u64) -> u32) -> u32 {
        let entries = self.entries.as_slice();
        // Whether an entry would be given now. That of a set depends on others, and is
        // known after as many rounds as sets can be in each other.
        let mut given = [false; MOST_ENTRIES];
        for (entry, given) in entries.iter().zip(&mut given) {
            *given =
                entry.turn.is_some() && !entry.is_set && entry.wants() & shown(entry.key.file) != 0;
        }
        let gives = |set: u64, given: &[bool; MOST_ENTRIES]| {
            let mut all = entries.iter().zip(given);
            all.any(|(entry, &given)| given && entry.key.set == set)
        };
        for _ in 1..MOST_SETS {
            for (at, entry) in entries.iter().enumerate().take(MOST_ENTRIES) {
                if entry.is_set && entry.turn.is_some() && entry.wants() & READS != 0 {
                    given[at] = gives(entry.key.file, &given);
                }
            }
        }
        if gives(set, &given) { READS } else { 0 }
    }

    /// The bits of which news about the open file `file` could give `set` something: what is asked
    /// of that file in the set, or in a set that is in it. A process that waits for the set waits
    /// for such news, whatever the file shows already.
    pub fn wants(&self, set: u64, file: u64) -> u32 {
        let entries = self.entries.as_slice();
        // Whether an entry is in the set, or in one that is in it.
        let mut within = [false; MOST_ENTRIES];
        for _ in 0..MOST_SETS {
            for (at, entry) in entries.iter().enumerate().take(MOST_ENTRIES) {
                let mut outer = entries.iter().zip(&within);
                within[at] = entry.key.set == set
                    || outer.any(|(outer, &within)| {
                        let leads = within && outer.is_set && outer.wants() & READS != 0;
                        leads && outer.key.file == entry.key.set
                    });
            }
        }
        let asked = entries.iter().zip(&within);
        let asked = asked.filter(|(entry, within)| **within && entry.key.file == file);
        asked.fold(0, |all, (entry, _)| all | entry.wants())
    }

    /// Count the events we can deliver before changing a queue. An entry
    /// can still be queued after another reader drained its file.
    pub(super) fn ready_count(&self, set: u64, shows: impl Fn(u64) -> u32) -> usize {
        self.entries
            .as_slice()
            .iter()
            .filter(|entry| {
                entry.key.set == set
                    && entry.turn.is_some()
                    && entry.wants() & shows(entry.key.file) != 0
            })
            .count()
    }

    /// The end of all queues: an entry that comes later or is given again stands behind it.
    pub const fn end(&self) -> u64 {
        self.turns
    }

    /// The entry of `set` that stands in its queue longest, of those before `end`.
    pub fn first(&self, set: u64, end: u64) -> Option<First> {
        let entries = self.entries.as_slice().iter().enumerate();
        let queue = entries.filter_map(|(at, entry)| {
            let turn = entry.turn.filter(|&turn| turn < end)?;
            (entry.key.set == set).then_some((turn, at))
        });
        let (_, at) = queue.min()?;
        let entry = self.entries.as_slice().get(at)?;
        Some(First {
            at,
            file: entry.key.file,
            wants: entry.wants(),
            data: entry.asks.data,
        })
    }

    /// `first` was given, or its file `shows_nothing` that it wants, and it only leaves the
    /// queue. Nothing else happened to any set since [`Self::first`].
    pub fn gave(&mut self, first: First, shows_nothing: bool) {
        let turn = self.turns;
        let Some(entry) = self.entries.get_mut(first.at) else {
            return;
        };
        let bits = entry.asks.bits;
        entry.turn = None;
        if shows_nothing || bits & EPOLLET != 0 && bits & EPOLLONESHOT == 0 {
            return;
        }
        if bits & EPOLLONESHOT != 0 {
            entry.spent = true;
            return;
        }
        // It is given again and again while its file shows this, in turn with the others.
        entry.turn = Some(turn);
        self.turns += 1;
    }

    /// Whether the set `set` can have the set `file` in it: neither would be in itself,
    /// and no more than [`MOST_SETS`] would be in each other.
    fn can_hold(&self, set: u64, file: u64) -> bool {
        if set == file {
            return false;
        }
        let below = self.nested(file, |key| (key.set, key.file), set);
        let above = self.nested(set, |key| (key.file, key.set), file);
        let both = below.zip(above).map(|(below, above)| below + above);
        both.is_some_and(|both| both + 2 <= MOST_SETS)
    }

    /// How many sets follow one another from `start`, if each entry leads from the first
    /// to the second of what `leads` says. `None` if they lead to `never`.
    fn nested(&self, start: u64, leads: fn(Key) -> (u64, u64), never: u64) -> Option<usize> {
        let entries = self.entries.as_slice();
        // The last step at which each entry was reached.
        let mut reached = [0; MOST_ENTRIES];
        for step in 1..=MOST_SETS {
            let mut goes_on = false;
            for (at, entry) in entries.iter().enumerate().take(MOST_ENTRIES) {
                let (from, to) = leads(entry.key);
                let follows = if step == 1 {
                    from == start
                } else {
                    let mut before = entries.iter().zip(&reached);
                    before.any(|(one, &when)| when == step - 1 && leads(one.key).1 == from)
                };
                if entry.is_set && follows {
                    if to == never {
                        return None;
                    }
                    reached[at] = step;
                    goes_on = true;
                }
            }
            if !goes_on {
                return Some(step - 1);
            }
        }
        Some(MOST_SETS)
    }
}

/// How a call that found nothing goes on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Waited {
    /// It returns this for now, and the embedding makes it again later.
    Later(i64),
    /// The time went on. It looks again.
    Again,
    /// Nothing is left that could end the wait, so there is none.
    Never,
}

/// The open files of the process that made the call, and the process itself.
pub trait Waiting: Files {
    /// The number of the open file that `fd` names, the same one for each descriptor of
    /// it in any process, if a program can use it.
    fn file(&self, fd: u32) -> Option<u64>;

    /// The table of descriptors has room for this many, and `select` looks at none from
    /// there up. It is a multiple of 64.
    fn table(&self) -> u32;

    /// What an open file shows, as of the last [`Self::now`]. `None` if nothing can wait
    /// for it: `poll` finds it ready then, and it can be in no set.
    fn shows(&self, file: u64) -> Option<u32>;

    fn made(&mut self, file: u64) -> Option<&mut Made>;

    fn sets(&mut self) -> (&mut Sets, &mut AllocBudget);

    /// Open a new file on the lowest free descriptor. Of `flags` only `O_NONBLOCK` and
    /// `O_CLOEXEC` are set.
    fn open_made(&mut self, made: Made, flags: u64) -> Result<u32, i64>;

    /// The nanoseconds since the machine started. The sets of each timer that expired by
    /// then have been told.
    fn now(&mut self) -> Result<u64, Self::Stop>;

    /// When the wait ends that this call was in before it was made again, if it was in one
    /// and that has an end.
    fn until(&self) -> Option<u64>;

    /// Block these signals and no others until the call returns to the program.
    fn block(&mut self, signals: u64);

    /// The call goes on once the open file shows one of `bits`,
    fn want(&mut self, file: u64, bits: u32);
    /// or once this set has something to give,
    fn want_set(&mut self, set: u64);
    /// or once this counter can grow by `more`.
    fn want_room(&mut self, counter: u64, more: u64);

    /// Look whether something came from outside for the files that the call wants. If
    /// nothing did and the call `waits`, this may take a while.
    fn listen(&mut self, waits: bool);

    /// Let the process wait for what the call wants, or until the clock shows `until`.
    fn wait(&mut self, until: Option<u64>) -> Result<Waited, Self::Stop>;
}

/// What `call` returns to the program, or `None` if it is not of this group. A
/// descriptor, a count, a time in milliseconds and flags are the low 32 bits of their
/// arguments.
pub fn answer<W: Waiting>(
    caller: &mut W,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, W::Stop> {
    let value = match call {
        Syscall::Poll => {
            let end = poll(caller, (args[0], args[1]), milliseconds(args[2]))?;
            end.0
        }
        Syscall::Ppoll => {
            let how = (args[2], Clock::Nanoseconds, (args[3], args[4]));
            timed(caller, how, |caller, most| {
                poll(caller, (args[0], args[1]), most)
            })?
        }
        Syscall::Select => {
            let how = (args[4], Clock::Microseconds, (0, 0));
            timed(caller, how, |caller, most| select(caller, args, most))?
        }
        Syscall::Pselect6 => match mask_of_select(caller, args[5])? {
            Ok(mask) => {
                let how = (args[4], Clock::Nanoseconds, mask);
                timed(caller, how, |caller, most| select(caller, args, most))?
            }
            Err(errno) => errno,
        },
        Syscall::EpollWait => {
            let most = milliseconds(args[3]);
            events(caller, args, most)?.0
        }
        Syscall::EpollPwait => match block(caller, (args[4], args[5]))? {
            Ok(()) => events(caller, args, milliseconds(args[3]))?.0,
            Err(errno) => errno,
        },
        // This one does not say how much of the time is left.
        Syscall::EpollPwait2 => match time(caller, args[3], Clock::Nanoseconds)? {
            Ok(most) => match block(caller, (args[4], args[5]))? {
                Ok(()) => events(caller, args, most)?.0,
                Err(errno) => errno,
            },
            Err(errno) => errno,
        },
        // The size is an `int` that has to be positive and says nothing else.
        Syscall::EpollCreate if args[0] as i32 <= 0 => -EINVAL,
        Syscall::EpollCreate => open(caller, Made::Set, 0),
        Syscall::EpollCreate1 if low(args[0]) & !O_CLOEXEC != 0 => -EINVAL,
        Syscall::EpollCreate1 => open(caller, Made::Set, low(args[0])),
        Syscall::EpollCtl => control(caller, args)?,
        Syscall::Eventfd => counter(caller, args[0], 0),
        Syscall::Eventfd2 => counter(caller, args[0], low(args[1])),
        Syscall::TimerfdCreate if low(args[1]) & !(O_NONBLOCK | O_CLOEXEC) != 0 => -EINVAL,
        Syscall::TimerfdCreate => match waiting_clock(args[0]) {
            Some(base) => open(caller, Made::Timer(Timer::new(base)), low(args[1])),
            None => -EINVAL,
        },
        Syscall::TimerfdSettime => set_timer(caller, args)?,
        Syscall::TimerfdGettime => {
            let now = caller.now()?;
            match timer_of(caller, args[0] as u32).map(|timer| timer.spec(now)) {
                Ok(spec) => told(caller, args[1], &spec)?,
                Err(errno) => errno,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(value))
}

const fn low(argument: u64) -> u64 {
    argument as u32 as u64
}

/// How long a call may wait that says it in milliseconds. A negative number is no end.
fn milliseconds(argument: u64) -> Option<u64> {
    let time = u64::try_from(argument as i32).ok();
    time.map(|time| time * 1_000_000)
}

fn open<W: Waiting>(caller: &mut W, made: Made, flags: u64) -> i64 {
    let flags = flags & (O_NONBLOCK | O_CLOEXEC);
    caller
        .open_made(made, flags)
        .map_or_else(|errno| errno, i64::from)
}

fn counter<W: Waiting>(caller: &mut W, start: u64, flags: u64) -> i64 {
    if flags & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let counter = Counter::new(start as u32, flags & EFD_SEMAPHORE != 0);
    open(caller, Made::Counter(counter), flags)
}

/// The timer that `fd` names, or what a program is told that asked for one.
fn timer_of<W: Waiting>(caller: &mut W, fd: u32) -> Result<&mut Timer, i64> {
    let file = caller.file(fd).ok_or(-EBADF)?;
    match caller.made(file) {
        Some(Made::Timer(timer)) => Ok(timer),
        _ => Err(-EINVAL),
    }
}

fn set_timer<W: Waiting>(caller: &mut W, args: [u64; 6]) -> Result<i64, W::Stop> {
    let [fd, flags, new_va, old_va, ..] = args;
    let mut wire = [0; itimerspec::STRIDE];
    if let Err(errno) = caller.read(new_va, &mut wire)? {
        return Ok(errno);
    }
    // Nobody sets a clock here, so no timer that asks for it is told that somebody did.
    if low(flags) & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return Ok(-EINVAL);
    }
    let every = itimerspec::IT_INTERVAL.read(&wire);
    let first = itimerspec::IT_VALUE.read(&wire);
    let Some(times) = from_timespec(&every).zip(from_timespec(&first)) else {
        return Ok(-EINVAL);
    };
    let now = caller.now()?;
    let timer = match timer_of(caller, fd as u32) {
        Ok(timer) => timer,
        Err(errno) => return Ok(errno),
    };
    let old = timer.spec(now);
    timer.set(times, flags & TFD_TIMER_ABSTIME != 0, now);
    // One that is set to a time that has passed expires at once.
    caller.now()?;
    // The new time stays also if the program cannot get the old one.
    if old_va == 0 {
        return Ok(0);
    }
    told(caller, old_va, &old)
}

/// What a call returns that does no more than write `wire`.
fn told<W: Waiting>(caller: &mut W, va: u64, wire: &[u8]) -> Result<i64, W::Stop> {
    let written = caller.write(va, wire)?;
    Ok(written.map_or_else(|errno| errno, |()| 0))
}

/// Read or write a [`Made`] file (`eventfd(2)`, `timerfd_create(2)`), as
/// [`Files::transfer`] says.
pub fn transfer<W: Waiting>(
    caller: &mut W,
    fd: u32,
    way: Way,
    parts: &[Part],
) -> Result<i64, W::Stop> {
    let Some(file) = caller.file(fd) else {
        return Ok(-EBADF);
    };
    match (caller.made(file).copied(), way) {
        (Some(Made::Counter(_) | Made::Timer(_)), Way::Read) => take(caller, (fd, file), parts),
        (Some(Made::Counter(_)), Way::Write) => {
            part_by_part(None, parts, |_, part| grow(caller, (fd, file), part))
        }
        _ => Ok(-EINVAL),
    }
}

fn take<W: Waiting>(
    caller: &mut W,
    (fd, file): (u32, u64),
    parts: &[Part],
) -> Result<i64, W::Stop> {
    let room = parts
        .iter()
        .fold(0u64, |sum, part| sum.saturating_add(part.1));
    if room < counter::STRIDE as u64 {
        return Ok(-EINVAL);
    }
    let (number, is_timer) = loop {
        let is_timer = matches!(caller.made(file), Some(Made::Timer(_)));
        let now = if is_timer { caller.now()? } else { 0 };
        let taken = match caller.made(file) {
            Some(Made::Counter(counter)) => counter.take(),
            Some(Made::Timer(timer)) => timer.take(now),
            _ => None,
        };
        if let Some(number) = taken {
            if !is_timer {
                caller.sets().0.news(file, POLLOUT);
            }
            break (number, is_timer);
        }
        if waits(caller, fd) {
            caller.want(file, POLLIN);
            match caller.wait(None)? {
                Waited::Later(value) => return Ok(value),
                Waited::Again => continue,
                Waited::Never => {}
            }
        }
        return Ok(-EAGAIN);
    };
    // What the program has no place for is lost. A timer says how much it could
    // give before that, and a counter does not.
    let mut bytes = [0; counter::STRIDE];
    counter::VALUE.write(&mut bytes, number.to_le_bytes());
    let mut rest = bytes.as_slice();
    for &(va, len) in parts {
        let (piece, more) = rest.split_at(rest.len().min(len as usize));
        if !piece.is_empty()
            && let Err(errno) = caller.write(va, piece)?
        {
            let given = (counter::STRIDE - rest.len()) as i64;
            return Ok(if is_timer && given > 0 { given } else { errno });
        }
        rest = more;
    }
    Ok(counter::STRIDE as i64)
}

/// Add the number in `part` to a counter.
fn grow<W: Waiting>(
    caller: &mut W,
    (fd, file): (u32, u64),
    (va, len): Part,
) -> Result<i64, W::Stop> {
    if len != counter::STRIDE as u64 {
        return Ok(-EINVAL);
    }
    let mut wire = [0; counter::STRIDE];
    if let Err(errno) = caller.read(va, &mut wire)? {
        return Ok(errno);
    }
    let more = u64::from_le_bytes(counter::VALUE.read(&wire));
    if more == u64::MAX {
        return Ok(-EINVAL);
    }
    loop {
        if let Some(Made::Counter(counter)) = caller.made(file)
            && counter.takes(more)
        {
            counter.value += more;
            caller.sets().0.news(file, POLLIN);
            return Ok(counter::STRIDE as i64);
        }
        if waits(caller, fd) {
            caller.want_room(file, more);
            match caller.wait(None)? {
                Waited::Later(value) => return Ok(value),
                Waited::Again => continue,
                Waited::Never => {}
            }
        }
        return Ok(-EAGAIN);
    }
}

/// Whether a read or write of `fd` that finds nothing to do waits.
fn waits<W: Waiting>(caller: &W, fd: u32) -> bool {
    let flags = caller.flags(fd);
    flags.is_some_and(|flags| flags & O_NONBLOCK == 0)
}

/// How a call says its time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Clock {
    /// A `timespec`.
    Nanoseconds,
    /// A `timeval`.
    Microseconds,
}

impl Clock {
    fn read(self, wire: &[u8; timespec::STRIDE]) -> Option<u64> {
        if self == Self::Nanoseconds {
            return from_timespec(wire);
        }
        let sec = i64::from_le_bytes(timeval::TV_SEC.read(wire));
        let micros = i64::from_le_bytes(timeval::TV_USEC.read(wire));
        // The microseconds may be whole seconds too.
        let sec = sec.checked_add(micros / 1_000_000)?;
        let micros = u64::try_from(micros % 1_000_000).ok()?;
        let ns = u64::try_from(sec).ok()?.saturating_mul(1_000_000_000);
        Some(ns.saturating_add(micros * 1_000))
    }

    /// What stands in the program's memory for so many nanoseconds.
    pub fn write(self, ns: u64) -> [u8; timespec::STRIDE] {
        match self {
            Self::Nanoseconds => to_timespec(ns),
            Self::Microseconds => to_timeval(ns),
        }
    }
}

/// How long a call may wait that has its time at `va`, or without an end if it has none.
fn time<W: Waiting>(
    caller: &mut W,
    va: u64,
    clock: Clock,
) -> Result<Result<Option<u64>, i64>, W::Stop> {
    if va == 0 {
        return Ok(Ok(None));
    }
    let mut wire = [0; timespec::STRIDE];
    Ok(match caller.read(va, &mut wire)? {
        Ok(()) => clock.read(&wire).map(Some).ok_or(-EINVAL),
        Err(errno) => Err(errno),
    })
}

/// Block the signals at `va` until the call returns, if there are any.
fn block<W: Waiting>(caller: &mut W, (va, size): (u64, u64)) -> Result<Result<(), i64>, W::Stop> {
    if va == 0 {
        return Ok(Ok(()));
    }
    if size != kernel_sigset::STRIDE as u64 {
        return Ok(Err(-EINVAL));
    }
    let mut wire = [0; kernel_sigset::STRIDE];
    let read = caller.read(va, &mut wire)?;
    if read.is_ok() {
        caller.block(from_sigset(&wire));
    }
    Ok(read)
}

/// Where `pselect6` has its signals, and their size: both words are at an address of their
/// own, which it reads before anything else.
fn mask_of_select<W: Waiting>(caller: &mut W, va: u64) -> Result<Result<(u64, u64), i64>, W::Stop> {
    if va == 0 {
        return Ok(Ok((0, 0)));
    }
    let mut wire = [0; pselect6_sigarg::STRIDE];
    if let Err(errno) = caller.read(va, &mut wire)? {
        return Ok(Err(errno));
    }
    let at = u64::from_le_bytes(pselect6_sigarg::SS.read(&wire));
    let size = u64::from_le_bytes(pselect6_sigarg::SS_LEN.read(&wire));
    Ok(Ok((at, size)))
}

/// What a call returns, and how much of its time was left when it ended, if it had one.
type End = (i64, Option<u64>);

/// Make a call that has its time at an address, where it says how much is left, unless it had
/// none to begin with. Nobody is told if that cannot be written.
fn timed<W: Waiting>(
    caller: &mut W,
    (va, clock, mask): (u64, Clock, (u64, u64)),
    make: impl FnOnce(&mut W, Option<u64>) -> Result<End, W::Stop>,
) -> Result<i64, W::Stop> {
    let most = match time(caller, va, clock)? {
        Ok(most) => most,
        Err(errno) => return Ok(errno),
    };
    if let Err(errno) = block(caller, mask)? {
        return Ok(errno);
    }
    let (value, left) = make(caller, most)?;
    if let Some(left) = left.filter(|_| most != Some(0)) {
        let _told = caller.write(va, &clock.write(left))?;
    }
    Ok(value)
}

/// Look for something until there is, or until `most` has passed. The files that the call
/// wants are known.
fn until_found<W: Waiting>(
    caller: &mut W,
    most: Option<u64>,
    mut look: impl FnMut(&mut W) -> Result<i64, W::Stop>,
) -> Result<End, W::Stop> {
    caller.listen(most != Some(0));
    let mut now = caller.now()?;
    let end = most.map(|most| now.saturating_add(most));
    let until = caller.until().or(end);
    loop {
        let found = look(caller)?;
        let left = until.map(|until| until.saturating_sub(now));
        if found != 0 || left == Some(0) {
            return Ok((found, left));
        }
        match caller.wait(until)? {
            // It says so when it ends.
            Waited::Later(value) => return Ok((value, None)),
            Waited::Again => now = caller.now()?,
            Waited::Never => return Ok((0, None)),
        }
    }
}

/// What a poll finds of a file that nothing can wait for.
const READY: u32 = READS | WRITES;

/// A pending request and its answer, kept across a wait.
#[derive(Clone, Copy)]
struct Polled {
    fd: i32,
    bits: u16,
    found: u16,
}

/// How many are copied at a time.
const BATCH: usize = 32;

fn poll<W: Waiting>(
    caller: &mut W,
    (list_va, count): (u64, u64),
    most: Option<u64>,
) -> Result<End, W::Stop> {
    use pollfd::STRIDE;

    let count = count as u32;
    if count > caller.limit() {
        return Ok((-EINVAL, None));
    }
    let mut list = FallibleVec::new();
    for first in (0..count as usize).step_by(BATCH) {
        let mut wire = [0; STRIDE * BATCH];
        let wire = &mut wire[..STRIDE * (count as usize - first).min(BATCH)];
        let Some(va) = list_va.checked_add((first * STRIDE) as u64) else {
            return Ok((-EFAULT, None));
        };
        if let Err(errno) = caller.read(va, wire)? {
            return Ok((errno, None));
        }
        for entry in wire.as_chunks::<STRIDE>().0 {
            let one = Polled {
                fd: i32::from_le_bytes(pollfd::FD.read(entry)),
                bits: u16::from_le_bytes(pollfd::EVENTS.read(entry)),
                found: 0,
            };
            if list.try_push(one, Files::budget(caller)).is_err() {
                return Ok((-ENOMEM, None));
            }
        }
    }
    let asked = |one: &Polled| u32::from(one.bits) | ALWAYS;
    for one in list.as_slice() {
        if one.fd >= 0
            && let Some(file) = caller.file(one.fd as u32)
        {
            caller.want(file, asked(one));
        }
    }
    let end = until_found(caller, most, |caller| {
        let mut ready = 0;
        for at in 0..list.len() {
            let Some(one) = list.get_mut(at) else {
                continue;
            };
            let found = match caller.file(one.fd as u32) {
                _ if one.fd < 0 => 0,
                None => POLLNVAL,
                Some(file) => caller.shows(file).unwrap_or(READY) & asked(one),
            };
            one.found = found as u16;
            ready += i64::from(found != 0);
        }
        Ok(ready)
    })?;
    if end.0 < 0 {
        return Ok(end);
    }
    for (at, list) in list.as_slice().chunks(BATCH).enumerate() {
        let mut wire = [0; STRIDE * BATCH];
        for (wire, one) in wire.as_chunks_mut::<STRIDE>().0.iter_mut().zip(list) {
            pollfd::FD.write(wire, one.fd.to_le_bytes());
            pollfd::EVENTS.write(wire, one.bits.to_le_bytes());
            pollfd::REVENTS.write(wire, one.found.to_le_bytes());
        }
        let va = list_va + (at * BATCH * STRIDE) as u64;
        if let Err(errno) = caller.write(va, &wire[..STRIDE * list.len()])? {
            return Ok((errno, end.1));
        }
    }
    Ok(end)
}

/// The words of a set of descriptors that `select` looks at, and so how many descriptors
/// an embedding can have.
const SELECT_WORDS: usize = 4;
type Bits = [u64; SELECT_WORDS];

/// `select` and `pselect6`: which descriptors below `args[0]` can be read, take more, or
/// have urgent data, which no file here ever has. Each question is a set of bits, and the
/// words that were looked at come back with the answer.
fn select<W: Waiting>(caller: &mut W, args: [u64; 6], most: Option<u64>) -> Result<End, W::Stop> {
    let Ok(count) = u32::try_from(args[0] as i32) else {
        return Ok((-EINVAL, None));
    };
    let count = count.min(caller.table()) as usize;
    const BITS: usize = fdset_word::STRIDE * u8::BITS as usize;
    let words = count.div_ceil(BITS).min(SELECT_WORDS);
    let mut asked = [[0u64; SELECT_WORDS]; 3];
    for (asked, &va) in asked.iter_mut().zip(&args[1..4]) {
        if va == 0 {
            continue;
        }
        let mut wire = [0; SELECT_WORDS * fdset_word::STRIDE];
        if let Err(errno) = caller.read(va, &mut wire[..words * fdset_word::STRIDE])? {
            return Ok((errno, None));
        }
        for (at, (asked, wire)) in asked.iter_mut().zip(wire.as_chunks().0).enumerate() {
            // The last word may have bits from the count up, which ask nothing.
            let counts = count.saturating_sub(at * BITS).min(BITS);
            let counted = u64::MAX.checked_shr((BITS - counts) as u32).unwrap_or(0);
            *asked = u64::from_le_bytes(fdset_word::BITS.read(wire)) & counted;
        }
    }
    let has = |bits: &Bits, fd: usize| bits[fd / BITS] >> (fd % BITS) & 1 != 0;
    // What shows that a descriptor is to be in each set.
    let ways = [READS | ALWAYS, WRITES | POLLWRBAND | POLLERR, 0];
    let numbers = 0..words * BITS;
    for fd in numbers.clone() {
        let mut each = asked.iter().zip(ways).filter(|(asked, _)| has(asked, fd));
        let Some((_, first)) = each.next() else {
            continue;
        };
        let bits = each.fold(first, |bits, (_, way)| bits | way);
        if caller.flags(fd as u32).is_none() {
            return Ok((-EBADF, None));
        }
        if let Some(file) = caller.file(fd as u32) {
            caller.want(file, bits);
        }
    }
    let mut found = [[0u64; SELECT_WORDS]; 3];
    let end = until_found(caller, most, |caller| {
        let mut ready = 0;
        for fd in numbers.clone() {
            if !asked.iter().any(|asked| has(asked, fd)) {
                continue;
            }
            // One that names only a path is in every set that asks for it.
            let shows = caller
                .file(fd as u32)
                .map(|file| caller.shows(file).unwrap_or(READY));
            for ((asked, found), way) in asked.iter().zip(&mut found).zip(ways) {
                if has(asked, fd) && shows.is_none_or(|shows| shows & way != 0) {
                    found[fd / BITS] |= 1 << (fd % BITS);
                    ready += 1;
                }
            }
        }
        Ok(ready)
    })?;
    if end.0 < 0 {
        return Ok(end);
    }
    for (found, &va) in found.iter().zip(&args[1..4]) {
        if va == 0 {
            continue;
        }
        let mut wire = [0; SELECT_WORDS * fdset_word::STRIDE];
        for (wire, found) in wire.as_chunks_mut().0.iter_mut().zip(found) {
            fdset_word::BITS.write(wire, found.to_le_bytes());
        }
        if let Err(errno) = caller.write(va, &wire[..words * fdset_word::STRIDE])? {
            return Ok((errno, end.1));
        }
    }
    Ok(end)
}

/// Where the fields of an `epoll_event` are, and how far the next one is.
const fn event_layout(isa: TargetIsa) -> (usize, usize, usize) {
    match isa {
        TargetIsa::X86_64 => {
            use x86_64::layout::epoll_event::{DATA_OFFSET, EVENTS_OFFSET, STRIDE};
            (EVENTS_OFFSET, DATA_OFFSET, STRIDE)
        }
        TargetIsa::Aarch64 => {
            use aarch64::layout::epoll_event::{DATA_OFFSET, EVENTS_OFFSET, STRIDE};
            (EVENTS_OFFSET, DATA_OFFSET, STRIDE)
        }
    }
}

const MOST_EVENT_BYTES: usize = aarch64::layout::epoll_event::STRIDE;
const _: () = assert!(MOST_EVENT_BYTES >= x86_64::layout::epoll_event::STRIDE);

/// `epoll_ctl`.
fn control<W: Waiting>(caller: &mut W, args: [u64; 6]) -> Result<i64, W::Stop> {
    let [set, op, fd, event_va, ..] = args;
    let op = low(op);
    let mut event = Event::default();
    // This is looked at before anything else, also if there is no such operation.
    if op != EPOLL_CTL_DEL {
        let (bits, data, stride) = event_layout(caller.isa());
        let mut wire = [0; MOST_EVENT_BYTES];
        if let Err(errno) = caller.read(event_va, &mut wire[..stride])? {
            return Ok(errno);
        }
        let word = |at: usize| wire[at..].first_chunk().copied().unwrap_or_default();
        let long = |at: usize| wire[at..].first_chunk().copied().unwrap_or_default();
        event = Event {
            bits: u32::from_le_bytes(word(bits)),
            data: u64::from_le_bytes(long(data)),
        };
    }
    let Some((set, file)) = caller.file(set as u32).zip(caller.file(fd as u32)) else {
        return Ok(-EBADF);
    };
    let Some(shown) = caller.shows(file) else {
        return Ok(-EPERM);
    };
    if set == file || !matches!(caller.made(set), Some(Made::Set)) {
        return Ok(-EINVAL);
    }
    let is_set = matches!(caller.made(file), Some(Made::Set));
    if op != EPOLL_CTL_DEL && event.bits & EPOLLEXCLUSIVE != 0 {
        // Of several sets that wait like this for one file, not all have to be woken, and
        // here all are.
        const WITH_IT: u32 =
            EPOLLEXCLUSIVE | EPOLLET | EPOLLWAKEUP | POLLIN | POLLOUT | POLLERR | POLLHUP;
        if op != EPOLL_CTL_ADD || is_set || event.bits & !WITH_IT != 0 {
            return Ok(-EINVAL);
        }
    }
    let key = Key {
        set,
        file,
        number: fd as u32,
    };
    let (sets, budget) = caller.sets();
    let done = match op {
        EPOLL_CTL_ADD => sets.add((key, is_set), event, shown, budget),
        EPOLL_CTL_MOD => sets.change(key, event, shown),
        EPOLL_CTL_DEL => sets.remove(key),
        _ => Err(-EINVAL),
    };
    Ok(done.map_or_else(|errno| errno, |()| 0))
}

/// `epoll_wait` and its kin, which differ in how they say a time and block signals.
fn events<W: Waiting>(caller: &mut W, args: [u64; 6], most: Option<u64>) -> Result<End, W::Stop> {
    let [set, events_va, room, ..] = args;
    let (_, _, stride) = event_layout(caller.isa());
    // The count is an `int`, and so is that of the bytes.
    let room = match usize::try_from(room as i32) {
        Ok(room) if (1..=i32::MAX as usize / stride).contains(&room) => room,
        _ => return Ok((-EINVAL, None)),
    };
    let Some(set) = caller.file(set as u32) else {
        return Ok((-EBADF, None));
    };
    if !matches!(caller.made(set), Some(Made::Set)) {
        return Ok((-EINVAL, None));
    }
    caller.want_set(set);
    until_found(caller, most, |caller| give(caller, set, (events_va, room)))
}

/// Give what is in the queue of `set`, `room` entries at most, each once.
fn give<W: Waiting>(
    caller: &mut W,
    set: u64,
    (events_va, room): (u64, usize),
) -> Result<i64, W::Stop> {
    let (bits_at, data_at, stride) = event_layout(caller.isa());
    // One that is given again goes behind this.
    let end = caller.sets().0.end();
    let mut given = 0;
    while given < room {
        let Some(first) = caller.sets().0.first(set, end) else {
            break;
        };
        let bits = caller.shows(first.file).unwrap_or(0) & first.wants;
        if bits == 0 {
            caller.sets().0.gave(first, true);
            continue;
        }
        // What is between the two, if anything, stays as it is.
        let place = |at: usize| events_va.saturating_add((given * stride + at) as u64);
        let mut written = caller.write(place(bits_at), &bits.to_le_bytes())?;
        if written.is_ok() {
            written = caller.write(place(data_at), &first.data.to_le_bytes())?;
        }
        // One that the program has no place for stays in the queue.
        if let Err(errno) = written {
            return Ok(if given > 0 { given as i64 } else { errno });
        }
        caller.sets().0.gave(first, false);
        given += 1;
    }
    Ok(given as i64)
}

#[cfg(test)]
mod tests {
    //! One program makes the calls. The lab runs it for both architectures, and a Linux host
    //! on its own kernel.

    use super::*;
    use crate::graft_tier0::{GraftExecFault, linux_calls::Calls};
    use alloc::vec::Vec;

    fn families(isa: TargetIsa, file: &str, dir: &str) -> [(&'static str, Calls); 5] {
        [
            ("counters", Calls::counters(isa)),
            ("timers", Calls::timers()),
            ("polls", Calls::polls(isa, file, dir)),
            ("sets", Calls::sets(isa, file, dir)),
            ("edges", Calls::edges(isa)),
        ]
    }

    #[test]
    fn fos_6ne5g_the_lab_waits_for_files_as_linux_does() {
        let mut all = Vec::new();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let no_set = ("no-set", Calls::waits_on_no_set_without_room(-EINVAL));
            for (name, calls) in families(isa, "/calls", "/files")
                .into_iter()
                .chain([no_set])
            {
                let wrong = calls.wrong_in_the_lab(isa);
                all.extend((!wrong.is_empty()).then_some((isa, name, wrong)));
            }
        }
        assert!(all.is_empty(), "{all:#?}");
    }

    /// The lab runs one program at a time, so nothing could end such a wait.
    #[test]
    fn fos_6ne5g_the_lab_stops_a_program_that_waits_for_a_file() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for fault in Calls::stopped_by_its_own_wait(isa) {
                assert_eq!(fault, Some(GraftExecFault::WaitsForFile), "{isa:?}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_6ne5g_this_linux_waits_for_files_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa, this_version};

            let place = place_to_work("waits", |_| true);
            let file = place.join("file");
            let (file, dir) = (file.to_str().unwrap(), place.to_str().unwrap());
            let mut all = Vec::new();
            // 6.12 and 7.0 were asked.
            let refused = if this_version() < (7, 0) {
                -EINVAL
            } else {
                -EBADF
            };
            let more = [
                ("no-set", Calls::waits_on_no_set_without_room(refused)),
                ("sockets", Calls::sets_of_sockets(this_isa())),
                ("local-streams", Calls::local_streams(this_isa(), dir)),
            ];
            for (name, calls) in families(this_isa(), file, dir).into_iter().chain(more) {
                let wrong = calls.wrong_on_this_linux(name);
                all.extend((!wrong.is_empty()).then_some((name, wrong)));
            }
            std::fs::remove_file(file).expect("a program makes it");
            std::fs::remove_dir(&place).expect("nothing else is there");
            assert!(all.is_empty(), "{all:#?}");
        }
    }

    #[test]
    fn fos_6ne5g_the_check_notices_each_wrong_answer_on_waits() {
        for (_, calls) in families(TargetIsa::Aarch64, "/calls", "/files") {
            calls.assert_each_mistake_shows(0);
        }
        Calls::waits_on_no_set_without_room(-EINVAL).assert_each_mistake_shows(0);
        Calls::sets_of_sockets(TargetIsa::X86_64).assert_each_mistake_shows(0);
    }

    /// The producer exits before the child collects a single result. The
    /// nine unread bytes and hangups stay pending even on a refused wait.
    #[test]
    fn fos_0wt7_a_refused_wait_never_spends_an_undelivered_edge() {
        use crate::graft_tier0::{GraftError, GraftTier0Runtime, ProcessPersona};

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for mode in [EPOLLET, EPOLLONESHOT, EPOLLET | EPOLLONESHOT] {
                let budget = &mut AllocBudget::unlimited();
                let mut rt = GraftTier0Runtime::new();
                let parent = rt
                    .spawn_process(0, isa, ProcessPersona::PureLinux, 1, budget)
                    .unwrap();
                let pipes = core::array::from_fn::<_, 9, _>(|_| {
                    rt.sys_pipe2(parent, false, budget).unwrap()
                });
                let inner = rt.open_epoll(parent, budget).unwrap();
                let outer = rt.open_epoll(parent, budget).unwrap();
                for (read, _) in pipes {
                    rt.epoll_add(parent, inner, read, POLLIN | mode, budget)
                        .unwrap();
                }
                rt.epoll_add(parent, outer, inner, POLLIN, budget).unwrap();
                assert_eq!(
                    rt.epoll_add(parent, inner, outer, POLLIN, budget),
                    Err(GraftError::Errno(ELOOP))
                );
                let child = rt.sys_fork(parent, budget).unwrap();
                for (_, write) in pipes {
                    rt.sys_close(child, write).unwrap();
                }
                let dry = &mut AllocBudget::fail_from(1);
                assert!(rt.epoll_wait(child, outer, dry).unwrap().is_empty());
                assert_eq!(dry.allocations, 0);
                for (i, (_, write)) in pipes.into_iter().enumerate() {
                    assert_eq!(rt.pipe_write(parent, write, &[i as u8]), Ok(1));
                }
                assert_eq!(rt.sys_exit(parent, 0), Ok(1));
                assert_eq!(
                    rt.epoll_wait(child, outer, budget).unwrap().as_slice(),
                    [(inner, POLLIN)]
                );
                assert_eq!(
                    rt.epoll_wait(child, inner, dry),
                    Err(GraftError::OutOfMemory)
                );
                assert_eq!(
                    rt.epoll_wait(child, outer, budget).unwrap().as_slice(),
                    [(inner, POLLIN)]
                );

                // Refuse growth after one successful allocation. Whatever
                // the allocator's first capacity, nobody got a prefix.
                let one = &mut AllocBudget::fail_from(2);
                let events = match rt.epoll_wait(child, inner, one) {
                    Err(GraftError::OutOfMemory) => rt.epoll_wait(child, inner, budget).unwrap(),
                    other => other.unwrap(),
                };
                assert_eq!(
                    events.as_slice(),
                    pipes.map(|(read, _)| (read, POLLIN | POLLHUP))
                );
                assert!(rt.epoll_wait(child, inner, dry).unwrap().is_empty());
                assert!(rt.epoll_wait(child, outer, dry).unwrap().is_empty());
                for (i, (read, _)) in pipes.into_iter().enumerate() {
                    let mut byte = [0xff];
                    assert_eq!(rt.pipe_read(child, read, &mut byte), Ok(1));
                    assert_eq!(byte, [i as u8]);
                    assert_eq!(rt.pipe_read(child, read, &mut byte), Ok(0));
                    rt.sys_close(child, read).unwrap();
                }
                rt.sys_close(child, inner).unwrap();
                assert!(rt.epoll_wait(child, outer, dry).unwrap().is_empty());
                rt.verify_invariants().unwrap();
            }
        }
    }

    #[test]
    fn audit_sets_can_hold_rejects_self_loop_and_queue_handles_dense_5_level_dag() {
        let mut budget = AllocBudget::unlimited();
        let mut sets = Sets::new();
        let asks = Event {
            bits: POLLIN,
            data: 1,
        };
        // Direct self-loop must be rejected even if the caller bypasses control().
        let self_key = Key {
            set: 10,
            file: 10,
            number: 0,
        };
        assert_eq!(
            sets.add((self_key, true), asks, 0, &mut budget),
            Err(-ELOOP)
        );

        // Build a dense 5-level epoll DAG (set 1 -> 2 -> 3 -> 4 -> 5 -> leaf 99)
        // with 12 duplicate fd entries per hop (48 set edges + 12 leaf edges = 60 <= 64).
        // Without visited-set deduplication in Sets::queue, this triggers ~12^5 (~248k)
        // or up to ~23.7M recursive checks on a single news() call.
        for level in 1u64..=4 {
            for dup in 0u32..12 {
                let key = Key {
                    set: level,
                    file: level + 1,
                    number: dup,
                };
                assert_eq!(sets.add((key, true), asks, 0, &mut budget), Ok(()));
            }
        }
        for dup in 0u32..12 {
            let key = Key {
                set: 5,
                file: 99,
                number: dup,
            };
            assert_eq!(sets.add((key, false), asks, 0, &mut budget), Ok(()));
        }

        // News on the leaf must propagate all the way to root set 1 cleanly.
        sets.news(99, POLLIN);
        let end = sets.end();
        assert!(sets.first(5, end).is_some());
        assert!(sets.first(1, end).is_some());
    }

    /// The numbers that no program here gets to.
    #[test]
    fn fos_6ne5g_a_set_is_full_and_a_queue_keeps_its_order() {
        let mut budget = AllocBudget::unlimited();
        let mut sets = Sets::new();
        let key = |number: usize| Key {
            set: 1,
            file: 2,
            number: number as u32,
        };
        let asks = Event {
            bits: POLLIN,
            data: 3,
        };
        for number in 0..MOST_ENTRIES {
            assert_eq!(sets.add((key(number), false), asks, 0, &mut budget), Ok(()));
        }
        let more = sets.add((key(MOST_ENTRIES), false), asks, 0, &mut budget);
        assert_eq!(more, Err(-ENOSPC));
        sets.news(2, POLLIN);
        let mut order = Vec::new();
        let end = sets.end();
        while let Some(first) = sets.first(1, end) {
            order.push((first.file, first.data));
            sets.gave(first, true);
        }
        assert_eq!(order, [(2, 3); MOST_ENTRIES]);
        sets.closed(1);
        assert_eq!(
            sets,
            Sets {
                turns: sets.turns,
                ..Sets::new()
            }
        );
    }
}
