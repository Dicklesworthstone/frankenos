//! The calls that every embedding answers with the same code, at their edges,
//! with what a running Linux answers, and programs that make them
//! (`fos-gmu0o.3.7`).
//!
//! The lab runs the programs. The tests of the boot kernel make the same calls,
//! and get this module through the feature `linux-calls`. No kernel holds it.
//! On a Linux host the kernel there runs the programs too, so an answer that is
//! wrong here fails there. The answers were first asked of Linux 6.12.54 on
//! aarch64, from outside, by a process without privilege (plan §32.7).

use super::linux_abi::{
    self, Syscall,
    common::{
        af::{AF_INET, AF_UNIX},
        at::AT_REMOVEDIR,
        clock::{
            CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME, CLOCK_REALTIME_COARSE,
        },
        dirfd::AT_FDCWD,
        errno::{
            EAGAIN, EBADF, ECHILD, EEXIST, EFAULT, EINVAL, EISDIR, ELOOP, ENOENT, ENOTCONN,
            ENOTDIR, EOPNOTSUPP, EPERM, ERANGE, ESPIPE, ESRCH,
        },
        open::{
            O_ACCMODE, O_CREAT, O_DSYNC, O_EXCL, O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC,
            O_WRONLY,
        },
        open_whole::O_SYNC,
        seek::{SEEK_CUR, SEEK_END, SEEK_SET},
        sigmask::SIG_BLOCK,
        signal::SIGCHLD,
        sock::SOCK_STREAM,
        timer_flag::TIMER_ABSTIME,
        wait::{WCONTINUED, WNOHANG, WUNTRACED},
    },
};
use crate::elf_loader::TargetIsa;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

/// Who makes the calls.
#[derive(Clone, Copy, Debug)]
pub struct Who {
    pub pid: u64,
    pub ppid: u64,
    pub uid: u32,
    pub gid: u32,
    /// The children of [`Calls::kids`], in the order they were made.
    pub children: [u64; MOST_CHILDREN],
}

/// The most children that a program starts with.
pub const MOST_CHILDREN: usize = 3;

/// What a child does that a program starts with. Every child before it was made
/// has ended by then, but for the one that is [`Kid::EndsLast`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kid {
    /// It ends at once with this code.
    Ends(u8),
    /// It ends with this code once all of the others were made and have ended.
    EndsLast(u8),
    /// It ends after the program.
    Stays,
}

impl Kid {
    /// The code that it ends with.
    pub const fn code(self) -> u8 {
        match self {
            Self::Ends(code) | Self::EndsLast(code) => code,
            Self::Stays => 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Arg {
    Is(u64),
    /// This place in the program's data.
    At(u64),
    /// The caller's own user or group, whichever the call takes, and this more.
    Own(u64),
    /// The process group of the caller, which leads it, as `wait4` takes one.
    Group,
    /// This child.
    Child(usize),
    /// A process group with the number of this child, which has none.
    ChildGroup(usize),
}

#[derive(Clone, Copy, Debug)]
enum Want {
    Is(i64),
    Pid,
    Ppid,
    Uid,
    Gid,
    Child(usize),
    /// It depends on what ran before the program.
    Any,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub call: Syscall,
    args: [Arg; 4],
    want: Want,
}

impl Row {
    /// The call's arguments, for a program whose data is at `data_va`.
    pub fn args(&self, data_va: u64, who: Who) -> [u64; 6] {
        let mut args = [0; 6];
        for (to, arg) in args.iter_mut().zip(self.args) {
            *to = match (arg, self.call) {
                (Arg::Is(value), _) => value,
                (Arg::At(place), _) => data_va + place,
                (Arg::Own(more), Syscall::Setgid) => u64::from(who.gid) + more,
                (Arg::Own(more), _) => u64::from(who.uid) + more,
                (Arg::Group, _) => who.pid.wrapping_neg(),
                (Arg::Child(i), _) => who.children[i],
                (Arg::ChildGroup(i), _) => who.children[i].wrapping_neg(),
            };
        }
        args
    }

    /// The answer, unless any will do.
    pub fn want(&self, who: Who) -> Option<i64> {
        Some(match self.want {
            Want::Is(value) => value,
            Want::Pid => who.pid as i64,
            Want::Ppid => who.ppid as i64,
            Want::Uid => i64::from(who.uid),
            Want::Gid => i64::from(who.gid),
            Want::Child(i) => who.children[i] as i64,
            Want::Any => return None,
        })
    }
}

/// What the calls leave in the program's data.
#[derive(Clone, Debug)]
enum Left {
    /// A name and some times, which nobody can know before.
    NameAndTimes,
    /// These bytes at these places. Every other byte is as it was.
    Bytes(Vec<(u64, Vec<u8>)>),
}

/// Calls to make in this order, and the data of the program that makes them.
#[derive(Clone, Debug)]
pub struct Calls {
    /// The children that the program has before the first call.
    kids: Vec<Kid>,
    rows: Vec<Row>,
    /// The rows that Linux answers otherwise. Each is to leave a gap record.
    pub gaps: Vec<usize>,
    data: Vec<u8>,
    /// Where the data holds the address of another place in it.
    addresses: Vec<usize>,
    left: Left,
    /// The last call, its argument, and what the parent is told.
    end: Ending,
}

/// A call that ends a process, its argument, and the code its parent gets.
pub type Ending = (Syscall, u64, u8);

/// Only the lowest eight bits of the argument count.
pub const ENDINGS: [Ending; 9] = [
    (Syscall::Exit, 0, 0),
    (Syscall::Exit, 7, 7),
    (Syscall::Exit, 256, 0),
    (Syscall::ExitGroup, 1, 1),
    (Syscall::ExitGroup, 255, 255),
    (Syscall::ExitGroup, 256, 0),
    (Syscall::ExitGroup, 0x1FE, 254),
    (Syscall::ExitGroup, HIGH, 0),
    (Syscall::ExitGroup, u64::MAX, 255),
];

/// Nothing is ever mapped here.
const NOWHERE: Arg = Arg::Is(8);
const NULL: Arg = Arg::Is(0);
/// Bits that the kernel does not look at in an `int`.
const HIGH: u64 = 1 << 32;
const NO_CLOCK: u64 = 99;
/// Everything that a call may fill starts as this.
const UNTOUCHED: u8 = 0xA5;

// The data of the time and identity calls.
const NAME: u64 = 0;
const NAME_ROOM: u64 = 400;
const BEFORE: u64 = NAME_ROOM;
const AFTER: u64 = BEFORE + 16;
const DATE: u64 = AFTER + 16;
const ANY: u64 = DATE + 16;
const TIMES: u64 = ANY + 16;
const ZERO: Arg = Arg::At(TIMES);
const SHORT: Arg = Arg::At(TIMES + 16);
const NAP: Arg = Arg::At(TIMES + 32);
const SECOND_IN_NS: Arg = Arg::At(TIMES + 48);
const SEC_BELOW_ZERO: Arg = Arg::At(TIMES + 64);
const NS_BELOW_ZERO: Arg = Arg::At(TIMES + 80);
const NAP_NS: i64 = 20_000_000;

// The descriptors of the file calls, which open them in this order.
const READ_WRITE: u64 = 3;
const READ_ONLY: u64 = 4;
const WRITE_ONLY: u64 = 5;
const DIR: u64 = 6;
const PIPE_OUT: u64 = 7;
const PIPE_IN: u64 = 8;
/// The next two.
const FREE: [u32; 2] = [9, 10];
const CLOSED: u64 = 99;
const FILES: [u64; 7] = [
    READ_WRITE, READ_ONLY, WRITE_ONLY, DIR, PIPE_OUT, PIPE_IN, CLOSED,
];

// The descriptors of the other files.
const DEV_NULL: u64 = 3;
const EVENT: u64 = 4;
const TIMER: u64 = 5;
const EPOLL: u64 = 6;
const SOCKET: u64 = 7;
const ITS_PEER: u64 = 8;
const UNCONNECTED: u64 = 9;
const OTHERS: [u64; 6] = [DEV_NULL, EVENT, TIMER, EPOLL, SOCKET, UNCONNECTED];
/// In place of an answer: this was never asked of a Linux.
const UNASKED: i64 = i64::MIN;

const DIGITS: &[u8] = b"0123456789";

impl Calls {
    fn new(left: Left) -> Self {
        Self {
            kids: Vec::new(),
            rows: Vec::new(),
            gaps: Vec::new(),
            data: Vec::new(),
            addresses: Vec::new(),
            left,
            end: (Syscall::ExitGroup, 0, 0),
        }
    }

    /// One refused call, and then `end`.
    pub fn ending(end: Ending) -> Self {
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        calls.end = end;
        calls.put(DIGITS);
        calls.ask(Syscall::Close, &[Arg::Is(CLOSED)], -EBADF);
        calls
    }

    fn ask_for(&mut self, call: Syscall, args: &[Arg], want: Want) {
        let mut all = [Arg::Is(0); 4];
        all[..args.len()].copy_from_slice(args);
        self.rows.push(Row {
            call,
            args: all,
            want,
        });
    }

    fn ask(&mut self, call: Syscall, args: &[Arg], want: i64) {
        self.ask_for(call, args, Want::Is(want));
    }

    /// A call that Linux does as asked, and nothing here can.
    fn refuses(&mut self, call: Syscall, args: &[Arg], errno: i64) {
        self.gaps.push(self.rows.len());
        self.ask(call, args, errno);
    }

    /// The same of each file, except where the answer is [`UNASKED`].
    fn each<const N: usize>(
        &mut self,
        call: Syscall,
        files: [u64; N],
        rest: &[Arg],
        wants: [i64; N],
    ) {
        for (file, want) in files.into_iter().zip(wants) {
            if want != UNASKED {
                let mut args = vec![Arg::Is(file)];
                args.extend_from_slice(rest);
                self.ask(call, &args, want);
            }
        }
    }

    /// Bytes that the program starts with.
    fn put(&mut self, bytes: &[u8]) -> Arg {
        let place = self.data.len().next_multiple_of(8);
        self.data.resize(place, UNTOUCHED);
        self.data.extend_from_slice(bytes);
        Arg::At(place as u64)
    }

    /// Room for `len` bytes, which start with `bytes` once every call was made.
    fn room(&mut self, len: usize, bytes: &[u8]) -> Arg {
        let room = self.put(&vec![UNTOUCHED; len]);
        if let (Arg::At(place), Left::Bytes(left)) = (room, &mut self.left) {
            left.push((place, bytes.to_vec()));
        }
        room
    }

    /// The parts of one read or write, as the program keeps them.
    fn list(&mut self, parts: &[(Arg, u64)]) -> Arg {
        use linux_abi::{aarch64::layout::iovec as other, x86_64::layout::iovec as at};
        const _: () = assert!(
            at::STRIDE == other::STRIDE
                && at::IOV_BASE_OFFSET == other::IOV_BASE_OFFSET
                && at::IOV_LEN_OFFSET == other::IOV_LEN_OFFSET
        );
        let mut wire = vec![0; at::STRIDE * parts.len()];
        let mut addresses = Vec::new();
        for (part, &(start, len)) in wire
            .as_chunks_mut::<{ at::STRIDE }>()
            .0
            .iter_mut()
            .zip(parts)
        {
            let (Arg::Is(base) | Arg::At(base)) = start else {
                panic!("{start:?} is not an address");
            };
            part[at::IOV_BASE_OFFSET..][..8].copy_from_slice(&base.to_le_bytes());
            part[at::IOV_LEN_OFFSET..][..8].copy_from_slice(&len.to_le_bytes());
            addresses.push(matches!(start, Arg::At(_)));
        }
        let list = self.put(&wire);
        if let Arg::At(place) = list {
            for (i, _) in addresses.into_iter().enumerate().filter(|part| part.1) {
                let address = place as usize + i * at::STRIDE + at::IOV_BASE_OFFSET;
                self.addresses.push(address);
            }
        }
        list
    }

    pub fn time_and_identity() -> Self {
        use Want::{Gid, Pid, Ppid, Uid};
        let mut calls = Self::new(Left::NameAndTimes);
        calls.data = vec![UNTOUCHED; TIMES as usize];
        for (sec, ns) in [
            (0, 0),
            (0, 1),
            (0, NAP_NS),
            (0, 1_000_000_000),
            (-1, 0),
            (0, -1i64),
        ] {
            calls.data.extend_from_slice(&i64::to_le_bytes(sec));
            calls.data.extend_from_slice(&ns.to_le_bytes());
        }
        calls.ask_for(Syscall::Getpid, &[], Pid);
        calls.ask_for(Syscall::Gettid, &[], Pid);
        calls.ask_for(Syscall::SetTidAddress, &[NOWHERE], Pid);
        calls.ask_for(Syscall::SetTidAddress, &[NULL], Pid);
        calls.ask_for(Syscall::Getppid, &[], Ppid);
        calls.ask_for(Syscall::Getuid, &[], Uid);
        calls.ask_for(Syscall::Geteuid, &[], Uid);
        calls.ask_for(Syscall::Getgid, &[], Gid);
        calls.ask_for(Syscall::Getegid, &[], Gid);
        for call in [Syscall::Setuid, Syscall::Setgid] {
            calls.ask(call, &[Arg::Own(0)], 0);
            calls.ask(call, &[Arg::Own(HIGH)], 0);
            calls.ask(call, &[Arg::Own(1)], -EPERM);
            calls.ask(call, &[Arg::Is(0)], -EPERM);
            calls.ask(call, &[Arg::Is(u64::MAX)], -EINVAL);
            calls.ask(call, &[Arg::Is(HIGH - 1)], -EINVAL);
        }
        calls.ask(Syscall::Uname, &[Arg::At(NAME)], 0);
        calls.ask(Syscall::Uname, &[NOWHERE], -EFAULT);
        calls.ask(Syscall::Uname, &[NULL], -EFAULT);

        let get = Syscall::ClockGettime;
        calls.ask(get, &[Arg::Is(CLOCK_MONOTONIC), Arg::At(BEFORE)], 0);
        calls.ask(get, &[Arg::Is(CLOCK_REALTIME), Arg::At(DATE)], 0);
        for clock in [
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_RAW,
            CLOCK_MONOTONIC_COARSE,
            CLOCK_BOOTTIME,
            CLOCK_MONOTONIC | HIGH,
        ] {
            calls.ask(get, &[Arg::Is(clock), Arg::At(ANY)], 0);
        }
        calls.ask(get, &[Arg::Is(NO_CLOCK), Arg::At(ANY)], -EINVAL);
        calls.ask(get, &[Arg::Is(u64::MAX), Arg::At(ANY)], -EINVAL);
        calls.ask(get, &[Arg::Is(NO_CLOCK), NOWHERE], -EINVAL);
        calls.ask(get, &[Arg::Is(CLOCK_MONOTONIC), NOWHERE], -EFAULT);
        calls.ask(get, &[Arg::Is(CLOCK_MONOTONIC), NULL], -EFAULT);

        let times = [
            (ZERO, 0),
            (SHORT, 0),
            (SECOND_IN_NS, -EINVAL),
            (SEC_BELOW_ZERO, -EINVAL),
            (NS_BELOW_ZERO, -EINVAL),
            (NOWHERE, -EFAULT),
            (NULL, -EFAULT),
        ];
        for (time, want) in times {
            calls.ask(Syscall::Nanosleep, &[time], want);
        }
        let nap = Syscall::ClockNanosleep;
        let mono = Arg::Is(CLOCK_MONOTONIC);
        for flags in [0, TIMER_ABSTIME] {
            for (time, want) in times {
                calls.ask(nap, &[mono, Arg::Is(flags), time], want);
            }
        }
        for clock in [CLOCK_REALTIME, CLOCK_BOOTTIME, CLOCK_MONOTONIC | HIGH] {
            calls.ask(nap, &[Arg::Is(clock), NULL, SHORT], 0);
        }
        let until = Arg::Is(TIMER_ABSTIME);
        calls.ask(nap, &[Arg::Is(CLOCK_REALTIME), until, SHORT], 0);
        // Clocks that show the time and that nobody can wait on, then none at
        // all. Either is found out before the time is read.
        for clock in [
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_RAW,
            CLOCK_MONOTONIC_COARSE,
        ] {
            calls.ask(nap, &[Arg::Is(clock), NULL, SHORT], -EOPNOTSUPP);
            calls.ask(nap, &[Arg::Is(clock), NULL, NOWHERE], -EOPNOTSUPP);
        }
        calls.ask(nap, &[Arg::Is(NO_CLOCK), NULL, SHORT], -EINVAL);
        calls.ask(nap, &[Arg::Is(NO_CLOCK), NULL, NOWHERE], -EINVAL);
        // Flags that mean nothing change nothing: the first of these waits for
        // the time, and the second until it, which is long past.
        calls.ask(nap, &[mono, Arg::Is(TIMER_ABSTIME << 1), NAP], 0);
        calls.ask(nap, &[mono, Arg::Is(!0), NAP], 0);
        calls.ask(nap, &[mono, Arg::Is(HIGH), SHORT], 0);
        calls.ask(get, &[mono, Arg::At(AFTER)], 0);
        calls
    }

    /// The calls on open files, by a program in the root directory. They make
    /// the file `file` new and leave it closed, with 14 bytes. `dir` is a
    /// directory that the program can read.
    pub fn open_files(isa: TargetIsa, file: &str, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const D: i64 = -EISDIR;
        const S: i64 = -ESPIPE;
        const A: i64 = -EAGAIN;
        const ALL: Arg = Arg::Is(u64::MAX);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let file = calls.put(format!("{file}\0").as_bytes());
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let digits = calls.put(DIGITS);
        let from = |digit: u64| match digits {
            Arg::At(place) => Arg::At(place + digit),
            other => other,
        };
        let nothing = calls.room(8, &[]);

        // Whoever started the program may have left it some of these.
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let mut open = |path, flags, fd: u64| {
            let args = [here, path, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd as i64);
        };
        open(file, O_RDWR | O_CREAT | O_TRUNC, READ_WRITE);
        open(file, O_RDONLY, READ_ONLY);
        open(file, O_WRONLY, WRITE_ONLY);
        open(dir, O_RDONLY, DIR);
        let ends = [PIPE_OUT as u32, PIPE_IN as u32].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(O_NONBLOCK)], 0);
        calls.ask(Syscall::Write, &[is(READ_WRITE), digits, is(10)], 10);

        // Where the next read starts. The offset, then what it counts from.
        let seek = Syscall::Lseek;
        calls.each(seek, FILES, &[is(0), is(5)], [I, I, I, I, I, I, B]);
        calls.each(seek, FILES, &[is(0), ALL], [I, I, I, I, I, I, B]);
        let start = [is(0), is(SEEK_SET | HIGH)];
        calls.each(seek, FILES, &start, [0, 0, 0, 0, S, S, B]);
        for back in [[ALL, is(SEEK_SET)], [is(-100i64 as u64), is(SEEK_CUR)]] {
            calls.each(seek, FILES, &back, [I, I, I, I, S, S, B]);
        }
        let end = [is(3), is(SEEK_END)];
        calls.each(seek, FILES, &end, [13, 13, 13, UNASKED, S, S, B]);
        calls.each(seek, FILES, &start, [0, 0, 0, 0, S, S, B]);
        let stay = [is(0), is(SEEK_CUR)];
        calls.each(seek, FILES, &stay, [0, 0, 0, 0, S, S, B]);

        // One part: the descriptor, the direction, the memory, the directory.
        let read = Syscall::Read;
        calls.each(read, FILES, &[nothing, is(0)], [0, 0, B, D, 0, B, B]);
        calls.each(read, FILES, &[NOWHERE, is(0)], [0, 0, B, D, 0, B, B]);
        calls.each(read, FILES, &[NOWHERE, is(4)], [F, F, B, D, A, B, B]);
        calls.each(read, FILES, &[nothing, ALL], [F, F, B, F, F, B, B]);
        let write = Syscall::Write;
        calls.each(write, FILES, &[digits, is(0)], [0, B, 0, B, B, 0, B]);
        calls.each(write, FILES, &[NOWHERE, is(0)], [0, B, 0, B, B, 0, B]);
        calls.each(write, FILES, &[NOWHERE, is(1)], [F, B, F, B, B, F, B]);
        calls.each(write, FILES, &[NOWHERE, ALL], [F, B, F, B, B, F, B]);
        let pread = Syscall::Pread64;
        let last = calls.room(8, b"6789");
        let at = |place| [last, is(8), place];
        calls.each(pread, FILES, &at(is(6)), [4, 4, B, D, S, S, B]);
        calls.each(pread, FILES, &at(ALL), [I; 7]);
        let far = [NOWHERE, is(5), is(300)];
        calls.each(pread, FILES, &far, [0, 0, B, D, S, S, B]);
        calls.each(
            pread,
            FILES,
            &[nothing, is(0), is(0)],
            [0, 0, B, D, S, S, B],
        );
        calls.ask(pread, &[is(READ_WRITE), NOWHERE, is(5), is(0)], F);
        let pwrite = Syscall::Pwrite64;
        calls.each(pwrite, FILES, &[digits, is(1), ALL], [I; 7]);
        calls.each(
            pwrite,
            FILES,
            &[digits, is(0), is(0)],
            [0, B, 0, B, S, S, B],
        );
        calls.each(
            pwrite,
            FILES,
            &[NOWHERE, is(1), is(0)],
            [F, B, F, B, S, S, B],
        );
        // The last place that a file can have, and one that is too near it. How
        // large a file may get before that is up to the filesystem.
        let limit = is(i64::MAX as u64);
        let near = is(i64::MAX as u64 - 4);
        let fits = is(i64::MAX as u64 - 5);
        for (buffer, place) in [(nothing, limit), (NOWHERE, limit), (nothing, near)] {
            let args = [buffer, is(5), place];
            calls.each(pread, FILES, &args, [I, I, B, I, S, S, B]);
            calls.each(pwrite, FILES, &args, [I, B, I, B, S, S, B]);
        }
        let args = [NOWHERE, is(5), fits];
        calls.each(pread, FILES, &args, [0, 0, B, D, S, S, B]);
        let args = [NOWHERE, is(0), limit];
        calls.each(pread, FILES, &args, [0, 0, B, D, S, S, B]);
        calls.each(pwrite, FILES, &args, [0, B, 0, B, S, S, B]);
        calls.ask(pread, &[is(READ_WRITE), nothing, ALL, limit], F);

        // Many parts, of which these name none that anything can move to.
        let readv = Syscall::Readv;
        let writev = Syscall::Writev;
        for list in [nothing, NOWHERE] {
            calls.each(readv, FILES, &[list, is(0)], [0, 0, B, 0, 0, B, B]);
            calls.each(writev, FILES, &[list, is(0)], [0, B, 0, B, B, 0, B]);
        }
        calls.each(readv, FILES, &[NOWHERE, is(1)], [F, F, B, F, F, B, B]);
        calls.each(writev, FILES, &[NOWHERE, is(1)], [F, B, F, B, B, F, B]);
        for count in [ALL, is(1025)] {
            calls.each(readv, FILES, &[nothing, count], [I, I, B, I, I, B, B]);
            calls.each(writev, FILES, &[nothing, count], [I, B, I, B, B, I, B]);
        }

        // Parts that fill in turn, up to the first that cannot.
        let parts = [
            (calls.room(8, b"01"), 2),
            (NOWHERE, 0),
            (calls.room(8, b"234"), 3),
        ];
        let list = calls.list(&parts);
        calls.ask(readv, &[is(READ_WRITE), list, is(3)], 5);
        let parts = [(calls.room(8, b"56"), 2), (NOWHERE, 2)];
        let list = calls.list(&parts);
        calls.ask(readv, &[is(READ_WRITE), list, is(2)], 2);
        // These move nothing, though the first part of the last two is good.
        for (parts, want) in [
            ([(NOWHERE, 2), (nothing, 2)], F),
            ([(nothing, 2), (nothing, u64::MAX)], I),
            ([(nothing, 2), (nothing, i64::MAX as u64)], F),
        ] {
            let list = calls.list(&parts);
            calls.ask(readv, &[is(READ_WRITE), list, is(2)], want);
            calls.ask(readv, &[is(CLOSED), list, is(2)], B);
        }
        calls.ask(seek, &[is(READ_WRITE), is(0), is(SEEK_CUR)], 7);
        let parts = [(calls.room(8, b"7"), 1), (calls.room(8, b"8"), 1)];
        let list = calls.list(&parts);
        calls.ask(readv, &[is(READ_WRITE | HIGH), list, is(HIGH | 2)], 2);
        let last = calls.room(8, b"9");
        calls.ask(read, &[is(READ_WRITE | HIGH), last, is(8)], 1);
        calls.ask(read, &[is(READ_WRITE), nothing, is(8)], 0);
        // More parts than either old handler took.
        let parts: Vec<_> = (0..65).map(|i| (from(i % 10), 1)).collect();
        let list = calls.list(&parts);
        calls.ask(writev, &[is(READ_WRITE), list, is(65)], 65);
        let many: Vec<u8> = DIGITS.iter().copied().cycle().take(65).collect();
        let whole = calls.room(72, &many);
        calls.ask(pread, &[is(READ_ONLY), whole, is(72), is(10)], 65);

        // A write at a place, and the size, for all who have the file open.
        calls.ask(pwrite, &[is(WRITE_ONLY), from(7), is(3), is(2)], 3);
        calls.ask(seek, &[is(WRITE_ONLY), is(0), is(SEEK_CUR)], 0);
        let whole = calls.room(16, b"0178956789012345");
        calls.ask(pread, &[is(READ_ONLY), whole, is(16), is(0)], 16);
        let size = Syscall::Ftruncate;
        calls.each(size, FILES, &[ALL], [I; 7]);
        let no = [UNASKED, I, UNASKED, I, I, I, B];
        calls.each(size, FILES, &[is(8)], no);
        calls.ask(size, &[is(READ_WRITE), is(8)], 0);
        calls.ask(size, &[is(WRITE_ONLY), is(12)], 0);
        let whole = calls.room(16, b"01789567\0\0\0\0");
        calls.ask(pread, &[is(READ_ONLY), whole, is(16), is(0)], 12);
        calls.ask(seek, &[is(READ_ONLY), is(2), is(SEEK_END)], 14);
        calls.ask(seek, &[is(READ_WRITE), is(0), is(SEEK_CUR)], 75);
        calls.ask(read, &[is(READ_WRITE), nothing, is(8)], 0);
        calls.ask(seek, &[is(READ_WRITE), limit, is(SEEK_CUR)], I);
        calls.ask(seek, &[is(READ_WRITE), is(0), is(SEEK_CUR)], 75);
        calls.ask(seek, &[is(READ_WRITE), is(1 << 40), is(SEEK_SET)], 1 << 40);
        calls.ask(read, &[is(READ_WRITE), nothing, is(8)], 0);
        calls.ask(size, &[is(READ_WRITE), is(14)], 0);

        // A pipe gives what it has.
        calls.ask(write, &[is(PIPE_IN), digits, is(4)], 4);
        let four = calls.room(8, b"0123");
        calls.ask(read, &[is(PIPE_OUT), four, is(8)], 4);
        calls.ask(read, &[is(PIPE_OUT), nothing, is(8)], A);
        let list = calls.list(&[(from(0), 2), (from(2), 3)]);
        calls.ask(writev, &[is(PIPE_IN), list, is(2)], 5);
        let parts = [
            (calls.room(8, b"01"), 2),
            (NOWHERE, 0),
            (calls.room(8, b"234"), 8),
        ];
        let list = calls.list(&parts);
        calls.ask(readv, &[is(PIPE_OUT), list, is(3)], 5);

        for sync in [Syscall::Fsync, Syscall::Fdatasync] {
            calls.each(sync, FILES, &[], [0, 0, 0, 0, I, I, B]);
        }

        let cwd = Syscall::Getcwd;
        let root = calls.room(8, b"/\0");
        for (into, room, want) in [
            (nothing, 0, -ERANGE),
            (nothing, 1, -ERANGE),
            (NOWHERE, 1, -ERANGE),
            (NOWHERE, 100, F),
            (NULL, 100, F),
            (root, 2, 2),
            (root, u64::MAX, 2),
        ] {
            calls.ask(cwd, &[into, is(room)], want);
        }

        // A refused pipe leaves no descriptor behind: the next one gets the
        // same two.
        calls.ask(Syscall::Pipe2, &[NOWHERE, is(0)], F);
        calls.ask(Syscall::Pipe2, &[nothing, is(1)], I);
        calls.ask(Syscall::Pipe2, &[NOWHERE, is(1)], I);
        let mut made = vec![(Syscall::Pipe2, is(HIGH))];
        if isa == TargetIsa::X86_64 {
            calls.ask(Syscall::Pipe, &[NOWHERE], F);
            made.push((Syscall::Pipe, is(0)));
        }
        for (call, flags) in made {
            let pair = calls.room(8, FREE.map(u32::to_le_bytes).as_flattened());
            calls.ask(call, &[pair, flags], 0);
            for fd in FREE {
                calls.ask(Syscall::Close, &[is(u64::from(fd))], 0);
            }
        }
        for want in [[0, 0, 0, 0, 0, 0, B], [B; 7]] {
            calls.each(Syscall::Close, FILES, &[], want);
        }
        calls
    }

    /// Open `path` with `flags`, which gives the lowest free descriptor, read and
    /// then write up to four bytes, ask for the size, and close it. `wants` has
    /// what each of the three answers, and [`UNASKED`] leaves the size out.
    fn opens(&mut self, path: Arg, flags: u64, wants: [i64; 3]) {
        let [read, written, size] = wants;
        let at = Arg::Is(i64::from(AT_FDCWD) as u64);
        let (is, fd) = (Arg::Is, Arg::Is(READ_WRITE));
        let args = [at, path, is(flags), is(0o600)];
        self.ask(Syscall::Openat, &args, READ_WRITE as i64);
        let heard = self.room(8, &DIGITS[..read.max(0) as usize]);
        self.ask(Syscall::Read, &[fd, heard, is(4)], read);
        let digits = self.put(DIGITS);
        self.ask(Syscall::Write, &[fd, digits, is(4)], written);
        if size != UNASKED {
            self.ask(Syscall::Lseek, &[fd, is(0), is(SEEK_END)], size);
        }
        self.ask(Syscall::Close, &[fd], 0);
    }

    /// The calls that open a path, by an ordinary user in the root directory.
    /// `dir` is a directory of that user, who finds neither `new` nor `none` in it
    /// and gets an empty file `new`.
    pub fn paths(isa: TargetIsa, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const D: i64 = -EISDIR;
        const E: i64 = -EEXIST;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        let (directory, nofollow) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{dir}{name}\0").as_bytes());
        let (new, new_slash, beneath_new) = (path("/new"), path("/new/"), path("/new/x"));
        let (none_slash, beneath_none) = (path("/none/"), path("/none/x"));
        let beneath_none_slash = path("/none/x/");
        let (dir, dir_slash) = (path(""), path("/"));
        let (empty, name) = (calls.put(b"\0"), calls.put(b"new\0"));

        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let refused = |calls: &mut Self, rows: &[(Arg, u64, i64)]| {
            for &(path, flags, errno) in rows {
                let args = [here, path, is(flags), is(0o600)];
                calls.ask(Syscall::Openat, &args, errno);
            }
        };
        // Nothing is there yet. The flags come before the path.
        refused(
            &mut calls,
            &[
                (NOWHERE, O_CREAT | directory, I),
                (empty, O_CREAT | directory, I),
                (NOWHERE, O_RDONLY, F),
                (NULL, O_CREAT, F),
                (NOWHERE, O_PATH | O_CREAT | directory, F),
                (empty, O_RDONLY, N),
                (empty, O_CREAT, N),
                (new, O_RDONLY, N),
                (new, O_WRONLY | O_TRUNC, N),
                (new, O_EXCL, N),
                (new, directory, N),
                (new, O_PATH | O_CREAT, N),
                (none_slash, O_RDONLY, N),
                (none_slash, O_CREAT, D),
                (none_slash, O_CREAT | O_EXCL, D),
                (beneath_none, O_CREAT, N),
                (beneath_none_slash, O_CREAT, N),
            ],
        );
        for (path, errno) in [(name, B), (empty, N), (NOWHERE, F), (new, N)] {
            calls.ask(Syscall::Openat, &[is(CLOSED), path, is(O_RDONLY)], errno);
        }

        calls.opens(new, O_RDONLY | O_CREAT, [0, B, 0]);
        refused(
            &mut calls,
            &[
                (new, O_CREAT | O_EXCL, E),
                (new, O_CREAT | O_EXCL | nofollow, E),
                (new, directory, T),
                (new, O_PATH | directory, T),
                (new_slash, O_RDONLY, T),
                (new_slash, O_WRONLY, T),
                (new_slash, O_PATH, T),
                (new_slash, O_CREAT, D),
                (new_slash, O_CREAT | O_EXCL, D),
                (beneath_new, O_RDONLY, T),
                (beneath_new, O_CREAT, T),
            ],
        );
        calls.opens(new, O_WRONLY, [B, 4, 4]);
        for flags in [0, O_CREAT, O_CREAT | nofollow, O_EXCL, HIGH] {
            calls.opens(new, O_RDONLY | flags, [4, B, 4]);
        }
        // The fourth access mode opens it for neither, and a path is not a file.
        calls.opens(new, O_ACCMODE, [B, B, 4]);
        for others in [0, O_RDWR | O_CREAT | O_EXCL | O_TRUNC] {
            calls.opens(new, O_PATH | others, [B; 3]);
        }
        calls.opens(new, O_RDONLY, [4, B, 4]);
        // One that is emptied is so whatever it was opened for.
        calls.opens(new, O_RDONLY | O_TRUNC, [0, B, 0]);
        calls.opens(new, O_RDWR | O_CREAT | O_TRUNC, [0, 4, 4]);
        calls.opens(new, O_ACCMODE | O_TRUNC, [B, B, 0]);

        for flags in [O_WRONLY, O_RDWR, O_ACCMODE, O_CREAT, O_TRUNC] {
            refused(&mut calls, &[(dir, flags, D), (dir_slash, flags, D)]);
        }
        refused(&mut calls, &[(dir, O_CREAT | O_EXCL, E)]);
        refused(&mut calls, &[(dir_slash, O_CREAT | O_EXCL, D)]);
        for path in [dir, dir_slash] {
            calls.opens(path, O_RDONLY, [D, B, UNASKED]);
            calls.opens(path, O_RDONLY | directory | nofollow, [D, B, UNASKED]);
            calls.opens(path, O_PATH | directory, [B; 3]);
        }

        // A relative path starts at the directory that a descriptor has open, if
        // only as a place. Nobody asks what the descriptor is for any other path.
        const PLACE: u64 = 3;
        const FILE: u64 = 4;
        const NEXT: i64 = 5;
        let (here_name, none) = (calls.put(b"./new\0"), calls.put(b"none\0"));
        let beneath_name = calls.put(b"new/x\0");
        for flags in [O_RDONLY, O_PATH] {
            calls.ask(Syscall::Openat, &[here, dir, is(flags)], PLACE as i64);
            calls.ask(Syscall::Openat, &[here, new, is(O_RDONLY)], FILE as i64);
            for (from, path, want) in [
                (PLACE, name, NEXT),
                (PLACE, here_name, NEXT),
                (PLACE, new, NEXT),
                (FILE, new, NEXT),
                (CLOSED, new, NEXT),
                (PLACE, none, N),
                (PLACE, empty, N),
                (PLACE, beneath_name, T),
                (FILE, name, T),
                (FILE, none, T),
            ] {
                calls.ask(Syscall::Openat, &[is(from), path, is(O_RDONLY)], want);
                if want == NEXT {
                    calls.ask(Syscall::Close, &[is(NEXT as u64)], 0);
                }
            }
            calls.ask(Syscall::Close, &[is(PLACE)], 0);
            calls.ask(Syscall::Close, &[is(FILE)], 0);
        }
        calls
    }

    /// Flags of `open` that Linux honours and nothing here does. Such a call
    /// does not make the file `file`, which is not there.
    pub fn flags_refused_here(isa: TargetIsa, file: &str) -> Self {
        use linux_abi::{aarch64, x86_64};
        let (direct, tmpfile) = match isa {
            TargetIsa::X86_64 => (x86_64::open::O_DIRECT, x86_64::open_whole::O_TMPFILE),
            TargetIsa::Aarch64 => (aarch64::open::O_DIRECT, aarch64::open_whole::O_TMPFILE),
        };
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = calls.put(format!("{file}\0").as_bytes());
        let here = Arg::Is(i64::from(AT_FDCWD) as u64);
        let open = |flags| [here, path, Arg::Is(flags), Arg::Is(0o600)];
        for (flags, errno) in [
            (O_RDWR | O_CREAT | direct, EINVAL),
            (O_RDWR | O_CREAT | (O_SYNC & !O_DSYNC), EINVAL),
            (O_RDWR | tmpfile, EOPNOTSUPP),
        ] {
            calls.refuses(Syscall::Openat, &open(flags), -errno);
        }
        calls.ask(Syscall::Openat, &open(O_RDWR), -ENOENT);
        calls
    }

    /// Make, rename and remove a tree by way of its open directories, as `rm -r`
    /// and `tar` do. The lab has no calls for that. `dir` is a directory of the
    /// user, who finds neither `tree` nor `other` nor `moved` in it, and leaves none.
    pub fn trees(isa: TargetIsa, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const E: i64 = -EEXIST;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const TOP: u64 = 3;
        const TREE: u64 = 4;
        const NEXT: u64 = 5;
        use Syscall::{Close, Faccessat, Mkdirat, Openat, Renameat, Unlinkat};
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let mut name = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (tree, other, moved) = (name("tree"), name("other"), name("moved"));
        let (leaf, file, new) = (name("leaf"), name("file"), name("new"));
        let (down, up) = (name("tree/file"), name("../tree/file"));

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, open_tree, next) = (is(TOP), is(TREE), is(NEXT));
        let (private, rmdir) = (is(0o700), is(AT_REMOVEDIR));
        let opened = |calls: &mut Self, from: Arg, path: Arg, flags: u64| {
            calls.ask(Openat, &[from, path, is(flags), private], NEXT as i64);
            calls.ask(Close, &[next], 0);
        };

        calls.ask(Openat, &[here, dir, is(directory)], TOP as i64);
        calls.ask(Mkdirat, &[top, tree, private], 0);
        calls.ask(Mkdirat, &[top, tree, private], E);
        calls.ask(Openat, &[top, tree, is(directory)], TREE as i64);
        calls.ask(Mkdirat, &[open_tree, leaf, private], 0);
        opened(&mut calls, open_tree, file, O_WRONLY | O_CREAT | O_EXCL);
        opened(&mut calls, top, down, O_RDONLY);
        opened(&mut calls, open_tree, up, O_RDONLY);
        calls.ask(Faccessat, &[open_tree, file, is(0)], 0);
        calls.ask(Faccessat, &[top, file, is(0)], N);

        // A descriptor that is not open, and one of a file.
        calls.ask(Openat, &[open_tree, file, is(O_RDONLY)], NEXT as i64);
        for (from, errno) in [(is(CLOSED), B), (next, T)] {
            calls.ask(Mkdirat, &[from, new, private], errno);
            calls.ask(Faccessat, &[from, file, is(0)], errno);
            calls.ask(Unlinkat, &[from, file, is(0)], errno);
            calls.ask(Renameat, &[from, file, open_tree, new], errno);
            calls.ask(Renameat, &[open_tree, file, from, new], errno);
        }
        calls.ask(Close, &[next], 0);

        // From one directory to another. Then the open one gets another name.
        calls.ask(Renameat, &[open_tree, file, top, moved], 0);
        calls.ask(Faccessat, &[open_tree, file, is(0)], N);
        opened(&mut calls, top, moved, O_RDONLY);
        calls.ask(Renameat, &[top, tree, top, other], 0);
        opened(&mut calls, open_tree, leaf, directory);

        calls.ask(Unlinkat, &[top, moved, is(0)], 0);
        calls.ask(Unlinkat, &[open_tree, leaf, is(0)], -EISDIR);
        calls.ask(Unlinkat, &[open_tree, leaf, rmdir], 0);
        calls.ask(Unlinkat, &[top, other, rmdir], 0);
        // Nothing is in a directory that was removed, and nothing gets there. Nor
        // does its descriptor reach into another directory of the same name.
        let create = is(O_WRONLY | O_CREAT);
        for again in [false, true] {
            if again {
                calls.ask(Mkdirat, &[top, other, private], 0);
            }
            calls.ask(Openat, &[open_tree, leaf, is(O_RDONLY)], N);
            calls.ask(Openat, &[open_tree, new, create, private], N);
            calls.ask(Mkdirat, &[open_tree, new, private], N);
        }
        calls.ask(Unlinkat, &[top, other, rmdir], 0);
        for fd in [open_tree, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// The same of symbolic links in `dir`: `to-one` to its file `one`, which has
    /// one byte, `to-dir` to `dir` itself, and `to-none` to nothing.
    pub fn links(isa: TargetIsa, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const D: i64 = -EISDIR;
        const L: i64 = -ELOOP;
        const T: i64 = -ENOTDIR;
        let (directory, nofollow) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{dir}/{name}\0").as_bytes());
        let (one, slash) = (path("to-one"), path("to-one/"));
        let (to_dir, to_dir_slash) = (path("to-dir"), path("to-dir/"));
        let (none, beneath) = (path("to-none"), path("to-dir/to-one"));

        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        for (path, flags, errno) in [
            (one, nofollow, L),
            (one, O_CREAT | nofollow, L),
            (one, O_CREAT | O_EXCL, -EEXIST),
            (one, directory, T),
            (one, nofollow | directory, T),
            (slash, O_RDONLY, T),
            (slash, O_CREAT, D),
            (to_dir, O_WRONLY, D),
            (to_dir, nofollow, L),
            (to_dir, nofollow | directory, T),
            (to_dir_slash, O_CREAT | O_EXCL, D),
            (none, O_RDONLY, -ENOENT),
            (none, nofollow, L),
            (none, O_CREAT | nofollow, L),
            (none, O_CREAT | O_EXCL, -EEXIST),
        ] {
            let args = [here, path, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, errno);
        }
        calls.opens(one, O_WRONLY | O_TRUNC, [B, 4, 4]);
        calls.opens(one, O_RDONLY | O_CREAT, [4, B, 4]);
        calls.opens(beneath, O_RDONLY, [4, B, 4]);
        calls.opens(to_dir_slash, nofollow, [D, B, UNASKED]);
        for link in [one, to_dir, none] {
            calls.opens(link, O_PATH | nofollow, [B; 3]);
        }
        calls
    }

    /// The same calls on the kinds of open file that the lab does not have. A
    /// program that writes to an unconnected socket would get a signal that ends
    /// it, so nothing here does.
    pub fn other_files() -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const S: i64 = -ESPIPE;
        const A: i64 = -EAGAIN;
        const C: i64 = -ENOTCONN;
        const U: i64 = UNASKED;
        const ALL: Arg = Arg::Is(u64::MAX);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let null = calls.put(b"/dev/null\0");
        let digits = calls.put(DIGITS);
        let five = calls.put(&5u64.to_le_bytes());
        let nothing = calls.room(8, &[]);

        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let mut open = |call, args: &[Arg], fd: u64| calls.ask(call, args, fd as i64);
        open(Syscall::Openat, &[here, null, is(O_RDWR)], DEV_NULL);
        open(Syscall::Eventfd2, &[is(0), is(O_NONBLOCK)], EVENT);
        let timer = [is(CLOCK_MONOTONIC), is(O_NONBLOCK)];
        open(Syscall::TimerfdCreate, &timer, TIMER);
        open(Syscall::EpollCreate1, &[is(0)], EPOLL);
        let ends = [SOCKET as u32, ITS_PEER as u32].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        let stream = is(SOCK_STREAM | O_NONBLOCK);
        let (unix, inet) = (is(u64::from(AF_UNIX)), is(u64::from(AF_INET)));
        calls.ask(Syscall::Socketpair, &[unix, stream, is(0), pair], 0);
        let args = [inet, stream, is(0)];
        calls.ask(Syscall::Socket, &args, UNCONNECTED as i64);

        let read = Syscall::Read;
        calls.each(read, OTHERS, &[nothing, is(8)], [0, A, A, I, A, C]);
        calls.each(read, OTHERS, &[nothing, is(0)], [0, I, I, I, 0, 0]);
        calls.each(read, OTHERS, &[nothing, is(4)], [0, I, I, I, A, C]);
        calls.each(read, OTHERS, &[NOWHERE, is(8)], [0, A, A, I, A, C]);
        calls.each(read, OTHERS, &[nothing, ALL], [F, F, F, I, F, F]);
        for (call, len) in [
            (Syscall::Pread64, 0),
            (Syscall::Pread64, 8),
            (Syscall::Pwrite64, 0),
            (Syscall::Pwrite64, 8),
        ] {
            let moved = if call == Syscall::Pwrite64 { len } else { 0 };
            let want = [moved as i64, S, S, S, S, S];
            calls.each(call, OTHERS, &[nothing, is(len), is(0)], want);
            let limit = is(i64::MAX as u64);
            let want = if len == 0 { 0 } else { I };
            calls.ask(call, &[is(DEV_NULL), NOWHERE, is(len), limit], want);
        }
        let seek = Syscall::Lseek;
        let start = [is(0), is(SEEK_SET)];
        calls.each(seek, OTHERS, &start, [0, 0, 0, 0, S, S]);
        calls.each(seek, OTHERS, &[is(0), is(5)], [I; 6]);
        let back = [is(DEV_NULL), ALL, is(SEEK_SET)];
        calls.ask(seek, &back, 0);
        calls.each(Syscall::Ftruncate, OTHERS, &[is(8)], [I; 6]);
        calls.each(Syscall::Fsync, OTHERS, &[], [I; 6]);

        let empty = calls.list(&[(nothing, 0)]);
        let halves = calls.list(&[(nothing, 4), (nothing, 4)]);
        let late = calls.list(&[(NOWHERE, 0), (nothing, 8)]);
        let below = calls.list(&[(nothing, u64::MAX)]);
        let readv = Syscall::Readv;
        calls.each(readv, OTHERS, &[nothing, is(0)], [0, 0, 0, I, 0, 0]);
        calls.each(readv, OTHERS, &[empty, is(1)], [U, 0, 0, I, 0, 0]);
        calls.each(readv, OTHERS, &[halves, is(2)], [0, A, A, I, A, C]);
        calls.each(readv, OTHERS, &[late, is(2)], [U, A, A, I, A, C]);
        let writev = Syscall::Writev;
        calls.each(writev, OTHERS, &[nothing, is(0)], [0, 0, I, I, 0, 0]);
        calls.each(writev, OTHERS, &[empty, is(1)], [U, 0, I, I, 0, 0]);
        calls.each(writev, OTHERS, &[below, is(1)], [U, I, I, I, I, I]);

        let write = Syscall::Write;
        calls.each(write, OTHERS, &[digits, is(0)], [0, I, I, I, 0, U]);
        calls.each(write, OTHERS, &[NOWHERE, is(8)], [U, F, I, I, F, U]);
        calls.ask(write, &[is(DEV_NULL), NOWHERE, is(1)], 1);
        calls.each(write, OTHERS, &[digits, is(4)], [4, I, I, I, 4, U]);
        let halves = calls.list(&[(digits, 4), (five, 4)]);
        calls.each(writev, OTHERS, &[halves, is(2)], [U, I, I, I, 8, U]);
        let late = calls.list(&[(NOWHERE, 0), (five, 8)]);
        calls.each(writev, OTHERS, &[late, is(2)], [U, I, I, I, 8, U]);
        let sent = [&b"01230123"[..], &[5, 0, 0, 0], &[5, 0, 0, 0, 0, 0, 0, 0]].concat();
        let heard = calls.room(32, &sent);
        calls.ask(read, &[is(ITS_PEER), heard, is(32)], 20);

        // A counter gives all eight bytes or none, in however many parts.
        calls.ask(write, &[is(EVENT), five, is(8)], 8);
        let count = calls.room(8, &5u64.to_le_bytes());
        calls.ask(read, &[is(EVENT), count, is(8)], 8);
        calls.ask(read, &[is(EVENT), nothing, is(8)], A);
        calls.ask(write, &[is(EVENT), five, is(8)], 8);
        let parts = [
            (calls.room(8, &[5, 0, 0, 0]), 4),
            (NOWHERE, 0),
            (calls.room(8, &[0, 0, 0, 0]), 4),
        ];
        let list = calls.list(&parts);
        calls.ask(readv, &[is(EVENT), list, is(3)], 8);
        calls.ask(read, &[is(EVENT), nothing, is(8)], A);
        for fd in DEV_NULL..=UNCONNECTED {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }
        calls
    }

    /// `wait4` without a child, and with several of which some have ended.
    pub fn families() -> [Self; 7] {
        let any = Arg::Is(u64::MAX);
        let now = Arg::Is(WNOHANG);
        let wait = |calls: &mut Self, args: &[Arg], want: i64| {
            calls.ask(Syscall::Wait4, args, want);
        };
        let gets = |calls: &mut Self, args: &[Arg], child: usize| {
            calls.ask_for(Syscall::Wait4, args, Want::Child(child));
        };
        let family = |kids: &[Kid]| {
            let mut calls = Self::new(Left::Bytes(Vec::new()));
            calls.kids = kids.to_vec();
            calls
        };

        // Nobody, so nothing is waited for, and no address is looked at.
        let mut nobody = family(&[]);
        let untouched = nobody.room(8, &[]);
        for options in [NULL, now, Arg::Is(HIGH), Arg::Is(WUNTRACED | WCONTINUED)] {
            for want in [any, NULL, Arg::Group, Arg::Is(999_999_999), Arg::Is(HIGH)] {
                wait(&mut nobody, &[want, untouched, options, NULL], -ECHILD);
            }
            wait(&mut nobody, &[any, NOWHERE, options, NOWHERE], -ECHILD);
            // No process group has this number (`i32::MIN`).
            let none = Arg::Is(1 << 31);
            wait(&mut nobody, &[none, NOWHERE, options, NOWHERE], -ESRCH);
        }
        for bit in 0..32 {
            let option = 1 << bit;
            // Linux also takes the three highest (`fos-v32sw`).
            if option & (WNOHANG | WUNTRACED | WCONTINUED) == 0 && bit < 29 {
                let option = Arg::Is(option | WNOHANG);
                wait(&mut nobody, &[any, NOWHERE, option, NOWHERE], -EINVAL);
                let none = Arg::Is(1 << 31);
                wait(&mut nobody, &[none, NOWHERE, option, NOWHERE], -EINVAL);
            }
        }

        // One that has not ended.
        let mut running = family(&[Kid::Stays]);
        let untouched = running.room(8, &[]);
        let same_options = Arg::Is(HIGH | WNOHANG | WUNTRACED | WCONTINUED);
        for options in [now, same_options] {
            for (want, answer) in [
                (any, 0),
                (Arg::Is(0xFFFF_FFFF), 0),
                (NULL, 0),
                (Arg::Is(HIGH), 0),
                (Arg::Group, 0),
                (Arg::Child(0), 0),
                (Arg::ChildGroup(0), -ECHILD),
                (Arg::Is(999_999_999), -ECHILD),
                (Arg::Is(1 << 31), -ESRCH),
            ] {
                wait(&mut running, &[want, untouched, options, NULL], answer);
                wait(&mut running, &[want, NOWHERE, options, NOWHERE], answer);
            }
        }

        // Each is waited for once, and tells its own code in four bytes. One that
        // still runs does not hide those that were made after it.
        let mut mixed = family(&[Kid::Stays, Kid::Ends(7), Kid::Ends(255)]);
        let second = mixed.room(8, &[0, 255, 0, 0]);
        let first = mixed.room(8, &[0, 7, 0, 0]);
        let untouched = mixed.room(8, &[]);
        wait(&mut mixed, &[Arg::Child(0), untouched, now, NULL], 0);
        gets(&mut mixed, &[Arg::Child(2), second, NULL, NULL], 2);
        wait(&mut mixed, &[Arg::Child(2), untouched, NULL, NULL], -ECHILD);
        gets(&mut mixed, &[any, first, NULL, NULL], 1);
        wait(&mut mixed, &[any, untouched, now, NULL], 0);
        wait(&mut mixed, &[Arg::Child(1), untouched, now, NULL], -ECHILD);

        // Of several that ended, the one that was made first comes first, even
        // if it was the last to end.
        let mut order = family(&[Kid::EndsLast(1), Kid::Ends(2), Kid::Ends(3)]);
        for child in 0..3 {
            let status = order.room(8, &[0, child as u8 + 1, 0, 0]);
            gets(&mut order, &[any, status, NULL, NULL], child);
        }
        let untouched = order.room(8, &[]);
        wait(&mut order, &[any, untouched, NULL, NULL], -ECHILD);

        // The one that ends last was not made first.
        let mut later = family(&[Kid::Ends(1), Kid::EndsLast(2), Kid::Ends(3)]);
        for child in 0..3 {
            let status = later.room(8, &[0, child as u8 + 1, 0, 0]);
            gets(&mut later, &[Arg::Group, status, now, NULL], child);
        }

        // Whom a number names, when each could be had.
        let mut group = family(&[Kid::Ends(0), Kid::Ends(0), Kid::Ends(0)]);
        let status = group.room(8, &[0, 0, 0, 0]);
        wait(
            &mut group,
            &[Arg::ChildGroup(0), NOWHERE, now, NULL],
            -ECHILD,
        );
        wait(
            &mut group,
            &[Arg::Is(999_999_999), NOWHERE, now, NULL],
            -ECHILD,
        );
        wait(&mut group, &[Arg::Is(1 << 31), NOWHERE, now, NULL], -ESRCH);
        gets(&mut group, &[NULL, status, now, NULL], 0);
        gets(&mut group, &[Arg::Group, status, now, NULL], 1);
        gets(&mut group, &[Arg::Is(0xFFFF_FFFF), status, now, NULL], 2);

        // A child is gone even if there is no place for what became of it.
        let mut nowhere = family(&[Kid::Ends(5), Kid::Ends(6)]);
        // A program needs some data. No call here may write to it.
        nowhere.room(8, &[]);
        wait(&mut nowhere, &[any, NOWHERE, now, NULL], -EFAULT);
        wait(&mut nowhere, &[Arg::Child(0), NULL, now, NULL], -ECHILD);
        gets(&mut nowhere, &[any, NULL, now, NULL], 1);
        wait(&mut nowhere, &[any, NULL, now, NULL], -ECHILD);

        [nobody, running, mixed, order, later, group, nowhere]
    }

    /// What the program starts with, in this order.
    pub fn kids(&self) -> &[Kid] {
        &self.kids
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The data as the program starts with it at `data_va`.
    pub fn data(&self, data_va: u64) -> Vec<u8> {
        let mut data = self.data.clone();
        for &at in &self.addresses {
            let place = word(&data, at) as u64;
            data[at..at + 8].copy_from_slice(&(data_va + place).to_le_bytes());
        }
        data
    }

    /// The same data after the last call, but for a name and the times.
    fn data_after(&self, data_va: u64) -> Vec<u8> {
        let mut data = self.data(data_va);
        if let Left::Bytes(left) = &self.left {
            for (place, bytes) in left {
                data[*place as usize..][..bytes.len()].copy_from_slice(bytes);
            }
        }
        data
    }

    /// Everything that is not as Linux has it: the answers, and what the calls
    /// left in the data at `data_va`. `release` is what `uname` should say,
    /// unless the kernel is not this one.
    pub fn wrong(
        &self,
        answers: &[i64],
        (data_va, data): (u64, &[u8]),
        who: Who,
        isa: TargetIsa,
        release: Option<&str>,
    ) -> Vec<String> {
        let mut wrong = Vec::new();
        if answers.len() != self.rows.len() {
            let asked = self.rows.len();
            wrong.push(format!("{} answers to {asked} calls", answers.len()));
        }
        for (i, (row, &got)) in self.rows.iter().zip(answers).enumerate() {
            if let Some(want) = row.want(who).filter(|&want| want != got) {
                wrong.push(format!(
                    "call {i}: {:?}{:?} answers {got}, not {want}",
                    row.call, row.args
                ));
            }
        }
        match &self.left {
            Left::NameAndTimes => wrong_name_and_times(data, isa, release, &mut wrong),
            Left::Bytes(_) => {
                let want = self.data_after(data_va);
                if want.len() != data.len() {
                    wrong.push(format!("{} bytes of data, not {}", data.len(), want.len()));
                }
                for (at, (want, got)) in want.chunks(8).zip(data.chunks(8)).enumerate() {
                    if want != got {
                        wrong.push(format!("data at {}: {got:x?}, not {want:x?}", 8 * at));
                    }
                }
            }
        }
        wrong
    }

    /// Where the program keeps what it learns before its first call: its own
    /// group and then each child, each negated and as it is. They come after the
    /// answers, and with them in its output.
    fn learned(&self) -> usize {
        8 * self.rows.len()
    }

    /// How much of that there is.
    fn learned_len(&self) -> usize {
        if self.kids.is_empty() {
            0
        } else {
            16 * (1 + self.kids.len())
        }
    }

    /// A static program that makes every call in turn, writes its answers and
    /// then its data to its output, and ends, with 0 unless [`Self::ending`] says
    /// otherwise. If it `forks`, it makes its children itself. Otherwise it has
    /// those of `who` when it starts.
    pub fn program(&self, isa: TargetIsa, who: Who, forks: bool) -> Vec<u8> {
        let data = self.data(DATA_VA);
        let answers = data.len().next_multiple_of(8) as u64;
        let mut code = Code::new(isa, DATA_VA + answers);
        // Last come a set of signals and the ends of a pipe.
        let room = self.learned() + self.learned_len();
        if forks && !self.kids.is_empty() {
            self.make_children(&mut code, DATA_VA + answers, room);
        }
        for (i, row) in self.rows.iter().enumerate() {
            let values = row.args(DATA_VA, who);
            let mut args = [0, 1, 2, 3].map(|i: usize| Value::Is(values[i]));
            for (to, arg) in args.iter_mut().zip(row.args) {
                let place = match arg {
                    Arg::Group => 0,
                    Arg::ChildGroup(child) => 16 * (1 + child),
                    Arg::Child(child) => 16 * (1 + child) + 8,
                    Arg::Is(_) | Arg::At(_) | Arg::Own(_) => continue,
                };
                if forks {
                    *to = Value::Kept(self.learned() + place);
                }
            }
            code.call(row.call, args);
            code.keep(8 * i);
        }
        let write = |code: &mut Code, from: u64, len: usize| {
            code.ask(Syscall::Write, [1, from, len as u64, 0]);
        };
        write(&mut code, DATA_VA + answers, room);
        write(&mut code, DATA_VA, data.len());
        let (end, argument, _) = self.end;
        code.ask(end, [argument, 0, 0, 0]);
        static_elf(isa, &code.bytes, &data, answers + room as u64 + 16)
    }

    /// Make the children, and wait until those have ended that should. Nothing
    /// of that is a `wait4`: the end of a child is known by its signal. A child
    /// that should not end yet reads a pipe until nobody can write to it.
    fn make_children(&self, code: &mut Code, base: u64, room: usize) {
        const OUT: u64 = 3;
        const IN: u64 = 4;
        let (signals, pipe) = (base + room as u64, base + room as u64 + 8);
        let ended = |code: &mut Code| code.ask(Syscall::RtSigtimedwait, [signals, 0, 0, 8]);

        code.ask(Syscall::Getpid, [0; 4]);
        code.keep(self.learned() + 8);
        code.negate();
        code.keep(self.learned());
        code.set(1 << (SIGCHLD - 1));
        code.keep(room);
        code.ask(Syscall::RtSigprocmask, [SIG_BLOCK, signals, 0, 8]);
        code.ask(Syscall::Pipe2, [pipe, 0, 0, 0]);
        for (i, kid) in self.kids.iter().enumerate() {
            let mut child = Code::new(code.isa, base);
            if !matches!(kid, Kid::Ends(_)) {
                child.ask(Syscall::Close, [IN, 0, 0, 0]);
                child.ask(Syscall::Read, [OUT, pipe, 1, 0]);
            }
            child.ask(Syscall::ExitGroup, [u64::from(kid.code()), 0, 0, 0]);
            code.ask(Syscall::Clone, [SIGCHLD, 0, 0, 0]);
            code.unless_zero_skip(&child);
            let place = self.learned() + 16 * (1 + i);
            code.keep(place + 8);
            code.negate();
            code.keep(place);
            if matches!(kid, Kid::Ends(_)) {
                ended(code);
            }
        }
        if self.kids.iter().any(|kid| matches!(kid, Kid::EndsLast(_))) {
            code.ask(Syscall::Close, [IN, 0, 0, 0]);
            ended(code);
        }
    }

    /// The answers and the data in the output of [`Self::program`]. If that made
    /// its children itself, `who` gets them.
    pub fn output<'a>(
        &self,
        bytes: &'a [u8],
        who: Option<&mut Who>,
    ) -> Option<(Vec<i64>, &'a [u8])> {
        let (answers, data) = bytes.split_at_checked(self.learned() + self.learned_len())?;
        if let Some(who) = who {
            for (i, to) in (0..self.kids.len()).zip(&mut who.children) {
                *to = word(answers, self.learned() + 16 * (1 + i) + 8) as u64;
            }
        }
        let answers = (0..self.rows.len()).map(|i| word(answers, 8 * i)).collect();
        (data.len() == self.data.len()).then_some((answers, data))
    }
}

/// An argument of a call that a program makes.
#[derive(Clone, Copy)]
enum Value {
    Is(u64),
    /// What the program kept at this place.
    Kept(usize),
}

/// Machine code. What a call returns stays at hand until the next one.
struct Code {
    isa: TargetIsa,
    bytes: Vec<u8>,
}

impl Code {
    /// Code that keeps things from `base` on.
    fn new(isa: TargetIsa, base: u64) -> Self {
        let bytes = Vec::new();
        let mut code = Self { isa, bytes };
        match isa {
            // mov rbx, base
            TargetIsa::X86_64 => code.wide([0x48, 0xBB], base),
            TargetIsa::Aarch64 => code.load(19, Value::Is(base)),
        }
        code
    }

    /// An x86_64 instruction with eight bytes of its own.
    fn wide(&mut self, instruction: [u8; 2], value: u64) {
        self.bytes.extend_from_slice(&instruction);
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// An x86_64 instruction for what is kept at `place`.
    fn at(&mut self, instruction: [u8; 3], place: usize) {
        self.bytes.extend_from_slice(&instruction);
        self.bytes.extend_from_slice(&(place as u32).to_le_bytes());
    }

    /// An aarch64 instruction.
    fn put(&mut self, instruction: u32) {
        self.bytes.extend_from_slice(&instruction.to_le_bytes());
    }

    /// Give the aarch64 `register` a value.
    fn load(&mut self, register: u32, value: Value) {
        match value {
            // movz, then movk for each other part of 16 bits.
            Value::Is(value) => {
                for part in 0..4u32 {
                    let bits = (value >> (16 * part)) as u32 & 0xFFFF;
                    let base = if part == 0 { 0xD280_0000 } else { 0xF280_0000 };
                    self.put(base | part << 21 | bits << 5 | register);
                }
            }
            // ldr register, [x19, place]
            Value::Kept(place) => {
                self.put(0xF940_0000 | (place as u32 / 8) << 10 | 19 << 5 | register);
            }
        }
    }

    fn ask(&mut self, call: Syscall, args: [u64; 4]) {
        self.call(call, args.map(Value::Is));
    }

    fn call(&mut self, call: Syscall, args: [Value; 4]) {
        let number = number(self.isa, call);
        match self.isa {
            // rdi, rsi, rdx, r10 and rax, syscall
            TargetIsa::X86_64 => {
                for ((set, get), value) in [
                    ([0x48, 0xBF], [0x48, 0x8B, 0xBB]),
                    ([0x48, 0xBE], [0x48, 0x8B, 0xB3]),
                    ([0x48, 0xBA], [0x48, 0x8B, 0x93]),
                    ([0x49, 0xBA], [0x4C, 0x8B, 0x93]),
                ]
                .into_iter()
                .zip(args)
                {
                    match value {
                        Value::Is(value) => self.wide(set, value),
                        Value::Kept(place) => self.at(get, place),
                    }
                }
                self.set(number);
                self.bytes.extend_from_slice(&[0x0F, 0x05]);
            }
            // x0 to x3 and x8, svc 0
            TargetIsa::Aarch64 => {
                for (register, value) in (0..).zip(args) {
                    self.load(register, value);
                }
                self.load(8, Value::Is(number));
                self.put(0xD400_0001);
            }
        }
    }

    /// As if a call had returned `value`.
    fn set(&mut self, value: u64) {
        match self.isa {
            TargetIsa::X86_64 => self.wide([0x48, 0xB8], value),
            TargetIsa::Aarch64 => self.load(0, Value::Is(value)),
        }
    }

    /// Keep what the last call returned at `place`.
    fn keep(&mut self, place: usize) {
        match self.isa {
            // mov [rbx + place], rax
            TargetIsa::X86_64 => self.at([0x48, 0x89, 0x83], place),
            // str x0, [x19, place]
            TargetIsa::Aarch64 => self.put(0xF900_0000 | (place as u32 / 8) << 10 | 19 << 5),
        }
    }

    /// Negate what the last call returned.
    fn negate(&mut self) {
        match self.isa {
            // neg rax
            TargetIsa::X86_64 => self.bytes.extend_from_slice(&[0x48, 0xF7, 0xD8]),
            // neg x0, x0
            TargetIsa::Aarch64 => self.put(0xCB00_03E0),
        }
    }

    /// Run `other` if the last call returned 0. It must not come to its end.
    fn unless_zero_skip(&mut self, other: &Self) {
        let len = other.bytes.len() as u32;
        match self.isa {
            // test rax, rax; jnz
            TargetIsa::X86_64 => {
                self.bytes
                    .extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]);
                self.bytes.extend_from_slice(&len.to_le_bytes());
            }
            // cbnz x0, counted from itself
            TargetIsa::Aarch64 => self.put(0xB500_0000 | (len / 4 + 1) << 5),
        }
        self.bytes.extend_from_slice(&other.bytes);
    }
}

/// `O_DIRECTORY` and `O_NOFOLLOW`, which each ISA has in another place.
fn open_bits(isa: TargetIsa) -> (u64, u64) {
    use linux_abi::{aarch64::open as arm, x86_64::open as x86};
    match isa {
        TargetIsa::X86_64 => (x86::O_DIRECTORY, x86::O_NOFOLLOW),
        TargetIsa::Aarch64 => (arm::O_DIRECTORY, arm::O_NOFOLLOW),
    }
}

fn word(data: &[u8], at: usize) -> i64 {
    let mut word = [0; 8];
    word.copy_from_slice(&data[at..at + 8]);
    i64::from_le_bytes(word)
}

fn wrong_name_and_times(
    data: &[u8],
    isa: TargetIsa,
    release: Option<&str>,
    wrong: &mut Vec<String>,
) {
    let field = |at: usize| {
        let field = &data[at..NAME_ROOM as usize];
        let end = field.iter().position(|&byte| byte == 0).unwrap_or(0);
        String::from_utf8_lossy(&field[..end]).into_owned()
    };
    let (size, sysname, release_at, machine_at, machine) = match isa {
        TargetIsa::X86_64 => {
            use linux_abi::x86_64::layout::utsname as at;
            (
                at::STRIDE,
                at::SYSNAME_OFFSET,
                at::RELEASE_OFFSET,
                at::MACHINE_OFFSET,
                "x86_64",
            )
        }
        TargetIsa::Aarch64 => {
            use linux_abi::aarch64::layout::utsname as at;
            (
                at::STRIDE,
                at::SYSNAME_OFFSET,
                at::RELEASE_OFFSET,
                at::MACHINE_OFFSET,
                "aarch64",
            )
        }
    };
    let name = (field(sysname), field(machine_at));
    if name != ("Linux".to_string(), machine.to_string()) {
        wrong.push(format!("uname says {name:?}"));
    }
    if release.is_some_and(|release| field(release_at) != release) {
        wrong.push(format!("uname says release {:?}", field(release_at)));
    }
    if data[..size].contains(&UNTOUCHED) {
        wrong.push(format!("uname wrote less than {size} bytes"));
    }
    if data[size..NAME_ROOM as usize]
        .iter()
        .any(|&byte| byte != UNTOUCHED)
    {
        wrong.push(format!("uname wrote more than {size} bytes"));
    }
    let time = |at: u64| {
        let (sec, ns) = (word(data, at as usize), word(data, at as usize + 8));
        (0..1_000_000_000)
            .contains(&ns)
            .then_some(i128::from(sec) * 1_000_000_000 + i128::from(ns))
    };
    let (before, after, date) = (time(BEFORE), time(AFTER), time(DATE));
    if !matches!((before, after), (Some(before), Some(after)) if after - before >= i128::from(NAP_NS))
    {
        wrong.push(format!("a nap of {NAP_NS} ns from {before:?} to {after:?}"));
    }
    // This file is younger than that date.
    if date.is_none_or(|date| date < 1_766_000_000 * 1_000_000_000) {
        wrong.push(format!("the date is {date:?}"));
    }
}

/// The number of `call`, from the generated tables.
pub fn number(isa: TargetIsa, call: Syscall) -> u64 {
    let lookup = match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::lookup,
        TargetIsa::Aarch64 => linux_abi::aarch64::lookup,
    };
    (0..512)
        .find(|&number| lookup(number) == Some(call))
        .unwrap_or_else(|| panic!("no number for {call:?} on {isa:?}"))
}

const CODE_VA: u64 = 0x40_0000;
/// Where the code is in the file. The headers come before it.
const CODE_AT: u64 = 0x1000;
/// Where the program's data is once it runs. Its answers come after it.
pub const DATA_VA: u64 = 0x80_0000;
/// As far apart as pages may be large.
const ALIGN: u64 = 0x1_0000;

/// `code` and `data` as an executable file, whose data takes `whole` bytes once
/// it runs.
fn static_elf(isa: TargetIsa, code: &[u8], data: &[u8], whole: u64) -> Vec<u8> {
    let machine: u16 = match isa {
        TargetIsa::X86_64 => 62,
        TargetIsa::Aarch64 => 183,
    };
    let code_end = CODE_AT + code.len() as u64;
    let data_at = code_end.next_multiple_of(ALIGN);
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7FELF\x02\x01\x01");
    file.resize(16, 0);
    for half in [2, machine] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    file.extend_from_slice(&1u32.to_le_bytes());
    for word in [CODE_VA + CODE_AT, 64, 0] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    file.extend_from_slice(&0u32.to_le_bytes());
    for half in [64u16, 56, 3, 64, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    // Loaded and executable, loaded and writable, and a stack that is not
    // executable: type, flags, place, address twice, sizes, alignment.
    let filled = data.len() as u64;
    for (kind, flags, words) in [
        (1u32, 5u32, [0, CODE_VA, CODE_VA, code_end, code_end, ALIGN]),
        (1, 6, [data_at, DATA_VA, DATA_VA, filled, whole, ALIGN]),
        (0x6474_E551, 6, [0, 0, 0, 0, 0, 16]),
    ] {
        file.extend_from_slice(&kind.to_le_bytes());
        file.extend_from_slice(&flags.to_le_bytes());
        for word in words {
            file.extend_from_slice(&word.to_le_bytes());
        }
    }
    file.resize(CODE_AT as usize, 0);
    file.extend_from_slice(code);
    file.resize(data_at as usize, 0);
    file.extend_from_slice(data);
    file
}

#[cfg(test)]
impl Calls {
    /// [`Self::wrong`] says `base` things of a run with the right answers, and
    /// one more for each answer, and each byte left behind, that is another.
    pub(super) fn assert_each_mistake_shows(&self, base: usize) {
        let who = Who {
            pid: 7,
            ppid: 3,
            uid: 1000,
            gid: 1001,
            children: [20, 30, 40],
        };
        let count = |answers: &[i64], data: &[u8]| {
            let release = Some(super::calls::RELEASE);
            self.wrong(answers, (DATA_VA, data), who, TargetIsa::Aarch64, release)
                .len()
        };
        let wants = self.rows.iter().map(|row| row.want(who).unwrap_or(0));
        let right: Vec<i64> = wants.collect();
        let left = self.data_after(DATA_VA);
        assert_eq!(count(&right, &left), base);
        for (i, row) in self.rows.iter().enumerate() {
            let more = usize::from(row.want(who).is_some());
            for other in [right[i] + 1, right[i] - 1] {
                let mut answers = right.clone();
                answers[i] = other;
                let found = count(&answers, &left);
                assert_eq!(found, base + more, "call {i} answers {other}");
            }
        }
        assert!(count(&right[1..], &left) > base);
        let mut other = left.clone();
        match self.left {
            Left::Bytes(_) => {
                for at in 0..left.len() {
                    other[at] ^= 1;
                    assert_eq!(count(&right, &other), base + 1, "byte {at} is another");
                    other[at] = left[at];
                }
            }
            // An empty name of the right size, and one that is a byte short.
            Left::NameAndTimes => {
                let size = linux_abi::aarch64::layout::utsname::STRIDE;
                other[..size].fill(0);
                assert_eq!(count(&right, &other), base - 1);
                other[size - 1] = UNTOUCHED;
                assert_eq!(count(&right, &other), base);
            }
        }
    }

    /// What the lab answers that Linux does not. The program is the first
    /// process of a zone, which nothing in the zone started, and `/files` there
    /// is a directory with the links of [`Self::links`].
    pub(super) fn wrong_in_the_lab(&self, isa: TargetIsa) -> Vec<String> {
        use super::{GraftZoneExec, ProcessPersona, calls::RELEASE};
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_object::Rights;

        // The lab runs one program at a time. So its children are there before
        // it is, and have the numbers before its own. A process that it has
        // nothing to do with is there before them. It is never waited for, and
        // it has the number 1, which would make `-1` of a child's own group.
        let who = Who {
            pid: 2 + self.kids.len() as u64,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            children: [2, 3, 4],
        };
        let (rights, mut budget) = (Rights::READ.union(Rights::WRITE), AllocBudget::unlimited());
        let mut zone = GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, &mut budget)
            .expect("a zone");
        zone.seed_file("files/one", b"1", 0o644, &mut budget)
            .expect("a directory with a file");
        for (link, target) in [("to-one", "one"), ("to-dir", "."), ("to-none", "none")] {
            zone.seed_symlink(&format!("files/{link}"), target, &mut budget)
                .expect("a link in it");
        }
        let kids = who.children[..self.kids.len()].iter();
        for (pid, parent) in [(1, 0)].into_iter().chain(kids.map(|&kid| (kid, who.pid))) {
            let persona = ProcessPersona::PureLinux;
            let made = zone
                .graft
                .spawn_process(parent, isa, persona, 1, &mut budget);
            assert_eq!(made, Ok(pid));
        }
        let mut ends: Vec<_> = self.kids.iter().zip(who.children).collect();
        ends.retain(|(kid, _)| !matches!(kid, Kid::Stays));
        ends.sort_by_key(|(kid, _)| matches!(kid, Kid::EndsLast(_)));
        for (kid, pid) in ends {
            let ended = zone.graft.sys_exit(pid, i32::from(kid.code()));
            assert_eq!(ended, Ok(0));
        }
        let program = self.program(isa, who, false);
        let started = zone.graft.now_ms();
        let report = zone
            .exec_static_elf64(&program, isa, &["calls"], &[], b"", 100_000, &mut budget)
            .expect("the program starts");
        assert_eq!((report.fault, report.pid), (None, who.pid));
        let (answers, data) = self
            .output(report.stdout.as_slice(), None)
            .expect("all of its output");
        let mut wrong = self.wrong(&answers, (DATA_VA, data), who, isa, Some(RELEASE));
        wrong.extend(self.wrong_code(report.exit_code));
        // The lab's clock moves only while a call waits, by whole milliseconds: 20 for the nap and
        // one for each of six waits for a nanosecond. A wait until a time long past takes none.
        let waited = zone.graft.now_ms() - started;
        if matches!(self.left, Left::NameAndTimes) && waited != 26 {
            wrong.push(format!("the calls waited {waited} ms, not 26"));
        }
        // What nothing here can do is written down, with what the program was told (plan §14.12).
        let gaps = self.gaps.iter().map(|&row| &self.rows[row]);
        let gaps: Vec<_> = gaps
            .map(|row| (number(isa, row.call), row.want(who)))
            .collect();
        let left = zone.graft.gap_records().iter();
        let left: Vec<_> = left
            .map(|gap| (gap.syscall_nr, Some(gap.returned_errno)))
            .collect();
        if left != gaps {
            wrong.push(format!("the gap records are {left:?}, not {gaps:?}"));
        }
        wrong
    }

    /// What the kernel that this runs on answers that is not recorded here.
    #[cfg(target_os = "linux")]
    pub(super) fn wrong_on_this_linux(&self, name: &str) -> Vec<String> {
        extern crate std;
        use std::fs::{OpenOptions, Permissions};
        use std::io::{ErrorKind, Write};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::sync::{Mutex, PoisonError};

        // Linux does not start a program while anybody has its file open to
        // write, not even a child that another test is just starting.
        static STARTING: Mutex<()> = Mutex::new(());

        let isa = this_isa();
        let this = std::fs::metadata("/proc/self").expect("this process");
        // With privilege a process may take any ID, so it gives that up first.
        let root = this.uid() == 0;
        let (uid, gid) = if root {
            (1000, 1000)
        } else {
            (this.uid(), this.gid())
        };
        // The program does not depend on its own process ID, only the check does.
        let mut who = Who {
            pid: 0,
            ppid: u64::from(std::process::id()),
            uid,
            gid,
            children: [0; MOST_CHILDREN],
        };
        let program = self.program(isa, who, true);
        // Root's own directory for such files may be closed to everybody else,
        // and nothing may be started from some others.
        let places = [std::env::temp_dir(), "/var/tmp".into(), "/tmp".into()];
        let mut refused = Vec::new();
        let started = places.iter().find_map(|place| {
            let path = place.join(format!("fos-linux-{name}-{}", who.ppid));
            let mut command = Command::new(&path);
            command.stdout(Stdio::piped()).current_dir("/");
            // It leads a group of its own, as it does here.
            command.process_group(0);
            if root {
                command.uid(uid).gid(gid);
            }
            let one = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => file,
                Err(error) => {
                    refused.push(format!("{}: {error}", path.display()));
                    return None;
                }
            };
            file.write_all(&program).expect("write the program");
            file.set_permissions(Permissions::from_mode(0o755))
                .expect("make it one");
            drop(file);
            let child = command.spawn();
            drop(one);
            match child {
                Ok(child) => Some((child, path)),
                Err(error) => {
                    std::fs::remove_file(&path).expect("remove the program");
                    let kind = error.kind();
                    assert_eq!(kind, ErrorKind::PermissionDenied, "{error}");
                    refused.push(format!("{}: {error}", path.display()));
                    None
                }
            }
        });
        let Some((child, path)) = started else {
            panic!("Linux does not start the program from any of {refused:#?}");
        };
        who.pid = u64::from(child.id());
        let ended = child.wait_with_output().expect("the program ends");
        std::fs::remove_file(&path).expect("remove the program");
        let output = self.output(&ended.stdout, Some(&mut who));
        let (answers, data) = output.expect("all of its output");
        let mut wrong = self.wrong(&answers, (DATA_VA, data), who, isa, None);
        wrong.extend(self.wrong_code(ended.status.code()));
        wrong
    }

    /// `got` is what the parent was told, if the program ended by itself.
    fn wrong_code(&self, got: Option<i32>) -> Option<String> {
        let (call, argument, want) = self.end;
        (got != Some(i32::from(want)))
            .then(|| format!("{call:?}({argument:#x}) ends with {got:?}, not {want}"))
    }
}

/// The architecture that this runs on.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn this_isa() -> TargetIsa {
    if cfg!(target_arch = "x86_64") {
        TargetIsa::X86_64
    } else {
        TargetIsa::Aarch64
    }
}
