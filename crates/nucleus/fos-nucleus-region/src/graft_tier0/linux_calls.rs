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
        access_mode::{R_OK, W_OK, X_OK},
        advice::{
            MADV_DONTNEED, MADV_FREE, MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED,
        },
        af::{AF_INET, AF_UNIX},
        altstack::{STACK_FLAGS, STACK_SIZE, STACK_SP},
        at::{
            AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW,
        },
        at_access::AT_EACCESS,
        at_statx::{AT_STATX_DONT_SYNC, AT_STATX_FORCE_SYNC},
        capability::{
            _LINUX_CAPABILITY_VERSION_1, _LINUX_CAPABILITY_VERSION_2, _LINUX_CAPABILITY_VERSION_3,
        },
        clock::{
            CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME, CLOCK_REALTIME_COARSE,
        },
        close_range::{CLOSE_RANGE_CLOEXEC, CLOSE_RANGE_UNSHARE},
        dirfd::AT_FDCWD,
        epoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD},
        epoll_flag::{EPOLLET, EPOLLEXCLUSIVE, EPOLLONESHOT, EPOLLWAKEUP},
        errno::{
            E2BIG, EACCES, EAGAIN, EBADF, EBUSY, ECHILD, ECONNRESET, EEXIST, EFAULT, EINTR, EINVAL,
            EISDIR, ELOOP, EMFILE, ENAMETOOLONG, ENODEV, ENOENT, ENOMEM, ENOSYS, ENOTCONN, ENOTDIR,
            ENOTEMPTY, EOPNOTSUPP, EOVERFLOW, EPERM, EPIPE, ERANGE, EROFS, ESPIPE, ESRCH,
            ETIMEDOUT, EXDEV,
        },
        eventfd::EFD_SEMAPHORE,
        fcntl::{F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL},
        file_type::{S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK},
        file_type_mask::S_IFMT,
        flock::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN},
        fs_magic::{
            ANON_INODE_FS_MAGIC, PIPEFS_MAGIC, PROC_SUPER_MAGIC, SOCKFS_MAGIC, SYSFS_MAGIC,
            TMPFS_MAGIC,
        },
        futex::{FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE, FUTEX_WAKE_BITSET},
        futex_flag::{FUTEX_CLOCK_REALTIME, FUTEX_PRIVATE_FLAG},
        grnd::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM},
        itimer::{ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL},
        lock_place::{FLOCK_BYTES, L_LEN, L_PID, L_START, L_TYPE, L_WHENCE},
        lock_type::{F_RDLCK, F_UNLCK, F_WRLCK},
        map::{MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED},
        map_whole::MAP_SHARED_VALIDATE,
        memfd_flag::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_HUGETLB, MFD_NOEXEC_SEAL},
        msg::{MSG_NOSIGNAL, MSG_PEEK},
        open::{
            O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DSYNC, O_EXCL, O_NOATIME, O_NOCTTY,
            O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
        },
        open_whole::O_SYNC,
        poll::{
            POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRBAND,
            POLLWRNORM,
        },
        prot::{PROT_EXEC, PROT_READ, PROT_WRITE},
        record_lock::{F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLK, F_SETLKW},
        rename_flag::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT},
        resolve::{
            RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS,
            RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
        },
        rlimit::{RLIMIT_CORE, RLIMIT_NOFILE, RLIMIT_SIGPENDING},
        sa_flag::{
            SA_EXPOSE_TAGBITS, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND,
            SA_RESTART, SA_RESTORER, SA_SIGINFO,
        },
        seal::{
            F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
        },
        seals::{F_ADD_SEALS, F_GET_SEALS},
        seek::{SEEK_CUR, SEEK_END, SEEK_SET},
        si_code::{SI_KERNEL, SI_TKILL, SI_USER},
        sig_handler::{SIG_DFL, SIG_IGN},
        sigaction::{SIGACTION_FLAGS, SIGACTION_HANDLER, SIGACTION_MASK, SIGACTION_RESTORER},
        sigmask::{SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK},
        signal::{
            SIGALRM, SIGCHLD, SIGCONT, SIGKILL, SIGPIPE, SIGPROF, SIGRTMIN, SIGSEGV, SIGSTOP,
            SIGSYS, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGVTALRM, SIGWINCH,
        },
        sock::{SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM},
        ss_flag::{SS_AUTODISARM, SS_DISABLE, SS_ONSTACK},
        st_flag::ST_VALID,
        statfs::{
            STATFS_BAVAIL, STATFS_BFREE, STATFS_BLOCKS, STATFS_BSIZE, STATFS_BYTES, STATFS_FFREE,
            STATFS_FILES, STATFS_FLAGS, STATFS_FRSIZE, STATFS_FSID, STATFS_NAMELEN, STATFS_TYPE,
        },
        statx::{STATX_BASIC_STATS, STATX_BTIME, STATX_MNT_ID, STATX_RESERVED},
        stx::{
            STX_ATIME, STX_BLOCKS, STX_BTIME, STX_BYTES, STX_CTIME, STX_GID, STX_INO, STX_MASK,
            STX_MODE, STX_MTIME, STX_NLINK, STX_RDEV_MAJOR, STX_SIZE, STX_UID,
        },
        timer_flag::TIMER_ABSTIME,
        utime::{UTIME_NOW, UTIME_OMIT},
        wait::{__WALL, __WCLONE, __WNOTHREAD, WCONTINUED, WNOHANG, WUNTRACED},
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
    /// What this earlier call answered, and this more.
    Got(usize, i64),
}

#[derive(Clone, Copy, Debug)]
enum Want {
    Is(i64),
    Pid,
    Ppid,
    Uid,
    Gid,
    Child(usize),
    /// What this earlier call answered, and this more.
    Got(usize, i64),
    /// The address of a page. Which one is up to the kernel.
    Page,
    /// The elapsed ticks returned by times(2), independent of their origin.
    Ticks,
    /// It depends on what ran before the program.
    Any,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub call: Syscall,
    args: [Arg; 6],
    want: Want,
}

/// What the call number `row` answered and `more`, if it was made already.
fn got(answers: &[i64], row: usize, more: i64) -> i64 {
    answers.get(row).copied().unwrap_or(0).wrapping_add(more)
}

impl Row {
    /// The call's arguments, for a program whose data is at `data_va` and that
    /// got these `answers` before.
    pub fn args(&self, data_va: u64, who: Who, answers: &[i64]) -> [u64; 6] {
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
                (Arg::Got(row, more), _) => got(answers, row, more) as u64,
            };
        }
        args
    }

    /// The answer after these `answers`, unless more than one will do.
    pub fn want(&self, who: Who, answers: &[i64]) -> Option<i64> {
        Some(match self.want {
            Want::Is(value) => value,
            Want::Pid => who.pid as i64,
            Want::Ppid => who.ppid as i64,
            Want::Uid => i64::from(who.uid),
            Want::Gid => i64::from(who.gid),
            Want::Child(i) => who.children[i] as i64,
            Want::Got(row, more) => got(answers, row, more),
            Want::Page | Want::Ticks | Want::Any => return None,
        })
    }
}

/// What the calls leave in the program's data.
#[derive(Clone, Debug)]
enum Left {
    /// A name and some times, which nobody can know before.
    NameAndTimes,
    /// These bytes at these places. Every other byte is as it was.
    Bytes(Vec<(u64, Fill)>),
}

#[derive(Clone, Debug)]
enum Fill {
    These(Vec<u8>),
    /// The caller's own user, or its group.
    Uid,
    Gid,
    /// The caller.
    Pid,
    /// The bits that are set in the first number are as in the second one, both with as
    /// many bytes as this. Nothing is said of the others.
    Bits(u64, u64, usize),
    /// The same as that many bytes at another place.
    As(u64, usize),
    /// The step of a clock, which is a nanosecond here. A Linux host may have timers that
    /// are not as fine ([`Calls::data_after`]).
    Tick,
    /// What the date clock shows.
    Date,
    /// A moment of the date clock from the one at the first place to the one at the
    /// second.
    Within(u64, u64),
    /// This many bytes, whatever they are.
    Any(usize),
    /// The same, but none of each eight of them as they were.
    New(usize),
    /// What is left of so many seconds, of which some have passed but less than half: whole
    /// ones, and then parts, so many of which are a second.
    Rest(i64, i64),
}

impl Fill {
    /// What is at `place` if the calls did right, where `got` is all of the data after
    /// them.
    fn bytes(&self, who: Who, got: &[u8], place: u64) -> Vec<u8> {
        let at = |place: u64, len: usize| got[place as usize..][..len].to_vec();
        let moment = |place: u64| {
            let (seconds, nanos) = (word(got, place as usize), word(got, place as usize + 8));
            (0..1_000_000_000)
                .contains(&nanos)
                .then_some((seconds, nanos))
        };
        match *self {
            Self::These(ref bytes) => bytes.clone(),
            Self::Uid => who.uid.to_le_bytes().to_vec(),
            Self::Gid => who.gid.to_le_bytes().to_vec(),
            Self::Pid => (who.pid as u32).to_le_bytes().to_vec(),
            Self::Bits(which, are, len) => {
                let mut bytes = at(place, len);
                for (i, byte) in bytes.iter_mut().enumerate() {
                    let (which, are) = (which.to_le_bytes()[i], are.to_le_bytes()[i]);
                    *byte = *byte & !which | are & which;
                }
                bytes
            }
            Self::As(other, len) => at(other, len),
            Self::Tick => (1u128 << 64).to_le_bytes().to_vec(),
            Self::Date if moment(place) >= Some((YOUNGER_THAN, 0)) => at(place, 16),
            Self::Date => i128::from(YOUNGER_THAN).to_le_bytes().to_vec(),
            Self::Within(from, to) => match moment(place) {
                Some(it) if moment(from) <= Some(it) && Some(it) <= moment(to) => at(place, 16),
                _ => at(from, 16),
            },
            Self::Any(len) => at(place, len),
            Self::New(len) => {
                let mut bytes = at(place, len);
                for word in bytes.chunks_mut(8) {
                    if word.iter().all(|&byte| byte == UNTOUCHED) {
                        word.fill(!UNTOUCHED);
                    }
                }
                bytes
            }
            Self::Rest(whole, parts) => match moment(place) {
                Some((seconds, part)) if (whole / 2..whole).contains(&seconds) && part < parts => {
                    at(place, 16)
                }
                _ => [whole / 2, 0].map(i64::to_le_bytes).as_flattened().to_vec(),
            },
        }
    }

    /// Whether another lowest bit in byte `at` of them is always a mistake.
    #[cfg(test)]
    const fn is_sure(&self, at: usize) -> bool {
        match *self {
            Self::Bits(which, _, _) => which >> (8 * at) & 1 != 0,
            Self::Date | Self::Any(_) | Self::New(_) | Self::Rest(..) => false,
            _ => true,
        }
    }
}

/// In seconds since 1970. This file was written after that.
const YOUNGER_THAN: i64 = 1_766_000_000;

/// One of the three times of a file.
#[derive(Clone, Copy, Debug)]
enum Time {
    /// These seconds and nanoseconds.
    Is(i64, i64),
    /// The one at that place.
    As(u64),
    /// One between the moments at these two places.
    Within(u64, u64),
}

/// What a file is, as far as every file system says the same.
#[derive(Clone, Copy, Debug)]
struct Seen {
    /// Where the data has the number that this file showed before.
    file: Option<u64>,
    mode: u16,
    /// Each file system has its own idea of these two of a directory.
    links: Option<u32>,
    size: Option<u64>,
    /// When it was read, modified and changed.
    times: [Time; 3],
}

/// Where `struct stat` has what [`Seen`] and `struct statx` name, and what is always
/// zero there for a file that is no device.
struct StatPlaces {
    len: u64,
    file: u64,
    mode: u64,
    links: (u64, usize),
    uid: u64,
    gid: u64,
    size: u64,
    sectors: u64,
    times: [u64; 3],
    zeros: &'static [(u64, usize)],
}

impl StatPlaces {
    const fn of(isa: TargetIsa) -> Self {
        use linux_abi::{aarch64, common::stat as both, x86_64};
        let (file, sectors) = (both::STAT_INO as u64, both::STAT_BLOCKS as u64);
        let changed = both::STAT_CTIME as u64;
        match isa {
            TargetIsa::X86_64 => {
                use x86_64::{layout::stat as at, stat::STAT_RDEV};
                const { assert!(STAT_RDEV == 40) };
                Self {
                    len: at::STRIDE as u64,
                    file,
                    mode: at::ST_MODE_OFFSET as u64,
                    links: (at::ST_NLINK_OFFSET as u64, 8),
                    uid: at::ST_UID_OFFSET as u64,
                    gid: at::ST_GID_OFFSET as u64,
                    size: at::ST_SIZE_OFFSET as u64,
                    sectors,
                    times: [
                        at::ST_ATIME_OFFSET as u64,
                        at::ST_MTIME_OFFSET as u64,
                        changed,
                    ],
                    zeros: &[(36, 12), (120, 24)],
                }
            }
            TargetIsa::Aarch64 => {
                use aarch64::{layout::stat as at, stat::STAT_RDEV};
                const { assert!(STAT_RDEV == 32) };
                Self {
                    len: at::STRIDE as u64,
                    file,
                    mode: at::ST_MODE_OFFSET as u64,
                    links: (at::ST_NLINK_OFFSET as u64, 4),
                    uid: at::ST_UID_OFFSET as u64,
                    gid: at::ST_GID_OFFSET as u64,
                    size: at::ST_SIZE_OFFSET as u64,
                    sectors,
                    times: [
                        at::ST_ATIME_OFFSET as u64,
                        at::ST_MTIME_OFFSET as u64,
                        changed,
                    ],
                    zeros: &[(32, 16), (60, 4), (120, 8)],
                }
            }
        }
    }
}

/// A file that the calls of [`Calls::times`] look at after each step.
struct Watched {
    /// The descriptor that has it open, or a directory and its name there.
    at: (Arg, Option<Arg>),
    mode: u16,
    links: Option<u32>,
    size: Option<u64>,
    /// Where the data has what it was the last time.
    last: Option<u64>,
}

impl Watched {
    const fn file(at: (Arg, Option<Arg>), mode: u16) -> Self {
        Self {
            at,
            mode: S_IFREG as u16 | mode,
            links: Some(1),
            size: Some(0),
            last: None,
        }
    }

    const fn dir(at: (Arg, Option<Arg>), mode: u16) -> Self {
        Self {
            at,
            mode: S_IFDIR as u16 | mode,
            links: None,
            size: None,
            last: None,
        }
    }
}

/// Steps with a pause after each, so that a time tells which step it is of.
struct Steps {
    isa: TargetIsa,
    calls: Calls,
    /// A nap that is longer than the clock of a file system stands still.
    nap: Arg,
    /// Where the data has the moment before the step that comes next.
    before: u64,
}

impl Steps {
    fn new(isa: TargetIsa) -> Self {
        let mut calls = Calls::new(Left::Bytes(Vec::new()));
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[Arg::Is(fd)], Want::Any);
        }
        let nap = calls.time(0, NAP_NS);
        let before = calls.moment(nap);
        Self {
            isa,
            calls,
            nap,
            before,
        }
    }

    fn ask(&mut self, call: Syscall, args: &[Arg], want: i64) {
        self.calls.ask(call, args, want);
    }

    /// Make a call and then look at each of these files, which shows in its three times
    /// what the call has moved: `n` is the time of this step, `=` the same as the first
    /// one, `-` what it was, and `!` the one of [`SET`].
    fn step(
        &mut self,
        (call, args, want): (Syscall, &[Arg], i64),
        files: &mut [(&mut Watched, &str)],
    ) {
        self.ask(call, args, want);
        let (before, after) = (self.before, self.calls.moment(self.nap));
        self.before = after;
        let places = StatPlaces::of(self.isa).times;
        for (file, moved) in files {
            let start = self.calls.next();
            let time = |i: usize| match moved.as_bytes()[i] {
                b'n' => Time::Within(before, after),
                b'=' => Time::As(start + places[0]),
                b'!' => Time::Is(SET[i].0, SET[i].1),
                _ => Time::As(file.last.expect("it was looked at") + places[i]),
            };
            let seen = Seen {
                file: file.last,
                mode: file.mode,
                links: file.links,
                size: file.size,
                times: [time(0), time(1), time(2)],
            };
            assert_eq!(self.calls.sees(self.isa, file.at, seen), start);
            file.last = Some(start);
        }
    }
}

/// The access and the modification that the steps set.
const SET: [(i64, i64); 2] = [(5, 6), (7, 8)];

/// What a set of files is asked to say of one, or what it says: the bits, and the number that
/// was given with them.
type Event = (u32, u64);

/// An event as a program has it. Where nothing belongs the kernel leaves what was there.
fn event(isa: TargetIsa, (bits, data): Event) -> Vec<u8> {
    let between: &[u8] = match isa {
        TargetIsa::X86_64 => &[],
        TargetIsa::Aarch64 => &[UNTOUCHED; 4],
    };
    [&bits.to_le_bytes()[..], between, &data.to_le_bytes()].concat()
}

/// What the entries of [`Watching::asks`] ask for, each of them.
const ASKS: [u32; 7] = [
    POLLIN,
    POLLOUT,
    POLLIN | POLLOUT,
    POLLRDNORM,
    POLLWRNORM,
    POLLRDHUP,
    0,
];
const UNASKED_BITS: u32 = POLLERR | POLLHUP;

/// The first of the numbers that [`Watching::asks`] gives a file for the entries of `set`.
const fn first_name(set: u64) -> u64 {
    100 + 10 * set
}

/// Calls about files in sets.
struct Watching {
    isa: TargetIsa,
    calls: Calls,
    /// What is sent may take a moment to get to the other end, as over the loopback.
    takes_a_moment: bool,
}

impl Watching {
    fn new(isa: TargetIsa) -> Self {
        Self {
            isa,
            calls: Calls::afresh(),
            takes_a_moment: false,
        }
    }

    fn ask(&mut self, call: Syscall, args: &[Arg], want: i64) {
        self.calls.ask(call, args, want);
    }

    /// Make a set, which gets this descriptor.
    fn set(&mut self, fd: u64) {
        self.ask(Syscall::EpollCreate1, &[Arg::Is(0)], fd as i64);
    }

    /// Make a counter, which gets this descriptor.
    fn counter(&mut self, fd: u64) {
        let args = [Arg::Is(0), Arg::Is(O_NONBLOCK)];
        self.ask(Syscall::Eventfd2, &args, fd as i64);
    }

    fn close(&mut self, fd: u64) {
        self.ask(Syscall::Close, &[Arg::Is(fd)], 0);
    }

    fn write(&mut self, fd: u64, len: usize) {
        let bytes = self.calls.put(&DIGITS[..len]);
        let args = [Arg::Is(fd), bytes, Arg::Is(len as u64)];
        self.ask(Syscall::Write, &args, len as i64);
    }

    fn read(&mut self, fd: u64, len: usize) {
        let room = self.calls.room_for(len, Fill::Any(len));
        let args = [Arg::Is(fd), room, Arg::Is(len as u64)];
        self.ask(Syscall::Read, &args, len as i64);
    }

    fn control(&mut self, (set, op, fd): (u64, u64, u64), what: Event, want: i64) {
        let what = self.calls.put(&event(self.isa, what));
        let args = [Arg::Is(set), Arg::Is(op), Arg::Is(fd), what];
        self.ask(Syscall::EpollCtl, &args, want);
    }

    fn adds(&mut self, set: u64, fd: u64, what: Event) {
        self.control((set, EPOLL_CTL_ADD, fd), what, 0);
    }

    fn changes(&mut self, set: u64, fd: u64, what: Event) {
        self.control((set, EPOLL_CTL_MOD, fd), what, 0);
    }

    fn drops(&mut self, set: u64, fd: u64) {
        self.control((set, EPOLL_CTL_DEL, fd), (0, 0), 0);
    }

    /// Ask the set for `most` events. It gives these, in this order, and no others.
    fn gives_of(&mut self, set: u64, most: u64, events: &[Event]) {
        let bytes: Vec<_> = events.iter().flat_map(|&e| event(self.isa, e)).collect();
        let room = self.calls.room(bytes.len() + 16, &bytes);
        // A second, which only a wait takes that would be wrong without it.
        let time = Arg::Is(u64::from(self.takes_a_moment && !events.is_empty()) * 1_000);
        let args = [Arg::Is(set), room, Arg::Is(most), time, NULL, NULL];
        self.ask(Syscall::EpollPwait, &args, events.len() as i64);
    }

    fn gives(&mut self, set: u64, events: &[Event]) {
        self.gives_of(set, 8, events);
    }

    /// Put a file in the set once for each of [`ASKS`], under numbers of their own. It shows
    /// these bits.
    fn asks(&mut self, set: u64, fd: u64, shows: u32) {
        let mut given = Vec::new();
        for (at, asks) in (0..).zip(ASKS) {
            let name = first_name(set) + at;
            let dup = [Arg::Is(fd), Arg::Is(F_DUPFD), Arg::Is(name)];
            self.ask(Syscall::Fcntl, &dup, name as i64);
            self.adds(set, name, (asks | EPOLLET, at));
            let found = shows & (asks | UNASKED_BITS);
            given.extend((found != 0).then_some((found, at)));
        }
        self.gives(set, &given);
        self.gives(set, &[]);
    }

    /// Something happened to the file of [`Self::asks`]. The entries that ask for a bit of
    /// the news give what the file shows now, once.
    fn news(&mut self, set: u64, news: u32, shows: u32) {
        let told = |&(at, asks): &(u64, u32)| {
            let asks = asks | UNASKED_BITS;
            let found = shows & asks;
            (news & asks != 0 && found != 0).then_some((found, at))
        };
        let mut given: Vec<_> = (0..)
            .zip(ASKS)
            .collect::<Vec<_>>()
            .iter()
            .filter_map(told)
            .collect();
        // The one that was put there last hears it first.
        given.reverse();
        self.settles();
        self.gives(set, &given);
        self.gives(set, &[]);
    }

    /// Let what was sent arrive.
    fn settles(&mut self) {
        if self.takes_a_moment {
            self.calls.naps();
        }
    }

    /// Put `near` in the new set 3, to be told `how` when something can be read, and send things
    /// from `far`. `times` says in how many of two waits the entry is there after each step.
    /// `ended` is what it shows after `far` was closed.
    fn reads_each_way(
        &mut self,
        (how, times): (u32, [usize; 9]),
        [near, far]: [u64; 2],
        ended: u32,
    ) {
        let mut times = times.into_iter();
        let mut looks = |w: &mut Self, given: Event| {
            let times = times.next().unwrap();
            w.settles();
            for at in 0..2 {
                w.gives(3, &[given][..usize::from(at < times)]);
            }
        };
        self.adds(3, near, (POLLIN | how, 1));
        looks(self, (POLLIN, 1));
        self.write(far, 2);
        looks(self, (POLLIN, 1));
        self.write(far, 1);
        looks(self, (POLLIN, 1));
        self.read(near, 1);
        looks(self, (POLLIN, 1));
        self.read(near, 2);
        looks(self, (POLLIN, 1));
        self.write(far, 1);
        looks(self, (POLLIN, 1));
        let add = (3, EPOLL_CTL_ADD, near);
        self.control(add, (POLLIN | how, 2), -EEXIST);
        self.changes(3, near, (POLLIN | how, 2));
        looks(self, (POLLIN, 2));
        self.close(far);
        looks(self, (ended, 2));
        self.changes(3, near, (POLLIN | how, 3));
        looks(self, (ended, 3));
        self.close(near);
        self.gives(3, &[]);
    }

    /// Bind the socket to a port of the loopback that is free. Its address is there afterwards.
    fn binds(&mut self, fd: u64) -> Arg {
        let mut address = [0; 16];
        address[..2].copy_from_slice(&AF_INET.to_le_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let any = self.calls.put(&address);
        self.ask(Syscall::Bind, &[Arg::Is(fd), any, Arg::Is(16)], 0);
        let named = self.calls.room_for(16, Fill::Any(16));
        let len = self.calls.put(&16u32.to_le_bytes());
        self.ask(Syscall::Getsockname, &[Arg::Is(fd), named, len], 0);
        named
    }

    /// Make a socket of this kind for the loopback, which gets this descriptor.
    fn socket(&mut self, kind: u64, fd: u64) {
        let args = [Arg::Is(u64::from(AF_INET)), Arg::Is(kind), NULL];
        self.ask(Syscall::Socket, &args, fd as i64);
    }

    fn connects(&mut self, fd: u64, to: Arg) {
        self.ask(Syscall::Connect, &[Arg::Is(fd), to, Arg::Is(16)], 0);
    }

    /// The listener 4 takes the connection that waits, which gets this descriptor.
    fn accepts(&mut self, fd: u64) {
        let args = [Arg::Is(4), NULL, NULL, Arg::Is(O_NONBLOCK)];
        self.ask(Syscall::Accept4, &args, fd as i64);
    }

    /// Two sockets that `socketpair` connects and that never wait. They get these descriptors.
    fn pairs(&mut self, kind: Connected, ends: [u32; 2]) {
        let Connected::Unix(kind) = kind else {
            return;
        };
        let is = Arg::Is;
        let ends = ends.map(u32::to_le_bytes);
        let room = self.calls.room(8, ends.as_flattened());
        let args = [is(u64::from(AF_UNIX)), is(kind | O_NONBLOCK), NULL, room];
        self.ask(Syscall::Socketpair, &args, 0);
    }

    /// Two sockets that are connected and never wait, 5 and 6. Descriptor 4 is what listened
    /// for the connection, or a counter.
    fn connected(&mut self, kind: Connected) {
        let is = Arg::Is;
        self.takes_a_moment = matches!(kind, Connected::Tcp | Connected::Udp);
        match kind {
            Connected::Unix(_) => {
                self.counter(4);
                self.pairs(kind, [5, 6]);
            }
            Connected::Tcp => {
                self.socket(SOCK_STREAM, 4);
                let address = self.binds(4);
                self.ask(Syscall::Listen, &[is(4), is(8)], 0);
                self.socket(SOCK_STREAM, 5);
                self.connects(5, address);
                self.ask(Syscall::Fcntl, &[is(5), is(F_SETFL), is(O_NONBLOCK)], 0);
                self.accepts(6);
            }
            Connected::Udp => {
                self.counter(4);
                self.socket(SOCK_DGRAM | O_NONBLOCK, 5);
                let address = self.binds(5);
                self.socket(SOCK_DGRAM | O_NONBLOCK, 6);
                self.connects(6, address);
            }
        }
    }

    /// End reading with 0, writing with 1, or both with 2.
    fn shuts(&mut self, fd: u64, how: u64) {
        self.ask(Syscall::Shutdown, &[Arg::Is(fd), Arg::Is(how)], 0);
    }

    /// Read with `recvfrom`, which takes flags.
    fn receives(&mut self, fd: u64, len: usize, flags: u64) {
        let room = self.calls.room_for(len, Fill::Any(len));
        let [fd, size, flags] = [fd, len as u64, flags].map(Arg::Is);
        let args = [fd, room, size, flags, NULL, NULL];
        self.ask(Syscall::Recvfrom, &args, len as i64);
    }

    /// Send a byte, which is refused. No signal tells of it.
    fn cannot_send(&mut self, fd: u64) {
        let byte = self.calls.put(DIGITS);
        let args = [fd, 1, MSG_NOSIGNAL].map(Arg::Is);
        let args = [args[0], byte, args[1], args[2], NULL, NULL];
        self.ask(Syscall::Sendto, &args, -EPIPE);
    }

    /// Ask for a byte, and get this instead.
    fn cannot_read(&mut self, fd: u64, want: i64) {
        let room = self.calls.room(1, &[]);
        self.ask(Syscall::Read, &[Arg::Is(fd), room, Arg::Is(1)], want);
    }
}

/// How two sockets are connected: with `socketpair`, for a type of socket, or over the loopback.
#[derive(Clone, Copy)]
enum Connected {
    Unix(u64),
    Tcp,
    /// Only the second is.
    Udp,
}

/// The ways to be told that something can be read, and in how many of two waits an entry is
/// there after each step of [`Watching::reads_each_way`].
const WAYS: [(u32, [usize; 9]); 4] = [
    (0, [0, 2, 2, 2, 0, 2, 2, 2, 2]),
    (EPOLLET, [0, 1, 1, 0, 0, 1, 1, 1, 1]),
    (EPOLLONESHOT, [0, 1, 0, 0, 0, 0, 1, 0, 1]),
    (EPOLLET | EPOLLONESHOT, [0, 1, 0, 0, 0, 0, 1, 0, 1]),
];

/// A `struct flock`: the kind of lock, what its start counts from, the start, the
/// length, and the process.
type RawLock = (u64, u64, i64, i64, u32);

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
    /// Where it holds an action that needs the way back from a handler, and whether it is to run
    /// the program's own.
    actions: Vec<(usize, bool)>,
    /// The program's handler and what that returns to.
    handling: Handling,
    /// How often the handler has run by now.
    caught: u64,
    left: Left,
    /// The last call, its argument, and what the parent is told.
    end: Ending,
    /// If the program computes instead of making that call, the signal that ends it.
    ended_by: Option<u64>,
    /// The row before which the program computes, and how many rounds.
    computes: Option<(usize, u64)>,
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
/// How long the shortest name is that is too long, and the longest path that is not. These are
/// what Linux showed, and not what the shared calls have.
const TOO_LONG: usize = 256;
const MOST: usize = 4_095;
const NO_CLOCK: u64 = 99;
/// Of `fcntl`.
const NO_COMMAND: u64 = 99;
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

/// The ends of the pipe in [`Calls::memory`].
const OUT_OF: Arg = Arg::Is(3);
const INTO: Arg = Arg::Is(4);

const DIGITS: &[u8] = b"0123456789";

const PAGE: u64 = super::USER_PAGE_SIZE;

/// Where the code of a program has its handler for signals, and the call that leaves it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Handling {
    pub handler: u64,
    pub restorer: u64,
}

/// In place of the address of a handler: the program's own.
const CATCH: u64 = u64::MAX;
/// The notes of that handler are the first thing in the data. They start with their own length,
/// and have this many bytes for each signal: its number, its code, who sent it, and what the
/// handler finds: the other stack and the mask.
pub const NOTE: u64 = 56;
/// There is room for this many.
const MOST_CAUGHT: u64 = 40;
/// The two that a program may use as it likes (`signal(7)`).
const USR1: u64 = 10;
const USR2: u64 = 12;
/// One that waits as often as it is sent. The C libraries use the first few themselves.
const RT: u64 = SIGRTMIN + 8;

/// The program itself, once its first call was `getpid`.
const MYSELF: Arg = Arg::Got(0, 0);

/// The set of these signals.
fn set_of(signals: &[u64]) -> u64 {
    signals
        .iter()
        .fold(0, |set, signal| set | 1 << (signal - 1))
}

/// A `struct sigaction` as the calls take it.
fn action(handler: u64, flags: u64, restorer: u64, mask: u64) -> [u8; 32] {
    let mut wire = [0; 32];
    for (place, word) in [
        (SIGACTION_HANDLER, handler),
        (SIGACTION_FLAGS, flags),
        (SIGACTION_RESTORER, restorer),
        (SIGACTION_MASK, mask),
    ] {
        wire[place..][..8].copy_from_slice(&word.to_le_bytes());
    }
    wire
}

/// The flag without which no handler finds back on x86_64. The other architecture has a way of
/// its own (`sigreturn(2)`).
fn way_back(isa: TargetIsa) -> u64 {
    match isa {
        TargetIsa::X86_64 => SA_RESTORER,
        TargetIsa::Aarch64 => 0,
    }
}

/// A soft limit and a hard one, as a program keeps them.
fn soft_and_hard(soft: u64, hard: u64) -> [u8; 16] {
    (u128::from(hard) << 64 | u128::from(soft)).to_le_bytes()
}

impl Calls {
    fn new(left: Left) -> Self {
        Self {
            kids: Vec::new(),
            rows: Vec::new(),
            gaps: Vec::new(),
            data: Vec::new(),
            addresses: Vec::new(),
            actions: Vec::new(),
            handling: Handling::default(),
            caught: 0,
            left,
            end: (Syscall::ExitGroup, 0, 0),
            ended_by: None,
            computes: None,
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
        let mut all = [Arg::Is(0); 6];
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

    /// Bytes that the program starts with, and what the calls make of them.
    fn changes(&mut self, before: &[u8], after: &[u8]) -> Arg {
        let changing = self.put(before);
        if let (Arg::At(place), Left::Bytes(left)) = (changing, &mut self.left) {
            left.push((place, Fill::These(after.to_vec())));
        }
        changing
    }

    /// Room for `len` bytes, which start with `bytes` once every call was made.
    fn room(&mut self, len: usize, bytes: &[u8]) -> Arg {
        self.room_for(len, Fill::These(bytes.to_vec()))
    }

    fn room_for(&mut self, len: usize, fill: Fill) -> Arg {
        let room = self.put(&vec![UNTOUCHED; len]);
        if let (Arg::At(place), Left::Bytes(left)) = (room, &mut self.left) {
            left.push((place, fill));
        }
        room
    }

    /// Where the next bytes go that the data gets.
    fn next(&self) -> u64 {
        self.data.len().next_multiple_of(8) as u64
    }

    /// Say what is in a part of some room that was made already.
    fn holds(&mut self, place: u64, fill: Fill) {
        if let Left::Bytes(left) = &mut self.left {
            left.push((place, fill));
        }
    }

    /// A `struct timespec`.
    fn time(&mut self, seconds: i64, nanos: i64) -> Arg {
        self.put(&[seconds.to_le_bytes(), nanos.to_le_bytes()].concat())
    }

    /// Two of them, as `utimensat` takes them.
    fn two_times(&mut self, times: [(i64, i64); 2]) -> Arg {
        let words = times.map(|(seconds, nanos)| [seconds.to_le_bytes(), nanos.to_le_bytes()]);
        self.put(&words.concat().concat())
    }

    /// Sleep for a moment, and then ask the clock that files get their times from. The
    /// answer is where the data has what it said.
    fn moment(&mut self, nap: Arg) -> u64 {
        self.ask(Syscall::Nanosleep, &[nap, NULL], 0);
        let place = self.next();
        let room = self.room_for(16, Fill::Date);
        let clock = Arg::Is(CLOCK_REALTIME_COARSE);
        self.ask(Syscall::ClockGettime, &[clock, room], 0);
        place
    }

    /// Ask what a file is: the one that a descriptor has open, or the one that a name in
    /// a directory has. The answer is where the data has the `struct stat`.
    fn sees(&mut self, isa: TargetIsa, at: (Arg, Option<Arg>), seen: Seen) -> u64 {
        let place = self.next();
        let room = self.put(&vec![UNTOUCHED; StatPlaces::of(isa).len as usize]);
        self.holds_stat(isa, place, seen);
        match at {
            (fd, None) => self.ask(Syscall::Fstat, &[fd, room], 0),
            (dir, Some(name)) => self.ask(Syscall::Newfstatat, &[dir, name, room], 0),
        }
        place
    }

    /// Say that the `struct stat` of this file is at `place`.
    fn holds_stat(&mut self, isa: TargetIsa, place: u64, seen: Seen) {
        let at = StatPlaces::of(isa);
        self.holds(place, Fill::Any(at.len as usize));
        for &(zeros, len) in at.zeros {
            self.holds(place + zeros, Fill::These(vec![0; len]));
        }
        if let Some(before) = seen.file {
            self.holds(place + at.file, Fill::As(before + at.file, 8));
        }
        let mode = u32::from(seen.mode).to_le_bytes();
        self.holds(place + at.mode, Fill::These(mode.to_vec()));
        self.holds(place + at.uid, Fill::Uid);
        self.holds(place + at.gid, Fill::Gid);
        if let Some(links) = seen.links {
            let links = u64::from(links).to_le_bytes()[..at.links.1].to_vec();
            self.holds(place + at.links.0, Fill::These(links));
        }
        if let Some(size) = seen.size {
            self.holds(place + at.size, Fill::These(size.to_le_bytes().to_vec()));
        }
        for (at, time) in at.times.into_iter().zip(seen.times) {
            let fill = match time {
                Time::Is(seconds, nanos) => {
                    Fill::These([seconds.to_le_bytes(), nanos.to_le_bytes()].concat())
                }
                Time::As(place) => Fill::As(place, 16),
                Time::Within(from, to) => Fill::Within(from, to),
            };
            self.holds(place + at, fill);
        }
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
        calls.futexes();
        calls.ask(get, &[mono, Arg::At(AFTER)], 0);
        calls
    }

    /// A word that no other thread or process shares, so that only its time
    /// ends a wait on it, and nobody waits to be woken (`fos-pi7oj`). The time
    /// is looked at before the word, and the word before what it holds.
    fn futexes(&mut self) {
        let word = self.put(&7u64.to_le_bytes());
        let at = |by: u64| match word {
            Arg::At(place) => Arg::At(place + by),
            other => other,
        };
        let futex = Syscall::Futex;
        let (wait, wake, is) = (FUTEX_WAIT, FUTEX_WAKE, Arg::Is);
        self.ask(futex, &[word, is(wait), is(8), NULL], -EAGAIN);
        self.ask(futex, &[word, is(wait), is(7), ZERO], -ETIMEDOUT);
        self.ask(futex, &[word, is(wait), is(7), SHORT], -ETIMEDOUT);
        self.ask(futex, &[word, is(wait), is(7), SECOND_IN_NS], -EINVAL);
        self.ask(futex, &[word, is(wait), is(8), SEC_BELOW_ZERO], -EINVAL);
        self.ask(futex, &[word, is(wait), is(8), NOWHERE], -EFAULT);
        self.ask(futex, &[at(1), is(wait), is(7), SHORT], -EINVAL);
        self.ask(futex, &[NOWHERE, is(wait), is(7), SHORT], -EFAULT);
        self.ask(futex, &[NULL, is(wait), is(7), SHORT], -EFAULT);
        // Only the low half of the value counts, and of the operation.
        let private = wait | FUTEX_PRIVATE_FLAG;
        self.ask(futex, &[word, is(private), is(HIGH | 7), SHORT], -ETIMEDOUT);
        self.ask(futex, &[word, is(HIGH | wait), is(8), SHORT], -EAGAIN);
        let date = wait | FUTEX_CLOCK_REALTIME;
        self.ask(futex, &[word, is(date), is(7), SHORT], -ENOSYS);
        self.ask(futex, &[word, is(wake), is(1)], 0);
        self.ask(futex, &[at(2), is(wake), is(1)], -EINVAL);
        self.ask(futex, &[NOWHERE, is(wake), is(1)], -EFAULT);
        // A private wake does not look at the word.
        self.ask(futex, &[NOWHERE, is(wake | FUTEX_PRIVATE_FLAG), is(1)], 0);
        // The bits that it is about are none.
        self.ask(futex, &[word, is(FUTEX_WAKE_BITSET), is(1)], -EINVAL);
        self.ask(futex, &[word, is(FUTEX_WAIT_BITSET), is(8), ZERO], -EINVAL);
        self.ask(futex, &[word, is(NO_CLOCK), is(7), ZERO], -ENOSYS);
    }

    /// The calls of the same group that leave something behind which is known
    /// before. How many groups the caller is in, how fine the coarse clocks are
    /// and what the date is depend on the machine, so no row here says it.
    pub fn ids_and_clocks(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let nothing = calls.room(16, &[]);

        for (call, fill) in [
            (Syscall::Getresuid, Fill::Uid),
            (Syscall::Getresgid, Fill::Gid),
        ] {
            // In turn, up to the first that cannot be written.
            for good in (0..=3).rev() {
                let mut all = [nothing; 3];
                for room in &mut all[..good] {
                    *room = calls.room_for(8, fill.clone());
                }
                if let Some(first) = all.get_mut(good) {
                    *first = NOWHERE;
                }
                calls.ask(call, &all, if good == 3 { 0 } else { F });
            }
            calls.ask(call, &[NULL, NULL, NULL], F);
        }
        // The room for a list is looked at before the list.
        let groups = Syscall::Getgroups;
        for size in [u64::MAX, 1 << 31] {
            calls.ask(groups, &[is(size), nothing], I);
            calls.ask(groups, &[is(size), NOWHERE], I);
        }
        // With no room at all the list stays as it is.
        calls.ask_for(groups, &[is(0), nothing], Want::Any);
        calls.ask_for(groups, &[is(HIGH), nothing], Want::Any);

        let step = Syscall::ClockGetres;
        for clock in [
            CLOCK_REALTIME,
            CLOCK_MONOTONIC,
            CLOCK_MONOTONIC_RAW,
            CLOCK_BOOTTIME,
            CLOCK_MONOTONIC | HIGH,
        ] {
            let one = calls.room_for(16, Fill::Tick);
            calls.ask(step, &[is(clock), one], 0);
        }
        for clock in [
            CLOCK_REALTIME,
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_COARSE,
        ] {
            calls.ask(step, &[is(clock), NULL], 0);
            calls.ask(step, &[is(clock), NOWHERE], F);
        }
        for clock in [NO_CLOCK, u64::MAX] {
            for into in [nothing, NULL, NOWHERE] {
                calls.ask(step, &[is(clock), into], I);
            }
        }

        // A time zone is eight bytes, all of them zero.
        let date = Syscall::Gettimeofday;
        let zone = calls.room(16, &[0; 8]);
        calls.ask(date, &[NULL, zone], 0);
        calls.ask(date, &[NULL, NULL], 0);
        calls.ask(date, &[NOWHERE, nothing], F);
        calls.ask(date, &[NULL, NOWHERE], F);
        if isa == TargetIsa::X86_64 {
            calls.ask(Syscall::Time, &[NOWHERE], F);
        }
        calls
    }

    /// The processors that a process may use. How many those are depends on the machine
    /// and on who started the program, so the rows only say that each process is told
    /// the same. `calls.rs` and the guest compare the sets themselves.
    pub fn processors() -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const N: i64 = -ESRCH;
        // As `cpu_set_t` of the C library, which is enough for 1,024 of them.
        const ROOM: u64 = 128;
        // No process has a number as high as this one (`proc(5)`, `pid_max`).
        const NOBODY: u64 = (1 << 22) + 5;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        calls.kids = [Kid::Stays, Kid::Ends(7)].to_vec();
        calls.ask_for(Syscall::Getpid, &[], Want::Pid);
        let set = Syscall::SchedGetaffinity;
        let nothing = calls.room(16, &[]);

        // The size counts first, as 32 bits. It is a number of whole words.
        for size in [0, 1, 4, 7, 9, 12, 129, HIGH, HIGH | 7, u64::MAX] {
            calls.ask(set, &[is(0), is(size), nothing], I);
            calls.ask(set, &[is(NOBODY), is(size), NOWHERE], I);
        }
        for pid in [NOBODY, u64::MAX] {
            calls.ask(set, &[is(pid), is(ROOM), nothing], N);
            calls.ask(set, &[is(pid), is(ROOM), NOWHERE], N);
        }
        for room in [NULL, NOWHERE] {
            calls.ask(set, &[is(0), is(ROOM), room], F);
        }

        // A process that ended is still one until it was waited for.
        let first = calls.next();
        let len = ROOM as usize;
        let room = calls.room_for(len, Fill::Any(len));
        let own = calls.rows.len();
        calls.ask_for(set, &[is(0), is(ROOM), room], Want::Any);
        for (pid, size) in [
            (MYSELF, ROOM),
            (Arg::Got(0, HIGH as i64), ROOM),
            (is(HIGH), HIGH | ROOM),
            (Arg::Child(0), ROOM),
            (Arg::Child(1), ROOM),
        ] {
            let room = calls.room_for(len, Fill::As(first, len));
            calls.ask_for(set, &[pid, is(size), room], Want::Got(own, 0));
        }
        let ended = &[Arg::Child(1), NULL, NULL, NULL];
        calls.ask_for(Syscall::Wait4, ended, Want::Child(1));
        calls.ask(set, &[Arg::Child(1), is(ROOM), nothing], N);

        calls.ask(Syscall::SchedYield, &[], 0);
        calls.ask(Syscall::SchedYield, &[is(u64::MAX), NOWHERE, NOWHERE], 0);
        calls
    }

    /// What a process may do and how much of it. How much the program may at first
    /// depends on who started it, so it lowers its limits before it looks at them.
    pub fn rights_and_limits() -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const P: i64 = -EPERM;
        const N: i64 = -ESRCH;
        // No process has a number as high as this one (`proc(5)`, `pid_max`).
        const NOBODY: u64 = (1 << 22) + 5;
        const ALL: Arg = Arg::Is(u64::MAX);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let nothing = calls.room(32, &[]);

        // The version and the process, then how many bytes the sets take.
        let caps = Syscall::Capget;
        let head = |version: u64, pid: u64| (version | pid << 32).to_le_bytes();
        let newest = _LINUX_CAPABILITY_VERSION_3;
        for (version, size) in [
            (_LINUX_CAPABILITY_VERSION_1, 12),
            (_LINUX_CAPABILITY_VERSION_2, 24),
            (newest, 24),
        ] {
            for (pid, want) in [(0, 0), (u64::from(u32::MAX), I), (NOBODY, N)] {
                let head = calls.put(&head(version, pid));
                let sets = if want == 0 { size } else { 0 };
                let sets = calls.room(32, &[0; 24][..sets]);
                calls.ask(caps, &[head, sets], want);
                calls.ask(caps, &[head, NULL], 0);
                calls.ask(caps, &[head, NOWHERE], if want == 0 { F } else { want });
            }
        }
        // A program that names another version is told the newest, here and in a
        // head of its own each time.
        for version in [0, newest + 1] {
            for pid in [0, NOBODY] {
                for (sets, want) in [(nothing, I), (NOWHERE, I), (NULL, 0)] {
                    let other = calls.changes(&head(version, pid), &head(newest, pid));
                    calls.ask(caps, &[other, sets], want);
                }
            }
        }
        calls.ask(caps, &[NOWHERE, nothing], F);
        calls.ask(caps, &[NULL, NULL], F);

        let (get, set, both) = (Syscall::Getrlimit, Syscall::Setrlimit, Syscall::Prlimit64);
        let files = is(RLIMIT_NOFILE);
        let new = calls.put(&soft_and_hard(8, 12));
        calls.ask(set, &[files, new], 0);
        let old = calls.room(24, &soft_and_hard(8, 12));
        calls.ask(get, &[is(RLIMIT_NOFILE | HIGH), old], 0);
        let (new, old) = (
            calls.put(&soft_and_hard(7, 11)),
            calls.room(24, &soft_and_hard(8, 12)),
        );
        calls.ask(both, &[NULL, files, new, old], 0);
        let old = calls.room(24, &soft_and_hard(7, 11));
        calls.ask(both, &[is(HIGH), files, NULL, old], 0);
        // None of these changes anything, and the last limit was not written.
        for (soft, hard, want) in [(12, 11, I), (13, 12, I), (7, 12, P), (12, 12, P)] {
            let new = calls.put(&soft_and_hard(soft, hard));
            calls.ask(set, &[files, new], want);
            calls.ask(both, &[NULL, files, new, nothing], want);
            calls.ask(both, &[NULL, files, new, NOWHERE], want);
        }
        let old = calls.room(24, &soft_and_hard(7, 11));
        calls.ask(get, &[files, old], 0);
        // A new limit counts even if the last one has no place to go.
        let new = calls.put(&soft_and_hard(6, 10));
        calls.ask(both, &[NULL, files, new, NOWHERE], F);
        let old = calls.room(24, &soft_and_hard(6, 10));
        calls.ask(get, &[files, old], 0);
        // As far up as the hard limit.
        let new = calls.put(&soft_and_hard(10, 10));
        calls.ask(set, &[files, new], 0);
        let old = calls.room(24, &soft_and_hard(10, 10));
        calls.ask(both, &[NULL, files, new, old], 0);

        let core = is(RLIMIT_CORE);
        let zero = calls.put(&soft_and_hard(0, 0));
        calls.ask(both, &[NULL, core, zero, NULL], 0);
        let one = calls.put(&soft_and_hard(0, 1));
        calls.ask(set, &[core, one], P);
        let old = calls.room(24, &soft_and_hard(0, 0));
        calls.ask(get, &[core, old], 0);

        // What is looked at first: the new limit, the process, the resource.
        for resource in [is(16), ALL, is(HIGH - 1)] {
            for into in [nothing, NOWHERE, NULL] {
                calls.ask(get, &[resource, into], I);
                calls.ask(both, &[NULL, resource, NULL, into], I);
            }
            calls.ask(set, &[resource, zero], I);
            calls.ask(set, &[resource, NOWHERE], F);
            calls.ask(both, &[NULL, resource, NOWHERE, NULL], F);
        }
        for nobody in [is(NOBODY), ALL] {
            calls.ask(both, &[nobody, files, NULL, nothing], N);
            calls.ask(both, &[nobody, is(16), NULL, NULL], N);
            calls.ask(both, &[nobody, files, NOWHERE, nothing], F);
        }
        for bad in [NOWHERE, NULL] {
            calls.ask(get, &[files, bad], F);
            calls.ask(set, &[files, bad], F);
        }
        calls.ask(both, &[NULL, files, NULL, NOWHERE], F);
        calls.ask(both, &[NULL, files, NULL, NULL], 0);

        // The list of locks: nobody looks at where it is, only at its size.
        let (set, get) = (Syscall::SetRobustList, Syscall::GetRobustList);
        let size = 24u64.to_le_bytes();
        for start in [8u64, 0] {
            calls.ask(set, &[is(start), is(24)], 0);
            for wrong in [0, 23, 25, HIGH | 24] {
                calls.ask(set, &[is(start), is(wrong)], I);
                calls.ask(set, &[NOWHERE, is(wrong)], I);
            }
            for own in [NULL, is(HIGH)] {
                let head = calls.room(16, &start.to_le_bytes());
                let len = calls.room(16, &size);
                calls.ask(get, &[own, head, len], 0);
            }
        }
        let len = calls.room(16, &size);
        calls.ask(get, &[NULL, NOWHERE, len], F);
        calls.ask(get, &[NULL, nothing, NOWHERE], F);
        for nobody in [is(NOBODY), ALL] {
            calls.ask(get, &[nobody, nothing, nothing], N);
            calls.ask(get, &[nobody, NOWHERE, NOWHERE], N);
        }

        calls.ask(Syscall::RestartSyscall, &[], -EINTR);
        calls
    }

    /// The calls on open files, by a program in the root directory. They make
    /// the file `file` new and leave it closed, with 14 bytes. `dir` is a
    /// directory that the program can read.
    pub fn open_files(isa: TargetIsa, file: &str, dir: &str) -> Self {
        Self::file_program(isa, file, dir, (4, b"017458978901"))
    }

    /// On Btrfs the third part faults before either of the first two is
    /// written (Linux 7.0.0-56-generic, x86_64). Ask it every other question too.
    #[cfg(test)]
    pub(super) fn open_files_on_btrfs(isa: TargetIsa, file: &str, dir: &str) -> Self {
        Self::file_program(isa, file, dir, (-EFAULT, b"017895678901"))
    }

    fn file_program(
        isa: TargetIsa,
        file: &str,
        dir: &str,
        (written, after_fault): (i64, &[u8; 12]),
    ) -> Self {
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

        // Many parts at a place, which only a file has. The count is not an
        // `int` here in Linux 6.12, and is one in 7.0, so no row tells them
        // apart.
        let preadv = Syscall::Preadv;
        let pwritev = Syscall::Pwritev;
        for list in [nothing, NOWHERE] {
            let start = [list, is(0), is(0)];
            calls.each(preadv, FILES, &start, [0, 0, B, 0, S, S, B]);
            calls.each(pwritev, FILES, &start, [0, B, 0, B, S, S, B]);
            for call in [preadv, pwritev] {
                calls.each(call, FILES, &[list, is(0), ALL], [I; 7]);
                calls.each(call, FILES, &[list, is(1), ALL], [I; 7]);
            }
        }
        let far = [NOWHERE, is(1), is(300)];
        calls.each(preadv, FILES, &far, [F, F, B, F, S, S, B]);
        calls.each(pwritev, FILES, &far, [F, B, F, B, S, S, B]);
        for count in [ALL, is(1025)] {
            let start = [nothing, count, is(0)];
            calls.each(preadv, FILES, &start, [I, I, B, I, S, S, B]);
            calls.each(pwritev, FILES, &start, [I, B, I, B, S, S, B]);
        }
        let list = calls.list(&[(nothing, 2), (nothing, 3)]);
        for (place, moved) in [(limit, I), (near, I), (is(300), 0)] {
            let dir = if moved == 0 { D } else { I };
            let at = [list, is(2), place];
            calls.each(preadv, FILES, &at, [moved, moved, B, dir, S, S, B]);
            let refused = if moved == 0 { UNASKED } else { I };
            let wants = [refused, B, refused, B, S, S, B];
            calls.each(pwritev, FILES, &at, wants);
        }
        // Each part starts where the one before it ended, and the next read
        // starts where it would have.
        let parts = [
            (calls.room(8, b"45"), 2),
            (NOWHERE, 0),
            (calls.room(8, b"678"), 3),
        ];
        let list = calls.list(&parts);
        calls.ask(preadv, &[is(READ_ONLY | HIGH), list, is(3), is(4)], 5);
        let parts = [(calls.room(8, b"89"), 5), (nothing, 2)];
        let list = calls.list(&parts);
        calls.ask(preadv, &[is(READ_WRITE), list, is(2), is(8)], 2);
        let parts = [(calls.room(8, b"01"), 2), (NOWHERE, 2)];
        let list = calls.list(&parts);
        calls.ask(preadv, &[is(READ_WRITE), list, is(2), is(0)], 2);
        calls.each(seek, FILES, &stay, [0, 0, 0, 0, S, S, B]);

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
        // The count is an `int` here in Linux 6.12, and is none in 7.3.
        calls.ask(readv, &[is(READ_WRITE | HIGH), list, is(2)], 2);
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
        let list = calls.list(&[(from(4), 2), (from(8), 2), (NOWHERE, 1)]);
        calls.ask(pwritev, &[is(WRITE_ONLY), list, is(3), is(3)], written);
        calls.ask(seek, &[is(WRITE_ONLY), is(0), is(SEEK_CUR)], 0);
        let whole = calls.room(16, after_fault);
        calls.ask(pread, &[is(READ_ONLY), whole, is(12), is(0)], 12);
        // Start from the same bytes and change only the third address.
        // Neither write may advance the file position.
        let restore = |calls: &mut Self| {
            calls.ask(pwrite, &[is(WRITE_ONLY), from(8), is(2), is(3)], 2);
            calls.ask(pwrite, &[is(WRITE_ONLY), from(5), is(3), is(5)], 3);
        };
        restore(&mut calls);
        let whole = calls.room(16, b"017895678901");
        calls.ask(pread, &[is(READ_ONLY), whole, is(12), is(0)], 12);
        let list = calls.list(&[(from(4), 2), (from(8), 2), (from(0), 1)]);
        calls.ask(pwritev, &[is(WRITE_ONLY), list, is(3), is(3)], 5);
        calls.ask(seek, &[is(WRITE_ONLY), is(0), is(SEEK_CUR)], 0);
        let whole = calls.room(16, b"017458908901");
        calls.ask(pread, &[is(READ_ONLY), whole, is(12), is(0)], 12);
        restore(&mut calls);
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

        calls.pipe_copy(PIPE_OUT, PIPE_IN);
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
        // Not of the files, and no `sync`: on a Linux host they would wait for
        // the disk of everybody else.
        let few = [PIPE_OUT, PIPE_IN, CLOSED];
        calls.each(Syscall::Syncfs, few, &[], [0, 0, B]);
        // A part of a file: where it starts, how long it is, and three flags.
        let sync = Syscall::SyncFileRange;
        let max = i64::MAX as u64;
        for (start, len) in [(0, 0), (4, 4), (max, 0), (0, max), (1 << 40, 1 << 40)] {
            for flags in [0, 1, 2, 4, 7, HIGH | 7] {
                let part = [is(start), is(len), is(flags)];
                calls.each(sync, FILES, &part, [0, 0, 0, 0, S, S, B]);
            }
            let part = [is(start), is(len), is(8)];
            calls.each(sync, FILES, &part, [I, I, I, I, I, I, B]);
        }
        for (start, len) in [(u64::MAX, 0), (0, u64::MAX), (1, max), (max, 1)] {
            for flags in [0, 7] {
                let part = [is(start), is(len), is(flags)];
                calls.each(sync, FILES, &part, [I, I, I, I, I, I, B]);
            }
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
        // No descriptor from the soft limit up, not even for one end of a pipe.
        // Those that were open before stay so.
        let allow = |calls: &mut Self, soft| {
            let new = calls.put(&soft_and_hard(soft, 12));
            calls.ask(Syscall::Setrlimit, &[is(RLIMIT_NOFILE), new], 0);
        };
        let again = [here, file, is(O_RDONLY)];
        let [first, _] = FREE.map(u64::from);
        for soft in [0, first] {
            allow(&mut calls, soft);
            calls.ask(Syscall::Openat, &again, -EMFILE);
            calls.ask(Syscall::Pipe2, &[nothing, is(0)], -EMFILE);
            calls.each(seek, FILES, &start, [0, 0, 0, 0, S, S, B]);
        }
        allow(&mut calls, first + 1);
        calls.ask(Syscall::Pipe2, &[nothing, is(0)], -EMFILE);
        calls.ask(Syscall::Openat, &again, first as i64);
        calls.ask(Syscall::Close, &[is(first)], 0);
        allow(&mut calls, first + 2);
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

        // Several at once, whether they are open or not.
        let range = Syscall::CloseRange;
        calls.ask(Syscall::Openat, &again, 3);
        let pair = calls.room(8, [4, 5].map(u32::to_le_bytes).as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(0)], 0);
        calls.ask(range, &[is(5), is(3), is(0)], I);
        calls.ask(range, &[is(3), is(5), is(1)], I);
        calls.ask(range, &[is(6), is(4000), is(0)], 0);
        calls.ask(range, &[is(HIGH | 4), is(HIGH | 4), is(HIGH)], 0);
        calls.each(Syscall::Close, [4, 5], &[], [B, 0]);
        calls.each(seek, [3], &stay, [0]);
        calls.ask(range, &[is(3), ALL, is(0)], 0);
        calls.each(Syscall::Close, FILES, &[], [B; 7]);
        calls
    }

    /// The descriptors themselves: copies of them, how many there may be, and
    /// which of them close when the process runs another program. `file` is one
    /// that the user may make, or read and write.
    pub fn descriptors(isa: TargetIsa, file: &str) -> Self {
        const B: i64 = -EBADF;
        const I: i64 = -EINVAL;
        const M: i64 = -EMFILE;
        const ALL: u64 = u64::MAX;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let file = calls.put(format!("{file}\0").as_bytes());
        let allow = |calls: &mut Self, soft| {
            let new = calls.put(&soft_and_hard(soft, 64));
            calls.ask(Syscall::Setrlimit, &[is(RLIMIT_NOFILE), new], 0);
        };
        let control = |calls: &mut Self, fd, command, value, want| {
            let args = [is(fd), is(command), is(value)];
            calls.ask(Syscall::Fcntl, &args, want);
        };
        // Whether each of these closes on `execve`.
        let close = |calls: &mut Self, asked: &[(u64, i64)]| {
            for &(fd, want) in asked {
                control(calls, fd, F_GETFD, 0, want);
            }
        };

        calls.ask(Syscall::CloseRange, &[is(3), is(ALL), is(0)], 0);
        allow(&mut calls, 64);
        let here = is(i64::from(AT_FDCWD) as u64);
        let open = |flags| [here, file, is(O_RDWR | O_CREAT | flags), is(0o600)];
        calls.ask(Syscall::Openat, &open(0), 3);
        // The lowest free number, from the start or from another one up.
        for (old, want) in [(3, 4), (HIGH | 3, 5), (CLOSED, B)] {
            calls.ask(Syscall::Dup, &[is(old)], want);
        }
        calls.ask(Syscall::Close, &[is(4)], 0);
        calls.ask(Syscall::Dup, &[is(3)], 4);
        for (from, want) in [
            (0, 6),
            (HIGH, 7),
            (63, 63),
            (63, M),
            (HIGH | 62, 62),
            (62, M),
            (64, I),
            (65, I),
            (1 << 31, I),
            (ALL, I),
        ] {
            control(&mut calls, 3, F_DUPFD, from, want);
        }
        control(&mut calls, CLOSED, F_DUPFD, 0, B);
        control(&mut calls, 3, F_DUPFD_CLOEXEC, 30, 30);
        // A number that the program chooses.
        for (old, new, flags, want) in [
            (CLOSED, CLOSED, 0, I),
            (3, 3, 0, I),
            (3, 3, O_CLOEXEC, I),
            (3, 20, 1, I),
            (CLOSED, 20, 1, I),
            (3, 64, 0, B),
            (CLOSED, 64, 0, B),
            (64, 64, 0, I),
            (3, ALL, 0, B),
            (HIGH | 3, HIGH | 20, HIGH, 20),
            (3, 21, O_CLOEXEC, 21),
            (3, 22, O_CLOEXEC, 22),
            (3, 22, 0, 22),
        ] {
            calls.ask(Syscall::Dup3, &[is(old), is(new), is(flags)], want);
        }
        close(
            &mut calls,
            &[(20, 0), (21, 1), (22, 0), (30, 1), (CLOSED, B)],
        );
        if isa == TargetIsa::X86_64 {
            for (old, new, want) in [
                (CLOSED, CLOSED, B),
                (21, 21, 21),
                (3, 64, B),
                (CLOSED, 64, B),
                (3, ALL, B),
                (CLOSED, ALL, B),
                (3, 30, 30),
            ] {
                calls.ask(Syscall::Dup2, &[is(old), is(new)], want);
            }
            close(&mut calls, &[(21, 1), (30, 0)]);
        }
        // A copy does not take that over, and it can be set later. Only the lowest
        // bit counts.
        calls.ask(Syscall::Dup, &[is(21)], 8);
        close(&mut calls, &[(8, 0)]);
        for value in [1, 0, 3, 2, 1, HIGH] {
            control(&mut calls, 8, F_SETFD, value, 0);
            close(&mut calls, &[(3, 0), (8, (value & 1) as i64)]);
        }
        calls.ask(Syscall::Openat, &open(O_CLOEXEC), 9);
        close(&mut calls, &[(9, 1)]);

        // Under a lower limit nothing new gets a number from there up. What is
        // open there stays open.
        allow(&mut calls, 32);
        control(&mut calls, 3, F_DUPFD, 32, I);
        control(&mut calls, 3, F_DUPFD, 31, 31);
        control(&mut calls, 3, F_DUPFD, 31, M);
        calls.ask(Syscall::Dup3, &[is(3), is(63), is(0)], B);
        calls.ask(Syscall::Dup3, &[is(63), is(10), is(0)], 10);
        if isa == TargetIsa::X86_64 {
            calls.ask(Syscall::Dup2, &[is(63), is(63)], 63);
            calls.ask(Syscall::Dup2, &[is(3), is(63)], B);
        }
        close(&mut calls, &[(63, 0)]);
        calls.ask(Syscall::Close, &[is(63)], 0);
        close(&mut calls, &[(63, B)]);

        // A range of them: the first one, the last one, and two flags.
        let unshare = CLOSE_RANGE_UNSHARE;
        for (first, last, flags) in [(6, 3, 0), (6, 3, 1), (3, 6, 1), (3, 6, 8), (3, 6, ALL)] {
            let range = [is(first), is(last), is(flags)];
            calls.ask(Syscall::CloseRange, &range, I);
        }
        close(&mut calls, &[(3, 0), (4, 0), (5, 0), (6, 0)]);
        for (first, last, flags, left) in [
            (4, 4, CLOSE_RANGE_CLOEXEC, [0, 1, 0, 0]),
            (5, 5, unshare | CLOSE_RANGE_CLOEXEC, [0, 1, 1, 0]),
            (HIGH | 5, HIGH | 5, HIGH, [0, 1, B, 0]),
            (4, 4, unshare, [0, B, B, 0]),
            (100, 200, 0, [0, B, B, 0]),
            (2000, 3000, CLOSE_RANGE_CLOEXEC, [0, B, B, 0]),
            (4, ALL, 0, [0, B, B, B]),
        ] {
            let range = [is(first), is(last), is(flags)];
            calls.ask(Syscall::CloseRange, &range, 0);
            for (fd, want) in (3..).zip(left) {
                close(&mut calls, &[(fd, want)]);
            }
        }
        close(&mut calls, &[(20, B), (31, B), (62, B)]);
        // One that is not open keeps no mark for whatever opens there next.
        for want in 4..7 {
            calls.ask(Syscall::Dup, &[is(3)], want);
            close(&mut calls, &[(want as u64, 0)]);
        }
        calls
    }

    /// What `F_GETFL` tells of an open file, what `F_SETFL` changes, and what the
    /// copies of a descriptor share. `dir` is a directory of the user. `file` is one
    /// that the user may make. It is left closed, with 14 bytes.
    pub fn flags(isa: TargetIsa, file: &str, dir: &str) -> Self {
        const B: i64 = -EBADF;
        let (directory, nofollow) = open_bits(isa);
        let large = super::file_calls::largefile(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let file = calls.put(format!("{file}\0").as_bytes());
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let digits = calls.put(DIGITS);
        let nothing = calls.room(8, &[]);
        let here = is(i64::from(AT_FDCWD) as u64);
        let open = |calls: &mut Self, path, flags, fd: i64| {
            let args = [here, path, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd);
        };
        let control = |calls: &mut Self, fd, command, value, want: u64| {
            let args = [is(fd), is(command), is(value)];
            calls.ask(Syscall::Fcntl, &args, want as i64);
        };
        let place = |calls: &mut Self, fd, want| {
            calls.ask(Syscall::Lseek, &[is(fd), is(0), is(SEEK_CUR)], want);
        };
        let write = |calls: &mut Self, fd, len: u64| {
            calls.ask(Syscall::Write, &[is(fd), digits, is(len)], len as i64);
        };
        let close = |calls: &mut Self, fd| calls.ask(Syscall::Close, &[is(fd)], 0);
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        for command in [F_GETFL, F_SETFL, F_SETFD] {
            control(&mut calls, CLOSED, command, 0, B as u64);
        }

        // What lasts of the flags of `open`.
        let once = O_CREAT | O_TRUNC | O_CLOEXEC;
        let waits_not = O_APPEND | O_NONBLOCK;
        for (path, flags, shown) in [
            (file, O_WRONLY | once, O_WRONLY | large),
            (file, O_RDWR | waits_not, O_RDWR | waits_not | large),
            (file, O_EXCL | O_NOCTTY | nofollow, nofollow | large),
            (file, O_ACCMODE | O_DSYNC, O_ACCMODE | O_DSYNC | large),
            (file, O_NOATIME, O_NOATIME | large),
            (dir, O_RDONLY, large),
            (dir, directory | O_NONBLOCK, directory | O_NONBLOCK | large),
            (
                file,
                O_PATH | O_RDWR | waits_not | nofollow,
                O_PATH | nofollow,
            ),
            (dir, O_PATH | O_CLOEXEC | directory, O_PATH | directory),
        ] {
            open(&mut calls, path, flags, 3);
            control(&mut calls, 3, F_GETFL, 0, shown);
            close(&mut calls, 3);
        }

        // They can change for a file and all its copies, but not for another
        // opening. The rest of what `F_SETFL` is told counts for nothing.
        open(&mut calls, file, O_RDWR | O_DSYNC, 3);
        calls.ask(Syscall::Dup, &[is(3)], 4);
        open(&mut calls, file, O_RDONLY, 5);
        let stays = O_RDWR | O_DSYNC | large;
        let rest = O_WRONLY | O_EXCL | O_NOCTTY | once | directory | nofollow;
        for (value, shown) in [
            (O_APPEND, O_APPEND),
            (O_NONBLOCK, O_NONBLOCK),
            (O_NOATIME, O_NOATIME),
            (waits_not | rest, waits_not),
            (rest, 0),
        ] {
            control(&mut calls, 4, F_SETFL, value, 0);
            control(&mut calls, HIGH | 3, HIGH | F_GETFL, 0, stays | shown);
        }
        control(&mut calls, 5, F_GETFL, 0, large);

        // So does the place in the file.
        write(&mut calls, 3, 10);
        place(&mut calls, 4, 10);
        place(&mut calls, 5, 0);
        calls.ask(Syscall::Lseek, &[is(4), is(4), is(SEEK_SET)], 4);
        let heard = calls.room(8, b"456");
        calls.ask(Syscall::Read, &[is(3), heard, is(3)], 3);
        // What appends goes to the end, also if it says where (`pwrite(2)`).
        control(&mut calls, 4, F_SETFL, O_APPEND, 0);
        write(&mut calls, 3, 2);
        place(&mut calls, 4, 12);
        calls.ask(Syscall::Pwrite64, &[is(3), digits, is(1), is(5)], 1);
        place(&mut calls, 4, 12);
        control(&mut calls, 3, F_SETFL, 0, 0);
        calls.ask(Syscall::Lseek, &[is(4), is(1), is(SEEK_SET)], 1);
        write(&mut calls, 4, 1);
        place(&mut calls, 3, 2);
        let heard = calls.room(16, b"0023456789010");
        calls.ask(Syscall::Read, &[is(5), heard, is(16)], 13);
        // It stays open for as long as it has a descriptor.
        close(&mut calls, 3);
        control(&mut calls, 3, F_GETFL, 0, B as u64);
        write(&mut calls, 4, 1);
        place(&mut calls, 5, 13);
        calls.ask(Syscall::Dup3, &[is(4), is(5), is(0)], 5);
        place(&mut calls, 5, 3);
        control(&mut calls, 5, F_GETFL, 0, stays);
        close(&mut calls, 4);
        close(&mut calls, 5);
        open(&mut calls, file, O_WRONLY | O_APPEND, 3);
        place(&mut calls, 3, 0);
        calls.ask(Syscall::Pwrite64, &[is(3), digits, is(1), is(0)], 1);
        place(&mut calls, 3, 0);
        open(&mut calls, file, O_RDONLY, 4);
        let heard = calls.room(16, b"00034567890100");
        let args = [is(4), heard, is(16), is(0)];
        calls.ask(Syscall::Pread64, &args, 14);
        close(&mut calls, 3);
        close(&mut calls, 4);

        // Each end of a pipe has its own, and a reader is at the end once the
        // last copy of the other one is gone.
        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        let closing = is(O_NONBLOCK | O_CLOEXEC);
        calls.ask(Syscall::Pipe2, &[pair, closing], 0);
        control(&mut calls, 3, F_GETFL, 0, O_NONBLOCK);
        control(&mut calls, 4, F_GETFL, 0, O_WRONLY | O_NONBLOCK);
        control(&mut calls, 4, F_GETFD, 0, 1);
        control(&mut calls, 4, F_SETFL, 0, 0);
        control(&mut calls, 4, F_GETFL, 0, O_WRONLY);
        control(&mut calls, 3, F_GETFL, 0, O_NONBLOCK);
        calls.ask(Syscall::Dup, &[is(4)], 5);
        close(&mut calls, 4);
        write(&mut calls, 5, 3);
        let heard = calls.room(8, b"012");
        calls.ask(Syscall::Read, &[is(3), heard, is(8)], 3);
        calls.ask(Syscall::Read, &[is(3), nothing, is(8)], -EAGAIN);
        close(&mut calls, 5);
        calls.ask(Syscall::Read, &[is(3), nothing, is(8)], 0);
        close(&mut calls, 3);

        // A path alone can be copied, and its copies are paths too.
        open(&mut calls, dir, O_PATH, 3);
        calls.ask(Syscall::Dup, &[is(3)], 4);
        control(&mut calls, 3, F_DUPFD, 6, 6);
        control(&mut calls, 4, F_SETFD, 1, 0);
        for (fd, closes) in [(3, 0), (4, 1), (6, 0)] {
            control(&mut calls, fd, F_GETFD, 0, closes);
            control(&mut calls, fd, F_GETFL, 0, O_PATH);
            control(&mut calls, fd, F_SETFL, 0, B as u64);
            control(&mut calls, fd, NO_COMMAND, 0, B as u64);
            calls.ask(Syscall::Lseek, &[is(fd), is(0), is(SEEK_SET)], B);
            close(&mut calls, fd);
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
        // By way of the directory above.
        let up_new = format!("../{}/new\0", dir.rsplit('/').next().unwrap_or(dir));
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
        let (up, up_new) = (calls.put(b"..\0"), calls.put(up_new.as_bytes()));
        let up_none = calls.put(b"../none/x\0");
        for flags in [O_RDONLY, O_PATH] {
            calls.ask(Syscall::Openat, &[here, dir, is(flags)], PLACE as i64);
            calls.ask(Syscall::Openat, &[here, new, is(O_RDONLY)], FILE as i64);
            for (from, path, want) in [
                (PLACE, name, NEXT),
                (PLACE, here_name, NEXT),
                (PLACE, new, NEXT),
                (PLACE, up, NEXT),
                (PLACE, up_new, NEXT),
                (PLACE, up_none, N),
                (FILE, up, T),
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
        // Nor does one start at a pipe.
        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(0)], 0);
        for end in [3, 4] {
            calls.ask(Syscall::Openat, &[is(end), name, is(O_RDONLY)], T);
            calls.ask(Syscall::Openat, &[is(end), new, is(O_RDONLY)], NEXT);
            calls.ask(Syscall::Close, &[is(NEXT as u64)], 0);
        }
        calls.each(Syscall::Close, [3, 4], &[], [0, 0]);
        calls
    }

    /// `openat2`, and what each `open` does with a mode and without a free descriptor. `dir` is
    /// a directory of the user, who finds neither `how` nor `made` nor `none` in it, and leaves
    /// none of them.
    pub fn ways_to_open(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Creat, Fstat, Lseek, Mprotect, Open, Openat, Openat2, Unlinkat};
        use linux_abi::{aarch64::open as arm, x86_64::open as x86};
        const A: i64 = -EAGAIN;
        const B: i64 = -EBADF;
        const BIG: i64 = -E2BIG;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const M: i64 = -EMFILE;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        // The lowest free descriptor, next to the pipe.
        const NEXT: i64 = 5;
        const FILE: Arg = Arg::Is(NEXT as u64);
        const HOW: u64 = 24;
        const ZEROS: [u64; 3] = [0; 3];
        let is = Arg::Is;
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, nofollow) = open_bits(isa);
        let largefile = match isa {
            TargetIsa::X86_64 => x86::O_LARGEFILE,
            TargetIsa::Aarch64 => arm::O_LARGEFILE,
        };
        let tmpfile = nameless(isa);
        let half = tmpfile & !directory;

        let mut calls = Self::afresh();
        let mut path = |name: &str| calls.put(format!("{dir}{name}\0").as_bytes());
        let (file, made, beneath_none) = (path("/how"), path("/made"), path("/none/how"));
        let (name, empty) = (calls.put(b"how\0"), calls.put(b"\0"));
        let digits = calls.put(DIGITS);
        calls.pipes([3, 4]);
        let new = O_WRONLY | O_CREAT | O_EXCL;
        calls.ask(Openat, &[here, file, is(new), is(0o600)], NEXT);
        calls.ask(Syscall::Write, &[FILE, digits, is(10)], 10);
        calls.ask(Close, &[FILE], 0);
        let how = |calls: &mut Self, words: [u64; 3]| {
            calls.put(words.map(u64::to_le_bytes).as_flattened())
        };
        // What was opened is closed again.
        let opens = |calls: &mut Self, args: [Arg; 4], want: i64| {
            calls.ask(Openat2, &args, want);
            if want == NEXT {
                calls.ask(Close, &[FILE], 0);
            }
        };

        // How large the structure is. Behind two pages of zeros there is a closed one.
        let private = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let access = is(PROT_READ | PROT_WRITE);
        let nothing = is(u64::MAX);
        let memory = calls.maps([NULL, is(3 * PAGE), access, private, nothing, NULL]);
        let at = |place: u64| Arg::Got(memory, place as i64);
        let end = 2 * PAGE;
        calls.ask(Mprotect, &[at(end), is(PAGE), NULL], 0);
        let sizes = |calls: &mut Self, rows: &[(Arg, u64, i64)]| {
            for &(place, size, want) in rows {
                opens(calls, [here, file, place, is(size)], want);
            }
        };
        sizes(
            &mut calls,
            &[
                (at(0), 0, I),
                (at(0), 23, I),
                (at(0), HOW, NEXT),
                (at(0), 25, NEXT),
                (at(0), 32, NEXT),
                (at(8), PAGE - 1, NEXT),
                (at(8), PAGE, NEXT),
                (at(0), PAGE + 1, BIG),
                (at(0), HIGH, BIG),
                (at(0), HIGH | HOW, BIG),
                (at(0), u64::MAX, BIG),
                (at(end - HOW), HOW, NEXT),
                (at(end - 23), HOW, F),
                (at(end - HOW), 32, F),
                (at(end - PAGE + 1), PAGE, F),
                (NULL, 23, I),
                (NULL, HOW, F),
                (NOWHERE, PAGE, F),
                (NULL, PAGE + 1, BIG),
            ],
        );
        // What a later version of it adds has to be zero. That counts more than memory that ends
        // after it, and this more than the flags.
        let unknown = calls.put(&(1u64 << 40).to_le_bytes());
        calls.takes(at(end - 28), unknown);
        sizes(&mut calls, &[(at(end - 28), HOW, I), (at(end - 28), 32, F)]);
        let one = calls.put(&[0, 0, 0, 0, 1, 0, 0, 0]);
        calls.takes(at(end - 8), one);
        sizes(
            &mut calls,
            &[
                (at(end - 28), 32, BIG),
                (at(end - 28), 25, BIG),
                (at(end - 28), HOW, I),
                // The byte of the unknown flag comes right after this one, or is its last.
                (at(end - 47), HOW, NEXT),
                (at(end - 47), 25, BIG),
                (at(end - 54), 32, BIG),
                (at(end - 55), 32, NEXT),
                (at(end - PAGE), PAGE, BIG),
            ],
        );

        for (words, want) in [
            ([O_PATH, 0, 0], NEXT),
            ([O_PATH | nofollow | O_CLOEXEC, 0, 0], NEXT),
            ([O_PATH | directory, 0, 0], T),
            ([O_PATH | O_WRONLY, 0, 0], I),
            ([O_PATH | O_RDWR, 0, 0], I),
            ([O_PATH | O_CREAT, 0, 0], I),
            ([O_PATH | O_EXCL, 0, 0], I),
            ([O_PATH | O_NOCTTY, 0, 0], I),
            ([O_PATH | O_TRUNC, 0, 0], I),
            ([O_PATH | O_APPEND, 0, 0], I),
            ([O_PATH | O_NONBLOCK, 0, 0], I),
            ([O_PATH | O_DSYNC, 0, 0], I),
            ([O_PATH | O_NOATIME, 0, 0], I),
            ([O_PATH | largefile, 0, 0], I),
            ([O_PATH, 0o600, 0], I),
            ([O_ACCMODE | O_EXCL | O_NOCTTY | O_NOATIME, 0, 0], NEXT),
            ([O_RDWR | O_APPEND | O_SYNC | largefile, 0, 0], NEXT),
            ([directory, 0, 0], T),
            ([O_CREAT | directory, 0o600, 0], I),
            ([O_RDWR | half, 0o600, 0], I),
            ([tmpfile, 0o600, 0], I),
            ([4, 0, 0], I),
            ([1 << 30, 0, 0], I),
            ([1 << 31, 0, 0], I),
            ([HIGH, 0, 0], I),
            ([1 << 63, 0, 0], I),
            ([O_RDONLY, 0o600, 0], I),
            ([O_RDWR | O_EXCL, 0o600, 0], I),
            ([O_CREAT, 0o7777, 0], NEXT),
            ([O_CREAT, S_IFIFO, 0], I),
            ([O_CREAT, HIGH, 0], I),
            ([O_RDONLY, 0, 64], I),
            ([O_RDONLY, 0, HIGH], I),
            ([O_RDONLY, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT], I),
            ([O_CREAT, 0o600, RESOLVE_CACHED], A),
            ([O_RDWR | O_TRUNC, 0, RESOLVE_CACHED], A),
            ([O_RDWR | tmpfile, 0o600, RESOLVE_CACHED], A),
            ([4, 0, 64], I),
        ] {
            let how = how(&mut calls, words);
            opens(&mut calls, [here, file, how, is(HOW)], want);
        }
        // `openat` takes some of these, and refuses the others before it reads the path.
        for (path, flags, want) in [
            (file, HIGH, NEXT),
            (file, O_PATH | O_RDWR | O_TRUNC | half, NEXT),
            (file, O_PATH | O_CREAT | directory, T),
            (NOWHERE, tmpfile, I),
            (NOWHERE, O_RDWR | half, I),
            (NOWHERE, O_RDWR | O_CREAT | tmpfile, I),
        ] {
            calls.ask(Openat, &[here, path, is(flags), is(0o600)], want);
            if want == NEXT {
                calls.ask(Close, &[FILE], 0);
            }
        }
        // First the flags, then the path, and the directory that it starts at last.
        let (bad, reads) = (how(&mut calls, [4, 0, 0]), how(&mut calls, ZEROS));
        for (from, path, how, want) in [
            (here, NOWHERE, bad, I),
            (is(CLOSED), name, bad, I),
            (is(CLOSED), NOWHERE, reads, F),
            (is(CLOSED), empty, reads, N),
            (is(CLOSED), name, reads, B),
            (is(CLOSED), file, reads, NEXT),
            (here, made, reads, N),
        ] {
            opens(&mut calls, [from, path, how, is(HOW)], want);
        }

        // The descriptor says the same, whichever call made it.
        for (flags, kept, closes) in [
            (O_RDWR, O_RDWR | largefile, false),
            (
                O_RDWR | O_APPEND | O_NONBLOCK | O_EXCL | O_NOCTTY,
                O_RDWR | O_APPEND | O_NONBLOCK | largefile,
                false,
            ),
            (O_CLOEXEC | O_SYNC, O_SYNC | largefile, true),
            (O_PATH | O_CLOEXEC | nofollow, O_PATH | nofollow, true),
        ] {
            let how = how(&mut calls, [flags, 0, 0]);
            for (call, args) in [
                (Openat, [here, file, is(flags), NULL]),
                (Openat2, [here, file, how, is(HOW)]),
            ] {
                calls.ask(call, &args, NEXT);
                calls.says(NEXT as u64, kept, closes);
                calls.ask(Close, &[FILE], 0);
            }
        }

        // The mode that a new file gets, and no old one.
        calls.ask_for(Syscall::Umask, &[is(0o022)], Want::Any);
        let places = StatPlaces::of(isa);
        let shows = |calls: &mut Self, mode: u64| {
            let place = calls.next();
            let len = places.len as usize;
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Fstat, &[FILE, room], 0);
            let mode = (S_IFREG as u32 | mode as u32).to_le_bytes();
            calls.holds(place + places.mode, Fill::These(mode.to_vec()));
            calls.ask(Close, &[FILE], 0);
        };
        for (asked, mode) in [(0, 0), (0o640, 0o640), (0o7777, 0o7755), (0o6666, 0o6644)] {
            let creates = how(&mut calls, [new, asked, 0]);
            let mut ways = vec![
                (Openat, [here, made, is(new), is(0o170_000 | asked)]),
                (Openat2, [here, made, creates, is(HOW)]),
            ];
            if isa == TargetIsa::X86_64 {
                ways.push((Open, [made, is(new), is(HIGH | asked), NULL]));
                ways.push((Creat, [made, is(asked), NULL, NULL]));
            }
            for (call, args) in ways {
                calls.ask(call, &args, NEXT);
                shows(&mut calls, mode);
                calls.ask(Unlinkat, &[here, made, NULL], 0);
            }
        }
        calls.ask(Openat, &[here, file, is(O_CREAT), is(0o777)], NEXT);
        shows(&mut calls, 0o600);

        // Without a free descriptor nothing is made or emptied. Only flags that are none are
        // noticed before that.
        let allow = |calls: &mut Self, soft| {
            let new = calls.put(&soft_and_hard(soft, 12));
            calls.ask(Syscall::Setrlimit, &[is(RLIMIT_NOFILE), new], 0);
        };
        allow(&mut calls, NEXT as u64);
        for (from, path, flags, want) in [
            (here, file, O_RDONLY, M),
            (here, file, O_PATH, M),
            (here, file, O_WRONLY | O_TRUNC, M),
            (here, file, new, M),
            (here, file, directory, M),
            (here, made, O_RDONLY, M),
            (here, made, new, M),
            (here, beneath_none, O_RDONLY, M),
            (is(CLOSED), name, O_RDONLY, M),
            (here, NOWHERE, O_CREAT | directory, I),
        ] {
            let mode = if flags & O_CREAT != 0 { 0o600 } else { 0 };
            calls.ask(Openat, &[from, path, is(flags), is(mode)], want);
            let how = how(&mut calls, [flags, mode, 0]);
            calls.ask(Openat2, &[from, path, how, is(HOW)], want);
        }
        calls.ask(Openat2, &[here, file, reads, is(HOW - 1)], I);
        if isa == TargetIsa::X86_64 {
            for (call, args, want) in [
                (Open, [file, is(O_WRONLY | O_TRUNC)], M),
                (Open, [NOWHERE, is(O_CREAT | directory)], I),
                (Creat, [file, is(0o600)], M),
                (Creat, [made, is(0o600)], M),
            ] {
                calls.ask(call, &args, want);
            }
        }
        allow(&mut calls, NEXT as u64 + 1);
        opens(&mut calls, [here, made, reads, is(HOW)], N);
        calls.ask(Openat, &[here, file, is(O_RDONLY)], NEXT);
        calls.ask(Lseek, &[FILE, is(0), is(SEEK_END)], 10);
        calls.ask(Close, &[FILE], 0);

        // A file that is there is emptied, and keeps its mode.
        let empties = O_WRONLY | O_CREAT | O_TRUNC;
        let emptied = how(&mut calls, [empties, 0o777, 0]);
        let mut ways = vec![
            (Openat, [here, file, is(empties), is(0o777)]),
            (Openat2, [here, file, emptied, is(HOW)]),
        ];
        if isa == TargetIsa::X86_64 {
            ways.push((Open, [file, is(empties), is(0o777), NULL]));
            ways.push((Creat, [file, is(0o777), NULL, NULL]));
        }
        for (call, args) in ways {
            calls.ask(call, &args, NEXT);
            calls.ask(Lseek, &[FILE, is(0), is(SEEK_END)], 0);
            calls.ask(Syscall::Write, &[FILE, digits, is(10)], 10);
            shows(&mut calls, 0o600);
        }
        calls.ask(Unlinkat, &[here, file, NULL], 0);
        calls.each(Close, [3, 4], &[], [0; 2]);
        calls
    }

    /// What is opened without a free descriptor when the path is none: one that has no byte, and
    /// one in no memory. Linux 6.12 looks at the path first and answers `ENOENT` and `EFAULT`,
    /// which are the `refused` here, and 7.0 answers `EMFILE` to both.
    pub fn opens_no_path_without_a_descriptor(isa: TargetIsa, refused: [i64; 2]) -> Self {
        let is = Arg::Is;
        let here = is(i64::from(AT_FDCWD) as u64);
        let mut calls = Self::afresh();
        let (empty, how) = (calls.put(b"\0"), calls.put(&[0; 24]));
        let none = calls.put(&soft_and_hard(3, 12));
        calls.ask(Syscall::Setrlimit, &[is(RLIMIT_NOFILE), none], 0);
        for ((from, path), want) in [(is(CLOSED), empty), (here, NOWHERE)]
            .into_iter()
            .zip(refused)
        {
            calls.ask(Syscall::Openat, &[from, path], want);
            calls.ask(Syscall::Openat2, &[from, path, how, is(24)], want);
            if isa == TargetIsa::X86_64 {
                calls.ask(Syscall::Open, &[path], want);
                calls.ask(Syscall::Creat, &[path, is(0o600)], want);
            }
        }
        calls
    }

    /// A zone that was granted no right to read gets no descriptor that reads, not even of a file
    /// that it may make, and a call that is refused makes none. Linux has no such grant. `dir` is
    /// a directory of the user without a file `made`.
    pub fn opens_without_a_right_to_read(dir: &str) -> Self {
        use Syscall::{Close, Openat, Unlinkat};
        const A: i64 = -EACCES;
        let here = Arg::Is(i64::from(AT_FDCWD) as u64);
        let mut calls = Self::afresh();
        let made = calls.put(format!("{dir}/made\0").as_bytes());
        for (flags, want) in [
            (O_RDWR | O_CREAT, A),
            (O_RDONLY | O_CREAT, A),
            (O_WRONLY, -ENOENT),
            (O_WRONLY | O_CREAT | O_EXCL, 3),
            (O_RDWR, A),
            (O_RDONLY, A),
            (O_WRONLY | O_TRUNC, 3),
        ] {
            let mode = if flags & O_CREAT != 0 { 0o600 } else { 0 };
            calls.ask(Openat, &[here, made, Arg::Is(flags), Arg::Is(mode)], want);
            if want == 3 {
                calls.ask(Close, &[Arg::Is(3)], 0);
            }
        }
        calls.ask(Unlinkat, &[here, made, NULL], 0);
        calls
    }

    /// What a program may do with a file in memory, which it does whatever its zone may do
    /// with files.
    pub fn uses_a_file_in_memory() -> Self {
        let one = Arg::Is(3);
        let mut calls = Self::afresh();
        calls.in_memory(0, 3);
        let nothing = calls.put(b"\0");
        let itself = Arg::Is(AT_EMPTY_PATH);
        for mode in [R_OK, W_OK, X_OK, R_OK | W_OK | X_OK] {
            let args = [one, nothing, Arg::Is(mode), itself];
            calls.ask(Syscall::Faccessat2, &args, 0);
        }
        calls.ask(Syscall::Ftruncate, &[one, Arg::Is(4)], 0);
        let room = calls.room(10, b"0123");
        let reads = [one, room, Arg::Is(10), NULL];
        calls.ask(Syscall::Pread64, &reads, 4);
        calls.closes_from(3);
        calls
    }

    /// Flags of `open` that Linux honours and nothing here does. Such a call
    /// does not make the file `file`, which is not there. One of them cannot be
    /// set later either. Of a command that nothing here knows, nobody can say
    /// whether Linux does.
    pub fn flags_refused_here(isa: TargetIsa, file: &str) -> Self {
        use linux_abi::{aarch64, x86_64};
        let direct = match isa {
            TargetIsa::X86_64 => x86_64::open::O_DIRECT,
            TargetIsa::Aarch64 => aarch64::open::O_DIRECT,
        };
        let tmpfile = nameless(isa);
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
        // The same by the other call, which also has ways to follow a path.
        for (words, errno) in [
            ([O_RDWR | O_CREAT | direct, 0o600, 0], EINVAL),
            ([O_RDWR | tmpfile, 0o600, 0], EOPNOTSUPP),
            ([O_RDONLY, 0, RESOLVE_NO_XDEV], EINVAL),
            ([O_RDONLY, 0, RESOLVE_NO_MAGICLINKS], EINVAL),
            ([O_RDONLY, 0, RESOLVE_NO_SYMLINKS], EINVAL),
            ([O_RDWR | O_CREAT, 0o600, RESOLVE_BENEATH], EINVAL),
            ([O_RDWR | O_CREAT, 0o600, RESOLVE_IN_ROOT], EINVAL),
            ([O_RDONLY, 0, RESOLVE_CACHED], EINVAL),
        ] {
            let how = calls.put(words.map(u64::to_le_bytes).as_flattened());
            let args = [here, path, how, Arg::Is(24)];
            calls.refuses(Syscall::Openat2, &args, -errno);
        }
        calls.ask(Syscall::Openat, &open(O_RDWR), -ENOENT);
        // A file in memory that is to have huge pages. More bits say how large they are. Nobody
        // can say here which of those Linux knows, so any of them is a gap, whatever the name.
        for (name, flags) in [
            (path, MFD_HUGETLB),
            (path, MFD_HUGETLB | 1 << 31),
            (NOWHERE, MFD_HUGETLB | 1 << 25),
        ] {
            calls.refuses(Syscall::MemfdCreate, &[name, Arg::Is(flags)], -EINVAL);
        }
        for flags in [
            RENAME_EXCHANGE,
            RENAME_WHITEOUT,
            RENAME_WHITEOUT | RENAME_NOREPLACE,
        ] {
            let args = [here, path, here, path, Arg::Is(flags)];
            calls.refuses(Syscall::Renameat2, &args, -EINVAL);
        }

        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, Arg::Is(0)], 0);
        let control = |fd, command, value| [Arg::Is(fd), Arg::Is(command), Arg::Is(value)];
        let set = control(3, F_SETFL, direct | O_NONBLOCK);
        calls.refuses(Syscall::Fcntl, &set, -EINVAL);
        calls.ask(Syscall::Fcntl, &control(3, F_GETFL, 0), 0);
        calls.refuses(Syscall::Fcntl, &control(3, NO_COMMAND, 0), -EINVAL);
        calls.ask(Syscall::Fcntl, &control(CLOSED, NO_COMMAND, 0), -EBADF);
        // The mode and the times of a pipe, which Linux changes.
        calls.refuses(Syscall::Fchmod, &control(3, 0o600, 0), -EINVAL);
        let now = [Arg::Is(3), NULL, NULL, NULL];
        calls.refuses(Syscall::Utimensat, &now, -EINVAL);
        calls.each(Syscall::Close, [3, 4], &[], [0, 0]);
        calls
    }

    /// Make, rename and remove a tree by way of its open directories, as `rm -r`
    /// and `tar` do. `dir` is a directory of the user, who finds neither `tree` nor
    /// `other` nor `moved` in it, and leaves none.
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

    /// The working directory (`fos-66wle`): what can be one, and that it is the directory
    /// and not its name. So its path is another one once it, or a directory above it, is
    /// renamed. After it was removed the program is still in it: `.` and `..` lead where
    /// they did, and there is no name in it. Also `truncate`, which looks for its file as
    /// `chdir` does, and the order in which it refuses.
    ///
    /// `dir` is a directory of the user with nothing in it that is called `one`, `new`,
    /// `away`, `away2` or `two`, before or afterwards. With `keeps_all`, `..` also leads
    /// to a directory above that was removed as well.
    pub fn working_directory(isa: TargetIsa, dir: &str, keeps_all: bool) -> Self {
        const A: i64 = -EACCES;
        const B: i64 = -EBADF;
        const D: i64 = -EISDIR;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const TOP: u64 = 3;
        const FILE: u64 = 4;
        const NEXT: u64 = 5;
        use Syscall::{
            Chdir, Close, Faccessat, Fchdir, Fchmodat, Getcwd, Lseek, Mkdirat, Newfstatat, Openat,
            Renameat, Truncate, Unlinkat, Utimensat,
        };
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = |calls: &mut Self, name: &str| calls.put(format!("{name}\0").as_bytes());
        // Its path as the program is told it, with just as much room as that needs.
        let is_at = |calls: &mut Self, path: &str| {
            let text = format!("{path}\0");
            let len = text.len();
            let room = calls.room(len, text.as_bytes());
            calls.ask(Getcwd, &[room, is(len as u64)], len as i64);
        };
        let has_no_path = |calls: &mut Self| {
            for (into, len) in [(NOWHERE, 256), (NOWHERE, 1), (NULL, 0)] {
                calls.ask(Getcwd, &[into, is(len)], N);
            }
        };
        let names = [
            "", ".", "..", "/", "one", "new", "away", "two", "file", "none",
        ];
        let names = names.map(|name| path(&mut calls, name));
        let [empty, dot, up, root, one, new, away, two, file, none] = names;
        let whole = path(&mut calls, dir);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, open_file, next) = (is(TOP), is(FILE), is(NEXT));
        let (private, rmdir) = (is(0o700), is(AT_REMOVEDIR));
        let create = is(O_WRONLY | O_CREAT | O_EXCL);
        let opens = |calls: &mut Self, from: Arg, path: Arg, flags: u64| {
            calls.ask(Openat, &[from, path, is(flags)], NEXT as i64);
            calls.ask(Close, &[next], 0);
        };

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        calls.ask(Openat, &[here, whole, is(directory)], TOP as i64);
        calls.ask(Mkdirat, &[top, one, private], 0);
        calls.ask(Chdir, &[whole], 0);
        is_at(&mut calls, dir);
        calls.ask(Chdir, &[one], 0);
        is_at(&mut calls, &format!("{dir}/one"));
        calls.ask(Openat, &[here, file, create, is(0o600)], FILE as i64);

        // What cannot be one leaves the program where it is.
        let (slash, beyond) = (path(&mut calls, "file/"), path(&mut calls, "file/.."));
        for (name, want) in [
            (empty, N),
            (none, N),
            (file, T),
            (slash, T),
            (beyond, T),
            (NOWHERE, F),
            (NULL, F),
        ] {
            calls.ask(Chdir, &[name], want);
        }
        calls.ask(Openat, &[here, file, is(O_PATH)], NEXT as i64);
        for (fd, want) in [
            (open_file, T),
            (next, T),
            (is(CLOSED), B),
            (is(u64::MAX), B),
            (here, B),
        ] {
            calls.ask(Fchdir, &[fd], want);
        }
        calls.ask(Close, &[next], 0);
        // The right to search it is asked for each time, whoever opened it.
        let (shut, in_shut) = (path(&mut calls, "shut"), path(&mut calls, "shut/x"));
        calls.ask(Mkdirat, &[here, shut, is(0o600)], 0);
        for flags in [O_PATH, O_RDONLY] {
            let flags = is(flags | directory);
            calls.ask(Openat, &[here, shut, flags], NEXT as i64);
            calls.ask(Fchdir, &[next], A);
            calls.ask(Close, &[next], 0);
        }
        calls.ask(Chdir, &[shut], A);
        calls.ask(Truncate, &[in_shut, is(0)], A);
        calls.ask(Fchmodat, &[here, shut, is(0o300)], 0);
        calls.ask(Chdir, &[shut], 0);
        calls.ask(Chdir, &[up], 0);
        is_at(&mut calls, &format!("{dir}/one"));
        calls.ask(Unlinkat, &[here, shut, rmdir], 0);

        // By a descriptor, and by one that is for the path alone.
        calls.ask(Fchdir, &[is(HIGH | TOP)], 0);
        is_at(&mut calls, dir);
        calls.ask(Openat, &[here, one, is(O_PATH | directory)], NEXT as i64);
        calls.ask(Fchdir, &[next], 0);
        is_at(&mut calls, &format!("{dir}/one"));
        calls.ask(Close, &[next], 0);

        let within = path(&mut calls, "file/x");
        const MINUS: u64 = u64::MAX;
        for (name, size, want) in [
            (NOWHERE, MINUS, I),
            (file, MINUS, I),
            (NOWHERE, 0, F),
            (empty, 0, N),
            (none, 0, N),
            (slash, 0, T),
            (within, 0, T),
            (dot, 0, D),
            (root, 0, D),
            (file, 5, 0),
        ] {
            calls.ask(Truncate, &[name, is(size)], want);
        }
        let size = [open_file, is(0), is(SEEK_END)];
        calls.ask(Lseek, &size, 5);
        // The right to write it is all that it takes.
        for (mode, len, want, is_now) in [(0o400, 1, A, 5), (0o200, 3, 0, 3)] {
            calls.ask(Fchmodat, &[here, file, is(mode)], 0);
            calls.ask(Truncate, &[file, is(len)], want);
            calls.ask(Lseek, &size, is_now);
        }

        // Another name for the directory at the top, the one above it, and itself, which
        // then goes to another directory.
        let [a, b, in_b] = ["a", "a/b", "in"].map(|name| path(&mut calls, name));
        calls.ask(Mkdirat, &[here, a, private], 0);
        calls.ask(Mkdirat, &[here, b, private], 0);
        calls.ask(Chdir, &[b], 0);
        calls.ask(Openat, &[here, in_b, create, is(0o600)], NEXT as i64);
        calls.ask(Close, &[next], 0);
        is_at(&mut calls, &format!("{dir}/one/a/b"));
        let above = ["../../a", "../../c", "../b", "../c", "../new/c"];
        let [a, c, b, beside, beneath] = above.map(|name| path(&mut calls, name));
        for (from, old, to, new, now) in [
            (top, one, top, new, "new/a/b"),
            (here, a, here, c, "new/c/b"),
            (here, b, top, away, "away"),
        ] {
            calls.ask(Renameat, &[from, old, to, new], 0);
            is_at(&mut calls, &format!("{dir}/{now}"));
            opens(&mut calls, here, in_b, O_RDONLY);
        }
        calls.ask(Faccessat, &[top, one, is(0)], N);
        calls.ask(Faccessat, &[here, beside, is(0)], N);
        calls.ask(Faccessat, &[here, beneath, is(0)], 0);

        // One that nobody has open is cut on the disk as well.
        calls.ask(Truncate, &[in_b, is(7)], 0);
        calls.ask(Openat, &[here, in_b, is(O_RDONLY)], NEXT as i64);
        calls.ask(Lseek, &[next, is(0), is(SEEK_END)], 7);
        calls.ask(Close, &[next], 0);
        calls.ask(Unlinkat, &[here, in_b, is(0)], 0);

        // `away2` is not in `away`.
        let itself = path(&mut calls, "../away");
        let longer = path(&mut calls, "../away2");
        calls.ask(Mkdirat, &[here, longer, private], 0);
        calls.ask(Chdir, &[longer], 0);
        for (old, new) in [(itself, two), (two, itself)] {
            calls.ask(Renameat, &[here, old, here, new], 0);
            is_at(&mut calls, &format!("{dir}/away2"));
        }
        calls.ask(Chdir, &[itself], 0);
        calls.ask(Unlinkat, &[here, longer, rmdir], 0);

        // It is removed, and then there is another one of its name.
        calls.ask(Unlinkat, &[here, itself, rmdir], 0);
        let [dots, in_away] = ["././", "away/in"].map(|name| path(&mut calls, name));
        for again in [false, true] {
            if again {
                calls.ask(Mkdirat, &[top, away, private], 0);
                calls.ask(Openat, &[top, in_away, create, is(0o600)], NEXT as i64);
                calls.ask(Close, &[next], 0);
            }
            has_no_path(&mut calls);
            calls.ask(Faccessat, &[here, in_b, is(0)], N);
            calls.ask(Openat, &[here, in_b, is(O_RDONLY)], N);
            calls.ask(Openat, &[here, in_b, create, is(0o600)], N);
            calls.ask(Mkdirat, &[here, in_b, private], N);
            calls.ask(Truncate, &[in_b, is(0)], N);
            calls.ask(Chdir, &[in_b], N);
            for flags in [is(0), rmdir] {
                calls.ask(Unlinkat, &[here, in_b, flags], N);
            }
            calls.ask(Renameat, &[here, in_b, top, two], N);
            calls.ask(Renameat, &[top, new, here, in_b], N);
            for name in [dot, dots] {
                calls.ask(Faccessat, &[here, name, is(R_OK | W_OK | X_OK)], 0);
                calls.ask(Chdir, &[name], 0);
                for flags in [O_RDONLY, directory, O_PATH] {
                    opens(&mut calls, here, name, flags);
                }
                for flags in [O_RDWR, O_RDONLY | O_CREAT] {
                    calls.ask(Openat, &[here, name, is(flags), private], D);
                }
            }
            calls.ask(Unlinkat, &[here, dot, rmdir], I);
            calls.ask(Unlinkat, &[here, up, rmdir], -ENOTEMPTY);
            calls.ask(Truncate, &[dot, is(0)], D);
            for name in [up, beneath] {
                calls.ask(Faccessat, &[here, name, is(0)], 0);
                opens(&mut calls, here, name, directory);
            }
        }
        // What is known of it is still for it alone.
        let places = StatPlaces::of(isa);
        calls.ask(Fchmodat, &[here, dot, is(0o711)], 0);
        calls.ask(Utimensat, &[here, dot, NULL, is(0)], 0);
        for (name, mode, links) in [(dot, 0o711, Some(0)), (itself, 0o700, None)] {
            let place = calls.next();
            let len = places.len as usize;
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Newfstatat, &[here, name, room, is(0)], 0);
            let mode = Fill::Bits(u64::MAX, S_IFDIR | mode, 4);
            calls.holds(place + places.mode, mode);
            if let Some(links) = links {
                let (at, len) = places.links;
                calls.holds(place + at, Fill::Bits(u64::MAX, links, len));
            }
        }
        // The way out, and back by a descriptor.
        calls.ask(Openat, &[here, dot, is(O_RDONLY)], NEXT as i64);
        calls.ask(Chdir, &[up], 0);
        is_at(&mut calls, dir);
        calls.ask(Openat, &[next, in_b, is(O_RDONLY)], N);
        calls.ask(Fchdir, &[next], 0);
        has_no_path(&mut calls);
        calls.ask(Fchdir, &[top], 0);
        is_at(&mut calls, dir);
        calls.ask(Close, &[next], 0);
        // One that another takes the place of is gone as well.
        calls.ask(Unlinkat, &[here, in_away, is(0)], 0);
        calls.ask(Mkdirat, &[here, two, private], 0);
        calls.ask(Chdir, &[away], 0);
        calls.ask(Renameat, &[top, two, top, away], 0);
        has_no_path(&mut calls);
        calls.ask(Chdir, &[up], 0);
        is_at(&mut calls, dir);
        if keeps_all {
            let deep = path(&mut calls, "away/deep");
            calls.ask(Mkdirat, &[here, deep, private], 0);
            calls.ask(Chdir, &[deep], 0);
            calls.ask(Unlinkat, &[top, deep, rmdir], 0);
            calls.ask(Unlinkat, &[top, away, rmdir], 0);
            calls.ask(Faccessat, &[here, up, is(0)], 0);
            calls.ask(Faccessat, &[here, beneath, is(0)], N);
            for _ in 0..2 {
                has_no_path(&mut calls);
                calls.ask(Chdir, &[up], 0);
            }
            is_at(&mut calls, dir);
        } else {
            calls.ask(Unlinkat, &[here, away, rmdir], 0);
        }

        let [file, c] = ["new/file", "new/c"].map(|name| path(&mut calls, name));
        for (name, flags) in [(file, is(0)), (c, rmdir), (new, rmdir)] {
            calls.ask(Unlinkat, &[here, name, flags], 0);
        }
        calls.ask(Close, &[open_file], 0);
        calls.ask(Close, &[top], 0);
        calls.ask(Chdir, &[root], 0);
        is_at(&mut calls, "/");
        calls
    }

    /// What mknod(2) can make as an ordinary user. Ask through a directory
    /// descriptor as well as by absolute name. A hard link keeps the inode
    /// and its kind even if the old name disappears.
    pub fn nodes(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Close, Faccessat, Linkat, Mknod, Mknodat, Openat, Renameat, Truncate, Umask, Unlinkat,
        };
        let is = Arg::Is;
        let mut steps = Steps::new(isa);
        let mut path = |name: &str| steps.calls.put(format!("{name}\0").as_bytes());
        let (all, node, alias, other) = (path(dir), path("node"), path("alias"), path("next"));
        let full = path(&format!("{dir}/node"));
        let (missing, slash) = (path("gone/node"), path("node/"));
        let (here, top, bad) = (is(i64::from(AT_FDCWD) as u64), is(3), is(CLOSED));
        let (directory, _) = open_bits(isa);
        steps.calls.ask_for(Umask, &[is(0o027)], Want::Any);
        steps.ask(Openat, &[here, all, is(directory)], 3);

        // A type the call does not make is refused before reading the path.
        for (kind, why) in [(S_IFDIR, -EPERM), (S_IFLNK, -EINVAL), (S_IFMT, -EINVAL)] {
            for name in [is(0), missing, node] {
                steps.ask(Mknodat, &[bad, name, is(kind)], why);
            }
        }
        let pipe = is(S_IFIFO | 0o666);
        steps.ask(Mknodat, &[bad, is(0), pipe], -EFAULT);
        steps.ask(Mknodat, &[bad, node, pipe], -EBADF);
        steps.ask(Mknodat, &[top, missing, pipe], -ENOENT);
        steps.ask(Mknodat, &[top, slash, pipe], -ENOENT);
        steps.ask(Faccessat, &[top, node, is(0)], -ENOENT);
        if isa == TargetIsa::X86_64 {
            steps.ask(Mknod, &[full, pipe, is(3)], 0);
            steps.ask(Mknod, &[full, pipe], -EEXIST);
            steps.ask(Unlinkat, &[top, node, is(0)], 0);
        }

        for (kind, made) in [
            (S_IFIFO, S_IFIFO),
            (S_IFSOCK, S_IFSOCK),
            (S_IFREG, S_IFREG),
            (0, S_IFREG),
        ] {
            let mut file = Watched {
                mode: made as u16 | 0o750,
                ..Watched::file((top, Some(node)), 0)
            };
            // The device number makes no difference. The high bits above
            // the mode are ignored. An absolute name needs no descriptor.
            let args = [bad, full, is(HIGH | kind | 0o777), is(u64::MAX)];
            steps.step((Mknodat, &args, 0), &mut [(&mut file, "n==")]);
            steps.step(
                (Mknodat, &[top, node, pipe], -EEXIST),
                &mut [(&mut file, "---")],
            );
            steps.ask(Mknodat, &[top, slash, pipe], -EEXIST);
            steps.ask(Faccessat, &[top, node, is(R_OK | W_OK | X_OK)], 0);
            steps.ask(Openat, &[top, node, is(O_PATH)], 4);
            file.at = (is(4), None);
            file.links = Some(2);
            let add = [top, node, top, alias, is(0)];
            steps.step((Linkat, &add, 0), &mut [(&mut file, "--n")]);
            steps.ask(Close, &[is(4)], 0);
            steps.ask(Renameat, &[top, alias, top, other], 0);
            file.links = Some(1);
            file.at = (top, Some(other));
            let remove = [top, node, is(0)];
            steps.step((Unlinkat, &remove, 0), &mut [(&mut file, "--n")]);
            if made != S_IFREG {
                let path = steps.calls.put(format!("{dir}/next\0").as_bytes());
                steps.ask(Truncate, &[path, is(1)], -EINVAL);
            }
            steps.ask(Unlinkat, &[top, other, is(0)], 0);
            steps.ask(Faccessat, &[top, other, is(0)], -ENOENT);
        }
        steps.ask(Close, &[top], 0);
        steps.calls
    }

    /// Two names and three openings of one inode, then a different inode
    /// at the old name. Run in a fresh directory on Linux and in the
    /// instance's own memory mount under the boot kernel.
    pub fn memory_files(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Close, Dup, Fchmod, Fsync, Ftruncate, Linkat, Lseek, Openat, Pread64, Pwrite64, Read,
            Renameat2, Umask, Unlinkat, Write,
        };
        let mut c = Self::afresh();
        let is = Arg::Is;
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let root = c.put(format!("{dir}\0").as_bytes());
        let (a, b, other) = (c.put(b"one\0"), c.put(b"two\0"), c.put(b"three\0"));
        let by_fd = c.put(b"/proc/self/fd/4\0");
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        let (top, first, second, third) = (is(3), is(4), is(5), is(6));
        let data = c.put(b"shared");
        let two = c.put(b"ZZ");
        let at_zero = |fd, buf| [fd, buf, is(10), is(0)];
        c.ask_for(Umask, &[is(0o022)], Want::Any);
        c.ask(Openat, &[here, root, is(directory)], 3);
        c.ask(Openat, &[top, a, make, is(0o666)], 4);
        c.ask(Write, &[first, data, is(6)], 6);
        c.ask(Fsync, &[first], 0);
        c.ask(Close, &[first], 0);
        c.ask(Openat, &[top, a, make, is(0o600)], -EEXIST);
        c.ask(Linkat, &[top, a, top, b, is(0)], 0);
        c.ask(Openat, &[top, a, is(O_RDWR)], 4);
        c.ask(Dup, &[first], 5);
        c.ask(Openat, &[top, b, is(O_RDWR)], 6);
        let prefix = c.room(2, b"sh");
        c.ask(Read, &[second, prefix, is(2)], 2);
        c.ask(Write, &[first, two, is(2)], 2);
        c.ask(Lseek, &[second, is(0), is(SEEK_CUR)], 4);
        c.ask(Pwrite64, &[second, two, is(2), is(8)], 2);
        c.ask(Lseek, &[first, is(0), is(SEEK_CUR)], 4);
        let seen = c.room(10, b"shZZed\0\0ZZ");
        c.ask(Read, &[third, seen, is(10)], 10);
        c.ask(Ftruncate, &[first, is(3)], 0);
        c.ask(Ftruncate, &[third, is(6)], 0);
        let seen = c.room(10, b"shZ\0\0\0");
        c.ask(Pread64, &at_zero(first, seen), 6);
        c.ask(Close, &[second], 0);
        c.ask(Close, &[third], 0);

        // The path through /proc reaches the old inode. A new opening
        // checks its current mode and starts at zero. The old one still
        // has write access and its own position.
        c.ask(Unlinkat, &[top, a, is(0)], 0);
        c.ask(Unlinkat, &[top, b, is(0)], 0);
        c.ask(Openat, &[top, a, make, is(0o600)], 5);
        c.ask(Write, &[second, data, is(6)], 6);
        c.ask(Fchmod, &[first, is(0o400)], 0);
        c.ask(Openat, &[here, by_fd, is(O_RDWR)], -EACCES);
        c.ask(Openat, &[here, by_fd, is(O_RDONLY | O_TRUNC)], -EACCES);
        c.ask(Write, &[first, two, is(2)], 2);
        c.ask(Openat, &[here, by_fd, is(O_RDONLY)], 6);
        let seen = c.room(10, b"shZ\0ZZ");
        c.ask(Read, &[third, seen, is(10)], 6);
        let seen = c.room(10, b"shared");
        c.ask(Pread64, &at_zero(second, seen), 6);
        c.ask(Close, &[first], 0);
        c.ask(Close, &[third], 0);

        // Exchanging the names leaves both openings intact. Replacing
        // one name then detaches its victim without changing its data.
        let swap = [top, a, top, other, is(RENAME_EXCHANGE)];
        c.ask(Renameat2, &swap, -ENOENT);
        c.ask(Openat, &[top, other, make, is(0o600)], 4);
        c.ask(Write, &[first, two, is(2)], 2);
        c.ask(Renameat2, &swap, 0);
        c.ask(Openat, &[top, a, is(O_RDONLY)], 6);
        let seen = c.room(10, b"ZZ");
        c.ask(Read, &[third, seen, is(10)], 2);
        c.ask(Close, &[third], 0);
        c.ask(
            Renameat2,
            &[top, a, top, other, is(RENAME_NOREPLACE)],
            -EEXIST,
        );
        c.ask(Renameat2, &[top, a, top, other, is(0)], 0);
        c.ask(Openat, &[top, a, is(O_RDONLY)], -ENOENT);
        c.ask(Openat, &[top, other, is(O_RDONLY)], 6);
        let seen = c.room(10, b"ZZ");
        c.ask(Read, &[third, seen, is(10)], 2);
        let seen = c.room(10, b"shared");
        c.ask(Pread64, &at_zero(second, seen), 6);
        c.ask(Unlinkat, &[top, other, is(0)], 0);
        for fd in [third, second, first, top] {
            c.ask(Close, &[fd], 0);
        }
        c
    }

    /// A FIFO is one queue through all its names. Only actual readers and
    /// writers keep it alive. Each reader hears hangup after its own first
    /// writer, even if it opened when an earlier writer had already left.
    pub fn fifos(isa: TargetIsa, dir: &str) -> Self {
        use super::linux_abi::common::errno::ENXIO;
        use Syscall::{
            Close, Dup, Fcntl, Fsync, Ftruncate, Linkat, Lseek, Mknodat, Openat, Pread64, Pwrite64,
            Read, Renameat, Umask, Unlinkat, Write,
        };
        const IN: u32 = POLLIN | POLLRDNORM;
        const OUT: u32 = POLLOUT | POLLWRNORM;
        let is = Arg::Is;
        let mut c = Self::afresh();
        let mut name = |leaf: &str| c.put(format!("{dir}/{leaf}\0").as_bytes());
        let (p, q, r) = (name("pipe"), name("other"), name("moved"));
        let here = is(i64::from(AT_FDCWD) as u64);
        let node = [here, p, is(S_IFIFO | 0o600), is(0)];
        let open = |path, mode| [here, path, is(mode | O_NONBLOCK)];
        let bytes = c.put(b"abcdef");
        let untouched = c.room(4, &[]);
        let take = |fd, buf| [is(fd), buf, is(4)];
        c.ask_for(Umask, &[is(0)], Want::Any);
        c.ask(Mknodat, &node, 0);
        c.ask(Openat, &open(p, O_WRONLY), -ENXIO);
        c.ask(Openat, &open(p, O_RDONLY), 3);
        c.polls_each(&[(3, 0)]);
        c.ask(Read, &take(3, untouched), 0);
        c.ask(Openat, &open(p, O_WRONLY), 4);
        c.ask(Read, &take(3, untouched), -EAGAIN);
        c.ask(Read, &take(4, untouched), -EBADF);
        c.ask(Write, &[is(3), bytes, is(1)], -EBADF);
        c.pipe_copy(3, 4);
        c.polls_each(&[(3, 0), (4, OUT)]);
        c.ask(Write, &[is(4), bytes, is(6)], 6);
        c.polls_each(&[(3, IN), (4, OUT)]);
        let four = c.room(4, b"abcd");
        c.ask(Read, &take(3, four), 4);
        c.ask(Dup, &[is(4)], 5);
        c.ask(Close, &[is(4)], 0);
        c.polls_each(&[(3, IN)]);
        c.ask(Close, &[is(5)], 0);
        c.polls_each(&[(3, IN | POLLHUP)]);
        let two = c.room(4, b"ef");
        c.ask(Read, &take(3, two), 2);
        c.ask(Read, &take(3, untouched), 0);
        c.ask(Openat, &open(p, O_RDONLY), 4);
        c.polls_each(&[(3, POLLHUP), (4, 0)]);
        c.ask(Openat, &open(p, O_WRONLY), 5);
        c.polls_each(&[(3, 0), (4, 0), (5, OUT)]);
        c.ask(Close, &[is(5)], 0);
        c.polls_each(&[(3, POLLHUP), (4, POLLHUP)]);
        c.ask(Close, &[is(4)], 0);
        c.ask(Close, &[is(3)], 0);

        // Neither a path descriptor nor the directory entry holds any data.
        c.ask(Openat, &open(p, O_PATH), 3);
        c.ask(Openat, &open(p, O_WRONLY), -ENXIO);
        c.ask(Openat, &[here, p, is(O_RDWR)], 4);
        let flags = super::file_calls::largefile(isa) | O_RDWR;
        c.ask(Fcntl, &[is(4), is(F_GETFL)], flags as i64);
        c.ask(Write, &[is(4), bytes, is(6)], 6);
        c.ask(Pread64, &take(4, untouched), -ESPIPE);
        c.ask(Pwrite64, &[is(4), bytes, is(1)], -ESPIPE);
        c.ask(Lseek, &[is(4), is(0), is(SEEK_SET)], -ESPIPE);
        c.ask(Fsync, &[is(4)], -EINVAL);
        c.ask(Ftruncate, &[is(4), is(0)], -EINVAL);
        c.polls_each(&[(4, IN | OUT)]);
        let four = c.room(4, b"abcd");
        c.ask(Read, &take(4, four), 4);
        c.ask(Close, &[is(4)], 0);
        c.ask(Openat, &open(p, O_RDONLY), 4);
        c.ask(Read, &take(4, untouched), 0);
        c.polls_each(&[(4, 0)]);
        c.ask(Close, &[is(3)], 0);

        // The last unlink releases the name. Its old pipe still works.
        c.ask(Linkat, &[here, p, here, q, is(0)], 0);
        c.ask(Openat, &open(q, O_WRONLY), 3);
        c.ask(Renameat, &[here, p, here, r], 0);
        c.ask(Unlinkat, &[here, q, is(0)], 0);
        c.ask(Openat, &open(r, O_RDONLY), 5);
        c.ask(Write, &[is(3), bytes, is(6)], 6);
        let four = c.room(4, b"abcd");
        c.ask(Read, &take(5, four), 4);
        c.ask(Unlinkat, &[here, r, is(0)], 0);
        c.ask(Mknodat, &node, 0);
        c.ask(Openat, &open(p, O_RDONLY), 6);
        c.polls_each(&[(3, OUT), (4, IN), (5, IN), (6, 0)]);
        c.ask(Read, &take(6, untouched), 0);
        let two = c.room(4, b"ef");
        c.ask(Read, &take(4, two), 2);
        c.ask(Close, &[is(4)], 0);
        c.ask(Close, &[is(5)], 0);
        c.polls_each(&[(3, OUT | POLLERR), (6, 0)]);
        c.ask(Close, &[is(3)], 0);
        c.ask(Close, &[is(6)], 0);
        c.ask(Unlinkat, &[here, p, is(0)], 0);
        c
    }

    /// The calls on names in directories, by an ordinary user, in a directory that
    /// the program makes in `dir`. Nothing there is called `names` before or
    /// afterwards.
    pub fn names(isa: TargetIsa, dir: &str) -> Self {
        const A: i64 = -EACCES;
        const B: i64 = -EBADF;
        const D: i64 = -EISDIR;
        const E: i64 = -EEXIST;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const M: i64 = -ENOTEMPTY;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const U: i64 = -EBUSY;
        const TOP: u64 = 3;
        const IN: u64 = 4;
        const NEXT: u64 = 5;
        const AFTER: u64 = 6;
        const KEEP: u64 = RENAME_NOREPLACE;
        const READ_AND_WRITE: u64 = R_OK | W_OK;
        const ALL: u64 = READ_AND_WRITE | X_OK;
        use Syscall::{
            Access, Chmod, Close, Faccessat, Faccessat2, Fchmod, Fchmodat, Lseek, Mkdir, Mkdirat,
            Openat, Pread64, Rename, Renameat, Renameat2, Rmdir, Umask, Unlink, Unlinkat, Write,
        };
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let digits = calls.put(DIGITS);
        let mut known: Vec<(String, Arg)> = Vec::new();
        let mut path = |calls: &mut Self, name: &str| {
            if let Some((_, place)) = known.iter().find(|(one, _)| one == name) {
                return *place;
            }
            let place = calls.put(format!("{name}\0").as_bytes());
            known.push((name.to_string(), place));
            place
        };
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, within, next, after) = (is(TOP), is(IN), is(NEXT), is(AFTER));
        let (private, open, rmdir) = (is(0o700), is(directory), is(AT_REMOVEDIR));

        // A new directory gets no permission that the mask takes away, and no more
        // bits than the permissions and the sticky one.
        calls.ask_for(Umask, &[is(0o22)], Want::Any);
        let dir_of_all = path(&mut calls, dir);
        let names = path(&mut calls, "names");
        calls.ask(Openat, &[here, dir_of_all, open], TOP as i64);
        calls.ask(Mkdirat, &[top, names, private], 0);
        calls.ask(Openat, &[top, names, open], IN as i64);
        let (u, v) = (path(&mut calls, "u"), path(&mut calls, "v"));
        let create = is(O_WRONLY | O_CREAT | O_EXCL);
        for (mask, old, mode, may) in [
            (0o7777, 0o22, 0o777, 0),
            (0, 0o777, 0o700, ALL),
            (HIGH | 0o277, 0, 0o700, R_OK | X_OK),
            (0o477, 0o277, 0o700, W_OK | X_OK),
            (0o22, 0o477, HIGH | 0o7000, 0),
            (0o22, 0o22, 0o7300, W_OK | X_OK),
        ] {
            calls.ask(Umask, &[is(mask)], old);
            calls.ask(Mkdirat, &[within, u, is(mode)], 0);
            calls.ask(Openat, &[within, v, create, is(mode)], NEXT as i64);
            calls.ask(Close, &[next], 0);
            for bit in [R_OK, W_OK, X_OK] {
                let want = if may & bit != 0 { 0 } else { A };
                calls.ask(Faccessat, &[within, u, is(bit)], want);
                calls.ask(Faccessat, &[within, v, is(bit)], want);
            }
            calls.ask(Unlinkat, &[within, u, rmdir], 0);
            calls.ask(Unlinkat, &[within, v, is(0)], 0);
        }

        // Two files and four directories. Nobody may change what is in `shut`, and
        // nobody can look a name up in `dark`.
        for name in ["d", "e", "e/x", "shut", "shut/empty", "dark"] {
            let name = path(&mut calls, name);
            calls.ask(Mkdirat, &[within, name, private], 0);
        }
        for (name, len) in [("f", 0), ("g", 4), ("shut/f", 0), ("dark/f", 0)] {
            let name = path(&mut calls, name);
            calls.ask(Openat, &[within, name, create, is(0o600)], NEXT as i64);
            calls.ask(Write, &[next, digits, is(len)], len as i64);
            calls.ask(Close, &[next], 0);
        }
        for (name, mode) in [("shut", 0o500), ("dark", 0o600)] {
            let name = path(&mut calls, name);
            calls.ask(Fchmodat, &[within, name, is(mode)], 0);
        }

        for (name, want) in [
            ("d", E),
            ("d/", E),
            ("f", E),
            ("f/", E),
            (".", E),
            ("..", E),
            ("/", E),
            ("", N),
            ("none/x", N),
            ("none/../x", N),
            ("f/x", T),
            ("f/../x", T),
            ("shut/f", E),
            ("shut/x", A),
            ("dark/f", A),
            ("dark/.", A),
        ] {
            let name = path(&mut calls, name);
            calls.ask(Mkdirat, &[within, name, private], want);
        }
        for (name, as_file, as_dir) in [
            (".", D, I),
            ("..", D, M),
            ("/", D, U),
            ("//", D, U),
            ("", N, N),
            ("none", N, N),
            ("none/", N, N),
            ("none/.", N, N),
            ("none/x", N, N),
            ("none/../f", N, N),
            ("f/", T, T),
            ("f/.", T, T),
            ("f/x", T, T),
            ("e", D, M),
            ("e/", D, M),
            ("e/.", D, I),
            ("e/..", D, M),
            ("e/x/..", D, M),
            ("shut/f", A, A),
            ("shut/f/", T, A),
            ("shut/empty", A, A),
            ("shut/none", N, N),
            ("dark/f", A, A),
        ] {
            let name = path(&mut calls, name);
            calls.ask(Unlinkat, &[within, name, is(0)], as_file);
            calls.ask(Unlinkat, &[within, name, rmdir], as_dir);
        }
        let (f, d) = (path(&mut calls, "f"), path(&mut calls, "d"));
        calls.ask(Unlinkat, &[within, f, rmdir], T);
        // The flags come before the path, and only the low half of them counts.
        calls.ask(Unlinkat, &[within, NOWHERE, is(1)], I);
        calls.ask(Unlinkat, &[within, NOWHERE, is(AT_REMOVEDIR | 1)], I);
        calls.ask(Unlinkat, &[within, d, is(HIGH)], D);

        // What may be done, and how else it can be asked.
        for (name, mode, want) in [
            ("f", 0, 0),
            ("f", READ_AND_WRITE, 0),
            ("f", X_OK, A),
            ("f", ALL, A),
            ("f", HIGH | R_OK, 0),
            ("f", ALL + 1, I),
            ("f/", 0, T),
            ("d/", ALL, 0),
            ("d/..", ALL, 0),
            ("e/../f", READ_AND_WRITE, 0),
            ("e/x/../../f", X_OK, A),
            ("none", 0, N),
            ("none/../f", 0, N),
            ("", 0, N),
            ("shut", R_OK | X_OK, 0),
            ("shut", W_OK, A),
            ("shut/f", READ_AND_WRITE, 0),
            ("dark", READ_AND_WRITE, 0),
            ("dark", X_OK, A),
            ("dark/", 0, 0),
            ("dark/.", 0, A),
            ("dark/f", 0, A),
        ] {
            let name = path(&mut calls, name);
            calls.ask(Faccessat, &[within, name, is(mode)], want);
        }
        let empty = path(&mut calls, "");
        // The older call takes no flags, and does not say so.
        calls.ask(Faccessat, &[within, f, is(R_OK), is(1)], 0);
        for (name, mode, flags, want) in [
            (f, R_OK, 0, 0),
            (f, X_OK, AT_EACCESS, A),
            (f, R_OK, AT_EACCESS | AT_SYMLINK_NOFOLLOW, 0),
            (f, X_OK, AT_EMPTY_PATH, A),
            (f, R_OK, 1, I),
            (NOWHERE, R_OK, 1, I),
            (NOWHERE, ALL + 1, 0, I),
            (NOWHERE, R_OK, 0, F),
            (empty, R_OK, 0, N),
            (empty, ALL, AT_EMPTY_PATH, 0),
        ] {
            calls.ask(Faccessat2, &[within, name, is(mode), is(flags)], want);
        }
        let all_of = [is(CLOSED), empty, is(0), is(AT_EMPTY_PATH)];
        calls.ask(Faccessat2, &all_of, B);

        for (name, mode, want) in [
            ("", 0o600, N),
            ("none", 0o600, N),
            ("none/../f", 0o600, N),
            ("f/", 0o600, T),
            ("f/x", 0o600, T),
            ("dark/f", 0o600, A),
            ("d/.", HIGH | 0o10_500, 0),
            ("shut/f", 0o400, 0),
        ] {
            let name = path(&mut calls, name);
            calls.ask(Fchmodat, &[within, name, is(mode)], want);
        }
        let shut_f = path(&mut calls, "shut/f");
        for (name, bit, want) in [
            (d, R_OK, 0),
            (d, W_OK, A),
            (shut_f, R_OK, 0),
            (shut_f, W_OK, A),
        ] {
            calls.ask(Faccessat, &[within, name, is(bit)], want);
        }
        // This one takes no flags either.
        calls.ask(Fchmodat, &[within, d, private, is(1)], 0);
        calls.ask(Faccessat, &[within, d, is(ALL)], 0);
        for flags in [O_RDONLY, O_PATH] {
            calls.ask(Openat, &[within, f, is(flags)], NEXT as i64);
            let (want, may) = if flags == O_PATH { (B, 0) } else { (0, A) };
            calls.ask(Fchmod, &[next, is(0o200)], want);
            calls.ask(Faccessat, &[within, f, is(R_OK)], may);
            calls.ask(Fchmodat, &[within, f, is(0o600)], 0);
            calls.ask(Close, &[next], 0);
        }
        calls.ask(Fchmod, &[is(CLOSED), private], B);

        for (old, new, flags, want) in [
            // The way of either, and last names that nothing can have.
            ("none", "x", 0, N),
            ("", "x", 0, N),
            ("f", "", 0, N),
            ("none/x", "f/x", 0, N),
            ("f/x", "none/x", 0, T),
            ("f", "none/x", 0, N),
            ("f", "f/x", 0, T),
            ("none/../f", "x", 0, N),
            (".", "x", 0, U),
            ("e/..", "x", 0, U),
            ("none", ".", 0, U),
            ("f", "..", 0, U),
            ("f", "d/.", KEEP, E),
            ("none", "..", KEEP, E),
            // What is there, and slashes, which only directories have.
            ("none", "g", KEEP, N),
            ("f", "g", KEEP, E),
            ("f", "f", KEEP, E),
            ("d", "e", KEEP, E),
            ("f/", "x", 0, T),
            ("f", "x/", 0, T),
            ("f", "f/", 0, T),
            ("f", "d/", 0, T),
            // Into itself, and over what it is in.
            ("d", "d/x", 0, I),
            ("e", "e/x/y", 0, I),
            ("e", "e/x", 0, I),
            // It is seen before the mode and the kind of what is there.
            ("shut", "shut/f", 0, I),
            ("e/x", "e", 0, M),
            ("shut/f", "shut", 0, M),
            // The same file.
            ("f", "f", 0, 0),
            ("d/", "d", 0, 0),
            ("shut/f", "shut/f", 0, 0),
            // The modes come before the kinds.
            ("shut/f", "x", 0, A),
            ("shut/none", "x", 0, N),
            ("f", "shut/x", 0, A),
            ("f", "shut/f", 0, A),
            ("f", "shut/f", KEEP, E),
            ("f", "shut/empty", 0, A),
            ("d", "shut/f", 0, A),
            ("dark/f", "x", 0, A),
            ("f", "dark/x", 0, A),
            // The kinds, and a directory that nobody may change, which says where
            // it is.
            ("d", "f", 0, T),
            ("f", "d", 0, D),
            ("d", "e", 0, M),
            ("shut", "f", 0, T),
            ("shut", "d/shut", 0, A),
            ("shut", "e/x", 0, A),
            ("shut", "d", 0, 0),
            ("d", "shut", 0, 0),
        ] {
            let (old, new) = (path(&mut calls, old), path(&mut calls, new));
            calls.ask(Renameat2, &[within, old, within, new, is(flags)], want);
        }
        let (g, x) = (path(&mut calls, "g"), path(&mut calls, "x"));
        for flags in [8, 3, 5 + 1, HIGH | 8] {
            let args = [within, NOWHERE, within, NOWHERE, is(flags)];
            calls.ask(Renameat2, &args, I);
        }
        // The first path is read and its way is found before the second is read.
        for (old_dir, old, new_dir, new, want) in [
            (within, NOWHERE, is(CLOSED), x, F),
            (is(CLOSED), f, within, NOWHERE, B),
            (within, f, within, NOWHERE, F),
            (within, f, is(CLOSED), NOWHERE, F),
            (within, f, is(CLOSED), x, B),
        ] {
            calls.ask(Renameat, &[old_dir, old, new_dir, new], want);
        }
        let mkdir = |calls: &mut Self, name: Arg, want: i64| {
            calls.ask(Mkdirat, &[within, name, private], want);
        };
        // Of a file in another directory the kind comes first, and then the mode of the
        // directory that would move.
        let (shut, in_e) = (path(&mut calls, "shut"), path(&mut calls, "e/f"));
        calls.ask(Openat, &[within, in_e, create, is(0o600)], NEXT as i64);
        calls.ask(Close, &[next], 0);
        calls.ask(Renameat, &[within, shut, within, in_e], T);
        calls.ask(Unlinkat, &[within, in_e, is(0)], 0);
        // What moves, and what it replaces. `shut` was in the place of `d`.
        mkdir(&mut calls, d, 0);
        calls.ask(Renameat2, &[within, f, within, x, is(KEEP)], 0);
        calls.ask(Faccessat, &[within, f, is(0)], N);
        calls.ask(Renameat, &[within, x, within, f, is(8)], 0);
        calls.ask(Renameat, &[within, g, within, f], 0);
        calls.ask(Faccessat, &[within, g, is(0)], N);
        calls.ask(Openat, &[within, f, is(O_RDONLY)], NEXT as i64);
        calls.ask(Lseek, &[next, is(0), is(SEEK_END)], 4);
        calls.ask(Close, &[next], 0);
        for (old, new) in [("e/x", "d/x"), ("d/x/", "e/x/"), ("e", "d"), ("d", "e")] {
            let (old, new) = (path(&mut calls, old), path(&mut calls, new));
            calls.ask(Renameat, &[within, old, within, new], 0);
        }
        let in_e = path(&mut calls, "e/x");
        calls.ask(Faccessat, &[within, in_e, is(ALL)], 0);

        // A file stays as it is for whoever has it open, whatever is made of its
        // name, once by removing it and once by replacing it.
        let heard = calls.room(8, &DIGITS[..4]);
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        for replaced in [false, true] {
            calls.ask(Openat, &[within, x, make, is(0o600)], NEXT as i64);
            calls.ask(Write, &[next, digits, is(4)], 4);
            if replaced {
                calls.ask(Renameat, &[within, f, within, x], 0);
            } else {
                calls.ask(Unlinkat, &[within, x, is(0)], 0);
                calls.ask(Faccessat, &[within, x, is(0)], N);
                calls.ask(Openat, &[within, x, make, is(0o600)], AFTER as i64);
                calls.ask(Lseek, &[after, is(0), is(SEEK_END)], 0);
                calls.ask(Close, &[after], 0);
                calls.ask(Unlinkat, &[within, x, is(0)], 0);
            }
            calls.ask(Pread64, &[next, heard, is(4), is(0)], 4);
            calls.ask(Write, &[next, digits, is(3)], 3);
            calls.ask(Lseek, &[next, is(0), is(SEEK_END)], 7);
            calls.ask(Fchmod, &[next, is(0o400)], 0);
            for (bit, want) in [(R_OK, 0), (W_OK, A)] {
                let args = [next, empty, is(bit), is(AT_EMPTY_PATH)];
                calls.ask(Faccessat2, &args, want);
            }
            calls.ask(Close, &[next], 0);
        }
        calls.ask(Faccessat, &[within, x, is(READ_AND_WRITE)], 0);

        // The calls that take no directory.
        if isa == TargetIsa::X86_64 {
            let mut full = |name: &str| calls.put(format!("{dir}/names/{name}\0").as_bytes());
            let (o, p) = (full("o"), full("p"));
            for (call, args, want) in [
                (Mkdir, [o, is(0o500)], 0),
                (Mkdir, [o, private], E),
                (Access, [o, is(R_OK | X_OK)], 0),
                (Access, [o, is(W_OK)], A),
                (Access, [o, is(ALL + 1)], I),
                (Chmod, [o, private], 0),
                (Access, [o, is(ALL)], 0),
                (Rename, [o, p], 0),
                (Rename, [o, p], N),
                (Unlink, [p, is(0)], D),
                (Rmdir, [p, is(0)], 0),
                (Rmdir, [p, is(0)], N),
                (Unlink, [p, is(0)], N),
                (Mkdir, [NOWHERE, private], F),
                (Rmdir, [NOWHERE, is(0)], F),
                (Unlink, [NOWHERE, is(0)], F),
                (Access, [NOWHERE, is(0)], F),
                (Chmod, [NOWHERE, is(0)], F),
                (Rename, [NOWHERE, NOWHERE], F),
            ] {
                calls.ask(call, &args, want);
            }
        }

        for name in ["shut", "dark"] {
            let name = path(&mut calls, name);
            calls.ask(Fchmodat, &[within, name, private], 0);
        }
        for name in ["x", "shut/f", "dark/f"] {
            let name = path(&mut calls, name);
            calls.ask(Unlinkat, &[within, name, is(0)], 0);
        }
        for name in ["shut/empty", "shut", "dark", "e/x", "e/"] {
            let name = path(&mut calls, name);
            calls.ask(Unlinkat, &[within, name, rmdir], 0);
        }
        calls.ask(Unlinkat, &[top, names, rmdir], 0);
        for fd in [within, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// The same where nothing can be written. `file` is there in the directory `fixed`,
    /// whose file system takes no changes, and nobody may write or execute it. `dir` is a
    /// directory of the user on another one. Nothing is called `none` in either.
    pub fn fixed_names(isa: TargetIsa, dir: &str, fixed: &str, file: &str) -> Self {
        const A: i64 = -EACCES;
        const N: i64 = -ENOENT;
        const R: i64 = -EROFS;
        const X: i64 = -EXDEV;
        const EVERY: u64 = R_OK | W_OK | X_OK;
        use Syscall::{
            Faccessat, Fchmodat, Linkat, Mkdirat, Openat, Renameat, Renameat2, Symlinkat, Truncate,
            Unlinkat, Utimensat,
        };
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (none, other) = (path(&format!("{fixed}/none")), path(&format!("{dir}/none")));
        let (file, fixed) = (path(&format!("{fixed}/{file}")), path(fixed));
        let set = calls.two_times([(1, 2), (3, 4)]);

        let here = is(i64::from(AT_FDCWD) as u64);
        let rmdir = is(AT_REMOVEDIR);
        // What is there is found before the file system is asked, but only by a call that
        // makes a name.
        for (name, want) in [(file, -EEXIST), (none, R)] {
            calls.ask(Mkdirat, &[here, name, is(0o700)], want);
            calls.ask(Symlinkat, &[other, here, name], want);
            // Not even a directory is refused a second name before that.
            for from in [file, fixed] {
                calls.ask(Linkat, &[here, from, here, name, is(0)], want);
            }
        }
        for (from, want) in [(file, X), (fixed, X), (none, N)] {
            calls.ask(Linkat, &[here, from, here, other, is(0)], want);
        }
        for name in [file, none] {
            calls.ask(Unlinkat, &[here, name, is(0)], R);
            calls.ask(Unlinkat, &[here, name, rmdir], R);
            for flags in [0, RENAME_NOREPLACE] {
                let args = [here, name, here, file, is(flags)];
                calls.ask(Renameat2, &args, R);
            }
            calls.ask(Renameat, &[here, name, here, none], R);
            // From one file system to another, whether anything is there or not.
            calls.ask(Renameat, &[here, name, here, other], X);
            calls.ask(Renameat, &[here, other, here, name], X);
        }
        for (name, mode, want) in [
            (file, 0, 0),
            (file, R_OK, 0),
            (file, X_OK, A),
            (file, W_OK, R),
            (file, EVERY, R),
            (fixed, W_OK, R),
            (none, W_OK, N),
        ] {
            calls.ask(Faccessat, &[here, name, is(mode)], want);
        }
        for (name, want) in [(file, R), (fixed, R), (none, N)] {
            calls.ask(Fchmodat, &[here, name, is(0o600)], want);
            calls.ask(Utimensat, &[here, name, NULL, NULL], want);
            calls.ask(Utimensat, &[here, name, set, NULL], want);
        }
        // It cannot change, and that comes before the right to write it.
        for (name, size, want) in [
            (file, 0, R),
            (file, u64::MAX, -EINVAL),
            (fixed, 0, -EISDIR),
            (none, 0, N),
        ] {
            calls.ask(Truncate, &[name, is(size)], want);
        }
        let make = is(O_RDWR | O_CREAT);
        calls.ask(Openat, &[here, file, is(O_RDWR)], R);
        calls.ask(Openat, &[here, none, make, is(0o600)], R);
        calls.ask(Openat, &[here, none, is(directory)], N);
        calls
    }

    /// The same of what every Linux has beside its disks, by an ordinary user, whose
    /// directory `dir` is on none of these. Nothing is called `none` anywhere.
    /// The caller can make and remove names in `/dev/shm`.
    pub fn names_elsewhere(dir: &str) -> Self {
        use Syscall::{
            Chdir, Faccessat2, Getcwd, Linkat, Mkdirat, Openat, Renameat, Symlinkat, Truncate,
            Unlinkat,
        };
        let is = Arg::Is;
        let devices_now = b"/dev\0";
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let own = path(&format!("{dir}/none"));
        let (null, devices) = (path("/dev/null"), path("/dev"));
        // No file is made in any of these. That its directory is missing comes first,
        // and then that the name can only be a directory's.
        let made = [
            ("/dev/none", -EACCES),
            ("/sys/none", -EACCES),
            ("/proc/none", -ENOENT),
            ("/dev/none/", -EISDIR),
            ("/dev/shm/none/", -EISDIR),
            ("/proc/none/", -EISDIR),
            ("/none/", -EISDIR),
            ("/dev/none/x", -ENOENT),
            ("/dev/shm/none/x", -ENOENT),
            ("/none/x", -ENOENT),
            ("/none/x/", -ENOENT),
            ("/dev/null/x", -ENOTDIR),
        ]
        .map(|(name, want)| (path(name), want));
        let others = ["/dev/none", "/dev/shm/none", "/proc/none"].map(&mut path);
        let [dev, shm, _] = others;
        let links = ["/proc/self", "/proc/self/exe"].map(&mut path);

        let here = is(i64::from(AT_FDCWD) as u64);
        for other in others {
            calls.ask(Renameat, &[here, own, here, other], -EXDEV);
            calls.ask(Renameat, &[here, other, here, own], -EXDEV);
        }
        calls.ask(Renameat, &[here, dev, here, shm], -EXDEV);
        calls.ask(Mkdirat, &[here, dev, is(0o700)], -EACCES);
        // That a name is taken comes before that nobody may make one there.
        for name in [null, devices] {
            calls.ask(Mkdirat, &[here, name, is(0o700)], -EEXIST);
            calls.ask(Symlinkat, &[own, here, name], -EEXIST);
            calls.ask(Linkat, &[here, null, here, name, is(0)], -EEXIST);
        }
        calls.ask(Unlinkat, &[here, shm, is(0)], -ENOENT);
        for (name, want) in made {
            for flags in [O_CREAT, O_RDWR | O_CREAT | O_EXCL] {
                calls.ask(Openat, &[here, name, is(flags), is(0o600)], want);
            }
        }
        // Everybody may do everything with a link itself, whatever it leads to.
        for link in links {
            for mode in [W_OK, R_OK | W_OK | X_OK] {
                let itself = [here, link, is(mode), is(AT_SYMLINK_NOFOLLOW)];
                calls.ask(Faccessat2, &itself, 0);
            }
        }
        // A device has no size to change, and is no directory to work in.
        for (name, truncate, chdir) in [
            (null, -EINVAL, -ENOTDIR),
            (devices, -EISDIR, 0),
            (dev, -ENOENT, -ENOENT),
        ] {
            calls.ask(Truncate, &[name, is(0)], truncate);
            calls.ask(Chdir, &[name], chdir);
        }
        let len = devices_now.len() as u64;
        let room = calls.room(devices_now.len(), devices_now);
        calls.ask(Getcwd, &[room, is(len)], len as i64);
        calls
    }

    /// The same of names that are symbolic links, which are those of [`Self::links`].
    /// They are all there afterwards.
    pub fn names_of_links(dir: &str) -> Self {
        const E: i64 = -EEXIST;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const EVERY: u64 = R_OK | W_OK | X_OK;
        use Syscall::{Faccessat, Faccessat2, Fchmodat, Mkdirat, Renameat, Renameat2, Unlinkat};
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{dir}/{name}\0").as_bytes());
        let (one, none) = (path("to-one"), path("to-none"));
        let (one_slash, none_slash) = (path("to-one/"), path("to-none/"));
        let (to_dir, dir_slash) = (path("to-dir"), path("to-dir/"));
        let (in_one, in_none) = (path("to-one/x"), path("to-none/x"));
        let (none_by_dir, x_by_dir) = (path("to-dir/to-none"), path("to-dir/x"));
        let (x, x_slash) = (path("x"), path("x/"));

        let here = is(i64::from(AT_FDCWD) as u64);
        let (private, rmdir) = (is(0o700), is(AT_REMOVEDIR));
        for (name, want) in [
            (none, E),
            (none_slash, E),
            (one, E),
            (one_slash, E),
            (dir_slash, E),
            (in_none, N),
            (in_one, T),
        ] {
            calls.ask(Mkdirat, &[here, name, private], want);
        }
        for name in [one_slash, dir_slash, none_slash] {
            calls.ask(Unlinkat, &[here, name, is(0)], T);
        }
        for name in [one, to_dir, dir_slash, none] {
            calls.ask(Unlinkat, &[here, name, rmdir], T);
        }
        for (name, want, itself) in [
            (one, 0, 0),
            (one_slash, T, T),
            (to_dir, 0, 0),
            (none, N, 0),
            (none_by_dir, N, 0),
            (in_none, N, N),
        ] {
            calls.ask(Faccessat, &[here, name, is(R_OK)], want);
            let args = [here, name, is(R_OK), is(AT_SYMLINK_NOFOLLOW)];
            calls.ask(Faccessat2, &args, itself);
        }
        let itself = [here, none, is(EVERY), is(AT_SYMLINK_NOFOLLOW)];
        calls.ask(Faccessat2, &itself, 0);
        calls.ask(Fchmodat, &[here, none, is(0o600)], N);
        for (old, new, flags, want) in [
            (dir_slash, x, 0, T),
            (one, x_slash, 0, T),
            (one, none, RENAME_NOREPLACE, E),
            (one, one, 0, 0),
        ] {
            calls.ask(Renameat2, &[here, old, here, new, is(flags)], want);
        }
        calls.ask(Renameat, &[here, none_by_dir, here, x_by_dir], 0);
        calls.ask(Faccessat2, &itself, N);
        calls.ask(Renameat, &[here, x, here, none], 0);
        calls.ask(Faccessat2, &itself, 0);
        // Both follow each link.
        for (name, truncate, chdir) in [
            (none, N, N),
            (in_one, T, T),
            (one_slash, T, T),
            (to_dir, -EISDIR, 0),
            (dir_slash, -EISDIR, 0),
        ] {
            calls.ask(Syscall::Truncate, &[name, is(0)], truncate);
            calls.ask(Syscall::Chdir, &[name], chdir);
        }
        calls.ask(Syscall::Chdir, &[one], T);
        let now = format!("{dir}\0");
        let room = calls.room(now.len(), now.as_bytes());
        let args = [room, is(now.len() as u64)];
        calls.ask(Syscall::Getcwd, &args, now.len() as i64);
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

    /// `readlink` of what is no symbolic link, and in which order it refuses. `dir` is as
    /// it was afterwards.
    pub fn no_links(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Openat, Readlink, Readlinkat, Unlinkat};
        const B: i64 = -EBADF;
        const E: i64 = -EINVAL;
        const F: i64 = -EFAULT;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, full) = (path(dir), path(&format!("{dir}/plain")));
        let (file, slash, within) = (path("plain"), path("plain/"), path("plain/x"));
        let (none, in_none) = (path("none"), path("none/x"));
        let (empty, here_dot, up, root) = (path(""), path("."), path(".."), path("/"));
        let room = calls.room(8, &[]);
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, open, closed) = (is(3), is(4), is(CLOSED));
        calls.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        calls.ask(Openat, &[top, file, make, is(0o600)], 4);

        for (fd, path, to, size, want) in [
            // The size is an `int`, and comes before the path.
            (closed, NOWHERE, room, 0, E),
            (closed, NOWHERE, room, HIGH, E),
            (closed, NOWHERE, room, 1 << 31, E),
            (closed, NOWHERE, room, u64::MAX, E),
            (top, none, room, HIGH | 8, N),
            // Then the path, and then what it starts from.
            (closed, NOWHERE, room, 8, F),
            (closed, NULL, room, 8, F),
            (closed, empty, room, 8, B),
            (closed, file, room, 8, B),
            (top, none, room, 8, N),
            (top, in_none, room, 8, N),
            (top, within, room, 8, T),
            (top, slash, room, 8, T),
            (open, file, room, 8, T),
            // No link needs no room.
            (top, file, NOWHERE, 8, E),
            (top, here_dot, room, 8, E),
            (top, up, room, 8, E),
            (closed, full, room, 8, E),
            (closed, root, room, 8, E),
            // Only a descriptor of a link needs no path.
            (top, empty, room, 8, N),
            (open, empty, room, 8, N),
            (here, empty, room, 8, N),
        ] {
            calls.ask(Readlinkat, &[fd, path, to, is(size)], want);
        }
        if isa == TargetIsa::X86_64 {
            for (path, size, want) in [(NOWHERE, 0, E), (NOWHERE, 8, F), (full, 8, E)] {
                calls.ask(Readlink, &[path, room, is(size)], want);
            }
        }
        calls.ask(Close, &[open], 0);
        calls.ask(Unlinkat, &[top, file, is(0)], 0);
        calls.ask(Close, &[top], 0);
        calls
    }

    /// `readlink` of symbolic links, which are those of [`Self::links`].
    pub fn texts_of_links(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Openat, Readlink, Readlinkat};
        const E: i64 = -EINVAL;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, full) = (path(dir), path(&format!("{dir}/to-one")));
        let (one, to_dir, none) = (path("to-one"), path("to-dir"), path("to-none"));
        let (one_slash, dir_slash) = (path("to-one/"), path("to-dir/"));
        let (none_slash, beneath) = (path("to-none/"), path("to-dir/to-one"));
        let empty = path("");
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, nofollow) = open_bits(isa);
        let (top, link, file) = (is(3), is(4), is(5));
        calls.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        calls.ask(Openat, &[top, one, is(O_PATH | nofollow)], 4);
        calls.ask(Openat, &[top, one, is(O_PATH)], 5);

        // As much as there is room for, and no NUL after it.
        for (fd, path, size, text) in [
            (top, one, 8, "one"),
            (top, one, 3, "one"),
            (top, one, 2, "on"),
            (top, one, HIGH | 1, "o"),
            (top, to_dir, 8, "."),
            (top, none, 8, "none"),
            (top, beneath, 8, "one"),
            (is(CLOSED), full, 8, "one"),
            (link, empty, 8, "one"),
        ] {
            let room = calls.room(8, text.as_bytes());
            calls.ask(Readlinkat, &[fd, path, room, is(size)], text.len() as i64);
        }
        for (fd, path, want) in [
            (top, one, -EFAULT),
            (top, one_slash, T),
            (top, dir_slash, E),
            (top, none_slash, N),
            (link, one, T),
            (file, empty, N),
        ] {
            calls.ask(Readlinkat, &[fd, path, NOWHERE, is(8)], want);
        }
        if isa == TargetIsa::X86_64 {
            let room = calls.room(8, b"one");
            calls.ask(Readlink, &[full, room, is(8)], 3);
        }
        for fd in [file, link, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// Make symbolic links and second names (`fos-4l01l`), and what is refused, in its
    /// order. `dir` is a directory of the user with nothing in it that has one of the names
    /// here, before or afterwards. It is not in the file system of `/proc`.
    pub fn new_links(isa: TargetIsa, dir: &str) -> Self {
        const A: i64 = -EACCES;
        const B: i64 = -EBADF;
        const E: i64 = -EEXIST;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const L: i64 = -ELOOP;
        const N: i64 = -ENOENT;
        const P: i64 = -EPERM;
        const T: i64 = -ENOTDIR;
        const X: i64 = -EXDEV;
        const FOLLOW: u64 = AT_SYMLINK_FOLLOW;
        use Syscall::{
            Close, Fchmodat, Flock, Fstat, Link, Linkat, Lseek, Mkdirat, Newfstatat, Openat, Pipe2,
            Pread64, Pwrite64, Readlinkat, Renameat, Symlink, Symlinkat, Umask, Unlinkat, Write,
        };
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let places = StatPlaces::of(isa);
        let len = places.len as usize;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let whole = path(dir);
        let [empty, dot, up, root] = ["", ".", "..", "/"].map(&mut path);
        let [file, sub, shut, new, second] =
            ["file", "sub", "shut", "new", "second"].map(&mut path);
        let [to_file, to_sub, to_none, around] =
            ["to-file", "to-sub", "to-none", "loop"].map(&mut path);
        let [none, sub_dot, none_dot] = ["none", "sub/.", "none/."].map(&mut path);
        let [file_slash, sub_slash, new_slash] = ["file/", "sub/", "new/"].map(&mut path);
        let [to_file_slash, to_sub_slash, to_none_slash] =
            ["to-file/", "to-sub/", "to-none/"].map(&mut path);
        let [in_none, in_file, in_loop, in_shut] =
            ["none/new", "file/new", "loop/new", "shut/new"].map(&mut path);
        let [in_sub, by_link] = ["sub/in", "to-sub/in"].map(&mut path);

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, open, closed) = (is(3), is(4), is(CLOSED));
        let (rmdir, nofollow) = (is(AT_REMOVEDIR), is(AT_SYMLINK_NOFOLLOW));
        calls.ask(Openat, &[here, whole, is(directory)], 3);
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        calls.ask(Openat, &[top, file, make, is(0o600)], 4);
        let digits = calls.put(DIGITS);
        calls.ask(Write, &[open, digits, is(4)], 4);
        calls.ask(Mkdirat, &[top, sub, is(0o700)], 0);
        calls.ask(Mkdirat, &[top, shut, is(0o500)], 0);

        // No umask takes a permission from a link. It is as long as what it says.
        let is_link = |calls: &mut Self, name: Arg, says: &str, links: u32| {
            let bytes = says.len();
            let room = calls.room(bytes + 1, says.as_bytes());
            let args = [top, name, room, is(bytes as u64 + 1)];
            calls.ask(Readlinkat, &args, bytes as i64);
            let place = calls.next();
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Newfstatat, &[top, name, room, nofollow], 0);
            let mode = Fill::Bits(u64::MAX, S_IFLNK | 0o777, 4);
            calls.holds(place + places.mode, mode);
            let size = Fill::Bits(u64::MAX, bytes as u64, 8);
            calls.holds(place + places.size, size);
            let links = Fill::Bits(u64::MAX, links.into(), places.links.1);
            calls.holds(place + places.links.0, links);
        };
        calls.ask_for(Umask, &[is(0o077)], Want::Any);
        for (says, name) in [
            (file, to_file),
            (sub, to_sub),
            (none, to_none),
            (around, around),
        ] {
            calls.ask(Symlinkat, &[says, top, name], 0);
        }
        for (name, says) in [
            (to_file, "file"),
            (to_sub, "sub"),
            (to_none, "none"),
            (around, "loop"),
        ] {
            is_link(&mut calls, name, says, 1);
        }
        calls.ask(Umask, &[is(0o022)], 0o077);
        // What it says is kept as it is, however long. The longest that an ext4 inode has
        // room for itself has 59 bytes.
        for says in [
            "a//b/./../",
            &"x".repeat(59),
            &"x".repeat(60),
            &"y".repeat(200),
        ] {
            let text = calls.put(format!("{says}\0").as_bytes());
            calls.ask(Symlinkat, &[text, top, new], 0);
            is_link(&mut calls, new, says, 1);
            calls.ask(Unlinkat, &[top, new, is(0)], 0);
        }

        for (says, fd, name, want) in [
            // What it is to say comes before where it is to be.
            (NOWHERE, closed, NOWHERE, F),
            (NOWHERE, closed, empty, F),
            (NULL, top, new, F),
            (empty, closed, NOWHERE, N),
            (empty, top, file, N),
            (file, closed, NOWHERE, F),
            (file, closed, empty, N),
            (file, closed, new, B),
            (file, open, new, T),
            (file, top, new_slash, N),
            (file, top, in_none, N),
            (file, top, none_dot, N),
            (file, top, in_file, T),
            (file, top, in_loop, L),
            (file, top, in_shut, A),
            // What is there already stays, and nobody follows it.
            (file, top, file, E),
            (file, top, file_slash, E),
            (file, top, sub, E),
            (file, top, sub_slash, E),
            (file, top, sub_dot, E),
            (file, top, to_none, E),
            (file, top, to_none_slash, E),
            (file, top, to_sub_slash, E),
            (file, top, dot, E),
            (file, top, up, E),
            (file, top, root, E),
        ] {
            calls.ask(Symlinkat, &[says, fd, name], want);
        }
        // Through a link to the directory that it is in.
        calls.ask(Symlinkat, &[file, is(HIGH | 3), by_link], 0);
        is_link(&mut calls, in_sub, "file", 1);
        calls.ask(Unlinkat, &[top, by_link, is(0)], 0);

        for ((from, old), (to, name), flags, want) in [
            ((closed, NOWHERE), (closed, NOWHERE), 1, I),
            ((top, file), (top, new), AT_SYMLINK_NOFOLLOW, I),
            // The old path comes before the new one.
            ((closed, NOWHERE), (closed, NOWHERE), 0, F),
            ((closed, empty), (closed, NOWHERE), 0, N),
            ((closed, file), (closed, NOWHERE), 0, B),
            ((open, file), (closed, NOWHERE), 0, T),
            ((top, none), (closed, NOWHERE), 0, N),
            ((top, in_none), (closed, NOWHERE), 0, N),
            ((top, file_slash), (closed, NOWHERE), 0, T),
            ((top, to_file_slash), (closed, NOWHERE), 0, T),
            ((top, to_none), (closed, NOWHERE), FOLLOW, N),
            ((top, around), (closed, NOWHERE), FOLLOW, L),
            ((top, file), (closed, NOWHERE), 0, F),
            ((top, file), (closed, empty), 0, N),
            ((top, file), (closed, new), 0, B),
            ((top, file), (open, new), 0, T),
            ((top, file), (top, new_slash), 0, N),
            ((top, file), (top, in_none), 0, N),
            ((top, file), (top, in_file), 0, T),
            ((top, file), (top, in_loop), 0, L),
            ((top, file), (top, in_shut), 0, A),
            // Whatever is there already, also that is not looked at.
            ((top, file), (top, file), 0, E),
            ((top, file), (top, sub_slash), 0, E),
            ((top, file), (top, to_none), 0, E),
            ((top, file), (top, to_none_slash), 0, E),
            ((top, file), (top, dot), 0, E),
            ((top, sub), (top, root), 0, E),
            ((top, sub), (top, file), 0, E),
            // Only then that a directory has one name.
            ((top, sub), (top, new_slash), 0, N),
            ((top, sub), (top, in_shut), 0, A),
            ((top, sub), (top, new), 0, P),
            ((top, dot), (top, new), 0, P),
            ((top, to_sub), (top, new), FOLLOW, P),
            ((top, to_sub_slash), (top, new), 0, P),
            ((top, empty), (top, new), AT_EMPTY_PATH, P),
            ((closed, empty), (top, new), AT_EMPTY_PATH, B),
            ((open, empty), (top, new), 0, N),
        ] {
            let args = [from, old, to, name, is(flags)];
            calls.ask(Linkat, &args, want);
        }

        // One file, whichever name it is asked by, and it says how many it has.
        let has_names = |calls: &mut Self, name: Arg, links: u64| {
            let place = calls.next();
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Fstat, &[open, room], 0);
            let links = Fill::Bits(u64::MAX, links, places.links.1);
            calls.holds(place + places.links.0, links);
            let same = calls.room_for(len, Fill::As(place, len));
            calls.ask(Newfstatat, &[top, name, same, is(0)], 0);
        };
        has_names(&mut calls, file, 1);
        calls.ask(Linkat, &[top, file, top, second, is(HIGH)], 0);
        has_names(&mut calls, second, 2);
        calls.ask(Linkat, &[top, to_file, top, by_link, is(FOLLOW)], 0);
        has_names(&mut calls, in_sub, 3);
        // An open file needs no path to get one more.
        let of_open = [open, empty, top, new, is(AT_EMPTY_PATH)];
        calls.ask(Linkat, &of_open, 0);
        has_names(&mut calls, new, 4);
        calls.ask(Unlinkat, &[top, new, is(0)], 0);
        calls.ask(Write, &[open, digits, is(2)], 2);
        // The first name goes, and the file stays.
        calls.ask(Unlinkat, &[top, file, is(0)], 0);
        has_names(&mut calls, second, 2);
        calls.ask(Fchmodat, &[top, second, is(0o640)], 0);
        has_names(&mut calls, in_sub, 2);
        // What is locked by one name is locked by the other, and so are the bytes the same.
        for (name, fd, want) in [(second, 5, 0), (in_sub, 6, -EAGAIN)] {
            calls.ask(Openat, &[top, name, is(O_RDWR)], fd);
            calls.ask(Flock, &[is(fd as u64), is(LOCK_EX | LOCK_NB)], want);
        }
        calls.ask(Pwrite64, &[is(5), digits, is(1), is(5)], 1);
        let heard = calls.room(8, b"012300");
        calls.ask(Pread64, &[is(6), heard, is(8), is(0)], 6);
        calls.ask(Close, &[is(5)], 0);
        calls.ask(Flock, &[is(6), is(LOCK_EX | LOCK_NB)], 0);
        calls.ask(Pwrite64, &[is(6), digits, is(2), is(4)], 2);
        calls.ask(Close, &[is(6)], 0);
        // Two names of one file both stay if one is renamed to the other.
        calls.ask(Renameat, &[top, second, top, in_sub], 0);
        has_names(&mut calls, second, 2);
        calls.ask(Renameat, &[top, in_sub, top, file], 0);
        has_names(&mut calls, file, 2);
        calls.ask(Unlinkat, &[top, second, is(0)], 0);
        has_names(&mut calls, file, 1);
        calls.ask(Unlinkat, &[top, file, is(0)], 0);
        let heard = calls.room(8, b"012301");
        calls.ask(Pread64, &[open, heard, is(8), is(0)], 6);
        calls.ask(Lseek, &[open, is(0), is(SEEK_END)], 6);
        // With its last name it lost the way back. That comes after everything about the place.
        calls.ask(Linkat, &of_open, N);
        let at_name = |fd: u64, name| [is(fd), empty, top, name, is(AT_EMPTY_PATH)];
        for (name, want) in [(sub, E), (to_none, E), (in_shut, A)] {
            calls.ask(Linkat, &at_name(4, name), want);
        }
        // A pipe is in no directory, and it gets into none.
        let ends = [5u32, 6].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Pipe2, &[pair, is(0)], 0);
        for (name, want) in [(sub, E), (new_slash, N), (new, X), (in_shut, X)] {
            calls.ask(Linkat, &at_name(5, name), want);
            calls.ask(Linkat, &at_name(6, name), want);
        }
        for fd in [5, 6] {
            calls.ask(Close, &[is(fd)], 0);
        }

        // A link is a file as well, which can have two names.
        calls.ask(Linkat, &[top, to_file, top, second, is(0)], 0);
        for name in [to_file, second] {
            is_link(&mut calls, name, "file", 2);
        }
        calls.ask(Linkat, &[top, around, top, new, is(0)], 0);
        is_link(&mut calls, new, "loop", 2);
        for name in [new, second] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        is_link(&mut calls, to_file, "file", 1);

        // The calls without a descriptor, which one architecture has.
        if isa == TargetIsa::X86_64 {
            let mut full = |name: &str| calls.put(format!("{dir}/{name}\0").as_bytes());
            let (to_file, second, new) = (full("to-file"), full("second"), full("new"));
            calls.ask(Symlink, &[none, new], 0);
            calls.ask(Symlink, &[none, new], E);
            calls.ask(Link, &[to_file, second], 0);
            calls.ask(Link, &[to_file, second], E);
            for (name, says, links) in [(new, "none", 1), (second, "file", 2)] {
                is_link(&mut calls, name, says, links);
                calls.ask(Unlinkat, &[top, name, is(0)], 0);
            }
        }
        for name in [to_file, to_sub, to_none, around] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        for name in [sub, shut] {
            calls.ask(Unlinkat, &[top, name, rmdir], 0);
        }
        for fd in [open, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// The way that a path takes through directories and links (`fos-4l01l`). `dir` is as in
    /// [`Self::new_links`], and its own path has neither a link nor `..` in it.
    pub fn ways_through_links(isa: TargetIsa, dir: &str) -> Self {
        const A: i64 = -EACCES;
        const D: i64 = -EISDIR;
        const E: i64 = -EEXIST;
        const L: i64 = -ELOOP;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const NEXT: i64 = 4;
        use Syscall::{
            Chdir, Close, Fchdir, Fchmodat, Getcwd, Mkdirat, Openat, Readlinkat, Renameat,
            Symlinkat, Unlinkat,
        };
        let (directory, nofollow) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = |calls: &mut Self, name: &str| calls.put(format!("{name}\0").as_bytes());
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, next, rmdir) = (is(3), is(NEXT as u64), is(AT_REMOVEDIR));
        let create = O_WRONLY | O_CREAT | O_EXCL;
        // Where a path leads, or why it leads nowhere.
        let leads = |calls: &mut Self, name: &str, flags: u64, want: i64| {
            let name = path(calls, name);
            let args = [top, name, is(flags), is(0o600)];
            calls.ask(Openat, &args, want);
            if want == NEXT {
                calls.ask(Close, &[next], 0);
            }
        };
        let comes_to = |calls: &mut Self, name: &str, place: &str| {
            let name = path(calls, name);
            calls.ask(Chdir, &[name], 0);
            let text = format!("{place}\0");
            let room = calls.room(text.len(), text.as_bytes());
            let args = [room, is(text.len() as u64)];
            calls.ask(Getcwd, &args, text.len() as i64);
            calls.ask(Fchdir, &[top], 0);
        };

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let whole = path(&mut calls, dir);
        calls.ask(Openat, &[here, whole, is(directory)], 3);
        calls.ask(Fchdir, &[top], 0);
        let dirs = ["d", "d/e", "s", "s/t"].map(|name| path(&mut calls, name));
        for name in dirs {
            calls.ask(Mkdirat, &[top, name, is(0o700)], 0);
        }
        let files = ["d/in", "s/t/x"].map(|name| path(&mut calls, name));
        for name in files {
            calls.ask(Openat, &[top, name, is(create), is(0o600)], NEXT);
            calls.ask(Close, &[next], 0);
        }
        // Each of the last four goes twice through the one before it. So they take 3, 7, 15
        // and 31 links.
        let absolute = format!("{dir}/d");
        let links = [
            ("d/beside", "in"),
            ("d/e/above", "../beside"),
            ("to-d", "d"),
            ("to-e", "to-d//e/./"),
            ("to-in", "d/in/"),
            ("to-x", "s/t/x"),
            ("to-new", "to-d/new"),
            ("to-gone", "none/new"),
            ("whole", absolute.as_str()),
            ("root", "/"),
            ("around", "to-d/../around"),
            ("a0", "d"),
            ("a1", "a0/../a0"),
            ("a2", "a1/../a1"),
            ("a3", "a2/../a2"),
            ("a4", "a3/../a3"),
        ];
        let links = links.map(|(name, says)| {
            let (says, name) = (path(&mut calls, says), path(&mut calls, name));
            calls.ask(Symlinkat, &[says, top, name], 0);
            name
        });

        // What a link says starts from the directory that the link is in.
        for name in [
            "d/beside",
            "d/e/above",
            "to-e/above",
            "to-e/../in",
            "whole/beside",
            "to-d/e/../../to-e/above",
        ] {
            leads(&mut calls, name, O_RDONLY, NEXT);
        }
        comes_to(&mut calls, "to-e", &format!("{dir}/d/e"));
        // The one above is that of the directory, not of the link to it.
        comes_to(&mut calls, "to-e/..", &format!("{dir}/d"));
        comes_to(&mut calls, "whole/..", dir);
        comes_to(&mut calls, "root", "/");
        for name in ["/", "/..", "/../..", "root/../.."] {
            comes_to(&mut calls, name, "/");
        }
        comes_to(&mut calls, &format!("/../..{dir}/./d//e/.."), &absolute);
        comes_to(&mut calls, &format!("root/..{dir}/to-d"), &absolute);

        for (name, flags, want) in [
            // The slash of a link counts as well.
            ("to-in", O_RDONLY, T),
            ("to-in", O_PATH, T),
            ("to-in", O_WRONLY | O_CREAT, D),
            ("to-in", O_PATH | nofollow, NEXT),
            ("to-e", O_WRONLY | O_CREAT, D),
            ("d/beside/", O_RDONLY, T),
            ("d/beside/.", O_RDONLY, T),
            ("d/beside/..", O_RDONLY, T),
            ("d/in/../in", O_RDONLY, T),
            ("to-gone/../d/in", O_RDONLY, N),
            ("none/../d/in", O_RDONLY, N),
            ("around", O_RDONLY, L),
            ("around/../d/in", O_RDONLY, L),
            ("around", O_RDONLY | O_CREAT, L),
            // It is only about the last name.
            ("to-d/in", nofollow, NEXT),
            ("whole/beside", nofollow, L),
            // Forty links are the most, wherever in the path they are.
            ("a4/../a2/../a0/../a0/in", O_RDONLY, NEXT),
            ("a4/../a2/../a0/../a0", directory, NEXT),
            ("a4/../a2/../a0/../d/beside", O_RDONLY, NEXT),
            ("a4/../a2/../a0/../a0/beside", O_RDONLY, L),
            ("a4/../a2/../a0/../a0/beside", O_PATH | nofollow, NEXT),
            ("a0/../a4/../a2/../a0/../a0/in", O_RDONLY, L),
            ("a4/../a4", directory, L),
            // A file is made where the link says.
            ("to-gone", O_WRONLY | O_CREAT, N),
            ("to-new", O_RDONLY, N),
            ("to-new", create, E),
            ("d/new", O_RDONLY, N),
            ("to-new", O_WRONLY | O_CREAT, NEXT),
            ("d/new", O_RDONLY, NEXT),
            ("to-new", O_RDONLY, NEXT),
        ] {
            leads(&mut calls, name, flags, want);
        }

        // Every directory on the way has to be searched, also only to go back.
        let [_, _, outer, inner] = dirs;
        for (shut, opens) in [(outer, A), (inner, NEXT)] {
            calls.ask(Fchmodat, &[top, shut, is(0o600)], 0);
            for (name, want) in [
                ("s/t/x", A),
                ("to-x", A),
                ("s/t", opens),
                ("s/t/..", A),
                ("s/none", if opens == A { A } else { N }),
                ("s/../d/in", opens),
                ("s/.", opens),
                ("s/t/", opens),
                ("s/t/.", A),
                ("s/", NEXT),
            ] {
                leads(&mut calls, name, O_PATH, want);
            }
            calls.ask(Fchmodat, &[top, shut, is(0o700)], 0);
        }
        leads(&mut calls, "to-x", O_RDONLY, NEXT);

        // A link leads to whatever has the name by then.
        let (new, moved) = (path(&mut calls, "d/new"), path(&mut calls, "moved"));
        calls.ask(Renameat, &[top, new, top, moved], 0);
        leads(&mut calls, "to-new", O_RDONLY, N);
        let [in_d, _] = files;
        calls.ask(Renameat, &[top, moved, top, in_d], 0);
        leads(&mut calls, "whole/beside", O_RDONLY, NEXT);
        // The calls that read a link go through those before it.
        let by_links = path(&mut calls, "whole/../to-d/beside");
        let room = calls.room(8, b"in");
        calls.ask(Readlinkat, &[top, by_links, room, is(8)], 2);

        for name in links.into_iter().chain(files) {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        for name in dirs.into_iter().rev() {
            calls.ask(Unlinkat, &[top, name, rmdir], 0);
        }
        calls.ask(Close, &[top], 0);
        calls
    }

    /// A symbolic link that is opened itself, with `O_PATH` and `O_NOFOLLOW`, and what is left
    /// of it once its name is another or gone (`fos-4l01l`). `dir` is as in
    /// [`Self::new_links`].
    pub fn open_links(isa: TargetIsa, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const L: i64 = -ELOOP;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        use Syscall::{
            Close, Dup, Fchdir, Fchmod, Fcntl, Fstat, Ftruncate, Linkat, Lseek, Mkdirat, Openat,
            Read, Readlinkat, Renameat, Symlinkat, Unlinkat,
        };
        let (directory, nofollow) = open_bits(isa);
        let is = Arg::Is;
        let places = StatPlaces::of(isa);
        let len = places.len as usize;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (whole, empty) = (path(dir), path(""));
        let [says, other, link, slash] = ["none", "other", "link", "link/"].map(&mut path);
        let [second, moved, new] = ["second", "moved", "new"].map(&mut path);

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, open, copy, by_empty) = (is(3), is(4), is(5), is(AT_EMPTY_PATH));
        let itself = O_PATH | nofollow;
        calls.ask(Openat, &[here, whole, is(directory)], 3);
        calls.ask(Symlinkat, &[says, top, link], 0);
        for (name, flags, want) in [
            (link, nofollow, L),
            (link, itself | directory, T),
            (slash, itself, N),
            // With `O_PATH` most of the other flags do not count.
            (link, itself | O_CREAT | O_EXCL | O_TRUNC | O_RDWR, 4),
        ] {
            calls.ask(Openat, &[top, name, is(flags), is(0o600)], want);
        }
        calls.ask(Fcntl, &[open, is(F_GETFL)], itself as i64);
        let text = |calls: &mut Self, fd: Arg| {
            let room = calls.room(8, b"none");
            calls.ask(Readlinkat, &[fd, empty, room, is(8)], 4);
        };
        let has_names = |calls: &mut Self, fd: Arg, links: u64| {
            let place = calls.next();
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Fstat, &[fd, room], 0);
            for (at, bits, bytes) in [
                (places.mode, S_IFLNK | 0o777, 4),
                (places.size, 4, 8),
                (places.links.0, links, places.links.1),
            ] {
                calls.holds(place + at, Fill::Bits(u64::MAX, bits, bytes));
            }
        };
        text(&mut calls, open);
        has_names(&mut calls, open, 1);
        // There is nothing in it and nothing beneath it.
        calls.ask(Read, &[open, NOWHERE, is(4)], B);
        calls.ask(Lseek, &[open, is(0), is(SEEK_SET)], B);
        calls.ask(Ftruncate, &[open, is(0)], B);
        calls.ask(Fchmod, &[open, is(0o600)], B);
        calls.ask(Fchdir, &[open], T);
        calls.ask(Openat, &[open, new, is(O_PATH)], T);
        calls.ask(Mkdirat, &[open, new, is(0o700)], T);

        // It is the link and not its name.
        calls.ask(Linkat, &[open, empty, top, second, by_empty], 0);
        has_names(&mut calls, open, 2);
        calls.ask(Renameat, &[top, link, top, moved], 0);
        calls.ask(Symlinkat, &[other, top, link], 0);
        text(&mut calls, open);
        calls.ask(Dup, &[open], 5);
        for (name, left) in [(moved, 1), (second, 0)] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
            has_names(&mut calls, copy, left);
            text(&mut calls, copy);
        }
        calls.ask(Linkat, &[open, empty, top, new, by_empty], N);
        let room = calls.room(8, b"other");
        calls.ask(Readlinkat, &[top, link, room, is(8)], 5);

        calls.ask(Unlinkat, &[top, link, is(0)], 0);
        for fd in [copy, open, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// Names and paths that are longer than any can be, and the longest that can (`fos-4l01l`).
    /// `dir` is as in [`Self::new_links`]. A link there can say `most_said` bytes, which are
    /// 4,095 on Linux.
    pub fn long_names(isa: TargetIsa, dir: &str, most_said: usize) -> Self {
        const A: i64 = -EACCES;
        const D: i64 = -EISDIR;
        const E: i64 = -EEXIST;
        const L: i64 = -ELOOP;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const X: i64 = -ENAMETOOLONG;
        const NEXT: i64 = 4;
        const MAKES: u64 = O_WRONLY | O_CREAT;
        use Syscall::{
            Chdir, Close, Faccessat, Fchmodat, Linkat, Mkdirat, Munmap, Openat, Pread64,
            Readlinkat, Renameat, Symlinkat, Unlinkat, Write,
        };
        let (directory, _) = open_bits(isa);
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        // One byte more than a name can have.
        let name = "n".repeat(TOO_LONG);
        let whole = path(dir);
        let [file, sub, shut, blind, gone] =
            ["file", "sub", "shut", "blind", "gone"].map(&mut path);
        let [around, says, new, none] = ["loop", "says", "new", "none"].map(&mut path);
        let long = path(&name);
        let [slash, beyond, in_sub, back, in_shut] =
            ["n/", "n/x", "sub/n", "sub/n/..", "shut/n"].map(|at| path(&at.replace('n', &name)));
        let [in_none, in_file, in_loop, in_blind] =
            ["none/", "file/", "loop/", "blind/"].map(|at| path(&format!("{at}{name}")));
        let all = path(&format!("{dir}/{name}"));
        // Names that Linux can give and not every embedding can.
        let free = "m".repeat(200);
        let [far, far_slash, far_beyond, far_in_sub, far_in_shut] =
            ["m", "m/", "m/x", "sub/m", "shut/m"].map(|at| path(&at.replace('m', &free)));
        let [far_in_file, far_from_root] = ["file", dir].map(|at| path(&format!("{at}/{free}")));
        let (spaced, deep) = (path("a b"), path("sub/a/b/c/none"));
        let levels = ["sub/a", "sub/a/b", "sub/a/b/c"].map(&mut path);

        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, next, rmdir) = (is(3), is(NEXT as u64), is(AT_REMOVEDIR));
        calls.ask(Openat, &[here, whole, is(directory)], 3);
        calls.ask(Openat, &[top, file, is(MAKES | O_EXCL), is(0o600)], NEXT);
        calls.ask(Close, &[next], 0);
        for (name, mode) in [(sub, 0o700), (shut, 0o500), (blind, 0o600), (gone, 0o700)] {
            calls.ask(Mkdirat, &[top, name, is(mode)], 0);
        }
        calls.ask(Symlinkat, &[around, top, around], 0);

        // Nothing has such a name. What is in the way before it comes first, and that nobody
        // may make anything there comes after it.
        for (name, looks, makes) in [
            (long, X, X),
            (slash, X, D),
            (beyond, X, X),
            (in_sub, X, X),
            (back, X, X),
            (in_shut, X, X),
            (all, X, X),
            (in_none, N, N),
            (in_file, T, T),
            (in_loop, L, L),
            (in_blind, A, A),
        ] {
            calls.ask(Openat, &[top, name, is(O_PATH)], looks);
            calls.ask(Openat, &[top, name, is(MAKES), is(0o600)], makes);
            calls.ask(Faccessat, &[top, name, is(0)], looks);
            calls.ask(Mkdirat, &[top, name, is(0o700)], looks);
            calls.ask(Symlinkat, &[file, top, name], looks);
            calls.ask(Linkat, &[top, file, top, name, is(0)], looks);
            for flags in [is(0), rmdir] {
                calls.ask(Unlinkat, &[top, name, flags], looks);
            }
        }
        let room = calls.room(8, &[]);
        calls.ask(Readlinkat, &[top, long, room, is(8)], X);
        calls.ask(Fchmodat, &[top, long, is(0o600)], X);
        calls.ask(Chdir, &[all], X);
        calls.ask(Linkat, &[top, long, top, NOWHERE, is(0)], X);
        for (old, name, want) in [
            (long, new, X),
            (file, long, X),
            // The way to both comes first, then the old name.
            (none, long, N),
            (none, beyond, X),
            (none, in_none, N),
        ] {
            calls.ask(Renameat, &[top, old, top, name], want);
        }

        // Nothing is called what an embedding cannot give, and who looks is told that.
        for level in levels {
            calls.ask(Mkdirat, &[top, level, is(0o700)], 0);
        }
        let looked = [
            far,
            far_slash,
            far_beyond,
            far_in_sub,
            far_in_shut,
            spaced,
            deep,
        ];
        for name in looked {
            for flags in [O_RDONLY, O_PATH, directory] {
                calls.ask(Openat, &[top, name, is(flags)], N);
            }
            for flags in [is(0), rmdir] {
                calls.ask(Unlinkat, &[top, name, flags], N);
            }
            calls.ask(Faccessat, &[top, name, is(0)], N);
            calls.ask(Fchmodat, &[top, name, is(0o600)], N);
            calls.ask(Readlinkat, &[top, name, room, is(8)], N);
            calls.ask(Linkat, &[top, name, top, new, is(0)], N);
            calls.ask(Renameat, &[top, name, top, new], N);
        }
        calls.ask(Chdir, &[far_from_root], N);
        calls.ask(Openat, &[top, far_in_file, is(O_RDONLY)], T);
        // What is in the way of making one comes first.
        for (name, want) in [(far_beyond, N), (far_in_file, T), (far_in_shut, A)] {
            calls.ask(Mkdirat, &[top, name, is(0o700)], want);
            calls.ask(Symlinkat, &[file, top, name], want);
            calls.ask(Linkat, &[top, file, top, name, is(0)], want);
            calls.ask(Renameat, &[top, file, top, name], want);
        }
        calls.ask(Symlinkat, &[far, top, says], 0);
        calls.ask(Openat, &[top, says, is(O_RDONLY)], N);
        calls.ask(Faccessat, &[top, says, is(0)], N);
        calls.ask(Unlinkat, &[top, says, is(0)], 0);
        for level in levels.into_iter().rev() {
            calls.ask(Unlinkat, &[top, level, rmdir], 0);
        }

        // A directory that was removed has no names, however long.
        calls.ask(Openat, &[top, gone, is(directory)], NEXT);
        calls.ask(Unlinkat, &[top, gone, rmdir], 0);
        for name in [long, beyond] {
            calls.ask(Openat, &[next, name, is(O_PATH)], N);
            calls.ask(Mkdirat, &[next, name, is(0o700)], N);
        }
        calls.ask(Close, &[next], 0);

        // A link can say such a name, and only who follows it is told.
        calls.ask(Symlinkat, &[long, top, says], 0);
        let text = calls.room(name.len() + 8, name.as_bytes());
        let args = [top, says, text, is(name.len() as u64 + 8)];
        calls.ask(Readlinkat, &args, name.len() as i64);
        calls.ask(Openat, &[top, says, is(O_RDONLY)], X);
        calls.ask(Openat, &[top, says, is(MAKES), is(0o600)], X);
        calls.ask(Mkdirat, &[top, says, is(0o700)], E);
        calls.ask(Unlinkat, &[top, says, is(0)], 0);

        // The longest path has 4,095 bytes, and so has the longest text of a link.
        let of_len = |name: &str, len: usize| {
            let rest = len - name.len();
            let slash = if rest % 2 == 1 { "/" } else { "" };
            format!("{}{slash}{name}", "./".repeat(rest / 2))
        };
        let longest = of_len("file", most_said);
        let [fits, to_file, to_sub, beyond] = [
            &of_len("file", MOST),
            &longest,
            &of_len("sub", most_said),
            &of_len("file", MOST + 1),
        ]
        .map(|text| calls.put(format!("{text}\0").as_bytes()));
        calls.ask(Openat, &[top, fits, is(O_RDONLY)], NEXT);
        calls.ask(Close, &[next], 0);
        calls.ask(Openat, &[top, beyond, is(O_RDONLY)], X);
        calls.ask(Openat, &[top, beyond, is(MAKES), is(0o600)], X);
        calls.ask(Mkdirat, &[top, beyond, is(0o700)], X);
        // Before anybody looks at what the link is to be called.
        calls.ask(Symlinkat, &[beyond, top, file], X);
        calls.ask(Symlinkat, &[to_file, top, says], 0);
        let text = calls.room(most_said + 1, longest.as_bytes());
        let args = [top, says, text, is(most_said as u64 + 1)];
        calls.ask(Readlinkat, &args, most_said as i64);
        calls.ask(Openat, &[top, says, is(O_RDONLY)], NEXT);
        calls.ask(Close, &[next], 0);
        calls.ask(Unlinkat, &[top, says, is(0)], 0);
        // The path that has the link may go on after it.
        calls.ask(Symlinkat, &[to_sub, top, says], 0);
        let goes_on = calls.put(b"says/../file\0");
        calls.ask(Openat, &[top, goes_on, is(O_RDONLY)], NEXT);
        calls.ask(Close, &[next], 0);

        // A path may end where the program's memory does, but it has to end.
        let (rights, how) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        let pages = calls.maps([NULL, is(2 * PAGE), is(rights), is(how), is(u64::MAX), NULL]);
        calls.ask(Munmap, &[Arg::Got(pages, PAGE as i64), is(PAGE)], 0);
        calls.ask(Openat, &[top, file, is(O_RDWR)], NEXT);
        calls.ask(Write, &[next, file, is(5)], 5);
        for (len, want) in [(5, NEXT + 1), (4, -EFAULT)] {
            let end = Arg::Got(pages, PAGE as i64 - len);
            calls.ask(Pread64, &[next, end, is(len as u64), is(0)], len);
            calls.ask(Openat, &[top, end, is(O_PATH)], want);
        }
        calls.ask(Close, &[is(NEXT as u64 + 1)], 0);
        calls.ask(Close, &[next], 0);
        calls.ask(Munmap, &[Arg::Got(pages, 0), is(PAGE)], 0);

        for name in [says, around, file] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        for name in [sub, shut, blind] {
            calls.ask(Unlinkat, &[top, name, rmdir], 0);
        }
        calls.ask(Close, &[top], 0);
        calls
    }

    /// `readlink` of what `/proc` says about the process itself, and `link` of what is in
    /// other file systems. `dir` has no link in its path, and is as it was afterwards.
    pub fn links_of_proc(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Chdir, Close, Fchmodat, Linkat, Newfstatat, Openat, Readlinkat, Symlinkat, Truncate,
            Unlinkat,
        };
        const E: i64 = -EINVAL;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, file) = (path(dir), path("plain"));
        let (own, fds, null) = (path("/proc/self"), path("/proc/self/fd"), path("/dev/null"));
        let (of_dir, of_file) = (path("/proc/self/fd/3"), path("/proc/self/fd/4"));
        let (of_none, dir_slash) = (path("/proc/self/fd/99"), path("/proc/self/fd/3/"));
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, nofollow) = open_bits(isa);
        let (top, open) = (is(3), is(4));
        calls.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        calls.ask(Openat, &[top, file, make, is(0o600)], 4);

        // /proc/self/fd names include the entire temporary directory.
        // readlinkat returns only the bytes that fit, even when a cut
        // falls inside a UTF-8 character. Keep a guard beyond the limit.
        let read_name = |calls: &mut Self, base, path, text: &str, limit: usize| {
            let bytes = &text.as_bytes()[..text.len().min(limit)];
            let room = calls.room(limit.max(128) + 8, bytes);
            let args = [base, path, room, is(limit as u64)];
            calls.ask(Readlinkat, &args, bytes.len() as i64);
        };
        let named = format!("{dir}/plain");
        let closed = is(CLOSED);
        read_name(&mut calls, closed, of_dir, dir, 128);
        read_name(&mut calls, closed, of_dir, dir, 2);
        read_name(&mut calls, closed, of_file, &named, 128);
        for (path, text) in [(of_dir, dir), (of_file, named.as_str())] {
            read_name(&mut calls, closed, path, text, text.len() + 1);
        }
        // The number of the process, of which only the first digit is asked for.
        let room = calls.room(8, &[]);
        if let Arg::At(place) = room {
            calls.holds(place, Fill::Any(1));
        }
        calls.ask(Readlinkat, &[here, own, room, is(1)], 1);
        for (path, want) in [
            (of_dir, -EFAULT),
            (dir_slash, E),
            (fds, E),
            (null, E),
            (of_none, -ENOENT),
        ] {
            calls.ask(Readlinkat, &[here, path, NOWHERE, is(8)], want);
        }
        // There is nothing with a name that is too long, and that is all that `/proc` says.
        for above in ["/proc", "/proc/self", "/proc/self/fd"] {
            let long = "n".repeat(TOO_LONG);
            for more in ["", "/x"] {
                let long = calls.put(format!("{above}/{long}{more}\0").as_bytes());
                calls.ask(Openat, &[here, long, is(O_PATH)], -ENOENT);
                calls.ask(Linkat, &[top, file, here, long, is(0)], -ENOENT);
            }
        }
        // A file has names in its own file system only, and a link in `/proc` is there.
        let [status, new] =
            ["/proc/self/status", "new"].map(|name| calls.put(format!("{name}\0").as_bytes()));
        for (old, name, flags, want) in [
            (status, file, 0, -EEXIST),
            (status, new, 0, -EXDEV),
            (null, new, 0, -EXDEV),
            (fds, new, 0, -EXDEV),
            (of_file, new, 0, -EXDEV),
            (of_none, new, AT_SYMLINK_FOLLOW, -ENOENT),
            // What a process has open gets a name through that link.
            (of_file, new, AT_SYMLINK_FOLLOW, 0),
        ] {
            calls.ask(Linkat, &[here, old, top, name, is(flags)], want);
        }
        // To the descriptor of a link itself leads a link there that nobody follows further.
        let [link, of_link, beneath, again, empty] = [
            "to-plain",
            "/proc/self/fd/5",
            "/proc/self/fd/5/x",
            "again",
            "",
        ]
        .map(|name| calls.put(format!("{name}\0").as_bytes()));
        calls.ask(Symlinkat, &[file, top, link], 0);
        calls.ask(Openat, &[top, link, is(O_PATH | nofollow)], 5);
        for (path, flags, want) in [
            (of_link, O_RDONLY, -ELOOP),
            (of_link, O_WRONLY | O_CREAT, -ELOOP),
            (of_link, O_WRONLY | O_CREAT | O_EXCL, -EEXIST),
            (of_link, directory, -ENOTDIR),
            (beneath, O_RDONLY, -ENOTDIR),
            (of_link, O_PATH, 6),
        ] {
            calls.ask(Openat, &[here, path, is(flags), is(0o600)], want);
        }
        let room = calls.room(8, b"plain");
        calls.ask(Readlinkat, &[is(6), empty, room, is(8)], 5);
        calls.ask(Close, &[is(6)], 0);
        let named = format!("{dir}/to-plain");
        read_name(&mut calls, here, of_link, &named, 128);
        read_name(&mut calls, here, of_link, &named, named.len() + 1);
        calls.ask(Chdir, &[of_link], -ENOTDIR);
        calls.ask(Truncate, &[of_link, is(0)], E);
        // Its mode stays as it is, and so does that of the file.
        calls.ask(Fchmodat, &[here, of_link, is(0o644)], -EOPNOTSUPP);
        let places = StatPlaces::of(isa);
        let place = calls.next();
        let room = calls.room_for(places.len as usize, Fill::Any(places.len as usize));
        calls.ask(Newfstatat, &[here, of_link, room, is(0)], 0);
        let mode = Fill::Bits(u64::MAX, S_IFLNK | 0o777, 4);
        calls.holds(place + places.mode, mode);
        calls.ask(
            Linkat,
            &[here, of_link, top, again, is(AT_SYMLINK_FOLLOW)],
            0,
        );
        let room = calls.room(8, b"plain");
        calls.ask(Readlinkat, &[top, again, room, is(8)], 5);
        for name in [again, link] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        // It is one still when it has no name.
        calls.ask(Openat, &[here, of_link, is(O_RDONLY)], -ELOOP);
        calls.ask(Close, &[is(5)], 0);
        for name in [new, file] {
            calls.ask(Unlinkat, &[top, name, is(0)], 0);
        }
        for fd in [open, top] {
            calls.ask(Close, &[fd], 0);
        }
        calls
    }

    /// What a process holds is opened once more through `/proc`: a directory that has no name
    /// left, and a pipe. `dir` is as it was afterwards.
    pub fn opens_of_proc(isa: TargetIsa, dir: &str) -> Self {
        const HELD: u64 = 4;
        const AGAIN: u64 = 5;
        use Syscall::{Close, Fchmod, Mkdirat, Openat, Read, Unlinkat, Write};
        let is = Arg::Is;
        let (directory, _) = open_bits(isa);
        let mut calls = Self::afresh();
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (whole, gone, status) = (path(dir), path("gone"), path("/proc/self/status"));
        let [of_held, of_again] = [HELD, AGAIN].map(|fd| path(&format!("/proc/self/fd/{fd}")));
        let here = is(i64::from(AT_FDCWD) as u64);
        let (top, held, again) = (is(3), is(HELD), is(AGAIN));
        calls.ask(Openat, &[here, whole, is(directory)], 3);

        // Its mode counts as if it still had a name, but not for its path alone.
        for (mode, opens) in [(0o700, AGAIN as i64), (0o300, -EACCES)] {
            calls.ask(Mkdirat, &[top, gone, is(0o700)], 0);
            calls.ask(Openat, &[top, gone, is(directory)], HELD as i64);
            calls.ask(Fchmod, &[held, is(mode)], 0);
            calls.ask(Unlinkat, &[top, gone, is(AT_REMOVEDIR)], 0);
            for (flags, want) in [
                (O_RDONLY, opens),
                (directory, opens),
                (O_PATH, AGAIN as i64),
                (O_RDWR, -EISDIR),
            ] {
                calls.ask(Openat, &[here, of_held, is(flags)], want);
                calls.closes_from(AGAIN);
            }
            calls.closes_from(HELD);
        }

        // Emptying needs the right to write, whatever it is opened for.
        calls.ask(Openat, &[here, status, is(O_RDONLY | O_TRUNC)], -EACCES);

        // A pipe has one end more then, and its other side goes by that.
        let byte = calls.put(b"p");
        let room = calls.room(8, b"p");
        let rest = calls.room(8, &[]);
        calls.pipes([HELD, AGAIN]);
        calls.ask(Openat, &[here, of_again, is(O_WRONLY | O_NONBLOCK)], 6);
        calls.ask(Close, &[again], 0);
        calls.ask(Read, &[held, rest, is(8)], -EAGAIN);
        calls.ask(
            Openat,
            &[here, of_held, is(O_RDONLY | O_NONBLOCK)],
            AGAIN as i64,
        );
        calls.ask(Close, &[held], 0);
        calls.ask(Write, &[is(6), byte, is(1)], 1);
        calls.ask(Close, &[is(6)], 0);
        calls.ask(Read, &[again, room, is(8)], 1);
        calls.ask(Read, &[again, rest, is(8)], 0);
        calls.closes_from(3);
        calls
    }

    /// What each call moves of the times of a file and of the directory that it is in
    /// (`fos-k2d41`). No file is read without `O_NOATIME`: whether that moves a time is up
    /// to how the file system is mounted. `dir` is as it was afterwards.
    pub fn times(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Close, Fchmod, Fchmodat, Fsync, Ftruncate, Linkat, Lseek, Mkdirat, Openat, Pwrite64,
            Read, Renameat, Symlinkat, Umask, Unlinkat, Write,
        };
        const IN: i64 = 4;
        const FILE: i64 = 5;
        const READER: i64 = 6;
        const NEXT: i64 = 7;
        const LATE: i64 = 8;
        const STILL: &str = "---";
        const WRITTEN: &str = "-nn";
        const CHANGED: &str = "--n";
        const MADE: &str = "n==";
        let is = Arg::Is;
        let to = |fd: i64| Arg::Is(fd as u64);
        let mut steps = Steps::new(isa);
        let mut path = |name: &str| steps.calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, names) = (path(dir), path("times"));
        let (f, g, d, e, x) = (path("f"), path("g"), path("d"), path("e"), path("x"));
        let (in_d, in_e) = (path("d/g"), path("e/g"));
        let digits = steps.calls.put(DIGITS);
        let some = steps.calls.room(8, &DIGITS[..3]);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (open, rmdir, private) = (is(directory), is(AT_REMOVEDIR), is(0o700));
        let (top, within) = (is(3), to(IN));
        let (file, reader) = (to(FILE), to(READER));

        steps.calls.ask_for(Umask, &[is(0o22)], Want::Any);
        steps.ask(Openat, &[here, dir_of_all, open], 3);
        steps.ask(Mkdirat, &[top, names, private], 0);
        let mut dir = Watched::dir((within, None), 0o700);
        steps.step((Openat, &[top, names, open], IN), &mut [(&mut dir, MADE)]);

        let mut one = Watched::file((file, None), 0o640);
        let create = is(O_RDWR | O_CREAT | O_EXCL | O_NOATIME);
        steps.step(
            (Openat, &[within, f, create, is(0o640)], FILE),
            &mut [(&mut one, MADE), (&mut dir, WRITTEN)],
        );
        steps.step(
            (Openat, &[within, f, is(O_RDONLY | O_NOATIME)], READER),
            &mut [(&mut one, STILL), (&mut dir, STILL)],
        );
        for (call, args, want, size, moved) in [
            (Write, vec![file, digits, is(3)], 3, 3, WRITTEN),
            // The same bytes again, and none.
            (Pwrite64, vec![file, digits, is(3), is(0)], 3, 3, WRITTEN),
            (Write, vec![file, digits, is(0)], 0, 3, STILL),
            // Bytes that the program does not have.
            (
                Pwrite64,
                vec![file, NOWHERE, is(2), is(0)],
                -EFAULT,
                3,
                WRITTEN,
            ),
            (Pwrite64, vec![file, NOWHERE, is(0), is(0)], 0, 3, STILL),
            (Pwrite64, vec![file, digits, is(2), is(10)], 2, 12, WRITTEN),
            (Write, vec![reader, digits, is(1)], -EBADF, 12, STILL),
            (Read, vec![reader, some, is(3)], 3, 12, STILL),
            (Lseek, vec![reader, is(0), is(SEEK_END)], 12, 12, STILL),
            (Fsync, vec![file], 0, 12, STILL),
            (Ftruncate, vec![file, is(5)], 0, 5, WRITTEN),
            (Ftruncate, vec![file, is(5)], 0, 5, WRITTEN),
            (Ftruncate, vec![file, is(9)], 0, 9, WRITTEN),
            (Ftruncate, vec![reader, is(1)], -EINVAL, 9, STILL),
        ] {
            one.size = Some(size);
            steps.step(
                (call, &args, want),
                &mut [(&mut one, moved), (&mut dir, STILL)],
            );
        }
        // One that is emptied, and then one that is empty.
        one.size = Some(0);
        for _ in 0..2 {
            steps.step(
                (Openat, &[within, f, is(O_WRONLY | O_TRUNC)], NEXT),
                &mut [(&mut one, WRITTEN), (&mut dir, STILL)],
            );
            steps.ask(Close, &[to(NEXT)], 0);
        }
        for (call, args, mode) in [
            (Fchmod, [file, is(0o600), is(0)], 0o600),
            (Fchmod, [file, is(0o600), is(0)], 0o600),
            // The set-user-ID bit and the sticky bit stay. The one for the group is not
            // asked for: who is not in the file's group cannot set it (`chmod(2)`).
            (Fchmodat, [within, f, is(HIGH | 0o15_700)], 0o5700),
            (Fchmodat, [within, f, is(0o440)], 0o440),
        ] {
            one.mode = S_IFREG as u16 | mode;
            steps.step(
                (call, &args, 0),
                &mut [(&mut one, CHANGED), (&mut dir, STILL)],
            );
        }
        dir.mode = S_IFDIR as u16 | 0o710;
        steps.step(
            (Fchmodat, &[top, names, is(0o710)], 0),
            &mut [(&mut one, STILL), (&mut dir, CHANGED)],
        );

        // Names. A file changes with its own name, and so does a directory. Of the bits
        // above the permissions, a new directory gets only the sticky one.
        let mut sub = Watched::dir((within, Some(d)), 0o1700);
        steps.step(
            (Mkdirat, &[within, d, is(0o7700)], 0),
            &mut [(&mut one, STILL), (&mut dir, WRITTEN), (&mut sub, MADE)],
        );
        for (call, args, want) in [
            (Mkdirat, [within, d, private], -EEXIST),
            (Unlinkat, [within, g, is(0)], -ENOENT),
        ] {
            steps.step(
                (call, &args, want),
                &mut [(&mut one, STILL), (&mut dir, STILL), (&mut sub, STILL)],
            );
        }
        steps.step(
            (Renameat, &[within, f, within, g], 0),
            &mut [(&mut one, CHANGED), (&mut dir, WRITTEN), (&mut sub, STILL)],
        );
        steps.step(
            (Renameat, &[within, g, within, g], 0),
            &mut [(&mut one, STILL), (&mut dir, STILL)],
        );
        // Another name is a change of the file, and so is the loss of one.
        for (call, args, links) in [
            (Linkat, vec![within, g, within, x, is(0)], 2),
            (Unlinkat, vec![within, x, is(0)], 1),
        ] {
            one.links = Some(links);
            steps.step(
                (call, &args, 0),
                &mut [(&mut one, CHANGED), (&mut dir, WRITTEN), (&mut sub, STILL)],
            );
        }
        for (call, args) in [(Symlinkat, [g, within, x]), (Unlinkat, [within, x, is(0)])] {
            steps.step(
                (call, &args, 0),
                &mut [(&mut one, STILL), (&mut dir, WRITTEN), (&mut sub, STILL)],
            );
        }
        steps.step(
            (Renameat, &[within, g, within, in_d], 0),
            &mut [
                (&mut one, CHANGED),
                (&mut dir, WRITTEN),
                (&mut sub, WRITTEN),
            ],
        );
        sub.at = (within, Some(e));
        steps.step(
            (Renameat, &[within, d, within, e], 0),
            &mut [(&mut one, STILL), (&mut dir, WRITTEN), (&mut sub, CHANGED)],
        );
        // One that takes the place of another, which is open still.
        let mut other = Watched::file((to(NEXT), None), 0o640);
        steps.step(
            (Openat, &[within, x, create, is(0o640)], NEXT),
            &mut [(&mut other, MADE), (&mut dir, WRITTEN)],
        );
        other.links = Some(0);
        steps.step(
            (Renameat, &[within, in_e, within, x], 0),
            &mut [
                (&mut one, CHANGED),
                (&mut other, CHANGED),
                (&mut dir, WRITTEN),
                (&mut sub, WRITTEN),
            ],
        );
        one.links = Some(0);
        steps.step(
            (Unlinkat, &[within, x, is(0)], 0),
            &mut [(&mut one, CHANGED), (&mut dir, WRITTEN)],
        );
        // It has no name any more, and is a file as before.
        one.size = Some(2);
        steps.step(
            (Pwrite64, &[file, digits, is(2), is(0)], 2),
            &mut [(&mut one, WRITTEN), (&mut dir, STILL)],
        );
        one.mode = S_IFREG as u16 | 0o600;
        steps.step(
            (Fchmod, &[file, is(0o600), is(0)], 0),
            &mut [(&mut one, CHANGED), (&mut dir, STILL)],
        );
        // A directory that has changed since it was opened, and loses its name to another one,
        // which then loses it for good.
        for is_replaced in [true, false] {
            sub.at = (to(LATE), None);
            steps.step((Openat, &[within, e, open], LATE), &mut [(&mut sub, STILL)]);
            for (call, how) in [(Mkdirat, private), (Unlinkat, rmdir)] {
                steps.step((call, &[to(LATE), d, how], 0), &mut [(&mut sub, WRITTEN)]);
            }
            sub.links = Some(0);
            let mut next = Watched::dir((within, Some(d)), 0o700);
            if is_replaced {
                steps.step(
                    (Mkdirat, &[within, d, private], 0),
                    &mut [(&mut next, MADE), (&mut dir, WRITTEN)],
                );
                next.at = (within, Some(e));
                steps.step(
                    (Renameat, &[within, d, within, e], 0),
                    &mut [
                        (&mut sub, CHANGED),
                        (&mut next, CHANGED),
                        (&mut dir, WRITTEN),
                    ],
                );
            } else {
                steps.step(
                    (Unlinkat, &[within, e, rmdir], 0),
                    &mut [(&mut sub, CHANGED), (&mut dir, WRITTEN)],
                );
            }
            steps.ask(Close, &[to(LATE)], 0);
            sub = next;
        }

        steps.ask(Unlinkat, &[top, names, rmdir], 0);
        for fd in [NEXT, READER, FILE, IN, 3] {
            steps.ask(Close, &[to(fd)], 0);
        }
        steps.calls
    }

    /// The same of a file that is larger than what the lab keeps or the booted guest holds
    /// in its memory: while it is open, and then what is left once it is not. A write that
    /// finds nothing to read moves the times as well.
    pub fn times_of_a_large_file(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Fsync, Ftruncate, Openat, Pwrite64, Unlinkat};
        const LARGE: u64 = 50_000;
        const STILL: &str = "---";
        const WRITTEN: &str = "-nn";
        let is = Arg::Is;
        let mut steps = Steps::new(isa);
        let dir = steps.calls.put(format!("{dir}\0").as_bytes());
        let name = steps.calls.put(b"large\0");
        let digits = steps.calls.put(DIGITS);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, file) = (is(3), is(4));
        steps.ask(Openat, &[here, dir, is(directory)], 3);
        let mut large = Watched::file((file, None), 0o640);
        let create = is(O_RDWR | O_CREAT | O_EXCL | O_NOATIME);
        steps.step(
            (Openat, &[top, name, create, is(0o640)], 4),
            &mut [(&mut large, "n==")],
        );
        large.size = Some(LARGE);
        for (call, args, want, moved) in [
            (Ftruncate, vec![file, is(LARGE)], 0, WRITTEN),
            (
                Pwrite64,
                vec![file, digits, is(2), is(LARGE - 2)],
                2,
                WRITTEN,
            ),
            (Pwrite64, vec![file, digits, is(0), is(0)], 0, STILL),
            (Fsync, vec![file], 0, STILL),
            (
                Pwrite64,
                vec![file, NOWHERE, is(2), is(0)],
                -EFAULT,
                WRITTEN,
            ),
        ] {
            steps.step((call, &args, want), &mut [(&mut large, moved)]);
        }
        large.at = (top, Some(name));
        steps.step((Close, &[file], 0), &mut [(&mut large, STILL)]);
        steps.ask(Unlinkat, &[top, name, is(0)], 0);
        steps.ask(Close, &[top], 0);
        steps.calls
    }

    /// What a file is, asked in every way there is, and what is refused. `dir` is as it
    /// was afterwards.
    pub fn stats(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Close, Fstat, Lstat, Mkdirat, Newfstatat, Openat, Pipe2, Stat, Statx, Unlinkat, Write,
        };
        const B: i64 = -EBADF;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        const IN: u64 = 4;
        const FILE: u64 = 5;
        const PATH: u64 = 6;
        const KNOWN: u64 = AT_SYMLINK_NOFOLLOW
            | AT_NO_AUTOMOUNT
            | AT_EMPTY_PATH
            | AT_STATX_FORCE_SYNC
            | AT_STATX_DONT_SYNC;
        const ASKED: u64 = STATX_BASIC_STATS | STATX_BTIME | STATX_MNT_ID;
        let is = Arg::Is;
        let places = StatPlaces::of(isa);
        let len = places.len as usize;
        let mut steps = Steps::new(isa);
        let mut path = |name: &str| steps.calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, names) = (path(dir), path("stats"));
        let (f, none, empty) = (path("f"), path("none"), path(""));
        let (slash, beyond) = (path("f/"), path("none/../f"));
        let full = path(&format!("{dir}/stats/f"));
        let digits = steps.calls.put(DIGITS);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, within, closed) = (is(3), is(IN), is(CLOSED));
        let (file, by_path, with) = (is(FILE), is(PATH), is(AT_EMPTY_PATH));

        steps.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        steps.ask(Mkdirat, &[top, names, is(0o700)], 0);
        let mut dir = Watched::dir((within, None), 0o700);
        let open = [top, names, is(directory)];
        steps.step((Openat, &open, IN as i64), &mut [(&mut dir, "n==")]);
        let made = steps.before;
        let create = [within, f, is(O_WRONLY | O_CREAT | O_EXCL), is(0o604)];
        let mut one = Watched::file((within, Some(f)), 0o604);
        steps.step((Openat, &create, FILE as i64), &mut [(&mut one, "n==")]);
        one.size = Some(10);
        let write = [file, digits, is(10)];
        steps.step((Write, &write, 10), &mut [(&mut one, "-nn")]);
        steps.ask(Openat, &[within, f, is(O_PATH)], PATH as i64);
        let (seen, dir_seen) = (one.last.unwrap_or(0), dir.last.unwrap_or(0));
        let (born, mut calls) = (steps.before, steps.calls);

        // The same of the file, however it is asked.
        let same = calls.room_for(len, Fill::As(seen, len));
        for flags in (0..32).map(|bit| 1 << bit) {
            let want = if flags & KNOWN != 0 { 0 } else { I };
            calls.ask(Newfstatat, &[within, f, same, is(flags)], want);
        }
        let either = AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC;
        for args in [
            [within, f, same, is(HIGH)],
            [within, f, same, is(either)],
            [closed, full, same, is(0)],
            [by_path, empty, same, with],
            [file, empty, same, with],
        ] {
            calls.ask(Newfstatat, &args, 0);
        }
        for fd in [file, by_path] {
            let same = calls.room_for(len, Fill::As(seen, len));
            calls.ask(Fstat, &[fd, same], 0);
        }
        let same = calls.sees(
            isa,
            (within, None),
            Seen {
                file: dir.last,
                mode: dir.mode,
                links: None,
                size: None,
                times: [
                    Time::As(dir_seen + places.times[0]),
                    Time::Within(made, born),
                    Time::Within(made, born),
                ],
            },
        );
        let same = calls.room_for(len, Fill::As(same, len));
        calls.ask(Newfstatat, &[within, empty, same, with], 0);
        if isa == TargetIsa::X86_64 {
            for call in [Stat, Lstat] {
                let same = calls.room_for(len, Fill::As(seen, len));
                calls.ask(call, &[full, same], 0);
                for (args, want) in [
                    ([NOWHERE, NOWHERE], F),
                    ([full, NOWHERE], F),
                    ([none, NOWHERE], N),
                    ([empty, same], N),
                    ([NULL, same], F),
                ] {
                    calls.ask(call, &args, want);
                }
            }
        }

        // What is refused, and what is looked at first.
        for (args, want) in [
            ([within, NOWHERE, NOWHERE, is(1)], I),
            ([within, NOWHERE, NOWHERE, is(0)], F),
            ([within, NULL, NOWHERE, is(0)], F),
            ([within, empty, NOWHERE, is(0)], N),
            ([within, none, NOWHERE, is(0)], N),
            ([within, beyond, NOWHERE, is(0)], N),
            ([within, slash, NOWHERE, is(0)], T),
            ([file, f, NOWHERE, is(0)], T),
            ([closed, f, NOWHERE, is(0)], B),
            ([closed, empty, NOWHERE, with], B),
            ([here, NULL, NOWHERE, with], F),
            ([within, f, NOWHERE, is(0)], F),
        ] {
            calls.ask(Newfstatat, &args, want);
            let [fd, path, to, flags] = args;
            calls.ask(Statx, &[fd, path, flags, is(ASKED), to], want);
        }
        for (fd, want) in [(closed, B), (here, B), (file, F)] {
            calls.ask(Fstat, &[fd, NOWHERE], want);
        }

        // The same in the other structure, with the time of its birth.
        let place = calls.next();
        let room = calls.put(&[UNTOUCHED; STX_BYTES]);
        for flags in (0..32).map(|bit| 1 << bit).chain([either, HIGH, 0]) {
            let is_known = flags as u32 as u64 & !KNOWN == 0 && flags != either;
            let want = if is_known { 0 } else { I };
            let args = [within, f, is(flags), is(HIGH | ASKED), room];
            calls.ask(Statx, &args, want);
        }
        // This bit of the mask is for later, and is refused before the path is read.
        let args = [within, NOWHERE, is(0), is(STATX_RESERVED), NOWHERE];
        calls.ask(Statx, &args, I);
        calls.holds(place, Fill::Any(STX_BYTES));
        for (at, bits, are, len) in [
            (STX_MASK, ASKED, ASKED, 4),
            (STX_NLINK, u64::MAX, 1, 4),
            (STX_MODE, u64::MAX, S_IFREG | 0o604, 4),
            (STX_RDEV_MAJOR, u64::MAX, 0, 8),
        ] {
            calls.holds(place + at as u64, Fill::Bits(bits, are, len));
        }
        calls.holds(place + STX_UID as u64, Fill::Uid);
        calls.holds(place + STX_GID as u64, Fill::Gid);
        for (at, of, len) in [
            (STX_INO, places.file, 8),
            (STX_SIZE, places.size, 8),
            (STX_BLOCKS, places.sectors, 8),
            (STX_ATIME, places.times[0], 16),
            (STX_MTIME, places.times[1], 16),
            (STX_CTIME, places.times[2], 16),
            // It was read last when it was made.
            (STX_BTIME, places.times[0], 16),
        ] {
            calls.holds(place + at as u64, Fill::As(seen + of, len));
        }

        // Both ends of a pipe are one file.
        let ends = calls.room(8, &[7, 0, 0, 0, 8, 0, 0, 0]);
        calls.ask(Pipe2, &[ends, is(0)], 0);
        let place = calls.next();
        for (i, fd) in [7, 8].into_iter().enumerate() {
            let room = calls.put(&vec![UNTOUCHED; len]);
            calls.ask(Fstat, &[is(fd), room], 0);
            if i > 0 {
                calls.holds(place + places.len, Fill::As(place, len));
                continue;
            }
            calls.holds(place, Fill::Any(len));
            let mode = S_IFIFO | 0o600;
            calls.holds(place + places.mode, Fill::Bits(u64::MAX, mode, 4));
            let (links, links_len) = places.links;
            calls.holds(place + links, Fill::Bits(u64::MAX, 1, links_len));
            calls.holds(place + places.uid, Fill::Uid);
            calls.holds(place + places.gid, Fill::Gid);
            calls.holds(place + places.size, Fill::These(vec![0; 8]));
        }

        calls.ask(Unlinkat, &[within, f, is(0)], 0);
        calls.ask(Unlinkat, &[top, names, is(AT_REMOVEDIR)], 0);
        for fd in [8, 7, PATH, FILE, IN, 3] {
            calls.ask(Close, &[is(fd)], 0);
        }
        calls
    }

    /// No path at all with `AT_EMPTY_PATH`, as Linux 7.0 answers it, unlike 6.12 in
    /// [`Self::stats_without_path`]: it is an empty one, whatever other flag is there, and
    /// also for the working directory.
    pub fn stats_with_no_path_as_empty(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Newfstatat, Openat, Statx};
        let is = Arg::Is;
        let len = StatPlaces::of(isa).len as usize;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let empty = calls.put(b"\0");
        calls.ask_for(Close, &[is(3)], Want::Any);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, closed, basic) = (is(3), is(CLOSED), is(STATX_BASIC_STATS));
        calls.ask(Openat, &[here, dir, is(directory)], 3);
        let with = is(AT_EMPTY_PATH);
        let stat = calls.next();
        let room = calls.room_for(len, Fill::Any(len));
        calls.ask(Newfstatat, &[top, empty, room, with], 0);
        let more = calls.next();
        let room = calls.room_for(STX_BYTES, Fill::Any(STX_BYTES));
        calls.ask(Statx, &[top, empty, with, basic, room], 0);

        // Nothing comes there.
        let none = calls.put(&[UNTOUCHED; STX_BYTES]);
        for flags in [
            0,
            AT_SYMLINK_NOFOLLOW,
            AT_NO_AUTOMOUNT,
            AT_STATX_FORCE_SYNC,
            AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_STATX_DONT_SYNC,
        ] {
            let flags = is(AT_EMPTY_PATH | flags);
            let room = calls.room_for(len, Fill::As(stat, len));
            calls.ask(Newfstatat, &[top, NULL, room, flags], 0);
            let room = calls.room_for(STX_BYTES, Fill::As(more, STX_BYTES));
            calls.ask(Statx, &[top, NULL, flags, basic, room], 0);
            // Another program may change that directory between two calls.
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Newfstatat, &[here, NULL, room, flags], 0);
            let room = calls.room_for(STX_BYTES, Fill::Any(STX_BYTES));
            calls.ask(Statx, &[here, NULL, flags, basic, room], 0);
            calls.ask(Newfstatat, &[closed, NULL, none, flags], -EBADF);
            calls.ask(Statx, &[closed, NULL, flags, basic, none], -EBADF);
        }
        calls.ask(Close, &[top], 0);
        calls
    }

    /// No path at all with `AT_EMPTY_PATH`, as Linux 6.12 answers it, which takes it for an
    /// empty one since 6.11, but not for the working directory. No other flag may be there
    /// for `newfstatat`, and for `statx` all but `AT_SYMLINK_NOFOLLOW`.
    pub fn stats_without_path(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Newfstatat, Openat, Statx};
        let is = Arg::Is;
        let len = StatPlaces::of(isa).len as usize;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let empty = calls.put(b"\0");
        calls.ask_for(Close, &[is(3)], Want::Any);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, closed) = (is(3), is(CLOSED));
        let (with, basic) = (is(AT_EMPTY_PATH), is(STATX_BASIC_STATS));
        calls.ask(Openat, &[here, dir, is(directory)], 3);

        let seen = calls.next();
        let room = calls.room_for(len, Fill::Any(len));
        calls.ask(Newfstatat, &[top, empty, room, with], 0);
        let same = calls.room_for(len, Fill::As(seen, len));
        calls.ask(Newfstatat, &[top, NULL, same, with], 0);
        let seen = calls.next();
        let room = calls.room_for(STX_BYTES, Fill::Any(STX_BYTES));
        calls.ask(Statx, &[top, empty, with, basic, room], 0);
        let same = calls.room_for(STX_BYTES, Fill::As(seen, STX_BYTES));
        calls.ask(Statx, &[top, NULL, with, basic, same], 0);

        // There is room for the answer, and nothing comes there.
        let room = calls.put(&[UNTOUCHED; STX_BYTES]);
        for (nofollow, others) in [0, AT_SYMLINK_NOFOLLOW].into_iter().flat_map(|nofollow| {
            let others = [
                0,
                AT_NO_AUTOMOUNT,
                AT_STATX_FORCE_SYNC,
                AT_NO_AUTOMOUNT | AT_STATX_DONT_SYNC,
            ];
            others.map(|others| (nofollow, others))
        }) {
            let flags = is(AT_EMPTY_PATH | nofollow | others);
            calls.ask(Newfstatat, &[here, NULL, room, flags], -EFAULT);
            calls.ask(Statx, &[here, NULL, flags, basic, room], -EFAULT);
            let of = |is_read: bool| if is_read { -EFAULT } else { -EBADF };
            let want = of(nofollow | others != 0);
            calls.ask(Newfstatat, &[closed, NULL, room, flags], want);
            let want = of(nofollow != 0);
            calls.ask(Statx, &[closed, NULL, flags, basic, room], want);
        }
        calls.ask(Close, &[top], 0);
        calls
    }

    /// Symbolic links, which are those of [`Self::links`].
    pub fn stats_of_links(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Lstat, Newfstatat, Openat, Stat, Statfs};
        let is = Arg::Is;
        let places = StatPlaces::of(isa);
        let len = places.len as usize;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let dir_of_all = path(dir);
        let (one, to_one, to_dir) = (path("one"), path("to-one"), path("to-dir/"));
        let (to_none, beneath) = (path("to-none"), path("to-dir/to-one"));
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, nofollow) = (is(3), is(AT_SYMLINK_NOFOLLOW));
        calls.ask(Openat, &[here, dir_of_all, is(directory)], 3);

        let place = calls.next();
        let room = calls.room_for(len, Fill::Any(len));
        calls.ask(Newfstatat, &[top, one, room, is(0)], 0);
        for name in [to_one, beneath] {
            let same = calls.room_for(len, Fill::As(place, len));
            calls.ask(Newfstatat, &[top, name, same, is(0)], 0);
        }
        // A link has every permission, and is as long as the path in it.
        for (name, size) in [(to_one, 3), (beneath, 3), (to_none, 4)] {
            let place = calls.next();
            let room = calls.room_for(len, Fill::Any(len));
            calls.ask(Newfstatat, &[top, name, room, nofollow], 0);
            let mode = S_IFLNK | 0o777;
            calls.holds(place + places.mode, Fill::Bits(u64::MAX, mode, 4));
            calls.holds(place + places.size, Fill::Bits(u64::MAX, size, 8));
        }
        calls.ask(Newfstatat, &[top, to_none, NOWHERE, is(0)], -ENOENT);
        // The slash follows the link.
        let place = calls.next();
        let room = calls.room_for(len, Fill::Any(len));
        calls.ask(Newfstatat, &[top, to_dir, room, nofollow], 0);
        let kind = Fill::Bits(S_IFMT, S_IFDIR, 4);
        calls.holds(place + places.mode, kind);

        // `statfs` is about what the link leads to.
        let full = calls.put(format!("{dir}/to-one\0").as_bytes());
        let nowhere = calls.put(format!("{dir}/to-none\0").as_bytes());
        let (room, _) = calls.room_of_statfs();
        calls.ask(Statfs, &[full, room], 0);
        calls.ask(Statfs, &[nowhere, NOWHERE], -ENOENT);

        // `stat` follows the link and `lstat` does not.
        if isa == TargetIsa::X86_64 {
            for (call, name, flags) in [(Stat, one, 0), (Lstat, to_one, AT_SYMLINK_NOFOLLOW)] {
                let place = calls.next();
                let room = calls.room_for(len, Fill::Any(len));
                calls.ask(Newfstatat, &[top, name, room, is(flags)], 0);
                let same = calls.room_for(len, Fill::As(place, len));
                calls.ask(call, &[full, same], 0);
            }
        }
        calls.ask(Close, &[top], 0);
        calls
    }

    /// Room for a `struct statfs`, of which the number of the file system and what no
    /// caller could use are not looked at. All of it is written.
    fn room_of_statfs(&mut self) -> (Arg, u64) {
        let room = self.room_for(STATFS_BYTES, Fill::Any(STATFS_BYTES));
        let Arg::At(place) = room else {
            unreachable!("a place in the data")
        };
        let longest = u64::from(u8::MAX).to_le_bytes();
        self.holds(place + STATFS_NAMELEN as u64, Fill::These(longest.into()));
        let rest = STATFS_FLAGS + 8;
        let zeros = Fill::These(vec![0; STATFS_BYTES - rest]);
        self.holds(place + rest as u64, zeros);
        (room, place)
    }

    /// Room for what is said of a file system of that kind that keeps nothing.
    fn room_of_nothing(&mut self, kind: u64) -> (Arg, u64) {
        let (room, place) = self.room_of_statfs();
        for (at, word) in [
            (STATFS_TYPE, kind),
            (STATFS_BSIZE, PAGE),
            (STATFS_BLOCKS, 0),
            (STATFS_BFREE, 0),
            (STATFS_BAVAIL, 0),
            (STATFS_FILES, 0),
            (STATFS_FFREE, 0),
            (STATFS_FRSIZE, PAGE),
        ] {
            self.holds(place + at as u64, Fill::These(word.to_le_bytes().into()));
        }
        (room, place)
    }

    /// What `statfs` and `fstatfs` say of a file, and in which order they refuse. How much
    /// the file system has room for is up to the machine. `dir` is as it was afterwards.
    pub fn file_systems(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Fstatfs, Openat, Pipe2, Statfs, Unlinkat};
        const B: i64 = -EBADF;
        const F: i64 = -EFAULT;
        const N: i64 = -ENOENT;
        const T: i64 = -ENOTDIR;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, empty) = (path(dir), path(""));
        let (file, none) = (
            path(&format!("{dir}/kept-in")),
            path(&format!("{dir}/none")),
        );
        let slash = path(&format!("{dir}/kept-in/"));
        let beneath = path(&format!("{dir}/kept-in/x"));
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, open, by_path, pipe) = (is(3), is(4), is(5), is(6));
        calls.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        let make = is(O_RDWR | O_CREAT | O_EXCL);
        calls.ask(Openat, &[here, file, make, is(0o600)], 4);
        calls.ask(Openat, &[here, file, is(O_PATH)], 5);
        let ends = calls.room(8, &[6, 0, 0, 0, 7, 0, 0, 0]);
        calls.ask(Pipe2, &[ends, is(0)], 0);

        // The same is said, however it is asked. How much is free may change meanwhile.
        let (room, first) = calls.room_of_statfs();
        calls.ask(Statfs, &[file, room], 0);
        let again = [
            (Statfs, dir_of_all),
            (Fstatfs, top),
            (Fstatfs, open),
            (Fstatfs, is(HIGH | 4)),
            (Fstatfs, by_path),
        ];
        let same = |calls: &mut Self| {
            let (room, place) = calls.room_of_statfs();
            for at in [
                STATFS_TYPE,
                STATFS_BSIZE,
                STATFS_BLOCKS,
                STATFS_FSID,
                STATFS_FRSIZE,
                STATFS_FLAGS,
            ] {
                calls.holds(place + at as u64, Fill::As(first + at as u64, 8));
            }
            room
        };
        for (call, of) in again {
            let room = same(&mut calls);
            calls.ask(call, &[of, room], 0);
        }
        let (room, place) = calls.room_of_nothing(PIPEFS_MAGIC);
        let flags = Fill::These(ST_VALID.to_le_bytes().into());
        calls.holds(place + STATFS_FLAGS as u64, flags);
        calls.ask(Fstatfs, &[pipe, room], 0);

        // Nothing comes to the room, and what is wrong with it is seen last.
        let untouched = calls.put(&[UNTOUCHED; STATFS_BYTES]);
        for (call, of, want) in [
            (Statfs, none, N),
            (Statfs, empty, N),
            (Statfs, slash, T),
            (Statfs, beneath, T),
            (Statfs, NOWHERE, F),
            (Statfs, NULL, F),
            (Fstatfs, is(CLOSED), B),
            (Fstatfs, is(u64::MAX), B),
            (Fstatfs, here, B),
        ] {
            calls.ask(call, &[of, untouched], want);
            calls.ask(call, &[of, NOWHERE], want);
        }
        for (call, of) in [(Statfs, file), (Fstatfs, open), (Fstatfs, pipe)] {
            calls.ask(call, &[of, NOWHERE], F);
            calls.ask(call, &[of, NULL], F);
        }

        // One that was removed is where it was.
        calls.ask(Unlinkat, &[here, file, is(0)], 0);
        for of in [open, by_path] {
            let room = same(&mut calls);
            calls.ask(Fstatfs, &[of, room], 0);
        }
        calls.ask(Statfs, &[file, untouched], N);
        for fd in 3..=7 {
            calls.ask(Close, &[is(fd)], 0);
        }
        calls
    }

    /// What `statfs` and `fstatfs` say of what is not on a disk. How it is mounted is up to
    /// the machine, and so is how much `/dev` may hold.
    pub fn file_systems_of_no_disk() -> Self {
        use Syscall::{Close, Eventfd2, Fstatfs, MemfdCreate, Openat, Socketpair, Statfs};
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (proc, own) = (path("/proc"), path("/proc/self/status"));
        let (sys, null, name) = (path("/sys"), path("/dev/null"), path("m"));
        for fd in 3..=12 {
            calls.ask_for(Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        calls.ask(Openat, &[here, own, is(O_RDONLY)], 3);
        calls.ask(Openat, &[here, null, is(O_RDONLY)], 4);
        calls.ask(Eventfd2, &[is(0), is(0)], 5);
        let ends = calls.room(8, &[6, 0, 0, 0, 7, 0, 0, 0]);
        let (unix, stream) = (is(u64::from(AF_UNIX)), is(SOCK_STREAM));
        calls.ask(Socketpair, &[unix, stream, is(0), ends], 0);
        calls.ask(MemfdCreate, &[name, is(0)], 8);

        for (call, of, kind) in [
            (Statfs, proc, PROC_SUPER_MAGIC),
            (Statfs, own, PROC_SUPER_MAGIC),
            (Fstatfs, is(3), PROC_SUPER_MAGIC),
            (Statfs, sys, SYSFS_MAGIC),
            (Fstatfs, is(5), ANON_INODE_FS_MAGIC),
            (Fstatfs, is(6), SOCKFS_MAGIC),
            (Fstatfs, is(8), TMPFS_MAGIC),
        ] {
            let (room, _) = calls.room_of_nothing(kind);
            calls.ask(call, &[of, room], 0);
        }
        for (call, of) in [(Statfs, null), (Fstatfs, is(4))] {
            let (room, place) = calls.room_of_statfs();
            for (at, word) in [(STATFS_TYPE, TMPFS_MAGIC), (STATFS_BSIZE, PAGE)] {
                calls.holds(place + at as u64, Fill::These(word.to_le_bytes().into()));
            }
            calls.ask(call, &[of, room], 0);
        }
        for fd in 3..=8 {
            calls.ask(Close, &[is(fd)], 0);
        }
        calls
    }

    /// Random bytes: as many as asked for, and what is refused.
    pub fn random() -> Self {
        use Syscall::Getrandom;
        const BOTH: u64 = GRND_RANDOM | GRND_INSECURE;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        for (len, flags) in [
            (2000, 0),
            (256, HIGH),
            (264, GRND_NONBLOCK),
            (8, GRND_RANDOM),
            (8, GRND_INSECURE | GRND_NONBLOCK),
        ] {
            let room = calls.room_for(len, Fill::New(len));
            calls.ask(Getrandom, &[room, is(len as u64), is(flags)], len as i64);
        }
        // The last byte that is asked for is the last one that is written.
        let room = calls.room(16, &[]);
        if let Arg::At(place) = room {
            calls.holds(place, Fill::Any(5));
        }
        calls.ask(Getrandom, &[room, is(5), is(0)], 5);
        for (args, want) in [
            ([NOWHERE, is(0), is(0)], 0),
            ([NOWHERE, is(8), is(0)], -EFAULT),
            ([NOWHERE, is(8), is(8)], -EINVAL),
            ([NOWHERE, is(8), is(BOTH)], -EINVAL),
        ] {
            calls.ask(Getrandom, &args, want);
        }
        calls
    }

    /// Random bytes where the program's memory ends: it gets as many as there is room for.
    /// Linux counts them in blocks of 64 bytes there, so no other number is asked for.
    pub fn random_at_the_end() -> Self {
        use Syscall::Getrandom;
        const P: i64 = PAGE as i64;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let (rights, how) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        let pages = [NULL, is(2 * PAGE), is(rights), is(how), is(u64::MAX), NULL];
        let pages = calls.maps(pages);
        calls.ask(Syscall::Munmap, &[Arg::Got(pages, P), is(PAGE)], 0);
        for (room, len) in [(64, 65), (128, 500), (320, 3000)] {
            let to = Arg::Got(pages, P - room);
            calls.ask(Getrandom, &[to, is(len), is(0)], room);
        }
        let beyond = Arg::Got(pages, P);
        calls.ask(Getrandom, &[beyond, is(8), is(0)], -EFAULT);
        calls.ask(Syscall::Munmap, &[Arg::Got(pages, 0), is(PAGE)], 0);
        calls
    }

    /// The times that a program gives a file, and what is refused. `dir` is as it was
    /// afterwards.
    pub fn times_to_set(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{Close, Futimesat, Mkdirat, Openat, Unlinkat, Utime, Utimensat, Utimes};
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const N: i64 = -ENOENT;
        const B: i64 = -EBADF;
        const STILL: &str = "---";
        const BOTH: &str = "!!n";
        const IN: u64 = 4;
        const FILE: u64 = 5;
        const READER: u64 = 6;
        const PATH: u64 = 7;
        const EMPTY_PATH: u64 = AT_EMPTY_PATH;
        const NOW: i64 = UTIME_NOW as i64;
        const OMIT: i64 = UTIME_OMIT as i64;
        let is = Arg::Is;
        let mut steps = Steps::new(isa);
        let mut path = |name: &str| steps.calls.put(format!("{name}\0").as_bytes());
        let (dir_of_all, names) = (path(dir), path("set"));
        let (f, none, empty, slash) = (path("f"), path("none"), path(""), path("f/"));
        let full = path(&format!("{dir}/set/f"));
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (top, within, closed) = (is(3), is(IN), is(CLOSED));
        let (file, reader, by_path) = (is(FILE), is(READER), is(PATH));

        steps.ask(Openat, &[here, dir_of_all, is(directory)], 3);
        steps.ask(Mkdirat, &[top, names, is(0o700)], 0);
        let mut dir = Watched::dir((within, None), 0o700);
        let open = [top, names, is(directory)];
        steps.step((Openat, &open, IN as i64), &mut [(&mut dir, "n==")]);
        let mut one = Watched::file((within, Some(f)), 0o600);
        let create = [within, f, is(O_WRONLY | O_CREAT | O_EXCL), is(0o600)];
        steps.step(
            (Openat, &create, FILE as i64),
            &mut [(&mut one, "n=="), (&mut dir, "-nn")],
        );
        for (flags, fd) in [(O_RDONLY, READER), (O_PATH, PATH)] {
            steps.ask(Openat, &[within, f, is(flags)], fd as i64);
        }

        // What the call makes of each pair, and what of the seconds beside a word that
        // means something else. A refused one changes nothing.
        for (times, want, moved) in [
            (SET, 0, BOTH),
            ([(0, NOW), (0, NOW)], 0, "nnn"),
            ([(5, 6), (0, OMIT)], 0, "!-n"),
            ([(0, OMIT), (7, 8)], 0, "-!n"),
            ([(0, NOW), (0, OMIT)], 0, "n-n"),
            ([(0, OMIT), (0, NOW)], 0, "-nn"),
            ([(5, 6), (0, NOW)], 0, "!nn"),
            ([(-9, NOW), (1 << 40, OMIT)], 0, "n-n"),
            ([(0, OMIT), (0, OMIT)], 0, STILL),
            (SET, 0, BOTH),
            (SET, 0, "--n"),
            ([(5, 6), (7, 1_000_000_000)], I, STILL),
            ([(5, -1), (7, 8)], I, STILL),
            ([(5, 1_000_000_000), (0, OMIT)], I, STILL),
            ([(0, NOW), (7, -1)], I, STILL),
        ] {
            let times = steps.calls.two_times(times);
            steps.step(
                (Utimensat, &[within, f, times, is(0)], want),
                &mut [(&mut one, moved), (&mut dir, STILL)],
            );
        }
        steps.step(
            (Utimensat, &[within, f, NULL, is(0)], 0),
            &mut [(&mut one, "nnn"), (&mut dir, STILL)],
        );

        // Which file is meant.
        let set = steps.calls.two_times(SET);
        for args in [
            [file, NULL, set, is(0)],
            [reader, NULL, set, is(0)],
            [by_path, empty, set, is(EMPTY_PATH)],
            [reader, empty, set, is(EMPTY_PATH)],
            [closed, full, set, is(0)],
            [within, f, set, is(AT_SYMLINK_NOFOLLOW | HIGH)],
            [within, f, set, is(EMPTY_PATH)],
        ] {
            steps.step((Utimensat, &args, 0), &mut [(&mut one, BOTH)]);
            steps.step(
                (Utimensat, &[within, f, NULL, is(0)], 0),
                &mut [(&mut one, "nnn")],
            );
        }
        for args in [
            [within, empty, set, is(EMPTY_PATH)],
            [within, NULL, set, is(0)],
            [top, names, set, is(0)],
        ] {
            steps.step(
                (Utimensat, &args, 0),
                &mut [(&mut dir, BOTH), (&mut one, STILL)],
            );
            steps.step(
                (Utimensat, &[within, NULL, NULL, is(0)], 0),
                &mut [(&mut dir, "nnn")],
            );
        }

        // What is refused, and what is looked at first.
        let neither = steps.calls.two_times([(0, OMIT), (0, OMIT)]);
        let bad = steps.calls.two_times([(0, -1), (0, 0)]);
        for (args, want) in [
            ([within, NOWHERE, NOWHERE, is(1)], F),
            ([closed, NOWHERE, neither, is(1)], 0),
            ([closed, NULL, neither, is(0)], 0),
            ([within, NOWHERE, bad, is(1)], I),
            ([within, NOWHERE, bad, is(AT_REMOVEDIR)], I),
            ([within, NOWHERE, bad, is(0)], F),
            ([within, none, bad, is(0)], N),
            ([within, empty, set, is(0)], N),
            ([within, slash, set, is(0)], -ENOTDIR),
            ([file, f, set, is(0)], -ENOTDIR),
            ([closed, f, set, is(0)], B),
            ([closed, empty, set, is(EMPTY_PATH)], B),
            ([here, NULL, set, is(0)], F),
            ([here, NULL, set, is(1)], I),
            ([file, NULL, set, is(EMPTY_PATH)], I),
            ([closed, NULL, bad, is(AT_SYMLINK_NOFOLLOW)], I),
            ([closed, NULL, bad, is(0)], B),
            ([by_path, NULL, bad, is(0)], B),
            ([file, NULL, bad, is(0)], I),
        ] {
            steps.ask(Utimensat, &args, want);
        }

        // Every time that the inode of an ext4 has room for (`fos-k2d41` asked for them).
        for (seconds, nanos) in [
            (-(1 << 31), 999_999_999),
            (-2, 1),
            (0, 0),
            ((1 << 31) - 1, 999_999_999),
            (1 << 31, 0),
            ((1 << 32) + 5, 6),
            (15_032_385_535, 999_999_999),
        ] {
            let times = [(seconds, nanos), (-seconds.min(1 << 31), nanos)];
            let to = steps.calls.two_times(times);
            steps.ask(Utimensat, &[within, f, to, is(0)], 0);
            let changed = steps.calls.moment(steps.nap);
            let seen = Seen {
                file: one.last,
                mode: one.mode,
                links: one.links,
                size: one.size,
                times: [
                    Time::Is(times[0].0, nanos),
                    Time::Is(times[1].0, nanos),
                    Time::Within(steps.before, changed),
                ],
            };
            steps.calls.sees(isa, one.at, seen);
            steps.before = changed;
        }

        if isa == TargetIsa::X86_64 {
            // These take whole seconds, or microseconds, which they look at first.
            steps.step(
                (Utimensat, &[within, f, NULL, is(0)], 0),
                &mut [(&mut one, "nnn")],
            );
            let whole = [i64::to_le_bytes(9), i64::to_le_bytes(-9)].concat();
            let whole = steps.calls.put(&whole);
            let micros = [
                [(5, 6), (7, 8)],
                [(5, 1_000_000), (7, 8)],
                [(5, 6), (7, -1)],
            ];
            let [micros, too_many, too_few] = micros.map(|times| steps.calls.two_times(times));
            for (call, args, times) in [
                (Utime, [full, whole, is(0)], [(9, 0), (-9, 0)]),
                (Utimes, [full, micros, is(0)], [(5, 6000), (7, 8000)]),
                (Utime, [full, whole, is(0)], [(9, 0), (-9, 0)]),
                (Futimesat, [within, f, micros], [(5, 6000), (7, 8000)]),
                (Utime, [full, whole, is(0)], [(9, 0), (-9, 0)]),
                (Futimesat, [file, NULL, micros], [(5, 6000), (7, 8000)]),
            ] {
                steps.ask(call, &args, 0);
                let changed = steps.calls.moment(steps.nap);
                let [read, modified] = times.map(|(seconds, nanos)| Time::Is(seconds, nanos));
                let seen = Seen {
                    file: one.last,
                    mode: one.mode,
                    links: one.links,
                    size: one.size,
                    times: [read, modified, Time::Within(steps.before, changed)],
                };
                one.last = Some(steps.calls.sees(isa, one.at, seen));
                steps.before = changed;
            }
            for (call, args) in [
                (Utime, [full, NULL, is(0)]),
                (Utimes, [full, NULL, is(0)]),
                (Futimesat, [within, f, NULL]),
                (Futimesat, [file, NULL, NULL]),
            ] {
                steps.step((call, &args, 0), &mut [(&mut one, "nnn")]);
            }
            for (call, args, want) in [
                (Utime, [NOWHERE, NOWHERE, is(0)], F),
                (Utime, [NULL, whole, is(0)], F),
                (Utime, [none, whole, is(0)], N),
                (Utimes, [NOWHERE, too_many, is(0)], I),
                (Utimes, [NOWHERE, too_few, is(0)], I),
                (Utimes, [NOWHERE, micros, is(0)], F),
                (Utimes, [NULL, micros, is(0)], F),
                (Futimesat, [closed, NOWHERE, too_many], I),
                (Futimesat, [closed, NULL, micros], B),
                (Futimesat, [closed, f, micros], B),
                (Futimesat, [within, empty, micros], N),
            ] {
                steps.ask(call, &args, want);
            }
        }

        let mut calls = steps.calls;
        calls.ask(Unlinkat, &[within, f, is(0)], 0);
        calls.ask(Unlinkat, &[top, names, is(AT_REMOVEDIR)], 0);
        for fd in [PATH, READER, FILE, IN, 3] {
            calls.ask(Close, &[is(fd)], 0);
        }
        calls
    }

    /// Open a new file of `memfd_create` on the descriptor `fd`, with [`DIGITS`] in it.
    fn in_memory(&mut self, flags: u64, fd: u64) {
        let (name, digits) = (self.put(b"m\0"), self.put(DIGITS));
        let args = [name, Arg::Is(flags)];
        self.ask(Syscall::MemfdCreate, &args, fd as i64);
        self.ask(Syscall::Write, &[Arg::Is(fd), digits, Arg::Is(10)], 10);
    }

    /// Ask for `more` seals on what `fd` has open, which has `then` after that.
    fn seals(&mut self, fd: u64, more: u64, want: i64, then: u64) {
        let (fd, add, get) = (Arg::Is(fd), Arg::Is(F_ADD_SEALS), Arg::Is(F_GET_SEALS));
        self.ask(Syscall::Fcntl, &[fd, add, Arg::Is(more)], want);
        self.ask(Syscall::Fcntl, &[fd, get], then as i64);
    }

    /// The mode of what `fd` has open, with the type of the file.
    fn has_mode(&mut self, isa: TargetIsa, fd: u64, mode: u16) {
        let places = StatPlaces::of(isa);
        let (place, len) = (self.next(), places.len as usize);
        let room = self.room_for(len, Fill::Any(len));
        let mode = (S_IFREG as u32 | u32::from(mode)).to_le_bytes();
        self.holds(place + places.mode, Fill::These(mode.into()));
        self.ask(Syscall::Fstat, &[Arg::Is(fd), room], 0);
    }

    /// Files that are in memory and in no directory: what `memfd_create` refuses, what such a
    /// file is, and what each of its seals keeps.
    pub fn files_in_memory(isa: TargetIsa) -> Self {
        use Syscall::{
            Close, Dup, Fchdir, Fchmod, Fcntl, Fsync, Ftruncate, Lseek, MemfdCreate, Mmap, Munmap,
            Pread64, Pwrite64, Pwritev, Setrlimit, Umask, Write,
        };
        const B: i64 = -EBADF;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const P: i64 = -EPERM;
        const MODES: u64 = MFD_EXEC | MFD_NOEXEC_SEAL;
        const FLAGS: u64 = MODES | MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB;
        const CHANGES: u64 = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
        const WHOLE: u64 = CHANGES | F_SEAL_EXEC;
        let is = Arg::Is;
        let one = is(3);
        let mut calls = Self::afresh();
        let [empty, name, longest, too_long] = [0, 5, 249, 250].map(|len| {
            let name = [vec![b'n'; len], vec![0]].concat();
            calls.put(&name)
        });
        let letters = calls.put(b"abcdefghij");

        // The flags come before the name, and they are 32 bits.
        for bit in (0..32).map(|bit| 1 << bit).filter(|bit| bit & FLAGS == 0) {
            for name in [name, NOWHERE] {
                calls.ask(MemfdCreate, &[name, is(bit)], I);
            }
        }
        calls.ask(MemfdCreate, &[NOWHERE, is(MODES)], I);
        for (name, want) in [(NOWHERE, F), (NULL, F), (too_long, I)] {
            calls.ask(MemfdCreate, &[name, is(0)], want);
        }
        for (name, fd) in [(empty, 3), (longest, 4)] {
            calls.ask(MemfdCreate, &[name, is(HIGH)], fd);
        }
        // It ends where the program's memory does, but it has to end.
        let (rights, how) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        let pages = calls.maps([NULL, is(2 * PAGE), is(rights), is(how), is(u64::MAX), NULL]);
        calls.ask(Munmap, &[Arg::Got(pages, PAGE as i64), is(PAGE)], 0);
        calls.ask(Write, &[one, name, is(6)], 6);
        for (len, want) in [(6, 5), (5, F)] {
            let end = Arg::Got(pages, PAGE as i64 - len);
            calls.ask(Pread64, &[one, end, is(len as u64), is(0)], len);
            calls.ask(MemfdCreate, &[end, is(0)], want);
        }
        calls.closes_from(3);

        // What it is. The umask takes nothing away.
        let was = calls.rows.len();
        calls.ask_for(Umask, &[is(0o077)], Want::Any);
        let nap = calls.time(0, NAP_NS);
        let before = calls.moment(nap);
        calls.ask(MemfdCreate, &[name, is(0)], 3);
        let made = calls.moment(nap);
        calls.says(3, O_RDWR | super::file_calls::largefile(isa), false);
        let mut seen = Seen {
            file: None,
            mode: S_IFREG as u16 | 0o777,
            links: Some(0),
            size: Some(0),
            times: [Time::Within(before, made); 3],
        };
        let sectors = StatPlaces::of(isa).sectors;
        let place = calls.sees(isa, (one, None), seen);
        calls.holds(place + sectors, Fill::These(vec![0; 8]));
        calls.ask(Write, &[one, letters, is(10)], 10);
        let written = calls.moment(nap);
        seen.size = Some(10);
        seen.times[1..].fill(Time::Within(made, written));
        let place = calls.sees(isa, (one, None), seen);
        let page = (PAGE / 512).to_le_bytes();
        calls.holds(place + sectors, Fill::These(page.into()));
        calls.ask(Fsync, &[one], 0);
        calls.ask(Fchdir, &[one], -ENOTDIR);
        calls.ask(Umask, &[Arg::Got(was, 0)], 0o077);
        calls.closes_from(3);

        // The flags say who may run it and which seals it starts with.
        for (flags, seals, mode) in [
            (0, F_SEAL_SEAL, 0o777),
            (MFD_CLOEXEC, F_SEAL_SEAL, 0o777),
            (MFD_EXEC, F_SEAL_SEAL, 0o777),
            (MFD_ALLOW_SEALING, 0, 0o777),
            (MFD_ALLOW_SEALING | MFD_EXEC, 0, 0o777),
            (MFD_NOEXEC_SEAL, F_SEAL_EXEC, 0o666),
            (MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL, F_SEAL_EXEC, 0o666),
        ] {
            calls.in_memory(flags, 3);
            calls.ask(
                Fcntl,
                &[one, is(F_GETFD)],
                (flags & MFD_CLOEXEC != 0).into(),
            );
            calls.ask(Fcntl, &[one, is(F_GET_SEALS)], seals as i64);
            calls.has_mode(isa, 3, mode);
            calls.ask(Close, &[one], 0);
        }

        // Another size, smaller and larger, and four bytes inside and across the end. After
        // that it has as many bytes as the last number says.
        for (seal, seals, [less, more, inside, across], size) in [
            (0, 0, [0, 0, 4, 4], 22),
            (F_SEAL_SHRINK, F_SEAL_SHRINK, [P, 0, 4, 4], 22),
            (F_SEAL_GROW, F_SEAL_GROW, [0, P, 4, P], 5),
            (F_SEAL_WRITE, F_SEAL_WRITE, [0, 0, P, P], 20),
            (F_SEAL_FUTURE_WRITE, F_SEAL_FUTURE_WRITE, [0, 0, P, P], 20),
            (F_SEAL_EXEC, WHOLE, [P; 4], 10),
        ] {
            let last = if across == P { size - 2 } else { size - 4 };
            calls.in_memory(MFD_ALLOW_SEALING, 3);
            calls.seals(3, seal, 0, seals);
            for (size, want) in [(10, 0), (5, less), (20, more), (u64::MAX, I)] {
                calls.ask(Ftruncate, &[one, is(size)], want);
            }
            for (from, len, at, want) in [
                (letters, 4, 0, inside),
                (letters, 4, last, across),
                (NOWHERE, 0, 0, 0),
                (letters, 0, 100, 0),
                (letters, 4, u64::MAX, I),
            ] {
                calls.ask(Pwrite64, &[one, from, is(len), is(at)], want);
            }
            calls.ask(Lseek, &[one, is(0), is(SEEK_END)], size as i64);
            calls.ask(Close, &[one], 0);
        }

        // Nothing is written of a write that goes across the end, wherever its parts are.
        calls.in_memory(MFD_ALLOW_SEALING, 3);
        calls.seals(3, F_SEAL_GROW, 0, F_SEAL_GROW);
        for (parts, at, want) in [
            ([(letters, 4), (NOWHERE, 4)], 0, 4),
            ([(letters, 4), (NOWHERE, 4)], 8, P),
            ([(NOWHERE, 0), (letters, 4)], 4, 4),
            ([(NOWHERE, 0), (letters, 4)], 8, P),
        ] {
            let list = calls.list(&parts);
            calls.ask(Pwritev, &[one, list, is(2), is(at)], want);
        }
        calls.ask(Pwritev, &[one, NOWHERE, is(2), is(8)], F);
        // One that is refused leaves the place of the descriptor where it is.
        calls.ask(Lseek, &[one, is(8), is(SEEK_SET)], 8);
        for (len, want) in [(3, P), (2, 2), (1, P)] {
            calls.ask(Write, &[one, letters, is(len)], want);
        }
        calls.ask(Lseek, &[one, is(0), is(SEEK_CUR)], 10);
        // What is appended is beyond the end, whatever place the call names.
        calls.ask(Fcntl, &[one, is(F_SETFL), is(O_APPEND)], 0);
        calls.ask(Write, &[one, letters, is(1)], P);
        calls.ask(Pwrite64, &[one, letters, is(1), is(0)], P);
        let room = calls.room(16, b"abcdabcdab");
        calls.ask(Pread64, &[one, room, is(16), is(0)], 10);
        calls.closes_from(3);

        // Who adds one and which there are. Every descriptor of the file has the same.
        calls.in_memory(MFD_ALLOW_SEALING, 3);
        calls.ask(Dup, &[one], 4);
        for bit in (0..32).map(|bit| 1 << bit) {
            if bit & (F_SEAL_SEAL | WHOLE) == 0 {
                calls.seals(3, bit | F_SEAL_GROW, I, 0);
            }
        }
        let both = F_SEAL_SHRINK | F_SEAL_GROW;
        for (fd, more, want, then) in [
            (3, HIGH, 0, 0),
            (4, F_SEAL_SHRINK, 0, F_SEAL_SHRINK),
            (3, F_SEAL_GROW, 0, both),
            (3, F_SEAL_GROW, 0, both),
            (4, F_SEAL_SEAL, 0, both | F_SEAL_SEAL),
            (3, F_SEAL_WRITE, P, both | F_SEAL_SEAL),
            (3, 0, P, both | F_SEAL_SEAL),
            (3, F_SEAL_EXEC << 1, I, both | F_SEAL_SEAL),
        ] {
            calls.seals(fd, more, want, then);
        }
        calls.closes_from(3);

        // Who may run it stays as it is. If somebody may, all of it does.
        let modes = [
            (
                0o700,
                WHOLE,
                [(0o600, P), (0o711, P), (0o4700, 0), (0o744, 0)],
            ),
            (
                0o600,
                F_SEAL_EXEC,
                [(0o700, P), (0o610, P), (0o644, 0), (0o640, 0)],
            ),
        ];
        for (mode, seals, changes) in modes {
            calls.in_memory(MFD_ALLOW_SEALING, 3);
            calls.ask(Fchmod, &[one, is(mode)], 0);
            calls.seals(3, F_SEAL_EXEC, 0, seals);
            for (mode, want) in changes {
                calls.ask(Fchmod, &[one, is(mode)], want);
            }
            calls.has_mode(isa, 3, changes[3].0 as u16);
            calls.ask(Close, &[one], 0);
        }

        // Mapped for the program alone it is a copy, which no seal keeps from changing.
        calls.in_memory(MFD_ALLOW_SEALING, 3);
        calls.seals(3, WHOLE, 0, WHOLE);
        calls.in_memory(0, 4);
        let copy = calls.maps([NULL, is(PAGE), is(rights), is(MAP_PRIVATE), one, is(0)]);
        let (copy, part) = (Arg::Got(copy, 0), Arg::Got(copy, 6));
        calls.ask(Pwrite64, &[is(4), letters, is(10), is(0)], 10);
        calls.ask(Pread64, &[is(4), part, is(2), is(0)], 2);
        calls.ask(Pwrite64, &[is(4), copy, is(10), is(0)], 10);
        for (fd, bytes) in [(4, &b"012345ab89"[..]), (3, DIGITS)] {
            let room = calls.room(10, bytes);
            calls.ask(Pread64, &[is(fd), room, is(10), is(0)], 10);
        }
        calls.closes_from(3);
        // Memory that writes to the file is a write.
        for seal in [F_SEAL_WRITE, F_SEAL_FUTURE_WRITE] {
            calls.in_memory(MFD_ALLOW_SEALING, 3);
            calls.seals(3, seal, 0, seal);
            for kind in [MAP_SHARED, MAP_SHARED_VALIDATE] {
                for prot in [PROT_WRITE, rights, rights | PROT_EXEC] {
                    let args = [NULL, is(PAGE), is(prot), is(kind), one, is(0)];
                    calls.ask(Mmap, &args, P);
                }
            }
            calls.ask(Close, &[one], 0);
        }

        // A pipe has none, and only who writes is told so.
        calls.pipes([3, 4]);
        for (fd, add, get) in [(3, P, I), (4, I, I), (CLOSED, B, B)] {
            calls.ask(Fcntl, &[is(fd), is(F_ADD_SEALS), is(F_SEAL_GROW)], add);
            calls.ask(Fcntl, &[is(fd), is(F_GET_SEALS)], get);
        }
        // That no descriptor is free comes last.
        let none = calls.put(&soft_and_hard(5, 12));
        calls.ask(Setrlimit, &[is(RLIMIT_NOFILE), none], 0);
        for (name, flags, want) in [
            (name, 0, -EMFILE),
            (name, MFD_HUGETLB, -EMFILE),
            (NOWHERE, 0, F),
            (NOWHERE, MFD_HUGETLB, F),
            (too_long, 0, I),
            (NOWHERE, MODES, I),
            (NOWHERE, MODES | MFD_HUGETLB, I),
        ] {
            calls.ask(MemfdCreate, &[name, is(flags)], want);
        }
        calls
    }

    /// What is written from no memory to a file whose seal is in the way. Linux 6.12 looks at
    /// the first byte before the seal and answers `EFAULT`, which is `refused` here, and 7.0
    /// answers `EPERM`.
    pub fn sealed_against_no_memory(refused: i64) -> Self {
        use Syscall::{Close, Pwrite64, Pwritev};
        let is = Arg::Is;
        let one = is(3);
        let mut calls = Self::afresh();
        let digits = calls.put(DIGITS);
        let list = calls.list(&[(NOWHERE, 4), (digits, 4)]);
        for (seal, inside) in [
            (F_SEAL_WRITE, refused),
            (F_SEAL_FUTURE_WRITE, refused),
            (F_SEAL_GROW, -EFAULT),
        ] {
            calls.in_memory(MFD_ALLOW_SEALING, 3);
            calls.seals(3, seal, 0, seal);
            for (at, want) in [(0, inside), (8, refused)] {
                calls.ask(Pwrite64, &[one, NOWHERE, is(4), is(at)], want);
                calls.ask(Pwritev, &[one, list, is(2), is(at)], want);
            }
            calls.ask(Close, &[one], 0);
        }
        calls
    }

    /// A file that is in memory and has the name `file`: its one seal is the one that lets no
    /// other come, and nothing holds its bytes. The name is gone afterwards.
    pub fn named_in_memory(file: &str) -> Self {
        use Syscall::{Fcntl, Ftruncate, Openat, Unlinkat, Write};
        let is = Arg::Is;
        let mut calls = Self::afresh();
        let path = calls.put(format!("{file}\0").as_bytes());
        let digits = calls.put(DIGITS);
        let here = is(i64::from(AT_FDCWD) as u64);
        let make = [here, path, is(O_RDWR | O_CREAT | O_TRUNC), is(0o600)];
        calls.ask(Openat, &make, 3);
        calls.ask(Write, &[is(3), digits, is(10)], 10);
        calls.ask(Fcntl, &[is(3), is(F_GET_SEALS)], F_SEAL_SEAL as i64);
        for (more, want) in [
            (0, -EPERM),
            (F_SEAL_SHRINK, -EPERM),
            (F_SEAL_EXEC << 1, -EINVAL),
        ] {
            calls.seals(3, more, want, F_SEAL_SEAL);
        }
        calls.ask(Ftruncate, &[is(3), is(4)], 0);
        calls.ask(Openat, &[here, path, is(O_RDONLY)], 4);
        calls.seals(4, F_SEAL_SHRINK, -EPERM, F_SEAL_SEAL);
        calls.ask(Unlinkat, &[here, path, is(0)], 0);
        calls.seals(3, F_SEAL_SHRINK, -EPERM, F_SEAL_SEAL);
        calls.closes_from(3);
        calls
    }

    /// What `/proc` says of a file that `memfd_create` made, and what the path there leads to:
    /// the file, opened once more or changed. `dir` is as it was afterwards.
    pub fn files_in_memory_of_proc(isa: TargetIsa, dir: &str) -> Self {
        use Syscall::{
            Close, Execve, Fchmodat, Fcntl, Ftruncate, Linkat, Lseek, MemfdCreate, Openat, Read,
            Readlinkat, Truncate, Write,
        };
        const B: i64 = -EBADF;
        const I: i64 = -EINVAL;
        const P: i64 = -EPERM;
        let is = Arg::Is;
        let mut calls = Self::afresh();
        let mut path = |name: &str| calls.put(format!("{name}\0").as_bytes());
        let (held, dir, new) = (path("/proc/self/fd/3"), path(dir), path("new"));
        let (null, shared) = (path("/dev/null"), path("/dev/shm/fos-named"));
        let digits = calls.put(DIGITS);
        let here = is(i64::from(AT_FDCWD) as u64);
        let (directory, _) = open_bits(isa);
        let (one, again) = (is(3), is(4));

        // Its name is only there to be read. It can have a slash, and need not have a byte.
        for name in ["", "a/b\n", &"n".repeat(249)] {
            let text = format!("/memfd:{name} (deleted)");
            let name = calls.put(format!("{name}\0").as_bytes());
            calls.ask(MemfdCreate, &[name, is(0)], 3);
            for limit in [5, 300] {
                let bytes = &text.as_bytes()[..text.len().min(limit)];
                let room = calls.room(limit, bytes);
                let args = [here, held, room, is(limit as u64)];
                calls.ask(Readlinkat, &args, bytes.len() as i64);
            }
            calls.ask(Close, &[one], 0);
        }

        // It is one file with a place for each opening, which has its own access.
        calls.in_memory(MFD_ALLOW_SEALING, 3);
        calls.ask(Openat, &[here, held, is(O_RDONLY)], 4);
        calls.says(4, O_RDONLY | super::file_calls::largefile(isa), false);
        let room = calls.room(8, &DIGITS[..4]);
        calls.ask(Read, &[again, room, is(4)], 4);
        calls.ask(Lseek, &[one, is(0), is(SEEK_CUR)], 10);
        calls.ask(Write, &[again, digits, is(1)], B);
        calls.ask(Ftruncate, &[again, is(1)], I);
        for (fd, more, want, then) in [
            (4, F_SEAL_GROW, P, 0),
            (4, F_SEAL_EXEC << 1, P, 0),
            (3, F_SEAL_GROW, 0, F_SEAL_GROW),
            (4, 0, P, F_SEAL_GROW),
        ] {
            calls.seals(fd, more, want, then);
        }
        calls.ask(Close, &[again], 0);
        calls.ask(Openat, &[here, held, is(O_PATH)], 4);
        for command in [F_ADD_SEALS, F_GET_SEALS] {
            calls.ask(Fcntl, &[again, is(command), is(0)], B);
        }
        calls.closes_from(3);

        // The path is no way around a seal.
        let empties = O_RDONLY | O_TRUNC;
        for (seal, [less, more], opens) in [
            (0, [0, 0], 4),
            (F_SEAL_SHRINK, [P, 0], P),
            (F_SEAL_GROW, [0, P], 4),
            (F_SEAL_WRITE, [0, 0], 4),
            (F_SEAL_FUTURE_WRITE, [0, 0], 4),
            (F_SEAL_EXEC, [P, P], P),
        ] {
            calls.in_memory(MFD_ALLOW_SEALING, 3);
            if seal != 0 {
                calls.ask(Fcntl, &[one, is(F_ADD_SEALS), is(seal)], 0);
            }
            for (size, want) in [(10, 0), (5, less), (20, more)] {
                calls.ask(Truncate, &[held, is(size)], want);
            }
            let size = match (less, more) {
                (_, 0) => 20,
                (0, _) => 5,
                _ => 10,
            };
            calls.ask(Lseek, &[one, is(0), is(SEEK_END)], size);
            // Only one that empties it is refused, not one that may write.
            calls.ask(Openat, &[here, held, is(O_RDWR)], 4);
            calls.ask(Close, &[again], 0);
            calls.ask(Openat, &[here, held, is(empties)], opens);
            let left = if opens == 4 { 0 } else { size };
            calls.ask(Lseek, &[one, is(0), is(SEEK_END)], left);
            let run = if seal == F_SEAL_EXEC { P } else { 0 };
            calls.ask(Fchmodat, &[here, held, is(0o600)], run);
            calls.closes_from(3);
        }
        // A program is started from it only if somebody may run it.
        let nothing = calls.put(&[0; 8]);
        calls.in_memory(MFD_NOEXEC_SEAL, 3);
        calls.ask(Execve, &[held, nothing, nothing], -EACCES);
        calls.closes_from(3);
        // One without a byte has none to keep.
        calls.ask(MemfdCreate, &[new, is(MFD_ALLOW_SEALING)], 3);
        calls.seals(3, F_SEAL_SHRINK, 0, F_SEAL_SHRINK);
        calls.ask(Openat, &[here, held, is(empties)], 4);
        calls.ask(Close, &[again], 0);

        // It gets no name on another file system, also where files are in memory too.
        calls.ask(Openat, &[here, dir, is(directory)], 4);
        let follow = is(AT_SYMLINK_FOLLOW);
        for (dir, name) in [(again, new), (here, shared)] {
            calls.ask(Linkat, &[here, held, dir, name, follow], -EXDEV);
        }
        // A directory and a device have no seals.
        calls.ask(Openat, &[here, null, is(O_RDWR)], 5);
        for (fd, add) in [(4, P), (5, I)] {
            calls.ask(Fcntl, &[is(fd), is(F_ADD_SEALS), is(F_SEAL_GROW)], add);
            calls.ask(Fcntl, &[is(fd), is(F_GET_SEALS)], I);
        }
        calls.closes_from(3);
        calls
    }

    /// The same calls on the kinds of open file that the lab does not have. A
    /// program that writes to an unconnected socket would get a signal that ends
    /// it, so nothing here does.
    pub fn other_files(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const P: i64 = -EPERM;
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

        // The flags that each has, and those that only the owner of a file may
        // set: nobody without privilege owns the first four.
        const BOTH: i64 = O_RDWR as i64;
        const N: i64 = (O_RDWR | O_NONBLOCK) as i64;
        const O: i64 = N | O_NOATIME as i64;
        let large = super::file_calls::largefile(isa) as i64;
        let (fcntl, flags) = (Syscall::Fcntl, [is(F_GETFL)]);
        let set = |flags| [is(F_SETFL), is(flags)];
        calls.each(fcntl, OTHERS, &flags, [BOTH | large, N, N, BOTH, N, N]);
        let both = set(O_NOATIME | O_NONBLOCK);
        calls.each(fcntl, OTHERS, &both, [P, P, P, P, 0, 0]);
        calls.each(fcntl, OTHERS, &flags, [BOTH | large, N, N, BOTH, O, O]);
        calls.each(fcntl, OTHERS, &set(O_NONBLOCK), [0; 6]);
        calls.each(fcntl, OTHERS, &flags, [N | large, N, N, N, N, N]);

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
        calls.each(Syscall::Syncfs, OTHERS, &[], [0; 6]);
        let part = Syscall::SyncFileRange;
        calls.each(part, OTHERS, &[is(0), is(0), is(7)], [S; 6]);
        calls.each(part, OTHERS, &[is(0), is(0), is(8)], [I; 6]);
        calls.each(part, OTHERS, &[ALL, is(0), is(0)], [I; 6]);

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
        let start = [halves, is(2), is(0)];
        calls.each(Syscall::Preadv, OTHERS, &start, [0, S, S, S, S, S]);
        calls.each(Syscall::Pwritev, OTHERS, &start, [8, S, S, S, S, S]);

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

    /// A program that has only its first three files open.
    fn afresh() -> Self {
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        for fd in 3..=15 {
            calls.ask_for(Syscall::Close, &[Arg::Is(fd)], Want::Any);
        }
        calls
    }

    /// Close this descriptor and all that are higher.
    fn closes_from(&mut self, first: u64) {
        let all = [Arg::Is(first), Arg::Is(u64::from(u32::MAX)), NULL];
        self.ask(Syscall::CloseRange, &all, 0);
    }

    /// A bad second part of a short transfer cannot put bytes in the
    /// queue or take them out. The first part of a read can still land.
    fn pipe_copy(&mut self, reader: u64, writer: u64) {
        use Syscall::{Read, Readv, Write, Writev};

        let is = Arg::Is;
        let (r, w) = (is(reader), is(writer));
        let bytes = self.put(b"abcd");
        let untouched = self.room(4, &[]);
        self.ask(Read, &[r, untouched, is(0)], 0);
        self.ask(Write, &[w, NOWHERE, is(0)], 0);
        let bad = self.list(&[(bytes, 3), (NOWHERE, 1)]);
        self.ask(Writev, &[w, bad, is(2)], -EFAULT);
        self.ask(Read, &[r, untouched, is(4)], -EAGAIN);
        self.ask(Write, &[w, bytes, is(4)], 4);
        let prefix = self.room(4, b"abc");
        let bad = self.list(&[(prefix, 3), (NOWHERE, 1)]);
        self.ask(Readv, &[r, bad, is(2)], -EFAULT);
        let whole = self.room(4, b"abcd");
        let only_four = self.list(&[(whole, 4), (NOWHERE, 1)]);
        self.ask(Readv, &[r, only_four, is(2)], 4);
        self.ask(Read, &[r, untouched, is(4)], -EAGAIN);
    }

    /// Open a pipe that never waits. Its ends have these descriptors.
    fn pipes(&mut self, ends: [u64; 2]) {
        let wire = ends.map(|fd| (fd as u32).to_le_bytes());
        let room = self.room(8, wire.as_flattened());
        self.ask(Syscall::Pipe2, &[room, Arg::Is(O_NONBLOCK)], 0);
    }

    /// What the descriptor `fd` says of itself.
    fn says(&mut self, fd: u64, flags: u64, closes: bool) {
        let fd = Arg::Is(fd);
        self.ask(Syscall::Fcntl, &[fd, Arg::Is(F_GETFL)], flags as i64);
        self.ask(Syscall::Fcntl, &[fd, Arg::Is(F_GETFD)], closes.into());
    }

    /// A read of the counter or timer `fd` gives this number.
    fn counts(&mut self, fd: u64, number: u64) {
        let room = self.room(8, &number.to_le_bytes());
        self.ask(Syscall::Read, &[Arg::Is(fd), room, Arg::Is(8)], 8);
    }

    /// A read of the counter or timer `fd` finds nothing.
    fn counts_nothing(&mut self, fd: u64) {
        self.ask(Syscall::Read, &[Arg::Is(fd), NOWHERE, Arg::Is(8)], -EAGAIN);
    }

    /// Add `more` to the counter `fd`.
    fn grows(&mut self, fd: u64, more: u64, want: i64) {
        let more = self.put(&more.to_le_bytes());
        self.ask(Syscall::Write, &[Arg::Is(fd), more, Arg::Is(8)], want);
    }

    /// The counters of `eventfd2`.
    pub fn counters(isa: TargetIsa) -> Self {
        const A: i64 = -EAGAIN;
        const I: i64 = -EINVAL;
        const F: i64 = -EFAULT;
        const MOST: u64 = u64::MAX - 1;
        let is = Arg::Is;
        let (make, read, write) = (Syscall::Eventfd2, Syscall::Read, Syscall::Write);
        let mut calls = Self::afresh();
        let nothing = calls.room(8, &[]);
        let five = calls.put(&5u64.to_le_bytes());
        for flag in (0..32).map(|bit| 1 << bit) {
            if flag & (EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC) == 0 {
                calls.ask(make, &[is(0), is(flag)], I);
            }
        }

        // It starts with 32 bits.
        calls.ask(make, &[is(HIGH | 5), is(HIGH)], 3);
        calls.says(3, O_RDWR, false);
        calls.counts(3, 5);
        let quiet = is(O_NONBLOCK | O_CLOEXEC);
        calls.ask(make, &[is(u64::MAX), quiet], 4);
        calls.says(4, O_RDWR | O_NONBLOCK, true);
        calls.counts(4, u32::MAX.into());
        for (room, len, want) in [
            (nothing, 8, A),
            (nothing, 9, A),
            (NOWHERE, 8, A),
            (nothing, 0, I),
            (nothing, 7, I),
            (NOWHERE, 7, I),
        ] {
            calls.ask(read, &[is(4), room, is(len)], want);
        }
        for (from, len, want) in [
            (five, 0, I),
            (five, 7, I),
            (five, 9, I),
            (five, 16, I),
            (NOWHERE, 7, I),
            (NOWHERE, 8, F),
        ] {
            calls.ask(write, &[is(4), from, is(len)], want);
        }
        calls.counts_nothing(4);

        // The largest number of all is no number, and the one before is the most.
        calls.grows(4, u64::MAX, I);
        calls.grows(4, 0, 8);
        calls.counts_nothing(4);
        calls.grows(4, MOST, 8);
        calls.grows(4, u64::MAX, I);
        calls.grows(4, 1, A);
        calls.grows(4, 0, 8);
        let more = calls.room(16, &MOST.to_le_bytes());
        calls.ask(read, &[is(4), more, is(16)], 8);
        calls.counts_nothing(4);

        // What there is no place for is gone all the same.
        calls.grows(4, 5, 8);
        calls.ask(read, &[is(4), NOWHERE, is(8)], F);
        calls.counts_nothing(4);

        calls.ask(make, &[is(2), is(EFD_SEMAPHORE | O_NONBLOCK)], 5);
        calls.counts(5, 1);
        calls.grows(5, 2, 8);
        for _ in 0..3 {
            calls.counts(5, 1);
        }
        calls.counts_nothing(5);

        // However a read is parted, it is one. Each part of a write is one of its own.
        let (readv, writev) = (Syscall::Readv, Syscall::Writev);
        let number = 0x0807_0605_0403_0201u64;
        for lens in [&[4, 4][..], &[8, 8], &[0, 8], &[3, 5, 8], &[16]] {
            calls.grows(4, number, 8);
            let bytes = number.to_le_bytes();
            let mut rest = &bytes[..];
            let parts: Vec<_> = lens
                .iter()
                .map(|&len| {
                    let (part, more) = rest.split_at(rest.len().min(len));
                    rest = more;
                    (calls.room(len.max(1), part), len as u64)
                })
                .collect();
            let list = calls.list(&parts);
            calls.ask(readv, &[is(4), list, is(parts.len() as u64)], 8);
            calls.counts_nothing(4);
        }
        calls.grows(4, 5, 8);
        let short = calls.list(&[(nothing, 4)]);
        calls.ask(readv, &[is(4), short, is(1)], I);
        calls.ask(readv, &[is(4), NULL, is(0)], 0);
        calls.counts(4, 5);
        calls.grows(4, 5, 8);
        let half = calls.room_for(8, Fill::Any(8));
        let hole = calls.list(&[(half, 4), (NOWHERE, 4)]);
        calls.ask(readv, &[is(4), hole, is(2)], F);
        calls.counts_nothing(4);

        let (one, most) = (1u64.to_le_bytes(), MOST.to_le_bytes());
        let (one, most) = (calls.put(&one), calls.put(&most));
        let ones = calls.put(&u64::MAX.to_le_bytes());
        for (parts, want, left) in [
            (&[(five, 4), (five, 4)][..], I, None),
            (&[(five, 0), (five, 8)], I, None),
            (&[(five, 16)], I, None),
            (&[], 0, None),
            (&[(one, 8), (five, 8)], 16, Some(6)),
            (&[(one, 8), (five, 0)], 8, Some(1)),
            (&[(one, 8), (NOWHERE, 8)], 8, Some(1)),
            (&[(five, 8), (most, 8)], 8, Some(5)),
            (&[(five, 8), (ones, 8), (one, 8)], 8, Some(5)),
        ] {
            let list = calls.list(parts);
            calls.ask(writev, &[is(4), list, is(parts.len() as u64)], want);
            match left {
                Some(number) => calls.counts(4, number),
                None => calls.counts_nothing(4),
            }
        }
        calls.ask(Syscall::Lseek, &[is(4), is(5), is(SEEK_SET)], 0);
        if isa == TargetIsa::X86_64 {
            calls.ask(Syscall::Eventfd, &[is(HIGH | 7), is(u64::MAX)], 6);
            calls.says(6, O_RDWR, false);
            calls.counts(6, 7);
        }
        calls
    }

    /// A `struct itimerspec`.
    fn timer(&mut self, every: (i64, i64), first: (i64, i64)) -> Arg {
        self.two_times([every, first])
    }

    /// Set the timer `fd` to expire once, and wait until it has.
    fn rings(&mut self, fd: u64) {
        let soon = self.timer((0, 0), (0, NAP_NS / 4));
        let args = [Arg::Is(fd), Arg::Is(0), soon, NULL];
        self.ask(Syscall::TimerfdSettime, &args, 0);
        self.naps();
    }

    /// Let a while pass that is longer than the timers here take.
    fn naps(&mut self) {
        self.naps_for(NAP_NS);
    }

    fn naps_for(&mut self, nanos: i64) {
        let nap = self.time(0, nanos);
        self.ask(Syscall::Nanosleep, &[nap, NULL], 0);
    }

    /// The other end of a connection may keep an acknowledgment back, for less than half a
    /// second (RFC 1122, 4.2.3.2).
    fn outlasts_an_acknowledgment(&mut self) {
        self.naps_for(500_000_000);
    }

    /// The timers of `timerfd_create`.
    pub fn timers() -> Self {
        const A: i64 = -EAGAIN;
        const B: i64 = -EBADF;
        const I: i64 = -EINVAL;
        const F: i64 = -EFAULT;
        // Some days, of which some seconds may have passed.
        const FAR: i64 = 0x10_00FF;
        const MINUTES: u64 = !0xFF;
        let is = Arg::Is;
        let make = Syscall::TimerfdCreate;
        let (set, get) = (Syscall::TimerfdSettime, Syscall::TimerfdGettime);
        let mut calls = Self::afresh();
        let nothing = calls.room(8, &[]);
        for clock in [u64::MAX, 2, 3, 4, 5, 6, 10, 11, 12, 13] {
            calls.ask(make, &[is(clock), is(0)], I);
            calls.ask(make, &[is(clock), is(1)], I);
        }
        for flag in (0..32).map(|bit| 1 << bit) {
            if flag & (O_NONBLOCK | O_CLOEXEC) == 0 {
                calls.ask(make, &[is(CLOCK_MONOTONIC), is(flag)], I);
            }
        }
        calls.ask(make, &[is(HIGH | CLOCK_REALTIME), is(HIGH)], 3);
        calls.says(3, O_RDWR, false);
        let quiet = is(O_NONBLOCK | O_CLOEXEC);
        calls.ask(make, &[is(CLOCK_MONOTONIC), quiet], 4);
        calls.says(4, O_RDWR | O_NONBLOCK, true);
        calls.ask(make, &[is(CLOCK_BOOTTIME), is(O_NONBLOCK)], 5);
        calls.pipes([6, 7]);

        // What it is told is looked at first, then the time, and only then the descriptor.
        let far = calls.timer((0, 0), (FAR, 0));
        for (fd, flags, new, want) in [
            (4, 0, NULL, F),
            (4, 0, NOWHERE, F),
            (4, 4, NULL, F),
            (6, 0, NULL, F),
            (CLOSED, 0, NOWHERE, F),
            (CLOSED, 4, far, I),
            (CLOSED, 0, far, B),
            (6, 4, far, I),
            (6, 0, far, I),
        ] {
            calls.ask(set, &[is(fd), is(flags), new, NULL], want);
        }
        for flag in (2..32).map(|bit| 1 << bit) {
            calls.ask(set, &[is(4), is(flag), far, NULL], I);
        }
        for (every, first) in [
            ((0, 0), (1, 1_000_000_000)),
            ((0, 0), (1, -1)),
            ((0, 0), (-1, 0)),
            ((1, 1_000_000_000), (1, 0)),
            ((1, -1), (1, 0)),
            ((-1, 0), (1, 0)),
            ((1, 1_000_000_000), (0, 0)),
        ] {
            let bad = calls.timer(every, first);
            calls.ask(set, &[is(4), is(0), bad, NULL], I);
            calls.ask(set, &[is(CLOSED), is(0), bad, NULL], I);
        }
        let never = [0; 32];
        let room = calls.room(32, &never);
        calls.ask(get, &[is(4), room], 0);
        for (fd, want) in [(4, F), (CLOSED, B), (6, I)] {
            calls.ask(get, &[is(fd), NOWHERE], want);
        }

        // It is set even if there is no place for what it was.
        let runs = |calls: &mut Self, every: i64| {
            let place = calls.next();
            let room = calls.put(&[UNTOUCHED; 32]);
            let every = [every, 0].map(i64::to_le_bytes);
            calls.holds(place, Fill::These(every.as_flattened().to_vec()));
            calls.holds(place + 16, Fill::Bits(MINUTES, FAR as u64, 8));
            calls.holds(place + 24, Fill::Any(8));
            room
        };
        let every = calls.timer((3, 0), (FAR, 0));
        calls.ask(set, &[is(4), is(0), every, NOWHERE], F);
        let room = runs(&mut calls, 3);
        calls.ask(get, &[is(4), room], 0);
        let room = runs(&mut calls, 3);
        let stop = calls.timer((0, 0), (0, 0));
        calls.ask(set, &[is(4), is(HIGH), stop, room], 0);
        let room = calls.room(32, &never);
        calls.ask(set, &[is(4), is(0), far, room], 0);
        // Without a first time it never expires, and still says how often it would.
        let only = calls.timer((5, 0), (0, 0));
        calls.ask(set, &[is(4), is(0), only, NULL], 0);
        let mut said = never;
        said[0] = 5;
        let room = calls.room(32, &said);
        calls.ask(get, &[is(4), room], 0);
        calls.counts_nothing(4);

        for (room, len, want) in [(nothing, 8, A), (NOWHERE, 8, A), (nothing, 7, I)] {
            calls.ask(Syscall::Read, &[is(4), room, is(len)], want);
        }
        for len in [0, 4, 8, 16] {
            calls.ask(Syscall::Write, &[is(4), nothing, is(len)], I);
        }
        calls.ask(Syscall::Lseek, &[is(4), is(5), is(SEEK_SET)], 0);

        // One that expired says so until somebody reads it.
        calls.rings(4);
        let room = calls.room(32, &never);
        calls.ask(get, &[is(4), room], 0);
        calls.ask(Syscall::Read, &[is(4), nothing, is(7)], I);
        calls.counts(4, 1);
        calls.counts_nothing(4);
        calls.rings(4);
        calls.ask(Syscall::Read, &[is(4), NOWHERE, is(8)], F);
        calls.counts_nothing(4);
        calls.rings(4);
        let halves = [
            (calls.room(4, &[1, 0, 0, 0]), 4),
            (calls.room(4, &[0; 4]), 4),
        ];
        let halves = calls.list(&halves);
        calls.ask(Syscall::Readv, &[is(4), halves, is(2)], 8);
        // The pieces before one that is nowhere count, and the rest is lost.
        for (size, want) in [(2, 2), (0, F)] {
            calls.rings(4);
            let start = calls.room(2, &[1, 0][..size]);
            let hole = calls.list(&[(start, size as u64), (NOWHERE, 8 - size as u64)]);
            calls.ask(Syscall::Readv, &[is(4), hole, is(2)], want);
            calls.counts_nothing(4);
        }
        // Nobody reads this one any more.
        calls.rings(4);
        calls.ask(set, &[is(4), is(0), far, NULL], 0);
        calls.counts_nothing(4);
        // One that nobody read for a while counts how often it expired.
        let often = calls.timer((0, NAP_NS / 8), (0, NAP_NS / 8));
        calls.ask(set, &[is(4), is(0), often, NULL], 0);
        calls.naps();
        let room = calls.room_for(8, Fill::New(8));
        calls.ask(Syscall::Read, &[is(4), room, is(8)], 8);
        calls.ask(set, &[is(4), is(0), stop, NULL], 0);
        calls.counts_nothing(4);

        // At a time of its clock. If that has passed, it expires, if perhaps only after a moment.
        let past = calls.timer((0, 0), (0, 1));
        for some in [&[(3, 1), (4, 1), (5, 1)][..], &[(4, 3), (5, 3)]] {
            for &(fd, flags) in some {
                calls.ask(set, &[is(fd), is(flags), past, NULL], 0);
            }
            calls.naps();
            for &(fd, _) in some {
                calls.counts(fd, 1);
            }
        }
        // Every 400,000,000 seconds of the date, four of which have passed until 2033. A read
        // tells of all of them, once.
        calls.ask(make, &[is(CLOCK_REALTIME), quiet], 8);
        let dates = calls.timer((400_000_000, 0), (400_000_000, 0));
        calls.ask(set, &[is(8), is(1), dates, NULL], 0);
        calls.naps();
        calls.counts(8, 4);
        calls.counts_nothing(8);
        calls.ask(set, &[is(4), is(2), far, NULL], 0);
        let room = runs(&mut calls, 0);
        calls.ask(get, &[is(4), room], 0);
        // No machine has run for this long.
        let later = calls.timer((0, 0), (HIGH as i64, 0));
        calls.ask(set, &[is(5), is(1), later, NULL], 0);
        calls.counts_nothing(5);
        // This one waits until it expires.
        let soon = calls.timer((0, 0), (0, NAP_NS / 4));
        calls.ask(set, &[is(3), is(0), soon, NULL], 0);
        calls.counts(3, 1);
        calls
    }

    /// A list of `struct pollfd`: a descriptor, what is asked, and what the calls find.
    fn polled(&mut self, entries: &[(u64, u32, u32)]) -> Arg {
        let wire = |finds: bool| -> Vec<u8> {
            let one = |&(fd, asks, found): &(u64, u32, u32)| {
                let found = if finds { found } else { 0x5A5A };
                (u64::from(found) << 48 | u64::from(asks) << 32 | u64::from(fd as u32))
                    .to_le_bytes()
            };
            entries.iter().flat_map(one).collect()
        };
        self.changes(&wire(false), &wire(true))
    }

    /// Ask each of these files, which shows what is said with it, for several things.
    fn polls_each(&mut self, files: &[(u64, u32)]) {
        const ANYWAY: u32 = POLLERR | POLLHUP | POLLNVAL;
        let asks = [0x7FFF, 0, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM];
        let entries: Vec<_> = files
            .iter()
            .flat_map(|&(fd, shows)| asks.map(|asks| (fd, asks, shows & (asks | ANYWAY))))
            .collect();
        let found = entries.iter().filter(|(_, _, found)| *found != 0).count();
        let (list, now) = (self.polled(&entries), self.time(0, 0));
        let args = [list, Arg::Is(entries.len() as u64), now, NULL, NULL];
        self.ask(Syscall::Ppoll, &args, found as i64);
    }

    /// Ask `pselect6` for the descriptors below `count` in three sets, each with what it is
    /// before and after, if there is one.
    fn selects(&mut self, count: u64, sets: [&[(u64, u64)]; 3], want: i64) {
        let mut args = [Arg::Is(count), NULL, NULL, NULL, self.time(0, 0), NULL];
        for (arg, words) in args[1..4].iter_mut().zip(sets) {
            if !words.is_empty() {
                let (before, after): (Vec<u64>, Vec<u64>) = words.iter().copied().unzip();
                let bytes = |words: Vec<u64>| -> Vec<u8> {
                    words.into_iter().flat_map(u64::to_le_bytes).collect()
                };
                *arg = self.changes(&bytes(before), &bytes(after));
            }
        }
        self.ask(Syscall::Pselect6, &args, want);
    }

    /// `poll` and `select` in all their forms. `file` is a new file, and `dir` a directory.
    pub fn polls(isa: TargetIsa, file: &str, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const I: i64 = -EINVAL;
        const F: i64 = -EFAULT;
        const READS: u32 = POLLIN | POLLRDNORM;
        const WRITES: u32 = POLLOUT | POLLWRNORM;
        const BOTH: u32 = READS | WRITES;
        const NOBODY: u64 = u64::MAX;
        let is = Arg::Is;
        let bits = |fds: &[u64]| fds.iter().fold(0u64, |bits, fd| bits | 1 << fd);
        let mut calls = Self::afresh();
        let path = calls.put(format!("{file}\0").as_bytes());
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let here = is(i64::from(AT_FDCWD) as u64);
        let some = calls.put(DIGITS);
        for (path, flags, fd) in [
            (path, O_RDWR | O_CREAT, 3),
            (path, O_WRONLY, 4),
            (dir, O_RDONLY, 5),
            (path, O_PATH, 6),
        ] {
            calls.ask(Syscall::Openat, &[here, path, is(flags), is(0o600)], fd);
        }
        calls.pipes([7, 8]);
        calls.pipes([9, 10]);
        calls.ask(Syscall::Write, &[is(10), some, is(2)], 2);
        calls.ask(Syscall::Eventfd2, &[is(0), is(O_NONBLOCK)], 11);
        calls.ask(Syscall::Eventfd2, &[is(1), is(O_NONBLOCK)], 12);
        let timer = [is(CLOCK_MONOTONIC), is(O_NONBLOCK)];
        calls.ask(Syscall::TimerfdCreate, &timer, 13);
        calls.ask(Syscall::EpollCreate1, &[is(0)], 14);

        // What each file shows.
        calls.polls_each(&[
            (3, BOTH),
            (4, BOTH),
            (5, BOTH),
            (6, POLLNVAL),
            (7, 0),
            (8, WRITES),
            (9, READS),
            (10, WRITES),
            (11, POLLOUT),
            (12, POLLIN | POLLOUT),
            (13, 0),
            (14, 0),
            (CLOSED, POLLNVAL),
            (NOBODY, 0),
        ]);
        let all = bits(&[3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
        let after = [
            bits(&[3, 4, 5, 6, 9, 12]),
            bits(&[3, 4, 5, 6, 8, 10, 11, 12]),
            bits(&[6]),
        ];
        let sets = after.map(|after| [(all, after), (NOBODY, NOBODY)]);
        calls.selects(15, [&sets[0], &sets[1], &sets[2]], 6 + 8 + 1);

        // The ends of a pipe without the other one, a counter that is full, a timer that has
        // expired, and a set that has something to give.
        calls.ask(Syscall::Close, &[is(8)], 0);
        calls.ask(Syscall::Close, &[is(9)], 0);
        calls.pipes([8, 9]);
        calls.ask(Syscall::Write, &[is(9), some, is(2)], 2);
        calls.ask(Syscall::Close, &[is(9)], 0);
        calls.grows(12, u64::MAX - 2, 8);
        calls.rings(13);
        let event = calls.put(&event(isa, (POLLIN, 1)));
        let add = [is(14), is(EPOLL_CTL_ADD), is(12), event];
        calls.ask(Syscall::EpollCtl, &add, 0);
        calls.polls_each(&[
            (7, POLLHUP),
            (8, READS | POLLHUP),
            (10, WRITES | POLLERR),
            (12, POLLIN),
            (13, POLLIN),
            (14, READS),
        ]);
        let all = bits(&[7, 8, 10, 12, 13, 14]);
        let sets = [all, bits(&[10])].map(|after| [(all, after)]);
        calls.selects(15, [&sets[0], &sets[1], &[(all, 0)]], 7);
        for fd in 3..=6 {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }
        calls.pipes([3, 4]);
        // More than fits in a pipe, and behind it a page that is closed.
        let len = 16 * PAGE;
        let private = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let access = is(PROT_READ | PROT_WRITE);
        let memory = calls.maps([NULL, is(len + PAGE), access, private, is(NOBODY), NULL]);
        let (start, end) = (Arg::Got(memory, 0), Arg::Got(memory, len as i64));
        calls.ask(Syscall::Mprotect, &[end, is(PAGE), NULL], 0);
        calls.ask_for(Syscall::Write, &[is(4), start, is(len)], Want::Any);
        calls.polls_each(&[(3, READS), (4, 0)]);
        // Nobody reads it any more, and it is still full. An error is something to read and to
        // write for `select`.
        calls.ask(Syscall::Close, &[is(3)], 0);
        calls.polls_each(&[(4, POLLERR)]);
        let four = bits(&[4]);
        calls.selects(5, [&[(four, four)], &[(four, four)], &[(four, 0)]], 2);

        // What `ppoll` refuses, and in which order.
        let now = calls.time(0, 0);
        let bad_times = [(-1, 0), (0, 1_000_000_000), (0, -1)].map(|(s, ns)| calls.time(s, ns));
        let nobody = calls.polled(&[(NOBODY, READS, 0); 17]);
        let mask = calls.put(&[0; 8]);
        let poll = Syscall::Ppoll;
        for (list, count, want) in [
            (NULL, 0, 0),
            (NOWHERE, 0, 0),
            (NOWHERE, HIGH, 0),
            (NOWHERE, 1, F),
            (NULL, 1, F),
            (Arg::Got(memory, len as i64 - 8), 2, F),
            (nobody, u64::MAX, I),
            (nobody, u64::from(u32::MAX), I),
        ] {
            calls.ask(poll, &[list, is(count), now, NULL, NULL], want);
        }
        for time in bad_times {
            calls.ask(poll, &[NULL, NULL, time, NULL, NULL], I);
            calls.ask(poll, &[NOWHERE, is(1), time, NOWHERE, is(8)], I);
        }
        for (time, mask, size, want) in [
            (NOWHERE, NULL, 0, F),
            (NOWHERE, mask, 4, F),
            (now, mask, 4, I),
            (now, NOWHERE, 4, I),
            (now, NOWHERE, 8, F),
            (now, mask, 8, 0),
            (now, NULL, 4, 0),
        ] {
            calls.ask(poll, &[nobody, is(1), time, mask, is(size)], want);
        }
        // A program that can have fewer files open can ask about fewer at once.
        let limit = |calls: &mut Self, soft: u64| {
            let limits = calls.put(&soft_and_hard(soft, 256));
            calls.ask(Syscall::Setrlimit, &[is(RLIMIT_NOFILE), limits], 0);
        };
        limit(&mut calls, 16);
        calls.ask(poll, &[nobody, is(16), now, NULL, NULL], 0);
        calls.ask(poll, &[nobody, is(17), now, NULL, NULL], I);
        calls.ask(poll, &[NOWHERE, is(17), now, NULL, NULL], I);
        calls.ask(poll, &[nobody, is(17), now, NOWHERE, is(8)], F);
        calls.ask(poll, &[nobody, is(17), NOWHERE, NULL, NULL], F);
        limit(&mut calls, 256);
        calls.ask(poll, &[nobody, is(17), now, NULL, NULL], 0);

        // How much of the time is left is written over it, whatever became of the call.
        const FAR: i64 = 0x10_00FF;
        let far = |calls: &mut Self| {
            let place = calls.next();
            let time = calls.time(FAR, 0);
            calls.holds(place, Fill::Bits(!0xFF, FAR as u64, 8));
            calls.holds(place + 8, Fill::Any(8));
            time
        };
        let soon = [0, NAP_NS / 4].map(i64::to_le_bytes).concat();
        let time = calls.changes(&soon, &[0; 16]);
        calls.ask(poll, &[NULL, NULL, time, NULL, NULL], 0);
        let time = calls.changes(&soon, &[0; 16]);
        let select = Syscall::Pselect6;
        calls.ask(select, &[NULL, NULL, NULL, NULL, time, NULL], 0);
        let ready = calls.polled(&[(12, POLLIN, POLLIN)]);
        let time = far(&mut calls);
        calls.ask(poll, &[ready, is(1), time, NULL, NULL], 1);
        let twelve = bits(&[12]);
        let set = calls.put(&twelve.to_le_bytes());
        let time = far(&mut calls);
        calls.ask(select, &[is(13), set, NULL, NULL, time, NULL], 1);
        // The program can only read this page of zeros.
        let access = is(PROT_READ);
        calls.ask(Syscall::Mprotect, &[start, is(PAGE), access], 0);
        calls.ask(poll, &[start, is(1), now, NULL, NULL], F);
        calls.ask(poll, &[NULL, NULL, start, NULL, NULL], 0);
        calls.ask(select, &[NULL, NULL, NULL, NULL, start, NULL], 0);
        calls.ask(select, &[is(1), start, NULL, NULL, now, NULL], F);

        // What `pselect6` refuses, and in which order.
        let good = calls.list(&[(mask, 8)]);
        let short = calls.list(&[(mask, 4)]);
        let hole = calls.list(&[(NOWHERE, 8)]);
        let none = calls.list(&[(NULL, 4)]);
        for (count, set, time, pair, want) in [
            (0, NOWHERE, now, NULL, 0),
            (HIGH, NOWHERE, now, NULL, 0),
            (NOBODY, NULL, now, NULL, I),
            (NOBODY, NOWHERE, now, NULL, I),
            (13, NOWHERE, now, NULL, F),
            (13, NOWHERE, bad_times[1], NULL, I),
            (NOBODY, set, NOWHERE, NULL, F),
            (13, set, bad_times[0], NOWHERE, F),
            (13, set, bad_times[1], hole, I),
            (13, set, now, NOWHERE, F),
            (NOBODY, set, now, short, I),
            (NOBODY, set, now, hole, F),
            (13, set, now, none, 1),
            (13, set, now, good, 1),
            (HIGH | 13, set, NULL, NULL, 1),
        ] {
            calls.ask(select, &[is(count), set, NULL, NULL, time, pair], want);
        }
        // The numbers that the program's table has room for are looked at and no others,
        // however many it asks for.
        let more = bits(&[12, 40]);
        for count in [41, 64, 1024, 1_000_000] {
            calls.selects(count, [&[(more, more), (NOBODY, NOBODY)], &[], &[]], B);
        }
        calls.selects(40, [&[(more, twelve)], &[(more, 0)], &[]], 1);
        calls.selects(12, [&[(more, 0)], &[], &[]], 0);
        calls.selects(
            1_000_000,
            [&[(twelve, twelve), (NOBODY, NOBODY)], &[], &[]],
            1,
        );
        calls.ask(Syscall::Fcntl, &[is(12), is(F_DUPFD), is(70)], 70);
        let (seventy, hundred) = (bits(&[70 - 64]), bits(&[100 - 64]));
        let words = [(twelve, twelve), (seventy, seventy), (NOBODY, NOBODY)];
        calls.selects(1_000_000, [&words, &[], &[]], 2);
        calls.selects(70, [&[(twelve, twelve), (seventy, 0)], &[], &[]], 1);
        calls.ask(Syscall::Close, &[is(70)], 0);
        for word in [seventy, hundred] {
            let words = [(twelve, twelve), (word, word), (NOBODY, NOBODY)];
            calls.selects(1025, [&words, &[], &[]], B);
        }

        if isa == TargetIsa::X86_64 {
            let list = calls.polled(&[(12, POLLIN, POLLIN), (11, POLLIN, 0)]);
            let (poll, select) = (Syscall::Poll, Syscall::Select);
            for (count, time, want) in [(2, 0, 1), (2, u64::MAX, 1), (2, HIGH, 1)] {
                calls.ask(poll, &[list, is(count), is(time)], want);
            }
            calls.ask(poll, &[NULL, NULL, is(5)], 0);
            calls.ask(poll, &[NOWHERE, is(1), NULL], F);
            calls.ask(select, &[is(13), set, NULL, NULL, NULL], 1);
            let micros = [0, NAP_NS / 4_000].map(i64::to_le_bytes).concat();
            let time = calls.changes(&micros, &[0; 16]);
            calls.ask(select, &[NULL, NULL, NULL, NULL, time], 0);
            calls.ask(select, &[NULL, NULL, NULL, NULL, NOWHERE], F);
            // The microseconds may be whole seconds too, and only the sum has to be good. How
            // much is left of nothing is not written.
            for (sec, micros, want) in [
                (0, -1, I),
                (1, -1, I),
                (1, -999_999, I),
                (1, -1_000_001, I),
                (0, -1_000_000, I),
                (-1, 0, I),
                (-1, 999_999, I),
                (i64::MAX, 1_000_000, I),
                (1, -1_000_000, 1),
                (-1, 1_000_000, 1),
                (-2, 2_000_000, 1),
            ] {
                let time = calls.time(sec, micros);
                calls.ask(select, &[is(13), set, NULL, NULL, time], want);
            }
            for (sec, micros) in [(0, 1_000_000), (0, 1_999_999), (2, -1_000_000)] {
                let place = calls.next();
                let time = calls.time(sec, micros);
                calls.holds(place, Fill::Any(16));
                calls.ask(select, &[is(13), set, NULL, NULL, time], 1);
            }
        }
        calls
    }

    /// What a set takes and what it refuses, under which name it knows a file, and what a wait
    /// refuses. `file` is a new file, and `dir` a directory.
    pub fn sets(isa: TargetIsa, file: &str, dir: &str) -> Self {
        const B: i64 = -EBADF;
        const I: i64 = -EINVAL;
        const F: i64 = -EFAULT;
        const P: i64 = -EPERM;
        const N: i64 = -ENOENT;
        const ADD: u64 = EPOLL_CTL_ADD;
        const DEL: u64 = EPOLL_CTL_DEL;
        const MOD: u64 = EPOLL_CTL_MOD;
        const SET: u64 = 3;
        const OTHER: u64 = 4;
        const REGULAR: u64 = 5;
        const PIPE: u64 = 8;
        const COUNTER: u64 = 10;
        const NOBODY: u64 = u64::MAX;
        let is = Arg::Is;
        let mut w = Watching::new(isa);
        let make = Syscall::EpollCreate1;
        for flag in (0..32).map(|bit| 1 << bit) {
            if flag != O_CLOEXEC {
                w.ask(make, &[is(flag)], I);
            }
        }
        w.ask(make, &[is(HIGH)], SET as i64);
        w.calls.says(SET, O_RDWR, false);
        w.ask(make, &[is(O_CLOEXEC)], OTHER as i64);
        w.calls.says(OTHER, O_RDWR, true);
        let path = w.calls.put(format!("{file}\0").as_bytes());
        let dir = w.calls.put(format!("{dir}\0").as_bytes());
        let here = is(i64::from(AT_FDCWD) as u64);
        for (path, flags, fd) in [
            (path, O_RDWR | O_CREAT, REGULAR),
            (dir, O_RDONLY, 6),
            (path, O_PATH, 7),
        ] {
            let args = [here, path, is(flags), is(0o600)];
            w.ask(Syscall::Openat, &args, fd as i64);
        }
        w.calls.pipes([PIPE, 9]);
        w.counter(COUNTER);
        let some = w.calls.put(DIGITS);
        for (at, len) in [(some, 8), (some, 0), (NOWHERE, 8)] {
            w.ask(Syscall::Read, &[is(SET), at, is(len)], I);
            w.ask(Syscall::Write, &[is(SET), at, is(len)], I);
        }
        w.ask(Syscall::Lseek, &[is(SET), is(5), is(SEEK_SET)], 0);

        for (fd, wants) in [
            (REGULAR, [P; 4]),
            (6, [P; 4]),
            (7, [B; 4]),
            (CLOSED, [B; 4]),
            (NOBODY, [B; 4]),
            (SET, [I; 4]),
            (OTHER, [0, 0, 0, N]),
            (PIPE, [0, 0, 0, N]),
            (9, [0, 0, 0, N]),
            (COUNTER, [0, 0, 0, N]),
        ] {
            for (op, want) in [ADD, MOD, DEL, DEL].into_iter().zip(wants) {
                w.control((SET, op, fd), (POLLIN, 1), want);
            }
        }
        // Which reason comes first.
        let what = w.calls.put(&event(isa, (POLLIN, 1)));
        for (set, op, fd, what, want) in [
            (CLOSED, ADD, COUNTER, NOWHERE, F),
            (CLOSED, ADD, COUNTER, NULL, F),
            (CLOSED, 9, COUNTER, what, B),
            (CLOSED, DEL, COUNTER, NOWHERE, B),
            (PIPE, ADD, COUNTER, NOWHERE, F),
            (SET, ADD, CLOSED, NOWHERE, F),
            (CLOSED, ADD, CLOSED, what, B),
            (PIPE, ADD, CLOSED, what, B),
            (PIPE, ADD, REGULAR, what, P),
            (PIPE, ADD, PIPE, what, I),
            (PIPE, ADD, COUNTER, what, I),
            (SET, 9, COUNTER, what, I),
            (SET, 0, COUNTER, what, I),
            (SET, 9, COUNTER, NOWHERE, F),
            (SET, 9, CLOSED, what, B),
            (SET, 9, REGULAR, what, P),
            (SET, MOD, COUNTER, what, N),
            (SET, MOD, COUNTER, NOWHERE, F),
            (SET, ADD, REGULAR, NOWHERE, F),
            (SET, DEL, REGULAR, NOWHERE, P),
            (SET, ADD, SET, NOWHERE, F),
            (SET, DEL, SET, NOWHERE, I),
            (SET, HIGH | ADD, COUNTER, what, 0),
            (SET, ADD, COUNTER, what, -EEXIST),
            (SET, ADD, COUNTER, NOWHERE, F),
            (SET, DEL, COUNTER, NOWHERE, 0),
            (SET, DEL, COUNTER, NOWHERE, N),
        ] {
            let args = [is(set), is(op), is(fd), what];
            w.ask(Syscall::EpollCtl, &args, want);
        }

        // It knows an open file by a number that it was given for it. Whoever closes that
        // number takes the way to its entry away, and not the entry.
        w.calls.grows(COUNTER, 1, 8);
        w.ask(Syscall::Dup, &[is(COUNTER)], 11);
        w.control((SET, ADD, COUNTER), (POLLIN, 1), 0);
        for op in [MOD, DEL] {
            w.control((SET, op, 11), (POLLIN, 1), N);
        }
        w.adds(SET, 11, (POLLIN, 3));
        w.gives(SET, &[(POLLIN, 1), (POLLIN, 3)]);
        w.close(11);
        w.gives(SET, &[(POLLIN, 1), (POLLIN, 3)]);
        for op in [MOD, DEL] {
            w.control((SET, op, 11), (POLLIN, 1), B);
        }
        w.counter(11);
        // All of its word comes back.
        const WIDE: u64 = 0x8877_6655_4433_2211;
        w.adds(SET, 11, (POLLIN, WIDE));
        w.gives(SET, &[(POLLIN, 1), (POLLIN, 3)]);
        w.calls.grows(11, 1, 8);
        w.gives(SET, &[(POLLIN, 1), (POLLIN, 3), (POLLIN, WIDE)]);
        w.drops(SET, 11);
        w.gives(SET, &[(POLLIN, 1), (POLLIN, 3)]);
        w.close(COUNTER);
        w.gives(SET, &[]);
        w.close(11);

        // What a wait refuses, and in which order.
        let wait = Syscall::EpollPwait;
        let mask = w.calls.put(&[0; 8]);
        let most = i32::MAX as u64 / event(isa, (0, 0)).len() as u64;
        for (set, room, most, mask, size, want) in [
            (SET, NOWHERE, 0, NULL, 8, I),
            (SET, NOWHERE, NOBODY, NULL, 8, I),
            (SET, NOWHERE, u64::from(u32::MAX), NULL, 8, I),
            (SET, NOWHERE, most + 1, NULL, 8, I),
            (SET, NOWHERE, most, NULL, 8, 0),
            (SET, NOWHERE, HIGH | 1, NULL, 8, 0),
            (SET, NULL, 1, NULL, 8, 0),
            (SET, NULL, 1, mask, 8, 0),
            (SET, NULL, 1, NULL, 4, 0),
            (CLOSED, NULL, 1, NULL, 8, B),
            (PIPE, NULL, 1, NULL, 8, I),
            (REGULAR, NULL, 1, NULL, 8, I),
            (SET, NULL, 1, mask, 4, I),
            (SET, NULL, 1, NOWHERE, 4, I),
            (SET, NULL, 1, NOWHERE, 8, F),
            (SET, NULL, 0, NOWHERE, 8, F),
            (CLOSED, NULL, 1, NOWHERE, 8, F),
            (CLOSED, NULL, 1, mask, 4, I),
            (PIPE, NULL, 1, NOWHERE, 8, F),
        ] {
            let args = [is(set), room, is(most), NULL, mask, is(size)];
            w.ask(wait, &args, want);
        }
        let now = w.calls.time(0, 0);
        let bad = w.calls.time(0, 1_000_000_000);
        for (set, most, time, mask, size, want) in [
            (SET, 1, now, NULL, 8, 0),
            (SET, 1, NOWHERE, NULL, 8, F),
            (SET, 0, NOWHERE, NULL, 8, F),
            (CLOSED, 1, NOWHERE, NULL, 8, F),
            (SET, 1, bad, NULL, 8, I),
            (CLOSED, 1, bad, NULL, 8, I),
            (SET, 1, bad, NOWHERE, 8, I),
            (SET, 1, now, mask, 4, I),
            (SET, 0, now, NOWHERE, 8, F),
            (CLOSED, 1, now, NOWHERE, 8, F),
            (CLOSED, 1, now, NULL, 8, B),
            (PIPE, 1, now, NULL, 8, I),
        ] {
            let args = [is(set), NULL, is(most), time, mask, is(size)];
            w.ask(Syscall::EpollPwait2, &args, want);
        }

        // It says nothing of an event that there is no room for.
        w.counter(10);
        w.counter(11);
        for fd in [10, 11] {
            w.calls.grows(fd, 1, 8);
            w.adds(SET, fd, (POLLIN | EPOLLET, fd));
        }
        w.ask(wait, &[is(SET), NOWHERE, is(8), NULL, NULL, NULL], F);
        let access = is(PROT_READ | PROT_WRITE);
        let private = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let args = [NULL, is(2 * PAGE), access, private, is(NOBODY), NULL];
        let memory = w.calls.maps(args);
        let hole = Arg::Got(memory, PAGE as i64);
        w.ask(Syscall::Mprotect, &[hole, is(PAGE), NULL], 0);
        let one = Arg::Got(memory, PAGE as i64 - event(isa, (0, 0)).len() as i64);
        w.ask(wait, &[is(SET), one, is(8), NULL, NULL, NULL], 1);
        w.gives(SET, &[(POLLIN, 11)]);
        w.gives(SET, &[]);

        // A wait ends when its time is over, and when there is something.
        let soon = is(NAP_NS as u64 / 4_000_000);
        w.ask(wait, &[is(SET), NOWHERE, is(8), soon, NULL, NULL], 0);
        let time = w.calls.time(0, NAP_NS / 4);
        let args = [is(SET), NOWHERE, is(8), time, NULL, NULL];
        w.ask(Syscall::EpollPwait2, &args, 0);
        w.ask(Syscall::TimerfdCreate, &[is(CLOCK_MONOTONIC), is(0)], 12);
        w.adds(SET, 12, (POLLIN | EPOLLET, 12));
        for forever in [NOBODY, i32::MIN as u32 as u64] {
            let once = w.calls.timer((0, 0), (0, NAP_NS / 4));
            w.ask(Syscall::TimerfdSettime, &[is(12), is(0), once, NULL], 0);
            let given = event(isa, (POLLIN, 12));
            let room = w.calls.room(given.len() + 16, &given);
            w.ask(wait, &[is(SET), room, is(8), is(forever), NULL, NULL], 1);
        }
        if isa == TargetIsa::X86_64 {
            w.ask(Syscall::EpollWait, &[is(SET), NOWHERE, is(8), soon], 0);
            w.ask(Syscall::EpollWait, &[is(SET), NOWHERE, is(0), soon], I);
            w.ask(Syscall::EpollCreate, &[is(0)], I);
            w.ask(Syscall::EpollCreate, &[is(NOBODY)], I);
            w.ask(Syscall::EpollCreate, &[is(HIGH | 1)], 13);
            w.calls.says(13, O_RDWR, false);
        }
        w.calls
    }

    /// Waits on a closed number with room for no event. Linux 6.12 looks at the room first and
    /// answers `EINVAL`, which is `refused` here, and 7.0 looks at the number and answers `EBADF`.
    pub fn waits_on_no_set_without_room(refused: i64) -> Self {
        let is = Arg::Is;
        let mut calls = Self::afresh();
        let now = calls.time(0, 0);
        for (call, time) in [(Syscall::EpollPwait, NULL), (Syscall::EpollPwait2, now)] {
            let args = [is(CLOSED), NULL, is(0), time, NULL, is(8)];
            calls.ask(call, &args, refused);
        }
        calls
    }

    /// When a set says something of a pipe, a counter, a timer or another set.
    pub fn edges(isa: TargetIsa) -> Self {
        const READS: u32 = POLLIN | POLLRDNORM;
        const WRITES: u32 = POLLOUT | POLLWRNORM;
        const MOST: u64 = u64::MAX - 1;
        const I: i64 = -EINVAL;
        const L: i64 = -ELOOP;
        let is = Arg::Is;
        let mut w = Watching::new(isa);
        let access = is(PROT_READ | PROT_WRITE);
        let private = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let len = 16 * PAGE;
        let args = [NULL, is(len), access, private, is(u64::MAX), NULL];
        let memory = Arg::Got(w.calls.maps(args), 0);
        let fills = |w: &mut Watching, fd: u64| {
            let args = [is(fd), memory, is(len)];
            w.calls.ask_for(Syscall::Write, &args, Want::Any);
        };
        let reads_page = |w: &mut Watching, fd: u64| {
            let args = [is(fd), memory, is(PAGE)];
            w.calls.ask_for(Syscall::Read, &args, Want::Any);
        };

        // Both ends of a pipe, and in how many of two waits an entry is there after each step.
        for (way, into) in WAYS.into_iter().zip([
            [2, 2, 2, 0, 2, 2, 2],
            [1, 0, 0, 0, 1, 0, 1],
            [1, 0, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 0],
        ]) {
            let (how, _) = way;
            w.set(3);
            w.calls.pipes([4, 5]);
            w.reads_each_way(way, [4, 5], POLLIN | POLLHUP);

            let mut waits = into.into_iter();
            let mut looks = |w: &mut Watching, bits: u32| {
                let times = waits.next().unwrap();
                for at in 0..2 {
                    w.gives(3, &[(bits, 1)][..usize::from(at < times)]);
                }
            };
            w.calls.pipes([4, 5]);
            w.adds(3, 5, (POLLOUT | how, 1));
            looks(&mut w, POLLOUT);
            w.write(5, 1);
            looks(&mut w, POLLOUT);
            w.read(4, 1);
            looks(&mut w, POLLOUT);
            fills(&mut w, 5);
            looks(&mut w, POLLOUT);
            reads_page(&mut w, 4);
            looks(&mut w, POLLOUT);
            reads_page(&mut w, 4);
            looks(&mut w, POLLOUT);
            w.close(4);
            looks(&mut w, POLLOUT | POLLERR);
            w.close(5);
            w.close(3);
        }

        // Which news reaches an entry goes by what it asks for, and what it then says by what
        // the file shows.
        w.set(3);
        w.counter(4);
        w.asks(3, 4, POLLOUT);
        w.calls.grows(4, 1, 8);
        w.news(3, POLLIN, POLLIN | POLLOUT);
        w.calls.grows(4, 1, 8);
        w.news(3, POLLIN, POLLIN | POLLOUT);
        w.calls.counts(4, 2);
        w.news(3, POLLOUT, POLLOUT);
        w.calls.grows(4, 0, 8);
        w.news(3, POLLIN, POLLOUT);
        w.calls.grows(4, MOST, 8);
        w.news(3, POLLIN, POLLIN);
        w.calls.grows(4, 1, -EAGAIN);
        w.news(3, 0, POLLIN);
        w.calls.counts(4, MOST);
        w.news(3, POLLOUT, POLLOUT);
        w.calls.counts_nothing(4);
        w.news(3, 0, POLLOUT);

        w.set(5);
        let timer = [is(CLOCK_MONOTONIC), is(O_NONBLOCK)];
        w.ask(Syscall::TimerfdCreate, &timer, 6);
        w.asks(5, 6, 0);
        let set = |w: &mut Watching, every: i64, first: (i64, i64)| {
            let time = w.calls.timer((0, every), first);
            w.ask(Syscall::TimerfdSettime, &[is(6), is(0), time, NULL], 0);
        };
        w.calls.rings(6);
        w.news(5, POLLIN, POLLIN);
        set(&mut w, 0, (1 << 20, 0));
        w.news(5, 0, 0);
        w.calls.rings(6);
        w.news(5, POLLIN, POLLIN);
        set(&mut w, 0, (0, 0));
        w.news(5, 0, 0);
        // It expires many times, and nobody reads that.
        set(&mut w, NAP_NS / 8, (0, NAP_NS / 8));
        w.calls.naps();
        w.news(5, POLLIN, POLLIN);
        w.calls.naps();
        w.news(5, 0, POLLIN);
        let room = w.calls.room_for(8, Fill::New(8));
        w.ask(Syscall::Read, &[is(6), room, is(8)], 8);
        set(&mut w, 0, (0, 0));
        w.news(5, 0, 0);
        w.calls.rings(6);
        w.news(5, POLLIN, POLLIN);

        w.set(7);
        w.calls.pipes([8, 9]);
        w.asks(7, 8, 0);
        w.write(9, 2);
        w.news(7, READS, READS);
        let nothing = [is(9), memory, is(0)];
        w.ask(Syscall::Write, &nothing, 0);
        w.news(7, 0, READS);
        let one = w.calls.put(b"a");
        let two = w.calls.list(&[(one, 1), (one, 1)]);
        w.ask(Syscall::Writev, &[is(9), two, is(2)], 2);
        w.news(7, READS, READS);
        w.read(8, 1);
        w.news(7, 0, READS);
        w.read(8, 3);
        w.news(7, 0, 0);
        w.write(9, 1);
        w.read(8, 1);
        w.gives(7, &[]);
        w.write(9, 1);
        w.write(9, 1);
        w.news(7, READS, READS);
        w.ask(Syscall::Dup, &[is(9)], 10);
        w.close(10);
        w.news(7, 0, READS);
        w.close(9);
        w.news(7, POLLHUP, READS | POLLHUP);

        w.set(9);
        w.calls.pipes([10, 11]);
        w.asks(9, 11, WRITES);
        w.write(11, 1);
        w.news(9, 0, WRITES);
        w.read(10, 1);
        w.news(9, 0, WRITES);
        fills(&mut w, 11);
        w.news(9, 0, 0);
        reads_page(&mut w, 10);
        w.news(9, WRITES, WRITES);
        reads_page(&mut w, 10);
        w.news(9, 0, WRITES);
        w.close(10);
        w.news(9, WRITES | POLLERR, WRITES | POLLERR);
        w.calls.closes_from(3);

        // A timer that goes on says so each time after somebody has read it.
        w.set(3);
        w.ask(Syscall::TimerfdCreate, &timer, 4);
        w.adds(3, 4, (POLLIN | EPOLLET, 1));
        let often = w.calls.timer((0, NAP_NS), (0, NAP_NS / 8));
        w.ask(Syscall::TimerfdSettime, &[is(4), is(0), often, NULL], 0);
        for _ in 0..3 {
            let given = event(isa, (POLLIN, 1));
            let room = w.calls.room(given.len() + 16, &given);
            let forever = is(u64::MAX);
            let args = [is(3), room, is(8), forever, NULL, NULL];
            w.ask(Syscall::EpollPwait, &args, 1);
            let room = w.calls.room_for(8, Fill::New(8));
            w.ask(Syscall::Read, &[is(4), room, is(8)], 8);
        }
        w.calls.closes_from(3);

        // What nobody asked for in time, and what an entry hears that asks for something else
        // than before.
        w.set(3);
        w.calls.pipes([4, 5]);
        w.adds(3, 4, (POLLIN | EPOLLONESHOT, 1));
        w.write(5, 1);
        w.read(4, 1);
        w.gives(3, &[]);
        w.write(5, 1);
        w.gives(3, &[(POLLIN, 1)]);
        w.write(5, 1);
        w.changes(3, 4, (0, 2));
        w.gives(3, &[]);
        w.changes(3, 4, (POLLIN | EPOLLET, 3));
        w.gives(3, &[(POLLIN, 3)]);
        w.changes(3, 4, (POLLOUT | EPOLLET, 4));
        w.gives(3, &[]);
        w.write(5, 1);
        w.gives(3, &[]);
        // Two sets hear of the same file.
        w.changes(3, 4, (POLLIN | EPOLLET, 5));
        w.set(6);
        w.adds(6, 4, (POLLIN | EPOLLET, 6));
        w.gives(3, &[(POLLIN, 5)]);
        w.gives(6, &[(POLLIN, 6)]);
        w.write(5, 1);
        w.gives(6, &[(POLLIN, 6)]);
        w.gives(3, &[(POLLIN, 5)]);
        for set in [3, 6] {
            w.gives(set, &[]);
        }
        w.calls.closes_from(3);

        // The files as they became ready. One that was given and stays goes behind the others.
        w.set(3);
        for fd in 4..8 {
            w.counter(fd);
            w.adds(3, fd, (POLLIN, fd));
        }
        for fd in [6, 4, 7, 5] {
            w.calls.grows(fd, 1, 8);
        }
        let all = |fds: &[u64]| -> Vec<Event> { fds.iter().map(|&fd| (POLLIN, fd)).collect() };
        for _ in 0..2 {
            w.gives(3, &all(&[6, 4, 7, 5]));
        }
        for fd in [6, 4, 7, 5, 6, 4] {
            w.gives_of(3, 1, &all(&[fd]));
        }
        for fds in [[7, 5], [6, 4], [7, 5], [6, 4]] {
            w.gives_of(3, 2, &all(&fds));
        }
        w.calls.counts(4, 1);
        w.gives(3, &all(&[7, 5, 6]));
        w.calls.grows(4, 1, 8);
        w.gives(3, &all(&[7, 5, 6, 4]));
        w.set(8);
        for fd in 4..8 {
            w.adds(8, fd, (POLLIN | EPOLLET, fd));
        }
        for fd in 4..8 {
            w.gives_of(8, 1, &all(&[fd]));
        }
        w.gives(8, &[]);
        w.set(9);
        for fd in [7, 5, 4, 6] {
            w.adds(9, fd, (POLLIN, fd));
        }
        w.gives(9, &all(&[7, 5, 4, 6]));
        w.changes(9, 5, (POLLIN, 5));
        w.gives(9, &all(&[7, 5, 4, 6]));
        // The same file under some names.
        w.set(10);
        w.counter(11);
        w.adds(10, 11, (POLLIN, 11));
        for name in [20, 21] {
            w.ask(
                Syscall::Fcntl,
                &[is(11), is(F_DUPFD), is(name)],
                name as i64,
            );
            w.adds(10, name, (POLLIN, name));
        }
        w.calls.grows(11, 1, 8);
        for _ in 0..2 {
            w.gives(10, &all(&[21, 20, 11]));
        }
        for fd in [21, 20, 11, 21] {
            w.gives_of(10, 1, &all(&[fd]));
        }
        w.calls.counts(4, 1);
        w.adds(10, 4, (POLLIN, 4));
        w.gives(10, &all(&[20, 11, 21]));
        w.calls.counts(11, 1);
        w.gives(10, &[]);
        w.calls.grows(4, 1, 8);
        w.calls.grows(11, 1, 8);
        w.gives(10, &all(&[4, 21, 20, 11]));
        w.calls.closes_from(3);

        // A set in a set: 3 has 4, which has the counter 5.
        let nested = |w: &mut Watching, inside: u32, outside: u32| {
            w.calls.closes_from(3);
            w.set(3);
            w.set(4);
            w.counter(5);
            w.adds(4, 5, (POLLIN | inside, 1));
            w.adds(3, 4, (POLLIN | outside, 2));
            w.gives(3, &[]);
            w.calls.grows(5, 1, 8);
        };
        let (inner, outer) = (&[(POLLIN, 1)][..], &[(POLLIN, 2)][..]);
        nested(&mut w, 0, 0);
        w.calls.polls_each(&[(3, READS), (4, READS)]);
        w.gives(3, outer);
        w.gives(3, outer);
        w.gives(4, inner);
        w.gives(3, outer);
        w.control((4, EPOLL_CTL_ADD, 3), (POLLIN, 3), L);
        w.calls.counts(5, 1);
        w.gives(3, &[]);

        nested(&mut w, EPOLLET, 0);
        for (set, given) in [(3, outer), (4, inner), (3, &[]), (4, &[])] {
            w.gives(set, given);
        }

        nested(&mut w, 0, EPOLLET);
        w.gives(3, outer);
        w.gives(3, &[]);
        w.calls.grows(5, 1, 8);
        w.gives(3, outer);
        w.gives(3, &[]);

        nested(&mut w, EPOLLET, EPOLLET);
        w.gives(3, outer);
        w.gives(3, &[]);
        w.calls.grows(5, 1, 8);
        for (set, given) in [(3, outer), (3, &[]), (4, inner), (3, &[])] {
            w.gives(set, given);
        }
        w.changes(4, 5, (POLLIN | EPOLLET, 1));
        w.gives(3, outer);
        w.gives(3, &[]);
        w.drops(4, 5);
        w.gives(3, &[]);
        w.adds(4, 5, (POLLIN | EPOLLET, 1));
        w.gives(3, outer);
        w.gives(3, &[]);
        w.changes(3, 4, (0x7FFF, 2));
        w.gives(3, &[(READS, 2)]);
        w.close(4);
        w.gives(3, &[]);
        w.calls.closes_from(3);

        // No more than four sets are above or below one that is in a set.
        for upwards in [true, false] {
            for fd in 3..=10 {
                w.set(fd);
            }
            w.counter(11);
            for (low, want) in (3..10).zip([0, 0, 0, 0, L, 0, 0]) {
                let (set, fd) = if upwards {
                    (low + 1, low)
                } else {
                    (low, low + 1)
                };
                w.control((set, EPOLL_CTL_ADD, fd), (POLLIN, 1), want);
            }
            for set in [3, 7, 10] {
                w.adds(set, 11, (POLLIN, 1));
            }
            w.calls.closes_from(3);
        }

        // An entry that wakes only one of those who wait cannot be one of a set, cannot be
        // changed, and goes with some bits only.
        const ONE: u32 = EPOLLEXCLUSIVE;
        const URGENT: u32 = 1 << 1;
        const TAKEN: [i64; 3] = [0, I, I];
        const REFUSED: [i64; 3] = [I, -ENOENT, I];
        w.set(3);
        w.counter(4);
        for (bits, wants) in [
            (ONE | POLLIN, TAKEN),
            (ONE | POLLOUT, TAKEN),
            (ONE | POLLIN | EPOLLET, TAKEN),
            (ONE | POLLIN | EPOLLWAKEUP, TAKEN),
            (ONE | POLLIN | POLLHUP | POLLERR, TAKEN),
            (ONE | POLLIN | EPOLLONESHOT, REFUSED),
            (ONE | POLLIN | POLLRDHUP, REFUSED),
            (ONE | URGENT, REFUSED),
            (u32::MAX, REFUSED),
            (EPOLLWAKEUP | POLLIN, [0; 3]),
            (1 << 27 | POLLIN, [0; 3]),
            (1 << 16 | POLLIN, [0; 3]),
        ] {
            w.set(5);
            let [add, change, set] = wants;
            w.control((5, EPOLL_CTL_ADD, 4), (bits, 1), add);
            w.control((5, EPOLL_CTL_MOD, 4), (ONE | POLLIN, 1), I);
            w.control((5, EPOLL_CTL_MOD, 4), (POLLIN, 1), change);
            w.control((5, EPOLL_CTL_ADD, 3), (bits, 1), set);
            w.close(5);
        }
        w.calls
    }

    /// The same of sockets that are connected to each other, and what `poll` finds of them. The
    /// lab has none.
    pub fn sets_of_sockets(isa: TargetIsa) -> Self {
        const READS: u32 = POLLIN | POLLRDNORM;
        const WRITES: u32 = POLLOUT | POLLWRNORM;
        const BOTH: u32 = READS | WRITES;
        /// Whatever an entry asks for, it hears of this.
        const ALL: u32 = u32::MAX;
        const OVER: u32 = BOTH | POLLRDHUP | POLLHUP;
        let stream = Connected::Unix(SOCK_STREAM);
        let mut w = Watching::new(isa);

        for (kind, ended) in [(stream, POLLIN | POLLHUP), (Connected::Tcp, POLLIN)] {
            for way in WAYS {
                w.set(3);
                w.connected(kind);
                w.reads_each_way(way, [5, 6], ended);
                w.calls.closes_from(3);
            }
        }

        // What each kind shows when it is new, and with something to read.
        for (kind, band) in [
            (stream, POLLWRBAND),
            (Connected::Unix(SOCK_DGRAM), POLLWRBAND),
            (Connected::Unix(SOCK_SEQPACKET), POLLWRBAND),
            (Connected::Udp, POLLWRBAND),
            (Connected::Tcp, 0),
        ] {
            w.set(3);
            w.connected(kind);
            w.calls
                .polls_each(&[(5, WRITES | band), (6, WRITES | band)]);
            w.adds(3, 5, (POLLIN, 5));
            w.write(6, 1);
            w.gives(3, &[(POLLIN, 5)]);
            w.calls.polls_each(&[(5, BOTH | band), (6, WRITES | band)]);
            w.calls.closes_from(3);
        }

        // A stream inside the machine. Its sender hears when all that one call sent was read.
        w.set(3);
        w.connected(stream);
        w.asks(3, 5, WRITES);
        w.write(6, 2);
        w.news(3, READS, BOTH);
        w.read(5, 1);
        w.news(3, 0, BOTH);
        w.read(5, 1);
        w.news(3, 0, WRITES);
        w.write(5, 2);
        w.news(3, 0, WRITES);
        w.read(6, 1);
        w.news(3, 0, WRITES);
        w.read(6, 1);
        w.news(3, WRITES, WRITES);
        // Each end that is shut is news to both, again and again.
        for _ in 0..2 {
            w.shuts(6, 1);
            w.news(3, ALL, BOTH | POLLRDHUP);
        }
        w.cannot_read(5, 0);
        w.news(3, 0, BOTH | POLLRDHUP);
        w.shuts(5, 0);
        w.news(3, ALL, BOTH | POLLRDHUP);
        w.shuts(5, 1);
        w.news(3, ALL, OVER);
        w.cannot_send(5);
        w.news(3, 0, OVER);
        w.close(6);
        w.news(3, ALL, OVER);
        w.calls.polls_each(&[(5, OVER | POLLWRBAND)]);
        w.calls.closes_from(3);

        // The same with `recvfrom`. A look at what is there tells the sender nothing.
        w.set(3);
        w.connected(stream);
        w.asks(3, 5, WRITES);
        w.write(5, 2);
        w.receives(6, 2, MSG_PEEK);
        w.news(3, 0, WRITES);
        w.receives(6, 1, 0);
        w.news(3, 0, WRITES);
        w.receives(6, 1, 0);
        w.news(3, WRITES, WRITES);
        w.calls.closes_from(3);

        // One end does not read any more.
        w.set(3);
        w.connected(stream);
        w.set(7);
        w.asks(3, 5, WRITES);
        w.asks(7, 6, WRITES);
        w.write(6, 1);
        w.news(3, READS, BOTH);
        w.news(7, 0, WRITES);
        w.shuts(5, 0);
        w.news(3, ALL, BOTH | POLLRDHUP);
        w.news(7, ALL, WRITES);
        w.cannot_send(6);
        w.news(3, 0, BOTH | POLLRDHUP);
        w.news(7, 0, WRITES);
        w.read(5, 1);
        w.cannot_read(5, 0);
        w.news(3, 0, BOTH | POLLRDHUP);
        w.calls.closes_from(3);

        // Closed, and closed with something there that nobody read.
        for (kind, unread) in [
            (stream, false),
            (stream, true),
            (Connected::Tcp, false),
            (Connected::Tcp, true),
        ] {
            w.set(3);
            w.connected(kind);
            w.asks(3, 5, WRITES);
            if unread {
                w.write(5, 1);
                w.settles();
            }
            w.close(6);
            // The other end of a connection could still be there.
            let over = match kind {
                Connected::Tcp if !unread => BOTH | POLLRDHUP,
                _ => OVER,
            };
            let error = if unread { POLLERR } else { 0 };
            w.news(3, ALL, over | error);
            if unread {
                w.cannot_read(5, -ECONNRESET);
            }
            w.cannot_read(5, 0);
            w.news(3, 0, over);
            if matches!(kind, Connected::Tcp) && !unread {
                // It learns that nobody is there from what it sends, once.
                w.write(5, 1);
                w.news(3, ALL, OVER | POLLERR);
                w.cannot_send(5);
                w.news(3, 0, OVER);
            }
            w.calls.closes_from(3);
        }

        // Messages, with an end that writes no more. It still hears of each one that is read.
        let messages = Connected::Unix(SOCK_SEQPACKET);
        w.set(3);
        w.connected(messages);
        w.set(7);
        w.asks(3, 5, WRITES);
        w.asks(7, 6, WRITES);
        w.write(5, 1);
        w.write(5, 2);
        w.news(3, 0, WRITES);
        w.news(7, READS, BOTH);
        // The end of the writing is news to both, again and again.
        for _ in 0..2 {
            w.shuts(5, 1);
            w.news(3, ALL, WRITES);
            w.news(7, ALL, BOTH | POLLRDHUP);
        }
        for len in [1, 2] {
            w.read(6, len);
            w.news(3, WRITES, WRITES);
            w.news(7, 0, BOTH | POLLRDHUP);
        }
        w.cannot_read(6, 0);
        w.shuts(6, 1);
        w.news(3, ALL, OVER);
        w.news(7, ALL, OVER);
        // It is closed with the last of its numbers, and the second set has more of them.
        w.close(6);
        w.news(3, 0, OVER);
        w.calls.closes_from(first_name(7));
        w.news(3, ALL, OVER);
        w.calls.closes_from(3);

        // Who asks only for the band of `POLLOUT` hears of each thing that was read too.
        for kind in [stream, messages, Connected::Unix(SOCK_DGRAM)] {
            let told = [(POLLWRBAND, 5)];
            w.set(3);
            w.connected(kind);
            w.adds(3, 5, (POLLWRBAND | EPOLLET, 5));
            w.gives(3, &told);
            w.write(5, 1);
            w.gives(3, &[]);
            w.read(6, 1);
            w.gives(3, &told);
            w.gives(3, &[]);
            w.calls.closes_from(3);
        }

        // Whoever outlived its peer does not hear of the sockets that were made after that.
        for kind in [stream, messages] {
            w.set(3);
            w.connected(kind);
            w.adds(3, 5, (POLLOUT | EPOLLET, 5));
            w.shuts(5, 1);
            w.close(6);
            w.gives(3, &[(POLLOUT | POLLHUP, 5)]);
            w.pairs(kind, [6, 7]);
            for (from, to) in [(6, 7), (7, 6)] {
                w.write(from, 1);
                w.read(to, 1);
            }
            w.close(7);
            w.gives(3, &[]);
            w.calls.closes_from(3);
        }

        // A pair that is full stays so, whichever end is shut, until it is read or the peer
        // closes.
        let is = Arg::Is;
        let access = is(PROT_READ | PROT_WRITE);
        let private = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let much = 16 * PAGE;
        let args = [NULL, is(much), access, private, is(u64::MAX), NULL];
        let memory = Arg::Got(w.calls.maps(args), 0);
        let ended = READS | POLLRDHUP;
        let lost = OVER | POLLERR | POLLWRBAND;
        for (kind, steps, shows) in [
            (stream, &[][..], 0),
            (stream, &[(5, Some(0))], ended),
            (stream, &[(5, Some(1))], 0),
            (stream, &[(5, Some(2))], ended | POLLHUP),
            (stream, &[(6, Some(0))], 0),
            (stream, &[(6, Some(1))], ended),
            (stream, &[(6, Some(2))], ended | POLLHUP),
            (stream, &[(6, None)], lost),
            (stream, &[(5, Some(1)), (6, None)], lost),
            (stream, &[(6, Some(2)), (6, None)], lost),
            (messages, &[], 0),
            (messages, &[(5, Some(1))], 0),
            (messages, &[(6, Some(1))], ended),
            (messages, &[(5, Some(1)), (6, Some(1))], ended | POLLHUP),
        ] {
            w.set(3);
            w.connected(kind);
            let (size, times) = match kind {
                Connected::Unix(SOCK_STREAM) => (much, 8),
                _ => (PAGE, 64),
            };
            for _ in 0..times {
                let args = [is(5), memory, is(size)];
                w.calls.ask_for(Syscall::Write, &args, Want::Any);
            }
            for &(fd, how) in steps {
                match how {
                    Some(how) => w.shuts(fd, how),
                    None => w.close(fd),
                }
            }
            w.calls.polls_each(&[(5, shows)]);
            w.calls.closes_from(3);
        }
        // Nor is it any other file that is full, made after the peer closed.
        for kind in [stream, messages] {
            w.set(3);
            w.connected(kind);
            w.shuts(5, 1);
            w.close(6);
            w.calls.pipes([6, 7]);
            let args = [is(7), memory, is(much)];
            w.calls.ask_for(Syscall::Write, &args, Want::Any);
            w.calls.polls_each(&[(5, OVER | POLLWRBAND), (7, 0)]);
            w.calls.closes_from(3);
        }

        // A connection. Nothing tells who sent that it was read.
        w.set(3);
        w.connected(Connected::Tcp);
        w.set(7);
        w.asks(3, 5, WRITES);
        w.asks(7, 6, WRITES);
        w.write(6, 2);
        w.news(3, READS, BOTH);
        w.news(7, 0, WRITES);
        w.read(5, 2);
        w.news(3, 0, WRITES);
        w.news(7, 0, WRITES);
        w.shuts(6, 1);
        // The acknowledgment of that end tells the writer once more.
        w.calls.outlasts_an_acknowledgment();
        w.news(3, ALL, BOTH | POLLRDHUP);
        w.news(7, ALL, WRITES);
        w.shuts(5, 1);
        w.calls.outlasts_an_acknowledgment();
        for set in [3, 7] {
            w.news(set, ALL, OVER);
        }
        w.calls.closes_from(3);
        // Who does not read any more still hears of what comes.
        w.set(3);
        w.connected(Connected::Tcp);
        w.set(7);
        w.asks(3, 5, WRITES);
        w.asks(7, 6, WRITES);
        w.shuts(5, 0);
        w.news(3, ALL, BOTH | POLLRDHUP);
        w.news(7, 0, WRITES);
        w.write(6, 1);
        w.news(3, READS, BOTH | POLLRDHUP);
        w.read(5, 1);
        w.cannot_read(5, 0);
        w.news(3, 0, BOTH | POLLRDHUP);
        w.calls.closes_from(3);

        // Messages. Their sender hears of each that was read, but over the loopback of each
        // that it sent.
        for kind in [
            Connected::Unix(SOCK_DGRAM),
            Connected::Unix(SOCK_SEQPACKET),
            Connected::Udp,
        ] {
            let over_loopback = matches!(kind, Connected::Udp);
            let (sent, read) = if over_loopback {
                (WRITES, 0)
            } else {
                (0, WRITES)
            };
            w.set(3);
            w.connected(kind);
            w.set(7);
            w.asks(3, 5, WRITES);
            w.asks(7, 6, WRITES);
            for len in [1, 2] {
                w.write(6, len);
                w.news(3, READS, BOTH);
                w.news(7, sent, WRITES);
            }
            for (len, shows) in [(1, BOTH), (2, WRITES)] {
                w.read(5, len);
                w.news(3, 0, shows);
                w.news(7, read, WRITES);
            }
            w.calls.closes_from(3);
        }

        // Who listens hears of each connection, and who connects when there is one.
        w.set(3);
        w.socket(SOCK_STREAM, 4);
        let address = w.binds(4);
        w.ask(Syscall::Listen, &[Arg::Is(4), Arg::Is(8)], 0);
        w.set(5);
        w.socket(SOCK_STREAM, 6);
        w.asks(3, 4, 0);
        w.asks(5, 6, WRITES | POLLHUP);
        w.connects(6, address);
        w.news(3, READS, READS);
        w.news(5, WRITES, WRITES);
        w.socket(SOCK_STREAM, 7);
        w.connects(7, address);
        w.news(3, READS, READS);
        w.calls.polls_each(&[(4, READS)]);
        w.accepts(8);
        w.news(3, 0, READS);
        w.accepts(9);
        w.news(3, 0, 0);
        w.calls
    }

    /// Pathname streams in an otherwise unused directory. Ask a running Linux
    /// first, including what a fault after dequeue leaves for the next call.
    /// Use relative names so the host's scratch path need not fit in sun_path.
    pub fn local_streams(isa: TargetIsa, dir: &str) -> Self {
        use super::linux_abi::common::{
            errno::{
                EADDRINUSE, EAFNOSUPPORT, ECONNREFUSED, EISCONN, ENXIO, EPROTONOSUPPORT,
                ESOCKTNOSUPPORT,
            },
            sock::{SOCK_PACKET, SOCK_RAW, SOCK_TYPE_MASK},
            sockopt::SO_TYPE,
            sockopt_level::SOL_SOCKET,
        };
        use Syscall::{
            Accept4, Bind, Chdir, Connect, Fchmodat, Fcntl, Getpeername, Getsockname, Linkat,
            Listen, Openat, Read, Recvfrom, Renameat, Socket, Unlinkat, Write,
        };

        const READS: u32 = POLLIN | POLLRDNORM;
        const WRITES: u32 = POLLOUT | POLLWRNORM | POLLWRBAND;
        const OVER: u32 = READS | WRITES | POLLHUP | POLLRDHUP;
        let is = Arg::Is;
        let here = is(i64::from(AT_FDCWD) as u64);
        let family = is(u64::from(AF_UNIX));
        let kind = is(SOCK_STREAM | O_NONBLOCK | O_CLOEXEC);
        let mut w = Watching::new(isa);
        let make = |w: &mut Watching, fd: u64| w.ask(Socket, &[family, kind, NULL], fd as i64);
        // The expected bytes are independent of the decoder under test.
        let address = |name: &[u8]| [AF_UNIX.to_le_bytes().as_slice(), name].concat();
        let point = |w: &mut Watching, call, fd, path: &[u8], want| {
            let bytes = address(path);
            let arg = w.calls.put(&bytes);
            w.ask(call, &[is(fd), arg, is(bytes.len() as u64)], want);
        };
        let answer = |w: &mut Watching, name: &[u8], limit: usize| {
            let bytes = address(name);
            let mut left = vec![UNTOUCHED; bytes.len() + 1];
            let copy = limit.min(bytes.len());
            left[..copy].copy_from_slice(&bytes[..copy]);
            let room = w.calls.room(left.len(), &left);
            let len = w.calls.changes(
                &(limit as u32).to_le_bytes(),
                &(bytes.len() as u32).to_le_bytes(),
            );
            (room, len)
        };
        let reports = |w: &mut Watching, call, fd, name: &[u8]| {
            for cap in [0, 1, 3, name.len() + 3] {
                let (room, len) = answer(w, name, cap);
                w.ask(call, &[is(fd), room, len], 0);
            }
        };
        let file = w.calls.put(b"s\0");
        let moved = w.calls.put(b"moved\0");
        let alias = w.calls.put(b"alias\0");
        let client = w.calls.put(b"client\0");
        let dir = w.calls.put(format!("{dir}\0").as_bytes());
        let byte = w.calls.put(b"x");
        let read = |w: &mut Watching, fd, want| w.ask(Read, &[is(fd), byte, is(1)], want);
        let accept = |w: &mut Watching, fd, want| {
            w.ask(Accept4, &[is(fd), NULL, NULL, is(O_NONBLOCK)], want);
        };
        let close_names = |w: &mut Watching, paths: &[Arg]| {
            w.calls.closes_from(3);
            for &path in paths {
                w.ask(Unlinkat, &[here, path, NULL], 0);
            }
        };
        w.ask(Chdir, &[dir], 0);
        w.calls.ask_for(Syscall::Umask, &[is(0o022)], Want::Any);
        w.ask(Socket, &[is(99), kind, NULL], -EAFNOSUPPORT);
        w.ask(Socket, &[family, kind, is(u64::MAX)], -EPROTONOSUPPORT);
        // Linux has already written two numbers by the time it checks
        // the type or protocol. A stray flag fails even before that.
        let pair = Syscall::Socketpair;
        let wire = [3u32, 4].map(u32::to_le_bytes);
        for (bits, protocol, errno) in [
            (0, NULL, ESOCKTNOSUPPORT),
            (SOCK_PACKET, family, ESOCKTNOSUPPORT),
            (SOCK_PACKET, is(u64::MAX), EPROTONOSUPPORT),
            (SOCK_PACKET + 1, is(u64::MAX), EINVAL),
            (SOCK_TYPE_MASK, NULL, EINVAL),
        ] {
            let request = is(bits | O_NONBLOCK);
            let numbers = w.calls.room(8, wire.as_flattened());
            w.ask(Socket, &[family, request, protocol], -errno);
            w.ask(pair, &[family, request, protocol, numbers], -errno);
            w.ask(pair, &[family, request, protocol, NOWHERE], -EFAULT);
        }
        let stray = is(SOCK_TYPE_MASK + 1);
        let untouched = w.calls.room(8, &[UNTOUCHED; 8]);
        w.ask(Socket, &[family, stray, NULL], -EINVAL);
        w.ask(pair, &[family, stray, NULL, untouched], -EINVAL);
        w.ask(pair, &[family, stray, NULL, NOWHERE], -EINVAL);
        let unknown = w.calls.room(8, wire.as_flattened());
        w.ask(pair, &[is(999), kind, NULL, unknown], -EAFNOSUPPORT);
        // The first number fits. Copy it back through a pipe to check
        // the bytes after the fault and both free numbers at once.
        let how = is(MAP_PRIVATE | MAP_ANONYMOUS);
        let rw = is(PROT_READ | PROT_WRITE);
        let map = [NULL, is(2 * PAGE), rw, how, is(u64::MAX), NULL];
        let pages = w.calls.maps(map);
        let second = Arg::Got(pages, PAGE as i64);
        w.ask(Syscall::Munmap, &[second, is(PAGE)], 0);
        let first = Arg::Got(pages, PAGE as i64 - 4);
        w.ask(pair, &[family, kind, NULL, first], -EFAULT);
        w.calls.pipes([3, 4]);
        let seen = w.calls.room(4, &3u32.to_le_bytes());
        w.ask(Write, &[is(4), first, is(4)], 4);
        w.ask(Read, &[is(3), seen, is(4)], 4);
        w.close(4);
        w.close(3);
        w.ask(Syscall::Munmap, &[Arg::Got(pages, 0), is(PAGE)], 0);
        for fd in [3, 4] {
            w.ask(Fcntl, &[is(fd), is(F_GETFD)], -EBADF);
        }
        let raw = is(SOCK_RAW | O_CLOEXEC | O_NONBLOCK);
        let numbers = w.calls.room(8, wire.as_flattened());
        w.ask(pair, &[family, raw, family, numbers], 0);
        for fd in [3, 4] {
            w.calls.says(fd, O_RDWR | O_NONBLOCK, true);
            let ty = w.calls.room(4, &(SOCK_DGRAM as u32).to_le_bytes());
            let size = w.calls.changes(&4u32.to_le_bytes(), &4u32.to_le_bytes());
            let args = [is(fd), is(SOL_SOCKET), is(SO_TYPE), ty, size];
            w.ask(Syscall::Getsockopt, &args, 0);
        }
        w.ask(Write, &[is(3), byte, is(1)], 1);
        let recv = w.calls.room(2, &[b'x', UNTOUCHED]);
        w.ask(Read, &[is(4), recv, is(2)], 1);
        w.close(4);
        w.close(3);
        w.ask(Socket, &[family, kind, family], 3);
        w.close(3);
        w.set(3);
        make(&mut w, 4);
        make(&mut w, 5);
        make(&mut w, 6);
        w.calls.says(4, O_RDWR | O_NONBLOCK, true);
        w.calls.polls_each(&[(4, POLLHUP | WRITES)]);
        reports(&mut w, Getsockname, 4, b"");
        w.ask(Getpeername, &[is(4), NOWHERE, NOWHERE], -ENOTCONN);
        w.ask(Listen, &[is(4), NULL], -EINVAL);
        accept(&mut w, 4, -EINVAL);
        w.ask(Read, &[is(4), byte, NULL], 0);
        read(&mut w, 4, -EINVAL);
        w.ask(Write, &[is(4), byte, is(1)], -ENOTCONN);
        w.ask(Write, &[is(4), byte, NULL], -ENOTCONN);
        point(&mut w, Connect, 5, b"s", -ENOENT);
        point(&mut w, Bind, 4, b"./s\0unused", 0);
        point(&mut w, Bind, 4, b"s", -EADDRINUSE);
        point(&mut w, Bind, 4, b"other", -EINVAL);
        point(&mut w, Bind, 5, b"s", -EADDRINUSE);
        point(&mut w, Connect, 5, b"s", -ECONNREFUSED);
        w.ask(Openat, &[here, file, is(O_RDONLY)], -ENXIO);
        reports(&mut w, Getsockname, 4, b"./s\0");
        w.ask(Listen, &[is(4), NULL], 0);
        w.calls.polls_each(&[(4, 0)]);
        accept(&mut w, 4, -EAGAIN);
        w.adds(3, 4, (POLLIN | EPOLLET, 8));
        w.gives(3, &[]);
        w.ask(Fchmodat, &[here, file, NULL], 0);
        point(&mut w, Connect, 5, b"s", -EACCES);
        w.ask(Fchmodat, &[here, file, is(0o600)], 0);
        w.ask(Renameat, &[here, file, here, moved], 0);
        w.ask(Linkat, &[here, moved, here, alias, NULL], 0);
        point(&mut w, Connect, 5, b"s", -ENOENT);
        point(&mut w, Connect, 5, b"alias", 0);
        w.gives(3, &[(POLLIN, 8)]);
        w.gives(3, &[]);
        w.calls.polls_each(&[(4, READS), (5, WRITES)]);
        reports(&mut w, Getpeername, 5, b"./s\0");
        reports(&mut w, Getsockname, 5, b"");
        point(&mut w, Connect, 6, b"moved", -EAGAIN);
        point(&mut w, Connect, 5, b"moved", -EAGAIN);
        point(&mut w, Bind, 5, b"client", 0);
        w.write(5, 3);
        let (name, size) = answer(&mut w, b"client\0", 4);
        w.ask(Accept4, &[is(4), name, size, is(O_NONBLOCK)], 7);
        w.calls.says(7, O_RDWR | O_NONBLOCK, false);
        w.calls.polls_each(&[(4, 0), (7, READS | WRITES)]);
        reports(&mut w, Getsockname, 7, b"./s\0");
        reports(&mut w, Getpeername, 7, b"client\0");
        point(&mut w, Connect, 5, b"moved", -EISCONN);
        let (name, size) = answer(&mut w, b"client\0", 8);
        let buf = w.calls.room(3, &DIGITS[..3]);
        w.ask(Recvfrom, &[is(7), buf, is(3), NULL, name, size], 3);
        w.ask(Fcntl, &[is(4), is(F_DUPFD), NULL], 8);
        w.close(4);
        point(&mut w, Connect, 6, b"moved", 0);
        w.gives(3, &[(POLLIN, 8)]);
        w.close(8);
        w.calls.polls_each(&[(6, OVER | POLLERR)]);
        read(&mut w, 6, -ECONNRESET);
        read(&mut w, 6, 0);
        w.write(7, 1);
        let recv = w.calls.room(1, &DIGITS[..1]);
        w.ask(Read, &[is(5), recv, is(1)], 1);
        reports(&mut w, Getpeername, 5, b"./s\0");
        make(&mut w, 4);
        point(&mut w, Connect, 4, b"alias", -ECONNREFUSED);
        point(&mut w, Bind, 4, b"moved", -EADDRINUSE);
        close_names(&mut w, &[moved, alias, client]);

        // A fault after dequeue closes the accepted end. Only unread bytes
        // cause a reset in this case. Last close before accept always did.
        for (unread, first) in [(false, 0), (true, -ECONNRESET)] {
            make(&mut w, 3);
            make(&mut w, 4);
            point(&mut w, Bind, 3, b"s", 0);
            w.ask(Listen, &[is(3), NULL], 0);
            let bad = [is(3), NOWHERE, NOWHERE, is(O_NONBLOCK)];
            w.ask(Accept4, &bad, -EAGAIN);
            point(&mut w, Connect, 4, b"s", 0);
            if unread {
                w.write(4, 1);
            }
            w.ask(Accept4, &bad, -EFAULT);
            accept(&mut w, 3, -EAGAIN);
            read(&mut w, 4, first);
            read(&mut w, 4, 0);
            close_names(&mut w, &[file]);
        }

        // Reuse the spelling while the original caller is queued. It
        // closes before accept, leaving its data and address behind.
        make(&mut w, 3);
        make(&mut w, 4);
        point(&mut w, Bind, 3, b"s", 0);
        w.ask(Listen, &[is(3), NULL], 0);
        point(&mut w, Bind, 4, b"client", 0);
        point(&mut w, Connect, 4, b"s", 0);
        w.write(4, 2);
        w.close(4);
        w.ask(Unlinkat, &[here, file, NULL], 0);
        make(&mut w, 4);
        make(&mut w, 5);
        point(&mut w, Bind, 4, b"s", 0);
        point(&mut w, Connect, 5, b"s", -ECONNREFUSED);
        w.ask(Listen, &[is(4), NULL], 0);
        point(&mut w, Connect, 5, b"s", 0);
        w.calls.polls_each(&[(3, READS), (4, READS)]);
        accept(&mut w, 3, 6);
        reports(&mut w, Getpeername, 6, b"client\0");
        let left = w.calls.room(2, &DIGITS[..2]);
        w.ask(Read, &[is(6), left, is(2)], 2);
        read(&mut w, 6, 0);
        accept(&mut w, 3, -EAGAIN);
        w.calls.polls_each(&[(3, 0), (4, READS)]);
        accept(&mut w, 4, 7);
        reports(&mut w, Getpeername, 7, b"");
        w.ask(Unlinkat, &[here, client, NULL], 0);
        point(&mut w, Bind, 5, b"client", 0);
        reports(&mut w, Getpeername, 7, b"client\0");
        reports(&mut w, Getpeername, 6, b"client\0");
        close_names(&mut w, &[file, client]);

        // Reuse the number first, then the open file slot (fos-8sgz).
        // The only surviving descriptor of the first listener is 6.
        w.set(3);
        make(&mut w, 4);
        make(&mut w, 5);
        point(&mut w, Bind, 4, b"s", 0);
        w.ask(Listen, &[is(4), NULL], 0);
        w.adds(3, 4, (POLLIN | EPOLLET, 41));
        w.ask(Fcntl, &[is(4), is(F_DUPFD), NULL], 6);
        w.close(4);
        make(&mut w, 4);
        point(&mut w, Bind, 4, b"moved", 0);
        w.ask(Listen, &[is(4), NULL], 0);
        w.control((3, EPOLL_CTL_MOD, 4), (POLLIN, 42), -ENOENT);
        point(&mut w, Connect, 5, b"moved", 0);
        w.gives(3, &[]);
        w.adds(3, 4, (POLLIN | EPOLLET, 42));
        w.gives(3, &[(POLLIN, 42)]);
        make(&mut w, 7);
        point(&mut w, Connect, 7, b"s", 0);
        w.gives(3, &[(POLLIN, 41)]);
        w.close(6);
        read(&mut w, 7, -ECONNRESET);
        make(&mut w, 6);
        point(&mut w, Bind, 6, b"client", 0);
        w.ask(Listen, &[is(6), NULL], 0);
        make(&mut w, 8);
        point(&mut w, Connect, 8, b"client", 0);
        w.calls.polls_each(&[(4, READS), (6, READS)]);
        w.gives(3, &[]);
        w.adds(3, 6, (POLLIN | EPOLLET, 43));
        w.gives(3, &[(POLLIN, 43)]);
        w.gives(3, &[]);
        close_names(&mut w, &[file, moved, client]);

        // Exhaust numbers, then make one available. Unlike a bad name
        // buffer the shortage has not consumed the request.
        make(&mut w, 3);
        make(&mut w, 4);
        make(&mut w, 5);
        point(&mut w, Bind, 3, b"s", 0);
        w.ask(Listen, &[is(3), NULL], 0);
        point(&mut w, Connect, 4, b"s", 0);
        let limit = w.calls.put(&soft_and_hard(6, 6));
        w.ask(
            Syscall::Prlimit64,
            &[NULL, is(RLIMIT_NOFILE), limit, NULL],
            0,
        );
        accept(&mut w, 3, -EMFILE);
        w.calls.polls_each(&[(3, READS)]);
        w.close(5);
        let last = w.calls.room(8, &[UNTOUCHED; 8]);
        w.ask(pair, &[family, kind, NULL, last], -EMFILE);
        w.ask(pair, &[family, NULL, NULL, NOWHERE], -EMFILE);
        w.ask(pair, &[family, stray, NULL, NOWHERE], -EINVAL);
        accept(&mut w, 3, 5);
        // Six poll entries per descriptor, and the soft limit is still six.
        w.calls.polls_each(&[(3, 0)]);
        w.calls.polls_each(&[(5, WRITES)]);
        close_names(&mut w, &[file]);
        w.calls
    }

    /// A program with a handler that keeps a note of each signal it gets. No signal is blocked
    /// yet. [`MYSELF`] is the number of the program from now on.
    fn catching(isa: TargetIsa) -> Self {
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let handler = CODE_VA + CODE_AT + Code::OVER;
        calls.handling = Handling {
            handler,
            restorer: handler + Code::handler(isa, DATA_VA).1,
        };
        let mut notes = 8u64.to_le_bytes().to_vec();
        let same = notes.clone();
        notes.resize((8 + NOTE * MOST_CAUGHT) as usize, UNTOUCHED);
        assert!(matches!(calls.changes(&notes, &same), Arg::At(0)));
        calls.ask_for(Syscall::Getpid, &[], Want::Pid);
        calls.masks(SIG_SETMASK, 0);
        calls
    }

    /// The handler has run once more by now: for this `signal`, with this `si_code` and from the
    /// program itself or from no process, and it found this `stack` and these signals blocked.
    /// The stack is where the data has the one that was set, and what flags it shows. The place
    /// of the program's own is not said.
    fn caught(
        &mut self,
        signal: u64,
        (code, is_own): (i32, bool),
        stack: Option<(u64, u32)>,
        mask: u64,
    ) {
        assert!(self.caught < MOST_CAUGHT);
        let note = 8 + NOTE * self.caught;
        self.caught += 1;
        self.holds(0, Fill::These((note + NOTE).to_le_bytes().to_vec()));
        let these = |word: u64| Fill::These(word.to_le_bytes().to_vec());
        self.holds(note, these(signal));
        self.holds(note + 8, these(u64::from(code as u32)));
        self.holds(
            note + 16,
            if is_own {
                Fill::Pid
            } else {
                Fill::These(vec![0; 4])
            },
        );
        self.holds(
            note + 20,
            if is_own {
                Fill::Uid
            } else {
                Fill::These(vec![0; 4])
            },
        );
        self.shows_stack(note + 24, stack);
        self.holds(note + 48, these(mask));
    }

    /// `sigaltstack` said at `place` that this is the other stack, or that there is none.
    fn shows_stack(&mut self, place: u64, stack: Option<(u64, u32)>) {
        let flags = stack.map_or(SS_DISABLE, |(_, flags)| flags);
        self.holds(place, Fill::These(vec![0; 24]));
        if let Some((set, _)) = stack {
            self.holds(place, Fill::As(set, 24));
        }
        let flags = u64::from(flags).to_le_bytes().to_vec();
        self.holds(place + STACK_FLAGS as u64, Fill::These(flags));
    }

    /// Set which signals are blocked.
    fn masks(&mut self, how: u64, set: u64) {
        let set = self.put(&set.to_le_bytes());
        self.ask(
            Syscall::RtSigprocmask,
            &[Arg::Is(how), set, NULL, Arg::Is(8)],
            0,
        );
    }

    /// These are blocked.
    fn blocks(&mut self, set: u64) {
        let room = self.room(16, &set.to_le_bytes());
        self.ask(Syscall::RtSigprocmask, &[NULL, NULL, room, Arg::Is(8)], 0);
    }

    /// These wait.
    fn waits(&mut self, set: u64) {
        let room = self.room(16, &set.to_le_bytes());
        self.ask(Syscall::RtSigpending, &[room, Arg::Is(8)], 0);
    }

    /// An action for a signal, with the handler [`CATCH`] or one that is never run.
    fn action(&mut self, handler: u64, flags: u64, mask: u64) -> Arg {
        let action = self.put(&action(handler, flags, 0, mask));
        if let (Arg::At(place), CATCH) = (action, handler) {
            self.actions.push((place as usize, true));
        }
        action
    }

    /// From now on this is done with `signal`.
    fn does(&mut self, signal: u64, handler: u64) {
        let action = self.action(handler, 0, 0);
        self.ask(
            Syscall::RtSigaction,
            &[Arg::Is(signal), action, NULL, Arg::Is(8)],
            0,
        );
    }

    /// From now on the handler gets `signal`.
    fn catches(&mut self, isa: TargetIsa, signal: u64, flags: u64, mask: u64) {
        let action = self.action(CATCH, way_back(isa) | SA_SIGINFO | flags, mask);
        self.ask(
            Syscall::RtSigaction,
            &[Arg::Is(signal), action, NULL, Arg::Is(8)],
            0,
        );
    }

    /// The program sends itself these signals, one after another.
    fn kills(&mut self, signals: &[u64]) {
        for &signal in signals {
            self.ask(Syscall::Kill, &[MYSELF, Arg::Is(signal)], 0);
        }
    }

    /// What `rt_sigaction` takes and refuses, in which order, and what it keeps. Nothing is sent.
    pub fn signal_actions(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const ALL: u64 = u64::MAX;
        /// The flags that Linux keeps of those that a program sets.
        const KEPT: u64 = SA_NOCLDSTOP
            | SA_NOCLDWAIT
            | SA_SIGINFO
            | SA_EXPOSE_TAGBITS
            | SA_RESTORER
            | SA_ONSTACK
            | SA_RESTART
            | SA_NODEFER
            | SA_RESETHAND;
        let act = Syscall::RtSigaction;
        let is = Arg::Is;
        let mut calls = Self::catching(isa);
        let always = set_of(&[SIGKILL, SIGSTOP]);
        // The action that `signal` has now.
        let has = |calls: &mut Self, signal: u64, bytes: [u8; 32]| {
            let room = calls.room(40, &bytes);
            calls.ask(act, &[is(signal), NULL, room, is(8)], 0);
        };

        // First the size of the set counts, then the new action, and then the signal.
        let ignores = calls.action(SIG_IGN, 0, 0);
        for size in [0, 4, 7, 9, 16, HIGH | 8] {
            calls.ask(act, &[is(USR1), ignores, NULL, is(size)], I);
            calls.ask(act, &[NULL, NOWHERE, NOWHERE, is(size)], I);
        }
        for none in [0, 65, u64::from(u32::MAX)] {
            for (new, old, want) in [
                (NOWHERE, NULL, F),
                (ignores, NULL, I),
                (NULL, NULL, I),
                (NULL, NOWHERE, I),
            ] {
                calls.ask(act, &[is(none), new, old, is(8)], want);
            }
        }
        for signal in [USR1, HIGH | USR1, 32, 33, 64] {
            calls.ask(act, &[is(signal), NOWHERE, NULL, is(8)], F);
            calls.ask(act, &[is(signal), NULL, NOWHERE, is(8)], F);
            calls.ask(act, &[is(signal), NULL, NULL, is(8)], 0);
            calls.ask(act, &[is(signal), ignores, NULL, is(8)], 0);
            has(&mut calls, signal, action(SIG_IGN, 0, 0, 0));
        }
        // These two can only be looked at.
        for signal in [SIGKILL, SIGSTOP] {
            calls.ask(act, &[is(signal), NOWHERE, NULL, is(8)], F);
            calls.ask(act, &[is(signal), ignores, NULL, is(8)], I);
            calls.ask(act, &[is(signal), ignores, NOWHERE, is(8)], I);
            has(&mut calls, signal, action(SIG_DFL, 0, 0, 0));
        }

        // What is not known is dropped without a word.
        for (handler, flags, kept) in [
            (SIG_IGN, u64::from(u32::MAX), KEPT),
            (SIG_IGN, ALL, KEPT),
            (SIG_IGN, 0x500, 0),
            (SIG_IGN, 0x808, SA_EXPOSE_TAGBITS),
            (SIG_DFL, SA_RESTART, SA_RESTART),
            (2, SA_NODEFER, SA_NODEFER),
            (3, 0, 0),
            (16, SA_RESTORER, SA_RESTORER),
        ] {
            let new = calls.put(&action(handler, flags, 0x12_3456, ALL));
            calls.ask(act, &[is(USR2), new, NULL, is(8)], 0);
            let kept = action(handler, kept, 0x12_3456, ALL & !always);
            has(&mut calls, USR2, kept);
        }

        // The new one is read before the last one is written, and counts even if that has no
        // place to go.
        let (first, second) = (action(SIG_IGN, 0, 0, 1), action(2, SA_RESTART, 0, 2));
        let new = calls.put(&first);
        calls.ask(act, &[is(USR1), new, NOWHERE, is(8)], F);
        has(&mut calls, USR1, first);
        let both = calls.changes(&second, &first);
        calls.ask(act, &[is(USR1), both, both, is(8)], 0);
        has(&mut calls, USR1, second);
        calls
    }

    /// What `rt_sigprocmask` and `rt_sigpending` take and refuse, and in which order.
    pub fn signal_masks(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const ALL: u64 = u64::MAX;
        let (mask, waiting) = (Syscall::RtSigprocmask, Syscall::RtSigpending);
        let is = Arg::Is;
        let mut calls = Self::catching(isa);
        let (one, two) = (set_of(&[USR1]), set_of(&[USR2]));
        let always = set_of(&[SIGKILL, SIGSTOP]);
        let first = calls.put(&one.to_le_bytes());
        for size in [0, 4, 7, 9, 16, HIGH | 8] {
            calls.ask(mask, &[is(SIG_BLOCK), first, NULL, is(size)], I);
            calls.ask(mask, &[is(9), NOWHERE, NOWHERE, is(size)], I);
        }
        // Only if there is a new set does it matter what to do with it.
        for none in [3, 9, HIGH | 9, ALL] {
            calls.ask(mask, &[is(none), NOWHERE, NULL, is(8)], F);
            calls.ask(mask, &[is(none), first, NULL, is(8)], I);
            calls.ask(mask, &[is(none), first, NOWHERE, is(8)], I);
            calls.ask(mask, &[is(none), NULL, NULL, is(8)], 0);
            calls.ask(mask, &[is(none), NULL, NOWHERE, is(8)], F);
        }
        calls.blocks(0);
        // A new one counts even if the last one has no place to go.
        calls.ask(mask, &[is(HIGH | SIG_BLOCK), first, NOWHERE, is(8)], F);
        calls.blocks(one);
        calls.masks(SIG_BLOCK, two);
        calls.blocks(one | two);
        calls.masks(SIG_UNBLOCK, one | always);
        calls.blocks(two);
        let both = calls.changes(&ALL.to_le_bytes(), &two.to_le_bytes());
        calls.ask(mask, &[is(SIG_SETMASK), both, both, is(8)], 0);
        calls.blocks(ALL & !always);

        // As many bytes as asked for, from the first on.
        calls.kills(&[USR1]);
        for size in 0..=8 {
            let room = calls.room(16, &one.to_le_bytes()[..size as usize]);
            calls.ask(waiting, &[room, is(size)], 0);
            calls.ask(waiting, &[NOWHERE, is(size)], if size == 0 { 0 } else { F });
        }
        for size in [9, 16, HIGH | 8] {
            calls.ask(waiting, &[first, is(size)], I);
            calls.ask(waiting, &[NOWHERE, is(size)], I);
        }
        calls
    }

    /// Whom a signal reaches, and which ones wait, and until when. All that wait are blocked, so
    /// nothing is caught before the end.
    pub fn signals_that_wait(isa: TargetIsa) -> Self {
        const I: i64 = -EINVAL;
        const N: i64 = -ESRCH;
        const ALL: u64 = u64::MAX;
        // No process has a number as high as this one (`proc(5)`, `pid_max`).
        const NOBODY: u64 = (1 << 22) + 5;
        let is = Arg::Is;
        let mut calls = Self::catching(isa);

        // First there has to be a process, and then such a signal.
        for signal in [0, USR1, 65, ALL] {
            for nobody in [NOBODY, NOBODY.wrapping_neg()] {
                calls.ask(Syscall::Kill, &[is(nobody), is(signal)], N);
            }
            calls.ask(Syscall::Tkill, &[is(NOBODY), is(signal)], N);
            calls.ask(Syscall::Tgkill, &[MYSELF, is(NOBODY), is(signal)], N);
            calls.ask(Syscall::Tgkill, &[is(NOBODY), MYSELF, is(signal)], N);
            for none in [0, ALL] {
                calls.ask(Syscall::Tkill, &[is(none), is(signal)], I);
                calls.ask(Syscall::Tgkill, &[is(none), MYSELF, is(signal)], I);
                calls.ask(Syscall::Tgkill, &[MYSELF, is(none), is(signal)], I);
            }
        }
        for (signal, want) in [(0, 0), (HIGH, 0), (65, I), (ALL, I)] {
            calls.ask(Syscall::Kill, &[MYSELF, is(signal)], want);
            calls.ask(Syscall::Kill, &[NULL, is(signal)], want);
            calls.ask(Syscall::Tkill, &[MYSELF, is(signal)], want);
            calls.ask(Syscall::Tgkill, &[MYSELF, MYSELF, is(signal)], want);
        }

        calls.masks(SIG_SETMASK, ALL);
        let stops = [SIGTSTP, SIGTTIN, SIGTTOU];
        let quiet = [SIGCHLD, SIGCONT, SIGURG, SIGWINCH];
        for signal in stops.into_iter().chain(quiet).chain([USR1, RT]) {
            calls.catches(isa, signal, 0, 0);
        }
        calls.waits(0);
        // One that stops a process and the one that lets it go on push each other out.
        for (sent, left) in [
            (&[SIGTSTP, SIGCONT][..], &[SIGCONT][..]),
            (&[SIGCONT, SIGTSTP], &[SIGTSTP]),
            (&stops, &stops),
            (&[SIGTTIN, SIGTTOU, SIGCONT], &[SIGCONT]),
            (&[SIGCONT, SIGTTIN], &[SIGTTIN]),
        ] {
            calls.kills(sent);
            calls.waits(set_of(left));
            // To ignore one drops it.
            for &signal in left {
                calls.does(signal, SIG_IGN);
                calls.waits(set_of(left) & !set_of(&[signal]) & ALL << (signal - 1));
                calls.catches(isa, signal, 0, 0);
            }
            calls.waits(0);
        }
        // So they do if the new one is ignored, or is not blocked and does nothing.
        for handler in [SIG_IGN, SIG_DFL] {
            calls.does(SIGCONT, handler);
            calls.kills(&[SIGTSTP]);
            calls.waits(set_of(&[SIGTSTP]));
            calls.kills(&[SIGCONT]);
            calls.waits(set_of(&[SIGCONT]));
            calls.does(SIGCONT, handler);
            calls.waits(0);
            calls.masks(SIG_UNBLOCK, set_of(&[SIGCONT]));
            calls.kills(&[SIGTTIN]);
            calls.waits(set_of(&[SIGTTIN]));
            calls.kills(&[SIGCONT]);
            calls.waits(0);
            calls.masks(SIG_BLOCK, set_of(&[SIGCONT]));
        }

        // The default drops one that waits only if it is to ignore it.
        calls.catches(isa, SIGCONT, 0, 0);
        for signal in quiet {
            calls.kills(&[signal]);
            calls.waits(set_of(&[signal]));
            calls.does(signal, SIG_DFL);
            calls.waits(0);
        }
        calls.kills(&[USR1]);
        calls.does(USR1, SIG_DFL);
        calls.waits(set_of(&[USR1]));
        calls.does(USR1, SIG_IGN);
        calls.waits(0);
        // One that comes while it is ignored and blocked waits, and is caught if it can be then.
        calls.kills(&[USR1]);
        calls.waits(set_of(&[USR1]));
        calls.catches(isa, USR1, 0, 0);
        calls.waits(set_of(&[USR1]));
        // All of the same signal go.
        calls.kills(&[RT, RT, RT]);
        calls.does(RT, SIG_IGN);
        calls.catches(isa, RT, 0, 0);
        calls.waits(set_of(&[USR1]));
        calls.masks(SIG_SETMASK, 0);
        calls.caught(USR1, (SI_USER, true), None, set_of(&[USR1]));

        // What waits when it is ignored by then is gone once it could act, also in a wait.
        for in_a_wait in [false, true] {
            calls.does(USR1, SIG_IGN);
            calls.masks(SIG_BLOCK, set_of(&[USR1]));
            calls.kills(&[USR1]);
            calls.waits(set_of(&[USR1]));
            if in_a_wait {
                let nothing = calls.put(&[0; 8]);
                let moment = calls.changes(
                    &[0i64.to_le_bytes(), 1_000_000i64.to_le_bytes()].concat(),
                    &[0; 16],
                );
                let args = [NULL, NULL, moment, nothing, is(8)];
                calls.ask(Syscall::Ppoll, &args, 0);
            } else {
                calls.masks(SIG_UNBLOCK, set_of(&[USR1]));
            }
            calls.waits(0);
        }
        calls
    }

    /// What a handler gets, what it finds blocked, and in which order several run.
    pub fn signals_caught(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const ALL: u64 = u64::MAX;
        const SENT: (i32, bool) = (SI_USER, true);
        let is = Arg::Is;
        let mut calls = Self::catching(isa);

        // The signal itself is blocked while its handler runs, and what the action says.
        let [one, two] = [USR1, USR2].map(|signal| set_of(&[signal]));
        for (flags, mask, found) in [
            (0, 0, one),
            (0, two, one | two),
            (SA_NODEFER, two, two),
            (SA_NODEFER, 0, 0),
            (SA_RESTART, one | set_of(&[SIGKILL, SIGSTOP]), one),
        ] {
            calls.catches(isa, USR1, flags, mask);
            calls.kills(&[USR1]);
            calls.caught(USR1, SENT, None, found);
            calls.blocks(0);
        }
        // It keeps its flags and its mask when it goes back to the default.
        for flags in [SA_RESETHAND, SA_RESETHAND | SA_NODEFER] {
            calls.catches(isa, USR1, flags, two);
            calls.kills(&[USR1]);
            let found = if flags & SA_NODEFER == 0 { one } else { 0 };
            calls.caught(USR1, SENT, None, found | two);
            let room = calls.next();
            let old = calls.room(40, &action(0, way_back(isa) | SA_SIGINFO | flags, 0, two));
            let restorer = Fill::Any(8);
            calls.holds(room + SIGACTION_RESTORER as u64, restorer);
            calls.ask(Syscall::RtSigaction, &[is(USR1), NULL, old, is(8)], 0);
        }
        // How it was sent.
        calls.catches(isa, USR1, 0, 0);
        for (call, args, code) in [
            (Syscall::Kill, [NULL, is(USR1), NULL], SI_USER),
            (Syscall::Tkill, [MYSELF, is(USR1), NULL], SI_TKILL),
            (Syscall::Tgkill, [MYSELF, MYSELF, is(USR1)], SI_TKILL),
        ] {
            calls.ask(call, &args, 0);
            calls.caught(USR1, (code, true), None, one);
        }

        // Those below 32 wait once, all others as often as they are sent. The handler of the
        // last one that is taken runs first.
        calls.catches(isa, USR2, 0, 0);
        for signal in [RT, 64, SIGRTMIN + 2, SIGSEGV, SIGSYS, SIGALRM] {
            calls.catches(isa, signal, 0, 0);
        }
        calls.masks(SIG_SETMASK, ALL);
        calls.kills(&[USR1, USR1, RT, USR1, RT, RT]);
        calls.waits(set_of(&[USR1, RT]));
        calls.masks(SIG_SETMASK, 0);
        calls.caught(RT, SENT, None, set_of(&[USR1, RT]));
        calls.caught(RT, SENT, None, set_of(&[USR1, RT]));
        calls.caught(RT, SENT, None, set_of(&[USR1, RT]));
        calls.caught(USR1, SENT, None, one);
        calls.waits(0);
        // First what a fault would send, and then the lowest.
        let taken = [SIGSEGV, SIGSYS, USR1, USR2, SIGALRM, SIGRTMIN + 2, 64];
        calls.masks(SIG_SETMASK, ALL);
        calls.kills(&[64, USR2, SIGSYS, SIGRTMIN + 2, USR1, SIGALRM, SIGSEGV]);
        calls.masks(SIG_SETMASK, 0);
        for count in (1..=taken.len()).rev() {
            let blocked = &taken[..count];
            calls.caught(blocked[count - 1], SENT, None, set_of(blocked));
        }
        // What was sent to the thread is taken before all that was sent to the process, and
        // waits beside it.
        const TO_THREAD: (i32, bool) = (SI_TKILL, true);
        calls.masks(SIG_SETMASK, ALL);
        calls.kills(&[SIGSEGV, USR1]);
        for signal in [RT, USR1, USR1] {
            calls.ask(Syscall::Tkill, &[MYSELF, is(signal)], 0);
        }
        calls.waits(set_of(&[SIGSEGV, USR1, RT]));
        calls.masks(SIG_SETMASK, 0);
        calls.caught(SIGSEGV, SENT, None, set_of(&[USR1, RT, SIGSEGV]));
        calls.caught(RT, TO_THREAD, None, set_of(&[USR1, RT]));
        calls.caught(USR1, TO_THREAD, None, one);
        calls.caught(USR1, SENT, None, one);
        // To ignore it drops both.
        calls.masks(SIG_SETMASK, one);
        calls.kills(&[USR1]);
        calls.ask(Syscall::Tkill, &[MYSELF, is(USR1)], 0);
        calls.does(USR1, SIG_IGN);
        calls.waits(0);
        calls.catches(isa, USR1, 0, 0);
        calls.masks(SIG_SETMASK, 0);

        // A write that nobody can read. The thread is told of it.
        calls.catches(isa, SIGPIPE, 0, 0);
        calls.pipes([3, 4]);
        calls.ask(Syscall::Close, &[is(3)], 0);
        let digits = calls.put(DIGITS);
        calls.ask(Syscall::Write, &[is(4), digits, is(10)], -EPIPE);
        calls.caught(SIGPIPE, SENT, None, set_of(&[SIGPIPE]));
        calls.masks(SIG_SETMASK, set_of(&[SIGPIPE]));
        calls.kills(&[SIGPIPE]);
        calls.ask(Syscall::Write, &[is(4), digits, is(10)], -EPIPE);
        calls.masks(SIG_SETMASK, 0);
        calls.caught(SIGPIPE, SENT, None, set_of(&[SIGPIPE]));
        calls.caught(SIGPIPE, SENT, None, set_of(&[SIGPIPE]));
        calls.does(SIGPIPE, SIG_IGN);
        calls.ask(Syscall::Write, &[is(4), digits, is(10)], -EPIPE);
        calls.ask(Syscall::Close, &[is(4)], 0);

        // A wait lets it in, and what was blocked before is blocked again afterwards.
        let suspend = Syscall::RtSigsuspend;
        let other = calls.put(&two.to_le_bytes());
        for size in [0, 4, 9, HIGH | 8] {
            calls.ask(suspend, &[other, is(size)], I);
            calls.ask(suspend, &[NOWHERE, is(size)], I);
        }
        calls.ask(suspend, &[NOWHERE, is(8)], F);
        calls.masks(SIG_SETMASK, one);
        calls.kills(&[USR1]);
        calls.ask(suspend, &[other, is(8)], -EINTR);
        calls.caught(USR1, SENT, None, one | two);
        calls.blocks(one);
        calls.kills(&[USR1]);
        // Almost all of the time is left, and it says how much. A wait of minutes would show only
        // in the lowest byte of these seconds.
        let start = [0x1_0000_00FFi64.to_le_bytes(), 0i64.to_le_bytes()].concat();
        let place = calls.next();
        let time = calls.changes(&start, &start);
        calls.holds(place, Fill::Any(1));
        calls.holds(place + 8, Fill::Any(8));
        calls.ask(Syscall::Ppoll, &[NULL, NULL, time, other, is(8)], -EINTR);
        calls.caught(USR1, SENT, None, one | two);
        calls.blocks(one);
        // So it is after a wait that no signal ends.
        let at_once = calls.time(0, 0);
        calls.ask(Syscall::Ppoll, &[NULL, NULL, at_once, other, is(8)], 0);
        calls.blocks(one);

        // Over the limit one of each signal waits. A program that asks for a single thread is
        // told so, unless one of them always waits only once.
        let none = calls.put(&soft_and_hard(0, 0));
        calls.ask(Syscall::Setrlimit, &[is(RLIMIT_SIGPENDING), none], 0);
        calls.masks(SIG_SETMASK, ALL);
        calls.ask(Syscall::Tkill, &[MYSELF, is(RT)], -EAGAIN);
        calls.waits(0);
        calls.kills(&[RT, RT, USR1]);
        calls.ask(Syscall::Tkill, &[MYSELF, is(USR1)], 0);
        calls.ask(Syscall::Tkill, &[MYSELF, is(USR2)], 0);
        calls.masks(SIG_SETMASK, 0);
        calls.caught(RT, (SI_USER, false), None, set_of(&[USR1, USR2, RT]));
        calls.caught(USR2, (SI_USER, false), None, one | two);
        calls.caught(USR1, (SI_USER, false), None, one);
        calls.caught(USR1, SENT, None, one);
        calls
    }

    /// `sigaltstack`, and what a handler finds that runs on the other stack or beside it.
    pub fn other_stacks(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const SENT: (i32, bool) = (SI_USER, true);
        // Two frames have to fit, and one takes almost 5 KiB on aarch64.
        const SIZE: u64 = 16_384;
        // The least that Linux takes (`sigaltstack(2)`, `sysconf(3)`).
        let least: u64 = match isa {
            TargetIsa::X86_64 => 2_048,
            TargetIsa::Aarch64 => 5_120,
        };
        let call = Syscall::Sigaltstack;
        let mut calls = Self::catching(isa);
        let Arg::At(memory) = calls.room_for(SIZE as usize, Fill::Any(SIZE as usize)) else {
            unreachable!("a place in the data");
        };
        // This is the other stack now, with these flags.
        let has = |calls: &mut Self, stack: Option<(u64, u32)>| {
            let place = calls.next();
            let room = calls.room(32, &[]);
            calls.shows_stack(place, stack);
            calls.ask(call, &[NULL, room], 0);
        };
        let place_of = |stack: Arg| match stack {
            Arg::At(place) => place,
            other => panic!("{other:?} is no place in the data"),
        };

        has(&mut calls, None);
        calls.ask(call, &[NULL, NULL], 0);
        calls.ask(call, &[NULL, NOWHERE], F);
        calls.ask(call, &[NOWHERE, NULL], F);
        // Both bits say of a stack that is to be set what counts only of one that is.
        for (flags, shown) in [
            (0, 0),
            (SS_ONSTACK, 0),
            (SS_AUTODISARM, SS_AUTODISARM),
            (SS_AUTODISARM | SS_ONSTACK, SS_AUTODISARM),
        ] {
            let new = calls.stack(memory, flags, SIZE);
            calls.ask(call, &[new, NULL], 0);
            has(&mut calls, Some((place_of(new), shown)));
        }
        let set = calls.stack(memory, 0, SIZE);
        calls.ask(call, &[set, NOWHERE], F);
        let set = place_of(set);
        has(&mut calls, Some((set, 0)));
        // A flag counts before the size. None of these changes anything.
        for (flags, size, want) in [
            (SS_ONSTACK | SS_DISABLE, SIZE, I),
            (4, SIZE, I),
            (4, 0, I),
            (1 << 30, SIZE, I),
            (0, 0, -ENOMEM),
            (SS_AUTODISARM, 1, -ENOMEM),
            (0, least - 1, -ENOMEM),
        ] {
            let new = calls.stack(memory, flags, size);
            calls.ask(call, &[new, NULL], want);
            calls.ask(call, &[new, NOWHERE], want);
        }
        has(&mut calls, Some((set, 0)));
        let new = calls.stack(memory, 0, least);
        calls.ask(call, &[new, NULL], 0);
        has(&mut calls, Some((place_of(new), 0)));
        // To have none needs neither a place nor a size.
        for (flags, shown) in [
            (SS_DISABLE | SS_AUTODISARM, SS_DISABLE | SS_AUTODISARM),
            (SS_DISABLE, SS_DISABLE),
        ] {
            let new = calls.stack(memory, flags, 1);
            let none = calls.put(&[0; 24]);
            calls.ask(call, &[new, NULL], 0);
            has(&mut calls, Some((place_of(none), shown)));
        }

        // The handler is on it only if its action says so. Of one that is to go away the handler
        // sees nothing, wherever it runs, and it is back afterwards.
        let one = set_of(&[USR1]);
        for flags in [0, SS_AUTODISARM] {
            let new = calls.stack(memory, flags, SIZE);
            calls.ask(call, &[new, NULL], 0);
            let new = place_of(new);
            for (on, found) in [(0, 0), (SA_ONSTACK, SS_ONSTACK)] {
                calls.catches(isa, USR1, on, 0);
                calls.kills(&[USR1]);
                let found = (flags == 0).then_some((new, found));
                calls.caught(USR1, SENT, found, one);
                has(&mut calls, Some((new, flags)));
            }
            // One that comes on top of it is there too.
            calls.catches(isa, USR2, SA_ONSTACK, 0);
            calls.masks(SIG_SETMASK, u64::MAX);
            calls.kills(&[USR1, USR2]);
            calls.masks(SIG_SETMASK, 0);
            let found = (flags == 0).then_some((new, SS_ONSTACK));
            calls.caught(USR2, SENT, found, set_of(&[USR1, USR2]));
            calls.caught(USR1, SENT, found, one);
            has(&mut calls, Some((new, flags)));
        }
        calls
    }

    /// A `stack_t` with the memory at this place in the data.
    fn stack(&mut self, memory: u64, flags: u32, size: u64) -> Arg {
        let mut wire = [0; 24];
        wire[STACK_SP..][..8].copy_from_slice(&memory.to_le_bytes());
        wire[STACK_FLAGS..][..4].copy_from_slice(&flags.to_le_bytes());
        wire[STACK_SIZE..][..8].copy_from_slice(&size.to_le_bytes());
        let stack = self.put(&wire);
        if let Arg::At(place) = stack {
            self.addresses.push(place as usize + STACK_SP);
        }
        stack
    }

    /// The timers of a process, which send it a signal.
    pub fn alarms(isa: TargetIsa) -> Self {
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const MILLION: i64 = 1_000_000;
        /// The most seconds and what is left of them in 64 bits of nanoseconds.
        const MOST: (i64, i64) = (9_223_372_036, 854_775);
        let (set, get) = (Syscall::Setitimer, Syscall::Getitimer);
        let is = Arg::Is;
        let all = [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF];
        let mut calls = Self::catching(isa);
        // The interval in seconds and microseconds, and then the time until it rings.
        let timer = |calls: &mut Self, words: [i64; 4]| {
            calls.put(words.map(i64::to_le_bytes).as_flattened())
        };
        // How `which` stands: the interval, and whether it runs.
        let stands = |calls: &mut Self, which: u64, every: (i64, i64), runs: bool| {
            let every = [every.0, every.1, 0, 0].map(i64::to_le_bytes);
            let place = calls.next();
            let room = calls.room(40, every.as_flattened());
            if runs {
                calls.holds(place + 16, Fill::New(16));
            }
            calls.ask(get, &[is(which), room], 0);
        };

        let off = timer(&mut calls, [0; 4]);
        for none in [3, HIGH | 3, u64::MAX] {
            for (new, old, want) in [
                (NOWHERE, NULL, F),
                (off, NULL, I),
                (off, NOWHERE, I),
                (NULL, NULL, I),
            ] {
                calls.ask(set, &[is(none), new, old], want);
            }
            for old in [NULL, NOWHERE] {
                calls.ask(get, &[is(none), old], I);
            }
        }
        for which in all.into_iter().chain([HIGH | ITIMER_REAL]) {
            calls.ask(set, &[is(which), off, NULL], 0);
            stands(&mut calls, which, (0, 0), false);
            for old in [NULL, NOWHERE] {
                calls.ask(get, &[is(which), old], F);
            }
            for bad in [
                [0, MILLION, 100, 0],
                [0, 0, 100, MILLION],
                [0, -1, 100, 0],
                [-1, 0, 100, 0],
                [0, 0, -1, 0],
                [0, 0, 100, -1],
            ] {
                let new = timer(&mut calls, bad);
                calls.ask(set, &[is(which), new, NULL], I);
            }
            stands(&mut calls, which, (0, 0), false);
            // A new one counts even if the last one has no place to go.
            let new = timer(&mut calls, [3, 999_999, 100, 0]);
            calls.ask(set, &[is(which), new, NOWHERE], F);
            stands(&mut calls, which, (3, 999_999), true);
            // No new one turns it off, and says what it was.
            let place = calls.next();
            let old = [3, 999_999, 0, 0].map(i64::to_le_bytes);
            let room = calls.room(40, old.as_flattened());
            calls.holds(place + 16, Fill::New(16));
            calls.ask(set, &[is(which), NULL, room], 0);
            stands(&mut calls, which, (0, 0), false);
            // One that does not run keeps its interval, but for that of real time.
            let new = timer(&mut calls, [5, 7, 0, 0]);
            calls.ask(set, &[is(which), new, NULL], 0);
            let is_real = which as u32 == ITIMER_REAL as u32;
            stands(
                &mut calls,
                which,
                if is_real { (0, 0) } else { (5, 7) },
                false,
            );
            calls.ask(set, &[is(which), off, NULL], 0);
        }
        // More than Linux can count is as much as it can.
        let new = timer(&mut calls, [1 << 62, 0, 100, 0]);
        calls.ask(set, &[is(ITIMER_REAL), new, NULL], 0);
        stands(&mut calls, ITIMER_REAL, MOST, true);

        if isa == TargetIsa::X86_64 {
            // It says how much was left, to the next second, but at least one.
            for (left, want) in [
                ([0, 0, 0, 300_000], 1),
                ([0, 0, 1, 700_000], 2),
                ([7, 0, 2, 400_000], 2),
            ] {
                let new = timer(&mut calls, left);
                calls.ask(set, &[is(ITIMER_REAL), new, NULL], 0);
                calls.ask(Syscall::Alarm, &[is(HIGH | 50)], want);
                stands(&mut calls, ITIMER_REAL, (0, 0), true);
                calls.ask(Syscall::Alarm, &[NULL], 50);
                calls.ask(Syscall::Alarm, &[NULL], 0);
            }
        }

        // It rings while the program sleeps, as often as it is to, and that waits once.
        let ring = set_of(&[SIGALRM]);
        calls.catches(isa, SIGALRM, 0, 0);
        calls.masks(SIG_SETMASK, ring);
        let new = timer(&mut calls, [0, 1_000, 0, 1_000]);
        calls.ask(set, &[is(ITIMER_REAL), new, NULL], 0);
        calls.naps();
        calls.ask(set, &[is(ITIMER_REAL), off, NULL], 0);
        calls.waits(ring);
        calls.masks(SIG_SETMASK, 0);
        calls.caught(SIGALRM, (SI_KERNEL, false), None, ring);
        calls.masks(SIG_SETMASK, ring);
        let once = timer(&mut calls, [0, 0, 0, 1_000]);
        let nothing = calls.put(&[0; 8]);
        calls.ask(set, &[is(ITIMER_REAL), once, NULL], 0);
        calls.ask(Syscall::RtSigsuspend, &[nothing, is(8)], -EINTR);
        calls.caught(SIGALRM, (SI_KERNEL, false), None, ring);
        stands(&mut calls, ITIMER_REAL, (0, 0), false);
        calls.waits(0);

        // It breaks off the wait for a futex. The word is what the handler counts with, so a
        // wait that was made again would find another one.
        for (flags, takes) in [(0, 0), (0, 100), (SA_RESTART, 100)] {
            calls.waits_on_what_the_handler_counts(isa, flags, takes, -EINTR);
        }
        calls.tells_what_is_left(isa);
        calls
    }

    /// An alarm breaks off each wait that writes how much of its time is left. It rings after
    /// a second, so that the wait has surely begun.
    fn tells_what_is_left(&mut self, isa: TargetIsa) {
        const WHOLE: i64 = 100;
        const NANOS: i64 = 1_000_000_000;
        const MICROS: i64 = 1_000_000;
        let ring = self.put([0, 0, 1, 0].map(i64::to_le_bytes).as_flattened());
        let mut waits = vec![
            Syscall::Nanosleep,
            Syscall::ClockNanosleep,
            Syscall::Ppoll,
            Syscall::Pselect6,
        ];
        if isa == TargetIsa::X86_64 {
            waits.push(Syscall::Select);
        }
        for call in waits {
            let is_select = call == Syscall::Select;
            let rest = Fill::Rest(WHOLE, if is_select { MICROS } else { NANOS });
            let place = self.next();
            let time = self.time(WHOLE, 0);
            // A sleep has a place of its own for what is left.
            let left = if matches!(call, Syscall::Nanosleep | Syscall::ClockNanosleep) {
                self.room_for(16, rest)
            } else {
                self.holds(place, rest);
                time
            };
            let args: &[Arg] = match call {
                Syscall::Nanosleep => &[time, left],
                Syscall::ClockNanosleep => &[Arg::Is(CLOCK_MONOTONIC), NULL, time, left],
                Syscall::Ppoll => &[NULL, NULL, left, NULL, Arg::Is(8)],
                _ => &[NULL, NULL, NULL, NULL, left, NULL],
            };
            self.ask(Syscall::Setitimer, &[Arg::Is(ITIMER_REAL), ring, NULL], 0);
            self.ask(call, args, -EINTR);
            self.caught(SIGALRM, (SI_KERNEL, false), None, set_of(&[SIGALRM]));
        }
    }

    /// Wait for a futex, for at most so many seconds if not 0, until an alarm rings. That comes
    /// so late that the wait has surely begun.
    fn waits_on_what_the_handler_counts(
        &mut self,
        isa: TargetIsa,
        flags: u64,
        secs: i64,
        want: i64,
    ) {
        self.catches(isa, SIGALRM, flags, 0);
        self.masks(SIG_SETMASK, 0);
        let ring = self.put([0, 0, 1, 0].map(i64::to_le_bytes).as_flattened());
        let time = self.put([secs, 0].map(i64::to_le_bytes).as_flattened());
        self.ask(Syscall::Setitimer, &[Arg::Is(ITIMER_REAL), ring, NULL], 0);
        let counted = Arg::Is(8 + NOTE * self.caught);
        let time = if secs == 0 { NULL } else { time };
        let args = [Arg::At(0), Arg::Is(FUTEX_WAIT), counted, time];
        self.ask(Syscall::Futex, &args, want);
        self.caught(SIGALRM, (SI_KERNEL, false), None, set_of(&[SIGALRM]));
    }

    /// A wait for a futex without a time is made again if the handler's action says so, and
    /// then finds that the word has changed.
    pub fn waits_again(isa: TargetIsa) -> (&'static str, Self) {
        let mut calls = Self::catching(isa);
        calls.waits_on_what_the_handler_counts(isa, SA_RESTART, 0, -EAGAIN);
        ("again", calls)
    }

    /// All that is asked about signals.
    pub fn of_signals(isa: TargetIsa) -> [(&'static str, Self); 6] {
        [
            ("actions", Self::signal_actions(isa)),
            ("masks", Self::signal_masks(isa)),
            ("waiting", Self::signals_that_wait(isa)),
            ("caught", Self::signals_caught(isa)),
            ("stacks", Self::other_stacks(isa)),
            ("alarms", Self::alarms(isa)),
        ]
    }

    /// Programs that compute, until one of the timers by their own time ends them after so
    /// many microseconds.
    pub fn computing(micros: i64) -> [(&'static str, Self); 2] {
        [
            ("computing", ITIMER_VIRTUAL, SIGVTALRM),
            ("computing-prof", ITIMER_PROF, SIGPROF),
        ]
        .map(|(name, which, signal)| {
            let mut calls = Self::new(Left::Bytes(Vec::new()));
            let new = calls.put([0, 0, 0, micros].map(i64::to_le_bytes).as_flattened());
            calls.ask(Syscall::Setitimer, &[Arg::Is(which), new, NULL], 0);
            calls.ended_by = Some(signal);
            (name, calls)
        })
    }

    /// A program that computes for so many `rounds` with a timer of its own time that runs out
    /// long before, and then is done with the signal. Its handler has run by then.
    pub fn computing_before_a_call(
        isa: TargetIsa,
        micros: i64,
        rounds: u64,
    ) -> [(&'static str, Self); 2] {
        [
            ("late", ITIMER_VIRTUAL, SIGVTALRM),
            ("late-prof", ITIMER_PROF, SIGPROF),
        ]
        .map(|(name, which, signal)| {
            let mut calls = Self::catching(isa);
            calls.catches(isa, signal, 0, 0);
            let new = calls.put([0, 0, 0, micros].map(i64::to_le_bytes).as_flattened());
            calls.ask(Syscall::Setitimer, &[Arg::Is(which), new, NULL], 0);
            calls.computes = Some((calls.rows.len(), rounds));
            calls.does(signal, SIG_DFL);
            calls.caught(signal, (SI_KERNEL, false), None, set_of(&[signal]));
            calls.waits(0);
            (name, calls)
        })
    }

    /// What stops a process on Linux, and nothing here can. It leaves a record, whomever it is
    /// sent to.
    pub fn stopping() -> (&'static str, Self) {
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        calls.put(DIGITS);
        calls.ask_for(Syscall::Getpid, &[], Want::Pid);
        for whom in [MYSELF, NULL] {
            calls.refuses(Syscall::Kill, &[whom, Arg::Is(SIGSTOP)], -ENOSYS);
        }
        ("stopping", calls)
    }

    /// The signals of a terminal do nothing in an orphaned group, unless they are caught. The
    /// group of the program is one, or it `leaves` its session for one of its own.
    pub fn signals_of_a_terminal(isa: TargetIsa, leaves: bool) -> (&'static str, Self) {
        const SENT: (i32, bool) = (SI_USER, true);
        let all = [SIGTSTP, SIGTTIN, SIGTTOU];
        let mut calls = Self::catching(isa);
        if leaves {
            calls.ask_for(Syscall::Setsid, &[], Want::Pid);
        }
        let mask = calls.put(&[0; 8]);
        for signal in all {
            let one = set_of(&[signal]);
            calls.kills(&[signal]);
            calls.masks(SIG_BLOCK, one);
            calls.waits(0);
            // One that is blocked waits, also when it is said once more to do what it does.
            calls.kills(&[signal]);
            calls.waits(one);
            calls.does(signal, SIG_DFL);
            calls.waits(one);
            calls.masks(SIG_SETMASK, 0);
            calls.masks(SIG_SETMASK, one);
            calls.waits(0);
            // One that was caught when it was sent does what counts when it is let in.
            calls.catches(isa, signal, 0, 0);
            calls.kills(&[signal]);
            calls.does(signal, SIG_DFL);
            calls.waits(one);
            calls.masks(SIG_SETMASK, 0);
            calls.masks(SIG_SETMASK, one);
            calls.waits(0);
            calls.catches(isa, signal, 0, 0);
            calls.masks(SIG_SETMASK, 0);
            calls.kills(&[signal]);
            calls.caught(signal, SENT, None, one);
            calls.does(signal, SIG_DFL);
        }
        // It and the one that lets a process go on push each other out, though neither does
        // anything.
        let goes_on = set_of(&[SIGCONT]);
        for signal in all {
            calls.masks(SIG_SETMASK, goes_on);
            calls.kills(&[SIGCONT]);
            calls.waits(goes_on);
            calls.kills(&[signal]);
            calls.waits(0);
            calls.masks(SIG_SETMASK, set_of(&[signal]));
            calls.kills(&[signal, SIGCONT]);
            calls.waits(0);
        }
        // It does not end a wait that lets it in, which goes on until something else does.
        calls.masks(SIG_SETMASK, set_of(&all));
        calls.catches(isa, SIGALRM, 0, 0);
        calls.kills(&all);
        let ring = [0, 0, 0, NAP_NS / 1_000].map(i64::to_le_bytes);
        let ring = calls.put(ring.as_flattened());
        calls.ask(Syscall::Setitimer, &[Arg::Is(ITIMER_REAL), ring, NULL], 0);
        calls.ask(Syscall::RtSigsuspend, &[mask, Arg::Is(8)], -EINTR);
        calls.caught(SIGALRM, (SI_KERNEL, false), None, set_of(&[SIGALRM]));
        calls.waits(0);
        ("terminal", calls)
    }

    /// Ask for memory, and get it.
    fn maps(&mut self, args: [Arg; 6]) -> usize {
        self.ask_for(Syscall::Mmap, &args, Want::Page);
        self.rows.len() - 1
    }

    /// The program puts eight bytes in its memory, by way of its pipe. That does not block, so
    /// that a call that was refused before shows as wrong and does not end in a wait for bytes
    /// that never went in.
    fn takes(&mut self, to: Arg, bytes: Arg) {
        self.ask(Syscall::Write, &[INTO, bytes, Arg::Is(8)], 8);
        self.ask(Syscall::Read, &[OUT_OF, to, Arg::Is(8)], 8);
    }

    /// There are these eight bytes in its memory.
    fn shows(&mut self, from: Arg, bytes: &[u8; 8]) {
        self.ask(Syscall::Write, &[INTO, from, Arg::Is(8)], 8);
        let room = self.room(8, bytes);
        self.ask(Syscall::Read, &[OUT_OF, room, Arg::Is(8)], 8);
    }

    /// It cannot read there.
    fn hides(&mut self, from: Arg) {
        self.ask(Syscall::Write, &[INTO, from, Arg::Is(8)], -EFAULT);
    }

    /// Whether it can write there. If so, it does.
    fn writes(&mut self, to: Arg, can: bool) {
        let clock = Arg::Is(CLOCK_MONOTONIC);
        let want = if can { 0 } else { -EFAULT };
        self.ask(Syscall::ClockGettime, &[clock, to], want);
    }

    /// `/dev/zero` as memory, which the lab does not have. No other device of
    /// that kind can be mapped.
    pub fn zeros() -> Self {
        const ZERO: u64 = 5;
        const WRITES: u64 = 6;
        const NULL_DEVICE: u64 = 7;
        const NOTHING: [u8; 8] = [0; 8];
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let zero = calls.put(b"/dev/zero\0");
        let null = calls.put(b"/dev/null\0");
        let mine = calls.put(b"my bytes");
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(O_NONBLOCK)], 0);
        let here = is(i64::from(AT_FDCWD) as u64);
        for (path, flags, fd) in [
            (zero, O_RDONLY, ZERO),
            (zero, O_WRONLY, WRITES),
            (null, O_RDWR, NULL_DEVICE),
        ] {
            calls.ask(Syscall::Openat, &[here, path, is(flags)], fd as i64);
        }
        let map = |fd: u64, length: u64, flags: u64, offset: u64| {
            [0, length, PROT_READ | PROT_WRITE, flags, fd, offset].map(Arg::Is)
        };
        for (fd, length, flags, offset, errno) in [
            (ZERO, PAGE, MAP_PRIVATE, 1, EINVAL),
            (ZERO, 0, MAP_PRIVATE, 0, EINVAL),
            (ZERO, PAGE, 0, 0, EINVAL),
            (WRITES, PAGE, MAP_PRIVATE, 0, EACCES),
            (NULL_DEVICE, PAGE, MAP_PRIVATE, 0, ENODEV),
            (NULL_DEVICE, PAGE, MAP_SHARED, 0, ENODEV),
            (WRITES, PAGE, MAP_SHARED, 0, EACCES),
        ] {
            let args = map(fd, length, flags, offset);
            calls.ask(Syscall::Mmap, &args, -errno);
        }
        let page = calls.maps(map(ZERO, 2 * PAGE, MAP_PRIVATE, 5 * PAGE));
        let at = |more: u64| Arg::Got(page, more as i64);
        for (more, advice) in [(0, MADV_DONTNEED), (PAGE, MADV_FREE)] {
            calls.shows(at(more), &NOTHING);
            calls.takes(at(more), mine);
            calls.shows(at(more), b"my bytes");
            calls.ask(Syscall::Madvise, &[at(more), is(PAGE), is(advice)], 0);
        }
        calls.shows(at(0), &NOTHING);
        // It is no longer about the device: that and any other mapping of it
        // have no bytes of this one.
        calls.takes(at(0), mine);
        let other = calls.maps(map(ZERO, PAGE, MAP_PRIVATE, 0));
        calls.shows(Arg::Got(other, 0), &NOTHING);
        let room = calls.room(8, &NOTHING);
        calls.ask(Syscall::Read, &[is(ZERO), room, is(8)], 8);
        calls.each(Syscall::Close, [ZERO, WRITES, NULL_DEVICE], &[], [0; 3]);
        calls.shows(at(0), b"my bytes");
        for (page, length) in [(at(0), 2 * PAGE), (Arg::Got(other, 0), PAGE)] {
            calls.ask(Syscall::Munmap, &[page, is(length)], 0);
        }
        calls.each(Syscall::Close, [3, 4], &[], [0, 0]);
        calls
    }

    /// The calls about memory. The file `file` is made new and stays, and `dir`
    /// is a directory that the program can read. The file gets a second page if it
    /// is to be `long`, which no file in the lab can be. Nothing here asks for
    /// memory that can be executed or that is shared. Linux gives out both.
    pub fn memory(file: &str, dir: &str, long: bool) -> Self {
        const FILE: u64 = 5;
        const READS: u64 = 6;
        const WRITES: u64 = 7;
        const PLACE: u64 = 8;
        const A_DIR: u64 = 9;
        const FAR: u64 = 1 << 62;
        const ALL: u64 = u64::MAX;
        const TOP: u64 = PAGE.wrapping_neg();
        const RW: u64 = PROT_READ | PROT_WRITE;
        const ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
        const FIXED: u64 = ANON | MAP_FIXED;
        const NO_KIND: u64 = MAP_ANONYMOUS | MAP_FIXED;
        const ALONE: u64 = ANON | MAP_FIXED_NOREPLACE;
        const P: i64 = PAGE as i64;
        const NOTHING: [u8; 8] = [0; 8];
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = calls.put(format!("{file}\0").as_bytes());
        let dir = calls.put(format!("{dir}\0").as_bytes());
        let (head, tail) = (calls.put(b"the head"), calls.put(b"the tail"));
        let mine = calls.put(b"my bytes");
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(O_NONBLOCK)], 0);
        let here = is(i64::from(AT_FDCWD) as u64);
        for (path, flags, fd) in [
            (path, O_RDWR | O_CREAT | O_TRUNC, FILE),
            (path, O_RDONLY, READS),
            (path, O_WRONLY, WRITES),
            (path, O_PATH, PLACE),
            (dir, O_RDONLY, A_DIR),
        ] {
            let args = [here, path, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd as i64);
        }
        for (bytes, at) in [(head, 0), (tail, PAGE)] {
            if at == 0 || long {
                let args = [is(FILE), bytes, is(8), is(at)];
                calls.ask(Syscall::Pwrite64, &args, 8);
            }
        }

        // What `mmap` refuses, and which wrong argument it finds first: where,
        // how much, the flags, the offset.
        for (at, length, flags, offset, errno) in [
            (0, 0, ANON, 0, EINVAL),
            (0, FAR, ANON, 0, ENOMEM),
            (0, ALL, ANON, 0, ENOMEM),
            (0, PAGE, ANON, 1, EINVAL),
            (0, PAGE, ANON, ALL, EINVAL),
            (0, FAR, ANON, 1, EINVAL),
            (0, PAGE, MAP_ANONYMOUS, 0, EINVAL),
            (0, PAGE, MAP_ANONYMOUS | 4, 0, EINVAL),
            (0, PAGE, ANON | 1, 0, EINVAL),
            (0, PAGE, ANON | 4, 0, EINVAL),
            (0, PAGE, ANON | 8, 0, EINVAL),
            (0, 0, MAP_ANONYMOUS, 0, EINVAL),
            (0, FAR, MAP_ANONYMOUS, 0, ENOMEM),
            (1, PAGE, FIXED, 0, EINVAL),
            (1, 0, FIXED, 0, EINVAL),
            (1, FAR, FIXED, 0, ENOMEM),
            (1, PAGE, NO_KIND, 0, EINVAL),
            (0, PAGE, FIXED, 0, EPERM),
            (0, 0, FIXED, 0, EINVAL),
            (0, FAR, FIXED, 0, ENOMEM),
            (0, PAGE, NO_KIND, 0, EPERM),
            (TOP, PAGE, FIXED, 0, ENOMEM),
            (TOP, PAGE, NO_KIND, 0, ENOMEM),
            (TOP - 2 * PAGE + 1, PAGE, FIXED, 0, ENOMEM),
            (0, PAGE, ALONE, 0, EPERM),
            (1, PAGE, ALONE, 0, EINVAL),
            (0, 0, ALONE, 0, EINVAL),
            (TOP, PAGE, ALONE, 0, ENOMEM),
        ] {
            let args = [at, length, RW, flags, ALL, offset].map(Arg::Is);
            calls.ask(Syscall::Mmap, &args, -errno);
        }
        // The same of a file: where, how much, the flags, the file, the offset.
        const COPY: u64 = MAP_PRIVATE;
        const THERE: u64 = MAP_PRIVATE | MAP_FIXED;
        for (at, length, flags, fd, offset, errno) in [
            (0, PAGE, COPY, CLOSED, 1, EINVAL),
            (0, PAGE, COPY, CLOSED, 0, EBADF),
            (0, PAGE, COPY, PLACE, 0, EBADF),
            (0, 0, COPY, CLOSED, 0, EBADF),
            (0, PAGE, 0, CLOSED, 0, EBADF),
            (1, PAGE, THERE, CLOSED, 0, EBADF),
            (0, PAGE, 0, READS, 0, EINVAL),
            (0, 0, COPY, READS, 0, EINVAL),
            (0, FAR, COPY, READS, 0, ENOMEM),
            (1, PAGE, THERE, READS, 0, EINVAL),
            (0, PAGE, THERE, READS, 0, EPERM),
            (0, PAGE, COPY, WRITES, 0, EACCES),
            (0, 0, COPY, WRITES, 0, EINVAL),
            (0, PAGE, 0, WRITES, 0, EINVAL),
            (0, PAGE, THERE, WRITES, 0, EPERM),
            (0, PAGE, COPY, WRITES, TOP, EOVERFLOW),
            (0, PAGE, COPY, A_DIR, 0, ENODEV),
            (0, PAGE, 0, A_DIR, 0, EINVAL),
            (0, PAGE, COPY, A_DIR, TOP, EOVERFLOW),
            (0, PAGE, COPY, 3, 0, ENODEV),
            (0, PAGE, COPY, 4, 0, EACCES),
            (0, PAGE, COPY, READS, 1, EINVAL),
            (0, PAGE, COPY, READS, TOP, EOVERFLOW),
            (0, PAGE, 0, READS, TOP, EOVERFLOW),
            (0, FAR, COPY, READS, TOP, ENOMEM),
            (0, 0, COPY, READS, TOP, EINVAL),
            (1, PAGE, THERE, READS, TOP, EINVAL),
            (0, PAGE, THERE, READS, TOP, EPERM),
            (0, PAGE, COPY, READS, 1 << 63, EOVERFLOW),
            (0, PAGE, COPY, READS, (1 << 63) - PAGE, EOVERFLOW),
        ] {
            let args = [at, length, PROT_READ, flags, fd, offset].map(Arg::Is);
            calls.ask(Syscall::Mmap, &args, -errno);
        }
        for prot in [0, PROT_WRITE, RW] {
            let args = [0, PAGE, prot, COPY, WRITES, 0].map(Arg::Is);
            calls.ask(Syscall::Mmap, &args, -EACCES);
        }
        // What others see too is written to the file, so it has to be open for both.
        for (prot, flags, fd, errno) in [
            (RW, MAP_SHARED, READS, EACCES),
            (RW, MAP_SHARED_VALIDATE, READS, EACCES),
            (RW, MAP_SHARED, WRITES, EACCES),
            (PROT_READ, MAP_SHARED, WRITES, EACCES),
            (RW, MAP_SHARED, A_DIR, EACCES),
            (PROT_READ, MAP_SHARED, A_DIR, ENODEV),
            (RW, MAP_SHARED, 3, EACCES),
            (PROT_READ, MAP_SHARED, 3, ENODEV),
            (PROT_READ, MAP_SHARED, 4, EACCES),
            (RW, MAP_SHARED, CLOSED, EBADF),
        ] {
            let args = [0, PAGE, prot, flags, fd, 0].map(Arg::Is);
            calls.ask(Syscall::Mmap, &args, -errno);
        }

        // Memory of no file. The file and the bits that `prot` does not have do
        // not matter, and what can be written can be read.
        for (prot, fd, offset, reads, writes) in [
            (RW, ALL, 0, true, true),
            (RW, CLOSED, TOP, true, true),
            (PROT_WRITE, 0, 0, true, true),
            (PROT_READ, ALL, 0, true, false),
            (0, ALL, 0, false, false),
            (RW | HIGH | 1 << 20, ALL, PAGE, true, true),
        ] {
            let args = [0, PAGE + 1, prot, ANON, fd, offset].map(Arg::Is);
            let page = calls.maps(args);
            for at in [0, P] {
                if reads {
                    calls.shows(Arg::Got(page, at), &NOTHING);
                } else {
                    calls.hides(Arg::Got(page, at));
                }
                calls.writes(Arg::Got(page, at), writes);
            }
            let all = [Arg::Got(page, 0), is(2 * PAGE)];
            calls.ask(Syscall::Munmap, &all, 0);
            calls.hides(Arg::Got(page, 0));
        }

        // Where it goes. A hint counts if its page is free.
        let anon = |at: Arg, pages: u64, flags: u64| {
            [at, is(pages * PAGE), is(RW), is(flags), is(ALL), NULL]
        };
        let some = calls.maps(anon(NULL, 4, ANON));
        let at = |page: i64| Arg::Got(some, page * P);
        for page in 0..4 {
            calls.takes(at(page), mine);
        }
        let unmap = Syscall::Munmap;
        calls.ask(unmap, &[at(1), is(1)], 0);
        calls.hides(at(1));
        calls.shows(at(0), b"my bytes");
        calls.shows(at(2), b"my bytes");
        let hint = anon(Arg::Got(some, P + 1), 1, ANON);
        calls.ask_for(Syscall::Mmap, &hint, Want::Got(some, P));
        calls.shows(at(1), &NOTHING);
        for hint in [at(0), is(1), is(TOP)] {
            let other = calls.maps(anon(hint, 1, ANON));
            calls.takes(Arg::Got(other, 0), head);
            calls.shows(at(0), b"my bytes");
            calls.ask(unmap, &[Arg::Got(other, 0), is(PAGE)], 0);
        }
        // Room that is too small for all of it does not count.
        calls.ask(unmap, &[at(1), is(PAGE)], 0);
        let other = calls.maps(anon(at(1), 2, ANON));
        calls.takes(Arg::Got(other, 0), head);
        calls.shows(at(2), b"my bytes");
        calls.ask(unmap, &[Arg::Got(other, 0), is(2 * PAGE)], 0);
        // With `MAP_FIXED_NOREPLACE` it goes there if all of it is free, and
        // nowhere else.
        for (page, pages, flags) in [
            (0, 1, ALONE),
            (0, 2, ALONE),
            (1, 2, ALONE),
            (2, 1, ALONE | MAP_FIXED),
            (2, 1, MAP_ANONYMOUS | MAP_FIXED_NOREPLACE),
        ] {
            let taken = anon(at(page), pages, flags);
            calls.ask(Syscall::Mmap, &taken, -EEXIST);
        }
        let flags = is(COPY | MAP_FIXED_NOREPLACE);
        let taken = [at(0), is(PAGE), is(PROT_READ), flags, is(WRITES), is(TOP)];
        calls.ask(Syscall::Mmap, &taken, -EEXIST);
        let there = anon(at(1), 1, ALONE);
        calls.ask_for(Syscall::Mmap, &there, Want::Got(some, P));
        for (page, bytes) in [(0, b"my bytes"), (1, &NOTHING), (2, b"my bytes")] {
            calls.shows(at(page), bytes);
        }
        // With `MAP_FIXED` it goes there and nowhere else, over what there is.
        let over = anon(at(1), 2, FIXED);
        calls.ask_for(Syscall::Mmap, &over, Want::Got(some, P));
        for (page, bytes) in [(0, b"my bytes"), (1, &NOTHING), (2, &NOTHING)] {
            calls.shows(at(page), bytes);
        }
        calls.shows(at(3), b"my bytes");
        // One that is refused leaves everything as it was.
        for (fd, errno) in [(WRITES, EACCES), (A_DIR, ENODEV), (CLOSED, EBADF)] {
            let args = [at(0), is(PAGE), is(PROT_READ), is(THERE), is(fd), NULL];
            calls.ask(Syscall::Mmap, &args, -errno);
        }
        calls.shows(at(0), b"my bytes");

        // What `munmap` refuses. That there is nothing is no reason.
        for (from, length) in [
            (Arg::Got(some, 1), is(PAGE)),
            (Arg::Got(some, 1), NULL),
            (at(0), NULL),
            (at(0), is(ALL)),
            (at(0), is(TOP)),
            (at(0), is(FAR)),
            (is(TOP), is(PAGE)),
        ] {
            calls.ask(unmap, &[from, length], -EINVAL);
        }
        calls.shows(at(0), b"my bytes");
        calls.ask(unmap, &[at(2), is(PAGE)], 0);
        calls.ask(unmap, &[at(2), is(PAGE)], 0);
        calls.ask(unmap, &[at(1), is(3 * PAGE)], 0);
        calls.hides(at(1));
        calls.hides(at(3));
        calls.ask(unmap, &[NULL, is(PAGE)], 0);

        // `mprotect` keeps the bytes. It goes up to the first page that is not
        // there, and says so then.
        let four = calls.maps(anon(NULL, 4, ANON));
        let at = |page: i64| Arg::Got(four, page * P);
        let protect = Syscall::Mprotect;
        for page in 0..4 {
            calls.takes(at(page), mine);
        }
        for (prot, reads, writes) in [
            (PROT_READ, true, false),
            (0, false, false),
            (PROT_WRITE, true, true),
            (0, false, false),
            (RW, true, true),
        ] {
            calls.ask(protect, &[at(1), is(1), is(prot)], 0);
            if reads {
                calls.shows(at(1), b"my bytes");
            } else {
                calls.hides(at(1));
            }
            calls.writes(at(1), writes);
            calls.takes(at(2), mine);
            if writes {
                calls.takes(at(1), mine);
            }
        }
        for (from, length, prot, errno) in [
            (Arg::Got(four, 1), PAGE, PROT_READ, EINVAL),
            (Arg::Got(four, 1), 0, PROT_READ, EINVAL),
            (at(0), PAGE, 1 << 5, EINVAL),
            (at(0), PAGE, 1 << 20 | PROT_READ, EINVAL),
            (at(0), PAGE, HIGH, EINVAL),
            (at(0), PAGE, ALL, EINVAL),
            (at(0), ALL, PROT_READ, ENOMEM),
            (at(0), ALL, 1 << 5, ENOMEM),
            (at(0), TOP, PROT_READ, ENOMEM),
            (NULL, PAGE, PROT_READ, ENOMEM),
            (NULL, PAGE, 1 << 5, EINVAL),
            (is(FAR), PAGE, PROT_READ, ENOMEM),
        ] {
            calls.ask(protect, &[from, is(length), is(prot)], -errno);
        }
        for from in [at(0), NULL] {
            calls.ask(protect, &[from, NULL, is(PROT_READ)], 0);
        }
        calls.writes(at(0), true);
        calls.ask(unmap, &[at(1), is(PAGE)], 0);
        let three = [at(0), is(3 * PAGE), is(PROT_READ)];
        calls.ask(protect, &three, -ENOMEM);
        calls.writes(at(0), false);
        calls.writes(at(2), true);
        calls.ask(protect, &[at(1), is(2 * PAGE), is(PROT_READ)], -ENOMEM);
        calls.writes(at(2), true);
        calls.ask(protect, &[at(2), is(FAR), is(PROT_READ)], -ENOMEM);
        calls.writes(at(2), false);
        calls.ask(unmap, &[at(0), is(4 * PAGE)], 0);

        // `madvise` changes bytes only when they are given up.
        let five = calls.maps(anon(NULL, 5, ANON));
        let at = |page: i64| Arg::Got(five, page * P);
        let advise = Syscall::Madvise;
        for page in 0..5 {
            calls.takes(at(page), mine);
        }
        for (from, length, advice, errno) in [
            (Arg::Got(five, 1), PAGE, MADV_DONTNEED, EINVAL),
            (Arg::Got(five, 1), 0, MADV_NORMAL, EINVAL),
            (at(0), PAGE, 1 << 20, EINVAL),
            (at(0), 0, 1 << 20, EINVAL),
            (NULL, PAGE, 1 << 20, EINVAL),
            (at(0), PAGE, ALL, EINVAL),
            (at(0), ALL, MADV_DONTNEED, EINVAL),
            (at(0), TOP, MADV_DONTNEED, EINVAL),
            (is(TOP), PAGE, MADV_DONTNEED, EINVAL),
            (is(FAR), PAGE, MADV_DONTNEED, ENOMEM),
            (NULL, PAGE, MADV_NORMAL, ENOMEM),
            (NULL, PAGE, MADV_RANDOM, ENOMEM),
            (NULL, PAGE, MADV_SEQUENTIAL, ENOMEM),
            (NULL, PAGE, MADV_WILLNEED, ENOMEM),
            (NULL, PAGE, MADV_DONTNEED, ENOMEM),
            (NULL, PAGE, MADV_FREE, ENOMEM),
        ] {
            calls.ask(advise, &[from, is(length), is(advice)], -errno);
        }
        for from in [at(0), NULL] {
            calls.ask(advise, &[from, NULL, is(MADV_DONTNEED)], 0);
        }
        for advice in [MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED] {
            calls.ask(advise, &[at(0), is(5 * PAGE), is(advice)], 0);
        }
        for page in 0..5 {
            calls.shows(at(page), b"my bytes");
        }
        // A part of a page is the page, and the number has 32 bits.
        calls.ask(advise, &[at(1), is(1), is(MADV_DONTNEED)], 0);
        calls.shows(at(0), b"my bytes");
        calls.shows(at(1), &NOTHING);
        calls.shows(at(2), b"my bytes");
        let two = [at(2), is(PAGE + 1), is(HIGH | MADV_DONTNEED)];
        calls.ask(advise, &two, 0);
        for (page, bytes) in [(2, &NOTHING), (3, &NOTHING), (4, b"my bytes")] {
            calls.shows(at(page), bytes);
        }
        // It does not matter what the program may do with the page.
        for prot in [PROT_READ, 0] {
            calls.takes(at(1), mine);
            calls.ask(protect, &[at(1), is(PAGE), is(prot)], 0);
            calls.ask(advise, &[at(1), is(PAGE), is(MADV_DONTNEED)], 0);
            calls.writes(at(1), false);
            calls.ask(protect, &[at(1), is(PAGE), is(RW)], 0);
            calls.shows(at(1), &NOTHING);
        }
        calls.ask(protect, &[at(2), is(PAGE), is(PROT_READ)], 0);
        calls.ask(advise, &[at(1), is(3 * PAGE), is(MADV_DONTNEED)], 0);
        for (page, can) in [(1, true), (2, false), (3, true)] {
            calls.writes(at(page), can);
        }
        // It goes on after a hole, and then says that there was one.
        for page in [1, 3] {
            calls.takes(at(page), mine);
        }
        calls.ask(unmap, &[at(2), is(PAGE)], 0);
        for advice in [MADV_WILLNEED, MADV_DONTNEED] {
            calls.ask(advise, &[at(1), is(3 * PAGE), is(advice)], -ENOMEM);
        }
        calls.hides(at(2));
        for (page, bytes) in [(0, b"my bytes"), (1, &NOTHING), (3, &NOTHING)] {
            calls.shows(at(page), bytes);
        }
        calls.shows(at(4), b"my bytes");
        // What is written after `MADV_FREE` stays.
        calls.ask(advise, &[at(3), is(2 * PAGE), is(MADV_FREE)], 0);
        calls.takes(at(3), mine);
        calls.takes(at(4), head);
        calls.shows(at(3), b"my bytes");
        calls.shows(at(4), b"the head");
        calls.ask(unmap, &[at(0), is(5 * PAGE)], 0);

        // A private mapping of a file. What is past its end in its last page is
        // zero, and no page after that can be used.
        let of_file = |at: Arg, pages: u64, prot: u64, flags: u64, offset: u64| {
            let length = is(pages * PAGE);
            [at, length, is(prot), is(flags), is(READS), is(offset)]
        };
        let copy = calls.maps(of_file(NULL, 3, RW, COPY, 0));
        let at = |more: i64| Arg::Got(copy, more);
        calls.ask(advise, &[at(0), is(PAGE), is(MADV_WILLNEED)], 0);
        calls.ask(advise, &[at(0), is(PAGE), is(MADV_FREE)], -EINVAL);
        for (more, bytes) in [
            (0, b"the head"),
            (8, &NOTHING),
            (P - 8, &NOTHING),
            (P, b"the tail"),
            (P + 8, &NOTHING),
            (2 * P - 8, &NOTHING),
        ] {
            if more < P || long {
                calls.shows(at(more), bytes);
            } else {
                calls.hides(at(more));
            }
        }
        calls.hides(at(2 * P));
        calls.writes(at(2 * P), false);
        // Its own bytes do not reach the file, and it outlives the descriptor.
        calls.takes(at(0), mine);
        let room = calls.room(8, b"the head");
        calls.ask(Syscall::Pread64, &[is(FILE), room, is(8), NULL], 8);
        let later = calls.maps(of_file(NULL, 1, PROT_READ, COPY, PAGE));
        let tail_shows = |calls: &mut Self| {
            if long {
                calls.shows(Arg::Got(later, 0), b"the tail");
            } else {
                calls.hides(Arg::Got(later, 0));
            }
        };
        tail_shows(&mut calls);
        calls.writes(Arg::Got(later, 0), false);
        let past = calls.maps(of_file(NULL, 1, PROT_READ, COPY, 2 * PAGE));
        calls.hides(Arg::Got(past, 0));
        let far = calls.maps(of_file(NULL, 1, PROT_READ, COPY, FAR));
        calls.hides(Arg::Got(far, 0));
        // Over a page of another one.
        let over = of_file(at(P), 1, PROT_READ, THERE, 0);
        calls.ask_for(Syscall::Mmap, &over, Want::Got(copy, P));
        for fd in FILE..=A_DIR {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }
        calls.shows(at(0), b"my bytes");
        calls.shows(at(P), b"the head");
        calls.writes(at(P), false);
        calls.ask(protect, &[at(P), is(PAGE), is(RW)], 0);
        calls.takes(at(P), mine);
        calls.shows(at(P), b"my bytes");
        tail_shows(&mut calls);
        for (map, pages) in [(copy, 3), (later, 1), (past, 1), (far, 1)] {
            calls.ask(unmap, &[Arg::Got(map, 0), is(pages * PAGE)], 0);
        }

        // The heap, which may end within a page. Whatever is refused is told
        // where it ends now.
        let brk = Syscall::Brk;
        calls.ask_for(brk, &[NULL], Want::Any);
        let start = calls.rows.len() - 1;
        let heap = |more: i64| Arg::Got(start, more);
        let goes = |calls: &mut Self, to: Arg, end: i64| {
            calls.ask_for(brk, &[to], Want::Got(start, end));
        };
        goes(&mut calls, heap(1), 1);
        goes(&mut calls, heap(4 * P + 8), 4 * P + 8);
        for more in [0, P, 4 * P] {
            calls.shows(heap(more), &NOTHING);
            calls.takes(heap(more), mine);
        }
        for to in [heap(-1), NULL, is(1), is(FAR), is(ALL), is(TOP)] {
            goes(&mut calls, to, 4 * P + 8);
        }
        goes(&mut calls, heap(P + 8), P + 8);
        calls.shows(heap(P), b"my bytes");
        calls.hides(heap(4 * P));
        goes(&mut calls, heap(4 * P + 8), 4 * P + 8);
        calls.shows(heap(P), b"my bytes");
        calls.shows(heap(4 * P), &NOTHING);
        // It ends a page before the next mapping, and does not go around it.
        let wall = calls.maps(anon(heap(12 * P), 1, ANON));
        let near = |more: i64| Arg::Got(wall, more);
        let near_it = |calls: &mut Self, to: i64, end: i64| {
            calls.ask_for(brk, &[near(to)], Want::Got(wall, end));
        };
        near_it(&mut calls, -2 * P, -2 * P);
        for to in [1 - P, 0, P, 3 * P] {
            near_it(&mut calls, to, -2 * P);
        }
        near_it(&mut calls, -P, -P);
        // A page of it that is gone stays so, wherever the heap ends.
        calls.ask(unmap, &[near(-3 * P), is(PAGE)], 0);
        calls.ask_for(brk, &[NULL], Want::Got(wall, -P));
        calls.hides(near(-3 * P));
        calls.shows(near(-2 * P), &NOTHING);
        calls.takes(near(-2 * P), mine);
        let gone = [near(-2 * P), is(PAGE), is(MADV_DONTNEED)];
        calls.ask(advise, &gone, 0);
        calls.shows(near(-2 * P), &NOTHING);
        near_it(&mut calls, -4 * P, -4 * P);
        calls.hides(near(-2 * P));
        near_it(&mut calls, -P, -P);
        calls.shows(near(-3 * P), &NOTHING);
        calls.ask(protect, &[near(-2 * P), is(PAGE), is(PROT_READ)], 0);
        calls.writes(near(-2 * P), false);
        calls.ask(unmap, &[near(0), is(PAGE)], 0);
        goes(&mut calls, heap(0), 0);
        calls.hides(near(-2 * P));
        for fd in [3, 4] {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }
        calls
    }

    /// What Linux gives and nothing here does: memory that the program can
    /// execute and that did not come with it (`FOS-INV-11`), memory that others
    /// see too, 16 MiB at once, and the bytes of a file back that a page had. It
    /// runs code of its own in the page at `code_va`. The file `file` is made new
    /// and stays.
    pub fn refused_here(code_va: u64, file: &str) -> Self {
        const FILE: u64 = 5;
        const SEALED: u64 = 6;
        const RW: u64 = PROT_READ | PROT_WRITE;
        const ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
        const SIXTEEN_MIB: u64 = 16 << 20;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = calls.put(format!("{file}\0").as_bytes());
        let head = calls.put(b"the head");
        let data = calls.put(b"my bytes");
        let ends = [3u32, 4].map(u32::to_le_bytes);
        let pair = calls.room(8, ends.as_flattened());
        calls.ask(Syscall::Pipe2, &[pair, is(O_NONBLOCK)], 0);
        let anon = |prot| [0, PAGE, prot, ANON, u64::MAX, 0].map(Arg::Is);
        let page = Arg::Got(calls.maps(anon(RW)), 0);
        calls.takes(page, data);
        for more in [0, PROT_READ, PROT_WRITE, RW] {
            let prot = PROT_EXEC | more;
            calls.refuses(Syscall::Mmap, &anon(prot), -EACCES);
            calls.refuses(Syscall::Mprotect, &[page, is(PAGE), is(prot)], -EACCES);
            // Its own code stays as it is.
            let own = [is(code_va), is(PAGE), is(prot)];
            if more & PROT_WRITE == 0 {
                calls.ask(Syscall::Mprotect, &own, 0);
            } else {
                calls.refuses(Syscall::Mprotect, &own, -EACCES);
            }
        }
        let much = [0, SIXTEEN_MIB, RW, ANON, u64::MAX, 0].map(Arg::Is);
        calls.ask(Syscall::Mmap, &much, -ENOMEM);
        calls.shows(page, b"my bytes");
        calls.takes(page, data);

        // Three pages, of which the middle one is of a file.
        let here = is(i64::from(AT_FDCWD) as u64);
        let make = [here, path, is(O_RDWR | O_CREAT | O_TRUNC), is(0o600)];
        calls.ask(Syscall::Openat, &make, FILE as i64);
        calls.ask(Syscall::Pwrite64, &[is(FILE), head, is(8), NULL], 8);
        // A seal against writes is in the way of none that is only read, or is not of the file.
        calls.in_memory(MFD_ALLOW_SEALING, SEALED);
        calls.seals(SEALED, F_SEAL_WRITE, 0, F_SEAL_WRITE);
        for (flags, fd, prot) in [
            (MAP_SHARED, FILE, PROT_READ),
            (MAP_SHARED, FILE, RW),
            (MAP_SHARED_VALIDATE, FILE, PROT_READ),
            (MAP_SHARED_VALIDATE, FILE, RW),
            (MAP_SHARED | MAP_ANONYMOUS, u64::MAX, PROT_READ),
            (MAP_SHARED | MAP_ANONYMOUS, u64::MAX, RW),
            (MAP_SHARED, SEALED, PROT_READ),
            (MAP_SHARED | MAP_ANONYMOUS, SEALED, RW),
        ] {
            let args = [0, PAGE, prot, flags, fd, 0].map(Arg::Is);
            calls.refuses(Syscall::Mmap, &args, -EINVAL);
        }
        let three = calls.maps([0, 3 * PAGE, RW, ANON, u64::MAX, 0].map(Arg::Is));
        let at = |page: i64| Arg::Got(three, page * PAGE as i64);
        for page in [0, 2] {
            calls.takes(at(page), data);
        }
        let flags = is(MAP_PRIVATE | MAP_FIXED);
        let middle = [at(1), is(PAGE), is(RW), flags, is(FILE), NULL];
        calls.ask_for(Syscall::Mmap, &middle, Want::Got(three, PAGE as i64));
        for (from, pages) in [(at(1), 1), (at(0), 3), (is(code_va), 1)] {
            let gives_up = [from, is(pages * PAGE), is(MADV_DONTNEED)];
            calls.refuses(Syscall::Madvise, &gives_up, -EINVAL);
        }
        for (page, bytes) in [(0, b"my bytes"), (1, b"the head"), (2, b"my bytes")] {
            calls.shows(at(page), bytes);
        }
        // Pages that came empty are so again where the file was.
        let over = [at(1), is(PAGE), is(RW), is(ANON | MAP_FIXED), NULL, NULL];
        calls.ask_for(Syscall::Mmap, &over, Want::Got(three, PAGE as i64));
        calls.takes(at(1), data);
        let gives_up = [at(0), is(3 * PAGE), is(MADV_DONTNEED)];
        calls.ask(Syscall::Madvise, &gives_up, 0);
        for page in 0..3 {
            calls.shows(at(page), &[0; 8]);
        }
        calls
    }

    /// Locks on a file, by a program that has it open more than once. The calls
    /// make the files `file` and `second` new and leave them closed, the first
    /// with 10 bytes.
    pub fn locks(file: &str, second: &str) -> Self {
        const A: i64 = -EAGAIN;
        const B: i64 = -EBADF;
        const F: i64 = -EFAULT;
        const I: i64 = -EINVAL;
        const O: i64 = -EOVERFLOW;
        const ONE: u64 = READ_WRITE;
        const OTHER: u64 = READ_ONLY;
        const PATH: u64 = 6;
        const FAR: i64 = i64::MAX;
        const NO_KIND: u64 = 3;
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let file = calls.put(format!("{file}\0").as_bytes());
        let digits = calls.put(DIGITS);
        // Whoever started the program may have left it some of these.
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[is(fd)], Want::Any);
        }
        let here = is(i64::from(AT_FDCWD) as u64);
        for (flags, fd) in [
            (O_RDWR | O_CREAT | O_TRUNC, ONE),
            (O_RDONLY, OTHER),
            (O_WRONLY, WRITE_ONLY),
            (O_PATH, PATH),
        ] {
            let args = [here, file, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd as i64);
        }
        calls.ask(Syscall::Write, &[is(ONE), digits, is(10)], 10);
        calls.ask(Syscall::Lseek, &[is(ONE), is(4), is(SEEK_SET)], 4);

        // `flock`. An opening that asks for the other sort gives up its own first,
        // even if it is then refused.
        let whole = |calls: &mut Self, asked: &[(u64, u64, i64)]| {
            for &(fd, operation, want) in asked {
                calls.ask(Syscall::Flock, &[is(fd), is(operation)], want);
            }
        };
        whole(
            &mut calls,
            &[
                (CLOSED, LOCK_SH, B),
                (PATH, LOCK_SH, B),
                (CLOSED, 0, I),
                (ONE, 0, I),
                (ONE, LOCK_NB, I),
                (ONE, LOCK_SH | LOCK_EX, I),
                (ONE, LOCK_EX, 0),
                (OTHER, LOCK_SH | LOCK_NB, A),
                (OTHER, LOCK_UN, 0),
                (OTHER, LOCK_EX | LOCK_NB, A),
                (HIGH | ONE, HIGH | LOCK_SH, 0),
                (OTHER, LOCK_SH | LOCK_NB, 0),
                (ONE, LOCK_EX | LOCK_NB, A),
                (OTHER, LOCK_EX | LOCK_NB, 0),
                (ONE, LOCK_SH | LOCK_NB, A),
                (OTHER, LOCK_UN | LOCK_NB, 0),
            ],
        );

        // The bytes of a file. Which error is told first, of several.
        let all = [F_GETLK, F_SETLK, F_SETLKW];
        let all = all
            .into_iter()
            .chain([F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW]);
        for command in all {
            for (fd, want) in [(CLOSED, B), (PATH, B), (ONE, F)] {
                calls.ask(Syscall::Fcntl, &[is(fd), is(command), NOWHERE], want);
            }
        }
        let (read, write, none) = (F_RDLCK, F_WRLCK, F_UNLCK);
        let (set, cur, end) = (SEEK_SET, SEEK_CUR, SEEK_END);
        for (fd, command, lock, want) in [
            (ONE, F_GETLK, (none, set, 0, 1, 0), I),
            (ONE, F_GETLK, (NO_KIND, set, FAR, 2, 0), I),
            (ONE, F_GETLK, (read, set, FAR, 2, 0), O),
            (ONE, F_SETLK, (NO_KIND, set, FAR, 2, 0), O),
            (ONE, F_SETLK, (NO_KIND, set, 0, 1, 0), I),
            (ONE, F_SETLK, (read, 3, 0, 1, 0), I),
            (ONE, F_SETLK, (read, set, -1, 1, 0), I),
            (ONE, F_SETLK, (read, set, 0, -1, 0), I),
            (ONE, F_SETLK, (read, cur, -5, 1, 0), I),
            (ONE, F_SETLK, (read, end, -11, 1, 0), I),
            (ONE, F_SETLK, (read, cur, FAR, 1, 0), O),
            (WRITE_ONLY, F_SETLK, (read, set, 0, 1, 0), B),
            (OTHER, F_SETLK, (write, set, 0, 1, 0), B),
            (OTHER, F_SETLK, (write, set, -1, 1, 0), I),
            (OTHER, F_OFD_SETLK, (write, set, 0, 1, 1), B),
            (ONE, F_OFD_SETLK, (write, set, 0, 1, 1), I),
            (ONE, F_OFD_GETLK, (write, set, 0, 1, 1), I),
            // The opening holds bytes 2 to 4.
            (ONE, F_OFD_SETLK, (write, set, 2, 3, 0), 0),
            (OTHER, F_OFD_SETLK, (read, set, 4, 1, 0), A),
            (OTHER, F_OFD_SETLK, (read, set, 5, 1, 0), 0),
            (OTHER, F_OFD_SETLK, (none, set, 5, 1, 0), 0),
            (OTHER, F_SETLK, (read, set, 0, 0, 0), A),
        ] {
            calls.locks_bytes(fd, command, lock, want);
        }
        // Who is in the way. No process holds what an opening does.
        let nobody = Fill::These(vec![0xFF; 4]);
        calls.tells_lock(OTHER, F_GETLK, (read, 0, 0), (write, 2, 3), &nobody);
        calls.tells_lock(ONE, F_OFD_GETLK, (none, 0, 0), (write, 2, 3), &nobody);
        for (fd, command, lock) in [
            (ONE, F_OFD_GETLK, (read, 3, 1)),
            (OTHER, F_OFD_GETLK, (none, 0, 0)),
            (OTHER, F_GETLK, (write, 5, 0)),
        ] {
            calls.tells_free(fd, command, lock);
        }
        // The process holds 8, then 6 too, and then what lies between.
        calls.locks_bytes(ONE, F_SETLK, (write, end, -2, 1, 1), 0);
        calls.tells_free(OTHER, F_GETLK, (read, 8, 1));
        calls.tells_lock(OTHER, F_OFD_GETLK, (read, 0, 0), (write, 2, 3), &nobody);
        let asks = (read, 5, 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, asks, (write, 8, 1), &Fill::Pid);
        calls.locks_bytes(ONE, F_SETLK, (write, cur, 3, -1, 0), 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, asks, (write, 6, 1), &Fill::Pid);
        calls.locks_bytes(HIGH | ONE, HIGH | F_SETLK, (write, set, 7, 1, 0), 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, asks, (write, 6, 3), &Fill::Pid);
        calls.locks_bytes(OTHER, F_SETLK, (none, set, 7, 1, 0), 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, asks, (write, 6, 1), &Fill::Pid);
        calls.locks_bytes(ONE, F_SETLKW, (read, set, 100, 0, 0), 0);
        let last = (read, 100, 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, (write, 99, 0), last, &Fill::Pid);
        // The two sorts do not see each other.
        whole(
            &mut calls,
            &[(OTHER, LOCK_EX | LOCK_NB, 0), (OTHER, LOCK_UN, 0)],
        );

        // Any other descriptor of the file ends what the process holds, unless it
        // is for the path alone.
        calls.ask(Syscall::Close, &[is(PATH)], 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, asks, (write, 6, 1), &Fill::Pid);
        calls.ask(Syscall::Close, &[is(WRITE_ONLY)], 0);
        calls.tells_free(OTHER, F_OFD_GETLK, (write, 5, 0));
        calls.locks_bytes(OTHER, F_OFD_SETLK, (read, set, 2, 1, 0), A);
        calls.locks_bytes(OTHER, F_OFD_SETLKW, (read, set, 60, 1, 0), 0);
        calls.locks_bytes(ONE, F_OFD_SETLK, (write, set, 60, 1, 0), A);
        // The last descriptor of an opening ends what it holds.
        whole(
            &mut calls,
            &[(ONE, LOCK_EX, 0), (OTHER, LOCK_SH | LOCK_NB, A)],
        );
        calls.ask(Syscall::Close, &[is(ONE)], 0);
        whole(&mut calls, &[(OTHER, LOCK_SH | LOCK_NB, 0)]);
        calls.locks_bytes(OTHER, F_OFD_SETLK, (read, set, 2, 1, 0), 0);
        calls.ask(Syscall::Close, &[is(OTHER)], 0);

        // A lock on another file is in nobody's way, and closing that file ends
        // no other lock.
        const SECOND: u64 = 5;
        let second = calls.put(format!("{second}\0").as_bytes());
        for (path, flags, fd) in [
            (file, O_RDWR, ONE),
            (file, O_RDWR, OTHER),
            (second, O_RDWR | O_CREAT | O_TRUNC, SECOND),
        ] {
            let args = [here, path, is(flags), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd as i64);
        }
        whole(
            &mut calls,
            &[
                (ONE, LOCK_EX | LOCK_NB, 0),
                (SECOND, LOCK_EX | LOCK_NB, 0),
                (OTHER, LOCK_SH | LOCK_NB, A),
            ],
        );
        calls.locks_bytes(ONE, F_SETLK, (write, set, 0, 0, 0), 0);
        calls.locks_bytes(SECOND, F_OFD_SETLK, (write, set, 0, 0, 0), 0);
        calls.ask(Syscall::Close, &[is(SECOND)], 0);
        let held = (write, 0, 0);
        calls.tells_lock(OTHER, F_OFD_GETLK, (read, 3, 1), held, &Fill::Pid);
        for fd in [ONE, OTHER] {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }

        // The two ends of a pipe are one file, and two pipes are two.
        let mut pipe = |out: u32| {
            let ends = [out, out + 1].map(u32::to_le_bytes);
            let pair = calls.room(8, ends.as_flattened());
            calls.ask(Syscall::Pipe2, &[pair, is(0)], 0);
        };
        pipe(3);
        pipe(5);
        whole(
            &mut calls,
            &[
                (3, LOCK_EX, 0),
                (4, LOCK_SH | LOCK_NB, A),
                (5, LOCK_EX | LOCK_NB, 0),
                (6, LOCK_EX | LOCK_NB, A),
                (3, LOCK_UN, 0),
                (4, LOCK_EX | LOCK_NB, 0),
            ],
        );
        for fd in 3..=6 {
            calls.ask(Syscall::Close, &[is(fd)], 0);
        }
        calls
    }

    /// A `struct flock` in the data, and what is in it after the call.
    fn flock(&mut self, (kind, whence, start, len, pid): RawLock, left: Option<RawLock>) -> Arg {
        let raw = |(kind, whence, start, len, pid): RawLock| {
            let mut raw = [UNTOUCHED; FLOCK_BYTES];
            raw[L_TYPE..][..2].copy_from_slice(&(kind as u16).to_le_bytes());
            raw[L_WHENCE..][..2].copy_from_slice(&(whence as u16).to_le_bytes());
            raw[L_START..][..8].copy_from_slice(&start.to_le_bytes());
            raw[L_LEN..][..8].copy_from_slice(&len.to_le_bytes());
            raw[L_PID..][..4].copy_from_slice(&pid.to_le_bytes());
            raw
        };
        let at = self.put(&raw((kind, whence, start, len, pid)));
        if let (Arg::At(place), Some(after), Left::Bytes(left)) = (at, left, &mut self.left) {
            left.push((place, Fill::These(raw(after).to_vec())));
        }
        at
    }

    /// The call `command` with this lock, which it leaves as it is.
    fn locks_bytes(&mut self, fd: u64, command: u64, lock: RawLock, want: i64) {
        let at = self.flock(lock, None);
        self.ask(Syscall::Fcntl, &[Arg::Is(fd), Arg::Is(command), at], want);
    }

    /// `command` asks what is in the way of a lock of this kind, start and length,
    /// and is told of `found`, which `holder` holds.
    fn tells_lock(
        &mut self,
        fd: u64,
        command: u64,
        (kind, start, len): (u64, i64, i64),
        found: (u64, i64, i64),
        holder: &Fill,
    ) {
        let after = (found.0, SEEK_SET, found.1, found.2, 0);
        let at = self.flock((kind, SEEK_SET, start, len, 0), Some(after));
        if let (Arg::At(place), Left::Bytes(left)) = (at, &mut self.left) {
            left.push((place + L_PID as u64, holder.clone()));
        }
        self.ask(Syscall::Fcntl, &[Arg::Is(fd), Arg::Is(command), at], 0);
    }

    /// The same, and nothing is in the way. Only the kind says so.
    fn tells_free(&mut self, fd: u64, command: u64, (kind, start, len): (u64, i64, i64)) {
        let after = (F_UNLCK, SEEK_SET, start, len, 0);
        let at = self.flock((kind, SEEK_SET, start, len, 0), Some(after));
        self.ask(Syscall::Fcntl, &[Arg::Is(fd), Arg::Is(command), at], 0);
    }

    /// Process accounting and waiting, with and without children (fos-1sq19).
    pub fn families() -> [Self; 10] {
        use super::linux_abi::common::{
            rusage::RU_BYTES,
            rusage_who::{RUSAGE_CHILDREN, RUSAGE_SELF, RUSAGE_THREAD},
            tms::TMS_BYTES,
        };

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

        // An unaligned result with a guard at each end. No word of it may
        // remain untouched, even if the caller has no children.
        let fresh = |calls: &mut Self, len| {
            let start = calls.next() + 1;
            calls.room(len + 2, &[]);
            calls.holds(start, Fill::New(len));
            Arg::At(start)
        };
        let mut account = family(&[]);
        account.ask_for(Syscall::Times, &[NULL], Want::Ticks);
        for who in [RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD] {
            let who = Arg::Is(HIGH | u64::from(who as u32));
            let out = fresh(&mut account, RU_BYTES);
            account.ask(Syscall::Getrusage, &[who, out], 0);
            for bad in [NULL, NOWHERE] {
                account.ask(Syscall::Getrusage, &[who, bad], -EFAULT);
            }
        }
        let untouched = account.room(RU_BYTES + 8, &[]);
        for out in [untouched, NOWHERE] {
            account.ask(Syscall::Getrusage, &[Arg::Is(99), out], -EINVAL);
        }
        account.ask(Syscall::Times, &[NOWHERE], -EFAULT);
        let ticks = fresh(&mut account, TMS_BYTES);
        account.ask_for(Syscall::Times, &[ticks], Want::Ticks);

        // Nobody, so nothing is waited for, and no address is looked at.
        let mut nobody = family(&[]);
        let untouched = nobody.room(8, &[]);
        let usage = nobody.room(RU_BYTES + 8, &[]);
        wait(&mut nobody, &[any, untouched, now, usage], -ECHILD);
        for options in [
            NULL,
            now,
            Arg::Is(HIGH),
            Arg::Is(WUNTRACED | WCONTINUED),
            Arg::Is(__WNOTHREAD),
            Arg::Is(__WALL),
            Arg::Is(__WCLONE),
        ] {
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
            let known = WNOHANG | WUNTRACED | WCONTINUED | __WNOTHREAD | __WALL | __WCLONE;
            if option & known == 0 {
                let option = Arg::Is(option | WNOHANG);
                wait(&mut nobody, &[any, NOWHERE, option, NOWHERE], -EINVAL);
                let none = Arg::Is(1 << 31);
                wait(&mut nobody, &[none, NOWHERE, option, NOWHERE], -EINVAL);
            }
        }

        // One that has not ended.
        let mut running = family(&[Kid::Stays]);
        let untouched = running.room(8, &[]);
        let usage = running.room(RU_BYTES + 8, &[]);
        wait(&mut running, &[any, untouched, now, usage], 0);
        for more in [
            0,
            HIGH | WUNTRACED | WCONTINUED,
            __WNOTHREAD,
            __WALL,
            __WALL | __WCLONE,
        ] {
            let options = Arg::Is(WNOHANG | more);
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

        // No child is of the kind that `__WCLONE` alone asks for, so nothing is
        // waited for.
        for options in [__WCLONE, WNOHANG | __WCLONE | __WNOTHREAD] {
            for (want, answer) in [
                (any, -ECHILD),
                (Arg::Child(0), -ECHILD),
                (Arg::Is(1 << 31), -ESRCH),
            ] {
                let args = [want, NOWHERE, Arg::Is(options), NOWHERE];
                wait(&mut running, &args, answer);
            }
        }

        // Each is waited for once, and tells its own code in four bytes. One that
        // still runs does not hide those that were made after it.
        let mut mixed = family(&[Kid::Stays, Kid::Ends(7), Kid::Ends(255)]);
        let second = mixed.room(8, &[0, 255, 0, 0]);
        let first = mixed.room(8, &[0, 7, 0, 0]);
        let untouched = mixed.room(8, &[]);
        wait(&mut mixed, &[Arg::Child(0), untouched, now, NULL], 0);
        let clones = Arg::Is(__WCLONE);
        for want in [any, Arg::Child(2)] {
            wait(&mut mixed, &[want, untouched, clones, NULL], -ECHILD);
        }
        let all = Arg::Is(__WALL | __WCLONE);
        gets(&mut mixed, &[Arg::Child(2), second, all, NULL], 2);
        wait(&mut mixed, &[Arg::Child(2), untouched, NULL, NULL], -ECHILD);
        gets(&mut mixed, &[any, first, Arg::Is(__WNOTHREAD), NULL], 1);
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

        // Linux 6.12 on both ISAs. The amount varies but every word must
        // change, and the guard bytes on either side must not (fos-1sq19).
        let mut used = family(&[Kid::Ends(37), Kid::Ends(11)]);
        let status = used.room(8, &[0, 37, 0, 0]);
        let with = fresh(&mut used, RU_BYTES);
        let alone = fresh(&mut used, RU_BYTES);
        gets(&mut used, &[Arg::Child(0), status, now, with], 0);
        gets(&mut used, &[Arg::Child(1), NULL, NULL, alone], 1);
        wait(&mut used, &[any, NOWHERE, now, NOWHERE], -ECHILD);

        // The child is gone on either fault. The status precedes usage:
        // a bad status leaves usage alone, and a bad usage leaves the status.
        let mut faults = family(&[Kid::Ends(37), Kid::Ends(11)]);
        let status = faults.room(8, &[0, 11, 0, 0]);
        let usage = faults.room(RU_BYTES + 8, &[]);
        wait(&mut faults, &[Arg::Child(0), NOWHERE, now, usage], -EFAULT);
        wait(&mut faults, &[Arg::Child(0), NULL, now, NULL], -ECHILD);
        wait(&mut faults, &[Arg::Child(1), status, now, NOWHERE], -EFAULT);
        wait(&mut faults, &[any, NULL, now, NULL], -ECHILD);

        [
            nobody, running, mixed, order, later, group, nowhere, used, faults, account,
        ]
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
        let Handling { handler, restorer } = self.handling;
        for &(at, catches) in &self.actions {
            if catches {
                data[at + SIGACTION_HANDLER..][..8].copy_from_slice(&handler.to_le_bytes());
            }
            data[at + SIGACTION_RESTORER..][..8].copy_from_slice(&restorer.to_le_bytes());
        }
        data
    }

    /// The same for a program whose handler is elsewhere.
    #[must_use]
    pub fn handled_at(mut self, handling: Handling) -> Self {
        self.handling = handling;
        self
    }

    /// Whether the program has a handler for signals.
    #[must_use]
    pub const fn catches_signals(&self) -> bool {
        self.handling.handler != 0
    }

    /// The same data after the last call, but for a name and the times in it. It is `got`
    /// that is there now, and what that has may decide what else is right. If the kernel
    /// is not this one, a clock may take steps of up to ten milliseconds.
    fn data_after(&self, data_va: u64, who: Who, got: &[u8], is_ours: bool) -> Vec<u8> {
        const MOST_NANOS: i64 = 10_000_000;
        let mut data = self.data(data_va);
        if let Left::Bytes(left) = &self.left {
            for (place, fill) in left {
                let mut bytes = fill.bytes(who, got, *place);
                if matches!(fill, Fill::Tick) && !is_ours {
                    let nanos = word(got, *place as usize + 8);
                    let nanos = nanos.clamp(1, MOST_NANOS).to_le_bytes();
                    bytes[8..].copy_from_slice(&nanos);
                }
                data[*place as usize..][..bytes.len()].copy_from_slice(&bytes);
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
        let mut ticks = 0;
        for (i, (row, &got)) in self.rows.iter().zip(answers).enumerate() {
            if matches!(row.want, Want::Ticks) {
                if got < ticks {
                    wrong.push(format!(
                        "call {i}: times returned {got} after {ticks} ticks"
                    ));
                }
                ticks = got;
            }
            let is_page = got > 0 && (got as u64).is_multiple_of(PAGE);
            if matches!(row.want, Want::Page) && !is_page {
                wrong.push(format!("call {i}: {:?} answers {got}, no page", row.call));
            }
            let want = row.want(who, answers);
            if let Some(want) = want.filter(|&want| want != got) {
                wrong.push(format!(
                    "call {i}: {:?}{:?} answers {got}, not {want}",
                    row.call, row.args
                ));
            }
        }
        match &self.left {
            Left::NameAndTimes => wrong_name_and_times(data, isa, release, &mut wrong),
            Left::Bytes(_) if data.len() != self.data.len() => {
                let want = self.data.len();
                wrong.push(format!("{} bytes of data, not {want}", data.len()));
            }
            Left::Bytes(_) => {
                let want = self.data_after(data_va, who, data, release.is_some());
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
        let mut code = if self.catches_signals() {
            Code::after(Code::handler(isa, DATA_VA).0, DATA_VA + answers)
        } else {
            Code::new(isa, DATA_VA + answers)
        };
        // Last come a set of signals and the ends of a pipe.
        let room = self.learned() + self.learned_len();
        if forks && !self.kids.is_empty() {
            self.make_children(&mut code, DATA_VA + answers, room);
        }
        for (i, row) in self.rows.iter().enumerate() {
            let mut args = row.args(DATA_VA, who, &[]).map(Value::Is);
            for (to, arg) in args.iter_mut().zip(row.args) {
                let place = match arg {
                    Arg::Group => 0,
                    Arg::ChildGroup(child) => 16 * (1 + child),
                    Arg::Child(child) => 16 * (1 + child) + 8,
                    Arg::Got(row, more) => {
                        *to = Value::Kept(8 * row, more);
                        continue;
                    }
                    Arg::Is(_) | Arg::At(_) | Arg::Own(_) => continue,
                };
                if forks {
                    *to = Value::Kept(self.learned() + place, 0);
                }
            }
            if let Some((_, rounds)) = self.computes.filter(|&(row, _)| row == i) {
                code.computes_for(rounds);
            }
            code.call(row.call, args);
            code.keep(8 * i);
        }
        let write = |code: &mut Code, from: u64, len: usize| {
            code.ask(Syscall::Write, [1, from, len as u64, 0]);
        };
        write(&mut code, DATA_VA + answers, room);
        write(&mut code, DATA_VA, data.len());
        if self.ended_by.is_some() {
            code.computes();
        } else {
            let (end, argument, _) = self.end;
            code.ask(end, [argument, 0, 0, 0]);
        }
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
    /// What the program kept at this place, and this more, which must fit 32 bits.
    Kept(usize, i64),
}

/// Machine code. What a call returns stays at hand until the next one.
struct Code {
    isa: TargetIsa,
    bytes: Vec<u8>,
}

impl Code {
    /// Code that keeps things from `base` on.
    fn new(isa: TargetIsa, base: u64) -> Self {
        let mut code = Self::empty(isa);
        code.keeps_from(base);
        code
    }

    const fn empty(isa: TargetIsa) -> Self {
        let bytes = Vec::new();
        Self { isa, bytes }
    }

    fn keeps_from(&mut self, base: u64) {
        match self.isa {
            // mov rbx, base
            TargetIsa::X86_64 => self.wide([0x48, 0xBB], base),
            TargetIsa::Aarch64 => self.load(19, Value::Is(base)),
        }
    }

    /// The same behind some `other` code, which starts [`Self::OVER`] bytes from the first.
    fn after(other: Self, base: u64) -> Self {
        let mut code = Self::empty(other.isa);
        let len = other.bytes.len() as u32;
        match other.isa {
            // jmp, and three times nop
            TargetIsa::X86_64 => {
                code.bytes.push(0xE9);
                code.bytes.extend_from_slice(&(len + 3).to_le_bytes());
                code.bytes.extend_from_slice(&[0x90; 3]);
            }
            // b, counted from itself, and nop
            TargetIsa::Aarch64 => {
                code.put(0x1400_0000 | (len / 4 + 2));
                code.put(0xD503_201F);
            }
        }
        code.bytes.extend_from_slice(&other.bytes);
        code.keeps_from(base);
        code
    }

    const OVER: u64 = 8;

    /// A handler for signals that writes a [`NOTE`] behind those at the address `notes`, and what
    /// it returns to, which starts at the second answer. The first word there is how far the notes
    /// reach. The handler wants an action with `SA_SIGINFO`.
    fn handler(isa: TargetIsa, notes: u64) -> (Self, u64) {
        let mut code = Self::empty(isa);
        code.keeps_from(notes);
        let [stack, mask, back] = [
            Syscall::Sigaltstack,
            Syscall::RtSigprocmask,
            Syscall::RtSigreturn,
        ]
        .map(|call| number(isa, call));
        match isa {
            TargetIsa::X86_64 => {
                let syscall = [0x0F, 0x05];
                for instruction in [
                    &[0x48, 0x8B, 0x0B][..],   // mov rcx, [rbx]
                    &[0x48, 0x01, 0xD9],       // add rcx, rbx
                    &[0x48, 0x89, 0x39],       // mov [rcx], rdi
                    &[0x8B, 0x46, 0x08],       // mov eax, [rsi + 8]
                    &[0x48, 0x89, 0x41, 0x08], // mov [rcx + 8], rax
                    &[0x48, 0x8B, 0x46, 0x10], // mov rax, [rsi + 16]
                    &[0x48, 0x89, 0x41, 0x10], // mov [rcx + 16], rax
                    &[0x48, 0x8D, 0x71, 0x18], // lea rsi, [rcx + 24]
                ] {
                    code.bytes.extend_from_slice(instruction);
                }
                code.wide([0x48, 0xBF], 0); // mov rdi, 0
                code.set(stack);
                code.bytes.extend_from_slice(&syscall);
                for instruction in [
                    &[0x48, 0x8B, 0x13][..],   // mov rdx, [rbx]
                    &[0x48, 0x01, 0xDA],       // add rdx, rbx
                    &[0x48, 0x83, 0xC2, 0x30], // add rdx, 48
                ] {
                    code.bytes.extend_from_slice(instruction);
                }
                code.wide([0x48, 0xBF], SIG_BLOCK); // mov rdi, SIG_BLOCK
                code.wide([0x48, 0xBE], 0); // mov rsi, 0
                code.wide([0x49, 0xBA], 8); // mov r10, 8
                code.set(mask);
                code.bytes.extend_from_slice(&syscall);
                code.bytes
                    .extend_from_slice(&[0x48, 0x83, 0x03, NOTE as u8]); // add qword [rbx], 56
                code.bytes.push(0xC3); // ret
                let restorer = code.bytes.len() as u64;
                code.set(back);
                code.bytes.extend_from_slice(&syscall);
                (code, restorer)
            }
            TargetIsa::Aarch64 => {
                let svc = 0xD400_0001;
                for instruction in [
                    0xF940_0269, // ldr x9, [x19]
                    0x8B13_0129, // add x9, x9, x19
                    0xF900_0120, // str x0, [x9]
                    0xB940_082A, // ldr w10, [x1, 8]
                    0xF900_052A, // str x10, [x9, 8]
                    0xF940_082A, // ldr x10, [x1, 16]
                    0xF900_092A, // str x10, [x9, 16]
                    0x9100_6121, // add x1, x9, 24
                ] {
                    code.put(instruction);
                }
                code.load(0, Value::Is(0));
                code.load(8, Value::Is(stack));
                code.put(svc);
                code.load(0, Value::Is(SIG_BLOCK));
                code.load(1, Value::Is(0));
                code.put(0x9100_C122); // add x2, x9, 48
                code.load(3, Value::Is(8));
                code.load(8, Value::Is(mask));
                code.put(svc);
                code.put(0xF940_0269); // ldr x9, [x19]
                code.put(0x9100_E129); // add x9, x9, 56
                code.put(0xF900_0269); // str x9, [x19]
                code.put(0xD65F_03C0); // ret
                let restorer = code.bytes.len() as u64;
                code.load(8, Value::Is(back));
                code.put(svc);
                (code, restorer)
            }
        }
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
            // ldr register, [x19, place], then add register, register, x9
            Value::Kept(place, more) => {
                self.put(0xF940_0000 | (place as u32 / 8) << 10 | 19 << 5 | register);
                if more != 0 {
                    self.load(9, Value::Is(more as u64));
                    self.put(0x8B09_0000 | register << 5 | register);
                }
            }
        }
    }

    fn ask(&mut self, call: Syscall, args: [u64; 4]) {
        let [a, b, c, d] = args;
        self.call(call, [a, b, c, d, 0, 0].map(Value::Is));
    }

    fn call(&mut self, call: Syscall, args: [Value; 6]) {
        let number = number(self.isa, call);
        match self.isa {
            // rdi, rsi, rdx, r10, r8, r9 and rax, syscall. Each is given a value, or
            // what is kept at a place, and then more.
            TargetIsa::X86_64 => {
                for ((set, get, add), value) in [
                    ([0x48, 0xBF], [0x48, 0x8B, 0xBB], [0x48, 0x81, 0xC7]),
                    ([0x48, 0xBE], [0x48, 0x8B, 0xB3], [0x48, 0x81, 0xC6]),
                    ([0x48, 0xBA], [0x48, 0x8B, 0x93], [0x48, 0x81, 0xC2]),
                    ([0x49, 0xBA], [0x4C, 0x8B, 0x93], [0x49, 0x81, 0xC2]),
                    ([0x49, 0xB8], [0x4C, 0x8B, 0x83], [0x49, 0x81, 0xC0]),
                    ([0x49, 0xB9], [0x4C, 0x8B, 0x8B], [0x49, 0x81, 0xC1]),
                ]
                .into_iter()
                .zip(args)
                {
                    match value {
                        Value::Is(value) => self.wide(set, value),
                        Value::Kept(place, more) => {
                            self.at(get, place);
                            if more != 0 {
                                self.at(add, more as usize);
                            }
                        }
                    }
                }
                self.set(number);
                self.bytes.extend_from_slice(&[0x0F, 0x05]);
            }
            // x0 to x5 and x8, svc 0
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

    /// Go on for ever without a call: a jump to itself.
    fn computes(&mut self) {
        match self.isa {
            TargetIsa::X86_64 => self.bytes.extend_from_slice(&[0xEB, 0xFE]),
            TargetIsa::Aarch64 => self.put(0x1400_0000),
        }
    }

    /// Count down from `rounds` without a call.
    fn computes_for(&mut self, rounds: u64) {
        self.set(rounds);
        match self.isa {
            // sub rax, 1; jnz back to it
            TargetIsa::X86_64 => self
                .bytes
                .extend_from_slice(&[0x48, 0x83, 0xE8, 0x01, 0x75, 0xFA]),
            // sub x0, x0, 1; cbnz x0, back to it
            TargetIsa::Aarch64 => {
                self.put(0xD100_0400);
                self.put(0xB5FF_FFE0);
            }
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

/// `O_TMPFILE`, which has `O_DIRECTORY` in it.
fn nameless(isa: TargetIsa) -> u64 {
    use linux_abi::{aarch64::open_whole as arm, x86_64::open_whole as x86};
    match isa {
        TargetIsa::X86_64 => x86::O_TMPFILE,
        TargetIsa::Aarch64 => arm::O_TMPFILE,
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
    if date.is_none_or(|date| date < i128::from(YOUNGER_THAN) * 1_000_000_000) {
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

pub(super) const CODE_VA: u64 = 0x40_0000;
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

/// A blocked FIFO opener has a reader but no usable descriptor. Its
/// sibling must skip the number and cannot replace it. After a writer
/// has opened and closed, the reader gets its original number and flags.
#[cfg(test)]
#[test]
fn fos_8sgz_sibling_cannot_steal_a_fifo_open_in_progress() {
    use super::linux_abi::common::clone::{
        CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD,
        CLONE_VM,
    };
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_object::Rights;

    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_CHILD_CLEARTID;
    let here = i64::from(AT_FDCWD) as u64;
    let name = DATA_VA + 128;
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        let mut p = Code::new(isa, DATA_VA);
        p.ask(Syscall::Mknodat, [here, name, S_IFIFO | 0o600, 0]);
        p.keep(0);
        let mut args = [flags, DATA_VA + 16384, 0, DATA_VA + 96, 0, 0];
        if isa == TargetIsa::Aarch64 {
            args.swap(3, 4);
        }
        p.call(Syscall::Clone, args.map(Value::Is));
        let mut c = Code::new(isa, DATA_VA);
        c.ask(Syscall::Openat, [here, name, O_RDONLY | O_CLOEXEC, 0]);
        c.keep(64);
        c.ask(Syscall::Fcntl, [3, F_GETFD, 0, 0]);
        c.keep(72);
        c.ask(Syscall::Read, [3, DATA_VA + 88, 2, 0]);
        c.keep(80);
        c.ask(Syscall::Close, [3, 0, 0, 0]);
        c.ask(Syscall::Exit, [0; 4]);
        p.unless_zero_skip(&c);
        p.ask(Syscall::SchedYield, [0; 4]);
        p.ask(Syscall::Fcntl, [1, F_DUPFD, 3, 0]);
        p.keep(8);
        p.ask(Syscall::Close, [4, 0, 0, 0]);
        p.ask(Syscall::Fcntl, [3, F_GETFD, 0, 0]);
        p.keep(16);
        p.ask(Syscall::Close, [3, 0, 0, 0]);
        p.keep(24);
        p.ask(Syscall::Dup3, [1, 3, 0, 0]);
        p.keep(32);
        p.ask(Syscall::CloseRange, [3, 3, 0, 0]);
        p.keep(40);
        p.ask(Syscall::Openat, [here, name, O_WRONLY | O_NONBLOCK, 0]);
        p.keep(48);
        p.ask(Syscall::Write, [4, DATA_VA + 112, 2, 0]);
        p.keep(56);
        p.ask(Syscall::Close, [4, 0, 0, 0]);
        p.ask(Syscall::Futex, [DATA_VA + 96, FUTEX_WAIT, 1, 0]);
        p.ask(Syscall::Fcntl, [1, F_DUPFD, 3, 0]);
        p.keep(104);
        p.ask(Syscall::Write, [1, DATA_VA, 112, 0]);
        p.ask(Syscall::ExitGroup, [0; 4]);

        let mut data = [0; 144];
        data[96] = 1;
        data[112..114].copy_from_slice(b"ok");
        data[128..136].copy_from_slice(b"/files/p");
        let image = static_elf(isa, &p.bytes, &data, 16384);
        let mut budget = AllocBudget::unlimited();
        let mut zone = super::GraftZoneExec::try_new_confined_zone(
            Rights::READ.union(Rights::WRITE),
            100,
            1_000_000,
            &mut budget,
        )
        .unwrap();
        zone.seed_file("files/one", b"1", 0o644, &mut budget)
            .unwrap();
        let got = zone
            .exec_static_elf64(&image, isa, &["fifo"], &[], b"", 100_000, &mut budget)
            .unwrap();
        assert_eq!(got.fault, None, "{isa:?}");
        assert_eq!(got.exit_code, Some(0));
        let out = got.stdout.as_slice();
        assert_eq!(out.len(), 112);
        let bytes = i64::from(u16::from_le_bytes(*b"ok"));
        let want = [0, 4, -EBADF, -EBADF, -EBUSY, 0, 4, 2, 3, 1, 2, bytes, 0, 3];
        for (i, value) in want.into_iter().enumerate() {
            assert_eq!(word(out, 8 * i), value, "{isa:?} output word {i}");
        }
        zone.close(&mut budget).unwrap();
    }
}

/// The same two machine-code paths run in both lab processors. The parent
/// joins on the TID word, without a sleep. Closing the write descriptor in
/// the sibling must also close it in the parent. The read end still holds
/// what was written. Neither a process fork nor a second return to the
/// parent's registers can produce this history.
#[cfg(test)]
#[test]
fn fos_tak1_a_sibling_shares_the_window_and_files_and_leaves_no_zombie() {
    use super::linux_abi::common::clone::{
        CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SETTLS,
        CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM,
    };
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_object::Rights;

    const TOP: u64 = DATA_VA + 16384;
    const GUARD: u64 = 0x1234_5678_0000_0000;
    let shared = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        for redirect in [false, true] {
            let mut parent = Code::new(isa, DATA_VA);
            parent.ask(Syscall::Getpid, [0; 4]);
            parent.keep(0);
            parent.ask(Syscall::Gettid, [0; 4]);
            parent.keep(8);
            parent.ask(Syscall::Pipe2, [DATA_VA + 120, 0, 0, 0]);
            let flags = shared | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
            let flags = if redirect {
                flags | CLONE_SETTLS
            } else {
                flags
            };
            let mut args = [flags, TOP, DATA_VA + 24, DATA_VA + 56, DATA_VA + 256, 0];
            if isa == TargetIsa::Aarch64 {
                args.swap(3, 4);
            }
            parent.call(Syscall::Clone, args.map(Value::Is));

            let mut child = Code::new(isa, DATA_VA);
            child.ask(Syscall::Getpid, [0; 4]);
            child.keep(32);
            child.ask(Syscall::Gettid, [0; 4]);
            child.keep(40);
            if redirect {
                child.ask(Syscall::SetTidAddress, [DATA_VA + 64, 0, 0, 0]);
                child.keep(48);
            }
            child.ask(Syscall::Write, [4, DATA_VA + 40, 8, 0]);
            child.ask(Syscall::Close, [4, 0, 0, 0]);
            child.ask(Syscall::Exit, [17, 0, 0, 0]);
            parent.unless_zero_skip(&child);
            parent.keep(16);
            let joined = if redirect { 64 } else { 56 };
            parent.ask(Syscall::Futex, [DATA_VA + joined, FUTEX_WAIT, 1, 0]);
            parent.keep(72);
            parent.ask(Syscall::Gettid, [0; 4]);
            parent.keep(80);
            parent.ask(Syscall::Close, [4, 0, 0, 0]);
            parent.keep(88);
            parent.ask(Syscall::Wait4, [u64::MAX, 0, 0, 0]);
            parent.keep(96);
            parent.ask(Syscall::Read, [3, DATA_VA + 112, 8, 0]);
            parent.keep(104);
            parent.ask(Syscall::Write, [1, DATA_VA, 120, 0]);
            parent.ask(Syscall::ExitGroup, [0; 4]);

            let mut data = [0; 128];
            for at in [24, 56, 64] {
                data[at..at + 8].copy_from_slice(&(GUARD | 1).to_le_bytes());
            }
            let image = static_elf(isa, &parent.bytes, &data, TOP - DATA_VA);
            let mut budget = AllocBudget::unlimited();
            let rights = Rights::READ.union(Rights::WRITE);
            let mut zone =
                super::GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, &mut budget)
                    .unwrap();
            let got = zone
                .exec_static_elf64(&image, isa, &["join"], &[], b"", 100_000, &mut budget)
                .unwrap();
            assert_eq!(got.fault, None, "{isa:?} redirect={redirect}");
            assert_eq!(got.exit_code, Some(0));
            let out = got.stdout.as_slice();
            assert_eq!(out.len(), 120);
            let pid = got.pid as i64;
            let tid = word(out, 16);
            assert!(
                tid > 0 && tid != pid,
                "{isa:?} clone returned {tid}, pid {pid}"
            );
            let guard = GUARD as i64;
            let expected = [
                pid,
                pid,
                tid,
                guard | tid,
                pid,
                tid,
                if redirect { tid } else { 0 },
                guard | i64::from(redirect),
                guard | i64::from(!redirect),
                0,
                pid,
                -EBADF,
                -ECHILD,
                8,
                tid,
            ];
            for (i, want) in expected.into_iter().enumerate() {
                assert_eq!(
                    word(out, i * 8),
                    want,
                    "{isa:?} redirect={redirect} word {i}"
                );
            }
            assert_eq!((got.live_images_after, got.live_staged_pages_after), (0, 0));
            zone.close(&mut budget).unwrap();
        }
    }
}

/// First set a thread pointer, then let a grandchild inherit it. The
/// parent must get its own base back after both register files retire.
#[cfg(test)]
#[test]
fn fos_tak1_thread_pointer_follows_the_thread_and_its_children() {
    use super::linux_abi::common::clone::{
        CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM,
        CLONE_THREAD, CLONE_VM,
    };
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_object::Rights;

    const TOP: u64 = DATA_VA + 16384;
    const TLS: u64 = DATA_VA + 256;
    // The x86 TCB points at itself. The parent has no TCB so read
    // its zero-filled word at FS:DATA_VA+128 instead.
    fn save_tp(code: &mut Code, place: usize) {
        match code.isa {
            TargetIsa::X86_64 => {
                code.bytes
                    .extend_from_slice(&[0x64, 0x48, 0x8B, 0x04, 0x25]);
                let offset = if place == 0 { DATA_VA as u32 + 128 } else { 0 };
                code.bytes.extend_from_slice(&offset.to_le_bytes());
            }
            TargetIsa::Aarch64 => code.put(0xD53B_D040), // mrs x0, tpidr_el0
        }
        code.keep(place);
    }

    let shared = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_CHILD_CLEARTID;
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        let start = |code: &mut Code, flags: u64, sp: u64, join: u64, tls: u64| {
            let mut args = [flags, sp, 0, join, tls, 0];
            if isa == TargetIsa::Aarch64 {
                args.swap(3, 4);
            }
            code.call(Syscall::Clone, args.map(Value::Is));
        };
        let mut p = Code::new(isa, DATA_VA);
        let mut c = Code::new(isa, DATA_VA);
        let mut g = Code::new(isa, DATA_VA);
        start(&mut p, shared | CLONE_SETTLS, TOP, DATA_VA + 48, TLS);
        save_tp(&mut c, 8);
        start(&mut c, shared, TOP - 4096, DATA_VA + 56, u64::MAX);
        save_tp(&mut g, 16);
        g.ask(Syscall::Exit, [0; 4]);
        c.unless_zero_skip(&g);
        c.ask(Syscall::Futex, [DATA_VA + 56, FUTEX_WAIT, 1, 0]);
        c.keep(32);
        save_tp(&mut c, 24);
        c.ask(Syscall::Exit, [0; 4]);
        p.unless_zero_skip(&c);
        p.ask(Syscall::Futex, [DATA_VA + 48, FUTEX_WAIT, 1, 0]);
        p.keep(40);
        save_tp(&mut p, 0);
        for (i, sp) in [TOP - 1, DATA_VA + 8, 8].into_iter().enumerate() {
            start(&mut p, shared, sp, DATA_VA + 48, 0);
            p.keep(64 + i * 8);
        }
        p.ask(Syscall::Write, [1, DATA_VA, 88, 0]);
        p.ask(Syscall::ExitGroup, [0; 4]);
        let mut data = [0; 264];
        data[48] = 1;
        data[56] = 1;
        data[256..].copy_from_slice(&TLS.to_le_bytes());
        let image = static_elf(isa, &p.bytes, &data, TOP - DATA_VA);
        let mut budget = AllocBudget::unlimited();
        let mut zone = super::GraftZoneExec::try_new_confined_zone(
            Rights::READ.union(Rights::WRITE),
            100,
            1_000_000,
            &mut budget,
        )
        .unwrap();
        let got = zone
            .exec_static_elf64(&image, isa, &["tls"], &[], b"", 100_000, &mut budget)
            .unwrap();
        assert_eq!(got.fault, None, "{isa:?}");
        assert_eq!(got.exit_code, Some(0));
        let out = got.stdout.as_slice();
        assert_eq!(out.len(), 88);
        let tp = TLS as i64;
        for (i, want) in [0, tp, tp, tp, 0, 0, 0, 0, -EFAULT, -EFAULT, -EFAULT]
            .into_iter()
            .enumerate()
        {
            assert_eq!(word(out, i * 8), want, "{isa:?} output word {i}");
        }
        zone.close(&mut budget).unwrap();
    }
}

/// Exercise real machine instructions around the scheduler boundary, including
/// a blocked sibling whose futex is moved without changing its bit set.
#[cfg(test)]
#[test]
fn fos_tak1_a_leader_can_exit_first_and_a_requeued_wait_keeps_its_key() {
    use super::linux_abi::common::{
        clone::{
            CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_SIGHAND,
            CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM,
        },
        futex::FUTEX_CMP_REQUEUE,
    };
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_object::Rights;

    const TOP: u64 = DATA_VA + 16384;
    const SOURCE: u64 = DATA_VA + 160;
    const MOVED: u64 = DATA_VA + 168;
    const CHILD: u64 = DATA_VA + 144;
    const LEADER: u64 = DATA_VA + 152;
    const GUARD: u64 = 0x7654_3210_0000_0000;
    let shared = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        for leaves in [true, false] {
            let mut p = Code::new(isa, DATA_VA);
            p.ask(Syscall::SetTidAddress, [LEADER, 0, 0, 0]);
            p.keep(0);
            p.ask(Syscall::SetRobustList, [DATA_VA + 224, 24, 0, 0]);
            let mut args = [
                shared | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID,
                TOP,
                0,
                CHILD,
                0,
                0,
            ];
            if isa == TargetIsa::Aarch64 {
                args.swap(3, 4);
            }
            p.call(Syscall::Clone, args.map(Value::Is));

            let mut c = Code::new(isa, DATA_VA);
            c.ask(Syscall::Gettid, [0; 4]);
            c.keep(16);
            c.ask(Syscall::Getpid, [0; 4]);
            c.keep(24);
            c.ask(Syscall::GetRobustList, [0, DATA_VA + 32, DATA_VA + 40, 0]);
            c.keep(48);
            c.ask(Syscall::SetRobustList, [DATA_VA + 192, 24, 0, 0]);
            let private = FUTEX_PRIVATE_FLAG;
            if leaves {
                c.ask(Syscall::Write, [1, DATA_VA, 176, 0]);
            } else {
                c.call(
                    Syscall::Futex,
                    [SOURCE, FUTEX_WAIT_BITSET | private, 7, 0, 0, 4].map(Value::Is),
                );
                c.keep(56);
                c.ask(Syscall::Gettid, [0; 4]);
                c.keep(64);
            }
            c.ask(Syscall::Exit, [0; 4]);
            p.unless_zero_skip(&c);
            p.keep(8);
            if !leaves {
                p.ask(Syscall::SchedYield, [0; 4]);
                let at = Value::Is;
                p.call(
                    Syscall::GetRobustList,
                    [
                        Value::Kept(8, 0),
                        at(DATA_VA + 72),
                        at(DATA_VA + 80),
                        at(0),
                        at(0),
                        at(0),
                    ],
                );
                p.call(
                    Syscall::GetRobustList,
                    [0, DATA_VA + 88, DATA_VA + 96, 0, 0, 0].map(at),
                );
                let requeue = FUTEX_CMP_REQUEUE | private;
                let bits = FUTEX_WAKE_BITSET | private;
                for (i, args) in [
                    [SOURCE, FUTEX_WAKE, 1, 0, 0, 0],
                    [SOURCE, bits, 1, 0, 0, 2],
                    [SOURCE, requeue, 0, 1, MOVED, 6],
                    [SOURCE, requeue, 0, 1, MOVED, 7],
                    [SOURCE, bits, 1, 0, 0, 4],
                    [MOVED, bits, 1, 0, 0, 2],
                    [MOVED, bits, 1, 0, 0, 4],
                ]
                .into_iter()
                .enumerate()
                {
                    p.call(Syscall::Futex, args.map(at));
                    p.keep(if i < 5 {
                        104 + 8 * i
                    } else {
                        176 + 8 * (i - 5)
                    });
                }
                p.call(
                    Syscall::Futex,
                    [
                        at(CHILD),
                        at(FUTEX_WAIT),
                        Value::Kept(8, 0),
                        at(0),
                        at(0),
                        at(0),
                    ],
                );
                p.keep(192);
                p.ask(Syscall::Write, [1, DATA_VA, 200, 0]);
            }
            p.ask(Syscall::Exit, [u64::from(leaves), 0, 0, 0]);
            let mut data = [0u8; 256];
            for (offset, word) in [(144, GUARD | 1), (152, GUARD | 1), (160, 7)] {
                data[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
            }
            let image = static_elf(isa, &p.bytes, &data, TOP - DATA_VA);
            let mut budget = AllocBudget::unlimited();
            let mut zone = super::GraftZoneExec::try_new_confined_zone(
                Rights::READ.union(Rights::WRITE),
                100,
                1_000_000,
                &mut budget,
            )
            .unwrap();
            let got = zone
                .exec_static_elf64(&image, isa, &["tasks"], &[], b"", 100_000, &mut budget)
                .unwrap();
            assert_eq!(
                (got.fault, got.exit_code),
                (None, Some(0)),
                "{isa:?} leaves={leaves}"
            );
            let out = got.stdout.as_slice();
            assert_eq!(out.len(), if leaves { 176 } else { 200 });
            let pid = got.pid as i64;
            let tid = word(out, 8);
            assert!(tid > 0 && tid != pid);
            let guard = GUARD as i64;
            let mut expected = [
                pid,
                tid,
                tid,
                pid,
                0,
                24,
                0,
                0,
                tid,
                (DATA_VA + 192) as i64,
                24,
                (DATA_VA + 224) as i64,
                24,
                0,
                0,
                -EAGAIN,
                1,
                0,
                guard,
                guard | 1,
                7,
                0,
                0,
                1,
                0,
            ];
            if leaves {
                expected[7..18].fill(0);
                expected[18] = guard | tid;
                expected[19] = guard;
            }
            for (at, want) in expected.into_iter().take(out.len() / 8).enumerate() {
                assert_eq!(word(out, at * 8), want, "{isa:?} leaves={leaves} word {at}");
            }
            assert_eq!((got.live_images_after, got.live_staged_pages_after), (0, 0));
            zone.close(&mut budget).unwrap();
        }
    }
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
        let mut right: Vec<i64> = Vec::new();
        for (i, row) in (1..).zip(&self.rows) {
            let any = if matches!(row.want, Want::Page) {
                i * PAGE as i64
            } else {
                0
            };
            right.push(row.want(who, &right).unwrap_or(any));
        }
        // Bytes that are to be like others are right once those are.
        let mut left = self.data(DATA_VA);
        loop {
            let next = self.data_after(DATA_VA, who, &left, true);
            if next == left {
                break;
            }
            left = next;
        }
        assert_eq!(count(&right, &left), base);
        for (i, row) in self.rows.iter().enumerate() {
            // An answer that others are measured by puts those in the wrong too.
            let mut more = usize::from(!matches!(row.want, Want::Any));
            let by = |other: &&Row| matches!(other.want, Want::Got(of, _) if of == i);
            more += self.rows.iter().filter(by).count();
            let mistakes = if matches!(row.want, Want::Ticks) {
                [-EFAULT, -EINVAL]
            } else {
                [right[i] + 1, right[i] - 1]
            };
            for other in mistakes {
                let mut answers = right.clone();
                answers[i] = other;
                let found = count(&answers, &left);
                assert_eq!(found, base + more, "call {i} answers {other}");
            }
        }
        assert!(count(&right[1..], &left) > base);
        let mut other = left.clone();
        match &self.left {
            Left::Bytes(fills) => {
                let mut is_sure = vec![true; left.len()];
                for (place, fill) in fills {
                    let len = fill.bytes(who, &left, *place).len();
                    if matches!(fill, Fill::New(_)) {
                        let first = *place as usize;
                        for at in (first..first + len).step_by(8) {
                            let end = (at + 8).min(first + len);
                            other[at..end].fill(UNTOUCHED);
                            assert!(count(&right, &other) > base, "word at {at} left untouched");
                            other[at..end].copy_from_slice(&left[at..end]);
                        }
                    }
                    if let Fill::Rest(whole, _) = *fill {
                        let there = *place as usize..*place as usize + len;
                        for wrong in [0, whole] {
                            let time = [wrong, 0].map(i64::to_le_bytes);
                            other[there.clone()].copy_from_slice(time.as_flattened());
                            assert!(count(&right, &other) > base, "{wrong} s are left");
                        }
                        other[there.clone()].copy_from_slice(&left[there]);
                    }
                    for at in 0..len {
                        is_sure[*place as usize + at] = fill.is_sure(at);
                    }
                }
                for at in (0..left.len()).filter(|&at| is_sure[at]) {
                    other[at] ^= 1;
                    // It may put others in the wrong that are to be like it.
                    assert!(count(&right, &other) > base, "byte {at} is another");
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

    /// Why the lab stops a program that waits for a lock (`flock` if `whole`)
    /// which it holds itself through another opening. Linux lets it wait for ever.
    pub(super) fn stopped_by_its_own_lock(
        isa: TargetIsa,
        whole: bool,
    ) -> Option<super::GraftExecFault> {
        let is = Arg::Is;
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let file = calls.put(b"/calls\0");
        let here = is(i64::from(AT_FDCWD) as u64);
        for fd in [3, 4] {
            let args = [here, file, is(O_RDWR | O_CREAT), is(0o600)];
            calls.ask(Syscall::Openat, &args, fd);
        }
        if whole {
            calls.ask(Syscall::Flock, &[is(3), is(LOCK_EX)], 0);
            calls.ask(Syscall::Flock, &[is(4), is(LOCK_SH)], 0);
        } else {
            let all = (F_WRLCK, SEEK_SET, 0, 0, 0);
            calls.locks_bytes(3, F_OFD_SETLK, all, 0);
            calls.locks_bytes(4, F_OFD_SETLKW, all, 0);
        }
        calls.fault_in_the_lab(isa)
    }

    /// Why the lab stops a program whose last call waits for a file that nobody will write to.
    pub(super) fn stopped_by_its_own_wait(isa: TargetIsa) -> Vec<Option<super::GraftExecFault>> {
        let (is, ever) = (Arg::Is, Arg::Is(u64::MAX));
        let number = is(8);
        let mut starts = Watching::new(isa);
        starts.set(3);
        starts.counter(4);
        starts.adds(3, 4, (POLLIN, 1));
        // These two do wait when they are read or written.
        starts.ask(Syscall::Eventfd2, &[NULL, NULL], 5);
        let timer = [is(CLOCK_MONOTONIC), NULL];
        starts.ask(Syscall::TimerfdCreate, &timer, 6);
        starts.calls.grows(5, u64::MAX - 1, 8);
        let one = starts.calls.put(&1u64.to_le_bytes());
        let list = starts.calls.polled(&[(4, POLLIN, 0)]);
        let four = starts.calls.put(&(1u64 << 4).to_le_bytes());
        [
            (Syscall::EpollPwait, [is(3), one, is(1), ever, NULL, NULL]),
            (Syscall::Ppoll, [list, is(1), NULL, NULL, NULL, NULL]),
            (Syscall::Pselect6, [is(5), four, NULL, NULL, NULL, NULL]),
            (Syscall::Ppoll, [NULL; 6]),
            (Syscall::Read, [is(6), one, number, NULL, NULL, NULL]),
            (Syscall::Write, [is(5), one, number, NULL, NULL, NULL]),
        ]
        .map(|(call, args)| {
            let mut calls = starts.calls.clone();
            calls.ask(call, &args, 0);
            calls.fault_in_the_lab(isa)
        })
        .to_vec()
    }

    /// Why the lab stops a program that waits for a signal, though an alarm rings that it
    /// ignores or blocks.
    pub(super) fn stopped_by_a_wait_for_a_signal(
        isa: TargetIsa,
    ) -> [Option<super::GraftExecFault>; 3] {
        let ring = set_of(&[SIGALRM]);
        [(0, 0), (1_000, 0), (1_000, ring)].map(|(every, blocked)| {
            let mut calls = Self::new(Left::Bytes(Vec::new()));
            calls.does(SIGALRM, if blocked == 0 { SIG_IGN } else { SIG_DFL });
            let new = [0, every, 0, 1_000].map(i64::to_le_bytes);
            let new = calls.put(new.as_flattened());
            let set = &[Arg::Is(ITIMER_REAL), new, NULL];
            calls.ask(Syscall::Setitimer, set, 0);
            let mask = calls.put(&blocked.to_le_bytes());
            calls.ask(Syscall::RtSigsuspend, &[mask, Arg::Is(8)], -EINTR);
            calls.fault_in_the_lab(isa)
        })
    }

    /// Why the lab stops the program, if it does.
    fn fault_in_the_lab(&self, isa: TargetIsa) -> Option<super::GraftExecFault> {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_object::Rights;

        let who = Who {
            pid: 1,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            children: [0; MOST_CHILDREN],
        };
        let program = self.program(isa, who, false);
        let (rights, mut budget) = (Rights::READ.union(Rights::WRITE), AllocBudget::unlimited());
        super::GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, &mut budget)
            .expect("a zone")
            .exec_static_elf64(&program, isa, &["calls"], &[], b"", 100_000, &mut budget)
            .expect("the program starts")
            .fault
    }

    /// What the lab answers that Linux does not. The program is the first
    /// process of a zone, which nothing in the zone started, and `/files` there
    /// is a directory with the links of [`Self::links`]. In `/work` there is
    /// only a file called `kept`.
    pub(super) fn wrong_in_the_lab(&self, isa: TargetIsa) -> Vec<String> {
        use fos_nucleus_object::Rights;

        self.wrong_in_a_zone(isa, Rights::READ.union(Rights::WRITE))
    }

    /// The same in a zone that was granted `rights`.
    pub(super) fn wrong_in_a_zone(
        &self,
        isa: TargetIsa,
        rights: fos_nucleus_object::Rights,
    ) -> Vec<String> {
        use super::{GraftZoneExec, ProcessPersona, calls::RELEASE};
        use fos_frame_sync::AllocBudget;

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
        let mut budget = AllocBudget::unlimited();
        let mut zone = GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, &mut budget)
            .expect("a zone");
        for file in ["files/one", "work/kept"] {
            zone.seed_file(file, b"1", 0o644, &mut budget)
                .expect("a directory with a file");
        }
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
        wrong.extend(self.wrong_end(report.exit_code, report.signal));
        // The lab's clock moves only while a call waits, by whole milliseconds: 20 for the nap and
        // one for each of eight waits for a nanosecond, six naps and two on a futex. A wait until a
        // time long past takes none, nor does a wait of no time.
        let waited = zone.graft.now_ms() - started;
        if matches!(self.left, Left::NameAndTimes) && waited != 28 {
            wrong.push(format!("the calls waited {waited} ms, not 28"));
        }
        // What nothing here can do is written down, with what the program was told (plan §14.12).
        let gaps = self.gaps.iter().map(|&row| &self.rows[row]);
        let gaps: Vec<_> = gaps
            .map(|row| (number(isa, row.call), row.want(who, &answers)))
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
        use std::fs::{File, OpenOptions, Permissions};
        use std::io::{ErrorKind, Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::{Mutex, PoisonError};
        use std::thread;
        use std::time::{Duration, Instant};

        /// Each program ends within seconds, also on a machine that is busy.
        const PATIENCE: Duration = Duration::from_secs(120);
        // Linux does not start a program while anybody has its file open to
        // write, not even a child that another test is just starting.
        static STARTING: Mutex<()> = Mutex::new(());
        // Tests run side by side, and some of them start a program of the same name.
        static STARTED: AtomicU32 = AtomicU32::new(0);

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
        // one in memory may be full, and nothing may be started from some others.
        let places = [std::env::temp_dir(), "/var/tmp".into(), "/tmp".into()];
        let mut refused = Vec::new();
        let nth = STARTED.fetch_add(1, Ordering::Relaxed);
        let started = places.iter().find_map(|place| {
            let path = place.join(format!("fos-linux-{name}-{}-{nth}", who.ppid));
            let one = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => file,
                Err(error) => {
                    refused.push(format!("{}: {error}", path.display()));
                    return None;
                }
            };
            // Pin the exact generated ELF before dropping the writer. A
            // relative temp directory need not mean the same thing under
            // the child's cwd, and the name can change before exec. Linux
            // rejects execution with an open writer. The read handle stays
            // live until spawn and closes at exec, leaving the fd probes
            // their normal starting table.
            let pinned = file
                .write_all(&program)
                .and_then(|()| file.set_permissions(Permissions::from_mode(0o555)))
                .and_then(|()| File::open(format!("/proc/self/fd/{}", file.as_raw_fd())));
            drop(file);
            let child = pinned.and_then(|elf| {
                let mut command = Command::new(format!("/proc/self/fd/{}", elf.as_raw_fd()));
                command.stdout(Stdio::piped()).current_dir("/");
                // The program leads its group unless it is going to
                // create a session. Linux refuses setsid for a leader.
                let own_session =
                    |row: &Row| matches!((row.call, row.want), (Syscall::Setsid, Want::Pid));
                if !self.rows.iter().any(own_session) {
                    command.process_group(0);
                }
                if root {
                    command.uid(uid).gid(gid);
                }
                command.spawn()
            });
            drop(one);
            match child {
                Ok(child) => Some((child, path)),
                Err(error) => {
                    std::fs::remove_file(&path).expect("remove the program");
                    let closed_or_full = matches!(
                        error.kind(),
                        ErrorKind::PermissionDenied
                            | ErrorKind::StorageFull
                            | ErrorKind::QuotaExceeded
                    );
                    assert!(closed_or_full, "{error}");
                    refused.push(format!("{}: {error}", path.display()));
                    None
                }
            }
        });
        let Some((mut child, path)) = started else {
            panic!("Linux does not start the program from any of {refused:#?}");
        };
        who.pid = u64::from(child.id());
        let mut said = child.stdout.take().expect("its output");
        let said = thread::spawn(move || {
            let mut all = Vec::new();
            said.read_to_end(&mut all).map(|_| all)
        });
        let since = Instant::now();
        let ended = loop {
            if let Some(ended) = child.try_wait().expect("the program ends") {
                break Some(ended);
            }
            if since.elapsed() > PATIENCE {
                break None;
            }
            thread::sleep(Duration::from_millis(2));
        };
        std::fs::remove_file(&path).expect("remove the program");
        let Some(ended) = ended else {
            // One that waits for ever would hold the machine that the test runs on.
            child.kill().expect("stop the program");
            child.wait().expect("the program ends");
            panic!("{name}: a call still waits after {PATIENCE:?}, so an earlier one was refused");
        };
        let said = said.join().expect("a thread that only reads");
        let said = said.expect("its output");
        let output = self.output(&said, Some(&mut who));
        let (answers, data) = output.expect("all of its output");
        let mut wrong = self.wrong(&answers, (DATA_VA, data), who, isa, None);
        let signal = ended.signal().map(|signal| signal as u64);
        wrong.extend(self.wrong_end(ended.code(), signal));
        wrong
    }

    /// Make a file at `path`, let a page of bytes into it and remove it.
    #[cfg(target_os = "linux")]
    fn tries(path: &str) -> Self {
        const FILE: Arg = Arg::Is(3);
        let mut calls = Self::new(Left::Bytes(Vec::new()));
        let path = calls.put(format!("{path}\0").as_bytes());
        let page = calls.put(&[b'x'; PAGE as usize]);
        let here = Arg::Is(i64::from(AT_FDCWD) as u64);
        for fd in 3..=12 {
            calls.ask_for(Syscall::Close, &[Arg::Is(fd)], Want::Any);
        }
        let new = Arg::Is(O_RDWR | O_CREAT | O_EXCL);
        calls.ask(Syscall::Openat, &[here, path, new, Arg::Is(0o600)], 3);
        calls.ask(Syscall::Write, &[FILE, page, Arg::Is(PAGE)], PAGE as i64);
        calls.ask(Syscall::Close, &[FILE], 0);
        calls.ask(Syscall::Unlinkat, &[here, path, Arg::Is(0)], 0);
        calls
    }

    /// `code` is what the parent was told if the program ended by itself, and `signal` what
    /// ended it otherwise.
    fn wrong_end(&self, code: Option<i32>, signal: Option<u64>) -> Option<String> {
        let got = (code, signal);
        if let Some(by) = self.ended_by {
            return (got != (None, Some(by)))
                .then(|| format!("a program that computes ends with {got:?}, not by {by}"));
        }
        let (call, argument, want) = self.end;
        (got != (Some(i32::from(want)), None))
            .then(|| format!("{call:?}({argument:#x}) ends with {got:?}, not {want}"))
    }
}

#[cfg(all(test, target_os = "linux"))]
extern crate std;

/// A new directory for the files of a program that [`Calls::wrong_on_this_linux`] starts, in the
/// first place that `suits` the test and where such a program can keep a file. A machine that
/// builds for others may have a temporary directory that only root can enter, and one in memory
/// that has no room left. The path has no links, as `/proc` shows it.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn place_to_work(
    name: &str,
    suits: impl Fn(&std::path::Path) -> bool,
) -> std::path::PathBuf {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let mut refused = Vec::new();
    let own = format!("fos-{name}-{}", std::process::id());
    for place in [
        std::env::temp_dir(),
        "/var/tmp".into(),
        "/tmp".into(),
        "/dev/shm".into(),
    ] {
        let dir = fs::canonicalize(&place).map(|place| place.join(&own));
        let made = dir.and_then(|dir| fs::create_dir(&dir).map(|()| dir));
        let dir = match made {
            Ok(dir) => dir,
            Err(error) => {
                refused.push(format!("{}: {error}", place.display()));
                continue;
            }
        };
        // The program may have to run as another user than this test.
        fs::set_permissions(&dir, PermissionsExt::from_mode(0o777)).expect("open it to all");
        let file = dir.join("try");
        let wrong = Calls::tries(file.to_str().expect("a plain path")).wrong_on_this_linux("tries");
        let why = if !wrong.is_empty() {
            format!("{wrong:?}")
        } else if suits(&dir) {
            return dir;
        } else {
            "does not suit this test".into()
        };
        fs::remove_dir(&dir).expect("nothing is left there");
        refused.push(format!("{}: {why}", place.display()));
    }
    panic!("the program has no place for its files: {refused:#?}");
}

/// The first two numbers of the release that this runs on. Some answers changed between two.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn this_version() -> (u32, u32) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("a release");
    let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(str::parse);
    let mut number = || numbers.next().expect("a number").expect("a number");
    (number(), number())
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
