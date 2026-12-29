//! The Linux calls that need only the caller's memory, its identity and the
//! clock, answered once for every embedding (`fos-gmu0o.3.7`, plan §14.2). The
//! lab and the booted guest each supply a [`Caller`], and neither answers a
//! call of this group itself.
//!
//! What a call answers at its edges was asked of a running Linux. The questions
//! and the answers are in `linux_calls.rs`.

use super::USER_PAGE_SIZE;
use super::linux_abi::{
    Syscall, aarch64,
    common::{
        capability::{
            _LINUX_CAPABILITY_VERSION_1, _LINUX_CAPABILITY_VERSION_2, _LINUX_CAPABILITY_VERSION_3,
        },
        clock::{
            CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME, CLOCK_REALTIME_COARSE,
        },
        errno::{EAGAIN, EFAULT, EINTR, EINVAL, ENOSYS, EOPNOTSUPP, EPERM, ESRCH, ETIMEDOUT},
        futex::{
            FUTEX_CMP_REQUEUE, FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE,
            FUTEX_WAKE_BITSET,
        },
        futex_flag::{FUTEX_CLOCK_REALTIME, FUTEX_PRIVATE_FLAG},
        grnd::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM},
        layout::{
            cap_data, cap_data_legacy, cap_header, kernel_sigset, rlimit64, robust_list_head,
            timespec, timeval, timezone,
        },
        rlim::RLIM_INFINITY,
        rlimit::{
            RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE, RLIMIT_LOCKS,
            RLIMIT_MEMLOCK, RLIMIT_MSGQUEUE, RLIMIT_NICE, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_RSS,
            RLIMIT_RTPRIO, RLIMIT_RTTIME, RLIMIT_SIGPENDING, RLIMIT_STACK,
        },
        timer_flag::TIMER_ABSTIME,
    },
    x86_64,
};
use super::process_calls::{Thread, Usage};
use super::signal_calls::MOST_WAITING;
use crate::elf_loader::TargetIsa;

/// The release that `uname` reports (plan §14.11, OQ-26).
pub const RELEASE: &str = "6.12.0-frankenos";

/// What the date clocks show when the machine's clock is at zero. Nothing here
/// knows the date yet (`DRV.09`).
pub const WALL_CLOCK_START: u64 = 1_766_000_000 * 1_000_000_000;

/// Who a process is, inside its zone. Its real, effective and saved IDs are
/// the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ids {
    pub pid: u64,
    pub ppid: u64,
    pub uid: u32,
    pub gid: u32,
}

/// How much of something a process may use, and how far it may raise that.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limit {
    pub soft: u64,
    pub hard: u64,
}

impl Limit {
    const fn fixed(most: u64) -> Self {
        Self {
            soft: most,
            hard: most,
        }
    }
}

/// No limit at all.
pub const UNLIMITED: u64 = RLIM_INFINITY as u64;

/// What a process set with these calls. A new process gets the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings {
    /// Every new descriptor is below the soft one.
    pub files: Limit,
    /// The size of a core file. Nothing here ever writes one.
    pub core: Limit,
    /// How many signals may wait for the processes of its user before one more is
    /// too many for this one.
    pub signals: Limit,
    /// Settings of the thread currently running in the process.
    pub thread: Thread,
}

impl Settings {
    /// Those of a first process, which may have `files` descriptors.
    pub const fn new(files: u64) -> Self {
        Self {
            files: Limit::fixed(files),
            core: Limit {
                soft: 0,
                hard: UNLIMITED,
            },
            signals: Limit::fixed(MOST_WAITING),
            thread: Thread::LEADER,
        }
    }

    /// The same for a new process, or for another program in this one. Neither
    /// has said yet where it lists its locks.
    #[must_use]
    pub const fn anew(self) -> Self {
        Self {
            thread: Thread::LEADER,
            ..self
        }
    }
}

/// What the machine is built for, the same for every process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Built {
    /// The bytes of a stack.
    pub stack: u64,
    pub processes: u64,
}

/// The processors of the machine, which are numbered from 0 on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Processors {
    /// Those that the zone was granted are the first ones. Each of its processes may
    /// use all of them.
    pub granted: u16,
    /// Those that there are, also if they do not run.
    pub listed: u16,
}

/// The program that made the call, and its memory.
pub trait Program {
    /// Why the machine cannot go on with the process. The program never sees it.
    type Stop;

    fn isa(&self) -> TargetIsa;

    /// Copy from the program's memory. The inner error is what the program is
    /// told, a negative errno.
    fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Self::Stop>;

    /// Copy to the program's memory, with the errors of [`Self::read`].
    fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Self::Stop>;
}

/// The process of the program, and the machine under it.
pub trait Caller: Program {
    fn ids(&self) -> Ids;

    fn built(&self) -> Built;

    /// The settings of the process `pid` of the zone, if there is one. Every
    /// process of a zone has the same user, so each may change those of each.
    fn settings(&mut self, pid: u32) -> Option<&mut Settings>;

    fn thread(&mut self) -> Option<&mut Thread> {
        let pid = self.ids().pid;
        self.settings(pid as u32).map(|of| &mut of.thread)
    }

    /// Look up a live task by TID, including a parked group leader.
    fn thread_by_tid(&mut self, tid: u32) -> Option<Thread>;

    fn wait_futex(&mut self, key: FutexWait, until: Option<u64>) -> Option<i64>;
    fn wake_futex(&mut self, wake: &mut Wake);

    /// Whether `pid` is a process of the zone, also one that ended and was not waited
    /// for.
    fn is_process(&self, pid: u32) -> bool;

    fn processors(&mut self) -> Result<Processors, Self::Stop>;

    /// The nanoseconds since the machine started.
    fn now(&mut self) -> Result<u64, Self::Stop>;

    /// Own CPU time through the active turn and time of reaped children.
    fn usage(&mut self) -> Result<Usage, Self::Stop>;

    /// When the wait ends that this call was in before it was made again, if it
    /// was in one.
    fn until(&self) -> Option<u64>;

    /// Let the process wait until the clock shows `until`, or with no time
    /// until a signal comes, and say what the call returns for now: an
    /// embedding may make the call again after that. `None` if the wait is
    /// over already, or if nothing could ever end it.
    fn wait(&mut self, until: Option<u64>) -> Option<i64>;

    /// Fill `bytes` with random ones, or say what the program is told if there are
    /// none.
    fn random(&mut self, bytes: &mut [u8]) -> Result<(), i64>;
}

/// The exit status. The caller distinguishes a thread exit with siblings
/// remaining from the end of the whole group.
pub fn exit_code(call: Syscall, args: [u64; 6]) -> Option<u8> {
    matches!(call, Syscall::Exit | Syscall::ExitGroup).then_some(args[0] as u8)
}

/// What `call` returns to the program, or `None` if it is not of this group.
pub fn answer<C: Caller>(
    caller: &mut C,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, C::Stop> {
    let ids = caller.ids();
    let value = match call {
        Syscall::Getpid => ids.pid as i64,
        Syscall::Gettid | Syscall::SetTidAddress => match caller.thread() {
            Some(own) => {
                if call == Syscall::SetTidAddress {
                    own.clear_tid = args[0];
                }
                own.tid(ids.pid) as i64
            }
            None => -ESRCH,
        },
        Syscall::Getppid => ids.ppid as i64,
        Syscall::Getuid | Syscall::Geteuid => i64::from(ids.uid),
        Syscall::Getgid | Syscall::Getegid => i64::from(ids.gid),
        Syscall::Setuid => keep_id(args[0], ids.uid),
        Syscall::Setgid => keep_id(args[0], ids.gid),
        Syscall::Getresuid => three_ids(caller, args, ids.uid)?,
        Syscall::Getresgid => three_ids(caller, args, ids.gid)?,
        // The process is in no group but its own, which is not listed. How many
        // the program has room for is an `int`.
        Syscall::Getgroups if (args[0] as i32) < 0 => -EINVAL,
        Syscall::Getgroups => 0,
        Syscall::Capget => capget(caller, args[0], args[1])?,
        Syscall::Getrlimit => match limit(caller, 0, args[0], None) {
            Ok(limit) => write_limit(caller, args[1], limit)?,
            Err(errno) => errno,
        },
        Syscall::Setrlimit => match read_limit(caller, args[1])? {
            Ok(new) => limit(caller, 0, args[0], Some(new)).map_or_else(|errno| errno, |_| 0),
            Err(errno) => errno,
        },
        Syscall::Prlimit64 => prlimit64(caller, args)?,
        Syscall::SetRobustList if args[1] != robust_list_head::STRIDE as u64 => -EINVAL,
        Syscall::SetRobustList => match caller.thread() {
            Some(own) => {
                own.locks_held = args[0];
                0
            }
            None => -ESRCH,
        },
        Syscall::GetRobustList => get_robust_list(caller, args)?,
        // It goes on with a wait that a signal broke off, and none is kept.
        Syscall::RestartSyscall => -EINTR,
        Syscall::Uname => uname(caller, args[0])?,
        Syscall::ClockGettime => clock_gettime(caller, args[0], args[1])?,
        Syscall::ClockGetres => clock_getres(caller, args[0], args[1])?,
        Syscall::Gettimeofday => gettimeofday(caller, args[0], args[1])?,
        Syscall::Time => time(caller, args[0])?,
        Syscall::Getrusage => caller.usage()?.getrusage(caller, args[0], args[1])?,
        Syscall::Times => caller.usage()?.times(caller, args[0])?,
        Syscall::Nanosleep => sleep(caller, (0, false), args[0])?,
        Syscall::ClockNanosleep => match (waiting_clock(args[0]), clock_base(args[0])) {
            // Linux does not look at the other flags.
            (Some(base), _) => sleep(caller, (base, args[1] & TIMER_ABSTIME != 0), args[2])?,
            (None, Some(_)) => -EOPNOTSUPP,
            (None, None) => -EINVAL,
        },
        Syscall::Futex => futex(caller, args)?,
        Syscall::Getrandom => getrandom(caller, args)?,
        Syscall::SchedGetaffinity => sched_getaffinity(caller, args)?,
        // An embedding decides at each call whether another process has its turn.
        Syscall::SchedYield => 0,
        _ => return Ok(None),
    };
    Ok(Some(value))
}

/// The processors that the zone was granted, one bit for each. The set has whole words
/// of 64 bits, enough for all that there are, and returns how many bytes that is.
#[inline(never)]
fn sched_getaffinity<C: Caller>(
    caller: &mut C,
    [pid, size, to, ..]: [u64; 6],
) -> Result<i64, C::Stop> {
    const WORD: u64 = u64::BITS as u64 / 8;
    let Processors { granted, listed } = caller.processors()?;
    let len = WORD * u64::from(granted.max(listed)).div_ceil(u64::BITS as u64);
    // The size is an `unsigned int`, and its room is looked at last.
    let size = u64::from(size as u32);
    if size < len || !size.is_multiple_of(WORD) {
        return Ok(-EINVAL);
    }
    let pid = named(caller, pid);
    if !caller.is_process(pid) && caller.thread_by_tid(pid).is_none() {
        return Ok(-ESRCH);
    }
    for place in (0..len).step_by(WORD as usize) {
        let left = u64::from(granted).saturating_sub(place * 8);
        let bits = match left {
            0..64 => (1 << left) - 1,
            _ => u64::MAX,
        };
        let word = u64::to_le_bytes(bits);
        if let Err(errno) = caller.write(to.saturating_add(place), &word)? {
            return Ok(errno);
        }
    }
    Ok(len as i64)
}

/// The most bytes that one `getrandom` gives (`getrandom(2)`, NOTES).
const MOST_RANDOM: u64 = (1 << 25) - 1;

/// As many random bytes as the program asked for. If its memory ends before that, it
/// gets those that were written, and an error only if none were.
#[inline(never)]
fn getrandom<C: Caller>(caller: &mut C, [to, len, flags, ..]: [u64; 6]) -> Result<i64, C::Stop> {
    let flags = u64::from(flags as u32);
    let of_both_kinds = GRND_RANDOM | GRND_INSECURE;
    if flags & !(GRND_NONBLOCK | of_both_kinds) != 0 || flags & of_both_kinds == of_both_kinds {
        return Ok(-EINVAL);
    }
    let len = len.min(MOST_RANDOM);
    // Who asks for no bytes is told as well if there are none to be had.
    if len == 0 {
        return Ok(caller.random(&mut []).err().unwrap_or(0));
    }
    let mut bytes = [0; 256];
    let mut done = 0;
    while done < len {
        // No part goes over the end of a page, as the program's memory may end there: then
        // it gets all that there is room for.
        let place = to.saturating_add(done);
        let left = USER_PAGE_SIZE - place % USER_PAGE_SIZE;
        let part = (len - done).min(left).min(bytes.len() as u64);
        let part = &mut bytes[..part as usize];
        let moved = match caller.random(part) {
            Ok(()) => caller.write(place, part)?,
            Err(errno) => Err(errno),
        };
        let len = part.len() as u64;
        // They are the program's secret. No copy stays behind on this stack.
        part.fill(0);
        core::hint::black_box(&mut bytes);
        match moved {
            Ok(()) => done += len,
            Err(errno) if done == 0 => return Ok(errno),
            Err(_) => break,
        }
    }
    Ok(done as i64)
}

/// Without privilege a process may only keep the ID it has. The kernel takes
/// the low 32 bits, and no user or group has the highest of them all.
fn keep_id(wanted: u64, own: u32) -> i64 {
    match wanted as u32 {
        u32::MAX => -EINVAL,
        id if id == own => 0,
        _ => -EPERM,
    }
}

/// The real, effective and saved ID, each to its own address and in this order.
/// The first address that cannot be written ends the call, and what was written
/// before it stays.
fn three_ids<C: Caller>(caller: &mut C, args: [u64; 6], id: u32) -> Result<i64, C::Stop> {
    for &va in &args[..3] {
        if let Err(errno) = caller.write(va, &id.to_le_bytes())? {
            return Ok(errno);
        }
    }
    Ok(0)
}

/// The process that a call means by `pid`, which is an `int`: 0 is the caller.
fn named<C: Caller>(caller: &C, pid: u64) -> u32 {
    match pid as u32 {
        0 => caller.ids().pid as u32,
        pid => pid,
    }
}

/// The capabilities of a process, of which none here has any. The head says how
/// many bits a set has, and which process. A program that names no way known
/// here is told the newest. One that has no room for the sets asked for no more
/// than that.
fn capget<C: Caller>(caller: &mut C, head_va: u64, sets_va: u64) -> Result<i64, C::Stop> {
    let mut head = [0u8; cap_header::STRIDE];
    if let Err(errno) = caller.read(head_va, &mut head)? {
        return Ok(errno);
    }
    let version = u32::from_le_bytes(cap_header::VERSION.read(&head));
    let size = match u64::from(version) {
        _LINUX_CAPABILITY_VERSION_1 => cap_data_legacy::STRIDE,
        _LINUX_CAPABILITY_VERSION_2 | _LINUX_CAPABILITY_VERSION_3 => cap_data::STRIDE,
        _ => {
            let newest = (_LINUX_CAPABILITY_VERSION_3 as u32).to_le_bytes();
            let Some(at) = head_va.checked_add(cap_header::VERSION_OFFSET as u64) else {
                return Ok(-EFAULT);
            };
            return Ok(match caller.write(at, &newest)? {
                Err(errno) => errno,
                Ok(()) if sets_va == 0 => 0,
                Ok(()) => -EINVAL,
            });
        }
    };
    if sets_va == 0 {
        return Ok(0);
    }
    let pid = i32::from_le_bytes(cap_header::PID.read(&head));
    if pid < 0 {
        return Ok(-EINVAL);
    }
    let pid = named(caller, pid as u64);
    if caller.settings(pid).is_none() && caller.thread_by_tid(pid).is_none() {
        return Ok(-ESRCH);
    }
    const _: () = assert!(cap_data_legacy::STRIDE <= cap_data::STRIDE);
    let empty = [0; cap_data::STRIDE];
    Ok(match caller.write(sets_va, &empty[..size])? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// The limit on `resource`, which is an `int`, if there is such a thing.
fn limit_on(settings: &Settings, built: Built, resource: u64) -> Option<Limit> {
    Some(match u64::from(resource as u32) {
        RLIMIT_NOFILE => settings.files,
        RLIMIT_CORE => settings.core,
        RLIMIT_SIGPENDING => settings.signals,
        RLIMIT_STACK => Limit::fixed(built.stack),
        RLIMIT_NPROC => Limit::fixed(built.processes),
        RLIMIT_CPU | RLIMIT_FSIZE | RLIMIT_DATA | RLIMIT_RSS | RLIMIT_AS | RLIMIT_LOCKS
        | RLIMIT_RTTIME => Limit::fixed(UNLIMITED),
        // Nobody can lock memory, queue messages, or go before others.
        RLIMIT_MEMLOCK | RLIMIT_MSGQUEUE | RLIMIT_NICE | RLIMIT_RTPRIO => Limit::fixed(0),
        _ => return None,
    })
}

/// The limit of the process `pid` on `resource`, which gets the limit `new` after
/// that, if there is one. A limit that nothing here keeps to cannot be lowered:
/// a program that did it would count on it.
fn limit<C: Caller>(
    caller: &mut C,
    pid: u64,
    resource: u64,
    new: Option<Limit>,
) -> Result<Limit, i64> {
    let (built, pid) = (caller.built(), named(caller, pid));
    let settings = caller.settings(pid).ok_or(-ESRCH)?;
    let old = limit_on(settings, built, resource).ok_or(-EINVAL)?;
    let Some(new) = new else {
        return Ok(old);
    };
    if new.soft > new.hard {
        return Err(-EINVAL);
    }
    if new.hard > old.hard {
        return Err(-EPERM);
    }
    match u64::from(resource as u32) {
        RLIMIT_NOFILE => settings.files = new,
        RLIMIT_CORE => settings.core = new,
        RLIMIT_SIGPENDING => settings.signals = new,
        _ if new == old => {}
        _ => return Err(-EPERM),
    }
    Ok(old)
}

fn read_limit<C: Caller>(caller: &mut C, va: u64) -> Result<Result<Limit, i64>, C::Stop> {
    let mut wire = [0u8; rlimit64::STRIDE];
    Ok(caller.read(va, &mut wire)?.map(|()| Limit {
        soft: u64::from_le_bytes(rlimit64::RLIM_CUR.read(&wire)),
        hard: u64::from_le_bytes(rlimit64::RLIM_MAX.read(&wire)),
    }))
}

fn write_limit<C: Caller>(caller: &mut C, va: u64, limit: Limit) -> Result<i64, C::Stop> {
    let mut wire = [0u8; rlimit64::STRIDE];
    rlimit64::RLIM_CUR.write(&mut wire, limit.soft.to_le_bytes());
    rlimit64::RLIM_MAX.write(&mut wire, limit.hard.to_le_bytes());
    Ok(match caller.write(va, &wire)? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// The new limit is read before anything else is looked at, and it stays if the
/// old one cannot be written.
fn prlimit64<C: Caller>(caller: &mut C, args: [u64; 6]) -> Result<i64, C::Stop> {
    let [pid, resource, new_va, old_va, ..] = args;
    let new = if new_va == 0 {
        None
    } else {
        match read_limit(caller, new_va)? {
            Ok(new) => Some(new),
            Err(errno) => return Ok(errno),
        }
    };
    match limit(caller, pid, resource, new) {
        Ok(old) if old_va != 0 => write_limit(caller, old_va, old),
        Ok(_) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

/// Where a thread lists the locks it holds, once the size of the head is
/// written.
fn get_robust_list<C: Caller>(caller: &mut C, args: [u64; 6]) -> Result<i64, C::Stop> {
    let [tid, head_va, size_va, ..] = args;
    let target = match tid as u32 {
        0 => caller.thread().copied(),
        tid => caller.thread_by_tid(tid),
    };
    let Some(head) = target.map(|of| of.locks_held) else {
        return Ok(-ESRCH);
    };
    for (va, value) in [(size_va, robust_list_head::STRIDE as u64), (head_va, head)] {
        if let Err(errno) = caller.write(va, &value.to_le_bytes())? {
            return Ok(errno);
        }
    }
    Ok(0)
}

#[inline(never)]
fn uname<C: Caller>(caller: &mut C, buf_va: u64) -> Result<i64, C::Stop> {
    const ROOM: usize = if x86_64::layout::utsname::STRIDE > aarch64::layout::utsname::STRIDE {
        x86_64::layout::utsname::STRIDE
    } else {
        aarch64::layout::utsname::STRIDE
    };
    let (size, fields, machine) = match caller.isa() {
        TargetIsa::X86_64 => {
            use x86_64::layout::utsname as at;
            let fields = [
                at::SYSNAME_OFFSET,
                at::NODENAME_OFFSET,
                at::RELEASE_OFFSET,
                at::VERSION_OFFSET,
                at::MACHINE_OFFSET,
                at::DOMAINNAME_OFFSET,
            ];
            (at::STRIDE, fields, "x86_64")
        }
        TargetIsa::Aarch64 => {
            use aarch64::layout::utsname as at;
            let fields = [
                at::SYSNAME_OFFSET,
                at::NODENAME_OFFSET,
                at::RELEASE_OFFSET,
                at::VERSION_OFFSET,
                at::MACHINE_OFFSET,
                at::DOMAINNAME_OFFSET,
            ];
            (at::STRIDE, fields, "aarch64")
        }
    };
    let texts = [
        "Linux",
        "frankenos-zone",
        RELEASE,
        "#1 FrankenOS Graft",
        machine,
        "(none)",
    ];
    let mut uts = [0u8; ROOM];
    for (start, text) in fields.into_iter().zip(texts) {
        uts[start..start + text.len()].copy_from_slice(text.as_bytes());
    }
    Ok(match caller.write(buf_va, &uts[..size])? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// What the clock `id` shows when the machine's is at zero, if there is such a
/// clock. Nothing adjusts any of them, and the machine never sleeps. The kernel
/// takes the low 32 bits of an ID.
fn clock_base(id: u64) -> Option<u64> {
    match u64::from(id as u32) {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(WALL_CLOCK_START),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => Some(0),
        _ => None,
    }
}

/// What the clock `id` shows when the machine's is at zero, if a program can
/// wait on it.
pub fn waiting_clock(id: u64) -> Option<u64> {
    match u64::from(id as u32) {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => clock_base(id),
        _ => None,
    }
}

/// Decode the kernel's signal set shared by the wait and signal calls.
pub fn from_sigset(wire: &[u8; kernel_sigset::STRIDE]) -> u64 {
    u64::from_le_bytes(kernel_sigset::BITS.read(wire))
}

/// The kernel set can be shorter than the one a C library keeps.
pub fn to_sigset(mask: u64) -> [u8; kernel_sigset::STRIDE] {
    let mut wire = [0; kernel_sigset::STRIDE];
    kernel_sigset::BITS.write(&mut wire, mask.to_le_bytes());
    wire
}

/// The nanoseconds in a `timespec`, or the most that fit.
pub fn from_timespec(wire: &[u8]) -> Option<u64> {
    let wire = wire.try_into().ok()?;
    let sec = i64::from_le_bytes(timespec::TV_SEC.read(wire));
    let nsec = u64::from_le_bytes(timespec::TV_NSEC.read(wire));
    let sec = u64::try_from(sec).ok()?;
    let ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    (nsec < 1_000_000_000).then_some(ns)
}

pub fn to_timespec(ns: u64) -> [u8; timespec::STRIDE] {
    let mut wire = [0u8; timespec::STRIDE];
    timespec::TV_SEC.write(&mut wire, (ns / 1_000_000_000).to_le_bytes());
    timespec::TV_NSEC.write(&mut wire, (ns % 1_000_000_000).to_le_bytes());
    wire
}

/// A time in whole seconds and the microseconds left after them.
pub fn to_timeval(ns: u64) -> [u8; timeval::STRIDE] {
    let mut wire = [0u8; timeval::STRIDE];
    timeval::TV_SEC.write(&mut wire, (ns / 1_000_000_000).to_le_bytes());
    timeval::TV_USEC.write(&mut wire, (ns % 1_000_000_000 / 1_000).to_le_bytes());
    wire
}

#[inline(never)]
fn clock_gettime<C: Caller>(caller: &mut C, id: u64, time_va: u64) -> Result<i64, C::Stop> {
    let Some(base) = clock_base(id) else {
        return Ok(-EINVAL);
    };
    let wire = to_timespec(base.saturating_add(caller.now()?));
    Ok(match caller.write(time_va, &wire)? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// The step of the coarse clocks in nanoseconds, as on a Linux with a thousand
/// ticks a second. Every other clock has steps of one.
const TICK: u64 = 1_000_000;

fn clock_getres<C: Caller>(caller: &mut C, id: u64, step_va: u64) -> Result<i64, C::Stop> {
    if clock_base(id).is_none() {
        return Ok(-EINVAL);
    }
    if step_va == 0 {
        return Ok(0);
    }
    let step = match u64::from(id as u32) {
        CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE => TICK,
        _ => 1,
    };
    Ok(match caller.write(step_va, &to_timespec(step))? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// The date in seconds and microseconds, then a time zone, which is always that
/// of Greenwich. A program may leave out either. The date stays written if the
/// zone cannot be.
fn gettimeofday<C: Caller>(caller: &mut C, date_va: u64, zone_va: u64) -> Result<i64, C::Stop> {
    let date = to_timeval(WALL_CLOCK_START.saturating_add(caller.now()?));
    for (va, wire) in [(date_va, &date[..]), (zone_va, &[0; timezone::STRIDE])] {
        if va != 0
            && let Err(errno) = caller.write(va, wire)?
        {
            return Ok(errno);
        }
    }
    Ok(0)
}

/// The date in seconds, also to `date_va` unless that is 0.
fn time<C: Caller>(caller: &mut C, date_va: u64) -> Result<i64, C::Stop> {
    let date = WALL_CLOCK_START.saturating_add(caller.now()?) / 1_000_000_000;
    if date_va != 0
        && let Err(errno) = caller.write(date_va, &date.to_le_bytes())?
    {
        return Ok(errno);
    }
    Ok(date as i64)
}

/// `nanosleep`, and `clock_nanosleep` on the clock that starts at `base`.
#[inline(never)]
fn sleep<C: Caller>(
    caller: &mut C,
    (base, absolute): (u64, bool),
    time_va: u64,
) -> Result<i64, C::Stop> {
    if let Some(until) = caller.until() {
        let now = caller.now()?;
        if until <= now {
            return Ok(0);
        }
        return Ok(caller.wait(Some(until)).unwrap_or(0));
    }
    let mut wire = [0u8; timespec::STRIDE];
    if let Err(errno) = caller.read(time_va, &mut wire)? {
        return Ok(errno);
    }
    let Some(time) = from_timespec(&wire) else {
        return Ok(-EINVAL);
    };
    let now = caller.now()?;
    let until = if absolute {
        time.saturating_sub(base)
    } else {
        now.saturating_add(time)
    };
    if until <= now {
        return Ok(0);
    }
    Ok(caller.wait(Some(until)).unwrap_or(0))
}

/// A futex key is local to one address space here. Even in a single
/// address space a private wake must not consume a shared wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FutexWait {
    address: u64,
    private: bool,
    bits: u32,
}

impl FutexWait {
    fn key(args: [u64; 6], command: u64) -> Self {
        Self {
            address: args[0],
            private: args[1] & FUTEX_PRIVATE_FLAG != 0,
            bits: if matches!(command, FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET) {
                args[5] as u32
            } else {
                u32::MAX
            },
        }
    }
}

/// One traversal of the thread group's waits, after validating both words
/// and any comparison. A waiter that moves keeps its mask and deadline.
pub struct Wake {
    key: FutexWait,
    wake: u32,
    move_to: u64,
    moves: u32,
    count: u32,
}

impl Wake {
    /// The shared wake of one waiter made by clear_child_tid at exit.
    pub const fn clear(address: u64) -> Self {
        Self {
            key: FutexWait {
                address,
                private: false,
                bits: u32::MAX,
            },
            wake: 1,
            move_to: 0,
            moves: 0,
            count: 0,
        }
    }

    /// Whether the caller must return zero to this waiter now.
    pub fn apply(&mut self, wait: &mut FutexWait) -> bool {
        if wait.address != self.key.address
            || wait.private != self.key.private
            || wait.bits & self.key.bits == 0
        {
            return false;
        }
        if self.wake > 0 {
            self.wake -= 1;
            self.count += 1;
            return true;
        }
        if self.moves > 0 {
            self.moves -= 1;
            self.count += 1;
            wait.address = self.move_to;
        }
        false
    }
}

/// `futex(2)` on a word shared by threads in a single group.
/// The operations that hand over a lock, and `FUTEX_WAKE_OP`, are not
/// answered: the registry has no value for them.
#[inline(never)]
fn futex<C: Caller>(caller: &mut C, args: [u64; 6]) -> Result<i64, C::Stop> {
    // The operation is an `int`.
    let op = u64::from(args[1] as u32);
    let private = op & FUTEX_PRIVATE_FLAG != 0;
    let command = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let waits = matches!(command, FUTEX_WAIT | FUTEX_WAIT_BITSET);
    let wakes = matches!(command, FUTEX_WAKE | FUTEX_WAKE_BITSET);
    let moves = matches!(command, FUTEX_REQUEUE | FUTEX_CMP_REQUEUE);
    // Of these, only a wait for some bits may name the date clock.
    if !(waits || wakes || moves) || op & FUTEX_CLOCK_REALTIME != 0 && command != FUTEX_WAIT_BITSET
    {
        return Ok(-ENOSYS);
    }
    if matches!(command, FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET) && args[5] as u32 == 0 {
        return Ok(-EINVAL);
    }
    if waits {
        return futex_wait(caller, args, command, op & FUTEX_CLOCK_REALTIME != 0);
    }
    let word = match futex_word(caller, args[0], !private || command == FUTEX_CMP_REQUEUE)? {
        Ok(word) => word,
        Err(errno) => return Ok(errno),
    };
    if moves {
        // Where the waiters would go is looked at before what the word holds.
        if let Err(errno) = futex_word(caller, args[4], !private)? {
            return Ok(errno);
        }
        if command == FUTEX_CMP_REQUEUE && word != args[5] as u32 {
            return Ok(-EAGAIN);
        }
    }
    let mut wake = Wake {
        key: FutexWait::key(args, command),
        wake: (args[2] as i32).max(i32::from(wakes)) as u32,
        move_to: args[4],
        moves: if moves {
            (args[3] as i32).max(0) as u32
        } else {
            0
        },
        count: 0,
    };
    caller.wake_futex(&mut wake);
    Ok(i64::from(wake.count))
}

/// `FUTEX_WAIT`, with a time to wait from now, and `FUTEX_WAIT_BITSET`, with
/// one on the clock it names. The time is read and checked before the word.
fn futex_wait<C: Caller>(
    caller: &mut C,
    args: [u64; 6],
    command: u64,
    date: bool,
) -> Result<i64, C::Stop> {
    // The call is made again after its wait.
    let key = FutexWait::key(args, command);
    if let Some(until) = caller.until() {
        if until <= caller.now()? {
            return Ok(-ETIMEDOUT);
        }
        return Ok(caller.wait_futex(key, Some(until)).unwrap_or(-ETIMEDOUT));
    }
    let mut time = None;
    if args[3] != 0 {
        let mut wire = [0u8; timespec::STRIDE];
        if let Err(errno) = caller.read(args[3], &mut wire)? {
            return Ok(errno);
        }
        let Some(ns) = from_timespec(&wire) else {
            return Ok(-EINVAL);
        };
        time = Some(ns);
    }
    match futex_word(caller, args[0], true)? {
        Ok(word) if word == args[2] as u32 => {}
        Ok(_) => return Ok(-EAGAIN),
        Err(errno) => return Ok(errno),
    }
    let now = caller.now()?;
    let base = if date { WALL_CLOCK_START } else { 0 };
    let until = time.map(|ns| match command {
        FUTEX_WAIT => now.saturating_add(ns),
        _ => ns.saturating_sub(base),
    });
    if until.is_some_and(|until| until <= now) {
        return Ok(-ETIMEDOUT);
    }
    Ok(caller.wait_futex(key, until).unwrap_or(-ETIMEDOUT))
}

/// The word of a futex at `va`, which has to be aligned. The word is read if
/// `read` says so, and then it has to be one the program can read: else only
/// an address of the kernel's half of the address space, on both
/// architectures, is refused.
fn futex_word<C: Caller>(caller: &mut C, va: u64, read: bool) -> Result<Result<u32, i64>, C::Stop> {
    if !va.is_multiple_of(4) {
        return Ok(Err(-EINVAL));
    }
    if !read {
        return Ok(if va >> 63 == 0 { Ok(0) } else { Err(-EFAULT) });
    }
    let mut word = [0u8; 4];
    Ok(caller
        .read(va, &mut word)?
        .map(|()| u32::from_le_bytes(word)))
}

#[cfg(test)]
mod tests {
    //! One program makes the time and identity calls at their edges. The lab
    //! runs it for both architectures, and a Linux host on its own kernel.

    use super::*;
    use crate::graft_tier0::linux_abi::common::errno::EFAULT;
    use crate::graft_tier0::linux_calls::{Calls, DATA_VA, ENDINGS, MOST_CHILDREN, Who};
    use alloc::vec::Vec;
    use core::convert::Infallible;

    #[test]
    fn fos_gmu0o_3_7_the_lab_answers_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::time_and_identity(),
                Calls::ids_and_clocks(isa),
                Calls::rights_and_limits(),
                Calls::processors(),
                Calls::random(),
                Calls::random_at_the_end(),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    /// The recorded answers are those of the kernel this runs on.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            use crate::graft_tier0::linux_calls::this_isa;

            let wrong = Calls::time_and_identity().wrong_on_this_linux("calls");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::ids_and_clocks(this_isa()).wrong_on_this_linux("ids");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::rights_and_limits().wrong_on_this_linux("limits");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::processors().wrong_on_this_linux("processors");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::random().wrong_on_this_linux("random");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::random_at_the_end().wrong_on_this_linux("random-end");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_lab_ends_a_program_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for end in ENDINGS {
                let wrong = Calls::ending(end).wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    /// The recorded codes are those that the kernel this runs on tells a parent.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_ends_a_program_as_recorded() {
        #[cfg(target_os = "linux")]
        for end in ENDINGS {
            let wrong = Calls::ending(end).wrong_on_this_linux("ending");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    /// A process with nothing but its data, on a machine that only waits.
    struct Bare {
        isa: TargetIsa,
        who: Who,
        data: Vec<u8>,
        now: u64,
        until: Option<u64>,
        settings: Settings,
        /// Those of its only child.
        child: Settings,
        processors: Processors,
    }

    const CHILD: u64 = 9;
    /// A child that ended and was not waited for.
    const ENDED: u64 = 10;
    const ONE: Processors = Processors {
        granted: 1,
        listed: 1,
    };

    impl Bare {
        fn place(&mut self, va: u64, len: usize) -> Result<&mut [u8], i64> {
            let at = va.checked_sub(DATA_VA).ok_or(-EFAULT)? as usize;
            self.data.get_mut(at..at + len).ok_or(-EFAULT)
        }
    }

    impl Program for Bare {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            self.isa
        }

        fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(self
                .place(va, into.len())
                .map(|from| into.copy_from_slice(from)))
        }

        fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(self
                .place(va, from.len())
                .map(|into| into.copy_from_slice(from)))
        }
    }

    impl Caller for Bare {
        fn ids(&self) -> Ids {
            let Who {
                pid,
                ppid,
                uid,
                gid,
                ..
            } = self.who;
            Ids {
                pid,
                ppid,
                uid,
                gid,
            }
        }

        fn built(&self) -> Built {
            Built {
                stack: 0x2_0000,
                processes: 6,
            }
        }

        fn settings(&mut self, pid: u32) -> Option<&mut Settings> {
            match u64::from(pid) {
                CHILD => Some(&mut self.child),
                pid => (pid == self.who.pid).then_some(&mut self.settings),
            }
        }

        fn thread_by_tid(&mut self, tid: u32) -> Option<Thread> {
            self.settings(tid).map(|of| of.thread)
        }

        fn wait_futex(&mut self, _: FutexWait, until: Option<u64>) -> Option<i64> {
            self.wait(until)
        }

        fn wake_futex(&mut self, _: &mut Wake) {}

        fn is_process(&self, pid: u32) -> bool {
            [self.who.pid, CHILD, ENDED].contains(&u64::from(pid))
        }

        fn processors(&mut self) -> Result<Processors, Infallible> {
            Ok(self.processors)
        }

        fn now(&mut self) -> Result<u64, Infallible> {
            Ok(self.now)
        }

        fn usage(&mut self) -> Result<Usage, Infallible> {
            Ok(Usage::default())
        }

        fn until(&self) -> Option<u64> {
            self.until
        }

        fn wait(&mut self, until: Option<u64>) -> Option<i64> {
            self.now = until?;
            None
        }

        /// Numbers that anyone can guess, none of them like the one before it.
        fn random(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
            for (byte, number) in bytes.iter_mut().zip((0..=u8::MAX).cycle()) {
                *byte = number;
            }
            Ok(())
        }
    }

    /// In the lab and in the guest a process has one number as its user and as
    /// its group, so only here can an answer be the wrong one of the two.
    #[test]
    fn fos_gmu0o_3_7_each_id_is_its_own() {
        let who = Who {
            pid: 7,
            ppid: 3,
            uid: 1000,
            gid: 1001,
            children: [0; MOST_CHILDREN],
        };
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::time_and_identity(),
                Calls::ids_and_clocks(isa),
                Calls::rights_and_limits(),
                Calls::random(),
            ] {
                let mut bare = Bare {
                    isa,
                    who,
                    data: calls.data(DATA_VA),
                    now: 5,
                    until: None,
                    settings: Settings::new(16),
                    child: Settings::new(16),
                    processors: ONE,
                };
                let mut answers = Vec::new();
                for row in calls.rows() {
                    let args = row.args(DATA_VA, who, &answers);
                    let Ok(answer) = answer(&mut bare, row.call, args);
                    answers.push(answer.expect("a call of this group"));
                }
                let left = (DATA_VA, &bare.data[..]);
                let wrong = calls.wrong(&answers, left, who, isa, Some(RELEASE));
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
                // The embedding answers every other call.
                let Ok(other) = answer(&mut bare, Syscall::Write, [1, DATA_VA, 1, 0, 0, 0]);
                assert_eq!(other, None);
            }
        }
    }

    /// What depends on the machine, so that the rows leave it out: the date in
    /// its older forms, the step of the coarse clocks, and a list of groups.
    #[test]
    fn fos_pi7oj_the_date_the_coarse_clocks_and_no_groups() {
        const DATE: u64 = DATA_VA + 8;
        const ZONE: u64 = DATA_VA + 32;
        const NOWHERE: u64 = 8;
        let mut bare = Bare {
            isa: TargetIsa::X86_64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: Vec::from([0xA5; 48]),
            now: 2_000_345_678,
            until: None,
            settings: Settings::new(16),
            child: Settings::new(16),
            processors: ONE,
        };
        let seconds = 1_766_000_002u64;
        let ask = |bare: &mut Bare, call, args: [u64; 2]| {
            bare.data.fill(0xA5);
            let Ok(answer) = answer(bare, call, [args[0], args[1], 0, 0, 0, 0]);
            let words = bare.data.as_chunks().0.iter().copied();
            let words: Vec<u64> = words.map(u64::from_le_bytes).collect();
            (answer, words)
        };
        let old = u64::from_le_bytes([0xA5; 8]);
        // In microseconds, with the rest cut off.
        let date = [old, seconds, 345, old];
        let get = Syscall::Gettimeofday;
        let whole = [&date[..], &[0, old]].concat();
        assert_eq!(ask(&mut bare, get, [DATE, ZONE]), (Some(0), whole));
        let no_zone = [&date[..], &[old; 2]].concat();
        assert_eq!(ask(&mut bare, get, [DATE, 0]), (Some(0), no_zone.clone()));
        // The date is written before the zone turns out to be nowhere.
        let answer = ask(&mut bare, get, [DATE, NOWHERE]);
        assert_eq!(answer, (Some(-EFAULT), no_zone));

        let get = Syscall::Time;
        let now = Some(seconds as i64);
        assert_eq!(ask(&mut bare, get, [0, 0]), (now, [old; 6].to_vec()));
        let words = [old, seconds, old, old, old, old].to_vec();
        assert_eq!(ask(&mut bare, get, [DATE, 0]), (now, words));

        for clock in [CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE] {
            let words = [old, 0, 1_000_000, old, old, old].to_vec();
            let answer = ask(&mut bare, Syscall::ClockGetres, [clock, DATE]);
            assert_eq!(answer, (Some(0), words));
        }

        for size in [0, 1, i32::MAX as u64, 1 << 32] {
            let answer = ask(&mut bare, Syscall::Getgroups, [size, NOWHERE]);
            assert_eq!(answer, (Some(0), [old; 6].to_vec()));
        }
    }

    /// What the rows leave out because each machine has its own: how high the
    /// other limits are, and what a process can do to its child.
    #[test]
    fn fos_pi7oj_the_limits_of_the_machine_and_of_a_child() {
        const NEW: u64 = DATA_VA;
        const OLD: u64 = DATA_VA + 16;
        let mut bare = Bare {
            isa: TargetIsa::Aarch64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: Vec::from([0; 32]),
            now: 0,
            until: None,
            settings: Settings::new(16),
            child: Settings::new(16),
            processors: ONE,
        };
        let words = |bare: &Bare| {
            let words = bare.data.as_chunks().0.iter().copied();
            words.map(u64::from_le_bytes).collect::<Vec<_>>()
        };
        // The answer, and the limit there was before, as soft and hard.
        let set = |bare: &mut Bare, pid, resource, (soft, hard): (u64, u64)| {
            bare.data[..8].copy_from_slice(&soft.to_le_bytes());
            bare.data[8..16].copy_from_slice(&hard.to_le_bytes());
            bare.data[16..].fill(0);
            let args = [pid, resource, NEW, OLD, 0, 0];
            let Ok(answer) = answer(bare, Syscall::Prlimit64, args);
            (answer.unwrap(), words(bare)[2..].to_vec())
        };

        let stack = bare.built().stack;
        let all = UNLIMITED;
        let fixed = [
            all, all, all, stack, 0, all, 6, 0, 0, all, all, 0, 0, 0, 0, all,
        ];
        for (resource, most) in (0u64..).zip(fixed) {
            // The three that are kept to, and so can be lowered.
            if [RLIMIT_CORE, RLIMIT_NOFILE, RLIMIT_SIGPENDING].contains(&resource) {
                continue;
            }
            let before = Vec::from([most; 2]);
            // As it is, it can be set. Nothing here would keep to a lower one,
            // so a program that asks for that is told.
            let kept = set(&mut bare, 0, resource, (most, most));
            assert_eq!(kept, (0, before), "{resource}");
            for lower in [(0, most), (0, 0)] {
                let want = if most == 0 { 0 } else { -EPERM };
                assert_eq!(set(&mut bare, 0, resource, lower).0, want, "{resource}");
            }
        }
        assert_eq!(bare.settings, Settings::new(16));

        // A child has limits of its own, and its own list of locks.
        let files = RLIMIT_NOFILE;
        assert_eq!(set(&mut bare, CHILD, files, (3, 5)), (0, [16, 16].to_vec()));
        assert_eq!(set(&mut bare, CHILD, files, (4, 4)), (0, [3, 5].to_vec()));
        assert_eq!(set(&mut bare, 7, files, (9, 16)), (0, [16, 16].to_vec()));
        let (waiting, most) = (RLIMIT_SIGPENDING, [MOST_WAITING; 2].to_vec());
        assert_eq!(set(&mut bare, CHILD, waiting, (1, 5)), (0, most.clone()));
        assert_eq!(set(&mut bare, CHILD, waiting, (2, 5)), (0, [1, 5].to_vec()));
        assert_eq!(set(&mut bare, 7, waiting, (3, 64)), (0, most));
        let Ok(told) = answer(&mut bare, Syscall::SetRobustList, [40, 24, 0, 0, 0, 0]);
        assert_eq!(told, Some(0));
        for (pid, head) in [(0, 40), (7, 40), (CHILD, 0)] {
            let args = [pid, NEW, OLD, 0, 0, 0];
            let Ok(got) = answer(&mut bare, Syscall::GetRobustList, args);
            assert_eq!((got, words(&bare)[0], words(&bare)[2]), (Some(0), head, 24));
        }

        // A new process, or another program, keeps the limits and no locks.
        let of = bare.settings;
        assert_eq!((of.files.soft, of.thread.locks_held), (9, 40));
        let new = Settings {
            thread: Thread::LEADER,
            ..of
        };
        assert_eq!(of.anew(), new);
    }

    /// The set has a bit for each processor of the grant and words for all that there
    /// are, on machines of any size. The rows cannot say so of the one they run on.
    #[test]
    fn fos_9xdjs_2_affinity_is_the_grant() {
        const SET: u64 = DATA_VA;
        const ALL: u64 = u64::MAX;
        let mut bare = Bare {
            isa: TargetIsa::Aarch64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: Vec::new(),
            now: 0,
            until: None,
            settings: Settings::new(16),
            child: Settings::new(16),
            processors: ONE,
        };
        for (granted, listed, set) in [
            (1, 1, &[1][..]),
            (2, 5, &[3]),
            (4, 5, &[15]),
            (63, 64, &[ALL >> 1]),
            (64, 64, &[ALL]),
            (64, 65, &[ALL, 0]),
            (65, 65, &[ALL, 1]),
            // Never fewer words than the grant needs.
            (66, 1, &[ALL, 3]),
            (1, 129, &[1, 0, 0]),
        ] {
            bare.processors = Processors { granted, listed };
            let len = 8 * set.len() as u64;
            let mut ask = |pid, size, to, room: usize| {
                bare.data = Vec::from([0xA5; 40][..room].as_ref());
                let args = [pid, size, to, 0, 0, 0];
                let Ok(answer) = answer(&mut bare, Syscall::SchedGetaffinity, args);
                (answer.unwrap(), bare.data.clone())
            };
            let mut wrote: Vec<_> = set.iter().flat_map(|word| word.to_le_bytes()).collect();
            wrote.resize(40, 0xA5);
            // Of itself, of a child, and of one that nobody has waited for yet.
            for pid in [0, 7, CHILD, ENDED, 1 << 32] {
                for size in [len, 128, 1 << 32 | len] {
                    let asked = ask(pid, size, SET, 40);
                    assert_eq!(asked, (len as i64, wrote.clone()), "{granted} of {listed}");
                }
            }
            for (pid, size, to, errno) in [
                (0, len - 8, SET, EINVAL),
                (0, len + 4, SET, EINVAL),
                (8, 0, 8, EINVAL),
                (8, 128, 8, ESRCH),
                (ALL, 128, SET, ESRCH),
                (0, 128, 8, EFAULT),
                (0, 128, ALL, EFAULT),
            ] {
                let asked = ask(pid, size, to, 40);
                assert_eq!(
                    asked,
                    (-errno, Vec::from([0xA5; 40])),
                    "{granted} of {listed}"
                );
            }
            // The room ends within the set.
            assert_eq!(ask(0, 128, SET, len as usize - 1).0, -EFAULT);
        }
    }

    #[test]
    fn audit_sleep_wakeup_skips_re_reading_timespec_and_sibling_tid_queries_work() {
        // 1. After waking from a nanosleep (`until` set), sleep() must not re-read `time_va`
        //    even if the user pointer is now unmapped (0 / EFAULT).
        let mut bare = Bare {
            isa: TargetIsa::X86_64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: Vec::from([0u8; 64]),
            now: 600,
            until: Some(1_000),
            settings: Settings::new(16),
            child: Settings::new(16),
            processors: ONE,
        };
        let Ok(slept) = answer(&mut bare, Syscall::Nanosleep, [8, 0, 0, 0, 0, 0]);
        assert_eq!((slept, bare.now), (Some(0), 1_000));

        // 2. sched_getaffinity and capget must accept a live sibling TID even when it is
        //    not a process leader (`is_process(tid) == false`, `thread_by_tid(tid).is_some()`).
        struct SiblingCaller(Bare);
        impl Program for SiblingCaller {
            type Stop = Infallible;
            fn isa(&self) -> TargetIsa {
                self.0.isa()
            }
            fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
                self.0.read(va, into)
            }
            fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
                self.0.write(va, from)
            }
        }
        impl Caller for SiblingCaller {
            fn ids(&self) -> Ids {
                self.0.ids()
            }
            fn built(&self) -> Built {
                self.0.built()
            }
            fn settings(&mut self, pid: u32) -> Option<&mut Settings> {
                self.0.settings(pid)
            }
            fn thread_by_tid(&mut self, tid: u32) -> Option<Thread> {
                if tid == 99 {
                    Some(self.0.settings.thread)
                } else {
                    self.0.thread_by_tid(tid)
                }
            }
            fn wait_futex(&mut self, wait: FutexWait, until: Option<u64>) -> Option<i64> {
                self.0.wait_futex(wait, until)
            }
            fn wake_futex(&mut self, wake: &mut Wake) {
                self.0.wake_futex(wake);
            }
            fn is_process(&self, pid: u32) -> bool {
                self.0.is_process(pid)
            }
            fn processors(&mut self) -> Result<Processors, Infallible> {
                self.0.processors()
            }
            fn now(&mut self) -> Result<u64, Infallible> {
                self.0.now()
            }
            fn usage(&mut self) -> Result<Usage, Infallible> {
                self.0.usage()
            }
            fn until(&self) -> Option<u64> {
                self.0.until()
            }
            fn wait(&mut self, until: Option<u64>) -> Option<i64> {
                self.0.wait(until)
            }
            fn random(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
                self.0.random(bytes)
            }
        }

        let mut sib = SiblingCaller(bare);
        let Ok(aff) = answer(
            &mut sib,
            Syscall::SchedGetaffinity,
            [99, 8, DATA_VA, 0, 0, 0],
        );
        assert_eq!(aff, Some(8));

        // Write a v3 cap header targeting sibling TID 99 at DATA_VA and a data buffer at DATA_VA + 16.
        let mut hdr = [0u8; cap_header::STRIDE];
        cap_header::VERSION.write(&mut hdr, (_LINUX_CAPABILITY_VERSION_3 as u32).to_le_bytes());
        cap_header::PID.write(&mut hdr, 99i32.to_le_bytes());
        sib.0.data[..hdr.len()].copy_from_slice(&hdr);
        let Ok(cap) = answer(
            &mut sib,
            Syscall::Capget,
            [DATA_VA, DATA_VA + 16, 0, 0, 0, 0],
        );
        assert_eq!(cap, Some(0));
    }

    /// A wait that was interrupted ends when it would have ended, not later.
    #[test]
    fn fos_gmu0o_3_7_a_call_made_again_waits_no_longer() {
        let mut bare = Bare {
            isa: TargetIsa::X86_64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: to_timespec(1_000).to_vec(),
            now: 600,
            until: Some(1_000),
            settings: Settings::new(16),
            child: Settings::new(16),
            processors: ONE,
        };
        let Ok(slept) = answer(&mut bare, Syscall::Nanosleep, [DATA_VA, 0, 0, 0, 0, 0]);
        assert_eq!((slept, bare.now), (Some(0), 1_000));
        bare.until = None;
        let Ok(slept) = answer(&mut bare, Syscall::Nanosleep, [DATA_VA, 0, 0, 0, 0, 0]);
        assert_eq!((slept, bare.now), (Some(0), 2_000));
    }

    /// What Linux 6.12.121 answered on both architectures, asked from outside
    /// by a process with one thread whose word held 7, for the operations that
    /// are answered here (`fos-pi7oj`). Where Linux answered after its word
    /// had changed, a row here asks what that answer shows.
    #[test]
    fn fos_pi7oj_futex_answers_as_linux_does() {
        const WORD: u64 = DATA_VA;
        const SOON: u64 = DATA_VA + 16;
        const ZERO: u64 = DATA_VA + 32;
        const BAD_NS: u64 = DATA_VA + 48;
        const BELOW: u64 = DATA_VA + 64;
        const NOWHERE: u64 = 8;
        const PRIVATE: u64 = FUTEX_PRIVATE_FLAG;
        const DATE: u64 = FUTEX_CLOCK_REALTIME;
        let mut data = alloc::vec![0u8; 80];
        data[..4].copy_from_slice(&7u32.to_le_bytes());
        data[16..32].copy_from_slice(&to_timespec(2_000_000));
        data[56..64].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        data[64..72].copy_from_slice(&(-1i64).to_le_bytes());
        let (wait, wake) = (FUTEX_WAIT, FUTEX_WAKE);
        let (bits, wake_bits) = (FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET);
        let (requeue, compare) = (FUTEX_REQUEUE, FUTEX_CMP_REQUEUE);
        let mut cases = alloc::vec![
            ([WORD, wait, 8, 0, 0, 0], -EAGAIN),
            ([WORD, wait, 7, SOON, 0, 0], -ETIMEDOUT),
            ([WORD, wait, 7, ZERO, 0, 0], -ETIMEDOUT),
            ([WORD, wait, 7, BAD_NS, 0, 0], -EINVAL),
            ([WORD, wait, 7, BELOW, 0, 0], -EINVAL),
            ([WORD, wait, 8, BAD_NS, 0, 0], -EINVAL),
            ([WORD, wait, 7, NOWHERE, 0, 0], -EFAULT),
            ([WORD, wait, 8, NOWHERE, 0, 0], -EFAULT),
            ([WORD + 1, wait, 7, SOON, 0, 0], -EINVAL),
            ([NOWHERE, wait, 7, SOON, 0, 0], -EFAULT),
            ([0, wait, 7, SOON, 0, 0], -EFAULT),
            ([9, wait, 7, SOON, 0, 0], -EINVAL),
            ([WORD, wait, 1 << 32 | 7, SOON, 0, 0], -ETIMEDOUT),
            ([WORD, wait | PRIVATE, 7, SOON, 0, 0], -ETIMEDOUT),
            ([WORD, wait | PRIVATE, 8, SOON, 0, 0], -EAGAIN),
            ([WORD, wake | PRIVATE, 1, 0, 0, 0], 0),
            ([WORD, wake, 1, 0, 0, 0], 0),
            ([WORD, wake, 0, 0, 0, 0], 0),
            ([WORD, wake, u64::MAX, 0, 0, 0], 0),
            ([WORD + 2, wake, 1, 0, 0, 0], -EINVAL),
            ([NOWHERE, wake, 1, 0, 0, 0], -EFAULT),
            ([0, wake, 1, 0, 0, 0], -EFAULT),
            ([NOWHERE, wake | PRIVATE, 1, 0, 0, 0], 0),
            ([WORD + 1, wake | PRIVATE, 1, 0, 0, 0], -EINVAL),
            ([1 << 63, wake | PRIVATE, 1, 0, 0, 0], -EFAULT),
            ([WORD, bits, 8, ZERO, 0, 1], -EAGAIN),
            ([WORD, bits, 7, ZERO, 0, 0], -EINVAL),
            ([WORD, bits, 8, ZERO, 0, 0], -EINVAL),
            ([WORD, wake_bits, 1, 0, 0, 0], -EINVAL),
            ([WORD, wake_bits, 1, 0, 0, 1], 0),
            ([WORD, requeue, 1, 1, WORD + 4, 0], 0),
            ([WORD, requeue | PRIVATE, 1, 0, WORD + 4, 0], 0),
            ([WORD, compare, 1, 1, WORD + 4, 8], -EAGAIN),
            ([WORD, compare, 1, 1, WORD + 5, 7], -EINVAL),
            ([WORD, compare, 1, 1, NOWHERE, 7], -EFAULT),
            // The operation is an `int`.
            ([WORD, 1 << 32, 8, ZERO, 0, 0], -EAGAIN),
        ];
        for flags in [DATE, DATE | PRIVATE] {
            cases.push(([WORD, wait | flags, 7, SOON, 0, 0], -ENOSYS));
            cases.push(([WORD, wait | flags, 8, SOON, 0, 0], -ENOSYS));
            cases.push(([WORD, wake | flags, 1, 0, 0, 0], -ENOSYS));
        }
        // `FUTEX_FD`, which is gone, and those that no Linux has.
        for op in [
            2,
            14,
            15,
            16,
            17,
            18,
            19,
            20,
            0x4d,
            0x7f,
            0x1000,
            0x8000_0000,
        ] {
            cases.push(([WORD, op, 1, 0, WORD + 4, 0], -ENOSYS));
        }
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut bare = Bare {
                isa,
                who: Who {
                    pid: 7,
                    ppid: 3,
                    uid: 1000,
                    gid: 1000,
                    children: [0; MOST_CHILDREN],
                },
                data: data.clone(),
                now: 600,
                until: None,
                settings: Settings::new(16),
                child: Settings::new(16),
                processors: ONE,
            };
            for (args, want) in &cases {
                let Ok(got) = answer(&mut bare, Syscall::Futex, *args);
                assert_eq!(got, Some(*want), "{isa:?} futex{args:x?}");
            }
            // Nothing could ever end this wait: no other thread shares the
            // word, and no signal comes.
            let Ok(got) = answer(&mut bare, Syscall::Futex, [WORD, wait, 7, 0, 0, 0]);
            assert_eq!(got, Some(-ETIMEDOUT));
            // Made again after its wait, a wait looks only at the time.
            bare.until = Some(bare.now + 5);
            let Ok(got) = answer(&mut bare, Syscall::Futex, [WORD, wait, 8, 0, 0, 0]);
            assert_eq!(
                (got, bare.until.map(|until| until == bare.now)),
                (Some(-ETIMEDOUT), Some(true))
            );
        }
    }

    /// Every answer, and everything the calls leave in memory, can fail the check.
    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer() {
        // No call wrote anything: a name, all of its bytes, a release, a nap and a
        // date are missing.
        Calls::time_and_identity().assert_each_mistake_shows(5);
        Calls::ids_and_clocks(TargetIsa::X86_64).assert_each_mistake_shows(0);
        Calls::rights_and_limits().assert_each_mistake_shows(0);
        Calls::processors().assert_each_mistake_shows(0);
        Calls::random().assert_each_mistake_shows(0);
        Calls::random_at_the_end().assert_each_mistake_shows(0);
    }
}
