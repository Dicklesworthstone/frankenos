//! `GFT.03 G1` (`fos-lu7j1`: `fos-kbxa`, `fos-6nzp`, `fos-8sgz`, `fos-onbj`,
//! `fos-tak1`, `fos-m9w0`, `fos-pi9y`, `fos-0wt7`, `fos-5tj1`):
//! Clean-Room Tier 0 Linux System-Call Personality (`§14.1–§14.8`, `§32.7`,
//! `registries/linux_abi.toml`, `FOS-INV-10`, `FOS-INV-12`, `FOS-INV-14`, `FOS-INV-16`).
//!
//! All syscall numbers derive strictly from the clean-room probed registry
//! (`registries/linux_abi.toml` / `registries/linux_abi_observations.json`) and
//! published POSIX/System V ABI contracts. Zero Linux kernel source is referenced.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use self::file_calls::{FifoEnd, Found, Kind, Opening, Sealed, Step};
use self::linux_abi::common::access_mode::{R_OK, W_OK, X_OK};
use self::linux_abi::common::errno::ENXIO;
use self::linux_abi::common::file_type::{S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK};
use self::linux_abi::common::fs_magic::{PIPEFS_MAGIC, TMPFS_MAGIC};
use self::linux_abi::common::seal::F_SEAL_SEAL;
use self::linux_abi::common::st_flag::ST_NOATIME;
use self::lock_calls::{Lock, Locks, Opened, Owner};
use self::memory_calls::{Access, Heap};
use self::name_calls::{
    At, Change, End, Entry, FileSystem, How, LONGEST_PATH, Lacks, NewNode, Next, OF_A_LINK, There,
    Through,
};
use self::signal_calls::{
    Addressee, Peer, Registers, Signalled, Signals, ZoneSignals, signals_broken_pipe,
};
use self::stat_calls::{About, FileTimes, Holds, Moment};
use self::wait_calls::{Event, Key, Made, READS, Sets, WRITES, Waited};
use crate::Budget;
use crate::cx::LabelSet;
use crate::elf_loader::{
    DEFAULT_PIE_LOAD_BIAS, ElfError, LoaderResourceLedger, PF_R, PF_W, PF_X, ProgramStart,
    TargetIsa, TlsThreadRuntime, build_initial_stack, load_static_elf64, release_staged_elf,
};
use crate::gateway::Personality;
use crate::vfs::{NodeKey, NodeKind, PosixCred, VFS_FILE_MAX_BYTES, VfsError, VfsNode, VfsRuntime};
use crate::zone::{
    ChildZoneSpec, NetworkCapKind, ZoneCapGrant, ZoneError, ZoneId, ZoneManager, ZoneRole,
};
use core::convert::Infallible;
use core::ops::Range;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{CollectionError, FallibleVec};
use fos_nucleus_object::Rights;

/// Linux ABI tables generated from `registries/linux_abi.toml` (GOV.07, plan §32.7). Every
/// number and flag Tier 0 consumes comes from here; none is written in this file.
pub mod linux_abi;

pub mod calls;
pub mod console;
pub mod datagram_calls;
pub mod file_calls;
pub mod lock_calls;
pub mod memory_calls;
pub mod name_calls;
pub mod process_calls;
pub mod signal_calls;
pub mod socket_pairs;
pub mod stat_calls;
pub mod stream_calls;
pub mod wait_calls;

#[cfg(any(test, feature = "linux-calls"))]
pub mod linux_calls;

/// In place of a directory: the working directory.
pub use linux_abi::common::dirfd::AT_FDCWD;
/// errno magnitudes; syscalls return `-errno`.
pub use linux_abi::common::errno::{
    EACCES, EAGAIN, EBADF, ECHILD, EEXIST, EFAULT, EFBIG, EINTR, EINVAL, EISDIR, ELOOP, EMFILE,
    ENAMETOOLONG, ENOENT, ENOLCK, ENOMEM, ENOSYS, ENOTDIR, ENOTEMPTY, ENOTTY, EPERM, EPIPE, ERANGE,
    ESPIPE,
};
/// TTY ioctl requests.
pub use linux_abi::common::ioctl::{TCGETS as IOCTL_TCGETS, TIOCGWINSZ as IOCTL_TIOCGWINSZ};
/// `openat(2)` flags.
pub use linux_abi::common::open::{
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC,
    O_WRONLY,
};
/// poll and epoll readiness bits.
pub use linux_abi::common::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
/// `lseek(2)` whence values.
pub use linux_abi::common::seek::{SEEK_CUR, SEEK_END, SEEK_SET};

/// Fixed sealed native gateway address shared by both personas (`fos-pi9y`).
pub const SEALED_GATEWAY_ADDR: u64 = 0x0000_7FFF_F000_0000;

/// Compact simulated anonymous page payload size (`fos-onbj`).
pub const ANON_PAGE_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraftError {
    OutOfMemory,
    Errno(i64),
    InvalidProcess,
    InvalidOfd,
    GatewayDenied,
    InvariantViolation(&'static str),
}

/// Process personality distinguishing Pure Linux zones from authorized Hybrid processes (`fos-pi9y`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessPersona {
    PureLinux,
    Hybrid,
}

/// The registered call set. A new registry row adds a variant every match here must handle.
pub use linux_abi::Syscall as Tier0Call;

/// Map `(TargetIsa, syscall_nr)` through the ISA's generated table (clean-room §32.7).
pub fn decode_probed_syscall(isa: TargetIsa, nr: u64) -> Option<Tier0Call> {
    match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::lookup(nr),
        TargetIsa::Aarch64 => linux_abi::aarch64::lookup(nr),
    }
}

/// Append-only record of something that a program asked for, that Linux does and
/// this does not (`fos-kbxa`, `§14.8` and `§14.12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedCallGapRecord {
    pub pid: u64,
    pub isa: TargetIsa,
    pub syscall_nr: u64,
    /// This call is answered in general, but not what its arguments ask for.
    pub in_part: bool,
    /// What the program was told: `-ENOSYS`, unless the call is one `in_part`.
    pub returned_errno: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfdKind {
    PipeRead { pipe_id: u64 },
    PipeWrite { pipe_id: u64 },
    RegularFile { file_id: u64 },
    ConsoleTty(console::Console),
    EpollInstance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraftOfd {
    pub ofd_id: u64,
    pub ofd_gen: u64,
    pub kind: OfdKind,
    pub ref_count: u32,
}

struct PipeChannel {
    pipe_id: u64,
    writers_open: u32,
    readers_open: u32,
    queue: PipeQueue,
}

/// Both kinds of lab pipe pay for their bytes with the queue slot. Only
/// the prefix up to `len` has been published. A failed copy into the
/// private tail cannot change any byte that a reader can see.
struct PipeQueue {
    buf: [u8; file_calls::PIPE_CAPACITY],
    len: usize,
}

impl PipeQueue {
    fn new() -> Self {
        Self {
            buf: [0; file_calls::PIPE_CAPACITY],
            len: 0,
        }
    }

    fn has_room(&self) -> bool {
        self.buf.len() - self.len >= file_calls::PIPE_ATOMIC
    }

    /// Return the number of bytes and the news for the opposite end.
    /// Count an entire writev before deciding whether any of it fits.
    fn transfer(
        &mut self,
        way: file_calls::Way,
        peer: bool,
        want: usize,
        copy: impl FnOnce(&mut [u8]) -> Result<(), i64>,
    ) -> Result<(usize, u32), i64> {
        if want == 0 {
            return Ok((0, 0));
        }
        match way {
            file_calls::Way::Write => {
                if !peer {
                    return Err(EPIPE);
                }
                let room = self.buf.len() - self.len;
                if room == 0 || (want <= file_calls::PIPE_ATOMIC && want > room) {
                    return Err(EAGAIN);
                }
                let take = want.min(room);
                copy(&mut self.buf[self.len..self.len + take])?;
                self.len += take;
                Ok((take, READS))
            }
            file_calls::Way::Read => {
                if self.len == 0 {
                    return if peer { Err(EAGAIN) } else { Ok((0, 0)) };
                }
                let had_room = self.has_room();
                let take = want.min(self.len);
                copy(&mut self.buf[..take])?;
                self.buf.copy_within(take..self.len, 0);
                self.len -= take;
                let woke = !had_room && self.has_room();
                Ok((take, if woke { WRITES } else { 0 }))
            }
        }
    }

    fn parts(
        &mut self,
        way: file_calls::Way,
        peer: bool,
        mem: &mut UserAddressSpace,
        parts: &[file_calls::Part],
    ) -> Result<(usize, u32), i64> {
        let want = parts
            .iter()
            .map(|p| p.1 as usize)
            .fold(0, usize::saturating_add);
        self.transfer(way, peer, want, |bytes| {
            let mut done = 0;
            for &(va, len) in parts {
                let take = (len as usize).min(bytes.len() - done);
                if take == 0 {
                    continue;
                }
                let piece = &mut bytes[done..done + take];
                match way {
                    file_calls::Way::Write => mem.read_bytes(va, piece),
                    file_calls::Way::Read => mem
                        .check_writable(va, take)
                        .and_then(|()| mem.write_bytes(va, piece)),
                }
                .map_err(|_| EFAULT)?;
                done += take;
                if done == bytes.len() {
                    return Ok(());
                }
            }
            Err(EFAULT)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FdSlot {
    pid: u64,
    fd: i32,
    ofd_id: u64,
    ofd_gen: u64,
    cloexec: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AnonPage {
    pid: u64,
    va_page: u64,
    bytes: [u8; ANON_PAGE_BYTES],
    discarded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleTermios {
    pub c_lflag: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleWinsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleIoctlReply {
    Termios(ConsoleTermios),
    Winsize(ConsoleWinsize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcState {
    Running,
    Zombie(i32),
    Reaped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraftProcess {
    pub pid: u64,
    pub ppid: u64,
    pub isa: TargetIsa,
    pub persona: ProcessPersona,
    pub uid: u32,
    pub gid: u32,
    pub image_id: u64,
    pub state: ProcState,
    pub pc: u64,
    pub sp: u64,
    pub signals: Signals,
    pub settings: calls::Settings,
    pub usage: process_calls::Usage,
}

/// How many descriptors a program that the lab runs may have.
const LAB_DESCRIPTORS: u64 = 256;
/// The user and the group that every program runs as, as in the guest.
const PROGRAM_ID: u32 = 1000;

/// A lab process for [`calls::answer`] and [`process_calls::wait4`], with its
/// memory where the caller has it.
struct LabCaller<'a> {
    process: GraftProcess,
    graft: &'a mut GraftTier0Runtime,
    mem: Option<&'a mut UserAddressSpace>,
}

impl calls::Program for LabCaller<'_> {
    type Stop = core::convert::Infallible;

    fn isa(&self) -> TargetIsa {
        self.process.isa
    }

    fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Self::Stop> {
        let mem = self.mem.as_ref().ok_or(-EFAULT);
        Ok(mem.and_then(|mem| mem.read_bytes(va, into).map_err(|_| -EFAULT)))
    }

    fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Self::Stop> {
        let mem = self.mem.as_mut().ok_or(-EFAULT);
        Ok(mem.and_then(|mem| mem.write_bytes(va, from).map_err(|_| -EFAULT)))
    }
}

impl calls::Caller for LabCaller<'_> {
    fn ids(&self) -> calls::Ids {
        calls::Ids {
            pid: self.process.pid,
            ppid: self.process.ppid,
            uid: self.process.uid,
            gid: self.process.gid,
        }
    }

    /// The lab has no limit of its own on processes.
    fn built(&self) -> calls::Built {
        calls::Built {
            stack: DEFAULT_ZONE_STACK_PAGES * USER_PAGE_SIZE,
            processes: calls::UNLIMITED,
        }
    }

    fn settings(&mut self, pid: u32) -> Option<&mut calls::Settings> {
        let runs = |of: &GraftProcess| of.pid == u64::from(pid) && of.state == ProcState::Running;
        let procs = &mut self.graft.procs;
        let at = procs.as_slice().iter().position(runs)?;
        procs.get_mut(at).map(|of| &mut of.settings)
    }

    fn thread_by_tid(&mut self, tid: u32) -> Option<process_calls::Thread> {
        let running = self
            .graft
            .procs
            .as_slice()
            .iter()
            .filter(|p| p.state == ProcState::Running)
            .map(|p| (p.pid, p.settings.thread));
        let parked = self
            .graft
            .siblings
            .as_slice()
            .iter()
            .map(|of| (of.pid, of.thread));
        running
            .chain(parked)
            .find_map(|(pid, task)| (task.tid(pid) == u64::from(tid)).then_some(task))
    }

    fn wait_futex(&mut self, key: calls::FutexWait, until: Option<u64>) -> Option<i64> {
        if self.graft.has_sibling(self.process.pid) {
            self.graft.delay = Some(LabDelay::Futex(key, until));
            return Some(0);
        }
        self.wait(until)
    }

    fn wake_futex(&mut self, wake: &mut calls::Wake) {
        self.graft.wake(self.process.pid, wake);
    }

    fn is_process(&self, pid: u32) -> bool {
        self.peers().any(|peer| peer.pid == u64::from(pid))
    }

    /// The lab runs every program on one processor.
    fn processors(&mut self) -> Result<calls::Processors, Self::Stop> {
        Ok(calls::Processors {
            granted: 1,
            listed: 1,
        })
    }

    fn now(&mut self) -> Result<u64, Self::Stop> {
        Ok(self.graft.now_ns())
    }

    fn usage(&mut self) -> Result<process_calls::Usage, Self::Stop> {
        Ok(self.process.usage)
    }

    fn until(&self) -> Option<u64> {
        None
    }

    /// Another runnable thread takes its turn before advancing virtual time.
    fn wait(&mut self, until: Option<u64>) -> Option<i64> {
        if self.graft.has_sibling(self.process.pid) {
            self.graft.delay = Some(LabDelay::Sleep(until));
            return Some(0);
        }
        let broken_off = self.graft.passes(self.process.pid, until)?;
        broken_off.then_some(-EINTR)
    }

    /// The next bytes of a sequence that is the same in every run of the lab, so
    /// that a run can be repeated. Nobody may use them for a secret.
    fn random(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        for byte in bytes {
            // One step of a xorshift generator (Marsaglia, 2003), never at zero.
            let mut next = self.graft.dice;
            next ^= next << 13;
            next ^= next >> 7;
            next ^= next << 17;
            self.graft.dice = next;
            *byte = (next >> 32) as u8;
        }
        Ok(())
    }
}

impl process_calls::Parent for LabCaller<'_> {
    /// Nothing in the lab changes its group, so all are in the group of the
    /// process that was started from outside.
    fn group(&self) -> u64 {
        let mut leader = self.process;
        while let Some(parent) = self
            .graft
            .procs
            .as_slice()
            .iter()
            .find(|process| process.pid == leader.ppid)
        {
            leader = *parent;
        }
        leader.pid
    }

    fn children(&self) -> impl Iterator<Item = process_calls::Child> {
        let group = process_calls::Parent::group(self);
        let children = self.graft.procs.as_slice().iter();
        children
            .filter(|child| child.ppid == self.process.pid && child.state != ProcState::Reaped)
            .map(move |child| process_calls::Child {
                pid: child.pid,
                group,
                ended: match child.state {
                    ProcState::Zombie(code) => Some(process_calls::ended_with(code as u8)),
                    _ => None,
                },
            })
    }

    fn reap(&mut self, pid: u64) -> Option<process_calls::CpuTime> {
        let parent = self.process.pid;
        let procs = &mut self.graft.procs;
        let caller = procs
            .as_slice()
            .iter()
            .position(|p| p.pid == parent && p.state == ProcState::Running)?;
        let at = procs.as_slice().iter().position(|p| {
            p.pid == pid && p.ppid == parent && matches!(p.state, ProcState::Zombie(_))
        })?;
        let child = procs.get_mut(at)?;
        let used = child.usage.total();
        child.state = ProcState::Reaped;
        let usage = &mut procs.get_mut(caller)?.usage;
        usage.waited = usage.waited.plus(used);
        self.process.usage = *usage;
        Some(used)
    }
}

impl Signalled for LabCaller<'_> {
    fn own(&mut self) -> Addressee<'_> {
        let own = self.graft.signals_of(self.process.pid);
        own.expect("only a running process makes calls")
    }

    fn addressee(&mut self, pid: u64) -> Option<Addressee<'_>> {
        self.graft.signals_of(pid)
    }

    fn task(&mut self, tid: u64) -> Option<Addressee<'_>> {
        let running = self.graft.procs.as_slice().iter();
        if let Some(of) = running
            .filter(|of| of.state == ProcState::Running)
            .find(|of| of.settings.thread.tid(of.pid) == tid)
        {
            return self.graft.signals_of(of.pid);
        }
        let all = &mut self.graft.siblings;
        let at = all
            .as_slice()
            .iter()
            .position(|of| of.thread.tid(of.pid) == tid)?;
        let task = all.get_mut(at)?;
        let process = self
            .graft
            .procs
            .as_slice()
            .iter()
            .find(|p| p.pid == task.pid)?;
        Some(Addressee {
            pid: task.pid,
            tid,
            most: process.settings.signals.soft,
            signals: &mut task.signals,
            zone: &mut self.graft.signals,
        })
    }

    fn uid(&self) -> u32 {
        self.process.uid
    }

    fn group(&self) -> u64 {
        process_calls::Parent::group(self)
    }

    fn peers(&self) -> impl Iterator<Item = Peer> {
        let group = process_calls::Parent::group(self);
        let all = self.graft.procs.as_slice().iter();
        all.filter(|of| of.state != ProcState::Reaped)
            .map(move |of| Peer { pid: of.pid, group })
    }

    fn now(&mut self) -> Result<u64, Self::Stop> {
        let now = self.graft.now_ns();
        self.own().at_time(now);
        Ok(now)
    }

    fn used(&mut self) -> Result<process_calls::CpuTime, Self::Stop> {
        Ok(self.process.usage.own)
    }

    fn stack_pointer(&mut self) -> Result<u64, Self::Stop> {
        Ok(self.process.sp)
    }

    fn restorer(&mut self) -> Option<u64> {
        (self.process.isa == TargetIsa::Aarch64).then_some(LAB_RESTORER)
    }
}

/// One task suspended in the current lab address space. The processor and
/// address space stay with the running image. There are as many places for
/// them as in the kernel, which compares this number with its own.
pub const LAB_SPARES: usize = 32;

struct LabSibling {
    pid: u64,
    thread: process_calls::Thread,
    signals: Signals,
    registers: LabRegisters,
    waiting: Option<LabWait>,
}

#[derive(Clone, Copy)]
enum LabDelay {
    Sleep(Option<u64>),
    Futex(calls::FutexWait, Option<u64>),
    OpenFifo(i32),
}

impl LabDelay {
    fn until(self) -> Option<u64> {
        match self {
            Self::Sleep(at) | Self::Futex(_, at) => at,
            Self::OpenFifo(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
struct LabWait {
    delay: LabDelay,
    call: (Tier0Call, [u64; 6]),
}

/// Never leave half a TID at a page boundary if the second page is
/// protected. A failed clear never wakes a waiter.
fn store_tid(mem: &mut UserAddressSpace, at: u64, tid: u32) -> bool {
    mem.check_writable(at, 4).is_ok() && mem.write_u32_le(at, tid).is_ok()
}

/// `GFT.03 G1` Tier 0 Linux Personality Runtime (`FOS-INV-10`, `FOS-INV-12`, `FOS-INV-14`, `FOS-INV-16`).
pub struct GraftTier0Runtime {
    now_ms: u64,
    /// Where the lab's random bytes are.
    dice: u64,
    next_pid: u64,
    next_ofd_id: u64,
    next_pipe_id: u64,
    next_file_id: u64,
    procs: FallibleVec<GraftProcess>,
    siblings: FallibleVec<LabSibling>,
    turn: usize,
    /// Transferred to the saved registers when a wait suspends its caller.
    delay: Option<LabDelay>,
    ofds: FallibleVec<GraftOfd>,
    pipes: FallibleVec<PipeChannel>,
    fds: FallibleVec<FdSlot>,
    /// What is in each [`OfdKind::EpollInstance`], and in each set of the program that the
    /// lab runs.
    sets: Sets,
    locks: Locks,
    /// What each process does about which signal, and those that wait.
    signals: ZoneSignals,
    /// The nanoseconds that were left of a wait that a signal has just broken off.
    broken_off: Option<u64>,
    anon_pages: FallibleVec<AnonPage>,
    gap_records: FallibleVec<UnsupportedCallGapRecord>,
}

impl GraftTier0Runtime {
    pub const fn new() -> Self {
        Self {
            now_ms: 1_000,
            dice: 0x5EED,
            next_pid: 1,
            next_ofd_id: 1,
            next_pipe_id: 1,
            next_file_id: 1,
            procs: FallibleVec::new(),
            siblings: FallibleVec::new(),
            turn: 0,
            delay: None,
            ofds: FallibleVec::new(),
            pipes: FallibleVec::new(),
            fds: FallibleVec::new(),
            sets: Sets::new(),
            locks: Locks::new(),
            signals: ZoneSignals::new(),
            broken_off: None,
            anon_pages: FallibleVec::new(),
            gap_records: FallibleVec::new(),
        }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// The nanoseconds since the machine started.
    const fn now_ns(&self) -> u64 {
        self.now_ms.saturating_mul(1_000_000)
    }

    /// What `clock_gettime` says is the date.
    pub const fn date(&self) -> Moment {
        stat_calls::date_at(self.now_ns())
    }

    pub fn advance_clock(&mut self, delta_ms: u64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }

    pub fn gap_records(&self) -> &[UnsupportedCallGapRecord] {
        self.gap_records.as_slice()
    }

    pub fn process(&self, pid: u64) -> Result<GraftProcess, GraftError> {
        self.procs
            .as_slice()
            .iter()
            .find(|p| p.pid == pid)
            .copied()
            .ok_or(GraftError::InvalidProcess)
    }

    fn has_sibling(&self, pid: u64) -> bool {
        self.siblings.as_slice().iter().any(|of| of.pid == pid)
    }

    /// Once a task is woken its saved return is final, even if the word
    /// changes before that task next runs.
    fn wake(&mut self, pid: u64, wake: &mut calls::Wake) {
        for at in 0..self.siblings.len() {
            if let Some(of) = self.siblings.get_mut(at)
                && of.pid == pid
                && let Some(wait) = &mut of.waiting
                && let LabDelay::Futex(key, _) = &mut wait.delay
                && wake.apply(key)
            {
                of.registers.regs[0] = 0;
                of.waiting = None;
            }
        }
    }

    fn end_siblings(&mut self, pid: u64) {
        let zone = &mut self.signals;
        self.siblings.retain(|of| {
            if of.pid != pid {
                return true;
            }
            zone.end_thread(of.thread.tid(pid));
            false
        });
        self.delay = None;
    }

    /// The parent TID cannot be observed until the register slot and signal
    /// reservation have both succeeded. Never create a process or acquire a
    /// second reference to a descriptor on this path.
    fn start_thread(
        &mut self,
        pid: u64,
        start: process_calls::ThreadStart,
        mut registers: LabRegisters,
        mem: &mut UserAddressSpace,
        budget: &mut AllocBudget,
    ) -> Result<i64, GraftExecFault> {
        let tid = self.next_pid;
        let parent = self.process(pid).map_err(GraftExecFault::Graft)?;
        let live = self
            .procs
            .as_slice()
            .iter()
            .filter(|p| p.state == ProcState::Running)
            .count()
            + self.siblings.len()
            + 1;
        // Keep one spare for staging exec, just as the loaded window does.
        if live > LAB_SPARES || tid > i32::MAX as u64 {
            return Ok(-EAGAIN);
        }
        let align = match parent.isa {
            TargetIsa::X86_64 => 8,
            TargetIsa::Aarch64 => 16,
        };
        if !start.stack.is_multiple_of(align)
            || start
                .stack
                .checked_sub(16)
                .is_none_or(|at| mem.check_writable(at, 16).is_err())
            || (parent.isa == TargetIsa::X86_64
                && start
                    .tls
                    .is_some_and(|base| base >= memory_calls::limit(parent.isa)))
        {
            return Ok(-EFAULT);
        }
        if self.siblings.try_reserve(1, budget).is_err()
            || self.signals.make_room(live, budget).is_err()
        {
            return Ok(-ENOMEM);
        }
        registers.sp = start.stack;
        if let Some(tls) = start.tls {
            registers.tls = tls;
        }
        registers.regs[0] = 0;
        let sibling = LabSibling {
            pid,
            thread: process_calls::Thread::new(tid, start),
            signals: parent.signals.sibling(),
            registers,
            waiting: None,
        };
        self.siblings
            .try_push(sibling, budget)
            .map_err(|_| GraftExecFault::OutOfMemory)?;
        self.next_pid += 1;
        // Like the child store this is a user access, not an extra grant.
        // A fault here cannot take back the already created task.
        if let Some(at) = start.parent_tid {
            store_tid(mem, at, tid as u32);
        }
        Ok(tid as i64)
    }

    pub fn spawn_process(
        &mut self,
        ppid: u64,
        isa: TargetIsa,
        persona: ProcessPersona,
        image_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, GraftError> {
        let pid = self.next_pid;
        let live = self.procs.as_slice().iter();
        let live = live.filter(|of| of.state == ProcState::Running).count();
        self.signals
            .make_room(live + self.siblings.len() + 1, budget)
            .map_err(|_| GraftError::OutOfMemory)?;
        self.procs
            .try_push(
                GraftProcess {
                    pid,
                    ppid,
                    isa,
                    persona,
                    uid: PROGRAM_ID,
                    gid: PROGRAM_ID,
                    image_id,
                    state: ProcState::Running,
                    pc: 0x40_1000,
                    sp: 0x7FFF_0000,
                    signals: Signals::default(),
                    settings: calls::Settings::new(LAB_DESCRIPTORS),
                    usage: process_calls::Usage::default(),
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        self.next_pid += 1;
        Ok(pid)
    }

    /// Only open numbers occupy slots. Both ends of a pipe must fit
    /// under the process limit before we spend any of its budget.
    fn free_numbers<const N: usize>(&self, pid: u64) -> Result<[i32; N], GraftError> {
        let process = self.process(pid)?;
        if process.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let end = i32::try_from(process.settings.files.soft).unwrap_or(i32::MAX);
        let mut free = (0..end).filter(|&fd| {
            !self
                .fds
                .as_slice()
                .iter()
                .any(|f| f.pid == pid && f.fd == fd)
        });
        let mut numbers = [0; N];
        for number in &mut numbers {
            *number = free.next().ok_or(GraftError::Errno(EMFILE))?;
        }
        Ok(numbers)
    }

    fn find_open_fd(&self, pid: u64, fd: i32) -> Result<FdSlot, GraftError> {
        self.fds
            .as_slice()
            .iter()
            .find(|f| f.pid == pid && f.fd == fd)
            .copied()
            .ok_or(GraftError::Errno(EBADF))
    }

    fn find_ofd(&self, ofd_id: u64) -> Result<GraftOfd, GraftError> {
        self.ofds
            .as_slice()
            .iter()
            .find(|o| o.ofd_id == ofd_id)
            .copied()
            .ok_or(GraftError::InvalidOfd)
    }

    /// The running process `pid`, as [`calls::answer`] sees it.
    fn caller<'a>(
        &'a mut self,
        pid: u64,
        mem: Option<&'a mut UserAddressSpace>,
    ) -> Result<LabCaller<'a>, GraftError> {
        let process = self.process(pid)?;
        if process.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        Ok(LabCaller {
            process,
            graft: self,
            mem,
        })
    }

    /// The process `pid`, whom a signal can be sent to, if it has not ended.
    fn signals_of(&mut self, pid: u64) -> Option<Addressee<'_>> {
        let runs = |of: &GraftProcess| of.pid == pid && of.state == ProcState::Running;
        let at = self.procs.as_slice().iter().position(runs)?;
        let process = self.procs.get_mut(at)?;
        Some(Addressee {
            pid,
            tid: process.settings.thread.tid(pid),
            most: process.settings.signals.soft,
            signals: &mut process.signals,
            zone: &mut self.signals,
        })
    }

    /// Whether a signal that does something waits for the process `pid`.
    fn is_signalled(&self, pid: u64) -> bool {
        let process = self.process(pid);
        process.is_ok_and(|of| self.signals.acts(pid, &of.signals))
    }

    /// The process `pid` made a call with these registers.
    fn stands(&mut self, pid: u64, at: LabRegisters) {
        let all = self.procs.as_slice().iter();
        let own = all.enumerate().find(|(_, of)| of.pid == pid);
        let own = own.map(|(own, _)| own);
        if let Some(process) = own.and_then(|own| self.procs.get_mut(own)) {
            (process.pc, process.sp) = (at.pc, at.sp);
        }
    }

    /// The program `pid` waits for what only another process could do, and the lab runs
    /// nothing else until it has ended. That is `fault`, unless its alarm rings.
    fn stays(&mut self, pid: u64, fault: GraftExecFault) -> Result<i64, GraftExecFault> {
        self.passes(pid, None).map(|_| -EINTR).ok_or(fault)
    }

    /// Let the time pass for the process `pid` up to `until`. The lab runs a program to
    /// its end before anything else in its zone, so only its own alarm can break that
    /// off, by a signal that does something. Returns whether one did, or `None` if the
    /// wait never ends.
    fn passes(&mut self, pid: u64, until: Option<u64>) -> Option<bool> {
        // An alarm that did nothing once does nothing later, as nobody else runs.
        let mut rang = false;
        loop {
            let now = self.now_ns();
            if self.is_signalled(pid) {
                self.broken_off = Some(until.map_or(0, |until| until.saturating_sub(now)));
                return Some(true);
            }
            if until.is_some_and(|until| until <= now) {
                return Some(false);
            }
            let alarm = self.process(pid).ok()?.signals.next_alarm();
            let alarm = alarm.filter(|_| !rang);
            let next = alarm.into_iter().chain(until).min()?;
            self.now_ms = next.div_ceil(1_000_000).max(self.now_ms);
            let now = self.now_ns();
            rang = alarm.is_some_and(|at| at <= now);
            self.signals_of(pid)?.at_time(now);
        }
    }

    /// `fos-kbxa`: Answer a call that comes without arguments and without the
    /// memory of its process. One that needs either is a recorded gap here, like
    /// one outside every tier, and returns `-ENOSYS`.
    pub fn dispatch_raw_trap(
        &mut self,
        pid: u64,
        syscall_nr: u64,
        budget: &mut AllocBudget,
    ) -> Result<i64, GraftError> {
        let mut caller = self.caller(pid, None)?;
        let isa = caller.process.isa;
        if let Some(call) = decode_probed_syscall(isa, syscall_nr) {
            let Ok(shared) = calls::answer(&mut caller, call, [0; 6]);
            if let Some(answer) = shared {
                return Ok(answer);
            }
        }
        let gap = UnsupportedCallGapRecord {
            pid,
            isa,
            syscall_nr,
            in_part: false,
            returned_errno: -ENOSYS,
        };
        self.record_gap(gap, budget)?;
        Ok(-ENOSYS)
    }

    fn record_gap(
        &mut self,
        gap: UnsupportedCallGapRecord,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftError> {
        let recorded = self.gap_records.try_push(gap, budget);
        recorded.map_err(|_| GraftError::OutOfMemory)
    }

    /// Publish the new openings and their first names together. A
    /// description has a stable identity even when a table slot moves.
    fn install<const N: usize>(
        &mut self,
        pid: u64,
        numbers: [i32; N],
        kinds: [OfdKind; N],
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftError> {
        let end = self
            .next_ofd_id
            .checked_add(N as u64)
            .filter(|&end| end <= LAB_OPENING)
            .ok_or(GraftError::Errno(linux_abi::common::errno::ENFILE))?;
        let files: [_; N] = core::array::from_fn(|i| GraftOfd {
            ofd_id: self.next_ofd_id + i as u64,
            ofd_gen: 1,
            kind: kinds[i],
            ref_count: 1,
        });
        let slots: [_; N] = core::array::from_fn(|i| FdSlot {
            pid,
            fd: numbers[i],
            ofd_id: files[i].ofd_id,
            ofd_gen: files[i].ofd_gen,
            cloexec,
        });
        self.fds
            .try_reserve(N, budget)
            .map_err(|_| GraftError::OutOfMemory)?;
        self.ofds
            .try_extend_from_slice(&files, budget)
            .map_err(|_| GraftError::OutOfMemory)?;
        if self.fds.try_extend_from_slice(&slots, budget).is_err() {
            for _ in 0..N {
                let _ = self.ofds.pop();
            }
            return Err(GraftError::OutOfMemory);
        }
        self.next_ofd_id = end;
        Ok(())
    }

    /// Create a pipe with distinct read and write descriptions.
    pub fn sys_pipe2(
        &mut self,
        pid: u64,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<(i32, i32), GraftError> {
        let [read, write] = self.free_numbers(pid)?;
        let pipe_id = self.next_pipe_id;
        let ends = [
            OfdKind::PipeRead { pipe_id },
            OfdKind::PipeWrite { pipe_id },
        ];
        self.pipes
            .try_push(
                PipeChannel {
                    pipe_id,
                    writers_open: 1,
                    readers_open: 1,
                    queue: PipeQueue::new(),
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        if let Err(error) = self.install(pid, [read, write], ends, cloexec, budget) {
            let _ = self.pipes.pop();
            return Err(error);
        }
        self.next_pipe_id += 1;
        Ok((read, write))
    }

    pub fn open_regular_file(
        &mut self,
        pid: u64,
        budget: &mut AllocBudget,
    ) -> Result<(i32, u64), GraftError> {
        let [fd] = self.free_numbers(pid)?;
        let file_id = self.next_file_id;
        self.install(pid, [fd], [OfdKind::RegularFile { file_id }], false, budget)?;
        self.next_file_id += 1;
        Ok((fd, file_id))
    }

    pub fn open_console_tty(
        &mut self,
        pid: u64,
        rows: u16,
        cols: u16,
        c_lflag: u32,
        budget: &mut AllocBudget,
    ) -> Result<i32, GraftError> {
        let [fd] = self.free_numbers(pid)?;
        let tty = OfdKind::ConsoleTty(console::Console {
            rows,
            cols,
            c_lflag,
        });
        self.install(pid, [fd], [tty], false, budget)?;
        Ok(fd)
    }

    pub fn open_epoll(&mut self, pid: u64, budget: &mut AllocBudget) -> Result<i32, GraftError> {
        let [fd] = self.free_numbers(pid)?;
        self.install(pid, [fd], [OfdKind::EpollInstance], false, budget)?;
        Ok(fd)
    }

    fn opening_index(&self, slot: FdSlot) -> Result<usize, GraftError> {
        self.ofds
            .as_slice()
            .iter()
            .position(|file| {
                file.ofd_id == slot.ofd_id && file.ofd_gen == slot.ofd_gen && file.ref_count != 0
            })
            .ok_or(GraftError::InvalidOfd)
    }

    /// Make one more name for a live opening. The count changes only
    /// after we have secured the new slot. No other task runs in between.
    fn add_reference(&mut self, slot: FdSlot, budget: &mut AllocBudget) -> Result<(), GraftError> {
        let index = self.opening_index(slot)?;
        let file = self.ofds.get_mut(index).ok_or(GraftError::InvalidOfd)?;
        let count = file
            .ref_count
            .checked_add(1)
            .ok_or(GraftError::Errno(linux_abi::common::errno::ENFILE))?;
        self.fds
            .try_push(slot, budget)
            .map_err(|_| GraftError::OutOfMemory)?;
        file.ref_count = count;
        Ok(())
    }

    pub fn dup_fd(
        &mut self,
        pid: u64,
        fd: i32,
        budget: &mut AllocBudget,
    ) -> Result<i32, GraftError> {
        self.pass_fd(pid, fd, pid, budget)
    }

    /// Transfer a reference directly between two simulated processes.
    /// As with `dup`, the receiver gets its lowest free number and a
    /// clear close-on-exec flag.
    pub fn pass_fd(
        &mut self,
        src_pid: u64,
        src_fd: i32,
        dst_pid: u64,
        budget: &mut AllocBudget,
    ) -> Result<i32, GraftError> {
        if self.process(src_pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let slot = self.find_open_fd(src_pid, src_fd)?;
        let [fd] = self.free_numbers(dst_pid)?;
        self.add_reference(
            FdSlot {
                pid: dst_pid,
                fd,
                cloexec: false,
                ..slot
            },
            budget,
        )?;
        Ok(fd)
    }

    /// Tell the sets that there is news with `bits` about the open file that is `kind`.
    fn news(&mut self, kind: OfdKind, bits: u32) {
        let mut ofds = self.ofds.as_slice().iter();
        if let Some(&GraftOfd { ofd_id, .. }) = ofds.find(|ofd| ofd.kind == kind) {
            self.sets.news(ofd_id, bits);
        }
    }

    /// Validate the caller's own end before looking at the queue, even
    /// when the request is empty. Only a successful transfer sends news.
    fn on_pipe(
        &mut self,
        pid: u64,
        fd: i32,
        way: file_calls::Way,
        transfer: impl FnOnce(&mut PipeQueue, bool) -> Result<(usize, u32), i64>,
    ) -> Result<usize, GraftError> {
        use file_calls::Way;
        let file = self.find_ofd(self.find_open_fd(pid, fd)?.ofd_id)?;
        let (pipe_id, other) = match (way, file.kind) {
            (Way::Write, OfdKind::PipeWrite { pipe_id }) => {
                (pipe_id, OfdKind::PipeRead { pipe_id })
            }
            (Way::Read, OfdKind::PipeRead { pipe_id }) => (pipe_id, OfdKind::PipeWrite { pipe_id }),
            _ => return Err(GraftError::Errno(EINVAL)),
        };
        let at = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
            .ok_or(GraftError::InvalidOfd)?;
        let pipe = self.pipes.get_mut(at).ok_or(GraftError::InvalidOfd)?;
        let peer = match way {
            Way::Write => pipe.readers_open != 0,
            Way::Read => pipe.writers_open != 0,
        };
        let (count, news) = transfer(&mut pipe.queue, peer).map_err(GraftError::Errno)?;
        if news != 0 {
            self.news(other, news);
        }
        Ok(count)
    }

    /// Write into a pipe write-end FD (`fos-6nzp`, `fos-tak1`).
    pub fn pipe_write(&mut self, pid: u64, fd: i32, data: &[u8]) -> Result<usize, GraftError> {
        let way = file_calls::Way::Write;
        self.on_pipe(pid, fd, way, |queue, peer| {
            queue.transfer(way, peer, data.len(), |dst| {
                dst.copy_from_slice(&data[..dst.len()]);
                Ok(())
            })
        })
    }

    /// Read queued bytes before EOF, even after the last writer exited.
    pub fn pipe_read(&mut self, pid: u64, fd: i32, out: &mut [u8]) -> Result<usize, GraftError> {
        let way = file_calls::Way::Read;
        self.on_pipe(pid, fd, way, |queue, peer| {
            queue.transfer(way, peer, out.len(), |src| {
                out[..src.len()].copy_from_slice(src);
                Ok(())
            })
        })
    }

    /// Closing any name releases the process's record locks. Watches,
    /// OFD locks and pipe ends survive until the last reference to the
    /// opening, even when that reference belongs to a different process.
    pub fn sys_close(&mut self, pid: u64, fd: i32) -> Result<(), GraftError> {
        let at = self
            .fds
            .as_slice()
            .iter()
            .position(|f| f.pid == pid && f.fd == fd)
            .ok_or(GraftError::Errno(EBADF))?;
        let slot = self.fds.as_slice()[at];
        let index = self.opening_index(slot)?;
        let file = self.ofds.get_mut(index).ok_or(GraftError::InvalidOfd)?;
        self.fds
            .try_remove_range(at..at + 1)
            .map_err(|_| GraftError::InvalidOfd)?;
        if let OfdKind::RegularFile { file_id } = file.kind {
            self.locks.closed(pid, file_id);
        }
        file.ref_count -= 1;
        if file.ref_count != 0 {
            return Ok(());
        }
        let end = self
            .ofds
            .try_swap_remove(index)
            .map_err(|_| GraftError::InvalidOfd)?;
        self.sets.closed(end.ofd_id);
        match end.kind {
            OfdKind::PipeRead { pipe_id } | OfdKind::PipeWrite { pipe_id } => {
                let at = self
                    .pipes
                    .as_slice()
                    .iter()
                    .position(|p| p.pipe_id == pipe_id)
                    .ok_or(GraftError::InvalidOfd)?;
                let pipe = self.pipes.get_mut(at).ok_or(GraftError::InvalidOfd)?;
                let (peer, bits) = if matches!(end.kind, OfdKind::PipeRead { .. }) {
                    pipe.readers_open = 0;
                    (OfdKind::PipeWrite { pipe_id }, WRITES | POLLERR)
                } else {
                    pipe.writers_open = 0;
                    (OfdKind::PipeRead { pipe_id }, POLLHUP)
                };
                if pipe.readers_open == 0 && pipe.writers_open == 0 {
                    self.pipes
                        .try_swap_remove(at)
                        .map_err(|_| GraftError::InvalidOfd)?;
                } else {
                    self.news(peer, bits);
                }
            }
            OfdKind::RegularFile { .. } => self.locks.ended(end.ofd_id),
            _ => {}
        }
        Ok(())
    }

    /// `fos-8sgz` + `fos-0wt7`: Register `(watched_fd -> target_ofd)` on an epoll instance (supports nesting!).
    pub fn epoll_add(
        &mut self,
        pid: u64,
        epoll_fd: i32,
        watched_fd: i32,
        events_mask: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftError> {
        let set = self.epoll_of(pid, epoll_fd)?;
        let file = self.find_open_fd(pid, watched_fd)?.ofd_id;
        if file == set {
            return Err(GraftError::Errno(EINVAL));
        }
        let is_set = self.find_ofd(file)?.kind == OfdKind::EpollInstance;
        let shown = self.shows(file).ok_or(GraftError::Errno(EPERM))?;
        let key = Key {
            set,
            file,
            number: watched_fd as u32,
        };
        let asks = Event {
            bits: events_mask,
            data: watched_fd as u64,
        };
        let added = self.sets.add((key, is_set), asks, shown, budget);
        added.map_err(|errno| GraftError::Errno(-errno))
    }

    /// The open file of the epoll instance `fd`.
    fn epoll_of(&self, pid: u64, fd: i32) -> Result<u64, GraftError> {
        let ofd = self.find_ofd(self.find_open_fd(pid, fd)?.ofd_id)?;
        match ofd.kind {
            OfdKind::EpollInstance => Ok(ofd.ofd_id),
            _ => Err(GraftError::Errno(EINVAL)),
        }
    }

    /// What an open file shows to who waits for it, or `None` if nobody can.
    fn shows(&self, ofd_id: u64) -> Option<u32> {
        match self.find_ofd(ofd_id).ok()?.kind {
            OfdKind::EpollInstance => {
                let shown = |file| self.shows_itself(file).unwrap_or(0);
                Some(self.sets.shows(ofd_id, shown))
            }
            _ => self.shows_itself(ofd_id),
        }
    }

    /// The same of one that is no epoll instance.
    fn shows_itself(&self, ofd_id: u64) -> Option<u32> {
        let pipe = |id: u64| self.pipes.as_slice().iter().find(|pipe| pipe.pipe_id == id);
        let on = |on: bool, bits: u32| if on { bits } else { 0 };
        match self.find_ofd(ofd_id).ok()?.kind {
            OfdKind::PipeRead { pipe_id } => {
                let pipe = pipe(pipe_id)?;
                Some(on(pipe.queue.len != 0, READS) | on(pipe.writers_open == 0, POLLHUP))
            }
            OfdKind::PipeWrite { pipe_id } => {
                let pipe = pipe(pipe_id)?;
                let has_room = pipe.queue.has_room();
                Some(on(has_room, WRITES) | on(pipe.readers_open == 0, POLLERR))
            }
            // Nobody types at it.
            OfdKind::ConsoleTty(_) => Some(WRITES),
            OfdKind::RegularFile { .. } | OfdKind::EpollInstance => None,
        }
    }

    /// `fos-8sgz` + `fos-0wt7`: Poll active ready watches on `epoll_fd`, returning `(watched_fd, events)`.
    pub fn epoll_wait(
        &mut self,
        pid: u64,
        epoll_fd: i32,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<(i32, u32)>, GraftError> {
        let set = self.epoll_of(pid, epoll_fd)?;
        let end = self.sets.end();
        // The caller receives the whole batch or an error. Pay for it
        // before consuming any edge or disarming a one-shot entry. No
        // set can watch itself, even indirectly, so giving entries from
        // this set cannot change what its watched files show.
        let count = self
            .sets
            .ready_count(set, |file| self.shows(file).unwrap_or(0));
        let mut ready =
            FallibleVec::try_with_capacity(count, budget).map_err(|_| GraftError::OutOfMemory)?;
        while let Some(first) = self.sets.first(set, end) {
            let bits = self.shows(first.file).unwrap_or(0) & first.wants;
            if bits != 0 {
                ready
                    .try_push((first.data as i32, bits), budget)
                    .map_err(|_| GraftError::OutOfMemory)?;
            }
            self.sets.gave(first, bits == 0);
        }
        Ok(ready)
    }

    /// `fos-0wt7`: Take a record lock on all of a regular file, for the process
    /// or, if `of_the_opening`, for the opening that `fd` shares with others.
    pub fn lock_file(
        &mut self,
        pid: u64,
        fd: i32,
        (of_the_opening, writes): (bool, bool),
        budget: &mut AllocBudget,
    ) -> Result<Owner, GraftError> {
        let slot = self.find_open_fd(pid, fd)?;
        let ofd = self.find_ofd(slot.ofd_id)?;
        let OfdKind::RegularFile { file_id } = ofd.kind else {
            return Err(GraftError::Errno(EINVAL));
        };
        let owner = if of_the_opening {
            Owner::Opening(slot.ofd_id)
        } else {
            Owner::Process(pid)
        };
        let wanted = Lock {
            file: file_id,
            owner,
            whole: false,
            writes,
            first: 0,
            last: i64::MAX as u64,
        };
        match self.locks.take(wanted, budget) {
            Ok(None) => Ok(owner),
            Ok(Some(_)) => Err(GraftError::Errno(EAGAIN)),
            Err(_) => Err(GraftError::Errno(ENOLCK)),
        }
    }

    pub fn holds_lock(&self, owner: Owner) -> bool {
        self.locks.as_slice().iter().any(|lock| lock.owner == owner)
    }

    /// `fos-onbj`: Write private anonymous page `(pid, va_page)`!
    pub fn write_anon_page(
        &mut self,
        pid: u64,
        va_page: u64,
        bytes: [u8; ANON_PAGE_BYTES],
        budget: &mut AllocBudget,
    ) -> Result<(), GraftError> {
        let _ = self.process(pid)?;
        if let Some(pos) = self
            .anon_pages
            .as_slice()
            .iter()
            .position(|a| a.pid == pid && a.va_page == va_page)
        {
            if let Some(am) = self.anon_pages.get_mut(pos) {
                am.bytes = bytes;
                am.discarded = false;
            }
            return Ok(());
        }
        self.anon_pages
            .try_push(
                AnonPage {
                    pid,
                    va_page,
                    bytes,
                    discarded: false,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)
    }

    /// `fos-onbj`: `madvise(va_page, MADV_DONTNEED)` — zeroes ONLY `va_page`, preserving neighbors!
    pub fn madvise_dontneed(&mut self, pid: u64, va_page: u64) -> Result<(), GraftError> {
        let _ = self.process(pid)?;
        if let Some(pos) = self
            .anon_pages
            .as_slice()
            .iter()
            .position(|a| a.pid == pid && a.va_page == va_page)
            && let Some(am) = self.anon_pages.get_mut(pos)
        {
            am.bytes = [0u8; ANON_PAGE_BYTES];
            am.discarded = true;
        }
        Ok(())
    }

    pub fn read_anon_page(
        &self,
        pid: u64,
        va_page: u64,
    ) -> Result<[u8; ANON_PAGE_BYTES], GraftError> {
        let _ = self.process(pid)?;
        match self
            .anon_pages
            .as_slice()
            .iter()
            .find(|a| a.pid == pid && a.va_page == va_page)
        {
            Some(a) => Ok(a.bytes),
            None => Ok([0u8; ANON_PAGE_BYTES]),
        }
    }

    /// Copy the parent's open slots, including their close-on-exec flags.
    pub fn sys_fork(
        &mut self,
        parent_pid: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, GraftError> {
        let parent = self.process(parent_pid)?;
        if parent.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        // The original prefix stays put through the copy. No temporary
        // table, and no published child on a refused reservation.
        let before = self.fds.len();
        let count = self
            .fds
            .as_slice()
            .iter()
            .filter(|slot| slot.pid == parent_pid)
            .count();
        self.fds
            .try_reserve(count, budget)
            .map_err(|_| GraftError::OutOfMemory)?;
        let prev_next_pid = self.next_pid;
        let child_pid = self.spawn_process(
            parent_pid,
            parent.isa,
            parent.persona,
            parent.image_id,
            budget,
        )?;
        let last = self.procs.len().saturating_sub(1);
        if let Some(child) = self.procs.get_mut(last) {
            child.settings = parent.settings.anew();
            child.signals = parent.signals.fork();
        }
        let live = self.procs.as_slice().iter();
        let live = live.filter(|of| of.state == ProcState::Running).count();
        let live = live + self.siblings.len();
        let signals = self.signals.fork(parent_pid, child_pid, live, budget);
        if signals.is_err() {
            let _child = self.procs.pop();
            self.next_pid = prev_next_pid;
            return Err(GraftError::OutOfMemory);
        }
        for at in 0..before {
            let slot = self.fds.as_slice()[at];
            if slot.pid != parent_pid {
                continue;
            }
            let child = FdSlot {
                pid: child_pid,
                ..slot
            };
            if let Err(error) = self.add_reference(child, budget) {
                // Only the new suffix belongs to this child. All its
                // openings still have the original parent's reference.
                while self.fds.len() > before {
                    let fd = self.fds.as_slice()[before].fd;
                    self.sys_close(child_pid, fd)?;
                }
                self.signals.end(child_pid);
                let _child = self.procs.pop();
                self.next_pid = prev_next_pid;
                return Err(error);
            }
        }
        Ok(child_pid)
    }

    /// `fos-tak1`: `execve` replacing `image_id` and closing all `CLOEXEC` descriptors!
    pub fn sys_exec(&mut self, pid: u64, new_image_id: u64) -> Result<(), GraftError> {
        let ppos = self
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid && p.state == ProcState::Running)
            .ok_or(GraftError::InvalidProcess)?;
        self.end_siblings(pid);
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.image_id = new_image_id;
            self.signals.lead(pm.settings.thread.tid(pid), pid);
            pm.settings = pm.settings.anew();
            pm.signals.exec();
        }
        self.signals.exec(pid);
        while let Some(fd) = self
            .fds
            .as_slice()
            .iter()
            .find(|f| f.pid == pid && f.cloexec)
            .map(|f| f.fd)
        {
            self.sys_close(pid, fd)?;
        }
        Ok(())
    }

    /// `fos-6nzp` + `fos-tak1` + `fos-0wt7`: Exit `pid` with `exit_code`, closing all its FDs and
    /// returning the count of surviving live child processes!
    pub fn sys_exit(&mut self, pid: u64, exit_code: i32) -> Result<usize, GraftError> {
        let ppos = self
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid && p.state == ProcState::Running)
            .ok_or(GraftError::InvalidProcess)?;
        while let Some(fd) = self
            .fds
            .as_slice()
            .iter()
            .find(|f| f.pid == pid)
            .map(|f| f.fd)
        {
            self.sys_close(pid, fd)?;
        }
        self.end_siblings(pid);
        self.signals
            .end_thread(self.procs.as_slice()[ppos].settings.thread.tid(pid));
        self.signals.end(pid);
        let GraftProcess { ppid, uid, .. } = self.procs.as_slice()[ppos];
        let status = process_calls::ended_with(exit_code as u8);
        let parent = self.signals_of(ppid);
        let is_waited_for = parent.is_none_or(|mut of| of.child_ended((pid, uid), status));
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.signals = Signals::default();
            pm.state = if is_waited_for {
                ProcState::Zombie(exit_code)
            } else {
                ProcState::Reaped
            };
        }
        let surviving_children = self
            .procs
            .as_slice()
            .iter()
            .filter(|c| c.ppid == pid && c.state == ProcState::Running)
            .count();
        Ok(surviving_children)
    }

    /// `fos-tak1`: `wait4` by the running process `pid`, whose memory is `mem`
    /// ([`process_calls::wait4`]).
    pub fn sys_wait4(
        &mut self,
        pid: u64,
        args: [u64; 6],
        mem: &mut UserAddressSpace,
    ) -> Result<process_calls::Outcome, GraftError> {
        let Ok(outcome) = process_calls::wait4(&mut self.caller(pid, Some(mem))?, args);
        Ok(outcome)
    }

    /// `fos-pi9y`: Handle `TCGETS` and `TIOCGWINSZ` on a console TTY FD (refuses non-TTY with `-ENOTTY`)!
    pub fn sys_console_ioctl(
        &self,
        pid: u64,
        fd: i32,
        req: u64,
    ) -> Result<ConsoleIoctlReply, GraftError> {
        let slot = self.find_open_fd(pid, fd)?;
        let ofd = self.find_ofd(slot.ofd_id)?;
        let OfdKind::ConsoleTty(console) = ofd.kind else {
            return Err(GraftError::Errno(ENOTTY));
        };
        console.read(req).ok_or(GraftError::Errno(ENOTTY))
    }

    /// `fos-pi9y`: Attempt native gateway entry at `gateway_addr`!
    /// Identical address (`SEALED_GATEWAY_ADDR`) admits ONLY `ProcessPersona::Hybrid` and
    /// unconditionally refuses `ProcessPersona::PureLinux` (`-EPERM`)!
    pub fn enter_native_gateway(&self, pid: u64, gateway_addr: u64) -> Result<(), GraftError> {
        let p = self.process(pid)?;
        if p.state != ProcState::Running || gateway_addr != SEALED_GATEWAY_ADDR {
            return Err(GraftError::GatewayDenied);
        }
        match p.persona {
            ProcessPersona::Hybrid => Ok(()),
            ProcessPersona::PureLinux => Err(GraftError::Errno(EPERM)),
        }
    }

    pub fn verify_invariants(&self) -> Result<(), GraftError> {
        let slots = self.fds.as_slice();
        let files = self.ofds.as_slice();
        for (i, slot) in slots.iter().enumerate() {
            if self.process(slot.pid)?.state != ProcState::Running
                || slots[..i]
                    .iter()
                    .any(|other| other.pid == slot.pid && other.fd == slot.fd)
            {
                return Err(GraftError::InvariantViolation(
                    "orphan or duplicate descriptor",
                ));
            }
            self.opening_index(*slot)?;
        }
        for (i, file) in files.iter().enumerate() {
            let names = slots
                .iter()
                .filter(|slot| slot.ofd_id == file.ofd_id)
                .count();
            if names == 0
                || names != file.ref_count as usize
                || files[..i].iter().any(|other| other.ofd_id == file.ofd_id)
            {
                return Err(GraftError::InvariantViolation(
                    "wrong open file reference count",
                ));
            }
            if let OfdKind::PipeRead { pipe_id } | OfdKind::PipeWrite { pipe_id } = file.kind
                && !self
                    .pipes
                    .as_slice()
                    .iter()
                    .any(|pipe| pipe.pipe_id == pipe_id)
            {
                return Err(GraftError::InvariantViolation("pipe end without backing"));
            }
        }
        for pipe in self.pipes.as_slice() {
            let pipe_id = pipe.pipe_id;
            let count = |kind| files.iter().filter(|file| file.kind == kind).count();
            if pipe.readers_open == 0 && pipe.writers_open == 0
                || count(OfdKind::PipeRead { pipe_id }) != pipe.readers_open as usize
                || count(OfdKind::PipeWrite { pipe_id }) != pipe.writers_open as usize
            {
                return Err(GraftError::InvariantViolation("orphan or miscounted pipe"));
            }
        }
        // Every active OFD lock must reference an OFD with `ref_count > 0`! Those
        // of a program that the lab runs are its own.
        for lock in self.locks.as_slice() {
            if let Owner::Opening(ofd_id) = lock.owner
                && ofd_id < LAB_OPENING
            {
                let alive = self
                    .ofds
                    .as_slice()
                    .iter()
                    .find(|o| o.ofd_id == ofd_id)
                    .is_some_and(|o| o.ref_count > 0);
                if !alive {
                    return Err(GraftError::InvariantViolation(
                        "OFD lock outlived its final closed reference (fos-0wt7)",
                    ));
                }
            }
        }
        // Every active gap record must carry `-ENOSYS`, or another error if the
        // call was only refused in part.
        for g in self.gap_records.as_slice() {
            if g.returned_errno != -ENOSYS && !(g.in_part && g.returned_errno < 0) {
                return Err(GraftError::InvariantViolation(
                    "unsupported syscall gap record did not return -ENOSYS (fos-kbxa)",
                ));
            }
        }
        Ok(())
    }
}

impl Default for GraftTier0Runtime {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Integrated Confined Zone Static ELF64 Executor (`GFT.02` + `GFT.03` + `SEC.02` + `STO.03`)
// Composes `ZoneManager`, `VfsRuntime`, `elf_loader`, `TlsThreadRuntime`, and
// `GraftTier0Runtime` with strict W^X `UserAddressSpace` and clean-room dual-ISA
// (`x86_64` + `aarch64`) machine-code stepping. Strictly `#![no_std]` + `alloc`,
// `#![forbid(unsafe_code)]`, zero external crates.
// ============================================================================

/// Architectural user page granularity for W^X enforcement in `UserAddressSpace` (Plan §6.9).
pub const USER_PAGE_SIZE: u64 = fos_frame_sync::PAGE_SIZE;

/// Default user stack top (16-byte aligned, strictly below `USER_VA_LIMIT`).
pub const DEFAULT_ZONE_STACK_TOP: u64 = 0x0000_7FFF_E000_0000;

/// Default stack size mapped for an executing static ELF64 process (16 KiB = 4 pages).
pub const DEFAULT_ZONE_STACK_PAGES: u64 = 4;

/// Default virtual vDSO page address exposed via `AT_SYSINFO_EHDR`.
pub const DEFAULT_ZONE_VDSO_BASE: u64 = 0x0000_7FFF_E800_0000;

/// Where a handler of an aarch64 program returns to whose action does not say it: in
/// the page above that one.
const LAB_RESTORER: u64 = DEFAULT_ZONE_VDSO_BASE + USER_PAGE_SIZE;

/// After so many steps without a call a program gets the signals of the timers that go
/// by its own time.
const STEPS_OF_A_TURN: u64 = 1024;

/// Default TLS arena base for `PT_TLS` thread blocks (`FS_BASE` / `TPIDR_EL0`).
pub const DEFAULT_ZONE_TLS_BASE: u64 = 0x0000_7FFF_D000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePerm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraftExecFault {
    Unmapped {
        va: u64,
    },
    ReadProtected {
        va: u64,
    },
    WriteProtected {
        va: u64,
    },
    ExecProtected {
        va: u64,
    },
    UnalignedInstructionFetch {
        pc: u64,
    },
    IllegalInstruction {
        pc: u64,
        opcode: u32,
    },
    StepBudgetExhausted {
        steps: u64,
    },
    WaitsForChild,
    /// Another process holds the lock that it wants.
    WaitsForLock,
    /// It waits for a signal that nothing sends.
    WaitsForSignal,
    /// All tasks wait on words, with no runnable task or deadline left.
    WaitsForFutex,
    /// It waits for a file, and no time ends that.
    WaitsForFile,
    Elf(ElfError),
    Zone(ZoneError),
    Vfs(VfsError),
    Graft(GraftError),
    OutOfMemory,
}

struct MappedPage {
    base_va: u64,
    perm: PagePerm,
    /// It is from `brk` or `mmap`, and has nothing of a file.
    came_empty: bool,
    data: FallibleVec<u8>,
}

/// Byte-addressable W^X-enforced user address space accounted under `AllocBudget`.
pub struct UserAddressSpace {
    page_size: u64,
    pages: FallibleVec<MappedPage>,
    /// Where `brk` and `mmap` can give out pages. It is empty until a program
    /// is loaded.
    room: Range<u64>,
    heap: Heap,
}

impl UserAddressSpace {
    pub const fn new() -> Self {
        Self::with_page_size(USER_PAGE_SIZE)
    }

    pub const fn with_page_size(page_size: u64) -> Self {
        let page_size = if page_size == fos_frame_sync::PAGE_SIZE_4K
            || page_size == fos_frame_sync::PAGE_SIZE_16K
        {
            page_size
        } else {
            USER_PAGE_SIZE
        };
        Self {
            page_size,
            pages: FallibleVec::new(),
            room: 0..0,
            heap: Heap { start: 0, now: 0 },
        }
    }

    /// Let `brk` and `mmap` give out pages in `room`. The heap starts there.
    fn give_room(&mut self, room: Range<u64>) {
        self.heap = Heap {
            start: room.start,
            now: room.start,
        };
        self.room = room;
    }

    /// The address of each page, in no order.
    fn bases(&self) -> impl Iterator<Item = u64> + '_ {
        self.pages.as_slice().iter().map(|page| page.base_va)
    }

    /// Take away the pages at `at`.
    fn unmap(&mut self, at: &Range<u64>) {
        let mut i = 0;
        while let Some(page) = self.pages.as_slice().get(i) {
            if !at.contains(&page.base_va) || self.pages.try_swap_remove(i).is_err() {
                i += 1;
            }
        }
    }

    pub const fn page_size(&self) -> u64 {
        self.page_size
    }

    pub fn mapped_page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn is_page_mapped(&self, base_va: u64) -> bool {
        self.pages.as_slice().iter().any(|p| p.base_va == base_va)
    }

    /// Map a zeroed page at `base_va`, structurally forbidding `W && X` (`FOS-INV-11`).
    pub fn map_page(
        &mut self,
        base_va: u64,
        perm: PagePerm,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftExecFault> {
        let page_size = self.page_size;
        if !base_va.is_multiple_of(page_size) {
            return Err(GraftExecFault::Elf(ElfError::SegmentAlignmentMismatch));
        }
        if perm.write && perm.exec {
            return Err(GraftExecFault::Elf(ElfError::WritableExecutableSegment));
        }
        if let Some(pos) = self
            .pages
            .as_slice()
            .iter()
            .position(|p| p.base_va == base_va)
        {
            let existing = self.pages.as_slice()[pos].perm;
            let merged = PagePerm {
                read: existing.read || perm.read,
                write: existing.write || perm.write,
                exec: existing.exec || perm.exec,
            };
            if merged.write && merged.exec {
                return Err(GraftExecFault::Elf(ElfError::WritableExecutableSegment));
            }
            if let Some(pm) = self.pages.get_mut(pos) {
                pm.perm = merged;
            }
            return Ok(());
        }
        let mut data = FallibleVec::try_with_capacity(page_size as usize, budget)
            .map_err(|_| GraftExecFault::OutOfMemory)?;
        for _ in 0..page_size {
            data.try_push(0, budget)
                .map_err(|_| GraftExecFault::OutOfMemory)?;
        }
        self.pages
            .try_push(
                MappedPage {
                    base_va,
                    perm,
                    came_empty: false,
                    data,
                },
                budget,
            )
            .map_err(|_| GraftExecFault::OutOfMemory)
    }

    fn find_page(&self, va: u64) -> Option<usize> {
        let base = va & !(self.page_size - 1);
        self.pages.as_slice().iter().position(|p| p.base_va == base)
    }

    /// Kernel staging write used strictly prior to user entry (copies ELF segments & initial stack).
    pub fn stage_write(&mut self, va: u64, src: &[u8]) -> Result<(), GraftExecFault> {
        let page_size = self.page_size;
        let mut cur = va;
        let mut off = 0usize;
        while off < src.len() {
            let pos = self
                .find_page(cur)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            let page_off = (cur & (page_size - 1)) as usize;
            let chunk = (page_size as usize - page_off).min(src.len() - off);
            if let Some(pm) = self.pages.get_mut(pos) {
                for (j, &b) in src[off..off + chunk].iter().enumerate() {
                    if let Some(dst) = pm.data.get_mut(page_off + j) {
                        *dst = b;
                    }
                }
            }
            cur = cur
                .checked_add(chunk as u64)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            off += chunk;
        }
        Ok(())
    }

    /// Fetch 1 instruction byte, requiring `PF_X` (`FOS-INV-11` non-executable stack/data).
    pub fn fetch_u8(&self, va: u64) -> Result<u8, GraftExecFault> {
        let pos = self.find_page(va).ok_or(GraftExecFault::Unmapped { va })?;
        let page = &self.pages.as_slice()[pos];
        if !page.perm.exec {
            return Err(GraftExecFault::ExecProtected { va });
        }
        let off = (va & (self.page_size - 1)) as usize;
        Ok(page.data.as_slice()[off])
    }

    /// Fetch a little-endian 32-bit instruction word (for `aarch64` / `x86_64` immediates).
    pub fn fetch_u32_le(&self, va: u64) -> Result<u32, GraftExecFault> {
        let b0 = self.fetch_u8(va)?;
        let b1 = self.fetch_u8(va.wrapping_add(1))?;
        let b2 = self.fetch_u8(va.wrapping_add(2))?;
        let b3 = self.fetch_u8(va.wrapping_add(3))?;
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    pub fn fetch_u64_le(&self, va: u64) -> Result<u64, GraftExecFault> {
        let lo = u64::from(self.fetch_u32_le(va)?);
        let hi = u64::from(self.fetch_u32_le(va.wrapping_add(4))?);
        Ok(lo | (hi << 32))
    }

    /// Read user data bytes, enforcing `PF_R` on every touched page.
    pub fn read_bytes(&self, va: u64, out: &mut [u8]) -> Result<(), GraftExecFault> {
        let page_size = self.page_size;
        let mut cur = va;
        let mut off = 0usize;
        while off < out.len() {
            let pos = self
                .find_page(cur)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            let page = &self.pages.as_slice()[pos];
            if !page.perm.read {
                return Err(GraftExecFault::ReadProtected { va: cur });
            }
            let page_off = (cur & (page_size - 1)) as usize;
            let chunk = (page_size as usize - page_off).min(out.len() - off);
            out[off..off + chunk]
                .copy_from_slice(&page.data.as_slice()[page_off..page_off + chunk]);
            cur = cur
                .checked_add(chunk as u64)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            off += chunk;
        }
        Ok(())
    }

    /// Verify every page in `[va, va + len)` is mapped and writable (`PF_W`) without mutating memory.
    pub fn check_writable(&self, va: u64, len: usize) -> Result<(), GraftExecFault> {
        let page_size = self.page_size;
        let mut cur = va;
        let mut off = 0usize;
        while off < len {
            let pos = self
                .find_page(cur)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            if !self.pages.as_slice()[pos].perm.write {
                return Err(GraftExecFault::WriteProtected { va: cur });
            }
            let page_off = (cur & (page_size - 1)) as usize;
            let chunk = (page_size as usize - page_off).min(len - off);
            cur = cur
                .checked_add(chunk as u64)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            off += chunk;
        }
        Ok(())
    }

    /// Write user data bytes, enforcing `PF_W` on every touched page (writing `.text` faults!).
    pub fn write_bytes(&mut self, va: u64, src: &[u8]) -> Result<(), GraftExecFault> {
        let page_size = self.page_size;
        let mut cur = va;
        let mut off = 0usize;
        while off < src.len() {
            let pos = self
                .find_page(cur)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            if !self.pages.as_slice()[pos].perm.write {
                return Err(GraftExecFault::WriteProtected { va: cur });
            }
            let page_off = (cur & (page_size - 1)) as usize;
            let chunk = (page_size as usize - page_off).min(src.len() - off);
            if let Some(pm) = self.pages.get_mut(pos) {
                for (j, &b) in src[off..off + chunk].iter().enumerate() {
                    if let Some(dst) = pm.data.get_mut(page_off + j) {
                        *dst = b;
                    }
                }
            }
            cur = cur
                .checked_add(chunk as u64)
                .ok_or(GraftExecFault::Unmapped { va: cur })?;
            off += chunk;
        }
        Ok(())
    }

    pub fn read_u8(&self, va: u64) -> Result<u8, GraftExecFault> {
        let mut b = [0u8; 1];
        self.read_bytes(va, &mut b)?;
        Ok(b[0])
    }

    pub fn write_u8(&mut self, va: u64, val: u8) -> Result<(), GraftExecFault> {
        self.write_bytes(va, &[val])
    }

    pub fn read_u32_le(&self, va: u64) -> Result<u32, GraftExecFault> {
        let mut b = [0u8; 4];
        self.read_bytes(va, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn write_u32_le(&mut self, va: u64, val: u32) -> Result<(), GraftExecFault> {
        self.write_bytes(va, &val.to_le_bytes())
    }

    pub fn read_u64_le(&self, va: u64) -> Result<u64, GraftExecFault> {
        let mut b = [0u8; 8];
        self.read_bytes(va, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn write_u64_le(&mut self, va: u64, val: u64) -> Result<(), GraftExecFault> {
        self.write_bytes(va, &val.to_le_bytes())
    }

    pub fn read_cstr(
        &self,
        va: u64,
        max_len: usize,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<u8>, GraftExecFault> {
        let mut out = FallibleVec::new();
        for i in 0..max_len {
            let b = self.read_u8(
                va.checked_add(i as u64)
                    .ok_or(GraftExecFault::Unmapped { va })?,
            )?;
            if b == 0 {
                return Ok(out);
            }
            out.try_push(b, budget)
                .map_err(|_| GraftExecFault::OutOfMemory)?;
        }
        Err(GraftExecFault::ReadProtected { va })
    }
}

impl Default for UserAddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

enum ZoneFdKind {
    Stdin {
        offset: usize,
    },
    Stdout,
    Stderr,
    VfsFile {
        vfs_handle: u64,
        node_key: NodeKey,
        fifo: Option<FifoEnd>,
        offset: usize,
        can_read: bool,
        can_write: bool,
    },
    /// Both ends have the number of their pipe, which no other pipe gets.
    GraftPipeRead {
        graft_fd: i32,
        pipe: u64,
    },
    GraftPipeWrite {
        graft_fd: i32,
        pipe: u64,
    },
    Made(Made),
}

/// From here up are the openings of the programs that the lab runs, and below it
/// those of [`GraftTier0Runtime`]. Both count from 1.
const LAB_OPENING: u64 = 1 << 62;

/// The number of the open file at `at` in the list of process `pid`, below 2^16.
const fn own_opening(pid: u64, at: usize) -> u64 {
    LAB_OPENING << 1 | pid << 16 | at as u64
}

impl ZoneFdKind {
    /// What locks on this open file are about, number `at` of those of process
    /// `pid`. What is in the VFS is the same file for two openings, and so are the
    /// two ends of a pipe. Nothing else is.
    fn opened(&self, pid: u64, at: usize) -> Opened {
        let own = own_opening(pid, at);
        match self {
            Self::VfsFile {
                vfs_handle,
                node_key: node,
                ..
            } => {
                // The lab's mounts, nodes and generations are counted too.
                let file = node.mount_id << 48 | node.inode_gen << 32 | node.inode_id;
                Opened {
                    file: LAB_OPENING | file,
                    opening: LAB_OPENING | *vfs_handle,
                }
            }
            Self::GraftPipeRead { pipe, .. } | Self::GraftPipeWrite { pipe, .. } => Opened {
                file: LAB_OPENING << 1 | LAB_OPENING | *pipe,
                opening: own,
            },
            _ => Opened {
                file: own,
                opening: own,
            },
        }
    }
}

/// A descriptor of the process: a number, and the open file that it names.
struct ZoneFdSlot {
    fd: i32,
    /// A FIFO opener holds this number until it meets its peer.
    joining: bool,
    /// Whether it closes when the process runs another program.
    closes: bool,
    /// Where in [`ZoneProcIo::openings`] that file is.
    opening: usize,
}

/// An open file. All descriptors that name it share its place and its flags.
struct ZoneOpening {
    /// How many do. It closes with the last one, and the next file that opens
    /// takes its place in the list.
    names: usize,
    /// What `F_GETFL` reports.
    flags: u64,
    kind: ZoneFdKind,
}

impl ZoneOpening {
    fn fifo(&self) -> Option<(NodeKey, FifoEnd)> {
        match self.kind {
            ZoneFdKind::VfsFile {
                node_key,
                fifo: Some(end),
                ..
            } if self.names != 0 => Some((node_key, end)),
            _ => None,
        }
    }
}

/// Only real ends of this generation of the inode keep the queue alive.
struct LabFifo {
    key: NodeKey,
    queue: PipeQueue,
}

struct ZoneProcIo<'a> {
    pid: u64,
    isa: TargetIsa,
    zone_id_u64: u64,
    zone_root_rights: Rights,
    zone_root_dir_handle: u64,
    zone_root_key: NodeKey,
    /// The working directory, which the process stays in when its name changes or goes.
    cwd: NodeKey,
    uid: u32,
    gid: u32,
    /// The permissions that a new file does not get.
    umask: u16,
    stdin: &'a [u8],
    stdout: FallibleVec<u8>,
    stderr: FallibleVec<u8>,
    fds: FallibleVec<ZoneFdSlot>,
    /// The highest descriptor that it ever had.
    highest: i32,
    openings: FallibleVec<ZoneOpening>,
    fifos: FallibleVec<LabFifo>,
    next_inode_id: u64,
    exited: Option<i32>,
    /// The signal that ended it.
    signal: Option<u64>,
    steps: u64,
    syscalls_executed: u64,
    fsync_calls: u64,
}

impl<'a> ZoneProcIo<'a> {
    #[allow(clippy::too_many_arguments)]
    fn try_new(
        pid: u64,
        isa: TargetIsa,
        zone_id_u64: u64,
        zone_root_rights: Rights,
        (zone_root_dir_handle, zone_root_key): (u64, NodeKey),
        next_inode_id: u64,
        stdin: &'a [u8],
        budget: &mut AllocBudget,
    ) -> Result<Self, GraftExecFault> {
        let (mut fds, mut openings) = (FallibleVec::new(), FallibleVec::new());
        for (fd, flags, kind) in [
            (0, O_RDONLY, ZoneFdKind::Stdin { offset: 0 }),
            (1, O_WRONLY, ZoneFdKind::Stdout),
            (2, O_WRONLY, ZoneFdKind::Stderr),
        ] {
            let slot = ZoneFdSlot {
                fd,
                joining: false,
                closes: false,
                opening: fd as usize,
            };
            let opening = ZoneOpening {
                names: 1,
                flags,
                kind,
            };
            fds.try_push(slot, budget)
                .and_then(|()| openings.try_push(opening, budget))
                .map_err(|_| GraftExecFault::OutOfMemory)?;
        }
        Ok(Self {
            pid,
            isa,
            zone_id_u64,
            zone_root_rights,
            zone_root_dir_handle,
            zone_root_key,
            cwd: zone_root_key,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            stdin,
            stdout: FallibleVec::new(),
            stderr: FallibleVec::new(),
            fds,
            highest: 2,
            openings,
            fifos: FallibleVec::new(),
            next_inode_id,
            exited: None,
            signal: None,
            steps: 0,
            syscalls_executed: 0,
            fsync_calls: 0,
        })
    }

    /// The lab's CPU clock counts one virtual nanosecond per interpreter
    /// step. A trap spends its step in the handler. A change to the wall
    /// clock (including a sleep) spends no steps. Sample on calls and exit.
    fn sample_cpu(&self, graft: &mut GraftTier0Runtime) -> Result<(), GraftExecFault> {
        let missing = GraftExecFault::Graft(GraftError::InvalidProcess);
        let at = graft
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == self.pid)
            .ok_or(missing)?;
        let proc = graft.procs.get_mut(at).ok_or(missing)?;
        proc.usage.own = process_calls::CpuTime {
            user_ns: self.steps.saturating_sub(self.syscalls_executed),
            system_ns: self.syscalls_executed,
        };
        Ok(())
    }

    /// Choose a ready sibling in rotation. Only advance virtual time when
    /// every remaining task waits. A futex wait with no matching wake and
    /// no future event is a lab fault, never a successful join.
    fn next_thread(
        &self,
        graft: &mut GraftTier0Runtime,
        waiting: Option<LabWait>,
        ended: bool,
    ) -> Result<Option<usize>, GraftExecFault> {
        let mut rang = false;
        loop {
            let now = graft.now_ns();
            let process = graft.process(self.pid).map_err(GraftExecFault::Graft)?;
            let alarm = process.signals.next_alarm().filter(|_| !rang);
            let until = |wait: LabWait| wait.delay.until();
            let ready = |wait: Option<LabWait>, signals: &Signals| {
                wait.is_none()
                    || wait.and_then(until).is_some_and(|at| at <= now)
                    || matches!(wait.map(|w| w.delay), Some(LabDelay::OpenFifo(fd)) if self.met(fd))
                    || graft.signals.acts(self.pid, signals)
            };
            let mut first = waiting.and_then(until).into_iter().chain(alarm).min();
            let saved = graft.siblings.as_slice();
            for offset in 0..saved.len() {
                let at = (graft.turn + offset) % saved.len();
                let next = &saved[at];
                if next.pid != self.pid {
                    continue;
                }
                let mut signals = process.signals;
                let mut local = next.signals;
                signals.switch(&mut local);
                if ready(next.waiting, &signals) {
                    return Ok(Some(at));
                }
                first = first.into_iter().chain(next.waiting.and_then(until)).min();
            }
            if !ended && ready(waiting, &process.signals) {
                return Ok(None);
            }
            let Some(next) = first else {
                if self.fds.as_slice().iter().any(|slot| slot.joining) {
                    return Err(GraftExecFault::WaitsForFile);
                }
                return Err(GraftExecFault::WaitsForFutex);
            };
            graft.now_ms = graft.now_ms.max(next.div_ceil(1_000_000));
            rang |= alarm.is_some_and(|at| at <= graft.now_ns());
            self.rings(graft)?;
        }
    }

    /// All descriptors and pages remain in place. Only a task's registers,
    /// private signals, CPU account and suspended call change hands.
    fn turn(
        &mut self,
        cpu: &mut impl Processor,
        mem: &mut UserAddressSpace,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        mut waiting: Option<LabWait>,
        ended: bool,
    ) -> Result<(), GraftExecFault> {
        let pid = self.pid;
        let missing = GraftExecFault::Graft(GraftError::InvalidProcess);
        let own = graft
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid)
            .ok_or(missing)?;
        if ended {
            let left = graft.procs.as_slice()[own].settings.thread;
            graft.signals.end_thread(left.tid(pid));
            if left.clear_tid != 0 && store_tid(mem, left.clear_tid, 0) {
                graft.wake(pid, &mut calls::Wake::clear(left.clear_tid));
            }
        }
        if let Some(at) = self.next_thread(graft, waiting, ended)? {
            let process = graft.procs.get_mut(own).ok_or(missing)?;
            let next = graft.siblings.get_mut(at).ok_or(missing)?;
            process
                .settings
                .thread
                .switch(&mut next.thread, process.usage.own);
            process.signals.switch(&mut next.signals);
            core::mem::swap(&mut waiting, &mut next.waiting);
            let saved = cpu.registers();
            cpu.resumes(&next.registers);
            next.registers = saved;
            let task = &mut process.settings.thread;
            if let Some(address) = task.set_tid.take() {
                store_tid(mem, address, task.tid(pid) as u32);
            }
            if ended {
                graft
                    .siblings
                    .try_remove_range(at..at + 1)
                    .map_err(|_| missing)?;
            }
            graft.turn = at + usize::from(!ended);
        }
        graft.stands(pid, cpu.registers());
        let signalled = graft.is_signalled(pid);
        if let Some(wait) = waiting {
            if let LabDelay::OpenFifo(fd) = wait.delay {
                if self.met(fd) {
                    self.slot_mut(fd).ok_or(missing)?.joining = false;
                    if signalled {
                        return self.goes_on(cpu, mem, graft, |process, registers| {
                            signal_calls::deliver(process, registers, fd as u64, false)
                        });
                    }
                    cpu.returns(fd as u64);
                    return Ok(());
                }
                // A signal won the race. Drop the hidden end before a
                // handler, or a restarted syscall, can observe it.
                self.close_fd(fd, vfs, graft).ok_or(missing)?;
            }
            if signalled {
                let now = graft.now_ns();
                let left = wait.delay.until().map_or(0, |end| end.saturating_sub(now));
                let mut caller = graft
                    .caller(pid, Some(mem))
                    .map_err(GraftExecFault::Graft)?;
                let Ok((value, restarts)) =
                    signal_calls::broken_off(&mut caller, wait.call, left, 0);
                return self.goes_on(cpu, mem, graft, |process, registers| {
                    signal_calls::deliver(process, registers, value as u64, restarts)
                });
            }
            let value = if matches!(wait.delay, LabDelay::Futex(..)) {
                -linux_abi::common::errno::ETIMEDOUT
            } else {
                0
            };
            cpu.returns(value as u64);
        } else if signalled {
            self.goes_on(cpu, mem, graft, |process, registers| {
                signal_calls::handle(process, registers, None)
            })?;
        }
        Ok(())
    }

    /// Run the program on `cpu` until it ends, or until it has made `most` steps.
    fn runs(
        &mut self,
        cpu: &mut impl Processor,
        most: u64,
        mem: &mut UserAddressSpace,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftExecFault> {
        while self.exited.is_none() && self.signal.is_none() {
            if self.steps >= most {
                return Err(GraftExecFault::StepBudgetExhausted { steps: self.steps });
            }
            self.steps += 1;
            if let Some(made) = cpu.step(mem)? {
                let yields = decode_probed_syscall(self.isa, made.0) == Some(Tier0Call::SchedYield);
                self.calls(cpu, made, mem, vfs, graft, budget)?;
                if (yields || self.steps.is_multiple_of(STEPS_OF_A_TURN))
                    && self.signal.is_none()
                    && self.exited.is_none()
                    && graft.has_sibling(self.pid)
                {
                    self.turn(cpu, mem, vfs, graft, None, false)?;
                }
            } else if self.steps.is_multiple_of(STEPS_OF_A_TURN) {
                self.sample_cpu(graft)?;
                self.rings(graft)?;
                if graft.is_signalled(self.pid) {
                    self.goes_on(cpu, mem, graft, |process, registers| {
                        signal_calls::handle(process, registers, None)
                    })?;
                }
                if self.signal.is_none() && graft.has_sibling(self.pid) {
                    self.turn(cpu, mem, vfs, graft, None, false)?;
                }
            }
        }
        Ok(())
    }

    /// The program made the call `nr`. It goes on with the answer, or with a handler, or
    /// it has ended.
    fn calls(
        &mut self,
        cpu: &mut impl Processor,
        (nr, args): (u64, [u64; 6]),
        mem: &mut UserAddressSpace,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftExecFault> {
        graft.stands(self.pid, cpu.registers());
        let call = decode_probed_syscall(self.isa, nr);
        if call == Some(Tier0Call::RtSigreturn) {
            self.syscalls_executed += 1;
            self.sample_cpu(graft)?;
            return self.goes_on(cpu, mem, graft, |process, registers| {
                signal_calls::sigreturn(process, registers)
            });
        }
        // The signal of a timer that ran out while the program computed acts before its
        // call does.
        self.sample_cpu(graft)?;
        self.rings(graft)?;
        if graft.is_signalled(self.pid) {
            return self.goes_on(cpu, mem, graft, |process, registers| {
                signal_calls::before_call(process, registers)
            });
        }
        graft.broken_off = None;
        let thread = if call == Some(Tier0Call::Clone) {
            process_calls::ThreadStart::parse(self.isa, args)
        } else {
            Ok(None)
        };
        let mut value = if let Some(creation) = thread.transpose() {
            self.syscalls_executed += 1;
            self.sample_cpu(graft)?;
            match creation {
                Ok(start) => graft.start_thread(self.pid, start, cpu.registers(), mem, budget)?,
                Err(errno) => errno,
            }
        } else {
            self.dispatch_syscall(nr, args, mem, vfs, graft, budget)?
        };
        if let (Some(delay), Some(call)) = (graft.delay.take(), call) {
            // The opening and its flags are complete. Keep the number
            // out of reach of siblings until this call returns.
            if let LabDelay::OpenFifo(fd) = delay {
                self.slot_mut(fd)
                    .ok_or(GraftExecFault::WaitsForFile)?
                    .joining = true;
            }
            let waiting = LabWait {
                delay,
                call: (call, args),
            };
            return self.turn(cpu, mem, vfs, graft, Some(waiting), false);
        }
        if self.exited.is_some() {
            if call == Some(Tier0Call::Exit) && graft.has_sibling(self.pid) {
                self.exited = None;
                return self.turn(cpu, mem, vfs, graft, None, true);
            }
            return Ok(());
        }
        let mut restarts = false;
        let left = graft.broken_off.take();
        let mut caller = graft
            .caller(self.pid, Some(mem))
            .map_err(GraftExecFault::Graft)?;
        if let (Some(left), Some(call)) = (left, call) {
            Ok((value, restarts)) = signal_calls::broken_off(&mut caller, (call, args), left, 0);
        } else {
            caller.own().waited();
            if value == -EPIPE && call.is_some_and(|call| signals_broken_pipe(call, args)) {
                caller.own().broken_pipe(self.uid);
            }
        }
        self.rings(graft)?;
        if !graft.is_signalled(self.pid) {
            cpu.returns(value as u64);
            return Ok(());
        }
        self.goes_on(cpu, mem, graft, |process, registers| {
            signal_calls::deliver(process, registers, value as u64, restarts)
        })
    }

    /// Send the program the signals of its timers that are due.
    fn rings(&self, graft: &mut GraftTier0Runtime) -> Result<(), GraftExecFault> {
        let used = graft.process(self.pid).map_err(GraftExecFault::Graft)?;
        let (now, used) = (graft.now_ns(), used.usage.own);
        if let Some(mut own) = graft.signals_of(self.pid) {
            own.at_time(now);
            own.has_used(used);
        }
        Ok(())
    }

    /// Let the program go on with its registers as `change` leaves them, or end by the
    /// signal that it returns.
    fn goes_on(
        &mut self,
        cpu: &mut impl Processor,
        mem: &mut UserAddressSpace,
        graft: &mut GraftTier0Runtime,
        change: impl FnOnce(&mut LabCaller<'_>, &mut Registers<'_>) -> Result<Option<u64>, Infallible>,
    ) -> Result<(), GraftExecFault> {
        let mut at = cpu.registers();
        let mut caller = graft
            .caller(self.pid, Some(mem))
            .map_err(GraftExecFault::Graft)?;
        let mut registers = Registers {
            pc: &mut at.pc,
            sp: &mut at.sp,
            flags: &mut at.flags,
            regs: &mut at.regs,
            fp: &mut [0; signal_calls::FP_BYTES],
        };
        Ok(self.signal) = change(&mut caller, &mut registers);
        cpu.resumes(&at);
        Ok(())
    }

    /// Every descriptor that the process may get is below this one.
    fn fds_end(&self, graft: &GraftTier0Runtime) -> i32 {
        let process = graft.process(self.pid);
        let limit = process.map_or(0, |of| of.settings.files.soft);
        i32::try_from(limit).unwrap_or(i32::MAX)
    }

    fn slot(&self, fd: i32) -> Option<&ZoneFdSlot> {
        self.fds.as_slice().iter().find(|slot| slot.fd == fd)
    }

    fn slot_mut(&mut self, fd: i32) -> Option<&mut ZoneFdSlot> {
        let at = self.fds.as_slice().iter().position(|slot| slot.fd == fd)?;
        self.fds.get_mut(at)
    }

    /// Where in `openings` the file is that descriptor `fd` names.
    fn opening_of(&self, fd: i32) -> Option<usize> {
        self.slot(fd)
            .filter(|slot| !slot.joining)
            .map(|slot| slot.opening)
    }

    fn met(&self, fd: i32) -> bool {
        self.slot(fd)
            .filter(|slot| slot.joining)
            .and_then(|slot| self.openings.as_slice().get(slot.opening))
            .and_then(ZoneOpening::fifo)
            .is_some_and(|(_, end)| end.met())
    }

    /// The number of the file at `at` in `openings` for the sets that it is in. That of a
    /// pipe is the one that [`GraftTier0Runtime`] gives to this end of it.
    fn number_of(&self, at: usize, graft: &GraftTier0Runtime) -> Option<u64> {
        match self.openings.get(at)?.kind {
            ZoneFdKind::GraftPipeRead { graft_fd, .. }
            | ZoneFdKind::GraftPipeWrite { graft_fd, .. } => {
                let slot = graft.find_open_fd(self.pid, graft_fd);
                slot.ok().map(|slot| slot.ofd_id)
            }
            _ => Some(own_opening(self.pid, at)),
        }
    }

    /// The open files that the program made to wait for them, with their numbers.
    fn made(&self) -> impl Iterator<Item = (u64, &Made)> {
        let openings = self.openings.as_slice().iter().enumerate();
        openings.filter_map(|(at, opening)| match &opening.kind {
            ZoneFdKind::Made(made) if opening.names > 0 => Some((own_opening(self.pid, at), made)),
            _ => None,
        })
    }

    /// Where in `openings` the file with this number is, unless it is a pipe.
    fn numbered(&self, file: u64) -> Option<usize> {
        let at = usize::from(file as u16);
        (file == own_opening(self.pid, at)).then_some(at)
    }

    /// Which sides have at least one opening, counting a shared opening
    /// just once. The lab runs one program at a time in this zone.
    fn fifo_sides(&self, key: NodeKey) -> (bool, bool) {
        let (mut readers, mut writers) = (false, false);
        for opening in self.openings.as_slice() {
            if let Some((node, end)) = opening.fifo()
                && node == key
            {
                readers |= end.reads();
                writers |= end.writes();
            }
        }
        (readers, writers)
    }

    fn fifo_news(&self, key: NodeKey, bits: u32, graft: &mut GraftTier0Runtime) {
        for (at, opening) in self.openings.as_slice().iter().enumerate() {
            if let Some((node, end)) = opening.fifo()
                && node == key
            {
                let read = if end.reads() { READS | POLLHUP } else { 0 };
                let write = if end.writes() { WRITES | POLLERR } else { 0 };
                let news = bits & (read | write);
                if news != 0 {
                    graft.sets.news(own_opening(self.pid, at), news);
                }
            }
        }
    }

    /// Publish a meeting only after the descriptor and handle are funded.
    fn join_fifo(&mut self, key: NodeKey, end: FifoEnd) {
        for at in 0..self.openings.len() {
            if let Some(opening) = self.openings.get_mut(at)
                && opening.names != 0
                && let ZoneFdKind::VfsFile {
                    node_key,
                    fifo: Some(peer),
                    ..
                } = &mut opening.kind
                && *node_key == key
            {
                peer.meet(end);
            }
        }
    }

    fn leave_fifo(&mut self, key: NodeKey, end: FifoEnd, graft: &mut GraftTier0Runtime) {
        let (readers, writers) = self.fifo_sides(key);
        if !readers && !writers {
            self.fifos.retain(|queue| queue.key != key);
        } else if end.writes() && !writers {
            self.fifo_news(key, POLLHUP, graft);
        } else if end.reads() && !readers {
            self.fifo_news(key, WRITES | POLLERR, graft);
        }
    }

    /// What the file with this number shows to who waits for it, or `None` if nobody can.
    /// Nothing is said of what is in a set.
    fn shows(&self, file: u64, graft: &GraftTier0Runtime) -> Option<u32> {
        let Some(at) = self.numbered(file) else {
            return graft.shows(file);
        };
        let opening = self.openings.get(at)?;
        if let Some((key, end)) = opening.fifo() {
            let (readers, writers) = self.fifo_sides(key);
            let fifo = self.fifos.as_slice().iter().find(|q| q.key == key)?;
            return Some(end.shows(readers, writers, fifo.queue.len != 0, fifo.queue.has_room()));
        }
        match &opening.kind {
            // It is like a pipe that all of it was written to, and that was closed then.
            ZoneFdKind::Stdin { offset } if *offset < self.stdin.len() => Some(READS | POLLHUP),
            ZoneFdKind::Stdin { .. } => Some(POLLHUP),
            ZoneFdKind::Stdout | ZoneFdKind::Stderr => Some(WRITES),
            ZoneFdKind::Made(made) => Some(made.shows(graft.now_ns())),
            _ => None,
        }
    }

    fn close_all(&mut self, vfs: &mut VfsRuntime, graft: &mut GraftTier0Runtime) {
        while let Some(&ZoneFdSlot { fd, .. }) = self.fds.as_slice().last() {
            self.close_fd(fd, vfs, graft);
        }
    }

    /// Only ends that have no descriptor here still need to be closed.
    fn rollback_pipe_fds(&self, graft: &mut GraftTier0Runtime, ends: &[i32]) {
        for &fd in ends {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "each end was opened by pipe2 and has not been published"
            )]
            let _ = graft.sys_close(self.pid, fd);
        }
    }

    fn write_fd_bytes(
        &mut self,
        fd: i32,
        src: &[u8],
        pos_override: Option<usize>,
        vfs: &mut VfsRuntime,
        budget: &mut AllocBudget,
    ) -> i64 {
        let Some(at) = self.opening_of(fd) else {
            return -EBADF;
        };
        enum Action {
            Stdout,
            Stderr,
            Vfs { vfs_handle: u64, offset: usize },
        }
        let action = match &self.openings.as_slice()[at].kind {
            ZoneFdKind::Stdin { .. } | ZoneFdKind::GraftPipeRead { .. } => return -EBADF,
            ZoneFdKind::Stdout => Action::Stdout,
            ZoneFdKind::Stderr => Action::Stderr,
            ZoneFdKind::VfsFile {
                vfs_handle, offset, ..
            } => Action::Vfs {
                vfs_handle: *vfs_handle,
                offset: pos_override.unwrap_or(*offset),
            },
            ZoneFdKind::GraftPipeWrite { .. } => return -EINVAL,
            // `wait_calls` writes to it.
            ZoneFdKind::Made(_) => return -EINVAL,
        };
        match action {
            Action::Stdout => {
                for &b in src {
                    if self.stdout.try_push(b, budget).is_err() {
                        return -ENOMEM;
                    }
                }
                src.len() as i64
            }
            Action::Stderr => {
                for &b in src {
                    if self.stderr.try_push(b, budget).is_err() {
                        return -ENOMEM;
                    }
                }
                src.len() as i64
            }
            Action::Vfs { vfs_handle, offset } => match vfs.write_file(vfs_handle, offset, src) {
                Ok(n) => {
                    if pos_override.is_none()
                        && let Some(opening) = self.openings.get_mut(at)
                        && let ZoneFdKind::VfsFile { offset: off, .. } = &mut opening.kind
                    {
                        *off = off.saturating_add(n);
                    }
                    n as i64
                }
                Err(VfsError::PermissionDenied) => -EACCES,
                Err(_) => -EINVAL,
            },
        }
    }

    fn read_fd_bytes(
        &mut self,
        fd: i32,
        dst: &mut [u8],
        pos_override: Option<usize>,
        vfs: &VfsRuntime,
    ) -> i64 {
        let Some(at) = self.opening_of(fd) else {
            return -EBADF;
        };
        enum Action {
            Stdin { offset: usize },
            Vfs { vfs_handle: u64, offset: usize },
        }
        let action = match &self.openings.as_slice()[at].kind {
            ZoneFdKind::Stdout | ZoneFdKind::Stderr | ZoneFdKind::GraftPipeWrite { .. } => {
                return -EBADF;
            }
            ZoneFdKind::Stdin { offset } => Action::Stdin { offset: *offset },
            ZoneFdKind::VfsFile {
                vfs_handle, offset, ..
            } => Action::Vfs {
                vfs_handle: *vfs_handle,
                offset: pos_override.unwrap_or(*offset),
            },
            ZoneFdKind::GraftPipeRead { .. } => return -EINVAL,
            // `wait_calls` reads from it.
            ZoneFdKind::Made(_) => return -EINVAL,
        };
        match action {
            Action::Stdin { offset } => {
                let avail = self.stdin.len().saturating_sub(offset);
                let n = dst.len().min(avail);
                dst[..n].copy_from_slice(&self.stdin[offset..offset + n]);
                if let Some(opening) = self.openings.get_mut(at)
                    && let ZoneFdKind::Stdin { offset: off } = &mut opening.kind
                {
                    *off = off.saturating_add(n);
                }
                n as i64
            }
            Action::Vfs { vfs_handle, offset } => {
                let n = match vfs.read_file(vfs_handle, offset, dst) {
                    Ok(n) => n,
                    Err(VfsError::InvalidNode) => return -EINVAL,
                    Err(VfsError::PermissionDenied | VfsError::LabelDenied) => return -EACCES,
                    Err(_) => return -EBADF,
                };
                if pos_override.is_none()
                    && let Some(opening) = self.openings.get_mut(at)
                    && let ZoneFdKind::VfsFile { offset: off, .. } = &mut opening.kind
                {
                    *off = off.saturating_add(n);
                }
                n as i64
            }
        }
    }

    /// How many bytes [`Self::read_fd_bytes`] would find now, or the errno that
    /// it would give.
    fn ready(&self, fd: i32, pos_override: Option<usize>, vfs: &VfsRuntime) -> Result<usize, i64> {
        let at = self.opening_of(fd).ok_or(-EBADF)?;
        let (size, place) = match &self.openings.as_slice()[at].kind {
            ZoneFdKind::Stdout | ZoneFdKind::Stderr | ZoneFdKind::GraftPipeWrite { .. } => {
                return Err(-EBADF);
            }
            ZoneFdKind::GraftPipeRead { .. } => return Err(-EINVAL),
            ZoneFdKind::Stdin { offset } => (self.stdin.len(), *offset),
            ZoneFdKind::VfsFile {
                node_key, offset, ..
            } => (vfs.node(*node_key).map_or(0, |n| n.size_bytes), *offset),
            ZoneFdKind::Made(_) => return Err(-EINVAL),
        };
        Ok(size.saturating_sub(pos_override.unwrap_or(place)))
    }

    /// Give `kind` the lowest free descriptor. `flags` has what `F_GETFL` is to
    /// report, and `O_CLOEXEC` if the descriptor closes on `execve`.
    fn open_fd(
        &mut self,
        kind: ZoneFdKind,
        flags: u64,
        graft: &GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<i32, i64> {
        let mut numbers = 0..self.fds_end(graft);
        let fd = numbers.find(|&fd| self.slot(fd).is_none()).ok_or(-EMFILE)?;
        let mut openings = self.openings.as_slice().iter();
        let free = openings.position(|opening| opening.names == 0);
        let slot = ZoneFdSlot {
            fd,
            joining: false,
            closes: flags & O_CLOEXEC != 0,
            opening: free.unwrap_or(self.openings.len()),
        };
        let opening = ZoneOpening {
            names: 1,
            flags: flags & !O_CLOEXEC,
            kind,
        };
        self.fds.try_push(slot, budget).map_err(|_| -ENOMEM)?;
        let kept = match free.and_then(|at| self.openings.get_mut(at)) {
            Some(free) => {
                *free = opening;
                Ok(())
            }
            None => self.openings.try_push(opening, budget),
        };
        if kept.is_err() {
            let _ = self.fds.pop();
            return Err(-ENOMEM);
        }
        self.highest = self.highest.max(fd);
        Ok(fd)
    }

    /// Give up descriptor `fd`, and its file with the last one.
    fn close_fd(
        &mut self,
        fd: i32,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
    ) -> Option<i64> {
        let slot = self.slot(fd)?;
        let (at, joining) = (slot.opening, slot.joining);
        self.fds.retain(|slot| slot.fd != fd);
        let opening = self.openings.get_mut(at)?;
        opening.names = opening.names.saturating_sub(1);
        let Opened {
            file,
            opening: number,
        } = opening.kind.opened(self.pid, at);
        // Any descriptor of a file ends the locks of the process on it, but not one
        // for its path alone.
        if !joining && opening.flags & O_PATH == 0 {
            graft.locks.closed(self.pid, file);
        }
        if opening.names > 0 {
            return Some(0);
        }
        graft.locks.ended(number);
        match opening.kind {
            ZoneFdKind::VfsFile {
                vfs_handle,
                node_key,
                fifo,
                ..
            } => {
                if let Some(end) = fifo {
                    self.leave_fifo(node_key, end, graft);
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "close(2) retires the FD slot; VfsRuntime::close_handle only fails with InvalidHandle if already closed"
                )]
                let _ = vfs.close_handle(vfs_handle);
            }
            ZoneFdKind::GraftPipeRead { graft_fd, .. }
            | ZoneFdKind::GraftPipeWrite { graft_fd, .. } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "close(2) retires the FD slot; Graft pipe close only fails if the peer handle was already retired"
                )]
                let _ = graft.sys_close(self.pid, graft_fd);
            }
            _ => {}
        }
        graft.sets.closed(own_opening(self.pid, at));
        Some(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_syscall(
        &mut self,
        nr: u64,
        args: [u64; 6],
        mem: &mut UserAddressSpace,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<i64, GraftExecFault> {
        self.syscalls_executed += 1;
        self.sample_cpu(graft)?;
        vfs.set_date(graft.date());
        let Some(call) = decode_probed_syscall(self.isa, nr) else {
            // Unfiltered unknown syscall -> record gap via GraftTier0Runtime and return -ENOSYS!
            let res = graft
                .dispatch_raw_trap(self.pid, nr, budget)
                .map_err(GraftExecFault::Graft)?;
            return Ok(res);
        };
        if let Some(code) = calls::exit_code(call, args) {
            self.exited = Some(i32::from(code));
            return Ok(0);
        }
        let mut caller = graft
            .caller(self.pid, Some(mem))
            .map_err(GraftExecFault::Graft)?;
        let Ok(shared) = calls::answer(&mut caller, call, args);
        if let Some(answer) = shared {
            return Ok(answer);
        }
        let Ok(signals) = signal_calls::answer(&mut caller, call, args, budget);
        if let Some(signal_calls::Outcome::Return(answer)) = signals {
            return Ok(answer);
        }
        if matches!(call, Tier0Call::RtSigsuspend | Tier0Call::Pause) {
            let Ok(refused) = signal_calls::suspend(&mut caller, call, args);
            return match refused {
                Some(errno) => Ok(errno),
                None => graft.stays(self.pid, GraftExecFault::WaitsForSignal),
            };
        }
        let mut files = LabFiles {
            nr,
            io: self,
            mem,
            vfs,
            graft,
            budget,
        };
        // First, as `fcntl` does more than lock.
        match lock_calls::answer(&mut files, call, args)? {
            Some(lock_calls::Outcome::Return(answer)) => return Ok(answer),
            // The lab runs nothing else until this program has ended.
            Some(lock_calls::Outcome::Wait(_)) => {
                return graft.stays(self.pid, GraftExecFault::WaitsForLock);
            }
            None => {}
        }
        if signals == Some(signal_calls::Outcome::Stops) {
            return Ok(files.missing(-ENOSYS));
        }
        if let Some(answer) = file_calls::answer(&mut files, call, args)? {
            return Ok(answer);
        }
        if let Some(answer) = name_calls::answer(&mut files, call, args)? {
            return Ok(answer);
        }
        if let Some(answer) = stat_calls::answer(&mut files, call, args)? {
            return Ok(answer);
        }
        if let Some(answer) = memory_calls::answer(&mut files, call, args)? {
            return Ok(answer);
        }
        if let Some(answer) = wait_calls::answer(&mut files, call, args)? {
            return Ok(answer);
        }

        match call {
            Tier0Call::Wait4 => {
                let waited = graft.sys_wait4(self.pid, args, mem);
                match waited.map_err(GraftExecFault::Graft)? {
                    process_calls::Outcome::Return(answer) => Ok(answer),
                    // The lab runs nothing else until this program has ended.
                    process_calls::Outcome::Wait(_) => {
                        graft.stays(self.pid, GraftExecFault::WaitsForChild)
                    }
                }
            }

            _ => graft
                .dispatch_raw_trap(self.pid, nr, budget)
                .map_err(GraftExecFault::Graft),
        }
    }
}

/// The longest path, with its NUL.
const MAX_LAB_PATH: usize = LONGEST_PATH + 1;

/// What a program is told for an error that stopped its call on a path.
fn vfs_errno(error: VfsError) -> i64 {
    match error {
        VfsError::EscapeAboveCapability | VfsError::SymlinkEscapeRefused => -EPERM,
        VfsError::NotFound => -ENOENT,
        VfsError::NotDirectory => -ENOTDIR,
        VfsError::SymlinkLoop => -ELOOP,
        VfsError::AlreadyExists => -EEXIST,
        VfsError::PermissionDenied | VfsError::LabelDenied => -EACCES,
        VfsError::OutOfMemory => -ENOMEM,
        _ => -EINVAL,
    }
}

/// The open files and the memory of a program that the lab runs, for
/// [`file_calls::answer`] and [`memory_calls::answer`].
struct LabFiles<'a, 'b> {
    /// The number of the call that it makes.
    nr: u64,
    io: &'a mut ZoneProcIo<'b>,
    mem: &'a mut UserAddressSpace,
    vfs: &'a mut VfsRuntime,
    graft: &'a mut GraftTier0Runtime,
    budget: &'a mut AllocBudget,
}

impl LabFiles<'_, '_> {
    fn opening(&self, fd: u32) -> Option<&ZoneOpening> {
        let at = self.io.opening_of(fd as i32)?;
        self.io.openings.as_slice().get(at)
    }

    fn opening_mut(&mut self, fd: u32) -> Option<&mut ZoneOpening> {
        let at = self.io.opening_of(fd as i32)?;
        self.io.openings.get_mut(at)
    }

    fn kind(&self, fd: u32) -> Option<&ZoneFdKind> {
        self.opening(fd).map(|opening| &opening.kind)
    }

    /// The page that `at` is in.
    fn page(&self, at: u64) -> Option<&MappedPage> {
        self.mem.pages.as_slice().get(self.mem.find_page(at)?)
    }

    /// Record that the program asked for something that it would get from Linux,
    /// and that it is told `errno`. This says what it is told.
    fn missing(&mut self, errno: i64) -> i64 {
        let gap = UnsupportedCallGapRecord {
            pid: self.io.pid,
            isa: self.io.isa,
            syscall_nr: self.nr,
            in_part: true,
            returned_errno: errno,
        };
        let recorded = self.graft.record_gap(gap, self.budget);
        recorded.map_or(-ENOMEM, |()| errno)
    }

    /// The path at `va`. One that is longer than the lab takes, or that is not text,
    /// is a gap.
    fn path_at(&mut self, va: u64) -> Result<FallibleVec<u8>, i64> {
        match self.mem.read_cstr(va, MAX_LAB_PATH, self.budget) {
            Ok(path) if core::str::from_utf8(path.as_slice()).is_ok() => Ok(path),
            Ok(_) => Err(self.missing(-EINVAL)),
            Err(GraftExecFault::OutOfMemory) => Err(-ENOMEM),
            Err(_) => {
                let is_long = self.mem.read_bytes(va, &mut [0; MAX_LAB_PATH]).is_ok();
                Err(if is_long { -ENAMETOOLONG } else { -EFAULT })
            }
        }
    }

    /// What a program is told whose call the file system refuses. It is a gap that nothing
    /// can be given a name which is longer than the lab takes.
    fn unresolved(&mut self, error: VfsError) -> i64 {
        match error {
            VfsError::InvalidName => self.missing(-EINVAL),
            other => vfs_errno(other),
        }
    }

    /// What is at a name. Nothing has one that is longer than the lab takes.
    fn node_at(&mut self, at: At<'_, NodeKey>) -> Result<Option<VfsNode>, i64> {
        if self.vfs.node(*at.dir).map_err(vfs_errno)?.unlinked {
            return Err(-ENOENT);
        }
        match self.vfs.child(*at.dir, name_of(at)?) {
            Err(VfsError::InvalidName) => Ok(None),
            node => node.map_err(vfs_errno),
        }
    }

    /// Whether the file came from `memfd_create`. It is none of the zone's files then.
    fn is_nameless(&self, key: NodeKey) -> bool {
        self.vfs.node(key).is_ok_and(|node| node.seals.is_some())
    }

    /// The file whose mode or times a call changes. Doctrine C12: that is as much a
    /// change of the zone's files as any other. The lab keeps neither for a pipe.
    fn changing(&mut self, node: &LabNode) -> Result<NodeKey, i64> {
        match *node {
            LabNode::File(key) if self.is_nameless(key) => Ok(key),
            _ if !self.io.zone_root_rights.contains(Rights::WRITE) => Err(-EACCES),
            LabNode::File(key) => Ok(key),
            LabNode::Pipe(_) => Err(self.missing(-EINVAL)),
        }
    }

    fn file_type(kind: NodeKind) -> u16 {
        match kind {
            NodeKind::Directory => S_IFDIR as u16,
            NodeKind::Symlink => S_IFLNK as u16,
            NodeKind::File => S_IFREG as u16,
            NodeKind::Fifo => S_IFIFO as u16,
            NodeKind::Socket => S_IFSOCK as u16,
        }
    }

    /// What the user may do with the file `key`.
    fn there(&self, key: NodeKey) -> Result<There<LabNode>, i64> {
        let node = self.vfs.node(key).map_err(vfs_errno)?;
        let each = [R_OK, W_OK, X_OK].into_iter();
        Ok(There {
            node: LabNode::File(key),
            kind: match node.kind {
                NodeKind::File => Kind::File,
                NodeKind::Directory => Kind::Dir,
                NodeKind::Symlink | NodeKind::Fifo | NodeKind::Socket => Kind::Stream,
            },
            may: each
                .filter(|&bit| self.may(&node, bit as u16).is_ok())
                .sum(),
            is_read_only: false,
            is_own: node.uid == self.io.uid,
            sealed: sealed(&node),
        })
    }

    /// Make something that has the name `at`. It belongs to the user. A symbolic link comes
    /// with what it says.
    fn create(
        &mut self,
        at: At<'_, NodeKey>,
        (kind, says): (NodeKind, Option<&str>),
        mode: u16,
    ) -> Result<NodeKey, i64> {
        let (dir, name) = (*at.dir, name_of(at)?);
        let ino = self.io.next_inode_id;
        self.io.next_inode_id += 1;
        let (uid, gid) = (self.io.uid, self.io.gid);
        let new = self
            .vfs
            .create_entry(dir, name, ino, kind, says, uid, gid, mode, 0, self.budget);
        new.map_err(|error| self.unresolved(error))
    }

    fn open_node(
        &mut self,
        key: NodeKey,
        rights: Rights,
        cred: Option<PosixCred>,
    ) -> Result<u64, i64> {
        let (pid, zone) = (self.io.pid, self.io.zone_id_u64);
        self.vfs
            .open_node(pid, zone, key, rights, 0, cred, self.budget)
            .map_err(vfs_errno)
    }

    /// Doctrine C12: whatever was decided, no descriptor and no change here goes beyond what
    /// the zone was granted.
    fn open_or_make(
        &mut self,
        what: LabOpens,
        how: How,
        fifo: Option<FifoEnd>,
    ) -> Result<u32, i64> {
        let How {
            opening,
            step,
            mode,
        } = how;
        let on = |on: bool, right: Rights| if on { right } else { Rights::NONE };
        let rights = on(opening.reads(), Rights::READ).union(on(opening.writes(), Rights::WRITE));
        let changes = on(step != Step::Open, Rights::WRITE);
        if !rights.union(changes).is_subset_of(self.io.zone_root_rights) {
            return Err(-EACCES);
        }
        let user = PosixCred {
            uid: self.io.uid,
            gid: self.io.gid,
        };
        let (key, cred) = match (step, &what.name) {
            (Step::Create, Some(name)) => {
                let at = At {
                    dir: &what.key,
                    name: name.as_slice(),
                };
                // Its mode is for whoever opens it next.
                (self.create(at, (NodeKind::File, None), mode)?, None)
            }
            (Step::Empty, _) => {
                self.cut_to(what.key, 0)?;
                (what.key, Some(user))
            }
            _ => (what.key, Some(user)),
        };
        let vfs_handle = self.open_node(key, rights, cred)?;
        let first = fifo.is_some() && !self.io.fifos.as_slice().iter().any(|q| q.key == key);
        if first {
            let queue = LabFifo {
                key,
                queue: PipeQueue::new(),
            };
            if self.io.fifos.try_push(queue, self.budget).is_err() {
                self.vfs.close_handle(vfs_handle).map_err(vfs_errno)?;
                return Err(-ENOMEM);
            }
        }
        let kind = ZoneFdKind::VfsFile {
            vfs_handle,
            node_key: key,
            fifo,
            offset: 0,
            can_read: opening.reads(),
            can_write: opening.writes(),
        };
        let opened = self.io.open_fd(kind, 0, self.graft, self.budget);
        if opened.is_err() {
            if first {
                let _ = self.io.fifos.pop();
            }
            self.vfs.close_handle(vfs_handle).map_err(vfs_errno)?;
        } else if let Some(end) = fifo {
            self.io.join_fifo(key, end);
        }
        opened.map(|fd| fd as u32)
    }

    fn move_fifo(
        &mut self,
        handle: u64,
        way: file_calls::Way,
        parts: &[file_calls::Part],
    ) -> Result<usize, i64> {
        let writing = way == file_calls::Way::Write;
        let right = if writing { Rights::WRITE } else { Rights::READ };
        let key = self.vfs.fifo_key(handle, right).map_err(vfs_errno)?;
        let (readers, writers) = self.io.fifo_sides(key);
        let queues = &mut self.io.fifos;
        let at = queues.as_slice().iter().position(|q| q.key == key);
        let fifo = at.and_then(|at| queues.get_mut(at)).ok_or(-EBADF)?;
        let peer = if writing { readers } else { writers };
        let (done, bits) = fifo
            .queue
            .parts(way, peer, self.mem, parts)
            .map_err(|errno| -errno)?;
        if bits != 0 {
            self.io.fifo_news(key, bits, self.graft);
        }
        Ok(done)
    }

    /// Give the regular file `key`, which the user may write, the size `size`.
    fn cut_to(&mut self, key: NodeKey, size: usize) -> Result<(), i64> {
        let user = PosixCred {
            uid: self.io.uid,
            gid: self.io.gid,
        };
        let writer = self.open_node(key, Rights::WRITE, Some(user))?;
        let cut = self.vfs.truncate_file(writer, size);
        self.vfs.close_handle(writer).map_err(vfs_errno)?;
        cut.map_err(vfs_errno)
    }

    /// Whether the program can use `node` in all the ways of `need`, which are the
    /// bits of a mode: its zone was granted them, no label is in the way, and its
    /// user is allowed them. A file from `memfd_create` is none of the zone's, so no
    /// right of the zone is asked for.
    fn may(&self, node: &VfsNode, need: u16) -> Result<(), i64> {
        let granted = match node.seals {
            Some(_) => Rights::READ.union(Rights::WRITE),
            None => self.io.zone_root_rights,
        };
        let user = PosixCred {
            uid: self.io.uid,
            gid: self.io.gid,
        };
        let allowed = (need & 0o4 == 0 || granted.contains(Rights::READ))
            && (need & 0o2 == 0 || granted.contains(Rights::WRITE))
            && node.label_conf == 0
            && user.may(node, need);
        if allowed { Ok(()) } else { Err(-EACCES) }
    }

    /// Move one part, in as many pieces as it takes. The first piece that does
    /// not move whole is the last.
    fn move_part(
        &mut self,
        fd: u32,
        way: file_calls::Way,
        at: Option<u64>,
        (va, len): file_calls::Part,
    ) -> i64 {
        let mut done = 0;
        while done < len {
            let piece = (va + done, (len - done).min(VFS_FILE_MAX_BYTES as u64));
            let at = at.map(|at| at.saturating_add(done));
            let moved = match way {
                file_calls::Way::Read => self.read_piece(fd, at, piece),
                file_calls::Way::Write => self.write_piece(fd, at, piece),
            };
            if moved < 0 && done == 0 {
                return moved;
            }
            let moved = moved.max(0) as u64;
            done += moved;
            if moved < piece.1 {
                break;
            }
        }
        done as i64
    }

    fn read_piece(&mut self, fd: u32, at: Option<u64>, (va, len): file_calls::Part) -> i64 {
        let (fd, at) = (fd as i32, at.map(|at| at as usize));
        let ready = match self.io.ready(fd, at, self.vfs) {
            Ok(ready) => ready.min(len as usize),
            Err(errno) => return errno,
        };
        let mut bytes = [0u8; VFS_FILE_MAX_BYTES];
        let bytes = &mut bytes[..ready.min(VFS_FILE_MAX_BYTES)];
        // Check before a read can advance the file offset.
        if self.mem.check_writable(va, bytes.len()).is_err() {
            return -EFAULT;
        }
        let got = self.io.read_fd_bytes(fd, bytes, at, self.vfs);
        let read = usize::try_from(got).map_or(&[][..], |got| &bytes[..got]);
        match self.mem.write_bytes(va, read) {
            Ok(()) => got,
            Err(_) => -EFAULT,
        }
    }

    fn write_piece(&mut self, fd: u32, at: Option<u64>, (va, len): file_calls::Part) -> i64 {
        use file_calls::Files;
        let (place, size) = self.place(fd);
        let flags = self.opening(fd).map_or(0, |opening| opening.flags);
        // `pwrite(2)`: on Linux a call that names a place appends as well.
        let appends = flags & O_APPEND != 0;
        let end = size.filter(|_| appends);
        let start = end.or(at).unwrap_or(place);
        let room = match self.kind(fd) {
            Some(ZoneFdKind::VfsFile { .. }) => VFS_FILE_MAX_BYTES.saturating_sub(start as usize),
            _ => VFS_FILE_MAX_BYTES,
        };
        if room == 0 {
            return -EFBIG;
        }
        let mut bytes = [0u8; VFS_FILE_MAX_BYTES];
        let bytes = &mut bytes[..room.min(len as usize).min(VFS_FILE_MAX_BYTES)];
        if self.mem.read_bytes(va, bytes).is_err() {
            let dated = match self.kind(fd) {
                Some(&ZoneFdKind::VfsFile { vfs_handle, .. }) => self.vfs.date_write(vfs_handle),
                _ => Ok(()),
            };
            return dated.map_or_else(vfs_errno, |()| -EFAULT);
        }
        if at.is_none() {
            self.set_place(fd, start);
        }
        let at = at.map(|_| start as usize);
        self.io
            .write_fd_bytes(fd as i32, bytes, at, self.vfs, self.budget)
    }
}

impl calls::Program for LabFiles<'_, '_> {
    /// What a program that waits for ever ends with.
    type Stop = GraftExecFault;

    fn isa(&self) -> TargetIsa {
        self.io.isa
    }

    fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Self::Stop> {
        Ok(self.mem.read_bytes(va, into).map_err(|_| -EFAULT))
    }

    fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Self::Stop> {
        Ok(self.mem.write_bytes(va, from).map_err(|_| -EFAULT))
    }
}

impl file_calls::Files for LabFiles<'_, '_> {
    fn open(&self, fd: u32) -> Option<file_calls::Open> {
        use file_calls::Open;
        let opening = self.opening(fd)?;
        if opening.flags & O_PATH != 0 {
            return None;
        }
        Some(match &opening.kind {
            ZoneFdKind::Stdin { .. } | ZoneFdKind::GraftPipeRead { .. } => {
                Open::new(Kind::Stream, true, false)
            }
            ZoneFdKind::Stdout | ZoneFdKind::Stderr | ZoneFdKind::GraftPipeWrite { .. } => {
                Open::new(Kind::Stream, false, true)
            }
            ZoneFdKind::VfsFile {
                fifo: Some(end), ..
            } => Open::new(Kind::Stream, end.reads(), end.writes()),
            ZoneFdKind::VfsFile {
                node_key,
                can_read,
                can_write,
                ..
            } => {
                let node = self.vfs.node(*node_key);
                let kind = if node.is_ok_and(|n| n.kind == NodeKind::Directory) {
                    Kind::Dir
                } else {
                    Kind::File
                };
                Open::new(kind, *can_read, *can_write)
            }
            ZoneFdKind::Made(_) => Open::new(Kind::Counter, true, true),
        })
    }

    fn place(&self, fd: u32) -> (u64, Option<u64>) {
        let (place, size) = match self.kind(fd) {
            Some(ZoneFdKind::VfsFile {
                node_key, offset, ..
            }) => {
                let node = self.vfs.node(*node_key);
                (*offset, node.map_or(0, |n| n.size_bytes))
            }
            _ => (0, 0),
        };
        (place as u64, Some(size as u64))
    }

    fn set_place(&mut self, fd: u32, place: u64) {
        if let Some(opening) = self.opening_mut(fd)
            && let ZoneFdKind::VfsFile { offset, .. } = &mut opening.kind
        {
            *offset = place as usize;
        }
    }

    fn transfer(
        &mut self,
        fd: u32,
        way: file_calls::Way,
        at: Option<u64>,
        parts: &[file_calls::Part],
    ) -> Result<i64, Self::Stop> {
        let Some(opening) = self.opening(fd) else {
            return Ok(-EBADF);
        };
        let nonblock = opening.flags & O_NONBLOCK != 0;
        let moved = match opening.kind {
            ZoneFdKind::Made(_) => return wait_calls::transfer(self, fd, way, parts),
            ZoneFdKind::VfsFile {
                vfs_handle,
                fifo: Some(_),
                ..
            } => self.move_fifo(vfs_handle, way, parts),
            ZoneFdKind::GraftPipeRead { graft_fd, .. }
            | ZoneFdKind::GraftPipeWrite { graft_fd, .. } => {
                let mem = &mut *self.mem;
                self.graft
                    .on_pipe(self.io.pid, graft_fd, way, |queue, peer| {
                        queue.parts(way, peer, mem, parts)
                    })
                    .map_err(|error| match error {
                        GraftError::Errno(errno) => -errno,
                        _ => -EINVAL,
                    })
            }
            _ => {
                return file_calls::part_by_part(at, parts, |at, part| {
                    Ok(self.move_part(fd, way, at, part))
                });
            }
        };
        // No second program can make progress during a blocking lab call.
        match moved {
            Err(errno) if errno == -EAGAIN && !nonblock => Err(GraftExecFault::WaitsForFile),
            Err(errno) => Ok(errno),
            Ok(count) => Ok(count as i64),
        }
    }

    fn resize(&mut self, fd: u32, size: u64) -> Result<i64, Self::Stop> {
        let size = size as usize;
        let at = self.io.opening_of(fd as i32);
        let Some(opening) = at.and_then(|at| self.io.openings.get_mut(at)) else {
            return Ok(-EBADF);
        };
        Ok(match &mut opening.kind {
            ZoneFdKind::VfsFile { .. } if size > VFS_FILE_MAX_BYTES => -EFBIG,
            ZoneFdKind::VfsFile { vfs_handle, .. } => {
                match self.vfs.truncate_file(*vfs_handle, size) {
                    Ok(()) => 0,
                    Err(VfsError::PermissionDenied) => -EACCES,
                    Err(_) => -EINVAL,
                }
            }
            _ => -EINVAL,
        })
    }

    /// The lab keeps files in memory, so all that a sync does here is count.
    fn sync(&mut self, _fd: u32) -> Result<i64, Self::Stop> {
        self.io.fsync_calls += 1;
        Ok(0)
    }

    fn sync_all(&mut self) -> Result<i64, Self::Stop> {
        self.io.fsync_calls += 1;
        Ok(0)
    }

    /// No program of the lab runs another one, so nothing here closes that way.
    /// `F_GETFD` tells what would.
    fn close_range(&mut self, range: core::ops::RangeInclusive<u32>, on_exec: bool) {
        let mut at = 0;
        while let Some(&ZoneFdSlot { fd, .. }) = self.io.fds.as_slice().get(at) {
            // One that closes is not in the list any more, and the next one is here.
            if !range.contains(&(fd as u32)) || self.reserved(fd as u32) {
                at += 1;
            } else if on_exec {
                self.set_closes(fd as u32, true);
                at += 1;
            } else {
                self.io.close_fd(fd, self.vfs, self.graft);
            }
        }
    }

    fn limit(&self) -> u32 {
        self.io.fds_end(self.graft) as u32
    }

    fn reserved(&self, fd: u32) -> bool {
        self.io.slot(fd as i32).is_some_and(|slot| slot.joining)
    }

    fn flags(&self, fd: u32) -> Option<u64> {
        self.opening(fd).map(|opening| opening.flags)
    }

    fn set_flags(&mut self, fd: u32, flags: u64) {
        if let Some(opening) = self.opening_mut(fd) {
            opening.flags = flags;
        }
    }

    fn closes(&self, fd: u32) -> bool {
        self.io.slot(fd as i32).is_some_and(|slot| slot.closes)
    }

    fn set_closes(&mut self, fd: u32, closes: bool) {
        if let Some(slot) = self.io.slot_mut(fd as i32) {
            slot.closes = closes;
        }
    }

    fn copy(&mut self, old: u32, new: u32) -> Result<(), i64> {
        let opening = self.io.opening_of(old as i32).ok_or(-EBADF)?;
        let slot = ZoneFdSlot {
            fd: new as i32,
            joining: false,
            closes: false,
            opening,
        };
        let named = self.io.fds.try_push(slot, self.budget);
        named.map_err(|_| -ENOMEM)?;
        self.io.highest = self.io.highest.max(new as i32);
        if let Some(opening) = self.io.openings.get_mut(opening) {
            opening.names += 1;
        }
        Ok(())
    }

    fn refuse_control(&mut self, _: u64) -> Result<i64, Self::Stop> {
        Ok(self.missing(-EINVAL))
    }

    fn sealed(&self, fd: u32) -> Option<Sealed> {
        match *self.kind(fd)? {
            ZoneFdKind::VfsFile { node_key, .. } => sealed(&self.vfs.node(node_key).ok()?),
            _ => None,
        }
    }

    fn seal(&mut self, fd: u32, seals: u64) -> Result<(), i64> {
        let Some(&ZoneFdKind::VfsFile { node_key, .. }) = self.kind(fd) else {
            return Err(-EBADF);
        };
        self.vfs.set_seals(node_key, seals).map_err(vfs_errno)
    }

    /// It is memory of the program and none of the zone's files, so it takes no right of
    /// the zone. Nothing in the lab shows its name.
    fn open_nameless(&mut self, _: &[u8], how: (u16, u64), flags: u64) -> Result<u32, i64> {
        let ino = self.io.next_inode_id;
        self.io.next_inode_id += 1;
        let user = PosixCred {
            uid: self.io.uid,
            gid: self.io.gid,
        };
        let root = self.io.zone_root_key;
        let made = self.vfs.create_nameless(root, ino, user, how, self.budget);
        let key = made.map_err(vfs_errno)?;
        let opened = self.open_node(key, Rights::READ.union(Rights::WRITE), None);
        let vfs_handle = opened.inspect_err(|_| self.vfs.forget_nameless(key))?;
        let kind = ZoneFdKind::VfsFile {
            vfs_handle,
            node_key: key,
            fifo: None,
            offset: 0,
            can_read: true,
            can_write: true,
        };
        let opened = self.io.open_fd(kind, flags, self.graft, self.budget);
        if opened.is_err() {
            self.vfs.close_handle(vfs_handle).map_err(vfs_errno)?;
        }
        opened.map(|fd| fd as u32)
    }

    fn refuse_huge(&mut self) -> Result<i64, Self::Stop> {
        Ok(self.missing(-EINVAL))
    }

    fn directory(&self, into: &mut [u8; file_calls::MAX_DIRECTORY]) -> Option<usize> {
        let (root, cwd) = (self.io.zone_root_key, self.io.cwd);
        self.vfs.path_beneath(root, cwd, into)
    }

    fn open_pipe(&mut self, flags: u64) -> Result<[u32; 2], i64> {
        // The executor has its own descriptor numbers. Secure room
        // for both ends there before creating a pipe in the launch.
        let mut available = (0..self.io.fds_end(self.graft)).filter(|&n| self.io.slot(n).is_none());
        if available.nth(1).is_none() {
            return Err(-EMFILE);
        }
        let reusable = self
            .io
            .openings
            .as_slice()
            .iter()
            .filter(|file| file.names == 0)
            .take(2)
            .count();
        self.io
            .fds
            .try_reserve(2, self.budget)
            .map_err(|_| -ENOMEM)?;
        self.io
            .openings
            .try_reserve(2 - reusable, self.budget)
            .map_err(|_| -ENOMEM)?;
        let cloexec = flags & O_CLOEXEC != 0;
        let pipe = self.graft.next_pipe_id;
        let made = self.graft.sys_pipe2(self.io.pid, cloexec, self.budget);
        let (read, write) = made.map_err(|error| match error {
            GraftError::OutOfMemory => -ENOMEM,
            GraftError::Errno(errno) => -errno,
            _ => -EINVAL,
        })?;
        let ends = [
            ZoneFdKind::GraftPipeRead {
                graft_fd: read,
                pipe,
            },
            ZoneFdKind::GraftPipeWrite {
                graft_fd: write,
                pipe,
            },
        ];
        let flags = flags & (O_NONBLOCK | O_CLOEXEC);
        let mut fds = [0; 2];
        for (at, end) in ends.into_iter().enumerate() {
            let access = if at == 0 { O_RDONLY } else { O_WRONLY };
            let opened = self
                .io
                .open_fd(end, access | flags, self.graft, self.budget);
            match opened {
                Ok(fd) => fds[at] = fd as u32,
                Err(errno) => {
                    if at > 0 {
                        self.io.close_fd(fds[0] as i32, self.vfs, self.graft);
                    }
                    self.io.rollback_pipe_fds(self.graft, &[read, write][at..]);
                    return Err(errno);
                }
            }
        }
        Ok(fds)
    }

    fn close(&mut self, fd: u32) -> Option<i64> {
        self.io.opening_of(fd as i32)?;
        self.io.close_fd(fd as i32, self.vfs, self.graft)
    }

    fn budget(&mut self) -> &mut AllocBudget {
        self.budget
    }
}

impl wait_calls::Waiting for LabFiles<'_, '_> {
    fn file(&self, fd: u32) -> Option<u64> {
        if self.opening(fd)?.flags & O_PATH != 0 {
            return None;
        }
        self.io
            .number_of(self.io.opening_of(fd as i32)?, self.graft)
    }

    fn table(&self) -> u32 {
        let above = self.io.highest.unsigned_abs() + 1;
        above.next_power_of_two().max(u64::BITS)
    }

    fn shows(&self, file: u64) -> Option<u32> {
        let shown = |file| self.io.shows(file, self.graft);
        let at = self.io.numbered(file);
        let opening = at.and_then(|at| self.io.openings.get(at));
        if opening.is_some_and(|of| matches!(of.kind, ZoneFdKind::Made(Made::Set))) {
            let sets = &self.graft.sets;
            return Some(sets.shows(file, |file| shown(file).unwrap_or(0)));
        }
        shown(file)
    }

    fn made(&mut self, file: u64) -> Option<&mut Made> {
        let at = self.io.numbered(file)?;
        match &mut self.io.openings.get_mut(at)?.kind {
            ZoneFdKind::Made(made) => Some(made),
            _ => None,
        }
    }

    fn sets(&mut self) -> (&mut Sets, &mut AllocBudget) {
        (&mut self.graft.sets, self.budget)
    }

    fn open_made(&mut self, made: Made, flags: u64) -> Result<u32, i64> {
        let kind = ZoneFdKind::Made(made);
        let opened = self
            .io
            .open_fd(kind, O_RDWR | flags, self.graft, self.budget);
        opened.map(|fd| fd as u32)
    }

    fn now(&mut self) -> Result<u64, Self::Stop> {
        let now = self.graft.now_ns();
        while let Some(file) = wait_calls::rings(self.io.made(), now) {
            if let Some(made) = self.made(file) {
                made.rang();
            }
            self.graft.sets.news(file, POLLIN);
        }
        Ok(now)
    }

    /// No call of a program in the lab is made again.
    fn until(&self) -> Option<u64> {
        None
    }

    fn block(&mut self, signals: u64) {
        if let Some(mut own) = self.graft.signals_of(self.io.pid) {
            own.block(signals);
        }
    }

    fn want(&mut self, _: u64, _: u32) {}

    fn want_set(&mut self, _: u64) {}

    fn want_room(&mut self, _: u64, _: u64) {}

    fn listen(&mut self, _: bool) {}

    /// The lab runs nothing else until this program has ended. While it waits, only its
    /// own timers expire and its alarm rings.
    fn wait(&mut self, until: Option<u64>) -> Result<Waited, Self::Stop> {
        let now = self.graft.now_ns();
        let timers = self.io.made().filter_map(|(_, made)| made.next(now));
        let next = timers.chain(until).min();
        let passed = self.graft.passes(self.io.pid, next);
        if !passed.ok_or(GraftExecFault::WaitsForFile)? {
            return Ok(Waited::Again);
        }
        // What is left is of its own time, and not of a timer's.
        let now = self.graft.now_ns();
        self.graft.broken_off = Some(until.map_or(0, |until| until.saturating_sub(now)));
        Ok(Waited::Later(-EINTR))
    }
}

/// The most pages that a program in the lab can have. It is what a program in
/// the booted guest has in its window.
const MOST_PAGES: usize = 4095;

/// What a page gets for `access`.
const fn page_perm(access: Access) -> PagePerm {
    PagePerm {
        read: !matches!(access, Access::None),
        write: matches!(access, Access::ReadWrite),
        exec: matches!(access, Access::ReadExecute),
    }
}

impl lock_calls::Locking for LabFiles<'_, '_> {
    fn process(&self) -> u64 {
        self.io.pid
    }

    fn opened(&self, fd: u32) -> Opened {
        let at = self.io.opening_of(fd as i32).unwrap_or(0);
        let kind = self.kind(fd).unwrap_or(&ZoneFdKind::Stdout);
        kind.opened(self.io.pid, at)
    }

    fn locks(&mut self) -> (&mut Locks, &mut AllocBudget) {
        (&mut self.graft.locks, &mut *self.budget)
    }

    /// No other program of the lab waits while this one runs.
    fn is_deadlock(&mut self, wanted: &Lock) -> Result<bool, CollectionError> {
        let waits = core::iter::empty();
        self.graft.locks.is_deadlock(wanted, waits, self.budget)
    }
}

/// What a path or a descriptor leads to in the lab.
#[derive(Clone, Copy, Debug)]
enum LabNode {
    File(NodeKey),
    /// The pipe with this number, whichever of its ends the descriptor has.
    Pipe(u64),
}

/// What an `open` in the lab is for.
struct LabOpens {
    /// What is there, or the directory for a new file.
    key: NodeKey,
    /// The name of a new file.
    name: Option<FallibleVec<u8>>,
}

/// The names of a zone in the lab, which are all in one file system.
impl name_calls::Names for LabFiles<'_, '_> {
    type Dir = NodeKey;
    type Node = LabNode;
    type Opens = LabOpens;

    fn path(&mut self, va: u64) -> Result<Result<FallibleVec<u8>, i64>, Self::Stop> {
        Ok(self.path_at(va))
    }

    fn root(&mut self) -> NodeKey {
        self.io.zone_root_key
    }

    fn start(&mut self, fd: u32) -> Result<NodeKey, i64> {
        if fd as i32 == AT_FDCWD {
            return Ok(self.io.cwd);
        }
        let ZoneFdKind::VfsFile { node_key, .. } = *self.kind(fd).ok_or(-EBADF)? else {
            return Err(-ENOTDIR);
        };
        match self.vfs.node(node_key).map_err(vfs_errno)?.kind {
            NodeKind::Directory => Ok(node_key),
            NodeKind::File | NodeKind::Symlink | NodeKind::Fifo | NodeKind::Socket => Err(-ENOTDIR),
        }
    }

    fn above(&mut self, dir: &NodeKey) -> Result<NodeKey, i64> {
        if *dir == self.io.zone_root_key {
            return Ok(*dir);
        }
        let node = self.vfs.node(*dir).map_err(vfs_errno)?;
        node.parent.ok_or(-ENOENT)
    }

    fn searches(&mut self, dir: &NodeKey) -> Result<(), i64> {
        let node = self.vfs.node(*dir).map_err(vfs_errno)?;
        self.may(&node, 0o1)
    }

    /// The file system finds the name beneath the root that the zone was granted, and
    /// refuses what has a label that is not for the zone.
    fn next(&mut self, at: At<'_, NodeKey>) -> Result<Next<NodeKey, LabNode>, i64> {
        let (root, from) = (self.io.zone_root_dir_handle, (*at.dir, u64::MAX));
        let key = match self.vfs.resolve_in(root, from, name_of(at)?, false) {
            Ok(key) => key,
            // A directory that was removed has no name to find or to give, and nothing in the
            // lab has one that is longer than it takes.
            Err(VfsError::NotFound | VfsError::InvalidName) => {
                let dir = self.vfs.node(*at.dir).map_err(vfs_errno)?;
                return if dir.unlinked {
                    Err(-ENOENT)
                } else {
                    Ok(Next::Nothing)
                };
            }
            Err(error) => return Err(self.unresolved(error)),
        };
        Ok(match self.vfs.node(key).map_err(vfs_errno)?.kind {
            NodeKind::Directory => Next::Dir(key),
            NodeKind::Symlink => Next::Link(self.there(key)?),
            NodeKind::File | NodeKind::Fifo | NodeKind::Socket => Next::Other(self.there(key)?),
        })
    }

    fn too_long(&mut self, dir: &NodeKey) -> i64 {
        match self.vfs.node(*dir).map_err(vfs_errno) {
            Ok(dir) if dir.unlinked => -ENOENT,
            Ok(_) => -ENAMETOOLONG,
            Err(errno) => errno,
        }
    }

    fn through(&mut self, node: &LabNode) -> Result<Through<NodeKey, LabNode>, i64> {
        let text = self.link(node)?.ok_or(-EINVAL)?;
        Ok(Through::Path(text))
    }

    fn itself(&mut self, dir: &NodeKey) -> Result<There<LabNode>, i64> {
        self.there(*dir)
    }

    fn work_in(&mut self, dir: NodeKey) {
        self.io.cwd = dir;
    }

    fn file_system(&mut self, _dir: &NodeKey) -> Result<FileSystem, i64> {
        Ok(FileSystem {
            id: 0,
            is_read_only: false,
        })
    }

    fn find(&mut self, at: At<'_, NodeKey>) -> Result<Option<Entry>, i64> {
        let node = self.node_at(at)?;
        Ok(node.map(|node| Entry {
            file: node.key.inode_id,
            file_type: Self::file_type(node.kind),
            writes: self.may(&node, 0o2).is_ok(),
        }))
    }

    fn is_beneath(&mut self, dir: &NodeKey, above: At<'_, NodeKey>) -> bool {
        let above = self.node_at(above).ok().flatten();
        above.is_some_and(|above| self.vfs.is_beneath(*dir, above.key))
    }

    fn may_change(&mut self, dir: &NodeKey) -> Result<(), i64> {
        let node = self.vfs.node(*dir).map_err(vfs_errno)?;
        self.may(&node, 0o3)
    }

    /// Doctrine C12: no change here goes beyond what the zone was granted.
    fn allows(&mut self, _change: &Change<'_, NodeKey, LabNode>) -> Result<(), i64> {
        if self.io.zone_root_rights.contains(Rights::WRITE) {
            Ok(())
        } else {
            Err(-EACCES)
        }
    }

    fn deny_device(&mut self, _at: At<'_, NodeKey>) -> i64 {
        self.missing(-EPERM)
    }

    fn apply(&mut self, change: &Change<'_, NodeKey, LabNode>) -> Result<(), i64> {
        let gone = match *change {
            Change::Remove { at, is_dir: true }
            | Change::Rename {
                to: at,
                over: Some(true),
                ..
            } => self.node_at(at)?,
            _ => None,
        };
        if gone.is_some_and(|dir| !self.vfs.is_empty(dir.key)) {
            return Err(-ENOTEMPTY);
        }
        let done = match *change {
            Change::MakeNode { at, kind, mode } => {
                let kind = match kind {
                    NewNode::File => NodeKind::File,
                    NewNode::Fifo => NodeKind::Fifo,
                    NewNode::Socket => NodeKind::Socket,
                };
                return self.create(at, (kind, None), mode).map(|_| ());
            }
            Change::MakeDir { at, mode } => {
                let made = self.create(at, (NodeKind::Directory, None), mode);
                return made.map(|_| ());
            }
            Change::MakeLink { at, text } => {
                // Linux has file systems with less room for it, and this is what they say.
                if text.len() > VFS_FILE_MAX_BYTES {
                    return Err(self.missing(-ENAMETOOLONG));
                }
                // The lab takes only text for a path, so this is text.
                let says = core::str::from_utf8(text).map_err(|_| -EINVAL)?;
                let made = self.create(at, (NodeKind::Symlink, Some(says)), OF_A_LINK);
                return made.map(|_| ());
            }
            Change::AddName { at, file } => {
                let key = self.changing(&file.node)?;
                let added = self.vfs.add_name(*at.dir, name_of(at)?, key, self.budget);
                return added.map_err(|error| self.unresolved(error));
            }
            Change::Remove { at, .. } => self.vfs.unlink(*at.dir, name_of(at)?),
            Change::Rename { from, to, .. } => {
                let (old, new) = (name_of(from)?, name_of(to)?);
                self.vfs.rename(*from.dir, old, *to.dir, new)
            }
        };
        done.map(|_| ()).map_err(|error| self.unresolved(error))
    }

    /// Pipes are in a file system of their own, and so are the files without a name.
    fn kept_in(&mut self, node: &LabNode) -> Result<FileSystem, i64> {
        let id = match *node {
            LabNode::File(key) if self.is_nameless(key) => 2,
            LabNode::File(_) => 0,
            LabNode::Pipe(_) => 1,
        };
        Ok(FileSystem {
            id,
            is_read_only: false,
        })
    }

    fn look_at(&mut self, fd: u32) -> Result<There<LabNode>, i64> {
        let key = if fd as i32 == AT_FDCWD {
            self.io.cwd
        } else {
            match self.kind(fd).ok_or(-EBADF)? {
                ZoneFdKind::VfsFile { node_key, .. } => *node_key,
                ZoneFdKind::GraftPipeRead { pipe, .. }
                | ZoneFdKind::GraftPipeWrite { pipe, .. } => {
                    return Ok(There {
                        node: LabNode::Pipe(*pipe),
                        kind: Kind::Stream,
                        may: R_OK | W_OK,
                        is_read_only: false,
                        is_own: true,
                        sealed: None,
                    });
                }
                // The lab knows no mode for the others.
                _ => return Err(self.missing(-EINVAL)),
            }
        };
        self.there(key)
    }

    fn set_mode(&mut self, node: &LabNode, mode: u16) -> Result<(), i64> {
        let key = self.changing(node)?;
        self.vfs.set_mode(key, mode).map_err(vfs_errno)
    }

    fn cut(&mut self, node: &LabNode, size: u64) -> Result<(), i64> {
        let key = self.changing(node)?;
        match usize::try_from(size) {
            Ok(size) if size <= VFS_FILE_MAX_BYTES => self.cut_to(key, size),
            _ => Err(-EFBIG),
        }
    }

    fn link(&mut self, node: &LabNode) -> Result<Option<FallibleVec<u8>>, i64> {
        let LabNode::File(key) = *node else {
            return Ok(None);
        };
        let node = self.vfs.node(key).map_err(vfs_errno)?;
        let Some(target) = node.symlink_target() else {
            return Ok(None);
        };
        let mut text = FallibleVec::default();
        let copied = text.try_extend_from_slice(target.as_bytes(), self.budget);
        copied.map(|()| Some(text)).map_err(|_| -ENOMEM)
    }

    fn umask(&mut self) -> &mut u16 {
        &mut self.io.umask
    }

    fn refuse_rename(&mut self, _flags: u64) -> i64 {
        self.missing(-EINVAL)
    }

    fn to_open(
        &mut self,
        end: End<NodeKey, LabNode>,
        _opening: Opening,
    ) -> Result<(LabOpens, Found), i64> {
        let (key, name) = match end {
            End::Dir(dir) => (dir, None),
            End::Other(there) => match there.node {
                LabNode::File(key) => (key, None),
                // No path in the lab leads to one yet.
                LabNode::Pipe(_) => return Err(self.missing(-EINVAL)),
            },
            End::Nothing { dir, name } => (dir, Some(name)),
        };
        let node = self.vfs.node(key).map_err(vfs_errno)?;
        let (reads, writes) = (self.may(&node, 0o4), self.may(&node, 0o2));
        let found = match node.kind {
            _ if name.is_some() => Found::Nothing(self.may(&node, 0o3)),
            NodeKind::Symlink => Found::Link,
            NodeKind::Directory => Found::Dir(reads),
            NodeKind::File => Found::File { reads, writes },
            NodeKind::Fifo => Found::Fifo { reads, writes },
            NodeKind::Socket => Found::File {
                reads: reads.and(Err(-ENXIO)),
                writes: writes.and(Err(-ENXIO)),
            },
        };
        Ok((LabOpens { key, name }, found))
    }

    fn open_it(&mut self, what: LabOpens, how: How) -> Result<Result<u32, i64>, Self::Stop> {
        let fifo = if !how.opening.path_only()
            && what.name.is_none()
            && self
                .vfs
                .node(what.key)
                .is_ok_and(|n| n.kind == NodeKind::Fifo)
        {
            let (readers, writers) = self.io.fifo_sides(what.key);
            let end = match FifoEnd::new(how.opening, readers, writers) {
                Ok(end) => end,
                Err(errno) => return Ok(Err(errno)),
            };
            Some(end)
        } else {
            None
        };
        let waits = fifo.is_some_and(|end| !end.met()) && how.opening.flags() & O_NONBLOCK == 0;
        if waits && !self.graft.has_sibling(self.io.pid) {
            return Err(GraftExecFault::WaitsForFile);
        }
        let opened = self.open_or_make(what, how, fifo);
        if waits && let Ok(fd) = opened {
            self.graft.delay = Some(LabDelay::OpenFifo(fd as i32));
        }
        Ok(opened)
    }

    fn refuse_open(&mut self, _lacks: Lacks, errno: i64) -> i64 {
        self.missing(errno)
    }
}

impl stat_calls::Stats for LabFiles<'_, '_> {
    fn about(&mut self, node: &LabNode) -> Result<About, i64> {
        let key = match *node {
            LabNode::File(key) => key,
            LabNode::Pipe(pipe) => {
                return Ok(About {
                    device: 2,
                    file: pipe,
                    mode: S_IFIFO as u16 | 0o600,
                    links: 1,
                    uid: self.io.uid,
                    gid: self.io.gid,
                    special: (0, 0),
                    size: 0,
                    sectors: 0,
                    block: LAB_BLOCK,
                    times: FileTimes::new(stat_calls::date_at(0)),
                    born: None,
                    mount: 2,
                });
            }
        };
        let node = self.vfs.node(key).map_err(vfs_errno)?;
        let size = node.size_bytes as u64;
        let device = if node.seals.is_some() { 3 } else { 1 };
        Ok(About {
            device,
            file: key.inode_id,
            mode: Self::file_type(node.kind) | node.mode,
            links: self.vfs.links(key),
            uid: node.uid,
            gid: node.gid,
            special: (0, 0),
            size,
            sectors: size.div_ceil(u64::from(LAB_BLOCK)) * u64::from(LAB_BLOCK / SECTOR),
            block: LAB_BLOCK,
            times: node.times,
            born: Some(node.born),
            mount: device.into(),
        })
    }

    fn date(&mut self) -> Result<Moment, Self::Stop> {
        Ok(self.graft.date())
    }

    fn set_times(
        &mut self,
        node: &LabNode,
        times: [Option<Moment>; 2],
        date: Moment,
    ) -> Result<(), i64> {
        let key = self.changing(node)?;
        self.vfs.set_date(date);
        self.vfs.set_times(key, times).map_err(vfs_errno)
    }

    /// The files of the lab are in memory, and nothing says how many there can be. What a
    /// file system cannot say is 0 (`statfs(2)`).
    fn holds(&mut self, node: &LabNode) -> Result<Holds, i64> {
        let (kind, mounted) = match *node {
            // No file here remembers when it was read.
            LabNode::File(_) => (TMPFS_MAGIC, ST_NOATIME),
            LabNode::Pipe(_) => (PIPEFS_MAGIC, 0),
        };
        Ok(Holds {
            kind,
            block: u64::from(LAB_BLOCK),
            mounted,
            ..Holds::default()
        })
    }
}

/// What `stat` counts the size of a file on a disk in.
const SECTOR: u32 = 512;
/// The bytes that a file of the lab takes up at least, unless it is empty.
const LAB_BLOCK: u32 = 8 * SECTOR;

/// All files of the lab are in memory, and those that have a name are sealed against seals.
fn sealed(node: &VfsNode) -> Option<Sealed> {
    (node.kind == NodeKind::File).then(|| Sealed {
        seals: node.seals.unwrap_or(F_SEAL_SEAL),
        mode: node.mode,
        size: node.size_bytes as u64,
    })
}

/// A name that [`LabFiles::path_at`] let through is text.
fn name_of<'a>(at: At<'a, NodeKey>) -> Result<&'a str, i64> {
    core::str::from_utf8(at.name).map_err(|_| -EINVAL)
}

impl memory_calls::Memory for LabFiles<'_, '_> {
    fn page_size(&self) -> u64 {
        self.mem.page_size()
    }

    fn room(&self) -> Range<u64> {
        self.mem.room.clone()
    }

    fn page_from(&self, from: u64) -> Option<u64> {
        self.mem.bases().filter(|&page| page >= from).min()
    }

    fn page_before(&self, before: u64) -> Option<u64> {
        self.mem.bases().filter(|&page| page < before).max()
    }

    fn access(&self, at: u64) -> Access {
        match self.page(at).map(|page| page.perm) {
            Some(PagePerm { exec: true, .. }) => Access::ReadExecute,
            Some(PagePerm { write: true, .. }) => Access::ReadWrite,
            Some(PagePerm { read: true, .. }) => Access::Read,
            _ => Access::None,
        }
    }

    fn came_empty(&self, at: u64) -> bool {
        self.page(at).is_some_and(|page| page.came_empty)
    }

    fn map(
        &mut self,
        at: Range<u64>,
        access: Access,
        for_file: bool,
    ) -> Result<Result<(), i64>, Self::Stop> {
        let kept = self.mem.bases().filter(|page| !at.contains(page)).count();
        let more = (at.end - at.start) / self.mem.page_size;
        if more > MOST_PAGES.saturating_sub(kept) as u64 {
            return Ok(Err(-ENOMEM));
        }
        self.mem.unmap(&at);
        for page in at.clone().step_by(self.mem.page_size as usize) {
            let mapped = self.mem.map_page(page, page_perm(access), self.budget);
            if mapped.is_err() {
                self.mem.unmap(&at);
                return Ok(Err(-ENOMEM));
            }
            let made = self.mem.find_page(page);
            if let Some(made) = made.and_then(|made| self.mem.pages.get_mut(made)) {
                made.came_empty = !for_file;
            }
        }
        Ok(Ok(()))
    }

    fn unmap(&mut self, at: Range<u64>) -> Result<Result<(), i64>, Self::Stop> {
        self.mem.unmap(&at);
        Ok(Ok(()))
    }

    fn protect(&mut self, at: Range<u64>, access: Access) -> Result<Result<(), i64>, Self::Stop> {
        for page in 0..self.mem.pages.len() {
            if let Some(page) = self.mem.pages.get_mut(page)
                && at.contains(&page.base_va)
            {
                page.perm = page_perm(access);
            }
        }
        Ok(Ok(()))
    }

    fn heap(&mut self) -> &mut Heap {
        &mut self.mem.heap
    }

    fn refuse_code(&mut self, _: Tier0Call, _: u64) -> Result<Result<(), i64>, Self::Stop> {
        let told = self.missing(-EACCES);
        Ok(if told == -EACCES { Ok(()) } else { Err(told) })
    }

    fn refuse_discard(&mut self) -> Result<Result<(), i64>, Self::Stop> {
        let told = self.missing(-EINVAL);
        Ok(if told == -EINVAL { Ok(()) } else { Err(told) })
    }

    fn refuse_shared(&mut self) -> Result<Result<(), i64>, Self::Stop> {
        let told = self.missing(-EINVAL);
        Ok(if told == -EINVAL { Ok(()) } else { Err(told) })
    }
}

// ============================================================================
// Clean-Room Safe x86_64 Static ELF64 Stepper (`#![no_std]`, `#![forbid(unsafe_code)]`)
// ============================================================================

/// The registers of a program in the lab, as a signal's frame has them. The lab has
/// none for floating point.
#[derive(Clone, Copy, Default)]
struct LabRegisters {
    pc: u64,
    sp: u64,
    /// Saved across a context switch but outside the signal frame.
    tls: u64,
    flags: u64,
    regs: [u64; 31],
}

/// What runs the instructions of a program.
trait Processor {
    /// Run one. Returns the number and the arguments of the call that it makes, if it
    /// makes one. The program counter is behind it then.
    fn step(
        &mut self,
        mem: &mut UserAddressSpace,
    ) -> Result<Option<(u64, [u64; 6])>, GraftExecFault>;

    /// The call returns `value`.
    fn returns(&mut self, value: u64);

    fn registers(&self) -> LabRegisters;

    fn resumes(&mut self, at: &LabRegisters);
}

/// Where the flags are that the lab has, in the flags register of its ISA: carry, zero,
/// sign and overflow of RFLAGS (Intel SDM volume 1, 3.4.3), and N, Z, C and V of NZCV
/// (Arm ARM C5.2.10).
const RFLAGS: [u32; 4] = [0, 6, 7, 11];
const NZCV: [u32; 4] = [31, 30, 29, 28];

/// The flags register with `flags` in these places.
fn flags_at(places: [u32; 4], flags: [bool; 4]) -> u64 {
    let of = places.into_iter().zip(flags);
    of.fold(0, |all, (at, flag)| all | u64::from(flag) << at)
}

struct X86Cpu {
    regs: [u64; 16], // 0=rax,1=rcx,2=rdx,3=rbx,4=rsp,5=rbp,6=rsi,7=rdi,8..15=r8..r15
    rip: u64,
    fs_base: u64,
    zf: bool,
    sf: bool,
    cf: bool,
    of: bool,
    /// The call that the instruction made.
    call: Option<(u64, [u64; 6])>,
}

impl Processor for X86Cpu {
    fn step(
        &mut self,
        mem: &mut UserAddressSpace,
    ) -> Result<Option<(u64, [u64; 6])>, GraftExecFault> {
        self.run_one(mem)?;
        Ok(self.call.take())
    }

    fn returns(&mut self, value: u64) {
        self.regs[0] = value;
    }

    fn registers(&self) -> LabRegisters {
        let mut regs = [0; 31];
        regs[..16].copy_from_slice(&self.regs);
        LabRegisters {
            pc: self.rip,
            sp: self.regs[4],
            tls: self.fs_base,
            flags: flags_at(RFLAGS, [self.cf, self.zf, self.sf, self.of]),
            regs,
        }
    }

    fn resumes(&mut self, at: &LabRegisters) {
        self.regs.copy_from_slice(&at.regs[..16]);
        (self.rip, self.regs[4]) = (at.pc, at.sp);
        self.fs_base = at.tls;
        [self.cf, self.zf, self.sf, self.of] = RFLAGS.map(|flag| at.flags >> flag & 1 != 0);
    }
}

enum X86Operand {
    Reg(usize),
    Mem(u64),
}

impl X86Cpu {
    fn new(entry_va: u64, initial_sp: u64, fs_base: u64) -> Self {
        let mut regs = [0u64; 16];
        regs[4] = initial_sp;
        Self {
            regs,
            rip: entry_va,
            fs_base,
            zf: false,
            sf: false,
            cf: false,
            of: false,
            call: None,
        }
    }

    fn fetch_u8(&mut self, mem: &UserAddressSpace) -> Result<u8, GraftExecFault> {
        let b = mem.fetch_u8(self.rip)?;
        self.rip = self.rip.wrapping_add(1);
        Ok(b)
    }

    fn fetch_i8(&mut self, mem: &UserAddressSpace) -> Result<i8, GraftExecFault> {
        Ok(self.fetch_u8(mem)? as i8)
    }

    fn fetch_u32(&mut self, mem: &UserAddressSpace) -> Result<u32, GraftExecFault> {
        let v = mem.fetch_u32_le(self.rip)?;
        self.rip = self.rip.wrapping_add(4);
        Ok(v)
    }

    fn fetch_u64(&mut self, mem: &UserAddressSpace) -> Result<u64, GraftExecFault> {
        let v = mem.fetch_u64_le(self.rip)?;
        self.rip = self.rip.wrapping_add(8);
        Ok(v)
    }

    fn decode_modrm(
        &mut self,
        mem: &UserAddressSpace,
        rex_r: bool,
        rex_x: bool,
        rex_b: bool,
    ) -> Result<(usize, X86Operand), GraftExecFault> {
        self.decode_modrm_with_imm(mem, rex_r, rex_x, rex_b, 0)
    }

    fn decode_modrm_with_imm(
        &mut self,
        mem: &UserAddressSpace,
        rex_r: bool,
        rex_x: bool,
        rex_b: bool,
        imm_bytes: u64,
    ) -> Result<(usize, X86Operand), GraftExecFault> {
        let modrm = self.fetch_u8(mem)?;
        let md = modrm >> 6;
        let reg = (((modrm >> 3) & 7) as usize) | if rex_r { 8 } else { 0 };
        let rm_low = (modrm & 7) as usize;
        let rm = rm_low | if rex_b { 8 } else { 0 };

        if md == 3 {
            return Ok((reg, X86Operand::Reg(rm)));
        }
        if md == 0 && rm_low == 5 {
            let disp = self.fetch_u32(mem)? as i32 as i64;
            let addr = self.rip.wrapping_add(imm_bytes).wrapping_add(disp as u64);
            return Ok((reg, X86Operand::Mem(addr)));
        }
        let mut addr = if rm_low == 4 {
            // SIB byte
            let sib = self.fetch_u8(mem)?;
            let scale = 1u64 << (sib >> 6);
            let idx_low = ((sib >> 3) & 7) as usize;
            let idx = idx_low | if rex_x { 8 } else { 0 };
            let base_low = (sib & 7) as usize;
            let base = base_low | if rex_b { 8 } else { 0 };
            let base_val = if md == 0 && base_low == 5 {
                self.fetch_u32(mem)? as i32 as i64 as u64
            } else {
                self.regs[base]
            };
            let idx_val = if idx == 4 {
                0
            } else {
                self.regs[idx].wrapping_mul(scale)
            };
            base_val.wrapping_add(idx_val)
        } else {
            self.regs[rm]
        };
        match md {
            1 => {
                let d = i64::from(self.fetch_i8(mem)?);
                addr = addr.wrapping_add(d as u64);
            }
            2 => {
                let d = i64::from(self.fetch_u32(mem)? as i32);
                addr = addr.wrapping_add(d as u64);
            }
            _ => {}
        }
        Ok((reg, X86Operand::Mem(addr)))
    }

    fn read_op(
        &self,
        op: &X86Operand,
        is_64: bool,
        mem: &UserAddressSpace,
    ) -> Result<u64, GraftExecFault> {
        match *op {
            X86Operand::Reg(r) => {
                if is_64 {
                    Ok(self.regs[r])
                } else {
                    Ok(u64::from(self.regs[r] as u32))
                }
            }
            X86Operand::Mem(addr) => {
                if is_64 {
                    mem.read_u64_le(addr)
                } else {
                    Ok(u64::from(mem.read_u32_le(addr)?))
                }
            }
        }
    }

    fn write_op(
        &mut self,
        op: &X86Operand,
        val: u64,
        is_64: bool,
        mem: &mut UserAddressSpace,
    ) -> Result<(), GraftExecFault> {
        match *op {
            X86Operand::Reg(r) => {
                self.regs[r] = if is_64 { val } else { u64::from(val as u32) };
                Ok(())
            }
            X86Operand::Mem(addr) => {
                if is_64 {
                    mem.write_u64_le(addr, val)
                } else {
                    mem.write_u32_le(addr, val as u32)
                }
            }
        }
    }

    fn set_sub_flags(&mut self, a: u64, b: u64, is_64: bool) -> u64 {
        if is_64 {
            let (res, borrow) = a.overflowing_sub(b);
            let (_, ov) = (a as i64).overflowing_sub(b as i64);
            self.zf = res == 0;
            self.sf = (res as i64) < 0;
            self.cf = borrow;
            self.of = ov;
            res
        } else {
            let (a32, b32) = (a as u32, b as u32);
            let (res, borrow) = a32.overflowing_sub(b32);
            let (_, ov) = (a32 as i32).overflowing_sub(b32 as i32);
            self.zf = res == 0;
            self.sf = (res as i32) < 0;
            self.cf = borrow;
            self.of = ov;
            u64::from(res)
        }
    }

    fn set_add_flags(&mut self, a: u64, b: u64, is_64: bool) -> u64 {
        if is_64 {
            let (res, carry) = a.overflowing_add(b);
            let (_, ov) = (a as i64).overflowing_add(b as i64);
            self.zf = res == 0;
            self.sf = (res as i64) < 0;
            self.cf = carry;
            self.of = ov;
            res
        } else {
            let (a32, b32) = (a as u32, b as u32);
            let (res, carry) = a32.overflowing_add(b32);
            let (_, ov) = (a32 as i32).overflowing_add(b32 as i32);
            self.zf = res == 0;
            self.sf = (res as i32) < 0;
            self.cf = carry;
            self.of = ov;
            u64::from(res)
        }
    }

    fn set_logic_flags(&mut self, res: u64, is_64: bool) -> u64 {
        let masked = if is_64 { res } else { u64::from(res as u32) };
        self.zf = masked == 0;
        self.sf = if is_64 {
            (masked as i64) < 0
        } else {
            (masked as i32) < 0
        };
        self.cf = false;
        self.of = false;
        masked
    }

    fn eval_cc(&self, cc: u8) -> bool {
        match cc & 0x0F {
            0x2 => self.cf,                          // JB
            0x3 => !self.cf,                         // JAE
            0x4 => self.zf,                          // JE
            0x5 => !self.zf,                         // JNE
            0x6 => self.cf || self.zf,               // JBE
            0x7 => !self.cf && !self.zf,             // JA
            0x8 => self.sf,                          // JS
            0x9 => !self.sf,                         // JNS
            0xC => self.sf != self.of,               // JL
            0xD => self.sf == self.of,               // JGE
            0xE => self.zf || (self.sf != self.of),  // JLE
            0xF => !self.zf && (self.sf == self.of), // JG
            _ => false,
        }
    }

    fn alu_op(
        &mut self,
        op_kind: u8,
        a: u64,
        b: u64,
        is_64: bool,
        pc: u64,
        opcode: u32,
    ) -> Result<(u64, bool), GraftExecFault> {
        match op_kind {
            0 => Ok((self.set_add_flags(a, b, is_64), true)), // ADD
            1 => Ok((self.set_logic_flags(a | b, is_64), true)), // OR
            4 => Ok((self.set_logic_flags(a & b, is_64), true)), // AND
            5 => Ok((self.set_sub_flags(a, b, is_64), true)), // SUB
            6 => Ok((self.set_logic_flags(a ^ b, is_64), true)), // XOR
            7 => Ok((self.set_sub_flags(a, b, is_64), false)), // CMP
            _ => Err(GraftExecFault::IllegalInstruction { pc, opcode }),
        }
    }

    fn run_one(&mut self, mem: &mut UserAddressSpace) -> Result<(), GraftExecFault> {
        let pc_start = self.rip;
        let mut b = self.fetch_u8(mem)?;
        let fs = b == 0x64;
        if fs {
            b = self.fetch_u8(mem)?;
        }
        let (mut rex_w, mut rex_r, mut rex_x, mut rex_b) = (false, false, false, false);
        if (0x40..=0x4F).contains(&b) {
            rex_w = (b & 0x08) != 0;
            rex_r = (b & 0x04) != 0;
            rex_x = (b & 0x02) != 0;
            rex_b = (b & 0x01) != 0;
            b = self.fetch_u8(mem)?;
        }
        // Only model FS-relative MOV. Never silently ignore the segment on
        // an instruction whose effective address we do not handle.
        if fs && !matches!(b, 0x89 | 0x8B) {
            return Err(GraftExecFault::IllegalInstruction {
                pc: pc_start,
                opcode: 0x6400 | u32::from(b),
            });
        }

        match b {
            0x90 => Ok(()), // NOP
            0x50..=0x57 => {
                let r = ((b - 0x50) as usize) | if rex_b { 8 } else { 0 };
                let val = self.regs[r];
                self.regs[4] = self.regs[4].wrapping_sub(8);
                mem.write_u64_le(self.regs[4], val)
            }
            0x58..=0x5F => {
                let r = ((b - 0x58) as usize) | if rex_b { 8 } else { 0 };
                let val = mem.read_u64_le(self.regs[4])?;
                self.regs[4] = self.regs[4].wrapping_add(8);
                self.regs[r] = val;
                Ok(())
            }
            0xB8..=0xBF => {
                let r = ((b - 0xB8) as usize) | if rex_b { 8 } else { 0 };
                if rex_w {
                    self.regs[r] = self.fetch_u64(mem)?;
                } else {
                    self.regs[r] = u64::from(self.fetch_u32(mem)?);
                }
                Ok(())
            }
            0x88 => {
                let (reg, dst) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let byte = self.regs[reg] as u8;
                match dst {
                    X86Operand::Reg(r) => {
                        self.regs[r] = (self.regs[r] & !0xFF) | u64::from(byte);
                        Ok(())
                    }
                    X86Operand::Mem(addr) => mem.write_u8(addr, byte),
                }
            }
            0x89 | 0x8B => {
                let (reg, mut operand) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                if fs && let X86Operand::Mem(at) = &mut operand {
                    *at = self.fs_base.wrapping_add(*at);
                }
                if b == 0x89 {
                    return self.write_op(&operand, self.regs[reg], rex_w, mem);
                }
                let val = self.read_op(&operand, rex_w, mem)?;
                self.regs[reg] = if rex_w { val } else { u64::from(val as u32) };
                Ok(())
            }
            0x8D => {
                let (reg, src) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let X86Operand::Mem(addr) = src else {
                    return Err(GraftExecFault::IllegalInstruction {
                        pc: pc_start,
                        opcode: u32::from(b),
                    });
                };
                self.regs[reg] = if rex_w { addr } else { u64::from(addr as u32) };
                Ok(())
            }
            0xC7 => {
                let (ext, dst) = self.decode_modrm_with_imm(mem, rex_r, rex_x, rex_b, 4)?;
                if (ext & 7) != 0 {
                    return Err(GraftExecFault::IllegalInstruction {
                        pc: pc_start,
                        opcode: u32::from(b),
                    });
                }
                let imm = i64::from(self.fetch_u32(mem)? as i32) as u64;
                self.write_op(&dst, imm, rex_w, mem)
            }
            0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 => {
                let kind = (b >> 3) & 7;
                let (reg, dst) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let lhs = self.read_op(&dst, rex_w, mem)?;
                let rhs = self.regs[reg];
                let (res, store) = self.alu_op(kind, lhs, rhs, rex_w, pc_start, u32::from(b))?;
                if store {
                    self.write_op(&dst, res, rex_w, mem)?;
                }
                Ok(())
            }
            0x03 | 0x0B | 0x23 | 0x2B | 0x33 | 0x3B => {
                let kind = (b >> 3) & 7;
                let (reg, src) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let lhs = self.regs[reg];
                let rhs = self.read_op(&src, rex_w, mem)?;
                let (res, store) = self.alu_op(kind, lhs, rhs, rex_w, pc_start, u32::from(b))?;
                if store {
                    self.regs[reg] = if rex_w { res } else { u64::from(res as u32) };
                }
                Ok(())
            }
            0x80 => {
                let (ext, dst) = self.decode_modrm_with_imm(mem, rex_r, rex_x, rex_b, 1)?;
                let imm = self.fetch_u8(mem)?;
                let lhs = match dst {
                    X86Operand::Reg(r) => self.regs[r] as u8,
                    X86Operand::Mem(addr) => mem.read_u8(addr)?,
                };
                if (ext & 7) == 7 {
                    let (res, borrow) = lhs.overflowing_sub(imm);
                    let (_, ov) = (lhs as i8).overflowing_sub(imm as i8);
                    self.zf = res == 0;
                    self.sf = (res as i8) < 0;
                    self.cf = borrow;
                    self.of = ov;
                    Ok(())
                } else {
                    Err(GraftExecFault::IllegalInstruction {
                        pc: pc_start,
                        opcode: u32::from(b),
                    })
                }
            }
            0x81 | 0x83 => {
                let imm_len = if b == 0x83 { 1 } else { 4 };
                let (ext, dst) = self.decode_modrm_with_imm(mem, rex_r, rex_x, rex_b, imm_len)?;
                let imm = if b == 0x83 {
                    i64::from(self.fetch_i8(mem)?) as u64
                } else {
                    i64::from(self.fetch_u32(mem)? as i32) as u64
                };
                let lhs = self.read_op(&dst, rex_w, mem)?;
                let (res, store) =
                    self.alu_op((ext & 7) as u8, lhs, imm, rex_w, pc_start, u32::from(b))?;
                if store {
                    self.write_op(&dst, res, rex_w, mem)?;
                }
                Ok(())
            }
            0x85 => {
                let (reg, dst) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let lhs = self.read_op(&dst, rex_w, mem)?;
                let rhs = self.regs[reg];
                let _ = self.set_logic_flags(lhs & rhs, rex_w);
                Ok(())
            }
            0xEB => {
                let rel = i64::from(self.fetch_i8(mem)?);
                self.rip = self.rip.wrapping_add(rel as u64);
                Ok(())
            }
            0xE9 => {
                let rel = i64::from(self.fetch_u32(mem)? as i32);
                self.rip = self.rip.wrapping_add(rel as u64);
                Ok(())
            }
            0x72..=0x7F => {
                let rel = i64::from(self.fetch_i8(mem)?);
                if self.eval_cc(b & 0x0F) {
                    self.rip = self.rip.wrapping_add(rel as u64);
                }
                Ok(())
            }
            0xE8 => {
                let rel = i64::from(self.fetch_u32(mem)? as i32);
                let ret_va = self.rip;
                self.regs[4] = self.regs[4].wrapping_sub(8);
                mem.write_u64_le(self.regs[4], ret_va)?;
                self.rip = self.rip.wrapping_add(rel as u64);
                Ok(())
            }
            0xC3 => {
                let ret_va = mem.read_u64_le(self.regs[4])?;
                self.regs[4] = self.regs[4].wrapping_add(8);
                self.rip = ret_va;
                Ok(())
            }
            0xFF => {
                let (ext, dst) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                match ext & 7 {
                    0 => {
                        let v = self.read_op(&dst, rex_w, mem)?;
                        let res = self.set_add_flags(v, 1, rex_w);
                        self.write_op(&dst, res, rex_w, mem)
                    }
                    1 => {
                        let v = self.read_op(&dst, rex_w, mem)?;
                        let res = self.set_sub_flags(v, 1, rex_w);
                        self.write_op(&dst, res, rex_w, mem)
                    }
                    4 => {
                        // JMP r/m64 (supports testing non-executable stack jump!)
                        let target = self.read_op(&dst, true, mem)?;
                        self.rip = target;
                        Ok(())
                    }
                    _ => Err(GraftExecFault::IllegalInstruction {
                        pc: pc_start,
                        opcode: 0xFF,
                    }),
                }
            }
            0x0F => {
                let b2 = self.fetch_u8(mem)?;
                match b2 {
                    0x05 => {
                        // SYSCALL: nr=rax, args=(rdi, rsi, rdx, r10, r8, r9) -> rax
                        let nr = self.regs[0];
                        let args = [
                            self.regs[7],
                            self.regs[6],
                            self.regs[2],
                            self.regs[10],
                            self.regs[8],
                            self.regs[9],
                        ];
                        self.call = Some((nr, args));
                        Ok(())
                    }
                    0xB6 => {
                        // MOVZX r64/32, r/m8
                        let (reg, src) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                        let byte = match src {
                            X86Operand::Reg(r) => self.regs[r] as u8,
                            X86Operand::Mem(addr) => mem.read_u8(addr)?,
                        };
                        self.regs[reg] = u64::from(byte);
                        Ok(())
                    }
                    0x82..=0x8F => {
                        let rel = i64::from(self.fetch_u32(mem)? as i32);
                        if self.eval_cc(b2 & 0x0F) {
                            self.rip = self.rip.wrapping_add(rel as u64);
                        }
                        Ok(())
                    }
                    _ => Err(GraftExecFault::IllegalInstruction {
                        pc: pc_start,
                        opcode: 0x0F00 | u32::from(b2),
                    }),
                }
            }
            _ => Err(GraftExecFault::IllegalInstruction {
                pc: pc_start,
                opcode: u32::from(b),
            }),
        }
    }
}

// ============================================================================
// Clean-Room Safe AArch64 Static ELF64 Stepper (`#![no_std]`, `#![forbid(unsafe_code)]`)
// ============================================================================

struct Aarch64Cpu {
    x: [u64; 31], // X0..X30
    sp: u64,
    pc: u64,
    tpidr_el0: u64,
    n: bool,
    z: bool,
    c: bool,
    v: bool,
    /// The call that the instruction made.
    call: Option<(u64, [u64; 6])>,
}

impl Processor for Aarch64Cpu {
    fn step(
        &mut self,
        mem: &mut UserAddressSpace,
    ) -> Result<Option<(u64, [u64; 6])>, GraftExecFault> {
        self.run_one(mem)?;
        Ok(self.call.take())
    }

    fn returns(&mut self, value: u64) {
        self.x[0] = value;
    }

    fn registers(&self) -> LabRegisters {
        LabRegisters {
            pc: self.pc,
            sp: self.sp,
            tls: self.tpidr_el0,
            flags: flags_at(NZCV, [self.n, self.z, self.c, self.v]),
            regs: self.x,
        }
    }

    fn resumes(&mut self, at: &LabRegisters) {
        (self.pc, self.sp, self.x) = (at.pc, at.sp, at.regs);
        self.tpidr_el0 = at.tls;
        [self.n, self.z, self.c, self.v] = NZCV.map(|flag| at.flags >> flag & 1 != 0);
    }
}

impl Aarch64Cpu {
    fn new(entry_va: u64, initial_sp: u64, tpidr_el0: u64) -> Self {
        Self {
            x: [0u64; 31],
            sp: initial_sp,
            pc: entry_va,
            tpidr_el0,
            n: false,
            z: false,
            c: false,
            v: false,
            call: None,
        }
    }

    fn read_xn_or_zr(&self, idx: usize) -> u64 {
        if idx == 31 { 0 } else { self.x[idx] }
    }

    fn read_xn_or_sp(&self, idx: usize) -> u64 {
        if idx == 31 { self.sp } else { self.x[idx] }
    }

    fn write_xd_or_zr(&mut self, idx: usize, val: u64) {
        if idx < 31 {
            self.x[idx] = val;
        }
    }

    fn write_xd_or_sp(&mut self, idx: usize, val: u64) {
        if idx == 31 {
            self.sp = val;
        } else {
            self.x[idx] = val;
        }
    }

    fn eval_cond(&self, cond: u32) -> bool {
        let base = match cond >> 1 {
            0b000 => self.z,                        // EQ / NE
            0b001 => self.c,                        // CS / CC
            0b010 => self.n,                        // MI / PL
            0b011 => self.v,                        // VS / VC
            0b100 => self.c && !self.z,             // HI / LS
            0b101 => self.n == self.v,              // GE / LT
            0b110 => !self.z && (self.n == self.v), // GT / LE
            _ => true,
        };
        if (cond & 1) == 1 && (cond >> 1) != 0b111 {
            !base
        } else {
            base
        }
    }

    fn sign_extend(val: u64, bits: u32) -> i64 {
        let shift = 64 - bits;
        ((val << shift) as i64) >> shift
    }

    fn run_one(&mut self, mem: &mut UserAddressSpace) -> Result<(), GraftExecFault> {
        if !self.pc.is_multiple_of(4) {
            return Err(GraftExecFault::UnalignedInstructionFetch { pc: self.pc });
        }
        let pc_cur = self.pc;
        let insn = mem.fetch_u32_le(pc_cur)?;
        let next_pc = pc_cur.wrapping_add(4);

        // NOP
        if insn == 0xD503_201F {
            self.pc = next_pc;
            return Ok(());
        }
        // MRS Xt, TPIDR_EL0 and MSR TPIDR_EL0, Xt.
        let rt = (insn & 31) as usize;
        if insn & !31 == 0xD53B_D040 {
            self.write_xd_or_zr(rt, self.tpidr_el0);
            self.pc = next_pc;
            return Ok(());
        }
        if insn & !31 == 0xD51B_D040 {
            self.tpidr_el0 = self.read_xn_or_zr(rt);
            self.pc = next_pc;
            return Ok(());
        }
        // SVC #0: nr=x8, args=(x0..x5) -> x0
        if insn == 0xD400_0001 {
            let nr = self.x[8];
            let args = [
                self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5],
            ];
            self.call = Some((nr, args));
            self.pc = next_pc;
            return Ok(());
        }
        // RET / BR Xn
        if (insn & 0xFFFF_FC1F) == 0xD65F_0000 || (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
            let rn = ((insn >> 5) & 0x1F) as usize;
            self.pc = self.read_xn_or_zr(rn);
            return Ok(());
        }
        // B / BL imm26
        let top6 = insn >> 26;
        if top6 == 0b000101 || top6 == 0b100101 {
            let imm26 = u64::from(insn & 0x03FF_FFFF);
            let off = Self::sign_extend(imm26, 26).wrapping_mul(4);
            if top6 == 0b100101 {
                self.x[30] = next_pc;
            }
            self.pc = pc_cur.wrapping_add(off as u64);
            return Ok(());
        }
        // B.cond imm19
        if (insn & 0xFF00_0010) == 0x5400_0000 {
            let cond = insn & 0x0F;
            let imm19 = u64::from((insn >> 5) & 0x7_FFFF);
            let off = Self::sign_extend(imm19, 19).wrapping_mul(4);
            self.pc = if self.eval_cond(cond) {
                pc_cur.wrapping_add(off as u64)
            } else {
                next_pc
            };
            return Ok(());
        }
        // CBZ / CBNZ 64-bit
        if (insn >> 24) == 0xB4 || (insn >> 24) == 0xB5 {
            let rt = (insn & 0x1F) as usize;
            let imm19 = u64::from((insn >> 5) & 0x7_FFFF);
            let off = Self::sign_extend(imm19, 19).wrapping_mul(4);
            let val = self.read_xn_or_zr(rt);
            let take = if (insn >> 24) == 0xB4 {
                val == 0
            } else {
                val != 0
            };
            self.pc = if take {
                pc_cur.wrapping_add(off as u64)
            } else {
                next_pc
            };
            return Ok(());
        }
        // ADR / ADRP
        if (insn & 0x1F00_0000) == 0x1000_0000 {
            let is_adrp = (insn >> 31) != 0;
            let rd = (insn & 0x1F) as usize;
            let immlo = u64::from((insn >> 29) & 3);
            let immhi = u64::from((insn >> 5) & 0x7_FFFF);
            let imm21 = (immhi << 2) | immlo;
            let off = Self::sign_extend(imm21, 21);
            let target = if is_adrp {
                (pc_cur & !0xFFF).wrapping_add((off << 12) as u64)
            } else {
                pc_cur.wrapping_add(off as u64)
            };
            self.write_xd_or_zr(rd, target);
            self.pc = next_pc;
            return Ok(());
        }
        // MOVN / MOVZ / MOVK 64-bit (`sf=1`, opc in {0, 2, 3}, bits 28..23 = 100101)
        if (insn & 0xFF80_0000) == 0x9280_0000
            || (insn & 0xFF80_0000) == 0xD280_0000
            || (insn & 0xFF80_0000) == 0xF280_0000
        {
            let opc = (insn >> 29) & 3;
            let hw = ((insn >> 21) & 3) * 16;
            let imm16 = u64::from((insn >> 5) & 0xFFFF);
            let rd = (insn & 0x1F) as usize;
            let val = match opc {
                0 => !(imm16 << hw),
                2 => imm16 << hw,
                3 => {
                    let cur = self.read_xn_or_zr(rd);
                    (cur & !(0xFFFFu64 << hw)) | (imm16 << hw)
                }
                _ => 0,
            };
            self.write_xd_or_zr(rd, val);
            self.pc = next_pc;
            return Ok(());
        }
        // ADD / ADDS / SUB / SUBS immediate 64-bit (`sf=1`, bits 28..23 = 100010)
        if (insn & 0x9F80_0000) == 0x9100_0000 {
            let is_sub = ((insn >> 30) & 1) != 0;
            let set_flags = ((insn >> 29) & 1) != 0;
            let sh = ((insn >> 22) & 1) != 0;
            let imm12 = u64::from((insn >> 10) & 0xFFF) << if sh { 12 } else { 0 };
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            let lhs = self.read_xn_or_sp(rn);
            let res = if is_sub {
                let (r, borrow) = lhs.overflowing_sub(imm12);
                if set_flags {
                    let (_, ov) = (lhs as i64).overflowing_sub(imm12 as i64);
                    self.n = (r as i64) < 0;
                    self.z = r == 0;
                    self.c = !borrow;
                    self.v = ov;
                }
                r
            } else {
                let (r, carry) = lhs.overflowing_add(imm12);
                if set_flags {
                    let (_, ov) = (lhs as i64).overflowing_add(imm12 as i64);
                    self.n = (r as i64) < 0;
                    self.z = r == 0;
                    self.c = carry;
                    self.v = ov;
                }
                r
            };
            if set_flags {
                self.write_xd_or_zr(rd, res);
            } else {
                self.write_xd_or_sp(rd, res);
            }
            self.pc = next_pc;
            return Ok(());
        }
        // ADD / ADDS / SUB / SUBS shifted register 64-bit (`sf=1`, bits 28..24 = 01011, bit 21 = 0)
        if (insn & 0x9F20_0000) == 0x8B00_0000 {
            let is_sub = ((insn >> 30) & 1) != 0;
            let set_flags = ((insn >> 29) & 1) != 0;
            let rm = ((insn >> 16) & 0x1F) as usize;
            let imm6 = (insn >> 10) & 0x3F;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            let lhs = self.read_xn_or_zr(rn);
            let rhs = self.read_xn_or_zr(rm).wrapping_shl(imm6);
            let res = if is_sub {
                let (r, borrow) = lhs.overflowing_sub(rhs);
                if set_flags {
                    let (_, ov) = (lhs as i64).overflowing_sub(rhs as i64);
                    self.n = (r as i64) < 0;
                    self.z = r == 0;
                    self.c = !borrow;
                    self.v = ov;
                }
                r
            } else {
                let (r, carry) = lhs.overflowing_add(rhs);
                if set_flags {
                    let (_, ov) = (lhs as i64).overflowing_add(rhs as i64);
                    self.n = (r as i64) < 0;
                    self.z = r == 0;
                    self.c = carry;
                    self.v = ov;
                }
                r
            };
            self.write_xd_or_zr(rd, res);
            self.pc = next_pc;
            return Ok(());
        }
        // ORR / AND / EOR shifted register 64-bit (`MOV Xd, Xm` = `ORR Xd, XZR, Xm`)
        if (insn & 0xFF20_0000) == 0xAA00_0000
            || (insn & 0xFF20_0000) == 0x8A00_0000
            || (insn & 0xFF20_0000) == 0xCA00_0000
        {
            let opc = (insn >> 29) & 3;
            let rm = ((insn >> 16) & 0x1F) as usize;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rd = (insn & 0x1F) as usize;
            let lhs = self.read_xn_or_zr(rn);
            let rhs = self.read_xn_or_zr(rm);
            let res = match opc {
                0 => lhs & rhs,
                1 => lhs | rhs,
                2 => lhs ^ rhs,
                _ => 0,
            };
            self.write_xd_or_zr(rd, res);
            self.pc = next_pc;
            return Ok(());
        }
        // LDR / STR 64-bit unsigned imm (`0xF940_0000` / `0xF900_0000`)
        if (insn & 0xFFC0_0000) == 0xF940_0000 || (insn & 0xFFC0_0000) == 0xF900_0000 {
            let is_load = (insn & 0xFFC0_0000) == 0xF940_0000;
            let imm12 = u64::from((insn >> 10) & 0xFFF) * 8;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as usize;
            let addr = self.read_xn_or_sp(rn).wrapping_add(imm12);
            if is_load {
                let v = mem.read_u64_le(addr)?;
                self.write_xd_or_zr(rt, v);
            } else {
                mem.write_u64_le(addr, self.read_xn_or_zr(rt))?;
            }
            self.pc = next_pc;
            return Ok(());
        }
        // LDR / STR 32-bit unsigned imm (`0xB940_0000` / `0xB900_0000`)
        if (insn & 0xFFC0_0000) == 0xB940_0000 || (insn & 0xFFC0_0000) == 0xB900_0000 {
            let is_load = (insn & 0xFFC0_0000) == 0xB940_0000;
            let imm12 = u64::from((insn >> 10) & 0xFFF) * 4;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as usize;
            let addr = self.read_xn_or_sp(rn).wrapping_add(imm12);
            if is_load {
                let v = u64::from(mem.read_u32_le(addr)?);
                self.write_xd_or_zr(rt, v);
            } else {
                mem.write_u32_le(addr, self.read_xn_or_zr(rt) as u32)?;
            }
            self.pc = next_pc;
            return Ok(());
        }
        // LDRB / STRB unsigned imm (`0x3940_0000` / `0x3900_0000`)
        if (insn & 0xFFC0_0000) == 0x3940_0000 || (insn & 0xFFC0_0000) == 0x3900_0000 {
            let is_load = (insn & 0xFFC0_0000) == 0x3940_0000;
            let imm12 = u64::from((insn >> 10) & 0xFFF);
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as usize;
            let addr = self.read_xn_or_sp(rn).wrapping_add(imm12);
            if is_load {
                let v = u64::from(mem.read_u8(addr)?);
                self.write_xd_or_zr(rt, v);
            } else {
                mem.write_u8(addr, self.read_xn_or_zr(rt) as u8)?;
            }
            self.pc = next_pc;
            return Ok(());
        }
        // LDRB register offset (`0x3860_6800` LSL #0)
        if (insn & 0xFFE0_FC00) == 0x3860_6800 {
            let rm = ((insn >> 16) & 0x1F) as usize;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as usize;
            let addr = self.read_xn_or_sp(rn).wrapping_add(self.read_xn_or_zr(rm));
            let v = u64::from(mem.read_u8(addr)?);
            self.write_xd_or_zr(rt, v);
            self.pc = next_pc;
            return Ok(());
        }
        // STP / LDP 64-bit signed offset / pre-index / post-index (`mode` in {1, 2, 3})
        if (insn & 0xFE00_0000) == 0xA800_0000 && ((insn >> 23) & 3) != 0 {
            let is_load = ((insn >> 22) & 1) != 0;
            let mode = (insn >> 23) & 3; // 1=post, 2=signed-off, 3=pre
            let imm7 = u64::from((insn >> 15) & 0x7F);
            let off = Self::sign_extend(imm7, 7).wrapping_mul(8);
            let rt2 = ((insn >> 10) & 0x1F) as usize;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rt = (insn & 0x1F) as usize;
            let base = self.read_xn_or_sp(rn);
            let addr = if mode == 1 {
                base
            } else {
                base.wrapping_add(off as u64)
            };
            if is_load {
                let v1 = mem.read_u64_le(addr)?;
                let v2 = mem.read_u64_le(addr.wrapping_add(8))?;
                self.write_xd_or_zr(rt, v1);
                self.write_xd_or_zr(rt2, v2);
            } else {
                mem.write_u64_le(addr, self.read_xn_or_zr(rt))?;
                mem.write_u64_le(addr.wrapping_add(8), self.read_xn_or_zr(rt2))?;
            }
            if mode == 1 || mode == 3 {
                self.write_xd_or_sp(rn, base.wrapping_add(off as u64));
            }
            self.pc = next_pc;
            return Ok(());
        }

        Err(GraftExecFault::IllegalInstruction {
            pc: pc_cur,
            opcode: insn,
        })
    }
}

/// Complete report from executing a static Linux ELF64 binary inside a confined `GraftZoneExec`.
pub struct GraftExecReport {
    pub pid: u64,
    pub isa: TargetIsa,
    pub entry_va: u64,
    pub initial_sp: u64,
    pub tls_tp_base: Option<u64>,
    pub exit_code: Option<i32>,
    /// The signal that ended it.
    pub signal: Option<u64>,
    pub fault: Option<GraftExecFault>,
    pub steps_executed: u64,
    pub syscalls_executed: u64,
    pub fsync_calls: u64,
    pub gap_count: usize,
    pub stdout: FallibleVec<u8>,
    pub stderr: FallibleVec<u8>,
    pub live_images_after: u64,
    pub live_staged_pages_after: u64,
}

/// Integrated confined-zone static ELF64 executor composing `ZoneManager`, `VfsRuntime`,
/// `elf_loader`, `TlsThreadRuntime`, and `GraftTier0Runtime` (`GFT.02` + `GFT.03` + `SEC.02` + `STO.03`).
pub struct GraftZoneExec {
    pub zones: ZoneManager,
    pub vfs: VfsRuntime,
    pub graft: GraftTier0Runtime,
    pub ledger: LoaderResourceLedger,
    pub zone_id: ZoneId,
    pub mount_id: u64,
    pub zone_root_key: NodeKey,
    pub zone_root_dir_handle: u64,
    pub zone_root_rights: Rights,
    next_inode_id: u64,
}

impl GraftZoneExec {
    /// Construct a confined Linux zone (`ZoneRole::AgentExec`, zero standing grants) with its own
    /// isolated `VfsRuntime` mount root and explicit `zone_root_rights` (Doctrine C12).
    pub fn try_new_confined_zone(
        zone_root_rights: Rights,
        cost_budget: u64,
        cpu_budget: u64,
        budget: &mut AllocBudget,
    ) -> Result<Self, GraftExecFault> {
        let root_grant = ZoneCapGrant {
            object_id: 1,
            rights: Rights::READ.union(Rights::WRITE),
            path_hash: 0x0001_0001,
            standing_grant: false,
            network: NetworkCapKind::None,
        };
        let child_grant = ZoneCapGrant {
            object_id: 1,
            rights: zone_root_rights,
            path_hash: 0x0001_0001,
            standing_grant: false,
            network: NetworkCapKind::None,
        };
        let clearance = LabelSet::new(u16::MAX, 0, u32::MAX, 1);
        let initial_label = LabelSet::new(0, 1, 0, 1);
        let root_budget = Budget {
            cost: cost_budget.saturating_mul(2).max(100),
            cpu: cpu_budget.saturating_mul(2).max(10_000),
            ..Budget::cost(cost_budget.saturating_mul(2).max(100))
        };
        let mut zones = ZoneManager::try_new_root(
            0,
            1,
            &[root_grant],
            root_budget,
            clearance,
            initial_label,
            budget,
        )
        .map_err(GraftExecFault::Zone)?;

        let child_budget = Budget {
            cost: cost_budget,
            cpu: cpu_budget,
            ..Budget::cost(cost_budget)
        };
        let zone_id = zones
            .create_child_zone(
                ZoneId(0),
                &ChildZoneSpec {
                    name_hash: 0x4445_565A_4F4E_4501,
                    template_hash: 0x4C49_4E55_5854_3001,
                    owner_principal: 1,
                    personality: Personality::Linux,
                    role: ZoneRole::AgentExec,
                    depot_image_digest: 0x1111_2222_3333_4444,
                    capabilities: &[child_grant],
                    budget: child_budget,
                    clearance,
                    initial_label,
                    allow_zone_create: false,
                    allow_egress: false,
                    mediation_level: 1,
                },
                budget,
            )
            .map_err(GraftExecFault::Zone)?;

        let graft = GraftTier0Runtime::new();
        let mut vfs = VfsRuntime::new();
        vfs.set_date(graft.date());
        let mount_id = 10;
        let zone_root_key = vfs
            .mount_zone_root(mount_id, zone_id.0 as u64, budget)
            .map_err(GraftExecFault::Vfs)?;
        // The user that every program of the zone runs as.
        let owner = PosixCred {
            uid: 1000,
            gid: 1000,
        };
        vfs.set_owner(zone_root_key, owner)
            .map_err(GraftExecFault::Vfs)?;
        let zone_root_dir_handle = vfs
            .open_node(
                0,
                zone_id.0 as u64,
                zone_root_key,
                zone_root_rights,
                0,
                None,
                budget,
            )
            .map_err(GraftExecFault::Vfs)?;

        Ok(Self {
            zones,
            vfs,
            graft,
            ledger: LoaderResourceLedger::default(),
            zone_id,
            mount_id,
            zone_root_key,
            zone_root_dir_handle,
            zone_root_rights,
            next_inode_id: 2,
        })
    }

    /// Ensure all intermediate directories exist beneath the zone root and return the leaf parent.
    fn ensure_dirs(
        &mut self,
        dir_rel: &str,
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, GraftExecFault> {
        let mut cur = self.zone_root_key;
        for comp in dir_rel.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            let h = self
                .vfs
                .open_node(0, self.zone_id.0 as u64, cur, Rights::READ, 0, None, budget)
                .map_err(GraftExecFault::Vfs)?;
            let next = match self.vfs.resolve_beneath(h, comp) {
                Ok(k) => k,
                Err(VfsError::NotFound) => {
                    let ino = self.next_inode_id;
                    self.next_inode_id += 1;
                    self.vfs
                        .create_entry(
                            cur,
                            comp,
                            ino,
                            NodeKind::Directory,
                            None,
                            1000,
                            1000,
                            0o755,
                            0,
                            budget,
                        )
                        .map_err(GraftExecFault::Vfs)?
                }
                Err(e) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "only a handle that is closed already is refused, and this one was opened above"
                    )]
                    let _ = self.vfs.close_handle(h);
                    return Err(GraftExecFault::Vfs(e));
                }
            };
            self.vfs.close_handle(h).map_err(GraftExecFault::Vfs)?;
            cur = next;
        }
        Ok(cur)
    }

    /// Seed a file inside the confined zone VFS (`rel_path` relative to zone root).
    pub fn seed_file(
        &mut self,
        rel_path: &str,
        contents: &[u8],
        mode: u16,
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, GraftExecFault> {
        let clean = rel_path.trim_start_matches('/');
        let (parent, name) = match clean.rsplit_once('/') {
            Some((dir, leaf)) => (self.ensure_dirs(dir, budget)?, leaf),
            None => (self.zone_root_key, clean),
        };
        let ino = self.next_inode_id;
        self.next_inode_id += 1;
        let key = self
            .vfs
            .create_entry(
                parent,
                name,
                ino,
                NodeKind::File,
                None,
                1000,
                1000,
                mode,
                0,
                budget,
            )
            .map_err(GraftExecFault::Vfs)?;
        let h = self
            .vfs
            .open_node(
                0,
                self.zone_id.0 as u64,
                key,
                Rights::READ.union(Rights::WRITE),
                0,
                None,
                budget,
            )
            .map_err(GraftExecFault::Vfs)?;
        let res = self.vfs.write_file(h, 0, contents);
        let close_res = self.vfs.close_handle(h);
        res.map_err(GraftExecFault::Vfs)?;
        close_res.map_err(GraftExecFault::Vfs)?;
        Ok(key)
    }

    /// Seed a symlink inside the confined zone VFS (including hostile escape targets for controls).
    pub fn seed_symlink(
        &mut self,
        rel_path: &str,
        target: &str,
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, GraftExecFault> {
        let clean = rel_path.trim_start_matches('/');
        let (parent, name) = match clean.rsplit_once('/') {
            Some((dir, leaf)) => (self.ensure_dirs(dir, budget)?, leaf),
            None => (self.zone_root_key, clean),
        };
        let ino = self.next_inode_id;
        self.next_inode_id += 1;
        self.vfs
            .create_entry(
                parent,
                name,
                ino,
                NodeKind::Symlink,
                Some(target),
                1000,
                1000,
                0o777,
                0,
                budget,
            )
            .map_err(GraftExecFault::Vfs)
    }

    /// Read a file back out of the confined zone VFS for post-execution verification.
    pub fn read_zone_file(
        &mut self,
        rel_path: &str,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<u8>, GraftExecFault> {
        let clean = rel_path.trim_start_matches('/');
        let key = self
            .vfs
            .resolve_beneath(self.zone_root_dir_handle, clean)
            .map_err(GraftExecFault::Vfs)?;
        let node = self.vfs.node(key).map_err(GraftExecFault::Vfs)?;
        let mut out = FallibleVec::try_with_capacity(node.size_bytes, budget)
            .map_err(|_| GraftExecFault::OutOfMemory)?;
        for &b in &node.data[..node.size_bytes] {
            out.try_push(b, budget)
                .map_err(|_| GraftExecFault::OutOfMemory)?;
        }
        Ok(out)
    }

    /// Stage, map, execute, and retire an unmodified static ELF64 binary (`EM_X86_64` or
    /// `EM_AARCH64`) strictly inside this confined zone. Guarantees zero leaked pages, closed FDs,
    /// settled zone obligation, and verified invariants on BOTH clean exit and fault!
    #[allow(clippy::too_many_arguments)]
    pub fn exec_static_elf64(
        &mut self,
        elf_bytes: &[u8],
        isa: TargetIsa,
        argv: &[&str],
        envp: &[&str],
        stdin_bytes: &[u8],
        max_steps: u64,
        budget: &mut AllocBudget,
    ) -> Result<GraftExecReport, GraftExecFault> {
        // 1. Validate & stage ELF64 via real `elf_loader::load_static_elf64` (rejects foreign ISA,
        //    W^X segments, PT_INTERP, exec stack, truncated/overrunning files with 0 leaks).
        let staged = load_static_elf64(
            elf_bytes,
            isa,
            USER_PAGE_SIZE,
            DEFAULT_PIE_LOAD_BIAS,
            false,
            &mut self.ledger,
            budget,
        )
        .map_err(GraftExecFault::Elf)?;

        let entry_va = staged.entry_va;

        // 2. Build real 16-byte-aligned System V initial stack via `elf_loader::build_initial_stack`.
        // The bytes come from no file here, so `argv[0]` is the only path there is.
        let name = argv.first().copied().unwrap_or("");
        let init_stack = match build_initial_stack(
            &staged,
            DEFAULT_ZONE_STACK_TOP,
            ProgramStart {
                argv,
                envp,
                name: name.as_bytes(),
                uid: PROGRAM_ID,
                gid: PROGRAM_ID,
            },
            DEFAULT_ZONE_VDSO_BASE,
            [0xA5; 16],
            budget,
        ) {
            Ok(s) => s,
            Err(e) => {
                release_staged_elf(staged, &mut self.ledger);
                return Err(GraftExecFault::Elf(e));
            }
        };

        // 3. Map all PT_LOAD segments (enforcing strict W^X!) + non-exec RW stack into UserAddressSpace.
        let mut mem = UserAddressSpace::new();
        let map_res: Result<Option<u64>, GraftExecFault> = (|| {
            let mut image_end = 0;
            for seg in staged.segments.as_slice() {
                let perm = PagePerm {
                    read: (seg.flags & PF_R) != 0,
                    write: (seg.flags & PF_W) != 0,
                    exec: (seg.flags & PF_X) != 0,
                };
                let start_pg = seg.va_start & !(USER_PAGE_SIZE - 1);
                let end_pg = (seg
                    .va_end
                    .checked_add(USER_PAGE_SIZE - 1)
                    .ok_or(GraftExecFault::Elf(ElfError::InvalidSegmentBounds))?)
                    & !(USER_PAGE_SIZE - 1);
                image_end = end_pg.max(image_end);
                let mut pg = start_pg;
                while pg < end_pg {
                    mem.map_page(pg, perm, budget)?;
                    pg = pg.saturating_add(USER_PAGE_SIZE);
                }
                let foff = seg.file_offset as usize;
                let fsz = seg.file_size as usize;
                if fsz > 0 {
                    let slice = elf_bytes
                        .get(foff..foff + fsz)
                        .ok_or(GraftExecFault::Elf(ElfError::SegmentFileOverrun))?;
                    let sub_page_off = seg.file_offset & (USER_PAGE_SIZE - 1);
                    mem.stage_write(seg.va_start.wrapping_add(sub_page_off), slice)?;
                }
            }

            mem.give_room(image_end..DEFAULT_ZONE_TLS_BASE.max(image_end));

            // Map strictly non-executable RW stack pages without clobbering any PT_LOAD page!
            let stack_perm = PagePerm {
                read: true,
                write: true,
                exec: false,
            };
            for i in 1..=DEFAULT_ZONE_STACK_PAGES {
                let stack_va = DEFAULT_ZONE_STACK_TOP - i * USER_PAGE_SIZE;
                if mem.is_page_mapped(stack_va) {
                    return Err(GraftExecFault::Elf(ElfError::OverlappingSegments));
                }
                mem.map_page(stack_va, stack_perm, budget)?;
            }
            if isa == TargetIsa::Aarch64 {
                let unknown = GraftError::InvariantViolation("rt_sigreturn has no number");
                let code = signal_calls::arm_restorer().ok_or(GraftExecFault::Graft(unknown))?;
                mem.map_page(LAB_RESTORER, page_perm(Access::ReadExecute), budget)?;
                mem.stage_write(LAB_RESTORER, &code)?;
            }
            // Write AT_RANDOM bytes, argv/envp NUL-terminated strings, and initial stack words!
            mem.stage_write(DEFAULT_ZONE_STACK_TOP - 16, &[0xA5; 16])?;
            for (s, &va) in argv.iter().zip(init_stack.argv_ptrs.as_slice().iter()) {
                mem.stage_write(va, s.as_bytes())?;
                mem.stage_write(va + s.len() as u64, &[0])?;
            }
            for (s, &va) in envp.iter().zip(init_stack.envp_ptrs.as_slice().iter()) {
                mem.stage_write(va, s.as_bytes())?;
                mem.stage_write(va + s.len() as u64, &[0])?;
            }
            mem.stage_write(init_stack.name_va, name.as_bytes())?;
            mem.stage_write(init_stack.name_va + name.len() as u64, &[0])?;
            for (idx, &w) in init_stack.words.as_slice().iter().enumerate() {
                mem.stage_write(init_stack.initial_sp + (idx as u64) * 8, &w.to_le_bytes())?;
            }

            // Optional PT_TLS block setup via real `TlsThreadRuntime`!
            let tls_tp = if let Some(tpl) = staged.tls {
                let mut tls_rt = TlsThreadRuntime::new(isa, DEFAULT_ZONE_TLS_BASE);
                let blk = tls_rt
                    .spawn_thread_tls(1, tpl, 0xCAFE_BABE_0001, budget)
                    .map_err(GraftExecFault::Elf)?;
                let tls_pg = blk.block_base & !(USER_PAGE_SIZE - 1);
                if mem.is_page_mapped(tls_pg) {
                    return Err(GraftExecFault::Elf(ElfError::OverlappingSegments));
                }
                mem.map_page(tls_pg, stack_perm, budget)?;
                Some(blk.thread_pointer)
            } else {
                None
            };
            Ok(tls_tp)
        })();

        let tls_tp_base = match map_res {
            Ok(tp) => tp,
            Err(e) => {
                release_staged_elf(staged, &mut self.ledger);
                return Err(e);
            }
        };

        // 4. Verify zone has live cost & CPU budget before opening an obligation or executing!
        let zone_free_cpu = match self.zones.zone(self.zone_id) {
            Ok(z) if z.free_cost >= 1 && z.free_cpu >= 1 => z.free_cpu,
            Ok(_) => {
                release_staged_elf(staged, &mut self.ledger);
                return Err(GraftExecFault::Zone(ZoneError::BudgetExceedsParent));
            }
            Err(e) => {
                release_staged_elf(staged, &mut self.ledger);
                return Err(GraftExecFault::Zone(e));
            }
        };
        if let Err(e) = self.zones.open_obligation(self.zone_id) {
            release_staged_elf(staged, &mut self.ledger);
            return Err(GraftExecFault::Zone(e));
        }

        let pid = match self.graft.spawn_process(
            0,
            isa,
            ProcessPersona::PureLinux,
            entry_va,
            budget,
        ) {
            Ok(p) => p,
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the zone is open and owes this obligation, both since the call above"
                )]
                let _ = self.zones.settle_obligation(self.zone_id);
                release_staged_elf(staged, &mut self.ledger);
                return Err(GraftExecFault::Graft(e));
            }
        };
        if let Some(ppos) = self
            .graft
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid)
            && let Some(pm) = self.graft.procs.get_mut(ppos)
        {
            pm.pc = entry_va;
            pm.sp = init_stack.initial_sp;
        }

        let mut io = match ZoneProcIo::try_new(
            pid,
            isa,
            self.zone_id.0 as u64,
            self.zone_root_rights,
            (self.zone_root_dir_handle, self.zone_root_key),
            self.next_inode_id,
            stdin_bytes,
            budget,
        ) {
            Ok(io) => io,
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "only a process that does not run is refused, and this one was just started"
                )]
                let _ = self.graft.sys_exit(pid, -1);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the zone is open and owes this obligation, both since the call above"
                )]
                let _ = self.zones.settle_obligation(self.zone_id);
                release_staged_elf(staged, &mut self.ledger);
                return Err(e);
            }
        };

        // 5. Execute real dual-ISA ELF64 instructions bounded by BOTH `max_steps` AND `zone.free_cpu`!
        let effective_max_steps = max_steps.min(zone_free_cpu);
        let (vfs, graft) = (&mut self.vfs, &mut self.graft);
        let tls = tls_tp_base.unwrap_or(0);
        let ran = match isa {
            TargetIsa::X86_64 => {
                let mut cpu = X86Cpu::new(entry_va, init_stack.initial_sp, tls);
                io.runs(&mut cpu, effective_max_steps, &mut mem, vfs, graft, budget)
            }
            TargetIsa::Aarch64 => {
                let mut cpu = Aarch64Cpu::new(entry_va, init_stack.initial_sp, tls);
                io.runs(&mut cpu, effective_max_steps, &mut mem, vfs, graft, budget)
            }
        };
        let mut fault = ran.err();

        // 6. Mandatory zero-leak retirement on BOTH exit AND fault!
        let steps = io.steps;
        if let Err(f) = io.sample_cpu(&mut self.graft) {
            fault = Some(f);
        }
        self.next_inode_id = io.next_inode_id;
        io.close_all(&mut self.vfs, &mut self.graft);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "process may already have been reaped or exited cleanly; retirement ensures zombie state"
        )]
        let _ = self.graft.sys_exit(pid, io.exited.unwrap_or(-1));
        self.zones
            .spend_zone_budget(self.zone_id, 1, steps.max(1))
            .map_err(GraftExecFault::Zone)?;
        self.zones
            .settle_obligation(self.zone_id)
            .map_err(GraftExecFault::Zone)?;
        release_staged_elf(staged, &mut self.ledger);

        self.graft
            .verify_invariants()
            .map_err(GraftExecFault::Graft)?;
        self.vfs.verify_invariants().map_err(GraftExecFault::Vfs)?;
        self.zones
            .verify_invariants()
            .map_err(GraftExecFault::Zone)?;

        Ok(GraftExecReport {
            pid,
            isa,
            entry_va,
            initial_sp: init_stack.initial_sp,
            tls_tp_base,
            exit_code: io.exited,
            signal: io.signal,
            fault,
            steps_executed: steps,
            syscalls_executed: io.syscalls_executed,
            fsync_calls: io.fsync_calls,
            gap_count: self.graft.gap_records().len(),
            stdout: io.stdout,
            stderr: io.stderr,
            live_images_after: self.ledger.live_images,
            live_staged_pages_after: self.ledger.live_staged_pages,
        })
    }

    /// Close the zone cleanly, refunding unspent budget to parent and sealing Witness audit chain.
    pub fn close(mut self, budget: &mut AllocBudget) -> Result<ZoneManager, GraftExecFault> {
        self.vfs
            .close_handle(self.zone_root_dir_handle)
            .map_err(GraftExecFault::Vfs)?;
        self.zones
            .close_zone(self.zone_id, budget)
            .map_err(GraftExecFault::Zone)?;
        self.zones
            .verify_invariants()
            .map_err(GraftExecFault::Zone)?;
        Ok(self.zones)
    }
}

/// Runtime verification helper invoked by `fos-nucleus-region` integration tests (`fos-zfp6a` + `fos-sa9y`):
/// exercises generated `utsname`, `O_ACCMODE`, `pipefd_pair`, `iovec`, per-ISA census lookup,
/// typed argument decoding, Tier 4 refusal dispositions, and §14.2 interface requirements on both ISAs.
/// Return the architecture and call if the generated census has no matching number.
pub fn verify_generated_abi_dispatch_both_isas() -> Result<(), (TargetIsa, Tier0Call)> {
    let mut budget = AllocBudget::unlimited();
    let rw = PagePerm {
        read: true,
        write: true,
        exec: false,
    };
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        let syscall_nr = |target| {
            (0..512)
                .find(|&nr| decode_probed_syscall(isa, nr) == Some(target))
                .ok_or((isa, target))
        };
        // fos-sa9y: verify generated census lookup, Tier 4 refusal disposition, argument decoder, and §14.2 reqs.
        let bpf_nr = syscall_nr(Tier0Call::Bpf)?;
        assert_eq!(decode_probed_syscall(isa, bpf_nr), Some(Tier0Call::Bpf));
        let bpf_meta = linux_abi::syscall_meta(Tier0Call::Bpf);
        assert_eq!(
            bpf_meta.disposition,
            linux_abi::SyscallDisposition::Refused("EPERM")
        );
        assert_eq!(bpf_meta.target_tier, Some(4));
        const BPF_ATTR_PTR_SENTINEL: u64 = 0x1000;
        let (decoded_bpf, bpf_argc) =
            linux_abi::decode_args(Tier0Call::Bpf, [5, BPF_ATTR_PTR_SENTINEL, 64, 0, 0, 0]);
        assert_eq!(bpf_argc, 3);
        assert_eq!(decoded_bpf[0], Some(linux_abi::DecodedArg::Cmd(5)));
        assert_eq!(
            decoded_bpf[1],
            Some(linux_abi::DecodedArg::Ptr(BPF_ATTR_PTR_SENTINEL))
        );
        assert_eq!(decoded_bpf[2], Some(linux_abi::DecodedArg::Size(64)));
        assert_eq!(
            linux_abi::syscall_meta(Tier0Call::InitModule).disposition,
            linux_abi::SyscallDisposition::Refused("ENOSYS")
        );
        assert_eq!(linux_abi::NUCLEUS_INTERFACE_REQUIREMENTS.len(), 12);
        assert_eq!(decode_probed_syscall(isa, 99_999), None);

        let mut exec = GraftZoneExec::try_new_confined_zone(Rights::READ, 50, 10_000, &mut budget)
            .expect("zone");
        exec.seed_file("hello.txt", b"hi", 0o644, &mut budget)
            .expect("seed");
        let pid = exec
            .graft
            .spawn_process(0, isa, ProcessPersona::PureLinux, 0x40_1000, &mut budget)
            .expect("pid");
        let mut io = ZoneProcIo::try_new(
            pid,
            isa,
            exec.zone_id.0 as u64,
            exec.zone_root_rights,
            (exec.zone_root_dir_handle, exec.zone_root_key),
            exec.next_inode_id,
            &[],
            &mut budget,
        )
        .expect("io");
        let mut mem = UserAddressSpace::new();
        let page_va = 0x2000_0000u64;
        mem.map_page(page_va, rw, &mut budget).expect("map");

        // 1. Uname: verify exact generated utsname offsets and NUL-padded field width.
        let uts_va = page_va;
        let rc = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Uname)?,
                [uts_va, 0, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("uname");
        assert_eq!(rc, 0);
        let (uts_stride, sys_off, node_off, mach_off, dom_off) = match isa {
            TargetIsa::X86_64 => {
                use linux_abi::x86_64::layout::utsname as u;
                (
                    u::STRIDE,
                    u::SYSNAME_OFFSET,
                    u::NODENAME_OFFSET,
                    u::MACHINE_OFFSET,
                    u::DOMAINNAME_OFFSET,
                )
            }
            TargetIsa::Aarch64 => {
                use linux_abi::aarch64::layout::utsname as u;
                (
                    u::STRIDE,
                    u::SYSNAME_OFFSET,
                    u::NODENAME_OFFSET,
                    u::MACHINE_OFFSET,
                    u::DOMAINNAME_OFFSET,
                )
            }
        };
        let mut uts_out = [0xAAu8; linux_abi::x86_64::layout::utsname::STRIDE];
        mem.read_bytes(uts_va, &mut uts_out[..uts_stride])
            .expect("read uts");
        assert!(uts_out[sys_off..].starts_with(b"Linux\0"));
        assert!(uts_out[node_off..].starts_with(b"frankenos-zone\0"));
        let want_mach: &[u8] = match isa {
            TargetIsa::X86_64 => b"x86_64\0",
            TargetIsa::Aarch64 => b"aarch64\0",
        };
        assert!(uts_out[mach_off..].starts_with(want_mach));
        assert!(uts_out[dom_off..].starts_with(b"(none)\0"));

        // 2. Openat: verify O_ACCMODE masking separates read-only (allowed) from write (EACCES).
        let path_va = page_va + 0x400;
        mem.write_bytes(path_va, b"/hello.txt\0").expect("path");
        let fd_ro = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Openat)?,
                [0, path_va, O_RDONLY | O_CLOEXEC, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("openat ro");
        assert!(fd_ro >= 3);
        let denied = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Openat)?,
                [0, path_va, O_WRONLY | O_CREAT | O_CLOEXEC, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("openat wr");
        assert_eq!(denied, -EACCES);
        // The fourth access mode needs permission to read and to write (`open(2)`), and
        // this zone may only read. Linux 6.12 answers the same for a mode of 0400.
        let both = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Openat)?,
                [0, path_va, O_ACCMODE | O_CLOEXEC, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("openat with the fourth access mode");
        assert_eq!(both, -EACCES);

        // 3. Pipe2 + Writev + Readv: verify generated pipefd_pair and iovec layouts.
        let pipe_va = page_va + 0x500;
        let prc = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Pipe2)?,
                [pipe_va, O_CLOEXEC, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("pipe2");
        assert_eq!(prc, 0);
        let (read_fd_off, write_fd_off) = match isa {
            TargetIsa::X86_64 => {
                use linux_abi::x86_64::layout::pipefd_pair as p;
                (p::READ_FD_OFFSET, p::WRITE_FD_OFFSET)
            }
            TargetIsa::Aarch64 => {
                use linux_abi::aarch64::layout::pipefd_pair as p;
                (p::READ_FD_OFFSET, p::WRITE_FD_OFFSET)
            }
        };
        let r_fd = mem.read_u32_le(pipe_va + read_fd_off as u64).expect("r_fd") as i32;
        let w_fd = mem
            .read_u32_le(pipe_va + write_fd_off as u64)
            .expect("w_fd") as i32;
        assert_ne!(r_fd, w_fd);

        let (iov_stride, iov_base_off, iov_len_off) = match isa {
            TargetIsa::X86_64 => {
                use linux_abi::x86_64::layout::iovec as v;
                (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
            }
            TargetIsa::Aarch64 => {
                use linux_abi::aarch64::layout::iovec as v;
                (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
            }
        };
        let s1_va = page_va + 0x600;
        let s2_va = page_va + 0x610;
        let d1_va = page_va + 0x620;
        let d2_va = page_va + 0x630;
        let iov_w_va = page_va + 0x700;
        let iov_r_va = page_va + 0x740;
        mem.write_bytes(s1_va, b"FOS").expect("s1");
        mem.write_bytes(s2_va, b"ZFP6A!").expect("s2");
        for (idx, (base_va, len)) in [(s1_va, 3u64), (s2_va, 6u64)].into_iter().enumerate() {
            let slot = iov_w_va + (idx * iov_stride) as u64;
            mem.write_u64_le(slot + iov_base_off as u64, base_va)
                .expect("w base");
            mem.write_u64_le(slot + iov_len_off as u64, len)
                .expect("w len");
        }
        let wn = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Writev)?,
                [w_fd as u64, iov_w_va, 2, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("writev");
        assert_eq!(wn, 9);

        // Regression: faulting Read into unmapped buffer MUST return -EFAULT without
        // consuming or destroying the 9 bytes already queued in the pipe!
        let fault_r = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Read)?,
                [r_fd as u64, 0, 9, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("faulting read");
        assert_eq!(fault_r, -EFAULT);

        for (idx, (base_va, len)) in [(d1_va, 3u64), (d2_va, 6u64)].into_iter().enumerate() {
            let slot = iov_r_va + (idx * iov_stride) as u64;
            mem.write_u64_le(slot + iov_base_off as u64, base_va)
                .expect("r base");
            mem.write_u64_le(slot + iov_len_off as u64, len)
                .expect("r len");
        }
        let rn = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Readv)?,
                [r_fd as u64, iov_r_va, 2, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("readv");
        assert_eq!(rn, 9);
        let mut got1 = [0u8; 3];
        let mut got2 = [0u8; 6];
        mem.read_bytes(d1_va, &mut got1).expect("got1");
        mem.read_bytes(d2_va, &mut got2).expect("got2");
        assert_eq!(&got1, b"FOS");
        assert_eq!(&got2, b"ZFP6A!");

        // Regression: writing to a pipe after closing its read end MUST return -EPIPE!
        let close_rc = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Close)?,
                [r_fd as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("close r_fd");
        assert_eq!(close_rc, 0);
        let epipe_rc = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Write)?,
                [w_fd as u64, s1_va, 3, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("write closed pipe");
        assert_eq!(epipe_rc, -EPIPE);

        // Regression: Writev on closed/invalid fd with iovcnt == 0 returns -EBADF.
        let bad_wv = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Writev)?,
                [99, iov_w_va, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("writev bad fd");
        assert_eq!(bad_wv, -EBADF);

        // Regression: Writev partial progress before faulting second iovec, Writev/Readv
        // stopping at short/capped iov[0] without splicing iov[1], and Lseek overflow refusal.
        let mname_va = page_va + 0xC40;
        mem.write_bytes(mname_va, b"m\0").expect("mname");
        let mfd = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::MemfdCreate)?,
                [mname_va, 0, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("memfd");
        assert!(mfd >= 3);

        // Writev: [valid 3B, unmapped ptr] -> returns 3 (partial progress), not -EFAULT!
        let iov_part_w = page_va + 0xC80;
        mem.write_u64_le(iov_part_w + iov_base_off as u64, s1_va)
            .expect("pw0 base");
        mem.write_u64_le(iov_part_w + iov_len_off as u64, 3)
            .expect("pw0 len");
        mem.write_u64_le(iov_part_w + iov_stride as u64 + iov_base_off as u64, 0)
            .expect("pw1 base");
        mem.write_u64_le(iov_part_w + iov_stride as u64 + iov_len_off as u64, 4)
            .expect("pw1 len");
        let pw_n = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Writev)?,
                [mfd as u64, iov_part_w, 2, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("partial writev");
        assert_eq!(pw_n, 3);

        // Lseek overflow past i64::MAX must fail closed with -EINVAL instead of clamping!
        let seek_ov = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Lseek)?,
                [mfd as u64, i64::MAX as u64, SEEK_CUR, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("lseek overflow");
        assert_eq!(seek_ov, -EINVAL);

        // Rewind to 0 and test Writev with iov0.len = 300 + iov1 = "FOS". Linux moves all 303
        // bytes; the lab used to stop at 256, the size of the pieces it moves (`fos-gmu0o.3.7`).
        // A file of the lab holds no more than that, so only the output takes them all.
        assert_eq!(
            io.dispatch_syscall(
                syscall_nr(Tier0Call::Lseek)?,
                [mfd as u64, 0, SEEK_SET, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("rewind"),
            0
        );
        let big_src_va = page_va + 0x800;
        mem.write_bytes(big_src_va, &[b'X'; 300]).expect("big src");
        let iov_cap_w = page_va + 0xCC0;
        mem.write_u64_le(iov_cap_w + iov_base_off as u64, big_src_va)
            .expect("cw0 base");
        mem.write_u64_le(iov_cap_w + iov_len_off as u64, 300)
            .expect("cw0 len");
        mem.write_u64_le(iov_cap_w + iov_stride as u64 + iov_base_off as u64, s1_va)
            .expect("cw1 base");
        mem.write_u64_le(iov_cap_w + iov_stride as u64 + iov_len_off as u64, 3)
            .expect("cw1 len");
        for (fd, want) in [(1, 303), (mfd as u64, VFS_FILE_MAX_BYTES as i64)] {
            let cw_n = io
                .dispatch_syscall(
                    syscall_nr(Tier0Call::Writev)?,
                    [fd, iov_cap_w, 2, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("long writev");
            assert_eq!(cw_n, want, "to {fd}");
        }
        // Cut the memfd to 200 bytes, rewind to 0, then Readv with iov0.len=300 + iov1=4B
        // sentinel: iov0 comes up short, which MUST end the call and leave iov1 untouched!
        let cut = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Ftruncate)?,
                [mfd as u64, 200, 0, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("cut to 200");
        assert_eq!(cut, 0);
        assert_eq!(
            io.dispatch_syscall(
                syscall_nr(Tier0Call::Lseek)?,
                [mfd as u64, 0, SEEK_SET, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("rewind2"),
            0
        );
        let big_dst_va = page_va + 0xA00;
        let sent_dst_va = page_va + 0xC00;
        mem.write_bytes(sent_dst_va, b"KEEP").expect("sentinel");
        let iov_cap_r = page_va + 0xD00;
        mem.write_u64_le(iov_cap_r + iov_base_off as u64, big_dst_va)
            .expect("cr0 base");
        mem.write_u64_le(iov_cap_r + iov_len_off as u64, 300)
            .expect("cr0 len");
        mem.write_u64_le(
            iov_cap_r + iov_stride as u64 + iov_base_off as u64,
            sent_dst_va,
        )
        .expect("cr1 base");
        mem.write_u64_le(iov_cap_r + iov_stride as u64 + iov_len_off as u64, 4)
            .expect("cr1 len");
        let cr_n = io
            .dispatch_syscall(
                syscall_nr(Tier0Call::Readv)?,
                [mfd as u64, iov_cap_r, 2, 0, 0, 0],
                &mut mem,
                &mut exec.vfs,
                &mut exec.graft,
                &mut budget,
            )
            .expect("short readv");
        assert_eq!(cr_n, 200);
        let mut got = [0u8; 200];
        mem.read_bytes(big_dst_va, &mut got).expect("read iov0");
        assert_eq!(got, [b'X'; 200]);
        let mut sent_after = [0u8; 4];
        mem.read_bytes(sent_dst_va, &mut sent_after)
            .expect("read sentinel");
        assert_eq!(&sent_after, b"KEEP");

        // Regression: far past the end of a memfd there is nothing to read, by place or by
        // offset, and Linux does not look at the buffer. The lab used to panic here.
        // Where the bytes would pass the last place that any file has, Linux says -EINVAL. A file
        // of the lab may get no larger than `VFS_FILE_MAX_BYTES`, and then -EFBIG is right.
        let last = i64::MAX as u64;
        let mfd = mfd as u64;
        for (call, args, want) in [
            (Tier0Call::Pread64, [mfd, big_dst_va, 5, 1000], 0),
            (Tier0Call::Pread64, [mfd, 0, 5, 1000], 0),
            (Tier0Call::Lseek, [mfd, 5000, SEEK_SET, 0], 5000),
            (Tier0Call::Read, [mfd, big_dst_va, 5, 0], 0),
            (Tier0Call::Lseek, [mfd, 0, SEEK_CUR, 0], 5000),
            (Tier0Call::Write, [mfd, s1_va, 3, 0], -EFBIG),
            (Tier0Call::Ftruncate, [mfd, 1 << 62, 0, 0], -EFBIG),
            (Tier0Call::Lseek, [mfd, last, SEEK_SET, 0], i64::MAX),
            (Tier0Call::Read, [mfd, big_dst_va, 5, 0], -EINVAL),
            (Tier0Call::Write, [mfd, s1_va, 3, 0], -EINVAL),
            (Tier0Call::Readv, [mfd, iov_cap_r, 2, 0], -EINVAL),
            (Tier0Call::Read, [mfd, big_dst_va, 0, 0], 0),
            (Tier0Call::Lseek, [mfd, 0, SEEK_CUR, 0], i64::MAX),
        ] {
            let [a, b, c, d] = args;
            let answer = io
                .dispatch_syscall(
                    syscall_nr(call)?,
                    [a, b, c, d, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("past the end");
            assert_eq!(answer, want, "{call:?} {args:?}");
        }

        io.close_all(&mut exec.vfs, &mut exec.graft);
        let _surviving = exec.graft.sys_exit(pid, 0).expect("exit parity test pid");
        let _closed = exec.close(&mut budget).expect("close");
    }
    Ok(())
}
