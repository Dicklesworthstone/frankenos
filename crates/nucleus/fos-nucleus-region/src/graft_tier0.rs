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

use crate::Budget;
use crate::cx::LabelSet;
use crate::elf_loader::{
    DEFAULT_PIE_LOAD_BIAS, ElfError, LoaderResourceLedger, PF_R, PF_W, PF_X, TargetIsa,
    TlsThreadRuntime, build_initial_stack, load_static_elf64, release_staged_elf,
};
use crate::gateway::Personality;
use crate::vfs::{
    NodeKey, NodeKind, PosixCred, VFS_FILE_MAX_BYTES, VfsError, VfsRuntime,
};
use crate::zone::{ChildZoneSpec, ZoneCapGrant, ZoneError, ZoneId, ZoneManager, ZoneRole};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::Rights;

/// Linux ABI tables generated from `registries/linux_abi.toml` (GOV.07, plan §32.7). Every
/// number and flag Tier 0 consumes comes from here; none is written in this file.
pub mod linux_abi;

/// errno magnitudes; syscalls return `-errno`.
pub use linux_abi::common::errno::{
    EACCES, EAGAIN, EBADF, ECHILD, EEXIST, EFAULT, EINTR, EINVAL, EISDIR, ENOENT, ENOMEM, ENOSYS,
    ENOTTY, EPERM, EPIPE, ERANGE, ESPIPE,
};
/// TTY ioctl requests.
pub use linux_abi::common::ioctl::{TCGETS as IOCTL_TCGETS, TIOCGWINSZ as IOCTL_TIOCGWINSZ};
/// `openat(2)` flags.
pub use linux_abi::common::open::{
    O_ACCMODE, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
};
/// poll and epoll readiness bits.
pub use linux_abi::common::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
/// `lseek(2)` whence values.
pub use linux_abi::common::seek::{SEEK_CUR, SEEK_END, SEEK_SET};

/// Fixed sealed native gateway address shared by both personas (`fos-pi9y`).
pub const SEALED_GATEWAY_ADDR: u64 = 0x0000_7FFF_F000_0000;

/// Compact simulated anonymous page payload size (`fos-onbj`).
pub const ANON_PAGE_BYTES: usize = 64;

/// Compact pipe buffer size (`fos-6nzp`, `fos-tak1`, `fos-0wt7`).
pub const PIPE_BUF_BYTES: usize = 64;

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

/// Append-only unsupported syscall gap record (`fos-kbxa`, `§14.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedCallGapRecord {
    pub pid: u64,
    pub isa: TargetIsa,
    pub syscall_nr: u64,
    pub returned_errno: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfdKind {
    PipeRead { pipe_id: u64 },
    PipeWrite { pipe_id: u64 },
    RegularFile { file_id: u64 },
    ConsoleTty { rows: u16, cols: u16, c_lflag: u32 },
    EpollInstance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraftOfd {
    pub ofd_id: u64,
    pub ofd_gen: u64,
    pub kind: OfdKind,
    pub ref_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PipeChannel {
    pipe_id: u64,
    writers_open: u32,
    readers_open: u32,
    len: usize,
    buf: [u8; PIPE_BUF_BYTES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FdSlot {
    pid: u64,
    fd: i32,
    ofd_id: u64,
    ofd_gen: u64,
    cloexec: bool,
    open: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatchEntry {
    watcher_pid: u64,
    epoll_ofd_id: u64,
    watched_fd: i32,
    target_ofd_id: u64,
    target_ofd_gen: u64,
    events_mask: u32,
    active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraftLockFamily {
    PosixProcess { pid: u64 },
    OpenFileDescription { ofd_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GraftLock {
    lock_id: u64,
    file_id: u64,
    family: GraftLockFamily,
    active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AnonPage {
    pid: u64,
    va_page: u64,
    bytes: [u8; ANON_PAGE_BYTES],
    discarded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalFrame {
    pub signum: u32,
    pub saved_pc: u64,
    pub saved_sp: u64,
    pub saved_sigmask: u64,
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
pub struct InterruptedWaitOutcome {
    pub return_code: i64,
    pub remaining_ms: u64,
    pub frame: SignalFrame,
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
    pub sigmask: u64,
    pub active_signal_frame: Option<SignalFrame>,
}

/// `GFT.03 G1` Tier 0 Linux Personality Runtime (`FOS-INV-10`, `FOS-INV-12`, `FOS-INV-14`, `FOS-INV-16`).
pub struct GraftTier0Runtime {
    now_ms: u64,
    next_pid: u64,
    next_ofd_id: u64,
    next_pipe_id: u64,
    next_file_id: u64,
    next_lock_id: u64,
    procs: FallibleVec<GraftProcess>,
    ofds: FallibleVec<GraftOfd>,
    pipes: FallibleVec<PipeChannel>,
    fds: FallibleVec<FdSlot>,
    watches: FallibleVec<WatchEntry>,
    locks: FallibleVec<GraftLock>,
    anon_pages: FallibleVec<AnonPage>,
    gap_records: FallibleVec<UnsupportedCallGapRecord>,
}

impl GraftTier0Runtime {
    pub const fn new() -> Self {
        Self {
            now_ms: 1_000,
            next_pid: 1,
            next_ofd_id: 1,
            next_pipe_id: 1,
            next_file_id: 1,
            next_lock_id: 1,
            procs: FallibleVec::new(),
            ofds: FallibleVec::new(),
            pipes: FallibleVec::new(),
            fds: FallibleVec::new(),
            watches: FallibleVec::new(),
            locks: FallibleVec::new(),
            anon_pages: FallibleVec::new(),
            gap_records: FallibleVec::new(),
        }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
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

    pub fn spawn_process(
        &mut self,
        ppid: u64,
        isa: TargetIsa,
        persona: ProcessPersona,
        image_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, GraftError> {
        let pid = self.next_pid;
        self.procs
            .try_push(
                GraftProcess {
                    pid,
                    ppid,
                    isa,
                    persona,
                    uid: 1000,
                    gid: 1000,
                    image_id,
                    state: ProcState::Running,
                    pc: 0x40_1000,
                    sp: 0x7FFF_0000,
                    sigmask: 0,
                    active_signal_frame: None,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        self.next_pid += 1;
        Ok(pid)
    }

    fn alloc_lowest_fd(&self, pid: u64) -> i32 {
        let mut candidate = 0i32;
        loop {
            let used = self
                .fds
                .as_slice()
                .iter()
                .any(|f| f.pid == pid && f.open && f.fd == candidate);
            if !used {
                return candidate;
            }
            candidate += 1;
        }
    }

    fn find_open_fd(&self, pid: u64, fd: i32) -> Result<FdSlot, GraftError> {
        self.fds
            .as_slice()
            .iter()
            .find(|f| f.pid == pid && f.open && f.fd == fd)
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

    /// `fos-kbxa`: Raw trap dispatcher — handles probed Tier 0 identity calls directly and returns
    /// `-ENOSYS` + appends an `UnsupportedCallGapRecord` for ANY unfiltered call outside every tier!
    pub fn dispatch_raw_trap(
        &mut self,
        pid: u64,
        syscall_nr: u64,
        budget: &mut AllocBudget,
    ) -> Result<i64, GraftError> {
        let p = self.process(pid)?;
        if p.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        match decode_probed_syscall(p.isa, syscall_nr) {
            Some(Tier0Call::Getpid) => Ok(p.pid as i64),
            Some(Tier0Call::Getppid) => Ok(p.ppid as i64),
            Some(Tier0Call::Getuid | Tier0Call::Geteuid) => Ok(i64::from(p.uid)),
            Some(Tier0Call::Getgid | Tier0Call::Getegid) => Ok(i64::from(p.gid)),
            Some(
                Tier0Call::Uname
                | Tier0Call::Getcwd
                | Tier0Call::MemfdCreate
                | Tier0Call::Write
                | Tier0Call::Pwrite64
                | Tier0Call::Pread64
                | Tier0Call::Lseek
                | Tier0Call::Read
                | Tier0Call::Ftruncate
                | Tier0Call::Fsync
                | Tier0Call::Fdatasync
                | Tier0Call::Openat
                | Tier0Call::Close
                | Tier0Call::Pipe2
                | Tier0Call::Writev
                | Tier0Call::Readv,
            ) => Ok(0),
            // Process exit and non-Tier-0 calls stay recorded gaps here.
            _ => {
                self.gap_records
                    .try_push(
                        UnsupportedCallGapRecord {
                            pid,
                            isa: p.isa,
                            syscall_nr,
                            returned_errno: -ENOSYS,
                        },
                        budget,
                    )
                    .map_err(|_| GraftError::OutOfMemory)?;
                Ok(-ENOSYS)
            }
        }
    }

    /// Create a pipe (`pipe2`) returning `(read_fd, write_fd)` owned by `pid`!
    pub fn sys_pipe2(
        &mut self,
        pid: u64,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<(i32, i32), GraftError> {
        if self.process(pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let pipe_id = self.next_pipe_id;
        let r_ofd = self.next_ofd_id;
        let w_ofd = self.next_ofd_id + 1;
        let r_fd = self.alloc_lowest_fd(pid);
        self.pipes
            .try_push(
                PipeChannel {
                    pipe_id,
                    writers_open: 1,
                    readers_open: 1,
                    len: 0,
                    buf: [0u8; PIPE_BUF_BYTES],
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        if self
            .ofds
            .try_push(
                GraftOfd {
                    ofd_id: r_ofd,
                    ofd_gen: 1,
                    kind: OfdKind::PipeRead { pipe_id },
                    ref_count: 1,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.pipes.pop();
            return Err(GraftError::OutOfMemory);
        }
        if self
            .ofds
            .try_push(
                GraftOfd {
                    ofd_id: w_ofd,
                    ofd_gen: 1,
                    kind: OfdKind::PipeWrite { pipe_id },
                    ref_count: 1,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            let _ = self.pipes.pop();
            return Err(GraftError::OutOfMemory);
        }
        if self
            .fds
            .try_push(
                FdSlot {
                    pid,
                    fd: r_fd,
                    ofd_id: r_ofd,
                    ofd_gen: 1,
                    cloexec,
                    open: true,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            let _ = self.ofds.pop();
            let _ = self.pipes.pop();
            return Err(GraftError::OutOfMemory);
        }
        let w_fd = self.alloc_lowest_fd(pid);
        if self
            .fds
            .try_push(
                FdSlot {
                    pid,
                    fd: w_fd,
                    ofd_id: w_ofd,
                    ofd_gen: 1,
                    cloexec,
                    open: true,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.fds.pop();
            let _ = self.ofds.pop();
            let _ = self.ofds.pop();
            let _ = self.pipes.pop();
            return Err(GraftError::OutOfMemory);
        }
        self.next_pipe_id += 1;
        self.next_ofd_id += 2;
        Ok((r_fd, w_fd))
    }

    pub fn open_regular_file(&mut self, pid: u64, budget: &mut AllocBudget) -> Result<(i32, u64), GraftError> {
        if self.process(pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let file_id = self.next_file_id;
        let ofd_id = self.next_ofd_id;
        let fd = self.alloc_lowest_fd(pid);
        self.ofds
            .try_push(
                GraftOfd {
                    ofd_id,
                    ofd_gen: 1,
                    kind: OfdKind::RegularFile { file_id },
                    ref_count: 1,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        if self
            .fds
            .try_push(
                FdSlot {
                    pid,
                    fd,
                    ofd_id,
                    ofd_gen: 1,
                    cloexec: false,
                    open: true,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            return Err(GraftError::OutOfMemory);
        }
        self.next_file_id += 1;
        self.next_ofd_id += 1;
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
        if self.process(pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let ofd_id = self.next_ofd_id;
        let fd = self.alloc_lowest_fd(pid);
        self.ofds
            .try_push(
                GraftOfd {
                    ofd_id,
                    ofd_gen: 1,
                    kind: OfdKind::ConsoleTty { rows, cols, c_lflag },
                    ref_count: 1,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        if self
            .fds
            .try_push(
                FdSlot {
                    pid,
                    fd,
                    ofd_id,
                    ofd_gen: 1,
                    cloexec: false,
                    open: true,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            return Err(GraftError::OutOfMemory);
        }
        self.next_ofd_id += 1;
        Ok(fd)
    }

    pub fn open_epoll(&mut self, pid: u64, budget: &mut AllocBudget) -> Result<i32, GraftError> {
        if self.process(pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let ofd_id = self.next_ofd_id;
        let fd = self.alloc_lowest_fd(pid);
        self.ofds
            .try_push(
                GraftOfd {
                    ofd_id,
                    ofd_gen: 1,
                    kind: OfdKind::EpollInstance,
                    ref_count: 1,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        if self
            .fds
            .try_push(
                FdSlot {
                    pid,
                    fd,
                    ofd_id,
                    ofd_gen: 1,
                    cloexec: false,
                    open: true,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            return Err(GraftError::OutOfMemory);
        }
        self.next_ofd_id += 1;
        Ok(fd)
    }

    pub fn dup_fd(&mut self, pid: u64, fd: i32, budget: &mut AllocBudget) -> Result<i32, GraftError> {
        if self.process(pid)?.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let slot = self.find_open_fd(pid, fd)?;
        let new_fd = self.alloc_lowest_fd(pid);
        self.fds
            .try_push(
                FdSlot {
                    pid,
                    fd: new_fd,
                    ofd_id: slot.ofd_id,
                    ofd_gen: slot.ofd_gen,
                    cloexec: false,
                    open: true,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        self.bump_ofd_ref(slot.ofd_id, 1);
        Ok(new_fd)
    }

    /// Pass an open descriptor's underlying OFD from `src_pid` to `dst_pid` (`SCM_RIGHTS` / `fos-0wt7`).
    pub fn pass_fd(
        &mut self,
        src_pid: u64,
        src_fd: i32,
        dst_pid: u64,
        budget: &mut AllocBudget,
    ) -> Result<i32, GraftError> {
        if self.process(src_pid)?.state != ProcState::Running
            || self.process(dst_pid)?.state != ProcState::Running
        {
            return Err(GraftError::InvalidProcess);
        }
        let slot = self.find_open_fd(src_pid, src_fd)?;
        let dst_fd = self.alloc_lowest_fd(dst_pid);
        self.fds
            .try_push(
                FdSlot {
                    pid: dst_pid,
                    fd: dst_fd,
                    ofd_id: slot.ofd_id,
                    ofd_gen: slot.ofd_gen,
                    cloexec: false,
                    open: true,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        self.bump_ofd_ref(slot.ofd_id, 1);
        Ok(dst_fd)
    }

    fn bump_ofd_ref(&mut self, ofd_id: u64, delta: i32) {
        if let Some(opos) = self.ofds.as_slice().iter().position(|o| o.ofd_id == ofd_id) {
            let kind = self.ofds.as_slice()[opos].kind;
            let prev = self.ofds.as_slice()[opos].ref_count;
            let next = if delta >= 0 {
                prev.saturating_add(delta as u32)
            } else {
                prev.saturating_sub(delta.unsigned_abs())
            };
            if let Some(om) = self.ofds.get_mut(opos) {
                om.ref_count = next;
            }
            if prev > 0 && next == 0 {
                match kind {
                    OfdKind::PipeWrite { pipe_id } => {
                        if let Some(ppos) =
                            self.pipes.as_slice().iter().position(|p| p.pipe_id == pipe_id)
                            && let Some(pm) = self.pipes.get_mut(ppos)
                        {
                            pm.writers_open = pm.writers_open.saturating_sub(1);
                        }
                    }
                    OfdKind::PipeRead { pipe_id } => {
                        if let Some(ppos) =
                            self.pipes.as_slice().iter().position(|p| p.pipe_id == pipe_id)
                            && let Some(pm) = self.pipes.get_mut(ppos)
                        {
                            pm.readers_open = pm.readers_open.saturating_sub(1);
                        }
                    }
                    OfdKind::RegularFile { .. } => {
                        for i in 0..self.locks.len() {
                            let lk = self.locks.as_slice()[i];
                            if lk.active
                                && lk.family == (GraftLockFamily::OpenFileDescription { ofd_id })
                                && let Some(lm) = self.locks.get_mut(i)
                            {
                                lm.active = false;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Write into a pipe write-end FD (`fos-6nzp`, `fos-tak1`).
    pub fn pipe_write(&mut self, pid: u64, fd: i32, data: &[u8]) -> Result<usize, GraftError> {
        let slot = self.find_open_fd(pid, fd)?;
        let ofd = self.find_ofd(slot.ofd_id)?;
        let OfdKind::PipeWrite { pipe_id } = ofd.kind else {
            return Err(GraftError::Errno(EINVAL));
        };
        let ppos = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
            .ok_or(GraftError::InvalidOfd)?;
        if self.pipes.as_slice()[ppos].readers_open == 0 {
            return Err(GraftError::Errno(EPIPE));
        }
        let cur_len = self.pipes.as_slice()[ppos].len;
        let space = PIPE_BUF_BYTES.saturating_sub(cur_len);
        let n = data.len().min(space);
        if n == 0 && !data.is_empty() {
            return Err(GraftError::Errno(EAGAIN));
        }
        if let Some(pm) = self.pipes.get_mut(ppos) {
            pm.buf[cur_len..cur_len + n].copy_from_slice(&data[..n]);
            pm.len += n;
        }
        Ok(n)
    }

    /// Read from a pipe read-end FD (`fos-6nzp`, `fos-tak1`). Returns `Ok(0)` on clean EOF!
    pub fn pipe_read(&mut self, pid: u64, fd: i32, out: &mut [u8]) -> Result<usize, GraftError> {
        let slot = self.find_open_fd(pid, fd)?;
        let ofd = self.find_ofd(slot.ofd_id)?;
        let OfdKind::PipeRead { pipe_id } = ofd.kind else {
            return Err(GraftError::Errno(EINVAL));
        };
        let ppos = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
            .ok_or(GraftError::InvalidOfd)?;
        let p = self.pipes.as_slice()[ppos];
        if p.len == 0 {
            return if p.writers_open == 0 {
                Ok(0)
            } else {
                Err(GraftError::Errno(EAGAIN))
            };
        }
        let n = out.len().min(p.len);
        out[..n].copy_from_slice(&p.buf[..n]);
        if let Some(pm) = self.pipes.get_mut(ppos) {
            for i in 0..(p.len - n) {
                pm.buf[i] = pm.buf[i + n];
            }
            pm.len -= n;
        }
        Ok(n)
    }

    /// Close `(pid, fd)`:
    /// - Releases POSIX process locks for `(pid, file_id)` on ANY fd close (`fos-0wt7`).
    /// - Detaches epoll watches on `(fd, ofd_id, ofd_gen)` so FD number reuse NEVER inherits old
    ///   readiness (`fos-8sgz`)!
    /// - Decrements OFD ref_count (releasing OFD locks / pipe ends ONLY on final close!).
    pub fn sys_close(&mut self, pid: u64, fd: i32) -> Result<(), GraftError> {
        let fpos = self
            .fds
            .as_slice()
            .iter()
            .position(|f| f.pid == pid && f.open && f.fd == fd)
            .ok_or(GraftError::Errno(EBADF))?;
        let slot = self.fds.as_slice()[fpos];
        if let Some(fm) = self.fds.get_mut(fpos) {
            fm.open = false;
        }
        // Detach this process's watches on `(pid, fd, ofd_id, ofd_gen)` so FD reuse gets ZERO old readiness!
        for i in 0..self.watches.len() {
            let w = self.watches.as_slice()[i];
            if w.active
                && w.watcher_pid == pid
                && w.watched_fd == fd
                && w.target_ofd_id == slot.ofd_id
                && w.target_ofd_gen == slot.ofd_gen
                && let Some(wm) = self.watches.get_mut(i)
            {
                wm.active = false;
            }
        }
        // Traditional POSIX process locks drop on ANY close of the underlying file by `pid`!
        if let Ok(ofd) = self.find_ofd(slot.ofd_id)
            && let OfdKind::RegularFile { file_id } = ofd.kind
        {
            for i in 0..self.locks.len() {
                let lk = self.locks.as_slice()[i];
                if lk.active
                    && lk.file_id == file_id
                    && lk.family == (GraftLockFamily::PosixProcess { pid })
                    && let Some(lm) = self.locks.get_mut(i)
                {
                    lm.active = false;
                }
            }
        }
        self.bump_ofd_ref(slot.ofd_id, -1);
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
        let ep_slot = self.find_open_fd(pid, epoll_fd)?;
        let ep_ofd = self.find_ofd(ep_slot.ofd_id)?;
        if !matches!(ep_ofd.kind, OfdKind::EpollInstance) {
            return Err(GraftError::Errno(EINVAL));
        }
        let target_slot = self.find_open_fd(pid, watched_fd)?;
        if target_slot.ofd_id == ep_slot.ofd_id {
            return Err(GraftError::Errno(EINVAL));
        }
        self.watches
            .try_push(
                WatchEntry {
                    watcher_pid: pid,
                    epoll_ofd_id: ep_slot.ofd_id,
                    watched_fd,
                    target_ofd_id: target_slot.ofd_id,
                    target_ofd_gen: target_slot.ofd_gen,
                    events_mask,
                    active: true,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)
    }

    fn eval_ofd_readiness(&self, ofd_id: u64, depth: usize) -> u32 {
        if depth > 4 {
            return 0;
        }
        let Ok(ofd) = self.find_ofd(ofd_id) else {
            return 0;
        };
        match ofd.kind {
            OfdKind::PipeRead { pipe_id } => {
                let Some(p) = self.pipes.as_slice().iter().find(|p| p.pipe_id == pipe_id) else {
                    return 0;
                };
                let mut mask = 0u32;
                if p.len > 0 {
                    mask |= POLLIN;
                }
                if p.writers_open == 0 {
                    mask |= POLLHUP;
                }
                mask
            }
            OfdKind::PipeWrite { pipe_id } => {
                let Some(p) = self.pipes.as_slice().iter().find(|p| p.pipe_id == pipe_id) else {
                    return 0;
                };
                let mut mask = 0u32;
                if p.readers_open == 0 {
                    mask |= POLLERR;
                } else if p.len < PIPE_BUF_BYTES {
                    mask |= POLLOUT;
                }
                mask
            }
            OfdKind::EpollInstance => {
                // Nested readiness (`fos-0wt7`): inner epoll is POLLIN-ready iff any active watch is ready!
                for w in self.watches.as_slice() {
                    if w.active && w.epoll_ofd_id == ofd_id {
                        let ev = self.eval_ofd_readiness(w.target_ofd_id, depth + 1);
                        if (ev & (w.events_mask | POLLHUP | POLLERR)) != 0 {
                            return POLLIN;
                        }
                    }
                }
                0
            }
            _ => 0,
        }
    }

    /// `fos-8sgz` + `fos-0wt7`: Poll active ready watches on `epoll_fd`, returning `(watched_fd, events)`.
    pub fn epoll_wait(
        &self,
        pid: u64,
        epoll_fd: i32,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<(i32, u32)>, GraftError> {
        let ep_slot = self.find_open_fd(pid, epoll_fd)?;
        let ep_ofd = self.find_ofd(ep_slot.ofd_id)?;
        if !matches!(ep_ofd.kind, OfdKind::EpollInstance) {
            return Err(GraftError::Errno(EINVAL));
        }
        let mut ready = FallibleVec::new();
        for w in self.watches.as_slice() {
            if !w.active || w.epoll_ofd_id != ep_slot.ofd_id {
                continue;
            }
            // Verify watch STILL binds to the EXACT original `(ofd_id, ofd_gen)`!
            let Ok(target_ofd) = self.find_ofd(w.target_ofd_id) else {
                continue;
            };
            if target_ofd.ofd_gen != w.target_ofd_gen || target_ofd.ref_count == 0 {
                continue;
            }
            let ev = self.eval_ofd_readiness(w.target_ofd_id, 0) & (w.events_mask | POLLHUP | POLLERR);
            if ev != 0 {
                ready
                    .try_push((w.watched_fd, ev), budget)
                    .map_err(|_| GraftError::OutOfMemory)?;
            }
        }
        Ok(ready)
    }

    /// `fos-0wt7`: Acquire POSIX process lock or OFD lock on a regular-file FD!
    pub fn acquire_file_lock(
        &mut self,
        pid: u64,
        fd: i32,
        is_ofd: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, GraftError> {
        let slot = self.find_open_fd(pid, fd)?;
        let ofd = self.find_ofd(slot.ofd_id)?;
        let OfdKind::RegularFile { file_id } = ofd.kind else {
            return Err(GraftError::Errno(EINVAL));
        };
        let family = if is_ofd {
            GraftLockFamily::OpenFileDescription {
                ofd_id: slot.ofd_id,
            }
        } else {
            GraftLockFamily::PosixProcess { pid }
        };
        let lid = self.next_lock_id;
        self.locks
            .try_push(
                GraftLock {
                    lock_id: lid,
                    file_id,
                    family,
                    active: true,
                },
                budget,
            )
            .map_err(|_| GraftError::OutOfMemory)?;
        self.next_lock_id += 1;
        Ok(lid)
    }

    pub fn is_lock_active(&self, lock_id: u64) -> bool {
        self.locks
            .as_slice()
            .iter()
            .find(|l| l.lock_id == lock_id)
            .is_some_and(|l| l.active)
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

    pub fn read_anon_page(&self, pid: u64, va_page: u64) -> Result<[u8; ANON_PAGE_BYTES], GraftError> {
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

    /// `fos-6nzp` + `fos-tak1`: Fork `parent_pid`, duplicating all open FDs (bumping OFD ref_counts!).
    pub fn sys_fork(&mut self, parent_pid: u64, budget: &mut AllocBudget) -> Result<u64, GraftError> {
        let parent = self.process(parent_pid)?;
        if parent.state != ProcState::Running {
            return Err(GraftError::InvalidProcess);
        }
        let mut parent_fds: FallibleVec<FdSlot> = FallibleVec::new();
        for f in self.fds.as_slice() {
            if f.pid == parent_pid && f.open {
                parent_fds
                    .try_push(*f, budget)
                    .map_err(|_| GraftError::OutOfMemory)?;
            }
        }
        let prev_next_pid = self.next_pid;
        let child_pid = self.spawn_process(
            parent_pid,
            parent.isa,
            parent.persona,
            parent.image_id,
            budget,
        )?;
        for &pf in parent_fds.as_slice() {
            if self
                .fds
                .try_push(
                    FdSlot {
                        pid: child_pid,
                        ..pf
                    },
                    budget,
                )
                .is_err()
            {
                while let Some(fd) = self
                    .fds
                    .as_slice()
                    .iter()
                    .find(|f| f.pid == child_pid && f.open)
                    .map(|f| f.fd)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "closing cloned child FDs during fork OOM rollback before removing partial child entry"
                    )]
                    let _ = self.sys_close(child_pid, fd);
                }
                let mut i = 0;
                while i < self.fds.len() {
                    if self.fds.as_slice()[i].pid == child_pid {
                        let _removed = self
                            .fds
                            .try_swap_remove(i)
                            .expect("loop bound i < self.fds.len()");
                    } else {
                        i += 1;
                    }
                }
                if let Some(ppos) = self.procs.as_slice().iter().position(|p| p.pid == child_pid) {
                    let _removed = self
                        .procs
                        .try_swap_remove(ppos)
                        .expect("procs index returned by position() is in bounds");
                }
                self.next_pid = prev_next_pid;
                return Err(GraftError::OutOfMemory);
            }
            self.bump_ofd_ref(pf.ofd_id, 1);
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
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.image_id = new_image_id;
        }
        while let Some(fd) = self
            .fds
            .as_slice()
            .iter()
            .find(|f| f.pid == pid && f.open && f.cloexec)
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
            .find(|f| f.pid == pid && f.open)
            .map(|f| f.fd)
        {
            self.sys_close(pid, fd)?;
        }
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.state = ProcState::Zombie(exit_code);
        }
        let surviving_children = self
            .procs
            .as_slice()
            .iter()
            .filter(|c| c.ppid == pid && c.state == ProcState::Running)
            .count();
        Ok(surviving_children)
    }

    /// `fos-tak1`: `wait4` — reaps ONE zombie child of `parent_pid` (or specific `target_pid` if > 0)
    /// EXACTLY ONCE; returns `Err(Errno(ECHILD))` if none remain!
    pub fn sys_wait4(&mut self, parent_pid: u64, target_pid: i64) -> Result<(u64, i32), GraftError> {
        let pos = self.procs.as_slice().iter().position(|c| {
            c.ppid == parent_pid
                && matches!(c.state, ProcState::Zombie(_))
                && (target_pid <= 0 || c.pid == target_pid as u64)
        });
        let Some(cpos) = pos else {
            return Err(GraftError::Errno(ECHILD));
        };
        let child = self.procs.as_slice()[cpos];
        let ProcState::Zombie(code) = child.state else {
            return Err(GraftError::Errno(ECHILD));
        };
        if let Some(cm) = self.procs.get_mut(cpos) {
            cm.state = ProcState::Reaped;
        }
        Ok((child.pid, code))
    }

    /// `fos-m9w0`: Interrupt a timed wait (`duration_ms`) at `elapsed_ms` with signal `signum`:
    /// saves exact `(pc, sp, sigmask)` into `SignalFrame`, advances virtual clock, and returns
    /// `-EINTR` + exact remaining duration!
    pub fn interrupt_timed_wait_with_signal(
        &mut self,
        pid: u64,
        duration_ms: u64,
        elapsed_ms: u64,
        signum: u32,
        handler_pc: u64,
    ) -> Result<InterruptedWaitOutcome, GraftError> {
        let ppos = self
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid && p.state == ProcState::Running)
            .ok_or(GraftError::InvalidProcess)?;
        if elapsed_ms >= duration_ms || signum == 0 || signum >= 64 {
            return Err(GraftError::Errno(EINVAL));
        }
        let p = self.procs.as_slice()[ppos];
        let frame = SignalFrame {
            signum,
            saved_pc: p.pc,
            saved_sp: p.sp,
            saved_sigmask: p.sigmask,
        };
        self.advance_clock(elapsed_ms);
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.active_signal_frame = Some(frame);
            pm.sigmask |= 1u64 << signum;
            pm.pc = handler_pc;
            pm.sp = pm.sp.saturating_sub(128);
        }
        Ok(InterruptedWaitOutcome {
            return_code: -EINTR,
            remaining_ms: duration_ms - elapsed_ms,
            frame,
        })
    }

    /// `fos-m9w0`: `rt_sigreturn` — restores exact saved `(pc, sp, sigmask)` from `SignalFrame`!
    pub fn sys_rt_sigreturn(&mut self, pid: u64) -> Result<SignalFrame, GraftError> {
        let ppos = self
            .procs
            .as_slice()
            .iter()
            .position(|p| p.pid == pid && p.state == ProcState::Running)
            .ok_or(GraftError::InvalidProcess)?;
        let frame = self.procs.as_slice()[ppos]
            .active_signal_frame
            .ok_or(GraftError::Errno(EINVAL))?;
        if let Some(pm) = self.procs.get_mut(ppos) {
            pm.pc = frame.saved_pc;
            pm.sp = frame.saved_sp;
            pm.sigmask = frame.saved_sigmask;
            pm.active_signal_frame = None;
        }
        Ok(frame)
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
        let OfdKind::ConsoleTty { rows, cols, c_lflag } = ofd.kind else {
            return Err(GraftError::Errno(ENOTTY));
        };
        match req {
            IOCTL_TCGETS => Ok(ConsoleIoctlReply::Termios(ConsoleTermios { c_lflag })),
            IOCTL_TIOCGWINSZ => Ok(ConsoleIoctlReply::Winsize(ConsoleWinsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            })),
            _ => Err(GraftError::Errno(ENOTTY)),
        }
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
        // Every active OFD lock must reference an OFD with `ref_count > 0`!
        for lk in self.locks.as_slice() {
            if !lk.active {
                continue;
            }
            if let GraftLockFamily::OpenFileDescription { ofd_id } = lk.family {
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
        // Every active gap record must carry `-ENOSYS`!
        for g in self.gap_records.as_slice() {
            if g.returned_errno != -ENOSYS {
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

/// Maximum in-memory `memfd` buffer size in the confined Tier 0 zone executor.
const MEMFD_MAX_BYTES: usize = 4096;

/// Default user stack top (16-byte aligned, strictly below `USER_VA_LIMIT`).
pub const DEFAULT_ZONE_STACK_TOP: u64 = 0x0000_7FFF_E000_0000;

/// Default stack size mapped for an executing static ELF64 process (16 KiB = 4 pages).
pub const DEFAULT_ZONE_STACK_PAGES: u64 = 4;

/// Default virtual vDSO page address exposed via `AT_SYSINFO_EHDR`.
pub const DEFAULT_ZONE_VDSO_BASE: u64 = 0x0000_7FFF_E800_0000;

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
    Unmapped { va: u64 },
    ReadProtected { va: u64 },
    WriteProtected { va: u64 },
    ExecProtected { va: u64 },
    UnalignedInstructionFetch { pc: u64 },
    IllegalInstruction { pc: u64, opcode: u32 },
    StepBudgetExhausted { steps: u64 },
    Elf(ElfError),
    Zone(ZoneError),
    Vfs(VfsError),
    Graft(GraftError),
    OutOfMemory,
}

struct MappedPage {
    base_va: u64,
    perm: PagePerm,
    data: FallibleVec<u8>,
}

/// Byte-addressable W^X-enforced user address space accounted under `AllocBudget`.
pub struct UserAddressSpace {
    page_size: u64,
    pages: FallibleVec<MappedPage>,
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
        offset: usize,
        can_read: bool,
        can_write: bool,
    },
    GraftPipeRead {
        graft_fd: i32,
    },
    GraftPipeWrite {
        graft_fd: i32,
    },
    Memfd {
        data: FallibleVec<u8>,
        offset: usize,
    },
}

struct ZoneFdSlot {
    fd: i32,
    open: bool,
    kind: ZoneFdKind,
}

struct ZoneProcIo<'a> {
    pid: u64,
    isa: TargetIsa,
    zone_id_u64: u64,
    zone_root_rights: Rights,
    zone_root_dir_handle: u64,
    zone_root_key: NodeKey,
    uid: u32,
    gid: u32,
    stdin: &'a [u8],
    stdout: FallibleVec<u8>,
    stderr: FallibleVec<u8>,
    fds: FallibleVec<ZoneFdSlot>,
    next_inode_id: u64,
    exited: Option<i32>,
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
        zone_root_dir_handle: u64,
        zone_root_key: NodeKey,
        next_inode_id: u64,
        stdin: &'a [u8],
        budget: &mut AllocBudget,
    ) -> Result<Self, GraftExecFault> {
        let mut fds = FallibleVec::new();
        for (fd, kind) in [
            (0, ZoneFdKind::Stdin { offset: 0 }),
            (1, ZoneFdKind::Stdout),
            (2, ZoneFdKind::Stderr),
        ] {
            fds.try_push(
                ZoneFdSlot {
                    fd,
                    open: true,
                    kind,
                },
                budget,
            )
            .map_err(|_| GraftExecFault::OutOfMemory)?;
        }
        Ok(Self {
            pid,
            isa,
            zone_id_u64,
            zone_root_rights,
            zone_root_dir_handle,
            zone_root_key,
            uid: 1000,
            gid: 1000,
            stdin,
            stdout: FallibleVec::new(),
            stderr: FallibleVec::new(),
            fds,
            next_inode_id,
            exited: None,
            syscalls_executed: 0,
            fsync_calls: 0,
        })
    }

    fn alloc_lowest_fd(&self) -> i32 {
        let mut cand = 0i32;
        loop {
            let used = self
                .fds
                .as_slice()
                .iter()
                .any(|f| f.open && f.fd == cand);
            if !used {
                return cand;
            }
            cand += 1;
        }
    }

    fn find_open_fd_pos(&self, fd: i32) -> Option<usize> {
        self.fds
            .as_slice()
            .iter()
            .position(|f| f.open && f.fd == fd)
    }

    fn close_all(&mut self, vfs: &mut VfsRuntime, graft: &mut GraftTier0Runtime) {
        for i in 0..self.fds.len() {
            if !self.fds.as_slice()[i].open {
                continue;
            }
            if let Some(slot) = self.fds.get_mut(i) {
                slot.open = false;
                match slot.kind {
                    ZoneFdKind::VfsFile { vfs_handle, .. } => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "tearing down all open VFS handles during process exit cleanup"
                        )]
                        let _ = vfs.close_handle(vfs_handle);
                    }
                    ZoneFdKind::GraftPipeRead { graft_fd }
                    | ZoneFdKind::GraftPipeWrite { graft_fd } => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "tearing down all open Graft pipe handles during process exit cleanup"
                        )]
                        let _ = graft.sys_close(self.pid, graft_fd);
                    }
                    _ => {}
                }
            }
        }
    }

    fn rollback_pipe_fds(&self, graft: &mut GraftTier0Runtime, gr: i32, gw: i32) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing uncommitted pipe ends during pipe2 OOM/EFAULT rollback"
        )]
        let _ = graft.sys_close(self.pid, gr);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing uncommitted pipe ends during pipe2 OOM/EFAULT rollback"
        )]
        let _ = graft.sys_close(self.pid, gw);
    }

    fn write_fd_bytes(
        &mut self,
        fd: i32,
        src: &[u8],
        pos_override: Option<usize>,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> i64 {
        let Some(slot_pos) = self.find_open_fd_pos(fd) else {
            return -EBADF;
        };
        let pid = self.pid;
        enum Action {
            Stdout,
            Stderr,
            Vfs {
                vfs_handle: u64,
                offset: usize,
                can_write: bool,
            },
            Pipe {
                graft_fd: i32,
            },
            Memfd,
            Denied(i64),
        }
        let action = match &self.fds.as_slice()[slot_pos].kind {
            ZoneFdKind::Stdin { .. } | ZoneFdKind::GraftPipeRead { .. } => Action::Denied(-EBADF),
            ZoneFdKind::Stdout => {
                if pos_override.is_some() {
                    Action::Denied(-ESPIPE)
                } else {
                    Action::Stdout
                }
            }
            ZoneFdKind::Stderr => {
                if pos_override.is_some() {
                    Action::Denied(-ESPIPE)
                } else {
                    Action::Stderr
                }
            }
            ZoneFdKind::VfsFile {
                vfs_handle,
                offset,
                can_write,
                ..
            } => Action::Vfs {
                vfs_handle: *vfs_handle,
                offset: pos_override.unwrap_or(*offset),
                can_write: *can_write,
            },
            ZoneFdKind::GraftPipeWrite { graft_fd } => {
                if pos_override.is_some() {
                    Action::Denied(-ESPIPE)
                } else {
                    Action::Pipe {
                        graft_fd: *graft_fd,
                    }
                }
            }
            ZoneFdKind::Memfd { .. } => Action::Memfd,
        };
        match action {
            Action::Denied(err) => err,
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
            Action::Vfs {
                vfs_handle,
                offset,
                can_write,
            } => {
                if !can_write {
                    return -EBADF;
                }
                match vfs.write_file(vfs_handle, offset, src) {
                    Ok(n) => {
                        if pos_override.is_none()
                            && let Some(slot) = self.fds.get_mut(slot_pos)
                            && let ZoneFdKind::VfsFile { offset: off, .. } = &mut slot.kind
                        {
                            *off = off.saturating_add(n);
                        }
                        n as i64
                    }
                    Err(VfsError::PermissionDenied) => -EACCES,
                    Err(_) => -EINVAL,
                }
            }
            Action::Pipe { graft_fd } => match graft.pipe_write(pid, graft_fd, src) {
                Ok(n) => n as i64,
                Err(GraftError::Errno(e)) => -e,
                Err(_) => -EINVAL,
            },
            Action::Memfd => {
                if let Some(slot) = self.fds.get_mut(slot_pos)
                    && let ZoneFdKind::Memfd { data, offset } = &mut slot.kind
                {
                    let start = pos_override.unwrap_or(*offset);
                    let Some(end) = start.checked_add(src.len()) else {
                        return -EINVAL;
                    };
                    if end > MEMFD_MAX_BYTES {
                        return -ENOMEM;
                    }
                    while data.len() < end {
                        if data.try_push(0, budget).is_err() {
                            return -ENOMEM;
                        }
                    }
                    for (j, &b) in src.iter().enumerate() {
                        if let Some(dst) = data.get_mut(start + j) {
                            *dst = b;
                        }
                    }
                    if pos_override.is_none() {
                        *offset = end;
                    }
                    src.len() as i64
                } else {
                    -EBADF
                }
            }
        }
    }

    fn read_fd_bytes(
        &mut self,
        fd: i32,
        dst: &mut [u8],
        pos_override: Option<usize>,
        vfs: &VfsRuntime,
        graft: &mut GraftTier0Runtime,
    ) -> i64 {
        let Some(slot_pos) = self.find_open_fd_pos(fd) else {
            return -EBADF;
        };
        let pid = self.pid;
        enum Action {
            Stdin { offset: usize },
            Vfs {
                vfs_handle: u64,
                offset: usize,
                can_read: bool,
            },
            Pipe { graft_fd: i32 },
            Memfd,
            Denied(i64),
        }
        let action = match &self.fds.as_slice()[slot_pos].kind {
            ZoneFdKind::Stdout | ZoneFdKind::Stderr | ZoneFdKind::GraftPipeWrite { .. } => {
                Action::Denied(-EBADF)
            }
            ZoneFdKind::Stdin { offset } => {
                if pos_override.is_some() {
                    Action::Denied(-ESPIPE)
                } else {
                    Action::Stdin { offset: *offset }
                }
            }
            ZoneFdKind::VfsFile {
                vfs_handle,
                offset,
                can_read,
                ..
            } => Action::Vfs {
                vfs_handle: *vfs_handle,
                offset: pos_override.unwrap_or(*offset),
                can_read: *can_read,
            },
            ZoneFdKind::GraftPipeRead { graft_fd } => {
                if pos_override.is_some() {
                    Action::Denied(-ESPIPE)
                } else {
                    Action::Pipe {
                        graft_fd: *graft_fd,
                    }
                }
            }
            ZoneFdKind::Memfd { .. } => Action::Memfd,
        };
        match action {
            Action::Denied(e) => e,
            Action::Stdin { offset } => {
                let avail = self.stdin.len().saturating_sub(offset);
                let n = dst.len().min(avail);
                dst[..n].copy_from_slice(&self.stdin[offset..offset + n]);
                if let Some(slot) = self.fds.get_mut(slot_pos)
                    && let ZoneFdKind::Stdin { offset: off } = &mut slot.kind
                {
                    *off = off.saturating_add(n);
                }
                n as i64
            }
            Action::Vfs {
                vfs_handle,
                offset,
                can_read,
            } => {
                if !can_read {
                    return -EBADF;
                }
                let n = match vfs.read_file(vfs_handle, offset, dst) {
                    Ok(n) => n,
                    Err(VfsError::InvalidNode) => return -EINVAL,
                    Err(VfsError::PermissionDenied | VfsError::LabelDenied) => return -EACCES,
                    Err(_) => return -EBADF,
                };
                if pos_override.is_none()
                    && let Some(slot) = self.fds.get_mut(slot_pos)
                    && let ZoneFdKind::VfsFile { offset: off, .. } = &mut slot.kind
                {
                    *off = off.saturating_add(n);
                }
                n as i64
            }
            Action::Pipe { graft_fd } => match graft.pipe_read(pid, graft_fd, dst) {
                Ok(n) => n as i64,
                Err(GraftError::Errno(e)) => -e,
                Err(_) => -EINVAL,
            },
            Action::Memfd => {
                if let Some(slot) = self.fds.get_mut(slot_pos)
                    && let ZoneFdKind::Memfd { data, offset } = &mut slot.kind
                {
                    let start = pos_override.unwrap_or(*offset);
                    let avail = data.len().saturating_sub(start);
                    let n = dst.len().min(avail);
                    dst[..n].copy_from_slice(&data.as_slice()[start..start + n]);
                    if pos_override.is_none() {
                        *offset = start.saturating_add(n);
                    }
                    n as i64
                } else {
                    -EBADF
                }
            }
        }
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
        let Some(call) = decode_probed_syscall(self.isa, nr) else {
            // Unfiltered unknown syscall -> record gap via GraftTier0Runtime and return -ENOSYS!
            let res = graft
                .dispatch_raw_trap(self.pid, nr, budget)
                .map_err(GraftExecFault::Graft)?;
            return Ok(res);
        };

        match call {
            // Published Linux process-exit ABI (`_exit(2)`, `exit_group(2)`).
            Tier0Call::Exit | Tier0Call::ExitGroup => {
                self.exited = Some((args[0] & 0xFF) as i32);
                Ok(0)
            }

            Tier0Call::Getpid
            | Tier0Call::Getppid
            | Tier0Call::Getuid
            | Tier0Call::Geteuid
            | Tier0Call::Getgid
            | Tier0Call::Getegid => graft
                .dispatch_raw_trap(self.pid, nr, budget)
                .map_err(GraftExecFault::Graft),

            Tier0Call::Uname => {
                // Probed `struct utsname` layout from generated `linux_abi` tables (`fos-zfp6a`).
                const UTSNAME_CAP: usize = if linux_abi::x86_64::layout::utsname::STRIDE
                    >= linux_abi::aarch64::layout::utsname::STRIDE
                {
                    linux_abi::x86_64::layout::utsname::STRIDE
                } else {
                    linux_abi::aarch64::layout::utsname::STRIDE
                };
                let uts_ptr = args[0];
                let (stride, offsets) = match self.isa {
                    TargetIsa::X86_64 => {
                        use linux_abi::x86_64::layout::utsname as u;
                        (
                            u::STRIDE,
                            [
                                u::SYSNAME_OFFSET,
                                u::NODENAME_OFFSET,
                                u::RELEASE_OFFSET,
                                u::VERSION_OFFSET,
                                u::MACHINE_OFFSET,
                                u::DOMAINNAME_OFFSET,
                            ],
                        )
                    }
                    TargetIsa::Aarch64 => {
                        use linux_abi::aarch64::layout::utsname as u;
                        (
                            u::STRIDE,
                            [
                                u::SYSNAME_OFFSET,
                                u::NODENAME_OFFSET,
                                u::RELEASE_OFFSET,
                                u::VERSION_OFFSET,
                                u::MACHINE_OFFSET,
                                u::DOMAINNAME_OFFSET,
                            ],
                        )
                    }
                };
                let field_width = offsets[1] - offsets[0];
                let max_payload = field_width - 1;
                let mut buf = [0u8; UTSNAME_CAP];
                let machine: &[u8] = match self.isa {
                    TargetIsa::X86_64 => b"x86_64",
                    TargetIsa::Aarch64 => b"aarch64",
                };
                let fields: [&[u8]; 6] = [
                    b"Linux",
                    b"frankenos-zone",
                    b"6.12.0-frankenos-graft",
                    b"#1 FrankenOS Graft",
                    machine,
                    b"(none)",
                ];
                for (&start, field) in offsets.iter().zip(fields.iter()) {
                    let n = field.len().min(max_payload);
                    buf[start..start + n].copy_from_slice(&field[..n]);
                }
                if mem.write_bytes(uts_ptr, &buf[..stride]).is_err() {
                    return Ok(-EFAULT);
                }
                Ok(0)
            }

            Tier0Call::Getcwd => {
                let (buf_ptr, size) = (args[0], args[1] as usize);
                let cwd = b"/\0";
                if size < cwd.len() {
                    return Ok(-ERANGE);
                }
                if mem.write_bytes(buf_ptr, cwd).is_err() {
                    return Ok(-EFAULT);
                }
                Ok(cwd.len() as i64)
            }

            Tier0Call::Openat => {
                let (_dirfd, path_ptr, flags) = (args[0] as i64, args[1], args[2]);
                let raw = match mem.read_cstr(path_ptr, 256, budget) {
                    Ok(v) => v,
                    Err(_) => return Ok(-EFAULT),
                };
                let Ok(path_str) = core::str::from_utf8(raw.as_slice()) else {
                    return Ok(-EINVAL);
                };
                // Strip leading `/` for zone-root relative resolution, preserving any `..` escape attempt!
                let rel = path_str.trim_start_matches('/');
                if rel.is_empty() {
                    return Ok(-EINVAL);
                }
                let accmode = flags & O_ACCMODE;
                let want_read = accmode == O_RDONLY || accmode == O_RDWR;
                let want_write = accmode == O_WRONLY || accmode == O_RDWR;
                if !want_read && !want_write {
                    return Ok(-EINVAL);
                }
                let want_creat = (flags & O_CREAT) != 0;
                let want_trunc = (flags & O_TRUNC) != 0;

                let mut req_rights = Rights::NONE;
                if want_read {
                    req_rights = req_rights.union(Rights::READ);
                }
                if want_write {
                    req_rights = req_rights.union(Rights::WRITE);
                }
                // Doctrine C12: a Linux zone NEVER obtains rights outside its zone capability grant!
                if !req_rights.is_subset_of(self.zone_root_rights) {
                    return Ok(-EACCES);
                }

                let node_key = match vfs.resolve_beneath(self.zone_root_dir_handle, rel) {
                    Ok(k) => k,
                    Err(VfsError::EscapeAboveCapability | VfsError::SymlinkEscapeRefused) => {
                        return Ok(-EPERM);
                    }
                    Err(VfsError::NotFound) if want_creat && want_write => {
                        // Create new file strictly beneath `zone_root_dir_handle`!
                        let (parent_key, leaf) = match rel.rsplit_once('/') {
                            Some((p, f)) => {
                                match vfs.resolve_beneath(self.zone_root_dir_handle, p) {
                                    Ok(pk) => (pk, f),
                                    Err(
                                        VfsError::EscapeAboveCapability
                                        | VfsError::SymlinkEscapeRefused,
                                    ) => return Ok(-EPERM),
                                    Err(VfsError::NotFound) => return Ok(-ENOENT),
                                    Err(_) => return Ok(-EINVAL),
                                }
                            }
                            None => (self.zone_root_key, rel),
                        };
                        if vfs.node(parent_key).is_ok_and(|p| p.label_conf != 0) {
                            return Ok(-EACCES);
                        }
                        let ino = self.next_inode_id;
                        self.next_inode_id += 1;
                        match vfs.create_entry(
                            parent_key,
                            leaf,
                            ino,
                            NodeKind::File,
                            None,
                            self.uid,
                            self.gid,
                            0o644,
                            0,
                            budget,
                        ) {
                            Ok(k) => k,
                            Err(VfsError::AlreadyExists) => return Ok(-EEXIST),
                            Err(VfsError::OutOfMemory) => return Ok(-ENOMEM),
                            Err(_) => return Ok(-EINVAL),
                        }
                    }
                    Err(VfsError::NotFound) => return Ok(-ENOENT),
                    Err(VfsError::PermissionDenied | VfsError::LabelDenied) => return Ok(-EACCES),
                    Err(_) => return Ok(-EINVAL),
                };

                if want_write
                    && vfs
                        .node(node_key)
                        .is_ok_and(|n| n.kind == NodeKind::Directory)
                {
                    return Ok(-EISDIR);
                }

                let vfs_handle = match vfs.open_node(
                    self.pid,
                    self.zone_id_u64,
                    node_key,
                    req_rights,
                    0,
                    Some(PosixCred {
                        uid: self.uid,
                        gid: self.gid,
                    }),
                    budget,
                ) {
                    Ok(h) => h,
                    Err(VfsError::PermissionDenied | VfsError::LabelDenied) => return Ok(-EACCES),
                    Err(VfsError::OutOfMemory) => return Ok(-ENOMEM),
                    Err(_) => return Ok(-EINVAL),
                };

                if want_trunc && want_write && vfs.truncate_file(vfs_handle, 0).is_err() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "closing freshly opened VFS handle before returning -EACCES on truncate denial"
                    )]
                    let _ = vfs.close_handle(vfs_handle);
                    return Ok(-EACCES);
                }

                let fd = self.alloc_lowest_fd();
                if self
                    .fds
                    .try_push(
                        ZoneFdSlot {
                            fd,
                            open: true,
                            kind: ZoneFdKind::VfsFile {
                                vfs_handle,
                                node_key,
                                offset: 0,
                                can_read: want_read,
                                can_write: want_write,
                            },
                        },
                        budget,
                    )
                    .is_err()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "closing freshly opened VFS handle before returning -ENOMEM on FD table OOM"
                    )]
                    let _ = vfs.close_handle(vfs_handle);
                    return Ok(-ENOMEM);
                }
                Ok(i64::from(fd))
            }

            Tier0Call::Read | Tier0Call::Pread64 => {
                let fd = args[0] as i32;
                let buf_ptr = args[1];
                let count = (args[2] as usize).min(VFS_FILE_MAX_BYTES);
                let pos_override = if call == Tier0Call::Pread64 {
                    let off = args[3] as i64;
                    if off < 0 {
                        return Ok(-EINVAL);
                    }
                    Some(off as usize)
                } else {
                    None
                };
                if self.find_open_fd_pos(fd).is_none() {
                    return Ok(-EBADF);
                }
                if count > 0 && mem.check_writable(buf_ptr, count).is_err() {
                    return Ok(-EFAULT);
                }
                let mut tmp = [0u8; VFS_FILE_MAX_BYTES];
                let n = self.read_fd_bytes(fd, &mut tmp[..count], pos_override, vfs, graft);
                if n < 0 {
                    return Ok(n);
                }
                if mem.write_bytes(buf_ptr, &tmp[..n as usize]).is_err() {
                    return Ok(-EFAULT);
                }
                Ok(n)
            }

            Tier0Call::Write | Tier0Call::Pwrite64 => {
                let fd = args[0] as i32;
                let buf_ptr = args[1];
                let count = (args[2] as usize).min(VFS_FILE_MAX_BYTES);
                let pos_override = if call == Tier0Call::Pwrite64 {
                    let off = args[3] as i64;
                    if off < 0 {
                        return Ok(-EINVAL);
                    }
                    Some(off as usize)
                } else {
                    None
                };
                let mut tmp = [0u8; VFS_FILE_MAX_BYTES];
                if mem.read_bytes(buf_ptr, &mut tmp[..count]).is_err() {
                    return Ok(-EFAULT);
                }
                Ok(self.write_fd_bytes(fd, &tmp[..count], pos_override, vfs, graft, budget))
            }

            Tier0Call::Readv => {
                let fd = args[0] as i32;
                let iov_ptr = args[1];
                let iovcnt = args[2] as usize;
                if iovcnt > 64 {
                    return Ok(-EINVAL);
                }
                if self.find_open_fd_pos(fd).is_none() {
                    return Ok(-EBADF);
                }
                let (iov_stride, iov_base_off, iov_len_off) = match self.isa {
                    TargetIsa::X86_64 => {
                        use linux_abi::x86_64::layout::iovec as v;
                        (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
                    }
                    TargetIsa::Aarch64 => {
                        use linux_abi::aarch64::layout::iovec as v;
                        (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
                    }
                };
                let mut total = 0i64;
                for i in 0..iovcnt {
                    let Some(entry_va) = iov_ptr.checked_add((i * iov_stride) as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Some(base_va) = entry_va.checked_add(iov_base_off as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Some(len_va) = entry_va.checked_add(iov_len_off as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Ok(base) = mem.read_u64_le(base_va) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Ok(len) = mem.read_u64_le(len_va) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let want = (len as usize).min(VFS_FILE_MAX_BYTES);
                    if want == 0 {
                        continue;
                    }
                    if mem.check_writable(base, want).is_err() {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    }
                    let mut tmp = [0u8; VFS_FILE_MAX_BYTES];
                    let n = self.read_fd_bytes(fd, &mut tmp[..want], None, vfs, graft);
                    if n < 0 {
                        return Ok(if total > 0 { total } else { n });
                    }
                    if mem.write_bytes(base, &tmp[..n as usize]).is_err() {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    }
                    total += n;
                    if (n as u64) < len {
                        break;
                    }
                }
                Ok(total)
            }

            Tier0Call::Writev => {
                let fd = args[0] as i32;
                let iov_ptr = args[1];
                let iovcnt = args[2] as usize;
                if iovcnt > 64 {
                    return Ok(-EINVAL);
                }
                if self.find_open_fd_pos(fd).is_none() {
                    return Ok(-EBADF);
                }
                let (iov_stride, iov_base_off, iov_len_off) = match self.isa {
                    TargetIsa::X86_64 => {
                        use linux_abi::x86_64::layout::iovec as v;
                        (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
                    }
                    TargetIsa::Aarch64 => {
                        use linux_abi::aarch64::layout::iovec as v;
                        (v::STRIDE, v::IOV_BASE_OFFSET, v::IOV_LEN_OFFSET)
                    }
                };
                let mut total = 0i64;
                for i in 0..iovcnt {
                    let Some(entry_va) = iov_ptr.checked_add((i * iov_stride) as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Some(base_va) = entry_va.checked_add(iov_base_off as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Some(len_va) = entry_va.checked_add(iov_len_off as u64) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Ok(base) = mem.read_u64_le(base_va) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let Ok(len) = mem.read_u64_le(len_va) else {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    };
                    let want = (len as usize).min(VFS_FILE_MAX_BYTES);
                    if want == 0 {
                        continue;
                    }
                    let mut tmp = [0u8; VFS_FILE_MAX_BYTES];
                    if mem.read_bytes(base, &mut tmp[..want]).is_err() {
                        return Ok(if total > 0 { total } else { -EFAULT });
                    }
                    let n = self.write_fd_bytes(fd, &tmp[..want], None, vfs, graft, budget);
                    if n < 0 {
                        return Ok(if total > 0 { total } else { n });
                    }
                    total += n;
                    if (n as u64) < len {
                        break;
                    }
                }
                Ok(total)
            }

            Tier0Call::Lseek => {
                let fd = args[0] as i32;
                let delta = args[1] as i64;
                let whence = args[2];
                let Some(pos) = self.find_open_fd_pos(fd) else {
                    return Ok(-EBADF);
                };
                let (cur_off, cur_size) = match &self.fds.as_slice()[pos].kind {
                    ZoneFdKind::VfsFile {
                        node_key, offset, ..
                    } => {
                        let Ok(node) = vfs.node(*node_key) else {
                            return Ok(-EBADF);
                        };
                        (*offset as i64, node.size_bytes as i64)
                    }
                    ZoneFdKind::Memfd { data, offset } => (*offset as i64, data.len() as i64),
                    _ => return Ok(-ESPIPE),
                };
                let Some(new_off) = (match whence {
                    SEEK_SET => Some(delta),
                    SEEK_CUR => cur_off.checked_add(delta),
                    SEEK_END => cur_size.checked_add(delta),
                    _ => None,
                }) else {
                    return Ok(-EINVAL);
                };
                if new_off < 0 {
                    return Ok(-EINVAL);
                }
                if let Some(slot) = self.fds.get_mut(pos) {
                    match &mut slot.kind {
                        ZoneFdKind::VfsFile { offset, .. } | ZoneFdKind::Memfd { offset, .. } => {
                            *offset = new_off as usize;
                        }
                        _ => return Ok(-ESPIPE),
                    }
                }
                Ok(new_off)
            }

            Tier0Call::Ftruncate => {
                let fd = args[0] as i32;
                let new_len = args[1] as i64;
                if new_len < 0 {
                    return Ok(-EINVAL);
                }
                let Some(pos) = self.find_open_fd_pos(fd) else {
                    return Ok(-EBADF);
                };
                let new_size = new_len as usize;
                match &self.fds.as_slice()[pos].kind {
                    ZoneFdKind::VfsFile { vfs_handle, .. } => {
                        let h = *vfs_handle;
                        match vfs.truncate_file(h, new_size) {
                            Ok(()) => Ok(0),
                            Err(VfsError::PermissionDenied) => Ok(-EACCES),
                            Err(_) => Ok(-EINVAL),
                        }
                    }
                    ZoneFdKind::Memfd { .. } => {
                        if new_size > MEMFD_MAX_BYTES {
                            return Ok(-ENOMEM);
                        }
                        if let Some(slot) = self.fds.get_mut(pos)
                            && let ZoneFdKind::Memfd { data, .. } = &mut slot.kind
                        {
                            while data.len() > new_size {
                                let _ = data.pop();
                            }
                            while data.len() < new_size {
                                if data.try_push(0, budget).is_err() {
                                    return Ok(-ENOMEM);
                                }
                            }
                            return Ok(0);
                        }
                        Ok(-EBADF)
                    }
                    _ => Ok(-EINVAL),
                }
            }

            Tier0Call::Fsync | Tier0Call::Fdatasync => {
                let fd = args[0] as i32;
                let Some(pos) = self.find_open_fd_pos(fd) else {
                    return Ok(-EBADF);
                };
                match &self.fds.as_slice()[pos].kind {
                    ZoneFdKind::VfsFile { .. } | ZoneFdKind::Memfd { .. } => {
                        self.fsync_calls += 1;
                        Ok(0)
                    }
                    _ => Ok(-EINVAL),
                }
            }

            Tier0Call::Close => {
                let fd = args[0] as i32;
                let Some(pos) = self.find_open_fd_pos(fd) else {
                    return Ok(-EBADF);
                };
                if let Some(slot) = self.fds.get_mut(pos) {
                    slot.open = false;
                    match slot.kind {
                        ZoneFdKind::VfsFile { vfs_handle, .. } => {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "close(2) retires the FD slot; VfsRuntime::close_handle only fails with InvalidHandle if already closed"
                            )]
                            let _ = vfs.close_handle(vfs_handle);
                        }
                        ZoneFdKind::GraftPipeRead { graft_fd }
                        | ZoneFdKind::GraftPipeWrite { graft_fd } => {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "close(2) retires the FD slot; Graft pipe close only fails if the peer handle was already retired"
                            )]
                            let _ = graft.sys_close(self.pid, graft_fd);
                        }
                        _ => {}
                    }
                }
                Ok(0)
            }

            Tier0Call::Pipe2 => {
                let fds_ptr = args[0];
                let flags = args[1];
                let cloexec = (flags & O_CLOEXEC) != 0;
                let (gr, gw) = match graft.sys_pipe2(self.pid, cloexec, budget) {
                    Ok(pair) => pair,
                    Err(GraftError::OutOfMemory) => return Ok(-ENOMEM),
                    Err(_) => return Ok(-EINVAL),
                };
                let r_fd = self.alloc_lowest_fd();
                if self
                    .fds
                    .try_push(
                        ZoneFdSlot {
                            fd: r_fd,
                            open: true,
                            kind: ZoneFdKind::GraftPipeRead { graft_fd: gr },
                        },
                        budget,
                    )
                    .is_err()
                {
                    self.rollback_pipe_fds(graft, gr, gw);
                    return Ok(-ENOMEM);
                }
                let w_fd = self.alloc_lowest_fd();
                if self
                    .fds
                    .try_push(
                        ZoneFdSlot {
                            fd: w_fd,
                            open: true,
                            kind: ZoneFdKind::GraftPipeWrite { graft_fd: gw },
                        },
                        budget,
                    )
                    .is_err()
                {
                    let _ = self.fds.pop();
                    self.rollback_pipe_fds(graft, gr, gw);
                    return Ok(-ENOMEM);
                }
                const PIPE_PAIR_CAP: usize = if linux_abi::x86_64::layout::pipefd_pair::STRIDE
                    >= linux_abi::aarch64::layout::pipefd_pair::STRIDE
                {
                    linux_abi::x86_64::layout::pipefd_pair::STRIDE
                } else {
                    linux_abi::aarch64::layout::pipefd_pair::STRIDE
                };
                let (pair_stride, read_fd_off, write_fd_off) = match self.isa {
                    TargetIsa::X86_64 => {
                        use linux_abi::x86_64::layout::pipefd_pair as p;
                        (p::STRIDE, p::READ_FD_OFFSET, p::WRITE_FD_OFFSET)
                    }
                    TargetIsa::Aarch64 => {
                        use linux_abi::aarch64::layout::pipefd_pair as p;
                        (p::STRIDE, p::READ_FD_OFFSET, p::WRITE_FD_OFFSET)
                    }
                };
                let fd_width = write_fd_off - read_fd_off;
                let mut pair_bytes = [0u8; PIPE_PAIR_CAP];
                pair_bytes[read_fd_off..read_fd_off + fd_width]
                    .copy_from_slice(&r_fd.to_le_bytes());
                pair_bytes[write_fd_off..write_fd_off + fd_width]
                    .copy_from_slice(&w_fd.to_le_bytes());
                if mem.write_bytes(fds_ptr, &pair_bytes[..pair_stride]).is_err() {
                    let _ = self.fds.pop();
                    let _ = self.fds.pop();
                    self.rollback_pipe_fds(graft, gr, gw);
                    return Ok(-EFAULT);
                }
                Ok(0)
            }

            Tier0Call::MemfdCreate => {
                let name_ptr = args[0];
                if mem.read_cstr(name_ptr, 128, budget).is_err() {
                    return Ok(-EFAULT);
                }
                let fd = self.alloc_lowest_fd();
                if self
                    .fds
                    .try_push(
                        ZoneFdSlot {
                            fd,
                            open: true,
                            kind: ZoneFdKind::Memfd {
                                data: FallibleVec::new(),
                                offset: 0,
                            },
                        },
                        budget,
                    )
                    .is_err()
                {
                    return Ok(-ENOMEM);
                }
                Ok(i64::from(fd))
            }

            _ => graft
                .dispatch_raw_trap(self.pid, nr, budget)
                .map_err(GraftExecFault::Graft),
        }
    }
}

// ============================================================================
// Clean-Room Safe x86_64 Static ELF64 Stepper (`#![no_std]`, `#![forbid(unsafe_code)]`)
// ============================================================================

struct X86Cpu {
    regs: [u64; 16], // 0=rax,1=rcx,2=rdx,3=rbx,4=rsp,5=rbp,6=rsi,7=rdi,8..15=r8..r15
    rip: u64,
    zf: bool,
    sf: bool,
    cf: bool,
    of: bool,
}

enum X86Operand {
    Reg(usize),
    Mem(u64),
}

impl X86Cpu {
    fn new(entry_va: u64, initial_sp: u64) -> Self {
        let mut regs = [0u64; 16];
        regs[4] = initial_sp;
        Self {
            regs,
            rip: entry_va,
            zf: false,
            sf: false,
            cf: false,
            of: false,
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
            let addr = self
                .rip
                .wrapping_add(imm_bytes)
                .wrapping_add(disp as u64);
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
            0x2 => self.cf,                                // JB
            0x3 => !self.cf,                               // JAE
            0x4 => self.zf,                                // JE
            0x5 => !self.zf,                               // JNE
            0x6 => self.cf || self.zf,                     // JBE
            0x7 => !self.cf && !self.zf,                   // JA
            0x8 => self.sf,                                // JS
            0x9 => !self.sf,                               // JNS
            0xC => self.sf != self.of,                     // JL
            0xD => self.sf == self.of,                     // JGE
            0xE => self.zf || (self.sf != self.of),        // JLE
            0xF => !self.zf && (self.sf == self.of),       // JG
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
            0 => Ok((self.set_add_flags(a, b, is_64), true)),    // ADD
            1 => Ok((self.set_logic_flags(a | b, is_64), true)), // OR
            4 => Ok((self.set_logic_flags(a & b, is_64), true)), // AND
            5 => Ok((self.set_sub_flags(a, b, is_64), true)),    // SUB
            6 => Ok((self.set_logic_flags(a ^ b, is_64), true)), // XOR
            7 => Ok((self.set_sub_flags(a, b, is_64), false)),   // CMP
            _ => Err(GraftExecFault::IllegalInstruction { pc, opcode }),
        }
    }

    fn step(
        &mut self,
        mem: &mut UserAddressSpace,
        io: &mut ZoneProcIo<'_>,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftExecFault> {
        let pc_start = self.rip;
        let mut b = self.fetch_u8(mem)?;
        let (mut rex_w, mut rex_r, mut rex_x, mut rex_b) = (false, false, false, false);
        if (0x40..=0x4F).contains(&b) {
            rex_w = (b & 0x08) != 0;
            rex_r = (b & 0x04) != 0;
            rex_x = (b & 0x02) != 0;
            rex_b = (b & 0x01) != 0;
            b = self.fetch_u8(mem)?;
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
            0x89 => {
                let (reg, dst) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let val = self.regs[reg];
                self.write_op(&dst, val, rex_w, mem)
            }
            0x8B => {
                let (reg, src) = self.decode_modrm(mem, rex_r, rex_x, rex_b)?;
                let val = self.read_op(&src, rex_w, mem)?;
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
                        let ret = io.dispatch_syscall(nr, args, mem, vfs, graft, budget)?;
                        self.regs[0] = ret as u64;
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
    n: bool,
    z: bool,
    c: bool,
    v: bool,
}

impl Aarch64Cpu {
    fn new(entry_va: u64, initial_sp: u64) -> Self {
        Self {
            x: [0u64; 31],
            sp: initial_sp,
            pc: entry_va,
            n: false,
            z: false,
            c: false,
            v: false,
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
            0b000 => self.z,                       // EQ / NE
            0b001 => self.c,                       // CS / CC
            0b010 => self.n,                       // MI / PL
            0b011 => self.v,                       // VS / VC
            0b100 => self.c && !self.z,            // HI / LS
            0b101 => self.n == self.v,             // GE / LT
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

    fn step(
        &mut self,
        mem: &mut UserAddressSpace,
        io: &mut ZoneProcIo<'_>,
        vfs: &mut VfsRuntime,
        graft: &mut GraftTier0Runtime,
        budget: &mut AllocBudget,
    ) -> Result<(), GraftExecFault> {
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
        // SVC #0: nr=x8, args=(x0..x5) -> x0
        if insn == 0xD400_0001 {
            let nr = self.x[8];
            let args = [
                self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5],
            ];
            let ret = io.dispatch_syscall(nr, args, mem, vfs, graft, budget)?;
            self.x[0] = ret as u64;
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
            let addr = self
                .read_xn_or_sp(rn)
                .wrapping_add(self.read_xn_or_zr(rm));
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
        };
        let child_grant = ZoneCapGrant {
            object_id: 1,
            rights: zone_root_rights,
            path_hash: 0x0001_0001,
            standing_grant: false,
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
                    mediation_level: 1,
                },
                budget,
            )
            .map_err(GraftExecFault::Zone)?;

        let mut vfs = VfsRuntime::new();
        let mount_id = 10;
        let zone_root_key = vfs
            .mount_zone_root(mount_id, zone_id.0 as u64, budget)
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
            graft: GraftTier0Runtime::new(),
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
                .open_node(
                    0,
                    self.zone_id.0 as u64,
                    cur,
                    Rights::READ,
                    0,
                    None,
                    budget,
                )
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
                            0,
                            0,
                            0o755,
                            0,
                            budget,
                        )
                        .map_err(GraftExecFault::Vfs)?
                }
                Err(e) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "closing transient directory handle while propagating lookup error"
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
        let init_stack = match build_initial_stack(
            &staged,
            DEFAULT_ZONE_STACK_TOP,
            argv,
            envp,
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
                    reason = "settling zone obligation opened earlier in exec_static_elf64 while returning spawn error"
                )]
                let _ = self.zones.settle_obligation(self.zone_id);
                release_staged_elf(staged, &mut self.ledger);
                return Err(GraftExecFault::Graft(e));
            }
        };
        if let Some(ppos) = self.graft.procs.as_slice().iter().position(|p| p.pid == pid)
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
            self.zone_root_dir_handle,
            self.zone_root_key,
            self.next_inode_id,
            stdin_bytes,
            budget,
        ) {
            Ok(io) => io,
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "exiting freshly spawned process while propagating ZoneProcIo initialization error"
                )]
                let _ = self.graft.sys_exit(pid, -1);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "settling zone obligation opened earlier in exec_static_elf64 while propagating ZoneProcIo error"
                )]
                let _ = self.zones.settle_obligation(self.zone_id);
                release_staged_elf(staged, &mut self.ledger);
                return Err(e);
            }
        };

        // 5. Execute real dual-ISA ELF64 instructions bounded by BOTH `max_steps` AND `zone.free_cpu`!
        let effective_max_steps = max_steps.min(zone_free_cpu);
        let mut steps = 0u64;
        let mut fault: Option<GraftExecFault> = None;
        match isa {
            TargetIsa::X86_64 => {
                let mut cpu = X86Cpu::new(entry_va, init_stack.initial_sp);
                while io.exited.is_none() {
                    if steps >= effective_max_steps {
                        fault = Some(GraftExecFault::StepBudgetExhausted { steps });
                        break;
                    }
                    steps += 1;
                    if let Err(f) = cpu.step(&mut mem, &mut io, &mut self.vfs, &mut self.graft, budget)
                    {
                        fault = Some(f);
                        break;
                    }
                }
            }
            TargetIsa::Aarch64 => {
                let mut cpu = Aarch64Cpu::new(entry_va, init_stack.initial_sp);
                while io.exited.is_none() {
                    if steps >= effective_max_steps {
                        fault = Some(GraftExecFault::StepBudgetExhausted { steps });
                        break;
                    }
                    steps += 1;
                    if let Err(f) = cpu.step(&mut mem, &mut io, &mut self.vfs, &mut self.graft, budget)
                    {
                        fault = Some(f);
                        break;
                    }
                }
            }
        }

        // 6. Mandatory zero-leak retirement on BOTH exit AND fault!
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
pub fn verify_generated_abi_dispatch_both_isas() {
    fn syscall_nr(isa: TargetIsa, target: Tier0Call) -> u64 {
        for nr in 0..512u64 {
            if decode_probed_syscall(isa, nr) == Some(target) {
                return nr;
            }
        }
        panic!("missing syscall number for {isa:?} {target:?}");
    }
    let mut budget = AllocBudget::unlimited();
    let rw = PagePerm {
        read: true,
        write: true,
        exec: false,
    };
    for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
        // fos-sa9y: verify generated census lookup, Tier 4 refusal disposition, argument decoder, and §14.2 reqs.
        let bpf_nr = syscall_nr(isa, Tier0Call::Bpf);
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

        let mut exec = GraftZoneExec::try_new_confined_zone(
                Rights::READ,
                50,
                10_000,
                &mut budget,
            )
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
                exec.zone_root_dir_handle,
                exec.zone_root_key,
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
                    syscall_nr(isa, Tier0Call::Uname),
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
                    syscall_nr(isa, Tier0Call::Openat),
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
                    syscall_nr(isa, Tier0Call::Openat),
                    [0, path_va, O_WRONLY | O_CREAT | O_CLOEXEC, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("openat wr");
            assert_eq!(denied, -EACCES);
            // Regression: invalid O_ACCMODE == 3 must be rejected with -EINVAL.
            let bad_mode = io
                .dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Openat),
                    [0, path_va, O_ACCMODE | O_CLOEXEC, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("openat bad accmode");
            assert_eq!(bad_mode, -EINVAL);

            // 3. Pipe2 + Writev + Readv: verify generated pipefd_pair and iovec layouts.
            let pipe_va = page_va + 0x500;
            let prc = io
                .dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Pipe2),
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
            let r_fd = mem
                .read_u32_le(pipe_va + read_fd_off as u64)
                .expect("r_fd") as i32;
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
                    syscall_nr(isa, Tier0Call::Writev),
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
                    syscall_nr(isa, Tier0Call::Read),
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
                    syscall_nr(isa, Tier0Call::Readv),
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
                    syscall_nr(isa, Tier0Call::Close),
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
                    syscall_nr(isa, Tier0Call::Write),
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
                    syscall_nr(isa, Tier0Call::Writev),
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
                    syscall_nr(isa, Tier0Call::MemfdCreate),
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
                    syscall_nr(isa, Tier0Call::Writev),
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
                    syscall_nr(isa, Tier0Call::Lseek),
                    [mfd as u64, i64::MAX as u64, SEEK_CUR, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("lseek overflow");
            assert_eq!(seek_ov, -EINVAL);

            // Rewind to 0 and test Writev with iov0.len = 300 (> VFS_FILE_MAX_BYTES = 256) + iov1 = "FOS":
            // MUST return 256 and stop without splicing iov1 at offset 256!
            assert_eq!(
                io.dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Lseek),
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
            let cw_n = io
                .dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Writev),
                    [mfd as u64, iov_cap_w, 2, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("capped writev");
            assert_eq!(cw_n, VFS_FILE_MAX_BYTES as i64);
            // Append 4 more bytes so memfd has 260 bytes, rewind to 0, then Readv with iov0.len=300
            // + iov1=4B sentinel: MUST return 256 and leave iov1 sentinel completely untouched!
            let extra_w = io
                .dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Write),
                    [mfd as u64, s2_va, 4, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("append 4");
            assert_eq!(extra_w, 4);
            assert_eq!(
                io.dispatch_syscall(
                    syscall_nr(isa, Tier0Call::Lseek),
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
                    syscall_nr(isa, Tier0Call::Readv),
                    [mfd as u64, iov_cap_r, 2, 0, 0, 0],
                    &mut mem,
                    &mut exec.vfs,
                    &mut exec.graft,
                    &mut budget,
                )
                .expect("capped readv");
            assert_eq!(cr_n, VFS_FILE_MAX_BYTES as i64);
            let mut sent_after = [0u8; 4];
            mem.read_bytes(sent_dst_va, &mut sent_after)
                .expect("read sentinel");
            assert_eq!(&sent_after, b"KEEP");

            io.close_all(&mut exec.vfs, &mut exec.graft);
            let _surviving = exec.graft.sys_exit(pid, 0).expect("exit parity test pid");
            let _closed = exec.close(&mut budget).expect("close");
        }
}
