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

use crate::elf_loader::TargetIsa;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Published POSIX / System V errno constants (positive magnitudes; syscalls return `-errno`).
pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const EINTR: i64 = 4;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EINVAL: i64 = 22;
pub const ENOTTY: i64 = 25;
pub const ENOSYS: i64 = 38;

/// Published POSIX poll/epoll readiness bits.
pub const POLLIN: u32 = 0x0001;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;

/// Published TTY ioctl request identifiers (System V / POSIX termios).
pub const IOCTL_TCGETS: u64 = 0x5401;
pub const IOCTL_TIOCGWINSZ: u64 = 0x5413;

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

/// Clean-room probed Tier 0 syscall set from `registries/linux_abi.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier0Call {
    Read,
    Write,
    Close,
    Lseek,
    Pread64,
    Pwrite64,
    Readv,
    Writev,
    Getpid,
    Getppid,
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Uname,
    Getcwd,
    Fsync,
    Fdatasync,
    Ftruncate,
    Openat,
    Pipe2,
    MemfdCreate,
}

/// Map `(TargetIsa, syscall_nr)` strictly per `registries/linux_abi.toml` (clean-room §32.7).
pub fn decode_probed_syscall(isa: TargetIsa, nr: u64) -> Option<Tier0Call> {
    match (isa, nr) {
        (TargetIsa::X86_64, 0) | (TargetIsa::Aarch64, 63) => Some(Tier0Call::Read),
        (TargetIsa::X86_64, 1) | (TargetIsa::Aarch64, 64) => Some(Tier0Call::Write),
        (TargetIsa::X86_64, 3) | (TargetIsa::Aarch64, 57) => Some(Tier0Call::Close),
        (TargetIsa::X86_64, 8) | (TargetIsa::Aarch64, 62) => Some(Tier0Call::Lseek),
        (TargetIsa::X86_64, 17) | (TargetIsa::Aarch64, 67) => Some(Tier0Call::Pread64),
        (TargetIsa::X86_64, 18) | (TargetIsa::Aarch64, 68) => Some(Tier0Call::Pwrite64),
        (TargetIsa::X86_64, 19) | (TargetIsa::Aarch64, 65) => Some(Tier0Call::Readv),
        (TargetIsa::X86_64, 20) | (TargetIsa::Aarch64, 66) => Some(Tier0Call::Writev),
        (TargetIsa::X86_64, 39) | (TargetIsa::Aarch64, 172) => Some(Tier0Call::Getpid),
        (TargetIsa::X86_64, 63) | (TargetIsa::Aarch64, 160) => Some(Tier0Call::Uname),
        (TargetIsa::X86_64, 74) | (TargetIsa::Aarch64, 82) => Some(Tier0Call::Fsync),
        (TargetIsa::X86_64, 75) | (TargetIsa::Aarch64, 83) => Some(Tier0Call::Fdatasync),
        (TargetIsa::X86_64, 77) | (TargetIsa::Aarch64, 46) => Some(Tier0Call::Ftruncate),
        (TargetIsa::X86_64, 79) | (TargetIsa::Aarch64, 17) => Some(Tier0Call::Getcwd),
        (TargetIsa::X86_64, 102) | (TargetIsa::Aarch64, 174) => Some(Tier0Call::Getuid),
        (TargetIsa::X86_64, 104) | (TargetIsa::Aarch64, 176) => Some(Tier0Call::Getgid),
        (TargetIsa::X86_64, 107) | (TargetIsa::Aarch64, 175) => Some(Tier0Call::Geteuid),
        (TargetIsa::X86_64, 108) | (TargetIsa::Aarch64, 177) => Some(Tier0Call::Getegid),
        (TargetIsa::X86_64, 110) | (TargetIsa::Aarch64, 173) => Some(Tier0Call::Getppid),
        (TargetIsa::X86_64, 257) | (TargetIsa::Aarch64, 56) => Some(Tier0Call::Openat),
        (TargetIsa::X86_64, 293) | (TargetIsa::Aarch64, 59) => Some(Tier0Call::Pipe2),
        (TargetIsa::X86_64, 319) | (TargetIsa::Aarch64, 279) => Some(Tier0Call::MemfdCreate),
        _ => None,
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
            Some(_) => Ok(0),
            None => {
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
        let _ = self.process(pid)?;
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
        let _ = self.process(pid)?;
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
        let _ = self.process(pid)?;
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
        let _ = self.process(pid)?;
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
        let slot = self.find_open_fd(src_pid, src_fd)?;
        let _ = self.process(dst_pid)?;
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
                let _ = self.sys_exit(child_pid, -1);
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
            let _ = self.sys_close(pid, fd);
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
            let _ = self.sys_close(pid, fd);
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
