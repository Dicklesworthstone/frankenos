//! What a Linux zone finds under `/proc`, `/sys` and `/dev` (`fos-9xdjs.2`,
//! plan §14.11, Appendix B.4). One resolver says what a path names, and one
//! generator writes what is there, for `open`, `stat`, `readlink` and a
//! listing alike.
//!
//! Every answer comes from the instance's own processes and from what Frame
//! says about the machine, so none can name another zone. Names and syntax
//! are those of Linux, as `docs/spec/graft.md` records them. A value that
//! nothing here counts is zero, or its line is left out. Beside the files are
//! the controls of the same appendix: `ioctl`, `PR_SET_NAME` and the like.

use fos_frame_api::trap::{ArmProcessor, Machine, Processor, X86Processor};
use fos_nucleus_region::graft_tier0::console::Console;
use fos_nucleus_region::memfs_pipe::{MemfsError, MemfsRuntime, MountBacking};
use linux_abi::common::ioctl::{FIOCLEX, FIONBIO, FIONCLEX, FIONREAD};
use linux_abi::common::seal::F_SEAL_SEAL;

use super::*;

/// The longest name of a process, as `prctl(2)` has it, without its zero byte.
const COMM: usize = 15;
/// Clock ticks a second in the times of `stat`: what `AT_CLKTCK` says on
/// every Linux of these two ISAs.
const TICK: u64 = 1_000_000_000 / 100;
/// The inodes of this tree. No file of the volume has one, nor has a memory
/// device.
const ZONE_INO: u32 = 1 << 30;
/// Who owns what belongs to a process. Everything else here is root's.
const OWNER: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Dir {
    Root,
    Dev,
    Shm,
    Etc,
    Proc,
    ProcSys,
    Kernel,
    Sys,
    Devices,
    System,
    Cpu,
    /// `/proc/<pid>`, and `/proc/<pid>/task/<tid>`, which has no `task`.
    Process,
    Fds,
    Tasks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Text {
    OsRelease,
    CpuInfo,
    MemInfo,
    Release,
    Online,
    Present,
    Possible,
    Maps,
    Auxv,
    Cmdline,
    Stat,
    Status,
    Comm,
    // What this kernel says about the caller, and Linux has no name for.
    Witness,
    Warden,
    Labels,
    Atlas,
    Mcp,
    Session,
    /// `/etc/hosts`: the names that the zone's programs know without asking.
    Hosts,
    /// `/etc/resolv.conf`: who the zone's programs ask for the address of a name.
    Resolver,
}

impl Text {
    /// Whether it reads like a file on a disk: what it holds, and its size,
    /// are those of the moment it was opened.
    const fn is_snapshot(self) -> bool {
        use Text::*;
        matches!(
            self,
            OsRelease | Witness | Warden | Labels | Atlas | Mcp | Session | Hosts | Resolver
        )
    }

    const fn mode(self) -> u16 {
        match self {
            Self::Auxv => 0o100_400,
            Self::Comm => 0o100_644,
            _ => 0o100_444,
        }
    }

    /// Where `SEEK_END` counts from, or nothing if Linux cannot say.
    pub(super) const fn end(self) -> Option<usize> {
        match self {
            Self::Online | Self::Present | Self::Possible => Some(4096),
            Self::Auxv | Self::Cmdline | Self::Release => Some(0),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Link {
    /// `/proc/self` and `/proc/thread-self`.
    Own,
    OwnThread,
    Exe,
    /// `/dev/fd`.
    OwnFds,
    /// `/dev/stdin` and the two others.
    Std(u8),
    /// What a process has open under a number.
    Fd(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Node {
    Dir(Dir),
    Text(Text),
    Link(Link),
    /// One of the memory devices, by its minor number.
    Memory(u8),
    Console,
    Tty,
    Mcp,
    /// On the volume, where the caller goes on.
    Volume,
}

/// What a path names in this tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Found {
    pub(super) node: Node,
    /// The process it is about, or zero.
    pid: u64,
    /// The thread whose directory contains this path, or zero above `task`.
    tid: u64,
}

/// Why a path leads nowhere here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Why {
    /// Rules of Landlock keep this process from what another one has there
    /// ([`Found::is_open_to`]).
    Forbidden,
    /// It would not on Linux either: the process, the descriptor or the
    /// directory on the way is not there.
    Absent,
    /// Linux may well have it, and this kernel does not.
    Unlisted,
    /// It is no part of what Graft provides.
    Outside,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Missing {
    pub(super) errno: i64,
    pub(super) why: Why,
    /// The directory that lacks it.
    dir: Dir,
    /// Whether that is only the last name of the path, so that a file could be
    /// made there.
    pub(super) is_last: bool,
}

impl Missing {
    const ABSENT: Self = Self {
        errno: -LINUX_ENOENT,
        why: Why::Absent,
        dir: Dir::Process,
        is_last: false,
    };
    const FORBIDDEN: Self = Self {
        errno: -LINUX_EACCES,
        why: Why::Forbidden,
        ..Self::ABSENT
    };

    /// Why no file is made there, if [`Self::is_last`].
    pub(super) const fn when_created(self) -> i64 {
        match self.dir {
            // What came with the boot image cannot change.
            Dir::Root | Dir::Etc => -LINUX_EROFS,
            Dir::Dev | Dir::Sys | Dir::Devices | Dir::System | Dir::Cpu => -LINUX_EACCES,
            _ => self.errno,
        }
    }
}

type Entry = (&'static str, Node);

const fn entries(dir: Dir) -> &'static [Entry] {
    use Node::{Link as L, Text as T};
    match dir {
        Dir::Root => &[
            ("data", Node::Volume),
            ("dev", Node::Dir(Dir::Dev)),
            ("etc", Node::Dir(Dir::Etc)),
            ("proc", Node::Dir(Dir::Proc)),
            ("sys", Node::Dir(Dir::Sys)),
        ],
        Dir::Dev => &[
            ("null", Node::Memory(NULL_MINOR)),
            ("zero", Node::Memory(ZERO_MINOR)),
            ("full", Node::Memory(FULL_MINOR)),
            ("random", Node::Memory(RANDOM_MINOR)),
            ("urandom", Node::Memory(URANDOM_MINOR)),
            ("console", Node::Console),
            ("tty", Node::Tty),
            ("fd", L(Link::OwnFds)),
            ("stdin", L(Link::Std(0))),
            ("stdout", L(Link::Std(1))),
            ("stderr", L(Link::Std(2))),
            ("shm", Node::Dir(Dir::Shm)),
            ("mcp", Node::Mcp),
        ],
        Dir::Etc => &[
            ("hosts", T(Text::Hosts)),
            ("os-release", T(Text::OsRelease)),
            ("resolv.conf", T(Text::Resolver)),
        ],
        Dir::Proc => &[
            ("self", L(Link::Own)),
            ("thread-self", L(Link::OwnThread)),
            ("cpuinfo", T(Text::CpuInfo)),
            ("meminfo", T(Text::MemInfo)),
            ("sys", Node::Dir(Dir::ProcSys)),
        ],
        Dir::ProcSys => &[("kernel", Node::Dir(Dir::Kernel))],
        Dir::Kernel => &[("osrelease", T(Text::Release))],
        Dir::Sys => &[("devices", Node::Dir(Dir::Devices))],
        Dir::Devices => &[("system", Node::Dir(Dir::System))],
        Dir::System => &[("cpu", Node::Dir(Dir::Cpu))],
        Dir::Cpu => &[
            ("online", T(Text::Online)),
            ("possible", T(Text::Possible)),
            ("present", T(Text::Present)),
        ],
        Dir::Process => &[
            ("task", Node::Dir(Dir::Tasks)),
            ("fd", Node::Dir(Dir::Fds)),
            ("exe", L(Link::Exe)),
            ("auxv", T(Text::Auxv)),
            ("status", T(Text::Status)),
            ("comm", T(Text::Comm)),
            ("cmdline", T(Text::Cmdline)),
            ("stat", T(Text::Stat)),
            ("maps", T(Text::Maps)),
            ("witness", T(Text::Witness)),
            ("warden", T(Text::Warden)),
            ("labels", T(Text::Labels)),
            ("atlas", T(Text::Atlas)),
            ("mcp", T(Text::Mcp)),
            ("session", T(Text::Session)),
        ],
        // The processes and what they have open are not written down here.
        Dir::Shm | Dir::Fds | Dir::Tasks => &[],
    }
}

/// The path of what is always there, without the slash it starts with.
const fn path_of(dir: Dir) -> &'static str {
    match dir {
        Dir::Root | Dir::Process => "",
        Dir::Dev => "dev",
        Dir::Shm => "dev/shm",
        Dir::Etc => "etc",
        Dir::Proc => "proc",
        Dir::ProcSys => "proc/sys",
        Dir::Kernel => "proc/sys/kernel",
        Dir::Sys => "sys",
        Dir::Devices => "sys/devices",
        Dir::System => "sys/devices/system",
        Dir::Cpu => "sys/devices/system/cpu",
        Dir::Fds => "fd",
        Dir::Tasks => "task",
    }
}

/// The number that `part` is, as Linux writes numbers in names.
fn number(part: &str) -> Option<u64> {
    let plain = part == "0" || !part.starts_with(['0', '+']);
    part.parse::<u32>().ok().filter(|_| plain).map(u64::from)
}

impl Found {
    pub(super) const CONSOLE: Self = Self::zone(Node::Console);
    pub(super) const MCP: Self = Self::zone(Node::Mcp);

    const fn zone(node: Node) -> Self {
        Self {
            node,
            pid: 0,
            tid: 0,
        }
    }

    pub(super) const fn memory(minor: u8) -> Self {
        Self::zone(Node::Memory(minor))
    }

    const fn of(pid: u64, node: Node) -> Self {
        Self { node, pid, tid: 0 }
    }

    const fn subject(self) -> u64 {
        if self.tid == 0 { self.pid } else { self.tid }
    }

    fn expired(self, proc: &LinuxProcState) -> bool {
        self.pid != 0 && proc.thread_view(self.pid, self.subject()).is_none()
    }

    const fn at(self, node: Node) -> Self {
        Self { node, ..self }
    }

    /// What it names once every link to a place in this tree is followed. The
    /// ones left are those to a program and to an open file.
    pub(super) fn follow(self, proc: &LinuxProcState) -> Self {
        let own = |node| Self::of(proc.task.pid, node);
        match self.node {
            Node::Link(Link::Own) => own(Node::Dir(Dir::Process)),
            Node::Link(Link::OwnThread) => Self {
                tid: proc.task.settings.thread.tid(proc.task.pid),
                ..own(Node::Dir(Dir::Process))
            },
            Node::Link(Link::OwnFds) => own(Node::Dir(Dir::Fds)),
            Node::Link(Link::Std(fd)) => own(Node::Link(Link::Fd(fd))),
            _ => self,
        }
    }

    /// Whether the running process may learn what its process has open, what it
    /// runs and where its memory is. No rule of Landlock may bind the one that
    /// asks and not the other: a program does not get out of its rules through
    /// one that has fewer (`landlock(7)`).
    fn is_open_to(self, proc: &LinuxProcState) -> bool {
        let of = proc.task_of(self.pid);
        of.is_none_or(|of| proc.task.binds.layers & !of.binds.layers == 0)
    }

    /// Whether a path of the running process may go on here. That a link is
    /// there is for everybody to see, but not where it leads.
    fn lets_through(self, proc: &LinuxProcState) -> bool {
        !self.is_link() || self.is_open_to(proc)
    }

    pub(super) const fn is_link(self) -> bool {
        matches!(self.node, Node::Link(_))
    }

    pub(super) const fn is_dir(self) -> bool {
        matches!(self.node, Node::Dir(_))
    }

    /// Whether it reads like a file on a disk that nobody may write.
    pub(super) const fn is_snapshot(self) -> bool {
        matches!(self.node, Node::Text(text) if text.is_snapshot())
    }

    /// Where `SEEK_END` counts from once it holds `len` bytes, or nothing if
    /// Linux cannot say.
    pub(super) const fn end(self, len: usize) -> Option<usize> {
        match self.node {
            Node::Text(text) if !text.is_snapshot() => text.end(),
            _ => Some(len),
        }
    }

    /// The open file behind a link to one, as an index into
    /// [`LinuxProcState::fds`].
    fn open_file(self, proc: &LinuxProcState) -> Option<usize> {
        let Node::Link(Link::Fd(fd)) = self.node else {
            return None;
        };
        let task = proc.task_of(self.pid)?;
        task.descriptors.file(usize::from(fd))
    }

    /// [`Self::write_path`] as text in `out`.
    pub(super) fn path(self, out: &mut [u8; BOOT_MAX_NORM_PATH]) -> &str {
        let mut path = BoundedSlice::new(out);
        self.write_path(&mut path);
        let len = path.len;
        core::str::from_utf8(&out[..len]).unwrap_or("")
    }

    /// Its own path, with no link on the way and without the first slash:
    /// what `readlink` says of a descriptor for it, and what a sandbox sees.
    fn write_path(self, out: &mut BoundedSlice<'_>) {
        if self.pid != 0 {
            out.push_bytes(b"proc/");
            out.push_u64(self.pid);
            if self.tid != 0 {
                out.push_bytes(b"/task/");
                out.push_u64(self.tid);
            }
        }
        let mut join = |name: &str| {
            if !name.is_empty() {
                if out.len != 0 {
                    out.push_bytes(b"/");
                }
                out.push_bytes(name.as_bytes());
            }
        };
        match self.node {
            Node::Dir(dir) => join(path_of(dir)),
            Node::Link(Link::Fd(fd)) => {
                join(path_of(Dir::Fds));
                out.push_bytes(b"/");
                out.push_u64(u64::from(fd));
            }
            node => {
                const HOMES: [Dir; 6] = [
                    Dir::Process,
                    Dir::Dev,
                    Dir::Etc,
                    Dir::Proc,
                    Dir::Kernel,
                    Dir::Cpu,
                ];
                for home in HOMES {
                    let mut names = entries(home).iter();
                    if let Some((name, _)) = names.find(|entry| entry.1 == node) {
                        join(path_of(home));
                        join(name);
                        return;
                    }
                }
            }
        }
    }

    const fn ino(self) -> u32 {
        let code = match self.node {
            Node::Dir(dir) => 0x100 | dir as u32,
            Node::Text(text) => 0x200 | text as u32,
            Node::Link(Link::Own) => 0x300,
            Node::Link(Link::OwnThread) => 0x301,
            Node::Link(Link::Exe) => 0x302,
            Node::Link(Link::OwnFds) => 0x303,
            Node::Link(Link::Std(fd)) => 0x380 | fd as u32,
            Node::Link(Link::Fd(fd)) => 0x400 | fd as u32,
            Node::Memory(minor) => return MEMORY_INO | minor as u32,
            Node::Console => 0x500,
            Node::Tty => 0x501,
            Node::Mcp => 0x502,
            Node::Volume => return EXT4_ROOT_INO,
        };
        let thread = if self.tid != 0 { 0x800 } else { 0 };
        let id = match self.subject() {
            0 => 0,
            subject => ((subject - 1) % 0x3_FFFF) as u32 + 1,
        };
        ZONE_INO | id << 12 | thread | code
    }
}

/// The major and the minor number of the device behind the inode `ino`, or
/// zeros: the memory devices have major 1, the two terminals 5.
pub(super) const fn device_of(ino: u32) -> (u32, u32) {
    const CONSOLE: u32 = Found::CONSOLE.ino();
    const TTY: u32 = Found::zone(Node::Tty).ino();
    match ino {
        CONSOLE => (5, 1),
        TTY => (5, 0),
        _ if ino & MEMORY_INO != 0 => (1, ino & 0xFF),
        _ => (0, 0),
    }
}

/// The user and group that own the inode `ino`. A terminal belongs to its
/// user, as after a login.
pub(super) const fn owner_of(ino: u32) -> u32 {
    let of_nobody = ino & ZONE_INO != 0 && (ino & !ZONE_INO) >> 12 == 0;
    if ino & MEMORY_INO != 0 || of_nobody && ino != Found::CONSOLE.ino() {
        0
    } else {
        OWNER
    }
}

/// How a process is doing, by the letter and the word Linux has for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Running,
    Sleeping,
    /// It waits until a child has started a program or ended (`vfork`).
    Vfork,
    Zombie,
}

impl State {
    const fn text(self) -> &'static [u8] {
        match self {
            Self::Running => b"R (running)",
            Self::Sleeping => b"S (sleeping)",
            Self::Vfork => b"D (disk sleep)",
            Self::Zombie => b"Z (zombie)",
        }
    }

    const fn waiting(wake: &LinuxWake) -> Self {
        match wake {
            LinuxWake::Return(_) | LinuxWake::Tick | LinuxWake::NoMemory => Self::Running,
            LinuxWake::Files(..) | LinuxWake::Child(..) | LinuxWake::Lock(..) => Self::Sleeping,
            LinuxWake::Vfork { .. } => Self::Vfork,
        }
    }
}

impl LinuxProcState {
    /// The process `pid`, unless it has ended.
    fn task_of(&self, pid: u64) -> Option<&LinuxTask> {
        let parked = self.parked.iter().map(|parked| &parked.task);
        core::iter::once(&self.task)
            .chain(parked)
            .find(|task| task.pid == pid)
    }

    fn state_of(&self, pid: u64) -> Option<State> {
        if self.task.pid == pid {
            return Some(State::Running);
        }
        if let Some(parked) = self.parked.iter().find(|parked| parked.task.pid == pid) {
            return Some(State::waiting(&parked.wake));
        }
        let mut ended = self.ended.iter();
        ended.any(|ended| ended.pid == pid).then_some(State::Zombie)
    }

    /// Name and mask of the caller or a suspended peer. The process's
    /// pending set belongs to the whole group, even on a peer's status line.
    fn thread_view(&self, pid: u64, tid: u64) -> Option<ThreadView<'_>> {
        let shown = self.shown.of(pid)?;
        let group = self.state_of(pid)?;
        let task = self.task_of(pid);
        let shared = task.map_or(0, |task| task.signals.shown()[1]);
        let (state, peer, pending) =
            if let Some(running) = task.filter(|t| t.settings.thread.tid(pid) == tid) {
                (group, running.peer.as_ref(), running.signals.shown())
            } else if let Some(other) = self
                .siblings
                .iter()
                .find(|s| s.pid == pid && s.thread.tid(pid) == tid)
            {
                (
                    State::waiting(&other.wake),
                    other.peer.as_ref(),
                    other.signals.shown(),
                )
            } else if tid == pid {
                // The leader can exit before its last peer. Its entry survives
                // until the group is reaped, without another runnable task.
                (State::Zombie, None, [0; 3])
            } else {
                return None;
            };
        let (comm, started) = if tid == pid {
            (&shown.comm, shown.started)
        } else {
            let peer = peer?;
            (&peer.comm, peer.started)
        };
        Some(ThreadView {
            comm,
            started,
            state,
            signals: [pending[0], shared, pending[2]],
        })
    }

    /// At most LOADED_SPARES live contexts and a departed leader.
    fn threads(&self, pid: u64) -> ([u64; LOADED_SPARES + 1], usize) {
        let mut ids = [0; LOADED_SPARES + 1];
        ids[0] = pid;
        let mut count = 1;
        let active = self.task_of(pid).map(|t| t.settings.thread.tid(pid));
        let others = self
            .siblings
            .iter()
            .filter(|s| s.pid == pid)
            .map(|s| s.thread.tid(pid));
        for tid in active.into_iter().chain(others).filter(|&tid| tid != pid) {
            let at = ids[..count].partition_point(|&other| other < tid);
            ids.copy_within(at..count, at + 1);
            ids[at] = tid;
            count += 1;
        }
        (ids, count)
    }

    fn calling_name(&self) -> Option<&Name> {
        match &self.task.peer {
            Some(peer) => Some(&peer.comm),
            None => self.shown.of(self.task.pid).map(|shown| &shown.comm),
        }
    }

    pub(super) fn new_peer(&self) -> Result<Peer, &'static str> {
        let comm = *self.calling_name().ok_or("reason=loaded_process")?;
        Ok(Peer {
            comm,
            started: self.now,
        })
    }

    /// Only a member of the same process may write a thread's comm.
    fn rename_thread(&mut self, tid: u64, name: Name) -> Result<(), i64> {
        let pid = self.task.pid;
        let comm = if tid == pid {
            &mut self.shown.of_mut(pid).ok_or(-LINUX_ESRCH)?.comm
        } else {
            let peer = if self.task.settings.thread.tid(pid) == tid {
                self.task.peer.as_mut()
            } else {
                self.siblings
                    .iter_mut()
                    .find(|other| other.pid == pid && other.thread.tid(pid) == tid)
                    .and_then(|other| other.peer.as_mut())
            };
            &mut peer.ok_or(-LINUX_ESRCH)?.comm
        };
        *comm = name;
        Ok(())
    }

    /// Every process of the instance by its number, the lowest first, and how
    /// many there are.
    pub(super) fn processes(&self) -> ([u64; MAX_CHILDREN], usize) {
        let mut pids = [0; MAX_CHILDREN];
        let parked = self.parked.iter().map(|parked| parked.task.pid);
        let ended = self.ended.iter().map(|ended| ended.pid);
        let all = core::iter::once(self.task.pid).chain(parked).chain(ended);
        let mut count = 0;
        // Each goes to its place at once: the library's sort calls itself, and
        // a stack of the kernel has no room for that.
        for pid in all.take(MAX_CHILDREN) {
            let at = pids[..count].partition_point(|&before| before < pid);
            pids.copy_within(at..count, at + 1);
            pids[at] = pid;
            count += 1;
        }
        (pids, count)
    }
}

/// What `norm` names, the text of a [`GuestPath`]. A link at its end is not
/// followed; one on the way is.
pub(super) fn find(proc: &LinuxProcState, norm: &str) -> Result<Found, Missing> {
    let mut at = Found::zone(Node::Dir(Dir::Root));
    let mut parts = norm.split('/').filter(|part| !part.is_empty()).peekable();
    while let Some(part) = parts.next() {
        let is_last = parts.peek().is_none();
        let absent = Missing {
            is_last,
            ..Missing::ABSENT
        };
        at = at.follow(proc);
        if !at.lets_through(proc) {
            return Err(Missing::FORBIDDEN);
        }
        let Node::Dir(dir) = at.node else {
            // A directory behind a descriptor needs more than its name (G2).
            let file = at.open_file(proc).and_then(|file| proc.fds[file].as_ref());
            let (errno, why) = match (at.node, file) {
                (_, Some(LinuxFd::Dir { .. })) => (-LINUX_ENOENT, Why::Unlisted),
                (Node::Link(Link::Fd(_)), None) => (-LINUX_ENOENT, Why::Absent),
                _ => (-LINUX_ENOTDIR, Why::Absent),
            };
            return Err(Missing {
                errno,
                why,
                ..Missing::ABSENT
            });
        };
        at = match (dir, number(part)) {
            (Dir::Proc, Some(pid)) if proc.state_of(pid).is_some() => {
                Found::of(pid, Node::Dir(Dir::Process))
            }
            (Dir::Tasks, Some(tid)) if proc.thread_view(at.pid, tid).is_some() => Found {
                tid,
                ..Found::of(at.pid, Node::Dir(Dir::Process))
            },
            (Dir::Fds, Some(fd)) => {
                let fd = u8::try_from(fd).map_err(|_| absent)?;
                let link = at.at(Node::Link(Link::Fd(fd)));
                link.open_file(proc).ok_or(absent)?;
                link
            }
            (Dir::Proc | Dir::Tasks, Some(_)) => return Err(absent),
            _ => {
                let mut names = entries(dir).iter();
                let entry = names.find(|entry| entry.0 == part);
                let entry = entry.filter(|entry| is_there(proc, at, entry.1));
                let Some(&(_, node)) = entry else {
                    let why = match dir {
                        Dir::Root | Dir::Etc => Why::Outside,
                        Dir::Fds | Dir::Tasks | Dir::Shm => Why::Absent,
                        _ => Why::Unlisted,
                    };
                    return Err(Missing {
                        errno: -LINUX_ENOENT,
                        why,
                        dir,
                        is_last,
                    });
                };
                at.at(node)
            }
        };
        if at.node == Node::Volume {
            return Ok(at);
        }
    }
    Ok(at)
}

/// Whether the directory `at` has `node`: a thread has no threads, and what
/// this kernel says about a process it says to that one alone.
fn is_there(proc: &LinuxProcState, at: Found, node: Node) -> bool {
    match node {
        Node::Dir(Dir::Tasks) => at.tid == 0,
        Node::Text(text) if at.pid != 0 && text.is_snapshot() => {
            at.pid == proc.task.pid && at.tid == 0
        }
        _ => true,
    }
}

/// How many bytes `found` holds, if it has a size as a file on a disk has.
pub(super) fn snapshot_len<I: LoadedIo>(
    proc: &LinuxProcState,
    services: Option<&mut I>,
    found: Found,
    budget: &mut AllocBudget,
) -> Result<u32, i64> {
    match found.node {
        Node::Text(text) if text.is_snapshot() => {
            snapshot(proc, services, text, budget).map(|text| text.len() as u32)
        }
        _ => Ok(0),
    }
}

/// The status of `found` itself: of a link, not of what it leads to. `len` is
/// its [`snapshot_len`].
#[inline(never)]
pub(super) fn stat(proc: &LinuxProcState, found: Found, len: u32) -> Result<Ext4Stat, i64> {
    let (mode, size) = match found.node {
        Node::Dir(dir) => match dir {
            Dir::Root | Dir::Dev | Dir::Etc => (0o40755, 4096),
            Dir::Shm => (0o41777, 40),
            Dir::Devices | Dir::System | Dir::Cpu => (0o40755, 0),
            Dir::Fds => {
                let task = proc.task_of(found.pid);
                let open = task.map_or(0, |task| task.descriptors.open().count());
                (0o40500, open as u32)
            }
            _ => (0o40555, 0),
        },
        Node::Text(text) if text.is_snapshot() => (text.mode(), len),
        Node::Text(text) => (text.mode(), text.end().unwrap_or(0) as u32),
        Node::Link(Link::Fd(_)) => {
            let file = found.open_file(proc).ok_or(-LINUX_ENOENT)?;
            let file_and = |bits: u16| 0o120_000 | bits;
            let kept = u64::from(proc.kept[file]);
            let mode = match kept & LINUX_O_ACCMODE {
                _ if kept & LINUX_O_PATH != 0 => file_and(0),
                0 => file_and(0o500),
                LINUX_O_WRONLY => file_and(0o300),
                _ => file_and(0o700),
            };
            (mode, 64)
        }
        Node::Link(Link::OwnFds) => (0o120_777, 13),
        Node::Link(Link::Std(_)) => (0o120_777, 15),
        Node::Link(_) => (0o120_777, 0),
        Node::Memory(minor) => return Ok(memory_stat(minor)),
        Node::Console => (0o20620, 0),
        Node::Tty | Node::Mcp => (0o20666, 0),
        Node::Volume => return Err(-LINUX_ENOENT),
    };
    let blocks_512 = match found.node {
        Node::Dir(Dir::Root | Dir::Dev | Dir::Etc) => 8,
        Node::Text(text) if text.is_snapshot() => size.div_ceil(SECTOR as u32),
        _ => 0,
    };
    Ok(Ext4Stat {
        nlink: if matches!(found.node, Node::Dir(_)) {
            2
        } else {
            1
        },
        size,
        blocks_512,
        ..Ext4Stat::off_disk(found.ino(), mode)
    })
}

/// Whether the caller, who owns its processes and is not root, may do what
/// `wanted` says with what has the status `stat`: the bits of one class.
pub(super) fn permits(stat: &Ext4Stat, wanted: u16) -> bool {
    let class = if is_own(stat) { 6 } else { 0 };
    stat.mode >> class & wanted == wanted
}

/// Whether what has the status `stat` belongs to that user.
pub(super) const fn is_own(stat: &Ext4Stat) -> bool {
    owner_of(stat.ino) == OWNER
}

/// What a listing of the directory `found` holds, as records of a block on
/// the disk.
#[inline(never)]
pub(super) fn records(
    proc: &LinuxProcState,
    found: Found,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, i64> {
    let Node::Dir(dir) = found.node else {
        return Err(-LINUX_ENOTDIR);
    };
    // Leave room for all names even at the maximum component length, FD count,
    // or full process table.
    let size = if matches!(dir, Dir::Shm | Dir::Fds | Dir::Proc) {
        EXT4_BLOCK_BYTES
    } else {
        1024
    };
    let mut records = alloc_zeroed_buf(size, budget).ok_or(-LINUX_ENOMEM)?;
    ext4_put_u16(&mut records, 4, size as u16);
    // A process that is gone has nothing in its directories.
    if found.expired(proc) {
        return Ok(records);
    }
    let kind = |node: Node| match node {
        Node::Dir(_) | Node::Volume => EXT4_FT_DIR,
        Node::Text(_) => EXT4_FT_REG_FILE,
        Node::Link(_) => EXT4_FT_SYMLINK,
        Node::Memory(_) | Node::Console | Node::Tty | Node::Mcp => EXT4_FT_CHRDEV,
    };
    let mut add = |name: &[u8], at: Found| {
        ext4_append_dir_entry_typed(&mut records, at.ino(), kind(at.node), name)
            .map_err(linux_map_ext4_err)
    };
    let above = match dir {
        Dir::Process if found.tid != 0 => Found::of(found.pid, Node::Dir(Dir::Tasks)),
        Dir::Fds | Dir::Tasks => found.at(Node::Dir(Dir::Process)),
        Dir::Process | Dir::ProcSys => Found::zone(Node::Dir(Dir::Proc)),
        Dir::Shm => Found::zone(Node::Dir(Dir::Dev)),
        Dir::Kernel => Found::zone(Node::Dir(Dir::ProcSys)),
        Dir::Devices => Found::zone(Node::Dir(Dir::Sys)),
        Dir::System => Found::zone(Node::Dir(Dir::Devices)),
        Dir::Cpu => Found::zone(Node::Dir(Dir::System)),
        Dir::Root | Dir::Dev | Dir::Etc | Dir::Proc | Dir::Sys => Found::zone(Node::Dir(Dir::Root)),
    };
    add(b".", found)?;
    add(b"..", above)?;
    for &(name, node) in entries(dir) {
        if is_there(proc, found, node) {
            add(name.as_bytes(), found.at(node))?;
        }
    }
    let mut numbered = |number: u64, at: Found| {
        let mut name = [0; 20];
        let mut name = BoundedSlice::new(&mut name);
        name.push_u64(number);
        add(name.as_slice(), at)
    };
    match dir {
        Dir::Proc => {
            let (pids, count) = proc.processes();
            for &pid in &pids[..count] {
                numbered(pid, Found::of(pid, Node::Dir(Dir::Process)))?;
            }
        }
        Dir::Tasks => {
            let process = found.at(Node::Dir(Dir::Process));
            let (tids, count) = proc.threads(found.pid);
            for &tid in &tids[..count] {
                numbered(tid, Found { tid, ..process })?;
            }
        }
        Dir::Fds => {
            let task = proc.task_of(found.pid);
            for fd in task.into_iter().flat_map(|task| task.descriptors.open()) {
                numbered(fd as u64, found.at(Node::Link(Link::Fd(fd as u8))))?;
            }
        }
        Dir::Shm => {
            for (name, id) in proc.shm.files.names(Shm::MOUNT) {
                ext4_append_dir_entry_typed(
                    &mut records,
                    Shm::ino(id)?,
                    EXT4_FT_REG_FILE,
                    name.as_bytes(),
                )
                .map_err(linux_map_ext4_err)?;
            }
        }
        _ => {}
    }
    Ok(records)
}

/// The path and the inode of the file that `pid` runs. An ended process has
/// no program, and one from the boot image has no file.
fn exe_of(proc: &LinuxProcState, pid: u64) -> Option<(&str, u32)> {
    let shown = proc.shown.of(pid).filter(|_| proc.task_of(pid).is_some())?;
    let path = core::str::from_utf8(shown.exe()).ok()?;
    (!path.is_empty()).then_some((path, shown.exe_ino))
}

/// Whether the path of the file that `pid` runs still names that file.
fn exe_is_there<I: LoadedIo>(proc: &LinuxProcState, services: Option<&mut I>, pid: u64) -> bool {
    let Some((path, ino)) = exe_of(proc, pid) else {
        return false;
    };
    let rel = path.strip_prefix("data/").unwrap_or(path);
    if let Some(Some(file)) = proc.file_named(rel).map(|at| proc.files[at].as_ref()) {
        return file.stat.ino == ino;
    }
    let stat = services.map(|services| services.ext4_stat(rel));
    matches!(stat, Some(Ok(stat)) if stat.ino == ino)
}

/// Where a path leads.
pub(super) enum Place<'a> {
    Zone(Found),
    /// To a regular memory file, including one with no current opening.
    Shm(u64),
    /// To the volume, by the path from the root.
    Volume(&'a str),
    /// To what a process has open, an index into [`LinuxProcState::fds`].
    Open(usize),
}

/// Where `norm` leads, the text of a [`GuestPath`]. A link at its end counts
/// as itself unless the caller `follows` it.
pub(super) fn locate<'a, I: LoadedIo>(
    proc: &LinuxProcState,
    services: Option<&mut I>,
    norm: &'a str,
    follows: bool,
    named: &'a mut [u8; BOOT_MAX_NORM_PATH],
) -> Result<Place<'a>, Missing> {
    if let Some(name) = norm.strip_prefix("dev/shm/")
        && !name.contains('/')
    {
        return proc
            .shm
            .files
            .lookup_file(Shm::MOUNT, name)
            .map(|file| Place::Shm(file.id))
            .map_err(|e| Missing {
                errno: Shm::error(e),
                why: Why::Absent,
                dir: Dir::Shm,
                is_last: true,
            });
    }
    let mut found = find(proc, norm)?;
    if follows {
        found = found.follow(proc);
        if !found.lets_through(proc) {
            return Err(Missing::FORBIDDEN);
        }
    }
    match found.node {
        Node::Volume => Ok(Place::Volume(norm)),
        Node::Link(Link::Fd(_)) if follows => {
            let file = found.open_file(proc);
            file.map(Place::Open).ok_or(Missing::ABSENT)
        }
        // Another file may have its name by now, and is not what it runs.
        Node::Link(Link::Exe) if follows => {
            let (path, _) = exe_of(proc, found.pid)
                .filter(|_| exe_is_there(proc, services, found.pid))
                .ok_or(Missing::ABSENT)?;
            let out = named.get_mut(..path.len()).ok_or(Missing::ABSENT)?;
            out.copy_from_slice(path.as_bytes());
            let path = core::str::from_utf8(out);
            path.map(Place::Volume).map_err(|_| Missing::ABSENT)
        }
        _ => Ok(Place::Zone(found)),
    }
}

/// Where the link at `norm` leads if that is not for its text to say: to what a process has
/// open, or to the file that one runs. `None` for a link whose text is a path to follow.
pub(super) fn leads<'a, I: LoadedIo>(
    proc: &LinuxProcState,
    services: Option<&mut I>,
    norm: &'a str,
    named: &'a mut [u8; BOOT_MAX_NORM_PATH],
) -> Result<Option<Place<'a>>, Missing> {
    let found = find(proc, norm)?;
    if !matches!(found.node, Node::Link(Link::Fd(_) | Link::Exe)) {
        return Ok(None);
    }
    locate(proc, services, norm, true, named).map(Some)
}

/// What `readlink` says of `found`.
fn link<I: LoadedIo>(
    proc: &LinuxProcState,
    services: Option<&mut I>,
    found: Found,
    out: &mut BoundedSlice<'_>,
) -> Result<(), i64> {
    let pid = proc.task.pid;
    match found.node {
        Node::Link(Link::Own) => out.push_u64(pid),
        Node::Link(Link::OwnThread) => {
            out.push_u64(pid);
            out.push_bytes(b"/task/");
            out.push_u64(proc.task.settings.thread.tid(pid));
        }
        Node::Link(Link::OwnFds) => out.push_bytes(b"/proc/self/fd"),
        Node::Link(Link::Std(fd)) => {
            out.push_bytes(b"/proc/self/fd/");
            out.push_u64(u64::from(fd));
        }
        Node::Link(Link::Exe) => {
            let (path, _) = exe_of(proc, found.pid).ok_or(-LINUX_ENOENT)?;
            out.push_bytes(b"/");
            out.push_bytes(path.as_bytes());
            if !exe_is_there(proc, services, found.pid) {
                out.push_bytes(b" (deleted)");
            }
        }
        Node::Link(Link::Fd(_)) => {
            let file = found.open_file(proc).ok_or(-LINUX_ENOENT)?;
            open_name(proc, file, out)?;
        }
        _ => return Err(-LINUX_EINVAL),
    }
    Ok(())
}

/// What `/proc/<pid>/fd` says before and after the name that `memfd_create` was given.
const LABEL: &[u8] = b"/memfd:";
const DELETED: &[u8] = b" (deleted)";

/// The longest text of a link that is not on the volume. A path has less room.
pub(super) const LONGEST_LINK: usize = LABEL.len() + file_calls::MAX_NAMELESS + DELETED.len();
const _: () = assert!(LONGEST_LINK >= 1 + BOOT_MAX_NORM_PATH + DELETED.len());

/// What an open file is called in `/proc/<pid>/fd`.
fn open_name(proc: &LinuxProcState, file: usize, out: &mut BoundedSlice<'_>) -> Result<(), i64> {
    let entry = proc.fds.get(file).and_then(Option::as_ref);
    let numbered = |out: &mut BoundedSlice<'_>, kind: &[u8]| {
        let ino = linux_stat_of_fd(proc, file as u64).map_or(0, |stat| stat.ino);
        out.push_bytes(kind);
        out.push_bytes(b":[");
        out.push_u64(u64::from(ino));
        out.push_bytes(b"]");
    };
    let mut path = [0; BOOT_MAX_NORM_PATH];
    match entry.ok_or(-LINUX_ENOENT)? {
        LinuxFd::Memory { minor, .. } => {
            out.push_bytes(b"/");
            out.push_bytes(Found::memory(*minor).path(&mut path).as_bytes());
        }
        LinuxFd::ConsoleIn | LinuxFd::Console => out.push_bytes(b"/dev/console"),
        LinuxFd::McpDevice { .. } => out.push_bytes(b"/dev/mcp"),
        LinuxFd::Zone { found, .. } => {
            out.push_bytes(b"/");
            out.push_bytes(found.path(&mut path).as_bytes());
        }
        LinuxFd::Dir { dir, .. } => {
            out.push_bytes(b"/");
            out.push_bytes(dir.path.as_slice());
            if dir.gone > 0 {
                out.push_bytes(b" (deleted)");
            }
        }
        LinuxFd::Shm { id, path: None, .. } => {
            out.push_bytes(LABEL);
            out.push_bytes(proc.shm.files.file_label(*id).map_err(Shm::error)?);
            out.push_bytes(DELETED);
        }
        LinuxFd::Shm {
            path: Some(path),
            removed,
            ..
        } => {
            out.push_bytes(b"/");
            out.push_bytes(path.as_slice());
            if *removed {
                out.push_bytes(b" (deleted)");
            }
        }
        LinuxFd::Ext4 { file, .. } | LinuxFd::Fifo { file, .. } => {
            let file = proc.files.get(*file).and_then(Option::as_ref);
            let name = file.map_or("", OpenFile::name);
            out.push_bytes(b"/data/");
            out.push_bytes(name.as_bytes());
            if name.is_empty() {
                out.push_bytes(b" (deleted)");
            }
        }
        LinuxFd::PipeRead(_) | LinuxFd::PipeWrite(_) => numbered(out, b"pipe"),
        LinuxFd::Local(_)
        | LinuxFd::UnixSocket { .. }
        | LinuxFd::TcpSocket { .. }
        | LinuxFd::UdpSocket { .. } => numbered(out, b"socket"),
        LinuxFd::Made(Made::Counter(_)) => out.push_bytes(b"anon_inode:[eventfd]"),
        LinuxFd::Made(Made::Timer(_)) => out.push_bytes(b"anon_inode:[timerfd]"),
        LinuxFd::Made(Made::Set) => out.push_bytes(b"anon_inode:[eventpoll]"),
        LinuxFd::LandlockRuleset(_) => out.push_bytes(b"anon_inode:[landlock-ruleset]"),
    }
    Ok(())
}

/// One part of a program's file and the pages it fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Segment {
    start: u64,
    end: u64,
    /// The end of the pages that hold bytes of the file. The rest are zero.
    filled: u64,
    /// Where in the file `start` is.
    offset: u64,
    /// Whether it came to be executed.
    is_code: bool,
}

/// What the layout of a program says about it for as long as it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Program {
    segments: [Option<Segment>; LOADED_SPANS],
    /// The bytes from its file that it runs, and those that it may write.
    code: (u64, u64),
    data: (u64, u64),
    stack: u64,
    args: (u64, u64),
    env: (u64, u64),
    auxv: Vec<u8>,
}

impl Program {
    /// Read it off a program that is composed and not yet started.
    #[inline(never)]
    pub(super) fn of(
        composed: &ComposedProgram<'_>,
        budget: &mut AllocBudget,
    ) -> Result<Self, &'static str> {
        const STACK: &str = "reason=loaded_stack";
        let image = &composed.image;
        let mut program = Self {
            stack: image.sp,
            ..Self::default()
        };
        let spans = image.spans.iter().zip(&composed.pieces);
        for (slot, (span, piece)) in program.segments.iter_mut().zip(spans) {
            let (Some(span), &Some((start, from, to))) = (span, piece) else {
                continue;
            };
            let bytes = to.saturating_sub(from) as u64;
            *slot = Some(Segment {
                start,
                end: span.end(),
                filled: start + bytes.next_multiple_of(PAGE as u64),
                offset: from as u64,
                is_code: span.access == PageAccess::ReadExecute,
            });
            let range = match span.access {
                PageAccess::ReadExecute => &mut program.code,
                PageAccess::ReadWrite => &mut program.data,
                _ => continue,
            };
            if range.1 == 0 {
                range.0 = start;
            }
            *range = (range.0.min(start), range.1.max(start + bytes));
        }
        // The words from the stack pointer on: how many arguments there are,
        // their addresses, zero, those of the environment, zero, the vector.
        let word = |at: usize| {
            let bytes = composed.stack.get(8 * at..8 * at + 8);
            let bytes = bytes.and_then(|bytes| bytes.try_into().ok());
            bytes.map(u64::from_le_bytes).ok_or(STACK)
        };
        let end_of = |at: u64| {
            let from = at.checked_sub(image.sp).ok_or(STACK)? as usize;
            let text = composed.stack.get(from..).ok_or(STACK)?;
            let len = text.iter().position(|&byte| byte == 0).ok_or(STACK)?;
            Ok::<_, &'static str>(at + len as u64 + 1)
        };
        let mut at = 1;
        let mut strings = |none: u64| {
            let (mut first, mut last) = (None, None);
            loop {
                let string = word(at)?;
                at += 1;
                if string == 0 {
                    break;
                }
                first = first.or(Some(string));
                last = Some(string);
            }
            let end = last.map_or(Ok(none), end_of)?;
            Ok::<_, &'static str>((first.unwrap_or(none), end))
        };
        program.args = strings(0)?;
        program.env = strings(program.args.1)?;
        let vector = at;
        while word(at)? != 0 {
            at += 2;
        }
        let vector = composed.stack.get(8 * vector..8 * (at + 2)).ok_or(STACK)?;
        let auxv = linux_copy_vec(vector, budget);
        program.auxv = auxv.map_err(|_| "reason=loaded_memory")?;
        Ok(program)
    }

    fn copy(&self, budget: &mut AllocBudget) -> Result<Self, i64> {
        Ok(Self {
            auxv: linux_copy_vec(&self.auxv, budget)?,
            ..*self
        })
    }
}

/// The name of a process. Linux keeps what fits, up to the first zero byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Name {
    bytes: [u8; COMM],
    len: u8,
}

impl Name {
    fn new(name: &[u8]) -> Self {
        let name = name.split(|&byte| byte == 0).next().unwrap_or(&[]);
        let len = name.len().min(COMM);
        let mut bytes = [0; COMM];
        bytes[..len].copy_from_slice(&name[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }

    /// That of a program which was started as `path`.
    pub(super) fn of_path(path: &str) -> Self {
        let name = path.rsplit_once('/').map(|(_, name)| name);
        Self::new(name.unwrap_or(path).as_bytes())
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Only a nonleader carries these with its own saved registers.
#[derive(Clone, Copy)]
pub(super) struct Peer {
    comm: Name,
    started: u64,
}

struct ThreadView<'a> {
    comm: &'a Name,
    started: u64,
    state: State,
    signals: [u64; 3],
}

/// What this tree shows of a process that nothing else in the kernel keeps.
struct Shown {
    pid: u64,
    comm: Name,
    /// The path of its program's file without the first slash, or nothing if
    /// that came with the boot image.
    exe: [u8; BOOT_MAX_NORM_PATH],
    exe_len: u8,
    exe_ino: u32,
    /// The clock when it started, in nanoseconds.
    started: u64,
    program: Program,
}

impl Shown {
    fn exe(&self) -> &[u8] {
        &self.exe[..usize::from(self.exe_len)]
    }

    fn runs(&mut self, comm: Name, (path, ino): (&str, u32), program: Program) {
        let len = path.len().min(BOOT_MAX_NORM_PATH);
        self.exe[..len].copy_from_slice(&path.as_bytes()[..len]);
        (self.exe_len, self.exe_ino) = (len as u8, ino);
        (self.comm, self.program) = (comm, program);
    }
}

/// What is shown of every process of the instance, those that ended and were
/// not waited for included.
#[derive(Default)]
pub(super) struct ShownAll(Vec<Shown>);

impl ShownAll {
    /// The first process, which starts `now` and runs `program` from `file`: a
    /// path and an inode, or no path if it came with the boot image.
    pub(super) fn first(
        (pid, now): (u64, u64),
        file: (&str, u32),
        program: Program,
        budget: &mut AllocBudget,
    ) -> Result<Self, &'static str> {
        const MEMORY: &str = "reason=loaded_memory";
        let mut all = Self::default();
        budget.charge().map_err(|_| MEMORY)?;
        all.0.try_reserve(1).map_err(|_| MEMORY)?;
        all.0.push(Shown {
            pid,
            comm: Name::default(),
            exe: [0; BOOT_MAX_NORM_PATH],
            exe_len: 0,
            exe_ino: 0,
            started: now,
            program: Program::default(),
        });
        let called = if file.0.is_empty() {
            LOADED_NAME
        } else {
            file.0
        };
        all.exec(pid, Name::of_path(called), file, program);
        Ok(all)
    }

    fn of(&self, pid: u64) -> Option<&Shown> {
        self.0.iter().find(|shown| shown.pid == pid)
    }

    fn of_mut(&mut self, pid: u64) -> Option<&mut Shown> {
        self.0.iter_mut().find(|shown| shown.pid == pid)
    }

    /// Get ready what a child of `pid` will show, and forget every process
    /// that is not `there` any more. No process has the number zero, so nobody
    /// sees the child before [`Self::fork`].
    pub(super) fn reserve(&mut self, pid: u64, there: &[u64], budget: &mut AllocBudget) -> bool {
        self.0.retain(|shown| there.contains(&shown.pid));
        let Some(own) = self.of(pid) else {
            return false;
        };
        let Ok(program) = own.program.copy(budget) else {
            return false;
        };
        let child = Shown {
            pid: 0,
            program,
            ..*own
        };
        if budget.charge().is_err() || self.0.try_reserve(1).is_err() {
            return false;
        }
        self.0.push(child);
        true
    }

    /// The child made ready is `child`, and starts `now`.
    pub(super) fn fork(&mut self, child: u64, now: u64, caller: Option<Peer>) {
        if let Some(shown) = self.of_mut(0) {
            (shown.pid, shown.started) = (child, now);
            if let Some(peer) = caller {
                shown.comm = peer.comm;
            }
        }
    }

    /// Whether the page at `at` is of the code that `pid` started with.
    pub(super) fn is_code(&self, pid: u64, at: u64) -> bool {
        self.of(pid).is_some_and(|shown| {
            let mut segments = shown.program.segments.iter().flatten();
            segments.any(|own| own.is_code && (own.start..own.end).contains(&at))
        })
    }

    /// `pid` runs another program from now on (`execve`).
    pub(super) fn exec(&mut self, pid: u64, comm: Name, file: (&str, u32), program: Program) {
        if let Some(shown) = self.of_mut(pid) {
            shown.runs(comm, file, program);
        }
    }
}

/// A text that grows while it is written. Each growth is charged. If one
/// fails, the text ends in an error and nobody sees the part that fitted.
struct Lines<'b> {
    text: Vec<u8>,
    budget: &'b mut AllocBudget,
    full: bool,
}

impl<'b> Lines<'b> {
    fn new(budget: &'b mut AllocBudget) -> Self {
        Self {
            text: Vec::new(),
            budget,
            full: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        const STEP: usize = 512;
        if !self.full && self.text.capacity() - self.text.len() < bytes.len() {
            let more = bytes.len().max(self.text.len()).max(STEP);
            self.full = self.budget.charge().is_err() || self.text.try_reserve(more).is_err();
        }
        if !self.full {
            self.text.extend_from_slice(bytes);
        }
        self
    }

    /// `value` in `base`, at least `width` places wide with `fill` in front.
    fn number(&mut self, mut value: u64, base: u64, width: usize, fill: u8) -> &mut Self {
        let mut digits = [fill; 24];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b"0123456789abcdef"[(value % base) as usize];
            value /= base;
            if value == 0 {
                break;
            }
        }
        let from = at.min(digits.len().saturating_sub(width));
        self.put(&digits[from..])
    }

    fn dec(&mut self, value: u64) -> &mut Self {
        self.number(value, 10, 1, b' ')
    }

    fn hex(&mut self, value: u64, width: usize) -> &mut Self {
        self.number(value, 16, width, b'0')
    }

    /// Each value with a blank in front.
    fn each(&mut self, values: &[u64]) -> &mut Self {
        for &value in values {
            self.put(b" ").dec(value);
        }
        self
    }

    /// A line of `status`: a name and one number.
    fn field(&mut self, name: &[u8], value: u64) -> &mut Self {
        self.put(name).put(b":\t").dec(value).put(b"\n")
    }

    /// A line of `status` with an amount of memory.
    fn pages(&mut self, name: &[u8], pages: u64) -> &mut Self {
        self.put(name).put(b":\t");
        self.number(pages * (PAGE as u64 / 1024), 10, 8, b' ');
        self.put(b" kB\n")
    }

    /// A line of `status` with a set of signals or capabilities.
    fn set(&mut self, name: &[u8], bits: u64) -> &mut Self {
        self.put(name).put(b":\t").hex(bits, 16).put(b"\n")
    }

    fn end(self) -> Result<Vec<u8>, i64> {
        if self.full {
            Err(-LINUX_ENOMEM)
        } else {
            Ok(self.text)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backing {
    Anonymous,
    Heap,
    Stack,
    /// The program's file, from this byte on.
    File(u64),
}

/// Neighbouring pages that are one line of `maps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Area {
    start: u64,
    end: u64,
    perms: [u8; 4],
    backing: Backing,
}

/// The memory of `task` from its lowest address up. The window starts at
/// `base`.
fn areas(task: &LinuxTask, program: &Program, base: u64, mut each: impl FnMut(Area)) {
    let mut last: Option<Area> = None;
    for page in 0..LOADED_WINDOW {
        let at = base + (page * PAGE) as u64;
        let mut segments = program.segments.iter().flatten();
        let segment = segments.find(|part| (part.start..part.end).contains(&at));
        let handed_out = task.mmap_used[page / 64] & 1 << (page % 64) != 0;
        let perms = match task.image.access(at) {
            Some(PageAccess::ReadWrite) => *b"rw-p",
            Some(PageAccess::ReadExecute) => *b"r-xp",
            Some(_) => *b"r--p",
            // It has the page and took every access away (`PROT_NONE`).
            None if handed_out => *b"---p",
            None => {
                if let Some(area) = last.take() {
                    each(area);
                }
                continue;
            }
        };
        let backing = match segment {
            Some(part) if at < part.filled => Backing::File(part.offset + (at - part.start)),
            Some(_) => Backing::Anonymous,
            None if at >= task.image.stack => Backing::Stack,
            None if (task.heap.start..task.heap.now).contains(&at) => Backing::Heap,
            None => Backing::Anonymous,
        };
        if let Some(area) = &mut last {
            let goes_on = match (area.backing, backing) {
                (Backing::File(from), Backing::File(here)) => from + (at - area.start) == here,
                (before, here) => before == here,
            };
            if goes_on && area.end == at && area.perms == perms {
                area.end += PAGE as u64;
                continue;
            }
        }
        let area = Area {
            start: at,
            end: at + PAGE as u64,
            perms,
            backing,
        };
        if let Some(done) = last.replace(area) {
            each(done);
        }
    }
    if let Some(area) = last {
        each(area);
    }
}

/// How many pages a process has, by what `stat` and `status` tell apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pages {
    all: u64,
    /// Those it can read. Each has memory behind it from the start.
    resident: u64,
    /// Those it can write, without its stack.
    data: u64,
    stack: u64,
    /// Those it can run, and those of them from its own file.
    runs: u64,
    code: u64,
}

impl Pages {
    fn of(task: &LinuxTask, program: &Program, base: u64) -> Self {
        let mut pages = Self::default();
        areas(task, program, base, |area| {
            let count = (area.end - area.start) / PAGE as u64;
            pages.all += count;
            match (&area.perms, area.backing) {
                (b"---p", _) => return,
                (_, Backing::Stack) => pages.stack += count,
                (b"rw-p", _) => pages.data += count,
                (b"r-xp", _) => pages.runs += count,
                _ => {}
            }
            pages.resident += count;
        });
        let (start, end) = program.code;
        let page = PAGE as u64;
        pages.code = (end.next_multiple_of(page) - start / page * page) / page;
        pages.code = pages.code.min(pages.runs);
        pages
    }
}

/// Everything `stat` and `status` say about one process.
struct About<'a> {
    pid: u64,
    tgid: u64,
    threads: u64,
    ppid: u64,
    /// The first process leads the one group and the one session.
    group: u64,
    state: State,
    comm: &'a [u8],
    started: u64,
    /// Those that wait for its thread, are blocked, ignored and caught, and those that wait
    /// for itself.
    signals: [u64; 5],
    exit: u32,
    /// How many processors it may run on.
    cpus: u16,
    /// What only a process has that has not ended.
    live: Option<Live<'a>>,
}

struct Live<'a> {
    program: &'a Program,
    pages: Pages,
    brk: u64,
    umask: u16,
    no_new_privs: bool,
    filters: u32,
}

impl<'a> About<'a> {
    fn of(proc: &'a LinuxProcState, found: Found) -> Result<Self, i64> {
        let pid = found.pid;
        let subject = proc.thread_view(pid, found.subject()).ok_or(-LINUX_ESRCH)?;
        let shown = proc.shown.of(pid).ok_or(-LINUX_ESRCH)?;
        let task = proc.task_of(pid);
        let ended = proc.ended.iter().find(|ended| ended.pid == pid);
        let [ignored, caught] = proc.signals.shown(pid);
        let [thread, process, blocked] = subject.signals;
        Ok(Self {
            pid: found.subject(),
            tgid: pid,
            threads: proc.threads(pid).1 as u64,
            ppid: task.map_or_else(|| ended.map_or(0, |ended| ended.ppid), |task| task.ppid),
            group: proc.first,
            state: subject.state,
            comm: subject.comm.as_slice(),
            started: subject.started,
            signals: [thread, blocked, ignored, caught, process],
            exit: if subject.state == State::Zombie {
                task.map_or_else(
                    || ended.map_or(0, |ended| ended.status),
                    |t| u32::from(t.leader_code) << 8,
                )
            } else {
                0
            },
            cpus: proc.cpus,
            live: task.filter(|_| subject.state != State::Zombie).map(|task| {
                let base = proc.window.at(task.image.entry).base;
                Live {
                    program: &shown.program,
                    pages: Pages::of(task, &shown.program, base),
                    brk: task.heap.start,
                    umask: task.umask,
                    no_new_privs: task.binds.no_new_privs,
                    filters: task.binds.filters.count_ones(),
                }
            }),
        })
    }
}

/// `stat`: 52 fields on one line, in the order of `proc_pid_stat(5)`.
#[inline(never)]
fn write_stat(out: &mut Lines<'_>, of: &About<'_>) {
    out.dec(of.pid).put(b" (").put(of.comm).put(b") ");
    out.put(&of.state.text()[..1]);
    out.each(&[of.ppid, of.group, of.group, 0]).put(b" -1");
    // Flags, faults and times, which nothing here counts. Then the priority,
    // the nice value, how many threads there are, and a timer no more.
    out.each(&[0; 9]).each(&[20, 0, of.threads, 0]);
    out.each(&[of.started / TICK]);
    let live = of.live.as_ref();
    let pages = live.map_or_else(Pages::default, |live| live.pages);
    out.each(&[pages.all * PAGE as u64, pages.resident, u64::MAX]);
    let none = Program::default();
    let program = live.map_or(&none, |live| live.program);
    out.each(&[program.code.0, program.code.1, program.stack, 0, 0]);
    // The sets hold the signals up to 31 only (`proc_pid_stat(5)`).
    let [shown @ .., _] = of.signals;
    out.each(&shown.map(|set| set & 0x7FFF_FFFF));
    out.each(&[0; 3]).put(b" 17").each(&[0; 6]);
    out.each(&[program.data.0, program.data.1]);
    out.each(&[live.map_or(0, |live| live.brk)]);
    out.each(&[program.args.0, program.args.1]);
    out.each(&[program.env.0, program.env.1]);
    out.each(&[u64::from(of.exit)]).put(b"\n");
}

/// A set of processors from the first up to `count`, as `status` writes it.
fn write_mask(out: &mut Lines<'_>, count: u16) {
    let words = count.div_ceil(32).max(1);
    let first = count - 32 * (words - 1);
    out.hex((1 << first) - 1, 1);
    for _ in 1..words {
        out.put(b",").hex(0xFFFF_FFFF, 8);
    }
}

/// A list of processors from the first up to `count`.
fn write_list(out: &mut Lines<'_>, count: u16) {
    out.dec(0);
    if count > 1 {
        out.put(b"-").dec(u64::from(count) - 1);
    }
    out.put(b"\n");
}

/// `status`, by the names of `proc_pid_status(5)` and in Linux's order. Left
/// out is what nothing here tracks: the largest sizes so far, the page tables,
/// the limit on waiting signals and the state of speculation.
#[inline(never)]
fn write_status(out: &mut Lines<'_>, of: &About<'_>, isa: TargetIsa) {
    out.put(b"Name:\t");
    for &byte in of.comm {
        match byte {
            b'\n' => out.put(b"\\n"),
            b'\\' => out.put(b"\\\\"),
            _ => out.put(&[byte]),
        };
    }
    out.put(b"\n");
    if let Some(live) = &of.live {
        out.put(b"Umask:\t");
        out.number(u64::from(live.umask), 8, 4, b'0').put(b"\n");
    }
    out.put(b"State:\t").put(of.state.text()).put(b"\n");
    out.field(b"Tgid", of.tgid).field(b"Ngid", 0);
    out.field(b"Pid", of.pid).field(b"PPid", of.ppid);
    out.field(b"TracerPid", 0);
    for name in [b"Uid:", b"Gid:"] {
        out.put(name);
        for _ in 0..4 {
            out.put(b"\t").dec(u64::from(OWNER));
        }
        out.put(b"\n");
    }
    let room = of.live.as_ref().map_or(0, |_| BOOT_MAX_DESCRIPTORS);
    out.field(b"FDSize", room as u64).put(b"Groups:\t \n");
    out.field(b"NStgid", of.tgid).field(b"NSpid", of.pid);
    out.field(b"NSpgid", of.group).field(b"NSsid", of.group);
    out.field(b"Kthread", 0);
    if let Some(live) = &of.live {
        let pages = &live.pages;
        out.pages(b"VmSize", pages.all);
        out.pages(b"VmLck", 0).pages(b"VmPin", 0);
        out.pages(b"VmRSS", pages.resident);
        out.pages(b"RssAnon", pages.resident);
        out.pages(b"RssFile", 0).pages(b"RssShmem", 0);
        out.pages(b"VmData", pages.data)
            .pages(b"VmStk", pages.stack);
        out.pages(b"VmExe", pages.code);
        out.pages(b"VmLib", pages.runs - pages.code);
        out.pages(b"VmSwap", 0).pages(b"HugetlbPages", 0);
        out.field(b"CoreDumping", 0);
    }
    out.field(b"Threads", of.threads);
    let [thread, blocked, ignored, caught, process] = of.signals;
    out.set(b"SigPnd", thread).set(b"ShdPnd", process);
    out.set(b"SigBlk", blocked).set(b"SigIgn", ignored);
    out.set(b"SigCgt", caught);
    // No capability of Linux means anything here, so nobody has one.
    out.set(b"CapInh", 0).set(b"CapPrm", 0).set(b"CapEff", 0);
    out.set(b"CapBnd", 0).set(b"CapAmb", 0);
    if let Some(live) = &of.live {
        out.field(b"NoNewPrivs", u64::from(live.no_new_privs));
        let mode = if live.filters == 0 { 0 } else { 2 };
        out.field(b"Seccomp", mode);
        out.field(b"Seccomp_filters", u64::from(live.filters));
    }
    out.put(b"Cpus_allowed:\t");
    write_mask(out, of.cpus);
    out.put(b"\nCpus_allowed_list:\t");
    write_list(out, of.cpus);
    out.put(match isa {
        TargetIsa::X86_64 => b"Mems_allowed:\t00000000,00000001\n".as_slice(),
        TargetIsa::Aarch64 => b"Mems_allowed:\t1\n",
    });
    out.field(b"Mems_allowed_list", 0);
    out.field(b"voluntary_ctxt_switches", 0);
    out.field(b"nonvoluntary_ctxt_switches", 0);
}

/// `maps`. The program's file is on device `00:01`, as `stat` says.
#[inline(never)]
fn write_maps(
    out: &mut Lines<'_>,
    (task, program): (&LinuxTask, &Program),
    base: u64,
    (path, ino, there): (&[u8], u32, bool),
) {
    // Where the last column starts.
    const NAME: usize = 73;
    areas(task, program, base, |area| {
        let from = out.text.len();
        let (offset, file) = match area.backing {
            Backing::File(offset) if !path.is_empty() => (offset, true),
            _ => (0, false),
        };
        out.hex(area.start, 8).put(b"-").hex(area.end, 8);
        out.put(b" ").put(&area.perms).put(b" ").hex(offset, 8);
        if file {
            out.put(b" 00:01 ").dec(u64::from(ino)).put(b" ");
        } else {
            out.put(b" 00:00 0 ");
        }
        let name = match area.backing {
            _ if file => path,
            Backing::Heap => b"[heap]",
            Backing::Stack => b"[stack]",
            _ => b"",
        };
        if !name.is_empty() {
            while !out.full && out.text.len() - from < NAME {
                out.put(b" ");
            }
        }
        if file {
            out.put(b"/");
        }
        for &byte in name {
            match byte {
                b'\n' => out.put(b"\\012"),
                _ => out.put(&[byte]),
            };
        }
        if file && !there {
            out.put(b" (deleted)");
        }
        out.put(b"\n");
    });
}

/// `/proc/meminfo`. A page that a program may use and has not used yet is still
/// free. What Frame keeps for the next start of a program is not told apart.
fn write_meminfo(out: &mut Lines<'_>, machine: &Machine) {
    let mut line = |name: &[u8], pages: u32| {
        let amount = u64::from(pages) * (PAGE as u64 / 1024);
        out.put(name).put(b":");
        out.number(amount, 10, 23 - name.len(), b' ').put(b" kB\n");
    };
    let free = machine.free.min(machine.pages);
    line(b"MemTotal", machine.pages);
    line(b"MemFree", free);
    line(b"MemAvailable", free);
    line(b"Buffers", 0);
    line(b"Cached", 0);
    line(b"SwapCached", 0);
    line(b"SwapTotal", 0);
    line(b"SwapFree", 0);
    line(b"Dirty", 0);
    line(b"Writeback", 0);
    line(b"Shmem", 0);
}

/// A bit of a `CPUID` word and the name Linux has for it.
type Flag = (u8, &'static [u8]);
/// Those of EDX of leaf 1, EDX of 0x8000_0001, ECX of both, and EBX of leaf 7,
/// in Linux's order. Only what a program can use without asking, and whose
/// registers Frame keeps apart: `AVX` and the like are not among them.
const X86_FLAGS: [&[Flag]; 5] = [
    &[
        (0, b"fpu"),
        (4, b"tsc"),
        (8, b"cx8"),
        (15, b"cmov"),
        (19, b"clflush"),
        (23, b"mmx"),
        (24, b"fxsr"),
        (25, b"sse"),
        (26, b"sse2"),
    ],
    &[
        (11, b"syscall"),
        (20, b"nx"),
        (22, b"mmxext"),
        (27, b"rdtscp"),
        (29, b"lm"),
    ],
    &[
        (0, b"pni"),
        (1, b"pclmulqdq"),
        (9, b"ssse3"),
        (13, b"cx16"),
        (19, b"sse4_1"),
        (20, b"sse4_2"),
        (22, b"movbe"),
        (23, b"popcnt"),
        (25, b"aes"),
        (30, b"rdrand"),
        (31, b"hypervisor"),
    ],
    &[
        (0, b"lahf_lm"),
        (5, b"abm"),
        (6, b"sse4a"),
        (7, b"misalignsse"),
        (8, b"3dnowprefetch"),
    ],
    &[
        (9, b"erms"),
        (18, b"rdseed"),
        (19, b"adx"),
        (23, b"clflushopt"),
        (24, b"clwb"),
        (29, b"sha_ni"),
    ],
];

fn write_x86(out: &mut Lines<'_>, cpu: &X86Processor) {
    let trimmed = |bytes: &[u8]| {
        let len = bytes.iter().position(|&byte| byte == 0);
        len.unwrap_or(bytes.len())
    };
    // The vendors' manuals: a family of 15 has more in other bits, and a model
    // has more if the family is 6 or 15.
    let base = cpu.version >> 8 & 0xF;
    let family = base
        + if base == 0xF {
            cpu.version >> 20 & 0xFF
        } else {
            0
        };
    let high = matches!(base, 6 | 0xF);
    let high = if high { cpu.version >> 12 & 0xF0 } else { 0 };
    let model = cpu.version >> 4 & 0xF | high;
    out.put(b"vendor_id\t: ")
        .put(&cpu.vendor[..trimmed(&cpu.vendor)]);
    out.put(b"\ncpu family\t: ").dec(u64::from(family));
    out.put(b"\nmodel\t\t: ").dec(u64::from(model));
    let name = cpu.name.as_flattened();
    out.put(b"\nmodel name\t: ");
    match name[..trimmed(name)].trim_ascii() {
        b"" => out.put(b"unknown"),
        name => out.put(name),
    };
    out.put(b"\nstepping\t: ").dec(u64::from(cpu.version & 0xF));
    out.put(b"\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: ");
    out.dec(u64::from(cpu.level));
    out.put(b"\nwp\t\t: yes\nflags\t\t:");
    let words = [
        cpu.leaf1[0],
        cpu.extended[0],
        cpu.leaf1[1],
        cpu.extended[1],
        cpu.leaf7,
    ];
    for (word, flags) in words.into_iter().zip(X86_FLAGS) {
        for (bit, name) in flags {
            if word >> bit & 1 != 0 {
                out.put(b" ").put(name);
            }
        }
    }
    let line = u64::from(cpu.sizes >> 8 & 0xFF) * 8;
    out.put(b"\nclflush size\t: ").dec(line);
    out.put(b"\ncache_alignment\t: ").dec(line);
    out.put(b"\naddress sizes\t: ");
    out.dec(u64::from(cpu.address_bits & 0xFF));
    out.put(b" bits physical, ");
    out.dec(u64::from(cpu.address_bits >> 8 & 0xFF));
    out.put(b" bits virtual\npower management:\n\n");
}

fn write_arm(out: &mut Lines<'_>, cpu: &ArmProcessor) {
    // Hundredths of what the counter would give a delay loop: twice its rate
    // in millions a second.
    let mips = cpu.timer_hz / 5_000;
    out.put(b"BogoMIPS\t: ").dec(mips / 100).put(b".");
    out.number(mips % 100, 10, 2, b'0');
    out.put(b"\nFeatures\t: ");
    let isar = |shift: u32| cpu.isar0 >> shift & 0xF;
    let has_fp = cpu.pfr0 >> 16 & 0xF != 0xF;
    let has_simd = cpu.pfr0 >> 20 & 0xF != 0xF;
    let features: [(bool, &[u8]); 8] = [
        (has_fp, b"fp "),
        (has_simd, b"asimd "),
        (isar(4) >= 1, b"aes "),
        (isar(4) >= 2, b"pmull "),
        (isar(8) >= 1, b"sha1 "),
        (isar(12) >= 1, b"sha2 "),
        (isar(16) >= 1, b"crc32 "),
        (isar(20) >= 2, b"atomics "),
    ];
    for (_, name) in features.iter().filter(|feature| feature.0) {
        out.put(name);
    }
    let part = |shift: u32, bits: u32| cpu.midr >> shift & ((1 << bits) - 1);
    out.put(b"\nCPU implementer\t: 0x").hex(part(24, 8), 2);
    out.put(b"\nCPU architecture: 8\nCPU variant\t: 0x");
    out.hex(part(20, 4), 1);
    out.put(b"\nCPU part\t: 0x").hex(part(4, 12), 3);
    out.put(b"\nCPU revision\t: ").dec(part(0, 4)).put(b"\n\n");
}

/// `/proc/cpuinfo`: a block for each processor that runs, all like the one
/// Frame asked.
#[inline(never)]
fn write_cpuinfo(out: &mut Lines<'_>, machine: &Machine) {
    for number in 0..machine.online {
        out.put(b"processor\t: ").dec(u64::from(number)).put(b"\n");
        match &machine.processor {
            Processor::X86(cpu) => write_x86(out, cpu),
            Processor::Arm(cpu) => write_arm(out, cpu),
            Processor::Unknown => {
                out.put(b"\n");
            }
        }
    }
}

/// What this kernel itself says in a file, as it is now.
fn snapshot<I: LoadedIo>(
    proc: &LinuxProcState,
    services: Option<&mut I>,
    text: Text,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, i64> {
    match text {
        Text::OsRelease => {
            let bytes = services.and_then(|services| services.os_release());
            linux_copy_vec(bytes.ok_or(-LINUX_ENOENT)?, budget)
        }
        Text::Witness => {
            let services = services.ok_or(-LINUX_ENOENT)?;
            let mut text = alloc_zeroed_buf(3072, budget).ok_or(-LINUX_ENOMEM)?;
            let (_, len) = services.witness_read(&mut text).map_err(|err| match err {
                "no_dev" => -LINUX_ENOENT,
                _ => -LINUX_EIO,
            })?;
            text.truncate(len);
            Ok(text)
        }
        Text::Warden => proc.warden.format_status(proc.audit_degraded, budget),
        Text::Labels => {
            let (sandbox, binds) = (&proc.sandbox, proc.task.binds);
            proc.warden.format_labels(sandbox, binds, budget)
        }
        Text::Atlas => format_atlas_proc(services, budget),
        Text::Mcp => proc.agent.format_mcp(budget),
        Text::Session => proc.agent.format_session(budget),
        // `hosts(5)`. The zone has no other address that it always has.
        Text::Hosts => linux_copy_vec(b"127.0.0.1 localhost\n", budget),
        Text::Resolver => {
            let mut text = [0; 32];
            let mut out = BoundedSlice::new(&mut text);
            // `resolv.conf(5)`. Without a network there is nobody to ask.
            if services.is_some_and(|services| services.net_info().is_some()) {
                out.push_bytes(b"nameserver ");
                out.push_ipv4(QEMU_DNS_IP);
                out.push_bytes(b"\n");
            }
            linux_copy_vec(out.as_slice(), budget)
        }
        _ => Err(-LINUX_EINVAL),
    }
}

/// What Frame says about the machine.
pub(super) fn machine(enter: &mut LoadedEntry<'_>) -> Result<Machine, &'static str> {
    let mut machine = Machine::default();
    match enter(LoadedStep::Machine(&mut machine))? {
        LoadedStop::MemoryOk(_) => Ok(machine),
        _ => Err("reason=loaded_memory"),
    }
}

/// The arguments of `pid` as they are in its memory now. For a process
/// outside the window, that comes in and leaves again.
fn cmdline(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    pid: u64,
    budget: &mut AllocBudget,
) -> Result<Result<Vec<u8>, i64>, &'static str> {
    let shown = proc.shown.of(pid).filter(|_| proc.task_of(pid).is_some());
    let (start, end) = shown.map_or((0, 0), |shown| shown.program.args);
    let len = end
        .saturating_sub(start)
        .min((LOADED_ARGS_PAGES * PAGE) as u64);
    let Some(mut text) = alloc_zeroed_buf(len as usize, budget) else {
        return Ok(Err(-LINUX_ENOMEM));
    };
    if text.is_empty() {
        return Ok(Ok(text));
    }
    let slot = proc.parked.iter().find(|parked| parked.task.pid == pid);
    let slot = slot.map(|parked| parked.slot);
    if let Some(slot) = slot {
        linux_move(enter, LoadedStep::Swap { slot })?;
    }
    let read = linux_read_user(enter, start, &mut text)?;
    if let Some(slot) = slot {
        linux_move(enter, LoadedStep::Swap { slot })?;
    }
    // It may have given those pages back.
    if read.is_err() {
        text.clear();
    }
    Ok(Ok(text))
}

/// What the file `found` holds now. The first error is the one a read gets,
/// the second ends the instance.
#[inline(never)]
fn text<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    services: Option<&mut I>,
    found: Found,
    budget: &mut AllocBudget,
) -> Result<Result<Vec<u8>, i64>, &'static str> {
    let (Node::Text(text), pid) = (found.node, found.pid) else {
        return Ok(Err(-LINUX_EINVAL));
    };
    if text.is_snapshot() {
        return Ok(snapshot(proc, services, text, budget));
    }
    if found.expired(proc) {
        return Ok(Err(-LINUX_ESRCH));
    }
    let shown = proc.shown.of(pid);
    if text == Text::Cmdline {
        return cmdline(enter, proc, pid, budget);
    }
    if text == Text::Auxv {
        let shown = shown.filter(|_| proc.task_of(pid).is_some());
        let vector = shown.map(|shown| &shown.program.auxv[..]);
        let copy = vector.ok_or(-LINUX_EACCES);
        return Ok(copy.and_then(|vector| linux_copy_vec(vector, budget)));
    }
    let mut out = Lines::new(budget);
    match text {
        Text::CpuInfo => write_cpuinfo(&mut out, &machine(enter)?),
        Text::MemInfo => write_meminfo(&mut out, &machine(enter)?),
        Text::Release => {
            out.put(calls::RELEASE.as_bytes()).put(b"\n");
        }
        Text::Online => write_list(&mut out, machine(enter)?.online),
        Text::Present | Text::Possible => write_list(&mut out, machine(enter)?.listed),
        Text::Comm => {
            let Some(subject) = proc.thread_view(pid, found.subject()) else {
                return Ok(Err(-LINUX_ESRCH));
            };
            out.put(subject.comm.as_slice()).put(b"\n");
        }
        Text::Maps => {
            if let (Some(task), Some(shown)) = (proc.task_of(pid), shown) {
                let base = proc.window.at(task.image.entry).base;
                let there = exe_is_there(proc, services, pid);
                let file = (shown.exe(), shown.exe_ino, there);
                write_maps(&mut out, (task, &shown.program), base, file);
            }
        }
        _ => match About::of(proc, found) {
            Ok(about) if text == Text::Stat => write_stat(&mut out, &about),
            Ok(about) => write_status(&mut out, &about, proc.isa),
            Err(errno) => return Ok(Err(errno)),
        },
    }
    Ok(out.end())
}

/// The names that programs asked for in vain, by a digest of each, so that
/// the audit log gets one record for one name (plan §14.12).
pub(super) struct Unlisted {
    seen: [u64; 32],
    count: usize,
}

impl Unlisted {
    pub(super) const NONE: Self = Self {
        seen: [0; 32],
        count: 0,
    };

    /// What to record for `name`: nothing if it was here before, and `more`
    /// for all that come once the table is full.
    fn record<'a>(&mut self, name: &'a str) -> Option<&'a str> {
        // FNV-1a, which is enough: a program that makes two names collide
        // hides one record of its own.
        let digest = name.bytes().fold(0xCBF2_9CE4_8422_2325, |digest, byte| {
            (digest ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
        });
        if self.seen[..self.count].contains(&digest) {
            return None;
        }
        let last = self.seen.len() - 1;
        *self.seen.get_mut(self.count)? = digest;
        self.count += 1;
        Some(if self.count > last { "more" } else { name })
    }
}

/// The error `errno` for a call that asked for `name`, which this kernel does
/// not have and Linux may.
pub(super) fn unlisted<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    name: &str,
    errno: i64,
) -> i64 {
    let before = proc.unlisted.count;
    let Some(name) = proc.unlisted.record(name) else {
        return errno;
    };
    let (kind, refused) = (WITNESS_KIND_LINUX_GAP, WITNESS_DECISION_DENY);
    let code = errno.unsigned_abs() as u8;
    match linux_witness_record(services, kind, refused, code, name) {
        Ok(()) => errno,
        Err(unrecorded) => {
            // The next call that asks for it tries again.
            proc.unlisted.count = before;
            unrecorded
        }
    }
}

/// The error for a call on `norm`, which is [`Missing`]. Whichever process a
/// path names, the record says `self`: what lacks is the same.
#[inline(never)]
pub(super) fn missing<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    missing: Missing,
    norm: &str,
) -> i64 {
    match missing.why {
        Why::Unlisted => {}
        Why::Forbidden => return linux_landlock_deny(proc, services, norm, LINUX_EACCES),
        Why::Absent | Why::Outside => return missing.errno,
    }
    let mut parts = norm
        .split('/')
        .skip_while(|part| *part == "proc")
        .peekable();
    if !norm.starts_with("proc/") || parts.next_if(|part| number(part).is_some()).is_none() {
        return unlisted(proc, services, norm, missing.errno);
    }
    let mut text = [0; 128];
    let mut out = BoundedSlice::new(&mut text);
    out.push_bytes(b"proc/self");
    for part in parts {
        out.push_bytes(b"/");
        out.push_bytes(part.as_bytes());
    }
    let len = out.len;
    let name = core::str::from_utf8(&text[..len]).unwrap_or("proc/self");
    unlisted(proc, services, name, missing.errno)
}

/// One flat memory mount for this zone. A process holds its own descriptor
/// numbers, all processes in the zone share the openings, and the mount
/// outlives both. No number here names a file on the volume.
///
/// The files of `memfd_create` have the same home, which pays for their bytes,
/// and are never in the mount: only an opening leads to one.
pub(super) struct Shm {
    files: MemfsRuntime,
    home: u64,
}

impl Shm {
    const MOUNT: u64 = 2;
    const SLOTS: u16 = 16;
    const BYTES: usize = 512 * 1024;
    const FIRST: u32 = 1 << 29;

    pub(super) fn start(home: u64, budget: &mut AllocBudget) -> Result<Self, &'static str> {
        let mut files = MemfsRuntime::new();
        let backing = MountBacking::MemoryFiles {
            region: home,
            slots: Self::SLOTS,
        };
        files
            .create_region(home, Self::BYTES, budget)
            .and_then(|()| files.create_mount(Self::MOUNT, backing, budget))
            .map_err(|_| "reason=loaded_memory")?;
        Ok(Self { files, home })
    }

    pub(super) fn retire(&mut self) -> Result<(), MemfsError> {
        self.files.retire_files(Self::MOUNT)?;
        self.files.close_region(self.home)?;
        self.files.verify_invariants()
    }

    fn error(e: MemfsError) -> i64 {
        match e {
            MemfsError::PathNotFound => -LINUX_ENOENT,
            MemfsError::PathExists => -LINUX_EEXIST,
            MemfsError::OutOfMemory => -LINUX_ENOMEM,
            MemfsError::BudgetExhausted | MemfsError::NoSpace => -LINUX_ENOSPC,
            MemfsError::HandleInvalid => -LINUX_EBADF,
            MemfsError::InvalidConfig => -LINUX_EINVAL,
            _ => -LINUX_EIO,
        }
    }

    pub(super) fn holds(&self, mut usage: Holds) -> Result<Holds, i64> {
        let home = self.files.region_budget(self.home).ok_or(-LINUX_EIO)?;
        let free = self.files.free_inodes(Self::MOUNT).map_err(Self::error)?;
        usage.blocks = home.limit_bytes as u64 / usage.block;
        usage.free = (home.limit_bytes - home.used_bytes) as u64 / usage.block;
        usage.available = usage.free;
        usage.files = Self::SLOTS.into();
        usage.free_files = free as u64;
        Ok(usage)
    }

    /// The whole component, once the path has been walked. A slash in
    /// this suffix would mean the caller continued through a file.
    pub(super) fn name(path: &GuestPath) -> Result<&str, i64> {
        path.text()?
            .strip_prefix("dev/shm/")
            .filter(|n| !n.is_empty() && !n.contains('/'))
            .ok_or(-LINUX_EXDEV)
    }

    /// Distinct from device, disk and synthetic inodes, also after reuse
    /// of a descriptor or a directory slot.
    fn ino(file: u64) -> Result<u32, i64> {
        let id = u32::try_from(file).map_err(|_| -LINUX_ENOSPC)?;
        if id >= Self::FIRST {
            return Err(-LINUX_ENOSPC);
        }
        Ok(Self::FIRST + id)
    }

    /// Only a path on this mount or an opening here can name a memory
    /// file. In particular the inode number alone grants no access.
    pub(super) fn id(proc: &LinuxProcState, node: &Sought) -> Option<u64> {
        if let Some(file) = node.file {
            return match proc.fds.get(file)?.as_ref()? {
                LinuxFd::Shm { id, .. } => Some(*id),
                _ => None,
            };
        }
        let name = Self::name(node.path.as_ref()?).ok()?;
        let file = proc.shm.files.lookup_file(Self::MOUNT, name).ok()?;
        (Self::ino(file.id).ok()? == node.stat.ino).then_some(file.id)
    }

    pub(super) fn stat(&self, id: u64) -> Result<Ext4Stat, i64> {
        let f = self.files.file_info(id).map_err(Self::error)?;
        Ok(Ext4Stat {
            ino: Self::ino(id)?,
            mode: NewNode::File.file_type() | f.mode,
            nlink: f.links,
            size: f.size as u32,
            blocks_512: (f.size.div_ceil(PAGE) * (PAGE / SECTOR)) as u32,
            times: f.times,
            born: Some(f.born),
            special: (0, 0),
        })
    }

    /// What must not change about the file, as Linux has it: one with a name has
    /// nothing but the seal against more of them.
    pub(super) fn sealed(&self, id: u64) -> Option<Sealed> {
        let file = self.files.file_info(id).ok()?;
        Some(Sealed {
            seals: file.seals.unwrap_or(F_SEAL_SEAL),
            mode: file.mode,
            size: file.size as u64,
        })
    }

    pub(super) fn seal(&mut self, id: u64, seals: u64) -> Result<(), i64> {
        self.files.set_file_seals(id, seals).map_err(Self::error)
    }

    /// Whether `node` is open and never had a name. Landlock's rights are about
    /// paths, and Linux asks for none of them here, also if it is opened again.
    pub(super) fn is_unnamed(proc: &LinuxProcState, node: &Sought) -> bool {
        let open = node.file.and_then(|file| proc.fds.get(file)?.as_ref());
        matches!(open, Some(LinuxFd::Shm { path: None, .. }))
    }

    /// Make the file of `memfd_create`, which nothing but the new descriptor holds.
    #[inline(never)]
    pub(super) fn open_unnamed(
        proc: &mut LinuxProcState,
        label: &[u8],
        how: (u16, u64),
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<usize, i64> {
        let slots = proc.free_open()?;
        let fs = &mut proc.shm;
        let made = fs.files.create_unnamed(fs.home, label, how, date, budget);
        let id = made.map_err(Self::error)?;
        if let Err(errno) = Self::ino(id) {
            fs.close(id)?;
            return Err(errno);
        }
        let new = LinuxFd::Shm {
            id,
            path: None,
            removed: false,
            pos: 0,
            readable: true,
            writable: true,
            resizes: true,
        };
        proc.publish_open(slots, new);
        Ok(slots.0)
    }

    /// Test the mode of that inode even if the path which led to it
    /// has since acquired another file.
    pub(super) fn find(
        &self,
        path: Option<GuestPath>,
        file: Option<u64>,
        removed: bool,
    ) -> Result<(LinuxOpens, super::Found), i64> {
        let what = LinuxOpens::Shm {
            path,
            file,
            removed,
        };
        let Some(id) = file else {
            return Ok((what, super::Found::Nothing(Ok(()))));
        };
        let stat = self.stat(id)?;
        let access = |bit| {
            if permits(&stat, bit) {
                Ok(())
            } else {
                Err(-LINUX_EACCES)
            }
        };
        let found = super::Found::File {
            reads: access(LINUX_R_OK as u16),
            writes: access(LINUX_W_OK as u16),
        };
        Ok((what, found))
    }

    fn create(
        &mut self,
        name: &str,
        mode: u16,
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<u64, i64> {
        let id = self
            .files
            .create_named(Self::MOUNT, name, mode, date, budget)
            .map_err(Self::error)?;
        if let Err(errno) = Self::ino(id) {
            self.files
                .unlink_mem_file(Self::MOUNT, name, date)
                .map_err(Self::error)?;
            self.close(id)?;
            return Err(errno);
        }
        Ok(id)
    }

    pub(super) fn close(&mut self, id: u64) -> Result<(), i64> {
        self.files.close_mem_file(id).map_err(Self::error)
    }

    pub(super) fn open(
        proc: &mut LinuxProcState,
        (path, file, removed): (Option<GuestPath>, Option<u64>, bool),
        how: super::How,
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<usize, i64> {
        // Both slots are known before a file can be created or emptied.
        // Neither operation can schedule another call before publication.
        let slots = proc.free_open()?;
        let resizes = path.as_ref().is_none_or(|path| {
            let right = LINUX_LANDLOCK_ACCESS_FS_TRUNCATE;
            proc.sandbox
                .allows_path(proc.task.binds, path.as_slice(), right)
        });
        let fs = &mut proc.shm;
        let id = match (file, how.step) {
            (None, Step::Create) => {
                let name = Self::name(path.as_ref().ok_or(-LINUX_EIO)?)?;
                fs.create(name, how.mode, date, budget)?
            }
            (Some(id), Step::Empty | Step::Open) => {
                fs.files.open_mem_file(id).map_err(Self::error)?;
                if how.step == Step::Empty
                    && let Err(errno) = fs.resize(id, (0, date), budget)
                {
                    fs.close(id)?;
                    return Err(errno);
                }
                id
            }
            _ => return Err(-LINUX_EIO),
        };
        let new = LinuxFd::Shm {
            id,
            path,
            removed,
            pos: 0,
            readable: how.opening.reads(),
            writable: how.opening.writes(),
            resizes,
        };
        proc.publish_open(slots, new);
        Ok(slots.0)
    }

    pub(super) fn read(&self, id: u64) -> Result<&[u8], i64> {
        self.files.read_mem_file(id).map_err(Self::error)
    }

    pub(super) fn mode(&mut self, id: u64, (mode, date): (u16, Moment)) -> Result<(), i64> {
        self.files
            .set_file_mode(id, mode, date)
            .map_err(Self::error)
    }

    pub(super) fn times(&mut self, id: u64, times: FileTimes) -> Result<(), i64> {
        self.files.set_file_times(id, times).map_err(Self::error)
    }

    pub(super) fn resize(
        &mut self,
        id: u64,
        (size, date): (u64, Moment),
        budget: &mut AllocBudget,
    ) -> Result<(), i64> {
        let mut times = self.stat(id)?.times;
        let size = usize::try_from(size).map_err(|_| -LINUX_EFBIG)?;
        self.files
            .truncate_mem_file(id, size, budget)
            .map_err(Self::error)?;
        times.wrote(date);
        self.times(id, times)
    }

    pub(super) fn write(
        &mut self,
        id: u64,
        at: usize,
        bytes: &[u8],
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<(), i64> {
        let mut times = self.stat(id)?.times;
        self.files
            .write_mem_file_at(id, at, bytes, budget)
            .map_err(Self::error)?;
        times.wrote(date);
        self.times(id, times)
    }

    /// The common walk has checked the parents, modes, sticky directory,
    /// mount, and Landlock rights. No directory below this one is mutable.
    pub(super) fn change(
        proc: &mut LinuxProcState,
        change: &Change<'_, HeldDir, Sought>,
        (from, to): (Option<GuestPath>, GuestPath),
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<(), i64> {
        let name = Self::name(&to)?;
        let mut exchange = false;
        match *change {
            Change::MakeNode {
                kind: NewNode::File,
                mode,
                ..
            } => {
                let id = proc.shm.create(name, mode, date, budget)?;
                return proc.shm.close(id);
            }
            Change::AddName { file, .. } => {
                let id = Self::id(proc, &file.node).ok_or(-LINUX_EXDEV)?;
                return proc
                    .shm
                    .files
                    .link_mem_file(Self::MOUNT, id, name, date, budget)
                    .map_err(Self::error);
            }
            Change::Remove { is_dir: false, .. } => {
                proc.shm
                    .files
                    .unlink_mem_file(Self::MOUNT, name, date)
                    .map_err(Self::error)?;
            }
            Change::Rename { exchange: swap, .. } => {
                let old = Self::name(from.as_ref().ok_or(-LINUX_EXDEV)?)?;
                proc.shm
                    .files
                    .rename_mem_file(Self::MOUNT, old, name, swap, date)
                    .map_err(Self::error)?;
                exchange = swap;
            }
            _ => return Err(-LINUX_EOPNOTSUPP),
        }
        // Each opening follows the name by which it was opened, even if
        // other names still lead to that inode. A detached opening can
        // never reattach to a new file at the same path.
        for fd in proc.fds.iter_mut().flatten() {
            if let LinuxFd::Shm {
                path: Some(path),
                removed,
                ..
            } = fd
                && !*removed
            {
                if Some(*path) == from {
                    *path = to;
                } else if *path == to {
                    if let Some(other) = from.filter(|_| exchange) {
                        *path = other;
                    } else {
                        *removed = true;
                    }
                }
            }
        }
        Ok(())
    }
}

/// What an `open` asks for.
#[derive(Clone, Copy)]
pub(super) struct How {
    /// The access mode among its flags.
    pub(super) access: u64,
    pub(super) path_only: bool,
    pub(super) creates: bool,
    pub(super) truncates: bool,
}

impl How {
    pub(super) const fn readable(self) -> bool {
        !self.path_only && (self.access == 0 || self.access == LINUX_O_RDWR)
    }

    pub(super) const fn writable(self) -> bool {
        self.access == LINUX_O_WRONLY || self.access == LINUX_O_RDWR
    }

    /// Whether it needs leave to read. `open(2)`: the fourth access mode needs
    /// both and gives neither.
    pub(super) const fn reads(self) -> bool {
        self.readable() || self.access == LINUX_O_ACCMODE
    }

    pub(super) const fn writes(self) -> bool {
        self.writable() || self.access == LINUX_O_ACCMODE || self.truncates
    }
}

/// Open `found`, which is no link, for an `open` whose flags allow it
/// (`Opening::step`): a directory only where one will do.
#[inline(never)]
pub(super) fn open<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    found: Found,
    how: How,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let (readable, writable) = (how.readable(), how.writable());
    let mut zone = LinuxFd::Zone {
        found,
        data: Vec::new(),
        made: false,
        pos: 0,
        readable,
        writable,
    };
    let file = match found.node {
        Node::Dir(_) if how.writes() || how.creates => return Ok(-LINUX_EISDIR),
        Node::Dir(dir) => {
            if dir == Dir::Fds && !how.path_only {
                if !found.is_open_to(proc) {
                    let mut path = [0; BOOT_MAX_NORM_PATH];
                    let norm = found.path(&mut path);
                    return Ok(missing(proc, services, Missing::FORBIDDEN, norm));
                }
                if proc.task_of(found.pid).is_none() {
                    return Ok(-LINUX_EACCES);
                }
            }
            let stat = match stat(proc, found, 0) {
                Ok(stat) => stat,
                Err(errno) => return Ok(errno),
            };
            let mut path = [0; BOOT_MAX_NORM_PATH];
            let Some(path) = GuestPath::ROOT.join(found.path(&mut path).as_bytes()) else {
                return Ok(-LINUX_EINVAL);
            };
            LinuxFd::Dir {
                dir: HeldDir {
                    path,
                    gone: 0,
                    stat,
                },
                found: Some(found),
                records: Vec::new(),
                pos: 0,
            }
        }
        Node::Memory(minor) => LinuxFd::Memory {
            minor,
            readable,
            writable,
        },
        Node::Mcp => LinuxFd::McpDevice {
            reply_buf: Vec::new(),
            reply_pos: 0,
            readable,
            writable,
        },
        Node::Text(Text::Maps | Text::Auxv) if !how.path_only && !found.is_open_to(proc) => {
            let mut path = [0; BOOT_MAX_NORM_PATH];
            let norm = found.path(&mut path);
            return Ok(missing(proc, services, Missing::FORBIDDEN, norm));
        }
        Node::Text(_) => {
            if let Err(errno) = open_text(enter, proc, services, &mut zone, how, budget)? {
                return Ok(errno);
            }
            zone
        }
        _ if how.path_only => zone,
        Node::Console if how.access == 0 => LinuxFd::ConsoleIn,
        Node::Console if how.access == LINUX_O_WRONLY => LinuxFd::Console,
        // `tty(4)`: no process here has a controlling terminal.
        Node::Console | Node::Tty => return Ok(-LINUX_ENXIO),
        Node::Link(_) | Node::Volume => return Ok(-LINUX_ENOENT),
    };
    Ok(proc.alloc_fd(file).map_or_else(|e| e, |fd| fd as i64))
}

/// Check that the text `zone` may be opened, and take what it holds if that is
/// settled now.
fn open_text<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    services: Option<&mut I>,
    zone: &mut LinuxFd,
    how: How,
    budget: &mut AllocBudget,
) -> Result<Result<(), i64>, &'static str> {
    let LinuxFd::Zone {
        found, data, made, ..
    } = zone
    else {
        return Ok(Ok(()));
    };
    let is_snapshot = found.is_snapshot();
    if is_snapshot && (how.writes() || how.creates) {
        return Ok(Err(-LINUX_EROFS));
    }
    let wanted = if how.reads() { 4 } else { 0 } | if how.writes() { 2 } else { 0 };
    match stat(proc, *found, 0) {
        Ok(stat) if permits(&stat, wanted) => {}
        Ok(_) => return Ok(Err(-LINUX_EACCES)),
        Err(errno) => return Ok(Err(errno)),
    }
    let is_auxv = found.node == Node::Text(Text::Auxv);
    if is_snapshot || is_auxv && !how.path_only {
        match text(enter, proc, services, *found, budget)? {
            Ok(text) => (*data, *made) = (text, true),
            Err(errno) => return Ok(Err(errno)),
        }
    }
    Ok(Ok(()))
}

/// Read from the open file `file` of this tree: `want` bytes to `buf_va`,
/// from `at` on or from where it is. As on Linux, a text is written anew
/// whenever it is read from its start.
#[inline(never)]
pub(super) fn read<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    file: usize,
    (buf_va, want, at): (u64, usize, Option<usize>),
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(&Some(LinuxFd::Zone {
        found,
        made,
        pos,
        readable: true,
        ..
    })) = proc.fds.get(file)
    else {
        return Ok(-LINUX_EBADF);
    };
    let from = at.unwrap_or(pos);
    if want == 0 {
        return Ok(0);
    }
    let settled = found.is_snapshot() || found.node == Node::Text(Text::Auxv);
    if !settled && found.expired(proc) {
        return Ok(-LINUX_ESRCH);
    }
    let new = if settled || made && from != 0 {
        None
    } else {
        match text(enter, proc, services, found, budget)? {
            Ok(text) => Some(text),
            Err(errno) => return Ok(errno),
        }
    };
    let Some(Some(LinuxFd::Zone {
        data, made, pos, ..
    })) = proc.fds.get_mut(file)
    else {
        return Ok(-LINUX_EBADF);
    };
    if let Some(new) = new {
        (*data, *made) = (new, true);
    }
    let rest = data.get(from..).unwrap_or(&[]);
    let rest = &rest[..want.min(rest.len())];
    if let Err(errno) = linux_write_user(enter, buf_va, rest)? {
        return Ok(errno);
    }
    if at.is_none() {
        *pos = from + rest.len();
    }
    Ok(rest.len() as i64)
}

/// Write to the open file `file` of this tree. Only a process's own name can
/// be written, and the place in the file does not matter to that.
#[inline(never)]
pub(super) fn write(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    file: usize,
    (buf_va, len, placed): (u64, usize, bool),
) -> Result<i64, &'static str> {
    let Some(&Some(LinuxFd::Zone {
        found,
        writable: true,
        ..
    })) = proc.fds.get(file)
    else {
        return Ok(-LINUX_EBADF);
    };
    if placed {
        return Ok(-LINUX_ESPIPE);
    }
    let mut name = [0; COMM];
    let name = &mut name[..len.min(COMM)];
    if let Err(errno) = linux_read_user(enter, buf_va, name)? {
        return Ok(errno);
    }
    if found.pid != proc.task.pid {
        return Ok(-LINUX_EINVAL);
    }
    Ok(proc
        .rename_thread(found.subject(), Name::new(name))
        .err()
        .unwrap_or(len as i64))
}

/// What the link at `norm` says, which is not on the volume.
#[inline(never)]
pub(super) fn link_text<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    norm: &str,
    out: &mut BoundedSlice<'_>,
) -> Result<(), i64> {
    match find(proc, norm) {
        Ok(found) if found.lets_through(proc) => link(proc, services, found, out),
        found => {
            let what = found.err().unwrap_or(Missing::FORBIDDEN);
            Err(missing(proc, services, what, norm))
        }
    }
}

/// How many bytes the next reads of the open file `file` find (`FIONREAD`).
fn waiting(proc: &LinuxProcState, file: usize) -> Result<usize, i64> {
    let pipe = |pipe: usize| {
        let pipe = proc.pipes.get(pipe).and_then(Option::as_ref);
        pipe.map_or(0, |pipe| pipe.waiting())
    };
    let entry = proc.fds.get(file).and_then(Option::as_ref);
    Ok(match entry.ok_or(-LINUX_EBADF)? {
        LinuxFd::PipeRead(at) | LinuxFd::PipeWrite(at) => pipe(*at),
        LinuxFd::Fifo { pipe: at, .. } => pipe(*at),
        LinuxFd::Local(open) if open.listens() => return Err(-LINUX_EINVAL),
        LinuxFd::Local(_) => 0,
        LinuxFd::UnixSocket { rx_pipe, .. } => pipe(*rx_pipe),
        LinuxFd::TcpSocket { is, .. } if is.listens() => return Err(-LINUX_EINVAL),
        LinuxFd::TcpSocket { stream, .. } => linux_wire(stream).ready,
        LinuxFd::UdpSocket { seen, .. } => seen.next,
        LinuxFd::McpDevice {
            reply_buf,
            reply_pos,
            ..
        } => reply_buf.len().saturating_sub(*reply_pos),
        LinuxFd::Shm { id, pos, .. } => proc.shm.read(*id)?.len().saturating_sub(*pos),
        LinuxFd::Ext4 { file, pos, .. } => {
            let file = proc.files.get(*file).and_then(Option::as_ref);
            file.map_or(0, OpenFile::size).saturating_sub(*pos)
        }
        LinuxFd::Zone {
            found, data, pos, ..
        } => match found.node {
            Node::Text(text) if !text.is_snapshot() && text.end() != Some(4096) => 0,
            _ => found.end(data.len()).unwrap_or(0).saturating_sub(*pos),
        },
        LinuxFd::Memory {
            minor: RANDOM_MINOR | URANDOM_MINOR,
            ..
        }
        | LinuxFd::Made(Made::Set) => return Err(-LINUX_EINVAL),
        _ => return Err(-LINUX_ENOTTY),
    })
}

/// `ioctl` with the `request` for the descriptor `number`, which names the
/// open file `file`.
#[inline(never)]
pub(super) fn ioctl<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    (number, file): (u64, u64),
    (request, arg): (u64, u64),
) -> Result<i64, &'static str> {
    let file = usize::try_from(file).unwrap_or(usize::MAX);
    let Some(Some(entry)) = proc.fds.get(file) else {
        return Ok(-LINUX_EBADF);
    };
    // The ABI's request has 32 bits, as its descriptor has.
    let (request, number) = (u64::from(request as u32), number as u32 as usize);
    let is_terminal = matches!(entry, LinuxFd::ConsoleIn | LinuxFd::Console);
    if is_terminal && let Some(reply) = Console::serial(proc.isa).read(request) {
        let left = PAGE - arg as usize % PAGE;
        return reply.copy_to(proc.isa, left, |bytes| linux_write_user(enter, arg, bytes));
    }
    let has_none = matches!(
        entry,
        LinuxFd::Made(Made::Set)
            | LinuxFd::Memory {
                minor: RANDOM_MINOR | URANDOM_MINOR,
                ..
            }
    );
    match request {
        FIOCLEX => proc.task.descriptors.set_closes(number, true),
        FIONCLEX => proc.task.descriptors.set_closes(number, false),
        FIONBIO => {
            let mut on = [0; 4];
            if let Err(errno) = linux_read_user(enter, arg, &mut on)? {
                return Ok(errno);
            }
            if on == [0; 4] {
                proc.nonblock &= !(1 << file);
            } else {
                proc.nonblock |= 1 << file;
            }
        }
        FIONREAD if !is_terminal => {
            let count = match waiting(proc, file) {
                Ok(count) => i32::try_from(count).unwrap_or(i32::MAX),
                Err(errno) => return Ok(errno),
            };
            if let Err(errno) = linux_write_user(enter, arg, &count.to_le_bytes())? {
                return Ok(errno);
            }
        }
        // Linux says so of every other request.
        _ if has_none => return Ok(-LINUX_EINVAL),
        // The requests of a terminal share their second byte with
        // `FIONREAD` (`ioctl_tty(2)`), and only a terminal has them.
        _ if !is_terminal && request >> 8 == FIONREAD >> 8 => return Ok(-LINUX_ENOTTY),
        _ => {
            let mut text = [0; 16];
            let name = numbered(&mut text, b"ioctl:0x", request);
            return Ok(unlisted(proc, services, name, -LINUX_ENOTTY));
        }
    }
    Ok(0)
}

/// The name of a control in the audit log: what it is, and its number.
pub(super) fn numbered<'a>(text: &'a mut [u8; 16], what: &[u8], number: u64) -> &'a str {
    let mut out = BoundedSlice::new(text);
    out.push_bytes(what);
    let digits = (number as u32).to_be_bytes();
    let zeros = digits.iter().take_while(|&&digit| digit == 0).count();
    out.push_hex(&digits[zeros.min(3)..]);
    let len = out.len;
    core::str::from_utf8(&text[..len]).unwrap_or("control")
}

/// `PR_SET_NAME` with the name at `va`.
pub(super) fn set_name(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    va: u64,
) -> Result<i64, &'static str> {
    // Nothing past its zero byte need be there to read.
    let mut name = [0; COMM];
    match linux_read_cstr(enter, va, &mut name)? {
        Ok(_) => {}
        // None of them is zero.
        Err(errno) if errno == -LINUX_EINVAL => {}
        Err(errno) => return Ok(errno),
    }
    let tid = proc.task.settings.thread.tid(proc.task.pid);
    Ok(proc.rename_thread(tid, Name::new(&name)).err().unwrap_or(0))
}

/// `PR_GET_NAME` to the 16 bytes at `va`.
pub(super) fn get_name(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    va: u64,
) -> Result<i64, &'static str> {
    let mut name = [0; COMM + 1];
    if let Some(caller) = proc.calling_name() {
        let comm = caller.as_slice();
        name[..comm.len()].copy_from_slice(comm);
    }
    Ok(linux_write_user(enter, va, &name)?.err().unwrap_or(0))
}

/// `sysinfo`: the memory that `/proc/meminfo` shows, the time since the start
/// and the number of processes. There are no load averages here, no swap and
/// no high memory.
///
/// `sysinfo(2)` gives the order and the types of the fields, and the C ABI of
/// both architectures puts them where they are here. A Linux 6.12 guest of
/// either writes all 112 bytes, counts memory in bytes, rounds a second that
/// has begun up, and counts a process that ended until somebody waits for it.
#[inline(never)]
pub(super) fn sysinfo(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    va: u64,
) -> Result<i64, &'static str> {
    const UPTIME: usize = 0;
    const TOTAL_RAM: usize = 32;
    const FREE_RAM: usize = 40;
    const PROCS: usize = 80;
    const MEM_UNIT: usize = 104;
    proc.read_clock(enter, 0)?;
    let Machine { pages, free, .. } = machine(enter)?;
    let bytes = |pages: u32| u64::from(pages) * PAGE as u64;
    let mut info = [0; 112];
    let mut put = |at: usize, value: &[u8]| info[at..at + value.len()].copy_from_slice(value);
    put(UPTIME, &proc.now.div_ceil(1_000_000_000).to_le_bytes());
    put(TOTAL_RAM, &bytes(pages).to_le_bytes());
    put(FREE_RAM, &bytes(free.min(pages)).to_le_bytes());
    put(PROCS, &(proc.processes().1 as u16).to_le_bytes());
    put(MEM_UNIT, &1_u32.to_le_bytes());
    Ok(linux_write_user(enter, va, &info)?.err().unwrap_or(0))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{
        LabVolume, SimLoadedIo, WINDOW, at_root, lone_regions, three_segment_elf,
    };
    use super::*;
    use std::string::{String, ToString};

    /// The words of a `cpuinfo` line that a Linux 6.12 guest wrote under QEMU
    /// (`fos-abi-layouts-lg/x86_64/zf1`), on the processor of [`machine`].
    const X86_RECORDED: &str = "fpu de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat \
        pse36 clflush acpi mmx fxsr sse sse2 ss syscall nx mmxext pdpe1gb rdtscp lm 3dnowext \
        3dnow nopl xtopology cpuid pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 x2apic \
        movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy svm cr8_legacy abm \
        sse4a 3dnowprefetch vmmcall fsgsbase bmi1 avx2 smep bmi2 erms mpx rdseed adx smap \
        clflushopt clwb sha_ni xsaveopt xgetbv1 xsaveerptr wbnoinvd arat npt vgif umip pku vaes \
        rdpid fsrm";

    /// The machines of the recordings, with four processors where those had
    /// one, and one more that does not run.
    pub(in super::super) fn machine(isa: TargetIsa) -> Machine {
        let word = |flags: &[Flag]| {
            let there = |flag: &&Flag| {
                X86_RECORDED
                    .split(' ')
                    .any(|name| name.as_bytes() == flag.1)
            };
            flags
                .iter()
                .filter(there)
                .fold(0, |word, flag| word | 1 << flag.0)
        };
        let mut name = [0; 48];
        name[..27].copy_from_slice(b"  QEMU TCG CPU version 2.5+");
        let processor = match isa {
            TargetIsa::X86_64 => Processor::X86(X86Processor {
                level: 13,
                vendor: *b"AuthenticAMD",
                version: 0x663,
                sizes: 8 << 8,
                // With XSAVE and AVX, which no program here can use.
                leaf1: [word(X86_FLAGS[0]), word(X86_FLAGS[2]) | 1 << 26 | 1 << 28],
                leaf7: word(X86_FLAGS[4]) | 1 << 5,
                extended: [word(X86_FLAGS[1]), word(X86_FLAGS[3])],
                name: name.as_chunks::<16>().0.try_into().unwrap(),
                address_bits: 57 << 8 | 40,
            }),
            TargetIsa::Aarch64 => Processor::Arm(ArmProcessor {
                midr: 0x000F_0510,
                isar0: 0x0021_2120,
                pfr0: 0x0011_0000,
                timer_hz: 1_000_000_000,
            }),
        };
        Machine {
            listed: 5,
            online: 4,
            pages: 51_200,
            free: 46_080,
            processor,
        }
    }

    /// The first process of an instance that has just started `elf`.
    pub(in super::super) fn instance(elf: &[u8], isa: TargetIsa, pid: u64) -> Vec<LinuxProcState> {
        let budget = &mut AllocBudget::unlimited();
        let file = LoadedFile::Memory(elf);
        let composed = compose_loaded(file, isa, WINDOW, true, budget, [7; 16]).unwrap();
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Clock { .. } => Ok(LoadedStop::Time(907_460_000_000)),
            _ => Err("reason=loaded_order"),
        };
        let shown = linux_first_shown(&mut enter, pid, &composed, budget).unwrap();
        let layout = (composed.image, composed.mmap, composed.restorer, WINDOW);
        alloc_linux_proc_state((pid, isa), layout, shown, None, None, budget).unwrap()
    }

    fn elf(isa: TargetIsa) -> Vec<u8> {
        let machine = match isa {
            TargetIsa::X86_64 => 62,
            TargetIsa::Aarch64 => 183,
        };
        three_segment_elf(machine, 6)
    }

    fn written(write: impl FnOnce(&mut Lines<'_>)) -> String {
        let budget = &mut AllocBudget::unlimited();
        let mut out = Lines::new(budget);
        write(&mut out);
        String::from_utf8(out.end().unwrap()).unwrap()
    }

    /// What a read of `path` gives.
    pub(in super::super) fn read_of(proc: &LinuxProcState, path: &str) -> Result<String, i64> {
        let budget = &mut AllocBudget::unlimited();
        let isa = proc.isa;
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Machine(out) => {
                *out = machine(isa);
                Ok(LoadedStop::MemoryOk(0))
            }
            _ => Err("reason=loaded_order"),
        };
        let found = find(proc, path).map_err(|missing| missing.errno)?;
        let bytes = text::<NoLoadedIo>(&mut enter, proc, None, found, budget).unwrap()?;
        Ok(String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn fos_tak1_task_paths_follow_a_thread_and_expire_with_it() {
        use linux_abi::common::clone::{
            CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM,
        };
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut instance = instance(&elf(isa), isa, 4);
            let proc = &mut instance[0];
            let budget = &mut AllocBudget::unlimited();
            let regions = lone_regions(budget);
            let home = at_root(&regions);
            let mut enter = |step: LoadedStep<'_>| match step {
                LoadedStep::Thread { slot: 0, .. }
                | LoadedStep::SwitchThread { slot: 0, .. }
                | LoadedStep::Fork { slot: 1, .. } => Ok(LoadedStop::MemoryOk(0)),
                LoadedStep::Space { slot: Some(1) } => Ok(LoadedStop::Space(1)),
                LoadedStep::Clock { .. } => Ok(LoadedStop::Time(907_461_000_000)),
                LoadedStep::ReadUser { va, dst } => {
                    let name = if va == 1 {
                        b"captain".as_slice()
                    } else {
                        b"navigator"
                    };
                    dst.fill(0);
                    dst[..name.len()].copy_from_slice(name);
                    Ok(LoadedStop::MemoryOk(dst.len()))
                }
                _ => Err("reason=loaded_order"),
            };
            let listing = |proc: &LinuxProcState, path: &str| {
                let dir = find(proc, path).unwrap();
                let bytes = records(proc, dir, &mut AllocBudget::unlimited()).unwrap();
                let mut names = Vec::new();
                let mut at = 0;
                while at < bytes.len() {
                    let rec = ext4_record(&bytes, at).unwrap();
                    if rec.ino != 0 {
                        names.push(String::from_utf8(rec.name.to_vec()).unwrap());
                    }
                    at = rec.next;
                }
                names
            };
            assert_eq!(set_name(&mut enter, proc, 1), Ok(0));
            let flags = CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD;
            let args = [flags, WINDOW.base + PAGE as u64, 0, 0, 0, 0];
            assert!(matches!(
                linux_clone(&mut enter, proc, home, args, budget),
                Ok(LinuxTurn::Return(5))
            ));
            assert_eq!(listing(proc, "proc/self/task"), [".", "..", "4", "5"]);
            let peer = find(proc, "proc/self/task/5/comm").unwrap();
            assert_ne!(
                peer.ino(),
                find(proc, "proc/self/task/4/comm").unwrap().ino()
            );
            assert!(find(proc, "proc/self/task/5/task").is_err());
            let wake = linux_switch_thread(&mut enter, proc, 0, Some(LinuxWake::Return(5)), None);
            assert!(matches!(wake, Ok(LinuxWake::Return(0))));
            assert_eq!(find(proc, "proc/thread-self/comm"), Ok(peer));
            assert_eq!(
                peer.path(&mut [0; BOOT_MAX_NORM_PATH]),
                "proc/4/task/5/comm"
            );
            assert_eq!(read_of(proc, "proc/thread-self/comm").unwrap(), "captain\n");
            assert_eq!(set_name(&mut enter, proc, 2), Ok(0));
            proc.own_signals().block(1);
            assert_eq!(
                read_of(proc, "proc/self/task/5/comm").unwrap(),
                "navigator\n"
            );
            assert_eq!(read_of(proc, "proc/self/comm").unwrap(), "captain\n");
            for (path, id, blocked) in [("proc/self", 4, 0), ("proc/thread-self", 5, 1)] {
                let status = read_of(proc, &std::format!("{path}/status")).unwrap();
                for (key, value) in [
                    ("Pid", id),
                    ("NSpid", id),
                    ("Tgid", 4),
                    ("NStgid", 4),
                    ("Threads", 2),
                ] {
                    assert!(
                        status
                            .lines()
                            .any(|line| line == std::format!("{key}:\t{value}")),
                        "{status}"
                    );
                }
                assert!(
                    status.contains(&std::format!("SigBlk:\t{blocked:016x}\n")),
                    "{status}"
                );
                let stat = read_of(proc, &std::format!("{path}/stat")).unwrap();
                assert_eq!(stat.split_whitespace().nth(19), Some("2"));
                assert!(stat.starts_with(&std::format!("{id} (")));
            }
            assert!(matches!(
                linux_fork(&mut enter, proc, home, (0, LinuxFork::Copy), budget),
                Ok(LinuxTurn::Return(6))
            ));
            assert_eq!(read_of(proc, "proc/6/comm").unwrap(), "navigator\n");
            assert_eq!(listing(proc, "proc/6/task"), [".", "..", "6"]);
            assert!(find(proc, "proc/6/task/5/comm").is_err());
            assert!(find(proc, "proc/4/task/6/comm").is_err());
            assert!(matches!(
                linux_end_thread(&mut enter, proc, 11),
                Ok(LinuxTurn::Woke(LinuxWake::Return(5)))
            ));
            assert_eq!(listing(proc, "proc/self/task"), [".", "..", "4"]);
            assert_eq!(read_of(proc, "proc/thread-self/comm").unwrap(), "captain\n");
            assert_eq!(read_of(proc, "proc/4/task/5/comm"), Err(-LINUX_ENOENT));
            let stale = text::<NoLoadedIo>(&mut enter, proc, None, peer, budget);
            assert_eq!(stale, Ok(Err(-LINUX_ESRCH)));

            // The leader can go first. A distinct entry for the zombie
            // stays until group exit. Only the peer can run.
            assert!(matches!(
                linux_clone(&mut enter, proc, home, args, budget),
                Ok(LinuxTurn::Return(7))
            ));
            assert!(matches!(
                linux_end_thread(&mut enter, proc, 17),
                Ok(LinuxTurn::Woke(LinuxWake::Return(0)))
            ));
            assert_eq!(listing(proc, "proc/self/task"), [".", "..", "4", "7"]);
            let leader = read_of(proc, "proc/self/stat").unwrap();
            assert!(leader.starts_with("4 (captain) Z "), "{leader}");
            assert_eq!(leader.split_whitespace().nth(19), Some("2"));
            assert_eq!(leader.split_whitespace().nth(51), Some("4352"));
            let survivor = read_of(proc, "proc/thread-self/stat").unwrap();
            assert!(survivor.starts_with("7 (captain) R "), "{survivor}");
            assert_eq!(survivor.split_whitespace().nth(19), Some("2"));
            assert_eq!(survivor.split_whitespace().nth(51), Some("0"));
            assert_eq!(read_of(proc, "proc/4/task/5/comm"), Err(-LINUX_ENOENT));
        }
    }

    /// `stat` against the line that a Linux 6.12 guest wrote for `busybox`.
    #[test]
    fn fos_9xdjs_2_stat_line_is_the_recorded_one() {
        let recorded = "1137 (busybox) R 458 0 0 0 -1 4194304 48 0 0 0 0 0 0 0 20 0 1 0 90746 \
            1728512 201 18446744073709551615 94898107101184 94898107728332 140725226705968 0 0 0 \
            0 0 0 0 0 0 17 0 0 0 0 0 0 94898107873296 94898107887664 94898809532416 \
            140725226712947 140725226712980 140725226712980 140725226713067 0\n";
        let program = Program {
            code: (94_898_107_101_184, 94_898_107_728_332),
            data: (94_898_107_873_296, 94_898_107_887_664),
            stack: 140_725_226_705_968,
            args: (140_725_226_712_947, 140_725_226_712_980),
            env: (140_725_226_712_980, 140_725_226_713_067),
            ..Program::default()
        };
        let mut about = About {
            pid: 1137,
            tgid: 1137,
            threads: 1,
            ppid: 458,
            group: 0,
            state: State::Running,
            comm: b"busybox",
            started: 90_746 * TICK + TICK - 1,
            signals: [0; 5],
            exit: 0,
            cpus: 1,
            live: Some(Live {
                program: &program,
                pages: Pages {
                    all: 422,
                    resident: 201,
                    ..Pages::default()
                },
                brk: 94_898_809_532_416,
                umask: 0o22,
                no_new_privs: false,
                filters: 0,
            }),
        };
        // Nothing here counts the flags and the faults.
        let mut fields: Vec<_> = recorded.split(' ').collect();
        assert_eq!(fields.len(), 52);
        (fields[8], fields[9]) = ("0", "0");
        assert_eq!(written(|out| write_stat(out, &about)), fields.join(" "));

        // A process that ended with `exit(3)`, and a name that looks like more
        // fields, which stands as it is.
        about.live = None;
        about.state = State::Zombie;
        about.exit = 3 << 8;
        about.comm = b"a) b\n";
        about.signals = [1 << 8, 1 << 40 | 1, 1 << 12, 1 << 16, 1 << 3];
        let line = written(|out| write_stat(out, &about));
        let rest = line.strip_prefix("1137 (a) b\n) Z 458 ").unwrap();
        let fields: Vec<_> = rest.trim_end().split(' ').collect();
        assert_eq!(fields.len(), 48);
        assert_eq!(
            fields[17..22],
            ["90746", "0", "0", "18446744073709551615", "0"]
        );
        assert_eq!(fields[26..31], ["256", "1", "4096", "65536", "0"]);
        assert_eq!(fields[40..], ["0", "0", "0", "0", "0", "0", "0", "768"]);
    }

    /// `status` against the lines that the same guests wrote. Not here are the
    /// lines this kernel leaves out, and what differs is said beside it.
    #[test]
    fn fos_9xdjs_2_status_has_the_recorded_lines() {
        let program = Program::default();
        let mut about = About {
            pid: 1139,
            tgid: 1139,
            threads: 1,
            ppid: 458,
            group: 0,
            state: State::Running,
            comm: b"busybox",
            started: 0,
            signals: [0; 5],
            exit: 0,
            cpus: 1,
            live: Some(Live {
                program: &program,
                pages: Pages {
                    all: 422,
                    resident: 219,
                    data: 22,
                    stack: 33,
                    runs: 243,
                    code: 154,
                },
                brk: 0,
                umask: 0o22,
                no_new_privs: false,
                filters: 0,
            }),
        };
        // Root there; a table of 64, some memory shared, all capabilities and
        // three switches there.
        let head = "Name:\tbusybox\nUmask:\t0022\nState:\tR (running)\nTgid:\t1139\nNgid:\t0\n\
            Pid:\t1139\nPPid:\t458\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n\
            Gid:\t1000\t1000\t1000\t1000\nFDSize:\t256\nGroups:\t \nNStgid:\t1139\nNSpid:\t1139\n\
            NSpgid:\t0\nNSsid:\t0\nKthread:\t0\nVmSize:\t    1688 kB\nVmLck:\t       0 kB\n\
            VmPin:\t       0 kB\nVmRSS:\t     876 kB\nRssAnon:\t     876 kB\n\
            RssFile:\t       0 kB\nRssShmem:\t       0 kB\nVmData:\t      88 kB\n\
            VmStk:\t     132 kB\nVmExe:\t     616 kB\nVmLib:\t     356 kB\n\
            VmSwap:\t       0 kB\nHugetlbPages:\t       0 kB\nCoreDumping:\t0\nThreads:\t1\n\
            SigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\n\
            SigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\nCapInh:\t0000000000000000\n\
            CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n\
            CapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n\
            Cpus_allowed:\t1\nCpus_allowed_list:\t0\n";
        let tail = "Mems_allowed_list:\t0\nvoluntary_ctxt_switches:\t0\n\
            nonvoluntary_ctxt_switches:\t0\n";
        for (isa, nodes) in [
            (TargetIsa::X86_64, "Mems_allowed:\t00000000,00000001\n"),
            (TargetIsa::Aarch64, "Mems_allowed:\t1\n"),
        ] {
            let got = written(|out| write_status(out, &about, isa));
            assert_eq!(got, [head, nodes, tail].concat());
        }

        // What is not zero lands in its own line.
        if let Some(live) = &mut about.live {
            (live.no_new_privs, live.filters) = (true, 3);
        }
        (about.signals, about.cpus) = ([1, 2, 4, 8, 16], 2);
        let got = written(|out| write_status(out, &about, TargetIsa::X86_64));
        for line in [
            "SigPnd:\t0000000000000001",
            "ShdPnd:\t0000000000000010",
            "SigBlk:\t0000000000000002",
            "SigIgn:\t0000000000000004",
            "SigCgt:\t0000000000000008",
            "NoNewPrivs:\t1",
            "Seccomp:\t2",
            "Seccomp_filters:\t3",
            "Cpus_allowed:\t3",
            "Cpus_allowed_list:\t0-1",
        ] {
            assert!(got.lines().any(|own| own == line), "{line}\n{got}");
        }

        // One that ended has no memory, and a name that would start a line of
        // its own does not.
        about.live = None;
        about.state = State::Zombie;
        about.comm = b"x\\y\nPid:\t1";
        let got = written(|out| write_status(out, &about, TargetIsa::Aarch64));
        assert!(
            got.starts_with("Name:\tx\\\\y\\nPid:\t1\nState:\tZ (zombie)\nTgid:\t1139\n"),
            "{got}"
        );
        assert!(
            got.contains("\nFDSize:\t0\n") && !got.contains("Vm"),
            "{got}"
        );
    }

    /// `maps` of a program with three segments, and what `stat` says of the
    /// same memory.
    #[test]
    fn fos_9xdjs_2_maps_follow_the_memory_of_the_process() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let elf = elf(isa);
            let mut instance = instance(&elf, isa, 4);
            let proc = &mut instance[0];
            let maps = read_of(proc, "proc/self/maps").unwrap();
            let lines: Vec<_> = maps.lines().map(ToString::to_string).collect();
            let base = WINDOW.base;
            let line = |from: u64, to: u64, rest: &str| {
                std::format!("{:08x}-{:08x} {rest}", base + from, base + to)
            };
            // The program came with the boot image, so it has no path.
            assert_eq!(lines[0], line(0, 0x1000, "r--p 00000000 00:00 0 "));
            assert_eq!(lines[1], line(0x1000, 0x2000, "r-xp 00000000 00:00 0 "));
            assert_eq!(lines[2], line(0x2000, 0x3000, "rw-p 00000000 00:00 0 "));
            assert_eq!(lines[3], line(0x3000, 0x4000, "rw-p 00000000 00:00 0 "));
            let stack = lines.last().unwrap();
            assert_eq!(stack.find("[stack]"), Some(73), "{maps}");
            assert!(stack.contains(" rw-p 00000000 00:00 0 "), "{maps}");
            // From the lowest address up, and nothing twice.
            let ends = |line: &String| {
                let (range, _) = line.split_once(' ').unwrap();
                let (from, to) = range.split_once('-').unwrap();
                let hex = |text| u64::from_str_radix(text, 16).unwrap();
                (hex(from), hex(to))
            };
            assert!(
                lines
                    .windows(2)
                    .all(|pair| ends(&pair[0]).1 <= ends(&pair[1]).0),
                "{maps}"
            );
            let all: u64 = lines.iter().map(|line| ends(line).1 - ends(line).0).sum();
            let stat = read_of(proc, "proc/self/stat").unwrap();
            let fields: Vec<_> = stat.trim_end().split(' ').collect();
            // Its parent is the zone's own first process, as `getppid` says.
            assert_eq!(fields[..4], ["4", "(init)", "R", "1"]);
            assert_eq!(fields[21..23], ["90746", &all.to_string()]);
            let from_file = [base + 0x1000, base + 0x1020].map(|at| at.to_string());
            assert_eq!(fields[25..27], from_file);

            // The same program from the volume has its path on every page that
            // holds bytes of it.
            let shown = proc.shown.of_mut(4).unwrap();
            let program = shown.program.copy(&mut AllocBudget::unlimited()).unwrap();
            shown.runs(
                Name::of_path("/data/bin/hello"),
                ("data/bin/hello", 23),
                program,
            );
            let maps = read_of(proc, "proc/4/maps").unwrap();
            let gone = "/data/bin/hello (deleted)";
            let of_file: Vec<_> = maps.lines().filter(|line| line.ends_with(gone)).collect();
            assert_eq!(of_file.len(), 3, "{maps}");
            for (own, offset) in of_file.iter().zip(["00000000", "00001000", "00002000"]) {
                assert!(own.contains(&std::format!(" {offset} 00:01 23 ")), "{maps}");
                assert_eq!(own.find("/data"), Some(73), "{maps}");
            }
            let zeros = line(0x3000, 0x4000, "rw-p 00000000 00:00 0 ");
            assert!(maps.lines().any(|line| line == zeros), "{maps}");

            // A page that the program maps and one that it gives back.
            let before = maps.lines().count();
            let third = proc.pool().start + 2;
            proc.mmap_mark(third..third + 1, true, false);
            let maps = read_of(proc, "proc/self/maps").unwrap();
            let at = proc.task.mmap_base - base + 2 * PAGE as u64;
            let taken = line(at, at + PAGE as u64, "---p 00000000 00:00 0 ");
            assert!(maps.lines().any(|line| line == taken), "{maps}");
            assert_eq!(maps.lines().count(), before + 1);
            proc.mmap_mark(third..third + 1, false, false);
            assert_eq!(
                read_of(proc, "proc/self/maps").unwrap().lines().count(),
                before
            );
        }
    }

    /// `cpuinfo` against the blocks that the same guests wrote, for every
    /// processor that runs and no other.
    #[test]
    fn fos_9xdjs_2_cpuinfo_is_that_of_the_machine() {
        let recorded = |name: &&str| X86_RECORDED.split(' ').any(|own| own == *name);
        let names = X86_FLAGS.iter().flat_map(|flags| flags.iter());
        let names: Vec<_> = names
            .map(|flag| core::str::from_utf8(flag.1).unwrap())
            .collect();
        let shown: Vec<_> = names.iter().copied().filter(recorded).collect();
        // In the order that Linux has them.
        let order: Vec<_> = X86_RECORDED
            .split(' ')
            .filter(|name| names.contains(name))
            .collect();
        assert_eq!(shown, order);
        assert_eq!(shown.len(), 35);
        let flags = shown.join(" ");
        let x86 = std::format!(
            "vendor_id\t: AuthenticAMD\ncpu family\t: 6\nmodel\t\t: 6\n\
            model name\t: QEMU TCG CPU version 2.5+\nstepping\t: 3\nfpu\t\t: yes\n\
            fpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: {flags}\n\
            clflush size\t: 64\ncache_alignment\t: 64\n\
            address sizes\t: 40 bits physical, 57 bits virtual\npower management:\n\n"
        );
        let arm = "BogoMIPS\t: 2000.00\nFeatures\t: fp asimd aes pmull sha1 sha2 crc32 atomics \n\
            CPU implementer\t: 0x00\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0x051\n\
            CPU revision\t: 0\n\n";
        for (isa, block) in [(TargetIsa::X86_64, x86.as_str()), (TargetIsa::Aarch64, arm)] {
            let instance = instance(&elf(isa), isa, 4);
            let want: String = (0..4)
                .map(|number| std::format!("processor\t: {number}\n{block}"))
                .collect();
            assert_eq!(read_of(&instance[0], "proc/cpuinfo").unwrap(), want);
            let cpus = |name: &str| {
                let path = std::format!("sys/devices/system/cpu/{name}");
                read_of(&instance[0], &path).unwrap()
            };
            assert_eq!(cpus("online"), "0-3\n");
            assert_eq!(cpus("present"), "0-4\n");
            assert_eq!(cpus("possible"), "0-4\n");
        }
    }

    /// Whole amounts of memory in the columns of the recording, and names that
    /// all are in it.
    #[test]
    fn fos_9xdjs_2_meminfo_adds_up() {
        let isa = TargetIsa::X86_64;
        let got = written(|out| write_meminfo(out, &machine(isa)));
        assert_eq!(
            got,
            "MemTotal:         204800 kB\nMemFree:          184320 kB\n\
            MemAvailable:     184320 kB\nBuffers:               0 kB\n\
            Cached:                0 kB\nSwapCached:            0 kB\n\
            SwapTotal:             0 kB\nSwapFree:              0 kB\n\
            Dirty:                 0 kB\nWriteback:             0 kB\n\
            Shmem:                 0 kB\n"
        );
        assert_eq!(read_of(&instance_of(isa)[0], "proc/meminfo").unwrap(), got);
        // More free than there is must not show.
        let odd = Machine {
            pages: 4,
            free: 9,
            ..machine(isa)
        };
        let got = written(|out| write_meminfo(out, &odd));
        assert!(got.contains("MemFree:              16 kB\n"), "{got}");
    }

    #[test]
    fn fos_9xdjs_2_processor_sets_and_lists() {
        for (count, mask, list) in [
            (1, "1", "0\n"),
            (2, "3", "0-1\n"),
            (31, "7fffffff", "0-30\n"),
            (32, "ffffffff", "0-31\n"),
            (33, "1,ffffffff", "0-32\n"),
            (65, "1,ffffffff,ffffffff", "0-64\n"),
        ] {
            assert_eq!(written(|out| write_mask(out, count)), mask);
            assert_eq!(written(|out| write_list(out, count)), list);
        }
    }

    /// Every path of Tier 0 by the mode, the owner and the size that a Linux
    /// guest has for it, and what `path` says of it.
    #[test]
    fn fos_9xdjs_2_every_tier_0_path_is_there() {
        let isa = TargetIsa::Aarch64;
        let instance = instance(&elf(isa), isa, 4);
        let proc = &instance[0];
        let mut inodes = Vec::new();
        for (path, mode, owner, size, canonical) in [
            ("proc", 0o40555, 0, 0, "proc"),
            ("proc/self", 0o120_777, 0, 0, "proc/self"),
            ("proc/4", 0o40555, 1000, 0, "proc/4"),
            ("proc/self/maps", 0o100_444, 1000, 0, "proc/4/maps"),
            ("proc/self/auxv", 0o100_400, 1000, 0, "proc/4/auxv"),
            ("proc/self/exe", 0o120_777, 1000, 0, "proc/4/exe"),
            ("proc/self/fd", 0o40500, 1000, 3, "proc/4/fd"),
            ("proc/self/fd/0", 0o120_500, 1000, 64, "proc/4/fd/0"),
            ("proc/self/fd/1", 0o120_300, 1000, 64, "proc/4/fd/1"),
            ("proc/self/cmdline", 0o100_444, 1000, 0, "proc/4/cmdline"),
            ("proc/self/stat", 0o100_444, 1000, 0, "proc/4/stat"),
            ("proc/self/status", 0o100_444, 1000, 0, "proc/4/status"),
            ("proc/self/comm", 0o100_644, 1000, 0, "proc/4/comm"),
            ("proc/self/task", 0o40555, 1000, 0, "proc/4/task"),
            ("proc/self/task/4", 0o40555, 1000, 0, "proc/4/task/4"),
            (
                "proc/thread-self/comm",
                0o100_644,
                1000,
                0,
                "proc/4/task/4/comm",
            ),
            (
                "proc/self/task/4/stat",
                0o100_444,
                1000,
                0,
                "proc/4/task/4/stat",
            ),
            ("proc/cpuinfo", 0o100_444, 0, 0, "proc/cpuinfo"),
            ("proc/meminfo", 0o100_444, 0, 0, "proc/meminfo"),
            (
                "proc/sys/kernel/osrelease",
                0o100_444,
                0,
                0,
                "proc/sys/kernel/osrelease",
            ),
            ("sys", 0o40555, 0, 0, "sys"),
            (
                "sys/devices/system/cpu",
                0o40755,
                0,
                0,
                "sys/devices/system/cpu",
            ),
            (
                "sys/devices/system/cpu/online",
                0o100_444,
                0,
                4096,
                "sys/devices/system/cpu/online",
            ),
            (
                "sys/devices/system/cpu/present",
                0o100_444,
                0,
                4096,
                "sys/devices/system/cpu/present",
            ),
            (
                "sys/devices/system/cpu/possible",
                0o100_444,
                0,
                4096,
                "sys/devices/system/cpu/possible",
            ),
            ("dev/null", 0o20666, 0, 0, "dev/null"),
            ("dev/zero", 0o20666, 0, 0, "dev/zero"),
            ("dev/full", 0o20666, 0, 0, "dev/full"),
            ("dev/random", 0o20666, 0, 0, "dev/random"),
            ("dev/urandom", 0o20666, 0, 0, "dev/urandom"),
            ("dev/tty", 0o20666, 0, 0, "dev/tty"),
            ("dev/fd", 0o120_777, 0, 13, "dev/fd"),
            ("dev/stdin", 0o120_777, 0, 15, "dev/stdin"),
            ("dev/stdout", 0o120_777, 0, 15, "dev/stdout"),
            ("dev/stderr", 0o120_777, 0, 15, "dev/stderr"),
            ("dev/shm", 0o41777, 0, 40, "dev/shm"),
        ] {
            let found = find(proc, path).unwrap_or_else(|_| panic!("{path}"));
            let stat = stat(proc, found, 0).unwrap();
            let got = (stat.mode, owner_of(stat.ino), stat.size);
            assert_eq!(got, (mode, owner, size), "{path}");
            assert_eq!(found.path(&mut [0; BOOT_MAX_NORM_PATH]), canonical);
            assert_eq!(find(proc, canonical), Ok(found), "{path}");
            assert!(!inodes.contains(&stat.ino), "{path}");
            inodes.push(stat.ino);
        }
        let device = |path: &str| stat(proc, find(proc, path).unwrap(), 0).unwrap().special;
        assert_eq!(
            ["dev/null", "dev/zero", "dev/tty", "dev/console", "dev/shm"].map(device),
            [(1, 3), (1, 5), (5, 0), (5, 1), (0, 0)]
        );
        let said = |path: &str| {
            let mut text = [0; 64];
            let mut out = BoundedSlice::new(&mut text);
            let done = link::<NoLoadedIo>(proc, None, find(proc, path).unwrap(), &mut out);
            done.map(|()| String::from_utf8(out.as_slice().to_vec()).unwrap())
        };
        assert_eq!(said("proc/self").unwrap(), "4");
        assert_eq!(said("proc/thread-self").unwrap(), "4/task/4");
        assert_eq!(said("dev/fd").unwrap(), "/proc/self/fd");
        assert_eq!(said("dev/stderr").unwrap(), "/proc/self/fd/2");
        assert_eq!(said("proc/self/fd/1").unwrap(), "/dev/console");
        assert_eq!(said("proc/self/maps"), Err(-LINUX_EINVAL));
        assert_eq!(
            read_of(proc, "proc/sys/kernel/osrelease").unwrap(),
            "6.12.0-frankenos\n"
        );
        assert_eq!(read_of(proc, "proc/self/comm").unwrap(), "init\n");
        assert_eq!(read_of(proc, "proc/self/task/4/comm").unwrap(), "init\n");
    }

    /// Nothing leads out of the zone: neither to a process that is not the
    /// instance's nor to a name that this kernel does not have, and only what
    /// Linux may have is a gap.
    #[test]
    fn fos_9xdjs_2_what_is_not_the_zones_is_not_there() {
        let isa = TargetIsa::X86_64;
        let mut instance = instance(&elf(isa), isa, 4);
        let proc = &mut instance[0];
        for (path, errno, why) in [
            ("proc/1", LINUX_ENOENT, Why::Absent),
            ("proc/1/maps", LINUX_ENOENT, Why::Absent),
            ("proc/0", LINUX_ENOENT, Why::Absent),
            ("proc/04", LINUX_ENOENT, Why::Unlisted),
            ("proc/+4", LINUX_ENOENT, Why::Unlisted),
            ("proc/self/task/5", LINUX_ENOENT, Why::Absent),
            ("proc/self/task/4/task", LINUX_ENOENT, Why::Unlisted),
            ("proc/self/fd/3", LINUX_ENOENT, Why::Absent),
            ("proc/self/fd/x", LINUX_ENOENT, Why::Absent),
            ("proc/self/mem", LINUX_ENOENT, Why::Unlisted),
            ("proc/self/maps/x", LINUX_ENOTDIR, Why::Absent),
            ("proc/kallsyms", LINUX_ENOENT, Why::Unlisted),
            ("sys/class", LINUX_ENOENT, Why::Unlisted),
            ("dev/mem", LINUX_ENOENT, Why::Unlisted),
            ("etc/shadow", LINUX_ENOENT, Why::Outside),
            ("boot", LINUX_ENOENT, Why::Outside),
        ] {
            let missing = find(proc, path).unwrap_err();
            assert_eq!((missing.errno, missing.why), (-errno, why), "{path}");
        }
        // One record for one name, whichever process the path goes through.
        let names = |proc: &LinuxProcState| proc.unlisted.count;
        let ask = |proc: &mut LinuxProcState, path: &str| {
            let what = find(proc, path).unwrap_err();
            missing::<NoLoadedIo>(proc, None, what, path)
        };
        assert_eq!(ask(proc, "proc/1"), -LINUX_ENOENT);
        assert_eq!(names(proc), 0);
        assert_eq!(ask(proc, "proc/self/mem"), -LINUX_ENOENT);
        assert_eq!(ask(proc, "proc/4/mem"), -LINUX_ENOENT);
        assert_eq!(names(proc), 1);
        for number in 0..40 {
            ask(proc, &std::format!("dev/none{number}"));
        }
        assert_eq!(names(proc), 32);
    }

    fn instance_of(isa: TargetIsa) -> Vec<LinuxProcState> {
        instance(&elf(isa), isa, 4)
    }

    /// Each bit of `layers` is a rule set of Landlock that binds the process. A
    /// program learns what another one has open only if none binds it alone.
    #[test]
    fn fos_gmu0o_3_7_what_a_process_has_is_for_those_with_no_rules_of_their_own() {
        let isa = TargetIsa::X86_64;
        let mut instance = instance(&elf(isa), isa, 4);
        let proc = &mut instance[0];
        // Publish the child's /proc entry, its leader and inherited files
        // together, as on the guest. A parked context alone has no task view.
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Clock { .. } => Ok(LoadedStop::Time(907_461_000_000)),
            LoadedStep::Fork { slot: 0, .. } => Ok(LoadedStop::MemoryOk(0)),
            LoadedStep::Space { slot: Some(0) } => Ok(LoadedStop::Space(1)),
            _ => Err("reason=loaded_order"),
        };
        let budget = &mut AllocBudget::unlimited();
        let regions = lone_regions(budget);
        let how = (0, LinuxFork::Copy);
        assert!(matches!(
            linux_fork(&mut enter, proc, at_root(&regions), how, budget),
            Ok(LinuxTurn::Return(5))
        ));
        assert_eq!(
            find(proc, "proc/5/task/4/fd/1").unwrap_err().errno,
            -LINUX_ENOENT
        );
        for (own, other, is_open) in [
            (0b00, 0b00, true),
            (0b00, 0b01, true),
            (0b01, 0b01, true),
            (0b01, 0b11, true),
            (0b01, 0b00, false),
            (0b01, 0b10, false),
            (0b11, 0b01, false),
        ] {
            proc.task.binds.layers = own;
            proc.parked[0].task.binds.layers = other;
            let lets_through = |path: &str| find(proc, path).unwrap().lets_through(proc);
            for path in ["fd/1", "exe", "task/5/fd/1", "task/5/exe"] {
                let path = std::format!("proc/5/{path}");
                assert_eq!(lets_through(&path), is_open, "{path}: {own} {other}");
            }
            for path in [
                "proc/4/fd/1",
                "proc/4/exe",
                "proc/self",
                "dev/stdin",
                "proc/5/fd",
                "proc/5/maps",
                "proc/5/status",
            ] {
                assert!(lets_through(path), "{path}: {own} {other}");
            }
            let below = find(proc, "proc/5/fd/1/x").unwrap_err();
            let (errno, why) = if is_open {
                (-LINUX_ENOTDIR, Why::Absent)
            } else {
                (-LINUX_EACCES, Why::Forbidden)
            };
            assert_eq!((below.errno, below.why), (errno, why), "{own} {other}");
        }
    }

    /// Strings lie in memory in the order of their numbers and touch, so the
    /// arguments are one piece of memory, as `cmdline` takes them.
    #[test]
    fn fos_9xdjs_2_a_program_has_its_strings_in_one_piece() {
        let budget = &mut AllocBudget::unlimited();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let elf = elf(isa);
            let args: [&[u8]; 3] = [b"box", b"", b"--all"];
            let env: [&[u8]; 2] = [b"HOME=/", b"LANG=C"];
            let given = Some(ProgramStart {
                argv: &args[..],
                envp: &env[..],
                name: b"../bin/hello",
                uid: GUEST_ID,
                gid: GUEST_ID,
            });
            let file = LoadedFile::Memory(&elf);
            let composed =
                compose_program(file, given, isa, WINDOW, true, budget, [7; 16]).unwrap();
            let program = Program::of(&composed, budget).unwrap();
            let bytes = |(from, to): (u64, u64)| {
                let at = |va: u64| (va - composed.image.sp) as usize;
                &composed.stack[at(from)..at(to)]
            };
            assert_eq!(bytes(program.args), b"box\0\0--all\0");
            assert_eq!(bytes(program.env), b"HOME=/\0LANG=C\0");
            assert_eq!(program.args.1, program.env.0);
            // The vector ends in a pair of zeros, and begins after the
            // environment's own zero.
            assert_eq!(program.auxv.len() % 16, 0);
            assert_eq!(program.auxv[program.auxv.len() - 16..], [0; 16]);
            let tag = |at: usize| u64::from_le_bytes(program.auxv[at..at + 8].try_into().unwrap());
            assert_ne!(tag(0), 0);
            // `AT_EXECFN` is the path as `execve` got it, whatever the arguments say, and lies
            // right after the last string (`fos-6e1q9`).
            assert_eq!(told(&program, 31), program.env.1);
            let end = program.env.1 + "../bin/hello\0".len() as u64;
            assert_eq!(bytes((program.env.1, end)), b"../bin/hello\0");
        }
    }

    /// The value of `tag` in the auxiliary vector.
    fn told(program: &Program, tag: u64) -> u64 {
        let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
        let mut pairs = program.auxv.as_chunks::<16>().0.iter();
        let pair = pairs.find(|pair| word(&pair[..8]) == tag);
        word(&pair.unwrap_or_else(|| panic!("no tag {tag}"))[8..])
    }

    /// `fos-6e1q9`: whatever a program from the data volume asks for its own name, it learns the
    /// path under which it finds itself. With the volume's own path, `bin/hello`, it found nothing.
    #[test]
    fn fos_6e1q9_a_pinned_program_learns_where_it_finds_itself() {
        let budget = &mut AllocBudget::unlimited();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let elf = elf(isa);
            let digest = fos_kernel_crypto::sha256::sha256(&elf);
            let digest: String = digest
                .iter()
                .map(|byte| std::format!("{byte:02x}"))
                .collect();
            let text = std::format!("path=bin/hello\nsha256={digest}\narg=-v\n");
            let pin = ProgramPin::parse(text.into_bytes()).unwrap();
            let mut io = SimLoadedIo::new(b"");
            io.ext4_mkdir("bin").unwrap();
            io.ext4_write_sync_file("bin/hello", &elf).unwrap();
            let ino = io.ext4_stat("bin/hello").unwrap().ino;
            let file = ProgramSource::Volume(&pin).open(Some(&mut io), budget);
            let composed =
                compose_loaded(file.unwrap(), isa, WINDOW, true, budget, [7; 16]).unwrap();
            let mut enter = |step: LoadedStep<'_>| match step {
                LoadedStep::Clock { .. } => Ok(LoadedStop::Time(0)),
                _ => Err("reason=loaded_order"),
            };
            let shown = linux_first_shown(&mut enter, 4, &composed, budget).unwrap();
            let shown = shown.of(4).unwrap();
            let stack = |va: u64| &composed.stack[(va - composed.image.sp) as usize..];
            let (from, to) = shown.program.args;
            // `argv` and so `/proc/self/cmdline`.
            let argv = &stack(from)[..(to - from) as usize];
            assert_eq!(argv, b"/data/bin/hello\0-v\0");
            let name = stack(told(&shown.program, 31));
            assert!(name.starts_with(b"/data/bin/hello\0"), "AT_EXECFN");
            // `/proc/self/exe`, kept without its first `/`.
            assert_eq!((shown.exe(), shown.exe_ino), (&b"data/bin/hello"[..], ino));
            for tag in [11, 12, 13, 14] {
                assert_eq!(told(&shown.program, tag), u64::from(GUEST_ID), "tag {tag}");
            }
        }
    }

    #[test]
    fn fos_pi9y_the_console_writes_to_the_same_limit_as_linux() {
        use linux_abi::common::ioctl::{TCGETS, TIOCGWINSZ};
        use linux_abi::common::layout::winsize;

        for (isa, initial) in [
            (TargetIsa::X86_64, linux_abi::x86_64::CONSOLE_TERMIOS),
            (TargetIsa::Aarch64, linux_abi::aarch64::CONSOLE_TERMIOS),
        ] {
            let mut instance = instance_of(isa);
            let proc = &mut instance[0];
            let edge = proc.window_base() + PAGE as u64;
            for (request, record) in [
                (TCGETS, initial.as_slice()),
                (TIOCGWINSZ, &[0; winsize::STRIDE]),
            ] {
                for fd in 0..=2 {
                    for left in 0..=record.len() + 1 {
                        let at = edge - left as u64;
                        let mut writes = Vec::new();
                        let mut enter = |step: LoadedStep<'_>| match step {
                            LoadedStep::WriteUser { va, src } if va == at => {
                                if src.len() > left {
                                    return Ok(LoadedStop::MemoryDenied);
                                }
                                writes.extend_from_slice(src);
                                Ok(LoadedStop::MemoryOk(src.len()))
                            }
                            _ => Err("unexpected step"),
                        };
                        let result = ioctl::<NoLoadedIo>(
                            &mut enter,
                            proc,
                            None,
                            (fd, fd),
                            (request | (1 << 40), at),
                        );
                        let fault = left < record.len();
                        let count = if !fault {
                            record.len()
                        } else if isa == TargetIsa::Aarch64 && left > 0 {
                            let width = size_of::<u64>();
                            (left / width * width).max(1)
                        } else {
                            left
                        };
                        assert_eq!(result, Ok(if fault { -LINUX_EFAULT } else { 0 }));
                        assert_eq!(writes, record[..count], "{isa:?} fd {fd} left {left}");
                    }
                }
            }
        }
    }

    /// A set of processors as big as the grant, whatever the machine has.
    #[test]
    fn fos_9xdjs_2_affinity_is_the_grant() {
        let isa = TargetIsa::X86_64;
        let mut instance = instance_of(isa);
        let proc = &mut instance[0];
        let base = proc.window_base() + 0x2000;
        for (cpus, bits) in [(1, 1u64), (2, 3), (4, 15)] {
            proc.cpus = cpus;
            let mut wrote = Vec::new();
            let mut ask = |proc: &mut LinuxProcState, pid, size, va| {
                let mut enter = |step: LoadedStep<'_>| match step {
                    LoadedStep::Machine(out) => {
                        *out = machine(isa);
                        Ok(LoadedStop::MemoryOk(0))
                    }
                    LoadedStep::WriteUser { va, src } if va >= base => {
                        wrote.push((va - base, src.to_vec()));
                        Ok(LoadedStop::MemoryOk(src.len()))
                    }
                    _ => Ok(LoadedStop::MemoryDenied),
                };
                let enter = &mut enter;
                let args = [pid, size, va, 0, 0, 0];
                let set = LinuxSyscall::SchedGetaffinity;
                let answer = calls::answer(&mut GuestCaller { enter, proc }, set, args);
                answer.unwrap().unwrap()
            };
            assert_eq!(ask(proc, 0, 128, base), 8);
            assert_eq!(ask(proc, 4, 8, base + 8), 8);
            for size in [0, 1, 4, 7, 12] {
                assert_eq!(ask(proc, 0, size, base), -LINUX_EINVAL);
            }
            assert_eq!(ask(proc, 0, 8, 0), -LINUX_EFAULT);
            assert_eq!(ask(proc, 5, 8, base), -LINUX_ESRCH);
            assert_eq!(ask(proc, u64::MAX, 8, base), -LINUX_ESRCH);
            let set = bits.to_le_bytes().to_vec();
            assert_eq!(wrote, [(0, set.clone()), (8, set)]);
            let status = read_of(proc, "proc/self/status").unwrap();
            let line = std::format!("\nCpus_allowed:\t{bits:x}\n");
            assert!(status.contains(&line), "{status}");
        }
        // There has to be room for all that the machine lists, not only for the grant.
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Machine(out) => {
                *out = machine(isa);
                out.listed = 65;
                Ok(LoadedStop::MemoryOk(0))
            }
            LoadedStep::WriteUser { src, .. } => Ok(LoadedStop::MemoryOk(src.len())),
            _ => Ok(LoadedStop::MemoryDenied),
        };
        let enter = &mut enter;
        let mut caller = GuestCaller { enter, proc };
        for (size, answer) in [(8, -LINUX_EINVAL), (16, 16)] {
            let args = [0, size, base, 0, 0, 0];
            let got = calls::answer(&mut caller, LinuxSyscall::SchedGetaffinity, args);
            assert_eq!(got, Ok(Some(answer)));
        }
    }

    /// The 112 bytes that `sysinfo` writes at the time `now`, as words.
    fn sysinfo_at(proc: &mut LinuxProcState, now: u64) -> [u64; 14] {
        let isa = proc.isa;
        let to = proc.window_base() + 0x2000;
        let mut wrote = Vec::new();
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Clock { until: 0 } => Ok(LoadedStop::Time(now)),
            LoadedStep::Machine(out) => {
                *out = machine(isa);
                Ok(LoadedStop::MemoryOk(0))
            }
            LoadedStep::WriteUser { va, src } if va == to => {
                wrote.push(src.to_vec());
                Ok(LoadedStop::MemoryOk(src.len()))
            }
            _ => Err("reason=loaded_order"),
        };
        assert_eq!(sysinfo(&mut enter, proc, to), Ok(0));
        let [wrote] = &wrote[..] else {
            panic!("{} writes", wrote.len());
        };
        let words: Vec<_> = wrote.as_chunks::<8>().0.to_vec();
        assert_eq!(wrote.len(), 112);
        core::array::from_fn(|at| u64::from_le_bytes(words[at]))
    }

    /// Every field, of which the memory is that of `/proc/meminfo` and the
    /// processes are those that run and those nobody waited for.
    #[test]
    fn fos_kz7jx_sysinfo_says_what_proc_says() {
        const SAMPLE_NS: u64 = 907_460_000_000;
        let budget = &mut AllocBudget::unlimited();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut instance = instance_of(isa);
            let proc = &mut instance[0];
            let same = |proc: &mut LinuxProcState, procs: u64| {
                let info = read_of(proc, "proc/meminfo").unwrap();
                let shown = |name: &str| {
                    let line = info.lines().find_map(|line| line.strip_prefix(name));
                    let amount = line.unwrap().trim_end_matches(" kB").trim();
                    amount.parse::<u64>().unwrap() * 1024
                };
                let (total, free) = (shown("MemTotal:"), shown("MemFree:"));
                assert_ne!(total, free);
                // Uptime and three loads. Total, free, shared, buffers and
                // two for swap. Processes, two for high memory, and the unit.
                let want = [908, 0, 0, 0, total, free, 0, 0, 0, 0, procs, 0, 0, 1];
                assert_eq!(sysinfo_at(proc, SAMPLE_NS), want);
            };
            // Exercise the rounding boundaries before the later process census.
            for (now, seconds) in [
                (0, 0),
                (1, 1),
                (999_999_999, 1),
                (1_000_000_000, 1),
                (1_000_000_001, 2),
            ] {
                assert_eq!(sysinfo_at(proc, now)[0], seconds);
            }
            same(proc, 1);

            // A child counts at once.
            let mut enter = |step: LoadedStep<'_>| match step {
                LoadedStep::Clock { until: 0 } => Ok(LoadedStop::Time(SAMPLE_NS)),
                LoadedStep::Fork { .. } => Ok(LoadedStop::MemoryOk(0)),
                LoadedStep::Space { slot: Some(0) } => Ok(LoadedStop::Space(5)),
                _ => Err("reason=loaded_order"),
            };
            let regions = lone_regions(budget);
            let home = at_root(&regions);
            let Ok(LinuxTurn::Return(child)) =
                linux_fork(&mut enter, proc, home, (0, LinuxFork::Copy), budget)
            else {
                panic!("no child");
            };
            same(proc, 2);
            // It ends, and counts until its parent waits for it.
            let parked = proc.parked.pop().unwrap();
            assert_eq!(parked.task.pid as i64, child);
            proc.ended.push(LinuxEnded {
                pid: parked.task.pid,
                ppid: parked.task.ppid,
                used: parked.task.usage.total(),
                status: 0,
            });
            same(proc, 2);
            let any = [u64::MAX, 0, 0, 0, 0, 0];
            let call = LoadedStop::MemoryOk(0);
            let waited = linux_wait4(&mut enter, proc, &any, call);
            assert!(matches!(waited, Ok(LinuxTurn::Return(pid)) if pid == child));
            same(proc, 1);
        }
    }

    /// All 112 bytes or none: a struct that ends at the last byte the program
    /// may write is answered in place, and one that ends a byte later, starts
    /// at 0 or runs past the end of the address space is EFAULT with nothing
    /// written.
    #[test]
    fn fos_kz7jx_sysinfo_writes_all_of_it_or_nothing() {
        const PAGE_BYTES: usize = 0x1000;
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut instance = instance_of(isa);
            let proc = &mut instance[0];
            let base = proc.window_base() + 0x2000;
            let end = base + PAGE_BYTES as u64;
            let ask = |proc: &mut LinuxProcState, at: u64| {
                let mut memory = [0xA5_u8; PAGE_BYTES];
                let mut enter = |step: LoadedStep<'_>| match step {
                    LoadedStep::Clock { until: 0 } => Ok(LoadedStop::Time(907_460_000_000)),
                    LoadedStep::Machine(out) => {
                        *out = machine(isa);
                        Ok(LoadedStop::MemoryOk(0))
                    }
                    LoadedStep::WriteUser { va, src }
                        if va >= base
                            && va.checked_add(src.len() as u64).is_some_and(|to| to <= end) =>
                    {
                        let from = (va - base) as usize;
                        memory[from..from + src.len()].copy_from_slice(src);
                        Ok(LoadedStop::MemoryOk(src.len()))
                    }
                    LoadedStep::WriteUser { .. } => Ok(LoadedStop::MemoryDenied),
                    _ => Err("reason=loaded_order"),
                };
                let answer = sysinfo(&mut enter, proc, at).unwrap();
                (answer, memory)
            };
            let want = sysinfo_at(proc, 907_460_000_000);
            let (answer, memory) = ask(proc, end - 112);
            assert_eq!(answer, 0);
            let (before, info) = memory.split_at(PAGE_BYTES - 112);
            assert!(before.iter().all(|&byte| byte == 0xA5));
            let words: Vec<u64> = info
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .collect();
            assert_eq!(words, want);
            for at in [end - 111, end, 0, u64::MAX - 50] {
                let (answer, memory) = ask(proc, at);
                assert_eq!(answer, -LINUX_EFAULT, "{at:#x}");
                assert!(memory.iter().all(|&byte| byte == 0xA5), "{at:#x}");
            }
        }
    }

    #[test]
    fn audit_zone_files_pid_wrap_fds_capacity_and_landlock_proc_fd_denial() {
        // 1. PID multiples of 262_144 (0x4_0000) must not wrap to sentinel 0 / UID 0.
        for subject in [1u64, 262_143, 262_144, 524_288] {
            let f = Found::of(subject, Node::Dir(Dir::Fds));
            assert_eq!(
                owner_of(f.ino()),
                OWNER,
                "pid {subject} must remain owned by OWNER"
            );
        }
        assert_eq!(owner_of(Found::zone(Node::Dir(Dir::Proc)).ino()), 0);

        // 2. records() on /proc/<pid>/fd must fit >83 open FDs without -ENOSPC.
        let mut instance = instance_of(TargetIsa::X86_64);
        let proc = &mut instance[0];
        let budget = &mut AllocBudget::unlimited();
        let fd0 = proc
            .alloc_fd(LinuxFd::Memory {
                minor: 3,
                readable: true,
                writable: true,
            })
            .expect("descriptor room");
        let slot = proc.task.descriptors.file(fd0).expect("open file slot");
        for number in 10..110 {
            proc.task.descriptors.name(number, slot);
        }
        let fds_dir = Found::of(proc.task.pid, Node::Dir(Dir::Fds));
        let listed = records(proc, fds_dir, budget).expect("100 open fds must fit in Dir::Fds");
        assert_eq!(listed.len(), EXT4_BLOCK_BYTES);

        // 3. A Landlock-confined task must be denied open("/proc/<other>/fd") unless O_PATH.
        let mut instance2 = instance_of(TargetIsa::X86_64);
        let proc2 = &mut instance2[0];
        let mut enter = |step: LoadedStep<'_>| match step {
            LoadedStep::Clock { .. } => Ok(LoadedStop::Time(907_461_000_000)),
            LoadedStep::Fork { .. } => Ok(LoadedStop::MemoryOk(0)),
            LoadedStep::Space { slot: Some(0) } => Ok(LoadedStop::Space(5)),
            _ => Err("reason=loaded_order"),
        };
        let regions = lone_regions(budget);
        assert!(matches!(
            linux_fork(
                &mut enter,
                proc2,
                at_root(&regions),
                (0, LinuxFork::Copy),
                budget
            ),
            Ok(LinuxTurn::Return(5))
        ));
        proc2.task.binds.layers = 0b01;
        proc2.parked[0].task.binds.layers = 0b00;
        let peer_fds = find(proc2, "proc/5/fd").unwrap();
        let denied = open::<NoLoadedIo>(
            &mut enter,
            proc2,
            None,
            peer_fds,
            How {
                access: 0,
                path_only: false,
                creates: false,
                truncates: false,
            },
            budget,
        )
        .unwrap();
        assert_eq!(denied, -LINUX_EACCES);
        // O_PATH remains permitted (matching /proc/<pid>/maps and auxv).
        let o_path = open::<NoLoadedIo>(
            &mut enter,
            proc2,
            None,
            peer_fds,
            How {
                access: 0,
                path_only: true,
                creates: false,
                truncates: false,
            },
            budget,
        )
        .unwrap();
        assert!(o_path >= 0);
    }
}
