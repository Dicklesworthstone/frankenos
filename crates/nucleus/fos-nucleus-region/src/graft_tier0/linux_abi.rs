//! GENERATED FILE — DO NOT HAND-EDIT (GOV.07 / plan §32.7).
//! Regenerate: `python3 scripts/gen_linux_abi.py --registry registries/linux_abi.toml
//! --consumer crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs`.
//! Registry SHA-256: a617d5d648afabf835d62681edb2f660cccf9756537527ac9836697896bce6ad
//! Each value is a row of `registries/linux_abi.toml`, which names its permitted source.

/// A system call with a registry row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Syscall {
    Getpid,
    Getppid,
    Getuid,
    Getgid,
    Geteuid,
    Getegid,
    Uname,
    Getcwd,
    MemfdCreate,
    Write,
    Pwrite64,
    Pread64,
    Lseek,
    Read,
    Ftruncate,
    Fsync,
    Fdatasync,
    Openat,
    Close,
    Pipe2,
    Writev,
    Readv,
    Exit,
    ExitGroup,
    Fstat,
    Mmap,
    Munmap,
    Brk,
    RtSigaction,
    RtSigprocmask,
    Ioctl,
    SchedYield,
    Dup,
    Socket,
    Connect,
    Accept,
    Sendto,
    Recvfrom,
    Shutdown,
    Bind,
    Listen,
    Getsockname,
    Getpeername,
    Socketpair,
    Setsockopt,
    Getsockopt,
    Fcntl,
    Chdir,
    Prctl,
    Getdents64,
    SetTidAddress,
    ClockGettime,
    EpollCtl,
    Mkdirat,
    Newfstatat,
    Unlinkat,
    Renameat,
    Faccessat,
    Ppoll,
    EpollPwait,
    TimerfdCreate,
    TimerfdSettime,
    TimerfdGettime,
    Accept4,
    Eventfd2,
    EpollCreate1,
    Dup3,
    Renameat2,
    Seccomp,
    Getrandom,
    LandlockCreateRuleset,
    LandlockAddRule,
    LandlockRestrictSelf,
    Stat,
    Lstat,
    Poll,
    Pipe,
    Dup2,
    Rename,
    Mkdir,
    Rmdir,
    Unlink,
    ArchPrctl,
    EpollWait,
    Eventfd,
    Open,
    Mprotect,
    RtSigreturn,
    Access,
    Select,
    Mremap,
    Msync,
    Mincore,
    Madvise,
    Shmget,
    Shmat,
    Shmctl,
    Pause,
    Nanosleep,
    Getitimer,
    Alarm,
    Setitimer,
    Sendfile,
    Sendmsg,
    Recvmsg,
    Clone,
    Fork,
    Vfork,
    Execve,
    Wait4,
    Kill,
    Semget,
    Semop,
    Semctl,
    Shmdt,
    Msgget,
    Msgsnd,
    Msgrcv,
    Msgctl,
    Flock,
    Truncate,
    Getdents,
    Fchdir,
    Creat,
    Link,
    Symlink,
    Readlink,
    Chmod,
    Fchmod,
    Chown,
    Fchown,
    Lchown,
    Umask,
    Gettimeofday,
    Getrlimit,
    Getrusage,
    Sysinfo,
    Times,
    Ptrace,
    Syslog,
    Setuid,
    Setgid,
    Setpgid,
    Getpgrp,
    Setsid,
    Setreuid,
    Setregid,
    Getgroups,
    Setgroups,
    Setresuid,
    Getresuid,
    Setresgid,
    Getresgid,
    Getpgid,
    Setfsuid,
    Setfsgid,
    Getsid,
    Capget,
    Capset,
    RtSigpending,
    RtSigtimedwait,
    RtSigqueueinfo,
    RtSigsuspend,
    Sigaltstack,
    Utime,
    Mknod,
    Uselib,
    Personality,
    Ustat,
    Statfs,
    Fstatfs,
    Sysfs,
    Getpriority,
    Setpriority,
    SchedSetparam,
    SchedGetparam,
    SchedSetscheduler,
    SchedGetscheduler,
    SchedGetPriorityMax,
    SchedGetPriorityMin,
    SchedRrGetInterval,
    Mlock,
    Munlock,
    Mlockall,
    Munlockall,
    Vhangup,
    ModifyLdt,
    PivotRoot,
    Sysctl,
    Adjtimex,
    Setrlimit,
    Chroot,
    Sync,
    Acct,
    Settimeofday,
    Mount,
    Umount2,
    Swapon,
    Swapoff,
    Reboot,
    Sethostname,
    Setdomainname,
    Iopl,
    Ioperm,
    CreateModule,
    InitModule,
    DeleteModule,
    GetKernelSyms,
    QueryModule,
    Quotactl,
    Nfsservctl,
    Getpmsg,
    Putpmsg,
    AfsSyscall,
    Tuxcall,
    Security,
    Gettid,
    Readahead,
    Setxattr,
    Lsetxattr,
    Fsetxattr,
    Getxattr,
    Lgetxattr,
    Fgetxattr,
    Listxattr,
    Llistxattr,
    Flistxattr,
    Removexattr,
    Lremovexattr,
    Fremovexattr,
    Tkill,
    Time,
    Futex,
    SchedSetaffinity,
    SchedGetaffinity,
    SetThreadArea,
    IoSetup,
    IoDestroy,
    IoGetevents,
    IoSubmit,
    IoCancel,
    GetThreadArea,
    LookupDcookie,
    EpollCreate,
    EpollCtlOld,
    EpollWaitOld,
    RemapFilePages,
    RestartSyscall,
    Semtimedop,
    Fadvise64,
    TimerCreate,
    TimerSettime,
    TimerGettime,
    TimerGetoverrun,
    TimerDelete,
    ClockSettime,
    ClockGetres,
    ClockNanosleep,
    Tgkill,
    Utimes,
    Vserver,
    Mbind,
    SetMempolicy,
    GetMempolicy,
    MqOpen,
    MqUnlink,
    MqTimedsend,
    MqTimedreceive,
    MqNotify,
    MqGetsetattr,
    KexecLoad,
    Waitid,
    AddKey,
    RequestKey,
    Keyctl,
    IoprioSet,
    IoprioGet,
    InotifyInit,
    InotifyAddWatch,
    InotifyRmWatch,
    MigratePages,
    Mknodat,
    Fchownat,
    Futimesat,
    Linkat,
    Symlinkat,
    Readlinkat,
    Fchmodat,
    Pselect6,
    Unshare,
    SetRobustList,
    GetRobustList,
    Splice,
    Tee,
    SyncFileRange,
    Vmsplice,
    MovePages,
    Utimensat,
    Signalfd,
    Fallocate,
    Signalfd4,
    InotifyInit1,
    Preadv,
    Pwritev,
    RtTgsigqueueinfo,
    PerfEventOpen,
    Recvmmsg,
    FanotifyInit,
    FanotifyMark,
    Prlimit64,
    NameToHandleAt,
    OpenByHandleAt,
    ClockAdjtime,
    Syncfs,
    Sendmmsg,
    Setns,
    Getcpu,
    ProcessVmReadv,
    ProcessVmWritev,
    Kcmp,
    FinitModule,
    SchedSetattr,
    SchedGetattr,
    KexecFileLoad,
    Bpf,
    Execveat,
    Userfaultfd,
    Membarrier,
    Mlock2,
    CopyFileRange,
    Preadv2,
    Pwritev2,
    PkeyMprotect,
    PkeyAlloc,
    PkeyFree,
    Statx,
    IoPgetevents,
    Rseq,
    Uretprobe,
    PidfdSendSignal,
    IoUringSetup,
    IoUringEnter,
    IoUringRegister,
    OpenTree,
    MoveMount,
    Fsopen,
    Fsconfig,
    Fsmount,
    Fspick,
    PidfdOpen,
    Clone3,
    CloseRange,
    Openat2,
    PidfdGetfd,
    Faccessat2,
    ProcessMadvise,
    EpollPwait2,
    MountSetattr,
    QuotactlFd,
    MemfdSecret,
    ProcessMrelease,
    FutexWaitv,
    SetMempolicyHomeNode,
    Cachestat,
    Fchmodat2,
    MapShadowStack,
    FutexWake,
    FutexWait,
    FutexRequeue,
    Statmount,
    Listmount,
    LsmGetSelfAttr,
    LsmSetSelfAttr,
    LsmListModules,
    Mseal,
    Setxattrat,
    Getxattrat,
    Listxattrat,
    Removexattrat,
}

/// Typed argument kind for generated Graft decoders and LAB.09 fuzzing (§14.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArgKind {
    Fd,
    DirFd,
    Ptr,
    MutPtr,
    CStr,
    Size,
    Offset,
    Flags,
    Mode,
    Pid,
    Id,
    Signal,
    Cmd,
    IoctlReq,
    Int,
    U64,
}

/// Typed decoded Linux register argument (§14.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodedArg {
    Fd(i32),
    DirFd(i32),
    Ptr(u64),
    MutPtr(u64),
    CStr(u64),
    Size(u64),
    Offset(i64),
    Flags(u64),
    Mode(u32),
    Pid(i32),
    Id(u32),
    Signal(i32),
    Cmd(u64),
    IoctlReq(u64),
    Int(i64),
    U64(u64),
}

impl ArgKind {
    #[must_use]
    pub const fn decode(self, raw: u64) -> DecodedArg {
        match self {
            Self::Fd => DecodedArg::Fd(raw as i32),
            Self::DirFd => DecodedArg::DirFd(raw as i32),
            Self::Ptr => DecodedArg::Ptr(raw),
            Self::MutPtr => DecodedArg::MutPtr(raw),
            Self::CStr => DecodedArg::CStr(raw),
            Self::Size => DecodedArg::Size(raw),
            Self::Offset => DecodedArg::Offset(raw as i64),
            Self::Flags => DecodedArg::Flags(raw),
            Self::Mode => DecodedArg::Mode(raw as u32),
            Self::Pid => DecodedArg::Pid(raw as i32),
            Self::Id => DecodedArg::Id(raw as u32),
            Self::Signal => DecodedArg::Signal(raw as i32),
            Self::Cmd => DecodedArg::Cmd(raw),
            Self::IoctlReq => DecodedArg::IoctlReq(raw),
            Self::Int => DecodedArg::Int(raw as i64),
            Self::U64 => DecodedArg::U64(raw),
        }
    }
}

/// Policy disposition of a registered system call (Appendix B.1 / B.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyscallDisposition {
    Ready,
    Refused(&'static str),
    Absent,
}

/// Generated classification and argument signature for one registered syscall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallMeta {
    pub call: Syscall,
    pub name: &'static str,
    pub group: &'static str,
    pub target_tier: Option<u8>,
    pub disposition: SyscallDisposition,
    pub args: &'static [ArgKind],
}

/// Return the generated classification and argument signature for `call`.
#[must_use]
pub const fn syscall_meta(call: Syscall) -> SyscallMeta {
    match call {
        Syscall::Getpid => SyscallMeta { call: Syscall::Getpid, name: "getpid", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Getppid => SyscallMeta { call: Syscall::Getppid, name: "getppid", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Getuid => SyscallMeta { call: Syscall::Getuid, name: "getuid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Getgid => SyscallMeta { call: Syscall::Getgid, name: "getgid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Geteuid => SyscallMeta { call: Syscall::Geteuid, name: "geteuid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Getegid => SyscallMeta { call: Syscall::Getegid, name: "getegid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Uname => SyscallMeta { call: Syscall::Uname, name: "uname", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Getcwd => SyscallMeta { call: Syscall::Getcwd, name: "getcwd", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size] },
        Syscall::MemfdCreate => SyscallMeta { call: Syscall::MemfdCreate, name: "memfd_create", group: "memory_files", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Flags] },
        Syscall::Write => SyscallMeta { call: Syscall::Write, name: "write", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Pwrite64 => SyscallMeta { call: Syscall::Pwrite64, name: "pwrite64", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Offset] },
        Syscall::Pread64 => SyscallMeta { call: Syscall::Pread64, name: "pread64", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size, ArgKind::Offset] },
        Syscall::Lseek => SyscallMeta { call: Syscall::Lseek, name: "lseek", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Offset, ArgKind::Cmd] },
        Syscall::Read => SyscallMeta { call: Syscall::Read, name: "read", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Ftruncate => SyscallMeta { call: Syscall::Ftruncate, name: "ftruncate", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Offset] },
        Syscall::Fsync => SyscallMeta { call: Syscall::Fsync, name: "fsync", group: "durability", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Fdatasync => SyscallMeta { call: Syscall::Fdatasync, name: "fdatasync", group: "durability", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Openat => SyscallMeta { call: Syscall::Openat, name: "openat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::Mode] },
        Syscall::Close => SyscallMeta { call: Syscall::Close, name: "close", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Pipe2 => SyscallMeta { call: Syscall::Pipe2, name: "pipe2", group: "pipes", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Writev => SyscallMeta { call: Syscall::Writev, name: "writev", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Readv => SyscallMeta { call: Syscall::Readv, name: "readv", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Exit => SyscallMeta { call: Syscall::Exit, name: "exit", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int] },
        Syscall::ExitGroup => SyscallMeta { call: Syscall::ExitGroup, name: "exit_group", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int] },
        Syscall::Fstat => SyscallMeta { call: Syscall::Fstat, name: "fstat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr] },
        Syscall::Mmap => SyscallMeta { call: Syscall::Mmap, name: "mmap", group: "memory", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Mode, ArgKind::Flags, ArgKind::Fd, ArgKind::Offset] },
        Syscall::Munmap => SyscallMeta { call: Syscall::Munmap, name: "munmap", group: "memory", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Brk => SyscallMeta { call: Syscall::Brk, name: "brk", group: "memory", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr] },
        Syscall::RtSigaction => SyscallMeta { call: Syscall::RtSigaction, name: "rt_sigaction", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Signal, ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::RtSigprocmask => SyscallMeta { call: Syscall::RtSigprocmask, name: "rt_sigprocmask", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Ioctl => SyscallMeta { call: Syscall::Ioctl, name: "ioctl", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::IoctlReq, ArgKind::U64] },
        Syscall::SchedYield => SyscallMeta { call: Syscall::SchedYield, name: "sched_yield", group: "scheduling", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Dup => SyscallMeta { call: Syscall::Dup, name: "dup", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Socket => SyscallMeta { call: Syscall::Socket, name: "socket", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Flags, ArgKind::Int] },
        Syscall::Connect => SyscallMeta { call: Syscall::Connect, name: "connect", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Accept => SyscallMeta { call: Syscall::Accept, name: "accept", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Sendto => SyscallMeta { call: Syscall::Sendto, name: "sendto", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Recvfrom => SyscallMeta { call: Syscall::Recvfrom, name: "recvfrom", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Shutdown => SyscallMeta { call: Syscall::Shutdown, name: "shutdown", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd] },
        Syscall::Bind => SyscallMeta { call: Syscall::Bind, name: "bind", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Listen => SyscallMeta { call: Syscall::Listen, name: "listen", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Int] },
        Syscall::Getsockname => SyscallMeta { call: Syscall::Getsockname, name: "getsockname", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Getpeername => SyscallMeta { call: Syscall::Getpeername, name: "getpeername", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Socketpair => SyscallMeta { call: Syscall::Socketpair, name: "socketpair", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Flags, ArgKind::Int, ArgKind::MutPtr] },
        Syscall::Setsockopt => SyscallMeta { call: Syscall::Setsockopt, name: "setsockopt", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Int, ArgKind::Cmd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Getsockopt => SyscallMeta { call: Syscall::Getsockopt, name: "getsockopt", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Int, ArgKind::Cmd, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Fcntl => SyscallMeta { call: Syscall::Fcntl, name: "fcntl", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::U64] },
        Syscall::Chdir => SyscallMeta { call: Syscall::Chdir, name: "chdir", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::Prctl => SyscallMeta { call: Syscall::Prctl, name: "prctl", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::U64, ArgKind::U64, ArgKind::U64, ArgKind::U64] },
        Syscall::Getdents64 => SyscallMeta { call: Syscall::Getdents64, name: "getdents64", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::SetTidAddress => SyscallMeta { call: Syscall::SetTidAddress, name: "set_tid_address", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::ClockGettime => SyscallMeta { call: Syscall::ClockGettime, name: "clock_gettime", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr] },
        Syscall::EpollCtl => SyscallMeta { call: Syscall::EpollCtl, name: "epoll_ctl", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::Fd, ArgKind::Ptr] },
        Syscall::Mkdirat => SyscallMeta { call: Syscall::Mkdirat, name: "mkdirat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode] },
        Syscall::Newfstatat => SyscallMeta { call: Syscall::Newfstatat, name: "newfstatat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Unlinkat => SyscallMeta { call: Syscall::Unlinkat, name: "unlinkat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::Renameat => SyscallMeta { call: Syscall::Renameat, name: "renameat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::DirFd, ArgKind::CStr] },
        Syscall::Faccessat => SyscallMeta { call: Syscall::Faccessat, name: "faccessat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode, ArgKind::Flags] },
        Syscall::Ppoll => SyscallMeta { call: Syscall::Ppoll, name: "ppoll", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size, ArgKind::Ptr, ArgKind::Ptr, ArgKind::Size] },
        Syscall::EpollPwait => SyscallMeta { call: Syscall::EpollPwait, name: "epoll_pwait", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Int, ArgKind::Int, ArgKind::Ptr, ArgKind::Size] },
        Syscall::TimerfdCreate => SyscallMeta { call: Syscall::TimerfdCreate, name: "timerfd_create", group: "event_descriptors", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Flags] },
        Syscall::TimerfdSettime => SyscallMeta { call: Syscall::TimerfdSettime, name: "timerfd_settime", group: "event_descriptors", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::TimerfdGettime => SyscallMeta { call: Syscall::TimerfdGettime, name: "timerfd_gettime", group: "event_descriptors", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr] },
        Syscall::Accept4 => SyscallMeta { call: Syscall::Accept4, name: "accept4", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Eventfd2 => SyscallMeta { call: Syscall::Eventfd2, name: "eventfd2", group: "event_descriptors", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::Flags] },
        Syscall::EpollCreate1 => SyscallMeta { call: Syscall::EpollCreate1, name: "epoll_create1", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::Dup3 => SyscallMeta { call: Syscall::Dup3, name: "dup3", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::Flags] },
        Syscall::Renameat2 => SyscallMeta { call: Syscall::Renameat2, name: "renameat2", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::Seccomp => SyscallMeta { call: Syscall::Seccomp, name: "seccomp", group: "sandboxing", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Flags, ArgKind::Ptr] },
        Syscall::Getrandom => SyscallMeta { call: Syscall::Getrandom, name: "getrandom", group: "limits_info", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::LandlockCreateRuleset => SyscallMeta { call: Syscall::LandlockCreateRuleset, name: "landlock_create_ruleset", group: "sandboxing", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::LandlockAddRule => SyscallMeta { call: Syscall::LandlockAddRule, name: "landlock_add_rule", group: "sandboxing", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::LandlockRestrictSelf => SyscallMeta { call: Syscall::LandlockRestrictSelf, name: "landlock_restrict_self", group: "sandboxing", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags] },
        Syscall::Stat => SyscallMeta { call: Syscall::Stat, name: "stat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr] },
        Syscall::Lstat => SyscallMeta { call: Syscall::Lstat, name: "lstat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr] },
        Syscall::Poll => SyscallMeta { call: Syscall::Poll, name: "poll", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size, ArgKind::Int] },
        Syscall::Pipe => SyscallMeta { call: Syscall::Pipe, name: "pipe", group: "pipes", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Dup2 => SyscallMeta { call: Syscall::Dup2, name: "dup2", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd] },
        Syscall::Rename => SyscallMeta { call: Syscall::Rename, name: "rename", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Mkdir => SyscallMeta { call: Syscall::Mkdir, name: "mkdir", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Mode] },
        Syscall::Rmdir => SyscallMeta { call: Syscall::Rmdir, name: "rmdir", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::Unlink => SyscallMeta { call: Syscall::Unlink, name: "unlink", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::ArchPrctl => SyscallMeta { call: Syscall::ArchPrctl, name: "arch_prctl", group: "threads", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::U64] },
        Syscall::EpollWait => SyscallMeta { call: Syscall::EpollWait, name: "epoll_wait", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Int, ArgKind::Int] },
        Syscall::Eventfd => SyscallMeta { call: Syscall::Eventfd, name: "eventfd", group: "event_descriptors", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::U64] },
        Syscall::Open => SyscallMeta { call: Syscall::Open, name: "open", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Flags, ArgKind::Mode] },
        Syscall::Mprotect => SyscallMeta { call: Syscall::Mprotect, name: "mprotect", group: "memory", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Mode] },
        Syscall::RtSigreturn => SyscallMeta { call: Syscall::RtSigreturn, name: "rt_sigreturn", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Access => SyscallMeta { call: Syscall::Access, name: "access", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Mode] },
        Syscall::Select => SyscallMeta { call: Syscall::Select, name: "select", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Mremap => SyscallMeta { call: Syscall::Mremap, name: "mremap", group: "memory", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Size, ArgKind::Flags, ArgKind::Ptr] },
        Syscall::Msync => SyscallMeta { call: Syscall::Msync, name: "msync", group: "memory", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Mincore => SyscallMeta { call: Syscall::Mincore, name: "mincore", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::MutPtr] },
        Syscall::Madvise => SyscallMeta { call: Syscall::Madvise, name: "madvise", group: "memory", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Cmd] },
        Syscall::Shmget => SyscallMeta { call: Syscall::Shmget, name: "shmget", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Size, ArgKind::Flags] },
        Syscall::Shmat => SyscallMeta { call: Syscall::Shmat, name: "shmat", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::Shmctl => SyscallMeta { call: Syscall::Shmctl, name: "shmctl", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Cmd, ArgKind::MutPtr] },
        Syscall::Pause => SyscallMeta { call: Syscall::Pause, name: "pause", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Nanosleep => SyscallMeta { call: Syscall::Nanosleep, name: "nanosleep", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Getitimer => SyscallMeta { call: Syscall::Getitimer, name: "getitimer", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::MutPtr] },
        Syscall::Alarm => SyscallMeta { call: Syscall::Alarm, name: "alarm", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::U64] },
        Syscall::Setitimer => SyscallMeta { call: Syscall::Setitimer, name: "setitimer", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Sendfile => SyscallMeta { call: Syscall::Sendfile, name: "sendfile", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Sendmsg => SyscallMeta { call: Syscall::Sendmsg, name: "sendmsg", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::Recvmsg => SyscallMeta { call: Syscall::Recvmsg, name: "recvmsg", group: "sockets", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Clone => SyscallMeta { call: Syscall::Clone, name: "clone", group: "threads", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::U64, ArgKind::U64] },
        Syscall::Fork => SyscallMeta { call: Syscall::Fork, name: "fork", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Vfork => SyscallMeta { call: Syscall::Vfork, name: "vfork", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Execve => SyscallMeta { call: Syscall::Execve, name: "execve", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Wait4 => SyscallMeta { call: Syscall::Wait4, name: "wait4", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::MutPtr, ArgKind::Flags, ArgKind::MutPtr] },
        Syscall::Kill => SyscallMeta { call: Syscall::Kill, name: "kill", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Signal] },
        Syscall::Semget => SyscallMeta { call: Syscall::Semget, name: "semget", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Int, ArgKind::Flags] },
        Syscall::Semop => SyscallMeta { call: Syscall::Semop, name: "semop", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Semctl => SyscallMeta { call: Syscall::Semctl, name: "semctl", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Int, ArgKind::Cmd, ArgKind::U64] },
        Syscall::Shmdt => SyscallMeta { call: Syscall::Shmdt, name: "shmdt", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr] },
        Syscall::Msgget => SyscallMeta { call: Syscall::Msgget, name: "msgget", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Flags] },
        Syscall::Msgsnd => SyscallMeta { call: Syscall::Msgsnd, name: "msgsnd", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Msgrcv => SyscallMeta { call: Syscall::Msgrcv, name: "msgrcv", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr, ArgKind::Size, ArgKind::Int, ArgKind::Flags] },
        Syscall::Msgctl => SyscallMeta { call: Syscall::Msgctl, name: "msgctl", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Cmd, ArgKind::MutPtr] },
        Syscall::Flock => SyscallMeta { call: Syscall::Flock, name: "flock", group: "file_locks", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags] },
        Syscall::Truncate => SyscallMeta { call: Syscall::Truncate, name: "truncate", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Offset] },
        Syscall::Getdents => SyscallMeta { call: Syscall::Getdents, name: "getdents", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Fchdir => SyscallMeta { call: Syscall::Fchdir, name: "fchdir", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Creat => SyscallMeta { call: Syscall::Creat, name: "creat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Mode] },
        Syscall::Link => SyscallMeta { call: Syscall::Link, name: "link", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Symlink => SyscallMeta { call: Syscall::Symlink, name: "symlink", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Readlink => SyscallMeta { call: Syscall::Readlink, name: "readlink", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Chmod => SyscallMeta { call: Syscall::Chmod, name: "chmod", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Mode] },
        Syscall::Fchmod => SyscallMeta { call: Syscall::Fchmod, name: "fchmod", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Mode] },
        Syscall::Chown => SyscallMeta { call: Syscall::Chown, name: "chown", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Id, ArgKind::Id] },
        Syscall::Fchown => SyscallMeta { call: Syscall::Fchown, name: "fchown", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Id, ArgKind::Id] },
        Syscall::Lchown => SyscallMeta { call: Syscall::Lchown, name: "lchown", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Id, ArgKind::Id] },
        Syscall::Umask => SyscallMeta { call: Syscall::Umask, name: "umask", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Mode] },
        Syscall::Gettimeofday => SyscallMeta { call: Syscall::Gettimeofday, name: "gettimeofday", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Getrlimit => SyscallMeta { call: Syscall::Getrlimit, name: "getrlimit", group: "limits_info", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::MutPtr] },
        Syscall::Getrusage => SyscallMeta { call: Syscall::Getrusage, name: "getrusage", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::MutPtr] },
        Syscall::Sysinfo => SyscallMeta { call: Syscall::Sysinfo, name: "sysinfo", group: "limits_info", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Times => SyscallMeta { call: Syscall::Times, name: "times", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Ptrace => SyscallMeta { call: Syscall::Ptrace, name: "ptrace", group: "debugging", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Pid, ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Syslog => SyscallMeta { call: Syscall::Syslog, name: "syslog", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Cmd, ArgKind::MutPtr, ArgKind::Int] },
        Syscall::Setuid => SyscallMeta { call: Syscall::Setuid, name: "setuid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::Setgid => SyscallMeta { call: Syscall::Setgid, name: "setgid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::Setpgid => SyscallMeta { call: Syscall::Setpgid, name: "setpgid", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Pid] },
        Syscall::Getpgrp => SyscallMeta { call: Syscall::Getpgrp, name: "getpgrp", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Setsid => SyscallMeta { call: Syscall::Setsid, name: "setsid", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Setreuid => SyscallMeta { call: Syscall::Setreuid, name: "setreuid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Id] },
        Syscall::Setregid => SyscallMeta { call: Syscall::Setregid, name: "setregid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Id] },
        Syscall::Getgroups => SyscallMeta { call: Syscall::Getgroups, name: "getgroups", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int, ArgKind::MutPtr] },
        Syscall::Setgroups => SyscallMeta { call: Syscall::Setgroups, name: "setgroups", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Size, ArgKind::Ptr] },
        Syscall::Setresuid => SyscallMeta { call: Syscall::Setresuid, name: "setresuid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Id, ArgKind::Id] },
        Syscall::Getresuid => SyscallMeta { call: Syscall::Getresuid, name: "getresuid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Setresgid => SyscallMeta { call: Syscall::Setresgid, name: "setresgid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Id, ArgKind::Id] },
        Syscall::Getresgid => SyscallMeta { call: Syscall::Getresgid, name: "getresgid", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Getpgid => SyscallMeta { call: Syscall::Getpgid, name: "getpgid", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid] },
        Syscall::Setfsuid => SyscallMeta { call: Syscall::Setfsuid, name: "setfsuid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::Setfsgid => SyscallMeta { call: Syscall::Setfsgid, name: "setfsgid", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::Getsid => SyscallMeta { call: Syscall::Getsid, name: "getsid", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid] },
        Syscall::Capget => SyscallMeta { call: Syscall::Capget, name: "capget", group: "credentials", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Capset => SyscallMeta { call: Syscall::Capset, name: "capset", group: "credentials", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::RtSigpending => SyscallMeta { call: Syscall::RtSigpending, name: "rt_sigpending", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size] },
        Syscall::RtSigtimedwait => SyscallMeta { call: Syscall::RtSigtimedwait, name: "rt_sigtimedwait", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Ptr, ArgKind::Size] },
        Syscall::RtSigqueueinfo => SyscallMeta { call: Syscall::RtSigqueueinfo, name: "rt_sigqueueinfo", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Signal, ArgKind::Ptr] },
        Syscall::RtSigsuspend => SyscallMeta { call: Syscall::RtSigsuspend, name: "rt_sigsuspend", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Sigaltstack => SyscallMeta { call: Syscall::Sigaltstack, name: "sigaltstack", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Utime => SyscallMeta { call: Syscall::Utime, name: "utime", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Ptr] },
        Syscall::Mknod => SyscallMeta { call: Syscall::Mknod, name: "mknod", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Mode, ArgKind::U64] },
        Syscall::Uselib => SyscallMeta { call: Syscall::Uselib, name: "uselib", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::Personality => SyscallMeta { call: Syscall::Personality, name: "personality", group: "process", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::Ustat => SyscallMeta { call: Syscall::Ustat, name: "ustat", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::MutPtr] },
        Syscall::Statfs => SyscallMeta { call: Syscall::Statfs, name: "statfs", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr] },
        Syscall::Fstatfs => SyscallMeta { call: Syscall::Fstatfs, name: "fstatfs", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr] },
        Syscall::Sysfs => SyscallMeta { call: Syscall::Sysfs, name: "sysfs", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::U64, ArgKind::U64] },
        Syscall::Getpriority => SyscallMeta { call: Syscall::Getpriority, name: "getpriority", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Id] },
        Syscall::Setpriority => SyscallMeta { call: Syscall::Setpriority, name: "setpriority", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Id, ArgKind::Int] },
        Syscall::SchedSetparam => SyscallMeta { call: Syscall::SchedSetparam, name: "sched_setparam", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Ptr] },
        Syscall::SchedGetparam => SyscallMeta { call: Syscall::SchedGetparam, name: "sched_getparam", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::MutPtr] },
        Syscall::SchedSetscheduler => SyscallMeta { call: Syscall::SchedSetscheduler, name: "sched_setscheduler", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Cmd, ArgKind::Ptr] },
        Syscall::SchedGetscheduler => SyscallMeta { call: Syscall::SchedGetscheduler, name: "sched_getscheduler", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid] },
        Syscall::SchedGetPriorityMax => SyscallMeta { call: Syscall::SchedGetPriorityMax, name: "sched_get_priority_max", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd] },
        Syscall::SchedGetPriorityMin => SyscallMeta { call: Syscall::SchedGetPriorityMin, name: "sched_get_priority_min", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd] },
        Syscall::SchedRrGetInterval => SyscallMeta { call: Syscall::SchedRrGetInterval, name: "sched_rr_get_interval", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::MutPtr] },
        Syscall::Mlock => SyscallMeta { call: Syscall::Mlock, name: "mlock", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Munlock => SyscallMeta { call: Syscall::Munlock, name: "munlock", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Mlockall => SyscallMeta { call: Syscall::Mlockall, name: "mlockall", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::Munlockall => SyscallMeta { call: Syscall::Munlockall, name: "munlockall", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Vhangup => SyscallMeta { call: Syscall::Vhangup, name: "vhangup", group: "sessions_terminals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::ModifyLdt => SyscallMeta { call: Syscall::ModifyLdt, name: "modify_ldt", group: "threads", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::PivotRoot => SyscallMeta { call: Syscall::PivotRoot, name: "pivot_root", group: "namespaces", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Sysctl => SyscallMeta { call: Syscall::Sysctl, name: "_sysctl", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Adjtimex => SyscallMeta { call: Syscall::Adjtimex, name: "adjtimex", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::MutPtr] },
        Syscall::Setrlimit => SyscallMeta { call: Syscall::Setrlimit, name: "setrlimit", group: "limits_info", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Ptr] },
        Syscall::Chroot => SyscallMeta { call: Syscall::Chroot, name: "chroot", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::Sync => SyscallMeta { call: Syscall::Sync, name: "sync", group: "durability", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Acct => SyscallMeta { call: Syscall::Acct, name: "acct", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::CStr] },
        Syscall::Settimeofday => SyscallMeta { call: Syscall::Settimeofday, name: "settimeofday", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Mount => SyscallMeta { call: Syscall::Mount, name: "mount", group: "mounts", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::CStr, ArgKind::Flags, ArgKind::Ptr] },
        Syscall::Umount2 => SyscallMeta { call: Syscall::Umount2, name: "umount2", group: "mounts", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Flags] },
        Syscall::Swapon => SyscallMeta { call: Syscall::Swapon, name: "swapon", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::CStr, ArgKind::Flags] },
        Syscall::Swapoff => SyscallMeta { call: Syscall::Swapoff, name: "swapoff", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::CStr] },
        Syscall::Reboot => SyscallMeta { call: Syscall::Reboot, name: "reboot", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::U64, ArgKind::Cmd, ArgKind::Ptr] },
        Syscall::Sethostname => SyscallMeta { call: Syscall::Sethostname, name: "sethostname", group: "identity_exit", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Setdomainname => SyscallMeta { call: Syscall::Setdomainname, name: "setdomainname", group: "identity_exit", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::Iopl => SyscallMeta { call: Syscall::Iopl, name: "iopl", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Int] },
        Syscall::Ioperm => SyscallMeta { call: Syscall::Ioperm, name: "ioperm", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::U64, ArgKind::U64, ArgKind::Int] },
        Syscall::CreateModule => SyscallMeta { call: Syscall::CreateModule, name: "create_module", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Size] },
        Syscall::InitModule => SyscallMeta { call: Syscall::InitModule, name: "init_module", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::CStr] },
        Syscall::DeleteModule => SyscallMeta { call: Syscall::DeleteModule, name: "delete_module", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::CStr, ArgKind::Flags] },
        Syscall::GetKernelSyms => SyscallMeta { call: Syscall::GetKernelSyms, name: "get_kernel_syms", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::QueryModule => SyscallMeta { call: Syscall::QueryModule, name: "query_module", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Cmd, ArgKind::MutPtr, ArgKind::Size, ArgKind::MutPtr] },
        Syscall::Quotactl => SyscallMeta { call: Syscall::Quotactl, name: "quotactl", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Cmd, ArgKind::CStr, ArgKind::Id, ArgKind::Ptr] },
        Syscall::Nfsservctl => SyscallMeta { call: Syscall::Nfsservctl, name: "nfsservctl", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Getpmsg => SyscallMeta { call: Syscall::Getpmsg, name: "getpmsg", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Putpmsg => SyscallMeta { call: Syscall::Putpmsg, name: "putpmsg", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::AfsSyscall => SyscallMeta { call: Syscall::AfsSyscall, name: "afs_syscall", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Tuxcall => SyscallMeta { call: Syscall::Tuxcall, name: "tuxcall", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Security => SyscallMeta { call: Syscall::Security, name: "security", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Gettid => SyscallMeta { call: Syscall::Gettid, name: "gettid", group: "identity_exit", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Readahead => SyscallMeta { call: Syscall::Readahead, name: "readahead", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Offset, ArgKind::Size] },
        Syscall::Setxattr => SyscallMeta { call: Syscall::Setxattr, name: "setxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Lsetxattr => SyscallMeta { call: Syscall::Lsetxattr, name: "lsetxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Fsetxattr => SyscallMeta { call: Syscall::Fsetxattr, name: "fsetxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Getxattr => SyscallMeta { call: Syscall::Getxattr, name: "getxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Lgetxattr => SyscallMeta { call: Syscall::Lgetxattr, name: "lgetxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Fgetxattr => SyscallMeta { call: Syscall::Fgetxattr, name: "fgetxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Listxattr => SyscallMeta { call: Syscall::Listxattr, name: "listxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Llistxattr => SyscallMeta { call: Syscall::Llistxattr, name: "llistxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Flistxattr => SyscallMeta { call: Syscall::Flistxattr, name: "flistxattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Removexattr => SyscallMeta { call: Syscall::Removexattr, name: "removexattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Lremovexattr => SyscallMeta { call: Syscall::Lremovexattr, name: "lremovexattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr] },
        Syscall::Fremovexattr => SyscallMeta { call: Syscall::Fremovexattr, name: "fremovexattr", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::CStr] },
        Syscall::Tkill => SyscallMeta { call: Syscall::Tkill, name: "tkill", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Signal] },
        Syscall::Time => SyscallMeta { call: Syscall::Time, name: "time", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::Futex => SyscallMeta { call: Syscall::Futex, name: "futex", group: "futex", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Cmd, ArgKind::U64, ArgKind::Ptr, ArgKind::MutPtr, ArgKind::U64] },
        Syscall::SchedSetaffinity => SyscallMeta { call: Syscall::SchedSetaffinity, name: "sched_setaffinity", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Size, ArgKind::Ptr] },
        Syscall::SchedGetaffinity => SyscallMeta { call: Syscall::SchedGetaffinity, name: "sched_getaffinity", group: "scheduling", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Size, ArgKind::MutPtr] },
        Syscall::SetThreadArea => SyscallMeta { call: Syscall::SetThreadArea, name: "set_thread_area", group: "threads", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::IoSetup => SyscallMeta { call: Syscall::IoSetup, name: "io_setup", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::MutPtr] },
        Syscall::IoDestroy => SyscallMeta { call: Syscall::IoDestroy, name: "io_destroy", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64] },
        Syscall::IoGetevents => SyscallMeta { call: Syscall::IoGetevents, name: "io_getevents", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::Int, ArgKind::Int, ArgKind::MutPtr, ArgKind::Ptr] },
        Syscall::IoSubmit => SyscallMeta { call: Syscall::IoSubmit, name: "io_submit", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::Int, ArgKind::Ptr] },
        Syscall::IoCancel => SyscallMeta { call: Syscall::IoCancel, name: "io_cancel", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::GetThreadArea => SyscallMeta { call: Syscall::GetThreadArea, name: "get_thread_area", group: "threads", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr] },
        Syscall::LookupDcookie => SyscallMeta { call: Syscall::LookupDcookie, name: "lookup_dcookie", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::EpollCreate => SyscallMeta { call: Syscall::EpollCreate, name: "epoll_create", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int] },
        Syscall::EpollCtlOld => SyscallMeta { call: Syscall::EpollCtlOld, name: "epoll_ctl_old", group: "readiness", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::Fd, ArgKind::Ptr] },
        Syscall::EpollWaitOld => SyscallMeta { call: Syscall::EpollWaitOld, name: "epoll_wait_old", group: "readiness", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Int, ArgKind::Int] },
        Syscall::RemapFilePages => SyscallMeta { call: Syscall::RemapFilePages, name: "remap_file_pages", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Mode, ArgKind::Size, ArgKind::Flags] },
        Syscall::RestartSyscall => SyscallMeta { call: Syscall::RestartSyscall, name: "restart_syscall", group: "process", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Semtimedop => SyscallMeta { call: Syscall::Semtimedop, name: "semtimedop", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Size, ArgKind::Ptr] },
        Syscall::Fadvise64 => SyscallMeta { call: Syscall::Fadvise64, name: "fadvise64", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Offset, ArgKind::Size, ArgKind::Cmd] },
        Syscall::TimerCreate => SyscallMeta { call: Syscall::TimerCreate, name: "timer_create", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::TimerSettime => SyscallMeta { call: Syscall::TimerSettime, name: "timer_settime", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Flags, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::TimerGettime => SyscallMeta { call: Syscall::TimerGettime, name: "timer_gettime", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr] },
        Syscall::TimerGetoverrun => SyscallMeta { call: Syscall::TimerGetoverrun, name: "timer_getoverrun", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::TimerDelete => SyscallMeta { call: Syscall::TimerDelete, name: "timer_delete", group: "clocks_timers", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id] },
        Syscall::ClockSettime => SyscallMeta { call: Syscall::ClockSettime, name: "clock_settime", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Id, ArgKind::Ptr] },
        Syscall::ClockGetres => SyscallMeta { call: Syscall::ClockGetres, name: "clock_getres", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr] },
        Syscall::ClockNanosleep => SyscallMeta { call: Syscall::ClockNanosleep, name: "clock_nanosleep", group: "clocks_timers", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Flags, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::Tgkill => SyscallMeta { call: Syscall::Tgkill, name: "tgkill", group: "signals", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Pid, ArgKind::Signal] },
        Syscall::Utimes => SyscallMeta { call: Syscall::Utimes, name: "utimes", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Ptr] },
        Syscall::Vserver => SyscallMeta { call: Syscall::Vserver, name: "vserver", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::Mbind => SyscallMeta { call: Syscall::Mbind, name: "mbind", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Cmd, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::SetMempolicy => SyscallMeta { call: Syscall::SetMempolicy, name: "set_mempolicy", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::GetMempolicy => SyscallMeta { call: Syscall::GetMempolicy, name: "get_mempolicy", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Size, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::MqOpen => SyscallMeta { call: Syscall::MqOpen, name: "mq_open", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Flags, ArgKind::Mode, ArgKind::Ptr] },
        Syscall::MqUnlink => SyscallMeta { call: Syscall::MqUnlink, name: "mq_unlink", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr] },
        Syscall::MqTimedsend => SyscallMeta { call: Syscall::MqTimedsend, name: "mq_timedsend", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Size, ArgKind::U64, ArgKind::Ptr] },
        Syscall::MqTimedreceive => SyscallMeta { call: Syscall::MqTimedreceive, name: "mq_timedreceive", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr, ArgKind::Size, ArgKind::MutPtr, ArgKind::Ptr] },
        Syscall::MqNotify => SyscallMeta { call: Syscall::MqNotify, name: "mq_notify", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr] },
        Syscall::MqGetsetattr => SyscallMeta { call: Syscall::MqGetsetattr, name: "mq_getsetattr", group: "sysv_posix_ipc", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::KexecLoad => SyscallMeta { call: Syscall::KexecLoad, name: "kexec_load", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::U64, ArgKind::Size, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::Waitid => SyscallMeta { call: Syscall::Waitid, name: "waitid", group: "process", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Id, ArgKind::MutPtr, ArgKind::Flags, ArgKind::MutPtr] },
        Syscall::AddKey => SyscallMeta { call: Syscall::AddKey, name: "add_key", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size, ArgKind::Id] },
        Syscall::RequestKey => SyscallMeta { call: Syscall::RequestKey, name: "request_key", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::CStr, ArgKind::CStr, ArgKind::Id] },
        Syscall::Keyctl => SyscallMeta { call: Syscall::Keyctl, name: "keyctl", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::U64, ArgKind::U64, ArgKind::U64, ArgKind::U64] },
        Syscall::IoprioSet => SyscallMeta { call: Syscall::IoprioSet, name: "ioprio_set", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Id, ArgKind::Int] },
        Syscall::IoprioGet => SyscallMeta { call: Syscall::IoprioGet, name: "ioprio_get", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Id] },
        Syscall::InotifyInit => SyscallMeta { call: Syscall::InotifyInit, name: "inotify_init", group: "change_notification", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::InotifyAddWatch => SyscallMeta { call: Syscall::InotifyAddWatch, name: "inotify_add_watch", group: "change_notification", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::InotifyRmWatch => SyscallMeta { call: Syscall::InotifyRmWatch, name: "inotify_rm_watch", group: "change_notification", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Int] },
        Syscall::MigratePages => SyscallMeta { call: Syscall::MigratePages, name: "migrate_pages", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Size, ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Mknodat => SyscallMeta { call: Syscall::Mknodat, name: "mknodat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode, ArgKind::U64] },
        Syscall::Fchownat => SyscallMeta { call: Syscall::Fchownat, name: "fchownat", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Id, ArgKind::Id, ArgKind::Flags] },
        Syscall::Futimesat => SyscallMeta { call: Syscall::Futimesat, name: "futimesat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Ptr] },
        Syscall::Linkat => SyscallMeta { call: Syscall::Linkat, name: "linkat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::Symlinkat => SyscallMeta { call: Syscall::Symlinkat, name: "symlinkat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::DirFd, ArgKind::CStr] },
        Syscall::Readlinkat => SyscallMeta { call: Syscall::Readlinkat, name: "readlinkat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Fchmodat => SyscallMeta { call: Syscall::Fchmodat, name: "fchmodat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode, ArgKind::Flags] },
        Syscall::Pselect6 => SyscallMeta { call: Syscall::Pselect6, name: "pselect6", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Int, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Unshare => SyscallMeta { call: Syscall::Unshare, name: "unshare", group: "namespaces", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::SetRobustList => SyscallMeta { call: Syscall::SetRobustList, name: "set_robust_list", group: "threads", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::GetRobustList => SyscallMeta { call: Syscall::GetRobustList, name: "get_robust_list", group: "threads", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::MutPtr, ArgKind::MutPtr] },
        Syscall::Splice => SyscallMeta { call: Syscall::Splice, name: "splice", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Tee => SyscallMeta { call: Syscall::Tee, name: "tee", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::Size, ArgKind::Flags] },
        Syscall::SyncFileRange => SyscallMeta { call: Syscall::SyncFileRange, name: "sync_file_range", group: "durability", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Offset, ArgKind::Offset, ArgKind::Flags] },
        Syscall::Vmsplice => SyscallMeta { call: Syscall::Vmsplice, name: "vmsplice", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::MovePages => SyscallMeta { call: Syscall::MovePages, name: "move_pages", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Size, ArgKind::Ptr, ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Utimensat => SyscallMeta { call: Syscall::Utimensat, name: "utimensat", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::Signalfd => SyscallMeta { call: Syscall::Signalfd, name: "signalfd", group: "event_descriptors", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Fallocate => SyscallMeta { call: Syscall::Fallocate, name: "fallocate", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags, ArgKind::Offset, ArgKind::Offset] },
        Syscall::Signalfd4 => SyscallMeta { call: Syscall::Signalfd4, name: "signalfd4", group: "event_descriptors", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::InotifyInit1 => SyscallMeta { call: Syscall::InotifyInit1, name: "inotify_init1", group: "change_notification", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::Preadv => SyscallMeta { call: Syscall::Preadv, name: "preadv", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Offset, ArgKind::Offset] },
        Syscall::Pwritev => SyscallMeta { call: Syscall::Pwritev, name: "pwritev", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Offset, ArgKind::Offset] },
        Syscall::RtTgsigqueueinfo => SyscallMeta { call: Syscall::RtTgsigqueueinfo, name: "rt_tgsigqueueinfo", group: "signals", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Pid, ArgKind::Signal, ArgKind::Ptr] },
        Syscall::PerfEventOpen => SyscallMeta { call: Syscall::PerfEventOpen, name: "perf_event_open", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::Ptr, ArgKind::Pid, ArgKind::Int, ArgKind::Fd, ArgKind::Flags] },
        Syscall::Recvmmsg => SyscallMeta { call: Syscall::Recvmmsg, name: "recvmmsg", group: "sockets", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::U64, ArgKind::Flags, ArgKind::Ptr] },
        Syscall::FanotifyInit => SyscallMeta { call: Syscall::FanotifyInit, name: "fanotify_init", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Flags, ArgKind::Flags] },
        Syscall::FanotifyMark => SyscallMeta { call: Syscall::FanotifyMark, name: "fanotify_mark", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Fd, ArgKind::Flags, ArgKind::U64, ArgKind::DirFd, ArgKind::CStr] },
        Syscall::Prlimit64 => SyscallMeta { call: Syscall::Prlimit64, name: "prlimit64", group: "limits_info", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Cmd, ArgKind::Ptr, ArgKind::MutPtr] },
        Syscall::NameToHandleAt => SyscallMeta { call: Syscall::NameToHandleAt, name: "name_to_handle_at", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::OpenByHandleAt => SyscallMeta { call: Syscall::OpenByHandleAt, name: "open_by_handle_at", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::ClockAdjtime => SyscallMeta { call: Syscall::ClockAdjtime, name: "clock_adjtime", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Id, ArgKind::MutPtr] },
        Syscall::Syncfs => SyscallMeta { call: Syscall::Syncfs, name: "syncfs", group: "durability", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd] },
        Syscall::Sendmmsg => SyscallMeta { call: Syscall::Sendmmsg, name: "sendmmsg", group: "sockets", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::U64, ArgKind::Flags] },
        Syscall::Setns => SyscallMeta { call: Syscall::Setns, name: "setns", group: "namespaces", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags] },
        Syscall::Getcpu => SyscallMeta { call: Syscall::Getcpu, name: "getcpu", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Ptr] },
        Syscall::ProcessVmReadv => SyscallMeta { call: Syscall::ProcessVmReadv, name: "process_vm_readv", group: "debugging", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Ptr, ArgKind::Size, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::ProcessVmWritev => SyscallMeta { call: Syscall::ProcessVmWritev, name: "process_vm_writev", group: "debugging", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Ptr, ArgKind::Size, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Kcmp => SyscallMeta { call: Syscall::Kcmp, name: "kcmp", group: "debugging", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Pid, ArgKind::Cmd, ArgKind::U64, ArgKind::U64] },
        Syscall::FinitModule => SyscallMeta { call: Syscall::FinitModule, name: "finit_module", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::Fd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::SchedSetattr => SyscallMeta { call: Syscall::SchedSetattr, name: "sched_setattr", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::SchedGetattr => SyscallMeta { call: Syscall::SchedGetattr, name: "sched_getattr", group: "scheduling", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::KexecFileLoad => SyscallMeta { call: Syscall::KexecFileLoad, name: "kexec_file_load", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("ENOSYS"), args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::Size, ArgKind::CStr, ArgKind::Flags] },
        Syscall::Bpf => SyscallMeta { call: Syscall::Bpf, name: "bpf", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Cmd, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Execveat => SyscallMeta { call: Syscall::Execveat, name: "execveat", group: "process", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Ptr, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::Userfaultfd => SyscallMeta { call: Syscall::Userfaultfd, name: "userfaultfd", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::Membarrier => SyscallMeta { call: Syscall::Membarrier, name: "membarrier", group: "memory", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Cmd, ArgKind::Flags, ArgKind::Int] },
        Syscall::Mlock2 => SyscallMeta { call: Syscall::Mlock2, name: "mlock2", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::CopyFileRange => SyscallMeta { call: Syscall::CopyFileRange, name: "copy_file_range", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Fd, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Preadv2 => SyscallMeta { call: Syscall::Preadv2, name: "preadv2", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Offset, ArgKind::Offset, ArgKind::Flags] },
        Syscall::Pwritev2 => SyscallMeta { call: Syscall::Pwritev2, name: "pwritev2", group: "file_io", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Offset, ArgKind::Offset, ArgKind::Flags] },
        Syscall::PkeyMprotect => SyscallMeta { call: Syscall::PkeyMprotect, name: "pkey_mprotect", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Mode, ArgKind::Int] },
        Syscall::PkeyAlloc => SyscallMeta { call: Syscall::PkeyAlloc, name: "pkey_alloc", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags, ArgKind::Flags] },
        Syscall::PkeyFree => SyscallMeta { call: Syscall::PkeyFree, name: "pkey_free", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Int] },
        Syscall::Statx => SyscallMeta { call: Syscall::Statx, name: "statx", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::Flags, ArgKind::MutPtr] },
        Syscall::IoPgetevents => SyscallMeta { call: Syscall::IoPgetevents, name: "io_pgetevents", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::Int, ArgKind::Int, ArgKind::MutPtr, ArgKind::Ptr, ArgKind::Ptr] },
        Syscall::Rseq => SyscallMeta { call: Syscall::Rseq, name: "rseq", group: "threads", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags, ArgKind::U64] },
        Syscall::Uretprobe => SyscallMeta { call: Syscall::Uretprobe, name: "uretprobe", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[] },
        Syscall::PidfdSendSignal => SyscallMeta { call: Syscall::PidfdSendSignal, name: "pidfd_send_signal", group: "event_descriptors", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Signal, ArgKind::Ptr, ArgKind::Flags] },
        Syscall::IoUringSetup => SyscallMeta { call: Syscall::IoUringSetup, name: "io_uring_setup", group: "io_uring", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::U64, ArgKind::MutPtr] },
        Syscall::IoUringEnter => SyscallMeta { call: Syscall::IoUringEnter, name: "io_uring_enter", group: "io_uring", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::U64, ArgKind::U64, ArgKind::Flags, ArgKind::Ptr, ArgKind::Size] },
        Syscall::IoUringRegister => SyscallMeta { call: Syscall::IoUringRegister, name: "io_uring_register", group: "io_uring", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::Ptr, ArgKind::U64] },
        Syscall::OpenTree => SyscallMeta { call: Syscall::OpenTree, name: "open_tree", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::MoveMount => SyscallMeta { call: Syscall::MoveMount, name: "move_mount", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::Fsopen => SyscallMeta { call: Syscall::Fsopen, name: "fsopen", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::CStr, ArgKind::Flags] },
        Syscall::Fsconfig => SyscallMeta { call: Syscall::Fsconfig, name: "fsconfig", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::CStr, ArgKind::Ptr, ArgKind::Int] },
        Syscall::Fsmount => SyscallMeta { call: Syscall::Fsmount, name: "fsmount", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags, ArgKind::Flags] },
        Syscall::Fspick => SyscallMeta { call: Syscall::Fspick, name: "fspick", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags] },
        Syscall::PidfdOpen => SyscallMeta { call: Syscall::PidfdOpen, name: "pidfd_open", group: "event_descriptors", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Pid, ArgKind::Flags] },
        Syscall::Clone3 => SyscallMeta { call: Syscall::Clone3, name: "clone3", group: "threads", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size] },
        Syscall::CloseRange => SyscallMeta { call: Syscall::CloseRange, name: "close_range", group: "file_io", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::Flags] },
        Syscall::Openat2 => SyscallMeta { call: Syscall::Openat2, name: "openat2", group: "paths_metadata", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size] },
        Syscall::PidfdGetfd => SyscallMeta { call: Syscall::PidfdGetfd, name: "pidfd_getfd", group: "event_descriptors", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Fd, ArgKind::Flags] },
        Syscall::Faccessat2 => SyscallMeta { call: Syscall::Faccessat2, name: "faccessat2", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode, ArgKind::Flags] },
        Syscall::ProcessMadvise => SyscallMeta { call: Syscall::ProcessMadvise, name: "process_madvise", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::Size, ArgKind::Cmd, ArgKind::Flags] },
        Syscall::EpollPwait2 => SyscallMeta { call: Syscall::EpollPwait2, name: "epoll_pwait2", group: "readiness", target_tier: Some(0), disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::MutPtr, ArgKind::Int, ArgKind::Ptr, ArgKind::Ptr, ArgKind::Size] },
        Syscall::MountSetattr => SyscallMeta { call: Syscall::MountSetattr, name: "mount_setattr", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::Ptr, ArgKind::Size] },
        Syscall::QuotactlFd => SyscallMeta { call: Syscall::QuotactlFd, name: "quotactl_fd", group: "refused_by_design", target_tier: Some(4), disposition: SyscallDisposition::Refused("EPERM"), args: &[ArgKind::Fd, ArgKind::Cmd, ArgKind::Id, ArgKind::Ptr] },
        Syscall::MemfdSecret => SyscallMeta { call: Syscall::MemfdSecret, name: "memfd_secret", group: "memory_files", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Flags] },
        Syscall::ProcessMrelease => SyscallMeta { call: Syscall::ProcessMrelease, name: "process_mrelease", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Flags] },
        Syscall::FutexWaitv => SyscallMeta { call: Syscall::FutexWaitv, name: "futex_waitv", group: "futex", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::U64, ArgKind::Flags, ArgKind::Ptr, ArgKind::Id] },
        Syscall::SetMempolicyHomeNode => SyscallMeta { call: Syscall::SetMempolicyHomeNode, name: "set_mempolicy_home_node", group: "memory", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::U64, ArgKind::Flags] },
        Syscall::Cachestat => SyscallMeta { call: Syscall::Cachestat, name: "cachestat", group: "file_io", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Fd, ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Fchmodat2 => SyscallMeta { call: Syscall::Fchmodat2, name: "fchmodat2", group: "paths_metadata", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Mode, ArgKind::Flags] },
        Syscall::MapShadowStack => SyscallMeta { call: Syscall::MapShadowStack, name: "map_shadow_stack", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::FutexWake => SyscallMeta { call: Syscall::FutexWake, name: "futex_wake", group: "futex", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::U64, ArgKind::Int, ArgKind::Flags] },
        Syscall::FutexWait => SyscallMeta { call: Syscall::FutexWait, name: "futex_wait", group: "futex", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::U64, ArgKind::U64, ArgKind::Flags, ArgKind::Ptr, ArgKind::Id] },
        Syscall::FutexRequeue => SyscallMeta { call: Syscall::FutexRequeue, name: "futex_requeue", group: "futex", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Flags, ArgKind::Int, ArgKind::Int] },
        Syscall::Statmount => SyscallMeta { call: Syscall::Statmount, name: "statmount", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Listmount => SyscallMeta { call: Syscall::Listmount, name: "listmount", group: "mounts", target_tier: Some(3), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::MutPtr, ArgKind::Size, ArgKind::Flags] },
        Syscall::LsmGetSelfAttr => SyscallMeta { call: Syscall::LsmGetSelfAttr, name: "lsm_get_self_attr", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::LsmSetSelfAttr => SyscallMeta { call: Syscall::LsmSetSelfAttr, name: "lsm_set_self_attr", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::Id, ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::LsmListModules => SyscallMeta { call: Syscall::LsmListModules, name: "lsm_list_modules", group: "unclassified_absent", target_tier: None, disposition: SyscallDisposition::Absent, args: &[ArgKind::MutPtr, ArgKind::MutPtr, ArgKind::Flags] },
        Syscall::Mseal => SyscallMeta { call: Syscall::Mseal, name: "mseal", group: "memory", target_tier: Some(2), disposition: SyscallDisposition::Absent, args: &[ArgKind::Ptr, ArgKind::Size, ArgKind::Flags] },
        Syscall::Setxattrat => SyscallMeta { call: Syscall::Setxattrat, name: "setxattrat", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::CStr, ArgKind::Ptr, ArgKind::Size] },
        Syscall::Getxattrat => SyscallMeta { call: Syscall::Getxattrat, name: "getxattrat", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::CStr, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Listxattrat => SyscallMeta { call: Syscall::Listxattrat, name: "listxattrat", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::MutPtr, ArgKind::Size] },
        Syscall::Removexattrat => SyscallMeta { call: Syscall::Removexattrat, name: "removexattrat", group: "xattr", target_tier: Some(1), disposition: SyscallDisposition::Absent, args: &[ArgKind::DirFd, ArgKind::CStr, ArgKind::Flags, ArgKind::CStr] },
    }
}

/// Decode raw register arguments for `call` using its generated registry signature.
#[must_use]
pub const fn decode_args(call: Syscall, raw_args: [u64; 6]) -> ([Option<DecodedArg>; 6], u8) {
    let sig = syscall_meta(call).args;
    let mut out: [Option<DecodedArg>; 6] = [None; 6];
    let mut i = 0usize;
    while i < sig.len() && i < 6 {
        out[i] = Some(sig[i].decode(raw_args[i]));
        i += 1;
    }
    (out, i as u8)
}

/// Nucleus interface requirement demanded by Graft (plan §14.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NucleusInterfaceReq {
    pub id: &'static str,
    pub section: &'static str,
    pub summary: &'static str,
    pub groups: &'static [&'static str],
}

pub const NUCLEUS_INTERFACE_REQUIREMENTS: &[NucleusInterfaceReq] = &[
    NucleusInterfaceReq { id: "GFT-REQ-01", section: "§14.2", summary: "Typed user-memory accessors bounding every copy and returning faults without panicking", groups: &["file_io", "paths_metadata", "xattr", "sockets", "signals", "sysv_posix_ipc", "debugging"] },
    NucleusInterfaceReq { id: "GFT-REQ-02", section: "§14.2", summary: "Typed saved user-register view that sanitizes privileged CPU state", groups: &["threads", "process", "signals", "sandboxing", "debugging"] },
    NucleusInterfaceReq { id: "GFT-REQ-03", section: "§14.2", summary: "Per-thread work-before-return-to-user-mode flag and hook for signal delivery and cancellation", groups: &["signals", "process", "threads"] },
    NucleusInterfaceReq { id: "GFT-REQ-04", section: "§14.2", summary: "Cross-CPU trap force mechanism to pull a running thread on another core into the kernel", groups: &["signals", "memory", "debugging", "sandboxing"] },
    NucleusInterfaceReq { id: "GFT-REQ-05", section: "§14.2", summary: "Fault up-call delivering unresolved page faults and CPU exceptions to the thread personality", groups: &["signals", "memory", "debugging"] },
    NucleusInterfaceReq { id: "GFT-REQ-06", section: "§14.2", summary: "Nucleus wait primitives reporting Interrupted and Cancelled outcomes distinctly", groups: &["readiness", "futex", "pipes", "sockets", "clocks_timers", "event_descriptors", "io_uring"] },
    NucleusInterfaceReq { id: "GFT-REQ-07", section: "§14.2", summary: "Copy-on-write address-space duplication for single-threaded and general fork", groups: &["process", "memory"] },
    NucleusInterfaceReq { id: "GFT-REQ-08", section: "§14.2", summary: "Borrowed parent address space for vfork until child execve or exit", groups: &["process", "memory"] },
    NucleusInterfaceReq { id: "GFT-REQ-09", section: "§14.2", summary: "Process creation placing the root region as a child of a named launch region held by the instance", groups: &["process", "identity_exit", "namespaces"] },
    NucleusInterfaceReq { id: "GFT-REQ-10", section: "§14.2", summary: "Creation of persistent launch regions under a named parent region gated by spawn right", groups: &["process", "sessions_terminals", "credentials"] },
    NucleusInterfaceReq { id: "GFT-REQ-11", section: "§14.2", summary: "Fallible instance-budgeted arena allocation returning ENOMEM with zero global kernel heap allocation", groups: &["file_io", "paths_metadata", "memory", "memory_files", "readiness", "sockets", "mounts"] },
    NucleusInterfaceReq { id: "GFT-REQ-12", section: "§14.2/§7.9", summary: "Core-stack pivot, fault-fence verification, bounded non-recursive handler frames and core sleeping lock tokens", groups: &["sandboxing", "file_locks", "durability", "scheduling", "limits_info", "change_notification"] },
];

pub mod x86_64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            0 => Some(Syscall::Read),
            1 => Some(Syscall::Write),
            2 => Some(Syscall::Open),
            3 => Some(Syscall::Close),
            4 => Some(Syscall::Stat),
            5 => Some(Syscall::Fstat),
            6 => Some(Syscall::Lstat),
            7 => Some(Syscall::Poll),
            8 => Some(Syscall::Lseek),
            9 => Some(Syscall::Mmap),
            10 => Some(Syscall::Mprotect),
            11 => Some(Syscall::Munmap),
            12 => Some(Syscall::Brk),
            13 => Some(Syscall::RtSigaction),
            14 => Some(Syscall::RtSigprocmask),
            15 => Some(Syscall::RtSigreturn),
            16 => Some(Syscall::Ioctl),
            17 => Some(Syscall::Pread64),
            18 => Some(Syscall::Pwrite64),
            19 => Some(Syscall::Readv),
            20 => Some(Syscall::Writev),
            21 => Some(Syscall::Access),
            22 => Some(Syscall::Pipe),
            23 => Some(Syscall::Select),
            24 => Some(Syscall::SchedYield),
            25 => Some(Syscall::Mremap),
            26 => Some(Syscall::Msync),
            27 => Some(Syscall::Mincore),
            28 => Some(Syscall::Madvise),
            29 => Some(Syscall::Shmget),
            30 => Some(Syscall::Shmat),
            31 => Some(Syscall::Shmctl),
            32 => Some(Syscall::Dup),
            33 => Some(Syscall::Dup2),
            34 => Some(Syscall::Pause),
            35 => Some(Syscall::Nanosleep),
            36 => Some(Syscall::Getitimer),
            37 => Some(Syscall::Alarm),
            38 => Some(Syscall::Setitimer),
            39 => Some(Syscall::Getpid),
            40 => Some(Syscall::Sendfile),
            41 => Some(Syscall::Socket),
            42 => Some(Syscall::Connect),
            43 => Some(Syscall::Accept),
            44 => Some(Syscall::Sendto),
            45 => Some(Syscall::Recvfrom),
            46 => Some(Syscall::Sendmsg),
            47 => Some(Syscall::Recvmsg),
            48 => Some(Syscall::Shutdown),
            49 => Some(Syscall::Bind),
            50 => Some(Syscall::Listen),
            51 => Some(Syscall::Getsockname),
            52 => Some(Syscall::Getpeername),
            53 => Some(Syscall::Socketpair),
            54 => Some(Syscall::Setsockopt),
            55 => Some(Syscall::Getsockopt),
            56 => Some(Syscall::Clone),
            57 => Some(Syscall::Fork),
            58 => Some(Syscall::Vfork),
            59 => Some(Syscall::Execve),
            60 => Some(Syscall::Exit),
            61 => Some(Syscall::Wait4),
            62 => Some(Syscall::Kill),
            63 => Some(Syscall::Uname),
            64 => Some(Syscall::Semget),
            65 => Some(Syscall::Semop),
            66 => Some(Syscall::Semctl),
            67 => Some(Syscall::Shmdt),
            68 => Some(Syscall::Msgget),
            69 => Some(Syscall::Msgsnd),
            70 => Some(Syscall::Msgrcv),
            71 => Some(Syscall::Msgctl),
            72 => Some(Syscall::Fcntl),
            73 => Some(Syscall::Flock),
            74 => Some(Syscall::Fsync),
            75 => Some(Syscall::Fdatasync),
            76 => Some(Syscall::Truncate),
            77 => Some(Syscall::Ftruncate),
            78 => Some(Syscall::Getdents),
            79 => Some(Syscall::Getcwd),
            80 => Some(Syscall::Chdir),
            81 => Some(Syscall::Fchdir),
            82 => Some(Syscall::Rename),
            83 => Some(Syscall::Mkdir),
            84 => Some(Syscall::Rmdir),
            85 => Some(Syscall::Creat),
            86 => Some(Syscall::Link),
            87 => Some(Syscall::Unlink),
            88 => Some(Syscall::Symlink),
            89 => Some(Syscall::Readlink),
            90 => Some(Syscall::Chmod),
            91 => Some(Syscall::Fchmod),
            92 => Some(Syscall::Chown),
            93 => Some(Syscall::Fchown),
            94 => Some(Syscall::Lchown),
            95 => Some(Syscall::Umask),
            96 => Some(Syscall::Gettimeofday),
            97 => Some(Syscall::Getrlimit),
            98 => Some(Syscall::Getrusage),
            99 => Some(Syscall::Sysinfo),
            100 => Some(Syscall::Times),
            101 => Some(Syscall::Ptrace),
            102 => Some(Syscall::Getuid),
            103 => Some(Syscall::Syslog),
            104 => Some(Syscall::Getgid),
            105 => Some(Syscall::Setuid),
            106 => Some(Syscall::Setgid),
            107 => Some(Syscall::Geteuid),
            108 => Some(Syscall::Getegid),
            109 => Some(Syscall::Setpgid),
            110 => Some(Syscall::Getppid),
            111 => Some(Syscall::Getpgrp),
            112 => Some(Syscall::Setsid),
            113 => Some(Syscall::Setreuid),
            114 => Some(Syscall::Setregid),
            115 => Some(Syscall::Getgroups),
            116 => Some(Syscall::Setgroups),
            117 => Some(Syscall::Setresuid),
            118 => Some(Syscall::Getresuid),
            119 => Some(Syscall::Setresgid),
            120 => Some(Syscall::Getresgid),
            121 => Some(Syscall::Getpgid),
            122 => Some(Syscall::Setfsuid),
            123 => Some(Syscall::Setfsgid),
            124 => Some(Syscall::Getsid),
            125 => Some(Syscall::Capget),
            126 => Some(Syscall::Capset),
            127 => Some(Syscall::RtSigpending),
            128 => Some(Syscall::RtSigtimedwait),
            129 => Some(Syscall::RtSigqueueinfo),
            130 => Some(Syscall::RtSigsuspend),
            131 => Some(Syscall::Sigaltstack),
            132 => Some(Syscall::Utime),
            133 => Some(Syscall::Mknod),
            134 => Some(Syscall::Uselib),
            135 => Some(Syscall::Personality),
            136 => Some(Syscall::Ustat),
            137 => Some(Syscall::Statfs),
            138 => Some(Syscall::Fstatfs),
            139 => Some(Syscall::Sysfs),
            140 => Some(Syscall::Getpriority),
            141 => Some(Syscall::Setpriority),
            142 => Some(Syscall::SchedSetparam),
            143 => Some(Syscall::SchedGetparam),
            144 => Some(Syscall::SchedSetscheduler),
            145 => Some(Syscall::SchedGetscheduler),
            146 => Some(Syscall::SchedGetPriorityMax),
            147 => Some(Syscall::SchedGetPriorityMin),
            148 => Some(Syscall::SchedRrGetInterval),
            149 => Some(Syscall::Mlock),
            150 => Some(Syscall::Munlock),
            151 => Some(Syscall::Mlockall),
            152 => Some(Syscall::Munlockall),
            153 => Some(Syscall::Vhangup),
            154 => Some(Syscall::ModifyLdt),
            155 => Some(Syscall::PivotRoot),
            156 => Some(Syscall::Sysctl),
            157 => Some(Syscall::Prctl),
            158 => Some(Syscall::ArchPrctl),
            159 => Some(Syscall::Adjtimex),
            160 => Some(Syscall::Setrlimit),
            161 => Some(Syscall::Chroot),
            162 => Some(Syscall::Sync),
            163 => Some(Syscall::Acct),
            164 => Some(Syscall::Settimeofday),
            165 => Some(Syscall::Mount),
            166 => Some(Syscall::Umount2),
            167 => Some(Syscall::Swapon),
            168 => Some(Syscall::Swapoff),
            169 => Some(Syscall::Reboot),
            170 => Some(Syscall::Sethostname),
            171 => Some(Syscall::Setdomainname),
            172 => Some(Syscall::Iopl),
            173 => Some(Syscall::Ioperm),
            174 => Some(Syscall::CreateModule),
            175 => Some(Syscall::InitModule),
            176 => Some(Syscall::DeleteModule),
            177 => Some(Syscall::GetKernelSyms),
            178 => Some(Syscall::QueryModule),
            179 => Some(Syscall::Quotactl),
            180 => Some(Syscall::Nfsservctl),
            181 => Some(Syscall::Getpmsg),
            182 => Some(Syscall::Putpmsg),
            183 => Some(Syscall::AfsSyscall),
            184 => Some(Syscall::Tuxcall),
            185 => Some(Syscall::Security),
            186 => Some(Syscall::Gettid),
            187 => Some(Syscall::Readahead),
            188 => Some(Syscall::Setxattr),
            189 => Some(Syscall::Lsetxattr),
            190 => Some(Syscall::Fsetxattr),
            191 => Some(Syscall::Getxattr),
            192 => Some(Syscall::Lgetxattr),
            193 => Some(Syscall::Fgetxattr),
            194 => Some(Syscall::Listxattr),
            195 => Some(Syscall::Llistxattr),
            196 => Some(Syscall::Flistxattr),
            197 => Some(Syscall::Removexattr),
            198 => Some(Syscall::Lremovexattr),
            199 => Some(Syscall::Fremovexattr),
            200 => Some(Syscall::Tkill),
            201 => Some(Syscall::Time),
            202 => Some(Syscall::Futex),
            203 => Some(Syscall::SchedSetaffinity),
            204 => Some(Syscall::SchedGetaffinity),
            205 => Some(Syscall::SetThreadArea),
            206 => Some(Syscall::IoSetup),
            207 => Some(Syscall::IoDestroy),
            208 => Some(Syscall::IoGetevents),
            209 => Some(Syscall::IoSubmit),
            210 => Some(Syscall::IoCancel),
            211 => Some(Syscall::GetThreadArea),
            212 => Some(Syscall::LookupDcookie),
            213 => Some(Syscall::EpollCreate),
            214 => Some(Syscall::EpollCtlOld),
            215 => Some(Syscall::EpollWaitOld),
            216 => Some(Syscall::RemapFilePages),
            217 => Some(Syscall::Getdents64),
            218 => Some(Syscall::SetTidAddress),
            219 => Some(Syscall::RestartSyscall),
            220 => Some(Syscall::Semtimedop),
            221 => Some(Syscall::Fadvise64),
            222 => Some(Syscall::TimerCreate),
            223 => Some(Syscall::TimerSettime),
            224 => Some(Syscall::TimerGettime),
            225 => Some(Syscall::TimerGetoverrun),
            226 => Some(Syscall::TimerDelete),
            227 => Some(Syscall::ClockSettime),
            228 => Some(Syscall::ClockGettime),
            229 => Some(Syscall::ClockGetres),
            230 => Some(Syscall::ClockNanosleep),
            231 => Some(Syscall::ExitGroup),
            232 => Some(Syscall::EpollWait),
            233 => Some(Syscall::EpollCtl),
            234 => Some(Syscall::Tgkill),
            235 => Some(Syscall::Utimes),
            236 => Some(Syscall::Vserver),
            237 => Some(Syscall::Mbind),
            238 => Some(Syscall::SetMempolicy),
            239 => Some(Syscall::GetMempolicy),
            240 => Some(Syscall::MqOpen),
            241 => Some(Syscall::MqUnlink),
            242 => Some(Syscall::MqTimedsend),
            243 => Some(Syscall::MqTimedreceive),
            244 => Some(Syscall::MqNotify),
            245 => Some(Syscall::MqGetsetattr),
            246 => Some(Syscall::KexecLoad),
            247 => Some(Syscall::Waitid),
            248 => Some(Syscall::AddKey),
            249 => Some(Syscall::RequestKey),
            250 => Some(Syscall::Keyctl),
            251 => Some(Syscall::IoprioSet),
            252 => Some(Syscall::IoprioGet),
            253 => Some(Syscall::InotifyInit),
            254 => Some(Syscall::InotifyAddWatch),
            255 => Some(Syscall::InotifyRmWatch),
            256 => Some(Syscall::MigratePages),
            257 => Some(Syscall::Openat),
            258 => Some(Syscall::Mkdirat),
            259 => Some(Syscall::Mknodat),
            260 => Some(Syscall::Fchownat),
            261 => Some(Syscall::Futimesat),
            262 => Some(Syscall::Newfstatat),
            263 => Some(Syscall::Unlinkat),
            264 => Some(Syscall::Renameat),
            265 => Some(Syscall::Linkat),
            266 => Some(Syscall::Symlinkat),
            267 => Some(Syscall::Readlinkat),
            268 => Some(Syscall::Fchmodat),
            269 => Some(Syscall::Faccessat),
            270 => Some(Syscall::Pselect6),
            271 => Some(Syscall::Ppoll),
            272 => Some(Syscall::Unshare),
            273 => Some(Syscall::SetRobustList),
            274 => Some(Syscall::GetRobustList),
            275 => Some(Syscall::Splice),
            276 => Some(Syscall::Tee),
            277 => Some(Syscall::SyncFileRange),
            278 => Some(Syscall::Vmsplice),
            279 => Some(Syscall::MovePages),
            280 => Some(Syscall::Utimensat),
            281 => Some(Syscall::EpollPwait),
            282 => Some(Syscall::Signalfd),
            283 => Some(Syscall::TimerfdCreate),
            284 => Some(Syscall::Eventfd),
            285 => Some(Syscall::Fallocate),
            286 => Some(Syscall::TimerfdSettime),
            287 => Some(Syscall::TimerfdGettime),
            288 => Some(Syscall::Accept4),
            289 => Some(Syscall::Signalfd4),
            290 => Some(Syscall::Eventfd2),
            291 => Some(Syscall::EpollCreate1),
            292 => Some(Syscall::Dup3),
            293 => Some(Syscall::Pipe2),
            294 => Some(Syscall::InotifyInit1),
            295 => Some(Syscall::Preadv),
            296 => Some(Syscall::Pwritev),
            297 => Some(Syscall::RtTgsigqueueinfo),
            298 => Some(Syscall::PerfEventOpen),
            299 => Some(Syscall::Recvmmsg),
            300 => Some(Syscall::FanotifyInit),
            301 => Some(Syscall::FanotifyMark),
            302 => Some(Syscall::Prlimit64),
            303 => Some(Syscall::NameToHandleAt),
            304 => Some(Syscall::OpenByHandleAt),
            305 => Some(Syscall::ClockAdjtime),
            306 => Some(Syscall::Syncfs),
            307 => Some(Syscall::Sendmmsg),
            308 => Some(Syscall::Setns),
            309 => Some(Syscall::Getcpu),
            310 => Some(Syscall::ProcessVmReadv),
            311 => Some(Syscall::ProcessVmWritev),
            312 => Some(Syscall::Kcmp),
            313 => Some(Syscall::FinitModule),
            314 => Some(Syscall::SchedSetattr),
            315 => Some(Syscall::SchedGetattr),
            316 => Some(Syscall::Renameat2),
            317 => Some(Syscall::Seccomp),
            318 => Some(Syscall::Getrandom),
            319 => Some(Syscall::MemfdCreate),
            320 => Some(Syscall::KexecFileLoad),
            321 => Some(Syscall::Bpf),
            322 => Some(Syscall::Execveat),
            323 => Some(Syscall::Userfaultfd),
            324 => Some(Syscall::Membarrier),
            325 => Some(Syscall::Mlock2),
            326 => Some(Syscall::CopyFileRange),
            327 => Some(Syscall::Preadv2),
            328 => Some(Syscall::Pwritev2),
            329 => Some(Syscall::PkeyMprotect),
            330 => Some(Syscall::PkeyAlloc),
            331 => Some(Syscall::PkeyFree),
            332 => Some(Syscall::Statx),
            333 => Some(Syscall::IoPgetevents),
            334 => Some(Syscall::Rseq),
            335 => Some(Syscall::Uretprobe),
            424 => Some(Syscall::PidfdSendSignal),
            425 => Some(Syscall::IoUringSetup),
            426 => Some(Syscall::IoUringEnter),
            427 => Some(Syscall::IoUringRegister),
            428 => Some(Syscall::OpenTree),
            429 => Some(Syscall::MoveMount),
            430 => Some(Syscall::Fsopen),
            431 => Some(Syscall::Fsconfig),
            432 => Some(Syscall::Fsmount),
            433 => Some(Syscall::Fspick),
            434 => Some(Syscall::PidfdOpen),
            435 => Some(Syscall::Clone3),
            436 => Some(Syscall::CloseRange),
            437 => Some(Syscall::Openat2),
            438 => Some(Syscall::PidfdGetfd),
            439 => Some(Syscall::Faccessat2),
            440 => Some(Syscall::ProcessMadvise),
            441 => Some(Syscall::EpollPwait2),
            442 => Some(Syscall::MountSetattr),
            443 => Some(Syscall::QuotactlFd),
            444 => Some(Syscall::LandlockCreateRuleset),
            445 => Some(Syscall::LandlockAddRule),
            446 => Some(Syscall::LandlockRestrictSelf),
            447 => Some(Syscall::MemfdSecret),
            448 => Some(Syscall::ProcessMrelease),
            449 => Some(Syscall::FutexWaitv),
            450 => Some(Syscall::SetMempolicyHomeNode),
            451 => Some(Syscall::Cachestat),
            452 => Some(Syscall::Fchmodat2),
            453 => Some(Syscall::MapShadowStack),
            454 => Some(Syscall::FutexWake),
            455 => Some(Syscall::FutexWait),
            456 => Some(Syscall::FutexRequeue),
            457 => Some(Syscall::Statmount),
            458 => Some(Syscall::Listmount),
            459 => Some(Syscall::LsmGetSelfAttr),
            460 => Some(Syscall::LsmSetSelfAttr),
            461 => Some(Syscall::LsmListModules),
            462 => Some(Syscall::Mseal),
            463 => Some(Syscall::Setxattrat),
            464 => Some(Syscall::Getxattrat),
            465 => Some(Syscall::Listxattrat),
            466 => Some(Syscall::Removexattrat),
            _ => None,
        }
    }

    pub mod open {
        pub const O_DIRECTORY: u64 = 65536;
        pub const O_NOFOLLOW: u64 = 131072;
        pub const O_DIRECT: u64 = 16384;
        pub const O_LARGEFILE: u64 = 32768;
    }

    pub mod open_whole {
        pub const O_TMPFILE: u64 = 4259840;
    }

    pub mod audit {
        pub const AUDIT_ARCH: u32 = 3221225534;
    }

    pub mod arch_prctl {
        pub const ARCH_SET_GS: u64 = 4097;
        pub const ARCH_SET_FS: u64 = 4098;
        pub const ARCH_GET_FS: u64 = 4099;
        pub const ARCH_GET_GS: u64 = 4100;
    }

    pub mod altstack {
        pub const MINSIGSTKSZ: usize = 2048;
    }

    pub mod signal_frame {
        pub const FRAME_INFO: usize = 312;
        pub const FRAME_CONTEXT: usize = 8;
        pub const FRAME_STACK: usize = 24;
        pub const FRAME_MASK: usize = 304;
        pub const FRAME_R0: usize = 152;
        pub const FRAME_R1: usize = 160;
        pub const FRAME_R2: usize = 144;
        pub const FRAME_R3: usize = 136;
        pub const FRAME_R5: usize = 128;
        pub const FRAME_R6: usize = 120;
        pub const FRAME_R7: usize = 112;
        pub const FRAME_R8: usize = 48;
        pub const FRAME_R9: usize = 56;
        pub const FRAME_R10: usize = 64;
        pub const FRAME_R11: usize = 72;
        pub const FRAME_R12: usize = 80;
        pub const FRAME_R13: usize = 88;
        pub const FRAME_R14: usize = 96;
        pub const FRAME_R15: usize = 104;
        pub const FRAME_SP: usize = 168;
        pub const FRAME_PC: usize = 176;
        pub const FRAME_FLAGS: usize = 184;
        pub const FRAME_FP: usize = 232;
    }

    pub mod stat {
        pub const STAT_RDEV: usize = 40;
    }
    pub const CONSOLE_TERMIOS: [u8; 36] = [0, 5, 0, 0, 5, 0, 0, 0, 189, 12, 0, 0, 59, 138, 0, 0, 0, 3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0];

    pub mod layout {
        pub mod stat {
            pub const STRIDE: usize = 144;
            pub const ALIGN: usize = 8;
            pub const ST_SIZE_OFFSET: usize = 48;
            pub const ST_MODE_OFFSET: usize = 24;
            pub const ST_NLINK_OFFSET: usize = 16;
            pub const ST_UID_OFFSET: usize = 28;
            pub const ST_GID_OFFSET: usize = 32;
            pub const ST_ATIME_OFFSET: usize = 72;
            pub const ST_ATIME_NSEC_OFFSET: usize = 80;
            pub const ST_MTIME_OFFSET: usize = 88;
            pub const ST_MTIME_NSEC_OFFSET: usize = 96;
        }

        pub mod epoll_event {
            pub const STRIDE: usize = 12;
            pub const ALIGN: usize = 4;
            pub const EVENTS_OFFSET: usize = 0;
            pub const DATA_OFFSET: usize = 4;
        }

        pub mod utsname {
            pub const STRIDE: usize = 390;
            pub const ALIGN: usize = 1;
            pub const SYSNAME_OFFSET: usize = 0;
            pub const NODENAME_OFFSET: usize = 65;
            pub const RELEASE_OFFSET: usize = 130;
            pub const VERSION_OFFSET: usize = 195;
            pub const MACHINE_OFFSET: usize = 260;
            pub const DOMAINNAME_OFFSET: usize = 325;
        }

        pub mod iovec {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const IOV_BASE_OFFSET: usize = 0;
            pub const IOV_LEN_OFFSET: usize = 8;
        }

        pub mod pipefd_pair {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const READ_FD_OFFSET: usize = 0;
            pub const WRITE_FD_OFFSET: usize = 4;
        }

        pub mod pollfd {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const FD_OFFSET: usize = 0;
            pub const EVENTS_OFFSET: usize = 4;
            pub const REVENTS_OFFSET: usize = 6;
        }

        pub mod timespec {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const TV_SEC_OFFSET: usize = 0;
            pub const TV_NSEC_OFFSET: usize = 8;
        }

        pub mod itimerspec {
            pub const STRIDE: usize = 32;
            pub const ALIGN: usize = 8;
            pub const IT_INTERVAL_OFFSET: usize = 0;
            pub const IT_VALUE_OFFSET: usize = 16;
        }

        pub mod timeval {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const TV_SEC_OFFSET: usize = 0;
            pub const TV_USEC_OFFSET: usize = 8;
        }

        pub mod itimerval {
            pub const STRIDE: usize = 32;
            pub const ALIGN: usize = 8;
            pub const IT_INTERVAL_OFFSET: usize = 0;
            pub const IT_VALUE_OFFSET: usize = 16;
        }

        pub mod kernel_sigset {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const BITS_OFFSET: usize = 0;
        }

        pub mod pselect6_sigarg {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const SS_OFFSET: usize = 0;
            pub const SS_LEN_OFFSET: usize = 8;
        }

        pub mod counter {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const VALUE_OFFSET: usize = 0;
        }

        pub mod fdset_word {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const BITS_OFFSET: usize = 0;
        }

        pub mod rlimit64 {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const RLIM_CUR_OFFSET: usize = 0;
            pub const RLIM_MAX_OFFSET: usize = 8;
        }

        pub mod cap_header {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const VERSION_OFFSET: usize = 0;
            pub const PID_OFFSET: usize = 4;
        }

        pub mod cap_data_legacy {
            pub const STRIDE: usize = 12;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod cap_data {
            pub const STRIDE: usize = 24;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod timezone {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod robust_list_head {
            pub const STRIDE: usize = 24;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod sockaddr_un {
            pub const STRIDE: usize = 110;
            pub const ALIGN: usize = 2;
            pub const SUN_FAMILY_OFFSET: usize = 0;
            pub const SUN_PATH_OFFSET: usize = 2;
        }

        pub mod kernel_termios {
            pub const STRIDE: usize = 36;
            pub const ALIGN: usize = 4;
            pub const C_IFLAG_OFFSET: usize = 0;
            pub const C_OFLAG_OFFSET: usize = 4;
            pub const C_CFLAG_OFFSET: usize = 8;
            pub const C_LFLAG_OFFSET: usize = 12;
            pub const CONTROL_BYTES_OFFSET: usize = 16;
        }

        pub mod winsize {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 2;
            pub const WS_ROW_OFFSET: usize = 0;
            pub const WS_COL_OFFSET: usize = 2;
            pub const WS_XPIXEL_OFFSET: usize = 4;
            pub const WS_YPIXEL_OFFSET: usize = 6;
        }
    }
}

pub mod aarch64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            0 => Some(Syscall::IoSetup),
            1 => Some(Syscall::IoDestroy),
            2 => Some(Syscall::IoSubmit),
            3 => Some(Syscall::IoCancel),
            4 => Some(Syscall::IoGetevents),
            5 => Some(Syscall::Setxattr),
            6 => Some(Syscall::Lsetxattr),
            7 => Some(Syscall::Fsetxattr),
            8 => Some(Syscall::Getxattr),
            9 => Some(Syscall::Lgetxattr),
            10 => Some(Syscall::Fgetxattr),
            11 => Some(Syscall::Listxattr),
            12 => Some(Syscall::Llistxattr),
            13 => Some(Syscall::Flistxattr),
            14 => Some(Syscall::Removexattr),
            15 => Some(Syscall::Lremovexattr),
            16 => Some(Syscall::Fremovexattr),
            17 => Some(Syscall::Getcwd),
            18 => Some(Syscall::LookupDcookie),
            19 => Some(Syscall::Eventfd2),
            20 => Some(Syscall::EpollCreate1),
            21 => Some(Syscall::EpollCtl),
            22 => Some(Syscall::EpollPwait),
            23 => Some(Syscall::Dup),
            24 => Some(Syscall::Dup3),
            25 => Some(Syscall::Fcntl),
            26 => Some(Syscall::InotifyInit1),
            27 => Some(Syscall::InotifyAddWatch),
            28 => Some(Syscall::InotifyRmWatch),
            29 => Some(Syscall::Ioctl),
            30 => Some(Syscall::IoprioSet),
            31 => Some(Syscall::IoprioGet),
            32 => Some(Syscall::Flock),
            33 => Some(Syscall::Mknodat),
            34 => Some(Syscall::Mkdirat),
            35 => Some(Syscall::Unlinkat),
            36 => Some(Syscall::Symlinkat),
            37 => Some(Syscall::Linkat),
            38 => Some(Syscall::Renameat),
            39 => Some(Syscall::Umount2),
            40 => Some(Syscall::Mount),
            41 => Some(Syscall::PivotRoot),
            42 => Some(Syscall::Nfsservctl),
            43 => Some(Syscall::Statfs),
            44 => Some(Syscall::Fstatfs),
            45 => Some(Syscall::Truncate),
            46 => Some(Syscall::Ftruncate),
            47 => Some(Syscall::Fallocate),
            48 => Some(Syscall::Faccessat),
            49 => Some(Syscall::Chdir),
            50 => Some(Syscall::Fchdir),
            51 => Some(Syscall::Chroot),
            52 => Some(Syscall::Fchmod),
            53 => Some(Syscall::Fchmodat),
            54 => Some(Syscall::Fchownat),
            55 => Some(Syscall::Fchown),
            56 => Some(Syscall::Openat),
            57 => Some(Syscall::Close),
            58 => Some(Syscall::Vhangup),
            59 => Some(Syscall::Pipe2),
            60 => Some(Syscall::Quotactl),
            61 => Some(Syscall::Getdents64),
            62 => Some(Syscall::Lseek),
            63 => Some(Syscall::Read),
            64 => Some(Syscall::Write),
            65 => Some(Syscall::Readv),
            66 => Some(Syscall::Writev),
            67 => Some(Syscall::Pread64),
            68 => Some(Syscall::Pwrite64),
            69 => Some(Syscall::Preadv),
            70 => Some(Syscall::Pwritev),
            71 => Some(Syscall::Sendfile),
            72 => Some(Syscall::Pselect6),
            73 => Some(Syscall::Ppoll),
            74 => Some(Syscall::Signalfd4),
            75 => Some(Syscall::Vmsplice),
            76 => Some(Syscall::Splice),
            77 => Some(Syscall::Tee),
            78 => Some(Syscall::Readlinkat),
            79 => Some(Syscall::Newfstatat),
            80 => Some(Syscall::Fstat),
            81 => Some(Syscall::Sync),
            82 => Some(Syscall::Fsync),
            83 => Some(Syscall::Fdatasync),
            84 => Some(Syscall::SyncFileRange),
            85 => Some(Syscall::TimerfdCreate),
            86 => Some(Syscall::TimerfdSettime),
            87 => Some(Syscall::TimerfdGettime),
            88 => Some(Syscall::Utimensat),
            89 => Some(Syscall::Acct),
            90 => Some(Syscall::Capget),
            91 => Some(Syscall::Capset),
            92 => Some(Syscall::Personality),
            93 => Some(Syscall::Exit),
            94 => Some(Syscall::ExitGroup),
            95 => Some(Syscall::Waitid),
            96 => Some(Syscall::SetTidAddress),
            97 => Some(Syscall::Unshare),
            98 => Some(Syscall::Futex),
            99 => Some(Syscall::SetRobustList),
            100 => Some(Syscall::GetRobustList),
            101 => Some(Syscall::Nanosleep),
            102 => Some(Syscall::Getitimer),
            103 => Some(Syscall::Setitimer),
            104 => Some(Syscall::KexecLoad),
            105 => Some(Syscall::InitModule),
            106 => Some(Syscall::DeleteModule),
            107 => Some(Syscall::TimerCreate),
            108 => Some(Syscall::TimerGettime),
            109 => Some(Syscall::TimerGetoverrun),
            110 => Some(Syscall::TimerSettime),
            111 => Some(Syscall::TimerDelete),
            112 => Some(Syscall::ClockSettime),
            113 => Some(Syscall::ClockGettime),
            114 => Some(Syscall::ClockGetres),
            115 => Some(Syscall::ClockNanosleep),
            116 => Some(Syscall::Syslog),
            117 => Some(Syscall::Ptrace),
            118 => Some(Syscall::SchedSetparam),
            119 => Some(Syscall::SchedSetscheduler),
            120 => Some(Syscall::SchedGetscheduler),
            121 => Some(Syscall::SchedGetparam),
            122 => Some(Syscall::SchedSetaffinity),
            123 => Some(Syscall::SchedGetaffinity),
            124 => Some(Syscall::SchedYield),
            125 => Some(Syscall::SchedGetPriorityMax),
            126 => Some(Syscall::SchedGetPriorityMin),
            127 => Some(Syscall::SchedRrGetInterval),
            128 => Some(Syscall::RestartSyscall),
            129 => Some(Syscall::Kill),
            130 => Some(Syscall::Tkill),
            131 => Some(Syscall::Tgkill),
            132 => Some(Syscall::Sigaltstack),
            133 => Some(Syscall::RtSigsuspend),
            134 => Some(Syscall::RtSigaction),
            135 => Some(Syscall::RtSigprocmask),
            136 => Some(Syscall::RtSigpending),
            137 => Some(Syscall::RtSigtimedwait),
            138 => Some(Syscall::RtSigqueueinfo),
            139 => Some(Syscall::RtSigreturn),
            140 => Some(Syscall::Setpriority),
            141 => Some(Syscall::Getpriority),
            142 => Some(Syscall::Reboot),
            143 => Some(Syscall::Setregid),
            144 => Some(Syscall::Setgid),
            145 => Some(Syscall::Setreuid),
            146 => Some(Syscall::Setuid),
            147 => Some(Syscall::Setresuid),
            148 => Some(Syscall::Getresuid),
            149 => Some(Syscall::Setresgid),
            150 => Some(Syscall::Getresgid),
            151 => Some(Syscall::Setfsuid),
            152 => Some(Syscall::Setfsgid),
            153 => Some(Syscall::Times),
            154 => Some(Syscall::Setpgid),
            155 => Some(Syscall::Getpgid),
            156 => Some(Syscall::Getsid),
            157 => Some(Syscall::Setsid),
            158 => Some(Syscall::Getgroups),
            159 => Some(Syscall::Setgroups),
            160 => Some(Syscall::Uname),
            161 => Some(Syscall::Sethostname),
            162 => Some(Syscall::Setdomainname),
            163 => Some(Syscall::Getrlimit),
            164 => Some(Syscall::Setrlimit),
            165 => Some(Syscall::Getrusage),
            166 => Some(Syscall::Umask),
            167 => Some(Syscall::Prctl),
            168 => Some(Syscall::Getcpu),
            169 => Some(Syscall::Gettimeofday),
            170 => Some(Syscall::Settimeofday),
            171 => Some(Syscall::Adjtimex),
            172 => Some(Syscall::Getpid),
            173 => Some(Syscall::Getppid),
            174 => Some(Syscall::Getuid),
            175 => Some(Syscall::Geteuid),
            176 => Some(Syscall::Getgid),
            177 => Some(Syscall::Getegid),
            178 => Some(Syscall::Gettid),
            179 => Some(Syscall::Sysinfo),
            180 => Some(Syscall::MqOpen),
            181 => Some(Syscall::MqUnlink),
            182 => Some(Syscall::MqTimedsend),
            183 => Some(Syscall::MqTimedreceive),
            184 => Some(Syscall::MqNotify),
            185 => Some(Syscall::MqGetsetattr),
            186 => Some(Syscall::Msgget),
            187 => Some(Syscall::Msgctl),
            188 => Some(Syscall::Msgrcv),
            189 => Some(Syscall::Msgsnd),
            190 => Some(Syscall::Semget),
            191 => Some(Syscall::Semctl),
            192 => Some(Syscall::Semtimedop),
            193 => Some(Syscall::Semop),
            194 => Some(Syscall::Shmget),
            195 => Some(Syscall::Shmctl),
            196 => Some(Syscall::Shmat),
            197 => Some(Syscall::Shmdt),
            198 => Some(Syscall::Socket),
            199 => Some(Syscall::Socketpair),
            200 => Some(Syscall::Bind),
            201 => Some(Syscall::Listen),
            202 => Some(Syscall::Accept),
            203 => Some(Syscall::Connect),
            204 => Some(Syscall::Getsockname),
            205 => Some(Syscall::Getpeername),
            206 => Some(Syscall::Sendto),
            207 => Some(Syscall::Recvfrom),
            208 => Some(Syscall::Setsockopt),
            209 => Some(Syscall::Getsockopt),
            210 => Some(Syscall::Shutdown),
            211 => Some(Syscall::Sendmsg),
            212 => Some(Syscall::Recvmsg),
            213 => Some(Syscall::Readahead),
            214 => Some(Syscall::Brk),
            215 => Some(Syscall::Munmap),
            216 => Some(Syscall::Mremap),
            217 => Some(Syscall::AddKey),
            218 => Some(Syscall::RequestKey),
            219 => Some(Syscall::Keyctl),
            220 => Some(Syscall::Clone),
            221 => Some(Syscall::Execve),
            222 => Some(Syscall::Mmap),
            223 => Some(Syscall::Fadvise64),
            224 => Some(Syscall::Swapon),
            225 => Some(Syscall::Swapoff),
            226 => Some(Syscall::Mprotect),
            227 => Some(Syscall::Msync),
            228 => Some(Syscall::Mlock),
            229 => Some(Syscall::Munlock),
            230 => Some(Syscall::Mlockall),
            231 => Some(Syscall::Munlockall),
            232 => Some(Syscall::Mincore),
            233 => Some(Syscall::Madvise),
            234 => Some(Syscall::RemapFilePages),
            235 => Some(Syscall::Mbind),
            236 => Some(Syscall::GetMempolicy),
            237 => Some(Syscall::SetMempolicy),
            238 => Some(Syscall::MigratePages),
            239 => Some(Syscall::MovePages),
            240 => Some(Syscall::RtTgsigqueueinfo),
            241 => Some(Syscall::PerfEventOpen),
            242 => Some(Syscall::Accept4),
            243 => Some(Syscall::Recvmmsg),
            260 => Some(Syscall::Wait4),
            261 => Some(Syscall::Prlimit64),
            262 => Some(Syscall::FanotifyInit),
            263 => Some(Syscall::FanotifyMark),
            264 => Some(Syscall::NameToHandleAt),
            265 => Some(Syscall::OpenByHandleAt),
            266 => Some(Syscall::ClockAdjtime),
            267 => Some(Syscall::Syncfs),
            268 => Some(Syscall::Setns),
            269 => Some(Syscall::Sendmmsg),
            270 => Some(Syscall::ProcessVmReadv),
            271 => Some(Syscall::ProcessVmWritev),
            272 => Some(Syscall::Kcmp),
            273 => Some(Syscall::FinitModule),
            274 => Some(Syscall::SchedSetattr),
            275 => Some(Syscall::SchedGetattr),
            276 => Some(Syscall::Renameat2),
            277 => Some(Syscall::Seccomp),
            278 => Some(Syscall::Getrandom),
            279 => Some(Syscall::MemfdCreate),
            280 => Some(Syscall::Bpf),
            281 => Some(Syscall::Execveat),
            282 => Some(Syscall::Userfaultfd),
            283 => Some(Syscall::Membarrier),
            284 => Some(Syscall::Mlock2),
            285 => Some(Syscall::CopyFileRange),
            286 => Some(Syscall::Preadv2),
            287 => Some(Syscall::Pwritev2),
            288 => Some(Syscall::PkeyMprotect),
            289 => Some(Syscall::PkeyAlloc),
            290 => Some(Syscall::PkeyFree),
            291 => Some(Syscall::Statx),
            292 => Some(Syscall::IoPgetevents),
            293 => Some(Syscall::Rseq),
            294 => Some(Syscall::KexecFileLoad),
            424 => Some(Syscall::PidfdSendSignal),
            425 => Some(Syscall::IoUringSetup),
            426 => Some(Syscall::IoUringEnter),
            427 => Some(Syscall::IoUringRegister),
            428 => Some(Syscall::OpenTree),
            429 => Some(Syscall::MoveMount),
            430 => Some(Syscall::Fsopen),
            431 => Some(Syscall::Fsconfig),
            432 => Some(Syscall::Fsmount),
            433 => Some(Syscall::Fspick),
            434 => Some(Syscall::PidfdOpen),
            435 => Some(Syscall::Clone3),
            436 => Some(Syscall::CloseRange),
            437 => Some(Syscall::Openat2),
            438 => Some(Syscall::PidfdGetfd),
            439 => Some(Syscall::Faccessat2),
            440 => Some(Syscall::ProcessMadvise),
            441 => Some(Syscall::EpollPwait2),
            442 => Some(Syscall::MountSetattr),
            443 => Some(Syscall::QuotactlFd),
            444 => Some(Syscall::LandlockCreateRuleset),
            445 => Some(Syscall::LandlockAddRule),
            446 => Some(Syscall::LandlockRestrictSelf),
            447 => Some(Syscall::MemfdSecret),
            448 => Some(Syscall::ProcessMrelease),
            449 => Some(Syscall::FutexWaitv),
            450 => Some(Syscall::SetMempolicyHomeNode),
            451 => Some(Syscall::Cachestat),
            452 => Some(Syscall::Fchmodat2),
            453 => Some(Syscall::MapShadowStack),
            454 => Some(Syscall::FutexWake),
            455 => Some(Syscall::FutexWait),
            456 => Some(Syscall::FutexRequeue),
            457 => Some(Syscall::Statmount),
            458 => Some(Syscall::Listmount),
            459 => Some(Syscall::LsmGetSelfAttr),
            460 => Some(Syscall::LsmSetSelfAttr),
            461 => Some(Syscall::LsmListModules),
            462 => Some(Syscall::Mseal),
            463 => Some(Syscall::Setxattrat),
            464 => Some(Syscall::Getxattrat),
            465 => Some(Syscall::Listxattrat),
            466 => Some(Syscall::Removexattrat),
            _ => None,
        }
    }

    pub mod open {
        pub const O_DIRECTORY: u64 = 16384;
        pub const O_NOFOLLOW: u64 = 32768;
        pub const O_DIRECT: u64 = 65536;
        pub const O_LARGEFILE: u64 = 131072;
    }

    pub mod open_whole {
        pub const O_TMPFILE: u64 = 4210688;
    }

    pub mod audit {
        pub const AUDIT_ARCH: u32 = 3221225655;
    }

    pub mod altstack {
        pub const MINSIGSTKSZ: usize = 5120;
    }

    pub mod signal_frame {
        pub const FRAME_INFO: usize = 0;
        pub const FRAME_CONTEXT: usize = 128;
        pub const FRAME_STACK: usize = 144;
        pub const FRAME_MASK: usize = 168;
        pub const FRAME_R0: usize = 312;
        pub const FRAME_R1: usize = 320;
        pub const FRAME_R2: usize = 328;
        pub const FRAME_R3: usize = 336;
        pub const FRAME_R5: usize = 352;
        pub const FRAME_R6: usize = 360;
        pub const FRAME_R7: usize = 368;
        pub const FRAME_R8: usize = 376;
        pub const FRAME_R9: usize = 384;
        pub const FRAME_R10: usize = 392;
        pub const FRAME_R11: usize = 400;
        pub const FRAME_R12: usize = 408;
        pub const FRAME_R13: usize = 416;
        pub const FRAME_R14: usize = 424;
        pub const FRAME_R15: usize = 432;
        pub const FRAME_SP: usize = 560;
        pub const FRAME_PC: usize = 568;
        pub const FRAME_FLAGS: usize = 576;
        pub const FRAME_FP: usize = 592;
    }

    pub mod signal_fp {
        pub const FPSIMD_MAGIC: u32 = 1179680769;
        pub const FPSIMD_SIZE: u32 = 528;
        pub const FPSIMD_FPSR: u32 = 8;
        pub const FPSIMD_FPCR: u32 = 12;
        pub const FPSIMD_VREGS: u32 = 16;
    }

    pub mod stat {
        pub const STAT_RDEV: usize = 32;
    }
    pub const CONSOLE_TERMIOS: [u8; 36] = [0, 5, 0, 0, 5, 0, 0, 0, 191, 12, 0, 0, 59, 138, 0, 0, 0, 3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0];

    pub mod layout {
        pub mod stat {
            pub const STRIDE: usize = 128;
            pub const ALIGN: usize = 8;
            pub const ST_SIZE_OFFSET: usize = 48;
            pub const ST_MODE_OFFSET: usize = 16;
            pub const ST_NLINK_OFFSET: usize = 20;
            pub const ST_UID_OFFSET: usize = 24;
            pub const ST_GID_OFFSET: usize = 28;
            pub const ST_ATIME_OFFSET: usize = 72;
            pub const ST_ATIME_NSEC_OFFSET: usize = 80;
            pub const ST_MTIME_OFFSET: usize = 88;
            pub const ST_MTIME_NSEC_OFFSET: usize = 96;
        }

        pub mod epoll_event {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const EVENTS_OFFSET: usize = 0;
            pub const DATA_OFFSET: usize = 8;
        }

        pub mod utsname {
            pub const STRIDE: usize = 390;
            pub const ALIGN: usize = 1;
            pub const SYSNAME_OFFSET: usize = 0;
            pub const NODENAME_OFFSET: usize = 65;
            pub const RELEASE_OFFSET: usize = 130;
            pub const VERSION_OFFSET: usize = 195;
            pub const MACHINE_OFFSET: usize = 260;
            pub const DOMAINNAME_OFFSET: usize = 325;
        }

        pub mod iovec {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const IOV_BASE_OFFSET: usize = 0;
            pub const IOV_LEN_OFFSET: usize = 8;
        }

        pub mod pipefd_pair {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const READ_FD_OFFSET: usize = 0;
            pub const WRITE_FD_OFFSET: usize = 4;
        }

        pub mod pollfd {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const FD_OFFSET: usize = 0;
            pub const EVENTS_OFFSET: usize = 4;
            pub const REVENTS_OFFSET: usize = 6;
        }

        pub mod timespec {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const TV_SEC_OFFSET: usize = 0;
            pub const TV_NSEC_OFFSET: usize = 8;
        }

        pub mod itimerspec {
            pub const STRIDE: usize = 32;
            pub const ALIGN: usize = 8;
            pub const IT_INTERVAL_OFFSET: usize = 0;
            pub const IT_VALUE_OFFSET: usize = 16;
        }

        pub mod timeval {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const TV_SEC_OFFSET: usize = 0;
            pub const TV_USEC_OFFSET: usize = 8;
        }

        pub mod itimerval {
            pub const STRIDE: usize = 32;
            pub const ALIGN: usize = 8;
            pub const IT_INTERVAL_OFFSET: usize = 0;
            pub const IT_VALUE_OFFSET: usize = 16;
        }

        pub mod kernel_sigset {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const BITS_OFFSET: usize = 0;
        }

        pub mod pselect6_sigarg {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const SS_OFFSET: usize = 0;
            pub const SS_LEN_OFFSET: usize = 8;
        }

        pub mod counter {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const VALUE_OFFSET: usize = 0;
        }

        pub mod fdset_word {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 8;
            pub const BITS_OFFSET: usize = 0;
        }

        pub mod rlimit64 {
            pub const STRIDE: usize = 16;
            pub const ALIGN: usize = 8;
            pub const RLIM_CUR_OFFSET: usize = 0;
            pub const RLIM_MAX_OFFSET: usize = 8;
        }

        pub mod cap_header {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 4;
            pub const VERSION_OFFSET: usize = 0;
            pub const PID_OFFSET: usize = 4;
        }

        pub mod cap_data_legacy {
            pub const STRIDE: usize = 12;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod cap_data {
            pub const STRIDE: usize = 24;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod timezone {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod robust_list_head {
            pub const STRIDE: usize = 24;
            pub const ALIGN: usize = 1;
            pub const BYTES_OFFSET: usize = 0;
        }

        pub mod sockaddr_un {
            pub const STRIDE: usize = 110;
            pub const ALIGN: usize = 2;
            pub const SUN_FAMILY_OFFSET: usize = 0;
            pub const SUN_PATH_OFFSET: usize = 2;
        }

        pub mod kernel_termios {
            pub const STRIDE: usize = 36;
            pub const ALIGN: usize = 4;
            pub const C_IFLAG_OFFSET: usize = 0;
            pub const C_OFLAG_OFFSET: usize = 4;
            pub const C_CFLAG_OFFSET: usize = 8;
            pub const C_LFLAG_OFFSET: usize = 12;
            pub const CONTROL_BYTES_OFFSET: usize = 16;
        }

        pub mod winsize {
            pub const STRIDE: usize = 8;
            pub const ALIGN: usize = 2;
            pub const WS_ROW_OFFSET: usize = 0;
            pub const WS_COL_OFFSET: usize = 2;
            pub const WS_XPIXEL_OFFSET: usize = 4;
            pub const WS_YPIXEL_OFFSET: usize = 6;
        }
    }
}

/// Flags and layouts shared by all ISAs.
pub mod common {
    pub mod open {
        pub const O_RDONLY: u64 = 0;
        pub const O_WRONLY: u64 = 1;
        pub const O_RDWR: u64 = 2;
        pub const O_ACCMODE: u64 = 3;
        pub const O_CREAT: u64 = 64;
        pub const O_TRUNC: u64 = 512;
        pub const O_APPEND: u64 = 1024;
        pub const O_NONBLOCK: u64 = 2048;
        pub const O_CLOEXEC: u64 = 524288;
        pub const O_EXCL: u64 = 128;
        pub const O_NOATIME: u64 = 262144;
        pub const O_NOCTTY: u64 = 256;
        pub const O_PATH: u64 = 2097152;
        pub const O_DSYNC: u64 = 4096;
    }

    pub mod errno {
        pub const EPERM: i64 = 1;
        pub const ENOENT: i64 = 2;
        pub const ESRCH: i64 = 3;
        pub const EINTR: i64 = 4;
        pub const EIO: i64 = 5;
        pub const E2BIG: i64 = 7;
        pub const ENOEXEC: i64 = 8;
        pub const EBADF: i64 = 9;
        pub const ECHILD: i64 = 10;
        pub const EAGAIN: i64 = 11;
        pub const ENOMEM: i64 = 12;
        pub const EACCES: i64 = 13;
        pub const EFAULT: i64 = 14;
        pub const EEXIST: i64 = 17;
        pub const ENOTDIR: i64 = 20;
        pub const EISDIR: i64 = 21;
        pub const EINVAL: i64 = 22;
        pub const ENFILE: i64 = 23;
        pub const EMFILE: i64 = 24;
        pub const ENOTTY: i64 = 25;
        pub const EFBIG: i64 = 27;
        pub const ENOSPC: i64 = 28;
        pub const ESPIPE: i64 = 29;
        pub const EROFS: i64 = 30;
        pub const EPIPE: i64 = 32;
        pub const ERANGE: i64 = 34;
        pub const ENOSYS: i64 = 38;
        pub const ENOTEMPTY: i64 = 39;
        pub const ENOTSOCK: i64 = 88;
        pub const EDESTADDRREQ: i64 = 89;
        pub const EMSGSIZE: i64 = 90;
        pub const EPROTONOSUPPORT: i64 = 93;
        pub const ESOCKTNOSUPPORT: i64 = 94;
        pub const EOPNOTSUPP: i64 = 95;
        pub const EAFNOSUPPORT: i64 = 97;
        pub const EADDRINUSE: i64 = 98;
        pub const ECONNRESET: i64 = 104;
        pub const EISCONN: i64 = 106;
        pub const ENOTCONN: i64 = 107;
        pub const ETIMEDOUT: i64 = 110;
        pub const ECONNREFUSED: i64 = 111;
        pub const ENXIO: i64 = 6;
        pub const ELOOP: i64 = 40;
        pub const ENOPROTOOPT: i64 = 92;
        pub const EXDEV: i64 = 18;
        pub const ENODEV: i64 = 19;
        pub const EOVERFLOW: i64 = 75;
        pub const EADDRNOTAVAIL: i64 = 99;
        pub const EDEADLK: i64 = 35;
        pub const ENOLCK: i64 = 37;
        pub const EINPROGRESS: i64 = 115;
        pub const EBUSY: i64 = 16;
        pub const ENETUNREACH: i64 = 101;
        pub const EALREADY: i64 = 114;
        pub const ECONNABORTED: i64 = 103;
        pub const ENAMETOOLONG: i64 = 36;
        pub const EMLINK: i64 = 31;
    }

    pub mod open_whole {
        pub const O_SYNC: u64 = 1052672;
    }

    pub mod dirfd {
        pub const AT_FDCWD: i32 = -100;
    }

    pub mod at {
        pub const AT_SYMLINK_NOFOLLOW: u64 = 256;
        pub const AT_REMOVEDIR: u64 = 512;
        pub const AT_EMPTY_PATH: u64 = 4096;
        pub const AT_SYMLINK_FOLLOW: u64 = 1024;
        pub const AT_NO_AUTOMOUNT: u64 = 2048;
    }

    pub mod seek {
        pub const SEEK_SET: u64 = 0;
        pub const SEEK_CUR: u64 = 1;
        pub const SEEK_END: u64 = 2;
    }

    pub mod poll {
        pub const POLLIN: u32 = 1;
        pub const POLLOUT: u32 = 4;
        pub const POLLERR: u32 = 8;
        pub const POLLHUP: u32 = 16;
        pub const POLLNVAL: u32 = 32;
        pub const POLLRDHUP: u32 = 8192;
        pub const POLLRDNORM: u32 = 64;
        pub const POLLWRNORM: u32 = 256;
        pub const POLLWRBAND: u32 = 512;
    }

    pub mod ioctl {
        pub const TCGETS: u64 = 21505;
        pub const TIOCGWINSZ: u64 = 21523;
        pub const FIONREAD: u64 = 21531;
        pub const FIONBIO: u64 = 21537;
        pub const FIONCLEX: u64 = 21584;
        pub const FIOCLEX: u64 = 21585;
    }

    pub mod af {
        pub const AF_UNSPEC: u16 = 0;
        pub const AF_UNIX: u16 = 1;
        pub const AF_INET: u16 = 2;
    }

    pub mod sock {
        pub const SOCK_STREAM: u64 = 1;
        pub const SOCK_DGRAM: u64 = 2;
        pub const SOCK_SEQPACKET: u64 = 5;
        pub const SOCK_RAW: u64 = 3;
        pub const SOCK_PACKET: u64 = 10;
        pub const SOCK_TYPE_MASK: u64 = 15;
    }

    pub mod shutdown {
        pub const SHUT_RD: i32 = 0;
        pub const SHUT_WR: i32 = 1;
        pub const SHUT_RDWR: i32 = 2;
    }

    pub mod sockopt_level {
        pub const SOL_SOCKET: u64 = 1;
        pub const IPPROTO_TCP: u64 = 6;
    }

    pub mod sockopt {
        pub const SO_REUSEADDR: u64 = 2;
        pub const SO_TYPE: u64 = 3;
        pub const SO_ERROR: u64 = 4;
    }

    pub mod tcpopt {
        pub const TCP_NODELAY: u64 = 1;
    }

    pub mod epoll {
        pub const EPOLL_CTL_ADD: u64 = 1;
        pub const EPOLL_CTL_DEL: u64 = 2;
        pub const EPOLL_CTL_MOD: u64 = 3;
    }

    pub mod epoll_flag {
        pub const EPOLLET: u32 = 2147483648;
        pub const EPOLLONESHOT: u32 = 1073741824;
        pub const EPOLLWAKEUP: u32 = 536870912;
        pub const EPOLLEXCLUSIVE: u32 = 268435456;
    }

    pub mod eventfd {
        pub const EFD_SEMAPHORE: u64 = 1;
    }

    pub mod clock {
        pub const CLOCK_REALTIME: u64 = 0;
        pub const CLOCK_MONOTONIC: u64 = 1;
        pub const CLOCK_MONOTONIC_RAW: u64 = 4;
        pub const CLOCK_REALTIME_COARSE: u64 = 5;
        pub const CLOCK_MONOTONIC_COARSE: u64 = 6;
        pub const CLOCK_BOOTTIME: u64 = 7;
    }

    pub mod timer_flag {
        pub const TIMER_ABSTIME: u64 = 1;
    }

    pub mod timerfd_flag {
        pub const TFD_TIMER_ABSTIME: u64 = 1;
        pub const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
    }

    pub mod prctl {
        pub const PR_SET_NAME: u64 = 15;
        pub const PR_GET_NAME: u64 = 16;
        pub const PR_GET_SECCOMP: u64 = 21;
        pub const PR_SET_SECCOMP: u64 = 22;
        pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
        pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
    }

    pub mod seccomp {
        pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
        pub const SECCOMP_MODE_FILTER: u64 = 2;
    }

    pub mod seccomp_flag {
        pub const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1;
    }

    pub mod landlock_flag {
        pub const LANDLOCK_CREATE_RULESET_VERSION: u64 = 1;
    }

    pub mod landlock_rule {
        pub const LANDLOCK_RULE_PATH_BENEATH: u64 = 1;
        pub const LANDLOCK_RULE_NET_PORT: u64 = 2;
    }

    pub mod landlock_access_fs {
        pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1;
        pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 2;
        pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 4;
        pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 8;
        pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 16;
        pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 32;
        pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 128;
        pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 256;
        pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 512;
        pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1024;
        pub const LANDLOCK_ACCESS_FS_REFER: u64 = 8192;
        pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 4096;
        pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 16384;
    }

    pub mod dirent {
        pub const DT_CHR: u8 = 2;
        pub const DT_DIR: u8 = 4;
        pub const DT_REG: u8 = 8;
        pub const DT_LNK: u8 = 10;
        pub const DT_SOCK: u8 = 12;
        pub const DT_FIFO: u8 = 1;
    }

    pub mod fcntl {
        pub const F_DUPFD: u64 = 0;
        pub const F_GETFD: u64 = 1;
        pub const F_SETFD: u64 = 2;
        pub const F_GETFL: u64 = 3;
        pub const F_SETFL: u64 = 4;
        pub const F_DUPFD_CLOEXEC: u64 = 1030;
    }

    pub mod prot {
        pub const PROT_READ: u64 = 1;
        pub const PROT_WRITE: u64 = 2;
        pub const PROT_EXEC: u64 = 4;
    }

    pub mod map {
        pub const MAP_PRIVATE: u64 = 2;
        pub const MAP_FIXED: u64 = 16;
        pub const MAP_ANONYMOUS: u64 = 32;
        pub const MAP_SHARED: u64 = 1;
        pub const MAP_FIXED_NOREPLACE: u64 = 1048576;
    }

    pub mod fd_flag {
        pub const FD_CLOEXEC: u64 = 1;
    }

    pub mod wait {
        pub const WNOHANG: u64 = 1;
        pub const WUNTRACED: u64 = 2;
        pub const WCONTINUED: u64 = 8;
        pub const __WNOTHREAD: u64 = 536870912;
        pub const __WALL: u64 = 1073741824;
        pub const __WCLONE: u64 = 2147483648;
    }

    pub mod clone {
        pub const CLONE_VM: u64 = 256;
        pub const CLONE_VFORK: u64 = 16384;
        pub const CLONE_FS: u64 = 512;
        pub const CLONE_FILES: u64 = 1024;
        pub const CLONE_SIGHAND: u64 = 2048;
        pub const CLONE_THREAD: u64 = 65536;
        pub const CLONE_SYSVSEM: u64 = 262144;
        pub const CLONE_SETTLS: u64 = 524288;
        pub const CLONE_PARENT_SETTID: u64 = 1048576;
        pub const CLONE_CHILD_CLEARTID: u64 = 2097152;
        pub const CLONE_CHILD_SETTID: u64 = 16777216;
        pub const CLONE_LIBC_EXTRA: u64 = 4194304;
        pub const CLONE_NEWNS: u64 = 131072;
        pub const CLONE_NEWCGROUP: u64 = 33554432;
        pub const CLONE_NEWUTS: u64 = 67108864;
        pub const CLONE_NEWIPC: u64 = 134217728;
        pub const CLONE_NEWUSER: u64 = 268435456;
        pub const CLONE_NEWPID: u64 = 536870912;
        pub const CLONE_NEWNET: u64 = 1073741824;
    }

    pub mod signal {
        pub const SIGCHLD: u64 = 17;
        pub const SIGSEGV: u64 = 11;
        pub const SIGKILL: u64 = 9;
        pub const SIGPIPE: u64 = 13;
        pub const SIGALRM: u64 = 14;
        pub const SIGCONT: u64 = 18;
        pub const SIGURG: u64 = 23;
        pub const SIGWINCH: u64 = 28;
        pub const SIGSTOP: u64 = 19;
        pub const SIGTSTP: u64 = 20;
        pub const SIGTTIN: u64 = 21;
        pub const SIGTTOU: u64 = 22;
        pub const SIGVTALRM: u64 = 26;
        pub const SIGPROF: u64 = 27;
        pub const SIGILL: u64 = 4;
        pub const SIGTRAP: u64 = 5;
        pub const SIGBUS: u64 = 7;
        pub const SIGFPE: u64 = 8;
        pub const SIGSYS: u64 = 31;
        pub const SIGRTMIN: u64 = 32;
    }

    pub mod sigmask {
        pub const SIG_BLOCK: u64 = 0;
        pub const SIG_UNBLOCK: u64 = 1;
        pub const SIG_SETMASK: u64 = 2;
    }

    pub mod sig_handler {
        pub const SIG_DFL: u64 = 0;
        pub const SIG_IGN: u64 = 1;
    }

    pub mod sa_flag {
        pub const SA_NOCLDSTOP: u64 = 1;
        pub const SA_NOCLDWAIT: u64 = 2;
        pub const SA_SIGINFO: u64 = 4;
        pub const SA_RESTORER: u64 = 67108864;
        pub const SA_ONSTACK: u64 = 134217728;
        pub const SA_RESTART: u64 = 268435456;
        pub const SA_NODEFER: u64 = 1073741824;
        pub const SA_RESETHAND: u64 = 2147483648;
        pub const SA_EXPOSE_TAGBITS: u64 = 2048;
    }

    pub mod si_code {
        pub const SI_USER: i32 = 0;
        pub const SI_TKILL: i32 = -6;
        pub const SI_KERNEL: i32 = 128;
        pub const CLD_EXITED: i32 = 1;
        pub const CLD_KILLED: i32 = 2;
    }

    pub mod ss_flag {
        pub const SS_ONSTACK: u32 = 1;
        pub const SS_DISABLE: u32 = 2;
        pub const SS_AUTODISARM: u32 = 2147483648;
    }

    pub mod sigaction {
        pub const SIGACTION_HANDLER: usize = 0;
        pub const SIGACTION_FLAGS: usize = 8;
        pub const SIGACTION_RESTORER: usize = 16;
        pub const SIGACTION_MASK: usize = 24;
    }

    pub mod siginfo {
        pub const SIGINFO_SIGNO: usize = 0;
        pub const SIGINFO_CODE: usize = 8;
        pub const SIGINFO_PID: usize = 16;
        pub const SIGINFO_UID: usize = 20;
        pub const SIGINFO_STATUS: usize = 24;
        pub const SIGINFO_SIZE: usize = 128;
    }

    pub mod altstack {
        pub const STACK_SP: usize = 0;
        pub const STACK_FLAGS: usize = 8;
        pub const STACK_SIZE: usize = 16;
    }

    pub mod msg {
        pub const MSG_DONTWAIT: u64 = 64;
        pub const MSG_NOSIGNAL: u64 = 16384;
        pub const MSG_OOB: u64 = 1;
        pub const MSG_PEEK: u64 = 2;
        pub const MSG_TRUNC: u64 = 32;
        pub const MSG_WAITALL: u64 = 256;
        pub const MSG_CMSG_CLOEXEC: u64 = 1073741824;
        pub const MSG_ERRQUEUE: u64 = 8192;
        pub const MSG_MORE: u64 = 32768;
    }

    pub mod itimer {
        pub const ITIMER_REAL: u64 = 0;
        pub const ITIMER_VIRTUAL: u64 = 1;
        pub const ITIMER_PROF: u64 = 2;
    }

    pub mod at_statx {
        pub const AT_STATX_FORCE_SYNC: u64 = 8192;
        pub const AT_STATX_DONT_SYNC: u64 = 16384;
    }

    pub mod statx {
        pub const STATX_BASIC_STATS: u64 = 2047;
        pub const STATX_BTIME: u64 = 2048;
        pub const STATX_MNT_ID: u64 = 4096;
        pub const STATX_RESERVED: u64 = 2147483648;
    }

    pub mod rlimit {
        pub const RLIMIT_CPU: u64 = 0;
        pub const RLIMIT_FSIZE: u64 = 1;
        pub const RLIMIT_DATA: u64 = 2;
        pub const RLIMIT_STACK: u64 = 3;
        pub const RLIMIT_CORE: u64 = 4;
        pub const RLIMIT_RSS: u64 = 5;
        pub const RLIMIT_NPROC: u64 = 6;
        pub const RLIMIT_NOFILE: u64 = 7;
        pub const RLIMIT_MEMLOCK: u64 = 8;
        pub const RLIMIT_AS: u64 = 9;
        pub const RLIMIT_LOCKS: u64 = 10;
        pub const RLIMIT_SIGPENDING: u64 = 11;
        pub const RLIMIT_MSGQUEUE: u64 = 12;
        pub const RLIMIT_NICE: u64 = 13;
        pub const RLIMIT_RTPRIO: u64 = 14;
        pub const RLIMIT_RTTIME: u64 = 15;
    }

    pub mod rlim {
        pub const RLIM_INFINITY: i64 = -1;
    }

    pub mod utime {
        pub const UTIME_NOW: u64 = 1073741823;
        pub const UTIME_OMIT: u64 = 1073741822;
    }

    pub mod sync_range {
        pub const SYNC_FILE_RANGE_WAIT_BEFORE: u64 = 1;
        pub const SYNC_FILE_RANGE_WRITE: u64 = 2;
        pub const SYNC_FILE_RANGE_WAIT_AFTER: u64 = 4;
    }

    pub mod flock {
        pub const LOCK_SH: u64 = 1;
        pub const LOCK_EX: u64 = 2;
        pub const LOCK_NB: u64 = 4;
        pub const LOCK_UN: u64 = 8;
    }

    pub mod record_lock {
        pub const F_GETLK: u64 = 5;
        pub const F_SETLK: u64 = 6;
        pub const F_SETLKW: u64 = 7;
        pub const F_OFD_GETLK: u64 = 36;
        pub const F_OFD_SETLK: u64 = 37;
        pub const F_OFD_SETLKW: u64 = 38;
    }

    pub mod lock_type {
        pub const F_RDLCK: u64 = 0;
        pub const F_WRLCK: u64 = 1;
        pub const F_UNLCK: u64 = 2;
    }

    pub mod lock_place {
        pub const L_TYPE: usize = 0;
        pub const L_WHENCE: usize = 2;
        pub const L_START: usize = 8;
        pub const L_LEN: usize = 16;
        pub const L_PID: usize = 24;
        pub const FLOCK_BYTES: usize = 32;
    }

    pub mod close_range {
        pub const CLOSE_RANGE_UNSHARE: u64 = 2;
        pub const CLOSE_RANGE_CLOEXEC: u64 = 4;
    }

    pub mod memfd_flag {
        pub const MFD_CLOEXEC: u64 = 1;
        pub const MFD_ALLOW_SEALING: u64 = 2;
        pub const MFD_HUGETLB: u64 = 4;
        pub const MFD_NOEXEC_SEAL: u64 = 8;
        pub const MFD_EXEC: u64 = 16;
    }

    pub mod seals {
        pub const F_ADD_SEALS: u64 = 1033;
        pub const F_GET_SEALS: u64 = 1034;
    }

    pub mod seal {
        pub const F_SEAL_SEAL: u64 = 1;
        pub const F_SEAL_SHRINK: u64 = 2;
        pub const F_SEAL_GROW: u64 = 4;
        pub const F_SEAL_WRITE: u64 = 8;
        pub const F_SEAL_FUTURE_WRITE: u64 = 16;
        pub const F_SEAL_EXEC: u64 = 32;
    }

    pub mod resolve {
        pub const RESOLVE_NO_XDEV: u64 = 1;
        pub const RESOLVE_NO_MAGICLINKS: u64 = 2;
        pub const RESOLVE_NO_SYMLINKS: u64 = 4;
        pub const RESOLVE_BENEATH: u64 = 8;
        pub const RESOLVE_IN_ROOT: u64 = 16;
        pub const RESOLVE_CACHED: u64 = 32;
    }

    pub mod capability {
        pub const _LINUX_CAPABILITY_VERSION_1: u64 = 429392688;
        pub const _LINUX_CAPABILITY_VERSION_2: u64 = 537333798;
        pub const _LINUX_CAPABILITY_VERSION_3: u64 = 537396514;
    }

    pub mod file_type {
        pub const S_IFSOCK: u64 = 49152;
        pub const S_IFLNK: u64 = 40960;
        pub const S_IFREG: u64 = 32768;
        pub const S_IFBLK: u64 = 24576;
        pub const S_IFDIR: u64 = 16384;
        pub const S_IFCHR: u64 = 8192;
        pub const S_IFIFO: u64 = 4096;
    }

    pub mod file_type_mask {
        pub const S_IFMT: u64 = 61440;
    }

    pub mod fs_magic {
        pub const PROC_SUPER_MAGIC: u64 = 40864;
        pub const SYSFS_MAGIC: u64 = 1650812274;
        pub const TMPFS_MAGIC: u64 = 16914836;
        pub const PIPEFS_MAGIC: u64 = 1346981957;
        pub const SOCKFS_MAGIC: u64 = 1397703499;
        pub const ANON_INODE_FS_MAGIC: u64 = 151263540;
    }

    pub mod map_whole {
        pub const MAP_SHARED_VALIDATE: u64 = 3;
    }

    pub mod advice {
        pub const MADV_NORMAL: u64 = 0;
        pub const MADV_RANDOM: u64 = 1;
        pub const MADV_SEQUENTIAL: u64 = 2;
        pub const MADV_WILLNEED: u64 = 3;
        pub const MADV_DONTNEED: u64 = 4;
        pub const MADV_FREE: u64 = 8;
    }

    pub mod futex {
        pub const FUTEX_WAIT: u64 = 0;
        pub const FUTEX_WAKE: u64 = 1;
        pub const FUTEX_REQUEUE: u64 = 3;
        pub const FUTEX_CMP_REQUEUE: u64 = 4;
        pub const FUTEX_WAIT_BITSET: u64 = 9;
        pub const FUTEX_WAKE_BITSET: u64 = 10;
    }

    pub mod futex_flag {
        pub const FUTEX_PRIVATE_FLAG: u64 = 128;
        pub const FUTEX_CLOCK_REALTIME: u64 = 256;
    }

    pub mod st_flag {
        pub const ST_VALID: u64 = 32;
        pub const ST_RDONLY: u64 = 1;
        pub const ST_NOSUID: u64 = 2;
        pub const ST_NODEV: u64 = 4;
        pub const ST_NOEXEC: u64 = 8;
        pub const ST_RELATIME: u64 = 4096;
        pub const ST_NOATIME: u64 = 1024;
    }

    pub mod stx {
        pub const STX_MASK: usize = 0;
        pub const STX_BLKSIZE: usize = 4;
        pub const STX_NLINK: usize = 16;
        pub const STX_UID: usize = 20;
        pub const STX_GID: usize = 24;
        pub const STX_MODE: usize = 28;
        pub const STX_INO: usize = 32;
        pub const STX_SIZE: usize = 40;
        pub const STX_BLOCKS: usize = 48;
        pub const STX_ATIME: usize = 64;
        pub const STX_ATIME_NSEC: usize = 72;
        pub const STX_MTIME: usize = 112;
        pub const STX_MTIME_NSEC: usize = 120;
        pub const STX_CTIME: usize = 96;
        pub const STX_CTIME_NSEC: usize = 104;
        pub const STX_RDEV_MAJOR: usize = 128;
        pub const STX_RDEV_MINOR: usize = 132;
        pub const STX_DEV_MINOR: usize = 140;
        pub const STX_MNT_ID: usize = 144;
        pub const STX_BYTES: usize = 256;
        pub const STX_BTIME: usize = 80;
        pub const STX_BTIME_NSEC: usize = 88;
    }

    pub mod statfs {
        pub const STATFS_TYPE: usize = 0;
        pub const STATFS_BSIZE: usize = 8;
        pub const STATFS_BLOCKS: usize = 16;
        pub const STATFS_BFREE: usize = 24;
        pub const STATFS_BAVAIL: usize = 32;
        pub const STATFS_FILES: usize = 40;
        pub const STATFS_FFREE: usize = 48;
        pub const STATFS_FSID: usize = 56;
        pub const STATFS_NAMELEN: usize = 64;
        pub const STATFS_FRSIZE: usize = 72;
        pub const STATFS_FLAGS: usize = 80;
        pub const STATFS_BYTES: usize = 120;
    }

    pub mod rusage {
        pub const RU_UTIME: usize = 0;
        pub const RU_STIME: usize = 16;
        pub const RU_MAXRSS: usize = 32;
        pub const RU_BYTES: usize = 144;
    }

    pub mod rusage_who {
        pub const RUSAGE_SELF: i32 = 0;
        pub const RUSAGE_CHILDREN: i32 = -1;
        pub const RUSAGE_THREAD: i32 = 1;
    }

    pub mod tms {
        pub const TMS_UTIME: usize = 0;
        pub const TMS_STIME: usize = 8;
        pub const TMS_CUTIME: usize = 16;
        pub const TMS_CSTIME: usize = 24;
        pub const TMS_BYTES: usize = 32;
        pub const CLK_TCK: usize = 100;
    }

    pub mod msghdr {
        pub const MSGHDR_NAME: usize = 0;
        pub const MSGHDR_NAMELEN: usize = 8;
        pub const MSGHDR_IOV: usize = 16;
        pub const MSGHDR_IOVLEN: usize = 24;
        pub const MSGHDR_CONTROL: usize = 32;
        pub const MSGHDR_CONTROLLEN: usize = 40;
        pub const MSGHDR_FLAGS: usize = 48;
        pub const MSGHDR_BYTES: usize = 56;
    }

    pub mod access_mode {
        pub const R_OK: u64 = 4;
        pub const W_OK: u64 = 2;
        pub const X_OK: u64 = 1;
    }

    pub mod at_access {
        pub const AT_EACCESS: u64 = 512;
    }

    pub mod rename_flag {
        pub const RENAME_NOREPLACE: u64 = 1;
        pub const RENAME_EXCHANGE: u64 = 2;
        pub const RENAME_WHITEOUT: u64 = 4;
    }

    pub mod stat {
        pub const STAT_DEV: usize = 0;
        pub const STAT_INO: usize = 8;
        pub const STAT_BLKSIZE: usize = 56;
        pub const STAT_BLOCKS: usize = 64;
        pub const STAT_CTIME: usize = 104;
        pub const STAT_CTIME_NSEC: usize = 112;
    }

    pub mod grnd {
        pub const GRND_NONBLOCK: u64 = 1;
        pub const GRND_RANDOM: u64 = 2;
        pub const GRND_INSECURE: u64 = 4;
    }

    pub mod layout {
        /// A field at a fixed byte offset in one measured record.
        pub struct Field<const SIZE: usize, const AT: usize, const WIDTH: usize>;

        impl<const SIZE: usize, const AT: usize, const WIDTH: usize> Field<SIZE, AT, WIDTH> {
            pub fn read(self, record: &[u8; SIZE]) -> [u8; WIDTH] {
                const { assert!(AT + WIDTH <= SIZE) };
                core::array::from_fn(|i| record[AT + i])
            }

            pub fn write(self, record: &mut [u8; SIZE], value: [u8; WIDTH]) {
                const { assert!(AT + WIDTH <= SIZE) };
                record[AT..AT + WIDTH].copy_from_slice(&value);
            }
        }

        pub mod pollfd {
            pub use super::super::super::x86_64::layout::pollfd::*;
            pub const FD: super::Field<STRIDE, FD_OFFSET, 4> = super::Field;
            pub const EVENTS: super::Field<STRIDE, EVENTS_OFFSET, 2> = super::Field;
            pub const REVENTS: super::Field<STRIDE, REVENTS_OFFSET, 2> = super::Field;
        }

        pub mod timespec {
            pub use super::super::super::x86_64::layout::timespec::*;
            pub const TV_SEC: super::Field<STRIDE, TV_SEC_OFFSET, 8> = super::Field;
            pub const TV_NSEC: super::Field<STRIDE, TV_NSEC_OFFSET, 8> = super::Field;
        }

        pub mod itimerspec {
            pub use super::super::super::x86_64::layout::itimerspec::*;
            pub const IT_INTERVAL: super::Field<STRIDE, IT_INTERVAL_OFFSET, 16> = super::Field;
            pub const IT_VALUE: super::Field<STRIDE, IT_VALUE_OFFSET, 16> = super::Field;
        }

        pub mod timeval {
            pub use super::super::super::x86_64::layout::timeval::*;
            pub const TV_SEC: super::Field<STRIDE, TV_SEC_OFFSET, 8> = super::Field;
            pub const TV_USEC: super::Field<STRIDE, TV_USEC_OFFSET, 8> = super::Field;
        }

        pub mod itimerval {
            pub use super::super::super::x86_64::layout::itimerval::*;
            pub const IT_INTERVAL: super::Field<STRIDE, IT_INTERVAL_OFFSET, 16> = super::Field;
            pub const IT_VALUE: super::Field<STRIDE, IT_VALUE_OFFSET, 16> = super::Field;
        }

        pub mod kernel_sigset {
            pub use super::super::super::x86_64::layout::kernel_sigset::*;
            pub const BITS: super::Field<STRIDE, BITS_OFFSET, 8> = super::Field;
        }

        pub mod pselect6_sigarg {
            pub use super::super::super::x86_64::layout::pselect6_sigarg::*;
            pub const SS: super::Field<STRIDE, SS_OFFSET, 8> = super::Field;
            pub const SS_LEN: super::Field<STRIDE, SS_LEN_OFFSET, 8> = super::Field;
        }

        pub mod counter {
            pub use super::super::super::x86_64::layout::counter::*;
            pub const VALUE: super::Field<STRIDE, VALUE_OFFSET, 8> = super::Field;
        }

        pub mod fdset_word {
            pub use super::super::super::x86_64::layout::fdset_word::*;
            pub const BITS: super::Field<STRIDE, BITS_OFFSET, 8> = super::Field;
        }

        pub mod rlimit64 {
            pub use super::super::super::x86_64::layout::rlimit64::*;
            pub const RLIM_CUR: super::Field<STRIDE, RLIM_CUR_OFFSET, 8> = super::Field;
            pub const RLIM_MAX: super::Field<STRIDE, RLIM_MAX_OFFSET, 8> = super::Field;
        }

        pub mod cap_header {
            pub use super::super::super::x86_64::layout::cap_header::*;
            pub const VERSION: super::Field<STRIDE, VERSION_OFFSET, 4> = super::Field;
            pub const PID: super::Field<STRIDE, PID_OFFSET, 4> = super::Field;
        }

        pub mod cap_data_legacy {
            pub use super::super::super::x86_64::layout::cap_data_legacy::*;
            pub const BYTES: super::Field<STRIDE, BYTES_OFFSET, 12> = super::Field;
        }

        pub mod cap_data {
            pub use super::super::super::x86_64::layout::cap_data::*;
            pub const BYTES: super::Field<STRIDE, BYTES_OFFSET, 24> = super::Field;
        }

        pub mod timezone {
            pub use super::super::super::x86_64::layout::timezone::*;
            pub const BYTES: super::Field<STRIDE, BYTES_OFFSET, 8> = super::Field;
        }

        pub mod robust_list_head {
            pub use super::super::super::x86_64::layout::robust_list_head::*;
            pub const BYTES: super::Field<STRIDE, BYTES_OFFSET, 24> = super::Field;
        }

        pub mod sockaddr_un {
            pub use super::super::super::x86_64::layout::sockaddr_un::*;
            pub const SUN_FAMILY: super::Field<STRIDE, SUN_FAMILY_OFFSET, 2> = super::Field;
            pub const SUN_PATH: super::Field<STRIDE, SUN_PATH_OFFSET, 108> = super::Field;
        }

        pub mod kernel_termios {
            pub use super::super::super::x86_64::layout::kernel_termios::*;
            pub const C_IFLAG: super::Field<STRIDE, C_IFLAG_OFFSET, 4> = super::Field;
            pub const C_OFLAG: super::Field<STRIDE, C_OFLAG_OFFSET, 4> = super::Field;
            pub const C_CFLAG: super::Field<STRIDE, C_CFLAG_OFFSET, 4> = super::Field;
            pub const C_LFLAG: super::Field<STRIDE, C_LFLAG_OFFSET, 4> = super::Field;
            pub const CONTROL_BYTES: super::Field<STRIDE, CONTROL_BYTES_OFFSET, 20> = super::Field;
        }

        pub mod winsize {
            pub use super::super::super::x86_64::layout::winsize::*;
            pub const WS_ROW: super::Field<STRIDE, WS_ROW_OFFSET, 2> = super::Field;
            pub const WS_COL: super::Field<STRIDE, WS_COL_OFFSET, 2> = super::Field;
            pub const WS_XPIXEL: super::Field<STRIDE, WS_XPIXEL_OFFSET, 2> = super::Field;
            pub const WS_YPIXEL: super::Field<STRIDE, WS_YPIXEL_OFFSET, 2> = super::Field;
        }
    }
}
