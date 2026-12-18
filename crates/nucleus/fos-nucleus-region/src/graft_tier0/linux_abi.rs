//! GENERATED FILE — DO NOT HAND-EDIT (GOV.07 / plan §32.7).
//! Regenerate: `python3 scripts/gen_linux_abi.py --registry registries/linux_abi.toml
//! --consumer crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs`.
//! Registry SHA-256: 26b292a64e3e205eb4ada20d1d942a3cdb6f1b5aab7d7451d16e2b9659db58a8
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
}

pub mod x86_64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            0 => Some(Syscall::Read),
            1 => Some(Syscall::Write),
            3 => Some(Syscall::Close),
            4 => Some(Syscall::Stat),
            5 => Some(Syscall::Fstat),
            6 => Some(Syscall::Lstat),
            7 => Some(Syscall::Poll),
            8 => Some(Syscall::Lseek),
            9 => Some(Syscall::Mmap),
            11 => Some(Syscall::Munmap),
            12 => Some(Syscall::Brk),
            13 => Some(Syscall::RtSigaction),
            14 => Some(Syscall::RtSigprocmask),
            16 => Some(Syscall::Ioctl),
            17 => Some(Syscall::Pread64),
            18 => Some(Syscall::Pwrite64),
            19 => Some(Syscall::Readv),
            20 => Some(Syscall::Writev),
            22 => Some(Syscall::Pipe),
            24 => Some(Syscall::SchedYield),
            32 => Some(Syscall::Dup),
            33 => Some(Syscall::Dup2),
            39 => Some(Syscall::Getpid),
            41 => Some(Syscall::Socket),
            42 => Some(Syscall::Connect),
            43 => Some(Syscall::Accept),
            44 => Some(Syscall::Sendto),
            45 => Some(Syscall::Recvfrom),
            48 => Some(Syscall::Shutdown),
            49 => Some(Syscall::Bind),
            50 => Some(Syscall::Listen),
            51 => Some(Syscall::Getsockname),
            52 => Some(Syscall::Getpeername),
            53 => Some(Syscall::Socketpair),
            54 => Some(Syscall::Setsockopt),
            55 => Some(Syscall::Getsockopt),
            60 => Some(Syscall::Exit),
            63 => Some(Syscall::Uname),
            72 => Some(Syscall::Fcntl),
            74 => Some(Syscall::Fsync),
            75 => Some(Syscall::Fdatasync),
            77 => Some(Syscall::Ftruncate),
            79 => Some(Syscall::Getcwd),
            80 => Some(Syscall::Chdir),
            82 => Some(Syscall::Rename),
            83 => Some(Syscall::Mkdir),
            84 => Some(Syscall::Rmdir),
            87 => Some(Syscall::Unlink),
            102 => Some(Syscall::Getuid),
            104 => Some(Syscall::Getgid),
            107 => Some(Syscall::Geteuid),
            108 => Some(Syscall::Getegid),
            110 => Some(Syscall::Getppid),
            157 => Some(Syscall::Prctl),
            158 => Some(Syscall::ArchPrctl),
            217 => Some(Syscall::Getdents64),
            218 => Some(Syscall::SetTidAddress),
            228 => Some(Syscall::ClockGettime),
            231 => Some(Syscall::ExitGroup),
            232 => Some(Syscall::EpollWait),
            233 => Some(Syscall::EpollCtl),
            257 => Some(Syscall::Openat),
            258 => Some(Syscall::Mkdirat),
            262 => Some(Syscall::Newfstatat),
            263 => Some(Syscall::Unlinkat),
            264 => Some(Syscall::Renameat),
            269 => Some(Syscall::Faccessat),
            271 => Some(Syscall::Ppoll),
            281 => Some(Syscall::EpollPwait),
            283 => Some(Syscall::TimerfdCreate),
            284 => Some(Syscall::Eventfd),
            286 => Some(Syscall::TimerfdSettime),
            287 => Some(Syscall::TimerfdGettime),
            288 => Some(Syscall::Accept4),
            290 => Some(Syscall::Eventfd2),
            291 => Some(Syscall::EpollCreate1),
            292 => Some(Syscall::Dup3),
            293 => Some(Syscall::Pipe2),
            316 => Some(Syscall::Renameat2),
            317 => Some(Syscall::Seccomp),
            318 => Some(Syscall::Getrandom),
            319 => Some(Syscall::MemfdCreate),
            444 => Some(Syscall::LandlockCreateRuleset),
            445 => Some(Syscall::LandlockAddRule),
            446 => Some(Syscall::LandlockRestrictSelf),
            _ => None,
        }
    }

    pub mod open {
        pub const O_DIRECTORY: u64 = 65536;
    }

    pub mod audit {
        pub const AUDIT_ARCH: u32 = 3221225534;
    }

    pub mod arch_prctl {
        pub const ARCH_SET_FS: u64 = 4098;
        pub const ARCH_GET_FS: u64 = 4099;
    }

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
    }
}

pub mod aarch64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            17 => Some(Syscall::Getcwd),
            19 => Some(Syscall::Eventfd2),
            20 => Some(Syscall::EpollCreate1),
            21 => Some(Syscall::EpollCtl),
            22 => Some(Syscall::EpollPwait),
            23 => Some(Syscall::Dup),
            24 => Some(Syscall::Dup3),
            25 => Some(Syscall::Fcntl),
            29 => Some(Syscall::Ioctl),
            34 => Some(Syscall::Mkdirat),
            35 => Some(Syscall::Unlinkat),
            38 => Some(Syscall::Renameat),
            46 => Some(Syscall::Ftruncate),
            48 => Some(Syscall::Faccessat),
            49 => Some(Syscall::Chdir),
            56 => Some(Syscall::Openat),
            57 => Some(Syscall::Close),
            59 => Some(Syscall::Pipe2),
            61 => Some(Syscall::Getdents64),
            62 => Some(Syscall::Lseek),
            63 => Some(Syscall::Read),
            64 => Some(Syscall::Write),
            65 => Some(Syscall::Readv),
            66 => Some(Syscall::Writev),
            67 => Some(Syscall::Pread64),
            68 => Some(Syscall::Pwrite64),
            73 => Some(Syscall::Ppoll),
            79 => Some(Syscall::Newfstatat),
            80 => Some(Syscall::Fstat),
            82 => Some(Syscall::Fsync),
            83 => Some(Syscall::Fdatasync),
            85 => Some(Syscall::TimerfdCreate),
            86 => Some(Syscall::TimerfdSettime),
            87 => Some(Syscall::TimerfdGettime),
            93 => Some(Syscall::Exit),
            94 => Some(Syscall::ExitGroup),
            96 => Some(Syscall::SetTidAddress),
            113 => Some(Syscall::ClockGettime),
            124 => Some(Syscall::SchedYield),
            134 => Some(Syscall::RtSigaction),
            135 => Some(Syscall::RtSigprocmask),
            160 => Some(Syscall::Uname),
            167 => Some(Syscall::Prctl),
            172 => Some(Syscall::Getpid),
            173 => Some(Syscall::Getppid),
            174 => Some(Syscall::Getuid),
            175 => Some(Syscall::Geteuid),
            176 => Some(Syscall::Getgid),
            177 => Some(Syscall::Getegid),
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
            214 => Some(Syscall::Brk),
            215 => Some(Syscall::Munmap),
            222 => Some(Syscall::Mmap),
            242 => Some(Syscall::Accept4),
            276 => Some(Syscall::Renameat2),
            277 => Some(Syscall::Seccomp),
            278 => Some(Syscall::Getrandom),
            279 => Some(Syscall::MemfdCreate),
            444 => Some(Syscall::LandlockCreateRuleset),
            445 => Some(Syscall::LandlockAddRule),
            446 => Some(Syscall::LandlockRestrictSelf),
            _ => None,
        }
    }

    pub mod open {
        pub const O_DIRECTORY: u64 = 16384;
    }

    pub mod audit {
        pub const AUDIT_ARCH: u32 = 3221225655;
    }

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
    }
}

/// Flags every ISA observes with the same value.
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
    }

    pub mod errno {
        pub const EPERM: i64 = 1;
        pub const ENOENT: i64 = 2;
        pub const EINTR: i64 = 4;
        pub const EIO: i64 = 5;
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
        pub const EMFILE: i64 = 24;
        pub const ENOTTY: i64 = 25;
        pub const ENOSPC: i64 = 28;
        pub const ESPIPE: i64 = 29;
        pub const EROFS: i64 = 30;
        pub const EPIPE: i64 = 32;
        pub const ERANGE: i64 = 34;
        pub const ENOSYS: i64 = 38;
        pub const ENOTEMPTY: i64 = 39;
        pub const ENOTSOCK: i64 = 88;
        pub const EDESTADDRREQ: i64 = 89;
        pub const EPROTONOSUPPORT: i64 = 93;
        pub const EOPNOTSUPP: i64 = 95;
        pub const EAFNOSUPPORT: i64 = 97;
        pub const EADDRINUSE: i64 = 98;
        pub const EISCONN: i64 = 106;
        pub const ENOTCONN: i64 = 107;
        pub const ECONNREFUSED: i64 = 111;
    }

    pub mod dirfd {
        pub const AT_FDCWD: i32 = -100;
    }

    pub mod at {
        pub const AT_REMOVEDIR: u64 = 512;
        pub const AT_EMPTY_PATH: u64 = 4096;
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
    }

    pub mod ioctl {
        pub const TCGETS: u64 = 21505;
        pub const TIOCGWINSZ: u64 = 21523;
    }

    pub mod af {
        pub const AF_UNIX: u16 = 1;
        pub const AF_INET: u16 = 2;
    }

    pub mod sock {
        pub const SOCK_STREAM: u64 = 1;
        pub const SOCK_DGRAM: u64 = 2;
    }

    pub mod epoll {
        pub const EPOLL_CTL_ADD: u64 = 1;
        pub const EPOLL_CTL_DEL: u64 = 2;
        pub const EPOLL_CTL_MOD: u64 = 3;
    }

    pub mod eventfd {
        pub const EFD_SEMAPHORE: u64 = 1;
    }

    pub mod clock {
        pub const CLOCK_REALTIME: u64 = 0;
        pub const CLOCK_MONOTONIC: u64 = 1;
    }

    pub mod prctl {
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

    pub mod dirent {
        pub const DT_CHR: u8 = 2;
        pub const DT_DIR: u8 = 4;
        pub const DT_REG: u8 = 8;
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
    }
}
