//! GENERATED FILE — DO NOT HAND-EDIT (GOV.07 / plan §32.7).
//! Regenerate: `python3 scripts/gen_linux_abi.py --registry registries/linux_abi.toml
//! --consumer crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs`.
//! Registry SHA-256: a402154a2aa6ecd34dce95de06730bbdf5f967f41836a4607758792e2aac6585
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
}

pub mod x86_64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            0 => Some(Syscall::Read),
            1 => Some(Syscall::Write),
            3 => Some(Syscall::Close),
            8 => Some(Syscall::Lseek),
            17 => Some(Syscall::Pread64),
            18 => Some(Syscall::Pwrite64),
            19 => Some(Syscall::Readv),
            20 => Some(Syscall::Writev),
            39 => Some(Syscall::Getpid),
            60 => Some(Syscall::Exit),
            63 => Some(Syscall::Uname),
            74 => Some(Syscall::Fsync),
            75 => Some(Syscall::Fdatasync),
            77 => Some(Syscall::Ftruncate),
            79 => Some(Syscall::Getcwd),
            102 => Some(Syscall::Getuid),
            104 => Some(Syscall::Getgid),
            107 => Some(Syscall::Geteuid),
            108 => Some(Syscall::Getegid),
            110 => Some(Syscall::Getppid),
            231 => Some(Syscall::ExitGroup),
            257 => Some(Syscall::Openat),
            293 => Some(Syscall::Pipe2),
            319 => Some(Syscall::MemfdCreate),
            _ => None,
        }
    }
}

pub mod aarch64 {
    use super::Syscall;

    /// The registered call behind `number`. `None` means the number has no row.
    pub fn lookup(number: u64) -> Option<Syscall> {
        match number {
            17 => Some(Syscall::Getcwd),
            46 => Some(Syscall::Ftruncate),
            56 => Some(Syscall::Openat),
            57 => Some(Syscall::Close),
            59 => Some(Syscall::Pipe2),
            62 => Some(Syscall::Lseek),
            63 => Some(Syscall::Read),
            64 => Some(Syscall::Write),
            65 => Some(Syscall::Readv),
            66 => Some(Syscall::Writev),
            67 => Some(Syscall::Pread64),
            68 => Some(Syscall::Pwrite64),
            82 => Some(Syscall::Fsync),
            83 => Some(Syscall::Fdatasync),
            93 => Some(Syscall::Exit),
            94 => Some(Syscall::ExitGroup),
            160 => Some(Syscall::Uname),
            172 => Some(Syscall::Getpid),
            173 => Some(Syscall::Getppid),
            174 => Some(Syscall::Getuid),
            175 => Some(Syscall::Geteuid),
            176 => Some(Syscall::Getgid),
            177 => Some(Syscall::Getegid),
            279 => Some(Syscall::MemfdCreate),
            _ => None,
        }
    }
}

/// Flags every ISA observes with the same value.
pub mod common {
    pub mod open {
        pub const O_RDONLY: u64 = 0;
        pub const O_WRONLY: u64 = 1;
        pub const O_RDWR: u64 = 2;
        pub const O_CREAT: u64 = 64;
        pub const O_TRUNC: u64 = 512;
        pub const O_CLOEXEC: u64 = 524288;
    }

    pub mod errno {
        pub const EPERM: i64 = 1;
        pub const ENOENT: i64 = 2;
        pub const EINTR: i64 = 4;
        pub const EBADF: i64 = 9;
        pub const ECHILD: i64 = 10;
        pub const EAGAIN: i64 = 11;
        pub const ENOMEM: i64 = 12;
        pub const EACCES: i64 = 13;
        pub const EFAULT: i64 = 14;
        pub const EEXIST: i64 = 17;
        pub const EINVAL: i64 = 22;
        pub const ENOTTY: i64 = 25;
        pub const ESPIPE: i64 = 29;
        pub const ERANGE: i64 = 34;
        pub const ENOSYS: i64 = 38;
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
    }

    pub mod ioctl {
        pub const TCGETS: u64 = 21505;
        pub const TIOCGWINSZ: u64 = 21523;
    }
}
