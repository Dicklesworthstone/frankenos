//! The Linux calls on files, decided once for every embedding
//! (`fos-gmu0o.3.7`, plan §14.2). Which files there are and how bytes reach them
//! belongs to the embedding, which supplies [`Files`] for those that are open,
//! and asks an [`Opening`] what to do with what it found at a path. What a call
//! refuses, and in which order, is decided here and nowhere else.
//!
//! The order was asked of a running Linux. The questions and the answers are in
//! `linux_calls.rs`.

use super::USER_PAGE_SIZE;
use super::calls::Program;
use super::linux_abi::{
    Syscall, aarch64,
    common::{
        close_range::{CLOSE_RANGE_CLOEXEC, CLOSE_RANGE_UNSHARE},
        errno::{
            EAGAIN, EBADF, EBUSY, EEXIST, EFAULT, EINVAL, EISDIR, ELOOP, EMFILE, ENOENT, ENOMEM,
            ENOTDIR, ENXIO, EOPNOTSUPP, EPERM, ERANGE, ESPIPE,
        },
        fcntl::{F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL},
        fd_flag::FD_CLOEXEC,
        memfd_flag::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC, MFD_HUGETLB, MFD_NOEXEC_SEAL},
        open::{
            O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DSYNC, O_EXCL, O_NOATIME, O_NOCTTY,
            O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
        },
        open_whole::O_SYNC,
        poll::{POLLERR, POLLHUP},
        resolve::{
            RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS,
            RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
        },
        seal::{
            F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
        },
        seals::{F_ADD_SEALS, F_GET_SEALS},
        seek::{SEEK_CUR, SEEK_END, SEEK_SET},
        sync_range::{
            SYNC_FILE_RANGE_WAIT_AFTER, SYNC_FILE_RANGE_WAIT_BEFORE, SYNC_FILE_RANGE_WRITE,
        },
    },
    x86_64,
};
use super::wait_calls::{READS, WRITES};
use crate::elf_loader::TargetIsa;
use core::cmp::Ordering;
use core::ops::RangeInclusive;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// The most parts that one call may name. A call with more is refused, by Linux
/// too.
pub const MAX_PARTS: usize = 1024;

/// The longest path of a working directory, with its NUL.
pub const MAX_DIRECTORY: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// It has a size, and each opening of it a place.
    File,
    /// Its place is where its next record starts.
    Dir,
    /// A device that is the same everywhere, such as `/dev/null`.
    Device,
    /// `/dev/zero`. A private mapping of it is memory without a file.
    Zeros,
    /// What comes and goes in order: a pipe, a socket or a terminal.
    Stream,
    /// A counter, a timer, or a set of files to wait for.
    Counter,
}

/// An open file, as far as a call has to know it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open {
    pub kind: Kind,
    /// Whether it can be read, or what a program that tries is told.
    pub reads: Result<(), i64>,
    pub writes: Result<(), i64>,
}

impl Open {
    /// One whose opening allows only what is true here.
    pub fn new(kind: Kind, reads: bool, writes: bool) -> Self {
        let may = |allowed: bool| if allowed { Ok(()) } else { Err(-EBADF) };
        Self {
            kind,
            reads: may(reads),
            writes: may(writes),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Way {
    /// From the file to the program.
    Read,
    Write,
}

/// A piece of the program's memory: where it starts, and its bytes.
pub type Part = (u64, u64);

/// A file in memory, as far as its seals go.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sealed {
    /// Which changes it refuses for good, from [`F_SEAL_SEAL`] to [`F_SEAL_EXEC`].
    pub seals: u64,
    /// Who may do what with it, without the type of file.
    pub mode: u16,
    /// How many bytes it has.
    pub size: u64,
}

impl Sealed {
    /// Whether it may have `size` bytes from now on.
    pub fn may_have(self, size: u64) -> bool {
        let barred = match size.cmp(&self.size) {
            Ordering::Less => F_SEAL_SHRINK,
            Ordering::Equal => 0,
            Ordering::Greater => F_SEAL_GROW,
        };
        self.seals & barred == 0
    }
}

/// The name that `memfd_create` gives a file is shorter than this.
pub const MAX_NAMELESS: usize = 250;

/// The files of the process that made the call.
pub trait Files: Program {
    /// The open file that `fd` names, if a program can use it: one that was
    /// opened with `O_PATH` is not open for any call here.
    fn open(&self, fd: u32) -> Option<Open>;

    /// Where the next read or write of a [`Kind::File`] or [`Kind::Dir`] starts,
    /// and its size, if a program can go to its end.
    fn place(&self, fd: u32) -> (u64, Option<u64>);
    fn set_place(&mut self, fd: u32, place: u64);

    /// Move bytes between `parts` and the file, at `at` or else at its place,
    /// which then moves on. The file can be read or written that way, and no
    /// part leaves the lower half of the address space. The answer is the number
    /// of bytes that moved, or a negative errno if none did.
    fn transfer(
        &mut self,
        fd: u32,
        way: Way,
        at: Option<u64>,
        parts: &[Part],
    ) -> Result<i64, Self::Stop>;

    /// Give a [`Kind::File`] that is open for writing another size.
    fn resize(&mut self, fd: u32, size: u64) -> Result<i64, Self::Stop>;

    /// Make what was written to a file or directory durable.
    fn sync(&mut self, fd: u32) -> Result<i64, Self::Stop>;
    /// The same for all that any process of the zone wrote. The answer is the
    /// first error, and nothing is left out because of it.
    fn sync_all(&mut self) -> Result<i64, Self::Stop>;

    /// Give up each descriptor in `range` that is open, or with `on_exec` let it
    /// close once the process runs another program.
    fn close_range(&mut self, range: RangeInclusive<u32>, on_exec: bool);

    /// Every descriptor that the process may get is below this one. One that it
    /// had before it lowered the limit stays open.
    fn limit(&self) -> u32;

    /// Another thread is opening this number. It is neither free nor usable.
    fn reserved(&self, fd: u32) -> bool;

    /// What `F_GETFL` reports for the open file that `fd` names, also for one that
    /// was opened with `O_PATH`, or `None` if it names nothing.
    fn flags(&self, fd: u32) -> Option<u64>;
    /// Let that file have `flags`, for each descriptor that names it.
    fn set_flags(&mut self, fd: u32, flags: u64);

    /// Whether the descriptor `fd` closes once the process runs another program.
    fn closes(&self, fd: u32) -> bool;
    fn set_closes(&mut self, fd: u32, closes: bool);

    /// Let the descriptor `new`, which names nothing, name what `old` does. It
    /// stays open when the process runs another program.
    fn copy(&mut self, old: u32, new: u32) -> Result<(), i64>;

    /// Write down that the program asked `fcntl` for `command`, and that Linux may
    /// do it and nothing here does. The answer is what the program is told.
    fn refuse_control(&mut self, command: u64) -> Result<i64, Self::Stop>;

    /// The seals of the file that `fd` names, or `None` if it is none that has any. One
    /// in memory that got its name from a directory has [`F_SEAL_SEAL`] and no other.
    fn sealed(&self, fd: u32) -> Option<Sealed>;
    /// Let that file have `seals`, whichever descriptor names it. The caller has seen that
    /// it may have more.
    fn seal(&mut self, fd: u32, seals: u64) -> Result<(), i64>;

    /// Open a new file in memory, empty and in no directory, on the lowest free
    /// descriptor, or say with which negative errno that failed. It goes with the last
    /// descriptor. `/proc` shows it as `name`, which can have any bytes but NUL. It starts
    /// with this mode and these seals.
    fn open_nameless(&mut self, name: &[u8], file: (u16, u64), flags: u64) -> Result<u32, i64>;

    /// Write down that the program asked for a file in huge pages, which nothing here
    /// has. The answer is what the program is told.
    fn refuse_huge(&mut self) -> Result<i64, Self::Stop>;

    /// Put the path of the working directory at the start of `into`, without a
    /// NUL, and say how long it is, also if it does not fit. One that was removed has
    /// none.
    fn directory(&self, into: &mut [u8; MAX_DIRECTORY]) -> Option<usize>;

    /// Open both ends of a new pipe on the lowest free descriptors, the end to
    /// read from first, or a negative errno.
    fn open_pipe(&mut self, flags: u64) -> Result<[u32; 2], i64>;

    /// Give up the descriptor `fd`, also one that was opened with `O_PATH`, and
    /// with the last one its file. The answer is 0, or a negative errno if bytes
    /// that were written to the file are lost: the descriptor is gone all the
    /// same. `None` if `fd` names nothing.
    fn close(&mut self, fd: u32) -> Option<i64>;

    fn budget(&mut self) -> &mut AllocBudget;
}

/// What `call` returns to the program, or `None` if it is not of this group.
/// A descriptor, a count of parts, a whence and the flags of a pipe are the low
/// 32 bits of their arguments. Only the count of a call that also names a place
/// is all of its argument, as in Linux 6.12; later ones cut that too.
pub fn answer<F: Files>(
    files: &mut F,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, F::Stop> {
    let fd = args[0] as u32;
    let value = match call {
        Syscall::Read => one_part(files, fd, Way::Read, None, (args[1], args[2]))?,
        Syscall::Write => one_part(files, fd, Way::Write, None, (args[1], args[2]))?,
        Syscall::Pread64 => one_part(files, fd, Way::Read, Some(args[3]), (args[1], args[2]))?,
        Syscall::Pwrite64 => one_part(files, fd, Way::Write, Some(args[3]), (args[1], args[2]))?,
        Syscall::Readv => many_parts(files, fd, Way::Read, None, (args[1], low(args[2])))?,
        Syscall::Writev => many_parts(files, fd, Way::Write, None, (args[1], low(args[2])))?,
        // The place is one argument. The next one is the high half of it on
        // machines of 32 bits, and nothing here.
        Syscall::Preadv => many_parts(files, fd, Way::Read, Some(args[3]), (args[1], args[2]))?,
        Syscall::Pwritev => many_parts(files, fd, Way::Write, Some(args[3]), (args[1], args[2]))?,
        Syscall::Lseek => lseek(files, fd, args[1] as i64, args[2] as u32),
        Syscall::Ftruncate => ftruncate(files, fd, args[1] as i64)?,
        Syscall::Fsync | Syscall::Fdatasync => match files.open(fd).map(|open| open.kind) {
            None => -EBADF,
            Some(Kind::File | Kind::Dir) => files.sync(fd)?,
            Some(_) => -EINVAL,
        },
        Syscall::SyncFileRange => sync_file_range(files, fd, (args[1], args[2]), low(args[3]))?,
        // This one cannot say that anything went wrong (`sync(2)`).
        Syscall::Sync => {
            files.sync_all()?;
            0
        }
        // Only one filesystem keeps anything, so a descriptor of another one has
        // nothing to wait for. This waits all the same.
        Syscall::Syncfs if files.open(fd).is_none() => -EBADF,
        Syscall::Syncfs => files.sync_all()?,
        Syscall::CloseRange => close_range(files, fd, args[1] as u32, low(args[2])),
        Syscall::Getcwd => getcwd(files, args[0], args[1])?,
        Syscall::Pipe => pipe(files, args[0], 0)?,
        Syscall::Pipe2 => pipe(files, args[0], args[1])?,
        Syscall::Close => files.close(fd).unwrap_or(-EBADF),
        Syscall::Dup => copy_from(files, fd, 0, false),
        Syscall::Dup2 if args[1] as u32 == fd => files.flags(fd).map_or(-EBADF, |_| fd.into()),
        Syscall::Dup2 => copy_to(files, fd, args[1] as u32, false),
        Syscall::Dup3 if low(args[2]) & !O_CLOEXEC != 0 || args[1] as u32 == fd => -EINVAL,
        Syscall::Dup3 => copy_to(files, fd, args[1] as u32, low(args[2]) != 0),
        Syscall::Fcntl => fcntl(files, fd, low(args[1]), args[2])?,
        Syscall::MemfdCreate => memfd_create(files, args[0], low(args[1]))?,
        _ => return Ok(None),
    };
    Ok(Some(value))
}

const fn low(argument: u64) -> u64 {
    argument as u32 as u64
}

/// Let the lowest free descriptor from `min` up name what `old` does.
fn copy_from<F: Files>(files: &mut F, old: u32, min: u32, on_exec: bool) -> i64 {
    if files.flags(old).is_none() {
        return -EBADF;
    }
    match free_from(files, min) {
        Ok(new) => name(files, old, new, on_exec),
        Err(errno) => errno,
    }
}

/// The lowest free descriptor from `min` up.
pub(super) fn free_from<F: Files>(files: &F, min: u32) -> Result<u32, i64> {
    let mut all = min..files.limit();
    all.find(|&fd| !files.reserved(fd) && files.flags(fd).is_none())
        .ok_or(-EMFILE)
}

/// Let `new` name what `old` does, another descriptor, whatever it named before.
fn copy_to<F: Files>(files: &mut F, old: u32, new: u32, on_exec: bool) -> i64 {
    if files.flags(old).is_none() || new >= files.limit() {
        return -EBADF;
    }
    if files.reserved(new) {
        return -EBUSY;
    }
    // Nobody is told that this lost what was written (`dup2(2)`).
    let _ = files.close(new);
    name(files, old, new, on_exec)
}

fn name<F: Files>(files: &mut F, old: u32, new: u32, on_exec: bool) -> i64 {
    if let Err(errno) = files.copy(old, new) {
        return errno;
    }
    files.set_closes(new, on_exec);
    new.into()
}

/// `fcntl` for all but the locks, which `lock_calls.rs` answers before this.
fn fcntl<F: Files>(files: &mut F, fd: u32, command: u64, value: u64) -> Result<i64, F::Stop> {
    let Some(flags) = files.flags(fd) else {
        return Ok(-EBADF);
    };
    Ok(match command {
        F_DUPFD | F_DUPFD_CLOEXEC if value as u32 >= files.limit() => -EINVAL,
        F_DUPFD | F_DUPFD_CLOEXEC => copy_from(files, fd, value as u32, command == F_DUPFD_CLOEXEC),
        F_GETFD if files.closes(fd) => FD_CLOEXEC as i64,
        F_GETFD => 0,
        F_SETFD => {
            files.set_closes(fd, value & FD_CLOEXEC != 0);
            0
        }
        F_GETFL => flags as i64,
        // A path alone takes no other command (`open(2)`).
        _ if flags & O_PATH != 0 => -EBADF,
        F_SETFL => return set_flags(files, fd, flags, value),
        F_GET_SEALS => files.sealed(fd).map_or(-EINVAL, |file| file.seals as i64),
        F_ADD_SEALS => add_seals(files, fd, flags, low(value)),
        _ => return files.refuse_control(command),
    })
}

/// `F_ADD_SEALS`. Nothing here maps a file so that others see what is written, so there
/// is never a mapping that stands in the way of a seal.
fn add_seals<F: Files>(files: &mut F, fd: u32, flags: u64, more: u64) -> i64 {
    const CHANGES: u64 = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
    if ![O_WRONLY, O_RDWR].contains(&(flags & O_ACCMODE)) {
        return -EPERM;
    }
    let known = more & !(F_SEAL_SEAL | F_SEAL_EXEC | CHANGES) == 0;
    let Some(Sealed { seals, mode, .. }) = files.sealed(fd).filter(|_| known) else {
        return -EINVAL;
    };
    if seals & F_SEAL_SEAL != 0 {
        return -EPERM;
    }
    // A program that is to stay one is to stay the same one too.
    let whole = if more & F_SEAL_EXEC != 0 && mode & MAY_RUN != 0 {
        CHANGES
    } else {
        0
    };
    let sealed = files.seal(fd, seals | more | whole);
    sealed.map_or_else(|errno| errno, |()| 0)
}

/// The bits of a mode that let somebody run the file.
pub(super) const MAY_RUN: u16 = 0o111;

/// `memfd_create`: a file in memory that has a name only for `/proc` to show.
#[inline(never)]
fn memfd_create<F: Files>(files: &mut F, name_va: u64, flags: u64) -> Result<i64, F::Stop> {
    const MODES: u64 = MFD_EXEC | MFD_NOEXEC_SEAL;
    let is_huge = flags & MFD_HUGETLB != 0;
    let more = flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING | MODES | MFD_HUGETLB) != 0;
    if flags & MODES == MODES || more && !is_huge {
        return Ok(-EINVAL);
    }
    if more {
        // They may say how large the pages are to be, and Linux knows some of those.
        return files.refuse_huge();
    }
    let mut name = [0u8; MAX_NAMELESS];
    let len = match read_nameless(files, name_va, &mut name)? {
        Ok(len) => len,
        Err(errno) => return Ok(errno),
    };
    if is_huge {
        return match free_from(files, 0) {
            Ok(_) => files.refuse_huge(),
            Err(errno) => Ok(errno),
        };
    }
    // To seal it as nothing to run is a seal, so more may follow.
    let (seals, mode) = match flags & (MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING) {
        0 => (F_SEAL_SEAL, 0o777),
        MFD_ALLOW_SEALING => (0, 0o777),
        _ => (F_SEAL_EXEC, 0o666),
    };
    let on_exec = if flags & MFD_CLOEXEC != 0 {
        O_CLOEXEC
    } else {
        0
    };
    let opening = O_RDWR | largefile(files.isa()) | on_exec;
    let opened = files.open_nameless(&name[..len], (mode, seals), opening);
    Ok(opened.map_or_else(|errno| errno, i64::from))
}

/// How long the name at `va` is, which is then in `name`. Its bytes are looked at one
/// page after the other, as the memory may end after them.
fn read_nameless<F: Files>(
    files: &mut F,
    va: u64,
    name: &mut [u8; MAX_NAMELESS],
) -> Result<Result<usize, i64>, F::Stop> {
    let mut done = 0;
    while done < MAX_NAMELESS {
        let Some(from) = va.checked_add(done as u64) else {
            return Ok(Err(-EFAULT));
        };
        let page = (USER_PAGE_SIZE - from % USER_PAGE_SIZE) as usize;
        let end = MAX_NAMELESS.min(done + page);
        let piece = &mut name[done..end];
        if let Err(errno) = files.read(from, piece)? {
            return Ok(Err(errno));
        }
        if let Some(len) = piece.iter().position(|&byte| byte == 0) {
            return Ok(Ok(done + len));
        }
        done = end;
    }
    Ok(Err(-EINVAL))
}

/// What a program is told that writes `parts` to a file whose seals forbid it. Then none
/// of the bytes is written, also of those that stand before the end of the file.
fn refused_by_seals<F: Files>(
    files: &mut F,
    fd: u32,
    at: Option<u64>,
    parts: &[Part],
) -> Result<Option<i64>, F::Stop> {
    let total = parts
        .iter()
        .fold(0u64, |sum, part| sum.saturating_add(part.1));
    let first = parts.iter().find(|part| part.1 != 0);
    let (Some(file), Some(&(va, _))) = (files.sealed(fd), first) else {
        return Ok(None);
    };
    let appends = files.flags(fd).is_some_and(|flags| flags & O_APPEND != 0);
    let start = if appends {
        file.size
    } else {
        at.unwrap_or(files.place(fd).0)
    };
    let end = start.saturating_add(total).max(file.size);
    if file.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) == 0 && file.may_have(end) {
        return Ok(None);
    }
    // Memory that is not there counts more.
    let there = files.read(va, &mut [0])?;
    Ok(Some(there.err().unwrap_or(-EPERM)))
}

/// `F_SETFL`. The access mode stays, and so do all flags that say how a file was
/// opened or when its bytes are on the disk (`fcntl(2)`).
fn set_flags<F: Files>(files: &mut F, fd: u32, was: u64, now: u64) -> Result<i64, F::Stop> {
    const CHANGING: u64 = O_APPEND | O_NONBLOCK | O_NOATIME;
    let bits = OpenBits::of(files.isa());
    let staying = O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_SYNC | O_CLOEXEC | O_PATH;
    let staying = staying | bits.directory | bits.nofollow | bits.largefile | bits.tmpfile;
    let more = now & !was;
    // Only who owns a file may ask for this, and nobody here owns a device.
    let kind = files.open(fd).map(|open| open.kind);
    if more & O_NOATIME != 0 && matches!(kind, Some(Kind::Device | Kind::Zeros | Kind::Counter)) {
        return Ok(-EPERM);
    }
    // What is left are `O_DIRECT`, `O_ASYNC` and bits without a name. Linux takes
    // the last two from any file, and does nothing about most of them.
    if low(more) & !(CHANGING | staying) != 0 {
        return files.refuse_control(F_SETFL);
    }
    files.set_flags(fd, was & !CHANGING | now & CHANGING);
    Ok(0)
}

/// Do `one` for each part in turn. One that moves less than its part ends the
/// call, and one that fails counts only if nothing has moved yet. If the call
/// names a place, `at`, each part gets the one where the part before it ended.
pub fn part_by_part<S>(
    at: Option<u64>,
    parts: &[Part],
    mut one: impl FnMut(Option<u64>, Part) -> Result<i64, S>,
) -> Result<i64, S> {
    let mut total = 0i64;
    for &part in parts {
        let moved = one(at.map(|at| at.saturating_add(total as u64)), part)?;
        if moved < 0 {
            return Ok(if total > 0 { total } else { moved });
        }
        total += moved;
        if (moved as u64) < part.1 {
            break;
        }
    }
    Ok(total)
}

/// The open file, if it can be used that way.
fn usable<F: Files>(files: &F, fd: u32, way: Way, positioned: bool) -> Result<Open, i64> {
    let open = files.open(fd).ok_or(-EBADF)?;
    // A stream refuses a place even if it could not be used that way either.
    if positioned && matches!(open.kind, Kind::Stream | Kind::Counter) {
        return Err(-ESPIPE);
    }
    match way {
        Way::Read => open.reads?,
        Way::Write => open.writes?,
    }
    Ok(open)
}

/// Whether `len` bytes from `start` end at a number that fits an `i64`. No program
/// has memory above that, and no file has a place there.
fn fits(start: u64, len: u64) -> bool {
    start
        .checked_add(len)
        .is_some_and(|end| end <= i64::MAX as u64)
}

/// Whether the file has places for `len` bytes, however large it may get. Linux
/// refuses the others before it looks at what the file is or at the memory.
fn has_places<F: Files>(files: &F, fd: u32, open: &Open, at: Option<u64>, len: u64) -> bool {
    let start = at.unwrap_or_else(|| match open.kind {
        Kind::File | Kind::Dir => files.place(fd).0,
        Kind::Stream | Kind::Counter | Kind::Device | Kind::Zeros => 0,
    });
    fits(start, len)
}

fn one_part<F: Files>(
    files: &mut F,
    fd: u32,
    way: Way,
    at: Option<u64>,
    part: Part,
) -> Result<i64, F::Stop> {
    // This comes before everything, also for a descriptor that is not open.
    if at.is_some_and(|at| (at as i64) < 0) {
        return Ok(-EINVAL);
    }
    let open = match usable(files, fd, way, at.is_some()) {
        Ok(open) => open,
        Err(errno) => return Ok(errno),
    };
    if !fits(part.0, part.1) {
        return Ok(-EFAULT);
    }
    if !has_places(files, fd, &open, at, part.1) {
        return Ok(-EINVAL);
    }
    if open.kind == Kind::Dir {
        return Ok(-EISDIR);
    }
    move_parts(files, fd, (way, open.kind), at, &[part])
}

fn move_parts<F: Files>(
    files: &mut F,
    fd: u32,
    (way, kind): (Way, Kind),
    at: Option<u64>,
    parts: &[Part],
) -> Result<i64, F::Stop> {
    if (way, kind) == (Way::Write, Kind::File)
        && let Some(errno) = refused_by_seals(files, fd, at, parts)?
    {
        return Ok(errno);
    }
    files.transfer(fd, way, at, parts)
}

/// The whole list is read and checked before any byte moves.
#[inline(never)]
fn many_parts<F: Files>(
    files: &mut F,
    fd: u32,
    way: Way,
    at: Option<u64>,
    (list_va, count): (u64, u64),
) -> Result<i64, F::Stop> {
    if at.is_some_and(|at| (at as i64) < 0) {
        return Ok(-EINVAL);
    }
    let open = match usable(files, fd, way, at.is_some()) {
        Ok(open) => open,
        Err(errno) => return Ok(errno),
    };
    if count > MAX_PARTS as u64 {
        return Ok(-EINVAL);
    }
    let (parts, total) = match read_parts(files, list_va, count)? {
        Ok(read) => read,
        Err(errno) => return Ok(errno),
    };
    if total == 0 {
        return Ok(0);
    }
    if !has_places(files, fd, &open, at, total) {
        return Ok(-EINVAL);
    }
    if open.kind == Kind::Dir {
        return Ok(-EISDIR);
    }
    move_parts(files, fd, (way, open.kind), at, parts.as_slice())
}

/// The parts of a call and how many bytes they cover, or a negative errno.
pub type Parts = Result<(FallibleVec<Part>, u64), i64>;

/// The `count` parts (`struct iovec`) at `list_va`, at most [`MAX_PARTS`], and
/// how many bytes they cover. Each is checked as `readv(2)` does before any
/// byte moves.
pub fn read_parts<F: Files>(files: &mut F, list_va: u64, count: u64) -> Result<Parts, F::Stop> {
    parts_of(files, F::budget, list_va, count)
}

/// The same for a program whose files do not matter to the call.
pub fn parts_of<P: Program>(
    files: &mut P,
    budget: fn(&mut P) -> &mut AllocBudget,
    list_va: u64,
    count: u64,
) -> Result<Parts, P::Stop> {
    let count = count.min(MAX_PARTS as u64) as usize;
    let mut parts = FallibleVec::new();
    let mut total = 0u64;
    for first in (0..count).step_by(PARTS_AT_ONCE) {
        let mut wire = [0u8; PART_BYTES * PARTS_AT_ONCE];
        let wire = &mut wire[..PART_BYTES * (count - first).min(PARTS_AT_ONCE)];
        let Some(va) = list_va.checked_add((first * PART_BYTES) as u64) else {
            return Ok(Err(-EFAULT));
        };
        if let Err(errno) = files.read(va, wire)? {
            return Ok(Err(errno));
        }
        for part in wire.as_chunks::<PART_BYTES>().0 {
            let part = part_from(files.isa(), part);
            if part.1 > i64::MAX as u64 {
                return Ok(Err(-EINVAL));
            }
            if !fits(part.0, part.1) {
                return Ok(Err(-EFAULT));
            }
            total = total.saturating_add(part.1);
            if parts.try_push(part, budget(files)).is_err() {
                return Ok(Err(-ENOMEM));
            }
        }
    }
    Ok(Ok((parts, total)))
}

const PARTS_AT_ONCE: usize = 16;
const PART_BYTES: usize = x86_64::layout::iovec::STRIDE;
const _: () = assert!(PART_BYTES == aarch64::layout::iovec::STRIDE);

fn part_from(isa: TargetIsa, wire: &[u8]) -> Part {
    let (base, len) = match isa {
        TargetIsa::X86_64 => {
            use x86_64::layout::iovec as at;
            (at::IOV_BASE_OFFSET, at::IOV_LEN_OFFSET)
        }
        TargetIsa::Aarch64 => {
            use aarch64::layout::iovec as at;
            (at::IOV_BASE_OFFSET, at::IOV_LEN_OFFSET)
        }
    };
    let word = |at: usize| {
        let mut word = [0u8; 8];
        word.copy_from_slice(&wire[at..at + 8]);
        u64::from_le_bytes(word)
    };
    (word(base), word(len))
}

/// Write out a part of a file, as `flags` say, or do nothing with none of them.
/// This makes all of the file durable, which is more than the call promises.
fn sync_file_range<F: Files>(
    files: &mut F,
    fd: u32,
    (start, len): (u64, u64),
    flags: u64,
) -> Result<i64, F::Stop> {
    const FLAGS: u64 =
        SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    let Some(open) = files.open(fd) else {
        return Ok(-EBADF);
    };
    if flags & !FLAGS != 0 || !fits(start, len) {
        return Ok(-EINVAL);
    }
    match open.kind {
        Kind::File | Kind::Dir if flags != 0 => files.sync(fd),
        Kind::File | Kind::Dir => Ok(0),
        Kind::Device | Kind::Zeros | Kind::Stream | Kind::Counter => Ok(-ESPIPE),
    }
}

/// No process shares its descriptors with another one, so there is nothing to
/// take out of the sharing first. What closing a file reports is lost
/// (`close_range(2)`).
fn close_range<F: Files>(files: &mut F, first: u32, last: u32, flags: u64) -> i64 {
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || last < first {
        return -EINVAL;
    }
    files.close_range(first..=last, flags & CLOSE_RANGE_CLOEXEC != 0);
    0
}

fn lseek<F: Files>(files: &mut F, fd: u32, offset: i64, whence: u32) -> i64 {
    let Some(open) = files.open(fd) else {
        return -EBADF;
    };
    let whence = u64::from(whence);
    if ![SEEK_SET, SEEK_CUR, SEEK_END].contains(&whence) {
        return -EINVAL;
    }
    match open.kind {
        Kind::Stream => return -ESPIPE,
        // They have no place to be at, and Linux says that of any.
        Kind::Device | Kind::Zeros | Kind::Counter => return 0,
        Kind::File | Kind::Dir => {}
    }
    let (place, size) = files.place(fd);
    let from = match whence {
        SEEK_CUR => Some(place),
        SEEK_END => size,
        _ => Some(0),
    };
    let next = from
        .and_then(|from| i64::try_from(from).ok())
        .and_then(|from| from.checked_add(offset));
    let Some(next) = next.filter(|&next| next >= 0) else {
        return -EINVAL;
    };
    files.set_place(fd, next as u64);
    next
}

fn ftruncate<F: Files>(files: &mut F, fd: u32, size: i64) -> Result<i64, F::Stop> {
    // This comes first here too.
    let Ok(size) = u64::try_from(size) else {
        return Ok(-EINVAL);
    };
    let Some(open) = files.open(fd) else {
        return Ok(-EBADF);
    };
    if open.kind != Kind::File || open.writes.is_err() {
        return Ok(-EINVAL);
    }
    if files.sealed(fd).is_some_and(|file| !file.may_have(size)) {
        return Ok(-EPERM);
    }
    files.resize(fd, size)
}

#[inline(never)]
fn getcwd<F: Files>(files: &mut F, buf_va: u64, room: u64) -> Result<i64, F::Stop> {
    let mut path = [0u8; MAX_DIRECTORY];
    let Some(len) = files.directory(&mut path) else {
        return Ok(-ENOENT);
    };
    // Its NUL is what the array held before.
    let len = len + 1;
    if room < len as u64 || len > MAX_DIRECTORY {
        return Ok(-ERANGE);
    }
    Ok(match files.write(buf_va, &path[..len])? {
        Ok(()) => len as i64,
        Err(errno) => errno,
    })
}

fn pipe<F: Files>(files: &mut F, pair_va: u64, flags: u64) -> Result<i64, F::Stop> {
    let flags = u64::from(flags as u32);
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Ok(-EINVAL);
    }
    let ends = match files.open_pipe(flags) {
        Ok(ends) => ends,
        Err(errno) => return Ok(errno),
    };
    let (read_at, write_at) = match files.isa() {
        TargetIsa::X86_64 => {
            use x86_64::layout::pipefd_pair as at;
            (at::READ_FD_OFFSET, at::WRITE_FD_OFFSET)
        }
        TargetIsa::Aarch64 => {
            use aarch64::layout::pipefd_pair as at;
            (at::READ_FD_OFFSET, at::WRITE_FD_OFFSET)
        }
    };
    let mut wire = [0u8; PAIR_BYTES];
    for (at, end) in [(read_at, ends[0]), (write_at, ends[1])] {
        wire[at..at + 4].copy_from_slice(&end.to_le_bytes());
    }
    Ok(match files.write(pair_va, &wire)? {
        Ok(()) => 0,
        Err(errno) => {
            // The program never heard of them.
            for end in ends {
                files.close(end);
            }
            errno
        }
    })
}

const PAIR_BYTES: usize = x86_64::layout::pipefd_pair::STRIDE;
const _: () = assert!(PAIR_BYTES == aarch64::layout::pipefd_pair::STRIDE);

/// The flags of `open` that have other bits on the other ISA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OpenBits {
    directory: u64,
    nofollow: u64,
    largefile: u64,
    direct: u64,
    /// More than one bit: `O_DIRECTORY` is in it.
    tmpfile: u64,
}

impl OpenBits {
    fn of(isa: TargetIsa) -> Self {
        match isa {
            TargetIsa::X86_64 => Self {
                directory: x86_64::open::O_DIRECTORY,
                nofollow: x86_64::open::O_NOFOLLOW,
                largefile: x86_64::open::O_LARGEFILE,
                direct: x86_64::open::O_DIRECT,
                tmpfile: x86_64::open_whole::O_TMPFILE,
            },
            TargetIsa::Aarch64 => Self {
                directory: aarch64::open::O_DIRECTORY,
                nofollow: aarch64::open::O_NOFOLLOW,
                largefile: aarch64::open::O_LARGEFILE,
                direct: aarch64::open::O_DIRECT,
                tmpfile: aarch64::open_whole::O_TMPFILE,
            },
        }
    }

    /// The flags that count beside `O_PATH`, which sets all others aside (`open(2)`).
    fn with_path(self) -> u64 {
        O_PATH | O_CLOEXEC | self.directory | self.nofollow
    }
}

/// `O_LARGEFILE`, which `F_GETFL` reports for a file that has a path or came from
/// `memfd_create`.
pub(super) fn largefile(isa: TargetIsa) -> u64 {
    OpenBits::of(isa).largefile
}

/// The bytes of the `struct open_how` that this kernel knows: the flags, the
/// mode and the ways to resolve the path, a word each (`openat2(2)`).
pub const OPEN_HOW_BYTES: u64 = 24;

/// Whether `openat2` goes on as `openat` would with the flags and mode of its
/// `struct open_how` (`openat2(2)`). Unlike `openat` it refuses with `EINVAL`
/// a flag that it does not know, one that `O_PATH` sets aside, a mode beyond
/// `07777`, and a mode without `O_CREAT` or `O_TMPFILE`. A flag is known here if
/// the registry has it: `O_ASYNC` has no record yet. Ways to resolve that are
/// known are left to the caller, but for those that exclude each other or what
/// is to be done with the file.
pub fn open_how(isa: TargetIsa, [flags, mode, resolve]: [u64; 3]) -> Result<(), i64> {
    let bits = OpenBits::of(isa);
    let known = O_ACCMODE
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | O_DSYNC
        | O_SYNC
        | O_NOATIME
        | O_CLOEXEC
        | O_PATH
        | bits.directory
        | bits.nofollow
        | bits.largefile
        | bits.direct
        | bits.tmpfile;
    let ways = RESOLVE_NO_XDEV
        | RESOLVE_NO_MAGICLINKS
        | RESOLVE_NO_SYMLINKS
        | RESOLVE_BENEATH
        | RESOLVE_IN_ROOT
        | RESOLVE_CACHED;
    let creates = flags & O_CREAT != 0 || flags & bits.tmpfile == bits.tmpfile;
    let unknown = flags & !known != 0 || resolve & !ways != 0;
    let set_aside = flags & O_PATH != 0 && flags & !bits.with_path() != 0;
    let two_roots = RESOLVE_BENEATH | RESOLVE_IN_ROOT;
    if unknown
        || set_aside
        || resolve & two_roots == two_roots
        || mode & !0o7777 != 0
        || (mode != 0 && !creates)
    {
        return Err(-EINVAL);
    }
    // What changes a file cannot be done with what is known already.
    if resolve & RESOLVE_CACHED != 0 && (creates || flags & O_TRUNC != 0) {
        return Err(-EAGAIN);
    }
    Ok(())
}

/// Why the flags of an `open` are refused. Linux looks at them before the path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BadFlags {
    /// Linux refuses them too.
    Refused(i64),
    /// No embedding does what these `flags` ask for. The call fails as `open(2)`
    /// says for a file system without it, and the caller records the gap (plan
    /// §14.12).
    Missing { errno: i64, flags: u64 },
}

/// What the path of an `open` names, once the links in it are followed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Found {
    /// Nothing, in a directory that is there. Whether the program may add a file
    /// to it, or what one that tries is told.
    Nothing(Result<(), i64>),
    /// A symbolic link that [`Opening::follows`] says to leave alone.
    Link,
    /// A directory, and whether it can be read.
    Dir(Result<(), i64>),
    /// A named pipe. Truncation needs permission to write but leaves
    /// the queue alone.
    Fifo {
        reads: Result<(), i64>,
        writes: Result<(), i64>,
    },
    /// Anything else, and whether it can be read and written. A file system that
    /// cannot change says so with its own errno.
    File {
        reads: Result<(), i64>,
        writes: Result<(), i64>,
    },
}

/// What an embedding does for an `open` that succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Open what is there.
    Open,
    /// Open what is there. A file, but not a device, loses its bytes.
    Empty,
    /// Make a new file and open it.
    Create,
}

/// What an `open` asks for: flags that this system can honour.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opening {
    flags: u64,
    bits: OpenBits,
    /// The path has a slash after its last name, so it names a directory.
    slash: bool,
}

impl Opening {
    /// Those of `flags`, which are the low 32 bits of the argument. Linux looks at
    /// them before it reads the path.
    pub fn new(isa: TargetIsa, flags: u64) -> Result<Self, BadFlags> {
        let (flags, bits) = (u64::from(flags as u32), OpenBits::of(isa));
        if flags & O_PATH != 0 {
            return Ok(Self {
                flags: flags & bits.with_path(),
                bits,
                slash: false,
            });
        }
        // Linux does not make directories here, and refuses to be asked. What it makes
        // without a name has to be written, and is in a directory that is there.
        let nameless = flags & bits.tmpfile & !bits.directory != 0;
        let refused = if nameless {
            let whole = flags & bits.tmpfile == bits.tmpfile;
            !whole || flags & O_CREAT != 0 || flags & O_ACCMODE == O_RDONLY
        } else {
            flags & O_CREAT != 0 && flags & bits.directory != 0
        };
        if refused {
            return Err(BadFlags::Refused(-EINVAL));
        }
        // Nothing here has a time of last access or a controlling terminal, and
        // every offset has 64 bits.
        let honoured = O_ACCMODE
            | O_CREAT
            | O_EXCL
            | O_NOCTTY
            | O_TRUNC
            | O_APPEND
            | O_NONBLOCK
            | O_SYNC
            | O_NOATIME
            | O_CLOEXEC
            | bits.directory
            | bits.nofollow
            | bits.largefile;
        let mut other = flags & !honoured;
        if flags & O_SYNC & !O_DSYNC != 0 && flags & O_DSYNC == 0 {
            other |= flags & O_SYNC;
        }
        if other != 0 {
            let errno = if nameless { -EOPNOTSUPP } else { -EINVAL };
            let flags = other;
            return Err(BadFlags::Missing { errno, flags });
        }
        let slash = false;
        Ok(Self { flags, bits, slash })
    }

    /// The same for this path, as the program wrote it, or what a program with no
    /// path is told.
    pub fn at(self, path: &[u8]) -> Result<Self, i64> {
        let slash = path.ends_with(b"/") && path.iter().any(|&byte| byte != b'/');
        if path.is_empty() {
            return Err(-ENOENT);
        }
        Ok(Self { slash, ..self })
    }

    /// The same once the path was followed. `slash` says whether the path in the last
    /// symbolic link ends in a slash, which counts as much as one in the path itself.
    /// Linux makes no file under such a name, whatever has it.
    pub fn ends_in(self, slash: bool) -> Result<Self, i64> {
        let slash = self.slash || slash;
        if slash && self.creates() {
            return Err(-EISDIR);
        }
        Ok(Self { slash, ..self })
    }

    fn has(&self, flag: u64) -> bool {
        self.flags & flag != 0
    }

    /// The flags that count.
    pub fn flags(&self) -> u64 {
        self.flags
    }

    /// Whether only a directory will do.
    fn wants_dir(&self) -> bool {
        self.has(self.bits.directory) || self.slash
    }

    /// Whether it opens a path and nothing at it (`O_PATH`).
    pub fn path_only(&self) -> bool {
        self.has(O_PATH)
    }

    /// Whether it may make a file.
    pub fn creates(&self) -> bool {
        self.has(O_CREAT)
    }

    /// Whether anything at the path is in its way.
    fn is_exclusive(&self) -> bool {
        self.has(O_CREAT) && self.has(O_EXCL)
    }

    /// Whether it follows a symbolic link that is the last name in the path.
    pub fn follows(&self) -> bool {
        self.slash || (!self.has(self.bits.nofollow) && !self.is_exclusive())
    }

    /// Whether the descriptor can read. `open(2)`: the fourth access mode gives
    /// neither, but needs permission for both.
    pub fn reads(&self) -> bool {
        !self.path_only() && matches!(self.flags & O_ACCMODE, O_RDONLY | O_RDWR)
    }

    pub fn writes(&self) -> bool {
        matches!(self.flags & O_ACCMODE, O_WRONLY | O_RDWR)
    }

    /// What `F_GETFL` reports, without `O_NONBLOCK`, which can change. Linux
    /// always reports `O_LARGEFILE`, but for a path alone.
    pub fn kept(&self) -> u64 {
        let once = O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_NONBLOCK | O_CLOEXEC;
        let large = if self.path_only() {
            0
        } else {
            self.bits.largefile
        };
        (self.flags | large) & !once
    }

    /// What to do with what is at the path, or what the program is told. The
    /// directory that has the last name of the path, or would get it, is there.
    pub fn step(&self, found: Found) -> Result<Step, i64> {
        if self.is_exclusive() && !matches!(found, Found::Nothing(_)) {
            return Err(-EEXIST);
        }
        let is_dir = matches!(found, Found::Dir(_));
        let access = self.flags & O_ACCMODE;
        let empties = self.has(O_TRUNC);
        let needs_write = access != O_RDONLY || empties;
        let (reads, writes) = match found {
            Found::Nothing(may_add) if self.creates() => return may_add.map(|()| Step::Create),
            Found::Nothing(_) => return Err(-ENOENT),
            _ if self.wants_dir() && !is_dir => return Err(-ENOTDIR),
            _ if self.path_only() => return Ok(Step::Open),
            Found::Link => return Err(-ELOOP),
            Found::Dir(_) if needs_write || self.creates() => return Err(-EISDIR),
            Found::Dir(reads) => (reads, Ok(())),
            Found::Fifo { reads, writes } | Found::File { reads, writes } => (reads, writes),
        };
        // First, as a file system that cannot change is what Linux names.
        if needs_write {
            writes?;
        }
        if access != O_WRONLY {
            reads?;
        }
        Ok(if empties && !matches!(found, Found::Fifo { .. }) {
            Step::Empty
        } else {
            Step::Open
        })
    }
}

/// The guests and the lab promise the same atomic writes to a FIFO.
/// There is room for two such writes before a reader has to make space.
pub const PIPE_ATOMIC: usize = 4096;
pub const PIPE_CAPACITY: usize = 2 * PIPE_ATOMIC;

/// One open file description on a named pipe. Copies share it. Readiness
/// depends on whether *this opening* has ever met the other side, even
/// when the other side closes before the caller next gets to run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FifoEnd {
    reads: bool,
    writes: bool,
    met: bool,
}

impl FifoEnd {
    /// What an open would add to a queue that has these ends. Only publish
    /// the meeting to the other openings once this one can no longer fail.
    pub fn new(opening: Opening, readers: bool, writers: bool) -> Result<Self, i64> {
        let (reads, writes) = (opening.reads(), opening.writes());
        if !reads && !writes {
            return Err(-EINVAL);
        }
        if !reads && !readers && opening.has(O_NONBLOCK) {
            return Err(-ENXIO);
        }
        let met = (reads || readers) && (writes || writers);
        Ok(Self { reads, writes, met })
    }

    pub fn reads(self) -> bool {
        self.reads
    }

    pub fn writes(self) -> bool {
        self.writes
    }

    /// Whether a blocking open can return now.
    pub fn met(self) -> bool {
        self.met
    }

    pub fn meet(&mut self, new: Self) {
        self.met |= self.reads && new.writes || self.writes && new.reads;
    }

    /// `poll` on this opening. A reader without writers can read to EOF
    /// even before its first hangup. A broken writer still shows room.
    pub fn shows(self, readers: bool, writers: bool, data: bool, room: bool) -> u32 {
        let mut bits = 0;
        if self.reads {
            if data {
                bits |= READS;
            }
            if self.met && !writers {
                bits |= POLLHUP;
            }
        }
        if self.writes {
            if room {
                bits |= WRITES;
            }
            if !readers {
                bits |= POLLERR;
            }
        }
        bits
    }
}

#[cfg(test)]
mod tests {
    //! One program makes the calls on open files at their edges. The lab runs it
    //! for both architectures, and a Linux host on its own kernel. The kinds of
    //! file that the lab does not have are asked of the Linux host, and of the
    //! boot kernel in its own tests.

    use super::*;
    use crate::graft_tier0::linux_calls::Calls;
    use fos_nucleus_object::Rights;

    /// Only the first trip through this sequence can buy table space.
    /// Number reuse must not join the next pipe to the old one, even
    /// when a second process owns the last reader.
    #[test]
    fn fos_6nzp_last_close_returns_the_room_for_the_next_pipe() {
        use crate::graft_tier0::{GraftError, GraftTier0Runtime, POLLIN, ProcessPersona};

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut rt = GraftTier0Runtime::new();
            let full = &mut AllocBudget::unlimited();
            let from = rt
                .spawn_process(0, isa, ProcessPersona::PureLinux, 1, full)
                .unwrap();
            let to = rt
                .spawn_process(0, isa, ProcessPersona::PureLinux, 2, full)
                .unwrap();
            let empty = &mut AllocBudget::fail_from(1);
            for byte in 0..=63 {
                let tables = if byte == 0 { &mut *full } else { &mut *empty };
                let (read, write) = rt.sys_pipe2(from, false, tables).unwrap();
                let copy = rt.dup_fd(from, write, tables).unwrap();
                let reader = rt.pass_fd(from, read, to, tables).unwrap();
                let set = rt.open_epoll(to, tables).unwrap();
                assert_eq!((read, write, copy, reader, set), (0, 1, 2, 0, 1));
                rt.epoll_add(to, set, reader, POLLIN, tables).unwrap();
                rt.sys_close(from, read).unwrap();
                rt.sys_close(from, write).unwrap();
                assert_eq!(
                    rt.pipe_write(from, write, &[byte]),
                    Err(GraftError::Errno(EBADF))
                );
                assert_eq!(
                    rt.pipe_read(to, reader, &mut [0]),
                    Err(GraftError::Errno(EAGAIN))
                );
                assert!(rt.epoll_wait(to, set, tables).unwrap().is_empty());
                assert_eq!(rt.pipe_write(from, copy, &[byte]), Ok(1));
                rt.sys_close(from, copy).unwrap();
                // The delivered events themselves always have their own budget.
                let answer = rt
                    .epoll_wait(to, set, &mut AllocBudget::unlimited())
                    .unwrap();
                assert_eq!(answer.as_slice(), [(reader, POLLIN | POLLHUP)]);
                let mut buf = [!byte];
                assert_eq!(rt.pipe_read(to, reader, &mut buf), Ok(1));
                assert_eq!(buf, [byte]);
                assert_eq!(rt.pipe_read(to, reader, &mut buf), Ok(0));
                rt.sys_close(to, reader).unwrap();
                assert!(rt.epoll_wait(to, set, tables).unwrap().is_empty());
                rt.sys_close(to, set).unwrap();
                rt.verify_invariants().unwrap();
            }
            assert_eq!(empty.allocations, 0);
            assert!(rt.fds.is_empty() && rt.ofds.is_empty() && rt.pipes.is_empty());
        }
    }

    #[test]
    fn fos_6nzp_reserve_both_numbers_and_charge_the_receiver() {
        use crate::graft_tier0::{GraftError, GraftTier0Runtime, ProcessPersona};

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut rt = GraftTier0Runtime::new();
            let full = &mut AllocBudget::unlimited();
            let parent = rt
                .spawn_process(0, isa, ProcessPersona::PureLinux, 1, full)
                .unwrap();
            let child = rt.sys_fork(parent, full).unwrap();
            let (file, _) = rt.open_regular_file(parent, full).unwrap();
            let process = rt.procs.get_mut(1).unwrap();
            assert_eq!(process.pid, child);
            process.settings.files.soft = 1;
            let empty = &mut AllocBudget::fail_from(1);
            assert_eq!(
                rt.sys_pipe2(child, true, empty),
                Err(GraftError::Errno(EMFILE))
            );
            assert_eq!(empty.allocations, 0);
            assert_eq!(rt.pass_fd(parent, file, child, full), Ok(0));
            for refusal in [
                rt.dup_fd(child, 0, empty),
                rt.pass_fd(parent, file, child, empty),
                rt.open_epoll(child, empty),
            ] {
                assert_eq!(refusal, Err(GraftError::Errno(EMFILE)));
            }
            assert_eq!(empty.allocations, 0);
            assert_eq!(rt.dup_fd(parent, file, full), Ok(1));
            assert_eq!(rt.sys_exit(parent, 0), Ok(1));
            let owner = rt.lock_file(child, 0, (true, true), full).unwrap();
            rt.verify_invariants().unwrap();
            rt.sys_close(child, 0).unwrap();
            assert!(!rt.holds_lock(owner));
            assert_eq!(rt.open_epoll(child, full), Ok(0));
            assert_eq!(rt.sys_exit(child, 0), Ok(0));
            rt.verify_invariants().unwrap();
            assert!(rt.fds.is_empty() && rt.ofds.is_empty() && rt.pipes.is_empty());
        }
    }

    /// Refuse each table growth individually, and with a lasting shortage.
    /// A retry must get the same numbers, data, lock and undelivered edge.
    #[test]
    fn fos_6nzp_a_refused_pipe_or_fork_publishes_nothing() {
        use crate::graft_tier0::{GraftError, GraftTier0Runtime, POLLIN, ProcessPersona};

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let start = || {
                let mut rt = GraftTier0Runtime::new();
                let pid = rt
                    .spawn_process(
                        0,
                        isa,
                        ProcessPersona::PureLinux,
                        1,
                        &mut AllocBudget::unlimited(),
                    )
                    .unwrap();
                (rt, pid)
            };
            let (mut control, pid) = start();
            let mut costs = AllocBudget::unlimited();
            assert_eq!(control.sys_pipe2(pid, true, &mut costs), Ok((0, 1)));
            assert!(costs.allocations > 0);
            for nth in 1..=costs.allocations {
                for mut short in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
                    let (mut rt, pid) = start();
                    assert_eq!(
                        rt.sys_pipe2(pid, true, &mut short),
                        Err(GraftError::OutOfMemory)
                    );
                    assert_eq!((rt.next_pipe_id, rt.next_ofd_id), (1, 1));
                    assert!(rt.fds.is_empty() && rt.ofds.is_empty() && rt.pipes.is_empty());
                    assert_eq!(
                        rt.sys_pipe2(pid, true, &mut AllocBudget::unlimited()),
                        Ok((0, 1))
                    );
                    rt.verify_invariants().unwrap();
                }
            }

            let with_files = || {
                let (mut rt, pid) = start();
                let full = &mut AllocBudget::unlimited();
                let (r, w) = rt.sys_pipe2(pid, true, full).unwrap();
                let set = rt.open_epoll(pid, full).unwrap();
                rt.epoll_add(pid, set, r, POLLIN, full).unwrap();
                assert_eq!(rt.pipe_write(pid, w, b"x"), Ok(1));
                let (file, _) = rt.open_regular_file(pid, full).unwrap();
                let owner = rt.lock_file(pid, file, (true, true), full).unwrap();
                for fd in 4..8 {
                    assert_eq!(rt.dup_fd(pid, file, full), Ok(fd));
                }
                (rt, pid, owner)
            };
            let (mut control, pid, _) = with_files();
            let mut costs = AllocBudget::unlimited();
            let expected = control.sys_fork(pid, &mut costs).unwrap();
            assert!(costs.allocations > 0);
            for nth in 1..=costs.allocations {
                for mut short in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
                    let (mut rt, pid, owner) = with_files();
                    let slots = rt.fds.clone();
                    let files = rt.ofds.clone();
                    assert_eq!(rt.sys_fork(pid, &mut short), Err(GraftError::OutOfMemory));
                    assert_eq!(rt.process(expected), Err(GraftError::InvalidProcess));
                    assert_eq!(rt.fds.as_slice(), slots.as_slice());
                    assert_eq!(rt.ofds.as_slice(), files.as_slice());
                    rt.verify_invariants().unwrap();
                    let full = &mut AllocBudget::unlimited();
                    assert_eq!(rt.sys_fork(pid, full), Ok(expected));
                    assert_eq!(rt.sys_exit(pid, 0), Ok(1));
                    assert!(rt.holds_lock(owner));
                    assert_eq!(
                        rt.epoll_wait(expected, 2, full).unwrap().as_slice(),
                        [(0, POLLIN)]
                    );
                    let mut byte = [0];
                    assert_eq!(rt.pipe_read(expected, 0, &mut byte), Ok(1));
                    assert_eq!(byte, *b"x");
                    rt.sys_exec(expected, 2).unwrap();
                    assert_eq!(
                        rt.pipe_read(expected, 0, &mut byte),
                        Err(GraftError::Errno(EBADF))
                    );
                    assert!(rt.pipes.is_empty() && rt.holds_lock(owner));
                    assert_eq!(rt.sys_exit(expected, 0), Ok(0));
                    assert!(!rt.holds_lock(owner));
                    rt.verify_invariants().unwrap();
                }
            }
        }
    }

    #[test]
    fn fos_6nzp_a_stale_generation_and_wrong_counts_are_detected() {
        use crate::graft_tier0::{GraftTier0Runtime, ProcessPersona};

        let mut rt = GraftTier0Runtime::new();
        let full = &mut AllocBudget::unlimited();
        let pid = rt
            .spawn_process(0, TargetIsa::X86_64, ProcessPersona::PureLinux, 1, full)
            .unwrap();
        rt.sys_pipe2(pid, false, full).unwrap();
        rt.verify_invariants().unwrap();
        rt.fds.get_mut(0).unwrap().ofd_gen += 1;
        assert!(rt.verify_invariants().is_err());
        rt.fds.get_mut(0).unwrap().ofd_gen -= 1;
        rt.ofds.get_mut(0).unwrap().ref_count += 1;
        assert!(rt.verify_invariants().is_err());
        rt.ofds.get_mut(0).unwrap().ref_count -= 1;
        rt.pipes.get_mut(0).unwrap().writers_open = 0;
        assert!(rt.verify_invariants().is_err());
        rt.pipes.get_mut(0).unwrap().writers_open = 1;
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn fos_8sgz_short_pipe_writes_and_the_edge_for_room() {
        use crate::graft_tier0::linux_abi::common::epoll_flag::EPOLLET;
        use crate::graft_tier0::{EPIPE, GraftError, GraftTier0Runtime, POLLOUT, ProcessPersona};

        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut rt = GraftTier0Runtime::new();
            let full = &mut AllocBudget::unlimited();
            let pid = rt
                .spawn_process(0, isa, ProcessPersona::PureLinux, 1, full)
                .unwrap();
            let (r, w) = rt.sys_pipe2(pid, false, full).unwrap();
            let set = rt.open_epoll(pid, full).unwrap();
            rt.epoll_add(pid, set, w, POLLOUT | EPOLLET, full).unwrap();
            let events = |rt: &mut GraftTier0Runtime| {
                rt.epoll_wait(pid, set, &mut AllocBudget::unlimited())
                    .unwrap()
            };
            assert_eq!(events(&mut rt).as_slice(), [(w, POLLOUT)]);
            assert_eq!(rt.pipe_read(pid, r, &mut []), Ok(0));
            assert_eq!(rt.pipe_write(pid, w, &[1; 8190]), Ok(8190));
            let blocked = Err(GraftError::Errno(EAGAIN));
            assert_eq!(rt.pipe_write(pid, w, b"abc"), blocked);
            assert_eq!(rt.pipe_write(pid, w, b"xy"), Ok(2));
            assert_eq!(rt.pipe_write(pid, w, b""), Ok(0));
            assert_eq!(rt.pipe_write(pid, w, b"a"), blocked);
            assert_eq!(rt.pipe_read(pid, r, &mut [0; 4095]), Ok(4095));
            assert!(events(&mut rt).is_empty());
            assert_eq!(rt.pipe_read(pid, r, &mut [0]), Ok(1));
            assert_eq!(events(&mut rt).as_slice(), [(w, POLLOUT)]);
            assert!(events(&mut rt).is_empty());
            assert_eq!(rt.pipe_write(pid, w, &[2; 4096]), Ok(4096));
            let mut buf = [0; 8192];
            assert_eq!(rt.pipe_read(pid, r, &mut buf), Ok(8192));
            assert_eq!(buf[..4094], [1; 4094]);
            assert_eq!(&buf[4094..4096], b"xy");
            assert_eq!(buf[4096..], [2; 4096]);
            rt.sys_close(pid, r).unwrap();
            assert_eq!(rt.pipe_write(pid, w, b""), Ok(0));
            assert_eq!(rt.pipe_write(pid, w, b"a"), Err(GraftError::Errno(EPIPE)));
            rt.sys_exit(pid, 0).unwrap();
            rt.verify_invariants().unwrap();
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_lab_answers_on_files_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::open_files(isa, "/calls", "/files"),
                Calls::fifos(isa, "/files"),
                Calls::flags(isa, "/calls", "/files"),
                Calls::descriptors(isa, "/calls"),
                Calls::files_in_memory(isa),
                Calls::sealed_against_no_memory(-EFAULT),
                Calls::named_in_memory("/named"),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    // The first field is the mount ID. A bind mount and any optional fields
    // come before the separator. A device number or path prefix is ambiguous.
    fn mount_kind(mounts: &str, id: u64) -> Option<&str> {
        let mut rows = mounts.lines().filter(|row| {
            row.split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                == Some(id)
        });
        let row = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        row.split_once(" - ")?.1.split_ascii_whitespace().next()
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_on_files_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa};
            use std::fs;
            use std::os::fd::AsRawFd;
            use std::path::{Path, PathBuf};
            use std::string::String;

            // Identify the open directory before asking about the write.
            // See proc_pid_fdinfo(5) and proc_pid_mountinfo(5).
            fn kind(place: &Path) -> String {
                let dir = fs::File::open(place).unwrap();
                let info = std::format!("/proc/self/fdinfo/{}", dir.as_raw_fd());
                let id = fs::read_to_string(info)
                    .unwrap()
                    .lines()
                    .find_map(|line| line.strip_prefix("mnt_id:"))
                    .expect("the directory's mount")
                    .trim()
                    .parse()
                    .unwrap();
                let mounts = fs::read("/proc/self/mountinfo").unwrap();
                let table = String::from_utf8_lossy(&mounts);
                String::from(mount_kind(&table, id).expect("one mount by this ID"))
            }

            fn check(place: PathBuf) -> String {
                let fs_kind = kind(&place);
                std::eprintln!("checking file calls on {fs_kind}");
                let file = place.join("file");
                let (at, dir) = (file.to_str().unwrap(), place.to_str().unwrap());
                let calls = if fs_kind == "btrfs" {
                    Calls::open_files_on_btrfs(this_isa(), at, dir)
                } else {
                    Calls::open_files(this_isa(), at, dir)
                };
                let wrong = calls.wrong_on_this_linux("file-calls");
                assert!(wrong.is_empty(), "{fs_kind}: {wrong:#?}");
                assert_eq!(fs::read(&file).unwrap(), b"01789567\0\0\0\0\0\0");
                fs::remove_file(&file).unwrap();
                let wrong = Calls::flags(this_isa(), at, dir).wrong_on_this_linux("file-flags");
                assert!(wrong.is_empty(), "{fs_kind}: {wrong:#?}");
                fs::remove_file(&file).unwrap();
                let wrong = Calls::fifos(this_isa(), dir).wrong_on_this_linux("fifos");
                assert!(wrong.is_empty(), "{fs_kind}: {wrong:#?}");
                assert_eq!(kind(&place), fs_kind);
                fs::remove_dir(&place).unwrap();
                fs_kind
            }

            // Keep the original filesystem as well as the Linux reference.
            if check(place_to_work("files", |_| true)) != "tmpfs" {
                let reference = place_to_work("files-ref", |p| kind(p) == "tmpfs");
                assert_eq!(check(reference), "tmpfs");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_on_other_files_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            use crate::graft_tier0::linux_calls::this_isa;

            let isa = this_isa();
            let wrong = Calls::other_files(isa).wrong_on_this_linux("other-files");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::descriptors(isa, "/dev/null");
            let wrong = calls.wrong_on_this_linux("descriptors");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_on_files_in_memory_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa, this_version};
            use std::fs;

            let isa = this_isa();
            // The bits of a mode that let nobody run a file came with 6.3.
            if this_version() < (6, 3) {
                return;
            }
            let wrong = Calls::files_in_memory(isa).wrong_on_this_linux("in-memory");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::uses_a_file_in_memory().wrong_on_this_linux("uses-in-memory");
            assert!(wrong.is_empty(), "{wrong:#?}");
            // 6.12 and 7.0 were asked.
            let refused = if this_version() < (7, 0) {
                -EFAULT
            } else {
                -EPERM
            };
            let calls = Calls::sealed_against_no_memory(refused);
            let wrong = calls.wrong_on_this_linux("sealed-no-memory");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let dir = place_to_work("in-memory", |_| true);
            let calls = Calls::files_in_memory_of_proc(isa, dir.to_str().unwrap());
            let wrong = calls.wrong_on_this_linux("in-memory-of-proc");
            assert!(wrong.is_empty(), "{wrong:#?}");
            // Nothing is left there.
            fs::remove_dir(&dir).unwrap();
            let named = std::format!("/dev/shm/fos-{}", std::process::id());
            let wrong = Calls::named_in_memory(&named).wrong_on_this_linux("named-in-memory");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    /// It is refused by name, never dropped, and `F_GETFL` reports those that last.
    #[test]
    fn fos_gmu0o_3_7_a_flag_that_nothing_honours_is_a_gap() {
        for (isa, direct) in [
            (TargetIsa::X86_64, x86_64::open::O_DIRECT),
            (TargetIsa::Aarch64, aarch64::open::O_DIRECT),
        ] {
            let bits = OpenBits::of(isa);
            let half = O_SYNC & !O_DSYNC;
            for (flags, errno, missing) in [
                (O_RDWR | direct, -EINVAL, direct),
                (bits.directory | direct, -EINVAL, direct),
                (
                    O_RDWR | bits.tmpfile,
                    -EOPNOTSUPP,
                    bits.tmpfile & !bits.directory,
                ),
                (half, -EINVAL, half),
            ] {
                let flags_missing = BadFlags::Missing {
                    errno,
                    flags: missing,
                };
                assert_eq!(Opening::new(isa, flags), Err(flags_missing), "{flags:#o}");
            }
            // What Linux refuses itself is no gap.
            for flags in [
                O_CREAT | bits.directory | direct,
                O_RDWR | O_CREAT | bits.tmpfile | direct,
                bits.tmpfile,
            ] {
                let refused = Err(BadFlags::Refused(-EINVAL));
                assert_eq!(Opening::new(isa, flags), refused, "{flags:#o}");
            }
            let kept = |flags| Opening::new(isa, flags).map(|opening| opening.kept());
            assert_eq!(kept(O_PATH | direct | O_TRUNC), Ok(O_PATH));
            // The lab gives the handle these rights. No call can show them: a path alone is
            // closed to every one that reads or writes.
            let path = Opening::new(isa, O_PATH | O_RDWR).expect("a path alone");
            assert!(!path.reads() && !path.writes());
            let once = O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_NONBLOCK | O_CLOEXEC;
            let lasts = O_WRONLY | O_APPEND | O_SYNC | O_NOATIME | bits.nofollow;
            assert_eq!(kept(once | lasts), Ok(lasts | bits.largefile));
            let calls = Calls::flags_refused_here(isa, "/none");
            let wrong = calls.wrong_in_the_lab(isa);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            // The lab's check of the records notices one that is not there, and one too many.
            let mut other = calls.clone();
            other.gaps.pop();
            assert_eq!(other.wrong_in_the_lab(isa).len(), 1);
            let plain = (0..).find(|row| !calls.gaps.contains(row)).unwrap();
            other.gaps = [&calls.gaps[..], &[plain]].concat();
            assert_eq!(other.wrong_in_the_lab(isa).len(), 1);
        }
    }

    #[test]
    fn fos_pi7oj_openat2_refuses_what_it_does_not_know() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let bits = OpenBits::of(isa);
            let every = O_RDWR | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND | O_NONBLOCK;
            let more = O_SYNC | O_NOATIME | O_CLOEXEC | bits.nofollow | bits.largefile;
            let ways = RESOLVE_NO_XDEV | RESOLVE_BENEATH;
            let known = ways | RESOLVE_CACHED;
            for (how, answer) in [
                ([O_RDONLY, 0, 0], Ok(())),
                ([every | more | bits.direct, 0o7777, ways], Ok(())),
                ([every | more | bits.direct, 0o7777, known], Err(-EAGAIN)),
                ([O_RDWR | O_APPEND, 0, known], Ok(())),
                ([O_RDWR | bits.tmpfile, 0o600, 0], Ok(())),
                ([O_PATH | bits.directory, 0, RESOLVE_IN_ROOT], Ok(())),
                // `O_ASYNC` has no record in the registry yet.
                ([O_RDONLY | 0o20000, 0, 0], Err(-EINVAL)),
                ([O_RDONLY | 1 << 32, 0, 0], Err(-EINVAL)),
                ([O_RDWR | O_CREAT, 0o10000, 0], Err(-EINVAL)),
                ([O_RDWR, 0o600, 0], Err(-EINVAL)),
                ([O_RDWR | bits.directory, 0o600, 0], Err(-EINVAL)),
                ([O_RDONLY, 0, 64], Err(-EINVAL)),
            ] {
                assert_eq!(open_how(isa, how), answer, "{isa:?} {how:x?}");
            }
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_lab_opens_paths_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::paths(isa, "/files"),
                Calls::ways_to_open(isa, "/files"),
                Calls::opens_no_path_without_a_descriptor(isa, [-ENOENT, -EFAULT]),
                Calls::links(isa, "/files"),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
            // Doctrine C12: a file that a zone may make is no way around what it may not read.
            let calls = Calls::opens_without_a_right_to_read("/files");
            let wrong = calls.wrong_in_a_zone(isa, Rights::WRITE);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            // One in memory is none of the zone's files.
            for rights in [Rights::READ, Rights::WRITE] {
                let wrong = Calls::uses_a_file_in_memory().wrong_in_a_zone(isa, rights);
                assert!(wrong.is_empty(), "{isa:?}, {rights:?}: {wrong:#?}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_opens_paths_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa, this_version};
            use std::fs;
            use std::os::unix::fs::{PermissionsExt, symlink};

            // 6.12 and 7.0 were asked.
            let refused = if this_version() < (7, 0) {
                [-ENOENT, -EFAULT]
            } else {
                [-EMFILE; 2]
            };
            let calls = Calls::opens_no_path_without_a_descriptor(this_isa(), refused);
            let wrong = calls.wrong_on_this_linux("no-path");
            assert!(wrong.is_empty(), "{wrong:#?}");

            let dir = place_to_work("paths", |_| true);
            let at = dir.to_str().unwrap();
            let wrong = Calls::paths(this_isa(), at).wrong_on_this_linux("paths");
            assert!(wrong.is_empty(), "{wrong:#?}");
            assert_eq!(fs::read(dir.join("new")).unwrap(), b"");
            let wrong = Calls::ways_to_open(this_isa(), at).wrong_on_this_linux("ways-to-open");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::trees(this_isa(), at).wrong_on_this_linux("trees");
            assert!(wrong.is_empty(), "{wrong:#?}");

            fs::write(dir.join("one"), b"1").unwrap();
            // The program may have to run as another user than this test.
            fs::set_permissions(dir.join("one"), PermissionsExt::from_mode(0o666)).unwrap();
            let links = [("to-one", "one"), ("to-dir", "."), ("to-none", "none")];
            for (link, target) in links {
                symlink(target, dir.join(link)).unwrap();
            }
            let wrong = Calls::links(this_isa(), at).wrong_on_this_linux("links");
            assert!(wrong.is_empty(), "{wrong:#?}");
            assert_eq!(fs::read(dir.join("one")).unwrap(), b"0123");
            for name in ["new", "one", "to-one", "to-dir", "to-none"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            fs::remove_dir(&dir).unwrap();
        }
    }

    /// Each of these tests looks for its place with a program of the same name, and tests run side
    /// by side. This one naps, so that all eight are there at once.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_runs_programs_of_one_name_side_by_side() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use std::thread;

            let starts = [(); 8].map(|()| {
                thread::spawn(|| Calls::time_and_identity().wrong_on_this_linux("side-by-side"))
            });
            for start in starts {
                let wrong = start.join().expect("the program starts");
                assert!(wrong.is_empty(), "{wrong:#?}");
            }
        }
    }

    /// Each set of the flags that decide an `open`, on each kind of target and
    /// with each permission, is decided as this Linux does it: the same errno or
    /// none, and the same files afterwards.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_decides_each_open_the_same() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use super::super::linux_abi::common::errno::{EACCES, EROFS};
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa};
            use std::fs::{self, OpenOptions};
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
            use std::{format, vec::Vec};

            let isa = this_isa();
            let bits = OpenBits::of(isa);
            let sets = [
                O_CREAT,
                O_EXCL,
                O_TRUNC,
                bits.directory,
                bits.nofollow,
                O_PATH,
            ];
            // The last flag is `O_PATH`. musl counts it as part of the access mode, and std then leaves
            // it out of the call.
            let kinds = if cfg!(target_env = "musl") { 32 } else { 64 };
            let dir = place_to_work("opens", |_| true);
            let mode = |name: &str, mode| {
                fs::set_permissions(dir.join(name), PermissionsExt::from_mode(mode)).unwrap();
            };
            for name in ["dir", "closed"] {
                fs::create_dir(dir.join(name)).unwrap();
            }
            fs::write(dir.join("closed/file"), b"abcdef").unwrap();
            for name in ["file", "dir", "none"] {
                symlink(name, dir.join(format!("to-{name}"))).unwrap();
            }
            mode("closed", 0o500);
            // No mode stops a process with privilege.
            let root = fs::metadata("/proc/self").unwrap().uid() == 0;
            let may = |yes: bool| if yes || root { Ok(()) } else { Err(-EACCES) };

            let mut targets = Vec::new();
            for bits in [0, 0o400, 0o200, 0o600] {
                targets.extend([("file", bits), ("dir", bits), ("file/", bits)]);
            }
            for name in ["none", "none/", "to-file", "to-dir", "to-none", "to-dir/"] {
                targets.push((name, 0o600));
            }
            targets.extend([
                ("closed/file", 0o600),
                ("closed/none", 0),
                ("closed/none/", 0),
            ]);
            let (mut asked, mut opened) = (0, 0);
            for (name, bits) in targets {
                for (access, chosen) in (0..3).flat_map(|a| (0..kinds).map(move |set| (a, set))) {
                    fs::write(dir.join("file"), b"abcdef").unwrap();
                    mode(
                        "file",
                        if name.starts_with("file") {
                            bits
                        } else {
                            0o600
                        },
                    );
                    mode("dir", if name == "dir" { bits | 0o100 } else { 0o700 });
                    let set = sets.iter().enumerate();
                    let set = set.filter(|(i, _)| chosen >> i & 1 != 0);
                    let flags = set.fold(access, |all, (_, flag)| all | flag);

                    let decided = Opening::new(isa, flags).map_err(|bad| match bad {
                        BadFlags::Refused(errno) | BadFlags::Missing { errno, .. } => errno,
                    });
                    let decided = decided.and_then(|opening| opening.at(name.as_bytes()));
                    let decided = decided.and_then(|opening| {
                        let opening = opening.ends_in(false)?;
                        let place = name.trim_end_matches('/');
                        let (reads, writes) = (may(bits & 0o400 != 0), may(bits & 0o200 != 0));
                        let named = place.strip_prefix("to-");
                        opening.step(match named.unwrap_or(place) {
                            _ if named.is_some() && !opening.follows() => Found::Link,
                            "none" => Found::Nothing(Ok(())),
                            "closed/none" => Found::Nothing(may(false)),
                            "dir" => Found::Dir(reads),
                            _ => Found::File { reads, writes },
                        })
                    });

                    let mut options = OpenOptions::new();
                    options.read(access != O_WRONLY).write(access != O_RDONLY);
                    options.mode(0o600).custom_flags(flags as i32);
                    let done = options.open(dir.join(name));
                    let errno = |error: std::io::Error| -i64::from(error.raw_os_error().unwrap());
                    let about = format!("{name} {bits:o} flags {flags:#o}: {decided:?}");
                    assert_eq!(
                        done.map(drop).map_err(errno).err(),
                        decided.err(),
                        "{about}"
                    );
                    mode("file", 0o600);
                    let new = ["none", "closed/none"].map(|name| dir.join(name));
                    for new in new.iter().filter(|new| new.exists()) {
                        assert_eq!(decided, Ok(Step::Create), "{about}");
                        assert_eq!(fs::read(new).unwrap(), b"");
                        fs::remove_file(new).unwrap();
                        opened += 1;
                    }
                    let place = dir.join(if name == "closed/file" { name } else { "file" });
                    let emptied = fs::read(&place).unwrap().is_empty();
                    assert_eq!(emptied, decided == Ok(Step::Empty), "{about}");
                    fs::write(&place, b"abcdef").unwrap();
                    opened += usize::from(emptied);
                    asked += 1;
                }
            }
            assert_eq!(asked, 21 * 3 * kinds);
            // Counted by hand from the flags: 51 emptied and 30 created without privilege, 99 and 54
            // with it.
            assert_eq!(opened, if root { 153 } else { 81 }, "files changed");
            // A file system that cannot change says so before anything about modes.
            let fixed = Found::File {
                reads: Err(-EACCES),
                writes: Err(-EROFS),
            };
            let opening = Opening::new(isa, O_RDWR).unwrap();
            assert_eq!(opening.step(fixed), Err(-EROFS));

            mode("closed", 0o700);
            mode("dir", 0o700);
            for name in ["file", "closed/file", "to-file", "to-dir", "to-none"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            for name in ["dir", "closed", ""] {
                fs::remove_dir(dir.join(name)).unwrap();
            }
        }
    }

    /// Every answer, and every byte the calls leave in memory, can fail the check.
    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_files() {
        let mounts = "12 1 0:5 / /tmp rw shared:9 - tmpfs tmpfs rw\n\
                      123 1 0:5 /dir /tmp/other rw - btrfs /dev/sda rw\n";
        assert_eq!(mount_kind(mounts, 12), Some("tmpfs"));
        assert_eq!(mount_kind(mounts, 123), Some("btrfs"));
        assert_eq!(mount_kind(mounts, 1), None);
        assert_eq!(mount_kind("12 1 0:5 / /tmp rw tmpfs", 12), None);
        assert_eq!(mount_kind("12 rw - tmpfs\n12 rw - btrfs", 12), None);
        Calls::open_files_on_btrfs(TargetIsa::X86_64, "/calls", "/files")
            .assert_each_mistake_shows(0);
        Calls::open_files(TargetIsa::X86_64, "/calls", "/files").assert_each_mistake_shows(0);
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            Calls::fifos(isa, "/files").assert_each_mistake_shows(0);
        }
        Calls::files_in_memory(TargetIsa::Aarch64).assert_each_mistake_shows(0);
        Calls::uses_a_file_in_memory().assert_each_mistake_shows(0);
        Calls::files_in_memory_of_proc(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::sealed_against_no_memory(-EPERM).assert_each_mistake_shows(0);
        Calls::named_in_memory("/named").assert_each_mistake_shows(0);
        Calls::other_files(TargetIsa::X86_64).assert_each_mistake_shows(0);
        Calls::flags(TargetIsa::X86_64, "/calls", "/files").assert_each_mistake_shows(0);
        Calls::paths(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::ways_to_open(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::opens_no_path_without_a_descriptor(TargetIsa::X86_64, [-ENOENT, -EFAULT])
            .assert_each_mistake_shows(0);
        Calls::links(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::trees(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::descriptors(TargetIsa::X86_64, "/calls").assert_each_mistake_shows(0);
    }
}
