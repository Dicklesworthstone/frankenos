//! The Linux calls that say what a file is and the ones that set its times, decided
//! once for every embedding (`fos-k2d41`, plan §14.2). They find the file as the calls
//! on names do. What it is belongs to the embedding, which supplies [`Stats`].
//!
//! The answers and their order were asked of a running Linux. The questions are in
//! `linux_calls.rs`.

use super::calls::WALL_CLOCK_START;
use super::linux_abi::{
    self, Syscall,
    common::{
        access_mode::W_OK,
        at::{AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW},
        at_statx::{AT_STATX_DONT_SYNC, AT_STATX_FORCE_SYNC},
        dirfd::AT_FDCWD,
        errno::{EACCES, EBADF, EINVAL, EPERM, EROFS},
        st_flag::ST_VALID,
        stat::{STAT_BLKSIZE, STAT_BLOCKS, STAT_CTIME, STAT_CTIME_NSEC, STAT_DEV, STAT_INO},
        statfs::{
            STATFS_BAVAIL, STATFS_BFREE, STATFS_BLOCKS, STATFS_BSIZE, STATFS_BYTES, STATFS_FFREE,
            STATFS_FILES, STATFS_FLAGS, STATFS_FRSIZE, STATFS_NAMELEN, STATFS_TYPE,
        },
        statx::{STATX_BASIC_STATS, STATX_BTIME, STATX_MNT_ID, STATX_RESERVED},
        stx::{
            STX_ATIME, STX_ATIME_NSEC, STX_BLKSIZE, STX_BLOCKS, STX_BTIME, STX_BTIME_NSEC,
            STX_BYTES, STX_CTIME, STX_CTIME_NSEC, STX_DEV_MINOR, STX_GID, STX_INO, STX_MASK,
            STX_MNT_ID, STX_MODE, STX_MTIME, STX_MTIME_NSEC, STX_NLINK, STX_RDEV_MAJOR,
            STX_RDEV_MINOR, STX_SIZE, STX_UID,
        },
        utime::{UTIME_NOW, UTIME_OMIT},
    },
};
use super::name_calls::{Done, Given, LONGEST_NAME, Names, There, found, low};
use crate::elf_loader::TargetIsa;
pub use crate::vfs::{FileTimes, Moment};

/// The nanoseconds and the microseconds of a second.
const NANOS: u64 = 1_000_000_000;
const MICROS: u64 = 1_000_000;

/// The date `now` nanoseconds after the machine started, as `clock_gettime` tells it.
pub const fn date_at(now: u64) -> Moment {
    let date = WALL_CLOCK_START.saturating_add(now);
    Moment {
        seconds: (date / NANOS) as i64,
        nanos: (date % NANOS) as u32,
    }
}

/// What a file is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct About {
    /// The file system that it is in. The number is the minor one of a device whose
    /// major number is 0, which every file system without a disk of its own has.
    pub device: u8,
    /// Its number there, which no other file has.
    pub file: u64,
    /// The kind of file and its permissions.
    pub mode: u16,
    pub links: u32,
    pub uid: u32,
    pub gid: u32,
    /// The major number, of up to 12 bits, and the minor one, of up to 20, of the device
    /// that a device file stands for.
    pub special: (u32, u32),
    pub size: u64,
    /// How many units of 512 bytes it takes up.
    pub sectors: u64,
    /// How many bytes are best read or written at once.
    pub block: u32,
    pub times: FileTimes,
    /// When it was made, if anybody knows.
    pub born: Option<Moment>,
    pub mount: u64,
}

/// The files that the process can reach, and what there is to know about them.
pub trait Stats: Names {
    fn about(&mut self, node: &Self::Node) -> Result<About, i64>;

    /// What time it is, as `clock_gettime` tells it.
    fn date(&mut self) -> Result<Moment, Self::Stop>;

    /// Set when the file was read and modified last, where a moment is given, and that
    /// it changed at `date`. The process may do that.
    fn set_times(
        &mut self,
        node: &Self::Node,
        times: [Option<Moment>; 2],
        date: Moment,
    ) -> Result<(), i64>;

    /// What the file system of that file holds.
    fn holds(&mut self, node: &Self::Node) -> Result<Holds, i64>;
}

/// What a file system holds and has room for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Holds {
    /// The number by which `statfs(2)` names this kind of file system.
    pub kind: u64,
    /// How many bytes one of its blocks has.
    pub block: u64,
    pub blocks: u64,
    pub free: u64,
    /// The free ones that a user without privilege may take.
    pub available: u64,
    pub files: u64,
    pub free_files: u64,
    /// How it is mounted: bits of `st_flag`, without `ST_VALID`.
    pub mounted: u64,
}

/// What `call` returns to the program, or `None` if it is not of this group. A
/// descriptor, a mask and all flags are the low 32 bits of their arguments.
pub fn answer<S: Stats>(
    stats: &mut S,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, S::Stop> {
    let first = |va: u64| (AT_FDCWD as u32, va);
    let from = (args[0] as u32, args[1]);
    let done = match call {
        Syscall::Stat => stat(stats, first(args[0]), args[1], 0)?,
        Syscall::Lstat => stat(stats, first(args[0]), args[1], AT_SYMLINK_NOFOLLOW)?,
        Syscall::Newfstatat => stat(stats, from, args[2], low(args[3]))?,
        // No descriptor, and here not the working directory either.
        Syscall::Fstat if from.0 as i32 == AT_FDCWD => Err(-EBADF),
        Syscall::Fstat => {
            let there = stats.look_at(from.0);
            tell(stats, there, args[1])?
        }
        Syscall::Statx => statx(stats, from, low(args[2]), low(args[3]), args[4])?,
        Syscall::Utimensat => utimensat(stats, from, args[2], low(args[3]))?,
        Syscall::Futimesat => older(stats, from, args[2], true)?,
        Syscall::Utimes => older(stats, first(args[0]), args[1], true)?,
        Syscall::Utime => older(stats, first(args[0]), args[1], false)?,
        Syscall::Statfs => {
            let there = found(stats, first(args[0]), 0)?;
            tell_what_holds(stats, there, args[1])?
        }
        Syscall::Fstatfs if from.0 as i32 == AT_FDCWD => Err(-EBADF),
        Syscall::Fstatfs => {
            let there = stats.look_at(from.0);
            tell_what_holds(stats, there, args[1])?
        }
        _ => return Ok(None),
    };
    Ok(Some(done.map_or_else(|errno| errno, |()| 0)))
}

/// Write `struct statfs` of the file system where the file was found to `to`.
#[inline(never)]
fn tell_what_holds<S: Stats>(
    stats: &mut S,
    there: Result<There<S::Node>, i64>,
    to: u64,
) -> Result<Done, S::Stop> {
    match there.and_then(|there| stats.holds(&there.node)) {
        Ok(holds) => stats.write(to, &statfs_bytes(&holds)),
        Err(errno) => Ok(Err(errno)),
    }
}

/// `struct statfs`, which is the same on both ISAs. No file system here has a number of
/// its own (`f_fsid`).
fn statfs_bytes(holds: &Holds) -> [u8; STATFS_BYTES] {
    let mut bytes = [0; STATFS_BYTES];
    for (at, word) in [
        (STATFS_TYPE, holds.kind),
        (STATFS_BSIZE, holds.block),
        (STATFS_BLOCKS, holds.blocks),
        (STATFS_BFREE, holds.free),
        (STATFS_BAVAIL, holds.available),
        (STATFS_FILES, holds.files),
        (STATFS_FFREE, holds.free_files),
        (STATFS_NAMELEN, u64::from(LONGEST_NAME)),
        (STATFS_FRSIZE, holds.block),
        (STATFS_FLAGS, holds.mounted | ST_VALID),
    ] {
        if let Some(room) = bytes.get_mut(at..at + 8) {
            room.copy_from_slice(&word.to_le_bytes());
        }
    }
    bytes
}

#[inline(never)]
fn stat<S: Stats>(stats: &mut S, given: Given, to: u64, flags: u64) -> Result<Done, S::Stop> {
    let there = sought(stats, given, flags, 0)?;
    tell(stats, there, to)
}

/// The file that a call asks about. How it is to be brought up to date first makes no
/// difference: nothing here is ever out of date. With `AT_EMPTY_PATH`, and no flag beside
/// it but these, a path may be missing altogether.
fn sought<S: Stats>(
    stats: &mut S,
    (fd, va): Given,
    flags: u64,
    beside: u64,
) -> Result<Result<There<S::Node>, i64>, S::Stop> {
    const KNOWN: u64 = AT_SYMLINK_NOFOLLOW
        | AT_NO_AUTOMOUNT
        | AT_EMPTY_PATH
        | AT_STATX_FORCE_SYNC
        | AT_STATX_DONT_SYNC;
    if flags & !KNOWN != 0 {
        return Ok(Err(-EINVAL));
    }
    // That is as good as an empty one, but not for the working directory.
    if va == 0 && flags & !beside == AT_EMPTY_PATH && fd as i32 != AT_FDCWD {
        return Ok(stats.look_at(fd));
    }
    found(stats, (fd, va), flags)
}

/// Write `struct stat` of what was found to `to`.
#[inline(never)]
fn tell<S: Stats>(
    stats: &mut S,
    there: Result<There<S::Node>, i64>,
    to: u64,
) -> Result<Done, S::Stop> {
    match there.and_then(|there| stats.about(&there.node)) {
        Ok(about) => {
            let (bytes, len) = stat_bytes(stats.isa(), &about);
            stats.write(to, &bytes[..len])
        }
        Err(errno) => Ok(Err(errno)),
    }
}

#[inline(never)]
fn statx<S: Stats>(
    stats: &mut S,
    given: Given,
    flags: u64,
    mask: u64,
    to: u64,
) -> Result<Done, S::Stop> {
    const EITHER: u64 = AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC;
    if flags & EITHER == EITHER || mask & STATX_RESERVED != 0 {
        return Ok(Err(-EINVAL));
    }
    let there = sought(stats, given, flags, AT_NO_AUTOMOUNT | EITHER)?;
    match there.and_then(|there| stats.about(&there.node)) {
        Ok(about) => stats.write(to, &statx_bytes(&about, mask)),
        Err(errno) => Ok(Err(errno)),
    }
}

/// The words of `struct stat` that an ISA has in a place of its own.
struct Places {
    mode: usize,
    /// Where the number of links is, and how many bytes it has.
    links: (usize, usize),
    uid: usize,
    gid: usize,
    special: usize,
    size: usize,
    read: (usize, usize),
    modified: (usize, usize),
    /// The length of the structure.
    len: usize,
}

const ON_X86_64: Places = {
    use linux_abi::x86_64::{layout::stat as at, stat::STAT_RDEV};
    Places {
        mode: at::ST_MODE_OFFSET,
        links: (at::ST_NLINK_OFFSET, 8),
        uid: at::ST_UID_OFFSET,
        gid: at::ST_GID_OFFSET,
        special: STAT_RDEV,
        size: at::ST_SIZE_OFFSET,
        read: (at::ST_ATIME_OFFSET, at::ST_ATIME_NSEC_OFFSET),
        modified: (at::ST_MTIME_OFFSET, at::ST_MTIME_NSEC_OFFSET),
        len: at::STRIDE,
    }
};

const ON_AARCH64: Places = {
    use linux_abi::aarch64::{layout::stat as at, stat::STAT_RDEV};
    Places {
        mode: at::ST_MODE_OFFSET,
        links: (at::ST_NLINK_OFFSET, 4),
        uid: at::ST_UID_OFFSET,
        gid: at::ST_GID_OFFSET,
        special: STAT_RDEV,
        size: at::ST_SIZE_OFFSET,
        read: (at::ST_ATIME_OFFSET, at::ST_ATIME_NSEC_OFFSET),
        modified: (at::ST_MTIME_OFFSET, at::ST_MTIME_NSEC_OFFSET),
        len: at::STRIDE,
    }
};

const MOST_STAT_BYTES: usize = if ON_X86_64.len > ON_AARCH64.len {
    ON_X86_64.len
} else {
    ON_AARCH64.len
};

/// `struct stat` of a file, and how many of the bytes a program of that ISA gets.
fn stat_bytes(isa: TargetIsa, about: &About) -> ([u8; MOST_STAT_BYTES], usize) {
    let on = match isa {
        TargetIsa::X86_64 => ON_X86_64,
        TargetIsa::Aarch64 => ON_AARCH64,
    };
    let mut bytes = [0; MOST_STAT_BYTES];
    let mut put = |at: usize, word: &[u8]| {
        if let Some(room) = bytes.get_mut(at..at + word.len()) {
            room.copy_from_slice(word);
        }
    };
    let (major, minor) = about.special;
    let links = u64::from(about.links).to_le_bytes();
    put(STAT_DEV, &u64::from(about.device).to_le_bytes());
    put(STAT_INO, &about.file.to_le_bytes());
    put(on.mode, &u32::from(about.mode).to_le_bytes());
    put(on.links.0, links.get(..on.links.1).unwrap_or_default());
    put(on.uid, &about.uid.to_le_bytes());
    put(on.gid, &about.gid.to_le_bytes());
    // How `makedev(3)` makes one number of the two.
    let special = minor & 0xFF | major << 8 | (minor & !0xFF) << 12;
    put(on.special, &u64::from(special).to_le_bytes());
    put(on.size, &about.size.to_le_bytes());
    put(STAT_BLKSIZE, &about.block.to_le_bytes());
    put(STAT_BLOCKS, &about.sectors.to_le_bytes());
    let FileTimes {
        read,
        modified,
        changed,
    } = about.times;
    for ((seconds, nanos), time) in [
        (on.read, read),
        (on.modified, modified),
        ((STAT_CTIME, STAT_CTIME_NSEC), changed),
    ] {
        put(seconds, &time.seconds.to_le_bytes());
        put(nanos, &u64::from(time.nanos).to_le_bytes());
    }
    (bytes, on.len)
}

/// `struct statx` of a file. The mask in it names what every `struct stat` has and the
/// mount, which Linux 6.12 gives even when it is not asked for, and the time of birth if
/// it is known and `asked` for.
fn statx_bytes(about: &About, asked: u64) -> [u8; STX_BYTES] {
    let mut bytes = [0; STX_BYTES];
    let mut put = |at: usize, word: &[u8]| {
        if let Some(room) = bytes.get_mut(at..at + word.len()) {
            room.copy_from_slice(word);
        }
    };
    let born = about.born.filter(|_| asked & STATX_BTIME != 0);
    let birth = if born.is_some() { STATX_BTIME } else { 0 };
    let mask = STATX_BASIC_STATS | STATX_MNT_ID | birth;
    let (major, minor) = about.special;
    put(STX_MASK, &(mask as u32).to_le_bytes());
    put(STX_BLKSIZE, &about.block.to_le_bytes());
    put(STX_NLINK, &about.links.to_le_bytes());
    put(STX_UID, &about.uid.to_le_bytes());
    put(STX_GID, &about.gid.to_le_bytes());
    put(STX_MODE, &about.mode.to_le_bytes());
    put(STX_INO, &about.file.to_le_bytes());
    put(STX_SIZE, &about.size.to_le_bytes());
    put(STX_BLOCKS, &about.sectors.to_le_bytes());
    put(STX_RDEV_MAJOR, &major.to_le_bytes());
    put(STX_RDEV_MINOR, &minor.to_le_bytes());
    put(STX_DEV_MINOR, &u32::from(about.device).to_le_bytes());
    put(STX_MNT_ID, &about.mount.to_le_bytes());
    let FileTimes {
        read,
        modified,
        changed,
    } = about.times;
    for (seconds, nanos, time) in [
        (STX_ATIME, STX_ATIME_NSEC, read),
        (STX_MTIME, STX_MTIME_NSEC, modified),
        (STX_CTIME, STX_CTIME_NSEC, changed),
        (STX_BTIME, STX_BTIME_NSEC, born.unwrap_or_default()),
    ] {
        put(seconds, &time.seconds.to_le_bytes());
        put(nanos, &time.nanos.to_le_bytes());
    }
    bytes
}

/// What a program wants one time of a file to be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wish {
    Now,
    /// What it is.
    Leave,
    /// These seconds, and nanoseconds that may be too many.
    At(i64, u64),
}

/// The words of a structure that a program keeps.
fn word(bytes: &[u8], at: usize) -> u64 {
    let word = bytes.get(at..at + 8).and_then(|word| word.try_into().ok());
    u64::from_le_bytes(word.unwrap_or_default())
}

/// The last access and the last modification each have a `struct timespec`.
#[inline(never)]
fn utimensat<S: Stats>(
    stats: &mut S,
    given: Given,
    times: u64,
    flags: u64,
) -> Result<Done, S::Stop> {
    let mut wishes = [Wish::Now; 2];
    if times != 0 {
        let mut bytes = [0; 32];
        if let Err(errno) = stats.read(times, &mut bytes)? {
            return Ok(Err(errno));
        }
        for (wish, at) in wishes.iter_mut().zip([0, 16]) {
            *wish = match word(&bytes, at + 8) {
                UTIME_NOW => Wish::Now,
                UTIME_OMIT => Wish::Leave,
                nanos => Wish::At(word(&bytes, at) as i64, nanos),
            };
        }
        // There is nothing to do, whatever file is meant.
        if wishes == [Wish::Leave; 2] {
            return Ok(Ok(()));
        }
    }
    set(stats, given, wishes, flags)
}

/// The calls before `utimensat`: each time is a `struct timeval`, whose microseconds
/// are looked at before the path, or without `micros` a number of seconds.
#[inline(never)]
fn older<S: Stats>(stats: &mut S, given: Given, times: u64, micros: bool) -> Result<Done, S::Stop> {
    let mut wishes = [Wish::Now; 2];
    if times != 0 {
        let mut bytes = [0; 32];
        let size = if micros { 16 } else { 8 };
        if let Err(errno) = stats.read(times, &mut bytes[..2 * size])? {
            return Ok(Err(errno));
        }
        for (wish, at) in wishes.iter_mut().zip([0, size]) {
            let below = if micros { word(&bytes, at + 8) } else { 0 };
            if below >= MICROS {
                return Ok(Err(-EINVAL));
            }
            *wish = Wish::At(word(&bytes, at) as i64, below * (NANOS / MICROS));
        }
    }
    set(stats, given, wishes, 0)
}

/// Without a path the file is the one that the descriptor has open.
fn set<S: Stats>(
    stats: &mut S,
    (fd, va): Given,
    wishes: [Wish; 2],
    flags: u64,
) -> Result<Done, S::Stop> {
    let there = if va == 0 && fd as i32 != AT_FDCWD {
        if flags != 0 {
            Err(-EINVAL)
        } else if stats.open(fd).is_none() {
            Err(-EBADF)
        } else {
            stats.look_at(fd)
        }
    } else if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        Err(-EINVAL)
    } else {
        found(stats, (fd, va), flags)?
    };
    let date = stats.date()?;
    Ok(there.and_then(|there| {
        let times = allowed(&there, wishes, date)?;
        stats.set_times(&there.node, times, date)
    }))
}

/// The moments that the file gets, if the process may do that.
fn allowed<N>(
    there: &There<N>,
    wishes: [Wish; 2],
    date: Moment,
) -> Result<[Option<Moment>; 2], i64> {
    let mut times = [None; 2];
    for (time, wish) in times.iter_mut().zip(wishes) {
        *time = match wish {
            Wish::Now => Some(date),
            Wish::Leave => None,
            Wish::At(_, nanos) if nanos >= NANOS => return Err(-EINVAL),
            Wish::At(seconds, nanos) => Some(Moment {
                seconds,
                nanos: nanos as u32,
            }),
        };
    }
    if there.is_read_only {
        return Err(-EROFS);
    }
    // Whoever may write the file could have set both to now by doing so.
    let is_as_if_written = wishes == [Wish::Now; 2];
    match there.is_own {
        true => Ok(times),
        false if !is_as_if_written => Err(-EPERM),
        false if there.may & W_OK == 0 => Err(-EACCES),
        false => Ok(times),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graft_tier0::file_calls::Kind;
    use crate::graft_tier0::linux_calls::Calls;

    #[test]
    fn fos_k2d41_the_lab_tells_what_a_file_is_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::stats(isa, "/files"),
                Calls::stats_of_links(isa, "/files"),
                Calls::stats_without_path(isa, "/files"),
                Calls::file_systems(isa, "/files"),
                Calls::times(isa, "/files"),
                Calls::times_to_set(isa, "/files"),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_k2d41_this_linux_tells_what_a_file_is_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa};
            use std::fs;
            use std::os::unix::fs::symlink;
            use std::path::Path;
            use std::time::{Duration, UNIX_EPOCH};

            let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
            let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(str::parse);
            let mut number = || numbers.next().unwrap().unwrap();
            let version: (u32, u32) = (number(), number());
            // In the first and the last second that an ext4 holds, Linux 7.0 drops the
            // nanoseconds and 6.12 keeps them. Where there is room for more, both keep them.
            let nanos = Duration::from_nanos(999_999_999);
            let ends = [
                UNIX_EPOCH - Duration::from_secs(1 << 31) + nanos,
                UNIX_EPOCH + Duration::from_secs(15_032_385_535) + nanos,
            ];
            let keeps_times = |place: &Path| {
                let path = place.join("times");
                let file = fs::File::create_new(&path).unwrap();
                let kept = ends.iter().all(|end| {
                    file.set_modified(*end).unwrap();
                    file.metadata().unwrap().modified().unwrap() == *end
                });
                fs::remove_file(&path).unwrap();
                kept
            };
            let dir = place_to_work("stats", keeps_times);
            fs::write(dir.join("one"), b"1").unwrap();
            let links = [("to-one", "one"), ("to-dir", "."), ("to-none", "none")];
            for (link, target) in links {
                symlink(target, dir.join(link)).unwrap();
            }
            let (isa, at) = (this_isa(), dir.to_str().unwrap());
            // 6.12 and 7.0 were asked. Before 6.11 a path has to be there.
            let without_path = match version {
                (7.., _) => Some(Calls::stats_with_no_path_as_empty(isa, at)),
                (6, 11..) => Some(Calls::stats_without_path(isa, at)),
                _ => None,
            };
            for (name, calls) in [
                ("stats", Calls::stats(isa, at)),
                ("links", Calls::stats_of_links(isa, at)),
                ("file-systems", Calls::file_systems(isa, at)),
                ("no-disk", Calls::file_systems_of_no_disk(true)),
                ("times", Calls::times(isa, at)),
                (
                    "times-of-a-large-file",
                    Calls::times_of_a_large_file(isa, at),
                ),
                ("times-to-set", Calls::times_to_set(isa, at)),
            ]
            .into_iter()
            .chain(without_path.map(|calls| ("without-path", calls)))
            {
                let wrong = calls.wrong_on_this_linux(name);
                assert!(wrong.is_empty(), "{name}: {wrong:#?}");
            }
            for name in ["one", "to-one", "to-dir", "to-none"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            // Nothing else is left there.
            fs::remove_dir(&dir).unwrap();
        }
    }

    /// Every answer, and every byte that is known before, can fail the check.
    #[test]
    fn fos_k2d41_the_check_notices_each_wrong_answer_on_files() {
        for calls in [
            Calls::stats(TargetIsa::X86_64, "/files"),
            Calls::stats_of_links(TargetIsa::Aarch64, "/files"),
            Calls::stats_without_path(TargetIsa::X86_64, "/files"),
            Calls::stats_with_no_path_as_empty(TargetIsa::Aarch64, "/files"),
            Calls::file_systems(TargetIsa::X86_64, "/files"),
            Calls::file_systems(TargetIsa::Aarch64, "/files"),
            Calls::file_systems_of_no_disk(true),
            Calls::times(TargetIsa::Aarch64, "/files"),
            Calls::times_of_a_large_file(TargetIsa::X86_64, "/files"),
            Calls::times_to_set(TargetIsa::X86_64, "/files"),
        ] {
            calls.assert_each_mistake_shows(0);
        }
    }

    /// Asked of Linux 6.12.123 with files of root and a user without privilege, on an
    /// ext4 that could be written and on one that could not.
    #[test]
    fn fos_k2d41_who_may_set_the_times_of_a_file() {
        use Wish::{At, Leave, Now};
        let date = date_at(5);
        let set = At(-7, 8);
        let bad = At(0, NANOS);
        let moment = Moment {
            seconds: -7,
            nanos: 8,
        };
        let writes = W_OK;
        for (is_own, may, is_read_only, wishes, want) in [
            (true, 0, false, [set, Now], Ok([Some(moment), Some(date)])),
            (true, 0, false, [Leave, set], Ok([None, Some(moment)])),
            (false, writes, false, [Now, Now], Ok([Some(date); 2])),
            (false, writes, false, [set, set], Err(-EPERM)),
            (false, writes, false, [Now, Leave], Err(-EPERM)),
            (false, !writes, false, [Now, Now], Err(-EACCES)),
            (false, !writes, false, [set, set], Err(-EPERM)),
            (true, writes, true, [Now, Now], Err(-EROFS)),
            (false, !writes, true, [Now, Now], Err(-EROFS)),
            (false, !writes, true, [set, Leave], Err(-EROFS)),
            (false, !writes, true, [bad, Leave], Err(-EINVAL)),
            (false, !writes, false, [Now, bad], Err(-EINVAL)),
        ] {
            let there = There {
                node: (),
                kind: Kind::File,
                may,
                is_read_only,
                is_own,
            };
            assert_eq!(allowed(&there, wishes, date), want, "{there:?} {wishes:?}");
        }
    }

    /// The fields that no shared row can know, as file systems differ in them.
    #[test]
    fn fos_k2d41_both_structures_say_the_same_of_a_device() {
        let moment = |seconds| Moment { seconds, nanos: 9 };
        let about = About {
            device: 3,
            file: 0x1_0000_0002,
            mode: 0o20_666,
            links: 1,
            uid: 4,
            gid: 5,
            special: (1, 8),
            size: 0x2_0000_0006,
            sectors: 24,
            block: 1024,
            times: FileTimes {
                read: moment(-1),
                modified: moment(1 << 33),
                changed: moment(3),
            },
            born: Some(moment(2)),
            mount: 7,
        };
        // Written out here, and not taken from the tables that the code uses.
        for (special, long, isa) in [(40, 144, TargetIsa::X86_64), (32, 128, TargetIsa::Aarch64)] {
            let (bytes, len) = stat_bytes(isa, &about);
            assert_eq!(len, long);
            for (at, want) in [
                (0, 3),
                (8, 0x1_0000_0002),
                (special, 0x108),
                (48, 0x2_0000_0006),
                (56, 1024),
                (64, 24),
                (72, u64::MAX),
                (80, 9),
                (88, 1 << 33),
                (96, 9),
                (104, 3),
                (112, 9),
            ] {
                assert_eq!(word(&bytes, at), want, "{isa:?}: {at}");
            }
        }
        let known = STATX_BASIC_STATS | STATX_MNT_ID;
        for (asked, mask, born) in [(0, known, 0), (STATX_BTIME, known | STATX_BTIME, 2)] {
            let bytes = statx_bytes(&about, asked);
            for (at, want) in [
                (0, 1024 << 32 | mask),
                (32, 0x1_0000_0002),
                (40, 0x2_0000_0006),
                (48, 24),
                (64, u64::MAX),
                (80, born),
                (96, 3),
                (112, 1 << 33),
                (128, 8 << 32 | 1),
                (136, 3 << 32),
                (144, 7),
            ] {
                assert_eq!(word(&bytes, at), want, "{asked:#x}: {at}");
            }
        }
        // What Linux 6.12 said of device files that were made with these numbers.
        for (special, number) in [
            ((0, 0), 0),
            ((1, 3), 0x103),
            ((255, 256), 0x10_FF00),
            ((256, 255), 0x1_00FF),
            ((300, 70_000), 0x1111_2C70),
            ((4_095, 1_048_575), 0xFFFF_FFFF),
        ] {
            let about = About { special, ..about };
            for (at, isa) in [(40, TargetIsa::X86_64), (32, TargetIsa::Aarch64)] {
                assert_eq!(word(&stat_bytes(isa, &about).0, at), number, "{special:?}");
            }
            let (major, minor): (u64, u64) = (special.0.into(), special.1.into());
            let both = word(&statx_bytes(&about, 0), 128);
            assert_eq!(both, minor << 32 | major, "{special:?}");
        }
    }
}
