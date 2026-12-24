//! The Linux calls on names in directories, decided once for every embedding
//! (`fos-gmu0o.3.7`, plan §14.2). Which directories there are, and what is in them,
//! belongs to the embedding, which supplies [`Names`]. What a call refuses, and in
//! which order, is decided here and nowhere else.
//!
//! The order was asked of a running Linux. The questions and the answers are in
//! `linux_calls.rs`.

use super::file_calls::{Files, Kind};
use super::linux_abi::{
    Syscall,
    common::{
        access_mode::{R_OK, W_OK, X_OK},
        at::{AT_EMPTY_PATH, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW},
        at_access::AT_EACCESS,
        dirfd::AT_FDCWD,
        errno::{
            EACCES, EBADF, EBUSY, EEXIST, EINVAL, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY, EPERM, EROFS,
            EXDEV,
        },
        rename_flag::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT},
    },
};
pub use fos_nucleus_collections::FallibleVec;

/// The bits of a mode that the umask may take away (`umask(2)`).
const PERMISSIONS: u16 = 0o777;
/// The bits of its mode that a new directory gets from the call: the permissions and
/// the sticky bit (`mkdir(2)`).
const OF_A_DIRECTORY: u16 = PERMISSIONS | 0o1000;
/// The bits of a mode that `chmod(2)` sets.
const OF_A_FILE: u16 = 0o7777;

/// What has a name in a directory. A symbolic link counts as itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Two names in one file system that have the same number are of one file.
    pub file: u64,
    pub is_dir: bool,
    /// Whether the mode of a directory lets the user change what is in it.
    pub writes: bool,
}

/// The file system that a directory is in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSystem {
    pub id: u32,
    pub is_read_only: bool,
}

/// What a path leads to, as far as `access`, `chmod` and `truncate` have to know it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct There<N> {
    /// Which file it is, for [`Names::set_mode`] and [`Names::cut`].
    pub node: N,
    /// Only what is a regular file and what is a directory matters here.
    pub kind: Kind,
    /// What the mode of the file lets the user do with it, as `access` says it.
    pub may: u64,
    /// Whether the file is one that a read-only file system keeps. A device in it is
    /// not.
    pub is_read_only: bool,
    /// Whether the file belongs to the user, who may change its mode then.
    pub is_own: bool,
}

/// A name and the directory that it is in.
#[derive(Debug)]
pub struct At<'a, D> {
    pub dir: &'a D,
    pub name: &'a [u8],
}

impl<D> Clone for At<'_, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D> Copy for At<'_, D> {}

/// What a call does once nothing is in its way.
#[derive(Debug)]
pub enum Change<'a, D> {
    MakeDir {
        at: At<'a, D>,
        /// What is left of it after the umask.
        mode: u16,
    },
    Remove {
        at: At<'a, D>,
        is_dir: bool,
    },
    Rename {
        from: At<'a, D>,
        to: At<'a, D>,
        is_dir: bool,
        /// Whether what `to` names so far is a directory, if it names anything.
        over: Option<bool>,
    },
}

/// The directories that the process can reach.
pub trait Names: Files {
    /// One of them, for as long as the call lasts.
    type Dir: PartialEq;
    /// Anything that a path or a descriptor leads to, for as long.
    type Node;

    /// The path at `va` without its NUL, or what a program is told about one that it
    /// cannot read or that is longer than this embedding takes.
    fn path(&mut self, va: u64) -> Result<Result<FallibleVec<u8>, i64>, Self::Stop>;

    /// The directory in which `way` ends. It starts at the root if it begins with a
    /// slash, and else at the directory that `fd` names, where an empty one ends too.
    /// The user can look a name up there, and in each directory on the way. One that was
    /// removed while the process has it open or works in it is a directory still, with
    /// nothing in it.
    fn directory(&mut self, fd: u32, way: &[u8]) -> Result<Self::Dir, i64>;

    /// Let the process work in `dir` from now on, whatever becomes of its name.
    fn work_in(&mut self, dir: Self::Dir);

    fn file_system(&mut self, dir: &Self::Dir) -> Result<FileSystem, i64>;

    /// What is at a name, which is neither `.` nor `..` and has no slash. In a directory
    /// that was removed no name can be, which is an error of its own (`ENOENT`).
    fn find(&mut self, at: At<'_, Self::Dir>) -> Result<Option<Entry>, i64>;

    /// Whether `dir` is the directory `above` or somewhere beneath it.
    fn is_beneath(&mut self, dir: &Self::Dir, above: At<'_, Self::Dir>) -> bool;

    /// Whether the mode of `dir` lets the user change what is in it.
    fn may_change(&mut self, dir: &Self::Dir) -> Result<(), i64>;

    /// Whether the policies of the process allow `change`, whatever the modes say.
    fn allows(&mut self, change: &Change<'_, Self::Dir>) -> Result<(), i64>;

    /// Do it. Nothing has changed if this fails. One reason is left for the embedding
    /// to find: a directory that is to go still has something in it (`ENOTEMPTY`).
    fn apply(&mut self, change: &Change<'_, Self::Dir>) -> Result<(), i64>;

    /// What `last` leads to from `dir`: the last name of a path with the slashes after
    /// it, which only a directory may have, or nothing, which leads to `dir` itself. A
    /// symbolic link counts as itself if the call does not follow it (`follows`) and no
    /// slash comes after it.
    fn look(
        &mut self,
        dir: &Self::Dir,
        last: &[u8],
        follows: bool,
    ) -> Result<There<Self::Node>, i64>;

    /// What `fd` has open, also if that was opened with `O_PATH`, or the working
    /// directory.
    fn look_at(&mut self, fd: u32) -> Result<There<Self::Node>, i64>;

    /// Give a file, which is the user's own, another mode.
    fn set_mode(&mut self, node: &Self::Node, mode: u16) -> Result<(), i64>;

    /// Give a regular file, which the user may write, another size. The policies of the
    /// process may still refuse that.
    fn cut(&mut self, node: &Self::Node, size: u64) -> Result<(), i64>;

    /// What the symbolic link `node` leads to, as it is written in it, or `None` for
    /// anything else.
    fn link(&mut self, node: &Self::Node) -> Result<Option<FallibleVec<u8>>, i64>;

    /// The permissions that a new file of the process does not get.
    fn umask(&mut self) -> &mut u16;

    /// Write down that the program asked `renameat2` for `flags`, which Linux knows
    /// and nothing here honours. The answer is what the program is told.
    fn refuse_rename(&mut self, flags: u64) -> i64;
}

/// Where the path of a call starts and where it is in the memory of the program.
pub(super) type Given = (u32, u64);

/// What `call` returns to the program, or `None` if it is not of this group. A
/// descriptor, a mode and all flags are the low 32 bits of their arguments.
pub fn answer<N: Names>(
    names: &mut N,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, N::Stop> {
    let first = |va: u64| (AT_FDCWD as u32, va);
    let (from, to) = ((args[0] as u32, args[1]), (args[2] as u32, args[3]));
    let done = match call {
        Syscall::Mkdir => make_dir(names, first(args[0]), args[1])?,
        Syscall::Mkdirat => make_dir(names, from, args[2])?,
        Syscall::Rmdir => remove(names, first(args[0]), true)?,
        Syscall::Unlink => remove(names, first(args[0]), false)?,
        Syscall::Unlinkat => match low(args[2]) {
            0 => remove(names, from, false)?,
            AT_REMOVEDIR => remove(names, from, true)?,
            _ => Err(-EINVAL),
        },
        Syscall::Rename => rename(names, first(args[0]), first(args[1]), 0)?,
        Syscall::Renameat => rename(names, from, to, 0)?,
        Syscall::Renameat2 => rename(names, from, to, low(args[4]))?,
        Syscall::Access => access(names, first(args[0]), low(args[1]), 0)?,
        Syscall::Faccessat => access(names, from, low(args[2]), 0)?,
        Syscall::Faccessat2 => access(names, from, low(args[2]), low(args[3]))?,
        Syscall::Chmod => change_mode(names, first(args[0]), args[1])?,
        // The call itself takes no flags. A C library refuses them, or does without.
        Syscall::Fchmodat => change_mode(names, from, args[2])?,
        Syscall::Fchmod if names.open(from.0).is_none() => Err(-EBADF),
        Syscall::Fchmod => change_mode_at(names, from.0, &[], args[1]),
        Syscall::Chdir => change_directory(names, args[0])?,
        // No descriptor, and here not the working directory either.
        Syscall::Fchdir if from.0 as i32 == AT_FDCWD => Err(-EBADF),
        Syscall::Fchdir => names.directory(from.0, &[]).map(|dir| names.work_in(dir)),
        Syscall::Truncate => truncate(names, args[0], args[1] as i64)?,
        Syscall::Readlink => {
            return read_link(names, first(args[0]), (args[1], args[2])).map(Some);
        }
        Syscall::Readlinkat => return read_link(names, from, (args[2], args[3])).map(Some),
        Syscall::Umask => {
            let mask = args[0] as u16 & PERMISSIONS;
            return Ok(Some(core::mem::replace(names.umask(), mask).into()));
        }
        _ => return Ok(None),
    };
    Ok(Some(done.map_or_else(|errno| errno, |()| 0)))
}

pub(super) const fn low(argument: u64) -> u64 {
    argument as u32 as u64
}

/// What a path ends in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Last<'a> {
    /// It has nothing but slashes.
    Root,
    Here,
    Up,
    Name {
        name: &'a [u8],
        /// Whether a slash comes after it, which only a directory may have.
        slash: bool,
    },
}

/// The way to the directory that the last name of `path` is in, and that name.
fn split(path: &[u8]) -> (&[u8], Last<'_>) {
    let is_slash = |byte: &u8| *byte == b'/';
    let Some(end) = path.iter().rposition(|byte| !is_slash(byte)) else {
        return (path, Last::Root);
    };
    let (rest, after) = path.split_at(end + 1);
    let start = rest.iter().rposition(is_slash).map_or(0, |slash| slash + 1);
    let (way, name) = rest.split_at(start);
    let last = match name {
        b"." => Last::Here,
        b".." => Last::Up,
        _ => Last::Name {
            name,
            slash: !after.is_empty(),
        },
    };
    (way, last)
}

/// A path of a call, and the directory that its last name is in.
struct Place<N: Names> {
    path: FallibleVec<u8>,
    dir: N::Dir,
}

impl<N: Names> Place<N> {
    fn of(names: &mut N, (fd, va): Given) -> Result<Result<Self, i64>, N::Stop> {
        let path = match names.path(va)? {
            Ok(path) if path.is_empty() => return Ok(Err(-ENOENT)),
            Ok(path) => path,
            Err(errno) => return Ok(Err(errno)),
        };
        let (way, _) = split(path.as_slice());
        Ok(names.directory(fd, way).map(|dir| Self { path, dir }))
    }

    fn last(&self) -> Last<'_> {
        split(self.path.as_slice()).1
    }

    fn at<'a>(&'a self, name: &'a [u8]) -> At<'a, N::Dir> {
        At {
            dir: &self.dir,
            name,
        }
    }
}

/// What a call did, or a negative errno.
pub(super) type Done = Result<(), i64>;

#[inline(never)]
fn make_dir<N: Names>(names: &mut N, given: Given, mode: u64) -> Result<Done, N::Stop> {
    Ok(match Place::of(names, given)? {
        Ok(place) => make_at(names, &place, mode as u16),
        Err(errno) => Err(errno),
    })
}

fn make_at<N: Names>(names: &mut N, place: &Place<N>, mode: u16) -> Done {
    // Whatever is there already, all else is not asked for.
    let Last::Name { name, .. } = place.last() else {
        return Err(-EEXIST);
    };
    let at = place.at(name);
    if names.find(at)?.is_some() {
        return Err(-EEXIST);
    }
    if names.file_system(at.dir)?.is_read_only {
        return Err(-EROFS);
    }
    let mode = mode & OF_A_DIRECTORY & !*names.umask();
    let change = Change::MakeDir { at, mode };
    names.allows(&change)?;
    names.may_change(at.dir)?;
    names.apply(&change)
}

/// `rmdir` if `is_dir`, and else `unlink`.
#[inline(never)]
fn remove<N: Names>(names: &mut N, given: Given, is_dir: bool) -> Result<Done, N::Stop> {
    Ok(match Place::of(names, given)? {
        Ok(place) => remove_at(names, &place, is_dir),
        Err(errno) => Err(errno),
    })
}

fn remove_at<N: Names>(names: &mut N, place: &Place<N>, is_dir: bool) -> Done {
    let (name, slash) = match place.last() {
        Last::Name { name, slash } => (name, slash),
        _ if !is_dir => return Err(-EISDIR),
        Last::Root => return Err(-EBUSY),
        Last::Here => return Err(-EINVAL),
        Last::Up => return Err(-ENOTEMPTY),
    };
    let at = place.at(name);
    if names.file_system(at.dir)?.is_read_only {
        return Err(-EROFS);
    }
    let there = names.find(at)?.ok_or(-ENOENT)?;
    let other_kind = if there.is_dir { -EISDIR } else { -ENOTDIR };
    // Not even a link to a directory is one here.
    if slash && !is_dir {
        return Err(other_kind);
    }
    let change = Change::Remove { at, is_dir };
    names.allows(&change)?;
    names.may_change(at.dir)?;
    if there.is_dir != is_dir {
        return Err(other_kind);
    }
    names.apply(&change)
}

#[inline(never)]
fn rename<N: Names>(names: &mut N, from: Given, to: Given, flags: u64) -> Result<Done, N::Stop> {
    const MISSING: u64 = RENAME_EXCHANGE | RENAME_WHITEOUT;
    let swaps = flags & RENAME_EXCHANGE != 0;
    if flags & !(RENAME_NOREPLACE | MISSING) != 0 || swaps && flags != RENAME_EXCHANGE {
        return Ok(Err(-EINVAL));
    }
    if flags & MISSING != 0 {
        return Ok(Err(names.refuse_rename(flags)));
    }
    // Nobody looks at the new path before the way of the old one was found.
    let from = match Place::of(names, from)? {
        Ok(from) => from,
        Err(errno) => return Ok(Err(errno)),
    };
    Ok(match Place::of(names, to)? {
        Ok(to) => rename_at(names, &from, &to, flags == RENAME_NOREPLACE),
        Err(errno) => Err(errno),
    })
}

/// With `keeps`, what `to` names already stays.
fn rename_at<N: Names>(names: &mut N, from: &Place<N>, to: &Place<N>, keeps: bool) -> Done {
    let file_system = names.file_system(&from.dir)?;
    if names.file_system(&to.dir)?.id != file_system.id {
        return Err(-EXDEV);
    }
    let Last::Name {
        name: old,
        slash: old_slash,
    } = from.last()
    else {
        return Err(-EBUSY);
    };
    let Last::Name {
        name: new,
        slash: new_slash,
    } = to.last()
    else {
        return Err(if keeps { -EEXIST } else { -EBUSY });
    };
    if file_system.is_read_only {
        return Err(-EROFS);
    }
    let (old, new) = (from.at(old), to.at(new));
    let there = names.find(old)?.ok_or(-ENOENT)?;
    let over = names.find(new)?;
    if keeps && over.is_some() {
        return Err(-EEXIST);
    }
    if !there.is_dir && (old_slash || new_slash) {
        return Err(-ENOTDIR);
    }
    if there.is_dir && names.is_beneath(new.dir, old) {
        return Err(-EINVAL);
    }
    if over.is_some_and(|over| over.is_dir) && names.is_beneath(old.dir, new) {
        return Err(-ENOTEMPTY);
    }
    let change = Change::Rename {
        from: old,
        to: new,
        is_dir: there.is_dir,
        over: over.map(|over| over.is_dir),
    };
    names.allows(&change)?;
    // Two names of one file stay both, and no mode is asked for that.
    if over.is_some_and(|over| over.file == there.file) {
        return Ok(());
    }
    names.may_change(old.dir)?;
    names.may_change(new.dir)?;
    match over {
        Some(over) if there.is_dir && !over.is_dir => return Err(-ENOTDIR),
        Some(over) if over.is_dir && !there.is_dir => return Err(-EISDIR),
        _ => {}
    }
    // The name of the directory above is in the directory itself.
    if there.is_dir && !there.writes && old.dir != new.dir {
        return Err(-EACCES);
    }
    names.apply(&change)
}

/// The file that a call means: at a path, or with `AT_EMPTY_PATH` in its `flags` and an
/// empty one what the descriptor has open. With `AT_SYMLINK_NOFOLLOW` a symbolic link
/// at the end of the path is the file.
#[inline(never)]
pub(super) fn found<N: Names>(
    names: &mut N,
    (fd, va): Given,
    flags: u64,
) -> Result<Result<There<N::Node>, i64>, N::Stop> {
    let path = match names.path(va)? {
        Ok(path) if path.is_empty() && flags & AT_EMPTY_PATH == 0 => return Ok(Err(-ENOENT)),
        Ok(path) => path,
        Err(errno) => return Ok(Err(errno)),
    };
    let follows = flags & AT_SYMLINK_NOFOLLOW == 0;
    Ok(look(names, fd, path.as_slice(), follows))
}

#[inline(never)]
fn access<N: Names>(names: &mut N, given: Given, mode: u64, flags: u64) -> Result<Done, N::Stop> {
    // The effective user, whom `AT_EACCESS` asks for, is the real one here.
    const KNOWN: u64 = AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH;
    if mode & !(R_OK | W_OK | X_OK) != 0 || flags & !KNOWN != 0 {
        return Ok(Err(-EINVAL));
    }
    Ok(match found(names, given, flags)? {
        Ok(there) if mode & W_OK != 0 && there.is_read_only => Err(-EROFS),
        Ok(there) if mode & !there.may != 0 => Err(-EACCES),
        found => found.map(|_| ()),
    })
}

/// What `path` leads to from `fd`, or what `fd` has open if it is empty.
fn look<N: Names>(
    names: &mut N,
    fd: u32,
    path: &[u8],
    follows: bool,
) -> Result<There<N::Node>, i64> {
    if path.is_empty() {
        return names.look_at(fd);
    }
    let (way, _) = split(path);
    let dir = names.directory(fd, way)?;
    names.look(&dir, path.get(way.len()..).unwrap_or_default(), follows)
}

/// As much of what a symbolic link says as there is room for, without a NUL
/// (`readlink(2)`). The room is an `int`, which is looked at before all else.
#[inline(never)]
fn read_link<N: Names>(
    names: &mut N,
    (fd, va): Given,
    (to, room): (u64, u64),
) -> Result<i64, N::Stop> {
    let room = match usize::try_from(room as i32) {
        Ok(room) if room > 0 => room,
        _ => return Ok(-EINVAL),
    };
    let path = match names.path(va)? {
        Ok(path) => path,
        Err(errno) => return Ok(errno),
    };
    let text = match link_at(names, fd, path.as_slice()) {
        Ok(text) => text,
        Err(errno) => return Ok(errno),
    };
    let text = text.as_slice();
    let text = text.get(..room).unwrap_or(text);
    let written = names.write(to, text)?;
    Ok(written.map_or_else(|errno| errno, |()| text.len() as i64))
}

/// What the link at `path` says. An empty path means the one that `fd` was opened for.
fn link_at<N: Names>(names: &mut N, fd: u32, path: &[u8]) -> Result<FallibleVec<u8>, i64> {
    let there = look(names, fd, path, false)?;
    let text = names.link(&there.node)?;
    text.ok_or(if path.is_empty() { -ENOENT } else { -EINVAL })
}

#[inline(never)]
fn change_mode<N: Names>(names: &mut N, (fd, va): Given, mode: u64) -> Result<Done, N::Stop> {
    Ok(match names.path(va)? {
        Ok(path) if path.is_empty() => Err(-ENOENT),
        Ok(path) => change_mode_at(names, fd, path.as_slice(), mode),
        Err(errno) => Err(errno),
    })
}

/// Without a path, of what `fd` has open.
fn change_mode_at<N: Names>(names: &mut N, fd: u32, path: &[u8], mode: u64) -> Done {
    let there = look(names, fd, path, true)?;
    if there.is_read_only {
        return Err(-EROFS);
    }
    if !there.is_own {
        return Err(-EPERM);
    }
    names.set_mode(&there.node, mode as u16 & OF_A_FILE)
}

#[inline(never)]
fn change_directory<N: Names>(names: &mut N, va: u64) -> Result<Done, N::Stop> {
    Ok(match names.path(va)? {
        Ok(path) if path.is_empty() => Err(-ENOENT),
        // The whole path is the way there.
        Ok(path) => {
            let dir = names.directory(AT_FDCWD as u32, path.as_slice());
            dir.map(|dir| names.work_in(dir))
        }
        Err(errno) => Err(errno),
    })
}

/// What `ftruncate` does to an open file, to the one at a path.
#[inline(never)]
fn truncate<N: Names>(names: &mut N, va: u64, size: i64) -> Result<Done, N::Stop> {
    // This comes before the path.
    let Ok(size) = u64::try_from(size) else {
        return Ok(Err(-EINVAL));
    };
    Ok(match found(names, (AT_FDCWD as u32, va), 0)? {
        Ok(there) => match there.kind {
            Kind::Dir => Err(-EISDIR),
            Kind::File if there.is_read_only => Err(-EROFS),
            Kind::File if there.may & W_OK == 0 => Err(-EACCES),
            Kind::File => names.cut(&there.node, size),
            _ => Err(-EINVAL),
        },
        Err(errno) => Err(errno),
    })
}

#[cfg(test)]
mod tests {
    use super::{Last, split};
    use crate::elf_loader::TargetIsa;
    use crate::graft_tier0::linux_calls::Calls;

    #[test]
    fn fos_gmu0o_3_7_the_lab_changes_names_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::names(isa, "/files"),
                Calls::names_of_links("/files"),
                Calls::trees(isa, "/files"),
                Calls::working_directory(isa, "/work", true),
                Calls::no_links(isa, "/files"),
                Calls::texts_of_links(isa, "/files"),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_changes_names_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::this_isa;
            use std::fs;
            use std::os::unix::fs::{PermissionsExt, symlink};

            // `/proc` shows the path without links.
            let dir = fs::canonicalize(std::env::temp_dir()).unwrap();
            let dir = dir.join(std::format!("fos-names-{}", std::process::id()));
            let mode = |path: &std::path::Path, mode| {
                fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
            };
            fs::create_dir(&dir).unwrap();
            // The program may have to run as another user than this test.
            mode(&dir, 0o777);
            let at = dir.to_str().unwrap();
            let wrong = Calls::names(this_isa(), at).wrong_on_this_linux("names");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::working_directory(this_isa(), at, true);
            let wrong = calls.wrong_on_this_linux("working-directory");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::no_links(this_isa(), at).wrong_on_this_linux("no-links");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::links_of_proc(this_isa(), at);
            let wrong = calls.wrong_on_this_linux("links-of-proc");
            assert!(wrong.is_empty(), "{wrong:#?}");
            fs::write(dir.join("one"), b"1").unwrap();
            let links = [("to-one", "one"), ("to-dir", "."), ("to-none", "none")];
            for (link, target) in links {
                symlink(target, dir.join(link)).unwrap();
            }
            let wrong = Calls::names_of_links(at).wrong_on_this_linux("names-of-links");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::texts_of_links(this_isa(), at);
            let wrong = calls.wrong_on_this_linux("texts-of-links");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::names_elsewhere(at, true).wrong_on_this_linux("names-elsewhere");
            assert!(wrong.is_empty(), "{wrong:#?}");
            for name in ["one", "to-one", "to-dir", "to-none"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            // Nothing else is left there.
            fs::remove_dir(&dir).unwrap();
        }
    }

    /// Every answer, and every byte the calls leave in memory, can fail the check.
    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_names() {
        Calls::names(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::working_directory(TargetIsa::Aarch64, "/work", true).assert_each_mistake_shows(0);
        Calls::names_of_links("/files").assert_each_mistake_shows(0);
        Calls::names_elsewhere("/files", true).assert_each_mistake_shows(0);
        Calls::no_links(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::texts_of_links(TargetIsa::Aarch64, "/files").assert_each_mistake_shows(0);
        Calls::links_of_proc(TargetIsa::Aarch64, "/files").assert_each_mistake_shows(0);
        Calls::fixed_names(TargetIsa::X86_64, "/files", "/etc", "file")
            .assert_each_mistake_shows(0);
    }

    #[test]
    fn a_path_is_a_way_and_a_last_name() {
        let name = |name: &'static str, slash| Last::Name {
            name: name.as_bytes(),
            slash,
        };
        for (path, way, last) in [
            ("a", "", name("a", false)),
            ("a/", "", name("a", true)),
            ("a//", "", name("a", true)),
            ("/a", "/", name("a", false)),
            ("a/b", "a/", name("b", false)),
            ("a//b/", "a//", name("b", true)),
            ("/a/b", "/a/", name("b", false)),
            ("...", "", name("...", false)),
            (".a", "", name(".a", false)),
            (".", "", Last::Here),
            ("./", "", Last::Here),
            ("a/.", "a/", Last::Here),
            ("..", "", Last::Up),
            ("/..", "/", Last::Up),
            ("a/../", "a/", Last::Up),
            ("/", "/", Last::Root),
            ("//", "//", Last::Root),
        ] {
            assert_eq!(split(path.as_bytes()), (way.as_bytes(), last), "{path}");
        }
    }
}
