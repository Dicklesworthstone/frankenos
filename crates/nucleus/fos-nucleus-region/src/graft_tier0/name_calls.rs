//! The Linux calls on names in directories, decided once for every embedding
//! (`fos-gmu0o.3.7`, plan §14.2). Which directories there are, and what is in them,
//! belongs to the embedding, which supplies [`Names`]. What a call refuses, and in
//! which order, is decided here and nowhere else.
//!
//! The order was asked of a running Linux. The questions and the answers are in
//! `linux_calls.rs`.

use super::USER_PAGE_SIZE;
use super::file_calls::{
    BadFlags, Files, Found, Kind, MAY_RUN, OPEN_HOW_BYTES, Opening, Sealed, Step, free_from,
    open_how,
};
use super::linux_abi::{
    Syscall,
    common::{
        access_mode::{R_OK, W_OK, X_OK},
        at::{AT_EMPTY_PATH, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW},
        at_access::AT_EACCESS,
        dirfd::AT_FDCWD,
        errno::{
            E2BIG, EACCES, EBADF, EBUSY, EEXIST, EFAULT, EINVAL, EISDIR, ELOOP, ENOENT, ENOMEM,
            ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM, EROFS, EXDEV,
        },
        file_type::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFREG, S_IFSOCK},
        file_type_mask::S_IFMT,
        open::{O_CLOEXEC, O_CREAT, O_NONBLOCK, O_TRUNC, O_WRONLY},
        rename_flag::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT},
        seal::F_SEAL_EXEC,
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
/// The mode of a symbolic link, whatever the umask, which nobody asks (`symlink(7)`).
pub const OF_A_LINK: u16 = PERMISSIONS;

/// What has a name in a directory. A symbolic link counts as itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Two names in one file system that have the same number are of one file.
    pub file: u64,
    /// The type bits of the mode, from the lookup that gave us `file`.
    pub file_type: u16,
    /// Whether the mode of a directory lets the user change what is in it.
    pub writes: bool,
}

impl Entry {
    fn is_dir(self) -> bool {
        self.file_type == S_IFDIR as u16
    }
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
    /// Its seals, as [`Files::sealed`] says them.
    pub sealed: Option<Sealed>,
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

/// What a name in a directory leads to.
#[derive(Debug)]
pub enum Next<D, N> {
    /// Nothing has the name.
    Nothing,
    Dir(D),
    /// A symbolic link, which [`Names::through`] goes through.
    Link(There<N>),
    Other(There<N>),
}

/// Where a symbolic link leads.
#[derive(Debug)]
pub enum Through<D, N> {
    /// The path that is written in it. It starts in the directory that the link is in,
    /// unless it begins with a slash.
    Path(FallibleVec<u8>),
    /// The directory that the process has open or works in, or whatever else it has
    /// open, without a path (`proc(5)`).
    Dir(D),
    Other(There<N>),
}

/// What a whole path leads to.
#[derive(Debug)]
pub enum End<D, N> {
    Dir(D),
    /// Anything else that is there. A symbolic link is itself, as nobody followed it.
    Other(There<N>),
    /// Nothing has the last name. That is the last one of the path in a link if the
    /// path ended in links.
    Nothing {
        dir: D,
        name: FallibleVec<u8>,
    },
}

/// What a path leads to, and whether a slash came last, which only a directory may have.
pub type Walked<N> = (End<<N as Names>::Dir, <N as Names>::Node>, bool);

/// The most bytes that a path or the text of a symbolic link has, without the zero after it
/// (`PATH_MAX` in `limits.h(0p)` counts that one).
pub const LONGEST_PATH: usize = 4095;

/// The most bytes that one name in a path has, which `statfs` tells a program too.
pub const LONGEST_NAME: u8 = u8::MAX;

/// The most symbolic links that one path goes through, wherever in it they are
/// (`path_resolution(7)`).
const MOST_LINKS: usize = 40;

/// Follow `path`, which starts from `fd` unless it begins with a slash. A symbolic link at
/// its end is followed if the call `follows` it or a slash comes after it. An empty path
/// leads to what it starts from.
#[inline(never)]
pub fn walk<N: Names>(
    names: &mut N,
    fd: u32,
    path: &[u8],
    follows: bool,
) -> Result<Walked<N>, i64> {
    let is_slash = |byte: &u8| *byte == b'/';
    let mut dir = match path.first() {
        Some(b'/') => names.root(),
        _ => names.start(fd)?,
    };
    // What is left of the path in the last link, and of the one before it.
    let mut linked: Option<FallibleVec<u8>> = None;
    let (mut at, mut links, mut slash) = (0, 0, false);
    loop {
        let whole = linked.as_ref().map_or(path, FallibleVec::as_slice);
        let rest = whole.get(at..).unwrap_or_default();
        let Some(start) = rest.iter().position(|byte| !is_slash(byte)) else {
            return Ok((End::Dir(dir), slash));
        };
        let rest = rest.get(start..).unwrap_or_default();
        let len = rest.iter().position(is_slash).unwrap_or(rest.len());
        let (name, after) = rest.split_at(len);
        at += start + len;
        slash = !after.is_empty();
        let is_last = after.iter().all(is_slash);
        names.searches(&dir)?;
        match name {
            b"." => continue,
            b".." => {
                dir = names.above(&dir)?;
                continue;
            }
            _ => {}
        }
        let link = match names.next(At { dir: &dir, name })? {
            Next::Dir(next) => {
                dir = next;
                continue;
            }
            Next::Nothing if is_last => {
                let mut last = FallibleVec::default();
                let copied = last.try_extend_from_slice(name, names.budget());
                copied.map_err(|_| -ENOMEM)?;
                return Ok((End::Nothing { dir, name: last }, slash));
            }
            Next::Nothing => return Err(missing(names, At { dir: &dir, name })),
            Next::Link(link) if follows || slash => link,
            Next::Link(there) | Next::Other(there) if is_last => {
                return Ok((End::Other(there), slash));
            }
            _ => return Err(-ENOTDIR),
        };
        links += 1;
        if links > MOST_LINKS {
            return Err(-ELOOP);
        }
        match names.through(&link.node)? {
            Through::Path(mut text) => {
                match text.as_slice().first() {
                    Some(b'/') => dir = names.root(),
                    Some(_) => {}
                    None => return Err(-ENOENT),
                }
                let copied = text.try_extend_from_slice(after, names.budget());
                copied.map_err(|_| -ENOMEM)?;
                (linked, at) = (Some(text), 0);
            }
            Through::Dir(there) => dir = there,
            Through::Other(there) if is_last => return Ok((End::Other(there), slash)),
            Through::Other(_) => return Err(-ENOTDIR),
        }
    }
}

/// The directory in which `way` ends, where the user can look a name up.
fn directory<N: Names>(names: &mut N, fd: u32, way: &[u8]) -> Result<N::Dir, i64> {
    match walk(names, fd, way, true)?.0 {
        End::Dir(dir) => names.searches(&dir).map(|()| dir),
        End::Other(_) => Err(-ENOTDIR),
        End::Nothing { dir, name } => {
            let (dir, name) = (&dir, name.as_slice());
            Err(missing(names, At { dir, name }))
        }
    }
}

/// What a program is told that asks for a name which nothing has.
pub fn missing<N: Names>(names: &mut N, at: At<'_, N::Dir>) -> i64 {
    match fits(names, at) {
        Ok(()) => names.nothing(at),
        Err(errno) => errno,
    }
}

/// Whether anything can have a name. One that is too long is not looked for.
pub fn fits<N: Names>(names: &mut N, at: At<'_, N::Dir>) -> Result<(), i64> {
    if at.name.len() <= usize::from(LONGEST_NAME) {
        Ok(())
    } else {
        Err(names.too_long(at.dir))
    }
}

/// What has a name, for the calls that change names.
fn entry<N: Names>(names: &mut N, at: At<'_, N::Dir>) -> Result<Option<Entry>, i64> {
    fits(names, at)?;
    names.find(at)
}

/// What `mknod` can make in a zone. No variant can convey a device number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NewNode {
    File,
    Fifo,
    Socket,
}

impl NewNode {
    /// Type bits of the new inode, also for the policy on its name.
    pub const fn file_type(self) -> u16 {
        match self {
            Self::File => S_IFREG as u16,
            Self::Fifo => S_IFIFO as u16,
            Self::Socket => S_IFSOCK as u16,
        }
    }
}

/// What a call does once nothing is in its way.
#[derive(Debug)]
pub enum Change<'a, D, N> {
    MakeNode {
        at: At<'a, D>,
        kind: NewNode,
        mode: u16,
    },
    MakeDir {
        at: At<'a, D>,
        /// What is left of it after the umask.
        mode: u16,
    },
    /// Make a symbolic link that says `text`.
    MakeLink {
        at: At<'a, D>,
        text: &'a [u8],
    },
    /// Give a file one more name. A symbolic link gets it for itself. The policies are
    /// asked about a directory as well, which never gets one.
    AddName {
        at: At<'a, D>,
        file: &'a There<N>,
    },
    Remove {
        at: At<'a, D>,
        is_dir: bool,
    },
    Rename {
        from: At<'a, D>,
        to: At<'a, D>,
        /// The original inode type decides which right the destination needs.
        file_type: u16,
        /// Whether what `to` names so far is a directory, if it names anything.
        over: Option<bool>,
        /// Both names must exist, and neither inode loses a name.
        exchange: bool,
    },
}

/// How something is opened once nothing is in the way.
#[derive(Clone, Copy, Debug)]
pub struct How {
    pub opening: Opening,
    pub step: Step,
    /// The mode of a new file, which is what is left of it after the umask.
    pub mode: u16,
}

/// What an `open` asks for that Linux may do and nothing here does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lacks {
    Flags(u64),
    /// Ways to follow the path (`RESOLVE_*`).
    Ways(u64),
}

/// The directories that the process can reach.
pub trait Names: Files {
    /// One of them, for as long as the call lasts.
    type Dir: PartialEq;
    /// Anything that a path or a descriptor leads to, for as long.
    type Node;
    /// What an `open` has found, or the place for a new file, for as long.
    type Opens;

    /// The path at `va` without its NUL, or what a program is told about one that it
    /// cannot read or that is longer than this embedding takes.
    fn path(&mut self, va: u64) -> Result<Result<FallibleVec<u8>, i64>, Self::Stop>;

    /// The directory in which a path starts that begins with a slash.
    fn root(&mut self) -> Self::Dir;

    /// The directory that `fd` names, or the working directory. One that was removed
    /// while the process has it open or works in it is a directory still, with nothing
    /// in it.
    fn start(&mut self, fd: u32) -> Result<Self::Dir, i64>;

    /// The directory that `dir` is in. That of the root is the root.
    fn above(&mut self, dir: &Self::Dir) -> Result<Self::Dir, i64>;

    /// Whether the user can look a name up in `dir`, even if it is `.` or `..`.
    fn searches(&mut self, dir: &Self::Dir) -> Result<(), i64>;

    /// What is at a name, as [`Self::find`] takes it, to go on from there. Nothing is at one
    /// that is too long: [`missing`] says so, as a call may have another reason to refuse it.
    fn next(&mut self, at: At<'_, Self::Dir>) -> Result<Next<Self::Dir, Self::Node>, i64>;

    /// What a program is told whose path goes on after a name that nothing has. An embedding
    /// that lacks what Linux has there can write that down.
    fn nothing(&mut self, _at: At<'_, Self::Dir>) -> i64 {
        -ENOENT
    }

    /// What a program is told that asks `dir` for a name of more than [`LONGEST_NAME`] bytes.
    /// Where nobody can make a file, as in `/proc`, Linux just does not find it.
    fn too_long(&mut self, dir: &Self::Dir) -> i64;

    /// Where the symbolic link `node` leads.
    fn through(&mut self, node: &Self::Node) -> Result<Through<Self::Dir, Self::Node>, i64>;

    /// The same directory, as something that a path leads to.
    fn itself(&mut self, dir: &Self::Dir) -> Result<There<Self::Node>, i64>;

    /// Let the process work in `dir` from now on, whatever becomes of its name.
    fn work_in(&mut self, dir: Self::Dir);

    fn file_system(&mut self, dir: &Self::Dir) -> Result<FileSystem, i64>;

    /// Whether this directory can swap two regular files atomically.
    /// The on-disk format has no such transaction yet.
    fn exchanges(&self, _dir: &Self::Dir) -> bool {
        false
    }

    /// What is at a name, which is neither `.` nor `..` and has no slash. In a directory
    /// that was removed no name can be, which is an error of its own (`ENOENT`).
    fn find(&mut self, at: At<'_, Self::Dir>) -> Result<Option<Entry>, i64>;

    /// Whether `dir` is the directory `above` or somewhere beneath it.
    fn is_beneath(&mut self, dir: &Self::Dir, above: At<'_, Self::Dir>) -> bool;

    /// Whether the mode of `dir` lets the user change what is in it.
    fn may_change(&mut self, dir: &Self::Dir) -> Result<(), i64>;

    /// Whether the policies of the process allow `change`, whatever the modes say.
    fn allows(&mut self, change: &Change<'_, Self::Dir, Self::Node>) -> Result<(), i64>;

    /// Record a refused block or character device. No change can follow (§18.8).
    fn deny_device(&mut self, at: At<'_, Self::Dir>) -> i64;

    /// Do it. Nothing has changed if this fails. Two reasons are left for the embedding
    /// to find: a directory that is to go still has something in it (`ENOTEMPTY`), and a
    /// file that is to get a name lost its last one, and does not come back (`ENOENT`).
    fn apply(&mut self, change: &Change<'_, Self::Dir, Self::Node>) -> Result<(), i64>;

    /// The file system that `node` is in.
    fn kept_in(&mut self, node: &Self::Node) -> Result<FileSystem, i64>;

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

    /// What an `opening` finds at the `end` of its path. Nothing is there only if it makes
    /// files, and the name is one that a file can have.
    fn to_open(
        &mut self,
        end: End<Self::Dir, Self::Node>,
        opening: Opening,
    ) -> Result<(Self::Opens, Found), i64>;

    /// Open it under the lowest free descriptor, or make it. The policies of the process may
    /// still refuse that, and nothing has changed then.
    fn open_it(&mut self, what: Self::Opens, how: How) -> Result<Result<u32, i64>, Self::Stop>;

    /// Write down that an `open` asked for something that nothing here does. The answer is
    /// what the program is told, `errno` unless that cannot be written.
    fn refuse_open(&mut self, lacks: Lacks, errno: i64) -> i64;

    /// What a program is told that cannot open `path`. An embedding that lacks what Linux may
    /// have there can write that down.
    fn unopened(&mut self, _path: &[u8], errno: i64) -> i64 {
        errno
    }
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
    let opened = match call {
        Syscall::Open => Some(open(names, first(args[0]), args[1], args[2])?),
        Syscall::Creat => {
            let flags = O_WRONLY | O_CREAT | O_TRUNC;
            Some(open(names, first(args[0]), flags, args[1])?)
        }
        Syscall::Openat => Some(open(names, from, args[2], args[3])?),
        Syscall::Openat2 => Some(open_as(names, from, (args[2], args[3]))?),
        _ => None,
    };
    if let Some(opened) = opened {
        return Ok(Some(opened.map_or_else(|errno| errno, i64::from)));
    }
    let done = match call {
        Syscall::Mknod => make_node(names, first(args[0]), args[1])?,
        Syscall::Mknodat => make_node(names, from, args[2])?,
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
        Syscall::Fchdir => directory(names, from.0, &[]).map(|dir| names.work_in(dir)),
        Syscall::Symlink => make_link(names, args[0], first(args[1]))?,
        Syscall::Symlinkat => make_link(names, args[0], (args[1] as u32, args[2]))?,
        Syscall::Link => add_name(names, first(args[0]), first(args[1]), 0)?,
        Syscall::Linkat => add_name(names, from, to, low(args[4]))?,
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

/// `open`, and all that opens a path. Linux looks at the flags, then at the path, and then for
/// a free descriptor. It looks for the file only with that, so nothing is made or emptied
/// without one.
#[inline(never)]
fn open<N: Names>(
    names: &mut N,
    (fd, va): Given,
    flags: u64,
    mode: u64,
) -> Result<Result<u32, i64>, N::Stop> {
    let opening = match Opening::new(names.isa(), flags) {
        Ok(opening) => opening,
        Err(BadFlags::Refused(errno)) => return Ok(Err(errno)),
        Err(BadFlags::Missing { errno, flags }) => {
            return Ok(Err(names.refuse_open(Lacks::Flags(flags), errno)));
        }
    };
    let path = match names.path(va)? {
        Ok(path) => path,
        Err(errno) => return Ok(Err(errno)),
    };
    let path = path.as_slice();
    let (what, opening, step) = match find_to_open(names, fd, path, opening) {
        Ok(found) => found,
        Err(errno) => return Ok(Err(names.unopened(path, errno))),
    };
    let mode = mode as u16 & OF_A_FILE & !*names.umask();
    let how = How {
        opening,
        step,
        mode,
    };
    let opened = names.open_it(what, how)?;
    if let Ok(new) = opened {
        names.set_flags(new, opening.kept() | opening.flags() & O_NONBLOCK);
        names.set_closes(new, opening.flags() & O_CLOEXEC != 0);
    }
    Ok(opened)
}

/// What there is for an `opening` of `path`, and what to do with it.
#[inline(never)]
fn find_to_open<N: Names>(
    names: &mut N,
    fd: u32,
    path: &[u8],
    opening: Opening,
) -> Result<(N::Opens, Opening, Step), i64> {
    let opening = opening.at(path)?;
    free_from(names, 0)?;
    let (end, slash) = walk(names, fd, path, opening.follows())?;
    let opening = opening.ends_in(slash)?;
    if let End::Nothing { dir, name } = &end {
        let name = name.as_slice();
        if !opening.creates() {
            return Err(missing(names, At { dir, name }));
        }
        fits(names, At { dir, name })?;
    }
    let keeps_its_bytes = matches!(
        &end,
        End::Other(there) if there.sealed.is_some_and(|file| !file.may_have(0))
    );
    let (what, found) = names.to_open(end, opening)?;
    let step = opening.step(found)?;
    if keeps_its_bytes && step == Step::Empty {
        return Err(-EPERM);
    }
    Ok((what, opening, step))
}

/// `openat2`: `openat` with the flags and the mode of a `struct open_how` ([`open_how`]), which
/// has `size` bytes at `va`.
#[inline(never)]
fn open_as<N: Names>(
    names: &mut N,
    from: Given,
    (va, size): (u64, u64),
) -> Result<Result<u32, i64>, N::Stop> {
    let words = match read_how(names, va, size)? {
        Ok(words) => words,
        Err(errno) => return Ok(Err(errno)),
    };
    if let Err(errno) = open_how(names.isa(), words) {
        return Ok(Err(errno));
    }
    let [flags, mode, ways] = words;
    if ways != 0 {
        return Ok(Err(names.refuse_open(Lacks::Ways(ways), -EINVAL)));
    }
    open(names, from, flags, mode)
}

/// The words of a `struct open_how`. What a later version of it adds has to be zero, and may
/// not reach beyond a page.
fn read_how<N: Names>(names: &mut N, va: u64, size: u64) -> Result<Result<[u64; 3], i64>, N::Stop> {
    if size < OPEN_HOW_BYTES {
        return Ok(Err(-EINVAL));
    }
    if size > USER_PAGE_SIZE {
        return Ok(Err(-E2BIG));
    }
    let (mut rest, mut at) = ([0u8; 256], OPEN_HOW_BYTES);
    while at < size {
        // Something that is not zero counts more than memory that ends after it.
        let Some(from) = va.checked_add(at) else {
            return Ok(Err(-EFAULT));
        };
        let page = USER_PAGE_SIZE - from % USER_PAGE_SIZE;
        let take = (size - at).min(page).min(rest.len() as u64);
        let Some(part) = rest.get_mut(..take as usize) else {
            return Ok(Err(-EFAULT));
        };
        if let Err(errno) = names.read(from, part)? {
            return Ok(Err(errno));
        }
        if part.iter().any(|&byte| byte != 0) {
            return Ok(Err(-E2BIG));
        }
        at += take;
    }
    let mut how = [0u8; OPEN_HOW_BYTES as usize];
    if let Err(errno) = names.read(va, &mut how)? {
        return Ok(Err(errno));
    }
    let mut words = [0u64; 3];
    for (word, bytes) in words.iter_mut().zip(how.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    Ok(Ok(words))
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
        Ok(directory(names, fd, way).map(|dir| Self { path, dir }))
    }

    /// The last name, for something new that is no directory and gets it. Nothing has it
    /// yet, not even a symbolic link to nothing, and the file system can be changed.
    fn free(&self, names: &mut N) -> Result<(At<'_, N::Dir>, FileSystem), i64> {
        let Last::Name { name, slash } = self.last() else {
            return Err(-EEXIST);
        };
        let at = self.at(name);
        if entry(names, at)?.is_some() {
            return Err(-EEXIST);
        }
        if slash {
            return Err(-ENOENT);
        }
        let file_system = names.file_system(at.dir)?;
        if file_system.is_read_only {
            return Err(-EROFS);
        }
        Ok((at, file_system))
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

/// The type comes first, even before a fault on the path. A device request
/// still has to name a free place in a directory the program may change.
/// The device argument is ignored for every type we can make (mknod(2)).
#[inline(never)]
fn make_node<N: Names>(names: &mut N, given: Given, mode: u64) -> Result<Done, N::Stop> {
    let kind = match mode & S_IFMT {
        0 | S_IFREG => Some(NewNode::File),
        S_IFIFO => Some(NewNode::Fifo),
        S_IFSOCK => Some(NewNode::Socket),
        S_IFCHR | S_IFBLK => None,
        S_IFDIR => return Ok(Err(-EPERM)),
        _ => return Ok(Err(-EINVAL)),
    };
    let place = match Place::of(names, given)? {
        Ok(place) => place,
        Err(errno) => return Ok(Err(errno)),
    };
    Ok(place.free(names).and_then(|(at, _)| {
        let Some(kind) = kind else {
            names.may_change(at.dir)?;
            return Err(names.deny_device(at));
        };
        let mode = mode as u16 & OF_A_FILE & !*names.umask();
        let change = Change::MakeNode { at, kind, mode };
        names.allows(&change)?;
        names.may_change(at.dir)?;
        names.apply(&change)
    }))
}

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
    if entry(names, at)?.is_some() {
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

/// `symlink`: what the link is to say comes before the path that it gets. Nobody looks for
/// what it leads to.
#[inline(never)]
fn make_link<N: Names>(names: &mut N, says: u64, given: Given) -> Result<Done, N::Stop> {
    let text = match names.path(says)? {
        Ok(text) if text.is_empty() => return Ok(Err(-ENOENT)),
        Ok(text) => text,
        Err(errno) => return Ok(Err(errno)),
    };
    Ok(match Place::of(names, given)? {
        Ok(place) => make_link_at(names, &place, text.as_slice()),
        Err(errno) => Err(errno),
    })
}

fn make_link_at<N: Names>(names: &mut N, place: &Place<N>, text: &[u8]) -> Done {
    let (at, _) = place.free(names)?;
    let change = Change::MakeLink { at, text };
    names.allows(&change)?;
    names.may_change(at.dir)?;
    names.apply(&change)
}

/// `link`: the file is found before anybody looks at its new name.
#[inline(never)]
fn add_name<N: Names>(names: &mut N, from: Given, to: Given, flags: u64) -> Result<Done, N::Stop> {
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Ok(Err(-EINVAL));
    }
    let itself = if flags & AT_SYMLINK_FOLLOW == 0 {
        AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    let file = match found(names, from, flags & AT_EMPTY_PATH | itself)? {
        Ok(file) => file,
        Err(errno) => return Ok(Err(errno)),
    };
    Ok(match Place::of(names, to)? {
        Ok(place) => add_name_at(names, &file, &place),
        Err(errno) => Err(errno),
    })
}

fn add_name_at<N: Names>(names: &mut N, file: &There<N::Node>, place: &Place<N>) -> Done {
    let (at, file_system) = place.free(names)?;
    if names.kept_in(&file.node)?.id != file_system.id {
        return Err(-EXDEV);
    }
    let change = Change::AddName { at, file };
    names.allows(&change)?;
    names.may_change(at.dir)?;
    // `..` in a directory leads to one place.
    if matches!(file.kind, Kind::Dir) {
        return Err(-EPERM);
    }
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
    let there = entry(names, at)?.ok_or(-ENOENT)?;
    let other_kind = if there.is_dir() { -EISDIR } else { -ENOTDIR };
    // Not even a link to a directory is one here.
    if slash && !is_dir {
        return Err(other_kind);
    }
    let change = Change::Remove { at, is_dir };
    names.allows(&change)?;
    names.may_change(at.dir)?;
    if there.is_dir() != is_dir {
        return Err(other_kind);
    }
    names.apply(&change)
}

#[inline(never)]
fn rename<N: Names>(names: &mut N, from: Given, to: Given, flags: u64) -> Result<Done, N::Stop> {
    const FLAGS: u64 = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
    let swaps = flags & RENAME_EXCHANGE != 0;
    if flags & !FLAGS != 0 || swaps && flags != RENAME_EXCHANGE {
        return Ok(Err(-EINVAL));
    }
    if flags & RENAME_WHITEOUT != 0 {
        return Ok(Err(names.refuse_rename(flags)));
    }
    // Nobody looks at the new path before the way of the old one was found.
    let from = match Place::of(names, from)? {
        Ok(from) => from,
        Err(errno) => return Ok(Err(errno)),
    };
    if swaps && !names.exchanges(&from.dir) {
        return Ok(Err(names.refuse_rename(flags)));
    }
    Ok(match Place::of(names, to)? {
        Ok(to) => rename_at(names, &from, &to, flags),
        Err(errno) => Err(errno),
    })
}

fn rename_at<N: Names>(names: &mut N, from: &Place<N>, to: &Place<N>, flags: u64) -> Done {
    let keeps = flags == RENAME_NOREPLACE;
    let exchange = flags == RENAME_EXCHANGE;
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
    let there = entry(names, old)?.ok_or(-ENOENT)?;
    let over = entry(names, new)?;
    if keeps && over.is_some() {
        return Err(-EEXIST);
    }
    if exchange {
        let other = over.ok_or(-ENOENT)?;
        if from.dir != to.dir
            || !names.exchanges(&to.dir)
            || there.file_type != S_IFREG as u16
            || other.file_type != S_IFREG as u16
        {
            return Err(names.refuse_rename(flags));
        }
    }
    if !there.is_dir() && (old_slash || new_slash) {
        return Err(-ENOTDIR);
    }
    if there.is_dir() && names.is_beneath(new.dir, old) {
        return Err(-EINVAL);
    }
    if over.is_some_and(Entry::is_dir) && names.is_beneath(old.dir, new) {
        return Err(-ENOTEMPTY);
    }
    let change = Change::Rename {
        from: old,
        to: new,
        file_type: there.file_type,
        over: over.map(Entry::is_dir),
        exchange,
    };
    names.allows(&change)?;
    // Two names of one file stay both, and no mode is asked for that.
    if over.is_some_and(|over| over.file == there.file) {
        return Ok(());
    }
    names.may_change(old.dir)?;
    names.may_change(new.dir)?;
    match over {
        Some(over) if there.is_dir() && !over.is_dir() => return Err(-ENOTDIR),
        Some(over) if over.is_dir() && !there.is_dir() => return Err(-EISDIR),
        _ => {}
    }
    // The name of the directory above is in the directory itself.
    if there.is_dir() && !there.writes && old.dir != new.dir {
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
    match walk(names, fd, path, follows)? {
        (End::Dir(dir), _) => names.itself(&dir),
        (End::Other(there), false) => Ok(there),
        (End::Other(_), true) => Err(-ENOTDIR),
        (End::Nothing { dir, name }, _) => {
            let (dir, name) = (&dir, name.as_slice());
            Err(missing(names, At { dir, name }))
        }
    }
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
    // Only `/proc/<pid>/fd` leads to a link that was opened itself. Its mode is for nobody to
    // change.
    if names.link(&there.node)?.is_some() {
        return Err(-EOPNOTSUPP);
    }
    let mode = mode as u16 & OF_A_FILE;
    // Who may run it is all that a seal keeps of a mode.
    let stays = |file: Sealed| file.seals & F_SEAL_EXEC == 0 || (mode ^ file.mode) & MAY_RUN == 0;
    if !there.sealed.is_none_or(stays) {
        return Err(-EPERM);
    }
    names.set_mode(&there.node, mode)
}

#[inline(never)]
fn change_directory<N: Names>(names: &mut N, va: u64) -> Result<Done, N::Stop> {
    Ok(match names.path(va)? {
        Ok(path) if path.is_empty() => Err(-ENOENT),
        // The whole path is the way there.
        Ok(path) => {
            let dir = directory(names, AT_FDCWD as u32, path.as_slice());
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
            Kind::File if there.sealed.is_some_and(|file| !file.may_have(size)) => Err(-EPERM),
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

    /// What a link of the lab can say at most.
    const LAB_TEXT: usize = crate::vfs::VFS_FILE_MAX_BYTES;

    #[test]
    fn fos_gmu0o_3_7_the_lab_changes_names_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::names(isa, "/files"),
                Calls::nodes(isa, "/files"),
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
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa};
            use std::fs;
            use std::os::unix::fs::symlink;

            let dir = place_to_work("names", |_| true);
            let at = dir.to_str().unwrap();
            let wrong = Calls::names(this_isa(), at).wrong_on_this_linux("names");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::nodes(this_isa(), at).wrong_on_this_linux("nodes");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::memory_files(this_isa(), at).wrong_on_this_linux("memory-files");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::working_directory(this_isa(), at, true);
            let wrong = calls.wrong_on_this_linux("working-directory");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let wrong = Calls::no_links(this_isa(), at).wrong_on_this_linux("no-links");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::links_of_proc(this_isa(), at);
            let wrong = calls.wrong_on_this_linux("links-of-proc");
            assert!(wrong.is_empty(), "{wrong:#?}");
            let calls = Calls::opens_of_proc(this_isa(), at);
            let wrong = calls.wrong_on_this_linux("opens-of-proc");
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
            let wrong = Calls::names_elsewhere(at).wrong_on_this_linux("names-elsewhere");
            assert!(wrong.is_empty(), "{wrong:#?}");
            for name in ["one", "to-one", "to-dir", "to-none"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            // Nothing else is left there.
            fs::remove_dir(&dir).unwrap();
        }
    }

    #[test]
    fn fos_4l01l_the_lab_makes_and_follows_links_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for calls in [
                Calls::new_links(isa, "/work"),
                Calls::ways_through_links(isa, "/work"),
                Calls::open_links(isa, "/work"),
                Calls::long_names(isa, "/work", LAB_TEXT),
            ] {
                let wrong = calls.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_4l01l_this_linux_makes_and_follows_links_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::{place_to_work, this_isa};

            let dir = place_to_work("links", |_| true);
            let at = dir.to_str().unwrap();
            let isa = this_isa();
            for (calls, name) in [
                (Calls::new_links(isa, at), "new-links"),
                (Calls::ways_through_links(isa, at), "ways-through-links"),
                (Calls::open_links(isa, at), "open-links"),
                (Calls::long_names(isa, at, 4_095), "long-names"),
            ] {
                let wrong = calls.wrong_on_this_linux(name);
                assert!(wrong.is_empty(), "{name}: {wrong:#?}");
            }
            // Nothing is left there.
            std::fs::remove_dir(&dir).unwrap();
        }
    }

    #[test]
    fn fos_4l01l_the_check_notices_each_wrong_answer_on_links() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            Calls::new_links(isa, "/work").assert_each_mistake_shows(0);
            Calls::ways_through_links(isa, "/work").assert_each_mistake_shows(0);
            Calls::open_links(isa, "/work").assert_each_mistake_shows(0);
            Calls::long_names(isa, "/work", LAB_TEXT).assert_each_mistake_shows(0);
        }
    }

    /// Every answer, and every byte the calls leave in memory, can fail the check.
    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_names() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            Calls::nodes(isa, "/files").assert_each_mistake_shows(0);
            Calls::memory_files(isa, "/files").assert_each_mistake_shows(0);
        }
        Calls::names(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::working_directory(TargetIsa::Aarch64, "/work", true).assert_each_mistake_shows(0);
        Calls::names_of_links("/files").assert_each_mistake_shows(0);
        Calls::names_elsewhere("/files").assert_each_mistake_shows(0);
        Calls::no_links(TargetIsa::X86_64, "/files").assert_each_mistake_shows(0);
        Calls::texts_of_links(TargetIsa::Aarch64, "/files").assert_each_mistake_shows(0);
        Calls::links_of_proc(TargetIsa::Aarch64, "/files").assert_each_mistake_shows(0);
        Calls::opens_of_proc(TargetIsa::Aarch64, "/files").assert_each_mistake_shows(0);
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
