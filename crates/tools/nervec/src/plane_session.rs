//! The secret by which a hosted plane knows a caller (`fos-9is0m.1`).
//!
//! The client makes the secret and introduces it with `session.register`. Each `fos`
//! command is a process of its own, so the secret stays in a file that only this user
//! can read, one for each socket and principal, and with it whether the session can only
//! read (`fos-j446s`). `nervec` and `fos-sh` both use this file. It knows nothing about the wire: the caller sends, and `after` says what the
//! code of a refusal means for the session.

use crate::codegen::duration_ms;
use crate::sha256::sha256_hex;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum byte length of a Unix-domain socket pathname (excluding the trailing NUL).
///
/// Source: published `unix(7)` manual page (`sockaddr_un.sun_path` is 108 bytes including
/// the terminating NUL on Linux, leaving 107 path bytes) and BSD/macOS `unix(4)`
/// (`sockaddr_un.sun_path` is 104 bytes including the terminating NUL, leaving 103 path bytes).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 107;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 103;

/// Error returned when a Unix-domain socket path exceeds the operating system's
/// `sockaddr_un.sun_path` limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketPathTooLong {
    pub path: String,
    pub len: usize,
    pub limit: usize,
}

impl fmt::Display for SocketPathTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Unix socket path `{}` is {} bytes, exceeding this system's {}-byte limit (sockaddr_un.sun_path); choose a shorter socket path",
            self.path, self.len, self.limit
        )
    }
}

impl std::error::Error for SocketPathTooLong {}

/// Error code emitted by clients when a local session directory, lock file, or secret file
/// fails ownership, permission, or file-type checks before any plane request is sent.
pub const SESSION_STORE_REFUSED_CODE: &str = "SESSION_STORE_REFUSED";

/// Error returned when a local session directory, lock file, or secret file is refused
/// because of unsafe permissions, ownership, or file type (such as a symbolic link or FIFO).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionStoreRefused {
    pub message: String,
    pub fix: String,
}

impl fmt::Display for SessionStoreRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SessionStoreRefused {}

/// Extract a `SessionStoreRefused` cause from an `io::Error` returned by `PlaneSession`.
pub fn session_store_refused(err: &io::Error) -> Option<&SessionStoreRefused> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<SessionStoreRefused>())
}

/// Extract a `SocketPathTooLong` cause from an `io::Error` returned by `PlaneSession`.
pub fn socket_path_too_long(err: &io::Error) -> Option<&SocketPathTooLong> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<SocketPathTooLong>())
}

fn shell_arg(path: &Path) -> String {
    shell_word(path.display().to_string())
}

/// This text as one word of a command.
pub(crate) fn shell_word(raw: String) -> String {
    let plain = !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b'@' | b'%')
        });
    if plain {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

/// The error code of `LimitNotKept`.
pub const SESSION_LIMIT_NOT_KEPT_CODE: &str = "SESSION_LIMIT_NOT_KEPT";

/// The plane registered a session, and then the file of its secret could not be changed
/// (`fos-j446s`). It may still say what the session before could do, and the next one is
/// made after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitNotKept {
    pub message: String,
    /// The command that repairs the folder or the file, if that is what stood in the way.
    pub fix: Option<String>,
}

fn store_refused(message: String, fix: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        SessionStoreRefused { message, fix },
    )
}

/// Check before any `bind` or `connect` that a Unix-domain socket path fits within
/// this operating system's `sockaddr_un.sun_path` limit.
pub fn check_unix_socket_path(path: &Path) -> Result<(), SocketPathTooLong> {
    let len = path.as_os_str().as_bytes().len();
    if len > UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(SocketPathTooLong {
            path: path.display().to_string(),
            len,
            limit: UNIX_SOCKET_PATH_MAX_BYTES,
        });
    }
    Ok(())
}

/// Beside `nerve.sock`. People approve there what others ask for.
pub const OPERATOR_SOCK: &str = "oper.sock";
const OPERATOR_REFUSAL: &str = "a person approves with `fos approval vote` at a terminal";
const MAX_SYMLINK_DEPTH: usize = 40;
const MAX_LOCK_VERIFY_ATTEMPTS: usize = 16;
const SESSION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_LOCK_POLL_MIN: Duration = Duration::from_millis(1);
const SESSION_LOCK_POLL_MAX: Duration = Duration::from_millis(20);
const SECRET: &str = "fos-session-";
const DIGITS: usize = 64;
/// Follows the secret of a read-only session in its file. A client that does not know
/// it takes the file for none, and never the session for one with all rights.
const READ_ONLY: &str = " read-only";
/// Maximum byte length of a session file or socket folder component, kept below the
/// 255-byte filesystem component limit (`NAME_MAX`). Sibling lock and staging files use
/// the fixed names `.lock` and `.new`, not suffixes appended to this component.
const MAX_FILE_NAME_BYTES: usize = 200;
/// Separator between the readable prefix and full SHA-256 digest of a shortened name.
/// Never emitted by the short encoding, which percent-encodes `+` as `%2b`.
const LONG_NAME_SEP: char = '+';
const SHA256_HEX_LEN: usize = 64;
const MAX_LONG_PREFIX_BYTES: usize = MAX_FILE_NAME_BYTES - 1 - SHA256_HEX_LEN;
const _: () = assert!(LONG_NAME_SEP.len_utf8() == 1);
const MAX_SESSION_FILE_BYTES: u64 = 512;

#[cfg(target_os = "macos")]
const OPEN_REGULAR_FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
#[cfg(target_os = "macos")]
const ERRNO_ELOOP: i32 = 62;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const OPEN_REGULAR_FLAGS: i32 = 0x0800 | 0x20000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPEN_REGULAR_FLAGS: i32 = 0x0800 | 0x8000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(target_os = "linux")]
const ERRNO_ELOOP: i32 = 40;
const ERRNO_ENXIO: i32 = 6;

fn current_uid() -> io::Result<u32> {
    let (reader, _writer) = io::pipe()?;
    let fd = OwnedFd::from(reader);
    Ok(File::from(fd).metadata()?.uid())
}

const EXPORT_PRIVATE_STORE_FIX: &str = "export FOS_SESSION_DIR=\"$(mktemp -d)\"";

fn check_owner_and_mode(
    kind: &str,
    path: &Path,
    uid: u32,
    mode: u32,
    expected_uid: u32,
) -> io::Result<()> {
    if uid != expected_uid {
        let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
        return Err(store_refused(
            format!(
                "{kind} `{}` belongs to uid {uid}, not current user uid {expected_uid}; run `{fix}` to use a private directory you own",
                path.display()
            ),
            fix,
        ));
    }
    if mode & 0o077 != 0 {
        let (cmd, message) = if kind == "session directory" {
            let cmd = format!("chmod 700 {}", shell_arg(path));
            let msg = format!(
                "{kind} `{}` is accessible to group or others (mode {:04o}); run `{cmd}` or set `FOS_SESSION_DIR` to a private directory",
                path.display(),
                mode & 0o7777
            );
            (cmd, msg)
        } else if kind == "session lock file" {
            let cmd = format!("chmod 600 {}", shell_arg(path));
            let msg = format!(
                "{kind} `{}` is accessible to group or others (mode {:04o}); run `{cmd}`",
                path.display(),
                mode & 0o7777
            );
            (cmd, msg)
        } else {
            let cmd = format!("chmod 600 {}", shell_arg(path));
            let msg = format!(
                "{kind} `{}` is accessible to group or others (mode {:04o}); run `{cmd}` or remove it",
                path.display(),
                mode & 0o7777
            );
            (cmd, msg)
        };
        return Err(store_refused(message, cmd));
    }
    Ok(())
}

fn dir_symlink_err(dir: &Path) -> io::Error {
    let cmd = format!("rm {}", shell_arg(dir));
    store_refused(
        format!(
            "session directory `{}` is a symbolic link; remove it (`{cmd}`) or set `FOS_SESSION_DIR` to a real private directory (`chmod 700`)",
            dir.display()
        ),
        cmd,
    )
}

fn not_dir_err(dir: &Path) -> io::Error {
    let cmd = format!("rm {}", shell_arg(dir));
    store_refused(
        format!(
            "session path `{}` is not a directory; remove it (`{cmd}`) or set `FOS_SESSION_DIR` to a private directory (`chmod 700`)",
            dir.display()
        ),
        cmd,
    )
}

fn store_changed_err(kind: &str, path: &Path, detail: &str) -> io::Error {
    let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
    store_refused(
        format!(
            "{kind} `{}` {detail}; run `{fix}` to use a private session directory",
            path.display()
        ),
        fix,
    )
}

fn check_dir_meta(dir: &Path, meta: &fs::Metadata, expected_uid: u32) -> io::Result<()> {
    if meta.file_type().is_symlink() {
        return Err(dir_symlink_err(dir));
    }
    if !meta.is_dir() {
        return Err(not_dir_err(dir));
    }
    check_owner_and_mode(
        "session directory",
        dir,
        meta.uid(),
        meta.mode(),
        expected_uid,
    )
}

fn check_lock_meta(lock_path: &Path, meta: &fs::Metadata, expected_uid: u32) -> io::Result<()> {
    if meta.file_type().is_symlink() {
        return Err(store_changed_err(
            "session lock file",
            lock_path,
            "is a symbolic link",
        ));
    }
    if !meta.is_file() {
        return Err(store_changed_err(
            "session lock file",
            lock_path,
            "is not a regular file",
        ));
    }
    check_owner_and_mode(
        "session lock file",
        lock_path,
        meta.uid(),
        meta.mode(),
        expected_uid,
    )
}

fn check_dir_trust(dir: &Path, expected_uid: u32) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    check_dir_meta(dir, &meta, expected_uid)?;
    Ok(true)
}

fn names_operator_sock(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == OPERATOR_SOCK)
}

fn same_inode(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

fn same_file_as_operator_sock(resolved: &Path) -> bool {
    let sibling = resolved.with_file_name(OPERATOR_SOCK);
    same_inode(resolved, &sibling)
}

/// Refuse `oper.sock` by its given path, its canonical target (following symlinks),
/// any dangling symlink chain targeting `oper.sock`, or a same-directory hard link.
/// Returns the canonicalized path when `socket` exists.
pub fn refuse_operator_socket(socket: &Path) -> io::Result<Option<PathBuf>> {
    if names_operator_sock(socket) {
        return Err(io::Error::other(OPERATOR_REFUSAL));
    }
    match fs::canonicalize(socket) {
        Ok(resolved) => {
            if names_operator_sock(&resolved) || same_file_as_operator_sock(&resolved) {
                return Err(io::Error::other(OPERATOR_REFUSAL));
            }
            Ok(Some(resolved))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // A dangling symlink (e.g., `alias.sock -> oper.sock` before the server binds)
            // fails `canonicalize` with `NotFound`; walk the symlink chain so it is still
            // refused before anything is sent or stored.
            let mut cur = socket.to_path_buf();
            for _ in 0..MAX_SYMLINK_DEPTH {
                match fs::read_link(&cur) {
                    Ok(target) => {
                        cur = if target.is_absolute() {
                            target
                        } else {
                            match cur.parent() {
                                Some(parent) => parent.join(target),
                                None => target,
                            }
                        };
                        if names_operator_sock(&cur) {
                            return Err(io::Error::other(OPERATOR_REFUSAL));
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(io::Error::other("too many levels of symbolic links"))
        }
        Err(e) => Err(e),
    }
}

/// Verify after `connect` — before writing any byte — that the connected Unix peer
/// is not `oper.sock` and, when `expected_target` was resolved beforehand, still
/// refers to that same socket.
pub fn verify_connected_agent_socket(
    stream: &UnixStream,
    expected_target: Option<&Path>,
) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    let Some(peer_path) = peer.as_pathname() else {
        if cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "connected Unix socket peer has no filesystem pathname",
            ));
        }
        return Ok(());
    };
    let peer_canon = refuse_operator_socket(peer_path)?;
    if let (Some(expected), Some(actual)) = (expected_target, peer_canon.as_deref())
        && actual != expected
        && !same_inode(actual, expected)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "connected socket `{}` does not match resolved target `{}`",
                actual.display(),
                expected.display()
            ),
        ));
    }
    Ok(())
}

/// Connect to an agent Unix-domain socket, refusing `oper.sock` and overlong paths
/// both before `connect` and via `peer_addr()` on the connected stream before any
/// byte is written.
pub fn connect_agent_socket(
    socket: &Path,
    expected_target: Option<&Path>,
) -> io::Result<UnixStream> {
    check_unix_socket_path(socket)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let resolved = refuse_operator_socket(socket)?;
    if let Some(ref target) = resolved {
        check_unix_socket_path(target)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    }
    if let Some(expected) = expected_target {
        check_unix_socket_path(expected)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        if names_operator_sock(expected) || same_file_as_operator_sock(expected) {
            return Err(io::Error::other(OPERATOR_REFUSAL));
        }
    }
    if let (Some(expected), Some(actual)) = (expected_target, resolved.as_deref())
        && actual != expected
        && !same_inode(actual, expected)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket `{}` resolved to `{}` instead of `{}`",
                socket.display(),
                actual.display(),
                expected.display()
            ),
        ));
    }
    let connect_path = expected_target.or(resolved.as_deref()).unwrap_or(socket);
    let pinned = expected_target.or(resolved.as_deref());
    let stream = UnixStream::connect(connect_path)?;
    verify_connected_agent_socket(&stream, pinned)?;
    Ok(stream)
}

/// How long a request may take (`fos-zckc7.4`, option `--deadline` of plan D.5). The
/// plane ends one that it has not carried out by then, and has done nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    ms: u32,
}

impl Default for Deadline {
    fn default() -> Self {
        Self { ms: 25_000 }
    }
}

impl Deadline {
    const MOST_MS: u32 = 86_400_000;
    /// What `--deadline` takes.
    pub const FORM: &str = "a time such as 500ms, 30s or 20m, and at most 1d";

    pub fn parse(text: &str) -> Option<Self> {
        let ms = u32::try_from(duration_ms(text)?).ok()?;
        (ms <= Self::MOST_MS).then_some(Self { ms })
    }

    /// The value of `deadline_ms` in a request.
    pub fn ms(self) -> u32 {
        self.ms
    }

    /// How long the client listens. It is longer, so that it hears a refusal, and the
    /// result of a request that was being carried out when the time was over.
    pub fn patience(self) -> Duration {
        Duration::from_millis(self.ms.into()) + Duration::from_secs(5)
    }
}

/// What to do after a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The reply is the answer.
    Answer,
    /// Introduce `secret` with `session.register` and send the request again. The
    /// plane did not look at it.
    Introduce,
}

/// One caller at one socket.
#[derive(Clone)]
pub struct PlaneSession {
    /// Root session store directory checked before reading or writing.
    store: Option<PathBuf>,
    /// Verified `(dev, ino)` of `store` once observed on disk.
    store_id: Option<(u64, u64)>,
    /// Nowhere for a person who approves something. That secret ends with the process.
    file: Option<PathBuf>,
    /// Verified `(dev, ino)` of the socket subdirectory once observed on disk.
    dir_id: Option<(u64, u64)>,
    /// Canonical socket path verified when this session was opened.
    socket: Option<PathBuf>,
    secret: Option<String>,
    /// Whether the session of this secret can only read, and so the next one.
    read_only: bool,
    /// The same, as the user asks for it with `session.register`.
    wanted: Option<bool>,
    tries: u8,
}

impl PlaneSession {
    /// With the secret of an earlier command, if there is one. Another kind of server
    /// at this socket never asks for one, so nothing is made before the plane asks.
    pub fn of(socket: &Path, principal: &str) -> io::Result<Self> {
        Self::kept_in(store(), socket, principal)
    }

    /// The same with the secrets in this directory.
    pub fn kept_in(store: Option<PathBuf>, socket: &Path, principal: &str) -> io::Result<Self> {
        check_unix_socket_path(socket)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let resolved = refuse_operator_socket(socket)?;
        if let Some(ref target) = resolved {
            check_unix_socket_path(target)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        }
        if principal.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "principal must not be empty",
            ));
        }
        let (store_root, store_id, file, dir_id, resolved_socket, saved) = match store {
            Some(store) => {
                let me = current_uid()?;
                let store_dir = VerifiedDir::open_existing(&store, me)?;
                let resolved_sock = match resolved {
                    Some(resolved) => resolved,
                    None => match refuse_operator_socket(socket)? {
                        Some(canonical) => {
                            check_unix_socket_path(&canonical)
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                            canonical
                        }
                        None => {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("socket `{}` does not exist", socket.display()),
                            ));
                        }
                    },
                };
                let sock_dir_path =
                    store.join(file_name_bytes(resolved_sock.as_os_str().as_bytes()));
                let file = sock_dir_path.join(file_name(principal));
                let (sock_dir, saved) = match &store_dir {
                    Some(sdir) => {
                        let ddir = VerifiedDir::open_existing(&sock_dir_path, me)?;
                        sdir.verify_still_same(me)?;
                        let saved = match &ddir {
                            Some(dir_handle) => {
                                let saved = read(&file)?;
                                sdir.verify_still_same(me)?;
                                dir_handle.verify_still_same(me)?;
                                saved
                            }
                            None => None,
                        };
                        (ddir, saved)
                    }
                    None => (None, None),
                };
                let store_id = store_dir.as_ref().map(VerifiedDir::id);
                let dir_id = sock_dir.as_ref().map(VerifiedDir::id);
                (
                    Some(store),
                    store_id,
                    Some(file),
                    dir_id,
                    Some(resolved_sock),
                    saved,
                )
            }
            None => (None, None, None, None, resolved, None),
        };
        Ok(Self {
            store: store_root,
            store_id,
            file,
            dir_id,
            socket: resolved_socket,
            read_only: saved.as_ref().is_some_and(|saved| saved.read_only),
            secret: saved.map(|saved| saved.secret),
            wanted: None,
            tries: 0,
        })
    }

    /// A caller whose secret is written nowhere.
    pub fn unsaved() -> io::Result<Self> {
        Ok(Self {
            store: None,
            store_id: None,
            file: None,
            dir_id: None,
            socket: None,
            secret: Some(new_secret()?),
            read_only: false,
            wanted: None,
            tries: 0,
        })
    }

    pub fn secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    /// Whether `session.register` has to ask for a read-only session.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// The user sends `session.register` and says there whether the session can only
    /// read. Every other command keeps to what the file says.
    pub fn register_as(&mut self, read_only: bool) {
        self.wanted = Some(read_only);
    }

    /// The canonical socket path that was checked when this session was opened, if the socket existed.
    pub fn socket(&self) -> Option<&Path> {
        self.socket.as_deref()
    }

    /// What the code of a refusal, or no refusal, means.
    pub fn after(&mut self, code: Option<&str>) -> io::Result<Next> {
        let used_up = match code {
            Some("SESSION_REQUIRED" | "SESSION_UNKNOWN") => false,
            Some("SESSION_EXPIRED" | "SESSION_ENDED") => true,
            _ => return Ok(Next::Answer),
        };
        if self.tries == 2 || (used_up && self.file.is_none() && self.secret.is_some()) {
            return Ok(Next::Answer);
        }
        self.tries += 1;
        if let Some(store) = &self.store {
            check_dir_trust(store, current_uid()?)?;
        }
        let read_only = self.wanted.unwrap_or(self.read_only);
        match &self.file {
            Some(file) => {
                // The plane does not know this secret either way, so nobody loses a session.
                let given_up = used_up || read_only != self.read_only;
                let old = self.secret.as_deref().filter(|_| given_up);
                let kept = keep_in_verified(
                    self.store.as_deref(),
                    self.store_id,
                    file,
                    self.dir_id,
                    old,
                    read_only,
                    SESSION_LOCK_TIMEOUT,
                )?;
                self.now_kept(kept);
            }
            None if self.secret.is_some() => self.read_only = read_only,
            None => {
                return Err(io::Error::other(
                    "there is no place to keep the secret of this session. Set `FOS_SESSION_DIR` or `HOME`",
                ));
            }
        }
        Ok(Next::Introduce)
    }

    /// The plane has registered this session as the user asked for it. If the file says
    /// something else about it, the plane did not know the secret. Then the file follows,
    /// so that the next session is like this one. If that fails, the same call repairs it.
    pub fn registered(&mut self) -> Result<(), LimitNotKept> {
        let Some(read_only) = self.wanted.filter(|wanted| *wanted != self.read_only) else {
            return Ok(());
        };
        if let (Some(file), Some(secret)) = (&self.file, &self.secret) {
            let changed = change(
                self.store.as_deref(),
                self.store_id,
                file,
                self.dir_id,
                SESSION_LOCK_TIMEOUT,
                |saved| match saved {
                    // Another command has taken the next secret.
                    Some(other) if other.secret != *secret => Ok((other, false)),
                    _ => {
                        let secret = secret.clone();
                        Ok((Saved { secret, read_only }, true))
                    }
                },
            );
            if let Err(e) = changed {
                let (this, next) = if read_only {
                    ("as read-only", "have all rights")
                } else {
                    ("with all rights", "be read-only")
                };
                return Err(LimitNotKept {
                    message: format!(
                        "the plane registered this session {this}, but `{}` could not be changed, so the next session may {next}: {e}",
                        file.display()
                    ),
                    // In another folder this session is unknown.
                    fix: session_store_refused(&e)
                        .map(|refused| refused.fix.clone())
                        .filter(|fix| fix != EXPORT_PRIVATE_STORE_FIX),
                });
            }
        }
        self.read_only = read_only;
        Ok(())
    }

    fn now_kept(&mut self, kept: Kept) {
        self.read_only = kept.saved.read_only;
        self.secret = Some(kept.saved.secret);
        self.store_id = kept.store_id;
        self.dir_id = Some(kept.dir_id);
    }
}

/// Without the secret.
impl fmt::Debug for PlaneSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known = self.secret.is_some();
        write!(
            f,
            "PlaneSession {{ file: {:?}, known: {known} }}",
            self.file
        )
    }
}

fn new_secret() -> io::Result<String> {
    let mut random = [0_u8; DIGITS / 2];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let digits: Vec<String> = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{SECRET}{}", digits.concat()))
}

/// For the names of operations. A process id comes back, in a container each time, and
/// the plane would take the new operation for the old one (`fos-zckc7.18`).
pub fn unique() -> u64 {
    RandomState::new().build_hasher().finish()
}

fn store() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|dir| !dir.is_empty());
    if let Some(dir) = var("FOS_SESSION_DIR") {
        return Some(dir.into());
    }
    let state = var("XDG_STATE_HOME").map(PathBuf::from);
    let state = state.or_else(|| Some(PathBuf::from(var("HOME")?).join(".local/state")));
    Some(state?.join("frankenos/sessions"))
}

/// One name for each byte sequence, also where `A` and `a` are the same file.
///
/// Inputs whose percent-encoded form fits in `MAX_FILE_NAME_BYTES` (200) bytes keep
/// their exact name. Longer inputs keep the longest whole-token prefix that fits,
/// followed by `LONG_NAME_SEP` (never emitted by the short encoding) and the full
/// lowercase SHA-256 hex digest of the raw bytes, staying within the 200-byte cap
/// below the 255-byte filesystem component limit.
fn file_name_bytes(bytes: &[u8]) -> String {
    let mut name = String::with_capacity(bytes.len().min(MAX_FILE_NAME_BYTES));
    let mut prefix_end = 0;
    for (at, &b) in bytes.iter().enumerate() {
        match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => name.push(b.into()),
            b'.' if at > 0 => name.push('.'),
            _ => name.push_str(&format!("%{b:02x}")),
        }
        if name.len() <= MAX_LONG_PREFIX_BYTES {
            prefix_end = name.len();
        }
        if name.len() > MAX_FILE_NAME_BYTES {
            let digest = sha256_hex(bytes);
            let mut short =
                String::with_capacity(prefix_end + LONG_NAME_SEP.len_utf8() + digest.len());
            short.push_str(&name[..prefix_end]);
            short.push(LONG_NAME_SEP);
            short.push_str(&digest);
            return short;
        }
    }
    name
}

fn file_name(text: &str) -> String {
    file_name_bytes(text.as_bytes())
}

/// What a file says about a session.
#[derive(Debug, PartialEq, Eq)]
struct Saved {
    secret: String,
    read_only: bool,
}

/// The secret in a file. A file that holds something else is as good as none.
fn read(file: &Path) -> io::Result<Option<Saved>> {
    let me = current_uid()?;
    let opened = match OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REGULAR_FLAGS)
        .open(file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(ERRNO_ELOOP) => {
            let cmd = format!("rm {}", shell_arg(file));
            return Err(store_refused(
                format!(
                    "session file `{}` is a symbolic link; remove it (`{cmd}`) or set `FOS_SESSION_DIR` to a private directory you own (`chmod 700`)",
                    file.display()
                ),
                cmd,
            ));
        }
        Err(e)
            if e.kind() == io::ErrorKind::IsADirectory || e.raw_os_error() == Some(ERRNO_ENXIO) =>
        {
            let (fix, message) = if e.kind() == io::ErrorKind::IsADirectory {
                let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
                let msg = format!(
                    "session file `{}` is a directory, not a regular file; run `{fix}` to use a private session directory",
                    file.display()
                );
                (fix, msg)
            } else {
                let cmd = format!("rm {}", shell_arg(file));
                let msg = format!(
                    "session file `{}` is not a regular file; remove it (`{cmd}`) or set `FOS_SESSION_DIR` to a private directory you own (`chmod 700`)",
                    file.display()
                );
                (cmd, msg)
            };
            return Err(store_refused(message, fix));
        }
        Err(e) => return Err(e),
    };
    let meta = opened.metadata()?;
    if !meta.is_file() {
        let (fix, message) = if meta.is_dir() {
            let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
            let msg = format!(
                "session file `{}` is a directory, not a regular file; run `{fix}` to use a private session directory",
                file.display()
            );
            (fix, msg)
        } else {
            let cmd = format!("rm {}", shell_arg(file));
            let msg = format!(
                "session file `{}` is not a regular file; remove it (`{cmd}`) or set `FOS_SESSION_DIR` to a private directory you own (`chmod 700`)",
                file.display()
            );
            (cmd, msg)
        };
        return Err(store_refused(message, fix));
    }
    check_owner_and_mode("session file", file, meta.uid(), meta.mode(), me)?;
    if meta.len() > MAX_SESSION_FILE_BYTES {
        return Ok(None);
    }
    let mut text = String::new();
    match opened
        .take(MAX_SESSION_FILE_BYTES + 1)
        .read_to_string(&mut text)
    {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(e) => return Err(e),
    }
    if text.len() > MAX_SESSION_FILE_BYTES as usize {
        return Ok(None);
    }
    let line = text.trim_end();
    let limited = line.strip_suffix(READ_ONLY);
    let secret = limited.unwrap_or(line);
    let digits = secret.strip_prefix(SECRET).unwrap_or("");
    let whole = digits.len() == DIGITS
        && digits
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    Ok(whole.then(|| Saved {
        secret: secret.to_owned(),
        read_only: limited.is_some(),
    }))
}

fn lock_within(lock: &File, limit: Duration) -> io::Result<()> {
    let deadline = Instant::now().checked_add(limit);
    let mut backoff = SESSION_LOCK_POLL_MIN;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                let remaining = match deadline.and_then(|end| end.checked_duration_since(now)) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for session lock",
                        ));
                    }
                };
                thread::sleep(backoff.min(remaining));
                backoff = backoff.saturating_mul(2).min(SESSION_LOCK_POLL_MAX);
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

fn create_missing_ancestors(path: &Path, me: u32) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != cur => {
                        cur = parent;
                    }
                    _ => break,
                }
            }
            Err(e) => return Err(e),
        }
    }
    for dir in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                if let Ok(fd) = OpenOptions::new()
                    .read(true)
                    .custom_flags(OPEN_REGULAR_FLAGS)
                    .open(&dir)
                    && let Ok(meta) = fd.metadata()
                    && meta.is_dir()
                    && meta.uid() == me
                    && (meta.mode() & 0o777) != 0o700
                {
                    fd.set_permissions(fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// An open, verified private directory whose `(dev, ino)` identity is pinned across
/// file and lock operations so a directory swap between check and use is caught.
struct VerifiedDir {
    path: PathBuf,
    file: File,
    dev: u64,
    ino: u64,
}

impl VerifiedDir {
    fn id(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    fn open_fd(dir: &Path) -> io::Result<File> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REGULAR_FLAGS)
            .open(dir)
        {
            Ok(f) => Ok(f),
            Err(e) if e.raw_os_error() == Some(ERRNO_ELOOP) => Err(dir_symlink_err(dir)),
            Err(e) if e.raw_os_error() == Some(ERRNO_ENXIO) => Err(not_dir_err(dir)),
            Err(e) => Err(e),
        }
    }

    fn open_existing(dir: &Path, me: u32) -> io::Result<Option<Self>> {
        if !check_dir_trust(dir, me)? {
            return Ok(None);
        }
        let dir_file = match Self::open_fd(dir) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = dir_file.metadata()?;
        check_dir_meta(dir, &meta, me)?;
        let verified = Self {
            path: dir.to_path_buf(),
            file: dir_file,
            dev: meta.dev(),
            ino: meta.ino(),
        };
        verified.verify_still_same(me)?;
        Ok(Some(verified))
    }

    /// Create `dir` (when absent) with exact mode 0700 without following a symlink on `dir`,
    /// then open it with `O_NOFOLLOW` and verify type, owner, mode, and path identity.
    fn ensure(dir: &Path, me: u32, create_ancestors: bool) -> io::Result<Self> {
        check_dir_trust(dir, me)?;
        if create_ancestors
            && let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
        {
            create_missing_ancestors(parent, me)?;
        }
        let created = match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e),
        };
        let dir_file = Self::open_fd(dir)?;
        let mut dir_meta = dir_file.metadata()?;
        if !dir_meta.is_dir() {
            return Err(not_dir_err(dir));
        }
        if created && dir_meta.uid() == me && (dir_meta.mode() & 0o777) != 0o700 {
            dir_file.set_permissions(fs::Permissions::from_mode(0o700))?;
            dir_meta = dir_file.metadata()?;
        }
        check_dir_meta(dir, &dir_meta, me)?;
        let verified = Self {
            path: dir.to_path_buf(),
            file: dir_file,
            dev: dir_meta.dev(),
            ino: dir_meta.ino(),
        };
        verified.verify_still_same(me)?;
        Ok(verified)
    }

    fn verify_still_same(&self, me: u32) -> io::Result<()> {
        check_dir_meta(&self.path, &self.file.metadata()?, me)?;
        let path_meta = fs::symlink_metadata(&self.path).map_err(|e| {
            store_changed_err(
                "session directory",
                &self.path,
                &format!("disappeared while in use ({e})"),
            )
        })?;
        check_dir_meta(&self.path, &path_meta, me)?;
        if (path_meta.dev(), path_meta.ino()) != (self.dev, self.ino) {
            return Err(store_changed_err(
                "session directory",
                &self.path,
                "changed identity while in use",
            ));
        }
        Ok(())
    }
}

fn open_private_lock(lock_path: &Path, me: u32) -> io::Result<File> {
    let lock_not_regular = || {
        let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
        store_refused(
            format!(
                "session lock file `{}` is not a regular file; run `{fix}` to use a private session directory",
                lock_path.display()
            ),
            fix,
        )
    };
    for attempt in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OPEN_REGULAR_FLAGS)
            .open(lock_path)
        {
            Ok(f) => {
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
                let meta = f.metadata()?;
                if !meta.is_file() {
                    return Err(lock_not_regular());
                }
                check_owner_and_mode("session lock file", lock_path, meta.uid(), meta.mode(), me)?;
                return Ok(f);
            }
            Err(e) if e.raw_os_error() == Some(ERRNO_ELOOP) => {
                let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
                return Err(store_refused(
                    format!(
                        "session lock file `{}` is a symbolic link; run `{fix}` to use a private session directory",
                        lock_path.display()
                    ),
                    fix,
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                match OpenOptions::new()
                    .write(true)
                    .custom_flags(OPEN_REGULAR_FLAGS)
                    .open(lock_path)
                {
                    Ok(f) => {
                        let meta = f.metadata()?;
                        if !meta.is_file() {
                            return Err(lock_not_regular());
                        }
                        check_owner_and_mode(
                            "session lock file",
                            lock_path,
                            meta.uid(),
                            meta.mode(),
                            me,
                        )?;
                        return Ok(f);
                    }
                    Err(open_err) if open_err.kind() == io::ErrorKind::NotFound && attempt == 0 => {
                        continue;
                    }
                    Err(open_err) if open_err.raw_os_error() == Some(ERRNO_ELOOP) => {
                        let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
                        return Err(store_refused(
                            format!(
                                "session lock file `{}` is a symbolic link; run `{fix}` to use a private session directory",
                                lock_path.display()
                            ),
                            fix,
                        ));
                    }
                    Err(open_err)
                        if open_err.raw_os_error() == Some(ERRNO_ENXIO)
                            || open_err.kind() == io::ErrorKind::IsADirectory =>
                    {
                        return Err(lock_not_regular());
                    }
                    Err(open_err) if open_err.kind() == io::ErrorKind::PermissionDenied => {
                        if let Ok(lmeta) = fs::symlink_metadata(lock_path) {
                            if lmeta.file_type().is_symlink() {
                                let fix = EXPORT_PRIVATE_STORE_FIX.to_string();
                                return Err(store_refused(
                                    format!(
                                        "session lock file `{}` is a symbolic link; run `{fix}` to use a private session directory",
                                        lock_path.display()
                                    ),
                                    fix,
                                ));
                            }
                            if !lmeta.is_file() {
                                return Err(lock_not_regular());
                            }
                            check_owner_and_mode(
                                "session lock file",
                                lock_path,
                                lmeta.uid(),
                                lmeta.mode(),
                                me,
                            )?;
                        }
                        return Err(open_err);
                    }
                    Err(open_err) => return Err(open_err),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "session lock file disappeared during open",
    ))
}

fn verify_lock_inode(
    lock_path: &Path,
    lock: &File,
    expected_id: (u64, u64),
    me: u32,
) -> io::Result<()> {
    let fd_meta = lock.metadata()?;
    check_lock_meta(lock_path, &fd_meta, me)?;
    let path_meta = fs::symlink_metadata(lock_path).map_err(|e| {
        store_changed_err(
            "session lock file",
            lock_path,
            &format!("disappeared while locked ({e})"),
        )
    })?;
    check_lock_meta(lock_path, &path_meta, me)?;
    if (path_meta.dev(), path_meta.ino()) != expected_id
        || (fd_meta.dev(), fd_meta.ino()) != expected_id
    {
        return Err(store_changed_err(
            "session lock file",
            lock_path,
            "changed identity while locked",
        ));
    }
    Ok(())
}

/// Acquire `flock` on `lock_path` and verify after locking that `store_dir`,
/// `sock_dir`, and `lock_path` still name the exact inode we locked. If `.lock`
/// was unlinked or replaced while waiting, drop the stale handle and retry.
fn lock_verified(
    store_dir: Option<&VerifiedDir>,
    sock_dir: &VerifiedDir,
    lock_path: &Path,
    me: u32,
    lock_timeout: Duration,
) -> io::Result<(File, (u64, u64))> {
    let deadline = Instant::now().checked_add(lock_timeout);
    for _ in 0..MAX_LOCK_VERIFY_ATTEMPTS {
        if let Some(sdir) = store_dir {
            sdir.verify_still_same(me)?;
        }
        sock_dir.verify_still_same(me)?;
        let lock = open_private_lock(lock_path, me)?;
        let remaining = deadline
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .unwrap_or(Duration::ZERO);
        lock_within(&lock, remaining)?;
        if let Some(sdir) = store_dir {
            sdir.verify_still_same(me)?;
        }
        sock_dir.verify_still_same(me)?;
        let fd_meta = lock.metadata()?;
        check_lock_meta(lock_path, &fd_meta, me)?;
        let lock_id = (fd_meta.dev(), fd_meta.ino());
        match fs::symlink_metadata(lock_path) {
            Ok(path_meta) => {
                check_lock_meta(lock_path, &path_meta, me)?;
                if (path_meta.dev(), path_meta.ino()) == lock_id {
                    return Ok((lock, lock_id));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Err(store_changed_err(
        "session lock file",
        lock_path,
        "changed repeatedly while acquiring lock",
    ))
}

#[cfg(test)]
fn keep_within(file: &Path, old: Option<&str>, lock_timeout: Duration) -> io::Result<String> {
    keep_in(None, file, old, false, lock_timeout).map(|saved| saved.secret)
}

/// The secret in this file, or a new one with this limit if there is none or only this
/// `old` one. Commands that run at the same time get the same.
#[cfg(test)]
fn keep_in(
    store: Option<&Path>,
    file: &Path,
    old: Option<&str>,
    read_only: bool,
    lock_timeout: Duration,
) -> io::Result<Saved> {
    keep_in_verified(store, None, file, None, old, read_only, lock_timeout).map(|kept| kept.saved)
}

/// What a session file says, and the identities (device, inode) of the store and of the
/// folder it is kept in.
struct Kept {
    saved: Saved,
    store_id: Option<(u64, u64)>,
    dir_id: (u64, u64),
}

/// The same, if the store and the folder are still the ones that were seen earlier.
fn keep_in_verified(
    store: Option<&Path>,
    expected_store_id: Option<(u64, u64)>,
    file: &Path,
    expected_dir_id: Option<(u64, u64)>,
    old: Option<&str>,
    read_only: bool,
    lock_timeout: Duration,
) -> io::Result<Kept> {
    change(
        store,
        expected_store_id,
        file,
        expected_dir_id,
        lock_timeout,
        |saved| {
            if let Some(saved) = saved.filter(|saved| Some(&*saved.secret) != old) {
                return Ok((saved, false));
            }
            let secret = new_secret()?;
            Ok((Saved { secret, read_only }, true))
        },
    )
}

/// What the file says in the end. `choose` sees what it says now, and tells whether its
/// answer has to be written. Nobody else changes the file meanwhile.
fn change(
    store: Option<&Path>,
    expected_store_id: Option<(u64, u64)>,
    file: &Path,
    expected_dir_id: Option<(u64, u64)>,
    lock_timeout: Duration,
    choose: impl FnOnce(Option<Saved>) -> io::Result<(Saved, bool)>,
) -> io::Result<Kept> {
    let me = current_uid()?;
    let dir = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let store_dir = match store {
        Some(store_path) => {
            let sdir = VerifiedDir::ensure(store_path, me, true)?;
            if expected_store_id.is_some_and(|expected| sdir.id() != expected) {
                return Err(store_changed_err(
                    "session directory",
                    store_path,
                    "changed identity while in use",
                ));
            }
            Some(sdir)
        }
        None => None,
    };
    let sock_dir = VerifiedDir::ensure(dir, me, store.is_none())?;
    if expected_dir_id.is_some_and(|expected| sock_dir.id() != expected) {
        return Err(store_changed_err(
            "session directory",
            dir,
            "changed identity while in use",
        ));
    }
    if let Some(ref sdir) = store_dir {
        sdir.verify_still_same(me)?;
    }
    // A principal has no name that starts so, because its dot would be written `%2e`.
    let lock_path = dir.join(".lock");
    let (lock, lock_id) =
        lock_verified(store_dir.as_ref(), &sock_dir, &lock_path, me, lock_timeout)?;
    let verify_all = || -> io::Result<()> {
        if let Some(ref sdir) = store_dir {
            sdir.verify_still_same(me)?;
        }
        sock_dir.verify_still_same(me)?;
        verify_lock_inode(&lock_path, &lock, lock_id, me)
    };

    verify_all()?;
    let existing = read(file)?;
    verify_all()?;
    let (saved, is_new) = choose(existing)?;
    let kept = Kept {
        saved,
        store_id: store_dir.as_ref().map(VerifiedDir::id),
        dir_id: sock_dir.id(),
    };
    if !is_new {
        return Ok(kept);
    }
    let new_path = dir.join(".new");
    verify_all()?;
    match fs::remove_file(&new_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    verify_all()?;
    let mut new = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(OPEN_REGULAR_FLAGS)
        .open(&new_path)?;
    new.set_permissions(fs::Permissions::from_mode(0o600))?;
    let new_meta = new.metadata()?;
    if !new_meta.is_file() {
        drop(new);
        drop(fs::remove_file(&new_path));
        return Err(store_changed_err(
            "session staging file",
            &new_path,
            "is not a regular file",
        ));
    }
    check_owner_and_mode(
        "session file",
        &new_path,
        new_meta.uid(),
        new_meta.mode(),
        me,
    )?;
    let new_id = (new_meta.dev(), new_meta.ino());
    // Without its secret, a name stays taken until the session ends.
    let limit = if kept.saved.read_only { READ_ONLY } else { "" };
    let line = format!("{}{limit}", kept.saved.secret);
    if let Err(e) = writeln!(new, "{line}").and_then(|()| new.sync_all()) {
        drop(new);
        drop(fs::remove_file(&new_path));
        return Err(e);
    }
    drop(new);
    verify_all()?;
    let staged_meta = fs::symlink_metadata(&new_path)?;
    if staged_meta.file_type().is_symlink()
        || !staged_meta.is_file()
        || (staged_meta.dev(), staged_meta.ino()) != new_id
    {
        return Err(store_changed_err(
            "session staging file",
            &new_path,
            "changed before install",
        ));
    }
    fs::rename(&new_path, file)?;
    verify_all()?;
    let installed_meta = fs::symlink_metadata(file)?;
    if installed_meta.file_type().is_symlink()
        || !installed_meta.is_file()
        || (installed_meta.dev(), installed_meta.ino()) != new_id
    {
        return Err(store_changed_err(
            "session file",
            file,
            "changed during install",
        ));
    }
    check_owner_and_mode(
        "session file",
        file,
        installed_meta.uid(),
        installed_meta.mode(),
        me,
    )?;
    sock_dir.file.sync_all()?;
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fos_59528_plane_session_socket_path_limit_exact_and_one_over() {
        let exact = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES - 1));
        assert_eq!(exact.len(), UNIX_SOCKET_PATH_MAX_BYTES);
        check_unix_socket_path(Path::new(&exact)).expect("exact-fit path must be accepted");

        let over = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES));
        assert_eq!(over.len(), UNIX_SOCKET_PATH_MAX_BYTES + 1);
        let err = check_unix_socket_path(Path::new(&over))
            .expect_err("path 1 byte over limit must be refused");
        assert_eq!(err.path, over);
        assert_eq!(err.len, UNIX_SOCKET_PATH_MAX_BYTES + 1);
        assert_eq!(err.limit, UNIX_SOCKET_PATH_MAX_BYTES);
        let msg = err.to_string();
        assert!(msg.contains(&over), "{msg}");
        assert!(
            msg.contains(&(UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string()),
            "{msg}"
        );
        assert!(
            msg.contains(&UNIX_SOCKET_PATH_MAX_BYTES.to_string()),
            "{msg}"
        );
        assert!(msg.contains("shorter"), "{msg}");
    }

    /// Without calling `check_unix_socket_path` inside `PlaneSession::kept_in`,
    /// direct callers get `NotFound` when `store` is `Some` and `Ok` when `store` is `None`.
    #[test]
    fn plane_session_kept_in_refuses_oversized_socket_path() {
        let exact = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES - 1));
        assert_eq!(exact.len(), UNIX_SOCKET_PATH_MAX_BYTES);
        PlaneSession::kept_in(None, Path::new(&exact), "ann")
            .expect("exact-fit socket path must be accepted when store is None");

        let over = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES));
        assert_eq!(over.len(), UNIX_SOCKET_PATH_MAX_BYTES + 1);
        for store in [Some(PathBuf::from("/tmp")), None] {
            let err = PlaneSession::kept_in(store, Path::new(&over), "ann")
                .expect_err("1-byte-over socket path must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err:?}");
            let too_long = err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<SocketPathTooLong>())
                .unwrap_or_else(|| panic!("expected SocketPathTooLong source, got {err:?}"));
            assert_eq!(too_long.path, over);
            assert_eq!(too_long.len, UNIX_SOCKET_PATH_MAX_BYTES + 1);
            assert_eq!(too_long.limit, UNIX_SOCKET_PATH_MAX_BYTES);
        }
    }

    #[test]
    fn plane_session_kept_in_refuses_symlinks_hardlinks_and_empty_principal() {
        use std::os::unix::fs::symlink;

        let dir = PathBuf::from("/tmp").join(format!(
            "ps-op-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let store = dir.join("store");
        let sub = dir.join("real");
        fs::create_dir_all(&sub).expect("create fixture dir");

        let oper = dir.join("oper.sock");
        let nerve = dir.join("nerve.sock");
        let sub_oper = sub.join("oper.sock");
        fs::write(&oper, "").expect("create oper.sock");
        fs::write(&nerve, "").expect("create nerve.sock");
        fs::write(&sub_oper, "").expect("create sub/oper.sock");

        let direct = dir.join("alias.sock");
        symlink(&oper, &direct).expect("direct symlink");
        let rel = dir.join("rel.sock");
        symlink("oper.sock", &rel).expect("relative symlink");
        let hop = dir.join("hop.sock");
        symlink(&direct, &hop).expect("chained symlink");
        let dir_link = dir.join("ldir");
        symlink(&sub, &dir_link).expect("parent dir symlink");
        let via_dir = dir_link.join("via.sock");
        symlink("oper.sock", &via_dir).expect("symlink inside symlinked dir");
        let hard = dir.join("hard.sock");
        fs::hard_link(&oper, &hard).expect("same-dir hard link");
        let dangling = dir.join("dangling.sock");
        symlink(dir.join("absent").join("oper.sock"), &dangling).expect("dangling symlink");
        let dangling_hop = dir.join("dhop.sock");
        symlink(&dangling, &dangling_hop).expect("chained dangling symlink");

        for (label, path) in [
            ("direct symlink", direct.as_path()),
            ("relative symlink", rel.as_path()),
            ("chained symlink", hop.as_path()),
            ("symlinked dir", via_dir.as_path()),
            ("same-dir hard link", hard.as_path()),
            ("dangling symlink", dangling.as_path()),
            ("chained dangling symlink", dangling_hop.as_path()),
        ] {
            for target_store in [Some(store.clone()), None] {
                let err = PlaneSession::kept_in(target_store.clone(), path, "alice").unwrap_err();
                assert!(
                    err.to_string().contains("fos approval vote"),
                    "{label} ({target_store:?}): unexpected error: {err}"
                );
                assert!(
                    !store.exists(),
                    "{label}: store must remain untouched after refusal"
                );
            }
        }

        let empty_err = PlaneSession::kept_in(Some(store.clone()), &nerve, "")
            .expect_err("empty principal must be refused");
        assert_eq!(empty_err.kind(), io::ErrorKind::InvalidInput);
        assert!(!store.exists());

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn plane_session_keep_times_out_when_lock_is_held() {
        let dir = PathBuf::from("/tmp").join(format!(
            "ps-lk-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create lock fixture dir");
        let holder = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(".lock"))
            .expect("open .lock");
        holder.try_lock().expect("acquire external .lock");

        let started = Instant::now();
        let err = keep_within(&dir.join("alice"), None, Duration::from_millis(80))
            .expect_err("keep_within must time out when .lock is held");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "lock timeout took too long: {:?}",
            started.elapsed()
        );

        drop(holder);
        let secret = keep_within(&dir.join("alice"), None, Duration::from_secs(1))
            .expect("keep_within must succeed once .lock is released");
        assert!(secret.starts_with(SECRET), "{secret}");

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn file_name_keeps_short_names_and_handles_exact_and_over_limit() {
        // Existing short names stay byte-for-byte unchanged so open sessions keep working.
        assert_eq!(file_name("ann"), "ann");
        assert_eq!(file_name("Ann"), "%41nn");
        assert_eq!(file_name("a.b"), "a.b");
        assert_eq!(file_name(".x"), "%2ex");

        // Exactly at the 200-byte limit (both plain and percent-encoded): not shortened.
        let exact_plain = "a".repeat(MAX_FILE_NAME_BYTES);
        assert_eq!(file_name(&exact_plain), exact_plain);
        assert!(!file_name(&exact_plain).contains(LONG_NAME_SEP));

        let exact_escaped = format!("{}aa", "A".repeat(66));
        let want_exact_escaped = format!("{}aa", "%41".repeat(66));
        assert_eq!(want_exact_escaped.len(), MAX_FILE_NAME_BYTES);
        assert_eq!(file_name(&exact_escaped), want_exact_escaped);
        assert!(!file_name(&exact_escaped).contains(LONG_NAME_SEP));

        // 1 byte over the 200-byte limit (plain and percent-encoded): shortened to <= 200 bytes
        // with readable prefix, separator, and full SHA-256 of the whole text.
        let over_plain = "a".repeat(MAX_FILE_NAME_BYTES + 1);
        let over_plain_name = file_name(&over_plain);
        assert_eq!(over_plain_name.len(), MAX_FILE_NAME_BYTES);
        assert_eq!(
            over_plain_name,
            format!(
                "{}{}{}",
                "a".repeat(MAX_LONG_PREFIX_BYTES),
                LONG_NAME_SEP,
                sha256_hex(over_plain.as_bytes())
            )
        );

        let over_escaped = "A".repeat(67);
        let over_escaped_name = file_name(&over_escaped);
        assert_eq!(over_escaped_name.len(), MAX_FILE_NAME_BYTES);
        assert_eq!(
            over_escaped_name,
            format!(
                "{}{}{}",
                "%41".repeat(MAX_LONG_PREFIX_BYTES / 3),
                LONG_NAME_SEP,
                sha256_hex(over_escaped.as_bytes())
            )
        );

        // Misaligned `%xx` boundary never chops an escape sequence in half.
        let misaligned = format!("a{}", "A".repeat(67));
        let misaligned_name = file_name(&misaligned);
        assert_eq!(misaligned_name.len(), MAX_FILE_NAME_BYTES - 2);
        assert_eq!(
            misaligned_name,
            format!(
                "a{}{}{}",
                "%41".repeat(44),
                LONG_NAME_SEP,
                sha256_hex(misaligned.as_bytes())
            )
        );
    }

    #[test]
    fn file_name_short_spoof_never_collides_with_shortened_long_name() {
        let long = "A".repeat(256);
        let long_digest = sha256_hex(long.as_bytes());
        let long_name = file_name(&long);
        assert!(long_name.len() <= MAX_FILE_NAME_BYTES);
        assert!(long_name.ends_with(&format!("{LONG_NAME_SEP}{long_digest}")));

        // A short name crafted to resemble `<prefix>+<sha256>` has its separator escaped.
        let short_spoof = format!("a{LONG_NAME_SEP}{long_digest}");
        let short_spoof_name = file_name(&short_spoof);
        assert_eq!(short_spoof_name, format!("a%2b{long_digest}"));
        assert!(!short_spoof_name.contains(LONG_NAME_SEP));
        assert_ne!(short_spoof_name, long_name);

        // Feeding the exact shortened filename back as a principal name still produces a distinct file.
        let exact_spoof_name = file_name(&long_name);
        assert!(exact_spoof_name.len() <= MAX_FILE_NAME_BYTES);
        assert_ne!(exact_spoof_name, long_name);

        let dir = PathBuf::from("/tmp").join(format!(
            "ps-sp-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let store = dir.join("store");
        let sock = dir.join("nerve.sock");
        fs::create_dir_all(&dir).expect("create spoof fixture dir");
        fs::write(&sock, "").expect("create dummy socket file");

        let introduce_one = |who: &str| {
            let mut s = PlaneSession::kept_in(Some(store.clone()), &sock, who).expect(who);
            assert_eq!(
                s.after(Some("SESSION_REQUIRED")).expect(who),
                Next::Introduce
            );
            s.secret().expect("secret").to_owned()
        };
        let sec_long = introduce_one(&long);
        let sec_short_spoof = introduce_one(&short_spoof);
        let sec_exact_spoof = introduce_one(&long_name);
        assert_ne!(sec_long, sec_short_spoof);
        assert_ne!(sec_long, sec_exact_spoof);
        assert_ne!(sec_short_spoof, sec_exact_spoof);
        assert_eq!(
            PlaneSession::kept_in(Some(store.clone()), &sock, &long)
                .unwrap()
                .secret(),
            Some(sec_long.as_str())
        );
        assert_eq!(
            PlaneSession::kept_in(Some(store.clone()), &sock, &short_spoof)
                .unwrap()
                .secret(),
            Some(sec_short_spoof.as_str())
        );
        assert_eq!(
            PlaneSession::kept_in(Some(store), &sock, &long_name)
                .unwrap()
                .secret(),
            Some(sec_exact_spoof.as_str())
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn plane_session_long_names_differing_in_last_char_stay_separate() {
        let name_a = format!("{}A", "A".repeat(255));
        let name_b = format!("{}B", "A".repeat(255));
        let file_a = file_name(&name_a);
        let file_b = file_name(&name_b);
        assert!(file_a.len() <= MAX_FILE_NAME_BYTES);
        assert!(file_b.len() <= MAX_FILE_NAME_BYTES);
        assert_ne!(file_a, file_b);

        let dir = PathBuf::from("/tmp").join(format!(
            "ps-diff-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let store = dir.join("store");
        let sock = dir.join("nerve.sock");
        fs::create_dir_all(&dir).expect("create diff fixture dir");
        fs::write(&sock, "").expect("create dummy socket file");

        let mut sess_a = PlaneSession::kept_in(Some(store.clone()), &sock, &name_a).unwrap();
        assert_eq!(
            sess_a.after(Some("SESSION_REQUIRED")).unwrap(),
            Next::Introduce
        );
        let sec_a1 = sess_a.secret().unwrap().to_owned();

        let mut sess_b = PlaneSession::kept_in(Some(store.clone()), &sock, &name_b).unwrap();
        assert_eq!(
            sess_b.after(Some("SESSION_REQUIRED")).unwrap(),
            Next::Introduce
        );
        let sec_b1 = sess_b.secret().unwrap().to_owned();
        assert_ne!(sec_a1, sec_b1);

        // Ending `name_a` rotates only `name_a`'s file; `name_b` keeps its secret untouched.
        assert_eq!(
            sess_a.after(Some("SESSION_ENDED")).unwrap(),
            Next::Introduce
        );
        let sec_a2 = sess_a.secret().unwrap().to_owned();
        assert_ne!(sec_a2, sec_a1);
        assert_eq!(
            PlaneSession::kept_in(Some(store.clone()), &sock, &name_a)
                .unwrap()
                .secret(),
            Some(sec_a2.as_str())
        );
        assert_eq!(
            PlaneSession::kept_in(Some(store), &sock, &name_b)
                .unwrap()
                .secret(),
            Some(sec_b1.as_str())
        );

        drop(fs::remove_dir_all(&dir));
    }

    /// The file says whether a session can only read. The next session in its place can do
    /// no more, unless the user asks for that (`fos-j446s`).
    #[test]
    fn fos_j446s_a_session_file_keeps_the_limit() {
        let dir = PathBuf::from("/tmp").join(format!("r{:x}{:08x}", std::process::id(), unique()));
        let (store, sock) = (dir.join("store"), dir.join("nerve.sock"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(&sock, "").unwrap();
        let open = || PlaneSession::kept_in(Some(store.clone()), &sock, "eve").unwrap();
        let file = open().file.unwrap();
        let said = || fs::read_to_string(&file).unwrap();
        let limited = |own: &PlaneSession| format!("{} read-only\n", own.secret().unwrap());

        // The user asks for one that can only read, and there is none yet.
        let mut own = open();
        own.register_as(true);
        assert_eq!(
            own.after(Some("SESSION_REQUIRED")).unwrap(),
            Next::Introduce
        );
        own.registered().unwrap();
        assert!(own.read_only());
        assert_eq!(said(), limited(&own));

        // The server is a new one, and later the session is over.
        let mut later = open();
        assert_eq!(
            later.after(Some("SESSION_UNKNOWN")).unwrap(),
            Next::Introduce
        );
        assert!(later.read_only() && later.secret() == own.secret());
        assert_eq!(later.after(Some("SESSION_ENDED")).unwrap(), Next::Introduce);
        assert!(later.read_only() && later.secret() != own.secret());
        assert_eq!(said(), limited(&later));

        // To ask for all rights does nothing while that session lasts.
        let mut wide = open();
        wide.register_as(false);
        assert_eq!(wide.after(Some("SESSION_MISMATCH")).unwrap(), Next::Answer);
        assert_eq!(said(), limited(&later));
        assert_eq!(wide.after(Some("SESSION_ENDED")).unwrap(), Next::Introduce);
        assert!(!wide.read_only() && wide.secret() != later.secret());
        assert_eq!(said(), format!("{}\n", wide.secret().unwrap()));

        // A server that did not know this secret took it as read-only at once. While a
        // folder is where the new file goes, the old one stays, and then the same call
        // changes it.
        let in_the_way = file.with_file_name(".new");
        fs::create_dir(&in_the_way).unwrap();
        let mut again = open();
        again.register_as(true);
        let unkept = again.registered().unwrap_err();
        assert!(
            unkept.message.contains("next session may have all rights"),
            "{unkept:?}"
        );
        assert!(unkept.fix.is_none() && !again.read_only(), "{unkept:?}");
        assert_eq!(said(), format!("{}\n", wide.secret().unwrap()));
        fs::remove_dir(&in_the_way).unwrap();
        // The advice to take another folder would not help this session.
        let lock = file.with_file_name(".lock");
        fs::rename(&lock, dir.join("lock")).unwrap();
        std::os::unix::fs::symlink(dir.join("lock"), &lock).unwrap();
        let unkept = again.registered().unwrap_err();
        assert!(unkept.message.contains("symbolic link"), "{unkept:?}");
        assert!(unkept.fix.is_none() && !open().read_only(), "{unkept:?}");
        fs::remove_file(&lock).unwrap();
        again.registered().unwrap();
        assert!(again.secret() == wide.secret() && open().read_only());
        assert_eq!(said(), limited(&again));

        // Meanwhile another command took the next secret, and its limit stays.
        let mut late = open();
        late.register_as(false);
        let mut other = open();
        assert_eq!(other.after(Some("SESSION_ENDED")).unwrap(), Next::Introduce);
        late.registered().unwrap();
        assert_eq!(said(), limited(&other));

        // Anything else beside the secret is no session, and so none with all rights.
        for wrong in [" read-onl", " read-only x", "read-only", " full"] {
            fs::write(&file, format!("{}{wrong}\n", other.secret().unwrap())).unwrap();
            let found = open();
            assert!(found.secret().is_none() && !found.read_only(), "{wrong}");
        }
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn plane_session_256_capitals_and_long_socket_dir_work_from_intro_to_end() {
        use std::os::unix::fs::symlink;

        let dir =
            PathBuf::from("/tmp").join(format!("p{:x}{:08x}", std::process::id(), unique() as u32));
        fs::create_dir(&dir).expect("create fixture dir");
        // The real socket path is as long as a socket path may be, almost all of it
        // capitals, so its unshortened percent-encoding exceeds 255 bytes.
        let real_dir = fs::canonicalize(&dir).expect("canonicalize fixture dir");
        let room = UNIX_SOCKET_PATH_MAX_BYTES - real_dir.as_os_str().len() - "//S".len();
        let deep = dir.join("A".repeat(room));
        let real_sock = deep.join("S");
        let short_sock = dir.join("s.sock");
        let store = dir.join("store");
        fs::create_dir_all(&deep).expect("create deep socket dir");
        fs::write(&real_sock, "").expect("create dummy socket target");
        symlink(&real_sock, &short_sock).expect("create short socket symlink");

        let canon_sock = fs::canonicalize(&short_sock).expect("canonicalize socket");
        assert_eq!(canon_sock.as_os_str().len(), UNIX_SOCKET_PATH_MAX_BYTES);
        let canon_str = canon_sock.to_string_lossy();
        let raw_sock_encoded_len: usize = canon_str
            .bytes()
            .enumerate()
            .map(|(at, b)| match b {
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => 1,
                b'.' if at > 0 => 1,
                _ => 3,
            })
            .sum();
        assert!(
            raw_sock_encoded_len > 255,
            "fixture socket encoding must exceed 255 bytes without shortening: {raw_sock_encoded_len}"
        );

        let principal = "A".repeat(256);
        let mut first =
            PlaneSession::kept_in(Some(store.clone()), &short_sock, &principal).expect("open 256A");
        assert!(first.secret().is_none());
        assert!(!store.exists());

        // Introduction writes the secret into the shortened socket dir + shortened principal file.
        assert_eq!(
            first.after(Some("SESSION_REQUIRED")).expect("introduce"),
            Next::Introduce
        );
        let sec1 = first.secret().expect("first secret").to_owned();
        assert!(sec1.starts_with(SECRET), "{sec1}");

        // A second command reads the kept secret back cleanly.
        let second =
            PlaneSession::kept_in(Some(store.clone()), &short_sock, &principal).expect("reopen");
        assert_eq!(second.secret(), Some(sec1.as_str()));

        // Ending the session replaces the secret and persists the replacement.
        assert_eq!(
            first.after(Some("SESSION_ENDED")).expect("end and replace"),
            Next::Introduce
        );
        let sec2 = first.secret().expect("second secret").to_owned();
        assert_ne!(sec2, sec1);
        let third = PlaneSession::kept_in(Some(store.clone()), &short_sock, &principal)
            .expect("reopen after end");
        assert_eq!(third.secret(), Some(sec2.as_str()));

        // Verify the on-disk folder and file names both stay <= 200 bytes with full SHA-256
        // suffixes, proper 0o700 / 0o600 permissions, and no leftover `.new`.
        let sock_dirs: Vec<PathBuf> = fs::read_dir(&store)
            .expect("read store")
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(sock_dirs.len(), 1, "{sock_dirs:?}");
        let sock_dir_name = sock_dirs[0].file_name().unwrap().to_str().unwrap();
        assert!(sock_dir_name.len() <= MAX_FILE_NAME_BYTES);
        assert!(sock_dir_name.ends_with(&format!(
            "{LONG_NAME_SEP}{}",
            sha256_hex(canon_str.as_bytes())
        )));
        assert_eq!(
            fs::metadata(&sock_dirs[0]).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let mut entries: Vec<String> = fs::read_dir(&sock_dirs[0])
            .expect("read socket session dir")
            .map(|e| e.unwrap().file_name().to_str().unwrap().to_owned())
            .collect();
        entries.sort();
        let want_file = file_name(&principal);
        assert!(want_file.len() <= MAX_FILE_NAME_BYTES);
        let mut want_entries = vec![".lock".to_owned(), want_file.clone()];
        want_entries.sort();
        assert_eq!(entries, want_entries);
        assert_eq!(
            fs::metadata(sock_dirs[0].join(&want_file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn plane_session_non_utf8_socket_paths_stay_apart() {
        use std::ffi::OsStr;

        // Distinct invalid UTF-8 byte sequences (and the U+FFFD replacement char) must produce
        // distinct folder names for both short and shortened (>200 encoded bytes) socket paths.
        let p_80 = file_name_bytes(b"/tmp/p\x80/nerve.sock");
        let p_81 = file_name_bytes(b"/tmp/p\x81/nerve.sock");
        let p_fffd = file_name_bytes("/tmp/p\u{fffd}/nerve.sock".as_bytes());
        assert_ne!(p_80, p_81);
        assert_ne!(p_80, p_fffd);
        assert_ne!(p_81, p_fffd);
        assert!(p_80.contains("%80"), "{p_80}");
        assert!(p_81.contains("%81"), "{p_81}");

        let mut long_80 = vec![b'A'; 80];
        long_80.push(0x80);
        let mut long_81 = vec![b'A'; 80];
        long_81.push(0x81);
        let long_name_80 = file_name_bytes(&long_80);
        let long_name_81 = file_name_bytes(&long_81);
        assert!(long_name_80.len() <= MAX_FILE_NAME_BYTES);
        assert!(long_name_81.len() <= MAX_FILE_NAME_BYTES);
        assert_ne!(long_name_80, long_name_81);

        // On filesystems that allow raw non-UTF-8 path components (such as Linux ext4/tmpfs),
        // prove `PlaneSession::kept_in` isolates two sockets whose paths differ only by raw
        // invalid UTF-8 bytes.
        let base = PathBuf::from("/tmp").join(format!(
            "ps-raw-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let dir_a = base.join(OsStr::from_bytes(b"p\x80"));
        let dir_b = base.join(OsStr::from_bytes(b"p\x81"));
        let store = base.join("store");
        let created = fs::create_dir_all(&dir_a).and_then(|()| fs::create_dir_all(&dir_b));
        #[cfg(target_os = "linux")]
        if let Err(err) = &created {
            panic!("Linux tmpfs/ext4 must allow raw non-UTF-8 directory components: {err}");
        }
        if created.is_ok() {
            let sock_a = dir_a.join("nerve.sock");
            let sock_b = dir_b.join("nerve.sock");
            fs::write(&sock_a, "").expect("create sock_a");
            fs::write(&sock_b, "").expect("create sock_b");

            let mut sess_a =
                PlaneSession::kept_in(Some(store.clone()), &sock_a, "alice").expect("open sess_a");
            assert_eq!(
                sess_a.after(Some("SESSION_REQUIRED")).expect("init sess_a"),
                Next::Introduce
            );
            let sec_a = sess_a.secret().expect("sec_a").to_owned();

            // `sock_b` must not inherit `sock_a`'s session folder or secret.
            let mut sess_b =
                PlaneSession::kept_in(Some(store.clone()), &sock_b, "alice").expect("open sess_b");
            assert_eq!(
                sess_b.secret(),
                None,
                "distinct non-UTF-8 socket path must not share session file"
            );
            assert_eq!(
                sess_b.after(Some("SESSION_REQUIRED")).expect("init sess_b"),
                Next::Introduce
            );
            let sec_b = sess_b.secret().expect("sec_b").to_owned();
            assert_ne!(sec_a, sec_b);

            let mut folders: Vec<PathBuf> = fs::read_dir(&store)
                .expect("read store")
                .map(|e| e.unwrap().path())
                .collect();
            folders.sort();
            assert_eq!(folders.len(), 2, "expected two socket folders: {folders:?}");
        }
        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_keep_recreates_leftover_new_with_0600_and_ignores_symlink() {
        use std::os::unix::fs::symlink;

        let dir = PathBuf::from("/tmp").join(format!(
            "ps-new-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create fixture dir");

        // 1. A leftover `.new` with permissive 0o644 mode must be unlinked and recreated as
        //    0o600 so the renamed session file never inherits permissive permissions.
        let new_path = dir.join(".new");
        fs::write(&new_path, "stale-leftover\n").expect("seed leftover .new");
        fs::set_permissions(&new_path, fs::Permissions::from_mode(0o644))
            .expect("chmod leftover .new");
        let alice_file = dir.join("alice");
        let sec_alice = keep_within(&alice_file, None, Duration::from_secs(1)).expect("keep alice");
        assert!(sec_alice.starts_with(SECRET), "{sec_alice}");
        assert!(!new_path.exists(), "staging .new must be renamed away");
        let alice_mode = fs::symlink_metadata(&alice_file)
            .expect("stat alice")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            alice_mode, 0o600,
            "session file must be 0600, not inherit leftover .new mode"
        );
        let kept = |secret: String| {
            Some(Saved {
                secret,
                read_only: false,
            })
        };
        assert_eq!(read(&alice_file).unwrap(), kept(sec_alice));

        // 2. A leftover `.new` symlink must be unlinked, never followed to overwrite its target.
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "untouched").expect("create decoy");
        symlink(&decoy, &new_path).expect("seed symlink .new");
        let bob_file = dir.join("bob");
        let sec_bob = keep_within(&bob_file, None, Duration::from_secs(1)).expect("keep bob");
        assert!(sec_bob.starts_with(SECRET), "{sec_bob}");
        assert!(!new_path.exists(), "staging .new must be renamed away");
        assert_eq!(
            fs::read_to_string(&decoy).expect("read decoy"),
            "untouched",
            "symlink target must remain untouched"
        );
        let bob_meta = fs::symlink_metadata(&bob_file).expect("lstat bob");
        assert!(
            bob_meta.file_type().is_file(),
            "session file must be a regular file, not a symlink"
        );
        assert_eq!(bob_meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(read(&bob_file).unwrap(), kept(sec_bob));

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn plane_session_refuses_foreign_or_writable_dirs_and_files_with_fix() {
        use std::os::unix::fs::symlink;

        let me = current_uid().expect("current uid");
        let other_uid = me.wrapping_add(1);
        let foreign_dir_err = check_owner_and_mode(
            "session directory",
            Path::new("/tmp/foreign-sessions"),
            other_uid,
            0o700,
            me,
        )
        .expect_err("foreign directory must be refused");
        assert_eq!(foreign_dir_err.kind(), io::ErrorKind::PermissionDenied);
        let msg = foreign_dir_err.to_string();
        assert!(msg.contains("FOS_SESSION_DIR"), "{msg}");
        assert!(msg.contains(&other_uid.to_string()), "{msg}");

        let foreign_file_err = check_owner_and_mode(
            "session file",
            Path::new("/tmp/foreign-sessions/alice"),
            other_uid,
            0o600,
            me,
        )
        .expect_err("foreign session file must be refused");
        assert_eq!(foreign_file_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(foreign_file_err.to_string().contains("FOS_SESSION_DIR"));

        let base = PathBuf::from("/tmp").join(format!(
            "ps-perm-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let sock = base.join("nerve.sock");
        fs::create_dir_all(&base).expect("create fixture root");
        fs::write(&sock, "").expect("create dummy socket");

        if me != 0 {
            // Root-owned `/` must be refused as a foreign-owned session store.
            let root_err = PlaneSession::kept_in(Some(PathBuf::from("/")), &sock, "alice")
                .expect_err("root-owned store must be refused for non-root caller");
            assert_eq!(root_err.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                root_err.to_string().contains("FOS_SESSION_DIR"),
                "{root_err}"
            );
        }

        // Group-writable and world-writable session stores must be refused with chmod advice.
        for mode in [0o720, 0o702, 0o777] {
            let store = base.join(format!("store-{mode:o}"));
            fs::create_dir_all(&store).expect("create writable store");
            fs::set_permissions(&store, fs::Permissions::from_mode(mode)).expect("chmod store");
            let err = PlaneSession::kept_in(Some(store.clone()), &sock, "alice")
                .expect_err("writable store must be refused");
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "{mode:o}: {err}"
            );
            assert!(err.to_string().contains("chmod 700"), "{mode:o}: {err}");
            fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("restore store");
        }

        // Symlinked session store must be refused.
        let real_store = base.join("real-store");
        fs::create_dir_all(&real_store).expect("create real store");
        fs::set_permissions(&real_store, fs::Permissions::from_mode(0o700)).expect("chmod real");
        let link_store = base.join("link-store");
        symlink(&real_store, &link_store).expect("symlink store");
        let link_err = PlaneSession::kept_in(Some(link_store), &sock, "alice")
            .expect_err("symlink store must be refused");
        assert_eq!(link_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            link_err.to_string().contains("FOS_SESSION_DIR"),
            "{link_err}"
        );

        // Group-writable or world-writable session file or `.lock` must be refused with chmod 600.
        let good_store = base.join("good-store");
        let mut sess =
            PlaneSession::kept_in(Some(good_store.clone()), &sock, "alice").expect("open session");
        assert_eq!(
            sess.after(Some("SESSION_REQUIRED")).expect("seed session"),
            Next::Introduce
        );
        let sock_dir = fs::read_dir(&good_store)
            .expect("read store")
            .next()
            .expect("socket dir")
            .expect("entry")
            .path();
        let alice_file = sock_dir.join("alice");
        let lock_file = sock_dir.join(".lock");

        for mode in [0o620, 0o602, 0o666] {
            fs::set_permissions(&alice_file, fs::Permissions::from_mode(mode))
                .expect("chmod session file");
            let err = PlaneSession::kept_in(Some(good_store.clone()), &sock, "alice")
                .expect_err("writable session file must be refused");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("chmod 600"), "{err}");
            fs::set_permissions(&alice_file, fs::Permissions::from_mode(0o600))
                .expect("restore session file");

            fs::set_permissions(&lock_file, fs::Permissions::from_mode(mode))
                .expect("chmod lock file");
            let lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
                .expect_err("writable lock file must be refused");
            assert_eq!(lock_err.kind(), io::ErrorKind::PermissionDenied);
            assert!(lock_err.to_string().contains("chmod 600"), "{lock_err}");
            fs::set_permissions(&lock_file, fs::Permissions::from_mode(0o600))
                .expect("restore lock file");
        }

        // Socket subdir itself writable by others must be refused on both read and keep.
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o777)).expect("chmod sock_dir");
        let dir_err = PlaneSession::kept_in(Some(good_store.clone()), &sock, "alice")
            .expect_err("writable socket subdir must be refused");
        assert_eq!(dir_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(dir_err.to_string().contains("chmod 700"), "{dir_err}");
        let keep_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("keep_within must refuse writable socket subdir");
        assert_eq!(keep_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(keep_err.to_string().contains("chmod 700"), "{keep_err}");
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).expect("restore dir");

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_refuses_symlinks_and_fifos_on_lock_and_file_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let base = PathBuf::from("/tmp").join(format!(
            "ps-symfifo-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let dir = base.join("dir");
        fs::create_dir_all(&dir).expect("create dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");

        // 1. Symlink in place of `.lock` must be refused and never touch its target.
        let decoy_lock = base.join("decoy-lock.txt");
        fs::write(&decoy_lock, "untouched-lock").expect("write decoy lock");
        let lock_path = dir.join(".lock");
        symlink(&decoy_lock, &lock_path).expect("symlink .lock");
        let err = keep_within(&dir.join("alice"), None, Duration::from_secs(1))
            .expect_err("symlink .lock must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(
            fs::read_to_string(&decoy_lock).expect("read decoy lock"),
            "untouched-lock"
        );
        fs::remove_file(&lock_path).expect("remove symlink .lock");

        // 2. Symlink in place of session file must be refused by both `read` and `keep_within`.
        let foreign_secret = format!("{SECRET}{}", "a".repeat(DIGITS));
        let decoy_secret = base.join("other-secret");
        fs::write(&decoy_secret, format!("{foreign_secret}\n")).expect("write decoy secret");
        fs::set_permissions(&decoy_secret, fs::Permissions::from_mode(0o600)).expect("chmod decoy");
        let alice_file = dir.join("alice");
        symlink(&decoy_secret, &alice_file).expect("symlink session file");
        let read_err = read(&alice_file).expect_err("symlink session file must be refused on read");
        assert_eq!(
            read_err.kind(),
            io::ErrorKind::PermissionDenied,
            "{read_err}"
        );
        assert!(read_err.to_string().contains("symbolic link"), "{read_err}");
        let keep_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("symlink session file must be refused on keep");
        assert_eq!(
            keep_err.kind(),
            io::ErrorKind::PermissionDenied,
            "{keep_err}"
        );
        assert_eq!(
            fs::read_to_string(&decoy_secret).expect("read decoy secret"),
            format!("{foreign_secret}\n")
        );
        fs::remove_file(&alice_file).expect("remove symlink alice");

        // 3. FIFO in place of session file or `.lock` must fail promptly without blocking.
        let mkfifo_file = Command::new("mkfifo")
            .arg(&alice_file)
            .status()
            .expect("invoke mkfifo for session file");
        assert!(mkfifo_file.success(), "mkfifo failed for session file");
        let started = Instant::now();
        let fifo_read_err = read(&alice_file).expect_err("FIFO session file must be refused");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO read blocked: {:?}",
            started.elapsed()
        );
        assert_eq!(
            fifo_read_err.kind(),
            io::ErrorKind::PermissionDenied,
            "{fifo_read_err}"
        );
        fs::remove_file(&alice_file).expect("remove FIFO session file");

        if lock_path.exists() {
            fs::remove_file(&lock_path).expect("remove regular .lock");
        }
        let mkfifo_lock = Command::new("mkfifo")
            .arg(&lock_path)
            .status()
            .expect("invoke mkfifo for .lock");
        assert!(mkfifo_lock.success(), "mkfifo failed for .lock");
        let started = Instant::now();
        let fifo_lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("FIFO .lock must be refused");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO .lock blocked: {:?}",
            started.elapsed()
        );
        assert_eq!(
            fifo_lock_err.kind(),
            io::ErrorKind::PermissionDenied,
            "{fifo_lock_err}"
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_treats_uppercase_hex_as_absent_and_keeps_checked_socket_path() {
        use std::os::unix::fs::symlink;

        let base = PathBuf::from("/tmp").join(format!(
            "ps-hex-sock-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let store = base.join("store");
        fs::create_dir_all(&dir_a).expect("create dir_a");
        fs::create_dir_all(&dir_b).expect("create dir_b");
        let sock_a = dir_a.join("nerve.sock");
        let sock_b = dir_b.join("nerve.sock");
        fs::write(&sock_a, "").expect("create sock_a");
        fs::write(&sock_b, "").expect("create sock_b");
        let link = base.join("link.sock");
        symlink(&sock_a, &link).expect("symlink link -> sock_a");

        // 1. Checked socket path stays pinned to sock_a even after symlink is repointed to sock_b.
        let mut sess =
            PlaneSession::kept_in(Some(store.clone()), &link, "alice").expect("open via link");
        let canon_a = fs::canonicalize(&sock_a).expect("canon a");
        assert_eq!(sess.socket(), Some(canon_a.as_path()));
        fs::remove_file(&link).expect("unlink");
        symlink(&sock_b, &link).expect("repoint link -> sock_b");
        assert_eq!(
            sess.socket(),
            Some(canon_a.as_path()),
            "checked socket path must not change when symlink is repointed"
        );

        // 2. Uppercase-hex secret on disk is treated as absent and replaced with lowercase hex.
        assert_eq!(
            sess.after(Some("SESSION_REQUIRED")).expect("init session"),
            Next::Introduce
        );
        let sock_dir = fs::read_dir(&store)
            .expect("read store")
            .next()
            .expect("socket dir")
            .expect("entry")
            .path();
        let alice_file = sock_dir.join("alice");
        let upper_secret = format!("{SECRET}{}", "A".repeat(DIGITS));
        fs::write(&alice_file, format!("{upper_secret}\n")).expect("write uppercase secret");
        fs::set_permissions(&alice_file, fs::Permissions::from_mode(0o600)).expect("chmod file");

        let mut reopened =
            PlaneSession::kept_in(Some(store.clone()), &sock_a, "alice").expect("reopen");
        assert_eq!(
            reopened.secret(),
            None,
            "uppercase-hex secret must be treated as absent"
        );
        assert_eq!(
            reopened
                .after(Some("SESSION_REQUIRED"))
                .expect("replace uppercase secret"),
            Next::Introduce
        );
        let fresh = reopened.secret().expect("fresh secret").to_owned();
        let digits = fresh.strip_prefix(SECRET).expect("secret prefix");
        assert_eq!(digits.len(), DIGITS);
        assert!(
            digits
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
            "replacement secret must be lowercase hex: {fresh}"
        );
        assert_eq!(
            PlaneSession::kept_in(Some(store), &sock_a, "alice")
                .expect("reopen fresh")
                .secret(),
            Some(fresh.as_str())
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_refuses_short_symlink_to_overlong_real_path_with_real_path_and_len() {
        use std::os::unix::fs::symlink;

        let tag = format!("ps-long-{}-{:08x}", std::process::id(), unique() as u32);
        let base = PathBuf::from("/tmp").join(&tag);
        let long_dir = base.join("a".repeat(UNIX_SOCKET_PATH_MAX_BYTES + 16));
        let store = base.join("store");
        fs::create_dir_all(&long_dir).expect("create long dir");
        fs::create_dir_all(&store).expect("create store");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod store");

        let real_sock = long_dir.join("nerve.sock");
        fs::write(&real_sock, "").expect("create real target");
        let canon_real = fs::canonicalize(&real_sock).expect("canon real target");
        let real_len = canon_real.as_os_str().as_bytes().len();
        assert!(
            real_len > UNIX_SOCKET_PATH_MAX_BYTES,
            "canonical socket path must exceed sun_path limit"
        );

        let short_link = base.join("s.sock");
        symlink(&real_sock, &short_link).expect("symlink s.sock -> long/nerve.sock");
        check_unix_socket_path(&short_link).expect("short symlink fits sun_path");

        for s in [Some(store.clone()), None] {
            let err = PlaneSession::kept_in(s, &short_link, "alice")
                .expect_err("short symlink to overlong real path must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err:?}");
            let too_long = socket_path_too_long(&err)
                .unwrap_or_else(|| panic!("expected SocketPathTooLong source, got {err:?}"));
            assert_eq!(too_long.path, canon_real.display().to_string());
            assert_eq!(too_long.len, real_len);
            assert_eq!(too_long.limit, UNIX_SOCKET_PATH_MAX_BYTES);
            let msg = err.to_string();
            assert!(msg.contains(&canon_real.display().to_string()), "{msg}");
            assert!(msg.contains(&real_len.to_string()), "{msg}");
        }

        // Verify `session_store_refused` extracts exact chmod/rm fix commands.
        let good_sock = base.join("nerve.sock");
        fs::write(&good_sock, "").expect("create good sock");

        fs::set_permissions(&store, fs::Permissions::from_mode(0o770)).expect("chmod 0770");
        let dir_err = PlaneSession::kept_in(Some(store.clone()), &good_sock, "alice")
            .expect_err("0770 store must be refused");
        let dir_refused = session_store_refused(&dir_err).expect("SessionStoreRefused for dir");
        assert_eq!(dir_refused.fix, format!("chmod 700 {}", store.display()));
        assert!(dir_refused.message.contains(&dir_refused.fix));
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("restore 0700");

        let link_store = base.join("link-store");
        symlink(&store, &link_store).expect("symlink store");
        let sym_err = PlaneSession::kept_in(Some(link_store.clone()), &good_sock, "alice")
            .expect_err("symlink store must be refused");
        let sym_refused = session_store_refused(&sym_err).expect("SessionStoreRefused for link");
        assert_eq!(sym_refused.fix, format!("rm {}", link_store.display()));

        let mut sess =
            PlaneSession::kept_in(Some(store.clone()), &good_sock, "alice").expect("open session");
        assert_eq!(
            sess.after(Some("SESSION_REQUIRED")).expect("seed session"),
            Next::Introduce
        );
        let sock_dir = fs::read_dir(&store)
            .expect("read store")
            .next()
            .expect("sock_dir")
            .expect("entry")
            .path();
        let alice_file = sock_dir.join("alice");
        fs::set_permissions(&alice_file, fs::Permissions::from_mode(0o660)).expect("chmod 0660");
        let file_err = PlaneSession::kept_in(Some(store.clone()), &good_sock, "alice")
            .expect_err("0660 file must be refused");
        let file_refused = session_store_refused(&file_err).expect("SessionStoreRefused for file");
        assert_eq!(
            file_refused.fix,
            format!("chmod 600 {}", alice_file.display())
        );
        assert!(file_refused.message.contains(&file_refused.fix));

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_refuses_group_or_other_readable_modes_and_never_advises_removing_lock() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let base = PathBuf::from("/tmp").join(format!(
            "ps-priv-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let sock = base.join("nerve.sock");
        fs::create_dir_all(&base).expect("create base");
        fs::write(&sock, "").expect("create dummy socket");

        // 1. Any group or other bit (read, execute, or write) on store or sock_dir is refused with chmod 700.
        for mode in [0o755, 0o750, 0o740, 0o710, 0o705, 0o704, 0o701] {
            let store = base.join(format!("dir with space {mode:o}"));
            fs::create_dir_all(&store).expect("create loose store");
            fs::set_permissions(&store, fs::Permissions::from_mode(mode)).expect("chmod store");
            let err = PlaneSession::kept_in(Some(store.clone()), &sock, "alice")
                .expect_err("group/other-accessible store must be refused");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            let refused = session_store_refused(&err).expect("SessionStoreRefused");
            assert_eq!(
                refused.fix,
                format!("chmod 700 '{}'", store.display()),
                "path with spaces must be shell-quoted"
            );
            assert!(
                !refused.fix.contains("/path/to/"),
                "no placeholder path: {}",
                refused.fix
            );
            fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("restore store");
        }

        // 2. Group/other-readable session file and `.lock` are refused with chmod 600, and `.lock`
        //    never advises removing the lock file.
        let good_store = base.join("good-store");
        let mut sess =
            PlaneSession::kept_in(Some(good_store.clone()), &sock, "alice").expect("open session");
        assert_eq!(
            sess.after(Some("SESSION_REQUIRED")).expect("seed session"),
            Next::Introduce
        );
        let sock_dir = fs::read_dir(&good_store)
            .expect("read store")
            .next()
            .expect("sock_dir")
            .expect("entry")
            .path();
        let alice_file = sock_dir.join("alice");
        let lock_file = sock_dir.join(".lock");

        for mode in [0o644, 0o640, 0o604, 0o610, 0o601] {
            fs::set_permissions(&alice_file, fs::Permissions::from_mode(mode)).expect("chmod file");
            let err = PlaneSession::kept_in(Some(good_store.clone()), &sock, "alice")
                .expect_err("group/other-accessible session file must be refused");
            let refused = session_store_refused(&err).expect("SessionStoreRefused");
            assert_eq!(refused.fix, format!("chmod 600 {}", alice_file.display()));
            fs::set_permissions(&alice_file, fs::Permissions::from_mode(0o600)).expect("restore");

            fs::set_permissions(&lock_file, fs::Permissions::from_mode(mode)).expect("chmod lock");
            let lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
                .expect_err("group/other-accessible lock file must be refused");
            let lock_refused = session_store_refused(&lock_err).expect("SessionStoreRefused");
            assert_eq!(
                lock_refused.fix,
                format!("chmod 600 {}", lock_file.display())
            );
            let msg_lower = lock_refused.message.to_ascii_lowercase();
            assert!(
                !msg_lower.contains("remove") && !msg_lower.contains("rm "),
                "lock refusal must never advise removing .lock: {}",
                lock_refused.message
            );
            fs::set_permissions(&lock_file, fs::Permissions::from_mode(0o600)).expect("restore");
        }

        // 3. Foreign uid, directory in place of session file, and symlink/directory/FIFO in place of
        //    `.lock` emit a concrete runnable fix with no placeholder path and never advise `rm .lock`.
        let me = current_uid().expect("uid");
        let foreign_err = check_owner_and_mode(
            "session directory",
            Path::new("/tmp/other-store"),
            me.wrapping_add(1),
            0o700,
            me,
        )
        .expect_err("foreign uid must be refused");
        let foreign_refused = session_store_refused(&foreign_err).expect("SessionStoreRefused");
        assert_eq!(foreign_refused.fix, EXPORT_PRIVATE_STORE_FIX);
        assert!(!foreign_refused.fix.contains("/path/to/"));

        let dir_as_file = sock_dir.join("bob");
        fs::create_dir(&dir_as_file).expect("dir as session file");
        let dir_file_err = read(&dir_as_file).expect_err("dir as session file must be refused");
        let dir_file_refused = session_store_refused(&dir_file_err).expect("SessionStoreRefused");
        assert_eq!(dir_file_refused.fix, EXPORT_PRIVATE_STORE_FIX);
        assert!(!dir_file_refused.fix.contains("/path/to/"));
        fs::remove_dir(&dir_as_file).expect("remove dir_as_file");

        fs::remove_file(&lock_file).expect("remove regular .lock");
        let decoy = base.join("decoy");
        fs::write(&decoy, "keep").expect("write decoy");
        symlink(&decoy, &lock_file).expect("symlink .lock");
        let sym_lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("symlink .lock must be refused");
        let sym_lock_refused = session_store_refused(&sym_lock_err).expect("SessionStoreRefused");
        assert_eq!(sym_lock_refused.fix, EXPORT_PRIVATE_STORE_FIX);
        assert!(!sym_lock_refused.fix.contains("rm "));
        assert!(
            !sym_lock_refused
                .message
                .to_ascii_lowercase()
                .contains("remove")
        );
        fs::remove_file(&lock_file).expect("remove symlink .lock");

        fs::create_dir(&lock_file).expect("dir .lock");
        let dir_lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("dir .lock must be refused");
        let dir_lock_refused = session_store_refused(&dir_lock_err).expect("SessionStoreRefused");
        assert_eq!(dir_lock_refused.fix, EXPORT_PRIVATE_STORE_FIX);
        assert!(!dir_lock_refused.fix.contains("/path/to/"));
        fs::remove_dir(&lock_file).expect("remove dir .lock");

        let fifo_ok = Command::new("mkfifo")
            .arg(&lock_file)
            .status()
            .expect("mkfifo .lock");
        assert!(fifo_ok.success());
        let fifo_lock_err = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect_err("fifo .lock must be refused");
        let fifo_lock_refused = session_store_refused(&fifo_lock_err).expect("SessionStoreRefused");
        assert_eq!(fifo_lock_refused.fix, EXPORT_PRIVATE_STORE_FIX);
        assert!(!fifo_lock_refused.fix.contains("rm "));

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_rechecks_store_between_kept_in_and_after_and_refuses_symlink_or_fifo_sock_dir()
    {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let base = PathBuf::from("/tmp").join(format!(
            "ps-race-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let sock = base.join("nerve.sock");
        fs::create_dir_all(&base).expect("create base");
        fs::write(&sock, "").expect("create dummy socket");

        // 1. Store absent at `kept_in`, replaced by a symlink before `after()`:
        //    must be refused without following the symlink into the target directory.
        let victim = base.join("victim");
        fs::create_dir(&victim).expect("create victim");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o700)).expect("chmod victim");
        let store_sym = base.join("store-sym");
        let mut sess_sym =
            PlaneSession::kept_in(Some(store_sym.clone()), &sock, "alice").expect("kept_in");
        symlink(&victim, &store_sym).expect("plant symlink at store before after()");
        let err = sess_sym
            .after(Some("SESSION_REQUIRED"))
            .expect_err("symlinked store planted before after() must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let refused = session_store_refused(&err).expect("SessionStoreRefused");
        assert_eq!(refused.fix, format!("rm {}", store_sym.display()));
        assert_eq!(
            fs::read_dir(&victim).expect("read victim").count(),
            0,
            "victim target must remain empty"
        );

        // 2. Store absent at `kept_in`, replaced by a 0755 dir before `after()`:
        //    must be refused with chmod 700 and never create sock_dir inside it.
        let store_loose = base.join("store-loose");
        let mut sess_loose =
            PlaneSession::kept_in(Some(store_loose.clone()), &sock, "alice").expect("kept_in");
        fs::create_dir(&store_loose).expect("plant loose store");
        fs::set_permissions(&store_loose, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        let err_loose = sess_loose
            .after(Some("SESSION_REQUIRED"))
            .expect_err("0755 store planted before after() must be refused");
        let refused_loose = session_store_refused(&err_loose).expect("SessionStoreRefused");
        assert_eq!(
            refused_loose.fix,
            format!("chmod 700 {}", store_loose.display())
        );
        assert_eq!(
            fs::read_dir(&store_loose)
                .expect("read store_loose")
                .count(),
            0,
            "no socket subdir may be created inside an untrusted store"
        );

        // 3. Direct `keep_in` with a symlinked store must refuse without following into `victim`.
        let direct_err = keep_in(
            Some(&store_sym),
            &store_sym.join("sock").join("alice"),
            None,
            false,
            Duration::from_secs(1),
        )
        .expect_err("keep_in must refuse symlinked store");
        assert_eq!(direct_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_dir(&victim).expect("read victim").count(), 0);

        // 4. Symlink or FIFO in place of `sock_dir` itself in `keep_within`:
        //    must be refused promptly without blocking or writing into target.
        let sym_sock_dir = base.join("sym-sock-dir");
        symlink(&victim, &sym_sock_dir).expect("symlink sock_dir");
        let sym_dir_err = keep_within(&sym_sock_dir.join("alice"), None, Duration::from_secs(1))
            .expect_err("symlink sock_dir must be refused");
        assert_eq!(sym_dir_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            session_store_refused(&sym_dir_err)
                .expect("SessionStoreRefused")
                .fix,
            format!("rm {}", sym_sock_dir.display())
        );
        assert_eq!(fs::read_dir(&victim).expect("read victim").count(), 0);

        let fifo_sock_dir = base.join("fifo-sock-dir");
        let mk = Command::new("mkfifo")
            .arg(&fifo_sock_dir)
            .status()
            .expect("mkfifo sock_dir");
        assert!(mk.success());
        let started = Instant::now();
        let fifo_dir_err = keep_within(&fifo_sock_dir.join("alice"), None, Duration::from_secs(1))
            .expect_err("FIFO sock_dir must be refused");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO sock_dir blocked: {:?}",
            started.elapsed()
        );
        assert_eq!(fifo_dir_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            session_store_refused(&fifo_dir_err)
                .expect("SessionStoreRefused")
                .fix,
            format!("rm {}", fifo_sock_dir.display())
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_refuses_fifo_lock_with_open_reader_and_ignores_oversized_secret_file() {
        use std::process::Command;

        let base = PathBuf::from("/tmp").join(format!(
            "ps-fifo-big-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let dir = base.join("dir");
        fs::create_dir_all(&dir).expect("create dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");

        // 1. Open a non-blocking reader on `.lock` FIFO so `open(O_WRONLY|O_NONBLOCK)` succeeds
        //    and exercises the post-open `!meta.is_file()` guard.
        let lock_path = dir.join(".lock");
        let mk = Command::new("mkfifo")
            .arg(&lock_path)
            .status()
            .expect("mkfifo .lock");
        assert!(mk.success());
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REGULAR_FLAGS)
            .open(&lock_path)
            .expect("open FIFO reader");
        let started = Instant::now();
        let err = keep_within(&dir.join("alice"), None, Duration::from_secs(1))
            .expect_err("FIFO .lock with active reader must be refused after open");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "FIFO .lock with reader blocked: {:?}",
            started.elapsed()
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let refused = session_store_refused(&err).expect("SessionStoreRefused");
        assert_eq!(refused.fix, EXPORT_PRIVATE_STORE_FIX);
        drop(reader);
        fs::remove_file(&lock_path).expect("remove FIFO .lock");

        // 2. Oversized secret file (> 512 bytes) is treated as absent and cleanly replaced.
        let alice_file = dir.join("alice");
        let mut oversized = format!("{SECRET}{}", "a".repeat(DIGITS));
        while oversized.len() <= MAX_SESSION_FILE_BYTES as usize {
            oversized.push(' ');
        }
        fs::write(&alice_file, &oversized).expect("write oversized secret file");
        fs::set_permissions(&alice_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert_eq!(
            read(&alice_file).expect("read oversized"),
            None,
            "file exceeding MAX_SESSION_FILE_BYTES must be treated as absent"
        );
        let fresh = keep_within(&alice_file, None, Duration::from_secs(1))
            .expect("keep_within replaces oversized file");
        assert!(fresh.starts_with(SECRET));
        assert_eq!(
            read(&alice_file)
                .expect("read fresh")
                .map(|saved| saved.secret),
            Some(fresh)
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn plane_session_concurrent_cold_start_with_no_store_converges_with_private_modes() {
        use std::sync::{Arc, Barrier};

        let base = PathBuf::from("/tmp").join(format!(
            "ps-cold-{}-{:08x}",
            std::process::id(),
            unique() as u32
        ));
        let store = base.join("nested").join("store");
        let sock = base.join("nerve.sock");
        fs::create_dir_all(&base).expect("create base");
        fs::write(&sock, "").expect("create dummy sock");
        assert!(!store.exists());

        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let b = Arc::clone(&barrier);
            let st = store.clone();
            let sk = sock.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                let mut sess = PlaneSession::kept_in(Some(st), &sk, "alice").expect("kept_in");
                assert_eq!(
                    sess.after(Some("SESSION_REQUIRED")).expect("after"),
                    Next::Introduce
                );
                sess.secret().expect("secret present").to_string()
            }));
        }
        let sec1 = handles.remove(0).join().expect("join thread 1");
        let sec2 = handles.remove(0).join().expect("join thread 2");
        assert_eq!(
            sec1, sec2,
            "concurrent cold-start callers must converge on one secret"
        );
        assert_eq!(
            fs::symlink_metadata(&store).expect("stat store").mode() & 0o777,
            0o700
        );
        let sock_dir = fs::read_dir(&store)
            .expect("read store")
            .next()
            .expect("sock_dir")
            .expect("entry")
            .path();
        assert_eq!(
            fs::symlink_metadata(&sock_dir)
                .expect("stat sock_dir")
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(sock_dir.join(".lock"))
                .expect("stat .lock")
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(sock_dir.join("alice"))
                .expect("stat alice")
                .mode()
                & 0o777,
            0o600
        );

        drop(fs::remove_dir_all(&base));
    }
}
