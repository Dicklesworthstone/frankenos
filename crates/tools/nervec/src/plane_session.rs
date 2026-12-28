//! The secret by which a hosted plane knows a caller (`fos-9is0m.1`).
//!
//! The client makes the secret and introduces it with `session.register`. Each `fos`
//! command is a process of its own, so the secret stays in a file that only this user
//! can read, one for each socket and principal. `nervec` and `fos-sh` both use this
//! file. It knows nothing about the wire: the caller sends, and `after` says what the
//! code of a refusal means for the session.

use crate::codegen::duration_ms;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
const SECRET: &str = "fos-session-";
const DIGITS: usize = 64;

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
    /// Nowhere for a person who approves something. That secret ends with the process.
    file: Option<PathBuf>,
    secret: Option<String>,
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
        if socket.file_name().is_some_and(|name| name == OPERATOR_SOCK) {
            return Err(io::Error::other(
                "a person approves with `fos approval vote` at a terminal",
            ));
        }
        let file = match store {
            Some(store) => {
                let socket = fs::canonicalize(socket)?;
                let socket = file_name(&socket.to_string_lossy());
                Some(store.join(socket).join(file_name(principal)))
            }
            None => None,
        };
        let secret = match &file {
            Some(file) => read(file)?,
            None => None,
        };
        Ok(Self {
            file,
            secret,
            tries: 0,
        })
    }

    /// A caller whose secret is written nowhere.
    pub fn unsaved() -> io::Result<Self> {
        Ok(Self {
            file: None,
            secret: Some(new_secret()?),
            tries: 0,
        })
    }

    pub fn secret(&self) -> Option<&str> {
        self.secret.as_deref()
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
        match &self.file {
            Some(file) => {
                let old = self.secret.as_deref().filter(|_| used_up);
                self.secret = Some(keep(file, old)?);
            }
            None if self.secret.is_some() => {}
            None => {
                return Err(io::Error::other(
                    "there is no place to keep the secret of this session. Set `FOS_SESSION_DIR` or `HOME`",
                ));
            }
        }
        Ok(Next::Introduce)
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

/// One name for each text, also where `A` and `a` are the same file.
fn file_name(text: &str) -> String {
    let mut name = String::new();
    for (at, b) in text.bytes().enumerate() {
        match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => name.push(b.into()),
            b'.' if at > 0 => name.push('.'),
            _ => name.push_str(&format!("%{b:02x}")),
        }
    }
    name
}

/// The secret in a file. A file that holds something else is as good as none.
fn read(file: &Path) -> io::Result<Option<String>> {
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(e) => return Err(e),
    };
    let secret = text.trim_end();
    let digits = secret.strip_prefix(SECRET).unwrap_or("");
    let whole = digits.len() == DIGITS && digits.bytes().all(|b| b.is_ascii_hexdigit());
    Ok(whole.then(|| secret.to_owned()))
}

/// The secret in this file, or a new one if there is none or only this `old` one.
/// Commands that run at the same time get the same.
fn keep(file: &Path, old: Option<&str>) -> io::Result<String> {
    let dir = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let private = |name: &str| {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        options.mode(0o600);
        options.open(dir.join(name))
    };
    // A principal has no name that starts so, because its dot would be written `%2e`.
    let lock = private(".lock")?;
    lock.lock()?;
    if let Some(secret) = read(file)?.filter(|secret| Some(&**secret) != old) {
        return Ok(secret);
    }
    let secret = new_secret()?;
    let mut new = private(".new")?;
    new.set_len(0)?;
    writeln!(new, "{secret}")?;
    // Without its secret, a name stays taken until the session ends.
    new.sync_all()?;
    fs::rename(dir.join(".new"), file)?;
    Ok(secret)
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
}
