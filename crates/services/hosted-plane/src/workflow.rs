//! Real operational hosted agent workspace workflow (`plan §31.6`, `DEC-27`, Priority 7).
//!
//! Connects existing `hosted-plane` primitives (`ProfileJail`, `HostedWitness`,
//! `HostedAtlas`, `BudgetLedger`, `probe_host_confinement`, and content-addressed
//! `depotd::Depot`) to real workspace files on disk without claiming host-kernel
//! enforcement (`embedding="Hosted"`, `kernel_fencing=false`).
//!
//! Single source of truth:
//! - Every initialization, agent registration, budget carve, lease acquisition/release,
//!   guarded file edit, and session undo appends BLAKE3-hash-chained records to
//!   `<profile>/witness.log` (`HostedWitness`), stores pre-/post-edit snapshots in
//!   `<profile>/depot/` (`depotd::Depot`), and rebuilds `<profile>/atlas.view`
//!   (`HostedAtlas`) strictly from the verified Witness prefix (`FOS-INV-15`,
//!   `FOS-INV-16`, `FOS-INV-22`, `FOS-INV-07`).

#![forbid(unsafe_code)]

use crate::agent_plane::{BudgetError, BudgetLedger, EpistemicValue};
use crate::approvals::{ApprovalBroker, Effect};
use crate::atlas::{
    HostedAtlas, Lease, LeaseSession, LeaseTable, RevokedLease, VisibleSeqMap, lease_end,
    workspace_path,
};
use crate::bus::{HostedState, host_os_name};
use crate::config::trial_op_id;
use crate::confinement::{ConfinementReport, WorkerTargets, probe_live_host_confinement};
use crate::durable::{self, Failure, GoOn};
use crate::json::JsonValue;
use crate::reply;
use crate::secrets::SecretsVault;
use crate::session::Caller;
use crate::witness::{
    CutLine, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    is_server_hex_suffix, next_server_op_id, now_ms, settle_journal,
};
use depotd::{Depot, DepotError, ObjectKind, blake3_hex};
use std::cell::{Ref, RefCell, RefMut};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const WITNESS_FILE: &str = "witness.log";
const ATLAS_FILE: &str = "atlas.view";
const SNAPSHOT_DOMAIN: &str = "workspace_snapshots";
const PRE_BYTES_CREDENTIAL_MSG: &str = "the file on disk holds a credential and the plane cannot keep a copy of it for an undo; clean or remove the file outside the plane first";
const MAX_EDIT_BYTES: usize = 8 * 1024 * 1024;

const FORBIDDEN_WORKSPACE_PREFIXES: &[&str] = &[
    "/etc",
    "/private/etc",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/var/run",
    "/private/var/run",
    "/run",
    "/System",
];

const FORBIDDEN_SECRET_MARKERS: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "AWS_SECRET_ACCESS_KEY=",
];

/// Typed operational refusal returned by the hosted workspace engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowError {
    pub code: &'static str,
    pub message: String,
    pub details: JsonValue,
}

impl WorkflowError {
    pub fn new(code: &'static str, message: impl Into<String>, details: JsonValue) -> Self {
        Self {
            code,
            message: message.into(),
            details,
        }
    }

    pub fn from_plane(err: PlaneError) -> Self {
        let code = match err {
            PlaneError::ProfileBusy(message) => {
                return Self::new(
                    "WORKSPACE_BUSY",
                    message,
                    JsonValue::obj(vec![("dispatched", JsonValue::Bool(false))]),
                );
            }
            PlaneError::ServerRunning(message) => {
                return Self::new("SERVER_RUNNING", message, JsonValue::Null);
            }
            PlaneError::ChangesRefused(message) => {
                return Self::new(
                    "CHANGES_REFUSED",
                    message,
                    JsonValue::obj(vec![("recorded", JsonValue::Bool(false))]),
                );
            }
            PlaneError::OperationTaken(message) => {
                return Self::new(
                    "OP_ID_CONFLICT",
                    message,
                    JsonValue::obj(vec![("recorded", JsonValue::Bool(false))]),
                );
            }
            PlaneError::OutcomeUnknown(message) => {
                return Self::new(
                    "OUTCOME_UNKNOWN",
                    format!(
                        "the change may or may not be recorded, ask for its status before you retry: {message}"
                    ),
                    JsonValue::obj(vec![("recorded", JsonValue::Null)]),
                );
            }
            PlaneError::RecordedOnly { seq, reason } => {
                return Self::new(
                    "RECORDED_VIEW_NOT_UPDATED",
                    format!("the change is recorded, but the saved view is not updated: {reason}"),
                    JsonValue::obj(vec![
                        ("recorded", JsonValue::Bool(true)),
                        ("witness_seq", JsonValue::Int(seq as i64)),
                    ]),
                );
            }
            PlaneError::SocketPathTooLong { path, len, limit } => {
                let message = format!(
                    "Unix socket path `{path}` is {len} bytes, exceeding this system's {limit}-byte limit (sockaddr_un.sun_path); choose a shorter --profile directory or socket path"
                );
                return Self::new(
                    "SOCKET_PATH_TOO_LONG",
                    message,
                    JsonValue::obj(vec![
                        ("path", JsonValue::str_val(path)),
                        ("len_bytes", JsonValue::from(len as u64)),
                        ("limit_bytes", JsonValue::from(limit as u64)),
                        (
                            "remediation",
                            JsonValue::str_val(
                                "choose a shorter --profile directory or socket path",
                            ),
                        ),
                    ]),
                );
            }
            PlaneError::LivePathForbidden(_) => "LIVE_PATH_FORBIDDEN",
            PlaneError::ChainTampered(_) => "WITNESS_CHAIN_TAMPERED",
            PlaneError::Depot(_) => "DEPOT_INTEGRITY_ERROR",
            PlaneError::UnsupportedPostureClaim(_) => "UNSUPPORTED_POSTURE_CLAIM",
            PlaneError::InvalidInput(_) => "INVALID_INPUT",
            PlaneError::MismatchedRequestId { .. } => "MISMATCHED_REQUEST_ID",
            PlaneError::LeaseConflict { .. } => "LEASE_CONFLICT",
            PlaneError::TransportInterrupted(_) => "TRANSPORT_INTERRUPTED",
            PlaneError::Io(_) => "IO_ERROR",
        };
        Self::new(code, err.to_string(), JsonValue::Null)
    }

    pub fn to_envelope(&self) -> JsonValue {
        let meta = hosted_meta("COOPERATIVE_GATE");
        reply::refusal(meta, self.code, &self.message, self.details.clone())
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WorkflowError {}

fn hosted_meta(posture: &str) -> JsonValue {
    JsonValue::obj(vec![
        ("embedding", JsonValue::str_val("Hosted")),
        ("os", JsonValue::str_val(host_os_name())),
        ("posture", JsonValue::str_val(posture)),
        ("kernel_fencing", JsonValue::Bool(false)),
        ("schema", JsonValue::str_val(reply::ERROR_SCHEMA)),
        (
            "anchor",
            EpistemicValue::Unknown {
                reason: "a command without a server".into(),
            }
            .to_json(),
        ),
    ])
}

fn ok_envelope(posture: &str, data: JsonValue) -> JsonValue {
    reply::success(hosted_meta(posture), data)
}

fn is_forbidden_workspace_root(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s == "/" {
        return true;
    }
    FORBIDDEN_WORKSPACE_PREFIXES
        .iter()
        .any(|prefix| s == *prefix || s.starts_with(&format!("{prefix}/")))
}

/// Strictly confines real file reads, writes, and rollbacks to the declared workspace directory.
#[derive(Clone, Debug)]
pub struct WorkspaceJail {
    root: PathBuf,
}

impl WorkspaceJail {
    pub fn open(root: &Path) -> Result<Self, WorkflowError> {
        if root.as_os_str().is_empty() || root.to_string_lossy().contains('\0') {
            return Err(WorkflowError::new(
                "WORKSPACE_ESCAPE_REFUSED",
                "empty or nul workspace root",
                JsonValue::Null,
            ));
        }
        for comp in root.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(WorkflowError::new(
                    "WORKSPACE_ESCAPE_REFUSED",
                    format!("parent traversal in workspace root: {}", root.display()),
                    JsonValue::Null,
                ));
            }
        }
        if is_forbidden_workspace_root(root) {
            return Err(WorkflowError::new(
                "WORKSPACE_ESCAPE_REFUSED",
                format!("system directory refused as workspace: {}", root.display()),
                JsonValue::Null,
            ));
        }
        if !root.exists() {
            return Err(WorkflowError::new(
                "WORKSPACE_NOT_FOUND",
                format!("workspace directory does not exist: {}", root.display()),
                JsonValue::Null,
            ));
        }
        let canonical = fs::canonicalize(root).map_err(|e| {
            WorkflowError::new(
                "IO_ERROR",
                format!("canonicalize workspace failed: {e}"),
                JsonValue::Null,
            )
        })?;
        if !canonical.is_dir() {
            return Err(WorkflowError::new(
                "INVALID_INPUT",
                format!("workspace root is not a directory: {}", canonical.display()),
                JsonValue::Null,
            ));
        }
        if is_forbidden_workspace_root(&canonical) {
            return Err(WorkflowError::new(
                "WORKSPACE_ESCAPE_REFUSED",
                format!(
                    "canonicalized system directory refused as workspace: {}",
                    canonical.display()
                ),
                JsonValue::Null,
            ));
        }
        Ok(Self { root: canonical })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn refused(rel: &str, why: String) -> WorkflowError {
        let evidence = vec![("path", JsonValue::str_val(rel))];
        WorkflowError::new("WORKSPACE_ESCAPE_REFUSED", why, JsonValue::obj(evidence))
    }

    /// The normalized name alone, without a look at the disk.
    fn normal_name(&self, rel: &str) -> Result<String, WorkflowError> {
        workspace_path(rel).map_err(|why| Self::refused(rel, format!("{why}: `{rel}`")))
    }

    /// Normalize and confine a workspace-relative path, rejecting absolute paths,
    /// `..` traversal, NUL/backslash bytes, and any symlink escape (including dangling symlinks).
    pub fn resolve_rel(&self, rel: &str) -> Result<(String, PathBuf), WorkflowError> {
        let refused = |why| Self::refused(rel, why);
        let norm_path = self.normal_name(rel)?;
        let mut cur = self.root.clone();
        for part in norm_path.split('/') {
            cur.push(part);
            if fs::symlink_metadata(&cur).is_ok_and(|meta| meta.file_type().is_symlink()) {
                let target = fs::canonicalize(&cur)
                    .map_err(|_| refused(format!("dangling symlink refused: {}", cur.display())))?;
                return Err(refused(if target.starts_with(&self.root) {
                    format!("symlink target mutation refused: {}", cur.display())
                } else {
                    format!(
                        "symlink escape refused: {} -> {}",
                        cur.display(),
                        target.display()
                    )
                }));
            }
        }
        Ok((norm_path, cur))
    }

    /// Where a normalized path leads now. It ends at a symbolic link and does not follow it.
    fn place(&self, norm_path: &str) -> io::Result<Place> {
        let object = |meta: &fs::Metadata| (meta.dev(), meta.ino());
        let mut place = Place {
            there: vec![object(&fs::symlink_metadata(&self.root)?)],
            missing: Vec::new(),
            more_links: false,
        };
        let mut dir = self.root.clone();
        let mut names = norm_path.split('/').map(String::from);
        for name in names.by_ref() {
            match fs::symlink_metadata(dir.join(&name)) {
                Ok(meta) => {
                    place.there.push(object(&meta));
                    place.more_links = !meta.is_dir() && meta.nlink() > 1;
                    if meta.is_symlink() {
                        break;
                    }
                    dir.push(name);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::NotADirectory
                            | io::ErrorKind::InvalidFilename
                    ) =>
                {
                    place.missing.push(name);
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        place.missing.extend(names);
        if !place.missing.is_empty() {
            place.more_links = false;
            if ignores_case(&dir) {
                for name in &mut place.missing {
                    *name = name.to_lowercase();
                }
            }
        }
        Ok(place)
    }

    /// Return deterministic `rel_path -> blake3_hex(bytes)` for every regular file under root.
    pub fn tree_map(&self) -> Result<Tree, WorkflowError> {
        self.tree_while(&|| Ok(()))
    }

    /// The same. `go_on` is asked at each file.
    fn tree_while(&self, go_on: GoOn<'_>) -> Result<Tree, WorkflowError> {
        let mut entries = Tree::new();
        self.each_file(&self.root, "", &mut |rel, bytes| {
            go_on().map_err(|e| {
                let why = format!("reading the files ended early: {e}");
                WorkflowError::new("IO_ERROR", why, JsonValue::Null)
            })?;
            entries.insert(rel, blake3_hex(&bytes));
            Ok(())
        })?;
        Ok(entries)
    }

    /// Bring `files` up to date with what is at `path` now. That can be a file, a
    /// directory or nothing.
    fn read_again(&self, path: &Path, files: &mut Tree) -> Result<(), WorkflowError> {
        let Ok(below) = path.strip_prefix(&self.root) else {
            return Ok(());
        };
        let (mut at, mut rel) = (self.root.clone(), String::new());
        let mut parts = below.components().peekable();
        while let Some(part) = parts.next() {
            let name = part.as_os_str().to_string_lossy();
            if name.starts_with(".fos-tmp-") {
                break;
            }
            at.push(part);
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(&name);
            let meta = match fs::symlink_metadata(&at) {
                Err(e) if went_away(&e) => None,
                meta => Some(meta.map_err(|e| unreadable("stat", &at, &e))?),
            };
            let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
            if is_dir && parts.peek().is_some() {
                continue;
            }
            // Here and below, only what is found now.
            files.remove(&rel);
            let inside = format!("{rel}/");
            let old = files.range(inside.clone()..).map(|(name, _)| name);
            let old: Vec<String> = old
                .take_while(|name| name.starts_with(&inside))
                .cloned()
                .collect();
            for name in old {
                files.remove(&name);
            }
            let real = real_name(&at);
            if real != at {
                return self.read_again(&real, files);
            }
            if is_dir {
                self.each_file(&at, &rel, &mut |rel, bytes| {
                    files.insert(rel, blake3_hex(&bytes));
                    Ok(())
                })?;
            } else if meta.is_some_and(|meta| meta.is_file())
                && let Some(bytes) = read_file(&at)?
            {
                files.insert(rel, blake3_hex(&bytes));
            }
            break;
        }
        Ok(())
    }

    /// Deterministically digest every regular file under `workspace_root`.
    pub fn tree_digest(&self) -> Result<(String, usize), WorkflowError> {
        let entries = self.tree_map()?;
        Ok((digest_of_tree(&entries), entries.len()))
    }

    /// Read every regular file below `dir`, in the order of the names. One that goes
    /// away or becomes something else meanwhile is left out, as if it had gone before.
    fn each_file(
        &self,
        dir: &Path,
        prefix: &str,
        each: &mut dyn FnMut(String, Vec<u8>) -> Result<(), WorkflowError>,
    ) -> Result<(), WorkflowError> {
        let mut items: Vec<(String, PathBuf)> = Vec::new();
        let rd = match fs::read_dir(dir) {
            Err(e) if went_away(&e) && !prefix.is_empty() => return Ok(()),
            rd => rd.map_err(|e| {
                WorkflowError::new(
                    "IO_ERROR",
                    format!("read_dir {} failed: {e}", dir.display()),
                    JsonValue::Null,
                )
            })?,
        };
        for entry in rd {
            let entry = entry.map_err(|e| {
                WorkflowError::new("IO_ERROR", format!("dir entry error: {e}"), JsonValue::Null)
            })?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".fos-tmp-") {
                continue;
            }
            items.push((name, entry.path()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in items {
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = match fs::symlink_metadata(&path) {
                Err(e) if went_away(&e) => continue,
                meta => meta.map_err(|e| unreadable("stat", &path, &e))?,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                self.each_file(&path, &rel, each)?;
            } else if meta.is_file()
                && let Some(bytes) = read_file(&path)?
            {
                each(rel, bytes)?;
            }
        }
        Ok(())
    }
}

/// The files of a directory: the path of each below it, and the digest of its bytes.
pub(crate) type Tree = BTreeMap<String, String>;

/// The name that the system has for this, if it exists. On a Mac, `A` can be the
/// file `a`.
fn real_name(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Whether something has gone or is of another kind since its name was read.
fn went_away(e: &io::Error) -> bool {
    use io::ErrorKind::{IsADirectory, NotADirectory, NotFound};
    matches!(e.kind(), NotFound | IsADirectory | NotADirectory)
}

fn unreadable(what: &str, path: &Path, e: &io::Error) -> WorkflowError {
    let why = format!("{what} {} failed: {e}", path.display());
    WorkflowError::new("IO_ERROR", why, JsonValue::Null)
}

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

pub(crate) fn is_symlink_error(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERRNO_ELOOP)
}

/// Why opening or reading a workspace file did not yield a regular file.
#[derive(Debug)]
pub(crate) enum RegularReadError {
    /// Target is a symlink (`O_NOFOLLOW`), FIFO, socket, device, or directory.
    NotRegular(io::Error),
    /// Underlying I/O error (`NotFound`, `NotADirectory`, permission denied, etc.).
    Io(io::Error),
}

/// Open `path` without blocking on FIFOs and without following a symlink at the
/// final component, then verify on the open descriptor that it is a regular file.
pub(crate) fn open_regular_file(path: &Path) -> Result<(File, fs::Metadata), RegularReadError> {
    let file = File::options()
        .read(true)
        .custom_flags(OPEN_REGULAR_FLAGS)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(ERRNO_ELOOP)
                || e.kind() == io::ErrorKind::IsADirectory
                || e.kind() == io::ErrorKind::Unsupported
                || e.raw_os_error() == Some(6)
            {
                RegularReadError::NotRegular(e)
            } else {
                RegularReadError::Io(e)
            }
        })?;
    let meta = file.metadata().map_err(RegularReadError::Io)?;
    if !meta.is_file() {
        let kind = if meta.is_dir() {
            io::ErrorKind::IsADirectory
        } else {
            io::ErrorKind::Other
        };
        return Err(RegularReadError::NotRegular(io::Error::new(
            kind,
            "not a regular file",
        )));
    }
    Ok((file, meta))
}

pub(crate) fn read_regular_file(path: &Path) -> Result<Vec<u8>, RegularReadError> {
    let (mut file, _) = open_regular_file(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(RegularReadError::Io)?;
    Ok(bytes)
}

/// Nothing, if the file has gone or become non-regular meanwhile.
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, WorkflowError> {
    match read_regular_file(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(RegularReadError::NotRegular(_)) => Ok(None),
        Err(RegularReadError::Io(e)) if went_away(&e) => Ok(None),
        Err(RegularReadError::Io(e)) => Err(unreadable("read", path, &e)),
    }
}

/// The paths that a server is about to change or has changed, the newest last.
/// Whoever changes a file of the workspace or of a branch notes it here first.
#[derive(Debug, Default)]
pub(crate) struct Touched {
    /// How many older ones are not in the list any more.
    forgotten: u64,
    paths: VecDeque<PathBuf>,
    /// How often a turn read all files of a directory.
    #[cfg(test)]
    pub(crate) read_in_turn: usize,
    /// Set only by tests that deliberately simulate an out-of-band external
    /// filesystem swap after `Reading::make`.
    #[cfg(test)]
    external_writes: bool,
}

impl Touched {
    pub(crate) const KEPT: usize = 16_384;

    pub(crate) fn note(&mut self, path: &Path) {
        if self.paths.len() == Self::KEPT {
            self.paths.pop_front();
            self.forgotten += 1;
        }
        self.paths.push_back(real_name(path));
    }

    /// The mark for what comes from now on.
    pub(crate) fn mark(&self) -> u64 {
        self.forgotten + self.paths.len() as u64
    }

    /// Each path once that was noted since then. Nothing, if some are forgotten.
    fn since(&self, mark: u64) -> Option<BTreeSet<&Path>> {
        let known = usize::try_from(mark.checked_sub(self.forgotten)?).ok()?;
        let paths = self.paths.iter().skip(known);
        Some(paths.map(PathBuf::as_path).collect())
    }
}

/// The files of some directories, read before the turn of the request that needs
/// them (`fos-zckc7.4`).
#[derive(Debug)]
pub(crate) struct Reading {
    mark: u64,
    /// By their real paths.
    trees: BTreeMap<PathBuf, Result<Tree, WorkflowError>>,
}

impl Reading {
    /// `mark` is from the turn that asked for this. What the server changes from
    /// then on is read again in the last turn.
    pub(crate) fn make(roots: Vec<PathBuf>, mark: u64, go_on: GoOn<'_>) -> Self {
        let read = |root: PathBuf| {
            let tree = WorkspaceJail::open(&root).and_then(|dir| dir.tree_while(go_on));
            (root, tree)
        };
        let trees = roots.into_iter().map(read).collect();
        Self { mark, trees }
    }

    /// Whether a turn can work with this now.
    pub(crate) fn serves(&self, roots: &[PathBuf], touched: &Touched) -> bool {
        let has = |root| self.trees.contains_key(root);
        roots.iter().all(has) && touched.since(self.mark).is_some()
    }
}

/// What a turn knows about files without reading all of them.
#[derive(Clone, Copy)]
pub(crate) struct KnownFiles<'a> {
    pub(crate) touched: &'a RefCell<Touched>,
    pub(crate) reading: Option<&'a Reading>,
}

impl KnownFiles<'_> {
    /// `tree` was read at this mark or later. What it is now, if that is known.
    pub(crate) fn follow(
        self,
        dir: &WorkspaceJail,
        mark: u64,
        tree: &Tree,
    ) -> Option<Result<Tree, WorkflowError>> {
        let touched = self.touched.borrow();
        let paths = touched.since(mark)?;
        if paths.iter().any(|path| dir.root.starts_with(path)) {
            return None;
        }
        let mut tree = tree.clone();
        let read = |path| dir.read_again(path, &mut tree);
        let read = paths.into_iter().try_for_each(read);
        Some(read.map(|()| tree))
    }
}

/// The directories of these branches, or of all, as far as they are still in use.
pub(crate) fn branch_dirs(
    workspace: &WorkspaceProjection,
    jail: &ProfileJail,
    names: Option<&[String]>,
) -> Vec<PathBuf> {
    let branches = workspace.branches.values();
    let wanted = branches.filter(|branch| {
        branch.status == BranchStatus::Active
            && names.is_none_or(|names| names.contains(&branch.branch))
    });
    let dir = |branch: &ForkBranchRecord| {
        let dir = fork_dir_in_profile(jail, &branch.branch).ok()?;
        fs::canonicalize(dir).ok()
    };
    wanted.filter_map(dir).collect()
}

fn digest_of_tree(files: &Tree) -> String {
    let arr: Vec<JsonValue> = files
        .iter()
        .map(|(path, digest)| {
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(path)),
                ("digest", JsonValue::str_val(digest)),
            ])
        })
        .collect();
    blake3_hex(JsonValue::Array(arr).to_canonical_string().as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedEdit {
    pub op_id: String,
    pub commit_seq: u64,
    pub agent: String,
    pub path: String,
    pub budget_available_after: u64,
    pub cost: u64,
    pub pre_existed: bool,
    pub pre_digest: Option<String>,
    pub post_digest: String,
    pub bytes_written: usize,
    pub lease_id: String,
    pub fence_token: u64,
    pub undone_by_seq: Option<u64>,
    pub session: Option<String>,
    pub idempotency_epoch: u64,
}

/// Authenticated scope binding for `workspace.edit` idempotency keys (`fos-zckc7.1`).
///
/// Default `(session=None, epoch=0, dry_run=false)` preserves bit-for-bit compatibility
/// with existing v1 hosted Witness histories; explicit `session`, non-zero `epoch`, or
/// `dry_run` uses v2 scoped commitments binding workspace identity, principal, session,
/// idempotency epoch, interface major (`1`), method (`workspace.edit`), mode, and key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditKeyScope<'a> {
    pub session: Option<&'a str>,
    pub epoch: u64,
    pub dry_run: bool,
}

impl<'a> EditKeyScope<'a> {
    pub const fn default_live() -> Self {
        Self {
            session: None,
            epoch: 0,
            dry_run: false,
        }
    }

    const fn is_default_live(self) -> bool {
        self.session.is_none() && self.epoch == 0 && !self.dry_run
    }
}

// One initialized profile has one workspace and one default hosted session per
// principal (v1). The target, content and cost are arguments, never key components.
fn edit_key_commitment(agent: &str, key: &str) -> String {
    let mut bytes = b"fos.hosted/workspace.edit/v1/live\0".to_vec();
    for field in [agent, key] {
        bytes.extend_from_slice(&(field.len() as u64).to_le_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    blake3_hex(&bytes)
}

/// Single canonical key-commitment encoder shared by admission and Witness reconstruction.
pub fn edit_key_commitment_scoped(
    workspace_id: &str,
    agent: &str,
    scope: EditKeyScope<'_>,
    key: &str,
) -> String {
    if scope.is_default_live() {
        return edit_key_commitment(agent, key);
    }
    let epoch_str = scope.epoch.to_string();
    let mode = if scope.dry_run { "dry" } else { "live" };
    let mut bytes = b"fos.hosted/workspace.edit/v2\0".to_vec();
    for field in [
        workspace_id,
        agent,
        scope.session.unwrap_or(""),
        epoch_str.as_str(),
        "1",
        "workspace.edit",
        mode,
        key,
    ] {
        bytes.extend_from_slice(&(field.len() as u64).to_le_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    blake3_hex(&bytes)
}

/// Single canonical argument-digest encoder shared by admission and Witness reconstruction.
pub fn edit_args_digest(workspace_id: &str, path: &str, post_digest: &str, cost: u64) -> String {
    let cost_str = cost.to_string();
    let mut bytes = b"fos.hosted/workspace.edit.args/v1\0".to_vec();
    for field in [workspace_id, path, post_digest, cost_str.as_str()] {
        bytes.extend_from_slice(&(field.len() as u64).to_le_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    blake3_hex(&bytes)
}

#[derive(Clone, Debug)]
enum EditDecision {
    Committed(usize),
    // Older versions admitted the same (principal, key) on different paths.
    // Preserve all charges and undo records, but never pick a winner.
    Ambiguous,
}

enum ResolvedEditDecision<'a> {
    Committed(usize),
    Unresolved {
        op_id: &'a str,
        path: &'a str,
        post_digest: &'a str,
        cost: u64,
    },
    Ambiguous,
}

fn stale_epoch_err(presented: u64, current: u64) -> WorkflowError {
    WorkflowError::new(
        "STALE_EPOCH",
        format!("idempotency epoch {presented} is behind current authenticated epoch {current}"),
        JsonValue::obj(vec![
            ("presented_epoch", JsonValue::from(presented)),
            ("current_epoch", JsonValue::from(current)),
        ]),
    )
}

fn edit_unknown(op_id: Option<&str>) -> WorkflowError {
    WorkflowError::new(
        "OUTCOME_UNKNOWN",
        "edit outcome is uncertain. Ask workspace.edit.status with the original key before taking further action",
        JsonValue::obj(vec![(
            "op_id",
            op_id.map_or(JsonValue::Null, JsonValue::str_val),
        )]),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchStatus {
    Active,
    Promoted,
    Discarded,
}

impl BranchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Promoted => "Promoted",
            Self::Discarded => "Discarded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkBranchRecord {
    pub branch: String,
    pub agent: String,
    pub base_tree_digest: String,
    pub fork_op_id: String,
    pub fork_seq: u64,
    pub status: BranchStatus,
    pub budget_spent: u64,
    pub edit_count: u64,
    pub promoted_seq: Option<u64>,
    pub discarded_seq: Option<u64>,
}

/// Complete operational workspace state derived strictly by replaying verified `HostedWitness` records.
#[derive(Clone, Debug)]
pub struct WorkspaceProjection {
    applied_count: usize,
    applied_head_hash: String,
    pub initialized: bool,
    pub workspace_root: Option<String>,
    pub initial_tree_digest: Option<String>,
    pub root_budget: Option<BudgetLedger>,
    pub child_budgets: BTreeMap<String, BudgetLedger>,
    pub registered_agents: BTreeSet<String>,
    pub active_leases: LeaseTable,
    revoke_approvals: ApprovalBroker,
    pub lease_conflicts: u64,
    pub edits: Vec<CommittedEdit>,
    edit_decisions: BTreeMap<String, EditDecision>,
    pending_intents: BTreeMap<String, WitnessRecord>,
    pending_by_key: BTreeMap<String, Vec<String>>,
    pending_unidentified_agents: BTreeMap<String, usize>,
    pub edits_by_op: BTreeMap<String, usize>,
    pub refused_exfil_count: u64,
    pub branches: BTreeMap<String, ForkBranchRecord>,
    pub idempotency_epoch: u64,
    pub compacted_through_seq: u64,
    pub compacted_edit_keys: BTreeSet<String>,
}

impl WorkspaceProjection {
    /// The edits that an undo takes back, the last one first.
    fn edits_to_undo<'a>(
        &'a self,
        agent: Option<&'a str>,
        to_seq: Option<u64>,
    ) -> impl Iterator<Item = &'a CommittedEdit> {
        let standing = self.edits.iter().rev();
        let standing = standing.filter(|edit| edit.undone_by_seq.is_none());
        standing
            .filter(move |edit| to_seq.is_none_or(|cut| edit.commit_seq > cut))
            .filter(move |edit| agent.is_none_or(|agent| edit.agent == agent))
    }

    pub fn empty() -> Self {
        Self {
            applied_count: 0,
            applied_head_hash: String::new(),
            initialized: false,
            workspace_root: None,
            initial_tree_digest: None,
            root_budget: None,
            child_budgets: BTreeMap::new(),
            registered_agents: BTreeSet::new(),
            active_leases: LeaseTable::default(),
            revoke_approvals: ApprovalBroker::for_hosted(),
            lease_conflicts: 0,
            edits: Vec::new(),
            edit_decisions: BTreeMap::new(),
            pending_intents: BTreeMap::new(),
            pending_by_key: BTreeMap::new(),
            pending_unidentified_agents: BTreeMap::new(),
            edits_by_op: BTreeMap::new(),
            refused_exfil_count: 0,
            branches: BTreeMap::new(),
            idempotency_epoch: 0,
            compacted_through_seq: 0,
            compacted_edit_keys: BTreeSet::new(),
        }
    }

    pub(crate) fn matches_prefix(&self, records: &[WitnessRecord]) -> bool {
        if self.applied_count > records.len() {
            return false;
        }
        self.applied_count == 0
            || records[self.applied_count - 1].record_hash == self.applied_head_hash
    }

    /// Whether this is what all of these records give.
    pub(crate) fn is_of(&self, records: &[WitnessRecord]) -> bool {
        self.applied_count == records.len() && self.matches_prefix(records)
    }

    pub(crate) fn catch_up(&mut self, records: &[WitnessRecord]) -> Result<(), WorkflowError> {
        if !self.matches_prefix(records) {
            return Err(invalid_edit_history());
        }
        for rec in &records[self.applied_count..] {
            self.apply(rec)?;
        }
        Ok(())
    }

    pub fn replay(records: &[WitnessRecord]) -> Result<Self, WorkflowError> {
        let mut proj = Self::empty();
        proj.catch_up(records)?;
        Ok(proj)
    }

    pub(crate) fn apply(&mut self, rec: &WitnessRecord) -> Result<(), WorkflowError> {
        #[cfg(test)]
        crate::witness::settle_tests::record_workspace_replay();
        let is_lease_revoke = rec.kind == WitnessKind::SessionEvent
            && rec.payload.get("event").and_then(JsonValue::as_str) == Some("lease.revoke");
        if is_lease_revoke {
            self.active_leases
                .validate_revoke(rec)
                .map_err(WorkflowError::from_plane)?;
            self.revoke_approvals
                .check_lease_revoke_record(rec)
                .map_err(WorkflowError::from_plane)?;
        }
        let leases = self.active_leases.apply(rec);
        leases.map_err(WorkflowError::from_plane)?;
        match rec.kind {
            WitnessKind::OpIntent
                if rec.payload.get("method").and_then(JsonValue::as_str)
                    == Some("workspace.edit")
                    && rec.payload.get("promoted_from_branch").is_none() =>
            {
                if self.pending_intents.contains_key(&rec.op_id)
                    || self.edits_by_op.contains_key(&rec.op_id)
                {
                    return Err(invalid_edit_history());
                }
                let cost = req_field_u64(&rec.payload, "cost")?;
                let path = req_field_str(&rec.payload, "path")?;
                let post_digest = req_field_str(&rec.payload, "post_digest")?;
                if let Some(JsonValue::Str(recorded_args_digest)) =
                    rec.payload.get("edit_args_digest")
                {
                    let ws_id = self.workspace_root.as_deref().unwrap_or("");
                    if recorded_args_digest != &edit_args_digest(ws_id, &path, &post_digest, cost) {
                        return Err(invalid_edit_history());
                    }
                } else if rec.payload.get("edit_args_digest").is_some()
                    && !matches!(rec.payload.get("edit_args_digest"), Some(JsonValue::Null))
                {
                    return Err(invalid_edit_history());
                }
                let key_opt = match rec.payload.get("edit_key_v1") {
                    Some(JsonValue::Str(k)) => Some(Some(k.clone())),
                    Some(JsonValue::Null) => Some(None),
                    None => None,
                    _ => return Err(invalid_edit_history()),
                };
                self.edit_budget(&rec.principal)?
                    .reserve_max_exposure(&rec.op_id, cost)
                    .map_err(budget_err)?;
                self.pending_intents.insert(rec.op_id.clone(), rec.clone());
                match key_opt {
                    Some(Some(k)) => {
                        if self.compacted_edit_keys.remove(&k) {
                            self.edit_decisions
                                .insert(k.clone(), EditDecision::Ambiguous);
                        }
                        self.pending_by_key
                            .entry(k)
                            .or_default()
                            .push(rec.op_id.clone());
                    }
                    Some(None) => {}
                    None => {
                        *self
                            .pending_unidentified_agents
                            .entry(rec.principal.clone())
                            .or_insert(0) += 1;
                    }
                }
            }
            WitnessKind::SessionRegister => {
                self.registered_agents.insert(rec.principal.clone());
            }
            WitnessKind::LeaseConflict => {
                self.lease_conflicts = self.lease_conflicts.saturating_add(1);
            }
            WitnessKind::SessionEvent => {
                let event = rec
                    .payload
                    .get("event")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                match event {
                    "edit.refused"
                        if rec.payload.get("reason").and_then(JsonValue::as_str)
                            == Some("EXFIL_REFUSED") =>
                    {
                        self.refused_exfil_count = self.refused_exfil_count.saturating_add(1);
                    }
                    "workspace.epoch.advance" => {
                        let new_epoch = req_field_u64(&rec.payload, "epoch")?;
                        if new_epoch <= self.idempotency_epoch {
                            return Err(invalid_edit_history());
                        }
                        self.idempotency_epoch = new_epoch;
                    }
                    "workspace.idem.compact" => {
                        let through_seq = req_field_u64(&rec.payload, "compact_through_seq")?;
                        if through_seq < self.compacted_through_seq || through_seq > rec.seq {
                            return Err(invalid_edit_history());
                        }
                        self.compacted_through_seq = through_seq;
                        // Evict only committed replay keys at or below `through_seq` that have
                        // no colliding pending intent; unresolved and ambiguous histories stay
                        // pinned forever across compaction.
                        let evicted = self.compactable(through_seq).into_iter();
                        let evicted: Vec<_> = evicted.map(|(k, _)| k.to_owned()).collect();
                        for k in evicted {
                            self.edit_decisions.remove(&k);
                            self.compacted_edit_keys.insert(k);
                        }
                    }
                    _ => {}
                }
            }
            WitnessKind::OpCommit => {
                if let Some(receipt) = rec.payload.get("receipt") {
                    let action = receipt
                        .get("action")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    match action {
                        "workspace.init" => {
                            let ws = req_field_str(receipt, "workspace_root")?;
                            let total = req_field_u64(receipt, "total_budget")?;
                            let cleanup = req_field_u64(receipt, "cleanup_reserve")?;
                            let final_turn = req_field_u64(receipt, "final_turn_reserve")?;
                            let initial_tree = req_field_str(receipt, "initial_tree_digest")?;
                            let ledger = BudgetLedger::new(total, cleanup, final_turn)
                                .map_err(budget_err)?;
                            self.initialized = true;
                            self.workspace_root = Some(ws);
                            self.initial_tree_digest = Some(initial_tree);
                            self.root_budget = Some(ledger);
                        }
                        "budget.carve" => {
                            let child = req_field_str(receipt, "child")?;
                            let amount = req_field_u64(receipt, "amount")?;
                            let child_cleanup = receipt
                                .get("cleanup_reserve")
                                .and_then(JsonValue::as_u64)
                                .unwrap_or(0);
                            let child_final = receipt
                                .get("final_turn_reserve")
                                .and_then(JsonValue::as_u64)
                                .unwrap_or(0);
                            let root = self.root_budget.as_mut().ok_or_else(|| {
                                WorkflowError::new(
                                    "WITNESS_CHAIN_TAMPERED",
                                    "budget.carve before workspace.init",
                                    JsonValue::Null,
                                )
                            })?;
                            root.carve_child(&child, amount).map_err(budget_err)?;
                            let child_ledger =
                                BudgetLedger::new(amount, child_cleanup, child_final)
                                    .map_err(budget_err)?;
                            self.child_budgets.insert(child, child_ledger);
                        }
                        "workspace.edit" => {
                            let path = req_field_str(receipt, "path")?;
                            let cost = req_field_u64(receipt, "cost")?;
                            let pre_existed = receipt
                                .get("pre_existed")
                                .and_then(JsonValue::as_bool)
                                .unwrap_or(false);
                            let pre_digest = receipt
                                .get("pre_digest")
                                .and_then(JsonValue::as_str)
                                .map(String::from);
                            let post_digest = req_field_str(receipt, "post_digest")?;
                            let bytes_written = req_field_u64(receipt, "bytes_written")? as usize;
                            let lease_id = req_field_str(receipt, "lease_id")?;
                            let fence_token = req_field_u64(receipt, "fence_token")?;
                            let intent = self.pending_intents.remove(&rec.op_id);
                            if let Some(ref i) = intent {
                                match i.payload.get("edit_key_v1") {
                                    Some(JsonValue::Str(k)) => {
                                        if let Some(ops) = self.pending_by_key.get_mut(k) {
                                            ops.retain(|id| id != &rec.op_id);
                                            if ops.is_empty() {
                                                self.pending_by_key.remove(k);
                                            }
                                        }
                                    }
                                    None => {
                                        if let Some(count) =
                                            self.pending_unidentified_agents.get_mut(&i.principal)
                                        {
                                            *count = count.saturating_sub(1);
                                            if *count == 0 {
                                                self.pending_unidentified_agents
                                                    .remove(&i.principal);
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            let idempotency_key = match receipt.get("idempotency_key") {
                                Some(JsonValue::Str(key)) => Some(key.clone()),
                                None | Some(JsonValue::Null) => None,
                                _ => return Err(invalid_edit_history()),
                            };
                            let commitment = receipt.get("edit_key_v1");
                            let args_digest_field = receipt.get("edit_args_digest");
                            let session = match receipt.get("session") {
                                Some(JsonValue::Str(s)) => Some(s.clone()),
                                None | Some(JsonValue::Null) => None,
                                _ => return Err(invalid_edit_history()),
                            };
                            let idempotency_epoch = match receipt.get("idempotency_epoch") {
                                Some(JsonValue::Int(n)) if *n >= 0 => *n as u64,
                                None | Some(JsonValue::Null) => 0,
                                _ => return Err(invalid_edit_history()),
                            };
                            if let Some(JsonValue::Str(recorded_args_digest)) = args_digest_field {
                                let ws_id = self.workspace_root.as_deref().unwrap_or("");
                                if recorded_args_digest
                                    != &edit_args_digest(ws_id, &path, &post_digest, cost)
                                {
                                    return Err(invalid_edit_history());
                                }
                            } else if args_digest_field.is_some()
                                && !matches!(args_digest_field, Some(JsonValue::Null))
                            {
                                return Err(invalid_edit_history());
                            }
                            if self.edits_by_op.contains_key(&rec.op_id)
                                || intent.as_ref().and_then(|i| i.payload.get("edit_key_v1"))
                                    != commitment
                                || intent.as_ref().is_some_and(|i| {
                                    i.principal != rec.principal
                                        || [
                                            "path",
                                            "cost",
                                            "pre_existed",
                                            "pre_digest",
                                            "post_digest",
                                            "lease_id",
                                            "fence_token",
                                            "edit_args_digest",
                                            "session",
                                            "idempotency_epoch",
                                        ]
                                        .iter()
                                        .any(|f| i.payload.get(f) != receipt.get(f))
                                })
                            {
                                return Err(invalid_edit_history());
                            }
                            let key = match (commitment, idempotency_key.as_deref()) {
                                (Some(JsonValue::Str(digest)), None) => Some(digest.clone()),
                                (Some(JsonValue::Null), None) | (None, None) => None,
                                (None, Some(key)) => Some(edit_key_commitment(&rec.principal, key)),
                                _ => return Err(invalid_edit_history()),
                            };

                            let ledger = self.edit_budget(&rec.principal)?;
                            if intent.is_some() {
                                ledger
                                    .reconcile_exposure(&rec.op_id, Some(cost))
                                    .map_err(budget_err)?;
                            } else {
                                // Promotion receipts and older commit-only histories.
                                ledger.spend_direct(cost).map_err(budget_err)?;
                            }
                            let budget_available_after = ledger.available();

                            let idx = self.edits.len();
                            if let Some(key) = key {
                                if self.compacted_edit_keys.remove(&key) {
                                    self.edit_decisions.insert(key, EditDecision::Ambiguous);
                                } else {
                                    self.index_edit(key, EditDecision::Committed(idx));
                                }
                            }
                            self.edits_by_op.insert(rec.op_id.clone(), idx);
                            self.edits.push(CommittedEdit {
                                op_id: rec.op_id.clone(),
                                commit_seq: rec.seq,
                                agent: rec.principal.clone(),
                                path,
                                budget_available_after,
                                cost,
                                pre_existed,
                                pre_digest,
                                post_digest,
                                bytes_written,
                                lease_id,
                                fence_token,
                                undone_by_seq: None,
                                session,
                                idempotency_epoch,
                            });
                        }
                        "workspace.undo" => {
                            let undone_op = req_field_str(receipt, "undone_edit_op_id")?;
                            if let Some(&idx) = self.edits_by_op.get(&undone_op) {
                                self.edits[idx].undone_by_seq = Some(rec.seq);
                            }
                        }
                        "workspace.fork" => {
                            let branch = req_field_str(receipt, "branch")?;
                            let base_tree_digest = req_field_str(receipt, "base_tree_digest")?;
                            self.branches.insert(
                                branch.clone(),
                                ForkBranchRecord {
                                    branch,
                                    agent: rec.principal.clone(),
                                    base_tree_digest,
                                    fork_op_id: rec.op_id.clone(),
                                    fork_seq: rec.seq,
                                    status: BranchStatus::Active,
                                    budget_spent: 0,
                                    edit_count: 0,
                                    promoted_seq: None,
                                    discarded_seq: None,
                                },
                            );
                        }
                        "workspace.fork.edit" => {
                            let branch = req_field_str(receipt, "branch")?;
                            let cost = req_field_u64(receipt, "cost")?;
                            if let Some(child_ledger) = self.child_budgets.get_mut(&rec.principal) {
                                child_ledger.spend_direct(cost).map_err(budget_err)?;
                            } else if let Some(root) = self.root_budget.as_mut() {
                                root.spend_direct(cost).map_err(budget_err)?;
                            }
                            if let Some(br) = self.branches.get_mut(&branch) {
                                br.budget_spent = br.budget_spent.saturating_add(cost);
                                br.edit_count = br.edit_count.saturating_add(1);
                            }
                        }
                        "workspace.promote" => {
                            let branch = req_field_str(receipt, "branch")?;
                            if let Some(br) = self.branches.get_mut(&branch) {
                                br.status = BranchStatus::Promoted;
                                br.promoted_seq = Some(rec.seq);
                            }
                        }
                        "workspace.discard" => {
                            let branch = req_field_str(receipt, "branch")?;
                            if let Some(br) = self.branches.get_mut(&branch) {
                                br.status = BranchStatus::Discarded;
                                br.discarded_seq = Some(rec.seq);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        self.revoke_approvals
            .apply_for_revoke_check(rec)
            .map_err(WorkflowError::from_plane)?;
        self.applied_count += 1;
        self.applied_head_hash = rec.record_hash.clone();
        Ok(())
    }

    fn effective_decision(&self, key: &str) -> Option<ResolvedEditDecision<'_>> {
        let committed = self.edit_decisions.get(key);
        let pending = self.pending_by_key.get(key);
        match (committed, pending) {
            (None, None) => None,
            (Some(EditDecision::Committed(idx)), None) => {
                Some(ResolvedEditDecision::Committed(*idx))
            }
            (None, Some(ops)) if ops.len() == 1 => {
                let intent = self.pending_intents.get(&ops[0])?;
                let path = intent.payload.get("path")?.as_str()?;
                let post_digest = intent.payload.get("post_digest")?.as_str()?;
                let cost = intent.payload.get("cost")?.as_u64()?;
                Some(ResolvedEditDecision::Unresolved {
                    op_id: intent.op_id.as_str(),
                    path,
                    post_digest,
                    cost,
                })
            }
            _ => Some(ResolvedEditDecision::Ambiguous),
        }
    }

    fn unresolved_edit(&self, key: &str) -> Option<(&str, &str)> {
        match self.effective_decision(key) {
            Some(ResolvedEditDecision::Unresolved { op_id, path, .. }) => Some((op_id, path)),
            _ => None,
        }
    }

    /// The keys that a compaction through `through_seq` forgets, each with its edit.
    fn compactable(&self, through_seq: u64) -> Vec<(&str, &CommittedEdit)> {
        let keys = self.edit_decisions.iter();
        let keys = keys.filter(|(key, _)| !self.pending_by_key.contains_key(*key));
        keys.filter_map(|(key, decision)| match decision {
            EditDecision::Committed(idx) => Some((key.as_str(), &self.edits[*idx])),
            EditDecision::Ambiguous => None,
        })
        .filter(|(_, edit)| edit.commit_seq <= through_seq)
        .collect()
    }

    fn count_compactable(&self, through_seq: u64) -> (u64, u64) {
        let newly_compacted = self.compactable(through_seq).len() as u64;
        let mut retained_unresolved = 0u64;
        for (k, decision) in &self.edit_decisions {
            if self.pending_by_key.contains_key(k) || matches!(decision, EditDecision::Ambiguous) {
                retained_unresolved = retained_unresolved.saturating_add(1);
            }
        }
        for k in self.pending_by_key.keys() {
            if !self.edit_decisions.contains_key(k) {
                retained_unresolved = retained_unresolved.saturating_add(1);
            }
        }
        (newly_compacted, retained_unresolved)
    }

    /// The refusal of a compaction through a position outside the range that is left, in
    /// the numbers of whoever asks. A profile without a workspace is refused elsewhere.
    pub(crate) fn compaction_refusal(
        &self,
        through: u64,
        seq_map: &VisibleSeqMap,
    ) -> Option<WorkflowError> {
        let min = seq_map.visible_at_or_before(self.compacted_through_seq);
        let max = seq_map.visible_count;
        if !self.initialized || (min..=max).contains(&through) {
            return None;
        }
        Some(WorkflowError::new(
            "INVALID_INPUT",
            format!("compact_through_seq {through} outside valid range {min}..={max}"),
            JsonValue::Null,
        ))
    }

    fn edit_budget(&mut self, principal: &str) -> Result<&mut BudgetLedger, WorkflowError> {
        self.child_budgets
            .get_mut(principal)
            .or(self.root_budget.as_mut())
            .ok_or_else(invalid_edit_history)
    }

    fn index_edit(&mut self, key: String, decision: EditDecision) {
        self.edit_decisions
            .entry(key)
            .and_modify(|entry| *entry = EditDecision::Ambiguous)
            .or_insert(decision);
    }

    fn lookup_edit(
        &self,
        agent: &str,
        key: &str,
        args: Option<(&str, &str, u64)>,
        now: u64,
    ) -> Result<Option<&CommittedEdit>, WorkflowError> {
        if self.pending_unidentified_agents.contains_key(agent)
            || self.compacted_edit_keys.contains(key)
        {
            return Err(edit_unknown(None));
        }
        let (path, digest, cost, outcome) = match self.effective_decision(key) {
            None => return Ok(None),
            Some(ResolvedEditDecision::Ambiguous) => return Err(edit_unknown(None)),
            Some(ResolvedEditDecision::Unresolved {
                op_id,
                path,
                post_digest,
                cost,
            }) => (path, post_digest, cost, Err(edit_unknown(Some(op_id)))),
            Some(ResolvedEditDecision::Committed(index)) => {
                let edit = &self.edits[index];
                (
                    edit.path.as_str(),
                    edit.post_digest.as_str(),
                    edit.cost,
                    Ok(Some(edit)),
                )
            }
        };
        if !self.active_leases.is_holder(agent, path, now) {
            if let Some(revoked) = self.active_leases.revoked_covering(agent, path) {
                return Err(lease_revoked(path, agent, revoked));
            }
            return Err(WorkflowError::new(
                "LEASE_REQUIRED",
                "a current lease is required to disclose this edit",
                JsonValue::Null,
            ));
        }
        if let Some(requested) = args
            && requested != (path, digest, cost)
        {
            return Err(WorkflowError::new(
                "IDEMPOTENCY_CONFLICT",
                "the saved key is bound to different workspace edit arguments",
                JsonValue::Null,
            ));
        }
        outcome
    }

    fn require_initialized(&self, workspace: &WorkspaceJail) -> Result<(), WorkflowError> {
        if !self.initialized {
            return Err(WorkflowError::new(
                "WORKSPACE_NOT_INITIALIZED",
                "profile has not been initialized with workspace-init",
                JsonValue::Null,
            ));
        }
        let expected = self.workspace_root.as_deref().unwrap_or("");
        let observed = workspace.root().to_string_lossy();
        if expected != observed {
            return Err(WorkflowError::new(
                "WORKSPACE_MISMATCH",
                format!("profile is bound to `{expected}`, not `{observed}`"),
                JsonValue::obj(vec![
                    ("expected_workspace", JsonValue::str_val(expected)),
                    ("observed_workspace", JsonValue::str_val(observed.as_ref())),
                ]),
            ));
        }
        Ok(())
    }

    fn verify_all_budgets_conserved(&self) -> Result<(), WorkflowError> {
        if let Some(ref root) = self.root_budget {
            root.verify_conservation().map_err(budget_err)?;
        }
        for child in self.child_budgets.values() {
            child.verify_conservation().map_err(budget_err)?;
        }
        Ok(())
    }
}

fn invalid_edit_history() -> WorkflowError {
    WorkflowError::new(
        "WITNESS_CHAIN_TAMPERED",
        "inconsistent workspace edit intent or receipt",
        JsonValue::Null,
    )
}

fn budget_err(err: BudgetError) -> WorkflowError {
    match err {
        BudgetError::InsufficientAvailableBudget {
            requested,
            available,
        } => WorkflowError::new(
            "BUDGET_EXCEEDED",
            format!(
                "requested {requested} exceeds spendable/carvable available {available} (cleanup/final-turn reserves protected)"
            ),
            JsonValue::obj(vec![
                ("requested", JsonValue::from(requested)),
                ("available", JsonValue::from(available)),
            ]),
        ),
        BudgetError::InvalidReserveConfiguration => WorkflowError::new(
            "INVALID_BUDGET_RESERVES",
            "cleanup_reserve + final_turn_reserve exceeds total_budget",
            JsonValue::Null,
        ),
        BudgetError::DuplicateChildId(child) => WorkflowError::new(
            "DUPLICATE_CHILD_BUDGET",
            format!("child budget already carved for `{child}`"),
            JsonValue::obj(vec![("child", JsonValue::str_val(child))]),
        ),
        other => WorkflowError::new("BUDGET_ERROR", other.to_string(), JsonValue::Null),
    }
}

fn req_field_str(v: &JsonValue, key: &str) -> Result<String, WorkflowError> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .map(String::from)
        .ok_or_else(|| {
            WorkflowError::new(
                "WITNESS_CHAIN_TAMPERED",
                format!("missing string field `{key}` in witness record"),
                JsonValue::Null,
            )
        })
}

fn req_field_u64(v: &JsonValue, key: &str) -> Result<u64, WorkflowError> {
    v.get(key).and_then(JsonValue::as_u64).ok_or_else(|| {
        WorkflowError::new(
            "WITNESS_CHAIN_TAMPERED",
            format!("missing u64 field `{key}` in witness record"),
            JsonValue::Null,
        )
    })
}

fn validate_agent_name(agent: &str) -> Result<(), WorkflowError> {
    if agent.is_empty()
        || agent.len() > 64
        || !agent
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!("invalid agent principal `{agent}`"),
            JsonValue::Null,
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct WorkspaceProfile<'a> {
    pub(crate) root: &'a Path,
    pub(crate) vault: Option<&'a SecretsVault>,
    // Set by a caller that already holds this profile's lock.
    pub(crate) held: Option<&'a WorkspaceLock>,
    pub(crate) live: Option<&'a LiveStores<'a>>,
    /// The time for leases, in place of the clock.
    pub(crate) now_ms: Option<u64>,
    /// Only a server has this. Without it, all files are read in the call.
    pub(crate) files: Option<KnownFiles<'a>>,
}

/// The stores of a running server, lent to one call. Opening them again would
/// read the whole log each time (`fos-zckc7.13`). The server holds the lock and
/// has read what others wrote.
pub(crate) struct LiveStores<'a> {
    witness: RefCell<&'a mut HostedWitness>,
    depot: RefCell<&'a mut Depot>,
    atlas: RefCell<&'a mut HostedAtlas>,
    workspace: RefCell<&'a mut Option<WorkspaceProjection>>,
    /// Why they take no change now. They can still be read.
    refused: Option<PlaneError>,
}

impl<'a> LiveStores<'a> {
    pub(crate) fn lend(
        witness: &'a mut HostedWitness,
        depot: &'a mut Depot,
        atlas: &'a mut HostedAtlas,
        workspace: &'a mut Option<WorkspaceProjection>,
        refused: Option<PlaneError>,
    ) -> Self {
        Self {
            witness: RefCell::new(witness),
            depot: RefCell::new(depot),
            atlas: RefCell::new(atlas),
            workspace: RefCell::new(workspace),
            refused,
        }
    }
}

/// What a call works on: its own, or the server's.
enum Store<'a, T> {
    Own(Box<T>),
    Lent(RefMut<'a, &'a mut T>),
}

impl<T> Store<'_, T> {
    fn own(it: T) -> Self {
        Self::Own(Box::new(it))
    }
}

impl<T> Deref for Store<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Own(it) => it,
            Self::Lent(it) => it,
        }
    }
}

impl<T> DerefMut for Store<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        match self {
            Self::Own(it) => it,
            Self::Lent(it) => it,
        }
    }
}

/// A path names the profile without its live broker.
impl<'a, P: AsRef<Path> + ?Sized> From<&'a P> for WorkspaceProfile<'a> {
    fn from(root: &'a P) -> Self {
        Self::offline(root.as_ref())
    }
}

impl<'a> WorkspaceProfile<'a> {
    pub fn offline(root: &'a Path) -> Self {
        Self {
            root,
            vault: None,
            held: None,
            live: None,
            now_ms: None,
            files: None,
        }
    }

    fn now(self) -> u64 {
        self.now_ms.unwrap_or_else(now_ms)
    }

    /// Say that this file or directory changes now. This comes before the change.
    fn touch(self, path: &Path) {
        if let Some(files) = self.files {
            files.touched.borrow_mut().note(path);
        }
    }

    /// The files of this directory as they are now.
    fn tree_map(self, dir: &WorkspaceJail) -> Result<Tree, WorkflowError> {
        let known = self.files.and_then(|files| {
            let reading = files.reading?;
            let tree = match reading.trees.get(dir.root())? {
                Ok(tree) => tree,
                Err(e) => return Some(Err(e.clone())),
            };
            files.follow(dir, reading.mark, tree)
        });
        let Some(tree) = known else {
            return self.read_all(dir);
        };
        // In a test nobody else writes, so a difference is a change without a note.
        #[cfg(test)]
        if let Ok(tree) = &tree
            && !self
                .files
                .is_some_and(|files| files.touched.borrow().external_writes)
        {
            assert_eq!(Ok(tree), dir.tree_map().as_ref(), "a change was not noted");
        }
        tree
    }

    /// Everybody waits for this if it happens in a turn.
    fn read_all(self, dir: &WorkspaceJail) -> Result<Tree, WorkflowError> {
        #[cfg(test)]
        if let Some(files) = self.files {
            files.touched.borrow_mut().read_in_turn += 1;
        }
        dir.tree_map()
    }

    fn tree_digest(self, dir: &WorkspaceJail) -> Result<(String, usize), WorkflowError> {
        let tree = self.tree_map(dir)?;
        Ok((digest_of_tree(&tree), tree.len()))
    }

    pub(crate) fn holding(self, lock: &'a WorkspaceLock) -> Self {
        Self {
            held: Some(lock),
            ..self
        }
    }

    // The lock belongs to the open file. Taking it again in this process would
    // refuse the caller's own operation.
    fn guard(self, jail: &ProfileJail) -> Result<Option<WorkspaceLock>, WorkflowError> {
        if self.held.is_some() {
            return Ok(None);
        }
        lock_stores(jail)
            .map(Some)
            .map_err(WorkflowError::from_plane)
    }

    fn require_custody(self, jail: &ProfileJail) -> Result<(), WorkflowError> {
        require_custody(self.vault, jail)
    }

    fn protected(self, bytes: &[u8]) -> bool {
        is_protected(self.vault, bytes)
    }
}

/// Only a vault that is open and knows its whole history can say which bytes are a secret.
pub(crate) fn require_custody(
    vault: Option<&SecretsVault>,
    jail: &ProfileJail,
) -> Result<(), WorkflowError> {
    if !SecretsVault::covers_workspace_history(vault, jail).map_err(WorkflowError::from_plane)? {
        return Err(WorkflowError::new(
            "CUSTODY_UNAVAILABLE",
            "credential history unavailable for this write. Use the profile's live broker",
            JsonValue::Null,
        ));
    }
    Ok(())
}

/// Bytes that must not get into a log or a store.
pub(crate) fn is_protected(vault: Option<&SecretsVault>, bytes: &[u8]) -> bool {
    vault.is_some_and(|vault| vault.contains_credential(bytes))
        || crate::session::shows_secret(bytes)
        || FORBIDDEN_SECRET_MARKERS.iter().any(|marker| {
            bytes
                .windows(marker.len())
                .any(|part| part == marker.as_bytes())
        })
}

/// The names that the server gives to its own operations, without their number.
const SERVER_OPERATIONS: [&str; 20] = [
    "op-carve",
    "op-discard",
    "op-edit",
    "op-epoch",
    "op-fork",
    "op-idem-compact",
    "op-lease-acq",
    "op-lease-conflict",
    "op-lease-end",
    "op-lease-rel",
    "op-lease-renew",
    "op-log-gap",
    "op-promote",
    "op-reg",
    "op-slot-end",
    "op-swarm",
    "op-undo",
    "op-ws-init",
    "sec05",
    "sec08",
];

/// No client may use such a name. The next one can be guessed, and whoever takes
/// it stops an edit of somebody else (`fos-zckc7.16`). Reserves both legacy decimal
/// `<prefix>-<seq>` names and random hex-tagged `<prefix>-h<32hex>` names (`#59697`/`#59907`).
pub(crate) fn is_server_operation(op_id: &str) -> bool {
    let generated = op_id.rsplit_once('-').filter(|(_, suffix)| {
        (!suffix.is_empty() && suffix.bytes().all(|digit| digit.is_ascii_digit()))
            || is_server_hex_suffix(suffix)
    });
    let own = |name: &str| {
        let mut rests = SERVER_OPERATIONS
            .iter()
            .filter_map(|own| name.strip_prefix(own));
        rests.any(|rest| rest.is_empty() || rest.starts_with('-'))
    };
    op_id.starts_with(&trial_op_id(""))
        || op_id.starts_with(&crate::config::trial_revert_op_id(""))
        || generated.is_some_and(|(name, _)| own(name))
}

fn server_op_tag(op_id: &str) -> &str {
    op_id.rsplit_once('-').map_or(op_id, |(_, tag)| tag)
}

fn ensure_disjoint_roots(jail: &ProfileJail, ws: &WorkspaceJail) -> Result<(), WorkflowError> {
    if jail.root().starts_with(ws.root()) || ws.root().starts_with(jail.root()) {
        return Err(WorkflowError::new(
            "PROFILE_WORKSPACE_OVERLAP",
            "profile_root and workspace_root must be disjoint directories so workspace edits cannot touch Witness/Depot/Atlas",
            JsonValue::obj(vec![
                (
                    "profile_root",
                    JsonValue::str_val(jail.root().to_string_lossy().as_ref()),
                ),
                (
                    "workspace_root",
                    JsonValue::str_val(ws.root().to_string_lossy().as_ref()),
                ),
            ]),
        ));
    }
    Ok(())
}

// Explicit unlock on drop ensures a concurrent sibling-thread `fork()` before
// `exec()` cannot transiently hold the inherited file description's `flock`
// past the end of this operation and trigger spurious `WORKSPACE_BUSY`.
pub(crate) struct WorkspaceLock(File);

impl WorkspaceLock {
    /// `None` when somebody else holds it.
    pub(crate) fn take(file: File) -> Result<Option<Self>, PlaneError> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(PlaneError::Io(e.to_string())),
        }
    }
}

impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing the file right after this frees the lock as well"
        )]
        let _ = self.0.unlock();
    }
}

// Clients can be separate processes. Lock the stable directory inode before
// opening either store, not a file replaced during an atomic update. Contention
// must return to the caller without waiting or dispatching a second operation.
pub(crate) fn lock_stores(jail: &ProfileJail) -> Result<WorkspaceLock, PlaneError> {
    let dir = File::open(jail.root()).map_err(|e| PlaneError::Io(e.to_string()))?;
    WorkspaceLock::take(dir)?.ok_or_else(|| {
        PlaneError::ProfileBusy(
            "another workspace operation is active. Check its status before retrying".into(),
        )
    })
}

/// Non-blocking directory lock (`flock`) returning `Ok(None)` when another plane
/// holds it. Used to coordinate workspace `zones/` staging and leftover cleanup
/// across independent profiles on the same workspace.
pub(crate) fn try_lock_dir(dir: &Path) -> Result<Option<WorkspaceLock>, PlaneError> {
    let file = File::open(dir).map_err(|e| PlaneError::Io(e.to_string()))?;
    WorkspaceLock::take(file)
}

/// Start-up has no caller to send back, so it outlasts a command that is still
/// writing. `limit` keeps a stuck command from hanging it for good.
pub(crate) fn wait_for_stores(
    jail: &ProfileJail,
    limit: Duration,
) -> Result<WorkspaceLock, PlaneError> {
    let deadline = Instant::now() + limit;
    loop {
        match lock_stores(jail) {
            Err(PlaneError::ProfileBusy(_)) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            outcome => return outcome,
        }
    }
}

/// One server per profile, for as long as it serves. The file is never removed.
/// Otherwise two servers could each lock a different file of this name.
pub(crate) fn lock_server(jail: &ProfileJail) -> Result<WorkspaceLock, PlaneError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(jail.resolve_rel("server.lock")?)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    WorkspaceLock::take(file)?.ok_or_else(|| {
        PlaneError::ServerRunning(
            "another server serves this profile. Use its sockets, or stop it first".into(),
        )
    })
}

// Without a lock of its own when the caller holds it.
type ProfileStores<'a> = (
    ProfileJail,
    Store<'a, HostedWitness>,
    Store<'a, Depot>,
    Option<WorkspaceLock>,
);

fn open_profile_stores(profile: WorkspaceProfile<'_>) -> Result<ProfileStores<'_>, WorkflowError> {
    if let Some(live) = profile.live {
        if let Some(refused) = &live.refused {
            return Err(WorkflowError::from_plane(refused.clone()));
        }
        // The server has opened this profile already. Reinitializing it
        // would change directory metadata even during an edit preview.
        let jail = ProfileJail::open_existing(profile.root).map_err(WorkflowError::from_plane)?;
        let witness = Store::Lent(live.witness.borrow_mut());
        let depot = Store::Lent(live.depot.borrow_mut());
        return Ok((jail, witness, depot, None));
    }
    let jail = ProfileJail::open(profile.root).map_err(WorkflowError::from_plane)?;
    let guard = profile.guard(&jail)?;
    let (witness, depot) = open_stores_for_change(&jail).map_err(WorkflowError::from_plane)?;
    Ok((jail, Store::own(witness), Store::own(depot), guard))
}

fn open_stores_for_change(jail: &ProfileJail) -> Result<(HostedWitness, Depot), PlaneError> {
    let mut witness = HostedWitness::open(jail, WITNESS_FILE)?;
    witness.require_settled()?;
    let mut cuts = Vec::from_iter(witness.take_cut());
    let (depot, refused) = open_depot(jail, &mut cuts)?;
    if let Some(reason) = refused {
        return Err(depot_not_writable(&reason));
    }
    for cut in &cuts {
        record_cut(&mut witness, cut)?;
    }
    Ok((witness, depot))
}

pub(crate) fn depot_not_writable(reason: &str) -> PlaneError {
    PlaneError::ChangesRefused(format!("Depot's journals take no record: {reason}"))
}

/// Say in the Witness log which unfinished line was cut from which log.
pub(crate) fn record_cut(
    witness: &mut HostedWitness,
    cut: &CutLine,
) -> Result<WitnessRecord, PlaneError> {
    witness
        .append(&cut.op_id(), "hosted-plane", WitnessKind::SessionEvent, cut.to_json())
        .map_err(|e| {
            PlaneError::ChangesRefused(format!(
                "an unfinished line of {} bytes at {} was cut from {}, but there is no record of that: {e}",
                cut.bytes, cut.offset, cut.log
            ))
        })
}

/// Map a Depot error into a `PlaneError`: lock contention is busy, never damage.
pub(crate) fn depot_error(err: DepotError) -> PlaneError {
    match err {
        DepotError::StoreBusy(reason) => PlaneError::ProfileBusy(reason),
        other => PlaneError::Depot(other.to_string()),
    }
}

/// Settle the ends of Depot's journals and open it. The caller holds the profile
/// lock. When the journals take no opening record, for example on a full disk,
/// Depot can only be read, and this returns the reason.
pub(crate) fn open_depot(
    jail: &ProfileJail,
    cuts: &mut Vec<CutLine>,
) -> Result<(Depot, Option<String>), PlaneError> {
    open_depot_inner(jail, cuts, None)
}

/// Same as [`open_depot`], bounding every Depot directory-lock wait on the
/// returned handle to `lock_wait`.
pub(crate) fn open_depot_with_timeout(
    jail: &ProfileJail,
    cuts: &mut Vec<CutLine>,
    lock_wait: Duration,
) -> Result<(Depot, Option<String>), PlaneError> {
    open_depot_inner(jail, cuts, Some(lock_wait))
}

fn open_depot_inner(
    jail: &ProfileJail,
    cuts: &mut Vec<CutLine>,
    lock_wait: Option<Duration>,
) -> Result<(Depot, Option<String>), PlaneError> {
    let settle = |cuts: &mut Vec<CutLine>| {
        let mut journals = ["depot/pin_wal.log", "depot/roots.log"].into_iter();
        journals.try_for_each(|journal| settle_journal(jail, journal, cuts))
    };
    let depot_dir = jail.resolve_rel("depot")?;
    let opened = settle(cuts).and_then(|()| {
        match lock_wait {
            Some(limit) => Depot::open_hosted_with_timeout(&depot_dir, limit),
            None => Depot::open_hosted(&depot_dir),
        }
        .map_err(depot_error)
    });
    let reason = match opened {
        Ok(depot) => return Ok((depot, None)),
        // Lock contention is transient busyness, not a read-only disk; never wait twice.
        Err(err @ PlaneError::ProfileBusy(_)) => return Err(err),
        Err(e) => e.to_string(),
    };
    // The opening record may have been cut short just now.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the reader below refuses damage in a journal as well"
    )]
    let _ = settle(&mut Vec::new());
    let depot = Depot::read_hosted(&depot_dir).map_err(depot_error)?;
    Ok((depot, Some(reason)))
}

/// The records for a command that changes nothing. It holds the profile lock, so
/// that no record it reports can be cut a moment later.
fn read_profile(
    profile: WorkspaceProfile<'_>,
) -> Result<(ProfileJail, Records<'_>, Option<WorkspaceLock>), WorkflowError> {
    let jail = ProfileJail::open(profile.root).map_err(WorkflowError::from_plane)?;
    let guard = profile.guard(&jail)?;
    let records = read_records(profile, &jail)?;
    Ok((jail, records, guard))
}

/// The records of a log, read for this call or lent by the server.
enum Records<'a> {
    Read(Vec<WitnessRecord>),
    Lent(Ref<'a, [WitnessRecord]>),
}

impl Deref for Records<'_> {
    type Target = [WitnessRecord];

    fn deref(&self) -> &[WitnessRecord] {
        match self {
            Self::Read(records) => records,
            Self::Lent(records) => records,
        }
    }
}

fn read_records<'a>(
    profile: WorkspaceProfile<'a>,
    jail: &ProfileJail,
) -> Result<Records<'a>, WorkflowError> {
    if let Some(live) = profile.live {
        let records = Ref::map(live.witness.borrow(), |log| log.records());
        return Ok(Records::Lent(records));
    }
    HostedWitness::verify_and_read_all(jail, WITNESS_FILE)
        .map(Records::Read)
        .map_err(WorkflowError::from_plane)
}

/// The workspace projection of these records, replayed for a one-shot command or
/// incrementally caught up on the server's cached projection (`fos-zckc7.13`).
enum Proj<'a> {
    Own(Box<WorkspaceProjection>),
    Lent(RefMut<'a, WorkspaceProjection>),
}

impl Deref for Proj<'_> {
    type Target = WorkspaceProjection;

    fn deref(&self) -> &WorkspaceProjection {
        match self {
            Self::Own(p) => p,
            Self::Lent(p) => p,
        }
    }
}

fn projection_of<'a>(
    profile: WorkspaceProfile<'a>,
    records: &[WitnessRecord],
) -> Result<Proj<'a>, WorkflowError> {
    let Some(live) = profile.live else {
        return WorkspaceProjection::replay(records)
            .map(Box::new)
            .map(Proj::Own);
    };
    let mut slot = live.workspace.borrow_mut();
    match slot.as_mut() {
        Some(proj) if proj.matches_prefix(records) => {
            if let Err(err) = proj.catch_up(records) {
                **slot = None;
                return Err(err);
            }
        }
        _ => {
            let proj = WorkspaceProjection::replay(records)?;
            **slot = Some(proj);
        }
    }
    let proj = RefMut::filter_map(slot, |opt| opt.as_mut()).map_err(|_| {
        WorkflowError::new(
            "INVARIANT_VIOLATION",
            "missing workspace projection",
            JsonValue::Null,
        )
    })?;
    Ok(Proj::Lent(proj))
}

/// The view of these records, which are all that the log has.
fn view_of<'a>(
    profile: WorkspaceProfile<'a>,
    records: &[WitnessRecord],
) -> Result<Store<'a, HostedAtlas>, PlaneError> {
    let Some(live) = profile.live else {
        return HostedAtlas::rebuild_from_records(records).map(Store::own);
    };
    let mut atlas = live.atlas.borrow_mut();
    for rec in records.iter().skip(atlas.applied_seq as usize) {
        atlas.apply(rec)?;
    }
    Ok(Store::Lent(atlas))
}

/// The view after a change, which is in the log by now. A command without a
/// server also saves it. A server does that when it stops.
fn view_after_change<'a>(
    profile: WorkspaceProfile<'a>,
    jail: &ProfileJail,
    witness: &HostedWitness,
) -> Result<Store<'a, HostedAtlas>, WorkflowError> {
    let recorded = |e: PlaneError| {
        WorkflowError::from_plane(PlaneError::RecordedOnly {
            seq: witness.head_seq(),
            reason: e.to_string(),
        })
    };
    let atlas = view_of(profile, witness.records()).map_err(recorded)?;
    if let Store::Own(own) = &atlas {
        own.persist(jail, ATLAS_FILE).map_err(recorded)?;
    }
    Ok(atlas)
}

// A swarm is one writer. Reopening the stores between steps would release the
// profile lock, let another edit into the undo interval and repeatedly scan the
// whole journal. Single commands still open only after validating their input.
struct WorkspaceWriter<'r, 'a> {
    profile: WorkspaceProfile<'a>,
    workspace_root: &'r Path,
    stores: Option<ProfileStores<'a>>,
}

impl<'r, 'a> WorkspaceWriter<'r, 'a> {
    fn new(profile: WorkspaceProfile<'a>, workspace_root: &'r Path) -> Self {
        Self {
            profile,
            workspace_root,
            stores: None,
        }
    }

    fn stores(&mut self) -> Result<&mut ProfileStores<'a>, WorkflowError> {
        Ok(match &mut self.stores {
            Some(stores) => stores,
            slot @ None => slot.insert(open_profile_stores(self.profile)?),
        })
    }

    fn cut_digest(&mut self) -> Result<String, WorkflowError> {
        let Some((jail, witness, ..)) = &self.stores else {
            return Err(WorkflowError::new(
                "INVARIANT_VIOLATION",
                "missing writer",
                JsonValue::Null,
            ));
        };
        Ok(view_after_change(self.profile, jail, witness)?.cut_digest())
    }
}

fn seal_snapshot_in_depot(
    depot: &mut Depot,
    witness: &mut HostedWitness,
    agent: &str,
    op_id: &str,
    root_name: &str,
    bytes: &[u8],
) -> Result<(String, u64), WorkflowError> {
    let tx_id = format!("tx-{root_name}");
    let put = depot
        .put(SNAPSHOT_DOMAIN, ObjectKind::Blob, bytes, &[], &tx_id, agent)
        .map_err(|e| WorkflowError::from_plane(depot_error(e)))?;
    let root = depot
        .publish_root(root_name, &put.pub_id, &put.digest, put.generation, false)
        .map_err(|e| {
            if !matches!(e, DepotError::StoreBusy(_)) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply gives the first failure, and an open publication only keeps its objects"
                )]
                let _ = depot.cancel_publish(&put.pub_id);
            }
            WorkflowError::from_plane(depot_error(e))
        })?;
    witness
        .append(
            op_id,
            agent,
            WitnessKind::DepotPublish,
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val(&root.domain)),
                ("root_name", JsonValue::str_val(&root.root_name)),
                ("digest", JsonValue::str_val(&root.digest)),
                ("generation", JsonValue::Int(root.generation as i64)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    Ok((root.digest, root.generation))
}

/// No path goes into the message, because another agent may have chosen it.
fn file_error(failure: Failure) -> WorkflowError {
    let why = format!("changing the files of the workspace: {failure}");
    WorkflowError::new(failure.code(), why, JsonValue::Null)
}

/// Replace a file of the workspace. It keeps its mode, so a script stays executable.
fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), WorkflowError> {
    if let Some(parent) = path.parent() {
        durable::create_dirs(parent).map_err(file_error)?;
    }
    let mode = fs::symlink_metadata(path).map(|meta| meta.permissions().mode() & 0o7777);
    durable::replace(path, bytes, mode.ok()).map_err(file_error)
}

/// Remove a file of the workspace, and the directories that are empty without it.
fn remove_workspace_file(root: &Path, path: &Path) -> Result<(), WorkflowError> {
    durable::remove(path)
        .and_then(|()| durable::remove_empty_dirs(root, path.parent()))
        .map_err(file_error)
}

fn budget_to_json(ledger: &BudgetLedger) -> JsonValue {
    JsonValue::obj(vec![
        ("total_grant", JsonValue::Int(ledger.total_grant() as i64)),
        (
            "cleanup_reserve",
            JsonValue::Int(ledger.cleanup_reserve() as i64),
        ),
        (
            "final_turn_reserve",
            JsonValue::Int(ledger.final_turn_reserve() as i64),
        ),
        ("spent", JsonValue::Int(ledger.spent() as i64)),
        ("carved", JsonValue::Int(ledger.carved_total() as i64)),
        ("available", JsonValue::Int(ledger.available() as i64)),
        (
            "conserved",
            JsonValue::Bool(ledger.verify_conservation().is_ok()),
        ),
    ])
}

fn check_witness_u64(val: u64, name: &str) -> Result<(), WorkflowError> {
    if val > i64::MAX as u64 {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!("{name} exceeds the Witness integer range"),
            JsonValue::obj(vec![
                (name, JsonValue::from(val)),
                ("most", JsonValue::Int(i64::MAX)),
            ]),
        ));
    }
    Ok(())
}

/// Initialize an isolated hosted profile bound to a real workspace directory and conserved `BudgetLedger`.
pub fn workspace_init(
    profile_root: &Path,
    workspace_root: &Path,
    total_budget: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
) -> Result<JsonValue, WorkflowError> {
    check_witness_u64(total_budget, "total_budget")?;
    check_witness_u64(cleanup_reserve, "cleanup_reserve")?;
    check_witness_u64(final_turn_reserve, "final_turn_reserve")?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let ledger =
        BudgetLedger::new(total_budget, cleanup_reserve, final_turn_reserve).map_err(budget_err)?;
    let profile = WorkspaceProfile::offline(profile_root);
    let (jail, mut witness, _depot, _guard) = open_profile_stores(profile)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    if proj.initialized {
        return Err(WorkflowError::new(
            "WORKSPACE_ALREADY_INITIALIZED",
            format!(
                "profile already initialized for `{}`",
                proj.workspace_root.as_deref().unwrap_or("")
            ),
            JsonValue::Null,
        ));
    }
    let (tree_digest, file_count) = ws.tree_digest()?;
    let ws_str = ws.root().to_string_lossy().to_string();
    let op_id = next_server_op_id("op-ws-init-").map_err(WorkflowError::from_plane)?;
    witness
        .append(
            &op_id,
            "operator",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.init")),
                ("workspace_root", JsonValue::str_val(&ws_str)),
                ("total_budget", JsonValue::Int(total_budget as i64)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let receipt = JsonValue::obj(vec![
        ("action", JsonValue::str_val("workspace.init")),
        ("workspace_root", JsonValue::str_val(&ws_str)),
        ("total_budget", JsonValue::Int(total_budget as i64)),
        ("cleanup_reserve", JsonValue::Int(cleanup_reserve as i64)),
        (
            "final_turn_reserve",
            JsonValue::Int(final_turn_reserve as i64),
        ),
        ("initial_tree_digest", JsonValue::str_val(&tree_digest)),
        ("initial_file_count", JsonValue::Int(file_count as i64)),
    ]);
    let rec = witness
        .append(
            &op_id,
            "operator",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.init")),
                ("receipt", receipt),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let atlas = view_after_change(profile, &jail, &witness)?;
    let confinement = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            (
                "profile_root",
                JsonValue::str_val(jail.root().to_string_lossy().as_ref()),
            ),
            ("workspace_root", JsonValue::str_val(&ws_str)),
            ("initial_tree_digest", JsonValue::str_val(&tree_digest)),
            ("initial_file_count", JsonValue::Int(file_count as i64)),
            ("budget", budget_to_json(&ledger)),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas.cut_digest())),
            ("confinement", confinement.to_json()),
        ]),
    ))
}

/// Register an agent and carve a bounded child budget strictly from root `available()`.
pub fn workspace_budget_carve<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    amount: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
) -> Result<JsonValue, WorkflowError> {
    workspace_budget_carve_by(
        profile,
        workspace_root,
        "operator",
        agent,
        amount,
        cleanup_reserve,
        final_turn_reserve,
    )
}

/// Register an agent and carve a bounded child budget, recording `actor` as the
/// Witness principal that initiated the carve.
pub(crate) fn workspace_budget_carve_by<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    actor: &str,
    agent: &str,
    amount: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
) -> Result<JsonValue, WorkflowError> {
    carve_in(
        &mut WorkspaceWriter::new(profile.into(), workspace_root),
        actor,
        agent,
        amount,
        cleanup_reserve,
        final_turn_reserve,
    )
}

/// What `workspace.budget.carve` would do now, binding `agent`, `amount`, and both
/// reserves so an approval for one carve cannot be applied to another.
pub(crate) fn budget_carve_effect(
    workspace: &WorkspaceProjection,
    agent: &str,
    amount: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
) -> Result<Effect, WorkflowError> {
    validate_agent_name(agent)?;
    check_witness_u64(amount, "amount")?;
    check_witness_u64(cleanup_reserve, "cleanup_reserve")?;
    check_witness_u64(final_turn_reserve, "final_turn_reserve")?;
    let _ = BudgetLedger::new(amount, cleanup_reserve, final_turn_reserve).map_err(budget_err)?;
    let mut root_probe = workspace.root_budget.clone().ok_or_else(|| {
        WorkflowError::new(
            "WORKSPACE_NOT_INITIALIZED",
            "missing root budget",
            JsonValue::Null,
        )
    })?;
    let _ = root_probe.carve_child(agent, amount).map_err(budget_err)?;
    Ok(Effect {
        method: "workspace.budget.carve".into(),
        target: agent.to_owned(),
        details: JsonValue::obj(vec![
            ("agent", JsonValue::str_val(agent)),
            ("amount", JsonValue::from(amount)),
            ("cleanup_reserve", JsonValue::from(cleanup_reserve)),
            ("final_turn_reserve", JsonValue::from(final_turn_reserve)),
        ]),
    })
}

fn carve_in(
    writer: &mut WorkspaceWriter<'_, '_>,
    actor: &str,
    agent: &str,
    amount: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
) -> Result<JsonValue, WorkflowError> {
    // `actor` is any principal, also one with a name that no agent of a workspace can have.
    validate_agent_name(agent)?;
    check_witness_u64(amount, "amount")?;
    check_witness_u64(cleanup_reserve, "cleanup_reserve")?;
    check_witness_u64(final_turn_reserve, "final_turn_reserve")?;
    let profile = writer.profile;
    let ws = WorkspaceJail::open(writer.workspace_root)?;
    let (_, witness, ..) = writer.stores()?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    // Validate child reserves and parent carve before writing Witness.
    let child_ledger =
        BudgetLedger::new(amount, cleanup_reserve, final_turn_reserve).map_err(budget_err)?;
    let mut root_probe = proj.root_budget.clone().ok_or_else(|| {
        WorkflowError::new(
            "WORKSPACE_NOT_INITIALIZED",
            "missing root budget",
            JsonValue::Null,
        )
    })?;
    let remaining_root = root_probe.carve_child(agent, amount).map_err(budget_err)?;
    let registered = proj.registered_agents.contains(agent);
    drop(proj);

    let reg_op = if !registered {
        Some(next_server_op_id(&format!("op-reg-{agent}-")).map_err(WorkflowError::from_plane)?)
    } else {
        None
    };
    let op_id =
        next_server_op_id(&format!("op-carve-{agent}-")).map_err(WorkflowError::from_plane)?;

    if let Some(reg_op) = reg_op {
        witness
            .append(
                &reg_op,
                agent,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(format!("sess-{agent}"))),
                    ("alias", JsonValue::str_val(agent)),
                    ("zone_id", JsonValue::str_val("hosted-workspace")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;
    }

    witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("budget.carve")),
                ("child", JsonValue::str_val(agent)),
                ("amount", JsonValue::Int(amount as i64)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let rec = witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("budget.carve")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("budget.carve")),
                        ("child", JsonValue::str_val(agent)),
                        ("amount", JsonValue::Int(amount as i64)),
                        ("cleanup_reserve", JsonValue::Int(cleanup_reserve as i64)),
                        (
                            "final_turn_reserve",
                            JsonValue::Int(final_turn_reserve as i64),
                        ),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("agent", JsonValue::str_val(agent)),
            ("child_budget", budget_to_json(&child_ledger)),
            (
                "root_available_after",
                JsonValue::Int(remaining_root as i64),
            ),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(writer.cut_digest()?)),
        ]),
    ))
}

/// Acquire a durable Witness-backed advisory lease on a workspace-relative path.
/// Contention from another agent records `WitnessKind::LeaseConflict` and returns `LEASE_CONFLICT`.
pub fn workspace_lease_acquire<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    reason: &str,
    ttl_ms: Option<u64>,
) -> Result<JsonValue, WorkflowError> {
    workspace_lease_acquire_for(
        profile,
        workspace_root,
        agent,
        rel_path,
        reason,
        ttl_ms,
        None,
    )
}

/// `workspace_lease_acquire` for a caller with a session: the lease ends with it.
pub(crate) fn workspace_lease_acquire_for<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    reason: &str,
    ttl_ms: Option<u64>,
    session: Option<LeaseSession<'_>>,
) -> Result<JsonValue, WorkflowError> {
    acquire_in(
        &mut WorkspaceWriter::new(profile.into(), workspace_root),
        agent,
        rel_path,
        reason,
        ttl_ms,
        session,
    )
}

/// Holder name shown to a contending caller on the hosted plane (`fos-rf41`):
/// shared by `LEASE_CONFLICT` refusals and `lease.check` so holder visibility
/// matches everywhere and the holder's `reason` is never exposed. The hosted
/// plane has one clearance level; clearance-based redaction belongs to the native side.
pub(crate) fn visible_conflict_holder(lease: &Lease) -> &str {
    lease.holder.as_str()
}

/// The refusal of a change to `path`, which `author` chose and which this lease
/// of somebody else covers.
pub(crate) fn lease_conflict(path: &str, author: &str, lease: &Lease) -> WorkflowError {
    let who = visible_conflict_holder(lease);
    let message = format!(
        "`{who}` holds a lease on this path ({}). `evidence` names both paths",
        lease.lease_id
    );
    let evidence = vec![
        ("path", reply::untrusted(path, author)),
        ("leased_path", reply::untrusted(&lease.path, &lease.holder)),
        ("holder", JsonValue::str_val(who)),
        ("lease_id", JsonValue::str_val(&lease.lease_id)),
        ("fence_token", JsonValue::Int(lease.fence_token as i64)),
        ("expires_at_ms", lease.end_json()),
        ("advisory_only", JsonValue::Bool(true)),
    ];
    WorkflowError::new("LEASE_CONFLICT", message, JsonValue::obj(evidence))
}

/// Refusal returned only to the former holder of a revoked lease (`fos-lvb12`, `fos-rf41`).
/// States that the lease was revoked, by whom, and what to do next, and never includes any
/// lease's `reason`.
pub(crate) fn lease_revoked(path: &str, author: &str, revoked: &RevokedLease) -> WorkflowError {
    let message = format!(
        "your lease `{}` (fence token {}) was revoked by `{}`. Check `lease.check` or `fos lease list`, and acquire a new lease if the path is free",
        revoked.lease_id, revoked.fence_token, revoked.revoked_by
    );
    let evidence = vec![
        ("path", reply::untrusted(path, author)),
        (
            "leased_path",
            reply::untrusted(&revoked.path, &revoked.holder),
        ),
        ("lease_id", JsonValue::str_val(&revoked.lease_id)),
        ("fence_token", JsonValue::from(revoked.fence_token)),
        ("holder", JsonValue::str_val(&revoked.holder)),
        ("revoked_by", JsonValue::str_val(&revoked.revoked_by)),
        (
            "next",
            JsonValue::str_val(
                "check `lease.check` or `fos lease list`, then acquire a new lease if the path is free",
            ),
        ),
    ];
    WorkflowError::new("LEASE_REVOKED", message, JsonValue::obj(evidence))
}

/// What exists of a path, by device and inode from the root of the workspace down, and the
/// names after that. `more_links` says that it is a file with another hard link.
struct Place {
    there: Vec<(u64, u64)>,
    missing: Vec<String>,
    more_links: bool,
}

impl Place {
    /// Whether this is the same place as the other or a directory above it.
    fn covers(&self, other: &Place) -> bool {
        let last = self.there.last();
        if self.missing.is_empty() {
            return last.is_some_and(|object| other.there.contains(object));
        }
        last == other.there.last() && other.missing.starts_with(&self.missing)
    }
}

/// Whether a directory takes a name in another case for the same one. An entry with a letter in
/// its name tells. If it has none, the directory above tells by the name of this one.
fn ignores_case(dir: &Path) -> bool {
    let object = |path: &Path| {
        let meta = fs::symlink_metadata(path).ok()?;
        Some((meta.dev(), meta.ino()))
    };
    let same_in_other_case = |path: PathBuf| {
        let name = path.file_name()?.to_str()?;
        let flipped = name.chars().map(|c| match c {
            'a'..='z' => c.to_ascii_uppercase(),
            _ => c.to_ascii_lowercase(),
        });
        let flipped: String = flipped.collect();
        let here = object(&path);
        (flipped != name).then(|| here.is_some() && here == object(&path.with_file_name(flipped)))
    };
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|entry| entry.path())
        .chain(dir.ancestors().map(PathBuf::from))
        .find_map(same_in_other_case)
        .unwrap_or(false)
}

/// The lease table beside the disk (`fos-fz7l`). A lease is taken by name, but a file can have
/// more than one: a second hard link, or another spelling where the disk ignores case. A change
/// by one of them goes against the lease on the other. Of two leases that meet only on the disk,
/// the older one holds.
pub(crate) struct LeaseView<'l> {
    table: &'l LeaseTable,
    now: u64,
    ws: Option<&'l WorkspaceJail>,
    /// Each live lease with its place, or without one if the disk does not say where that is.
    held: Vec<(&'l Lease, Option<Place>)>,
}

impl<'l> LeaseView<'l> {
    /// Without a workspace there are only names.
    pub(crate) fn new(table: &'l LeaseTable, ws: Option<&'l WorkspaceJail>, now: u64) -> Self {
        let place = |lease: &Lease| ws?.place(&lease.path).ok();
        Self {
            table,
            now,
            ws,
            held: table.live(now).map(|lease| (lease, place(lease))).collect(),
        }
    }

    /// Leases of others that meet the path on the disk but not by name, the oldest first. One
    /// that is younger than the agent's own lease there does not count.
    fn by_other_names(
        &self,
        agent: &str,
        path: &str,
        also_below: bool,
    ) -> Result<Vec<&'l Lease>, WorkflowError> {
        let Some(ws) = self.ws else {
            return Ok(Vec::new());
        };
        ws.resolve_rel(path)?;
        let place = ws.place(path).map_err(|e| {
            let why = format!("looking for other names of the file: {e}");
            WorkflowError::new("IO_ERROR", why, JsonValue::Null)
        })?;
        let covered = |at: &Option<Place>| at.as_ref().is_some_and(|at| at.covers(&place));
        let own = self
            .held
            .iter()
            .filter(|(lease, at)| lease.holder == agent && covered(at))
            .map(|(lease, _)| lease.fence_token)
            .min();
        let same_name = |lease: &Lease| {
            path.strip_prefix(&lease.path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let mut others: Vec<&Lease> = self
            .held
            .iter()
            .filter(|(_, at)| match at {
                Some(below) if also_below && place.covers(below) => true,
                Some(_) => covered(at),
                // Any file with another link could be the leased one. That is no reason to take a
                // lease away from the agent that has one here.
                None => place.more_links && own.is_none(),
            })
            .map(|(lease, _)| *lease)
            .filter(|lease| lease.holder != agent && !same_name(lease))
            .filter(|lease| own.is_none_or(|own| lease.fence_token < own))
            .collect();
        others.sort_by_key(|lease| lease.fence_token);
        Ok(others)
    }

    /// A live lease that keeps the agent from taking one on the path.
    pub(crate) fn in_the_way(
        &self,
        agent: &str,
        path: &str,
    ) -> Result<Option<&'l Lease>, WorkflowError> {
        match self.table.in_the_way(agent, path, self.now) {
            Some(other) => Ok(Some(other)),
            None => Ok(self.by_other_names(agent, path, true)?.first().copied()),
        }
    }

    /// The live leases that keep the agent from changing the file. The last one is the nearest
    /// by name, if there is one.
    fn against(&self, agent: &str, path: &str) -> Result<Vec<&'l Lease>, WorkflowError> {
        let mut others = self.by_other_names(agent, path, false)?;
        others.extend(self.table.against(agent, path, self.now));
        Ok(others)
    }
}

/// The leases of other agents that a change of these files goes against. Without
/// `force` one of them refuses the change. With it, the record of the change has
/// to name them (`fos-zckc7.12`).
fn overridden_leases<'p>(
    leases: &LeaseView<'_>,
    agent: &str,
    author: &str,
    paths: impl IntoIterator<Item = &'p str>,
    force: bool,
) -> Result<JsonValue, WorkflowError> {
    overridden_leases_authored(
        leases,
        agent,
        paths.into_iter().map(|path| (path, author)),
        force,
    )
}

fn overridden_leases_authored<'p>(
    leases: &LeaseView<'_>,
    agent: &str,
    paths: impl IntoIterator<Item = (&'p str, &'p str)>,
    force: bool,
) -> Result<JsonValue, WorkflowError> {
    let mut named = BTreeMap::new();
    for (path, author) in paths {
        let others = leases.against(agent, path)?;
        if let (Some(nearest), false) = (others.last(), force) {
            return Err(lease_conflict(path, author, nearest));
        }
        for lease in others {
            let name = JsonValue::obj(vec![
                ("lease_id", JsonValue::str_val(&lease.lease_id)),
                ("leased_path", JsonValue::str_val(&lease.path)),
                ("holder", JsonValue::str_val(&lease.holder)),
                ("fence_token", JsonValue::Int(lease.fence_token as i64)),
            ]);
            named.insert(lease.fence_token, name);
        }
    }
    Ok(JsonValue::Array(named.into_values().collect()))
}

fn end_of_lease(now: u64, ttl_ms: Option<u64>) -> Result<u64, WorkflowError> {
    lease_end(now, ttl_ms)
        .map_err(|why| WorkflowError::new("INVALID_ARGUMENT", why, JsonValue::Null))
}

/// Prepared renewal shared by `lease.renew` and `workspace.lease.renew`.
pub(crate) struct PreparedLeaseRenew {
    pub(crate) lease: Lease,
    pub(crate) event: JsonValue,
}

/// Prepared release shared by `lease.release` and `workspace.lease.release`.
pub(crate) struct PreparedLeaseRelease {
    pub(crate) lease: Lease,
    pub(crate) event: JsonValue,
}

/// Prepared revocation shared by `effect_of(Method::LeaseRevoke)` and `Method::LeaseRevoke`.
pub(crate) struct PreparedLeaseRevoke {
    pub(crate) lease: Lease,
    pub(crate) event: JsonValue,
}

/// Look up the exact live lease `(norm_path, lease_id)` to revoke at `now`.
/// Refuses if no live lease stands on `norm_path` or a different lease stands there.
/// Never reveals a lease's `reason` (`fos-rf41`).
pub(crate) fn target_lease_for_revoke<'l>(
    leases: &'l LeaseTable,
    caller: &str,
    norm_path: &str,
    lease_id: &str,
    now: u64,
) -> Result<&'l Lease, WorkflowError> {
    let last = leases.on(norm_path);
    if let Some(existing) = last.filter(|lease| lease.is_live(now)) {
        if existing.lease_id == lease_id {
            return Ok(existing);
        }
        if let Some(revoked) = leases
            .revoked_exact(caller, norm_path)
            .filter(|rev| rev.lease_id == lease_id)
        {
            return Err(lease_revoked(norm_path, caller, revoked));
        }
        return Err(WorkflowError::new(
            "LEASE_NOT_HELD",
            format!(
                "lease `{lease_id}` is not the active lease on `{norm_path}` (current lease is `{}`)",
                existing.lease_id
            ),
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(norm_path)),
                ("lease_id", JsonValue::str_val(lease_id)),
                ("current_lease_id", JsonValue::str_val(&existing.lease_id)),
                (
                    "holder",
                    JsonValue::str_val(visible_conflict_holder(existing)),
                ),
                ("fence_token", JsonValue::from(existing.fence_token)),
            ]),
        ));
    }
    if let Some(revoked) = leases
        .revoked_exact(caller, norm_path)
        .filter(|rev| rev.lease_id == lease_id)
    {
        return Err(lease_revoked(norm_path, caller, revoked));
    }
    Err(WorkflowError::new(
        "LEASE_NOT_HELD",
        match last {
            Some(_) => format!("the lease on `{norm_path}` ended by itself"),
            None => format!("no active lease on `{norm_path}`"),
        },
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(norm_path)),
            ("lease_id", JsonValue::str_val(lease_id)),
            ("ended_at_ms", last.map_or(JsonValue::Null, Lease::end_json)),
        ]),
    ))
}

/// Prepare a `lease.revoke` event against the exact live lease `(norm_path, lease_id)`.
pub(crate) fn prepare_lease_revoke(
    leases: &LeaseTable,
    revoker: &str,
    norm_path: &str,
    lease_id: &str,
    now: u64,
    approval_op_id: Option<&str>,
) -> Result<PreparedLeaseRevoke, WorkflowError> {
    let lease = target_lease_for_revoke(leases, revoker, norm_path, lease_id, now)?.clone();
    let event = lease.revoke_event(revoker, approval_op_id);
    Ok(PreparedLeaseRevoke { lease, event })
}

/// Shared lease renewal logic for both `lease.renew` and `workspace.lease.renew`:
/// validates TTL, checks `own_lease` (`LEASE_NOT_HELD` / `LEASE_HOLDER_MISMATCH`),
/// and builds the monotonic `lease.renew` event and updated lease snapshot.
pub(crate) fn prepare_lease_renew(
    leases: &LeaseTable,
    agent: &str,
    norm_path: &str,
    now: u64,
    ttl_ms: Option<u64>,
    session: Option<LeaseSession<'_>>,
) -> Result<PreparedLeaseRenew, WorkflowError> {
    let until = end_of_lease(now, ttl_ms)?;
    let lease = own_lease(leases, agent, norm_path, now)?.renewed(until, session);
    let event = lease.renew_event();
    Ok(PreparedLeaseRenew { lease, event })
}

/// Shared lease release logic for both `lease.release` and `workspace.lease.release`:
/// checks `own_lease` (`LEASE_NOT_HELD` / `LEASE_HOLDER_MISMATCH`) and builds
/// the `lease.release` event.
pub(crate) fn prepare_lease_release(
    leases: &LeaseTable,
    agent: &str,
    norm_path: &str,
    now: u64,
) -> Result<PreparedLeaseRelease, WorkflowError> {
    let lease = own_lease(leases, agent, norm_path, now)?.clone();
    let event = lease.release_event();
    Ok(PreparedLeaseRelease { lease, event })
}

/// Read-only lease check over one snapshot of `leases` for `agent` at `now` (`lease.check`,
/// `fos-rf41`). Writes nothing, counts expired leases as `free`, omits holder reasons, and
/// surfaces `holder` through the same `visible_conflict_holder` policy as `LEASE_CONFLICT`.
pub(crate) fn check_leases_in_table(
    leases: &LeaseView<'_>,
    agent: &str,
    norm_paths: &[String],
) -> Result<JsonValue, WorkflowError> {
    let entries = norm_paths
        .iter()
        .map(|norm_path| {
            Ok(if let Some(other) = leases.in_the_way(agent, norm_path)? {
                let mut fields = vec![
                    ("path", JsonValue::str_val(norm_path)),
                    ("status", JsonValue::str_val("held")),
                    ("leased_path", reply::untrusted(&other.path, &other.holder)),
                    ("holder", JsonValue::str_val(visible_conflict_holder(other))),
                    ("lease_id", JsonValue::str_val(&other.lease_id)),
                    ("fence_token", JsonValue::from(other.fence_token)),
                ];
                if other.expires_at_ms.is_some() {
                    fields.push(("expires_at_ms", other.end_json()));
                }
                JsonValue::obj(fields)
            } else if let Some(own) = leases
                .table
                .covering(norm_path, leases.now)
                .filter(|lease| lease.holder == agent)
            {
                let mut fields = vec![
                    ("path", JsonValue::str_val(norm_path)),
                    ("status", JsonValue::str_val("own")),
                    ("leased_path", reply::untrusted(&own.path, &own.holder)),
                    ("holder", JsonValue::str_val(&own.holder)),
                    ("lease_id", JsonValue::str_val(&own.lease_id)),
                    ("fence_token", JsonValue::from(own.fence_token)),
                ];
                if own.expires_at_ms.is_some() {
                    fields.push(("expires_at_ms", own.end_json()));
                }
                JsonValue::obj(fields)
            } else {
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(norm_path)),
                    ("status", JsonValue::str_val("free")),
                ])
            })
        })
        .collect::<Result<Vec<JsonValue>, WorkflowError>>()?;
    Ok(JsonValue::obj(vec![
        ("count", JsonValue::from(entries.len() as u64)),
        ("entries", JsonValue::Array(entries)),
    ]))
}

/// The caller's own live lease on exactly this path.
fn own_lease<'l>(
    leases: &'l LeaseTable,
    agent: &str,
    path: &str,
    now: u64,
) -> Result<&'l Lease, WorkflowError> {
    let last = leases.on(path);
    if let Some(existing) = last.filter(|lease| lease.is_live(now) && lease.holder == agent) {
        return Ok(existing);
    }
    if let Some(revoked) = leases.revoked_exact(agent, path) {
        return Err(lease_revoked(path, agent, revoked));
    }
    let Some(existing) = last.filter(|lease| lease.is_live(now)) else {
        return Err(WorkflowError::new(
            "LEASE_NOT_HELD",
            match last {
                Some(_) => format!("the lease on `{path}` ended by itself"),
                None => format!("no active lease on `{path}`"),
            },
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(path)),
                ("ended_at_ms", last.map_or(JsonValue::Null, Lease::end_json)),
            ]),
        ));
    };
    Err(WorkflowError::new(
        "LEASE_HOLDER_MISMATCH",
        format!(
            "agent `{agent}` cannot release or renew lease `{}` held by `{}`",
            existing.lease_id, existing.holder
        ),
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(path)),
            ("holder", JsonValue::str_val(&existing.holder)),
            ("lease_id", JsonValue::str_val(&existing.lease_id)),
        ]),
    ))
}

fn acquire_in(
    writer: &mut WorkspaceWriter<'_, '_>,
    agent: &str,
    rel_path: &str,
    reason: &str,
    ttl_ms: Option<u64>,
    session: Option<LeaseSession<'_>>,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(agent)?;
    let now = writer.profile.now();
    let end = LeaseSession::cap(session, end_of_lease(now, ttl_ms)?);
    let expires_at_ms = JsonValue::Int(end as i64);
    let ws = WorkspaceJail::open(writer.workspace_root)?;
    let (norm_path, _phys) = ws.resolve_rel(rel_path)?;
    let profile = writer.profile;
    let (jail, witness, ..) = writer.stores()?;
    ensure_disjoint_roots(jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let registered = proj.registered_agents.contains(agent);
    let own_existing = own_lease(&proj.active_leases, agent, &norm_path, now)
        .ok()
        .cloned();
    let leases = LeaseView::new(&proj.active_leases, Some(&ws), now);
    let conflict_existing = match own_existing {
        // Its own lease stands, unless an older one holds the file by another name.
        Some(_) => leases
            .by_other_names(agent, &norm_path, false)?
            .first()
            .copied(),
        None => leases.in_the_way(agent, &norm_path)?,
    };
    let conflict_existing = conflict_existing.cloned();
    let expirations = proj.active_leases.expirations(&norm_path, now);
    let next_numbers = proj.active_leases.next_numbers();
    drop(proj);

    let reg_op = if !registered {
        Some(next_server_op_id(&format!("op-reg-{agent}-")).map_err(WorkflowError::from_plane)?)
    } else {
        None
    };
    let conflict_op = if conflict_existing.is_some() {
        Some(next_server_op_id("op-lease-conflict-").map_err(WorkflowError::from_plane)?)
    } else {
        None
    };
    let (expire_ops, acq_op) = if own_existing.is_none() && conflict_existing.is_none() {
        let mut exps = Vec::with_capacity(expirations.len());
        for _ in 0..expirations.len() {
            exps.push(next_server_op_id("op-lease-end-").map_err(WorkflowError::from_plane)?);
        }
        let acq = next_server_op_id("op-lease-acq-").map_err(WorkflowError::from_plane)?;
        (exps, Some(acq))
    } else {
        (Vec::new(), None)
    };

    if let Some(reg_op) = reg_op {
        witness
            .append(
                &reg_op,
                agent,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(format!("sess-{agent}"))),
                    ("alias", JsonValue::str_val(agent)),
                    ("zone_id", JsonValue::str_val("hosted-workspace")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;
    }

    if let (Some(existing), None) = (own_existing, &conflict_existing) {
        let digest = writer.cut_digest()?;
        return Ok(ok_envelope(
            "COOPERATIVE_GATE",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(&norm_path)),
                ("lease_id", JsonValue::str_val(&existing.lease_id)),
                ("holder", JsonValue::str_val(&existing.holder)),
                ("fence_token", JsonValue::Int(existing.fence_token as i64)),
                ("expires_at_ms", existing.end_json()),
                ("reentrant", JsonValue::Bool(true)),
                ("advisory_only", JsonValue::Bool(true)),
                ("atlas_cut_digest", JsonValue::str_val(digest)),
            ]),
        ));
    }
    if let Some(existing) = conflict_existing {
        let conflict_op = conflict_op.expect("conflict op id");
        witness
            .append(
                &conflict_op,
                agent,
                WitnessKind::LeaseConflict,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(&norm_path)),
                    ("leased_path", JsonValue::str_val(&existing.path)),
                    ("holder", JsonValue::str_val(&existing.holder)),
                    ("lease_id", JsonValue::str_val(&existing.lease_id)),
                    ("fence_token", JsonValue::Int(existing.fence_token as i64)),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;
        writer.cut_digest()?;
        return Err(lease_conflict(&norm_path, agent, &existing));
    }

    for (ended, op_id) in expirations.into_iter().zip(expire_ops) {
        witness
            .append(&op_id, "hosted-plane", WitnessKind::SessionEvent, ended)
            .map_err(WorkflowError::from_plane)?;
    }
    let (lease_id, fence_token) = next_numbers.map_err(WorkflowError::from_plane)?;
    let op_id = acq_op.expect("acquire op id");
    witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("lease.acquire")),
                ("path", JsonValue::str_val(&norm_path)),
                ("lease_id", JsonValue::str_val(&lease_id)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let mut lease_fields = vec![
        ("path", JsonValue::str_val(&norm_path)),
        ("lease_id", JsonValue::str_val(&lease_id)),
        ("fence_token", JsonValue::Int(fence_token as i64)),
        ("expires_at_ms", expires_at_ms.clone()),
        ("reason", JsonValue::str_val(reason)),
    ];
    if let Some(session) = session {
        lease_fields.push(("session_id", JsonValue::str_val(session.id)));
    }
    let rec = witness
        .append(
            &op_id,
            agent,
            WitnessKind::LeaseAcquire,
            JsonValue::obj(lease_fields),
        )
        .map_err(WorkflowError::from_plane)?;
    witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("lease.acquire")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("lease.acquire")),
                        ("path", JsonValue::str_val(&norm_path)),
                        ("lease_id", JsonValue::str_val(&lease_id)),
                        ("fence_token", JsonValue::Int(fence_token as i64)),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let digest = writer.cut_digest()?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(&norm_path)),
            ("lease_id", JsonValue::str_val(&lease_id)),
            ("holder", JsonValue::str_val(agent)),
            ("fence_token", JsonValue::Int(fence_token as i64)),
            ("expires_at_ms", expires_at_ms),
            ("reentrant", JsonValue::Bool(false)),
            ("advisory_only", JsonValue::Bool(true)),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

/// Release a held advisory lease (holder-only).
pub fn workspace_lease_release<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
) -> Result<JsonValue, WorkflowError> {
    release_in(
        &mut WorkspaceWriter::new(profile.into(), workspace_root),
        agent,
        rel_path,
    )
}

fn release_in(
    writer: &mut WorkspaceWriter<'_, '_>,
    agent: &str,
    rel_path: &str,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(agent)?;
    let now = writer.profile.now();
    let ws = WorkspaceJail::open(writer.workspace_root)?;
    // By its name, so that a lease can also be given back after the path became a symbolic link.
    let norm_path = ws.normal_name(rel_path)?;
    let profile = writer.profile;
    let (jail, witness, ..) = writer.stores()?;
    ensure_disjoint_roots(jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let prepared = prepare_lease_release(&proj.active_leases, agent, &norm_path, now)?;
    drop(proj);

    let op_id = next_server_op_id("op-lease-rel-").map_err(WorkflowError::from_plane)?;
    let rec = witness
        .append(&op_id, agent, WitnessKind::SessionEvent, prepared.event)
        .map_err(WorkflowError::from_plane)?;
    let digest = writer.cut_digest()?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("released", JsonValue::Bool(true)),
            ("path", JsonValue::str_val(&norm_path)),
            ("lease_id", JsonValue::str_val(&prepared.lease.lease_id)),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

/// Move the end of the caller's own lease, but not past the end of `session`, the caller's
/// if it has one. The lease keeps its fence token.
pub fn workspace_lease_renew<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    ttl_ms: Option<u64>,
    session: Option<LeaseSession<'_>>,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(agent)?;
    let mut writer = WorkspaceWriter::new(profile.into(), workspace_root);
    let now = writer.profile.now();
    let ws = WorkspaceJail::open(workspace_root)?;
    let (norm_path, _phys) = ws.resolve_rel(rel_path)?;
    let profile = writer.profile;
    let (jail, witness, ..) = writer.stores()?;
    ensure_disjoint_roots(jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;
    let leases = &proj.active_leases;
    let prepared = prepare_lease_renew(leases, agent, &norm_path, now, ttl_ms, session)?;
    drop(proj);
    let op_id = next_server_op_id("op-lease-renew-").map_err(WorkflowError::from_plane)?;
    let rec = witness
        .append(&op_id, agent, WitnessKind::SessionEvent, prepared.event)
        .map_err(WorkflowError::from_plane)?;
    let digest = writer.cut_digest()?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(&norm_path)),
            ("lease_id", JsonValue::str_val(&prepared.lease.lease_id)),
            ("holder", JsonValue::str_val(agent)),
            (
                "fence_token",
                JsonValue::Int(prepared.lease.fence_token as i64),
            ),
            ("expires_at_ms", prepared.lease.end_json()),
            ("advisory_only", JsonValue::Bool(true)),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

/// List the advisory leases that are held now, from the verified `HostedWitness`.
pub fn workspace_lease_list<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
) -> Result<JsonValue, WorkflowError> {
    workspace_lease_list_inner(profile.into(), None)
}

/// Caller-scoped active lease listing (`FOS-INV-32`): maps each lease's
/// `acquired_seq` through `caller`'s dense visible sequence table so hidden
/// mail records cannot be detected via sequence gaps in `workspace.lease.list`.
pub(crate) fn workspace_lease_list_for<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    caller: &Caller,
) -> Result<JsonValue, WorkflowError> {
    workspace_lease_list_inner(profile.into(), Some(caller))
}

fn workspace_lease_list_inner(
    profile: WorkspaceProfile<'_>,
    caller: Option<&Caller>,
) -> Result<JsonValue, WorkflowError> {
    let (_jail, records, _guard) = read_profile(profile)?;
    let proj = projection_of(profile, &records)?;
    let seq_map = match caller {
        Some(caller) if !caller.operator => {
            let atlas = view_of(profile, &records).map_err(WorkflowError::from_plane)?;
            Some(atlas.visible_seq_map(caller))
        }
        _ => None,
    };
    let leases: Vec<JsonValue> = proj
        .active_leases
        .live(profile.now())
        .filter_map(|l| {
            let acquired_seq = match &seq_map {
                Some(m) => m.position(l.acquired_seq)?,
                None => l.acquired_seq,
            };
            // An empty text would say that the holder gave no reason.
            let reason = match caller {
                Some(c) if !c.operator && c.principal != l.holder => EpistemicValue::Withheld {
                    how: "only the holder of a lease reads its reason".into(),
                }
                .to_json(),
                _ => reply::untrusted(&l.reason, &l.holder),
            };
            Some(JsonValue::obj(vec![
                ("path", reply::untrusted(&l.path, &l.holder)),
                ("lease_id", JsonValue::str_val(&l.lease_id)),
                ("holder", JsonValue::str_val(&l.holder)),
                ("fence_token", JsonValue::Int(l.fence_token as i64)),
                ("expires_at_ms", l.end_json()),
                ("reason", reason),
                ("acquired_seq", JsonValue::Int(acquired_seq as i64)),
            ]))
        })
        .collect();
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("count", JsonValue::Int(leases.len() as i64)),
            ("leases", JsonValue::Array(leases)),
        ]),
    ))
}

/// The receipt of an earlier edit, for a request that changes nothing. Its digest is of
/// now, and for a `caller` who is no operator it is the one of what they may see. The digest
/// of the whole log would tell them whenever a hidden record came to it.
fn edit_receipt(edit: &CommittedEdit, atlas: &HostedAtlas, caller: Option<&Caller>) -> JsonValue {
    let atlas_cut_digest = match caller {
        Some(caller) if !caller.operator => {
            let (scoped_view, _) = atlas.scoped_query_for(caller);
            scoped_view
                .get("cut_digest")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned()
        }
        _ => atlas.cut_digest(),
    };
    ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("op_id", JsonValue::str_val(&edit.op_id)),
            ("path", JsonValue::str_val(&edit.path)),
            ("agent", JsonValue::str_val(&edit.agent)),
            ("replayed", JsonValue::Bool(true)),
            ("charged", JsonValue::Int(0)),
            ("cost", JsonValue::Int(edit.cost as i64)),
            (
                "budget_available_after",
                JsonValue::Int(edit.budget_available_after as i64),
            ),
            ("pre_existed", JsonValue::Bool(edit.pre_existed)),
            (
                "pre_digest",
                edit.pre_digest
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("post_digest", JsonValue::str_val(&edit.post_digest)),
            ("bytes_written", JsonValue::Int(edit.bytes_written as i64)),
            ("witness_seq", JsonValue::Int(edit.commit_seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas_cut_digest)),
            (
                "idempotency_epoch",
                JsonValue::Int(edit.idempotency_epoch as i64),
            ),
            (
                "session",
                edit.session
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
        ]),
    )
}

fn validate_session_id(session: &str) -> Result<(), WorkflowError> {
    if session.is_empty()
        || session.len() > 64
        || !session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!("invalid session id `{session}`"),
            JsonValue::Null,
        ));
    }
    Ok(())
}

/// Resolve a lost response without accepting mutation arguments or dispatching
/// an edit. Even a missing record cannot establish that a write did not occur.
pub fn workspace_edit_status<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    key: &str,
) -> Result<JsonValue, WorkflowError> {
    workspace_edit_status_scoped(profile, workspace_root, agent, key, None, 0)
}

/// Read-only status lookup scoped to `(principal, session, epoch, key)`.
pub fn workspace_edit_status_scoped<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    agent: &str,
    key: &str,
    session: Option<&str>,
    epoch: u64,
) -> Result<JsonValue, WorkflowError> {
    workspace_edit_status_inner(
        profile.into(),
        workspace_root,
        agent,
        key,
        session,
        epoch,
        None,
    )
}

/// Caller-scoped read-only status lookup (`FOS-INV-32`): for non-operator callers,
/// reports the same scoped `atlas_cut_digest` that `workspace.situation` gives.
pub(crate) fn workspace_edit_status_for<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    caller: &Caller,
    key: &str,
    session: Option<&str>,
    epoch: u64,
) -> Result<JsonValue, WorkflowError> {
    workspace_edit_status_inner(
        profile.into(),
        workspace_root,
        &caller.principal,
        key,
        session,
        epoch,
        Some(caller),
    )
}

fn workspace_edit_status_inner(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    agent: &str,
    key: &str,
    session: Option<&str>,
    epoch: u64,
    caller: Option<&Caller>,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(agent)?;
    validate_edit_key(key)?;
    if let Some(s) = session {
        validate_session_id(s)?;
    }
    let ws = WorkspaceJail::open(workspace_root)?;
    let Some(jail) =
        ProfileJail::open_existing_optional(profile.root).map_err(WorkflowError::from_plane)?
    else {
        return Err(edit_unknown(None));
    };
    let _guard = profile.guard(&jail)?;
    let records = read_records(profile, &jail)?;
    let proj = projection_of(profile, &records)?;
    proj.require_initialized(&ws)?;
    let ws_id = proj.workspace_root.as_deref().unwrap_or("");
    let commitment = edit_key_commitment_scoped(
        ws_id,
        agent,
        EditKeyScope {
            session,
            epoch,
            dry_run: false,
        },
        key,
    );
    let edit = proj
        .lookup_edit(agent, &commitment, None, profile.now())?
        .ok_or_else(|| edit_unknown(None))?;
    let atlas = view_of(profile, &records).map_err(WorkflowError::from_plane)?;
    Ok(edit_receipt(edit, &atlas, caller))
}

/// Monotonically advance the profile's authenticated idempotency epoch (`fos-zckc7.1`).
/// Stale epochs are refused on subsequent writes while unresolved intents remain queryable.
pub fn workspace_epoch_advance<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    actor: &str,
    new_epoch: u64,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(actor)?;
    check_witness_u64(new_epoch, "epoch")?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let mut writer = WorkspaceWriter::new(profile.into(), workspace_root);
    let profile = writer.profile;
    let (_, witness, _, _) = writer.stores()?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;
    let previous_epoch = proj.idempotency_epoch;
    drop(proj);
    if new_epoch <= previous_epoch {
        return Err(stale_epoch_err(new_epoch, previous_epoch));
    }
    let op_id = next_server_op_id("op-epoch-").map_err(WorkflowError::from_plane)?;
    let rec = witness
        .append(
            &op_id,
            actor,
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("workspace.epoch.advance")),
                ("previous_epoch", JsonValue::Int(previous_epoch as i64)),
                ("epoch", JsonValue::Int(new_epoch as i64)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let digest = writer.cut_digest()?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("previous_epoch", JsonValue::Int(previous_epoch as i64)),
            ("idempotency_epoch", JsonValue::Int(new_epoch as i64)),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

/// Durably compact committed idempotency replay keys up to `through_seq` while pinning
/// every unresolved intent and preserving undo/budget history (`fos-zckc7.1`).
pub fn workspace_idem_compact<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    actor: &str,
    through_seq: u64,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(actor)?;
    check_witness_u64(through_seq, "compact_through_seq")?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let mut writer = WorkspaceWriter::new(profile.into(), workspace_root);
    let profile = writer.profile;
    let (_, witness, _, _) = writer.stores()?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;
    if through_seq < proj.compacted_through_seq || through_seq > witness.head_seq() {
        // The server has compared the caller's own numbers with their own range before
        // (`compaction_refusal`), so nobody gets these raw ones from it.
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!(
                "compact_through_seq {through_seq} outside valid range {}..={}",
                proj.compacted_through_seq,
                witness.head_seq()
            ),
            JsonValue::Null,
        ));
    }
    let (newly_compacted, retained_unresolved) = proj.count_compactable(through_seq);
    drop(proj);
    let op_id = next_server_op_id("op-idem-compact-").map_err(WorkflowError::from_plane)?;
    let rec = witness
        .append(
            &op_id,
            actor,
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("workspace.idem.compact")),
                ("compact_through_seq", JsonValue::Int(through_seq as i64)),
                ("compacted_keys", JsonValue::Int(newly_compacted as i64)),
                (
                    "retained_unresolved",
                    JsonValue::Int(retained_unresolved as i64),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let digest = writer.cut_digest()?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("compacted_through_seq", JsonValue::Int(through_seq as i64)),
            ("compacted_keys", JsonValue::Int(newly_compacted as i64)),
            (
                "retained_unresolved",
                JsonValue::Int(retained_unresolved as i64),
            ),
            ("witness_seq", JsonValue::Int(rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

fn validate_editable_target_path(phys_path: &Path, norm_path: &str) -> Result<bool, WorkflowError> {
    match fs::symlink_metadata(phys_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WorkflowError::new(
                    "WORKSPACE_ESCAPE_REFUSED",
                    format!("target `{norm_path}` is not a regular file"),
                    JsonValue::obj(vec![("path", JsonValue::str_val(norm_path))]),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => Err(WorkflowError::new(
            "WORKSPACE_ESCAPE_REFUSED",
            format!("ancestor of `{norm_path}` is not a directory"),
            JsonValue::obj(vec![("path", JsonValue::str_val(norm_path))]),
        )),
        Err(e) => Err(WorkflowError::new(
            "IO_ERROR",
            format!("stat target failed: {e}"),
            JsonValue::Null,
        )),
    }
}

fn validate_edit_key(key: &str) -> Result<(), WorkflowError> {
    if key.is_empty() {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            "an edit key must be nonempty",
            JsonValue::Null,
        ));
    }
    Ok(())
}

/// Execute a guarded, leased, budgeted, content-snapshotted, Witness-intent-first atomic edit
/// against a real file in `workspace_root`.
#[allow(clippy::too_many_arguments)]
pub fn workspace_edit(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
    idempotency_key: Option<&str>,
) -> Result<JsonValue, WorkflowError> {
    workspace_edit_scoped(
        profile,
        workspace_root,
        agent,
        rel_path,
        new_bytes,
        cost,
        idempotency_key,
        EditKeyScope::default_live(),
    )
}

/// Scoped `workspace.edit` supporting authenticated `(session, epoch)` binding and
/// zero-mutation `dry_run` preview mode (`fos-zckc7.1`).
#[allow(clippy::too_many_arguments)]
pub fn workspace_edit_scoped(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
    idempotency_key: Option<&str>,
    scope: EditKeyScope<'_>,
) -> Result<JsonValue, WorkflowError> {
    edit_in_scoped(
        &mut WorkspaceWriter::new(profile, workspace_root),
        agent,
        rel_path,
        new_bytes,
        cost,
        idempotency_key,
        scope,
        None,
    )
}

/// Scoped `workspace.edit` with optional caller-presented `fence_token` enforcement (`fos-lvb12`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn workspace_edit_scoped_with_fence(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    agent: &str,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
    idempotency_key: Option<&str>,
    scope: EditKeyScope<'_>,
    fence_token: Option<u64>,
) -> Result<JsonValue, WorkflowError> {
    edit_in_scoped(
        &mut WorkspaceWriter::new(profile, workspace_root),
        agent,
        rel_path,
        new_bytes,
        cost,
        idempotency_key,
        scope,
        fence_token,
    )
}

#[allow(clippy::too_many_arguments)]
fn edit_in_scoped(
    writer: &mut WorkspaceWriter<'_, '_>,
    agent: &str,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
    idempotency_key: Option<&str>,
    scope: EditKeyScope<'_>,
    presented_fence_token: Option<u64>,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(agent)?;
    if let Some(key) = idempotency_key {
        validate_edit_key(key)?;
    }
    if let Some(session) = scope.session {
        validate_session_id(session)?;
    }
    check_witness_u64(scope.epoch, "epoch")?;
    check_witness_u64(cost, "cost")?;
    if new_bytes.len() > MAX_EDIT_BYTES {
        return Err(WorkflowError::new(
            "EDIT_TOO_LARGE",
            format!(
                "edit payload {} exceeds limit {MAX_EDIT_BYTES}",
                new_bytes.len()
            ),
            JsonValue::Null,
        ));
    }
    let profile = writer.profile;
    let ws = WorkspaceJail::open(writer.workspace_root)?;
    let (norm_path, phys_path) = ws.resolve_rel(rel_path)?;
    let (jail, witness, depot, _) = writer.stores()?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let ws_id = proj.workspace_root.clone().unwrap_or_default();
    let post_digest = blake3_hex(new_bytes);
    let args_digest = edit_args_digest(&ws_id, &norm_path, &post_digest, cost);

    // 1. Scoped idempotency & authenticated epoch checks BEFORE any budget charge or disk write.
    let key = idempotency_key.map(|raw| edit_key_commitment_scoped(&ws_id, agent, scope, raw));
    if scope.epoch > proj.idempotency_epoch {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!(
                "idempotency epoch {} exceeds current authenticated epoch {}",
                scope.epoch, proj.idempotency_epoch
            ),
            JsonValue::Null,
        ));
    }
    if scope.epoch < proj.idempotency_epoch {
        // Preserve unresolved intents even after epoch advancement (surface exit 11 if caller
        // still holds the active lease, else LEASE_REQUIRED with zero op_id disclosure),
        // while refusing any new or closed-epoch mutation dispatch with STALE_EPOCH.
        if !scope.dry_run
            && let Some(k) = &key
            && let Some((op_id, path)) = proj.unresolved_edit(k)
        {
            if !proj.active_leases.is_holder(agent, path, profile.now()) {
                if let Some(revoked) = proj.active_leases.revoked_covering(agent, path) {
                    return Err(lease_revoked(path, agent, revoked));
                }
                return Err(WorkflowError::new(
                    "LEASE_REQUIRED",
                    "a current lease is required to disclose this edit",
                    JsonValue::Null,
                ));
            }
            return Err(edit_unknown(Some(op_id)));
        }
        return Err(stale_epoch_err(scope.epoch, proj.idempotency_epoch));
    }
    if !scope.dry_run
        && let Some(key) = &key
        && let Some(edit) = proj.lookup_edit(
            agent,
            key,
            Some((&norm_path, &post_digest, cost)),
            profile.now(),
        )?
    {
        let atlas = view_of(profile, witness.records()).map_err(WorkflowError::from_plane)?;
        return Ok(edit_receipt(edit, &atlas, None));
    }

    // 2. Lease check: caller MUST hold an active advisory lease on the target path. Whatever would
    // keep the caller from taking one is named instead of asking for it. A revoked fence token is
    // refused even after taking a newer lease, and a former holder learns who revoked its lease.
    if let Some(presented) = presented_fence_token
        && let Some(revoked) = proj
            .active_leases
            .revoked_token_covering(agent, &norm_path, presented)
    {
        return Err(lease_revoked(&norm_path, agent, revoked));
    }
    let now = profile.now();
    let leases = LeaseView::new(&proj.active_leases, Some(&ws), now);
    let lease = proj.active_leases.covering(&norm_path, now);
    let lease = lease.filter(|lease| lease.holder == agent).cloned();
    if let Some(ref active) = lease
        && let Some(presented) = presented_fence_token
        && active.fence_token != presented
    {
        return Err(WorkflowError::new(
            "STALE_FENCE",
            format!(
                "fence token {presented} does not match the current lease `{}` (fence token {}) on `{norm_path}`",
                active.lease_id, active.fence_token
            ),
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(&norm_path)),
                ("lease_id", JsonValue::str_val(&active.lease_id)),
                ("presented_fence_token", JsonValue::from(presented)),
                ("current_fence_token", JsonValue::from(active.fence_token)),
            ]),
        ));
    }
    if lease.is_none()
        && let Some(revoked) = proj.active_leases.revoked_covering(agent, &norm_path)
    {
        return Err(lease_revoked(&norm_path, agent, revoked));
    }
    let other = match lease {
        Some(_) => leases
            .by_other_names(agent, &norm_path, false)?
            .first()
            .copied(),
        None => leases.in_the_way(agent, &norm_path)?,
    };
    if let Some(other) = other {
        return Err(lease_conflict(&norm_path, agent, other));
    }
    let Some(lease) = lease else {
        return Err(WorkflowError::new(
            "LEASE_REQUIRED",
            format!("agent `{agent}` must acquire a lease on `{norm_path}` before editing"),
            JsonValue::obj(vec![("path", JsonValue::str_val(&norm_path))]),
        ));
    };

    // 4a. Snapshot budget ledger before dropping the projection borrow; check happens after custody.
    let budget_probe = proj
        .child_budgets
        .get(agent)
        .or(proj.root_budget.as_ref())
        .cloned();
    drop(proj);

    // 3. Refuse before spending, snapshotting or publishing the supplied bytes.
    profile.require_custody(jail)?;
    if profile.protected(new_bytes) {
        if !scope.dry_run {
            let ref_op =
                next_server_op_id("op-edit-refused-").map_err(WorkflowError::from_plane)?;
            witness
                .append(
                    &ref_op,
                    agent,
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val("edit.refused")),
                        ("reason", JsonValue::str_val("EXFIL_REFUSED")),
                        ("path", JsonValue::str_val(&norm_path)),
                    ]),
                )
                .map_err(WorkflowError::from_plane)?;
            writer.cut_digest()?;
        }
        return Err(WorkflowError::new(
            "EXFIL_REFUSED",
            format!("refused writing protected material into `{norm_path}`"),
            JsonValue::obj(vec![("path", JsonValue::str_val(&norm_path))]),
        ));
    }

    // 4. Conserved budget pre-check (child budget if carved, else root budget; protects reserves).
    let remaining_after = if let Some(mut ledger) = budget_probe {
        ledger.spend_direct(cost).map_err(budget_err)?;
        ledger.available()
    } else {
        return Err(WorkflowError::new(
            "WORKSPACE_NOT_INITIALIZED",
            "missing budget ledger",
            JsonValue::Null,
        ));
    };

    // Validate target path is either absent (with non-file ancestors rejected) or a regular file
    // BEFORE dry-run reporting, Depot snapshotting, or OpIntent publication.
    let target_existed = validate_editable_target_path(&phys_path, &norm_path)?;
    let pre_bytes = if target_existed {
        let bytes = match read_regular_file(&phys_path) {
            Ok(bytes) => bytes,
            Err(RegularReadError::NotRegular(_)) => {
                return Err(WorkflowError::new(
                    "WORKSPACE_ESCAPE_REFUSED",
                    format!("target `{norm_path}` is not a regular file"),
                    JsonValue::obj(vec![("path", JsonValue::str_val(&norm_path))]),
                ));
            }
            Err(RegularReadError::Io(e)) => {
                return Err(WorkflowError::new(
                    "IO_ERROR",
                    format!("read pre-edit target failed: {e}"),
                    JsonValue::Null,
                ));
            }
        };
        if profile.protected(&bytes) {
            if !scope.dry_run {
                let ref_op =
                    next_server_op_id("op-edit-refused-").map_err(WorkflowError::from_plane)?;
                witness
                    .append(
                        &ref_op,
                        agent,
                        WitnessKind::SessionEvent,
                        JsonValue::obj(vec![
                            ("event", JsonValue::str_val("edit.refused")),
                            ("reason", JsonValue::str_val("EXFIL_REFUSED")),
                            ("path", JsonValue::str_val(&norm_path)),
                        ]),
                    )
                    .map_err(WorkflowError::from_plane)?;
                writer.cut_digest()?;
            }
            return Err(WorkflowError::new(
                "EXFIL_REFUSED",
                format!("refused editing `{norm_path}`: {PRE_BYTES_CREDENTIAL_MSG}"),
                JsonValue::obj(vec![("path", JsonValue::str_val(&norm_path))]),
            ));
        }
        Some(bytes)
    } else {
        None
    };

    // Dry-run mode performs ZERO Witness appends, ZERO disk writes, ZERO budget debits,
    // and never occupies the live idempotency key namespace.
    if scope.dry_run {
        let details = JsonValue::obj(vec![
            ("path", JsonValue::str_val(&norm_path)),
            ("agent", JsonValue::str_val(agent)),
            ("cost", JsonValue::from(cost)),
            ("charged", JsonValue::from(0_u64)),
            ("would_spend", JsonValue::from(cost)),
            ("budget_available_after", JsonValue::from(remaining_after)),
            ("post_digest", JsonValue::str_val(&post_digest)),
            ("edit_args_digest", JsonValue::str_val(&args_digest)),
            ("idempotency_epoch", JsonValue::from(scope.epoch)),
            (
                "session",
                scope.session.map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("witness_seq", JsonValue::from(witness.head_seq())),
        ]);
        let effect = Effect {
            method: "workspace.edit".into(),
            target: norm_path.clone(),
            details,
        };
        return Ok(ok_envelope(
            "COOPERATIVE_GATE",
            JsonValue::obj(vec![
                ("dry_run", JsonValue::Bool(true)),
                ("effect", reply::mark_texts(effect.to_json(), agent)),
                ("needs_approval", JsonValue::Bool(false)),
            ]),
        ));
    }

    // 5. Capture real pre-edit content into BLAKE3-verified `depotd` BEFORE touching workspace.
    let op_id = next_server_op_id("op-edit-").map_err(WorkflowError::from_plane)?;
    let op_tag = server_op_tag(&op_id).to_owned();
    let (pre_existed, pre_digest) = if let Some(pre_bytes) = pre_bytes {
        let pre_root = format!("snap-{op_tag}-pre");
        let (digest, _gen) = seal_snapshot_in_depot(
            depot,
            witness,
            agent,
            &format!("{op_id}-pre"),
            &pre_root,
            &pre_bytes,
        )?;
        (true, Some(digest))
    } else {
        (false, None)
    };

    let post_root = format!("snap-{op_tag}-post");
    let (sealed_post_digest, _post_gen) = seal_snapshot_in_depot(
        depot,
        witness,
        agent,
        &format!("{op_id}-post"),
        &post_root,
        new_bytes,
    )?;

    // Recheck lease liveness against the live clock after pre-edit reads and Depot sealing,
    // before recording `OpIntent`, so a lease that ended during preparation leaves no intent
    // and writes nothing (`fos-fz7l`).
    let lease_expired = || {
        WorkflowError::new(
            "LEASE_REQUIRED",
            format!("the lease on `{norm_path}` ended before writing"),
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(&norm_path)),
                ("lease_id", JsonValue::str_val(&lease.lease_id)),
                ("ended_at_ms", lease.end_json()),
            ]),
        )
    };
    if !lease.is_live(profile.now()) {
        return Err(lease_expired());
    }

    // 6. Durable `OpIntent` BEFORE disk mutation (`FOS-INV-16`).
    let commitment = key.map_or(JsonValue::Null, JsonValue::Str);
    let mut intent_fields = vec![
        ("method", JsonValue::str_val("workspace.edit")),
        ("edit_key_v1", commitment.clone()),
        ("edit_args_digest", JsonValue::str_val(&args_digest)),
        ("path", JsonValue::str_val(&norm_path)),
        ("cost", JsonValue::Int(cost as i64)),
        ("pre_existed", JsonValue::Bool(pre_existed)),
        (
            "pre_digest",
            pre_digest
                .as_ref()
                .map_or(JsonValue::Null, JsonValue::str_val),
        ),
        ("post_digest", JsonValue::str_val(&sealed_post_digest)),
        ("lease_id", JsonValue::str_val(&lease.lease_id)),
        ("fence_token", JsonValue::Int(lease.fence_token as i64)),
    ];
    if let Some(s) = scope.session {
        intent_fields.push(("session", JsonValue::str_val(s)));
    }
    if scope.epoch > 0 {
        intent_fields.push(("idempotency_epoch", JsonValue::Int(scope.epoch as i64)));
    }
    witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpIntent,
            JsonValue::obj(intent_fields),
        )
        .map_err(WorkflowError::from_plane)?;

    // Recheck lease liveness after syncing `OpIntent`, before touching the workspace or
    // writing the first byte (`fos-fz7l`).
    if !lease.is_live(profile.now()) {
        return Err(lease_expired());
    }

    // 7. Atomic write + fsync + rename into real workspace file.
    profile.touch(&phys_path);
    atomic_write_file(&phys_path, new_bytes).map_err(|_| edit_unknown(Some(&op_id)))?;

    // 8. Durable `OpCommit` receipt + Atlas rebuild (`FOS-INV-15`, `FOS-INV-16`).
    let mut receipt_fields = vec![
        ("action", JsonValue::str_val("workspace.edit")),
        ("path", JsonValue::str_val(&norm_path)),
        ("cost", JsonValue::Int(cost as i64)),
        ("edit_key_v1", commitment),
        ("edit_args_digest", JsonValue::str_val(&args_digest)),
        ("pre_existed", JsonValue::Bool(pre_existed)),
        (
            "pre_digest",
            pre_digest
                .as_ref()
                .map_or(JsonValue::Null, JsonValue::str_val),
        ),
        ("post_digest", JsonValue::str_val(&sealed_post_digest)),
        ("bytes_written", JsonValue::Int(new_bytes.len() as i64)),
        ("lease_id", JsonValue::str_val(&lease.lease_id)),
        ("fence_token", JsonValue::Int(lease.fence_token as i64)),
    ];
    if let Some(s) = scope.session {
        receipt_fields.push(("session", JsonValue::str_val(s)));
    }
    if scope.epoch > 0 {
        receipt_fields.push(("idempotency_epoch", JsonValue::Int(scope.epoch as i64)));
    }
    let commit_rec = witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("receipt", JsonValue::obj(receipt_fields)),
            ]),
        )
        .map_err(|_| edit_unknown(Some(&op_id)))?;
    let digest = writer
        .cut_digest()
        .map_err(|_| edit_unknown(Some(&op_id)))?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("op_id", JsonValue::str_val(&op_id)),
            ("path", JsonValue::str_val(&norm_path)),
            ("agent", JsonValue::str_val(agent)),
            ("replayed", JsonValue::Bool(false)),
            ("cost", JsonValue::Int(cost as i64)),
            ("charged", JsonValue::Int(cost as i64)),
            (
                "budget_available_after",
                JsonValue::Int(remaining_after as i64),
            ),
            ("pre_existed", JsonValue::Bool(pre_existed)),
            (
                "pre_digest",
                pre_digest
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("post_digest", JsonValue::str_val(&sealed_post_digest)),
            ("bytes_written", JsonValue::Int(new_bytes.len() as i64)),
            ("witness_seq", JsonValue::Int(commit_rec.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
            ("idempotency_epoch", JsonValue::Int(scope.epoch as i64)),
            (
                "session",
                scope.session.map_or(JsonValue::Null, JsonValue::str_val),
            ),
        ]),
    ))
}

/// Undo committed workspace edits in reverse Witness order, restoring BLAKE3-verified pre-edit
/// bytes from `depotd` and appending durable undo receipts to `HostedWitness` (append-only).
pub fn workspace_undo<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    actor: &str,
    filter_agent: Option<&str>,
    to_seq: Option<u64>,
    force: bool,
) -> Result<JsonValue, WorkflowError> {
    undo_in(
        &mut WorkspaceWriter::new(profile.into(), workspace_root),
        actor,
        filter_agent,
        to_seq,
        force,
    )
}

fn undo_in(
    writer: &mut WorkspaceWriter<'_, '_>,
    actor: &str,
    filter_agent: Option<&str>,
    to_seq: Option<u64>,
    force: bool,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(actor)?;
    if let Some(a) = filter_agent {
        validate_agent_name(a)?;
    }
    let profile = writer.profile;
    let now = profile.now();
    let ws = WorkspaceJail::open(writer.workspace_root)?;
    let (_, witness, depot, _) = writer.stores()?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let targets: Vec<CommittedEdit> = proj.edits_to_undo(filter_agent, to_seq).cloned().collect();

    // Refuse out-of-order per-agent undo if a later non-undone edit by another agent touched
    // the same path (would otherwise silently clobber later work).
    let target_ops: BTreeSet<String> = targets.iter().map(|e| e.op_id.clone()).collect();
    for target in &targets {
        if let Some(blocker) = proj.edits.iter().find(|later| {
            later.undone_by_seq.is_none()
                && later.path == target.path
                && later.commit_seq > target.commit_seq
                && !target_ops.contains(&later.op_id)
        }) {
            return Err(WorkflowError::new(
                "UNDO_ORDER_CONFLICT",
                format!(
                    "cannot undo `{}` while later edit `{}` by `{}` remains active. `evidence.path` names the file",
                    target.op_id, blocker.op_id, blocker.agent
                ),
                JsonValue::obj(vec![
                    ("path", reply::untrusted(&target.path, &target.agent)),
                    ("target_op_id", JsonValue::str_val(&target.op_id)),
                    ("blocking_op_id", JsonValue::str_val(&blocker.op_id)),
                    ("blocking_agent", JsonValue::str_val(&blocker.agent)),
                ]),
            ));
        }
    }

    // Pre-flight verification BEFORE mutating any workspace file:
    // 1. Verify target paths still stay inside WorkspaceJail.
    // 2. Verify every required pre-edit blob in `depotd` (full BLAKE3 + per-page hashes!).
    // 3. Unless `force`, verify the latest on-disk file for each path still matches the
    //    expected post-edit digest so undo never silently clobbers out-of-band human edits.
    // 4. Unless `force`, verify that no other agent has a lease on any of the files.
    struct PlannedRestore {
        edit: CommittedEdit,
        phys_path: PathBuf,
        restore_bytes: Option<Vec<u8>>,
    }
    let mut checked_paths: BTreeSet<String> = BTreeSet::new();
    let mut plan: Vec<PlannedRestore> = Vec::with_capacity(targets.len());
    for edit in targets {
        let (_norm, phys_path) = ws.resolve_rel(&edit.path).map_err(|e| {
            WorkflowError::new(
                e.code,
                "a target of undo has no place in the workspace. `evidence.path` names it",
                JsonValue::obj(vec![("path", reply::untrusted(&edit.path, &edit.agent))]),
            )
        })?;
        if !force && checked_paths.insert(edit.path.clone()) {
            if edit.post_digest == "absent" {
                if let Ok(meta) = fs::symlink_metadata(&phys_path) {
                    let prefix = format!("{}/", edit.path);
                    let cleared_by_prior_undo = meta.is_dir()
                        && plan
                            .iter()
                            .any(|p| p.restore_bytes.is_none() && p.edit.path.starts_with(&prefix));
                    if !cleared_by_prior_undo {
                        return Err(WorkflowError::new(
                            "EXTERNAL_MODIFICATION_CONFLICT",
                            "a file reappeared on disk after recorded removal. `evidence.path` names it",
                            JsonValue::obj(vec![
                                ("path", reply::untrusted(&edit.path, &edit.agent)),
                                ("expected_digest", JsonValue::str_val("absent")),
                            ]),
                        ));
                    }
                }
            } else {
                let current_bytes = match read_regular_file(&phys_path) {
                    Ok(bytes) => bytes,
                    Err(RegularReadError::NotRegular(_)) => {
                        return Err(WorkflowError::new(
                            "WORKSPACE_ESCAPE_REFUSED",
                            "a target is not a regular file before undo. `evidence.path` names it",
                            JsonValue::obj(vec![(
                                "path",
                                reply::untrusted(&edit.path, &edit.agent),
                            )]),
                        ));
                    }
                    Err(RegularReadError::Io(_)) => {
                        return Err(WorkflowError::new(
                            "EXTERNAL_MODIFICATION_CONFLICT",
                            format!(
                                "a file is missing on disk before undo (expected {}). `evidence.path` names it",
                                edit.post_digest
                            ),
                            JsonValue::obj(vec![
                                ("path", reply::untrusted(&edit.path, &edit.agent)),
                                ("expected_digest", JsonValue::str_val(&edit.post_digest)),
                            ]),
                        ));
                    }
                };
                let observed = blake3_hex(&current_bytes);
                if observed != edit.post_digest {
                    return Err(WorkflowError::new(
                        "EXTERNAL_MODIFICATION_CONFLICT",
                        format!(
                            "a file was modified outside the hosted plane (expected {}, observed {}). `evidence.path` names it",
                            edit.post_digest, observed
                        ),
                        JsonValue::obj(vec![
                            ("path", reply::untrusted(&edit.path, &edit.agent)),
                            ("expected_digest", JsonValue::str_val(&edit.post_digest)),
                            ("observed_digest", JsonValue::str_val(&observed)),
                        ]),
                    ));
                }
            }
        }
        let restore_bytes = if edit.pre_existed {
            let digest = edit.pre_digest.as_deref().ok_or_else(|| {
                WorkflowError::new(
                    "WITNESS_CHAIN_TAMPERED",
                    format!("missing pre_digest for existing file edit `{}`", edit.op_id),
                    JsonValue::Null,
                )
            })?;
            let handle = depot
                .seal(SNAPSHOT_DOMAIN, digest)
                .map_err(|e| WorkflowError::from_plane(depot_error(e)))?;
            let bytes = depot
                .read_sealed(&handle)
                .map_err(|e| WorkflowError::from_plane(depot_error(e)))?;
            Some(bytes)
        } else {
            None
        };
        plan.push(PlannedRestore {
            edit,
            phys_path,
            restore_bytes,
        });
    }

    let leases = LeaseView::new(&proj.active_leases, Some(&ws), now);
    let authored = || {
        plan.iter()
            .map(|step| (step.edit.path.as_str(), step.edit.agent.as_str()))
    };
    let overridden = overridden_leases_authored(&leases, actor, authored(), force)?;
    // Before the first file changes, because a change gives its name a new file.
    let against = authored().map(|pair| overridden_leases_authored(&leases, actor, [pair], true));
    let against = against.collect::<Result<Vec<JsonValue>, WorkflowError>>()?;

    let mut undo_op_ids = Vec::with_capacity(plan.len());
    for _ in 0..plan.len() {
        undo_op_ids.push(next_server_op_id("op-undo-").map_err(WorkflowError::from_plane)?);
    }

    let mut restored_records: Vec<JsonValue> = Vec::with_capacity(plan.len());
    for ((step, against), undo_op_id) in plan.into_iter().zip(against).zip(undo_op_ids) {
        witness
            .append(
                &undo_op_id,
                actor,
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("workspace.undo")),
                    ("undone_edit_op_id", JsonValue::str_val(&step.edit.op_id)),
                    ("path", JsonValue::str_val(&step.edit.path)),
                    ("overridden_leases", against),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;

        profile.touch(&step.phys_path);
        if let Some(bytes) = step.restore_bytes {
            atomic_write_file(&step.phys_path, &bytes)?;
        } else if step.phys_path.exists() {
            remove_workspace_file(ws.root(), &step.phys_path)?;
        }

        let commit = witness
            .append(
                &undo_op_id,
                actor,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("workspace.undo")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("action", JsonValue::str_val("workspace.undo")),
                            ("undone_edit_op_id", JsonValue::str_val(&step.edit.op_id)),
                            ("path", JsonValue::str_val(&step.edit.path)),
                            ("restored_existed", JsonValue::Bool(step.edit.pre_existed)),
                            (
                                "restored_digest",
                                step.edit
                                    .pre_digest
                                    .as_ref()
                                    .map_or(JsonValue::Null, JsonValue::str_val),
                            ),
                        ]),
                    ),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;
        restored_records.push(JsonValue::obj(vec![
            ("undo_op_id", JsonValue::str_val(&undo_op_id)),
            ("undone_edit_op_id", JsonValue::str_val(&step.edit.op_id)),
            ("path", reply::untrusted(&step.edit.path, &step.edit.agent)),
            ("restored_existed", JsonValue::Bool(step.edit.pre_existed)),
            ("witness_seq", JsonValue::Int(commit.seq as i64)),
        ]));
    }

    let head = witness.head_seq();
    let digest = writer.cut_digest()?;
    let (tree_digest, file_count) = profile.tree_digest(&ws)?;
    let matches_initial = proj.initial_tree_digest.as_deref() == Some(tree_digest.as_str());
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            (
                "undone_count",
                JsonValue::Int(restored_records.len() as i64),
            ),
            ("restored", JsonValue::Array(restored_records)),
            ("overridden_leases", reply::mark_texts(overridden, actor)),
            ("workspace_tree_digest", JsonValue::str_val(&tree_digest)),
            ("workspace_file_count", JsonValue::Int(file_count as i64)),
            ("matches_initial_tree", JsonValue::Bool(matches_initial)),
            ("witness_head_seq", JsonValue::Int(head as i64)),
            ("atlas_cut_digest", JsonValue::str_val(digest)),
        ]),
    ))
}

const SWARM_RUN: &str = "workspace.swarm.run";

fn swarm_files(run_id: &str, agents: i64) -> Vec<String> {
    let mut files = vec![format!("swarm/{run_id}/shared.txt")];
    files.extend((1..=agents).map(|i| format!("swarm/{run_id}/agent-{i}.txt")));
    files
}

fn swarm_unknown(intent: Option<&WitnessRecord>, head: u64) -> WorkflowError {
    let mut fields = vec![(
        "status_method",
        JsonValue::str_val("workspace.swarm.status"),
    )];
    if let Some(record) = intent {
        fields.extend([
            ("op_id", JsonValue::str_val(&record.op_id)),
            ("intent_seq", JsonValue::Int(record.seq as i64)),
            ("witness_head_seq", JsonValue::Int(head as i64)),
        ]);
    }
    WorkflowError::new(
        "OUTCOME_UNKNOWN",
        "No confirmed swarm result. Check fos swarm status with the original actor and run ID. Do not resubmit.",
        JsonValue::obj(fields),
    )
}

// Derive the same bounded receipt on both sides of a restart. A hash-valid
// commit alone does not establish the claimed file set, handoff or undo.
fn swarm_decision(intent: &WitnessRecord, steps: &[WitnessRecord]) -> Option<JsonValue> {
    let id = intent.payload.get("run_id")?.as_str()?;
    let request = intent.payload.get("request")?;
    let agents = request.get("agents")?.as_i64()?;
    let budget = request.get("per_agent_budget")?.as_i64()?;
    let undo = request.get("undo")?.as_bool()?;
    let swarm_prefix = format!("op-swarm-{id}-");
    let valid_swarm_op = intent
        .op_id
        .strip_prefix(&swarm_prefix)
        .is_some_and(|suffix| suffix == intent.seq.to_string() || is_server_hex_suffix(suffix));
    if !(2..=12).contains(&agents) || budget < 4 || intent.seq <= 2 || !valid_swarm_op {
        return None;
    }
    let files = swarm_files(id, agents);
    let shared = files[0].as_str();
    let agent_names: Vec<String> = (1..=agents).map(|i| format!("{id}-agent-{i}")).collect();
    let mut handoff = steps.iter().filter(|r| {
        matches!(
            r.kind,
            WitnessKind::LeaseAcquire | WitnessKind::LeaseConflict
        ) && r.payload.get("path").and_then(JsonValue::as_str) == Some(shared)
    });
    let first = handoff.next()?;
    let conflict = handoff.next()?;
    let second = handoff.next()?;
    let token = |r: &WitnessRecord| r.payload.get("fence_token")?.as_u64();
    if first.kind != WitnessKind::LeaseAcquire
        || conflict.kind != WitnessKind::LeaseConflict
        || second.kind != WitnessKind::LeaseAcquire
        || handoff.next().is_some()
        || first.principal != agent_names[0]
        || second.principal != agent_names[1]
        || conflict.principal != second.principal
        || token(first)? == 0
        || token(first)? != token(conflict)?
        || token(second)? <= token(first)?
    {
        return None;
    }
    let commits = |method: &'static str| {
        steps.iter().filter(move |r| {
            r.kind == WitnessKind::OpCommit
                && r.payload.get("method").and_then(JsonValue::as_str) == Some(method)
        })
    };
    let mut expected_carves = agent_names.iter().map(|name| (name.as_str(), budget));
    for carve in commits("budget.carve") {
        let (expected_child, expected_amount) = expected_carves.next()?;
        let receipt = carve.payload.get("receipt")?;
        if receipt.get("child").and_then(JsonValue::as_str) != Some(expected_child)
            || receipt.get("amount").and_then(JsonValue::as_i64) != Some(expected_amount)
            || receipt.get("cleanup_reserve").and_then(JsonValue::as_i64) != Some(1)
            || receipt
                .get("final_turn_reserve")
                .and_then(JsonValue::as_i64)
                != Some(1)
        {
            return None;
        }
    }
    if expected_carves.next().is_some() {
        return None;
    }
    let mut expected_edits = [
        (agent_names[0].as_str(), shared),
        (agent_names[1].as_str(), shared),
    ]
    .into_iter()
    .chain(
        agent_names
            .iter()
            .zip(&files[1..])
            .map(|(name, path)| (name.as_str(), path.as_str())),
    );
    let mut edit_ops: Vec<(&str, &str)> = Vec::with_capacity(files.len() + 1);
    for edit in commits("workspace.edit") {
        let (expected_principal, expected_path) = expected_edits.next()?;
        let receipt = edit.payload.get("receipt")?;
        if edit.principal != expected_principal
            || receipt.get("path").and_then(JsonValue::as_str) != Some(expected_path)
            || receipt.get("cost").and_then(JsonValue::as_i64) != Some(1)
        {
            return None;
        }
        edit_ops.push((edit.op_id.as_str(), expected_path));
    }
    if expected_edits.next().is_some() {
        return None;
    }
    let mut expected_releases: Vec<(&str, &str, u64)> = vec![
        (agent_names[0].as_str(), shared, token(first)?),
        (agent_names[1].as_str(), shared, token(second)?),
    ];
    let mut worker_acquires = steps.iter().filter(|r| {
        r.kind == WitnessKind::LeaseAcquire
            && r.payload.get("path").and_then(JsonValue::as_str) != Some(shared)
    });
    for (name, path) in agent_names.iter().zip(&files[1..]) {
        let acq = worker_acquires.next()?;
        let tok = token(acq)?;
        if acq.principal != name.as_str()
            || acq.payload.get("path").and_then(JsonValue::as_str) != Some(path.as_str())
            || tok == 0
        {
            return None;
        }
        expected_releases.push((name.as_str(), path.as_str(), tok));
    }
    if worker_acquires.next().is_some() {
        return None;
    }
    let releases = steps.iter().filter(|r| {
        r.kind == WitnessKind::SessionEvent
            && r.payload.get("event").and_then(JsonValue::as_str) == Some("lease.release")
    });
    let mut expected_rel_iter = expected_releases.into_iter();
    for rel in releases {
        let (expected_principal, expected_path, expected_tok) = expected_rel_iter.next()?;
        if rel.principal != expected_principal
            || rel.payload.get("path").and_then(JsonValue::as_str) != Some(expected_path)
            || token(rel)? != expected_tok
        {
            return None;
        }
    }
    if expected_rel_iter.next().is_some() {
        return None;
    }
    if undo {
        let mut expected_undos = edit_ops.iter().rev().copied();
        for undo_rec in commits("workspace.undo") {
            let (expected_edit_op, expected_path) = expected_undos.next()?;
            let receipt = undo_rec.payload.get("receipt")?;
            if undo_rec.principal != intent.principal
                || receipt.get("undone_edit_op_id").and_then(JsonValue::as_str)
                    != Some(expected_edit_op)
                || receipt.get("path").and_then(JsonValue::as_str) != Some(expected_path)
            {
                return None;
            }
        }
        if expected_undos.next().is_some() {
            return None;
        }
    } else if commits("workspace.undo").next().is_some() {
        return None;
    }
    Some(JsonValue::obj(vec![
        ("swarm_run_id", JsonValue::str_val(id)),
        ("actor", JsonValue::str_val(&intent.principal)),
        ("op_id", JsonValue::str_val(&intent.op_id)),
        ("replayed", JsonValue::Bool(false)),
        ("agent_count", JsonValue::Int(agents)),
        ("per_agent_budget", JsonValue::Int(budget)),
        ("lease_conflict_verified", JsonValue::Bool(true)),
        ("fence_token_1", JsonValue::Int(token(first)? as i64)),
        ("fence_token_2", JsonValue::Int(token(second)? as i64)),
        (
            "files_written",
            JsonValue::Array(files.iter().map(JsonValue::str_val).collect()),
        ),
        ("undone", JsonValue::Bool(undo)),
        (
            "before_witness_seq",
            JsonValue::Int((intent.seq - 1) as i64),
        ),
        (
            "witness_head_seq",
            JsonValue::Int((steps.last()?.seq + 1) as i64),
        ),
    ]))
}

pub(crate) fn swarm_receipt(
    records: &[WitnessRecord],
    actor: &str,
    run_id: &str,
    expected: Option<&JsonValue>,
) -> Result<Option<JsonValue>, WorkflowError> {
    let mut events = records.iter().filter(|r| {
        r.payload.get("method").and_then(JsonValue::as_str) == Some(SWARM_RUN)
            && r.payload.get("run_id").and_then(JsonValue::as_str) == Some(run_id)
    });
    let Some(intent) = events.next() else {
        return Ok(None);
    };
    if intent.kind != WitnessKind::OpIntent || intent.payload.get("request").is_none() {
        return Err(swarm_unknown(None, 0));
    }
    if expected.is_some_and(|args| {
        intent.payload.get("request") != Some(args) || intent.principal != actor
    }) {
        return Err(WorkflowError::new(
            "IDEMPOTENCY_CONFLICT",
            "run ID already bound to a different request",
            JsonValue::Null,
        ));
    }
    if intent.principal != actor {
        return Err(swarm_unknown(None, 0));
    }
    let unknown = || swarm_unknown(Some(intent), records.len() as u64);
    let commit = events.next().ok_or_else(unknown)?;
    let steps = &records[intent.seq as usize..commit.seq as usize - 1];
    let receipt = swarm_decision(intent, steps).ok_or_else(unknown)?;
    if events.next().is_some()
        || commit.kind != WitnessKind::OpCommit
        || commit.op_id != intent.op_id
        || commit.principal != actor
        || commit.payload.get("receipt") != Some(&receipt)
    {
        return Err(unknown());
    }
    let JsonValue::Object(mut data) = receipt else {
        return Err(unknown());
    };
    data.insert("replayed".into(), JsonValue::Bool(true));
    Ok(Some(JsonValue::Object(data)))
}

/// The caller saves run_id before submission. Transport op_id changes across
/// connections and cannot be used to tell a retry from an independent run.
/// Only a server calls this, and it holds the profile lock.
pub(crate) fn live_swarm(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    actor: &str,
    args: &JsonValue,
    status: bool,
) -> Result<JsonValue, WorkflowError> {
    validate_agent_name(actor)?;
    let invalid = || {
        WorkflowError::new(
            "INVALID_ARGUMENT",
            "expected run_id (1..32 letters, digits, _ or -). Only start accepts agents (2..12), per_agent_budget (>=4) and undo",
            JsonValue::Null,
        )
    };
    let run_id = args
        .get("run_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(invalid)?;
    if run_id.is_empty()
        || run_id.len() > 32
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(invalid());
    }
    let agents = match args.get("agents") {
        None => 4,
        Some(JsonValue::Int(n @ 2..=12)) => *n,
        _ => return Err(invalid()),
    };
    let budget = match args.get("per_agent_budget") {
        None => 10,
        Some(JsonValue::Int(n)) if *n >= 4 => *n,
        _ => return Err(invalid()),
    };
    let undo = match args.get("undo") {
        None => false,
        Some(JsonValue::Bool(flag)) => *flag,
        _ => return Err(invalid()),
    };
    let request = JsonValue::obj(vec![
        ("agents", JsonValue::Int(agents)),
        ("per_agent_budget", JsonValue::Int(budget)),
        ("undo", JsonValue::Bool(undo)),
    ]);
    let ws = WorkspaceJail::open(workspace_root)?;
    let jail = ProfileJail::open_existing(profile.root).map_err(WorkflowError::from_plane)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let records = read_records(profile, &jail)?;
    let proj = projection_of(profile, &records)?;
    proj.require_initialized(&ws)?;
    proj.verify_all_budgets_conserved()?;
    if let Some(receipt) = swarm_receipt(&records, actor, run_id, (!status).then_some(&request))? {
        return Ok(ok_envelope("COOPERATIVE_GATE", receipt));
    }
    if status {
        return Err(swarm_unknown(None, 0));
    }

    // Older live runs registered agents before the first carve. Without a
    // keyed receipt this namespace is ambiguous even if all files are gone.
    if (1..=12).any(|i| {
        let agent = format!("{run_id}-agent-{i}");
        proj.registered_agents.contains(&agent) || proj.child_budgets.contains_key(&agent)
    }) {
        return Err(swarm_unknown(None, 0));
    }
    profile.require_custody(&jail)?;
    ws.tree_digest()?;
    let mut root_probe = proj.root_budget.clone().ok_or_else(invalid)?;
    let mut names = Vec::new();
    for idx in 1..=agents {
        let name = format!("{run_id}-agent-{idx}");
        root_probe
            .carve_child(&name, budget as u64)
            .map_err(budget_err)?;
        names.push(name);
    }
    // A non-directory parent makes Path::exists on a child look like an
    // absent output. Refuse before binding the run or funding any agent.
    let files = swarm_files(run_id, agents);
    let run_dir = format!("swarm/{run_id}");
    let dirs = [("swarm", true), (run_dir.as_str(), true)];
    let leases = LeaseView::new(&proj.active_leases, Some(&ws), profile.now());
    for (path, dir) in dirs
        .into_iter()
        .chain(files.iter().map(|s| (s.as_str(), false)))
    {
        let (_, target) = ws.resolve_rel(path)?;
        let available = match fs::symlink_metadata(&target) {
            Ok(meta) if dir => meta.is_dir(),
            Ok(meta) => meta.is_file(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                return Err(WorkflowError::new(
                    "IO_ERROR",
                    e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        // No agent has the empty name, so every lease is somebody else's.
        let leased = if dir {
            !leases.against("", path)?.is_empty()
        } else {
            leases.in_the_way("", path)?.is_some()
        };
        if !available || leased {
            return Err(WorkflowError::new(
                "LEASE_CONFLICT",
                "swarm path unavailable",
                JsonValue::str_val(path),
            ));
        }
    }
    // Screen every pre-existing swarm target file for protected material before
    // recording OpIntent so a refusal leaves zero side effects (`fos-cn2z0`).
    for path in &files {
        let (_, target) = ws.resolve_rel(path)?;
        match read_regular_file(&target) {
            Ok(bytes) => {
                if profile.protected(&bytes) {
                    return Err(WorkflowError::new(
                        "EXFIL_REFUSED",
                        format!("refused swarm edit of `{path}`: {PRE_BYTES_CREDENTIAL_MSG}"),
                        JsonValue::obj(vec![
                            ("path", JsonValue::str_val(path.as_str())),
                            ("recorded", JsonValue::Bool(false)),
                        ]),
                    ));
                }
            }
            Err(RegularReadError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(RegularReadError::NotRegular(_)) => {
                return Err(WorkflowError::new(
                    "LEASE_CONFLICT",
                    "swarm path unavailable",
                    JsonValue::str_val(path.as_str()),
                ));
            }
            Err(RegularReadError::Io(e)) => {
                return Err(WorkflowError::new(
                    "IO_ERROR",
                    e.to_string(),
                    JsonValue::Null,
                ));
            }
        }
    }
    let epoch = proj.idempotency_epoch;
    drop(proj);
    drop(records);
    let mut writer = WorkspaceWriter::new(profile, workspace_root);
    let (_, witness, ..) = writer.stores()?;
    let before = witness.head_seq();
    let op_id =
        next_server_op_id(&format!("op-swarm-{run_id}-")).map_err(WorkflowError::from_plane)?;
    let intent = witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SWARM_RUN)),
                ("run_id", JsonValue::str_val(run_id)),
                ("request", request),
            ]),
        )
        .map_err(|_| swarm_unknown(None, 0))?;
    let steps = swarm_steps(
        &mut writer,
        actor,
        run_id,
        &names,
        &files,
        budget as u64,
        epoch,
    );
    let result = steps.and_then(|()| {
        if undo {
            undo_in(&mut writer, actor, None, Some(before), false)?;
        }
        projection_of(profile, writer.stores()?.1.records())?.verify_all_budgets_conserved()?;
        ws.tree_digest()?;
        Ok(())
    });
    let (_, witness, ..) = writer.stores()?;
    result.map_err(|_| swarm_unknown(Some(&intent), witness.head_seq()))?;
    let receipt = swarm_decision(&intent, &witness.records()[intent.seq as usize..])
        .ok_or_else(|| swarm_unknown(Some(&intent), witness.head_seq()))?;
    witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SWARM_RUN)),
                ("run_id", JsonValue::str_val(run_id)),
                ("receipt", receipt.clone()),
            ]),
        )
        .map_err(|_| swarm_unknown(Some(&intent), witness.head_seq()))?;
    Ok(ok_envelope("COOPERATIVE_GATE", receipt))
}

fn swarm_steps(
    writer: &mut WorkspaceWriter<'_, '_>,
    actor: &str,
    run_id: &str,
    agents: &[String],
    files: &[String],
    budget: u64,
    epoch: u64,
) -> Result<(), WorkflowError> {
    for name in agents {
        carve_in(writer, actor, name, budget, 1, 1)?;
    }
    let shared = &files[0];
    let token = |reply: JsonValue| {
        reply
            .get("data")
            .and_then(|data| data.get("fence_token"))
            .and_then(JsonValue::as_u64)
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                WorkflowError::new("INVARIANT_VIOLATION", "missing fence", JsonValue::Null)
            })
    };
    let first = token(acquire_in(
        writer,
        &agents[0],
        shared,
        "swarm-handoff-1",
        None,
        None,
    )?)?;
    if !matches!(acquire_in(writer, &agents[1], shared, "swarm-contend", None, None), Err(e) if e.code == "LEASE_CONFLICT")
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returning the primary invariant failure after giving back the temporary lease"
        )]
        let _ = release_in(writer, &agents[0], shared);
        return Err(WorkflowError::new(
            "INVARIANT_VIOLATION",
            "expected lease conflict",
            JsonValue::Null,
        ));
    }
    let edit = |writer: &mut WorkspaceWriter<'_, '_>, name: &str, path: &str, content: String| {
        let scope = EditKeyScope {
            epoch,
            ..EditKeyScope::default_live()
        };
        let edited = edit_in_scoped(writer, name, path, content.as_bytes(), 1, None, scope, None);
        let released = release_in(writer, name, path);
        edited?;
        released
    };
    edit(
        writer,
        &agents[0],
        shared,
        format!("swarm={run_id} step=1 holder={}\n", agents[0]),
    )?;
    let second = token(acquire_in(
        writer,
        &agents[1],
        shared,
        "swarm-handoff-2",
        None,
        None,
    )?)?;
    if second <= first {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returning the primary invariant failure after giving back the temporary lease"
        )]
        let _ = release_in(writer, &agents[1], shared);
        return Err(WorkflowError::new(
            "INVARIANT_VIOLATION",
            "fence did not advance",
            JsonValue::Null,
        ));
    }
    edit(
        writer,
        &agents[1],
        shared,
        format!("swarm={run_id} step=2 holder={}\n", agents[1]),
    )?;
    for (name, path) in agents.iter().zip(&files[1..]) {
        acquire_in(writer, name, path, "swarm-worker", None, None)?;
        edit(
            writer,
            name,
            path,
            format!("swarm={run_id} agent={name} status=ok\n"),
        )?;
    }
    Ok(())
}

/// Live situation report verified strictly from `HostedWitness`, rebuilt `HostedAtlas`,
/// conserved `BudgetLedger`, active leases, host confinement probe, and workspace tree digest.
pub fn workspace_situation<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
) -> Result<JsonValue, WorkflowError> {
    workspace_situation_inner(profile.into(), workspace_root, None, None)
}

/// Caller-scoped live situation report (`FOS-INV-32`): applies the same visibility rule
/// and dense visible sequence numbering as `HostedAtlas::query_for`, omitting
/// `witness_head_hash` on scoped views so hidden mail cannot be detected from sequence
/// numbers or digests.
pub(crate) fn workspace_situation_for<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    caller: &Caller,
    confinement: Option<ConfinementReport>,
) -> Result<JsonValue, WorkflowError> {
    workspace_situation_inner(profile.into(), workspace_root, Some(caller), confinement)
}

fn workspace_situation_inner(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    caller: Option<&Caller>,
    confinement: Option<ConfinementReport>,
) -> Result<JsonValue, WorkflowError> {
    let ws = WorkspaceJail::open(workspace_root)?;
    let (_jail, records, _guard) = read_profile(profile)?;
    let proj = projection_of(profile, &records)?;
    proj.require_initialized(&ws)?;
    proj.verify_all_budgets_conserved()?;
    let atlas = view_of(profile, &records).map_err(WorkflowError::from_plane)?;
    let (visible_seq, atlas_cut_digest, witness_head_hash) = match caller {
        Some(caller) => {
            let (scoped_view, seq_map) = atlas.scoped_query_for(caller);
            let scoped = !caller.operator;
            let digest = scoped_view
                .get("cut_digest")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            let head_hash = (!scoped).then(|| atlas.witness_head_hash.clone());
            (seq_map.visible_count, digest, head_hash)
        }
        None => (
            atlas.applied_seq,
            atlas.cut_digest(),
            Some(atlas.witness_head_hash.clone()),
        ),
    };
    let (tree_digest, file_count) = profile.tree_digest(&ws)?;
    let confinement = confinement
        .unwrap_or_else(|| probe_live_host_confinement(true, WorkerTargets::Running(&[]), None));
    let root_budget = proj
        .root_budget
        .as_ref()
        .map(budget_to_json)
        .unwrap_or(JsonValue::Null);
    let child_budgets: Vec<JsonValue> = proj
        .child_budgets
        .iter()
        .map(|(agent, ledger)| {
            JsonValue::obj(vec![
                ("agent", JsonValue::str_val(agent)),
                ("budget", budget_to_json(ledger)),
            ])
        })
        .collect();
    let active_leases: Vec<JsonValue> = proj
        .active_leases
        .live(profile.now())
        .map(|l| {
            JsonValue::obj(vec![
                ("path", reply::untrusted(&l.path, &l.holder)),
                ("lease_id", JsonValue::str_val(&l.lease_id)),
                ("holder", JsonValue::str_val(&l.holder)),
                ("fence_token", JsonValue::Int(l.fence_token as i64)),
            ])
        })
        .collect();
    let active_edits = proj
        .edits
        .iter()
        .filter(|e| e.undone_by_seq.is_none())
        .count();
    let undone_edits = proj
        .edits
        .iter()
        .filter(|e| e.undone_by_seq.is_some())
        .count();
    let branches: Vec<JsonValue> = proj
        .branches
        .values()
        .map(|b| {
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(&b.branch)),
                ("agent", JsonValue::str_val(&b.agent)),
                ("status", JsonValue::str_val(b.status.as_str())),
                ("base_tree_digest", JsonValue::str_val(&b.base_tree_digest)),
                ("budget_spent", JsonValue::Int(b.budget_spent as i64)),
                ("edit_count", JsonValue::Int(b.edit_count as i64)),
            ])
        })
        .collect();
    let matches_initial = proj.initial_tree_digest.as_deref() == Some(tree_digest.as_str());
    let mut fields = vec![
        (
            "workspace_root",
            JsonValue::str_val(ws.root().to_string_lossy().as_ref()),
        ),
        ("witness_head_seq", JsonValue::Int(visible_seq as i64)),
        ("atlas_applied_seq", JsonValue::Int(visible_seq as i64)),
        ("atlas_cut_digest", JsonValue::str_val(atlas_cut_digest)),
        (
            "registered_agents",
            JsonValue::Int(proj.registered_agents.len() as i64),
        ),
        ("root_budget", root_budget),
        ("child_budgets", JsonValue::Array(child_budgets)),
        ("active_leases", JsonValue::Array(active_leases)),
        (
            "lease_conflicts",
            JsonValue::Int(proj.lease_conflicts as i64),
        ),
        ("branches", JsonValue::Array(branches)),
        (
            "committed_edits_total",
            JsonValue::Int(proj.edits.len() as i64),
        ),
        ("active_edits", JsonValue::Int(active_edits as i64)),
        ("undone_edits", JsonValue::Int(undone_edits as i64)),
        (
            "refused_exfil_count",
            JsonValue::Int(proj.refused_exfil_count as i64),
        ),
        ("workspace_tree_digest", JsonValue::str_val(&tree_digest)),
        ("workspace_file_count", JsonValue::Int(file_count as i64)),
        ("matches_initial_tree", JsonValue::Bool(matches_initial)),
        ("confinement", confinement.to_json()),
    ];
    if let Some(head_hash) = witness_head_hash {
        fields.push(("witness_head_hash", JsonValue::str_val(head_hash)));
    }
    Ok(ok_envelope(
        confinement.achieved_level.as_str(),
        JsonValue::obj(fields),
    ))
}

/// The records of the log and the view of them, with optional filters (`kind`, `agent`, a part of the
/// path). It writes nothing (`fos-j446s`). Applies the single caller visibility rule shared with
/// `HostedAtlas::query_for` and `VisibleSeqMap` (`FOS-INV-32`), with dense visible sequence numbers
/// and no raw Witness chain hashes on scoped views.
pub(crate) fn query_workspace_records<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    caller: &Caller,
    kind_filter: Option<&str>,
    agent_filter: Option<&str>,
    path_substr: Option<&str>,
) -> Result<JsonValue, WorkflowError> {
    let profile = profile.into();
    let (_jail, records, _guard) = read_profile(profile)?;
    let atlas = view_of(profile, &records).map_err(WorkflowError::from_plane)?;
    let (atlas_view, seq_map) = atlas.scoped_query_for(caller);
    let scoped = !caller.operator;
    let matches: Vec<JsonValue> = records
        .iter()
        .filter(|rec| atlas.can_read_record(caller, rec))
        .filter(|rec| kind_filter.is_none_or(|k| rec.kind.as_str() == k))
        .filter(|rec| agent_filter.is_none_or(|a| rec.principal == a))
        .filter(|rec| {
            path_substr.is_none_or(|sub| {
                let direct = rec
                    .payload
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|p| p.contains(sub));
                let receipt = rec
                    .payload
                    .get("receipt")
                    .and_then(|r| r.get("path"))
                    .and_then(JsonValue::as_str)
                    .is_some_and(|p| p.contains(sub));
                direct || receipt
            })
        })
        .filter_map(|rec| {
            let row = if scoped {
                let dense_seq = seq_map.position(rec.seq)?;
                let (op_id, payload) =
                    HostedState::scoped_record(rec, dense_seq, &seq_map, &caller.principal);
                JsonValue::obj(vec![
                    ("seq", JsonValue::Int(dense_seq as i64)),
                    ("op_id", JsonValue::str_val(op_id)),
                    ("principal", JsonValue::str_val(&rec.principal)),
                    ("kind", JsonValue::str_val(rec.kind.as_str())),
                    ("payload", payload),
                ])
            } else {
                rec.to_json()
            };
            Some(reply::mark_texts(row, &rec.principal))
        })
        .collect();
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("atlas", reply::mark_texts(atlas_view, "hosted-plane")),
            ("matched_records", JsonValue::Int(matches.len() as i64)),
            ("records", JsonValue::Array(matches)),
        ]),
    ))
}

fn validate_branch_name(branch: &str) -> Result<(), WorkflowError> {
    if branch.is_empty()
        || branch.len() > 48
        || branch.starts_with('.')
        || branch.contains("..")
        || !branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WorkflowError::new(
            "INVALID_INPUT",
            format!("invalid fork branch name `{branch}`"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    }
    Ok(())
}

fn fork_dir_in_profile(jail: &ProfileJail, branch: &str) -> Result<PathBuf, WorkflowError> {
    validate_branch_name(branch)?;
    jail.resolve_rel(&format!("forks/{branch}"))
        .map_err(WorkflowError::from_plane)
}

fn diff_line_counts(primary: &[u8], branch: &[u8]) -> (usize, usize) {
    let p_text = String::from_utf8_lossy(primary);
    let b_text = String::from_utf8_lossy(branch);
    let p_lines: Vec<&str> = p_text.lines().collect();
    let b_lines: Vec<&str> = b_text.lines().collect();
    let mut prefix = 0usize;
    while prefix < p_lines.len() && prefix < b_lines.len() && p_lines[prefix] == b_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < p_lines.len()
        && suffix + prefix < b_lines.len()
        && p_lines[p_lines.len() - 1 - suffix] == b_lines[b_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let removed = p_lines.len().saturating_sub(prefix + suffix);
    let added = b_lines.len().saturating_sub(prefix + suffix);
    (added, removed)
}

/// The names of private copies begin with this. No branch can have such a name.
const COPY: &str = ".copy-";
static NEXT_COPY: AtomicU64 = AtomicU64::new(0);

/// A copy of the workspace on its way to be a branch. Nobody else sees it, so it
/// can be made without a turn (`fos-zckc7.4`). It goes away with this value.
#[derive(Debug)]
pub(crate) struct WorkspaceCopy {
    dir: PathBuf,
    files: Tree,
    /// From the turn that asked for it, if it was made before the last turn.
    mark: Option<u64>,
}

impl Drop for WorkspaceCopy {
    fn drop(&mut self) {
        // It is not there any more if it became a branch.
        durable::discard(&self.dir);
    }
}

impl WorkspaceCopy {
    /// Copy all files, durably. `go_on` is asked before each step with a file.
    pub(crate) fn make(
        profile_root: &Path,
        workspace_root: &Path,
        mark: Option<u64>,
        go_on: GoOn<'_>,
    ) -> Result<Self, WorkflowError> {
        let failed = |e: io::Error| {
            let why = format!("copying the workspace failed, and no branch was made: {e}");
            WorkflowError::new("IO_ERROR", why, JsonValue::Null)
        };
        let jail = ProfileJail::open(profile_root).map_err(WorkflowError::from_plane)?;
        let ws = WorkspaceJail::open(workspace_root)?;
        ensure_disjoint_roots(&jail, &ws)?;
        let nth = NEXT_COPY.fetch_add(1, Ordering::Relaxed);
        let name = format!("forks/{COPY}{}-{nth}", std::process::id());
        let dir = jail.resolve_rel(&name).map_err(WorkflowError::from_plane)?;
        durable::create_dirs(&dir).map_err(|failure| match failure {
            Failure::Unchanged(e) | Failure::Unsettled(e) => failed(e),
        })?;
        let mut copy = Self {
            dir,
            files: Tree::new(),
            mark,
        };
        ws.each_file(ws.root(), "", &mut |rel, bytes| {
            go_on().map_err(failed)?;
            durable::write_unsynced(&copy.dir.join(&rel), &bytes).map_err(failed)?;
            copy.files.insert(rel, blake3_hex(&bytes));
            Ok(())
        })?;
        durable::sync_tree(&copy.dir, go_on).map_err(failed)?;
        // Copying can take long, and people edit files without telling the server.
        // The last turn reads only what the server itself has changed since.
        if mark.is_some() {
            copy.follow(&ws, &ws.tree_while(go_on)?)?;
        }
        Ok(copy)
    }

    /// Copy each file again that is not as in `now`, and remove those that are gone.
    fn follow(&mut self, ws: &WorkspaceJail, now: &Tree) -> Result<(), WorkflowError> {
        let old = self.files.keys().filter(|rel| !now.contains_key(*rel));
        for rel in old.cloned().collect::<Vec<String>>() {
            remove_workspace_file(&self.dir, &self.dir.join(&rel))?;
            self.files.remove(&rel);
        }
        for (rel, digest) in now {
            if self.files.get(rel) == Some(digest) {
                continue;
            }
            let (_, src) = ws.resolve_rel(rel)?;
            let bytes = match read_regular_file(&src) {
                Ok(bytes) => bytes,
                Err(RegularReadError::NotRegular(_)) => {
                    let path = vec![("path", reply::untrusted(rel, "hosted-plane"))];
                    return Err(WorkflowError::new(
                        "WORKSPACE_ESCAPE_REFUSED",
                        "a file of the workspace is not a regular file",
                        JsonValue::obj(path),
                    ));
                }
                Err(RegularReadError::Io(e)) => {
                    let path = vec![("path", reply::untrusted(rel, "hosted-plane"))];
                    let why = format!("reading a file of the workspace failed: {e}");
                    return Err(WorkflowError::new("IO_ERROR", why, JsonValue::obj(path)));
                }
            };
            atomic_write_file(&self.dir.join(rel), &bytes)?;
            // Of what is in the copy, even if the file has changed once more.
            self.files.insert(rel.clone(), blake3_hex(&bytes));
        }
        Ok(())
    }
}

/// Remove the copies that a killed server left. Only the one server of a profile
/// may do this, before it serves.
pub(crate) fn discard_copies(jail: &ProfileJail) -> Result<(), PlaneError> {
    let Ok(entries) = fs::read_dir(jail.resolve_rel("forks")?) else {
        return Ok(()); // There never was a branch.
    };
    for entry in entries {
        let entry = entry.map_err(|e| PlaneError::Io(e.to_string()))?;
        if entry.file_name().to_string_lossy().starts_with(COPY) {
            durable::discard(&entry.path());
        }
    }
    Ok(())
}

/// Whether a branch can still get this name.
pub(crate) fn is_free_branch(workspace: &WorkspaceProjection, branch: &str) -> bool {
    validate_branch_name(branch).is_ok() && !workspace.branches.contains_key(branch)
}

/// Fork the primary workspace into an isolated candidate branch directory under `<profile>/forks/<branch>/`.
/// Primary workspace files are copied read-only without mutating the primary workspace.
pub fn workspace_fork<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    branch: &str,
    agent: &str,
) -> Result<JsonValue, WorkflowError> {
    workspace_fork_from(profile.into(), workspace_root, branch, agent, None)
}

/// The same with a copy that was made before, or with the reason why there is none.
pub(crate) fn workspace_fork_from(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    branch: &str,
    agent: &str,
    copy: Option<Result<WorkspaceCopy, WorkflowError>>,
) -> Result<JsonValue, WorkflowError> {
    validate_branch_name(branch)?;
    validate_agent_name(agent)?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let (jail, mut witness, _depot, _guard) = open_profile_stores(profile)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    if proj.branches.contains_key(branch) {
        return Err(WorkflowError::new(
            "BRANCH_ALREADY_EXISTS",
            format!("fork branch `{branch}` already exists in this profile"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    }
    drop(proj);

    let fork_dir = fork_dir_in_profile(&jail, branch)?;
    if fork_dir.exists() {
        return Err(WorkflowError::new(
            "BRANCH_ALREADY_EXISTS",
            format!(
                "fork staging directory already exists: {}",
                fork_dir.display()
            ),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    }

    // What takes long or needs space comes before the intent, so its failure leaves
    // no open operation.
    let mut copy = match copy {
        Some(copy) => copy?,
        None => WorkspaceCopy::make(jail.root(), ws.root(), None, &|| Ok(()))?,
    };
    let known = profile.files.zip(copy.mark);
    let known = known.and_then(|(files, mark)| files.follow(&ws, mark, &copy.files));
    let now = known.unwrap_or_else(|| profile.read_all(&ws))?;
    copy.follow(&ws, &now)?;
    let (base_tree_digest, file_count) = (digest_of_tree(&copy.files), copy.files.len());

    let op_id =
        next_server_op_id(&format!("op-fork-{branch}-")).map_err(WorkflowError::from_plane)?;
    witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                ("branch", JsonValue::str_val(branch)),
                ("base_tree_digest", JsonValue::str_val(&base_tree_digest)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;

    profile.touch(&fork_dir);
    durable::rename(&copy.dir, &fork_dir).map_err(file_error)?;
    let fork_jail = WorkspaceJail::open(&fork_dir)?;

    let commit = witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.fork")),
                        ("branch", JsonValue::str_val(branch)),
                        ("base_tree_digest", JsonValue::str_val(&base_tree_digest)),
                        ("file_count", JsonValue::Int(file_count as i64)),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let atlas = view_after_change(profile, &jail, &witness)?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("branch", JsonValue::str_val(branch)),
            ("agent", JsonValue::str_val(agent)),
            ("status", JsonValue::str_val(BranchStatus::Active.as_str())),
            ("base_tree_digest", JsonValue::str_val(&base_tree_digest)),
            ("file_count", JsonValue::Int(file_count as i64)),
            (
                "fork_root",
                JsonValue::str_val(fork_jail.root().to_string_lossy().as_ref()),
            ),
            ("witness_seq", JsonValue::Int(commit.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas.cut_digest())),
        ]),
    ))
}

/// Apply a guarded, budgeted, Witness-audited edit strictly inside an isolated candidate fork
/// branch without touching the primary workspace. Only the branch owner or the operator may edit.
#[allow(clippy::too_many_arguments)]
pub fn workspace_fork_edit(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    branch: &str,
    agent: &str,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
) -> Result<JsonValue, WorkflowError> {
    workspace_fork_edit_inner(
        profile,
        workspace_root,
        branch,
        agent,
        agent == "operator",
        rel_path,
        new_bytes,
        cost,
    )
}

/// Server entry for `workspace.fork.edit`: derives operator authority from `caller.operator`
/// rather than trusting a self-chosen principal name over an agent socket.
#[allow(clippy::too_many_arguments)]
pub(crate) fn workspace_fork_edit_for(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    branch: &str,
    caller: &Caller,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
) -> Result<JsonValue, WorkflowError> {
    workspace_fork_edit_inner(
        profile,
        workspace_root,
        branch,
        &caller.principal,
        caller.operator,
        rel_path,
        new_bytes,
        cost,
    )
}

#[allow(clippy::too_many_arguments)]
fn workspace_fork_edit_inner(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    branch: &str,
    agent: &str,
    is_operator: bool,
    rel_path: &str,
    new_bytes: &[u8],
    cost: u64,
) -> Result<JsonValue, WorkflowError> {
    validate_branch_name(branch)?;
    validate_agent_name(agent)?;
    check_witness_u64(cost, "cost")?;
    if new_bytes.len() > MAX_EDIT_BYTES {
        return Err(WorkflowError::new(
            "EDIT_TOO_LARGE",
            format!(
                "edit payload {} exceeds limit {MAX_EDIT_BYTES}",
                new_bytes.len()
            ),
            JsonValue::Null,
        ));
    }
    let ws = WorkspaceJail::open(workspace_root)?;
    let (jail, mut witness, mut depot, _guard) = open_profile_stores(profile)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let Some(br) = proj.branches.get(branch) else {
        return Err(WorkflowError::new(
            "BRANCH_NOT_FOUND",
            format!("fork branch `{branch}` does not exist"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    };
    if br.agent != agent && !is_operator {
        return Err(WorkflowError::new(
            "PERMISSION_DENIED",
            format!(
                "fork branch `{branch}` belongs to `{}`; only its owner or the operator may edit it",
                br.agent
            ),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("owner", JsonValue::str_val(&br.agent)),
                ("caller", JsonValue::str_val(agent)),
            ]),
        ));
    }
    if br.status != BranchStatus::Active {
        return Err(WorkflowError::new(
            "BRANCH_NOT_ACTIVE",
            format!(
                "fork branch `{branch}` is `{}` and cannot be edited",
                br.status.as_str()
            ),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("status", JsonValue::str_val(br.status.as_str())),
            ]),
        ));
    }
    let budget_probe = proj
        .child_budgets
        .get(agent)
        .or(proj.root_budget.as_ref())
        .cloned();
    drop(proj);

    let fork_dir = fork_dir_in_profile(&jail, branch)?;
    let fork_jail = WorkspaceJail::open(&fork_dir)?;
    let (norm_path, phys_path) = fork_jail.resolve_rel(rel_path)?;
    let _ = validate_editable_target_path(&phys_path, &norm_path)?;

    profile.require_custody(&jail)?;
    if profile.protected(norm_path.as_bytes()) {
        return Err(WorkflowError::new(
            "EXFIL_REFUSED",
            format!(
                "refused editing fork `{branch}`: 1 file name holds protected material; choose another path"
            ),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("protected_names", JsonValue::Int(1)),
                ("recorded", JsonValue::Bool(false)),
            ]),
        ));
    }
    if profile.protected(new_bytes) {
        let ref_op = next_server_op_id("op-fork-refused-").map_err(WorkflowError::from_plane)?;
        witness
            .append(
                &ref_op,
                agent,
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("edit.refused")),
                    ("reason", JsonValue::str_val("EXFIL_REFUSED")),
                    ("branch", JsonValue::str_val(branch)),
                    ("path", JsonValue::str_val(&norm_path)),
                ]),
            )
            .map_err(WorkflowError::from_plane)?;
        let _ = view_after_change(profile, &jail, &witness)?;
        return Err(WorkflowError::new(
            "EXFIL_REFUSED",
            format!("refused writing protected material into fork `{branch}:{norm_path}`"),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("path", JsonValue::str_val(&norm_path)),
            ]),
        ));
    }

    // Charge conserved budget (child ledger if carved, else root ledger; reserves protected).
    let remaining_after = if let Some(mut ledger) = budget_probe {
        ledger.spend_direct(cost).map_err(budget_err)?;
        ledger.available()
    } else {
        return Err(WorkflowError::new(
            "WORKSPACE_NOT_INITIALIZED",
            "missing budget ledger",
            JsonValue::Null,
        ));
    };

    let op_id =
        next_server_op_id(&format!("op-fork-edit-{branch}-")).map_err(WorkflowError::from_plane)?;
    let op_tag = server_op_tag(&op_id).to_owned();
    let (sealed_post_digest, _) = seal_snapshot_in_depot(
        &mut depot,
        &mut witness,
        agent,
        &format!("{op_id}-post"),
        &format!("fork-{branch}-{op_tag}"),
        new_bytes,
    )?;

    witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork.edit")),
                ("branch", JsonValue::str_val(branch)),
                ("path", JsonValue::str_val(&norm_path)),
                ("cost", JsonValue::Int(cost as i64)),
                ("post_digest", JsonValue::str_val(&sealed_post_digest)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;

    profile.touch(&phys_path);
    atomic_write_file(&phys_path, new_bytes)?;

    let commit = witness
        .append(
            &op_id,
            agent,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork.edit")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.fork.edit")),
                        ("branch", JsonValue::str_val(branch)),
                        ("path", JsonValue::str_val(&norm_path)),
                        ("cost", JsonValue::Int(cost as i64)),
                        ("post_digest", JsonValue::str_val(&sealed_post_digest)),
                        ("bytes_written", JsonValue::Int(new_bytes.len() as i64)),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let atlas = view_after_change(profile, &jail, &witness)?;
    let (branch_tree_digest, _) = profile.tree_digest(&fork_jail)?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("branch", JsonValue::str_val(branch)),
            ("agent", JsonValue::str_val(agent)),
            ("path", JsonValue::str_val(&norm_path)),
            ("charged", JsonValue::Int(cost as i64)),
            (
                "budget_available_after",
                JsonValue::Int(remaining_after as i64),
            ),
            ("post_digest", JsonValue::str_val(&sealed_post_digest)),
            (
                "branch_tree_digest",
                JsonValue::str_val(&branch_tree_digest),
            ),
            ("witness_seq", JsonValue::Int(commit.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas.cut_digest())),
        ]),
    ))
}

/// Compare candidate fork branches against the primary workspace and detect cross-branch
/// overlapping file modifications.
pub fn workspace_compare<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    branches: Option<&[String]>,
) -> Result<JsonValue, WorkflowError> {
    let ws = WorkspaceJail::open(workspace_root)?;
    let profile = profile.into();
    let (jail, records, _guard) = read_profile(profile)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let proj = projection_of(profile, &records)?;
    proj.require_initialized(&ws)?;

    let primary_map = profile.tree_map(&ws)?;
    let primary_files = primary_map.len();
    let primary_tree_digest = digest_of_tree(&primary_map);

    let selected: Vec<String> = match branches {
        Some(list) if !list.is_empty() => {
            for b in list {
                validate_branch_name(b)?;
                if !proj.branches.contains_key(b) {
                    return Err(WorkflowError::new(
                        "BRANCH_NOT_FOUND",
                        format!("fork branch `{b}` does not exist"),
                        JsonValue::obj(vec![("branch", JsonValue::str_val(b))]),
                    ));
                }
            }
            list.to_vec()
        }
        _ => proj
            .branches
            .values()
            .filter(|b| b.status == BranchStatus::Active)
            .map(|b| b.branch.clone())
            .collect(),
    };

    let mut path_touchers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut comparisons: Vec<JsonValue> = Vec::with_capacity(selected.len());

    for branch in &selected {
        let rec = &proj.branches[branch];
        let fork_dir = fork_dir_in_profile(&jail, branch)?;
        let stale = rec.base_tree_digest != primary_tree_digest;
        if rec.status != BranchStatus::Active || !fork_dir.exists() {
            comparisons.push(JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("agent", JsonValue::str_val(&rec.agent)),
                ("status", JsonValue::str_val(rec.status.as_str())),
                (
                    "base_tree_digest",
                    JsonValue::str_val(&rec.base_tree_digest),
                ),
                ("stale_against_primary", JsonValue::Bool(stale)),
                ("budget_spent", JsonValue::Int(rec.budget_spent as i64)),
                ("edit_count", JsonValue::Int(rec.edit_count as i64)),
            ]));
            continue;
        }
        let fork_jail = WorkspaceJail::open(&fork_dir)?;
        let branch_map = profile.tree_map(&fork_jail)?;
        let branch_file_count = branch_map.len();
        let branch_tree_digest = digest_of_tree(&branch_map);

        let mut added: Vec<JsonValue> = Vec::new();
        let mut modified: Vec<JsonValue> = Vec::new();
        let mut removed: Vec<JsonValue> = Vec::new();
        let mut total_lines_added: usize = 0;
        let mut total_lines_removed: usize = 0;

        let read_compared = |path: &Path, rel: &str, author: &str| match read_regular_file(path) {
            Ok(bytes) => Ok(bytes),
            Err(RegularReadError::NotRegular(_)) => Err(WorkflowError::new(
                "WORKSPACE_ESCAPE_REFUSED",
                "a compared file is not a regular file. `evidence.path` names it",
                JsonValue::obj(vec![
                    ("branch", JsonValue::str_val(branch)),
                    ("path", reply::untrusted(rel, author)),
                ]),
            )),
            Err(RegularReadError::Io(e)) => Err(WorkflowError::new(
                "IO_ERROR",
                format!("reading a compared file failed: {e}. `evidence.path` names it"),
                JsonValue::obj(vec![
                    ("branch", JsonValue::str_val(branch)),
                    ("path", reply::untrusted(rel, author)),
                ]),
            )),
        };

        for (rel, b_digest) in &branch_map {
            match primary_map.get(rel) {
                None => {
                    let (_n, b_phys) = fork_jail.resolve_rel(rel)?;
                    let b_bytes = read_compared(&b_phys, rel, &rec.agent)?;
                    let lines = String::from_utf8_lossy(&b_bytes).lines().count();
                    total_lines_added += lines;
                    path_touchers
                        .entry(rel.clone())
                        .or_default()
                        .push(branch.clone());
                    added.push(JsonValue::obj(vec![
                        ("path", JsonValue::str_val(rel)),
                        ("digest", JsonValue::str_val(b_digest)),
                        ("bytes", JsonValue::Int(b_bytes.len() as i64)),
                        ("lines_added", JsonValue::Int(lines as i64)),
                    ]));
                }
                Some(p_digest) if p_digest != b_digest => {
                    let (_n1, p_phys) = ws.resolve_rel(rel)?;
                    let (_n2, b_phys) = fork_jail.resolve_rel(rel)?;
                    let p_bytes = read_compared(&p_phys, rel, "hosted-plane")?;
                    let b_bytes = read_compared(&b_phys, rel, &rec.agent)?;
                    let (la, lr) = diff_line_counts(&p_bytes, &b_bytes);
                    total_lines_added += la;
                    total_lines_removed += lr;
                    path_touchers
                        .entry(rel.clone())
                        .or_default()
                        .push(branch.clone());
                    modified.push(JsonValue::obj(vec![
                        ("path", JsonValue::str_val(rel)),
                        ("primary_digest", JsonValue::str_val(p_digest)),
                        ("branch_digest", JsonValue::str_val(b_digest)),
                        ("lines_added", JsonValue::Int(la as i64)),
                        ("lines_removed", JsonValue::Int(lr as i64)),
                    ]));
                }
                Some(_) => {}
            }
        }
        for (rel, p_digest) in &primary_map {
            if !branch_map.contains_key(rel) {
                let (_n, p_phys) = ws.resolve_rel(rel)?;
                let p_bytes = read_compared(&p_phys, rel, "hosted-plane")?;
                let lines = String::from_utf8_lossy(&p_bytes).lines().count();
                total_lines_removed += lines;
                path_touchers
                    .entry(rel.clone())
                    .or_default()
                    .push(branch.clone());
                removed.push(JsonValue::obj(vec![
                    ("path", JsonValue::str_val(rel)),
                    ("primary_digest", JsonValue::str_val(p_digest)),
                    ("lines_removed", JsonValue::Int(lines as i64)),
                ]));
            }
        }

        comparisons.push(JsonValue::obj(vec![
            ("branch", JsonValue::str_val(branch)),
            ("agent", JsonValue::str_val(&rec.agent)),
            ("status", JsonValue::str_val(rec.status.as_str())),
            (
                "base_tree_digest",
                JsonValue::str_val(&rec.base_tree_digest),
            ),
            (
                "branch_tree_digest",
                JsonValue::str_val(&branch_tree_digest),
            ),
            (
                "branch_file_count",
                JsonValue::Int(branch_file_count as i64),
            ),
            ("stale_against_primary", JsonValue::Bool(stale)),
            ("budget_spent", JsonValue::Int(rec.budget_spent as i64)),
            ("edit_count", JsonValue::Int(rec.edit_count as i64)),
            (
                "total_lines_added",
                JsonValue::Int(total_lines_added as i64),
            ),
            (
                "total_lines_removed",
                JsonValue::Int(total_lines_removed as i64),
            ),
            ("added", JsonValue::Array(added)),
            ("modified", JsonValue::Array(modified)),
            ("removed", JsonValue::Array(removed)),
        ]));
    }

    let conflicts: Vec<JsonValue> = path_touchers
        .into_iter()
        .filter(|(_, holders)| holders.len() > 1)
        .map(|(path, holders)| {
            JsonValue::obj(vec![
                ("path", JsonValue::str_val(&path)),
                (
                    "branches",
                    JsonValue::Array(holders.into_iter().map(JsonValue::str_val).collect()),
                ),
            ])
        })
        .collect();

    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            (
                "primary_tree_digest",
                JsonValue::str_val(&primary_tree_digest),
            ),
            ("primary_file_count", JsonValue::Int(primary_files as i64)),
            ("compared_count", JsonValue::Int(comparisons.len() as i64)),
            (
                "branches",
                reply::mark_texts(JsonValue::Array(comparisons), "hosted-plane"),
            ),
            (
                "overlapping_paths",
                reply::mark_texts(JsonValue::Array(conflicts), "hosted-plane"),
            ),
        ]),
    ))
}

/// One file that a promotion writes or removes, read and checked before anything
/// changes.
enum PromoteChange {
    Write {
        rel: String,
        phys_primary: PathBuf,
        pre_existed: bool,
        pre_bytes: Option<Vec<u8>>,
        new_bytes: Vec<u8>,
    },
    Remove {
        rel: String,
        phys_primary: PathBuf,
        pre_bytes: Vec<u8>,
    },
}

/// The files that a promotion changes, and the leases that it overrides.
struct Promotion {
    author: String,
    changes: Vec<PromoteChange>,
    overridden: JsonValue,
}

/// So many files are named in the effect of a promotion. Its digest covers all.
const NAMED_CHANGES: usize = 50;

/// What a promotion does to the files, for the one who has to approve it.
fn promotion_of(branch: &str, force: bool, plan: &Promotion) -> Effect {
    let changes = &plan.changes;
    let digest = |bytes: Option<&Vec<u8>>| {
        bytes.map_or(JsonValue::Null, |b| JsonValue::str_val(blake3_hex(b)))
    };
    let row = |change: &PromoteChange| {
        let (rel, before, after) = match change {
            PromoteChange::Write {
                rel,
                pre_bytes,
                new_bytes,
                ..
            } => (rel, pre_bytes.as_ref(), Some(new_bytes)),
            PromoteChange::Remove { rel, pre_bytes, .. } => (rel, Some(pre_bytes), None),
        };
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(rel)),
            ("before", digest(before)),
            ("after", digest(after)),
        ])
    };
    let mut details = named_changes(changes.iter().map(row).collect());
    details.extend([
        // Who chose the paths.
        ("agent", JsonValue::str_val(&plan.author)),
        ("force", JsonValue::Bool(force)),
        ("overridden_leases", plan.overridden.clone()),
    ]);
    Effect {
        method: "workspace.promote".into(),
        target: branch.into(),
        details: JsonValue::obj(details),
    }
}

/// The first of these files, how many are left out, and a digest of all.
fn named_changes(mut files: Vec<JsonValue>) -> Vec<(&'static str, JsonValue)> {
    let all = JsonValue::Array(files.clone()).to_canonical_string();
    let count = files.len();
    files.truncate(NAMED_CHANGES);
    let left_out = count - files.len();
    vec![
        ("files_changed", JsonValue::Int(count as i64)),
        ("files_not_named", JsonValue::Int(left_out as i64)),
        ("files", JsonValue::Array(files)),
        (
            "files_digest",
            JsonValue::str_val(blake3_hex(all.as_bytes())),
        ),
    ]
}

/// What an undo would take back now, including the live leases of other agents
/// that a forced undo would override. Without `force`, any live conflicting lease
/// refuses here just as execution does.
pub(crate) fn undo_effect(
    workspace: &WorkspaceProjection,
    workspace_root: Option<&Path>,
    actor: &str,
    agent: Option<&str>,
    to_seq: Option<u64>,
    force: bool,
    now_ms: u64,
) -> Result<Effect, WorkflowError> {
    let ws = workspace_root.map(WorkspaceJail::open).transpose()?;
    let leases = LeaseView::new(&workspace.active_leases, ws.as_ref(), now_ms);
    let to_undo: Vec<&CommittedEdit> = workspace.edits_to_undo(agent, to_seq).collect();
    let authored = to_undo
        .iter()
        .map(|edit| (edit.path.as_str(), edit.agent.as_str()));
    let overridden = overridden_leases_authored(&leases, actor, authored, force)?;
    let row = |edit: &CommittedEdit| {
        JsonValue::obj(vec![
            ("path", JsonValue::str_val(&edit.path)),
            ("agent", JsonValue::str_val(&edit.agent)),
            ("edit", JsonValue::str_val(&edit.op_id)),
        ])
    };
    let mut details = named_changes(to_undo.into_iter().map(row).collect());
    details.extend([
        ("force", JsonValue::Bool(force)),
        ("overridden_leases", overridden),
    ]);
    Ok(Effect {
        method: "workspace.undo".into(),
        target: agent.unwrap_or("every agent").into(),
        details: JsonValue::obj(details),
    })
}

/// What a compaction makes the workspace forget now: the keys, whose edits nobody can then
/// repeat without a second change. The request names a position, and what lies before that
/// changes with every hidden record, so no position is in the effect.
pub(crate) fn compaction_effect(
    workspace: &WorkspaceProjection,
    by: &str,
    through_seq: u64,
) -> Effect {
    let forgotten = workspace.compactable(through_seq);
    let last = forgotten.iter().max_by_key(|(_, edit)| edit.commit_seq);
    let last = last.map_or(JsonValue::Null, |(_, edit)| JsonValue::str_val(&edit.op_id));
    let keys = forgotten.iter().map(|(key, _)| JsonValue::str_val(*key));
    let keys = JsonValue::Array(keys.collect()).to_canonical_string();
    let (count, unresolved) = workspace.count_compactable(through_seq);
    Effect {
        method: "workspace.idem.compact".into(),
        target: "idempotency keys".into(),
        details: JsonValue::obj(vec![
            ("by", JsonValue::str_val(by)),
            ("keys_forgotten", JsonValue::from(count)),
            (
                "keys_digest",
                JsonValue::str_val(blake3_hex(keys.as_bytes())),
            ),
            ("last_edit", last),
            ("retained_unresolved", JsonValue::from(unresolved)),
        ]),
    }
}

/// Everything that `workspace_promote` checks and reads before it changes a file.
fn plan_promotion(
    profile: WorkspaceProfile<'_>,
    jail: &ProfileJail,
    proj: &WorkspaceProjection,
    ws: &WorkspaceJail,
    branch: &str,
    actor: &str,
    force: bool,
) -> Result<Promotion, WorkflowError> {
    ensure_disjoint_roots(jail, ws)?;
    proj.require_initialized(ws)?;

    let Some(br) = proj.branches.get(branch).cloned() else {
        return Err(WorkflowError::new(
            "BRANCH_NOT_FOUND",
            format!("fork branch `{branch}` does not exist"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    };
    if br.status != BranchStatus::Active {
        return Err(WorkflowError::new(
            "BRANCH_NOT_ACTIVE",
            format!(
                "fork branch `{branch}` is `{}` and cannot be promoted",
                br.status.as_str()
            ),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("status", JsonValue::str_val(br.status.as_str())),
            ]),
        ));
    }
    profile.require_custody(jail)?;

    let primary_map = profile.tree_map(ws)?;
    let primary_tree_digest = digest_of_tree(&primary_map);
    if !force && primary_tree_digest != br.base_tree_digest {
        return Err(WorkflowError::new(
            "PROMOTE_BASE_CONFLICT",
            format!(
                "primary workspace moved since `{branch}` forked (expected {}, observed {})",
                br.base_tree_digest, primary_tree_digest
            ),
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                (
                    "expected_base_digest",
                    JsonValue::str_val(&br.base_tree_digest),
                ),
                (
                    "observed_primary_digest",
                    JsonValue::str_val(&primary_tree_digest),
                ),
            ]),
        ));
    }

    let fork_dir = fork_dir_in_profile(jail, branch)?;
    let fork_jail = WorkspaceJail::open(&fork_dir)?;
    let branch_map = profile.tree_map(&fork_jail)?;

    // Changed file names go into Witness and approval effects just like file bytes go
    // into Depot. Screen every changed path before per-file checks so no protected path
    // is ever written to the log or echoed in `evidence.path` (`fos-zckc7.15`).
    let protected_names = primary_map
        .keys()
        .filter(|rel| !branch_map.contains_key(*rel))
        .chain(
            branch_map
                .iter()
                .filter(|(rel, b_digest)| primary_map.get(*rel) != Some(*b_digest))
                .map(|(rel, _)| rel),
        )
        .filter(|rel| is_protected(profile.vault, rel.as_bytes()))
        .count();
    if protected_names > 0 {
        let message = if protected_names == 1 {
            format!(
                "refused promoting `{branch}`: 1 changed file name holds protected material; rename or remove it outside the plane first"
            )
        } else {
            format!(
                "refused promoting `{branch}`: {protected_names} changed file names hold protected material; rename or remove them outside the plane first"
            )
        };
        return Err(WorkflowError::new(
            "EXFIL_REFUSED",
            message,
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val(branch)),
                ("protected_names", JsonValue::Int(protected_names as i64)),
                ("recorded", JsonValue::Bool(false)),
            ]),
        ));
    }

    // The author of the branch chose the paths. They have no place in the words
    // that the one who promotes it reads (FOS-INV-38).
    let refused = |code, why: String, rel: &str| {
        let path = reply::untrusted(rel, &br.agent);
        let why = format!("{why}. `evidence.path` names it");
        WorkflowError::new(code, why, JsonValue::obj(vec![("path", path)]))
    };
    let outside = |e: WorkflowError, rel: &str| {
        refused(
            e.code,
            "a file of the branch has no place in the workspace".into(),
            rel,
        )
    };

    // Somebody can have edited a file directly since the files were read.
    let unmoved = |rel: &str, bytes: &[u8]| {
        if force || primary_map.get(rel) == Some(&blake3_hex(bytes)) {
            return Ok(());
        }
        let why = "a file of the workspace changed while this promotion was about to begin";
        Err(refused("PROMOTE_BASE_CONFLICT", why.into(), rel))
    };

    // Collect removals first so file->dir and dir->file transitions execute cleanly
    // (removals clear old paths and empty parent dirs before writes create replacements)
    // and compose symmetrically with reverse-order `workspace_undo`.
    let mut changes: Vec<PromoteChange> = Vec::new();
    let mut removed_paths: BTreeSet<String> = BTreeSet::new();
    for rel in primary_map.keys() {
        if !branch_map.contains_key(rel) {
            let (_n, p_phys) = ws.resolve_rel(rel).map_err(|e| outside(e, rel))?;
            let pre_bytes = match read_regular_file(&p_phys) {
                Ok(bytes) => bytes,
                Err(RegularReadError::NotRegular(_)) => {
                    return Err(refused(
                        "WORKSPACE_ESCAPE_REFUSED",
                        "a target is not a regular file".into(),
                        rel,
                    ));
                }
                Err(RegularReadError::Io(e)) => {
                    return Err(refused(
                        "IO_ERROR",
                        format!("reading a file failed: {e}"),
                        rel,
                    ));
                }
            };
            unmoved(rel, &pre_bytes)?;
            if is_protected(profile.vault, &pre_bytes) {
                return Err(refused(
                    "EXFIL_REFUSED",
                    PRE_BYTES_CREDENTIAL_MSG.into(),
                    rel,
                ));
            }
            removed_paths.insert(rel.clone());
            changes.push(PromoteChange::Remove {
                rel: rel.clone(),
                phys_primary: p_phys,
                pre_bytes,
            });
        }
    }
    for (rel, b_digest) in &branch_map {
        if primary_map.get(rel) == Some(b_digest) {
            continue;
        }
        let (_n1, b_phys) = fork_jail.resolve_rel(rel).map_err(|e| outside(e, rel))?;
        let (_n2, p_phys) = ws.resolve_rel(rel).map_err(|e| outside(e, rel))?;
        let (b_file, b_meta) = match open_regular_file(&b_phys) {
            Ok(opened) => opened,
            Err(RegularReadError::NotRegular(_)) => {
                return Err(refused(
                    "WORKSPACE_ESCAPE_REFUSED",
                    "a target in the branch is not a regular file".into(),
                    rel,
                ));
            }
            Err(RegularReadError::Io(e)) => {
                return Err(refused(
                    "IO_ERROR",
                    format!("reading a file of the branch failed: {e}"),
                    rel,
                ));
            }
        };
        if b_meta.len() > MAX_EDIT_BYTES as u64 {
            let why = format!(
                "a file of the branch ({} bytes) exceeds the limit of {MAX_EDIT_BYTES}",
                b_meta.len()
            );
            return Err(refused("EDIT_TOO_LARGE", why, rel));
        }
        let mut new_bytes = Vec::new();
        b_file
            .take((MAX_EDIT_BYTES as u64).saturating_add(1))
            .read_to_end(&mut new_bytes)
            .map_err(|e| {
                refused(
                    "IO_ERROR",
                    format!("reading a file of the branch failed: {e}"),
                    rel,
                )
            })?;
        if new_bytes.len() > MAX_EDIT_BYTES {
            let why = format!(
                "a file of the branch ({} bytes) exceeds the limit of {MAX_EDIT_BYTES}",
                new_bytes.len()
            );
            return Err(refused("EDIT_TOO_LARGE", why, rel));
        }
        if is_protected(profile.vault, &new_bytes) {
            let why = format!("a file of `{branch}` holds protected material");
            return Err(refused("EXFIL_REFUSED", why, rel));
        }
        let (pre_existed, pre_bytes) = match open_regular_file(&p_phys) {
            Ok((mut file, _)) => {
                let mut b = Vec::new();
                file.read_to_end(&mut b).map_err(|e| {
                    refused("IO_ERROR", format!("reading a target failed: {e}"), rel)
                })?;
                unmoved(rel, &b)?;
                if is_protected(profile.vault, &b) {
                    return Err(refused(
                        "EXFIL_REFUSED",
                        PRE_BYTES_CREDENTIAL_MSG.into(),
                        rel,
                    ));
                }
                (true, Some(b))
            }
            Err(RegularReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                (false, None)
            }
            Err(RegularReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotADirectory => {
                let mut cursor = rel.as_str();
                let mut ancestor_removed = false;
                while let Some((parent, _)) = cursor.rsplit_once('/') {
                    if removed_paths.contains(parent) {
                        ancestor_removed = true;
                        break;
                    }
                    cursor = parent;
                }
                if !ancestor_removed {
                    return Err(refused(
                        "WORKSPACE_ESCAPE_REFUSED",
                        "a target lies below a file".into(),
                        rel,
                    ));
                }
                (false, None)
            }
            Err(RegularReadError::NotRegular(e))
                if e.kind() == std::io::ErrorKind::IsADirectory =>
            {
                let prefix = format!("{rel}/");
                let cleared_by_removes = primary_map
                    .keys()
                    .any(|p| p.starts_with(&prefix) && removed_paths.contains(p))
                    && !branch_map.keys().any(|p| p.starts_with(&prefix));
                if !cleared_by_removes {
                    return Err(refused(
                        "WORKSPACE_ESCAPE_REFUSED",
                        "a target is an existing directory".into(),
                        rel,
                    ));
                }
                (false, None)
            }
            Err(RegularReadError::NotRegular(_)) => {
                return Err(refused(
                    "WORKSPACE_ESCAPE_REFUSED",
                    "a target is not a regular file".into(),
                    rel,
                ));
            }
            Err(RegularReadError::Io(e)) => {
                let why = format!("reading a target failed: {e}");
                return Err(refused("IO_ERROR", why, rel));
            }
        };
        changes.push(PromoteChange::Write {
            rel: rel.clone(),
            phys_primary: p_phys,
            pre_existed,
            pre_bytes,
            new_bytes,
        });
    }
    let paths: Vec<&str> = changes
        .iter()
        .map(|change| match change {
            PromoteChange::Write { rel, .. } | PromoteChange::Remove { rel, .. } => rel.as_str(),
        })
        .collect();
    if !force {
        for &rel in &paths {
            if !proj.active_leases.is_holder(actor, rel, profile.now())
                && let Some(revoked) = proj.active_leases.revoked_covering(actor, rel)
            {
                return Err(lease_revoked(rel, &br.agent, revoked));
            }
        }
    }
    let leases = LeaseView::new(&proj.active_leases, Some(ws), profile.now());
    let overridden = overridden_leases(&leases, actor, &br.agent, paths, force)?;
    Ok(Promotion {
        author: br.agent,
        changes,
        overridden,
    })
}

/// What `workspace.promote` would do now for this actor. A promotion that would
/// be refused now is refused here (`fos-9is0m.2`).
pub(crate) fn promotion_effect(
    profile: WorkspaceProfile<'_>,
    jail: &ProfileJail,
    workspace: &WorkspaceProjection,
    workspace_root: &Path,
    branch: &str,
    actor: &str,
    force: bool,
) -> Result<Effect, WorkflowError> {
    validate_branch_name(branch)?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let plan = plan_promotion(profile, jail, workspace, &ws, branch, actor, force)?;
    Ok(promotion_of(branch, force, &plan))
}

/// Atomically promote a winning candidate fork branch into the primary workspace with
/// optimistic base-tree conflict protection, secret scanning, `depotd` pre-promotion
/// snapshots, and full `workspace_undo` reversibility.
pub fn workspace_promote(
    profile: WorkspaceProfile<'_>,
    workspace_root: &Path,
    branch: &str,
    actor: &str,
    force: bool,
    approved: Option<&Effect>,
) -> Result<JsonValue, WorkflowError> {
    validate_branch_name(branch)?;
    validate_agent_name(actor)?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let (jail, mut witness, mut depot, _guard) = open_profile_stores(profile)?;
    let proj = projection_of(profile, witness.records())?;
    let plan = plan_promotion(profile, &jail, &proj, &ws, branch, actor, force)?;
    drop(proj);
    // The files were read again after the approval was compared.
    if let Some(approved) = approved {
        let effect = promotion_of(branch, force, &plan);
        if effect != *approved {
            return Err(WorkflowError::new(
                "APPROVAL_EFFECT_MISMATCH",
                "the files changed while this promotion was about to begin",
                JsonValue::obj(vec![
                    ("approved", approved.name()),
                    ("requested", effect.name()),
                ]),
            ));
        }
    }
    let Promotion {
        author,
        changes,
        overridden,
    } = plan;

    let promo_op =
        next_server_op_id(&format!("op-promote-{branch}-")).map_err(WorkflowError::from_plane)?;
    let mut step_op_ids = Vec::with_capacity(changes.len());
    for _ in 0..changes.len() {
        step_op_ids.push(
            next_server_op_id(&format!("op-promote-edit-{branch}-"))
                .map_err(WorkflowError::from_plane)?,
        );
    }
    witness
        .append(
            &promo_op,
            actor,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.promote")),
                ("branch", JsonValue::str_val(branch)),
                ("files_changed", JsonValue::Int(changes.len() as i64)),
                ("overridden_leases", overridden.clone()),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;

    let mut applied_paths: Vec<JsonValue> = Vec::with_capacity(changes.len());
    for (change, edit_op_id) in changes.into_iter().zip(step_op_ids) {
        let step_tag = server_op_tag(&edit_op_id).to_owned();
        match change {
            PromoteChange::Write {
                rel,
                phys_primary,
                pre_existed,
                pre_bytes,
                new_bytes,
            } => {
                let pre_digest = if let Some(ref pre) = pre_bytes {
                    let (d, _) = seal_snapshot_in_depot(
                        &mut depot,
                        &mut witness,
                        actor,
                        &format!("{edit_op_id}-pre"),
                        &format!("promo-{branch}-{step_tag}-pre"),
                        pre,
                    )?;
                    Some(d)
                } else {
                    None
                };
                let (post_digest, _) = seal_snapshot_in_depot(
                    &mut depot,
                    &mut witness,
                    actor,
                    &format!("{edit_op_id}-post"),
                    &format!("promo-{branch}-{step_tag}-post"),
                    &new_bytes,
                )?;
                witness
                    .append(
                        &edit_op_id,
                        actor,
                        WitnessKind::OpIntent,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("workspace.edit")),
                            ("path", JsonValue::str_val(&rel)),
                            ("promoted_from_branch", JsonValue::str_val(branch)),
                        ]),
                    )
                    .map_err(WorkflowError::from_plane)?;
                profile.touch(&phys_primary);
                atomic_write_file(&phys_primary, &new_bytes)?;
                witness
                    .append(
                        &edit_op_id,
                        actor,
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("workspace.edit")),
                            (
                                "receipt",
                                JsonValue::obj(vec![
                                    ("action", JsonValue::str_val("workspace.edit")),
                                    ("path", JsonValue::str_val(&rel)),
                                    ("cost", JsonValue::Int(0)),
                                    ("idempotency_key", JsonValue::Null),
                                    ("pre_existed", JsonValue::Bool(pre_existed)),
                                    (
                                        "pre_digest",
                                        pre_digest
                                            .as_ref()
                                            .map_or(JsonValue::Null, JsonValue::str_val),
                                    ),
                                    ("post_digest", JsonValue::str_val(&post_digest)),
                                    ("bytes_written", JsonValue::Int(new_bytes.len() as i64)),
                                    ("lease_id", JsonValue::str_val(format!("promote:{branch}"))),
                                    ("fence_token", JsonValue::Int(0)),
                                    ("promoted_from_branch", JsonValue::str_val(branch)),
                                ]),
                            ),
                        ]),
                    )
                    .map_err(WorkflowError::from_plane)?;
                applied_paths.push(reply::untrusted(&rel, &author));
            }
            PromoteChange::Remove {
                rel,
                phys_primary,
                pre_bytes,
            } => {
                let (pre_digest, _) = seal_snapshot_in_depot(
                    &mut depot,
                    &mut witness,
                    actor,
                    &format!("{edit_op_id}-pre"),
                    &format!("promo-{branch}-{step_tag}-pre"),
                    &pre_bytes,
                )?;
                witness
                    .append(
                        &edit_op_id,
                        actor,
                        WitnessKind::OpIntent,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("workspace.edit")),
                            ("path", JsonValue::str_val(&rel)),
                            ("promoted_from_branch", JsonValue::str_val(branch)),
                        ]),
                    )
                    .map_err(WorkflowError::from_plane)?;
                if phys_primary.exists() {
                    profile.touch(&phys_primary);
                    remove_workspace_file(ws.root(), &phys_primary)?;
                }
                witness
                    .append(
                        &edit_op_id,
                        actor,
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("workspace.edit")),
                            (
                                "receipt",
                                JsonValue::obj(vec![
                                    ("action", JsonValue::str_val("workspace.edit")),
                                    ("path", JsonValue::str_val(&rel)),
                                    ("cost", JsonValue::Int(0)),
                                    ("idempotency_key", JsonValue::Null),
                                    ("pre_existed", JsonValue::Bool(true)),
                                    ("pre_digest", JsonValue::str_val(&pre_digest)),
                                    ("post_digest", JsonValue::str_val("absent")),
                                    ("bytes_written", JsonValue::Int(0)),
                                    ("lease_id", JsonValue::str_val(format!("promote:{branch}"))),
                                    ("fence_token", JsonValue::Int(0)),
                                    ("promoted_from_branch", JsonValue::str_val(branch)),
                                ]),
                            ),
                        ]),
                    )
                    .map_err(WorkflowError::from_plane)?;
                applied_paths.push(reply::untrusted(&rel, &author));
            }
        }
    }

    let (promoted_tree_digest, _) = profile.tree_digest(&ws)?;
    let commit = witness
        .append(
            &promo_op,
            actor,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.promote")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.promote")),
                        ("branch", JsonValue::str_val(branch)),
                        (
                            "promoted_tree_digest",
                            JsonValue::str_val(&promoted_tree_digest),
                        ),
                        ("files_changed", JsonValue::Int(applied_paths.len() as i64)),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let atlas = view_after_change(profile, &jail, &witness)?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("branch", JsonValue::str_val(branch)),
            (
                "status",
                JsonValue::str_val(BranchStatus::Promoted.as_str()),
            ),
            ("overridden_leases", reply::mark_texts(overridden, actor)),
            ("files_changed", JsonValue::Int(applied_paths.len() as i64)),
            ("applied_paths", JsonValue::Array(applied_paths)),
            (
                "promoted_tree_digest",
                JsonValue::str_val(&promoted_tree_digest),
            ),
            ("witness_seq", JsonValue::Int(commit.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas.cut_digest())),
        ]),
    ))
}

/// Discard a candidate fork branch and remove its isolated staging copy under `<profile>/forks/<branch>/`.
pub fn workspace_discard<'a>(
    profile: impl Into<WorkspaceProfile<'a>>,
    workspace_root: &Path,
    branch: &str,
    actor: &str,
) -> Result<JsonValue, WorkflowError> {
    validate_branch_name(branch)?;
    validate_agent_name(actor)?;
    let ws = WorkspaceJail::open(workspace_root)?;
    let profile = profile.into();
    let (jail, mut witness, _depot, _guard) = open_profile_stores(profile)?;
    ensure_disjoint_roots(&jail, &ws)?;
    let proj = projection_of(profile, witness.records())?;
    proj.require_initialized(&ws)?;

    let Some(br) = proj.branches.get(branch) else {
        return Err(WorkflowError::new(
            "BRANCH_NOT_FOUND",
            format!("fork branch `{branch}` does not exist"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    };
    if br.status == BranchStatus::Discarded {
        return Err(WorkflowError::new(
            "BRANCH_NOT_ACTIVE",
            format!("fork branch `{branch}` was already discarded"),
            JsonValue::obj(vec![("branch", JsonValue::str_val(branch))]),
        ));
    }
    drop(proj);

    let op_id =
        next_server_op_id(&format!("op-discard-{branch}-")).map_err(WorkflowError::from_plane)?;
    witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.discard")),
                ("branch", JsonValue::str_val(branch)),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;

    let fork_dir = fork_dir_in_profile(&jail, branch)?;
    if fork_dir.exists() {
        profile.touch(&fork_dir);
        durable::remove(&fork_dir).map_err(file_error)?;
    }

    let commit = witness
        .append(
            &op_id,
            actor,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.discard")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.discard")),
                        ("branch", JsonValue::str_val(branch)),
                    ]),
                ),
            ]),
        )
        .map_err(WorkflowError::from_plane)?;
    let atlas = view_after_change(profile, &jail, &witness)?;
    Ok(ok_envelope(
        "COOPERATIVE_GATE",
        JsonValue::obj(vec![
            ("branch", JsonValue::str_val(branch)),
            (
                "status",
                JsonValue::str_val(BranchStatus::Discarded.as_str()),
            ),
            ("witness_seq", JsonValue::Int(commit.seq as i64)),
            ("atlas_cut_digest", JsonValue::str_val(atlas.cut_digest())),
        ]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::settle_tests::profile;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;

    fn mkfifo(path: &Path) {
        let status = Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed for {}", path.display());
    }

    fn unblock_fifo_reader(fifo: &Path) {
        drop(OpenOptions::new().write(true).open(fifo));
    }

    /// A place that exists covers itself and all below it. One that does not exist yet has its
    /// directory and its names.
    #[test]
    fn fos_fz7l_a_place_covers_itself_and_what_is_below() {
        let place = |there: &[u64], missing: &[&str]| Place {
            there: there.iter().map(|ino| (1, *ino)).collect(),
            missing: missing.iter().map(ToString::to_string).collect(),
            more_links: false,
        };
        let dir = place(&[1, 2], &[]);
        for below in [
            place(&[1, 2], &[]),
            place(&[1, 2, 3], &[]),
            place(&[1, 2], &["new"]),
        ] {
            assert!(dir.covers(&below));
        }
        assert!(!dir.covers(&place(&[1, 3], &[])));
        assert!(!place(&[1, 2, 3], &[]).covers(&dir));

        let new = place(&[1, 2], &["new"]);
        assert!(new.covers(&place(&[1, 2], &["new", "a"])));
        for other in [
            place(&[1, 2], &["other"]),
            place(&[1], &["new"]),
            place(&[1, 2], &[]),
            place(&[1, 2, 3], &[]),
        ] {
            assert!(!new.covers(&other));
        }
    }

    fn run_with_timeout<T: Send + 'static>(
        what: &str,
        fifo: &Path,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            drop(tx.send(f()));
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(val) => {
                handle.join().unwrap();
                val
            }
            Err(e) => {
                unblock_fifo_reader(fifo);
                drop(handle.join());
                panic!("{what} stood still on FIFO for >2s ({e})");
            }
        }
    }

    fn init_ws(tag: &str, files: &[(&str, &str)]) -> (PathBuf, PathBuf) {
        let (root, _) = profile(tag);
        let ws = root.with_extension("ws");
        fs::create_dir(&ws).unwrap();
        let ws = fs::canonicalize(ws).unwrap();
        for (rel, body) in files {
            let p = ws.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, body).unwrap();
        }
        workspace_init(&root, &ws, 1000, 2, 1).unwrap();
        (root, ws)
    }

    /// Catches `fs::read` at `workflow.rs:3425` blocking on a FIFO and following
    /// symlinks during `workspace_undo`.
    #[test]
    fn fifo_and_symlink_refused_without_hanging_in_undo() {
        let (root, ws) = init_ws("wf-undo-fifo", &[("target.txt", "v1\n")]);
        workspace_lease_acquire(
            WorkspaceProfile::offline(&root),
            &ws,
            "alpha",
            "target.txt",
            "edit",
            Some(60_000),
        )
        .unwrap();
        workspace_edit(
            WorkspaceProfile::offline(&root),
            &ws,
            "alpha",
            "target.txt",
            b"v2\n",
            1,
            Some("k1"),
        )
        .unwrap();

        let target = ws.join("target.txt");
        fs::remove_file(&target).unwrap();
        mkfifo(&target);

        let root_c = root.clone();
        let ws_c = ws.clone();
        let res = run_with_timeout("workspace_undo", &target, move || {
            workspace_undo(&root_c, &ws_c, "alpha", None, None, false)
        });
        let err = res.expect_err("FIFO at undo target must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");

        // Replacing the target with a symlink to an outside file of matching content
        // must also be refused and never touch the outside file.
        fs::remove_file(&target).unwrap();
        let outside = root.with_extension("outside");
        fs::write(&outside, "v2\n").unwrap();
        symlink(&outside, &target).unwrap();
        let err = workspace_undo(&root, &ws, "alpha", None, None, false)
            .expect_err("symlink at undo target must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "v2\n");

        fs::remove_file(&outside).unwrap();
        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Catches `fs::read` in `plan_promotion` (`workflow.rs:5081, 5119, 5156`)
    /// hanging on a FIFO or following a symlink after `Reading::make`.
    #[test]
    fn fifo_and_symlink_refused_without_hanging_in_promote() {
        let (root, ws) = init_ws(
            "wf-promote-fifo",
            &[("keep.txt", "keep\n"), ("drop.txt", "gone\n")],
        );
        workspace_fork(&root, &ws, "b1", "alpha").unwrap();
        let fork_dir = fs::canonicalize(root.join("forks/b1")).unwrap();
        fs::remove_file(fork_dir.join("drop.txt")).unwrap();

        // Capture a two-turn `Reading` while `drop.txt` is still a regular file,
        // matching how `HostedServer` reads trees before taking `state.lock()`.
        let reading = Reading::make(vec![ws.clone(), fork_dir.clone()], 0, &|| Ok(()));

        // 1. FIFO at `ws/drop.txt` (hits branch-removal read at line 5081).
        let drop_path = ws.join("drop.txt");
        fs::remove_file(&drop_path).unwrap();
        mkfifo(&drop_path);

        let root_c = root.clone();
        let ws_c = ws.clone();
        let res = run_with_timeout("workspace_promote", &drop_path, move || {
            let touched = RefCell::new(Touched {
                external_writes: true,
                ..Touched::default()
            });
            let profile = WorkspaceProfile {
                files: Some(KnownFiles {
                    touched: &touched,
                    reading: Some(&reading),
                }),
                ..WorkspaceProfile::offline(&root_c)
            };
            workspace_promote(profile, &ws_c, "b1", "alpha", false, None)
        });
        let err = res.expect_err("FIFO at promote target must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");

        // 2. Symlink at `ws/drop.txt` pointing outside workspace must be refused
        // and leave the outside target intact.
        fs::remove_file(&drop_path).unwrap();
        let outside = root.with_extension("outside");
        fs::write(&outside, "gone\n").unwrap();
        symlink(&outside, &drop_path).unwrap();
        let touched = RefCell::new(Touched {
            external_writes: true,
            ..Touched::default()
        });
        fs::write(fork_dir.join("drop.txt"), "replaced\n").unwrap();
        let reading3 = Reading::make(vec![ws.clone(), fork_dir.clone()], 0, &|| Ok(()));
        let profile = WorkspaceProfile {
            files: Some(KnownFiles {
                touched: &touched,
                reading: Some(&reading3),
            }),
            ..WorkspaceProfile::offline(&root)
        };
        let err = workspace_promote(profile, &ws, "b1", "alpha", true, None)
            .expect_err("symlink at promote target must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "gone\n");

        // 3. FIFO at branch file `b_phys` (hits line 5119) after `Reading`.
        fs::remove_file(&drop_path).unwrap();
        fs::write(&drop_path, "gone\n").unwrap();
        let branch_file = fork_dir.join("drop.txt");
        fs::write(&branch_file, "branch-v2\n").unwrap();
        let reading4 = Reading::make(vec![ws.clone(), fork_dir.clone()], 0, &|| Ok(()));
        fs::remove_file(&branch_file).unwrap();
        mkfifo(&branch_file);

        let root_c = root.clone();
        let ws_c = ws.clone();
        let res = run_with_timeout("workspace_promote branch FIFO", &branch_file, move || {
            let touched = RefCell::new(Touched {
                external_writes: true,
                ..Touched::default()
            });
            let profile = WorkspaceProfile {
                files: Some(KnownFiles {
                    touched: &touched,
                    reading: Some(&reading4),
                }),
                ..WorkspaceProfile::offline(&root_c)
            };
            workspace_promote(profile, &ws_c, "b1", "alpha", false, None)
        });
        let err = res.expect_err("FIFO in branch must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");

        fs::remove_file(&outside).unwrap();
        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Catches `workspace_compare` silently replacing unreadable files with empty
    /// bytes via `unwrap_or_default()` (`workflow.rs:4761, 4778, 4779, 4801`) and
    /// hanging on a FIFO.
    #[test]
    fn compare_refuses_unreadable_and_fifo_instead_of_reporting_empty() {
        let (root, ws) = init_ws("wf-compare-fifo", &[("a.txt", "line1\nline2\nline3\n")]);
        workspace_fork(&root, &ws, "b1", "alpha").unwrap();
        let fork_dir = fs::canonicalize(root.join("forks/b1")).unwrap();
        fs::write(fork_dir.join("a.txt"), "line1\nchanged\n").unwrap();
        fs::write(fork_dir.join("added.txt"), "new1\nnew2\n").unwrap();

        let reading = Reading::make(vec![ws.clone(), fork_dir.clone()], 0, &|| Ok(()));

        // Remove `added.txt` after `Reading`: `unwrap_or_default()` used to report
        // `bytes=0, lines_added=0` as a bogus diff instead of failing with the path.
        fs::remove_file(fork_dir.join("added.txt")).unwrap();
        let touched = RefCell::new(Touched {
            external_writes: true,
            ..Touched::default()
        });
        let profile = WorkspaceProfile {
            files: Some(KnownFiles {
                touched: &touched,
                reading: Some(&reading),
            }),
            ..WorkspaceProfile::offline(&root)
        };
        let err = workspace_compare(profile, &ws, None)
            .expect_err("unreadable added file must fail instead of reporting 0 bytes/lines");
        assert!(
            err.to_envelope()
                .to_canonical_string()
                .contains("added.txt"),
            "error must name the file: {err:?}"
        );

        // Restore `added.txt` and replace `ws/a.txt` with a FIFO: compare must refuse
        // promptly instead of hanging.
        fs::write(fork_dir.join("added.txt"), "new1\nnew2\n").unwrap();
        let primary_a = ws.join("a.txt");
        fs::remove_file(&primary_a).unwrap();
        mkfifo(&primary_a);
        let root_c = root.clone();
        let ws_c = ws.clone();
        let res = run_with_timeout("workspace_compare", &primary_a, move || {
            let touched = RefCell::new(Touched {
                external_writes: true,
                ..Touched::default()
            });
            let profile = WorkspaceProfile {
                files: Some(KnownFiles {
                    touched: &touched,
                    reading: Some(&reading),
                }),
                ..WorkspaceProfile::offline(&root_c)
            };
            workspace_compare(profile, &ws_c, None)
        });
        let err = res.expect_err("FIFO in compare must be refused");
        assert_eq!(err.code, "WORKSPACE_ESCAPE_REFUSED", "{err:?}");
        assert!(
            err.to_envelope().to_canonical_string().contains("a.txt"),
            "error must name the file: {err:?}"
        );

        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Catches `read_file` (`workflow.rs:448`) hanging on a FIFO or following a
    /// symlink swapped in after `symlink_metadata`.
    #[test]
    fn read_file_skips_fifo_and_symlink_without_hanging() {
        let (root, _) = profile("wf-read-file");
        let secret = root.join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();
        let link = root.join("link.txt");
        symlink(&secret, &link).unwrap();
        let pipe = root.join("pipe");
        mkfifo(&pipe);

        assert_eq!(
            read_file(&link).unwrap(),
            None,
            "read_file must never follow a symlink"
        );
        let pipe_c = pipe.clone();
        let res = run_with_timeout("read_file", &pipe, move || read_file(&pipe_c));
        assert_eq!(
            res.unwrap(),
            None,
            "read_file must skip a FIFO without hanging"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    /// Mail 58929: `workspace.undo` must mark `data.restored[].path` as untrusted
    /// text with the edit author as origin, matching `workspace.promote` and
    /// `workspace.compare`.
    #[test]
    fn workspace_undo_marks_restored_paths_as_untrusted() {
        let (root, ws) = init_ws("wf-undo-untrusted", &[("src/from-alice.txt", "initial\n")]);
        workspace_lease_acquire(
            WorkspaceProfile::offline(&root),
            &ws,
            "alice",
            "src/from-alice.txt",
            "edit",
            Some(60_000),
        )
        .unwrap();
        workspace_edit(
            WorkspaceProfile::offline(&root),
            &ws,
            "alice",
            "src/from-alice.txt",
            b"hello\n",
            1,
            Some("undo-untrusted-1"),
        )
        .unwrap();

        let undone = workspace_undo(
            WorkspaceProfile::offline(&root),
            &ws,
            "bob",
            Some("alice"),
            None,
            true,
        )
        .unwrap();
        let restored = undone
            .get("data")
            .and_then(|d| d.get("restored"))
            .and_then(JsonValue::as_array)
            .expect("restored array");
        assert_eq!(restored.len(), 1);
        assert_eq!(
            restored[0].get("path"),
            Some(&reply::untrusted("src/from-alice.txt", "alice")),
            "workspace.undo data.restored[].path must carry the untrusted-text mark: {undone:?}"
        );

        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// If a target file turns protected or a disk step fails after preflight, `swarm_steps`
    /// and `live_swarm` still fail closed and release every temporary lease (`fos-cn2z0`).
    #[test]
    fn fos_cn2z0_swarm_steps_releases_lease_when_step_edit_fails() {
        use crate::witness::DiskStep::{Rename, View};
        use crate::witness::settle_tests::{all_failed, fail, fail_after};

        let (root, _) = profile("swarm-step-rel");
        let (ws, _) = profile("swarm-step-ws");
        fs::write(ws.join("seed.txt"), "seed\n").unwrap();
        workspace_init(&root, &ws, 100, 10, 5).unwrap();

        let run_dir = ws.join("swarm/sw-late");
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(
            run_dir.join("agent-2.txt"),
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n",
        )
        .unwrap();

        let files = swarm_files("sw-late", 2);
        let names = vec!["sw-late-agent-1".to_string(), "sw-late-agent-2".to_string()];
        let mut writer = WorkspaceWriter::new(WorkspaceProfile::offline(&root), &ws);
        let err = swarm_steps(&mut writer, "ann", "sw-late", &names, &files, 10, 0)
            .expect_err("protected agent-2 file must refuse edit");
        assert_eq!(err.code, "EXFIL_REFUSED");
        let records = writer.stores().unwrap().1.records().to_vec();
        drop(writer);
        let proj = WorkspaceProjection::replay(&records).unwrap();
        assert_eq!(
            proj.active_leases.live(now_ms()).count(),
            0,
            "failing swarm step must release the lease it took"
        );

        // If the contention check on `shared.txt` fails with a non-conflict error after
        // `agents[0]` acquired the lease (carve x2 + acquire #1 = 3 View saves; fail the 4th
        // View save on LeaseConflict), `swarm_steps` must release `agents[0]`'s lease and
        // return `INVARIANT_VIOLATION` (works identically for root and non-root).
        let inv_names = vec!["sw-inv-agent-1".to_string(), "sw-inv-agent-2".to_string()];
        let inv_files = swarm_files("sw-inv", 2);
        let mut w_inv = WorkspaceWriter::new(WorkspaceProfile::offline(&root), &ws);
        fail_after(3, &[View]);
        let inv_err = swarm_steps(&mut w_inv, "ann", "sw-inv", &inv_names, &inv_files, 10, 0)
            .expect_err("non-conflict error during contention check must trip invariant guard");
        let inv_hit = all_failed();
        fail(&[]);
        assert!(inv_hit, "expected injected View failure on LeaseConflict");
        assert_eq!(inv_err.code, "INVARIANT_VIOLATION");
        let inv_recs = w_inv.stores().unwrap().1.records().to_vec();
        drop(w_inv);
        assert!(
            inv_recs
                .iter()
                .any(|r| r.kind == WitnessKind::LeaseAcquire && r.principal == "sw-inv-agent-1"),
            "agent-1 must have acquired the lease before the invariant failure"
        );
        assert_eq!(
            WorkspaceProjection::replay(&inv_recs)
                .unwrap()
                .active_leases
                .live(now_ms())
                .count(),
            0,
            "invariant failure after lease acquisition must release agent-1's lease"
        );

        // End-to-end `live_swarm` failing inside `swarm_steps` after preflight and `OpIntent`
        // (carve x2 + acquire + conflict = 4 atlas.view renames; fail the 5th Rename on the
        // workspace file replacement in `edit_in_scoped`) must return `OUTCOME_UNKNOWN` and
        // leave zero live leases for every user, including root.
        let fail_args = JsonValue::obj(vec![
            ("run_id", JsonValue::str_val("sw-fail")),
            ("agents", JsonValue::Int(2)),
            ("per_agent_budget", JsonValue::Int(10)),
        ]);
        fail_after(4, &[Rename]);
        let live_err = live_swarm(
            WorkspaceProfile::offline(&root),
            &ws,
            "ann",
            &fail_args,
            false,
        )
        .expect_err("rename failure inside swarm_steps must fail after OpIntent");
        let live_hit = all_failed();
        fail(&[]);
        assert!(
            live_hit,
            "expected injected Rename failure during shared.txt edit"
        );
        assert_eq!(live_err.code, "OUTCOME_UNKNOWN");
        let jail = ProfileJail::open_existing(&root).unwrap();
        let after_fail = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        assert!(
            after_fail
                .iter()
                .any(|r| r.kind == WitnessKind::LeaseAcquire && r.principal == "sw-fail-agent-1"),
            "live_swarm must have entered swarm_steps and acquired agent-1's lease"
        );
        assert_eq!(
            WorkspaceProjection::replay(&after_fail)
                .unwrap()
                .active_leases
                .live(now_ms())
                .count(),
            0,
            "live_swarm failure inside swarm_steps must leave zero live leases"
        );

        // Positive control: a clean swarm run finishes with all leases released.
        let ok_args = JsonValue::obj(vec![
            ("run_id", JsonValue::str_val("sw-clean")),
            ("agents", JsonValue::Int(2)),
            ("per_agent_budget", JsonValue::Int(10)),
        ]);
        live_swarm(
            WorkspaceProfile::offline(&root),
            &ws,
            "ann",
            &ok_args,
            false,
        )
        .unwrap();
        let after = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        assert_eq!(
            WorkspaceProjection::replay(&after)
                .unwrap()
                .active_leases
                .live(now_ms())
                .count(),
            0
        );

        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
