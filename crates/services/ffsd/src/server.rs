//! Live multi-process Unix-socket ext4 filesystem server & client (`STO.05`, `fos-7tr81`).
//!
//! Serves a real Linux-interoperable ext4 image over a local Unix domain socket, using bounded
//! newline-delimited JSON frames. An image with a journal is served by FrankenFS
//! ([`FfsCoreVolume`]), one without by the local [`Ext4Volume`]. With:
//! - fail-closed `fsck_validate()` before binding the socket (refuses corrupt images),
//! - per-client `MountActivation` request/byte accounting and cancellation isolation (`FOS-INV-50`),
//! - strict `mount_gen` fencing (stale mount generations fail closed with zero mutation),
//! - per-mount-generation `op_id` idempotency deduplication (`FOS-INV-50`), and
//! - durable `Ext4Volume::sync()` (`File::sync_all()`) before acknowledging any mutation (`FOS-INV-16`).
#![forbid(unsafe_code)]

use crate::change_notify::{ChangeEvent, ChangeKind};
use crate::device::FfsdError;
use crate::ext4_fs::{Ext4DirEntry, Ext4FsckReport, Ext4Stat, Ext4Volume};
use crate::ffs_core_volume::{FfsCoreVolume, has_journal};
use crate::recovery_binding::{
    BackendEngine, BlockTraceRecorder, EmbeddingKind, PersistenceProfile,
};
use depotd::blake3_hex;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

static NEXT_SOCKET_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum byte length of a Unix-domain socket pathname (excluding the trailing NUL).
///
/// Source: published `unix(7)` manual page (`sockaddr_un.sun_path` is 108 bytes including
/// the terminating NUL on Linux, leaving 107 path bytes) and BSD/macOS `unix(4)`
/// (`sockaddr_un.sun_path` is 104 bytes including the terminating NUL, leaving 103 path bytes).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 107;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 103;

/// Check before any filesystem effect, `bind`, or `connect` that a Unix-domain socket
/// path fits within this operating system's `sockaddr_un.sun_path` limit.
pub fn check_unix_socket_path(path: &Path) -> Result<(), FfsdError> {
    let len = path.as_os_str().as_bytes().len();
    if len > UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(FfsdError::SocketPathTooLong {
            path: path.display().to_string(),
            len,
            limit: UNIX_SOCKET_PATH_MAX_BYTES,
        });
    }
    Ok(())
}

fn socket_stage_parent(sock_path: &Path) -> &Path {
    sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Check before opening the image or creating any staging directory that both
/// `sock_path` and its minimal private staging socket (`<parent>/.f0/s`) fit
/// within this operating system's `sockaddr_un.sun_path` limit.
pub fn check_serve_unix_socket_path(sock_path: &Path) -> Result<(), FfsdError> {
    check_unix_socket_path(sock_path)?;
    check_unix_socket_path(&socket_stage_parent(sock_path).join(".f0").join("s"))
}

/// Hard upper bound on any single request or response JSON frame (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on caller-chosen `client_id` / `target_client` strings so mutating replies stay small.
pub const MAX_CLIENT_ID_BYTES: usize = 256;
/// Upper bound on caller-chosen `op_id` strings. A client may put its whole `client_id` in
/// front of its own counter, as `fos` does, so there has to be room behind the longest name.
pub const MAX_OP_ID_BYTES: usize = 512;
/// Upper bound on caller-chosen filesystem paths (`path` / `dst`).
pub const MAX_PATH_BYTES: usize = 4096;
/// Upper bound on caller-chosen lease `reason` strings so `lease_acquire`/`lease_list` stay small.
pub const MAX_REASON_BYTES: usize = 4096;
/// Maximum bounded event queue capacity per registered socket watch (`STO.07`).
pub const MAX_WATCH_CAPACITY: usize = 4096;
/// Default bounded event queue capacity when omitted in `watch_register`.
pub const DEFAULT_WATCH_CAPACITY: usize = 64;
/// Maximum simultaneous watches owned by a single client activation (`FOS-INV-50`).
pub const MAX_WATCHES_PER_CLIENT: usize = 64;
/// Maximum simultaneous watches across all clients on one daemon instance.
pub const MAX_TOTAL_WATCHES: usize = 2048;
/// Maximum simultaneous exclusive path leases owned by a single client activation (`STO.14`).
pub const MAX_LEASES_PER_CLIENT: usize = 64;
/// Maximum simultaneous exclusive path leases across all clients on one daemon instance.
pub const MAX_TOTAL_LEASES: usize = 2048;
/// Maximum tracked distinct client activations per daemon instance.
pub const MAX_ACTIVATIONS: usize = 4096;
/// Maximum retained idempotency dedup entries per client activation (`FOS-INV-50`).
pub const MAX_APPLIED_OPS: usize = 4096;
/// Global hard upper bound on retained idempotency dedup entries across all clients.
pub const MAX_TOTAL_APPLIED_OPS: usize = MAX_APPLIED_OPS * 16;
/// Hard upper bound on JSON object fields accepted by `parse_flat_json_object`.
pub const MAX_JSON_OBJECT_FIELDS: usize = 64;
/// Default maximum number of concurrent client connections served simultaneously.
pub const DEFAULT_MAX_CONCURRENT_CLIENTS: usize = 16;
/// Hard upper bound on configured concurrent client connections.
pub const MAX_CONCURRENT_CLIENTS_LIMIT: usize = 256;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(25);
const SHUTDOWN_REPLY_GRACE: Duration = Duration::from_millis(250);
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_millis(50);
const REFUSAL_IDLE_TIMEOUT: Duration = Duration::from_millis(100);
const REFUSAL_TOTAL_TIMEOUT: Duration = Duration::from_millis(1000);
const REFUSAL_POLL_INTERVAL: Duration = Duration::from_millis(2);
const REFUSAL_QUEUE_CAPACITY: usize = 512;
const REFUSAL_MAX_ACTIVE: usize = 512;
const REFUSAL_CHUNKS_PER_PASS: usize = 4;
/// Stream read chunk size for `ffsd` Unix-socket IPC framing (not a CPU page size).
const SOCKET_READ_CHUNK_BYTES: usize = 4096;
/// Drain chunk size for lingering close of refused connections.
const REFUSAL_DRAIN_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientActivation {
    pub client_id: String,
    pub requests: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub cancelled: bool,
}

#[derive(Clone, Debug)]
struct SocketWatch {
    watch_id: u64,
    client_id: String,
    prefix: String,
    recursive: bool,
    capacity: usize,
    queue: VecDeque<ChangeEvent>,
    overflowed_from_seq: Option<u64>,
    dropped_count: u64,
}

impl SocketWatch {
    fn matches_path(&self, path: &str) -> bool {
        if self.prefix.is_empty() || self.prefix == "/" {
            return if self.recursive {
                true
            } else {
                let rel = path.trim_start_matches('/');
                !rel.is_empty() && !rel.contains('/')
            };
        }
        let p = self.prefix.trim_end_matches('/');
        if path == p {
            return true;
        }
        if let Some(rest) = path.strip_prefix(p).and_then(|s| s.strip_prefix('/')) {
            if self.recursive {
                true
            } else {
                !rest.contains('/')
            }
        } else {
            false
        }
    }

    fn matches_event(&self, ev: &ChangeEvent) -> bool {
        match &ev.kind {
            ChangeKind::Created { path }
            | ChangeKind::Modified { path, .. }
            | ChangeKind::AttrChanged { path, .. }
            | ChangeKind::Removed { path }
            | ChangeKind::ServerChanged { path, .. } => self.matches_path(path),
            ChangeKind::Renamed { old_path, new_path } => {
                self.matches_path(old_path)
                    || self.matches_path(new_path)
                    || is_strict_ancestor(old_path, &self.prefix)
                    || is_strict_ancestor(new_path, &self.prefix)
            }
        }
    }

    fn enqueue(&mut self, ev: ChangeEvent) {
        if self.overflowed_from_seq.is_some() {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }
        if self.queue.len() >= self.capacity {
            let from_seq = self.queue.front().map_or(ev.seq, |oldest| oldest.seq);
            let cleared = self.queue.len() as u64;
            self.queue.clear();
            self.overflowed_from_seq = Some(from_seq);
            self.dropped_count = self.dropped_count.saturating_add(cleared + 1);
            return;
        }
        self.queue.push_back(ev);
    }
}

fn is_known_op(op: &str) -> bool {
    matches!(
        op,
        "ping"
            | "mkdir"
            | "write"
            | "append"
            | "cat"
            | "ls"
            | "stat"
            | "rm"
            | "rmdir"
            | "mv"
            | "fsync"
            | "check"
            | "trace_summary"
            | "watch_register"
            | "watch_poll"
            | "watch_close"
            | "lease_acquire"
            | "lease_release"
            | "lease_list"
            | "cancel_client"
            | "activations"
            | "shutdown"
    )
}

fn canonicalize_watch_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || !raw.starts_with('/') || raw.contains('\0') {
        return Err("watch path must be an absolute path without NUL bytes".into());
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!("watch path must not contain `.` or `..`: `{raw}`"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn normalize_event_path(raw: &str) -> String {
    // Match `ext4_fs::split_path` normalization identically so `..` or `.`
    // segments in a mutation path cannot evade a canonical watch prefix.
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn ancestor_paths(norm: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        out.push(cur.clone());
    }
    out
}

fn encode_change_event_json(ev: &ChangeEvent) -> String {
    match &ev.kind {
        ChangeKind::Created { path } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"created\",\"path\":\"{}\"}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(path)
        ),
        ChangeKind::Modified {
            path,
            content_digest,
        } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"modified\",\"path\":\"{}\",\"content_digest\":\"{}\"}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(path),
            json_escape(content_digest)
        ),
        ChangeKind::AttrChanged { path, mode } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"attr_changed\",\"path\":\"{}\",\"mode\":{}}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(path),
            mode
        ),
        ChangeKind::Removed { path } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"removed\",\"path\":\"{}\"}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(path)
        ),
        ChangeKind::Renamed { old_path, new_path } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"renamed\",\"old_path\":\"{}\",\"new_path\":\"{}\"}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(old_path),
            json_escape(new_path)
        ),
        ChangeKind::ServerChanged { path, reason } => format!(
            "{{\"seq\":{},\"mount_gen\":{},\"inode\":{},\"kind\":\"server_changed\",\"path\":\"{}\",\"reason\":\"{}\"}}",
            ev.seq,
            ev.mount_generation,
            ev.inode,
            json_escape(path),
            json_escape(reason)
        ),
    }
}

#[derive(Clone, Debug)]
struct SocketLease {
    lease_id: u64,
    token: String,
    client_id: String,
    prefix: String,
    reason: String,
}

fn is_strict_ancestor(parent: &str, child: &str) -> bool {
    if parent == "/" {
        return child != "/";
    }
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn paths_overlap(a: &str, b: &str) -> bool {
    a == b || is_strict_ancestor(a, b) || is_strict_ancestor(b, a)
}

fn is_scoped_client(client_id: &str) -> bool {
    client_id.contains(':')
}

fn is_child_scope(parent: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with(':'))
}

#[derive(Clone, Debug, Default)]
pub struct SocketRequest {
    pub op: String,
    pub client_id: String,
    pub mount_gen: Option<u64>,
    pub op_id: Option<String>,
    pub path: Option<String>,
    pub dst: Option<String>,
    pub parents: bool,
    pub data_hex: Option<String>,
    pub target_client: Option<String>,
    pub recursive: bool,
    pub capacity: Option<u64>,
    pub watch_id: Option<u64>,
    pub max_events: Option<u64>,
    pub lease_id: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
struct AppliedOp {
    fingerprint: String,
    response: String,
    lease_id: Option<u64>,
}

/// Configuration options for `Ext4SocketServer` and `ffsd serve` (`fos-0268x` / `fos-vptb5`).
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub mount_gen: u64,
    pub trace_path: Option<PathBuf>,
    pub persistence_profile: PersistenceProfile,
    pub device_id: Option<String>,
    pub source_revision: String,
    pub transport: String,
    pub include_block_hex: bool,
    pub max_concurrent_clients: usize,
}

impl ServeOptions {
    pub fn default_for_mount(mount_gen: u64) -> Self {
        Self {
            mount_gen,
            trace_path: None,
            persistence_profile: PersistenceProfile::HonestSyncAll,
            device_id: None,
            source_revision: option_env!("FOS_SOURCE_REVISION")
                .unwrap_or("workspace-untagged")
                .to_owned(),
            transport: "unix-socket".to_owned(),
            include_block_hex: true,
            max_concurrent_clients: DEFAULT_MAX_CONCURRENT_CLIENTS,
        }
    }
}

/// What the socket server needs of a filesystem. Paths are absolute. A mutation that returns `Ok`
/// is durable.
pub trait ServedVolume {
    fn engine(&self) -> BackendEngine;
    fn block_count(&self) -> u32;
    fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError>;
    /// Sorted by name, without `.` and `..`.
    fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError>;
    fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError>;
    fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError>;
    /// Create a file, or replace its content whole.
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError>;
    fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, FfsdError>;
    fn unlink(&mut self, path: &str) -> Result<(), FfsdError>;
    fn rmdir(&mut self, path: &str) -> Result<(), FfsdError>;
    fn rename(&mut self, src: &str, dst: &str) -> Result<(), FfsdError>;
    fn sync(&mut self) -> Result<(), FfsdError>;
    fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError>;

    /// Whose request the next block writes belong to, for a volume that records them.
    fn set_active_op(&mut self, _op: String, _client: String, _name: String, _mount_gen: u64) {}
    fn clear_active_op(&mut self) {}
    fn trace_recorder(&self) -> Option<&BlockTraceRecorder> {
        None
    }
}

impl ServedVolume for Ext4Volume {
    fn engine(&self) -> BackendEngine {
        BackendEngine::ServedExt4Fs
    }
    fn block_count(&self) -> u32 {
        Ext4Volume::block_count(self)
    }
    fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError> {
        Ext4Volume::stat(self, path)
    }
    fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError> {
        Ext4Volume::list_dir(self, path)
    }
    fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError> {
        Ext4Volume::read_file(self, path)
    }
    fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError> {
        Ext4Volume::mkdir(self, path)
    }
    fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError> {
        Ext4Volume::mkdir_p(self, path)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
        Ext4Volume::write_file(self, path, data)
    }
    fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, FfsdError> {
        Ext4Volume::append_file(self, path, suffix)
    }
    fn unlink(&mut self, path: &str) -> Result<(), FfsdError> {
        Ext4Volume::unlink(self, path)
    }
    fn rmdir(&mut self, path: &str) -> Result<(), FfsdError> {
        Ext4Volume::rmdir(self, path)
    }
    fn rename(&mut self, src: &str, dst: &str) -> Result<(), FfsdError> {
        Ext4Volume::rename(self, src, dst)
    }
    fn sync(&mut self) -> Result<(), FfsdError> {
        Ext4Volume::sync(self)
    }
    fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError> {
        Ext4Volume::fsck_validate(self)
    }
    fn set_active_op(&mut self, op: String, client: String, name: String, mount_gen: u64) {
        Ext4Volume::set_active_op(self, op, client, name, mount_gen);
    }
    fn clear_active_op(&mut self) {
        Ext4Volume::clear_active_op(self);
    }
    fn trace_recorder(&self) -> Option<&BlockTraceRecorder> {
        Ext4Volume::trace_recorder(self)
    }
}

/// Stateful in-process handler for the live `ffsd serve` daemon.
pub struct Ext4SocketServer<V: ServedVolume = Ext4Volume> {
    vol: V,
    mount_gen: u64,
    durable_seq: u64,
    change_seq: u64,
    next_watch_id: u64,
    next_lease_id: u64,
    activations: BTreeMap<String, ClientActivation>,
    cancelled_scopes: std::collections::BTreeSet<String>,
    applied_ops: BTreeMap<String, AppliedOp>,
    applied_ops_order_by_client: BTreeMap<String, VecDeque<String>>,
    watches: BTreeMap<u64, SocketWatch>,
    leases: BTreeMap<u64, SocketLease>,
    shutdown_requested: bool,
}

impl Ext4SocketServer {
    /// Open and validate an existing standard ext4 image before serving any request.
    pub fn open(image_path: &Path, mount_gen: u64) -> Result<Self, FfsdError> {
        Self::open_with_options(image_path, ServeOptions::default_for_mount(mount_gen))
    }

    /// Open and validate an existing standard ext4 image with explicit block-boundary trace
    /// observation and persistence profile options (`fos-0268x` / `fos-vptb5`).
    pub fn open_with_options(image_path: &Path, opts: ServeOptions) -> Result<Self, FfsdError> {
        if opts.mount_gen == 0 {
            return Err(FfsdError::StaleMountGeneration {
                expected: 1,
                observed: 0,
            });
        }
        let mut vol = Ext4Volume::open_file_for_write(image_path)?;
        let device_id = opts.device_id.unwrap_or_else(|| {
            let canon = fs::canonicalize(image_path).unwrap_or_else(|_| image_path.to_path_buf());
            format!("hosted-file:{}", canon.display())
        });
        vol.attach_observer(
            opts.source_revision,
            opts.transport,
            EmbeddingKind::Hosted,
            opts.persistence_profile,
            device_id,
            opts.mount_gen,
            opts.trace_path,
            opts.include_block_hex,
        )?;
        Ok(Self::over(vol, opts.mount_gen))
    }
}

impl<V: ServedVolume> Ext4SocketServer<V> {
    /// Check an open volume before it serves any request.
    pub fn serving(vol: V, mount_gen: u64) -> Result<Self, FfsdError> {
        if mount_gen == 0 {
            return Err(FfsdError::StaleMountGeneration {
                expected: 1,
                observed: 0,
            });
        }
        if !vol.fsck_validate()?.valid {
            return Err(FfsdError::OracleViolation(
                "the volume did not pass its check".into(),
            ));
        }
        Ok(Self::over(vol, mount_gen))
    }

    fn over(vol: V, mount_gen: u64) -> Self {
        Self {
            vol,
            mount_gen,
            durable_seq: 0,
            change_seq: 0,
            next_watch_id: 1,
            next_lease_id: 1,
            activations: BTreeMap::new(),
            cancelled_scopes: std::collections::BTreeSet::new(),
            applied_ops: BTreeMap::new(),
            applied_ops_order_by_client: BTreeMap::new(),
            watches: BTreeMap::new(),
            leases: BTreeMap::new(),
            shutdown_requested: false,
        }
    }

    fn check_lease_fence(&self, caller: &str, target_norm: &str) -> Option<String> {
        for lease in self.leases.values() {
            if lease.client_id != caller && paths_overlap(&lease.prefix, target_norm) {
                // Redact foreign holder identity (`FOS-INV-38`: zero foreign principal text).
                return Some(error_json(
                    "LEASE_CONFLICT",
                    &format!(
                        "path `{target_norm}` fenced by active lease {} ({}) on `{}`",
                        lease.lease_id, lease.token, lease.prefix
                    ),
                    self.mount_gen,
                    self.durable_seq,
                ));
            }
        }
        None
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    fn publish_change(&mut self, inode: u64, kind: ChangeKind) -> u64 {
        self.change_seq += 1;
        let ev = ChangeEvent {
            seq: self.change_seq,
            mount_generation: self.mount_gen,
            inode,
            kind,
        };
        for watch in self.watches.values_mut() {
            if watch.matches_event(&ev) {
                watch.enqueue(ev.clone());
            }
        }
        self.change_seq
    }

    pub fn active_watch_count(&self) -> usize {
        self.watches.len()
    }

    pub fn mount_gen(&self) -> u64 {
        self.mount_gen
    }

    pub fn durable_seq(&self) -> u64 {
        self.durable_seq
    }

    pub fn volume(&self) -> &V {
        &self.vol
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    fn volume_error_json(&self, err: &FfsdError) -> String {
        match err {
            FfsdError::Stopped(msg) => {
                error_json("OUTCOME_UNKNOWN", msg, self.mount_gen, self.durable_seq)
            }
            FfsdError::NotFound(msg) => {
                error_json("NOT_FOUND", msg, self.mount_gen, self.durable_seq)
            }
            other => error_json(
                "FS_ERROR",
                &other.to_string(),
                self.mount_gen,
                self.durable_seq,
            ),
        }
    }

    /// Dispatch one framed JSON request, returning one serialized JSON response line.
    pub fn handle_line(&mut self, line: &str) -> String {
        let req = match parse_request_json(line) {
            Ok(r) => r,
            Err(msg) => return error_json("BAD_REQUEST", &msg, self.mount_gen, self.durable_seq),
        };
        self.handle_request(req)
    }

    pub fn handle_request(&mut self, req: SocketRequest) -> String {
        if req.client_id.trim().is_empty() {
            return error_json(
                "BAD_REQUEST",
                "client_id must be non-empty",
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req.client_id.len() > MAX_CLIENT_ID_BYTES {
            return error_json(
                "BAD_REQUEST",
                &format!("client_id exceeds {MAX_CLIENT_ID_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req
            .op_id
            .as_deref()
            .is_some_and(|s| s.len() > MAX_OP_ID_BYTES)
        {
            return error_json(
                "BAD_REQUEST",
                &format!("op_id exceeds {MAX_OP_ID_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req
            .target_client
            .as_deref()
            .is_some_and(|s| s.len() > MAX_CLIENT_ID_BYTES)
        {
            return error_json(
                "BAD_REQUEST",
                &format!("target_client exceeds {MAX_CLIENT_ID_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req
            .path
            .as_deref()
            .is_some_and(|s| s.len() > MAX_PATH_BYTES)
        {
            return error_json(
                "BAD_REQUEST",
                &format!("path exceeds {MAX_PATH_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req.dst.as_deref().is_some_and(|s| s.len() > MAX_PATH_BYTES) {
            return error_json(
                "BAD_REQUEST",
                &format!("dst exceeds {MAX_PATH_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }
        if req
            .reason
            .as_deref()
            .is_some_and(|s| s.len() > MAX_REASON_BYTES)
        {
            return error_json(
                "BAD_REQUEST",
                &format!("reason exceeds {MAX_REASON_BYTES}-byte limit"),
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Enforce mount-generation fencing before touching state (`FOS-INV-50`).
        if let Some(got_gen) = req.mount_gen
            && got_gen != self.mount_gen
        {
            return error_json(
                "STALE_MOUNT_GEN",
                &format!(
                    "stale mount generation: server={} client={got_gen}",
                    self.mount_gen
                ),
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Check caller activation cancellation (`FOS-INV-50`): cancelled clients — AND any
        // child scope derived from a cancelled parent scope — cannot execute any op.
        let is_cancelled = self.cancelled_scopes.contains(&req.client_id)
            || self
                .cancelled_scopes
                .iter()
                .any(|cid| is_child_scope(cid, &req.client_id))
            || self
                .activations
                .get(&req.client_id)
                .is_some_and(|a| a.cancelled)
            || self
                .activations
                .iter()
                .any(|(cid, a)| a.cancelled && is_child_scope(cid, &req.client_id));
        if is_cancelled {
            return error_json(
                "ACTIVATION_CANCELLED",
                &format!("client activation `{}` is cancelled", req.client_id),
                self.mount_gen,
                self.durable_seq,
            );
        }

        if !is_known_op(&req.op) {
            return error_json(
                "UNKNOWN_OP",
                &format!("unknown ffsd socket operation `{}`", req.op),
                self.mount_gen,
                self.durable_seq,
            );
        }

        if !self.activations.contains_key(&req.client_id)
            && self.activations.len() >= MAX_ACTIVATIONS
        {
            return error_json(
                "ACTIVATION_LIMIT_EXCEEDED",
                &format!("server reached maximum of {MAX_ACTIVATIONS} tracked activations"),
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Ensure activation row exists and bump request counter.
        let act = self
            .activations
            .entry(req.client_id.clone())
            .or_insert_with(|| ClientActivation {
                client_id: req.client_id.clone(),
                ..ClientActivation::default()
            });
        act.requests += 1;

        let is_mutating = matches!(
            req.op.as_str(),
            "mkdir" | "write" | "append" | "rm" | "rmdir" | "mv" | "lease_acquire"
        );
        let dedup_op_id = if is_mutating {
            req.op_id.as_deref().filter(|s| !s.is_empty())
        } else {
            None
        };
        let req_fp = dedup_op_id.map(|_| request_fingerprint(&req));
        if let (Some(op_id), Some(fp)) = (dedup_op_id, req_fp.as_deref()) {
            let dedup_key = format!("{}:{}:{op_id}", req.client_id.len(), req.client_id);
            if let Some(saved) = self.applied_ops.get(&dedup_key) {
                if saved.fingerprint == fp {
                    let replayed = mark_replayed(&saved.response);
                    if let Some(lid) = saved.lease_id {
                        let still_live = self
                            .leases
                            .get(&lid)
                            .is_some_and(|l| l.client_id == req.client_id);
                        return mark_lease_liveness(&replayed, still_live);
                    }
                    return replayed;
                }
                return error_json(
                    "IDEMPOTENCY_CONFLICT",
                    &format!("op_id `{op_id}` already used for a different mutation"),
                    self.mount_gen,
                    self.durable_seq,
                );
            }
            let client_would_evict = self
                .applied_ops_order_by_client
                .get(&req.client_id)
                .is_some_and(|q| q.len() >= MAX_APPLIED_OPS);
            if !client_would_evict && self.applied_ops.len() >= MAX_TOTAL_APPLIED_OPS {
                return error_json(
                    "IDEMPOTENCY_LIMIT_EXCEEDED",
                    &format!(
                        "server reached maximum of {MAX_TOTAL_APPLIED_OPS} tracked idempotency receipts"
                    ),
                    self.mount_gen,
                    self.durable_seq,
                );
            }
        }

        let active_op_id = req
            .op_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("auto-g{}-s{}", self.mount_gen, self.durable_seq + 1));
        self.vol.set_active_op(
            active_op_id,
            req.client_id.clone(),
            req.op.clone(),
            self.mount_gen,
        );

        let response = self.dispatch_op(&req);

        self.vol.clear_active_op();

        if response.starts_with("{\"ok\":true,")
            && let (Some(op_id), Some(fp)) = (dedup_op_id, req_fp)
        {
            let dedup_key = format!("{}:{}:{op_id}", req.client_id.len(), req.client_id);
            let lease_id = if req.op == "lease_acquire" {
                parse_flat_json_object(&response)
                    .ok()
                    .and_then(|m| match m.get("lease_id") {
                        Some(FlatVal::U64(id)) => Some(*id),
                        _ => None,
                    })
            } else {
                None
            };
            if !self.applied_ops.contains_key(&dedup_key) {
                let client_queue = self
                    .applied_ops_order_by_client
                    .entry(req.client_id.clone())
                    .or_default();
                while client_queue.len() >= MAX_APPLIED_OPS {
                    if let Some(oldest) = client_queue.pop_front() {
                        self.applied_ops.remove(&oldest);
                    } else {
                        break;
                    }
                }
                client_queue.push_back(dedup_key.clone());
            }
            self.applied_ops.insert(
                dedup_key,
                AppliedOp {
                    fingerprint: fp,
                    response: response.clone(),
                    lease_id,
                },
            );
        }
        response
    }

    fn dispatch_op(&mut self, req: &SocketRequest) -> String {
        match req.op.as_str() {
            "ping" => format!(
                "{{\"ok\":true,\"op\":\"ping\",\"mount_gen\":{},\"durable_seq\":{},\"blocks\":{}}}",
                self.mount_gen,
                self.durable_seq,
                self.vol.block_count()
            ),
            "mkdir" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let norm = normalize_event_path(path);
                if let Some(err) = self.check_lease_fence(&req.client_id, &norm) {
                    return err;
                }
                let missing_dirs: Vec<String> = if req.parents {
                    ancestor_paths(&norm)
                        .into_iter()
                        .filter(|p| self.vol.stat(p).is_err())
                        .collect()
                } else if self.vol.stat(&norm).is_err() {
                    vec![norm.clone()]
                } else {
                    Vec::new()
                };
                for dir in &missing_dirs {
                    if let Some(err) = self.check_lease_fence(&req.client_id, dir) {
                        return err;
                    }
                }
                let res = if req.parents {
                    self.vol.mkdir_p(path)
                } else {
                    self.vol.mkdir(path)
                };
                match res {
                    Ok(ino) => {
                        self.durable_seq += 1;
                        for created_path in missing_dirs {
                            let dir_ino = self
                                .vol
                                .stat(&created_path)
                                .map(|s| u64::from(s.ino))
                                .unwrap_or_else(|_| u64::from(ino));
                            self.publish_change(
                                dir_ino,
                                ChangeKind::Created { path: created_path },
                            );
                        }
                        format!(
                            "{{\"ok\":true,\"op\":\"mkdir\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq, ino
                        )
                    }
                    Err(e) => {
                        if req.parents && !matches!(e, FfsdError::Stopped(_)) {
                            let mut created_before_err: Vec<(String, u64)> = Vec::new();
                            for created_path in missing_dirs {
                                if let Ok(st) = self.vol.stat(&created_path) {
                                    created_before_err.push((created_path, u64::from(st.ino)));
                                }
                            }
                            if !created_before_err.is_empty() {
                                self.durable_seq += 1;
                                for (created_path, dir_ino) in created_before_err {
                                    self.publish_change(
                                        dir_ino,
                                        ChangeKind::Created { path: created_path },
                                    );
                                }
                            }
                        }
                        self.volume_error_json(&e)
                    }
                }
            }
            "write" | "append" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let data = match req.data_hex.as_deref() {
                    Some(h) => match decode_hex(h) {
                        Ok(b) => b,
                        Err(msg) => {
                            return error_json(
                                "BAD_REQUEST",
                                &msg,
                                self.mount_gen,
                                self.durable_seq,
                            );
                        }
                    },
                    None => Vec::new(),
                };
                let norm = normalize_event_path(path);
                if let Some(err) = self.check_lease_fence(&req.client_id, &norm) {
                    return err;
                }
                let existed = self.vol.stat(path).is_ok();
                let res = if req.op == "append" {
                    self.vol.append_file(path, &data)
                } else {
                    self.vol.write_file(path, &data)
                };
                match res {
                    Ok(ino) => {
                        self.durable_seq += 1;
                        if let Some(a) = self.activations.get_mut(&req.client_id) {
                            a.bytes_written += data.len() as u64;
                        }
                        let kind = if !existed {
                            ChangeKind::Created { path: norm }
                        } else {
                            let digest = if req.op == "append" {
                                self.vol
                                    .read_file(path)
                                    .map(|full| blake3_hex(&full))
                                    .unwrap_or_else(|_| blake3_hex(&data))
                            } else {
                                blake3_hex(&data)
                            };
                            ChangeKind::Modified {
                                path: norm,
                                content_digest: digest,
                            }
                        };
                        self.publish_change(u64::from(ino), kind);
                        format!(
                            "{{\"ok\":true,\"op\":\"{}\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"bytes\":{},\"replayed\":false}}",
                            req.op,
                            self.mount_gen,
                            self.durable_seq,
                            ino,
                            data.len()
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "cat" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                const MAX_CAT_RAW_BYTES: u64 = ((MAX_FRAME_BYTES - 256) / 2) as u64;
                if let Ok(st) = self.vol.stat(path)
                    && st.size > MAX_CAT_RAW_BYTES
                {
                    return error_json(
                        "FRAME_TOO_LARGE",
                        &format!(
                            "file `{path}` ({} bytes) exceeds 16 MiB hex response frame limit",
                            st.size
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                match self.vol.read_file(path) {
                    Ok(bytes) => {
                        if let Some(a) = self.activations.get_mut(&req.client_id) {
                            a.bytes_read += bytes.len() as u64;
                        }
                        let hex = encode_hex(&bytes);
                        format!(
                            "{{\"ok\":true,\"op\":\"cat\",\"mount_gen\":{},\"durable_seq\":{},\"bytes\":{},\"data_hex\":\"{hex}\"}}",
                            self.mount_gen,
                            self.durable_seq,
                            bytes.len()
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "ls" => {
                let dir = req.path.as_deref().unwrap_or("/");
                match self.vol.list_dir(dir) {
                    Ok(entries) => {
                        let mut items = String::from("[");
                        for (idx, e) in entries.iter().enumerate() {
                            if idx > 0 {
                                items.push(',');
                            }
                            let kind = e.kind.as_str();
                            items.push_str(&format!(
                                "{{\"ino\":{},\"kind\":\"{kind}\",\"name\":\"{}\"}}",
                                e.ino,
                                json_escape(&e.name)
                            ));
                        }
                        items.push(']');
                        format!(
                            "{{\"ok\":true,\"op\":\"ls\",\"mount_gen\":{},\"durable_seq\":{},\"entries\":{items}}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "stat" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.stat(path) {
                    Ok(st) => {
                        let kind = st.kind.as_str();
                        format!(
                            "{{\"ok\":true,\"op\":\"stat\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"kind\":\"{kind}\",\"mode\":{},\"size\":{},\"links\":{},\"blocks_512\":{},\"extents\":{}}}",
                            self.mount_gen,
                            self.durable_seq,
                            st.ino,
                            st.mode,
                            st.size,
                            st.links,
                            st.blocks_512,
                            st.extent_count
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "rm" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let norm = normalize_event_path(path);
                if let Some(err) = self.check_lease_fence(&req.client_id, &norm) {
                    return err;
                }
                let ino = self.vol.stat(path).map(|s| u64::from(s.ino)).unwrap_or(0);
                match self.vol.unlink(path) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        self.publish_change(ino, ChangeKind::Removed { path: norm });
                        format!(
                            "{{\"ok\":true,\"op\":\"rm\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "rmdir" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let norm = normalize_event_path(path);
                if let Some(err) = self.check_lease_fence(&req.client_id, &norm) {
                    return err;
                }
                let ino = self.vol.stat(path).map(|s| u64::from(s.ino)).unwrap_or(0);
                match self.vol.rmdir(path) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        self.publish_change(ino, ChangeKind::Removed { path: norm });
                        format!(
                            "{{\"ok\":true,\"op\":\"rmdir\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "mv" => {
                let (Some(src), Some(dst)) = (req.path.as_deref(), req.dst.as_deref()) else {
                    return error_json(
                        "BAD_REQUEST",
                        "mv requires path and dst",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let old_norm = normalize_event_path(src);
                let new_norm = normalize_event_path(dst);
                if let Some(err) = self.check_lease_fence(&req.client_id, &old_norm) {
                    return err;
                }
                if let Some(err) = self.check_lease_fence(&req.client_id, &new_norm) {
                    return err;
                }
                let ino = self.vol.stat(src).map(|s| u64::from(s.ino)).unwrap_or(0);
                match self.vol.rename(src, dst) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        if old_norm != new_norm {
                            self.publish_change(
                                ino,
                                ChangeKind::Renamed {
                                    old_path: old_norm,
                                    new_path: new_norm,
                                },
                            );
                        }
                        format!(
                            "{{\"ok\":true,\"op\":\"mv\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => self.volume_error_json(&e),
                }
            }
            "fsync" => match self.vol.sync().and_then(|()| self.vol.fsck_validate()) {
                Ok(rep) => format!(
                    "{{\"ok\":true,\"op\":\"fsync\",\"mount_gen\":{},\"durable_seq\":{},\"valid\":{},\"free_blocks\":{},\"free_inodes\":{},\"files\":{},\"dirs\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    rep.valid,
                    rep.free_blocks,
                    rep.free_inodes,
                    rep.reachable_files,
                    rep.reachable_dirs
                ),
                Err(e) => self.volume_error_json(&e),
            },
            "check" => match self.vol.fsck_validate() {
                Ok(rep) => format!(
                    "{{\"ok\":true,\"op\":\"check\",\"mount_gen\":{},\"durable_seq\":{},\"valid\":{},\"label\":\"{}\",\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"used_dirs\":{},\"files\":{},\"dirs\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    rep.valid,
                    json_escape(&rep.volume_name),
                    rep.block_count,
                    rep.inode_count,
                    rep.free_blocks,
                    rep.free_inodes,
                    rep.used_dirs,
                    rep.reachable_files,
                    rep.reachable_dirs
                ),
                Err(e) => self.volume_error_json(&e),
            },
            "trace_summary" => {
                if is_scoped_client(&req.client_id) {
                    return error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "scoped activation `{}` cannot read global daemon trace summary",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                if let Some(rec) = self.vol.trace_recorder() {
                    let s = rec.stream();
                    format!(
                        "{{\"ok\":true,\"op\":\"trace_summary\",\"mount_gen\":{},\"durable_seq\":{},\"engine\":\"{}\",\"format\":\"{}\",\"features\":\"{}\",\"geometry\":\"{}\",\"transport\":\"{}\",\"embedding\":\"{}\",\"persistence_profile\":\"{}\",\"source_revision\":\"{}\",\"owner_pid\":{},\"device_id\":\"{}\",\"base_image_digest\":\"{}\",\"durable_image_digest\":\"{}\",\"stream_digest\":\"{}\",\"event_count\":{},\"write_count\":{},\"flush_count\":{},\"sync_debt\":{}}}",
                        self.mount_gen,
                        self.durable_seq,
                        json_escape(s.engine.as_str()),
                        json_escape(&s.format_id),
                        json_escape(&s.features),
                        json_escape(&s.geometry_tag),
                        json_escape(&s.transport),
                        json_escape(s.embedding.as_str()),
                        json_escape(s.persistence_profile.as_str()),
                        json_escape(&s.source_revision),
                        s.owner_pid,
                        json_escape(&s.block_owner_device_id),
                        json_escape(&s.base_image_digest),
                        json_escape(rec.durable_image_digest()),
                        json_escape(&s.stream_digest),
                        s.events.len(),
                        s.write_count(),
                        s.flush_count(),
                        rec.sync_debt()
                    )
                } else {
                    error_json(
                        "TRACE_UNAVAILABLE",
                        "block-boundary observer not attached",
                        self.mount_gen,
                        self.durable_seq,
                    )
                }
            }
            "watch_register" => {
                let Some(raw_path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "watch_register requires path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let prefix = match canonicalize_watch_path(raw_path) {
                    Ok(p) => p,
                    Err(msg) => {
                        return error_json("BAD_REQUEST", &msg, self.mount_gen, self.durable_seq);
                    }
                };
                let cap_u64 = req.capacity.unwrap_or(DEFAULT_WATCH_CAPACITY as u64);
                let Ok(capacity) = usize::try_from(cap_u64) else {
                    return error_json(
                        "BAD_REQUEST",
                        "watch capacity out of range",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                if capacity == 0 || capacity > MAX_WATCH_CAPACITY {
                    return error_json(
                        "BAD_REQUEST",
                        &format!("watch capacity must be in 1..={MAX_WATCH_CAPACITY}"),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                let owned_count = self
                    .watches
                    .values()
                    .filter(|w| w.client_id == req.client_id)
                    .count();
                if owned_count >= MAX_WATCHES_PER_CLIENT || self.watches.len() >= MAX_TOTAL_WATCHES
                {
                    return error_json(
                        "WATCH_LIMIT_EXCEEDED",
                        &format!(
                            "watch limit reached for client `{}` (per-client={MAX_WATCHES_PER_CLIENT}, global={MAX_TOTAL_WATCHES})",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                let watch_id = self.next_watch_id;
                self.next_watch_id += 1;
                self.watches.insert(
                    watch_id,
                    SocketWatch {
                        watch_id,
                        client_id: req.client_id.clone(),
                        prefix: prefix.clone(),
                        recursive: req.recursive,
                        capacity,
                        queue: VecDeque::with_capacity(capacity.min(64)),
                        overflowed_from_seq: None,
                        dropped_count: 0,
                    },
                );
                format!(
                    "{{\"ok\":true,\"op\":\"watch_register\",\"mount_gen\":{},\"durable_seq\":{},\"watch_id\":{},\"path\":\"{}\",\"recursive\":{},\"capacity\":{},\"head_seq\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    watch_id,
                    json_escape(&prefix),
                    req.recursive,
                    capacity,
                    self.change_seq
                )
            }
            "watch_poll" => {
                let Some(watch_id) = req.watch_id else {
                    return error_json(
                        "BAD_REQUEST",
                        "watch_poll requires watch_id",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                if req.max_events == Some(0) {
                    return error_json(
                        "BAD_REQUEST",
                        "max_events must be >= 1",
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                let Some(watch) = self.watches.get_mut(&watch_id) else {
                    return error_json(
                        "WATCH_NOT_FOUND",
                        &format!("watch {watch_id} does not exist"),
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                if watch.client_id != req.client_id {
                    return error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "watch {watch_id} is not owned by client `{}`",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                if let Some(from_seq) = watch.overflowed_from_seq.take() {
                    let dropped = watch.dropped_count;
                    watch.dropped_count = 0;
                    return format!(
                        "{{\"ok\":true,\"op\":\"watch_poll\",\"mount_gen\":{},\"durable_seq\":{},\"watch_id\":{},\"delivery\":\"rescan_required\",\"from_seq\":{},\"current_head_seq\":{},\"dropped_count\":{},\"remaining\":0,\"events\":[]}}",
                        self.mount_gen,
                        self.durable_seq,
                        watch.watch_id,
                        from_seq,
                        self.change_seq,
                        dropped
                    );
                }
                let limit = req
                    .max_events
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(usize::MAX);
                // Reserve exact framing overhead (+1 for trailing newline) so `watch_poll`
                // stops before overflowing `MAX_FRAME_BYTES` and keeps unsent events queued.
                let envelope_overhead = format!(
                    "{{\"ok\":true,\"op\":\"watch_poll\",\"mount_gen\":{},\"durable_seq\":{},\"watch_id\":{},\"delivery\":\"events\",\"head_seq\":{},\"remaining\":{},\"events\":[]}}\n",
                    self.mount_gen,
                    self.durable_seq,
                    watch.watch_id,
                    self.change_seq,
                    watch.queue.len()
                )
                .len();
                let max_items_bytes = MAX_FRAME_BYTES.saturating_sub(envelope_overhead);
                let mut items = String::from("[");
                let mut count = 0usize;
                while count < limit {
                    let Some(ev) = watch.queue.front() else {
                        break;
                    };
                    let encoded = encode_change_event_json(ev);
                    let extra = encoded.len() + usize::from(count > 0);
                    // `items` already contains `[` and will receive `]`, matching `[]` in overhead.
                    if (items.len() - 1) + extra > max_items_bytes {
                        if count == 0 {
                            return error_json(
                                "FRAME_TOO_LARGE",
                                "single watch event exceeds 16 MiB frame limit",
                                self.mount_gen,
                                self.durable_seq,
                            );
                        }
                        break;
                    }
                    let _ = watch.queue.pop_front();
                    if count > 0 {
                        items.push(',');
                    }
                    items.push_str(&encoded);
                    count += 1;
                }
                items.push(']');
                format!(
                    "{{\"ok\":true,\"op\":\"watch_poll\",\"mount_gen\":{},\"durable_seq\":{},\"watch_id\":{},\"delivery\":\"events\",\"head_seq\":{},\"remaining\":{},\"events\":{items}}}",
                    self.mount_gen,
                    self.durable_seq,
                    watch.watch_id,
                    self.change_seq,
                    watch.queue.len()
                )
            }
            "watch_close" => {
                let Some(watch_id) = req.watch_id else {
                    return error_json(
                        "BAD_REQUEST",
                        "watch_close requires watch_id",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.watches.get(&watch_id) {
                    None => error_json(
                        "WATCH_NOT_FOUND",
                        &format!("watch {watch_id} does not exist"),
                        self.mount_gen,
                        self.durable_seq,
                    ),
                    Some(w) if w.client_id != req.client_id => error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "watch {watch_id} is not owned by client `{}`",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    ),
                    Some(_) => {
                        self.watches.remove(&watch_id);
                        format!(
                            "{{\"ok\":true,\"op\":\"watch_close\",\"mount_gen\":{},\"durable_seq\":{},\"watch_id\":{},\"closed\":true}}",
                            self.mount_gen, self.durable_seq, watch_id
                        )
                    }
                }
            }
            "lease_acquire" => {
                let Some(raw_path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "lease_acquire requires path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let prefix = match canonicalize_watch_path(raw_path) {
                    Ok(p) => p,
                    Err(msg) => {
                        return error_json("BAD_REQUEST", &msg, self.mount_gen, self.durable_seq);
                    }
                };
                for existing in self.leases.values() {
                    if paths_overlap(&existing.prefix, &prefix) {
                        // Redact foreign holder identity (`FOS-INV-38`: zero foreign principal text).
                        return error_json(
                            "LEASE_CONFLICT",
                            &format!(
                                "lease on `{prefix}` conflicts with active lease {} ({}) on `{}`",
                                existing.lease_id, existing.token, existing.prefix
                            ),
                            self.mount_gen,
                            self.durable_seq,
                        );
                    }
                }
                let owned_count = self
                    .leases
                    .values()
                    .filter(|l| l.client_id == req.client_id)
                    .count();
                if owned_count >= MAX_LEASES_PER_CLIENT || self.leases.len() >= MAX_TOTAL_LEASES {
                    return error_json(
                        "LEASE_LIMIT_EXCEEDED",
                        &format!(
                            "lease limit reached for client `{}` (per-client={MAX_LEASES_PER_CLIENT}, global={MAX_TOTAL_LEASES})",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                let lease_id = self.next_lease_id;
                self.next_lease_id += 1;
                let token = format!("e1:g{}:s{lease_id}", self.mount_gen);
                let reason = req.reason.clone().unwrap_or_default();
                self.leases.insert(
                    lease_id,
                    SocketLease {
                        lease_id,
                        token: token.clone(),
                        client_id: req.client_id.clone(),
                        prefix: prefix.clone(),
                        reason: reason.clone(),
                    },
                );
                format!(
                    "{{\"ok\":true,\"op\":\"lease_acquire\",\"mount_gen\":{},\"durable_seq\":{},\"lease_id\":{},\"token\":\"{}\",\"holder\":\"{}\",\"path\":\"{}\",\"reason\":\"{}\",\"live\":true,\"replayed\":false}}",
                    self.mount_gen,
                    self.durable_seq,
                    lease_id,
                    json_escape(&token),
                    json_escape(&req.client_id),
                    json_escape(&prefix),
                    json_escape(&reason)
                )
            }
            "lease_release" => {
                let Some(lease_id) = req.lease_id else {
                    return error_json(
                        "BAD_REQUEST",
                        "lease_release requires lease_id",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.leases.get(&lease_id) {
                    None => error_json(
                        "LEASE_NOT_FOUND",
                        &format!("lease {lease_id} does not exist"),
                        self.mount_gen,
                        self.durable_seq,
                    ),
                    Some(l) if l.client_id != req.client_id => error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "lease {lease_id} is not owned by client `{}`",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    ),
                    Some(_) => {
                        self.leases.remove(&lease_id);
                        format!(
                            "{{\"ok\":true,\"op\":\"lease_release\",\"mount_gen\":{},\"durable_seq\":{},\"lease_id\":{},\"released\":true}}",
                            self.mount_gen, self.durable_seq, lease_id
                        )
                    }
                }
            }
            "lease_list" => {
                let filter_prefix = match req.path.as_deref() {
                    Some(raw) => match canonicalize_watch_path(raw) {
                        Ok(p) => Some(p),
                        Err(msg) => {
                            return error_json(
                                "BAD_REQUEST",
                                &msg,
                                self.mount_gen,
                                self.durable_seq,
                            );
                        }
                    },
                    None => None,
                };
                let mut items = String::from("[");
                let mut count = 0usize;
                for lease in self.leases.values() {
                    if let Some(ref f) = filter_prefix
                        && !paths_overlap(&lease.prefix, f)
                    {
                        continue;
                    }
                    if count > 0 {
                        items.push(',');
                    }
                    // Redact foreign holder identity and reason (`FOS-INV-38`: zero foreign principal text).
                    let (holder, reason) = if lease.client_id == req.client_id {
                        (lease.client_id.as_str(), lease.reason.as_str())
                    } else {
                        ("<redacted>", "<redacted>")
                    };
                    items.push_str(&format!(
                        "{{\"lease_id\":{},\"token\":\"{}\",\"holder\":\"{}\",\"path\":\"{}\",\"reason\":\"{}\"}}",
                        lease.lease_id,
                        json_escape(&lease.token),
                        json_escape(holder),
                        json_escape(&lease.prefix),
                        json_escape(reason)
                    ));
                    count += 1;
                }
                items.push(']');
                format!(
                    "{{\"ok\":true,\"op\":\"lease_list\",\"mount_gen\":{},\"durable_seq\":{},\"leases\":{items}}}",
                    self.mount_gen, self.durable_seq
                )
            }
            "cancel_client" => {
                let target = match req.target_client.as_deref() {
                    None => req.client_id.as_str(),
                    Some(s) if s.trim().is_empty() => {
                        return error_json(
                            "BAD_REQUEST",
                            "target_client must not be empty",
                            self.mount_gen,
                            self.durable_seq,
                        );
                    }
                    Some(s) => s,
                };
                if is_scoped_client(&req.client_id)
                    && target != req.client_id
                    && !is_child_scope(&req.client_id, target)
                {
                    return error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "scoped activation `{}` cannot cancel foreign client",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                if !self.activations.contains_key(target)
                    && self.activations.len() >= MAX_ACTIVATIONS
                {
                    if self.cancelled_scopes.len() >= MAX_ACTIVATIONS
                        && !self.cancelled_scopes.contains(target)
                    {
                        return error_json(
                            "ACTIVATION_LIMIT_EXCEEDED",
                            &format!(
                                "server reached maximum of {MAX_ACTIVATIONS} cancelled scopes"
                            ),
                            self.mount_gen,
                            self.durable_seq,
                        );
                    }
                    self.cancelled_scopes.insert(target.to_owned());
                } else {
                    let entry = self
                        .activations
                        .entry(target.to_owned())
                        .or_insert_with(|| ClientActivation {
                            client_id: target.to_owned(),
                            ..ClientActivation::default()
                        });
                    entry.cancelled = true;
                }
                if self.cancelled_scopes.len() < MAX_ACTIVATIONS {
                    self.cancelled_scopes.insert(target.to_owned());
                }
                for (cid, act) in &mut self.activations {
                    if is_child_scope(target, cid) {
                        act.cancelled = true;
                    }
                }
                let before_watches = self.watches.len();
                self.watches
                    .retain(|_, w| w.client_id != target && !is_child_scope(target, &w.client_id));
                let retired_watches = before_watches - self.watches.len();
                let before_leases = self.leases.len();
                self.leases
                    .retain(|_, l| l.client_id != target && !is_child_scope(target, &l.client_id));
                let released_leases = before_leases - self.leases.len();
                format!(
                    "{{\"ok\":true,\"op\":\"cancel_client\",\"mount_gen\":{},\"durable_seq\":{},\"cancelled_client\":\"{}\",\"watches_retired\":{},\"leases_released\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    json_escape(target),
                    retired_watches,
                    released_leases
                )
            }
            "activations" => {
                let scoped = is_scoped_client(&req.client_id);
                let mut items = String::from("[");
                let mut emitted = 0usize;
                for a in self.activations.values() {
                    if scoped
                        && a.client_id != req.client_id
                        && !is_child_scope(&req.client_id, &a.client_id)
                    {
                        continue;
                    }
                    if emitted > 0 {
                        items.push(',');
                    }
                    emitted += 1;
                    items.push_str(&format!(
                        "{{\"client_id\":\"{}\",\"requests\":{},\"bytes_read\":{},\"bytes_written\":{},\"cancelled\":{}}}",
                        json_escape(&a.client_id),
                        a.requests,
                        a.bytes_read,
                        a.bytes_written,
                        a.cancelled
                    ));
                }
                items.push(']');
                format!(
                    "{{\"ok\":true,\"op\":\"activations\",\"mount_gen\":{},\"durable_seq\":{},\"activations\":{items}}}",
                    self.mount_gen, self.durable_seq
                )
            }
            "shutdown" => {
                if is_scoped_client(&req.client_id) {
                    return error_json(
                        "PERMISSION_DENIED",
                        &format!(
                            "scoped activation `{}` cannot shut down host ffsd daemon",
                            req.client_id
                        ),
                        self.mount_gen,
                        self.durable_seq,
                    );
                }
                match self.vol.sync() {
                    Ok(()) => {
                        self.shutdown_requested = true;
                        format!(
                            "{{\"ok\":true,\"op\":\"shutdown\",\"mount_gen\":{},\"durable_seq\":{}}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(FfsdError::Stopped(why)) => {
                        self.shutdown_requested = true;
                        error_json("OUTCOME_UNKNOWN", &why, self.mount_gen, self.durable_seq)
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            other => error_json(
                "UNKNOWN_OP",
                &format!("unknown ffsd socket operation `{other}`"),
                self.mount_gen,
                self.durable_seq,
            ),
        }
    }
}

fn push_len_prefixed(buf: &mut String, val: &str) {
    use std::fmt::Write as _;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = write!(buf, "{}:{val};", val.len());
}

fn request_fingerprint(req: &SocketRequest) -> String {
    let mut out = String::new();
    push_len_prefixed(&mut out, &req.op);
    push_len_prefixed(&mut out, req.path.as_deref().unwrap_or(""));
    push_len_prefixed(&mut out, req.dst.as_deref().unwrap_or(""));
    push_len_prefixed(&mut out, if req.parents { "1" } else { "0" });
    push_len_prefixed(&mut out, req.data_hex.as_deref().unwrap_or(""));
    push_len_prefixed(&mut out, req.reason.as_deref().unwrap_or(""));
    blake3_hex(out.as_bytes())
}

/// Run the live blocking `ffsd serve` Unix-socket daemon until a client requests `shutdown`.
pub fn serve_unix_socket(
    image_path: &Path,
    sock_path: &Path,
    mount_gen: u64,
) -> Result<(), FfsdError> {
    serve_unix_socket_with_options(
        image_path,
        sock_path,
        ServeOptions::default_for_mount(mount_gen),
    )
}

/// Run the live blocking `ffsd serve` Unix-socket daemon with explicit trace/persistence options.
///
/// Serves up to `opts.max_concurrent_clients` connections concurrently on a fixed pool of server-owned
/// worker threads while executing every volume operation serially on the `serve` thread. Any client
/// arriving while all slots are occupied immediately receives a typed `SERVER_BUSY` refusal frame and
/// is closed. All threads are joined before this function returns.
pub fn serve_unix_socket_with_options(
    image_path: &Path,
    sock_path: &Path,
    opts: ServeOptions,
) -> Result<(), FfsdError> {
    check_serve_unix_socket_path(sock_path)?;
    if sock_path.symlink_metadata().is_ok() {
        return Err(FfsdError::Io(format!(
            "refusing to clobber existing socket path: {}",
            sock_path.display()
        )));
    }
    let max_clients = opts.max_concurrent_clients;
    if !(1..=MAX_CONCURRENT_CLIENTS_LIMIT).contains(&max_clients) {
        return Err(FfsdError::Io(format!(
            "max_concurrent_clients {max_clients} must be in 1..={MAX_CONCURRENT_CLIENTS_LIMIT}"
        )));
    }
    if !has_journal(image_path)? {
        let server = Ext4SocketServer::open_with_options(image_path, opts)?;
        return serve(server, image_path, sock_path, max_clients);
    }
    if opts.trace_path.is_some() || opts.persistence_profile != PersistenceProfile::HonestSyncAll {
        return Err(FfsdError::Io(
            "block traces and dishonest flush profiles exist only for images without a journal"
                .into(),
        ));
    }
    let volume = FfsCoreVolume::open_file(image_path, opts.mount_gen)?;
    let server = Ext4SocketServer::serving(volume, opts.mount_gen)?;
    serve(server, image_path, sock_path, max_clients)
}

struct SlotQueue {
    queue: VecDeque<UnixStream>,
    active: usize,
    closed: bool,
}

enum EnqueueOutcome {
    Enqueued,
    Busy(UnixStream),
    ShuttingDown(UnixStream),
}

enum DispatchReply {
    Response(String),
    OutcomeUnknown,
}

struct DispatchJob {
    line: String,
    reply_tx: mpsc::SyncSender<DispatchReply>,
}

struct RefusalJob {
    stream: UnixStream,
    code: &'static str,
    message: String,
    durable_seq: u64,
}

struct ServerCoordination {
    max_clients: usize,
    mount_gen: u64,
    io_timeout: Duration,
    sock_path: PathBuf,
    wake_sock_path: PathBuf,
    shutdown: AtomicBool,
    accept_exited: AtomicBool,
    wake_sent: AtomicBool,
    durable_seq: AtomicU64,
    // Single lock in `server.rs`; never held across socket I/O, channels, or volume calls.
    slots: Mutex<SlotQueue>,
    slot_cv: Condvar,
}

impl ServerCoordination {
    fn signal_shutdown(&self, wake_accept: bool) {
        self.shutdown.store(true, Ordering::Release);
        let drained: Vec<UnixStream> = {
            let mut q = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            let waiting: Vec<UnixStream> = q.queue.drain(..).collect();
            q.active = q.active.saturating_sub(waiting.len());
            self.slot_cv.notify_all();
            waiting
        };
        if wake_accept
            && !self.accept_exited.load(Ordering::Acquire)
            && !self.wake_sent.swap(true, Ordering::AcqRel)
            && UnixStream::connect(&self.wake_sock_path).is_err()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort fallback self-connect to wake blocking accept on shutdown"
            )]
            let _ = UnixStream::connect(&self.sock_path);
        }
        let seq = self.durable_seq.load(Ordering::Acquire);
        for mut stream in drained {
            write_refusal_line(
                &mut stream,
                "SERVER_SHUTTING_DOWN",
                "server is shutting down",
                self.mount_gen,
                seq,
            );
        }
    }
}

struct ActiveSlotGuard<'a> {
    coord: &'a ServerCoordination,
}

impl Drop for ActiveSlotGuard<'_> {
    fn drop(&mut self) {
        let mut q = self.coord.slots.lock().unwrap_or_else(|e| e.into_inner());
        q.active = q.active.saturating_sub(1);
    }
}

struct AcceptShutdownGuard<'a> {
    coord: &'a ServerCoordination,
}

impl Drop for AcceptShutdownGuard<'_> {
    fn drop(&mut self) {
        self.coord.accept_exited.store(true, Ordering::Release);
        self.coord.signal_shutdown(false);
    }
}

struct ScopeShutdownGuard<'a> {
    coord: &'a ServerCoordination,
}

impl Drop for ScopeShutdownGuard<'_> {
    fn drop(&mut self) {
        self.coord.signal_shutdown(true);
    }
}

struct StagedSocketGuard {
    staged_sock: PathBuf,
    sock_id: (u64, u64),
    stage_dir: PathBuf,
}

impl Drop for StagedSocketGuard {
    fn drop(&mut self) {
        cleanup_staged_socket(Some((&self.staged_sock, self.sock_id)), &self.stage_dir);
    }
}

struct PendingReplyGuard {
    reply_tx: Option<mpsc::SyncSender<DispatchReply>>,
}

impl PendingReplyGuard {
    fn send_response(mut self, resp: String) {
        if let Some(tx) = self.reply_tx.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "client worker disconnected before receiving reply frame"
            )]
            let _ = tx.send(DispatchReply::Response(resp));
        }
    }
}

impl Drop for PendingReplyGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.reply_tx.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "client worker disconnected before receiving unknown-outcome reply"
            )]
            let _ = tx.send(DispatchReply::OutcomeUnknown);
        }
    }
}

fn serve<V: ServedVolume>(
    server: Ext4SocketServer<V>,
    image_path: &Path,
    sock_path: &Path,
    max_clients: usize,
) -> Result<(), FfsdError> {
    serve_with_io_timeout(
        server,
        image_path,
        sock_path,
        max_clients,
        SOCKET_IO_TIMEOUT,
    )
}

fn serve_with_io_timeout<V: ServedVolume>(
    mut server: Ext4SocketServer<V>,
    image_path: &Path,
    sock_path: &Path,
    max_clients: usize,
    io_timeout: Duration,
) -> Result<(), FfsdError> {
    check_serve_unix_socket_path(sock_path)?;
    let check = server.volume().fsck_validate()?;
    // Bind inside a private `0o700` staging directory, set `0o600`, then atomically
    // publish via `hard_link` (fails closed with EEXIST on race; zero open-mode window).
    let parent = socket_stage_parent(sock_path);
    let seq = NEXT_SOCKET_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid_stage = parent.join(format!(".f{:x}_{:x}", std::process::id(), seq));
    let (stage_dir, staged_sock) = if check_unix_socket_path(&pid_stage.join("s")).is_ok() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&pid_stage)
            .map_err(|e| FfsdError::Io(e.to_string()))?;
        let sock = pid_stage.join("s");
        (pid_stage, sock)
    } else {
        // When `sock_path` sits right at `UNIX_SOCKET_PATH_MAX_BYTES`, use a minimal
        // 3-byte exclusive staging directory (`.f0`..`.fz`, `.f0/s` = 5 bytes) so an
        // exact-fit socket path like `<dir>/ffsd.sock` binds safely without overflowing `sun_path`.
        const SLOTS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let mut chosen = None;
        for &slot in SLOTS {
            let cand = parent.join(format!(".f{}", slot as char));
            let cand_sock = cand.join("s");
            check_unix_socket_path(&cand_sock)?;
            match fs::DirBuilder::new().mode(0o700).create(&cand) {
                Ok(()) => {
                    chosen = Some((cand, cand_sock));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(FfsdError::Io(e.to_string())),
            }
        }
        chosen.ok_or_else(|| FfsdError::Io("exhausted short socket staging slots".into()))?
    };
    let listener = match UnixListener::bind(&staged_sock) {
        Ok(l) => l,
        Err(e) => {
            cleanup_staged_socket(None, &stage_dir);
            return Err(FfsdError::Io(e.to_string()));
        }
    };
    let sock_id = match fs::symlink_metadata(&staged_sock) {
        Ok(meta) => (meta.dev(), meta.ino()),
        Err(e) => {
            cleanup_staged_socket(None, &stage_dir);
            return Err(FfsdError::Io(e.to_string()));
        }
    };
    if let Err(e) = fs::set_permissions(&staged_sock, fs::Permissions::from_mode(0o600)) {
        cleanup_staged_socket(Some((&staged_sock, sock_id)), &stage_dir);
        return Err(FfsdError::Io(e.to_string()));
    }
    if let Err(e) = fs::hard_link(&staged_sock, sock_path) {
        cleanup_staged_socket(Some((&staged_sock, sock_id)), &stage_dir);
        return Err(FfsdError::Io(format!(
            "refusing to clobber existing socket path `{}`: {e}",
            sock_path.display()
        )));
    }
    // Keep the private 0o700 hard-linked socket path alive until server exit so `signal_shutdown`
    // can reliably wake blocking `listener.accept()` even if `sock_path` is unlinked externally.
    let _staged_guard = StagedSocketGuard {
        staged_sock: staged_sock.clone(),
        sock_id,
        stage_dir,
    };

    // Emit one deterministic readiness line on stdout (including live backend & provenance fields)
    // and flush immediately.
    let (engine_id, format_id, features, profile, owner_pid, device_id, base_digest, source_rev) =
        if let Some(rec) = server.volume().trace_recorder() {
            let s = rec.stream();
            (
                s.engine.as_str(),
                s.format_id.as_str(),
                s.features.as_str(),
                s.persistence_profile.as_str(),
                s.owner_pid,
                s.block_owner_device_id.as_str(),
                s.base_image_digest.as_str(),
                s.source_revision.as_str(),
            )
        } else {
            let engine = server.volume().engine();
            (
                engine.as_str(),
                engine.expected_format_id(),
                engine.expected_features(),
                PersistenceProfile::HonestSyncAll.as_str(),
                std::process::id(),
                "unknown",
                "",
                "unknown",
            )
        };
    println!(
        "{{\"status\":\"ready\",\"mount_gen\":{},\"image\":\"{}\",\"socket\":\"{}\",\"blocks\":{},\"free_blocks\":{},\"free_inodes\":{},\"label\":\"{}\",\"engine\":\"{}\",\"format\":\"{}\",\"features\":\"{}\",\"persistence_profile\":\"{}\",\"owner_pid\":{},\"device_id\":\"{}\",\"base_image_digest\":\"{}\",\"source_revision\":\"{}\"}}",
        server.mount_gen(),
        json_escape(&image_path.to_string_lossy()),
        json_escape(&sock_path.to_string_lossy()),
        check.block_count,
        check.free_blocks,
        check.free_inodes,
        json_escape(&check.volume_name),
        json_escape(engine_id),
        json_escape(format_id),
        json_escape(features),
        json_escape(profile),
        owner_pid,
        json_escape(device_id),
        json_escape(base_digest),
        json_escape(source_rev),
    );
    io::stdout()
        .flush()
        .map_err(|e| FfsdError::Io(e.to_string()))?;

    let coord = ServerCoordination {
        max_clients,
        mount_gen: server.mount_gen(),
        io_timeout,
        sock_path: sock_path.to_path_buf(),
        wake_sock_path: staged_sock,
        shutdown: AtomicBool::new(false),
        accept_exited: AtomicBool::new(false),
        wake_sent: AtomicBool::new(false),
        durable_seq: AtomicU64::new(server.durable_seq()),
        slots: Mutex::new(SlotQueue {
            queue: VecDeque::new(),
            active: 0,
            closed: false,
        }),
        slot_cv: Condvar::new(),
    };

    let (job_tx, job_rx) = mpsc::sync_channel::<DispatchJob>(max_clients);
    let (refusal_tx, refusal_rx) = mpsc::sync_channel::<RefusalJob>(REFUSAL_QUEUE_CAPACITY);
    let run_res = thread::scope(|scope| {
        let coord_ref = &coord;
        let refusal_handle = scope.spawn(move || refusal_loop(coord_ref, refusal_rx));
        let accept_handle = scope.spawn(move || accept_loop(listener, coord_ref, refusal_tx));
        let mut workers = Vec::with_capacity(max_clients);
        for _ in 0..max_clients {
            let worker_tx = job_tx.clone();
            workers.push(scope.spawn(move || worker_loop(coord_ref, worker_tx)));
        }
        drop(job_tx);
        // Reverse drop order on any unwind: `job_rx` drops first (waking workers whose jobs were
        // never taken from the queue with `SERVER_SHUTTING_DOWN`), then `_scope_shutdown` signals
        // shutdown and wakes blocking `accept` before `thread::scope` joins all scoped threads.
        let _scope_shutdown = ScopeShutdownGuard { coord: coord_ref };
        let job_rx = job_rx;

        let mut dispatch_panicked = false;
        while let Ok(job) = job_rx.recv() {
            let reply_guard = PendingReplyGuard {
                reply_tx: Some(job.reply_tx),
            };
            let line = job.line;
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                server.handle_line(&line)
            })) {
                Ok(resp) => {
                    coord
                        .durable_seq
                        .store(server.durable_seq(), Ordering::Release);
                    let shutting_down = server.shutdown_requested();
                    reply_guard.send_response(resp);
                    if shutting_down {
                        coord.signal_shutdown(true);
                        break;
                    }
                }
                Err(_) => {
                    dispatch_panicked = true;
                    drop(reply_guard);
                    coord.signal_shutdown(true);
                    break;
                }
            }
        }
        drop(job_rx);
        coord.signal_shutdown(true);

        let accept_res = match accept_handle.join() {
            Ok(res) => res,
            Err(_) => Err(FfsdError::Io("ffsd accept thread panicked".into())),
        };
        let refusal_panicked = refusal_handle.join().is_err();
        let mut worker_panicked = false;
        for worker in workers {
            if worker.join().is_err() {
                worker_panicked = true;
            }
        }
        if dispatch_panicked {
            Err(FfsdError::Io("ffsd request dispatch panicked".into()))
        } else if worker_panicked && accept_res.is_ok() {
            Err(FfsdError::Io("ffsd connection worker panicked".into()))
        } else if refusal_panicked && accept_res.is_ok() {
            Err(FfsdError::Io("ffsd refusal closer thread panicked".into()))
        } else {
            accept_res
        }
    });

    // Remove ONLY the runtime socket file if its (dev, ino) still belongs to this listener.
    remove_socket_if_owned(sock_path, sock_id);
    run_res
}

fn accept_loop(
    listener: UnixListener,
    coord: &ServerCoordination,
    refusal_tx: mpsc::SyncSender<RefusalJob>,
) -> Result<(), FfsdError> {
    let _shutdown_guard = AcceptShutdownGuard { coord };
    loop {
        if coord.shutdown.load(Ordering::Acquire) {
            return Ok(());
        }
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                if coord.shutdown.load(Ordering::Acquire) {
                    write_refusal_line(
                        &mut stream,
                        "SERVER_SHUTTING_DOWN",
                        "server is shutting down",
                        coord.mount_gen,
                        coord.durable_seq.load(Ordering::Acquire),
                    );
                    return Ok(());
                }
                let outcome = {
                    let mut q = coord.slots.lock().unwrap_or_else(|e| e.into_inner());
                    if q.closed {
                        EnqueueOutcome::ShuttingDown(stream)
                    } else if q.active >= coord.max_clients {
                        EnqueueOutcome::Busy(stream)
                    } else {
                        q.active += 1;
                        q.queue.push_back(stream);
                        coord.slot_cv.notify_one();
                        EnqueueOutcome::Enqueued
                    }
                };
                match outcome {
                    EnqueueOutcome::Enqueued => {}
                    EnqueueOutcome::Busy(stream) => {
                        let job = RefusalJob {
                            stream,
                            code: "SERVER_BUSY",
                            message: format!(
                                "concurrent client limit ({}) reached",
                                coord.max_clients
                            ),
                            durable_seq: coord.durable_seq.load(Ordering::Acquire),
                        };
                        if let Err(mpsc::TrySendError::Full(mut job))
                        | Err(mpsc::TrySendError::Disconnected(mut job)) =
                            refusal_tx.try_send(job)
                        {
                            write_refusal_line(
                                &mut job.stream,
                                job.code,
                                &job.message,
                                coord.mount_gen,
                                job.durable_seq,
                            );
                        }
                    }
                    EnqueueOutcome::ShuttingDown(mut stream) => {
                        write_refusal_line(
                            &mut stream,
                            "SERVER_SHUTTING_DOWN",
                            "server is shutting down",
                            coord.mount_gen,
                            coord.durable_seq.load(Ordering::Acquire),
                        );
                        return Ok(());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FfsdError::Io(e.to_string())),
        }
    }
}

struct LingeringRefusal {
    stream: UnixStream,
    frame: Vec<u8>,
    written: usize,
    write_done: bool,
    drained: usize,
    started_at: Instant,
    last_progress: Instant,
}

impl LingeringRefusal {
    fn try_advance_write(&mut self, now: Instant) -> bool {
        while self.written < self.frame.len() {
            match self.stream.write(&self.frame[self.written..]) {
                Ok(0) => return false,
                Ok(n) => {
                    self.written += n;
                    self.last_progress = now;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return now.duration_since(self.started_at) < REFUSAL_WRITE_TIMEOUT;
                }
                Err(_) => return false,
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort half-close so peer observes refusal frame boundary"
        )]
        let _ = self.stream.shutdown(Shutdown::Write);
        self.write_done = true;
        true
    }

    fn from_job(job: RefusalJob, mount_gen: u64) -> Option<Self> {
        if job.stream.set_nonblocking(true).is_err() {
            return None;
        }
        let err = error_json(job.code, &job.message, mount_gen, job.durable_seq);
        let mut frame = Vec::with_capacity(err.len() + 1);
        frame.extend_from_slice(err.as_bytes());
        frame.push(b'\n');
        let now = Instant::now();
        let mut entry = Self {
            stream: job.stream,
            frame,
            written: 0,
            write_done: false,
            drained: 0,
            started_at: now,
            last_progress: now,
        };
        if entry.try_advance_write(now) {
            Some(entry)
        } else {
            None
        }
    }
}

fn push_lingering_refusal(active: &mut Vec<LingeringRefusal>, job: RefusalJob, mount_gen: u64) {
    if active.len() >= REFUSAL_MAX_ACTIVE {
        let evict_idx = active
            .iter()
            .enumerate()
            .filter(|(_, e)| e.write_done)
            .min_by_key(|(_, e)| e.last_progress)
            .map(|(i, _)| i)
            .unwrap_or(0);
        active.swap_remove(evict_idx);
    }
    if let Some(entry) = LingeringRefusal::from_job(job, mount_gen) {
        active.push(entry);
    }
}

fn refusal_loop(coord: &ServerCoordination, refusal_rx: mpsc::Receiver<RefusalJob>) {
    let mut drain_buf = vec![0u8; REFUSAL_DRAIN_CHUNK_BYTES];
    let mut active: Vec<LingeringRefusal> = Vec::new();
    let mut rx_open = true;
    let max_drain = MAX_FRAME_BYTES + 1;

    loop {
        if coord.shutdown.load(Ordering::Acquire) {
            let deadline = Instant::now() + REFUSAL_WRITE_TIMEOUT;
            while let Ok(job) = refusal_rx.try_recv() {
                if let Some(entry) = LingeringRefusal::from_job(job, coord.mount_gen) {
                    active.push(entry);
                }
            }
            loop {
                let now = Instant::now();
                active.retain_mut(|entry| !entry.write_done && entry.try_advance_write(now));
                if active.is_empty() || now >= deadline {
                    return;
                }
                let rem = deadline.saturating_duration_since(now);
                thread::sleep(REFUSAL_POLL_INTERVAL.min(rem));
            }
        }

        if active.is_empty() {
            if !rx_open {
                return;
            }
            match refusal_rx.recv_timeout(SHUTDOWN_POLL_INTERVAL) {
                Ok(job) => push_lingering_refusal(&mut active, job, coord.mount_gen),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return;
                }
            }
        }

        while rx_open {
            match refusal_rx.try_recv() {
                Ok(job) => push_lingering_refusal(&mut active, job, coord.mount_gen),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    rx_open = false;
                    break;
                }
            }
        }

        let now = Instant::now();
        let mut made_progress = false;
        active.retain_mut(|entry| {
            if !entry.write_done {
                let prev = entry.written;
                let keep = entry.try_advance_write(now);
                if entry.written > prev || entry.write_done {
                    made_progress = true;
                }
                if !keep {
                    return false;
                }
                if !entry.write_done {
                    return true;
                }
            }

            for _ in 0..REFUSAL_CHUNKS_PER_PASS {
                match entry.stream.read(&mut drain_buf) {
                    Ok(0) => {
                        made_progress = true;
                        return false;
                    }
                    Ok(n) => {
                        entry.drained = entry.drained.saturating_add(n);
                        entry.last_progress = now;
                        made_progress = true;
                        if entry.drained >= max_drain {
                            return false;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return false,
                }
            }

            now.duration_since(entry.last_progress) < REFUSAL_IDLE_TIMEOUT
                && now.duration_since(entry.started_at) < REFUSAL_TOTAL_TIMEOUT
        });

        if !active.is_empty() && !made_progress {
            if rx_open {
                match refusal_rx.recv_timeout(REFUSAL_POLL_INTERVAL) {
                    Ok(job) => push_lingering_refusal(&mut active, job, coord.mount_gen),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => rx_open = false,
                }
            } else {
                thread::sleep(REFUSAL_POLL_INTERVAL);
            }
        }
    }
}

fn worker_loop(coord: &ServerCoordination, job_tx: mpsc::SyncSender<DispatchJob>) {
    loop {
        let mut stream = {
            let mut q = coord.slots.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(s) = q.queue.pop_front() {
                    break s;
                }
                if q.closed {
                    return;
                }
                q = coord.slot_cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        let _slot_guard = ActiveSlotGuard { coord };
        if stream
            .set_read_timeout(Some(SHUTDOWN_POLL_INTERVAL))
            .and_then(|()| stream.set_write_timeout(Some(SHUTDOWN_POLL_INTERVAL)))
            .is_err()
        {
            continue;
        }
        handle_connection(coord, &job_tx, &mut stream);
    }
}

fn remove_socket_if_owned(path: &Path, expected_dev_ino: (u64, u64)) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.dev(), meta.ino()) == expected_dev_ino
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort unlink of owned socket path on server cleanup"
        )]
        let _ = fs::remove_file(path);
    }
}

fn cleanup_staged_socket(staged_sock: Option<(&Path, (u64, u64))>, stage_dir: &Path) {
    if let Some((sock, sock_id)) = staged_sock {
        remove_socket_if_owned(sock, sock_id);
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort removal of private temporary socket staging directory"
    )]
    let _ = fs::remove_dir(stage_dir);
}

fn write_reply_line_bounded(
    coord: Option<&ServerCoordination>,
    stream: &mut UnixStream,
    line: &str,
    total_timeout: Duration,
) {
    let mut frame = Vec::with_capacity(line.len() + 1);
    frame.extend_from_slice(line.as_bytes());
    frame.push(b'\n');

    let mut deadline = Instant::now() + total_timeout;
    let mut shutdown_clamped = false;
    let mut written = 0usize;
    while written < frame.len() {
        if !shutdown_clamped && coord.is_some_and(|c| c.shutdown.load(Ordering::Acquire)) {
            shutdown_clamped = true;
            let grace_deadline = Instant::now() + SHUTDOWN_REPLY_GRACE;
            if grace_deadline < deadline {
                deadline = grace_deadline;
            }
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        if remaining.is_zero() {
            return;
        }
        if stream
            .set_write_timeout(Some(remaining.min(SHUTDOWN_POLL_INTERVAL)))
            .is_err()
        {
            return;
        }
        match stream.write(&frame[written..]) {
            Ok(0) => return,
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(_) => return,
        }
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "client disconnected before flush of completed reply frame"
    )]
    let _ = stream.flush();
}

fn write_refusal_line(
    stream: &mut UnixStream,
    code: &str,
    message: &str,
    mount_gen: u64,
    durable_seq: u64,
) {
    let err = error_json(code, message, mount_gen, durable_seq);
    write_reply_line_bounded(None, stream, &err, REFUSAL_WRITE_TIMEOUT);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort half-close so peer drains refusal frame cleanly"
    )]
    let _ = stream.shutdown(Shutdown::Write);
}

fn handle_connection(
    coord: &ServerCoordination,
    job_tx: &mpsc::SyncSender<DispatchJob>,
    stream: &mut UnixStream,
) {
    let deadline = Instant::now() + coord.io_timeout;
    let mut raw = Vec::new();
    let mut chunk = [0u8; SOCKET_READ_CHUNK_BYTES];
    let mut saw_newline = false;
    loop {
        if coord.shutdown.load(Ordering::Acquire) {
            write_refusal_line(
                stream,
                "SERVER_SHUTTING_DOWN",
                "server is shutting down",
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            return;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            let err = error_json(
                "IO_TIMEOUT",
                "client exceeded cumulative frame deadline",
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
            return;
        };
        if remaining.is_zero() {
            let err = error_json(
                "IO_TIMEOUT",
                "client exceeded cumulative frame deadline",
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
            return;
        }
        if let Err(e) = stream.set_read_timeout(Some(remaining.min(SHUTDOWN_POLL_INTERVAL))) {
            let err = error_json(
                "IO_ERROR",
                &e.to_string(),
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
            return;
        }
        let max_want = (MAX_FRAME_BYTES + 1).saturating_sub(raw.len());
        let to_read = chunk.len().min(max_want);
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    raw.extend_from_slice(&chunk[..=pos]);
                    saw_newline = true;
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_FRAME_BYTES {
                    let err = error_json(
                        "FRAME_TOO_LARGE",
                        "request exceeds 16 MiB frame limit",
                        coord.mount_gen,
                        coord.durable_seq.load(Ordering::Acquire),
                    );
                    write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(e) => {
                let err = error_json(
                    "IO_ERROR",
                    &e.to_string(),
                    coord.mount_gen,
                    coord.durable_seq.load(Ordering::Acquire),
                );
                write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
                return;
            }
        }
    }
    if raw.is_empty() {
        return;
    }
    if raw.len() > MAX_FRAME_BYTES {
        let err = error_json(
            "FRAME_TOO_LARGE",
            "request exceeds 16 MiB frame limit",
            coord.mount_gen,
            coord.durable_seq.load(Ordering::Acquire),
        );
        write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
        return;
    }
    if !saw_newline {
        let err = error_json(
            "TRUNCATED_FRAME",
            "client closed connection before terminating JSON frame newline",
            coord.mount_gen,
            coord.durable_seq.load(Ordering::Acquire),
        );
        write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
        return;
    }
    let line = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => {
            let err = error_json(
                "IO_ERROR",
                &e.to_string(),
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            write_reply_line_bounded(Some(coord), stream, &err, REFUSAL_WRITE_TIMEOUT);
            return;
        }
    };
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let job = DispatchJob {
        line: line.trim().to_owned(),
        reply_tx,
    };
    if job_tx.send(job).is_err() {
        write_refusal_line(
            stream,
            "SERVER_SHUTTING_DOWN",
            "server is shutting down",
            coord.mount_gen,
            coord.durable_seq.load(Ordering::Acquire),
        );
        return;
    }
    let mut resp = match reply_rx.recv() {
        Ok(DispatchReply::Response(r)) => r,
        Ok(DispatchReply::OutcomeUnknown) => {
            write_refusal_line(
                stream,
                "OUTCOME_UNKNOWN",
                "request panicked while executing; outcome is unknown",
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            return;
        }
        Err(_) => {
            write_refusal_line(
                stream,
                "SERVER_SHUTTING_DOWN",
                "server is shutting down",
                coord.mount_gen,
                coord.durable_seq.load(Ordering::Acquire),
            );
            return;
        }
    };
    if resp.len() + 1 > MAX_FRAME_BYTES {
        resp = error_json(
            "FRAME_TOO_LARGE",
            "response exceeds 16 MiB frame limit",
            coord.mount_gen,
            coord.durable_seq.load(Ordering::Acquire),
        );
    }
    write_reply_line_bounded(Some(coord), stream, &resp, coord.io_timeout);
}

/// Send one JSON request frame to a running `ffsd serve` Unix socket and return its JSON reply line.
pub fn send_client_request(sock_path: &Path, req: &SocketRequest) -> Result<String, FfsdError> {
    send_client_request_with_timeout(sock_path, req, SOCKET_IO_TIMEOUT)
}

fn send_client_request_with_timeout(
    sock_path: &Path,
    req: &SocketRequest,
    io_timeout: Duration,
) -> Result<String, FfsdError> {
    check_unix_socket_path(sock_path)?;
    let payload = encode_request_json(req);
    if payload.len() + 1 > MAX_FRAME_BYTES {
        return Err(FfsdError::Io(
            "ffsd request exceeds 16 MiB frame limit".into(),
        ));
    }
    let mut stream = UnixStream::connect(sock_path).map_err(|e| FfsdError::Io(e.to_string()))?;
    stream
        .set_read_timeout(Some(io_timeout))
        .and_then(|()| stream.set_write_timeout(Some(io_timeout)))
        .map_err(|e| FfsdError::Io(e.to_string()))?;
    let write_err = stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .err();

    if let Some(ref e) = write_err
        && !matches!(
            e.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    {
        return Err(FfsdError::Io(e.to_string()));
    }

    let mut reader = BufReader::new(stream.take((MAX_FRAME_BYTES as u64) + 1));
    let mut resp = String::new();
    let mut retried_reset = false;
    loop {
        match reader.read_line(&mut resp) {
            Ok(_) => break,
            Err(read_err)
                if read_err.kind() == io::ErrorKind::ConnectionReset
                    && write_err.is_some()
                    && !retried_reset =>
            {
                retried_reset = true;
                continue;
            }
            Err(read_err) => {
                let err = write_err.unwrap_or(read_err);
                return Err(FfsdError::Io(err.to_string()));
            }
        }
    }
    if resp.len() > MAX_FRAME_BYTES {
        return Err(FfsdError::Io(
            "ffsd server reply exceeded frame limit".into(),
        ));
    }
    if resp.is_empty() || !resp.ends_with('\n') {
        if let Some(e) = write_err {
            return Err(FfsdError::Io(e.to_string()));
        }
        return Err(FfsdError::Io(
            "ffsd server closed connection without complete reply".into(),
        ));
    }
    Ok(resp.trim().to_owned())
}

pub fn encode_request_json(req: &SocketRequest) -> String {
    let mut out = String::from("{");
    out.push_str(&format!(
        "\"op\":\"{}\",\"client_id\":\"{}\"",
        json_escape(&req.op),
        json_escape(&req.client_id)
    ));
    if let Some(g) = req.mount_gen {
        out.push_str(&format!(",\"mount_gen\":{g}"));
    }
    if let Some(oid) = &req.op_id {
        out.push_str(&format!(",\"op_id\":\"{}\"", json_escape(oid)));
    }
    if let Some(p) = &req.path {
        out.push_str(&format!(",\"path\":\"{}\"", json_escape(p)));
    }
    if let Some(d) = &req.dst {
        out.push_str(&format!(",\"dst\":\"{}\"", json_escape(d)));
    }
    if req.parents {
        out.push_str(",\"parents\":true");
    }
    if let Some(hex) = &req.data_hex {
        out.push_str(&format!(",\"data_hex\":\"{}\"", json_escape(hex)));
    }
    if let Some(tc) = &req.target_client {
        out.push_str(&format!(",\"target_client\":\"{}\"", json_escape(tc)));
    }
    if req.recursive {
        out.push_str(",\"recursive\":true");
    }
    if let Some(cap) = req.capacity {
        out.push_str(&format!(",\"capacity\":{cap}"));
    }
    if let Some(wid) = req.watch_id {
        out.push_str(&format!(",\"watch_id\":{wid}"));
    }
    if let Some(me) = req.max_events {
        out.push_str(&format!(",\"max_events\":{me}"));
    }
    if let Some(lid) = req.lease_id {
        out.push_str(&format!(",\"lease_id\":{lid}"));
    }
    if let Some(rsn) = &req.reason {
        out.push_str(&format!(",\"reason\":\"{}\"", json_escape(rsn)));
    }
    out.push('}');
    out
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err("odd-length hex payload".into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_owned())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let obj = parse_flat_json_object(json).ok()?;
    match obj.get(key) {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn mark_replayed(cached: &str) -> String {
    if cached.contains("\"replayed\":false") {
        cached.replacen("\"replayed\":false", "\"replayed\":true", 1)
    } else if let Some(prefix) = cached.strip_suffix('}') {
        format!("{prefix},\"replayed\":true}}")
    } else {
        cached.to_owned()
    }
}

fn mark_lease_liveness(reply: &str, still_live: bool) -> String {
    let target = if still_live {
        "\"live\":true"
    } else {
        "\"live\":false"
    };
    if reply.contains("\"live\":true") {
        reply.replacen("\"live\":true", target, 1)
    } else if reply.contains("\"live\":false") {
        reply.replacen("\"live\":false", target, 1)
    } else if let Some(prefix) = reply.strip_suffix('}') {
        format!("{prefix},{target}}}")
    } else {
        reply.to_owned()
    }
}

fn error_json(code: &str, message: &str, mount_gen: u64, durable_seq: u64) -> String {
    format!(
        "{{\"ok\":false,\"code\":\"{}\",\"error\":\"{}\",\"mount_gen\":{},\"durable_seq\":{}}}",
        json_escape(code),
        json_escape(message),
        mount_gen,
        durable_seq
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug)]
enum FlatVal {
    Str(String),
    U64(u64),
    Bool(bool),
}

fn parse_request_json(input: &str) -> Result<SocketRequest, String> {
    let map = parse_flat_json_object(input)?;
    let op = match map.get("op") {
        Some(FlatVal::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err("missing or invalid `op` string".into()),
    };
    let client_id = match map.get("client_id") {
        Some(FlatVal::Str(s)) => s.clone(),
        None => "default".to_owned(),
        _ => return Err("invalid `client_id`".into()),
    };
    let mount_gen = match map.get("mount_gen") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `mount_gen` integer".into()),
    };
    let op_id = match map.get("op_id") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `op_id` string".into()),
    };
    let path = match map.get("path") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `path` string".into()),
    };
    let dst = match map.get("dst") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `dst` string".into()),
    };
    let parents = match map.get("parents") {
        Some(FlatVal::Bool(b)) => *b,
        None => false,
        _ => return Err("invalid `parents` boolean".into()),
    };
    let data_hex = match map.get("data_hex") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `data_hex` string".into()),
    };
    let target_client = match map.get("target_client") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `target_client` string".into()),
    };
    let recursive = match map.get("recursive") {
        Some(FlatVal::Bool(b)) => *b,
        None => false,
        _ => return Err("invalid `recursive` boolean".into()),
    };
    let capacity = match map.get("capacity") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `capacity` integer".into()),
    };
    let watch_id = match map.get("watch_id") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `watch_id` integer".into()),
    };
    let max_events = match map.get("max_events") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `max_events` integer".into()),
    };
    let lease_id = match map.get("lease_id") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `lease_id` integer".into()),
    };
    let reason = match map.get("reason") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `reason` string".into()),
    };
    for k in map.keys() {
        if !matches!(
            k.as_str(),
            "op" | "client_id"
                | "mount_gen"
                | "op_id"
                | "path"
                | "dst"
                | "parents"
                | "data_hex"
                | "target_client"
                | "recursive"
                | "capacity"
                | "watch_id"
                | "max_events"
                | "lease_id"
                | "reason"
        ) {
            return Err(format!("unknown request field `{k}`"));
        }
    }
    Ok(SocketRequest {
        op,
        client_id,
        mount_gen,
        op_id,
        path,
        dst,
        parents,
        data_hex,
        target_client,
        recursive,
        capacity,
        watch_id,
        max_events,
        lease_id,
        reason,
    })
}

/// Strict flat JSON object parser rejecting duplicate keys, trailing garbage, and non-scalar values.
fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, FlatVal>, String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return Err("expected JSON object".into());
    }
    pos += 1;
    let mut out = BTreeMap::new();
    skip_ws(bytes, &mut pos);
    if pos < bytes.len() && bytes[pos] == b'}' {
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err("trailing characters after JSON object".into());
        }
        return Ok(out);
    }
    loop {
        if out.len() >= MAX_JSON_OBJECT_FIELDS {
            return Err(format!(
                "JSON object exceeds maximum of {MAX_JSON_OBJECT_FIELDS} fields"
            ));
        }
        skip_ws(bytes, &mut pos);
        let key = parse_json_str(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b':' {
            return Err("expected ':' after object key".into());
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err("unexpected end of JSON value".into());
        }
        let val = match bytes[pos] {
            b'"' => FlatVal::Str(parse_json_str(bytes, &mut pos)?),
            b't' => {
                if bytes[pos..].starts_with(b"true") {
                    pos += 4;
                    FlatVal::Bool(true)
                } else {
                    return Err("invalid literal".into());
                }
            }
            b'f' => {
                if bytes[pos..].starts_with(b"false") {
                    pos += 5;
                    FlatVal::Bool(false)
                } else {
                    return Err("invalid literal".into());
                }
            }
            b'0'..=b'9' => {
                let start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if bytes[start] == b'0' && pos - start > 1 {
                    return Err("leading zero in JSON number".into());
                }
                let s = std::str::from_utf8(&bytes[start..pos])
                    .map_err(|_| "invalid utf8 number".to_owned())?;
                let n = s
                    .parse::<u64>()
                    .map_err(|_| "integer out of u64 range".to_owned())?;
                FlatVal::U64(n)
            }
            _ => return Err("unsupported JSON value type".into()),
        };
        if out.insert(key.clone(), val).is_some() {
            return Err(format!("duplicate JSON key `{key}`"));
        }
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err("unterminated JSON object".into());
        }
        match bytes[pos] {
            b',' => {
                pos += 1;
            }
            b'}' => {
                pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".into()),
        }
    }
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing characters after JSON object".into());
    }
    Ok(out)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated \\u escape".into());
    }
    let hex =
        std::str::from_utf8(&bytes[*pos..*pos + 4]).map_err(|_| "invalid \\u escape".to_owned())?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid \\u hex".into());
    }
    let code = u32::from_str_radix(hex, 16).map_err(|_| "invalid \\u hex".to_owned())?;
    *pos += 4;
    Ok(code)
}

fn parse_json_str(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return Err("expected JSON string".into());
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        match b {
            b'"' => {
                *pos += 1;
                return Ok(out);
            }
            b'\\' => {
                *pos += 1;
                if *pos >= bytes.len() {
                    return Err("unterminated escape sequence".into());
                }
                let esc = bytes[*pos];
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = parse_hex4(bytes, pos)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if *pos + 2 > bytes.len()
                                || bytes[*pos] != b'\\'
                                || bytes[*pos + 1] != b'u'
                            {
                                return Err("unpaired UTF-16 high surrogate".into());
                            }
                            *pos += 2;
                            let low = parse_hex4(bytes, pos)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate".into());
                            }
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired UTF-16 low surrogate".into());
                        } else {
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("unsupported JSON escape".into()),
                }
            }
            c if c < 0x20 => return Err("unescaped control character in JSON string".into()),
            _ => {
                // Consume the entire contiguous unescaped run in O(run_len) instead of
                // rescanning the tail of the 16 MiB frame per byte (avoids O(N^2) CPU DoS).
                let start = *pos;
                while *pos < bytes.len() {
                    let nb = bytes[*pos];
                    if nb == b'"' || nb == b'\\' || nb < 0x20 {
                        break;
                    }
                    *pos += 1;
                }
                let seg = std::str::from_utf8(&bytes[start..*pos])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                out.push_str(seg);
            }
        }
    }
    Err("unterminated JSON string".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static NEXT_UNIT_SOCK: AtomicUsize = AtomicUsize::new(1);

    struct UnitSock(PathBuf);

    impl UnitSock {
        fn new(tag: &str) -> Self {
            let n = NEXT_UNIT_SOCK.fetch_add(1, Ordering::SeqCst);
            Self(PathBuf::from(format!(
                "/tmp/ffsd-u-{}-{n}-{tag}.sock",
                std::process::id()
            )))
        }
    }

    impl Drop for UnitSock {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort test socket cleanup"
            )]
            let _ = fs::remove_file(&self.0);
        }
    }

    fn wait_ready(sock_path: &Path, server: &thread::ScopedJoinHandle<'_, Result<(), FfsdError>>) {
        let start = Instant::now();
        while !sock_path.exists() {
            assert!(
                !server.is_finished(),
                "server exited before binding {}",
                sock_path.display()
            );
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "timed out waiting for {}",
                sock_path.display()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    struct PanickingVolume {
        inner: Ext4Volume,
        entered_tx: Option<mpsc::SyncSender<()>>,
        proceed_rx: mpsc::Receiver<()>,
    }

    impl ServedVolume for PanickingVolume {
        fn engine(&self) -> BackendEngine {
            self.inner.engine()
        }
        fn block_count(&self) -> u32 {
            self.inner.block_count()
        }
        fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError> {
            self.inner.stat(path)
        }
        fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError> {
            self.inner.list_dir(path)
        }
        fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError> {
            self.inner.read_file(path)
        }
        fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError> {
            self.inner.mkdir(path)
        }
        fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError> {
            self.inner.mkdir_p(path)
        }
        fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
            if path == "/panic.txt" {
                if let Some(tx) = self.entered_tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test harness receiver may have timed out"
                    )]
                    let _ = tx.send(());
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "wait until test queues a second request before panicking"
                )]
                let _ = self.proceed_rx.recv_timeout(Duration::from_secs(5));
                panic!("injected volume panic during write_file");
            }
            self.inner.write_file(path, data)
        }
        fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, FfsdError> {
            self.inner.append_file(path, suffix)
        }
        fn unlink(&mut self, path: &str) -> Result<(), FfsdError> {
            self.inner.unlink(path)
        }
        fn rmdir(&mut self, path: &str) -> Result<(), FfsdError> {
            self.inner.rmdir(path)
        }
        fn rename(&mut self, src: &str, dst: &str) -> Result<(), FfsdError> {
            self.inner.rename(src, dst)
        }
        fn sync(&mut self) -> Result<(), FfsdError> {
            self.inner.sync()
        }
        fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError> {
            self.inner.fsck_validate()
        }
    }

    #[test]
    fn fos_7tr81_panicking_request_unwinds_cleanly_reports_unknown_and_keeps_queued_distinct() {
        let sock = UnitSock::new("panic");
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
        let vol = PanickingVolume {
            inner: Ext4Volume::format_memory(64, "PANIC").expect("format"),
            entered_tx: Some(entered_tx),
            proceed_rx,
        };
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");

        thread::scope(|scope| {
            let sock_ref = &sock.0;
            let server = scope.spawn(move || serve(srv, Path::new("mem"), sock_ref, 3));
            wait_ready(sock_ref, &server);

            let _silent = UnixStream::connect(sock_ref).expect("connect silent client");

            let client_a = scope.spawn(move || {
                send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "write".to_owned(),
                        client_id: "panicker".to_owned(),
                        mount_gen: Some(1),
                        path: Some("/panic.txt".to_owned()),
                        data_hex: Some(encode_hex(b"boom")),
                        ..SocketRequest::default()
                    },
                )
            });
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("panicking volume entered write_file");

            // While `serve` is mid-request on client A, client B enqueues a request that will
            // never be taken from the queue once client A panics.
            let client_b = scope.spawn(move || {
                send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "write".to_owned(),
                        client_id: "queued".to_owned(),
                        mount_gen: Some(1),
                        path: Some("/queued.txt".to_owned()),
                        data_hex: Some(encode_hex(b"never-run")),
                        ..SocketRequest::default()
                    },
                )
            });
            thread::sleep(Duration::from_millis(80));

            let t_panic = Instant::now();
            drop(proceed_tx);

            let rep_a = client_a
                .join()
                .expect("join client A")
                .expect("client A reply");
            assert!(
                rep_a.contains("\"ok\":false")
                    && rep_a.contains("\"code\":\"OUTCOME_UNKNOWN\"")
                    && !rep_a.contains("SERVER_SHUTTING_DOWN"),
                "panicking request must report OUTCOME_UNKNOWN, got: {rep_a}"
            );

            let rep_b = client_b
                .join()
                .expect("join client B")
                .expect("client B reply");
            assert!(
                rep_b.contains("\"ok\":false")
                    && rep_b.contains("\"code\":\"SERVER_SHUTTING_DOWN\"")
                    && !rep_b.contains("OUTCOME_UNKNOWN"),
                "untaken queued request must report SERVER_SHUTTING_DOWN, got: {rep_b}"
            );

            let srv_res = server.join().expect("serve must not unwind-hang");
            assert!(
                srv_res.is_err(),
                "serve must return Err after a request panics, got: {srv_res:?}"
            );
            assert!(
                t_panic.elapsed() < Duration::from_secs(5),
                "server exit after panic with silent peer exceeded bound: {:?}",
                t_panic.elapsed()
            );
        });
    }

    #[test]
    fn fos_7tr81_slow_trickle_reader_hits_cumulative_reply_deadline() {
        let sock = UnitSock::new("slow-deadline");
        let mut vol = Ext4Volume::format_memory(512, "SLOW").expect("format");
        let payload = vec![0xABu8; 1024 * 1024];
        vol.write_file("/big.bin", &payload)
            .expect("seed 1 MiB file");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");

        // Cumulative 300ms I/O deadline with 1 slot: trickling 4 KiB every 30ms would take >15s
        // under a per-write 300ms timeout, so the server must cut off the reply near 300ms and
        // reclaim the slot.
        let io_timeout = Duration::from_millis(300);
        let trickle_done = AtomicBool::new(false);
        thread::scope(|scope| {
            let sock_ref = &sock.0;
            let trickle_done_ref = &trickle_done;
            let server = scope.spawn(move || {
                serve_with_io_timeout(srv, Path::new("mem"), sock_ref, 1, io_timeout)
            });
            wait_ready(sock_ref, &server);

            let (started_tx, started_rx) = mpsc::sync_channel(1);
            let slow_reader = scope.spawn(move || {
                let mut stream = UnixStream::connect(sock_ref).expect("connect slow reader");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("set timeout");
                let req = encode_request_json(&SocketRequest {
                    op: "cat".to_owned(),
                    client_id: "trickler".to_owned(),
                    mount_gen: Some(1),
                    path: Some("/big.bin".to_owned()),
                    ..SocketRequest::default()
                });
                stream.write_all(req.as_bytes()).expect("write req");
                stream.write_all(b"\n").expect("write nl");
                stream.flush().expect("flush req");

                let mut buf = [0u8; 4096];
                let mut total = 0usize;
                let first = stream.read(&mut buf[..64]).expect("initial bytes");
                assert!(first > 0, "expected reply streaming to begin");
                total += first;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "notify test thread that reply streaming began"
                )]
                let _ = started_tx.send(());

                loop {
                    if !trickle_done_ref.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(30));
                    }
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => break,
                        Err(e) => panic!("unexpected slow-reader error: {e}"),
                    }
                }
                total
            });

            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("slow reader started receiving");
            let t_reclaim = Instant::now();
            let mut ping_ok = false;
            while t_reclaim.elapsed() < Duration::from_secs(4) {
                let rep = send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "ping".to_owned(),
                        client_id: "after-slow".to_owned(),
                        mount_gen: Some(1),
                        ..SocketRequest::default()
                    },
                )
                .expect("ping while waiting for slow-reader cutoff");
                if rep.contains("\"ok\":true") {
                    ping_ok = true;
                    break;
                }
                assert!(
                    rep.contains("\"code\":\"SERVER_BUSY\""),
                    "unexpected reply while slow reader held slot: {rep}"
                );
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                ping_ok,
                "slow trickle reader was not cut off by cumulative reply deadline"
            );
            trickle_done.store(true, Ordering::Release);

            let sd = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("shutdown");
            assert!(sd.contains("\"ok\":true"), "shutdown failed: {sd}");
            server.join().expect("join server").expect("clean exit");

            let received = slow_reader.join().expect("join slow reader");
            assert!(
                received < payload.len() * 2,
                "expected truncated reply after cumulative deadline, received {received} bytes"
            );
        });
    }

    #[test]
    fn fos_7tr81_shutdown_exits_promptly_when_socket_file_unlinked() {
        let sock = UnitSock::new("unlink-sd");
        let vol = Ext4Volume::format_memory(64, "UNLINK").expect("format");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let sock_path = sock.0.clone();
        let handle = thread::spawn(move || {
            let res = serve(srv, Path::new("mem"), &sock_path, 2);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test may have already timed out waiting for server exit"
            )]
            let _ = done_tx.send(res);
        });
        let start = Instant::now();
        while !sock.0.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out waiting for socket bind"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let mut client = UnixStream::connect(&sock.0).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        // Unlink the runtime socket path while a client is already connected.
        fs::remove_file(&sock.0).expect("unlink sock while client connected");

        let req = encode_request_json(&SocketRequest {
            op: "shutdown".to_owned(),
            client_id: "admin".to_owned(),
            mount_gen: Some(1),
            ..SocketRequest::default()
        });
        client.write_all(req.as_bytes()).expect("write shutdown");
        client.write_all(b"\n").expect("write nl");
        client.flush().expect("flush");
        let mut reply = String::new();
        BufReader::new(client)
            .read_line(&mut reply)
            .expect("read shutdown reply");
        assert!(reply.contains("\"ok\":true"), "unexpected reply: {reply}");

        let res = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("serve hung after shutdown with unlinked socket");
        res.expect("clean server exit");
        handle.join().expect("join server thread");
    }

    #[test]
    fn fos_7tr81_300_client_burst_delivers_server_busy_without_reset() {
        let sock = UnitSock::new("burst300");
        let vol = Ext4Volume::format_memory(64, "BURST").expect("format");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");
        let large_hex = encode_hex(&vec![0x5Au8; 512 * 1024]); // ~1 MiB JSON request frame

        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let srv_sock = sock.0.clone();
        let server_handle = thread::spawn(move || {
            let res = serve(srv, Path::new("mem"), &srv_sock, 2);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test may have already timed out waiting for server exit"
            )]
            let _ = done_tx.send(res);
        });
        let start = Instant::now();
        while !sock.0.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out waiting for burst socket bind"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // Occupy both worker slots with silent open connections.
        let mut holders = Vec::new();
        for _ in 0..2 {
            let s = UnixStream::connect(&sock.0).expect("connect holder");
            holders.push(s);
        }
        thread::sleep(Duration::from_millis(20));

        let t_burst = Instant::now();
        // Hold 280 non-closing refused clients open concurrently (4x+ old refusal_tx cap 64).
        let mut idle_refused = Vec::with_capacity(280);
        for _ in 0..280 {
            let s = UnixStream::connect(&sock.0).expect("connect idle refused client");
            s.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            idle_refused.push(s);
        }
        thread::sleep(Duration::from_millis(20));

        // Launch 20 concurrent 1 MiB writers (total 2 + 280 + 20 = 302 clients, 300 refused),
        // each bounded by a 3s socket timeout and reported over a channel so no failure can hang.
        let (res_tx, res_rx) = mpsc::channel();
        for idx in 0..20 {
            let tx = res_tx.clone();
            let sp = sock.0.clone();
            let hex = large_hex.clone();
            thread::spawn(move || {
                let res = send_client_request_with_timeout(
                    &sp,
                    &SocketRequest {
                        op: "write".to_owned(),
                        client_id: format!("burst-big-{idx}"),
                        mount_gen: Some(1),
                        path: Some(format!("/b{idx}.bin")),
                        data_hex: Some(hex),
                        ..SocketRequest::default()
                    },
                    Duration::from_secs(3),
                );
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test may have timed out waiting for burst results"
                )]
                let _ = tx.send((idx, res));
            });
        }
        drop(res_tx);

        let mut failures = Vec::new();
        let collect_deadline = Instant::now() + Duration::from_secs(5);
        let mut received_big = 0usize;
        while received_big < 20 {
            let Some(rem) = collect_deadline.checked_duration_since(Instant::now()) else {
                failures.push(format!(
                    "timed out waiting for 1 MiB burst replies ({received_big}/20 received)"
                ));
                break;
            };
            match res_rx.recv_timeout(rem) {
                Ok((idx, Ok(rep))) => {
                    received_big += 1;
                    if !(rep.contains("\"ok\":false") && rep.contains("\"code\":\"SERVER_BUSY\"")) {
                        failures.push(format!(
                            "1 MiB burst client {idx} got unexpected reply: {rep}"
                        ));
                    }
                }
                Ok((idx, Err(e))) => {
                    received_big += 1;
                    failures.push(format!(
                        "1 MiB burst client {idx} failed instead of receiving SERVER_BUSY: {e}"
                    ));
                }
                Err(_) => {
                    failures.push(format!(
                        "timed out waiting for 1 MiB burst replies ({received_big}/20 received)"
                    ));
                    break;
                }
            }
        }
        // Verify every non-closing client receives its typed SERVER_BUSY frame promptly even while
        // all other refused clients stay open (reading in reverse catches head-of-line stalls in
        // `refusal_loop` where client #63 would wait ~6.3s behind #0..#62).
        for (idx, s) in idle_refused.iter_mut().enumerate().rev() {
            let mut line = String::new();
            match BufReader::new(s).read_line(&mut line) {
                Ok(_) => {
                    if !(line.contains("\"ok\":false") && line.contains("\"code\":\"SERVER_BUSY\""))
                    {
                        failures.push(format!(
                            "idle refused client {idx} got unexpected reply: {line}"
                        ));
                    }
                }
                Err(e) => {
                    failures.push(format!("idle refused client {idx} read failed: {e}"));
                    break;
                }
            }
        }
        drop(idle_refused);
        let elapsed = t_burst.elapsed();

        assert!(
            failures.is_empty(),
            "300-client refusal burst failures ({}): {}",
            failures.len(),
            failures[0]
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "300-client refusal burst stalled: {elapsed:?}"
        );

        drop(holders);
        let sd_start = Instant::now();
        let mut sd_ok = false;
        while sd_start.elapsed() < Duration::from_secs(3) {
            if let Ok(sd) = send_client_request_with_timeout(
                &sock.0,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
                Duration::from_secs(1),
            ) && sd.contains("\"ok\":true")
            {
                sd_ok = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(sd_ok, "shutdown after burst did not succeed");
        let srv_res = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("server hung after burst shutdown");
        srv_res.expect("clean server exit");
        server_handle.join().expect("join server thread");
    }

    #[test]
    fn refusal_loop_flushes_queued_refusals_before_shutdown_exit() {
        let coord = ServerCoordination {
            max_clients: 1,
            mount_gen: 1,
            io_timeout: Duration::from_secs(2),
            sock_path: PathBuf::from("/tmp/ffsd-audit-1a-unused.sock"),
            wake_sock_path: PathBuf::from("/tmp/ffsd-audit-1a-wake.sock"),
            shutdown: AtomicBool::new(true),
            accept_exited: AtomicBool::new(false),
            wake_sent: AtomicBool::new(false),
            durable_seq: AtomicU64::new(0),
            slots: Mutex::new(SlotQueue {
                queue: VecDeque::new(),
                active: 0,
                closed: true,
            }),
            slot_cv: Condvar::new(),
        };
        let (refusal_tx, refusal_rx) = mpsc::sync_channel::<RefusalJob>(REFUSAL_QUEUE_CAPACITY);
        let mut peers = Vec::new();
        for _ in 0..3 {
            let (server_end, client_end) = UnixStream::pair().expect("socketpair");
            client_end
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            refusal_tx
                .try_send(RefusalJob {
                    stream: server_end,
                    code: "SERVER_BUSY",
                    message: "concurrent client limit (1) reached".to_owned(),
                    durable_seq: 0,
                })
                .expect("enqueue refusal job");
            peers.push(client_end);
        }
        drop(refusal_tx);

        // `refusal_loop` must flush already-queued `RefusalJob`s instead of dropping `refusal_rx`.
        refusal_loop(&coord, refusal_rx);

        for (idx, peer) in peers.into_iter().enumerate() {
            let mut line = String::new();
            let n = BufReader::new(peer)
                .read_line(&mut line)
                .expect("read refusal line");
            assert!(
                n > 0
                    && line.contains("\"ok\":false")
                    && (line.contains("\"code\":\"SERVER_BUSY\"")
                        || line.contains("\"code\":\"SERVER_SHUTTING_DOWN\"")),
                "queued refused client {idx} got EOF / no typed refusal on shutdown: n={n} line={line:?}"
            );
        }
    }

    #[test]
    fn burst_532_refusals_deliver_server_busy_without_reset() {
        let sock = UnitSock::new("burst532");
        let vol = Ext4Volume::format_memory(64, "BURST532").expect("format");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");
        let large_hex = encode_hex(&vec![0x5Au8; 512 * 1024]); // ~1 MiB JSON request frame

        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let srv_sock = sock.0.clone();
        let server_handle = thread::spawn(move || {
            let res = serve(srv, Path::new("mem"), &srv_sock, 2);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test may have already timed out waiting for server exit"
            )]
            let _ = done_tx.send(res);
        });
        let start = Instant::now();
        while !sock.0.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out waiting for burst532 socket bind"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let mut holders = Vec::new();
        for _ in 0..2 {
            holders.push(UnixStream::connect(&sock.0).expect("connect holder"));
        }
        thread::sleep(Duration::from_millis(20));

        // Start 20 concurrent 1 MiB writers FIRST so their `last_progress` is older, then open
        // 512 idle refused clients right behind them to exceed `REFUSAL_MAX_ACTIVE = 512`.
        let (res_tx, res_rx) = mpsc::channel();
        for idx in 0..20 {
            let tx = res_tx.clone();
            let sp = sock.0.clone();
            let hex = large_hex.clone();
            thread::spawn(move || {
                let res = send_client_request_with_timeout(
                    &sp,
                    &SocketRequest {
                        op: "write".to_owned(),
                        client_id: format!("big532-{idx}"),
                        mount_gen: Some(1),
                        path: Some(format!("/b{idx}.bin")),
                        data_hex: Some(hex),
                        ..SocketRequest::default()
                    },
                    Duration::from_secs(3),
                );
                #[expect(clippy::let_underscore_must_use, reason = "test may have timed out")]
                let _ = tx.send((idx, res));
            });
        }
        drop(res_tx);

        let mut idle_refused = Vec::with_capacity(512);
        for idx in 0..512 {
            match UnixStream::connect(&sock.0) {
                Ok(s) => {
                    s.set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("set read timeout");
                    idle_refused.push(s);
                }
                Err(e) if e.raw_os_error() == Some(24) => {
                    panic!(
                        "hit EMFILE at idle client {idx}; open fd limit too low for 532 clients"
                    );
                }
                Err(e) => panic!("idle connect {idx} failed: {e}"),
            }
        }

        let mut failures = Vec::new();
        let collect_deadline = Instant::now() + Duration::from_secs(5);
        let mut received_big = 0usize;
        while received_big < 20 {
            let Some(rem) = collect_deadline.checked_duration_since(Instant::now()) else {
                failures.push(format!("timed out ({received_big}/20 big replies)"));
                break;
            };
            match res_rx.recv_timeout(rem) {
                Ok((idx, Ok(rep))) => {
                    received_big += 1;
                    if !(rep.contains("\"ok\":false") && rep.contains("\"code\":\"SERVER_BUSY\"")) {
                        failures.push(format!("big {idx} unexpected reply: {rep}"));
                    }
                }
                Ok((idx, Err(e))) => {
                    received_big += 1;
                    failures.push(format!("big {idx} failed instead of SERVER_BUSY: {e}"));
                }
                Err(_) => {
                    failures.push(format!("timed out ({received_big}/20 big replies)"));
                    break;
                }
            }
        }
        for (idx, s) in idle_refused.iter_mut().enumerate().rev() {
            let mut line = String::new();
            match BufReader::new(s).read_line(&mut line) {
                Ok(n) if n > 0 => {
                    if !(line.contains("\"ok\":false") && line.contains("\"code\":\"SERVER_BUSY\""))
                    {
                        failures.push(format!("idle {idx} unexpected reply: {line}"));
                    }
                }
                Ok(_) => {
                    failures.push(format!("idle {idx} got EOF (0 bytes)"));
                    break;
                }
                Err(e) => {
                    failures.push(format!("idle {idx} read failed: {e}"));
                    break;
                }
            }
        }
        drop(idle_refused);
        drop(holders);

        let sd_start = Instant::now();
        while sd_start.elapsed() < Duration::from_secs(3) {
            if let Ok(sd) = send_client_request_with_timeout(
                &sock.0,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
                Duration::from_secs(1),
            ) && sd.contains("\"ok\":true")
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            done_rx.recv_timeout(Duration::from_secs(3)).is_ok(),
            "server hung after 532-client refusal burst shutdown"
        );
        server_handle.join().expect("join burst532 server thread");

        assert!(
            failures.is_empty(),
            "532-client refusal burst failures ({}): {}",
            failures.len(),
            failures[0]
        );
    }

    #[test]
    fn shutdown_does_not_unlink_replaced_socket_path() {
        let sock = UnitSock::new("replace-sock");
        let vol1 = Ext4Volume::format_memory(64, "SRV1").expect("format 1");
        let srv1 = Ext4SocketServer::serving(vol1, 1).expect("serving 1");
        let vol2 = Ext4Volume::format_memory(64, "SRV2").expect("format 2");
        let srv2 = Ext4SocketServer::serving(vol2, 2).expect("serving 2");

        thread::scope(|scope| {
            let sock_ref = &sock.0;
            let s1 = scope.spawn(move || serve(srv1, Path::new("mem1"), sock_ref, 2));
            wait_ready(sock_ref, &s1);

            // Connect a client to Server 1, then unlink `sock` externally and start Server 2 at `sock`.
            let mut c1 = UnixStream::connect(sock_ref).expect("connect s1");
            c1.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set read timeout");
            fs::remove_file(sock_ref).expect("external unlink of sock");

            let s2 = scope.spawn(move || serve(srv2, Path::new("mem2"), sock_ref, 2));
            wait_ready(sock_ref, &s2);

            // Pre-connect an admin shutdown channel to Server 2 so Server 2 can always exit
            // cleanly even if Server 1 deletes `sock_ref`.
            let mut c2 = UnixStream::connect(sock_ref).expect("connect s2 admin");
            c2.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set c2 read timeout");

            // Shut down Server 1; Server 1's cleanup must NOT unlink Server 2's live socket!
            let sd1 = encode_request_json(&SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin1".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            });
            c1.write_all(sd1.as_bytes()).expect("write sd1");
            c1.write_all(b"\n").expect("write nl");
            c1.flush().expect("flush");
            let mut rep1 = String::new();
            BufReader::new(c1)
                .read_line(&mut rep1)
                .expect("read sd1 reply");
            assert!(rep1.contains("\"ok\":true"), "sd1 failed: {rep1}");
            s1.join().expect("join s1").expect("s1 clean exit");

            // Probe Server 2 at `sock_ref`, then shut down Server 2 cleanly via `c2`.
            let ping2 = send_client_request_with_timeout(
                sock_ref,
                &SocketRequest {
                    op: "ping".to_owned(),
                    client_id: "probe2".to_owned(),
                    mount_gen: Some(2),
                    ..SocketRequest::default()
                },
                Duration::from_secs(2),
            );
            let sd2 = encode_request_json(&SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin2".to_owned(),
                mount_gen: Some(2),
                ..SocketRequest::default()
            });
            c2.write_all(sd2.as_bytes()).expect("write sd2");
            c2.write_all(b"\n").expect("write nl");
            c2.flush().expect("flush");
            let mut rep2 = String::new();
            BufReader::new(c2)
                .read_line(&mut rep2)
                .expect("read sd2 reply");
            assert!(rep2.contains("\"ok\":true"), "sd2 failed: {rep2}");
            s2.join().expect("join s2").expect("s2 clean exit");

            assert!(
                ping2.as_ref().is_ok_and(|r| r.contains("\"ok\":true")),
                "Server 1 shutdown deleted Server 2's replacement socket path: {ping2:?}"
            );
        });
    }

    #[test]
    fn oversized_lease_acquire_refused_before_mutating_without_frame_too_large() {
        let sock = UnitSock::new("lease-lie");
        let mut vol = Ext4Volume::format_memory(64, "LEASELIE").expect("format");
        vol.mkdir("/leased").expect("mkdir /leased");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");

        thread::scope(|scope| {
            let sock_ref = &sock.0;
            let server = scope.spawn(move || serve(srv, Path::new("mem"), sock_ref, 2));
            wait_ready(sock_ref, &server);

            let req = SocketRequest {
                op: "lease_acquire".to_owned(),
                client_id: "c1".to_owned(),
                mount_gen: Some(1),
                op_id: Some("op-lease-big".to_owned()),
                path: Some("/leased".to_owned()),
                reason: Some("a".repeat(MAX_FRAME_BYTES - 150)),
                ..SocketRequest::default()
            };
            let rep = send_client_request_with_timeout(sock_ref, &req, Duration::from_secs(5))
                .expect("send lease_acquire");

            // Because the server refused the oversized lease_acquire, `/leased` MUST NOT be fenced
            // against another client's write.
            let write_rep = send_client_request_with_timeout(
                sock_ref,
                &SocketRequest {
                    op: "write".to_owned(),
                    client_id: "c2".to_owned(),
                    mount_gen: Some(1),
                    path: Some("/leased/file.txt".to_owned()),
                    data_hex: Some(encode_hex(b"hello")),
                    ..SocketRequest::default()
                },
                Duration::from_secs(2),
            )
            .expect("send write from c2");

            let sd_rep = send_client_request_with_timeout(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
                Duration::from_secs(2),
            )
            .expect("shutdown after lease_acquire");
            assert!(sd_rep.contains("\"ok\":true"), "shutdown failed: {sd_rep}");
            server.join().expect("join").expect("clean exit");

            assert!(
                rep.contains("\"ok\":false")
                    && rep.contains("\"code\":\"BAD_REQUEST\"")
                    && !rep.contains("\"code\":\"FRAME_TOO_LARGE\""),
                "oversized lease_acquire must fail pre-mutation with BAD_REQUEST (never FRAME_TOO_LARGE), got: {rep}"
            );
            assert!(
                write_rep.contains("\"ok\":true")
                    && !write_rep.contains("\"code\":\"LEASE_CONFLICT\""),
                "refused lease_acquire must not acquire or fence a lease: {write_rep}"
            );
        });
    }

    #[test]
    fn fos_7tr81_the_longest_client_name_can_write_with_the_operation_ids_of_the_shell() {
        let sock = UnitSock::new("long-name");
        let vol = Ext4Volume::format_memory(64, "LONGNAME").expect("format");
        let srv = Ext4SocketServer::serving(vol, 1).expect("serving");
        let name = "c".repeat(MAX_CLIENT_ID_BYTES);

        thread::scope(|scope| {
            let sock_ref = &sock.0;
            let server = scope.spawn(move || serve(srv, Path::new("mem"), sock_ref, 2));
            wait_ready(sock_ref, &server);
            let ask = |op: &str, op_id: Option<String>, data: Option<&[u8]>| {
                let req = SocketRequest {
                    op: op.to_owned(),
                    client_id: name.clone(),
                    mount_gen: Some(1),
                    op_id,
                    path: (op != "shutdown").then(|| "/a.txt".to_owned()),
                    data_hex: data.map(encode_hex),
                    ..SocketRequest::default()
                };
                send_client_request_with_timeout(sock_ref, &req, Duration::from_secs(5))
                    .expect("send")
            };

            // The shell makes its ids as `{client}-{process}-{operation}-{count}`.
            let longest = format!("{name}-{}-lease_acquire-{}", u32::MAX, u64::MAX);
            let written = ask("write", Some(longest), Some(b"first"));
            let too_long = "o".repeat(MAX_OP_ID_BYTES + 1);
            let refused = ask("write", Some(too_long), Some(b"second"));
            let read = ask("cat", None, None);
            let ended = ask("shutdown", None, None);
            server.join().expect("join").expect("clean exit");

            assert!(written.contains("\"ok\":true"), "{written}");
            assert!(refused.contains("\"code\":\"BAD_REQUEST\""), "{refused}");
            assert!(read.contains(&encode_hex(b"first")), "{read}");
            assert!(ended.contains("\"ok\":true"), "{ended}");
        });
    }

    #[test]
    fn watch_poll_splits_oversized_reply_without_dropping_events() {
        let vol = Ext4Volume::format_memory(64, "WPOLL").expect("format");
        let mut srv = Ext4SocketServer::serving(vol, 1).expect("serving");

        // Register a recursive watch with maximum capacity (4096).
        let reg = srv.handle_request(SocketRequest {
            op: "watch_register".to_owned(),
            client_id: "watcher".to_owned(),
            mount_gen: Some(1),
            path: Some("/".to_owned()),
            recursive: true,
            capacity: Some(MAX_WATCH_CAPACITY as u64),
            ..SocketRequest::default()
        });
        assert!(reg.contains("\"ok\":true"), "watch_register failed: {reg}");

        // Build a 4000-byte valid path (16 nested 249-byte segments <= MAX_PATH_BYTES) and
        // enqueue 4096 change events so their combined JSON exceeds MAX_FRAME_BYTES (16 MiB).
        let mut long_path = String::new();
        for i in 0..16usize {
            long_path.push('/');
            long_path.push_str(&format!("{i:02}_"));
            long_path.push_str(&"p".repeat(246));
        }
        assert!(long_path.len() <= MAX_PATH_BYTES && long_path.len() >= 3900);

        let total_events = MAX_WATCH_CAPACITY;
        for idx in 0..total_events {
            srv.publish_change(
                100 + idx as u64,
                ChangeKind::Modified {
                    path: long_path.clone(),
                    content_digest: format!("blake3:{:064x}", idx),
                },
            );
        }

        // Poll repeatedly without `max_events`; every reply must fit within MAX_FRAME_BYTES,
        // the first reply must report `remaining > 0`, and all 4096 events must be delivered in
        // strict sequence order with zero loss.
        let mut polls = 0usize;
        let mut delivered_seqs: Vec<u64> = Vec::with_capacity(total_events);
        loop {
            let rep = srv.handle_request(SocketRequest {
                op: "watch_poll".to_owned(),
                client_id: "watcher".to_owned(),
                mount_gen: Some(1),
                watch_id: Some(1),
                ..SocketRequest::default()
            });
            polls += 1;
            assert!(
                rep.len() < MAX_FRAME_BYTES,
                "watch_poll reply #{polls} exceeded MAX_FRAME_BYTES ({} bytes)",
                rep.len() + 1
            );
            assert!(
                rep.contains("\"ok\":true") && rep.contains("\"delivery\":\"events\""),
                "watch_poll #{polls} must deliver events without FRAME_TOO_LARGE: {}",
                &rep[..rep.len().min(200)]
            );
            for part in rep.split("{\"seq\":").skip(1) {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                delivered_seqs.push(digits.parse::<u64>().expect("parse event seq"));
            }
            if rep.contains("\"remaining\":0,") {
                break;
            }
            assert!(polls <= 10, "watch_poll made insufficient progress");
        }
        assert!(
            polls >= 2,
            "expected multi-page watch_poll split across >= 2 replies, got {polls}"
        );
        let expected_seqs: Vec<u64> = (1..=(total_events as u64)).collect();
        assert_eq!(
            delivered_seqs, expected_seqs,
            "watch_poll dropped or reordered events across split replies"
        );

        // Regression: early returns inside `handle_request` (e.g., missing path refusal
        // or `watch_poll` rescan_required) MUST still call `clear_active_op()` so no stale
        // op_id/client_id attribution leaks into subsequent volume operations.
        struct TrackingVolume {
            inner: Ext4Volume,
            active: Option<(String, String, String, u64)>,
            clear_calls: usize,
        }
        impl ServedVolume for TrackingVolume {
            fn engine(&self) -> BackendEngine {
                self.inner.engine()
            }
            fn block_count(&self) -> u32 {
                self.inner.block_count()
            }
            fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError> {
                self.inner.stat(path)
            }
            fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError> {
                self.inner.list_dir(path)
            }
            fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError> {
                self.inner.read_file(path)
            }
            fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError> {
                self.inner.mkdir(path)
            }
            fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError> {
                self.inner.mkdir_p(path)
            }
            fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
                self.inner.write_file(path, data)
            }
            fn append_file(&mut self, path: &str, suffix: &[u8]) -> Result<u32, FfsdError> {
                self.inner.append_file(path, suffix)
            }
            fn unlink(&mut self, path: &str) -> Result<(), FfsdError> {
                self.inner.unlink(path)
            }
            fn rmdir(&mut self, path: &str) -> Result<(), FfsdError> {
                self.inner.rmdir(path)
            }
            fn rename(&mut self, src: &str, dst: &str) -> Result<(), FfsdError> {
                self.inner.rename(src, dst)
            }
            fn sync(&mut self) -> Result<(), FfsdError> {
                self.inner.sync()
            }
            fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError> {
                self.inner.fsck_validate()
            }
            fn set_active_op(&mut self, op: String, client: String, name: String, mount_gen: u64) {
                self.active = Some((op, client, name, mount_gen));
            }
            fn clear_active_op(&mut self) {
                self.active = None;
                self.clear_calls += 1;
            }
        }
        let tracked = TrackingVolume {
            inner: Ext4Volume::format_memory(64, "TRACK").expect("format"),
            active: None,
            clear_calls: 0,
        };
        let mut tsrv = Ext4SocketServer::serving(tracked, 1).expect("serving");
        let bad_mkdir = tsrv.handle_request(SocketRequest {
            op: "mkdir".to_owned(),
            client_id: "early-ret".to_owned(),
            mount_gen: Some(1),
            op_id: Some("leaked-op".to_owned()),
            path: None,
            ..SocketRequest::default()
        });
        assert!(
            bad_mkdir.contains("\"code\":\"BAD_REQUEST\""),
            "{bad_mkdir}"
        );
        assert!(
            tsrv.volume().active.is_none(),
            "early-return refused request leaked stale active_op"
        );
        assert_eq!(tsrv.volume().clear_calls, 1);

        // Batch F2 regressions (H1, H2, M1):
        // H2: oversized JSON object (>MAX_JSON_OBJECT_FIELDS) fails fast with BAD_REQUEST.
        let mut wide = String::from("{");
        for i in 0..(MAX_JSON_OBJECT_FIELDS + 32) {
            if i > 0 {
                wide.push(',');
            }
            wide.push_str(&format!("\"k{i}\":{i}"));
        }
        wide.push('}');
        let wide_resp = tsrv.handle_line(&wide);
        assert!(
            wide_resp.contains("\"code\":\"BAD_REQUEST\""),
            "{wide_resp}"
        );

        // M1: cancel_client with explicit empty/whitespace target_client returns BAD_REQUEST
        // without self-cancelling the caller.
        for bad_target in ["", "   "] {
            let resp = tsrv.handle_request(SocketRequest {
                op: "cancel_client".to_owned(),
                client_id: "admin".to_owned(),
                mount_gen: Some(1),
                target_client: Some(bad_target.to_owned()),
                ..SocketRequest::default()
            });
            assert!(resp.contains("\"code\":\"BAD_REQUEST\""), "{resp}");
        }
        let ping_admin = tsrv.handle_request(SocketRequest {
            op: "ping".to_owned(),
            client_id: "admin".to_owned(),
            mount_gen: Some(1),
            ..SocketRequest::default()
        });
        assert!(ping_admin.contains("\"ok\":true"), "{ping_admin}");

        // H1: another client executing >MAX_APPLIED_OPS ops must NOT evict victim's idempotency
        // receipts (append retry stays replayed; released lease retry stays live:false).
        let r_app = tsrv.handle_request(SocketRequest {
            op: "append".to_owned(),
            client_id: "victim".to_owned(),
            mount_gen: Some(1),
            op_id: Some("v-app-1".to_owned()),
            path: Some("/ledger.log".to_owned()),
            data_hex: Some("41".to_owned()),
            ..SocketRequest::default()
        });
        assert!(r_app.contains("\"ok\":true"), "{r_app}");
        let r_acq = tsrv.handle_request(SocketRequest {
            op: "lease_acquire".to_owned(),
            client_id: "victim".to_owned(),
            mount_gen: Some(1),
            op_id: Some("v-lease-1".to_owned()),
            path: Some("/repo".to_owned()),
            ..SocketRequest::default()
        });
        let lid = match parse_flat_json_object(&r_acq)
            .expect("parse lease")
            .get("lease_id")
        {
            Some(FlatVal::U64(id)) => *id,
            other => panic!("missing lease_id: {other:?}"),
        };
        let r_rel = tsrv.handle_request(SocketRequest {
            op: "lease_release".to_owned(),
            client_id: "victim".to_owned(),
            mount_gen: Some(1),
            lease_id: Some(lid),
            ..SocketRequest::default()
        });
        assert!(r_rel.contains("\"ok\":true"), "{r_rel}");
        for i in 0..(MAX_APPLIED_OPS + 16) {
            let acq = tsrv.handle_request(SocketRequest {
                op: "lease_acquire".to_owned(),
                client_id: "host:zone:noisy:r1".to_owned(),
                mount_gen: Some(1),
                op_id: Some(format!("noisy-{i}")),
                path: Some("/noisy".to_owned()),
                ..SocketRequest::default()
            });
            let n_lid = match parse_flat_json_object(&acq)
                .expect("parse noisy lease")
                .get("lease_id")
            {
                Some(FlatVal::U64(id)) => *id,
                other => panic!("missing noisy lease_id: {other:?}"),
            };
            let rel = tsrv.handle_request(SocketRequest {
                op: "lease_release".to_owned(),
                client_id: "host:zone:noisy:r1".to_owned(),
                mount_gen: Some(1),
                lease_id: Some(n_lid),
                ..SocketRequest::default()
            });
            assert!(rel.contains("\"ok\":true"), "{rel}");
        }
        let r_app_retry = tsrv.handle_request(SocketRequest {
            op: "append".to_owned(),
            client_id: "victim".to_owned(),
            mount_gen: Some(1),
            op_id: Some("v-app-1".to_owned()),
            path: Some("/ledger.log".to_owned()),
            data_hex: Some("41".to_owned()),
            ..SocketRequest::default()
        });
        assert!(r_app_retry.contains("\"replayed\":true"), "{r_app_retry}");
        assert_eq!(tsrv.volume().inner.read_file("/ledger.log").unwrap(), b"A");
        let r_lease_retry = tsrv.handle_request(SocketRequest {
            op: "lease_acquire".to_owned(),
            client_id: "victim".to_owned(),
            mount_gen: Some(1),
            op_id: Some("v-lease-1".to_owned()),
            path: Some("/repo".to_owned()),
            ..SocketRequest::default()
        });
        assert!(
            r_lease_retry.contains("\"replayed\":true") && r_lease_retry.contains("\"live\":false"),
            "{r_lease_retry}"
        );
        assert_eq!(tsrv.active_lease_count(), 0);
    }

    #[test]
    fn fos_59656_ffsd_check_unix_socket_path_exact_and_one_over() {
        let exact = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES - 1));
        assert_eq!(exact.len(), UNIX_SOCKET_PATH_MAX_BYTES);
        check_unix_socket_path(Path::new(&exact)).expect("exact-fit path must be accepted");

        let over = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES));
        assert_eq!(over.len(), UNIX_SOCKET_PATH_MAX_BYTES + 1);
        let err = check_unix_socket_path(Path::new(&over))
            .expect_err("path 1 byte over limit must be refused");
        match &err {
            FfsdError::SocketPathTooLong { path, len, limit } => {
                assert_eq!(path, &over);
                assert_eq!(*len, UNIX_SOCKET_PATH_MAX_BYTES + 1);
                assert_eq!(*limit, UNIX_SOCKET_PATH_MAX_BYTES);
            }
            other => panic!("expected SocketPathTooLong, got {other:?}"),
        }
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

        // Serve preflight accepts an exact-fit `<dir>/ffsd.sock` (staging `<dir>/.f0/s`
        // is 4 bytes shorter) and refuses a 1-byte-basename exact-fit path whose private
        // staging socket `<dir>/.f0/s` would exceed `UNIX_SOCKET_PATH_MAX_BYTES`.
        let exact_named = format!("/{}/ffsd.sock", "d".repeat(UNIX_SOCKET_PATH_MAX_BYTES - 11));
        assert_eq!(exact_named.len(), UNIX_SOCKET_PATH_MAX_BYTES);
        check_serve_unix_socket_path(Path::new(&exact_named))
            .expect("exact-fit <dir>/ffsd.sock must pass serve preflight");

        let tiny_basename = format!("/{}/s", "d".repeat(UNIX_SOCKET_PATH_MAX_BYTES - 3));
        assert_eq!(tiny_basename.len(), UNIX_SOCKET_PATH_MAX_BYTES);
        check_unix_socket_path(Path::new(&tiny_basename))
            .expect("client connect accepts exact-fit path");
        assert!(matches!(
            check_serve_unix_socket_path(Path::new(&tiny_basename)),
            Err(FfsdError::SocketPathTooLong { len, limit, .. })
                if len == UNIX_SOCKET_PATH_MAX_BYTES + 4 && limit == UNIX_SOCKET_PATH_MAX_BYTES
        ));
    }
}
