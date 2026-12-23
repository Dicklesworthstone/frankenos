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
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_SOCKET_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Hard upper bound on any single request or response JSON frame (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum bounded event queue capacity per registered socket watch (`STO.07`).
pub const MAX_WATCH_CAPACITY: usize = 4096;
/// Default bounded event queue capacity when omitted in `watch_register`.
pub const DEFAULT_WATCH_CAPACITY: usize = 64;
/// Maximum simultaneous watches owned by a single client activation (`FOS-INV-50`).
pub const MAX_WATCHES_PER_CLIENT: usize = 64;
/// Maximum simultaneous exclusive path leases owned by a single client activation (`STO.14`).
pub const MAX_LEASES_PER_CLIENT: usize = 64;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(30);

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
                self.matches_path(old_path) || self.matches_path(new_path)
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
    applied_ops: BTreeMap<String, AppliedOp>,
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
        let mut vol = Ext4Volume::open_file(image_path)?;
        let report = vol.fsck_validate()?;
        if !report.valid {
            return Err(FfsdError::OracleViolation(
                "ext4 fsck_validate reported invalid volume".into(),
            ));
        }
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
            applied_ops: BTreeMap::new(),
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
        let is_cancelled = self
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
        let req_fp = request_fingerprint(&req);
        if is_mutating
            && let Some(op_id) = req.op_id.as_deref()
            && !op_id.is_empty()
        {
            let dedup_key = format!("{}:{}:{op_id}", req.client_id.len(), req.client_id);
            if let Some(saved) = self.applied_ops.get(&dedup_key) {
                if saved.fingerprint == req_fp {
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

        let response = match req.op.as_str() {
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
                        if req.parents {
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
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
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
                Err(e) => error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq),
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
                Err(e) => error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq),
            },
            "trace_summary" => {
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
                if owned_count >= MAX_WATCHES_PER_CLIENT {
                    return error_json(
                        "WATCH_LIMIT_EXCEEDED",
                        &format!(
                            "client `{}` reached maximum of {MAX_WATCHES_PER_CLIENT} active watches",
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
                let mut items = String::from("[");
                let mut count = 0usize;
                while count < limit {
                    let Some(ev) = watch.queue.pop_front() else {
                        break;
                    };
                    if count > 0 {
                        items.push(',');
                    }
                    items.push_str(&encode_change_event_json(&ev));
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
                if owned_count >= MAX_LEASES_PER_CLIENT {
                    return error_json(
                        "LEASE_LIMIT_EXCEEDED",
                        &format!(
                            "client `{}` reached maximum of {MAX_LEASES_PER_CLIENT} active leases",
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
                let target = req
                    .target_client
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&req.client_id);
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
                let entry = self
                    .activations
                    .entry(target.to_owned())
                    .or_insert_with(|| ClientActivation {
                        client_id: target.to_owned(),
                        ..ClientActivation::default()
                    });
                entry.cancelled = true;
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
        };

        self.vol.clear_active_op();

        if is_mutating
            && response.starts_with("{\"ok\":true,")
            && let Some(op_id) = req.op_id.as_deref()
            && !op_id.is_empty()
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
            self.applied_ops.insert(
                dedup_key,
                AppliedOp {
                    fingerprint: req_fp,
                    response: response.clone(),
                    lease_id,
                },
            );
        }
        response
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
    out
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
pub fn serve_unix_socket_with_options(
    image_path: &Path,
    sock_path: &Path,
    opts: ServeOptions,
) -> Result<(), FfsdError> {
    if sock_path.symlink_metadata().is_ok() {
        return Err(FfsdError::Io(format!(
            "refusing to clobber existing socket path: {}",
            sock_path.display()
        )));
    }
    if !has_journal(image_path)? {
        let server = Ext4SocketServer::open_with_options(image_path, opts)?;
        return serve(server, image_path, sock_path);
    }
    if opts.trace_path.is_some() || opts.persistence_profile != PersistenceProfile::HonestSyncAll {
        return Err(FfsdError::Io(
            "block traces and dishonest flush profiles exist only for images without a journal"
                .into(),
        ));
    }
    let volume = FfsCoreVolume::open_file(image_path, opts.mount_gen)?;
    let server = Ext4SocketServer::serving(volume, opts.mount_gen)?;
    serve(server, image_path, sock_path)
}

fn serve<V: ServedVolume>(
    mut server: Ext4SocketServer<V>,
    image_path: &Path,
    sock_path: &Path,
) -> Result<(), FfsdError> {
    let check = server.volume().fsck_validate()?;
    // Bind inside a private `0o700` staging directory, set `0o600`, then atomically
    // publish via `hard_link` (fails closed with EEXIST on race; zero open-mode window).
    let parent = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = NEXT_SOCKET_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent.join(format!(".f{:x}_{:x}", std::process::id(), seq));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_dir)
        .map_err(|e| FfsdError::Io(e.to_string()))?;
    let staged_sock = stage_dir.join("s");
    let listener = match UnixListener::bind(&staged_sock) {
        Ok(l) => l,
        Err(e) => {
            cleanup_staged_socket(None, &stage_dir);
            return Err(FfsdError::Io(e.to_string()));
        }
    };
    if let Err(e) = fs::set_permissions(&staged_sock, fs::Permissions::from_mode(0o600)) {
        cleanup_staged_socket(Some(&staged_sock), &stage_dir);
        return Err(FfsdError::Io(e.to_string()));
    }
    if let Err(e) = fs::hard_link(&staged_sock, sock_path) {
        cleanup_staged_socket(Some(&staged_sock), &stage_dir);
        return Err(FfsdError::Io(format!(
            "refusing to clobber existing socket path `{}`: {e}",
            sock_path.display()
        )));
    }
    cleanup_staged_socket(Some(&staged_sock), &stage_dir);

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

    let mut run_res = Ok(());
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                if stream
                    .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
                    .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)))
                    .is_err()
                {
                    continue;
                }
                handle_connection(&mut server, &mut stream);
                if server.shutdown_requested() {
                    break;
                }
            }
            Err(e) => {
                run_res = Err(FfsdError::Io(e.to_string()));
                break;
            }
        }
    }

    // Best-effort remove ONLY the runtime socket file created by this listener.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort unlink of runtime socket on server exit; startup refuses to clobber stale paths"
    )]
    let _ = fs::remove_file(sock_path);
    run_res
}

fn cleanup_staged_socket(staged_sock: Option<&Path>, stage_dir: &Path) {
    if let Some(sock) = staged_sock {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort unlink of private staged socket; primary bind/publish error or published socket already determined outcome"
        )]
        let _ = fs::remove_file(sock);
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort removal of private temporary socket staging directory"
    )]
    let _ = fs::remove_dir(stage_dir);
}

fn write_reply_line(stream: &mut UnixStream, line: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "client disconnected before receiving final JSON reply frame"
    )]
    let _ = stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush());
}

/// Stream read chunk size for `ffsd` Unix-socket IPC framing (not a CPU page size).
const SOCKET_READ_CHUNK_BYTES: usize = 4096;

fn handle_connection<V: ServedVolume>(server: &mut Ext4SocketServer<V>, stream: &mut UnixStream) {
    let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
    let mut raw = Vec::new();
    let mut chunk = [0u8; SOCKET_READ_CHUNK_BYTES];
    let mut saw_newline = false;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            let err = error_json(
                "IO_TIMEOUT",
                "client exceeded cumulative 30s frame deadline",
                server.mount_gen(),
                server.durable_seq(),
            );
            write_reply_line(stream, &err);
            return;
        };
        if remaining.is_zero() {
            let err = error_json(
                "IO_TIMEOUT",
                "client exceeded cumulative 30s frame deadline",
                server.mount_gen(),
                server.durable_seq(),
            );
            write_reply_line(stream, &err);
            return;
        }
        if let Err(e) = stream.set_read_timeout(Some(remaining)) {
            let err = error_json(
                "IO_ERROR",
                &e.to_string(),
                server.mount_gen(),
                server.durable_seq(),
            );
            write_reply_line(stream, &err);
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
                        server.mount_gen(),
                        server.durable_seq(),
                    );
                    write_reply_line(stream, &err);
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let code = if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) {
                    "IO_TIMEOUT"
                } else {
                    "IO_ERROR"
                };
                let err = error_json(
                    code,
                    &e.to_string(),
                    server.mount_gen(),
                    server.durable_seq(),
                );
                write_reply_line(stream, &err);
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
            server.mount_gen(),
            server.durable_seq(),
        );
        write_reply_line(stream, &err);
        return;
    }
    if !saw_newline {
        let err = error_json(
            "TRUNCATED_FRAME",
            "client closed connection before terminating JSON frame newline",
            server.mount_gen(),
            server.durable_seq(),
        );
        write_reply_line(stream, &err);
        return;
    }
    let line = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => {
            let err = error_json(
                "IO_ERROR",
                &e.to_string(),
                server.mount_gen(),
                server.durable_seq(),
            );
            write_reply_line(stream, &err);
            return;
        }
    };
    let mut resp = server.handle_line(line.trim());
    if resp.len() + 1 > MAX_FRAME_BYTES {
        resp = error_json(
            "FRAME_TOO_LARGE",
            "response exceeds 16 MiB frame limit",
            server.mount_gen(),
            server.durable_seq(),
        );
    }
    write_reply_line(stream, &resp);
}

/// Send one JSON request frame to a running `ffsd serve` Unix socket and return its JSON reply line.
pub fn send_client_request(sock_path: &Path, req: &SocketRequest) -> Result<String, FfsdError> {
    let payload = encode_request_json(req);
    if payload.len() + 1 > MAX_FRAME_BYTES {
        return Err(FfsdError::Io(
            "ffsd request exceeds 16 MiB frame limit".into(),
        ));
    }
    let mut stream = UnixStream::connect(sock_path).map_err(|e| FfsdError::Io(e.to_string()))?;
    stream
        .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)))
        .map_err(|e| FfsdError::Io(e.to_string()))?;
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| FfsdError::Io(e.to_string()))?;

    let mut reader = BufReader::new(stream.take((MAX_FRAME_BYTES as u64) + 1));
    let mut resp = String::new();
    let n = reader
        .read_line(&mut resp)
        .map_err(|e| FfsdError::Io(e.to_string()))?;
    if n > MAX_FRAME_BYTES {
        return Err(FfsdError::Io(
            "ffsd server reply exceeded frame limit".into(),
        ));
    }
    if n == 0 || !resp.ends_with('\n') {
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
