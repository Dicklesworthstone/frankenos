//! `STA.05 G1` (`fos-n9d38`: `fos-fxx`, `fos-ls4`, `fos-o51`, `fos-s6s`, `fos-uuz`, `fos-zot`):
//! Content-addressed Depot store with BLAKE3 per-page sealing, sharing-domain isolation,
//! checksummed provisional pin WAL, `ReopenDepotPins` live kernel-pin fencing, and
//! barrier-serialized mark/sweep collection (`plan §21.1`, `docs/spec/depot.md`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod blake3;
pub mod oci;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_STORE_LOCK_WAIT: Duration = Duration::from_secs(5);
const STORE_LOCK_POLL_MIN: Duration = Duration::from_millis(1);
const STORE_LOCK_POLL_MAX: Duration = Duration::from_millis(16);

static NEXT_DEPOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static STORE_LOCK_JITTER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Fixed content-addressed BLAKE3 sealing chunk size (4 KiB, independent of host CPU page granule).
pub const DEPOT_SEAL_BLOCK_BYTES: usize = 4096;
/// Alias for [`DEPOT_SEAL_BLOCK_BYTES`] used by per-block Depot sealing.
pub const PAGE_SIZE: usize = DEPOT_SEAL_BLOCK_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Embedding {
    Simulated,
    Hosted,
}

impl Embedding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "Simulated",
            Self::Hosted => "Hosted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Blob,
    Tree,
    Manifest,
    SealedExecutable,
    NativePackage,
    OciImage,
    Model,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "Blob",
            Self::Tree => "Tree",
            Self::Manifest => "Manifest",
            Self::SealedExecutable => "SealedExecutable",
            Self::NativePackage => "NativePackage",
            Self::OciImage => "OciImage",
            Self::Model => "Model",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Blob" => Some(Self::Blob),
            "Tree" => Some(Self::Tree),
            "Manifest" => Some(Self::Manifest),
            "SealedExecutable" => Some(Self::SealedExecutable),
            "NativePackage" => Some(Self::NativePackage),
            "OciImage" => Some(Self::OciImage),
            "Model" => Some(Self::Model),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepotError {
    InvalidLayer(&'static str),
    InvalidSignature,
    InvalidManifest,
    ConflictingMetadata(String),
    InvalidDomain(String),
    InvalidInput(String),
    NotFound(String),
    DigestMismatch {
        digest: String,
        observed: String,
        page_index: Option<usize>,
    },
    ManifestUnreachable(String),
    PublicationNotFound(String),
    PublicationAborted(String),
    PublicationAlreadyTransferred(String),
    GenerationMismatch {
        expected: u64,
        observed: u64,
    },
    SweepFenced(String),
    StaleCollectorGeneration {
        snapshot_gen: u64,
        live_gen: u64,
    },
    StoreBusy(String),
    IoError(String),
}

impl std::fmt::Display for DepotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

pub fn blake3_hex(data: &[u8]) -> String {
    let raw = blake3::hash(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("blake3:");
    for b in raw {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn page_hashes(data: &[u8]) -> Vec<String> {
    if data.is_empty() {
        return vec![blake3_hex(&[])];
    }
    data.chunks(PAGE_SIZE).map(blake3_hex).collect()
}

fn validate_domain(domain: &str) -> Result<(), DepotError> {
    if domain.is_empty()
        || domain.len() > 64
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DepotError::InvalidDomain(domain.to_string()));
    }
    Ok(())
}

fn validate_token(field: &str, value: &str) -> Result<(), DepotError> {
    if value.is_empty()
        || value.len() > 128
        || value
            .bytes()
            .any(|b| matches!(b, b'\t' | b'\n' | b'\r' | b'|' | b',' | 0))
    {
        return Err(DepotError::InvalidInput(format!(
            "invalid {field}: contains empty or forbidden delimiter byte"
        )));
    }
    Ok(())
}

fn validate_digest(digest: &str) -> Result<(), DepotError> {
    let Some(hex) = digest.strip_prefix("blake3:") else {
        return Err(DepotError::InvalidInput(format!(
            "digest `{digest}` missing blake3: prefix"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DepotError::InvalidInput(format!(
            "digest `{digest}` is not 64 lowercase hex characters"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMeta {
    pub domain: String,
    pub digest: String,
    pub kind: ObjectKind,
    pub generation: u64,
    pub last_touched_gc_epoch: u64,
    pub byte_len: usize,
    pub page_hashes: Vec<String>,
    pub children: Vec<String>,
    pub quarantined: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinState {
    Provisional,
    Transferred,
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionalPin {
    pub pub_id: String,
    pub tx_id: String,
    pub owner: String,
    pub domain: String,
    pub root_digest: String,
    pub closure: Vec<String>,
    pub generation: u64,
    pub gc_epoch: u64,
    pub state: PinState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRecord {
    pub domain: String,
    pub root_name: String,
    pub digest: String,
    pub closure: Vec<String>,
    pub generation: u64,
    pub owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelPin {
    pub mapping_id: String,
    pub domain: String,
    pub digest: String,
}

impl KernelPin {
    fn bind(self, pins: &mut BTreeMap<String, Self>) -> Result<(), DepotError> {
        if let Some(current) = pins.get(&self.mapping_id) {
            if current != &self {
                return Err(DepotError::ConflictingMetadata(self.mapping_id));
            }
        } else {
            pins.insert(self.mapping_id.clone(), self);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutReceipt {
    pub domain: String,
    pub digest: String,
    pub generation: u64,
    pub gc_epoch: u64,
    pub pub_id: String,
    pub dedup_hit: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedHandle {
    pub domain: String,
    pub digest: String,
    pub generation: u64,
    pub byte_len: usize,
    pub page_count: usize,
}

/// Selected by the trusted caller, independently of the quarantined bytes.
pub struct PublisherScope<'a> {
    pub domain: &'a str,
    pub kind: ObjectKind,
    pub public_key: [u8; 32],
}

impl PublisherScope<'_> {
    fn verify(&self, digest: &str, signature: &[u8; 64]) -> Result<Vec<u8>, DepotError> {
        validate_domain(self.domain)?;
        validate_digest(digest)?;
        if !matches!(
            self.kind,
            ObjectKind::Blob | ObjectKind::SealedExecutable | ObjectKind::OciImage
        ) {
            return Err(DepotError::InvalidManifest);
        }
        let mut message = format!(
            "FOS-DEPOT-V1\0{}\0{}\0{digest}",
            self.domain,
            self.kind.as_str()
        )
        .into_bytes();
        fos_kernel_crypto::ed25519::verify(&self.public_key, &message, signature)
            .map_err(|_| DepotError::InvalidSignature)?;
        message.extend_from_slice(signature);
        Ok(message)
    }
}

/// Owned, verified bytes. A source is not an executable mapping grant.
pub struct SignedSource {
    handle: SealedHandle,
    kind: ObjectKind,
    bytes: Box<[u8]>,
}

impl SignedSource {
    pub fn handle(&self) -> &SealedHandle {
        &self.handle
    }
    pub fn kind(&self) -> ObjectKind {
        self.kind
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkSnapshot {
    pub collector_gen: u64,
    pub mark_epoch: u64,
    pub candidates: Vec<(String, String, u64)>, // (domain, digest, generation)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepReport {
    pub collector_gen: u64,
    pub mark_epoch: u64,
    pub reclaimed: Vec<(String, String)>,
    pub preserved_by_barrier: Vec<(String, String)>,
}

/// Backing storage abstraction separating `Simulated` in-memory volumes from
/// `Hosted` fan-out directories with temp-write + fsync + atomic rename + dir-sync.
#[derive(Clone, Debug)]
enum Backing {
    Simulated {
        blobs: BTreeMap<(String, String), Vec<u8>>,
        wal_records: Vec<String>,
        root_records: Vec<String>,
    },
    Hosted {
        root_dir: PathBuf,
        // How much of each journal this instance has replayed or written,
        // indexed by `Log`.
        known_bytes: [u64; 2],
        lock_wait: Duration,
        held_lock: Weak<StoreLock>,
        read_only: bool,
    },
}

#[derive(Debug)]
struct StoreLock(File);

/// Exclusive store-lock guard returned by [`Depot::acquire_store_lock`] so a
/// multi-step publication holds the hosted Depot directory lock continuously
/// across staging, external intent recording, and root commit or cancellation.
#[derive(Debug)]
pub struct DepotStoreLock {
    _guard: Option<Arc<StoreLock>>,
}

impl StoreLock {
    fn acquire(root_dir: &Path, limit: Duration) -> Result<Self, DepotError> {
        let path_meta = Backing::check_store_dir(root_dir, "depot root")?;
        let dir = File::open(root_dir).map_err(|e| DepotError::IoError(e.to_string()))?;
        let fd_meta = dir
            .metadata()
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        Backing::require_dir_meta(root_dir, &fd_meta, "depot root")?;
        #[cfg(unix)]
        if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
            return Err(DepotError::IoError(format!(
                "depot root changed while opening: {}",
                root_dir.display()
            )));
        }
        #[cfg(not(unix))]
        let _ = path_meta;
        let deadline = Instant::now().checked_add(limit);
        let mut backoff = STORE_LOCK_POLL_MIN;
        loop {
            match dir.try_lock() {
                Ok(()) => {
                    // Re-verify directory identity after acquiring the flock so a peer
                    // replacing `root_dir` while we waited cannot leave us holding a
                    // lock on an unlinked/moved inode while operating on the new path.
                    let post_meta = Backing::check_store_dir(root_dir, "depot root")?;
                    #[cfg(unix)]
                    if fd_meta.dev() != post_meta.dev() || fd_meta.ino() != post_meta.ino() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "closing the stale directory descriptor frees the flock too"
                        )]
                        let _ = dir.unlock();
                        return Err(DepotError::IoError(format!(
                            "depot root changed while waiting for store lock: {}",
                            root_dir.display()
                        )));
                    }
                    #[cfg(not(unix))]
                    let _ = post_meta;
                    return Ok(Self(dir));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    let remaining = match deadline {
                        Some(end) => match end.checked_duration_since(now) {
                            Some(rem) if !rem.is_zero() => Some(rem),
                            _ => {
                                return Err(DepotError::StoreBusy(format!(
                                    "depot store lock busy after {}ms: {}",
                                    limit.as_millis(),
                                    root_dir.display()
                                )));
                            }
                        },
                        None => None,
                    };
                    // Bounded exponential backoff with deterministic per-waiter jitter
                    // to avoid lockstep polling convoys, clamped to the remaining wait.
                    let mix = STORE_LOCK_JITTER_SEQ
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                        ^ u64::from(std::process::id());
                    let jitter_us = mix % 500;
                    let step = backoff.saturating_add(Duration::from_micros(jitter_us));
                    let sleep_for = remaining.map_or(step, |rem| step.min(rem));
                    thread::sleep(sleep_for);
                    backoff = backoff.saturating_mul(2).min(STORE_LOCK_POLL_MAX);
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(DepotError::IoError(e.to_string()));
                }
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing the directory handle right after this frees the lock as well"
        )]
        let _ = self.0.unlock();
    }
}

impl Backing {
    fn embedding(&self) -> Embedding {
        match self {
            Self::Simulated { .. } => Embedding::Simulated,
            Self::Hosted { .. } => Embedding::Hosted,
        }
    }

    fn lock_store(&self) -> Result<Option<StoreLock>, DepotError> {
        match self {
            Self::Simulated { .. } => Ok(None),
            Self::Hosted {
                root_dir,
                known_bytes,
                lock_wait,
                held_lock,
                read_only,
            } => {
                if held_lock.upgrade().is_some() {
                    return Ok(None);
                }
                if *read_only
                    && known_bytes[Log::Pins as usize] == 0
                    && known_bytes[Log::Roots as usize] == 0
                {
                    match fs::symlink_metadata(root_dir) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                        Err(e) => return Err(DepotError::IoError(e.to_string())),
                        Ok(_) => {}
                    }
                }
                StoreLock::acquire(root_dir, *lock_wait).map(Some)
            }
        }
    }

    fn normalize_store_path(path: &Path) -> PathBuf {
        path.components().collect()
    }

    fn require_dir_meta(dir: &Path, meta: &fs::Metadata, role: &str) -> Result<(), DepotError> {
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(DepotError::IoError(format!(
                "refusing non-directory {role}: {}",
                dir.display()
            )));
        }
        Ok(())
    }

    fn check_store_dir(dir: &Path, role: &str) -> Result<fs::Metadata, DepotError> {
        let meta = fs::symlink_metadata(dir).map_err(|e| DepotError::IoError(e.to_string()))?;
        Self::require_dir_meta(dir, &meta, role)?;
        Ok(meta)
    }

    /// Ensure `root_dir` exists as a non-symlink directory, creating any missing
    /// path components itself and syncing the parent of every folder it created.
    /// Returns the parent directories synced in inner-to-outer order.
    fn ensure_hosted_root_dir(root_dir: &Path) -> Result<Vec<PathBuf>, DepotError> {
        if root_dir.as_os_str().is_empty() {
            return Err(DepotError::IoError("empty depot root path".into()));
        }
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut cur = root_dir.to_path_buf();
        loop {
            match fs::symlink_metadata(&cur) {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(cur.clone());
                    match cur.parent() {
                        Some(parent) if !parent.as_os_str().is_empty() => {
                            cur = parent.to_path_buf();
                        }
                        _ => break,
                    }
                }
                Err(e) => return Err(DepotError::IoError(e.to_string())),
            }
        }
        if missing.is_empty() {
            let _ = Self::check_store_dir(root_dir, "depot root")?;
            return Ok(Vec::new());
        }
        let mut created: Vec<PathBuf> = Vec::new();
        for dir in missing.iter().rev() {
            match fs::create_dir(dir) {
                Ok(()) => created.push(dir.clone()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if dir == root_dir {
                        let _ = Self::check_store_dir(dir, "depot root")?;
                    } else {
                        let meta = fs::metadata(dir)
                            .map_err(|meta_err| DepotError::IoError(meta_err.to_string()))?;
                        if !meta.file_type().is_dir() {
                            return Err(DepotError::IoError(format!(
                                "refusing non-directory ancestor: {}",
                                dir.display()
                            )));
                        }
                    }
                }
                Err(err) => return Err(DepotError::IoError(err.to_string())),
            }
        }
        let _ = Self::check_store_dir(root_dir, "depot root")?;
        let mut synced = Vec::with_capacity(created.len());
        for dir in created.iter().rev() {
            let parent = match dir.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                Some(_) => PathBuf::from("."),
                None => continue,
            };
            Self::sync_directory(&parent)?;
            synced.push(parent);
        }
        Ok(synced)
    }

    fn hosted_object_sync_dirs(root_dir: &Path, domain: &str, digest: &str) -> [PathBuf; 5] {
        let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
        let fan = &hex[..2.min(hex.len())];
        let domains = root_dir.join("domains");
        let dom = domains.join(domain);
        let objects = dom.join("objects");
        let fan_dir = objects.join(fan);
        [fan_dir, objects, dom, domains, root_dir.to_path_buf()]
    }

    /// Validate all five store directories (`root_dir`, `domains`, `<domain>`,
    /// `objects`, `<fan>`) outer-to-inner with `symlink_metadata`, refusing any
    /// symlink or non-directory. When `create` is true, creates missing folders
    /// below `root_dir`; when false, returns `Ok(None)` if a folder below
    /// `root_dir` does not exist yet.
    fn check_object_dirs(
        root_dir: &Path,
        domain: &str,
        digest: &str,
        create: bool,
    ) -> Result<Option<[PathBuf; 5]>, DepotError> {
        let dirs = Self::hosted_object_sync_dirs(root_dir, domain, digest);
        let _ = Self::check_store_dir(&dirs[4], "depot root")?;
        // Walk outer-to-inner (`domains` -> `<domain>` -> `objects` -> `<fan>`),
        // refusing symlinked or non-directory ancestors before touching children.
        for dir in dirs[..4].iter().rev() {
            match fs::symlink_metadata(dir) {
                Ok(meta) => Self::require_dir_meta(dir, &meta, "depot ancestor")?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(None);
                    }
                    match fs::create_dir(dir) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            let _ = Self::check_store_dir(dir, "depot ancestor")?;
                        }
                        Err(err) => return Err(DepotError::IoError(err.to_string())),
                    }
                }
                Err(e) => return Err(DepotError::IoError(e.to_string())),
            }
        }
        Ok(Some(dirs))
    }

    fn write_object(&mut self, domain: &str, digest: &str, bytes: &[u8]) -> Result<(), DepotError> {
        match self {
            Self::Simulated { blobs, .. } => {
                blobs.insert((domain.to_string(), digest.to_string()), bytes.to_vec());
                Ok(())
            }
            Self::Hosted { root_dir, .. } => {
                let Some(sync_dirs) = Self::check_object_dirs(root_dir, domain, digest, true)?
                else {
                    return Err(DepotError::IoError(
                        "missing depot object directory after creation".into(),
                    ));
                };
                let parent = &sync_dirs[0];
                let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
                let final_path = parent.join(hex);
                match fs::symlink_metadata(&final_path) {
                    Ok(meta) => {
                        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                            return Err(DepotError::IoError(format!(
                                "refusing to overwrite non-regular depot object `{digest}`"
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(DepotError::IoError(e.to_string())),
                }
                let seq = NEXT_DEPOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(
                    "{}.tmp.{}.{seq}",
                    final_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("obj"),
                    std::process::id()
                );
                let tmp_path = parent.join(tmp_name);
                let write_res = (|| -> Result<(), DepotError> {
                    let mut opts = OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    opts.mode(0o600);
                    let mut f = opts
                        .open(&tmp_path)
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    #[cfg(unix)]
                    f.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    f.write_all(bytes)
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    f.sync_all()
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    Ok(())
                })();
                if let Err(e) = write_res {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "nothing reads a stray file, and the caller gets the failure"
                    )]
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                if let Err(e) = fs::rename(&tmp_path, &final_path) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "nothing reads a stray file, and the caller gets the failure"
                    )]
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DepotError::IoError(e.to_string()));
                }
                // Sync the leaf fan-out dir AND every ancestor directory inside `root_dir`
                // so newly created directory entries (`domains`, `<domain>`, `objects`, `<fan>`)
                // are durable before the WAL/root record exposes the object.
                for dir in &sync_dirs {
                    Self::sync_directory(dir)?;
                }
                Ok(())
            }
        }
    }

    fn ensure_regular_object_file(path: &Path, digest: &str) -> Result<fs::Metadata, DepotError> {
        let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => DepotError::NotFound(digest.to_string()),
            _ => DepotError::IoError(e.to_string()),
        })?;
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            return Err(DepotError::IoError(format!(
                "refusing non-regular depot object `{digest}`"
            )));
        }
        Ok(meta)
    }

    fn open_regular_object(path: &Path, digest: &str) -> Result<File, DepotError> {
        let path_meta = Self::ensure_regular_object_file(path, digest)?;
        let file = File::open(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => DepotError::NotFound(digest.to_string()),
            _ => DepotError::IoError(e.to_string()),
        })?;
        Self::verify_opened_regular(path, &file, Some(&path_meta), "depot object")?;
        Ok(file)
    }

    fn read_object(&self, domain: &str, digest: &str) -> Result<Vec<u8>, DepotError> {
        match self {
            Self::Simulated { blobs, .. } => blobs
                .get(&(domain.to_string(), digest.to_string()))
                .cloned()
                .ok_or_else(|| DepotError::NotFound(digest.to_string())),
            Self::Hosted { root_dir, .. } => {
                let Some([fan_dir, ..]) = Self::check_object_dirs(root_dir, domain, digest, false)?
                else {
                    return Err(DepotError::NotFound(digest.to_string()));
                };
                let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
                let path = fan_dir.join(hex);
                let mut file = Self::open_regular_object(&path, digest)?;
                let mut out = Vec::new();
                file.read_to_end(&mut out)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                Ok(out)
            }
        }
    }

    fn read_object_bounded(
        &self,
        domain: &str,
        digest: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, DepotError> {
        let cap = (max_len as u64).saturating_add(1);
        match self {
            Self::Simulated { blobs, .. } => {
                let data = blobs
                    .get(&(domain.to_string(), digest.to_string()))
                    .ok_or_else(|| DepotError::NotFound(digest.to_string()))?;
                let take = data.len().min(usize::try_from(cap).unwrap_or(usize::MAX));
                Ok(data[..take].to_vec())
            }
            Self::Hosted { root_dir, .. } => {
                let Some([fan_dir, ..]) = Self::check_object_dirs(root_dir, domain, digest, false)?
                else {
                    return Err(DepotError::NotFound(digest.to_string()));
                };
                let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
                let path = fan_dir.join(hex);
                let file = Self::open_regular_object(&path, digest)?;
                let mut out = Vec::new();
                file.take(cap)
                    .read_to_end(&mut out)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                Ok(out)
            }
        }
    }

    /// Directly mutate one persisted byte on media (simulating storage corruption / tamper for `fos-fxx`).
    fn tamper_byte(
        &mut self,
        domain: &str,
        digest: &str,
        offset: usize,
        xor_mask: u8,
    ) -> Result<(), DepotError> {
        match self {
            Self::Simulated { blobs, .. } => {
                let data = blobs
                    .get_mut(&(domain.to_string(), digest.to_string()))
                    .ok_or_else(|| DepotError::NotFound(digest.to_string()))?;
                let byte = data
                    .get_mut(offset)
                    .ok_or_else(|| DepotError::IoError("tamper offset out of bounds".into()))?;
                *byte ^= xor_mask;
                Ok(())
            }
            Self::Hosted { root_dir, .. } => {
                let Some([fan_dir, ..]) = Self::check_object_dirs(root_dir, domain, digest, false)?
                else {
                    return Err(DepotError::NotFound(digest.to_string()));
                };
                let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
                let path = fan_dir.join(hex);
                let path_meta = Self::ensure_regular_object_file(&path, digest)?;
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .map_err(|e| match e.kind() {
                        std::io::ErrorKind::NotFound => DepotError::NotFound(digest.to_string()),
                        _ => DepotError::IoError(e.to_string()),
                    })?;
                Self::verify_opened_regular(&path, &file, Some(&path_meta), "depot object")?;
                let file_len = file
                    .metadata()
                    .map_err(|e| DepotError::IoError(e.to_string()))?
                    .len();
                let pos = u64::try_from(offset)
                    .map_err(|_| DepotError::IoError("tamper offset out of bounds".into()))?;
                if pos >= file_len {
                    return Err(DepotError::IoError("tamper offset out of bounds".into()));
                }
                file.seek(SeekFrom::Start(pos))
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                let mut byte = [0u8; 1];
                file.read_exact(&mut byte)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                byte[0] ^= xor_mask;
                file.seek(SeekFrom::Start(pos))
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                file.write_all(&byte)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                file.sync_all()
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                Ok(())
            }
        }
    }

    fn delete_object(&mut self, domain: &str, digest: &str) -> Result<(), DepotError> {
        match self {
            Self::Simulated { blobs, .. } => {
                blobs.remove(&(domain.to_string(), digest.to_string()));
                Ok(())
            }
            Self::Hosted { root_dir, .. } => {
                let Some([fan_dir, ..]) = Self::check_object_dirs(root_dir, domain, digest, false)?
                else {
                    return Ok(());
                };
                let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
                let path = fan_dir.join(hex);
                match Self::ensure_regular_object_file(&path, digest) {
                    Ok(_) => {}
                    Err(DepotError::NotFound(_)) => return Ok(()),
                    Err(err) => return Err(err),
                }
                match fs::remove_file(&path) {
                    Ok(()) => Self::sync_directory(&fan_dir),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(DepotError::IoError(e.to_string())),
                }
            }
        }
    }

    /// Remove orphaned `*.tmp.*` staging files left behind by a hard crash mid-`write_object`.
    /// Must only be called while holding [`StoreLock`] so no concurrent `write_object` is active.
    fn clean_stray_temp_files(&self) -> Result<(), DepotError> {
        let Self::Hosted { root_dir, .. } = self else {
            return Ok(());
        };
        let domains = root_dir.join("domains");
        match fs::symlink_metadata(&domains) {
            Ok(meta) => Self::require_dir_meta(&domains, &meta, "depot ancestor")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(DepotError::IoError(e.to_string())),
        }
        let dom_entries = fs::read_dir(&domains).map_err(|e| DepotError::IoError(e.to_string()))?;
        for dom_entry in dom_entries {
            let dom_path = dom_entry
                .map_err(|e| DepotError::IoError(e.to_string()))?
                .path();
            let dom_meta =
                fs::symlink_metadata(&dom_path).map_err(|e| DepotError::IoError(e.to_string()))?;
            if !dom_meta.file_type().is_dir() || dom_meta.file_type().is_symlink() {
                continue;
            }
            let objects = dom_path.join("objects");
            match fs::symlink_metadata(&objects) {
                Ok(meta) => Self::require_dir_meta(&objects, &meta, "depot ancestor")?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(DepotError::IoError(e.to_string())),
            }
            let fan_entries =
                fs::read_dir(&objects).map_err(|e| DepotError::IoError(e.to_string()))?;
            for fan_entry in fan_entries {
                let fan_path = fan_entry
                    .map_err(|e| DepotError::IoError(e.to_string()))?
                    .path();
                let fan_meta = fs::symlink_metadata(&fan_path)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                if !fan_meta.file_type().is_dir() || fan_meta.file_type().is_symlink() {
                    continue;
                }
                let mut removed_any = false;
                let file_entries =
                    fs::read_dir(&fan_path).map_err(|e| DepotError::IoError(e.to_string()))?;
                for file_entry in file_entries {
                    let file_path = file_entry
                        .map_err(|e| DepotError::IoError(e.to_string()))?
                        .path();
                    let Some(name) = file_path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !name.contains(".tmp.") {
                        continue;
                    }
                    let meta = fs::symlink_metadata(&file_path)
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                        return Err(DepotError::IoError(format!(
                            "refusing non-regular temp file in depot fan dir: {}",
                            file_path.display()
                        )));
                    }
                    match fs::remove_file(&file_path) {
                        Ok(()) => removed_any = true,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(DepotError::IoError(e.to_string())),
                    }
                }
                if removed_any {
                    Self::sync_directory(&fan_path)?;
                }
            }
        }
        Ok(())
    }

    fn sync_directory(dir: &Path) -> Result<(), DepotError> {
        File::open(dir)
            .and_then(|file| file.sync_all())
            .map_err(|e| DepotError::IoError(e.to_string()))
    }

    fn ensure_regular_journal(path: &Path) -> Result<Option<fs::Metadata>, DepotError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                    return Err(DepotError::IoError(format!(
                        "refusing non-regular Depot journal: {}",
                        path.display()
                    )));
                }
                Ok(Some(meta))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DepotError::IoError(e.to_string())),
        }
    }

    fn verify_opened_regular(
        path: &Path,
        file: &File,
        expected: Option<&fs::Metadata>,
        kind: &str,
    ) -> Result<(), DepotError> {
        let fd_meta = file
            .metadata()
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        if !fd_meta.file_type().is_file() {
            return Err(DepotError::IoError(format!(
                "refusing non-regular {kind}: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        if let Some(path_meta) = expected
            && (fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino())
        {
            return Err(DepotError::IoError(format!(
                "{kind} changed while opening: {}",
                path.display()
            )));
        }
        #[cfg(not(unix))]
        let _ = expected;
        Ok(())
    }

    fn append_frame(root_dir: &Path, log: &str, frame: &str) -> Result<(), DepotError> {
        let path = root_dir.join(log);
        let mut file = match Self::ensure_regular_journal(&path)? {
            None => {
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                opts.mode(0o600);
                let created = opts
                    .open(&path)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                Self::verify_opened_regular(&path, &created, None, "Depot journal")?;
                created
            }
            Some(path_meta) => {
                let opened = OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .map_err(|e| DepotError::IoError(e.to_string()))?;
                Self::verify_opened_regular(&path, &opened, Some(&path_meta), "Depot journal")?;
                opened
            }
        };
        let mut buf = String::with_capacity(frame.len() + 1);
        buf.push_str(frame);
        buf.push('\n');
        file.write_all(buf.as_bytes())
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        file.sync_all()
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        // A first append must persist the directory entry as well as the data.
        Self::sync_directory(root_dir)
    }

    fn append(&mut self, log: Log, line: &str) -> Result<(), DepotError> {
        let framed = format!("{}|{line}", blake3_hex(line.as_bytes()));
        match self {
            Self::Simulated {
                wal_records,
                root_records,
                ..
            } => {
                match log {
                    Log::Pins => wal_records.push(framed),
                    Log::Roots => root_records.push(framed),
                }
                Ok(())
            }
            Self::Hosted {
                root_dir,
                known_bytes,
                ..
            } => {
                Self::append_frame(root_dir, log.name(), &framed)?;
                known_bytes[log as usize] += framed.len() as u64 + 1;
                Ok(())
            }
        }
    }

    fn read_journal(
        root_dir: &Path,
        log: Log,
        known_bytes: &mut [u64; 2],
    ) -> Result<Vec<String>, DepotError> {
        let frames = Self::read_frames(&root_dir.join(log.name()))?;
        known_bytes[log as usize] = frames.iter().map(|f| f.len() as u64 + 1).sum();
        Ok(frames)
    }

    fn read_frames(path: &Path) -> Result<Vec<String>, DepotError> {
        let Some(path_meta) = Self::ensure_regular_journal(path)? else {
            return Ok(Vec::new());
        };
        let mut file = File::open(path).map_err(|e| DepotError::IoError(e.to_string()))?;
        Self::verify_opened_regular(path, &file, Some(&path_meta), "Depot journal")?;
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        split_journal_lines(&raw)
    }

    fn verify_frames(raw: Vec<String>) -> Result<Vec<String>, DepotError> {
        let mut verified = Vec::with_capacity(raw.len());
        for line in raw {
            let Some((checksum, body)) = line.split_once('|') else {
                return Err(DepotError::IoError("corrupt Depot log frame".into()));
            };
            if !fos_kernel_crypto::sha256::ct_eq(
                blake3_hex(body.as_bytes()).as_bytes(),
                checksum.as_bytes(),
            ) {
                return Err(DepotError::IoError("Depot log checksum mismatch".into()));
            }
            verified.push(body.to_string());
        }
        Ok(verified)
    }

    fn read_wal(&mut self) -> Result<Vec<String>, DepotError> {
        Self::verify_frames(match self {
            Self::Simulated { wal_records, .. } => wal_records.clone(),
            Self::Hosted {
                root_dir,
                known_bytes,
                ..
            } => Self::read_journal(root_dir, Log::Pins, known_bytes)?,
        })
    }

    fn read_root_log(&mut self) -> Result<Vec<String>, DepotError> {
        Self::verify_frames(match self {
            Self::Simulated { root_records, .. } => root_records.clone(),
            Self::Hosted {
                root_dir,
                known_bytes,
                ..
            } => Self::read_journal(root_dir, Log::Roots, known_bytes)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Log {
    Pins,
    Roots,
}

impl Log {
    fn name(&self) -> &'static str {
        match self {
            Self::Pins => "pin_wal.log",
            Self::Roots => "roots.log",
        }
    }
}

#[derive(Clone, Debug)]
enum Collector {
    Active,
    // A release can arrive before the entry it retires, even if the ID
    // has subsequently been registered again.
    AwaitingCensus { released: BTreeSet<String> },
    ReplayRequired,
    // Opened without an opening record, see `read_hosted`.
    ReadOnly,
}

type MetadataMap = BTreeMap<(String, String), (ObjectKind, Vec<String>)>;

fn split_journal_lines(raw: &[u8]) -> Result<Vec<String>, DepotError> {
    let text = std::str::from_utf8(raw).map_err(|e| DepotError::IoError(e.to_string()))?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    // Even a complete checksum and body need the record delimiter.
    // Otherwise the next append would be absorbed into this record.
    if !text.ends_with('\n') {
        return Err(DepotError::IoError("incomplete Depot log frame".into()));
    }
    let mut lines = Vec::new();
    for line in text[..text.len() - 1].split('\n') {
        if line.contains('\r') {
            return Err(DepotError::IoError(
                "non-canonical CR in Depot log frame".into(),
            ));
        }
        lines.push(line.to_string());
    }
    Ok(lines)
}

fn expand_metadata_closure_in(
    metadata: &MetadataMap,
    mut live: BTreeSet<(String, String)>,
) -> BTreeSet<(String, String)> {
    let mut stack: Vec<(String, String)> = live.iter().cloned().collect();
    while let Some(cur) = stack.pop() {
        if let Some((_, children)) = metadata.get(&cur) {
            for child in children {
                let ck = (cur.0.clone(), child.clone());
                if live.insert(ck.clone()) {
                    stack.push(ck);
                }
            }
        }
    }
    live
}

fn parse_canonical_u64(raw: &str) -> Result<u64, DepotError> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(DepotError::InvalidManifest);
    }
    raw.parse::<u64>().map_err(|_| DepotError::InvalidManifest)
}

struct ReplayedPut {
    domain: String,
    digest: String,
    kind: ObjectKind,
    generation: u64,
    gc_epoch: u64,
    children: Vec<String>,
}

struct ReplayedWal {
    gc_epoch: u64,
    collector_gen: u64,
    next_pub_seq: u64,
    generations: BTreeMap<(String, String), u64>,
    metadata: MetadataMap,
    provisional_pins: BTreeMap<String, ProvisionalPin>,
    transfers: BTreeSet<String>,
    transfer_order: Vec<String>,
    transfers_before_put: BTreeMap<String, usize>,
    puts: Vec<ReplayedPut>,
    frames_verified: usize,
}

fn replay_wal_frames(wal: &[String]) -> Result<ReplayedWal, DepotError> {
    let mut state = ReplayedWal {
        gc_epoch: 1,
        collector_gen: 1,
        next_pub_seq: 1,
        generations: BTreeMap::new(),
        metadata: BTreeMap::new(),
        provisional_pins: BTreeMap::new(),
        transfers: BTreeSet::new(),
        transfer_order: Vec::new(),
        transfers_before_put: BTreeMap::new(),
        puts: Vec::new(),
        frames_verified: 0,
    };
    let mut last_collector = 1u64;
    let mut last_seq = 0u64;
    let mut last_gc_epoch = 1u64;
    for rec in wal {
        let parts: Vec<&str> = rec.split('\t').collect();
        match parts.first().copied() {
            Some("COLLECTOR_GEN") if parts.len() == 2 => {
                let cg = parse_canonical_u64(parts[1])?;
                let expected_cg = last_collector
                    .checked_add(1)
                    .filter(|&next| next < u64::MAX)
                    .ok_or(DepotError::InvalidManifest)?;
                if cg != expected_cg {
                    return Err(DepotError::InvalidManifest);
                }
                last_collector = cg;
                state.collector_gen = cg;
            }
            Some("PUT") if parts.len() == 10 => {
                let pub_id = parts[1].to_string();
                let seq = pub_id
                    .strip_prefix("pub_")
                    .ok_or(DepotError::InvalidManifest)
                    .and_then(parse_canonical_u64)?;
                let expected_seq = last_seq.checked_add(1).ok_or(DepotError::InvalidManifest)?;
                let next_pub_seq = seq.checked_add(1).ok_or(DepotError::InvalidManifest)?;
                if seq != expected_seq {
                    return Err(DepotError::InvalidManifest);
                }
                last_seq = seq;
                state.next_pub_seq = next_pub_seq;
                validate_token("tx_id", parts[2])?;
                validate_token("owner", parts[3])?;
                let tx_id = parts[2].to_string();
                let owner = parts[3].to_string();
                let domain = parts[4].to_string();
                let digest = parts[5].to_string();
                validate_domain(&domain)?;
                validate_digest(&digest)?;
                let kind = ObjectKind::parse(parts[6]).ok_or(DepotError::InvalidManifest)?;
                let generation = parse_canonical_u64(parts[7])?;
                let gc_epoch = parse_canonical_u64(parts[8])?;
                let expected_epoch = last_gc_epoch
                    .checked_add(1)
                    .ok_or(DepotError::InvalidManifest)?;
                if gc_epoch != expected_epoch {
                    return Err(DepotError::InvalidManifest);
                }
                last_gc_epoch = gc_epoch;
                let children: Vec<String> = if parts[9].is_empty() {
                    vec![]
                } else {
                    parts[9].split(',').map(String::from).collect()
                };
                for child in &children {
                    validate_digest(child)?;
                    if child == &digest
                        || !state
                            .generations
                            .contains_key(&(domain.clone(), child.clone()))
                    {
                        return Err(DepotError::InvalidManifest);
                    }
                }
                let key = (domain.clone(), digest.clone());
                if state
                    .metadata
                    .get(&key)
                    .is_some_and(|(k, c)| *k != kind || c != &children)
                {
                    return Err(DepotError::InvalidManifest);
                }
                if !children.is_empty() {
                    let descendants = expand_metadata_closure_in(
                        &state.metadata,
                        children
                            .iter()
                            .map(|child| (domain.clone(), child.clone()))
                            .collect(),
                    );
                    if descendants.contains(&key) {
                        return Err(DepotError::InvalidManifest);
                    }
                }
                state.gc_epoch = gc_epoch;
                let expected_gen = state
                    .generations
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or(DepotError::InvalidManifest)?;
                if generation != expected_gen {
                    return Err(DepotError::InvalidManifest);
                }
                state.generations.insert(key.clone(), generation);
                state
                    .metadata
                    .entry(key)
                    .or_insert_with(|| (kind, children.clone()));
                state.puts.push(ReplayedPut {
                    domain: domain.clone(),
                    digest: digest.clone(),
                    kind,
                    generation,
                    gc_epoch,
                    children: children.clone(),
                });
                let mut closure = vec![digest.clone()];
                closure.extend(children);
                state
                    .transfers_before_put
                    .insert(pub_id.clone(), state.transfer_order.len());
                state.provisional_pins.insert(
                    pub_id.clone(),
                    ProvisionalPin {
                        pub_id,
                        tx_id,
                        owner,
                        domain,
                        root_digest: digest,
                        closure,
                        generation,
                        gc_epoch,
                        state: PinState::Provisional,
                    },
                );
            }
            Some("TRANSFER") if parts.len() == 2 => {
                // A WAL acknowledgement alone cannot release a hold, a cancelled
                // publication can never be transferred afterward, and live
                // `publish_root` only transfers a publication while its
                // generation is still current.
                let pin = state
                    .provisional_pins
                    .get(parts[1])
                    .ok_or(DepotError::InvalidManifest)?;
                let live_gen = state
                    .generations
                    .get(&(pin.domain.clone(), pin.root_digest.clone()))
                    .copied();
                if pin.state == PinState::Aborted
                    || live_gen != Some(pin.generation)
                    || !state.transfers.insert(parts[1].to_owned())
                {
                    return Err(DepotError::InvalidManifest);
                }
                state.transfer_order.push(parts[1].to_owned());
            }
            Some("ABORT") if parts.len() == 2 => {
                if state.transfers.contains(parts[1]) {
                    return Err(DepotError::InvalidManifest);
                }
                let pin = state
                    .provisional_pins
                    .get_mut(parts[1])
                    .ok_or(DepotError::InvalidManifest)?;
                if pin.state == PinState::Aborted {
                    return Err(DepotError::InvalidManifest);
                }
                pin.state = PinState::Aborted;
            }
            _ => return Err(DepotError::InvalidManifest),
        }
    }
    state.frames_verified = wal.len();
    Ok(state)
}

type RootPublicationKey = (String, String, String, u64);

struct ReplayedRoots {
    roots: BTreeMap<(String, String), RootRecord>,
    seen_publications: BTreeSet<RootPublicationKey>,
    frames_verified: usize,
}

fn replay_root_frames(
    wal: Option<&mut ReplayedWal>,
    root_log: &[String],
) -> Result<ReplayedRoots, DepotError> {
    // Each publication can authorize exactly one ADD_ROOT, even if
    // that root is subsequently replaced or removed.
    let check_offers = wal.is_some();
    let mut offers = BTreeMap::new();
    let (mut transfers, transfer_order, transfers_before_put) = if let Some(wal_state) = wal {
        for pin in wal_state.provisional_pins.values_mut() {
            if pin.state == PinState::Provisional {
                offers.insert(
                    (pin.domain.clone(), pin.root_digest.clone(), pin.generation),
                    pin,
                );
            }
        }
        (
            std::mem::take(&mut wal_state.transfers),
            std::mem::take(&mut wal_state.transfer_order),
            std::mem::take(&mut wal_state.transfers_before_put),
        )
    } else {
        (BTreeSet::new(), Vec::new(), BTreeMap::new())
    };
    let mut next_transfer_idx = 0usize;
    let mut last_root_gen: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut root_closures: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut seen_publications: BTreeSet<RootPublicationKey> = BTreeSet::new();
    for rec in root_log {
        let parts: Vec<&str> = rec.split('\t').collect();
        match parts.first().copied() {
            Some("ADD_ROOT") if parts.len() == 7 => {
                let domain = parts[1].to_string();
                let root_name = parts[2].to_string();
                let digest = parts[3].to_string();
                validate_domain(&domain)?;
                validate_token("root_name", &root_name)?;
                validate_digest(&digest)?;
                let generation = parse_canonical_u64(parts[4])?;
                if generation == 0 {
                    return Err(DepotError::InvalidManifest);
                }
                let obj_key = (domain.clone(), digest.clone());
                if last_root_gen
                    .get(&obj_key)
                    .is_some_and(|&prev| generation <= prev)
                {
                    return Err(DepotError::InvalidManifest);
                }
                let (owner, closure) = if check_offers {
                    let pin = offers
                        .remove(&(domain.clone(), digest.clone(), generation))
                        .ok_or(DepotError::InvalidManifest)?;
                    if pin.owner != parts[5] || pin.closure.join(",") != parts[6] {
                        return Err(DepotError::InvalidManifest);
                    }
                    let required_transfers =
                        transfers_before_put.get(&pin.pub_id).copied().unwrap_or(0);
                    if next_transfer_idx < required_transfers {
                        return Err(DepotError::InvalidManifest);
                    }
                    // A crash can leave the root durable before the WAL
                    // acknowledgement. The root is the authoritative decision.
                    pin.state = PinState::Transferred;
                    if transfers.remove(&pin.pub_id) {
                        if transfer_order.get(next_transfer_idx).map(String::as_str)
                            != Some(pin.pub_id.as_str())
                        {
                            return Err(DepotError::InvalidManifest);
                        }
                        next_transfer_idx += 1;
                    }
                    (pin.owner.clone(), pin.closure.clone())
                } else {
                    validate_token("owner", parts[5])?;
                    if parts[6].is_empty() {
                        return Err(DepotError::InvalidManifest);
                    }
                    let closure: Vec<String> = parts[6].split(',').map(String::from).collect();
                    for item in &closure {
                        validate_digest(item)?;
                    }
                    if closure.first().map(String::as_str) != Some(digest.as_str())
                        || closure[1..].iter().any(|item| item == &digest)
                    {
                        return Err(DepotError::InvalidManifest);
                    }
                    if let Some(prev) = root_closures.get(&obj_key) {
                        if *prev != closure {
                            return Err(DepotError::InvalidManifest);
                        }
                    } else {
                        if closure.len() > 1 {
                            let mut visited = BTreeSet::new();
                            let mut stack: Vec<(String, String)> = closure[1..]
                                .iter()
                                .map(|child| (domain.clone(), child.clone()))
                                .collect();
                            while let Some(cur) = stack.pop() {
                                if cur == obj_key {
                                    return Err(DepotError::InvalidManifest);
                                }
                                if visited.insert(cur.clone())
                                    && let Some(cur_closure) = root_closures.get(&cur)
                                {
                                    for child in &cur_closure[1..] {
                                        stack.push((cur.0.clone(), child.clone()));
                                    }
                                }
                            }
                        }
                        root_closures.insert(obj_key.clone(), closure.clone());
                    }
                    (parts[5].to_string(), closure)
                };
                last_root_gen.insert(obj_key, generation);
                let key = (domain.clone(), root_name.clone());
                seen_publications.insert((
                    domain.clone(),
                    root_name.clone(),
                    digest.clone(),
                    generation,
                ));
                roots.insert(
                    key,
                    RootRecord {
                        domain,
                        root_name,
                        digest,
                        closure,
                        generation,
                        owner,
                    },
                );
            }
            Some("REMOVE_ROOT") if parts.len() == 3 => {
                validate_domain(parts[1])?;
                validate_token("root_name", parts[2])?;
                let key = (parts[1].to_string(), parts[2].to_string());
                roots.remove(&key);
            }
            _ => return Err(DepotError::InvalidManifest),
        }
    }
    if check_offers && (!transfers.is_empty() || next_transfer_idx != transfer_order.len()) {
        return Err(DepotError::InvalidManifest);
    }
    Ok(ReplayedRoots {
        roots,
        seen_publications,
        frames_verified: root_log.len(),
    })
}

/// Verified Depot pin-WAL and root-log state replayed from raw journal bytes without filesystem I/O.
#[derive(Clone, Debug)]
pub struct VerifiedDepotJournals {
    frames_verified: usize,
    metadata: MetadataMap,
    roots: BTreeMap<(String, String), RootRecord>,
    seen_publications: BTreeSet<RootPublicationKey>,
}

impl VerifiedDepotJournals {
    /// Verify checksums and replay Depot pin-WAL and root-log state from raw file bytes (`None` skips an unreadable journal).
    pub fn replay_bytes(pin_wal: Option<&[u8]>, roots: Option<&[u8]>) -> Result<Self, DepotError> {
        let mut wal_state = match pin_wal {
            Some(raw) => {
                let frames = Backing::verify_frames(split_journal_lines(raw)?)?;
                Some(replay_wal_frames(&frames)?)
            }
            None => None,
        };
        let roots_state = match roots {
            Some(raw) => {
                let frames = Backing::verify_frames(split_journal_lines(raw)?)?;
                Some(replay_root_frames(wal_state.as_mut(), &frames)?)
            }
            None => None,
        };
        let mut frames_verified = 0usize;
        let mut metadata = BTreeMap::new();
        if let Some(wal) = wal_state {
            frames_verified += wal.frames_verified;
            metadata = wal.metadata;
        }
        let (active_roots, seen_publications) = match roots_state {
            Some(r) => {
                frames_verified += r.frames_verified;
                (r.roots, r.seen_publications)
            }
            None => (BTreeMap::new(), BTreeSet::new()),
        };
        Ok(Self {
            frames_verified,
            metadata,
            roots: active_roots,
            seen_publications,
        })
    }

    /// Return the total number of verified journal frames replayed across the provided journals.
    pub fn frames_verified(&self) -> usize {
        self.frames_verified
    }

    /// Iterate over all active published roots remaining after journal replay.
    pub fn active_roots(&self) -> impl Iterator<Item = &RootRecord> {
        self.roots.values()
    }

    /// Return whether `roots.log` recorded an `ADD_ROOT` frame for `(domain, root_name, digest, generation)`.
    pub fn covers_published_root(
        &self,
        domain: &str,
        root_name: &str,
        digest: &str,
        generation: u64,
    ) -> bool {
        self.seen_publications.contains(&(
            domain.to_string(),
            root_name.to_string(),
            digest.to_string(),
            generation,
        ))
    }

    /// Return a root's digest followed by all transitively referenced child digests known from the pin WAL.
    pub fn transitive_closure(&self, root: &RootRecord) -> Vec<String> {
        let mut expanded = vec![root.digest.clone()];
        let reachable = expand_metadata_closure_in(
            &self.metadata,
            root.closure
                .iter()
                .map(|d| (root.domain.clone(), d.clone()))
                .collect(),
        );
        for (_, d) in reachable {
            if d != root.digest {
                expanded.push(d);
            }
        }
        expanded
    }
}

#[derive(Debug)]
pub struct Depot {
    backing: Backing,
    gc_epoch: u64,
    collector_gen: u64,
    collector: Collector,
    next_pub_seq: u64,
    // The WAL also remembers incarnations and immutable metadata that have since been swept.
    generations: BTreeMap<(String, String), u64>,
    metadata: BTreeMap<(String, String), (ObjectKind, Vec<String>)>,
    objects: BTreeMap<(String, String), ObjectMeta>,
    provisional_pins: BTreeMap<String, ProvisionalPin>,
    roots: BTreeMap<(String, String), RootRecord>,
    kernel_pins: BTreeMap<String, KernelPin>,
}

impl Depot {
    fn empty(backing: Backing) -> Self {
        Self {
            backing,
            gc_epoch: 1,
            collector_gen: 1,
            collector: Collector::Active,
            next_pub_seq: 1,
            generations: BTreeMap::new(),
            metadata: BTreeMap::new(),
            objects: BTreeMap::new(),
            provisional_pins: BTreeMap::new(),
            roots: BTreeMap::new(),
            kernel_pins: BTreeMap::new(),
        }
    }

    pub fn new_simulated() -> Self {
        Self::empty(Backing::Simulated {
            blobs: BTreeMap::new(),
            wal_records: Vec::new(),
            root_records: Vec::new(),
        })
    }

    pub fn open_hosted(root_dir: &Path) -> Result<Self, DepotError> {
        Self::open_hosted_with_timeout(root_dir, DEFAULT_STORE_LOCK_WAIT)
    }

    /// Open a hosted store with an explicit upper bound on waiting for the
    /// directory lock. Returns [`DepotError::StoreBusy`] when another process
    /// holds the lock past `lock_timeout`.
    pub fn open_hosted_with_timeout(
        root_dir: &Path,
        lock_timeout: Duration,
    ) -> Result<Self, DepotError> {
        let root_dir = Backing::normalize_store_path(root_dir);
        let _ = Backing::ensure_hosted_root_dir(&root_dir)?;
        let mut depot = Self::empty(Backing::Hosted {
            root_dir: root_dir.clone(),
            known_bytes: [0; 2],
            lock_wait: lock_timeout,
            held_lock: Weak::new(),
            read_only: false,
        });
        let _lock = depot.backing.lock_store()?;
        let has_wal = Backing::ensure_regular_journal(&root_dir.join(Log::Pins.name()))?.is_some();
        let has_roots =
            Backing::ensure_regular_journal(&root_dir.join(Log::Roots.name()))?.is_some();
        if has_wal || has_roots {
            depot.recover_collector_locked()?;
        }
        Ok(depot)
    }

    /// Open a store whose journals cannot be written now, for example because
    /// the disk is full (`fos-zckc7.8`). They are checked as strictly as by
    /// `open_hosted`, but get no opening record. Without that record this
    /// instance refuses every change and every sweep.
    pub fn read_hosted(root_dir: &Path) -> Result<Self, DepotError> {
        let root_dir = Backing::normalize_store_path(root_dir);
        let mut depot = Self::empty(Backing::Hosted {
            root_dir: root_dir.clone(),
            known_bytes: [0; 2],
            lock_wait: DEFAULT_STORE_LOCK_WAIT,
            held_lock: Weak::new(),
            read_only: false,
        });
        match fs::symlink_metadata(&root_dir) {
            Ok(meta) => {
                Backing::require_dir_meta(&root_dir, &meta, "depot root")?;
                let _lock = depot.backing.lock_store()?;
                depot.replay_durable_state()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(DepotError::IoError(e.to_string())),
        }
        if let Backing::Hosted { read_only, .. } = &mut depot.backing {
            *read_only = true;
        }
        depot.collector = Collector::ReadOnly;
        Ok(depot)
    }

    /// Simulate a process crash & restart on the exact durable backing store (`fos-o51`, `fos-s6s`, `fos-uuz`).
    /// Drops all volatile state (including volatile kernel pins & active sweeps), replays durable WAL +
    /// roots, increments `collector_gen`, and fences sweep until `reopen_depot_pins` runs!
    pub fn restart(&self) -> Result<Self, DepotError> {
        if matches!(self.collector, Collector::ReadOnly) {
            return Err(DepotError::IoError("Depot is open for reading only".into()));
        }
        let mut fresh = Self {
            gc_epoch: self.gc_epoch,
            collector_gen: self.collector_gen,
            next_pub_seq: self.next_pub_seq,
            ..Self::empty(self.backing.clone())
        };
        if let Backing::Hosted { held_lock, .. } = &mut fresh.backing {
            *held_lock = Weak::new();
        }
        let _lock = fresh.backing.lock_store()?;
        fresh.recover_collector_locked()?;
        Ok(fresh)
    }

    /// Whether the journals hold more than this instance knows, because another
    /// writer appended or an append here had an uncertain end. Only a new
    /// `open_hosted` catches up. Keep other writers out from this question
    /// until after the action that depends on it. A shorter journal is damage.
    pub fn behind_journals(&self) -> Result<bool, DepotError> {
        let Backing::Hosted {
            root_dir,
            known_bytes,
            ..
        } = &self.backing
        else {
            return Ok(false);
        };
        let mut behind = matches!(self.collector, Collector::ReplayRequired);
        match fs::symlink_metadata(root_dir) {
            Ok(meta) => Backing::require_dir_meta(root_dir, &meta, "depot root")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if matches!(self.collector, Collector::ReadOnly)
                    && known_bytes[Log::Pins as usize] == 0
                    && known_bytes[Log::Roots as usize] == 0
                {
                    return Ok(behind);
                }
                return Err(DepotError::IoError(format!(
                    "depot root missing after open: {}",
                    root_dir.display()
                )));
            }
            Err(e) => return Err(DepotError::IoError(e.to_string())),
        }
        for log in [Log::Pins, Log::Roots] {
            let len = match fs::symlink_metadata(root_dir.join(log.name())) {
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(DepotError::IoError(format!(
                            "{} is not a regular file",
                            log.name()
                        )));
                    }
                    meta.len()
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(DepotError::IoError(e.to_string())),
            };
            let known = known_bytes[log as usize];
            if len < known {
                return Err(DepotError::IoError(format!(
                    "{} lost records: {len} bytes, {known} known",
                    log.name()
                )));
            }
            behind |= len > known;
        }
        Ok(behind)
    }

    fn recover_collector_locked(&mut self) -> Result<(), DepotError> {
        self.collector = Collector::AwaitingCensus {
            released: BTreeSet::new(),
        };
        self.replay_durable_state()?;
        let next = self
            .collector_gen
            .checked_add(1)
            .filter(|&cg| cg < u64::MAX)
            .ok_or(DepotError::InvalidManifest)?;
        self.collector_gen = next;
        self.append_locked(Log::Pins, &format!("COLLECTOR_GEN\t{}", self.collector_gen))
    }

    fn require_consistent_logs(&self) -> Result<(), DepotError> {
        if matches!(self.collector, Collector::ReplayRequired) {
            return Err(DepotError::IoError(
                "uncertain log append, restart Depot to replay".into(),
            ));
        }
        Ok(())
    }

    fn require_writable(&self) -> Result<(), DepotError> {
        if matches!(self.collector, Collector::ReadOnly) {
            return Err(DepotError::IoError("Depot is open for reading only".into()));
        }
        self.require_consistent_logs()
    }

    pub(crate) fn require_current_journals_for_write(&mut self) -> Result<(), DepotError> {
        match self.behind_journals() {
            Ok(false) => Ok(()),
            Ok(true) => {
                self.collector = Collector::ReplayRequired;
                Err(DepotError::IoError(
                    "Depot journals advanced on disk; reopen before mutating".into(),
                ))
            }
            Err(err) => {
                self.collector = Collector::ReplayRequired;
                Err(err)
            }
        }
    }

    pub(crate) fn require_current_journals_for_read(&self) -> Result<(), DepotError> {
        self.require_consistent_logs()?;
        match self.behind_journals() {
            Ok(false) => Ok(()),
            Ok(true) => Err(DepotError::IoError(
                "Depot journals advanced on disk; reopen before reading".into(),
            )),
            Err(err) => Err(err),
        }
    }

    fn append_locked(&mut self, log: Log, line: &str) -> Result<(), DepotError> {
        self.require_writable()?;
        // A failed sync may still have committed. Do not let a conflicting
        // decision or an old sweep proceed before replay resolves the cut.
        self.backing.append(log, line).inspect_err(|_| {
            self.collector = Collector::ReplayRequired;
        })
    }

    fn append(&mut self, log: Log, line: &str) -> Result<(), DepotError> {
        self.require_writable()?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        self.append_locked(log, line)
    }

    fn replay_durable_state(&mut self) -> Result<(), DepotError> {
        // 1. Replay checksummed pin WAL (`PUT`, `TRANSFER`, `ABORT`, `COLLECTOR_GEN`).
        let wal = self.backing.read_wal()?;
        let mut wal_state = replay_wal_frames(&wal)?;
        self.collector_gen = self.collector_gen.max(wal_state.collector_gen);
        self.next_pub_seq = self.next_pub_seq.max(wal_state.next_pub_seq);
        self.gc_epoch = self.gc_epoch.max(wal_state.gc_epoch);
        self.generations = std::mem::take(&mut wal_state.generations);
        self.metadata = std::mem::take(&mut wal_state.metadata);
        for put in &wal_state.puts {
            // A swept incarnation may legitimately be absent. Recovery
            // checks all surviving holds before it enables collection.
            let surviving = match self.backing.read_object(&put.domain, &put.digest) {
                Ok(bytes) => Some(bytes),
                Err(DepotError::NotFound(_)) => None,
                Err(err) => return Err(err),
            };
            if let Some(bytes) = surviving {
                let quarantined = !fos_kernel_crypto::sha256::ct_eq(
                    blake3_hex(&bytes).as_bytes(),
                    put.digest.as_bytes(),
                );
                let ph = if quarantined {
                    Vec::new()
                } else {
                    page_hashes(&bytes)
                };
                self.objects.insert(
                    (put.domain.clone(), put.digest.clone()),
                    ObjectMeta {
                        domain: put.domain.clone(),
                        digest: put.digest.clone(),
                        kind: put.kind,
                        generation: put.generation,
                        last_touched_gc_epoch: put.gc_epoch,
                        byte_len: bytes.len(),
                        page_hashes: ph,
                        children: put.children.clone(),
                        quarantined,
                    },
                );
            }
        }
        let root_log = self.backing.read_root_log()?;
        let roots_state = replay_root_frames(Some(&mut wal_state), &root_log)?;
        self.provisional_pins = wal_state.provisional_pins;
        self.roots = roots_state.roots;
        Ok(())
    }

    pub fn embedding(&self) -> Embedding {
        self.backing.embedding()
    }

    pub fn collector_gen(&self) -> u64 {
        self.collector_gen
    }

    pub fn gc_epoch(&self) -> u64 {
        self.gc_epoch
    }

    pub fn is_sweep_fenced(&self) -> bool {
        !matches!(self.collector, Collector::Active)
    }

    pub fn live_object_count(&self, domain: &str) -> usize {
        self.objects
            .values()
            .filter(|o| o.domain == domain && !o.quarantined)
            .count()
    }

    pub fn has_object(&self, domain: &str, digest: &str) -> bool {
        self.objects
            .get(&(domain.to_string(), digest.to_string()))
            .is_some_and(|o| !o.quarantined)
    }

    pub fn object_meta(&self, domain: &str, digest: &str) -> Option<&ObjectMeta> {
        self.objects
            .get(&(domain.to_string(), digest.to_string()))
            .filter(|o| !o.quarantined)
    }

    pub fn list_roots(&self, domain: &str) -> Vec<RootRecord> {
        self.roots
            .values()
            .filter(|r| r.domain == domain)
            .cloned()
            .collect()
    }

    pub fn provisional_pin_state(&self, pub_id: &str) -> Option<PinState> {
        self.provisional_pins.get(pub_id).map(|p| p.state)
    }

    /// Acquire and hold the store's exclusive directory lock across a multi-step
    /// publication (`put` / `import_oci_layers` -> intent -> `publish_root` / `cancel_publish`)
    /// so another process cannot acquire the lock between staging a provisional pin and
    /// committing or cancelling its root.
    pub fn acquire_store_lock(&mut self) -> Result<DepotStoreLock, DepotError> {
        self.require_writable()?;
        match &mut self.backing {
            Backing::Simulated { .. } => Ok(DepotStoreLock { _guard: None }),
            Backing::Hosted {
                root_dir,
                lock_wait,
                held_lock,
                ..
            } => {
                if let Some(existing) = held_lock.upgrade() {
                    return Ok(DepotStoreLock {
                        _guard: Some(existing),
                    });
                }
                let lock = Arc::new(StoreLock::acquire(root_dir, *lock_wait)?);
                *held_lock = Arc::downgrade(&lock);
                Ok(DepotStoreLock { _guard: Some(lock) })
            }
        }
    }

    /// Store an immutable object in `domain`, refresh `last_touched_gc_epoch` even on dedup hit,
    /// and sync a `Provisional` hold to the pin WAL before acknowledging (§21.1).
    pub fn put(
        &mut self,
        domain: &str,
        kind: ObjectKind,
        payload: &[u8],
        children: &[String],
        tx_id: &str,
        owner: &str,
    ) -> Result<PutReceipt, DepotError> {
        self.require_writable()?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        self.put_locked(domain, kind, payload, children, tx_id, owner)
    }

    pub(crate) fn put_locked(
        &mut self,
        domain: &str,
        kind: ObjectKind,
        payload: &[u8],
        children: &[String],
        tx_id: &str,
        owner: &str,
    ) -> Result<PutReceipt, DepotError> {
        self.require_writable()?;
        validate_domain(domain)?;
        validate_token("tx_id", tx_id)?;
        validate_token("owner", owner)?;
        for child in children {
            validate_digest(child)?;
        }
        let descendants = self.expand_closure(
            children
                .iter()
                .map(|child| (domain.to_string(), child.clone()))
                .collect(),
        );
        for key in &descendants {
            match self.objects.get(key) {
                Some(meta) if !meta.quarantined => {}
                Some(_) => return Err(DepotError::ManifestUnreachable(key.1.clone())),
                None => return Err(DepotError::NotFound(key.1.clone())),
            }
        }
        let digest = blake3_hex(payload);
        let key = (domain.to_string(), digest.clone());
        // The same name cannot acquire different edges (including a cycle)
        // behind an existing root, provisional hold, or prior WAL incarnation.
        if self
            .metadata
            .get(&key)
            .is_some_and(|(k, c)| *k != kind || c.as_slice() != children)
        {
            return Err(DepotError::ConflictingMetadata(digest));
        }
        let dedup_hit = self.objects.get(&key).is_some_and(|m| !m.quarantined)
            && match self
                .backing
                .read_object_bounded(domain, &digest, payload.len())
            {
                Ok(bytes) => {
                    bytes.len() == payload.len()
                        && fos_kernel_crypto::sha256::ct_eq(
                            blake3_hex(&bytes).as_bytes(),
                            digest.as_bytes(),
                        )
                }
                Err(DepotError::NotFound(_)) => false,
                Err(err) => return Err(err),
            };
        let epoch = self
            .gc_epoch
            .checked_add(1)
            .ok_or(DepotError::InvalidManifest)?;
        let new_gen = self
            .generations
            .get(&key)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(DepotError::InvalidManifest)?;
        let pub_id = format!("pub_{}", self.next_pub_seq);
        let next_pub_seq = self
            .next_pub_seq
            .checked_add(1)
            .ok_or(DepotError::InvalidManifest)?;

        if !dedup_hit {
            self.backing.write_object(domain, &digest, payload)?;
        }
        let ph = page_hashes(payload);
        let children_csv = children.join(",");
        let wal_body = format!(
            "PUT\t{pub_id}\t{tx_id}\t{owner}\t{domain}\t{digest}\t{}\t{new_gen}\t{epoch}\t{children_csv}",
            kind.as_str()
        );
        self.append_locked(Log::Pins, &wal_body)?;
        self.gc_epoch = epoch;
        self.next_pub_seq = next_pub_seq;
        self.generations.insert(key.clone(), new_gen);
        self.metadata
            .entry(key.clone())
            .or_insert_with(|| (kind, children.to_vec()));
        self.objects.insert(
            key,
            ObjectMeta {
                domain: domain.to_string(),
                digest: digest.clone(),
                kind,
                generation: new_gen,
                last_touched_gc_epoch: epoch,
                byte_len: payload.len(),
                page_hashes: ph,
                children: children.to_vec(),
                quarantined: false,
            },
        );
        // A cancelled offer can lose its pin before an older sweep resumes.
        // Carry the same barrier epoch through the entire immutable graph.
        for key in descendants {
            if let Some(meta) = self.objects.get_mut(&key) {
                meta.last_touched_gc_epoch = epoch;
            }
        }

        let mut closure = vec![digest.clone()];
        closure.extend(children.iter().cloned());
        self.provisional_pins.insert(
            pub_id.clone(),
            ProvisionalPin {
                pub_id: pub_id.clone(),
                tx_id: tx_id.to_string(),
                owner: owner.to_string(),
                domain: domain.to_string(),
                root_digest: digest.clone(),
                closure,
                generation: new_gen,
                gc_epoch: epoch,
                state: PinState::Provisional,
            },
        );

        Ok(PutReceipt {
            domain: domain.to_string(),
            digest,
            generation: new_gen,
            gc_epoch: epoch,
            pub_id,
            dedup_hit,
        })
    }

    /// Promote a quarantined buffer. Neither the payload nor the manifest
    /// enters the store until the scoped signature and actual bytes agree.
    pub fn promote_signed(
        &mut self,
        scope: &PublisherScope<'_>,
        digest: &str,
        signature: &[u8; 64],
        quarantine: &[u8],
        tx_id: &str,
        owner: &str,
    ) -> Result<PutReceipt, DepotError> {
        let manifest = scope.verify(digest, signature)?;
        let observed = blake3_hex(quarantine);
        if !fos_kernel_crypto::sha256::ct_eq(observed.as_bytes(), digest.as_bytes()) {
            return Err(DepotError::DigestMismatch {
                digest: digest.to_string(),
                observed,
                page_index: None,
            });
        }
        validate_token("tx_id", tx_id)?;
        validate_token("owner", owner)?;
        self.require_writable()?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        let payload = self.put_locked(scope.domain, scope.kind, quarantine, &[], tx_id, owner)?;
        let offer = self.put_locked(
            scope.domain,
            ObjectKind::Manifest,
            &manifest,
            std::slice::from_ref(&payload.digest),
            tx_id,
            owner,
        );
        // Either the durable manifest pin now covers the payload, or the
        // failed import must relinquish its standalone provisional hold.
        self.release_intermediate_holds_locked(vec![payload.pub_id], offer)
    }

    pub(crate) fn release_intermediate_holds_locked(
        &mut self,
        holds: Vec<String>,
        offer: Result<PutReceipt, DepotError>,
    ) -> Result<PutReceipt, DepotError> {
        let mut cancel_err: Option<DepotError> = None;
        for id in holds {
            if let Err(err) = self.cancel_publish_locked(&id)
                && cancel_err.is_none()
            {
                cancel_err = Some(err);
            }
        }
        match (offer, cancel_err) {
            (Err(err), _) => Err(err),
            (Ok(receipt), Some(err)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the caller gets the first failure, and a hold that stays only keeps its objects"
                )]
                let _ = self.cancel_publish_locked(&receipt.pub_id);
                Err(err)
            }
            (Ok(receipt), None) => Ok(receipt),
        }
    }

    /// Activate by name. Never infer signature status from the root log,
    /// a previous successful open, or a caller-supplied handle.
    pub fn open_signed(
        &mut self,
        scope: &PublisherScope<'_>,
        root_name: &str,
    ) -> Result<SignedSource, DepotError> {
        self.require_consistent_logs()?;
        validate_domain(scope.domain)?;
        validate_token("root_name", root_name)?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_read()?;
        let domain = scope.domain.to_string();
        let root = self
            .roots
            .get(&(domain.clone(), root_name.to_string()))
            .ok_or_else(|| DepotError::NotFound(root_name.to_string()))?;
        let root_digest = root.digest.clone();
        validate_digest(&root_digest)?;
        let manifest = self
            .objects
            .get(&(domain.clone(), root_digest.clone()))
            .filter(|m| m.kind == ObjectKind::Manifest)
            .ok_or(DepotError::InvalidManifest)?;
        if manifest.quarantined {
            return Err(DepotError::ManifestUnreachable(root_digest));
        }
        let [child] = manifest.children.as_slice() else {
            return Err(DepotError::InvalidManifest);
        };
        let digest = child.clone();
        let expected_env_len = "FOS-DEPOT-V1\0"
            .len()
            .saturating_add(scope.domain.len())
            .saturating_add(1)
            .saturating_add(scope.kind.as_str().len())
            .saturating_add(1)
            .saturating_add(digest.len())
            .saturating_add(64);
        if manifest.byte_len != expected_env_len {
            return Err(DepotError::InvalidManifest);
        }
        let Some(child_meta) = self.objects.get(&(domain.clone(), digest.clone())) else {
            return Err(DepotError::InvalidManifest);
        };
        if child_meta.kind != scope.kind || !child_meta.children.is_empty() {
            return Err(DepotError::InvalidManifest);
        }
        if child_meta.quarantined {
            if let Some(m) = self.objects.get_mut(&(domain, root_digest)) {
                m.quarantined = true;
            }
            return Err(DepotError::ManifestUnreachable(digest));
        }
        let (_, envelope) = self.verify_one(scope.domain, &root_digest)?;
        let signature = envelope
            .last_chunk::<64>()
            .ok_or(DepotError::InvalidManifest)?;
        let canonical = scope.verify(&digest, signature)?;
        if !fos_kernel_crypto::sha256::ct_eq(&canonical, &envelope) {
            return Err(DepotError::InvalidManifest);
        }
        let (handle, bytes) = match self.verify_one(scope.domain, &digest) {
            Ok(pair) => pair,
            Err(err) => {
                if !matches!(err, DepotError::IoError(_))
                    && let Some(m) = self.objects.get_mut(&(domain, root_digest))
                {
                    m.quarantined = true;
                }
                return Err(err);
            }
        };
        Ok(SignedSource {
            handle,
            kind: scope.kind,
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// Inject a post-digest storage byte mutation for `fos-fxx` tamper testing.
    pub fn inject_payload_tamper(
        &mut self,
        domain: &str,
        digest: &str,
        offset: usize,
        xor_mask: u8,
    ) -> Result<(), DepotError> {
        self.require_writable()?;
        validate_domain(domain)?;
        validate_digest(digest)?;
        let _lock = self.backing.lock_store()?;
        self.backing.tamper_byte(domain, digest, offset, xor_mask)
    }

    /// `depot.seal` (`FOS-INV-22`, `fos-fxx`): verify full BLAKE3 digest AND every 4 KiB page hash
    /// of the stored payload (and every child in a manifest closure). Any byte mismatch fails closed
    /// and quarantines/blocks the manifest from becoming reachable!
    /// Cross-domain lookups return `NotFound` identically to missing digests so no cross-domain
    /// existence oracle exists (§21.1, §22.11).
    pub fn seal(&mut self, domain: &str, digest: &str) -> Result<SealedHandle, DepotError> {
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_read()?;
        self.seal_locked(domain, digest)
    }

    fn seal_locked(&mut self, domain: &str, digest: &str) -> Result<SealedHandle, DepotError> {
        self.verified_bytes_locked(domain, digest)
            .map(|(handle, _)| handle)
    }

    fn verified_bytes_locked(
        &mut self,
        domain: &str,
        digest: &str,
    ) -> Result<(SealedHandle, Vec<u8>), DepotError> {
        self.require_consistent_logs()?;
        validate_domain(domain)?;
        validate_digest(digest)?;
        // Postorder keeps stack use bounded even for deep manifests. A shared
        // descendant is checked once per read and never cached across reads.
        let mut visiting = BTreeSet::new();
        let mut done = BTreeSet::new();
        let mut stack = vec![(digest.to_string(), false)];
        while let Some((id, expanded)) = stack.pop() {
            let key = (domain.to_string(), id.clone());
            if expanded {
                match self.verify_one(domain, &id) {
                    Ok(result) if id == digest => return Ok(result),
                    Ok(_) => {
                        visiting.remove(&id);
                        done.insert(id);
                    }
                    Err(err) => {
                        if !matches!(err, DepotError::IoError(_)) {
                            for ancestor in visiting {
                                if let Some(meta) =
                                    self.objects.get_mut(&(domain.to_string(), ancestor))
                                {
                                    meta.quarantined = true;
                                }
                            }
                        }
                        return Err(err);
                    }
                }
            } else if !done.contains(&id) {
                if !visiting.insert(id.clone()) {
                    return Err(DepotError::InvalidManifest);
                }
                let Some(meta) = self.objects.get(&key) else {
                    for ancestor in visiting {
                        if let Some(m) = self.objects.get_mut(&(domain.to_string(), ancestor)) {
                            m.quarantined = true;
                        }
                    }
                    return Err(DepotError::NotFound(id));
                };
                if meta.quarantined {
                    for ancestor in visiting {
                        if let Some(m) = self.objects.get_mut(&(domain.to_string(), ancestor)) {
                            m.quarantined = true;
                        }
                    }
                    return Err(DepotError::ManifestUnreachable(id));
                }
                stack.push((id, true));
                stack.extend(
                    meta.children
                        .iter()
                        .rev()
                        .map(|child| (child.clone(), false)),
                );
            }
        }
        Err(DepotError::InvalidManifest)
    }

    fn verify_one(
        &mut self,
        domain: &str,
        digest: &str,
    ) -> Result<(SealedHandle, Vec<u8>), DepotError> {
        let key = (domain.to_string(), digest.to_string());
        let Some(meta) = self.objects.get_mut(&key) else {
            return Err(DepotError::NotFound(digest.to_string()));
        };
        if meta.quarantined {
            return Err(DepotError::ManifestUnreachable(digest.to_string()));
        }
        let expected_len = meta.byte_len;
        let raw = match self
            .backing
            .read_object_bounded(domain, digest, expected_len)
        {
            Ok(bytes) => bytes,
            Err(err @ DepotError::NotFound(_)) => {
                meta.quarantined = true;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let observed = blake3_hex(&raw);
        if !fos_kernel_crypto::sha256::ct_eq(observed.as_bytes(), meta.digest.as_bytes())
            || raw.len() != meta.byte_len
        {
            meta.quarantined = true;
            return Err(DepotError::DigestMismatch {
                digest: meta.digest.clone(),
                observed,
                page_index: None,
            });
        }
        let observed_pages = page_hashes(&raw);
        if observed_pages.len() != meta.page_hashes.len() {
            meta.quarantined = true;
            return Err(DepotError::InvalidManifest);
        }
        for (idx, (exp_p, obs_p)) in meta
            .page_hashes
            .iter()
            .zip(observed_pages.iter())
            .enumerate()
        {
            if !fos_kernel_crypto::sha256::ct_eq(exp_p.as_bytes(), obs_p.as_bytes()) {
                meta.quarantined = true;
                return Err(DepotError::DigestMismatch {
                    digest: meta.digest.clone(),
                    observed: obs_p.clone(),
                    page_index: Some(idx),
                });
            }
        }
        Ok((
            SealedHandle {
                domain: meta.domain.clone(),
                digest: meta.digest.clone(),
                generation: meta.generation,
                byte_len: meta.byte_len,
                page_count: meta.page_hashes.len(),
            },
            raw,
        ))
    }

    /// Read verified sealed bytes (used to prove exact refault content in `fos-o51`).
    pub fn read_sealed(&mut self, handle: &SealedHandle) -> Result<Vec<u8>, DepotError> {
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_read()?;
        let (verified, bytes) = self.verified_bytes_locked(&handle.domain, &handle.digest)?;
        if verified.generation < handle.generation {
            return Err(DepotError::GenerationMismatch {
                expected: handle.generation,
                observed: verified.generation,
            });
        }
        if verified.byte_len != handle.byte_len || verified.page_count != handle.page_count {
            return Err(DepotError::InvalidManifest);
        }
        Ok(bytes)
    }

    /// Publish an authoritative durable root from a verified provisional pin (`fos-s6s`).
    /// When `simulate_crash_before_wal_drop` is true, writes the durable root and skips the
    /// subsequent WAL `TRANSFER` record to exercise crash recovery on the post-commit side!
    pub fn publish_root(
        &mut self,
        root_name: &str,
        pub_id: &str,
        expected_digest: &str,
        expected_gen: u64,
        simulate_crash_before_wal_drop: bool,
    ) -> Result<RootRecord, DepotError> {
        self.require_writable()?;
        validate_token("root_name", root_name)?;
        validate_digest(expected_digest)?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        let pin = self
            .provisional_pins
            .get(pub_id)
            .cloned()
            .ok_or_else(|| DepotError::PublicationNotFound(pub_id.to_string()))?;
        if pin.state == PinState::Aborted {
            return Err(DepotError::PublicationAborted(pub_id.to_string()));
        }
        if pin.root_digest != expected_digest || pin.generation != expected_gen {
            return Err(DepotError::GenerationMismatch {
                expected: expected_gen,
                observed: pin.generation,
            });
        }
        // Verify seal before publishing root (tampered payload leaves manifest unreachable!).
        let live = self.seal_locked(&pin.domain, &pin.root_digest)?;
        // A retry reads the committed decision. An intervening dedup hit
        // changes the live generation but cannot undo that decision.
        if pin.state == PinState::Transferred {
            return self
                .roots
                .get(&(pin.domain, root_name.to_string()))
                .filter(|r| {
                    r.generation == pin.generation
                        && r.digest == pin.root_digest
                        && r.owner == pin.owner
                        && r.closure == pin.closure
                })
                .cloned()
                .ok_or_else(|| DepotError::PublicationAlreadyTransferred(pub_id.to_string()));
        }
        if live.generation != expected_gen {
            return Err(DepotError::GenerationMismatch {
                expected: expected_gen,
                observed: live.generation,
            });
        }
        let closure_csv = pin.closure.join(",");
        let root_line = format!(
            "ADD_ROOT\t{}\t{root_name}\t{}\t{}\t{}\t{closure_csv}",
            pin.domain, pin.root_digest, pin.generation, pin.owner
        );
        self.append_locked(Log::Roots, &root_line)?;
        let record = RootRecord {
            domain: pin.domain.clone(),
            root_name: root_name.to_string(),
            digest: pin.root_digest.clone(),
            closure: pin.closure.clone(),
            generation: pin.generation,
            owner: pin.owner.clone(),
        };
        self.roots
            .insert((pin.domain.clone(), root_name.to_string()), record.clone());

        // The durable root is the decision even if the WAL acknowledgement
        // is lost. Cancellation must never undo that decision.
        if let Some(p) = self.provisional_pins.get_mut(pub_id) {
            p.state = PinState::Transferred;
        }
        if !simulate_crash_before_wal_drop {
            self.append_locked(Log::Pins, &format!("TRANSFER\t{pub_id}"))?;
        }
        Ok(record)
    }

    /// Cancel an unresolved publication (`fos-ls4`, `fos-s6s`): makes subsequent commit impossible
    /// and releases its provisional hold so collection can reclaim the orphan.
    pub fn cancel_publish(&mut self, pub_id: &str) -> Result<(), DepotError> {
        self.require_writable()?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        self.cancel_publish_locked(pub_id)
    }

    pub(crate) fn cancel_publish_locked(&mut self, pub_id: &str) -> Result<(), DepotError> {
        self.require_writable()?;
        validate_token("pub_id", pub_id)?;
        match self.provisional_pin_state(pub_id) {
            None => return Err(DepotError::PublicationNotFound(pub_id.to_string())),
            Some(PinState::Transferred) => {
                return Err(DepotError::PublicationAlreadyTransferred(
                    pub_id.to_string(),
                ));
            }
            Some(PinState::Aborted) => return Ok(()),
            Some(PinState::Provisional) => {}
        }
        self.append_locked(Log::Pins, &format!("ABORT\t{pub_id}"))?;
        if let Some(pin) = self.provisional_pins.get_mut(pub_id) {
            pin.state = PinState::Aborted;
        }
        Ok(())
    }

    pub fn remove_root(&mut self, domain: &str, root_name: &str) -> Result<(), DepotError> {
        validate_domain(domain)?;
        validate_token("root_name", root_name)?;
        self.append(Log::Roots, &format!("REMOVE_ROOT\t{domain}\t{root_name}"))?;
        self.roots
            .remove(&(domain.to_string(), root_name.to_string()));
        Ok(())
    }

    pub fn register_kernel_pin(
        &mut self,
        mapping_id: &str,
        domain: &str,
        digest: &str,
    ) -> Result<(), DepotError> {
        self.require_consistent_logs()?;
        validate_token("mapping_id", mapping_id)?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_read()?;
        self.seal_locked(domain, digest)?;
        KernelPin {
            mapping_id: mapping_id.to_string(),
            domain: domain.to_string(),
            digest: digest.to_string(),
        }
        .bind(&mut self.kernel_pins)
    }

    pub fn release_kernel_pin(&mut self, mapping_id: &str) {
        self.kernel_pins.remove(mapping_id);
        if let Collector::AwaitingCensus { released } = &mut self.collector
            && validate_token("mapping_id", mapping_id).is_ok()
        {
            released.insert(mapping_id.to_string());
        }
    }

    /// Accept one complete snapshot per recovery (§21.1). The custodian supplies
    /// the snapshot and delivers subsequent changes via register/release.
    /// Return the number of snapshot entries acknowledged, including retirements.
    pub fn reopen_depot_pins(
        &mut self,
        expected_collector_gen: u64,
        live_pins: &[KernelPin],
    ) -> Result<usize, DepotError> {
        if expected_collector_gen != self.collector_gen {
            return Err(DepotError::StaleCollectorGeneration {
                snapshot_gen: expected_collector_gen,
                live_gen: self.collector_gen,
            });
        }
        self.require_consistent_logs()?;
        let _lock = self.backing.lock_store()?;
        match self.behind_journals() {
            Ok(false) => {}
            Ok(true) => {
                self.collector = Collector::ReplayRequired;
                return Err(DepotError::SweepFenced(
                    "Depot journals advanced on disk; reopen before census".into(),
                ));
            }
            Err(err) => {
                self.collector = Collector::ReplayRequired;
                return Err(err);
            }
        }
        let Collector::AwaitingCensus { released } = &self.collector else {
            return Err(DepotError::InvalidInput(
                "no pending kernel pin census".into(),
            ));
        };
        let mut merged = self.kernel_pins.clone();
        let mut seen = BTreeSet::new();
        for pin in live_pins {
            validate_token("mapping_id", &pin.mapping_id)?;
            validate_domain(&pin.domain)?;
            validate_digest(&pin.digest)?;
            if !seen.insert(&pin.mapping_id) {
                return Err(DepotError::InvalidInput(
                    "duplicate mapping_id in census".into(),
                ));
            }
            if !released.contains(&pin.mapping_id) {
                pin.clone().bind(&mut merged)?;
            }
        }
        // Check both recovery sources at the same barrier. Missing bytes are
        // legitimate only for objects no longer covered by any hold.
        for (domain, digest) in self.reachable_set(&merged) {
            self.verify_one(&domain, &digest)?;
        }
        self.kernel_pins = merged;
        self.collector = Collector::Active;
        Ok(live_pins.len())
    }

    fn reachable_set(&self, pins: &BTreeMap<String, KernelPin>) -> BTreeSet<(String, String)> {
        let mut live = BTreeSet::new();
        for root in self.roots.values() {
            live.insert((root.domain.clone(), root.digest.clone()));
            for d in &root.closure {
                live.insert((root.domain.clone(), d.clone()));
            }
        }
        for pin in self.provisional_pins.values() {
            if pin.state == PinState::Provisional {
                live.insert((pin.domain.clone(), pin.root_digest.clone()));
                for d in &pin.closure {
                    live.insert((pin.domain.clone(), d.clone()));
                }
            }
        }
        for kp in pins.values() {
            live.insert((kp.domain.clone(), kp.digest.clone()));
        }
        self.expand_closure(live)
    }

    fn expand_closure(&self, mut live: BTreeSet<(String, String)>) -> BTreeSet<(String, String)> {
        // Transitive closure over object children within the same sharing domain.
        let mut stack: Vec<(String, String)> = live.iter().cloned().collect();
        while let Some(cur) = stack.pop() {
            if let Some(meta) = self.objects.get(&cur) {
                for child in &meta.children {
                    let ck = (cur.0.clone(), child.clone());
                    if live.insert(ck.clone()) {
                        stack.push(ck);
                    }
                }
            }
        }
        live
    }

    /// Phase 1 of mark/sweep (`fos-uuz`): capture candidate unreachable objects at `mark_epoch`
    /// under `collector_gen`, allowing callers to pause between mark and sweep!
    pub fn begin_mark(&self) -> Result<MarkSnapshot, DepotError> {
        if self.is_sweep_fenced() {
            return Err(DepotError::SweepFenced(
                "collection fenced until WAL replay and ReopenDepotPins complete".into(),
            ));
        }
        let _lock = self.backing.lock_store()?;
        if self.behind_journals()? {
            return Err(DepotError::SweepFenced(
                "Depot journals advanced on disk; reopen before marking".into(),
            ));
        }
        let reachable = self.reachable_set(&self.kernel_pins);
        let mut candidates = Vec::new();
        for ((domain, digest), meta) in &self.objects {
            if !reachable.contains(&(domain.clone(), digest.clone())) {
                candidates.push((domain.clone(), digest.clone(), meta.generation));
            }
        }
        Ok(MarkSnapshot {
            collector_gen: self.collector_gen,
            mark_epoch: self.gc_epoch,
            candidates,
        })
    }

    /// Phase 2 of mark/sweep (`fos-uuz`, `fos-ls4`, `fos-o51`, `fos-s6s`):
    /// Rechecks collector generation, `sweep_fenced`, on-disk journal currency under
    /// the store lock, current `reachable_set`, AND `last_touched_gc_epoch` / `generation`
    /// under the same barrier before unlinking!
    pub fn finish_sweep(&mut self, snapshot: &MarkSnapshot) -> Result<SweepReport, DepotError> {
        if self.is_sweep_fenced() {
            return Err(DepotError::SweepFenced(
                "collection fenced until WAL replay and ReopenDepotPins complete".into(),
            ));
        }
        if snapshot.collector_gen != self.collector_gen {
            return Err(DepotError::StaleCollectorGeneration {
                snapshot_gen: snapshot.collector_gen,
                live_gen: self.collector_gen,
            });
        }
        let _lock = self.backing.lock_store()?;
        match self.behind_journals() {
            Ok(false) => {}
            Ok(true) => {
                self.collector = Collector::ReplayRequired;
                return Err(DepotError::SweepFenced(
                    "Depot journals advanced on disk; reopen before sweeping".into(),
                ));
            }
            Err(err) => {
                self.collector = Collector::ReplayRequired;
                return Err(err);
            }
        }
        let live_now = self.reachable_set(&self.kernel_pins);
        let mut reclaimed = Vec::new();
        let mut preserved_by_barrier = Vec::new();

        for (domain, digest, marked_gen) in &snapshot.candidates {
            let key = (domain.clone(), digest.clone());
            let Some(meta) = self.objects.get(&key) else {
                continue;
            };
            // Barrier recheck: NEVER reclaim if now reachable OR touched after mark_epoch OR generation changed!
            if live_now.contains(&key)
                || meta.last_touched_gc_epoch > snapshot.mark_epoch
                || meta.generation != *marked_gen
            {
                preserved_by_barrier.push((domain.clone(), digest.clone()));
                continue;
            }
            self.backing.delete_object(domain, digest)?;
            self.objects.remove(&key);
            reclaimed.push((domain.clone(), digest.clone()));
        }

        self.backing.clean_stray_temp_files()?;

        Ok(SweepReport {
            collector_gen: self.collector_gen,
            mark_epoch: snapshot.mark_epoch,
            reclaimed,
            preserved_by_barrier,
        })
    }

    /// Convenience single-call mark+sweep.
    pub fn sweep(&mut self) -> Result<SweepReport, DepotError> {
        let snap = self.begin_mark()?;
        self.finish_sweep(&snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_open_records_parent_sync_order_for_created_dirs() {
        let base = std::env::temp_dir().join(format!(
            "fos_depot_root_sync_unit_{}_{}",
            std::process::id(),
            NEXT_DEPOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if base.exists() {
            fs::remove_dir_all(&base).expect("clean stale base");
        }
        fs::create_dir_all(&base).expect("create base");

        // Multi-level creation syncs the parent of every folder it created, inner to outer.
        let nested = base.join("a").join("b").join("store");
        let synced_nested =
            Backing::ensure_hosted_root_dir(&nested).expect("create nested root dir");
        assert_eq!(
            synced_nested,
            vec![base.join("a").join("b"), base.join("a"), base.clone()]
        );

        // Single-level creation syncs only its direct parent.
        let single = base.join("single");
        let synced_single =
            Backing::ensure_hosted_root_dir(&single).expect("create single root dir");
        assert_eq!(synced_single, vec![base.clone()]);

        // Reopening an existing root creates nothing and syncs no parent directory.
        let synced_existing =
            Backing::ensure_hosted_root_dir(&single).expect("reopen existing root dir");
        assert!(synced_existing.is_empty());

        fs::remove_dir_all(&base).expect("cleanup base");
    }

    #[test]
    fn collector_gen_refuses_advancing_to_u64_max_without_writing_wal() {
        let dir = std::env::temp_dir().join(format!(
            "fos_depot_cg_max_unit_{}_{}",
            std::process::id(),
            NEXT_DEPOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean stale dir");
        }
        let mut d = Depot::open_hosted(&dir).expect("open hosted");
        d.put("dom-a", ObjectKind::Blob, b"seed", &[], "tx1", "alice")
            .expect("seed put");
        let wal_path = dir.join(Log::Pins.name());
        let wal_before = fs::read(&wal_path).expect("read pin_wal before");

        d.collector_gen = u64::MAX - 1;
        let err = d
            .restart()
            .expect_err("advancing collector_gen from u64::MAX - 1 to u64::MAX must fail");
        assert_eq!(err, DepotError::InvalidManifest);
        assert_eq!(
            fs::read(wal_path).expect("read pin_wal after"),
            wal_before,
            "refused restart must not append COLLECTOR_GEN at u64::MAX"
        );
        Depot::read_hosted(&dir).expect("store must remain readable after refused overflow");

        fs::remove_dir_all(dir).expect("cleanup dir");
    }
}
