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
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DEPOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    },
}

impl Backing {
    fn embedding(&self) -> Embedding {
        match self {
            Self::Simulated { .. } => Embedding::Simulated,
            Self::Hosted { .. } => Embedding::Hosted,
        }
    }

    fn hosted_object_path(root_dir: &Path, domain: &str, digest: &str) -> PathBuf {
        let hex = digest.strip_prefix("blake3:").unwrap_or(digest);
        let fan = &hex[..2.min(hex.len())];
        root_dir
            .join("domains")
            .join(domain)
            .join("objects")
            .join(fan)
            .join(hex)
    }

    fn write_object(&mut self, domain: &str, digest: &str, bytes: &[u8]) -> Result<(), DepotError> {
        match self {
            Self::Simulated { blobs, .. } => {
                blobs.insert((domain.to_string(), digest.to_string()), bytes.to_vec());
                Ok(())
            }
            Self::Hosted { root_dir, .. } => {
                let final_path = Self::hosted_object_path(root_dir, domain, digest);
                if fs::symlink_metadata(&final_path).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(DepotError::IoError(
                        "refusing to overwrite symlink depot object".into(),
                    ));
                }
                let parent = final_path
                    .parent()
                    .ok_or_else(|| DepotError::IoError("missing parent".into()))?;
                fs::create_dir_all(parent).map_err(|e| DepotError::IoError(e.to_string()))?;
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
                    f.write_all(bytes)
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    f.sync_all()
                        .map_err(|e| DepotError::IoError(e.to_string()))?;
                    Ok(())
                })();
                if let Err(e) = write_res {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort removal of uncommitted temp object while returning write/sync error"
                    )]
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                #[cfg(unix)]
                if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort removal of temp object after chmod 0600 failure"
                    )]
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DepotError::IoError(e.to_string()));
                }
                if let Err(e) = fs::rename(&tmp_path, &final_path) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort removal of temp object after failed atomic rename"
                    )]
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DepotError::IoError(e.to_string()));
                }
                Self::sync_directory(parent)
            }
        }
    }

    fn read_object(&self, domain: &str, digest: &str) -> Result<Vec<u8>, DepotError> {
        match self {
            Self::Simulated { blobs, .. } => blobs
                .get(&(domain.to_string(), digest.to_string()))
                .cloned()
                .ok_or_else(|| DepotError::NotFound(digest.to_string())),
            Self::Hosted { root_dir, .. } => {
                let path = Self::hosted_object_path(root_dir, domain, digest);
                fs::read(&path).map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => DepotError::NotFound(digest.to_string()),
                    _ => DepotError::IoError(e.to_string()),
                })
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
                let path = Self::hosted_object_path(root_dir, domain, digest);
                let file = File::open(&path).map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => DepotError::NotFound(digest.to_string()),
                    _ => DepotError::IoError(e.to_string()),
                })?;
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
                let path = Self::hosted_object_path(root_dir, domain, digest);
                let mut data =
                    fs::read(&path).map_err(|_| DepotError::NotFound(digest.to_string()))?;
                let byte = data
                    .get_mut(offset)
                    .ok_or_else(|| DepotError::IoError("tamper offset out of bounds".into()))?;
                *byte ^= xor_mask;
                fs::write(&path, &data).map_err(|e| DepotError::IoError(e.to_string()))?;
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
                let path = Self::hosted_object_path(root_dir, domain, digest);
                if path.exists() {
                    // Rename to `.reclaimed` tombstones or unlink? Wait: in a real Depot GC
                    // service reclaiming unreachable objects inside a test scratch dir, removing
                    // the unreferenced object file is the exact §21.1 GC contract!
                    fs::remove_file(&path).map_err(|e| DepotError::IoError(e.to_string()))?;
                }
                Ok(())
            }
        }
    }

    fn sync_directory(dir: &Path) -> Result<(), DepotError> {
        File::open(dir)
            .and_then(|file| file.sync_all())
            .map_err(|e| DepotError::IoError(e.to_string()))
    }

    fn append_frame(root_dir: &Path, log: &str, frame: &str) -> Result<(), DepotError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(root_dir.join(log))
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        writeln!(file, "{frame}").map_err(|e| DepotError::IoError(e.to_string()))?;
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
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(DepotError::IoError(e.to_string())),
        };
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
            } => Self::read_journal(root_dir, Log::Pins, known_bytes)?,
        })
    }

    fn read_root_log(&mut self) -> Result<Vec<String>, DepotError> {
        Self::verify_frames(match self {
            Self::Simulated { root_records, .. } => root_records.clone(),
            Self::Hosted {
                root_dir,
                known_bytes,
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

#[derive(Clone, Debug)]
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
        fs::create_dir_all(root_dir).map_err(|e| DepotError::IoError(e.to_string()))?;
        let mut depot = Self::empty(Backing::Hosted {
            root_dir: root_dir.to_path_buf(),
            known_bytes: [0; 2],
        });
        let has_wal = root_dir
            .join(Log::Pins.name())
            .try_exists()
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        let has_roots = root_dir
            .join(Log::Roots.name())
            .try_exists()
            .map_err(|e| DepotError::IoError(e.to_string()))?;
        if has_wal || has_roots {
            depot.recover_collector()?;
        }
        Ok(depot)
    }

    /// Open a store whose journals cannot be written now, for example because
    /// the disk is full (`fos-zckc7.8`). They are checked as strictly as by
    /// `open_hosted`, but get no opening record. Without that record this
    /// instance refuses every change and every sweep.
    pub fn read_hosted(root_dir: &Path) -> Result<Self, DepotError> {
        let mut depot = Self::empty(Backing::Hosted {
            root_dir: root_dir.to_path_buf(),
            known_bytes: [0; 2],
        });
        depot.replay_durable_state()?;
        depot.collector = Collector::ReadOnly;
        Ok(depot)
    }

    /// Simulate a process crash & restart on the exact durable backing store (`fos-o51`, `fos-s6s`, `fos-uuz`).
    /// Drops all volatile state (including volatile kernel pins & active sweeps), replays durable WAL +
    /// roots, increments `collector_gen`, and fences sweep until `reopen_depot_pins` runs!
    pub fn restart(&self) -> Result<Self, DepotError> {
        let mut fresh = Self {
            gc_epoch: self.gc_epoch,
            collector_gen: self.collector_gen,
            next_pub_seq: self.next_pub_seq,
            ..Self::empty(self.backing.clone())
        };
        fresh.recover_collector()?;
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
        } = &self.backing
        else {
            return Ok(false);
        };
        let mut behind = matches!(self.collector, Collector::ReplayRequired);
        for log in [Log::Pins, Log::Roots] {
            let len = match fs::metadata(root_dir.join(log.name())) {
                Ok(meta) => meta.len(),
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

    fn recover_collector(&mut self) -> Result<(), DepotError> {
        self.collector = Collector::AwaitingCensus {
            released: BTreeSet::new(),
        };
        self.replay_durable_state()?;
        self.collector_gen = self
            .collector_gen
            .checked_add(1)
            .ok_or(DepotError::InvalidManifest)?;
        self.append(Log::Pins, &format!("COLLECTOR_GEN\t{}", self.collector_gen))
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

    fn append(&mut self, log: Log, line: &str) -> Result<(), DepotError> {
        self.require_writable()?;
        // A failed sync may still have committed. Do not let a conflicting
        // decision or an old sweep proceed before replay resolves the cut.
        self.backing.append(log, line).inspect_err(|_| {
            self.collector = Collector::ReplayRequired;
        })
    }

    fn replay_durable_state(&mut self) -> Result<(), DepotError> {
        // 1. Replay checksummed pin WAL (`PUT`, `TRANSFER`, `ABORT`, `COLLECTOR_GEN`).
        let mut transfers = BTreeSet::new();
        let mut last_collector = 1;
        let mut last_seq = 0;
        let wal = self.backing.read_wal()?;
        for rec in wal {
            let parts: Vec<&str> = rec.split('\t').collect();
            match parts.first().copied() {
                Some("COLLECTOR_GEN") if parts.len() == 2 => {
                    let cg = parts[1].parse().map_err(|_| DepotError::InvalidManifest)?;
                    if cg <= last_collector {
                        return Err(DepotError::InvalidManifest);
                    }
                    last_collector = cg;
                    self.collector_gen = self.collector_gen.max(cg);
                }
                Some("PUT") if parts.len() == 10 => {
                    let pub_id = parts[1].to_string();
                    let seq = pub_id
                        .strip_prefix("pub_")
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or(DepotError::InvalidManifest)?;
                    if seq <= last_seq || pub_id != format!("pub_{seq}") {
                        return Err(DepotError::InvalidManifest);
                    }
                    last_seq = seq;
                    self.next_pub_seq = self
                        .next_pub_seq
                        .max(seq.checked_add(1).ok_or(DepotError::InvalidManifest)?);
                    validate_token("tx_id", parts[2])?;
                    validate_token("owner", parts[3])?;
                    let tx_id = parts[2].to_string();
                    let owner = parts[3].to_string();
                    let domain = parts[4].to_string();
                    let digest = parts[5].to_string();
                    validate_domain(&domain)?;
                    validate_digest(&digest)?;
                    let kind = ObjectKind::parse(parts[6]).ok_or(DepotError::InvalidManifest)?;
                    let generation: u64 =
                        parts[7].parse().map_err(|_| DepotError::InvalidManifest)?;
                    let gc_epoch: u64 =
                        parts[8].parse().map_err(|_| DepotError::InvalidManifest)?;
                    let children: Vec<String> = if parts[9].is_empty() {
                        vec![]
                    } else {
                        parts[9].split(',').map(String::from).collect()
                    };
                    for child in &children {
                        validate_digest(child)?;
                        if child == &digest
                            || !self
                                .generations
                                .contains_key(&(domain.clone(), child.clone()))
                        {
                            return Err(DepotError::InvalidManifest);
                        }
                    }
                    let key = (domain.clone(), digest.clone());
                    if self
                        .metadata
                        .get(&key)
                        .is_some_and(|(k, c)| *k != kind || c != &children)
                    {
                        return Err(DepotError::InvalidManifest);
                    }
                    if !children.is_empty() {
                        let descendants = self.expand_metadata_closure(
                            children
                                .iter()
                                .map(|child| (domain.clone(), child.clone()))
                                .collect(),
                        );
                        if descendants.contains(&key) {
                            return Err(DepotError::InvalidManifest);
                        }
                    }
                    self.gc_epoch = self.gc_epoch.max(gc_epoch);
                    let previous = self.generations.insert(key.clone(), generation);
                    if generation == 0 || previous.is_some_and(|g| g >= generation) {
                        return Err(DepotError::InvalidManifest);
                    }
                    self.metadata
                        .entry(key.clone())
                        .or_insert_with(|| (kind, children.clone()));
                    // A swept incarnation may legitimately be absent. Recovery
                    // checks all surviving holds before it enables collection.
                    let surviving = match self.backing.read_object(&domain, &digest) {
                        Ok(bytes) => Some(bytes),
                        Err(DepotError::NotFound(_)) => None,
                        Err(err) => return Err(err),
                    };
                    if let Some(bytes) = surviving {
                        let quarantined = blake3_hex(&bytes) != digest;
                        let ph = if quarantined {
                            Vec::new()
                        } else {
                            page_hashes(&bytes)
                        };
                        self.objects.insert(
                            key,
                            ObjectMeta {
                                domain: domain.clone(),
                                digest: digest.clone(),
                                kind,
                                generation,
                                last_touched_gc_epoch: gc_epoch,
                                byte_len: bytes.len(),
                                page_hashes: ph,
                                children: children.clone(),
                                quarantined,
                            },
                        );
                    }
                    let mut closure = vec![digest.clone()];
                    closure.extend(children);
                    self.provisional_pins.insert(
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
                    // A WAL acknowledgement alone cannot release a hold, and a cancelled
                    // publication can never be transferred afterward.
                    let pin = self
                        .provisional_pins
                        .get(parts[1])
                        .ok_or(DepotError::InvalidManifest)?;
                    if pin.state == PinState::Aborted || !transfers.insert(parts[1].to_owned()) {
                        return Err(DepotError::InvalidManifest);
                    }
                }
                Some("ABORT") if parts.len() == 2 => {
                    if transfers.contains(parts[1]) {
                        return Err(DepotError::InvalidManifest);
                    }
                    let pin = self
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
        self.replay_roots(transfers)
    }

    fn replay_roots(&mut self, mut transfers: BTreeSet<String>) -> Result<(), DepotError> {
        // Each publication can authorize exactly one ADD_ROOT, even if
        // that root is subsequently replaced or removed.
        let mut offers = BTreeMap::new();
        for pin in self.provisional_pins.values_mut() {
            if pin.state == PinState::Provisional {
                offers.insert(
                    (pin.domain.clone(), pin.root_digest.clone(), pin.generation),
                    pin,
                );
            }
        }
        let root_log = self.backing.read_root_log()?;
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
                    let generation: u64 =
                        parts[4].parse().map_err(|_| DepotError::InvalidManifest)?;
                    let pin = offers
                        .remove(&(domain.clone(), digest.clone(), generation))
                        .ok_or(DepotError::InvalidManifest)?;
                    if pin.owner != parts[5] || pin.closure.join(",") != parts[6] {
                        return Err(DepotError::InvalidManifest);
                    }
                    // A crash can leave the root durable before the WAL
                    // acknowledgement. The root is the authoritative decision.
                    pin.state = PinState::Transferred;
                    transfers.remove(&pin.pub_id);
                    self.roots.insert(
                        (domain.clone(), root_name.clone()),
                        RootRecord {
                            domain,
                            root_name,
                            digest,
                            closure: pin.closure.clone(),
                            generation,
                            owner: pin.owner.clone(),
                        },
                    );
                }
                Some("REMOVE_ROOT") if parts.len() == 3 => {
                    validate_domain(parts[1])?;
                    validate_token("root_name", parts[2])?;
                    self.roots
                        .remove(&(parts[1].to_string(), parts[2].to_string()));
                }
                _ => return Err(DepotError::InvalidManifest),
            }
        }
        if !transfers.is_empty() {
            return Err(DepotError::InvalidManifest);
        }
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
            && match self.backing.read_object(domain, &digest) {
                Ok(bytes) => blake3_hex(&bytes) == digest,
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
        self.append(Log::Pins, &wal_body)?;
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
        let payload = self.put(scope.domain, scope.kind, quarantine, &[], tx_id, owner)?;
        let offer = self.put(
            scope.domain,
            ObjectKind::Manifest,
            &manifest,
            std::slice::from_ref(&payload.digest),
            tx_id,
            owner,
        );
        // Either the durable manifest pin now covers the payload, or the
        // failed import must relinquish its standalone provisional hold.
        self.release_intermediate_holds(vec![payload.pub_id], offer)
    }

    pub(crate) fn release_intermediate_holds(
        &mut self,
        holds: Vec<String>,
        offer: Result<PutReceipt, DepotError>,
    ) -> Result<PutReceipt, DepotError> {
        let mut cancel_err: Option<DepotError> = None;
        for id in holds {
            if let Err(err) = self.cancel_publish(&id)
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
                    reason = "rolling back provisional publish receipt while returning prior hold-cancel failure"
                )]
                let _ = self.cancel_publish(&receipt.pub_id);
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
        if !self
            .objects
            .get(&(domain.clone(), digest.clone()))
            .is_some_and(|m| m.kind == scope.kind && m.children.is_empty())
        {
            return Err(DepotError::InvalidManifest);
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
                if let Some(m) = self.objects.get_mut(&(domain, root_digest)) {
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
        validate_domain(domain)?;
        validate_digest(digest)?;
        self.backing.tamper_byte(domain, digest, offset, xor_mask)
    }

    /// `depot.seal` (`FOS-INV-22`, `fos-fxx`): verify full BLAKE3 digest AND every 4 KiB page hash
    /// of the stored payload (and every child in a manifest closure). Any byte mismatch fails closed
    /// and quarantines/blocks the manifest from becoming reachable!
    /// Cross-domain lookups return `NotFound` identically to missing digests so no cross-domain
    /// existence oracle exists (§21.1, §22.11).
    pub fn seal(&mut self, domain: &str, digest: &str) -> Result<SealedHandle, DepotError> {
        self.verified_bytes(domain, digest)
            .map(|(handle, _)| handle)
    }

    fn verified_bytes(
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
                        for ancestor in visiting {
                            if let Some(meta) =
                                self.objects.get_mut(&(domain.to_string(), ancestor))
                            {
                                meta.quarantined = true;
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
        let raw = self
            .backing
            .read_object_bounded(domain, digest, expected_len)?;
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
            if exp_p != obs_p {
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
        let (verified, bytes) = self.verified_bytes(&handle.domain, &handle.digest)?;
        if verified.generation < handle.generation {
            return Err(DepotError::GenerationMismatch {
                expected: handle.generation,
                observed: verified.generation,
            });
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
        let live = self.seal(&pin.domain, &pin.root_digest)?;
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
        self.append(Log::Roots, &root_line)?;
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
            self.append(Log::Pins, &format!("TRANSFER\t{pub_id}"))?;
        }
        Ok(record)
    }

    /// Cancel an unresolved publication (`fos-ls4`, `fos-s6s`): makes subsequent commit impossible
    /// and releases its provisional hold so collection can reclaim the orphan.
    pub fn cancel_publish(&mut self, pub_id: &str) -> Result<(), DepotError> {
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
        self.append(Log::Pins, &format!("ABORT\t{pub_id}"))?;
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
        self.seal(domain, digest)?;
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

    fn expand_metadata_closure(
        &self,
        mut live: BTreeSet<(String, String)>,
    ) -> BTreeSet<(String, String)> {
        let mut stack: Vec<(String, String)> = live.iter().cloned().collect();
        while let Some(cur) = stack.pop() {
            if let Some((_, children)) = self.metadata.get(&cur) {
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

    /// Phase 1 of mark/sweep (`fos-uuz`): capture candidate unreachable objects at `mark_epoch`
    /// under `collector_gen`, allowing callers to pause between mark and sweep!
    pub fn begin_mark(&self) -> Result<MarkSnapshot, DepotError> {
        if self.is_sweep_fenced() {
            return Err(DepotError::SweepFenced(
                "collection fenced until WAL replay and ReopenDepotPins complete".into(),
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
    /// Rechecks collector generation, `sweep_fenced`, current `reachable_set`, AND
    /// `last_touched_gc_epoch` / `generation` under the same barrier before unlinking!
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
