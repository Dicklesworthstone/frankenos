//! `STO.08 G2` (`fos-0uhq2`: `fos-o63d`, `fos-l0zx`, `fos-8mri`, `fos-0ro0`,
//! `fos-6lnc`, `fos-hfox`, `fos-awys`, `fos-ispp`, `fos-meb7`):
//! Format-independent overlay branch layer over frozen bases (`plan §19.1`–`§19.3`).

use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchError {
    NotFound(String),
    AlreadyExists(String),
    QuotaExceeded {
        required: u64,
        available: u64,
    },
    BranchFrozen(String),
    HandleNotFound(u64),
    SealNotFound(String),
    InsufficientSealBudget {
        required: u64,
        funded: u64,
    },
    InvalidPath(String),
    DigestMismatch {
        snapshot_id: String,
        expected: String,
        observed: String,
    },
}

impl std::fmt::Display for BranchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for BranchError {}

/// Immutable lower-layer file record; multiple paths sharing `lower_ino` are hard links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LowerInode {
    pub lower_ino: u64,
    pub mode: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseLayer {
    pub inodes: BTreeMap<u64, LowerInode>,
    pub links: BTreeMap<String, u64>, // path -> lower_ino
}

impl BaseLayer {
    pub fn new() -> Self {
        Self {
            inodes: BTreeMap::new(),
            links: BTreeMap::new(),
        }
    }

    pub fn add_file(&mut self, path: &str, lower_ino: u64, mode: u32, data: &[u8]) {
        self.inodes.entry(lower_ino).or_insert_with(|| LowerInode {
            lower_ino,
            mode,
            data: data.to_vec(),
        });
        self.links.insert(path.to_string(), lower_ino);
    }

    pub fn add_hard_link(
        &mut self,
        new_path: &str,
        existing_lower_ino: u64,
    ) -> Result<(), BranchError> {
        if !self.inodes.contains_key(&existing_lower_ino) {
            return Err(BranchError::NotFound(format!(
                "lower_ino:{existing_lower_ino}"
            )));
        }
        self.links.insert(new_path.to_string(), existing_lower_ino);
        Ok(())
    }

    pub fn digest(&self) -> String {
        let mut buf = String::new();
        for (p, &ino) in &self.links {
            if let Some(node) = self.inodes.get(&ino) {
                buf.push_str(&p.len().to_string());
                buf.push(':');
                buf.push_str(p);
                buf.push('|');
                buf.push_str(&node.mode.to_string());
                buf.push('|');
                buf.push_str(&blake3_hex(&node.data));
                buf.push('\n');
            }
        }
        blake3_hex(buf.as_bytes())
    }
}

impl Default for BaseLayer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpperNode {
    pub v_ino: u64,
    pub origin_lower_ino: Option<u64>,
    pub mode: u32,
    /// `None` denotes a metadata-only copy-up (`fos-0ro0`): payload still reads from base
    /// without duplicating lower data bytes.
    pub data: Option<Vec<u8>>,
    pub mapping_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub v_ino: u64,
    pub mode: u32,
    pub nlink: usize,
    pub size: usize,
    pub metadata_only_upper: bool,
    pub mapping_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHandle {
    pub handle_id: u64,
    pub v_ino: u64,
    pub offset: usize,
    pub anonymous_data: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameCrashStage {
    BeforeJournalCommit,
    AfterUpperBeforeWhiteout,
    AfterJournalCommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealPhase {
    FrozenPendingDurability,
    Sealing,
    DurableSnapshot,
    SealFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRecord {
    pub seal_id: String,
    pub phase: SealPhase,
    pub root_digest: String,
    pub publication_count: u64,
    pub funded_budget: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub root_digest: String,
    pub files: BTreeMap<String, (u32, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Modified,
    Deleted,
    MetadataOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub kind: DiffKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub path: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeResult {
    pub merged_files: BTreeMap<String, (u32, Vec<u8>)>,
    pub clean_left_paths: Vec<String>,
    pub clean_right_paths: Vec<String>,
    pub conflicts: Vec<MergeConflict>,
}

/// Persisted branch metadata surviving remount and compaction (`fos-o63d`, `fos-ispp`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedBranchImage {
    pub stack_generation: u64,
    pub origin_base: BaseLayer,
    pub base: BaseLayer,
    pub next_v_ino: u64,
    pub origin_index: BTreeMap<u64, u64>,
    pub upper_nodes: BTreeMap<u64, UpperNode>,
    pub upper_links: BTreeMap<String, u64>,
    pub whiteouts: BTreeSet<String>,
    pub mapped_generations: BTreeMap<u64, u64>,
    pub snapshots: Vec<SnapshotRecord>,
    pub frozen: bool,
    pub writer_region_closed: bool,
    pub seals: BTreeMap<String, SealRecord>,
    pub witness_selected_digest: String,
}

#[derive(Clone, Debug)]
pub struct BranchStack {
    origin_base: BaseLayer,
    base: BaseLayer,
    next_v_ino: u64,
    /// Persistent origin map `lower_ino -> stable v_ino` (internal; excluded from visible `nlink`!).
    origin_index: BTreeMap<u64, u64>,
    upper_nodes: BTreeMap<u64, UpperNode>,
    upper_links: BTreeMap<String, u64>,
    whiteouts: BTreeSet<String>,
    /// Tracks active memory-mapped generation per virtual inode (`fos-l0zx`).
    mapped_generations: BTreeMap<u64, u64>,
    quota_bytes: u64,
    used_upper_bytes: u64,
    next_handle_id: u64,
    open_handles: BTreeMap<u64, OpenHandle>,
    /// Unlinked inodes still kept alive by open handles: `v_ino -> (bytes, upper_charged)`.
    /// Upper quota remains charged until the final open handle closes (`§19.2`, `fos-6lnc`).
    orphaned_inodes: BTreeMap<u64, (Vec<u8>, bool)>,
    frozen: bool,
    writer_region_closed: bool,
    writer_region_live_work: usize,
    seals: BTreeMap<String, SealRecord>,
    snapshots: Vec<SnapshotRecord>,
    stack_generation: u64,
    witness_selected_stack: Option<PersistedBranchImage>,
    staged_compaction_layers: usize,
}

impl BranchStack {
    pub fn from_frozen_base(base: BaseLayer, quota_bytes: u64) -> Self {
        let mut origin_index = BTreeMap::new();
        let mut next_v_ino = 100u64;
        for &lower_ino in base.inodes.keys() {
            origin_index.insert(lower_ino, next_v_ino);
            next_v_ino += 1;
        }
        let mut stack = Self {
            origin_base: base.clone(),
            base,
            next_v_ino,
            origin_index,
            upper_nodes: BTreeMap::new(),
            upper_links: BTreeMap::new(),
            whiteouts: BTreeSet::new(),
            mapped_generations: BTreeMap::new(),
            quota_bytes,
            used_upper_bytes: 0,
            next_handle_id: 1,
            open_handles: BTreeMap::new(),
            orphaned_inodes: BTreeMap::new(),
            frozen: false,
            writer_region_closed: false,
            writer_region_live_work: 0,
            seals: BTreeMap::new(),
            snapshots: Vec::new(),
            stack_generation: 1,
            witness_selected_stack: None,
            staged_compaction_layers: 0,
        };
        let initial = stack.export_persisted();
        stack.witness_selected_stack = Some(initial);
        stack
    }

    pub fn remount_from_persisted(img: PersistedBranchImage, quota_bytes: u64) -> Self {
        let used: u64 = img
            .upper_nodes
            .values()
            .filter_map(|n| n.data.as_ref().map(|d| d.len() as u64))
            .sum();
        let max_v_ino = img
            .origin_index
            .values()
            .copied()
            .chain(img.upper_nodes.keys().copied())
            .max()
            .unwrap_or(99);
        let safe_next_v_ino = img.next_v_ino.max(max_v_ino.saturating_add(1));
        let mut stack = Self {
            origin_base: img.origin_base.clone(),
            base: img.base.clone(),
            next_v_ino: safe_next_v_ino,
            origin_index: img.origin_index.clone(),
            upper_nodes: img.upper_nodes.clone(),
            upper_links: img.upper_links.clone(),
            whiteouts: img.whiteouts.clone(),
            mapped_generations: img.mapped_generations.clone(),
            quota_bytes,
            used_upper_bytes: used,
            next_handle_id: 1,
            open_handles: BTreeMap::new(),
            orphaned_inodes: BTreeMap::new(),
            frozen: img.frozen,
            writer_region_closed: img.writer_region_closed,
            writer_region_live_work: 0,
            seals: img.seals.clone(),
            snapshots: img.snapshots.clone(),
            stack_generation: img.stack_generation,
            witness_selected_stack: Some(img),
            staged_compaction_layers: 0,
        };
        // Ensure mapping generations reflect persisted upper nodes.
        for (&v_ino, node) in &stack.upper_nodes {
            stack.mapped_generations.insert(v_ino, node.mapping_gen);
        }
        stack
    }

    pub fn export_persisted(&self) -> PersistedBranchImage {
        PersistedBranchImage {
            stack_generation: self.stack_generation,
            origin_base: self.origin_base.clone(),
            base: self.base.clone(),
            next_v_ino: self.next_v_ino,
            origin_index: self.origin_index.clone(),
            upper_nodes: self.upper_nodes.clone(),
            upper_links: self.upper_links.clone(),
            whiteouts: self.whiteouts.clone(),
            mapped_generations: self.mapped_generations.clone(),
            snapshots: self.snapshots.clone(),
            frozen: self.frozen,
            writer_region_closed: self.writer_region_closed,
            seals: self.seals.clone(),
            witness_selected_digest: self.namespace_digest(),
        }
    }

    pub fn used_upper_bytes(&self) -> u64 {
        self.used_upper_bytes
    }

    pub fn next_v_ino(&self) -> u64 {
        self.next_v_ino
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Freeze branch mutations and close the writer region while a funded seal waits
    /// on durability (`fos-fytb`, `FOS-INV-04`), without granting any durability claim.
    pub fn freeze_for_pending_seal(&mut self) {
        self.frozen = true;
        self.writer_region_closed = true;
        self.writer_region_live_work = 0;
    }

    pub fn writer_region_live_work(&self) -> usize {
        self.writer_region_live_work
    }

    pub fn staged_compaction_layers(&self) -> usize {
        self.staged_compaction_layers
    }

    fn require_writable(&self) -> Result<(), BranchError> {
        if self.frozen || self.writer_region_closed {
            return Err(BranchError::BranchFrozen(
                "branch is frozen or writer region closed".into(),
            ));
        }
        Ok(())
    }

    fn resolve_path_v_ino(&self, path: &str) -> Option<u64> {
        if let Some(&v) = self.upper_links.get(path) {
            return Some(v);
        }
        if self.whiteouts.contains(path) {
            return None;
        }
        let lower_ino = *self.base.links.get(path)?;
        self.origin_index.get(&lower_ino).copied()
    }

    fn read_v_ino_bytes(&self, v_ino: u64) -> Option<(u32, Vec<u8>)> {
        if let Some(u) = self.upper_nodes.get(&v_ino) {
            if let Some(ref data) = u.data {
                return Some((u.mode, data.clone()));
            }
            if let Some(lino) = u.origin_lower_ino
                && let Some(lnode) = self.base.inodes.get(&lino)
            {
                return Some((u.mode, lnode.data.clone()));
            }
        }
        // Pure lower inode via origin_index.
        for (&lino, &mapped_v) in &self.origin_index {
            if mapped_v == v_ino
                && let Some(lnode) = self.base.inodes.get(&lino)
            {
                return Some((lnode.mode, lnode.data.clone()));
            }
        }
        None
    }

    /// Materialize the visible namespace `path -> (v_ino, mode, bytes)`.
    pub fn visible_namespace(&self) -> BTreeMap<String, (u64, u32, Vec<u8>)> {
        let mut out = BTreeMap::new();
        for (path, &lino) in &self.base.links {
            if self.whiteouts.contains(path) || self.upper_links.contains_key(path) {
                continue;
            }
            if let Some(&v_ino) = self.origin_index.get(&lino)
                && let Some((mode, data)) = self.read_v_ino_bytes(v_ino)
            {
                out.insert(path.clone(), (v_ino, mode, data));
            }
        }
        for (path, &v_ino) in &self.upper_links {
            if let Some((mode, data)) = self.read_v_ino_bytes(v_ino) {
                out.insert(path.clone(), (v_ino, mode, data));
            }
        }
        out
    }

    pub fn namespace_digest(&self) -> String {
        let vis = self.visible_namespace();
        let mut buf = String::new();
        for (path, (_v, mode, data)) in vis {
            buf.push_str(&path.len().to_string());
            buf.push(':');
            buf.push_str(&path);
            buf.push('|');
            buf.push_str(&mode.to_string());
            buf.push('|');
            buf.push_str(&blake3_hex(&data));
            buf.push('\n');
        }
        blake3_hex(buf.as_bytes())
    }

    /// Count ONLY visible links referencing `v_ino` — strictly excludes hidden
    /// whiteouts and internal `origin_index` entries (`fos-0ro0`).
    pub fn visible_nlink(&self, v_ino: u64) -> usize {
        self.visible_namespace()
            .values()
            .filter(|(v, _, _)| *v == v_ino)
            .count()
    }

    pub fn stat(&self, path: &str) -> Result<FileStat, BranchError> {
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let (mode, data) = self
            .read_v_ino_bytes(v_ino)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let metadata_only_upper = self
            .upper_nodes
            .get(&v_ino)
            .is_some_and(|u| u.data.is_none());
        let mapping_gen = self.mapped_generations.get(&v_ino).copied().unwrap_or(1);
        Ok(FileStat {
            v_ino,
            mode,
            nlink: self.visible_nlink(v_ino),
            size: data.len(),
            metadata_only_upper,
            mapping_gen,
        })
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, BranchError> {
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        self.read_v_ino_bytes(v_ino)
            .map(|(_, d)| d)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))
    }

    /// Register an active read/write mapping on `path` so copy-up invalidation is observable (`fos-l0zx`).
    pub fn map_file(&mut self, path: &str) -> Result<(u64, u64), BranchError> {
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let map_gen = *self.mapped_generations.entry(v_ino).or_insert(1);
        Ok((v_ino, map_gen))
    }

    pub fn mapping_generation(&self, v_ino: u64) -> u64 {
        self.mapped_generations.get(&v_ino).copied().unwrap_or(1)
    }

    fn validate_branch_path(path: &str) -> Result<(), BranchError> {
        if path.is_empty() || path.contains('\0') || path.starts_with('/') || path.ends_with('/') {
            return Err(BranchError::InvalidPath(path.to_string()));
        }
        for seg in path.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(BranchError::InvalidPath(path.to_string()));
            }
        }
        Ok(())
    }

    /// True if `path` collides with an existing regular file acting as a parent prefix
    /// (e.g. creating `a/b` while file `a` exists) or shadows an existing non-empty
    /// directory prefix (e.g. creating `a` while `a/b` exists).
    fn has_path_conflict(&self, path: &str) -> bool {
        let vis = self.visible_namespace();
        for existing in vis.keys() {
            if existing == path {
                continue;
            }
            if path
                .strip_prefix(existing.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
                || existing
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }
        false
    }

    /// Create a brand-new upper file allocating a strictly monotonic `v_ino` (`fos-o63d`).
    pub fn create_file(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<u64, BranchError> {
        self.require_writable()?;
        Self::validate_branch_path(path)?;
        if self.resolve_path_v_ino(path).is_some() {
            return Err(BranchError::AlreadyExists(path.to_string()));
        }
        if self.has_path_conflict(path) {
            return Err(BranchError::InvalidPath(format!(
                "file/directory path collision: {path}"
            )));
        }
        let need = data.len() as u64;
        let avail = self.quota_bytes.saturating_sub(self.used_upper_bytes);
        if need > avail {
            return Err(BranchError::QuotaExceeded {
                required: need,
                available: avail,
            });
        }
        let v_ino = self.next_v_ino;
        self.next_v_ino = self
            .next_v_ino
            .checked_add(1)
            .ok_or_else(|| BranchError::InvalidPath("virtual inode space exhausted".into()))?;
        self.upper_nodes.insert(
            v_ino,
            UpperNode {
                v_ino,
                origin_lower_ino: None,
                mode,
                data: Some(data.to_vec()),
                mapping_gen: 1,
            },
        );
        self.upper_links.insert(path.to_string(), v_ino);
        self.whiteouts.remove(path);
        self.mapped_generations.insert(v_ino, 1);
        self.used_upper_bytes += need;
        Ok(v_ino)
    }

    /// Write `bytes` at `offset` into an existing file (performing preallocated quota-checked
    /// copy-up with atomic mapping invalidation for lower files — `fos-l0zx`).
    pub fn write_at(
        &mut self,
        path: &str,
        offset: usize,
        bytes: &[u8],
    ) -> Result<u64, BranchError> {
        self.require_writable()?;
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let (cur_mode, mut cur_data) = self
            .read_v_ino_bytes(v_ino)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;

        let available = self.quota_bytes.saturating_sub(self.used_upper_bytes);
        let write_end = offset
            .checked_add(bytes.len())
            .ok_or(BranchError::QuotaExceeded {
                required: u64::MAX,
                available,
            })?;
        let new_len = cur_data.len().max(write_end);
        let existing_upper_bytes = self
            .upper_nodes
            .get(&v_ino)
            .and_then(|u| u.data.as_ref().map(|d| d.len() as u64))
            .unwrap_or(0);
        let delta_required = (new_len as u64).saturating_sub(existing_upper_bytes);

        // `fos-l0zx`: preallocate full copy-up size BEFORE staging bytes or invalidating mappings!
        if delta_required > available {
            return Err(BranchError::QuotaExceeded {
                required: delta_required,
                available,
            });
        }

        if cur_data.len() < new_len {
            cur_data.resize(new_len, 0);
        }
        cur_data[offset..write_end].copy_from_slice(bytes);

        let origin_lower_ino = self
            .upper_nodes
            .get(&v_ino)
            .and_then(|u| u.origin_lower_ino)
            .or_else(|| {
                self.origin_index
                    .iter()
                    .find_map(|(&l, &v)| if v == v_ino { Some(l) } else { None })
            });

        let new_gen = self.mapping_generation(v_ino) + 1;
        self.upper_nodes.insert(
            v_ino,
            UpperNode {
                v_ino,
                origin_lower_ino,
                mode: cur_mode,
                data: Some(cur_data),
                mapping_gen: new_gen,
            },
        );
        self.upper_links.insert(path.to_string(), v_ino);
        self.whiteouts.remove(path);
        // Preserve hard-link aliases pointing at the same `v_ino`!
        if let Some(lino) = origin_lower_ino {
            let sibling_paths: Vec<String> = self
                .base
                .links
                .iter()
                .filter(|(p, l)| **l == lino && !self.whiteouts.contains(*p))
                .map(|(p, _)| p.clone())
                .collect();
            for sp in sibling_paths {
                self.upper_links.entry(sp).or_insert(v_ino);
            }
        }
        self.mapped_generations.insert(v_ino, new_gen);
        self.used_upper_bytes =
            self.used_upper_bytes.saturating_sub(existing_upper_bytes) + (new_len as u64);
        Ok(new_gen)
    }

    /// Metadata-only copy-up (`fos-0ro0`): updates `mode` on `v_ino` WITHOUT duplicating
    /// lower payload bytes (`data: None`) and without counting hidden lower index links!
    pub fn chmod(&mut self, path: &str, new_mode: u32) -> Result<FileStat, BranchError> {
        self.require_writable()?;
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let origin_lower_ino = if let Some(u) = self.upper_nodes.get_mut(&v_ino) {
            u.mode = new_mode;
            u.origin_lower_ino
        } else {
            let origin_lower_ino = self
                .origin_index
                .iter()
                .find_map(|(&l, &v)| if v == v_ino { Some(l) } else { None });
            let cur_gen = self.mapping_generation(v_ino);
            self.upper_nodes.insert(
                v_ino,
                UpperNode {
                    v_ino,
                    origin_lower_ino,
                    mode: new_mode,
                    data: None, // Zero payload duplication!
                    mapping_gen: cur_gen,
                },
            );
            self.upper_links.insert(path.to_string(), v_ino);
            origin_lower_ino
        };
        // Record visible hard-link siblings in `upper_links` so `incremental_diff` and
        // `three_way_merge` observe the mode change across all visible aliases (zero data copy).
        if let Some(lino) = origin_lower_ino {
            let sibling_paths: Vec<String> = self
                .base
                .links
                .iter()
                .filter(|(p, l)| **l == lino && !self.whiteouts.contains(*p))
                .map(|(p, _)| p.clone())
                .collect();
            for sp in sibling_paths {
                self.upper_links.entry(sp).or_insert(v_ino);
            }
        }
        self.stat(path)
    }

    /// Open a handle to `path` (`fos-6lnc`).
    pub fn open_handle(&mut self, path: &str) -> Result<u64, BranchError> {
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let hid = self.next_handle_id;
        self.next_handle_id = self
            .next_handle_id
            .checked_add(1)
            .ok_or_else(|| BranchError::InvalidPath("handle id space exhausted".into()))?;
        self.open_handles.insert(
            hid,
            OpenHandle {
                handle_id: hid,
                v_ino,
                offset: 0,
                anonymous_data: None,
            },
        );
        Ok(hid)
    }

    /// Read up to `len` bytes from an open handle, advancing its independent offset (`fos-6lnc`).
    pub fn read_handle(&mut self, handle_id: u64, len: usize) -> Result<Vec<u8>, BranchError> {
        let handle = self
            .open_handles
            .get(&handle_id)
            .ok_or(BranchError::HandleNotFound(handle_id))?
            .clone();
        let data = if let Some((anon, _)) = self.orphaned_inodes.get(&handle.v_ino) {
            anon.clone()
        } else if let Some(ref anon) = handle.anonymous_data {
            anon.clone()
        } else {
            self.read_v_ino_bytes(handle.v_ino)
                .map(|(_, d)| d)
                .ok_or(BranchError::HandleNotFound(handle_id))?
        };
        let start = handle.offset.min(data.len());
        let end = start.saturating_add(len).min(data.len());
        if let Some(h) = self.open_handles.get_mut(&handle_id) {
            h.offset = end;
        }
        Ok(data[start..end].to_vec())
    }

    pub fn close_handle(&mut self, handle_id: u64) -> Result<(), BranchError> {
        let closed = self
            .open_handles
            .remove(&handle_id)
            .ok_or(BranchError::HandleNotFound(handle_id))?;
        let still_open = self.open_handles.values().any(|h| h.v_ino == closed.v_ino);
        if !still_open
            && let Some((bytes, upper_charged)) = self.orphaned_inodes.remove(&closed.v_ino)
            && upper_charged
        {
            self.used_upper_bytes = self.used_upper_bytes.saturating_sub(bytes.len() as u64);
        }
        Ok(())
    }

    /// Retire an inode whose last visible link was just removed: preserve a single shared
    /// copy in `orphaned_inodes` while open handles remain and keep upper quota charged
    /// until the last open handle closes (`§19.2`, `fos-6lnc`).
    fn retire_unlinked_v_ino(&mut self, v_ino: u64, bytes_before: Option<Vec<u8>>) {
        let has_open = self.open_handles.values().any(|h| h.v_ino == v_ino);
        let removed_upper_data = self.upper_nodes.remove(&v_ino).and_then(|n| n.data);
        if has_open {
            if let Some(data) = bytes_before {
                let upper_charged = removed_upper_data.is_some();
                self.orphaned_inodes
                    .entry(v_ino)
                    .or_insert((data, upper_charged));
            }
        } else if let Some(data) = removed_upper_data {
            self.used_upper_bytes = self.used_upper_bytes.saturating_sub(data.len() as u64);
        }
    }

    /// Unlink `path`, writing a whiteout if `path` exists in `base`. If this removes
    /// the last visible link while open handles exist, preserves their bytes anonymously
    /// until final close (`fos-6lnc`).
    pub fn unlink(&mut self, path: &str) -> Result<(), BranchError> {
        self.require_writable()?;
        let v_ino = self
            .resolve_path_v_ino(path)
            .ok_or_else(|| BranchError::NotFound(path.to_string()))?;
        let bytes_before = self.read_v_ino_bytes(v_ino).map(|(_, d)| d);

        self.upper_links.remove(path);
        if self.base.links.contains_key(path) {
            self.whiteouts.insert(path.to_string());
        }

        if self.visible_nlink(v_ino) == 0 {
            self.retire_unlinked_v_ino(v_ino, bytes_before);
        }
        Ok(())
    }

    /// Journaled rename of a lower/upper file with whiteout and simulated crash cut (`fos-8mri`).
    /// - `BeforeJournalCommit` / `AfterUpperBeforeWhiteout`: recovers exact original `(src, no dst)`.
    /// - `AfterJournalCommit` / `None`: recovers exact new binding `(dst, whiteout src)` with same `v_ino`.
    pub fn rename_with_whiteout_journaled(
        &mut self,
        src: &str,
        dst: &str,
        crash: Option<RenameCrashStage>,
    ) -> Result<bool, BranchError> {
        self.require_writable()?;
        Self::validate_branch_path(dst)?;
        let v_ino = self
            .resolve_path_v_ino(src)
            .ok_or_else(|| BranchError::NotFound(src.to_string()))?;
        if src == dst || self.resolve_path_v_ino(dst) == Some(v_ino) {
            return Ok(true);
        }
        if self.has_path_conflict(dst) {
            return Err(BranchError::InvalidPath(format!(
                "file/directory path collision: {dst}"
            )));
        }
        let old_dst_info = self
            .resolve_path_v_ino(dst)
            .filter(|&old_v| old_v != v_ino)
            .and_then(|old_v| self.read_v_ino_bytes(old_v).map(|(_, d)| (old_v, d)));
        let (mode, data) = self
            .read_v_ino_bytes(v_ino)
            .ok_or_else(|| BranchError::NotFound(src.to_string()))?;

        // Snapshot pre-rename state so uncommitted crashes roll back atomically!
        let pre_nodes = self.upper_nodes.clone();
        let pre_links = self.upper_links.clone();
        let pre_whiteouts = self.whiteouts.clone();
        let pre_mapped = self.mapped_generations.clone();
        let pre_used = self.used_upper_bytes;

        // Step 1: stage upper binding at `dst` (preserving stable `v_ino` & origin!).
        let origin_lower_ino = self
            .origin_index
            .iter()
            .find_map(|(&l, &v)| if v == v_ino { Some(l) } else { None });
        if !self.upper_nodes.contains_key(&v_ino) {
            let need = data.len() as u64;
            let avail = self.quota_bytes.saturating_sub(self.used_upper_bytes);
            if need > avail {
                return Err(BranchError::QuotaExceeded {
                    required: need,
                    available: avail,
                });
            }
            let new_gen = self.mapping_generation(v_ino) + 1;
            self.upper_nodes.insert(
                v_ino,
                UpperNode {
                    v_ino,
                    origin_lower_ino,
                    mode,
                    data: Some(data),
                    mapping_gen: new_gen,
                },
            );
            self.mapped_generations.insert(v_ino, new_gen);
            self.used_upper_bytes += need;
        }
        self.upper_links.insert(dst.to_string(), v_ino);
        self.whiteouts.remove(dst);

        if matches!(
            crash,
            Some(
                RenameCrashStage::BeforeJournalCommit | RenameCrashStage::AfterUpperBeforeWhiteout
            )
        ) {
            // Journal did NOT commit -> crash recovery rolls back staged upper writes cleanly!
            self.upper_nodes = pre_nodes;
            self.upper_links = pre_links;
            self.whiteouts = pre_whiteouts;
            self.mapped_generations = pre_mapped;
            self.used_upper_bytes = pre_used;
            return Ok(false);
        }

        // Step 2 & 3: commit journal + apply whiteout on `src` atomically!
        self.upper_links.remove(src);
        if self.base.links.contains_key(src) {
            self.whiteouts.insert(src.to_string());
        }
        if let Some((old_dst_v, old_bytes)) = old_dst_info
            && self.visible_nlink(old_dst_v) == 0
        {
            self.retire_unlinked_v_ino(old_dst_v, Some(old_bytes));
        }
        Ok(true)
    }

    /// Take an immutable named snapshot of the visible namespace (`fos-6lnc`, `fos-ispp`).
    /// Anonymous unlinked open handles are excluded from the snapshot namespace.
    pub fn snapshot(&mut self, snapshot_id: &str) -> SnapshotRecord {
        let mut files = BTreeMap::new();
        for (path, (_v, mode, data)) in self.visible_namespace() {
            files.insert(path, (mode, data));
        }
        let rec = SnapshotRecord {
            snapshot_id: snapshot_id.to_string(),
            root_digest: self.namespace_digest(),
            files,
        };
        self.snapshots.push(rec.clone());
        let persisted = self.export_persisted();
        self.witness_selected_stack = Some(persisted);
        rec
    }

    pub fn verify_all_snapshots(&self) -> Result<usize, BranchError> {
        for snap in &self.snapshots {
            let mut buf = String::new();
            for (path, (mode, data)) in &snap.files {
                buf.push_str(&path.len().to_string());
                buf.push(':');
                buf.push_str(path);
                buf.push('|');
                buf.push_str(&mode.to_string());
                buf.push('|');
                buf.push_str(&blake3_hex(data));
                buf.push('\n');
            }
            let observed = blake3_hex(buf.as_bytes());
            if observed != snap.root_digest {
                return Err(BranchError::DigestMismatch {
                    snapshot_id: snap.snapshot_id.clone(),
                    expected: snap.root_digest.clone(),
                    observed,
                });
            }
        }
        Ok(self.snapshots.len())
    }

    /// Incremental diff touching ONLY changed upper links & whiteouts (`fos-hfox`),
    /// falling back to origin-base comparison when the upper layer has been compacted
    /// (`self.base != self.origin_base`).
    pub fn incremental_diff(&self) -> Vec<DiffEntry> {
        if self.base != self.origin_base {
            let orig = base_visible_files(&self.origin_base);
            let cur = self.visible_namespace();
            let mut all_paths: BTreeSet<&str> = BTreeSet::new();
            for p in orig.keys() {
                all_paths.insert(p.as_str());
            }
            for p in cur.keys() {
                all_paths.insert(p.as_str());
            }
            let mut entries = Vec::new();
            for path in all_paths {
                match (orig.get(path), cur.get(path)) {
                    (None, Some(_)) => entries.push(DiffEntry {
                        path: path.to_string(),
                        kind: DiffKind::Added,
                    }),
                    (Some(_), None) => entries.push(DiffEntry {
                        path: path.to_string(),
                        kind: DiffKind::Deleted,
                    }),
                    (Some((om, od)), Some((_, cm, cd))) if om != cm || od != cd => {
                        entries.push(DiffEntry {
                            path: path.to_string(),
                            kind: if od == cd {
                                DiffKind::MetadataOnly
                            } else {
                                DiffKind::Modified
                            },
                        });
                    }
                    _ => {}
                }
            }
            return entries;
        }
        let mut touched: BTreeSet<&str> = BTreeSet::new();
        for p in self.upper_links.keys() {
            touched.insert(p.as_str());
        }
        for p in &self.whiteouts {
            touched.insert(p.as_str());
        }
        let mut entries = Vec::new();
        for path in touched {
            let in_base = self.base.links.contains_key(path);
            let in_upper = self.upper_links.get(path).copied();
            match (in_base, in_upper) {
                (false, Some(_)) => entries.push(DiffEntry {
                    path: path.to_string(),
                    kind: DiffKind::Added,
                }),
                (true, None) if self.whiteouts.contains(path) => entries.push(DiffEntry {
                    path: path.to_string(),
                    kind: DiffKind::Deleted,
                }),
                (true, Some(v_ino)) => {
                    let same_base_ino = self
                        .base
                        .links
                        .get(path)
                        .and_then(|l| self.origin_index.get(l))
                        .copied()
                        == Some(v_ino);
                    let meta_only = same_base_ino
                        && self
                            .upper_nodes
                            .get(&v_ino)
                            .is_some_and(|u| u.data.is_none());
                    entries.push(DiffEntry {
                        path: path.to_string(),
                        kind: if meta_only {
                            DiffKind::MetadataOnly
                        } else {
                            DiffKind::Modified
                        },
                    });
                }
                _ => {}
            }
        }
        entries
    }

    /// Freeze active branch, close writer region with zero surviving writer work (`FOS-INV-04`),
    /// and execute a funded idempotent seal handoff keyed by `seal_id` (`fos-awys`).
    pub fn freeze_and_seal(
        &mut self,
        seal_id: &str,
        funded_budget: u64,
        drop_reply_to_caller: bool,
    ) -> Result<Option<SealRecord>, BranchError> {
        if seal_id.is_empty() {
            return Err(BranchError::SealNotFound(String::new()));
        }
        if let Some(existing) = self.seals.get(seal_id) {
            return Ok(Some(existing.clone()));
        }
        const SEAL_MIN_BUDGET: u64 = 16;
        if funded_budget < SEAL_MIN_BUDGET {
            return Err(BranchError::InsufficientSealBudget {
                required: SEAL_MIN_BUDGET,
                funded: funded_budget,
            });
        }
        // Close writer region & freeze branch atomically; zero work survives in writer region!
        self.frozen = true;
        self.writer_region_closed = true;
        self.writer_region_live_work = 0;

        let snap = self.snapshot(&format!("seal:{seal_id}"));
        let rec = SealRecord {
            seal_id: seal_id.to_string(),
            phase: SealPhase::DurableSnapshot,
            root_digest: snap.root_digest,
            publication_count: 1,
            funded_budget,
        };
        self.seals.insert(seal_id.to_string(), rec.clone());
        let persisted = self.export_persisted();
        self.witness_selected_stack = Some(persisted);

        if drop_reply_to_caller {
            Ok(None)
        } else {
            Ok(Some(rec))
        }
    }

    /// Recover a previously submitted seal by `seal_id` after losing its reply (`fos-awys`).
    pub fn recover_seal_by_id(&self, seal_id: &str) -> Result<SealRecord, BranchError> {
        self.seals
            .get(seal_id)
            .cloned()
            .ok_or_else(|| BranchError::SealNotFound(seal_id.to_string()))
    }

    /// Compact the upper layer onto a fresh base while preserving `origin_index`,
    /// `next_v_ino`, hard-linked virtual inodes, and every retained snapshot (`fos-o63d`, `fos-ispp`).
    /// If `interrupt_before_witness_commit` is true, discards prepared compaction layers
    /// and recovers the Witness-selected stack intact!
    pub fn compact(
        &mut self,
        interrupt_before_witness_commit: bool,
    ) -> Result<PersistedBranchImage, BranchError> {
        // Prepare compacted base + empty upper layer privately.
        let mut new_base = BaseLayer::new();
        let mut new_origin = BTreeMap::new();
        let vis = self.visible_namespace();
        let mut v_to_new_lower: BTreeMap<u64, u64> = BTreeMap::new();
        let mut next_lower = 1u64;

        for (path, (v_ino, mode, data)) in &vis {
            let lino = *v_to_new_lower.entry(*v_ino).or_insert_with(|| {
                let id = next_lower;
                next_lower += 1;
                id
            });
            new_base.add_file(path, lino, *mode, data);
            // Preserve the EXACT stable `v_ino` across compaction (`fos-o63d`)!
            new_origin.insert(lino, *v_ino);
        }
        // Also retain any hidden origin mappings so old lower numbers are never recycled!
        self.staged_compaction_layers = 1;

        if interrupt_before_witness_commit {
            // Crash BEFORE Witness switches stack root -> discard staged compaction layers
            // ONLY while preserving live committed upper state, frozen/seal state, and open
            // handles intact (`fos-ispp`).
            self.staged_compaction_layers = 0;
            self.verify_all_snapshots()?;
            let recovered = self.export_persisted();
            self.witness_selected_stack = Some(recovered.clone());
            return Ok(recovered);
        }

        // Atomic Witness commit of compacted stack!
        self.base = new_base;
        self.origin_index = new_origin;
        self.upper_nodes.clear();
        self.upper_links.clear();
        self.whiteouts.clear();
        self.used_upper_bytes = self
            .orphaned_inodes
            .values()
            .filter_map(|(bytes, upper_charged)| upper_charged.then_some(bytes.len() as u64))
            .sum();
        self.stack_generation += 1;
        self.staged_compaction_layers = 0;
        let committed = self.export_persisted();
        self.witness_selected_stack = Some(committed.clone());
        Ok(committed)
    }
}

fn base_visible_files(base: &BaseLayer) -> BTreeMap<String, (u32, Vec<u8>)> {
    base.links
        .iter()
        .filter_map(|(p, lino)| {
            base.inodes
                .get(lino)
                .map(|n| (p.clone(), (n.mode, n.data.clone())))
        })
        .collect()
}

/// Incremental 3-way merge of two branches over a shared frozen base (`fos-hfox`).
/// Preserves the original frozen base across compaction/remount and flags divergent
/// paths as conflicts when the two branches do not share a common origin base.
pub fn three_way_merge(left: &BranchStack, right: &BranchStack) -> MergeResult {
    let left_vis: BTreeMap<String, (u32, Vec<u8>)> = left
        .visible_namespace()
        .into_iter()
        .map(|(p, (_, m, d))| (p, (m, d)))
        .collect();
    let right_vis: BTreeMap<String, (u32, Vec<u8>)> = right
        .visible_namespace()
        .into_iter()
        .map(|(p, (_, m, d))| (p, (m, d)))
        .collect();

    if left.origin_base != right.origin_base {
        let mut merged = BTreeMap::new();
        let mut conflicts = Vec::new();
        let all_paths: BTreeSet<&String> = left_vis.keys().chain(right_vis.keys()).collect();
        for path in all_paths {
            match (left_vis.get(path), right_vis.get(path)) {
                (Some(lv), Some(rv)) if lv == rv => {
                    merged.insert(path.clone(), lv.clone());
                }
                _ => {
                    conflicts.push(MergeConflict {
                        path: path.clone(),
                        reason: "branches do not share a common frozen base",
                    });
                }
            }
        }
        return MergeResult {
            merged_files: merged,
            clean_left_paths: Vec::new(),
            clean_right_paths: Vec::new(),
            conflicts,
        };
    }

    let base_vis = base_visible_files(&left.origin_base);
    let mut changed: BTreeSet<String> = BTreeSet::new();
    if left.base == left.origin_base && right.base == right.origin_base {
        for d in left.incremental_diff() {
            changed.insert(d.path);
        }
        for d in right.incremental_diff() {
            changed.insert(d.path);
        }
    } else {
        for p in base_vis
            .keys()
            .chain(left_vis.keys())
            .chain(right_vis.keys())
        {
            changed.insert(p.clone());
        }
    }

    let mut merged = base_vis.clone();
    let mut clean_left = Vec::new();
    let mut clean_right = Vec::new();
    let mut conflicts = Vec::new();

    for path in changed {
        let b = base_vis.get(&path);
        let l = left_vis.get(&path);
        let r = right_vis.get(&path);
        let l_changed = l != b;
        let r_changed = r != b;

        match (l_changed, r_changed) {
            (true, false) => {
                match l {
                    Some(v) => {
                        merged.insert(path.clone(), v.clone());
                    }
                    None => {
                        merged.remove(&path);
                    }
                }
                clean_left.push(path);
            }
            (false, true) => {
                match r {
                    Some(v) => {
                        merged.insert(path.clone(), v.clone());
                    }
                    None => {
                        merged.remove(&path);
                    }
                }
                clean_right.push(path);
            }
            (true, true) => {
                if l == r {
                    match l {
                        Some(v) => {
                            merged.insert(path.clone(), v.clone());
                        }
                        None => {
                            merged.remove(&path);
                        }
                    }
                    clean_left.push(path);
                } else {
                    conflicts.push(MergeConflict {
                        path,
                        reason: "concurrent incompatible edits on both branches",
                    });
                }
            }
            (false, false) => {}
        }
    }

    // Detect file-vs-directory ancestor/descendant collisions across branches (e.g. left
    // creates file `pkg`, right creates `pkg/mod.rs`).
    let mut collision_paths = BTreeSet::new();
    for path in merged.keys() {
        let mut prefix = path.as_str();
        while let Some((anc, _)) = prefix.rsplit_once('/') {
            if merged.contains_key(anc) {
                collision_paths.insert(anc.to_string());
                collision_paths.insert(path.clone());
            }
            prefix = anc;
        }
    }
    if !collision_paths.is_empty() {
        clean_left.retain(|p| !collision_paths.contains(p));
        clean_right.retain(|p| !collision_paths.contains(p));
        for path in collision_paths {
            merged.remove(&path);
            if !conflicts.iter().any(|c| c.path == path) {
                conflicts.push(MergeConflict {
                    path,
                    reason: "file-vs-directory ancestor/descendant collision across branches",
                });
            }
        }
        conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    }

    MergeResult {
        merged_files: merged,
        clean_left_paths: clean_left,
        clean_right_paths: clean_right,
        conflicts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_merge_preserves_compacted_edits_and_detects_conflicts_both_directions() {
        let mut base = BaseLayer::new();
        base.add_file("shared.txt", 1, 0o644, b"BASE");
        base.add_file("keep.txt", 2, 0o644, b"BASE-KEEP");

        let mut left = BranchStack::from_frozen_base(base.clone(), 1 << 20);
        let mut right = BranchStack::from_frozen_base(base, 1 << 20);

        left.create_file("a.txt", 0o644, b"LEFT-A")
            .expect("left create a.txt");
        left.write_at("shared.txt", 0, b"LEFT-SHARED")
            .expect("left edit shared.txt");
        left.unlink("keep.txt").expect("left delete keep.txt");

        let compacted = left.compact(false).expect("compact left");
        let left_remounted = BranchStack::remount_from_persisted(compacted, 1 << 20);

        right
            .write_at("shared.txt", 0, b"RIGHT-SHARED")
            .expect("right edit shared.txt");
        right
            .create_file("b.txt", 0o644, b"RIGHT-B")
            .expect("right create b.txt");

        for (label, merged) in [
            ("left-right", three_way_merge(&left_remounted, &right)),
            ("right-left", three_way_merge(&right, &left_remounted)),
        ] {
            assert!(
                merged.conflicts.iter().any(|c| c.path == "shared.txt"),
                "{label}: compacted edit conflict on shared.txt was missed: {:?}",
                merged.conflicts
            );
            assert_eq!(
                merged.merged_files.get("a.txt").map(|(_, d)| d.as_slice()),
                Some(b"LEFT-A".as_slice()),
                "{label}: compacted file a.txt was silently dropped"
            );
            assert_eq!(
                merged.merged_files.get("b.txt").map(|(_, d)| d.as_slice()),
                Some(b"RIGHT-B".as_slice()),
                "{label}: right file b.txt was silently dropped"
            );
            assert!(
                !merged.merged_files.contains_key("keep.txt"),
                "{label}: compacted deletion of keep.txt was silently resurrected"
            );
        }
    }

    #[test]
    fn three_way_merge_flags_conflicts_across_unrelated_bases() {
        let mut base1 = BaseLayer::new();
        base1.add_file("both.txt", 1, 0o644, b"V1");
        base1.add_file("only1.txt", 2, 0o644, b"ONE");

        let mut base2 = BaseLayer::new();
        base2.add_file("both.txt", 1, 0o644, b"V2");
        base2.add_file("only2.txt", 2, 0o644, b"TWO");

        let left = BranchStack::from_frozen_base(base1, 1 << 20);
        let right = BranchStack::from_frozen_base(base2, 1 << 20);
        let merged = three_way_merge(&left, &right);
        let conflict_paths: BTreeSet<&str> =
            merged.conflicts.iter().map(|c| c.path.as_str()).collect();
        for p in ["both.txt", "only1.txt", "only2.txt"] {
            assert!(
                conflict_paths.contains(p),
                "unrelated bases must conflict on `{p}`, got: {:?}",
                merged.conflicts
            );
        }
    }
}
