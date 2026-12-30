//! `STO.14 G2` (`fos-50rjk`: `fos-isds`, `fos-ynad`, `fos-ae5k`):
//! Path leases with fencing (`plan §18.10`, `§23.7`, `FOS-INV-18`).
//!
//! Enforces object-authority path leases over bind aliases, hard-link aliases,
//! ancestor renames, subtree renames, cross-boundary hard links, frozen bases,
//! non-holder shared-address-space threads, delayed mapped write-back drain
//! before successor admission, single-advance holder-region close, reboot
//! boot-epoch token fencing, and lost-CLI idempotent receipt replay.

use crate::device::{ByteDevice, FfsdError};
use crate::ext4::{FfsdServer, JournalOp};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseToken {
    pub boot_epoch: u64,
    pub mount_gen: u64,
    pub seq: u64,
}

impl std::fmt::Display for LeaseToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "e{}:g{}:s{}", self.boot_epoch, self.mount_gen, self.seq)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    Active,
    Draining,
    Released,
    Revoked,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveLease {
    pub token: LeaseToken,
    pub holder_region_id: u64,
    pub holder_thread_id: u64,
    pub canonical_glob: String,
    pub expiry_tick: Option<u64>,
    pub internal_base_lock: bool,
    pub state: LeaseState,
    pub terminal_target: LeaseState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedMappedWrite {
    pub write_id: u64,
    pub token: LeaseToken,
    pub canonical_path: String,
    pub bytes: Vec<u8>,
    pub synced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseAcquireOutcome {
    pub token: LeaseToken,
    pub canonical_glob: String,
    pub historical_granted: bool,
    pub live_binding: bool,
    pub current_state: LeaseState,
    pub replayed_receipt: bool,
}

/// Redacted `fos lease why` diagnostic (`FOS-INV-38`: zero foreign principal text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseWhyDiagnostic {
    pub canonical_path: String,
    pub fenced: bool,
    pub fence_token: Option<LeaseToken>,
    pub glob: Option<String>,
    pub state: Option<LeaseState>,
    pub internal_base_lock: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseError {
    UnfenceablePath(String),
    InternalBaseLeaseProtected,
    Conflict {
        fence_token: LeaseToken,
        glob: String,
    },
    SuccessorBlockedPendingDrain {
        prior_token: LeaseToken,
        pending_writes: usize,
    },
    AncestorRenameFenced {
        canonical_target: String,
        fence_token: LeaseToken,
        glob: String,
    },
    SubtreeRenameFenced {
        canonical_path: String,
        fence_token: LeaseToken,
        glob: String,
    },
    CrossBoundaryHardLinkFenced {
        canonical_src: String,
        canonical_dst: String,
        fence_token: LeaseToken,
        glob: String,
    },
    FrozenBaseImmutable {
        base_prefix: String,
        fence_token: LeaseToken,
    },
    NonHolderWriteRefused {
        canonical_path: String,
        fence_token: LeaseToken,
        reason: &'static str,
    },
    StaleLeaseFence {
        presented: LeaseToken,
        current_boot_epoch: u64,
        current_mount_gen: u64,
    },
    LeaseNotFound(LeaseToken),
    Storage(FfsdError),
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LeaseError {}

pub fn normalize_rel_path(raw: &str) -> Result<String, LeaseError> {
    if raw.contains(['\0', '\t', '\n', '\r']) {
        return Err(LeaseError::UnfenceablePath(raw.to_string()));
    }
    let trimmed = raw.trim().trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(LeaseError::UnfenceablePath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for comp in trimmed.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(LeaseError::UnfenceablePath(raw.to_string()));
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return Err(LeaseError::UnfenceablePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Glob prefix root before any wildcard (`*` or `**`).
fn glob_static_prefix(glob: &str) -> String {
    let mut parts = Vec::new();
    for comp in glob.split('/') {
        if comp.contains('*') || comp.contains('?') {
            break;
        }
        parts.push(comp);
    }
    parts.join("/")
}

/// Match a single path segment against a glob segment supporting `*` and `?`.
fn seg_matches_glob(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a canonical path against a canonical glob supporting `*`, `?` (single segment)
/// and `**` (recursive subtree) in bounded `O(|g| * |p|)` time.
pub fn glob_matches_path(glob: &str, path: &str) -> bool {
    let g: Vec<&str> = glob.split('/').collect();
    let p: Vec<&str> = path.split('/').collect();
    let mut prev = vec![false; p.len() + 1];
    prev[0] = true;
    for &gp in &g {
        let mut cur = vec![false; p.len() + 1];
        if gp == "**" {
            let mut seen = false;
            for j in 0..=p.len() {
                seen |= prev[j];
                cur[j] = seen;
            }
        } else {
            for j in 1..=p.len() {
                if prev[j - 1] && seg_matches_glob(gp, p[j - 1]) {
                    cur[j] = true;
                }
            }
        }
        prev = cur;
    }
    prev[p.len()]
}

/// True if `glob` can match at least one strict descendant path beneath `dir_path/...`
/// in bounded `O(|g| * |d|)` time.
fn glob_matches_descendant_of(glob: &str, dir_path: &str) -> bool {
    let g: Vec<&str> = glob.split('/').collect();
    let d: Vec<&str> = dir_path.split('/').collect();
    // `reach[i]` is true if `g[0..i]` can match `d[0..j]`.
    let mut reach = vec![false; g.len() + 1];
    reach[0] = true;
    for i in 0..g.len() {
        if reach[i] && g[i] == "**" {
            reach[i + 1] = true;
        }
    }
    for &ds in &d {
        let mut next = vec![false; g.len() + 1];
        for i in 0..g.len() {
            if g[i] == "**" {
                if reach[i] {
                    next[i] = true;
                }
            } else if reach[i] && seg_matches_glob(g[i], ds) {
                next[i + 1] = true;
            }
        }
        for i in 0..g.len() {
            if next[i] && g[i] == "**" {
                next[i + 1] = true;
            }
        }
        reach = next;
    }
    // Descendant exists iff `d` matches a strict prefix `g[0..i]` with remaining pattern
    // `g[i..]` non-empty (either another segment or `**`).
    reach[..g.len()].iter().any(|&ok| ok)
}

pub fn is_same_or_descendant(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// True if `dir_path` is a strict ancestor of (or equal to) the static prefix
/// covered by `glob`, or an ancestor directory whose descendants can match `glob`
/// (e.g. `repo/team1` for `repo/*/secret.rs`), meaning renaming `dir_path` would
/// move the leased subtree outside the fence.
pub fn is_ancestor_of_glob(dir_path: &str, glob: &str) -> bool {
    let static_pre = glob_static_prefix(glob);
    if !static_pre.is_empty() && is_same_or_descendant(dir_path, &static_pre) {
        return true;
    }
    !glob_matches_path(glob, dir_path) && glob_matches_descendant_of(glob, dir_path)
}

/// Conservative overlap test between two canonical globs.
pub fn globs_overlap(a: &str, b: &str) -> bool {
    if a == b || glob_matches_path(a, b) || glob_matches_path(b, a) {
        return true;
    }
    let pa = glob_static_prefix(a);
    let pb = glob_static_prefix(b);
    if pa.is_empty() || pb.is_empty() {
        return true;
    }
    is_same_or_descendant(&pa, &pb) || is_same_or_descendant(&pb, &pa)
}

#[derive(Clone, Debug)]
struct HistoricalReceipt {
    token: LeaseToken,
    canonical_glob: String,
    holder_region_id: u64,
    holder_thread_id: u64,
}

#[derive(Clone, Debug)]
pub struct PathLeaseFencer {
    boot_epoch: u64,
    mount_gen: u64,
    now_tick: u64,
    next_seq: u64,
    next_write_id: u64,
    fenced_token_advances: u64,
    /// `alias_prefix -> canonical_prefix` (longest-prefix match).
    bind_aliases: BTreeMap<String, String>,
    /// `canonical_path -> object_inode_id` for tracking hard-link aliases.
    path_inodes: BTreeMap<String, u64>,
    leases: BTreeMap<LeaseToken, ActiveLease>,
    pending_writes: Vec<AcceptedMappedWrite>,
    receipts: BTreeMap<(String, String), HistoricalReceipt>,
    closed_regions: BTreeSet<u64>,
}

impl PathLeaseFencer {
    pub fn new(boot_epoch: u64, mount_gen: u64) -> Self {
        Self {
            boot_epoch,
            mount_gen,
            now_tick: 0,
            next_seq: 1,
            next_write_id: 1,
            fenced_token_advances: 0,
            bind_aliases: BTreeMap::new(),
            path_inodes: BTreeMap::new(),
            leases: BTreeMap::new(),
            pending_writes: Vec::new(),
            receipts: BTreeMap::new(),
            closed_regions: BTreeSet::new(),
        }
    }

    pub fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    pub fn mount_gen(&self) -> u64 {
        self.mount_gen
    }

    pub fn now_tick(&self) -> u64 {
        self.now_tick
    }

    pub fn fenced_token_advances(&self) -> u64 {
        self.fenced_token_advances
    }

    pub fn add_bind_alias(
        &mut self,
        alias_prefix: &str,
        canonical_prefix: &str,
    ) -> Result<(), LeaseError> {
        let a = normalize_rel_path(alias_prefix)?;
        let c = normalize_rel_path(canonical_prefix)?;
        if a.contains(['*', '?']) || c.contains(['*', '?']) {
            return Err(LeaseError::UnfenceablePath(
                "bind alias paths cannot contain glob wildcards".into(),
            ));
        }
        if a == c || is_same_or_descendant(&a, &c) {
            return Err(LeaseError::UnfenceablePath(
                "bind alias would create a cycle or self-mapping".into(),
            ));
        }
        if self.bind_aliases.contains_key(&a) {
            return Err(LeaseError::UnfenceablePath(
                "bind alias already registered".into(),
            ));
        }
        // Reject dynamic bind-alias registration over any active/draining lease or registered
        // inode path so callers cannot redirect around live fences (`FOS-INV-18`).
        let alias_subtree = format!("{a}/**");
        if self.leases.values().any(|lease| {
            matches!(lease.state, LeaseState::Active | LeaseState::Draining)
                && (globs_overlap(&lease.canonical_glob, &alias_subtree)
                    || is_ancestor_of_glob(&a, &lease.canonical_glob)
                    || glob_matches_path(&lease.canonical_glob, &a))
        }) || self
            .path_inodes
            .keys()
            .any(|p| is_same_or_descendant(&a, p) || is_same_or_descendant(p, &a))
        {
            return Err(LeaseError::UnfenceablePath(
                "cannot add bind alias overlapping live leases or registered inode paths".into(),
            ));
        }
        self.bind_aliases.insert(a.clone(), c);
        let cycle_free = self.canonicalize(&a).is_ok()
            && self
                .bind_aliases
                .keys()
                .all(|k| self.canonicalize(k).is_ok());
        if !cycle_free {
            self.bind_aliases.remove(&a);
            return Err(LeaseError::UnfenceablePath(
                "bind alias would create a multi-hop cycle".into(),
            ));
        }
        Ok(())
    }

    pub fn register_inode_path(
        &mut self,
        raw_path: &str,
        inode_id: u64,
    ) -> Result<String, LeaseError> {
        let c = self.canonicalize(raw_path)?;
        self.path_inodes.insert(c.clone(), inode_id);
        Ok(c)
    }

    /// Resolve a caller-supplied path or glob through the live bind-mount alias table
    /// (supporting chained bind mounts while failing closed on alias cycles).
    pub fn canonicalize(&self, raw: &str) -> Result<String, LeaseError> {
        let mut current = normalize_rel_path(raw)?;
        for _ in 0..16 {
            let mut best: Option<(&str, &str)> = None;
            for (alias, target) in &self.bind_aliases {
                if is_same_or_descendant(alias, &current)
                    && best.is_none_or(|(b_alias, _)| alias.len() > b_alias.len())
                {
                    best = Some((alias.as_str(), target.as_str()));
                }
            }
            let Some((alias, target)) = best else {
                return Ok(current);
            };
            let next = if current == alias {
                target.to_string()
            } else {
                let tail = &current[alias.len() + 1..];
                format!("{target}/{tail}")
            };
            if next == current {
                return Ok(current);
            }
            current = next;
        }
        Err(LeaseError::UnfenceablePath(format!(
            "bind alias cycle resolving `{raw}`"
        )))
    }

    fn equivalent_paths_for_inode(&self, canonical_path: &str) -> Vec<String> {
        let mut out = vec![canonical_path.to_string()];
        if let Some(&ino) = self.path_inodes.get(canonical_path) {
            for (p, &id) in &self.path_inodes {
                if id == ino && p != canonical_path {
                    out.push(p.clone());
                }
            }
        }
        out
    }

    fn has_strict_descendant_inode_in_lease(&self, dir_path: &str, glob: &str) -> bool {
        if glob_matches_path(glob, dir_path) {
            return false;
        }
        let mut descendant_inodes = BTreeSet::new();
        for (path, &ino) in &self.path_inodes {
            if path != dir_path && is_same_or_descendant(dir_path, path) {
                descendant_inodes.insert(ino);
            }
        }
        if descendant_inodes.is_empty() {
            return false;
        }
        self.path_inodes
            .iter()
            .any(|(path, ino)| descendant_inodes.contains(ino) && glob_matches_path(glob, path))
    }

    fn globs_overlap_with_inodes(&self, a: &str, b: &str) -> bool {
        if globs_overlap(a, b) {
            return true;
        }
        // Two disjoint path globs still conflict by object authority if any registered
        // inode has one hard-link alias matched by `a` and another alias matched by `b`
        // (`FOS-INV-18`).
        let mut inodes_in_a = BTreeSet::new();
        for (path, &ino) in &self.path_inodes {
            if glob_matches_path(a, path) {
                inodes_in_a.insert(ino);
            }
        }
        if inodes_in_a.is_empty() {
            return false;
        }
        self.path_inodes
            .iter()
            .any(|(path, ino)| inodes_in_a.contains(ino) && glob_matches_path(b, path))
    }

    fn unsynced_count(&self, token: LeaseToken) -> usize {
        self.pending_writes
            .iter()
            .filter(|w| w.token == token && !w.synced)
            .count()
    }

    fn glob_spans_bind_alias(&self, canonical_glob: &str) -> bool {
        self.bind_aliases.keys().any(|alias| {
            let alias_subtree = format!("{alias}/**");
            glob_matches_path(canonical_glob, alias)
                || globs_overlap(canonical_glob, &alias_subtree)
        })
    }

    /// Acquire the internal VFS/branch-layer base-tree lease (`§18.10`, `§19.2`).
    /// Has no expiry and cannot be acquired or released by external callers.
    pub fn acquire_internal_base_lease(
        &mut self,
        raw_prefix: &str,
    ) -> Result<LeaseToken, LeaseError> {
        let base = self.canonicalize(raw_prefix)?;
        let glob = format!("{base}/**");
        if self.glob_spans_bind_alias(&glob) {
            return Err(LeaseError::UnfenceablePath(
                "lease glob spans an unexpanded bind mountpoint".into(),
            ));
        }
        for lease in self.leases.values() {
            if lease.state == LeaseState::Draining
                && self.globs_overlap_with_inodes(&lease.canonical_glob, &glob)
            {
                return Err(LeaseError::SuccessorBlockedPendingDrain {
                    prior_token: lease.token,
                    pending_writes: self.unsynced_count(lease.token),
                });
            }
            if lease.state == LeaseState::Active
                && !lease.internal_base_lock
                && self.globs_overlap_with_inodes(&lease.canonical_glob, &glob)
            {
                return Err(LeaseError::Conflict {
                    fence_token: lease.token,
                    glob: lease.canonical_glob.clone(),
                });
            }
        }
        let token = LeaseToken {
            boot_epoch: self.boot_epoch,
            mount_gen: self.mount_gen,
            seq: self.next_seq,
        };
        self.next_seq += 1;
        self.leases.insert(
            token,
            ActiveLease {
                token,
                holder_region_id: 0,
                holder_thread_id: 0,
                canonical_glob: glob,
                expiry_tick: None,
                internal_base_lock: true,
                state: LeaseState::Active,
                terminal_target: LeaseState::Released,
            },
        );
        Ok(token)
    }

    pub fn release_internal_base_lease(&mut self, token: LeaseToken) -> Result<(), LeaseError> {
        let lease = self
            .leases
            .get_mut(&token)
            .ok_or(LeaseError::LeaseNotFound(token))?;
        if !lease.internal_base_lock {
            return Err(LeaseError::InternalBaseLeaseProtected);
        }
        if lease.state == LeaseState::Active {
            lease.state = LeaseState::Released;
            self.fenced_token_advances += 1;
        }
        Ok(())
    }

    /// Acquire a fenced path lease with idempotent lost-CLI retry tracking (`§23.7`).
    /// Repeating `(session_id, idempotency_key)` after expiry or release returns the
    /// historical outcome and current non-live status—it NEVER silently reacquires.
    pub fn acquire_lease(
        &mut self,
        session_id: &str,
        idempotency_key: &str,
        holder_region_id: u64,
        holder_thread_id: u64,
        raw_glob: &str,
        ttl_ticks: u64,
    ) -> Result<LeaseAcquireOutcome, LeaseError> {
        if session_id.is_empty()
            || idempotency_key.is_empty()
            || session_id.contains(['\0', '\t', '\n', '\r'])
            || idempotency_key.contains(['\0', '\t', '\n', '\r'])
        {
            return Err(LeaseError::UnfenceablePath(
                "lease requires non-empty session_id and idempotency_key without delimiters".into(),
            ));
        }
        if let Some(prev) = self
            .receipts
            .get(&(session_id.to_string(), idempotency_key.to_string()))
        {
            let requested_glob = self.canonicalize(raw_glob)?;
            if prev.canonical_glob != requested_glob
                || prev.holder_region_id != holder_region_id
                || prev.holder_thread_id != holder_thread_id
            {
                return Err(LeaseError::Conflict {
                    fence_token: prev.token,
                    glob: prev.canonical_glob.clone(),
                });
            }
            let lease_opt = self.leases.get(&prev.token);
            let raw_state = lease_opt.map_or(LeaseState::Expired, |l| l.state);
            let not_expired =
                lease_opt.is_some_and(|l| l.expiry_tick.is_none_or(|exp| self.now_tick < exp));
            let cur_state = if raw_state == LeaseState::Active && !not_expired {
                LeaseState::Expired
            } else {
                raw_state
            };
            let live = cur_state == LeaseState::Active
                && not_expired
                && prev.token.boot_epoch == self.boot_epoch
                && prev.token.mount_gen == self.mount_gen;
            return Ok(LeaseAcquireOutcome {
                token: prev.token,
                canonical_glob: prev.canonical_glob.clone(),
                historical_granted: true,
                live_binding: live,
                current_state: cur_state,
                replayed_receipt: true,
            });
        }

        if ttl_ticks == 0 || holder_region_id == 0 || holder_thread_id == 0 {
            return Err(LeaseError::UnfenceablePath(
                "lease requires non-zero ttl, region_id, and thread_id".into(),
            ));
        }
        if self.closed_regions.contains(&holder_region_id) {
            return Err(LeaseError::UnfenceablePath(
                "holder region already closed".into(),
            ));
        }

        let canonical_glob = self.canonicalize(raw_glob)?;
        if self.glob_spans_bind_alias(&canonical_glob) {
            return Err(LeaseError::UnfenceablePath(
                "lease glob spans an unexpanded bind mountpoint".into(),
            ));
        }

        // Check every active or draining lease for path or hard-link inode overlap.
        for lease in self.leases.values() {
            if !self.globs_overlap_with_inodes(&lease.canonical_glob, &canonical_glob) {
                continue;
            }
            if lease.state == LeaseState::Draining {
                return Err(LeaseError::SuccessorBlockedPendingDrain {
                    prior_token: lease.token,
                    pending_writes: self.unsynced_count(lease.token),
                });
            }
            if lease.state == LeaseState::Active {
                if lease.internal_base_lock {
                    return Err(LeaseError::FrozenBaseImmutable {
                        base_prefix: glob_static_prefix(&lease.canonical_glob),
                        fence_token: lease.token,
                    });
                }
                return Err(LeaseError::Conflict {
                    fence_token: lease.token,
                    glob: lease.canonical_glob.clone(),
                });
            }
        }

        let expiry_tick = self
            .now_tick
            .checked_add(ttl_ticks)
            .ok_or_else(|| LeaseError::UnfenceablePath("lease expiry tick overflow".into()))?;
        let token = LeaseToken {
            boot_epoch: self.boot_epoch,
            mount_gen: self.mount_gen,
            seq: self.next_seq,
        };
        self.next_seq += 1;
        self.leases.insert(
            token,
            ActiveLease {
                token,
                holder_region_id,
                holder_thread_id,
                canonical_glob: canonical_glob.clone(),
                expiry_tick: Some(expiry_tick),
                internal_base_lock: false,
                state: LeaseState::Active,
                terminal_target: LeaseState::Released,
            },
        );
        self.receipts.insert(
            (session_id.to_string(), idempotency_key.to_string()),
            HistoricalReceipt {
                token,
                canonical_glob: canonical_glob.clone(),
                holder_region_id,
                holder_thread_id,
            },
        );
        Ok(LeaseAcquireOutcome {
            token,
            canonical_glob,
            historical_granted: true,
            live_binding: true,
            current_state: LeaseState::Active,
            replayed_receipt: false,
        })
    }

    pub fn lease(&self, token: LeaseToken) -> Option<&ActiveLease> {
        self.leases.get(&token)
    }

    fn validate_holder_token(
        &self,
        token: LeaseToken,
        caller_region_id: u64,
        caller_thread_id: u64,
        canonical_path: &str,
    ) -> Result<&ActiveLease, LeaseError> {
        if token.boot_epoch != self.boot_epoch || token.mount_gen != self.mount_gen {
            return Err(LeaseError::StaleLeaseFence {
                presented: token,
                current_boot_epoch: self.boot_epoch,
                current_mount_gen: self.mount_gen,
            });
        }
        let lease = self.leases.get(&token).ok_or(LeaseError::StaleLeaseFence {
            presented: token,
            current_boot_epoch: self.boot_epoch,
            current_mount_gen: self.mount_gen,
        })?;
        if lease.internal_base_lock {
            return Err(LeaseError::InternalBaseLeaseProtected);
        }
        if lease.state != LeaseState::Active
            || lease.expiry_tick.is_some_and(|exp| self.now_tick >= exp)
        {
            return Err(LeaseError::StaleLeaseFence {
                presented: token,
                current_boot_epoch: self.boot_epoch,
                current_mount_gen: self.mount_gen,
            });
        }
        if lease.holder_region_id != caller_region_id {
            return Err(LeaseError::NonHolderWriteRefused {
                canonical_path: canonical_path.to_string(),
                fence_token: token,
                reason: "caller region does not own lease binding",
            });
        }
        if lease.holder_thread_id != caller_thread_id {
            return Err(LeaseError::NonHolderWriteRefused {
                canonical_path: canonical_path.to_string(),
                fence_token: token,
                reason: "non-holder thread sharing address space refused",
            });
        }
        Ok(lease)
    }

    /// Check whether a write to `raw_path` (including via bind or hard-link alias)
    /// is authorized under `presented_token` for `(caller_region_id, caller_thread_id)`.
    pub fn check_write_authorized(
        &self,
        presented_token: Option<LeaseToken>,
        caller_region_id: u64,
        caller_thread_id: u64,
        raw_path: &str,
    ) -> Result<String, LeaseError> {
        let canonical = self.canonicalize(raw_path)?;
        let equivs = self.equivalent_paths_for_inode(&canonical);

        // If a token was presented, validate its epoch/generation AND confirm it actually
        // covers the target path (or one of its hard-link aliases) so an unrelated lease
        // cannot satisfy a fenced write or workspace promotion check!
        if let Some(tok) = presented_token {
            let lease =
                self.validate_holder_token(tok, caller_region_id, caller_thread_id, &canonical)?;
            if !equivs
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p))
            {
                return Err(LeaseError::NonHolderWriteRefused {
                    canonical_path: canonical,
                    fence_token: tok,
                    reason: "presented lease token does not cover target path",
                });
            }
        }

        for lease in self.leases.values() {
            if lease.state != LeaseState::Active && lease.state != LeaseState::Draining {
                continue;
            }
            let in_lease = equivs
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));
            let is_ancestor = !in_lease
                && equivs.iter().any(|p| {
                    is_ancestor_of_glob(p, &lease.canonical_glob)
                        || self.has_strict_descendant_inode_in_lease(p, &lease.canonical_glob)
                });
            if !in_lease && !is_ancestor {
                continue;
            }
            if lease.internal_base_lock {
                return Err(LeaseError::FrozenBaseImmutable {
                    base_prefix: glob_static_prefix(&lease.canonical_glob),
                    fence_token: lease.token,
                });
            }
            if lease.state == LeaseState::Draining {
                return Err(LeaseError::SuccessorBlockedPendingDrain {
                    prior_token: lease.token,
                    pending_writes: self.unsynced_count(lease.token),
                });
            }
            if is_ancestor {
                return Err(LeaseError::NonHolderWriteRefused {
                    canonical_path: canonical,
                    fence_token: lease.token,
                    reason: "path is a fenced ancestor of an active lease",
                });
            }
            match presented_token {
                Some(tok) if tok == lease.token => {
                    self.validate_holder_token(
                        tok,
                        caller_region_id,
                        caller_thread_id,
                        &canonical,
                    )?;
                }
                _ => {
                    return Err(LeaseError::NonHolderWriteRefused {
                        canonical_path: canonical,
                        fence_token: lease.token,
                        reason: "path is covered by an active lease held by another binding",
                    });
                }
            }
        }
        Ok(canonical)
    }

    /// Accept a mapped write from an authorized lease holder. The write may stay
    /// buffered past lease expiry and MUST survive drain before any successor grant (`fos-ynad`).
    pub fn accept_mapped_write(
        &mut self,
        token: LeaseToken,
        caller_region_id: u64,
        caller_thread_id: u64,
        raw_path: &str,
        bytes: &[u8],
    ) -> Result<u64, LeaseError> {
        let canonical =
            self.check_write_authorized(Some(token), caller_region_id, caller_thread_id, raw_path)?;
        let lease = self
            .leases
            .get(&token)
            .ok_or(LeaseError::LeaseNotFound(token))?;
        if !glob_matches_path(&lease.canonical_glob, &canonical) {
            return Err(LeaseError::NonHolderWriteRefused {
                canonical_path: canonical,
                fence_token: token,
                reason: "path outside holder's leased glob",
            });
        }
        let wid = self.next_write_id;
        self.next_write_id += 1;
        self.pending_writes.push(AcceptedMappedWrite {
            write_id: wid,
            token,
            canonical_path: canonical,
            bytes: bytes.to_vec(),
            synced: false,
        });
        Ok(wid)
    }

    /// Check rename (`src -> dst`), resolving bind aliases and refusing non-holder
    /// ancestor renames above an active glob lease (`fos-isds`) as well as renames
    /// into or out of a leased subtree or frozen base.
    pub fn check_rename_authorized(
        &self,
        presented_token: Option<LeaseToken>,
        caller_region_id: u64,
        caller_thread_id: u64,
        raw_src: &str,
        raw_dst: &str,
    ) -> Result<(String, String), LeaseError> {
        let c_src = self.canonicalize(raw_src)?;
        let c_dst = self.canonicalize(raw_dst)?;
        let equivs_src = self.equivalent_paths_for_inode(&c_src);
        let equivs_dst = self.equivalent_paths_for_inode(&c_dst);

        let presented_lease = if let Some(tok) = presented_token {
            Some((
                tok,
                self.validate_holder_token(tok, caller_region_id, caller_thread_id, &c_src)?,
            ))
        } else {
            None
        };

        for lease in self.leases.values() {
            if lease.state != LeaseState::Active && lease.state != LeaseState::Draining {
                continue;
            }
            let src_ancestor = is_ancestor_of_glob(&c_src, &lease.canonical_glob)
                || self.has_strict_descendant_inode_in_lease(&c_src, &lease.canonical_glob);
            let dst_ancestor = is_ancestor_of_glob(&c_dst, &lease.canonical_glob)
                || self.has_strict_descendant_inode_in_lease(&c_dst, &lease.canonical_glob);
            let src_in = equivs_src
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));
            let dst_in = equivs_dst
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));

            if !src_ancestor && !dst_ancestor && !src_in && !dst_in {
                continue;
            }
            if lease.internal_base_lock {
                return Err(LeaseError::FrozenBaseImmutable {
                    base_prefix: glob_static_prefix(&lease.canonical_glob),
                    fence_token: lease.token,
                });
            }
            if lease.state == LeaseState::Draining {
                return Err(LeaseError::SuccessorBlockedPendingDrain {
                    prior_token: lease.token,
                    pending_writes: self.unsynced_count(lease.token),
                });
            }

            let concrete_src_in = glob_matches_path(&lease.canonical_glob, &c_src);
            let concrete_dst_in = glob_matches_path(&lease.canonical_glob, &c_dst);
            let is_holder = presented_token == Some(lease.token)
                && concrete_src_in
                && concrete_dst_in
                && self
                    .validate_holder_token(lease.token, caller_region_id, caller_thread_id, &c_src)
                    .is_ok();

            if !is_holder {
                if src_ancestor || dst_ancestor {
                    return Err(LeaseError::AncestorRenameFenced {
                        canonical_target: if src_ancestor { c_src } else { c_dst },
                        fence_token: lease.token,
                        glob: lease.canonical_glob.clone(),
                    });
                }
                return Err(LeaseError::SubtreeRenameFenced {
                    canonical_path: if src_in { c_src } else { c_dst },
                    fence_token: lease.token,
                    glob: lease.canonical_glob.clone(),
                });
            }
            // Even a holder cannot rename out of its leased subtree if destination crosses another fence
            // or breaks ancestor identity above the glob!
            if src_ancestor || dst_ancestor || (src_in != dst_in) {
                return Err(LeaseError::SubtreeRenameFenced {
                    canonical_path: c_dst,
                    fence_token: lease.token,
                    glob: lease.canonical_glob.clone(),
                });
            }
        }
        if let Some((tok, lease)) = presented_lease {
            let covers_src = glob_matches_path(&lease.canonical_glob, &c_src);
            let covers_dst = glob_matches_path(&lease.canonical_glob, &c_dst);
            if !covers_src || !covers_dst {
                return Err(LeaseError::NonHolderWriteRefused {
                    canonical_path: if !covers_src { c_src } else { c_dst },
                    fence_token: tok,
                    reason: "presented lease token does not cover rename target paths",
                });
            }
        }
        Ok((c_src, c_dst))
    }

    /// Check hard link (`src -> dst`) and refuse cross-boundary hard links into or
    /// out of any active lease or frozen base (`§18.10`, `FOS-INV-18`).
    pub fn check_hard_link_authorized(
        &self,
        presented_token: Option<LeaseToken>,
        caller_region_id: u64,
        caller_thread_id: u64,
        raw_src: &str,
        raw_dst: &str,
    ) -> Result<(String, String), LeaseError> {
        let c_src = self.canonicalize(raw_src)?;
        let c_dst = self.canonicalize(raw_dst)?;
        let equivs_src = self.equivalent_paths_for_inode(&c_src);
        let equivs_dst = self.equivalent_paths_for_inode(&c_dst);

        let presented_lease = if let Some(tok) = presented_token {
            Some((
                tok,
                self.validate_holder_token(tok, caller_region_id, caller_thread_id, &c_src)?,
            ))
        } else {
            None
        };

        for lease in self.leases.values() {
            if lease.state != LeaseState::Active && lease.state != LeaseState::Draining {
                continue;
            }
            let src_in = equivs_src
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));
            let dst_in = equivs_dst
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));
            let src_ancestor = !src_in
                && equivs_src.iter().any(|p| {
                    is_ancestor_of_glob(p, &lease.canonical_glob)
                        || self.has_strict_descendant_inode_in_lease(p, &lease.canonical_glob)
                });
            let dst_ancestor = !dst_in
                && equivs_dst.iter().any(|p| {
                    is_ancestor_of_glob(p, &lease.canonical_glob)
                        || self.has_strict_descendant_inode_in_lease(p, &lease.canonical_glob)
                });
            if !src_in && !dst_in && !src_ancestor && !dst_ancestor {
                continue;
            }
            if lease.internal_base_lock {
                return Err(LeaseError::FrozenBaseImmutable {
                    base_prefix: glob_static_prefix(&lease.canonical_glob),
                    fence_token: lease.token,
                });
            }
            if lease.state == LeaseState::Draining {
                return Err(LeaseError::SuccessorBlockedPendingDrain {
                    prior_token: lease.token,
                    pending_writes: self.unsynced_count(lease.token),
                });
            }
            let is_holder = presented_token == Some(lease.token)
                && self
                    .validate_holder_token(lease.token, caller_region_id, caller_thread_id, &c_src)
                    .is_ok();
            // Cross-boundary hard link (one side inside lease, one side outside, or touching
            // an ancestor prefix of an active lease) is ALWAYS refused (`§18.10`, `FOS-INV-18`).
            if src_ancestor || dst_ancestor || !is_holder || src_in != dst_in {
                return Err(LeaseError::CrossBoundaryHardLinkFenced {
                    canonical_src: c_src,
                    canonical_dst: c_dst,
                    fence_token: lease.token,
                    glob: lease.canonical_glob.clone(),
                });
            }
        }
        if let Some((tok, lease)) = presented_lease {
            let covers_src = equivs_src
                .iter()
                .any(|p| glob_matches_path(&lease.canonical_glob, p));
            let covers_dst = glob_matches_path(&lease.canonical_glob, &c_dst);
            if !covers_src || !covers_dst {
                return Err(LeaseError::NonHolderWriteRefused {
                    canonical_path: if !covers_src { c_src } else { c_dst },
                    fence_token: tok,
                    reason: "presented lease token does not cover hard-link target paths",
                });
            }
        }
        Ok((c_src, c_dst))
    }

    fn transition_out(
        &mut self,
        token: LeaseToken,
        terminal: LeaseState,
    ) -> Result<LeaseState, LeaseError> {
        let pending = self.unsynced_count(token);
        let lease = self
            .leases
            .get_mut(&token)
            .ok_or(LeaseError::LeaseNotFound(token))?;
        if lease.internal_base_lock {
            return Err(LeaseError::InternalBaseLeaseProtected);
        }
        if lease.state != LeaseState::Active {
            return Ok(lease.state);
        }
        lease.terminal_target = terminal;
        if pending > 0 {
            lease.state = LeaseState::Draining;
        } else {
            lease.state = terminal;
            self.fenced_token_advances += 1;
        }
        Ok(lease.state)
    }

    pub fn release_lease(&mut self, token: LeaseToken) -> Result<LeaseState, LeaseError> {
        self.transition_out(token, LeaseState::Released)
    }

    pub fn revoke_lease(&mut self, token: LeaseToken) -> Result<LeaseState, LeaseError> {
        self.transition_out(token, LeaseState::Revoked)
    }

    /// Advance logical time; expired leases with delayed accepted writes enter `Draining`
    /// and block successor admission until `drain_and_sync_to_volume` finishes (`fos-ynad`).
    pub fn advance_clock(&mut self, new_tick: u64) -> Vec<LeaseToken> {
        if new_tick > self.now_tick {
            self.now_tick = new_tick;
        }
        let expired_tokens: Vec<LeaseToken> = self
            .leases
            .values()
            .filter(|l| {
                !l.internal_base_lock
                    && l.state == LeaseState::Active
                    && l.expiry_tick.is_some_and(|exp| self.now_tick >= exp)
            })
            .map(|l| l.token)
            .collect();
        for &tok in &expired_tokens {
            let _state = self
                .transition_out(tok, LeaseState::Expired)
                .expect("expired active non-internal lease must exist in lease table");
        }
        expired_tokens
    }

    /// Flush all accepted mapped writes for `token` durably to `FfsdServer<D>`
    /// and finalize the draining fence so a successor may be admitted (`fos-ynad`).
    pub fn drain_and_sync_to_volume<D: ByteDevice>(
        &mut self,
        token: LeaseToken,
        srv: &mut FfsdServer<D>,
        mount_gen: u64,
    ) -> Result<usize, LeaseError> {
        if !self.leases.contains_key(&token) {
            return Err(LeaseError::LeaseNotFound(token));
        }
        if token.boot_epoch != self.boot_epoch
            || token.mount_gen != self.mount_gen
            || mount_gen != token.mount_gen
        {
            return Err(LeaseError::StaleLeaseFence {
                presented: token,
                current_boot_epoch: self.boot_epoch,
                current_mount_gen: self.mount_gen,
            });
        }
        let mut pending_indices = Vec::new();
        for (idx, w) in self.pending_writes.iter().enumerate() {
            if w.token != token || w.synced {
                continue;
            }
            let op_id = format!(
                "lease-drain-{}-{}-{}-{}",
                token.boot_epoch, token.mount_gen, token.seq, w.write_id
            );
            match srv.tx_decision(&op_id) {
                None => {
                    srv.prepare_private(
                        "lease-drain",
                        mount_gen,
                        &op_id,
                        JournalOp::CreateWrite {
                            name: w.canonical_path.clone(),
                            content: w.bytes.clone(),
                            synced: true,
                        },
                    )
                    .map_err(LeaseError::Storage)?;
                    srv.publish_private(&op_id, true)
                        .map_err(LeaseError::Storage)?;
                }
                Some(crate::ext4::DecisionSlot::Pending) => {
                    srv.publish_private(&op_id, true)
                        .map_err(LeaseError::Storage)?;
                }
                Some(crate::ext4::DecisionSlot::Published) => {}
                Some(crate::ext4::DecisionSlot::Aborted) => {
                    return Err(LeaseError::Storage(FfsdError::TxAborted(op_id)));
                }
            }
            pending_indices.push(idx);
        }
        if !pending_indices.is_empty() {
            // Only mark pending writes synced AFTER `fsync_root()` succeeds so a
            // transient sync/write error never loses unsynced bytes or unblocks a successor.
            srv.fsync_root().map_err(LeaseError::Storage)?;
            for &idx in &pending_indices {
                self.pending_writes[idx].synced = true;
            }
        }
        if let Some(lease) = self.leases.get_mut(&token)
            && lease.state == LeaseState::Draining
        {
            lease.state = lease.terminal_target;
            self.fenced_token_advances += 1;
        }
        Ok(pending_indices.len())
    }

    /// Close a holder region: releases every active lease it owns and advances
    /// each token strictly once (`fos-ae5k`). Calling twice is a no-op.
    pub fn close_holder_region(&mut self, holder_region_id: u64) -> usize {
        if !self.closed_regions.insert(holder_region_id) {
            return 0;
        }
        let owned: Vec<LeaseToken> = self
            .leases
            .values()
            .filter(|l| {
                !l.internal_base_lock
                    && l.holder_region_id == holder_region_id
                    && l.state == LeaseState::Active
            })
            .map(|l| l.token)
            .collect();
        let mut transitioned = 0usize;
        for tok in owned {
            if self.transition_out(tok, LeaseState::Released).is_ok() {
                transitioned += 1;
            }
        }
        transitioned
    }

    /// Simulate reboot/remount: bumps `boot_epoch` & `mount_gen` and resets `next_seq = 1`
    /// so any pre-reboot numeric sequence token is strictly fenced (`FOS-INV-18`).
    pub fn simulate_reboot_remount(&mut self) {
        self.boot_epoch += 1;
        self.mount_gen += 1;
        self.next_seq = 1;
        for lease in self.leases.values_mut() {
            if !lease.internal_base_lock
                && (lease.state == LeaseState::Active || lease.state == LeaseState::Draining)
            {
                lease.state = LeaseState::Expired;
            }
        }
        self.pending_writes.clear();
    }

    /// `fos lease why` diagnostic for a path or bind alias (redacted; never exposes foreign holder identity).
    pub fn lease_why(&self, raw_path: &str) -> Result<LeaseWhyDiagnostic, LeaseError> {
        let canonical = self.canonicalize(raw_path)?;
        let equivs = self.equivalent_paths_for_inode(&canonical);
        for lease in self.leases.values() {
            if lease.state != LeaseState::Active && lease.state != LeaseState::Draining {
                continue;
            }
            if equivs.iter().any(|p| {
                glob_matches_path(&lease.canonical_glob, p)
                    || is_ancestor_of_glob(p, &lease.canonical_glob)
                    || self.has_strict_descendant_inode_in_lease(p, &lease.canonical_glob)
            }) {
                return Ok(LeaseWhyDiagnostic {
                    canonical_path: canonical,
                    fenced: true,
                    fence_token: Some(lease.token),
                    glob: Some(lease.canonical_glob.clone()),
                    state: Some(lease.state),
                    internal_base_lock: lease.internal_base_lock,
                });
            }
        }
        Ok(LeaseWhyDiagnostic {
            canonical_path: canonical,
            fenced: false,
            fence_token: None,
            glob: None,
            state: None,
            internal_base_lock: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rel_path_and_acquire_refuse_journal_delimiters_at_first_door() {
        for bad in [
            "src/a\tb.rs",
            "src/a\nb.rs",
            "src/a\rb.rs",
            "\tsrc/a.rs",
            "src/a.rs\n",
            "src/a\0b.rs",
        ] {
            assert!(
                matches!(normalize_rel_path(bad), Err(LeaseError::UnfenceablePath(_))),
                "normalize_rel_path must refuse forbidden delimiter in `{bad:?}`"
            );
            let mut engine = PathLeaseFencer::new(1, 1);
            assert!(
                matches!(
                    engine.acquire_lease("sess", "req", 1, 1, bad, 100),
                    Err(LeaseError::UnfenceablePath(_))
                ),
                "acquire_lease must refuse `{bad:?}` before granting a lease"
            );
        }

        // Valid relative paths still normalize cleanly and accept leases.
        assert_eq!(normalize_rel_path("/src/./a.rs/").unwrap(), "src/a.rs");
        let mut engine = PathLeaseFencer::new(1, 1);
        let granted = engine
            .acquire_lease("sess", "req-ok", 1, 1, "src/**", 100)
            .expect("valid glob must be granted");
        assert!(
            matches!(
                engine.accept_mapped_write(granted.token, 1, 1, "src/bad\tname.rs", b"x"),
                Err(LeaseError::UnfenceablePath(_))
            ),
            "accept_mapped_write must refuse tab/newline paths before buffering for drain"
        );
    }
}
