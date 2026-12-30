//! `STO.07 G2` (`fos-h6yqt`: `fos-926s`, `fos-du26`, `fos-jzeq`):
//! VFS-core change notification watches, per-mount sequenced change journal,
//! publication-only event delivery (with dual-name atomic renames), zero-silent-
//! loss overflow signaling (`RescanRequired`), coherent cut-based watcher rebuild,
//! and `PL-build` sustained tailing verification (`§18.9`).

#![forbid(unsafe_code)]

use crate::device::FfsdError;
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_WATCH_CAPACITY: usize = 4096;
pub const MAX_TOTAL_WATCHES: usize = 2048;
pub const MAX_JOURNAL_CAPACITY: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub inode: u64,
    pub mode: u32,
    pub content_digest: String,
    pub size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Created {
        path: String,
    },
    Modified {
        path: String,
        content_digest: String,
    },
    AttrChanged {
        path: String,
        mode: u32,
    },
    Removed {
        path: String,
    },
    Renamed {
        old_path: String,
        new_path: String,
    },
    ServerChanged {
        path: String,
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEvent {
    pub seq: u64,
    pub mount_generation: u64,
    pub inode: u64,
    pub kind: ChangeKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryResult {
    Events(Vec<ChangeEvent>),
    RescanRequired {
        from_seq: u64,
        current_head_seq: u64,
        dropped_count: u64,
    },
}

#[derive(Clone, Debug)]
struct WatchState {
    prefix: String,
    recursive: bool,
    capacity: usize,
    queue: VecDeque<ChangeEvent>,
    overflowed_from_seq: Option<u64>,
    dropped_count: u64,
}

impl WatchState {
    fn matches_path(&self, path: &str) -> bool {
        if self.prefix.is_empty() || self.prefix == "/" {
            return if self.recursive {
                true
            } else {
                let rel = path.trim_start_matches('/');
                !rel.contains('/')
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

    fn is_strict_ancestor_of_prefix(&self, path: &str) -> bool {
        let p = self.prefix.trim_end_matches('/');
        if p.is_empty() || p == "/" {
            return false;
        }
        let candidate = path.trim_end_matches('/');
        if candidate.is_empty() || candidate == "/" {
            return true;
        }
        p.strip_prefix(candidate)
            .is_some_and(|rest| rest.starts_with('/'))
    }

    fn matches_event(&self, ev: &ChangeEvent) -> bool {
        match &ev.kind {
            ChangeKind::Created { path }
            | ChangeKind::Modified { path, .. }
            | ChangeKind::AttrChanged { path, .. }
            | ChangeKind::Removed { path } => self.matches_path(path),
            ChangeKind::ServerChanged { path, .. } => {
                self.matches_path(path) || self.is_strict_ancestor_of_prefix(path)
            }
            ChangeKind::Renamed { old_path, new_path } => {
                self.matches_path(old_path)
                    || self.matches_path(new_path)
                    || self.is_strict_ancestor_of_prefix(old_path)
                    || self.is_strict_ancestor_of_prefix(new_path)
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
            self.dropped_count = self.dropped_count.saturating_add(cleared.saturating_add(1));
            return;
        }
        self.queue.push_back(ev);
    }
}

#[derive(Clone, Debug)]
pub enum PendingOp {
    Create {
        path: String,
        mode: u32,
        data: Vec<u8>,
    },
    Write {
        path: String,
        data: Vec<u8>,
    },
    AttrChange {
        path: String,
        mode: u32,
    },
    Unlink {
        path: String,
    },
    Rename {
        old_path: String,
        new_path: String,
    },
}

#[derive(Debug)]
pub struct PendingMutation {
    pub tx_id: u64,
    op: PendingOp,
}

#[derive(Clone, Debug)]
pub struct RebuiltWatchView {
    pub cut_seq: u64,
    pub mount_generation: u64,
    pub entries: BTreeMap<String, FileEntry>,
}

/// Authoritative mount namespace + bounded per-watcher queues + sequenced
/// change journal ring (`STO.07`, `§18.9`).
pub struct NamespaceChangeHub {
    mount_generation: u64,
    next_inode: u64,
    next_seq: u64,
    next_watch_id: u64,
    next_tx_id: u64,
    pending_txs: BTreeSet<u64>,
    entries: BTreeMap<String, FileEntry>,
    watches: BTreeMap<u64, WatchState>,
    journal_capacity: usize,
    journal_ring: VecDeque<ChangeEvent>,
}

fn normalize_watch_prefix(raw: &str) -> String {
    let parts: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn validate_event_path(path: &str) -> Result<(), FfsdError> {
    if !path.starts_with('/') || path.len() < 2 || path.ends_with('/') || path.contains('\0') {
        return Err(FfsdError::OracleViolation(format!(
            "invalid watch event path: {path:?}"
        )));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(FfsdError::OracleViolation(format!(
                "invalid watch event path segment: {path:?}"
            )));
        }
    }
    Ok(())
}

impl NamespaceChangeHub {
    pub fn new(mount_generation: u64, journal_capacity: usize) -> Self {
        Self {
            mount_generation,
            next_inode: 100,
            next_seq: 0,
            next_watch_id: 1,
            next_tx_id: 1,
            pending_txs: BTreeSet::new(),
            entries: BTreeMap::new(),
            watches: BTreeMap::new(),
            journal_capacity: journal_capacity.clamp(1, MAX_JOURNAL_CAPACITY),
            journal_ring: VecDeque::new(),
        }
    }

    pub fn head_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn authoritative_entries(&self) -> &BTreeMap<String, FileEntry> {
        &self.entries
    }

    pub fn add_watch(&mut self, prefix: &str, recursive: bool, capacity: usize) -> u64 {
        let id = self.next_watch_id;
        self.next_watch_id = self.next_watch_id.saturating_add(1);
        self.watches.insert(
            id,
            WatchState {
                prefix: normalize_watch_prefix(prefix),
                recursive,
                capacity: capacity.clamp(1, MAX_WATCH_CAPACITY),
                queue: VecDeque::new(),
                overflowed_from_seq: None,
                dropped_count: 0,
            },
        );
        id
    }

    /// Validated watch registration rejecting relative/empty prefixes, `\0`, `.`/`..`,
    /// out-of-bounds capacities, and exceeding `MAX_TOTAL_WATCHES` fail-closed.
    pub fn try_add_watch(
        &mut self,
        prefix: &str,
        recursive: bool,
        capacity: usize,
    ) -> Result<u64, FfsdError> {
        if !prefix.starts_with('/')
            || prefix.contains('\0')
            || prefix.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(FfsdError::OracleViolation(format!(
                "invalid watch prefix: {prefix:?}"
            )));
        }
        if capacity == 0 || capacity > MAX_WATCH_CAPACITY {
            return Err(FfsdError::OracleViolation(format!(
                "watch capacity {capacity} outside 1..={MAX_WATCH_CAPACITY}"
            )));
        }
        if self.watches.len() >= MAX_TOTAL_WATCHES {
            return Err(FfsdError::OracleViolation(format!(
                "watch table limit {MAX_TOTAL_WATCHES} reached"
            )));
        }
        Ok(self.add_watch(prefix, recursive, capacity))
    }

    /// Unregister an existing watch so closed subscribers do not leak memory or clone events.
    pub fn remove_watch(&mut self, watch_id: u64) -> bool {
        self.watches.remove(&watch_id).is_some()
    }

    pub fn prepare(&mut self, op: PendingOp) -> PendingMutation {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        self.pending_txs.insert(tx_id);
        PendingMutation { tx_id, op }
    }

    /// Explicitly abort a prepared mutation: removes its pending transaction ID,
    /// emits ZERO change events, and leaves the namespace unchanged (`fos-926s`).
    pub fn abort(&mut self, pending: PendingMutation) {
        self.pending_txs.remove(&pending.tx_id);
    }

    fn has_path_conflict(&self, path: &str, ignore: Option<&str>) -> bool {
        // Reject creating/renaming a path whose strict ancestor is an existing file
        // (e.g., `/work/a` exists while targeting `/work/a/b`), or whose strict descendant
        // already exists (e.g., `/dir/child` exists while targeting `/dir`).
        let mut cursor = path;
        while let Some((anc, _)) = cursor.rsplit_once('/') {
            if anc.is_empty() {
                break;
            }
            if ignore != Some(anc) && self.entries.contains_key(anc) {
                return true;
            }
            cursor = anc;
        }
        let child_prefix = format!("{path}/");
        self.entries
            .keys()
            .any(|k| ignore != Some(k.as_str()) && k.starts_with(&child_prefix))
    }

    /// Publish a prepared mutation atomically, emitting its change event at the
    /// exact namespace publication point (`fos-926s`).
    pub fn commit(&mut self, pending: PendingMutation) -> Result<ChangeEvent, FfsdError> {
        if !self.pending_txs.remove(&pending.tx_id) {
            return Err(FfsdError::OracleViolation(format!(
                "unregistered or already settled pending tx {}",
                pending.tx_id
            )));
        }
        let (inode, kind) =
            match pending.op {
                PendingOp::Create { path, mode, data } => {
                    validate_event_path(&path)?;
                    if self.entries.contains_key(&path) || self.has_path_conflict(&path, None) {
                        return Err(FfsdError::OracleViolation(format!(
                            "already exists or file/dir collision: {path}"
                        )));
                    }
                    let inode = self.next_inode;
                    self.next_inode = self.next_inode.saturating_add(1);
                    let digest = blake3_hex(&data);
                    self.entries.insert(
                        path.clone(),
                        FileEntry {
                            inode,
                            mode,
                            content_digest: digest,
                            size: data.len(),
                        },
                    );
                    (inode, ChangeKind::Created { path })
                }
                PendingOp::Write { path, data } => {
                    validate_event_path(&path)?;
                    let entry = self.entries.get_mut(&path).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("missing path: {path}"))
                    })?;
                    let digest = blake3_hex(&data);
                    entry.content_digest = digest.clone();
                    entry.size = data.len();
                    (
                        entry.inode,
                        ChangeKind::Modified {
                            path,
                            content_digest: digest,
                        },
                    )
                }
                PendingOp::AttrChange { path, mode } => {
                    validate_event_path(&path)?;
                    let entry = self.entries.get_mut(&path).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("missing path: {path}"))
                    })?;
                    entry.mode = mode;
                    (entry.inode, ChangeKind::AttrChanged { path, mode })
                }
                PendingOp::Unlink { path } => {
                    validate_event_path(&path)?;
                    let removed = self.entries.remove(&path).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("missing path: {path}"))
                    })?;
                    (removed.inode, ChangeKind::Removed { path })
                }
                PendingOp::Rename { old_path, new_path } => {
                    validate_event_path(&old_path)?;
                    validate_event_path(&new_path)?;
                    if old_path == new_path {
                        return Err(FfsdError::OracleViolation(format!(
                            "self rename is a no-op: {old_path}"
                        )));
                    }
                    if !self.entries.contains_key(&old_path) {
                        return Err(FfsdError::OracleViolation(format!(
                            "missing src: {old_path}"
                        )));
                    }
                    if self.has_path_conflict(&new_path, Some(&old_path)) {
                        return Err(FfsdError::OracleViolation(format!(
                            "file/dir collision on rename target: {new_path}"
                        )));
                    }
                    let entry = self.entries.remove(&old_path).ok_or_else(|| {
                        FfsdError::OracleViolation(format!("missing src: {old_path}"))
                    })?;
                    let inode = entry.inode;
                    self.entries.insert(new_path.clone(), entry);
                    (inode, ChangeKind::Renamed { old_path, new_path })
                }
            };
        Ok(self.publish_event(inode, kind))
    }

    /// Server-originated change (repair, background relocation) enters the exact
    /// same sequenced publication pipeline (`§18.9`).
    pub fn emit_server_changed(
        &mut self,
        path: &str,
        reason: &str,
    ) -> Result<ChangeEvent, FfsdError> {
        validate_event_path(path)?;
        let inode = self.entries.get(path).map_or(0, |e| e.inode);
        Ok(self.publish_event(
            inode,
            ChangeKind::ServerChanged {
                path: path.to_string(),
                reason: reason.to_string(),
            },
        ))
    }

    fn publish_event(&mut self, inode: u64, kind: ChangeKind) -> ChangeEvent {
        self.next_seq = self.next_seq.saturating_add(1);
        let ev = ChangeEvent {
            seq: self.next_seq,
            mount_generation: self.mount_generation,
            inode,
            kind,
        };
        if self.journal_ring.len() >= self.journal_capacity {
            let _ = self.journal_ring.pop_front();
        }
        self.journal_ring.push_back(ev.clone());
        for watch in self.watches.values_mut() {
            if watch.matches_event(&ev) {
                watch.enqueue(ev.clone());
            }
        }
        ev
    }

    pub fn poll_watch(&mut self, watch_id: u64) -> Result<DeliveryResult, FfsdError> {
        let head = self.next_seq;
        let watch = self
            .watches
            .get_mut(&watch_id)
            .ok_or_else(|| FfsdError::OracleViolation(format!("unknown watch {watch_id}")))?;
        if let Some(from_seq) = watch.overflowed_from_seq {
            return Ok(DeliveryResult::RescanRequired {
                from_seq,
                current_head_seq: head,
                dropped_count: watch.dropped_count,
            });
        }
        let events: Vec<ChangeEvent> = watch.queue.drain(..).collect();
        Ok(DeliveryResult::Events(events))
    }

    /// Rebuild a coherent watcher view from the authoritative cut, clearing the
    /// overflow latch strictly at `cut_seq` (`fos-du26`).
    pub fn rebuild_watch_from_cut(&mut self, watch_id: u64) -> Result<RebuiltWatchView, FfsdError> {
        let watch = self
            .watches
            .get_mut(&watch_id)
            .ok_or_else(|| FfsdError::OracleViolation(format!("unknown watch {watch_id}")))?;
        let mut snap = BTreeMap::new();
        for (path, entry) in &self.entries {
            if watch.matches_path(path) {
                snap.insert(path.clone(), entry.clone());
            }
        }
        watch.queue.clear();
        watch.overflowed_from_seq = None;
        watch.dropped_count = 0;
        Ok(RebuiltWatchView {
            cut_seq: self.next_seq,
            mount_generation: self.mount_generation,
            entries: snap,
        })
    }

    /// Tail the per-mount sequenced change journal from `after_seq`. If the
    /// consumer fell behind the ring's oldest retained sequence number, returns
    /// an explicit `RescanRequired` signal rather than silently skipping events!
    pub fn tail_journal(&self, after_seq: u64) -> DeliveryResult {
        let head = self.next_seq;
        if after_seq == head {
            return DeliveryResult::Events(Vec::new());
        }
        if after_seq > head {
            return DeliveryResult::RescanRequired {
                from_seq: 1,
                current_head_seq: head,
                dropped_count: head,
            };
        }
        let Some(oldest) = self.journal_ring.front() else {
            return DeliveryResult::RescanRequired {
                from_seq: after_seq.saturating_add(1),
                current_head_seq: head,
                dropped_count: head.saturating_sub(after_seq),
            };
        };
        if after_seq.saturating_add(1) < oldest.seq {
            return DeliveryResult::RescanRequired {
                from_seq: after_seq.saturating_add(1),
                current_head_seq: head,
                dropped_count: oldest.seq.saturating_sub(after_seq.saturating_add(1)),
            };
        }
        let events = self
            .journal_ring
            .iter()
            .filter(|ev| ev.seq > after_seq)
            .cloned()
            .collect();
        DeliveryResult::Events(events)
    }
}

/// Apply one `ChangeEvent` to a mirror map maintained by an incremental consumer.
pub fn apply_event_to_mirror(mirror: &mut BTreeMap<String, u64>, ev: &ChangeEvent) {
    match &ev.kind {
        ChangeKind::Created { path } => {
            mirror.insert(path.clone(), ev.inode);
        }
        ChangeKind::Modified { path, .. } | ChangeKind::AttrChanged { path, .. } => {
            mirror.entry(path.clone()).or_insert(ev.inode);
        }
        ChangeKind::ServerChanged { path, .. } => {
            if ev.inode != 0 {
                mirror.entry(path.clone()).or_insert(ev.inode);
            }
        }
        ChangeKind::Removed { path } => {
            mirror.remove(path);
        }
        ChangeKind::Renamed { old_path, new_path } => {
            let ino = mirror.remove(old_path).unwrap_or(ev.inode);
            mirror.insert(new_path.clone(), ino);
        }
    }
}

/// Run integrated `STO.07 G2` suite (`fos-926s`, `fos-du26`, `fos-jzeq`).
pub fn run_sto07_integrated() -> Result<String, FfsdError> {
    // 1. `fos-926s`: Rename across directories & abort a second rename ->
    //    both names delivered once for committed rename; zero events for abort!
    let mut hub = NamespaceChangeHub::new(1, 256);
    let w_all = hub.add_watch("/", true, 64);

    let tx_c1 = hub.prepare(PendingOp::Create {
        path: "/src/alpha.rs".into(),
        mode: 0o644,
        data: b"fn alpha() {}".to_vec(),
    });
    let ev_c1 = hub.commit(tx_c1)?;
    let tx_c2 = hub.prepare(PendingOp::Create {
        path: "/src/beta.rs".into(),
        mode: 0o644,
        data: b"fn beta() {}".to_vec(),
    });
    let _ = hub.commit(tx_c2)?;
    let _ = hub.poll_watch(w_all)?; // drain setup events

    // Committed cross-directory rename: /src/alpha.rs -> /dst/alpha_moved.rs
    let tx_r1 = hub.prepare(PendingOp::Rename {
        old_path: "/src/alpha.rs".into(),
        new_path: "/dst/alpha_moved.rs".into(),
    });
    let _ = hub.commit(tx_r1)?;

    // Aborted cross-directory rename: /src/beta.rs -> /dst/beta_aborted.rs
    let tx_r2 = hub.prepare(PendingOp::Rename {
        old_path: "/src/beta.rs".into(),
        new_path: "/dst/beta_aborted.rs".into(),
    });
    hub.abort(tx_r2);

    let batch_926s = hub.poll_watch(w_all)?;
    let fos_926s_ok = match batch_926s {
        DeliveryResult::Events(evs) if evs.len() == 1 => {
            evs[0].inode == ev_c1.inode
                && matches!(
                    &evs[0].kind,
                    ChangeKind::Renamed { old_path, new_path }
                    if old_path == "/src/alpha.rs" && new_path == "/dst/alpha_moved.rs"
                )
                && hub
                    .authoritative_entries()
                    .contains_key("/dst/alpha_moved.rs")
                && hub.authoritative_entries().contains_key("/src/beta.rs")
                && !hub
                    .authoritative_entries()
                    .contains_key("/dst/beta_aborted.rs")
        }
        _ => false,
    };

    // 2. `fos-du26`: Overrun bounded watcher queue AND journal ring while renaming ->
    //    require explicit RescanRequired signal & rebuild coherent view matching cut!
    let mut hub_ovf = NamespaceChangeHub::new(2, 8);
    let w_small = hub_ovf.add_watch("/work", true, 3);
    let tx_init = hub_ovf.prepare(PendingOp::Create {
        path: "/work/item_0".into(),
        mode: 0o644,
        data: b"v0".to_vec(),
    });
    let _ = hub_ovf.commit(tx_init)?;
    let _ = hub_ovf.poll_watch(w_small)?;
    let stale_tail_cursor = hub_ovf.head_seq();

    // Perform 12 rapid renames without polling -> overruns both w_small (cap 3) and ring (cap 8)!
    for i in 0..12usize {
        let tx = hub_ovf.prepare(PendingOp::Rename {
            old_path: format!("/work/item_{i}"),
            new_path: format!("/work/item_{}", i + 1),
        });
        let _ = hub_ovf.commit(tx)?;
    }

    let watch_ovf_signaled = matches!(
        hub_ovf.poll_watch(w_small)?,
        DeliveryResult::RescanRequired { dropped_count, .. } if dropped_count >= 9
    );
    let ring_ovf_signaled = matches!(
        hub_ovf.tail_journal(stale_tail_cursor),
        DeliveryResult::RescanRequired { dropped_count, .. } if dropped_count >= 1
    );
    let rebuilt = hub_ovf.rebuild_watch_from_cut(w_small)?;
    let cut_matches_auth = rebuilt.entries == *hub_ovf.authoritative_entries()
        && rebuilt.cut_seq == hub_ovf.head_seq();

    // After rebuild, subsequent rename delivers cleanly without rescan!
    let tx_post = hub_ovf.prepare(PendingOp::Rename {
        old_path: "/work/item_12".into(),
        new_path: "/work/item_final".into(),
    });
    let _ = hub_ovf.commit(tx_post)?;
    let post_rebuild_clean = matches!(
        hub_ovf.poll_watch(w_small)?,
        DeliveryResult::Events(ref evs)
            if evs.len() == 1
                && matches!(
                    &evs[0].kind,
                    ChangeKind::Renamed { old_path, new_path }
                        if old_path == "/work/item_12" && new_path == "/work/item_final"
                )
    );
    let fos_du26_ok =
        watch_ovf_signaled && ring_ovf_signaled && cut_matches_auth && post_rebuild_clean;

    // 3. `fos-jzeq`: Sustained `PL-build` workload (1,200 ops: create temp, write,
    //    atomic rename to target, attr change, server relocation, cleanup) with
    //    actively tailing consumer -> ZERO overflow signals & exact tree parity!
    let mut build_hub = NamespaceChangeHub::new(3, 128);
    let mut cursor = build_hub.head_seq();
    let mut mirror: BTreeMap<String, u64> = BTreeMap::new();
    let mut pl_build_events = 0usize;
    let mut pl_build_overflows = 0usize;

    for unit in 0..240usize {
        let tmp = format!("/build/tmp/u{unit}.o.tmp");
        let obj = format!("/build/obj/u{unit}.o");
        let t1 = build_hub.prepare(PendingOp::Create {
            path: tmp.clone(),
            mode: 0o600,
            data: format!("obj-init-{unit}").into_bytes(),
        });
        let _ = build_hub.commit(t1)?;
        let t2 = build_hub.prepare(PendingOp::Write {
            path: tmp.clone(),
            data: format!("obj-compiled-{unit}").into_bytes(),
        });
        let _ = build_hub.commit(t2)?;
        let t3 = build_hub.prepare(PendingOp::Rename {
            old_path: tmp,
            new_path: obj.clone(),
        });
        let _ = build_hub.commit(t3)?;
        let t4 = build_hub.prepare(PendingOp::AttrChange {
            path: obj.clone(),
            mode: 0o644,
        });
        let _ = build_hub.commit(t4)?;
        if unit % 10 == 0 {
            let _ = build_hub.emit_server_changed(&obj, "background_compaction")?;
        }
        if unit >= 60 {
            let old_obj = format!("/build/obj/u{}.o", unit - 60);
            let t5 = build_hub.prepare(PendingOp::Unlink { path: old_obj });
            let _ = build_hub.commit(t5)?;
        }

        // Tail journal every 4 build units (well within 128-entry ring!).
        if unit % 4 == 3 {
            match build_hub.tail_journal(cursor) {
                DeliveryResult::Events(evs) => {
                    for ev in evs {
                        cursor = ev.seq;
                        apply_event_to_mirror(&mut mirror, &ev);
                        pl_build_events += 1;
                    }
                }
                DeliveryResult::RescanRequired { .. } => {
                    pl_build_overflows += 1;
                }
            }
        }
    }
    // Final tail drain
    match build_hub.tail_journal(cursor) {
        DeliveryResult::Events(evs) => {
            for ev in evs {
                cursor = ev.seq;
                apply_event_to_mirror(&mut mirror, &ev);
                pl_build_events += 1;
            }
        }
        DeliveryResult::RescanRequired { .. } => {
            pl_build_overflows += 1;
        }
    }

    let auth_inodes: BTreeMap<String, u64> = build_hub
        .authoritative_entries()
        .iter()
        .map(|(k, v)| (k.clone(), v.inode))
        .collect();
    let pl_build_parity = mirror == auth_inodes && cursor == build_hub.head_seq();
    let fos_jzeq_ok = pl_build_overflows == 0 && pl_build_events >= 1100 && pl_build_parity;

    let all_passed = fos_926s_ok && fos_du26_ok && fos_jzeq_ok;
    Ok(format!(
        "{{\"suite\":\"sto07\",\"fos_926s\":{fos_926s_ok},\"fos_du26\":{fos_du26_ok},\"fos_jzeq\":{fos_jzeq_ok},\"pl_build_events\":{pl_build_events},\"pl_build_overflows\":{pl_build_overflows},\"live_files\":{},\"all_passed\":{all_passed}}}",
        auth_inodes.len()
    ))
}
