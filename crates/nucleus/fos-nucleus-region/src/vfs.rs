//! `STO.03 G1` (`fos-sukll`: `fos-9koh`, `fos-qlbo`, `fos-izui`, `fos-7q3l`,
//! `fos-94bn`, `fos-qz49`, `fos-fr1d`, `fos-v7py`):
//! VFS Core — Directory Capabilities, Beneath-Only Resolution, Name & Negative
//! Cache, Attribute Leases, Native + POSIX Permissions, Per-Zone Mounts & Locks
//! (`§18.4`, `§9.7`, `§18.7`, `§18.1`, `FOS-INV-10`, `FOS-INV-12`, `FOS-INV-16`):
//! - Per-zone mounts with `(mount_id, mount_gen, inode_id, inode_gen)` identity
//!   preventing cross-mount aliasing and recycled-inode handle rebinding (`fos-9koh`).
//! - Capability-bounded beneath-only traversal & nested symlink evaluation refusing
//!   escape BEFORE consulting any outside node (`fos-qlbo`, `FOS-INV-10`).
//! - Coherent positive & `ProvenAbsent`-only negative name cache across create and
//!   rename-over-hit (`fos-izui`).
//! - Rename-sequence validated lock-free lookups retrying coherently under concurrent
//!   rename/unlink (`fos-qz49`).
//! - Full §18.4 lock-owner matrix: POSIX process locks release on unrelated descriptor
//!   close while OFD locks persist through duplicates until last close (`fos-7q3l`).
//! - Truncate tail invalidation preventing mapped peers from reading stale tail bytes
//!   (`fos-94bn`, `FOS-INV-16`).
//! - Attribute-lease invalidation on server kill and stale-generation reply rejection
//!   after remount (`fos-fr1d`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::Rights;

/// Maximum symlink dereference hops before `SymlinkLoop` (`§18.4`).
pub const MAX_SYMLINK_HOPS: usize = 8;

/// Fixed simulated file body size for tail-truncation tests (`fos-94bn`).
pub const VFS_FILE_MAX_BYTES: usize = 256;

/// Fixed small name/target buffer length (zero heap string allocation per entry).
pub const VFS_NAME_MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    OutOfMemory,
    InvalidMount,
    InvalidNode,
    InvalidHandle,
    InvalidName,
    NotDirectory,
    NotFound,
    AlreadyExists,
    StaleHandle,
    StaleMountGeneration,
    EscapeAboveCapability,
    SymlinkEscapeRefused,
    SymlinkLoop,
    PermissionDenied,
    LabelDenied,
    ReservedNamespaceDenied,
    LockConflict,
    TruncatedTailInvalidated,
    LeaseInvalidated,
    InvariantViolation(&'static str),
}

/// Exact four-tuple node identity (`fos-9koh`, `§18.4`): NEVER crosses mounts or generations!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NodeKey {
    pub mount_id: u64,
    pub mount_gen: u64,
    pub inode_id: u64,
    pub inode_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Directory,
    File,
    Symlink,
    /// A named pipe. An open instance holds its bytes outside the inode.
    Fifo,
    /// A name for a local socket. An inode alone has no listener.
    Socket,
}

/// Three-state probe outcome (`§18.4` FrankenFS rule): ONLY `ProvenAbsent` may be negative-cached!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Present(NodeKey),
    ProvenAbsent,
    Unknown,
}

/// Zone-local POSIX credentials (`§18.4`: zone-local only, zero meaning outside the zone!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixCred {
    pub uid: u32,
    pub gid: u32,
}

impl PosixCred {
    /// Whether the mode of `node` gives this user all of `need`: 4 to read, 2 to
    /// write, 1 to execute or search.
    pub fn may(self, node: &VfsNode, need: u16) -> bool {
        let shift = if self.uid == node.uid {
            6
        } else if self.gid == node.gid {
            3
        } else {
            0
        };
        self.uid == 0 || (node.mode >> shift) & need == need
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedName {
    pub len: u8,
    pub buf: [u8; VFS_NAME_MAX],
}

impl FixedName {
    pub fn try_from_str(s: &str) -> Result<Self, VfsError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > VFS_NAME_MAX || bytes.contains(&0) {
            return Err(VfsError::InvalidName);
        }
        let mut buf = [0u8; VFS_NAME_MAX];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            buf,
        })
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }
}

/// Per-zone mount record (`fos-9koh`, `fos-fr1d`, `fos-qz49`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsMount {
    pub mount_id: u64,
    pub zone_id: u64,
    pub mount_gen: u64,
    pub rename_seq: u64,
    pub server_alive: bool,
    pub root_key: NodeKey,
}

/// A moment on the date clock: the whole seconds since the start of 1970, which are
/// below zero before it, and the nanoseconds after them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    pub seconds: i64,
    pub nanos: u32,
}

/// When a file was read last, when its data changed, and when anything about it did
/// (`fos-k2d41`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileTimes {
    pub read: Moment,
    pub modified: Moment,
    pub changed: Moment,
}

impl FileTimes {
    /// Those of a file that is made at `date`.
    pub const fn new(date: Moment) -> Self {
        Self {
            read: date,
            modified: date,
            changed: date,
        }
    }

    /// The data of the file changes at `date`, or the names in a directory.
    pub const fn wrote(&mut self, date: Moment) {
        self.modified = date;
        self.changed = date;
    }
}

/// Kernel VFS node (`§18.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsNode {
    pub key: NodeKey,
    pub zone_id: u64,
    pub kind: NodeKind,
    /// The directory that it is in. A file with more names is in more of them, and this is
    /// one of those.
    pub parent: Option<NodeKey>,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub label_conf: u64,
    pub size_bytes: usize,
    pub trunc_epoch: u64,
    /// Whether its last name is gone, or it never had one.
    pub unlinked: bool,
    /// Only in a file that was made without a name: which changes it refuses for good, one
    /// bit for each.
    pub seals: Option<u64>,
    pub times: FileTimes,
    /// When it was made.
    pub born: Moment,
    /// The bytes of a file, or the path that is written in a symbolic link.
    pub data: [u8; VFS_FILE_MAX_BYTES],
}

impl VfsNode {
    /// What a symbolic link says, as it was written.
    pub fn symlink_target(&self) -> Option<&str> {
        if self.kind != NodeKind::Symlink {
            return None;
        }
        core::str::from_utf8(self.data.get(..self.size_bytes)?).ok()
    }
}

/// Published directory entry `(parent_key, name) -> child_key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirEntry {
    parent: NodeKey,
    name: FixedName,
    child: NodeKey,
}

/// Name cache entry (`fos-izui`): stores ONLY `Present` or `ProvenAbsent` (NEVER `Unknown`!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NameCacheEntry {
    mount_id: u64,
    mount_gen: u64,
    parent: NodeKey,
    name: FixedName,
    state: ProbeState,
    valid: bool,
}

/// Attribute lease granted by filesystem server (`fos-fr1d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeLease {
    pub lease_id: u64,
    pub mount_id: u64,
    pub mount_gen: u64,
    pub node_key: NodeKey,
    pub cached_size: usize,
    pub cached_mode: u16,
    pub valid: bool,
}

/// Open File Description (`OFD`) shared across duplicated descriptors (`fos-7q3l`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFileDesc {
    pub ofd_id: u64,
    pub node_key: NodeKey,
    pub ref_count: u32,
}

/// Capability handle / file descriptor (`§18.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsHandle {
    pub handle_id: u64,
    pub ofd_id: u64,
    pub pid: u64,
    pub zone_id: u64,
    pub node_key: NodeKey,
    pub rights: Rights,
    pub max_conf: u64,
    pub cred: Option<PosixCred>,
    pub closed: bool,
}

/// File mapping tracking `trunc_epoch` for tail invalidation (`fos-94bn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailMapping {
    pub map_id: u64,
    pub handle_id: u64,
    pub node_key: NodeKey,
    pub offset: usize,
    pub len: usize,
    pub mapped_trunc_epoch: u64,
}

/// Lock class distinguishing traditional POSIX process locks from OFD locks (`fos-7q3l`, `§18.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileLockKind {
    PosixProcess { pid: u64 },
    OpenFileDescription { ofd_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileLock {
    pub lock_id: u64,
    pub node_key: NodeKey,
    pub kind: FileLockKind,
    pub exclusive: bool,
    pub active: bool,
}

/// Snapshot captured midway through a sequence-validated lookup (`fos-qz49`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PausedLookup {
    pub dir_handle: u64,
    pub mount_id: u64,
    pub mount_gen: u64,
    pub parent: NodeKey,
    pub name: FixedName,
    pub observed_seq: u64,
    pub candidate: Option<NodeKey>,
}

/// `STO.03 G1` VFS Core Runtime (`FOS-INV-10`, `FOS-INV-12`, `FOS-INV-16`).
pub struct VfsRuntime {
    mounts: FallibleVec<VfsMount>,
    nodes: FallibleVec<VfsNode>,
    entries: FallibleVec<DirEntry>,
    name_cache: FallibleVec<NameCacheEntry>,
    leases: FallibleVec<AttributeLease>,
    ofds: FallibleVec<OpenFileDesc>,
    handles: FallibleVec<VfsHandle>,
    mappings: FallibleVec<TailMapping>,
    locks: FallibleVec<FileLock>,
    next_ofd_id: u64,
    next_handle_id: u64,
    next_lease_id: u64,
    next_map_id: u64,
    next_lock_id: u64,
    outside_nodes_consulted: u64,
    seqlock_retries: u64,
    /// The moment that every change takes.
    date: Moment,
}

impl VfsRuntime {
    pub const fn new() -> Self {
        Self {
            mounts: FallibleVec::new(),
            nodes: FallibleVec::new(),
            entries: FallibleVec::new(),
            name_cache: FallibleVec::new(),
            leases: FallibleVec::new(),
            ofds: FallibleVec::new(),
            handles: FallibleVec::new(),
            mappings: FallibleVec::new(),
            locks: FallibleVec::new(),
            next_ofd_id: 1,
            next_handle_id: 1,
            next_lease_id: 1,
            next_map_id: 1,
            next_lock_id: 1,
            outside_nodes_consulted: 0,
            seqlock_retries: 0,
            date: Moment {
                seconds: 0,
                nanos: 0,
            },
        }
    }

    /// Say what time it is for the changes from here on. The runtime has no clock.
    pub const fn set_date(&mut self, date: Moment) {
        self.date = date;
    }

    /// `key` has changed just now, and with `data` its bytes have, or the names in it.
    fn touch(&mut self, key: NodeKey, data: bool) {
        let date = self.date;
        if let Ok(at) = self.node_pos(key)
            && let Some(node) = self.nodes.get_mut(at)
        {
            if data {
                node.times.wrote(date);
            } else {
                node.times.changed = date;
            }
        }
    }

    pub const fn outside_nodes_consulted(&self) -> u64 {
        self.outside_nodes_consulted
    }

    pub const fn seqlock_retries(&self) -> u64 {
        self.seqlock_retries
    }

    pub fn mount(&self, mount_id: u64) -> Result<VfsMount, VfsError> {
        self.mounts
            .as_slice()
            .iter()
            .find(|m| m.mount_id == mount_id)
            .copied()
            .ok_or(VfsError::InvalidMount)
    }

    fn mount_pos(&self, mount_id: u64) -> Result<usize, VfsError> {
        self.mounts
            .as_slice()
            .iter()
            .position(|m| m.mount_id == mount_id)
            .ok_or(VfsError::InvalidMount)
    }

    pub fn node(&self, key: NodeKey) -> Result<VfsNode, VfsError> {
        self.nodes
            .as_slice()
            .iter()
            .find(|n| n.key == key)
            .copied()
            .ok_or(VfsError::InvalidNode)
    }

    fn node_pos(&self, key: NodeKey) -> Result<usize, VfsError> {
        self.nodes
            .as_slice()
            .iter()
            .position(|n| n.key == key)
            .ok_or(VfsError::InvalidNode)
    }

    pub fn handle(&self, hid: u64) -> Result<VfsHandle, VfsError> {
        let h = self
            .handles
            .as_slice()
            .iter()
            .find(|h| h.handle_id == hid)
            .copied()
            .ok_or(VfsError::InvalidHandle)?;
        if h.closed {
            return Err(VfsError::InvalidHandle);
        }
        Ok(h)
    }

    /// Validate that `h` still refers to a live node in a live mount generation (`fos-9koh`, `fos-fr1d`).
    fn validate_live_handle(&self, hid: u64) -> Result<(VfsHandle, VfsNode), VfsError> {
        let h = self.handle(hid)?;
        let m = self.mount(h.node_key.mount_id)?;
        if !m.server_alive || m.mount_gen != h.node_key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let n = self.node(h.node_key)?;
        // What is open outlives its last name (plan §18.4), until its number is given to another.
        if n.unlinked && self.is_recycled(n.key) {
            return Err(VfsError::StaleHandle);
        }
        Ok((h, n))
    }

    /// Whether the inode number of `key` belongs to a later node by now.
    fn is_recycled(&self, key: NodeKey) -> bool {
        self.nodes.as_slice().iter().any(|n| {
            (n.key.mount_id, n.key.mount_gen, n.key.inode_id)
                == (key.mount_id, key.mount_gen, key.inode_id)
                && n.key.inode_gen > key.inode_gen
        })
    }

    /// What `name` is in the directory `dir`, without following it.
    pub fn child(&self, dir: NodeKey, name: &str) -> Result<Option<VfsNode>, VfsError> {
        let name = FixedName::try_from_str(name)?;
        let entry = self
            .entries
            .as_slice()
            .iter()
            .find(|e| e.parent == dir && e.name == name);
        entry.map(|e| self.node(e.child)).transpose()
    }

    /// Whether `node` is `above`, or somewhere beneath it.
    pub fn is_beneath(&self, node: NodeKey, above: NodeKey) -> bool {
        self.depth_under(above, node).is_ok()
    }

    /// Write the path from `root` to the directory `node` into `into`, with a slash before
    /// each name, and say how long it is. If that is more than `into` has room for, only a
    /// part is there. One that was removed has no path.
    pub fn path_beneath(&self, root: NodeKey, node: NodeKey, into: &mut [u8]) -> Option<usize> {
        let above = |key| {
            let mut entries = self.entries.as_slice().iter();
            entries.find(|entry| entry.child == key)
        };
        let (mut len, mut at) = (0, node);
        while at != root {
            let entry = above(at)?;
            len += 1 + entry.name.as_str().len();
            at = entry.parent;
        }
        let (mut end, mut at) = (len, node);
        while at != root {
            let entry = above(at)?;
            let name = entry.name.as_str().as_bytes();
            let start = end - name.len();
            if let Some(place) = into.get_mut(start - 1..end) {
                place[0] = b'/';
                place[1..].copy_from_slice(name);
            }
            (end, at) = (start - 1, entry.parent);
        }
        if len == 0 {
            *into.first_mut()? = b'/';
        }
        Some(len.max(1))
    }

    /// How many names `key` has. A directory has one more for its own `.`, and one for
    /// the `..` of each directory in it.
    pub fn links(&self, key: NodeKey) -> u32 {
        let node = |key| self.node(key).ok();
        let is_dir = |key| node(key).is_some_and(|node| node.kind == NodeKind::Directory);
        let within = |entry: &&DirEntry| entry.parent == key && is_dir(entry.child);
        match node(key) {
            None => 0,
            Some(node) if node.unlinked => 0,
            Some(node) if node.kind == NodeKind::Directory => {
                2 + self.entries.as_slice().iter().filter(within).count() as u32
            }
            Some(_) => {
                let names = self.entries.as_slice().iter();
                names.filter(|entry| entry.child == key).count() as u32
            }
        }
    }

    /// Give the file `key` one more name, `name` in the directory `dir`.
    pub fn add_name(
        &mut self,
        dir: NodeKey,
        name: &str,
        key: NodeKey,
        budget: &mut AllocBudget,
    ) -> Result<(), VfsError> {
        let mount = self.mount(dir.mount_id)?;
        let mounted = (mount.mount_id, mount.mount_gen);
        let is_here = |key: NodeKey| (key.mount_id, key.mount_gen) == mounted;
        if !mount.server_alive || !is_here(dir) || !is_here(key) {
            return Err(VfsError::StaleMountGeneration);
        }
        let (parent, node) = (self.node(dir)?, self.node(key)?);
        if parent.unlinked || parent.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        if node.unlinked {
            return Err(VfsError::NotFound);
        }
        // A directory has one way up.
        if node.kind == NodeKind::Directory {
            return Err(VfsError::InvalidNode);
        }
        let name = FixedName::try_from_str(name)?;
        if name.as_str().contains('/') || matches!(name.as_str(), "." | "..") {
            return Err(VfsError::InvalidName);
        }
        if self.child(dir, name.as_str())?.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let entry = DirEntry {
            parent: dir,
            name,
            child: key,
        };
        let made = self.entries.try_push(entry, budget);
        made.map_err(|_| VfsError::OutOfMemory)?;
        self.touch(dir, true);
        self.touch(key, false);
        self.invalidate_name_cache_entry(dir, name);
        if let Ok(at) = self.mount_pos(dir.mount_id)
            && let Some(mount) = self.mounts.get_mut(at)
        {
            mount.rename_seq += 1;
        }
        Ok(())
    }

    /// One name of `key` is gone. The node goes with the last.
    fn lost_a_name(&mut self, key: NodeKey) {
        let mut names = self.entries.as_slice().iter();
        let other = names.find(|entry| entry.child == key);
        let other = other.map(|entry| entry.parent);
        if let Ok(at) = self.node_pos(key)
            && let Some(node) = self.nodes.get_mut(at)
        {
            match other {
                Some(dir) => node.parent = Some(dir),
                None => node.unlinked = true,
            }
        }
        self.touch(key, false);
        if other.is_none() {
            self.invalidate_leases_for_node(key);
        }
    }

    /// Whether nothing is in the directory `dir`.
    pub fn is_empty(&self, dir: NodeKey) -> bool {
        self.entries.as_slice().iter().all(|e| e.parent != dir)
    }

    /// `fos-9koh`: Mount a filesystem for `zone_id` with a fresh root directory node `(mount_id, gen=1, inode=1, gen=1)`!
    pub fn mount_zone_root(
        &mut self,
        mount_id: u64,
        zone_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, VfsError> {
        if self
            .mounts
            .as_slice()
            .iter()
            .any(|m| m.mount_id == mount_id)
        {
            return Err(VfsError::InvalidMount);
        }
        let root_key = NodeKey {
            mount_id,
            mount_gen: 1,
            inode_id: 1,
            inode_gen: 1,
        };
        self.mounts
            .try_push(
                VfsMount {
                    mount_id,
                    zone_id,
                    mount_gen: 1,
                    rename_seq: 1,
                    server_alive: true,
                    root_key,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        if self
            .nodes
            .try_push(
                VfsNode {
                    key: root_key,
                    zone_id,
                    kind: NodeKind::Directory,
                    parent: None,
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    label_conf: 0,
                    size_bytes: 0,
                    trunc_epoch: 0,
                    unlinked: false,
                    seals: None,
                    times: FileTimes::new(self.date),
                    born: self.date,
                    data: [0u8; VFS_FILE_MAX_BYTES],
                },
                budget,
            )
            .is_err()
        {
            let _ = self.mounts.pop();
            return Err(VfsError::OutOfMemory);
        }
        Ok(root_key)
    }

    /// Validate that `key` belongs to a live mount generation and has not been recycled.
    fn validate_live_node(&self, key: NodeKey) -> Result<VfsNode, VfsError> {
        let m = self.mount(key.mount_id)?;
        if !m.server_alive || m.mount_gen != key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let n = self.node(key)?;
        if n.unlinked && self.is_recycled(key) {
            return Err(VfsError::StaleHandle);
        }
        Ok(n)
    }

    /// Give the live node `key` another owner in its zone.
    pub fn set_owner(&mut self, key: NodeKey, owner: PosixCred) -> Result<(), VfsError> {
        self.validate_live_node(key)?;
        let at = self.node_pos(key)?;
        let node = self.nodes.get_mut(at).ok_or(VfsError::InvalidNode)?;
        (node.uid, node.gid) = (owner.uid, owner.gid);
        self.touch(key, false);
        Ok(())
    }

    /// Set when the live node `key` was read and modified last, where a moment is given.
    pub fn set_times(
        &mut self,
        key: NodeKey,
        [read, modified]: [Option<Moment>; 2],
    ) -> Result<(), VfsError> {
        self.validate_live_node(key)?;
        let at = self.node_pos(key)?;
        let node = self.nodes.get_mut(at).ok_or(VfsError::InvalidNode)?;
        node.times.read = read.unwrap_or(node.times.read);
        node.times.modified = modified.unwrap_or(node.times.modified);
        self.touch(key, false);
        Ok(())
    }

    /// Give the live node `key` another mode. What is open already stays open.
    pub fn set_mode(&mut self, key: NodeKey, mode: u16) -> Result<(), VfsError> {
        self.validate_live_node(key)?;
        let at = self.node_pos(key)?;
        let changed = {
            let node = self.nodes.get_mut(at).ok_or(VfsError::InvalidNode)?;
            let prev = node.mode;
            node.mode = mode;
            prev != mode
        };
        if changed {
            self.invalidate_leases_for_node(key);
        }
        self.touch(key, false);
        Ok(())
    }

    /// Let a file that was made without a name refuse what `seals` says from now on. No other
    /// node can. Its times stay as they are.
    pub fn set_seals(&mut self, key: NodeKey, seals: u64) -> Result<(), VfsError> {
        self.validate_live_node(key)?;
        let at = self.node_pos(key)?;
        let node = self.nodes.get_mut(at).ok_or(VfsError::InvalidNode)?;
        *node.seals.as_mut().ok_or(VfsError::InvalidNode)? = seals;
        Ok(())
    }

    /// Open a handle / capability on a live `NodeKey` (creating a fresh OFD).
    #[allow(clippy::too_many_arguments)]
    pub fn open_node(
        &mut self,
        pid: u64,
        zone_id: u64,
        node_key: NodeKey,
        rights: Rights,
        max_conf: u64,
        cred: Option<PosixCred>,
        budget: &mut AllocBudget,
    ) -> Result<u64, VfsError> {
        let m = self.mount(node_key.mount_id)?;
        if !m.server_alive || m.mount_gen != node_key.mount_gen || m.zone_id != zone_id {
            return Err(VfsError::StaleMountGeneration);
        }
        let n = self.node(node_key)?;
        // Only a directory leads to itself without a name (`.`), also after it was removed. A
        // file that never had one is opened by its key.
        let is_found = n.kind == NodeKind::Directory || n.seals.is_some();
        if n.unlinked && (!is_found || self.is_recycled(node_key)) {
            return Err(VfsError::StaleHandle);
        }
        // Check label clearance (`FOS-INV-12`)!
        if (n.label_conf & !max_conf) != 0 {
            return Err(VfsError::LabelDenied);
        }
        // Linux-zone POSIX permission check (`§18.4`) when credentials are supplied!
        if let Some(c) = cred {
            let need_r = rights.contains(Rights::READ)
                || rights.contains(Rights::MAP_READ)
                || rights.contains(Rights::DMA_READ);
            let need_w = rights.contains(Rights::WRITE)
                || rights.contains(Rights::MAP_WRITE)
                || rights.contains(Rights::DMA_WRITE);
            let need_x = rights.contains(Rights::EXECUTE);
            let need = u16::from(need_r) << 2 | u16::from(need_w) << 1 | u16::from(need_x);
            if !c.may(&n, need) {
                return Err(VfsError::PermissionDenied);
            }
        }
        let ofd_id = self.next_ofd_id;
        let hid = self.next_handle_id;
        self.ofds
            .try_push(
                OpenFileDesc {
                    ofd_id,
                    node_key,
                    ref_count: 1,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        if self
            .handles
            .try_push(
                VfsHandle {
                    handle_id: hid,
                    ofd_id,
                    pid,
                    zone_id,
                    node_key,
                    rights,
                    max_conf,
                    cred,
                    closed: false,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.ofds.pop();
            return Err(VfsError::OutOfMemory);
        }
        self.next_ofd_id += 1;
        self.next_handle_id += 1;
        Ok(hid)
    }

    /// `fos-7q3l`: Duplicate `handle_id` sharing the SAME `OpenFileDesc` (`ref_count += 1`)!
    pub fn dup_handle(
        &mut self,
        handle_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, VfsError> {
        let (h, _) = self.validate_live_handle(handle_id)?;
        let opos = self
            .ofds
            .as_slice()
            .iter()
            .position(|o| o.ofd_id == h.ofd_id)
            .ok_or(VfsError::InvalidHandle)?;
        let new_hid = self.next_handle_id;
        self.handles
            .try_push(
                VfsHandle {
                    handle_id: new_hid,
                    ..h
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        if let Some(om) = self.ofds.get_mut(opos) {
            om.ref_count += 1;
        }
        self.next_handle_id += 1;
        Ok(new_hid)
    }

    fn invalidate_name_cache_entry(&mut self, parent: NodeKey, name: FixedName) {
        for i in 0..self.name_cache.len() {
            let e = self.name_cache.as_slice()[i];
            if e.valid
                && e.parent == parent
                && e.name == name
                && let Some(em) = self.name_cache.get_mut(i)
            {
                em.valid = false;
            }
        }
    }

    fn invalidate_leases_for_node(&mut self, key: NodeKey) {
        for i in 0..self.leases.len() {
            let l = self.leases.as_slice()[i];
            if l.valid
                && l.node_key == key
                && let Some(lm) = self.leases.get_mut(i)
            {
                lm.valid = false;
            }
        }
    }

    /// The key of a new node on `mount`. A live node there keeps the number `inode_id` for
    /// itself. After one that is gone, `inode_gen` counts on, so that no old handle leads to
    /// the new one (`fos-9koh`).
    fn new_key(&self, mount: &VfsMount, inode_id: u64) -> Result<NodeKey, VfsError> {
        let mut key = NodeKey {
            mount_id: mount.mount_id,
            mount_gen: mount.mount_gen,
            inode_id,
            inode_gen: 1,
        };
        for node in self.nodes.as_slice() {
            let at = node.key;
            if (at.mount_id, at.mount_gen, at.inode_id) == (key.mount_id, key.mount_gen, inode_id) {
                if !node.unlinked {
                    return Err(VfsError::AlreadyExists);
                }
                key.inode_gen = key.inode_gen.max(at.inode_gen + 1);
            }
        }
        Ok(key)
    }

    /// Make an empty file that has no name, on the mount of `on`. It is there as long as it
    /// is open, and it refuses what `seals` says.
    pub fn create_nameless(
        &mut self,
        on: NodeKey,
        inode_id: u64,
        owner: PosixCred,
        (mode, seals): (u16, u64),
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, VfsError> {
        let mount = self.mount(on.mount_id)?;
        if !mount.server_alive || mount.mount_gen != on.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let key = self.new_key(&mount, inode_id)?;
        let node = VfsNode {
            key,
            zone_id: mount.zone_id,
            kind: NodeKind::File,
            parent: None,
            uid: owner.uid,
            gid: owner.gid,
            mode,
            label_conf: 0,
            size_bytes: 0,
            trunc_epoch: 0,
            unlinked: true,
            seals: Some(seals),
            times: FileTimes::new(self.date),
            born: self.date,
            data: [0; VFS_FILE_MAX_BYTES],
        };
        let made = self.nodes.try_push(node, budget);
        made.map_err(|_| VfsError::OutOfMemory)?;
        Ok(key)
    }

    /// Create a file, directory, or symlink inside `parent_key` with explicit `inode_id` (picking
    /// next strictly higher `inode_gen` if `inode_id` was previously recycled on that mount!).
    #[allow(clippy::too_many_arguments)]
    pub fn create_entry(
        &mut self,
        parent_key: NodeKey,
        name: &str,
        inode_id: u64,
        kind: NodeKind,
        symlink_target: Option<&str>,
        uid: u32,
        gid: u32,
        mode: u16,
        label_conf: u64,
        budget: &mut AllocBudget,
    ) -> Result<NodeKey, VfsError> {
        let m = self.mount(parent_key.mount_id)?;
        if !m.server_alive || m.mount_gen != parent_key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let parent = self.node(parent_key)?;
        if parent.unlinked || parent.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let fname = FixedName::try_from_str(name)?;
        if fname.as_str().contains('/') || fname.as_str() == "." || fname.as_str() == ".." {
            return Err(VfsError::InvalidName);
        }
        if self
            .entries
            .as_slice()
            .iter()
            .any(|e| e.parent == parent_key && e.name == fname)
        {
            return Err(VfsError::AlreadyExists);
        }
        let text = match (kind, symlink_target) {
            (NodeKind::Symlink, Some(text)) if !text.is_empty() => text.as_bytes(),
            (NodeKind::Symlink, _) | (_, Some(_)) => return Err(VfsError::InvalidName),
            (_, None) => &[],
        };
        let mut data = [0u8; VFS_FILE_MAX_BYTES];
        let room = data.get_mut(..text.len()).ok_or(VfsError::InvalidName)?;
        room.copy_from_slice(text);
        let child_key = self.new_key(&m, inode_id)?;
        self.nodes
            .try_push(
                VfsNode {
                    key: child_key,
                    zone_id: m.zone_id,
                    kind,
                    parent: Some(parent_key),
                    uid,
                    gid,
                    mode,
                    label_conf,
                    size_bytes: text.len(),
                    trunc_epoch: 0,
                    unlinked: false,
                    seals: None,
                    times: FileTimes::new(self.date),
                    born: self.date,
                    data,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        if self
            .entries
            .try_push(
                DirEntry {
                    parent: parent_key,
                    name: fname,
                    child: child_key,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.nodes.pop();
            return Err(VfsError::OutOfMemory);
        }
        self.touch(parent_key, true);
        // Coherently invalidate any cached negative miss for `(parent_key, fname)` (`fos-izui`)!
        self.invalidate_name_cache_entry(parent_key, fname);
        if let Ok(mp) = self.mount_pos(parent_key.mount_id)
            && let Some(mm) = self.mounts.get_mut(mp)
        {
            mm.rename_seq += 1;
        }
        Ok(child_key)
    }

    /// Unlink `(parent_key, name)` — removes directory binding, marks node unlinked if that was
    /// its last name, invalidates name cache, and bumps `rename_seq` (`fos-9koh`, `fos-qz49`).
    pub fn unlink(&mut self, parent_key: NodeKey, name: &str) -> Result<NodeKey, VfsError> {
        let m = self.mount(parent_key.mount_id)?;
        if !m.server_alive || m.mount_gen != parent_key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let parent = self.node(parent_key)?;
        if parent.unlinked || parent.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let fname = FixedName::try_from_str(name)?;
        let epos = self
            .entries
            .as_slice()
            .iter()
            .position(|e| e.parent == parent_key && e.name == fname)
            .ok_or(VfsError::NotFound)?;
        let child_key = self.entries.as_slice()[epos].child;
        if let Ok(cn) = self.node(child_key)
            && cn.kind == NodeKind::Directory
            && self
                .entries
                .as_slice()
                .iter()
                .any(|e| e.parent == child_key)
        {
            return Err(VfsError::InvalidName);
        }
        // Shift-remove entry without allocating!
        let len = self.entries.len();
        for i in epos..(len - 1) {
            let next = self.entries.as_slice()[i + 1];
            if let Some(slot) = self.entries.get_mut(i) {
                *slot = next;
            }
        }
        let _ = self.entries.pop();
        self.touch(parent_key, true);
        self.lost_a_name(child_key);
        self.invalidate_name_cache_entry(parent_key, fname);
        if let Ok(mp) = self.mount_pos(parent_key.mount_id)
            && let Some(mm) = self.mounts.get_mut(mp)
        {
            mm.rename_seq += 1;
        }
        Ok(child_key)
    }

    /// `fos-izui` + `fos-qz49`: Atomically rename `(src_parent, src_name)` to `(dst_parent, dst_name)`
    /// (overwriting any existing destination entry!), invalidating BOTH cache slots and bumping `rename_seq`!
    pub fn rename(
        &mut self,
        src_parent: NodeKey,
        src_name: &str,
        dst_parent: NodeKey,
        dst_name: &str,
    ) -> Result<NodeKey, VfsError> {
        if src_parent.mount_id != dst_parent.mount_id
            || src_parent.mount_gen != dst_parent.mount_gen
        {
            return Err(VfsError::StaleMountGeneration);
        }
        let m = self.mount(src_parent.mount_id)?;
        if !m.server_alive || m.mount_gen != src_parent.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let src_dir = self.node(src_parent)?;
        let dst_dir = self.node(dst_parent)?;
        if src_dir.unlinked
            || src_dir.kind != NodeKind::Directory
            || dst_dir.unlinked
            || dst_dir.kind != NodeKind::Directory
        {
            return Err(VfsError::NotDirectory);
        }
        let sname = FixedName::try_from_str(src_name)?;
        let dname = FixedName::try_from_str(dst_name)?;
        if dname.as_str().contains('/') || dname.as_str() == "." || dname.as_str() == ".." {
            return Err(VfsError::InvalidName);
        }
        let spos = self
            .entries
            .as_slice()
            .iter()
            .position(|e| e.parent == src_parent && e.name == sname)
            .ok_or(VfsError::NotFound)?;
        let moved_key = self.entries.as_slice()[spos].child;
        let moved_is_dir = self.node(moved_key)?.kind == NodeKind::Directory;
        // Refuse moving a directory into itself or any of its own descendants (prevents parent cycles!).
        if moved_is_dir {
            let mut walk = Some(dst_parent);
            let mut steps = 0usize;
            while let Some(cur) = walk {
                if cur == moved_key {
                    return Err(VfsError::InvalidName);
                }
                steps += 1;
                if steps > 64 {
                    return Err(VfsError::InvalidName);
                }
                walk = self.node(cur).ok().and_then(|n| n.parent);
            }
        }
        // If destination already exists, validate type/emptiness BEFORE mutating, then unlink atomically!
        if let Some(dpos) = self
            .entries
            .as_slice()
            .iter()
            .position(|e| e.parent == dst_parent && e.name == dname)
        {
            let overwritten = self.entries.as_slice()[dpos].child;
            if overwritten != moved_key {
                let over_is_dir = self.node(overwritten)?.kind == NodeKind::Directory;
                if moved_is_dir != over_is_dir {
                    return Err(VfsError::NotDirectory);
                }
                if over_is_dir
                    && self
                        .entries
                        .as_slice()
                        .iter()
                        .any(|e| e.parent == overwritten)
                {
                    return Err(VfsError::InvalidName);
                }
                if let Some(dm) = self.entries.get_mut(dpos) {
                    dm.child = moved_key;
                }
                self.lost_a_name(overwritten);
                // Remove old src entry (adjusting if needed).
                let len = self.entries.len();
                for i in spos..(len - 1) {
                    let next = self.entries.as_slice()[i + 1];
                    if let Some(slot) = self.entries.get_mut(i) {
                        *slot = next;
                    }
                }
                let _ = self.entries.pop();
            }
        } else if let Some(sm) = self.entries.get_mut(spos) {
            sm.parent = dst_parent;
            sm.name = dname;
        }
        if let Ok(npos) = self.node_pos(moved_key)
            && let Some(nm) = self.nodes.get_mut(npos)
        {
            nm.parent = Some(dst_parent);
        }
        // A name that gets itself again has not moved.
        if (src_parent, sname) != (dst_parent, dname) {
            self.touch(src_parent, true);
            self.touch(dst_parent, true);
            self.touch(moved_key, false);
        }
        self.invalidate_name_cache_entry(src_parent, sname);
        self.invalidate_name_cache_entry(dst_parent, dname);
        if let Ok(mp) = self.mount_pos(src_parent.mount_id)
            && let Some(mm) = self.mounts.get_mut(mp)
        {
            mm.rename_seq += 1;
        }
        Ok(moved_key)
    }

    /// `fos-izui`: Lookup one child name in `parent_key` using the name & negative cache.
    /// When `server_unknown == true`, returns `ProbeState::Unknown` and NEVER caches it as absence!
    pub fn lookup_cached(
        &mut self,
        parent_key: NodeKey,
        name: &str,
        server_unknown: bool,
        budget: &mut AllocBudget,
    ) -> Result<ProbeState, VfsError> {
        let m = self.mount(parent_key.mount_id)?;
        if !m.server_alive || m.mount_gen != parent_key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let parent = self.node(parent_key)?;
        if parent.unlinked || parent.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let fname = FixedName::try_from_str(name)?;
        if fname.as_str().contains('/') || fname.as_str() == "." || fname.as_str() == ".." {
            return Err(VfsError::InvalidName);
        }
        if let Some(hit) = self.name_cache.as_slice().iter().find(|e| {
            e.valid
                && e.mount_id == parent_key.mount_id
                && e.mount_gen == parent_key.mount_gen
                && e.parent == parent_key
                && e.name == fname
        }) {
            return Ok(hit.state);
        }
        if server_unknown {
            // §18.4: NEVER cache an Unknown probe answer as negative absence!
            return Ok(ProbeState::Unknown);
        }
        let resolved = match self
            .entries
            .as_slice()
            .iter()
            .find(|e| e.parent == parent_key && e.name == fname)
        {
            Some(e) => ProbeState::Present(e.child),
            None => ProbeState::ProvenAbsent,
        };
        self.name_cache
            .try_push(
                NameCacheEntry {
                    mount_id: parent_key.mount_id,
                    mount_gen: parent_key.mount_gen,
                    parent: parent_key,
                    name: fname,
                    state: resolved,
                    valid: true,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        Ok(resolved)
    }

    /// `fos-qz49`: Phase 1 of sequence-validated lock-free lookup (pauses after reading `rename_seq`
    /// and candidate binding so concurrent rename/unlink can be injected!).
    pub fn begin_seqlock_lookup(
        &self,
        dir_handle: u64,
        name: &str,
    ) -> Result<PausedLookup, VfsError> {
        let (h, n) = self.validate_live_handle(dir_handle)?;
        if n.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let m = self.mount(h.node_key.mount_id)?;
        let fname = FixedName::try_from_str(name)?;
        let candidate = self
            .entries
            .as_slice()
            .iter()
            .find(|e| e.parent == h.node_key && e.name == fname)
            .map(|e| e.child);
        Ok(PausedLookup {
            dir_handle,
            mount_id: m.mount_id,
            mount_gen: m.mount_gen,
            parent: h.node_key,
            name: fname,
            observed_seq: m.rename_seq,
            candidate,
        })
    }

    /// `fos-qz49`: Phase 2 of sequence-validated lookup — compares `mount.rename_seq` against
    /// `paused.observed_seq`; on mismatch, increments `seqlock_retries` and re-reads coherently!
    pub fn finish_seqlock_lookup(
        &mut self,
        paused: PausedLookup,
    ) -> Result<Option<NodeKey>, VfsError> {
        let m = self.mount(paused.mount_id)?;
        if !m.server_alive || m.mount_gen != paused.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        if m.rename_seq == paused.observed_seq {
            return Ok(paused.candidate);
        }
        // Sequence changed while paused -> retry coherently against current published namespace!
        self.seqlock_retries += 1;
        let current = self
            .entries
            .as_slice()
            .iter()
            .find(|e| e.parent == paused.parent && e.name == paused.name)
            .map(|e| e.child);
        Ok(current)
    }

    /// `fos-qlbo` (`FOS-INV-10`): Resolve a relative path & nested symlinks STRICTLY BENEATH
    /// `dir_handle`! Any `/` prefix, `..` climbing above depth 0, or nested symlink escaping the
    /// capability subtree is REFUSED BEFORE consulting any outside node!
    pub fn resolve_beneath(&mut self, dir_handle: u64, path: &str) -> Result<NodeKey, VfsError> {
        let from = self.handle(dir_handle)?;
        self.resolve_in(dir_handle, (from.node_key, from.max_conf), path, true)
    }

    /// As [`Self::resolve_beneath`], for a path that starts at the directory `from`,
    /// which was found before. It may go up from there, but never out of `dir_handle`.
    /// No more is found from there than `max_conf` covers. Without `follow_last`, a
    /// symbolic link that is the last part of `path` is the answer itself.
    ///
    /// Of a directory that was removed after it was found, `.` and `..` are left, and
    /// no name.
    pub fn resolve_in(
        &mut self,
        dir_handle: u64,
        (from, max_conf): (NodeKey, u64),
        path: &str,
        follow_last: bool,
    ) -> Result<NodeKey, VfsError> {
        let (h, root_node) = self.validate_live_handle(dir_handle)?;
        let from_node = self.node(from)?;
        for node in [&root_node, &from_node] {
            if node.kind != NodeKind::Directory {
                return Err(VfsError::NotDirectory);
            }
        }
        if path.is_empty() {
            return Err(VfsError::InvalidName);
        }
        if path.starts_with('/') {
            return Err(VfsError::EscapeAboveCapability);
        }
        let mut hops = 0usize;
        let start = (from, self.depth_under(h.node_key, from)?);
        self.resolve_beneath_inner(
            h.node_key,
            start,
            h.max_conf & max_conf,
            (path, follow_last),
            &mut hops,
        )
    }

    fn resolve_beneath_inner(
        &self,
        cap_root: NodeKey,
        (start_dir, start_depth): (NodeKey, usize),
        max_conf: u64,
        (rel_path, follow_last): (&str, bool),
        hops: &mut usize,
    ) -> Result<NodeKey, VfsError> {
        let mut cur = start_dir;
        let mut depth = start_depth;
        let mut parts = rel_path.split('/').peekable();
        while let Some(comp) = parts.next() {
            if comp.is_empty() {
                continue;
            }
            let node = self.node(cur)?;
            if node.kind != NodeKind::Directory {
                return Err(VfsError::NotDirectory);
            }
            if comp == "." {
                continue;
            }
            if comp == ".." {
                if depth == 0 || cur == cap_root {
                    return Err(if *hops > 0 {
                        VfsError::SymlinkEscapeRefused
                    } else {
                        VfsError::EscapeAboveCapability
                    });
                }
                cur = node.parent.ok_or(VfsError::EscapeAboveCapability)?;
                depth -= 1;
                continue;
            }
            let fname = FixedName::try_from_str(comp)?;
            let child_key = self
                .entries
                .as_slice()
                .iter()
                .find(|e| e.parent == cur && e.name == fname)
                .map(|e| e.child)
                .ok_or(VfsError::NotFound)?;
            let child = self.node(child_key)?;
            if child.unlinked {
                return Err(VfsError::NotFound);
            }
            // Enforce FOS-INV-12 confidentiality clearance on every traversed child!
            if (child.label_conf & !max_conf) != 0 {
                return Err(VfsError::LabelDenied);
            }
            match child.kind {
                NodeKind::Symlink if follow_last || parts.peek().is_some() => {
                    *hops += 1;
                    if *hops > MAX_SYMLINK_HOPS {
                        return Err(VfsError::SymlinkLoop);
                    }
                    let target_str = child.symlink_target().ok_or(VfsError::InvalidName)?;
                    if target_str.starts_with('/') {
                        return Err(VfsError::SymlinkEscapeRefused);
                    }
                    // Pre-check escape depth BEFORE consulting ANY node outside the subtree!
                    let mut probe_depth = depth as isize;
                    for tc in target_str.split('/') {
                        if tc.is_empty() || tc == "." {
                            continue;
                        }
                        if tc == ".." {
                            probe_depth -= 1;
                            if probe_depth < 0 {
                                return Err(VfsError::SymlinkEscapeRefused);
                            }
                        } else {
                            probe_depth += 1;
                        }
                    }
                    // Resolve symlink relative to its containing directory `cur` at `depth`!
                    let (start, target) = ((cur, depth), (target_str, true));
                    cur = self.resolve_beneath_inner(cap_root, start, max_conf, target, hops)?;
                    // Recompute depth from `cap_root` (verify STILL inside cap_root subtree!).
                    // Nothing goes on from a file, which was found inside.
                    if self.node(cur)?.kind == NodeKind::Directory {
                        depth = self.depth_under(cap_root, cur)?;
                    }
                }
                NodeKind::File | NodeKind::Symlink | NodeKind::Fifo | NodeKind::Socket => {
                    // The directory that it was found in counts. Another name of the file
                    // can be outside.
                    let _ = self.depth_under(cap_root, cur)?;
                    cur = child_key;
                }
                NodeKind::Directory => {
                    cur = child_key;
                    depth += 1;
                }
            }
        }
        if self.node(cur)?.kind != NodeKind::Directory {
            if rel_path.ends_with('/') {
                return Err(VfsError::NotDirectory);
            }
            return Ok(cur);
        }
        // Final ancestor check guarantees rename-during-traversal NEVER escapes `cap_root`!
        let _ = self.depth_under(cap_root, cur)?;
        Ok(cur)
    }

    fn depth_under(&self, cap_root: NodeKey, mut node: NodeKey) -> Result<usize, VfsError> {
        let mut d = 0usize;
        while node != cap_root {
            let n = self.node(node)?;
            node = n.parent.ok_or(VfsError::EscapeAboveCapability)?;
            d += 1;
            if d > 64 {
                return Err(VfsError::EscapeAboveCapability);
            }
        }
        Ok(d)
    }

    /// Validate the authority for a transfer on an open FIFO. The queue
    /// belongs to the zone. File reads and mappings cannot see its bytes.
    pub(crate) fn fifo_key(&self, hid: u64, needed: Rights) -> Result<NodeKey, VfsError> {
        let (handle, node) = self.validate_live_handle(hid)?;
        if !handle.rights.contains(needed) {
            return Err(VfsError::PermissionDenied);
        }
        if node.kind != NodeKind::Fifo {
            return Err(VfsError::InvalidNode);
        }
        Ok(node.key)
    }

    /// Read bytes through a live VFS handle, validating handle liveness, mount generation,
    /// `Rights::READ`, and `NodeKind::File` (`FOS-INV-10`, `FOS-INV-16`).
    pub fn read_file(
        &self,
        handle_id: u64,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, VfsError> {
        let (h, n) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::READ) {
            return Err(VfsError::PermissionDenied);
        }
        if n.kind != NodeKind::File {
            return Err(VfsError::InvalidNode);
        }
        let avail = n.size_bytes.saturating_sub(offset);
        let nread = dst.len().min(avail);
        // Past the end there is nothing to read, however far past it is.
        let from = n.data.get(offset..).unwrap_or(&[]);
        dst[..nread].copy_from_slice(&from[..nread]);
        Ok(nread)
    }

    /// `fos-94bn`: Write bytes to a file handle, advancing `size_bytes` cleanly.
    pub fn write_file(
        &mut self,
        handle_id: u64,
        offset: usize,
        src: &[u8],
    ) -> Result<usize, VfsError> {
        let (h, n) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::WRITE) {
            return Err(VfsError::PermissionDenied);
        }
        if n.kind != NodeKind::File {
            return Err(VfsError::InvalidNode);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(src.len()).ok_or(VfsError::InvalidName)?;
        if end > VFS_FILE_MAX_BYTES {
            return Err(VfsError::InvalidName);
        }
        let npos = self.node_pos(n.key)?;
        let mut size_changed = false;
        if let Some(nm) = self.nodes.get_mut(npos) {
            nm.data[offset..end].copy_from_slice(src);
            if end > nm.size_bytes {
                nm.size_bytes = end;
                size_changed = true;
            }
        }
        if size_changed {
            self.invalidate_leases_for_node(n.key);
        }
        if !src.is_empty() {
            self.touch(n.key, true);
        }
        Ok(src.len())
    }

    /// The times of a file after a write that found no bytes to take. Linux moves them
    /// for that one too.
    pub fn date_write(&mut self, handle_id: u64) -> Result<(), VfsError> {
        let (h, n) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::WRITE) {
            return Err(VfsError::PermissionDenied);
        }
        self.touch(n.key, true);
        Ok(())
    }

    /// `fos-94bn`: Map a byte range `[offset, offset + len)` through `handle_id`.
    pub fn map_tail(
        &mut self,
        handle_id: u64,
        offset: usize,
        len: usize,
        budget: &mut AllocBudget,
    ) -> Result<u64, VfsError> {
        let (h, n) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::READ) || n.kind != NodeKind::File {
            return Err(VfsError::PermissionDenied);
        }
        let end = offset.checked_add(len).ok_or(VfsError::InvalidName)?;
        if len == 0 || end > VFS_FILE_MAX_BYTES {
            return Err(VfsError::InvalidName);
        }
        let mid = self.next_map_id;
        self.mappings
            .try_push(
                TailMapping {
                    map_id: mid,
                    handle_id,
                    node_key: n.key,
                    offset,
                    len,
                    mapped_trunc_epoch: n.trunc_epoch,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        self.next_map_id += 1;
        Ok(mid)
    }

    /// `fos-94bn` (`FOS-INV-16`): Truncate file via `handle_id` to `new_size`, zeroing tail bytes
    /// and bumping `trunc_epoch` so peer tail mappings CANNOT read stale pre-truncate tail bytes!
    pub fn truncate_file(&mut self, handle_id: u64, new_size: usize) -> Result<(), VfsError> {
        let (h, n) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::WRITE) {
            return Err(VfsError::PermissionDenied);
        }
        if n.kind != NodeKind::File || new_size > VFS_FILE_MAX_BYTES {
            return Err(VfsError::InvalidNode);
        }
        let npos = self.node_pos(n.key)?;
        let mut size_changed = false;
        if let Some(nm) = self.nodes.get_mut(npos) {
            if new_size < nm.size_bytes {
                for b in &mut nm.data[new_size..nm.size_bytes] {
                    *b = 0;
                }
                nm.trunc_epoch += 1;
            }
            if new_size != nm.size_bytes {
                nm.size_bytes = new_size;
                size_changed = true;
            }
        }
        if size_changed {
            self.invalidate_leases_for_node(n.key);
        }
        // Also if it had that length already.
        self.touch(n.key, true);
        Ok(())
    }

    /// `fos-94bn`: Read through a peer mapping — rejects if the mapped tail was invalidated by a
    /// truncation (`mapped_trunc_epoch < node.trunc_epoch` or `offset >= size_bytes`)!
    pub fn read_mapped_tail(&self, map_id: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        let m = self
            .mappings
            .as_slice()
            .iter()
            .find(|m| m.map_id == map_id)
            .copied()
            .ok_or(VfsError::InvalidHandle)?;
        let (_, n) = self.validate_live_handle(m.handle_id)?;
        if m.mapped_trunc_epoch < n.trunc_epoch || m.offset.saturating_add(m.len) > n.size_bytes {
            return Err(VfsError::TruncatedTailInvalidated);
        }
        let nbytes = out.len().min(m.len);
        out[..nbytes].copy_from_slice(&n.data[m.offset..m.offset + nbytes]);
        Ok(nbytes)
    }

    /// Reserved extended-attribute namespace guard (`§18.4`: `fos.*` rejected for ordinary callers!).
    pub fn set_xattr(
        &self,
        handle_id: u64,
        attr_name: &str,
        caller_is_system: bool,
    ) -> Result<(), VfsError> {
        let (h, _) = self.validate_live_handle(handle_id)?;
        if !h.rights.contains(Rights::WRITE) {
            return Err(VfsError::PermissionDenied);
        }
        if attr_name.is_empty() || attr_name.as_bytes().contains(&0) {
            return Err(VfsError::InvalidName);
        }
        if attr_name.starts_with("fos.") && !caller_is_system {
            return Err(VfsError::ReservedNamespaceDenied);
        }
        Ok(())
    }

    /// `fos-7q3l` (`§18.4`): Acquire a POSIX process lock or an Open-File-Description (`OFD`) lock!
    pub fn acquire_lock(
        &mut self,
        handle_id: u64,
        is_ofd: bool,
        exclusive: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, VfsError> {
        let (h, _) = self.validate_live_handle(handle_id)?;
        let required_right = if exclusive {
            Rights::WRITE
        } else {
            Rights::READ
        };
        if !h.rights.contains(required_right) {
            return Err(VfsError::PermissionDenied);
        }
        let kind = if is_ofd {
            FileLockKind::OpenFileDescription { ofd_id: h.ofd_id }
        } else {
            FileLockKind::PosixProcess { pid: h.pid }
        };
        for l in self.locks.as_slice() {
            if l.active && l.node_key == h.node_key && l.kind != kind && (exclusive || l.exclusive)
            {
                return Err(VfsError::LockConflict);
            }
        }
        let lid = self.next_lock_id;
        self.locks
            .try_push(
                FileLock {
                    lock_id: lid,
                    node_key: h.node_key,
                    kind,
                    exclusive,
                    active: true,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        self.next_lock_id += 1;
        Ok(lid)
    }

    pub fn is_lock_active(&self, lock_id: u64) -> bool {
        self.locks
            .as_slice()
            .iter()
            .find(|l| l.lock_id == lock_id)
            .is_some_and(|l| l.active)
    }

    /// `fos-7q3l` (`§18.4`): Close `handle_id`:
    /// - Releases ALL `PosixProcess` locks owned by `(h.pid, h.node_key)` even when closing an
    ///   UNRELATED descriptor to the same file!
    /// - Decrements `ofd.ref_count`; releases `OpenFileDescription` locks ONLY when the LAST
    ///   duplicate handle on `h.ofd_id` closes!
    pub fn close_handle(&mut self, handle_id: u64) -> Result<(), VfsError> {
        let hpos = self
            .handles
            .as_slice()
            .iter()
            .position(|h| h.handle_id == handle_id && !h.closed)
            .ok_or(VfsError::InvalidHandle)?;
        let h = self.handles.as_slice()[hpos];
        if let Some(hm) = self.handles.get_mut(hpos) {
            hm.closed = true;
        }
        // 1. Traditional POSIX rule: closing ANY fd of `(pid, node_key)` drops ALL PosixProcess locks!
        for i in 0..self.locks.len() {
            let l = self.locks.as_slice()[i];
            if l.active
                && l.node_key == h.node_key
                && l.kind == (FileLockKind::PosixProcess { pid: h.pid })
                && let Some(lm) = self.locks.get_mut(i)
            {
                lm.active = false;
            }
        }
        // 2. OFD rule: drop OFD locks ONLY when `ofd.ref_count` hits 0 (last duplicate closed)!
        let mut ofd_dead = false;
        if let Some(opos) = self
            .ofds
            .as_slice()
            .iter()
            .position(|o| o.ofd_id == h.ofd_id)
            && let Some(om) = self.ofds.get_mut(opos)
        {
            om.ref_count = om.ref_count.saturating_sub(1);
            ofd_dead = om.ref_count == 0;
        }
        if ofd_dead {
            for i in 0..self.locks.len() {
                let l = self.locks.as_slice()[i];
                if l.active
                    && l.kind == (FileLockKind::OpenFileDescription { ofd_id: h.ofd_id })
                    && let Some(lm) = self.locks.get_mut(i)
                {
                    lm.active = false;
                }
            }
        }
        self.forget_nameless(h.node_key);
        Ok(())
    }

    /// Give up the file `key` if it never had a name and no handle leads to it any more.
    pub(crate) fn forget_nameless(&mut self, key: NodeKey) {
        let mut handles = self.handles.as_slice().iter();
        if handles.any(|handle| !handle.closed && handle.node_key == key) {
            return;
        }
        if self.node(key).is_ok_and(|node| node.seals.is_some()) {
            self.invalidate_leases_for_node(key);
            self.nodes.retain(|node| node.key != key);
        }
    }

    /// `fos-fr1d`: Grant an attribute lease for `node_key` bound to its exact `mount_gen`!
    pub fn grant_attribute_lease(
        &mut self,
        node_key: NodeKey,
        reply_mount_gen: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, VfsError> {
        let m = self.mount(node_key.mount_id)?;
        if !m.server_alive || m.mount_gen != reply_mount_gen || m.mount_gen != node_key.mount_gen {
            return Err(VfsError::StaleMountGeneration);
        }
        let n = self.node(node_key)?;
        if n.unlinked {
            return Err(VfsError::StaleHandle);
        }
        let lid = self.next_lease_id;
        self.leases
            .try_push(
                AttributeLease {
                    lease_id: lid,
                    mount_id: m.mount_id,
                    mount_gen: m.mount_gen,
                    node_key,
                    cached_size: n.size_bytes,
                    cached_mode: n.mode,
                    valid: true,
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        self.next_lease_id += 1;
        Ok(lid)
    }

    pub fn read_leased_attr(&self, lease_id: u64) -> Result<AttributeLease, VfsError> {
        let l = self
            .leases
            .as_slice()
            .iter()
            .find(|l| l.lease_id == lease_id)
            .copied()
            .ok_or(VfsError::LeaseInvalidated)?;
        let m = self.mount(l.mount_id)?;
        if !l.valid || !m.server_alive || m.mount_gen != l.mount_gen {
            return Err(VfsError::LeaseInvalidated);
        }
        Ok(l)
    }

    /// `fos-fr1d`: Kill filesystem server for `mount_id` -> IMMEDIATELY invalidates every
    /// outstanding lease & name cache entry on that mount!
    pub fn kill_fs_server(&mut self, mount_id: u64) -> Result<(), VfsError> {
        let mp = self.mount_pos(mount_id)?;
        if let Some(mm) = self.mounts.get_mut(mp) {
            mm.server_alive = false;
        }
        for i in 0..self.leases.len() {
            if self.leases.as_slice()[i].mount_id == mount_id
                && let Some(lm) = self.leases.get_mut(i)
            {
                lm.valid = false;
            }
        }
        for i in 0..self.name_cache.len() {
            if self.name_cache.as_slice()[i].mount_id == mount_id
                && let Some(em) = self.name_cache.get_mut(i)
            {
                em.valid = false;
            }
        }
        Ok(())
    }

    /// `fos-fr1d`: Remount `mount_id` after server restart -> increments `mount_gen += 1` and
    /// invalidates all prior-generation leases and name-cache entries so any late stale-generation
    /// reply or cached lookup is rejected!
    pub fn remount_after_server_restart(
        &mut self,
        mount_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(u64, NodeKey), VfsError> {
        let mp = self.mount_pos(mount_id)?;
        let old = self.mounts.as_slice()[mp];
        let new_gen = old
            .mount_gen
            .checked_add(1)
            .ok_or(VfsError::StaleMountGeneration)?;
        let new_root = NodeKey {
            mount_id,
            mount_gen: new_gen,
            inode_id: 1,
            inode_gen: 1,
        };
        self.nodes
            .try_push(
                VfsNode {
                    key: new_root,
                    zone_id: old.zone_id,
                    kind: NodeKind::Directory,
                    parent: None,
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    label_conf: 0,
                    size_bytes: 0,
                    trunc_epoch: 0,
                    unlinked: false,
                    seals: None,
                    times: FileTimes::new(self.date),
                    born: self.date,
                    data: [0u8; VFS_FILE_MAX_BYTES],
                },
                budget,
            )
            .map_err(|_| VfsError::OutOfMemory)?;
        for i in 0..self.leases.len() {
            if self.leases.as_slice()[i].mount_id == mount_id
                && let Some(lm) = self.leases.get_mut(i)
            {
                lm.valid = false;
            }
        }
        for i in 0..self.name_cache.len() {
            if self.name_cache.as_slice()[i].mount_id == mount_id
                && let Some(em) = self.name_cache.get_mut(i)
            {
                em.valid = false;
            }
        }
        if let Some(mm) = self.mounts.get_mut(mp) {
            mm.mount_gen = new_gen;
            mm.server_alive = true;
            mm.root_key = new_root;
            mm.rename_seq += 1;
        }
        Ok((new_gen, new_root))
    }

    /// Independent `STO.03` oracle (`FOS-INV-10`, `FOS-INV-12`, `FOS-INV-16`):
    /// - `outside_nodes_consulted == 0`.
    /// - ZERO valid name-cache entries storing `ProbeState::Unknown` or contradicting published entries!
    /// - ZERO valid leases belonging to dead or superseded mount generations!
    /// - ZERO active OFD locks whose `ofd.ref_count == 0`!
    pub fn verify_invariants(&self) -> Result<(), VfsError> {
        if self.outside_nodes_consulted != 0 {
            return Err(VfsError::InvariantViolation(
                "beneath-only resolution consulted outside node (FOS-INV-10)",
            ));
        }
        for e in self.name_cache.as_slice() {
            if !e.valid {
                continue;
            }
            if matches!(e.state, ProbeState::Unknown) {
                return Err(VfsError::InvariantViolation(
                    "Unknown probe state cached in name cache (§18.4)",
                ));
            }
            let published = self
                .entries
                .as_slice()
                .iter()
                .find(|d| d.parent == e.parent && d.name == e.name)
                .map(|d| d.child);
            let expected = match published {
                Some(k) => ProbeState::Present(k),
                None => ProbeState::ProvenAbsent,
            };
            if e.state != expected {
                return Err(VfsError::InvariantViolation(
                    "name cache diverged from published namespace (fos-izui)",
                ));
            }
        }
        for l in self.leases.as_slice() {
            if !l.valid {
                continue;
            }
            let m = self.mount(l.mount_id)?;
            if !m.server_alive || m.mount_gen != l.mount_gen {
                return Err(VfsError::InvariantViolation(
                    "valid lease survived server loss or remount (fos-fr1d)",
                ));
            }
            let Ok(node) = self.node(l.node_key) else {
                return Err(VfsError::InvariantViolation(
                    "valid lease references missing node",
                ));
            };
            if node.mode != l.cached_mode || node.size_bytes != l.cached_size {
                return Err(VfsError::InvariantViolation(
                    "valid attribute lease diverged from live node metadata",
                ));
            }
        }
        for lk in self.locks.as_slice() {
            if !lk.active {
                continue;
            }
            if let FileLockKind::OpenFileDescription { ofd_id } = lk.kind {
                let live = self
                    .ofds
                    .as_slice()
                    .iter()
                    .find(|o| o.ofd_id == ofd_id)
                    .is_some_and(|o| o.ref_count > 0);
                if !live {
                    return Err(VfsError::InvariantViolation(
                        "OFD lock remained active after last duplicate closed (fos-7q3l)",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Default for VfsRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program may make such files without end, one after the other.
    #[test]
    fn fos_gmu0o_3_7_a_file_without_a_name_is_gone_with_its_last_handle() {
        const PID: u64 = 7;
        const ZONE: u64 = 1;
        let budget = &mut AllocBudget::unlimited();
        let mut vfs = VfsRuntime::new();
        let root = vfs.mount_zone_root(1, ZONE, budget).unwrap();
        let user = PosixCred { uid: 5, gid: 5 };
        let rights = Rights::READ.union(Rights::WRITE);
        let before = vfs.nodes.len();
        for number in 10..13 {
            let made = vfs.create_nameless(root, number, user, (0o600, 0), budget);
            let file = made.unwrap();
            let mut open = || {
                let opened = vfs.open_node(PID, ZONE, file, rights, 0, None, budget);
                opened.unwrap()
            };
            let handles = [open(), open()];
            vfs.close_handle(handles[0]).unwrap();
            vfs.set_seals(file, 4).unwrap();
            assert_eq!(vfs.node(file).unwrap().seals, Some(4));
            vfs.forget_nameless(file);
            assert_eq!(vfs.nodes.len(), before + 1);
            vfs.close_handle(handles[1]).unwrap();
            assert_eq!(vfs.nodes.len(), before);
            assert_eq!(vfs.node(file), Err(VfsError::InvalidNode));
        }
        // One that could not be opened leaves nothing either.
        let made = vfs.create_nameless(root, 13, user, (0o600, 0), budget);
        vfs.forget_nameless(made.unwrap());
        assert_eq!(vfs.nodes.len(), before);
        // What has a name stays when it is closed.
        let opened = vfs.open_node(PID, ZONE, root, Rights::READ, 0, None, budget);
        vfs.close_handle(opened.unwrap()).unwrap();
        assert!(vfs.node(root).is_ok());
    }

    #[test]
    fn zero_byte_write_past_eof_lock_rights_and_set_mode_lease_invalidation() {
        let mut budget = AllocBudget::unlimited();
        let mut vfs = VfsRuntime::new();
        let root = vfs.mount_zone_root(1, 1, &mut budget).unwrap();
        let file = vfs
            .create_entry(
                root,
                "f.txt",
                2,
                NodeKind::File,
                None,
                0,
                0,
                0o644,
                0,
                &mut budget,
            )
            .unwrap();
        let rw = vfs
            .open_node(
                1,
                1,
                file,
                Rights::READ.union(Rights::WRITE),
                0,
                None,
                &mut budget,
            )
            .unwrap();
        let ro = vfs
            .open_node(2, 1, file, Rights::READ, 0, None, &mut budget)
            .unwrap();
        let none = vfs
            .open_node(3, 1, file, Rights::NONE, 0, None, &mut budget)
            .unwrap();
        assert_eq!(vfs.write_file(rw, VFS_FILE_MAX_BYTES + 128, &[]), Ok(0));
        assert_eq!(vfs.node(file).unwrap().size_bytes, 0);
        assert_eq!(
            vfs.acquire_lock(ro, true, true, &mut budget),
            Err(VfsError::PermissionDenied)
        );
        assert_eq!(
            vfs.acquire_lock(none, true, false, &mut budget),
            Err(VfsError::PermissionDenied)
        );
        let lease = vfs
            .grant_attribute_lease(file, file.mount_gen, &mut budget)
            .unwrap();
        vfs.set_mode(file, 0o600).unwrap();
        assert_eq!(vfs.read_leased_attr(lease), Err(VfsError::LeaseInvalidated));
        vfs.verify_invariants().unwrap();
    }
}
