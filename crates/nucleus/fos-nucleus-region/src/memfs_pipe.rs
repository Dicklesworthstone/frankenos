//! `STO.06 G1` (`fos-jacrr`: `fos-9tcu`, `fos-jxpz`, `fos-1jp4`):
//! Memory filesystem, pipes, and capability-backed pseudo-device nodes
//! (`§18.8`, `§14.3`, `§7.3`, `FOS-INV-02`, `FOS-INV-04`, `FOS-INV-05`):
//! - Region-budgeted anonymous and named memory files + kernel ring-buffer pipes
//!   with shared open descriptions so a producer can exit before its reader drains
//!   buffered data; unfunded growth beyond region byte limits fails closed, and
//!   final close reconciles all charged bytes back to exact zero (`fos-9tcu`).
//! - Device nodes are unconditionally refused on persistent mounts (`mknod` and
//!   open); authorized capability-backed pseudo-device nodes on memory/devfs
//!   mounts (`null`, `zero`, `full`, `random`, `tty`) keep their target alive
//!   through path unlink until the final open handle closes (`fos-jxpz`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::vfs::{FileTimes, FixedName, Moment};

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemfsError {
    OutOfMemory,
    InvalidConfig,
    RegionNotFound,
    RegionClosed,
    BudgetExhausted,
    MountNotFound,
    HandleInvalid,
    BrokenPipe,
    PipeFull,
    NoSpace,
    DeviceNodeDeniedOnPersistentMount,
    UnauthorizedDeviceTarget,
    TargetNotFound,
    PathExists,
    PathNotFound,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountBacking {
    Persistent,
    MemoryDev,
    /// A directory with one home, even if the process that makes a file exits.
    /// Names and inodes each have this bound, independently of the byte charge.
    MemoryFiles {
        region: u64,
        slots: u16,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoDeviceKind {
    Null,
    Zero,
    Full,
    Random,
    ControllingTty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionBudget {
    pub region_id: u64,
    pub limit_bytes: usize,
    pub used_bytes: usize,
    pub closed: bool,
}

/// The same status through every name and every open description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryFile {
    pub id: u64,
    pub links: u16,
    pub mode: u16,
    pub size: usize,
    pub times: FileTimes,
    pub born: Moment,
    /// What must not change about it. Only a file that never had a name has seals.
    pub seals: Option<u64>,
}

#[derive(Clone, Copy)]
struct FileName {
    mount: u64,
    name: FixedName,
    file: u64,
}

struct MemFile {
    file_id: u64,
    owner_region: u64,
    open_handles: u32,
    mount: Option<u64>,
    mode: u16,
    times: FileTimes,
    born: Moment,
    seals: Option<u64>,
    /// What to show in place of a name. It leads nowhere.
    label: FallibleVec<u8>,
    data: FallibleVec<u8>,
}

struct PipeObject {
    pipe_id: u64,
    owner_region: u64,
    capacity: usize,
    readers: u32,
    writers: u32,
    buf: FallibleVec<u8>,
    read_pos: usize,
    len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PseudoTarget {
    pub target_id: u64,
    pub kind: PseudoDeviceKind,
    pub refcount: u32,
    pub alive: bool,
    pub prng_state: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MountEntry {
    mount_id: u64,
    backing: MountBacking,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DevNodeEntry {
    mount_id: u64,
    name_hash: u64,
    target_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DevHandle {
    handle_id: u64,
    target_id: u64,
    open: bool,
}

/// `STO.06 G1` Memory Filesystem, Pipe, and Pseudo-Device Runtime.
pub struct MemfsRuntime {
    next_id: u64,
    regions: FallibleVec<RegionBudget>,
    mounts: FallibleVec<MountEntry>,
    names: FallibleVec<FileName>,
    files: FallibleVec<MemFile>,
    pipes: FallibleVec<PipeObject>,
    targets: FallibleVec<PseudoTarget>,
    dev_nodes: FallibleVec<DevNodeEntry>,
    dev_handles: FallibleVec<DevHandle>,
}

impl MemfsRuntime {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            regions: FallibleVec::new(),
            mounts: FallibleVec::new(),
            names: FallibleVec::new(),
            files: FallibleVec::new(),
            pipes: FallibleVec::new(),
            targets: FallibleVec::new(),
            dev_nodes: FallibleVec::new(),
            dev_handles: FallibleVec::new(),
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn create_region(
        &mut self,
        region_id: u64,
        limit_bytes: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        if region_id == 0
            || self
                .regions
                .as_slice()
                .iter()
                .any(|r| r.region_id == region_id)
        {
            return Err(MemfsError::InvalidConfig);
        }
        self.regions
            .try_push(
                RegionBudget {
                    region_id,
                    limit_bytes,
                    used_bytes: 0,
                    closed: false,
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)
    }

    pub fn region_budget(&self, region_id: u64) -> Option<RegionBudget> {
        self.regions
            .as_slice()
            .iter()
            .find(|r| r.region_id == region_id)
            .copied()
    }

    fn charge_region(&mut self, region_id: u64, bytes: usize) -> Result<(), MemfsError> {
        let Some(pos) = self
            .regions
            .as_slice()
            .iter()
            .position(|r| r.region_id == region_id)
        else {
            return Err(MemfsError::RegionNotFound);
        };
        let r = self.regions.as_slice()[pos];
        if r.closed {
            return Err(MemfsError::RegionClosed);
        }
        let next = r
            .used_bytes
            .checked_add(bytes)
            .ok_or(MemfsError::BudgetExhausted)?;
        if next > r.limit_bytes {
            return Err(MemfsError::BudgetExhausted);
        }
        if let Some(rm) = self.regions.get_mut(pos) {
            rm.used_bytes = next;
        }
        Ok(())
    }

    fn refund_region(&mut self, region_id: u64, bytes: usize) {
        if let Some(pos) = self
            .regions
            .as_slice()
            .iter()
            .position(|r| r.region_id == region_id)
            && let Some(rm) = self.regions.get_mut(pos)
        {
            rm.used_bytes = rm.used_bytes.saturating_sub(bytes);
        }
    }

    pub fn create_mount(
        &mut self,
        mount_id: u64,
        backing: MountBacking,
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        if mount_id == 0
            || self
                .mounts
                .as_slice()
                .iter()
                .any(|m| m.mount_id == mount_id)
        {
            return Err(MemfsError::InvalidConfig);
        }
        if let MountBacking::MemoryFiles { region, slots } = backing {
            if slots == 0 {
                return Err(MemfsError::InvalidConfig);
            }
            let home = self
                .region_budget(region)
                .ok_or(MemfsError::RegionNotFound)?;
            if home.closed {
                return Err(MemfsError::RegionClosed);
            }
        }
        self.mounts
            .try_push(MountEntry { mount_id, backing }, budget)
            .map_err(|_| MemfsError::OutOfMemory)
    }

    fn directory(&self, mount: u64) -> Result<(u64, usize), MemfsError> {
        let entry = self
            .mounts
            .as_slice()
            .iter()
            .find(|m| m.mount_id == mount)
            .ok_or(MemfsError::MountNotFound)?;
        let MountBacking::MemoryFiles { region, slots } = entry.backing else {
            return Err(MemfsError::InvalidConfig);
        };
        let home = self
            .region_budget(region)
            .ok_or(MemfsError::RegionNotFound)?;
        if home.closed {
            return Err(MemfsError::RegionClosed);
        }
        Ok((region, usize::from(slots)))
    }

    fn component(name: &str) -> Result<FixedName, MemfsError> {
        if matches!(name, "." | "..") || name.contains('/') {
            return Err(MemfsError::InvalidConfig);
        }
        FixedName::try_from_str(name).map_err(|_| MemfsError::InvalidConfig)
    }

    fn position(&self, mount: u64, name: FixedName) -> Option<usize> {
        self.names
            .as_slice()
            .iter()
            .position(|e| e.mount == mount && e.name == name)
    }

    /// A name is the final component after the VFS walk. Compare all its bytes.
    pub fn names(&self, mount: u64) -> impl Iterator<Item = (&str, u64)> {
        self.names
            .as_slice()
            .iter()
            .filter(move |e| e.mount == mount)
            .map(|e| (e.name.as_str(), e.file))
    }

    /// Names and inodes have separate limits. Unlinked files still take
    /// inodes until their last opening goes away.
    pub fn free_inodes(&self, mount: u64) -> Result<usize, MemfsError> {
        let (_, slots) = self.directory(mount)?;
        let live = self
            .files
            .as_slice()
            .iter()
            .filter(|f| f.mount == Some(mount));
        slots.checked_sub(live.count()).ok_or(MemfsError::NoSpace)
    }

    /// The namespace ends with its zone. Require all open descriptions
    /// back before losing even one name. Another mount can share the home.
    pub fn retire_files(&mut self, mount: u64) -> Result<(), MemfsError> {
        self.directory(mount)?;
        let mut live = self.files.as_slice().iter();
        if live.any(|f| f.mount == Some(mount) && f.open_handles != 0) {
            return Err(MemfsError::InvariantViolation("memory mount still open"));
        }
        let at = self
            .mounts
            .as_slice()
            .iter()
            .position(|m| m.mount_id == mount)
            .ok_or(MemfsError::MountNotFound)?;
        for i in (0..self.names.len()).rev() {
            if self.names.as_slice()[i].mount == mount {
                self.remove_name(i, Moment::default())?;
            }
        }
        self.mounts
            .try_swap_remove(at)
            .map_err(|_| MemfsError::MountNotFound)?;
        Ok(())
    }

    pub fn lookup_file(&self, mount: u64, name: &str) -> Result<MemoryFile, MemfsError> {
        self.directory(mount)?;
        let pos = self
            .position(mount, Self::component(name)?)
            .ok_or(MemfsError::PathNotFound)?;
        self.file_info(self.names.as_slice()[pos].file)
    }

    fn file_pos(&self, file: u64) -> Result<usize, MemfsError> {
        self.files
            .as_slice()
            .iter()
            .position(|f| f.file_id == file)
            .ok_or(MemfsError::HandleInvalid)
    }

    fn file_mut(&mut self, file: u64) -> Result<&mut MemFile, MemfsError> {
        let i = self.file_pos(file)?;
        self.files.get_mut(i).ok_or(MemfsError::HandleInvalid)
    }

    pub fn file_info(&self, file: u64) -> Result<MemoryFile, MemfsError> {
        let f = &self.files.as_slice()[self.file_pos(file)?];
        let names = self.names.as_slice().iter().filter(|e| e.file == file);
        Ok(MemoryFile {
            id: file,
            links: u16::try_from(names.count()).map_err(|_| MemfsError::NoSpace)?,
            mode: f.mode,
            size: f.data.len(),
            times: f.times,
            born: f.born,
            seals: f.seals,
        })
    }

    /// What [`Self::create_unnamed`] was told to show for the file. Nothing for any other.
    pub fn file_label(&self, file: u64) -> Result<&[u8], MemfsError> {
        Ok(self.files.as_slice()[self.file_pos(file)?].label.as_slice())
    }

    /// Whoever asks decides whether `seals` may take the place of the ones it has.
    pub fn set_file_seals(&mut self, file: u64, seals: u64) -> Result<(), MemfsError> {
        let f = self.file_mut(file)?;
        if f.seals.is_none() {
            return Err(MemfsError::InvalidConfig);
        }
        f.seals = Some(seals);
        Ok(())
    }

    pub fn set_file_mode(&mut self, file: u64, mode: u16, date: Moment) -> Result<(), MemfsError> {
        let f = self.file_mut(file)?;
        f.mode = mode;
        f.times.changed = date;
        Ok(())
    }

    pub fn set_file_times(&mut self, file: u64, times: FileTimes) -> Result<(), MemfsError> {
        self.file_mut(file)?.times = times;
        Ok(())
    }

    fn free_name(
        &mut self,
        mount: u64,
        name: &str,
        budget: &mut AllocBudget,
    ) -> Result<FixedName, MemfsError> {
        let (_, slots) = self.directory(mount)?;
        let name = Self::component(name)?;
        if self.position(mount, name).is_some() {
            return Err(MemfsError::PathExists);
        }
        if self.names(mount).count() >= slots {
            return Err(MemfsError::NoSpace);
        }
        self.names
            .try_reserve(1, budget)
            .map_err(|_| MemfsError::OutOfMemory)?;
        Ok(name)
    }

    /// Reserve the directory entry before making the inode visible. The caller
    /// owns one open description in addition to the new name.
    pub fn create_named(
        &mut self,
        mount: u64,
        name: &str,
        mode: u16,
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        let (region, _) = self.directory(mount)?;
        let name = self.free_name(mount, name, budget)?;
        if self.free_inodes(mount)? == 0 {
            return Err(MemfsError::NoSpace);
        }
        let file = self.create_anon_file(region, budget)?;
        let f = self.file_mut(file)?;
        f.mount = Some(mount);
        f.mode = mode;
        f.times = FileTimes::new(date);
        f.born = date;
        let entry = FileName { mount, name, file };
        if self.names.try_push(entry, budget).is_err() {
            self.close_mem_file(file)?;
            return Err(MemfsError::OutOfMemory);
        }
        Ok(file)
    }

    /// Count open descriptions, not the descriptor numbers referring to them.
    pub fn open_mem_file(&mut self, file: u64) -> Result<(), MemfsError> {
        let f = self.file_mut(file)?;
        f.open_handles = f.open_handles.checked_add(1).ok_or(MemfsError::NoSpace)?;
        Ok(())
    }

    pub fn link_mem_file(
        &mut self,
        mount: u64,
        file: u64,
        name: &str,
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        let f = &self.files.as_slice()[self.file_pos(file)?];
        if f.mount != Some(mount) {
            return Err(MemfsError::InvalidConfig);
        }
        if !self.names.as_slice().iter().any(|e| e.file == file) {
            return Err(MemfsError::PathNotFound);
        }
        let name = self.free_name(mount, name, budget)?;
        self.names
            .try_push(FileName { mount, name, file }, budget)
            .map_err(|_| MemfsError::OutOfMemory)?;
        self.file_mut(file)?.times.changed = date;
        Ok(())
    }

    fn remove_name(&mut self, at: usize, date: Moment) -> Result<(), MemfsError> {
        let entry = self
            .names
            .try_swap_remove(at)
            .map_err(|_| MemfsError::PathNotFound)?;
        self.file_mut(entry.file)?.times.changed = date;
        self.reclaim_file(entry.file)
    }

    pub fn unlink_mem_file(
        &mut self,
        mount: u64,
        name: &str,
        date: Moment,
    ) -> Result<(), MemfsError> {
        self.directory(mount)?;
        let pos = self
            .position(mount, Self::component(name)?)
            .ok_or(MemfsError::PathNotFound)?;
        self.remove_name(pos, date)
    }

    /// Both names are on this mount. A replacement or exchange needs no new
    /// storage, including when the directory is full.
    pub fn rename_mem_file(
        &mut self,
        mount: u64,
        from: &str,
        to: &str,
        exchange: bool,
        date: Moment,
    ) -> Result<(), MemfsError> {
        self.directory(mount)?;
        let (from, to) = (Self::component(from)?, Self::component(to)?);
        let i = self.position(mount, from).ok_or(MemfsError::PathNotFound)?;
        let old = self.names.as_slice()[i].file;
        let dest = self.position(mount, to);
        if let Some(j) = dest {
            let other = self.names.as_slice()[j].file;
            if other == old {
                return Ok(());
            }
            if exchange {
                let (a, b) = self
                    .names
                    .get_pair_mut(i, j)
                    .ok_or(MemfsError::InvalidConfig)?;
                core::mem::swap(&mut a.name, &mut b.name);
                self.file_mut(other)?.times.changed = date;
                self.file_mut(old)?.times.changed = date;
                return Ok(());
            }
        } else if exchange {
            return Err(MemfsError::PathNotFound);
        }
        self.names.get_mut(i).ok_or(MemfsError::PathNotFound)?.name = to;
        self.file_mut(old)?.times.changed = date;
        if let Some(j) = dest {
            self.remove_name(j, date)?;
        }
        Ok(())
    }

    /// Create an anonymous memory file funded by `owner_region` (`fos-9tcu`).
    pub fn create_anon_file(
        &mut self,
        owner_region: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        let Some(r) = self.region_budget(owner_region) else {
            return Err(MemfsError::RegionNotFound);
        };
        if r.closed {
            return Err(MemfsError::RegionClosed);
        }
        if self.next_id == u64::MAX {
            return Err(MemfsError::NoSpace);
        }
        let file_id = self.alloc_id();
        self.files
            .try_push(
                MemFile {
                    file_id,
                    owner_region,
                    open_handles: 1,
                    mount: None,
                    mode: 0,
                    times: FileTimes::default(),
                    born: Moment::default(),
                    seals: None,
                    label: FallibleVec::new(),
                    data: FallibleVec::new(),
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)?;
        Ok(file_id)
    }

    /// Create a file that no directory ever has, so that it goes with its last opening, of
    /// which the caller has the first. `label` is only there to be shown.
    pub fn create_unnamed(
        &mut self,
        owner_region: u64,
        label: &[u8],
        (mode, seals): (u16, u64),
        date: Moment,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        let mut shown = FallibleVec::new();
        shown
            .try_extend_from_slice(label, budget)
            .map_err(|_| MemfsError::OutOfMemory)?;
        let file = self.create_anon_file(owner_region, budget)?;
        let f = self.file_mut(file)?;
        f.mode = mode;
        f.times = FileTimes::new(date);
        f.born = date;
        f.seals = Some(seals);
        f.label = shown;
        Ok(file)
    }

    /// Grow by the difference. A quota refusal precedes allocation and an
    /// allocator refusal gives the charge back before the caller sees it.
    pub fn truncate_mem_file(
        &mut self,
        file: u64,
        size: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        let f = self.file_mut(file)?;
        let (owner, was) = (f.owner_region, f.data.len());
        if size == was {
            return Ok(());
        }
        if size < was {
            // A short file must not keep a large buffer after the home has
            // been refunded. Truncating to zero needs no allocation.
            let smaller = &f.data.as_slice()[..size];
            let mut body = FallibleVec::try_with_capacity(size, budget)
                .map_err(|_| MemfsError::OutOfMemory)?;
            body.try_extend_from_slice(smaller, budget)
                .map_err(|_| MemfsError::OutOfMemory)?;
            f.data = body;
            self.refund_region(owner, was - size);
            return Ok(());
        }
        let extra = size - was;
        self.charge_region(owner, extra)?;
        let body = &mut self.file_mut(file)?.data;
        if body.try_extend_zeroed(extra, budget).is_err() {
            self.refund_region(owner, extra);
            return Err(MemfsError::OutOfMemory);
        }
        Ok(())
    }

    pub fn write_mem_file_at(
        &mut self,
        file: u64,
        offset: usize,
        bytes: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        let was = self.read_mem_file(file)?.len();
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(bytes.len())
            .ok_or(MemfsError::BudgetExhausted)?;
        if end > was {
            self.truncate_mem_file(file, end, budget)?;
        }
        let body = &mut self.file_mut(file)?.data;
        for (i, &byte) in (offset..end).zip(bytes) {
            *body.get_mut(i).ok_or(MemfsError::InvariantViolation(
                "short memory file after funded growth",
            ))? = byte;
        }
        Ok(())
    }

    /// Append bytes to a memory file, strictly enforcing the owning region's byte limit (`fos-9tcu`).
    pub fn write_mem_file(
        &mut self,
        file_id: u64,
        bytes: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<usize, MemfsError> {
        let offset = self.read_mem_file(file_id)?.len();
        self.write_mem_file_at(file_id, offset, bytes, budget)?;
        Ok(self.read_mem_file(file_id)?.len())
    }

    pub fn read_mem_file(&self, file_id: u64) -> Result<&[u8], MemfsError> {
        let Some(f) = self
            .files
            .as_slice()
            .iter()
            .find(|f| f.file_id == file_id && f.open_handles > 0)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        Ok(f.data.as_slice())
    }

    /// Close an open handle to a memory file; when final handle closes (and unlinked), reclaims
    /// ALL charged bytes back to the owning `RegionBudget` (`fos-9tcu`).
    pub fn close_mem_file(&mut self, file_id: u64) -> Result<(), MemfsError> {
        let f = self.file_mut(file_id)?;
        f.open_handles = f
            .open_handles
            .checked_sub(1)
            .ok_or(MemfsError::HandleInvalid)?;
        self.reclaim_file(file_id)
    }

    fn reclaim_file(&mut self, file: u64) -> Result<(), MemfsError> {
        let i = self.file_pos(file)?;
        if self.files.as_slice()[i].open_handles == 0
            && !self.names.as_slice().iter().any(|e| e.file == file)
        {
            let removed = self
                .files
                .try_swap_remove(i)
                .map_err(|_| MemfsError::HandleInvalid)?;
            self.refund_region(removed.owner_region, removed.data.len());
        }
        Ok(())
    }

    /// Create a kernel ring-buffer pipe charged to `owner_region` (`§18.8`, `§14.3`, `fos-9tcu`).
    pub fn create_pipe(
        &mut self,
        owner_region: u64,
        capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        if capacity == 0 {
            return Err(MemfsError::InvalidConfig);
        }
        self.charge_region(owner_region, capacity)?;
        let mut buf = match FallibleVec::try_with_capacity(capacity, budget) {
            Ok(v) => v,
            Err(_) => {
                self.refund_region(owner_region, capacity);
                return Err(MemfsError::OutOfMemory);
            }
        };
        for _ in 0..capacity {
            if buf.try_push(0u8, budget).is_err() {
                self.refund_region(owner_region, capacity);
                return Err(MemfsError::OutOfMemory);
            }
        }
        let pipe_id = self.alloc_id();
        if self
            .pipes
            .try_push(
                PipeObject {
                    pipe_id,
                    owner_region,
                    capacity,
                    readers: 1,
                    writers: 1,
                    buf,
                    read_pos: 0,
                    len: 0,
                },
                budget,
            )
            .is_err()
        {
            self.refund_region(owner_region, capacity);
            return Err(MemfsError::OutOfMemory);
        }
        Ok(pipe_id)
    }

    /// Write bytes into a pipe up to its charged ring capacity (refuses unfunded growth!).
    pub fn pipe_write(&mut self, pipe_id: u64, bytes: &[u8]) -> Result<usize, MemfsError> {
        let Some(ppos) = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let pm = self.pipes.get_mut(ppos).ok_or(MemfsError::HandleInvalid)?;
        if pm.writers == 0 {
            return Err(MemfsError::HandleInvalid);
        }
        if pm.readers == 0 {
            return Err(MemfsError::BrokenPipe);
        }
        let free = pm.capacity.saturating_sub(pm.len);
        if bytes.len() > free {
            return Err(MemfsError::PipeFull);
        }
        for &b in bytes {
            let wpos = (pm.read_pos + pm.len) % pm.capacity;
            if let Some(slot) = pm.buf.get_mut(wpos) {
                *slot = b;
            }
            pm.len += 1;
        }
        Ok(bytes.len())
    }

    /// Read buffered bytes from a pipe (survives producer close until drained, then yields 0 EOF!).
    pub fn pipe_read(&mut self, pipe_id: u64, out: &mut [u8]) -> Result<usize, MemfsError> {
        let Some(ppos) = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let pm = self.pipes.get_mut(ppos).ok_or(MemfsError::HandleInvalid)?;
        if pm.readers == 0 {
            return Err(MemfsError::HandleInvalid);
        }
        let n = out.len().min(pm.len);
        for slot in out.iter_mut().take(n) {
            *slot = pm.buf.as_slice()[pm.read_pos];
            pm.read_pos = (pm.read_pos + 1) % pm.capacity;
            pm.len -= 1;
        }
        Ok(n)
    }

    pub fn close_pipe_writer(&mut self, pipe_id: u64) -> Result<(), MemfsError> {
        let Some(ppos) = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let (reclaim, owner_region, capacity) = {
            let pm = self.pipes.get_mut(ppos).ok_or(MemfsError::HandleInvalid)?;
            if pm.writers == 0 {
                return Err(MemfsError::HandleInvalid);
            }
            pm.writers -= 1;
            (
                pm.readers == 0 && pm.writers == 0,
                pm.owner_region,
                pm.capacity,
            )
        };
        if reclaim {
            let _removed = self
                .pipes
                .try_swap_remove(ppos)
                .expect("pipes index returned by lookup is in bounds");
            self.refund_region(owner_region, capacity);
        }
        Ok(())
    }

    pub fn close_pipe_reader(&mut self, pipe_id: u64) -> Result<(), MemfsError> {
        let Some(ppos) = self
            .pipes
            .as_slice()
            .iter()
            .position(|p| p.pipe_id == pipe_id)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let (reclaim, owner_region, capacity) = {
            let pm = self.pipes.get_mut(ppos).ok_or(MemfsError::HandleInvalid)?;
            if pm.readers == 0 {
                return Err(MemfsError::HandleInvalid);
            }
            pm.readers -= 1;
            (
                pm.readers == 0 && pm.writers == 0,
                pm.owner_region,
                pm.capacity,
            )
        };
        if reclaim {
            let _removed = self
                .pipes
                .try_swap_remove(ppos)
                .expect("pipes index returned by lookup is in bounds");
            self.refund_region(owner_region, capacity);
        }
        Ok(())
    }

    /// Close a region after all owned objects have been released, verifying exact zero charge.
    pub fn close_region(&mut self, region_id: u64) -> Result<(), MemfsError> {
        let Some(pos) = self
            .regions
            .as_slice()
            .iter()
            .position(|r| r.region_id == region_id)
        else {
            return Err(MemfsError::RegionNotFound);
        };
        let has_live_objects = self
            .files
            .as_slice()
            .iter()
            .any(|f| f.owner_region == region_id)
            || self
                .pipes
                .as_slice()
                .iter()
                .any(|p| p.owner_region == region_id);
        if self.regions.as_slice()[pos].used_bytes != 0 || has_live_objects {
            return Err(MemfsError::InvariantViolation(
                "region closed with non-zero unreconciled byte charge or live objects",
            ));
        }
        if let Some(rm) = self.regions.get_mut(pos) {
            rm.closed = true;
        }
        Ok(())
    }

    /// Register a capability-backed Nucleus pseudo-device target (`fos-jxpz`).
    pub fn register_pseudo_target(
        &mut self,
        kind: PseudoDeviceKind,
        seed: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        let target_id = self.alloc_id();
        self.targets
            .try_push(
                PseudoTarget {
                    target_id,
                    kind,
                    refcount: 0,
                    alive: true,
                    prng_state: if seed == 0 {
                        0xA5A5_5A5A_1234_5678
                    } else {
                        seed
                    },
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)?;
        Ok(target_id)
    }

    pub fn target(&self, target_id: u64) -> Option<PseudoTarget> {
        self.targets
            .as_slice()
            .iter()
            .find(|t| t.target_id == target_id)
            .copied()
    }

    /// `fos-jxpz`: Create a device node on `mount_id`.
    /// UNCONDITIONALLY REFUSES persistent mounts (`DeviceNodeDeniedOnPersistentMount`)!
    /// On an authorized `MemoryDev` mount, binds the directory entry to `target_id` and increments
    /// `target.refcount`.
    pub fn mknod_device(
        &mut self,
        mount_id: u64,
        name_hash: u64,
        target_id: u64,
        authorized_cap: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), MemfsError> {
        let Some(m) = self
            .mounts
            .as_slice()
            .iter()
            .find(|m| m.mount_id == mount_id)
            .copied()
        else {
            return Err(MemfsError::MountNotFound);
        };
        if m.backing == MountBacking::Persistent {
            return Err(MemfsError::DeviceNodeDeniedOnPersistentMount);
        }
        if m.backing != MountBacking::MemoryDev || !authorized_cap {
            return Err(MemfsError::UnauthorizedDeviceTarget);
        }
        if self
            .dev_nodes
            .as_slice()
            .iter()
            .any(|n| n.mount_id == mount_id && n.name_hash == name_hash)
        {
            return Err(MemfsError::PathExists);
        }
        let Some(tpos) = self
            .targets
            .as_slice()
            .iter()
            .position(|t| t.target_id == target_id && t.alive)
        else {
            return Err(MemfsError::TargetNotFound);
        };
        self.dev_nodes
            .try_push(
                DevNodeEntry {
                    mount_id,
                    name_hash,
                    target_id,
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)?;
        if let Some(tm) = self.targets.get_mut(tpos) {
            tm.refcount += 1;
        }
        Ok(())
    }

    /// `fos-jxpz`: Open a device node by `(mount_id, name_hash)`.
    /// Unconditionally refuses persistent mounts even for a spoofed on-disk node!
    pub fn open_device_node(
        &mut self,
        mount_id: u64,
        name_hash: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, MemfsError> {
        let Some(m) = self
            .mounts
            .as_slice()
            .iter()
            .find(|m| m.mount_id == mount_id)
            .copied()
        else {
            return Err(MemfsError::MountNotFound);
        };
        if m.backing == MountBacking::Persistent {
            return Err(MemfsError::DeviceNodeDeniedOnPersistentMount);
        }
        if m.backing != MountBacking::MemoryDev {
            return Err(MemfsError::UnauthorizedDeviceTarget);
        }
        let Some(node) = self
            .dev_nodes
            .as_slice()
            .iter()
            .find(|n| n.mount_id == mount_id && n.name_hash == name_hash)
            .copied()
        else {
            return Err(MemfsError::PathNotFound);
        };
        let Some(tpos) = self
            .targets
            .as_slice()
            .iter()
            .position(|t| t.target_id == node.target_id && t.alive)
        else {
            return Err(MemfsError::TargetNotFound);
        };
        let handle_id = self.alloc_id();
        self.dev_handles
            .try_push(
                DevHandle {
                    handle_id,
                    target_id: node.target_id,
                    open: true,
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)?;
        if let Some(tm) = self.targets.get_mut(tpos) {
            tm.refcount += 1;
        }
        Ok(handle_id)
    }

    /// Unlink a memory device node from its mount; keeps target alive if any open handle remains!
    pub fn unlink_device_node(&mut self, mount_id: u64, name_hash: u64) -> Result<(), MemfsError> {
        let Some(pos) = self
            .dev_nodes
            .as_slice()
            .iter()
            .position(|n| n.mount_id == mount_id && n.name_hash == name_hash)
        else {
            return Err(MemfsError::PathNotFound);
        };
        let target_id = self.dev_nodes.as_slice()[pos].target_id;
        let _removed = self
            .dev_nodes
            .try_swap_remove(pos)
            .expect("dev_nodes index returned by position() is in bounds");
        self.decrement_target_ref(target_id);
        Ok(())
    }

    pub fn close_device_handle(&mut self, handle_id: u64) -> Result<(), MemfsError> {
        let Some(pos) = self
            .dev_handles
            .as_slice()
            .iter()
            .position(|h| h.handle_id == handle_id && h.open)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let target_id = self.dev_handles.as_slice()[pos].target_id;
        let _removed = self
            .dev_handles
            .try_swap_remove(pos)
            .expect("dev_handles index returned by position() is in bounds");
        self.decrement_target_ref(target_id);
        Ok(())
    }

    fn decrement_target_ref(&mut self, target_id: u64) {
        if let Some(tpos) = self
            .targets
            .as_slice()
            .iter()
            .position(|t| t.target_id == target_id)
            && let Some(tm) = self.targets.get_mut(tpos)
        {
            tm.refcount = tm.refcount.saturating_sub(1);
            if tm.refcount == 0 {
                tm.alive = false;
            }
        }
    }

    pub fn device_read(&mut self, handle_id: u64, out: &mut [u8]) -> Result<usize, MemfsError> {
        let Some(h) = self
            .dev_handles
            .as_slice()
            .iter()
            .find(|h| h.handle_id == handle_id && h.open)
            .copied()
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let Some(tpos) = self
            .targets
            .as_slice()
            .iter()
            .position(|t| t.target_id == h.target_id && t.alive)
        else {
            return Err(MemfsError::TargetNotFound);
        };
        let tm = self
            .targets
            .get_mut(tpos)
            .ok_or(MemfsError::TargetNotFound)?;
        match tm.kind {
            PseudoDeviceKind::Null => Ok(0),
            PseudoDeviceKind::Zero | PseudoDeviceKind::Full => {
                for b in out.iter_mut() {
                    *b = 0;
                }
                Ok(out.len())
            }
            PseudoDeviceKind::Random => {
                for b in out.iter_mut() {
                    // Deterministic xorshift64* for lab replayability.
                    let mut x = tm.prng_state;
                    x ^= x >> 12;
                    x ^= x << 25;
                    x ^= x >> 27;
                    tm.prng_state = x;
                    *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
                }
                Ok(out.len())
            }
            PseudoDeviceKind::ControllingTty => Ok(0),
        }
    }

    pub fn device_write(&self, handle_id: u64, bytes: &[u8]) -> Result<usize, MemfsError> {
        let Some(h) = self
            .dev_handles
            .as_slice()
            .iter()
            .find(|h| h.handle_id == handle_id && h.open)
            .copied()
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let Some(t) = self.target(h.target_id).filter(|t| t.alive) else {
            return Err(MemfsError::TargetNotFound);
        };
        match t.kind {
            PseudoDeviceKind::Null
            | PseudoDeviceKind::Zero
            | PseudoDeviceKind::Random
            | PseudoDeviceKind::ControllingTty => Ok(bytes.len()),
            PseudoDeviceKind::Full => Err(MemfsError::NoSpace),
        }
    }

    /// Independent `STO.06` invariant oracle:
    /// - Exact byte-charge conservation across every region (`files + pipes == used_bytes <= limit`).
    /// - Zero device nodes on any persistent mount.
    /// - Exact target refcounts matching live mount entries + open handles; zero open handles to
    ///   dead targets!
    pub fn verify_invariants(&self) -> Result<(), MemfsError> {
        for (i, entry) in self.names.as_slice().iter().enumerate() {
            let (home, _) = self.directory(entry.mount)?;
            let f = &self.files.as_slice()[self.file_pos(entry.file)?];
            if f.owner_region != home || f.mount != Some(entry.mount) {
                return Err(MemfsError::InvariantViolation("foreign memory file"));
            }
            if self.position(entry.mount, entry.name) != Some(i) {
                return Err(MemfsError::InvariantViolation("duplicate memory file name"));
            }
        }
        for f in self.files.as_slice() {
            if f.data.capacity() != f.data.len() {
                return Err(MemfsError::InvariantViolation(
                    "unfunded memory file capacity",
                ));
            }
            if f.open_handles == 0 && !self.names.as_slice().iter().any(|e| e.file == f.file_id) {
                return Err(MemfsError::InvariantViolation("unreferenced memory file"));
            }
        }
        for r in self.regions.as_slice() {
            if r.used_bytes > r.limit_bytes {
                return Err(MemfsError::InvariantViolation(
                    "region used_bytes exceeded limit_bytes",
                ));
            }
            let file_bytes: usize = self
                .files
                .as_slice()
                .iter()
                .filter(|f| f.owner_region == r.region_id)
                .map(|f| f.data.len())
                .sum();
            let pipe_bytes: usize = self
                .pipes
                .as_slice()
                .iter()
                .filter(|p| p.owner_region == r.region_id)
                .map(|p| p.capacity)
                .sum();
            if file_bytes + pipe_bytes != r.used_bytes {
                return Err(MemfsError::InvariantViolation(
                    "region byte charge diverged from live memory files + pipes",
                ));
            }
            if r.closed && r.used_bytes != 0 {
                return Err(MemfsError::InvariantViolation(
                    "closed region retained live memory charge",
                ));
            }
        }
        // Zero device nodes on persistent mounts!
        for n in self.dev_nodes.as_slice() {
            let Some(m) = self
                .mounts
                .as_slice()
                .iter()
                .find(|m| m.mount_id == n.mount_id)
            else {
                return Err(MemfsError::InvariantViolation("dev node on unknown mount"));
            };
            if m.backing != MountBacking::MemoryDev {
                return Err(MemfsError::InvariantViolation(
                    "device node outside memory devfs",
                ));
            }
        }
        // Exact target refcount bijection!
        for t in self.targets.as_slice() {
            let entry_refs = self
                .dev_nodes
                .as_slice()
                .iter()
                .filter(|n| n.target_id == t.target_id)
                .count() as u32;
            let handle_refs = self
                .dev_handles
                .as_slice()
                .iter()
                .filter(|h| h.open && h.target_id == t.target_id)
                .count() as u32;
            if entry_refs + handle_refs != t.refcount {
                return Err(MemfsError::InvariantViolation(
                    "pseudo-device target refcount diverged from live nodes + open handles",
                ));
            }
            if handle_refs > 0 && !t.alive {
                return Err(MemfsError::InvariantViolation(
                    "open handle points to dead pseudo-device target",
                ));
            }
        }
        Ok(())
    }
}

impl Default for MemfsRuntime {
    fn default() -> Self {
        Self::new()
    }
}
