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

struct MemFile {
    file_id: u64,
    owner_region: u64,
    open_handles: u32,
    linked_mount: Option<(u64, u64)>, // (mount_id, name_hash)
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
        self.mounts
            .try_push(MountEntry { mount_id, backing }, budget)
            .map_err(|_| MemfsError::OutOfMemory)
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
        let file_id = self.alloc_id();
        self.files
            .try_push(
                MemFile {
                    file_id,
                    owner_region,
                    open_handles: 1,
                    linked_mount: None,
                    data: FallibleVec::new(),
                },
                budget,
            )
            .map_err(|_| MemfsError::OutOfMemory)?;
        Ok(file_id)
    }

    /// Append bytes to a memory file, strictly enforcing the owning region's byte limit (`fos-9tcu`).
    pub fn write_mem_file(
        &mut self,
        file_id: u64,
        bytes: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<usize, MemfsError> {
        let Some(fpos) = self
            .files
            .as_slice()
            .iter()
            .position(|f| f.file_id == file_id && f.open_handles > 0)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let owner_region = self.files.as_slice()[fpos].owner_region;
        // Charge BEFORE mutating file storage; refund cleanly on allocator OOM!
        self.charge_region(owner_region, bytes.len())?;
        if let Some(fm) = self.files.get_mut(fpos) {
            if fm.data.try_extend_from_slice(bytes, budget).is_err() {
                self.refund_region(owner_region, bytes.len());
                return Err(MemfsError::OutOfMemory);
            }
            return Ok(fm.data.len());
        }
        self.refund_region(owner_region, bytes.len());
        Err(MemfsError::HandleInvalid)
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
        let Some(fpos) = self
            .files
            .as_slice()
            .iter()
            .position(|f| f.file_id == file_id && f.open_handles > 0)
        else {
            return Err(MemfsError::HandleInvalid);
        };
        let (reclaim, owner_region, charged) = {
            let fm = self.files.get_mut(fpos).ok_or(MemfsError::HandleInvalid)?;
            fm.open_handles -= 1;
            let should_reclaim = fm.open_handles == 0 && fm.linked_mount.is_none();
            (should_reclaim, fm.owner_region, fm.data.len())
        };
        if reclaim {
            let _removed = self
                .files
                .try_swap_remove(fpos)
                .expect("files index returned by lookup is in bounds");
            self.refund_region(owner_region, charged);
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
                    prng_state: if seed == 0 { 0xA5A5_5A5A_1234_5678 } else { seed },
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
        if !authorized_cap {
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
    pub fn unlink_device_node(
        &mut self,
        mount_id: u64,
        name_hash: u64,
    ) -> Result<(), MemfsError> {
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
        let tm = self.targets.get_mut(tpos).ok_or(MemfsError::TargetNotFound)?;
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
            if m.backing == MountBacking::Persistent {
                return Err(MemfsError::InvariantViolation(
                    "device node existed on persistent mount",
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
