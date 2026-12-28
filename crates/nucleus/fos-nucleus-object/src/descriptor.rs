//! `NUC.01 G2` (`fos-37ycc`): Linux descriptor aliases (`dup`/`dup2`, `fork`/`exec` `FD_CLOEXEC`,
//! and `AF_UNIX` `SCM_RIGHTS`) layered strictly over `ObjectManager` without weakening any
//! Nucleus invariant (Doctrine C12, `FOS-INV-02`, `FOS-INV-03`, `DEC-52`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, and fallible-allocation-only.

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{CollectionError, FallibleVec};

use crate::{
    ConsumerId, ConsumerKind, ConsumerSpec, DeriveOptions, HandleValue, ObjectError, ObjectManager,
    RegionAccounting, RegionId, RegionPhase, RevokeOutcome, Rights, TableId, TransferSpec,
};

/// POSIX-style per-process integer file descriptor.
pub type Fd = u32;

/// Identifier of a process descriptor table managed by `DescriptorAliasManager`.
pub type DescProcessId = usize;

/// Identifier of an Open File Description (OFD) backed by one live Nucleus handle.
pub type OfdId = usize;

/// Identifier of a bounded `AF_UNIX` `SCM_RIGHTS` ancillary flight channel.
pub type ScmChannelId = usize;

/// Typed fail-closed errors returned by the descriptor alias layer (Doctrine C8, C12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// Descriptor number is closed, out of bounds, or exceeds `max_fds` (`EBADF`).
    BadFd,
    /// Unknown descriptor process identifier.
    NoProcess,
    /// Unknown `SCM_RIGHTS` channel identifier.
    NoChannel,
    /// Process descriptor table has no free slot below `max_fds` (`EMFILE`).
    FdTableFull,
    /// `SCM_RIGHTS` flight queue is at capacity (`EAGAIN`).
    ChannelFull,
    /// `SCM_RIGHTS` flight queue has no queued descriptor (`EAGAIN`).
    ChannelEmpty,
    /// `SCM_RIGHTS` channel has already been closed (`EPIPE`).
    ChannelClosed,
    /// Underlying Nucleus capability error (`StaleHandle`, `Revoked`, `RightsDenied`, etc.).
    Object(ObjectError),
}

impl From<ObjectError> for DescriptorError {
    fn from(err: ObjectError) -> Self {
        Self::Object(err)
    }
}

impl From<CollectionError> for DescriptorError {
    fn from(err: CollectionError) -> Self {
        Self::Object(err.into())
    }
}

/// Live binding stored inside one per-process file-descriptor slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FdBinding {
    ofd_id: OfdId,
    cloexec: bool,
}

/// One slot in a process's descriptor table, retaining a monotonic slot generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FdSlot {
    generation: u64,
    binding: Option<FdBinding>,
}

/// Open File Description sharing one Nucleus handle across intra-process `dup`/`dup2` aliases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenFileDescription {
    owner_process: DescProcessId,
    table_id: TableId,
    handle: HandleValue,
    refcount: usize,
}

/// Per-process Linux descriptor table bound to one Nucleus `TableId` and `RegionId`.
struct DescriptorProcess {
    process_id: u64,
    table_id: TableId,
    region_id: RegionId,
    max_fds: usize,
    slots: FallibleVec<FdSlot>,
}

impl DescriptorProcess {
    fn lowest_free_fd(&self) -> Option<usize> {
        for (idx, slot) in self.slots.as_slice().iter().enumerate() {
            if slot.binding.is_none() {
                return Some(idx);
            }
        }
        if self.slots.len() < self.max_fds {
            Some(self.slots.len())
        } else {
            None
        }
    }

    fn ensure_slot(&mut self, idx: usize, budget: &mut AllocBudget) -> Result<(), DescriptorError> {
        if idx >= self.max_fds {
            return Err(DescriptorError::BadFd);
        }
        let needed = (idx + 1).saturating_sub(self.slots.len());
        if needed > 0 {
            self.slots
                .try_reserve(needed, budget)
                .map_err(DescriptorError::from)?;
        }
        while self.slots.len() <= idx {
            self.slots
                .try_push(
                    FdSlot {
                        generation: 0,
                        binding: None,
                    },
                    budget,
                )
                .map_err(DescriptorError::from)?;
        }
        Ok(())
    }
}

/// One queued `AF_UNIX` `SCM_RIGHTS` in-flight descriptor and its final delivery attenuation mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScmFlightEntry {
    handle: HandleValue,
    delivery_mask: Option<Rights>,
}

/// Bounded FIFO `AF_UNIX` `SCM_RIGHTS` ancillary flight queue backed by a real Nucleus `HandleTable`.
struct ScmChannel {
    flight_table: TableId,
    flight_region: RegionId,
    capacity: usize,
    closed: bool,
    head: usize,
    len: usize,
    ring: FallibleVec<Option<ScmFlightEntry>>,
}

impl ScmChannel {
    fn peek_front(&self) -> Option<ScmFlightEntry> {
        if self.len == 0 {
            return None;
        }
        self.ring.get(self.head).copied().flatten()
    }

    fn push_back(&mut self, entry: ScmFlightEntry) -> Result<(), DescriptorError> {
        if self.len >= self.capacity {
            return Err(DescriptorError::ChannelFull);
        }
        let tail = (self.head + self.len) % self.capacity;
        let slot = self.ring.get_mut(tail).ok_or(DescriptorError::NoChannel)?;
        *slot = Some(entry);
        self.len += 1;
        Ok(())
    }

    fn pop_front(&mut self) -> Option<ScmFlightEntry> {
        if self.len == 0 {
            return None;
        }
        let slot = self.ring.get_mut(self.head)?;
        let entry = slot.take();
        self.head = (self.head + 1) % self.capacity;
        self.len -= 1;
        entry
    }
}

/// Manager for Linux descriptor aliases (`dup`/`dup2`, `fork`/`exec`, `SCM_RIGHTS`)
/// strictly backed by `ObjectManager` handles and `RegionAccounting`.
pub struct DescriptorAliasManager {
    processes: FallibleVec<DescriptorProcess>,
    ofds: FallibleVec<OpenFileDescription>,
    channels: FallibleVec<ScmChannel>,
}

impl Default for DescriptorAliasManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DescriptorAliasManager {
    pub const fn new() -> Self {
        Self {
            processes: FallibleVec::new(),
            ofds: FallibleVec::new(),
            channels: FallibleVec::new(),
        }
    }

    /// Create a process descriptor table bound to Nucleus `table_id` and `region_id`.
    pub fn create_process(
        &mut self,
        mgr: &ObjectManager,
        process_id: u64,
        table_id: TableId,
        region_id: RegionId,
        max_fds: usize,
        budget: &mut AllocBudget,
    ) -> Result<DescProcessId, DescriptorError> {
        let _ = mgr.table(table_id)?;
        if max_fds > (u32::MAX as usize).saturating_add(1) {
            return Err(DescriptorError::FdTableFull);
        }
        let proc_id = self.processes.len();
        self.processes.try_push(
            DescriptorProcess {
                process_id,
                table_id,
                region_id,
                max_fds,
                slots: FallibleVec::new(),
            },
            budget,
        )?;
        Ok(proc_id)
    }

    /// Wrap an existing Nucleus `handle` in `proc`'s handle table as the lowest free Linux `Fd`.
    pub fn install_handle(
        &mut self,
        mgr: &ObjectManager,
        proc_id: DescProcessId,
        handle: HandleValue,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<Fd, DescriptorError> {
        let (table_id, fd_idx) = {
            let p = self
                .processes
                .get(proc_id)
                .ok_or(DescriptorError::NoProcess)?;
            let idx = p.lowest_free_fd().ok_or(DescriptorError::FdTableFull)?;
            (p.table_id, idx)
        };
        // Ensure handle is actually live in this process's handle table (fails closed on StaleHandle).
        let _ = mgr.table(table_id)?.lookup_raw(handle)?;
        // Reject wrapping the same live Nucleus handle in two distinct OFDs OR aliasing a
        // handle currently in flight in an SCM_RIGHTS channel sharing `table_id`; otherwise
        // closing one would release the handle out from under the other.
        if self
            .ofds
            .as_slice()
            .iter()
            .any(|o| o.refcount > 0 && o.table_id == table_id && o.handle == handle)
            || self.channels.as_slice().iter().any(|ch| {
                !ch.closed
                    && ch.flight_table == table_id
                    && (0..ch.len).any(|off| {
                        ch.ring
                            .get((ch.head + off) % ch.capacity)
                            .and_then(|slot| *slot)
                            .is_some_and(|entry| entry.handle == handle)
                    })
            })
        {
            return Err(DescriptorError::Object(ObjectError::Busy));
        }

        let ofd_id = self.ofds.len();
        self.ofds.try_push(
            OpenFileDescription {
                owner_process: proc_id,
                table_id,
                handle,
                refcount: 1,
            },
            budget,
        )?;
        if let Err(err) = self
            .processes
            .get_mut(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .ensure_slot(fd_idx, budget)
        {
            let _ = self.ofds.pop();
            return Err(err);
        }
        let slot = self
            .processes
            .get_mut(proc_id)
            .expect("process checked")
            .slots
            .get_mut(fd_idx)
            .expect("slot ensured");
        slot.generation = slot.generation.saturating_add(1);
        slot.binding = Some(FdBinding { ofd_id, cloexec });
        Ok(fd_idx as Fd)
    }

    /// Resolve a live `fd` to `(table_id, handle, ofd_id, cloexec)`.
    fn resolve_fd(
        &self,
        proc_id: DescProcessId,
        fd: Fd,
    ) -> Result<(TableId, HandleValue, OfdId, bool), DescriptorError> {
        let proc = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?;
        let slot = proc.slots.get(fd as usize).ok_or(DescriptorError::BadFd)?;
        let binding = slot.binding.ok_or(DescriptorError::BadFd)?;
        let ofd = self
            .ofds
            .get(binding.ofd_id)
            .ok_or(DescriptorError::BadFd)?;
        if ofd.refcount == 0 || ofd.owner_process != proc_id {
            return Err(DescriptorError::BadFd);
        }
        Ok((ofd.table_id, ofd.handle, binding.ofd_id, binding.cloexec))
    }

    pub fn raw_handle(
        &self,
        proc_id: DescProcessId,
        fd: Fd,
    ) -> Result<HandleValue, DescriptorError> {
        let (_, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        Ok(handle)
    }

    pub fn ofd_id(&self, proc_id: DescProcessId, fd: Fd) -> Result<OfdId, DescriptorError> {
        let (_, _, ofd_id, _) = self.resolve_fd(proc_id, fd)?;
        Ok(ofd_id)
    }

    pub fn ofd_refcount(&self, ofd_id: OfdId) -> Option<usize> {
        self.ofds.get(ofd_id).map(|o| o.refcount)
    }

    pub fn get_cloexec(&self, proc_id: DescProcessId, fd: Fd) -> Result<bool, DescriptorError> {
        let (_, _, _, cloexec) = self.resolve_fd(proc_id, fd)?;
        Ok(cloexec)
    }

    pub fn set_cloexec(
        &mut self,
        proc_id: DescProcessId,
        fd: Fd,
        cloexec: bool,
    ) -> Result<(), DescriptorError> {
        let proc = self
            .processes
            .get_mut(proc_id)
            .ok_or(DescriptorError::NoProcess)?;
        let slot = proc
            .slots
            .get_mut(fd as usize)
            .ok_or(DescriptorError::BadFd)?;
        let binding = slot.binding.as_mut().ok_or(DescriptorError::BadFd)?;
        binding.cloexec = cloexec;
        Ok(())
    }

    pub fn fd_generation(&self, proc_id: DescProcessId, fd: Fd) -> Option<u64> {
        self.processes
            .get(proc_id)?
            .slots
            .get(fd as usize)
            .map(|s| s.generation)
    }

    pub fn open_fd_count(&self, proc_id: DescProcessId) -> Result<usize, DescriptorError> {
        let proc = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?;
        Ok(proc
            .slots
            .as_slice()
            .iter()
            .filter(|s| s.binding.is_some())
            .count())
    }

    pub fn process_id(&self, proc_id: DescProcessId) -> Result<u64, DescriptorError> {
        self.processes
            .get(proc_id)
            .map(|p| p.process_id)
            .ok_or(DescriptorError::NoProcess)
    }

    /// Intra-process `dup` / `fcntl(F_DUPFD_CLOEXEC)` creating a second fd sharing the same OFD.
    /// Enforces pre-state Nucleus authorization (`DUPLICATE`, live object/cell/region).
    pub fn dup<A: RegionAccounting>(
        &mut self,
        mgr: &ObjectManager,
        accounting: &A,
        proc_id: DescProcessId,
        oldfd: Fd,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<Fd, DescriptorError> {
        let (table_id, handle, ofd_id, _) = self.resolve_fd(proc_id, oldfd)?;
        let (entry, obj) = mgr.authorize(accounting, table_id, handle, None, Rights::DUPLICATE)?;
        if !obj.kind.allows_duplicate() || entry.flags.one_shot || entry.flags.nondelegable {
            return Err(DescriptorError::Object(ObjectError::RightsDenied));
        }
        let next_ref = self
            .ofds
            .get(ofd_id)
            .ok_or(DescriptorError::BadFd)?
            .refcount
            .checked_add(1)
            .ok_or(DescriptorError::Object(ObjectError::OutOfMemory))?;

        let new_idx = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .lowest_free_fd()
            .ok_or(DescriptorError::FdTableFull)?;
        self.processes
            .get_mut(proc_id)
            .expect("process checked")
            .ensure_slot(new_idx, budget)?;

        self.ofds.get_mut(ofd_id).expect("ofd checked").refcount = next_ref;
        let slot = self
            .processes
            .get_mut(proc_id)
            .expect("process checked")
            .slots
            .get_mut(new_idx)
            .expect("slot ensured");
        slot.generation = slot.generation.saturating_add(1);
        slot.binding = Some(FdBinding { ofd_id, cloexec });
        Ok(new_idx as Fd)
    }

    /// Intra-process `dup2` / `dup3` targeting an explicit `newfd`.
    /// Validates `oldfd` and grows slots BEFORE mutating any existing occupant at `newfd`.
    #[allow(clippy::too_many_arguments)]
    pub fn dup2<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        oldfd: Fd,
        newfd: Fd,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<Fd, DescriptorError> {
        let (table_id, handle, src_ofd_id, _) = self.resolve_fd(proc_id, oldfd)?;
        let (entry, obj) = mgr.authorize(accounting, table_id, handle, None, Rights::DUPLICATE)?;
        if !obj.kind.allows_duplicate() || entry.flags.one_shot || entry.flags.nondelegable {
            return Err(DescriptorError::Object(ObjectError::RightsDenied));
        }
        let max_fds = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .max_fds;
        if (newfd as usize) >= max_fds {
            return Err(DescriptorError::BadFd);
        }
        if oldfd == newfd {
            return Ok(newfd);
        }

        // Pre-grow slot vector and check refcount overflow before mutating existing `newfd`.
        let next_src_ref = self
            .ofds
            .get(src_ofd_id)
            .ok_or(DescriptorError::BadFd)?
            .refcount
            .checked_add(1)
            .ok_or(DescriptorError::Object(ObjectError::OutOfMemory))?;
        self.processes
            .get_mut(proc_id)
            .expect("process checked")
            .ensure_slot(newfd as usize, budget)?;

        let existing = self
            .processes
            .get(proc_id)
            .expect("process checked")
            .slots
            .get(newfd as usize)
            .and_then(|s| s.binding);

        if let Some(old_binding) = existing {
            if old_binding.ofd_id == src_ofd_id {
                let slot = self
                    .processes
                    .get_mut(proc_id)
                    .expect("process checked")
                    .slots
                    .get_mut(newfd as usize)
                    .expect("slot ensured");
                slot.generation = slot.generation.saturating_add(1);
                slot.binding = Some(FdBinding {
                    ofd_id: src_ofd_id,
                    cloexec,
                });
                return Ok(newfd);
            }
            let old_ofd = *self
                .ofds
                .get(old_binding.ofd_id)
                .ok_or(DescriptorError::BadFd)?;
            if old_ofd.refcount == 1 {
                mgr.release(accounting, old_ofd.table_id, old_ofd.handle, budget)?;
            } else {
                mgr.check_release_admissible(accounting, old_ofd.table_id, old_ofd.handle)?;
            }
            if let Some(o) = self.ofds.get_mut(old_binding.ofd_id) {
                o.refcount = o.refcount.saturating_sub(1);
            }
        }

        self.ofds.get_mut(src_ofd_id).expect("ofd checked").refcount = next_src_ref;
        let slot = self
            .processes
            .get_mut(proc_id)
            .expect("process checked")
            .slots
            .get_mut(newfd as usize)
            .expect("slot ensured");
        slot.generation = slot.generation.saturating_add(1);
        slot.binding = Some(FdBinding {
            ofd_id: src_ofd_id,
            cloexec,
        });
        Ok(newfd)
    }

    /// Close one descriptor slot. Releases the underlying Nucleus handle when the OFD's last
    /// descriptor closes, even if the underlying object/cell was already revoked.
    pub fn close_fd<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        fd: Fd,
        budget: &mut AllocBudget,
    ) -> Result<(), DescriptorError> {
        let (table_id, handle, ofd_id, _) = self.resolve_fd(proc_id, fd)?;
        let refcount = self
            .ofds
            .get(ofd_id)
            .ok_or(DescriptorError::BadFd)?
            .refcount;
        if refcount == 1 {
            mgr.release(accounting, table_id, handle, budget)?;
        } else {
            mgr.check_release_admissible(accounting, table_id, handle)?;
        }
        if let Some(o) = self.ofds.get_mut(ofd_id) {
            o.refcount = o.refcount.saturating_sub(1);
        }
        let slot = self
            .processes
            .get_mut(proc_id)
            .expect("process checked")
            .slots
            .get_mut(fd as usize)
            .expect("slot checked");
        slot.binding = None;
        Ok(())
    }

    /// Close every descriptor marked `FD_CLOEXEC` (POSIX `execve` boundary).
    pub fn exec_cloexec<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        budget: &mut AllocBudget,
    ) -> Result<usize, DescriptorError> {
        let slot_count = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .slots
            .len();
        // Pre-validate every FD_CLOEXEC slot before mutating any descriptor so a busy,
        // fenced, or stale entry never leaves exec_cloexec partially applied.
        for idx in 0..slot_count {
            let is_cloexec = self
                .processes
                .get(proc_id)
                .and_then(|p| p.slots.get(idx))
                .and_then(|s| s.binding)
                .is_some_and(|b| b.cloexec);
            if is_cloexec {
                let (table_id, handle, _, _) = self.resolve_fd(proc_id, idx as Fd)?;
                mgr.check_release_admissible(accounting, table_id, handle)?;
            }
        }
        let mut closed = 0usize;
        for idx in 0..slot_count {
            let is_cloexec = self
                .processes
                .get(proc_id)
                .and_then(|p| p.slots.get(idx))
                .and_then(|s| s.binding)
                .is_some_and(|b| b.cloexec);
            if is_cloexec {
                self.close_fd(mgr, accounting, proc_id, idx as Fd, budget)?;
                closed += 1;
            }
        }
        Ok(closed)
    }

    /// `fork` inheritance: copy every open descriptor from `parent_proc` into a fresh child process
    /// backed by `child_table` and `child_region`, preserving shared-OFD grouping, `FD_CLOEXEC`
    /// flags, monotone rights, and full revocation-cell ancestry.
    ///
    /// Atomic rollback: any failure (`RightsDenied`, `Revoked`, `BudgetExhausted`, `SlotsExhausted`,
    /// `OutOfMemory`) releases every child handle installed so far and removes no parent state.
    #[allow(clippy::too_many_arguments)]
    pub fn fork_process<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        parent_proc: DescProcessId,
        child_process_id: u64,
        child_table: TableId,
        child_region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<DescProcessId, DescriptorError> {
        let (parent_table, parent_max_fds, parent_slot_len) = {
            let p = self
                .processes
                .get(parent_proc)
                .ok_or(DescriptorError::NoProcess)?;
            (p.table_id, p.max_fds, p.slots.len())
        };
        let _ = mgr.table(child_table)?;
        if accounting.region_phase(child_region)? != RegionPhase::Open
            || accounting.is_cleanup_fenced(child_region)?
        {
            return Err(DescriptorError::Object(ObjectError::RegionClosing));
        }
        if !accounting.is_member_at_home(child_region)? {
            return Err(DescriptorError::Object(ObjectError::Busy));
        }

        // Snapshot (fd_idx, parent_ofd_id, cloexec) fallibly before mutating manager state.
        let mut entries: FallibleVec<(usize, OfdId, bool)> = FallibleVec::new();
        for idx in 0..parent_slot_len {
            if let Some(binding) = self
                .processes
                .get(parent_proc)
                .and_then(|p| p.slots.get(idx))
                .and_then(|s| s.binding)
            {
                entries.try_push((idx, binding.ofd_id, binding.cloexec), budget)?;
            }
        }

        // Map each distinct parent OFD -> (parent_ofd_id, child_handle, child_ofd_id, refcount).
        let child_proc_id = self.processes.len();
        let initial_ofds_len = self.ofds.len();
        let mut ofd_map: FallibleVec<(OfdId, HandleValue, OfdId, usize)> = FallibleVec::new();
        let mut child_slots: FallibleVec<FdSlot> = FallibleVec::new();

        let build_result: Result<(), DescriptorError> = (|| {
            for &(fd_idx, parent_ofd_id, cloexec) in entries.as_slice() {
                let mapped_pos = ofd_map
                    .as_slice()
                    .iter()
                    .position(|(pid, _, _, _)| *pid == parent_ofd_id);
                let child_ofd_id = if let Some(pos) = mapped_pos {
                    let row = ofd_map.get_mut(pos).expect("pos checked");
                    row.3 = row
                        .3
                        .checked_add(1)
                        .ok_or(DescriptorError::Object(ObjectError::OutOfMemory))?;
                    row.2
                } else {
                    let parent_handle = self
                        .ofds
                        .get(parent_ofd_id)
                        .ok_or(DescriptorError::BadFd)?
                        .handle;
                    let (entry, obj) = mgr.authorize(
                        accounting,
                        parent_table,
                        parent_handle,
                        None,
                        Rights::DUPLICATE.union(Rights::TRANSFER),
                    )?;
                    if entry.flags.borrowed
                        || entry.flags.per_activation
                        || entry.flags.custody_bound
                        || obj.custody_bound
                    {
                        return Err(DescriptorError::Object(ObjectError::RightsDenied));
                    }
                    let child_handle = mgr.duplicate_to(
                        accounting,
                        TransferSpec {
                            src_table: parent_table,
                            handle: parent_handle,
                            dst_table: child_table,
                            dst_region: child_region,
                            mask: None,
                        },
                        budget,
                    )?;
                    let new_ofd_id = self.ofds.len();
                    if let Err(err) = self.ofds.try_push(
                        OpenFileDescription {
                            owner_process: child_proc_id,
                            table_id: child_table,
                            handle: child_handle,
                            refcount: 1,
                        },
                        budget,
                    ) {
                        let mut rollback_budget = AllocBudget::unlimited();
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a handle that stays here is closed with the child's region"
                        )]
                        let _ = mgr.release(
                            accounting,
                            child_table,
                            child_handle,
                            &mut rollback_budget,
                        );
                        return Err(err.into());
                    }
                    if let Err(err) =
                        ofd_map.try_push((parent_ofd_id, child_handle, new_ofd_id, 1), budget)
                    {
                        let _ = self.ofds.pop();
                        let mut rollback_budget = AllocBudget::unlimited();
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a handle that stays here is closed with the child's region"
                        )]
                        let _ = mgr.release(
                            accounting,
                            child_table,
                            child_handle,
                            &mut rollback_budget,
                        );
                        return Err(err.into());
                    }
                    new_ofd_id
                };

                while child_slots.len() <= fd_idx {
                    child_slots.try_push(
                        FdSlot {
                            generation: 0,
                            binding: None,
                        },
                        budget,
                    )?;
                }
                let slot = child_slots.get_mut(fd_idx).expect("slot grown");
                slot.generation = 1;
                slot.binding = Some(FdBinding {
                    ofd_id: child_ofd_id,
                    cloexec,
                });
            }

            // Commit final shared OFD refcounts.
            for &(_, _, child_ofd_id, rc) in ofd_map.as_slice() {
                if let Some(o) = self.ofds.get_mut(child_ofd_id) {
                    o.refcount = rc;
                }
            }

            self.processes.try_push(
                DescriptorProcess {
                    process_id: child_process_id,
                    table_id: child_table,
                    region_id: child_region,
                    max_fds: parent_max_fds,
                    slots: child_slots,
                },
                budget,
            )?;
            Ok(())
        })();

        if let Err(err) = build_result {
            let mut rollback_budget = AllocBudget::unlimited();
            for &(_, child_handle, _, _) in ofd_map.as_slice() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a handle that stays here is closed with the child's region"
                )]
                let _ = mgr.release(accounting, child_table, child_handle, &mut rollback_budget);
            }
            while self.ofds.len() > initial_ofds_len {
                let _ = self.ofds.pop();
            }
            return Err(err);
        }

        Ok(child_proc_id)
    }

    /// Create a bounded `AF_UNIX` `SCM_RIGHTS` channel backed by a real Nucleus flight `HandleTable`.
    pub fn create_scm_channel(
        &mut self,
        mgr: &ObjectManager,
        flight_table: TableId,
        flight_region: RegionId,
        capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<ScmChannelId, DescriptorError> {
        let _ = mgr.table(flight_table)?;
        if capacity == 0 {
            return Err(DescriptorError::ChannelFull);
        }
        let mut ring = FallibleVec::try_with_capacity(capacity, budget)?;
        for _ in 0..capacity {
            ring.try_push(None, budget)?;
        }
        let chan_id = self.channels.len();
        self.channels.try_push(
            ScmChannel {
                flight_table,
                flight_region,
                capacity,
                closed: false,
                head: 0,
                len: 0,
                ring,
            },
            budget,
        )?;
        Ok(chan_id)
    }

    /// Enqueue an open descriptor onto an `AF_UNIX` `SCM_RIGHTS` channel.
    /// Requires `DUPLICATE | TRANSFER`, obeys optional attenuation `mask`, and installs an in-flight
    /// Nucleus handle in the channel's flight `HandleTable`.
    #[allow(clippy::too_many_arguments)]
    pub fn scm_send_fd<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        chan_id: ScmChannelId,
        src_proc: DescProcessId,
        src_fd: Fd,
        mask: Option<Rights>,
        budget: &mut AllocBudget,
    ) -> Result<(), DescriptorError> {
        let (src_table, src_handle, _, _) = self.resolve_fd(src_proc, src_fd)?;
        let (flight_table, flight_region) = {
            let ch = self
                .channels
                .get(chan_id)
                .ok_or(DescriptorError::NoChannel)?;
            if ch.closed {
                return Err(DescriptorError::ChannelClosed);
            }
            if ch.len >= ch.capacity {
                return Err(DescriptorError::ChannelFull);
            }
            (ch.flight_table, ch.flight_region)
        };
        // `SCM_RIGHTS` always escapes the sender's activation/custody scope, even when the
        // flight table/region aliases the sender's. Reject scope-bound handles before queueing
        // so they cannot be accepted into flight or wedge another receiver (Doctrine C12).
        let (entry, obj) = mgr.authorize(
            accounting,
            src_table,
            src_handle,
            None,
            Rights::DUPLICATE.union(Rights::TRANSFER),
        )?;
        if entry.flags.borrowed
            || entry.flags.per_activation
            || entry.flags.custody_bound
            || obj.custody_bound
        {
            return Err(DescriptorError::Object(ObjectError::RightsDenied));
        }
        // Retain TRANSFER only on the kernel-owned flight handle so delivery can attenuate it away
        // at receipt (`scm_recv_fd`) without wedging the channel; `duplicate_to` intersects with
        // `src_handle.rights`, so rights never widen beyond the sender's handle.
        let flight_mask = mask.map(|m| m.union(Rights::TRANSFER));
        let flight_handle = mgr.duplicate_to(
            accounting,
            TransferSpec {
                src_table,
                handle: src_handle,
                dst_table: flight_table,
                dst_region: flight_region,
                mask: flight_mask,
            },
            budget,
        )?;
        self.channels
            .get_mut(chan_id)
            .expect("channel checked")
            .push_back(ScmFlightEntry {
                handle: flight_handle,
                delivery_mask: mask,
            })?;
        Ok(())
    }

    /// Receive the next `SCM_RIGHTS` descriptor into `dst_proc` (like `recvmsg(..., MSG_CMSG_CLOEXEC)`).
    ///
    /// - If the in-flight handle was revoked while queued, retires the inert flight handle cleanly
    ///   (refunding the flight region's charge) and fails closed with `Object(ObjectError::Revoked)`.
    /// - If `dst_proc` cannot admit the fd (`FdTableFull`, `SlotsExhausted`, `BudgetExhausted`,
    ///   `OutOfMemory`), leaves the live in-flight handle intact at the head of the queue.
    pub fn scm_recv_fd<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        chan_id: ScmChannelId,
        dst_proc: DescProcessId,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<Fd, DescriptorError> {
        let (flight_table, flight_entry) = {
            let ch = self
                .channels
                .get(chan_id)
                .ok_or(DescriptorError::NoChannel)?;
            if ch.closed {
                return Err(DescriptorError::ChannelClosed);
            }
            let e = ch.peek_front().ok_or(DescriptorError::ChannelEmpty)?;
            (ch.flight_table, e)
        };
        let (dst_table, dst_region, fd_idx) = {
            let p = self
                .processes
                .get(dst_proc)
                .ok_or(DescriptorError::NoProcess)?;
            let idx = p.lowest_free_fd().ok_or(DescriptorError::FdTableFull)?;
            (p.table_id, p.region_id, idx)
        };

        // Pre-grow receiver slot and OFD storage BEFORE transferring the handle from flight.
        self.processes
            .get_mut(dst_proc)
            .expect("process checked")
            .ensure_slot(fd_idx, budget)?;
        self.ofds.try_reserve(1, budget)?;

        let dst_handle = match mgr.transfer(
            accounting,
            TransferSpec {
                src_table: flight_table,
                handle: flight_entry.handle,
                dst_table,
                dst_region,
                mask: flight_entry.delivery_mask,
            },
            budget,
        ) {
            Ok(h) => h,
            Err(err @ (ObjectError::Revoked | ObjectError::StaleHandle)) => {
                // Retire the inert flight handle BEFORE popping so a busy or fenced
                // flight region never leaks a charged handle out of the flight queue.
                if err == ObjectError::Revoked {
                    let mut cleanup_budget = AllocBudget::unlimited();
                    match mgr.release(
                        accounting,
                        flight_table,
                        flight_entry.handle,
                        &mut cleanup_budget,
                    ) {
                        Ok(()) | Err(ObjectError::StaleHandle) => {}
                        Err(release_err) => return Err(DescriptorError::Object(release_err)),
                    }
                }
                let _ = self
                    .channels
                    .get_mut(chan_id)
                    .expect("channel checked")
                    .pop_front();
                return Err(DescriptorError::Object(err));
            }
            Err(err) => return Err(err.into()),
        };

        let _ = self
            .channels
            .get_mut(chan_id)
            .expect("channel checked")
            .pop_front();
        let ofd_id = self.ofds.len();
        self.ofds.try_push(
            OpenFileDescription {
                owner_process: dst_proc,
                table_id: dst_table,
                handle: dst_handle,
                refcount: 1,
            },
            budget,
        )?;
        let slot = self
            .processes
            .get_mut(dst_proc)
            .expect("process checked")
            .slots
            .get_mut(fd_idx)
            .expect("slot ensured");
        slot.generation = slot.generation.saturating_add(1);
        slot.binding = Some(FdBinding { ofd_id, cloexec });
        Ok(fd_idx as Fd)
    }

    /// Close an `SCM_RIGHTS` channel and release every unread in-flight handle cleanly.
    pub fn scm_close_channel<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        chan_id: ScmChannelId,
        budget: &mut AllocBudget,
    ) -> Result<usize, DescriptorError> {
        let flight_table = {
            let ch = self
                .channels
                .get(chan_id)
                .ok_or(DescriptorError::NoChannel)?;
            // Pre-validate that every queued flight handle is live, distinct, and release-admissible
            // before mutating the queue or marking the channel closed, so a refused close never
            // half-drains the channel or leaves unread entries on a closed channel.
            for offset in 0..ch.len {
                let idx = (ch.head + offset) % ch.capacity;
                let entry = ch
                    .ring
                    .get(idx)
                    .and_then(|slot| *slot)
                    .ok_or(DescriptorError::Object(ObjectError::StaleHandle))?;
                mgr.check_release_admissible(accounting, ch.flight_table, entry.handle)?;
                for prev_offset in 0..offset {
                    let prev_idx = (ch.head + prev_offset) % ch.capacity;
                    if let Some(prev_entry) = ch.ring.get(prev_idx).and_then(|slot| *slot)
                        && prev_entry.handle == entry.handle
                    {
                        return Err(DescriptorError::Object(ObjectError::StaleHandle));
                    }
                }
            }
            ch.flight_table
        };
        let mut released = 0usize;
        while let Some(flight_entry) = self
            .channels
            .get(chan_id)
            .expect("channel checked")
            .peek_front()
        {
            mgr.release(accounting, flight_table, flight_entry.handle, budget)?;
            let _ = self
                .channels
                .get_mut(chan_id)
                .expect("channel checked")
                .pop_front();
            released += 1;
        }
        self.channels
            .get_mut(chan_id)
            .expect("channel checked")
            .closed = true;
        Ok(released)
    }

    pub fn scm_in_flight(&self, chan_id: ScmChannelId) -> Result<usize, DescriptorError> {
        self.channels
            .get(chan_id)
            .map(|c| c.len)
            .ok_or(DescriptorError::NoChannel)
    }

    /// Read payload through a Linux descriptor alias (routed directly to `ObjectManager::read_value`).
    pub fn read_fd<A: RegionAccounting>(
        &self,
        mgr: &ObjectManager,
        accounting: &A,
        proc_id: DescProcessId,
        fd: Fd,
    ) -> Result<u64, DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        Ok(mgr.read_value(accounting, table_id, handle)?)
    }

    /// Write payload through a Linux descriptor alias (routed directly to `ObjectManager::write_value`).
    pub fn write_fd<A: RegionAccounting>(
        &self,
        mgr: &mut ObjectManager,
        accounting: &A,
        proc_id: DescProcessId,
        fd: Fd,
        value: u64,
    ) -> Result<(), DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        Ok(mgr.write_value(accounting, table_id, handle, value)?)
    }

    /// Inspect live rights through a Linux descriptor alias (enforces pre-state authorization).
    pub fn rights_fd<A: RegionAccounting>(
        &self,
        mgr: &ObjectManager,
        accounting: &A,
        proc_id: DescProcessId,
        fd: Fd,
    ) -> Result<Rights, DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        let (entry, _) = mgr.authorize(accounting, table_id, handle, None, Rights::NONE)?;
        Ok(entry.rights)
    }

    /// Inspect revocation-chain depth through a Linux descriptor alias.
    pub fn revocation_depth_fd<A: RegionAccounting>(
        &self,
        mgr: &ObjectManager,
        accounting: &A,
        proc_id: DescProcessId,
        fd: Fd,
    ) -> Result<usize, DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        let (entry, _) = mgr.authorize(accounting, table_id, handle, None, Rights::NONE)?;
        Ok(entry.revocation_chain.len())
    }

    /// Register a persistent consumer (mapping / I/O buffer / DMA) through a Linux descriptor alias.
    #[allow(clippy::too_many_arguments)]
    pub fn register_consumer_fd<A: RegionAccounting>(
        &self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        fd: Fd,
        kind: ConsumerKind,
        dma_stalled: bool,
        budget: &mut AllocBudget,
    ) -> Result<ConsumerId, DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        let consumer_region = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .region_id;
        Ok(mgr.register_consumer(
            accounting,
            ConsumerSpec {
                table_id,
                handle,
                consumer_region,
                kind,
                dma_stalled,
            },
            budget,
        )?)
    }

    /// Derive a selectively revocable child descriptor and its `Revoker` handle from an open `fd`.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_revocable_fd<A: RegionAccounting>(
        &mut self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        fd: Fd,
        mask: Rights,
        options: DeriveOptions,
        cloexec: bool,
        budget: &mut AllocBudget,
    ) -> Result<(Fd, HandleValue), DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        let fd_idx = self
            .processes
            .get(proc_id)
            .ok_or(DescriptorError::NoProcess)?
            .lowest_free_fd()
            .ok_or(DescriptorError::FdTableFull)?;
        self.processes
            .get_mut(proc_id)
            .expect("process checked")
            .ensure_slot(fd_idx, budget)?;
        self.ofds.try_reserve(1, budget)?;

        let (derived_handle, revoker_handle) =
            mgr.derive_revocable(accounting, table_id, handle, mask, options, budget)?;
        let ofd_id = self.ofds.len();
        self.ofds.try_push(
            OpenFileDescription {
                owner_process: proc_id,
                table_id,
                handle: derived_handle,
                refcount: 1,
            },
            budget,
        )?;
        let slot = self
            .processes
            .get_mut(proc_id)
            .expect("process checked")
            .slots
            .get_mut(fd_idx)
            .expect("slot ensured");
        slot.generation = slot.generation.saturating_add(1);
        slot.binding = Some(FdBinding { ofd_id, cloexec });
        Ok((fd_idx as Fd, revoker_handle))
    }

    /// Whole-object revoke via an authorized descriptor alias.
    pub fn revoke_whole_fd<A: RegionAccounting>(
        &self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        fd: Fd,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<RevokeOutcome, DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        Ok(mgr.revoke_whole_object(accounting, table_id, handle, max_teardown_steps, budget)?)
    }

    /// Rehome an object's owning region via an authorized descriptor alias (`DEC-52`).
    pub fn object_rehome_fd<A: RegionAccounting>(
        &self,
        mgr: &mut ObjectManager,
        accounting: &mut A,
        proc_id: DescProcessId,
        fd: Fd,
        new_home: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), DescriptorError> {
        let (table_id, handle, _, _) = self.resolve_fd(proc_id, fd)?;
        Ok(mgr.object_rehome(accounting, table_id, handle, new_home, budget)?)
    }

    /// Verify descriptor-alias refcount, ownership, and channel invariants independently.
    pub fn verify_invariants(&self) -> Result<(), DescriptorError> {
        for (ofd_id, ofd) in self.ofds.as_slice().iter().enumerate() {
            let mut observed = 0usize;
            for (pid, proc) in self.processes.as_slice().iter().enumerate() {
                for slot in proc.slots.as_slice() {
                    if let Some(binding) = slot.binding
                        && binding.ofd_id == ofd_id
                    {
                        if pid != ofd.owner_process {
                            return Err(DescriptorError::BadFd);
                        }
                        observed += 1;
                    }
                }
            }
            if observed != ofd.refcount {
                return Err(DescriptorError::BadFd);
            }
            if ofd.refcount > 0
                && self.ofds.as_slice()[ofd_id + 1..].iter().any(|other| {
                    other.refcount > 0
                        && other.table_id == ofd.table_id
                        && other.handle == ofd.handle
                })
            {
                return Err(DescriptorError::BadFd);
            }
        }
        for ch in self.channels.as_slice() {
            if ch.len > ch.capacity || (ch.closed && ch.len != 0) {
                return Err(DescriptorError::ChannelClosed);
            }
            for off in 0..ch.len {
                let entry = ch
                    .ring
                    .get((ch.head + off) % ch.capacity)
                    .and_then(|slot| *slot)
                    .ok_or(DescriptorError::ChannelClosed)?;
                if self.ofds.as_slice().iter().any(|o| {
                    o.refcount > 0 && o.table_id == ch.flight_table && o.handle == entry.handle
                }) {
                    return Err(DescriptorError::BadFd);
                }
            }
        }
        Ok(())
    }
}
