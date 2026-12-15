//! Safe composition of the existing Nucleus runtimes at the BSP boundary.
//! Neither Frame nor Nucleus needs a dependency on the other one's internals.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
pub use fos_frame_aarch64::vectors::{UserImage, UserTrap};
pub use fos_frame_api::mm::HeapBudget;
use fos_frame_api::mm::{
    FrameKind, FrameSource, FrameToken, KernelSlabHeap, MmError, SLAB_CLASSES, SlabHandle,
};
use fos_frame_api::trap::{
    BAD_HANDLE_RESULT, HANDLE_CLOSE_ID, HANDLE_CLOSE_OFFSET, HANDLE_DUPLICATE_ID,
    HANDLE_DUPLICATE_OFFSET, HANDLE_REPLACE_ID, HANDLE_REPLACE_OFFSET, MAILBOX_READ_MASK,
    THREAD_EXIT_ID, THREAD_EXIT_OFFSET, THREAD_YIELD_ID, THREAD_YIELD_OFFSET,
};
pub use fos_frame_api::trap::{UserEntry, UserStep, UserStop};
pub use fos_frame_mm::{BootPages, HEAP_BYTES as HEAP_SIZE, HEAP_PAGES};
use fos_frame_sync::{AllocBudget, NoopYield};
use fos_nucleus_object::{
    HandleValue, ObjectError, RegionId, RegionPhase, Rights, TableId, TransferSpec,
};
use fos_nucleus_region::gateway::{
    AbiErr, AbiOutcome, GatewayDispatcher, GatewayMapping, HandleOperation, NATIVE_ABI_VERSION,
    NATIVE_CALL_TABLE, Personality, ProcessSpace, TrapDisposition, TrapRequest, decode_handle,
    encode_handle,
};
use fos_nucleus_region::{
    Budget, CancelKind, ROOT_REGION, RegionClosedEvent, RegionError, RegionOp, RegionOutcome,
    RegionReply, RegionRuntime,
};
use fos_nucleus_sched::{
    BudgetMode, CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, LaneKind,
    Scheduler, ThreadSpec, ThreadState,
};

const PAGE: usize = fos_frame_mm::PAGE as usize;
const _: () = assert!(HEAP_PAGES == u64::BITS as usize);

/// Bind BootInfo and both resident images to the loader's seal before opening a file.
pub fn mount_handoff(
    seal: &crate::boot_info::BootSeal,
    pages: &fos_frame_mm::BootPages,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    use fos_nucleus_region::bootfs::{BootfsArchive, MODE_READ};
    let root = seal.verify_pages(pages)?;
    let mut fs = BootfsArchive::mount(&pages.archive, Some(root), budget)
        .map_err(|_| "reason=bootfs_mount")?;
    fs.verify_wx_audit()
        .map_err(|_| "reason=bootfs_permissions")?;
    let file = fs
        .open_sealed("/etc/os-release", budget)
        .map_err(|_| "reason=bootfs_open")?;
    let expected = b"NAME=FrankenOS\nID=frankenos\n";
    if file.mode != MODE_READ
        || file.body_offset != PAGE as u64
        || file.body_len != expected.len() as u64
        || file.page_count != 1
        || file.try_write().is_ok()
        || file.try_truncate().is_ok()
    {
        return Err("reason=bootfs_seal");
    }
    let page = fs
        .fault_page_from_image(&file, 0, &pages.archive, budget)
        .map_err(|_| "reason=bootfs_page")?;
    if !page.starts_with(expected) || page[expected.len()..].iter().any(|&v| v != 0) {
        return Err("reason=bootfs_contents");
    }
    Ok(())
}

const _: () = {
    assert!(NATIVE_CALL_TABLE[HANDLE_CLOSE_ID as usize].stub_offset == HANDLE_CLOSE_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_DUPLICATE_ID as usize].stub_offset == HANDLE_DUPLICATE_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_REPLACE_ID as usize].stub_offset == HANDLE_REPLACE_OFFSET);
    assert!(MAILBOX_READ_MASK == Rights::READ.bits());
    assert!(BAD_HANDLE_RESULT == (1 << 32) | AbiErr::BadHandle as u64);
    assert!(NATIVE_CALL_TABLE[THREAD_YIELD_ID as usize].stub_offset == THREAD_YIELD_OFFSET);
    assert!(NATIVE_CALL_TABLE[THREAD_EXIT_ID as usize].stub_offset == THREAD_EXIT_OFFSET);
};

const GATEWAY: &str = "reason=user_gateway";

/// Bind once at the isolation fault. Frame verifies the active root and
/// identity-mapped RX leaf on every transition. This image has no remapping
/// operation, so the page address identifies the mapping for generation 1.
fn bind_user(stop: UserStop) -> Result<ProcessSpace, &'static str> {
    if stop.handle != 0
        || stop.mask != 0
        || stop.root == 0
        || !stop.root.is_multiple_of(4096)
        || stop.gateway == 0
        || !stop.gateway.is_multiple_of(4096)
        || stop.gateway == stop.root
        || stop.gateway >= (1 << 39)
    {
        return Err(GATEWAY);
    }
    ProcessSpace::new(
        stop.root,
        Personality::Native,
        Some(GatewayMapping {
            base_va: stop.gateway,
            mapping_id: stop.gateway,
            sealed: true,
            pinned: true,
        }),
    )
    .map_err(|_| GATEWAY)
}

fn dispatch_user(
    dispatcher: &mut GatewayDispatcher,
    space: &mut ProcessSpace,
    step: UserStep,
    stop: UserStop,
    operation: impl FnOnce(u16) -> AbiOutcome,
) -> Result<AbiOutcome, &'static str> {
    if stop.root != space.as_id {
        return Err(GATEWAY);
    }
    // Check the captured operands independently of Frame. Neither live
    // handle may be substituted for the other, even on the stale retry.
    let (number, expected, operand) = match step {
        UserStep::Start { .. } => (THREAD_YIELD_ID, "thread_yield", 0),
        UserStep::AfterYield { handle } => (HANDLE_DUPLICATE_ID, "handle_duplicate", handle),
        UserStep::AfterDuplicate { handle } => (HANDLE_REPLACE_ID, "handle_replace", handle),
        UserStep::AfterReplace { old, .. } => (HANDLE_CLOSE_ID, "handle_close", old),
        UserStep::AfterStaleCopy { handle }
        | UserStep::AfterDuplicateClose { handle }
        | UserStep::AfterClose { handle } => (HANDLE_CLOSE_ID, "handle_close", handle),
        UserStep::AfterBadHandle => (THREAD_EXIT_ID, "thread_exit", 0),
        UserStep::Isolation | UserStep::BootFile => return Err(GATEWAY),
    };
    let mask = if number == HANDLE_DUPLICATE_ID {
        Rights::READ
    } else {
        Rights::NONE
    };
    if stop.handle != operand || stop.mask != mask.bits() {
        return Err(GATEWAY);
    }
    let request = TrapRequest {
        trap_pc: stop.instruction,
        observed_mapping_id: stop.gateway,
        observed_as_gen: 1,
        abi_version: NATIVE_ABI_VERSION,
        call_number: u32::from(number),
        handle: stop.handle,
        arg_size_bytes: NATIVE_CALL_TABLE[number as usize].expected_arg_bytes,
        unknown_tail_nonzero: false,
        reserved_flags: 0,
        call_deadline_expired: false,
        cx_deadline_expired: false,
        audit_degraded: false,
        ring_gen_operand: None,
    };
    let mut admitted = false;
    let result = dispatcher.dispatch_with(space, &request, |_, desc| {
        if desc.name != expected || desc.number != request.call_number {
            return AbiOutcome::Err(AbiErr::AbiMismatch);
        }
        admitted = true;
        operation(number)
    });
    match result {
        TrapDisposition::NativeDispatched { outcome, .. } if admitted => Ok(outcome),
        _ => Err(GATEWAY),
    }
}

/// Whole-page allocations in the borrowed RAM window. A single CAS
/// publishes the entire run, including for a grow that crosses a page.
#[derive(Default)]
pub struct PageRuns(AtomicU64);

impl PageRuns {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn mask(bytes: usize) -> Option<u64> {
        if !(1..=HEAP_SIZE).contains(&bytes) {
            return None;
        }
        Some(u64::MAX >> (64 - bytes.div_ceil(PAGE)))
    }

    pub fn take(&self, bytes: usize, align: usize) -> Option<usize> {
        if align > PAGE || !align.is_power_of_two() {
            return None;
        }
        let mask = Self::mask(bytes)?;
        let mut busy = self.0.load(Ordering::Acquire);
        loop {
            let first = (0..=mask.leading_zeros()).find(|i| busy & (mask << i) == 0)?;
            match self.0.compare_exchange(
                busy,
                busy | (mask << first),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(first as usize * PAGE),
                Err(actual) => busy = actual,
            }
        }
    }

    /// The allocator supplies the original offset and layout on deallocation.
    pub fn release(&self, offset: usize, bytes: usize) {
        if offset.is_multiple_of(PAGE)
            && offset < HEAP_SIZE
            && bytes <= HEAP_SIZE - offset
            && let Some(mask) = Self::mask(bytes)
        {
            self.0
                .fetch_and(!(mask << (offset / PAGE)), Ordering::Release);
        }
    }

    pub fn empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

/// Both slab refills and large layouts draw on the same leased frames.
/// A nonzero tag identifies the current slab owner of a page.
struct HeapFrames {
    base: usize,
    runs: PageRuns,
    tags: [u32; HEAP_PAGES],
    generation: u32,
}

impl FrameSource for HeapFrames {
    fn granule(&self) -> u64 {
        PAGE as u64
    }

    fn alloc_frame(&mut self, kind: FrameKind) -> Result<FrameToken, MmError> {
        if kind != FrameKind::Anon {
            return Err(MmError::InvalidHandle);
        }
        let generation = self.generation.checked_add(1).ok_or(MmError::OutOfMemory)?;
        let offset = self.runs.take(PAGE, PAGE).ok_or(MmError::OutOfMemory)?;
        let index = offset / PAGE;
        self.generation = generation;
        self.tags[index] = generation;
        Ok(FrameToken {
            index,
            phys_addr: (self.base + offset) as u64,
            granule: self.granule(),
            kind,
            generation,
        })
    }

    fn release_frame(&mut self, token: FrameToken) -> Result<(), MmError> {
        if token.generation == 0
            || self.tags.get(token.index) != Some(&token.generation)
            || token.kind != FrameKind::Anon
            || token.granule != self.granule()
            || token.phys_addr != (self.base + token.index * PAGE) as u64
        {
            return Err(MmError::StaleToken);
        }
        self.tags[token.index] = 0;
        self.runs.release(token.index * PAGE, PAGE);
        Ok(())
    }

    fn available_frames(&self) -> usize {
        self.runs.0.load(Ordering::Acquire).count_zeros() as usize
    }

    fn total_frames(&self) -> usize {
        HEAP_PAGES
    }
}

/// CPU-local allocation metadata. Only the loader can turn a checked address
/// into storage. Neither the slab allocator nor Nucleus dereferences it.
pub struct BootHeap {
    frames: HeapFrames,
    whole: [u8; HEAP_PAGES],
    slabs: KernelSlabHeap,
    budget: HeapBudget,
    closed: bool,
}

impl BootHeap {
    pub const fn disabled() -> Self {
        Self {
            frames: HeapFrames {
                base: 0,
                runs: PageRuns::new(),
                tags: [0; HEAP_PAGES],
                generation: 0,
            },
            whole: [0; HEAP_PAGES],
            slabs: KernelSlabHeap::single_cpu(),
            budget: HeapBudget::unlimited(),
            closed: false,
        }
    }

    pub fn start(&mut self, base: usize, budget: HeapBudget) -> Result<(), &'static str> {
        if self.frames.base != 0 || self.closed {
            return Err("reason=heap_reentry");
        }
        if base == 0 || !base.is_multiple_of(PAGE) || base.checked_add(HEAP_SIZE).is_none() {
            return Err("reason=heap_range");
        }
        self.frames.base = base;
        self.budget = budget;
        Ok(())
    }

    pub fn allocate(&mut self, layout: core::alloc::Layout) -> Option<usize> {
        if self.frames.base == 0
            || self.closed
            || layout.size() == 0
            || layout.size() > HEAP_SIZE
            || layout.align() > PAGE
        {
            return None;
        }
        let size = layout.size().max(layout.align());
        if size > SLAB_CLASSES[SLAB_CLASSES.len() - 1] {
            let offset = self
                .frames
                .runs
                .take(layout.size(), layout.align())
                .or_else(|| {
                    // Empty slabs cached by CPU 0 can obstruct a contiguous run.
                    self.slabs.drain_magazines(&mut self.frames).ok()?;
                    self.frames.runs.take(layout.size(), layout.align())
                })?;
            self.whole[offset / PAGE] = layout.size().div_ceil(PAGE) as u8;
            return Some(self.frames.base + offset);
        }
        // Keep a matching cached slot even under pressure. Reclaiming its
        // backing could require a refill after the last funded refill.
        if self.frames.available_frames() == 0
            && self.slabs.cached_in_magazines() != 0
            && !self.slabs.has_cached_slot(0, size)
        {
            self.slabs.drain_magazines(&mut self.frames).ok()?;
        }
        let handle = self
            .slabs
            .alloc(0, size, &mut self.frames, &mut self.budget)
            .ok()?;
        let slab = self.slabs.slabs()[handle.slab_idx as usize].as_ref()?;
        Some(
            slab.backing.phys_addr as usize
                + handle.slot_idx as usize * SLAB_CLASSES[handle.class_idx as usize],
        )
    }

    /// GlobalAlloc supplies the original layout and a still-live address.
    /// Retain no per-allocation header in memory owned by the caller.
    fn release(&mut self, addr: usize, layout: core::alloc::Layout) -> Result<(), MmError> {
        let offset = addr
            .checked_sub(self.frames.base)
            .ok_or(MmError::InvalidHandle)?;
        if self.frames.base == 0 || offset >= HEAP_SIZE || layout.size() == 0 {
            return Err(MmError::InvalidHandle);
        }
        let size = layout.size().max(layout.align());
        let page = offset / PAGE;
        if size > SLAB_CLASSES[SLAB_CLASSES.len() - 1] {
            let end = page + layout.size().div_ceil(PAGE);
            if !offset.is_multiple_of(PAGE)
                || end > HEAP_PAGES
                || usize::from(self.whole[page]) != end - page
                || self.frames.tags[page..end].iter().any(|&tag| tag != 0)
            {
                return Err(MmError::InvalidHandle);
            }
            self.whole[page] = 0;
            self.frames.runs.release(offset, layout.size());
            return Ok(());
        }
        let class = KernelSlabHeap::size_class_for(size)?;
        let stride = SLAB_CLASSES[class];
        if !offset.is_multiple_of(stride) {
            return Err(MmError::InvalidHandle);
        }
        let (index, slab) = self
            .slabs
            .slabs()
            .iter()
            .enumerate()
            .find_map(|(i, s)| {
                s.as_ref()
                    .filter(|s| s.backing.index == page)
                    .map(|s| (i, s))
            })
            .ok_or(MmError::InvalidHandle)?;
        let handle = SlabHandle {
            class_idx: class as u8,
            slab_idx: index as u16,
            slot_idx: ((offset % PAGE) / stride) as u16,
            generation: slab.generation,
            byte_len: size as u16,
        };
        self.slabs.free(0, handle, &mut self.frames)
    }

    pub fn deallocate(&mut self, addr: usize, layout: core::alloc::Layout) {
        if self.release(addr, layout).is_err() {
            self.closed = true;
        }
    }

    pub fn available_pages(&self) -> usize {
        self.frames.available_frames()
    }

    /// Disable allocation even on failure. Never recycle a leaked window.
    pub fn finish(&mut self) -> Result<bool, &'static str> {
        if self.frames.base == 0
            || self.closed
            || self.slabs.live_objects() != 0
            || self.slabs.drain_magazines(&mut self.frames).is_err()
            || self.slabs.active_slab_count() != 0
            || self.slabs.cached_in_magazines() != 0
            || !self.frames.runs.empty()
            || self.whole.iter().any(|&n| n != 0)
            || self.frames.tags.iter().any(|&tag| tag != 0)
        {
            self.closed = true;
            return Err("reason=heap_leak");
        }
        self.closed = true;
        self.frames.base = 0;
        Ok(self.slabs.probe.total_allocs() > 0 && self.slabs.probe.total_refills() > 0)
    }
}

/// Bind the optional file mapping to the loader's seal and resident pages.
pub struct UserProgram<'a> {
    pub enter: &'a mut UserEntry<'a>,
    pub handoff: Option<(&'a crate::boot_info::BootSeal, &'a BootPages)>,
}

const USER_CALLS: u64 = 8;
const USER_ENTRIES: u64 = 2;
const MAILBOX_RIGHTS: Rights = Rights::READ.union(Rights::DUPLICATE);
const USER_GRANT: Budget = Budget {
    // One protected unit for teardown and one per concurrent entry.
    cpu: USER_CALLS + 1 + USER_ENTRIES,
    memory_guarantee: USER_ENTRIES,
    memory_limit: USER_ENTRIES,
    priority_ceiling: 4,
    ..Budget::cost(0)
};

/// Kernel-owned binding for the one native process. Only slot and
/// generation cross the gateway. The caller cannot supply a table ID.
struct UserHandles {
    table: TableId,
    child: RegionId,
    issued: HandleValue,
}

/// The workers have exited. Move their entry, keeping the object at home.
fn grant_mailbox(
    root: &mut RegionRuntime,
    source: HandleValue,
    expected: u64,
    budget: &mut AllocBudget,
) -> Result<UserHandles, RegionError> {
    let (child, table) = root.carve_process(
        ROOT_REGION,
        USER_GRANT,
        USER_ENTRIES as usize,
        u64::from(u32::MAX),
        budget,
    )?;
    let process = root.core.account(child)?.process_id;
    if process == root.core.account(ROOT_REGION)?.process_id
        || root.objects.table(table)?.process_id != process
    {
        return Err(RegionError::Denied);
    }
    let handle = root.objects.transfer(
        &mut root.core,
        TransferSpec {
            src_table: root.table_id,
            handle: source,
            dst_table: table,
            dst_region: child,
            mask: Some(MAILBOX_RIGHTS),
        },
        budget,
    )?;
    let (entry, object) = root
        .objects
        .authorize(&root.core, table, handle, None, Rights::READ)?;
    // Both fresh tables start at slot zero, generation one. The identical
    // wire value must be stale for the workers and live only for the user.
    if table == root.table_id
        || handle != source
        || entry.owner != child
        || entry.rights != MAILBOX_RIGHTS
        || object.home != ROOT_REGION
        || root.step(RegionOp::Read(source), budget) != Err(RegionError::Stale)
        || root.objects.write_value(&root.core, table, handle, 0) != Err(ObjectError::RightsDenied)
        || root.objects.read_value(&root.core, table, handle) != Ok(expected)
        || root.verify_invariants().is_err()
    {
        return Err(RegionError::Denied);
    }
    Ok(UserHandles {
        table,
        child,
        issued: handle,
    })
}

/// Check the returned value independently, without issuing another call.
fn verify_copy(
    root: &mut RegionRuntime,
    user: &UserHandles,
    expected: u64,
    returned: u64,
    replaced: Option<u64>,
) -> Result<(), RegionError> {
    let UserHandles {
        table,
        child,
        issued,
    } = *user;
    let copy = decode_handle(returned).map_err(|_| RegionError::Denied)?;
    let (original, _) = root
        .objects
        .authorize(&root.core, table, issued, None, MAILBOX_RIGHTS)?;
    let (rights, read_result) = if let Some(old) = replaced {
        let old = decode_handle(old).map_err(|_| RegionError::Denied)?;
        if copy.slot != old.slot
            || old.generation.0.checked_add(1) != Some(copy.generation.0)
            || root.objects.read_value(&root.core, table, old) != Err(ObjectError::StaleHandle)
        {
            return Err(RegionError::Denied);
        }
        (Rights::NONE, Err(ObjectError::RightsDenied))
    } else {
        (Rights::READ, Ok(expected))
    };
    let (entry, object) = root
        .objects
        .authorize(&root.core, table, copy, None, rights)?;
    if copy.slot == issued.slot
        || original.owner != child
        || original.rights != MAILBOX_RIGHTS
        || entry.owner != child
        || entry.object_id != original.object_id
        || entry.object_generation != original.object_generation
        || object.home != ROOT_REGION
        || entry.rights != rights
        || root.census().live_handles != 2
        || root.core.account(child)?.memory_local != USER_ENTRIES
        || root.objects.write_value(&root.core, table, copy, 0) != Err(ObjectError::RightsDenied)
        || root.objects.read_value(&root.core, table, copy) != read_result
        || root.objects.read_value(&root.core, table, issued) != Ok(expected)
        || root.verify_invariants().is_err()
    {
        return Err(RegionError::Denied);
    }
    Ok(())
}

/// After thread_exit and an idle dispatch, the supervisor closes the scope.
/// The explicit cancellation belongs to the scope, not the thread's exit code.
fn retire_user(
    root: &mut RegionRuntime,
    child: RegionId,
    budget: &mut AllocBudget,
) -> Result<(), RegionError> {
    let account = root.core.account(child)?;
    if account.cpu_spent != USER_CALLS
        || account.cpu_free != USER_ENTRIES
        || account.cpu_protected != Some(1)
        || account.memory_local != 0
        || root.census().live_handles != 0
    {
        return Err(RegionError::Busy);
    }
    for op in [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ] {
        if root.step(op, budget)? != RegionReply::Done {
            return Err(RegionError::WrongPhase);
        }
    }
    let outcome = RegionOutcome::Cancelled(CancelKind::User);
    let expected = RegionClosedEvent {
        region: child,
        parent: ROOT_REGION,
        returned_cost: 0,
        returned_cpu: USER_ENTRIES,
        returned_memory_guarantee: USER_GRANT.memory_guarantee,
        charged_cost_spent: 0,
        charged_cpu_spent: USER_CALLS + 1,
        outcome,
    };
    let closed = root.core.account(child)?;
    let tombstone = closed.tombstone.ok_or(RegionError::WrongPhase)?;
    if closed.phase != RegionPhase::Closed
        || tombstone.region != child
        || tombstone.parent != Some(ROOT_REGION)
        || tombstone.outcome != outcome
        || tombstone.historical_grant != USER_GRANT
        || tombstone.final_cpu_spent != expected.charged_cpu_spent
        || tombstone.leaked_obligations != 0
        || root.step(RegionOp::SpendCpu(child, 1), budget) != Err(RegionError::Closing)
        || root.step(RegionOp::Close(child), budget) != Err(RegionError::WrongPhase)
        || root.closed_events() != [expected]
    {
        return Err(RegionError::WrongPhase);
    }
    Ok(())
}

/// Each return from Frame represents one IRQ observed on the selected stack.
/// The ordinal belongs to that stack, not the scheduler. The timer advances
/// logical deadlines. No assumption about the host's clock frequency is made.
pub fn run(
    free_pages: usize,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    out: &mut dyn Write,
    fail_at: Option<usize>,
    user: Option<UserProgram<'_>>,
) -> Result<(), &'static str> {
    const REGION: &str = "reason=nucleus_region";
    const SCHED: &str = "reason=nucleus_schedule";
    const ACCOUNT: &str = "reason=nucleus_accounting";
    const TURNS: u64 = 4;
    const CPU: u64 = TURNS * DEFAULT_TIMESLICE_NS;
    if free_pages == 0 {
        return Err("reason=nucleus_no_memory");
    }
    let mut budget = AllocBudget {
        allocations: 0,
        fail_at,
    };
    let file = user.as_ref().and_then(|program| program.handoff);
    if let Some((seal, images)) = file {
        mount_handoff(seal, images, &mut budget)?;
    }
    let has_user = user.is_some();
    let grant = Budget {
        // Fund the receiver before refunding the workers' entry.
        cpu: CPU + 3 + if has_user { USER_GRANT.cpu } else { 0 },
        memory_guarantee: free_pages as u64,
        memory_limit: free_pages as u64,
        priority_ceiling: 7,
        ..Budget::cost(64)
    };
    let mut root =
        RegionRuntime::with_budget(grant, true, PAGE as u32, &mut budget).map_err(|_| REGION)?;
    let RegionReply::Handle(mailbox) = root
        .step(RegionOp::Create(ROOT_REGION, 0), &mut budget)
        .map_err(|_| REGION)?
    else {
        return Err(REGION);
    };
    let mut sched =
        Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).map_err(|_| SCHED)?;
    sched
        .add_group(1, 100, None, &mut budget)
        .map_err(|_| SCHED)?;
    let thread = |id, home_region, budget_ceiling, remaining_ns| ThreadSpec {
        id,
        home_region,
        group: 1,
        base_priority: 4,
        budget_ceiling,
        lane: LaneKind::Ready,
        deadline_ns: None,
        cancel_severity: 0,
        initial_cpu: 0,
        home_node: 0,
        pinned: true,
        budget: BudgetMode::Own {
            remaining_ns,
            exhaustion: ExhaustionPolicy::Fail,
        },
    };
    for id in 1..=2 {
        sched
            .spawn_thread(
                thread(id, ROOT_REGION, grant.priority_ceiling, CPU),
                &mut budget,
                &NoopYield,
            )
            .map_err(|_| SCHED)?;
    }
    let mut action = sched
        .dispatch_cpu(0, &mut budget, &NoopYield)
        .map_err(|_| SCHED)?;
    let mut visits = [0u64; 2];
    let mut previous = 0;
    for turn in 1..=TURNS {
        let DispatchAction::Switch {
            to,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(deadline),
            ..
        } = action
        else {
            return Err(SCHED);
        };
        if !(1..=2).contains(&to) || deadline != turn * DEFAULT_TIMESLICE_NS {
            return Err(SCHED);
        }
        let index = (to - 1) as usize;
        let ordinal = resume(index)?;
        visits[index] += 1;
        if ordinal != visits[index] || to != (turn - 1) % 2 + 1 {
            return Err("reason=nucleus_resume");
        }
        if root
            .step(RegionOp::Read(mailbox), &mut budget)
            .map_err(|_| REGION)?
            != RegionReply::Value(previous)
        {
            return Err(REGION);
        }
        previous = (to << 32) | ordinal;
        root.step(RegionOp::Write(mailbox, previous), &mut budget)
            .map_err(|_| REGION)?;
        let tick = sched
            .on_timer_tick(0, deadline, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        if tick.charged_ns != DEFAULT_TIMESLICE_NS {
            return Err(ACCOUNT);
        }
        root.step(
            RegionOp::SpendCpu(ROOT_REGION, tick.charged_ns),
            &mut budget,
        )
        .map_err(|_| ACCOUNT)?;
        action = tick.action;
    }
    for id in 1..=2 {
        if sched
            .exit_current(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?
            != id
        {
            return Err(SCHED);
        }
        let thread = sched.thread(id).map_err(|_| SCHED)?;
        if thread.state != ThreadState::Exited || thread.total_runtime_ns != CPU / 2 {
            return Err(ACCOUNT);
        }
        action = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
    }
    if root.step(RegionOp::Read(mailbox), &mut budget) != Ok(RegionReply::Value(previous))
        || root.census().live_handles != 1
    {
        return Err(REGION);
    }
    if !matches!(action, DispatchAction::Idle { .. }) {
        return Err(SCHED);
    }
    let workers = sched.threads_slice().len();
    if let Some(UserProgram { enter, .. }) = user {
        let handles =
            grant_mailbox(&mut root, mailbox, previous, &mut budget).map_err(|_| REGION)?;
        let UserHandles {
            table,
            child,
            issued,
        } = handles;
        let handle = encode_handle(issued).map_err(|_| REGION)?;
        sched
            .spawn_thread(
                thread(3, child, USER_GRANT.priority_ceiling, USER_CALLS),
                &mut budget,
                &NoopYield,
            )
            .map_err(|_| SCHED)?;
        let dispatch = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        let running = |sched: &Scheduler, action: &DispatchAction| {
            matches!(
                action,
                DispatchAction::Switch {
                    to: 3,
                    lane: LaneKind::Ready,
                    ..
                }
            ) && sched.thread(3).is_ok_and(|t| {
                t.home_region == child && matches!(t.state, ThreadState::Running { cpu: 0, .. })
            })
        };
        if !running(&sched, &dispatch) {
            return Err(SCHED);
        }
        let isolation = enter(UserStep::Isolation)?;
        let mut space = bind_user(isolation)?;
        if let Some((seal, images)) = file {
            let expected = UserStop {
                instruction: isolation
                    .instruction
                    .checked_add(fos_frame_api::trap::FILE_STORE)
                    .ok_or(GATEWAY)?,
                ..isolation
            };
            if enter(UserStep::BootFile)? != expected {
                return Err(GATEWAY);
            }
            // Recheck the protected bytes after the attempted user store.
            seal.verify_pages(images)?;
        }
        let mut dispatcher = GatewayDispatcher::new();
        let mut step = UserStep::Start { handle };
        loop {
            let stop = enter(step)?;
            let before = root.census();
            let outcome = dispatch_user(&mut dispatcher, &mut space, step, stop, |call| {
                if root
                    .step(RegionOp::SpendCpu(child, 1), &mut budget)
                    .is_err()
                {
                    return AbiOutcome::Err(AbiErr::BudgetExhausted);
                }
                match call {
                    THREAD_YIELD_ID => match sched.yield_current(0, 3, &mut budget, &NoopYield) {
                        Ok(next) if running(&sched, &next) => AbiOutcome::Ok(0),
                        _ => AbiOutcome::Err(AbiErr::BadState),
                    },
                    HANDLE_CLOSE_ID => root.native_handle_call(
                        child,
                        table,
                        stop.handle,
                        HandleOperation::Close,
                        &mut budget,
                    ),
                    HANDLE_DUPLICATE_ID => root.native_handle_call(
                        child,
                        table,
                        stop.handle,
                        HandleOperation::Duplicate(Rights::from_bits(stop.mask)),
                        &mut budget,
                    ),
                    HANDLE_REPLACE_ID => root.native_handle_call(
                        child,
                        table,
                        stop.handle,
                        HandleOperation::Replace(Rights::from_bits(stop.mask)),
                        &mut budget,
                    ),
                    THREAD_EXIT_ID => match sched.exit_current(0, &mut budget, &NoopYield) {
                        Ok(3) => AbiOutcome::Ok(0),
                        _ => AbiOutcome::Err(AbiErr::BadState),
                    },
                    _ => AbiOutcome::Err(AbiErr::NotImplemented),
                }
            })?;
            step = match (step, outcome) {
                (UserStep::Start { .. }, AbiOutcome::Ok(0)) => UserStep::AfterYield { handle },
                (UserStep::AfterYield { .. }, AbiOutcome::Ok(returned)) => {
                    verify_copy(&mut root, &handles, previous, returned, None)
                        .map_err(|_| REGION)?;
                    UserStep::AfterDuplicate { handle: returned }
                }
                (UserStep::AfterDuplicate { handle: old }, AbiOutcome::Ok(returned)) => {
                    verify_copy(&mut root, &handles, previous, returned, Some(old))
                        .map_err(|_| REGION)?;
                    UserStep::AfterReplace {
                        old,
                        handle: returned,
                    }
                }
                (UserStep::AfterReplace { old, handle }, AbiOutcome::Err(AbiErr::BadHandle))
                    if root.census() == before =>
                {
                    verify_copy(&mut root, &handles, previous, handle, Some(old))
                        .map_err(|_| REGION)?;
                    UserStep::AfterStaleCopy { handle }
                }
                (UserStep::AfterStaleCopy { .. }, AbiOutcome::Ok(0)) => {
                    let copy = decode_handle(stop.handle).map_err(|_| REGION)?;
                    if before.live_handles != 2
                        || root.census().live_handles != 1
                        || root.objects.read_value(&root.core, table, copy)
                            != Err(ObjectError::StaleHandle)
                        || root.objects.read_value(&root.core, table, issued) != Ok(previous)
                        || root.core.account(child).map_err(|_| ACCOUNT)?.memory_local != 1
                    {
                        return Err(REGION);
                    }
                    UserStep::AfterDuplicateClose { handle }
                }
                (UserStep::AfterDuplicateClose { .. }, AbiOutcome::Ok(0))
                    if before.live_handles == 1 && root.census().live_handles == 0 =>
                {
                    UserStep::AfterClose { handle }
                }
                (UserStep::AfterClose { .. }, AbiOutcome::Err(AbiErr::BadHandle))
                    if root.census() == before =>
                {
                    UserStep::AfterBadHandle
                }
                (UserStep::AfterBadHandle, AbiOutcome::Ok(0)) => break,
                (_, AbiOutcome::Err(AbiErr::BudgetExhausted)) => return Err(ACCOUNT),
                (UserStep::Start { .. } | UserStep::AfterBadHandle, _) => return Err(SCHED),
                _ => return Err(REGION),
            };
        }
        if dispatcher.privileged_dispatches() != USER_CALLS
            || sched.thread(3).map_err(|_| SCHED)?.state != ThreadState::Exited
            || !matches!(
                sched.dispatch_cpu(0, &mut budget, &NoopYield),
                Ok(DispatchAction::Idle { .. })
            )
        {
            return Err(SCHED);
        }
        retire_user(&mut root, child, &mut budget).map_err(|_| "reason=nucleus_retire")?;
        if root.objects.read_value(&root.core, table, issued) != Err(ObjectError::StaleHandle)
            || root.objects.owned_entry_count(child) != 0
        {
            return Err(REGION);
        }
    } else if root.step(RegionOp::Release(mailbox), &mut budget) != Ok(RegionReply::Done) {
        return Err(REGION);
    }
    let census = root.census();
    if root.step(RegionOp::Read(mailbox), &mut budget) != Err(RegionError::Stale)
        || census.live_handles != 0
        || census.live_regions != 1
        || census.closed_tombstones != usize::from(has_user)
        || census.active_guests != 0
        || census.reserved_obligations != 0
        || census.leaked_obligations != 0
        || census.active_consumers_on_revoked != 0
    {
        return Err(REGION);
    }
    let parent = root.core.account(ROOT_REGION).map_err(|_| ACCOUNT)?;
    let child_spend = if has_user { USER_CALLS + 1 } else { 0 };
    if parent.phase != RegionPhase::Open
        || parent.cpu_spent != CPU + child_spend
        || parent.cpu_free != 1 + USER_ENTRIES * u64::from(has_user)
        || parent.cpu_protected != Some(2)
        || parent.memory_unassigned != grant.memory_guarantee
        || root.verify_invariants().is_err()
    {
        return Err(ACCOUNT);
    }
    let turns = visits[0] + visits[1];
    if file.is_some() {
        out.write_str(" elf=1 bootfs=1 file=1")
            .map_err(|_| "reason=handoff_marker")?;
    }
    write!(
        out,
        " root={} workers={} turns={turns} resumes={} idle=1",
        census.live_regions,
        workers,
        turns - 2
    )
    .map_err(|_| "reason=nucleus_marker")?;
    if has_user {
        write!(
            out,
            " user=1 isolated=1 table=1 calls={USER_CALLS} dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1"
        )
        .map_err(|_| "reason=nucleus_marker")?;
    }
    Ok(())
}
