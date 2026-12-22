//! `NUC.03` (`fos-gmu0o.3.2`): Lock-sharded multicore per-CPU scheduler (`docs/spec/sched.md`,
//! `docs/spec/locking.md`, DEC-19, Doctrine C9).
//!
//! Zero global run-queue lock: every CPU `c` owns its own distinct
//! `IrqSpinLock<LocalRunQueue>` (`SCHED_QUEUE_LOCK_BASE + c`) and its own lock-free
//! atomic `StaticWakeInbox`. Work stealing uses non-blocking `try_lock` on one victim
//! queue while holding no local queue lock and drops the victim guard before touching
//! local state.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation on AP paths,
//! const-constructible for static BSS on both `x86_64` and `aarch64` guests as well as
//! deterministic multi-CPU lab campaigns.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use fos_frame_sync::{AlreadyMaskedIrq, IrqSpinLock, NoopYield};

use crate::{CpuTopology, SchedError};

/// Maximum logical CPUs supported by the static per-CPU SMP scheduler.
pub const MAX_SMP_CPUS: usize = 16;
/// Maximum concurrent threads tracked in one static SMP campaign/boot run.
pub const MAX_SMP_THREADS: usize = 64;
/// Capacity of each CPU's local run queue ring buffer.
pub const SMP_QUEUE_CAP: usize = 64;
/// Capacity of each CPU's lock-free remote wake inbox ring buffer.
pub const SMP_INBOX_CAP: usize = 64;
/// Number of independent kernel objects stamped for per-object linearizability.
pub const SMP_OBJECT_COUNT: usize = 3;
/// Per-object bounded history capacity for linearizability verification.
pub const OBJECT_LOG_CAP: usize = 256;

/// Base `LockClass::RunQueue` lock ID; CPU `c` owns `SCHED_QUEUE_LOCK_BASE + c`.
pub const SCHED_QUEUE_LOCK_BASE: u64 = 0x4E55_4330_3300_0000;
/// Base leaf `LockClass::IrqShared` lock ID for independent per-object history logs.
pub const OBJECT_LOG_LOCK_BASE: u64 = 0x4E55_4330_3301_0000;

const NO_CPU: usize = usize::MAX;
const EMPTY_SLOT: u16 = u16::MAX;

const STATE_INACTIVE: u8 = 0;
const STATE_QUEUED: u8 = 1;
const STATE_RUNNING: u8 = 2;
const STATE_DONE: u8 = 3;

/// One logical CPU entry translated from `FRM.07` discovered topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredCpu {
    pub logical_id: usize,
    pub hw_id: u32,
    pub cache_domain: u32,
    pub numa_node: u32,
    pub capacity: u32,
    pub online: bool,
}

impl DiscoveredCpu {
    pub const fn uniform(logical_id: usize, hw_id: u32, online: bool) -> Self {
        Self {
            logical_id,
            hw_id,
            cache_domain: 0,
            numa_node: 0,
            capacity: crate::NOMINAL_CAPACITY,
            online,
        }
    }

    pub const fn to_cpu_topology(self) -> CpuTopology {
        let mut t = CpuTopology::uniform(
            self.logical_id,
            self.cache_domain as usize,
            self.numa_node as usize,
        );
        t.capacity = if self.capacity == 0 {
            crate::NOMINAL_CAPACITY
        } else {
            self.capacity
        };
        t
    }
}

/// Result of mapping `FRM.07` discovered topology onto per-CPU run queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopologyMapReport {
    pub configured_cpus: usize,
    pub online_cpus: usize,
    pub offline_cpus: usize,
    pub unique_queue_locks: usize,
}

/// Seeded negative-control fault modes (`fos-gmu0o.3.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpFault {
    None,
    /// Drop one cross-CPU remote wake ticket during forced migration.
    DroppedWake,
    /// Attempt to enqueue an already-queued thread onto a second CPU's run queue.
    DoubleQueued,
    /// Perform an unlocked non-atomic read-modify-write on the shared work counter.
    UnlockedSharedCounter,
}

/// Independent kernel object families stamped for per-object linearizability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum LinearizableObject {
    Channel = 0,
    Port = 1,
    HandleSlot = 2,
}

impl LinearizableObject {
    pub const ALL: [Self; SMP_OBJECT_COUNT] = [Self::Channel, Self::Port, Self::HandleSlot];

    pub const fn from_index(idx: usize) -> Self {
        match idx % SMP_OBJECT_COUNT {
            0 => Self::Channel,
            1 => Self::Port,
            _ => Self::HandleSlot,
        }
    }
}

/// One serialized call/return observation on a single kernel object.
struct ObjectOpEntry {
    cpu: AtomicU16,
    thread_id: AtomicU16,
    seq: AtomicU32,
    call_stamp: AtomicU64,
    return_stamp: AtomicU64,
}

impl ObjectOpEntry {
    const fn empty() -> Self {
        Self {
            cpu: AtomicU16::new(0),
            thread_id: AtomicU16::new(0),
            seq: AtomicU32::new(0),
            call_stamp: AtomicU64::new(0),
            return_stamp: AtomicU64::new(0),
        }
    }
}

/// Per-object bounded history verified independently for linearizability.
struct ObjectHistoryState {
    len: AtomicUsize,
    overflowed: AtomicBool,
    next_seq: AtomicU32,
    entries: [ObjectOpEntry; OBJECT_LOG_CAP],
}

impl ObjectHistoryState {
    const fn new() -> Self {
        Self {
            len: AtomicUsize::new(0),
            overflowed: AtomicBool::new(false),
            next_seq: AtomicU32::new(0),
            entries: [const { ObjectOpEntry::empty() }; OBJECT_LOG_CAP],
        }
    }

    fn reset(&self) {
        self.len.store(0, Ordering::Relaxed);
        self.overflowed.store(false, Ordering::Relaxed);
        self.next_seq.store(0, Ordering::Relaxed);
    }

    fn record(
        &self,
        cpu: usize,
        tid: usize,
        call_stamp: u64,
        return_stamp: u64,
    ) -> u32 {
        let seq = self.next_seq.load(Ordering::Relaxed);
        self.next_seq.store(seq.saturating_add(1), Ordering::Relaxed);
        let idx = self.len.load(Ordering::Relaxed);
        if idx < OBJECT_LOG_CAP {
            let e = &self.entries[idx];
            e.cpu.store(cpu as u16, Ordering::Relaxed);
            e.thread_id.store(tid as u16, Ordering::Relaxed);
            e.seq.store(seq, Ordering::Relaxed);
            e.call_stamp.store(call_stamp, Ordering::Relaxed);
            e.return_stamp.store(return_stamp, Ordering::Relaxed);
            self.len.store(idx + 1, Ordering::Relaxed);
        } else {
            self.overflowed.store(true, Ordering::Relaxed);
        }
        seq
    }

    /// Check per-object linearizability:
    /// 1. Every recorded operation satisfies `call_stamp <= return_stamp` (wrap-safe).
    /// 2. Sequence numbers are strictly contiguous `0, 1, ..., len - 1`.
    /// 3. Serialization order respects real-time precedence: for every `i < j`,
    ///    `entries[i].call_stamp <= entries[j].return_stamp` and the linearization
    ///    point committed inside the object's leaf lock stays monotonic.
    fn is_linearizable(&self) -> (bool, usize) {
        let len = self.len.load(Ordering::Relaxed);
        let mut max_return_seen = 0u64;
        let mut have_prev = false;
        for (i, e) in self.entries.iter().enumerate().take(len) {
            let seq = e.seq.load(Ordering::Relaxed) as usize;
            let call = e.call_stamp.load(Ordering::Relaxed);
            let ret = e.return_stamp.load(Ordering::Relaxed);
            if seq != i {
                return (false, len);
            }
            if ret.wrapping_sub(call) >= (1u64 << 63) {
                return (false, len);
            }
            if have_prev && ret.wrapping_sub(max_return_seen) >= (1u64 << 63) {
                // Under strict leaf-lock serialization where return_stamp is read inside/at
                // release with a monotonic cross-CPU clock, return stamps cannot move backward.
                return (false, len);
            }
            if !have_prev || ret.wrapping_sub(max_return_seen) < (1u64 << 63) {
                max_return_seen = ret;
                have_prev = true;
            }
        }
        (!self.overflowed.load(Ordering::Relaxed), len)
    }
}

/// Fixed-capacity per-CPU FIFO run queue owned exclusively by one `IrqSpinLock`.
struct LocalRunQueue {
    ring: [AtomicU16; SMP_QUEUE_CAP],
    head: AtomicUsize,
    len: AtomicUsize,
}

impl LocalRunQueue {
    const fn new() -> Self {
        Self {
            ring: [const { AtomicU16::new(EMPTY_SLOT) }; SMP_QUEUE_CAP],
            head: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
        }
    }

    fn clear(&self) {
        self.head.store(0, Ordering::Relaxed);
        self.len.store(0, Ordering::Relaxed);
        for slot in &self.ring {
            slot.store(EMPTY_SLOT, Ordering::Relaxed);
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn push_back(&self, tid: u16) -> bool {
        let len = self.len.load(Ordering::Relaxed);
        if len >= SMP_QUEUE_CAP {
            return false;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = (head + len) % SMP_QUEUE_CAP;
        self.ring[tail].store(tid, Ordering::Relaxed);
        self.len.store(len + 1, Ordering::Relaxed);
        true
    }

    fn pop_front(&self) -> Option<u16> {
        let len = self.len.load(Ordering::Relaxed);
        if len == 0 {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tid = self.ring[head].swap(EMPTY_SLOT, Ordering::Relaxed);
        self.head.store((head + 1) % SMP_QUEUE_CAP, Ordering::Relaxed);
        self.len.store(len - 1, Ordering::Relaxed);
        (tid != EMPTY_SLOT).then_some(tid)
    }

    /// Pop from the tail the last stealable entry (`can_steal(tid) == true`),
    /// preserving FIFO order and respecting `NUC.03` pinned/unstealable thread flags.
    fn pop_back_steal_where<F: Fn(u16) -> bool>(&self, can_steal: F) -> Option<u16> {
        let len = self.len.load(Ordering::Relaxed);
        if len == 0 {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        let mut offset = len;
        while offset > 0 {
            offset -= 1;
            let idx = (head + offset) % SMP_QUEUE_CAP;
            let tid = self.ring[idx].load(Ordering::Relaxed);
            if tid != EMPTY_SLOT && can_steal(tid) {
                for pos in offset..(len - 1) {
                    let dst = (head + pos) % SMP_QUEUE_CAP;
                    let src = (head + pos + 1) % SMP_QUEUE_CAP;
                    let moved = self.ring[src].load(Ordering::Relaxed);
                    self.ring[dst].store(moved, Ordering::Relaxed);
                }
                let tail = (head + len - 1) % SMP_QUEUE_CAP;
                self.ring[tail].store(EMPTY_SLOT, Ordering::Relaxed);
                self.len.store(len - 1, Ordering::Relaxed);
                return Some(tid);
            }
        }
        None
    }
}

/// Lock-free bounded MPSC remote wake inbox for one CPU (no remote run-queue lock!).
struct StaticWakeInbox {
    slots: [AtomicU32; SMP_INBOX_CAP],
    ready: [AtomicBool; SMP_INBOX_CAP],
    write_pos: AtomicUsize,
    read_pos: AtomicUsize,
}

impl StaticWakeInbox {
    const fn new() -> Self {
        Self {
            slots: [const { AtomicU32::new(0) }; SMP_INBOX_CAP],
            ready: [const { AtomicBool::new(false) }; SMP_INBOX_CAP],
            write_pos: AtomicUsize::new(0),
            read_pos: AtomicUsize::new(0),
        }
    }

    fn clear(&self) {
        self.write_pos.store(0, Ordering::Relaxed);
        self.read_pos.store(0, Ordering::Relaxed);
        for slot in &self.slots {
            slot.store(0, Ordering::Relaxed);
        }
        for flag in &self.ready {
            flag.store(false, Ordering::Relaxed);
        }
    }

    /// Lock-free producer post from any CPU (`MPSC`).
    fn push(&self, tid: u16, generation: u16) -> bool {
        let ticket = ((generation as u32) << 16) | (tid as u32);
        let mut w = self.write_pos.load(Ordering::Acquire);
        loop {
            let r = self.read_pos.load(Ordering::Acquire);
            if w.wrapping_sub(r) >= SMP_INBOX_CAP {
                return false;
            }
            match self.write_pos.compare_exchange_weak(
                w,
                w.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(claimed) => {
                    let idx = claimed % SMP_INBOX_CAP;
                    self.slots[idx].store(ticket, Ordering::Relaxed);
                    self.ready[idx].store(true, Ordering::Release);
                    return true;
                }
                Err(actual) => w = actual,
            }
        }
    }

    /// Single-consumer pop on the owning CPU.
    fn pop(&self) -> Option<(u16, u16)> {
        let r = self.read_pos.load(Ordering::Relaxed);
        let idx = r % SMP_INBOX_CAP;
        if !self.ready[idx].load(Ordering::Acquire) {
            return None;
        }
        let ticket = self.slots[idx].load(Ordering::Relaxed);
        self.ready[idx].store(false, Ordering::Release);
        self.read_pos.store(r.wrapping_add(1), Ordering::Release);
        Some(((ticket & 0xFFFF) as u16, ((ticket >> 16) & 0xFFFF) as u16))
    }
}

/// Complete CPU-owned scheduling slot: ONE distinct run-queue lock + ONE lock-free inbox.
struct PerCpuSchedSlot {
    hw_id: AtomicU32,
    cache_domain: AtomicU32,
    numa_node: AtomicU32,
    capacity: AtomicU32,
    online: AtomicBool,
    queue: IrqSpinLock<LocalRunQueue>,
    inbox: StaticWakeInbox,
    wake_pending: AtomicBool,
    dispatches: AtomicU64,
    steals_in: AtomicU64,
    steals_out: AtomicU64,
    migrations_in: AtomicU64,
    inbox_wakes: AtomicU64,
    idle_polls: AtomicU64,
    timer_ticks: AtomicU64,
}

impl PerCpuSchedSlot {
    const fn new(cpu_id: usize) -> Self {
        Self {
            hw_id: AtomicU32::new(cpu_id as u32),
            cache_domain: AtomicU32::new(0),
            numa_node: AtomicU32::new(0),
            capacity: AtomicU32::new(crate::NOMINAL_CAPACITY),
            online: AtomicBool::new(false),
            queue: IrqSpinLock::new(
                SCHED_QUEUE_LOCK_BASE + cpu_id as u64,
                LocalRunQueue::new(),
            ),
            inbox: StaticWakeInbox::new(),
            wake_pending: AtomicBool::new(false),
            dispatches: AtomicU64::new(0),
            steals_in: AtomicU64::new(0),
            steals_out: AtomicU64::new(0),
            migrations_in: AtomicU64::new(0),
            inbox_wakes: AtomicU64::new(0),
            idle_polls: AtomicU64::new(0),
            timer_ticks: AtomicU64::new(0),
        }
    }

    fn reset(&self, cpu: DiscoveredCpu) {
        self.hw_id.store(cpu.hw_id, Ordering::Relaxed);
        self.cache_domain.store(cpu.cache_domain, Ordering::Relaxed);
        self.numa_node.store(cpu.numa_node, Ordering::Relaxed);
        self.capacity.store(
            if cpu.capacity == 0 {
                crate::NOMINAL_CAPACITY
            } else {
                cpu.capacity
            },
            Ordering::Relaxed,
        );
        self.online.store(cpu.online, Ordering::Relaxed);
        let q = self.queue.lock(0, &AlreadyMaskedIrq, &NoopYield);
        q.clear();
        drop(q);
        self.inbox.clear();
        self.wake_pending.store(false, Ordering::Relaxed);
        self.dispatches.store(0, Ordering::Relaxed);
        self.steals_in.store(0, Ordering::Relaxed);
        self.steals_out.store(0, Ordering::Relaxed);
        self.migrations_in.store(0, Ordering::Relaxed);
        self.inbox_wakes.store(0, Ordering::Relaxed);
        self.idle_polls.store(0, Ordering::Relaxed);
        self.timer_ticks.store(0, Ordering::Relaxed);
    }
}

/// Thread slot carrying atomic membership state and 4-word migration register pattern.
struct SmpThreadSlot {
    state: AtomicU8,
    pinned: AtomicBool,
    enqueued_cpu: AtomicUsize,
    last_cpu: AtomicUsize,
    migrate_to: AtomicUsize,
    migrate_done: AtomicBool,
    wake_gen: AtomicU16,
    work_target: AtomicU32,
    work_done: AtomicU32,
    migrations: AtomicU32,
    reg_pattern: [AtomicU64; 4],
}

impl SmpThreadSlot {
    const fn empty() -> Self {
        Self {
            state: AtomicU8::new(STATE_INACTIVE),
            pinned: AtomicBool::new(false),
            enqueued_cpu: AtomicUsize::new(NO_CPU),
            last_cpu: AtomicUsize::new(NO_CPU),
            migrate_to: AtomicUsize::new(NO_CPU),
            migrate_done: AtomicBool::new(false),
            wake_gen: AtomicU16::new(0),
            work_target: AtomicU32::new(0),
            work_done: AtomicU32::new(0),
            migrations: AtomicU32::new(0),
            reg_pattern: [const { AtomicU64::new(0) }; 4],
        }
    }

    const fn expected_pattern(tid: usize) -> [u64; 4] {
        let salt = (tid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        [
            0xA5A5_0001_5A5A_1001u64 ^ salt,
            0x5A5A_0002_A5A5_2002u64 ^ salt.rotate_left(13),
            0xC3C3_0003_3C3C_3003u64 ^ salt.rotate_left(29),
            0x3C3C_0004_C3C3_4004u64 ^ salt.rotate_left(47),
        ]
    }

    fn init(
        &self,
        tid: usize,
        initial_cpu: usize,
        migrate_to: usize,
        work_target: u32,
        pinned: bool,
    ) {
        self.state.store(STATE_INACTIVE, Ordering::Relaxed);
        self.pinned.store(pinned, Ordering::Relaxed);
        self.enqueued_cpu.store(NO_CPU, Ordering::Relaxed);
        self.last_cpu.store(initial_cpu, Ordering::Relaxed);
        self.migrate_to.store(migrate_to, Ordering::Relaxed);
        self.migrate_done.store(false, Ordering::Relaxed);
        self.wake_gen.store(1, Ordering::Relaxed);
        self.work_target.store(work_target, Ordering::Relaxed);
        self.work_done.store(0, Ordering::Relaxed);
        self.migrations.store(0, Ordering::Relaxed);
        let pat = Self::expected_pattern(tid);
        for (slot, val) in self.reg_pattern.iter().zip(pat) {
            slot.store(val, Ordering::Relaxed);
        }
    }

    fn check_pattern(&self, tid: usize) -> bool {
        let expected = Self::expected_pattern(tid);
        self.reg_pattern
            .iter()
            .zip(expected)
            .all(|(slot, want)| slot.load(Ordering::Acquire) == want)
    }
}

/// Summary emitted after a multicore SMP scheduling campaign or live boot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmpSchedSummary {
    pub configured_cpus: usize,
    pub online_cpus: usize,
    pub offline_cpus: usize,
    pub unique_queue_locks: usize,
    pub threads_submitted: usize,
    pub threads_done: usize,
    pub work_submitted: u64,
    pub work_completed: u64,
    pub shared_counter: u64,
    pub active_online_cpus: usize,
    pub min_online_dispatches: u64,
    pub total_dispatches: u64,
    pub offline_dispatches: u64,
    pub steals: u64,
    pub migrations: u64,
    pub inbox_wakes: u64,
    pub dropped_wakes: u64,
    pub double_queue_violations: u64,
    pub reg_corruptions: u64,
    pub linearizable_objects: usize,
    pub object_ops_total: usize,
    pub queue_lock_acquires: u64,
    pub queue_lock_contended: u64,
}

impl SmpSchedSummary {
    pub const fn passed(&self) -> bool {
        self.online_cpus >= 1
            && self.unique_queue_locks == self.configured_cpus
            && self.active_online_cpus == self.online_cpus
            && self.min_online_dispatches >= 1
            && self.offline_dispatches == 0
            && self.threads_submitted > 0
            && self.threads_done == self.threads_submitted
            && self.work_completed == self.work_submitted
            && self.shared_counter == self.work_submitted
            && self.dropped_wakes == 0
            && self.double_queue_violations == 0
            && self.reg_corruptions == 0
            && self.linearizable_objects == SMP_OBJECT_COUNT
            && (self.online_cpus < 2 || self.migrations > 0)
    }
}

/// Lock-sharded multicore Nucleus scheduler (`fos-gmu0o.3.2`).
///
/// Const-constructible so `fos-boot` can place a single static instance in BSS
/// while every CPU operates exclusively on its own per-CPU `IrqSpinLock` and
/// lock-free `StaticWakeInbox` (zero global run-queue lock).
pub struct SmpScheduler {
    configured_cpus: AtomicUsize,
    online_cpus: AtomicUsize,
    offline_cpus: AtomicUsize,
    thread_count: AtomicUsize,
    threads_done: AtomicUsize,
    work_submitted: AtomicU64,
    work_completed: AtomicU64,
    shared_counter: AtomicU64,
    dropped_wakes: AtomicU64,
    double_queue_violations: AtomicU64,
    reg_corruptions: AtomicU64,
    fault_mode: AtomicU8,
    fault_fired: AtomicBool,
    cpus: [PerCpuSchedSlot; MAX_SMP_CPUS],
    threads: [SmpThreadSlot; MAX_SMP_THREADS],
    objects: [IrqSpinLock<ObjectHistoryState>; SMP_OBJECT_COUNT],
}

impl SmpScheduler {
    pub const fn new_static() -> Self {
        Self {
            configured_cpus: AtomicUsize::new(1),
            online_cpus: AtomicUsize::new(1),
            offline_cpus: AtomicUsize::new(0),
            thread_count: AtomicUsize::new(0),
            threads_done: AtomicUsize::new(0),
            work_submitted: AtomicU64::new(0),
            work_completed: AtomicU64::new(0),
            shared_counter: AtomicU64::new(0),
            dropped_wakes: AtomicU64::new(0),
            double_queue_violations: AtomicU64::new(0),
            reg_corruptions: AtomicU64::new(0),
            fault_mode: AtomicU8::new(0),
            fault_fired: AtomicBool::new(false),
            cpus: [
                PerCpuSchedSlot::new(0),
                PerCpuSchedSlot::new(1),
                PerCpuSchedSlot::new(2),
                PerCpuSchedSlot::new(3),
                PerCpuSchedSlot::new(4),
                PerCpuSchedSlot::new(5),
                PerCpuSchedSlot::new(6),
                PerCpuSchedSlot::new(7),
                PerCpuSchedSlot::new(8),
                PerCpuSchedSlot::new(9),
                PerCpuSchedSlot::new(10),
                PerCpuSchedSlot::new(11),
                PerCpuSchedSlot::new(12),
                PerCpuSchedSlot::new(13),
                PerCpuSchedSlot::new(14),
                PerCpuSchedSlot::new(15),
            ],
            threads: [const { SmpThreadSlot::empty() }; MAX_SMP_THREADS],
            objects: [
                IrqSpinLock::new(OBJECT_LOG_LOCK_BASE, ObjectHistoryState::new()),
                IrqSpinLock::new(OBJECT_LOG_LOCK_BASE + 1, ObjectHistoryState::new()),
                IrqSpinLock::new(OBJECT_LOG_LOCK_BASE + 2, ObjectHistoryState::new()),
            ],
        }
    }

    /// Return the distinct per-CPU run-queue lock ID for `cpu_id`.
    pub fn queue_lock_id(&self, cpu_id: usize) -> Option<u64> {
        let n = self.configured_cpus.load(Ordering::Acquire);
        (cpu_id < n).then(|| self.cpus[cpu_id].queue.lock_id())
    }

    /// Configure per-CPU run queues from `FRM.07` discovered topology.
    /// Offline CPUs are tolerated, recorded, and never assigned runnable work.
    pub fn configure_topology(&self, discovered: &[DiscoveredCpu]) -> Result<TopologyMapReport, SchedError> {
        if discovered.is_empty() || discovered.len() > MAX_SMP_CPUS {
            return Err(SchedError::InvalidCpuCount);
        }
        let mut online = 0usize;
        let mut offline = 0usize;
        for (idx, &cpu) in discovered.iter().enumerate() {
            if cpu.logical_id != idx {
                return Err(SchedError::InvalidCpu);
            }
            self.cpus[idx].reset(cpu);
            if cpu.online {
                online += 1;
            } else {
                offline += 1;
            }
        }
        if online == 0 || !discovered[0].online {
            return Err(SchedError::InvalidCpu);
        }
        self.configured_cpus.store(discovered.len(), Ordering::Release);
        self.online_cpus.store(online, Ordering::Release);
        self.offline_cpus.store(offline, Ordering::Release);
        self.thread_count.store(0, Ordering::Release);
        self.threads_done.store(0, Ordering::Release);
        self.work_submitted.store(0, Ordering::Release);
        self.work_completed.store(0, Ordering::Release);
        self.shared_counter.store(0, Ordering::Release);
        self.dropped_wakes.store(0, Ordering::Release);
        self.double_queue_violations.store(0, Ordering::Release);
        self.reg_corruptions.store(0, Ordering::Release);
        self.fault_mode.store(0, Ordering::Release);
        self.fault_fired.store(false, Ordering::Release);
        for slot in &self.threads {
            slot.state.store(STATE_INACTIVE, Ordering::Relaxed);
            slot.enqueued_cpu.store(NO_CPU, Ordering::Relaxed);
        }
        for obj in &self.objects {
            let g = obj.lock(0, &AlreadyMaskedIrq, &NoopYield);
            g.reset();
        }
        Ok(TopologyMapReport {
            configured_cpus: discovered.len(),
            online_cpus: online,
            offline_cpus: offline,
            unique_queue_locks: discovered.len(),
        })
    }

    fn fault(&self) -> SmpFault {
        match self.fault_mode.load(Ordering::Acquire) {
            1 => SmpFault::DroppedWake,
            2 => SmpFault::DoubleQueued,
            3 => SmpFault::UnlockedSharedCounter,
            _ => SmpFault::None,
        }
    }

    /// Submit a deterministic multi-CPU workload across all currently online CPUs.
    /// Half of each CPU's initial threads are placed on CPU 0 (when `online_cpus >= 2`)
    /// so secondary CPUs exercise both local dispatch, forced migration via lock-free
    /// remote inbox wake, and DEC-19 try-lock work stealing.
    pub fn submit_work_program(
        &self,
        threads_per_online_cpu: usize,
        units_per_thread: u32,
        fault: SmpFault,
    ) -> Result<u64, SchedError> {
        let configured = self.configured_cpus.load(Ordering::Acquire);
        let mut online_list = [0usize; MAX_SMP_CPUS];
        let mut online_len = 0usize;
        for (c, slot) in self.cpus.iter().enumerate().take(configured) {
            if slot.online.load(Ordering::Acquire) {
                online_list[online_len] = c;
                online_len += 1;
            }
        }
        if online_len == 0 || threads_per_online_cpu == 0 || units_per_thread == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        let total_threads = online_len.saturating_mul(threads_per_online_cpu);
        if total_threads > MAX_SMP_THREADS {
            return Err(SchedError::InvalidCapacity);
        }
        self.fault_mode.store(
            match fault {
                SmpFault::None => 0,
                SmpFault::DroppedWake => 1,
                SmpFault::DoubleQueued => 2,
                SmpFault::UnlockedSharedCounter => 3,
            },
            Ordering::Release,
        );
        self.fault_fired.store(false, Ordering::Release);

        let mut submitted_work = 0u64;
        let mut tid = 0usize;
        for (pos, &cpu) in online_list.iter().enumerate().take(online_len) {
            let next_cpu = online_list[(pos + 1) % online_len];
            for k in 0..threads_per_online_cpu {
                // Place first thread pinned/unstealable directly on `cpu` (proves `cpu`
                // genuinely runs scheduled threads and prevents eager theft under TCG),
                // and second thread unpinned on CPU 0 when `online_len >= 2` so peers steal!
                let pinned = k == 0;
                let initial_cpu = if k % 2 == 1 && online_len >= 2 {
                    online_list[0]
                } else {
                    cpu
                };
                self.threads[tid].init(tid, initial_cpu, next_cpu, units_per_thread, pinned);
                self.enqueue_local_checked(initial_cpu, tid, 0)?;
                submitted_work = submitted_work.saturating_add(u64::from(units_per_thread));
                tid += 1;
            }
        }
        self.thread_count.store(total_threads, Ordering::Release);
        self.work_submitted.store(submitted_work, Ordering::Release);
        Ok(submitted_work)
    }

    fn enqueue_local_checked(&self, target_cpu: usize, tid: usize, caller_cpu: usize) -> Result<(), SchedError> {
        let slot = &self.threads[tid];
        let prev = slot.state.swap(STATE_QUEUED, Ordering::AcqRel);
        if prev == STATE_QUEUED {
            self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
            return Err(SchedError::WrongState);
        }
        let prev_cpu = slot.enqueued_cpu.swap(target_cpu, Ordering::AcqRel);
        if prev_cpu != NO_CPU {
            self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
            return Err(SchedError::WrongState);
        }
        let q = self.cpus[target_cpu].queue.lock(caller_cpu, &AlreadyMaskedIrq, &NoopYield);
        if !q.push_back(tid as u16) {
            return Err(SchedError::InboxFull);
        }
        Ok(())
    }

    /// Post a lock-free remote wake to `target_cpu`'s inbox without touching `target_cpu`'s queue lock.
    fn post_remote_wake(&self, target_cpu: usize, tid: usize) -> bool {
        if !self.cpus[target_cpu].online.load(Ordering::Acquire) {
            return false;
        }
        if self.fault() == SmpFault::DroppedWake
            && self
                .fault_fired
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.dropped_wakes.fetch_add(1, Ordering::AcqRel);
            return false;
        }
        let generation = self.threads[tid]
            .wake_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if self.cpus[target_cpu].inbox.push(tid as u16, generation) {
            self.cpus[target_cpu].wake_pending.store(true, Ordering::Release);
            true
        } else {
            self.dropped_wakes.fetch_add(1, Ordering::AcqRel);
            false
        }
    }

    /// Drain this CPU's lock-free remote wake inbox into ONLY this CPU's local run queue.
    fn drain_inbox(&self, cpu_id: usize) -> usize {
        let mut drained = 0usize;
        let me = &self.cpus[cpu_id];
        me.wake_pending.store(false, Ordering::Release);
        while let Some((tid_u16, _gen)) = me.inbox.pop() {
            let tid = tid_u16 as usize;
            if tid >= MAX_SMP_THREADS {
                continue;
            }
            let t = &self.threads[tid];
            if t.state.load(Ordering::Acquire) == STATE_DONE {
                continue;
            }
            let prev = t.enqueued_cpu.swap(cpu_id, Ordering::AcqRel);
            if prev != NO_CPU {
                self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
                continue;
            }
            t.state.store(STATE_QUEUED, Ordering::Release);
            let q = me.queue.lock(cpu_id, &AlreadyMaskedIrq, &NoopYield);
            let pushed = q.push_back(tid_u16);
            debug_assert!(pushed, "per-CPU SMP queue capacity exceeds MAX_SMP_THREADS");
            drop(q);
            me.inbox_wakes.fetch_add(1, Ordering::Relaxed);
            if t.last_cpu.load(Ordering::Acquire) != cpu_id {
                me.migrations_in.fetch_add(1, Ordering::Relaxed);
                t.migrations.fetch_add(1, Ordering::Relaxed);
            }
            drained += 1;
        }
        drained
    }

    /// DEC-19 topology-aware work stealing: never holds two run-queue locks.
    /// Tries same cache domain -> same NUMA node -> remote online peers with non-blocking `try_lock`.
    fn try_steal_one(&self, thief_cpu: usize) -> Option<usize> {
        let n = self.configured_cpus.load(Ordering::Acquire);
        if n < 2 {
            return None;
        }
        let my_cache = self.cpus[thief_cpu].cache_domain.load(Ordering::Relaxed);
        let my_numa = self.cpus[thief_cpu].numa_node.load(Ordering::Relaxed);

        for pass in 0..3 {
            for offset in 1..n {
                let victim = (thief_cpu + offset) % n;
                let vslot = &self.cpus[victim];
                if !vslot.online.load(Ordering::Acquire) {
                    continue;
                }
                let same_cache = vslot.cache_domain.load(Ordering::Relaxed) == my_cache;
                let same_numa = vslot.numa_node.load(Ordering::Relaxed) == my_numa;
                let matches = match pass {
                    0 => same_cache,
                    1 => !same_cache && same_numa,
                    _ => !same_cache && !same_numa,
                };
                if !matches {
                    continue;
                }
                let Some(vq) = vslot.queue.try_lock(thief_cpu, &AlreadyMaskedIrq) else {
                    continue;
                };
                let stolen = if vq.len() > 0 {
                    vq.pop_back_steal_where(|tid| {
                        let idx = tid as usize;
                        idx < MAX_SMP_THREADS && !self.threads[idx].pinned.load(Ordering::Acquire)
                    })
                } else {
                    None
                };
                // Drop victim lock IMMEDIATELY before touching thread/thief state (DEC-19).
                drop(vq);
                if let Some(tid_u16) = stolen {
                    let tid = tid_u16 as usize;
                    let t = &self.threads[tid];
                    if t.enqueued_cpu
                        .compare_exchange(victim, NO_CPU, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
                    }
                    vslot.steals_out.fetch_add(1, Ordering::Relaxed);
                    self.cpus[thief_cpu].steals_in.fetch_add(1, Ordering::Relaxed);
                    t.migrations.fetch_add(1, Ordering::Relaxed);
                    return Some(tid);
                }
            }
        }
        None
    }

    /// Execute one bounded dispatch/idle step on `cpu_id`. Returns `true` if all
    /// submitted threads have completed (so the CPU may exit its boot/lab loop).
    pub fn step_cpu<FClock: FnMut() -> u64>(&self, cpu_id: usize, read_clock: &mut FClock) -> bool {
        let configured = self.configured_cpus.load(Ordering::Acquire);
        if cpu_id >= configured || !self.cpus[cpu_id].online.load(Ordering::Acquire) {
            return true;
        }
        let me = &self.cpus[cpu_id];
        me.timer_ticks.fetch_add(1, Ordering::Relaxed);

        // 1. Always drain lock-free remote wake inbox before dispatch/idle.
        let _ = self.drain_inbox(cpu_id);

        // 2. Pop local runnable thread under ONLY local queue lock.
        let local_tid = {
            let q = me.queue.lock(cpu_id, &AlreadyMaskedIrq, &NoopYield);
            q.pop_front().map(|tid| tid as usize)
        };
        let next_tid = if let Some(tid) = local_tid {
            let t = &self.threads[tid];
            if t.enqueued_cpu
                .compare_exchange(cpu_id, NO_CPU, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
            }
            Some(tid)
        } else {
            // 3. No local runnable thread -> DEC-19 try-lock steal from one victim.
            self.try_steal_one(cpu_id)
        };

        let Some(tid) = next_tid else {
            me.idle_polls.fetch_add(1, Ordering::Relaxed);
            return self.all_threads_done();
        };

        // 4. Execute one work quantum for `tid` on `cpu_id`.
        let t = &self.threads[tid];
        let prev_state = t.state.swap(STATE_RUNNING, Ordering::AcqRel);
        if prev_state == STATE_RUNNING {
            self.double_queue_violations.fetch_add(1, Ordering::AcqRel);
        }
        me.dispatches.fetch_add(1, Ordering::Relaxed);
        t.last_cpu.store(cpu_id, Ordering::Release);

        // Verify 4-word register pattern survived any migration bit-for-bit.
        if !t.check_pattern(tid) {
            self.reg_corruptions.fetch_add(1, Ordering::AcqRel);
        }

        // Perform one per-object linearizable operation with call/return stamps
        // (NO run-queue lock is held here; only the single object's leaf lock).
        let obj_idx = tid % SMP_OBJECT_COUNT;
        let call_stamp = read_clock();
        {
            let obj = self.objects[obj_idx].lock(cpu_id, &AlreadyMaskedIrq, &NoopYield);
            let return_stamp = read_clock();
            let _recorded = obj.record(cpu_id, tid, call_stamp, return_stamp);
        }

        // Account work unit cleanly (or inject UnlockedSharedCounter fault control).
        let done_units = t.work_done.fetch_add(1, Ordering::AcqRel) + 1;
        self.work_completed.fetch_add(1, Ordering::AcqRel);
        if self.fault() == SmpFault::UnlockedSharedCounter
            && self
                .fault_fired
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            // Simulate a lost update from an unlocked non-atomic RMW counter.
            let stale = self.shared_counter.load(Ordering::Relaxed);
            self.shared_counter.store(stale, Ordering::Relaxed);
        } else {
            self.shared_counter.fetch_add(1, Ordering::AcqRel);
        }

        let target = t.work_target.load(Ordering::Acquire);
        if done_units >= target {
            t.state.store(STATE_DONE, Ordering::Release);
            self.threads_done.fetch_add(1, Ordering::AcqRel);
            return self.all_threads_done();
        }

        // Negative control: intentionally attempt queuing the same thread on two CPUs.
        if self.fault() == SmpFault::DoubleQueued
            && self
                .fault_fired
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let peer = (cpu_id + 1) % configured;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "DoubleQueued negative-control fault deliberately double-queues a thread across two CPUs"
            )]
            let _ = self.enqueue_local_checked(cpu_id, tid, cpu_id);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "DoubleQueued negative-control fault deliberately double-queues a thread across two CPUs"
            )]
            let _ = self.enqueue_local_checked(peer, tid, cpu_id);
            return self.all_threads_done();
        }

        // Halfway through work, perform a forced cross-CPU migration via lock-free remote inbox!
        let migrate_target = t.migrate_to.load(Ordering::Acquire);
        if done_units == target / 2
            && migrate_target < configured
            && migrate_target != cpu_id
            && self.cpus[migrate_target].online.load(Ordering::Acquire)
            && t.migrate_done
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            t.pinned.store(false, Ordering::Release);
            t.state.store(STATE_QUEUED, Ordering::Release);
            let _posted = self.post_remote_wake(migrate_target, tid);
        } else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "requeueing active thread onto its own CPU; double-queue/capacity errors are already tracked in double_queue_violations"
            )]
            let _ = self.enqueue_local_checked(cpu_id, tid, cpu_id);
        }

        self.all_threads_done()
    }

    pub fn all_threads_done(&self) -> bool {
        let total = self.thread_count.load(Ordering::Acquire);
        total > 0 && self.threads_done.load(Ordering::Acquire) >= total
    }

    /// Run `cpu_id`'s bounded per-CPU idle/dispatch loop until all submitted threads finish
    /// (or `max_idle_spins` elapses, e.g. under `SmpFault::DroppedWake`).
    pub fn run_cpu_loop<FClock: FnMut() -> u64, FYield: FnMut()>(
        &self,
        cpu_id: usize,
        max_idle_spins: u32,
        mut read_clock: FClock,
        mut yield_cpu: FYield,
    ) {
        let mut idle_streak = 0u32;
        while !self.all_threads_done() && idle_streak < max_idle_spins {
            let before = self.cpus[cpu_id].dispatches.load(Ordering::Relaxed);
            if self.step_cpu(cpu_id, &mut read_clock) {
                break;
            }
            let after = self.cpus[cpu_id].dispatches.load(Ordering::Relaxed);
            if after == before {
                idle_streak += 1;
                yield_cpu();
            } else {
                idle_streak = 0;
            }
        }
    }

    /// Aggregate bounded summary across all configured CPUs and per-object histories.
    pub fn summary(&self) -> SmpSchedSummary {
        let configured = self.configured_cpus.load(Ordering::Acquire);
        let online_cpus = self.online_cpus.load(Ordering::Acquire);
        let offline_cpus = self.offline_cpus.load(Ordering::Acquire);

        let mut active_online = 0usize;
        let mut min_online_dispatches = if online_cpus > 0 { u64::MAX } else { 0 };
        let mut total_dispatches = 0u64;
        let mut offline_dispatches = 0u64;
        let mut steals = 0u64;
        let mut inbox_wakes = 0u64;
        let mut queue_lock_acquires = 0u64;
        let mut queue_lock_contended = 0u64;
        let mut unique_queue_locks = 0usize;

        for c in 0..configured {
            let slot = &self.cpus[c];
            // Verify distinct queue lock ID per CPU (never shared across two queues!).
            let lid = slot.queue.lock_id();
            let dup = (0..c).any(|prev| self.cpus[prev].queue.lock_id() == lid);
            if !dup {
                unique_queue_locks += 1;
            }
            let d = slot.dispatches.load(Ordering::Acquire);
            total_dispatches = total_dispatches.saturating_add(d);
            steals = steals.saturating_add(slot.steals_in.load(Ordering::Acquire));
            inbox_wakes = inbox_wakes.saturating_add(slot.inbox_wakes.load(Ordering::Acquire));
            let st = slot.queue.stats();
            queue_lock_acquires = queue_lock_acquires.saturating_add(st.acquires);
            queue_lock_contended = queue_lock_contended.saturating_add(st.contended);
            if slot.online.load(Ordering::Acquire) {
                if d > 0 {
                    active_online += 1;
                }
                if d < min_online_dispatches {
                    min_online_dispatches = d;
                }
            } else {
                offline_dispatches = offline_dispatches.saturating_add(d);
            }
        }

        let thread_count = self.thread_count.load(Ordering::Acquire);
        let mut migrations = 0u64;
        for t in self.threads.iter().take(thread_count) {
            migrations = migrations.saturating_add(u64::from(t.migrations.load(Ordering::Acquire)));
        }

        let mut linearizable_objects = 0usize;
        let mut object_ops_total = 0usize;
        for obj in &self.objects {
            let g = obj.lock(0, &AlreadyMaskedIrq, &NoopYield);
            let (ok, ops) = g.is_linearizable();
            if ok {
                linearizable_objects += 1;
            }
            object_ops_total = object_ops_total.saturating_add(ops);
        }

        SmpSchedSummary {
            configured_cpus: configured,
            online_cpus,
            offline_cpus,
            unique_queue_locks,
            threads_submitted: thread_count,
            threads_done: self.threads_done.load(Ordering::Acquire),
            work_submitted: self.work_submitted.load(Ordering::Acquire),
            work_completed: self.work_completed.load(Ordering::Acquire),
            shared_counter: self.shared_counter.load(Ordering::Acquire),
            active_online_cpus: active_online,
            min_online_dispatches,
            total_dispatches,
            offline_dispatches,
            steals,
            migrations,
            inbox_wakes,
            dropped_wakes: self.dropped_wakes.load(Ordering::Acquire),
            double_queue_violations: self.double_queue_violations.load(Ordering::Acquire),
            reg_corruptions: self.reg_corruptions.load(Ordering::Acquire),
            linearizable_objects,
            object_ops_total,
            queue_lock_acquires,
            queue_lock_contended,
        }
    }
}
