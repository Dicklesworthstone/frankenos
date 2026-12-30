//! SMP-safe order-zero physical frame ownership allocator (§6.2, `FRM.04`).
//!
//! A frame identifies physical memory. It does not grant a pointer or a mapping.
//! All mutable free-list, map, and quarantine state is serialized behind one
//! [`fos_frame_sync::IrqSpinLock`] (`LockClass::IrqShared`) with locked-cost
//! telemetry (`IrqSpinStats`) and `#![forbid(unsafe_code)]`. In front of it each
//! processor keeps some free pages behind a lock of its own (`fos-gmu0o.20`,
//! `docs/spec/memory.md`, "Caches for each processor").
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use fos_frame_sync::IrqSpinGuard;
use fos_frame_sync::{AllocBudget, CpuLockState, SyncError, UnmaskedFaultIrq, YieldHook};
pub use fos_frame_sync::{
    AlreadyMaskedIrq, IrqMask, IrqSpinLock, IrqSpinStats, NoopYield, Patience,
};

pub const PAGE: u64 = 4096;
pub const HEAP_PAGES: usize = 64;
pub const HEAP_BYTES: usize = HEAP_PAGES * PAGE as usize;
/// Dense bitmap window: 1 GiB from `base`, covering 1 GiB guests in O(1)
/// while overflow conventional RAM extents above `base + WINDOW` are tracked in
/// [`BootFrames`]'s extra-extent ledger.
pub const WINDOW: u64 = 1 << 30;
/// Offset from `base` separating low bootstrap RAM from RAM above 512 MiB.
pub const HIGH_RAM_THRESHOLD: u64 = 512 << 20;
/// Stable `LockClass::IrqShared` key for the physical frame allocator (`docs/spec/locking.md`).
pub const FRAME_ALLOC_LOCK_ID: u64 = 0x4652_4D30_3400_0001;
/// The key of every cache's lock. No processor ever holds two of them.
pub const FRAME_CACHE_LOCK_ID: u64 = 0x4652_4D30_3400_0003;

/// The processors with a number below this have a cache of free pages.
pub const PAGE_CACHES: usize = 128;
/// A cache has room for so many pages.
pub const CACHE_PAGES: usize = 32;
/// So many pages go from the pool to a caller and its cache at once, and so many come back.
pub const CACHE_BATCH: usize = CACHE_PAGES / 2;

const WORDS: usize = (WINDOW / PAGE / 64) as usize;
/// The bytes behind one word of the bitmap, and behind one block of the kernel's heap.
const BLOCK: u64 = 64 * PAGE;
const _: () = assert!(HEAP_BYTES as u64 == BLOCK);
const MAX_EXTRA_EXTENTS: usize = 16;
const MAX_EXTRA_TRACKED: usize = 64;
const EXTRA_FRAME_INDEX: usize = usize::MAX;
const NO_HEAP_START: usize = usize::MAX;
const NO_LAST_ALLOC: usize = usize::MAX;

const EXTRA_EMPTY: u8 = 0;
const EXTRA_ALLOCATED: u8 = 1;
const EXTRA_MAPPED: u8 = 2;
const EXTRA_QUARANTINED: u8 = 3;
const EXTRA_FREED: u8 = 4;

/// Shared SMP-safe boot pool in static BSS so the boot CPU and secondary CPUs
/// can allocate and free concurrently without raw pointer casts or large stack
/// copies (`fos-gmu0o.8`, `#![forbid(unsafe_code)]`).
pub static SMP_BOOT_FRAMES: BootFrames = BootFrames::empty();

/// Short-lived EFI input storage. It carries no journal authority.
#[repr(C, align(4096))]
pub struct LoaderScratch(pub [u8; PAGE as usize]);

impl LoaderScratch {
    pub fn retired(&self, frames: &BootFrames) -> bool {
        frames.excludes_boot_page(self.0.as_ptr() as u64) && self.0.iter().all(|&byte| byte == 0)
    }
}

/// Loader-owned input. Frame never maps any address supplied in the wire data.
#[derive(Clone, Copy)]
pub struct BootInput<'a> {
    pub wire: &'a [u8],
    pub kernel: &'a [u8; PAGE as usize],
    pub archive: &'a [u8; 2 * PAGE as usize],
}

impl BootInput<'_> {
    fn valid_length(self) -> bool {
        (1..=512).contains(&self.wire.len())
    }

    /// Validate every buffer that will be compared across the root switch.
    pub fn mapped(self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        [self.wire, &self.kernel[..], &self.archive[..]]
            .iter()
            .all(|bytes| mapped(bytes.as_ptr() as u64, bytes.len() as u64))
    }
}

/// One contiguous, page-aligned reservation in the EFI image. Even the
/// staged ELF is data here. Only the linked program can execute.
#[repr(C, align(4096))]
pub struct BootPages {
    info: [u8; PAGE as usize],
    pub kernel: [u8; PAGE as usize],
    pub archive: [u8; 2 * PAGE as usize],
}

impl BootPages {
    pub const EMPTY: Self = Self {
        info: [0; PAGE as usize],
        kernel: [0; PAGE as usize],
        archive: [0; 2 * PAGE as usize],
    };
    pub const COUNT: usize = 4;
    pub const BYTES: u64 = Self::COUNT as u64 * PAGE;
    /// Only the second archive page may back the read-only user file.
    pub const FILE_OFFSET: u64 = core::mem::offset_of!(Self, archive) as u64 + PAGE;

    /// Check the entire supervisor reservation before planning a user entry,
    /// including the stack, adjacent control page and reserved file window.
    pub fn valid_user_layout(
        ram: core::ops::Range<u64>,
        info: u64,
        program: u64,
        gateway: u64,
        stack: u64,
    ) -> bool {
        let (Some(end), Some(file)) = (info.checked_add(Self::BYTES), stack.checked_add(2 * PAGE))
        else {
            return false;
        };
        let user = [program, gateway, stack, stack + PAGE, file];
        ram.end.is_multiple_of(PAGE)
            && info.is_multiple_of(PAGE)
            && info >= ram.start
            && end <= ram.end
            && user.iter().enumerate().all(|(i, addr)| {
                addr.is_multiple_of(PAGE)
                    && ram.contains(addr)
                    && !(info..end).contains(addr)
                    && !user[..i].contains(addr)
            })
    }

    /// No reference into the reservation may be live during the fault probes.
    pub fn probe_target(base: *mut Self, index: usize) -> Option<*mut u8> {
        (index < Self::COUNT).then(|| base.cast::<u8>().wrapping_add(index * PAGE as usize))
    }

    pub fn install(&mut self, input: Option<BootInput<'_>>) -> Result<(), &'static str> {
        if let Some(source) = input {
            if !source.valid_length() {
                return Err("invalid_boot_info_length");
            }
            self.info.fill(0);
            self.info[..source.wire.len()].copy_from_slice(source.wire);
            self.kernel.copy_from_slice(source.kernel);
            self.archive.copy_from_slice(source.archive);
        } else {
            self.info.fill(0);
            self.kernel.fill(0);
            self.archive.fill(0);
        }
        Ok(())
    }

    /// The verified length comes from the loader, never from the resident page.
    pub fn info_wire(&self, len: usize) -> Option<&[u8]> {
        let (wire, padding) = self.info.split_at_checked(len)?;
        padding.iter().all(|&byte| byte == 0).then_some(wire)
    }

    pub fn matches(&self, input: Option<BootInput<'_>>) -> bool {
        let wire = input.map_or(&[][..], |b| b.wire);
        input.is_none_or(BootInput::valid_length)
            && self.info_wire(wire.len()) == Some(wire)
            && match input {
                Some(b) => self.kernel == *b.kernel && self.archive == *b.archive,
                None => self.kernel.iter().chain(&self.archive).all(|&b| b == 0),
            }
    }
}

const _: () = assert!(core::mem::size_of::<BootPages>() as u64 == BootPages::BYTES);

/// Reserved backing for the first two downward-growing kernel stacks.
/// Address calculations must not borrow the backing after its guards vanish.
#[repr(C, align(4096))]
pub struct BootStacks([[u8; Self::STRIDE]; 2]);

impl BootStacks {
    const STRIDE: usize = 5 * PAGE as usize;
    pub const EMPTY: Self = Self([[0; Self::STRIDE]; 2]);

    pub fn guards(base: *mut Self) -> [u64; 2] {
        [
            base as u64,
            base.cast::<u8>().wrapping_add(Self::STRIDE) as u64,
        ]
    }

    pub fn top(base: *mut Self, worker: usize) -> Option<*mut u8> {
        (worker < 2).then(|| base.cast::<u8>().wrapping_add((worker + 1) * Self::STRIDE))
    }

    /// Validate the whole backing against the frame allocator, but require
    /// writable, non-executable mappings only for the four usable pages.
    pub fn check_backing(
        base: *mut Self,
        heap: (u64, u64),
        pool: &BootFrames,
        mapped: impl Fn(u64, u64) -> bool,
    ) -> bool {
        pool.excludes_boot_span(base as u64, core::mem::size_of::<Self>() as u64)
            && pool.excludes_boot_span(heap.0, heap.1)
            && mapped(heap.0, heap.1)
            && Self::guards(base).into_iter().all(|guard| {
                guard
                    .checked_add(PAGE)
                    .is_some_and(|start| mapped(start, Self::STRIDE as u64 - PAGE))
            })
    }
}

/// Explicit physical frame handle returned by the SMP lifecycle API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FrameId {
    pub index: usize,
    pub address: u64,
}

/// Where a frame may come from.
#[derive(Clone, Copy)]
enum Reach {
    Any,
    /// From this address on.
    Above(u64),
    /// Only the window, where every page has a number.
    Numbered,
}

/// Whether `run` of these pages lie in a row.
fn has_run(mut pages: u64, run: usize) -> bool {
    for _ in 1..run {
        pages &= pages >> 1;
    }
    pages != 0
}

/// Outcome of [`BootFrames::free_id`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeOutcome {
    /// Unmapped frame returned directly to the free set.
    Freed,
    /// Mapped frame entered quarantine until TLB/DMA shootdown retirement (`FOS-INV-27`).
    Quarantined,
}

/// Typed refusal returned by SMP frame lifecycle operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    OutOfMemory,
    InvalidFrame,
    DoubleFree,
    AlreadyMapped,
    NotMapped,
    AlreadyQuarantined,
    NotQuarantined,
    FrameStillMapped,
    IrqNotMaskedWhileHeld,
    LockSync(SyncError),
}

/// Seeded allocator defects used strictly by negative-control verification
/// (`fos-gmu0o.8`) to prove the lab and census oracles catch real bugs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AllocFault {
    None = 0,
    /// Hand back an already-allocated frame a second time.
    ReturnFrameTwice = 1,
    /// Bypass `IrqSpinLock` on allocation and yield mid-read-modify-write.
    SkipLock = 2,
    /// Allocate a quarantined frame before shootdown retirement.
    ReuseQuarantined = 3,
    /// Hold the allocator lock with IRQs unmasked and trigger an IRQ probe.
    UnmaskedIrqWhileHeld = 4,
    /// A refill leaves its pages in the pool as well (`fos-gmu0o.20`, as the others from here on).
    RefillKeeps = 5,
    /// One page of a full cache gets lost on its way back.
    ReturnLoses = 6,
    /// Refuse without a visit to the caches.
    RefuseEarly = 7,
    /// The visit takes the pages out of the caches but leaves them open.
    LeaveOpen = 8,
    /// Count only the pages in the pool.
    CountPoolOnly = 9,
    /// Take a page into a cache that is in one already.
    CacheTwice = 10,
    /// Read the marks of 64 pages, and write them back without that of a released one. Another
    /// processor can change one of them in between.
    TwoSteps = 11,
}

impl AllocFault {
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ReturnFrameTwice,
            2 => Self::SkipLock,
            3 => Self::ReuseQuarantined,
            4 => Self::UnmaskedIrqWhileHeld,
            5 => Self::RefillKeeps,
            6 => Self::ReturnLoses,
            7 => Self::RefuseEarly,
            8 => Self::LeaveOpen,
            9 => Self::CountPoolOnly,
            10 => Self::CacheTwice,
            11 => Self::TwoSteps,
            _ => Self::None,
        }
    }

    /// The older defects are in the pool, where no request comes while a cache serves it.
    const fn needs_closed_caches(self) -> bool {
        matches!(
            self,
            Self::ReturnFrameTwice
                | Self::SkipLock
                | Self::ReuseQuarantined
                | Self::UnmaskedIrqWhileHeld
        )
    }
}

/// Complete frame-conservation and locked-cost snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameCensus {
    pub base: u64,
    pub total: usize,
    /// The pages that nobody has.
    pub free: usize,
    /// So many of them were in the caches. The count has moved them into the pool.
    pub cached: usize,
    pub allocated_unmapped: usize,
    pub allocated_mapped: usize,
    pub quarantined: usize,
    pub above_512m_total: usize,
    pub above_512m_free: usize,
    pub extra_extent_total: usize,
    pub lock_stats: IrqSpinStats,
}

/// Report produced by live multi-CPU allocator exercise (`BootFrames::run_smp_check`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmpCheckReport {
    pub cpus: usize,
    pub expected_cpus: usize,
    pub ops: u64,
    pub high_total: usize,
    pub high_ops: u64,
    pub before_free: usize,
    pub after_free: usize,
    pub lock_acquires: u64,
    pub lock_contended: u64,
    pub lock_spins: u64,
    pub errors: usize,
    pub invariants_ok: bool,
}

impl SmpCheckReport {
    pub const fn passed(&self) -> bool {
        self.cpus == self.expected_cpus
            && self.ops > 0
            && self.before_free == self.after_free
            && self.errors == 0
            && self.invariants_ok
            && (self.high_total == 0 || self.high_ops > 0)
    }
}

/// Processors that did not get through the check in time. They may still take
/// and free frames, so nobody may count the pool after this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmpCheckStuck {
    /// Processors that did, with this one.
    pub cpus: usize,
    pub expected_cpus: usize,
    /// The first of the others, numbered from 1.
    pub first_missing: usize,
}

/// Processors that the check can tell apart, the boot processor included.
const SMP_CHECK_CPUS: usize = 128;
/// What a processor has done in the check: nothing, come, or finished.
const SMP_READY: u8 = 1;
const SMP_DONE: u8 = 2;

struct ExtraExtent {
    start: AtomicU64,
    end: AtomicU64,
    next_alloc: AtomicU64,
}

impl ExtraExtent {
    const fn empty() -> Self {
        Self {
            start: AtomicU64::new(0),
            end: AtomicU64::new(0),
            next_alloc: AtomicU64::new(0),
        }
    }
}

struct ExtraTrackedSlot {
    addr: AtomicU64,
    state: AtomicU8,
}

impl ExtraTrackedSlot {
    const fn empty() -> Self {
        Self {
            addr: AtomicU64::new(0),
            state: AtomicU8::new(EXTRA_EMPTY),
        }
    }
}

/// The free pages that one processor keeps, by their numbers. A closed cache is empty and takes
/// nothing. It opens only while the pool's lock is held too. Everything here changes under the lock of
/// this cache, and only [`BootFrames::count_free`] reads something without it, the number of the
/// pages. Each has cache lines of its own.
#[repr(align(64))]
struct PageCache {
    open: AtomicBool,
    /// Whoever has the pool's lock can read this without that of the cache. The pages that are in the
    /// cache all the time are in it then. Of the others some can be.
    len: AtomicUsize,
    pages: [AtomicU32; CACHE_PAGES],
}

impl PageCache {
    const fn closed() -> Self {
        Self {
            open: AtomicBool::new(false),
            len: AtomicUsize::new(0),
            pages: [const { AtomicU32::new(0) }; CACHE_PAGES],
        }
    }

    /// Close it and forget what is in it.
    fn clear(&self) {
        self.open.store(false, Ordering::Relaxed);
        self.len.store(0, Ordering::Relaxed);
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed)
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn page(&self, place: usize) -> usize {
        self.pages[place].load(Ordering::Relaxed) as usize
    }

    fn set_page(&self, place: usize, index: usize) {
        self.pages[place].store(index as u32, Ordering::Relaxed);
    }

    /// The page that came in last.
    fn pop(&self) -> Option<usize> {
        let last = self.len().checked_sub(1)?;
        self.len.store(last, Ordering::Relaxed);
        Some(self.page(last))
    }

    fn has_room(&self) -> bool {
        self.is_open() && self.len() < CACHE_PAGES
    }

    /// Only with [`Self::has_room`].
    fn push(&self, index: usize) {
        let len = self.len();
        self.set_page(len, index);
        self.len.store(len + 1, Ordering::Relaxed);
    }

    /// Take the older half out of a full cache.
    fn pop_oldest(&self, mut to: impl FnMut(usize)) {
        for place in 0..CACHE_BATCH {
            to(self.page(place));
            self.set_page(place, self.page(place + CACHE_BATCH));
        }
        self.len.store(CACHE_PAGES - CACHE_BATCH, Ordering::Relaxed);
    }

    /// Whichever came in first leaves first from now on.
    fn reverse(&self) {
        let len = self.len();
        for low in 0..len / 2 {
            let (high, page) = (len - 1 - low, self.page(low));
            self.set_page(low, self.page(high));
            self.set_page(high, page);
        }
    }
}

/// A lock of [`BootFrames`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FrameLock {
    Pool,
    /// That of this processor's cache.
    Cache(usize),
}

/// The word and the bit of a page in each of the bitmaps.
const fn place(index: usize) -> (usize, u64) {
    (index / 64, 1 << (index % 64))
}

struct BootFramesState {
    base: AtomicU64,
    /// Pages in the pool. These words, `mapped` and `quarantined` change only under the lock.
    free: [AtomicU64; WORDS],
    managed: [AtomicU64; WORDS],
    mapped: [AtomicU64; WORDS],
    quarantined: [AtomicU64; WORDS],
    /// Pages that somebody has and has not mapped. A bit changes in one atomic step, under the
    /// pool's lock or that of a cache. Clearing it is the release, so of two releases of one page
    /// only the first finds it set. A page of `managed` that is in none of the four is in a cache.
    lent: [AtomicU64; WORDS],
    /// All caches are closed, so every free page is in the pool.
    caches_closed: AtomicBool,
    /// Every cache that has ever been open has a lower number.
    caches_used: AtomicUsize,
    active_words: AtomicUsize,
    first: AtomicUsize,
    /// The free pages of the pool, without those in the caches.
    available: AtomicUsize,
    total: AtomicUsize,
    bitmap_total: AtomicUsize,
    mapped_count: AtomicUsize,
    quarantined_count: AtomicUsize,
    above_512m_total: AtomicUsize,
    above_512m_free: AtomicUsize,
    heap_start: AtomicUsize,
    /// Where the records of the pages are, or 0.
    records: AtomicU64,
    audited: AtomicBool,
    extra_extents: [ExtraExtent; MAX_EXTRA_EXTENTS],
    extra_count: AtomicUsize,
    extra_tracked: [ExtraTrackedSlot; MAX_EXTRA_TRACKED],
    extra_total: AtomicUsize,
    /// So many of the pages in `available` lie above the window.
    extra_free: AtomicUsize,
    fault_mode: AtomicU8,
    last_allocated_index: AtomicUsize,
}

impl BootFramesState {
    const fn empty() -> Self {
        Self {
            base: AtomicU64::new(0),
            free: [const { AtomicU64::new(0) }; WORDS],
            managed: [const { AtomicU64::new(0) }; WORDS],
            mapped: [const { AtomicU64::new(0) }; WORDS],
            quarantined: [const { AtomicU64::new(0) }; WORDS],
            lent: [const { AtomicU64::new(0) }; WORDS],
            caches_closed: AtomicBool::new(true),
            caches_used: AtomicUsize::new(0),
            active_words: AtomicUsize::new(0),
            first: AtomicUsize::new(0),
            available: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            bitmap_total: AtomicUsize::new(0),
            mapped_count: AtomicUsize::new(0),
            quarantined_count: AtomicUsize::new(0),
            above_512m_total: AtomicUsize::new(0),
            above_512m_free: AtomicUsize::new(0),
            heap_start: AtomicUsize::new(NO_HEAP_START),
            records: AtomicU64::new(0),
            audited: AtomicBool::new(false),
            extra_extents: [const { ExtraExtent::empty() }; MAX_EXTRA_EXTENTS],
            extra_count: AtomicUsize::new(0),
            extra_tracked: [const { ExtraTrackedSlot::empty() }; MAX_EXTRA_TRACKED],
            extra_total: AtomicUsize::new(0),
            extra_free: AtomicUsize::new(0),
            fault_mode: AtomicU8::new(AllocFault::None as u8),
            last_allocated_index: AtomicUsize::new(NO_LAST_ALLOC),
        }
    }

    #[inline]
    fn high_threshold(&self) -> u64 {
        self.base
            .load(Ordering::Relaxed)
            .saturating_add(HIGH_RAM_THRESHOLD)
    }

    #[inline]
    fn is_above_512m(&self, addr: u64) -> bool {
        addr >= self.high_threshold()
    }

    fn clear_all(&self) {
        self.clear_all_up_to(
            self.active_words.load(Ordering::Relaxed),
            self.extra_count.load(Ordering::Relaxed),
        );
    }

    fn clear_all_up_to(&self, words: usize, extents: usize) {
        let prev = self
            .active_words
            .load(Ordering::Relaxed)
            .max(words)
            .min(WORDS);
        for i in 0..prev {
            self.free[i].store(0, Ordering::Relaxed);
            self.managed[i].store(0, Ordering::Relaxed);
            self.mapped[i].store(0, Ordering::Relaxed);
            self.quarantined[i].store(0, Ordering::Relaxed);
            self.lent[i].store(0, Ordering::Relaxed);
        }
        self.caches_closed.store(true, Ordering::Relaxed);
        self.caches_used.store(0, Ordering::Relaxed);
        self.base.store(0, Ordering::Relaxed);
        self.active_words.store(0, Ordering::Relaxed);
        self.first.store(0, Ordering::Relaxed);
        self.available.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        self.bitmap_total.store(0, Ordering::Relaxed);
        self.mapped_count.store(0, Ordering::Relaxed);
        self.quarantined_count.store(0, Ordering::Relaxed);
        self.above_512m_total.store(0, Ordering::Relaxed);
        self.above_512m_free.store(0, Ordering::Relaxed);
        self.heap_start.store(NO_HEAP_START, Ordering::Relaxed);
        self.records.store(0, Ordering::Relaxed);
        self.audited.store(false, Ordering::Relaxed);
        let prev_ext = self
            .extra_count
            .load(Ordering::Relaxed)
            .max(extents)
            .min(MAX_EXTRA_EXTENTS);
        for ext in self.extra_extents.iter().take(prev_ext) {
            ext.start.store(0, Ordering::Relaxed);
            ext.end.store(0, Ordering::Relaxed);
            ext.next_alloc.store(0, Ordering::Relaxed);
        }
        self.extra_count.store(0, Ordering::Relaxed);
        for slot in &self.extra_tracked {
            slot.addr.store(0, Ordering::Relaxed);
            slot.state.store(EXTRA_EMPTY, Ordering::Relaxed);
        }
        self.extra_total.store(0, Ordering::Relaxed);
        self.extra_free.store(0, Ordering::Relaxed);
        self.fault_mode
            .store(AllocFault::None as u8, Ordering::Relaxed);
        self.last_allocated_index
            .store(NO_LAST_ALLOC, Ordering::Relaxed);
    }

    fn is_initialized(&self) -> bool {
        self.total.load(Ordering::Relaxed) > 0 || self.records.load(Ordering::Relaxed) != 0
    }

    fn is_idle(&self) -> bool {
        self.is_initialized()
            && self.available.load(Ordering::Relaxed) == self.total.load(Ordering::Relaxed)
            && self.mapped_count.load(Ordering::Relaxed) == 0
            && self.quarantined_count.load(Ordering::Relaxed) == 0
    }

    /// Whether every page of these words is free.
    fn words_free(&self, words: core::ops::Range<usize>) -> bool {
        (self.free.get(words)).is_some_and(|free| {
            free.iter()
                .all(|word| word.load(Ordering::Relaxed) == u64::MAX)
        })
    }

    /// Take the pages of these words out of the pool for good. All are free.
    fn take_words_locked(&self, words: core::ops::Range<usize>) -> u64 {
        let base = self.base.load(Ordering::Relaxed);
        let address = |word: usize| base + word as u64 * 64 * PAGE;
        let pages = words.len() * 64;
        for w in words.clone() {
            self.free[w].store(0, Ordering::Relaxed);
            self.managed[w].store(0, Ordering::Relaxed);
            self.mapped[w].store(0, Ordering::Relaxed);
            self.quarantined[w].store(0, Ordering::Relaxed);
            if self.is_above_512m(address(w)) {
                let cur_t = self.above_512m_total.load(Ordering::Relaxed);
                self.above_512m_total
                    .store(cur_t.saturating_sub(64), Ordering::Relaxed);
                let cur_f = self.above_512m_free.load(Ordering::Relaxed);
                self.above_512m_free
                    .store(cur_f.saturating_sub(64), Ordering::Relaxed);
            }
        }
        self.total.fetch_sub(pages, Ordering::Relaxed);
        self.bitmap_total.fetch_sub(pages, Ordering::Relaxed);
        self.available.fetch_sub(pages, Ordering::Relaxed);
        self.audited.store(false, Ordering::Relaxed);
        address(words.start)
    }

    /// Somebody has this page now. It came out of the pool or a cache.
    fn lend(&self, index: usize) {
        let (word, bit) = place(index);
        self.lent[word].fetch_or(bit, Ordering::AcqRel);
    }

    /// Nobody has this page any more. `false`, and nothing has changed, if nobody had it or if it is
    /// mapped. Whoever gets `true` puts it into the pool or a cache before the lock goes that
    /// keeps the others from looking there.
    fn take_back(&self, index: usize) -> bool {
        let (word, bit) = place(index);
        self.lent[word].fetch_and(!bit, Ordering::AcqRel) & bit != 0
    }

    /// [`Self::take_back`] with the mistake [`AllocFault::TwoSteps`].
    fn take_back_in_two_steps(&self, index: usize, hook: &dyn YieldHook) -> bool {
        let (word, bit) = place(index);
        let lent = self.lent[word].load(Ordering::Acquire);
        hook.yield_at("mm_between_two_steps");
        self.lent[word].store(lent & !bit, Ordering::Release);
        lent & bit != 0
    }

    fn fault(&self) -> AllocFault {
        AllocFault::from_u8(self.fault_mode.load(Ordering::Acquire))
    }

    /// So many pages with a number are in the pool.
    fn pooled(&self) -> usize {
        let extra = self.extra_free.load(Ordering::Relaxed);
        self.available.load(Ordering::Relaxed).saturating_sub(extra)
    }

    /// Whether the pool has enough pages for the cache of this processor to open or to be filled: a
    /// batch for each cache up to the highest one that has been open. So the pool is not emptied into
    /// the caches right after somebody had to take everything out of them.
    fn may_fill(&self, cpu: usize) -> bool {
        let caches = self.caches_used.load(Ordering::Relaxed).max(cpu + 1);
        self.pooled() >= caches * CACHE_BATCH && !self.fault().needs_closed_caches()
    }

    /// The word from which [`BootFrames::take_block`] takes its pages, and those pages.
    fn best_word(&self, run: usize) -> Option<(usize, u64)> {
        let limit = self.active_words.load(Ordering::Relaxed).min(WORDS);
        // No block begins at address 0.
        let first = usize::from(self.base.load(Ordering::Relaxed) == 0);
        let mut best = (0, 0u64);
        for word in (first..limit).rev() {
            let pages = self.free[word].load(Ordering::Relaxed);
            if pages.count_ones() > best.1.count_ones() && has_run(pages, run) {
                best = (word, pages);
            }
            if pages == u64::MAX {
                break;
            }
        }
        (best.1 != 0).then_some(best)
    }

    /// The lowest page of the pool, for the caller.
    fn take_bitmap_locked(&self) -> Option<usize> {
        self.pull_locked().inspect(|&index| self.lend(index))
    }

    /// The lowest page of the pool. It belongs to nobody then, and the caller puts it into a cache.
    fn pull_locked(&self) -> Option<usize> {
        let limit = self.active_words.load(Ordering::Relaxed).min(WORDS);
        let mut i = self.first.load(Ordering::Relaxed);
        while i < limit {
            let bits = self.free[i].load(Ordering::Relaxed);
            if bits != 0 {
                self.first.store(i, Ordering::Relaxed);
                let bit = bits.trailing_zeros() as usize;
                self.free[i].store(bits & (bits - 1), Ordering::Relaxed);
                self.available.fetch_sub(1, Ordering::Relaxed);
                let idx = i * 64 + bit;
                let addr = self.base.load(Ordering::Relaxed) + idx as u64 * PAGE;
                if self.is_above_512m(addr) {
                    let hf = self.above_512m_free.load(Ordering::Relaxed);
                    self.above_512m_free
                        .store(hf.saturating_sub(1), Ordering::Relaxed);
                }
                self.last_allocated_index.store(idx, Ordering::Relaxed);
                return Some(idx);
            }
            i += 1;
        }
        self.first.store(limit, Ordering::Relaxed);
        None
    }

    fn take_bitmap_above_locked(&self, min_addr: u64) -> Option<usize> {
        let base = self.base.load(Ordering::Relaxed);
        let limit = self.active_words.load(Ordering::Relaxed).min(WORDS);
        let min_index = if min_addr <= base {
            0usize
        } else {
            let off = min_addr - base;
            let pages = off.div_ceil(PAGE);
            usize::try_from(pages).ok()?
        };
        let start_word = min_index / 64;
        if start_word >= limit {
            return None;
        }
        for i in start_word..limit {
            let mut bits = self.free[i].load(Ordering::Relaxed);
            if i == start_word {
                let shift = min_index % 64;
                if shift > 0 {
                    bits &= !((1u64 << shift) - 1);
                }
            }
            if bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                let cur = self.free[i].load(Ordering::Relaxed);
                self.free[i].store(cur & !mask, Ordering::Relaxed);
                self.available.fetch_sub(1, Ordering::Relaxed);
                let idx = i * 64 + bit;
                let addr = base + idx as u64 * PAGE;
                if self.is_above_512m(addr) {
                    let hf = self.above_512m_free.load(Ordering::Relaxed);
                    self.above_512m_free
                        .store(hf.saturating_sub(1), Ordering::Relaxed);
                }
                self.last_allocated_index.store(idx, Ordering::Relaxed);
                self.lend(idx);
                return Some(idx);
            }
        }
        None
    }

    fn take_extra_locked(&self, min_addr: u64) -> Option<FrameId> {
        // 1. Reuse a previously freed extra-extent frame if any satisfies min_addr.
        for slot in &self.extra_tracked {
            if slot.state.load(Ordering::Relaxed) == EXTRA_FREED {
                let addr = slot.addr.load(Ordering::Relaxed);
                if addr >= min_addr {
                    slot.state.store(EXTRA_ALLOCATED, Ordering::Relaxed);
                    self.available.fetch_sub(1, Ordering::Relaxed);
                    self.extra_free.fetch_sub(1, Ordering::Relaxed);
                    if self.is_above_512m(addr) {
                        let hf = self.above_512m_free.load(Ordering::Relaxed);
                        self.above_512m_free
                            .store(hf.saturating_sub(1), Ordering::Relaxed);
                    }
                    return Some(FrameId {
                        index: EXTRA_FRAME_INDEX,
                        address: addr,
                    });
                }
            }
        }
        // 2. Bump from an extra conventional RAM extent into an empty tracked slot.
        let free_slot = self
            .extra_tracked
            .iter()
            .find(|s| s.state.load(Ordering::Relaxed) == EXTRA_EMPTY)?;
        let count = self.extra_count.load(Ordering::Relaxed);
        for i in 0..count {
            let ext = &self.extra_extents[i];
            let next = ext.next_alloc.load(Ordering::Relaxed);
            let end = ext.end.load(Ordering::Relaxed);
            if next < end && next >= min_addr {
                ext.next_alloc.store(next + PAGE, Ordering::Relaxed);
                free_slot.addr.store(next, Ordering::Relaxed);
                free_slot.state.store(EXTRA_ALLOCATED, Ordering::Relaxed);
                self.available.fetch_sub(1, Ordering::Relaxed);
                self.extra_free.fetch_sub(1, Ordering::Relaxed);
                if self.is_above_512m(next) {
                    let hf = self.above_512m_free.load(Ordering::Relaxed);
                    self.above_512m_free
                        .store(hf.saturating_sub(1), Ordering::Relaxed);
                }
                return Some(FrameId {
                    index: EXTRA_FRAME_INDEX,
                    address: next,
                });
            }
        }
        None
    }

    /// Put a page into the pool. Nobody has it any more.
    fn release_bitmap_locked(&self, index: usize) {
        self.take_back(index);
        let i = index / 64;
        let bit = 1u64 << (index % 64);
        let cur = self.free[i].load(Ordering::Relaxed);
        self.free[i].store(cur | bit, Ordering::Relaxed);
        let first = self.first.load(Ordering::Relaxed);
        if i < first {
            self.first.store(i, Ordering::Relaxed);
        }
        self.available.fetch_add(1, Ordering::Relaxed);
        let addr = self.base.load(Ordering::Relaxed) + index as u64 * PAGE;
        if self.is_above_512m(addr) {
            self.above_512m_free.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The number of a page of the pool. This needs no lock: `base`, `active_words` and `managed` do
    /// not change any more once a page has been lent.
    fn bitmap_index_for(&self, id: FrameId) -> Option<usize> {
        let base = self.base.load(Ordering::Relaxed);
        if id.index == EXTRA_FRAME_INDEX {
            return None;
        }
        let limit = self.active_words.load(Ordering::Relaxed).min(WORDS) * 64;
        if id.index >= limit {
            return None;
        }
        let expected_addr = base.checked_add((id.index as u64).checked_mul(PAGE)?)?;
        if id.address != expected_addr {
            return None;
        }
        let w = id.index / 64;
        let bit = 1u64 << (id.index % 64);
        if self.managed[w].load(Ordering::Relaxed) & bit == 0 {
            return None;
        }
        Some(id.index)
    }

    fn find_extra_slot(&self, addr: u64) -> Option<usize> {
        for (i, slot) in self.extra_tracked.iter().enumerate() {
            if slot.state.load(Ordering::Relaxed) != EXTRA_EMPTY
                && slot.addr.load(Ordering::Relaxed) == addr
            {
                return Some(i);
            }
        }
        None
    }

    fn addr_in_bumped_extra_extents(&self, addr: u64) -> bool {
        let count = self
            .extra_count
            .load(Ordering::Relaxed)
            .min(MAX_EXTRA_EXTENTS);
        (0..count).any(|i| {
            let s = self.extra_extents[i].start.load(Ordering::Relaxed);
            let next = self.extra_extents[i].next_alloc.load(Ordering::Relaxed);
            addr >= s && addr < next && addr.is_multiple_of(PAGE)
        })
    }

    /// All caches are closed, and `cached` pages came out of them.
    fn verify_locked(
        &self,
        cached: usize,
        lock_stats: IrqSpinStats,
    ) -> Result<FrameCensus, &'static str> {
        let limit = self.active_words.load(Ordering::Relaxed).min(WORDS);
        let base = self.base.load(Ordering::Relaxed);
        let mut bm_managed = 0usize;
        let mut bm_free = 0usize;
        let mut bm_lent = 0usize;
        let mut bm_mapped = 0usize;
        let mut bm_quarantined = 0usize;
        let mut high_total = 0usize;
        let mut high_free = 0usize;

        for w in 0..limit {
            let m = self.managed[w].load(Ordering::Relaxed);
            let f = self.free[w].load(Ordering::Relaxed);
            let mp = self.mapped[w].load(Ordering::Relaxed);
            let q = self.quarantined[w].load(Ordering::Relaxed);
            // No processor clears a bit of this any more, because its cache is closed, and none sets
            // one, because its cache is empty.
            let lent = self.lent[w].load(Ordering::Acquire);
            // Every active bit must belong to managed.
            if (f | lent | mp | q) & !m != 0 {
                return Err("unmanaged_frame_bit_set");
            }
            // Free, lent, mapped, and quarantined sets must be pairwise disjoint.
            if (f & lent) | ((f | lent) & mp) | ((f | lent | mp) & q) != 0 {
                return Err("overlapping_frame_state_bits");
            }
            if f | lent | mp | q != m {
                return Err("frame_lost");
            }
            bm_managed += m.count_ones() as usize;
            bm_free += f.count_ones() as usize;
            bm_lent += lent.count_ones() as usize;
            bm_mapped += mp.count_ones() as usize;
            bm_quarantined += q.count_ones() as usize;

            let word_start = base + (w as u64 * 64) * PAGE;
            if self.is_above_512m(word_start) {
                high_total += m.count_ones() as usize;
                high_free += f.count_ones() as usize;
            } else if m != 0 {
                let mut bits = m;
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    let addr = base + ((w * 64 + b) as u64) * PAGE;
                    if self.is_above_512m(addr) {
                        high_total += 1;
                        if f & (1u64 << b) != 0 {
                            high_free += 1;
                        }
                    }
                    bits &= bits - 1;
                }
            }
        }

        // Account for extra extents above base + WINDOW.
        let mut ext_total = 0usize;
        let mut ext_virgin = 0usize;
        let ext_count = self.extra_count.load(Ordering::Relaxed);
        if ext_count > MAX_EXTRA_EXTENTS {
            return Err("extra_extent_cursor_corrupt");
        }
        for i in 0..ext_count {
            let s = self.extra_extents[i].start.load(Ordering::Relaxed);
            let e = self.extra_extents[i].end.load(Ordering::Relaxed);
            let next = self.extra_extents[i].next_alloc.load(Ordering::Relaxed);
            if !s.is_multiple_of(PAGE)
                || !e.is_multiple_of(PAGE)
                || !next.is_multiple_of(PAGE)
                || next < s
                || next > e
            {
                return Err("extra_extent_cursor_corrupt");
            }
            let pages = ((e - s) / PAGE) as usize;
            let virgin = ((e - next) / PAGE) as usize;
            ext_total += pages;
            ext_virgin += virgin;
            if self.is_above_512m(s) {
                high_total += pages;
                high_free += virgin;
            }
        }
        let mut ext_freed = 0usize;
        let mut ext_alloc_unmapped = 0usize;
        let mut ext_mapped = 0usize;
        let mut ext_quarantined = 0usize;
        for (slot_idx, slot) in self.extra_tracked.iter().enumerate() {
            let st = slot.state.load(Ordering::Relaxed);
            if st == EXTRA_EMPTY {
                continue;
            }
            let addr = slot.addr.load(Ordering::Relaxed);
            if !self.addr_in_bumped_extra_extents(addr) {
                return Err("extra_slot_out_of_extent");
            }
            for prior in &self.extra_tracked[..slot_idx] {
                if prior.state.load(Ordering::Relaxed) != EXTRA_EMPTY
                    && prior.addr.load(Ordering::Relaxed) == addr
                {
                    return Err("duplicate_extra_slot");
                }
            }
            match st {
                EXTRA_FREED => {
                    ext_freed += 1;
                    if self.is_above_512m(addr) {
                        high_free += 1;
                    }
                }
                EXTRA_ALLOCATED => ext_alloc_unmapped += 1,
                EXTRA_MAPPED => ext_mapped += 1,
                EXTRA_QUARANTINED => ext_quarantined += 1,
                _ => return Err("extra_slot_bad_state"),
            }
        }

        let total = bm_managed + ext_total;
        let free = bm_free + ext_virgin + ext_freed;
        let mapped = bm_mapped + ext_mapped;
        let quarantined = bm_quarantined + ext_quarantined;
        let allocated_unmapped = bm_lent + ext_alloc_unmapped;

        if total != self.total.load(Ordering::Relaxed)
            || bm_managed != self.bitmap_total.load(Ordering::Relaxed)
            || ext_total != self.extra_total.load(Ordering::Relaxed)
            || ext_virgin + ext_freed != self.extra_free.load(Ordering::Relaxed)
            || free != self.available.load(Ordering::Relaxed)
            || mapped != self.mapped_count.load(Ordering::Relaxed)
            || quarantined != self.quarantined_count.load(Ordering::Relaxed)
            || free + allocated_unmapped + mapped + quarantined != total
        {
            return Err("frame_census_mismatch");
        }
        if high_total != self.above_512m_total.load(Ordering::Relaxed)
            || high_free != self.above_512m_free.load(Ordering::Relaxed)
        {
            return Err("high_ram_census_mismatch");
        }
        Ok(FrameCensus {
            base,
            total,
            free,
            cached,
            allocated_unmapped,
            allocated_mapped: mapped,
            quarantined,
            above_512m_total: high_total,
            above_512m_free: high_free,
            extra_extent_total: ext_total,
            lock_stats,
        })
    }
}

/// SMP-safe conventional RAM physical frame allocator: a pool behind one
/// [`IrqSpinLock`] (`LockClass::IrqShared`, `docs/spec/locking.md`), and in
/// front of it a cache of single pages for each processor.
///
/// Covers all conventional RAM inside `[base, base + WINDOW)` (2 GiB dense
/// bitmap) plus overflow conventional extents above `base + WINDOW`.
pub struct BootFrames {
    lock: IrqSpinLock<BootFramesState>,
    /// The cache of each processor. Whoever holds the pool's lock may take one of these locks beneath
    /// it. Nobody takes any lock beneath one of these.
    caches: [IrqSpinLock<PageCache>; PAGE_CACHES],
    smp_phase: AtomicU32,
    smp_stage: [AtomicU8; SMP_CHECK_CPUS],
    smp_ops: AtomicU64,
    smp_high_ops: AtomicU64,
    smp_errors: AtomicUsize,
}

/// An untyped page. Only its issuing pool can receive it back.
#[must_use]
pub struct Frame<'a> {
    owner: &'a BootFrames,
    id: FrameId,
}

impl Frame<'_> {
    pub fn address(&self) -> u64 {
        self.id.address
    }

    pub fn id(&self) -> FrameId {
        self.id
    }
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot return Result; frame ownership is always live until Drop frees it"
        )]
        let _ = self
            .owner
            .free_id(self.id, 0, &AlreadyMaskedIrq, &NoopYield);
    }
}

impl BootFrames {
    pub const fn empty() -> Self {
        Self {
            lock: IrqSpinLock::new(FRAME_ALLOC_LOCK_ID, BootFramesState::empty()),
            caches: [const { IrqSpinLock::new(FRAME_CACHE_LOCK_ID, PageCache::closed()) };
                PAGE_CACHES],
            smp_phase: AtomicU32::new(0),
            smp_stage: [const { AtomicU8::new(0) }; SMP_CHECK_CPUS],
            smp_ops: AtomicU64::new(0),
            smp_high_ops: AtomicU64::new(0),
            smp_errors: AtomicUsize::new(0),
        }
    }

    pub fn from_ranges(
        base: u64,
        ranges: impl IntoIterator<Item = core::ops::Range<u64>>,
    ) -> Result<Self, &'static str> {
        let pool = Self::empty();
        pool.init(base, ranges)?;
        Ok(pool)
    }

    /// Initialize this pool in place (zero large stack copies — safe on UEFI
    /// stacks for [`SMP_BOOT_FRAMES`]). Admits every page-aligned conventional
    /// RAM range inside `[base, base + WINDOW)` into the dense bitmap and any
    /// conventional RAM above `base + WINDOW` into the extra-extent ledger.
    pub fn init(
        &self,
        base: u64,
        ranges: impl IntoIterator<Item = core::ops::Range<u64>>,
    ) -> Result<(), &'static str> {
        let end = base.checked_add(WINDOW).ok_or("frame_window_overflow")?;
        if !base.is_multiple_of(PAGE) {
            return Err("unaligned_frame_window");
        }
        self.smp_phase.store(0, Ordering::Relaxed);
        for stage in &self.smp_stage {
            stage.store(0, Ordering::Relaxed);
        }
        self.smp_ops.store(0, Ordering::Relaxed);
        self.smp_high_ops.store(0, Ordering::Relaxed);
        self.smp_errors.store(0, Ordering::Relaxed);
        self.lock.reset_stats();
        for cache in &self.caches {
            cache.reset_stats();
        }

        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        let used = state.caches_used.load(Ordering::Relaxed);
        for cache in self.caches.iter().take(used) {
            cache.lock(0, &AlreadyMaskedIrq, &NoopYield).clear();
        }
        state.clear_all();
        state.base.store(base, Ordering::Relaxed);

        let mut total = 0usize;
        let mut bm_total = 0usize;
        let mut ext_total = 0usize;
        let mut high_total = 0usize;
        let mut max_word = 0usize;
        let mut ext_count = 0usize;
        let high_thresh = base.saturating_add(HIGH_RAM_THRESHOLD);

        for range in ranges {
            if range.is_empty()
                || !range.start.is_multiple_of(PAGE)
                || !range.end.is_multiple_of(PAGE)
            {
                state.clear_all_up_to(max_word, ext_count);
                return Err("invalid_frame_range");
            }
            // 1. Dense bitmap portion in [base, base + WINDOW).
            let bm_start = range.start.max(base);
            let bm_end = range.end.min(end);
            if bm_start < bm_end {
                let mut address = bm_start;
                while address < bm_end {
                    let index = ((address - base) / PAGE) as usize;
                    let w = index / 64;
                    let bit = 1u64 << (index % 64);
                    let cur = state.free[w].load(Ordering::Relaxed);
                    if cur & bit != 0 {
                        state.clear_all_up_to(max_word, ext_count);
                        return Err("duplicate_frame");
                    }
                    state.free[w].store(cur | bit, Ordering::Relaxed);
                    state.managed[w].store(cur | bit, Ordering::Relaxed);
                    if w + 1 > max_word {
                        max_word = w + 1;
                    }
                    bm_total += 1;
                    total += 1;
                    if address >= high_thresh {
                        high_total += 1;
                    }
                    address += PAGE;
                }
            }
            // 2. Overflow conventional RAM above base + WINDOW.
            if range.end > end {
                let ex_start = range.start.max(end);
                let ex_end = range.end;
                for i in 0..ext_count {
                    let prev_s = state.extra_extents[i].start.load(Ordering::Relaxed);
                    let prev_e = state.extra_extents[i].end.load(Ordering::Relaxed);
                    if ex_start < prev_e && prev_s < ex_end {
                        state.clear_all_up_to(max_word, ext_count);
                        return Err("duplicate_frame");
                    }
                }
                if ext_count < MAX_EXTRA_EXTENTS {
                    state.extra_extents[ext_count]
                        .start
                        .store(ex_start, Ordering::Relaxed);
                    state.extra_extents[ext_count]
                        .end
                        .store(ex_end, Ordering::Relaxed);
                    state.extra_extents[ext_count]
                        .next_alloc
                        .store(ex_start, Ordering::Relaxed);
                    ext_count += 1;
                    let pages = ((ex_end - ex_start) / PAGE) as usize;
                    ext_total += pages;
                    total += pages;
                    if ex_start >= high_thresh {
                        high_total += pages;
                    }
                }
            }
        }
        if total == 0 {
            state.clear_all_up_to(max_word, ext_count);
            return Err("no_boot_frames");
        }
        state.active_words.store(max_word, Ordering::Relaxed);
        state.extra_count.store(ext_count, Ordering::Relaxed);
        state.extra_total.store(ext_total, Ordering::Relaxed);
        state.extra_free.store(ext_total, Ordering::Relaxed);
        state.bitmap_total.store(bm_total, Ordering::Relaxed);
        state.total.store(total, Ordering::Relaxed);
        state.available.store(total, Ordering::Relaxed);
        state.above_512m_total.store(high_total, Ordering::Relaxed);
        state.above_512m_free.store(high_total, Ordering::Relaxed);
        Ok(())
    }

    pub fn base(&self) -> u64 {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        state.base.load(Ordering::Relaxed)
    }

    /// The pages with a number that nobody has. The caller has the pool's lock, so nothing moves
    /// between the pool and a cache meanwhile. A page that is free from the beginning to the end of
    /// this is in the pool or in one and the same cache, and is counted. One that somebody takes and
    /// gives back meanwhile can be missing, or be seen in two caches one after the other.
    fn count_free(&self, state: &BootFramesState, hook: &dyn YieldHook) -> usize {
        let used = state.caches_used.load(Ordering::Relaxed);
        let cached = self.caches.iter().take(used).map(|cache| {
            hook.yield_at("mm_count_cache");
            cache.unlocked().len()
        });
        state.pooled() + cached.sum::<usize>()
    }

    /// So many pages nobody has now. Those in the caches are among them.
    pub fn available(&self) -> usize {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        self.count_free(&state, &NoopYield) + state.extra_free.load(Ordering::Relaxed)
    }

    /// So many pages [`Self::alloc_numbered`] can give now. A machine with memory above the window has
    /// more free pages than these.
    pub fn available_numbered(&self) -> usize {
        // Its interrupts are masked, so it is not refused.
        self.count_numbered(0, &AlreadyMaskedIrq, &NoopYield)
            .unwrap_or(0)
    }

    /// As [`Self::available_numbered`], while the others go on. A page that nobody has from the
    /// beginning to the end of this is in the number. One that somebody takes or gives back meanwhile
    /// can be, once for each time that it came back.
    pub fn count_numbered<M: IrqMask>(
        &self,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<usize, FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if state.fault() == AllocFault::CountPoolOnly {
            return Ok(state.pooled());
        }
        Ok(self.count_free(&state, hook))
    }

    pub fn total(&self) -> usize {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        state.total.load(Ordering::Relaxed)
    }

    pub fn above_512m_total(&self) -> usize {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        state.above_512m_total.load(Ordering::Relaxed)
    }

    /// The cost of the pool's lock.
    pub fn lock_stats(&self) -> IrqSpinStats {
        self.lock.stats()
    }

    /// One of the locks without its data.
    fn raw_lock(&self, lock: FrameLock) -> (IrqSpinStats, Option<usize>) {
        match lock {
            FrameLock::Pool => (self.lock.stats(), self.lock.holder_cpu()),
            FrameLock::Cache(cpu) => (self.caches.get(cpu))
                .map_or_else(Default::default, |cache| {
                    (cache.stats(), cache.holder_cpu())
                }),
        }
    }

    /// The cost of one of the locks.
    pub fn stats(&self, lock: FrameLock) -> IrqSpinStats {
        self.raw_lock(lock).0
    }

    /// The processor that has this lock now. While others run, the answer can be old.
    pub fn holder(&self, lock: FrameLock) -> Option<usize> {
        self.raw_lock(lock).1
    }

    /// Close every cache and move its pages into the pool, whose lock the caller has. So every page
    /// that nobody has is in the pool then, until a cache opens again, and none does without that
    /// lock. The answer is the number of pages that were in the caches.
    fn gather<M: IrqMask>(
        &self,
        state: &BootFramesState,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> usize {
        if state.caches_closed.load(Ordering::Relaxed) {
            return 0;
        }
        let before = state.pooled();
        let used = state.caches_used.load(Ordering::Relaxed);
        for cache in self.caches.iter().take(used) {
            let cache = cache.lock(cpu_id, mask, hook);
            hook.yield_at("mm_gather_under_both");
            while let Some(index) = cache.pop() {
                state.release_bitmap_locked(index);
            }
            if state.fault() != AllocFault::LeaveOpen {
                cache.clear();
            }
        }
        state.caches_closed.store(true, Ordering::Relaxed);
        state.pooled() - before
    }

    /// Whoever finds nothing in the pool does this and looks again before it is refused.
    fn gather_for_refusal<M: IrqMask>(
        &self,
        state: &BootFramesState,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) {
        if state.fault() != AllocFault::RefuseEarly {
            self.gather(state, cpu_id, mask, hook);
        }
    }

    /// The pool in one piece, for the steps of the boot processor that need it so.
    fn whole(&self) -> IrqSpinGuard<'_, BootFramesState, AlreadyMaskedIrq> {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        self.gather(&state, 0, &AlreadyMaskedIrq, &NoopYield);
        state
    }

    /// Arm or clear a seeded allocator fault for negative-control testing (`fos-gmu0o.8`).
    pub fn set_fault_mode(&self, fault: AllocFault) {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        // The old defect may have left caches open. Everything begins in the pool.
        (state.fault_mode).store(AllocFault::None as u8, Ordering::Release);
        state.caches_closed.store(false, Ordering::Relaxed);
        self.gather(&state, 0, &AlreadyMaskedIrq, &NoopYield);
        state.fault_mode.store(fault as u8, Ordering::Release);
    }

    /// Read full frame conservation census and verify all bitmap/extent invariants.
    /// This moves the pages of all caches into the pool.
    pub fn verify_invariants(&self) -> Result<FrameCensus, &'static str> {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        let cached = self.gather(&state, 0, &AlreadyMaskedIrq, &NoopYield);
        let stats = self.lock.stats();
        state.verify_locked(cached, stats)
    }

    /// Set memory aside for the rest of the boot: for each page of the window a record of eight bytes, and
    /// as much again for the kernel's own leaf tables ([`Self::leaves`], `fos-gmu0o.3.3`,
    /// `docs/spec/page-tables-and-seam.md`, item 6). It is the highest place that has room, so the low
    /// run the kernel heap takes does not move.
    pub fn carve_records(&self) -> Result<(), &'static str> {
        let state = self.whole();
        if state.records.load(Ordering::Relaxed) != 0 || !state.is_idle() {
            return Err("page_records_order");
        }
        // Half of the 64 pages of one word have room for the records of 256 words, and the other half
        // for the leaf tables of the same pages.
        let words = state.active_words.load(Ordering::Relaxed).min(WORDS);
        let need = words.div_ceil(256).max(1);
        let first = usize::from(state.base.load(Ordering::Relaxed) == 0);
        let start = (first..(words + 1).saturating_sub(need))
            .rev()
            .find(|&start| state.words_free(start..start + need))
            .ok_or("no_page_records")?;
        let records = state.take_words_locked(start..start + need);
        state.records.store(records, Ordering::Relaxed);
        Ok(())
    }

    /// Where the records are that [`Self::carve_records`] made room for, and how many. Record `i` is
    /// for the page `i` of [`FrameId::index`], and [`Self::alloc_numbered`] gives no other pages.
    pub fn records(&self) -> Option<(u64, usize)> {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        let records = state.records.load(Ordering::Relaxed);
        let pages = state.active_words.load(Ordering::Relaxed).min(WORDS) * 64;
        (records != 0).then_some((records, pages))
    }

    /// Where the kernel's own leaf tables have their place, and how many entries that is. Entry `i` is for
    /// the page `i` of [`FrameId::index`]. They are whole tables, one for each block of 2 MiB.
    pub fn leaves(&self) -> Option<(u64, usize)> {
        let (records, pages) = self.records()?;
        let tables = pages.div_ceil(512);
        // The records have the first half of the words that were taken for both.
        let half = pages.div_ceil(256 * 64).max(1) as u64 * 32 * PAGE;
        Some((records + half, tables * 512))
    }

    /// The blocks of 2 MiB from which [`Self::alloc_numbered`] can ever give a page, as bits.
    pub fn numbered_blocks(&self) -> [u64; WORDS / 512] {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        let words = state.active_words.load(Ordering::Relaxed).min(WORDS);
        let mut blocks = [0; WORDS / 512];
        for (word, pages) in state.managed[..words].iter().enumerate() {
            if pages.load(Ordering::Relaxed) != 0 {
                blocks[word / 512] |= 1 << (word / 8 % 64);
            }
        }
        blocks
    }

    /// Whether `mapped` holds for every page that [`Self::alloc_numbered`] or
    /// [`Self::take_block`] can ever give.
    pub fn numbered_mapped(&self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        if !state.is_initialized() {
            return false;
        }
        let base = state.base.load(Ordering::Relaxed);
        let words = state.active_words.load(Ordering::Relaxed).min(WORDS);
        (0..words).all(|word| {
            let at = base + word as u64 * BLOCK;
            match state.managed[word].load(Ordering::Relaxed) {
                u64::MAX => mapped(at, BLOCK),
                pages => (0..64)
                    .filter(|page| pages >> page & 1 != 0)
                    .all(|page| mapped(at + page * PAGE, PAGE)),
            }
        })
    }

    /// Only an entirely idle pool can establish reservation from its bitmap.
    /// A checked-out frame also has a clear bit and is not a reservation.
    pub fn excludes_boot_page(&self, addr: u64) -> bool {
        self.excludes_boot_span(addr, PAGE)
    }

    pub fn excludes_boot_span(&self, addr: u64, bytes: u64) -> bool {
        let Some(end) = addr.checked_add(bytes) else {
            return false;
        };
        if addr == 0 || bytes == 0 || !addr.is_multiple_of(PAGE) || !bytes.is_multiple_of(PAGE) {
            return false;
        }
        let state = self.whole();
        if !state.is_idle() {
            return false;
        }
        let base = state.base.load(Ordering::Relaxed);
        let win_end = base + WINDOW;
        let limit = state.active_words.load(Ordering::Relaxed).min(WORDS);
        let bm_ok = (addr.max(base)..end.min(win_end))
            .step_by(PAGE as usize)
            .all(|page| {
                let index = ((page - base) / PAGE) as usize;
                let w = index / 64;
                w >= limit || state.free[w].load(Ordering::Relaxed) & (1u64 << (index % 64)) == 0
            });
        if !bm_ok {
            return false;
        }
        let ext_count = state.extra_count.load(Ordering::Relaxed);
        !(0..ext_count).any(|i| {
            let s = state.extra_extents[i].start.load(Ordering::Relaxed);
            let e = state.extra_extents[i].end.load(Ordering::Relaxed);
            addr < e && s < end
        })
    }

    /// Verify the entire metadata span before the architecture changes roots.
    pub fn storage_mapped(&self, mapped: impl FnOnce(u64, u64) -> bool) -> bool {
        mapped(
            core::ptr::from_ref(self) as u64,
            core::mem::size_of_val(self) as u64,
        )
    }

    /// Walk the proposed identity map before the CPU sets accessed/dirty bits.
    /// The heap begins with one window and can get any numbered page later, so
    /// all of them have to be there. Only remember the location. The full free
    /// set still participates in both exhaustive passes under the new root.
    pub fn prepare_heap(&self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        if !self.storage_mapped(&mapped) || !self.numbered_mapped(&mapped) {
            return false;
        }
        let state = self.whole();
        state.heap_start.store(NO_HEAP_START, Ordering::Relaxed);
        if !state.is_idle() || state.audited.load(Ordering::Relaxed) {
            return false;
        }
        let base = state.base.load(Ordering::Relaxed);
        let limit_frames = state.active_words.load(Ordering::Relaxed).min(WORDS) * 64;
        let mut run = 0;
        for i in 0..limit_frames {
            if state.free[i / 64].load(Ordering::Relaxed) & (1u64 << (i % 64)) == 0
                || (i == 0 && base == 0)
            {
                run = 0;
                continue;
            }
            run += 1;
            if run == HEAP_PAGES {
                let start = i + 1 - HEAP_PAGES;
                state.heap_start.store(start, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Loan the checked window once, after the live census. A failed drain
    /// leaves its bits clear until shutdown. Never recycle a possibly live run.
    pub fn with_heap<T>(
        &self,
        use_heap: impl FnOnce(u64, usize) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        struct HeapLoan {
            addr: u64,
            remaining: usize,
            base: u64,
            start: usize,
            first: usize,
            last: usize,
            before: [u64; 2],
            expected_total: usize,
        }

        let loan = {
            let state = self.whole();
            if !state.audited.load(Ordering::Relaxed) || !state.is_idle() {
                return Err("reason=heap_busy");
            }
            let start = state.heap_start.swap(NO_HEAP_START, Ordering::Relaxed);
            if start == NO_HEAP_START {
                return Err("reason=heap_unplanned");
            }
            let end = start + HEAP_PAGES;
            let first = start / 64;
            let last = (end - 1) / 64;
            let before = [
                state.free[first].load(Ordering::Relaxed),
                state.free[last].load(Ordering::Relaxed),
            ];
            if (start..end)
                .any(|i| state.free[i / 64].load(Ordering::Relaxed) & (1u64 << (i % 64)) == 0)
            {
                return Err("reason=heap_not_free");
            }
            let base = state.base.load(Ordering::Relaxed);
            for i in start..end {
                let w = i / 64;
                let cur = state.free[w].load(Ordering::Relaxed);
                state.free[w].store(cur & !(1u64 << (i % 64)), Ordering::Relaxed);
                state.lend(i);
                if state.is_above_512m(base + i as u64 * PAGE) {
                    let hf = state.above_512m_free.load(Ordering::Relaxed);
                    state
                        .above_512m_free
                        .store(hf.saturating_sub(1), Ordering::Relaxed);
                }
            }
            let total = state.total.load(Ordering::Relaxed);
            let avail = total - HEAP_PAGES;
            state.available.store(avail, Ordering::Relaxed);
            HeapLoan {
                addr: base + start as u64 * PAGE,
                remaining: avail,
                base,
                start,
                first,
                last,
                before,
                expected_total: total,
            }
        };

        let result = use_heap(loan.addr, loan.remaining)?;

        let state = self.lock.lock(0, &AlreadyMaskedIrq, &NoopYield);
        let cached = self.gather(&state, 0, &AlreadyMaskedIrq, &NoopYield);
        if state.available.load(Ordering::Relaxed) != loan.expected_total - HEAP_PAGES
            || state.mapped_count.load(Ordering::Relaxed) != 0
            || state.quarantined_count.load(Ordering::Relaxed) != 0
        {
            return Err("reason=heap_frame_leak");
        }
        let limit_frames = state.active_words.load(Ordering::Relaxed).min(WORDS) * 64;
        let end = loan.start + HEAP_PAGES;
        if state.base.load(Ordering::Relaxed) != loan.base
            || state.total.load(Ordering::Relaxed) != loan.expected_total
            || end > limit_frames
            || (loan.start..end).any(|i| {
                let w = i / 64;
                let bit = 1u64 << (i % 64);
                state.managed[w].load(Ordering::Relaxed) & bit == 0
                    || state.free[w].load(Ordering::Relaxed) & bit != 0
                    || state.mapped[w].load(Ordering::Relaxed) & bit != 0
                    || state.quarantined[w].load(Ordering::Relaxed) & bit != 0
            })
        {
            return Err("reason=heap_frame_restore");
        }
        for i in loan.start..end {
            state.release_bitmap_locked(i);
        }
        if state.available.load(Ordering::Relaxed) != loan.expected_total
            || [
                state.free[loan.first].load(Ordering::Relaxed),
                state.free[loan.last].load(Ordering::Relaxed),
            ] != loan.before
            || state.verify_locked(cached, self.lock.stats()).is_err()
        {
            return Err("reason=heap_frame_restore");
        }
        Ok(result)
    }

    /// Exercise the live allocator after the root switch. No addresses leave
    /// Frame on the public console.
    pub fn check_bootstrap(&self, out: &mut impl core::fmt::Write) -> Result<(), &'static str> {
        let count = self
            .census_twice()
            .map_err(|_| "reason=boot_frame_census")?;
        write!(
            out,
            "granule=4096 status=brought_up frames={count} restored={} passes=2",
            self.available()
        )
        .map_err(|_| "reason=boot_frame_marker")
    }

    /// Allocate one untyped RAII frame using the default already-masked boot
    /// backend.
    pub fn allocate(&self) -> Option<Frame<'_>> {
        self.alloc_id(0, &AlreadyMaskedIrq, &NoopYield)
            .ok()
            .map(|id| Frame { owner: self, id })
    }

    /// SMP-safe allocation with explicit CPU ID, [`IrqMask`] backend, and
    /// [`YieldHook`] for `fos-lab` interleaving.
    pub fn alloc_id<M: IrqMask>(
        &self,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<FrameId, FrameError> {
        self.alloc_id_from(Reach::Any, cpu_id, mask, hook)
    }

    /// As [`Self::alloc_id`], but only a page whose number is its index: one that has a record
    /// ([`Self::records`]).
    pub fn alloc_numbered<M: IrqMask>(
        &self,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<FrameId, FrameError> {
        self.alloc_id_from(Reach::Numbered, cpu_id, mask, hook)
    }

    /// SMP-safe allocation of a frame with physical address `>= min_addr`
    /// (used to exercise conventional RAM above 512 MiB on >= 1 GiB guests).
    pub fn alloc_above<M: IrqMask>(
        &self,
        min_addr: u64,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<FrameId, FrameError> {
        self.alloc_id_from(Reach::Above(min_addr), cpu_id, mask, hook)
    }

    /// Take the pages of one block of the kernel's heap (`fos-7pojb`): free ones of one word of
    /// the bitmap, with `run` of them in a row. Bit `i` of the second number stands for the page
    /// at the first number plus `i * PAGE`.
    ///
    /// The highest word of 64 free pages is the best, because single pages come from the lowest
    /// one. If no word is entirely free, it is the one with the most free pages among those with
    /// such a run. Pages in the caches count as free only if there is no other way.
    pub fn take_block<M: IrqMask>(
        &self,
        run: usize,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Option<(u64, u64)> {
        if !(1..=HEAP_PAGES).contains(&run) {
            return None;
        }
        let state = self.lock.lock_strict(cpu_id, mask, hook).ok()?;
        hook.yield_at("mm_take_block_under_lock");
        let base = state.base.load(Ordering::Relaxed);
        let (word, pages) = state.best_word(run).or_else(|| {
            self.gather_for_refusal(&state, cpu_id, mask, hook);
            state.best_word(run)
        })?;
        let address = base + word as u64 * BLOCK;
        let count = pages.count_ones() as usize;
        state.free[word].store(0, Ordering::Relaxed);
        state.lent[word].fetch_or(pages, Ordering::AcqRel);
        state.available.fetch_sub(count, Ordering::Relaxed);
        if state.is_above_512m(address) {
            state.above_512m_free.fetch_sub(count, Ordering::Relaxed);
        }
        Some((address, pages))
    }

    /// Give pages back that [`Self::take_block`] has given. All of them are free after that, or
    /// none is changed if they cannot have come from there.
    pub fn give_block<M: IrqMask>(
        &self,
        address: u64,
        pages: u64,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<(), FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        hook.yield_at("mm_give_block_under_lock");
        let base = state.base.load(Ordering::Relaxed);
        let limit = state.active_words.load(Ordering::Relaxed).min(WORDS);
        let word = address
            .checked_sub(base)
            .filter(|offset| offset.is_multiple_of(BLOCK))
            .and_then(|offset| usize::try_from(offset / BLOCK).ok())
            .filter(|&word| word < limit)
            .ok_or(FrameError::InvalidFrame)?;
        let among = |words: &[AtomicU64; WORDS]| words[word].load(Ordering::Relaxed) & pages;
        if pages == 0 || among(&state.managed) != pages {
            return Err(FrameError::InvalidFrame);
        }
        // All of them come back in one step or none does. Another processor can release one of them
        // by mistake just now, and needs only the lock of its own cache for that.
        let back = |lent: u64| (lent & pages == pages).then_some(lent & !pages);
        if (state.lent[word].try_update(Ordering::AcqRel, Ordering::Acquire, back)).is_err() {
            let mapped = among(&state.mapped);
            let nobody_has_one = among(&state.lent) | mapped != pages;
            return Err(if mapped == 0 || nobody_has_one {
                FrameError::DoubleFree
            } else {
                FrameError::FrameStillMapped
            });
        }
        let count = pages.count_ones() as usize;
        state.free[word].fetch_or(pages, Ordering::Relaxed);
        state.first.fetch_min(word, Ordering::Relaxed);
        state.available.fetch_add(count, Ordering::Relaxed);
        if state.is_above_512m(address) {
            state.above_512m_free.fetch_add(count, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Allocate under full `docs/spec/locking.md` lock-order verification.
    pub fn alloc_id_checked<M: IrqMask>(
        &self,
        cpu: &mut CpuLockState,
        mask: &M,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<FrameId, FrameError> {
        let cpu_id = cpu.cpu_id();
        let guard = self
            .lock
            .lock_with_cpu_state(cpu, mask, budget, hook)
            .map_err(|err| match err {
                SyncError::IrqNotMaskedWhileHeld | SyncError::IrqTakenWhileLockHeld => {
                    FrameError::IrqNotMaskedWhileHeld
                }
                other => FrameError::LockSync(other),
            })?;
        let state = guard.state();
        let base = state.base.load(Ordering::Relaxed);
        let numbered = |index| FrameId {
            index,
            address: base + index as u64 * PAGE,
        };
        let taken = state.take_bitmap_locked().map(numbered);
        let taken = taken.or_else(|| state.take_extra_locked(0));
        let res = taken.or_else(|| {
            self.gather_for_refusal(state, cpu_id, mask, hook);
            state.take_bitmap_locked().map(numbered)
        });
        let res = res.ok_or(FrameError::OutOfMemory);
        if let Err(err) = guard.unlock(cpu, hook) {
            if let Ok(id) = res {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "rolling back a freshly allocated frame after CheckedIrqSpinGuard::unlock failed"
                )]
                let _ = self.free_id(id, cpu_id, &AlreadyMaskedIrq, &NoopYield);
            }
            return Err(match err {
                SyncError::IrqNotMaskedWhileHeld | SyncError::IrqTakenWhileLockHeld => {
                    FrameError::IrqNotMaskedWhileHeld
                }
                other => FrameError::LockSync(other),
            });
        }
        res
    }

    fn alloc_id_from<M: IrqMask>(
        &self,
        reach: Reach,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<FrameId, FrameError> {
        if !matches!(reach, Reach::Above(_))
            && let Some(index) = self.take_cached(cpu_id, mask, hook)?
        {
            let base = self.lock.unlocked().base.load(Ordering::Relaxed);
            let address = base + index as u64 * PAGE;
            return Ok(FrameId { index, address });
        }
        // Check fault mode before locking so the `SkipLock` mutant truly skips IrqSpinLock!
        let fault = self.lock.unlocked().fault();
        if fault == AllocFault::SkipLock {
            let state = self.lock.state_bypass_lock_for_fault_control();
            let base = state.base.load(Ordering::Relaxed);
            let limit = state.active_words.load(Ordering::Relaxed).min(WORDS);
            for w in 0..limit {
                let bits = state.free[w].load(Ordering::Relaxed);
                if bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    let idx = w * 64 + bit;
                    // Deliberate unlocked race window: another virtual CPU can
                    // observe the exact same set bit before we clear it.
                    hook.yield_at("mm_alloc_unlocked_before_clear");
                    let prev = state.free[w].fetch_and(!(1u64 << bit), Ordering::Relaxed);
                    state.lend(idx);
                    if prev & (1u64 << bit) != 0 {
                        let cur = state.available.load(Ordering::Relaxed);
                        state
                            .available
                            .store(cur.saturating_sub(1), Ordering::Relaxed);
                    }
                    return Ok(FrameId {
                        index: idx,
                        address: base + idx as u64 * PAGE,
                    });
                }
            }
            return Err(FrameError::OutOfMemory);
        }
        if fault == AllocFault::UnmaskedIrqWhileHeld {
            let bad = UnmaskedFaultIrq;
            let guard = self.lock.lock(cpu_id, &bad, hook);
            let check = guard.probe_irq_while_held();
            drop(guard);
            return match check {
                Ok(()) => Err(FrameError::OutOfMemory),
                Err(_) => Err(FrameError::IrqNotMaskedWhileHeld),
            };
        }

        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        // Lab scheduling point while holding IrqSpinLock so multi-CPU lab runs
        // genuinely contend on the ticket lock (`NoopYield` in production/QEMU).
        hook.yield_at("mm_alloc_under_lock");
        let base = state.base.load(Ordering::Relaxed);

        if fault == AllocFault::ReturnFrameTwice {
            let last = state.last_allocated_index.load(Ordering::Relaxed);
            if last != NO_LAST_ALLOC {
                let w = last / 64;
                let bit = 1u64 << (last % 64);
                if w < WORDS
                    && state.managed[w].load(Ordering::Relaxed) & bit != 0
                    && state.free[w].load(Ordering::Relaxed) & bit == 0
                    && state.quarantined[w].load(Ordering::Relaxed) & bit == 0
                {
                    return Ok(FrameId {
                        index: last,
                        address: base + last as u64 * PAGE,
                    });
                }
            }
        }
        if fault == AllocFault::ReuseQuarantined {
            let limit = state.active_words.load(Ordering::Relaxed).min(WORDS);
            for w in 0..limit {
                let q = state.quarantined[w].load(Ordering::Relaxed);
                if q != 0 {
                    let bit = q.trailing_zeros() as usize;
                    let idx = w * 64 + bit;
                    state.quarantined[w].store(q & !(1u64 << bit), Ordering::Relaxed);
                    let qc = state.quarantined_count.load(Ordering::Relaxed);
                    state
                        .quarantined_count
                        .store(qc.saturating_sub(1), Ordering::Relaxed);
                    state.lend(idx);
                    return Ok(FrameId {
                        index: idx,
                        address: base + idx as u64 * PAGE,
                    });
                }
            }
        }

        let numbered = |index| FrameId {
            index,
            address: base + index as u64 * PAGE,
        };
        let taken = match reach {
            Reach::Above(min) => state.take_bitmap_above_locked(min),
            Reach::Any | Reach::Numbered => self.take_and_fill(&state, cpu_id, mask, hook),
        };
        let extra = || match reach {
            Reach::Above(min) => state.take_extra_locked(min),
            Reach::Any => state.take_extra_locked(0),
            Reach::Numbered => None,
        };
        if let Some(id) = taken.map(numbered).or_else(extra) {
            return Ok(id);
        }
        self.gather_for_refusal(&state, cpu_id, mask, hook);
        let taken = match reach {
            Reach::Above(min) => state.take_bitmap_above_locked(min),
            Reach::Any | Reach::Numbered => state.take_bitmap_locked(),
        };
        taken.map(numbered).ok_or(FrameError::OutOfMemory)
    }

    /// The own cache, if this processor has one. The masked interrupts are checked first.
    fn own_cache<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
        hook: &dyn YieldHook,
    ) -> Result<Option<IrqSpinGuard<'a, PageCache, M>>, FrameError> {
        let Some(cache) = self.caches.get(cpu_id) else {
            return Ok(None);
        };
        let cache = cache.lock(cpu_id, mask, hook);
        if !mask.is_masked() {
            return Err(FrameError::IrqNotMaskedWhileHeld);
        }
        Ok(Some(cache))
    }

    /// A page from the own cache, without the pool's lock. `None` if the cache has none.
    fn take_cached<M: IrqMask>(
        &self,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<Option<usize>, FrameError> {
        let Some(cache) = self.own_cache(cpu_id, mask, hook)? else {
            return Ok(None);
        };
        hook.yield_at("mm_alloc_under_cache");
        let index = cache.pop();
        if let Some(index) = index {
            self.lock.unlocked().lend(index);
        }
        Ok(index)
    }

    /// Give a page to the own cache, without the pool's lock. `false`, and nothing has changed, if
    /// the cache does not take it. The pool knows then what is to be done.
    fn give_cached<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<bool, FrameError> {
        let Some(cache) = self.own_cache(cpu_id, mask, hook)? else {
            return Ok(false);
        };
        hook.yield_at("mm_free_under_cache");
        let state = self.lock.unlocked();
        let Some(index) = state.bitmap_index_for(id).filter(|_| cache.has_room()) else {
            return Ok(false);
        };
        let taken = match state.fault() {
            AllocFault::CacheTwice => {
                state.take_back(index);
                true
            }
            AllocFault::TwoSteps => state.take_back_in_two_steps(index, hook),
            _ => state.take_back(index),
        };
        if taken {
            cache.push(index);
        }
        Ok(taken)
    }

    /// The lowest page of the pool, whose lock the caller has. The next ones go into the own cache.
    fn take_and_fill<M: IrqMask>(
        &self,
        state: &BootFramesState,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Option<usize> {
        let Some(cache) = self.caches.get(cpu_id) else {
            return state.take_bitmap_locked();
        };
        let cache = cache.lock(cpu_id, mask, hook);
        hook.yield_at("mm_fill_under_both");
        // Another caller may have filled it since this one looked.
        if let Some(index) = cache.pop() {
            state.lend(index);
            return Some(index);
        }
        let index = state.take_bitmap_locked()?;
        if self.open(state, &cache, cpu_id) {
            while cache.len() < CACHE_BATCH - 1
                && let Some(index) = state.pull_locked()
            {
                cache.push(index);
            }
            // The last one leaves first, and that is to be the lowest.
            cache.reverse();
            if state.fault() == AllocFault::RefillKeeps {
                for place in 0..cache.len() {
                    state.release_bitmap_locked(cache.page(place));
                }
            }
        }
        Some(index)
    }

    /// Put a page that nobody has any more into the own cache, or into the pool, whose lock the
    /// caller has.
    fn put<M: IrqMask>(
        &self,
        state: &BootFramesState,
        index: usize,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) {
        let Some(cache) = self.caches.get(cpu_id) else {
            return state.release_bitmap_locked(index);
        };
        let cache = cache.lock(cpu_id, mask, hook);
        hook.yield_at("mm_put_under_both");
        if cache.len() == CACHE_PAGES {
            let mut loses = state.fault() == AllocFault::ReturnLoses;
            cache.pop_oldest(|index| {
                if !core::mem::take(&mut loses) {
                    state.release_bitmap_locked(index);
                }
            });
        }
        if cache.is_open() || self.open(state, &cache, cpu_id) {
            cache.push(index);
        } else {
            state.release_bitmap_locked(index);
        }
    }

    /// Whether this cache may be filled now. It is open then.
    fn open(&self, state: &BootFramesState, cache: &PageCache, cpu_id: usize) -> bool {
        let may = state.may_fill(cpu_id);
        if may && !cache.is_open() {
            cache.open.store(true, Ordering::Relaxed);
            state.caches_closed.store(false, Ordering::Relaxed);
            state.caches_used.fetch_max(cpu_id + 1, Ordering::Relaxed);
        }
        may
    }

    /// Mark an allocated unmapped frame as CPU-mapped or DMA-pinned (`FOS-INV-27`).
    pub fn map_id<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<(), FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if let Some(idx) = state.bitmap_index_for(id) {
            let (w, bit) = place(idx);
            if !state.take_back(idx) {
                let is_mapped = state.mapped[w].load(Ordering::Relaxed) & bit != 0;
                return Err(if is_mapped {
                    FrameError::AlreadyMapped
                } else {
                    FrameError::InvalidFrame
                });
            }
            state.mapped[w].fetch_or(bit, Ordering::Relaxed);
            state.mapped_count.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if id.index == EXTRA_FRAME_INDEX
            && let Some(slot_idx) = state.find_extra_slot(id.address)
        {
            let st = state.extra_tracked[slot_idx].state.load(Ordering::Relaxed);
            return match st {
                EXTRA_ALLOCATED => {
                    state.extra_tracked[slot_idx]
                        .state
                        .store(EXTRA_MAPPED, Ordering::Relaxed);
                    state.mapped_count.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                EXTRA_MAPPED => Err(FrameError::AlreadyMapped),
                _ => Err(FrameError::InvalidFrame),
            };
        }
        Err(FrameError::InvalidFrame)
    }

    /// Mark a mapped frame as unmapped (caller has completed TLB/DMA invalidation).
    pub fn unmap_id<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<(), FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if let Some(idx) = state.bitmap_index_for(id) {
            let w = idx / 64;
            let bit = 1u64 << (idx % 64);
            let mp = state.mapped[w].load(Ordering::Relaxed);
            if mp & bit == 0 {
                return Err(FrameError::NotMapped);
            }
            state.mapped[w].store(mp & !bit, Ordering::Relaxed);
            state.mapped_count.fetch_sub(1, Ordering::Relaxed);
            state.lend(idx);
            return Ok(());
        }
        if id.index == EXTRA_FRAME_INDEX
            && let Some(slot_idx) = state.find_extra_slot(id.address)
        {
            let st = state.extra_tracked[slot_idx].state.load(Ordering::Relaxed);
            return if st == EXTRA_MAPPED {
                state.extra_tracked[slot_idx]
                    .state
                    .store(EXTRA_ALLOCATED, Ordering::Relaxed);
                state.mapped_count.fetch_sub(1, Ordering::Relaxed);
                Ok(())
            } else {
                Err(FrameError::NotMapped)
            };
        }
        Err(FrameError::InvalidFrame)
    }

    /// Move an allocated frame (mapped or unmapped) directly into quarantine
    /// pending TLB/DMA shootdown retirement (`FOS-INV-27`).
    pub fn quarantine_id<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<(), FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if let Some(idx) = state.bitmap_index_for(id) {
            let w = idx / 64;
            let bit = 1u64 << (idx % 64);
            if state.quarantined[w].load(Ordering::Relaxed) & bit != 0 {
                return Err(FrameError::AlreadyQuarantined);
            }
            if !state.take_back(idx) {
                let mp = state.mapped[w].load(Ordering::Relaxed);
                if mp & bit == 0 {
                    return Err(FrameError::InvalidFrame);
                }
                state.mapped[w].store(mp & !bit, Ordering::Relaxed);
                state.mapped_count.fetch_sub(1, Ordering::Relaxed);
            }
            let q = state.quarantined[w].load(Ordering::Relaxed);
            state.quarantined[w].store(q | bit, Ordering::Relaxed);
            state.quarantined_count.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if id.index == EXTRA_FRAME_INDEX
            && let Some(slot_idx) = state.find_extra_slot(id.address)
        {
            let st = state.extra_tracked[slot_idx].state.load(Ordering::Relaxed);
            return match st {
                EXTRA_ALLOCATED => {
                    state.extra_tracked[slot_idx]
                        .state
                        .store(EXTRA_QUARANTINED, Ordering::Relaxed);
                    state.quarantined_count.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                EXTRA_MAPPED => {
                    state.extra_tracked[slot_idx]
                        .state
                        .store(EXTRA_QUARANTINED, Ordering::Relaxed);
                    state.mapped_count.fetch_sub(1, Ordering::Relaxed);
                    state.quarantined_count.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                EXTRA_QUARANTINED => Err(FrameError::AlreadyQuarantined),
                _ => Err(FrameError::InvalidFrame),
            };
        }
        Err(FrameError::InvalidFrame)
    }

    /// Release an allocated frame. Unmapped frames return immediately to the
    /// free set; mapped frames enter quarantine until [`Self::retire_quarantined_id`].
    /// Double frees and frees of quarantined frames fail closed with [`FrameError::DoubleFree`].
    pub fn free_id<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<FreeOutcome, FrameError> {
        if self.give_cached(id, cpu_id, mask, hook)? {
            return Ok(FreeOutcome::Freed);
        }
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if let Some(idx) = state.bitmap_index_for(id) {
            if state.take_back(idx) {
                self.put(&state, idx, cpu_id, mask, hook);
                return Ok(FreeOutcome::Freed);
            }
            let (w, bit) = place(idx);
            let mp = state.mapped[w].load(Ordering::Relaxed);
            if mp & bit == 0 {
                return Err(FrameError::DoubleFree);
            }
            state.mapped[w].store(mp & !bit, Ordering::Relaxed);
            state.mapped_count.fetch_sub(1, Ordering::Relaxed);
            let q = state.quarantined[w].load(Ordering::Relaxed);
            state.quarantined[w].store(q | bit, Ordering::Relaxed);
            state.quarantined_count.fetch_add(1, Ordering::Relaxed);
            return Ok(FreeOutcome::Quarantined);
        }
        if id.index == EXTRA_FRAME_INDEX
            && let Some(slot_idx) = state.find_extra_slot(id.address)
        {
            let st = state.extra_tracked[slot_idx].state.load(Ordering::Relaxed);
            return match st {
                EXTRA_ALLOCATED => {
                    state.extra_tracked[slot_idx]
                        .state
                        .store(EXTRA_FREED, Ordering::Relaxed);
                    state.available.fetch_add(1, Ordering::Relaxed);
                    state.extra_free.fetch_add(1, Ordering::Relaxed);
                    if state.is_above_512m(id.address) {
                        state.above_512m_free.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(FreeOutcome::Freed)
                }
                EXTRA_MAPPED => {
                    state.extra_tracked[slot_idx]
                        .state
                        .store(EXTRA_QUARANTINED, Ordering::Relaxed);
                    state.mapped_count.fetch_sub(1, Ordering::Relaxed);
                    state.quarantined_count.fetch_add(1, Ordering::Relaxed);
                    Ok(FreeOutcome::Quarantined)
                }
                EXTRA_FREED | EXTRA_QUARANTINED => Err(FrameError::DoubleFree),
                _ => Err(FrameError::InvalidFrame),
            };
        }
        Err(FrameError::InvalidFrame)
    }

    /// Retire a quarantined frame after TLB/DMA shootdown completes, returning
    /// it to the free set (`FOS-INV-27`).
    pub fn retire_quarantined_id<M: IrqMask>(
        &self,
        id: FrameId,
        cpu_id: usize,
        mask: &M,
        hook: &dyn YieldHook,
    ) -> Result<(), FrameError> {
        let state = self
            .lock
            .lock_strict(cpu_id, mask, hook)
            .map_err(|_| FrameError::IrqNotMaskedWhileHeld)?;
        if let Some(idx) = state.bitmap_index_for(id) {
            let w = idx / 64;
            let bit = 1u64 << (idx % 64);
            let q = state.quarantined[w].load(Ordering::Relaxed);
            if q & bit == 0 {
                return Err(FrameError::NotQuarantined);
            }
            state.quarantined[w].store(q & !bit, Ordering::Relaxed);
            state.quarantined_count.fetch_sub(1, Ordering::Relaxed);
            state.release_bitmap_locked(idx);
            return Ok(());
        }
        if id.index == EXTRA_FRAME_INDEX
            && let Some(slot_idx) = state.find_extra_slot(id.address)
        {
            let st = state.extra_tracked[slot_idx].state.load(Ordering::Relaxed);
            return if st == EXTRA_QUARANTINED {
                state.extra_tracked[slot_idx]
                    .state
                    .store(EXTRA_FREED, Ordering::Relaxed);
                state.quarantined_count.fetch_sub(1, Ordering::Relaxed);
                state.available.fetch_add(1, Ordering::Relaxed);
                state.extra_free.fetch_add(1, Ordering::Relaxed);
                if state.is_above_512m(id.address) {
                    state.above_512m_free.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            } else {
                Err(FrameError::NotQuarantined)
            };
        }
        Err(FrameError::InvalidFrame)
    }

    /// Exhaust and restore every managed bitmap frame twice under the pool's
    /// `IrqSpinLock` with zero stack buffers (safe on 16 KiB kernel stacks).
    pub fn census_twice(&self) -> Result<usize, &'static str> {
        let state = self.whole();
        state.audited.store(false, Ordering::Relaxed);
        let total = state.total.load(Ordering::Relaxed);
        if total == 0 {
            return Err("no_boot_frames");
        }
        if !state.is_idle() {
            return Err("outstanding_boot_frame");
        }
        let limit = state.active_words.load(Ordering::Relaxed).min(WORDS);
        let bm_total = state.bitmap_total.load(Ordering::Relaxed);
        let ext_total = state.extra_total.load(Ordering::Relaxed);
        let mut counted = 0usize;
        for w in 0..limit {
            let f = state.free[w].load(Ordering::Relaxed);
            let m = state.managed[w].load(Ordering::Relaxed);
            if f != m {
                return Err("boot_frame_census");
            }
            counted += f.count_ones() as usize;
        }
        if counted != bm_total || bm_total + ext_total != total {
            return Err("boot_frame_census");
        }
        for _ in 0..2 {
            for w in 0..limit {
                let mut mask = state.managed[w].load(Ordering::Relaxed);
                while mask != 0 {
                    let expected = w * 64 + mask.trailing_zeros() as usize;
                    if state.take_bitmap_locked() != Some(expected) {
                        return Err("boot_frame_order");
                    }
                    mask &= mask - 1;
                }
            }
            if state.available.load(Ordering::Relaxed) != ext_total
                || state.take_bitmap_locked().is_some()
            {
                return Err("boot_frame_exhaustion");
            }
            for w in (0..limit).rev() {
                let bits = state.managed[w].load(Ordering::Relaxed);
                let mut mask = bits;
                while mask != 0 {
                    state.release_bitmap_locked(w * 64 + mask.trailing_zeros() as usize);
                    mask &= mask - 1;
                }
                if state.free[w].load(Ordering::Relaxed) != bits {
                    return Err("boot_frame_restore");
                }
            }
            if state.available.load(Ordering::Relaxed) != total {
                return Err("boot_frame_leak");
            }
        }
        state.audited.store(true, Ordering::Relaxed);
        Ok(total)
    }

    /// Secondary-CPU entry point during live QEMU SMP frame-allocator exercise.
    /// Keeps stack usage tiny (< 512 bytes) to fit a 4 KiB secondary stack.
    ///
    /// It waits for the boot processor without a limit. That one always
    /// answers: with the start, or with the end if it gave up or was done.
    pub fn smp_ap_worker(&self, cpu_id: usize) {
        if cpu_id == 0 || cpu_id >= SMP_CHECK_CPUS {
            return;
        }
        self.smp_reach(cpu_id, SMP_READY);
        let phase = loop {
            match self.smp_phase.load(Ordering::Acquire) {
                0 => core::hint::spin_loop(),
                phase => break phase,
            }
        };
        if phase == 1 {
            self.run_smp_cpu_rounds(cpu_id, 32);
            self.smp_reach(cpu_id, SMP_DONE);
        }
    }

    fn smp_reach(&self, cpu_id: usize, stage: u8) {
        if let Some(own) = self.smp_stage.get(cpu_id) {
            own.store(stage, Ordering::Release);
        }
    }

    /// Other processors that have come at least as far as `stage`.
    fn smp_reached(&self, stage: u8) -> usize {
        let others = self.smp_stage.iter().skip(1);
        others
            .filter(|at| at.load(Ordering::Acquire) >= stage)
            .count()
    }

    /// Wait until `expected_aps` processors have come to `stage`, for as long
    /// as any of them arrives or works in the pool.
    fn smp_await(
        &self,
        stage: u8,
        expected_aps: usize,
        patience: Patience,
    ) -> Result<(), SmpCheckStuck> {
        let work = || self.lock.stats().acquires + self.smp_reached(stage) as u64;
        if patience.until(|| self.smp_reached(stage) >= expected_aps, work) {
            return Ok(());
        }
        // Whoever comes later finds the check over and leaves the pool alone.
        self.smp_phase.store(2, Ordering::Release);
        let late = |cpu: &usize| self.smp_stage[*cpu].load(Ordering::Acquire) < stage;
        let bound = expected_aps.min(SMP_CHECK_CPUS - 1);
        Err(SmpCheckStuck {
            cpus: 1 + self.smp_reached(SMP_DONE),
            expected_cpus: 1 + expected_aps,
            first_missing: (1..=bound).find(late).unwrap_or(0),
        })
    }

    /// Boot-CPU coordinator for live SMP concurrent allocate/free exercise
    /// across `1 + expected_aps` CPUs (and RAM above 512 MiB when present).
    ///
    /// # Errors
    ///
    /// A processor did nothing for the whole `patience`. The pool may still
    /// change, so the boot has to end there.
    pub fn run_smp_check(
        &self,
        expected_aps: usize,
        patience: Patience,
    ) -> Result<SmpCheckReport, SmpCheckStuck> {
        if self.smp_phase.load(Ordering::Acquire) != 0 {
            return Err(SmpCheckStuck {
                cpus: 1,
                expected_cpus: 1 + expected_aps,
                first_missing: usize::from(expected_aps > 0),
            });
        }
        if expected_aps >= SMP_CHECK_CPUS {
            self.smp_phase.store(2, Ordering::Release);
            let late = |cpu: &usize| self.smp_stage[*cpu].load(Ordering::Acquire) < SMP_READY;
            return Err(SmpCheckStuck {
                cpus: 1 + self.smp_reached(SMP_DONE),
                expected_cpus: 1 + expected_aps,
                first_missing: (1..SMP_CHECK_CPUS).find(late).unwrap_or(SMP_CHECK_CPUS),
            });
        }
        let before_free = self.available();
        let before_stats = self.lock.stats();
        let high_total = self.above_512m_total();

        self.smp_await(SMP_READY, expected_aps, patience)?;

        self.smp_ops.store(0, Ordering::Relaxed);
        self.smp_high_ops.store(0, Ordering::Relaxed);
        self.smp_errors.store(0, Ordering::Relaxed);

        // Release all ready APs simultaneously with the BSP!
        self.smp_phase.store(1, Ordering::Release);
        self.run_smp_cpu_rounds(0, 32);
        self.smp_await(SMP_DONE, expected_aps, patience)?;
        self.smp_phase.store(2, Ordering::Release);

        let done_aps = self.smp_reached(SMP_DONE);
        let after_free = self.available();
        let after_stats = self.lock.stats();
        let invariants_ok = self.verify_invariants().is_ok();

        Ok(SmpCheckReport {
            cpus: 1 + done_aps,
            expected_cpus: 1 + expected_aps,
            ops: self.smp_ops.load(Ordering::Acquire),
            high_total,
            high_ops: self.smp_high_ops.load(Ordering::Acquire),
            before_free,
            after_free,
            lock_acquires: after_stats.acquires.saturating_sub(before_stats.acquires),
            lock_contended: after_stats.contended.saturating_sub(before_stats.contended),
            lock_spins: after_stats.spins.saturating_sub(before_stats.spins),
            errors: self.smp_errors.load(Ordering::Acquire),
            invariants_ok,
        })
    }

    fn run_smp_cpu_rounds(&self, cpu_id: usize, rounds: usize) {
        let base = self.base();
        let high_min = base.saturating_add(HIGH_RAM_THRESHOLD);
        let has_high = self.above_512m_total() > 0;
        let mask = AlreadyMaskedIrq;
        let mut local_ops = 0u64;
        let mut local_high_ops = 0u64;
        let mut local_errors = 0usize;

        for _ in 0..rounds {
            let mut batch: [Option<FrameId>; 4] = [None; 4];
            let mut count = 0usize;

            if has_high {
                match self.alloc_above(high_min, cpu_id, &mask, &NoopYield) {
                    Ok(id) => {
                        if id.address < high_min {
                            local_errors += 1;
                        }
                        batch[count] = Some(id);
                        count += 1;
                        local_ops += 1;
                        local_high_ops += 1;
                    }
                    Err(FrameError::OutOfMemory) => {}
                    Err(_) => local_errors += 1,
                }
            }

            while count < batch.len() {
                match self.alloc_id(cpu_id, &mask, &NoopYield) {
                    Ok(id) => {
                        if id.address >= high_min {
                            local_high_ops += 1;
                        }
                        batch[count] = Some(id);
                        count += 1;
                        local_ops += 1;
                    }
                    Err(FrameError::OutOfMemory) => break,
                    Err(_) => {
                        local_errors += 1;
                        break;
                    }
                }
            }

            // Ensure no duplicate frame was ever returned inside this CPU's batch.
            for i in 0..count {
                for j in (i + 1)..count {
                    if batch[i] == batch[j] {
                        local_errors += 1;
                    }
                }
            }

            // Exercise map -> free (quarantined) -> double-free refused -> retire on slot 0.
            if let Some(first) = batch[0] {
                if self.map_id(first, cpu_id, &mask, &NoopYield).is_err() {
                    local_errors += 1;
                } else {
                    local_ops += 1;
                    match self.free_id(first, cpu_id, &mask, &NoopYield) {
                        Ok(FreeOutcome::Quarantined) => {
                            local_ops += 1;
                            if self.free_id(first, cpu_id, &mask, &NoopYield)
                                != Err(FrameError::DoubleFree)
                            {
                                local_errors += 1;
                            }
                            if self
                                .retire_quarantined_id(first, cpu_id, &mask, &NoopYield)
                                .is_err()
                            {
                                local_errors += 1;
                            } else {
                                local_ops += 1;
                            }
                        }
                        _ => local_errors += 1,
                    }
                }
            }

            // Free remaining unmapped frames directly back to the pool.
            for slot in &batch[1..count] {
                if let Some(id) = *slot {
                    match self.free_id(id, cpu_id, &mask, &NoopYield) {
                        Ok(FreeOutcome::Freed) => local_ops += 1,
                        _ => local_errors += 1,
                    }
                }
            }
        }

        self.smp_ops.fetch_add(local_ops, Ordering::Release);
        self.smp_high_ops
            .fetch_add(local_high_ops, Ordering::Release);
        if local_errors > 0 {
            self.smp_errors.fetch_add(local_errors, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use fos_frame_sync::{AtomicIrqMask, LockClass};

    use super::*;

    fn boxed_pool(
        base: u64,
        ranges: impl IntoIterator<Item = core::ops::Range<u64>>,
    ) -> Result<Box<BootFrames>, &'static str> {
        let pool = Box::new(BootFrames::empty());
        pool.init(base, ranges)?;
        Ok(pool)
    }

    #[test]
    fn holes_exhaustion_and_reuse() {
        let mut scratch = LoaderScratch([0; PAGE as usize]);
        let addr = scratch.0.as_ptr() as u64;
        let reserved = boxed_pool(addr, core::iter::once(addr + PAGE..addr + 2 * PAGE)).unwrap();
        let free = boxed_pool(addr, core::iter::once(addr..addr + PAGE)).unwrap();
        assert!(scratch.retired(&reserved));
        assert!(!scratch.retired(&free));
        for at in [0, 31, 32, 512, PAGE as usize - 1] {
            scratch.0[at] = 1;
            assert!(!scratch.retired(&reserved));
            scratch.0[at] = 0;
        }
        drop(reserved);
        drop(free);

        let pool = boxed_pool(PAGE, [PAGE..3 * PAGE, WINDOW..WINDOW + PAGE]).unwrap();
        assert!(pool.excludes_boot_span(3 * PAGE, BootPages::BYTES));
        let scratch_pool = Box::new(BootFrames::empty());
        for offset in 0..4 {
            let free_pg = (8 + offset) * PAGE;
            scratch_pool
                .init(PAGE, [PAGE..2 * PAGE, free_pg..free_pg + PAGE])
                .unwrap();
            assert!(!scratch_pool.excludes_boot_span(8 * PAGE, BootPages::BYTES));
        }
        assert_eq!(pool.census_twice(), Ok(3));
        assert!(pool.excludes_boot_page(3 * PAGE));
        assert!(!pool.excludes_boot_page(3 * PAGE + 1));
        assert!(!pool.excludes_boot_page(WINDOW));
        assert!(pool.excludes_boot_span(3 * PAGE, WINDOW - 3 * PAGE));
        assert!(!pool.excludes_boot_span(3 * PAGE, WINDOW - 2 * PAGE));
        assert!(!pool.excludes_boot_span(PAGE, 0));
        assert!(!pool.excludes_boot_span(u64::MAX - PAGE + 1, PAGE));
        let base = core::ptr::without_provenance_mut::<BootStacks>((4 * PAGE) as usize);
        let heap = (16 * PAGE, 65 * PAGE);
        assert_eq!(BootStacks::guards(base), [4 * PAGE, 9 * PAGE]);
        assert_eq!(BootStacks::top(base, 0).unwrap() as u64, 9 * PAGE);
        assert_eq!(BootStacks::top(base, 1).unwrap() as u64, 14 * PAGE);
        assert!(BootStacks::top(base, usize::MAX).is_none());
        assert!(BootStacks::check_backing(base, heap, &pool, |addr, len| (
            addr, len
        )
            == heap
            || ([5 * PAGE, 10 * PAGE].contains(&addr) && len == 4 * PAGE)));
        for alias in [4, 8, 9, 13, 16, 42, 80] {
            scratch_pool
                .init(0, [alias * PAGE..(alias + 1) * PAGE, WINDOW..WINDOW + PAGE])
                .unwrap();
            assert!(!BootStacks::check_backing(
                base,
                heap,
                &scratch_pool,
                |_, _| true
            ));
        }
        let first = pool.allocate().unwrap();
        let second = pool.allocate().unwrap();
        let last = pool.allocate().unwrap();
        assert_eq!(
            (first.address(), second.address(), last.address()),
            (PAGE, 2 * PAGE, WINDOW)
        );
        assert!(pool.allocate().is_none());
        drop(second);
        assert_eq!(pool.allocate().unwrap().address(), 2 * PAGE);
        assert_eq!(pool.available(), 1);
        verify_heap_restore_and_uninit_fail_closed();
    }

    fn verify_heap_restore_and_uninit_fail_closed() {
        // Uninitialized or failed-init pools must fail closed (never claim exclusion or audit).
        let empty = Box::new(BootFrames::empty());
        assert!(!empty.excludes_boot_span(PAGE, PAGE));
        assert!(!empty.excludes_boot_page(PAGE));
        assert!(!empty.numbered_mapped(|_, _| true));
        assert_eq!(empty.census_twice(), Err("no_boot_frames"));
        assert_eq!(empty.carve_records(), Err("page_records_order"));

        empty.init(PAGE, core::iter::once(PAGE..3 * PAGE)).unwrap();
        assert!(empty.excludes_boot_page(3 * PAGE));
        assert!(empty.numbered_mapped(|_, _| true));
        assert_eq!(empty.census_twice(), Ok(2));

        assert!(empty.init(0, [0..PAGE, 0..PAGE]).is_err());
        assert!(!empty.excludes_boot_page(PAGE));
        assert!(!empty.numbered_mapped(|_, _| true));
        assert_eq!(empty.census_twice(), Err("no_boot_frames"));

        // Positive: clean `with_heap` restores all 64 loaned frames and preserves invariants.
        let clean = boxed_pool(0, core::iter::once(BLOCK..3 * BLOCK)).unwrap();
        assert!(clean.prepare_heap(|_, _| true));
        assert_eq!(clean.census_twice(), Ok(128));
        let ok = clean.with_heap(|heap_addr, remaining| {
            assert_eq!((heap_addr, remaining), (BLOCK, 64));
            let tmp = clean.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
            assert_eq!(tmp.address, 2 * BLOCK);
            assert_eq!(
                clean.free_id(tmp, 0, &AlreadyMaskedIrq, &NoopYield),
                Ok(FreeOutcome::Freed)
            );
            Ok(42usize)
        });
        assert_eq!(ok, Ok(42));
        assert_eq!(clean.available(), 128);
        assert!(clean.verify_invariants().is_ok());

        // Planted-negative: freeing one loaned heap frame early while leaking one non-heap frame
        // leaves `available == expected_total - HEAP_PAGES`, but must fail closed without
        // double-incrementing `available` or corrupting the census.
        let corrupt = boxed_pool(0, core::iter::once(BLOCK..3 * BLOCK)).unwrap();
        assert!(corrupt.prepare_heap(|_, _| true));
        assert_eq!(corrupt.census_twice(), Ok(128));
        let res = corrupt.with_heap(|heap_addr, _| {
            let leaked = corrupt.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
            assert_eq!(leaked.address, 2 * BLOCK);
            let early = FrameId {
                index: (heap_addr / PAGE) as usize,
                address: heap_addr,
            };
            assert_eq!(
                corrupt.free_id(early, 0, &AlreadyMaskedIrq, &NoopYield),
                Ok(FreeOutcome::Freed)
            );
            Ok(())
        });
        assert_eq!(res, Err("reason=heap_frame_restore"));
        assert_eq!(corrupt.available(), 64);
        assert!(corrupt.verify_invariants().is_ok());
    }

    /// `fos-gmu0o.3.3`: the records have room for every page with a number, lie as high as they can,
    /// leave the pool for good and move nothing else.
    #[test]
    fn sets_the_page_records_aside_for_good() {
        const MIB: u64 = 1 << 20;
        let carved = |ranges: &[(u64, u64)], at: u64, words: usize| {
            let pool = boxed_pool(0, ranges.iter().map(|&(start, end)| start..end)).unwrap();
            let before = pool.verify_invariants().unwrap();
            assert_eq!(pool.records(), None);
            assert_eq!(pool.carve_records(), Ok(()));
            let (records, pages) = pool.records().unwrap();
            assert_eq!(records, at);
            let last = ranges.iter().map(|&(_, end)| end.min(WINDOW)).max();
            assert!(pages as u64 * PAGE >= last.unwrap());
            // Half of it is for the records, and half for whole leaf tables of the same pages.
            let (bytes, half) = (words as u64 * 64 * PAGE, words as u64 * 32 * PAGE);
            assert!(pages as u64 * 8 <= half && pages as u64 * 8 + 32 * PAGE > half);
            let (leaves, entries) = pool.leaves().unwrap();
            assert_eq!(leaves, records + half);
            assert!(entries >= pages && entries % 512 == 0 && entries as u64 * 8 <= half);
            assert!(pool.excludes_boot_span(records, bytes));
            let after = pool.verify_invariants().unwrap();
            assert_eq!(after.total, before.total - words * 64);
            assert_eq!(after.free, after.total);
            let high = ranges
                .iter()
                .map(|&(start, end)| (end - start.max(HIGH_RAM_THRESHOLD).min(end)) / PAGE);
            let high = high.sum::<u64>()
                - (at + bytes - at.max(HIGH_RAM_THRESHOLD).min(at + bytes)) / PAGE;
            assert_eq!(after.above_512m_total as u64, high);
            assert_eq!(pool.carve_records(), Err("page_records_order"));
            // The question names every page that can come, once, and one of them is enough for a no.
            let asked = core::cell::RefCell::new(Vec::new());
            assert!(pool.numbered_mapped(|start, len| {
                let pages = (start..start + len).step_by(PAGE as usize);
                asked.borrow_mut().extend(pages);
                true
            }));
            let asked = asked.into_inner();
            for page in [asked[0], asked[asked.len() / 2], asked[asked.len() - 1]] {
                assert!(!pool.numbered_mapped(|start, len| !(start..start + len).contains(&page)));
            }
            let mut given = Vec::new();
            assert_eq!(pool.available_numbered(), asked.len());
            while let Ok(id) = pool.alloc_numbered(0, &AlreadyMaskedIrq, &NoopYield) {
                assert_eq!(id.address, id.index as u64 * PAGE);
                assert!(id.index < pages);
                assert!(!(at..at + bytes).contains(&id.address));
                given.push(id.address);
            }
            assert_eq!(pool.available_numbered(), 0);
            given.sort_unstable();
            assert!(given == asked);
            let mut blocks = [0; WORDS / 512];
            for block in given.iter().map(|at| (at / (2 * MIB)) as usize) {
                blocks[block / 64] |= 1 << (block % 64);
            }
            assert_eq!(pool.numbered_blocks(), blocks);
            (given.len(), pool)
        };
        // A guest with 128 MiB, a machine with 1 GiB and more, and one whose records lie on both sides
        // of 512 MiB.
        let (all, small) = carved(&[(MIB, 84 * MIB)], 84 * MIB - MIB / 2, 2);
        assert_eq!(all, 83 * 256 - 128);
        assert_eq!(small.available(), 0);
        carved(&[(MIB, 150 * MIB)], 150 * MIB - 3 * MIB / 4, 3);
        let (all, large) = carved(
            &[(MIB, WINDOW), (WINDOW, WINDOW + 2 * PAGE)],
            WINDOW - 4 * MIB,
            16,
        );
        assert_eq!(all, 1023 * 256 - 1024);
        let extra = large.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        assert_eq!((extra.address, large.available()), (WINDOW, 1));
        let hole = 513 * MIB;
        carved(&[(MIB, hole), (WINDOW - PAGE, WINDOW)], hole - 4 * MIB, 16);

        let idle = || boxed_pool(0, core::iter::once(MIB..hole)).unwrap();
        let (mut whole, mut pool) = (idle(), idle());
        pool.carve_records().unwrap();
        assert!(whole.prepare_heap(|_, _| true) && pool.prepare_heap(|_, _| true));
        assert_eq!(
            pool.lock.get_mut().heap_start.load(Ordering::Relaxed),
            whole.lock.get_mut().heap_start.load(Ordering::Relaxed)
        );

        let busy = boxed_pool(0, core::iter::once(MIB..2 * MIB)).unwrap();
        let lent = busy.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        assert_eq!(busy.carve_records(), Err("page_records_order"));
        busy.free_id(lent, 0, &AlreadyMaskedIrq, &NoopYield)
            .unwrap();
        assert_eq!(busy.carve_records(), Ok(()));
        busy.init(0, core::iter::once(MIB..2 * MIB)).unwrap();
        assert_eq!((busy.records(), busy.carve_records()), (None, Ok(())));
        // No 64 pages in one word, only the word with address 0, and no page with a number.
        let odd = MIB + PAGE;
        for range in [odd..odd + 126 * PAGE, 0..MIB / 4, WINDOW..WINDOW + MIB] {
            let pool = boxed_pool(0, core::iter::once(range)).unwrap();
            let available = pool.available();
            assert_eq!(pool.carve_records(), Err("no_page_records"));
            assert_eq!((pool.available(), pool.records()), (available, None));
        }
    }

    /// `fos-7pojb`: Blocks of the kernel's heap come from the top of the window. Exactly their
    /// pages leave the pool, and only such pages come back.
    #[test]
    fn lends_heap_blocks_from_the_top_and_takes_only_those_back() {
        const HIGH: u64 = HIGH_RAM_THRESHOLD;
        let take = |pool: &BootFrames, run| pool.take_block(run, 0, &AlreadyMaskedIrq, &NoopYield);
        let give = |pool: &BootFrames, (address, pages)| {
            pool.give_block(address, pages, 0, &AlreadyMaskedIrq, &NoopYield)
        };
        // Words 1 and 2 are whole. Word 3 has 10 pages, a hole, and 44 pages. Word 5 has 50. Above
        // 512 MiB there is one whole word, and one with 8 pages.
        let pool = boxed_pool(
            0,
            [
                PAGE..3 * BLOCK + 10 * PAGE,
                3 * BLOCK + 20 * PAGE..4 * BLOCK,
                5 * BLOCK..5 * BLOCK + 50 * PAGE,
                HIGH..HIGH + BLOCK + 8 * PAGE,
            ],
        )
        .unwrap();
        let before = pool.verify_invariants().unwrap();
        // One page that is not mapped is enough, and be it the last one.
        let last = HIGH + BLOCK + 7 * PAGE;
        assert!(!pool.prepare_heap(|start, len| !(start..start + len).contains(&last)));
        assert!(pool.prepare_heap(|_, _| true));
        let holed = !0 << 20 | 0x3ff;
        let given = [
            (0, None),
            (65, None),
            (1, Some((HIGH, u64::MAX))),
            (1, Some((2 * BLOCK, u64::MAX))),
            (64, Some((BLOCK, u64::MAX))),
            (64, None),
            (51, None),
            (45, Some((5 * BLOCK, (1 << 50) - 1))),
            (45, None),
            (1, Some((3 * BLOCK, holed))),
            (9, None),
            (8, Some((HIGH + BLOCK, 0xff))),
            // Word 0 still has 63 pages, but a block there would begin at address 0.
            (1, None),
        ];
        let mut free = before.free;
        for (run, block) in given {
            assert_eq!(take(&pool, run), block, "{run}");
            free -= block.map_or(0, |(_, pages)| pages.count_ones() as usize);
            assert_eq!(pool.available(), free, "{run}");
        }
        assert_eq!(free, 63);
        let mut single = Vec::new();
        while let Ok(id) = pool.alloc_id(0, &AlreadyMaskedIrq, &NoopYield) {
            assert!(id.address < BLOCK);
            single.push(id);
        }
        assert_eq!(single.len(), 63);

        for wrong in [
            (3 * BLOCK, u64::MAX),
            (4 * BLOCK, 1),
            (BLOCK, 0),
            (BLOCK + PAGE, 1),
            (BLOCK + 8, 1),
            (0, 1),
            (HIGH + 2 * BLOCK, 1),
            (WINDOW, 1),
            (u64::MAX - BLOCK + 1, 1),
        ] {
            assert_eq!(give(&pool, wrong), Err(FrameError::InvalidFrame));
        }
        assert_eq!(pool.available(), 0);
        for (_, block) in given.into_iter().rev() {
            let Some(block) = block else { continue };
            assert_eq!(give(&pool, block), Ok(()));
            assert_eq!(give(&pool, block), Err(FrameError::DoubleFree));
            free += block.1.count_ones() as usize;
            assert_eq!(pool.available(), free - 63);
            // The pool gives the next single page from its lowest word again. The cache is empty.
            pool.verify_invariants().unwrap();
            let id = pool.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
            assert!(id.address <= block.0);
            pool.free_id(id, 0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        }
        for id in single {
            pool.free_id(id, 0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        }
        let after = pool.verify_invariants().unwrap();
        assert_eq!(
            (after.free, after.above_512m_free),
            (before.free, before.above_512m_free)
        );
        assert_eq!(pool.census_twice(), Ok(before.free));

        // A page that is mapped, or was a moment ago, does not come from here.
        let id = pool.alloc_id(0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        pool.map_id(id, 0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        let page = (0, 1 << (id.address / PAGE));
        assert_eq!(give(&pool, page), Err(FrameError::FrameStillMapped));
        pool.free_id(id, 0, &AlreadyMaskedIrq, &NoopYield).unwrap();
        assert!(give(&pool, page).is_err());
        assert_eq!(pool.available(), before.free - 1);

        // On aarch64 the window begins at 1 GiB, and its first word is as good as any other.
        let pool = boxed_pool(WINDOW, core::iter::once(WINDOW..WINDOW + BLOCK)).unwrap();
        assert_eq!(take(&pool, 64), Some((WINDOW, u64::MAX)));
        assert_eq!(give(&pool, (WINDOW, u64::MAX)), Ok(()));
        assert_eq!(pool.available(), 64);
    }

    #[test]
    fn refuses_bad_ranges_and_detects_lost_page() {
        let layout = |info, stack| BootPages::valid_user_layout(0..9 * PAGE, info, 0, PAGE, stack);
        assert!(layout(5 * PAGE, 2 * PAGE));
        assert!(!layout(4 * PAGE, 2 * PAGE));
        assert!(!layout(6 * PAGE, 2 * PAGE));
        assert!(!layout(2 * PAGE, 7 * PAGE));
        assert!(!layout(4 * PAGE, 3 * PAGE));
        assert!(!layout(u64::MAX - PAGE + 1, 2 * PAGE));
        assert!(!layout(4 * PAGE, u64::MAX - PAGE + 1));
        let mut pages = BootPages::EMPTY;
        for len in [0, 513, 4097] {
            let input = Some(BootInput {
                wire: &[0; 4097][..len],
                kernel: &[0; PAGE as usize],
                archive: &[0; 2 * PAGE as usize],
            });
            assert!(pages.install(input).is_err());
            assert!(!pages.matches(input));
        }
        assert!(boxed_pool(0, [0..PAGE, 0..PAGE]).is_err());
        assert!(boxed_pool(0, [1..PAGE, PAGE..2 * PAGE]).is_err());
        assert!(boxed_pool(u64::MAX, []).is_err());
        let mut pool = boxed_pool(0, [0..PAGE, 2 * PAGE..3 * PAGE]).unwrap();
        pool.lock.get_mut().free[0].store(1, Ordering::Relaxed);
        assert_eq!(pool.census_twice(), Err("boot_frame_census"));
        let pool = boxed_pool(0, [PAGE..2 * PAGE, 3 * PAGE..4 * PAGE]).unwrap();
        core::mem::forget(pool.allocate().unwrap());
        assert!(!pool.excludes_boot_page(PAGE));
        assert!(!pool.excludes_boot_page(2 * PAGE));
    }

    #[test]
    fn covers_ram_above_512m_and_overflow_extents_with_quarantine_and_locking() {
        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;
        // Low RAM, RAM strictly above 512 MiB (at 768 MiB), AND RAM above the 2 GiB
        // dense bitmap window (at 4 GiB) all admitted and conserved.
        let pool = boxed_pool(
            0,
            [
                MIB..MIB + 4 * PAGE,
                768 * MIB..768 * MIB + 4 * PAGE,
                4 * GIB..4 * GIB + 4 * PAGE,
            ],
        )
        .unwrap();
        let census = pool.verify_invariants().unwrap();
        assert_eq!(census.total, 12);
        assert_eq!(census.free, 12);
        assert_eq!(census.above_512m_total, 8);
        assert_eq!(census.above_512m_free, 8);
        assert_eq!(census.extra_extent_total, 4);

        let mask = AtomicIrqMask::new(false);
        // Allocate strictly above 512 MiB and verify map -> free (quarantined) -> double free refused -> retire.
        let hi = pool
            .alloc_above(HIGH_RAM_THRESHOLD, 0, &mask, &NoopYield)
            .unwrap();
        assert_eq!(hi.address, 768 * MIB);
        assert!(!mask.is_masked());
        pool.map_id(hi, 0, &mask, &NoopYield).unwrap();
        assert_eq!(
            pool.map_id(hi, 0, &mask, &NoopYield),
            Err(FrameError::AlreadyMapped)
        );
        assert_eq!(
            pool.free_id(hi, 0, &mask, &NoopYield),
            Ok(FreeOutcome::Quarantined)
        );
        assert_eq!(
            pool.free_id(hi, 0, &mask, &NoopYield),
            Err(FrameError::DoubleFree)
        );
        let mid = pool.verify_invariants().unwrap();
        assert_eq!(mid.quarantined, 1);
        assert_eq!(mid.free, 11);
        pool.retire_quarantined_id(hi, 0, &mask, &NoopYield)
            .unwrap();
        assert_eq!(
            pool.retire_quarantined_id(hi, 0, &mask, &NoopYield),
            Err(FrameError::NotQuarantined)
        );

        // Allocate strictly from the 4 GiB overflow extent, map/unmap/quarantine/retire, and restore.
        let ex = pool.alloc_above(4 * GIB, 1, &mask, &NoopYield).unwrap();
        assert_eq!(ex.address, 4 * GIB);
        assert_eq!(ex.index, EXTRA_FRAME_INDEX);
        pool.map_id(ex, 1, &mask, &NoopYield).unwrap();
        pool.unmap_id(ex, 1, &mask, &NoopYield).unwrap();
        pool.quarantine_id(ex, 1, &mask, &NoopYield).unwrap();
        assert_eq!(
            pool.free_id(ex, 1, &mask, &NoopYield),
            Err(FrameError::DoubleFree)
        );
        pool.retire_quarantined_id(ex, 1, &mask, &NoopYield)
            .unwrap();

        // Full CpuLockState integration + refusal under RunQueue + unmasked IRQ fault.
        let mut cpu = CpuLockState::try_new(0, 8, 4).unwrap();
        let mut budget = AllocBudget::unlimited();
        let f = pool
            .alloc_id_checked(&mut cpu, &mask, &mut budget, &NoopYield)
            .unwrap();
        assert_eq!(cpu.hold_count(), 0);
        cpu.acquire(LockClass::RunQueue(0), &mut budget, &NoopYield)
            .unwrap();
        assert!(matches!(
            pool.alloc_id_checked(&mut cpu, &mask, &mut budget, &NoopYield),
            Err(FrameError::LockSync(SyncError::LockOrderViolation { .. }))
        ));
        cpu.release(LockClass::RunQueue(0), &NoopYield).unwrap();
        assert_eq!(
            pool.alloc_id(0, &UnmaskedFaultIrq, &NoopYield),
            Err(FrameError::IrqNotMaskedWhileHeld)
        );
        pool.free_id(f, 0, &mask, &NoopYield).unwrap();

        let end = pool.verify_invariants().unwrap();
        assert_eq!(end.free, 12);
        assert_eq!(end.quarantined, 0);
        assert_eq!(end.allocated_mapped, 0);
        assert!(end.lock_stats.acquires > 0);
        verify_unlock_rollback_and_extra_invariants();
    }

    fn verify_unlock_rollback_and_extra_invariants() {
        const GIB: u64 = 1 << 30;
        struct UnmaskOnUnlock {
            checks: AtomicUsize,
        }
        impl IrqMask for UnmaskOnUnlock {
            fn save_and_mask(&self) -> bool {
                false
            }
            fn restore(&self, _prev_masked: bool) {}
            fn is_masked(&self) -> bool {
                // `lock()` and `lock_with_cpu_state()` observe masked (calls 0 and 1);
                // `CheckedIrqSpinGuard::unlock()` observes unmasked (call 2).
                self.checks.fetch_add(1, Ordering::Relaxed) < 2
            }
        }

        // Planted-negative: `alloc_id_checked` failing during `unlock` must roll back the
        // allocated frame for both bitmap and overflow-extent pools (zero frame leak).
        for range in [PAGE..3 * PAGE, 4 * GIB..4 * GIB + 2 * PAGE] {
            let pool = boxed_pool(0, core::iter::once(range)).unwrap();
            let mut cpu = CpuLockState::try_new(0, 8, 4).unwrap();
            let mut budget = AllocBudget::unlimited();
            let bad_mask = UnmaskOnUnlock {
                checks: AtomicUsize::new(0),
            };
            assert_eq!(
                pool.alloc_id_checked(&mut cpu, &bad_mask, &mut budget, &NoopYield),
                Err(FrameError::IrqNotMaskedWhileHeld)
            );
            assert_eq!(cpu.hold_count(), 0);
            assert_eq!(pool.available(), 2);
            assert!(pool.verify_invariants().is_ok());
        }

        // Planted-negative: `verify_invariants` must reject an extra-extent tracked slot
        // aliasing the unbumped virgin tail or duplicating another bumped slot.
        let mut extra_pool = boxed_pool(0, core::iter::once(4 * GIB..4 * GIB + 4 * PAGE)).unwrap();
        let a = extra_pool
            .alloc_id(0, &AlreadyMaskedIrq, &NoopYield)
            .unwrap();
        assert_eq!(a.address, 4 * GIB);
        assert!(extra_pool.verify_invariants().is_ok());

        extra_pool.lock.get_mut().extra_tracked[1]
            .addr
            .store(4 * GIB + PAGE, Ordering::Relaxed);
        extra_pool.lock.get_mut().extra_tracked[1]
            .state
            .store(EXTRA_ALLOCATED, Ordering::Relaxed);
        assert_eq!(
            extra_pool.verify_invariants(),
            Err("extra_slot_out_of_extent")
        );

        extra_pool.lock.get_mut().extra_tracked[1]
            .addr
            .store(4 * GIB, Ordering::Relaxed);
        assert_eq!(extra_pool.verify_invariants(), Err("duplicate_extra_slot"));

        extra_pool.lock.get_mut().extra_tracked[1]
            .addr
            .store(0, Ordering::Relaxed);
        extra_pool.lock.get_mut().extra_tracked[1]
            .state
            .store(EXTRA_EMPTY, Ordering::Relaxed);
        extra_pool
            .free_id(a, 0, &AlreadyMaskedIrq, &NoopYield)
            .unwrap();
        assert_eq!(extra_pool.verify_invariants().unwrap().free, 4);
    }

    #[test]
    fn seeded_fault_modes_trigger_detectable_violations() {
        let pool = boxed_pool(0, core::iter::once(PAGE..5 * PAGE)).unwrap();
        let mask = AtomicIrqMask::new(false);

        // 1. ReturnFrameTwice hands out the same live frame twice.
        let a = pool.alloc_id(0, &mask, &NoopYield).unwrap();
        pool.set_fault_mode(AllocFault::ReturnFrameTwice);
        let b = pool.alloc_id(1, &mask, &NoopYield).unwrap();
        assert_eq!(a, b);
        pool.set_fault_mode(AllocFault::None);
        pool.free_id(a, 0, &mask, &NoopYield).unwrap();

        // 2. ReuseQuarantined hands out a quarantined frame before retire.
        let q = pool.alloc_id(0, &mask, &NoopYield).unwrap();
        pool.quarantine_id(q, 0, &mask, &NoopYield).unwrap();
        pool.set_fault_mode(AllocFault::ReuseQuarantined);
        let reused = pool.alloc_id(1, &mask, &NoopYield).unwrap();
        assert_eq!(reused, q);
        pool.set_fault_mode(AllocFault::None);
        pool.free_id(reused, 1, &mask, &NoopYield).unwrap();

        // 3. UnmaskedIrqWhileHeld fails closed with IrqNotMaskedWhileHeld.
        pool.set_fault_mode(AllocFault::UnmaskedIrqWhileHeld);
        assert_eq!(
            pool.alloc_id(0, &mask, &NoopYield),
            Err(FrameError::IrqNotMaskedWhileHeld)
        );
        pool.set_fault_mode(AllocFault::None);
        assert_eq!(pool.verify_invariants().unwrap().free, 4);
    }

    /// 64 low frames, free for the check.
    fn checked_pool() -> Box<BootFrames> {
        boxed_pool(0, core::iter::once(PAGE..65 * PAGE)).unwrap()
    }

    #[test]
    fn fos_ay93u_the_check_waits_while_processors_arrive() {
        // The clock goes on only when this test says so.
        static CLOCK: AtomicU64 = AtomicU64::new(0);
        static LOOKS: AtomicU64 = AtomicU64::new(0);
        fn clock() -> u64 {
            LOOKS.fetch_add(1, Ordering::AcqRel);
            CLOCK.load(Ordering::Acquire)
        }
        // After two more looks the boot processor has seen all there was.
        let seen = || {
            let from = LOOKS.load(Ordering::Acquire);
            while LOOKS.load(Ordering::Acquire) < from + 2 {
                std::thread::yield_now();
            }
        };
        let pool = checked_pool();
        let report = std::thread::scope(|scope| {
            scope.spawn(|| {
                for cpu in 1..=3 {
                    // Never 100 without an arrival, but 270 in all.
                    for _ in 0..90 {
                        seen();
                        CLOCK.fetch_add(1, Ordering::AcqRel);
                    }
                    seen();
                    let pool = &pool;
                    scope.spawn(move || pool.smp_ap_worker(cpu));
                    // The clock stands still until this thread runs.
                    while pool.smp_reached(SMP_READY) < cpu {
                        std::thread::yield_now();
                    }
                }
            });
            pool.run_smp_check(3, Patience::new(clock, 100))
        });
        let report = report.expect("every processor came in time");
        assert!(report.passed(), "{report:?}");
        assert_eq!((report.cpus, report.before_free), (4, 64));
    }

    #[test]
    fn fos_ay93u_a_missing_processor_is_named_and_the_pool_left_alone() {
        // Goes on by one with each look, unless this test holds it.
        static HELD: AtomicBool = AtomicBool::new(false);
        static LOOKS: AtomicU64 = AtomicU64::new(0);
        fn clock() -> u64 {
            let goes_on = !HELD.load(Ordering::Acquire);
            LOOKS.fetch_add(u64::from(goes_on), Ordering::Relaxed)
        }
        let patience = Patience::new(clock, 1000);
        let stuck = |cpus, first_missing| SmpCheckStuck {
            cpus,
            expected_cpus: 3,
            first_missing,
        };

        // The second one never comes. Nobody touches the pool then, not even
        // one that comes after the end.
        let pool = checked_pool();
        std::thread::scope(|scope| {
            scope.spawn(|| pool.smp_ap_worker(1));
            while pool.smp_reached(SMP_READY) < 1 {
                std::thread::yield_now();
            }
            let acquires = pool.lock_stats().acquires;
            assert_eq!(pool.run_smp_check(2, patience), Err(stuck(1, 2)));
            pool.smp_ap_worker(2);
            assert_eq!(pool.smp_reached(SMP_DONE), 0);
            // The boot processor's two looks at the pool before the start.
            assert_eq!(pool.lock_stats().acquires, acquires + 2);
        });

        // The first one comes and then stands still. The other one is through.
        let pool = checked_pool();
        pool.smp_reach(1, SMP_READY);
        HELD.store(true, Ordering::Release);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                pool.smp_ap_worker(2);
                HELD.store(false, Ordering::Release);
            });
            assert_eq!(pool.run_smp_check(2, patience), Err(stuck(2, 1)));
        });

        verify_smp_barrier_reuse_and_bounds();
    }

    fn verify_smp_barrier_reuse_and_bounds() {
        static TICKS: AtomicU64 = AtomicU64::new(0);
        fn tick() -> u64 {
            TICKS.fetch_add(1, Ordering::Relaxed)
        }
        let patience = Patience::new(tick, 64);

        // Invalid AP IDs (0 and >= SMP_CHECK_CPUS) are ignored without blocking.
        let pool = checked_pool();
        pool.smp_ap_worker(0);
        pool.smp_ap_worker(SMP_CHECK_CPUS);
        assert_eq!(pool.smp_reached(SMP_READY), 0);

        // Positive: single-CPU run (`expected_aps = 0`) succeeds once.
        let first = pool.run_smp_check(0, patience).unwrap();
        assert!(first.passed());

        // Planted-negative: reusing a spent SMP barrier must fail closed without touching the
        // pool or returning a false-pass report even if stale `SMP_DONE` stages exist.
        pool.smp_reach(1, SMP_DONE);
        let before_acquires = pool.lock_stats().acquires;
        assert_eq!(
            pool.run_smp_check(1, patience),
            Err(SmpCheckStuck {
                cpus: 1,
                expected_cpus: 2,
                first_missing: 1,
            })
        );
        assert_eq!(
            pool.run_smp_check(0, patience),
            Err(SmpCheckStuck {
                cpus: 1,
                expected_cpus: 1,
                first_missing: 0,
            })
        );
        assert_eq!(pool.lock_stats().acquires, before_acquires);

        // Planted-negative: `expected_aps >= SMP_CHECK_CPUS` fails closed immediately without
        // spinning or misattributing `first_missing = 0`.
        let over = checked_pool();
        let before_ticks = TICKS.load(Ordering::Relaxed);
        assert_eq!(
            over.run_smp_check(SMP_CHECK_CPUS, patience),
            Err(SmpCheckStuck {
                cpus: 1,
                expected_cpus: 1 + SMP_CHECK_CPUS,
                first_missing: 1,
            })
        );
        assert_eq!(TICKS.load(Ordering::Relaxed), before_ticks);

        let full_ready = checked_pool();
        for cpu in 1..SMP_CHECK_CPUS {
            full_ready.smp_reach(cpu, SMP_READY);
        }
        assert_eq!(
            full_ready.run_smp_check(SMP_CHECK_CPUS, patience),
            Err(SmpCheckStuck {
                cpus: 1,
                expected_cpus: 1 + SMP_CHECK_CPUS,
                first_missing: SMP_CHECK_CPUS,
            })
        );
    }

    #[test]
    fn failed_init_clears_partial_bitmap_and_extra_extents_before_reinit() {
        let pool = BootFrames::empty();
        // Mid-loop invalid_frame_range after admitting PA 0x0 must clear free[0]/managed[0].
        assert_eq!(pool.init(0, [0..PAGE, 1..PAGE]), Err("invalid_frame_range"));
        // Re-initializing WITHOUT PA 0x0 must never hand out unadmitted PA 0x0 or underflow `available`.
        pool.init(0, core::iter::once(PAGE..2 * PAGE))
            .expect("clean re-init");
        assert_eq!(pool.total(), 1);
        assert_eq!(pool.available(), 1);
        let f = pool
            .alloc_id(0, &AlreadyMaskedIrq, &NoopYield)
            .expect("single frame");
        assert_eq!(f.address, PAGE);
        assert_eq!(pool.available(), 0);
        assert_eq!(
            pool.alloc_id(0, &AlreadyMaskedIrq, &NoopYield),
            Err(FrameError::OutOfMemory)
        );
        assert_eq!(pool.available(), 0);
        assert!(pool.verify_invariants().is_ok());

        // Re-initializing with PA 0x0 after a duplicate_frame abort must not spuriously collide.
        assert_eq!(pool.init(0, [0..PAGE, 0..PAGE]), Err("duplicate_frame"));
        pool.init(0, core::iter::once(0..PAGE))
            .expect("re-init PA 0x0 cleanly");
        assert_eq!(pool.total(), 1);
        assert_eq!(pool.available(), 1);
        assert!(pool.verify_invariants().is_ok());

        // Mid-loop extra-extent duplicate_frame must clear partially written extra_extents too.
        let high_a = WINDOW;
        let high_b = WINDOW + PAGE;
        assert_eq!(
            pool.init(0, [0..PAGE, high_a..high_b, high_a..high_b]),
            Err("duplicate_frame")
        );
        pool.init(0, core::iter::once(high_b..high_b + PAGE))
            .expect("re-init high extent cleanly");
        assert_eq!(pool.total(), 1);
        assert_eq!(pool.available(), 1);
        let hf = pool
            .alloc_id(0, &AlreadyMaskedIrq, &NoopYield)
            .expect("high frame");
        assert_eq!(hf.address, high_b);
        assert_eq!(
            pool.alloc_id(0, &AlreadyMaskedIrq, &NoopYield),
            Err(FrameError::OutOfMemory)
        );
        assert!(pool.verify_invariants().is_ok());
    }
}
