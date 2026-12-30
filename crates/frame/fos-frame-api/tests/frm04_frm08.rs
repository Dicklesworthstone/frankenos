//! `FRM.04` (`fos-a1jl`, `fos-8yod`), `FRM.06` (`fos-1kc`, `fos-dan`), & `FRM.08`
//! (`fos-zpsb`, `fos-10ij`, `fos-n1sn`, `fos-vggb`, `fos-yr6x`) executable verification,
//! seeded negative fault controls, and §36.7 boot-to-userspace simulation across both ISAs.
#![forbid(unsafe_code)]

use std::alloc::Layout;
use std::cell::{Cell, RefCell};

use fos_frame_api::Provenance;
use fos_frame_api::mm::{
    FrameCensusOracle, FrameKind, FrameSource, GRANULE_4K, GRANULE_16K, HEAP_BLOCK_PAGES,
    HEAP_BLOCKS, HeapBlock, HeapBudget, HeapCache, HeapHome, HeapMarks, HeapRefusal, KeptUse,
    KernelHeap, KernelSlabHeap, MemoryRangeKind, MmError, MmOracleFault, PhysicalRange,
    SLAB_CLASSES, TypedFramePool, cache_room,
};
use fos_frame_api::time::{
    BOOT_DELAYS_NS, BROADCAST_VECTOR, CalibrationSample, ClockSource, CpuTimerCaps, DeadlineRun,
    DeadlineTimer, Interrupt, IrqController, IrqCx, IrqLine, MAX_EARLY_PPM, MAX_RECORDED_FIRES,
    MonotonicClock, OneShot, ParavirtualPage, TimeError, TimeOracle, TimeOracleFault, TimerWheel,
    WrappingClock, fire_deadlines, write_clock_check, write_deadlines,
};
use fos_frame_api::trap::{
    ARM64_SPSR_EL0T, ARM64_SPSR_FORBIDDEN, AddrWidth, Arm64UserContext, CodeRange,
    CpuContextEngine, DebugRegs, ExtendedState, GatewayDescriptor, GatewayStub, InterruptedFrame,
    Isa, MAX_ABANDONED_STACKS, NmiCpuState, NmiEntryReport, OriginClass, PacKeys, Personality,
    RFLAGS_AC, RFLAGS_IF, RFLAGS_IOPL_MASK, RFLAGS_RESERVED_UPPER, ReturnReport, SavedThreadState,
    SwapgsWindowTable, SyscallRoute, TrapError, TrapOracle, TrapOracleFault, UserContext,
    UserReturnPlan, UserStep, X86UserContext, route_syscall,
};

/// `fos-a1jl`: Overlap a reserved range with a boot allocation and conventional RAM;
/// enforce strict refusal mode AND exact once-only disjoint frame accounting + census oracle.
#[test]
fn fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting() {
    let base = 0x0010_0000;
    let overlapping = [
        PhysicalRange {
            start: base,
            end: base + 32 * GRANULE_4K,
            kind: MemoryRangeKind::Conventional,
        },
        PhysicalRange {
            start: base + 4 * GRANULE_4K,
            end: base + 12 * GRANULE_4K,
            kind: MemoryRangeKind::BootUsed,
        },
        PhysicalRange {
            start: base + 8 * GRANULE_4K,
            end: base + 16 * GRANULE_4K,
            kind: MemoryRangeKind::Reserved,
        },
    ];

    // Strict mode fails closed on overlapping Reserved + BootUsed ranges!
    assert_eq!(
        TypedFramePool::from_firmware_ranges(base, GRANULE_4K, &overlapping, true).err(),
        Some(MmError::ReservedBootOverlap)
    );

    // Reconciliation mode carves Reserved > BootUsed > Conventional, accounting for EVERY frame ONCE!
    let (mut pool, report) =
        TypedFramePool::from_firmware_ranges(base, GRANULE_4K, &overlapping, false).unwrap();
    assert_eq!(report.reserved_frames, 8); // pages 8..16
    assert_eq!(report.boot_frames, 4); // pages 4..8 (not double-counted with 8..12!)
    assert_eq!(report.free_frames, 20); // pages 0..4 and 16..32
    assert_eq!(
        report.total_unique_frames,
        report.free_frames + report.reserved_frames + report.boot_frames
    );
    assert_eq!(report.total_unique_frames, 32);
    assert_eq!(report.excluded_overlap_frames, 12);

    // Exhaust and restore all 20 free frames twice, verifying FOS-INV-27 mapped quarantine.
    let heap = KernelSlabHeap::try_new(2).unwrap();
    for _ in 0..2 {
        let mut held = Vec::new();
        while let Ok(tok) = pool.alloc_frame(FrameKind::Untyped) {
            held.push(tok);
        }
        assert_eq!(held.len(), 20);
        assert_eq!(pool.available_frames(), 0);
        FrameCensusOracle::verify(&pool, &heap).unwrap();
        for tok in held {
            pool.release_frame(tok).unwrap();
        }
        assert_eq!(pool.available_frames(), 20);
        FrameCensusOracle::verify(&pool, &heap).unwrap();
    }

    // Mapped frame enters quarantine on release and CANNOT be reallocated until ack_shootdown!
    let mut tok = pool.alloc_frame(FrameKind::Anon).unwrap();
    pool.mark_mapped(&tok).unwrap();
    assert_eq!(
        pool.retype_frame(&mut tok, FrameKind::PageTable),
        Err(MmError::FrameStillMapped)
    );
    pool.release_frame(tok).unwrap();
    assert_eq!(pool.quarantined_frames(), 1);
    assert_eq!(pool.available_frames(), 19);
    // Double release fails closed.
    assert_eq!(pool.release_frame(tok), Err(MmError::DoubleFree));
    // Acknowledge TLB shootdown -> returns to Free pool!
    pool.ack_shootdown(tok.index, tok.generation).unwrap();
    assert_eq!(pool.quarantined_frames(), 0);
    assert_eq!(pool.available_frames(), 20);
    FrameCensusOracle::verify(&pool, &heap).unwrap();

    // Forged FrameToken (wrong kind / phys_addr / granule) fails closed before any mutation!
    let live_tok = pool.alloc_frame(FrameKind::Anon).unwrap();
    let mut wrong_kind = live_tok;
    wrong_kind.kind = FrameKind::Dma;
    assert_eq!(pool.mark_mapped(&wrong_kind), Err(MmError::StaleToken));
    assert_eq!(
        pool.retype_frame(&mut wrong_kind, FrameKind::Sealed),
        Err(MmError::StaleToken)
    );
    assert_eq!(pool.release_frame(wrong_kind), Err(MmError::StaleToken));
    let mut wrong_pa = live_tok;
    wrong_pa.phys_addr ^= GRANULE_4K;
    assert_eq!(pool.release_frame(wrong_pa), Err(MmError::StaleToken));
    pool.release_frame(live_tok).unwrap();
    FrameCensusOracle::verify(&pool, &heap).unwrap();

    // Generation saturation across `alloc_frame`, `release_frame`, and `ack_shootdown` must
    // permanently retire each slot to `Reserved` AND keep `reserved_frames` / census exact.
    let (mut sat_pool, _) = TypedFramePool::from_firmware_ranges(
        base,
        GRANULE_4K,
        &[PhysicalRange {
            start: base,
            end: base + 4 * GRANULE_4K,
            kind: MemoryRangeKind::Conventional,
        }],
        true,
    )
    .unwrap();
    let sat_heap = KernelSlabHeap::try_new(1).unwrap();
    sat_pool.force_saturated_generation_for_test(0);
    let mut t1 = sat_pool.alloc_frame(FrameKind::Anon).unwrap();
    assert_eq!(t1.index, 1);
    assert_eq!(
        (sat_pool.reserved_frames(), sat_pool.total_frames()),
        (1, 3)
    );
    FrameCensusOracle::verify(&sat_pool, &sat_heap).unwrap();
    sat_pool.force_saturated_generation_for_test(t1.index);
    t1.generation = u32::MAX;
    sat_pool.release_frame(t1).unwrap();
    assert_eq!(
        (sat_pool.reserved_frames(), sat_pool.total_frames()),
        (2, 2)
    );
    FrameCensusOracle::verify(&sat_pool, &sat_heap).unwrap();
    let mut t2 = sat_pool.alloc_frame(FrameKind::Anon).unwrap();
    sat_pool.mark_mapped(&t2).unwrap();
    sat_pool.force_saturated_generation_for_test(t2.index);
    t2.generation = u32::MAX;
    sat_pool.release_frame(t2).unwrap();
    sat_pool.ack_shootdown(t2.index, u32::MAX).unwrap();
    assert_eq!(
        (sat_pool.reserved_frames(), sat_pool.total_frames()),
        (3, 1)
    );
    FrameCensusOracle::verify(&sat_pool, &sat_heap).unwrap();

    // Seeded negative control: corrupting available count trips FrameCensusOracle!
    pool.corrupt_available_for_test(99);
    assert_eq!(
        FrameCensusOracle::verify(&pool, &heap),
        Err(MmOracleFault::AvailableCountMismatch {
            reported: 99,
            counted_free: 20,
        })
    );
}

/// `fos-8yod`: Inject failure at EVERY slab refill across all 8 size classes (`16..=2048` B)
/// and under full frame exhaustion; prove zero published allocations, zero lost capacity,
/// double-free rejection, and hot-path zero-allocation probe (§9.11).
#[test]
fn fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe() {
    let base = 0x0020_0000;
    let ranges = [PhysicalRange {
        start: base,
        end: base + 16 * GRANULE_4K,
        kind: MemoryRangeKind::Conventional,
    }];

    // Fail EVERY single refill attempt `nth = 1..=8` across all 8 size classes!
    for fail_nth in 1..=SLAB_CLASSES.len() {
        let (mut pool, _) =
            TypedFramePool::from_firmware_ranges(base, GRANULE_4K, &ranges, true).unwrap();
        let mut heap = KernelSlabHeap::try_new(2).unwrap();
        let mut budget = HeapBudget::fail_on_refill(fail_nth);
        let mut handles = Vec::new();

        for (i, &size) in SLAB_CLASSES.iter().enumerate() {
            let res = heap.alloc(i % 2, size, &mut pool, &mut budget);
            if i + 1 == fail_nth {
                assert_eq!(res, Err(MmError::InjectedRefillFailure));
                // Failed refill MUST NOT publish a slab or lose a frame!
                assert_eq!(heap.active_slab_count(), fail_nth - 1);
                assert_eq!(pool.available_frames(), 16 - (fail_nth - 1));
            } else {
                handles.push((i % 2, res.unwrap()));
            }
            FrameCensusOracle::verify(&pool, &heap).unwrap();
        }

        // Free all acquired handles, verify double-free refusal, drain magazines -> 100% capacity restored!
        for (cpu, h) in handles {
            heap.free(cpu, h, &mut pool).unwrap();
            assert_eq!(heap.free(cpu, h, &mut pool), Err(MmError::DoubleFree));
        }
        let reclaimed = heap.drain_magazines(&mut pool).unwrap();
        assert_eq!(reclaimed, SLAB_CLASSES.len() - 1);
        assert_eq!(heap.active_slab_count(), 0);
        assert_eq!(heap.live_objects(), 0);
        assert_eq!(pool.available_frames(), 16);
        FrameCensusOracle::verify(&pool, &heap).unwrap();
    }

    // Hot-path zero-allocation probe (§9.11) + full backing-frame exhaustion rollback.
    let (mut pool, _) = TypedFramePool::from_firmware_ranges(
        base,
        GRANULE_16K,
        &[PhysicalRange {
            start: base,
            end: base + 2 * GRANULE_16K,
            kind: MemoryRangeKind::Conventional,
        }],
        true,
    )
    .unwrap();
    let mut heap = KernelSlabHeap::try_new(2).unwrap();
    let mut unlimited = HeapBudget::unlimited();

    heap.probe.enter_no_alloc();
    assert_eq!(
        heap.alloc(0, 64, &mut pool, &mut unlimited),
        Err(MmError::AllocationForbidden)
    );
    assert_eq!(heap.probe.forbidden_attempts(), 1);
    assert_eq!(pool.available_frames(), 2);
    heap.probe.exit_no_alloc();

    // Exhaust both 16 KiB frames with 2048 B objects (8 slots per slab -> 16 objects total; 17th fails!).
    let mut live = Vec::new();
    for _ in 0..16 {
        live.push(heap.alloc(0, 2048, &mut pool, &mut unlimited).unwrap());
    }
    assert_eq!(pool.available_frames(), 0);
    // Bounded budget MUST refund its refill unit when `source.alloc_frame` fails (`OutOfMemory`)!
    let mut bounded = HeapBudget::with_refill_limit(1);
    assert_eq!(
        heap.alloc(0, 2048, &mut pool, &mut bounded),
        Err(MmError::OutOfMemory)
    );
    assert_eq!(bounded.remaining_refills(), Some(1));
    // Forged byte_len on `free` fails closed without corrupting `live_objects`!
    let mut bad_len = live[0];
    bad_len.byte_len = 0;
    assert_eq!(
        heap.free(0, bad_len, &mut pool),
        Err(MmError::InvalidHandle)
    );
    bad_len.byte_len = 4096;
    assert_eq!(
        heap.free(0, bad_len, &mut pool),
        Err(MmError::InvalidHandle)
    );
    assert_eq!(heap.live_objects(), 16);
    FrameCensusOracle::verify(&pool, &heap).unwrap();

    // Seeded negative control: forcing an active slab's backing frame into Quarantined trips oracle!
    let slab_frame_idx = heap.slabs()[0].unwrap().backing.index;
    pool.force_quarantine_for_test(slab_frame_idx);
    assert_eq!(
        FrameCensusOracle::verify(&pool, &heap),
        Err(MmOracleFault::QuarantinedFrameReferencedBySlab(
            slab_frame_idx
        ))
    );
}

const HEAP_AT: usize = 0x0040_0000;
const PAGE: usize = GRANULE_4K as usize;
const BLOCK: usize = HEAP_BLOCK_PAGES * PAGE;

fn layout(size: usize, align: usize) -> Layout {
    Layout::from_size_align(size, align).unwrap()
}

fn block(at: usize) -> HeapBlock {
    HeapBlock {
        base: HEAP_AT + at * BLOCK,
        pages: u64::MAX,
    }
}

fn pages(count: usize) -> Layout {
    layout(count * PAGE, PAGE)
}

/// The heap and its marks, with no lock, cache or pool around them.
struct Alone {
    heap: Box<KernelHeap>,
    marks: HeapMarks,
}

impl Alone {
    fn new() -> Self {
        Self {
            heap: Box::new(KernelHeap::disabled()),
            marks: HeapMarks::new(),
        }
    }

    fn start(&mut self, base: usize, budget: HeapBudget) -> Result<(), &'static str> {
        self.heap.start(&self.marks, base, budget)
    }

    fn allocate(&mut self, layout: Layout) -> Result<usize, HeapRefusal> {
        self.heap.allocate(&self.marks, layout)
    }

    fn release(&mut self, address: usize, layout: Layout) -> Option<HeapBlock> {
        self.heap.release(&self.marks, address, layout)
    }

    fn free_pages(&self) -> usize {
        self.heap.free_pages()
    }

    fn finish(&mut self) -> Result<bool, &'static str> {
        self.heap.finish(&self.marks)
    }
}

/// `fos-7pojb`: The first block alone, and what the heap never serves.
#[test]
fn fos_7pojb_one_block_serves_slots_and_whole_pages() {
    let base = HEAP_AT;
    let (small, full) = (layout(7, 32), layout(BLOCK, PAGE));
    let mut heap = Alone::new();
    assert_eq!(heap.allocate(small), Err(HeapRefusal::Denied));
    for bad in [0, base + 1, usize::MAX - 4095] {
        assert_eq!(
            heap.start(bad, HeapBudget::unlimited()),
            Err("reason=heap_range")
        );
    }
    heap.start(base, HeapBudget::unlimited()).unwrap();
    assert_eq!(
        heap.start(base, HeapBudget::unlimited()),
        Err("reason=heap_reentry")
    );
    for never in [layout(0, 1), layout(1, 2 * PAGE), layout(BLOCK + 1, 1)] {
        assert_eq!(heap.allocate(never), Err(HeapRefusal::Denied));
    }
    let a = heap.allocate(small).unwrap();
    let b = heap.allocate(small).unwrap();
    assert_eq!((a, b, heap.free_pages()), (base, base + 32, 63));
    assert_eq!(heap.release(a, small), None);
    assert_eq!(heap.allocate(small), Ok(a));
    let large = layout(BLOCK - PAGE, PAGE);
    let rest = heap.allocate(large).unwrap();
    assert_eq!((rest, heap.free_pages()), (base + PAGE, 0));
    let page = HeapRefusal::Full { run: 1 };
    assert_eq!(heap.allocate(layout(2048, 1)), Err(page));
    assert_eq!(heap.release(rest, large), None);
    // Runs take the first gap that is long enough, and a longer one passes it.
    let runs = [1, PAGE + 1, 60 * PAGE].map(|size| layout(size, PAGE));
    let [one, two, long] = runs.map(|run| heap.allocate(run).unwrap());
    assert_eq!(
        (one, two, long),
        (base + PAGE, base + 2 * PAGE, base + 4 * PAGE)
    );
    assert_eq!(heap.allocate(runs[0]), Err(page));
    assert_eq!(heap.release(two, runs[1]), None);
    assert_eq!(
        heap.allocate(layout(3 * PAGE, 8)),
        Err(HeapRefusal::Full { run: 3 })
    );
    assert_eq!(heap.allocate(runs[1]), Ok(two));
    for (at, run) in [one, two, long].into_iter().zip(runs) {
        assert_eq!(heap.release(at, run), None);
    }
    assert_eq!(
        (heap.release(a, small), heap.release(b, small)),
        (None, None)
    );
    // A cached slab must yield to an allocation of the whole window.
    assert_eq!(heap.allocate(full), Ok(base));
    assert_eq!(heap.allocate(small), Err(page));
    assert_eq!(heap.release(base, full), None);
    assert_eq!(heap.free_pages(), HEAP_BLOCK_PAGES);
    assert_eq!(heap.finish(), Ok(true));
    assert_eq!(heap.allocate(small), Err(HeapRefusal::Denied));
    assert_eq!(heap.finish(), Err("reason=heap_leak"));

    let new = |budget| {
        let mut heap = Alone::new();
        heap.start(base, budget).unwrap();
        heap
    };
    // Whatever still lives in the block keeps it.
    for alive in [small, full] {
        let mut heap = new(HeapBudget::unlimited());
        assert_eq!(heap.allocate(alive), Ok(base));
        assert_eq!(heap.finish(), Err("reason=heap_leak"));
    }
    // The only page belongs to a slab that nobody but the magazine uses. Another class gets it.
    let mut heap = new(HeapBudget::unlimited());
    assert_eq!(heap.allocate(small), Ok(base));
    assert_eq!(heap.allocate(large), Ok(base + PAGE));
    assert_eq!((heap.release(base, small), heap.free_pages()), (None, 0));
    assert_eq!(heap.allocate(layout(2048, 1)), Ok(base));
    // A new block does not help if the budget refuses the slab, so it does not stay.
    let mut heap = new(HeapBudget::with_refill_limit(0));
    assert_eq!(heap.allocate(full), Ok(base));
    assert_eq!(
        heap.heap.allocate_with(&heap.marks, block(1), small),
        (Err(page), Some(block(1)))
    );
    assert_eq!(heap.heap.blocks().collect::<Vec<_>>(), [block(0)]);

    // With no spare page or refill credit the matching cached slot is
    // still usable. An eager drain here would destroy usable capacity.
    let mut cached = Alone::new();
    cached
        .start(base, HeapBudget::with_refill_limit(1))
        .unwrap();
    let one = cached.allocate(small).unwrap();
    let others = cached.allocate(large).unwrap();
    assert_eq!(cached.release(one, small), None);
    assert_eq!(cached.free_pages(), 0);
    assert_eq!(cached.allocate(small), Ok(one));
    assert_eq!(cached.release(one, small), None);
    assert_eq!(cached.release(others, large), None);
    assert_eq!(cached.finish(), Ok(true));

    let mut unused = Alone::new();
    unused.start(base, HeapBudget::unlimited()).unwrap();
    assert_eq!(unused.finish(), Ok(false));
    assert_eq!(
        unused.start(base, HeapBudget::unlimited()),
        Err("reason=heap_reentry")
    );

    for fail_at in 1..=SLAB_CLASSES.len() {
        let mut heap = Alone::new();
        heap.start(base, HeapBudget::fail_on_refill(fail_at))
            .unwrap();
        let mut live = Vec::new();
        for (i, size) in SLAB_CLASSES.into_iter().enumerate() {
            let before = heap.free_pages();
            if i + 1 == fail_at {
                assert_eq!(heap.allocate(layout(size, size)), Err(HeapRefusal::Denied));
                assert_eq!(heap.free_pages(), before);
                continue;
            }
            let at = heap.allocate(layout(size, size)).unwrap();
            assert_eq!(at, base + PAGE * live.len());
            live.push((at, layout(size, size)));
        }
        for (at, layout) in live {
            assert_eq!(heap.release(at, layout), None);
        }
        assert_eq!(heap.finish(), Ok(true));
    }
}

/// The heap with two caches and a pool of whole blocks around it, on one thread. The memory is not
/// there.
struct Home {
    heap: RefCell<Box<KernelHeap>>,
    marks: HeapMarks,
    /// Those of the first two processors. The others have none.
    caches: [RefCell<HeapCache>; 2],
    /// The processor that makes the calls.
    cpu: Cell<usize>,
    /// How often one has taken the lock of the heap.
    locked: Cell<usize>,
    /// The last of them that is good enough is the next one.
    pool: RefCell<Vec<HeapBlock>>,
    /// How often the heap has asked for one.
    asked: Cell<usize>,
    /// Whether pages can be zeroed.
    clean: Cell<bool>,
    /// What another processor does while this one is at the pool.
    meanwhile: Cell<Option<fn(&Home)>>,
    /// What another one does once this one has its answer from there.
    afterwards: Cell<Option<fn(&Home)>>,
}

impl Home {
    fn new(pool: Vec<HeapBlock>) -> Self {
        let Alone { mut heap, marks } = Alone::new();
        (heap.start(&marks, HEAP_AT, HeapBudget::unlimited())).unwrap();
        Self {
            heap: RefCell::new(heap),
            marks,
            caches: [const { RefCell::new(HeapCache::closed()) }; 2],
            cpu: Cell::new(0),
            locked: Cell::new(0),
            pool: RefCell::new(pool),
            asked: Cell::new(0),
            clean: Cell::new(true),
            meanwhile: Cell::new(None),
            afterwards: Cell::new(None),
        }
    }

    /// With these blocks after the first one in the pool.
    fn with_blocks(count: usize) -> Self {
        Self::new((1..=count).rev().map(block).collect())
    }

    fn pool(&self) -> Vec<HeapBlock> {
        let mut pool = self.pool.borrow().clone();
        pool.sort_by_key(|block| (block.base, block.pages));
        pool
    }

    fn least(&self) -> usize {
        self.with(|heap| heap.least_room())
    }

    /// How often `op` takes the lock of the heap.
    fn locks(&self, op: impl FnOnce()) -> usize {
        let before = self.locked.get();
        op();
        self.locked.get() - before
    }

    /// How many objects of a class this processor has in its cache.
    fn cached(&self, class: usize) -> usize {
        self.caches[self.cpu.get()].borrow().count(class)
    }

    fn is_open(&self, at: usize) -> bool {
        self.caches[at].borrow().is_open()
    }

    fn has_no_cache_lock(&self) -> bool {
        (self.caches.iter()).all(|cache| cache.try_borrow_mut().is_ok())
    }

    fn has_no_lock(&self) -> bool {
        self.heap.try_borrow_mut().is_ok() && self.has_no_cache_lock()
    }
}

/// The cells are the locks. A step that asks the pool while it has one of them panics, and so does
/// one that takes the heap's beneath that of a cache.
impl HeapHome for Home {
    fn with<T>(&self, op: impl FnOnce(&mut KernelHeap) -> T) -> T {
        assert!(self.has_no_cache_lock());
        self.locked.set(self.locked.get() + 1);
        op(&mut self.heap.borrow_mut())
    }

    fn marks(&self) -> &HeapMarks {
        &self.marks
    }

    fn with_own<T>(&self, op: impl FnOnce(usize, &mut HeapCache) -> T) -> Option<T> {
        let at = self.cpu.get();
        Some(op(at, &mut self.caches.get(at)?.borrow_mut()))
    }

    fn with_cache<T>(&self, at: usize, op: impl FnOnce(&mut HeapCache) -> T) -> Option<T> {
        assert!(self.heap.try_borrow_mut().is_err());
        Some(op(&mut self.caches.get(at)?.borrow_mut()))
    }

    fn take_block(&self, run: usize) -> Option<HeapBlock> {
        assert!(self.has_no_lock());
        self.asked.set(self.asked.get() + 1);
        if let Some(other) = self.meanwhile.take() {
            other(self);
        }
        let mask = u64::MAX >> (HEAP_BLOCK_PAGES - run);
        let mut pool = self.pool.borrow_mut();
        let good = |block: &HeapBlock| {
            (0..=HEAP_BLOCK_PAGES - run).any(|at| block.pages >> at & mask == mask)
        };
        let taken = pool.iter().rposition(good).map(|at| pool.remove(at));
        drop(pool);
        if let Some(other) = self.afterwards.take() {
            other(self);
        }
        taken
    }

    fn give_block(&self, block: HeapBlock) {
        assert!(self.has_no_lock());
        self.pool.borrow_mut().push(block);
    }

    fn zero(&self, _: HeapBlock) -> bool {
        assert!(self.has_no_lock());
        self.clean.get()
    }

    fn who(&self) -> usize {
        self.cpu.get()
    }
}

/// `fos-hs0yo.2`: Whoever makes a step of the volume gets whole pages of the block that is kept for
/// it, and nobody else does.
#[test]
fn fos_hs0yo_2_the_kept_block_serves_one_caller_at_a_time() {
    let (small, full) = (layout(24, 8), pages(HEAP_BLOCK_PAGES));
    let kept = |page: usize| HEAP_AT + BLOCK + page * PAGE;

    // Only a whole block will do. Without one a step is nothing special.
    let gap = HeapBlock {
        base: kept(0),
        pages: u64::MAX - 1,
    };
    let home = Home::new(vec![gap]);
    assert!(!home.keep_block());
    assert_eq!(home.with_kept(|| home.allocate(small)), Some(HEAP_AT));
    assert_eq!(home.pool(), [gap]);
    assert_eq!(home.with(|heap| heap.kept_use()), KeptUse::default());

    // One is enough, and it stays when the empty ones go.
    let home = Home::with_blocks(2);
    assert!(home.keep_block() && !home.keep_block());
    home.trim();
    assert_eq!(home.pool(), [block(2)]);
    let get = |layout| home.allocate(layout).unwrap();
    let before = get(small);
    let others = home.with_kept(|| {
        let (one, eight) = (get(small), get(pages(8)));
        assert_eq!([one, eight], [kept(0), kept(1)]);
        // Another processor gets nothing of it, and cannot begin a step now.
        home.cpu.set(1);
        let others = [get(small), home.with_kept(|| get(pages(1)))];
        assert!(others.iter().all(|&at| at < kept(0)));
        home.cpu.set(0);
        // The end of a step within this one is not the end of this one.
        let inner = home.with_kept(|| get(small));
        assert_eq!((inner, get(small)), (kept(9), kept(10)));
        // What was there before goes back where it came from.
        home.release(before, small);
        for (at, layout) in [(one, small), (eight, pages(8)), (inner, small)] {
            home.release(at, layout);
        }
        home.release(kept(10), small);
        // All of it.
        let all = get(full);
        assert_eq!(all, kept(0));
        home.release(all, full);
        others
    });
    let used = KeptUse {
        most: HEAP_BLOCK_PAGES,
        missed: 0,
        stayed: 0,
    };
    assert_eq!(home.with(|heap| heap.kept_use()), used);
    // After the step it is as before.
    let after = get(small);
    assert!(after < kept(0));
    home.release(others[1], pages(1));
    for at in [others[0], after] {
        home.release(at, small);
    }
    assert_eq!(home.finish(), Ok(true));
    assert_eq!(home.pool(), [block(1), block(2)]);
}

/// `fos-hs0yo.2`: A page that outlives its step would be missing in the next one. So the heap does
/// not end well, even if the page comes back later. Neither does it after a request that the block
/// could not serve. A wrong release ends it at once, and so does the wrong end of a step.
#[test]
fn fos_hs0yo_2_a_page_that_outlives_its_step_is_an_error() {
    let (small, full) = (layout(24, 8), pages(HEAP_BLOCK_PAGES));
    let kept = HEAP_AT + BLOCK;
    let home = || {
        let home = Home::with_blocks(1);
        assert!(home.keep_block());
        home
    };
    for comes_back in [false, true] {
        let home = home();
        let at = home.with_kept(|| home.allocate(small)).unwrap();
        assert_eq!(at, kept);
        if comes_back {
            home.release(at, small);
        }
        assert_eq!(home.finish(), Err("reason=heap_kept"));
        assert_eq!(home.pool(), []);
    }
    // So is a step that never ends.
    let endless = home();
    assert!(endless.with(|heap| heap.begin_step(endless.marks(), 0)));
    assert_eq!(endless.finish(), Err("reason=heap_kept"));

    // What the block cannot serve comes from where everything else does, an object and a run.
    for (first, second) in [(full, small), (small, full)] {
        let home = home();
        home.with_kept(|| {
            let [one, other] = [first, second].map(|layout| home.allocate(layout).unwrap());
            assert!(one == kept && other < kept);
            home.release(other, second);
            home.release(one, first);
        });
        let used = home.with(|heap| heap.kept_use());
        assert_eq!((used.missed, used.stayed), (1, 0));
        assert_eq!(home.finish(), Err("reason=heap_kept_small"));
    }

    // A step ends by who has begun it. Here somebody else does that, and then nobody makes one.
    for in_step in [true, false] {
        let home = home();
        let ends = || {
            home.cpu.set(1);
            assert!(!in_step || !home.begin_kept());
            home.end_kept();
            assert!(home.marks.is_closed());
            home.cpu.set(0);
        };
        if in_step {
            home.with_kept(ends);
        } else {
            ends();
        }
        assert_eq!(home.finish(), Err("reason=heap_leak"));
    }

    // A page that nobody has, too many of them, and the middle of one.
    for (at, layout) in [(kept + PAGE, small), (kept, pages(2)), (kept + 8, small)] {
        let home = home();
        home.with_kept(|| {
            assert_eq!(home.allocate(small), Some(kept));
            home.release(at, layout);
            assert!(home.marks.is_closed());
            assert_eq!(home.allocate(small), None);
        });
        assert_eq!(home.finish(), Err("reason=heap_leak"));
    }
}

/// `fos-7pojb`: One block after the other up to the limit, and back in several orders.
#[test]
fn fos_7pojb_the_heap_grows_to_its_limit_and_gives_every_block_back() {
    let full = layout(BLOCK, 8);
    for order in 0..8 {
        let home = Home::with_blocks(HEAP_BLOCKS);
        let mut runs: Vec<usize> = (0..HEAP_BLOCKS)
            .map(|n| {
                assert_eq!(home.least(), (HEAP_BLOCKS - n) * HEAP_BLOCK_PAGES);
                home.allocate(full).unwrap()
            })
            .collect();
        let all: Vec<usize> = (0..HEAP_BLOCKS).map(|at| block(at).base).collect();
        assert_eq!(runs, all);
        assert_eq!((home.least(), home.asked.get()), (0, HEAP_BLOCKS - 1));
        // The pool has one more, but the table is full. Nobody asks for it.
        assert_eq!(home.allocate(full), None);
        assert_eq!(home.allocate(layout(1, 1)), None);
        assert_eq!(home.asked.get(), HEAP_BLOCKS - 1);
        assert_eq!(home.pool(), [block(HEAP_BLOCKS)]);

        runs.rotate_left(order * 2);
        if order % 2 == 1 {
            runs.reverse();
        }
        let mut later = 0;
        for run in runs {
            later += usize::from(run != HEAP_AT);
            home.release(run, full);
            // One empty block stays at the heap.
            assert_eq!(home.pool().len(), 1 + later.saturating_sub(1));
        }
        home.trim();
        let back: Vec<HeapBlock> = (1..=HEAP_BLOCKS).map(block).collect();
        assert_eq!(home.pool(), back);
        assert_eq!(home.finish(), Ok(false));
        assert_eq!(home.pool(), back);
    }
}

/// `fos-7pojb`: Small objects in several blocks, blocks with gaps, and requests for which only
/// the rest of a block is too small.
#[test]
fn fos_7pojb_objects_lie_only_in_pages_that_the_heap_has() {
    let home = Home::with_blocks(3);
    let half = layout(2048, 2048);
    let mut slots: Vec<usize> = (0..4 * 128).map(|_| home.allocate(half).unwrap()).collect();
    assert_eq!(home.allocate(half), None);
    // Three times for the blocks, and twice before the refusal.
    assert_eq!(home.asked.get(), 5);
    let mut sorted = slots.clone();
    sorted.sort_unstable();
    let all: Vec<usize> = (0..4 * 128).map(|at| HEAP_AT + at * 2048).collect();
    assert_eq!(sorted, all);
    // Every seventh, until all are back: each block empties only near the end.
    for start in 0..7 {
        for at in (start..slots.len()).step_by(7) {
            home.release(std::mem::take(&mut slots[at]), half);
        }
    }
    home.trim();
    assert_eq!(home.pool().len(), 3);
    assert_eq!(home.finish(), Ok(true));

    // Two blocks with the same addresses and different pages of them.
    let (few, more) = (0xf0u64, 0xff00_0000_0000_f000);
    let gaps = [few, more].map(|pages| HeapBlock {
        base: HEAP_AT + BLOCK,
        pages,
    });
    let home = Home::new(gaps.to_vec());
    let first = home.allocate(layout(BLOCK, PAGE)).unwrap();
    let page = |at: usize| HEAP_AT + BLOCK + at * PAGE;
    let run = |pages: usize| layout(pages * PAGE, PAGE);
    assert_eq!(home.allocate(run(9)), None);
    assert_eq!(home.allocate(run(8)), Some(page(56)));
    assert_eq!(home.allocate(run(3)), Some(page(12)));
    assert_eq!(home.allocate(run(2)), Some(page(4)));
    assert_eq!(home.allocate(run(1)), Some(page(15)));
    assert_eq!(home.allocate(run(1)), Some(page(6)));
    assert_eq!(home.allocate(run(1)), Some(page(7)));
    assert_eq!(home.allocate(run(1)), None);
    assert_eq!(home.with(|heap| heap.free_pages()), 0);
    for (at, pages) in [(56, 8), (6, 1), (12, 3), (4, 2), (7, 1), (15, 1)] {
        home.release(page(at), run(pages));
    }
    home.release(first, layout(BLOCK, PAGE));
    home.trim();
    assert_eq!(home.pool(), gaps);
    assert_eq!(home.finish(), Ok(false));

    // Four pages are left in the first block, and ten are asked for.
    let home = Home::with_blocks(1);
    let first = home.allocate(run(60)).unwrap();
    let second = home.allocate(run(10)).unwrap();
    assert_eq!((first, second), (HEAP_AT, HEAP_AT + BLOCK));
    assert_eq!(home.allocate(run(4)), Some(HEAP_AT + 60 * PAGE));
    // Whoever stays at the border does not move a block at every call.
    for _ in 0..8 {
        home.release(second, run(10));
        assert_eq!(home.allocate(run(10)), Some(second));
    }
    assert_eq!(home.asked.get(), 1);

    // Of two empty blocks the one that is later in the table goes, whichever was empty first.
    for first in [1, 2] {
        let home = Home::with_blocks(2);
        for at in 0..3 {
            assert_eq!(home.allocate(run(64)), Some(block(at).base));
        }
        home.release(block(first).base, run(64));
        assert_eq!(home.pool(), []);
        home.release(block(3 - first).base, run(64));
        assert_eq!(home.pool(), [block(2)]);
        assert_eq!(home.allocate(run(64)), Some(block(1).base));
    }
}

/// `fos-7pojb`: The other processors do not wait while one is at the pool.
#[test]
fn fos_7pojb_what_others_do_meanwhile_decides_who_needs_the_block() {
    let full = layout(BLOCK, PAGE);
    let filled = |blocks| {
        let home = Home::with_blocks(blocks);
        assert_eq!(home.allocate(full), Some(HEAP_AT));
        home
    };
    // Somebody releases the first block. The new one is not needed, or was not there at all.
    for blocks in [1, 0] {
        let home = filled(blocks);
        home.meanwhile
            .set(Some(|home| home.release(HEAP_AT, layout(BLOCK, PAGE))));
        assert_eq!(home.allocate(full), Some(HEAP_AT));
        assert_eq!((home.pool().len(), home.asked.get()), (blocks, 1));
        assert_eq!(home.least(), (HEAP_BLOCKS - 1) * HEAP_BLOCK_PAGES);
    }
    // Somebody else brings a block and leaves room in it.
    let home = filled(2);
    home.meanwhile
        .set(Some(|home| assert!(home.allocate(layout(1, 1)).is_some())));
    assert_eq!(
        home.allocate(layout(PAGE, PAGE)),
        Some(block(1).base + PAGE)
    );
    assert_eq!(home.pool(), [block(2)]);
    // Somebody else brings one and fills it. Then both are needed.
    let home = filled(2);
    home.meanwhile.set(Some(|home| {
        assert!(home.allocate(layout(BLOCK, 1)).is_some())
    }));
    assert_eq!(home.allocate(full), Some(block(2).base));
    assert_eq!(home.pool(), []);
    // Somebody else takes the last place in the table. That is a refusal, and the block goes back.
    let home = filled(HEAP_BLOCKS);
    for _ in 2..HEAP_BLOCKS {
        assert!(home.allocate(full).is_some());
    }
    home.meanwhile.set(Some(|home| {
        assert!(home.allocate(layout(BLOCK, 1)).is_some())
    }));
    assert_eq!(home.allocate(full), None);
    assert_eq!((home.pool(), home.least()), (vec![block(HEAP_BLOCKS)], 0));
}

/// `fos-7pojb`: Pages that cannot be zeroed are used by nobody any more, wrong books close the
/// heap, and what lives in a later block is a leak, too.
#[test]
fn fos_7pojb_dirty_pages_and_wrong_books_stay_out_of_circulation() {
    let (small, full) = (layout(24, 8), layout(BLOCK, PAGE));
    let home = Home::with_blocks(3);
    let first = home.allocate(full).unwrap();
    home.clean.set(false);
    // It asks the pool twice, and neither of the two blocks comes back.
    assert_eq!((home.allocate(small), home.least()), (None, 0));
    assert_eq!(home.pool(), [block(3)]);
    home.clean.set(true);
    let second = home.allocate(full).unwrap();
    assert_eq!(second, block(3).base);
    home.release(second, full);
    home.clean.set(false);
    home.trim();
    assert_eq!(home.pool(), []);
    home.release(first, full);
    assert_eq!(home.finish(), Ok(false));

    // Another layout, another address, a second time, or a page that the heap does not have.
    type Wrong = fn(usize, usize) -> (usize, Layout);
    let wrong: [(&str, Wrong); 10] = [
        ("inside a slot", |slot, _| (slot + 8, layout(24, 8))),
        ("other class", |slot, _| (slot, layout(16, 8))),
        ("slot as a run", |slot, _| (slot, layout(4000, 8))),
        ("free slot", |slot, _| (slot + 32, layout(24, 8))),
        ("empty", |slot, _| (slot, layout(0, 32))),
        ("shorter run", |_, run| (run, layout(PAGE, PAGE))),
        ("inside a run", |_, run| {
            (run + PAGE, layout(2 * PAGE, PAGE))
        }),
        ("inside a page", |_, run| (run + 8, layout(3 * PAGE, 8))),
        ("run as a slot", |_, run| (run, layout(24, 8))),
        ("nowhere", |_, _| (block(1).base, layout(24, 8))),
    ];
    for (name, wrong) in wrong {
        let home = Home::with_blocks(1);
        let slot = home.allocate(small).unwrap();
        let run = home.allocate(layout(3 * PAGE, PAGE)).unwrap();
        let (address, layout) = wrong(slot, run);
        home.release(address, layout);
        assert_eq!(home.allocate(small), None, "{name}");
        home.release(slot, small);
        home.release(run, self::layout(3 * PAGE, PAGE));
        assert_eq!(home.finish(), Err("reason=heap_leak"), "{name}");
    }

    // A block from outside must consist of pages, and none may be there already.
    for (base, pages) in [
        (0, 1),
        (HEAP_AT + BLOCK + 8, 1),
        (HEAP_AT + BLOCK, 0),
        (usize::MAX - BLOCK + 1, 1),
        (HEAP_AT, 1 << 63),
        (HEAP_AT - PAGE, 0b10),
        (HEAP_AT + BLOCK - PAGE, 0b11),
    ] {
        let home = Home::with_blocks(0);
        assert!(home.allocate(full).is_some());
        let block = HeapBlock { base, pages };
        let taken = home.with(|heap| heap.allocate_with(&home.marks, block, small));
        assert_eq!(taken, (Err(HeapRefusal::Denied), None));
        assert_eq!(home.allocate(small), None);
    }
    // It may cover the same addresses as the first block does, if no page is in both.
    for (base, pages, at) in [
        (HEAP_AT - PAGE, 0b1, HEAP_AT - PAGE),
        (HEAP_AT + BLOCK - PAGE, 0b10, HEAP_AT + BLOCK),
    ] {
        let home = Home::with_blocks(0);
        assert!(home.allocate(full).is_some());
        let block = HeapBlock { base, pages };
        let taken = home.with(|heap| heap.allocate_with(&home.marks, block, small));
        assert_eq!(taken, (Ok(at), None));
    }

    let home = Home::with_blocks(1);
    let first = home.allocate(full).unwrap();
    assert!(home.allocate(small).is_some());
    home.release(first, full);
    assert_eq!(home.finish(), Err("reason=heap_leak"));
    assert_eq!(home.pool(), []);
    assert_eq!(
        home.with(|heap| heap.allocate(&home.marks, full)),
        Err(HeapRefusal::Denied)
    );
}

/// `fos-gmu0o.20`: For every size a processor serves itself from its own cache. It takes the
/// heap's lock only when that is empty or full, and then once.
#[test]
fn fos_gmu0o_20_the_heaps_lock_is_taken_only_to_fill_a_cache_or_to_make_room() {
    for (class, size) in SLAB_CLASSES.into_iter().enumerate() {
        let (home, object) = (Home::with_blocks(0), layout(size, size));
        let room = cache_room(class);
        assert_eq!(room, if size <= 512 { 16 } else { 2 * PAGE / size });
        let mut live = Vec::new();
        // The free slots of the slabs that are there, and the objects in the cache.
        let (mut free, mut cached) = (0, 0);
        while live.len() <= 2 * room {
            let locks = home.locks(|| live.push(home.allocate(object).unwrap()));
            assert_eq!(locks, usize::from(cached == 0), "{size}");
            if cached == 0 {
                free = if free == 0 { PAGE / size } else { free } - 1;
                cached = free.min(room / 2);
                free -= cached;
            } else {
                cached -= 1;
            }
            assert_eq!(home.cached(class), cached, "{size}");
        }
        assert_eq!(home.marks.count(), live.len());
        let mut different = live.clone();
        different.sort_unstable();
        different.dedup();
        assert_eq!(different.len(), live.len());
        for at in live {
            let is_full = cached == room;
            let locks = home.locks(|| home.release(at, object));
            assert_eq!(locks, usize::from(is_full), "{size}");
            cached = if is_full { room / 2 } else { cached } + 1;
            assert_eq!(home.cached(class), cached, "{size}");
        }
        assert_eq!((home.marks.count(), home.finish()), (0, Ok(true)));
        assert_eq!((home.is_open(0), home.cached(class)), (false, 0));
    }

    // What another processor releases stays with that one. A processor without a cache can do all
    // of this, too, but only with the lock.
    let (home, object) = (Home::with_blocks(0), layout(100, 4));
    let at = home.allocate(object).unwrap();
    home.cpu.set(1);
    assert_eq!(home.locks(|| home.release(at, object)), 1);
    assert_eq!((home.is_open(1), home.cached(3)), (true, 1));
    assert_eq!(
        home.locks(|| assert_eq!(home.allocate(object), Some(at))),
        0
    );
    home.cpu.set(2);
    for _ in 0..2 {
        assert_eq!(home.locks(|| home.release(at, object)), 1);
        assert_eq!(
            home.locks(|| assert_eq!(home.allocate(object), Some(at))),
            1
        );
    }
    home.release(at, object);
    assert_eq!(home.finish(), Ok(true));
}

/// `fos-gmu0o.20`: Before the heap refuses anything it takes back what lies in the caches of all
/// processors, and gives its empty blocks back to the pool.
#[test]
fn fos_gmu0o_20_nothing_is_refused_that_the_caches_and_empty_blocks_can_serve() {
    let (half, full) = (layout(2048, 2048), pages(HEAP_BLOCK_PAGES));
    // The last free object lies in the cache of the other processor.
    let home = Home::with_blocks(0);
    home.cpu.set(1);
    assert!(home.allocate(half).is_some());
    assert_eq!(home.cached(7), 1);
    home.cpu.set(0);
    for _ in 0..126 {
        assert!(home.allocate(half).is_some());
    }
    assert_eq!((home.asked.get(), home.cached(7)), (0, 0));
    assert_eq!(home.allocate(half), Some(HEAP_AT + 2048));
    assert_eq!((home.is_open(0), home.is_open(1)), (false, false));
    assert_eq!((home.asked.get(), home.marks.count()), (1, 128));
    assert_eq!(home.allocate(half), None);
    assert_eq!((home.asked.get(), home.least()), (3, 0));

    // Only an object in the cache of the other processor lies in the way of a whole block.
    let home = Home::with_blocks(1);
    assert_eq!(home.allocate(full), Some(HEAP_AT));
    home.cpu.set(1);
    let at = home.allocate(half).unwrap();
    home.release(at, half);
    assert_eq!((at, home.cached(7)), (block(1).base, 1));
    home.cpu.set(0);
    assert_eq!(home.allocate(full), Some(block(1).base));
    assert_eq!(home.asked.get(), 2);

    // An empty block of the heap and the rest of its addresses in the pool are enough together.
    let halves = [0xffff_ffff, 0xffff_ffff << 32].map(|pages| HeapBlock {
        base: block(1).base,
        pages,
    });
    let home = Home::new(halves.to_vec());
    assert_eq!(home.allocate(full), Some(HEAP_AT));
    let upper = block(1).base + BLOCK / 2;
    assert_eq!(home.allocate(pages(32)), Some(upper));
    home.release(upper, pages(32));
    assert_eq!(home.pool(), halves[..1]);
    // Only the second question finds both of them there. A real pool joins them by itself.
    home.meanwhile.set(Some(|home| {
        home.meanwhile.set(Some(|home| {
            let mut pool = home.pool.borrow_mut();
            assert_eq!(pool.len(), 2);
            *pool = vec![block(1)];
        }))
    }));
    assert_eq!(home.allocate(full), Some(block(1).base));
    assert_eq!(home.asked.get(), 3);

    // Another processor gives a block back when this one has just asked for one in vain.
    let home = Home::with_blocks(0);
    assert_eq!(home.allocate(full), Some(HEAP_AT));
    (home.afterwards).set(Some(|home| home.give_block(block(1))));
    assert_eq!(home.allocate(half), Some(block(1).base));
    assert_eq!(home.asked.get(), 2);
}

/// `fos-gmu0o.20`: A heap that runs short opens no cache, and nobody opens one while somebody
/// wants all of them closed.
#[test]
fn fos_gmu0o_20_a_cache_opens_only_while_there_is_enough() {
    let small = layout(16, 8);
    let home = Home::with_blocks(0);
    let most = home.allocate(pages(62)).unwrap();
    let mine = home.allocate(small).unwrap();
    assert_eq!((home.is_open(0), home.cached(0)), (true, 8));
    // One page is free. That is not enough for a second cache.
    home.cpu.set(1);
    let once = || home.release(home.allocate(small).unwrap(), small);
    for _ in 0..3 {
        assert_eq!((home.locks(once), home.is_open(1)), (2, false));
    }
    home.release(most, pages(62));
    let other = home.allocate(small).unwrap();
    assert_eq!((home.is_open(1), home.cached(0)), (true, 8));

    // Two callers want all caches closed. The second one has nothing to visit any more.
    assert_eq!(home.with(KernelHeap::gather), 2);
    for at in 0..2 {
        while home.with(|heap| home.with_cache(at, |cache| heap.empty_cache(&home.marks, cache)))
            == Some(true)
        {}
    }
    home.with(KernelHeap::all_empty);
    assert_eq!(home.with(KernelHeap::gather), 0);
    for _ in 0..2 {
        assert_eq!((home.locks(once), home.is_open(1)), (2, false));
        home.with(KernelHeap::gathered);
    }
    assert_eq!((home.locks(once), home.is_open(1)), (1, true));
    home.release(mine, small);
    home.release(other, small);
    assert_eq!(home.finish(), Ok(true));

    // Half a block of free pages is enough for any number of caches.
    for (taken, opens) in [(31, true), (32, false)] {
        let mut heap = Alone::new();
        heap.start(HEAP_AT, HeapBudget::unlimited()).unwrap();
        heap.allocate(pages(taken)).unwrap();
        let mut cache = HeapCache::closed();
        let served = (heap.heap).allocate_and_fill(&heap.marks, small, 0, (100, &mut cache));
        assert_eq!(served, Ok(HEAP_AT + taken * PAGE));
        assert_eq!((heap.free_pages(), cache.is_open()), (63 - taken, opens));
    }
}

/// `fos-gmu0o.20`: Of two releases of one object only the first counts, on whichever processors
/// they are. After the second the heap gives nothing any more, and neither do the caches.
#[test]
fn fos_gmu0o_20_an_object_comes_back_once() {
    let small = layout(16, 8);
    for (first, second) in [(0, 0), (0, 1), (1, 0), (1, 2), (2, 1)] {
        let home = Home::with_blocks(1);
        let at = home.allocate(small).unwrap();
        home.cpu.set(first);
        home.release(at, small);
        assert!(!home.marks.is_closed());
        home.cpu.set(second);
        home.release(at, small);
        assert!(home.marks.is_closed(), "{first} {second}");
        for cpu in 0..3 {
            home.cpu.set(cpu);
            assert_eq!(home.allocate(small), None, "{first} {second}");
        }
        assert_eq!(home.finish(), Err("reason=heap_leak"));
        assert_eq!(home.pool(), [block(1)]);
    }
}

/// `fos-gmu0o.20`: When a cache makes room, a block can leave the heap. A caller zeroes one block
/// at most, so the other objects stay in the cache then.
#[test]
fn fos_gmu0o_20_making_room_ends_with_the_first_block_that_leaves() {
    let (half, full) = (layout(2048, 2048), pages(HEAP_BLOCK_PAGES));
    let home = Home::with_blocks(3);
    let get = |layout| home.allocate(layout).unwrap();
    let all = get(full);
    let [a, b] = [half; 2].map(get);
    let rest = get(pages(63));
    let [c, d, e, f] = [half; 4].map(get);
    let place = |at: usize| (at - HEAP_AT) / BLOCK;
    assert_eq!([a, b, rest, c, d, e, f].map(place), [1, 1, 1, 2, 2, 2, 2]);
    let last = get(full);
    home.release(last, full);
    // In block 1 only `b` stays.
    home.cpu.set(2);
    home.release(a, half);
    home.release(rest, pages(63));
    home.cpu.set(0);
    let fill = || {
        for at in [b, c, d, e] {
            home.release(at, half);
        }
    };
    assert_eq!(home.locks(fill), 0);
    assert_eq!((home.cached(7), home.pool()), (4, vec![]));
    // `b` leaves first. Then two blocks are empty, and one too many.
    home.release(f, half);
    assert_eq!((home.cached(7), home.pool()), (4, vec![block(3)]));
    home.trim();
    assert_eq!(home.pool(), [1, 2, 3].map(block));
    home.release(all, full);
    // The first block has never had a small object.
    assert_eq!(home.finish(), Ok(false));
}

/// `fos-10ij`: Reject noncanonical return state, kernel addresses, privileged selectors/flags,
/// and off-gateway native traps BEFORE privilege transition across x86_64 (48/57-bit) & aarch64.
#[test]
fn fos_10ij_reject_noncanonical_return_state_and_off_gateway_traps() {
    let valid_x86 = X86UserContext {
        rip: 0x0000_4000_0010,
        rcx: 0x0000_4000_0010,
        rsp: 0x0000_7FFF_F000,
        rflags: RFLAGS_IF | 0x2,
        cs: 0x23, // ring 3
        ss: 0x1b, // ring 3
        fs_base: 0x0000_1000_0000,
        gs_base: 0x0000_2000_0000,
        modified_by_kernel: false,
        gprs: [0; 16],
    };
    assert_eq!(
        valid_x86.validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::Sysret)
    );

    // Modified context takes checked IRETQ with fault fixup instead of SYSRET (§6.5)!
    let mut modified = valid_x86;
    modified.modified_by_kernel = true;
    assert_eq!(
        modified.validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::CheckedIretqWithFixup)
    );

    // Noncanonical RCX on x86_64 (classic SYSRET CVE vector!) MUST be rejected BEFORE SYSRET!
    let mut bad_rcx = valid_x86;
    bad_rcx.rcx = 0x0000_8000_0000_0000; // noncanonical under LA48!
    assert_eq!(
        bad_rcx.validate(AddrWidth::Bits48),
        Err(TrapError::NonCanonicalAddress(0x0000_8000_0000_0000))
    );
    // Same address IS canonical under LA57 (5-level paging), proving width-parameterization!
    assert_eq!(
        bad_rcx.validate(AddrWidth::Bits57),
        Ok(UserReturnPlan::CheckedIretqWithFixup)
    );

    // FS base (`fos-lsuqz`): the whole lower half and nothing above it.
    for (fs_base, plan) in [
        (0, Ok(UserReturnPlan::Sysret)),
        (0x0000_7FFF_FFFF_FFFF, Ok(UserReturnPlan::Sysret)),
        (
            0x0000_8000_0000_0000,
            Err(TrapError::NonCanonicalAddress(0x0000_8000_0000_0000)),
        ),
        (
            0xFFFF_8000_0000_0000,
            Err(TrapError::KernelAddressInUserContext(0xFFFF_8000_0000_0000)),
        ),
    ] {
        let context = X86UserContext {
            fs_base,
            ..valid_x86
        };
        assert_eq!(context.validate(AddrWidth::Bits48), plan, "{fs_base:#x}");
    }

    // Kernel-half RIP, ring-0 CS, IOPL != 0, IF == 0, AC == 1 all fail closed!
    let mut kern_rip = valid_x86;
    kern_rip.rip = 0xFFFF_8000_0000_1000;
    assert_eq!(
        kern_rip.validate(AddrWidth::Bits48),
        Err(TrapError::KernelAddressInUserContext(0xFFFF_8000_0000_1000))
    );

    let mut ring0 = valid_x86;
    for (cs, ss) in [(3, 0x1b), (0x23, 3), (0x1b, 0x23), (0x27, 0x1b)] {
        assert_eq!(
            X86UserContext {
                cs,
                ss,
                ..valid_x86
            }
            .validate(AddrWidth::Bits48),
            Err(TrapError::InvalidSelector)
        );
    }
    for flags in [RFLAGS_IF, RFLAGS_IF | 2 | (1 << 8)] {
        assert_eq!(
            X86UserContext {
                rflags: flags,
                ..valid_x86
            }
            .validate(AddrWidth::Bits48),
            Err(TrapError::InvalidFlags(flags))
        );
    }
    ring0.cs = 0x08;
    assert_eq!(
        ring0.validate(AddrWidth::Bits48),
        Err(TrapError::InvalidSelector)
    );

    let mut iopl = valid_x86;
    iopl.rflags |= RFLAGS_IOPL_MASK;
    assert_eq!(
        iopl.validate(AddrWidth::Bits48),
        Err(TrapError::InvalidFlags(iopl.rflags))
    );

    let mut ac_set = valid_x86;
    ac_set.rflags |= RFLAGS_AC;
    assert_eq!(
        ac_set.validate(AddrWidth::Bits48),
        Err(TrapError::InvalidFlags(ac_set.rflags))
    );
    let mut reserved_hi = valid_x86;
    reserved_hi.rflags |= 1u64 << 32;
    assert_ne!(reserved_hi.rflags & RFLAGS_RESERVED_UPPER, 0);
    assert_eq!(
        reserved_hi.validate(AddrWidth::Bits48),
        Err(TrapError::InvalidFlags(reserved_hi.rflags))
    );

    // AArch64 EL0t validation & EL1 privilege refusal.
    let valid_arm = Arm64UserContext {
        elr_el1: 0x0000_4000_0020,
        sp_el0: 0x0000_7FFF_E000,
        spsr_el1: ARM64_SPSR_EL0T,
        tpidr_el0: 0x0000_3000_0000,
        x: [0; 31],
    };
    assert_eq!(
        UserContext::Arm64(valid_arm).validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::Eret)
    );
    let mut bad_el = valid_arm;
    for (elr_el1, sp_el0, bad) in [(0x4001, 0x8000, 0x4001), (0x4000, 0x8008, 0x8008)] {
        assert_eq!(
            Arm64UserContext {
                elr_el1,
                sp_el0,
                ..valid_arm
            }
            .validate(AddrWidth::Bits48),
            Err(TrapError::MisalignedUserAddress(bad))
        );
    }
    for (step, depth, value) in [
        (UserStep::Start { handle: 0 }, 16, 42),
        (UserStep::AfterYield { handle: 0 }, 16, 0),
        (UserStep::AfterDuplicate { handle: 0 }, 64, 0),
        (UserStep::AfterReplace { old: 0, handle: 1 }, 64, 0),
        (UserStep::AfterReplace { old: 1, handle: 0 }, 64, 1),
        (UserStep::AfterReplace { old: 2, handle: 2 }, 64, 2),
        (UserStep::AfterStaleCopy { handle: 0 }, 48, 0),
        (UserStep::AfterDuplicateClose { handle: 0 }, 16, 0),
        (UserStep::AfterClose { handle: 0 }, 32, 0),
    ] {
        assert!(!step.has_valid_grant());
        assert!(!step.accepts_operands(4096, 4096 - depth, value, 0));
    }
    for delta in 0..4096 {
        let ip = 0x7000 + delta;
        assert_eq!(
            UserStep::Start { handle: 1 }.accepts_site(0x7000, ip),
            delta == 160
        );
        assert_eq!(
            UserStep::AfterYield { handle: 1 }.accepts_site(0x7000, ip),
            delta == 32
        );
        assert_eq!(
            UserStep::AfterDuplicate { handle: 2 }.accepts_site(0x7000, ip),
            delta == 48
        );
        assert_eq!(
            UserStep::AfterReplace { old: 2, handle: 3 }.accepts_site(0x7000, ip),
            delta == 16
        );
        assert_eq!(
            UserStep::AfterStaleCopy { handle: 3 }.accepts_site(0x7000, ip),
            delta == 16
        );
        assert_eq!(
            UserStep::AfterDuplicateClose { handle: 1 }.accepts_site(0x7000, ip),
            delta == 16
        );
        assert_eq!(
            UserStep::AfterClose { handle: 1 }.accepts_site(0x7000, ip),
            delta == 16
        );
        assert_eq!(
            UserStep::AfterBadHandle.accepts_site(0x7000, ip),
            delta == 144
        );
        assert!(!UserStep::Isolation.accepts_site(0x7000, ip));
        assert!(!UserStep::BootFile.accepts_site(0x7000, ip));
    }
    bad_el.spsr_el1 = 0x5; // EL1h!
    assert_eq!(
        bad_el.validate(AddrWidth::Bits48),
        Err(TrapError::InvalidExceptionLevel(0x5))
    );
    for forbidden_bit in [1u64 << 20, 1u64 << 21, 1u64 << 22] {
        assert_ne!(forbidden_bit & ARM64_SPSR_FORBIDDEN, 0);
        let mut bad_spsr = valid_arm;
        bad_spsr.spsr_el1 |= forbidden_bit;
        assert_eq!(
            bad_spsr.validate(AddrWidth::Bits48),
            Err(TrapError::InvalidFlags(bad_spsr.spsr_el1))
        );
    }

    // Sealed native gateway enforcement (§10.1): off-gateway native trap faults!
    let mut stubs = [None; 16];
    stubs[0] = Some(GatewayStub {
        stub_id: 1,
        trap_ip: 0x0000_7000_0010,
    });
    let gw = GatewayDescriptor {
        base: 0x0000_7000_0000,
        len: 4096,
        generation: 7,
        sealed_rx_only: true,
        writable: false,
        stubs,
    };
    assert_eq!(
        route_syscall(Personality::Native, Some(&gw), 7, 0x0000_7000_0010),
        Ok(SyscallRoute::Native(1))
    );
    // Off-gateway native trap MUST fault (never dispatch as native or Graft!).
    assert_eq!(
        route_syscall(Personality::Native, Some(&gw), 7, 0x0000_4000_0010),
        Ok(SyscallRoute::FaultOffGateway)
    );
    // Stale generation MUST fault!
    assert_eq!(
        route_syscall(Personality::Native, Some(&gw), 6, 0x0000_7000_0010),
        Ok(SyscallRoute::FaultOffGateway)
    );
    // Hybrid off-gateway routes to Graft; Linux refuses any live native gateway!
    assert_eq!(
        route_syscall(Personality::Hybrid, Some(&gw), 7, 0x0000_4000_0010),
        Ok(SyscallRoute::Graft)
    );
    assert_eq!(
        route_syscall(Personality::Linux, Some(&gw), 7, 0x0000_4000_0010),
        Err(TrapError::LinuxSpaceHasNativeGateway)
    );
    assert_eq!(
        route_syscall(Personality::Linux, None, 0, 0x0000_4000_0010),
        Ok(SyscallRoute::Graft)
    );
    // Writable gateway fails closed (FOS-INV-11 W^X).
    let mut writable_gw = gw;
    writable_gw.writable = true;
    assert_eq!(
        route_syscall(Personality::Native, Some(&writable_gw), 7, 0x0000_7000_0010),
        Err(TrapError::UnsealedOrWritableGateway)
    );
}

/// `fos-zpsb` & `fos-vggb`: Migrate two tasks with distinguishable vector, watchpoint, and PAC
/// key state across CPUs with zero residue, refuse kernel watchpoints & `NO_DEBUG`, interrupt a
/// mid-flight key rotation cleanly, and prove `TrapOracle` catches a seeded leaked vector lane.
#[test]
fn fos_zpsb_vggb_migration_vector_watchpoint_and_interrupted_key_isolation() {
    let mut engine = CpuContextEngine::try_new(2).unwrap();

    let mut dbg1 = DebugRegs::empty(false);
    dbg1.set_watchpoint(0, 0x0000_5000_1000, AddrWidth::Bits48)
        .unwrap();
    // Kernel watchpoint and NO_DEBUG target are refused fail-closed (§6.2).
    assert_eq!(
        dbg1.set_watchpoint(1, 0xFFFF_8000_0000_0000, AddrWidth::Bits48),
        Err(TrapError::KernelWatchpointRefused(0xFFFF_8000_0000_0000))
    );
    let mut no_dbg = DebugRegs::empty(true);
    assert_eq!(
        no_dbg.set_watchpoint(0, 0x0000_5000_2000, AddrWidth::Bits48),
        Err(TrapError::DebugDisabledSticky)
    );

    let mut dbg2 = DebugRegs::empty(false);
    dbg2.set_watchpoint(1, 0x0000_6000_2000, AddrWidth::Bits48)
        .unwrap();

    let t1 = SavedThreadState {
        thread_id: 1,
        gprs: [0x11; 8],
        ext: ExtendedState {
            vector_lanes: [0xAAAA_1111_0000_0001; 8],
            fp_ctrl: 0x1F80,
        },
        debug: dbg1,
        pac: PacKeys {
            ia: 0x101,
            ib: 0x102,
            da: 0x103,
            db: 0x104,
            generation: 1,
        },
        pending_pac_rotation: None,
        resident_cpu: None,
    };
    let t2 = SavedThreadState {
        thread_id: 2,
        gprs: [0x22; 8],
        ext: ExtendedState {
            vector_lanes: [0xBBBB_2222_0000_0002; 8],
            fp_ctrl: 0x1F84,
        },
        debug: dbg2,
        pac: PacKeys {
            ia: 0x201,
            ib: 0x202,
            da: 0x203,
            db: 0x204,
            generation: 1,
        },
        pending_pac_rotation: None,
        resident_cpu: None,
    };
    engine.register_thread(t1).unwrap();
    engine.register_thread(t2).unwrap();

    // Forged thread registration bypassing `DebugRegs::set_watchpoint` fails closed!
    let mut forged_kern_wp = t1;
    forged_kern_wp.thread_id = 99;
    forged_kern_wp.debug = DebugRegs {
        watch_addrs: [0xFFFF_8000_0000_1000, 0, 0, 0],
        active_mask: 1,
        no_debug_sticky: false,
    };
    assert_eq!(
        engine.register_thread(forged_kern_wp),
        Err(TrapError::KernelWatchpointRefused(0xFFFF_8000_0000_1000))
    );
    let mut forged_no_dbg = t1;
    forged_no_dbg.thread_id = 100;
    forged_no_dbg.debug = DebugRegs {
        watch_addrs: [0x0000_5000_1000, 0, 0, 0],
        active_mask: 1,
        no_debug_sticky: true,
    };
    assert_eq!(
        engine.register_thread(forged_no_dbg),
        Err(TrapError::DebugDisabledSticky)
    );

    // Run t1 on CPU 0, t2 on CPU 1, then cross-migrate (t1 -> CPU 1, t2 -> CPU 0)!
    engine.switch_to(0, Some(1)).unwrap();
    engine.switch_to(1, Some(2)).unwrap();
    TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();

    engine.switch_to(1, Some(1)).unwrap();
    engine.switch_to(0, Some(2)).unwrap();
    assert_eq!(engine.cpu_shadow(1).unwrap().ext, t1.ext);
    assert_eq!(engine.cpu_shadow(1).unwrap().debug, t1.debug);
    assert_eq!(engine.cpu_shadow(0).unwrap().ext, t2.ext);
    assert_eq!(engine.cpu_shadow(0).unwrap().debug, t2.debug);
    TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();

    // `fos-vggb`: Interrupt a key rotation mid-transition -> resumed thread retains ONLY its own keys!
    engine
        .begin_key_rotation(
            1,
            PacKeys {
                ia: 0x999,
                ib: 0x998,
                da: 0x997,
                db: 0x996,
                generation: 2,
            },
        )
        .unwrap();
    let retained = engine.interrupt_key_rotation(1).unwrap();
    assert_eq!(retained, t1.pac);
    assert_eq!(engine.cpu_shadow(1).unwrap().pac, t1.pac);
    TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();

    // Clean atomic key commit at a safe boundary succeeds and updates resident CPU shadow.
    let next_keys = PacKeys {
        ia: 0x301,
        ib: 0x302,
        da: 0x303,
        db: 0x304,
        generation: 2,
    };
    engine.begin_key_rotation(1, next_keys).unwrap();
    assert_eq!(engine.commit_key_rotation(1).unwrap(), next_keys);
    assert_eq!(engine.cpu_shadow(1).unwrap().pac, next_keys);
    TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();

    // Seeded negative control: leaving stale vector lane from t1 on CPU 0 trips TrapOracle!
    engine.cpu_shadow_mut(0).unwrap().ext.vector_lanes[3] = 0xAAAA_1111_0000_0001;
    assert_eq!(
        TrapOracle::verify_engine(&engine, AddrWidth::Bits48),
        Err(TrapOracleFault::VectorResidueOnCpu(0))
    );
}

/// `fos-n1sn` & `fos-yr6x`: Interrupt `UserCopy` with `AC=1` on each side of `SWAPGS` including
/// hostile kernel-shaped user GS and nested NMI coalescing, then trigger watchdog abandonment via
/// architectural `IRETQ` and prove a second watchdog fires cleanly without resuming abandoned stack.
#[test]
fn fos_n1sn_yr6x_smap_swapgs_nested_nmi_and_second_watchdog_after_abandonment() {
    let windows = SwapgsWindowTable {
        pre_swapgs_entry: CodeRange {
            start: 0xFFFF_8000_0001_0000,
            end: 0xFFFF_8000_0001_0040,
        },
        pre_swapgs_exit: CodeRange {
            start: 0xFFFF_8000_0001_0080,
            end: 0xFFFF_8000_0001_00C0,
        },
        usercopy_window: CodeRange {
            start: 0xFFFF_8000_0002_0000,
            end: 0xFFFF_8000_0002_0200,
        },
        retirement_trampoline: 0xFFFF_8000_0003_0000,
    };
    let trusted_gs = 0xFFFF_8800_0000_0000;
    let mut nmi = NmiCpuState::new(trusted_gs, 100);
    TrapOracle::verify_nmi_state(&nmi).unwrap();

    // 1. User mode with HOSTILE kernel-shaped GS base (must STILL SWAPGS by CS.RPL == 3!).
    let user_hostile = InterruptedFrame {
        rip: 0x0000_4000_1234,
        cs: 0x23,
        rflags: RFLAGS_IF | RFLAGS_AC, // hostile AC in user frame must NOT be restored to user!
        rsp: 0x0000_7FFF_F000,
        active_gs_base: 0xFFFF_8800_DEAD_BEEF, // hostile negative kernel-shaped user GS!
        kernel_gs_base_msr: trusted_gs,
        stack_id: 100,
    };
    assert_eq!(
        nmi.enter_nmi(user_hostile, &windows).unwrap(),
        NmiEntryReport::Entered {
            origin: OriginClass::UserRpl3,
            swapped_gs: true,
            handler_ac_cleared: true,
            restore_ac_on_return: false,
        }
    );
    TrapOracle::verify_nmi_state(&nmi).unwrap();
    let ret1 = nmi.exit_nmi().unwrap();
    assert_eq!(ret1.rflags & RFLAGS_AC, 0);
    assert_eq!(ret1.active_gs_base, user_hostile.active_gs_base);

    // 2. Pre-SWAPGS entry window (supervisor CS=0x08, MUST still SWAPGS by instruction range!).
    let pre_entry = InterruptedFrame {
        rip: 0xFFFF_8000_0001_0010,
        cs: 0x08,
        rflags: RFLAGS_IF,
        rsp: 0xFFFF_8800_0010_0000,
        active_gs_base: 0xFFFF_8800_DEAD_BEEF,
        kernel_gs_base_msr: trusted_gs,
        stack_id: 100,
    };
    assert_eq!(
        nmi.enter_nmi(pre_entry, &windows).unwrap(),
        NmiEntryReport::Entered {
            origin: OriginClass::SupervisorPreSwapgsEntry,
            swapped_gs: true,
            handler_ac_cleared: true,
            restore_ac_on_return: false,
        }
    );
    let _ = nmi.exit_nmi().unwrap();

    // 2b. Pre-SWAPGS exit window with spurious AC=1 outside UserCopy: MUST SWAPGS and MUST NOT restore AC!
    let pre_exit = InterruptedFrame {
        rip: 0xFFFF_8000_0001_0090,
        cs: 0x08,
        rflags: RFLAGS_IF | RFLAGS_AC,
        rsp: 0xFFFF_8800_0010_0000,
        active_gs_base: 0x0000_1234_5678_0000,
        kernel_gs_base_msr: trusted_gs,
        stack_id: 100,
    };
    assert_eq!(
        nmi.enter_nmi(pre_exit, &windows).unwrap(),
        NmiEntryReport::Entered {
            origin: OriginClass::SupervisorPreSwapgsExit,
            swapped_gs: true,
            handler_ac_cleared: true,
            restore_ac_on_return: false,
        }
    );
    let ret_pre_exit = nmi.exit_nmi().unwrap();
    assert_eq!(ret_pre_exit.rflags & RFLAGS_AC, 0);

    // 3. Inside UserCopy with AC=1 (post-SWAPGS): CLAC on entry, nested NMI coalesced, AC restored ONLY on validated return!
    let in_usercopy = InterruptedFrame {
        rip: 0xFFFF_8000_0002_0040,
        cs: 0x08,
        rflags: RFLAGS_IF | RFLAGS_AC,
        rsp: 0xFFFF_8800_0010_0000,
        active_gs_base: trusted_gs,
        kernel_gs_base_msr: 0x0000_0000_1234_0000,
        stack_id: 100,
    };
    assert_eq!(
        nmi.enter_nmi(in_usercopy, &windows).unwrap(),
        NmiEntryReport::Entered {
            origin: OriginClass::SupervisorPostSwapgsKernel,
            swapped_gs: false,
            handler_ac_cleared: true,
            restore_ac_on_return: true,
        }
    );
    // Nested NMI coalesces without clobbering saved_frame and keeps CLAC active!
    assert_eq!(
        nmi.enter_nmi(in_usercopy, &windows).unwrap(),
        NmiEntryReport::CoalescedNested {
            coalesced_count: 1,
            handler_ac_cleared: true,
        }
    );
    TrapOracle::verify_nmi_state(&nmi).unwrap();
    let ret_uc = nmi.exit_nmi().unwrap();
    assert_eq!(ret_uc.rflags & RFLAGS_AC, RFLAGS_AC);

    // 4. `fos-yr6x`: First watchdog abandons hung stack 100 via architectural IRETQ trampoline,
    // switches to stack 200, refuses resuming stack 100, and fires a SECOND watchdog cleanly!
    let _ = nmi.enter_nmi(in_usercopy, &windows).unwrap();
    let wd1 = nmi.watchdog_abandon_via_iretq(200, &windows).unwrap();
    assert!(wd1.retired_via_iretq);
    assert_eq!(wd1.abandoned_stack_id, 100);
    assert_eq!(wd1.replacement_stack_id, 200);
    assert_eq!(wd1.total_watchdogs, 1);
    assert_eq!(
        nmi.resume_stack(100),
        Err(TrapError::AbandonedStackResumed(100))
    );
    TrapOracle::verify_nmi_state(&nmi).unwrap();

    // Second watchdog fires on replacement stack 200 -> retires to stack 300 cleanly!
    let mut frame_200 = in_usercopy;
    frame_200.stack_id = 200;
    let _ = nmi.enter_nmi(frame_200, &windows).unwrap();
    let wd2 = nmi.watchdog_abandon_via_iretq(300, &windows).unwrap();
    assert!(wd2.retired_via_iretq);
    assert_eq!(wd2.abandoned_stack_id, 200);
    assert_eq!(wd2.replacement_stack_id, 300);
    assert_eq!(wd2.total_watchdogs, 2);
    assert_eq!(
        nmi.resume_stack(100),
        Err(TrapError::AbandonedStackResumed(100))
    );
    assert_eq!(
        nmi.resume_stack(200),
        Err(TrapError::AbandonedStackResumed(200))
    );
    TrapOracle::verify_nmi_state(&nmi).unwrap();

    // Overlapping SWAPGS / UserCopy windows fail closed!
    let overlapping_windows = SwapgsWindowTable {
        usercopy_window: CodeRange {
            start: 0xFFFF_8000_0001_0020,
            end: 0xFFFF_8000_0001_0060,
        },
        ..windows
    };
    assert!(!overlapping_windows.is_valid());
    assert_eq!(
        nmi.enter_nmi(in_usercopy, &overlapping_windows),
        Err(TrapError::InvalidSwapgsWindow)
    );

    // UserRpl3 frame NEVER restores AC even if a window table overlaps a user RIP!
    let user_rip_windows = SwapgsWindowTable {
        usercopy_window: CodeRange {
            start: 0x0000_4000_1000,
            end: 0x0000_4000_2000,
        },
        ..windows
    };
    assert_eq!(
        nmi.enter_nmi(user_hostile, &user_rip_windows).unwrap(),
        NmiEntryReport::Entered {
            origin: OriginClass::UserRpl3,
            swapped_gs: true,
            handler_ac_cleared: true,
            restore_ac_on_return: false,
        }
    );
    let _ = nmi.exit_nmi().unwrap();

    // AbandonedLogFull preserves `saved_frame` so `exit_nmi` still retires cleanly (no NMI wedge)!
    let mut full_nmi = NmiCpuState::new(trusted_gs, 1000);
    for i in 0..MAX_ABANDONED_STACKS {
        let mut f = in_usercopy;
        f.stack_id = 1000 + i as u64;
        let _ = full_nmi.enter_nmi(f, &windows).unwrap();
        let _ = full_nmi
            .watchdog_abandon_via_iretq(2000 + i as u64, &windows)
            .unwrap();
    }
    let mut final_f = in_usercopy;
    final_f.stack_id = 3000;
    let _ = full_nmi.enter_nmi(final_f, &windows).unwrap();
    assert_eq!(
        full_nmi.watchdog_abandon_via_iretq(4000, &windows),
        Err(TrapError::AbandonedLogFull)
    );
    // `saved_frame` was preserved on error -> `exit_nmi` succeeds and clears reentry_latch!
    let _ = full_nmi.exit_nmi().unwrap();
    TrapOracle::verify_nmi_state(&full_nmi).unwrap();

    // Seeded negative control: leaving SMAP AC=1 set in handler trips TrapOracle!
    nmi.handler_ac_flag = true;
    assert_eq!(
        TrapOracle::verify_nmi_state(&nmi),
        Err(TrapOracleFault::SmapAcLeakedInHandler)
    );
}

/// §36.7 boot-to-userspace contract simulation across BOTH ISAs (`x86_64` and `aarch64`):
/// firmware RAM handoff -> fallible slab allocations -> two independently switched threads ->
/// validated unprivileged user entry -> sealed gateway syscall (`exit`) -> full frame/trap census!
#[test]
fn section_36_7_boot_to_userspace_contract_simulation_both_isas() {
    let base = 0x0040_0000;
    let ranges = [
        PhysicalRange {
            start: base,
            end: base + 16 * GRANULE_4K,
            kind: MemoryRangeKind::Conventional,
        },
        PhysicalRange {
            start: base,
            end: base + 2 * GRANULE_4K,
            kind: MemoryRangeKind::BootUsed,
        },
    ];
    let (mut pool, report) =
        TypedFramePool::from_firmware_ranges(base, GRANULE_4K, &ranges, true).unwrap();
    assert_eq!(report.free_frames, 14);
    let mut heap = KernelSlabHeap::try_new(1).unwrap();
    let mut budget = HeapBudget::unlimited();

    // Allocate two kernel thread control blocks (256 B) and one user-space descriptor (64 B).
    let tcb1 = heap.alloc(0, 256, &mut pool, &mut budget).unwrap();
    let tcb2 = heap.alloc(0, 256, &mut pool, &mut budget).unwrap();
    let udesc = heap.alloc(0, 64, &mut pool, &mut budget).unwrap();
    FrameCensusOracle::verify(&pool, &heap).unwrap();

    // Switch between two threads cleanly on CPU 0 with distinct register & vector patterns.
    let mut engine = CpuContextEngine::try_new(1).unwrap();
    let make_thread = |id: u64, fill: u64| SavedThreadState {
        thread_id: id,
        gprs: [fill; 8],
        ext: ExtendedState {
            vector_lanes: [fill ^ 0x5555; 8],
            fp_ctrl: 0x1F80,
        },
        debug: DebugRegs::empty(false),
        pac: PacKeys {
            ia: id,
            ib: id + 1,
            da: id + 2,
            db: id + 3,
            generation: 1,
        },
        pending_pac_rotation: None,
        resident_cpu: None,
    };
    engine.register_thread(make_thread(1, 0x1111)).unwrap();
    engine.register_thread(make_thread(2, 0x2222)).unwrap();
    for &tid in &[1u64, 2, 1, 2] {
        engine.switch_to(0, Some(tid)).unwrap();
        TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();
    }

    // Enter unprivileged user mode on BOTH ISAs and route sealed gateway exit(0) syscall.
    let mut stubs = [None; 16];
    stubs[0] = Some(GatewayStub {
        stub_id: 60, // native exit stub
        trap_ip: 0x0000_7000_0040,
    });
    let gw = GatewayDescriptor {
        base: 0x0000_7000_0000,
        len: 4096,
        generation: 1,
        sealed_rx_only: true,
        writable: false,
        stubs,
    };
    let x86_user = UserContext::X86(X86UserContext {
        rip: 0x0000_7000_0040,
        rcx: 0x0000_7000_0040,
        rsp: 0x0000_7FFF_E000,
        rflags: RFLAGS_IF | 0x2,
        cs: 0x23,
        ss: 0x1b,
        fs_base: 0,
        gs_base: 0,
        modified_by_kernel: true, // first entry always takes checked IRETQ!
        gprs: [0; 16],
    });
    let arm_user = UserContext::Arm64(Arm64UserContext {
        elr_el1: 0x0000_7000_0040,
        sp_el0: 0x0000_7FFF_E000,
        spsr_el1: ARM64_SPSR_EL0T,
        tpidr_el0: 0,
        x: [0; 31],
    });
    assert_eq!(
        x86_user.validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::CheckedIretqWithFixup)
    );
    assert_eq!(
        arm_user.validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::Eret)
    );
    assert_eq!(
        route_syscall(Personality::Native, Some(&gw), 1, 0x0000_7000_0040),
        Ok(SyscallRoute::Native(60))
    );

    // Tear down threads and slab objects -> 100% of frames restored!
    engine.switch_to(0, None).unwrap();
    TrapOracle::verify_engine(&engine, AddrWidth::Bits48).unwrap();
    heap.free(0, udesc, &mut pool).unwrap();
    heap.free(0, tcb2, &mut pool).unwrap();
    heap.free(0, tcb1, &mut pool).unwrap();
    let _ = heap.drain_magazines(&mut pool).unwrap();
    assert_eq!(pool.available_frames(), 14);
    assert_eq!(heap.active_slab_count(), 0);
    FrameCensusOracle::verify(&pool, &heap).unwrap();
}

/// `fos-1kc`: Mask `CPUID.01H:ECX[24]` (TSC deadline), calibrate LAPIC one-shot timer against
/// trusted HPET and ACPI PM references, compare one-shot deadlines to the reference clock within
/// tolerance, enforce cross-CPU monotonicity & refusal when no trusted source exists, and prove
/// `TimeOracle` catches a seeded early fire!
#[test]
fn fos_1kc_masked_tsc_deadline_lapic_calibration_and_monotonic_clock() {
    // 1. x86_64 with CPUID.01H:ECX[24] MASKED (cpuid_tsc_deadline = false) -> calibrated LAPIC via HPET!
    let hpet_hz = 14_318_180u64;
    let expected_lapic_hz = 100_000_000u64; // 100 MHz bus
    let sample = CalibrationSample {
        ref_ticks: 143_182, // ~10 ms HPET window
        ref_hz: hpet_hz,
        local_ticks: 1_000_000, // 10 ms at 100 MHz
    };
    let caps_masked_hpet = CpuTimerCaps {
        isa: Isa::X86_64,
        cpuid_tsc_deadline: false, // MASKED!
        invariant_tsc: true,
        cpuid_tsc_hz: Some(2_400_000_000),
        hpet_hz: Some(hpet_hz),
        acpi_pm_hz: Some(3_579_545),
        paravirt_hz: None,
        arm_cntfrq_hz: None,
        provenance: Provenance::Simulated,
    };
    let mut clock = MonotonicClock::calibrate(2, caps_masked_hpet, Some(sample)).unwrap();
    // The boundary is inclusive, even when the reference tick is finer
    // than a nanosecond. Compare to the exact 5,000 ppm limit.
    assert_eq!(
        CalibrationSample::verify_tolerance(10_050_000, 10_000_000, 5_000),
        Ok(5_000)
    );
    let drift = CalibrationSample::verify_tolerance(10_050_001, 10_000_000, 5_000);
    let huge = CalibrationSample::verify_tolerance(u64::MAX, 1, u64::MAX);
    let boundary = clock.compare_oneshot_to_reference(1_000_000, 2_010_000, 2_000_000_000, 5_000);
    let late = clock.compare_oneshot_to_reference(1_000_000, 2_010_001, 2_000_000_000, 5_000);
    assert_eq!(boundary.unwrap().ppm_error, 5_000);
    let mut fast = MonotonicClock::calibrate(2, caps_masked_hpet, Some(sample)).unwrap();
    assert_eq!(fast.sample(0, 4).unwrap().ns, 1);
    let backward = fast.sample(0, 3);
    assert!(matches!(
        drift,
        Err(TimeError::CalibrationDriftExceeded {
            ppm_error: 5_001,
            ..
        })
    ));
    assert!(
        matches!(huge, Err(TimeError::CalibrationDriftExceeded { ppm_error, .. }) if ppm_error > u128::from(u64::MAX))
    );
    assert!(matches!(
        late,
        Err(TimeError::DeadlineToleranceExceeded {
            ppm_error: 5_001,
            ..
        })
    ));
    assert_eq!(
        backward,
        Err(TimeError::ClockRegressed {
            previous_ticks: 4,
            observed_ticks: 3
        })
    );
    assert_eq!(fast.sample(0, 3), backward);
    assert_eq!(fast.sample(0, 5).unwrap().ns, 2);
    assert_eq!(clock.source(), ClockSource::X86CalibratedLapicHpet);
    assert_eq!(clock.provenance(), Provenance::Simulated);
    // Tolerance check: calibrated LAPIC frequency matches 100 MHz within 100 ppm (< 5000 ppm G1 limit)!
    let ppm =
        CalibrationSample::verify_tolerance(clock.timer_hz(), expected_lapic_hz, 5_000).unwrap();
    assert!(ppm <= 100, "unexpected calibration drift: {ppm} ppm");
    // Out-of-tolerance drift fails closed!
    assert!(matches!(
        CalibrationSample::verify_tolerance(102_000_000, expected_lapic_hz, 5_000),
        Err(TimeError::CalibrationDriftExceeded { .. })
    ));

    // Compare one-shot deadline ticks to reference clock: ceiling rounding guarantees NEVER early!
    let delta_ns = 4_000_000u64; // 4 ms slice
    let programmed_ticks = clock.ns_to_timer_ticks_ceil(delta_ns).unwrap();
    let actual_ns = clock.timer_ticks_to_ns(programmed_ticks).unwrap();
    assert!(actual_ns >= delta_ns);
    assert!(actual_ns - delta_ns <= 100);

    // Compare observed one-shot firing directly against independent HPET reference ticks (`fos-1kc`).
    let cmp = clock
        .compare_oneshot_to_reference(delta_ns, 57_274, hpet_hz, 5_000)
        .expect("within 5000 ppm G1 tolerance");
    assert_eq!(cmp.source, ClockSource::X86CalibratedLapicHpet);
    assert_eq!(cmp.provenance, Provenance::Simulated);
    assert!(cmp.observed_ref_ns >= delta_ns);
    assert!(
        cmp.ppm_error <= 50,
        "unexpected ppm_error={}",
        cmp.ppm_error
    );
    // Early firing on reference clock fails closed!
    let Err(TimeError::EarlyDeadlineObservation {
        observed_ref_ns: early_ns,
        ..
    }) = clock.compare_oneshot_to_reference(delta_ns, 57_272, hpet_hz, 5_000)
    else {
        panic!("expected early reference observation");
    };
    // Excessive deadline drift fails closed!
    let Err(TimeError::DeadlineToleranceExceeded {
        ppm_error: late_ppm,
        ..
    }) = clock.compare_oneshot_to_reference(delta_ns, 58_000, hpet_hz, 5_000)
    else {
        panic!("expected excessive reference drift");
    };
    // The FRM.06 runner compares these observations to independent integer arithmetic.
    println!(
        "FRM06 calibration {} {ppm} {} {} {} {} {early_ns} {late_ppm}",
        clock.timer_hz(),
        cmp.programmed_timer_ticks,
        cmp.expected_timer_ns,
        cmp.observed_ref_ns,
        cmp.ppm_error
    );

    // Cross-CPU monotonicity (including forward ticks on a slightly skewed CPU) and backward-regression refusal.
    let t0 = clock.sample(0, 2_400_000).unwrap(); // 1 ms
    let t1 = clock.sample(1, 2_390_000).unwrap(); // CPU 1 slightly behind watermark -> lifted to watermark!
    assert!(t1.ns >= t0.ns);
    assert_eq!(t1.provenance, Provenance::Simulated);
    // CPU 1 advancing forward while still below CPU 0's watermark MUST NOT falsely fault as regressed!
    let t1_next = clock.sample(1, 2_395_000).unwrap();
    assert!(t1_next.ns >= t1.ns);
    // A bad sample must leave the previous tick intact. The boot diagnostic
    // exposes neither the counter values nor a driver's description.
    let backwards = clock.sample(0, 1_000_000).unwrap_err();
    assert_eq!(
        backwards,
        TimeError::ClockRegressed {
            previous_ticks: 2_400_000,
            observed_ticks: 1_000_000,
        }
    );
    assert_eq!(backwards.loaded_clock_reason(), "reason=clock_raw_back");
    assert!(matches!(
        clock.sample(0, 2_000_000),
        Err(TimeError::ClockRegressed {
            previous_ticks: 2_400_000,
            ..
        })
    ));
    assert_eq!(clock.sample(0, 2_400_000).unwrap().ns, t0.ns);
    assert_eq!(
        TimeError::TimeOutOfRange.loaded_clock_reason(),
        "reason=clock_range"
    );
    assert_eq!(
        TimeError::OneShotFault("PRIVATE").loaded_clock_reason(),
        "reason=clock_source"
    );
    use fos_frame_api::time::loaded_user_ns;
    assert_eq!(loaded_user_ns(7, 800, 813), Ok(20));
    assert_eq!(loaded_user_ns(7, 800, 800), Ok(7));
    assert_eq!(loaded_user_ns(7, 800, 799), Err("reason=clock_entry_back"));
    assert_eq!(loaded_user_ns(u64::MAX, 1, 2), Err("reason=clock_range"));

    // 2. Unmasked TSC-deadline route, ACPI PM fallback, paravirtual fallback, and AArch64 CNTFRQ_EL0.
    let caps_tsc = CpuTimerCaps {
        cpuid_tsc_deadline: true,
        ..caps_masked_hpet
    };
    let tsc_clock = MonotonicClock::calibrate(1, caps_tsc, None).unwrap();
    assert_eq!(tsc_clock.source(), ClockSource::X86TscDeadline);

    let pm_hz = 3_579_545u64;
    let caps_pm = CpuTimerCaps {
        hpet_hz: None,
        acpi_pm_hz: Some(pm_hz),
        ..caps_masked_hpet
    };
    let pm_sample = CalibrationSample {
        ref_ticks: 35_795,
        ref_hz: pm_hz,
        local_ticks: 1_000_000,
    };
    let pm_clock = MonotonicClock::calibrate(1, caps_pm, Some(pm_sample)).unwrap();
    assert_eq!(pm_clock.source(), ClockSource::X86CalibratedLapicAcpiPm);

    let caps_pv = CpuTimerCaps {
        invariant_tsc: false,
        hpet_hz: Some(hpet_hz), // §6.5: paravirtual MUST win when hypervisor hides invariant TSC!
        acpi_pm_hz: None,
        paravirt_hz: Some(1_000_000_000),
        ..caps_masked_hpet
    };
    // The timer beside the paravirtual clock runs at its own rate, so it needs a sample of its
    // own against that clock. Without one, or with one against another clock, there is no route.
    let pv_sample = CalibrationSample {
        ref_ticks: 10_000_000,
        ref_hz: 1_000_000_000,
        local_ticks: 625_000,
    };
    let pv_clock = MonotonicClock::calibrate(1, caps_pv, Some(pv_sample)).unwrap();
    assert_eq!(pv_clock.source(), ClockSource::X86Paravirtual);
    assert_eq!(pv_clock.counter_hz(), 1_000_000_000);
    assert_eq!(pv_clock.timer_hz(), 62_500_000);
    assert_eq!(pv_clock.ns_to_timer_ticks_ceil(4_000_001), Ok(250_001));
    for refused in [None, Some(sample), Some(pm_sample)] {
        assert_eq!(
            MonotonicClock::calibrate(1, caps_pv, refused).err(),
            Some(TimeError::InvalidCalibrationSample)
        );
    }

    // The four cells of a KVM guest that has a PM timer and a paravirtual clock (`fos-qoppz.1`):
    // the deadline bit counts only beside an invariant counter.
    for (deadline, invariant, sample, source) in [
        (true, true, pm_sample, ClockSource::X86TscDeadline),
        (
            false,
            true,
            pm_sample,
            ClockSource::X86CalibratedLapicAcpiPm,
        ),
        (true, false, pv_sample, ClockSource::X86Paravirtual),
        (false, false, pv_sample, ClockSource::X86Paravirtual),
    ] {
        let caps = CpuTimerCaps {
            cpuid_tsc_deadline: deadline,
            invariant_tsc: invariant,
            cpuid_tsc_hz: None,
            paravirt_hz: Some(1_000_000_000),
            ..caps_pm
        };
        let cell = MonotonicClock::calibrate(1, caps, Some(sample)).unwrap();
        assert_eq!(cell.source(), source, "{deadline} {invariant}");
        assert_eq!(MonotonicClock::route(&caps), Ok(source));
        assert_eq!(Ok(cell.timer_hz()), sample.compute_local_hz());
        // No clock at all stops every cell and the boot, whatever sample is at hand.
        let none = CpuTimerCaps {
            acpi_pm_hz: None,
            paravirt_hz: None,
            ..caps
        };
        assert_eq!(
            MonotonicClock::calibrate(1, none, Some(sample)).err(),
            Some(TimeError::NoTrustedClockSource)
        );
        let refused = MonotonicClock::route(&none).unwrap_err();
        assert!(refused.stops_boot());
    }
    assert!(!TimeError::InvalidCalibrationSample.stops_boot());
    assert!(!TimeError::OneShotFault("not_pending").stops_boot());

    // Untrusted TSC calibration sample when cpuid_tsc_hz is absent must fail closed!
    let caps_tsc_untrusted_ref = CpuTimerCaps {
        cpuid_tsc_deadline: true,
        cpuid_tsc_hz: None,
        hpet_hz: Some(hpet_hz),
        acpi_pm_hz: None,
        ..caps_masked_hpet
    };
    let forged_sample = CalibrationSample {
        ref_ticks: 1000,
        ref_hz: 9_999_999,
        local_ticks: 2_400_000,
    };
    assert_eq!(
        MonotonicClock::calibrate(1, caps_tsc_untrusted_ref, Some(forged_sample)).err(),
        Some(TimeError::InvalidCalibrationSample)
    );
    let caps_tsc_no_ref = CpuTimerCaps {
        cpuid_tsc_deadline: true,
        cpuid_tsc_hz: None,
        hpet_hz: None,
        acpi_pm_hz: None,
        ..caps_masked_hpet
    };
    assert_eq!(
        MonotonicClock::calibrate(1, caps_tsc_no_ref, Some(forged_sample)).err(),
        Some(TimeError::NoTrustedClockSource)
    );

    let caps_arm = CpuTimerCaps {
        isa: Isa::Aarch64,
        cpuid_tsc_deadline: false,
        invariant_tsc: false,
        cpuid_tsc_hz: None,
        hpet_hz: None,
        acpi_pm_hz: None,
        paravirt_hz: None,
        arm_cntfrq_hz: Some(62_500_000),
        provenance: Provenance::Simulated,
    };
    let arm_clock = MonotonicClock::calibrate(1, caps_arm, None).unwrap();
    assert_eq!(arm_clock.source(), ClockSource::Arm64GenericTimer);
    assert_eq!(arm_clock.ns_to_timer_ticks_ceil(4_000_001), Ok(250_001));
    let arm_at = |hz| {
        MonotonicClock::calibrate(
            1,
            CpuTimerCaps {
                arm_cntfrq_hz: Some(hz),
                ..caps_arm
            },
            None,
        )
        .unwrap()
    };
    assert_eq!(
        arm_at(62_500_001).ns_to_timer_ticks_ceil(4_000_000),
        Ok(250_001)
    );
    assert_eq!(
        arm_at(2_000_000_000).ns_to_timer_ticks_ceil(u64::MAX),
        Err(TimeError::TimeOutOfRange)
    );
    let mut slow = arm_at(1);
    assert_eq!(slow.sample(0, u64::MAX), Err(TimeError::TimeOutOfRange));
    assert_eq!(slow.sample(0, 1).unwrap().ns, 1_000_000_000);
    assert_eq!(
        slow.compare_oneshot_to_reference(1, u64::MAX, 1, 5_000),
        Err(TimeError::TimeOutOfRange)
    );

    // Missing all trusted references fails closed!
    let caps_none = CpuTimerCaps {
        hpet_hz: None,
        acpi_pm_hz: None,
        paravirt_hz: None,
        ..caps_masked_hpet
    };
    assert_eq!(
        MonotonicClock::calibrate(1, caps_none, None).err(),
        Some(TimeError::NoTrustedClockSource)
    );

    // 3. Seeded negative control: early timer fire is rejected by TimeOracle!
    let mut timer = DeadlineTimer::new(clock.source(), Provenance::Simulated);
    assert_eq!(timer.arm(5_000_000, 1_000_000), None);
    assert_eq!(timer.advance_clock(4_999_999), None); // NEVER early!
    let fire = timer
        .advance_clock(5_000_000)
        .expect("fire at exact deadline");
    assert_eq!(fire.fired_at_ns, 5_000_000);
    TimeOracle::verify_timer(&timer).unwrap();

    timer.inject_early_fire_for_test(9_000_000, 8_999_000);
    assert_eq!(
        TimeOracle::verify_timer(&timer),
        Err(TimeOracleFault::EarlyTimerFire {
            index: 1,
            deadline_ns: 9_000_000,
            fired_at_ns: 8_999_000,
        })
    );

    // Seeded negative control: out-of-order firing timestamp trips TimeOracle!
    let mut ooo_timer = DeadlineTimer::new(clock.source(), Provenance::Simulated);
    let _ = ooo_timer.arm(5_000_000, 1_000_000);
    let _ = ooo_timer.advance_clock(5_000_000).unwrap();
    ooo_timer.inject_out_of_order_fire_for_test(4_000_000, 4_500_000);
    assert_eq!(
        TimeOracle::verify_timer(&ooo_timer),
        Err(TimeOracleFault::OutOfOrderFire {
            index: 1,
            prev_fired_ns: 5_000_000,
            fired_ns: 4_500_000,
        })
    );
}

fn sample_msi_handler(cx: &mut IrqCx<'_>) {
    let _ = cx.enqueue_deferred(u64::from(cx.vector()) | 0xA000);
    cx.acknowledge();
    cx.mask_line();
}

/// A simulated timer that runs fast or stands still, and the clock beside it.
struct SimOneShot {
    now_ns: u64,
    /// How much sooner than asked its interrupts come, in ppm.
    fast_ppm: u64,
    /// How long the host stops the processor during the first wait.
    stall_ns: u64,
    asked: Vec<u64>,
    broken: bool,
    /// What an early interrupt leaves of `fast_ppm`, if it corrects the rate.
    learns: Option<u64>,
    corrected: bool,
}

impl SimOneShot {
    const LATENCY_NS: u64 = 700;

    fn new(fast_ppm: u64, stall_ns: u64) -> Self {
        Self {
            now_ns: 5_000,
            fast_ppm,
            stall_ns,
            asked: Vec::new(),
            broken: false,
            learns: None,
            corrected: false,
        }
    }
}

impl OneShot for SimOneShot {
    fn now(&mut self) -> Result<u64, TimeError> {
        Ok(self.now_ns)
    }

    fn fire(&mut self, delay_ns: u64) -> Result<Interrupt, TimeError> {
        assert_ne!(delay_ns, 0);
        if self.broken {
            return Err(TimeError::OneShotFault("not_pending"));
        }
        self.asked.push(delay_ns);
        self.now_ns += delay_ns - delay_ns * self.fast_ppm / 1_000_000;
        let set_ns = self.now_ns;
        self.now_ns += std::mem::take(&mut self.stall_ns);
        let seen_ns = self.now_ns;
        self.now_ns += Self::LATENCY_NS;
        if let Some(left) = self.learns.filter(|_| self.fast_ppm > 0) {
            (self.fast_ppm, self.corrected) = (left, true);
        }
        Ok(Interrupt { set_ns, seen_ns })
    }

    fn corrected(&mut self) -> bool {
        std::mem::take(&mut self.corrected)
    }
}

/// `fos-qoppz.1`: a timer whose interrupts are seen some microseconds late, as under KVM. One
/// probe takes the delay for a slower timer, and its deadlines come early.
#[test]
fn fos_qoppz_1_one_shot_rate_is_free_of_the_delay_to_see_it() {
    const HZ: u64 = 62_500_000;
    const SEEN_LATE_NS: u64 = 13_000;
    let took = |count: u32| u64::from(count) * 1_000_000_000 / HZ + SEEN_LATE_NS;
    // How early a deadline of 2 ms comes, in ppm, if the timer is taken to run at `hz`.
    let early_ppm = |hz: u64| {
        let ticks = (2_000_000 * hz).div_ceil(1_000_000_000);
        2_000_000_u64.saturating_sub(ticks * 1_000_000_000 / HZ) / 2
    };
    let one = CalibrationSample::over(100_000, took(100_000), 3_579_545).unwrap();
    assert!(early_ppm(one.compute_local_hz().unwrap()) > MAX_EARLY_PPM);

    // The host stops the processor in most probes, once for longer than a whole probe takes.
    let mut asked = Vec::new();
    let sample = CalibrationSample::of_one_shot(3_579_545, |count| {
        asked.push(count);
        let stopped = [0, 900_000, 7_000_000, 40_000, 5, 0][asked.len() % 6];
        Ok(took(count) + stopped)
    })
    .unwrap();
    let hz = sample.compute_local_hz().unwrap();
    assert!(hz.abs_diff(HZ) * 1_000_000 / HZ < 100, "{hz}");
    assert_eq!(asked.len(), 16);
    assert_eq!(asked[..2], CalibrationSample::PROBES);

    // A busy host holds up every probe of one kind, or of both by different times. The
    // difference alone could make the timer nearly three times as fast as it is. What one
    // probe gives is never too fast.
    for (few_late, many_late, at_least) in [
        (3_000_000, 0, 62_000_000),
        (0, 1_600_000, 61_900_000),
        (600_000, 1_900_000, 48_000_000),
        (9_000_000, 1_000, 62_000_000),
    ] {
        let held = |count| took(count) + [many_late, few_late][usize::from(count == 100_000)];
        let hz = CalibrationSample::of_one_shot(3_579_545, |count| Ok(held(count)))
            .and_then(|sample| sample.compute_local_hz())
            .unwrap();
        assert!((at_least..=HZ).contains(&hz), "{few_late} {many_late} {hz}");
    }

    // A slow timer gets one round, and a clock that stands still or a refusal gives no rate.
    let mut rounds = 0;
    let slow = CalibrationSample::of_one_shot(1_000_000_000, |count| {
        rounds += 1;
        Ok(u64::from(count) * 1_000)
    });
    assert_eq!(slow.unwrap().compute_local_hz(), Ok(1_000_000));
    assert_eq!(rounds, 2);
    let still = CalibrationSample::of_one_shot(1_000_000_000, |_| Ok(5)).unwrap();
    assert_eq!(
        still.compute_local_hz(),
        Err(TimeError::InvalidCalibrationSample)
    );
    let fault = TimeError::OneShotFault("not_pending");
    assert_eq!(
        CalibrationSample::of_one_shot(1, |_| Err(fault)),
        Err(fault)
    );

    // The line of a guest on the hypervisor's clock, at the limit and just over it.
    let line = |clock_ns| {
        let mut line = String::new();
        write_clock_check(&mut line, "x86_64", "a-1", clock_ns, 1_000_000).unwrap();
        line
    };
    assert_eq!(
        line(995_000),
        "FOS_CLOCK:paravirt arch=x86_64 attempt=a-1 clock_ns=995000 ref_ns=1000000 ok\n"
    );
    assert!(line(1_005_001).ends_with(" fail\n") && line(0).ends_with(" fail\n"));
}

/// `fos-qoppz.1`: the time a KVM guest reads from its clock page. The expected values are worked
/// out by hand from the published formula.
#[test]
fn fos_qoppz_1_paravirtual_page_gives_the_time_or_says_why_not() {
    use std::sync::atomic::Ordering::Relaxed;
    let write = |page: &ParavirtualPage, version: u64, at: u64, time: u64, scale: [u8; 8]| {
        let words = [version, at, time, u64::from_le_bytes(scale)];
        for (word, value) in page.0.iter().zip(words) {
            word.store(value, Relaxed);
        }
    };
    // Half of 2^32 as the factor, then the shift and the flags.
    let half = |shift: i8| [0, 0, 0, 0x80, shift as u8, 1, 0, 0];
    let page = ParavirtualPage::new();
    assert_eq!(page.now(|| 9), Err(TimeError::NoTrustedClockSource));

    // 1,000 counts, halved by the shift and again by the factor. The upper half of the first
    // word is padding.
    write(&page, 2 | 7 << 32, 4_000, 90, half(-1));
    assert_eq!(page.now(|| 5_000), Ok(340));
    // A slow counter: 10 counts of 4 ns.
    write(&page, 4, 4_000, 90, half(3));
    assert_eq!(page.now(|| 4_010), Ok(130));
    // One second at 2.4 GHz: 0xD555_5555 / 2^32 is 5/6, rounded down.
    write(&page, 6, 0, 0, [0x55, 0x55, 0x55, 0xD5, 0xFF, 0, 0, 0]);
    assert_eq!(page.now(|| 2_400_000_000), Ok(999_999_999));

    // An update between the two looks at the version: only the second reading counts.
    let mut reads = 0;
    write(&page, 8, 0, 0, half(1));
    let time = page.now(|| {
        reads += 1;
        if reads == 1 {
            write(&page, 10, 100, 1_000, half(1));
        }
        107
    });
    assert_eq!((time, reads), (Ok(1_007), 2));

    write(&page, 11, 100, 1_000, half(1));
    let stuck = page.now(|| 107);
    assert_eq!(stuck, Err(TimeError::OneShotFault("clock_page")));
    write(&page, 12, 100, 1_000, half(1));
    let backward = TimeError::ClockRegressed {
        previous_ticks: 100,
        observed_ticks: 99,
    };
    assert_eq!(page.now(|| 99), Err(backward));
    write(&page, 14, 100, u64::MAX - 7, half(1));
    assert_eq!(page.now(|| 107), Ok(u64::MAX));
    assert_eq!(page.now(|| 108), Err(TimeError::TimeOutOfRange));
    for shift in [32, i8::MAX, i8::MIN] {
        write(&page, 16, 100, 0, half(shift));
        let refused = page.now(|| 107);
        assert_eq!(refused, Err(TimeError::InvalidCalibrationSample), "{shift}");
    }
}

/// `fos-5530c`: the routine both guests run on their real timer. Deadlines armed out of order
/// wake in order and never early, also when the hardware is early.
#[test]
fn fos_5530c_deadlines_wake_in_order_and_never_early() {
    let run = |hw: &mut SimOneShot| {
        let simulated = (ClockSource::Simulated, Provenance::Simulated);
        fire_deadlines(hw, simulated.0, simulated.1, BOOT_DELAYS_NS)
    };
    let line = |run: Result<DeadlineRun<3>, TimeError>| {
        let mut out = String::new();
        let run = run.map(|run| (ClockSource::Simulated, run));
        write_deadlines(&mut out, "x86_64", "a", &run).unwrap();
        out
    };
    let ids = |hw: &mut SimOneShot| {
        let run = run(hw).unwrap();
        for wake in run.wakes {
            assert_eq!(wake.due_ns, BOOT_DELAYS_NS[wake.id]);
            assert!(wake.at_ns >= wake.due_ns, "{wake:?}");
        }
        assert!(run.wakes.is_sorted_by_key(|w| w.at_ns));
        (run.wakes.map(|w| w.id), run.irqs, run.early_ppm)
    };

    let mut exact = SimOneShot::new(0, 0);
    let seen = run(&mut exact);
    // Each wait is shorter by what passed since the last wake.
    assert_eq!(exact.asked, [2_000_000, 1_999_300, 1_999_300]);
    assert_eq!(
        line(seen),
        "FOS_TIMER:deadlines arch=x86_64 attempt=a source=Simulated \
         wakes=1:2000000:2000000,2:4000000:4000000,0:6000000:6000000 irqs=3 early_ppm=0 tries=1 ok\n"
    );

    // One percent fast: the first interrupts are early, by more than the 5,000 ppm that
    // OQ-TIME-01 allows, and are armed again. Nobody wakes early.
    let mut fast = SimOneShot::new(10_000, 0);
    let (order, irqs, early_ppm) = ids(&mut fast);
    assert_eq!(order, [1, 2, 0]);
    assert_eq!(early_ppm, 10_000);
    assert!(irqs > 3, "{:?}", fast.asked);
    assert_eq!(fast.asked[1], 20_000 - SimOneShot::LATENCY_NS);
    let judged = |fast_ppm| line(run(&mut SimOneShot::new(fast_ppm, 0)));
    assert!(judged(10_000).ends_with(" early_ppm=10000 tries=1 fail\n"));
    assert!(judged(5_000).ends_with(" early_ppm=5000 tries=1 ok\n"));

    // The rate was measured on a busy host and is 15 percent off (`fos-n9k1f`). The first
    // interrupt shows it, and the second run is right. A timer that is still one percent fast
    // at its best rate is refused after eight.
    let learning = |fast_ppm, left| {
        let mut hw = SimOneShot::new(fast_ppm, 0);
        hw.learns = Some(left);
        line(run(&mut hw))
    };
    assert!(learning(150_000, 0).ends_with(" irqs=3 early_ppm=0 tries=2 ok\n"));
    assert!(learning(150_000, 10_000).ends_with(" early_ppm=10000 tries=8 fail\n"));
    assert!(learning(5_000, 0).ends_with(" early_ppm=5000 tries=1 ok\n"));

    let sample = |local_ticks, ref_ticks| CalibrationSample {
        ref_ticks,
        ref_hz: 3_579_545,
        local_ticks,
    };
    let shortest = sample(200_000, 13_000);
    assert!(sample(125_000, 7_200).is_faster_than(&shortest));
    assert!(!sample(125_000, 9_000).is_faster_than(&shortest));
    assert!(!shortest.is_faster_than(&shortest));

    // The host stops the guest until all three are due. One interrupt, three wakes, in order.
    assert_eq!(ids(&mut SimOneShot::new(0, 9_000_000)), ([1, 2, 0], 1, 0));
    // The same host does not hide that the timer was set one percent too early (`fos-n9k1f`).
    let hidden = run(&mut SimOneShot::new(10_000, 9_000_000));
    assert!(line(hidden).ends_with(" irqs=1 early_ppm=10000 tries=1 fail\n"));

    // A timer that always fires at once does not keep the processor for ever.
    let mut stuck = SimOneShot::new(1_000_000, 0);
    let refused = run(&mut stuck);
    assert_eq!(refused, Err(TimeError::OneShotFault("early")));
    assert_eq!(stuck.asked.len(), 24);

    let mut broken = SimOneShot::new(0, 0);
    broken.broken = true;
    let refused = run(&mut broken);
    assert_eq!(refused, Err(TimeError::OneShotFault("not_pending")));
    assert!(line(refused).ends_with(" attempt=a reason=not_pending fail\n"));

    let mut late = SimOneShot::new(0, 0);
    late.now_ns = u64::MAX - 1;
    assert_eq!(run(&mut late), Err(TimeError::TimeOutOfRange));
}

/// `fos-dan`: Arm an already-due timer while masked -> require 0 wakes while masked and EXACTLY
/// ONE wake on unmask; verify tickless idle, O(1) generation cancellation + slack coalescing in
/// `TimerWheel`, MSI `0xff` broadcast refusal, and zero-allocation `IrqCx` inside `AllocProbe`.
#[test]
fn fos_dan_masked_already_due_exact_one_wake_wheel_and_irq_cx() {
    let mut timer = DeadlineTimer::new(ClockSource::X86CalibratedLapicHpet, Provenance::Simulated);
    // Tickless idle starts unarmed (no periodic tick!).
    assert_eq!(timer.next_hardware_deadline(), None);

    // Mask delivery, arm an ALREADY-DUE deadline (`deadline_ns = 2ms <= now_ns = 5ms`).
    assert_eq!(timer.set_masked(true, 5_000_000), None);
    assert_eq!(timer.arm(2_000_000, 5_000_000), None);
    assert!(timer.has_pending_masked_wake());
    assert_eq!(timer.deliveries(), 0);
    let masked = timer.deliveries();
    // Advancing clock further while still masked delivers ZERO wakes!
    assert_eq!(timer.advance_clock(6_000_000), None);
    assert_eq!(timer.deliveries(), 0);
    let advanced = timer.deliveries();

    // Unmask -> delivers EXACTLY ONE wake, and clears pending latch!
    let wake = timer
        .set_masked(false, 6_000_000)
        .expect("exact one wake on unmask");
    assert_eq!(wake.deadline_ns, 2_000_000);
    assert_eq!(wake.fired_at_ns, 6_000_000);
    assert_eq!(timer.deliveries(), 1);
    assert!(!timer.has_pending_masked_wake());
    let unmasked = timer.deliveries();
    // Repeated unmask or clock advance produces ZERO extra wakes, and CPU returns to tickless idle!
    assert_eq!(timer.set_masked(false, 7_000_000), None);
    assert_eq!(timer.advance_clock(8_000_000), None);
    assert_eq!(timer.deliveries(), 1);
    assert_eq!(timer.next_hardware_deadline(), None);
    TimeOracle::verify_timer(&timer).unwrap();
    println!(
        "FRM06 wake {masked} {advanced} {unmasked} {} {} {}",
        timer.deliveries(),
        wake.deadline_ns,
        wake.fired_at_ns
    );

    // A stale clock sample at unmask cannot deliver the latched wake early.
    let mut stale = DeadlineTimer::new(ClockSource::Simulated, Provenance::Simulated);
    assert_eq!(stale.set_masked(true, 10), None);
    assert_eq!(stale.arm(15, 10), None);
    assert_eq!(stale.advance_clock(15), None);
    assert_eq!(stale.set_masked(false, 14), None);
    assert_eq!(stale.next_hardware_deadline(), Some(15));
    assert_eq!(stale.advance_clock(15).unwrap().deadline_ns, 15);
    assert_eq!(stale.advance_clock(16), None);
    assert_eq!(stale.deliveries(), 1);
    TimeOracle::verify_timer(&stale).unwrap();

    // Hierarchical TimerWheel: O(1) generation cancellation + slack coalescing + ordered expiry.
    let mut wheel = TimerWheel::new();
    assert_eq!(wheel.earliest_deadline(), None);
    let t_a = wheel.insert(10_000_000, 1_500_000, 101).unwrap();
    let t_b = wheel.insert(11_000_000, 1_000_000, 102).unwrap();
    let t_c = wheel.insert(15_000_000, 0, 103).unwrap();
    // Coalesced target wakes at 11 ms (within t_a's [10ms, 11.5ms] slack window!), firing both!
    assert_eq!(wheel.coalesced_wake_target(), Some(11_000_000));
    // Cancel t_c in O(1); stale duplicate cancel fails closed!
    assert_eq!(wheel.cancel(t_c), Ok(103));
    assert_eq!(wheel.cancel(t_c), Err(TimeError::StaleTimerToken));
    assert_eq!(wheel.pop_next_due(9_999_999), None);
    assert_eq!(wheel.pop_next_due(11_000_000), Some((10_000_000, 101)));
    assert_eq!(wheel.pop_next_due(11_000_000), Some((11_000_000, 102)));
    assert_eq!(wheel.pop_next_due(20_000_000), None);
    assert_eq!(wheel.cancel(t_a), Err(TimeError::StaleTimerToken));
    assert_eq!(wheel.cancel(t_b), Err(TimeError::StaleTimerToken));
    assert_eq!(wheel.earliest_deadline(), None);

    // Neither expiry nor cancellation may let an old token revoke a new timer.
    let replacement = wheel.insert(21_000_000, 0, 104).unwrap();
    assert_eq!(replacement.slot, t_a.slot);
    assert_eq!(wheel.cancel(t_a), Err(TimeError::StaleTimerToken));
    assert_eq!(wheel.cancel(replacement), Ok(104));
    let current = wheel.insert(22_000_000, 0, 105).unwrap();
    assert_eq!(current.slot, replacement.slot);
    assert_eq!(wheel.cancel(replacement), Err(TimeError::StaleTimerToken));
    assert_eq!(wheel.active_count(), 1);
    assert_eq!(wheel.pop_next_due(22_000_000), Some((22_000_000, 105)));
    assert_eq!(wheel.active_count(), 0);

    // MSI/MSI-X IrqController + IrqCx: rejects 0xff broadcast, runs allocation-free inside AllocProbe!
    let mut irqs = IrqController::new();
    assert_eq!(
        irqs.allocate_vector(BROADCAST_VECTOR, 0, sample_msi_handler),
        Err(TimeError::ReservedBroadcastVector)
    );
    let line = irqs.allocate_vector(48, 0, sample_msi_handler).unwrap();
    let wrong_cpu = IrqLine {
        target_cpu: 1,
        ..line
    };
    assert_eq!(irqs.mask(wrong_cpu), Err(TimeError::InvalidCpu));
    assert_eq!(irqs.irq_seq(line.vector), Ok(0));
    assert_eq!(
        irqs.irq_seq(BROADCAST_VECTOR),
        Err(TimeError::ReservedBroadcastVector)
    );
    let mut heap = KernelSlabHeap::try_new(1).unwrap();
    heap.probe.enter_no_alloc();
    assert_eq!(irqs.deliver(line.vector), Ok(true));
    assert_eq!(irqs.irq_seq(line.vector), Ok(1));
    assert_eq!(irqs.deferred_slice(), &[0xA030]);
    assert_eq!(irqs.unmask(wrong_cpu), Err(TimeError::InvalidCpu));
    // Handler masked its own line -> second delivery suppressed until unmasked!
    assert_eq!(irqs.deliver(line.vector), Ok(false));
    assert_eq!(irqs.irq_seq(line.vector), Ok(1));
    irqs.unmask(line).unwrap();
    assert_eq!(irqs.deliver(line.vector), Ok(true));
    assert_eq!(irqs.irq_seq(line.vector), Ok(2));
    assert_eq!(irqs.deferred_slice(), &[0xA030, 0xA030]);
    // Explicit mask suppresses subsequent delivery cleanly.
    irqs.unmask(line).unwrap();
    irqs.mask(line).unwrap();
    assert_eq!(irqs.deliver(line.vector), Ok(false));
    assert_eq!(heap.probe.total_allocs(), 0);
    assert_eq!(heap.probe.forbidden_attempts(), 0);
    heap.probe.exit_no_alloc();

    // Seeded negative control: spurious delivery while masked trips TimeOracle!
    timer.inject_masked_fire_for_test(9_000_000, 9_000_000);
    assert_eq!(
        TimeOracle::verify_timer(&timer),
        Err(TimeOracleFault::SpuriousMaskedDelivery(1))
    );

    // Boundary check: history overflow fails closed in TimeOracle instead of silently dropping fires!
    let mut full_timer = DeadlineTimer::new(ClockSource::Simulated, Provenance::Simulated);
    for i in 1..=(MAX_RECORDED_FIRES as u64 + 1) {
        let _ = full_timer.arm(i * 1000, i * 1000);
    }
    assert_eq!(
        TimeOracle::verify_timer(&full_timer),
        Err(TimeOracleFault::HistoryTruncated {
            deliveries: MAX_RECORDED_FIRES as u64 + 1,
            recorded: MAX_RECORDED_FIRES,
        })
    );
}

/// `fos-m9w0`: a running Linux program may change how its pages are mapped, but
/// nothing else about itself, and never what is executable.
#[test]
fn fos_m9w0_a_running_program_gains_no_executable_page() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LOADED_WINDOW, LoadedImage, LoadedSpan, LoadedWindow, PageAccess,
    };
    let at = |page: u64| LoadedWindow::FIXED.base + page * 4096;
    let span = |page, pages, access| {
        Some(LoadedSpan {
            base: at(page),
            pages,
            access,
        })
    };
    let with = |list: &[Option<LoadedSpan>]| {
        let mut spans = [None; LOADED_SPANS];
        spans[..list.len()].copy_from_slice(list);
        spans
    };
    use PageAccess::{Read, ReadExecute, ReadWrite};
    let image = LoadedImage {
        spans: with(&[
            span(0, 1, Read),
            span(1, 3, ReadExecute),
            span(4, 4, ReadWrite),
        ]),
        stack: at(500),
        stack_pages: 4,
        gateway: 0,
        entry: at(1),
        sp: at(504),
        personality: Personality::Linux,
        initial_handle: 0,
        service_handle: 0,
    };
    let to = |list: &[Option<LoadedSpan>]| LoadedImage {
        spans: with(list),
        ..image
    };
    assert!(image.becomes(&image));
    // Less access, other access, no access, and code in two pieces.
    for list in [
        &[
            span(1, 3, ReadExecute),
            span(4, 2, Read),
            span(6, 2, ReadWrite),
        ][..],
        &[span(0, 1, ReadWrite), span(1, 3, ReadExecute)],
        &[
            span(1, 1, ReadExecute),
            span(2, 1, Read),
            span(3, 1, ReadExecute),
        ],
    ] {
        assert!(image.becomes(&to(list)), "{list:?}");
        assert!(LoadedWindow::FIXED.takes(&to(list)), "{list:?}");
    }
    // `fos-2fzdm`: it may give up the page that it started in, all its code, or its whole image.
    // Nothing can start so.
    for list in [
        &[][..],
        &[span(0, 2, Read), span(2, 2, ReadExecute)][..],
        &[span(2, 1, ReadExecute)],
        &[span(1, 3, Read)],
        &[span(4, 4, ReadWrite)],
    ] {
        assert!(image.becomes(&to(list)), "{list:?}");
        assert!(LoadedWindow::FIXED.holds(&to(list)), "{list:?}");
        assert!(!LoadedWindow::FIXED.takes(&to(list)), "{list:?}");
    }
    // One page more of code, on either side, elsewhere or without end.
    for code in [
        span(0, 4, ReadExecute),
        span(1, 4, ReadExecute),
        span(4, 1, ReadExecute),
        span(500, 1, ReadExecute),
        span(1, LOADED_WINDOW + 1, ReadExecute),
        Some(LoadedSpan {
            base: u64::MAX - 4095,
            pages: 2,
            access: ReadExecute,
        }),
    ] {
        assert!(!image.becomes(&to(&[code])), "{code:?}");
    }
    // Code given up does not come back.
    assert!(!to(&[span(1, 1, ReadExecute)]).becomes(&image));
    for other in [
        LoadedImage {
            stack: at(499),
            ..image
        },
        LoadedImage {
            stack_pages: 5,
            ..image
        },
        LoadedImage {
            entry: at(2),
            ..image
        },
        LoadedImage {
            sp: at(503),
            ..image
        },
        LoadedImage {
            gateway: at(511),
            ..image
        },
        LoadedImage {
            initial_handle: 1,
            ..image
        },
        LoadedImage {
            personality: Personality::Native,
            ..image
        },
    ] {
        assert!(!image.becomes(&other), "{other:?}");
        assert!(!other.becomes(&image), "{other:?}");
    }
    let native = LoadedImage {
        personality: Personality::Native,
        gateway: at(511),
        ..image
    };
    assert!(!native.becomes(&native));
}

/// `fos-jotdz`: a loaded program's layout is refused before mapping unless
/// every span is aligned, disjoint and inside the window, the gateway is
/// Frame's, the entry is executable and the SP lies in the stack; only the
/// two exact call-gateway stubs are calls.
#[test]
fn fos_jotdz_loaded_image_layout_and_call_sites() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LOADED_WINDOW, LoadedError, LoadedImage, LoadedSpan, PageAccess,
        THREAD_EXIT_ID, THREAD_YIELD_ID,
    };
    const WINDOW: core::ops::Range<u64> = 0x10_0000..0x10_9000;
    const GATEWAY: u64 = 0x18_0000;
    let span = |base, pages, access| {
        Some(LoadedSpan {
            base,
            pages,
            access,
        })
    };
    let page = |base, access| span(base, 1, access);
    let mut spans = [None; LOADED_SPANS];
    spans[0] = page(0x10_0000, PageAccess::Read);
    spans[1] = page(0x10_1000, PageAccess::ReadExecute);
    spans[2] = page(0x10_2000, PageAccess::ReadWrite);
    let good = LoadedImage {
        spans,
        stack: 0x10_8000,
        stack_pages: 1,
        gateway: GATEWAY,
        entry: 0x10_1040,
        sp: 0x10_8FB0,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    let check = |image: LoadedImage| image.validate(WINDOW, GATEWAY);
    assert_eq!(check(good), Ok(()));
    let with = |i: usize, p: Option<LoadedSpan>| {
        let mut image = good;
        image.spans[i] = p;
        image
    };
    assert_eq!(good.page_count(), 4);

    // Pages: none, unaligned, outside the window, repeated; the gateway.
    assert_eq!(
        check(LoadedImage {
            spans: [None; LOADED_SPANS],
            ..good
        }),
        Err(LoadedError::Empty)
    );
    // Spans: the gap up to the stack fits exactly; one page more on either
    // side, no page at all and a length that would wrap are refused.
    let gap = with(3, span(0x10_3000, 5, PageAccess::ReadWrite));
    assert_eq!((check(gap), gap.page_count()), (Ok(()), 9));
    assert_eq!(gap.access(0x10_7FFF), Some(PageAccess::ReadWrite));
    assert_eq!(good.access(0x10_3000), None);
    for (bad, error) in [
        (
            span(0x10_3000, 6, PageAccess::Read),
            LoadedError::Repeated(0x10_8000),
        ),
        (
            span(0x10_2000, 2, PageAccess::Read),
            LoadedError::Repeated(0x10_2000),
        ),
        (
            span(0x10_3000, 7, PageAccess::Read),
            LoadedError::Outside(0x10_3000),
        ),
        (
            span(0x10_3000, 0, PageAccess::Read),
            LoadedError::Length(0x10_3000),
        ),
        (
            span(0x10_3000, LOADED_WINDOW + 1, PageAccess::Read),
            LoadedError::Length(0x10_3000),
        ),
        (
            span(u64::MAX - 0xFFF, 2, PageAccess::Read),
            LoadedError::Outside(u64::MAX - 0xFFF),
        ),
    ] {
        assert_eq!(check(with(3, bad)), Err(error), "{bad:?}");
    }
    // A stack of several pages: it may not reach the image, and the SP may
    // lie in any of its pages.
    let deep = LoadedImage {
        stack: 0x10_4000,
        stack_pages: 5,
        ..good
    };
    assert_eq!((check(deep), deep.page_count()), (Ok(()), 8));
    let sp = 0x10_4010;
    assert_eq!(check(LoadedImage { sp, ..deep }), Ok(()));
    let sp = 0x10_4000;
    assert_eq!(
        check(LoadedImage { sp, ..deep }),
        Err(LoadedError::Stack(sp))
    );
    assert_eq!(
        check(LoadedImage {
            stack: 0x10_2000,
            stack_pages: 7,
            ..good
        }),
        Err(LoadedError::Repeated(0x10_2000))
    );
    assert_eq!(
        check(LoadedImage {
            stack_pages: 0,
            ..good
        }),
        Err(LoadedError::Length(0x10_8000))
    );
    assert_eq!(
        check(with(3, page(0x10_3008, PageAccess::Read))),
        Err(LoadedError::Unaligned(0x10_3008))
    );
    for outside in [0xF_F000, 0x10_9000, GATEWAY] {
        assert_eq!(
            check(with(3, page(outside, PageAccess::Read))),
            Err(LoadedError::Outside(outside)),
            "{outside:#x}"
        );
    }
    assert_eq!(check(with(7, page(0x10_7000, PageAccess::Read))), Ok(()));
    assert_eq!(
        check(LoadedImage {
            stack: 0x10_8008,
            ..good
        }),
        Err(LoadedError::Unaligned(0x10_8008))
    );
    assert_eq!(
        check(LoadedImage {
            stack: 0x10_9000,
            ..good
        }),
        Err(LoadedError::Outside(0x10_9000))
    );
    for repeated in [0x10_1000, 0x10_8000] {
        assert_eq!(
            check(with(7, page(repeated, PageAccess::Read))),
            Err(LoadedError::Repeated(repeated)),
            "{repeated:#x}"
        );
    }
    assert_eq!(
        check(LoadedImage {
            stack: 0x10_2000,
            ..good
        }),
        Err(LoadedError::Repeated(0x10_2000))
    );
    for gateway in [GATEWAY + 0x1000, 0x10_3000, 0] {
        assert_eq!(
            check(LoadedImage { gateway, ..good }),
            Err(LoadedError::Gateway(gateway)),
            "{gateway:#x}"
        );
    }

    // The entry must lie in an executable page, the SP in the stack page.
    for entry in [0x10_0040, 0x10_2010, 0x10_0FFF, 0x10_3000, GATEWAY + 160] {
        assert_eq!(
            check(LoadedImage { entry, ..good }),
            Err(LoadedError::Entry(entry)),
            "{entry:#x}"
        );
    }
    for entry in [0x10_1000, 0x10_1FFF] {
        assert_eq!(check(LoadedImage { entry, ..good }), Ok(()), "{entry:#x}");
    }
    for sp in [0x10_8000, 0x10_8FF8, 0x10_9010, 0x10_7FF0, 0x10_8008] {
        assert_eq!(
            check(LoadedImage { sp, ..good }),
            Err(LoadedError::Stack(sp)),
            "{sp:#x}"
        );
    }
    for sp in [0x10_8010, 0x10_9000] {
        assert_eq!(check(LoadedImage { sp, ..good }), Ok(()), "{sp:#x}");
    }

    // Only the admitted stubs in LOADED_CALLS are calls.
    use fos_frame_api::trap::{
        ABI_QUERY_ID, CHANNEL_CREATE_ID, CHANNEL_RECEIVE_ID, CHANNEL_SEND_ID, HANDLE_CLOSE_ID,
        HANDLE_DUPLICATE_ID, HANDLE_REPLACE_ID, HANDLE_REVOKE_ID, MAX_LOADED_IO, REGION_CLOSE_ID,
        REGION_OPEN_ID,
    };
    assert_eq!(good.call_at(GATEWAY), Some(ABI_QUERY_ID));
    assert_eq!(good.call_at(GATEWAY + 16), Some(HANDLE_CLOSE_ID));
    assert_eq!(good.call_at(GATEWAY + 32), Some(HANDLE_DUPLICATE_ID));
    assert_eq!(good.call_at(GATEWAY + 48), Some(HANDLE_REPLACE_ID));
    assert_eq!(good.call_at(GATEWAY + 64), Some(HANDLE_REVOKE_ID));
    assert_eq!(good.call_at(GATEWAY + 80), Some(REGION_OPEN_ID));
    assert_eq!(good.call_at(GATEWAY + 96), Some(REGION_CLOSE_ID));
    assert_eq!(good.call_at(GATEWAY + 144), Some(THREAD_EXIT_ID));
    assert_eq!(good.call_at(GATEWAY + 160), Some(THREAD_YIELD_ID));
    assert_eq!(good.call_at(GATEWAY + 224), Some(CHANNEL_CREATE_ID));
    assert_eq!(good.call_at(GATEWAY + 240), Some(CHANNEL_SEND_ID));
    assert_eq!(good.call_at(GATEWAY + 256), Some(CHANNEL_RECEIVE_ID));
    for site in [
        GATEWAY + 112,
        GATEWAY + 128,
        GATEWAY + 176,
        GATEWAY + 208,
        GATEWAY + 272,
        GATEWAY + 161,
        GATEWAY + 143,
        GATEWAY + 4096 + 160,
        0x10_1000 + 160,
    ] {
        assert_eq!(good.call_at(site), None, "{site:#x}");
    }
    let gateway = good.call_gateway();
    assert!(gateway.sealed_rx_only && !gateway.writable);
    assert_eq!((gateway.base, gateway.len), (GATEWAY, 4096));
    assert_eq!(gateway.stubs.iter().flatten().count(), 12);

    // User-slice validation enforces bounds and W^X on every touched page.
    let win = fos_frame_api::trap::LoadedWindow {
        base: 0x10_0000,
        gateway: GATEWAY,
    };
    assert_eq!(good.user_slice_offset(win, 0, 0, true), Some(0));
    assert_eq!(good.user_slice_offset(win, 0x10_0000, 64, false), Some(0));
    assert_eq!(good.user_slice_offset(win, 0x10_0000, 64, true), None); // RO rejects write
    assert_eq!(
        good.user_slice_offset(win, 0x10_1000, 64, false),
        Some(0x1000)
    );
    assert_eq!(good.user_slice_offset(win, 0x10_1000, 64, true), None); // RX rejects write (W^X!)
    assert_eq!(
        good.user_slice_offset(win, 0x10_2010, 64, true),
        Some(0x2010)
    ); // RW allows write
    assert_eq!(
        good.user_slice_offset(win, 0x10_8100, 64, true),
        Some(0x8100)
    ); // Stack allows write
    assert_eq!(good.user_slice_offset(win, 0x10_3000, 16, false), None); // Unmapped gap
    assert_eq!(good.user_slice_offset(win, 0x10_1FF0, 32, true), None); // Straddles RX -> RW
    assert_eq!(good.user_slice_offset(win, 0x10_2FF0, 32, false), None); // Straddles RW -> unmapped
    assert_eq!(
        good.user_slice_offset(win, 0x10_2000, MAX_LOADED_IO + 1, true),
        None
    );
    assert_eq!(good.user_slice_offset(win, u64::MAX - 8, 16, false), None);

    // FOS-INV-11: Personality::Linux requires gateway=0 and zero native handles;
    // any mapped gateway or native call_at lookup is refused.
    let linux_good = LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..good
    };
    assert!(linux_good.is_linux());
    assert_eq!(check(linux_good), Ok(()));
    assert_eq!(linux_good.call_at(GATEWAY), None);
    assert_eq!(
        check(LoadedImage {
            gateway: GATEWAY,
            ..linux_good
        }),
        Err(LoadedError::Gateway(GATEWAY))
    );
    assert_eq!(
        check(LoadedImage {
            initial_handle: 1 << 32,
            ..linux_good
        }),
        Err(LoadedError::Gateway(0))
    );
    assert_eq!(
        check(LoadedImage {
            service_handle: 1 << 32,
            ..linux_good
        }),
        Err(LoadedError::Gateway(0))
    );
    assert_eq!(
        check(LoadedImage {
            personality: Personality::Hybrid,
            ..good
        }),
        Err(LoadedError::Gateway(GATEWAY))
    );
}

/// `fos-jotdz`: Frame's record accepts only start, yields, one exit and one
/// retire in that order, and prints the line only when it is complete.
#[test]
fn fos_jotdz_loaded_record_order_and_line() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LoadedImage, LoadedRecord, LoadedSpan, LoadedStep, LoadedStop, PageAccess,
        THREAD_EXIT_ID, THREAD_YIELD_ID,
    };
    let mut spans = [None; LOADED_SPANS];
    for (i, access) in [
        PageAccess::Read,
        PageAccess::ReadExecute,
        PageAccess::ReadWrite,
    ]
    .into_iter()
    .enumerate()
    {
        spans[i] = Some(LoadedSpan {
            base: 0x10_0000 + 0x1000 * i as u64,
            pages: 1,
            access,
        });
    }
    let image = &LoadedImage {
        spans,
        stack: 0x10_8000,
        stack_pages: 1,
        gateway: 0x18_0000,
        entry: 0x10_1000,
        sp: 0x10_8FB0,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    let call = |id, argument| LoadedStop::Call {
        root: 0x9000,
        id,
        instruction: 0x18_0000 + 16 * u64::from(id),
        argument,
        mask: 0,
        args: [0; 4],
    };
    let refused = LoadedStop::Refused {
        pc: 0x10_1000,
        syndrome: 6 << 32,
    };
    let line = |record: &LoadedRecord| {
        let mut out = String::new();
        record.write_line(&mut out, "x86_64", "a-1").map(|()| out)
    };

    let mut record = LoadedRecord::default();
    assert_eq!(line(&record), Err("reason=loaded_incomplete"));
    // Staging runs nothing: it is not a step of the record.
    let stage = LoadedStep::Stage { va: 0, src: &[1] };
    assert_eq!(
        LoadedRecord::default().apply(stage, LoadedStop::MemoryOk(1)),
        Err("reason=loaded_order")
    );
    record
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 7))
        .unwrap();
    record
        .apply(LoadedStep::AfterYield, call(THREAD_YIELD_ID, 0))
        .unwrap();
    assert_eq!(line(&record), Err("reason=loaded_incomplete"));
    // A second start while the program runs.
    assert_eq!(
        record.apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0)),
        Err("reason=loaded_order")
    );
    record
        .apply(LoadedStep::AfterYield, call(THREAD_EXIT_ID, 3))
        .unwrap();
    assert!(!record.complete());
    assert_eq!(
        record.apply(LoadedStep::AfterYield, call(THREAD_YIELD_ID, 0)),
        Err("reason=loaded_order")
    );
    record
        .apply(LoadedStep::Retire, LoadedStop::Retired)
        .unwrap();
    assert!(record.complete());
    assert_eq!(
        line(&record).unwrap(),
        "FOS_PROC:exit arch=x86_64 attempt=a-1 pages=4 yields=2 status=3 ok\n"
    );
    assert_eq!(
        record.apply(LoadedStep::Retire, LoadedStop::Retired),
        Err("reason=loaded_order")
    );
    assert_eq!(
        record.apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0)),
        Err("reason=loaded_order")
    );

    // Out of order from the start: a resume, a retire, a mismatched stop.
    for (step, stop) in [
        (LoadedStep::AfterYield, call(THREAD_YIELD_ID, 0)),
        (LoadedStep::Retire, LoadedStop::Retired),
        (LoadedStep::Start(image), LoadedStop::Retired),
    ] {
        let label = format!("{step:?} {stop:?}");
        assert_eq!(
            LoadedRecord::default().apply(step, stop),
            Err("reason=loaded_order"),
            "{label}"
        );
    }

    // A refused stop, one for want of a page or an unknown call never completes, even once retired.
    for stop in [refused, LoadedStop::NoMemory, call(13, 0)] {
        let mut record = LoadedRecord::default();
        record.apply(LoadedStep::Start(image), stop).unwrap();
        assert_eq!(
            record.apply(LoadedStep::AfterYield, call(THREAD_EXIT_ID, 0)),
            Err("reason=loaded_order"),
            "{stop:?}"
        );
        record
            .apply(LoadedStep::Retire, LoadedStop::Retired)
            .unwrap();
        assert!(!record.complete(), "{stop:?}");
        assert_eq!(line(&record), Err("reason=loaded_incomplete"));
    }
    // Admitted capability, region, and channel calls resume via AfterCall without inflating yields.
    {
        use fos_frame_api::trap::{
            ABI_QUERY_ID, CHANNEL_CREATE_ID, CHANNEL_RECEIVE_ID, CHANNEL_SEND_ID, HANDLE_CLOSE_ID,
            HANDLE_DUPLICATE_ID, HANDLE_REPLACE_ID, HANDLE_REVOKE_ID, REGION_CLOSE_ID,
            REGION_OPEN_ID,
        };
        let mut record = LoadedRecord::default();
        record
            .apply(LoadedStep::Start(image), call(ABI_QUERY_ID, 0))
            .unwrap();
        for id in [
            HANDLE_DUPLICATE_ID,
            HANDLE_REPLACE_ID,
            HANDLE_REVOKE_ID,
            HANDLE_CLOSE_ID,
            REGION_OPEN_ID,
            REGION_CLOSE_ID,
            CHANNEL_CREATE_ID,
            CHANNEL_SEND_ID,
            CHANNEL_RECEIVE_ID,
        ] {
            record
                .apply(LoadedStep::AfterCall(1, 0), call(id, 1))
                .unwrap();
        }
        record
            .apply(LoadedStep::AfterCall(0, 0), call(THREAD_YIELD_ID, 0))
            .unwrap();
        record
            .apply(LoadedStep::AfterYield, call(THREAD_EXIT_ID, 0))
            .unwrap();
        record
            .apply(LoadedStep::Retire, LoadedStop::Retired)
            .unwrap();
        assert!(record.complete());
        assert_eq!(
            line(&record).unwrap(),
            "FOS_PROC:exit arch=x86_64 attempt=a-1 pages=4 yields=1 status=0 ok\n"
        );
    }
    // An exit without a retire, and a retire with no exit, are incomplete.
    let mut record = LoadedRecord::default();
    record
        .apply(LoadedStep::Start(image), call(THREAD_EXIT_ID, 0))
        .unwrap();
    assert!(!record.complete());
    let mut record = LoadedRecord::default();
    record
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0))
        .unwrap();
    record
        .apply(LoadedStep::Retire, LoadedStop::Retired)
        .unwrap();
    assert!(!record.complete());
    // A record whose fields say both exited and refused is not complete.
    let record = LoadedRecord {
        pages: 4,
        yields: 2,
        status: Some(0),
        refused: true,
        retired: true,
        killed: None,
        linux: false,
        child: false,
    };
    assert!(!record.complete());
    assert_eq!(line(&record), Err("reason=loaded_incomplete"));

    // fos-lbmwn: the supervisor kills a live program at a yield, once; the
    // record clears for a fresh start and keeps what the killed run did.
    let kill_line = |record: &LoadedRecord| {
        let mut out = String::new();
        record
            .write_kill_line(&mut out, "x86_64", "a-1")
            .map(|()| out)
    };
    let mut record = LoadedRecord::default();
    assert_eq!(kill_line(&record), Err("reason=loaded_unkilled"));
    assert_eq!(
        record.apply(LoadedStep::Kill, LoadedStop::Retired),
        Err("reason=loaded_order")
    );
    record
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0))
        .unwrap();
    assert!(!record.startable());
    assert_eq!(record.timer_irqs(), 5);
    record.apply(LoadedStep::Kill, LoadedStop::Retired).unwrap();
    // The supervisor's back-off takes one more interrupt.
    assert_eq!(record.timer_irqs(), 6);
    assert_eq!(
        record,
        LoadedRecord {
            killed: Some((4, 1)),
            ..LoadedRecord::default()
        }
    );
    assert!(record.startable() && !record.complete());
    assert_eq!(line(&record), Err("reason=loaded_incomplete"));
    assert_eq!(
        kill_line(&record).unwrap(),
        "FOS_PROC:kill arch=x86_64 attempt=a-1 pages=4 yields=1 ok\n"
    );
    // Nothing runs to kill, resume or retire until the restart.
    for (step, stop) in [
        (LoadedStep::Kill, LoadedStop::Retired),
        (LoadedStep::AfterYield, call(THREAD_YIELD_ID, 0)),
        (LoadedStep::Retire, LoadedStop::Retired),
    ] {
        let label = format!("{step:?}");
        assert_eq!(
            record.apply(step, stop),
            Err("reason=loaded_order"),
            "{label}"
        );
    }
    record
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0))
        .unwrap();
    // A second kill is refused: the restarted program must finish.
    assert_eq!(
        record.apply(LoadedStep::Kill, LoadedStop::Retired),
        Err("reason=loaded_order")
    );
    record
        .apply(LoadedStep::AfterYield, call(THREAD_EXIT_ID, 0))
        .unwrap();
    record
        .apply(LoadedStep::Retire, LoadedStop::Retired)
        .unwrap();
    assert!(record.complete());
    assert_eq!(
        line(&record).unwrap(),
        "FOS_PROC:exit arch=x86_64 attempt=a-1 pages=4 yields=1 status=0 ok\n"
    );
    assert_eq!(
        kill_line(&record).unwrap(),
        "FOS_PROC:kill arch=x86_64 attempt=a-1 pages=4 yields=1 ok\n"
    );
    // Only a live program that has yielded can be killed: not one that
    // exited, was refused, never yielded, or was already retired.
    let scripts = [
        vec![(LoadedStep::Start(image), call(THREAD_EXIT_ID, 0))],
        vec![(LoadedStep::Start(image), refused)],
        vec![(LoadedStep::Start(image), call(13, 0))],
        vec![
            (LoadedStep::Start(image), call(THREAD_YIELD_ID, 0)),
            (LoadedStep::AfterYield, call(THREAD_EXIT_ID, 0)),
        ],
        vec![
            (LoadedStep::Start(image), call(THREAD_YIELD_ID, 0)),
            (LoadedStep::Retire, LoadedStop::Retired),
        ],
    ];
    for script in scripts {
        let mut record = LoadedRecord::default();
        for (step, stop) in script {
            record.apply(step, stop).unwrap();
        }
        assert_eq!(
            record.apply(LoadedStep::Kill, LoadedStop::Retired),
            Err("reason=loaded_order"),
        );
    }
    let mut never_yielded = LoadedRecord {
        pages: 4,
        ..LoadedRecord::default()
    };
    assert_eq!(
        never_yielded.apply(LoadedStep::Kill, LoadedStop::Retired),
        Err("reason=loaded_order")
    );
    // A kill reports Retired, never a call.
    let mut record = LoadedRecord::default();
    record
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0))
        .unwrap();
    assert_eq!(
        record.apply(LoadedStep::Kill, call(THREAD_YIELD_ID, 0)),
        Err("reason=loaded_order")
    );

    // `fos-nfxov`: a native program beside a parked one makes calls like any
    // other, but it is not the boot's program: no line speaks of it, and it
    // is reaped, never retired or killed. Alone, it is the first one.
    assert_eq!(LoadedRecord::beside(false), LoadedRecord::default());
    let mut second = LoadedRecord::beside(true);
    assert!(second.child && second.startable());
    for (step, stop) in [
        (LoadedStep::Start(image), call(THREAD_YIELD_ID, 0)),
        (LoadedStep::AfterYield, call(THREAD_EXIT_ID, 0)),
    ] {
        second.apply(step, stop).unwrap();
        for end in [LoadedStep::Retire, LoadedStep::Kill] {
            assert_eq!(
                { second }.apply(end, LoadedStop::Retired),
                Err("reason=loaded_order")
            );
        }
    }
    assert_eq!((second.yields, second.status), (1, Some(0)));
    assert!(!second.complete() && second.forked().is_none());

    // Linux personality lifecycle: syscalls -> sched_yield -> kill -> restart -> exit_group(0).
    let linux_image = &LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..*image
    };
    let lsys = |nr: u64, exit_status: Option<u64>, is_yield: bool| LoadedStop::LinuxSyscall {
        root: 0x9000,
        instruction: 0x10_1004,
        nr,
        args: [exit_status.unwrap_or(0), 0, 0, 0, 0, 0],
        exit_status,
        is_yield,
    };
    let mut lrec = LoadedRecord::default();
    lrec.apply(LoadedStep::Start(linux_image), lsys(39, None, false))
        .unwrap();
    lrec.apply(LoadedStep::AfterLinuxSyscall(1), lsys(24, None, true))
        .unwrap();
    lrec.apply(LoadedStep::Kill, LoadedStop::Retired).unwrap();
    assert_eq!(lrec.killed, Some((4, 1)));
    lrec.apply(LoadedStep::Start(linux_image), lsys(231, Some(0), false))
        .unwrap();
    lrec.apply(LoadedStep::Retire, LoadedStop::Retired).unwrap();
    assert!(lrec.complete());
    assert_eq!(
        line(&lrec).unwrap(),
        "FOS_PROC:exit arch=x86_64 attempt=a-1 pages=4 yields=0 status=0 personality=linux ok\n"
    );
    // fos-lsuqz: both lines say so, across the kill.
    assert_eq!(
        kill_line(&lrec).unwrap(),
        "FOS_PROC:kill arch=x86_64 attempt=a-1 pages=4 yields=1 personality=linux ok\n"
    );

    // fos-tak1: only a Linux program that runs forks or starts another.
    let none = LoadedRecord::default();
    for record in [&none, &lrec] {
        assert_eq!((record.forked(), record.replaced()), (None, None));
    }
    let mut native = LoadedRecord::default();
    native
        .apply(LoadedStep::Start(image), call(THREAD_YIELD_ID, 0))
        .unwrap();
    assert_eq!((native.forked(), native.replaced()), (None, None));
    let mut first = LoadedRecord::default();
    first
        .apply(LoadedStep::Start(linux_image), lsys(24, None, true))
        .unwrap();
    // The child counts for itself, and goes on from its parent's call.
    let mut child = first.forked().unwrap();
    assert_eq!((child.pages, child.yields, child.child), (4, 0, true));
    child
        .apply(LoadedStep::AfterLinuxSyscall(0), lsys(59, None, false))
        .unwrap();
    // Another program in its place is the same process: still the child, and
    // ready to start. What it was before cannot go on.
    let mut child = child.replaced().unwrap();
    assert!(child.startable() && child.child);
    assert_eq!(
        child.apply(LoadedStep::AfterLinuxSyscall(0), lsys(39, None, false)),
        Err("reason=loaded_order")
    );
    child
        .apply(LoadedStep::Start(linux_image), lsys(231, Some(3), false))
        .unwrap();
    // It ended, so it does neither any more, and it has no line of its own.
    assert_eq!((child.forked(), child.replaced()), (None, None));
    for step in [LoadedStep::Retire, LoadedStep::Kill] {
        assert_eq!(
            child.apply(step, LoadedStop::Retired),
            Err("reason=loaded_order")
        );
    }
    assert!(!child.complete());
    // The first program keeps its line, whatever it starts in its place.
    let mut first = first.replaced().unwrap();
    first
        .apply(LoadedStep::Start(linux_image), lsys(231, Some(0), false))
        .unwrap();
    first
        .apply(LoadedStep::Retire, LoadedStop::Retired)
        .unwrap();
    assert!(first.complete());
    assert_eq!(first.yields, 1);
}

/// `fos-jotdz`, `fos-1njuo`: a window takes only an image that lies in it with
/// its gateway, and says which bytes and which blocks are the program's.
#[test]
fn fos_1njuo_a_window_takes_what_lies_in_it_and_knows_the_used_blocks() {
    use fos_frame_api::trap::{
        BLOCK_PAGES, LOADED_BLOCKS, LOADED_SPANS, LOADED_WINDOW, LoadedImage, LoadedSpan,
        LoadedWindow, PageAccess,
    };
    const BLOCK: usize = LoadedWindow::BLOCK_BYTES;
    let window = LoadedWindow {
        base: 0x20_0000,
        gateway: 0x18_0000,
    };
    assert_eq!((LOADED_BLOCKS, BLOCK_PAGES, BLOCK), (8, 512, 0x20_0000));
    assert_eq!(window.range(), 0x20_0000..0x11F_F000);
    assert_eq!(LoadedWindow::BYTES, LOADED_WINDOW * 4096);
    assert_eq!(LOADED_WINDOW, LOADED_BLOCKS * BLOCK_PAGES - 1);
    assert_eq!(window.offset(0x20_0000, 0), Some(0));
    assert_eq!(window.offset(0x20_8001, 2), Some(0x8001));
    assert_eq!(window.offset(0x11F_EFFF, 1), Some(0xFF_EFFF));
    assert_eq!(window.offset(0x20_0000, 0xFF_F000), Some(0));
    for (va, len) in [
        (0x1F_FFFF, 1),
        (0x11F_EFFF, 2),
        (0x20_0000, 0xFF_F001),
        (0x20_0001, usize::MAX),
        (u64::MAX, 1),
    ] {
        assert_eq!(window.offset(va, len), None, "{va:#x} {len:#x}");
    }
    // Code in the first block, data across the third and fourth, and the
    // stack in the last.
    let mut spans = [None; LOADED_SPANS];
    spans[1] = Some(LoadedSpan {
        base: 0x20_1000,
        pages: 1,
        access: PageAccess::ReadExecute,
    });
    spans[4] = Some(LoadedSpan {
        base: 0x20_0000 + 3 * BLOCK as u64 - 0x1000,
        pages: 2,
        access: PageAccess::ReadWrite,
    });
    let image = LoadedImage {
        spans,
        stack: 0x11F_D000,
        stack_pages: 2,
        gateway: window.gateway,
        entry: 0x20_1000,
        sp: 0x11F_EFF0,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    assert_eq!(image.blocks(window), 0b1000_1101);
    let linux = LoadedImage {
        stack: 0x20_8000,
        sp: 0x20_8FF0,
        gateway: 0,
        personality: Personality::Linux,
        ..image
    };
    assert_eq!(linux.blocks(window), 0b1101);
    assert!(window.takes(&image) && window.takes(&linux));
    let outside = LoadedImage {
        stack: 0x120_0000,
        ..image
    };
    let gateway = LoadedImage {
        gateway: 0x18_1000,
        ..image
    };
    assert!(!window.takes(&outside) && !window.takes(&gateway));
}

/// `fos-mgrdz`: the PM timer tells the time across its wraps, whatever the
/// cycle counter's rate, however far apart the readings, and after a start in
/// which a host stopped the processor between the two counters.
#[test]
fn fos_mgrdz_wrapping_clock_keeps_time_across_wraps() {
    const PM_HZ: u64 = 3_579_545;
    const MS: u64 = 1_000_000;
    let caps = CpuTimerCaps {
        isa: Isa::X86_64,
        cpuid_tsc_deadline: false,
        invariant_tsc: false,
        cpuid_tsc_hz: None,
        hpet_hz: None,
        acpi_pm_hz: Some(PM_HZ),
        paravirt_hz: None,
        arm_cntfrq_hz: None,
        provenance: Provenance::Simulated,
    };
    // Both counters `ns` after power on. The timer is about to wrap.
    let at = |hz: u64, ns: u64| {
        let count = |hz: u64| u128::from(ns) * u128::from(hz) / 1_000_000_000;
        (
            7 + count(hz) as u64,
            (0xFF_FFF0 + count(PM_HZ)) as u32 & 0xFF_FFFF,
        )
    };
    // One reading every 10 us, the last of them `late` by the cycle counter.
    let start = |hz: u64, late: u64| {
        let mut ns = 0;
        let clock = WrappingClock::start(caps, 24, || {
            let (cycles, count) = at(hz, ns);
            ns += 10_000;
            (cycles + if ns > 10 * MS { late } else { 0 }, count)
        });
        (clock.unwrap(), ns)
    };
    // 24 MHz is what some emulators count, 5 GHz a fast processor.
    for hz in [24_000_000, 2_500_000_000, 5_000_000_000] {
        for late in [0, hz / 500] {
            let (mut clock, from) = start(hz, late);
            let mut now = from;
            // Two seconds are less than half a wrap. Later readings may be
            // further apart, since by then the rate is known better.
            for step in [0, 1, 1_000, 5 * MS, 2_000 * MS, 4_000 * MS, 60_000 * MS, 1] {
                now += step;
                let (cycles, count) = at(hz, now);
                let time = clock.sample(cycles + late, count).unwrap();
                assert!(time.ns.abs_diff(now) < 600, "{hz} {late} {step}: {time:?}");
                assert_eq!(time.source, ClockSource::X86CalibratedLapicAcpiPm);
            }
            // What goes back is refused, and the clock still tells the time.
            let (cycles, count) = at(hz, now);
            for (cycles, count) in [(cycles + late - 1, count), (cycles + late, count - 1_000)] {
                assert!(matches!(
                    clock.sample(cycles, count),
                    Err(TimeError::ClockRegressed { .. })
                ));
            }
            let (cycles, count) = at(hz, now + MS);
            let time = clock.sample(cycles + late, count).unwrap();
            assert!(time.ns.abs_diff(now + MS) < 600, "{time:?}");
        }
    }
    // No clock at all rather than one that stands still.
    let stuck = |step: u64, count: fn(u64) -> u32| {
        let mut cycles = 0;
        WrappingClock::start(caps, 32, || {
            cycles += 1;
            (cycles * step, count(cycles))
        })
        .err()
    };
    assert_eq!(stuck(1, |_| 5), Some(TimeError::InvalidCalibrationSample));
    assert_eq!(
        stuck(0, |n| n as u32),
        Some(TimeError::InvalidCalibrationSample)
    );
    let none = CpuTimerCaps {
        acpi_pm_hz: None,
        ..caps
    };
    assert_eq!(
        WrappingClock::start(none, 24, || (0, 0)).err(),
        Some(TimeError::NoTrustedClockSource)
    );
}

/// The counter belongs to the invocation, even when a child is current.
/// All numbers here are artificial, chosen to straddle the word boundaries.
#[test]
fn fos_pi7oj_linux_calls_count_user_entries_across_programs() {
    use fos_frame_api::trap::{LoadedCalls, LoadedRecord, LoadedStep, LoadedStop};
    let open = LoadedRecord {
        linux: true,
        pages: 3,
        ..LoadedRecord::default()
    };
    let line = |calls: &LoadedCalls, record: &LoadedRecord| {
        let mut out = String::new();
        calls
            .write_line(&mut out, record, "x86_64", "a-1")
            .map(|()| out)
    };
    let call = |nr, exit_status| LoadedStop::LinuxSyscall {
        root: 0x1000,
        instruction: 0x10_0010,
        nr,
        args: [u64::MAX; 6],
        exit_status,
        is_yield: nr == 1,
    };
    let mut record = open;
    let mut calls = LoadedCalls::default();
    let again = || LoadedStep::AfterLinuxSyscall(0);
    assert!(
        calls
            .finish(&mut record, LoadedStep::AfterYield, call(1, None))
            .is_err()
    );
    assert_eq!(calls, LoadedCalls::default());
    calls.finish(&mut record, again(), call(1, None)).unwrap();
    assert_ne!(calls, LoadedCalls::default());
    calls
        .finish(&mut record, LoadedStep::Kill, LoadedStop::Retired)
        .unwrap();
    assert_eq!(calls, LoadedCalls::default());

    let mut parent = LoadedRecord {
        killed: record.killed,
        ..open
    };
    let mut child = LoadedRecord {
        child: true,
        ..open
    };
    calls
        .finish(&mut parent, again(), LoadedStop::Tick)
        .unwrap();
    calls
        .finish(&mut parent, LoadedStep::AfterTick, call(0, None))
        .unwrap();
    for nr in [63, 64, 511, 512, u64::MAX] {
        calls.finish(&mut child, again(), call(nr, None)).unwrap();
    }
    calls
        .finish(&mut child, again(), call(64, Some(0)))
        .unwrap();
    assert!(line(&calls, &child).is_err());
    calls
        .finish(&mut parent, again(), call(128, Some(0)))
        .unwrap();
    assert!(line(&calls, &parent).is_err());
    calls
        .finish(&mut parent, LoadedStep::Retire, LoadedStop::Retired)
        .unwrap();
    assert!(line(&LoadedCalls::default(), &parent).is_err());
    assert_eq!(
        line(&calls, &parent).unwrap(),
        concat!(
            "FOS_GRAFT:calls arch=x86_64 attempt=a-1 total=8 outside=2 words=",
            "8000000000000001000000000000000100000000000000010000000000000000",
            "0000000000000000000000000000000000000000000000008000000000000000 ok\n"
        )
    );
    parent.linux = false;
    assert!(line(&calls, &parent).is_err());
}

/// `fos-3k4gv`: a tick stops a Linux program at no place of its choosing. It is
/// no refusal, the program goes on in either way, and neither line of the
/// record says how often, for that depends on the machine's speed.
#[test]
fn fos_3k4gv_loaded_record_takes_ticks_of_linux_programs_only() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LoadedContext, LoadedImage, LoadedRecord, LoadedSpan, LoadedStep, LoadedStop,
        PageAccess, Personality,
    };
    let mut spans = [None; LOADED_SPANS];
    spans[0] = Some(LoadedSpan {
        base: 0x10_0000,
        pages: 2,
        access: PageAccess::ReadExecute,
    });
    let linux = LoadedImage {
        spans,
        stack: 0x20_0000,
        stack_pages: 1,
        gateway: 0,
        entry: 0x10_0000,
        sp: 0x20_1000,
        personality: Personality::Linux,
        initial_handle: 0,
        service_handle: 0,
    };
    let native = LoadedImage {
        personality: Personality::Native,
        ..linux
    };
    let call = |exit_status| LoadedStop::LinuxSyscall {
        root: 0x1000,
        instruction: 0x10_0010,
        nr: 0,
        args: [0; 6],
        exit_status,
        is_yield: false,
    };
    let line = |record: &LoadedRecord| {
        let mut out = String::new();
        record.write_line(&mut out, "x86_64", "a-1").map(|()| out)
    };
    let run = |ticks: usize| {
        let mut record = LoadedRecord::default();
        let mut step = LoadedStep::Start(&linux);
        for _ in 0..ticks {
            record.apply(step, LoadedStop::Tick).unwrap();
            assert!(!record.refused);
            step = LoadedStep::AfterTick;
        }
        record.apply(step, call(None)).unwrap();
        let after = LoadedStep::AfterLinuxSyscall(0);
        record.apply(after, LoadedStop::Tick).unwrap();
        let at = LoadedStep::ResumeAt(&LoadedContext::ZERO);
        record.apply(at, LoadedStop::Tick).unwrap();
        record.apply(LoadedStep::AfterTick, call(Some(0))).unwrap();
        record
            .apply(LoadedStep::Retire, LoadedStop::Retired)
            .unwrap();
        assert!(record.complete());
        line(&record).unwrap()
    };
    assert_eq!(run(0), run(7));

    let order = Err("reason=loaded_order");
    let start = || LoadedStep::Start(&native);
    assert_eq!(
        LoadedRecord::default().apply(start(), LoadedStop::Tick),
        order
    );
    let mut record = LoadedRecord::default();
    let yielded = LoadedStop::Call {
        root: 0x1000,
        id: fos_frame_api::trap::THREAD_YIELD_ID,
        instruction: 0x10_0010,
        argument: 0,
        mask: 0,
        args: [0; 4],
    };
    record.apply(start(), yielded).unwrap();
    assert_eq!(
        record.apply(LoadedStep::AfterYield, LoadedStop::Tick),
        order
    );
    assert_eq!(record.apply(LoadedStep::AfterTick, yielded), order);
}

#[test]
fn fos_902ae_percpu_preempt_guard_ipi_and_watchdog_route_probing() {
    use core::sync::atomic::{AtomicU64, Ordering};
    use fos_frame_api::smp::{
        BroadcastOutcome, IpiBus, IpiKind, MAX_IPI_QUEUE, PerCpu, PreemptState, SmpError,
        WatchdogProbe, WatchdogRouteKind,
    };

    // 1. PerCpu<T> + PreemptGuard: migratable context refused, nested disable balanced,
    //    and each CPU accesses only its own slot.
    assert!(matches!(
        PerCpu::<AtomicU64, 4>::try_new(0, |_| AtomicU64::new(0)),
        Err(SmpError::EmptyTopology)
    ));
    assert!(matches!(
        PerCpu::<AtomicU64, 4>::try_new(5, |_| AtomicU64::new(0)),
        Err(SmpError::InvalidCpu { cpu: 5, limit: 4 })
    ));

    let percpu = PerCpu::<AtomicU64, 4>::try_new(4, |cpu| AtomicU64::new((cpu as u64 + 1) * 100))
        .expect("4-CPU percpu table");
    let cpu0 = PreemptState::new(0);
    let cpu2 = PreemptState::new(2);
    let oob_cpu = PreemptState::new(4);

    // Migratable context (preempt depth == 0) is refused fail-closed.
    assert_eq!(
        percpu.get_checked(&cpu0).err(),
        Some(SmpError::MigratableContext)
    );
    assert!(!cpu0.is_preempt_disabled());

    {
        let g0 = cpu0.disable().expect("disable preempt cpu0");
        assert_eq!(g0.depth(), 1);
        assert_eq!(percpu.get(&g0).unwrap().load(Ordering::Relaxed), 100);
        {
            let g0_nested = cpu0.disable().expect("nested disable");
            assert_eq!(g0_nested.depth(), 2);
            percpu
                .get(&g0_nested)
                .unwrap()
                .fetch_add(7, Ordering::Relaxed);
        }
        assert_eq!(g0.depth(), 1);
        assert_eq!(
            percpu.get_checked(&cpu0).unwrap().load(Ordering::Relaxed),
            107
        );
    }
    assert_eq!(cpu0.depth(), 0);
    assert_eq!(
        percpu.get_checked(&cpu0).err(),
        Some(SmpError::MigratableContext)
    );

    // OOB CPU is refused even with preemption disabled.
    let g_oob = oob_cpu.disable().expect("oob guard");
    assert_eq!(
        percpu.get(&g_oob).err(),
        Some(SmpError::InvalidCpu { cpu: 4, limit: 4 })
    );
    drop(g_oob);

    let g2 = cpu2.disable().expect("cpu2 guard");
    assert_eq!(percpu.get(&g2).unwrap().load(Ordering::Relaxed), 300);
    drop(g2);

    // 2. Typed IPI bus: offline refusal, maskable deferral & FIFO drain, broadcast skipping
    //    offline CPUs, queue overflow fail-closed, and WatchdogNmi refused on maskable lane.
    let mut bus = IpiBus::<8>::try_new(4).expect("4-CPU IPI bus");
    bus.set_online(1, true).unwrap();
    bus.set_online(2, true).unwrap();
    // CPU 3 stays offline (tolerated and recorded on broadcast, refused on unicast).
    assert_eq!(
        bus.send(0, 3, IpiKind::Reschedule),
        Err(SmpError::CpuOffline(3))
    );
    assert_eq!(
        bus.send(0, 1, IpiKind::WatchdogNmi { epoch: 1 }),
        Err(SmpError::WatchdogOnMaskableLane)
    );

    // Mask IRQs on CPU 1 -> IPIs stay pending until unmasked, then drain in FIFO order.
    bus.set_irq_masked(1, true).unwrap();
    bus.send(0, 1, IpiKind::Reschedule).unwrap();
    bus.send(0, 1, IpiKind::TlbShootdown { generation: 42 })
        .unwrap();
    let mut seen = Vec::new();
    assert_eq!(bus.drain_maskable(1, |e| seen.push(e.kind)).unwrap(), 0);
    assert_eq!(bus.pending_count(1).unwrap(), 2);

    bus.set_irq_masked(1, false).unwrap();
    assert_eq!(bus.drain_maskable(1, |e| seen.push(e.kind)).unwrap(), 2);
    assert_eq!(
        seen,
        vec![
            IpiKind::Reschedule,
            IpiKind::TlbShootdown { generation: 42 }
        ]
    );

    // Broadcast from CPU 0 reaches online CPUs 1 & 2 and skips offline CPU 3.
    assert_eq!(
        bus.broadcast_except(0, IpiKind::FunctionCall { tag: 99 })
            .unwrap(),
        BroadcastOutcome {
            delivered_to_queue: 2,
            skipped_offline: 1,
        }
    );
    assert_eq!(bus.pending_count(1).unwrap(), 1);
    assert_eq!(bus.pending_count(2).unwrap(), 1);
    assert_eq!(bus.pending_count(3).unwrap(), 0);

    // Fill CPU 2's queue to MAX_IPI_QUEUE and confirm fail-closed overflow
    // AND atomic broadcast refusal (CPU 1's queue must remain unchanged at 1).
    for tag in 0..(MAX_IPI_QUEUE - 1) {
        bus.send(0, 2, IpiKind::FunctionCall { tag: tag as u64 })
            .unwrap();
    }
    assert_eq!(
        bus.send(0, 2, IpiKind::Reschedule),
        Err(SmpError::IpiQueueFull(2))
    );
    assert_eq!(
        bus.broadcast_except(0, IpiKind::TlbShootdown { generation: 77 }),
        Err(SmpError::IpiQueueFull(2))
    );
    assert_eq!(bus.pending_count(1).unwrap(), 1);
    assert_eq!(bus.pending_count(2).unwrap(), MAX_IPI_QUEUE);

    // 3. Probed watchdog delivery routes (plan §§6.2, 7.9):
    //    - Absent route fails closed.
    bus.set_irq_masked(1, true).unwrap();
    assert_eq!(
        bus.send_watchdog(0, 1, 1),
        Err(SmpError::WatchdogNotNonMaskable)
    );

    //    - Ordinary Arm maskable SGI alone earns NO non-maskable guarantee!
    let maskable_arm = WatchdogProbe::arm_gic(3, false, false, false, 15).unwrap();
    assert_eq!(
        maskable_arm.kind(),
        WatchdogRouteKind::MaskableSgiOnly { intid: 15 }
    );
    assert!(!maskable_arm.is_non_maskable());
    assert_eq!(
        maskable_arm.require_non_maskable(),
        Err(SmpError::WatchdogNotNonMaskable)
    );
    bus.install_watchdog_route(maskable_arm);
    assert_eq!(
        bus.send_watchdog(0, 1, 2),
        Err(SmpError::WatchdogNotNonMaskable)
    );
    assert_eq!(bus.watchdog_deliveries(1).unwrap(), (0, None));

    //    - Arm GICv3.3 FEAT_NMI SGI delivers independently of ordinary IRQ masking.
    let arm_nmi = WatchdogProbe::arm_gic(3, true, true, false, 14).unwrap();
    assert_eq!(
        arm_nmi.kind(),
        WatchdogRouteKind::ArmGicv3NmiSgi { intid: 14 }
    );
    assert!(arm_nmi.is_non_maskable());
    bus.install_watchdog_route(arm_nmi);
    let env = bus
        .send_watchdog(0, 1, 7)
        .expect("FEAT_NMI watchdog delivers while IRQ masked");
    assert_eq!(env.kind, IpiKind::WatchdogNmi { epoch: 7 });
    assert_eq!(bus.watchdog_deliveries(1).unwrap(), (1, Some(7)));

    //    - x86_64 x2APIC NMI delivers while IRQ masked; inactive x2APIC refused.
    assert_eq!(
        WatchdogProbe::x86_nmi(false, true),
        Err(SmpError::WatchdogUnsupported)
    );
    let x86_nmi = WatchdogProbe::x86_nmi(true, true).unwrap();
    assert_eq!(x86_nmi.kind(), WatchdogRouteKind::X86Nmi);
    assert!(x86_nmi.is_non_maskable());
    bus.install_watchdog_route(x86_nmi);
    let env2 = bus
        .send_watchdog(0, 1, 8)
        .expect("x86 NMI delivers while IRQ masked");
    assert_eq!(env2.kind, IpiKind::WatchdogNmi { epoch: 8 });
    assert_eq!(bus.watchdog_deliveries(1).unwrap(), (2, Some(8)));
    assert_eq!(bus.send_watchdog(0, 3, 9), Err(SmpError::CpuOffline(3)));
}

#[test]
fn fos_i1e28_cross_cpu_clock_pair_accounting_missing_pair_single_cpu_and_wrap() {
    use fos_frame_api::time::{CrossCpuClockAudit, TimeError};

    // 1. Single CPU online: 0 ordered pairs expected, passes once fixed sample floor met.
    let single = CrossCpuClockAudit::new(1, 4, u64::MAX);
    for t in 100..104u64 {
        assert_eq!(single.record_locked(0, t), Ok(true));
    }
    assert_eq!(single.record_locked(1, 105), Err(TimeError::InvalidCpu));
    let s1 = single.summary(1, 4, 0, 0);
    assert!(s1.passed(), "single-CPU audit must pass: {s1:?}");
    assert_eq!(s1.pairs_expected, 0);
    assert_eq!(s1.pairs_observed, 0);
    assert_eq!(s1.per_cpu_min, 4);

    // 2. Missing pair on 3 CPUs is a coverage gap (NOT a pass), then next_missing_partner closes it.
    let missing = CrossCpuClockAudit::new(3, 2, u64::MAX);
    // Sequence covers (0,1),(1,0),(0,2),(2,0),(2,1) — deliberately omits (1,2)!
    let seq = [
        (0, 10),
        (1, 20),
        (0, 30),
        (2, 40),
        (0, 50),
        (2, 60),
        (1, 70),
    ];
    for (cpu, raw) in seq {
        assert_eq!(missing.record_locked(cpu, raw), Ok(true));
    }
    let sm = missing.summary(3, 7, 1, 2);
    assert!(!sm.passed(), "missing pair (1,2) must fail");
    assert_eq!(sm.pairs_expected, 6);
    assert_eq!(sm.pairs_observed, 5);
    assert_eq!(sm.first_missing_pair, Some((1, 2)));
    assert_eq!(missing.next_missing_partner(), Some(2));
    assert_eq!(missing.record_locked(2, 80), Ok(true));
    let sm_done = missing.summary(3, 8, 1, 2);
    assert!(sm_done.passed(), "closing (1,2) must pass: {sm_done:?}");
    assert_eq!(sm_done.pairs_observed, 6);
    assert_eq!(sm_done.min_pair_count, 1);

    // 3. Counter wrap across both 24-bit and 64-bit counter masks without false backward step.
    let wrap24 = CrossCpuClockAudit::new(2, 2, (1u64 << 24) - 1);
    assert_eq!(wrap24.record_locked(0, 0xFF_FFF0), Ok(true));
    assert_eq!(wrap24.record_locked(1, 0x00_0020), Ok(true));
    assert_eq!(wrap24.record_locked(0, 0x00_0040), Ok(true));
    assert_eq!(wrap24.record_locked(1, 0x00_0050), Ok(true));
    let sw24 = wrap24.summary(2, 4, 0, 0);
    assert!(sw24.passed(), "24-bit wrap must pass: {sw24:?}");
    assert_eq!(sw24.wraps, 1);
    assert_eq!(sw24.backward_steps, 0);

    // Backward step right after wrap MUST be caught and preserve the monotonic watermark.
    assert_eq!(wrap24.record_locked(0, 0x00_0030), Ok(false));
    let sw24_bad = wrap24.summary(2, 5, 0, 0);
    assert!(!sw24_bad.passed());
    assert_eq!(sw24_bad.backward_steps, 1);
    assert_eq!(sw24_bad.first_backward_pair, Some((1, 0)));

    // 64-bit wrap: u64::MAX - 10 -> 20 is forward wrap (+31 ticks), then 10 is backward (-10 ticks).
    let wrap64 = CrossCpuClockAudit::new(2, 2, u64::MAX);
    assert_eq!(wrap64.record_locked(0, u64::MAX - 10), Ok(true));
    assert_eq!(wrap64.record_locked(1, 20), Ok(true));
    assert_eq!(wrap64.record_locked(0, 25), Ok(true));
    assert_eq!(wrap64.record_locked(1, 25), Ok(true)); // equal reading is non-decreasing
    let sw64 = wrap64.summary(2, 4, 0, 0);
    assert!(sw64.passed(), "64-bit wrap must pass: {sw64:?}");
    assert_eq!(sw64.wraps, 1);

    // 4. Negative control: unlocked read fails closed even when samples and pairs pass.
    wrap64.record_unlocked_violation();
    let sw_unlocked = wrap64.summary(2, 4, 0, 0);
    assert!(!sw_unlocked.passed());
    assert_eq!(sw_unlocked.unlocked_reads, 1);
}

/// The loop of the cross-CPU clock probe over a lock that serves in turn. Each
/// processor looks at the hint at its own pace, which `seed` sets. With
/// `recheck` it asks once more when it holds the lock.
fn clock_probe(
    cpus: usize,
    mut seed: u64,
    recheck: bool,
) -> fos_frame_api::time::CrossCpuClockSummary {
    use std::collections::VecDeque;
    const FLOOR: u32 = 64;
    const ROUNDS: u32 = 2048;
    let audit = fos_frame_api::time::CrossCpuClockAudit::new(cpus, FLOOR, u64::MAX);
    let mut below = |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % n
    };
    let pace: Vec<u64> = (0..cpus)
        .map(|_| [1, 1, 2, 3, 8][below(5) as usize])
        .collect();
    let mut looks_at: Vec<u64> = (0..cpus).map(|_| below(40)).collect();
    let mut waiting = VecDeque::new();
    let (mut hint, mut now, mut idle) = (None, 0u64, 0);
    while idle < 100 {
        now += 1;
        for (cpu, looks) in looks_at.iter().enumerate() {
            let taken = audit.cpu_samples(cpu);
            let asks = now >= *looks
                && taken < ROUNDS
                && (taken < FLOOR || hint == Some(cpu))
                && !waiting.contains(&cpu);
            if asks {
                waiting.push_back(cpu);
            }
        }
        let Some(cpu) = waiting.pop_front() else {
            idle += 1;
            continue;
        };
        idle = 0;
        looks_at[cpu] = now + pace[cpu];
        if recheck && !audit.wants(cpu) {
            continue;
        }
        assert_eq!(audit.record_locked(cpu, now), Ok(true));
        if audit.is_complete() {
            break;
        }
        hint = audit.next_missing_partner();
    }
    audit.summary(cpus, 0, 0, 0)
}

#[test]
fn fos_i1e28_the_clock_probe_sees_every_pair_whatever_the_pace() {
    let mut unfinished = 0;
    for cpus in 1..=fos_frame_api::time::MAX_CROSS_CPU_CLOCK_CPUS {
        for seed in 0..60 {
            let run = clock_probe(cpus, seed, true);
            assert!(run.passed(), "{cpus} processors, seed {seed}: {run:?}");
            // Past the floor, one sample closes a pair, or leads to one that
            // does unless a processor below the floor comes first.
            let most = 2 * (64 * cpus + run.pairs_expected) as u64;
            assert!(
                run.total_samples <= most,
                "{cpus} processors, seed {seed}: {run:?}"
            );
            // As the probe was: named by the hint, a processor samples however
            // long ago that was.
            unfinished += usize::from(!clock_probe(cpus, seed, false).passed());
        }
    }
    assert!(unfinished > 0, "the model does not show the defect");
}

/// `fos-10ij`: one wrong value is enough for the check to refuse a return, and
/// the boot probe tries every flag that has only one right value.
#[test]
fn fos_10ij_one_wrong_value_is_enough_to_refuse_a_return() {
    let width = AddrWidth::Bits48;
    let x86: Vec<_> = (0..).map_while(X86UserContext::spoiled).collect();
    let good = X86UserContext { cs: 0x23, ..x86[7] };
    assert_eq!(good.validate(width), Ok(UserReturnPlan::Sysret));
    for (n, bad) in x86.iter().enumerate() {
        assert!(bad.validate(width).is_err(), "{n}: {bad:x?}");
        assert!(!x86[..n].contains(bad), "{n} is there twice");
    }
    let tried = x86
        .iter()
        .fold(0, |all, bad| all | bad.rflags ^ good.rflags);
    for bit in 0..64 {
        let rflags = good.rflags ^ 1 << bit;
        let refused = X86UserContext { rflags, ..good }.validate(width).is_err();
        assert_eq!(refused, tried >> bit & 1 == 1, "RFLAGS bit {bit}");
    }

    let arm: Vec<_> = (0..).map_while(Arm64UserContext::spoiled).collect();
    let good = Arm64UserContext {
        elr_el1: 0x40_0000,
        ..arm[0]
    };
    assert_eq!(good.validate(width), Ok(UserReturnPlan::Eret));
    for (n, bad) in arm.iter().enumerate() {
        assert!(bad.validate(width).is_err(), "{n}: {bad:x?}");
        assert!(!arm[..n].contains(bad), "{n} is there twice");
    }
    let tried = arm.iter().fold(0, |all, bad| all | bad.spsr_el1);
    for bit in 0..64 {
        let refused = Arm64UserContext {
            spsr_el1: 1 << bit,
            ..good
        }
        .validate(width)
        .is_err();
        assert_eq!(refused, tried >> bit & 1 == 1, "SPSR_EL1 bit {bit}");
    }
}

/// `fos-10ij`: the boot line names the first miss, and a run that tried
/// nothing is no pass.
#[test]
fn fos_10ij_return_line_names_the_first_miss() {
    let line = |contexts: &[bool], returns: &[bool]| {
        ReturnReport::new(contexts.iter().copied(), returns.iter().copied()).to_string()
    };
    for (contexts, returns, want) in [
        (
            &[true; 3][..],
            &[true; 2][..],
            "checked=3 refused=3 tried=2 caught=2 first=none ok",
        ),
        (
            &[true, false, false],
            &[false],
            "checked=3 refused=1 tried=1 caught=0 first=context:1 fail",
        ),
        (
            &[true],
            &[true, true, false],
            "checked=1 refused=1 tried=3 caught=2 first=return:2 fail",
        ),
        (
            &[],
            &[true],
            "checked=0 refused=0 tried=1 caught=1 first=none fail",
        ),
        (
            &[true],
            &[],
            "checked=1 refused=1 tried=0 caught=0 first=none fail",
        ),
    ] {
        assert_eq!(line(contexts, returns), want);
    }
}

/// `fos-91zi`: a native call is one only at the first byte of its own stub.
/// The line names the first place where a router gets that wrong.
#[test]
fn fos_91zi_a_native_call_counts_only_at_its_own_stub() {
    use fos_frame_api::trap::{LoadedImage, LoadedStop, THREAD_YIELD_ID};
    const SITE: u64 = 0x7F80_0000_0F13;
    let refused = LoadedStop::Refused {
        pc: SITE + 2,
        syndrome: 1 << 40,
    };
    let image = LoadedImage::stray(SITE & !0xFFF, SITE);
    assert!(image.exec_contains(SITE));
    assert_eq!(image.call_at(SITE), None);
    // Where the gateway has the site, and what the router takes a call for.
    type Router = fn(&LoadedImage, u64) -> Option<(u16, u64)>;
    let routers: [(Router, &str); 8] = [
        (
            |image, _| image.call_at(SITE).map(|id| (id, SITE)),
            "strays=4086 refused=4086 stubs=12 called=12 first=none ok",
        ),
        (
            |_, _| None,
            "strays=4086 refused=4086 stubs=12 called=0 first=stub:0 fail",
        ),
        // Anywhere in a stub.
        (
            |image, at| Some((image.call_at(SITE - at % 16)?, SITE)),
            "strays=4086 refused=3906 stubs=12 called=12 first=stray:0 fail",
        ),
        // Slots without a call too.
        (
            |_, at| (at % 16 == 0 && at <= 256).then_some((at as u16 / 16, SITE)),
            "strays=4086 refused=4081 stubs=12 called=12 first=stray:105 fail",
        ),
        // One byte past the gateway, and one before it.
        (
            |image, at| Some((image.call_at(SITE).or((at == 4096).then_some(1))?, SITE)),
            "strays=4086 refused=4085 stubs=12 called=12 first=stray:4084 fail",
        ),
        (
            |image, at| Some((image.call_at(SITE).or((at == u64::MAX).then_some(1))?, SITE)),
            "strays=4086 refused=4085 stubs=12 called=12 first=stray:4085 fail",
        ),
        // Every call as the same one, and every call one byte further on.
        (
            |image, _| image.call_at(SITE).map(|_| (THREAD_YIELD_ID, SITE)),
            "strays=4086 refused=4086 stubs=12 called=1 first=stub:0 fail",
        ),
        (
            |image, _| image.call_at(SITE).map(|id| (id, SITE + 1)),
            "strays=4086 refused=4086 stubs=12 called=0 first=stub:0 fail",
        ),
    ];
    for (router, want) in routers {
        let stop = |image: &LoadedImage| match router(image, SITE.wrapping_sub(image.gateway)) {
            Some((id, instruction)) => LoadedStop::Call {
                root: 0,
                id,
                instruction,
                argument: 0,
                mask: 0,
                args: [0; 4],
            },
            None => refused,
        };
        assert_eq!(image.judge_calls(SITE, refused, stop).to_string(), want);
    }
}

/// `fos-gmu0o.3.7`: `exit(2)` tells the parent the low byte of its argument.
/// The registers can hold any number, and only the two calls that end a
/// program on that architecture have an exit code.
#[test]
fn fos_gmu0o_3_7_a_linux_exit_code_is_the_low_byte_of_its_argument() {
    use fos_frame_api::trap::linux_exit_status;
    for (isa, endings, of_the_other) in [
        (Isa::X86_64, [60, 231], [93, 94]),
        (Isa::Aarch64, [93, 94], [60, 231]),
    ] {
        sibling_slots(isa, endings);
        for nr in endings {
            for (argument, code) in [
                (0, 0),
                (7, 7),
                (255, 255),
                (256, 0),
                (257, 1),
                (0xFFFF_FF00, 0),
                (u64::MAX, 255),
            ] {
                assert_eq!(
                    linux_exit_status(isa, nr, argument),
                    Some(code),
                    "{argument}"
                );
            }
        }
        for nr in of_the_other {
            assert_eq!(linux_exit_status(isa, nr, 0), None);
        }
    }
}

/// The CPUs both plan each slot change on copies. A task can only wake in
/// its address space, even if its owner moved out of the live window. The
/// process record survives an individual exit and keeps its prior yields.
fn sibling_slots(isa: Isa, [exit, exit_group]: [u64; 2]) {
    use fos_frame_api::trap::{LOADED_SPARES, LoadedRecord, LoadedStep, LoadedStop, LoadedThreads};
    const LAST: usize = LOADED_SPARES - 1;
    let start = || LoadedStep::Thread {
        slot: LAST,
        stack: 0x20_1000,
        tls: None,
    };
    let exchange = |ending| LoadedStep::SwitchThread { slot: LAST, ending };
    let call = |nr, exit_status| {
        Some(LoadedStop::LinuxSyscall {
            root: 0x1000,
            instruction: 0x10_0010,
            nr,
            args: [7; 6],
            exit_status,
            is_yield: false,
        })
    };
    let tick = Some(LoadedStop::Tick);
    let open = LoadedRecord {
        pages: 3,
        yields: 19,
        linux: true,
        ..LoadedRecord::default()
    };
    let mut group = LoadedThreads::default();
    let mut record = open;
    let order = Err("reason=loaded_order");
    assert_eq!(group.change(isa, &mut record, tick, &start()), order);
    assert_eq!(
        group.change(isa, &mut record, tick, &exchange(false)),
        order
    );
    let stopped = call(0, None);
    assert_eq!(group.change(isa, &mut record, stopped, &start()), Ok(0));
    let saved = group;
    for bad in [
        start(),
        LoadedStep::Swap { slot: LAST },
        LoadedStep::Swap {
            slot: LOADED_SPARES,
        },
        LoadedStep::Fork {
            slot: LAST,
            stack: 0,
            lends: true,
        },
        LoadedStep::Replace { slot: LAST },
        LoadedStep::Discard { slot: LAST },
        exchange(true),
    ] {
        assert_eq!(group.change(isa, &mut record, stopped, &bad), order);
        assert_eq!((group, record), (saved, open));
    }
    assert_eq!(
        group.change(isa, &mut record, tick, &exchange(false)),
        Ok(0)
    );
    let swap = LoadedStep::Swap { slot: 4 };
    assert_eq!(group.change(isa, &mut record, tick, &swap), Ok(0));
    let mut other = open.forked().unwrap();
    assert_eq!(group.change(isa, &mut other, tick, &exchange(false)), order);
    assert_eq!(group.change(isa, &mut other, stopped, &start()), order);
    assert_eq!(
        group.change(isa, &mut other, tick, &LoadedStep::EndThreads),
        Ok(0)
    );
    for end in [
        LoadedStep::Replace { slot: 4 },
        LoadedStep::Discard { slot: 4 },
    ] {
        let mut closing = group;
        assert_eq!(closing.change(isa, &mut other, None, &end), Ok(1 << LAST));
        assert_eq!(closing, LoadedThreads::default());
    }
    assert_eq!(group.change(isa, &mut other, tick, &swap), Ok(0));
    assert_eq!(group, saved);
    record.status = Some(7);
    for bad in [call(exit_group, Some(7)), call(exit, Some(0)), tick, None] {
        assert_eq!(group.change(isa, &mut record, bad, &exchange(true)), order);
        assert_eq!((group, record.status), (saved, Some(7)));
    }
    assert_eq!(
        group.change(isa, &mut record, call(exit, Some(7)), &exchange(false)),
        order
    );
    assert_eq!(
        group.change(isa, &mut record, call(exit, Some(7)), &exchange(true)),
        Ok(0)
    );
    assert_eq!((group, record), (LoadedThreads::default(), open));
    assert_eq!(
        group.change(isa, &mut record, tick, &exchange(false)),
        order
    );
}
