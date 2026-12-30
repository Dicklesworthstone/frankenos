//! FRM.04 G1 (`fos-gmu0o.8`): drive the real `fos-frame-mm::BootFrames`
//! allocator and `fos-frame-sync::IrqSpinLock` under `fos-lab` multi-CPU
//! schedules, complete symmetry-reduced 4-frame/2-CPU exploration, and all four
//! seeded allocator fault controls. `fos-gmu0o.20` adds the processors' caches.
#![forbid(unsafe_code)]

use fos_frame_mm::{
    AllocFault, BootFrames, FrameError, FrameId, FrameLock, FreeOutcome, PAGE, PAGE_CACHES,
};
use fos_frame_sync::{AtomicIrqMask, NoopYield, UnmaskedFaultIrq};
use fos_fuzz::frm04::{
    CacheCampaign, CrowdedHost, DEFAULT_EXHAUSTIVE_DEPTH, DEFAULT_OPS_PER_SEED, DEFAULT_SEEDS,
    HeapCampaign, HeapMemory, HeapSlip, NO_CACHE, Rival, WARM_CALLS, run_cache_campaign,
    run_crowded_host_campaign, run_double_release, run_exhaustive_small_case, run_heap_campaign,
    run_heap_pairs, run_lab_multicpu_campaign, run_seeded_fault_controls, run_with_warm_caches,
};

#[test]
fn fos_gmu0o_8_exhaustive_small_case_4_frames_2_cpus_symmetry_reduced() {
    let report = run_exhaustive_small_case(DEFAULT_EXHAUSTIVE_DEPTH);
    assert!(report.passed(), "exhaustive small case failed: {report:?}");
    // C(4 + 6 - 1, 4) = C(9, 4) = 126 distinct canonical states under frame S_4 symmetry.
    assert_eq!(report.distinct_states, 126);
    assert!(report.complete_closure);
    assert_eq!(report.drained_states_verified, 126);
    assert_eq!(report.leaks, 0);
    assert_eq!(report.double_frees, 0);
    assert_eq!(report.shared_frames, 0);
    assert_eq!(report.quarantine_reuses, 0);
    assert!(report.transitions_checked >= 1000);
    assert!(report.lock_acquires > 0);
}

#[test]
fn fos_gmu0o_8_lab_multicpu_seeded_campaign_with_ram_above_512m() {
    let report_2 = run_lab_multicpu_campaign(DEFAULT_SEEDS, DEFAULT_OPS_PER_SEED, 2);
    assert!(report_2.passed(), "2-CPU lab campaign failed: {report_2:?}");
    assert!(report_2.total_ops >= 8192);
    assert!(report_2.high_ram_ops > 0);
    assert!(report_2.overflow_extent_ops > 0);
    assert!(report_2.double_frees_refused > 0);
    assert_eq!(report_2.shared_frames, 0);
    assert_eq!(report_2.quarantine_reuses, 0);
    assert_eq!(report_2.leaks, 0);
    assert!(report_2.lock_stats.acquires > 0);
    assert!(report_2.lock_stats.contended > 0);
    assert_eq!(report_2.lock_stats.irq_violations, 0);

    let report_4 = run_lab_multicpu_campaign(16, DEFAULT_OPS_PER_SEED, 4);
    assert!(report_4.passed(), "4-CPU lab campaign failed: {report_4:?}");
    assert!(report_4.high_ram_ops > 0);
    assert_eq!(report_4.leaks, 0);
}

#[test]
fn fos_gmu0o_8_all_four_seeded_allocator_faults_are_caught() {
    let report = run_seeded_fault_controls();
    assert!(
        report.passed(),
        "seeded fault controls missed a defect: {report:?}"
    );
    let names: Vec<&str> = report.controls.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        vec![
            "frame_returned_twice",
            "missing_lock",
            "quarantined_frame_reused",
            "interrupt_while_lock_held",
        ]
    );
    for ctrl in &report.controls {
        assert!(
            ctrl.caught,
            "control {} missed: {}",
            ctrl.name, ctrl.diagnostic
        );
    }
}

/// The next in line stands still, because the host runs something else. The
/// others get the lock all the same, and nobody passes them at will.
#[test]
fn fos_ay93u_nobody_waits_long_for_a_free_lock_on_a_crowded_host() {
    let crowded = CrowdedHost {
        cpus: 4,
        rounds: 12,
        lock_turns: 4,
        allowed_turns: 4,
        nap_ticks: 256,
        nap_one_in: 64,
    };
    let report = run_crowded_host_campaign(64, crowded);
    println!("crowded: {report:?}");
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.acquisitions, 64 * 4 * 12);
    assert!(report.naps > 0 && report.passings > 0, "{report:?}");

    // With every processor running, the order of arrival holds.
    let calm = CrowdedHost {
        lock_turns: 64,
        allowed_turns: 64,
        nap_ticks: 0,
        ..crowded
    };
    let report = run_crowded_host_campaign(64, calm);
    println!("calm: {report:?}");
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.passings, 0, "{report:?}");

    // Defects: the strict queue of before, and one that everybody may jump.
    for (lock_turns, what) in [(u32::MAX, "for a free lock"), (0, "nobody had waited")] {
        let planted = CrowdedHost {
            lock_turns,
            ..crowded
        };
        let report = run_crowded_host_campaign(64, planted);
        println!("lock_turns={lock_turns}: {report:?}");
        let found = report.first_divergence.unwrap_or_default();
        assert!(found.contains(what), "{lock_turns}: `{found}`");
    }
}

/// Each caller is on a processor of its own.
static OWN_CACHES: [usize; 4] = [0, 1, 2, 3];

/// The heap grows and shrinks while several processors use it. Nobody gets memory that somebody
/// else has, no page is lost, and with enough of them nobody is refused.
#[test]
fn fos_7pojb_the_heap_takes_and_returns_blocks_while_others_use_it() {
    let mut reports = Vec::new();
    for cpus in 2..=4 {
        for memory in [HeapMemory::Plenty, HeapMemory::Holes] {
            let how = HeapCampaign {
                homes: &OWN_CACHES[..cpus],
                memory,
                slip: HeapSlip::None,
            };
            let report = run_heap_campaign(0..48, how);
            println!("{how:?}: {report:?}");
            reports.push((how, report));
        }
    }
    for (how, report) in reports {
        let plenty = how.memory == HeapMemory::Plenty;
        assert_eq!(report.first_divergence, None);
        assert_eq!(report.seeds, 48);
        assert_eq!(report.refusals == 0, plenty, "{how:?}");
        // The pool had pages at some of the refusals, but too few in a row.
        assert_eq!(report.scattered == 0, plenty, "{how:?}");
        // Whatever the number of processors, the heap grew in vain at times, and somebody waited for
        // each lock. With plenty of memory a processor has up to two runs that never share a block,
        // so more blocks than processors are needed as soon as most of them have both.
        assert!(report.taken > 0 && report.unused > 0, "{how:?}");
        assert!(report.contended.iter().all(|&waits| waits > 0), "{how:?}");
        if plenty {
            assert!(report.most_blocks > how.homes.len(), "{how:?}");
        }
    }
}

/// Each mistake is found with a seed that passes without it.
#[test]
fn fos_7pojb_mistakes_around_the_heap_are_noticed() {
    for (slip, what) in [
        (HeapSlip::InUse, ["zeroes"].as_slice()),
        (HeapSlip::Dirty, &["comes back to the pool"]),
        // The pool gets the block back that it has, or somebody else gets it as well.
        (
            HeapSlip::Twice,
            &["DoubleFree", "leaves the pool", "single"],
        ),
        (HeapSlip::Lost, &["is missing"]),
    ] {
        let found: Vec<String> = (0..24)
            .filter_map(|seed| {
                let how = HeapCampaign {
                    homes: &OWN_CACHES[..3],
                    memory: HeapMemory::Plenty,
                    slip,
                };
                let right = HeapCampaign {
                    slip: HeapSlip::None,
                    ..how
                };
                let sound = run_heap_campaign(seed..seed + 1, right).first_divergence;
                assert_eq!(sound, None);
                run_heap_campaign(seed..seed + 1, how).first_divergence
            })
            .collect();
        println!("{slip:?}: {} of 24, first {:?}", found.len(), found.first());
        assert!(!found.is_empty(), "{slip:?}");
        let expected = |found: &String| what.iter().any(|what| found.contains(what));
        assert!(found.iter().all(expected), "{found:?}");
    }
}

/// The seeds with which the callers want small objects in little memory.
const OBJECT_SEEDS: core::ops::Range<u64> = 0..32;

/// What the model says of a refusal although the heap had enough.
const WAS_FREE: &str = "were free all the time";

/// Small objects of every class go through the caches and between the processors, and there is
/// never enough memory for all. Nobody gets what somebody else has, nothing is lost, and nothing is
/// refused that was free all the time, wherever it lay. A call that the own cache can serve takes no
/// other lock. Any other call takes the heap's once, unless it needs a block or is about to be
/// refused.
#[test]
fn fos_gmu0o_20_lab_the_heaps_caches_keep_every_object() {
    // Two of them can be threads of one processor, and one can be on a processor without a cache.
    let places: [&[usize]; 5] = [
        &OWN_CACHES[..2],
        &[0, 0],
        &OWN_CACHES[..3],
        &[0, 0, 1],
        &[0, 1, 2, NO_CACHE],
    ];
    let mut reports = Vec::new();
    for homes in places {
        let how = HeapCampaign {
            homes,
            memory: HeapMemory::OneBlock,
            slip: HeapSlip::None,
        };
        let report = run_heap_campaign(OBJECT_SEEDS, how);
        println!("{homes:?}: {report:?}");
        reports.push((homes, report));
    }
    for (homes, report) in reports {
        assert_eq!(report.first_divergence, None);
        assert_eq!(report.seeds, OBJECT_SEEDS.end);
        // The model could judge refusals of both kinds.
        assert!(
            report.judged.iter().all(|&judged| judged > 0),
            "{homes:?}: {report:?}"
        );
        // Each class was served by the caches alone, also with what another caller had got.
        assert!(
            report.alone.iter().all(|&calls| calls > 0) && report.foreign > 0,
            "{homes:?}: {report:?}"
        );
        // Objects went each way between the heap and the caches.
        assert!(
            report.moves.iter().all(|&moves| moves > 0),
            "{homes:?}: {report:?}"
        );
        // Only a thread of the same processor can fill a cache while its caller looks elsewhere.
        assert_eq!(
            report.second_looks > 0,
            homes[0] == homes[1],
            "{homes:?}: {report:?}"
        );
        assert!(report.contended[0] > 0, "{homes:?}: {report:?}");
        assert_eq!(report.taken, 0, "{homes:?}: {report:?}");
    }
}

/// A caller stops once, before each of its steps in turn, and another one goes on until it has ended
/// or waits for a lock. A release looks for its block without a lock. It finds the right one also if
/// a block with the same address leaves the heap just then and another takes its place. And pages
/// that only an object in a cache was in the way of are not refused, whoever comes in between.
#[test]
fn fos_gmu0o_20_lab_two_calls_of_the_heap_meet_in_every_gap() {
    let places: [&[usize]; 2] = [&OWN_CACHES[..2], &[0, 0]];
    for (memory, pairs) in [(HeapMemory::OneAddress, 36), (HeapMemory::OneRow, 4)] {
        for homes in places {
            let slip = HeapSlip::None;
            let (report, found) = run_heap_pairs(HeapCampaign {
                homes,
                memory,
                slip,
            });
            println!("{memory:?} {homes:?}: {report:?}");
            assert_eq!(found, Vec::<String>::new());
            // The last run of each pair is the one in which the first caller ends before it stops.
            assert_eq!(report.seeds, report.stopped as u64 + pairs);
            assert!(report.stopped as u64 > 4 * pairs, "{report:?}");
            // Only the first setting has a block for this, and there it happened.
            let can_swap = memory == HeapMemory::OneAddress;
            assert_eq!(report.swapped > 0, can_swap, "{report:?}");
        }
    }

    // A caller that lets the caches open too early is refused a page that only they have.
    for homes in places {
        let (_, found) = run_heap_pairs(HeapCampaign {
            homes,
            memory: HeapMemory::OneRow,
            slip: HeapSlip::OpensEarly,
        });
        println!("OpensEarly {homes:?}: {found:?}");
        assert!(!found.is_empty());
        assert!(found.iter().all(|found| found.contains(WAS_FREE)));
    }
}

/// Each mistake is found with some of the seeds that pass without it in the test of the caches.
#[test]
fn fos_gmu0o_20_lab_mistakes_in_the_heaps_caches_are_noticed() {
    let own = &OWN_CACHES[..3];
    let cases: [(HeapSlip, &'static [usize], &[&str]); 5] = [
        // Its new owner gives it back as what it never was, or the heap finds it in the wrong stack.
        (
            HeapSlip::OtherClass,
            own,
            &["the books are wrong", "heap_leak"],
        ),
        // Two callers have it, or it comes back twice.
        (
            HeapSlip::TwoPlaces,
            own,
            &["alone false", "the books are wrong", "heap_leak"],
        ),
        (HeapSlip::LosesOne, own, &[WAS_FREE, "heap_leak"]),
        (HeapSlip::OwnOnly, own, &[WAS_FREE, "heap_leak"]),
        (HeapSlip::Unlocked, &[0, 0, 1], &[WAS_FREE, "heap_leak"]),
    ];
    let mut missed = Vec::new();
    for (slip, homes, what) in cases {
        let how = HeapCampaign {
            homes,
            memory: HeapMemory::OneBlock,
            slip,
        };
        let found: Vec<String> = OBJECT_SEEDS
            .filter_map(|seed| run_heap_campaign(seed..seed + 1, how).first_divergence)
            .collect();
        println!(
            "{slip:?}: {} of {}, first {:?}",
            found.len(),
            OBJECT_SEEDS.end,
            found.first()
        );
        let expected = |found: &String| what.iter().any(|what| found.contains(what));
        if found.is_empty() || !found.iter().all(expected) {
            missed.push((slip, found));
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
}

/// Whoever changes the volume gets every page that it asks for, whatever the others have taken. Its
/// pages come from the kept block, nobody else gets one of these, and at the end all are back.
#[test]
fn fos_hs0yo_2_lab_a_step_of_the_volume_always_gets_its_pages() {
    // Two of the callers can be threads of one processor. Only one of them makes the step then.
    let places: [&[usize]; 4] = [&OWN_CACHES[..2], &[0, 0], &OWN_CACHES[..3], &[0, 0, 1, 2]];
    let mut reports = Vec::new();
    for homes in places {
        let how = HeapCampaign {
            homes,
            memory: HeapMemory::Kept,
            slip: HeapSlip::None,
        };
        let report = run_heap_campaign(OBJECT_SEEDS, how);
        println!("{homes:?}: {report:?}");
        reports.push((homes, report));
    }
    for (homes, report) in reports {
        assert_eq!(report.first_divergence, None);
        assert_eq!(report.seeds, OBJECT_SEEDS.end);
        // Memory was short: others were refused something while a step went on.
        assert!(
            report.steps.iter().all(|&count| count > 0),
            "{homes:?}: {report:?}"
        );
        assert!(
            report.kept.iter().all(|&count| count > 0) && report.most_kept > 8,
            "{homes:?}: {report:?}"
        );
    }
}

/// Each mistake is found with some of the seeds that pass without it in the test before.
#[test]
fn fos_hs0yo_2_lab_mistakes_around_the_kept_block_are_noticed() {
    // A caller gets a small object from another place than it should, and so with other locks.
    const LOCKS: &str = "takes the locks";
    // Whoever makes the step gets nothing of the kept block, or somebody else gets some of it.
    const NOT_KEPT: &str = "inside Kept false";
    const REFUSED: &str = "in a step of the volume";
    const FOREIGN: &str = "inside Heap false";
    let cases: [(HeapSlip, &[&str]); 6] = [
        (HeapSlip::Everybody, &[LOCKS, FOREIGN]),
        (HeapSlip::Moves, &[LOCKS, NOT_KEPT, REFUSED]),
        (HeapSlip::RefusesStep, &[REFUSED]),
        // At the latest the end finds a step that goes on.
        (
            HeapSlip::StepStays,
            &[LOCKS, NOT_KEPT, REFUSED, FOREIGN, "heap_kept"],
        ),
        (HeapSlip::Outlives, &["heap_kept"]),
        (HeapSlip::KeepsBlock, &["is missing"]),
    ];
    let mut missed = Vec::new();
    for (slip, what) in cases {
        let how = HeapCampaign {
            homes: &OWN_CACHES[..3],
            memory: HeapMemory::Kept,
            slip,
        };
        let found: Vec<String> = OBJECT_SEEDS
            .filter_map(|seed| run_heap_campaign(seed..seed + 1, how).first_divergence)
            .collect();
        println!(
            "{slip:?}: {} of {}, first {:?}",
            found.len(),
            OBJECT_SEEDS.end,
            found.first()
        );
        let expected = |found: &String| what.iter().any(|what| found.contains(what));
        if found.is_empty() || !found.iter().all(expected) {
            missed.push((slip, found));
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
}

const MIB: u64 = 1 << 20;

/// A pool with so many pages below 512 MiB.
fn quiet_pool(pages: u64) -> Box<BootFrames> {
    let pool = Box::new(BootFrames::empty());
    let range = core::iter::once(MIB..MIB + pages * PAGE);
    pool.init(0, range).expect("a pool");
    pool
}

fn take(pool: &BootFrames, cpu: usize) -> Result<FrameId, FrameError> {
    pool.alloc_id(cpu, &AtomicIrqMask::new(false), &NoopYield)
}

fn give(pool: &BootFrames, cpu: usize, id: FrameId) -> Result<FreeOutcome, FrameError> {
    pool.free_id(id, cpu, &AtomicIrqMask::new(false), &NoopYield)
}

type Locks = Vec<(FrameLock, u64)>;

/// Every lock that this call takes, and how often.
fn locks_of(pool: &BootFrames, call: impl FnOnce(&BootFrames)) -> Locks {
    let caches = (0..PAGE_CACHES).map(FrameLock::Cache);
    let locks: Vec<FrameLock> = core::iter::once(FrameLock::Pool).chain(caches).collect();
    let taken = |lock: &FrameLock| pool.stats(*lock).acquires;
    let before: Vec<u64> = locks.iter().map(taken).collect();
    call(pool);
    let times = locks.iter().zip(before);
    let times = times.map(|(lock, before)| (*lock, taken(lock) - before));
    times.filter(|&(_, times)| times != 0).collect()
}

/// What is in the cache of a processor before a call.
#[derive(Clone, Copy, Debug)]
enum Cached {
    /// It has never been open.
    Closed,
    /// It is open and has no page.
    None,
    Some,
    /// It has no room.
    Full,
}

/// Bring the cache of processor 0 into this state. The answer is what the caller has then: at least
/// two pages of its own.
fn prepare(pool: &BootFrames, state: Cached) -> Vec<FrameId> {
    let took = |pages: usize| (0..pages).map(|_| take(pool, 0).expect("a page"));
    match state {
        // A block is no request for a single page, so no cache opens.
        Cached::Closed => {
            let (base, pages) = pool
                .take_block(2, 0, &AtomicIrqMask::new(false), &NoopYield)
                .expect("a block");
            let of_block = (0..64).filter(|bit| (pages >> bit) & 1 != 0);
            let address = |bit: u64| base + bit * PAGE;
            let page = |address: u64| FrameId {
                index: (address / PAGE) as usize,
                address,
            };
            of_block.map(address).map(page).collect()
        }
        Cached::None => took(16).collect(),
        Cached::Some => took(3).collect(),
        Cached::Full => {
            let mut own: Vec<FrameId> = took(40).collect();
            // 40 = 16 + 16 + 8, so 8 are in the cache now.
            for id in own.split_off(16) {
                assert_eq!(give(pool, 0, id), Ok(FreeOutcome::Freed));
            }
            own
        }
    }
}

/// Which locks a call takes, for each kind of call and each state of the own cache. Another
/// processor's cache has pages all the time, and nobody touches it. A caller whose cache is of no
/// use gives its lock back, takes the pool's, and then looks a second time.
#[test]
fn fos_gmu0o_20_a_call_takes_its_own_lock_or_the_common_one_once() {
    const OWN: FrameLock = FrameLock::Cache(0);
    type Call = fn(&BootFrames, &[FrameId]);
    let alone = vec![(OWN, 1)];
    let twice = vec![(FrameLock::Pool, 1), (OWN, 2)];
    let common = vec![(FrameLock::Pool, 1)];
    let both = vec![(FrameLock::Pool, 1), (OWN, 1)];
    let through_cache: [(&str, Call, [&Locks; 4]); 3] = [
        (
            "alloc_id",
            |pool, _| assert!(take(pool, 0).is_ok()),
            [&twice, &twice, &alone, &alone],
        ),
        (
            "alloc_numbered",
            |pool, _| {
                let got = pool.alloc_numbered(0, &AtomicIrqMask::new(false), &NoopYield);
                assert!(got.is_ok());
            },
            [&twice, &twice, &alone, &alone],
        ),
        (
            "free_id",
            |pool, own| assert_eq!(give(pool, 0, own[0]), Ok(FreeOutcome::Freed)),
            [&twice, &alone, &alone, &twice],
        ),
    ];
    let states = [Cached::Closed, Cached::None, Cached::Some, Cached::Full];
    let ready = |state| {
        let pool = quiet_pool(512);
        assert!(take(&pool, 1).is_ok());
        let own = prepare(&pool, state);
        (pool, own)
    };
    for (name, call, expected) in through_cache {
        for (state, expected) in states.into_iter().zip(expected) {
            let (pool, own) = ready(state);
            let locks = locks_of(&pool, |pool| call(pool, &own));
            assert_eq!(locks, *expected, "{name} with {state:?} in the cache");
        }
    }
    // These go to the pool whatever the caches have.
    let through_pool: [(&str, Call); 7] = [
        ("alloc_above", |pool, _| {
            let got = pool.alloc_above(MIB, 0, &AtomicIrqMask::new(false), &NoopYield);
            assert!(got.is_ok());
        }),
        ("map_id", |pool, own| {
            let done = pool.map_id(own[0], 0, &AtomicIrqMask::new(false), &NoopYield);
            assert_eq!(done, Ok(()));
        }),
        ("quarantine_id", |pool, own| {
            let done = pool.quarantine_id(own[0], 0, &AtomicIrqMask::new(false), &NoopYield);
            assert_eq!(done, Ok(()));
        }),
        ("take_block", |pool, _| {
            let got = pool.take_block(8, 0, &AtomicIrqMask::new(false), &NoopYield);
            assert!(got.is_some());
        }),
        ("give_block", |pool, own| {
            let page = own[0].address;
            let base = page / (64 * PAGE) * (64 * PAGE);
            let bit = 1 << ((page - base) / PAGE);
            let done = pool.give_block(base, bit, 0, &AtomicIrqMask::new(false), &NoopYield);
            assert_eq!(done, Ok(()));
        }),
        ("count_numbered", |pool, own| {
            let free = pool.count_numbered(0, &AtomicIrqMask::new(false), &NoopYield);
            // Processor 1 has one page.
            assert_eq!(free, Ok(512 - 1 - own.len()));
        }),
        ("available", |pool, own| {
            assert_eq!(pool.available(), 512 - 1 - own.len());
        }),
    ];
    for (name, call) in through_pool {
        for state in states {
            let (pool, own) = ready(state);
            let locks = locks_of(&pool, |pool| call(pool, &own));
            assert_eq!(locks, common, "{name} with {state:?} in the cache");
        }
    }
    // A mapped page goes into quarantine and comes back from there through the pool.
    for state in states {
        let (pool, own) = ready(state);
        let mask = AtomicIrqMask::new(false);
        assert_eq!(pool.map_id(own[0], 0, &mask, &NoopYield), Ok(()));
        let locks = locks_of(&pool, |pool| {
            assert_eq!(give(pool, 0, own[0]), Ok(FreeOutcome::Quarantined));
        });
        assert_eq!(locks, both, "a mapped page with {state:?} in the cache");
        let locks = locks_of(&pool, |pool| {
            let done = pool.retire_quarantined_id(own[0], 0, &mask, &NoopYield);
            assert_eq!(done, Ok(()));
        });
        assert_eq!(locks, common, "retire with {state:?} in the cache");
    }
}

/// How many calls the own lock serves after a refill and after a return, which pages go where, and
/// from which number of free pages on a cache is filled at all.
#[test]
fn fos_gmu0o_20_a_cache_moves_half_its_room_at_a_time() {
    let common = |pool: &BootFrames| pool.stats(FrameLock::Pool).acquires;
    let page = |number: u64| MIB + number * PAGE;
    let pool = quiet_pool(512);
    let mut own = Vec::new();
    for _ in 0..3 {
        let before = common(&pool);
        for _ in 0..16 {
            own.push(take(&pool, 0).expect("a page"));
        }
        // 16 calls, and one of them took the pool's lock.
        assert_eq!(common(&pool), before + 1);
    }
    // They came in the order of their addresses.
    let order: Vec<u64> = own.iter().map(|id| id.address).collect();
    assert_eq!(order, (0..48).map(page).collect::<Vec<_>>());
    let mut trips = Vec::new();
    for (step, &id) in own.iter().enumerate() {
        let before = common(&pool);
        assert_eq!(give(&pool, 0, id), Ok(FreeOutcome::Freed));
        if common(&pool) != before {
            trips.push(step);
        }
    }
    // The cache was empty and has room for 32. A full one keeps 16.
    assert_eq!(trips, [32]);
    // The pages that were there for the longest time have left, so another processor gets them.
    assert_eq!(take(&pool, 1).map(|id| id.address), Ok(page(0)));
    // The last one that came leaves first.
    assert_eq!(take(&pool, 0).map(|id| id.address), Ok(page(47)));
    assert_eq!(pool.verify_invariants().map(|census| census.free), Ok(510));

    // The pool needs 16 pages for each cache up to the own one, and the caller's own one more.
    for (cpu, least) in [(0, 17), (1, 33), (3, 65)] {
        for (pages, cached) in [(least - 1, 0), (least, 15)] {
            let pool = quiet_pool(pages);
            assert!(take(&pool, cpu).is_ok());
            let census = pool.verify_invariants().expect("a sound pool");
            assert_eq!(census.cached, cached, "{pages} pages, processor {cpu}");
            assert_eq!(census.free, pages as usize - 1);
        }
    }
    // Whoever has a higher number than there are caches works without one.
    let pool = quiet_pool(512);
    let mut own = Vec::new();
    let locks = locks_of(&pool, |pool| {
        own.extend((0..3).map(|_| take(pool, PAGE_CACHES).expect("a page")));
        assert_eq!(give(pool, PAGE_CACHES, own[0]), Ok(FreeOutcome::Freed));
    });
    assert_eq!(locks, [(FrameLock::Pool, 4)]);
}

/// Before a refusal the caller empties every cache. As long as none opens again, the next one does
/// not look there.
#[test]
fn fos_gmu0o_20_nobody_is_refused_while_a_cache_has_a_page() {
    let mask = AtomicIrqMask::new(false);
    let caches = |times: [u64; 3]| {
        let of = |(cpu, times)| (FrameLock::Cache(cpu), times);
        let pool = core::iter::once((FrameLock::Pool, 1));
        let caches = times.into_iter().enumerate().map(of);
        pool.chain(caches.filter(|&(_, times)| times != 0))
            .collect::<Vec<_>>()
    };
    // Each of three processors has one page and 15 in its cache. The pool has nothing more after
    // processor 3 has taken the other 48 one by one.
    let ready = || {
        let pool = quiet_pool(96);
        let mut own: Vec<FrameId> = (0..3)
            .map(|cpu| take(&pool, cpu).expect("a page"))
            .collect();
        let above = |_| pool.alloc_above(0, 3, &mask, &NoopYield).expect("a page");
        own.extend((0..48).map(above));
        assert_eq!(pool.available(), 45);
        (pool, own)
    };
    let (pool, mut own) = ready();
    let locks = locks_of(&pool, |pool| own.push(take(pool, 3).expect("a page")));
    let visit = [
        (FrameLock::Pool, 1),
        (FrameLock::Cache(0), 1),
        (FrameLock::Cache(1), 1),
        (FrameLock::Cache(2), 1),
        // The first look and the second one.
        (FrameLock::Cache(3), 2),
    ];
    assert_eq!(locks, visit);
    // Everything is in the pool now. With 44 pages it does not fill a cache that three have used.
    for left in (0..44).rev() {
        own.push(take(&pool, 0).expect("a page"));
        assert_eq!(pool.available(), left);
    }
    let locks = locks_of(&pool, |pool| {
        assert_eq!(take(pool, 0), Err(FrameError::OutOfMemory));
    });
    assert_eq!(locks, caches([2, 0, 0]));
    // Each page exists once.
    own.sort_unstable();
    own.dedup();
    assert_eq!(own.len(), 96);

    // The others that need the pool in one piece get it too.
    let (pool, _) = ready();
    let locks = locks_of(&pool, |pool| {
        assert!(pool.alloc_above(0, 3, &mask, &NoopYield).is_ok());
    });
    assert_eq!(locks, caches([1, 1, 1]));
    let (pool, _) = ready();
    let locks = locks_of(&pool, |pool| {
        let (_, pages) = pool.take_block(1, 3, &mask, &NoopYield).expect("a block");
        assert_eq!(pages.count_ones(), 45);
    });
    assert_eq!(locks, caches([1, 1, 1]));
}

/// The locks need masked interrupts. A call without them changes nothing, whether the cache can
/// serve it or not.
#[test]
fn fos_gmu0o_20_a_mask_that_does_not_hold_is_refused() {
    let refused = FrameError::IrqNotMaskedWhileHeld;
    for state in [Cached::Closed, Cached::None, Cached::Some, Cached::Full] {
        let pool = quiet_pool(512);
        let own = prepare(&pool, state);
        let free = pool.available();
        let bad = UnmaskedFaultIrq;
        assert_eq!(pool.alloc_id(0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.alloc_numbered(0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.alloc_above(MIB, 0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.free_id(own[0], 0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.map_id(own[0], 0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.take_block(1, 0, &bad, &NoopYield), None);
        assert_eq!(pool.count_numbered(0, &bad, &NoopYield), Err(refused));
        assert_eq!(pool.available(), free, "{state:?}");
        // The page is still lent, once.
        assert_eq!(give(&pool, 0, own[0]), Ok(FreeOutcome::Freed));
        assert_eq!(give(&pool, 0, own[0]), Err(FrameError::DoubleFree));
        let census = pool.verify_invariants().expect("a sound pool");
        assert_eq!(census.free, free + 1);
    }
}

/// Processors that take pages and give them back share no lock while their caches serve them.
#[test]
fn fos_gmu0o_20_processors_share_no_lock_for_their_own_pages() {
    for cpus in 2..=4 {
        for seed in 0..16 {
            let locks = run_with_warm_caches(cpus, seed).expect("a sound run");
            let own = |cpu| (FrameLock::Cache(cpu), WARM_CALLS as u64, 0);
            assert_eq!(locks, (0..cpus).map(own).collect::<Vec<_>>());
        }
    }
}

/// Processors take pages, map them, hand them to each other and give them back, alone and in blocks,
/// and count what is free. Nobody gets a page that somebody has, none is lost, nobody is refused
/// while one is free, and no count leaves one out.
#[test]
fn fos_gmu0o_20_lab_the_caches_keep_every_page() {
    let mut reports = Vec::new();
    for cpus in 2..=4 {
        for plenty in [true, false] {
            let how = CacheCampaign {
                cpus,
                plenty,
                fault: AllocFault::None,
            };
            let report = run_cache_campaign(0..32, how);
            println!("{how:?}: {report:?}");
            reports.push((how, report));
        }
    }
    for (how, report) in reports {
        assert_eq!(report.first_divergence, None);
        assert_eq!(report.seeds, 32);
        assert_eq!(report.refused_pages == 0, how.plenty, "{how:?}");
        assert!(report.counts > 0 && report.contended[0] > 0, "{how:?}");
        let mut points = vec![
            "irq_spin_wait",
            "mm_alloc_under_cache",
            "mm_alloc_under_lock",
            "mm_count_cache",
            "mm_fill_under_both",
            "mm_free_under_cache",
            "mm_give_block_under_lock",
            "mm_put_under_both",
            "mm_take_block_under_lock",
        ];
        if how.plenty {
            // The caches do most of the work, and some pages stay in them.
            assert!(report.cached > 0, "{how:?}");
            let times = |point| report.points.get(point).copied().unwrap_or_default();
            assert!(times("mm_alloc_under_cache") > 2 * times("mm_fill_under_both"));
        } else {
            points.push("mm_gather_under_both");
            // Somebody was refused a block while nobody else was allocating, so the model could
            // judge that.
            assert!(report.refused_blocks[1] > 0, "{how:?}");
            assert!(report.contended[1] > 0, "{how:?}");
        }
        for point in points {
            assert!(report.points.contains_key(point), "{how:?}: {point}");
        }
    }
}

/// One processor gives a page back while another one does the same, gives back the block to which it
/// belongs, or puts it into quarantine. One of them succeeds, and each does at times.
#[test]
fn fos_gmu0o_20_lab_a_page_comes_back_once() {
    for rival in [
        Rival::Release,
        Rival::ReleaseToPool,
        Rival::GiveBlock,
        Rival::Quarantine,
    ] {
        let won = run_double_release(0..64, rival, AllocFault::None);
        println!("{rival:?}: {won:?}");
        let each_wins = matches!(won, Ok([first, second]) if first > 0 && second > 0);
        assert!(each_wins, "{rival:?}: {won:?}");
        for fault in [AllocFault::CacheTwice, AllocFault::TwoSteps] {
            let planted = run_double_release(0..64, rival, fault);
            println!("{rival:?}, {fault:?}: {planted:?}");
            let found = planted.expect_err("a page that comes back twice");
            assert!(found.contains("[Some(Ok(())), Some(Ok(()))]"), "{found}");
        }
    }
}

/// Each mistake is found, for the reason that belongs to it, with seeds that pass without it.
#[test]
fn fos_gmu0o_20_lab_mistakes_in_the_caches_are_noticed() {
    let mut reports = Vec::new();
    for (fault, plenty, what) in [
        // Two processors have one page, or a count sees it twice.
        (
            AllocFault::RefillKeeps,
            true,
            ["now Lent(", "counts"].as_slice(),
        ),
        // Nobody has the page, nobody can get it, and no count sees it.
        (AllocFault::ReturnLoses, true, &["frame_lost", "counts"]),
        (
            AllocFault::ReturnLoses,
            false,
            &["frame_lost", "counts", "is refused"],
        ),
        (AllocFault::RefuseEarly, false, &["is refused"]),
        (AllocFault::LeaveOpen, false, &["frame_lost", "is refused"]),
        (AllocFault::CountPoolOnly, true, &["counts"]),
        // The mark of another page is lost, or is there again: whoever has that page cannot give it
        // back or map it, or it is lent and free at the same time.
        (
            AllocFault::TwoSteps,
            true,
            &[
                "gives back",
                "Err(InvalidFrame)",
                "overlapping_frame_state_bits",
                "frame_census_mismatch",
            ],
        ),
    ] {
        let how = CacheCampaign {
            cpus: 3,
            plenty,
            fault,
        };
        let sound = CacheCampaign {
            fault: AllocFault::None,
            ..how
        };
        let found: Vec<String> = (0..24)
            .filter_map(|seed| {
                let right = run_cache_campaign(seed..seed + 1, sound).first_divergence;
                assert_eq!(right, None);
                run_cache_campaign(seed..seed + 1, how).first_divergence
            })
            .collect();
        println!("{how:?}: {} of 24, first {:?}", found.len(), found.first());
        reports.push((how, what, found));
    }
    for (how, what, found) in reports {
        assert!(!found.is_empty(), "{how:?}");
        let expected = |found: &String| what.iter().any(|what| found.contains(what));
        assert!(found.iter().all(expected), "{how:?}: {found:?}");
    }
}
