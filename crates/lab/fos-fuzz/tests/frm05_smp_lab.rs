//! `FRM.05` (`fos-gmu0o.3.3`): no caller of `Spaces` gets a page into the pool while something leads to
//! it (`docs/spec/page-tables-and-seam.md`, lab scenario 9).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fos_fuzz::frm05::{Campaign, PAIRS, Slip, pair, run};

type Tally = BTreeMap<&'static str, u64>;

/// Hand out the numbers to four threads.
fn side_by_side(numbers: u64, work: impl Fn(u64) + Sync) {
    let next = AtomicU64::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    if number >= numbers {
                        break;
                    }
                    work(number);
                }
            });
        }
    });
}

/// Run one seed without a mistake. The answer is whether CPU 0 stopped.
fn sound(campaign: Campaign, seed: u64, total: &Mutex<Tally>) -> bool {
    let ran = run(campaign, seed, Slip::None).unwrap();
    let tally = &ran.tally;
    assert_eq!(ran.fault, None, "{campaign:?} seed {seed}: {tally:?}");
    let mut total = total.lock().unwrap();
    for (class, count) in tally {
        *total.entry(class).or_default() += count;
    }
    tally.contains_key("stopped")
}

fn reached(campaign: Campaign, total: Mutex<Tally>, classes: &[&str]) {
    let total = total.into_inner().unwrap();
    println!("Simulated {campaign:?}: {total:?}");
    for class in classes {
        let seen = total.get(class).copied().unwrap_or(0);
        assert_ne!(seen, 0, "no seed reached {class:?}");
    }
}

#[test]
fn fos_gmu0o_3_3_lab_no_caller_of_the_tables_gets_a_used_page_into_the_pool() {
    let (campaign, total) = (Campaign::Any, Mutex::default());
    side_by_side(1536, |seed| {
        sound(campaign, seed, &total);
    });
    reached(
        campaign,
        total,
        &[
            "access",
            "empty entry",
            "cleared entry",
            "flush",
            "flush that waits",
            "page back in the pool",
            "refused",
            "without a holder",
            "code runs",
            "sealed page runs",
            "sealed page back in the pool",
            "flush for sealed pages that waits",
        ],
    );
    let [first, again] = [(); 2].map(|()| run(campaign, 7, Slip::None));
    assert_eq!(first, again, "one seed gave two histories");
}

/// Every pair runs once for each step at which CPU 0 can stop.
#[test]
fn fos_gmu0o_3_3_lab_any_two_calls_on_the_tables_keep_a_used_page() {
    let (campaign, total) = (Campaign::Pairs, Mutex::default());
    side_by_side(PAIRS, |case| {
        for stop in 0.. {
            if !sound(campaign, case + stop * PAIRS, &total) {
                break;
            }
        }
    });
    reached(
        campaign,
        total,
        &[
            "access",
            "stopped",
            "flush that waits",
            "refused",
            "sealed page runs",
            "sealed page back in the pool",
            "flush for sealed pages that waits",
        ],
    );
}

#[test]
fn fos_gmu0o_3_3_lab_a_refused_call_on_the_tables_changes_nothing() {
    let (campaign, total) = (Campaign::Alone, Mutex::default());
    side_by_side(3000, |seed| {
        sound(campaign, seed, &total);
    });
    reached(
        campaign,
        total,
        &["access", "flush", "page back in the pool"],
    );
}

/// Pages that were code wait in a list for a flush. A CPU takes the whole list, flushes, and then gives these
/// pages to the pool. So a CPU that has brought one can find the list empty, and need not ask again.
#[test]
fn fos_gmu0o_3_12_lab_a_page_that_was_code_needs_no_second_question() {
    let (campaign, total) = (Campaign::Returns, Mutex::default());
    side_by_side(1536, |seed| {
        sound(campaign, seed, &total);
    });
    reached(
        campaign,
        total,
        &[
            "sealed page back in the pool",
            "flush for sealed pages that waits",
            "list in the hands of another CPU",
        ],
    );
}

/// Each mistake of the machine is found by the rule that it breaks.
#[test]
fn fos_gmu0o_3_3_lab_judge_of_the_tables_catches_each_planted_mistake() {
    // This needs the end of the space between the root and the word that somebody is inside.
    let late = pair([0, 13], [false; 2], 0);
    // The space ends while a CPU still has something of it, but no page and no table goes back.
    let again = pair([22, 21], [true, false], 1);
    // A CPU gives away a page that has an entry and that no program has touched.
    let gives = pair([21, 21], [true; 2], 0);
    // It clears an entry, asks at once whether the flush has come, and gives the page away. CPU 0 has
    // a number for that which needs both parts of the entry.
    let [asks, asks_low] = [[8, 21], [21, 8]].map(|parts| pair(parts, [true; 2], 1));
    for (slip, campaign, first, step, words) in [
        (Slip::NoDrop, Campaign::Any, 0, 1, "still reaches it"),
        (Slip::NoDrop, Campaign::Pairs, again, PAIRS, "earlier space"),
        (Slip::LeavesOutOne, Campaign::Any, 0, 1, "still reaches it"),
        (Slip::LateFlush, Campaign::Any, 0, 1, "still reaches it"),
        (Slip::KeepsTables, Campaign::Any, 0, 1, "still reaches it"),
        (Slip::KernelWrites, Campaign::Any, 0, 1, "becomes code"),
        (Slip::NoSealFlush, Campaign::Any, 0, 1, "becomes code"),
        (Slip::LateSealFlush, Campaign::Any, 0, 1, "becomes code"),
        // Here the entry that a CPU still has is the one of a page that was sealed before.
        (Slip::AnswersFirst, Campaign::Any, 0, 1, "for the kernel"),
        (Slip::StaysSealed, Campaign::Any, 0, 1, "for the kernel"),
        (
            Slip::AsksNobody,
            Campaign::Returns,
            0,
            1,
            "still wait for a flush",
        ),
        (
            Slip::LosesEntry,
            Campaign::Pairs,
            gives,
            PAIRS,
            "goes to the pool, and entry",
        ),
        (
            Slip::OldNumber,
            Campaign::Pairs,
            asks_low,
            PAIRS,
            "still reaches it",
        ),
        (
            Slip::LosesUpperPart,
            Campaign::Pairs,
            asks,
            PAIRS,
            "still reaches it",
        ),
        (
            Slip::LateInside,
            Campaign::Pairs,
            late,
            PAIRS,
            "which is in the pool",
        ),
    ] {
        let mut other = None;
        let found = (0..100).find_map(|number| {
            let seed = first + number * step;
            let fault = run(campaign, seed, slip).unwrap().fault?;
            let fits = fault.contains(words);
            let fault = Some((seed, fault));
            if fits {
                fault
            } else {
                other = other.take().or(fault);
                None
            }
        });
        let (seed, fault) =
            found.unwrap_or_else(|| panic!("no seed found {slip:?} by its rule, but: {other:?}"));
        println!("Simulated control {slip:?}: seed {seed}, {fault}");
    }
}
