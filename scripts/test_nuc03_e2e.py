#!/usr/bin/env python3
"""NUC.03 G1 (`fos-8jmrg` / `fos-4r2k`) integrated E2E harness for Threads and
Scheduler v1 (`FOS-INV-01`, `FOS-INV-07`, `FOS-INV-08`, `FOS-INV-09`,
`FOS-INV-25`, `FOS-INV-34`, `DEC-19`, `DEC-33`, `DEC-55`, `DEC-60`):

Covers every frozen work-unit row for `fos-8jmrg` plus companion contract suites:
  - `fos-7dr8`: per-CPU runnable state, lock-free `MpscInbox` remote wake raced
    with queue removal & idle entry, lease checks, and duplicate/lost oracle
  - `fos-dej1`: effective priority with PI boost, three-lane `Cancel -> Timed
    (EDF) -> Ready` order, and `CANCEL_STREAK_LIMIT` streak breaking
  - `fos-htx4`: capped-demand weight-division fairness under skewed `(97,1,1,1)`
    vs `(1,1,1,1)` thread populations across 4 CPUs
  - `fos-lwt2`: CPU spend accounting, finalizer floor (10%) and contention
    ceiling (`C_max` = 60%), overcommit refusal, and single protected-ticket debit
  - `fos-5gru`: virtual-CPU concurrency-slot caps across migration and direct
    switch with delayed relinquishment rejecting simultaneous/stale handoffs
  - `fos-2pri`: one-slot cancel storm behind a PI-boosted lock holder preserving
    holder progress and bounded service of the frozen original cancel cohort
  - `fos-inv-34`: donated-budget caller exhaustion cancels call & records caller
    debt without throttling server (with seeded server-throttle oracle fault)
  - `nuc03-core`: two-thread timer preemption & tickless deadlines, topology
    work-stealing, and fallible-allocation + double-runqueue lock-order refusals
  - SMP migration and all three planted SMP faults in the simulator
  - Concurrent SchedCore dispatch, register handover, slots and thread lifetime
  - Finalizer storms, scheduler campaigns and the first fault in each planted run
  - `fos-62ijz` and `fos-t1lof`: no ready thread waits beside an idle CPU that may
    take it, and the CPUs of a group without a free slot let one another sleep
  - `fos-gmu0o.3.11`: closed regions are cleaned in slices, by idle threads and
    beside the threads of the kernel, with four planted faults on 1 and 4 CPUs

Prerequisites:
  - Python 3.11+
  - Compiled `nuc03` integration test binary from `crates/nucleus/fos-nucleus-sched` (`--bin PATH`)
  - The same export's `finalizers` test from that crate and `nuc03_smp_lab`
    from `crates/lab/fos-fuzz`. Use RCH with Cargo's --locked --test and
    --no-run options. Each attempt starts a new process with an empty model.
  - Optional: compiled `fos_nucleus_sched` lib test binary (`--lib-bin PATH`) to verify
    the exact timer test inventory. This checks the listing only.

Invocation:
  python3 -IB scripts/test_nuc03_e2e.py --bin "$NUC03_BIN" --finalizers-bin "$FINALIZERS_BIN" --lab-bin "$NUC03_SMP_LAB_BIN" --events-out "$NEW_LOG"
  python3 -IB scripts/test_nuc03_e2e.py --self-test

The separate test_nuc03_smp_e2e.py runs both QEMU guests. These local
binary replays confer no guest, source custody or landing credit.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-sched"
sys.path.insert(0, str(ROOT / "scripts"))
import g1_invariants_evidence as g1  # noqa: E402

# Optional library inventory. The landing runner executes these tests.
SCHED_LIB_TESTS = (
    "timer::tests::fos_p3cu_near_and_overflow_need_no_wheel_buckets",
    "timer::tests::fos_p3cu_timer_words_cover_every_slot_across_wrap",
    "timer::tests::fos_p3cu_fund_each_timer_word_before_publishing",
)

# Frozen integration test roster matching `scripts/landing_gate.py` for `fos-nucleus-sched`.
SMP = "fos_gmu0o_3_2_smp_scheduler_topology_migration_steal_linearizability_and_faults"
SHARED = (
    "fos_8jmrg_cpus_that_run_at_once_lose_no_thread_wake_or_register",
    "fos_8jmrg_the_next_cpu_reads_the_registers_that_the_last_one_saved",
    "fos_8jmrg_of_two_cpus_that_cross_the_second_sees_the_first",
    "fos_8jmrg_a_cpu_that_does_not_use_its_slot_passes_it_on",
    "fos_8jmrg_two_cpus_that_want_the_last_slot_get_it_once",
    "fos_8jmrg_a_thread_that_goes_hides_no_other",
    "fos_8jmrg_a_cpu_leaves_a_blocked_thread_without_any_memory",
)
IDLE = (
    "fos_gmu0o_3_11_an_idle_cpu_and_a_free_thread_find_each_other",
    "fos_62ijz_no_idle_cpu_beside_a_thread_that_it_may_take",
    "fos_t1lof_a_full_group_keeps_nobody_awake",
)
FROZEN_NUC03_TESTS: tuple[str, ...] = (
    "two_thread_timer_driven_preemption_and_tickless_deadlines",
    "fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle",
    "fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order",
    "fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads",
    "fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit",
    "fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff",
    "fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort",
    "fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt",
    "work_stealing_respects_topology_cancel_first_and_unstealable_flags",
    "fallible_allocation_failure_and_double_runqueue_lock_order_refusals",
    SMP,
    *SHARED,
    *IDLE,
)
FINALIZERS = (
    "fos_lwt2_storms_end_in_time_below_the_ceiling",
    "fos_lwt2_storms_catch_each_planted_mistake",
    "fos_lwt2_only_the_group_that_asks_for_too_much_is_refused",
    "fos_lwt2_work_done_early_still_costs_the_part_of_its_group",
    "fos_lwt2_the_order_and_the_rests_of_one_lane",
    "fos_gmu0o_3_11_closed_regions_are_cleaned_in_the_lane",
    "fos_gmu0o_3_11_each_planted_mistake_is_found",
    "fos_gmu0o_3_11_the_loop_cleans_in_the_idle_threads",
)
LAB = (
    "fos_gmu0o_3_2_lab_seeded_multicpu_campaign_and_offline_topology",
    "fos_gmu0o_3_2_lab_catches_all_three_seeded_smp_scheduler_faults",
    "fos_8jmrg_lab_campaign_judges_order_starvation_and_budgets",
    "fos_8jmrg_lab_groups_keep_their_weighted_share",
    "fos_8jmrg_lab_judge_catches_each_planted_defect",
    "fos_8jmrg_lab_cpus_that_race_lose_nothing",
    "fos_8jmrg_lab_race_catches_each_planted_mistake",
    "fos_dej1_lab_holders_of_locks_do_not_wait_for_weaker_threads",
)
PROGRAMS = {"nuc03": FROZEN_NUC03_TESTS, "finalizers": FINALIZERS, "nuc03_smp_lab": LAB}

# Lane is planted twice. One observer checks ordering and another checks
# waiting time. Two reports by the same observer cannot stand in for both.
JUDGES = {
    f"{plant} in {kind}/{oracle}"
    for kind in ("Whole", "Shared")
    for plant, oracle in (
        ("Lane", "Order"), ("Deadline", "Deadline"), ("Lane", "Starvation"),
        ("Level", "Starvation"), ("Urgent", "Starvation"), ("Weight", "Share"), ("Crowd", "Share"),
        ("Split", "Split"),
        ("Grant", "Conservation"), ("Gift", "Donation"), ("Node", "Placement"), ("Stop", "State"),
    )
} | {"Charge in Whole/Conservation", "Pin in Shared/Placement"}
STORMS = ("Sleepy", "Long", "Lazy", "Early")
# What a closed region shows when its cleanup breaks one rule, on 1 CPU and on 4.
CLEANUPS = {
    "AtOnce": "a thread waits", "Unpaid": "a thread waits",
    "Unhanded": "late", "TooEarly": "before it is clean",
}
# The count with which a thread reads its wakes or goes to sleep, and the one that the calls about it give.
FITS = (r"(?P<thread>[0-9]+) does not fit at (?P<moment>[0-9]+): CPU (?P<cpu>[0-9]+) says "
        r"(?:Reads\((?P<count>[0-9]+)\)|Blocks\((?P<blocks>[0-9]+), true\)|Blocks\((?P<refused>[0-9]+), false\)), "
        r"expected \{Expected \{ life: Runs\([0-9]+\), wakes: (?P<wakes>[0-9]+), time: [A-Za-z]+ \}.*")
# Each named field goes into the report: whose thread, slot, generation, region or time it was.
RACES = {
    "Kick": r"(?:(?P<thread>[0-9]+) is ready|region (?P<region>[0-9]+) of CPU (?P<home>[0-9]+) is not clean) "
            r"while CPU (?P<cpu>[0-9]+) sleeps[,.].*",
    "Busy": r"(?P<holder>[0-9]+) holds a lock and waits for the slot of (?P<occupant>[0-9]+)\..*",
    "Switched": r"CPU (?P<cpu>[0-9]+) loads (?P<thread>[0-9]+) while CPU (?P<owner>[0-9]+) has its registers",
    "Seen": r"(?P<thread>[0-9]+) sleeps and has (?P<letters>[1-9][0-9]*) letters\..*",
    "Slot": r"with (?P<thread>[0-9]+) in slot Some\(\((?P<slot>[0-9]+), (?P<generation>[0-9]+)\)\), "
            r"(?P<run>[0-9]+) threads of group (?P<group>[0-9]+) run, cap Some\((?P<cap>[0-9]+)\)",
    "Grant": r"granted and run \((?P<granted>[0-9]+), (?P<run>[0-9]+)\), "
             r"left or billed \((?P<left>[0-9]+), (?P<billed>[0-9]+)\)",
    "Mask": r"CPU (?P<cpu>[0-9]+) went for (?P<locks>[0-9]+) locks at once",
    "Rest": r"region (?P<region>[0-9]+) of CPU (?P<home>[0-9]+) is not clean while CPU (?P<cpu>[0-9]+) sleeps\..*",
    "Help": r"region (?P<region>[0-9]+) of CPU (?P<home>[0-9]+) is not clean, and no CPU that sleeps is called\..*",
    "Clock": r"(?P<thread>[0-9]+) waited (?P<waited>[1-9][0-9]*) dispatches",
    "Unsaid": r"slot \((?P<group>[0-9]+), (?P<slot>[0-9]+), (?P<generation>[0-9]+)\) of (?P<thread>[0-9]+) "
              r"is left a second time: Ok\((?P<called>[0-9]+)\)",
    "Kept": r"(?P<thread>[0-9]+) has generation (?P<generation>[0-9]+) of slot (?P<slot>[0-9]+), "
            r"after (?P<after>[0-9]+) of (?P<last>[0-9]+)",
    "Unheard": FITS, "Twice": FITS,
}
CONTROLS = {
    FINALIZERS[1]: set(STORMS), LAB[4]: JUDGES, LAB[6]: set(RACES),
    FINALIZERS[6]: {f"{slip} on {cpus}" for slip in CLEANUPS for cpus in (1, 4)},
}

# Frozen fos-4r2k row table mapping every NUC.03 work unit and invariant contract
# to its focused integration tests and negative controls. Each row belongs to one binary.
# `seeded_controls` names what a row plants or has refused. The self-test looks for each name among what must
# be observed (OBSERVATIONS, G1 and CONTROLS) or in the tests themselves.
FROZEN_ROWS: tuple[dict[str, Any], ...] = (
    {
        "case": "fos-7dr8-remote-wake-queue-removal-idle-race-and-duplicate-oracle",
        "unit": "fos-7dr8",
        "tests": ("fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle",),
        "seeded_controls": (
            "OracleFault::RunningThreadStillQueued",
            "OracleFault::LeaseMismatch",
            "OracleFault::LostRunnableInstance",
            "SchedError::InboxFull",
        ),
        "expected": "one runnable instance across remote wake/removal/idle races, lease enforcement, and duplicate/lost oracle detection",
    },
    {
        "case": "fos-dej1-effective-priority-pi-boost-cancel-timed-edf-ready",
        "unit": "fos-dej1",
        "tests": ("fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order",),
        "seeded_controls": ("wrong-lane",),
        "expected": "PI-boosted effective priority first, then Cancel -> Timed EDF -> Ready, with streak break after CANCEL_STREAK_LIMIT",
    },
    {
        "case": "fos-htx4-capped-demand-weight-division-fairness-skewed-groups",
        "unit": "fos-htx4",
        "tests": ("fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads",),
        "seeded_controls": ("wrong-weight", "SchedError::OutOfMemory"),
        "expected": "equal-weight groups with skewed (97,1,1,1) vs (1,1,1,1) threads maintain bounded machine-wide service lag",
    },
    {
        "case": "fos-lwt2-finalizer-floor-ceiling-and-single-ticket-debit",
        "unit": "fos-lwt2",
        "tests": ("fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit",),
        "seeded_controls": (
            "SchedError::DuplicateTicketDebit",
            "SchedError::FinalizerOvercommitted",
            "SchedError::BudgetExhausted",
        ),
        "expected": "finalizer 10% floor and 60% contention ceiling enforced under saturation with exact single debit per protected ticket",
    },
    {
        "case": "fos-5gru-delayed-slot-relinquishment-and-stale-handoff-refusal",
        "unit": "fos-5gru",
        "tests": ("fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff",),
        "seeded_controls": (
            "SchedError::SlotBusy",
            "SchedError::StaleSlotHandoff",
            "SchedError::QueueBusy",
            "OracleFault::LeaseMismatch",
        ),
        "expected": "simultaneous dispatch into relinquishing slot and stale handoff generations refused until relinquishment ack",
    },
    {
        "case": "fos-2pri-one-slot-cancel-storm-holder-progress-and-frozen-cohort",
        "unit": "fos-2pri",
        "tests": ("fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort",),
        "seeded_controls": ("joins-the-sweep", "holder-below"),
        "expected": "PI-boosted lock holder runs first on 1-slot queue and frozen original cancel cohort drains before new storm arrivals",
    },
    {
        "case": "fos-inv-34-donated-budget-no-server-throttle-and-caller-debt",
        "unit": "fos-8jmrg",
        "tests": ("fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt",),
        "seeded_controls": (
            "OracleFault::DonatedBudgetThrottled",
            "SchedError::BudgetExhausted",
        ),
        "expected": "donated-budget exhaustion cancels call and records caller debt without throttling server",
    },
    {
        "case": "nuc03-preemption-work-stealing-timers-and-lock-order-refusals",
        "unit": "fos-4r2k",
        "tests": (
            "two_thread_timer_driven_preemption_and_tickless_deadlines",
            "work_stealing_respects_topology_cancel_first_and_unstealable_flags",
            "fallible_allocation_failure_and_double_runqueue_lock_order_refusals",
        ),
        "seeded_controls": (
            "lock-in-common",
            "SchedError::LockOrder",
            "SchedError::OutOfMemory",
            "TimerError::StaleHandle",
            "TimerError::SequenceExhausted",
        ),
        "expected": "timer preemption, topology-ordered try-lock stealing, zero double run-queue locks, and fallible-alloc rollback",
    },
    {
        "case": "smp-migration-and-faults",
        "unit": "fos-gmu0o.3.2",
        "tests": (SMP,),
        "seeded_controls": ("DroppedWake", "DoubleQueued", "UnlockedSharedCounter"),
        "expected": "finish the clean program and detect each distinct faulty outcome",
    },
    {
        "case": "concurrent-cpu-ports",
        "unit": "fos-8jmrg",
        "tests": SHARED,
        "seeded_controls": (
            "said-before-saved", "switch-not-said", "one-slot-more", "SchedError::DuplicateId",
            "SchedError::InvalidThread", "SchedError::OutOfMemory",
        ),
        "expected": "unique thread and slot ownership across dispatch, blocking, register transfer and exit",
    },
    {
        "case": "finalizer-storms",
        "unit": "fos-lwt2",
        "tests": FINALIZERS[:5],
        "seeded_controls": STORMS,
        "expected": "bounded cleanup under contention, isolated refusal and four distinct faulty runs",
    },
    {
        "case": "idle-cpus-ready-threads-and-free-slots",
        "unit": "fos-62ijz",
        "tests": IDLE,
        "seeded_controls": ("calls-unanswered", "call-unanswered"),
        "expected": "one call for each ready thread that an idle CPU may take, and none among CPUs without a slot",
    },
    {
        "case": "region-cleanup-in-slices",
        "unit": "fos-gmu0o.3.11",
        "tests": FINALIZERS[5:],
        "seeded_controls": tuple(sorted(CONTROLS[FINALIZERS[6]])),
        "expected": "every closed region clean in time on 1 and 4 CPUs, and each planted fault seen on both",
    },
    {
        "case": "smp-topology-and-queue-ownership",
        "unit": "fos-gmu0o.3.2",
        "tests": LAB[:2],
        "seeded_controls": ("dropped_wake", "double_queued", "unlocked_shared_counter"),
        "expected": "eight schedules per topology, private queue locks and three specific counterexamples",
    },
    {
        "case": "order-service-and-cancellation",
        "unit": "fos-8jmrg",
        "tests": (LAB[2], LAB[4]),
        "seeded_controls": tuple(sorted(JUDGES)),
        "expected": "104 seeds per scheduler, cancellation served or late at turn three and every planted divergence",
    },
    {
        "case": "weighted-group-service",
        "unit": "fos-htx4",
        "tests": (LAB[3],),
        "seeded_controls": (),
        "expected": "24 seeds each with pinned groups on both schedulers and mobile groups on SchedCore",
    },
    {
        "case": "simultaneous-cpu-races",
        "unit": "fos-8jmrg",
        "tests": LAB[5:],
        "seeded_controls": tuple(RACES),
        "expected": "192 mixed races, 24 of a crowd and 192 of lock holders, "
                    "every lost resource caught for the right reason",
    },
)

# Independent expectations for §8.5. Each tuple is destination, interrupt
# request, number of wakes. The busy last queue and the pinned sleeper do
# not preempt. A priority donation changes both the destination and kick.
WAKE = FROZEN_NUC03_TESTS[1]
OBSERVATIONS = {
    WAKE: {
        "idle": r"Some\(0\) Some\(0\) 2",
        "preempt": r"Some\(0\) Some\(0\) 2",
        "cache": r"Some\(1\) Some\(1\) 2",
        "node": r"Some\(2\) Some\(2\) 2",
        "lease": r"Some\(2\) Some\(2\) 2",
        # CPU 4 is idle, but near neither the last CPU nor the home node.
        "far": r"Some\(0\) None 2",
        "last": r"Some\(0\) None 2",
        "pin": r"Some\(0\) None 2",
        "boost": r"Some\(0\) Some\(0\) 2",
        "duplicate": r"1 Err\(RunningThreadStillQueued\(10\)\)",
        "lost": r"([12]) Err\(LostRunnableInstance\(\1\)\)",
        "wrong-lease": r"Err\(LeaseMismatch\(3, 2\)\)",
        "full-1": r"Err\(InboxFull\) true",
        "full-2": r"Err\(InboxFull\) true",
    },
    SMP: {
        "dropped": r"[1-9][0-9]* [1-9][0-9]*",
        "double": r"[1-9][0-9]*",
        "counter": "true true",
    },
    LAB[0]: {
        "cpus-1": r"8 1 [1-9][0-9]* 0",
        **{f"cpus-{n}": rf"8 {n} [1-9][0-9]* [1-9][0-9]*" for n in (2, 4, 8, 12)},
        "replay": "true true",
    },
    LAB[1]: {
        "dropped_wake": r"passed=false dropped_wakes=[1-9][0-9]* work=(?:[0-9]|1[0-5])/16",
        "double_queued": r"passed=false double_queue_violations=[1-9][0-9]*",
        "unlocked_shared_counter": r"passed=false work=16/16 counter=(?:[0-9]|1[0-5])",
    },
    # Each kind of answer about a thread that is wrong once in a history written by hand.
    LAB[6]: {"answers-refused": "unborn spawn-twice given one-cpu kept taken count count-elsewhere blocks-elsewhere "
                                "blocks wake-seen asleep no-limit-asleep needs-no-inbox lives grant-in-time "
                                "full-inbox exits ended grant-too-late ends-twice reaped-early gone no-limit "
                                "spent-elsewhere throttled throttled-wake spent granted spent-twice beside"},
}
# Worked out by hand from docs/spec/sched.md. A list per scheduler has Scheduler first, SchedCore second.
DEJ1, HTX4, GRU5, PRI2 = (
    next(test for test in FROZEN_NUC03_TESTS if test.startswith(unit))
    for unit in ("fos_dej1_", "fos_htx4_", "fos_5gru_", "fos_2pri_")
)
OWN_LOCKS = "fallible_allocation_failure_and_double_runqueue_lock_order_refusals"
HOLDER_TURNS = re.escape(str([*range(10, 26), 2, 26, 1]))
OBSERVATIONS |= {
    DEJ1: {
        # The lock holders of a level come first, with a cap on the group and without one.
        "order": re.escape(str([[13, 8, 11, 1, 6, 7, 5, 4, 9, 3, 2, 12, 10]] * 2)),
        # Thread 6 is told to be Ready. The fifth turn was its own and goes to thread 7.
        "wrong-lane": re.escape("Some((4, 6, 7))"),
        # What is left of a budget and what the group got: the holder after 1.5 ms at a lent level, a ready
        # thread of the waiter's group then, the waiter after 0.5 ms of its own, and the holder again.
        "lent-level": re.escape(str([[(8500000, 1500000), (10000000, 0), (9500000, 500000),
                                      (8500000, 1500000)]] * 2)),
        # 16 turns of holders, one of the Cancel lane, the last holder, the Ready thread.
        "debt-Whole": HOLDER_TURNS,
        "debt-Shared": HOLDER_TURNS,
        # In quarters of a slice: the next look on the same CPU, one slice from another one.
        "cancel-steps": r"\[Some\(1\), Some\(1\), Some\([1-4]\)\]",
        # The CPU of the weakest occupant for each of the ten cases, the first one among equals.
        "claims": re.escape("[0, 0, 0, 0, 1, 1, 0, 1, 1, 2]"),
    },
    HTX4: {
        # 100 * 1024 over four equal CPUs, however many threads wait on one of them.
        "parts": re.escape(str([[25600] * 4] * 2)),
        # 40 slices on each of four CPUs, at most four apart.
        "service": r"\[(?:78, 82|79, 81|80, 80|81, 79|82, 78)\]",
        # Of 200 turns on each CPU half, with 5 in 100 to spare.
        "turns": r"\[\[{0}\], \[{0}\]\]".format(", ".join([r"(?:9[0-9]|10[0-9]|110)"] * 4)),
        # Three times the weight takes three quarters.
        "wrong-weight": r"\[\[{0}\], \[{0}\]\]".format(", ".join([r"(?:14[0-9]|15[0-9]|160)"] * 4)),
    },
    GRU5: {
        "planted": re.escape("[RelinquishingSlotOccupied(1, 0), SlotExclusivityViolation(1, 0), "
                             "SlotOwnershipMismatch(1, 0)]"),
        "planted-thread": re.escape("[DuplicateRunnableInstance(2), RunningCpuMismatch(1), RunningCpuMismatch(2), "
                                    "QueueMetadataMismatch(2), ThreadRunningOnTwoCpus(1), LeakedRunQueueLock(1), "
                                    "FinalizerAccount(1)]"),
        # Each step of the handoff has a generation of its own.
        "generations": r"([0-9]+) (?!\1 )([0-9]+) (?!\1$|\2$)[0-9]+",
        "refused": re.escape("Err(SlotBusy) Err(StaleSlotHandoff) [StaleSlotHandoff, StaleSlotHandoff]"),
        "taken": r"Some\(2\)",
        "siblings": r"\[\(Some\(1\), ([0-9]+)\), \(Some\(2\), (?!\1\))([0-9]+)\), "
                    r"\(Some\(1\), (?!(?:\1|\2)\))([0-9]+)\), \(Some\(2\), (?!(?:\1|\2|\3)\))[0-9]+\)\]",
        "used-token": re.escape("Err(StaleSlotHandoff) Err(StaleSlotHandoff)"),
        # Threads 1 and 2 call each other within one turn, in a group with one slot and with two. Each time
        # the slot is left, confirmed and entered. Thread 2 has had it before.
        "calls": re.escape("[[(Some(1), 5), (Some(2), 8), (Some(1), 11), (Some(2), 14), (None, 16)], "
                           "[(Some(1), 5), (Some(2), 8), (Some(1), 11), (Some(2), 14), (None, 16)]]"),
        "refused-calls": re.escape("Err(InvalidThread) Err(WakePending)"),
        # At most 16 turns of others in a row, whoever began them. In the last case a holder has 16, a cancelled
        # thread one and the holder 16 more. The cancelled thread runs in a break of each of these.
        "debts-after-a-call": re.escape(str([16] * 8 + [48])),
    },
    PRI2: {
        "sweep": re.escape("[Some(1), Some(10), Some(11), Some(12), Some(20)]"),
        # The holder first. Thread 20 is there when the sweep begins and is the most severe.
        "storm-wrong-turn": re.escape("[None, None]"),
        "storm": re.escape(str([[1, 20, 10, 11, 12]] * 2)),
        "storm-without-boost-wrong-turn": re.escape("[None, None]"),
        "storm-without-boost": re.escape(str([[10, 11, 12, 20, 21]] * 2)),
        "levels": re.escape(str([[1, 3, 2]] * 2)),
        # The first wrong turn, whose it was and who had it: thread 20 in the running sweep, and a holder without
        # the level of the one who waits for it.
        "joins-the-sweep": re.escape("[Some((1, 11, 20)), Some((1, 11, 20))]"),
        "holder-below": re.escape("[Some((0, 1, 10)), Some((0, 1, 10))]"),
    },
    OWN_LOCKS: {
        # At every step of CPU 0 the other CPU took turns, and it never had to wait for a lock.
        "own-locks": r"\[{0}\] None".format(", ".join(
            rf'\("{step}", [1-9][0-9]*\)' for step in (
                "spawn", "tick", "sleep and wake", "tick again", "exit", "steal", "reap", "balance"))),
        # A thief holds the queue from which it takes. Only the CPU that is robbed waits for it.
        "robbed": re.escape('Some("steal")'),
        "lock-in-common": re.escape('Some("spawn")'),
        "two-queues": re.escape("LockOrder(LockContextRefused(RunQueue(1)))"),
        "stale-timer": re.escape("Some(StaleHandle) Some(StaleHandle)"),
    },
    FROZEN_NUC03_TESTS[4]: {
        f"{what}-{kind}": re.escape("Some(DuplicateTicketDebit)")
        for what in ("closed-twice", "paid-twice") for kind in ("Whole", "Shared")
    },
    # CPUs are bits in a set of calls: 2 is CPU 1, 4 is CPU 2, 16 is CPU 4, 36 are CPUs 2 and 5.
    SHARED[0]: {
        # Six threads without a cap, four with one slot, six with two. Each writes its registers four times,
        # and each pair passes a turn on eight times.
        "registers": re.escape(str([[4] * 6, [4] * 4, [4] * 6])),
        "turns": re.escape(str([[8] * 3, [8] * 2, [8] * 3])),
        # Nobody is ready, in the table, in a slot or in the count of the group.
        "left": re.escape(str([[0] * 4] * 3)),
        # The group pays for what its threads ran, and every ns that was granted has come.
        "time": re.escape(str([(0, 0)] * 3)),
    },
    SHARED[1]: {
        "early-wake": re.escape("Ok(None) None"),
        "switch-not-said": re.escape("Some(WrongState)"),
        "looks-too-early": re.escape("[None, None, None, None]"),
        "read": re.escape("[7, 7]"),
        "said-before-saved": re.escape("Some(0)"),
    },
    # What the first CPU saw, and then what the second saw.
    SHARED[2]: {
        "claim-and-seat": re.escape("[(true, 0), (false, 1)]"),
        "sleeps-then-woken": re.escape("(None, Ok(Some(0)))"),
        "woken-then-sleeps": re.escape("(Ok(None), Some(1))"),
        "leaves-then-wants": re.escape("(0, Some(2))"),
        "wants-then-leaves": re.escape("(None, 2)"),
    },
    SHARED[3]: {
        "one-slot": re.escape("[(Some(1), 0), (None, 0), (None, 0)]"),
        "passed-on": re.escape("2 (Some(4), 4) (Some(3), 0)"),
        "held-queue": re.escape("Some((None, Some(1))) Some(2)"),
    },
    SHARED[4]: {
        "last-slot": re.escape(str([1] * 12)),
        "one-slot-more": re.escape(str([2] * 12)),
    },
    # 54 threads go, and each time five others are there.
    SHARED[5]: {"found-twice-gone": "270 270 54"},
    SHARED[6]: {
        "refused": re.escape("Some(OutOfMemory) Some(1)"),
        "ran": re.escape(str([*range(2, 18)])),
    },
    IDLE[0]: {
        "sleeps-then-called": re.escape("(None, 2)"),
        "free-then-found": re.escape("(0, Some(1))"),
    },
    IDLE[1]: {
        # As long as nobody answers: each thread that waits, and the first idle CPU of its node.
        "calls-unanswered": re.escape("[(1, 1), (2, 5)]"),
        "calls-answered": re.escape("[]"),
        "two-nodes": re.escape("[36, 4]"),
        "one-call": re.escape("[16, 16]"),
        "leased": re.escape("[(Some(1), None, 0), (None, None, 0)]"),
        "offer-without-memory": re.escape("2 Some(1)"),
        "hidden-wake": re.escape("Some(1) Some(2)"),
    },
    IDLE[2]: {
        # Two idle CPUs call each other at most once each. The free slot calls one of them, which has a thread.
        "full-group": r"[0-2] None 1",
        "free-slot": r"0 Some\(1\)|1 Some\(2\)",
        "call-unanswered": re.escape("[(1, 2)]"),
        "call-answered": re.escape("Some(1) []"),
        # One of the two is called, it takes the thread, and then nothing waits.
        "two-helpers": re.escape("1 Some(1) []"),
    },
}
# Reuse the independent Appendix C expectations for the same test subjects.
G1 = {
    probe.case: {name: re.escape(f"{count} {step} {value}")
                 for name, (count, step, value) in probe.observations.items()}
    for invariant in (25, 34) for probe in g1.PROBES[invariant]
}
SEEDS = {
    LAB[2]: {f"{name} of {kind}": seeds for kind in ("Whole", "Shared")
             for name, seeds in (("churn", 96), ("flood", 8), ("nap", 48))},
    LAB[3]: {"hold of Whole": 24, "hold of Shared": 24, "roam": 24},
    LAB[5]: {"race, Mixed": 192, "race, Crowd": 24},
    LAB[7]: {"race, Holders": 192},
}


def expected_samples(test: str) -> dict[str, str]:
    """What the test has to say: a pattern for each value, or in words what `planted` and `campaign` ask for."""
    samples = OBSERVATIONS.get(test, {}) | G1.get(test, {})
    samples |= {name: "the planted mistake is found by its own check" for name in sorted(CONTROLS.get(test, ()))}
    samples |= {name: f"{seeds} seeds without a fault that reach each class"
                for name, seeds in SEEDS.get(test, {}).items()}
    floors = {FINALIZERS[0]: ("cleanup", "cleanup-full"), FINALIZERS[5]: ("cpus-1", "cpus-4"),
              FINALIZERS[7]: ("cpus-1", "cpus-4")}
    return samples | {name: "seeds without a fault, each count above its floor" for name in floors.get(test, ())}


def planted(test: str, line: str) -> tuple[str, str] | None:
    """Keep the seed, the check that fired and the numbers that it names. The line itself is not kept."""
    if test == FINALIZERS[6]:
        match = re.fullmatch(r"Simulated control ([A-Za-z]+): ([14]) CPUs, seed (1?[0-9]), (.+)", line)
        words = CLEANUPS.get(match[1]) if match else None
        if not words or words not in match[4]:
            return None
        return f"{match[1]} on {match[2]}", f"seed {match[3]}"
    match = re.fullmatch(r"Simulated control ([^:]+): seed (0|[1-9][0-9]?), (.+)", line)
    if not match or test not in CONTROLS:
        return None
    name, seed, detail = match.groups()
    if test == LAB[4]:
        fault = re.fullmatch(
            r'Divergence \{ oracle: ([A-Za-z]+), step: ([0-9]+), cpu: ([0-9]+), detail: ".+" \}',
            detail,
        )
        if int(seed) >= 8 or not fault:
            return None
        oracle, step, cpu = fault.groups()
        key = f"{name}/{oracle}"
        return (key, f"seed {seed} step {step} cpu {cpu}") if key in JUDGES else None
    if test == FINALIZERS[1]:
        late = re.fullmatch(r"late: ([0-9]+) is after ([0-9]+), Region \{.+\}", detail)
        if name in ("Sleepy", "Early") and late and int(late[1]) > int(late[2]):
            return name, f"seed {seed} late {int(late[1]) - int(late[2])} ns"
        above = re.fullmatch(r"above the ceiling by ([0-9]+) tenths of a ns", detail)
        if name == "Long" and above and int(above[1]) > 10 * 500_000:
            return name, f"seed {seed} ahead {above[1]} tenths"
        if name == "Lazy" and detail == "an idle CPU leaves cleanup waiting":
            return name, f"seed {seed} idle"
        return None
    if name not in RACES or int(seed) >= 32:
        return None
    fault = re.fullmatch(RACES[name], detail)
    # `Unsaid` names CPUs as a set of up to 128 bits.
    if not fault or any(len(field or "") > 39 for field in fault.groups()):
        return None
    n = {field: int(number) for field, number in fault.groupdict().items() if number}
    # A lost refill may also strand a sleeper. Only the accounting
    # oracle establishes that time actually went missing.
    if name == "Grant" and (n["granted"] <= n["left"] or n["run"] != n["billed"]):
        return None
    if name == "Mask" and n["locks"] <= 1:
        return None
    if name == "Slot" and n["run"] <= n["cap"]:
        return None
    if name == "Switched" and n["cpu"] == n["owner"]:
        return None
    if name == "Kept" and n["generation"] != n["after"] + 1:
        return None
    # The CPU of the region sleeps, and nobody has told it.
    if name == "Rest" and n["home"] != n["cpu"]:
        return None
    # A wake that nobody told the scheduler leaves its count too low, and one too many too high. A thread that may
    # not sleep although its count is right was woken once more than anybody says.
    if name in ("Unheard", "Twice"):
        if "refused" in n:
            too_low, too_high = False, n["refused"] == n["wakes"]
        else:
            count = n.get("count", n.get("blocks"))
            too_low, too_high = count < n["wakes"], count > n["wakes"]
        if not (too_low if name == "Unheard" else too_high):
            return None
    return name, " ".join((f"seed {seed}", *(f"{field} {number}" for field, number in n.items())))


def unique_tally(pairs: list[tuple[str, int]]) -> dict[str, int]:
    counts = dict(pairs)
    if len(counts) != len(pairs):
        raise ValueError("duplicate tally")
    return counts


def campaign(test: str, line: str) -> tuple[str, str] | None:
    if test == FINALIZERS[0]:
        result = re.fullmatch(
            r"Simulated: ([0-9]+) cleanups in time, ([0-9]+) refused, "
            r"the tightest took ([0-9]+) thousandths of its window", line,
        )
        if result:
            done, refused, tightest = map(int, result.groups())
            if min(done, refused) > 10_000 and 900 < tightest <= 1000:
                return "cleanup", f"{done} {refused} {tightest}"
        result = re.fullmatch(
            r"Simulated: with full accounts ([0-9]+) cleanups in time, "
            r"the tightest took ([0-9]+) thousandths of its window", line,
        )
        if result:
            done, tightest = map(int, result.groups())
            if done > 2_000 and 900 < tightest <= 1000:
                return "cleanup-full", f"{done} {tightest}"
        return None
    if test in (FINALIZERS[5], FINALIZERS[7]):
        seeds, kind, least = (
            (r"seeds 0 to 59, no wait above [0-9]+", "Tally",
             {"closed": 1000, "in_slices": 500, "no_time": 100, "no_money": 100})
            if test == FINALIZERS[5]
            else ("seeds 0 to 79", "Seen",
                  {"cleaned": 1000, "refused": 20, "beside": 500, "idle": 100, "looks": 100, "no_memory": 100})
        )
        result = re.fullmatch(rf"Simulated: ([14]) CPUs, {seeds}: {kind} \{{ (.+) \}}", line)
        if not result:
            return None
        try:
            counts = unique_tally([(name, int(n)) for name, n in re.findall(r"([a-z_]+): ([0-9]+)", result[2])])
        except ValueError:
            return None
        if any(counts.get(name, 0) <= n for name, n in least.items()):
            return None
        # With one CPU nothing can move, and with four a campaign without moves shows nothing about them.
        if "moved" not in counts or (counts["moved"] > 100) != (result[1] == "4"):
            return None
        return f"cpus-{result[1]}", " ".join(f"{name}={counts[name]}" for name in (*least, "moved"))
    match = re.fullmatch(r"Simulated ([^:]+): ([1-9][0-9]*) seeds, (.+)", line)
    if not match:
        return None
    name, seeds, tally = match.groups()
    if SEEDS.get(test, {}).get(name) != int(seeds):
        return None
    if test in (LAB[5], LAB[7]):
        fields = re.fullmatch(r"Tally \{ counts: (\{[^{}]+\}), (.+) \}", tally)
        if not fields:
            return None
        tally = fields[1]
    try:
        counts = json.loads(tally, object_pairs_hook=unique_tally)
    except (ValueError, RecursionError):
        return None
    if not isinstance(counts, dict) or any(type(v) is not int or v < 0 for v in counts.values()):
        return None
    if test not in (LAB[5], LAB[7]) and counts.get("completed seed") != int(seeds):
        return None
    due = ["switch"]
    if test == LAB[3]:
        due.append("turn of an overdue group")
        if name == "roam":
            due.extend(("thread sent where its group runs", "thread sent where its group has none"))
    if test == LAB[5]:
        due.extend(("thread that changes its CPU", "no free slot",
                    "call that fits its thread", "call beside another one for its thread"))
        if name == "race, Mixed":
            due.extend((
                "wake before the block", "call that goes straight on", "call that waits for a dispatch",
                "slot left in two steps", "slot left after the next dispatch",
                "slot left a second time", "slot with a new thread",
                "refused by a full inbox", "budget spent", "no memory", "goes on without memory", "region refused",
                "region without a place", "region that takes its place along",
                "region cleaned by its own CPU", "region cleaned by another CPU",
                "region left half clean", "region left half clean while its CPU sleeps",
            ))
    if test == LAB[7]:
        due.extend(("no free slot", "lock holder waits for a slot"))
    if any(not counts.get(key) for key in due):
        return None
    return name, f"{seeds} seeds " + " ".join(f"{key}={counts[key]}" for key in due)


def difference(pattern: str, value: str) -> str:
    """What was expected and what came. For a fixed value also the first place where they differ."""
    literal, seen = re.sub(r"\\(.)", r"\1", pattern), value[:400]
    if re.search(r"\\\w|(?<!\\)[][.^$*+?{}|()]", pattern):
        return f"expected the pattern {pattern}, saw {seen}"
    shorter = min(len(literal), len(value))
    at = next((n for n in range(shorter) if literal[n] != value[n]), shorter)
    return f"expected {literal}, saw {seen}, first different at character {at}"


def observations(output: str, test: str, run: str) -> tuple[dict[str, str], str | None]:
    rows = {}
    in_test = False
    for line in output.splitlines():
        if line.startswith(("---- ", "successes:", "failures:", "test result:")):
            in_test = line == f"---- {test} stdout ----"
        tag = line.lstrip().partition(" ")[0]
        if tag in ("wake", "row=g1-observation"):
            patterns = (OBSERVATIONS if tag == "wake" else G1).get(test, {})
            fields = line.split(" ", 3)
            if len(fields) != 4 or fields[1] != run or fields[2] not in patterns:
                return rows, "unbound observation"
            name, value = fields[2:]
            if not re.fullmatch(patterns[name], value):
                return rows, f"wrong observation {name}: {difference(patterns[name], value)}"
        elif line.lstrip().startswith("Simulated control"):
            try:
                found = planted(test, line)
            except ValueError:
                found = None
            if not found:
                return rows, "wrong planted fault or seed in " + line.lstrip().partition(":")[0][:80]
            name, value = found
        elif line.lstrip().startswith("Simulated ") or (line.lstrip().startswith("Simulated:") and test in FINALIZERS):
            try:
                found = campaign(test, line)
            except ValueError:
                found = None
            if not found:
                return rows, "wrong campaign or incomplete coverage in " + line.lstrip().partition(":")[0][:80]
            name, value = found
        else:
            continue
        if not in_test or name in rows:
            return rows, f"misplaced or duplicate observation {name}"
        # Replay the complete diagnostic, including coverage counts outside the
        # required subset. Keep worker dumps and arbitrary tally keys private.
        if line.startswith("Simulated "):
            value += " sha256 " + hashlib.sha256(line.encode()).hexdigest()
        rows[name] = value
    return rows, None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def source_tree() -> str | None:
    """The committed tree that this checkout holds unchanged. An export has no repository to ask, so whoever made
    it names its tree."""
    if not (ROOT / ".git").exists():
        tree = os.environ.get("FOS_SOURCE_TREE", "")
        return tree if re.fullmatch("[a-f0-9]{40}", tree) else None
    try:
        def git(*args):
            return subprocess.check_output(
                ["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL, text=True, timeout=20,
            ).strip()

        if Path(git("rev-parse", "--show-toplevel")).resolve() != ROOT:
            return None
        tree = git("rev-parse", "HEAD^{tree}")
        if not git("status", "--porcelain") and tree == git("rev-parse", "HEAD^{tree}"):
            return tree
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def strip_rust_comments_and_literals(source: str) -> str:
    """Strip // comments, nested /* */ comments, string/raw-string literals, and char literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch in ("r", "b") and (
            (ch == "r" and (nxt == '"' or nxt == "#"))
            or (ch == "b" and nxt == "r" and i + 2 < n and source[i + 2] in ('"', "#"))
        ):
            start = i + (2 if ch == "b" else 1)
            hashes = 0
            while start + hashes < n and source[start + hashes] == "#":
                hashes += 1
            if start + hashes < n and source[start + hashes] == '"':
                out.append('""')
                i = start + hashes + 1
                closing = '"' + "#" * hashes
                end = source.find(closing, i)
                if end == -1:
                    out.extend("\n" for c in source[i:] if c == "\n")
                    break
                out.extend("\n" for c in source[i:end] if c == "\n")
                i = end + len(closing)
                continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and source[i + 1] == "\\":
                end = source.find("'", i + 2)
                if end != -1 and end - i <= 8:
                    out.append("' '")
                    i = end + 1
                    continue
            elif i + 2 < n and source[i + 2] == "'":
                out.append("' '")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_unsafe_hygiene(crate_dir: Path) -> list[str]:
    """Static FOS-INV-01 check: `fos-nucleus-sched` must remain `#![no_std]` and
    `#![forbid(unsafe_code)]` with zero `unsafe` blocks or fns in `src/`."""
    errors: list[str] = []
    lib_rs = crate_dir / "src" / "lib.rs"
    if not lib_rs.is_file():
        return [f"missing {lib_rs}"]
    lib_cleaned = strip_rust_comments_and_literals(lib_rs.read_text(encoding="utf-8"))
    if "#![no_std]" not in lib_cleaned:
        errors.append("src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in lib_cleaned:
        errors.append("src/lib.rs missing #![forbid(unsafe_code)]")
    unsafe_re = re.compile(r"\bunsafe\b")
    for rs in sorted((crate_dir / "src").rglob("*.rs")):
        cleaned = strip_rust_comments_and_literals(rs.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            code = line.replace("#![forbid(unsafe_code)]", "")
            if unsafe_re.search(code):
                rel = rs.relative_to(crate_dir / "src")
                errors.append(f"{rel}:{lineno}: unexpected unsafe token")
    return errors


def list_binary_tests(bin_path: Path) -> tuple[int, list[str]]:
    proc = subprocess.run(
        [str(bin_path), "--list"],
        cwd=str(ROOT),
        capture_output=True,
        check=False,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    lines = [line for line in out.splitlines() if line]
    names = [line.removesuffix(": test") for line in lines if line.endswith(": test")]
    plural = "test" if len(names) == 1 else "tests"
    if (err or len(lines) != len(names) + 1
            or lines[-1] != f"{len(names)} {plural}, 0 benchmarks"):
        return 1, names
    return proc.returncode, names


def run_single_test(
    bin_path: Path, test_name: str, canary: str, run: str
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["FOS_NUC03_CANARY"] = canary
    env["FOS_NUC03_RUN"] = run
    env["FOS_G1_RUN"] = run
    proc = subprocess.run(
        [str(bin_path), "--exact", test_name, "--show-output"],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=900 if test_name in LAB or test_name in FINALIZERS else 120,
    )
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    return proc.returncode, out, err


def parse_passed_one(stdout: str, test_name: str, total: int) -> bool:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    # libtest may announce a slow test once, before its terminal line.
    if len(lines) > 1 and lines[1] == f"test {test_name} has been running for over 60 seconds":
        lines.pop(1)
    terminals = [line for line in lines if line.startswith("test ")]
    summary = (
        r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
        rf"{total - 1} filtered out; finished in [0-9]+(?:\.[0-9]+)?s"
    )
    return (
        len(lines) >= 3
        and lines[0] == "running 1 test"
        and sum(line.startswith("running ") for line in lines) == 1
        and terminals == [f"test {test_name} ... ok", lines[-1]]
        and lines[1] == terminals[0]
        and not any(line.startswith("failures:") for line in lines)
        and [line for line in lines if line.startswith("---- ")] in ([], [f"---- {test_name} stdout ----"])
        and re.fullmatch(summary, lines[-1]) is not None
    )


def plain(text: str) -> str:
    """Words of a test for the report: one line of printable ASCII, not long, and only the last part of a
    path. A path with a blank in it keeps what stands between the blank and its next slash."""
    text = re.sub(r"/(?:[^/\s'\"`]+/)+", ".../", re.sub(r"[^ -~]", " ", text))
    return " ".join(text.split())[:400]


def panicked(output: str) -> dict[str, Any]:
    """What the first failing check says: its place, the two values that differ, and of a campaign the seed, the
    oracle, the step and the CPU. Only for output without the canary."""
    found = re.search(
        r"^thread '[^'\n]*'(?: \([0-9]+\))? panicked at (?:[^\n]*/)?(\w+/\w+\.rs:[0-9]+):[0-9]+:\n"
        r"(.*?)(?=^note: |^stack backtrace:|^thread '|^---- |^failures:|\Z)",
        output, re.M | re.S,
    )
    if not found:
        return {}
    body = found[2]
    words, _, values = body.partition("\n  left: ")
    said: dict[str, Any] = {"at": found[1], "said": plain(words)}
    if values:
        left, _, right = values.partition("\n right: ")
        said |= {"left": plain(left), "right": plain(right)}
    if seed := re.search(r"\bseed ([0-9]{1,20})\b", words):
        said["seed"] = int(seed[1])
    if first := re.search(
        r"\bDivergence \{ oracle: ([A-Za-z]+), step: ([0-9]{1,20}), cpu: ([0-9]{1,20}), detail: ", body,
    ):
        said |= {"oracle": first[1], "step": int(first[2]), "cpu": int(first[3])}
    return said


def zero_results(stdout: str, total: int) -> bool:
    """An empty selection cannot excuse a subsequent failure or a foreign result."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return True
    return (
        lines[:-1] == ["running 0 tests", "successes:", "successes:"]
        and re.fullmatch(
            r"test result: ok\. 0 passed; 0 failed; 0 ignored; 0 measured; "
            rf"{total} filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
            lines[-1],
        ) is not None
    )


def check_program(path: Path | None, roster: tuple[str, ...]) -> dict[str, Any]:
    """Check one program's inventory without retaining untrusted output or paths."""
    check = {
        "status": "did-not-run", "missing": list(roster), "unexpected": 0, "duplicates": [],
        "discovered": 0, "binary_sha256": None, "available": [],
    }
    if path is None or not path.is_file():
        return check
    try:
        check["binary_sha256"] = sha256_file(path)
        rc, names = list_binary_tests(path)
    except (OSError, subprocess.TimeoutExpired):
        return check
    counts = Counter(names)
    check["discovered"] = len(names)
    check["available"] = [t for t in roster if counts[t] == 1]
    check["missing"] = [t for t in roster if counts[t] == 0]
    check["duplicates"] = [t for t in roster if counts[t] > 1]
    check["unexpected"] = sum(n for name, n in counts.items() if name not in roster)
    if rc or check["duplicates"] or check["unexpected"]:
        check["status"] = "failed"
    elif not check["missing"]:
        check["status"] = "passed"
    return check


ATTEMPTS = (1, 2)


def attempted(status: str, reason: str | None, **more: Any) -> dict[str, Any]:
    """One test in one process: its result, why it is not a pass, and what the test said about that."""
    return {"status": status, "reason": reason, "said": {}, "observations": {}, "elapsed_ms": 0, "leaked": False} | more


def run_attempt(path: Path, test: str, total: int, canary: str, subject: str) -> dict[str, Any]:
    begun = time.monotonic()
    try:
        rc, out, err = run_single_test(path, test, canary, subject)
        finished = True
    except (OSError, subprocess.TimeoutExpired) as error:
        # TimeoutExpired retains partial output even if the test never
        # returned a result. Keep a known leak or failure visible.
        out, err = (
            val.decode("utf-8", errors="replace") if isinstance(val, bytes) else (val or "")
            for val in (getattr(error, "stdout", None), getattr(error, "stderr", None))
        )
        rc, finished = 0, False
    more = {"elapsed_ms": int((time.monotonic() - begun) * 1000)}
    if canary in out or canary in err:
        # Nothing of this output goes into the report.
        return attempted("failed", "redaction canary leaked", leaked=True, **more)
    if not finished:
        if f"test {test} ... FAILED" in out + err:
            return attempted("failed", "failed before timeout", said=panicked(out), **more)
        return attempted("did-not-run", "did not finish", **more)
    more["observations"], why = observations(out, test, subject)
    if why or rc or err:
        ended = f"exit {rc}" if rc else "words on stderr" if err else None
        return attempted("failed", ", ".join(filter(None, (ended, why))), said=panicked(out), **more)
    if zero_results(out, total):
        return attempted("did-not-run", "zero results", **more)
    if not parse_passed_one(out, test, total):
        return attempted("failed", "invalid libtest result", said=panicked(out), **more)
    if missing := sorted(expected_samples(test).keys() - more["observations"].keys()):
        return attempted("did-not-run", f"absent {missing[0]}", **more)
    return attempted("passed", None, **more)


def verdict(failed: bool, missing: bool, tree: str | None) -> tuple[str, int]:
    """A run that nobody can tie to a committed tree says nothing about one, however good it looks."""
    if failed:
        return "failed", 1
    if missing or tree is None:
        return "did-not-run", 2
    return "passed", 0


def evaluate(
    bin_path: Path,
    lib_bin: Path | None = None,
    events_out: Path | None = None,
    crate_dir: Path = CRATE_DIR,
    tree: str | None = None,
    finalizers_bin: Path | None = None,
    lab_bin: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    run_id = f"nuc03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC03_{uuid.uuid4().hex[:10]}"
    hygiene_errors = check_unsafe_hygiene(crate_dir)
    gaps: list[str] = []

    if tree is None:
        tree = source_tree()
    if tree is None:
        gaps.append("no committed source tree")
    paths = {"nuc03": bin_path, "finalizers": finalizers_bin, "nuc03_smp_lab": lab_bin}
    owners = {test: name for name, tests in PROGRAMS.items() for test in tests}
    checks = {name: check_program(paths[name], tests) for name, tests in PROGRAMS.items()}
    for name, check in checks.items():
        base = ROOT / "crates/lab/fos-fuzz" if name == "nuc03_smp_lab" else crate_dir
        fixture = base / "tests" / f"{name}.rs"
        check["fixture_sha256"] = sha256_file(fixture) if fixture.is_file() else None
        if not check["fixture_sha256"] and check["status"] != "failed":
            check["status"] = "did-not-run"
        if check["status"] != "passed":
            gaps.append(f"{name} inventory or fixture {check['status']}")
    lib_inventory = check_program(lib_bin, SCHED_LIB_TESTS) if lib_bin is not None else {"status": "skipped"}
    lib_check = lib_inventory["status"]
    if lib_check not in ("passed", "skipped"):
        gaps.append(f"lib target listing {lib_check}")

    # Both attempts of each test, in order.
    runs: dict[str, list[dict[str, Any]]] = {}
    for test_name, program in owners.items():
        path = paths[program]
        if path is None or test_name not in checks[program]["available"]:
            reason = f"missing test in binary: {test_name}"
            runs[test_name] = [attempted("did-not-run", reason) for _ in ATTEMPTS]
            continue
        total = len(PROGRAMS[program])
        runs[test_name] = [run_attempt(path, test_name, total, canary, f"{run_id}-{n}") for n in ATTEMPTS]
        first, second = runs[test_name]
        before, after = first["observations"], second["observations"]
        different = next((name for name in before if name in after and before[name] != after[name]), None)
        if different is not None and second["status"] != "failed":
            second["status"], second["reason"] = "failed", f"replay diverged at {different}"
            second["said"] = {"left": after[different], "right": before[different]}

    for program, path in paths.items():
        check = checks[program]
        if path is None or not check["binary_sha256"]:
            continue
        try:
            changed = check["binary_sha256"] != sha256_file(path)
        except OSError:
            changed = True
        if changed:
            gaps.append(f"{program} changed between listing and replay")
            check["status"] = "failed"
    target = f"{platform.machine()}-{platform.system().lower()}"
    events: list[dict[str, Any]] = []
    cases: list[dict[str, Any]] = []
    for row in FROZEN_ROWS:
        program = owners[row["tests"][0]]
        check = checks[program]
        bound = {
            "run": run_id, "case": row["case"], "unit": row["unit"], "tree": tree, "target": target,
            "evidence_class": "Simulated", "program": program, "binary_sha256": check["binary_sha256"],
            "fixture_sha256": check["fixture_sha256"],
        }
        # A step for each test of the case in each attempt, then the event that ends the case.
        steps = [
            bound | {
                "event": "step", "attempt": attempt, "step": step, "test": test,
                "expected": {"result": "passed", "observations": expected_samples(test)},
                "observed": {"result": result["status"], "observations": result["observations"]},
                "status": result["status"], "reason": result["reason"], "leaked_canary": result["leaked"],
                "elapsed_ms": result["elapsed_ms"],
                "first_divergence": None if result["status"] == "passed"
                else {"attempt": attempt, "step": step, "test": test,
                      "reason": result["reason"], "said": result["said"]},
                "replay_cmd": f'FOS_NUC03_RUN={run_id}-{attempt} FOS_G1_RUN={run_id}-{attempt} '
                              f'"${program.upper()}_BIN" --exact {test} --show-output',
            }
            for attempt in ATTEMPTS
            for step, test in enumerate(row["tests"], start=1)
            for result in (runs[test][attempt - 1],)
        ]
        # A failure says more about a case than something that did not run.
        worst = next((s for status in ("failed", "did-not-run") for s in steps if s["status"] == status), None)
        row_status, first_div = (worst["status"], worst["first_divergence"]) if worst else ("passed", None)
        if check["status"] == "failed":
            row_status = "failed"
            first_div = first_div or {"reason": f"{program} invalid inventory or changed binary"}
        elif not check["fixture_sha256"]:
            row_status = row_status if row_status == "failed" else "did-not-run"
            first_div = first_div or {"reason": f"{program} missing fixture"}
        cases.append(bound | {
            "event": "case",
            "seeded_controls": list(row["seeded_controls"]),
            "expected": row["expected"],
            "observed": {"steps": len(steps), "passed": sum(s["status"] == "passed" for s in steps),
                         "observations": sum(len(s["observed"]["observations"]) for s in steps)},
            "status": row_status,
            "reason": first_div and first_div["reason"],
            "first_divergence": first_div,
            "leaked_canary": any(s["leaked_canary"] for s in steps),
            "elapsed_ms": sum(s["elapsed_ms"] for s in steps),
            "replay_cmd": " && ".join(s["replay_cmd"] for s in steps),
        })
        events += [*steps, cases[-1]]

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        with events_out.open("x", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    expected_cases = tuple(r["case"] for r in FROZEN_ROWS)
    seen_cases = Counter(ev["case"] for ev in cases)
    missing_cases = sorted(set(expected_cases) - set(seen_cases))
    unexpected_cases = sorted(set(seen_cases) - set(expected_cases))
    duplicate_cases = sorted(c for c, n in seen_cases.items() if n > 1)

    passed, failed, unrun = (
        sum(ev["status"] == status for ev in cases) for status in ("passed", "failed", "did-not-run"))
    missing_tests = sorted(t for c in checks.values() for t in c["missing"])
    duplicate_tests = sorted(t for c in checks.values() for t in c["duplicates"])
    unexpected_tests = sum(c["unexpected"] for c in checks.values())
    frozen = Counter(t for roster in PROGRAMS.values() for t in roster)
    mapped = Counter(t for row in FROZEN_ROWS for t in row["tests"])
    if (mapped != frozen or frozen.total() != len(owners)
            or any(len({owners[t] for t in row["tests"]}) != 1 for row in FROZEN_ROWS)):
        gaps.append("inconsistent mapping of test programs to rows")
        failed_mapping = True
    else:
        failed_mapping = False

    hard_errors = (
        failed > 0
        or failed_mapping
        or any(c["status"] == "failed" for c in checks.values())
        or bool(hygiene_errors)
        or bool(unexpected_tests)
        or bool(duplicate_tests)
        or bool(unexpected_cases)
        or bool(duplicate_cases)
        or lib_check == "failed"
    )
    incomplete = (unrun > 0 or bool(missing_tests) or bool(missing_cases)
                  or lib_check == "did-not-run" or passed != len(FROZEN_ROWS))
    status, rc = verdict(hard_errors, incomplete, tree)

    summary = {
        "run": run_id,
        "tree": tree,
        "target": target,
        "embedding": "Simulated",
        "evidence_class": "Simulated+Static",
        "programs": checks,
        "cases_expected": len(FROZEN_ROWS),
        "cases_total": len(cases),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": unrun,
        "frozen_tests_expected": frozen.total(),
        "frozen_tests_discovered": sum(c["discovered"] for c in checks.values()),
        "missing": missing_cases,
        "unexpected": unexpected_cases,
        "duplicates": duplicate_cases,
        "missing_tests": missing_tests,
        "unexpected_tests": unexpected_tests,
        "duplicate_tests": duplicate_tests,
        "observations_expected_per_run": sum(len(expected_samples(t)) for t in owners),
        "planted_faults_expected_per_run": sum(map(len, CONTROLS.values())),
        "planted_faults_replayed": sum(
            len(controls) for test, controls in CONTROLS.items()
            if checks[owners[test]]["status"] == "passed" and all(r["status"] == "passed" for r in runs[test])
        ),
        "unsafe_hygiene": "clean" if not hygiene_errors else "failed",
        "hygiene_errors": hygiene_errors,
        "lib_target_inventory": lib_inventory,
        "gaps": gaps,
        "qualifies_native_qemu": False,
        "status": status,
        "events": events,
    }
    return rc, summary


# What the four units print when all is well, for the self-test.
SAID = {
    DEJ1: [
        "order [[13, 8, 11, 1, 6, 7, 5, 4, 9, 3, 2, 12, 10], [13, 8, 11, 1, 6, 7, 5, 4, 9, 3, 2, 12, 10]]",
        "wrong-lane Some((4, 6, 7))",
        "lent-level [[(8500000, 1500000), (10000000, 0), (9500000, 500000), (8500000, 1500000)], "
        "[(8500000, 1500000), (10000000, 0), (9500000, 500000), (8500000, 1500000)]]",
        "debt-Whole [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 2, 26, 1]",
        "debt-Shared [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 2, 26, 1]",
        "cancel-steps [Some(1), Some(1), Some(4)]", "claims [0, 0, 0, 0, 1, 1, 0, 1, 1, 2]",
    ],
    HTX4: [
        "parts [[25600, 25600, 25600, 25600], [25600, 25600, 25600, 25600]]", "service [80, 80]",
        "turns [[100, 90, 110, 99], [100, 100, 100, 100]]",
        "wrong-weight [[150, 140, 160, 149], [150, 150, 150, 150]]",
    ],
    GRU5: [
        "planted [RelinquishingSlotOccupied(1, 0), SlotExclusivityViolation(1, 0), SlotOwnershipMismatch(1, 0)]",
        "planted-thread [DuplicateRunnableInstance(2), RunningCpuMismatch(1), RunningCpuMismatch(2), "
        "QueueMetadataMismatch(2), ThreadRunningOnTwoCpus(1), LeakedRunQueueLock(1), FinalizerAccount(1)]",
        "generations 1 2 3",
        "refused Err(SlotBusy) Err(StaleSlotHandoff) [StaleSlotHandoff, StaleSlotHandoff]", "taken Some(2)",
        "siblings [(Some(1), 1), (Some(2), 2), (Some(1), 3), (Some(2), 4)]",
        "used-token Err(StaleSlotHandoff) Err(StaleSlotHandoff)",
        "calls [[(Some(1), 5), (Some(2), 8), (Some(1), 11), (Some(2), 14), (None, 16)], "
        "[(Some(1), 5), (Some(2), 8), (Some(1), 11), (Some(2), 14), (None, 16)]]",
        "refused-calls Err(InvalidThread) Err(WakePending)",
        "debts-after-a-call [16, 16, 16, 16, 16, 16, 16, 16, 48]",
    ],
    PRI2: [
        "sweep [Some(1), Some(10), Some(11), Some(12), Some(20)]",
        "storm-wrong-turn [None, None]", "storm [[1, 20, 10, 11, 12], [1, 20, 10, 11, 12]]",
        "storm-without-boost-wrong-turn [None, None]",
        "storm-without-boost [[10, 11, 12, 20, 21], [10, 11, 12, 20, 21]]", "levels [[1, 3, 2], [1, 3, 2]]",
        "joins-the-sweep [Some((1, 11, 20)), Some((1, 11, 20))]", "holder-below [Some((0, 1, 10)), Some((0, 1, 10))]",
    ],
    OWN_LOCKS: [
        'own-locks [("spawn", 3), ("tick", 7), ("sleep and wake", 12), ("tick again", 16), ("exit", 20), '
        '("steal", 24), ("reap", 25), ("balance", 30)] None',
        'robbed Some("steal")', 'lock-in-common Some("spawn")',
        "two-queues LockOrder(LockContextRefused(RunQueue(1)))", "stale-timer Some(StaleHandle) Some(StaleHandle)",
    ],
    FROZEN_NUC03_TESTS[4]: [
        "closed-twice-Whole Some(DuplicateTicketDebit)", "paid-twice-Whole Some(DuplicateTicketDebit)",
        "closed-twice-Shared Some(DuplicateTicketDebit)", "paid-twice-Shared Some(DuplicateTicketDebit)",
    ],
    SHARED[0]: [
        "registers [[4, 4, 4, 4, 4, 4], [4, 4, 4, 4], [4, 4, 4, 4, 4, 4]]", "turns [[8, 8, 8], [8, 8], [8, 8, 8]]",
        "left [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]]", "time [(0, 0), (0, 0), (0, 0)]",
    ],
    SHARED[1]: [
        "early-wake Ok(None) None", "switch-not-said Some(WrongState)", "looks-too-early [None, None, None, None]",
        "read [7, 7]", "said-before-saved Some(0)",
    ],
    SHARED[2]: [
        "claim-and-seat [(true, 0), (false, 1)]", "sleeps-then-woken (None, Ok(Some(0)))",
        "woken-then-sleeps (Ok(None), Some(1))", "leaves-then-wants (0, Some(2))", "wants-then-leaves (None, 2)",
    ],
    SHARED[3]: [
        "one-slot [(Some(1), 0), (None, 0), (None, 0)]", "passed-on 2 (Some(4), 4) (Some(3), 0)",
        "held-queue Some((None, Some(1))) Some(2)",
    ],
    SHARED[4]: [
        "last-slot [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]", "one-slot-more [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]",
    ],
    SHARED[5]: ["found-twice-gone 270 270 54"],
    SHARED[6]: ["refused Some(OutOfMemory) Some(1)", "ran [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]"],
    IDLE[0]: ["sleeps-then-called (None, 2)", "free-then-found (0, Some(1))"],
    IDLE[1]: [
        "calls-unanswered [(1, 1), (2, 5)]", "calls-answered []", "two-nodes [36, 4]", "one-call [16, 16]",
        "leased [(Some(1), None, 0), (None, None, 0)]", "offer-without-memory 2 Some(1)", "hidden-wake Some(1) Some(2)",
    ],
    IDLE[2]: [
        "full-group 1 None 1", "free-slot 1 Some(2)", "call-unanswered [(1, 2)]", "call-answered Some(1) []",
        "two-helpers 1 Some(1) []",
    ],
    LAB[6]: [
        "answers-refused unborn spawn-twice given one-cpu kept taken count count-elsewhere blocks-elsewhere "
        "blocks wake-seen asleep no-limit-asleep needs-no-inbox lives grant-in-time full-inbox exits ended "
        "grant-too-late ends-twice reaped-early gone no-limit spent-elsewhere throttled throttled-wake spent "
        "granted spent-twice beside",
    ],
}


# What a campaign of the lab prints when its judge finds a fault, for the self-test.
FAILED = """Simulated words before it

thread 'main' (12345) panicked at crates/lab/fos-fuzz/tests/nuc03_smp_lab.rs:98:9:
assertion `left == right` failed: churn of Whole seed 7: {}
  left: Some(Divergence { oracle: Order, step: 41, cpu: 1, detail: "runs 1 before 3" })
 right: None"""


def make_mock_bin(path: Path, body: str) -> Path:
    fixture = f"""#!/usr/bin/env python3
import os
def refuse(t, said):
    # What libtest prints for a test that fails.
    print("running 1 test")
    print("test", t, "... FAILED")
    print("\\nfailures:\\n\\n----", t, "stdout ----")
    print(said)
    print("note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace")
    print("\\n\\nfailures:\\n   ", t)
    print("\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.01s")
    raise SystemExit(101)
def report(t, omit=False, wrong=False, other=False):
    print("running 1 test")
    print("test", t, "... ok")
    rows = []
    if t == {WAKE!r}:
        rows = [
            "idle Some(0) Some(0) 2", "preempt Some(0) Some(0) 2",
            "cache Some(1) Some(1) 2", "node Some(2) Some(2) 2",
            "lease Some(2) Some(2) 2", "far Some(0) None 2", "last Some(0) None 2",
            "pin Some(0) None 2", "boost Some(0) Some(0) 2",
            "duplicate 1 Err(RunningThreadStillQueued(10))",
            "wrong-lease Err(LeaseMismatch(3, 2))",
            "full-1 Err(InboxFull) true", "full-2 Err(InboxFull) true",
        ]
        if not omit:
            rows.append("lost 2 Ok(())" if wrong else "lost 2 Err(LostRunnableInstance(2))")
    if t == {SMP!r}:
        rows = ["dropped 1 3", "double 1", "counter true true"]
    rows += {SAID!r}.get(t, [])
    if other:
        rows = [row.replace("generations 1 2 3", "generations 4 5 6") for row in rows]
    invariants = []
    if t == {FROZEN_NUC03_TESTS[4]!r}:
        for cpu in ("Whole", "Shared"):
            for priority in (7, 6, 2):
                times = "45499990,5000000,40499990" if priority == 2 else "8000006,5000000,3000006"
                invariants.append(f"cleanup-{{cpu}}-{{priority}} 10 0 {{times}},10,FinalizerOvercommitted")
    if t == {FROZEN_NUC03_TESTS[7]!r}:
        invariants = [
            "donation-cost 1 0 50,7,1500000,1500000",
            "donation 2 0 true,false,0,500000,1500000,true",
            "donation-throttle 3 3 Err(DonatedBudgetThrottled(50))",
        ]
    if rows or invariants:
        print("successes:")
        print("----", t, "stdout ----")
        for row in rows:
            print("wake", os.environ["FOS_NUC03_RUN"], row)
        for row in invariants:
            print("row=g1-observation", os.environ["FOS_G1_RUN"], row)
        print("successes:")
        print("   ", t)
    print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {len(FROZEN_NUC03_TESTS) - 1} filtered out; finished in 0.01s")
"""
    path.write_text(fixture + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def told(summary: dict[str, Any], test: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The steps of one test and the event that ends its case."""
    steps = [e for e in summary["events"] if e["event"] == "step" and e["test"] == test]
    end, = (e for e in summary["events"] if e["event"] == "case" and e["case"] == steps[0]["case"])
    return steps, end


def run_self_test() -> int:
    """Negative-control verification of the harness itself using temp mock binaries."""
    if not __debug__:
        raise RuntimeError("self-test requires Python assertions")
    with tempfile.TemporaryDirectory(
        prefix="nuc03-selftest-", dir=os.getenv("BIG_SCRATCH") or None
    ) as td:
        tmp = Path(td)
        # Positive + planted-negative checks for `check_unsafe_hygiene` (including `//`-in-string,
        # commented attributes, and nested `src/` subdirectories).
        assert not check_unsafe_hygiene(CRATE_DIR)
        bad_crate = tmp / "bad_hygiene"
        (bad_crate / "src" / "sub").mkdir(parents=True)
        (bad_crate / "src" / "lib.rs").write_text(
            '// #![no_std]\n#![forbid(unsafe_code)]\npub fn f() { let _ = "a//b"; unsafe {} }\n',
            encoding="utf-8",
        )
        (bad_crate / "src" / "sub" / "mod.rs").write_text(
            "pub unsafe fn hidden() {}\n", encoding="utf-8"
        )
        hygiene_errs = check_unsafe_hygiene(bad_crate)
        assert any("missing #![no_std]" in e for e in hygiene_errs), hygiene_errs
        assert any("lib.rs:3" in e for e in hygiene_errs), hygiene_errs
        assert any("sub/mod.rs:1" in e for e in hygiene_errs), hygiene_errs

        rc, s = evaluate(tmp / "does-not-exist")
        assert rc == 2 and s["status"] == "did-not-run", f"expected rc=2: {rc}, {s}"

        # The optional listing has its own denominator. It cannot fill
        # in for the absent NUC.03, finalizer or lab test executions.
        controls = (
            ("all", SCHED_LIB_TESTS[::-1], "passed"),
            ("empty", (), "did-not-run"),
            ("incomplete", SCHED_LIB_TESTS[:-1], "did-not-run"),
            ("duplicate", SCHED_LIB_TESTS + SCHED_LIB_TESTS[:1], "failed"),
            ("foreign", SCHED_LIB_TESTS + ("foreign_test",), "failed"),
        )
        for name, inventory, expected in controls:
            listing = make_mock_bin(
                tmp / f"lib_{name}",
                f"""import sys
if sys.argv[1:] != ["--list"]:
    sys.exit(2)
tests = {inventory!r}
for t in tests:
    print(f"{{t}}: test")
print(len(tests), "tests, 0 benchmarks")
""")
            rc, s = evaluate(tmp / "does-not-exist", lib_bin=listing)
            assert rc == (1 if expected == "failed" else 2), (name, rc)
            assert s["lib_target_inventory"]["status"] == expected, name
            assert s["cases_passed"] == 0 and s["cases_unrun"] == len(FROZEN_ROWS)

        single = (f"running 1 test\ntest {WAKE} ... ok\n"
                  "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.1s")
        assert parse_passed_one(single, WAKE, 18)
        progress = f"test {WAKE} has been running for over 60 seconds\n"
        slow = single.replace(f"test {WAKE} ...", f"{progress}test {WAKE} ...")
        assert parse_passed_one(slow, WAKE, 18)
        assert not parse_passed_one(slow.replace(progress, progress * 2), WAKE, 18)
        assert not parse_passed_one(slow.replace(progress, progress.replace(WAKE, SMP)), WAKE, 18)
        assert not parse_passed_one(slow.replace(f"test {WAKE} ... ok\n", ""), WAKE, 18)
        assert not parse_passed_one(single.replace("1 passed", "11 passed"), WAKE, 18)
        assert not parse_passed_one(single.replace("test result", f"test {WAKE} ... FAILED\ntest result"), WAKE, 18)
        assert not parse_passed_one(single.replace("test result", f"test {WAKE} ... ok\ntest result"), WAKE, 18)
        zero = ("running 0 tests\nsuccesses:\nsuccesses:\n"
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 18 filtered out; finished in 0.00s")
        assert zero_results(zero, 18)
        assert not zero_results(zero + "\n" + single, 18)
        assert not zero_results(zero.replace("0 failed", "1 failed"), 18)
        sample = f"---- {WAKE} stdout ----\nwake r idle Some(0) Some(0) 2\n"
        assert observations(sample, WAKE, "other")[1]
        assert observations(sample + sample, WAKE, "r")[1]
        assert observations(sample, SMP, "r")[1]
        assert not parse_passed_one(single, WAKE, 7)
        grant = "Simulated control Grant: seed 1, granted and run (101, 30), left or billed (100, 30)"
        assert planted(LAB[6], grant) == ("Grant", "seed 1 granted 101 run 30 left 100 billed 30")
        assert not planted(LAB[6], grant.replace("101", "100"))
        assert not planted(LAB[6], grant.replace("seed 1", "seed 32"))
        assert not planted(LAB[6], grant.replace("100, 30", "100, 31"))
        assert not planted(LAB[6], "Simulated control Grant: seed 0, 12 is ready while CPU 1 sleeps")
        slot = "Simulated control Slot: seed 0, with 12 in slot Some((0, 7)), 2 threads of group 2 run, cap Some(1)"
        assert not planted(LAB[6], slot.replace("cap Some(1)", "cap Some(2)"))
        assert not planted(LAB[6], "Simulated control Mask: seed 3, CPU 0 went for 1 locks at once")
        unsaid = "Simulated control Unsaid: seed 0, slot (2, 1, 7) of 12 is left a second time: Ok(0)"
        assert not planted(LAB[6], unsaid.replace("Ok(0)", "Err(StaleSlotHandoff)"))
        kept = "Simulated control Kept: seed 0, 12 has generation 6 of slot 1, after 5 of 9"
        unfit = ("12 does not fit at 90: CPU 1 says Reads(4), expected {Expected { life: Runs(1), wakes: 5, "
                 "time: Unknown }, Expected { life: Runs(1), wakes: 6, time: Granted }}")
        rest = "Simulated control Rest: seed 0, region 4 of CPU 2 is not clean while CPU 2 sleeps. {}"
        # The report keeps whose thread, slot and generation it was, and none of the other words.
        for line, said in (
            (kept, "thread 12 generation 6 slot 1 after 5 last 9"),
            (unsaid, "group 2 slot 1 generation 7 thread 12 called 0"),
            ("Kick: seed 0, 12 is ready while CPU 1 sleeps, all asleep: true", "thread 12 cpu 1"),
            ("Kick: seed 0, region 4 of CPU 1 is not clean while CPU 2 sleeps, all: false. {}",
             "region 4 home 1 cpu 2"),
            ("Busy: seed 0, 12 holds a lock and waits for the slot of 3. {}", "holder 12 occupant 3"),
            ("Switched: seed 0, CPU 1 loads 12 while CPU 2 has its registers", "cpu 1 thread 12 owner 2"),
            ("Seen: seed 0, 12 sleeps and has 2 letters. {}", "thread 12 letters 2"),
            (slot, "thread 12 slot 0 generation 7 run 2 group 2 cap 1"),
            ("Mask: seed 0, CPU 1 went for 2 locks at once", "cpu 1 locks 2"),
            (rest, "region 4 home 2 cpu 2"),
            ("Help: seed 0, region 4 of CPU 2 is not clean, and no CPU that sleeps is called. {}", "region 4 home 2"),
            ("Clock: seed 0, 12 waited 700 dispatches", "thread 12 waited 700"),
            (f"Unheard: seed 0, {unfit}", "thread 12 moment 90 cpu 1 count 4 wakes 5"),
            (f"Unheard: seed 0, {unfit.replace('Reads(4)', 'Blocks(4, true)')}",
             "thread 12 moment 90 cpu 1 blocks 4 wakes 5"),
            (f"Twice: seed 0, {unfit.replace('Reads(4)', 'Reads(6)')}", "thread 12 moment 90 cpu 1 count 6 wakes 5"),
            (f"Twice: seed 0, {unfit.replace('Reads(4)', 'Blocks(5, false)')}",
             "thread 12 moment 90 cpu 1 refused 5 wakes 5"),
        ):
            line = "Simulated control " + line.removeprefix("Simulated control ")
            assert planted(LAB[6], line) == (line.split()[2].rstrip(":"), f"seed 0 {said}"), line
        assert not planted(LAB[6], kept.replace("generation 6", "generation 7"))
        assert not planted(LAB[6], kept.replace("generation 6", "generation 5"))
        assert not planted(LAB[6], rest.replace("while CPU 2", "while CPU 1"))
        # These do not contradict the calls, or they contradict them in the other direction.
        for name, call in (
            ("Twice", "Reads(4)"), ("Twice", "Reads(5)"), ("Twice", "Blocks(4, true)"), ("Twice", "Blocks(4, false)"),
            ("Twice", "Blocks(6, false)"), ("Unheard", "Reads(5)"), ("Unheard", "Reads(6)"), ("Unheard", "Given"),
            ("Unheard", "Blocks(4, false)"), ("Unheard", "Blocks(5, false)"),
        ):
            line = f"Simulated control {name}: seed 0, {unfit.replace('Reads(4)', call)}"
            assert not planted(LAB[6], line), line
        assert not planted(LAB[6], "Simulated control Switched: seed 1, CPU 2 loads 1 while CPU 2 has its registers")
        assert not planted(LAB[6], rest.replace("control Rest", "control Help"))
        assert not planted(FINALIZERS[1], "Simulated control Long: seed 0, above the ceiling by 5000000 tenths of a ns")
        wrong = "Simulated control Long: seed 1, late: 801 after 800"
        assert not planted(FINALIZERS[1], wrong)
        assert not planted(LAB[6], wrong)
        lane = ('Simulated control Lane in Shared: seed 1, Divergence { oracle: Order, '
                'step: 22, cpu: 0, detail: "runs 1 before 3" }')
        faults = f"---- {LAB[4]} stdout ----\n{lane}\n"
        assert observations(faults + lane, LAB[4], "r")[1]
        assert observations(faults + lane.replace("Order", "Starvation"), LAB[4], "r")[0].keys() == {
            "Lane in Shared/Order", "Lane in Shared/Starvation",
        }
        assert not planted(LAB[4], lane.replace("Order", "Share"))
        assert not planted(LAB[4], lane.replace("seed 1", "seed 8"))
        first, error = observations(faults, LAB[4], "r")
        assert not error and "runs 1" not in str(first)
        assert first != observations(faults.replace("runs 1", "runs 2"), LAB[4], "r")[0]
        clean = "Simulated: 11000 cleanups in time, 12500 refused, the tightest took 901 thousandths of its window"
        assert campaign(FINALIZERS[0], clean)
        assert not campaign(FINALIZERS[0], clean.replace("901", "900"))
        assert not campaign(FINALIZERS[0], clean.replace("901", "1001"))
        full = "Simulated: with full accounts 2001 cleanups in time, the tightest took 901 thousandths of its window"
        assert campaign(FINALIZERS[0], full)
        assert not campaign(FINALIZERS[0], full.replace("2001", "2000"))
        assert not campaign(FINALIZERS[0], full.replace("901", "900"))
        assert not campaign(FINALIZERS[0], full.replace("901", "1001"))
        both = observations(f"---- {FINALIZERS[0]} stdout ----\n{clean}\n{full}\n", FINALIZERS[0], "r")
        assert both[0].keys() == expected_samples(FINALIZERS[0]).keys() and not both[1]
        churn = 'Simulated churn of Shared: 96 seeds, {"completed seed": 96, "switch": 7}'
        assert campaign(LAB[2], churn)
        assert not campaign(LAB[2], churn.replace("96 seeds", "95 seeds"))
        assert not campaign(LAB[2], churn.replace(": 96", ": 95"))
        assert not campaign(LAB[2], churn.replace(": 7", ": 0"))
        assert not campaign(LAB[2], churn.replace('"switch"', '"switch": 0, "switch"'))
        assert not campaign(LAB[2], churn.replace(": 7", ": true"))
        assert not campaign(LAB[2], churn[:-1])
        assert not campaign(LAB[2], churn.replace(": 7", ": -2"))
        # A wrong turn, share, generation or order of any unit is refused, and so is a missing one.
        refused = {test: set() for test in SAID}
        for test, name, wrong in (
            (DEJ1, "order", ("[[13, 8,", "[[8, 13,")), (DEJ1, "wrong-lane", ("Some((4, 6, 7))", "None")),
            (DEJ1, "debt-Shared", ("25, 2, 26, 1", "25, 26, 2, 1")), (DEJ1, "debt-Whole", ("2, 26, 1", "26, 2, 1")),
            (DEJ1, "cancel-steps", ("Some(4)", "Some(5)")), (DEJ1, "claims", ("1, 1, 0, 1", "1, 0, 0, 1")),
            (DEJ1, "lent-level", ("(8500000, 1500000)], [", "(10000000, 1500000)], [")),
            (HTX4, "parts", ("25600, 25600]]", "25600, 25599]]")), (HTX4, "service", ("80, 80", "77, 83")),
            (HTX4, "turns", ("90", "89")), (HTX4, "wrong-weight", ("160", "110")),
            (GRU5, "planted", ("SlotOwnershipMismatch", "SlotExclusivityViolation")),
            (GRU5, "planted-thread", ("ThreadRunningOnTwoCpus(1)", "RunningCpuMismatch(1)")),
            (GRU5, "generations", ("1 2 3", "1 2 2")), (GRU5, "refused", ("Err(SlotBusy)", "Ok(())")),
            (GRU5, "taken", ("Some(2)", "None")), (GRU5, "siblings", ("(Some(2), 4)", "(Some(2), 2)")),
            (GRU5, "used-token", ("Err(StaleSlotHandoff) Err", "Ok(()) Err")),
            (GRU5, "calls", ("(Some(2), 8)", "(Some(2), 6)")),
            (GRU5, "refused-calls", ("Err(WakePending)", "Ok(None)")),
            (GRU5, "debts-after-a-call", ("16, 48]", "17, 48]")),
            (PRI2, "sweep", ("Some(12), Some(20)", "Some(20), Some(12)")), (PRI2, "storm", ("[1, 20,", "[20, 1,")),
            (PRI2, "storm-without-boost", ("12, 20, 21]]", "20, 12, 21]]")), (PRI2, "levels", ("3, 2]]", "2, 3]]")),
            (PRI2, "storm-wrong-turn", ("[None, ", "[Some((1, 20, 10)), ")),
            (PRI2, "storm-without-boost-wrong-turn", (", None]", ", Some((1, 11, 20))]")),
            (PRI2, "joins-the-sweep", ("Some((1, 11, 20)), ", "None, ")),
            (PRI2, "holder-below", ("(0, 1, 10))]", "(1, 1, 10))]")),
            (OWN_LOCKS, "own-locks", ('("spawn", 3)', '("spawn", 0)')),
            (OWN_LOCKS, "own-locks", ("] None", '] Some("tick")')), (OWN_LOCKS, "own-locks", (', ("reap", 25)', "")),
            (OWN_LOCKS, "robbed", ('Some("steal")', "None")), (OWN_LOCKS, "lock-in-common", ('Some("spawn")', "None")),
            (OWN_LOCKS, "two-queues", ("RunQueue(1)", "RunQueue(0)")),
            (OWN_LOCKS, "stale-timer", (" Some(StaleHandle)", " None")),
            *((FROZEN_NUC03_TESTS[4], f"{what}-{kind}", ("Some(DuplicateTicketDebit)", "None"))
              for what in ("closed-twice", "paid-twice") for kind in ("Whole", "Shared")),
            (SHARED[0], "registers", ("4, 4], [4, 4, 4, 4], [", "4, 3], [4, 4, 4, 4], [")),
            (SHARED[0], "turns", ("[8, 8], [", "[8, 7], [")), (SHARED[0], "left", ("[[0, 0, 0,", "[[0, 0, 1,")),
            (SHARED[0], "time", ("[(0, 0), ", "[(-5, 0), ")),
            (SHARED[1], "early-wake", ("Ok(None) None", "Ok(None) Some(1)")),
            (SHARED[1], "switch-not-said", ("Some(WrongState)", "None")),
            (SHARED[1], "looks-too-early", ("None, None]", "Some(1), None]")), (SHARED[1], "read", ("7, 7", "7, 0")),
            (SHARED[1], "said-before-saved", ("Some(0)", "Some(7)")),
            (SHARED[2], "claim-and-seat", ("(true, 0)", "(false, 0)")),
            (SHARED[2], "sleeps-then-woken", ("Some(0)", "None")),
            (SHARED[2], "woken-then-sleeps", ("Some(1)", "None")),
            (SHARED[2], "leaves-then-wants", ("Some(2)", "None")),
            (SHARED[2], "wants-then-leaves", ("None, 2", "None, 0")),
            (SHARED[3], "one-slot", ("(None, 0), (None", "(Some(2), 0), (None")),
            (SHARED[3], "passed-on", ("(Some(4), 4)", "(Some(4), 0)")), (SHARED[3], "held-queue", ("Some(1)", "None")),
            (SHARED[4], "last-slot", ("[1, 1", "[1, 2")), (SHARED[4], "one-slot-more", ("[2, 2", "[2, 1")),
            (SHARED[5], "found-twice-gone", ("270 270", "270 269")),
            (SHARED[6], "refused", ("Some(OutOfMemory) Some(1)", "None Some(1)")),
            (SHARED[6], "ran", ("2, 3, 4", "2, 4")),
            (IDLE[0], "sleeps-then-called", ("None, 2", "None, 0")), (IDLE[0], "free-then-found", ("Some(1)", "None")),
            (IDLE[1], "calls-unanswered", ("(1, 1), (2, 5)", "(1, 1)")),
            (IDLE[1], "calls-answered", ("[]", "[(1, 1)]")),
            (IDLE[1], "two-nodes", ("[36, 4]", "[36, 36]")), (IDLE[1], "one-call", ("[16, 16]", "[16, 24]")),
            (IDLE[1], "leased", ("(None, None, 0)", "(Some(2), None, 0)")),
            (IDLE[1], "offer-without-memory", ("2 Some(1)", "0 Some(1)")),
            (IDLE[1], "hidden-wake", ("Some(1) Some(2)", "None Some(2)")),
            (IDLE[2], "full-group", ("1 None 1", "3 None 1")), (IDLE[2], "free-slot", ("1 Some(2)", "1 Some(1)")),
            (IDLE[2], "call-unanswered", ("[(1, 2)]", "[]")), (IDLE[2], "call-answered", ("[]", "[(1, 2)]")),
            (IDLE[2], "two-helpers", ("1 Some(1)", "2 Some(1)")),
            (LAB[6], "answers-refused", (" spent-twice", "")),
        ):
            said = "".join(f"wake r {row}\n" for row in SAID[test])
            seen, error = observations(f"---- {test} stdout ----\n{said}", test, "r")
            assert error is None and seen.keys() == OBSERVATIONS[test].keys(), (test, error)
            row = next(row for row in SAID[test] if row.startswith(name + " "))
            assert wrong[0] in row, row
            bad = row.replace(*wrong)
            error = observations(f"---- {test} stdout ----\nwake r {bad}\n", test, "r")[1]
            assert error.startswith(f"wrong observation {name}: expected "), error
            assert f", saw {bad.removeprefix(name + ' ')}" in error, error
            refused[test].add(name)
        for test, names in refused.items():
            assert names == OBSERVATIONS[test].keys(), (test, OBSERVATIONS[test].keys() - names)
        assert difference(re.escape("[1, 20, 10]"), "[1, 10, 20]") == (
            "expected [1, 20, 10], saw [1, 10, 20], first different at character 4")
        assert difference(r"Some\(0\) None 2", "Some(1) None 2") == (
            "expected Some(0) None 2, saw Some(1) None 2, first different at character 5")
        assert difference(r"[0-9]+ of \d", "x of 3") == r"expected the pattern [0-9]+ of \d, saw x of 3"
        held = ('Simulated race, Holders: 192 seeds, Tally { counts: {"lock holder waits for a slot": 3, '
                '"no free slot": 5, "switch": 7}, longest_window_ns: 0, trace: 0 }')
        assert campaign(LAB[7], held)
        assert not campaign(LAB[7], held.replace("slot\": 3", "slot\": 0"))
        assert not campaign(LAB[7], held.replace("192 seeds", "24 seeds"))
        assert not campaign(LAB[5], held)
        slip = "Simulated control AtOnce: 4 CPUs, seed 0, CPU 2: a thread waits"
        assert planted(FINALIZERS[6], slip) == ("AtOnce on 4", "seed 0")
        assert not planted(FINALIZERS[6], slip.replace("4 CPUs", "2 CPUs"))
        assert not planted(FINALIZERS[6], slip.replace("seed 0", "seed 20"))
        assert not planted(FINALIZERS[6], slip.replace("a thread waits", "late"))
        assert not planted(FINALIZERS[6], slip.replace("AtOnce", "Unknown"))
        lives = ("Simulated: 1 CPUs, seeds 0 to 59, no wait above 9: Tally { closed: 1001, in_slices: 501, "
                 "no_time: 101, no_money: 101, moved: 0, slices: [101, 0, 0, 0], longest_wait_ns: 7, tightest: 900 }")
        assert campaign(FINALIZERS[5], lives)
        four = lives.replace("1 CPUs", "4 CPUs").replace("moved: 0", "moved: 101")
        assert campaign(FINALIZERS[5], four)
        assert not campaign(FINALIZERS[5], four.replace("moved: 101", "moved: 100"))
        assert not campaign(FINALIZERS[5], four.replace("moved: 101, ", ""))
        assert not campaign(FINALIZERS[5], lives.replace("1 CPUs", "2 CPUs"))
        assert not campaign(FINALIZERS[5], lives.replace("1001", "1000"))
        assert not campaign(FINALIZERS[5], lives.replace("no_money: 101, ", ""))
        assert not campaign(FINALIZERS[7], lives)
        loop = ("Simulated: 4 CPUs, seeds 0 to 79: Seen { cleaned: 1001, refused: 21, beside: 501, idle: 101, "
                "helped: 101, moved: 101, looks: 101, no_memory: 341, longest_idle_ns: 0, longest_wait_ns: 7 }")
        assert campaign(FINALIZERS[7], loop)
        assert not campaign(FINALIZERS[7], loop.replace("moved: 101", "moved: 0"))
        assert not campaign(FINALIZERS[7], loop.replace("0 to 79", "0 to 9"))
        assert not campaign(FINALIZERS[7], loop.replace("beside: 501", "beside: 0"))
        assert not campaign(FINALIZERS[7], loop.replace("idle: 101", "idle: 101, idle: 101"))
        for mode, expected in (("clean", 2), ("omitted", 2), ("other", 1), ("undetected", 1)):
            binary = make_mock_bin(tmp / mode, f"""import sys
tests = {list(FROZEN_NUC03_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
second = os.environ["FOS_NUC03_RUN"].endswith("-2")
report(t, omit=second and {mode == 'omitted'}, wrong=second and {mode == 'undetected'},
       other=second and {mode == 'other'})
""")
            rc, s = evaluate(binary)
            assert rc == expected, (mode, s)
            assert s["cases_passed"] == (11 if mode == "clean" else 10), (mode, s)
            assert s["cases_unrun"] == (7 if mode == "omitted" else 6), (mode, s)
            # One event for each test of a case in each attempt, in order, and one that ends the case.
            assert [(e["case"], e.get("attempt"), e.get("step")) for e in s["events"]] == [
                key for row in FROZEN_ROWS for key in (
                    *((row["case"], attempt, step) for attempt in (1, 2) for step in range(1, len(row["tests"]) + 1)),
                    (row["case"], None, None))
            ], s["events"]
            steps, end = told(s, GRU5 if mode == "other" else WAKE)
            assert [e["status"] for e in steps] == ["passed", {
                "clean": "passed", "omitted": "did-not-run", "other": "failed", "undetected": "failed"}[mode]]
            assert end["status"] == steps[1]["status"] and end["first_divergence"] == steps[1]["first_divergence"], end
            assert all(e["expected"]["observations"].keys() >= e["observed"]["observations"].keys()
                       for e in steps), steps
            # A wrong value goes into the report, with the one that was expected.
            reason = steps[1]["reason"]
            assert {
                "clean": reason is None, "omitted": reason == "absent lost",
                "other": reason == "replay diverged at generations"
                and end["first_divergence"]["said"] == {"left": "4 5 6", "right": "1 2 3"},
                "undetected": reason is not None and all(
                    part in reason for part in ("wrong observation lost: ", "LostRunnableInstance", ", saw 2 Ok(())")),
            }[mode], (mode, end)
        for tree, bound in ((None, False), ("a" * 40, True)):
            with mock.patch(f"{__name__}.source_tree", return_value=tree):
                rc, s = evaluate(binary)
            assert s["tree"] == tree and ("no committed source tree" not in s["gaps"]) == bound, s
        assert verdict(False, False, "a" * 40) == ("passed", 0)
        assert verdict(False, False, None) == verdict(False, True, "a" * 40) == ("did-not-run", 2)
        assert verdict(True, False, "a" * 40) == verdict(True, True, None) == ("failed", 1)

        missing_bin = make_mock_bin(
            tmp / "mock_missing",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
report(t)
""",
        )
        rc, s = evaluate(missing_bin)
        assert rc == 2 and s["status"] == "did-not-run" and s["missing_tests"], s

        foreign_bin = make_mock_bin(
            tmp / "mock_foreign",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS) + ["foreign_sched_test"]!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
report(t)
""",
        )
        rc, s = evaluate(foreign_bin)
        assert rc == 1 and s["status"] == "failed" and s["unexpected_tests"], s

        fail_bin = make_mock_bin(
            tmp / "mock_fail",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == {DEJ1!r}:
    refuse(t, {FAILED!r})
report(t)
""",
        )
        rc, s = evaluate(fail_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s
        # The first event of the failure names the check, the seed, the oracle, the step and the CPU.
        steps, end = told(s, DEJ1)
        first = end["first_divergence"]
        assert first == steps[0]["first_divergence"] and (first["attempt"], first["reason"]) == (
            1, "exit 101, wrong campaign or incomplete coverage in Simulated words before it"), first
        assert first["said"] == {
            "at": "tests/nuc03_smp_lab.rs:98", "said": "assertion `left == right` failed: churn of Whole seed 7: {}",
            "left": 'Some(Divergence { oracle: Order, step: 41, cpu: 1, detail: "runs 1 before 3" })', "right": "None",
            "seed": 7, "oracle": "Order", "step": 41, "cpu": 1,
        }, first
        assert panicked("thread 'x' panicked at tests/nuc03.rs:7:9:\nno \x1b[1mCPU\nis idle\n") == {
            "at": "tests/nuc03.rs:7", "said": "no [1mCPU is idle"}
        # An error that a campaign returns names its seed too. Of a path only the last part is kept.
        stopped = "thread 'x' panicked at /root/w/fos-fuzz/tests/nuc03_smp_lab.rs:9:1:\nMixed, seed 11: no /Users/a/b\n"
        assert panicked(stopped) == {
            "at": "tests/nuc03_smp_lab.rs:9", "said": "Mixed, seed 11: no .../b", "seed": 11}
        assert plain("src/a.rs 1/2 \"/x/y/z.rs\" ('/x/y')") == "src/a.rs 1/2 \".../z.rs\" ('.../y')"
        assert plain("no./x/y/b.rs /x/a:b/c.rs H=/x/y") == "no..../b.rs .../c.rs H=.../y"
        assert panicked("test x ... FAILED\n") == {}
        # A test that never ends. What it said before that still counts.
        for partial, status, reason in (
            ("", "did-not-run", "did not finish"), (f"test {DEJ1} ... FAILED\n", "failed", "failed before timeout"),
            ("a CANARY b", "failed", "redaction canary leaked"),
        ):
            late = subprocess.TimeoutExpired("nuc03", 120, output=partial.encode())
            with mock.patch(f"{__name__}.run_single_test", side_effect=late):
                got = run_attempt(fail_bin, DEJ1, 18, "CANARY", "r")
            assert (got["status"], got["reason"], got["leaked"]) == (status, reason, "CANARY" in partial), got

        leak_bin = make_mock_bin(
            tmp / "mock_leak",
            f"""import os, sys
tests = {list(FROZEN_NUC03_TESTS)!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
canary = os.environ["FOS_NUC03_CANARY"]
if t == {GRU5!r}:
    print("LEAKED:", canary)
if t == {DEJ1!r}:
    refuse(t, {FAILED!r}.replace("runs 1", "runs " + canary))
report(t)
""",
        )
        rc, s = evaluate(leak_bin)
        assert rc == 1 and s["status"] == "failed", s
        # Nothing of such a test is repeated, whether it passes or fails.
        for test in (GRU5, DEJ1):
            for event in (*told(s, test)[0], told(s, test)[1]):
                assert event["leaked_canary"] and event["reason"] == "redaction canary leaked", event
                assert event["first_divergence"]["said"] == {}, event
        assert "CANARY_NUC03" not in json.dumps(s), s

        mixed_bin = make_mock_bin(
            tmp / "mock_mixed_fail_unrun",
            f"""import sys
tests = {list(FROZEN_NUC03_TESTS[:-1])!r}
if "--list" in sys.argv:
    for t in tests: print(f"{{t}}: test")
    print(len(tests), "tests, 0 benchmarks")
    sys.exit(0)
t = sys.argv[sys.argv.index("--exact") + 1]
if t == "two_thread_timer_driven_preemption_and_tickless_deadlines":
    print(f"test {{t}} ... FAILED\\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;")
    sys.exit(101)
report(t)
""",
        )
        rc, s = evaluate(mixed_bin)
        assert rc == 1 and s["status"] == "failed" and s["cases_failed"] == 1, s

        list_crash = make_mock_bin(tmp / "mock_list_crash", "import sys\nsys.exit(1)\n")
        rc, s = evaluate(list_crash)
        assert rc == 1 and s["status"] == "failed", s

    # A row names nothing that is neither checked nor in the tests.
    tests = "".join(re.sub(r"//.*", "", (ROOT / path).read_text(encoding="utf-8")) for path in (
        "crates/nucleus/fos-nucleus-sched/tests/nuc03.rs", "crates/nucleus/fos-nucleus-sched/tests/finalizers.rs",
        "crates/lab/fos-fuzz/tests/nuc03_smp_lab.rs"))
    for row in FROZEN_ROWS:
        checked = set().union(*map(expected_samples, row["tests"]))
        for name in row["seeded_controls"]:
            assert name in checked or name in tests, (row["case"], name)
    print(json.dumps({"self_test": "passed"}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NUC.03 G1 (`fos-4r2k`) Threads & Scheduler v1 E2E harness"
    )
    parser.add_argument(
        "--bin",
        help="Path to compiled `nuc03` integration test binary from fos-nucleus-sched",
    )
    parser.add_argument(
        "--lib-bin",
        help="Optional fos_nucleus_sched library test executable for inventory comparison only",
    )
    parser.add_argument("--finalizers-bin", type=Path, help="Compiled finalizers integration test")
    parser.add_argument("--lab-bin", type=Path, help="Compiled nuc03_smp_lab integration test")
    parser.add_argument("--runner-export", nargs=3, metavar=("BASE", "TREE", "MODE"),
                        help="Validate the exported source tree (does not attest the test binaries)")
    parser.add_argument(
        "--events-out",
        help="Optional path to write newline-delimited JSONL event log",
    )
    parser.add_argument(
        "--self-test",
        "--unit",
        dest="self_test",
        action="store_true",
        help="Run negative-control self-tests verifying the harness rejects missing/foreign/failing/leaking cases",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.bin:
        parser.error("--bin is required unless --self-test is set")
    if args.events_out and os.path.lexists(args.events_out):
        parser.error("--events-out needs a new path")

    tree = None
    if args.runner_export:
        import lab05_qemu_replay
        try:
            lab05_qemu_replay._export_inputs(*args.runner_export)
        except (ValueError, OSError, subprocess.SubprocessError):
            print(json.dumps({"status": "failed", "reason": "unverified_runner_export"}))
            return 1
        tree = args.runner_export[1]
    rc, summary = evaluate(
        bin_path=Path(args.bin).resolve(),
        lib_bin=Path(args.lib_bin).resolve() if args.lib_bin else None,
        finalizers_bin=args.finalizers_bin.resolve() if args.finalizers_bin else None,
        lab_bin=args.lab_bin.resolve() if args.lab_bin else None,
        events_out=Path(args.events_out).resolve() if args.events_out else None,
        tree=tree,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
