"""Run the eight LAB.02 Simulated cases (fos-lwh, fos-gmu0o.18). See fos-lab/CONTRACT.md."""

import argparse
import json
import platform
import re
import subprocess
import time
import unittest
import uuid
from collections import Counter
from hashlib import sha256
from itertools import zip_longest
from pathlib import Path

# Freeze the denominator separately from the executors. The NMI supervisor
# launches and checks its own children, even in a relocated build directory.
CASES = ("fos-tc2", "fos-ule", "fos-d1q", "fos-525", "fos-dji", "fos-vh0", "fos-z12", "fos-gmu0o.18")
CONTROLS = {
    "fos-tc2": ("cpu", [
        "discover_and_replay_lost_wakeup_then_verify_the_recheck",
        "jump_to_timer_deadlines_and_fail_closed_on_invalid_replay",
        "seeded_four_cpu_execution_replays_each_boundary_and_deadline",
        "virtual_time_never_reuses_the_last_tick",
    ]),
    "fos-ule": ("unified", [
        "unified_timer_io_and_cpu_wake_explore_both_orders_and_replay_exact",
        "unified_single_runner_rejects_extra_concurrent_host_participant",
        "unified_foreign_thread_cannot_suspend_a_borrowed_cpu",
        "unified_failure_revokes_saved_handles_and_drops_pending_actions",
    ]),
    "fos-d1q": (None, [
        "irq_nested_yield_site_saves_state_delivers_deferred_and_catches_reentrant_lock",
        "actual_same_stack_reentrancy_masking_and_priority",
        "nesting_limit_restores_the_interrupted_cpu_on_error",
    ]),
    "fos-525": ("nmi", []),
    "fos-dji": ("mmu", [
        "mmu_break_before_make_fences_stale_tlb_and_parks_competing_fault",
        "mmu_premature_publication_mutant_catches_stale_translation_at_access",
    ]),
    "fos-vh0": ("copy", ["dpor_conflict_reduction_and_hostile_copy_boundary_double_fetch"]),
    "fos-z12": ("unified", [
        "replay_rejects_dropped_duplicated_reordered_and_foreign_seed_events",
        "unified_rejects_a_swapped_ready_wake_before_dispatch",
    ]),
    "fos-gmu0o.18": ("pct", [
        "pct_priorities_demotions_single_participant_and_early_exit",
        "pct_spin_wait_finishes_and_turn_limit_is_inconclusive",
        "pct_small_two_cpu_exhaustive_schedules_and_bound_holds",
        "pct_unified_scheduler_counts_all_participants_and_replays_mode",
    ]),
}


def draws(seed):
    """SplitMix64. Consume a draw even for a singleton ready set."""
    mask = (1 << 64) - 1
    while True:
        seed = (seed + 0x9E3779B97F4A7C15) & mask
        x = ((seed ^ (seed >> 30)) * 0xBF58476D1CE4E5B9) & mask
        x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & mask
        yield x ^ (x >> 31)


class PyChooser:
    """Python mirror of `fos_lab::cpu::Chooser` for Uniform and PCT modes (fos-gmu0o.18)."""

    def __init__(self, mode, seed, *, depth=2, max_steps=1):
        self.mode = mode
        self.stream = draws(seed)
        self.priorities = {}
        self.seen = set()
        self.steps = 0
        self.next_demote_key = (1 << 64) - 1
        self.next_spin_key = (1 << 64) - 1
        self.demotion_steps = []
        if mode == "pct":
            if (type(depth) is not int or depth not in (1, 2)
                    or type(max_steps) is not int or max_steps < 1):
                raise ValueError("invalid PCT parameters")
            for _ in range(depth - 1):
                self.demotion_steps.append(1 + (next(self.stream) % max_steps))

    def register(self, participant):
        self.seen.add(participant)
        if self.mode == "pct" and participant not in self.priorities:
            self.priorities[participant] = (2, next(self.stream))

    def register_all(self, participants):
        for p in participants:
            self.register(p)

    def choose(self, eligible, *, order_key=lambda p: p):
        for p in eligible:
            self.register(p)
        if self.mode == "uniform":
            return eligible[next(self.stream) % len(eligible)]
        return max(eligible, key=lambda p: (self.priorities[p], order_key(p)))

    def finish_step(self, chosen, *, spin=False):
        self.steps += 1
        if self.mode != "pct":
            return
        self.register(chosen)
        if spin:
            self.priorities[chosen] = (0, self.next_spin_key)
            self.next_spin_key = max(0, self.next_spin_key - 1)
        if self.steps in self.demotion_steps and self.priorities[chosen][0] > 1:
            self.priorities[chosen] = (1, self.next_demote_key)
            self.next_demote_key = max(0, self.next_demote_key - 1)


def pct_trace(tree):
    """Independent Python prediction of `fos-lab pct` comparing Uniform and PCT choices."""
    yield f"pct-v1 Simulated tree={tree}"
    total_cases = 0
    total_turns = 0

    def sim_probe(n, steps_per_cpu, mode, seed, max_steps, kind):
        ch = PyChooser(mode, seed, depth=2, max_steps=max_steps)
        ch.register_all(range(n))
        rem = [steps_per_cpu] * n
        order = []
        cpu1_steps = 0
        cpu0_before = None
        defect = False
        while any(rem):
            eligible = [i for i in range(n) if rem[i] > 0]
            chosen = ch.choose(eligible)
            order.append(str(chosen))
            if kind == "holdback":
                if chosen == 0 and rem[0] == steps_per_cpu and cpu1_steps == steps_per_cpu:
                    defect = True
                elif chosen == 1:
                    cpu1_steps += 1
            else:
                if chosen == 0:
                    if rem[0] == steps_per_cpu:
                        cpu0_before = cpu1_steps
                    elif rem[0] == steps_per_cpu - 1:
                        if cpu0_before == 0 and cpu1_steps == steps_per_cpu:
                            defect = True
                elif chosen == 1:
                    cpu1_steps += 1
            rem[chosen] -= 1
            ch.finish_step(chosen)
        return "".join(order), defect

    # Case 1: holdback-2cpu-16 (n=2, K=32, d=2 => 192 PCT runs + 256 Uniform runs)
    h_n, h_steps, h_k = 2, 16, 32
    h_pct_runs = 3 * h_n * h_k
    h_u_hits = 0
    h_p_hits = 0
    h_max = 0
    for seed in range(256):
        sched, hit = sim_probe(h_n, h_steps, "uniform", seed, h_k, "holdback")
        h_u_hits += int(hit)
        if seed < 16:
            yield (f"sample case=holdback-2cpu-16 mode=uniform seed={seed} n={h_n} K={h_k} d=0 "
                   f"steps={len(sched)} defect={str(hit).lower()} schedule={sched}")
        total_cases += 1
        total_turns += len(sched)
    for seed in range(h_pct_runs):
        sched, hit = sim_probe(h_n, h_steps, "pct", seed, h_k, "holdback")
        h_p_hits += int(hit)
        h_max = max(h_max, len(sched))
        if seed < 16:
            yield (f"sample case=holdback-2cpu-16 mode=pct(d=2,K={h_k}) seed={seed} n={h_n} K={h_k} d=2 "
                   f"steps={len(sched)} defect={str(hit).lower()} schedule={sched}")
        total_cases += 1
        total_turns += len(sched)
    yield (f"campaign=holdback-2cpu-16 n={h_n} K={h_k} target_d=2 claimed_d=2 uniform_runs=256 "
           f"pct_runs={h_pct_runs} required_pct_runs={h_pct_runs} max_steps={h_max} long_runs=0 "
           f"inconclusive=0 planted_uniform_hits={h_u_hits} planted_pct_hits={h_p_hits}")

    # Case 2: depth2-4cpu-8 (n=4, K=32, d=2 => 384 PCT runs + 256 Uniform runs)
    d2_n, d2_steps, d2_k = 4, 8, 32
    d2_pct_runs = 3 * d2_n * d2_k
    d2_u_hits = 0
    d2_p_hits = 0
    d2_max = 0
    for seed in range(256):
        sched, hit = sim_probe(d2_n, d2_steps, "uniform", seed, d2_k, "depth2")
        d2_u_hits += int(hit)
        if seed < 16:
            yield (f"sample case=depth2-4cpu-8 mode=uniform seed={seed} n={d2_n} K={d2_k} d=0 "
                   f"steps={len(sched)} defect={str(hit).lower()} schedule={sched}")
        total_cases += 1
        total_turns += len(sched)
    for seed in range(d2_pct_runs):
        sched, hit = sim_probe(d2_n, d2_steps, "pct", seed, d2_k, "depth2")
        d2_p_hits += int(hit)
        d2_max = max(d2_max, len(sched))
        if seed < 16:
            yield (f"sample case=depth2-4cpu-8 mode=pct(d=2,K={d2_k}) seed={seed} n={d2_n} K={d2_k} d=2 "
                   f"steps={len(sched)} defect={str(hit).lower()} schedule={sched}")
        total_cases += 1
        total_turns += len(sched)
    yield (f"campaign=depth2-4cpu-8 n={d2_n} K={d2_k} target_d=2 claimed_d=2 uniform_runs=256 "
           f"pct_runs={d2_pct_runs} required_pct_runs={d2_pct_runs} max_steps={d2_max} long_runs=0 "
           f"inconclusive=0 planted_uniform_hits={d2_u_hits} planted_pct_hits={d2_p_hits}")

    # Case 3: Unified scheduler PCT sample (cpu:0 + timer:1 + io:0 + wake:1 => n=4).
    ev_ord = {"cpu:0": (0, 0), "timer:1": (1, 1), "io:0": (2, 0), "wake:1": (3, 1)}
    for seed in range(16):
        ch = PyChooser("pct", seed, depth=2, max_steps=6)
        pending = {"cpu:0": 0, "timer:1": 50, "io:0": 50, "wake:1": 50}
        ch.register_all(sorted(pending.keys(), key=ev_ord.__getitem__))
        parked = set()
        next_tick = 0
        chosen_seq = []
        while pending:
            earliest = min(pending.values())
            tick = max(next_tick, earliest)
            eligible = sorted([k for k, due in pending.items() if due <= tick], key=ev_ord.__getitem__)
            chosen = ch.choose(eligible, order_key=ev_ord.__getitem__)
            del pending[chosen]
            chosen_seq.append(chosen)
            if chosen == "cpu:0" and len(chosen_seq) == 1:
                parked.add("cpu:0")
            elif chosen in ("io:0", "wake:1") and "cpu:0" in parked:
                parked.remove("cpu:0")
                pending["cpu:0"] = tick
            ch.finish_step(chosen)
            next_tick = tick + 1
        yield (f"unified-sample mode=pct(d=2,K=6) seed={seed} n={len(ch.seen)} K=6 d=2 "
               f"steps={len(chosen_seq)} chosen={','.join(chosen_seq)}")
        total_cases += 1
        total_turns += len(chosen_seq)

    yield (f"end cases={total_cases} turns={total_turns} "
           f"holdback_uniform={h_u_hits}/256 holdback_pct={h_p_hits}/{h_pct_runs} "
           f"depth2_uniform={d2_u_hits}/256 depth2_pct={d2_p_hits}/{d2_pct_runs}")


def cooperative(case, order):
    """For non-sleeping fixtures each CPU exits on its last turn."""
    yield f"case={case} schedule={order}"
    for step, cpu in enumerate(order):
        ready = sum(1 << int(i) for i in set(order[step:]))
        boundary = "Yield" if cpu in order[step + 1:] else "Exit"
        yield f"step={step} tick={step} ready={ready:x} cpu={cpu} {boundary}"


def cpu(tree):
    yield f"cpu-v1 Simulated tree={tree}"
    for seed in range(64):
        order = ("100", "010", "001")[next(draws(seed)) % 3]
        for kind in ("lost-wake", "recheck"):
            yield from cooperative(f"{kind} seed={seed}", order)
            lost = kind == "lost-wake" and order == "010"
            yield "end published=true waiter=" + ("lost-wake@2" if lost else "awake")
    yield "case=timers schedule=0110"
    yield "step=0 tick=0 ready=3 cpu=0 SleepUntil(90)"
    yield "step=1 tick=1 ready=2 cpu=1 SleepUntil(50)"
    yield "step=2 tick=50 ready=2 cpu=1 Exit"
    yield "step=3 tick=90 ready=1 cpu=0 Exit"
    for seed in range(16):
        # All four have gone to sleep by tick 7, well before any deadline.
        choices = draws(seed)
        ready = list(range(4))
        order = ""
        turns = []
        for step in range(8):
            chosen = ready[next(choices) % len(ready)]
            mask = sum(1 << i for i in ready)
            boundary = "Yield"
            if str(chosen) in order:
                ready.remove(chosen)
                boundary = f"SleepUntil({50 + chosen})"
            turns.append(f"step={step} tick={step} ready={mask:x} cpu={chosen} {boundary}")
            order += str(chosen)
        yield f"case=four seed={seed} schedule={order}0123"
        yield from turns
        for i in range(4):
            yield f"step={8+i} tick={50+i} ready={1 << i:x} cpu={i} Exit"
    yield "end cases=145 turns=580 lost=22"


def unified(tree):
    yield f"unified-io-v2 Simulated tree={tree}"
    for seed in range(32):
        yield f"case seed={seed}"
        yield "ticket=0 decision=Reserved protected=2 bytes=1 ops=1"
        choices = draws(seed)
        pending = ["timer:1", "io:0", "wake:1"]
        runnable, collected = True, False
        result = None
        step = 0
        while pending or runnable:
            ready = (["cpu:0"] if runnable else []) + (pending if step else [])
            chosen = ready[next(choices) % len(ready)]
            tick = 49 + step if step else 0
            if chosen == "cpu:0":
                runnable = False
                collected = result is not None
                boundary = "Cpu(Exit)" if collected else "Cpu(Park)"
                note = f"collected {result}" if collected else "pending"
            else:
                pending.remove(chosen)
                if chosen == "timer:1":
                    boundary, note = "TimerFired", "cancel"
                else:
                    if chosen == "io:0":
                        result = "Ok(1)" if "timer:1" in pending else "Err(Cancelled)"
                        boundary, note = "IoCompleted", "io"
                    else:
                        boundary, note = "TaskWoken", "task"
                    note += " woke=" + str(not (runnable or collected)).lower()
                    runnable = not collected
            yield (f"step={step} tick={tick} eligible={len(ready)} ready={','.join(ready)} "
                   f"chosen={chosen} outcome={boundary}")
            yield f"log tick={tick} event={note}"
            step += 1
        written = result == "Ok(1)"
        debit = 3 if written else 2
        yield f"ticket=0 decision=Retired protected=1 bytes={debit} ops={debit}"
        yield "result=Written(1) byte=66" if written else "result=Cancelled byte=65"
    yield "end cases=32 turns=167 orders=6 cancelled=17 written=15 reparks=7"


def nmi_receipt(mode, holds):
    irq = mode == "normal"
    returned = int(irq or mode == "unwind-mutant")
    masked = str(not irq).lower()
    exact = str(mode != "duplicate-hold-mutant").lower()
    return (f"nmi-v1 mode={mode} holds={holds} drops={returned} core_resumes={int(not irq)} "
            f"component_returns={returned} retired_holds={holds} abandoned_carriers={1-returned} "
            f"runnable_carriers=0 core_retired={0 if irq else holds} exact_holds={exact} "
            f"armed=1 cpu=0 tick=1 interrupt={'Irq(5)' if irq else 'Nmi'} depth=1 "
            f"saved_masked={masked} nested_refused={masked}")


def nmi(tree):
    yield f"nmi-campaign-v1 Simulated tree={tree}"
    for holds in (3, 5):
        for mode, verdict in (
            ("normal", "returned"), ("terminal-nmi", "abandoned"),
            ("unwind-mutant", "rejected-return"), ("duplicate-hold-mutant", "rejected-holds"),
        ):
            yield f"{nmi_receipt(mode, holds)} verdict={verdict}"
    yield "end reaped=8 rejected=4"


def mmu(tree):
    yield f"mmu-v1 Simulated tree={tree} asid=3 page=6 frame=7 offset=3"
    page = "asid: Asid(3), page: VirtPage(6)"
    for seed, order in ((0, "0101210002"), (2, "0101200102")):
        first, last = int(order[5]), int(order[7])
        for mutant in ("false", "true"):
            yield from cooperative(f"shootdown seed={seed} mutant={mutant}", order)
            yield "access=0 cpu=0 warm=Ok(0)"
            yield "access=1 cpu=1 buffer=(Ok(()), Ok(91), Some(0))"
            yield "access=2 cpu=0 break=Ok(1)"
            yield "access=3 cpu=1 deferred=(false, [5])"
            yield f"access=4 cpu=2 park=Err(ParkedOnInvalidDescriptor {{ core: 2, {page} }})"
            yield f"access=5 cpu={first} ack=(1, Some(Ok(())), [])"
            # Only the writer (CPU 1) can make its buffered value visible.
            yield f"access=6 cpu=0 before-reuse=(Some({91*first}), {last}, [(Asid(3), VirtPage(6))])"
            if mutant == "true":
                yield "access=6 cpu=0 unfenced=Ok(2)"
                stale = (f"Err(StaleTranslationAccess {{ core: {last}, {page}, "
                         "frame: PhysFrame(7), cached_gen: 1, live_gen: 2 })")
                yield f"access=7 cpu={last} stale-read={stale}"
                if last == 1:
                    yield f"access=7 cpu=1 stale-drain={stale}"
                yield f"access=7 cpu={last} ack=(1, Some(Err(UnknownShootdown(1))), [])"
                yield "access=8 cpu=0 publish=Err(UnknownShootdown(1))"
            else:
                yield ("access=6 cpu=0 fenced=Err(PrematurePublication "
                       f"{{ ticket_id: 1, unacked_cores: [{last}] }})")
                yield f"access=7 cpu={last} ack=(1, Some(Ok(())), [])"
                yield "access=8 cpu=0 drained=(Some(91), 0)"
                yield "access=8 cpu=0 publish=Ok(2)"
            yield f"access=9 cpu=2 retry=(0, Ok(0), Err(PermissionFault {{ core: 2, {page} }}))"
    yield "end cases=4 turns=40"


def copy_trace(tree):
    yield f"copy-v1 Simulated tree={tree} initial=4 limit=8 replacement=32"
    for kind, seeds in (("DoubleFetch", [0, 10, 6, 3, 17]), ("Snapshot", [3, 0, 1])):
        for seed, writer in sorted((s, i) for i, s in enumerate(seeds)):
            size = 32 if kind == "DoubleFetch" and writer == 1 else 4
            reads = [(0, 12)] if kind == "Snapshot" else [(0, 4), (0, 4), (4, size)]
            if writer == 0:
                reads = reads[:1]  # validation refuses, no publication turn
            order = "0" * writer + "1" + "0" * (len(reads) + int(writer != 0) - writer)
            yield from cooperative(f"{kind} seed={seed} writer={writer}", order)
            # Publication consumes a turn without touching shared memory.
            accesses = [(0, f"{start} len={n} Read Acquire") for start, n in reads]
            accesses.insert(writer, (1, "0 len=1 Write Release"))
            for step, (actor, access) in enumerate(accesses):
                yield f"access={step} cpu={actor} object=9 incarnation=1 start={access}"
            if size == 32:
                yield "double-fetch steps=0,1,2 reproduced=true"
            if writer == 0:
                yield "result=Err(LengthExceedsBound { observed_len: 32, max_len: 8 })"
            else:
                yield f"result=Ok({size})"
    yield "end cases=8 turns=30 accesses=24"


PROFILES = {"cpu": cpu, "pct": pct_trace, "unified": unified, "mmu": mmu, "nmi": nmi, "copy": copy_trace}


def mutations(case, trace):
    """Keep the reference fixed. Line numbers are one-based, decisions zero-based."""
    if case == "fos-z12":
        # At seed 0 step 2 the timer has just fired. Insert seed 2's wake
        # between two valid events without changing the final observations.
        rows = trace.splitlines(keepends=True)
        other = rows.index(b"case seed=2\n") + 4
        wake, park = rows[7:9], rows[9:11]
        for name, replacement in (
            ("foreign-wake", rows[other:other+2] + wake + park),
            ("drop", park),
            ("duplicate", wake + wake + park),
            ("reorder", park + wake),
            ("splice", rows[other:other+4]),
        ):
            yield name, b"".join(rows[:7] + replacement + rows[11:])
        yield "foreign-identity", trace.replace(b"chosen=wake:1", b"chosen=wake:9", 1)
        yield "drop-final-decision", b"".join(rows[:-5] + rows[-3:])
        yield "missing-footer", b"".join(rows[:-1])
        yield "after-footer", trace + b"extra\n"
    else:
        name, old, new = {
            "fos-tc2": ("conceal-lost-wake", b"lost-wake@2", b"awake"),
            "fos-525": ("forged-retirement", b"exact_holds=false", b"exact_holds=true"),
            "fos-dji": ("hide-stale-read", b"cached_gen: 1", b"cached_gen: 2"),
            "fos-vh0": ("deny-double-fetch", b"reproduced=true", b"reproduced=false"),
            "fos-ule": ("false-wake", b"task woke=true", b"task woke=false"),
            "fos-gmu0o.18": ("drop-pct-depth-claim", b"claimed_d=2", b"claimed_d=none"),
        }[case]
        yield name, trace.replace(old, new, 1)


def first_difference(expected, actual):
    pairs = zip_longest(expected.splitlines(True), actual.splitlines(True))
    return next((n for n, (a, b) in enumerate(pairs, 1) if a != b), None)


def rejection(profile, trace, line):
    """Match the entire redacted error, including the virtual step where applicable."""
    detail = f"cpu replay diverged at line {line}"
    if line > len(trace.splitlines()):
        detail = f"{profile} replay diverged at line {line}"
    elif profile == "unified":
        rows = trace.splitlines()
        row = rows[line - 1]
        if row.startswith((b"step=", b"log ")):
            seed = next(r[10:].decode() for r in reversed(rows[:line]) if r.startswith(b"case seed="))
            decision = row if row.startswith(b"step=") else rows[line - 2]
            step = int(decision.split()[0][5:])
            reason = f"line {line} decision {step}" if row == decision else detail + " observation 0"
            detail = f'unified seed={seed}: ReplayMismatch {{ step: {step}, detail: "{reason}" }}'
    return ("Error: " + json.dumps(detail) + "\n").encode()


def digest(data):
    return sha256(data).hexdigest()


FRESH_SLOTS = 8
FRESH_PREFIX = "row=lab02 "


def object_seed(tree, run, slot):
    key = f"objects-v1/{tree}/{run}/{slot}".encode("ascii")
    return int.from_bytes(sha256(key).digest()[:8], "big") | (1 << 63)


def object_inputs(seed):
    """Predict the public stimuli without consulting the recorder or its replies."""
    stream = draws(seed)
    mask = 1 + sum(bit for bit in (2, 16, 8) if next(stream) & 1)
    original, alias, reused, fourth, foreign = (
        f"Handle {{ slot: {slot}, generation: {generation} }}"
        for slot, generation in ((0, 1), (1, 1), (0, 2), (3, 1), (2, 1))
    )
    setup = [
        f"Carve(0, {8 + next(stream) % 9})", "Carve(0, 8)", "Carve(1, 4)",
        f"Create(1, {next(stream)})", f"Duplicate({original}, Rights({mask}))",
        f"Transfer({original}, 2)", f"Create(3, {next(stream)})",
        f"Reserve(3, {1 + next(stream) % 4})", "Reserve(2, 0)",
    ]
    race = ["Commit(0)", "Cancel(1)", f"Write({alias}, {next(stream)})",
            f"Transfer({alias}, 3)", f"Revoke({alias})", f"Read({original})"]
    for _ in range(34):
        region = 1 + next(stream) % 4
        handle = (original, alias, reused, fourth)[next(stream) % 4]
        choice = next(stream) % 14
        amount = next(stream) if choice in (0, 4, 5) else 0
        race.append((
            f"Create({region}, {amount})", f"Duplicate({handle}, Rights({mask}))",
            f"Release({handle})", f"Transfer({handle}, {region})", f"Write({handle}, {amount})",
            f"Spend({region}, {amount % 10})", f"Reserve({region}, 18446744073709551615)",
            "Abort(2)", "Cancel(0)", f"Close({region})", f"Revoke({handle})",
            f"Read({foreign})", f"Read({handle})", f"Read({handle})",
        )[choice])
    # Freeze the stimulus list. Only permute positions, never the operations.
    order = list(range(len(race)))
    for end in range(len(order) - 1, 0, -1):
        index = next(stream) % (end + 1)
        order[index], order[end] = order[end], order[index]
    drain = ["Drain(1)", "Drain(3)", "Finalize(1)", "Abort(0)", "Finalize(3)", "Close(3)"]
    home = ["Finalize(1)", "Close(1)"]
    receiver = ["Cancel(2)", "Drain(2)", "Finalize(2)", "Abort(1)", "Finalize(2)", "Close(2)"]
    first, last = (receiver, home) if next(stream) & 1 else (home, receiver)
    return setup + [race[i] for i in order] + drain + first + [f"Read({foreign})"] + last


def order_of(inputs):
    return tuple(op.partition("(")[0] for op in inputs)


def race_replies(inputs):
    """Small independent ledger for the 40 shuffled cost-only operations.

    The setup leaves one live alias in region 1, a foreign reference in 2,
    and the reused slot in 3. In this interval the only legal cancellation
    affects 1 and 3. No operation can finish a region or allocate a ticket.
    """
    def numbers(op):
        return list(map(int, re.findall(r"[0-9]+", op)))

    free = {1: numbers(inputs[0])[1] - 4, 2: 8, 3: 4 - numbers(inputs[7])[1]}
    rights = numbers(inputs[4])[-1]
    # Object identity is the index of the creating operation, independent
    # of both the current slot and the holder of an attenuated reference.
    entries = {0: (3, 6, 31), 1: (1, 3, rights), 2: (2, 3, 31)}
    generations = Counter({0: 2, 1: 1, 2: 1})
    values = {n: numbers(inputs[n])[1] for n in (3, 6)}
    homes = {3: 1, 6: 3}
    revoked, closing = set(), set()
    required = {"Read": 1, "Write": 2, "Duplicate": 4, "Revoke": 8, "Transfer": 16}

    def allocate(owner, obj, mask):
        slot = next(i for i in range(len(entries) + 1) if i not in entries)
        generations[slot] += 1
        entries[slot] = (owner, obj, mask)
        return f"Ok(Handle(Handle {{ slot: {slot}, generation: {generations[slot]} }}))"

    def apply(index, name, args):
        if name == "Cancel":
            if args[0] == 0:
                return "Err(Denied)"
            closing.update((1, 3))
            return "Ok(Done)"
        if name == "Commit":
            return "Err(Closing)" if 3 in closing else "Ok(Done)"
        if name == "Abort":
            return "Err(NoTicket)"  # Only ticket 2 is probed in the shuffle.
        if name in ("Close", "Create", "Reserve", "Spend"):
            region = args[0]
            if region not in free:
                return "Err(NoRegion)"
            if name == "Close":
                return "Err(WrongPhase)"
            if region in closing:
                return "Err(Closing)"
            if name == "Create":
                values[index], homes[index] = args[1], region
                return allocate(region, index, 31)
            if args[1] > free[region]:
                return "Err(Exhausted)"
            free[region] -= args[1]
            return "Ok(Done)"
        slot, generation = args[:2]
        if slot not in entries or generations[slot] != generation:
            return "Err(Stale)"
        if name == "Release":
            del entries[slot]
            return "Ok(Done)"
        owner, obj, mask = entries[slot]
        if obj in revoked:
            return "Err(Revoked)"
        if owner in closing or homes[obj] in closing:
            return "Err(Closing)"
        if not mask & required[name]:
            return "Err(Denied)"
        if name == "Read":
            return f"Ok(Value({values[obj]}))"
        if name == "Duplicate":
            return allocate(owner, obj, mask & args[2])
        if name == "Transfer":
            if args[2] not in free:
                return "Err(NoRegion)"
            if args[2] in closing:
                return "Err(Closing)"
            moved = allocate(args[2], obj, mask)
            del entries[slot]
            return moved
        if name == "Write":
            values[obj] = args[2]
        elif name == "Revoke":
            revoked.add(obj)
        return "Ok(Done)"

    return [apply(i, op.partition("(")[0], numbers(op)) for i, op in enumerate(inputs[9:49], 9)]


def object_trace(tree, seed, inputs):
    """Reconstruct the complete public recording independently of either binary."""
    header = f"objects-v1 Simulated subject=fos-reference tree={tree} seed={seed}"
    committed = inputs.index("Commit(0)") < inputs.index("Cancel(1)")
    home_first = inputs[-1] == "Close(2)"
    setup = ["Ok(Child(1))", "Ok(Child(2))", "Ok(Child(3))"]
    setup += [f"Ok(Handle(Handle {{ slot: {s}, generation: {g} }}))"
              for s, g in ((0, 1), (1, 1), (2, 1), (0, 2))]
    setup += ["Ok(Permit(0))", "Ok(Permit(1))"]
    done = "Ok(Done)"
    # The live child blocks home finalization. Even a zero-value reservation
    # blocks the receiver until its one and only rollback.
    replies = setup + race_replies(inputs)
    replies += [done, done, "Err(Busy)", "Err(Settled)" if committed else done, done, done]
    home, receiver = [done, done], [done, done, "Err(Busy)", done, done, done]
    if home_first:
        replies.extend(home + ["Err(Revoked)"] + receiver)
    else:
        replies.extend(receiver + ["Err(Stale)"] + home)
    accepted = sum(reply.startswith("Ok(") for reply in replies)
    footer = (f"seeds=1 steps=64 accepted={accepted} refused={64-accepted} "
              f"committed={int(committed)} aborted={int(not committed)} "
              f"home_first={int(home_first)} receiver_first={int(not home_first)}")
    rows = [f"seed={seed} step={i} {op} {reply}"
            for i, (op, reply) in enumerate(zip(inputs, replies, strict=True), 1)]
    return ("\n".join([header, *rows, footer]) + "\n").encode(), accepted


class StopCase(Exception):
    """The failed or missing observation was already logged."""


def _exact_equal(left, right):
    """Exact-type structural equality (rejects False == 0, True == 1, 1 == 1.0, and NaN)."""
    stack = [(left, right)]
    while stack:
        a, b = stack.pop()
        if a.__class__ is not b.__class__:
            return False
        if isinstance(a, dict):
            if len(a) != len(b):
                return False
            b_by_typed_key = {(k.__class__, k): v for k, v in b.items()}
            if len(b_by_typed_key) != len(a):
                return False
            for k, v in a.items():
                tk = (k.__class__, k)
                if tk not in b_by_typed_key:
                    return False
                stack.append((v, b_by_typed_key[tk]))
        elif isinstance(a, (list, tuple)):
            if len(a) != len(b):
                return False
            stack.extend(zip(a, b))
        elif a != b:
            return False
    return True


class Attempt:
    def __init__(self, run, number, case, tree):
        self.key = {"run": run, "attempt": number, "case": case}
        self.tree = tree
        self.start = time.monotonic()
        self.step = 0
        self.status = "unrun"
        self.first = None

    def event(self, kind, **fields):
        self.step += 1
        print(json.dumps(dict(self.key, step=self.step, kind=kind,
                              elapsed_ms=int((time.monotonic() - self.start) * 1000),
                              **fields)), flush=True)

    def check(self, reason, expected, observed, *, missing=False, line=None, **fields):
        if missing or not _exact_equal(observed, expected):
            self.status = "unrun" if missing else "failed"
            self.first = {"step": self.step + 1, "reason": reason, "line": line}
        self.event("check", reason=reason, expected=expected, observed=observed,
                   first_divergence=self.first, **fields)
        if self.first:
            raise StopCase

    def invoke(self, binary, *args, data=b""):
        # Some controls must exit with 1. Check every result at its call site.
        options = {"input": data, "capture_output": True,
                   "env": {"FOS_SOURCE_TREE": self.tree}}
        try:
            if binary == "cpu-test":
                return subprocess.run(["./cpu-test", *args], timeout=30, check=False, **options)
            if binary == "fos-lab":
                return subprocess.run(["./fos-lab", *args], timeout=30, check=False, **options)
            if binary == "spark-replay":
                return subprocess.run(["./spark-replay", *args], timeout=30, check=False, **options)
            raise ValueError("unknown LAB.02 executable")
        except subprocess.TimeoutExpired as error:
            self.check(binary, "process completed", type(error).__name__, missing=False)
        except OSError as error:
            self.check(binary, "process completed", type(error).__name__, missing=True)

    def focused(self, tests):
        result = self.invoke("cpu-test", "--exact", "--test-threads=1", *tests)
        passed = re.findall(rb"^test (\S+) \.\.\. ok$", result.stdout, re.MULTILINE)
        count = len(tests)
        total = re.findall(
            rb"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;",
            result.stdout, re.MULTILINE,
        )
        names = Counter(test.encode() for test in tests)
        missing = names - Counter(passed)
        foreign = Counter(passed) - names
        self.check("focused controls",
                   {"exit": 0, "quiet": True, "passed": count, "unexpected": 0, "totals": True},
                   {"exit": result.returncode, "quiet": not result.stderr, "passed": len(passed),
                    "unexpected": sum(foreign.values()), "totals": total == [str(count).encode()]},
                   missing=bool(missing and not foreign and not result.returncode),
                   tests=tests, absent=[name.decode() for name in missing])

    def nmi_bounds(self):
        for holds in (0, 4096, 4097):
            result = self.invoke("fos-lab", "nmi-abandon", "--terminal-nmi", str(holds))
            excess = holds > 4096
            receipt = b"" if excess else (nmi_receipt("terminal-nmi", holds) + "\n").encode()
            diagnostic = b'Error: "hold count exceeds 4096"\n' if excess else b""
            self.check("terminal NMI hold limit",
                       {"exit": int(excess), "receipt": True, "diagnostic": True},
                       {"exit": result.returncode, "receipt": result.stdout == receipt,
                        "diagnostic": result.stderr == diagnostic}, holds=holds)

    def campaign(self, case, profile):
        expected = ("\n".join(PROFILES[profile](self.tree)) + "\n").encode()
        record = self.invoke("fos-lab", profile)
        trace = record.stdout
        self.check("capture", {"exit": 0, "quiet": True, "sha256": digest(expected)},
                   {"exit": record.returncode, "quiet": not record.stderr, "sha256": digest(trace)},
                   line=first_difference(expected, trace), lines=len(trace.splitlines()),
                   missing=not trace and not record.returncode)
        if profile == "pct":
            trace_lines = trace.decode("utf-8", errors="replace").splitlines()
            summary_row = trace_lines[-1] if trace_lines else ""
            rates = dict(re.findall(r"(holdback_uniform|holdback_pct|depth2_uniform|depth2_pct)=(\d+/\d+)", summary_row))
            parsed_rates = {}
            for k, v in rates.items():
                num_s, den_s = v.split("/", 1)
                num, den = int(num_s), int(den_s)
                if den <= 0:
                    self.check("pct detection rates", "positive denominator", {k: v})
                parsed_rates[k] = round(num / den, 4)
            self.event("pct_detection_rates", counts=rates, rates=parsed_rates,
                       replay_uniform="fos-lab pct # uniform seeds 0..256",
                       replay_pct="fos-lab pct # pct d=2 K=32 seeds 0..192 (n=2) and 0..384 (n=4)")
        replay = self.invoke("spark-replay", profile, data=trace)
        self.check("clean replay", {"exit": 0, "quiet": True, "confirmed": True},
                   {"exit": replay.returncode, "quiet": not replay.stderr,
                    "confirmed": replay.stdout == b"Simulated campaign replayed byte for byte\n"})
        faults = list(mutations(case, trace))
        required = 9 if case == "fos-z12" else 1
        self.check("distinct replay defects", {"total": required, "unique": required},
                   {"total": len(faults), "unique": len({data for _, data in faults} - {trace})},
                   missing=len(faults) < required)
        for name, changed in faults:
            line = first_difference(trace, changed)
            result = self.invoke("spark-replay", profile, data=changed)
            diagnostic = rejection(profile, trace, line)
            found = re.search(rb"\bline (\d+)\b", result.stderr)
            observed = int(found[1]) if found and len(found[1]) <= 6 else None
            self.check(name, {"exit": 1, "silent": True, "line": line, "diagnostic": True},
                       {"exit": result.returncode, "silent": not result.stdout, "line": observed,
                        "diagnostic": result.stderr == diagnostic},
                       line=line, fixture_sha256=digest(changed))

    def execute(self, subjects):
        case = self.key["case"]
        profile, tests = CONTROLS[case]
        if not tests and profile != "nmi":
            self.check("focused controls", "non-empty", "none", missing=True)
        needed = (["cpu-test"] if tests else []) + (["fos-lab", "spark-replay"] if profile else [])
        absent = [binary for binary in needed if not subjects[binary]]
        self.check("executables", [], absent, missing=bool(absent), profile=profile,
                   fixture_sha256=digest(json.dumps([profile, tests]).encode()))
        if tests:
            self.focused(tests)
        if profile == "nmi":
            self.nmi_bounds()
        if profile:
            self.campaign(case, profile)
        self.status = "passed"


def reconcile(terminals):
    remaining = {(case, attempt) for case in CASES for attempt in (1, 2)}
    failed, unrun = set(), set()
    invalid = 0
    for row in terminals:
        if not isinstance(row, tuple) or len(row) != 3:
            invalid += 1
            continue
        case, attempt, status = row
        if (not isinstance(case, str) or type(attempt) is not int
                or not isinstance(status, str)
                or (case, attempt) not in remaining
                or status not in ("passed", "failed", "unrun")):
            invalid += 1
            if isinstance(case, str) and case in CASES:
                failed.add(case)
            continue
        remaining.remove((case, attempt))
        if status == "failed":
            failed.add(case)
        elif status == "unrun":
            unrun.add(case)
    unrun.update(case for case, _ in remaining)
    unrun -= failed
    passed = set(CASES) - failed - unrun
    code = 1 if failed or invalid else 2 if unrun or not passed else 0
    return code, {"expected": len(CASES), "passed": len(passed), "failed": len(failed),
                  "unrun": len(unrun), "failures": sorted(failed), "gaps": sorted(unrun),
                  "missing": sorted(remaining), "invalid_terminals": invalid}


def fresh_objects(tree, target, run, subjects):
    """Exercise run-specific schedules, retaining enough to rejudge offline."""
    seeds = [object_seed(tree, run, n) for n in range(FRESH_SLOTS)]
    inputs = [object_inputs(seed) for seed in seeds]
    context = {"tree": tree, "target": target, "run": run, "embedding": "Simulated",
               "subjects": {k: subjects[k] for k in ("fos-lab", "spark-replay")}}

    def emit(**fields):
        print(FRESH_PREFIX + json.dumps({**context, **fields}, separators=(",", ":")), flush=True)

    if not all(context["subjects"].values()):
        emit(status="unrun", reason="missing executable")
        return 2
    if len(set(map(order_of, inputs))) != FRESH_SLOTS:
        emit(status="unrun", reason="repeated order")
        return 2
    first = {}
    for attempt in (1, 2):
        for slot, seed in enumerate(seeds):
            test = Attempt(run, attempt, "objects-v1", tree)
            key = {"attempt": attempt, "slot": slot, "seed": seed}
            args = ("objects", str(seed))
            phase = "capture"
            try:
                record = test.invoke("fos-lab", *args)
                trace = record.stdout
                if record.returncode or record.stderr or not trace:
                    code = 1 if record.returncode or record.stderr else 2
                    marker = re.search(rb"objects-v1 seed=(\d{1,20}) step=(\d{1,2}) ", record.stderr)
                    line = int(marker[2]) + 1 if marker and int(marker[1]) == seed else None
                    emit(**key, status="failed" if code == 1 else "unrun",
                         reason="capture", exit=record.returncode, first_divergence=line)
                    return code
                expected, accepted = object_trace(tree, seed, inputs[slot])
                if expected != trace or first.setdefault(seed, trace) != trace:
                    emit(**key, status="failed", reason="transition",
                         first_divergence=first_difference(expected, trace),
                         expected=digest(expected), observed=digest(trace))
                    return 1
                phase = "clean replay"
                clean = test.invoke("spark-replay", *args, data=trace)
                changed = trace.replace(b"Ok(Child(1))", b"Err(Exhausted)", 1)
                phase = "altered"
                altered = test.invoke("spark-replay", *args, data=changed)
                other = seeds[(slot + 1) % len(seeds)]
                phase = "foreign"
                foreign = test.invoke("spark-replay", "objects", str(other), data=trace)
            except StopCase:
                if test.status == "failed":
                    emit(**key, status="failed", reason=phase)
                    return 1
                emit(**key, status="unrun", reason="process unavailable")
                return 2
            if (clean.returncode or clean.stderr
                    or clean.stdout != b"Simulated campaign replayed byte for byte\n"):
                emit(**key, status="failed", reason="clean replay", exit=clean.returncode)
                return 1
            for name, result, line in (("altered", altered, 2), ("foreign", foreign, 1)):
                diagnostic = f'Error: "object replay diverged at line {line}"\n'.encode()
                if result.returncode != 1 or result.stdout or result.stderr != diagnostic:
                    emit(**key, status="failed", reason=name, expected_line=line, exit=result.returncode)
                    return 1
            emit(**key, status="passed", trace_sha256=digest(trace), accepted=accepted,
                 refused=64-accepted, replay_exit=clean.returncode, foreign_seed=other,
                 altered_error=altered.stderr.decode("ascii"), foreign_error=foreign.stderr.decode("ascii"),
                 elapsed_ms=int((time.monotonic() - test.start) * 1000))
    return 0


class Lab02UnitTests(unittest.TestCase):
    def test_reconcile_rejects_bool_attempt_duplicates_and_foreign_cases(self):
        good = [(c, a, "passed") for a in (1, 2) for c in CASES]
        code, summary = reconcile(good)
        self.assertEqual((code, summary["passed"], summary["invalid_terminals"]), (0, len(CASES), 0))

        bool_attempt = [(CASES[0], True, "passed"), *good[1:]]
        code_b, sum_b = reconcile(bool_attempt)
        self.assertEqual(code_b, 1)
        self.assertEqual(sum_b["invalid_terminals"], 1)
        self.assertIn(CASES[0], sum_b["failures"])

        missing = good[:-1]
        code_m, sum_m = reconcile(missing)
        self.assertEqual(code_m, 2)
        self.assertEqual(sum_m["unrun"], 1)

        # Unhashable case, non-string status, malformed tuple, duplicate, and foreign case must fail closed cleanly.
        for bad_row in (([CASES[0]], 1, "passed"), (CASES[0], 1, ["passed"]), ("only-two", 1), ("foreign", 1, "passed")):
            code_bad, sum_bad = reconcile([bad_row, *good[1:]])
            self.assertEqual(code_bad, 1, bad_row)
            self.assertGreaterEqual(sum_bad["invalid_terminals"], 1, bad_row)
        code_dup, sum_dup = reconcile([*good, good[0]])
        self.assertEqual(code_dup, 1)
        self.assertEqual(sum_dup["invalid_terminals"], 1)

    def test_fresh_objects_timeout_fails_closed_while_oserror_reports_unrun(self):
        from unittest import mock

        def parse_row(line):
            try:
                return json.loads(line.removeprefix(FRESH_PREFIX))
            except json.JSONDecodeError as exc:
                self.fail(f"invalid emitted JSON: {exc}")

        tree = "a" * 40
        target = "aarch64-apple-darwin"
        run = str(uuid.uuid4())
        subjects = {"fos-lab": "1" * 64, "spark-replay": "2" * 64}

        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["./fos-lab"], 30)):
            with mock.patch("builtins.print") as mock_print:
                rc = fresh_objects(tree, target, run, subjects)
        self.assertEqual(rc, 1)
        emitted = parse_row(mock_print.call_args_list[-1].args[0])
        self.assertEqual((emitted["status"], emitted["reason"]), ("failed", "capture"))

        with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
            with mock.patch("builtins.print") as mock_print:
                rc2 = fresh_objects(tree, target, run, subjects)
        self.assertEqual(rc2, 2)
        emitted2 = parse_row(mock_print.call_args_list[-1].args[0])
        self.assertEqual((emitted2["status"], emitted2["reason"]), ("unrun", "process unavailable"))

    def test_first_difference_and_object_trace_deterministic(self):
        self.assertEqual(first_difference(b"a\nb\n", b"a\nc\n"), 2)
        self.assertIsNone(first_difference(b"a\nb\n", b"a\nb\n"))
        seed = object_seed("a" * 40, str(uuid.uuid4()), 0)
        inputs = object_inputs(seed)
        t1, acc1 = object_trace("a" * 40, seed, inputs)
        t2, acc2 = object_trace("a" * 40, seed, inputs)
        self.assertEqual((t1, acc1), (t2, acc2))
        self.assertGreater(acc1, 0)

        # PyChooser rejects bool-as-int depth/max_steps; Attempt.check enforces exact types (False != 0, True != 1).
        self.assertEqual(len(PyChooser("pct", 0, depth=2, max_steps=4).demotion_steps), 1)
        with self.assertRaises(ValueError):
            PyChooser("pct", 0, depth=True, max_steps=4)
        with self.assertRaises(ValueError):
            PyChooser("pct", 0, depth=2, max_steps=True)
        self.assertTrue(_exact_equal({"exit": 0, "passed": 1}, {"exit": 0, "passed": 1}))
        self.assertFalse(_exact_equal({"exit": False}, {"exit": 0}))
        self.assertFalse(_exact_equal({"passed": True}, {"passed": 1}))
        att = Attempt("run-1", 1, CASES[0], "a" * 40)
        from unittest import mock
        with mock.patch("builtins.print"):
            with self.assertRaises(StopCase):
                att.check("type-strict", {"exit": 0}, {"exit": False})
        self.assertEqual(att.status, "failed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", action="store_true", help="run focused LAB.02 harness unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--tree")
    parser.add_argument("--target")
    parser.add_argument("--fresh-run", help="sample objects-v1 with a new UUID or replay an existing one")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab02UnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1
    if not args.tree or not args.target:
        parser.error("the following arguments are required: --tree, --target")
    if not re.fullmatch("[0-9a-f]{40}", args.tree) or not re.fullmatch(
        r"(x86_64|aarch64)-(unknown-linux-(gnu|musl)|apple-darwin)", args.target
    ):
        parser.error("expected a lowercase Git tree ID and a Rust target triple")
    machine = {"arm64": "aarch64"}.get(platform.machine(), platform.machine())
    target_os = "Linux" if "-linux-" in args.target else "Darwin"
    run = uuid.uuid4().hex
    subjects = {}
    for name in ("cpu-test", "fos-lab", "spark-replay"):
        if args.fresh_run is not None and name == "cpu-test":
            continue
        try:
            subjects[name] = digest(Path(name).read_bytes())
        except OSError:
            subjects[name] = None
    if args.fresh_run is not None:
        try:
            challenge = str(uuid.UUID(args.fresh_run))
        except ValueError:
            parser.error("expected a run UUID")
        if challenge != args.fresh_run:
            parser.error("expected a canonical run UUID")
        if (target_os, args.target.split("-")[0]) != (platform.system(), machine):
            return 1
        return fresh_objects(args.tree, args.target, challenge, subjects)
    print(json.dumps({
        "kind": "start", "schema": 1, "run": run, "tree": args.tree, "target": args.target,
        "host": [platform.system(), platform.machine()], "embedding": "Simulated",
        "cases": CASES, "attempts": 2, "subjects": subjects, "runner": digest(Path(__file__).read_bytes()),
        "replay": f"python3 -IB test_lab02_e2e.py --tree {args.tree} --target {args.target}",
    }), flush=True)
    terminals = []
    for attempt in (1, 2):
        for case in CONTROLS:
            test = Attempt(run, attempt, case, args.tree)
            try:
                test.check("execution host", [target_os, args.target.split("-")[0]],
                           [platform.system(), machine])
                test.execute(subjects)
            except StopCase:
                pass
            test.event("terminal", status=test.status, first_divergence=test.first)
            terminals.append((case, attempt, test.status))
    code, summary = reconcile(terminals)
    print(json.dumps(dict(kind="summary", run=run, exit=code, **summary)), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
