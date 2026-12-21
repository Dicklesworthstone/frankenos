#!/usr/bin/env python3
r"""FRM.07 G1 SMP bring-up and topology discovery integrated E2E verifier (`fos-q0jn`: `fos-m65l`, `fos-w4qs`).

Exercises:
1. Independent Simulated + Static checks for the `fos-m65l` and `fos-w4qs` contracts:
   - `fos-m65l`: noncontiguous x2APIC/MPIDR CPU IDs and asymmetric sibling lists without
     double-counting core/package capacity, paired with a seeded double-counting mutant and
     verified binding to the live `fos_m65l_*` Rust unit tests in `frm02.rs` and `frm03.rs`.
   - `fos-w4qs`: `fos_frame_api::smp::slot` generation-tagged atomic CAS window model
     (open/reported/closed), proving a secondary delayed past timeout never joins, a late
     arrival carrying a prior boot generation is refused in a new generation, and a wrong-ID
     report counts as mismatched, paired with a seeded generation-ignoring mutant and verified
     binding to the live `fos_w4qs_*` Rust unit tests in `frm02.rs` and `frm03.rs`.
   - Static judge negative controls against `test_frm02_e2e.topology_divergence` and
     `test_frm02_e2e.smp_divergence` across both architectures (ACPI PPTT/SRAT/SLIT, DTB
     `cpu-map`, CPUID 0xB, stage order after `FOS_BOOT:timer`, and count/distance mismatches).
   - Frozen event-inventory reconciliation (missing, duplicate, foreign, and canary-redaction).
   - Missing-EFI negative control proving strict Doctrine C5 exit 2 (`did-not-run`).
2. Live Native dual-ISA headless QEMU execution of `fos-boot.efi` across:
   - `x86_64` q35 uniprocessor baseline (`listed=1 started=0 online=1`) and 12-CPU 2-socket /
     3-core / 2-thread / 2-node NUMA (`listed=12 started=11 online=12`, noncontiguous x2APIC
     IDs 0-5 & 8-13, `packages=2 cores=6`, `distances=10,21/21,10`).
   - `aarch64` virt 4-CPU SMP under both ACPI (`source=pptt`) and DTB (`source=cpu-map`) and
     8-CPU 2-socket / 1-cluster / 2-core / 2-thread / 2-node NUMA under both ACPI and DTB
     (`listed=8 started=7 online=8`, `packages=2 clusters=2 cores=4`, `distances=10,21/21,10`).
   - Clean ephemeral ESP teardown + fresh-attempt repeat boots on both architectures.
   - Seeded negative controls over real captured dual-ISA serial logs (missing secondary,
     double-counted sibling cores, wrong `FOS_SMP:start` stage order, corrupted NUMA distance).

Strict Doctrine C5 three-state exit contract:
  0 = passed (every frozen case in the active suite passed)
  1 = failed (at least one case failed, mismatch, duplicate, foreign, canary leak, or bad control)
  2 = did-not-run (missing prerequisite `fos-boot.efi`, QEMU, EDK2 firmware, or unbound tree)

Invocation:
  python3 -IB scripts/test_frm07_e2e.py --unit
  python3 -IB scripts/test_frm07_e2e.py --x86-efi <path> --arm-efi <path> [--timeout 25]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
from test_frm02_e2e import (  # noqa: E402
    NUMA_ARGS,
    Q35_INVENTORY,
    VIRT_NUMA_ARGS,
    VIRT_SMP_ARGS,
    build_fat16_esp_image,
    case_divergence,
    case_inventory,
    current_git_tree,
    disk_facts,
    probe_inputs,
    run_qemu_case,
    safe_scratch_base,
    smp_divergence,
    topology_divergence,
)
from test_frm03_e2e import VIRT_INVENTORY  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

FROZEN_SOURCE_FILES: tuple[str, ...] = (
    "crates/frame/fos-frame-api/src/smp.rs",
    "crates/frame/fos-frame-x86_64/src/smp.rs",
    "crates/frame/fos-frame-x86_64/src/topology.rs",
    "crates/frame/fos-frame-aarch64/src/smp.rs",
    "crates/frame/fos-frame-aarch64/src/topology.rs",
    "crates/frame/fos-frame-x86_64/tests/frm02.rs",
    "crates/frame/fos-frame-aarch64/tests/frm03.rs",
    "docs/spec/smp.md",
)

EXPECTED_X86_UNIT_TESTS: tuple[str, ...] = (
    "fos_m65l_x86_topology_reads_the_apic_id_layout_from_cpuid",
    "fos_m65l_x86_topology_refuses_a_layout_cpuid_cannot_vouch_for",
    "fos_m65l_x86_topology_places_qemu_processors_and_numa_nodes",
    "fos_m65l_x86_topology_counts_what_the_tables_hold_and_refuses_what_they_cannot_place",
    "fos_m65l_x86_topology_needs_the_reading_processor_online_in_the_madt",
    "fos_w4qs_x86_smp_plans_the_enabled_processors_other_than_the_reader",
    "fos_w4qs_x86_smp_reserves_the_page_and_stacks_below_their_limits",
    "fos_w4qs_x86_smp_writes_the_startup_page_the_stub_expects",
    "fos_w4qs_x86_smp_starts_each_processor_in_turn_and_waits_on_the_pm_timer",
    "fos_w4qs_x86_smp_admits_a_report_only_inside_the_window_of_its_own_generation",
    "fos_w4qs_x86_smp_line_reports_counts_missing_and_refusals",
)

EXPECTED_ARM_UNIT_TESTS: tuple[str, ...] = (
    "fos_w4qs_aarch64_smp_lists_the_enabled_processors_either_description_gives",
    "fos_w4qs_aarch64_smp_plans_reserves_and_records_what_a_secondary_reads",
    "fos_w4qs_aarch64_smp_starts_each_processor_through_cpu_on_inside_its_window",
    "fos_w4qs_aarch64_smp_line_reports_counts_missing_and_refusals",
    "fos_m65l_aarch64_topology_places_qemu_virt_by_pptt_and_cpu_map",
    "fos_m65l_aarch64_topology_counts_noncontiguous_ids_and_asymmetric_siblings",
    "fos_m65l_aarch64_topology_refuses_damaged_pptt_and_cpu_map",
    "fos_m65l_aarch64_numa_from_srat_and_slit_and_from_the_tree",
    "fos_m65l_aarch64_discovery_names_each_listed_processor",
)

UNIT_CASES: tuple[str, ...] = (
    "fos-m65l-sim-noncontiguous-ids-asymmetric-siblings",
    "fos-w4qs-sim-timeout-and-late-generation-refusal",
    "fos-m65l-static-judge-topology-mutants",
    "fos-w4qs-static-judge-smp-mutants",
    "fos-q0jn-reconcile-missing-duplicate-foreign",
    "fos-q0jn-neg-missing-efi-did-not-run",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-m65l-w4qs-x86-q35-uniprocessor-live",
    "fos-m65l-w4qs-x86-q35-12cpu-numa-live",
    "fos-w4qs-aarch64-virt-4cpu-smp-acpi-live",
    "fos-w4qs-aarch64-virt-4cpu-smp-dtb-live",
    "fos-m65l-w4qs-aarch64-virt-8cpu-numa-acpi-live",
    "fos-m65l-w4qs-aarch64-virt-8cpu-numa-dtb-live",
    "fos-q0jn-x86-numa-teardown-fresh-repeat",
    "fos-q0jn-aarch64-numa-teardown-fresh-repeat",
    "fos-w4qs-neg-live-x86-missing-secondary",
    "fos-m65l-neg-live-x86-double-counted-cores",
    "fos-w4qs-neg-live-aarch64-wrong-stage-and-numa",
)

ALL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"
SLOT_OPEN = 1 << 32
SLOT_REPORTED = 2 << 32
SLOT_CLOSED = 3 << 32


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frozen_source_digest() -> tuple[str, list[str]]:
    """Hash all frozen FRM.07 Rust sources, tests, and spec; report any missing path."""
    h = hashlib.sha256()
    missing: list[str] = []
    for rel in FROZEN_SOURCE_FILES:
        path = ROOT / rel
        if not path.is_file():
            missing.append(rel)
            continue
        h.update(rel.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest(), missing


def verify_rust_unit_inventory(rel_path: str, expected_fns: tuple[str, ...]) -> list[str]:
    """Verify every expected Rust unit test function exists as a live `#[test]` definition."""
    text = (ROOT / rel_path).read_bytes().decode("utf-8", errors="replace")
    defined = set(re.findall(r"(?m)^\s*fn\s+(fos_(?:m65l|w4qs)_\w+)\s*\(", text))
    return [fn for fn in expected_fns if fn not in defined]


# ---------------------------------------------------------------------------
# Independent reference models (Simulated) for fos-m65l and fos-w4qs
# ---------------------------------------------------------------------------


def model_topology_capacity(
    cpus: list[dict[str, int]],
    *,
    double_count_siblings: bool = False,
) -> dict[str, int]:
    """Independent topology/capacity model for noncontiguous IDs and asymmetric siblings.

    Each physical core has a single core capacity shared across its hardware threads; sibling
    threads on the same `(package, core)` must NOT double-count physical core capacity.
    Logical CPU IDs may have gaps (e.g. x2APIC 0..5, 8..13 or sparse MPIDR affinities) and
    must be deduplicated / rejected if repeated.
    """
    seen_ids: set[int] = set()
    packages: set[int] = set()
    core_caps: dict[tuple[int, int], int] = {}
    total_cap = 0
    for entry in cpus:
        cid = entry["id"]
        if cid in seen_ids:
            raise ValueError(f"duplicate cpu id {cid}")
        seen_ids.add(cid)
        pkg = entry["package"]
        core_key = (pkg, entry["core"])
        cap = entry["core_capacity"]
        packages.add(pkg)
        if double_count_siblings:
            total_cap += cap
        else:
            prev = core_caps.get(core_key)
            if prev is not None and prev != cap:
                raise ValueError(f"inconsistent core capacity on {core_key}")
            if prev is None:
                core_caps[core_key] = cap
                total_cap += cap
    return {
        "logical_cpus": len(seen_ids),
        "packages": len(packages),
        "physical_cores": len(core_caps) if not double_count_siblings else len(seen_ids),
        "total_core_capacity": total_cap,
    }


def slot_word(generation: int, state: int, cpu_id: int = 0) -> int:
    return ((generation & 0xFFFF) << 48) | state | (cpu_id & 0xFFFF_FFFF)


def slot_id(word: int, generation: int, *, ignore_generation: bool = False) -> int | None:
    if ignore_generation:
        if (word & (0x3 << 32)) == SLOT_REPORTED:
            return word & 0xFFFF_FFFF
        return None
    if (word & ~0xFFFF_FFFF) == slot_word(generation, SLOT_REPORTED, 0):
        return word & 0xFFFF_FFFF
    return None


def model_smp_window(
    listed_ids: list[int],
    boot_id: int,
    generation: int,
    arrivals: dict[int, tuple[str, int, int]],
    *,
    ignore_generation: bool = False,
) -> dict[str, object]:
    """Independent reference state machine matching `fos_frame_api::smp::slot`.

    `arrivals[cpu_id] = (timing, arrival_gen, reported_id)` where `timing` is one of:
      - `"in_window"`: secondary CAS wins before BSP timeout closes slot
      - `"after_timeout"`: BSP closes slot first (`closed(gen)`), secondary late CAS fails
      - `"prior_generation"`: secondary attempts CAS using a stale generation tag
      - `"silent"`: secondary never writes
    """
    started = 0
    missing = 0
    first_missing: int | None = None
    mismatched = 0
    first_mismatched: int | None = None
    late_rejected = 0

    for target_id in listed_ids:
        if target_id == boot_id:
            continue
        word = slot_word(generation, SLOT_OPEN, 0)
        timing, arr_gen, rep_id = arrivals.get(target_id, ("silent", generation, target_id))
        expected_open = slot_word(arr_gen, SLOT_OPEN, 0)

        if timing == "in_window":
            # Secondary CAS from open(arr_gen) -> reported(arr_gen, rep_id)
            if ignore_generation or word == expected_open:
                word = slot_word(arr_gen, SLOT_REPORTED, rep_id)
            answer = slot_id(word, generation, ignore_generation=ignore_generation)
        elif timing == "after_timeout":
            # BSP timeout closes slot first; late secondary sees closed(gen) and parks.
            if word == slot_word(generation, SLOT_OPEN, 0):
                word = slot_word(generation, SLOT_CLOSED, 0)
            if word == expected_open:
                word = slot_word(arr_gen, SLOT_REPORTED, rep_id)
            else:
                late_rejected += 1
            answer = slot_id(word, generation, ignore_generation=ignore_generation)
        elif timing == "prior_generation":
            # New boot generation opened `open(generation)`, stale secondary carries `arr_gen != generation`.
            if ignore_generation or word == expected_open:
                word = slot_word(arr_gen, SLOT_REPORTED, rep_id)
            else:
                late_rejected += 1
            # BSP then closes open(generation) on timeout.
            if word == slot_word(generation, SLOT_OPEN, 0):
                word = slot_word(generation, SLOT_CLOSED, 0)
            answer = slot_id(word, generation, ignore_generation=ignore_generation)
        else:
            if word == slot_word(generation, SLOT_OPEN, 0):
                word = slot_word(generation, SLOT_CLOSED, 0)
            answer = slot_id(word, generation, ignore_generation=ignore_generation)

        if answer is None:
            missing += 1
            if first_missing is None:
                first_missing = target_id
        elif answer == target_id:
            started += 1
        else:
            mismatched += 1
            if first_mismatched is None:
                first_mismatched = target_id

    complete = (
        len(listed_ids) > 0
        and (started + 1) == len(listed_ids)
        and missing == 0
        and mismatched == 0
    )
    return {
        "listed": len(listed_ids),
        "started": started,
        "online": started + 1,
        "missing": missing,
        "first_missing": first_missing,
        "mismatched": mismatched,
        "first_mismatched": first_mismatched,
        "late_rejected": late_rejected,
        "complete": complete,
    }


def reconcile_events(expected_cases: tuple[str, ...], events: list[dict[str, object]]) -> dict[str, object]:
    """Reconcile terminal event list against frozen case inventory."""
    expected_set = set(expected_cases)
    counts: Counter[str] = Counter()
    duplicates: list[str] = []
    foreign: list[str] = []
    passed: list[str] = []
    failed: list[str] = []
    unrun_explicit: list[str] = []

    for ev in events:
        cid = str(ev.get("case", ""))
        counts[cid] += 1
        if counts[cid] > 1:
            duplicates.append(cid)
            continue
        if cid not in expected_set:
            foreign.append(cid)
            continue
        state = ev.get("state")
        if state == "passed":
            passed.append(cid)
        elif state == "failed":
            failed.append(cid)
        else:
            unrun_explicit.append(cid)

    seen_expected = {c for c in counts if c in expected_set}
    missing = [c for c in expected_cases if c not in seen_expected]
    unrun = list(dict.fromkeys([*unrun_explicit, *missing]))
    return {
        "expected": len(expected_cases),
        "passed": len(passed),
        "failed": len(failed),
        "unrun": len(unrun),
        "duplicates": sorted(set(duplicates)),
        "foreign": sorted(set(foreign)),
        "missing_cases": unrun,
        "failed_cases": failed,
    }


def make_event(
    *,
    run_id: str,
    attempt: str,
    case: str,
    step: int,
    tree: str,
    target: str,
    embedding: str,
    fixture: str,
    expected: object,
    observed: object,
    state: str,
    reason: str,
    elapsed_ms: int,
    first_divergence: str | None,
    isa: str,
    cpu_feature_mask: str,
    granule: int,
    boot_id: str,
    ordered_marker: str,
    register_class: str,
    replay_cmd: str,
    canary: str,
) -> dict[str, object]:
    ev: dict[str, object] = {
        "run": run_id,
        "attempt": attempt,
        "case": case,
        "step": step,
        "tree": tree,
        "target": target,
        "embedding": embedding,
        "fixture": fixture,
        "expected": expected,
        "observed": observed,
        "state": state,
        "reason": reason,
        "elapsed_ms": elapsed_ms,
        "first_divergence": first_divergence,
        "isa": isa,
        "cpu_feature_mask": cpu_feature_mask,
        "granule": granule,
        "boot_id": boot_id,
        "ordered_marker": ordered_marker,
        "register_class": register_class,
        "replay_cmd": replay_cmd,
        "leaked_canary": False,
    }
    encoded = json.dumps(ev, sort_keys=True)
    if canary in encoded:
        ev["leaked_canary"] = True
        ev["state"] = "failed"
        ev["reason"] = "CanaryLeakedInEvent"
        ev["first_divergence"] = ev["first_divergence"] or "CanaryLeakedInEvent"
        ev["observed"] = {"redacted": True}
    return ev


def run_unit_cases(
    run_id: str,
    tree: str,
    source_digest: str,
    canary: str,
    replay_base: str,
) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    step = 0

    # 1. fos-m65l: noncontiguous IDs + asymmetric siblings + Rust unit inventory binding + seeded mutant
    step += 1
    t0 = time.monotonic()
    missing_x86 = verify_rust_unit_inventory(
        "crates/frame/fos-frame-x86_64/tests/frm02.rs", EXPECTED_X86_UNIT_TESTS[:5]
    )
    missing_arm = verify_rust_unit_inventory(
        "crates/frame/fos-frame-aarch64/tests/frm03.rs", EXPECTED_ARM_UNIT_TESTS[4:]
    )
    # Noncontiguous x2APIC-style + asymmetric SMT siblings:
    # pkg 0: core 0 has 2 threads (IDs 0, 1; cap 1024), core 1 has 1 thread (ID 2; cap 1024)
    # pkg 1: core 0 has 3 threads (IDs 8, 9, 10; cap 512), core 2 has 1 thread (ID 14; cap 512)
    # Note gaps at IDs 3..7, 11..13, and asymmetric core widths 2, 1, 3, 1.
    asymmetric_cpus = [
        {"id": 0, "package": 0, "core": 0, "core_capacity": 1024},
        {"id": 1, "package": 0, "core": 0, "core_capacity": 1024},
        {"id": 2, "package": 0, "core": 1, "core_capacity": 1024},
        {"id": 8, "package": 1, "core": 0, "core_capacity": 512},
        {"id": 9, "package": 1, "core": 0, "core_capacity": 512},
        {"id": 10, "package": 1, "core": 0, "core_capacity": 512},
        {"id": 14, "package": 1, "core": 2, "core_capacity": 512},
    ]
    clean = model_topology_capacity(asymmetric_cpus, double_count_siblings=False)
    mutant = model_topology_capacity(asymmetric_cpus, double_count_siblings=True)
    dup_refused = False
    try:
        model_topology_capacity([*asymmetric_cpus, {"id": 8, "package": 1, "core": 0, "core_capacity": 512}])
    except ValueError:
        dup_refused = True
    exp1 = {
        "logical_cpus": 7,
        "packages": 2,
        "physical_cores": 4,
        "total_core_capacity": 3072,
        "mutant_caught": True,
        "duplicate_id_refused": True,
        "missing_rust_tests": 0,
    }
    obs1 = {
        **clean,
        "mutant_caught": (
            mutant["physical_cores"] != exp1["physical_cores"]
            and mutant["total_core_capacity"] != exp1["total_core_capacity"]
        ),
        "duplicate_id_refused": dup_refused,
        "missing_rust_tests": len(missing_x86) + len(missing_arm),
    }
    ok1 = obs1 == exp1
    div1 = None if ok1 else f"m65l_model_or_inventory_mismatch:x86={missing_x86},arm={missing_arm}"
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-unit-m65l-{run_id}",
            case="fos-m65l-sim-noncontiguous-ids-asymmetric-siblings",
            step=step,
            tree=tree,
            target="fos-frame-x86_64+fos-frame-aarch64",
            embedding="Simulated",
            fixture=source_digest,
            expected=exp1,
            observed=obs1,
            state="passed" if ok1 else "failed",
            reason="ok" if ok1 else "TopologyModelOrBindingMismatch",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=div1,
            isa="x86_64+aarch64",
            cpu_feature_mask="cpuid:0xb,0x1f;acpi:madt,pptt,srat,slit;dtb:cpu-map",
            granule=4096,
            boot_id=f"sim-m65l-{run_id}",
            ordered_marker="FOS_TOPO:cpus,FOS_TOPO:numa",
            register_class="cpuid+mpidr_el1_affinity",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 2. fos-w4qs: timeout + late membership across boot generations + Rust unit binding + seeded mutant
    step += 1
    t0 = time.monotonic()
    missing_x86_w4 = verify_rust_unit_inventory(
        "crates/frame/fos-frame-x86_64/tests/frm02.rs", EXPECTED_X86_UNIT_TESTS[5:]
    )
    missing_arm_w4 = verify_rust_unit_inventory(
        "crates/frame/fos-frame-aarch64/tests/frm03.rs", EXPECTED_ARM_UNIT_TESTS[:4]
    )
    listed = [0, 2, 8, 10]
    # Generation 1: CPU 2 joins on time, CPU 8 misses window (after_timeout), CPU 10 reports wrong ID 99
    gen1 = model_smp_window(
        listed,
        0,
        1,
        {
            2: ("in_window", 1, 2),
            8: ("after_timeout", 1, 8),
            10: ("in_window", 1, 99),
        },
    )
    # Generation 2: CPU 2 joins cleanly; CPU 8 arrives late carrying stale generation 1 tag -> must be refused!
    gen2_clean = model_smp_window(
        [0, 2, 8],
        0,
        2,
        {
            2: ("in_window", 2, 2),
            8: ("prior_generation", 1, 8),
        },
        ignore_generation=False,
    )
    # Seeded mutant ignoring generation tags wrongly accepts stale gen-1 arrival in gen 2!
    gen2_mutant = model_smp_window(
        [0, 2, 8],
        0,
        2,
        {
            2: ("in_window", 2, 2),
            8: ("prior_generation", 1, 8),
        },
        ignore_generation=True,
    )
    # Clean full online control on generation 3
    gen3_ok = model_smp_window(
        listed,
        0,
        3,
        {2: ("in_window", 3, 2), 8: ("in_window", 3, 8), 10: ("in_window", 3, 10)},
    )
    exp2 = {
        "gen1_complete": False,
        "gen1_missing": 1,
        "gen1_first_missing": 8,
        "gen1_mismatched": 1,
        "gen1_first_mismatched": 10,
        "gen2_stale_refused": True,
        "gen2_mutant_caught": True,
        "gen3_complete": True,
        "gen3_online": 4,
        "missing_rust_tests": 0,
    }
    obs2 = {
        "gen1_complete": gen1["complete"],
        "gen1_missing": gen1["missing"],
        "gen1_first_missing": gen1["first_missing"],
        "gen1_mismatched": gen1["mismatched"],
        "gen1_first_mismatched": gen1["first_mismatched"],
        "gen2_stale_refused": (
            gen2_clean["complete"] is False
            and gen2_clean["missing"] == 1
            and gen2_clean["first_missing"] == 8
            and gen2_clean["late_rejected"] == 1
        ),
        "gen2_mutant_caught": (gen2_mutant["complete"] is True and gen2_clean["complete"] is False),
        "gen3_complete": gen3_ok["complete"],
        "gen3_online": gen3_ok["online"],
        "missing_rust_tests": len(missing_x86_w4) + len(missing_arm_w4),
    }
    ok2 = obs2 == exp2
    div2 = None if ok2 else f"w4qs_model_or_inventory_mismatch:x86={missing_x86_w4},arm={missing_arm_w4}"
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-unit-w4qs-{run_id}",
            case="fos-w4qs-sim-timeout-and-late-generation-refusal",
            step=step,
            tree=tree,
            target="fos-frame-api+fos-frame-x86_64+fos-frame-aarch64",
            embedding="Simulated",
            fixture=source_digest,
            expected=exp2,
            observed=obs2,
            state="passed" if ok2 else "failed",
            reason="ok" if ok2 else "SmpGenerationOrTimeoutMismatch",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=div2,
            isa="x86_64+aarch64",
            cpu_feature_mask="x2apic+pmtmr;psci_hvc+cntpct_el0",
            granule=4096,
            boot_id=f"sim-w4qs-{run_id}",
            ordered_marker="FOS_SMP:start",
            register_class="atomic_u64_slot_cas",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 3. fos-m65l static judge mutants across x86_64 NUMA and aarch64 ACPI/DTB NUMA
    step += 1
    t0 = time.monotonic()
    att_x = f"frm07-st-x-{run_id}"
    att_a = f"frm07-st-a-{run_id}"
    x_argv = ["qemu-system-x86_64", "-machine", "q35", *NUMA_ARGS]
    a_acpi_argv = ["qemu-system-aarch64", "-machine", "virt,gic-version=3", *VIRT_NUMA_ARGS]
    a_dtb_argv = ["qemu-system-aarch64", "-machine", "virt,gic-version=3,acpi=off", *VIRT_NUMA_ARGS]
    x_good = [
        f"FOS_TOPO:cpus arch=x86_64 attempt={att_x} leaf=0xb thread_bits=1 core_bits=2 cpus=12 online=12 packages=2 cores=6 boot=0 tiers=uniform ok",
        f"FOS_TOPO:numa arch=x86_64 attempt={att_x} nodes=2 ids=0,1 cpus=6,6 memory=0x3fa0000,0x4000000 distances=10,21/21,10 ok",
    ]
    a_acpi_good = [
        f"FOS_TOPO:cpus arch=aarch64 attempt={att_a} source=pptt cpus=8 packages=2 clusters=2 cores=4 boot=0x0 tiers=unread ok",
        f"FOS_TOPO:numa arch=aarch64 attempt={att_a} nodes=2 ids=0,1 cpus=4,4 memory=0x8000000,0x1000000 distances=10,21/21,10 ok",
    ]
    a_dtb_good = [
        a_acpi_good[0].replace("source=pptt", "source=cpu-map"),
        a_acpi_good[1],
    ]
    checks3 = {
        "x86_numa_good": topology_divergence(x_good, "x86_64", att_x, x_argv) is None,
        "arm_acpi_numa_good": topology_divergence(a_acpi_good, "aarch64", att_a, a_acpi_argv) is None,
        "arm_dtb_numa_good": topology_divergence(a_dtb_good, "aarch64", att_a, a_dtb_argv) is None,
        "neg_x86_double_cores": topology_divergence(
            [x_good[0].replace("cores=6", "cores=12"), x_good[1]], "x86_64", att_x, x_argv
        ) is not None,
        "neg_x86_bad_distance": topology_divergence(
            [x_good[0], x_good[1].replace("10,21/21,10", "10,20/20,10")], "x86_64", att_x, x_argv
        ) is not None,
        "neg_arm_wrong_source": topology_divergence(a_acpi_good, "aarch64", att_a, a_dtb_argv) is not None,
        "neg_missing_numa_line": topology_divergence([x_good[0]], "x86_64", att_x, x_argv) is not None,
        "neg_unrecognized_smp_argv": topology_divergence(
            x_good, "x86_64", att_x, ["qemu-system-x86_64", "-smp", "4"]
        ) is not None,
    }
    ok3 = all(checks3.values())
    first_bad3 = next((k for k, v in checks3.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-static-topo-{run_id}",
            case="fos-m65l-static-judge-topology-mutants",
            step=step,
            tree=tree,
            target="scripts/test_frm02_e2e.py:topology_divergence",
            embedding="Static",
            fixture=source_digest,
            expected={k: True for k in checks3},
            observed=checks3,
            state="passed" if ok3 else "failed",
            reason="ok" if ok3 else f"TopologyJudgeControlFailed:{first_bad3}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad3,
            isa="x86_64+aarch64",
            cpu_feature_mask="static_judge",
            granule=4096,
            boot_id=f"static-topo-{run_id}",
            ordered_marker="FOS_TOPO:cpus,FOS_TOPO:numa",
            register_class="none",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 4. fos-w4qs static judge mutants on smp_divergence
    step += 1
    t0 = time.monotonic()
    x_smp_ok = [("FOS_BOOT:timer", f"FOS_SMP:start arch=x86_64 attempt={att_x} listed=12 started=11 online=12 ok")]
    a4_argv = ["qemu-system-aarch64", "-machine", "virt,gic-version=3", *VIRT_SMP_ARGS]
    a4_smp_ok = [("FOS_BOOT:timer", f"FOS_SMP:start arch=aarch64 attempt={att_a} listed=4 started=3 online=4 ok")]
    a8_smp_ok = [("FOS_BOOT:timer", f"FOS_SMP:start arch=aarch64 attempt={att_a} listed=8 started=7 online=8 ok")]
    checks4 = {
        "x86_12_good": smp_divergence(x_smp_ok, "x86_64", att_x, x_argv) is None,
        "arm_4_good": smp_divergence(a4_smp_ok, "aarch64", att_a, a4_argv) is None,
        "arm_8_good": smp_divergence(a8_smp_ok, "aarch64", att_a, a_acpi_argv) is None,
        "neg_missing_secondary": smp_divergence(
            [("FOS_BOOT:timer", f"FOS_SMP:start arch=x86_64 attempt={att_x} listed=12 started=10 online=11 missing=1 first_missing=8 fail")],
            "x86_64",
            att_x,
            x_argv,
        ) is not None,
        "neg_mismatched_id": smp_divergence(
            [("FOS_BOOT:timer", f"FOS_SMP:start arch=aarch64 attempt={att_a} listed=4 started=2 online=3 mismatched=1 first_mismatched=2 fail")],
            "aarch64",
            att_a,
            a4_argv,
        ) is not None,
        "neg_wrong_stage": smp_divergence(
            [("FOS_BOOT:ready", a8_smp_ok[0][1])], "aarch64", att_a, a_acpi_argv
        ) is not None,
        "neg_duplicate_line": smp_divergence([*a4_smp_ok, *a4_smp_ok], "aarch64", att_a, a4_argv) is not None,
        "neg_stale_attempt": smp_divergence(x_smp_ok, "x86_64", "stale-attempt", x_argv) is not None,
    }
    ok4 = all(checks4.values())
    first_bad4 = next((k for k, v in checks4.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-static-smp-{run_id}",
            case="fos-w4qs-static-judge-smp-mutants",
            step=step,
            tree=tree,
            target="scripts/test_frm02_e2e.py:smp_divergence",
            embedding="Static",
            fixture=source_digest,
            expected={k: True for k in checks4},
            observed=checks4,
            state="passed" if ok4 else "failed",
            reason="ok" if ok4 else f"SmpJudgeControlFailed:{first_bad4}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad4,
            isa="x86_64+aarch64",
            cpu_feature_mask="static_judge",
            granule=4096,
            boot_id=f"static-smp-{run_id}",
            ordered_marker="FOS_BOOT:timer->FOS_SMP:start",
            register_class="none",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 5. fos-q0jn inventory reconciliation + canary redaction control
    step += 1
    t0 = time.monotonic()
    frozen = ("a", "b", "c")
    rec_clean = reconcile_events(frozen, [{"case": c, "state": "passed"} for c in frozen])
    rec_miss = reconcile_events(frozen, [{"case": "a", "state": "passed"}])
    rec_dup = reconcile_events(
        frozen, [{"case": "a", "state": "passed"}, {"case": "a", "state": "passed"}, {"case": "b", "state": "passed"}, {"case": "c", "state": "passed"}]
    )
    rec_foreign = reconcile_events(
        frozen, [*[{"case": c, "state": "passed"} for c in frozen], {"case": "bogus", "state": "passed"}]
    )
    leaked_probe = make_event(
        run_id=run_id,
        attempt="probe",
        case="probe",
        step=1,
        tree=tree,
        target="probe",
        embedding="Static",
        fixture=source_digest,
        expected="ok",
        observed={"secret": canary},
        state="passed",
        reason="ok",
        elapsed_ms=0,
        first_divergence=None,
        isa="none",
        cpu_feature_mask="none",
        granule=4096,
        boot_id="probe",
        ordered_marker="none",
        register_class="none",
        replay_cmd="none",
        canary=canary,
    )
    checks5 = {
        "clean_ok": rec_clean["passed"] == 3 and rec_clean["unrun"] == 0 and not rec_clean["duplicates"] and not rec_clean["foreign"],
        "missing_caught": rec_miss["unrun"] == 2 and rec_miss["missing_cases"] == ["b", "c"],
        "duplicate_caught": rec_dup["duplicates"] == ["a"],
        "foreign_caught": rec_foreign["foreign"] == ["bogus"],
        "canary_redacted_and_failed": (
            leaked_probe["leaked_canary"] is True
            and leaked_probe["state"] == "failed"
            and canary not in json.dumps(leaked_probe)
        ),
    }
    ok5 = all(checks5.values())
    first_bad5 = next((k for k, v in checks5.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-reconcile-{run_id}",
            case="fos-q0jn-reconcile-missing-duplicate-foreign",
            step=step,
            tree=tree,
            target="scripts/test_frm07_e2e.py:reconcile_events",
            embedding="Static",
            fixture=source_digest,
            expected={k: True for k in checks5},
            observed=checks5,
            state="passed" if ok5 else "failed",
            reason="ok" if ok5 else f"ReconcileControlFailed:{first_bad5}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad5,
            isa="x86_64+aarch64",
            cpu_feature_mask="static_reconciler",
            granule=4096,
            boot_id=f"static-rec-{run_id}",
            ordered_marker="events.jsonl",
            register_class="none",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 6. fos-q0jn missing EFI strict Doctrine C5 did-not-run (exit 2) control
    step += 1
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="frm07-noefi-") as noefi_td:
        missing_x = Path(noefi_td) / "missing-x86.efi"
        missing_a = Path(noefi_td) / "missing-arm.efi"
        proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--x86-efi",
                str(missing_x),
                "--arm-efi",
                str(missing_a),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    parsed_noefi: dict[str, object] = {}
    try:
        parsed_noefi = json.loads(proc.stdout)
    except json.JSONDecodeError:
        parsed_noefi = {}
    ok6 = (
        proc.returncode == 2
        and parsed_noefi.get("status") == "did-not-run"
        and parsed_noefi.get("cases_passed") == 0
        and parsed_noefi.get("cases_unrun") == len(ALL_CASES)
        and parsed_noefi.get("qualifies_frm07_qemu_smp_and_topology") is False
    )
    obs6 = {
        "exit_code": proc.returncode,
        "status": parsed_noefi.get("status"),
        "cases_passed": parsed_noefi.get("cases_passed"),
        "cases_unrun": parsed_noefi.get("cases_unrun"),
    }
    exp6 = {
        "exit_code": 2,
        "status": "did-not-run",
        "cases_passed": 0,
        "cases_unrun": len(ALL_CASES),
    }
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm07-noefi-{run_id}",
            case="fos-q0jn-neg-missing-efi-did-not-run",
            step=step,
            tree=tree,
            target="scripts/test_frm07_e2e.py",
            embedding="Static",
            fixture=source_digest,
            expected=exp6,
            observed=obs6,
            state="passed" if ok6 else "failed",
            reason="ok" if ok6 else "MissingEfiDidNotReturnExit2",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=None if ok6 else f"exit={proc.returncode}",
            isa="x86_64+aarch64",
            cpu_feature_mask="three_state_gate",
            granule=4096,
            boot_id=f"static-noefi-{run_id}",
            ordered_marker="did-not-run",
            register_class="none",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    return events


def run_live_boot(
    *,
    arch: str,
    machine: str,
    qemu_bin: str,
    firmware_path: Path,
    efi_bytes: bytes,
    wire: bytes,
    case_id: str,
    attempt: str,
    cpu_arg: str,
    extra_args: list[str],
    required_tokens: tuple[str, ...],
    scratch: Path,
    timeout_s: float,
) -> tuple[dict[str, object], str | None]:
    """Build an ephemeral FAT16 GPT ESP image, boot headless QEMU, judge it, and tear down the ESP."""
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    base_inv = Q35_INVENTORY if arch == "x86_64" else VIRT_INVENTORY
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    with tempfile.TemporaryDirectory(prefix=f"{case_id}-", dir=str(scratch)) as ephem_td:
        img = build_fat16_esp_image(
            Path(ephem_td) / f"{case_id}.img",
            efi_bytes,
            efi_name,
            cfg_bytes,
            probe_inputs(arch, wire, case_id),
            disk_signature=secrets.randbits(32),
        )
        res = run_qemu_case(
            arch,
            machine,
            qemu_bin,
            firmware_path,
            img,
            cpu_arg,
            extra_args,
            attempt,
            timeout_s=timeout_s,
        )
        # Preserve observed markers and argv before ephemeral ESP teardown removes the disk image.
        div = case_divergence(
            res,
            arch,
            attempt,
            "pass",
            required_tokens,
            case_inventory(base_inv, extra_args),
            disk_facts(img),
        )
    return res, div


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FRM.07 G1 SMP bring-up and topology integrated E2E verifier (fos-q0jn)."
    )
    parser.add_argument("--unit", action="store_true", help="Run Simulated + Static contract cases only")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=25.0, help="Per-guest silence timeout in seconds")
    parser.add_argument("--events", type=Path, default=None, help="Optional explicit events.jsonl output path")
    args = parser.parse_args()

    run_id = f"frm07-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = secrets.token_hex(16)
    source_digest, missing_sources = frozen_source_digest()
    replay_base = "python3 -IB scripts/test_frm07_e2e.py"

    if missing_sources:
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "missing_sources": missing_sources,
                    "cases_total": len(UNIT_CASES if args.unit else ALL_CASES),
                    "cases_passed": 0,
                    "cases_failed": 0,
                    "cases_unrun": len(UNIT_CASES if args.unit else ALL_CASES),
                    "qualifies_frm07_qemu_smp_and_topology": False,
                    "qualifies_percpu_and_ipi_scheduling": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    active_cases = UNIT_CASES if args.unit else ALL_CASES
    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
    x86_fw = lab06.find_edk2_firmware("x86_64")
    arm_fw = lab06.find_edk2_firmware("aarch64")

    if not args.unit:
        missing_prereqs: list[str] = []
        if tree == "unbound":
            missing_prereqs.append("matching index snapshot for Frame and scripts")
        if x86_qemu is None:
            missing_prereqs.append("qemu-system-x86_64")
        if arm_qemu is None:
            missing_prereqs.append("qemu-system-aarch64")
        if x86_fw is None:
            missing_prereqs.append("edk2-x86_64-code.fd")
        if arm_fw is None:
            missing_prereqs.append("edk2-aarch64-code.fd")
        if not args.x86_efi.is_file():
            missing_prereqs.append(str(args.x86_efi))
        if not args.arm_efi.is_file():
            missing_prereqs.append(str(args.arm_efi))
        if missing_prereqs:
            print(
                json.dumps(
                    {
                        "run": run_id,
                        "tree": tree,
                        "status": "did-not-run",
                        "cases_total": len(active_cases),
                        "cases_passed": 0,
                        "cases_failed": 0,
                        "cases_unrun": len(active_cases),
                        "missing_prerequisites": missing_prereqs,
                        "qualifies_frm07_qemu_smp_and_topology": False,
                        "qualifies_percpu_and_ipi_scheduling": False,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 2

    scratch = safe_scratch_base() / f"{run_id}-{uuid.uuid4().hex[:8]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = args.events if args.events is not None else (scratch / "events.jsonl")
    events_path.parent.mkdir(parents=True, exist_ok=True)

    events = run_unit_cases(run_id, tree, source_digest, canary, replay_base)
    x86_efi_sha = None
    arm_efi_sha = None
    stack_info: dict[str, object] = {}

    if not args.unit:
        x86_efi_bytes = args.x86_efi.read_bytes()
        arm_efi_bytes = args.arm_efi.read_bytes()
        x86_efi_sha = sha256_bytes(x86_efi_bytes)
        arm_efi_sha = sha256_bytes(arm_efi_bytes)
        budget = frame_evidence.STACK_BUDGET
        for arch_key, blob in (("x86_64", x86_efi_bytes), ("aarch64", arm_efi_bytes)):
            try:
                depth, chain = (
                    frame_evidence.stack_depth_x86(blob)
                    if arch_key == "x86_64"
                    else frame_evidence.stack_depth(blob)
                )
                stack_info[arch_key] = {
                    "stack_depth": depth,
                    "stack_budget": budget,
                    "stack_chain": [f"{rva:#x}:{sz}" for rva, sz in chain],
                }
                if depth > budget:
                    print(
                        json.dumps(
                            {
                                "run": run_id,
                                "tree": tree,
                                "status": "failed",
                                "reason": f"{arch_key} static stack depth {depth} exceeds {budget}",
                                "stack": stack_info,
                                "qualifies_frm07_qemu_smp_and_topology": False,
                                "qualifies_percpu_and_ipi_scheduling": False,
                            },
                            indent=2,
                            sort_keys=True,
                        )
                    )
                    return 1
            except ValueError as err:
                print(
                    json.dumps(
                        {
                            "run": run_id,
                            "tree": tree,
                            "status": "failed",
                            "reason": f"{arch_key} stack depth unbounded: {err}",
                            "qualifies_frm07_qemu_smp_and_topology": False,
                            "qualifies_percpu_and_ipi_scheduling": False,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 1

        x86_info, _, _ = frm01.staging_inputs("x86_64")
        x86_wire = frm01.encode_boot_info(x86_info)
        frm01.decode_and_validate_boot_info(x86_wire)
        arm_info, _, _ = frm01.staging_inputs("aarch64")
        arm_wire = frm01.encode_boot_info(arm_info)
        frm01.decode_and_validate_boot_info(arm_wire)

        replay_native = f"{replay_base} --x86-efi {args.x86_efi} --arm-efi {args.arm_efi} --timeout {args.timeout}"

        live_specs = [
            (
                "fos-m65l-w4qs-x86-q35-uniprocessor-live",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                [],
                ("bp_count=1", "pf_count=1", "source=x2apic_oneshot"),
                "cpuid:0xb;x2apic+smep+smap+rdrand",
                "x2apic_id+cpuid+msr",
                {"listed": 1, "started": 0, "online": 1, "packages": 1, "cores": 1, "nodes": 1},
            ),
            (
                "fos-m65l-w4qs-x86-q35-12cpu-numa-live",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                list(NUMA_ARGS),
                ("bp_count=1", "pf_count=1", "source=x2apic_oneshot"),
                "cpuid:0xb;x2apic+smep+smap+rdrand;acpi:madt,srat,slit",
                "x2apic_id+icr+pmtmr+cpuid",
                {"listed": 12, "started": 11, "online": 12, "packages": 2, "cores": 6, "nodes": 2, "distances": "10,21/21,10"},
            ),
            (
                "fos-w4qs-aarch64-virt-4cpu-smp-acpi-live",
                "aarch64",
                "virt,gic-version=3",
                ARM_CPU_ARGS,
                list(VIRT_SMP_ARGS),
                ("desc=acpi",),
                "armv8.1+;gicv3;acpi:madt,pptt;psci_hvc",
                "mpidr_el1+cntpct_el0+psci_hvc",
                {"listed": 4, "started": 3, "online": 4, "packages": 1, "clusters": 1, "cores": 4, "source": "pptt"},
            ),
            (
                "fos-w4qs-aarch64-virt-4cpu-smp-dtb-live",
                "aarch64",
                "virt,gic-version=3,acpi=off",
                ARM_CPU_ARGS,
                list(VIRT_SMP_ARGS),
                ("desc=dtb",),
                "armv8.1+;gicv3;dtb:cpu-map;psci_hvc",
                "mpidr_el1+cntpct_el0+psci_hvc",
                {"listed": 4, "started": 3, "online": 4, "packages": 1, "clusters": 1, "cores": 4, "source": "cpu-map"},
            ),
            (
                "fos-m65l-w4qs-aarch64-virt-8cpu-numa-acpi-live",
                "aarch64",
                "virt,gic-version=3",
                ARM_CPU_ARGS,
                list(VIRT_NUMA_ARGS),
                ("desc=acpi",),
                "armv8.1+;gicv3;acpi:madt,pptt,srat,slit;psci_hvc",
                "mpidr_el1+cntpct_el0+psci_hvc",
                {"listed": 8, "started": 7, "online": 8, "packages": 2, "clusters": 2, "cores": 4, "nodes": 2, "source": "pptt"},
            ),
            (
                "fos-m65l-w4qs-aarch64-virt-8cpu-numa-dtb-live",
                "aarch64",
                "virt,gic-version=3,acpi=off",
                ARM_CPU_ARGS,
                list(VIRT_NUMA_ARGS),
                ("desc=dtb",),
                "armv8.1+;gicv3;dtb:cpu-map,numa-node-id,distance-map;psci_hvc",
                "mpidr_el1+cntpct_el0+psci_hvc",
                {"listed": 8, "started": 7, "online": 8, "packages": 2, "clusters": 2, "cores": 4, "nodes": 2, "source": "cpu-map"},
            ),
            (
                "fos-q0jn-x86-numa-teardown-fresh-repeat",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                list(NUMA_ARGS),
                ("bp_count=1", "pf_count=1", "source=x2apic_oneshot"),
                "cpuid:0xb;x2apic+smep+smap+rdrand;acpi:madt,srat,slit",
                "x2apic_id+icr+pmtmr+cpuid",
                {"listed": 12, "started": 11, "online": 12, "packages": 2, "cores": 6, "nodes": 2, "fresh_repeat": True},
            ),
            (
                "fos-q0jn-aarch64-numa-teardown-fresh-repeat",
                "aarch64",
                "virt,gic-version=3",
                ARM_CPU_ARGS,
                list(VIRT_NUMA_ARGS),
                ("desc=acpi",),
                "armv8.1+;gicv3;acpi:madt,pptt,srat,slit;psci_hvc",
                "mpidr_el1+cntpct_el0+psci_hvc",
                {"listed": 8, "started": 7, "online": 8, "packages": 2, "clusters": 2, "cores": 4, "nodes": 2, "fresh_repeat": True},
            ),
        ]

        captured_x86_numa: tuple[dict[str, object], str, list[str]] | None = None
        captured_arm_numa: tuple[dict[str, object], str, list[str]] | None = None
        seen_boot_attempts: set[str] = set()
        step = len(events)

        for (cid, arch, machine, cpu_arg, extra_args, req_tokens, fmask, rclass, exp_summary) in live_specs:
            step += 1
            t0 = time.monotonic()
            attempt = f"{cid.replace('fos-', '')}-{run_id}-{step}"
            assert attempt not in seen_boot_attempts
            seen_boot_attempts.add(attempt)
            efi_bytes = x86_efi_bytes if arch == "x86_64" else arm_efi_bytes
            efi_sha = x86_efi_sha if arch == "x86_64" else arm_efi_sha
            wire = x86_wire if arch == "x86_64" else arm_wire
            qbin = x86_qemu if arch == "x86_64" else arm_qemu
            fw = x86_fw if arch == "x86_64" else arm_fw
            assert qbin is not None and fw is not None and efi_sha is not None

            res, div = run_live_boot(
                arch=arch,
                machine=machine,
                qemu_bin=qbin,
                firmware_path=fw,
                efi_bytes=efi_bytes,
                wire=wire,
                case_id=cid,
                attempt=attempt,
                cpu_arg=cpu_arg,
                extra_args=extra_args,
                required_tokens=req_tokens,
                scratch=scratch,
                timeout_s=args.timeout,
            )
            topo_lines: list[str] = res.get("topology_lines", [])  # type: ignore[assignment]
            smp_lines: list[tuple[str, str]] = res.get("smp", [])  # type: ignore[assignment]
            acpi_lines: list[str] = res.get("acpi_lines", [])  # type: ignore[assignment]
            if cid == "fos-m65l-w4qs-x86-q35-12cpu-numa-live" and div is None:
                captured_x86_numa = (res, attempt, list(res.get("argv", [])))  # type: ignore[arg-type]
            elif cid == "fos-m65l-w4qs-aarch64-virt-8cpu-numa-acpi-live" and div is None:
                captured_arm_numa = (res, attempt, list(res.get("argv", [])))  # type: ignore[arg-type]

            events.append(
                make_event(
                    run_id=run_id,
                    attempt=attempt,
                    case=cid,
                    step=step,
                    tree=tree,
                    target=f"fos-boot.efi:{arch}",
                    embedding="Native",
                    fixture=efi_sha,
                    expected=exp_summary,
                    observed={
                        "returncode": res.get("returncode"),
                        "timed_out": res.get("timed_out"),
                        "topology_lines": topo_lines,
                        "smp_lines": [f"{st}|{ln}" for st, ln in smp_lines],
                        "acpi_madt_present": any(ln.startswith("FOS_ACPI:madt ") for ln in acpi_lines),
                        "stages_passed": res.get("judged", {}).get("stages_passed"),  # type: ignore[union-attr]
                    },
                    state="passed" if div is None else "failed",
                    reason="ok" if div is None else div,
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=div,
                    isa=arch,
                    cpu_feature_mask=fmask,
                    granule=4096,
                    boot_id=attempt,
                    ordered_marker="FOS_TOPO:cpus->FOS_TOPO:numa->FOS_BOOT:timer->FOS_SMP:start->FOS_BOOT:ready",
                    register_class=rclass,
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # 3 seeded negative controls over real captured dual-ISA QEMU serial traces
        # (a) Missing secondary on real captured x86_64 12-CPU NUMA trace
        step += 1
        t0 = time.monotonic()
        if captured_x86_numa is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-x86-miss-{run_id}",
                    case="fos-w4qs-neg-live-x86-missing-secondary",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=x86_efi_sha or source_digest,
                    expected="judge_rejects_missing_secondary",
                    observed="missing_baseline_x86_numa_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_SMP:start",
                    register_class="x2apic_id",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_argv = captured_x86_numa
            cap_smp: list[tuple[str, str]] = list(cap_res["smp"])  # type: ignore[arg-type]
            needle = "listed=12 started=11 online=12 ok"
            mutated_smp = [
                (
                    st,
                    ln.replace(needle, "listed=12 started=10 online=11 missing=1 first_missing=8 fail", 1),
                )
                for st, ln in cap_smp
            ]
            mutated_ok = bool(cap_smp) and mutated_smp != cap_smp
            div_neg = smp_divergence(mutated_smp, "x86_64", cap_att, cap_argv)
            passed_neg = mutated_ok and div_neg is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-x86-miss-{run_id}",
                    case="fos-w4qs-neg-live-x86-missing-secondary",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps(mutated_smp).encode("utf-8")),
                    expected={"rejected": True},
                    observed={"mutated": mutated_ok, "divergence": div_neg},
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfMissingSecondary",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfMissingSecondary",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_SMP:start",
                    register_class="x2apic_id",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # (b) Double-counted SMT sibling cores on real captured x86_64 12-CPU NUMA trace
        step += 1
        t0 = time.monotonic()
        if captured_x86_numa is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-x86-cores-{run_id}",
                    case="fos-m65l-neg-live-x86-double-counted-cores",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=x86_efi_sha or source_digest,
                    expected="judge_rejects_double_counted_cores",
                    observed="missing_baseline_x86_numa_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_TOPO:cpus",
                    register_class="cpuid",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_argv = captured_x86_numa
            cap_topo: list[str] = list(cap_res["topology_lines"])  # type: ignore[arg-type]
            mutated_topo = [ln.replace("packages=2 cores=6", "packages=2 cores=12", 1) for ln in cap_topo]
            mutated_ok = bool(cap_topo) and mutated_topo != cap_topo
            div_neg = topology_divergence(mutated_topo, "x86_64", cap_att, cap_argv)
            passed_neg = mutated_ok and div_neg is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-x86-cores-{run_id}",
                    case="fos-m65l-neg-live-x86-double-counted-cores",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps(mutated_topo).encode("utf-8")),
                    expected={"rejected": True},
                    observed={"mutated": mutated_ok, "divergence": div_neg},
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfDoubleCountedCores",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfDoubleCountedCores",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_TOPO:cpus",
                    register_class="cpuid",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # (c) Wrong FOS_SMP:start stage ordering + corrupted NUMA distance on real captured aarch64 8-CPU NUMA trace
        step += 1
        t0 = time.monotonic()
        if captured_arm_numa is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-arm-stage-{run_id}",
                    case="fos-w4qs-neg-live-aarch64-wrong-stage-and-numa",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:aarch64",
                    embedding="Native",
                    fixture=arm_efi_sha or source_digest,
                    expected="judge_rejects_wrong_stage_and_numa",
                    observed="missing_baseline_arm_numa_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="aarch64",
                    cpu_feature_mask=ARM_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_BOOT:timer->FOS_SMP:start",
                    register_class="mpidr_el1",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_argv = captured_arm_numa
            cap_smp = list(cap_res["smp"])  # type: ignore[arg-type]
            cap_topo = list(cap_res["topology_lines"])  # type: ignore[arg-type]
            mut_stage = [("FOS_BOOT:ready", ln) for _, ln in cap_smp]
            mut_dist = [ln.replace("distances=10,21/21,10", "distances=10,20/20,10", 1) for ln in cap_topo]
            moved_ok = bool(cap_smp) and mut_stage != cap_smp and bool(cap_topo) and mut_dist != cap_topo
            div_stage = smp_divergence(mut_stage, "aarch64", cap_att, cap_argv) if moved_ok else None
            div_dist = topology_divergence(mut_dist, "aarch64", cap_att, cap_argv) if moved_ok else None
            passed_neg = moved_ok and div_stage is not None and div_dist is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm07-neg-arm-stage-{run_id}",
                    case="fos-w4qs-neg-live-aarch64-wrong-stage-and-numa",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:aarch64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps({"smp": mut_stage, "topo": mut_dist}).encode("utf-8")),
                    expected={"stage_rejected": True, "distance_rejected": True},
                    observed={
                        "reordered": moved_ok,
                        "stage_divergence": div_stage,
                        "distance_divergence": div_dist,
                    },
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfArmStageOrDistanceDefect",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfArmStageOrDistanceDefect",
                    isa="aarch64",
                    cpu_feature_mask=ARM_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_BOOT:timer->FOS_SMP:start",
                    register_class="mpidr_el1",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True)
            if canary in line:
                raise RuntimeError("canary secret leaked into events.jsonl")
            fh.write(line + "\n")

    rec = reconcile_events(active_cases, events)
    has_failure = bool(rec["failed"] or rec["duplicates"] or rec["foreign"] or any(ev.get("leaked_canary") for ev in events))
    has_unrun = bool(rec["unrun"])
    status = "failed" if has_failure else ("did-not-run" if has_unrun else "passed")

    summary = {
        "run": run_id,
        "tree": tree,
        "status": status,
        "mode": "unit" if args.unit else "full",
        "events_path": str(events_path),
        "source_digest": source_digest,
        "x86_efi_sha256": x86_efi_sha,
        "arm_efi_sha256": arm_efi_sha,
        "stack": stack_info,
        "cases_total": rec["expected"],
        "cases_passed": rec["passed"],
        "cases_failed": rec["failed"],
        "cases_unrun": rec["unrun"],
        "duplicates": rec["duplicates"],
        "foreign": rec["foreign"],
        "failed_cases": rec["failed_cases"],
        "missing_cases": rec["missing_cases"],
        "qualifies_frm07_qemu_smp_and_topology": (status == "passed" and not args.unit),
        "qualifies_percpu_and_ipi_scheduling": False,
        "replay_cmd": (
            f"{replay_base} --unit"
            if args.unit
            else f"{replay_base} --x86-efi {args.x86_efi} --arm-efi {args.arm_efi} --timeout {args.timeout}"
        ),
    }
    summary_text = json.dumps(summary, indent=2, sort_keys=True)
    if canary in summary_text:
        raise RuntimeError("canary secret leaked into summary output")
    (scratch / "summary.json").write_text(summary_text + "\n", encoding="utf-8")
    print(summary_text)
    return 1 if has_failure else (2 if has_unrun else 0)


if __name__ == "__main__":
    sys.exit(main())
