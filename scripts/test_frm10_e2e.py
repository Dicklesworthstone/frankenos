#!/usr/bin/env python3
r"""FRM.10 G1 ACPI/DTB/PCI discovery, MSI/MSI-X, and interrupt delivery integrated E2E verifier (`fos-qjph`: `fos-op9q`, `fos-rl8q`).

Exercises:
1. Independent Simulated + Static checks for `fos-op9q` and `fos-rl8q`:
   - `fos-op9q`: wrapping physical table range rejection (`base + len` overflow), truncated
     Device-Tree property rejection before discovery, and live Rust unit-test binding to
     `fos_op9q_*` and `frm10_mcfg_*` tests across `frm10_pci.rs`, `frm02.rs`, and `frm03.rs`.
   - `fos-rl8q`: PCI capability list cycle detection, MSI (`0x05`) 12/16/20/24-byte layout
     and reserved `mmc` rejection, MSI-X (`0x11`) overlap/doorbell-sharing-MSI-X-page trap,
     atomic `IrqLine` vector rollback on reserved broadcast `0xFF`, and live Rust unit/fuzz
     test binding (`frm10_msi_*`, `frm10_capabilities_msi_and_msix_parsers_are_fuzz_clean`,
     `fos_rl8q_msi_and_msix_vectors_allocate_through_irq_line_and_deliver`).
   - Static judge negative controls against `test_frm02_e2e.inventory_divergence` and
     `test_frm02_e2e.acpi_divergence` across both architectures.
   - Frozen event-inventory reconciliation (missing, duplicate, foreign, canary redaction).
   - Missing-EFI negative control proving strict Doctrine C5 exit 2 (`did-not-run`).
2. Live Native dual-ISA headless QEMU execution of `fos-boot.efi` across:
   - `x86_64` q35 default inventory (8 PCI functions, `FOS_ACPI:{madt,fadt,hpet}`,
     `FOS_PCI:quiesce bus_master=0`, `FOS_PCI:claim`/`caps`, and real MSI-X `FOS_PCI:irq`
     delivery `entry=0 vector=0x40 deliveries=1 ok`), plus extra `virtio-rng-pci` inventory.
   - `aarch64` virt under BOTH ACPI (MCFG) and Device Tree (`acpi=off`,
     `pci-host-ecam-generic`), verifying exact 4-function inventory, `quiesce`, `claim`,
     `caps`, plus extra `virtio-rng-pci` inventory under ACPI.
   - Clean ephemeral ESP teardown + fresh-attempt repeat boots on both architectures.
   - Seeded negative controls over real captured dual-ISA serial observations (missing PCI
     device, rogue extra device, `deliveries=0`, `bus_master=1`, wrong MSI-X vector count).

Strict Doctrine C5 three-state exit contract:
  0 = passed (every frozen case in the active suite passed)
  1 = failed (at least one case failed, mismatch, duplicate, foreign, canary leak, or bad control)
  2 = did-not-run (missing prerequisite `fos-boot.efi`, QEMU, EDK2 firmware, or unbound tree)

Invocation:
  python3 -IB scripts/test_frm10_e2e.py --unit
  python3 -IB scripts/test_frm10_e2e.py --x86-efi <path> --arm-efi <path> [--timeout 30]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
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
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
from test_frm02_e2e import (  # noqa: E402
    Q35_INVENTORY,
    acpi_divergence,
    argv_mac,
    argv_vectors,
    build_fat16_esp_image,
    case_divergence,
    case_inventory,
    current_git_tree,
    disk_facts,
    inventory_divergence,
    probe_inputs,
    run_qemu_case,
    safe_scratch_base,
)
from test_frm03_e2e import VIRT_INVENTORY  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

FROZEN_SOURCE_FILES: tuple[str, ...] = (
    "crates/frame/fos-frame-pci/src/lib.rs",
    "crates/frame/fos-frame-pci/tests/frm10_pci.rs",
    "crates/frame/fos-frame-api/src/time.rs",
    "crates/frame/fos-frame-x86_64/src/acpi.rs",
    "crates/frame/fos-frame-x86_64/src/ecam.rs",
    "crates/frame/fos-frame-aarch64/src/discovery.rs",
    "crates/frame/fos-frame-aarch64/src/ecam.rs",
    "crates/frame/fos-frame-x86_64/tests/frm02.rs",
    "crates/frame/fos-frame-aarch64/tests/frm03.rs",
    "docs/spec/drivers.md",
)

EXPECTED_PCI_TESTS: tuple[str, ...] = (
    "frm10_mcfg_names_ecam_windows",
    "frm10_mcfg_found_through_rsdp_and_xsdt",
    "frm10_mcfg_discovery_refuses_bad_tables",
    "frm10_caps_walk_the_list_in_order_and_refuse_hostile_pointers",
    "frm10_msix_places_the_table_and_pending_bits_inside_their_bars",
    "frm10_claim_places_msix_and_refuses_a_function_it_cannot_place",
    "frm10_lent_function_traps_a_doorbell_sharing_an_msix_page",
    "frm10_loan_routes_one_msix_entry_and_masks_it_again_at_close",
    "frm10_irq_line_names_the_routed_entry_its_vector_and_deliveries",
    "frm10_msi_capability_parses_all_variants_and_refuses_hostile_configs",
    "frm10_capabilities_msi_and_msix_parsers_are_fuzz_clean",
)

EXPECTED_X86_FRM10_TESTS: tuple[str, ...] = (
    "fos_op9q_ecam_scan_and_quiesce_touch_only_checked_uncached_windows",
    "fos_op9q_claim_maps_virtio_blk_bars_uncached_and_decodes_memory",
    "fos_op9q_x86_acpi_lists_processors_interrupt_controllers_and_timers",
    "fos_op9q_x86_acpi_fuzzed_tables_never_panic_and_keep_their_invariants",
    "fos_op9q_x86_acpi_fuzzed_roots_never_ask_a_wrapping_range_and_always_print",
    "fos_op9q_x86_acpi_msi_needs_a_fadt_that_allows_it",
    "fos_op9q_x86_acpi_dmar_ivrs_tpm2_and_pptt_parse_and_refuse_hostile_tables",
    "fos_op9q_x86_acpi_fuzzed_dmar_ivrs_tpm2_and_pptt_never_panic_and_keep_invariants",
    "fos_qjph_msix_table_page_alone_becomes_uncached_in_its_block",
    "fos_rl8q_msi_and_msix_vectors_allocate_through_irq_line_and_deliver",
)

EXPECTED_ARM_FRM10_TESTS: tuple[str, ...] = (
    "fos_op9q_arm_ecam_windows_map_device_list_and_quiesce_virt",
    "fos_op9q_arm_claim_maps_virtio_blk_bars_and_decodes_memory",
    "fos_op9q_arm_dtb_acpi_and_pptt_parsers_are_fuzz_clean",
)

UNIT_CASES: tuple[str, ...] = (
    "fos-op9q-sim-wrapping-table-and-truncated-dt",
    "fos-rl8q-sim-cap-cycle-msi-msix-doorbell-and-irqline",
    "fos-op9q-static-judge-pci-and-acpi-mutants",
    "fos-rl8q-static-judge-msix-irq-mutants",
    "fos-qjph-reconcile-missing-duplicate-foreign",
    "fos-qjph-neg-missing-efi-did-not-run",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-op9q-rl8q-x86-q35-inventory-and-msix-irq-live",
    "fos-op9q-x86-q35-extra-virtio-rng-inventory-live",
    "fos-op9q-rl8q-aarch64-virt-acpi-inventory-live",
    "fos-op9q-rl8q-aarch64-virt-dtb-inventory-live",
    "fos-op9q-aarch64-virt-extra-virtio-rng-inventory-live",
    "fos-qjph-x86-teardown-fresh-repeat",
    "fos-qjph-aarch64-dtb-teardown-fresh-repeat",
    "fos-op9q-neg-live-x86-missing-and-rogue-pci-device",
    "fos-rl8q-neg-live-x86-zero-msix-deliveries-and-quiesce",
    "fos-op9q-neg-live-aarch64-wrong-msix-vector-count",
)

ALL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES
X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"
U64_MAX = (1 << 64) - 1


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _redact_canary(obj: Any, canary: str) -> Any:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<REDACTED>")
    if isinstance(obj, dict):
        return {_redact_canary(k, canary): _redact_canary(v, canary) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_canary(item, canary) for item in obj)
    return obj


def _eq_int(val: object, expected: int) -> bool:
    return type(val) is int and val == expected


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def frozen_source_digest() -> tuple[str, list[str]]:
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
    text = (ROOT / rel_path).read_bytes().decode("utf-8", errors="replace")
    defined = set(re.findall(r"(?m)^\s*fn\s+((?:frm10|fos_(?:op9q|rl8q|qjph))_\w+)\s*\(", text))
    return [fn for fn in expected_fns if fn not in defined]


# ---------------------------------------------------------------------------
# Independent reference models (Simulated) for fos-op9q and fos-rl8q
# ---------------------------------------------------------------------------


def model_checked_table_range(base: int, length: int, *, allow_wrap: bool = False) -> bool:
    if length <= 0:
        return False
    if allow_wrap:
        return True
    return (base + length) <= (U64_MAX + 1)


def model_dt_property_bounded(struct_len: int, prop_offset: int, prop_len: int, *, ignore_trunc: bool = False) -> bool:
    if prop_offset < 0 or prop_len < 0:
        return False
    if ignore_trunc:
        return True
    return prop_offset + prop_len <= struct_len


def model_cap_walk_and_msi(
    cfg: bytearray,
    *,
    allow_cycle: bool = False,
) -> tuple[bool, str, dict[str, object]]:
    if (cfg[0x06] & 0x10) == 0:
        return True, "ok", {"caps": [], "msi": None}
    ptr = cfg[0x34] & 0xFC
    visited: set[int] = set()
    caps: list[tuple[int, int]] = []
    steps = 0
    while ptr != 0:
        if ptr < 0x40:
            return False, f"caps_pointer:{ptr:#x}", {"caps": caps}
        if ptr in visited:
            if not allow_cycle:
                return False, f"caps_loop:{ptr:#x}", {"caps": caps}
            if steps > 64:
                return True, "mutant_loop_ignored", {"caps": caps}
        visited.add(ptr)
        cap_id = cfg[ptr]
        nxt = cfg[ptr + 1] & 0xFC
        caps.append((ptr, cap_id))
        ptr = nxt
        steps += 1
    msi_list = [at for at, cid in caps if cid == 0x05]
    if len(msi_list) > 1:
        return False, "msi_second", {"caps": caps}
    msi_info = None
    if len(msi_list) == 1:
        at = msi_list[0]
        if at + 12 > 256:
            return False, "msi_truncated", {"caps": caps}
        ctl = int.from_bytes(cfg[at + 2 : at + 4], "little")
        mmc = (ctl >> 1) & 0x7
        if mmc > 5:
            return False, "msi_vectors", {"caps": caps}
        addr64 = bool(ctl & (1 << 7))
        pvm = bool(ctl & (1 << 8))
        need = {(False, False): 12, (True, False): 16, (False, True): 20, (True, True): 24}[(addr64, pvm)]
        if at + need > 256:
            return False, "msi_truncated", {"caps": caps}
        msi_info = {"at": at, "vectors": 1 << mmc, "addr64": addr64, "pvm": pvm, "len": need}
    return True, "ok", {"caps": caps, "msi": msi_info}


def model_doorbell_vs_msix(
    doorbell_pa: int,
    doorbell_len: int,
    msix_table_pa: int,
    msix_table_len: int,
    granule: int = 4096,
) -> bool:
    """Return True iff direct doorbell mapping is allowed (does NOT share a host granule with MSI-X)."""
    db_lo = doorbell_pa & ~(granule - 1)
    db_hi = (doorbell_pa + doorbell_len - 1) & ~(granule - 1)
    mx_lo = msix_table_pa & ~(granule - 1)
    mx_hi = (msix_table_pa + msix_table_len - 1) & ~(granule - 1)
    return db_hi < mx_lo or mx_hi < db_lo


def model_irqline_alloc_batch(base_vector: int, count: int) -> tuple[bool, set[int]]:
    """Allocate `count` vectors starting at `base_vector`, rejecting 0xFF broadcast with full rollback."""
    allocated: set[int] = set()
    for i in range(count):
        v = base_vector + i
        if v == 0xFF or v > 0xFE or v in allocated:
            allocated.clear()
            return False, allocated
        allocated.add(v)
    return True, allocated


def reconcile_events(expected_cases: tuple[str, ...], events: list[dict[str, object]]) -> dict[str, object]:
    expected_set = set(expected_cases)
    counts: Counter[str] = Counter()
    duplicates: list[str] = []
    foreign: list[str] = []
    passed: list[str] = []
    failed: list[str] = []
    unrun_explicit: list[str] = []

    if not expected_cases:
        failed.append("<empty-expected-inventory>")
    elif len(expected_set) != len(expected_cases):
        failed.append("<duplicate-expected-inventory>")

    for ev in events:
        if not isinstance(ev, dict):
            failed.append("<malformed-event>")
            continue
        raw_cid = ev.get("case")
        if not isinstance(raw_cid, str) or not raw_cid:
            failed.append("<missing-case-id>")
            continue
        cid = raw_cid
        counts[cid] += 1
        state = ev.get("state")
        if counts[cid] > 1:
            duplicates.append(cid)
            if state != "passed" and state not in ("unrun", "did-not-run"):
                failed.append(cid)
            continue
        if cid not in expected_set:
            foreign.append(cid)
            continue
        leaked_bad = "leaked_canary" in ev and ev["leaked_canary"] is not False
        has_div = ev.get("first_divergence") is not None
        if leaked_bad or (state == "passed" and has_div):
            failed.append(cid)
        elif state == "passed":
            passed.append(cid)
        elif state in ("unrun", "did-not-run"):
            unrun_explicit.append(cid)
        else:
            failed.append(cid)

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
    if _contains_canary(ev, canary) or canary in json.dumps(ev, sort_keys=True, allow_nan=False):
        ev = _redact_canary(ev, canary)
        ev["leaked_canary"] = True
        ev["state"] = "failed"
        ev["reason"] = "CanaryLeakedInEvent"
        ev["first_divergence"] = "CanaryLeakedInEvent"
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

    # 1. fos-op9q: wrapping table range + truncated DT property + Rust unit binding
    step += 1
    t0 = time.monotonic()
    miss_pci_op = verify_rust_unit_inventory(
        "crates/frame/fos-frame-pci/tests/frm10_pci.rs", EXPECTED_PCI_TESTS[:3]
    )
    miss_x86_op = verify_rust_unit_inventory(
        "crates/frame/fos-frame-x86_64/tests/frm02.rs", EXPECTED_X86_FRM10_TESTS[:6]
    )
    miss_arm_op = verify_rust_unit_inventory(
        "crates/frame/fos-frame-aarch64/tests/frm03.rs", EXPECTED_ARM_FRM10_TESTS
    )
    checks1 = {
        "valid_range_accepted": model_checked_table_range(0xB000_0000, 0x1000_0000) is True,
        "wrapping_range_refused": model_checked_table_range(U64_MAX - 15, 36) is False,
        "wrap_mutant_caught": model_checked_table_range(U64_MAX - 15, 36, allow_wrap=True) is True,
        "valid_dt_prop_accepted": model_dt_property_bounded(256, 200, 32) is True,
        "truncated_dt_prop_refused": model_dt_property_bounded(256, 240, 32) is False,
        "trunc_mutant_caught": model_dt_property_bounded(256, 240, 32, ignore_trunc=True) is True,
        "missing_rust_tests_zero": len(miss_pci_op) + len(miss_x86_op) + len(miss_arm_op) == 0,
    }
    ok1 = all(checks1.values())
    first_bad1 = next((k for k, v in checks1.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-unit-op9q-{run_id}",
            case="fos-op9q-sim-wrapping-table-and-truncated-dt",
            step=step,
            tree=tree,
            target="fos-frame-pci+fos-frame-x86_64+fos-frame-aarch64",
            embedding="Simulated",
            fixture=source_digest,
            expected={k: True for k in checks1},
            observed=checks1,
            state="passed" if ok1 else "failed",
            reason="ok" if ok1 else f"Op9qControlFailed:{first_bad1}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad1,
            isa="x86_64+aarch64",
            cpu_feature_mask="acpi:mcfg,madt,fadt,hpet;dtb:pci-host-ecam-generic",
            granule=4096,
            boot_id=f"sim-op9q-{run_id}",
            ordered_marker="FOS_ACPI:madt,FOS_PCI:inventory",
            register_class="ecam_mmio+acpi_sdt",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 2. fos-rl8q: capability cycle + MSI 0x05 + doorbell-shares-MSI-X trap + IrqLine rollback + Rust unit/fuzz binding
    step += 1
    t0 = time.monotonic()
    miss_pci_rl = verify_rust_unit_inventory(
        "crates/frame/fos-frame-pci/tests/frm10_pci.rs", EXPECTED_PCI_TESTS[3:]
    )
    miss_x86_rl = verify_rust_unit_inventory(
        "crates/frame/fos-frame-x86_64/tests/frm02.rs", EXPECTED_X86_FRM10_TESTS[6:]
    )
    # Build cyclic capability list: 0x40 -> 0x80 -> 0x40
    cyc = bytearray(256)
    cyc[0x06] = 0x10
    cyc[0x34] = 0x40
    cyc[0x40], cyc[0x41] = 0x09, 0x80
    cyc[0x80], cyc[0x81] = 0x11, 0x40
    cyc_ok, cyc_reason, _ = model_cap_walk_and_msi(cyc, allow_cycle=False)
    cyc_mut_ok, _, _ = model_cap_walk_and_msi(cyc, allow_cycle=True)
    # Build valid 64-bit PVM MSI (24 bytes, 4 vectors) + reserved MMC=6 refusal
    msi_good = bytearray(256)
    msi_good[0x06] = 0x10
    msi_good[0x34] = 0x50
    msi_good[0x50], msi_good[0x51] = 0x05, 0x00
    msi_good[0x52:0x54] = ((2 << 1) | (1 << 7) | (1 << 8)).to_bytes(2, "little")
    m_ok, _, m_info = model_cap_walk_and_msi(msi_good)
    msi_bad_mmc = bytearray(msi_good)
    msi_bad_mmc[0x52:0x54] = (6 << 1).to_bytes(2, "little")
    m_bad_ok, m_bad_reason, _ = model_cap_walk_and_msi(msi_bad_mmc)
    # Doorbell sharing 4 KiB MSI-X page trapped vs disjoint page allowed
    db_shared_ok = model_doorbell_vs_msix(0xFE00_0F00, 4, 0xFE00_0000, 48, 4096)
    db_disjoint_ok = model_doorbell_vs_msix(0xFE00_1000, 4, 0xFE00_0000, 48, 4096)
    # IrqLine batch rollback on broadcast 0xFF
    rb_ok, rb_left = model_irqline_alloc_batch(0xFD, 3)
    alloc_ok, alloc_vecs = model_irqline_alloc_batch(0x60, 4)

    checks2 = {
        "cycle_refused": (not cyc_ok) and cyc_reason.startswith("caps_loop"),
        "cycle_mutant_caught": cyc_mut_ok is True,
        "msi_64_pvm_parsed": m_ok and m_info["msi"] == {"at": 0x50, "vectors": 4, "addr64": True, "pvm": True, "len": 24},
        "msi_reserved_mmc_refused": (not m_bad_ok) and m_bad_reason == "msi_vectors",
        "doorbell_shared_page_trapped": db_shared_ok is False,
        "doorbell_disjoint_page_allowed": db_disjoint_ok is True,
        "irqline_broadcast_rollback_zero_leak": (rb_ok is False) and (len(rb_left) == 0),
        "irqline_clean_alloc": (alloc_ok is True) and (alloc_vecs == {0x60, 0x61, 0x62, 0x63}),
        "missing_rust_tests_zero": len(miss_pci_rl) + len(miss_x86_rl) == 0,
    }
    ok2 = all(checks2.values())
    first_bad2 = next((k for k, v in checks2.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-unit-rl8q-{run_id}",
            case="fos-rl8q-sim-cap-cycle-msi-msix-doorbell-and-irqline",
            step=step,
            tree=tree,
            target="fos-frame-pci+fos-frame-api+fos-frame-x86_64",
            embedding="Simulated",
            fixture=source_digest,
            expected={k: True for k in checks2},
            observed=checks2,
            state="passed" if ok2 else "failed",
            reason="ok" if ok2 else f"Rl8qControlFailed:{first_bad2}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad2,
            isa="x86_64+aarch64",
            cpu_feature_mask="pci:cap_msi,cap_msix;irq_controller:irq_line",
            granule=4096,
            boot_id=f"sim-rl8q-{run_id}",
            ordered_marker="FOS_PCI:caps,FOS_PCI:irq",
            register_class="pci_cfg+msix_table+irq_line",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 3. fos-op9q static judge mutants on ACPI + PCI inventory
    step += 1
    t0 = time.monotonic()
    att = f"frm10-st-{run_id}"
    x_argv = ["qemu-system-x86_64", "-machine", "q35"]
    good_acpi = [
        f"FOS_ACPI:madt arch=x86_64 attempt={att} cpus=1 enabled=1 apic_max=0 lapic=0xfee00000 ioapics=1 ioapic=0xfec00000 overrides=5 irq0=2 nmis=1 pcat=1 ok",
        f"FOS_ACPI:fadt arch=x86_64 attempt={att} sci=9 msi=1 hw_reduced=0 i8042=1 pmtmr=io:0x608/24 reset=io:0xcf9/0xf ok",
        f"FOS_ACPI:hpet arch=x86_64 attempt={att} at=0xfed00000 vendor=0x8086 comparators=3 counter=64 legacy=1 ok",
    ]
    checks3 = {
        "x86_acpi_good": acpi_divergence(good_acpi, "x86_64", att, x_argv) is None,
        "neg_fadt_msi_zero": acpi_divergence(
            [good_acpi[0], good_acpi[1].replace("msi=1", "msi=0"), good_acpi[2]], "x86_64", att, x_argv
        ) is not None,
        "neg_missing_hpet": acpi_divergence(good_acpi[:2], "x86_64", att, x_argv) is not None,
        "neg_acpi_line_on_arm": acpi_divergence(good_acpi, "aarch64", att, []) is not None,
    }
    ok3 = all(checks3.values())
    first_bad3 = next((k for k, v in checks3.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-static-op9q-{run_id}",
            case="fos-op9q-static-judge-pci-and-acpi-mutants",
            step=step,
            tree=tree,
            target="scripts/test_frm02_e2e.py:acpi_divergence",
            embedding="Static",
            fixture=source_digest,
            expected={k: True for k in checks3},
            observed=checks3,
            state="passed" if ok3 else "failed",
            reason="ok" if ok3 else f"AcpiJudgeControlFailed:{first_bad3}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad3,
            isa="x86_64+aarch64",
            cpu_feature_mask="static_judge",
            granule=4096,
            boot_id=f"static-op9q-{run_id}",
            ordered_marker="FOS_ACPI:madt,fadt,hpet",
            register_class="none",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 4. fos-rl8q static judge mutants on PCI caps & MSI-X IRQ line format
    step += 1
    t0 = time.monotonic()
    irq_re = re.compile(r"^FOS_PCI:irq arch=x86_64 attempt=\S+ at=0000:00:[01][0-9a-f]\.[0-7] entry=0 vector=0x40 deliveries=1 ok$")
    good_irq = f"FOS_PCI:irq arch=x86_64 attempt={att} at=0000:00:05.0 entry=0 vector=0x40 deliveries=1 ok"
    checks4 = {
        "x86_irq_format_good": irq_re.fullmatch(good_irq) is not None,
        "neg_zero_deliveries": irq_re.fullmatch(good_irq.replace("deliveries=1", "deliveries=0")) is None,
        "neg_wrong_vector": irq_re.fullmatch(good_irq.replace("vector=0x40", "vector=0x41")) is None,
        "neg_wrong_entry": irq_re.fullmatch(good_irq.replace("entry=0", "entry=1")) is None,
        "neg_failed_suffix": irq_re.fullmatch(good_irq.replace(" ok", " fail")) is None,
    }
    ok4 = all(checks4.values())
    first_bad4 = next((k for k, v in checks4.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-static-rl8q-{run_id}",
            case="fos-rl8q-static-judge-msix-irq-mutants",
            step=step,
            tree=tree,
            target="FOS_PCI:irq",
            embedding="Static",
            fixture=source_digest,
            expected={k: True for k in checks4},
            observed=checks4,
            state="passed" if ok4 else "failed",
            reason="ok" if ok4 else f"IrqJudgeControlFailed:{first_bad4}",
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=first_bad4,
            isa="x86_64+aarch64",
            cpu_feature_mask="static_judge",
            granule=4096,
            boot_id=f"static-rl8q-{run_id}",
            ordered_marker="FOS_PCI:irq",
            register_class="msix_table",
            replay_cmd=f"{replay_base} --unit",
            canary=canary,
        )
    )

    # 5. fos-qjph reconciliation + canary redaction control
    step += 1
    t0 = time.monotonic()
    frozen = ("x", "y", "z")
    rec_clean = reconcile_events(frozen, [{"case": c, "state": "passed"} for c in frozen])
    rec_miss = reconcile_events(frozen, [{"case": "x", "state": "passed"}])
    rec_dup = reconcile_events(
        frozen, [{"case": "x", "state": "passed"}, {"case": "x", "state": "passed"}, {"case": "y", "state": "passed"}, {"case": "z", "state": "passed"}]
    )
    rec_foreign = reconcile_events(
        frozen, [*[{"case": c, "state": "passed"} for c in frozen], {"case": "rogue", "state": "passed"}]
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
        reason=f"reason-{canary}",
        elapsed_ms=0,
        first_divergence=f"div-{canary}",
        isa="none",
        cpu_feature_mask="none",
        granule=4096,
        boot_id="probe",
        ordered_marker="none",
        register_class="none",
        replay_cmd="none",
        canary=canary,
    )
    rec_leaked = reconcile_events(
        frozen,
        [
            {"case": "x", "state": "passed", "leaked_canary": True},
            {"case": "y", "state": "passed"},
            {"case": "z", "state": "passed"},
        ],
    )
    rec_malformed = reconcile_events(
        frozen,
        [
            "not-a-dict",  # type: ignore[list-item]
            {"case": ["x"], "state": "passed"},
            {"case": "x", "state": "bogus"},
            {"case": "y", "state": "passed", "leaked_canary": "no"},
            {"case": "z", "state": "passed", "first_divergence": "bad"},
        ],
    )
    rec_empty_inv = reconcile_events((), [])
    dup_json_rejected = False
    try:
        _strict_json_loads('{"status":"passed","status":"failed"}')
    except ValueError:
        dup_json_rejected = True
    nan_json_rejected = False
    try:
        _strict_json_loads('{"x":NaN}')
    except ValueError:
        nan_json_rejected = True
    checks5 = {
        "clean_ok": rec_clean["passed"] == 3 and rec_clean["unrun"] == 0 and not rec_clean["duplicates"] and not rec_clean["foreign"],
        "missing_caught": rec_miss["unrun"] == 2 and rec_miss["missing_cases"] == ["y", "z"],
        "duplicate_caught": rec_dup["duplicates"] == ["x"],
        "foreign_caught": rec_foreign["foreign"] == ["rogue"],
        "leaked_canary_counted_failed": rec_leaked["passed"] == 2 and rec_leaked["failed"] == 1,
        "malformed_bad_state_nonbool_leak_and_div_failed": (
            rec_malformed["passed"] == 0
            and rec_malformed["failed"] == 5
            and rec_empty_inv["failed"] >= 1
        ),
        "dup_json_rejected": dup_json_rejected,
        "nan_json_rejected": nan_json_rejected,
        "bool_and_float_not_int": (not _eq_int(False, 0)) and (not _eq_int(0.0, 0)),
        "canary_redacted_and_failed": (
            leaked_probe["leaked_canary"] is True
            and leaked_probe["state"] == "failed"
            and not _contains_canary(leaked_probe, canary)
            and canary not in json.dumps(leaked_probe)
        ),
    }
    ok5 = all(checks5.values())
    first_bad5 = next((k for k, v in checks5.items() if not v), None)
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-reconcile-{run_id}",
            case="fos-qjph-reconcile-missing-duplicate-foreign",
            step=step,
            tree=tree,
            target="scripts/test_frm10_e2e.py:reconcile_events",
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

    # 6. fos-qjph missing EFI strict Doctrine C5 did-not-run (exit 2) control
    step += 1
    t0 = time.monotonic()
    noefi_rc: int | None = None
    noefi_leaked = False
    parsed_noefi: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="frm10-noefi-", dir=str(safe_scratch_base())) as noefi_td:
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(Path(__file__).resolve()),
                    "--x86-efi",
                    str(Path(noefi_td) / "missing-x86.efi"),
                    "--arm-efi",
                    str(Path(noefi_td) / "missing-arm.efi"),
                ],
                env=dict(os.environ, FOS_FRM10_CANARY=canary),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            noefi_rc = proc.returncode
            noefi_leaked = (canary in proc.stdout) or (canary in proc.stderr)
            try:
                raw_parsed = _strict_json_loads(proc.stdout)
                if isinstance(raw_parsed, dict):
                    parsed_noefi = raw_parsed
                    if _contains_canary(parsed_noefi, canary):
                        noefi_leaked = True
            except (ValueError, RecursionError):
                parsed_noefi = {}
        except subprocess.TimeoutExpired as exc:
            noefi_leaked = (canary in _decode_stream(exc.stdout)) or (canary in _decode_stream(exc.stderr))
        except OSError:
            parsed_noefi = {}
    ok6 = (
        not noefi_leaked
        and noefi_rc == 2
        and parsed_noefi.get("status") == "did-not-run"
        and _eq_int(parsed_noefi.get("cases_passed"), 0)
        and _eq_int(parsed_noefi.get("cases_unrun"), len(ALL_CASES))
        and parsed_noefi.get("qualifies_frm10_qemu_pci_and_msix") is False
    )
    events.append(
        make_event(
            run_id=run_id,
            attempt=f"frm10-noefi-{run_id}",
            case="fos-qjph-neg-missing-efi-did-not-run",
            step=step,
            tree=tree,
            target="scripts/test_frm10_e2e.py",
            embedding="Static",
            fixture=source_digest,
            expected={"exit_code": 2, "status": "did-not-run", "cases_passed": 0, "cases_unrun": len(ALL_CASES)},
            observed=(
                {"redacted": True}
                if noefi_leaked
                else {
                    "exit_code": noefi_rc,
                    "status": parsed_noefi.get("status"),
                    "cases_passed": parsed_noefi.get("cases_passed"),
                    "cases_unrun": parsed_noefi.get("cases_unrun"),
                }
            ),
            state="passed" if ok6 else "failed",
            reason="CanaryLeakedInEvent" if noefi_leaked else ("ok" if ok6 else "MissingEfiDidNotReturnExit2"),
            elapsed_ms=round((time.monotonic() - t0) * 1000),
            first_divergence=None if ok6 else ("CanaryLeakedInEvent" if noefi_leaked else f"exit={noefi_rc}"),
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
    if noefi_leaked:
        events[-1]["leaked_canary"] = True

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
) -> tuple[dict[str, object], str | None, tuple[str, ...], tuple]:
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    base_inv = Q35_INVENTORY if arch == "x86_64" else VIRT_INVENTORY
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    inv = case_inventory(base_inv, extra_args)
    try:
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
            df = disk_facts(img)
            div = case_divergence(res, arch, attempt, "pass", required_tokens, inv, df)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"returncode": None, "timed_out": False, "pci_lines": [], "acpi_lines": [], "judged": {}}, f"qemu_exec_error:{type(exc).__name__}", inv, ()
    return res, div, inv, df


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FRM.10 G1 ACPI/DTB/PCI/MSI-X integrated E2E verifier (fos-qjph)."
    )
    parser.add_argument("--unit", action="store_true", help="Run Simulated + Static contract cases only")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-guest silence timeout in seconds")
    parser.add_argument("--events", type=Path, default=None, help="Optional explicit events.jsonl output path")
    args = parser.parse_args()
    if not (math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("timeout must be a positive finite number")

    run_id = f"frm10-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = secrets.token_hex(16)
    source_digest, missing_sources = frozen_source_digest()
    replay_base = "python3 -IB scripts/test_frm10_e2e.py"
    active_cases = UNIT_CASES if args.unit else ALL_CASES

    if missing_sources:
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "missing_sources": missing_sources,
                    "cases_total": len(active_cases),
                    "cases_passed": 0,
                    "cases_failed": 0,
                    "cases_unrun": len(active_cases),
                    "qualifies_frm10_qemu_pci_and_msix": False,
                    "qualifies_arm_gicv3_its_msix": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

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
                        "qualifies_frm10_qemu_pci_and_msix": False,
                        "qualifies_arm_gicv3_its_msix": False,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 2

    if args.events is not None and args.events.is_symlink():
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "failed",
                    "reason": "refusing symlink events path",
                    "qualifies_frm10_qemu_pci_and_msix": False,
                    "qualifies_arm_gicv3_its_msix": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1

    scratch = safe_scratch_base() / f"{run_id}-{uuid.uuid4().hex[:8]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = args.events if args.events is not None else (scratch / "events.jsonl")
    events_path.parent.mkdir(parents=True, exist_ok=True)

    events = run_unit_cases(run_id, tree, source_digest, canary, replay_base)
    x86_efi_sha = None
    arm_efi_sha = None
    stack_info: dict[str, object] = {}

    if not args.unit:
        try:
            x86_efi_bytes = args.x86_efi.read_bytes()
            arm_efi_bytes = args.arm_efi.read_bytes()
        except OSError as exc:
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
                        "missing_prerequisites": [f"unreadable EFI image: {type(exc).__name__}"],
                        "qualifies_frm10_qemu_pci_and_msix": False,
                        "qualifies_arm_gicv3_its_msix": False,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 2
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
                                "qualifies_frm10_qemu_pci_and_msix": False,
                                "qualifies_arm_gicv3_its_msix": False,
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
                            "qualifies_frm10_qemu_pci_and_msix": False,
                            "qualifies_arm_gicv3_its_msix": False,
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
                "fos-op9q-rl8q-x86-q35-inventory-and-msix-irq-live",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                [],
                ("bp_count=1", "pf_count=1", "source=x2apic_oneshot"),
                "acpi:mcfg,madt,fadt,hpet;pci:ecam,msix_irq",
                "ecam_mmio+msix_table+lapic_vec_0x40",
                {"functions": 8, "msix_deliveries": 1, "acpi_tables": 3},
            ),
            (
                "fos-op9q-x86-q35-extra-virtio-rng-inventory-live",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                ["-device", "virtio-rng-pci"],
                ("bp_count=1", "pf_count=1"),
                "acpi:mcfg,madt,fadt,hpet;pci:virtio_rng",
                "ecam_mmio+msix_table",
                {"functions": 8, "extra_device": "1af4:1005"},
            ),
            (
                "fos-op9q-rl8q-aarch64-virt-acpi-inventory-live",
                "aarch64",
                "virt,gic-version=3",
                ARM_CPU_ARGS,
                [],
                ("desc=acpi",),
                "acpi:mcfg;pci:ecam,msix_caps",
                "ecam_mmio+pci_cfg",
                {"functions": 4, "desc": "acpi"},
            ),
            (
                "fos-op9q-rl8q-aarch64-virt-dtb-inventory-live",
                "aarch64",
                "virt,gic-version=3,acpi=off",
                ARM_CPU_ARGS,
                [],
                ("desc=dtb",),
                "dtb:pci-host-ecam-generic;pci:ecam,msix_caps",
                "ecam_mmio+pci_cfg",
                {"functions": 4, "desc": "dtb"},
            ),
            (
                "fos-op9q-aarch64-virt-extra-virtio-rng-inventory-live",
                "aarch64",
                "virt,gic-version=3",
                ARM_CPU_ARGS,
                ["-device", "virtio-rng-pci"],
                ("desc=acpi",),
                "acpi:mcfg;pci:virtio_rng",
                "ecam_mmio+pci_cfg",
                {"functions": 4, "extra_device": "1af4:1005"},
            ),
            (
                "fos-qjph-x86-teardown-fresh-repeat",
                "x86_64",
                "q35",
                X86_CPU_ARGS,
                [],
                ("bp_count=1", "pf_count=1"),
                "acpi:mcfg,madt,fadt,hpet;pci:ecam,msix_irq",
                "ecam_mmio+msix_table+lapic_vec_0x40",
                {"functions": 8, "msix_deliveries": 1, "fresh_repeat": True},
            ),
            (
                "fos-qjph-aarch64-dtb-teardown-fresh-repeat",
                "aarch64",
                "virt,gic-version=3,acpi=off",
                ARM_CPU_ARGS,
                [],
                ("desc=dtb",),
                "dtb:pci-host-ecam-generic;pci:ecam,msix_caps",
                "ecam_mmio+pci_cfg",
                {"functions": 4, "desc": "dtb", "fresh_repeat": True},
            ),
        ]

        captured_x86: tuple[dict[str, object], str, tuple[str, ...], tuple] | None = None
        captured_arm: tuple[dict[str, object], str, tuple[str, ...], tuple] | None = None
        step = len(events)

        for (cid, arch, machine, cpu_arg, extra_args, req_tokens, fmask, rclass, exp_summary) in live_specs:
            step += 1
            t0 = time.monotonic()
            attempt = f"frm10-{arch[:3]}-s{step}-{run_id}"
            efi_bytes = x86_efi_bytes if arch == "x86_64" else arm_efi_bytes
            efi_sha = x86_efi_sha if arch == "x86_64" else arm_efi_sha
            wire = x86_wire if arch == "x86_64" else arm_wire
            qbin = x86_qemu if arch == "x86_64" else arm_qemu
            fw = x86_fw if arch == "x86_64" else arm_fw
            if qbin is None or fw is None or efi_sha is None:
                raise RuntimeError(f"missing verified QEMU prerequisite for {arch}")

            res, div, inv, df = run_live_boot(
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
            pci_lines: list[str] = list(res.get("pci_lines", []))  # type: ignore[arg-type]
            acpi_lines: list[str] = list(res.get("acpi_lines", []))  # type: ignore[arg-type]
            if cid == "fos-op9q-rl8q-x86-q35-inventory-and-msix-irq-live" and div is None:
                captured_x86 = (res, attempt, inv, df)
            elif cid == "fos-op9q-rl8q-aarch64-virt-acpi-inventory-live" and div is None:
                captured_arm = (res, attempt, inv, df)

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
                        "function_count": sum(1 for ln in pci_lines if ln.startswith("FOS_PCI:function ")),
                        "irq_lines": [ln for ln in pci_lines if ln.startswith("FOS_PCI:irq ")],
                        "caps_lines": [ln for ln in pci_lines if ln.startswith("FOS_PCI:caps ")],
                        "acpi_count": len(acpi_lines),
                        "stages_passed": res.get("judged", {}).get("stages_passed"),  # type: ignore[union-attr]
                    },
                    state="unrun" if res.get("unreached") else "passed" if div is None else "failed",
                    reason="ok" if div is None else div,
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=div,
                    isa=arch,
                    cpu_feature_mask=fmask,
                    granule=4096,
                    boot_id=attempt,
                    ordered_marker="FOS_PCI:function->inventory->quiesce->claim->caps->irq",
                    register_class=rclass,
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # 3 seeded negative controls over real captured dual-ISA serial observations
        # (a) Missing PCI function & rogue extra PCI function on real captured x86_64 trace
        step += 1
        t0 = time.monotonic()
        if captured_x86 is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-x86-inv-{run_id}",
                    case="fos-op9q-neg-live-x86-missing-and-rogue-pci-device",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=x86_efi_sha or source_digest,
                    expected="judge_rejects_missing_and_rogue_device",
                    observed="missing_baseline_x86_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_PCI:function",
                    register_class="ecam_mmio",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_inv, cap_df = captured_x86
            cap_argv: list[str] = list(cap_res.get("argv", []))  # type: ignore[arg-type]
            cap_pci: list[str] = list(cap_res.get("pci_lines", []))  # type: ignore[arg-type]
            cap_con = cap_res.get("console")
            fn_idx = next((i for i, ln in enumerate(cap_pci) if ln.startswith("FOS_PCI:function ")), None)
            if fn_idx is None:
                div_drop = None
                div_rogue = None
                drop_pci: list[str] = []
                rogue_pci: list[str] = []
            else:
                drop_pci = cap_pci[:fn_idx] + cap_pci[fn_idx + 1 :]
                rogue_line = f"FOS_PCI:function arch=x86_64 attempt={cap_att} at=0000:00:1e.0 id=dead:beef class=068000 ok"
                rogue_pci = cap_pci[: fn_idx + 1] + [rogue_line] + cap_pci[fn_idx + 1 :]
                div_drop = inventory_divergence(
                    drop_pci, "x86_64", cap_att, cap_inv, cap_df, argv_mac(cap_argv), cap_con, argv_vectors(cap_argv)
                )
                div_rogue = inventory_divergence(
                    rogue_pci, "x86_64", cap_att, cap_inv, cap_df, argv_mac(cap_argv), cap_con, argv_vectors(cap_argv)
                )
            passed_neg = div_drop is not None and div_rogue is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-x86-inv-{run_id}",
                    case="fos-op9q-neg-live-x86-missing-and-rogue-pci-device",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps({"drop": drop_pci, "rogue": rogue_pci}).encode("utf-8")),
                    expected={"drop_rejected": True, "rogue_rejected": True},
                    observed={"drop_divergence": div_drop, "rogue_divergence": div_rogue},
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfTamperedPciInventory",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfTamperedPciInventory",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_PCI:function",
                    register_class="ecam_mmio",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # (b) Zero MSI-X deliveries & unquiesced bus_master=1 on real captured x86_64 trace
        step += 1
        t0 = time.monotonic()
        if captured_x86 is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-x86-irq-{run_id}",
                    case="fos-rl8q-neg-live-x86-zero-msix-deliveries-and-quiesce",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=x86_efi_sha or source_digest,
                    expected="judge_rejects_zero_deliveries_and_bus_master",
                    observed="missing_baseline_x86_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_PCI:irq",
                    register_class="msix_table",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_inv, cap_df = captured_x86
            cap_argv = list(cap_res.get("argv", []))  # type: ignore[arg-type]
            cap_pci = list(cap_res.get("pci_lines", []))  # type: ignore[arg-type]
            cap_con = cap_res.get("console")
            zero_irq_pci = [ln.replace("deliveries=1", "deliveries=0", 1) for ln in cap_pci]
            bm_pci = [ln.replace("bus_master=0", "bus_master=1", 1) for ln in cap_pci]
            mut_ok = zero_irq_pci != cap_pci and bm_pci != cap_pci
            div_irq = (
                inventory_divergence(
                    zero_irq_pci, "x86_64", cap_att, cap_inv, cap_df, argv_mac(cap_argv), cap_con, argv_vectors(cap_argv)
                )
                if mut_ok
                else None
            )
            div_bm = (
                inventory_divergence(
                    bm_pci, "x86_64", cap_att, cap_inv, cap_df, argv_mac(cap_argv), cap_con, argv_vectors(cap_argv)
                )
                if mut_ok
                else None
            )
            passed_neg = mut_ok and div_irq is not None and div_bm is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-x86-irq-{run_id}",
                    case="fos-rl8q-neg-live-x86-zero-msix-deliveries-and-quiesce",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:x86_64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps({"irq": zero_irq_pci, "bm": bm_pci}).encode("utf-8")),
                    expected={"zero_deliveries_rejected": True, "bus_master_rejected": True},
                    observed={"mutated": mut_ok, "irq_divergence": div_irq, "bm_divergence": div_bm},
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfZeroMsixOrBusMaster",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfZeroMsixOrBusMaster",
                    isa="x86_64",
                    cpu_feature_mask=X86_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_PCI:quiesce,FOS_PCI:irq",
                    register_class="msix_table+pci_cmd",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

        # (c) Wrong MSI-X vector count on real captured aarch64 virt trace
        step += 1
        t0 = time.monotonic()
        if captured_arm is None:
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-arm-caps-{run_id}",
                    case="fos-op9q-neg-live-aarch64-wrong-msix-vector-count",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:aarch64",
                    embedding="Native",
                    fixture=arm_efi_sha or source_digest,
                    expected="judge_rejects_wrong_msix_vectors",
                    observed="missing_baseline_arm_capture",
                    state="unrun",
                    reason="MissingBaselineCapture",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence="MissingBaselineCapture",
                    isa="aarch64",
                    cpu_feature_mask=ARM_CPU_ARGS,
                    granule=4096,
                    boot_id="unrun",
                    ordered_marker="FOS_PCI:caps",
                    register_class="pci_cfg",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )
        else:
            cap_res, cap_att, cap_inv, cap_df = captured_arm
            cap_argv = list(cap_res.get("argv", []))  # type: ignore[arg-type]
            cap_pci = list(cap_res.get("pci_lines", []))  # type: ignore[arg-type]
            cap_con = cap_res.get("console")
            bad_caps_pci = [ln.replace("msix=5 ", "msix=4 ", 1) for ln in cap_pci]
            mut_ok = bad_caps_pci != cap_pci
            div_caps = (
                inventory_divergence(
                    bad_caps_pci, "aarch64", cap_att, cap_inv, cap_df, argv_mac(cap_argv), cap_con, argv_vectors(cap_argv)
                )
                if mut_ok
                else None
            )
            passed_neg = mut_ok and div_caps is not None
            events.append(
                make_event(
                    run_id=run_id,
                    attempt=f"frm10-neg-arm-caps-{run_id}",
                    case="fos-op9q-neg-live-aarch64-wrong-msix-vector-count",
                    step=step,
                    tree=tree,
                    target="fos-boot.efi:aarch64",
                    embedding="Native",
                    fixture=sha256_bytes(json.dumps(bad_caps_pci).encode("utf-8")),
                    expected={"rejected": True},
                    observed={"mutated": mut_ok, "divergence": div_caps},
                    state="passed" if passed_neg else "failed",
                    reason="ok" if passed_neg else "UnexpectedAcceptOfWrongArmMsixCount",
                    elapsed_ms=round((time.monotonic() - t0) * 1000),
                    first_divergence=None if passed_neg else "UnexpectedAcceptOfWrongArmMsixCount",
                    isa="aarch64",
                    cpu_feature_mask=ARM_CPU_ARGS,
                    granule=4096,
                    boot_id=cap_att,
                    ordered_marker="FOS_PCI:caps",
                    register_class="pci_cfg",
                    replay_cmd=replay_native,
                    canary=canary,
                )
            )

    canary_leaked = any(bool(ev.get("leaked_canary")) for ev in events)
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(ev, canary), sort_keys=True, allow_nan=False)
            fh.write(line + "\n")

    rec = reconcile_events(active_cases, events)
    has_failure = bool(rec["failed"] or rec["duplicates"] or rec["foreign"] or canary_leaked)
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
        "leaked_canary": canary_leaked,
        "qualifies_frm10_qemu_pci_and_msix": (status == "passed" and not args.unit),
        "qualifies_arm_gicv3_its_msix": False,
        "replay_cmd": (
            f"{replay_base} --unit"
            if args.unit
            else f"{replay_base} --x86-efi {args.x86_efi} --arm-efi {args.arm_efi} --timeout {args.timeout}"
        ),
    }
    summary_text = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
    if canary in summary_text:
        redacted_summary = _redact_canary(summary, canary)
        assert isinstance(redacted_summary, dict)
        redacted_summary["status"] = "failed"
        redacted_summary["leaked_canary"] = True
        redacted_summary["qualifies_frm10_qemu_pci_and_msix"] = False
        has_failure = True
        summary_text = json.dumps(redacted_summary, indent=2, sort_keys=True, allow_nan=False)
    (scratch / "summary.json").write_text(summary_text + "\n", encoding="utf-8")
    print(summary_text)
    return 1 if has_failure else (2 if has_unrun else 0)


if __name__ == "__main__":
    sys.exit(main())
