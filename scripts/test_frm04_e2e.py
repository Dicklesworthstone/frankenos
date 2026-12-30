#!/usr/bin/env python3
r"""FRM.04 G1 physical memory manager & kernel slab heap dual-ISA E2E verifier (`fos-uuj3`, `fos-gmu0o.8`).

Exercises:
1. Real compiled `fos-frame-api` unit tests (`frm04_frm08.rs` via standalone `rustc --edition=2024`)
   AND real compiled `fos-frame-mm::BootFrames` + `fos-frame-sync::IrqSpinLock` + `fos-lab` multi-CPU
   driver via `fos-fuzz frm04` (`Simulated`, NEVER a Python sets/dicts model):
   - `fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting` (real Rust test)
   - `fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe` (real Rust test)
   - Exhaustive symmetry-reduced exploration of 4 interchangeable frames across 2 CPUs
     (all 126 canonical states of allocate, free, map, unmap, quarantine, retire; zero leaks,
     zero double frees, zero shared frames, 100% drain verified).
   - Multi-CPU `fos-lab` seeded campaign (2 CPUs x 64 seeds x 128 ops >= 8,192 ops + 4 CPUs x 16
     seeds) spanning low RAM, RAM strictly above 512 MiB, and a 4 GiB overflow extent, recording
     real `IrqSpinLock` locked-cost stats.
   - All four real seeded allocator faults caught: frame returned twice, missing lock under
     2-CPU `fos-lab` scheduling, quarantined frame reused, and interrupt taken while lock held.
2. Real headless dual-ISA QEMU execution of `fos-boot.efi` (`Native`) verifying:
   - Standard 128 MiB profile on both `x86_64` and `aarch64` (two-pass drain + 64-page slab
     reclaim + fresh-attempt repeats).
   - 1 GiB (`-m 1024M`) 2-CPU (`-smp 2`) profile on BOTH `x86_64` and `aarch64` verifying:
     * `FOS_SMP:start ... listed=2 started=1 online=2 ok`
     * `FOS_MM:smp ... cpus=2 expected_cpus=2 ops>0 high_total>0 high_ops>0 before==after acquires>=ops errors=0 ok`
     * `FOS_BOOT:ready ... frames == restored > 131072` (> 512 MiB of 4 KiB frames conserved!)
3. Seeded negative controls over real captured serial logs and missing-prerequisite exit 2.

Strict Doctrine C5 three-state exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, rustc, QEMU runner, or zero cases)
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
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
FRAME_API_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "src" / "lib.rs"
FRM04_TESTS_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "tests" / "frm04_frm08.rs"
FRAMES_512M = (512 << 20) // 4096  # 131_072 4 KiB frames
MAX_FRAMES_1G = 1024 * 256  # 262_144 4 KiB frames (1 GiB ceiling)

UNSIGNED_DEC_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
EXACT_TEST_FOOTER_RE = re.compile(
    r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;"
)
MIRI_RESULT_RE = re.compile(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;")
MIRI_UB_RE = re.compile(r"error:\s+Undefined Behavior:")

MM_SMP_REQUIRED_KEYS = frozenset({
    "arch",
    "attempt",
    "cpus",
    "expected_cpus",
    "ops",
    "high_total",
    "high_ops",
    "before",
    "after",
    "acquires",
    "contended",
    "spins",
    "errors",
})

SMP_START_FORBIDDEN_KEYS = frozenset({"missing", "first_missing", "mismatched"})


def default_fuzz_bin() -> Path:
    for cand in (
        ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-fuzz",
        ROOT / "target" / "debug" / "fos-fuzz",
        ROOT / "crates" / "lab" / "fos-fuzz" / "target" / "debug" / "fos-fuzz",
    ):
        if cand.is_file():
            return cand
    return ROOT / "target" / "debug" / "fos-fuzz"


UNIT_CASES: tuple[str, ...] = (
    "fos-a1jl-sim-overlap-partition-once",
    "fos-8yod-sim-refill-rollback-zero-loss",
    "fos-gmu0o-8-real-exhaustive-4frames-2cpus",
    "fos-a1jl-8yod-real-lab-multicpu-seeded-campaign",
    "fos-gmu0o-8-real-seeded-allocator-faults",
    "fos-uuj3-reconcile-missing-duplicate-foreign",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-a1jl-8yod-x86-live-two-pass-slab",
    "fos-a1jl-8yod-aarch64-live-two-pass-slab",
    "fos-gmu0o-8-x86-1gib-2cpu-smp-mm-live",
    "fos-gmu0o-8-aarch64-1gib-2cpu-smp-mm-live",
    "fos-uuj3-x86-repeat-fresh-attempt",
    "fos-uuj3-aarch64-repeat-fresh-attempt",
    "fos-a1jl-neg-frame-leak",
    "fos-a1jl-neg-single-pass",
    "fos-8yod-neg-slab-reclaim-short",
    "fos-8yod-neg-slab-disabled",
    "fos-gmu0o-8-neg-smp-mm-leak",
    "fos-gmu0o-8-neg-smp-mm-no-high-ram",
    "fos-gmu0o-8-neg-smp-mm-single-cpu",
    "fos-uuj3-neg-missing-ready-marker",
    "fos-uuj3-neg-missing-efi-did-not-run",
)

MIRI_CASES: tuple[str, ...] = (
    "fos-a1jl-miri-fos-frame-mm-seed-42",
    "fos-a1jl-8yod-miri-fos-frame-api-seed-42",
    "fos-a1jl-8yod-miri-fos-frame-api-seed-1337",
    "fos-uuj3-miri-seeded-ub-detected",
)

ALL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES
FULL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES + MIRI_CASES
MIRI_TIMEOUT_S = 240


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _exact_int(mapping: dict[str, object], key: str) -> int | None:
    value = mapping.get(key)
    return value if _is_exact_int(value) else None


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def strict_json_loads(raw: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None or not canary:
        return False
    if isinstance(data, bytes):
        return canary.encode("utf-8") in data
    return canary in data


def _redact_canary(obj: object, canary: str) -> object:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<redacted-canary>")
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_canary(v, canary) for k, v in obj.items()}
    return obj


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if (
            p.is_dir()
            and p != ROOT
            and ROOT not in p.parents
            and os.access(p, os.W_OK | os.X_OK)
        ):
            return p
    return Path("/tmp")


def _cleanup_work_dir(work_dir: Path, events_path: Path, *, keep: bool = False) -> None:
    if keep or not work_dir.exists():
        return
    try:
        events_resolved = events_path.resolve()
        work_resolved = work_dir.resolve()
    except OSError:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    events_inside = work_resolved in events_resolved.parents and events_path.is_file()
    if not events_inside:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for item in work_dir.iterdir():
        try:
            if item.resolve() == events_resolved:
                continue
        except OSError:
            pass
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return "unbound"
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "write-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        tree = proc.stdout.strip() if proc.returncode == 0 else ""
        if not tree:
            return "unbound"
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet"],
            capture_output=True,
            check=False,
            timeout=15,
        )
        return f"{tree}-dirty" if dirty.returncode != 0 else tree
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"


def redact_path(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(ROOT.resolve()))
    except (OSError, ValueError):
        return f"<external>/{p.name}"


def _parse_unsigned_dec(kv: dict[str, str], key: str) -> int | None:
    raw = kv.get(key)
    if raw is None or UNSIGNED_DEC_RE.fullmatch(raw) is None:
        return None
    return int(raw)


def parse_prefixed_kv_strict(
    serial_text: str, prefix: str, arch: str, attempt: str
) -> tuple[dict[str, str] | None, str | None]:
    """Strict LF/CRLF single-space marker parser rejecting duplicate lines/keys and fail lines."""
    tag = prefix.rstrip(" ")
    matched: list[dict[str, str]] = []
    for raw in serial_text.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != tag and not line.startswith(prefix):
            continue
        if line == tag:
            return None, f"EmptyMarker:{tag}"
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return None, f"MalformedWhitespace:{tag}"
        tail = tokens[-1]
        if tail not in ("ok", "fail"):
            return None, f"MissingStatusTail:{tag}"
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return None, f"BareToken:{tag}:{tok}"
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok":
                return None, f"InvalidToken:{tag}:{tok}"
            if k in kv:
                return None, f"DuplicateKey:{tag}:{k}"
            kv[k] = v
        if tail == "fail":
            return None, f"MarkerFailed:{tag}"
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            matched.append(kv)
        else:
            return None, f"ForeignMarker:{tag}"
    if not matched:
        return None, None
    if len(matched) != 1:
        return None, f"DuplicateMarker:{tag}"
    return matched[0], None


def parse_prefixed_kv(serial_text: str, prefix: str, arch: str, attempt: str) -> dict[str, str] | None:
    kv, err = parse_prefixed_kv_strict(serial_text, prefix, arch, attempt)
    return kv if err is None else None


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    return parse_prefixed_kv(serial_text, f"FOS_BOOT:{stage} ", arch, attempt)


def validate_mm_trace(
    arch: str,
    attempt: str,
    serial_text: str,
    *,
    max_frames: int = 128 * 256,
    min_frames: int = 65,
    require_smp_cpus: int | None = None,
    require_high_ram: bool = False,
    timed_out: bool = False,
    returncode: int = 0,
) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.04 physical frame, SMP & slab conservation validator over captured serial output."""
    judged = lab06.judge_serial(
        arch,
        attempt,
        serial_text.encode("utf-8"),
        timed_out=timed_out,
        frame_profile=True,
        returncode=returncode,
        max_frames=max_frames,
    )
    mmu, mmu_err = parse_prefixed_kv_strict(serial_text, "FOS_BOOT:mmu ", arch, attempt)
    ready, ready_err = parse_prefixed_kv_strict(serial_text, "FOS_BOOT:ready ", arch, attempt)
    smp_start, smp_err = parse_prefixed_kv_strict(serial_text, "FOS_SMP:start ", arch, attempt)
    mm_smp, mm_smp_err = parse_prefixed_kv_strict(serial_text, "FOS_MM:smp ", arch, attempt)
    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "mmu": mmu,
        "ready": ready,
        "smp_start": smp_start,
        "mm_smp": mm_smp,
    }
    if timed_out:
        return False, "QemuTimedOut", obs
    if returncode != 0:
        return False, f"QemuExit:{returncode}", obs
    if mmu_err is not None:
        return False, mmu_err, obs
    if mmu is None:
        return False, "MissingMmuMarker", obs
    if ready_err is not None:
        return False, ready_err, obs
    if ready is None:
        return False, "MissingReadyMarker", obs
    if (
        mmu.get("granule") != "4096"
        or mmu.get("wx") != "enforced"
        or mmu.get("guard") != "unmapped"
        or mmu.get("bootinfo_ro") != "1"
    ):
        return False, "MmuProtectionMismatch", obs
    if arch == "aarch64" and (mmu.get("wxn") != "1" or mmu.get("pan") != "1"):
        return False, "MmuProtectionMismatch", obs
    if arch == "x86_64" and (mmu.get("smep") != "1" or mmu.get("smap") != "1"):
        return False, "MmuProtectionMismatch", obs

    frames = _parse_unsigned_dec(ready, "frames")
    restored = _parse_unsigned_dec(ready, "restored")
    passes = _parse_unsigned_dec(ready, "passes")
    heap = _parse_unsigned_dec(ready, "heap")
    slab = _parse_unsigned_dec(ready, "slab")
    reclaimed = _parse_unsigned_dec(ready, "reclaimed")
    guards = _parse_unsigned_dec(ready, "guards")
    if any(v is None for v in (frames, restored, passes, heap, slab, reclaimed, guards)):
        return False, "MalformedMmCounter", obs

    if frames is None or restored is None or passes is None or heap is None or slab is None or reclaimed is None or guards is None:
        return False, "MalformedMmCounter", obs

    if frames < min_frames or restored != frames:
        return False, "FrameLeakDetected", obs
    if passes < 2:
        return False, "InsufficientDrainPasses", obs
    if slab != 1:
        return False, "SlabNotExercised", obs
    if heap != 64 or reclaimed != heap:
        return False, "SlabCapacityLost", obs
    if guards < 2:
        return False, "GuardPagesMissing", obs

    if require_smp_cpus is not None or require_high_ram:
        if smp_err is not None:
            return False, smp_err, obs
        if smp_start is None:
            return False, "MissingSmpStartMarker", obs
        if SMP_START_FORBIDDEN_KEYS & set(smp_start.keys()):
            return False, "SmpStartMissingOrMismatchedCpu", obs
        if mm_smp_err is not None:
            return False, mm_smp_err, obs
        if mm_smp is None:
            return False, "MissingMmSmpMarker", obs
        if set(mm_smp.keys()) != MM_SMP_REQUIRED_KEYS:
            return False, "MmSmpKeySetMismatch", obs

        listed = _parse_unsigned_dec(smp_start, "listed")
        started = _parse_unsigned_dec(smp_start, "started")
        online = _parse_unsigned_dec(smp_start, "online")
        mm_cpus = _parse_unsigned_dec(mm_smp, "cpus")
        mm_exp = _parse_unsigned_dec(mm_smp, "expected_cpus")
        mm_ops = _parse_unsigned_dec(mm_smp, "ops")
        mm_high_total = _parse_unsigned_dec(mm_smp, "high_total")
        mm_high_ops = _parse_unsigned_dec(mm_smp, "high_ops")
        mm_before = _parse_unsigned_dec(mm_smp, "before")
        mm_after = _parse_unsigned_dec(mm_smp, "after")
        mm_acquires = _parse_unsigned_dec(mm_smp, "acquires")
        mm_contended = _parse_unsigned_dec(mm_smp, "contended")
        mm_spins = _parse_unsigned_dec(mm_smp, "spins")
        mm_errors = _parse_unsigned_dec(mm_smp, "errors")

        if any(
            v is None
            for v in (
                listed,
                started,
                online,
                mm_cpus,
                mm_exp,
                mm_ops,
                mm_high_total,
                mm_high_ops,
                mm_before,
                mm_after,
                mm_acquires,
                mm_contended,
                mm_spins,
                mm_errors,
            )
        ):
            return False, "MalformedMmSmpCounter", obs

        if (
            listed is None
            or started is None
            or online is None
            or mm_cpus is None
            or mm_exp is None
            or mm_ops is None
            or mm_high_total is None
            or mm_high_ops is None
            or mm_before is None
            or mm_after is None
            or mm_acquires is None
            or mm_errors is None
        ):
            return False, "MalformedMmSmpCounter", obs

        if require_smp_cpus is not None and (
            listed != require_smp_cpus
            or started != max(0, require_smp_cpus - 1)
            or online != require_smp_cpus
            or mm_cpus != require_smp_cpus
            or mm_cpus != mm_exp
        ):
            return False, "InsufficientSmpCpus", obs
        if mm_before <= 0 or mm_before != mm_after or mm_errors != 0:
            return False, "SmpFrameLeakDetected", obs
        if mm_ops <= 0 or mm_acquires < mm_ops or mm_high_ops > mm_ops:
            return False, "SmpAllocatorNotExercised", obs
        if require_high_ram and (mm_high_total <= 0 or mm_high_ops <= 0 or frames <= FRAMES_512M):
            return False, "RamAbove512MiBNotUsed", obs

    if judged.get("verdict") != "passed":
        return False, f"Lab06Rejected:{judged.get('error_code', 'unknown')}", obs
    return True, "ok", obs


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    expected_unique = len(set(expected)) == len(expected)
    expected_set = set(expected)
    valid_rows: list[tuple[str, dict[str, object]]] = []
    malformed = 0
    for r in rows:
        if not isinstance(r, dict):
            malformed += 1
            continue
        cid = r.get("case")
        if not isinstance(cid, str) or not cid:
            malformed += 1
            continue
        valid_rows.append((cid, r))
    counts = Counter(cid for cid, _ in valid_rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected_set)
    unrun = [name for name in expected if name not in counts] + [
        cid for cid, r in valid_rows if r.get("status") == "did-not-run" and cid in expected_set
    ]
    failed: list[str] = []
    passed: list[str] = []
    for cid, r in valid_rows:
        st = r.get("status")
        leaked_bad = "leaked_canary" in r and r["leaked_canary"] is not False
        has_div = r.get("first_divergence") is not None or r.get("first_mismatch") is not None
        if st not in ("passed", "did-not-run") or leaked_bad or (st == "passed" and has_div):
            failed.append(cid)
        elif st == "passed" and cid in expected_set:
            passed.append(cid)
    if malformed:
        failed.append(f"<malformed-rows:{malformed}>")
    if not expected_unique:
        failed.append("<duplicate-expected-inventory>")
    ok = (
        expected_unique
        and len(expected) > 0
        and not duplicates
        and not foreign
        and not unrun
        and not failed
        and len(passed) == len(expected)
    )
    return {
        "ok": ok,
        "expected": len(expected),
        "passed": len(passed),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
    }


def classify_verdict(rec: dict[str, object], *, miri_timed_out: bool) -> tuple[str, int]:
    """Failures and inventory errors ALWAYS outrank timeouts/did-not-run."""
    if rec["failed"] or rec["duplicates"] or rec["foreign"]:
        return "failed", 1
    if miri_timed_out or rec["unrun"] or rec["expected"] == 0:
        return "did-not-run", 2
    return ("passed", 0) if rec["ok"] else ("failed", 1)


def validate_exhaustive_payload(pay: dict[str, object] | None) -> tuple[bool, str]:
    if not isinstance(pay, dict):
        return False, "missing_exhaustive_payload"
    if pay.get("status") != "passed":
        return False, f"status={pay.get('status')!r}"
    if pay.get("evidence_class") != "Simulated":
        return False, f"evidence_class={pay.get('evidence_class')!r}"
    if pay.get("subject") != "fos-frame-mm::BootFrames":
        return False, f"subject={pay.get('subject')!r}"
    if pay.get("complete_closure") is not True:
        return False, f"complete_closure={pay.get('complete_closure')!r}"
    if pay.get("first_divergence") is not None:
        return False, f"first_divergence={pay.get('first_divergence')!r}"

    frames = _exact_int(pay, "frames")
    cpus = _exact_int(pay, "cpus")
    distinct = _exact_int(pay, "distinct_states")
    transitions = _exact_int(pay, "transitions_checked")
    drained = _exact_int(pay, "drained_states_verified")
    leaks = _exact_int(pay, "leaks")
    double_frees = _exact_int(pay, "double_frees")
    shared_frames = _exact_int(pay, "shared_frames")
    quarantine_reuses = _exact_int(pay, "quarantine_reuses")
    lock_acquires = _exact_int(pay, "lock_acquires")
    if any(
        v is None
        for v in (
            frames,
            cpus,
            distinct,
            transitions,
            drained,
            leaks,
            double_frees,
            shared_frames,
            quarantine_reuses,
            lock_acquires,
        )
    ):
        return False, "missing_or_non_int_exhaustive_counter"
    if (
        frames != 4
        or cpus != 2
        or distinct != 126
        or (transitions is None or transitions <= 0)
        or drained != 126
        or leaks != 0
        or double_frees != 0
        or shared_frames != 0
        or quarantine_reuses != 0
        or (lock_acquires is None or lock_acquires <= 0)
    ):
        return False, "exhaustive_invariant_failed"
    return True, "ok"


def validate_seeded_payload(
    pay: dict[str, object] | None, *, expected_cpus: int, expected_seeds: int, min_ops: int
) -> tuple[bool, str]:
    if not isinstance(pay, dict):
        return False, "missing_seeded_payload"
    if pay.get("status") != "passed":
        return False, f"status={pay.get('status')!r}"
    if pay.get("evidence_class") != "Simulated":
        return False, f"evidence_class={pay.get('evidence_class')!r}"
    if pay.get("subject") != "fos-frame-mm::BootFrames":
        return False, f"subject={pay.get('subject')!r}"
    if pay.get("first_divergence") is not None:
        return False, f"first_divergence={pay.get('first_divergence')!r}"

    seeds = _exact_int(pay, "seeds")
    cpus = _exact_int(pay, "cpus")
    total_ops = _exact_int(pay, "total_ops")
    high_ram_ops = _exact_int(pay, "high_ram_ops")
    overflow_ops = _exact_int(pay, "overflow_extent_ops")
    df_refused = _exact_int(pay, "double_frees_refused")
    shared = _exact_int(pay, "shared_frames")
    quarantine = _exact_int(pay, "quarantine_reuses")
    leaks = _exact_int(pay, "leaks")
    acquires = _exact_int(pay, "lock_acquires")
    contended = _exact_int(pay, "lock_contended")
    irq_viol = _exact_int(pay, "irq_violations")
    if any(
        v is None
        for v in (
            seeds,
            cpus,
            total_ops,
            high_ram_ops,
            overflow_ops,
            df_refused,
            shared,
            quarantine,
            leaks,
            acquires,
            contended,
            irq_viol,
        )
    ):
        return False, "missing_or_non_int_seeded_counter"
    if (
        seeds != expected_seeds
        or cpus != expected_cpus
        or (total_ops is None or total_ops < min_ops)
        or (high_ram_ops is None or high_ram_ops <= 0)
        or (overflow_ops is None or overflow_ops <= 0)
        or (df_refused is None or df_refused <= 0)
        or shared != 0
        or quarantine != 0
        or leaks != 0
        or (acquires is None or acquires <= 0)
        or (contended is None or contended <= 0)
        or irq_viol != 0
    ):
        return False, "seeded_invariant_failed"
    return True, "ok"


def validate_fault_controls_payload(pay: dict[str, object] | None) -> tuple[bool, str]:
    expected_faults = (
        "frame_returned_twice",
        "missing_lock",
        "quarantined_frame_reused",
        "interrupt_while_lock_held",
    )
    if not isinstance(pay, dict):
        return False, "missing_fault_controls_payload"
    if pay.get("status") != "passed":
        return False, f"status={pay.get('status')!r}"
    if pay.get("evidence_class") != "Simulated":
        return False, f"evidence_class={pay.get('evidence_class')!r}"
    if pay.get("subject") != "fos-frame-mm::BootFrames":
        return False, f"subject={pay.get('subject')!r}"
    controls = pay.get("controls")
    if not isinstance(controls, list) or len(controls) != len(expected_faults):
        return False, "controls_length_mismatch"
    if not all(isinstance(c, dict) for c in controls):
        return False, "non_dict_control_entry"
    names = tuple(c.get("name") for c in controls)
    if names != expected_faults:
        return False, f"control_names={names!r}"
    if not all(c.get("caught") is True for c in controls):
        return False, "uncaught_seeded_fault"
    return True, "ok"


def parse_exact_rust_test_output(stdout: str, fn_name: str) -> tuple[bool, str]:
    lines = [ln.rstrip("\r") for ln in stdout.split("\n")]
    expected_line = f"test {fn_name} ... ok"
    if lines.count(expected_line) != 1:
        return False, f"expected 1 `{expected_line}`, saw {lines.count(expected_line)}"
    footers = EXACT_TEST_FOOTER_RE.findall(stdout)
    if len(footers) != 1:
        return False, f"expected 1 exact single-test ok footer, saw {len(footers)}"
    return True, f"executed `{fn_name}` (1 passed; 0 failed; 0 ignored)"


def parse_miri_positive_output(
    returncode: int, combined: str, *, required_tests: tuple[str, ...] = ()
) -> tuple[bool, str]:
    if returncode != 0:
        return False, f"miri_rc={returncode}"
    matches = MIRI_RESULT_RE.findall(combined)
    if not matches:
        return False, "missing_miri_test_result_footer"
    total_passed = sum(int(p) for p, _f, _i in matches)
    total_failed = sum(int(f) for _p, f, _i in matches)
    total_ignored = sum(int(i) for _p, _f, i in matches)
    if total_passed <= 0 or total_failed != 0 or total_ignored != 0:
        return False, f"miri_counts:passed={total_passed},failed={total_failed},ignored={total_ignored}"
    lines = [ln.rstrip("\r") for ln in combined.split("\n")]
    for req in required_tests:
        if lines.count(f"test {req} ... ok") != 1:
            return False, f"missing_required_miri_test:{req}"
    return True, "ok"


def parse_miri_ub_output(returncode: int, combined: str) -> bool:
    return returncode != 0 and MIRI_UB_RE.search(combined) is not None


def boot_qemu_capture_serial(
    work_dir: Path,
    arch: str,
    efi_path: Path,
    attempt: str,
    *,
    timeout_sec: float = 45.0,
    memory_mb: int = 128,
    smp_cpus: int | None = None,
) -> tuple[int | None, str, str, str]:
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    if qemu_bin is None or fw_path is None:
        raise RuntimeError(f"missing QEMU/firmware prerequisite for {arch}")
    efi_bytes = efi_path.read_bytes()
    efi_sha = sha256_bytes(efi_bytes)
    efi_name_83 = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    cfg_bytes = f"attempt={attempt}\n".encode("ascii")
    disk_sig = int.from_bytes(hashlib.sha256(f"frm04|{arch}|{attempt}".encode()).digest()[:4], "little")
    img_path = work_dir / f"{attempt}.img"
    lab06.build_lab05_esp_image(img_path, efi_bytes, efi_name_83, cfg_bytes, None, disk_signature=disk_sig)
    img_sha = sha256_file(img_path)
    argv = lab06.build_qemu_argv(
        arch,
        qemu_bin,
        fw_path,
        image_path=str(img_path.resolve()),
        memory_mb=memory_mb,
        smp_cpus=smp_cpus,
    )
    rc, raw = lab06.capture_qemu_serial(argv, timeout_sec)
    return rc, lab06.serial_text(raw), img_sha, efi_sha


def run_fuzz_frm04_json(
    fuzz_bin: Path, sub_args: list[str], canary: str, timeout_sec: float = 60.0
) -> tuple[int | None, dict[str, object] | None, str, bool]:
    env = {**os.environ, "FOS_FRM04_CANARY": canary}
    try:
        proc = subprocess.run(
            [str(fuzz_bin), "frm04", *sub_args],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return None, None, "timeout", leaked
    except OSError as exc:
        return -1, None, f"exec error: {exc.strerror or type(exc).__name__}", False

    leaked = _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary)
    raw = (proc.stdout or "").strip()
    if not raw:
        return proc.returncode, None, (proc.stderr or "").strip(), leaked
    try:
        payload = strict_json_loads(raw)
    except ValueError as exc:
        return proc.returncode, None, f"json error: {exc}", leaked
    return proc.returncode, payload, (proc.stderr or "").strip(), leaked


def run_rust_frame_api_tests(
    work_dir: Path, rustc_bin: str, canary: str
) -> tuple[dict[str, tuple[bool, str]], bool]:
    """Compile and execute real `fos-frame-api` FRM.04 Rust unit tests (fos-a1jl & fos-8yod)."""
    specs = (
        ("fos-a1jl-sim-overlap-partition-once", "fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting"),
        ("fos-8yod-sim-refill-rollback-zero-loss", "fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe"),
    )
    leaked = False
    sim_dir = work_dir / "sim_rust"
    sim_dir.mkdir(parents=True, exist_ok=True)
    rlib = sim_dir / "libfos_frame_api.rlib"
    test_bin = sim_dir / "frm04_tests"
    env = {**os.environ, "FOS_FRM04_CANARY": canary}

    try:
        lib_p = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=fos_frame_api",
                str(FRAME_API_SRC),
                "-o",
                str(rlib),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return {cid: (False, "rustc build of fos-frame-api timed out") for cid, _ in specs}, leaked
    except OSError as exc:
        return {cid: (False, f"rustc exec error: {exc.strerror or type(exc).__name__}") for cid, _ in specs}, False

    if _raw_contains_canary(lib_p.stdout, canary) or _raw_contains_canary(lib_p.stderr, canary):
        leaked = True
    if lib_p.returncode != 0 or not rlib.is_file():
        msg = f"fos-frame-api build failed (rc={lib_p.returncode}): {lib_p.stderr.strip()[:200]}"
        return {cid: (False, msg) for cid, _ in specs}, leaked

    try:
        tst_p = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--test",
                str(FRM04_TESTS_SRC),
                "--extern",
                f"fos_frame_api={rlib}",
                "-o",
                str(test_bin),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return {cid: (False, "rustc build of frm04_frm08 tests timed out") for cid, _ in specs}, leaked
    except OSError as exc:
        return {cid: (False, f"rustc test-build exec error: {exc.strerror or type(exc).__name__}") for cid, _ in specs}, leaked

    if _raw_contains_canary(tst_p.stdout, canary) or _raw_contains_canary(tst_p.stderr, canary):
        leaked = True
    if tst_p.returncode != 0 or not test_bin.is_file() or test_bin.is_symlink():
        msg = f"frm04_frm08 build failed (rc={tst_p.returncode}): {tst_p.stderr.strip()[:200]}"
        return {cid: (False, msg) for cid, _ in specs}, leaked

    out: dict[str, tuple[bool, str]] = {}
    for case_id, fn_name in specs:
        try:
            proc = subprocess.run(
                ["./frm04_tests", "--exact", fn_name, "--test-threads=1", "--color=never"],
                cwd=sim_dir,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            out[case_id] = (False, f"test `{fn_name}` timed out")
            continue
        except OSError as exc:
            out[case_id] = (False, f"test `{fn_name}` exec error: {exc.strerror or type(exc).__name__}")
            continue
        if _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary):
            leaked = True
        if proc.returncode != 0:
            out[case_id] = (False, f"test `{fn_name}` exited {proc.returncode}: {proc.stdout[-200:]}")
            continue
        out[case_id] = parse_exact_rust_test_output(proc.stdout, fn_name)
    return out, leaked


def run_simulated_controls(
    work_dir: Path,
    rustc_bin: str,
    fuzz_bin: Path,
    run_id: str,
    tree: str,
    replay_base: str,
    canary: str,
) -> tuple[list[dict[str, object]], int, bool]:
    rows: list[dict[str, object]] = []
    step = 1
    fuzz_sha = sha256_file(fuzz_bin)
    leaked_any = False

    # 1 & 2. Real compiled `fos-frame-api` Rust unit tests (`fos-a1jl` & `fos-8yod`)
    t0 = time.monotonic()
    rust_res, rust_leaked = run_rust_frame_api_tests(work_dir, rustc_bin, canary)
    rust_ms = int((time.monotonic() - t0) * 1000)
    leaked_any = leaked_any or rust_leaked
    for case_id, unit, reg_cls, fn_name in (
        (
            "fos-a1jl-sim-overlap-partition-once",
            "fos-a1jl",
            "TypedFramePool",
            "fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting",
        ),
        (
            "fos-8yod-sim-refill-rollback-zero-loss",
            "fos-8yod",
            "KernelSlabHeap",
            "fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe",
        ),
    ):
        ok_r, msg_r = rust_res[case_id]
        if rust_leaked:
            ok_r, msg_r = False, "canary leaked in Rust unit test"
        rows.append(
            {
                "run": run_id,
                "attempt": f"{run_id}-sim",
                "case": case_id,
                "unit": unit,
                "step": step,
                "embedding": "Simulated",
                "isa": "host-compiled-fos-frame-api",
                "cpu_feature_mask": f"rustc-exact:{fn_name}",
                "granule": 4096,
                "boot_id": f"sim-{unit}",
                "fixture_digest": sha256_file(FRM04_TESTS_SRC),
                "expected": {"rust_test": fn_name, "passed": 1, "failed": 0, "ignored": 0},
                "observed": {"detail": msg_r, "register_class": reg_cls},
                "first_mismatch": None if ok_r else msg_r,
                "status": "passed" if ok_r else "failed",
                "elapsed_ms": rust_ms,
                "replay_cmd": replay_base,
                "tree": tree,
            }
        )
        step += 1

    # 3. Real compiled `fos-frame-mm::BootFrames` exhaustive 4-frame 2-CPU symmetry-reduced check (`fos-gmu0o.8`)
    t0 = time.monotonic()
    rc_ex, pay_ex, err_ex, leak_ex = run_fuzz_frm04_json(fuzz_bin, ["exhaustive", "--depth", "12"], canary)
    leaked_any = leaked_any or leak_ex
    ex_valid, ex_why = validate_exhaustive_payload(pay_ex)
    ex_ok = (not leak_ex) and rc_ex == 0 and ex_valid
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-lab-ex",
            "case": "fos-gmu0o-8-real-exhaustive-4frames-2cpus",
            "unit": "fos-gmu0o.8",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-compiled-fos-frame-mm",
            "cpu_feature_mask": "frames=4;cpus=2;symmetry=S4;depth=12",
            "granule": 4096,
            "boot_id": "lab-exhaustive-4x2",
            "fixture_digest": fuzz_sha,
            "expected": {
                "subject": "fos-frame-mm::BootFrames",
                "distinct_states": 126,
                "complete_closure": True,
                "leaks": 0,
                "double_frees": 0,
                "shared_frames": 0,
                "quarantine_reuses": 0,
            },
            "observed": pay_ex if isinstance(pay_ex, dict) else {"rc": rc_ex, "stderr": err_ex[-200:]},
            "first_mismatch": None if ex_ok else f"rc={rc_ex}:{ex_why}:{err_ex[-120:]}",
            "status": "passed" if ex_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": f"{redact_path(fuzz_bin)} frm04 exhaustive --depth 12",
            "tree": tree,
        }
    )
    step += 1

    # 4. Real compiled `fos-frame-mm::BootFrames` + `fos-lab` multi-CPU seeded campaign (`fos-gmu0o.8`)
    t0 = time.monotonic()
    rc_s2, pay_s2, err_s2, leak_s2 = run_fuzz_frm04_json(
        fuzz_bin, ["seeded", "--seeds", "64", "--ops", "128", "--cpus", "2"], canary
    )
    rc_s4, pay_s4, err_s4, leak_s4 = run_fuzz_frm04_json(
        fuzz_bin, ["seeded", "--seeds", "16", "--ops", "128", "--cpus", "4"], canary
    )
    leaked_any = leaked_any or leak_s2 or leak_s4
    s2_ok, s2_why = validate_seeded_payload(pay_s2, expected_cpus=2, expected_seeds=64, min_ops=8192)
    s4_ok, s4_why = validate_seeded_payload(pay_s4, expected_cpus=4, expected_seeds=16, min_ops=2048)
    camp_ok = (not leak_s2) and (not leak_s4) and rc_s2 == 0 and rc_s4 == 0 and s2_ok and s4_ok
    camp_div = None if camp_ok else f"2cpu=({rc_s2},{s2_why});4cpu=({rc_s4},{s4_why});err={err_s2[-60:]}|{err_s4[-60:]}"
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-lab-seeded",
            "case": "fos-a1jl-8yod-real-lab-multicpu-seeded-campaign",
            "unit": "fos-a1jl+fos-8yod+fos-gmu0o.8",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-compiled-fos-frame-mm",
            "cpu_feature_mask": "fos-lab;cpus=2+4;seeds=64+16;ops=128;ram>512MiB+4GiB",
            "granule": 4096,
            "boot_id": "lab-seeded-64x128",
            "fixture_digest": fuzz_sha,
            "expected": {
                "subject": "fos-frame-mm::BootFrames",
                "min_ops_2cpu": 8192,
                "min_ops_4cpu": 2048,
                "high_ram_used": True,
                "overflow_extent_used": True,
                "shared_frames": 0,
                "leaks": 0,
                "irq_violations": 0,
            },
            "observed": {"two_cpu": pay_s2, "four_cpu": pay_s4},
            "first_mismatch": camp_div,
            "status": "passed" if camp_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": f"{redact_path(fuzz_bin)} frm04 seeded --seeds 64 --ops 128 --cpus 2",
            "tree": tree,
        }
    )
    step += 1

    # 5. Four real seeded allocator faults caught on `fos-frame-mm::BootFrames` + `fos-lab`
    t0 = time.monotonic()
    rc_fc, pay_fc, err_fc, leak_fc = run_fuzz_frm04_json(fuzz_bin, ["fault-controls"], canary)
    leaked_any = leaked_any or leak_fc
    fc_valid, fc_why = validate_fault_controls_payload(pay_fc)
    fc_ok = (not leak_fc) and rc_fc == 0 and fc_valid
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-lab-faults",
            "case": "fos-gmu0o-8-real-seeded-allocator-faults",
            "unit": "fos-gmu0o.8",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-compiled-fos-frame-mm",
            "cpu_feature_mask": "seeded-faults=4",
            "granule": 4096,
            "boot_id": "lab-seeded-faults",
            "fixture_digest": fuzz_sha,
            "expected": {
                "faults_caught": [
                    "frame_returned_twice",
                    "missing_lock",
                    "quarantined_frame_reused",
                    "interrupt_while_lock_held",
                ]
            },
            "observed": pay_fc if isinstance(pay_fc, dict) else {"rc": rc_fc, "stderr": err_fc[-200:]},
            "first_mismatch": None if fc_ok else f"seeded_fault_control_missed:rc={rc_fc}:{fc_why}",
            "status": "passed" if fc_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": f"{redact_path(fuzz_bin)} frm04 fault-controls",
            "tree": tree,
        }
    )
    step += 1

    # 6. fos-uuj3 reconciliation negative control
    t0 = time.monotonic()
    frozen = ("a", "b")
    r_m = reconcile_events(frozen, [{"case": "a", "status": "passed"}])
    r_d = reconcile_events(
        frozen,
        [{"case": "a", "status": "passed"}, {"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}],
    )
    r_f = reconcile_events(
        frozen,
        [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}, {"case": "z", "status": "passed"}],
    )
    r_ok = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}])
    r_dnr = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "did-not-run"}])
    r_mix = reconcile_events(frozen, [{"case": "a", "status": "failed"}, {"case": "b", "status": "did-not-run"}])
    r_zero = reconcile_events((), [])
    r_dup_exp = reconcile_events(("a", "a"), [{"case": "a", "status": "passed"}])
    rec_ok = (
        (not r_m["ok"])
        and (not r_d["ok"])
        and (not r_f["ok"])
        and (not r_dup_exp["ok"])
        and bool(r_ok["ok"])
        and classify_verdict(r_dnr, miri_timed_out=True) == ("did-not-run", 2)
        and classify_verdict(r_mix, miri_timed_out=True) == ("failed", 1)
        and classify_verdict(r_zero, miri_timed_out=False) == ("did-not-run", 2)
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-uuj3-reconcile-missing-duplicate-foreign",
            "unit": "fos-uuj3",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-python",
            "cpu_feature_mask": "inventory-reconciler",
            "granule": 0,
            "boot_id": "none",
            "fixture_digest": sha256_bytes(b"fos-uuj3-reconcile-v3"),
            "expected": {
                "missing_rejected": True,
                "dup_rejected": True,
                "foreign_rejected": True,
                "zero_cases_dnr": True,
            },
            "observed": {
                "missing_unrun": r_m["unrun"],
                "duplicates": r_d["duplicates"],
                "foreign": r_f["foreign"],
                "clean_ok": r_ok["ok"],
            },
            "first_mismatch": None if rec_ok else "reconciler_accepted_invalid_inventory",
            "status": "passed" if rec_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1
    return rows, step, leaked_any


def miri_available() -> bool:
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run_miri_cases(
    work_dir: Path,
    run_id: str,
    tree: str,
    replay_base: str,
    start_step: int,
    canary: str,
) -> tuple[list[dict[str, object]], int, bool, bool]:
    """Run live pinned Miri over fos-frame-mm + fos-frame-api + seeded UB negative control."""
    miri_tmp = work_dir / "miri-tmp"
    miri_target = work_dir / "miri-target"
    miri_tmp.mkdir(parents=True, exist_ok=True)
    miri_target.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, object]] = []
    step = start_step
    timed_out = False
    leaked_any = False

    api_required = (
        "fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting",
        "fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe",
    )
    positive_specs: tuple[tuple[str, str, int, list[str], str, tuple[str, ...]], ...] = (
        (
            "fos-a1jl-miri-fos-frame-mm-seed-42",
            "fos-a1jl",
            42,
            ["cargo", "miri", "test", "-j", "1", "--offline", "--manifest-path", "crates/frame/fos-frame-mm/Cargo.toml"],
            "crates/frame/fos-frame-mm",
            (),
        ),
        (
            "fos-a1jl-8yod-miri-fos-frame-api-seed-42",
            "fos-a1jl+fos-8yod",
            42,
            [
                "cargo",
                "miri",
                "test",
                "-j",
                "1",
                "--offline",
                "--manifest-path",
                "crates/frame/fos-frame-api/Cargo.toml",
                "--test",
                "frm04_frm08",
                "--",
                "fos_a1jl",
                "fos_8yod",
            ],
            "crates/frame/fos-frame-api",
            api_required,
        ),
        (
            "fos-a1jl-8yod-miri-fos-frame-api-seed-1337",
            "fos-a1jl+fos-8yod",
            1337,
            [
                "cargo",
                "miri",
                "test",
                "-j",
                "1",
                "--offline",
                "--manifest-path",
                "crates/frame/fos-frame-api/Cargo.toml",
                "--test",
                "frm04_frm08",
                "--",
                "fos_a1jl",
                "fos_8yod",
            ],
            "crates/frame/fos-frame-api",
            api_required,
        ),
    )

    for case_name, unit, seed, cmd, target_crate, required_tests in positive_specs:
        t0 = time.monotonic()
        env = {
            **os.environ,
            "TMPDIR": str(miri_tmp),
            "CARGO_TARGET_DIR": str(miri_target),
            "MIRIFLAGS": f"-Zmiri-seed={seed}",
            "FOS_FRM04_CANARY": canary,
        }
        if timed_out:
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-{seed}",
                    "case": case_name,
                    "unit": unit,
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": f"miri-seed={seed}",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(f"{target_crate}:{seed}".encode()),
                    "expected": {"rc": 0, "ub_count": 0},
                    "observed": {"status": "did-not-run", "reason": "prior_miri_timeout"},
                    "first_mismatch": "prior_miri_timeout",
                    "status": "did-not-run",
                    "elapsed_ms": 0,
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-seed={seed}' {' '.join(cmd)}",
                    "tree": tree,
                }
            )
            step += 1
            continue
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=MIRI_TIMEOUT_S,
            )
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            leaked = _raw_contains_canary(combined, canary)
            leaked_any = leaked_any or leaked
            passed_ok, why = parse_miri_positive_output(proc.returncode, combined, required_tests=required_tests)
            if leaked:
                passed_ok, why = False, "canary_leaked"
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-{seed}",
                    "case": case_name,
                    "unit": unit,
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": f"miri-seed={seed}",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(f"{target_crate}:{seed}".encode()),
                    "expected": {"rc": 0, "ub_count": 0},
                    "observed": {
                        "rc": proc.returncode,
                        "crate": target_crate,
                        "summary_lines": [ln for ln in combined.splitlines() if "test result:" in ln][:3],
                    },
                    "first_mismatch": None if passed_ok else f"{why}:{combined[-240:]}",
                    "status": "passed" if passed_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-seed={seed}' {' '.join(cmd)}",
                    "tree": tree,
                }
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            leaked_any = leaked_any or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-{seed}",
                    "case": case_name,
                    "unit": unit,
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": f"miri-seed={seed}",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(f"{target_crate}:{seed}".encode()),
                    "expected": {"rc": 0, "ub_count": 0},
                    "observed": {"status": "did-not-run", "reason": f"timeout>{MIRI_TIMEOUT_S}s"},
                    "first_mismatch": f"timeout>{MIRI_TIMEOUT_S}s",
                    "status": "did-not-run",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-seed={seed}' {' '.join(cmd)}",
                    "tree": tree,
                }
            )
        except OSError as exc:
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-{seed}",
                    "case": case_name,
                    "unit": unit,
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": f"miri-seed={seed}",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(f"{target_crate}:{seed}".encode()),
                    "expected": {"rc": 0, "ub_count": 0},
                    "observed": {"status": "failed", "error": exc.strerror or type(exc).__name__},
                    "first_mismatch": f"exec_error:{exc.strerror or type(exc).__name__}",
                    "status": "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-seed={seed}' {' '.join(cmd)}",
                    "tree": tree,
                }
            )
        step += 1

    t0 = time.monotonic()
    ub_dir = work_dir / "miri-ub-probe"
    (ub_dir / "src").mkdir(parents=True, exist_ok=True)
    (ub_dir / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "frm04-miri-ub-probe"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (ub_dir / "src" / "lib.rs").write_text(
        "#[test]\nfn seeded_dangling_frame_deref_must_fail_miri() {\n"
        "    let ptr = Box::into_raw(Box::new(0xDEAD_BEEFu64));\n"
        "    unsafe {\n"
        "        drop(Box::from_raw(ptr));\n"
        "        let _ = core::ptr::read(ptr);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    if timed_out:
        rows.append(
            {
                "run": run_id,
                "attempt": f"{run_id}-miri-ub",
                "case": "fos-uuj3-miri-seeded-ub-detected",
                "unit": "fos-uuj3",
                "step": step,
                "embedding": "Miri",
                "isa": "miri-interpreter",
                "cpu_feature_mask": "seeded-ub:dangling-deref",
                "granule": 4096,
                "boot_id": "none",
                "fixture_digest": sha256_bytes(b"frm04-miri-ub-probe-v1"),
                "expected": {"ub_detected": True},
                "observed": {"status": "did-not-run", "reason": "prior_miri_timeout"},
                "first_mismatch": "prior_miri_timeout",
                "status": "did-not-run",
                "elapsed_ms": 0,
                "replay_cmd": replay_base,
                "tree": tree,
            }
        )
        step += 1
    else:
        env = {
            **os.environ,
            "TMPDIR": str(miri_tmp),
            "CARGO_TARGET_DIR": str(miri_target),
            "MIRIFLAGS": "-Zmiri-seed=42",
            "FOS_FRM04_CANARY": canary,
        }
        try:
            proc = subprocess.run(
                ["cargo", "miri", "test", "-j", "1", "--offline", "--manifest-path", str(ub_dir / "Cargo.toml")],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=MIRI_TIMEOUT_S,
            )
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            leaked = _raw_contains_canary(combined, canary)
            leaked_any = leaked_any or leaked
            ub_caught = (not leaked) and parse_miri_ub_output(proc.returncode, combined)
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-ub",
                    "case": "fos-uuj3-miri-seeded-ub-detected",
                    "unit": "fos-uuj3",
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": "seeded-ub:dangling-deref",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"frm04-miri-ub-probe-v1"),
                    "expected": {"rc_nonzero": True, "ub_detected": True},
                    "observed": {
                        "rc": proc.returncode,
                        "ub_detected": MIRI_UB_RE.search(combined) is not None,
                    },
                    "first_mismatch": None if ub_caught else f"seeded_ub_missed:rc={proc.returncode}:{combined[-240:]}",
                    "status": "passed" if ub_caught else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            leaked_any = leaked_any or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-ub",
                    "case": "fos-uuj3-miri-seeded-ub-detected",
                    "unit": "fos-uuj3",
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": "seeded-ub:dangling-deref",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"frm04-miri-ub-probe-v1"),
                    "expected": {"rc_nonzero": True, "ub_detected": True},
                    "observed": {"status": "did-not-run", "reason": f"timeout>{MIRI_TIMEOUT_S}s"},
                    "first_mismatch": f"timeout>{MIRI_TIMEOUT_S}s",
                    "status": "did-not-run",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
        except OSError as exc:
            rows.append(
                {
                    "run": run_id,
                    "attempt": f"{run_id}-miri-ub",
                    "case": "fos-uuj3-miri-seeded-ub-detected",
                    "unit": "fos-uuj3",
                    "step": step,
                    "embedding": "Miri",
                    "isa": "miri-interpreter",
                    "cpu_feature_mask": "seeded-ub:dangling-deref",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"frm04-miri-ub-probe-v1"),
                    "expected": {"rc_nonzero": True, "ub_detected": True},
                    "observed": {"status": "failed", "error": exc.strerror or type(exc).__name__},
                    "first_mismatch": f"exec_error:{exc.strerror or type(exc).__name__}",
                    "status": "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
        step += 1

    return rows, step, timed_out, leaked_any


def _mutate_prefixed_token(serial: str, prefix: str, old: str, new: str) -> str:
    lines = serial.split("\n")
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r").strip(" \t")
        if not stripped.startswith(prefix):
            continue
        tokens = stripped.split(" ")
        if tokens.count(old) == 1:
            tokens[tokens.index(old)] = new
            lines[idx] = " ".join(tokens)
            return "\n".join(lines)
    return serial


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FRM.04 G1 SMP PMM & kernel slab dual-ISA E2E verifier (`fos-uuj3`, `fos-gmu0o.8`)"
    )
    parser.add_argument("--unit", action="store_true", help="run offline pure-Python parser/judge unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument(
        "--fuzz-bin",
        type=Path,
        default=default_fuzz_bin(),
        help="Path to compiled fos-fuzz binary calling real fos-frame-mm",
    )
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--unit-only", action="store_true")
    parser.add_argument(
        "--lane",
        choices=("default", "miri", "full"),
        default="default",
        help="default=real-lab+native QEMU (128M + 1GiB 2-CPU); miri=real-lab+live Miri; full=real-lab+native QEMU+live Miri",
    )
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm04Harness)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    run_native = (not args.unit_only) and (args.lane in ("default", "full"))
    run_miri = (not args.unit_only) and (args.lane in ("miri", "full"))

    run_id = f"frm04-{uuid.uuid4().hex[:8]}"
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    tree = current_git_tree()
    replay_base = (
        f"python3 -IB scripts/test_frm04_e2e.py --fuzz-bin {redact_path(args.fuzz_bin)}"
        + (
            " --unit-only"
            if args.unit_only
            else f" --lane {args.lane}"
            + (
                f" --x86-efi {redact_path(args.x86_efi)} --arm-efi {redact_path(args.arm_efi)}"
                if run_native
                else ""
            )
        )
    )

    missing_prereqs: list[str] = []
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        missing_prereqs.append("rustc")
    if not FRAME_API_SRC.is_file():
        missing_prereqs.append(redact_path(FRAME_API_SRC))
    if not FRM04_TESTS_SRC.is_file():
        missing_prereqs.append(redact_path(FRM04_TESTS_SRC))
    if not args.fuzz_bin.is_file() or not os.access(args.fuzz_bin, os.X_OK):
        missing_prereqs.append(redact_path(args.fuzz_bin))
    if run_native:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(redact_path(efi_path))
    if run_miri and not miri_available():
        missing_prereqs.append("cargo-miri")
    if missing_prereqs:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "exit_code": 2,
                    "run": run_id,
                    "source_tree": tree,
                    "tree": tree,
                    "target": "fos-frame-mm+fos-frame-sync+fos-boot",
                    "embedding": "Simulated+Native" if run_native else "Simulated",
                    "inputs_or_seed": "exhaustive(4x2,depth=12)+seeded(64x128x2cpu+16x128x4cpu)",
                    "expected": {"all_cases_pass": True},
                    "observed": {"missing_prerequisites": missing_prereqs},
                    "cases_total": 0,
                    "cases_passed": 0,
                    "cases_failed": 0,
                    "first_divergence": f"missing_prerequisites:{','.join(missing_prereqs)}",
                    "missing_prerequisites": missing_prereqs,
                    "qualifies_miri_lane": False,
                    "qualifies_g1_epic_closure": False,
                    "replay_cmd": replay_base,
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 2

    if rustc_bin is None:
        raise RuntimeError("missing rustc escaped preflight")

    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(safe_scratch_base())))
    events_path = args.events_out or (work_dir / "events.jsonl")
    rows: list[dict[str, object]] = []
    miri_timed_out = False
    canary_leaked = False
    try:
        s_rows, step, sim_leaked = run_simulated_controls(
            work_dir, rustc_bin, args.fuzz_bin, run_id, tree, replay_base, canary
        )
        canary_leaked = canary_leaked or sim_leaked
        rows.extend(s_rows)

        if run_native:
            captures: dict[str, tuple[str, str, int, bool]] = {}
            smp_captures: dict[str, tuple[str, str, bool]] = {}

            # 128 MiB standard two-pass slab boots
            for arch, efi_path, case_name in (
                ("x86_64", args.x86_efi, "fos-a1jl-8yod-x86-live-two-pass-slab"),
                ("aarch64", args.arm_efi, "fos-a1jl-8yod-aarch64-live-two-pass-slab"),
            ):
                att = f"frm04-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att, timeout_sec=args.timeout
                )
                ok, reason, obs = validate_mm_trace(
                    arch,
                    att,
                    serial,
                    timed_out=(rc is None),
                    returncode=rc if rc is not None else -1,
                )
                ready_kv = obs.get("ready") if isinstance(obs.get("ready"), dict) else {}
                frames_val = _parse_unsigned_dec(ready_kv, "frames") if isinstance(ready_kv, dict) else None
                captures[arch] = (att, serial, frames_val or 0, ok)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-a1jl+fos-8yod",
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": "qemu-128M-1cpu",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {
                            "rc": 0,
                            "passes": 2,
                            "heap": 64,
                            "slab": 1,
                            "reclaimed": 64,
                            "frames_restored_equal": True,
                        },
                        "observed": dict(obs, rc=rc, reason=reason, register_class="BootFrames+KernelSlabHeap"),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # 1 GiB (-m 1024M) + 2-CPU (-smp 2) concurrent SMP allocator & >512 MiB RAM boots!
            for arch, efi_path, case_name in (
                ("x86_64", args.x86_efi, "fos-gmu0o-8-x86-1gib-2cpu-smp-mm-live"),
                ("aarch64", args.arm_efi, "fos-gmu0o-8-aarch64-1gib-2cpu-smp-mm-live"),
            ):
                att = f"frm04-smp-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir,
                    arch,
                    efi_path,
                    att,
                    timeout_sec=max(args.timeout, 90.0),
                    memory_mb=1024,
                    smp_cpus=2,
                )
                ok, reason, obs = validate_mm_trace(
                    arch,
                    att,
                    serial,
                    max_frames=MAX_FRAMES_1G,
                    min_frames=FRAMES_512M + 1,
                    require_smp_cpus=2,
                    require_high_ram=True,
                    timed_out=(rc is None),
                    returncode=rc if rc is not None else -1,
                )
                smp_captures[arch] = (att, serial, ok)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-gmu0o.8",
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": "qemu-1024M-2cpu-smp-high-ram",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {
                            "rc": 0,
                            "smp_cpus": 2,
                            "frames_gt_512m": FRAMES_512M,
                            "high_ram_ops_gt_0": True,
                            "before_eq_after": True,
                            "errors": 0,
                        },
                        "observed": dict(obs, rc=rc, reason=reason, register_class="BootFrames+IrqSpinLock+SMP"),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # Repeat boots with fresh attempt IDs confirming deterministic frame count conservation
            for arch, efi_path, case_name in (
                ("x86_64", args.x86_efi, "fos-uuj3-x86-repeat-fresh-attempt"),
                ("aarch64", args.arm_efi, "fos-uuj3-aarch64-repeat-fresh-attempt"),
            ):
                att = f"frm04-rep-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att, timeout_sec=args.timeout
                )
                ok, reason, obs = validate_mm_trace(
                    arch,
                    att,
                    serial,
                    timed_out=(rc is None),
                    returncode=rc if rc is not None else -1,
                )
                ready_kv = obs.get("ready") if isinstance(obs.get("ready"), dict) else {}
                rep_frames = _parse_unsigned_dec(ready_kv, "frames") if isinstance(ready_kv, dict) else None
                orig_frames = captures[arch][2]
                if ok and rep_frames != orig_frames:
                    ok = False
                    reason = f"RepeatFrameCountDrifted:{orig_frames}!={rep_frames}"
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-uuj3",
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": "qemu-128M-1cpu-repeat",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {"rc": 0, "frames_matches_initial": orig_frames},
                        "observed": dict(obs, rc=rc, reason=reason, repeat_frames=rep_frames),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            att_x86, serial_x86, x86_frames, ok_x86 = captures["x86_64"]
            att_arm, serial_arm, _, ok_arm = captures["aarch64"]
            att_smp_x, serial_smp_x, ok_smp_x = smp_captures["x86_64"]
            mm_smp_x = parse_prefixed_kv(serial_smp_x, "FOS_MM:smp ", "x86_64", att_smp_x) or {}
            smp_after_x = _parse_unsigned_dec(mm_smp_x, "after") or 0
            smp_high_ops_x = mm_smp_x.get("high_ops", "1")
            smp_vkwargs: dict[str, object] = {
                "max_frames": MAX_FRAMES_1G,
                "min_frames": FRAMES_512M + 1,
                "require_smp_cpus": 2,
                "require_high_ram": True,
            }
            neg_specs: list[tuple[str, str, str, str, bool, str, str, str, dict[str, object]]] = [
                (
                    "fos-a1jl-neg-frame-leak",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    ok_x86,
                    serial_x86,
                    _mutate_prefixed_token(
                        serial_x86, "FOS_BOOT:ready ", f"restored={x86_frames}", f"restored={max(0, x86_frames - 1)}"
                    ),
                    "FrameLeakDetected",
                    {},
                ),
                (
                    "fos-a1jl-neg-single-pass",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    ok_x86,
                    serial_x86,
                    _mutate_prefixed_token(serial_x86, "FOS_BOOT:ready ", "passes=2", "passes=1"),
                    "InsufficientDrainPasses",
                    {},
                ),
                (
                    "fos-8yod-neg-slab-reclaim-short",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    ok_arm,
                    serial_arm,
                    _mutate_prefixed_token(serial_arm, "FOS_BOOT:ready ", "reclaimed=64", "reclaimed=63"),
                    "SlabCapacityLost",
                    {},
                ),
                (
                    "fos-8yod-neg-slab-disabled",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    ok_arm,
                    serial_arm,
                    _mutate_prefixed_token(serial_arm, "FOS_BOOT:ready ", "slab=1", "slab=0"),
                    "SlabNotExercised",
                    {},
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-leak",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    ok_smp_x,
                    serial_smp_x,
                    _mutate_prefixed_token(
                        serial_smp_x, "FOS_MM:smp ", f"after={smp_after_x}", f"after={max(0, smp_after_x - 1)}"
                    ),
                    "SmpFrameLeakDetected",
                    smp_vkwargs,
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-no-high-ram",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    ok_smp_x,
                    serial_smp_x,
                    _mutate_prefixed_token(serial_smp_x, "FOS_MM:smp ", f"high_ops={smp_high_ops_x}", "high_ops=0"),
                    "RamAbove512MiBNotUsed",
                    smp_vkwargs,
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-single-cpu",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    ok_smp_x,
                    serial_smp_x,
                    _mutate_prefixed_token(serial_smp_x, "FOS_MM:smp ", "cpus=2", "cpus=1"),
                    "InsufficientSmpCpus",
                    smp_vkwargs,
                ),
                (
                    "fos-uuj3-neg-missing-ready-marker",
                    "fos-uuj3",
                    "x86_64",
                    att_x86,
                    ok_x86,
                    serial_x86,
                    "\n".join(
                        ln for ln in serial_x86.split("\n") if not ln.rstrip("\r").strip(" \t").startswith("FOS_BOOT:ready ")
                    ),
                    "MissingReadyMarker",
                    {},
                ),
            ]
            for case_name, unit, arch, att, base_ok, baseline, mutated, exp_reason, vkwargs in neg_specs:
                t0 = time.monotonic()
                if not base_ok:
                    matched, ok_t, reason = False, False, "BaselineBootFailed"
                elif mutated == baseline:
                    matched, ok_t, reason = False, False, "MutationNoOp"
                else:
                    ok_t, reason, _ = validate_mm_trace(arch, att, mutated, **vkwargs)
                    matched = (not ok_t) and (reason == exp_reason)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": unit,
                        "step": step,
                        "embedding": "Static",
                        "isa": arch,
                        "cpu_feature_mask": f"seeded-fault:{exp_reason}",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(mutated.encode("utf-8")),
                        "expected": {"valid": False, "reason": exp_reason},
                        "observed": {"valid": ok_t, "reason": reason},
                        "first_mismatch": None if matched else f"expected {exp_reason}, got valid={ok_t} reason={reason}",
                        "status": "passed" if matched else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            t0 = time.monotonic()
            dnr = lab06.run_qemu_boot_attempt(
                "x86_64", "frm04-missing-img", image_path=str(work_dir / "missing.img"), timeout_sec=5.0, require_image=True
            )
            dnr_ok = (
                dnr.get("verdict") == "did-not-run"
                and _is_exact_int(dnr.get("exit_code"))
                and dnr.get("exit_code") == 2
                and dnr.get("error_code") == "MissingBootImage"
            )
            rows.append(
                {
                    "run": run_id,
                    "attempt": "frm04-missing-img",
                    "case": "fos-uuj3-neg-missing-efi-did-not-run",
                    "unit": "fos-uuj3",
                    "step": step,
                    "embedding": "Static",
                    "isa": "x86_64",
                    "cpu_feature_mask": "missing-boot-image",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"missing-boot-image"),
                    "expected": {"verdict": "did-not-run", "exit_code": 2, "error_code": "MissingBootImage"},
                    "observed": {
                        "verdict": dnr.get("verdict"),
                        "exit_code": dnr.get("exit_code"),
                        "error_code": dnr.get("error_code"),
                    },
                    "first_mismatch": None if dnr_ok else f"unexpected outcome: {dnr}",
                    "status": "passed" if dnr_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

        if run_miri:
            m_rows, step, miri_timed_out, miri_leaked = run_miri_cases(
                work_dir, run_id, tree, replay_base, step, canary
            )
            canary_leaked = canary_leaked or miri_leaked
            rows.extend(m_rows)

        events_path.parent.mkdir(parents=True, exist_ok=True)
        serialized_rows: list[str] = []
        for row in rows:
            line = json.dumps(row, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(row, canary), sort_keys=True, allow_nan=False)
            serialized_rows.append(line)
        with events_path.open("w", encoding="utf-8") as fh:
            for line in serialized_rows:
                fh.write(f"{line}\n")

        if args.unit_only:
            expected_cases = UNIT_CASES
            mode_label = "unit-only-real-lab"
        elif args.lane == "miri":
            expected_cases = UNIT_CASES + MIRI_CASES
            mode_label = "miri-and-real-lab"
        elif args.lane == "full":
            expected_cases = FULL_CASES
            mode_label = "full-real-lab-dual-isa-1gib-smp-and-miri"
        else:
            expected_cases = ALL_CASES
            mode_label = "real-lab-and-dual-isa-1gib-smp"

        rec = reconcile_events(expected_cases, rows)
        miri_rows_ok = run_miri and (not miri_timed_out) and (not canary_leaked) and all(
            any(r["case"] == c and r.get("status") == "passed" for r in rows) for c in MIRI_CASES
        )
        verdict, exit_code = classify_verdict(rec, miri_timed_out=miri_timed_out)
        if canary_leaked:
            verdict, exit_code = "failed", 1
        qualifies_epic = (args.lane == "full") and (not args.unit_only) and bool(rec["ok"]) and miri_rows_ok
        first_div = next(
            (f"{r['case']}:{r['first_mismatch']}" for r in rows if r.get("first_mismatch")),
            "canary_leaked" if canary_leaked else None,
        )
        embeddings = sorted({str(r["embedding"]) for r in rows})
        summary = {
            "status": verdict,
            "exit_code": exit_code,
            "run": run_id,
            "source_tree": tree,
            "tree": tree,
            "target": "fos-frame-mm+fos-frame-sync+fos-boot",
            "embedding": "+".join(embeddings),
            "embeddings_exercised": embeddings,
            "inputs_or_seed": "exhaustive(4x2,S4,depth=12)+fos-lab(64x128x2cpu+16x128x4cpu)+qemu(128M+1024M-2cpu)",
            "expected": {"cases_total": rec["expected"], "all_passed": True},
            "observed": {
                "cases_passed": rec["passed"],
                "cases_failed": len(rec["failed"]),
                "cases_unrun": len(rec["unrun"]),
                "mode": mode_label,
            },
            "mode": mode_label,
            "cases_total": rec["expected"],
            "cases_expected": rec["expected"],
            "cases_passed": rec["passed"],
            "cases_failed": len(rec["failed"]),
            "cases_unrun": len(rec["unrun"]),
            "failed_cases": rec["failed"],
            "unrun_cases": rec["unrun"],
            "duplicates": rec["duplicates"],
            "foreign": rec["foreign"],
            "leaked_canary": canary_leaked,
            "first_divergence": first_div,
            "events_jsonl": str(events_path),
            "qualifies_miri_lane": miri_rows_ok,
            "qualifies_g1_epic_closure": qualifies_epic,
            "non_claim_boundary": (
                "real-fos-frame-mm-exhaustive-4x2+fos-lab-multicpu+dual-isa-qemu-128M-and-1024M-2cpu+live-miri;does-not-claim-bare-metal-hardware"
                if qualifies_epic
                else "real-fos-frame-mm-exhaustive-4x2+fos-lab-multicpu+dual-isa-qemu-128M-and-1024M-2cpu;miri-lane-separate"
            ),
            "replay_cmd": replay_base,
        }
        out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        if canary in out_json:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            exit_code = 1
            out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        print(out_json)
        return exit_code
    finally:
        _cleanup_work_dir(work_dir, events_path)


class TestFrm04Harness(unittest.TestCase):
    def _valid_x86_serial(self, attempt: str = "a1", frames: int = 20000, smp: bool = False) -> str:
        lines = [
            f"FOS_BOOT:loader arch=x86_64 attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok",
            f"FOS_BOOT:handoff arch=x86_64 attempt={attempt} granule=4096 transfer_wiped=1 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline=0 invtsc=0 acpi=1 entropy_sources=1 ok",
            f"FOS_BOOT:mmu arch=x86_64 attempt={attempt} granule=4096 wx=enforced guard=unmapped stack_mapped=1 handoff_mapped=1 bootinfo_ro=1 levels=4 smep=1 smap=1 bootinfo_bytes=0 ok",
            f"FOS_BOOT:trap arch=x86_64 attempt={attempt} protected=4 bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 info_write_fault=1 info_err=3 info_unchanged=1 ok",
            f"FOS_BOOT:timer arch=x86_64 attempt={attempt} irqs=1 deferred_while_masked=1 source=x2apic_oneshot tsc_monotonic=1 ok",
        ]
        if smp:
            lines.append(f"FOS_SMP:start arch=x86_64 attempt={attempt} listed=2 started=1 online=2 ok")
            lines.append(
                f"FOS_MM:smp arch=x86_64 attempt={attempt} cpus=2 expected_cpus=2 ops=64 high_total=1000 high_ops=32 "
                f"before={frames} after={frames} acquires=64 contended=4 spins=12 errors=0 ok"
            )
        lines.append(
            f"FOS_BOOT:ready arch=x86_64 attempt={attempt} granule=4096 status=brought_up passes=2 root=1 "
            f"workers=2 turns=4 resumes=2 idle=1 ticks=4 guards=2 user=1 isolated=1 table=1 calls=8 dup=1 "
            f"replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 heap=64 slab=1 reclaimed=64 "
            f"frames={frames} restored={frames} ok"
        )
        return "\n".join(lines) + "\n"

    def test_validate_mm_trace_positive_and_planted_negatives(self) -> None:
        ser = self._valid_x86_serial("a1", frames=20000)
        ok, reason, _ = validate_mm_trace("x86_64", "a1", ser)
        self.assertTrue(ok, reason)

        # Timed out or rc != 0 must NEVER return reason == "ok".
        ok_to, reason_to, _ = validate_mm_trace("x86_64", "a1", ser, timed_out=True)
        self.assertFalse(ok_to)
        self.assertEqual(reason_to, "QemuTimedOut")

        ok_rc, reason_rc, _ = validate_mm_trace("x86_64", "a1", ser, returncode=1)
        self.assertFalse(ok_rc)
        self.assertEqual(reason_rc, "QemuExit:1")

        # 1 GiB 2-CPU SMP trace positive + planted negatives.
        smp_ser = self._valid_x86_serial("a2", frames=FRAMES_512M + 500, smp=True)
        ok_smp, reason_smp, _ = validate_mm_trace(
            "x86_64", "a2", smp_ser, max_frames=MAX_FRAMES_1G, min_frames=FRAMES_512M + 1, require_smp_cpus=2, require_high_ram=True
        )
        self.assertTrue(ok_smp, reason_smp)

        # Duplicate key override (`errors=5 errors=0`) rejected.
        dup_err = smp_ser.replace("errors=0", "errors=5 errors=0")
        ok_d, reason_d, _ = validate_mm_trace(
            "x86_64", "a2", dup_err, max_frames=MAX_FRAMES_1G, min_frames=FRAMES_512M + 1, require_smp_cpus=2, require_high_ram=True
        )
        self.assertFalse(ok_d)
        self.assertIn("DuplicateKey", reason_d)

        # `FOS_SMP:start` with `missing=1` rejected.
        miss_cpu = smp_ser.replace("online=2 ok", "online=2 missing=1 ok")
        ok_m, reason_m, _ = validate_mm_trace(
            "x86_64", "a2", miss_cpu, max_frames=MAX_FRAMES_1G, min_frames=FRAMES_512M + 1, require_smp_cpus=2, require_high_ram=True
        )
        self.assertFalse(ok_m)
        self.assertEqual(reason_m, "SmpStartMissingOrMismatchedCpu")

        # Failing `FOS_MM:smp` followed by `ok` rejected.
        fail_then_ok = f"FOS_MM:smp arch=x86_64 attempt=a2 cpus=2 expected_cpus=2 missing=1 fail\n{smp_ser}"
        ok_f, reason_f, _ = validate_mm_trace(
            "x86_64", "a2", fail_then_ok, max_frames=MAX_FRAMES_1G, min_frames=FRAMES_512M + 1, require_smp_cpus=2, require_high_ram=True
        )
        self.assertFalse(ok_f)
        self.assertIn("MarkerFailed", reason_f)

    def test_fuzz_payload_validators_reject_missing_bool_and_dup_json(self) -> None:
        good_ex = {
            "status": "passed",
            "evidence_class": "Simulated",
            "subject": "fos-frame-mm::BootFrames",
            "frames": 4,
            "cpus": 2,
            "distinct_states": 126,
            "transitions_checked": 500,
            "complete_closure": True,
            "drained_states_verified": 126,
            "leaks": 0,
            "double_frees": 0,
            "shared_frames": 0,
            "quarantine_reuses": 0,
            "lock_acquires": 10,
            "first_divergence": None,
        }
        self.assertTrue(validate_exhaustive_payload(good_ex)[0])
        # Omitted leaks or bool-as-int (False == 0) MUST fail!
        bad_missing = {k: v for k, v in good_ex.items() if k != "leaks"}
        self.assertFalse(validate_exhaustive_payload(bad_missing)[0])
        bad_bool = dict(good_ex, leaks=False)
        self.assertFalse(validate_exhaustive_payload(bad_bool)[0])

        good_seed = {
            "status": "passed",
            "evidence_class": "Simulated",
            "subject": "fos-frame-mm::BootFrames",
            "seeds": 64,
            "cpus": 2,
            "total_ops": 8192,
            "high_ram_ops": 100,
            "overflow_extent_ops": 20,
            "double_frees_refused": 10,
            "shared_frames": 0,
            "quarantine_reuses": 0,
            "leaks": 0,
            "lock_acquires": 100,
            "lock_contended": 5,
            "irq_violations": 0,
            "first_divergence": None,
        }
        self.assertTrue(validate_seeded_payload(good_seed, expected_cpus=2, expected_seeds=64, min_ops=8192)[0])
        self.assertFalse(
            validate_seeded_payload(dict(good_seed, irq_violations=None), expected_cpus=2, expected_seeds=64, min_ops=8192)[0]
        )

        good_fc = {
            "status": "passed",
            "evidence_class": "Simulated",
            "subject": "fos-frame-mm::BootFrames",
            "controls": [
                {"name": "frame_returned_twice", "caught": True},
                {"name": "missing_lock", "caught": True},
                {"name": "quarantined_frame_reused", "caught": True},
                {"name": "interrupt_while_lock_held", "caught": True},
            ],
        }
        self.assertTrue(validate_fault_controls_payload(good_fc)[0])
        bad_fc = dict(good_fc, controls=[*good_fc["controls"], "junk"])
        self.assertFalse(validate_fault_controls_payload(bad_fc)[0])

        # Strict JSON rejects duplicate keys and NaN.
        with self.assertRaises(ValueError):
            strict_json_loads('{"status":"failed","status":"passed"}')
        with self.assertRaises(ValueError):
            strict_json_loads('{"leaks": NaN}')
        # Reconciler fails closed on unhashable case, leaked_canary, and contradictory divergence.
        self.assertFalse(reconcile_events(("a",), [{"case": ["a"], "status": "passed"}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "leaked_canary": True}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "leaked_canary": "no"}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "first_divergence": "bad"}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "first_mismatch": "bad"}])["ok"])

    def test_miri_output_parsers_reject_zero_passed_and_ignored(self) -> None:
        good = (
            "test fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting ... ok\n"
            "test fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe ... ok\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out;\n"
        )
        req = (
            "fos_a1jl_reserved_boot_overlap_refusal_and_single_frame_accounting",
            "fos_8yod_fallible_slab_refill_failure_exhaustion_and_no_alloc_probe",
        )
        self.assertTrue(parse_miri_positive_output(0, good, required_tests=req)[0])
        # 0 passed MUST fail!
        zero = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 27 filtered out;\n"
        self.assertFalse(parse_miri_positive_output(0, zero)[0])
        # Ignored tests MUST fail!
        ign = good.replace("0 ignored", "1 ignored")
        self.assertFalse(parse_miri_positive_output(0, ign, required_tests=req)[0])
        # Seeded UB requires explicit `error: Undefined Behavior:`.
        self.assertTrue(parse_miri_ub_output(101, "error: Undefined Behavior: dangling pointer"))
        self.assertFalse(parse_miri_ub_output(101, "note: Undefined Behavior docs"))


if __name__ == "__main__":
    raise SystemExit(main())
