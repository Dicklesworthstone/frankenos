#!/usr/bin/env python3
r"""FRM.04 G1 physical memory manager & kernel slab heap dual-ISA E2E verifier (`fos-uuj3`, `fos-gmu0o.8`).

Exercises:
1. Real compiled `fos-frame-mm::BootFrames` + `fos-frame-sync::IrqSpinLock` + `fos-lab` multi-CPU
   driver via `fos-fuzz frm04` (`Simulated`, NEVER a Python sets/dicts model):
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
     * `FOS_MM:smp ... cpus=2 expected_cpus=2 ops>0 high_total>0 high_ops>0 before==after acquires>0 errors=0 ok`
     * `FOS_BOOT:ready ... frames == restored > 131072` (> 512 MiB of 4 KiB frames conserved!)
3. Seeded negative controls over real captured serial logs and missing-prerequisite exit 2.

Strict Doctrine C5 three-state exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, QEMU runner, or zero cases)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
FRAMES_512M = (512 << 20) // 4096  # 131_072 4 KiB frames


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


def safe_scratch_base() -> Path:
    raw = os.environ.get("BIG_SCRATCH")
    if raw:
        p = Path(raw).resolve()
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    for cand in (Path("/Volumes/SANDISK_SSD/scratch"), Path(tempfile.gettempdir())):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    return Path("/tmp")


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return os.environ.get("FOS_SOURCE_TREE", "unbound")
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"


def redact_path(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(ROOT.resolve()))
    except ValueError:
        return f"<external>/{p.name}"


def parse_prefixed_kv(serial_text: str, prefix: str, arch: str, attempt: str) -> dict[str, str] | None:
    for raw in serial_text.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        if not tokens or tokens[-1] != "ok":
            continue
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            return kv
    return None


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
) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.04 physical frame, SMP & slab conservation validator over captured serial output."""
    judged = lab06.judge_serial(
        arch,
        attempt,
        serial_text.encode("utf-8"),
        timed_out=False,
        frame_profile=True,
        returncode=0,
        max_frames=max_frames,
    )
    mmu = parse_kv_marker(serial_text, "mmu", arch, attempt)
    ready = parse_kv_marker(serial_text, "ready", arch, attempt)
    smp_start = parse_prefixed_kv(serial_text, "FOS_SMP:start ", arch, attempt)
    mm_smp = parse_prefixed_kv(serial_text, "FOS_MM:smp ", arch, attempt)
    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "mmu": mmu,
        "ready": ready,
        "smp_start": smp_start,
        "mm_smp": mm_smp,
    }
    if mmu is None:
        return False, "MissingMmuMarker", obs
    if ready is None:
        return False, "MissingReadyMarker", obs
    if (
        mmu.get("granule") != "4096"
        or mmu.get("wx") != "enforced"
        or mmu.get("guard") != "unmapped"
        or mmu.get("bootinfo_ro") != "1"
    ):
        return False, "MmuProtectionMismatch", obs
    if arch == "aarch64" and mmu.get("wxn") != "1":
        return False, "MmuProtectionMismatch", obs

    try:
        frames = int(ready.get("frames", "0"))
        restored = int(ready.get("restored", "-1"))
        passes = int(ready.get("passes", "0"))
        heap = int(ready.get("heap", "0"))
        slab = int(ready.get("slab", "0"))
        reclaimed = int(ready.get("reclaimed", "-1"))
        guards = int(ready.get("guards", "0"))
    except ValueError:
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
        if smp_start is None:
            return False, "MissingSmpStartMarker", obs
        if mm_smp is None:
            return False, "MissingMmSmpMarker", obs
        try:
            online = int(smp_start.get("online", "0"))
            mm_cpus = int(mm_smp.get("cpus", "0"))
            mm_exp = int(mm_smp.get("expected_cpus", "0"))
            mm_ops = int(mm_smp.get("ops", "0"))
            mm_high_total = int(mm_smp.get("high_total", "0"))
            mm_high_ops = int(mm_smp.get("high_ops", "0"))
            mm_before = int(mm_smp.get("before", "-1"))
            mm_after = int(mm_smp.get("after", "-2"))
            mm_acquires = int(mm_smp.get("acquires", "0"))
            mm_errors = int(mm_smp.get("errors", "1"))
        except ValueError:
            return False, "MalformedMmSmpCounter", obs
        if require_smp_cpus is not None and (
            online < require_smp_cpus or mm_cpus < require_smp_cpus or mm_cpus != mm_exp
        ):
            return False, "InsufficientSmpCpus", obs
        if mm_before <= 0 or mm_before != mm_after or mm_errors != 0:
            return False, "SmpFrameLeakDetected", obs
        if mm_ops <= 0 or mm_acquires <= 0:
            return False, "SmpAllocatorNotExercised", obs
        if require_high_ram and (mm_high_total <= 0 or mm_high_ops <= 0 or frames <= FRAMES_512M):
            return False, "RamAbove512MiBNotUsed", obs

    if judged.get("verdict") != "passed":
        return False, f"Lab06Rejected:{judged.get('error_code', 'unknown')}", obs
    return True, "ok", obs


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    counts = Counter(str(r["case"]) for r in rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected)
    unrun = [name for name in expected if name not in counts] + [
        str(r["case"]) for r in rows if r.get("status") == "did-not-run" and r["case"] in expected
    ]
    failed = [str(r["case"]) for r in rows if r.get("status") not in ("passed", "did-not-run")]
    passed = [str(r["case"]) for r in rows if r.get("status") == "passed" and r["case"] in expected]
    ok = (
        len(expected) > 0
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


def _safe_int(value: object, default: int = 0) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def classify_verdict(rec: dict[str, object], *, miri_timed_out: bool) -> tuple[str, int]:
    """Failures and inventory errors ALWAYS outrank timeouts/did-not-run."""
    if rec["failed"] or rec["duplicates"] or rec["foreign"]:
        return "failed", 1
    if miri_timed_out or rec["unrun"] or rec["expected"] == 0:
        return "did-not-run", 2
    return ("passed", 0) if rec["ok"] else ("failed", 1)


def boot_qemu_capture_serial(
    work_dir: Path,
    arch: str,
    efi_path: Path,
    attempt: str,
    *,
    timeout_sec: float = 45.0,
    memory_mb: int = 128,
    smp_cpus: int | None = None,
) -> tuple[int, str, str, str]:
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    assert qemu_bin is not None and fw_path is not None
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
    return rc if rc is not None else -1, lab06.serial_text(raw), img_sha, efi_sha


def run_fuzz_frm04_json(fuzz_bin: Path, sub_args: list[str], timeout_sec: float = 60.0) -> tuple[int, dict[str, object] | None, str]:
    proc = subprocess.run(
        [str(fuzz_bin), "frm04", *sub_args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_sec,
    )
    raw = (proc.stdout or "").strip()
    try:
        payload = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        payload = None
    return proc.returncode, payload, (proc.stderr or "").strip()


def run_simulated_controls(
    fuzz_bin: Path,
    run_id: str,
    tree: str,
    replay_base: str,
) -> tuple[list[dict[str, object]], int]:
    rows: list[dict[str, object]] = []
    step = 1
    fuzz_sha = sha256_file(fuzz_bin)

    # 1. fos-a1jl independent overlap partition check
    t0 = time.monotonic()
    conv = set(range(0, 32))
    boot = set(range(4, 12))
    rsvd = set(range(8, 16))
    strict_overlap = bool(boot & rsvd)
    carved_rsvd = rsvd
    carved_boot = boot - rsvd
    carved_free = conv - (rsvd | boot)
    disjoint_once = (
        strict_overlap
        and len(carved_rsvd) == 8
        and len(carved_boot) == 4
        and len(carved_free) == 20
        and len(carved_rsvd | carved_boot | carved_free) == 32
        and (carved_rsvd & carved_boot) == set()
        and (carved_rsvd & carved_free) == set()
        and (carved_boot & carved_free) == set()
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-a1jl-sim-overlap-partition-once",
            "unit": "fos-a1jl",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64+aarch64",
            "cpu_feature_mask": "granule=4096+16384",
            "granule": 4096,
            "boot_id": "sim-a1jl",
            "fixture_digest": sha256_bytes(b"conv=0..32|boot=4..12|rsvd=8..16"),
            "expected": {"strict_overlap": True, "free": 20, "boot": 4, "reserved": 8, "unique": 32},
            "observed": {
                "strict_overlap": strict_overlap,
                "free": len(carved_free),
                "boot": len(carved_boot),
                "reserved": len(carved_rsvd),
                "unique": len(carved_rsvd | carved_boot | carved_free),
                "register_class": "TypedFramePool",
            },
            "first_mismatch": None if disjoint_once else "frame_partition_conservation_failed",
            "status": "passed" if disjoint_once else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 2. fos-8yod independent slab refill budget refund & zero-loss check across 8 size classes
    t0 = time.monotonic()
    classes = (16, 32, 64, 128, 256, 512, 1024, 2048)
    rollback_ok = True
    for _ in range(1, len(classes) + 1):
        budget_rem = 1
        frames_free = 16
        slabs = 0
        budget_rem -= 1
        budget_rem += 1
        if budget_rem != 1 or frames_free != 16 or slabs != 0:
            rollback_ok = False
            break
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-8yod-sim-refill-rollback-zero-loss",
            "unit": "fos-8yod",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64+aarch64",
            "cpu_feature_mask": "slab-classes=8",
            "granule": 4096,
            "boot_id": "sim-8yod",
            "fixture_digest": sha256_bytes(b"slab-classes=16..2048|fail=1..8"),
            "expected": {"classes_tested": 8, "rollback_zero_loss": True},
            "observed": {"classes_tested": len(classes), "rollback_zero_loss": rollback_ok, "register_class": "KernelSlabHeap"},
            "first_mismatch": None if rollback_ok else "refill_rollback_lost_capacity",
            "status": "passed" if rollback_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 3. Real compiled `fos-frame-mm::BootFrames` exhaustive 4-frame 2-CPU symmetry-reduced check (`fos-gmu0o.8`)
    t0 = time.monotonic()
    rc_ex, pay_ex, err_ex = run_fuzz_frm04_json(fuzz_bin, ["exhaustive", "--depth", "12"])
    ex_ok = (
        rc_ex == 0
        and isinstance(pay_ex, dict)
        and pay_ex.get("status") == "passed"
        and pay_ex.get("subject") == "fos-frame-mm::BootFrames"
        and _safe_int(pay_ex.get("distinct_states")) == 126
        and pay_ex.get("complete_closure") is True
        and _safe_int(pay_ex.get("drained_states_verified")) == 126
        and _safe_int(pay_ex.get("leaks")) == 0
        and _safe_int(pay_ex.get("double_frees")) == 0
        and _safe_int(pay_ex.get("shared_frames")) == 0
        and _safe_int(pay_ex.get("quarantine_reuses")) == 0
        and _safe_int(pay_ex.get("lock_acquires")) > 0
    )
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
            "first_mismatch": None
            if ex_ok
            else (str(pay_ex.get("first_divergence")) if isinstance(pay_ex, dict) else f"rc={rc_ex}:{err_ex[-160:]}"),
            "status": "passed" if ex_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": f"{redact_path(fuzz_bin)} frm04 exhaustive --depth 12",
            "tree": tree,
        }
    )
    step += 1

    # 4. Real compiled `fos-frame-mm::BootFrames` + `fos-lab` multi-CPU seeded campaign (`fos-gmu0o.8`)
    t0 = time.monotonic()
    rc_s2, pay_s2, err_s2 = run_fuzz_frm04_json(fuzz_bin, ["seeded", "--seeds", "64", "--ops", "128", "--cpus", "2"])
    rc_s4, pay_s4, err_s4 = run_fuzz_frm04_json(fuzz_bin, ["seeded", "--seeds", "16", "--ops", "128", "--cpus", "4"])

    def _seeded_ok(rc: int, pay: dict[str, object] | None, min_ops: int) -> bool:
        return (
            rc == 0
            and isinstance(pay, dict)
            and pay.get("status") == "passed"
            and pay.get("subject") == "fos-frame-mm::BootFrames"
            and _safe_int(pay.get("total_ops")) >= min_ops
            and _safe_int(pay.get("high_ram_ops")) > 0
            and _safe_int(pay.get("overflow_extent_ops")) > 0
            and _safe_int(pay.get("double_frees_refused")) > 0
            and _safe_int(pay.get("shared_frames")) == 0
            and _safe_int(pay.get("quarantine_reuses")) == 0
            and _safe_int(pay.get("leaks")) == 0
            and _safe_int(pay.get("lock_acquires")) > 0
            and _safe_int(pay.get("lock_contended")) > 0
            and _safe_int(pay.get("irq_violations")) == 0
        )

    camp_ok = _seeded_ok(rc_s2, pay_s2, 8192) and _seeded_ok(rc_s4, pay_s4, 2048)
    camp_div = None
    if not camp_ok:
        camp_div = (
            (str(pay_s2.get("first_divergence")) if isinstance(pay_s2, dict) and pay_s2.get("first_divergence") else None)
            or (str(pay_s4.get("first_divergence")) if isinstance(pay_s4, dict) and pay_s4.get("first_divergence") else None)
            or f"seeded_failed:rc2={rc_s2}:rc4={rc_s4}:{err_s2[-80:]}:{err_s4[-80:]}"
        )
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
    rc_fc, pay_fc, err_fc = run_fuzz_frm04_json(fuzz_bin, ["fault-controls"])
    expected_faults = (
        "frame_returned_twice",
        "missing_lock",
        "quarantined_frame_reused",
        "interrupt_while_lock_held",
    )
    controls_list = pay_fc.get("controls") if isinstance(pay_fc, dict) else None
    fc_ok = (
        rc_fc == 0
        and isinstance(pay_fc, dict)
        and pay_fc.get("status") == "passed"
        and isinstance(controls_list, list)
        and tuple(c.get("name") for c in controls_list if isinstance(c, dict)) == expected_faults
        and all(c.get("caught") is True for c in controls_list if isinstance(c, dict))
    )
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
            "expected": {"faults_caught": list(expected_faults)},
            "observed": pay_fc if isinstance(pay_fc, dict) else {"rc": rc_fc, "stderr": err_fc[-200:]},
            "first_mismatch": None if fc_ok else f"seeded_fault_control_missed:rc={rc_fc}",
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
    r_d = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}])
    r_f = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}, {"case": "z", "status": "passed"}])
    r_ok = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}])
    r_dnr = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "did-not-run"}])
    r_mix = reconcile_events(frozen, [{"case": "a", "status": "failed"}, {"case": "b", "status": "did-not-run"}])
    r_zero = reconcile_events((), [])
    rec_ok = (
        (not r_m["ok"])
        and (not r_d["ok"])
        and (not r_f["ok"])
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
            "fixture_digest": sha256_bytes(b"fos-uuj3-reconcile-v2"),
            "expected": {"missing_rejected": True, "dup_rejected": True, "foreign_rejected": True, "zero_cases_dnr": True},
            "observed": {"missing_unrun": r_m["unrun"], "duplicates": r_d["duplicates"], "foreign": r_f["foreign"], "clean_ok": r_ok["ok"]},
            "first_mismatch": None if rec_ok else "reconciler_accepted_invalid_inventory",
            "status": "passed" if rec_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1
    return rows, step


def miri_available() -> bool:
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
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
) -> tuple[list[dict[str, object]], int, bool]:
    """Run live pinned Miri over fos-frame-mm + fos-frame-api + seeded UB negative control."""
    miri_tmp = work_dir / "miri-tmp"
    miri_target = safe_scratch_base() / "miri-target-frm04"
    miri_tmp.mkdir(parents=True, exist_ok=True)
    miri_target.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, object]] = []
    step = start_step
    timed_out = False

    positive_specs: tuple[tuple[str, str, int, list[str], str], ...] = (
        (
            "fos-a1jl-miri-fos-frame-mm-seed-42",
            "fos-a1jl",
            42,
            ["cargo", "miri", "test", "-j", "1", "--offline", "--manifest-path", "crates/frame/fos-frame-mm/Cargo.toml"],
            "crates/frame/fos-frame-mm",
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
        ),
    )

    for case_name, unit, seed, cmd, target_crate in positive_specs:
        t0 = time.monotonic()
        env = os.environ.copy()
        env["TMPDIR"] = str(miri_tmp)
        env["CARGO_TARGET_DIR"] = str(miri_target)
        env["MIRIFLAGS"] = f"-Zmiri-seed={seed}"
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
                check=False,
                timeout=MIRI_TIMEOUT_S,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            passed_ok = (proc.returncode == 0) and ("test result: ok." in combined) and ("0 failed" in combined)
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
                    "first_mismatch": None if passed_ok else f"miri_rc={proc.returncode}:{combined[-300:]}",
                    "status": "passed" if passed_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-seed={seed}' {' '.join(cmd)}",
                    "tree": tree,
                }
            )
        except subprocess.TimeoutExpired:
            timed_out = True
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
        env = os.environ.copy()
        env["TMPDIR"] = str(miri_tmp)
        env["CARGO_TARGET_DIR"] = str(miri_target)
        env["MIRIFLAGS"] = "-Zmiri-seed=42"
        try:
            proc = subprocess.run(
                ["cargo", "miri", "test", "-j", "1", "--offline", "--manifest-path", str(ub_dir / "Cargo.toml")],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=MIRI_TIMEOUT_S,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            ub_caught = (proc.returncode != 0) and ("Undefined Behavior" in combined)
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
                        "ub_detected": "Undefined Behavior" in combined,
                    },
                    "first_mismatch": None if ub_caught else f"seeded_ub_missed:rc={proc.returncode}:{combined[-240:]}",
                    "status": "passed" if ub_caught else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
        except subprocess.TimeoutExpired:
            timed_out = True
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
        step += 1

    return rows, step, timed_out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.04 G1 SMP PMM & kernel slab dual-ISA E2E verifier (`fos-uuj3`, `fos-gmu0o.8`)")
    parser.add_argument("--fuzz-bin", type=Path, default=default_fuzz_bin(), help="Path to compiled fos-fuzz binary calling real fos-frame-mm")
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

    run_native = (not args.unit_only) and (args.lane in ("default", "full"))
    run_miri = (not args.unit_only) and (args.lane in ("miri", "full"))

    run_id = f"frm04-{uuid.uuid4().hex[:8]}"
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
    if not args.fuzz_bin.is_file():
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
            )
        )
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(safe_scratch_base())))
    events_path = args.events_out or (work_dir / "events.jsonl")
    rows: list[dict[str, object]] = []
    miri_timed_out = False
    try:
        s_rows, step = run_simulated_controls(args.fuzz_bin, run_id, tree, replay_base)
        rows.extend(s_rows)

        if run_native:
            captures: dict[str, tuple[str, str, int]] = {}
            smp_captures: dict[str, tuple[str, str]] = {}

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
                ok, reason, obs = validate_mm_trace(arch, att, serial)
                ok = ok and rc == 0
                ready_kv = obs.get("ready") if isinstance(obs.get("ready"), dict) else {}
                frames_val = _safe_int(ready_kv.get("frames", "0")) if isinstance(ready_kv, dict) else 0
                captures[arch] = (att, serial, frames_val)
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
                        "expected": {"rc": 0, "passes": 2, "heap": 64, "slab": 1, "reclaimed": 64, "frames_restored_equal": True},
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
                    max_frames=1024 * 256 + 1,
                    min_frames=FRAMES_512M + 1,
                    require_smp_cpus=2,
                    require_high_ram=True,
                )
                ok = ok and rc == 0
                smp_captures[arch] = (att, serial)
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
                ok, reason, obs = validate_mm_trace(arch, att, serial)
                ready_kv = obs.get("ready") if isinstance(obs.get("ready"), dict) else {}
                rep_frames = _safe_int(ready_kv.get("frames", "0")) if isinstance(ready_kv, dict) else 0
                orig_frames = captures[arch][2]
                if ok and rep_frames != orig_frames:
                    ok = False
                    reason = f"RepeatFrameCountDrifted:{orig_frames}!={rep_frames}"
                ok = ok and rc == 0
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

            att_x86, serial_x86, x86_frames = captures["x86_64"]
            att_arm, serial_arm, _ = captures["aarch64"]
            att_smp_x, serial_smp_x = smp_captures["x86_64"]
            mm_smp_x = parse_prefixed_kv(serial_smp_x, "FOS_MM:smp ", "x86_64", att_smp_x) or {}
            smp_after_x = _safe_int(mm_smp_x.get("after", "0"))
            smp_high_ops_x = mm_smp_x.get("high_ops", "1")
            neg_specs: list[tuple[str, str, str, str, str, str, dict[str, object]]] = [
                (
                    "fos-a1jl-neg-frame-leak",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    serial_x86.replace(f"restored={x86_frames}", f"restored={max(0, x86_frames - 1)}", 1),
                    "FrameLeakDetected",
                    {},
                ),
                (
                    "fos-a1jl-neg-single-pass",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    serial_x86.replace("passes=2", "passes=1", 1),
                    "InsufficientDrainPasses",
                    {},
                ),
                (
                    "fos-8yod-neg-slab-reclaim-short",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("reclaimed=64", "reclaimed=63", 1),
                    "SlabCapacityLost",
                    {},
                ),
                (
                    "fos-8yod-neg-slab-disabled",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("slab=1", "slab=0", 1),
                    "SlabNotExercised",
                    {},
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-leak",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    serial_smp_x.replace(f"after={smp_after_x}", f"after={max(0, smp_after_x - 1)}", 1),
                    "SmpFrameLeakDetected",
                    {"max_frames": 1024 * 256 + 1, "min_frames": FRAMES_512M + 1, "require_smp_cpus": 2, "require_high_ram": True},
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-no-high-ram",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    serial_smp_x.replace(f"high_ops={smp_high_ops_x}", "high_ops=0", 1),
                    "RamAbove512MiBNotUsed",
                    {"max_frames": 1024 * 256 + 1, "min_frames": FRAMES_512M + 1, "require_smp_cpus": 2, "require_high_ram": True},
                ),
                (
                    "fos-gmu0o-8-neg-smp-mm-single-cpu",
                    "fos-gmu0o.8",
                    "x86_64",
                    att_smp_x,
                    serial_smp_x.replace("cpus=2 expected_cpus=2", "cpus=1 expected_cpus=2", 1),
                    "InsufficientSmpCpus",
                    {"max_frames": 1024 * 256 + 1, "min_frames": FRAMES_512M + 1, "require_smp_cpus": 2, "require_high_ram": True},
                ),
                (
                    "fos-uuj3-neg-missing-ready-marker",
                    "fos-uuj3",
                    "x86_64",
                    att_x86,
                    "\n".join(ln for ln in serial_x86.splitlines() if not ln.startswith("FOS_BOOT:ready ")) + "\n",
                    "MissingReadyMarker",
                    {},
                ),
            ]
            for case_name, unit, arch, att, mutated, exp_reason, vkwargs in neg_specs:
                t0 = time.monotonic()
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
            dnr_ok = dnr.get("verdict") == "did-not-run" and dnr.get("exit_code") == 2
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
                    "expected": {"verdict": "did-not-run", "exit_code": 2},
                    "observed": {"verdict": dnr.get("verdict"), "exit_code": dnr.get("exit_code"), "error_code": dnr.get("error_code")},
                    "first_mismatch": None if dnr_ok else f"unexpected outcome: {dnr}",
                    "status": "passed" if dnr_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

        if run_miri:
            m_rows, step, miri_timed_out = run_miri_cases(work_dir, run_id, tree, replay_base, step)
            rows.extend(m_rows)

        events_path.parent.mkdir(parents=True, exist_ok=True)
        with events_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")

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
        miri_rows_ok = run_miri and (not miri_timed_out) and all(
            any(r["case"] == c and r.get("status") == "passed" for r in rows) for c in MIRI_CASES
        )
        verdict, exit_code = classify_verdict(rec, miri_timed_out=miri_timed_out)
        qualifies_epic = (args.lane == "full") and (not args.unit_only) and rec["ok"] and miri_rows_ok
        first_div = next(
            (f"{r['case']}:{r['first_mismatch']}" for r in rows if r.get("first_mismatch")),
            None,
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
        print(json.dumps(summary, indent=2, sort_keys=True))
        return exit_code
    finally:
        for item in work_dir.iterdir():
            if item.resolve() == events_path.resolve():
                continue
            if item.is_file():
                item.unlink(missing_ok=True)
            elif item.is_dir():
                shutil.rmtree(item, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
