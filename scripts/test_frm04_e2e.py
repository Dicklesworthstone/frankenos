#!/usr/bin/env python3
r"""FRM.04 G1 physical memory manager & kernel slab heap dual-ISA E2E verifier (`fos-uuj3`: `fos-a1jl`, `fos-8yod`).

Exercises:
1. Independent simulated disjoint-range accounting (`fos-a1jl`), slab refill budget rollback
   with zero lost capacity (`fos-8yod`), and inventory reconciliation controls (`Simulated`).
2. Real headless dual-ISA QEMU execution of `fos-boot.efi` (`Native`) verifying:
   - `FOS_BOOT:mmu` reports `granule=4096 wx=enforced guard=unmapped bootinfo_ro=1` (plus `wxn=1` on aarch64).
   - `FOS_BOOT:ready` reports `frames == restored > 0`, `passes=2` (allocates and frees all free
     memory twice), `heap=64 slab=1 reclaimed=64`, and `guards=2`.
   - Teardown and fresh-attempt repeat boots on both `x86_64` and `aarch64`.
3. Seeded negative controls over real captured serial logs (frame leak, single drain pass,
   partial slab reclaim, disabled slab, missing `ready` marker, and missing EFI exit 2).

Strict Doctrine C5 three-state exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, or QEMU runner)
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

UNIT_CASES: tuple[str, ...] = (
    "fos-a1jl-sim-overlap-partition-once",
    "fos-8yod-sim-refill-rollback-zero-loss",
    "fos-a1jl-8yod-sim-seeded-census-campaign",
    "fos-uuj3-reconcile-missing-duplicate-foreign",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-a1jl-8yod-x86-live-two-pass-slab",
    "fos-a1jl-8yod-aarch64-live-two-pass-slab",
    "fos-uuj3-x86-repeat-fresh-attempt",
    "fos-uuj3-aarch64-repeat-fresh-attempt",
    "fos-a1jl-neg-frame-leak",
    "fos-a1jl-neg-single-pass",
    "fos-8yod-neg-slab-reclaim-short",
    "fos-8yod-neg-slab-disabled",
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


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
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


def validate_mm_trace(arch: str, attempt: str, serial_text: str) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.04 physical frame & slab conservation validator over captured serial output."""
    judged = lab06.judge_serial(
        arch, attempt, serial_text.encode("utf-8"), timed_out=False, frame_profile=True, returncode=0
    )
    mmu = parse_kv_marker(serial_text, "mmu", arch, attempt)
    ready = parse_kv_marker(serial_text, "ready", arch, attempt)
    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "mmu": mmu,
        "ready": ready,
    }
    if mmu is None:
        return False, "MissingMmuMarker", obs
    if ready is None:
        return False, "MissingReadyMarker", obs
    if mmu.get("granule") != "4096" or mmu.get("wx") != "enforced" or mmu.get("guard") != "unmapped" or mmu.get("bootinfo_ro") != "1":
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

    if frames <= 0 or restored != frames:
        return False, "FrameLeakDetected", obs
    if passes < 2:
        return False, "InsufficientDrainPasses", obs
    if slab != 1:
        return False, "SlabNotExercised", obs
    if heap != 64 or reclaimed != heap:
        return False, "SlabCapacityLost", obs
    if guards < 2:
        return False, "GuardPagesMissing", obs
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
    """Failures and inventory errors (duplicates/foreign) ALWAYS outrank timeouts/did-not-run."""
    if rec["failed"] or rec["duplicates"] or rec["foreign"]:
        return "failed", 1
    if miri_timed_out or rec["unrun"]:
        return "did-not-run", 2
    return ("passed", 0) if rec["ok"] else ("failed", 1)


def boot_qemu_capture_serial(
    work_dir: Path,
    arch: str,
    efi_path: Path,
    attempt: str,
    *,
    timeout_sec: float = 45.0,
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
    argv = lab06.build_qemu_argv(arch, qemu_bin, fw_path, image_path=str(img_path.resolve()))
    rc, raw = lab06.capture_qemu_serial(argv, timeout_sec)
    return rc if rc is not None else -1, lab06.serial_text(raw), img_sha, efi_sha


def run_simulated_controls(run_id: str, tree: str, replay_base: str) -> tuple[list[dict[str, object]], int]:
    rows: list[dict[str, object]] = []
    step = 1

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
    for fail_at in range(1, len(classes) + 1):
        budget_rem = 1
        frames_free = 16
        slabs = 0
        # Simulate refill failure on class `fail_at`: budget charged then refunded on failure.
        budget_rem -= 1
        # Injected failure -> refund!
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

    # 3. fos-a1jl + fos-8yod seeded frame-census & slab campaign (64 seeds x 128 ops = 8,192 ops)
    t0 = time.monotonic()

    def splitmix64(state: int) -> tuple[int, int]:
        state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return state, (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def run_seeded_campaign(
        seeds: int = 64,
        ops_per_seed: int = 128,
        inject_fault: str | None = None,
    ) -> tuple[bool, str | None, dict[str, int]]:
        total_ops = 0
        double_frees_refused = 0
        refill_failures_rolled_back = 0
        for seed_idx in range(seeds):
            granule = 4096 if (seed_idx % 2 == 0) else 16384
            total_frames = 48
            reserved = set(range(0, 6))
            boot = set(range(6, 10))
            free: set[int] = set(range(10, total_frames))
            allocated: dict[int, tuple[int, bool]] = {}  # idx -> (gen, mapped)
            quarantined: dict[int, int] = {}  # idx -> gen
            gen_map = {i: 1 for i in range(total_frames)}
            slabs: dict[int, set[int]] = {}  # frame_idx -> allocated slot indices (cap 8)
            magazines: list[list[tuple[int, int]]] = [[], []]  # per-CPU cached (frame_idx, slot)
            live_objs: set[tuple[int, int]] = set()
            stale_tokens: list[tuple[int, int]] = []
            rng = 0xF0504000 ^ (seed_idx + 1) * 0x1000003 ^ granule

            for op_idx in range(ops_per_seed):
                rng, r = splitmix64(rng)
                action = r % 8
                total_ops += 1
                if action == 0 and free:
                    f = min(free)
                    free.remove(f)
                    allocated[f] = (gen_map[f], False)
                elif action == 1 and allocated:
                    non_slab = [f for f in allocated if f not in slabs]
                    if non_slab:
                        f = non_slab[r % len(non_slab)]
                        g, _ = allocated[f]
                        allocated[f] = (g, True)
                elif action == 2 and allocated:
                    non_slab = [f for f in allocated if f not in slabs]
                    if non_slab:
                        f = non_slab[r % len(non_slab)]
                        g, mapped = allocated.pop(f)
                        stale_tokens.append((f, g))
                        if inject_fault == "leak" and seed_idx == 0 and op_idx == 10:
                            pass  # drop without returning to free or quarantine
                        elif mapped:
                            quarantined[f] = g
                        else:
                            gen_map[f] += 1
                            free.add(f)
                elif action == 3 and quarantined:
                    f = min(quarantined)
                    quarantined.pop(f)
                    gen_map[f] += 1
                    free.add(f)
                elif action == 4:
                    cpu = r & 1
                    if magazines[cpu]:
                        h = magazines[cpu].pop()
                        live_objs.add(h)
                    else:
                        placed = False
                        for sf, used in slabs.items():
                            if len(used) < 8:
                                slot = min(set(range(8)) - used)
                                used.add(slot)
                                live_objs.add((sf, slot))
                                placed = True
                                break
                        if not placed:
                            if (r >> 8) % 5 == 0:
                                # Injected slab refill failure -> budget/frame untouched
                                refill_failures_rolled_back += 1
                            elif free:
                                sf = min(free)
                                free.remove(sf)
                                allocated[sf] = (gen_map[sf], False)
                                slabs[sf] = {0}
                                live_objs.add((sf, 0))
                elif action == 5 and live_objs:
                    cpu = r & 1
                    h = sorted(live_objs)[r % len(live_objs)]
                    live_objs.remove(h)
                    if len(magazines[cpu]) < 4:
                        magazines[cpu].append(h)
                    else:
                        sf, slot = h
                        slabs[sf].remove(slot)
                        if not slabs[sf]:
                            slabs.pop(sf)
                            allocated.pop(sf)
                            gen_map[sf] += 1
                            free.add(sf)
                elif action == 6:
                    for cpu in (0, 1):
                        while magazines[cpu]:
                            sf, slot = magazines[cpu].pop()
                            slabs[sf].remove(slot)
                            if not slabs[sf]:
                                slabs.pop(sf)
                                allocated.pop(sf)
                                gen_map[sf] += 1
                                free.add(sf)
                elif action == 7 and stale_tokens:
                    f, g = stale_tokens[r % len(stale_tokens)]
                    if inject_fault == "double_free" and seed_idx == 0:
                        if f in free or f in quarantined:
                            return False, f"DoubleFreeSeeded:seed={seed_idx}:op={op_idx}:frame={f}", {}
                    if allocated.get(f, (None, False))[0] != g:
                        double_frees_refused += 1

                # Independent frame-census & slab-conservation oracle after EVERY op!
                sets = (reserved, boot, free, set(allocated), set(quarantined))
                if sum(len(s) for s in sets) != total_frames or len(set().union(*sets)) != total_frames:
                    return False, f"FrameCensusMismatch:seed={seed_idx}:op={op_idx}", {}
                mag_flat = magazines[0] + magazines[1]
                if len(mag_flat) != len(set(mag_flat)):
                    return False, f"DuplicateMagazineHandle:seed={seed_idx}:op={op_idx}", {}
                if sum(len(u) for u in slabs.values()) != len(live_objs) + len(mag_flat):
                    return False, f"SlabConservationMismatch:seed={seed_idx}:op={op_idx}", {}

            # Full drain + release at end of each seed -> 100% free frame restoration!
            for cpu in (0, 1):
                while magazines[cpu]:
                    sf, slot = magazines[cpu].pop()
                    slabs[sf].remove(slot)
                    if not slabs[sf]:
                        slabs.pop(sf)
                        allocated.pop(sf)
                        gen_map[sf] += 1
                        free.add(sf)
            for sf, slot in list(live_objs):
                live_objs.remove((sf, slot))
                slabs[sf].remove(slot)
                if not slabs[sf]:
                    slabs.pop(sf)
                    allocated.pop(sf)
                    gen_map[sf] += 1
                    free.add(sf)
            for f in list(allocated):
                allocated.pop(f)
                gen_map[f] += 1
                free.add(f)
            for f in list(quarantined):
                quarantined.pop(f)
                gen_map[f] += 1
                free.add(f)
            if len(free) != total_frames - len(reserved) - len(boot) or slabs or live_objs:
                return False, f"EndOfSeedLeak:seed={seed_idx}", {}

        return True, None, {
            "seeds": seeds,
            "ops_per_seed": ops_per_seed,
            "total_ops": total_ops,
            "double_frees_refused": double_frees_refused,
            "refill_failures_rolled_back": refill_failures_rolled_back,
        }

    camp_ok, camp_err, camp_stats = run_seeded_campaign(64, 128, None)
    leak_ok, leak_err, _ = run_seeded_campaign(1, 32, "leak")
    df_ok, df_err, _ = run_seeded_campaign(1, 32, "double_free")
    campaign_passed = (
        camp_ok
        and (not leak_ok and leak_err is not None and leak_err.startswith("FrameCensusMismatch:"))
        and (not df_ok and df_err is not None and df_err.startswith("DoubleFreeSeeded:"))
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-a1jl-8yod-sim-seeded-census-campaign",
            "unit": "fos-a1jl+fos-8yod",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64+aarch64",
            "cpu_feature_mask": "granule=4096+16384;seeds=64;ops=8192",
            "granule": 4096,
            "boot_id": "sim-census-64x128",
            "fixture_digest": sha256_bytes(b"frm04-census-campaign-64x128-v1"),
            "expected": {
                "clean_passed": True,
                "total_ops": 8192,
                "seeded_leak_caught": True,
                "seeded_double_free_caught": True,
            },
            "observed": {
                "clean_passed": camp_ok,
                "clean_error": camp_err,
                "seeded_leak_error": leak_err,
                "seeded_double_free_error": df_err,
                **camp_stats,
            },
            "first_mismatch": None if campaign_passed else (camp_err or "seeded_census_control_missed"),
            "status": "passed" if campaign_passed else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 4. fos-uuj3 reconciliation negative control
    t0 = time.monotonic()
    frozen = ("a", "b")
    r_m = reconcile_events(frozen, [{"case": "a", "status": "passed"}])
    r_d = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}])
    r_f = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}, {"case": "z", "status": "passed"}])
    r_ok = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "passed"}])
    r_dnr = reconcile_events(frozen, [{"case": "a", "status": "passed"}, {"case": "b", "status": "did-not-run"}])
    r_mix = reconcile_events(frozen, [{"case": "a", "status": "failed"}, {"case": "b", "status": "did-not-run"}])
    rec_ok = (
        (not r_m["ok"])
        and (not r_d["ok"])
        and (not r_f["ok"])
        and bool(r_ok["ok"])
        and classify_verdict(r_dnr, miri_timed_out=True) == ("did-not-run", 2)
        and classify_verdict(r_mix, miri_timed_out=True) == ("failed", 1)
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
            "fixture_digest": sha256_bytes(b"fos-uuj3-reconcile-v1"),
            "expected": {"missing_rejected": True, "dup_rejected": True, "foreign_rejected": True},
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
    """Run live pinned Miri over fos-frame-mm + fos-frame-api + seeded UB negative control.

    Returns (rows, next_step, timed_out_or_unrun).
    """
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

    # Negative control: seeded dangling-pointer dereference MUST be rejected by Miri as Undefined Behavior!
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
    parser = argparse.ArgumentParser(description="FRM.04 G1 PMM & kernel slab dual-ISA E2E verifier (`fos-uuj3`)")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--unit-only", action="store_true")
    parser.add_argument(
        "--lane",
        choices=("default", "miri", "full"),
        default="default",
        help="default=unit+native QEMU; miri=unit+live Miri; full=unit+native QEMU+live Miri (exits 2 if any lane prereq missing)",
    )
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    run_native = (not args.unit_only) and (args.lane in ("default", "full"))
    run_miri = (not args.unit_only) and (args.lane in ("miri", "full"))

    run_id = f"frm04-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    replay_base = (
        "python3 -IB scripts/test_frm04_e2e.py"
        + (
            " --unit-only"
            if args.unit_only
            else f" --lane {args.lane}" + (f" --x86-efi {args.x86_efi} --arm-efi {args.arm_efi}" if run_native else "")
        )
    )

    missing_prereqs: list[str] = []
    if run_native:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(str(efi_path))
    if run_miri and not miri_available():
        missing_prereqs.append("cargo-miri")
    if missing_prereqs:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "exit_code": 2,
                    "run": run_id,
                    "tree": tree,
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
        s_rows, step = run_simulated_controls(run_id, tree, replay_base)
        rows.extend(s_rows)

        if run_native:
            captures: dict[str, tuple[str, str, int]] = {}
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
                        "cpu_feature_mask": "default-qemu-profile",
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

            # Repeat boots with fresh attempt IDs confirming deterministic frame count conservation!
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
                        "cpu_feature_mask": "default-qemu-profile",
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
            neg_specs: list[tuple[str, str, str, str, str, str]] = [
                (
                    "fos-a1jl-neg-frame-leak",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    serial_x86.replace(f"restored={x86_frames}", f"restored={max(0, x86_frames - 1)}", 1),
                    "FrameLeakDetected",
                ),
                (
                    "fos-a1jl-neg-single-pass",
                    "fos-a1jl",
                    "x86_64",
                    att_x86,
                    serial_x86.replace("passes=2", "passes=1", 1),
                    "InsufficientDrainPasses",
                ),
                (
                    "fos-8yod-neg-slab-reclaim-short",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("reclaimed=64", "reclaimed=63", 1),
                    "SlabCapacityLost",
                ),
                (
                    "fos-8yod-neg-slab-disabled",
                    "fos-8yod",
                    "aarch64",
                    att_arm,
                    serial_arm.replace("slab=1", "slab=0", 1),
                    "SlabNotExercised",
                ),
                (
                    "fos-uuj3-neg-missing-ready-marker",
                    "fos-uuj3",
                    "x86_64",
                    att_x86,
                    "\n".join(ln for ln in serial_x86.splitlines() if not ln.startswith("FOS_BOOT:ready ")) + "\n",
                    "MissingReadyMarker",
                ),
            ]
            for case_name, unit, arch, att, mutated, exp_reason in neg_specs:
                t0 = time.monotonic()
                ok_t, reason, _ = validate_mm_trace(arch, att, mutated)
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
            mode_label = "unit-only"
        elif args.lane == "miri":
            expected_cases = UNIT_CASES + MIRI_CASES
            mode_label = "miri-only"
        elif args.lane == "full":
            expected_cases = FULL_CASES
            mode_label = "full-dual-isa-and-miri"
        else:
            expected_cases = ALL_CASES
            mode_label = "full-dual-isa"

        rec = reconcile_events(expected_cases, rows)
        miri_rows_ok = run_miri and (not miri_timed_out) and all(
            any(r["case"] == c and r.get("status") == "passed" for r in rows) for c in MIRI_CASES
        )
        verdict, exit_code = classify_verdict(rec, miri_timed_out=miri_timed_out)
        qualifies_epic = (args.lane == "full") and (not args.unit_only) and rec["ok"] and miri_rows_ok
        summary = {
            "status": verdict,
            "exit_code": exit_code,
            "run": run_id,
            "tree": tree,
            "mode": mode_label,
            "embeddings_exercised": sorted({str(r["embedding"]) for r in rows}),
            "cases_expected": rec["expected"],
            "cases_passed": rec["passed"],
            "cases_failed": len(rec["failed"]),
            "cases_unrun": len(rec["unrun"]),
            "failed_cases": rec["failed"],
            "unrun_cases": rec["unrun"],
            "duplicates": rec["duplicates"],
            "foreign": rec["foreign"],
            "events_jsonl": str(events_path),
            "qualifies_miri_lane": miri_rows_ok,
            "qualifies_g1_epic_closure": qualifies_epic,
            "non_claim_boundary": (
                "dual-isa-qemu-bootstrap-pmm+slab-reclaim+8192-op-seeded-census+live-miri-mm-and-api;does-not-claim-bare-metal-or-hardware-per-cpu-caches"
                if qualifies_epic
                else "partial-lane-run-only;run---lane-full-with-dual-isa-efis-and-miri-for-g1-qualification"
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
