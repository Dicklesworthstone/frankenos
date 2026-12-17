#!/usr/bin/env python3
"""REL.01 G1 + G2 integrated E2E harness (`fos-h47gg` / `fos-y6wn`, `fos-d7m2e` / `fos-lax0`).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-image` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_rel01_e2e.py --bin <path-to-fos-image>

Clean setup & teardown:
  Creates disposable temporary directories per attempt under system temp, writes
  disposable 512 KiB GPT loop disk images for x86_64 and aarch64, exercises CLI
  `build`, `verify`, negative controls (swapped architecture payloads, overlapping
  GPT extents, tampered sidecar offset without resigning, layout identity mismatch,
  and Cold Update Journal trial recovery), and cleans up every temporary file.

Evidence honesty (Doctrine C5):
  Reports `Embedding: Hosted` (`qualifies_qemu_boot: false`). Live QEMU execution
  of generated images remains gated on `FRM.01`/`FRM.02`/`FRM.03`.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from check_frm01 import staging_inputs

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-p3h-generate-both-arches-and-reject-swapped-payloads", "fos-p3h"),
    ("fos-4877-overlapping-slot-extents-refused-before-mount", "fos-4877"),
    ("fos-01nn-deterministic-signed-sidecar-and-offset-tamper-refused", "fos-01nn"),
    ("fos-m521-layout-identity-mismatch-and-journal-trial-recovery", "fos-m521"),
    ("fos-y6wn-cli-disposable-loop-image-build-verify-and-swap-refusal", "fos-y6wn"),
    ("fos-lax0-cli-deterministic-rebuild-and-layout-mismatch-refusal", "fos-lax0"),
)


def run_bin(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_REL01_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), *args],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def cold_partition_start(image: bytes) -> int:
    """Locate the initial sector independently using the primary GPT."""
    entry = 2 * 512
    for offset in range(entry, entry + 128 * 128, 128):
        name = image[offset + 56:offset + 128].decode("utf-16-le").rstrip("\0")
        if name == "COLD-JOURNAL":
            first = int.from_bytes(image[offset + 32:offset + 40], "little")
            last = int.from_bytes(image[offset + 40:offset + 48], "little")
            if first + 16 <= last and (last + 1) * 512 <= len(image):
                return first * 512
    raise ValueError("missing or undersized COLD-JOURNAL in built image")


def run_cli_disposable_suite(
    bin_path: Path, case_id: str, canary: str
) -> tuple[bool, dict[str, Any], str, int, bool]:
    tmp = Path(tempfile.mkdtemp(prefix="fos-rel01-"))
    total_ms = 0
    leaked = False
    try:
        lock_file = ROOT / "constellation.lock"
        lock_args = ["--lock", str(lock_file)]
        x86_img = tmp / "guest-x86_64.img"
        arm_img = tmp / "guest-aarch64.img"

        if case_id == "fos-y6wn-cli-disposable-loop-image-build-verify-and-swap-refusal":
            rc1, out1, err1, ms1, lk1 = run_bin(
                bin_path, ["build", "--arch", "x86_64", "--out", str(x86_img), *lock_args], canary
            )
            rc2, out2, err2, ms2, lk2 = run_bin(
                bin_path, ["build", "--arch", "aarch64", "--out", str(arm_img), *lock_args], canary
            )
            total_ms += ms1 + ms2
            leaked = leaked or lk1 or lk2
            if rc1 != 0 or rc2 != 0:
                return False, {}, f"build failed rc1={rc1} err1={err1} rc2={rc2} err2={err2}", total_ms, leaked
            b_x86 = json.loads(out1)
            b_arm = json.loads(out2)

            # Verify both generated disposable images on disk.
            rc3, out3, err3, ms3, lk3 = run_bin(
                bin_path,
                ["verify", "--image", str(x86_img), "--arch", "x86_64", "--expected-layout", b_x86["layout_identity"]],
                canary,
            )
            rc4, out4, err4, ms4, lk4 = run_bin(
                bin_path,
                ["verify", "--image", str(arm_img), "--arch", "aarch64", "--expected-layout", b_arm["layout_identity"]],
                canary,
            )
            # Negative control: swap x86_64 image into aarch64 verifier and vice versa!
            rc5, out5, _, ms5, lk5 = run_bin(
                bin_path, ["verify", "--image", str(x86_img), "--arch", "aarch64"], canary
            )
            rc6, out6, _, ms6, lk6 = run_bin(
                bin_path, ["verify", "--image", str(arm_img), "--arch", "x86_64"], canary
            )
            total_ms += ms3 + ms4 + ms5 + ms6
            leaked = leaked or lk3 or lk4 or lk5 or lk6
            if rc3 != 0 or rc4 != 0:
                return False, {}, f"verify failed rc3={rc3} err3={err3} rc4={rc4} err4={err4}", total_ms, leaked
            for built, verified in [(b_x86, json.loads(out3)), (b_arm, json.loads(out4))]:
                root = built["bootfs_root_blake3"]
                if built["init_sha256"] is not None or verified["init_sha256"] is not None:
                    return False, {}, "default image unexpectedly names an init", total_ms, leaked
                if (not isinstance(root, str) or len(root) != 64 or root == "0" * 64
                        or any(c not in "0123456789abcdef" for c in root)
                        or root != verified["bootfs_root_blake3"] or verified["bootfs_entries"] != 9):
                    return False, {}, "bootfs root or file count mismatch", total_ms, leaked
            if b_x86["bootfs_root_blake3"] == b_arm["bootfs_root_blake3"]:
                return False, {}, "expected architecture-specific bootfs roots", total_ms, leaked
            if rc5 == 0 or rc6 == 0:
                return False, {}, f"swapped arch verification unexpectedly succeeded rc5={rc5} rc6={rc6}", total_ms, leaked
            j5 = json.loads(out5)
            j6 = json.loads(out6)
            if "architecture mismatch" not in j5.get("reason", "") or "architecture mismatch" not in j6.get("reason", ""):
                return False, {}, f"unexpected refusal reasons j5={j5} j6={j6}", total_ms, leaked
            # Preserve both valid slot signatures. A transplanted journal is
            # well formed and carries a valid MAC under the same fixture key.
            x86, arm = x86_img.read_bytes(), arm_img.read_bytes()
            refused = 0
            for arch, image, other in [("x86_64", x86, arm), ("aarch64", arm, x86)]:
                start = cold_partition_start(image)
                active = start + 8192
                foreign = cold_partition_start(other) + 8192
                sector = image[active:active + 512]
                if sector[:8] != b"FOSJRNL1" or sector == other[foreign:foreign + 512]:
                    return False, {}, f"{arch} missing distinct cold records", total_ms, leaked
                for case, offset, replacement in [
                    ("lost", active, bytes(512)),
                    ("transplanted", active, other[foreign:foreign + 512]),
                    ("nonempty-spare", start, sector),
                ]:
                    path = tmp / f"{arch}-{case}.img"
                    path.write_bytes(image[:offset] + replacement + image[offset + 512:])
                    rc, out, _, ms, lk = run_bin(
                        bin_path, ["verify", "--image", str(path), "--arch", arch], canary
                    )
                    total_ms += ms
                    leaked = leaked or lk
                    result = json.loads(out) if out else {}
                    if (rc != 1 or result.get("status") != "failed"
                            or "initial cold journal" not in result.get("reason", "")):
                        return False, {}, f"{arch} {case} journal rc={rc} result={result}", total_ms, leaked
                    refused += 1
            # Use independently encoded, validation-only static PIE fixtures.
            # Never execute the input or give the image key boot authority.
            init_refusals = 0
            for arch, other, default in [("x86_64", "aarch64", x86_img), ("aarch64", "x86_64", arm_img)]:
                _, elf, _ = staging_inputs(arch)
                init = tmp / f"{arch}.elf"
                init.write_bytes(elf)
                digest = hashlib.sha256(elf).hexdigest()
                image_path = tmp / f"{arch}-init.img"
                build = ["build", "--init", str(init), "--out", str(image_path), *lock_args, "--arch"]
                rc, _, err, ms, lk = run_bin(bin_path, [*build, other], canary)
                total_ms += ms
                leaked = leaked or lk
                if rc != 1 or "e_machine" not in err or image_path.exists():
                    return False, {}, f"{arch} wrong-ISA init refusal rc={rc} {err}", total_ms, leaked
                init_refusals += 1
                rc, out, err, ms, lk = run_bin(bin_path, [*build, arch], canary)
                total_ms += ms
                leaked = leaked or lk
                if rc != 0 or json.loads(out)["init_sha256"] != digest:
                    return False, {}, f"{arch} init build rc={rc} {err}", total_ms, leaked
                verify = ["verify", "--arch", arch, "--expected-init"]
                rc, out, err, ms, lk = run_bin(bin_path, [*verify, digest, "--image", str(image_path)], canary)
                total_ms += ms
                leaked = leaked or lk
                result = json.loads(out) if out else {}
                if rc != 0 or result.get("init_sha256") != digest or result.get("bootfs_entries") != 10:
                    return False, {}, f"{arch} init verification rc={rc} {err}", total_ms, leaked
                for path, pin in [(default, digest), (image_path, hashlib.sha256(elf + b"\0").hexdigest())]:
                    rc, out, _, ms, lk = run_bin(bin_path, [*verify, pin, "--image", str(path)], canary)
                    total_ms += ms
                    leaked = leaked or lk
                    result = json.loads(out) if out else {}
                    if (rc != 1 or result.get("status") != "failed"
                            or "sealed /sbin/init" not in result.get("reason", "")):
                        return False, {}, f"{arch} expected init refusal rc={rc} {result}", total_ms, leaked
                    init_refusals += 1
            payload = {
                "status": "passed",
                "unit": "fos-y6wn",
                "x86_sha256": b_x86["image_sha256"],
                "arm_sha256": b_arm["image_sha256"],
                "swapped_rejected": True,
                "journal_refusals": refused,
                "init_refusals": init_refusals,
                "image_bytes": x86_img.stat().st_size,
            }
            return True, payload, "ok", total_ms, leaked

        # fos-lax0: deterministic byte-identical rebuild + layout_identity mismatch refusal!
        img1 = tmp / "cand-1.img"
        img2 = tmp / "cand-2.img"
        rc1, out1, err1, ms1, lk1 = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(img1), *lock_args], canary
        )
        rc2, out2, err2, ms2, lk2 = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(img2), *lock_args], canary
        )
        total_ms += ms1 + ms2
        leaked = leaked or lk1 or lk2
        if rc1 != 0 or rc2 != 0:
            return False, {}, f"rebuild failed rc1={rc1} err1={err1} rc2={rc2} err2={err2}", total_ms, leaked
        b1 = json.loads(out1)
        b2 = json.loads(out2)
        if img1.read_bytes() != img2.read_bytes() or b1["image_sha256"] != b2["image_sha256"]:
            return False, {}, "rebuilds were not byte-for-byte identical", total_ms, leaked

        default_img = tmp / "default.raw"
        rc, _, _, ms, lk = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(default_img)], canary
        )
        total_ms += ms
        leaked |= lk
        expected = img1.read_bytes()
        lock_hex = hashlib.sha256(lock_file.read_bytes()).hexdigest().encode()
        if rc != 0 or default_img.read_bytes() != expected or lock_hex not in expected:
            return False, {}, "default build did not use the repository lock", total_ms, leaked
        rc, _, _, ms, lk = run_bin(
            bin_path, ["build", "--arch", "aarch64", "--out", str(default_img)], canary
        )
        total_ms += ms
        leaked |= lk
        if rc == 0 or default_img.read_bytes() != expected:
            return False, {}, "build failed to preserve existing output", total_ms, leaked
        invalid = tmp / "invalid.txt"
        rc, _, _, ms, lk = run_bin(
            bin_path, ["build", "--arch", "x86_64", "--out", str(invalid)], canary
        )
        total_ms += ms
        leaked |= lk
        if rc == 0 or invalid.exists():
            return False, {}, "build accepted a non-image output", total_ms, leaked

        wrong_layout = "00" * 32
        rc3, out3, _, ms3, lk3 = run_bin(
            bin_path,
            ["verify", "--image", str(img1), "--arch", "x86_64", "--expected-layout", wrong_layout],
            canary,
        )
        total_ms += ms3
        leaked = leaked or lk3
        if rc3 == 0:
            return False, {}, "wrong layout_identity unexpectedly passed", total_ms, leaked
        j3 = json.loads(out3)
        if "layout_identity" not in j3.get("reason", ""):
            return False, {}, f"unexpected layout mismatch reason: {j3}", total_ms, leaked

        payload = {
            "status": "passed",
            "unit": "fos-lax0",
            "deterministic_rebuild": True,
            "image_sha256": b1["image_sha256"],
            "layout_identity": b1["layout_identity"],
            "layout_mismatch_refused": True,
        }
        return True, payload, "ok", total_ms, leaked
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        # Keep both attempts and every case in the report, including bad
        # JSON and missing outputs. Never echo potentially sensitive bytes.
        return False, {}, f"disposable image check failed ({type(exc).__name__})", total_ms, leaked
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-p3h":
        if not (p.get("x86_64_verified") and p.get("aarch64_verified") and p.get("swapped_x86_rejected") and p.get("swapped_arm_rejected")):
            return f"missing fos-p3h invariants: {p}"
    elif unit == "fos-4877":
        if not (p.get("clean_gpt_verified") and p.get("overlap_refused")):
            return f"missing fos-4877 invariants: {p}"
    elif unit == "fos-01nn":
        if not (p.get("deterministic_rebuild") and p.get("offset_tamper_refused")):
            return f"missing fos-01nn invariants: {p}"
    elif unit == "fos-m521":
        controls = ("layout_mismatch_refused", "invalid_k_refused", "single_segment_preserved_debit",
                    "selected_debit_loss_refused", "dual_segment_loss_refused")
        if any(p.get(field) is not True for field in controls):
            return f"missing fos-m521 invariants: {p}"
        # Initial generation 1, arm 2, first debit 3, healthy commit 4.
        generations = p.get("installed_b_generations")
        if (generations != {"x86_64": 4, "aarch64": 4}
                or any(type(v) is not int for v in generations.values())):
            return "expected selected generation 4 after both installed slot B commits"
    elif unit == "fos-y6wn":
        if not (p.get("swapped_rejected") and p.get("image_bytes") == 524288
                and p.get("journal_refusals") == 6 and p.get("init_refusals") == 6):
            return f"missing fos-y6wn invariants: {p}"
    elif unit == "fos-lax0":
        if not (p.get("deterministic_rebuild") and p.get("layout_mismatch_refused")):
            return f"missing fos-lax0 invariants: {p}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.01 G1+G2 Image Builder & Candidate Verifier E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-image binary")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"rel01-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL01_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step = 0
    failed = False

    for attempt_idx in (1, 2):
        attempt = f"attempt-{attempt_idx}"
        for case_id, unit in FROZEN_CASES:
            step += 1
            if unit in ("fos-y6wn", "fos-lax0"):
                ok, payload, detail, ms, leaked = run_cli_disposable_suite(bin_path, case_id, canary)
                replay = f"python3 -IB scripts/test_rel01_e2e.py --bin {bin_path}"
            else:
                rc, out, err, ms, leaked = run_bin(bin_path, ["rel01", case_id], canary)
                replay = f"fos-image rel01 {case_id}"
                ok = False
                payload = {}
                detail = "ok"
                if rc != 0:
                    detail = f"rc={rc} err={err[:200]!r}"
                else:
                    try:
                        payload = json.loads(out)
                        inv = check_unit_invariants(unit, payload)
                        if inv is not None:
                            detail = inv
                        else:
                            ok = True
                    except json.JSONDecodeError as exc:
                        detail = f"invalid json: {exc}"
            if ok and unit in ("fos-y6wn", "fos-lax0"):
                inv = check_unit_invariants(unit, payload)
                if inv is not None:
                    ok = False
                    detail = inv
            if leaked:
                ok = False
                detail = "canary leaked into stdout/stderr"

            if not ok:
                failed = True
            fixture_digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]
            events.append(
                {
                    "run": run_id,
                    "attempt": attempt,
                    "step": step,
                    "unit": unit,
                    "case": case_id,
                    "status": "passed" if ok else "failed",
                    "detail": detail,
                    "elapsed_ms": ms,
                    "leaked_canary": leaked,
                    "fixture_digest": fixture_digest,
                    "evidence_class": "Hosted",
                    "qualifies_qemu_boot": False,
                    "replay_cmd": replay,
                }
            )

    # Reconcile planned frozen cases across both attempts.
    expected = {c for c, _ in FROZEN_CASES}
    counts_by_attempt: dict[str, Counter[str]] = {}
    for ev in events:
        counts_by_attempt.setdefault(ev["attempt"], Counter())[ev["case"]] += 1

    missing: list[str] = []
    unexpected: list[str] = []
    for att in ("attempt-1", "attempt-2"):
        c = counts_by_attempt.get(att, Counter())
        for case_id in sorted(expected):
            if c.get(case_id, 0) != 1:
                missing.append(f"{att}:{case_id}(count={c.get(case_id, 0)})")
        for case_id in sorted(set(c.keys()) - expected):
            unexpected.append(f"{att}:{case_id}")

    if missing or unexpected:
        failed = True

    summary = {
        "run": run_id,
        "status": "failed" if failed else "passed",
        "evidence_class": "Hosted",
        "qualifies_qemu_boot": False,
        "attempts": 2,
        "expected_cases_per_attempt": len(FROZEN_CASES),
        "total_events": len(events),
        "missing": missing,
        "unexpected": unexpected,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
