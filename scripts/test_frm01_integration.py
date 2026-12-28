#!/usr/bin/env python3
"""FRM.01 G0 integration (fos-n2tl3): UEFI loader, kernel image format and BootInfo.

Subjects, from fos-n2tl3 Notes and Acceptance:
  - readiness/FRM.01: scripts/test_frm01_e2e.py (--lane readiness-fixtures, fos-hb9ap),
    exercising the 35 BootInfo and signed-fixture tamper controls across x86_64 4 KiB,
    aarch64 4 KiB and aarch64 16 KiB. It is required and can never stand for a product cell.
  - product/FRM.02: scripts/test_frm02_e2e.py (fos-2u1kb), real headless QEMU x86_64 under
    EDK2 UEFI firmware verifying `FOS_BOOT:loader ... ok`, protected handoff, signed slot
    chains, boot journal MAC/floor checks, overlap/granule/tamper refusals and stack bounds.
  - product/FRM.03: scripts/test_frm03_e2e.py (fos-whf6d), real headless QEMU aarch64 under
    EDK2 UEFI firmware across ACPI and DTB, verifying `FOS_BOOT:loader ... ok`, protected
    handoff, signed slot chains, boot journal checks, tamper/granule/transfer refusals and
    stack bounds.
  - product/LAB.06: scripts/test_lab06_e2e.py (--lane qemu-smoke, fos-v3yem), verifying the
    independent FOS_BOOT marker judge, three-state verdicts, ReplayCapsule integrity and
    live host QEMU/EDK2 firmware controls.
  - product/BootInfo-Fuzz: scripts/test_lab09_e2e.py (--bin fos-fuzz), exercising the shared
    no_std EFI `fos_boot::boot_info::validate_probe` parser over 2,947 inputs per layout
    (x86_64 4 KiB, aarch64 4 KiB, aarch64 16 KiB) x 2 fresh attempts plus legacy FOSBOOT1
    substitution refusal.

The inventory matcher accepts exactly one current cell per identity and names every missing,
duplicate, foreign, wrong-producer, stale-tree, stale-run, stale-binary, empty, failed or
readiness-substituted cell. Every live run checks itself: offering the FRM.01 readiness
receipt for any product cell must be rejected as ReadinessSubstituted; fixed fixture and EFI
loader-replay commands are replayed in fresh processes and must match byte for byte without
leaking a secret canary; and perturbed copies of product cells must be named as the first
mismatch.

Prerequisites: compiled x86_64 and aarch64 `fos-boot.efi` images, compiled `fos-fuzz` host
binary, `qemu-system-x86_64`, `qemu-system-aarch64` and EDK2 firmware for both ISAs, all
matching this tree; any binary older than its crate or path-dependency sources is stale.

Invocation:
  python3 -IB scripts/test_frm01_integration.py --unit [-v]
  python3 -IB scripts/test_frm01_integration.py \\
      --x86-efi PATH --arm-efi PATH [--fuzz-bin PATH] [--timeout SEC]

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every cell matched, all substitutions rejected, replays matched, perturbations named)
  1 = failed (a mismatch, failed subject, accepted substitution, canary leak or replay difference)
  2 = did-not-run (missing EFI, missing binary, missing QEMU/EDK2 or an unrun subject)
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_lab06 as lab06  # noqa: E402
import test_lab09_e2e as lab09  # noqa: E402
import test_lab10_integration as base  # noqa: E402

ROOT = base.ROOT
DEBUG = base.DEBUG
DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_FUZZ_BIN = DEBUG / "fos-fuzz"

READINESS = "scripts/test_frm01_e2e.py"
PRODUCTS: dict[str, str] = {
    "FRM.02": "scripts/test_frm02_e2e.py",
    "FRM.03": "scripts/test_frm03_e2e.py",
    "LAB.06": "scripts/test_lab06_e2e.py",
    "BootInfo-Fuzz": "scripts/test_lab09_e2e.py",
}
EXPECTED: dict[tuple[str, str], str] = {
    ("readiness", "FRM.01"): READINESS,
    **{("product", name): producer for name, producer in PRODUCTS.items()},
}
MIN_CASES: dict[tuple[str, str], int] = {
    ("readiness", "FRM.01"): 35,
    ("product", "FRM.02"): 46,
    ("product", "FRM.03"): 49,
    ("product", "LAB.06"): 26,
    ("product", "BootInfo-Fuzz"): 29,
}
BINARY_REQUIRED: frozenset[tuple[str, str]] = frozenset(
    {
        ("product", "FRM.02"),
        ("product", "FRM.03"),
        ("product", "BootInfo-Fuzz"),
    }
)
QUALIFY_KEYS: dict[str, str] = {
    "FRM.02": "qualifies_frm02_qemu_x86_64",
    "FRM.03": "qualifies_frm03_qemu_aarch64",
}


def current_trees() -> tuple[str, set[str]]:
    """Return (primary_tree, accepted_tree_spellings) for this checkout; never admits 'unbound'."""
    trees = set(base.tree_identities())
    write_tree = base.git("write-tree")
    if re.fullmatch(r"[0-9a-f]{40}", write_tree):
        trees.add(write_tree)
        trees.add(write_tree[:12])
    full_tree = base.git("rev-parse", "HEAD^{tree}") or write_tree
    if re.fullmatch(r"[0-9a-f]{40}", full_tree):
        trees.add(full_tree)
        trees.add(full_tree[:12])
    trees.discard("")
    trees.discard("unbound")
    return full_tree, trees


def safe_scratch_dir(run_id: str, prefix: str) -> Path:
    candidates: list[Path] = [
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ]
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if (
            resolved.is_dir()
            and resolved != ROOT
            and ROOT not in resolved.parents
            and os.access(resolved, os.W_OK | os.X_OK)
        ):
            out = resolved / f"{prefix}-{run_id}"
            out.mkdir(parents=True, exist_ok=True)
            return out
    out = Path("/tmp") / f"{prefix}-{run_id}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None:
        return False
    if isinstance(data, bytes):
        return canary.encode("ascii") in data
    return canary in data


def cell_problem(identity: tuple[str, str], cell: dict) -> str | None:
    """Return a concise diagnostic if a current, correctly produced cell still fails; else None."""
    scope, name = identity
    if cell.get("status") != "passed":
        return f"status={cell.get('status')}"
    if cell.get("leaked_canary") is not False:
        return "canary leaked or missing leaked_canary"
    passed = cell.get("cases_passed")
    total = cell.get("cases_total")
    floor = MIN_CASES[identity]
    if (
        type(passed) is not int
        or type(total) is not int
        or passed < 1
        or passed != total
        or passed < floor
    ):
        return f"cases {passed}/{total} (floor {floor})"
    c_failed = cell.get("cases_failed")
    c_unrun = cell.get("cases_unrun")
    if type(c_failed) is not int or c_failed != 0 or type(c_unrun) is not int or c_unrun != 0:
        return f"failed={c_failed} unrun={c_unrun}"
    gaps = cell.get("gaps")
    if not isinstance(gaps, list) or gaps != []:
        return f"gaps={gaps!r}"
    observed = cell.get("observed")
    if not isinstance(observed, dict):
        return f"malformed observed={observed!r}"
    if scope == "readiness":
        rec = observed.get("reconciliation")
        if (
            not isinstance(rec, dict)
            or rec.get("ok") is not True
            or type(rec.get("expected")) is not int
            or rec.get("expected") != floor
            or type(rec.get("passed")) is not int
            or rec.get("passed") != floor
            or type(rec.get("failed")) is not int
            or rec.get("failed") != 0
            or type(rec.get("unrun")) is not int
            or rec.get("unrun") != 0
            or rec.get("errors") != []
        ):
            return f"reconciliation={rec}"
        if observed.get("evidence_class") != "Simulated+Static":
            return f"unexpected readiness evidence_class={observed.get('evidence_class')}"
    elif name in QUALIFY_KEYS:
        qkey = QUALIFY_KEYS[name]
        if observed.get("evidence_class") != "Native" or observed.get(qkey) is not True:
            return f"evidence_class={observed.get('evidence_class')} {qkey}={observed.get(qkey)}"
        depth, budget = observed.get("stack_depth"), observed.get("stack_budget")
        if type(depth) is not int or type(budget) is not int or depth <= 0 or depth > budget:
            return f"stack {depth}/{budget}"
    elif name == "LAB.06":
        rec = observed.get("reconciliation")
        if (
            not isinstance(rec, dict)
            or rec.get("ok") is not True
            or type(rec.get("passed")) is not int
            or type(rec.get("expected")) is not int
            or rec["passed"] < floor
            or rec["expected"] != rec["passed"]
            or type(rec.get("failed")) is not int
            or rec.get("failed") != 0
            or type(rec.get("unrun")) is not int
            or rec.get("unrun") != 0
            or rec.get("errors") != []
            or observed.get("missing_lanes") != []
            or observed.get("evidence_class") != "Simulated+Static+HostQemuFirmwareProbe"
        ):
            return (
                f"lab06 reconciliation={rec} missing={observed.get('missing_lanes')} "
                f"evidence_class={observed.get('evidence_class')}"
            )
    elif name == "BootInfo-Fuzz":
        if (
            observed.get("invalid_terminals") is not False
            or observed.get("failures") != []
            or observed.get("unrun") != []
        ):
            return (
                f"invalid={observed.get('invalid_terminals')} "
                f"failures={observed.get('failures')} unrun={observed.get('unrun')}"
            )
    return None


def match_inventory(
    cells: list[dict],
    trees: set[str],
    runs: set[str],
    unrun_identities: set[tuple[str, str]] | None = None,
) -> list[dict[str, object]]:
    """Return every mismatch in frozen inventory order; an empty list means exact match."""
    out: list[dict[str, object]] = []
    valid_trees = {t for t in trees if isinstance(t, str) and t and t != "unbound"}
    valid_runs = {r for r in runs if isinstance(r, str) and r and r != "None"}
    unrun_set = unrun_identities or set()

    def bad(code: str, cell: dict, expected: object, observed: object) -> None:
        out.append(
            dict(
                code=code,
                scope=cell.get("scope"),
                name=cell.get("name"),
                expected=expected,
                observed=observed,
                replay=cell.get("replay"),
            )
        )

    counts: Counter[tuple[str, str]] = Counter()
    for cell in cells:
        if not isinstance(cell, dict):
            out.append(
                dict(
                    code="ForeignCell",
                    scope=None,
                    name=None,
                    expected="cell dict",
                    observed=type(cell).__name__,
                    replay=None,
                )
            )
            continue
        scope, name = cell.get("scope"), cell.get("name")
        if not isinstance(scope, str) or not isinstance(name, str):
            bad("ForeignCell", cell, "string (scope, name) identity", f"{scope!r} {name!r}")
            continue
        identity = (scope, name)
        producer = EXPECTED.get(identity)
        if producer is None:
            bad("ForeignCell", cell, "an identity in the frozen FRM.01 inventory", f"{scope} {name}")
            continue
        counts[identity] += 1
        if cell.get("producer") != producer:
            code = "ReadinessSubstituted" if cell.get("producer") == READINESS else "WrongProducer"
            bad(code, cell, producer, cell.get("producer"))
            continue
        run_val = cell.get("run")
        if not isinstance(run_val, str) or run_val not in valid_runs:
            bad("StaleResult", cell, "a run launched by this integration", run_val)
            continue
        tree_val = cell.get("tree")
        if not isinstance(tree_val, str) or tree_val not in valid_trees:
            bad("StaleResult", cell, "this checkout's tree", tree_val)
            continue
        binaries = cell.get("binaries")
        if identity in BINARY_REQUIRED:
            if not isinstance(binaries, dict) or not binaries:
                bad("StaleBinary", cell, "non-empty binaries metadata dict", binaries)
                continue
        elif binaries is not None and not isinstance(binaries, dict):
            bad("StaleBinary", cell, "binaries metadata dict", type(binaries).__name__)
            continue
        stale = sorted(
            bname
            for bname, rec in (binaries or {}).items()
            if not isinstance(rec, dict) or rec.get("stale") is not False
        )
        if stale:
            bad("StaleBinary", cell, "binaries built after their sources", stale)
            continue
        problem = cell_problem(identity, cell)
        if problem is not None:
            passed = cell.get("cases_passed")
            empty = type(passed) is not int or passed <= 0
            bad("EmptyResult" if empty else "FailedResult", cell, "passed", problem)

    for identity in EXPECTED:
        n = counts[identity]
        if n == 0 and identity in unrun_set:
            continue
        if n != 1:
            out.append(
                dict(
                    code="MissingResult" if n == 0 else "DuplicateResult",
                    scope=identity[0],
                    name=identity[1],
                    expected=1,
                    observed=n,
                    replay=None,
                )
            )

    order = {identity: i for i, identity in enumerate(EXPECTED)}

    def _sort_key(mismatch: dict[str, object]) -> int:
        sc, nm = mismatch.get("scope"), mismatch.get("name")
        if isinstance(sc, str) and isinstance(nm, str):
            return order.get((sc, nm), len(order))
        return len(order)

    out.sort(key=_sort_key)
    return out


def run_fresh_replay(cmd: list[str], canary: str, timeout: int = 300) -> dict[str, object]:
    """Run cmd twice in fresh processes, checking byte-exact determinism and canary redaction."""
    env = {**os.environ, "FOS_FRM01_INT_CANARY": canary}
    outs: list[subprocess.CompletedProcess[bytes]] = []
    leaked = False
    for _ in range(2):
        try:
            proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, check=False, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            leaked = (
                leaked
                or _raw_contains_canary(exc.stdout, canary)
                or _raw_contains_canary(exc.stderr, canary)
            )
            return dict(
                command=cmd,
                identical=False,
                leaked_canary=leaked,
                sha256=None,
                error="timeout",
            )
        except OSError as exc:
            return dict(
                command=cmd,
                identical=False,
                leaked_canary=leaked,
                sha256=None,
                error=f"exec error: {exc.strerror or type(exc).__name__}",
            )
        if _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary):
            leaked = True
        outs.append(proc)
    identical = (
        not leaked
        and outs[0].returncode == outs[1].returncode == 0
        and outs[0].stdout == outs[1].stdout
        and len(outs[0].stdout) > 0
    )
    return dict(
        command=cmd,
        identical=identical,
        leaked_canary=leaked,
        returncodes=[outs[0].returncode, outs[1].returncode],
        sha256=base.sha256_bytes(outs[0].stdout),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FRM.01 G0 integration with FRM.02, FRM.03, LAB.06 and BootInfo fuzzing (fos-n2tl3)"
    )
    parser.add_argument("--unit", action="store_true", help="run the inventory matcher unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI, help="compiled x86_64 fos-boot.efi")
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI, help="compiled aarch64 fos-boot.efi")
    parser.add_argument("--fuzz-bin", type=Path, default=DEFAULT_FUZZ_BIN, help="compiled fos-fuzz CLI")
    parser.add_argument("--timeout", type=float, default=20.0, help="per-guest QEMU serial silence timeout (s)")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm01IntegrationUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    run_id = f"frm01-int-{uuid.uuid4().hex[:8]}"
    canary = f"CANARY_FRM01_INT_{uuid.uuid4().hex[:12]}"
    full_tree, trees = current_trees()

    missing: list[str] = []
    if not full_tree or not trees:
        missing.append("git tree identity")
    for label, path in (("x86-efi", args.x86_efi), ("arm-efi", args.arm_efi), ("fuzz-bin", args.fuzz_bin)):
        if path is None or not path.is_file():
            missing.append(f"{label}:{path}")
    if args.fuzz_bin is not None and args.fuzz_bin.is_file() and not os.access(args.fuzz_bin, os.X_OK):
        missing.append(f"fuzz-bin-nonexec:{args.fuzz_bin}")
    for arch in ("x86_64", "aarch64"):
        if shutil.which(f"qemu-system-{arch}") is None:
            missing.append(f"qemu-system-{arch}")
        if lab06.find_edk2_firmware(arch) is None:
            missing.append(f"edk2-{arch}")
    if missing:
        print(
            json.dumps(
                dict(
                    status="did-not-run",
                    run=run_id,
                    tree=full_tree or "unbound",
                    target=f"{platform.machine()}-{platform.system().lower()}",
                    embedding="Native+Simulated",
                    missing_prerequisites=missing,
                ),
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 2

    out_dir = safe_scratch_dir(run_id, "frm01-integration")
    bins = {
        "x86-efi": args.x86_efi.resolve(),
        "arm-efi": args.arm_efi.resolve(),
        "fuzz": args.fuzz_bin.resolve(),
    }
    crates = {
        "x86-efi": [ROOT / "crates" / "frame" / "fos-boot"],
        "arm-efi": [ROOT / "crates" / "frame" / "fos-boot"],
        "fuzz": [ROOT / "crates" / "lab" / "fos-fuzz"],
    }
    records = {name: base.binary_record(path, crates[name]) for name, path in bins.items()}

    events: list[dict[str, object]] = []
    cells: list[dict[str, object]] = []
    runs: set[str] = {run_id}
    unrun: list[str] = []
    unrun_identities: set[tuple[str, str]] = set()

    def run_subject(
        scope: str,
        name: str,
        producer: str,
        cmd: list[str],
        used_bins: list[str],
        timeout: int = 1800,
    ) -> dict | None:
        started = time.monotonic()
        env = {**os.environ, "FOS_FRM01_INT_CANARY": canary}
        try:
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=timeout,
            )
            rc: int | None = proc.returncode
            summary = base.last_json(proc.stdout)
            stderr_tail = proc.stderr[-2000:]
            leaked = canary in proc.stdout or canary in proc.stderr
        except subprocess.TimeoutExpired as exc:
            leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            rc, summary, stderr_tail = None, None, f"did not finish within {timeout}s"
        except OSError as exc:
            rc, summary, stderr_tail, leaked = -1, None, f"exec error: {exc.strerror or type(exc).__name__}", False
        elapsed = int((time.monotonic() - started) * 1000)
        if leaked:
            res = "failed"
            stderr_tail = "<redacted: canary leaked>"
            summary = None
        elif rc == 2:
            res = "did-not-run"
        elif rc != 0 or summary is None:
            res = "failed"
        else:
            res = str(summary.get("status", "failed"))

        events.append(
            dict(
                cell=f"{scope}/{name}",
                command=cmd,
                elapsed_ms=elapsed,
                returncode=rc,
                leaked_canary=leaked,
                subject_digest=base.digest(summary) if summary else None,
                observed=summary,
                stderr_tail=stderr_tail,
                result=res,
            )
        )
        if rc == 2 and not leaked:
            unrun.append(f"{scope}/{name}")
            unrun_identities.add((scope, name))
            return None
        if summary is None:
            return None
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        rec = summary.get("reconciliation") if isinstance(summary.get("reconciliation"), dict) else None
        if rec is not None:
            passed = rec.get("passed")
            total = rec.get("expected")
            failed = rec.get("failed")
            c_unrun = rec.get("unrun")
            gaps = rec.get("errors")
        else:
            passed = summary.get("cases_passed")
            total = summary.get("cases_total", summary.get("cases_expected"))
            failed = summary.get("cases_failed")
            c_unrun = summary.get("cases_unrun")
            raw_gaps = summary.get("gaps")
            raw_failures = summary.get("failures")
            if isinstance(raw_gaps, list) and isinstance(raw_failures, list):
                gaps = raw_gaps + raw_failures
            elif raw_gaps is not None:
                gaps = raw_gaps
            elif raw_failures is not None:
                gaps = raw_failures
            else:
                gaps = []
        cell_status = "failed" if (leaked or rc != 0) else summary.get("status")
        cells.append(
            dict(
                scope=scope,
                name=name,
                producer=producer,
                run=run_val,
                tree=summary.get("tree"),
                status=cell_status,
                leaked_canary=leaked,
                cases_passed=passed,
                cases_total=total,
                cases_failed=failed,
                cases_unrun=c_unrun,
                gaps=gaps,
                observed=summary,
                binaries={b: records[b] for b in used_bins},
                replay=" ".join(cmd),
            )
        )
        return summary

    # 1. Required readiness receipt (never accepted for any product cell).
    run_subject(
        "readiness",
        "FRM.01",
        READINESS,
        [sys.executable, "-IB", READINESS, "--lane", "readiness-fixtures", "--events", str(out_dir / "frm01-ready.jsonl")],
        [],
        timeout=300,
    )
    # 2. Native QEMU x86_64 bring-up & signed boot/journal/tamper matrix (FRM.02).
    run_subject(
        "product",
        "FRM.02",
        PRODUCTS["FRM.02"],
        [sys.executable, "-IB", PRODUCTS["FRM.02"], "--efi", str(bins["x86-efi"]), "--timeout", str(args.timeout)],
        ["x86-efi"],
        timeout=1800,
    )
    # 3. Native QEMU aarch64 bring-up & signed boot/journal/tamper matrix (FRM.03).
    run_subject(
        "product",
        "FRM.03",
        PRODUCTS["FRM.03"],
        [sys.executable, "-IB", PRODUCTS["FRM.03"], "--efi", str(bins["arm-efi"]), "--timeout", str(args.timeout)],
        ["arm-efi"],
        timeout=1800,
    )
    # 4. Independent LAB.06 marker judge, three-state verdict, ReplayCapsule & host QEMU/EDK2 smoke.
    run_subject(
        "product",
        "LAB.06",
        PRODUCTS["LAB.06"],
        [sys.executable, "-IB", PRODUCTS["LAB.06"], "--lane", "qemu-smoke", "--events", str(out_dir / "lab06-smoke.jsonl")],
        [],
        timeout=300,
    )
    # 5. Real shared no_std EFI BootInfo parser fuzz & differential replay across all 3 layouts.
    run_subject(
        "product",
        "BootInfo-Fuzz",
        PRODUCTS["BootInfo-Fuzz"],
        [
            sys.executable,
            "-IB",
            PRODUCTS["BootInfo-Fuzz"],
            "--bin",
            str(bins["fuzz"]),
            "--tree",
            full_tree,
            "--events",
            str(out_dir / "lab09-bootinfo.jsonl"),
        ],
        ["fuzz"],
        timeout=600,
    )

    mismatches = match_inventory(cells, trees, runs, unrun_identities=unrun_identities)
    events.append(
        dict(
            cell="inventory",
            observed=dict(cells=cells),
            result="matched" if not mismatches else "mismatch",
            first_mismatch=mismatches[0] if mismatches else None,
            mismatches=mismatches,
        )
    )

    # Live readiness-for-product substitution controls: offering readiness/FRM.01 for any
    # product cell must always be rejected as ReadinessSubstituted.
    controls: dict[str, bool] = {}
    donor = next((c for c in cells if (c["scope"], c["name"]) == ("readiness", "FRM.01")), None)
    for label, target in (
        ("readiness-for-frm02", ("product", "FRM.02")),
        ("readiness-for-frm03", ("product", "FRM.03")),
        ("readiness-for-lab06", ("product", "LAB.06")),
        ("readiness-for-bootinfo-fuzz", ("product", "BootInfo-Fuzz")),
    ):
        if target in unrun_identities or ("readiness", "FRM.01") in unrun_identities:
            controls[label] = False
            events.append(dict(cell=f"substitution/{label}", observed=[], result="did-not-run"))
            continue
        swapped = [c for c in cells if (c["scope"], c["name"]) != target]
        if donor is not None:
            swapped.append(dict(donor, scope=target[0], name=target[1]))
        codes = [
            (m["code"], m["scope"], m["name"])
            for m in match_inventory(swapped, trees, runs, unrun_identities=unrun_identities)
        ]
        controls[label] = donor is not None and ("ReadinessSubstituted", *target) in codes
        events.append(
            dict(
                cell=f"substitution/{label}",
                observed=codes,
                result="rejected" if controls[label] else "accepted",
            )
        )

    # Fresh-process deterministic replays and single-event perturbation controls.
    x86_rows = [(lab09.probe_decision("x86_64", wire), wire) for wire in lab09.loader_inputs("x86_64", 4096)]
    x86_corpus = out_dir / "replay-x86_64-4096.corpus"
    x86_corpus.write_bytes(lab09.loader_corpus(x86_rows))

    replays: list[dict[str, object]] = [
        run_fresh_replay(
            [sys.executable, "-IB", "scripts/check_frm01.py", "fixture-check", "--arch", "x86_64", "--tamper", "none"],
            canary,
            timeout=60,
        ),
        run_fresh_replay(
            [str(bins["fuzz"]), "loader-replay", "x86_64", str(x86_corpus)],
            canary,
            timeout=120,
        ),
    ]

    # Single-event perturbation: drop one passing case on product/FRM.02 -> FailedResult named first.
    if ("product", "FRM.02") not in unrun_identities:
        perturbed_frm02 = []
        for c in cells:
            if (c["scope"], c["name"]) == ("product", "FRM.02"):
                raw_passed = c.get("cases_passed")
                new_passed = max(1, raw_passed - 1) if type(raw_passed) is int and raw_passed > 1 else 1
                perturbed_frm02.append(
                    dict(c, status="failed", cases_passed=new_passed, cases_failed=1)
                )
            else:
                perturbed_frm02.append(c)
        first_frm02 = next(
            iter(match_inventory(perturbed_frm02, trees, runs, unrun_identities=unrun_identities)),
            None,
        )
        replays.append(
            dict(
                command=["perturb", "product/FRM.02 single failed guest case"],
                identical=(
                    first_frm02 is not None
                    and (first_frm02["code"], first_frm02["scope"], first_frm02["name"])
                    == ("FailedResult", "product", "FRM.02")
                    and canary not in json.dumps(first_frm02)
                ),
                leaked_canary=False,
                first_difference=first_frm02,
            )
        )

    # Zero-case perturbation on product/BootInfo-Fuzz -> EmptyResult named first.
    if ("product", "BootInfo-Fuzz") not in unrun_identities:
        perturbed_fuzz = [
            dict(c, cases_passed=0, cases_total=0)
            if (c["scope"], c["name"]) == ("product", "BootInfo-Fuzz")
            else c
            for c in cells
        ]
        first_fuzz = next(
            iter(match_inventory(perturbed_fuzz, trees, runs, unrun_identities=unrun_identities)),
            None,
        )
        replays.append(
            dict(
                command=["perturb", "product/BootInfo-Fuzz zero executed cases"],
                identical=(
                    first_fuzz is not None
                    and (first_fuzz["code"], first_fuzz["scope"], first_fuzz["name"])
                    == ("EmptyResult", "product", "BootInfo-Fuzz")
                    and canary not in json.dumps(first_fuzz)
                ),
                leaked_canary=False,
                first_difference=first_fuzz,
            )
        )

    for rep in replays:
        events.append(
            dict(
                cell="replay",
                observed=rep,
                leaked_canary=bool(rep.get("leaked_canary")),
                result="passed" if rep["identical"] else "failed",
            )
        )

    for step, ev in enumerate(events, start=1):
        ev.update(run=run_id, attempt=1, step=step, tree=full_tree)
    events_path = out_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True, default=str, allow_nan=False) + "\n")

    leaked_any = any(bool(ev.get("leaked_canary")) for ev in events) or canary in events_path.read_text(encoding="utf-8")
    failures = (
        [f"{m['code']} {m['scope']} {m['name']}" for m in mismatches]
        + [str(e["cell"]) for e in events if e.get("result") == "failed"]
        + [
            f"substitution accepted: {label}"
            for label, ok in controls.items()
            if not ok and any(e.get("cell") == f"substitution/{label}" and e.get("result") == "accepted" for e in events)
        ]
        + (["canary leaked into logs"] if leaked_any else [])
    )
    status, rc = ("failed", 1) if failures else ("did-not-run", 2) if unrun else ("passed", 0)

    bad_expected = {
        (m["scope"], m["name"])
        for m in mismatches
        if isinstance(m.get("scope"), str)
        and isinstance(m.get("name"), str)
        and (m["scope"], m["name"]) in EXPECTED
    } | unrun_identities
    matched_count = len(EXPECTED) - len(bad_expected)

    fixture_paths = (
        Path(__file__).resolve(),
        Path(base.__file__).resolve(),
        ROOT / READINESS,
        *(ROOT / p for p in PRODUCTS.values()),
    )
    print(
        json.dumps(
            dict(
                status=status,
                run=run_id,
                tree=full_tree,
                target=f"{platform.machine()}-{platform.system().lower()}",
                embedding="Native+Simulated",
                evidence_class="Native+Simulated+Static",
                cells_expected=len(EXPECTED),
                cells_matched=matched_count,
                cases_passed=matched_count,
                cases_total=len(EXPECTED),
                mismatches=mismatches,
                first_mismatch=mismatches[0] if mismatches else None,
                substitutions_rejected=controls,
                replays=replays,
                unrun=unrun,
                failures=failures,
                leaked_canary=leaked_any,
                binaries=records,
                fixture_sha256={
                    str(p.relative_to(ROOT)): base.sha256_bytes(p.read_bytes()) for p in fixture_paths if p.is_file()
                },
                replay_command=" ".join(
                    ["python3", "-IB", "scripts/test_frm01_integration.py", *(argv if argv is not None else sys.argv[1:])]
                ),
                events_path=str(events_path),
            ),
            indent=2,
            sort_keys=True,
            default=str,
            allow_nan=False,
        )
    )
    return rc


def _inventory() -> tuple[list[dict], set[str], set[str]]:
    tree = "a" * 40
    cells: list[dict] = []
    for (scope, name), producer in EXPECTED.items():
        floor = MIN_CASES[(scope, name)]
        cell: dict[str, object] = dict(
            scope=scope,
            name=name,
            producer=producer,
            run="r1",
            tree=tree,
            status="passed",
            leaked_canary=False,
            cases_passed=floor,
            cases_total=floor,
            cases_failed=0,
            cases_unrun=0,
            gaps=[],
            binaries={"bin": dict(stale=False)} if (scope, name) in BINARY_REQUIRED else {},
            replay=f"python3 -IB {producer}",
        )
        if scope == "readiness":
            cell["observed"] = dict(
                evidence_class="Simulated+Static",
                reconciliation=dict(ok=True, expected=floor, passed=floor, failed=0, unrun=0, errors=[]),
            )
        elif name in QUALIFY_KEYS:
            cell["observed"] = dict(
                evidence_class="Native",
                **{QUALIFY_KEYS[name]: True},
                stack_depth=88000,
                stack_budget=98304,
            )
        elif name == "LAB.06":
            cell["observed"] = dict(
                evidence_class="Simulated+Static+HostQemuFirmwareProbe",
                reconciliation=dict(ok=True, expected=floor, passed=floor, failed=0, unrun=0, errors=[]),
                missing_lanes=[],
            )
        elif name == "BootInfo-Fuzz":
            cell["observed"] = dict(invalid_terminals=False, failures=[], unrun=[])
        cells.append(cell)
    return cells, {tree}, {"r1"}


def _find(cells: list[dict], scope: str, name: str) -> int:
    return next(i for i, c in enumerate(cells) if (c["scope"], c["name"]) == (scope, name))


class Frm01IntegrationUnitTests(unittest.TestCase):
    def codes(
        self,
        cells: list[dict],
        trees: set[str],
        runs: set[str],
        unrun_identities: set[tuple[str, str]] | None = None,
    ) -> list[tuple]:
        return [
            (m["code"], m["scope"], m["name"])
            for m in match_inventory(cells, trees, runs, unrun_identities=unrun_identities)
        ]

    def test_complete_current_inventory_matches(self) -> None:
        self.assertEqual(self.codes(*_inventory()), [])
        self.assertEqual(len(EXPECTED), 5)
        self.assertEqual(MIN_CASES[("product", "FRM.02")], 46)
        self.assertEqual(MIN_CASES[("product", "FRM.03")], 49)

    def test_missing_and_duplicate_identities_are_named(self) -> None:
        cells, trees, runs = _inventory()
        del cells[_find(cells, "product", "FRM.03")]
        cells.append(dict(cells[_find(cells, "product", "FRM.02")]))
        self.assertEqual(
            self.codes(cells, trees, runs),
            [("DuplicateResult", "product", "FRM.02"), ("MissingResult", "product", "FRM.03")],
        )

    def test_readiness_receipt_cannot_stand_for_any_product_cell(self) -> None:
        for name in PRODUCTS:
            target = ("product", name)
            cells, trees, runs = _inventory()
            donor = cells[_find(cells, "readiness", "FRM.01")]
            cells[_find(cells, *target)] = dict(donor, scope=target[0], name=target[1])
            self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", *target)])

    def test_stale_tree_run_unbound_and_binary_are_named(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.02")]["tree"] = "b" * 40
        cells[_find(cells, "product", "LAB.06")]["tree"] = "unbound"
        cells[_find(cells, "readiness", "FRM.01")]["run"] = "r0"
        cells[_find(cells, "product", "FRM.03")]["binaries"] = {"arm-efi": dict(stale=True)}
        self.assertEqual(
            self.codes(cells, trees | {"unbound"}, runs),
            [
                ("StaleResult", "readiness", "FRM.01"),
                ("StaleResult", "product", "FRM.02"),
                ("StaleBinary", "product", "FRM.03"),
                ("StaleResult", "product", "LAB.06"),
            ],
        )

    def test_foreign_wrong_producer_failed_and_empty_cells_never_pass(self) -> None:
        cells, trees, runs = _inventory()
        cells.append(dict(cells[0], scope="product", name="FRM.99"))
        cells[_find(cells, "product", "FRM.03")]["producer"] = PRODUCTS["FRM.02"]
        cells[_find(cells, "product", "LAB.06")]["status"] = "failed"
        cells[_find(cells, "product", "BootInfo-Fuzz")].update(cases_passed=0, cases_total=0)
        self.assertEqual(
            self.codes(cells, trees, runs),
            [
                ("WrongProducer", "product", "FRM.03"),
                ("FailedResult", "product", "LAB.06"),
                ("EmptyResult", "product", "BootInfo-Fuzz"),
                ("ForeignCell", "product", "FRM.99"),
            ],
        )

    def test_native_qemu_cells_require_qualification_and_stack_bounds(self) -> None:
        for name, qkey in QUALIFY_KEYS.items():
            cells, trees, runs = _inventory()
            idx = _find(cells, "product", name)
            cells[idx]["observed"] = dict(cells[idx]["observed"], **{qkey: False})
            self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", name)])

            cells, trees, runs = _inventory()
            idx = _find(cells, "product", name)
            cells[idx]["observed"] = dict(cells[idx]["observed"], stack_depth=100000)
            self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", name)])

    def test_bootinfo_fuzz_requires_full_case_floor_and_no_unrun(self) -> None:
        cells, trees, runs = _inventory()
        idx = _find(cells, "product", "BootInfo-Fuzz")
        cells[idx].update(cases_passed=18, cases_total=18)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "BootInfo-Fuzz")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "product", "BootInfo-Fuzz")
        cells[idx]["observed"] = dict(cells[idx]["observed"], unrun=["efi-x86_64-4096-1"])
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "BootInfo-Fuzz")])

        cells_empty, trees_e, runs_e = _inventory()
        cells_empty[_find(cells_empty, "product", "BootInfo-Fuzz")]["observed"] = {}
        self.assertEqual(self.codes(cells_empty, trees_e, runs_e), [("FailedResult", "product", "BootInfo-Fuzz")])

        cells_ms, trees_ms, runs_ms = _inventory()
        cells_ms[_find(cells_ms, "product", "FRM.03")]["binaries"] = {"arm-efi": {}}
        self.assertEqual(self.codes(cells_ms, trees_ms, runs_ms), [("StaleBinary", "product", "FRM.03")])

    def test_readiness_cell_requires_complete_reconciliation_and_no_canary_leak(self) -> None:
        cells, trees, runs = _inventory()
        idx = _find(cells, "readiness", "FRM.01")
        cells[idx]["observed"] = dict(
            cells[idx]["observed"],
            reconciliation=dict(ok=False, expected=35, passed=34, failed=1, unrun=0, errors=["x"]),
        )
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "readiness", "FRM.01")])

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.02")]["leaked_canary"] = True
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.02")])

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "BootInfo-Fuzz")]["cases_failed"] = False
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "BootInfo-Fuzz")])

    def test_wave4_hardening_empty_binaries_runs_unhashable_lab06_and_floors(self) -> None:
        # Empty or missing binaries dict on binary-backed products must be rejected.
        for bad_bins in ({}, None):
            cells, trees, runs = _inventory()
            cells[_find(cells, "product", "FRM.02")]["binaries"] = bad_bins
            self.assertEqual(self.codes(cells, trees, runs), [("StaleBinary", "product", "FRM.02")])

        # Empty or "None" run IDs are rejected even if present in `runs`.
        cells, trees, runs = _inventory()
        cells[_find(cells, "readiness", "FRM.01")]["run"] = ""
        self.assertEqual(self.codes(cells, trees, runs | {"", "None"}), [("StaleResult", "readiness", "FRM.01")])

        # Unhashable scope/name produces ForeignCell without raising TypeError.
        cells, trees, runs = _inventory()
        cells.append(dict(cells[0], scope=["product"], name="bad"))
        self.assertEqual(self.codes(cells, trees, runs), [("ForeignCell", ["product"], "bad")])

        # Missing cases_failed=None or falsy non-list gaps=False must fail.
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.02")]["cases_failed"] = None
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.02")])

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.02")]["gaps"] = False
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.02")])

        # Stale FRM.02 (38) and FRM.03 (42) floors must fail under updated 46/49 floors.
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.02")].update(cases_passed=38, cases_total=38)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.02")])

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.03")].update(cases_passed=42, cases_total=42)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.03")])

        # LAB.06 requires failed==0, unrun==0, expected==passed, and exact evidence_class.
        cells, trees, runs = _inventory()
        idx = _find(cells, "product", "LAB.06")
        cells[idx]["observed"] = dict(
            cells[idx]["observed"],
            reconciliation=dict(ok=True, expected=26, passed=26, failed=1, unrun=0, errors=[]),
        )
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "LAB.06")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "product", "LAB.06")
        cells[idx]["observed"] = dict(cells[idx]["observed"], evidence_class="Simulated")
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "LAB.06")])

        # Explicit unrun_identities prevents MissingResult from turning exit-2 into exit-1.
        cells, trees, runs = _inventory()
        del cells[_find(cells, "product", "FRM.02")]
        self.assertEqual(self.codes(cells, trees, runs, unrun_identities={("product", "FRM.02")}), [])

    def test_wave4_fresh_replay_preserves_canary_leak_on_timeout(self) -> None:
        canary = "CANARY_REPLAY_TEST_1234"
        script = (
            "import os, sys, time; "
            "sys.stdout.write(os.environ['FOS_FRM01_INT_CANARY']); "
            "sys.stdout.flush(); time.sleep(2.0)"
        )
        rep = run_fresh_replay([sys.executable, "-c", script], canary, timeout=1)
        self.assertFalse(rep["identical"])
        self.assertTrue(rep["leaked_canary"])
        self.assertEqual(rep["error"], "timeout")


if __name__ == "__main__":
    sys.exit(main())
