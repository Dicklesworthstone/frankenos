#!/usr/bin/env python3
"""LAB.09 G0 integration (fos-i9eez): fuzz loader and handle inputs with real FRM.01 and NUC.01.

Subjects, from fos-i9eez Notes and Acceptance:
  - readiness/LAB.09: scripts/test_lab09_e2e.py (--bin fos-fuzz, fos-4xmfd), running all 29
    readiness + EFI loader corpus + mutation/minimization cases. Required, and it can NEVER
    stand for a real product cell or fuzz campaign cell.
  - product/FRM.01: scripts/test_frm01_integration.py (fos-n2tl3), exercising the real
    integrated UEFI loader across Native QEMU x86_64 (FRM.02), Native QEMU aarch64 (FRM.03),
    independent LAB.06 marker judge and the shared no_std EFI BootInfo parser.
  - product/NUC.01: scripts/test_nuc01_e2e.py (--lane simulated --bin fos-nucleus-object,
    fos-zkltf), exercising real Nucleus object lifetimes, handle tables, rights attenuation,
    revocation and seeded handle-operation fuzz checks.
  - fuzz/boot_info-efi: direct `fos-fuzz loader-replay` across all 3 EFI BootInfo layouts
    (x86_64 4 KiB, aarch64 4 KiB, aarch64 16 KiB: 2,947 x 3 = 8,841 real FOSBINFO inputs,
    0 divergences) plus live legacy FOSBOOT1 substitution refusal (LoaderDivergence at step 2
    and isolated at step 1).
  - fuzz/handle_ops-campaign: direct `fos-fuzz corpus-replay` (non-zero branch coverage on
    both boot_info and handle_ops, `unfuzzed_targets == []`, plus live `--omit-target
    handle_ops` unfuzzed-target refusal) and deterministic `fos-fuzz fuzz-campaign`.

The inventory matcher accepts exactly one current cell per identity and names every missing,
duplicate, foreign, wrong-producer, stale-tree, stale-run, stale-binary, empty, failed or
readiness-substituted cell. Every live run checks itself: offering the LAB.09 readiness
receipt as product/FRM.01, product/NUC.01, fuzz/boot_info-efi or fuzz/handle_ops-campaign
must be rejected as ReadinessSubstituted; `corpus-replay`, `fuzz-campaign` and `loader-replay`
are replayed in fresh processes and must match byte for byte without leaking a canary; and
perturbed copies of fuzz/boot_info-efi and product/NUC.01 must name the exact first mismatch.

Prerequisites: compiled `fos-fuzz` and `fos-nucleus-object` host binaries, compiled x86_64
and aarch64 `fos-boot.efi` images, `qemu-system-x86_64`, `qemu-system-aarch64` and EDK2
firmware for both ISAs, all built from this tree; any binary older than its crate or path
dependencies is stale.

Invocation:
  python3 -IB scripts/test_lab09_integration.py --unit [-v]
  python3 -IB scripts/test_lab09_integration.py \\
      --x86-efi PATH --arm-efi PATH [--fuzz-bin PATH] [--object-bin PATH] \\
      [--seed N] [--iterations N] [--timeout SEC]

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every cell matched, all substitutions rejected, replays matched, perturbations named)
  1 = failed (a mismatch, failed subject, accepted substitution, canary leak or replay difference)
  2 = did-not-run (missing EFI/binary/QEMU/EDK2 or an unrun subject)
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import test_frm01_integration as frm01_int  # noqa: E402
import test_lab09_e2e as lab09  # noqa: E402
import test_lab10_integration as base  # noqa: E402

ROOT = base.ROOT
DEBUG = base.DEBUG
DEFAULT_X86_EFI = frm01_int.DEFAULT_X86_EFI
DEFAULT_ARM_EFI = frm01_int.DEFAULT_ARM_EFI
DEFAULT_FUZZ_BIN = DEBUG / "fos-fuzz"
DEFAULT_OBJECT_BIN = DEBUG / "fos-nucleus-object"

READINESS = "scripts/test_lab09_e2e.py"
PRODUCTS: dict[str, str] = {
    "FRM.01": "scripts/test_frm01_integration.py",
    "NUC.01": "scripts/test_nuc01_e2e.py",
}
EFI_FUZZ_PRODUCER = "fos-fuzz loader-replay"
CAMPAIGN_PRODUCER = "fos-fuzz corpus-replay+fuzz-campaign"
EXPECTED: dict[tuple[str, str], str] = {
    ("readiness", "LAB.09"): READINESS,
    **{("product", name): producer for name, producer in PRODUCTS.items()},
    ("fuzz", "boot_info-efi"): EFI_FUZZ_PRODUCER,
    ("fuzz", "handle_ops-campaign"): CAMPAIGN_PRODUCER,
}
LAYOUT_KEYS = tuple(f"{arch}/{page}" for arch, page in lab09.LOADER_LAYOUTS)
EXPECTED_EFI_CASES_PER_LAYOUT = 2947


def cell_problem(identity: tuple[str, str], cell: dict, seed: int, iterations: int) -> str | None:
    """Return a diagnostic string when a current, correctly produced cell still fails; else None."""
    scope, name = identity
    if cell.get("status") != "passed":
        return f"status={cell.get('status')}"
    if cell.get("leaked_canary") is not False:
        return "canary leaked or missing leaked_canary"
    observed = cell.get("observed")
    if not isinstance(observed, dict):
        return f"malformed observed={observed!r}"
    if scope == "readiness":
        passed, total = cell.get("cases_passed"), cell.get("cases_total")
        if type(passed) is not int or type(total) is not int or passed < 29 or passed != total:
            return f"readiness cases {passed}/{total}"
        if (
            observed.get("invalid_terminals") is not False
            or observed.get("failures") != []
            or observed.get("unrun") != []
        ):
            return (
                f"invalid={observed.get('invalid_terminals')} "
                f"failures={observed.get('failures')} unrun={observed.get('unrun')}"
            )
    elif scope == "product":
        passed, total = cell.get("cases_passed"), cell.get("cases_total")
        floor = 5 if name == "FRM.01" else 13
        if type(passed) is not int or type(total) is not int or passed < 1 or passed != total or passed < floor:
            return f"{passed}/{total} (floor {floor})"
        if cell.get("gaps") not in (None, []):
            return f"gaps={cell.get('gaps')}"
        if name == "FRM.01":
            subs = observed.get("substitutions_rejected")
            if (
                observed.get("mismatches") != []
                or not isinstance(subs, dict)
                or not subs
                or not all(v is True for v in subs.values())
            ):
                return f"frm01 mismatches={observed.get('mismatches')} subs={subs}"
    elif name == "boot_info-efi":
        layouts = observed.get("layouts")
        if not isinstance(layouts, dict):
            return f"malformed layouts={layouts!r}"
        div = observed.get("divergences")
        if type(div) is not int or div != 0:
            return f"divergences={div}"
        for key in LAYOUT_KEYS:
            row = layouts.get(key)
            if not isinstance(row, dict):
                return f"missing layout {key}"
            cases_run = row.get("cases_run")
            accepted = row.get("accepted")
            rejected = row.get("rejected")
            if (
                row.get("status") != "passed"
                or row.get("target") != "fos-boot"
                or type(cases_run) is not int or cases_run != EXPECTED_EFI_CASES_PER_LAYOUT
                or type(accepted) is not int or type(rejected) is not int
                or not (0 < accepted < EXPECTED_EFI_CASES_PER_LAYOUT)
                or accepted + rejected != EXPECTED_EFI_CASES_PER_LAYOUT
            ):
                return f"layout {key} invalid: {row}"
        if observed.get("legacy_substitution_refused") is not True:
            return f"legacy_substitution_refused={observed.get('legacy_substitution_refused')}"
    elif name == "handle_ops-campaign":
        corpus = observed.get("corpus")
        cov = corpus.get("coverage") if isinstance(corpus, dict) else None
        if (
            not isinstance(corpus, dict)
            or not isinstance(cov, dict)
            or corpus.get("status") != "passed"
            or type(corpus.get("cases_run")) is not int or corpus["cases_run"] < 5
            or corpus.get("mismatches") != []
            or type(cov.get("targets_total")) is not int or cov.get("targets_total") != 2
            or type(cov.get("targets_covered")) is not int or cov.get("targets_covered") != 2
            or cov.get("unfuzzed_targets") != []
        ):
            return f"corpus invalid: {corpus}"
        if observed.get("unfuzzed_target_refused") is not True:
            return f"unfuzzed_target_refused={observed.get('unfuzzed_target_refused')}"
        camp = observed.get("campaign")
        if (
            not isinstance(camp, dict)
            or camp.get("status") != "passed"
            or type(camp.get("seed")) is not int or camp.get("seed") != seed
            or type(camp.get("iterations")) is not int or camp.get("iterations") != iterations
            or not isinstance(camp.get("campaign_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", camp["campaign_digest"])
            or camp["campaign_digest"] == "0" * 64
        ):
            return f"campaign invalid: {camp}"
        for target in ("boot_info", "handle_ops"):
            row = camp.get(target)
            if (
                not isinstance(row, dict)
                or type(row.get("inputs")) is not int
                or row["inputs"] < iterations
                or type(row.get("branches_hit")) is not int
                or type(row.get("branches_total")) is not int
                or row["branches_total"] != 12
                or not 0 < row["branches_hit"] <= 12
            ):
                return f"campaign {target} coverage invalid: {row}"
    return None


def match_inventory(
    cells: list[dict],
    trees: set[str],
    runs: set[str],
    seed: int = 133742,
    iterations: int = 128,
) -> list[dict[str, object]]:
    """Return every mismatch in frozen inventory order; an empty list means exact match."""
    out: list[dict[str, object]] = []
    valid_trees = {t for t in trees if isinstance(t, str) and t and t != "unbound"}
    valid_runs = {r for r in runs if isinstance(r, str) and r and r != "None"}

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

    counts: Counter = Counter()
    for cell in cells:
        if not isinstance(cell, dict):
            out.append(dict(code="ForeignCell", scope=None, name=None,
                            expected="cell dict", observed=type(cell).__name__, replay=None))
            continue
        scope, name = cell.get("scope"), cell.get("name")
        if not isinstance(scope, str) or not isinstance(name, str):
            bad("ForeignCell", cell, "string (scope, name) identity", f"{scope!r} {name!r}")
            continue
        identity = (scope, name)
        producer = EXPECTED.get(identity)
        if producer is None:
            bad("ForeignCell", cell, "an identity in the frozen LAB.09 inventory", f"{identity[0]} {identity[1]}")
            continue
        counts[identity] += 1
        if cell.get("producer") != producer:
            code = "ReadinessSubstituted" if cell.get("producer") == READINESS else "WrongProducer"
            bad(code, cell, producer, cell.get("producer"))
            continue
        run_val = cell.get("run")
        if not isinstance(run_val, str) or not run_val or run_val not in valid_runs:
            bad("StaleResult", cell, "a run launched by this integration", run_val)
            continue
        tree_val = cell.get("tree")
        if not isinstance(tree_val, str) or tree_val not in valid_trees:
            bad("StaleResult", cell, "this checkout's tree", tree_val)
            continue
        binaries = cell.get("binaries")
        if not isinstance(binaries, dict) or not binaries:
            bad("StaleBinary", cell, "non-empty binaries metadata dict", binaries)
            continue
        stale = sorted(
            bname for bname, rec in binaries.items()
            if not isinstance(rec, dict) or rec.get("stale") is not False
        )
        if stale:
            bad("StaleBinary", cell, "binaries built after their sources", stale)
            continue
        problem = cell_problem(identity, cell, seed, iterations)
        if problem is not None:
            passed = cell.get("cases_passed")
            empty = identity[0] in ("product", "readiness") and (type(passed) is not int or passed <= 0)
            bad("EmptyResult" if empty else "FailedResult", cell, "passed", problem)

    for identity in EXPECTED:
        n = counts[identity]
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


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _blob_contains(blob: bytes | str | None, needle: bytes) -> bool:
    if not blob or not needle:
        return False
    canary = needle.decode("utf-8", errors="replace")
    if isinstance(blob, bytes):
        if needle in blob:
            return True
        text = blob.decode("utf-8", errors="replace")
    else:
        text = blob
        if canary in text:
            return True
    if "\\" in text:
        try:
            if _obj_contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in text.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in text or "\\/" in text:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                text.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def is_legacy_substitution_refused(rc2: int | None, rep2: object, rc1: int | None, rep1: object) -> bool:
    return (
        rc2 == 1
        and isinstance(rep2, dict)
        and rep2.get("code") == "LoaderDivergence"
        and type(rep2.get("step")) is int
        and rep2.get("step") == 2
        and rc1 == 1
        and isinstance(rep1, dict)
        and rep1.get("code") == "LoaderDivergence"
        and type(rep1.get("step")) is int
        and rep1.get("step") == 1
    )


def is_unfuzzed_target_refused(rc_o: int | None, rep_o: object) -> bool:
    if rc_o != 1 or not isinstance(rep_o, dict) or rep_o.get("status") != "failed":
        return False
    cov = rep_o.get("coverage")
    if not isinstance(cov, dict):
        return False
    unfuzzed = cov.get("unfuzzed_targets")
    return isinstance(unfuzzed, list) and all(isinstance(x, str) for x in unfuzzed) and "handle_ops" in unfuzzed


def run_cli(cmd: list[str], canary: str, timeout: int = 300) -> tuple[int | None, dict | None, bytes, bool, int]:
    started = time.monotonic()
    env = {**os.environ, "FOS_LAB09_INT_CANARY": canary}
    needle = canary.encode("utf-8")
    try:
        proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        leaked = _blob_contains(exc.stdout, needle) or _blob_contains(exc.stderr, needle)
        return 124, None, b"", leaked, int((time.monotonic() - started) * 1000)
    except OSError:
        return None, None, b"", False, int((time.monotonic() - started) * 1000)
    leaked = _blob_contains(proc.stdout, needle) or _blob_contains(proc.stderr, needle)
    try:
        parsed = base._strict_json_loads(proc.stdout)
    except (ValueError, UnicodeDecodeError, RecursionError):
        parsed = None
    if parsed is not None and _obj_contains_canary(parsed, canary):
        leaked = True
    elapsed = int((time.monotonic() - started) * 1000)
    if leaked:
        return proc.returncode, None, b"", True, elapsed
    return proc.returncode, parsed if isinstance(parsed, dict) else None, proc.stdout, False, elapsed


def run_fresh_replay(cmd: list[str], canary: str, timeout: int = 300) -> dict[str, object]:
    outs = []
    leaked = False
    for _ in range(2):
        rc, _, raw, leak, _ = run_cli(cmd, canary, timeout=timeout)
        leaked = leaked or leak
        outs.append((rc, raw))
    identical = (
        not leaked
        and outs[0][0] == outs[1][0] == 0
        and outs[0][1] == outs[1][1]
        and len(outs[0][1]) > 0
    )
    return dict(
        command=cmd,
        identical=identical,
        leaked_canary=leaked,
        returncodes=[outs[0][0], outs[1][0]],
        sha256=base.sha256_bytes(outs[0][1]),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="LAB.09 G0 integration with FRM.01 and NUC.01 (fos-i9eez)"
    )
    parser.add_argument("--unit", action="store_true", help="run the inventory matcher unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI, help="compiled x86_64 fos-boot.efi")
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI, help="compiled aarch64 fos-boot.efi")
    parser.add_argument("--fuzz-bin", type=Path, default=DEFAULT_FUZZ_BIN, help="compiled fos-fuzz CLI")
    parser.add_argument("--object-bin", type=Path, default=DEFAULT_OBJECT_BIN, help="compiled fos-nucleus-object CLI")
    parser.add_argument("--seed", type=int, default=133742, help="deterministic seed for fuzz-campaign")
    parser.add_argument("--iterations", type=int, default=128, help="iterations for fuzz-campaign")
    parser.add_argument("--timeout", type=float, default=20.0, help="per-guest QEMU serial silence timeout (s)")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab09IntegrationUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    run_id = f"lab09-int-{uuid.uuid4().hex[:8]}"
    canary = f"CANARY_LAB09_INT_{uuid.uuid4().hex[:12]}"
    full_tree, trees = frm01_int.current_trees()

    missing: list[str] = []
    if not full_tree or not trees:
        missing.append("git tree identity")
    if args.iterations < 1:
        missing.append("iterations must be positive")
    for label, path in (
        ("x86-efi", args.x86_efi),
        ("arm-efi", args.arm_efi),
        ("fuzz-bin", args.fuzz_bin),
        ("object-bin", args.object_bin),
    ):
        if path is None or not path.is_file():
            missing.append(f"{label}:{path}")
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
                    embedding="Simulated+Native",
                    missing_prerequisites=missing,
                ),
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    out_dir = base.scratch_dir(run_id, "lab09-integration")
    bins = {
        "x86-efi": args.x86_efi.resolve(),
        "arm-efi": args.arm_efi.resolve(),
        "fuzz": args.fuzz_bin.resolve(),
        "object": args.object_bin.resolve(),
    }
    crates = {
        "x86-efi": [ROOT / "crates" / "frame" / "fos-boot"],
        "arm-efi": [ROOT / "crates" / "frame" / "fos-boot"],
        "fuzz": [ROOT / "crates" / "lab" / "fos-fuzz"],
        "object": [ROOT / "crates" / "nucleus" / "fos-nucleus-object"],
    }
    records = {name: base.binary_record(path, crates[name]) for name, path in bins.items()}

    events: list[dict[str, object]] = []
    cells: list[dict[str, object]] = []
    runs: set[str] = {run_id}
    unrun: list[str] = []

    def run_harness(
        scope: str,
        name: str,
        producer: str,
        cmd: list[str],
        used_bins: list[str],
        timeout: int = 2400,
    ) -> dict | None:
        started = time.monotonic()
        env = {**os.environ, "FOS_LAB09_INT_CANARY": canary}
        needle = canary.encode("utf-8")
        try:
            proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout, check=False)
            rc: int | None = proc.returncode
            summary = base.last_json(proc.stdout)
            stderr_tail = proc.stderr[-2000:]
            leaked = (
                _blob_contains(proc.stdout, needle)
                or _blob_contains(proc.stderr, needle)
                or (summary is not None and _obj_contains_canary(summary, canary))
            )
        except subprocess.TimeoutExpired as exc:
            leaked = _blob_contains(exc.stdout, needle) or _blob_contains(exc.stderr, needle)
            rc, summary, stderr_tail = 124, None, f"did not finish within {timeout}s"
        except OSError as exc:
            rc, summary, stderr_tail, leaked = None, None, f"failed to invoke: {exc}", False
        elapsed = int((time.monotonic() - started) * 1000)
        if leaked:
            summary = None
            stderr_tail = "<redacted: canary leaked>"
        res = (
            "failed"
            if leaked
            else "did-not-run"
            if (rc == 2 or rc is None)
            else "failed"
            if (rc != 0 or summary is None)
            else summary.get("status", "failed")
        )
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
        if rc == 2 or rc is None:
            if not leaked:
                unrun.append(f"{scope}/{name}")
            return None
        if summary is None:
            return None
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        passed = summary.get("cases_passed", summary.get("cells_matched"))
        total = summary.get("cases_expected", summary.get("cases_total", summary.get("cells_expected")))
        cells.append(
            dict(
                scope=scope,
                name=name,
                producer=producer,
                run=summary.get("run"),
                tree=summary.get("tree"),
                status="failed" if (leaked or rc != 0) else summary.get("status"),
                leaked_canary=leaked,
                cases_passed=passed,
                cases_total=total,
                gaps=summary.get("gaps", summary.get("failures", [])),
                observed=summary,
                binaries={b: records[b] for b in used_bins},
                replay=" ".join(cmd),
            )
        )
        return summary

    # 1. Required LAB.09 readiness receipt (never accepted as a product or fuzz cell).
    run_harness(
        "readiness",
        "LAB.09",
        READINESS,
        [
            "python3",
            "-IB",
            READINESS,
            "--bin",
            str(bins["fuzz"]),
            "--tree",
            full_tree,
            "--events",
            str(out_dir / "lab09-readiness.jsonl"),
        ],
        ["fuzz"],
        timeout=600,
    )

    # 2. Integrated FRM.01 G0 product subject (fos-n2tl3: Native x86_64/aarch64 QEMU + LAB.06 + BootInfo fuzz).
    run_harness(
        "product",
        "FRM.01",
        PRODUCTS["FRM.01"],
        [
            "python3",
            "-IB",
            PRODUCTS["FRM.01"],
            "--x86-efi",
            str(bins["x86-efi"]),
            "--arm-efi",
            str(bins["arm-efi"]),
            "--fuzz-bin",
            str(bins["fuzz"]),
            "--timeout",
            str(args.timeout),
        ],
        ["x86-efi", "arm-efi", "fuzz"],
        timeout=2400,
    )

    # 3. NUC.01 G0 product subject (fos-zkltf: real Nucleus object/handle/rights/revocation).
    run_harness(
        "product",
        "NUC.01",
        PRODUCTS["NUC.01"],
        ["python3", "-IB", PRODUCTS["NUC.01"], "--lane", "simulated", "--bin", str(bins["object"])],
        ["object"],
        timeout=600,
    )

    # 4. Direct EFI BootInfo loader-replay across all 3 layouts + legacy FOSBOOT1 substitution refusal.
    efi_layouts: dict[str, dict] = {}
    efi_unrun = False
    efi_failed = False
    efi_leaked = False
    x86_corpus_path = out_dir / "efi-x86_64-4096.corpus"
    efi_elapsed = 0
    for arch, page in lab09.LOADER_LAYOUTS:
        rows = [(lab09.probe_decision(arch, wire), wire) for wire in lab09.loader_inputs(arch, page)]
        corpus_path = out_dir / f"efi-{arch}-{page}.corpus"
        corpus_path.write_bytes(lab09.loader_corpus(rows))
        cmd = [str(bins["fuzz"]), "loader-replay", arch, str(corpus_path)]
        rc, report, raw, leak, elapsed = run_cli(cmd, canary, timeout=300)
        efi_elapsed += elapsed
        efi_leaked = efi_leaked or leak
        if rc is None:
            efi_unrun = True
        elif report is None:
            efi_failed = True
        else:
            efi_layouts[f"{arch}/{page}"] = report
            if rc != 0 or report.get("status") != "passed":
                efi_failed = True

    seed_wire = frm01.probe_files("x86_64")["BOOTINFOBIN"]
    legacy_wire = lab09.valid_legacy_boot(lab09.seed_fixtures())
    sub_step2 = out_dir / "legacy-sub-step2.corpus"
    sub_step1 = out_dir / "legacy-sub-step1.corpus"
    sub_step2.write_bytes(lab09.loader_corpus([(1, seed_wire), (1, legacy_wire), (1, seed_wire)]))
    sub_step1.write_bytes(lab09.loader_corpus([(1, legacy_wire)]))
    rc2, rep2, _, leak2, el2 = run_cli([str(bins["fuzz"]), "loader-replay", "x86_64", str(sub_step2)], canary, timeout=120)
    rc1, rep1, _, leak1, el1 = run_cli([str(bins["fuzz"]), "loader-replay", "x86_64", str(sub_step1)], canary, timeout=120)
    efi_elapsed += el2 + el1
    efi_leaked = efi_leaked or leak2 or leak1
    if rc2 is None or rc1 is None:
        efi_unrun = True
    legacy_refused = is_legacy_substitution_refused(rc2, rep2, rc1, rep1)
    efi_observed = dict(
        layouts=efi_layouts,
        total_cases=sum(
            r["cases_run"]
            for r in efi_layouts.values()
            if isinstance(r, dict) and type(r.get("cases_run")) is int
        ),
        divergences=0 if (not efi_failed and not efi_unrun and not efi_leaked) else 1,
        legacy_substitution_refused=legacy_refused,
        legacy_step2=rep2,
        legacy_step1=rep1,
    )
    efi_status = (
        "failed"
        if efi_leaked
        else "did-not-run"
        if efi_unrun
        else "passed"
        if (not efi_failed and legacy_refused)
        else "failed"
    )
    efi_replay_cmd = [str(bins["fuzz"]), "loader-replay", "x86_64", str(x86_corpus_path)]
    events.append(
        dict(
            cell="fuzz/boot_info-efi",
            command=efi_replay_cmd,
            elapsed_ms=efi_elapsed,
            returncode=0 if efi_status == "passed" else 1 if efi_status == "failed" else 2,
            leaked_canary=efi_leaked,
            subject_digest=base.digest(efi_observed),
            observed=efi_observed,
            result=efi_status,
        )
    )
    if efi_status == "did-not-run":
        unrun.append("fuzz/boot_info-efi")
    else:
        cells.append(
            dict(
                scope="fuzz",
                name="boot_info-efi",
                producer=EFI_FUZZ_PRODUCER,
                run=run_id,
                tree=full_tree,
                status=efi_status,
                leaked_canary=efi_leaked,
                observed=efi_observed,
                binaries={"fuzz": records["fuzz"]},
                replay=" ".join(efi_replay_cmd),
            )
        )

    # 5. Direct corpus-replay + unfuzzed-target negative control + seeded fuzz-campaign.
    corpus_cmd = [str(bins["fuzz"]), "corpus-replay"]
    omit_cmd = [str(bins["fuzz"]), "corpus-replay", "--omit-target", "handle_ops"]
    camp_cmd = [str(bins["fuzz"]), "fuzz-campaign", "--seed", str(args.seed), "--iterations", str(args.iterations)]
    rc_c, rep_c, _, leak_c, el_c = run_cli(corpus_cmd, canary, timeout=120)
    rc_o, rep_o, _, leak_o, el_o = run_cli(omit_cmd, canary, timeout=120)
    rc_f, rep_f, _, leak_f, el_f = run_cli(camp_cmd, canary, timeout=300)
    camp_leaked = leak_c or leak_o or leak_f
    camp_unrun = any(x is None for x in (rc_c, rc_o, rc_f))
    unfuzzed_refused = is_unfuzzed_target_refused(rc_o, rep_o)
    camp_observed = dict(
        corpus=rep_c,
        unfuzzed_target_refused=unfuzzed_refused,
        omit_control=rep_o,
        campaign=rep_f,
    )
    camp_status = (
        "failed"
        if camp_leaked
        else "did-not-run"
        if camp_unrun
        else "passed"
        if (rc_c == 0 and rc_f == 0 and isinstance(rep_c, dict) and isinstance(rep_f, dict) and unfuzzed_refused)
        else "failed"
    )
    events.append(
        dict(
            cell="fuzz/handle_ops-campaign",
            command=camp_cmd,
            elapsed_ms=el_c + el_o + el_f,
            returncode=0 if camp_status == "passed" else 1 if camp_status == "failed" else 2,
            leaked_canary=camp_leaked,
            subject_digest=base.digest(camp_observed),
            observed=camp_observed,
            result=camp_status,
        )
    )
    if camp_status == "did-not-run":
        unrun.append("fuzz/handle_ops-campaign")
    else:
        cells.append(
            dict(
                scope="fuzz",
                name="handle_ops-campaign",
                producer=CAMPAIGN_PRODUCER,
                run=run_id,
                tree=full_tree,
                status=camp_status,
                leaked_canary=camp_leaked,
                observed=camp_observed,
                binaries={"fuzz": records["fuzz"]},
                replay=" ".join(camp_cmd),
            )
        )

    mismatches = match_inventory(cells, trees, runs, args.seed, args.iterations)
    events.append(
        dict(
            cell="inventory",
            observed=dict(cells=cells),
            result="matched" if not mismatches else "mismatch",
            first_mismatch=mismatches[0] if mismatches else None,
            mismatches=mismatches,
        )
    )

    # Live substitution controls: offering readiness/LAB.09 for any product or fuzz cell must fail.
    controls: dict[str, bool] = {}
    donor = next((c for c in cells if (c["scope"], c["name"]) == ("readiness", "LAB.09")), None)
    for label, target in (
        ("readiness-for-frm01", ("product", "FRM.01")),
        ("readiness-for-nuc01", ("product", "NUC.01")),
        ("readiness-for-boot-info-efi", ("fuzz", "boot_info-efi")),
        ("readiness-for-handle-ops-campaign", ("fuzz", "handle_ops-campaign")),
    ):
        swapped = [c for c in cells if (c["scope"], c["name"]) != target]
        if donor is not None:
            swapped.append(dict(donor, scope=target[0], name=target[1]))
        codes = [(m["code"], m["scope"], m["name"]) for m in match_inventory(swapped, trees, runs, args.seed, args.iterations)]
        controls[label] = donor is not None and ("ReadinessSubstituted", *target) in codes
        events.append(
            dict(
                cell=f"substitution/{label}",
                observed=codes,
                result="rejected" if controls[label] else "accepted",
            )
        )

    # Fresh-process deterministic replays and single-event perturbation controls.
    replays: list[dict[str, object]] = [
        run_fresh_replay(corpus_cmd, canary, timeout=120),
        run_fresh_replay(camp_cmd, canary, timeout=300),
        run_fresh_replay(efi_replay_cmd, canary, timeout=180),
    ]

    perturbed_efi = [
        dict(c, observed=dict(c.get("observed") or {}, divergences=1))
        if (c["scope"], c["name"]) == ("fuzz", "boot_info-efi")
        else c
        for c in cells
    ]
    first_efi = next(iter(match_inventory(perturbed_efi, trees, runs, args.seed, args.iterations)), None)
    replays.append(
        dict(
            command=["perturb", "fuzz/boot_info-efi reports one divergence"],
            identical=(
                first_efi is not None
                and (first_efi["code"], first_efi["scope"], first_efi["name"])
                == ("FailedResult", "fuzz", "boot_info-efi")
                and "divergences=1" in str(first_efi.get("observed"))
                and canary not in json.dumps(first_efi)
            ),
            first_difference=first_efi,
        )
    )

    perturbed_nuc = [
        dict(c, cases_passed=0, cases_total=0)
        if (c["scope"], c["name"]) == ("product", "NUC.01")
        else c
        for c in cells
    ]
    first_nuc = next(iter(match_inventory(perturbed_nuc, trees, runs, args.seed, args.iterations)), None)
    replays.append(
        dict(
            command=["perturb", "product/NUC.01 zero executed cases"],
            identical=(
                first_nuc is not None
                and (first_nuc["code"], first_nuc["scope"], first_nuc["name"])
                == ("EmptyResult", "product", "NUC.01")
                and canary not in json.dumps(first_nuc)
            ),
            first_difference=first_nuc,
        )
    )

    for rep in replays:
        events.append(dict(cell="replay", observed=rep, result="passed" if rep["identical"] else "failed"))

    for step, ev in enumerate(events, start=1):
        ev.update(run=run_id, attempt=1, step=step, tree=full_tree)
    events_path = out_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True, default=str) + "\n")

    leaked_any = any(bool(ev.get("leaked_canary")) for ev in events) or canary in events_path.read_text(encoding="utf-8")
    failures = (
        [f"{m['code']} {m['scope']} {m['name']}" for m in mismatches]
        + [str(e["cell"]) for e in events if e.get("result") == "failed"]
        + [f"substitution accepted: {label}" for label, ok in controls.items() if not ok]
        + (["canary leaked into logs"] if leaked_any else [])
    )
    status, rc = ("failed", 1) if failures else ("did-not-run", 2) if unrun else ("passed", 0)

    fixture_paths = (
        Path(__file__).resolve(),
        Path(frm01_int.__file__).resolve(),
        Path(base.__file__).resolve(),
        ROOT / READINESS,
        ROOT / PRODUCTS["NUC.01"],
    )
    print(
        json.dumps(
            dict(
                status=status,
                run=run_id,
                tree=full_tree,
                target=f"{platform.machine()}-{platform.system().lower()}",
                embedding="Simulated+Native",
                evidence_class="Simulated+Native+Static",
                cells_expected=len(EXPECTED),
                cells_matched=len(EXPECTED) - len({(m["scope"], m["name"]) for m in mismatches}),
                efi_cases_compared=efi_observed["total_cases"],
                seed=args.seed,
                iterations=args.iterations,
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
                    ["python3", "-IB", "scripts/test_lab09_integration.py", *(argv if argv is not None else sys.argv[1:])]
                ),
                events_path=str(events_path),
            ),
            indent=2,
            sort_keys=True,
            default=str,
        )
    )
    return rc


def _inventory(seed: int = 133742, iterations: int = 128) -> tuple[list[dict], set[str], set[str]]:
    tree = "c" * 40
    cells: list[dict] = []
    for (scope, name), producer in EXPECTED.items():
        cell: dict[str, object] = dict(
            scope=scope,
            name=name,
            producer=producer,
            run="r1",
            tree=tree,
            status="passed",
            leaked_canary=False,
            binaries={"fuzz": dict(stale=False)},
            replay=f"replay {scope}/{name}",
        )
        if scope == "readiness":
            cell.update(
                cases_passed=29,
                cases_total=29,
                observed=dict(invalid_terminals=False, failures=[], unrun=[]),
            )
        elif name == "FRM.01":
            cell.update(
                cases_passed=5,
                cases_total=5,
                gaps=[],
                observed=dict(mismatches=[], substitutions_rejected={"readiness-for-frm02": True}),
            )
        elif name == "NUC.01":
            cell.update(cases_passed=13, cases_total=13, gaps=[], observed={})
        elif name == "boot_info-efi":
            cell["observed"] = dict(
                divergences=0,
                legacy_substitution_refused=True,
                layouts={
                    key: dict(
                        status="passed",
                        target="fos-boot",
                        cases_run=EXPECTED_EFI_CASES_PER_LAYOUT,
                        accepted=895,
                        rejected=EXPECTED_EFI_CASES_PER_LAYOUT - 895,
                    )
                    for key in LAYOUT_KEYS
                },
            )
        elif name == "handle_ops-campaign":
            cell["observed"] = dict(
                unfuzzed_target_refused=True,
                corpus=dict(
                    status="passed",
                    cases_run=5,
                    mismatches=[],
                    coverage=dict(targets_total=2, targets_covered=2, unfuzzed_targets=[]),
                ),
                campaign=dict(
                    status="passed",
                    seed=seed,
                    iterations=iterations,
                    campaign_digest="d" * 64,
                    boot_info=dict(inputs=iterations + 2, branches_hit=8, branches_total=12),
                    handle_ops=dict(inputs=iterations + 1, branches_hit=9, branches_total=12),
                ),
            )
        cells.append(cell)
    return cells, {tree}, {"r1"}


def _find(cells: list[dict], scope: str, name: str) -> int:
    return next(i for i, c in enumerate(cells) if (c["scope"], c["name"]) == (scope, name))


class Lab09IntegrationUnitTests(unittest.TestCase):
    def codes(
        self,
        cells: list[dict],
        trees: set[str],
        runs: set[str],
        seed: int = 133742,
        iterations: int = 128,
    ) -> list[tuple]:
        return [(m["code"], m["scope"], m["name"]) for m in match_inventory(cells, trees, runs, seed, iterations)]

    def test_complete_current_inventory_matches(self) -> None:
        self.assertEqual(self.codes(*_inventory()), [])
        self.assertEqual(len(EXPECTED), 5)

    def test_missing_and_duplicate_identities_are_named(self) -> None:
        cells, trees, runs = _inventory()
        del cells[_find(cells, "product", "NUC.01")]
        cells.append(dict(cells[_find(cells, "fuzz", "boot_info-efi")]))
        self.assertEqual(
            self.codes(cells, trees, runs),
            [("MissingResult", "product", "NUC.01"), ("DuplicateResult", "fuzz", "boot_info-efi")],
        )

    def test_readiness_receipt_cannot_stand_for_product_or_fuzz_cells(self) -> None:
        for target in (
            ("product", "FRM.01"),
            ("product", "NUC.01"),
            ("fuzz", "boot_info-efi"),
            ("fuzz", "handle_ops-campaign"),
        ):
            cells, trees, runs = _inventory()
            donor = cells[_find(cells, "readiness", "LAB.09")]
            cells[_find(cells, *target)] = dict(donor, scope=target[0], name=target[1])
            self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", *target)])

    def test_stale_tree_run_unbound_and_binary_are_named(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.01")]["tree"] = "e" * 40
        cells[_find(cells, "product", "NUC.01")]["tree"] = "unbound"
        cells[_find(cells, "readiness", "LAB.09")]["run"] = "r0"
        cells[_find(cells, "fuzz", "handle_ops-campaign")]["binaries"] = {"fuzz": dict(stale=True)}
        self.assertEqual(
            self.codes(cells, trees | {"unbound"}, runs),
            [
                ("StaleResult", "readiness", "LAB.09"),
                ("StaleResult", "product", "FRM.01"),
                ("StaleResult", "product", "NUC.01"),
                ("StaleBinary", "fuzz", "handle_ops-campaign"),
            ],
        )
        # Empty/omitted binaries dict and unhashable identity/tree fields must fail closed cleanly.
        for bad_bins in (None, {}):
            c_bin, t_bin, r_bin = _inventory()
            c_bin[_find(c_bin, "product", "FRM.01")]["binaries"] = bad_bins
            self.assertEqual(self.codes(c_bin, t_bin, r_bin), [("StaleBinary", "product", "FRM.01")])
        c_unh, t_unh, r_unh = _inventory()
        c_unh.append(dict(c_unh[0], scope=["bad"], name="x"))
        c_unh[_find(c_unh, "product", "NUC.01")]["tree"] = ["bad-tree"]
        codes_unh = self.codes(c_unh, t_unh, r_unh)
        self.assertIn(("StaleResult", "product", "NUC.01"), codes_unh)
        self.assertIn(("ForeignCell", ["bad"], "x"), codes_unh)

    def test_foreign_wrong_producer_failed_and_empty_cells_never_pass(self) -> None:
        cells, trees, runs = _inventory()
        cells.append(dict(cells[0], scope="fuzz", name="extra-target"))
        cells[_find(cells, "fuzz", "boot_info-efi")]["producer"] = CAMPAIGN_PRODUCER
        cells[_find(cells, "readiness", "LAB.09")]["status"] = "failed"
        cells[_find(cells, "product", "NUC.01")].update(cases_passed=0, cases_total=0)
        self.assertEqual(
            self.codes(cells, trees, runs),
            [
                ("FailedResult", "readiness", "LAB.09"),
                ("EmptyResult", "product", "NUC.01"),
                ("WrongProducer", "fuzz", "boot_info-efi"),
                ("ForeignCell", "fuzz", "extra-target"),
            ],
        )

    def test_efi_fuzz_requires_all_three_layouts_zero_divergences_and_legacy_refusal(self) -> None:
        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "boot_info-efi")
        cells[idx]["observed"] = dict(cells[idx]["observed"], divergences=1)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "boot_info-efi")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "boot_info-efi")
        obs_no_div = dict(cells[idx]["observed"])
        obs_no_div.pop("divergences", None)
        cells[idx]["observed"] = obs_no_div
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "boot_info-efi")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "boot_info-efi")
        cells[idx]["observed"] = dict(cells[idx]["observed"], divergences=False)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "boot_info-efi")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "boot_info-efi")
        cells[idx]["observed"] = dict(cells[idx]["observed"], legacy_substitution_refused=False)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "boot_info-efi")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "boot_info-efi")
        layouts = dict(cells[idx]["observed"]["layouts"])
        del layouts["aarch64/16384"]
        cells[idx]["observed"] = dict(cells[idx]["observed"], layouts=layouts)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "boot_info-efi")])

    def test_handle_ops_campaign_requires_coverage_denominators_and_unfuzzed_refusal(self) -> None:
        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "handle_ops-campaign")
        cells[idx]["observed"] = dict(cells[idx]["observed"], unfuzzed_target_refused=False)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "handle_ops-campaign")])

        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "handle_ops-campaign")
        camp = dict(cells[idx]["observed"]["campaign"], handle_ops=dict(inputs=129, branches_hit=0, branches_total=12))
        cells[idx]["observed"] = dict(cells[idx]["observed"], campaign=camp)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "handle_ops-campaign")])

    def test_canary_leak_fails_cell_even_when_status_is_passed(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.01")]["leaked_canary"] = True
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "product", "FRM.01")])

        cells_empty, trees_e, runs_e = _inventory()
        cells_empty[_find(cells_empty, "readiness", "LAB.09")]["observed"] = {}
        self.assertEqual(self.codes(cells_empty, trees_e, runs_e), [("FailedResult", "readiness", "LAB.09")])

        cells_str, trees_s, runs_s = _inventory()
        cells_str[_find(cells_str, "product", "FRM.01")]["observed"] = dict(
            mismatches=[], substitutions_rejected={"readiness-for-frm02": "false"}
        )
        self.assertEqual(self.codes(cells_str, trees_s, runs_s), [("FailedResult", "product", "FRM.01")])

    def test_all_zero_campaign_digest_and_non_string_run_fail_closed(self) -> None:
        cells, trees, runs = _inventory()
        idx = _find(cells, "fuzz", "handle_ops-campaign")
        camp = dict(cells[idx]["observed"]["campaign"], campaign_digest="0" * 64)
        cells[idx]["observed"] = dict(cells[idx]["observed"], campaign=camp)
        self.assertEqual(self.codes(cells, trees, runs), [("FailedResult", "fuzz", "handle_ops-campaign")])

        cells2, trees2, runs2 = _inventory()
        cells2[_find(cells2, "product", "NUC.01")]["run"] = ""
        self.assertEqual(self.codes(cells2, trees2, runs2 | {""}), [("StaleResult", "product", "NUC.01")])

    def test_legacy_and_unfuzzed_refusal_helpers_reject_bool_step_and_string_targets(self) -> None:
        good2 = {"code": "LoaderDivergence", "step": 2}
        good1 = {"code": "LoaderDivergence", "step": 1}
        self.assertTrue(is_legacy_substitution_refused(1, good2, 1, good1))
        self.assertFalse(is_legacy_substitution_refused(1, good2, 1, {"code": "LoaderDivergence", "step": True}))
        self.assertTrue(is_unfuzzed_target_refused(1, {"status": "failed", "coverage": {"unfuzzed_targets": ["handle_ops"]}}))
        self.assertFalse(is_unfuzzed_target_refused(1, {"status": "failed", "coverage": {"unfuzzed_targets": "handle_ops"}}))
        self.assertFalse(is_unfuzzed_target_refused(1, {"status": "failed", "coverage": ["bad"]}))

    def test_run_cli_detects_canary_leak_on_timeout_and_handles_oserror(self) -> None:
        from unittest import mock

        canary = "CANARY_TEST_123"
        timeout_exc = subprocess.TimeoutExpired(["x"], 1, output=b"leaked " + canary.encode(), stderr=b"")
        with mock.patch.object(subprocess, "run", side_effect=timeout_exc):
            rc, parsed, _, leaked, _ = run_cli(["x"], canary, timeout=1)
        self.assertEqual(rc, 124)
        self.assertIsNone(parsed)
        self.assertTrue(leaked)

        # JSON-escaped canary (\u0043...) must also trigger canary detection and redact output.
        escaped = b'{"msg":"\\u0043ANARY_TEST_123"}'
        with mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 0, stdout=escaped, stderr=b"")
        ):
            rc_e, parsed_e, raw_e, leaked_e, _ = run_cli(["x"], canary, timeout=1)
        self.assertEqual((rc_e, parsed_e, raw_e, leaked_e), (0, None, b"", True))

        rc2, parsed2, raw2, leaked2, _ = run_cli(["/nonexistent/fos-missing-bin-xyz"], canary, timeout=1)
        self.assertEqual((rc2, parsed2, raw2, leaked2), (None, None, b"", False))


if __name__ == "__main__":
    sys.exit(main())
