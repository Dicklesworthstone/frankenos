#!/usr/bin/env python3
"""LAB.04 G0 integration (fos-qbl): kernel oracles checked against fos-reference and Nucleus.

Subjects, from fos-qbl: FRM.18 (fos-frame-sync, which the Nucleus crates build on), NUC.01
(objects, handles, rights) and NUC.02 (regions, obligations, budgets). Each contributes a
product cell: its own G0 harness, run here in a fresh process on the Simulated embedding.

The G0 oracle classes are Ownership, Rights, Authority, Quiescence, Settlement and Budget.
Each needs two cells, one per side: a seeded defect caught by `fos_lab::oracle::check`
against fos-reference first, then against Nucleus. The reference side comes from the LAB.04
readiness rows (scripts/test_lab04_e2e.py). Ownership comes instead from the rehome control in
crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs, the only G0 reference control seeding it.
The Nucleus side comes from `fos-refine hand-worked`, which runs the same oracle over Nucleus
state. A clean cell requires the objects-v1 differential against Nucleus to report zero
divergences and zero oracle faults over every step.

The matcher accepts exactly one current cell per identity and names every missing, duplicate,
foreign, stale, empty, failed or substituted cell. The run checks itself in two ways. A
reference detection offered as the Nucleus detection must be rejected, and so must the
readiness receipt offered as NUC.02's product. Two fixed rows are replayed in fresh processes
and must match byte for byte. A perturbed copy of the Nucleus result must be named as missing.

Prerequisites: the fos-frame-sync, fos-nucleus-object, fos-nucleus-region, fos-refine and
fos-oracle-readiness CLIs, plus the lab04_lab11 test harness, all built from this tree. A
binary older than its sources is stale. Invocation:
`python3 scripts/test_lab04_integration.py [--unit] [--seeds N] --oracle-tests-bin PATH
[--frame-sync-bin PATH] [--object-bin PATH] [--region-bin PATH] [--refine-bin PATH]
[--oracle-bin PATH]`. Each run writes events.jsonl under BIG_SCRATCH, never the checkout,
and keeps it for replay. Nothing else needs tearing down.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every cell matched, both substitutions were rejected, both replays matched)
  1 = failed (a mismatch, a failed subject, an accepted substitution or a replay difference)
  2 = did-not-run (a missing binary or a harness that could not run)
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lab10_integration as base  # noqa: E402

ROOT = base.ROOT
DEBUG = base.DEBUG
CLASSES = ("Ownership", "Rights", "Authority", "Quiescence", "Settlement", "Budget")
PRODUCTS = ("FRM.18", "NUC.01", "NUC.02")
READINESS = "scripts/test_lab04_e2e.py"
ORACLE_TESTS = "crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs"
OWNERSHIP_TEST = "fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls"
HAND_WORKED = "fos-refine hand-worked"
OBJECTS_V1 = "fos-refine objects-v1"
STEPS_PER_SEED = 64
REFERENCE_PRODUCERS = (READINESS, ORACLE_TESTS)
ORACLE_SOURCE = ROOT / "crates/lab/fos-lab/src/oracle.rs"
EXPECTED: dict[tuple[str, str], tuple[str, ...]] = {
    **{("product", s): (str(base.SUBJECTS[s]["producer"]),) for s in PRODUCTS},
    **{("reference", c): REFERENCE_PRODUCERS for c in CLASSES},
    **{("nucleus", c): (HAND_WORKED,) for c in CLASSES},
    ("nucleus", "clean"): (OBJECTS_V1,),
}


def match_inventory(cells: list[dict], trees: set[str], runs: set[str]) -> list[dict[str, object]]:
    """Return every mismatch in inventory order; an empty list is a match."""
    out: list[dict[str, object]] = []
    valid_trees = {t for t in trees if isinstance(t, str) and t and t != "unbound"}
    valid_runs = {r for r in runs if isinstance(r, str) and r}

    def bad(code: str, cell: dict, expected: object, observed: object) -> None:
        out.append(dict(code=code, scope=cell.get("scope"), name=cell.get("name"),
                        expected=expected, observed=observed, replay=cell.get("replay")))

    counts: Counter = Counter()
    for cell in cells:
        if not isinstance(cell, dict):
            out.append(dict(code="ForeignCell", scope=None, name=None,
                            expected="cell dict", observed=type(cell).__name__, replay=None))
            continue
        scope, name = cell.get("scope"), cell.get("name")
        if not isinstance(scope, str) or not isinstance(name, str):
            out.append(dict(code="ForeignCell", scope=scope if isinstance(scope, str) else None,
                            name=name if isinstance(name, str) else None,
                            expected="an identity in the frozen inventory",
                            observed=f"{type(scope).__name__} {type(name).__name__}",
                            replay=cell.get("replay")))
            continue
        identity = (scope, name)
        producers = EXPECTED.get(identity)
        if producers is None:
            bad("ForeignCell", cell, "an identity in the frozen inventory", f"{identity[0]} {identity[1]}")
            continue
        counts[identity] += 1
        producer = cell.get("producer")
        if producer not in producers:
            # A reference-side result can never stand for a product or a Nucleus result.
            code = "ReadinessSubstituted" if producer in REFERENCE_PRODUCERS else "WrongProducer"
            bad(code, cell, list(producers), producer)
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
            bad("StaleBinary", cell, "non-empty binaries metadata dict",
                "empty" if isinstance(binaries, dict) else type(binaries).__name__)
            continue
        stale = sorted(
            bname for bname, rec in binaries.items()
            if not isinstance(rec, dict) or rec.get("stale") is not False
        )
        if stale:
            bad("StaleBinary", cell, "binaries built after their sources", stale)
            continue
        if cell.get("status") != "passed":
            bad("FailedResult", cell, "passed", cell.get("status"))
            continue
        if identity[0] == "product":
            passed, total = cell.get("cases_passed"), cell.get("cases_total")
            gaps = cell.get("gaps")
            if (type(passed) is not int or type(total) is not int or passed < 1
                    or passed != total or gaps not in (None, [])):
                empty = type(passed) is not int or passed <= 0
                bad("EmptyResult" if empty else "FailedResult", cell,
                    "every case passed, at least one, no gaps", f"{passed}/{total} gaps={gaps}")
    for identity in EXPECTED:
        n = counts[identity]
        if n != 1:
            out.append(dict(code="MissingResult" if n == 0 else "DuplicateResult", scope=identity[0],
                            name=identity[1], expected=1, observed=n, replay=None))
    order = {identity: i for i, identity in enumerate(EXPECTED)}
    out.sort(key=lambda m: order.get((m["scope"], m["name"]), len(order)))
    return out


def readiness_detections(events: list[dict]) -> dict[str, list[str]]:
    """Map each oracle class to the readiness cases whose seeded control caught it."""
    found: dict[str, list[str]] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        observed = event.get("observed")
        if (
            not isinstance(observed, dict)
            or event.get("status", "passed") != "passed"
            or event.get("first_divergence") is not None
            or event.get("leaked_canary")
            or observed.get("status", "passed") != "passed"
        ):
            continue
        controls = observed.get("controls")
        if controls is not None and not isinstance(controls, list):
            continue
        rows = controls if isinstance(controls, list) else [observed]
        case_name = event.get("case")
        if not isinstance(case_name, str) or not case_name:
            continue
        for control in rows:
            if isinstance(control, dict) and control.get("detected") is True and isinstance(control.get("observed_fault"), str):
                for fault in control["observed_fault"].split("|"):
                    if fault:
                        found.setdefault(fault, []).append(case_name)
    return found


def reference_cells(summary: dict, events: list[dict], context: dict) -> list[dict]:
    found = readiness_detections(events)
    cells = []
    for fault in CLASSES:
        if fault in found:
            cells.append(dict(context, scope="reference", name=fault, producer=READINESS,
                              run=summary.get("run"), status="passed" if summary.get("status") == "passed"
                              else "failed", cases=sorted(set(found[fault])),
                              replay=f"python3 -IB {READINESS} --bin <fos-oracle-readiness>"))
    return cells


def nucleus_cells(report: dict | None, context: dict) -> list[dict]:
    """One cell per class `fos-refine hand-worked` reports caught against Nucleus."""
    if not isinstance(report, dict) or report.get("check") != "hand-worked-diff":
        return []
    status = "passed" if report.get("status") == "passed" else "failed"
    raw_caught = report.get("seeded_faults_caught")
    if not isinstance(raw_caught, list) or not all(isinstance(x, str) for x in raw_caught):
        return []
    caught = set(raw_caught)
    return [dict(context, scope="nucleus", name=fault, producer=HAND_WORKED, status=status)
            for fault in CLASSES if fault in caught]


def clean_cell(report: dict | None, seeds: int, context: dict) -> list[dict]:
    if not isinstance(report, dict) or report.get("check") != "objects-v1-diff":
        return []
    clean = (
        type(seeds) is int and seeds >= 1
        and report.get("status") == "passed"
        and type(report.get("divergences")) is int and report.get("divergences") == 0
        and type(report.get("oracle_faults")) is int and report.get("oracle_faults") == 0
        and type(report.get("seeds")) is int and report.get("seeds") == seeds
        and type(report.get("total_steps")) is int and report.get("total_steps") == seeds * STEPS_PER_SEED
    )
    return [dict(context, scope="nucleus", name="clean", producer=OBJECTS_V1,
                 status="passed" if clean else "failed",
                 observed={k: report.get(k) for k in ("seeds", "total_steps", "divergences", "oracle_faults")})]


def oracle_classes(text: str) -> list[str]:
    """The variants of `fos_lab::oracle::Fault`, read from its source rather than restated."""
    body = re.search(r"^pub enum Fault \{\n(.*?)^\}", text, re.M | re.S)
    if body is None:
        raise ValueError("oracle Fault enum not found")
    return re.findall(r"^    ([A-Z]\w*)", body[1], re.M)


def uncounted(text: str, reference: set[str], nucleus: set[str]) -> dict[str, dict[str, bool]]:
    """Oracle classes outside the G0 inventory are reported, never counted, with where each was seeded."""
    variants = oracle_classes(text)
    if not set(CLASSES) <= set(variants):
        raise ValueError(f"G0 classes missing from the oracle: {sorted(set(CLASSES) - set(variants))}")
    return {name: dict(reference=name in reference, nucleus=name in nucleus)
            for name in variants if name not in CLASSES}


def run_cli(cmd: list[str], timeout: int = 900) -> tuple[int | None, dict | None, bytes, int]:
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, None, b"", int((time.monotonic() - started) * 1000)
    except OSError:
        return None, None, b"", int((time.monotonic() - started) * 1000)
    try:
        report = base._strict_json_loads(proc.stdout)
    except (ValueError, UnicodeDecodeError, RecursionError):
        report = None
    elapsed = int((time.monotonic() - started) * 1000)
    return proc.returncode, report if isinstance(report, dict) else None, proc.stdout, elapsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.04 G0 integration with FRM.18, NUC.01 and NUC.02 (fos-qbl)")
    parser.add_argument("--unit", action="store_true", help="run the inventory matcher unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--seeds", type=int, default=16384, help="objects-v1 seeds for the clean Nucleus cell")
    parser.add_argument("--frame-sync-bin", type=Path, default=DEBUG / "fos-frame-sync")
    parser.add_argument("--object-bin", type=Path, default=DEBUG / "fos-nucleus-object")
    parser.add_argument("--region-bin", type=Path, default=DEBUG / "fos-nucleus-region")
    parser.add_argument("--refine-bin", type=Path, default=DEBUG / "fos-refine")
    parser.add_argument("--oracle-bin", type=Path, default=DEBUG / "fos-oracle-readiness")
    parser.add_argument("--oracle-tests-bin", type=Path, help="compiled lab04_lab11 test harness")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab04IntegrationUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    run_id = f"lab04-int-{uuid.uuid4().hex[:8]}"
    bins = {"frame-sync": args.frame_sync_bin, "object": args.object_bin, "region": args.region_bin,
            "refine": args.refine_bin, "oracle": args.oracle_bin, "oracle-tests": args.oracle_tests_bin}
    missing = sorted(name for name, p in bins.items() if p is None or not p.is_file())
    if missing or args.seeds < 1:
        print(json.dumps(dict(status="did-not-run", run=run_id,
                              error=f"binary not found: {missing}" if missing else "seeds must be positive"), indent=2, allow_nan=False))
        return 2
    out_dir = base.scratch_dir(run_id, "lab04-integration")
    trees = base.tree_identities()
    full_tree = base.git("rev-parse", "HEAD^{tree}")
    crates = {"frame-sync": ["crates/frame/fos-frame-sync"], "object": ["crates/nucleus/fos-nucleus-object"],
              "region": ["crates/nucleus/fos-nucleus-region"], "refine": ["crates/lab/fos-refine"],
              "oracle": ["crates/lab/fos-oracle-readiness"], "oracle-tests": ["crates/lab/fos-oracle-readiness"]}
    records = {name: base.binary_record(path.resolve(), [ROOT / c for c in crates[name]]) for name, path in bins.items()}
    test_source = (ROOT / ORACLE_TESTS).stat().st_mtime
    records["oracle-tests"]["stale"] |= bins["oracle-tests"].stat().st_mtime < test_source

    events: list[dict] = []
    cells: list[dict] = []
    runs: set[str] = {run_id}
    unrun: list[str] = []
    commands = {
        "FRM.18": (["python3", "-IB", "scripts/test_frm18_e2e.py", "--lane", "cli-controls",
                    "--bin", str(bins["frame-sync"])], ["frame-sync"]),
        "NUC.01": (["python3", "-IB", "scripts/test_nuc01_e2e.py", "--lane", "simulated",
                    "--bin", str(bins["object"])], ["object"]),
        "NUC.02": (["python3", "-IB", "scripts/test_nuc02_e2e.py", "--lane", "simulated", "--scope", "all",
                    "--seeds", str(args.seeds), "--region-bin", str(bins["region"]),
                    "--refine-bin", str(bins["refine"])], ["region", "refine"]),
    }
    for subject, (cmd, used) in commands.items():
        rc, summary, stderr, elapsed = base.run_json(cmd, timeout=1800)
        res = (
            "did-not-run"
            if (rc == 2 or rc is None)
            else ("failed" if (rc != 0 or summary is None) else summary.get("status", "failed"))
        )
        events.append(dict(cell=f"product/{subject}", command=cmd, elapsed_ms=elapsed, returncode=rc,
                           subject_digest=base.digest(summary) if summary else None, observed=summary,
                           stderr_tail=stderr, result=res))
        if rc == 2 or rc is None:
            unrun.append(subject)
            continue
        if summary is None:
            continue
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        cell = base.product_cell(subject, summary, {name: records[name] for name in used}, cmd)
        cell.update(scope="product", name=subject)
        if rc != 0:
            cell["status"] = "failed"
        cells.append(cell)

    ready_events_path = out_dir / "lab04-readiness-events.jsonl"
    ready_cmd = ["python3", "-IB", READINESS, "--bin", str(bins["oracle"]), "--tree", full_tree or "unbound",
                 "--events", str(ready_events_path)]
    rc, summary, stderr, elapsed = base.run_json(ready_cmd, timeout=900)
    ready_events = []
    ready_corrupt = False
    if ready_events_path.is_symlink():
        ready_corrupt = True
    elif ready_events_path.is_file():
        try:
            ready_events = [
                base._strict_json_loads(line)
                for line in ready_events_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if not all(isinstance(ev, dict) for ev in ready_events):
                ready_corrupt = True
                ready_events = []
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            ready_corrupt = True
            ready_events = []
    res = (
        "did-not-run"
        if (rc == 2 or rc is None)
        else ("failed" if (rc != 0 or summary is None or ready_corrupt) else summary.get("status", "failed"))
    )
    events.append(dict(cell="reference/readiness", command=ready_cmd, elapsed_ms=elapsed, returncode=rc,
                       subject_digest=base.digest(summary) if summary else None, observed=summary,
                       stderr_tail=stderr, result=res))
    if rc == 2 or rc is None:
        unrun.append("LAB.04 readiness")
    elif summary is not None and not ready_corrupt:
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        context = dict(tree=summary.get("tree"), binaries={"oracle": records["oracle"]})
        ref_cells = reference_cells(summary, ready_events, context)
        if rc != 0:
            for c in ref_cells:
                c["status"] = "failed"
        cells.extend(ref_cells)

    own_cmd = [str(bins["oracle-tests"]), "--exact", OWNERSHIP_TEST, "--test-threads=1"]
    started = time.monotonic()
    try:
        proc = subprocess.run(own_cmd, cwd=ROOT, capture_output=True, text=True, timeout=600, check=False)
        own_rc: int | None = proc.returncode
        own_ok = proc.returncode == 0 and "test result: ok. 1 passed; 0 failed; 0 ignored;" in proc.stdout
        own_obs = proc.stdout.strip().splitlines()[-1:]
    except subprocess.TimeoutExpired:
        own_rc, own_ok, own_obs = 124, False, ["timed out"]
    except OSError as exc:
        own_rc, own_ok, own_obs = None, False, [f"unavailable: {type(exc).__name__}"]
    own_res = "did-not-run" if own_rc is None else ("passed" if own_ok else "failed")
    events.append(dict(cell="reference/Ownership", command=own_cmd, returncode=own_rc,
                       elapsed_ms=int((time.monotonic() - started) * 1000),
                       observed=own_obs, result=own_res))
    if own_rc is None:
        unrun.append("reference/Ownership")
    else:
        cells.append(dict(scope="reference", name="Ownership", producer=ORACLE_TESTS, run=run_id, tree=full_tree,
                          status="passed" if own_ok else "failed", binaries={"oracle-tests": records["oracle-tests"]},
                          replay=" ".join(own_cmd)))

    context = dict(run=run_id, tree=full_tree, binaries={"refine": records["refine"]})
    hand_cmd = [str(bins["refine"]), "hand-worked"]
    rc, report, raw, elapsed = run_cli(hand_cmd)
    hand_res = (
        "did-not-run"
        if rc is None
        else ("failed" if (rc != 0 or report is None) else report.get("status", "failed"))
    )
    events.append(dict(cell="nucleus/hand-worked", command=hand_cmd, returncode=rc, elapsed_ms=elapsed,
                       subject_digest=base.sha256_bytes(raw), result=hand_res,
                       observed={k: (report or {}).get(k) for k in ("check", "status", "page_sizes",
                                                                    "seeded_faults_caught")}))
    if rc is None:
        unrun.append(HAND_WORKED)
    nuc_cells = nucleus_cells(report, dict(context, replay=" ".join(hand_cmd)))
    if rc != 0:
        for c in nuc_cells:
            c["status"] = "failed"
    cells.extend(nuc_cells)
    clean_cmd = [str(bins["refine"]), "objects-v1", str(args.seeds), "4096"]
    rc, clean_report, _, elapsed = run_cli(clean_cmd)
    clean_res = (
        "did-not-run"
        if rc is None
        else ("failed" if (rc != 0 or clean_report is None) else clean_report.get("status", "failed"))
    )
    events.append(dict(cell="nucleus/clean", command=clean_cmd, returncode=rc, elapsed_ms=elapsed,
                       result=clean_res,
                       observed={k: (clean_report or {}).get(k) for k in ("seeds", "total_steps", "divergences",
                                                                          "oracle_faults")}))
    if rc is None:
        unrun.append(OBJECTS_V1)
    c_cells = clean_cell(clean_report, args.seeds, dict(context, replay=" ".join(clean_cmd)))
    if rc != 0:
        for c in c_cells:
            c["status"] = "failed"
    cells.extend(c_cells)

    mismatches = match_inventory(cells, trees, runs)
    raw_caught = (report or {}).get("seeded_faults_caught")
    nuc_caught = set(raw_caught) if isinstance(raw_caught, list) and all(isinstance(x, str) for x in raw_caught) else set()
    outside = uncounted(ORACLE_SOURCE.read_text(encoding="utf-8"), set(readiness_detections(ready_events)), nuc_caught)
    events.append(dict(cell="uncounted", observed=outside, result="reported"))
    events.append(dict(cell="inventory", observed=dict(cells=cells), result="matched" if not mismatches else "mismatch",
                       first_mismatch=mismatches[0] if mismatches else None, mismatches=mismatches))

    # A reference detection cannot stand for the Nucleus one, nor a readiness receipt for a product.
    controls = {}
    for label, (target, donor) in {"reference-for-nucleus": (("nucleus", "Budget"), ("reference", "Budget")),
                                   "readiness-for-product": (("product", "NUC.02"), ("reference", "Settlement"))}.items():
        source = next((c for c in cells if (c["scope"], c["name"]) == donor), None)
        swapped = [c for c in cells if (c["scope"], c["name"]) != target]
        if source is not None:
            swapped.append(dict(source, scope=target[0], name=target[1]))
        codes = [(m["code"], m["scope"], m["name"]) for m in match_inventory(swapped, trees, runs)]
        controls[label] = source is not None and ("ReadinessSubstituted", *target) in codes
        events.append(dict(cell=f"substitution/{label}", observed=codes,
                           result="rejected" if controls[label] else "accepted"))

    # Replay two fixed rows in fresh processes; perturbing the Nucleus result must be named.
    replays = []
    for cmd in (hand_cmd, [str(bins["oracle"]), "lab04-row", "fos-1iq", "--page-size", "4096"]):
        try:
            outs = [subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=600, check=False) for _ in range(2)]
            replays.append(dict(
                command=cmd,
                identical=(
                    outs[0].stdout == outs[1].stdout
                    and outs[0].returncode == outs[1].returncode == 0
                    and len(outs[0].stdout) > 0
                ),
                sha256=base.sha256_bytes(outs[0].stdout),
            ))
        except (subprocess.TimeoutExpired, OSError) as exc:
            replays.append(dict(command=cmd, identical=False, error=type(exc).__name__, sha256=base.sha256_bytes(b"")))
    caught_list = raw_caught if isinstance(raw_caught, list) else []
    perturbed = dict(report or {}, seeded_faults_caught=[f for f in caught_list if f != "Quiescence"])
    trial = [c for c in cells if c["scope"] != "nucleus" or c["name"] == "clean"]
    trial += nucleus_cells(perturbed, dict(context, replay=" ".join(hand_cmd)))
    first = next(iter(match_inventory(trial, trees, runs)), None)
    replays.append(dict(command=["perturb", "drop Quiescence from seeded_faults_caught"],
                        identical=first is not None and (first["code"], first["scope"], first["name"])
                        == ("MissingResult", "nucleus", "Quiescence"), first_difference=first))
    for rep in replays:
        events.append(dict(cell="replay", observed=rep, result="passed" if rep["identical"] else "failed"))

    for step, ev in enumerate(events, start=1):
        ev.update(run=run_id, attempt=1, step=step, tree=full_tree)
    events_path = out_dir / "events.jsonl"
    if events_path.is_symlink():
        raise OSError("refusing symlink events path")
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True, default=str, allow_nan=False) + "\n")

    failures = ([f"{m['code']} {m['scope']} {m['name']}" for m in mismatches]
                + [e["cell"] for e in events if e.get("result") == "failed"]
                + [f"substitution accepted: {label}" for label, ok in controls.items() if not ok])
    status, rc = (("failed", 1) if failures else ("did-not-run", 2) if unrun else ("passed", 0))
    print(json.dumps(dict(
        status=status, run=run_id, tree=full_tree, target=f"{platform.machine()}-{platform.system().lower()}",
        embedding="Simulated", evidence_class="Simulated+Differential", cells_expected=len(EXPECTED),
        cells_matched=len(EXPECTED) - len({(m["scope"], m["name"]) for m in mismatches}),
        mismatches=mismatches, first_mismatch=mismatches[0] if mismatches else None,
        substitutions_rejected=controls, uncounted=outside, replays=replays, unrun=unrun, failures=failures, binaries=records,
        fixture_sha256={str(p.relative_to(ROOT)): base.sha256_bytes(p.read_bytes())
                        for p in (Path(__file__).resolve(), Path(base.__file__).resolve(), ROOT / ORACLE_TESTS,
                                  ORACLE_SOURCE)},
        replay_command=" ".join(["python3", "-IB", "scripts/test_lab04_integration.py",
                                 *(argv if argv is not None else sys.argv[1:])]),
        events_path=str(events_path),
    ), indent=2, sort_keys=True, default=str, allow_nan=False))
    return rc


def _inventory() -> tuple[list[dict], set[str], set[str]]:
    cells = []
    for identity, producers in EXPECTED.items():
        cell = dict(scope=identity[0], name=identity[1], producer=producers[0], run="r1", tree="t" * 12,
                    status="passed", binaries={"bin": dict(stale=False)})
        if identity[0] == "product":
            cell.update(cases_passed=4, cases_total=4, gaps=[])
        cells.append(cell)
    return cells, {"t" * 12}, {"r1"}


def _find(cells: list[dict], scope: str, name: str) -> int:
    return next(i for i, c in enumerate(cells) if (c["scope"], c["name"]) == (scope, name))


class Lab04IntegrationUnitTests(unittest.TestCase):
    def codes(self, cells: list[dict], trees: set[str], runs: set[str]) -> list[tuple]:
        return [(m["code"], m["scope"], m["name"]) for m in match_inventory(cells, trees, runs)]

    def test_complete_current_inventory_matches(self) -> None:
        self.assertEqual(self.codes(*_inventory()), [])
        self.assertEqual(len(EXPECTED), 3 + 2 * len(CLASSES) + 1)

    def test_missing_nucleus_detection_is_named(self) -> None:
        cells, trees, runs = _inventory()
        del cells[_find(cells, "nucleus", "Quiescence")]
        self.assertEqual(self.codes(cells, trees, runs), [("MissingResult", "nucleus", "Quiescence")])

    def test_duplicate_identity_is_named(self) -> None:
        cells, trees, runs = _inventory()
        cells.append(dict(cells[_find(cells, "reference", "Rights")]))
        self.assertEqual(self.codes(cells, trees, runs), [("DuplicateResult", "reference", "Rights")])

    def test_reference_detection_cannot_stand_for_nucleus(self) -> None:
        cells, trees, runs = _inventory()
        donor = cells[_find(cells, "reference", "Budget")]
        cells[_find(cells, "nucleus", "Budget")] = dict(donor, scope="nucleus")
        self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", "nucleus", "Budget")])
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "NUC.02")] = dict(donor, scope="product", name="NUC.02")
        self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", "product", "NUC.02")])

    def test_stale_tree_run_and_binary_are_named(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "NUC.01")]["tree"] = "u" * 12
        cells[_find(cells, "reference", "Authority")]["run"] = "r0"
        cells[_find(cells, "nucleus", "clean")]["binaries"] = {"refine": dict(stale=True)}
        self.assertEqual(self.codes(cells, trees, runs), [("StaleResult", "product", "NUC.01"),
                                                          ("StaleResult", "reference", "Authority"),
                                                          ("StaleBinary", "nucleus", "clean")])
        cells_u, trees_u, runs_u = _inventory()
        cells_u[_find(cells_u, "product", "NUC.01")]["tree"] = "unbound"
        cells_u[_find(cells_u, "nucleus", "clean")]["binaries"] = {"refine": {}}
        self.assertEqual(self.codes(cells_u, trees_u | {"unbound"}, runs_u),
                         [("StaleResult", "product", "NUC.01"), ("StaleBinary", "nucleus", "clean")])
        # Empty or missing binaries metadata must fail closed as StaleBinary.
        cells_nb, trees_nb, runs_nb = _inventory()
        cells_nb[_find(cells_nb, "product", "NUC.01")]["binaries"] = {}
        cells_nb[_find(cells_nb, "nucleus", "clean")]["binaries"] = None
        self.assertEqual(self.codes(cells_nb, trees_nb, runs_nb),
                         [("StaleBinary", "product", "NUC.01"), ("StaleBinary", "nucleus", "clean")])

    def test_foreign_wrong_producer_failed_and_empty_cells_never_pass(self) -> None:
        cells, trees, runs = _inventory()
        cells.append(dict(cells[0], scope="nucleus", name="Clock"))
        cells[_find(cells, "nucleus", "Rights")]["producer"] = "fos-refine objects-v1"
        cells[_find(cells, "reference", "Settlement")]["status"] = "failed"
        cells[_find(cells, "product", "FRM.18")].update(cases_passed=0, cases_total=0)
        self.assertEqual(self.codes(cells, trees, runs), [("EmptyResult", "product", "FRM.18"),
                                                          ("FailedResult", "reference", "Settlement"),
                                                          ("WrongProducer", "nucleus", "Rights"),
                                                          ("ForeignCell", "nucleus", "Clock")])

    def test_readiness_controls_count_only_detected_faults(self) -> None:
        events = [
            dict(case="a", first_divergence=None, observed=dict(detected=True, observed_fault="Budget")),
            dict(case="b", first_divergence=None, observed=dict(status="passed", controls=[
                dict(detected=True, observed_fault="Rights"), dict(detected=False, observed_fault="Authority")])),
            dict(case="c", first_divergence="step 3", observed=dict(detected=True, observed_fault="Quiescence")),
            dict(case="d", first_divergence=None, observed=dict(status="failed", detected=True,
                                                                observed_fault="Settlement")),
            dict(case="e", first_divergence=None, leaked_canary=True,
                 observed=dict(status="passed", detected=True, observed_fault="Ownership")),
        ]
        self.assertEqual(readiness_detections(events), {"Budget": ["a"], "Rights": ["b"]})

    def test_classes_outside_g0_are_reported_uncounted(self) -> None:
        text = ORACLE_SOURCE.read_text(encoding="utf-8")
        outside = uncounted(text, {"Budget", "Phase"}, {"RefusalMutated", "Rights"})
        self.assertTrue(set(CLASSES).isdisjoint(outside))
        self.assertEqual(outside["Phase"], dict(reference=True, nucleus=False))
        self.assertEqual(outside["RefusalMutated"], dict(reference=False, nucleus=True))
        self.assertEqual(outside["Clock"], dict(reference=False, nucleus=False))
        with self.assertRaisesRegex(ValueError, "G0 classes missing from the oracle: \\['Quiescence'\\]"):
            uncounted(text.replace("    Quiescence,\n", ""), set(), set())
        with self.assertRaisesRegex(ValueError, "not found"):
            uncounted("pub enum Other {\n}\n", set(), set())

    def test_nucleus_and_clean_cells_follow_the_reports(self) -> None:
        report = dict(check="hand-worked-diff", status="passed", seeded_faults_caught=["Rights", "Budget", "Clock"])
        self.assertEqual([c["name"] for c in nucleus_cells(report, {})], ["Rights", "Budget"])
        self.assertEqual(nucleus_cells(dict(report, check="other"), {}), [])
        self.assertEqual({c["status"] for c in nucleus_cells(dict(report, status="failed"), {})}, {"failed"})
        good = dict(check="objects-v1-diff", status="passed", seeds=8, total_steps=8 * STEPS_PER_SEED,
                    divergences=0, oracle_faults=0)
        self.assertEqual(clean_cell(good, 8, {})[0]["status"], "passed")
        for bad in (dict(good, divergences=1), dict(good, divergences=False), dict(good, oracle_faults=2),
                    dict(good, oracle_faults=False), dict(good, total_steps=1),
                    dict(good, seeds=4), dict(good, status="failed")):
            self.assertEqual(clean_cell(bad, 8, {})[0]["status"], "failed")
        self.assertEqual(clean_cell(None, 8, {}), [])
        self.assertEqual(clean_cell(["not-a-dict"], 8, {}), [])  # type: ignore[arg-type]
        self.assertEqual(clean_cell(dict(good, seeds=0, total_steps=0), 0, {})[0]["status"], "failed")
        self.assertEqual(clean_cell(dict(good, seeds=1, total_steps=STEPS_PER_SEED), True, {})[0]["status"], "failed")

        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "FRM.18")].update(cases_passed=True, cases_total=True)
        self.assertEqual(self.codes(cells, trees, runs), [("EmptyResult", "product", "FRM.18")])

    def test_nucleus_cells_rejects_string_dict_and_non_string_seeded_faults(self) -> None:
        base_rep = dict(check="hand-worked-diff", status="passed")
        self.assertEqual(nucleus_cells(dict(base_rep, seeded_faults_caught="OwnershipRightsBudget"), {}), [])
        self.assertEqual(nucleus_cells(dict(base_rep, seeded_faults_caught={"Budget": False}), {}), [])
        self.assertEqual(nucleus_cells(dict(base_rep, seeded_faults_caught=["Budget", {"bad": 1}]), {}), [])
        self.assertEqual(nucleus_cells(None, {}), [])

    def test_readiness_detections_rejects_failed_event_status_and_malformed_controls(self) -> None:
        events = [
            dict(case="x", status="failed", first_divergence=None,
                 observed=dict(status="passed", detected=True, observed_fault="Budget")),
            dict(case="y", status="passed", first_divergence=None,
                 observed=dict(status="passed", controls="not-a-list", detected=True, observed_fault="Rights")),
            dict(case="z", status="passed", first_divergence=None,
                 observed=dict(status="passed", detected=True, observed_fault="")),
            dict(case="", status="passed", first_divergence=None,
                 observed=dict(status="passed", detected=True, observed_fault="Budget")),
            dict(case="w", status="passed", first_divergence=None,
                 observed=dict(status="passed", detected=True, observed_fault="Authority|")),
        ]
        self.assertEqual(readiness_detections(events), {"Authority": ["w"]})

    def test_non_string_run_malformed_gaps_and_missing_cli_fail_closed(self) -> None:
        cells, trees, runs = _inventory()
        cells[_find(cells, "product", "NUC.01")]["run"] = ""
        cells[_find(cells, "product", "NUC.02")]["gaps"] = False
        self.assertEqual(
            self.codes(cells, trees, runs | {""}),
            [("StaleResult", "product", "NUC.01"), ("FailedResult", "product", "NUC.02")],
        )
        # Unhashable scope, name, and tree values must fail closed without TypeError.
        cells_uh, trees_uh, runs_uh = _inventory()
        cells_uh[_find(cells_uh, "product", "NUC.01")]["tree"] = ["t" * 12]
        cells_uh.append(dict(cells_uh[0], scope=["nucleus"], name={"k": "v"}))
        self.assertEqual(
            self.codes(cells_uh, trees_uh, runs_uh),
            [("StaleResult", "product", "NUC.01"), ("ForeignCell", None, None)],
        )
        rc, parsed, raw, _ = run_cli(["/nonexistent/fos-missing-bin-xyz"], timeout=5)
        self.assertEqual((rc, parsed, raw), (None, None, b""))
        from unittest import mock
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 5)):
            self.assertEqual(run_cli(["/bin/true"], timeout=5)[:3], (124, None, b""))


if __name__ == "__main__":
    sys.exit(main())
