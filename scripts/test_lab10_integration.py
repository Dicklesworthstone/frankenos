#!/usr/bin/env python3
"""LAB.10 G0 integration (fos-ex894): M1, M2 and weak memory checked with their real subjects.

Subjects, from fos-ex894 and registries/proof_manifest.toml:
  FRM.18  fos-frame-sync, the lock-free crate behind the weak-memory fixture WM-MP
  NUC.01  objects, handles, rights and revocation; bounded model M2
  NUC.02  regions, obligations, budgets and cancellation; bounded model M1
Each subject contributes two cells: its product result, from the subject's own G0 harness
run here in a fresh process on the Simulated embedding, and its LAB.10 readiness receipt,
the clean model or fixture case of scripts/test_lab10_e2e.py. The inventory matcher accepts
exactly one current cell of each kind per subject. It names every missing, duplicate,
foreign, stale, empty, failed or substituted cell, and a manifest task without a subject.
A readiness receipt offered as a product result is always rejected, and the run checks
that on its own cells. Two fixed step rows are replayed in fresh processes and must match
byte for byte; a perturbed copy must report its first differing step.

Prerequisites: the fos-frame-sync, fos-nucleus-object, fos-nucleus-region and fos-refine
CLIs built from this tree (`cargo build --manifest-path crates/<crate>/Cargo.toml`, or pass
the --*-bin options). A binary older than any source file of its crate or of a path
dependency is stale and fails the run. Invocation:
`python3 scripts/test_lab10_integration.py [--unit] [--seeds N] [--frame-sync-bin PATH]
[--object-bin PATH] [--region-bin PATH] [--refine-bin PATH]`. Each run writes events.jsonl
to a fresh directory under BIG_SCRATCH (never the checkout) and keeps it for replay; there
is nothing else to tear down. The external TLC and GenMC lanes belong to
scripts/test_lab10_e2e.py --lane full-external and are not run here.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every cell matched, the substitution was rejected, both replays matched)
  1 = failed (a mismatch, a failed subject, an accepted substitution or a replay difference)
  2 = did-not-run (a missing binary or a subject harness that could not run)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
DEBUG = ROOT / "target" / "aarch64-apple-darwin" / "debug"
MANIFEST = ROOT / "registries" / "proof_manifest.toml"
READINESS_PRODUCER = "scripts/test_lab10_e2e.py"

# The readiness case for each subject is the clean run of the model or fixture that the
# manifest (M1, M2) or the weak-memory lane (WM-MP, the PubCell publication pair) binds to it.
SUBJECTS: dict[str, dict[str, object]] = {
    "FRM.18": dict(model="WM-MP", readiness_case="fos-lkr-wm-release-acquire-clean",
                   producer="scripts/test_frm18_e2e.py", crates=["crates/frame/fos-frame-sync"]),
    "NUC.01": dict(model="M2", readiness_case="fos-eo8-m2-clean",
                   producer="scripts/test_nuc01_e2e.py", crates=["crates/nucleus/fos-nucleus-object"]),
    "NUC.02": dict(model="M1", readiness_case="fos-9me-m1-clean",
                   producer="scripts/test_nuc02_e2e.py",
                   crates=["crates/nucleus/fos-nucleus-region", "crates/lab/fos-refine"]),
}
KINDS = ("product", "readiness")


MAX_JSON_DEPTH = 128


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _check_json_depth(value: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(cur, dict):
            nxt = depth + 1
            for item in cur.values():
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))
        elif isinstance(cur, list):
            nxt = depth + 1
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, nxt))


def _strict_json_loads(raw: str | bytes) -> object:
    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _check_json_depth(parsed)
    return parsed


def digest(obj: object) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, allow_nan=False).encode())


def git(*args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def tree_identities() -> set[str]:
    """Every spelling of this checkout that a subject harness reports as its tree."""
    commit, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    if not commit or not tree:
        return set()
    return {commit[:12], tree[:12], f"{tree[:12]}-dirty", tree}


def manifest_mismatches(text: str) -> list[dict[str, object]]:
    """Reconcile the manifest's G0 models with the subjects: a task the manifest names must
    be a subject bound to that model, and every model a subject names must be listed."""
    try:
        rows = tomllib.loads(text).get("models", [])
    except tomllib.TOMLDecodeError as exc:
        return [dict(code="ManifestUnreadable", subject="*", kind="manifest", expected="TOML", observed=str(exc))]
    out = []
    listed: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or row.get("due_gate") != "G0":
            continue
        task, model = row.get("task"), row.get("id")
        if not isinstance(task, str) or not isinstance(model, str):
            out.append(dict(code="UnreconciledSubject", subject=str(task), kind="manifest",
                            expected="string task and model id", observed=f"{task!r} {model!r}"))
            continue
        if model in listed:
            out.append(dict(code="DuplicateManifestModel", subject=task, kind="manifest",
                            expected=f"unique G0 model {model}", observed=model))
            continue
        listed.add(model)
        spec = SUBJECTS.get(task)
        if spec is None or spec["model"] != model:
            out.append(dict(code="UnreconciledSubject", subject=task, kind="manifest",
                            expected=f"a subject with a result for {model}", observed="no subject"))
    for name, spec in SUBJECTS.items():
        if str(spec["model"]).startswith("M") and spec["model"] not in listed:
            out.append(dict(code="ManifestMissingModel", subject=name, kind="manifest",
                            expected=f"{spec['model']} due at G0", observed="absent"))
    return out


def _iter_dep_tables(doc: dict[str, object]) -> list[dict[str, object]]:
    tables: list[dict[str, object]] = []
    for key in ("dependencies", "build-dependencies", "dev-dependencies"):
        tbl = doc.get(key)
        if isinstance(tbl, dict):
            tables.append(tbl)
    target = doc.get("target")
    if isinstance(target, dict):
        for spec in target.values():
            if not isinstance(spec, dict):
                continue
            for key in ("dependencies", "build-dependencies", "dev-dependencies"):
                tbl = spec.get(key)
                if isinstance(tbl, dict):
                    tables.append(tbl)
    return tables


def _collect_path_deps(crate: Path, seen: set[Path]) -> bool:
    crate = crate.resolve()
    if crate in seen:
        return True
    seen.add(crate)
    manifest = crate / "Cargo.toml"
    try:
        doc = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return False
    ok = True
    for deps in _iter_dep_tables(doc):
        for dep in deps.values():
            if isinstance(dep, dict) and isinstance(dep.get("path"), str):
                if not _collect_path_deps(crate / dep["path"], seen):
                    ok = False
    return ok


def path_dependencies(crate: Path, seen: set[Path] | None = None) -> set[Path]:
    seen = set() if seen is None else seen
    _collect_path_deps(crate, seen)
    return seen


def newest_source(crates: list[Path]) -> float:
    newest = 0.0
    all_crates: set[Path] = set()
    for c in crates:
        if not _collect_path_deps(c, all_crates):
            return float("inf")
    for crate in all_crates:
        candidates = [crate / "Cargo.toml"]
        build_rs = crate / "build.rs"
        if build_rs.exists() or build_rs.is_symlink():
            candidates.append(build_rs)
        src_dir = crate / "src"
        if src_dir.is_dir():
            candidates.extend(src_dir.rglob("*.rs"))
        for path in candidates:
            try:
                newest = max(newest, path.stat().st_mtime)
            except OSError:
                return float("inf")
    return newest


def binary_record(path: Path, crates: list[Path]) -> dict[str, object]:
    return dict(path=str(path), sha256=sha256_bytes(path.read_bytes()),
                stale=path.stat().st_mtime < newest_source(crates))


def last_json(stdout: str) -> dict | None:
    """The harnesses print one pretty JSON summary last; take the final top-level object."""
    text = stdout.rstrip()
    start = text.rfind("\n{")
    start = 0 if start < 0 and text.startswith("{") else start + 1 if start >= 0 else -1
    if start < 0:
        return None
    try:
        value = _strict_json_loads(text[start:])
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def match_inventory(cells: list[dict], trees: set[str], runs: set[str]) -> list[dict[str, object]]:
    """Return every mismatch, ordered by subject and kind; an empty list is a match."""
    out: list[dict[str, object]] = []
    valid_trees = {t for t in trees if t and t != "unbound"}

    def bad(code: str, cell: dict, expected: object, observed: object) -> None:
        out.append(dict(code=code, subject=cell.get("subject"), kind=cell.get("kind"),
                        expected=expected, observed=observed, replay=cell.get("replay")))

    counts: Counter = Counter()
    for cell in cells:
        if not isinstance(cell, dict):
            out.append(dict(code="ForeignSubject", subject=None, kind=None,
                            expected="cell dict", observed=type(cell).__name__, replay=None))
            continue
        subject, kind = cell.get("subject"), cell.get("kind")
        if not isinstance(subject, str) or subject not in SUBJECTS or not isinstance(kind, str) or kind not in KINDS:
            bad("ForeignSubject", cell, f"one of {sorted(SUBJECTS)} x {KINDS}", f"{subject} {kind}")
            continue
        spec = SUBJECTS[subject]
        counts[(subject, kind)] += 1
        producer = cell.get("producer")
        if kind == "product" and producer != spec["producer"]:
            code = "ReadinessSubstituted" if producer == READINESS_PRODUCER else "WrongProducer"
            bad(code, cell, spec["producer"], producer)
            continue
        if kind == "readiness" and (producer != READINESS_PRODUCER or cell.get("case") != spec["readiness_case"]):
            bad("WrongReadinessCase", cell, f"{READINESS_PRODUCER} {spec['readiness_case']}",
                f"{producer} {cell.get('case')}")
            continue
        run_val = cell.get("run")
        if not isinstance(run_val, str) or not run_val or run_val not in runs:
            bad("StaleResult", cell, "a run launched by this integration", run_val)
            continue
        tree_val = cell.get("tree")
        if not isinstance(tree_val, str) or tree_val not in valid_trees:
            bad("StaleResult", cell, "this checkout's tree", tree_val)
            continue
        binaries = cell.get("binaries")
        if kind == "product" and (not isinstance(binaries, dict) or not binaries):
            bad("StaleBinary", cell, "non-empty binaries metadata dict", type(binaries).__name__ if not isinstance(binaries, dict) else "{}")
            continue
        if binaries is not None and not isinstance(binaries, dict):
            bad("StaleBinary", cell, "binaries metadata dict", type(binaries).__name__)
            continue
        stale_bins = sorted(
            name for name, rec in (binaries or {}).items()
            if not isinstance(rec, dict) or rec.get("stale") is not False
        )
        if stale_bins:
            bad("StaleBinary", cell, "binaries built after their sources", stale_bins)
            continue
        if cell.get("status") != "passed":
            bad("FailedResult", cell, "passed", cell.get("status"))
            continue
        if kind == "product":
            passed, total = cell.get("cases_passed"), cell.get("cases_total")
            gaps = cell.get("gaps")
            if (type(passed) is not int or type(total) is not int or passed < 1
                    or passed != total or gaps not in (None, [])):
                empty = type(passed) is not int or passed <= 0
                bad("EmptyResult" if empty else "FailedResult", cell,
                    "every case passed, at least one, no gaps", f"{passed}/{total} gaps={gaps}")
    for subject in SUBJECTS:
        for kind in KINDS:
            n = counts[(subject, kind)]
            if n == 0:
                out.append(dict(code="MissingResult", subject=subject, kind=kind, expected=1, observed=0))
            elif n > 1:
                out.append(dict(code="DuplicateResult", subject=subject, kind=kind, expected=1, observed=n))
    order = {name: i for i, name in enumerate(SUBJECTS)}
    out.sort(key=lambda m: (order.get(str(m["subject"]), len(order)), str(m["kind"])))
    return out


def _steps_equal(a: object, b: object) -> bool:
    try:
        return (
            json.dumps(a, sort_keys=True, allow_nan=False)
            == json.dumps(b, sort_keys=True, allow_nan=False)
        )
    except (TypeError, ValueError, RecursionError):
        return a.__class__ is b.__class__ and a == b


def first_step_difference(first: list, second: list) -> str | None:
    for index in range(max(len(first), len(second))):
        a = first[index] if index < len(first) else None
        b = second[index] if index < len(second) else None
        if not _steps_equal(a, b):
            return f"step {index}: first {a!r}, replay {b!r}"
    return None


def perturb(steps: list) -> list:
    """Turn the first refusal into a success: the smallest change a broken replay could make."""
    out = [list(step) if isinstance(step, (list, tuple)) else step for step in steps]
    for step in out:
        if isinstance(step, list) and len(step) >= 2 and isinstance(step[1], str) and step[1].startswith("Err("):
            step[1] = "Ok(Done)"
            break
    return out


def run_json(cmd: list[str], timeout: int) -> tuple[int | None, dict | None, str, int]:
    started = time.monotonic()
    if not cmd or not all(isinstance(part, str) and "\x00" not in part for part in cmd):
        return None, None, "invalid command vector", int((time.monotonic() - started) * 1000)
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=False, shell=False)  # ubs:ignore — shell=False; argv[0] is fixed python3/CLI, --events is validated scratch_dir outside ROOT
    except subprocess.TimeoutExpired:
        return 124, None, f"did not finish within {timeout}s", int((time.monotonic() - started) * 1000)
    except OSError as exc:
        return None, None, f"failed to invoke command: {exc}", int((time.monotonic() - started) * 1000)
    return proc.returncode, last_json(proc.stdout), proc.stderr[-2000:], int((time.monotonic() - started) * 1000)


def product_cell(subject: str, summary: dict, binaries: dict[str, dict], command: list[str]) -> dict[str, object]:
    total = summary.get("cases_expected", summary.get("cases_total"))
    return dict(subject=subject, kind="product", producer=SUBJECTS[subject]["producer"],
                run=summary.get("run"), tree=summary.get("tree"), status=summary.get("status"),
                cases_passed=summary.get("cases_passed"), cases_total=total, gaps=summary.get("gaps", []),
                binaries=binaries, digest=digest(summary), replay=" ".join(command))


def readiness_cells(summary: dict, events: list[dict]) -> list[dict[str, object]]:
    cells = []
    if not isinstance(summary, dict):
        return cells
    by_case: dict[str, list[dict]] = {}
    for ev in events:
        if isinstance(ev, dict) and isinstance(ev.get("case"), str):
            by_case.setdefault(ev["case"], []).append(ev)
    for subject, spec in SUBJECTS.items():
        for ev in by_case.get(spec["readiness_case"], ()):
            obs = ev.get("observed")
            ok = (
                (ev.get("unavailable") is None or ev.get("unavailable") is False)
                and "first_divergence" in ev
                and ev["first_divergence"] is None
                and ev.get("leaked_canary") is False
                and isinstance(obs, dict)
                and obs.get("status") == "passed"
                and summary.get("status") == "passed"
                and isinstance(ev.get("run"), str)
                and ev.get("run") == summary.get("run")
            )
            cells.append(dict(subject=subject, kind="readiness", producer=READINESS_PRODUCER,
                              case=ev.get("case"), run=ev.get("run"), tree=ev.get("tree"),
                              status="passed" if ok else "failed", replay=ev.get("replay_cmd"),
                              digest=digest(ev)))
    return cells


def replay(binary: Path, args: list[str]) -> dict[str, object]:
    cmd = [str(binary), *args]
    outs: list[subprocess.CompletedProcess[bytes]] = []
    for _ in range(2):
        try:
            outs.append(subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120, check=False))
        except (subprocess.TimeoutExpired, OSError) as exc:
            return dict(
                command=cmd,
                identical=False,
                steps=0,
                sha256=sha256_bytes(b""),
                replay_difference=f"replay unavailable: {type(exc).__name__}",
                perturbed_first_difference=None,
            )
    first, second = outs[0].stdout, outs[1].stdout
    def _steps(raw: bytes, rc: int) -> list | None:
        if rc != 0 or not raw.strip():
            return None
        try:
            obj = _strict_json_loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None
        steps_val = obj.get("steps") if isinstance(obj, dict) else None
        return steps_val if isinstance(steps_val, list) else None
    steps = _steps(first, outs[0].returncode)
    second_steps = _steps(second, outs[1].returncode)
    perturbed = perturb(steps or [])
    return dict(command=cmd, identical=first == second and outs[0].returncode == outs[1].returncode == 0 and steps is not None,
                steps=len(steps) if steps is not None else 0, sha256=sha256_bytes(first),
                replay_difference=first_step_difference(steps, second_steps)
                if steps is not None and second_steps is not None else "replay failed",
                perturbed_first_difference=first_step_difference(steps or [], perturbed))


def scratch_dir(run_id: str, prefix: str = "lab10-integration") -> Path:
    raw = os.environ.get("BIG_SCRATCH", "").strip()
    candidates = ([Path(raw)] if raw else []) + [Path("/Volumes/SANDISK_SSD/scratch"), Path(tempfile.gettempdir())]
    base = Path(tempfile.gettempdir()).resolve()
    root_res = ROOT.resolve()
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != root_res and root_res not in resolved.parents:
            base = resolved
            break
    out = base / f"{prefix}-{sha256_bytes(run_id.encode())[:10]}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.10 G0 integration with FRM.18, NUC.01 and NUC.02 (fos-ex894)")
    parser.add_argument("--unit", action="store_true", help="run the inventory matcher unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--seeds", type=int, default=16384, help="objects-v1 seeds for the NUC.02 differential")
    parser.add_argument("--frm18-lane", choices=("cli-controls", "miri"), default="cli-controls",
                        help="miri adds FRM.18's weak-memory lane: live Miri plus the seeded Relaxed PubCell halves")
    parser.add_argument("--frame-sync-bin", type=Path, default=DEBUG / "fos-frame-sync")
    parser.add_argument("--object-bin", type=Path, default=DEBUG / "fos-nucleus-object")
    parser.add_argument("--region-bin", type=Path, default=DEBUG / "fos-nucleus-region")
    parser.add_argument("--refine-bin", type=Path, default=DEBUG / "fos-refine")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab10IntegrationUnitTests)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    run_id = f"lab10-int-{uuid.uuid4().hex[:8]}"
    bins = {"frame-sync": args.frame_sync_bin, "object": args.object_bin,
            "region": args.region_bin, "refine": args.refine_bin}
    missing = sorted(str(p) for p in bins.values() if not p.is_file())
    if missing or args.seeds < 1:
        err_msg = f"binary not found: {missing}" if missing else "seeds must be positive"
        print(json.dumps(dict(status="did-not-run", run=run_id, error=err_msg), indent=2))
        return 2
    out_dir = scratch_dir(run_id)
    trees = tree_identities()
    full_tree = git("rev-parse", "HEAD^{tree}")
    crates = {"frame-sync": ["crates/frame/fos-frame-sync"], "object": ["crates/nucleus/fos-nucleus-object"],
              "region": ["crates/nucleus/fos-nucleus-region"], "refine": ["crates/lab/fos-refine"]}
    records = {name: binary_record(path.resolve(), [ROOT / c for c in crates[name]]) for name, path in bins.items()}

    commands = {
        "FRM.18": (["python3", "-IB", "scripts/test_frm18_e2e.py", "--lane", args.frm18_lane,
                    "--bin", str(bins["frame-sync"])], ["frame-sync"]),
        "NUC.01": (["python3", "-IB", "scripts/test_nuc01_e2e.py", "--lane", "simulated",
                    "--bin", str(bins["object"])], ["object"]),
        "NUC.02": (["python3", "-IB", "scripts/test_nuc02_e2e.py", "--lane", "simulated", "--scope", "all",
                    "--seeds", str(args.seeds), "--region-bin", str(bins["region"]),
                    "--refine-bin", str(bins["refine"])], ["region", "refine"]),
    }
    events: list[dict[str, object]] = []
    cells: list[dict[str, object]] = []
    runs: set[str] = set()
    unrun: list[str] = []
    for subject, (cmd, used) in commands.items():
        rc, summary, stderr, elapsed = run_json(cmd, timeout=1800)
        event = dict(cell=f"{subject}/product", command=cmd, elapsed_ms=elapsed, returncode=rc,
                     subject_digest=digest(summary) if summary else None, observed=summary, stderr_tail=stderr)
        if rc == 2 or rc is None:
            unrun.append(subject)
            event["result"] = "did-not-run"
        elif summary is None:
            event["result"] = "failed"
        else:
            run_val = summary.get("run")
            if isinstance(run_val, str) and run_val:
                runs.add(run_val)
            cell = product_cell(subject, summary, {name: records[name] for name in used}, cmd)
            if rc != 0:
                cell["status"] = "failed"
                event["result"] = "failed"
            else:
                event["result"] = summary.get("status")
            cells.append(cell)
        events.append(event)

    ready_events_path = out_dir / "lab10-readiness-events.jsonl"
    ready_cmd = ["python3", "-IB", READINESS_PRODUCER, "--lane", "bounded-readiness",
                 "--tree", full_tree or "unbound", "--events", str(ready_events_path)]
    rc, summary, stderr, elapsed = run_json(ready_cmd, timeout=900)
    ready_events = []
    ready_events_corrupt = False
    if ready_events_path.is_file():
        try:
            ready_events = [
                _strict_json_loads(line)
                for line in ready_events_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if not all(isinstance(ev, dict) for ev in ready_events):
                ready_events_corrupt = True
                ready_events = []
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            ready_events_corrupt = True
            ready_events = []
    ready_result = (
        "did-not-run"
        if (rc == 2 or rc is None)
        else ("failed" if (rc != 0 or summary is None or ready_events_corrupt) else summary.get("status", "failed"))
    )
    events.append(dict(cell="LAB.10/readiness", command=ready_cmd, elapsed_ms=elapsed, returncode=rc,
                       subject_digest=digest(summary) if summary else None, observed=summary, stderr_tail=stderr,
                       result=ready_result))
    if rc == 2 or rc is None:
        unrun.append("LAB.10 readiness")
    elif summary is not None and not ready_events_corrupt:
        run_val = summary.get("run")
        if isinstance(run_val, str) and run_val:
            runs.add(run_val)
        r_cells = readiness_cells(summary, ready_events)
        if rc != 0:
            for c in r_cells:
                c["status"] = "failed"
        cells.extend(r_cells)

    try:
        manifest_text = MANIFEST.read_text(encoding="utf-8")
        manifest_errs = manifest_mismatches(manifest_text)
    except OSError as exc:
        manifest_errs = [dict(code="ManifestUnreadable", subject="*", kind="manifest",
                              expected="readable TOML", observed=str(exc))]
    mismatches = manifest_errs + match_inventory(cells, trees, runs)
    events.append(dict(cell="inventory", observed=dict(cells=cells), result="matched" if not mismatches else "mismatch",
                       first_mismatch=mismatches[0] if mismatches else None, mismatches=mismatches))

    # The verifier must refuse a readiness receipt offered as NUC.02's product result.
    substituted = [c for c in cells if not (c["subject"] == "NUC.02" and c["kind"] == "product")]
    receipt = next((c for c in cells if c["subject"] == "NUC.02" and c["kind"] == "readiness"), None)
    if receipt is not None:
        substituted.append(dict(receipt, kind="product"))
    seen_codes = [m["code"] for m in match_inventory(substituted, trees, runs)]
    substitution_rejected = receipt is not None and "ReadinessSubstituted" in seen_codes
    events.append(dict(cell="substitution-control", observed=seen_codes,
                       result="rejected" if substitution_rejected else "accepted"))

    replays = [replay(bins["region"], ["nuc02", "settle-once"]), replay(bins["object"], ["lifetime-trace"])]
    for rep in replays:
        rep["passed"] = (rep["identical"] and rep["steps"] > 0 and rep["replay_difference"] is None
                         and rep["perturbed_first_difference"] is not None)
        events.append(dict(cell="replay", observed=rep, result="passed" if rep["passed"] else "failed"))

    for step, ev in enumerate(events, start=1):
        ev.update(run=run_id, attempt=1, step=step, tree=full_tree)
    events_path = out_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    failed_subjects = [e["cell"] for e in events if e.get("result") == "failed"]
    failures = ([f"{m['code']} {m['subject']} {m['kind']}" for m in mismatches] + failed_subjects
                + ([] if substitution_rejected else ["readiness substitution accepted"])
                + [f"replay {' '.join(r['command'][1:])}" for r in replays if not r["passed"]])
    if unrun and not failures:
        status, rc = "did-not-run", 2
    elif failures:
        status, rc = "failed", 1
    else:
        status, rc = "passed", 0
    expected_cells = len(SUBJECTS) * len(KINDS)
    print(json.dumps(dict(
        status=status, run=run_id, tree=full_tree, target=f"{platform.machine()}-{platform.system().lower()}",
        embedding="Simulated",
        evidence_class="Simulated+Static+Differential" + ("+MiriWeakMemory" if args.frm18_lane == "miri" else ""),
        frm18_lane=args.frm18_lane,
        fixture_sha256={str(p.relative_to(ROOT)): sha256_bytes(p.read_bytes()) for p in (Path(__file__).resolve(), MANIFEST)},
        replay_command=" ".join(["python3", "-IB", "scripts/test_lab10_integration.py", *(argv if argv is not None else sys.argv[1:])]),
        cells_expected=expected_cells,
        cells_matched=expected_cells - len({(m["subject"], m["kind"]) for m in mismatches if m["kind"] in KINDS}),
        mismatches=mismatches, first_mismatch=mismatches[0] if mismatches else None,
        substitution_rejected=substitution_rejected, replays=replays, unrun=unrun, failures=failures,
        binaries=records, qualifies_external_tlc_genmc=False, events_path=str(events_path),
    ), indent=2, sort_keys=True))
    return rc


def _cells(trees: set[str] | None = None, runs: set[str] | None = None) -> tuple[list[dict], set[str], set[str]]:
    trees = {"aaaaaaaaaaaa"} if trees is None else trees
    runs = {"p1", "p2", "p3", "r1"} if runs is None else runs
    cells = []
    for i, (subject, spec) in enumerate(SUBJECTS.items(), start=1):
        cells.append(dict(subject=subject, kind="product", producer=spec["producer"], run=f"p{i}",
                          tree="aaaaaaaaaaaa", status="passed", cases_passed=5, cases_total=5, gaps=[],
                          binaries={"bin": dict(stale=False)}))
        cells.append(dict(subject=subject, kind="readiness", producer=READINESS_PRODUCER,
                          case=spec["readiness_case"], run="r1", tree="aaaaaaaaaaaa", status="passed"))
    return cells, trees, runs


class Lab10IntegrationUnitTests(unittest.TestCase):
    def codes(self, cells: list[dict], trees: set[str], runs: set[str]) -> list[tuple]:
        return [(m["code"], m["subject"], m["kind"]) for m in match_inventory(cells, trees, runs)]

    def test_complete_current_inventory_matches(self) -> None:
        self.assertEqual(self.codes(*_cells()), [])

    def test_missing_identity_is_named(self) -> None:
        cells, trees, runs = _cells()
        cells = [c for c in cells if not (c["subject"] == "NUC.02" and c["kind"] == "product")]
        self.assertEqual(self.codes(cells, trees, runs), [("MissingResult", "NUC.02", "product")])

    def test_duplicate_identity_is_named(self) -> None:
        cells, trees, runs = _cells()
        cells.append(dict(cells[0]))
        self.assertEqual(self.codes(cells, trees, runs), [("DuplicateResult", "FRM.18", "product")])

    def test_stale_tree_and_stale_run_are_named(self) -> None:
        cells, trees, runs = _cells()
        cells[2] = dict(cells[2], tree="bbbbbbbbbbbb")
        cells[5] = dict(cells[5], run="r0")
        self.assertEqual(self.codes(cells, trees, runs),
                         [("StaleResult", "NUC.01", "product"), ("StaleResult", "NUC.02", "readiness")])

    def test_stale_binary_is_named(self) -> None:
        cells, trees, runs = _cells()
        cells[4] = dict(cells[4], binaries={"region": dict(stale=True), "refine": dict(stale=False)})
        self.assertEqual(self.codes(cells, trees, runs), [("StaleBinary", "NUC.02", "product")])
        cells_missing, trees_m, runs_m = _cells()
        cells_missing[4] = dict(cells_missing[4], binaries={"region": {}})
        self.assertEqual(self.codes(cells_missing, trees_m, runs_m), [("StaleBinary", "NUC.02", "product")])
        cells_unbound, trees_u, runs_u = _cells()
        cells_unbound[0] = dict(cells_unbound[0], tree="unbound")
        self.assertEqual(self.codes(cells_unbound, trees_u | {"unbound"}, runs_u), [("StaleResult", "FRM.18", "product")])
        # Empty/missing binaries on product cells fail closed; unhashable tree never crashes with TypeError.
        cells_empty_bin, trees_e, runs_e = _cells()
        cells_empty_bin[0] = dict(cells_empty_bin[0], binaries={})
        cells_empty_bin[2] = dict(cells_empty_bin[2], binaries=None)
        cells_empty_bin[4] = dict(cells_empty_bin[4], tree=["aaaaaaaaaaaa"])
        self.assertEqual(
            self.codes(cells_empty_bin, trees_e, runs_e),
            [("StaleBinary", "FRM.18", "product"), ("StaleBinary", "NUC.01", "product"), ("StaleResult", "NUC.02", "product")],
        )

    def test_readiness_receipt_substituted_for_a_product_is_rejected(self) -> None:
        cells, trees, runs = _cells()
        receipt = next(c for c in cells if c["subject"] == "NUC.02" and c["kind"] == "readiness")
        cells = [c for c in cells if not (c["subject"] == "NUC.02" and c["kind"] == "product")]
        cells.append(dict(receipt, kind="product"))
        self.assertEqual(self.codes(cells, trees, runs), [("ReadinessSubstituted", "NUC.02", "product")])

    def test_wrong_readiness_case_and_foreign_subject_are_rejected(self) -> None:
        cells, trees, runs = _cells()
        cells[1] = dict(cells[1], case="fos-lkr-wm-release-relaxed-stale-witness")
        cells.append(dict(cells[0], subject="NUC.03"))
        self.assertEqual(self.codes(cells, trees, runs),
                         [("WrongReadinessCase", "FRM.18", "readiness"), ("ForeignSubject", "NUC.03", "product")])

    def test_empty_failed_or_gapped_products_never_pass(self) -> None:
        cells, trees, runs = _cells()
        cells[0] = dict(cells[0], cases_passed=0, cases_total=0)
        cells[2] = dict(cells[2], status="failed")
        cells[4] = dict(cells[4], gaps=["missing result: x"])
        self.assertEqual(self.codes(cells, trees, runs), [("EmptyResult", "FRM.18", "product"),
                                                          ("FailedResult", "NUC.01", "product"),
                                                          ("FailedResult", "NUC.02", "product")])
        cells_bool, trees_b, runs_b = _cells()
        cells_bool[0] = dict(cells_bool[0], cases_passed=True, cases_total=True)
        self.assertEqual(self.codes(cells_bool, trees_b, runs_b), [("EmptyResult", "FRM.18", "product")])

    def test_manifest_subjects_reconcile_and_a_new_subject_needs_a_result(self) -> None:
        self.assertEqual(manifest_mismatches(MANIFEST.read_text(encoding="utf-8")), [])
        extra = MANIFEST.read_text(encoding="utf-8") + (
            '\n[[models]]\nid = "M3"\ntask = "NUC.03"\ndue_gate = "G0"\n')
        self.assertEqual([(m["code"], m["subject"]) for m in manifest_mismatches(extra)],
                         [("UnreconciledSubject", "NUC.03")])
        dropped = MANIFEST.read_text(encoding="utf-8").replace('id = "M1"', 'id = "M9"')
        self.assertEqual(sorted((m["code"], m["subject"]) for m in manifest_mismatches(dropped)),
                         [("ManifestMissingModel", "NUC.02"), ("UnreconciledSubject", "NUC.02")])

    def test_binary_older_than_a_dependency_source_is_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name, dep in (("a", '[dependencies]\nb = { path = "../b" }\n'), ("b", "")):
                (base / name / "src").mkdir(parents=True)
                (base / name / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n{dep}')
                (base / name / "src" / "lib.rs").write_text("")
            binary = base / "bin"
            binary.write_bytes(b"x")
            os.utime(binary, (1_000_000, 1_000_000))
            self.assertTrue(binary_record(binary, [base / "a"])["stale"])
            os.utime(binary, (4_000_000_000, 4_000_000_000))
            self.assertFalse(binary_record(binary, [base / "a"])["stale"])
            os.utime(base / "b" / "src" / "lib.rs", (4_000_000_001, 4_000_000_001))
            self.assertTrue(binary_record(binary, [base / "a"])["stale"])
            # [build-dependencies] path deps and dangling symlinks must also fail closed as stale.
            (base / "c" / "src").mkdir(parents=True)
            (base / "c" / "Cargo.toml").write_text('[package]\nname = "c"\n')
            (base / "c" / "src" / "lib.rs").write_text("")
            (base / "a" / "Cargo.toml").write_text(
                '[package]\nname = "a"\n[dependencies]\nb = { path = "../b" }\n[build-dependencies]\nc = { path = "../c" }\n'
            )
            os.utime(binary, (4_000_000_010, 4_000_000_010))
            os.utime(base / "c" / "src" / "lib.rs", (4_000_000_011, 4_000_000_011))
            self.assertTrue(binary_record(binary, [base / "a"])["stale"])
            (base / "c" / "src" / "dangling.rs").symlink_to(base / "does_not_exist.rs")
            os.utime(binary, (4_000_000_020, 4_000_000_020))
            self.assertTrue(binary_record(binary, [base / "a"])["stale"])

    def test_replay_comparison_names_the_first_perturbed_step(self) -> None:
        steps = [["a", "Ok(Done)"], ["b", "Err(Settled)"], ["c", "Err(Closing)"]]
        self.assertIsNone(first_step_difference(steps, [list(s) for s in steps]))
        self.assertEqual(first_step_difference(steps, perturb(steps)),
                         "step 1: first ['b', 'Err(Settled)'], replay ['b', 'Ok(Done)']")
        self.assertEqual(first_step_difference(steps, steps[:2]), "step 2: first ['c', 'Err(Closing)'], replay None")
        self.assertEqual(
            first_step_difference([["a", True]], [["a", 1]]),
            "step 0: first ['a', True], replay ['a', 1]",
        )

    def test_last_json_takes_the_final_summary_only(self) -> None:
        self.assertEqual(last_json('noise\n{"a": 1}\n{\n  "status": "passed"\n}\n'), {"status": "passed"})
        self.assertEqual(last_json('{"status": "passed"}'), {"status": "passed"})
        self.assertIsNone(last_json("no json here"))
        self.assertIsNone(last_json('{\n  "status": '))
        self.assertIsNone(last_json('{"status": "passed", "status": "failed"}'))
        self.assertIsNone(last_json('{"status": "passed", "v": NaN}'))

    def test_readiness_cells_reject_canary_leak_unavailable_malformed_and_run_mismatch(self) -> None:
        summary = {"status": "passed", "run": "r1"}
        good_events = [
            {
                "case": spec["readiness_case"],
                "run": "r1",
                "tree": "a" * 12,
                "unavailable": False,
                "first_divergence": None,
                "leaked_canary": False,
                "observed": {"status": "passed"},
                "replay_cmd": "cmd",
            }
            for spec in SUBJECTS.values()
        ]
        good = readiness_cells(summary, good_events)
        self.assertEqual([c["status"] for c in good], ["passed", "passed", "passed"])

        bad_cases = [
            dict(good_events[0], leaked_canary=True),
            dict(good_events[0], leaked_canary=None),
            dict(good_events[0], unavailable=True),
            dict(good_events[0], unavailable=1),
            dict(good_events[0], observed="not-a-dict"),
            dict(good_events[0], run="r-other"),
            {k: v for k, v in good_events[0].items() if k != "first_divergence"},
        ]
        for bad in bad_cases:
            got = readiness_cells(summary, [bad, *good_events[1:]])
            self.assertEqual(got[0]["status"], "failed", bad)
        # Duplicate readiness rows must NOT silently overwrite an earlier failure.
        dup_got = readiness_cells(summary, [dict(good_events[0], first_divergence="err"), good_events[0], *good_events[1:]])
        self.assertEqual(len(dup_got), 4)
        self.assertEqual([c["status"] for c in dup_got[:2]], ["failed", "passed"])

    def test_non_string_run_and_malformed_gaps_fail_closed(self) -> None:
        cells, trees, runs = _cells()
        cells[0] = dict(cells[0], run="")
        cells[2] = dict(cells[2], gaps=False)
        self.assertEqual(
            self.codes(cells, trees, runs | {""}),
            [("StaleResult", "FRM.18", "product"), ("FailedResult", "NUC.01", "product")],
        )
        cells_non_str, trees_ns, runs_ns = _cells()
        cells_non_str.append(dict(cells_non_str[0], subject=["NUC.01"]))
        cells_non_str.append(dict(cells_non_str[0], kind=["product"]))
        self.assertEqual(
            [(m["code"], m["subject"], m["kind"]) for m in match_inventory(cells_non_str, trees_ns, runs_ns)],
            [("ForeignSubject", "FRM.18", ["product"]), ("ForeignSubject", ["NUC.01"], "product")],
        )

    def test_duplicate_g0_manifest_model_is_named(self) -> None:
        dup = MANIFEST.read_text(encoding="utf-8") + (
            '\n[[models]]\nid = "M1"\ntask = "NUC.02"\ndue_gate = "G0"\n'
        )
        self.assertEqual(
            [(m["code"], m["subject"]) for m in manifest_mismatches(dup)],
            [("DuplicateManifestModel", "NUC.02")],
        )

    def test_run_json_and_replay_handle_oserror_and_malformed_steps(self) -> None:
        from unittest import mock

        rc, parsed, stderr, _ = run_json(["/nonexistent/fos-missing-binary-xyz"], timeout=5)
        self.assertIsNone(rc)
        self.assertIsNone(parsed)
        self.assertIn("failed to invoke command", stderr)
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 5)):
            rc_t, parsed_t, stderr_t, _ = run_json(["/bin/true"], timeout=5)
        self.assertEqual((rc_t, parsed_t), (124, None))
        self.assertIn("did not finish", stderr_t)
        rep = replay(Path("/nonexistent/fos-missing-binary-xyz"), [])
        self.assertFalse(rep["identical"])
        self.assertIn("replay unavailable", str(rep["replay_difference"]))
        self.assertEqual(perturb(["not-a-pair", ["only-one"], ["op", "Err(Denied)"]]),
                         ["not-a-pair", ["only-one"], ["op", "Ok(Done)"]])

    def test_strict_json_loads_normalizes_invalid_bytes_and_types_to_value_error(self) -> None:
        with self.assertRaises(ValueError):
            _strict_json_loads(b"\xff\xfe")
        with self.assertRaises(ValueError):
            _strict_json_loads('{"x": Infinity}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"x": 1, "x": 2}')
        with self.assertRaises(ValueError):
            _strict_json_loads("[" * 1500 + "]" * 1500)
        self.assertEqual(_strict_json_loads('{"nested": [1, {"ok": true}]}'), {"nested": [1, {"ok": True}]})


if __name__ == "__main__":
    sys.exit(main())
