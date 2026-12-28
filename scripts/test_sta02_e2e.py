#!/usr/bin/env python3
"""STA.02 G1 (`fos-11ap`): the whole FrankenSQLite qualification of Atlas, twice from clean starts.

Runs the five cases of `scripts/check_sta02.py` in processes of their own, two attempts each, and
prints one JSON line for each attempt and one for the run. Both attempts must agree on everything
except what `sampled` holds, which depends on how threads were scheduled.

Prerequisites:
  - Python 3.11+ with its `sqlite3`, the oracle
  - `atlasd`, linked with FrankenSQLite as `crates/services/atlasd/Cargo.toml` pins it:
      rch exec -- cargo build --locked --manifest-path crates/services/atlasd/Cargo.toml
Nothing is left behind: the cases keep their databases in memory.

Invocation:
  python3 -IB scripts/test_sta02_e2e.py --unit --e2e --atlasd PATH

Exit 0: passed. Exit 1: failed. Exit 2: did not run, for example because there is no `atlasd`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from collections.abc import Callable
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_sta02.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_sta02 as sta02  # noqa: E402

UNITS: dict[str, str] = {
    "fos-q8ii-pin-closure-and-pragma-readback": "fos-q8ii",
    "fos-hjhv-sql-differential-and-corruption-detection": "fos-hjhv",
    "fos-jg5o-lost-update-reproduced-vs-single-writer-fenced": "fos-jg5o",
    "fos-71rx-pager-vfs-fault-and-ahead-of-witness-rebuild": "fos-71rx",
    "fos-mx60-memory-profile-interrupted-restore-and-profile-selection": "fos-mx60",
}

ALL_PASSED = {
    "check_1_ucr07_lost_update": "passed",
    "check_2_sql_differential": "passed",
    "check_3_crash_campaign_ucr06": "passed",
    "check_4_single_writer_concurrent_readers": "passed",
    "check_5_rebuild_digest_equality": "passed",
    "check_6_pl_atlas_thresholds": "passed",
}


class Sta02UnitTests(unittest.TestCase):
    """What the checker decides without the engine. The cases themselves carry planted faults."""

    def test_the_pin_must_be_one_revision_everywhere(self) -> None:
        # Case fos-q8ii judges the evidence that the lock file holds. Here every request is verified.
        pin = sta02.load_frankensqlite_pin()
        commit = pin["observed_commit"]
        verified = {"state": "verified", "producer_commit": commit, "producer_evidence": "ran",
                    "producer_lock_sha256": pin["observed_lock_sha256"]}
        pin["ucr_details"] = {uid: verified for uid in pin["ucr_details"]}
        same = {"named": {commit}, "resolved": {commit}}
        self.assertTrue(sta02.pin_agrees(pin, same))
        other = "0" * 40
        self.assertFalse(sta02.pin_agrees(pin, dict(same, named={other})))
        self.assertFalse(sta02.pin_agrees(pin, dict(same, resolved={commit, other})))
        self.assertFalse(sta02.pin_agrees(dict(pin, observed_commit=other), same))
        # A request that was verified at another revision says nothing about this one.
        for uid in pin["ucr_details"]:
            for wrong in ({"producer_commit": other}, {"producer_lock_sha256": "0" * 64}, {"producer_evidence": " "}):
                details = dict(pin["ucr_details"], **{uid: dict(verified, **wrong)})
                self.assertFalse(sta02.pin_agrees(dict(pin, ucr_details=details), same), (uid, wrong))
                self.assertEqual(sta02.verified_elsewhere(dict(pin, ucr_details=details)), [uid])

    def test_a_missing_engine_is_no_pass(self) -> None:
        # Nothing given, no such file, a directory, and a file that is no program.
        paths = ["", "/nonexistent/atlasd", str(CHECKER.parent), str(ROOT / "constellation.lock")]
        for path, case in [*((path, next(iter(UNITS))) for path in paths), *(("", case) for case in UNITS)]:
            done = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "--case", case],
                env=dict(os.environ, FOS_ATLASD=path),
                capture_output=True,
                check=False,
            )
            self.assertEqual((done.returncode, json.loads(done.stdout)["verdict"]), (2, "did_not_run"), (path, case))

    def test_a_c_compiler_in_the_closure_withholds_every_case(self) -> None:
        """`fos-y2bn3`: the checker itself, on a copy of the tree and on copies with one defect each."""
        atlasd = Path("crates/services/atlasd")
        inputs = ["constellation.lock", "scripts/check_sta02.py", "scripts/check_constellation.py",
                  str(atlasd / "Cargo.toml"), str(atlasd / "Cargo.lock")]

        def verdicts(file: Path, change: Callable[[str], str | None]) -> set[tuple[int, str, str]]:
            """What the five cases say, without an engine, after `change` to one file of the copy."""
            with tempfile.TemporaryDirectory(prefix="fos-sta02-") as td:
                for name in inputs:
                    (Path(td) / name).parent.mkdir(parents=True, exist_ok=True)
                    text = (ROOT / name).read_text(encoding="utf-8")
                    changed = change(text) if Path(name) == file else text
                    if changed is not None:
                        (Path(td) / name).write_text(changed, encoding="utf-8")

                def verdict(case: str) -> tuple[int, str, str]:
                    done = subprocess.run(
                        [sys.executable, "-IB", str(Path(td) / "scripts/check_sta02.py"), "--case", case],
                        env=dict(os.environ, FOS_ATLASD=""),
                        capture_output=True,
                        check=False,
                        timeout=60,
                    )
                    report = json.loads(done.stdout)
                    return done.returncode, report["verdict"], report["reason"]

                with ThreadPoolExecutor(max_workers=5) as pool:
                    return set(pool.map(verdict, UNITS))

        def with_psm(lock: str) -> str:
            """FrankenSQLite's core depends on `psm` again, whose build script calls a C compiler."""
            before, core, after = lock.partition('name = "fsqlite-core"\n')
            psm = '\n[[package]]\nname = "psm"\nversion = "0.1.28"\ndependencies = [\n "cc",\n]\n'
            return before + core + after.replace("dependencies = [\n", 'dependencies = [\n "psm",\n', 1) + psm

        lock_file, manifest = atlasd / "Cargo.lock", atlasd / "Cargo.toml"
        # The good copy gets as far as the engine, which is missing here.
        (good,) = verdicts(lock_file, lambda text: text)
        self.assertEqual(good[:2], (2, "did_not_run"))
        self.assertIn("FOS_ATLASD", good[2])

        plants: dict[str, tuple[Path, Callable[[str], str | None]]] = {
            "CBuildPath: crates/services/atlasd/Cargo.toml would need a C compiler: "
            "atlasd -> fsqlite -> fsqlite-core -> psm -> cc": (lock_file, with_psm),
            "atlasd -> blake3 -> cc": (manifest, lambda text: text.replace(', features = ["pure"]', "")),
            "LinkedRevisionMismatch": (lock_file, lambda text: text.replace(f"#{self.pinned()}", "#" + "0" * 40)),
            "UnresolvedLinkedClosure": (lock_file, lambda text: None),
        }
        for reason, (file, change) in plants.items():
            with self.subTest(reason):
                (seen,) = verdicts(file, change)
                self.assertEqual(seen[:2], (1, "failed"))
                self.assertIn(reason, seen[2])

    def test_the_graph_that_cargo_would_build_has_no_c_compiler(self) -> None:
        """`fos-y2bn3`: a small graph like that of `atlasd`, and copies with one defect each."""
        commit = "c" * 40

        def judged(tool: str = "cc", user: str = "blake3", pure: bool = True, kind: str | None = "build",
                   links: str | None = None, revision: str = commit, script: str = "blake3",
                   version: str = "1.8.7") -> list[str]:
            """`atlasd` uses FrankenSQLite, which uses BLAKE3 and `psm`. `script` has a build script, `user` needs `tool`."""
            uses: dict[str, list[str]] = {
                "atlasd": ["fsqlite"], "fsqlite": ["blake3", "psm"], "blake3": [], "psm": [], tool: []}
            uses[user].append(tool)
            kinds = {name: [{"kind": kind if name == tool else None}] for name in uses}
            problems, summary = sta02.judge_graph({
                "packages": [
                    {"id": name, "name": name, "version": version if name == "blake3" else "1.0.0",
                     "links": links if name == "psm" else None,
                     "targets": [{"kind": ["lib"]}, *([{"kind": ["custom-build"]}] if name == script else [])],
                     "source": f"git+https://host/{name}#{revision}" if name == "fsqlite" else None}
                    for name in uses],
                "resolve": {"root": "atlasd", "nodes": [
                    {"id": name, "features": ["pure"] if pure and name == "blake3" else [],
                     "deps": [{"pkg": dep, "dep_kinds": kinds[dep]} for dep in deps]}
                    for name, deps in uses.items()]},
            }, commit)
            self.assertEqual(summary["packages"], 5 if kind != "dev" else 4)
            return problems

        self.assertEqual(judged(), [])
        self.assertEqual(judged(user="psm", kind="dev"), [])
        for tool in ("autotools", "bindgen", "cc", "cmake", "cxx-build", "nasm-rs", "pkg-config", "vcpkg"):
            self.assertEqual(judged(tool, "psm"), [f"needs a C compiler: atlasd -> fsqlite -> psm -> {tool}"])
        # `pure` only counts if it is in force, and only for BLAKE3.
        self.assertEqual(judged(pure=False), ["needs a C compiler: atlasd -> fsqlite -> blake3 -> cc"])
        self.assertEqual(judged(links="z"), ["links the library z: atlasd -> fsqlite -> psm"])
        (other,) = judged(revision="d" * 40)
        self.assertIn("another FrankenSQLite", other)
        # A build script needs no tool that we know of. So each one has to be known, in its version, also that of `atlasd`.
        unknown = "has a build script that is not known"
        self.assertEqual(judged(version="1.8.8"), [f"{unknown}, blake3 1.8.8: atlasd -> fsqlite -> blake3"])
        self.assertEqual(judged(script="psm"), [f"{unknown}, psm 1.0.0: atlasd -> fsqlite -> psm"])
        self.assertEqual(judged(script="atlasd"), [f"{unknown}, atlasd 1.0.0: atlasd"])

    @staticmethod
    def pinned() -> str:
        return sta02.load_frankensqlite_pin()["observed_commit"]

    def test_verified_producer_never_grants_consumer_durable_pass(self) -> None:
        self.assertEqual(sta02.durable_ucr_check_verdict("open", False), "blocked_upstream_ucr")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", False), "did_not_run")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", True), "passed")

    def test_durable_storage_needs_all_six_checks(self) -> None:
        def selected(changes: dict[str, str], memory: bool = True) -> str:
            chosen = sta02.select_storage_profile(dict(ALL_PASSED, **changes), memory_profile_passed=memory)
            self.assertEqual(chosen["durable_file_admitted"], chosen["selected_profile"] == "durable_frankensqlite_file")
            return chosen["selected_profile"]

        self.assertEqual(selected({}), "durable_frankensqlite_file")
        self.assertEqual(selected({}, memory=False), "unqualified_refused")
        for check in ALL_PASSED:
            self.assertEqual(selected({check: "did_not_run"}), "memory_fallback_checkpoint_replay")
            self.assertEqual(selected({check: "blocked_upstream_ucr"}), "memory_fallback_checkpoint_replay")
            # Only the crash check is about the file alone.
            alone = "memory_fallback_checkpoint_replay" if check.startswith("check_3") else "unqualified_refused"
            self.assertEqual(selected({check: "failed"}), alone)
            self.assertEqual(selected({check: "failed"}, memory=False), "unqualified_refused")
            self.assertEqual(selected({check: "failed", "check_2_sql_differential": "failed"}), "unqualified_refused")
            self.assertEqual(selected({check: "bogus"}), "unqualified_refused")

    def test_the_model_replaces_a_principal_that_comes_back(self) -> None:
        first = {"seq": 1, "kind": "principal.upsert", "id": "p", "pkind": "agent", "name": "a", "state": "active"}
        again = dict(first, seq=2, name="b")
        self.assertEqual(sta02.reference([first, again])["active_principals"], [("p", "agent", "b", "active")])

    def test_rows_are_compared_with_their_types(self) -> None:
        conn = sta02.stock([])
        try:
            query = ["SELECT applied_seq FROM witness_meta"]
            self.assertIsNone(sta02.first_difference(query, conn, [[[0]]]))
            for wrong in ([[{"real": "0" * 16}]], [["0"]], [[None]], [], [[0], [0]], {"error": "no such table"}):
                self.assertIsNotNone(sta02.first_difference(query, conn, [wrong]), wrong)
        finally:
            conn.close()


def attempt(run_id: str, canary: str, case_id: str, number: int) -> dict[str, Any]:
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-IB", str(CHECKER), "--case", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=dict(os.environ, FOS_STA02_CANARY=canary),
        check=False,
        timeout=600,
    )
    out = done.stdout.decode("utf-8", errors="replace")
    err = done.stderr.decode("utf-8", errors="replace")
    try:
        report = json.loads(out)
    except json.JSONDecodeError:
        report = {"problem": f"no report: {out[:200]!r} {err[-400:]!r}"}
    leaked = canary in out + err
    passed = done.returncode == 0 and report.get("matched") is True and not leaked
    return {
        "run": run_id,
        "case": case_id,
        "unit": UNITS.get(case_id),
        "attempt": number,
        "outcome": "passed" if passed else "did_not_run" if done.returncode == 2 else "failed",
        "exit": done.returncode,
        "leaked_canary": leaked,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "report": report,
        "replay_cmd": f"python3 -IB scripts/check_sta02.py --atlasd PATH --case {case_id}",
    }


def run_e2e() -> int:
    run_id = f"sta02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA02_{uuid.uuid4().hex[:10]}"
    program = Path(os.environ.get("FOS_ATLASD", ""))
    inputs = {
        "tree": os.environ.get("FOS_SOURCE_TREE"),
        "host": f"{platform.machine()} {platform.system()}",
        # The file that was started. Nothing says that it was built from this tree.
        "atlasd_sha256": hashlib.sha256(program.read_bytes()).hexdigest() if program.is_file() else None,
        "cargo_lock_sha256": hashlib.sha256((sta02.ATLASD / "Cargo.lock").read_bytes()).hexdigest(),
    }
    try:
        inputs["graphs"] = sta02.resolved_graphs()
    except (sta02.GraphMissingError, ValueError) as exc:
        # The qualification is withheld: no case runs.
        verdict = "failed" if isinstance(exc, ValueError) else "did_not_run"
        print(json.dumps({"run": run_id, "verdict": verdict, "first_divergence": str(exc), "expected": 2 * len(UNITS),
                          "passed": 0, "did_not_run": 2 * len(UNITS), "inputs": inputs}, sort_keys=True))
        return {"failed": 1, "did_not_run": 2}[verdict]
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(attempt, run_id, canary, case, n) for case in UNITS for n in (1, 2)]
        unknown = pool.submit(attempt, run_id, canary, "unknown-foreign-sta02-case", 1)
        events = [job.result() for job in jobs]
    for event in events:
        print(json.dumps(event, sort_keys=True))

    divergences = []
    if unknown.result()["exit"] != 2:
        divergences.append("an unknown case did not end with exit 2")
    for first, second in zip(events[::2], events[1::2]):
        steady = [{k: v for k, v in event["report"].items() if k != "sampled"} for event in (first, second)]
        for event in (first, second):
            if event["outcome"] != "passed":
                why = event["report"].get("problem") or event["report"].get("reason") or event["report"].get("controls")
                divergences.append(f"{event['case']}, attempt {event['attempt']}: {event['outcome']}: {why}")
        if steady[0] != steady[1]:
            divergences.append(f"{first['case']}: the two attempts differ")
    memory = events[-1]["report"]
    if memory.get("profile_selection", {}).get("selected_profile") != "memory_fallback_checkpoint_replay":
        divergences.append("the memory profile was not selected")
    outcomes = [event["outcome"] for event in events]
    did_not_run = "did_not_run" in outcomes and "failed" not in outcomes
    summary = {
        "run": run_id,
        "target": "STA.02 G1 FrankenSQLite qualification",
        "oracle_version": sta02.ORACLE_VERSION,
        "inputs": inputs,
        "frankensqlite_pin": sta02.load_frankensqlite_pin()["observed_commit"],
        "six_durable_verdicts": memory.get("six_durable_verdicts"),
        "memory_profile": memory.get("memory_profile"),
        "profile_selection": memory.get("profile_selection"),
        "expected": len(events),
        "passed": outcomes.count("passed"),
        "failed": outcomes.count("failed"),
        "did_not_run": outcomes.count("did_not_run"),
        "first_divergence": next(iter(divergences), None),
        "verdict": "passed" if not divergences else "did_not_run" if did_not_run else "failed",
        "replay_cmd": "python3 -IB scripts/test_sta02_e2e.py --unit --e2e --atlasd PATH",
    }
    print(json.dumps(summary, sort_keys=True))
    return {"passed": 0, "failed": 1, "did_not_run": 2}[summary["verdict"]]


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.02 G1 FrankenSQLite qualification unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    parser.add_argument("--atlasd", help="The atlasd binary; the variable FOS_ATLASD does the same")
    args = parser.parse_args()
    if args.atlasd:
        os.environ["FOS_ATLASD"] = args.atlasd
    if args.unit or not args.e2e:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sta02UnitTests)
        if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
            return 1
    if args.e2e or not args.unit:
        return run_e2e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
