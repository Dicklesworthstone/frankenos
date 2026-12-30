#!/usr/bin/env python3
"""STA.02 G1 (`fos-11ap`): the whole FrankenSQLite qualification of Atlas, twice from clean starts.

Runs the five cases of `scripts/check_sta02.py` in processes of their own, two attempts each, and
prints one JSON line for each attempt and one for the run. Both attempts must agree on everything
except what `sampled` holds, which depends on how threads were scheduled.

Prerequisites:
  - Python 3.11+ with its `sqlite3`, the oracle
  - `atlasd`, linked with FrankenSQLite as `crates/services/atlasd/Cargo.toml` pins it:
      rch exec -- cargo build --locked --manifest-path crates/services/atlasd/Cargo.toml
  - for `--e2e`, `cargo` and the packages of its `Cargo.lock` on this machine, for `cargo metadata --offline`
Nothing is left behind: the cases keep their databases in memory.

Invocation:
  python3 -IB scripts/test_sta02_e2e.py --unit --e2e --atlasd PATH

Exit 0: passed. Exit 1: failed. Exit 2: did not run, for example because there is no `atlasd`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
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

        # linked_revisions: string-version deps, renamed `package = "fsqlite-*"`, target-scoped deps,
        # and non-git lock sources without `#` must never crash or slip past pin_agrees!
        lock_good = f'[[package]]\nname = "fsqlite"\nversion = "0.1.0"\nsource = "git+https://host/sql#{commit}"\n'
        str_dep = '[dependencies]\nfsqlite = "0.1.0"\n'
        self.assertEqual(sta02.linked_revisions(str_dep, lock_good)["named"], {""})
        self.assertFalse(sta02.pin_agrees(pin, sta02.linked_revisions(str_dep, lock_good)))

        renamed_dep = (
            f'[dependencies]\nfsqlite = {{ git = "https://host/sql", rev = "{commit}" }}\n'
            f'sneaky = {{ package = "fsqlite-core", git = "https://host/sql", rev = "{other}" }}\n'
        )
        self.assertEqual(sta02.linked_revisions(renamed_dep, lock_good)["named"], {commit, other})
        self.assertFalse(sta02.pin_agrees(pin, sta02.linked_revisions(renamed_dep, lock_good)))

        target_dep = (
            f'[dependencies]\nfsqlite = {{ git = "https://host/sql", rev = "{commit}" }}\n'
            f'[target."cfg(unix)".dependencies]\nfsqlite-ext = {{ git = "https://host/sql", rev = "{other}" }}\n'
        )
        self.assertEqual(sta02.linked_revisions(target_dep, lock_good)["named"], {commit, other})
        self.assertFalse(sta02.pin_agrees(pin, sta02.linked_revisions(target_dep, lock_good)))

        lock_registry = '[[package]]\nname = "fsqlite"\nversion = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        self.assertEqual(sta02.linked_revisions(f'[dependencies]\nfsqlite = {{ rev = "{commit}" }}\n', lock_registry)["resolved"], {""})
        lock_non_git_hash = f'[[package]]\nname = "fsqlite"\nversion = "0.1.0"\nsource = "registry+https://evil.example/index#{commit}"\n'
        self.assertEqual(sta02.linked_revisions(f'[dependencies]\nfsqlite = {{ rev = "{commit}" }}\n', lock_non_git_hash)["resolved"], {""})
        with tempfile.TemporaryDirectory(prefix="fos-sta02-sym-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            sym = Path(td) / "constellation.lock"
            sym.symlink_to(sta02.CONSTELLATION_LOCK)
            with self.assertRaises(ValueError):
                sta02.load_frankensqlite_pin(sym)

        # GraphMissingError in check_sta02.main() must exit 2 did_not_run (never uncaught traceback!).
        buf = io.StringIO()
        with (mock.patch.object(sta02, "run_frozen_case", side_effect=sta02.GraphMissingError("offline missing")),
              mock.patch.object(sys, "argv", ["check_sta02.py", "--case", next(iter(UNITS))]),
              contextlib.redirect_stdout(buf)):
            rc_gm = sta02.main()
        self.assertEqual((rc_gm, json.loads(buf.getvalue())["verdict"]), (2, "did_not_run"))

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

        def core_needs(name: str, version: str, more: str = "") -> Callable[[str], str]:
            """FrankenSQLite's core depends on this package too."""
            def change(lock: str) -> str:
                before, core, after = lock.partition('name = "fsqlite-core"\n')
                return (before + core + after.replace("dependencies = [\n", f'dependencies = [\n "{name} {version}",\n', 1)
                        + f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n{more}')
            return change

        lock_file, manifest = atlasd / "Cargo.lock", atlasd / "Cargo.toml"
        # The good copy gets as far as the engine, which is missing here.
        (good,) = verdicts(lock_file, lambda text: text)
        self.assertEqual(good[:2], (2, "did_not_run"))
        self.assertIn("FOS_ATLASD", good[2])

        plants: dict[str, tuple[Path, Callable[[str], str | None]]] = {
            "CBuildPath: crates/services/atlasd/Cargo.toml would need a C compiler: "
            "atlasd -> fsqlite -> fsqlite-core -> psm -> cc": (
                lock_file, core_needs("psm", "0.1.28", 'dependencies = [\n "cc",\n]\n')),
            "MultipleAsupersyncLines": (lock_file, core_needs("asupersync", "0.6.2")),
            "MultipleRaptorqSources": (lock_file, core_needs("raptorq", "2.0.0")),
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
                   links: str | None = None, revision: str = commit, other: str = "fsqlite", script: str = "blake3",
                   version: str = "1.8.7", source: str = sta02.CRATES_IO, asks: dict[str, Any] | None = None) -> list[str]:
            """`atlasd` uses FrankenSQLite, which uses BLAKE3 and `psm`. `script` has a build script, `user` needs `tool`,
            also for its tests.

            `other` has the `revision`, and `asks` changes how `atlasd` asks for `pure`.
            """
            wants = {"name": "blake3", "kind": None, "target": None, "optional": False, "features": ["pure"], **(asks or {})}
            sources = {"blake3": source, "psm": sta02.CRATES_IO}
            uses: dict[str, list[str]] = {
                "atlasd": ["fsqlite"], "fsqlite": ["blake3", "psm"], "blake3": [], "psm": [], tool: []}
            uses[user].append(tool)
            kinds = {name: [{"kind": "dev"}, {"kind": kind if name == tool else None}] for name in uses}
            problems, summary = sta02.judge_graph({
                "packages": [
                    {"id": name, "name": name, "version": version if name == "blake3" else "1.0.0",
                     "links": links if name == "psm" else None,
                     "targets": [{"kind": ["lib"]}, *([{"kind": ["custom-build"]}] if name == script else [])],
                     "source": f"git+https://host/sql#{revision if name == other else commit}" if name.startswith("fsqlite")
                     else sources.get(name),
                     "dependencies": [wants] if name == "atlasd" else []}
                    for name in uses],
                "resolve": {"root": "atlasd", "nodes": [
                    {"id": name, "features": ["pure"] if pure and name in ("blake3", "psm") else [],
                     "deps": [{"pkg": dep, "dep_kinds": kinds[dep]} for dep in deps]}
                    for name, deps in uses.items()]},
            }, commit)
            self.assertEqual(summary["packages"], 5 if kind != "dev" else 4)
            return problems

        self.assertEqual(judged(), [])
        self.assertEqual(judged(user="psm", kind="dev"), [])
        for tool in ("autotools", "bindgen", "cc", "cmake", "cxx-build", "nasm-rs", "pkg-config", "vcpkg"):
            self.assertEqual(judged(tool, "psm"), [f"needs a C compiler: atlasd -> fsqlite -> psm -> {tool}"])
        # `pure` only counts if it is in force, for the program too, and only for BLAKE3.
        for ways in ({"pure": False}, *({"asks": change} for change in (
                {"kind": "dev"}, {"kind": "build"}, {"target": "cfg(windows)"}, {"optional": True}, {"features": []}))):
            self.assertEqual(judged(**ways), ["needs a C compiler: atlasd -> fsqlite -> blake3 -> cc"], ways)
        self.assertEqual(judged(links="z"), ["links the library z: atlasd -> fsqlite -> psm"])
        for crate, way in (("fsqlite", "fsqlite"), ("fsqlite-core", "fsqlite -> psm -> fsqlite-core")):
            self.assertEqual(judged("fsqlite-core", "psm", revision="d" * 40, other=crate),
                             [f"another FrankenSQLite, git+https://host/sql#{'d' * 40}: atlasd -> {way}"])
        # A build script needs no tool that we know of. So each one has to be known, in its version and from crates.io.
        unknown = "has a build script that is not known"
        for change, script in (
            ({"version": "1.8.8"}, f"blake3 1.8.8 ({sta02.CRATES_IO}): atlasd -> fsqlite -> blake3"),
            ({"source": "git+https://host/blake3#1"}, "blake3 1.8.7 (git+https://host/blake3#1): atlasd -> fsqlite -> blake3"),
            ({"script": "psm"}, f"psm 1.0.0 ({sta02.CRATES_IO}): atlasd -> fsqlite -> psm"),
            ({"script": "atlasd"}, "atlasd 1.0.0 (path): atlasd"),
        ):
            self.assertEqual(judged(**change), [f"{unknown}, {script}"])

        # Empty dep_kinds must NOT bypass dependency checks, tokio must be rejected, and non-git fsqlite sources fail!
        empty_kinds_meta = {
            "packages": [
                {"id": "atlasd", "name": "atlasd", "version": "1.0.0", "links": None, "targets": [], "source": None, "dependencies": []},
                {"id": "fsqlite", "name": "fsqlite", "version": "1.0.0", "links": None, "targets": [], "source": f"registry+https://evil#{commit}", "dependencies": []},
                {"id": "tokio-util", "name": "tokio-util", "version": "0.7.0", "links": None, "targets": [], "source": sta02.CRATES_IO, "dependencies": []},
                {"id": "cc", "name": "cc", "version": "1.0.0", "links": None, "targets": [], "source": sta02.CRATES_IO, "dependencies": []},
            ],
            "resolve": {
                "root": "atlasd",
                "nodes": [
                    {"id": "atlasd", "features": [], "deps": [{"pkg": "fsqlite", "dep_kinds": []}]},
                    {"id": "fsqlite", "features": [], "deps": [{"pkg": "tokio-util", "dep_kinds": []}, {"pkg": "cc", "dep_kinds": []}]},
                    {"id": "tokio-util", "features": [], "deps": []},
                    {"id": "cc", "features": [], "deps": []},
                ],
            },
        }
        hard_problems, _ = sta02.judge_graph(empty_kinds_meta, commit)
        self.assertTrue(any("another FrankenSQLite" in p for p in hard_problems), hard_problems)
        self.assertTrue(any("forbidden tokio dependency, tokio-util" in p for p in hard_problems), hard_problems)
        self.assertTrue(any("needs a C compiler: atlasd -> fsqlite -> cc" in p for p in hard_problems), hard_problems)

    def test_a_refused_graph_withholds_the_whole_run(self) -> None:
        """`fos-y2bn3`: with a `cargo` that says what the test wants. No case may start, and there is always a record."""
        commit = self.pinned()

        def graph(tool: list[str]) -> str:
            names = ["atlasd", "fsqlite", *tool]
            return json.dumps({
                "packages": [
                    {"id": name, "name": name, "version": "1.0.0", "links": None, "targets": [], "dependencies": [],
                     "source": f"git+https://host/sql#{commit}" if name == "fsqlite" else None} for name in names],
                "resolve": {"root": "atlasd", "nodes": [
                    {"id": name, "features": [], "deps": [{"pkg": dep, "dep_kinds": [{"kind": None}]} for dep in names[at + 1:at + 2]]}
                    for at, name in enumerate(names)]},
            })

        program = f"""#!{sys.executable} -IB
import pathlib, sys
here = pathlib.Path(__file__).parent
target = sys.argv[sys.argv.index("--filter-platform") + 1]
if not {{"--locked", "--offline"}} <= set(sys.argv):
    sys.exit("the lock file could change")
(here / "asked" / target).touch()
print((here / (target if (here / target).exists() else "any")).read_text())
sys.exit((here / "exit").read_text() or 0)
"""
        with tempfile.TemporaryDirectory(prefix="fos-sta02-") as td:
            here = Path(td)
            (here / "asked").mkdir()
            (here / "cargo").write_text(program, encoding="utf-8")
            (here / "cargo").chmod(0o755)
            (here / "any").write_text(graph([]), encoding="utf-8")
            musl = here / "aarch64-unknown-linux-musl"
            started: list[str] = []

            def no_engine(_run: str, _canary: str, case: str, number: int) -> dict[str, Any]:
                started.append(case)
                return {"case": case, "attempt": number, "outcome": "did_not_run", "exit": 2, "report": {"reason": "no engine"}}

            def run(why: str = "", lock: Path = sta02.CONSTELLATION_LOCK, planted: str = PLANTED_STACK) -> tuple[int, dict[str, Any]]:
                """The run's exit code and record. `why` is what this `cargo` says when it fails."""
                (here / "exit").write_text(why, encoding="utf-8")
                started.clear()
                said = io.StringIO()
                with (mock.patch.dict(os.environ, {"PATH": f"{here}{os.pathsep}{os.environ['PATH']}"}),
                      mock.patch.object(sta02, "CONSTELLATION_LOCK", lock),
                      mock.patch.dict(globals(), {"attempt": no_engine, "planted_stack": lambda: planted}),
                      contextlib.redirect_stdout(said)):
                    code = run_e2e()
                return code, json.loads(said.getvalue().splitlines()[-1])

            # Without a defect the cases start. They find no engine, and that is no pass.
            code, record = run()
            self.assertEqual((code, record["verdict"], record["did_not_run"]), (2, "did_not_run", 2 * len(UNITS)))
            self.assertEqual(set(started), {*UNITS, "unknown-foreign-sta02-case"})
            self.assertEqual({each.name for each in (here / "asked").iterdir()}, {
                "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-musl", "aarch64-apple-darwin"})
            code, record = run(planted="nothing")
            self.assertEqual((code, record["verdict"]), (1, "failed"))

            # Unknown-case failure or canary leak must NEVER be downgraded to did_not_run when atlasd is absent!
            def bad_unknown(_run: str, _canary: str, case: str, number: int) -> dict[str, Any]:
                started.append(case)
                if case == "unknown-foreign-sta02-case":
                    return {"case": case, "attempt": number, "outcome": "passed", "exit": 0, "leaked_canary": False, "report": {}}
                return {"case": case, "attempt": number, "outcome": "did_not_run", "exit": 2, "report": {"reason": "no engine"}}

            said_unk = io.StringIO()
            with (mock.patch.dict(os.environ, {"PATH": f"{here}{os.pathsep}{os.environ['PATH']}"}),
                  mock.patch.object(sta02, "CONSTELLATION_LOCK", sta02.CONSTELLATION_LOCK),
                  mock.patch.dict(globals(), {"attempt": bad_unknown, "planted_stack": lambda: PLANTED_STACK}),
                  contextlib.redirect_stdout(said_unk)):
                code_unk = run_e2e()
            rec_unk = json.loads(said_unk.getvalue().splitlines()[-1])
            self.assertEqual((code_unk, rec_unk["verdict"]), (1, "failed"))

            refused = {"FileNotFoundError": (2, "did_not_run", {"lock": here / "missing"}),
                       "no registry": (2, "did_not_run", {"why": "no registry"}),
                       "Cargo.lock does not fit": (1, "failed", {"why": "error: because --locked was passed"}),
                       "aarch64-unknown-linux-musl: needs a C compiler: atlasd -> fsqlite -> psm -> cc": (1, "failed", {})}
            for reason, (code, verdict, change) in refused.items():
                with self.subTest(reason):
                    if not change:
                        musl.write_text(graph(["psm", "cc"]), encoding="utf-8")
                    seen, record = run(**change)
                    self.assertEqual((seen, record["verdict"], started), (code, verdict, []))
                    self.assertIn(reason, record["first_divergence"])
                    self.assertEqual((record["expected"], record["passed"], record["failed"], record["did_not_run"]),
                                     (2 * len(UNITS), 0, 0, 2 * len(UNITS)))
                    self.assertTrue({"run", "target", "embedding", "inputs", "elapsed_ms", "replay_cmd"} <= set(record))

    @staticmethod
    def pinned() -> str:
        return sta02.load_frankensqlite_pin()["observed_commit"]

    def test_verified_producer_never_grants_consumer_durable_pass(self) -> None:
        self.assertEqual(sta02.durable_ucr_check_verdict("open", False), "blocked_upstream_ucr")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", False), "did_not_run")
        self.assertEqual(sta02.durable_ucr_check_verdict("verified", 1), "did_not_run")  # type: ignore[arg-type]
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
            for wrong in ([[{"real": "0" * 16}]], [["0"]], [[None]], [], [[0], [0]], {"error": "no such table"}, 42):
                self.assertIsNotNone(sta02.first_difference(query, conn, [wrong]), wrong)
            gen_digest = sta02.digest(conn)
        finally:
            conn.close()

        # Bool-as-int spoofing (`False == 0`, `True == 1`) must fail closed across all judges!
        gen_hash = sta02.compute_witness_chain_hash([])
        cuts = {0: gen_hash, 1: "sha256:" + "1" * 64, 2: "sha256:" + "2" * 64}
        self.assertIsNotNone(sta02.judge_settings({"settings": {"s": [1, True]}, "unknown": "nonexistent_magic_pragma"}))
        self.assertIsNone(sta02.judge_settings({"settings": {"s": [1, 1]}, "unknown": "no such pragma: nonexistent_magic_pragma"}))
        self.assertIsNotNone(sta02.judge_readers([], {0: gen_hash}, {"seen": [{"cut": [False, gen_hash], "answer": None}]}))
        good_run = {
            "failures": [],
            "copies": [[[0, gen_hash], gen_digest, 1], [[0, gen_hash], gen_digest, 1], [[0, gen_hash], gen_digest, 1]],
            "ends": [[[0, gen_hash], gen_digest, 1]],
            "short": 0,
            "refused": 1,
        }
        lying_run = {"failures": [[1, "corrupt"]], "copies": [], "ends": [], "short": 0, "refused": 0}
        crash_rep = {"runs": {k: copy.deepcopy(good_run) for k in ("lost", "kept", "torn", "failing")} | {"lying": lying_run}}
        self.assertIsNone(sta02.judge_crashes([], {0: gen_hash}, crash_rep))
        bool_seq = copy.deepcopy(crash_rep)
        bool_seq["runs"]["kept"]["copies"][0][0][0] = False
        self.assertIsNotNone(sta02.judge_crashes([], {0: gen_hash}, bool_seq))
        bool_short = copy.deepcopy(crash_rep)
        bool_short["runs"]["kept"]["short"] = False
        self.assertIsNotNone(sta02.judge_crashes([], {0: gen_hash}, bool_short))
        bool_refused = copy.deepcopy(crash_rep)
        bool_refused["runs"]["failing"]["refused"] = True
        self.assertIsNotNone(sta02.judge_crashes([], {0: gen_hash}, bool_refused))

        # judge_replay & judge_interrupt reject bool-as-int cut/sent spoofing!
        ev1 = [sta02.FROZEN_WITNESS_EVENTS[0]]
        h1 = sta02.compute_witness_chain_hash(ev1)
        self.assertIsNotNone(sta02.judge_replay(ev1, [], {"cut": [True, h1], "integrity": "ok", "statements": [], "digest": gen_digest, "answers": []}))
        self.assertIsNotNone(sta02.judge_interrupt([], ev1, 1, {
            "from": [False, gen_hash], "before": gen_digest, "cut": [1, h1], "digest": gen_digest,
            "stops": [{"sent": 1, "outcome": "cancelled", "cut": [0, gen_hash], "digest": gen_digest, "head": "behind"}],
        }))

        # Strict JSON rejects duplicate keys, NaN, and deeply nested recursion bombs.
        for bad_json in ('{"a":1,"a":2}', '{"a":NaN}', "[" * 1500 + "]" * 1500):
            with self.assertRaises(ValueError):
                sta02._strict_json_loads(bad_json)

        # Unicode-escaped canary leak in child JSON output must be caught AND redacted from emitted report!
        canary = "CANARY_STA02_ESC01"
        escaped_out = json.dumps({"matched": True, "note": canary}).replace("C", r"\u0043", 1).encode("utf-8")
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 0, escaped_out, b"")):
            ev = attempt("r-esc", canary, next(iter(UNITS)), 1)
        self.assertTrue(ev["leaked_canary"])
        self.assertEqual(ev["outcome"], "failed")
        self.assertNotIn(canary, json.dumps(ev))

        # Timeout carrying JSON-escaped canary in stderr must also be caught and redacted.
        esc_err = ('{"err":"\\u0043' + canary[1:] + '"}').encode("utf-8")
        with mock.patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 600, output=b"", stderr=esc_err)
        ):
            ev_to = attempt("r-to", canary, next(iter(UNITS)), 1)
        self.assertTrue(ev_to["leaked_canary"])
        self.assertEqual(ev_to["outcome"], "failed")
        self.assertNotIn(canary, json.dumps(ev_to))
        self.assertNotIn("\\u0043", json.dumps(ev_to))

        # Duplicate JSON keys from child process must fail attempt().
        dup_out = b'{"matched": false, "matched": true}'
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 0, dup_out, b"")):
            ev_dup = attempt("r-dup", canary, next(iter(UNITS)), 1)
        self.assertEqual(ev_dup["outcome"], "failed")


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    if canary in text:
        return True
    if "\\u" in text or "\\U" in text or "\\/" in text:
        try:
            if _contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            for line in text.splitlines():
                stripped = line.strip()
                starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
                if not starts:
                    continue
                try:
                    if _contains_canary(json.loads(stripped[min(starts):]), canary):
                        return True
                except (ValueError, RecursionError):
                    pass
    return False


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def attempt(run_id: str, canary: str, case_id: str, number: int) -> dict[str, Any]:
    started = time.monotonic()
    try:
        done = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), "--case", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=dict(os.environ, FOS_STA02_CANARY=canary),
            check=False,
            timeout=600,
        )
    except subprocess.TimeoutExpired as exc:
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
        return {
            "run": run_id,
            "case": case_id,
            "unit": UNITS.get(case_id),
            "attempt": number,
            "outcome": "failed",
            "exit": -1,
            "leaked_canary": leaked,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "report": (
                {"problem": "case timed out after 600s (canary redacted)"}
                if leaked
                else {"problem": f"case timed out after 600s: {err[-400:]!r}"}
            ),
            "replay_cmd": f"python3 -IB scripts/check_sta02.py --atlasd PATH --case {case_id}",
        }
    except OSError as exc:
        return {
            "run": run_id,
            "case": case_id,
            "unit": UNITS.get(case_id),
            "attempt": number,
            "outcome": "did_not_run",
            "exit": 2,
            "leaked_canary": False,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "report": {"reason": f"failed to execute checker: {exc}"},
            "replay_cmd": f"python3 -IB scripts/check_sta02.py --atlasd PATH --case {case_id}",
        }
    out = done.stdout.decode("utf-8", errors="replace")
    err = done.stderr.decode("utf-8", errors="replace")
    parse_ok = False
    try:
        parsed = sta02._strict_json_loads(out)
        if isinstance(parsed, dict):
            report: dict[str, Any] = parsed
            parse_ok = True
        else:
            report = {"problem": f"non-object JSON report: {type(parsed).__name__}"}
    except ValueError as exc:
        report = {"problem": f"no valid report ({exc}): {out[:200]!r} {err[-400:]!r}"}
    leaked = (
        _text_contains_canary(out, canary)
        or _text_contains_canary(err, canary)
        or _contains_canary(report, canary)
    )
    if leaked:
        report = {"problem": "canary leaked (output redacted)"}
    passed = parse_ok and done.returncode == 0 and report.get("matched") is True and not leaked
    return {
        "run": run_id,
        "case": case_id,
        "unit": UNITS.get(case_id),
        "attempt": number,
        "outcome": "passed" if passed else "did_not_run" if (parse_ok and done.returncode == 2 and not leaked) else "failed",
        "exit": done.returncode,
        "leaked_canary": leaked,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "report": report,
        "replay_cmd": f"python3 -IB scripts/check_sta02.py --atlasd PATH --case {case_id}",
    }


PLANTED_STACK = "needs a C compiler: atlasd -> stacker -> psm -> cc"


def planted_stack() -> str:
    """What the check says of a copy in which `atlasd` uses `stacker` again, which uses `psm`, which calls `cc`."""
    with tempfile.TemporaryDirectory(prefix="fos-sta02-") as td:
        services = Path(td) / "crates" / "services"
        services.mkdir(parents=True)
        # The crates next to it are only read.
        for folder, copy in ((ROOT / "crates", services.parent), (ROOT / "crates" / "services", services)):
            for each in folder.iterdir():
                if each.name not in ("services", "atlasd"):
                    (copy / each.name).symlink_to(each)
        atlasd = services / "atlasd"
        shutil.copytree(sta02.ATLASD, atlasd, ignore=shutil.ignore_patterns("target"))
        for name, needs in (("stacker", '[dependencies]\npsm = { path = "../psm" }'), ("psm", '[build-dependencies]\ncc = "1"')):
            (atlasd / name / "src").mkdir(parents=True)
            (atlasd / name / "src" / "lib.rs").touch()
            (atlasd / name / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n\n{needs}\n', encoding="utf-8")
        manifest = atlasd / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(text.replace("[dependencies]\n", '[dependencies]\nstacker = { path = "stacker" }\n', 1), encoding="utf-8")
        # Cargo itself adds the two to the lock file of the copy.
        done = subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1", "--manifest-path", str(manifest)],
                              capture_output=True, check=False, timeout=240)
        if done.returncode != 0:
            raise sta02.GraphMissingError(f"cargo metadata for the planted copy: {done.stderr.decode(errors='replace')[-600:]}")
        try:
            sta02.resolved_graphs(atlasd)
        except ValueError as exc:
            return str(exc)
    return "nothing"


def run_e2e() -> int:
    started = time.monotonic()
    run_id = f"sta02-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA02_{uuid.uuid4().hex[:10]}"

    def digest(path: Path) -> str | None:
        try:
            if not path.is_file():
                return None
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return None

    inputs = {
        "tree": os.environ.get("FOS_SOURCE_TREE"),
        "host": f"{platform.machine()} {platform.system()}",
        # The file that was started. Nothing says that it was built from this tree.
        "atlasd_sha256": digest(Path(os.environ.get("FOS_ATLASD", ""))),
        "cargo_lock_sha256": digest(sta02.ATLASD / "Cargo.lock"),
        "constellation_lock_sha256": digest(sta02.CONSTELLATION_LOCK),
    }
    record = {
        "run": run_id,
        "target": "STA.02 G1 FrankenSQLite qualification",
        "embedding": "Hosted",
        "inputs": inputs,
        "expected": 2 * len(UNITS),
        "replay_cmd": "python3 -IB scripts/test_sta02_e2e.py --unit --e2e --atlasd PATH",
    }
    try:
        inputs["graphs"] = sta02.resolved_graphs()
        planted = planted_stack()
    except (sta02.GraphMissingError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        # The qualification is withheld: no case runs.
        verdict = "failed" if isinstance(exc, (ValueError, KeyError, TypeError)) else "did_not_run"
        print(json.dumps({**record, "verdict": verdict, "first_divergence": f"{type(exc).__name__}: {exc}", "passed": 0, "failed": 0,
                          "did_not_run": 2 * len(UNITS), "elapsed_ms": int((time.monotonic() - started) * 1000)}, sort_keys=True))
        return {"failed": 1, "did_not_run": 2}[verdict]
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(attempt, run_id, canary, case, n) for case in UNITS for n in (1, 2)]
        unknown = pool.submit(attempt, run_id, canary, "unknown-foreign-sta02-case", 1)
        events = [job.result() for job in jobs]
    for event in events:
        print(json.dumps(event, sort_keys=True))

    divergences = []
    caught = PLANTED_STACK in planted
    if not caught:
        divergences.append(f"a planted C stack got through; the check said: {planted}")
    unknown_res = unknown.result()
    unknown_ok = unknown_res["exit"] == 2 and not unknown_res.get("leaked_canary")
    if not unknown_ok:
        divergences.append("an unknown case did not end cleanly with exit 2")
    for first, second in zip(events[::2], events[1::2]):
        steady = [{k: v for k, v in event["report"].items() if k != "sampled"} for event in (first, second)]
        for event in (first, second):
            if event["outcome"] != "passed":
                why = event["report"].get("problem") or event["report"].get("reason") or event["report"].get("controls")
                divergences.append(f"{event['case']}, attempt {event['attempt']}: {event['outcome']}: {why}")
        if json.dumps(steady[0], sort_keys=True, allow_nan=False) != json.dumps(steady[1], sort_keys=True, allow_nan=False):
            divergences.append(f"{first['case']}: the two attempts differ")
    memory = events[-1]["report"]
    profile_sel = memory.get("profile_selection")
    if not isinstance(profile_sel, dict) or profile_sel.get("selected_profile") != "memory_fallback_checkpoint_replay":
        divergences.append("the memory profile was not selected")
    outcomes = [event["outcome"] for event in events]
    did_not_run = "did_not_run" in outcomes and "failed" not in outcomes and caught and unknown_ok
    summary = {
        **record,
        "oracle_version": sta02.ORACLE_VERSION,
        "planted_c_stack": planted,
        "frankensqlite_pin": sta02.load_frankensqlite_pin()["observed_commit"],
        "six_durable_verdicts": memory.get("six_durable_verdicts"),
        "memory_profile": memory.get("memory_profile"),
        "profile_selection": memory.get("profile_selection"),
        "passed": outcomes.count("passed"),
        "failed": outcomes.count("failed"),
        "did_not_run": outcomes.count("did_not_run"),
        "first_divergence": next(iter(divergences), None),
        "verdict": "passed" if not divergences else "did_not_run" if did_not_run else "failed",
        "elapsed_ms": int((time.monotonic() - started) * 1000),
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
