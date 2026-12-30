#!/usr/bin/env python3
"""GOV.03 (`fos-wapqj`) unit and end-to-end verification harness.

Exercises `scripts/check_constellation.py` against the real `constellation.lock`,
`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`, workspace `Cargo.toml` manifests, and
isolated mutated fixtures in a scratch directory under `$BIG_SCRATCH` (or temp).
Never mutates the repository working tree.

Invocation:
  python3 -IB scripts/test_gov03_e2e.py --unit -v
  python3 -IB scripts/test_gov03_e2e.py [--events PATH]

Exit codes:
  0  every frozen case executed and matched expectations
  1  any case failed, leaked a canary, or mutated the repository lock
  2  required files unavailable, or the cases that ended are not exactly PLANNED_CASES
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_constellation.py"
LOCK_FILE = ROOT / "constellation.lock"
PLAN_FILE = ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"

sys.path.insert(0, str(ROOT / "scripts"))
import check_constellation as cc  # noqa: E402

# The cases of the end-to-end run in their order, step 1 first. A run that drops, adds, doubles or
# reorders one did not run.
PLANNED_CASES = (
    "clean-live-repo-check",
    "ucr19-ledger-report",
    "missing-plan-project-rejected",
    "unclassified-candidate-project-rejected",
    "missing-owner-or-role-rejected",
    "removed-nested-crate-and-changed-alias-probe",
    "removed-nested-crate-and-changed-alias-baseline-lock",
    "sibling-checkout-path-dep-rejected",
    "patch-crates-io-sibling-path-rejected",
    "unlinked-admitted-commit-honesty-rejected",
    "unproven-ucr-closure-rejected",
    "mixed-image-duplicate-asupersync-only",
    "mixed-image-external-raptorq-only",
    "converged-image-control",
    "unclassified-and-forbidden-c-instance",
    "missing-lock-unavailable-exit-2",
    "unproven-ucr-verification-rejected",
    "linked-closure-second-asupersync",
    "linked-closure-second-raptorq",
    "linked-closure-other-revision",
    "linked-closure-without-lock-file",
    "linked-closure-c-compiler-through-stacker",
    "linked-closure-blake3-not-pure",
    "clean-fixture-repeat",
)


def plan_gap(ended: list[tuple[int, str]]) -> str | None:
    """Says how the ended (step, case) pairs differ from PLANNED_CASES, or None if they do not."""
    planned = list(enumerate(PLANNED_CASES, start=1))
    if ended == planned:
        return None
    missing = [pair for pair in planned if pair not in ended]
    foreign = [pair for pair in ended if pair not in planned]
    twice = sorted({pair for pair in ended if ended.count(pair) > 1})
    return f"{len(planned)} cases planned, {len(ended)} ended; missing {missing}, not planned {foreign}, twice {twice}"


# ---------------------------------------------------------------------------
# Unit tests (`--unit`)
# ---------------------------------------------------------------------------


class Gov03UnitTests(unittest.TestCase):
    """Focused unit tests for GOV.03 parsing and attribution helpers."""

    def test_split_outside_parens_preserves_multi_alias_clause(self) -> None:
        parts = cc.split_outside_parens("remote_compilation_helper (RCH, RABS)")
        self.assertEqual(parts, ["remote_compilation_helper (RCH, RABS)"])
        items = cc.parse_sec28_items("remote_compilation_helper (RCH, RABS)", 69)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "remote_compilation_helper")
        self.assertTrue(items[0]["audited"])
        self.assertEqual(items[0]["inline_aliases"], ["RCH", "RABS"])

    def test_parse_sec28_per_item_and_row_daggers(self) -> None:
        row35 = cc.parse_sec28_items("toon_rust; toon-go \u2020, toon_bend \u2020", 35)
        by_id35 = {i["id"]: i for i in row35}
        self.assertTrue(by_id35["toon_rust"]["audited"])
        self.assertFalse(by_id35["toon-go"]["audited"])
        self.assertFalse(by_id35["toon_bend"]["audited"])

        row66 = cc.parse_sec28_items("beads_viewer \u2020, beads_viewer_rust (`bvr`)", 66)
        by_id66 = {i["id"]: i for i in row66}
        self.assertFalse(by_id66["beads_viewer"]["audited"])
        self.assertTrue(by_id66["beads_viewer_rust"]["audited"])
        self.assertEqual(by_id66["beads_viewer_rust"]["inline_aliases"], ["bvr"])

        row75 = cc.parse_sec28_items(
            "aadc (an ASCII-diagram border fixer), and one unpublished utility \u2020", 75
        )
        by_id75 = {i["id"]: i for i in row75}
        self.assertFalse(by_id75["aadc"]["audited"])
        self.assertEqual(by_id75["aadc"]["inline_aliases"], [])
        self.assertEqual(by_id75["unpublished_group_row_75"]["unpublished_count"], 1)

    def test_parse_plan_exact_counts(self) -> None:
        plan_text = PLAN_FILE.read_text(encoding="utf-8")
        row_count, expected_projects = cc.parse_plan_sec28(plan_text)
        expected_ucrs = cc.parse_plan_sec36(plan_text)
        expected_c = cc.parse_plan_sec324(plan_text)

        self.assertEqual(row_count, 76)
        self.assertEqual(len(expected_projects), 132)
        self.assertEqual(
            sum(p["unpublished_count"] for p in expected_projects.values()), 13
        )
        self.assertEqual(len(expected_ucrs), 42)
        self.assertEqual(
            sum(len(u["issue_urls"]) for u in expected_ucrs.values()), 53
        )
        self.assertEqual(len(expected_c), 21)

    def test_baseline_diff_emits_separate_nested_and_alias_attribution(self) -> None:
        base_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
        cand_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))

        for proj in cand_data["project"]:
            if proj["id"] == "franken_firmware":
                proj["nested_crates"] = [
                    n for n in proj["nested_crates"] if n["crate"] != "franken-journal"
                ]
            if proj["id"] == "beads_rust":
                for alias in proj["aliases"]:
                    if alias["alias"] == "br":
                        alias["pinned_source"] = "git+https://example.invalid/tampered-br"

        errors = cc.check_baseline_lock_diff(base_data, cand_data)
        codes = {e["code"] for e in errors}
        self.assertEqual(codes, {"MissingNestedCrate", "AliasSourceMismatch"})
        nested_err = next(e for e in errors if e["code"] == "MissingNestedCrate")
        alias_err = next(e for e in errors if e["code"] == "AliasSourceMismatch")
        self.assertEqual(nested_err["attribution"], "nested_crate")
        self.assertEqual(nested_err["retained_pin"]["crate"], "franken-journal")
        self.assertEqual(alias_err["attribution"], "alias_source")
        self.assertEqual(
            alias_err["retained_pin"]["pinned_source"],
            "git+https://github.com/Dicklesworthstone/beads_rust#0dcfa2bd",
        )

    def test_image_convergence_checks_asupersync_and_raptorq_independently(self) -> None:
        lock_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))

        asup_only_bad = {
            "image": "g3-asup-only",
            "asupersync_entries": [
                {"consumer": "atlasd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "br", "version": "0.6.2", "source": "crates-io"},
            ],
            "raptorq_entries": [
                {"consumer": "atlasd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "br", "crate": "asupersync", "source": "asupersync-builtin"},
            ],
        }
        errs_a = cc.check_image_convergence(asup_only_bad, lock_data)
        codes_a = {e["code"] for e in errs_a}
        self.assertIn("MultipleAsupersyncLines", codes_a)
        self.assertIn("AsupersyncVersionMismatch", codes_a)
        self.assertNotIn("MultipleRaptorqSources", codes_a)
        self.assertNotIn("NonTargetRaptorqSource", codes_a)

        rq_only_bad = {
            "image": "g3-rq-only",
            "asupersync_entries": [
                {"consumer": "atlasd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "fcp", "version": "0.7.0", "source": "git+asup#48af8f9"},
            ],
            "raptorq_entries": [
                {"consumer": "atlasd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "fcp", "crate": "raptorq", "source": "crates-io-raptorq-2.0"},
            ],
        }
        errs_r = cc.check_image_convergence(rq_only_bad, lock_data)
        codes_r = {e["code"] for e in errs_r}
        self.assertIn("MultipleRaptorqSources", codes_r)
        self.assertIn("NonTargetRaptorqSource", codes_r)
        self.assertNotIn("MultipleAsupersyncLines", codes_r)
        self.assertNotIn("AsupersyncVersionMismatch", codes_r)

    def test_ucr_verified_requires_producer_evidence_commit_and_lock_sha(self) -> None:
        plan_text = PLAN_FILE.read_text(encoding="utf-8")
        base_lock = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
        # Clean repo lock with verified UCR-21 & UCR-22 must pass.
        ok_errs, _ = cc.validate_lock_and_plan(base_lock, plan_text)
        self.assertEqual(ok_errs, [])

        baseline_verified = {
            "state": "verified",
            "producer_evidence": "verified-in-unit-test",
            "producer_commit": "0123456789abcdef0123456789abcdef01234567",
            "producer_lock_sha256": "a" * 64,
        }
        for mut_name, patch in (
            ("missing_evidence", {"producer_evidence": ""}),
            ("bad_commit", {"producer_commit": "not-a-hex-sha"}),
            ("bad_lock_sha", {"producer_lock_sha256": "deadbeef"}),
        ):
            with self.subTest(case=mut_name):
                mut_lock = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
                for u in mut_lock["ucr"]:
                    if u["id"] == "UCR-22":
                        u.update(baseline_verified)
                        u.update(patch)
                mut_errs, _ = cc.validate_lock_and_plan(mut_lock, plan_text)
                codes = {e["code"] for e in mut_errs}
                self.assertIn("UnprovenUcrVerification", codes)

    def test_pass1_fresh_eyes_hardening(self) -> None:
        lock_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
        plan_text = PLAN_FILE.read_text(encoding="utf-8")

        # 1. Empty image profile cannot pass vacuously.
        empty_errs = cc.check_image_convergence(
            {"image": "empty", "asupersync_entries": [], "raptorq_entries": []},
            lock_data,
        )
        self.assertEqual(
            {e["code"] for e in empty_errs},
            {"EmptyAsupersyncEntries", "EmptyRaptorqEntries"},
        )

        # 2. Mismatched id vs instance OR unknown id with valid instance in C census probe is caught.
        c_errs = cc.check_c_census_probe(
            {"instances": [{"id": "C-16", "instance": "librogue_c", "surface": "confined-zone"}]},
            lock_data,
        )
        self.assertEqual([e["code"] for e in c_errs], ["CCensusInstanceMismatch"])
        c_unknown_id = cc.check_c_census_probe(
            {"instances": [{"id": "C-999", "instance": "`franken_node` tree-sitter and grammar builds", "surface": "confined-zone"}]},
            lock_data,
        )
        self.assertEqual([e["code"] for e in c_unknown_id], ["UnclassifiedCInstance"])

        # 2b. Unadmitted git dep lacking `#rev` cannot match empty `admitted_commit=""`, and optional blake3 `pure` is NOT excused.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-closure-") as td_c:
            ws_c = copy_minimal_workspace(Path(td_c))
            lock_c = ws_c / "crates" / "services" / "atlasd" / "Cargo.lock"
            lock_c.write_text(
                lock_c.read_text(encoding="utf-8")
                + '\n[[package]]\nname = "frankensearch-unrev"\nversion = "0.1.0"\n'
                'source = "git+https://github.com/Dicklesworthstone/frankensearch"\n',
                encoding="utf-8",
            )
            man_c = ws_c / "crates" / "services" / "atlasd" / "Cargo.toml"
            man_txt = man_c.read_text(encoding="utf-8")
            self.assertIn('blake3 = {', man_txt)
            man_c.write_text(
                man_txt.replace('blake3 = {', 'blake3 = { optional = true, ', 1),
                encoding="utf-8",
            )
            errs_c, _ = cc.check_linked_closure(man_c, ws_c, lock_data)
            codes_c = {e["code"] for e in errs_c}
            self.assertIn("LinkedRevisionMismatch", codes_c)
            self.assertIn("CBuildPath", codes_c)

        # 2c. P2-6: Tokio-ecosystem dependencies in any manifest or lockfile are rejected, and
        #     cross-manifest asupersync divergence across linked closures is caught.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-tokio-") as td_t:
            ws_t = copy_minimal_workspace(Path(td_t))
            man_t = ws_t / "crates" / "services" / "atlasd" / "Cargo.toml"
            man_t_txt = man_t.read_text(encoding="utf-8")
            self.assertIn("[dependencies]\n", man_t_txt)
            man_t.write_text(
                man_t_txt.replace("[dependencies]\n", '[dependencies]\nhyper-util = "0.1"\n', 1),
                encoding="utf-8",
            )
            lock_t = ws_t / "crates" / "services" / "atlasd" / "Cargo.lock"
            lock_t.write_text(
                lock_t.read_text(encoding="utf-8")
                + '\n[[package]]\nname = "tokio"\nversion = "1.40.0"\n',
                encoding="utf-8",
            )
            errs_t, _ = cc.scan_workspace_manifests(ws_t, lock_data)
            tokio_crates = {
                e["crate"] for e in errs_t if e["code"] == "ForbiddenTokioDependency"
            }
            self.assertIn("hyper-util", tokio_crates)
            self.assertIn("tokio", tokio_crates)

        with tempfile.TemporaryDirectory(prefix="fos-gov03-xasup-") as td_x:
            ws_x = copy_minimal_workspace(Path(td_x))
            lock_x = ws_x / "crates" / "services" / "atlasd" / "Cargo.lock"
            orig_lock_x = lock_x.read_text(encoding="utf-8")
            mutated_lock_x = orig_lock_x.replace('version = "0.7.0"', 'version = "0.6.9"', 1)
            self.assertNotEqual(mutated_lock_x, orig_lock_x)
            lock_x.write_text(mutated_lock_x, encoding="utf-8")
            errs_x, _ = cc.scan_workspace_manifests(ws_x, lock_data)
            self.assertIn("MultipleAsupersyncLines", {e["code"] for e in errs_x})

        # 3. Dangling open_ucrs, bool plan_row, int audited, bool unpublished_count, and null consumer_evidence rejected.
        mut_lock = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
        mut_lock["project"][0]["open_ucrs"] = ["UCR-999"]
        mut_lock["project"][0]["plan_row"] = True
        mut_lock["project"][0]["audited"] = 1
        mut_lock["project"][0]["unpublished_count"] = False
        mut_lock["ucr"][0]["state"] = "closed-with-consumer-evidence"
        mut_lock["ucr"][0]["consumer_evidence"] = None
        lock_errs, _ = cc.validate_lock_and_plan(mut_lock, plan_text)
        codes = {e["code"] for e in lock_errs}
        self.assertIn("UnknownProjectUcr", codes)
        self.assertIn("InvalidPlanRow", codes)
        self.assertIn("PlanDrift", codes)
        self.assertIn("UnpublishedGroupCountDrift", codes)
        self.assertIn("UnprovenUcrClosure", codes)

        # 4. Duplicate JSON keys and NaN constants in probe JSON files are rejected.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-json-") as td:
            dup_p = Path(td) / "dup.json"
            dup_p.write_text('{"projects":[],"projects":[]}', encoding="utf-8")
            _, err_dup = cc._load_json_probe(dup_p, "candidate_inventory")
            self.assertIsNotNone(err_dup)
            self.assertEqual(err_dup["code"], "InvalidProbeJson")
            nan_p = Path(td) / "nan.json"
            nan_p.write_text('{"projects":[NaN]}', encoding="utf-8")
            _, err_nan = cc._load_json_probe(nan_p, "candidate_inventory")
            self.assertIsNotNone(err_nan)
            self.assertEqual(err_nan["code"], "InvalidProbeJson")

        # 5. Only a run of exactly the planned cases counts. Equal headline counts are not enough.
        ended = list(enumerate(PLANNED_CASES, start=1))
        self.assertIsNone(plan_gap(ended))
        for changed in (
            [],
            ended[:-1],
            ended + ended[-1:],
            ended[:-1] + ended[:1],
            ended[:-1] + [(len(ended), "another-case")],
            [ended[1], ended[0], *ended[2:]],
        ):
            self.assertIsNotNone(plan_gap(changed), changed)

    def test_the_closures_linked_in_this_tree_hold(self) -> None:
        """The landing gate runs only these unit tests, so this one judges the tree's own lock files."""
        lock_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
        errors, report = cc.scan_workspace_manifests(ROOT, lock_data)
        self.assertEqual(errors, [])
        self.assertEqual(
            [closure["manifest"] for closure in report["linked_closures"]],
            ["crates/lab/fos-lab-asupersync/Cargo.toml", "crates/services/atlasd/Cargo.toml", "crates/services/ffsd/Cargo.toml"],
        )
        with tempfile.TemporaryDirectory(prefix="fos-gov03-c-") as td:
            ws = copy_minimal_workspace(Path(td))
            plant_stacker(ws)
            errors, _ = cc.scan_workspace_manifests(ws, lock_data)
            self.assertEqual([(error["code"], error["chain"]) for error in errors], [("CBuildPath", way) for way in STACKER_WAYS])

    def test_non_suite_lock_tokio_git_origin_blake3_dup_and_symlink_refusal(self) -> None:
        lock_data = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))

        # 1. Transitive tokio in a NON-suite crate's Cargo.lock (fos-utils) is caught.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-nonsuite-") as td:
            ws = copy_minimal_workspace(Path(td))
            utils_lock = ws / "crates" / "tools" / "fos-utils" / "Cargo.lock"
            utils_lock.write_text(
                utils_lock.read_text(encoding="utf-8")
                + '\n[[package]]\nname = "tokio-util"\nversion = "0.7.12"\n',
                encoding="utf-8",
            )
            # Also inject [package] build = "../../outside.rs" escape and a symlinked dir.
            utils_toml = ws / "crates" / "tools" / "fos-utils" / "Cargo.toml"
            utils_toml.write_text(
                utils_toml.read_text(encoding="utf-8").replace(
                    "[package]\n", '[package]\nbuild = "../../../../outside-build.rs"\n', 1
                ),
                encoding="utf-8",
            )
            outside_dir = Path(td) / "outside_dir"
            outside_dir.mkdir()
            (ws / "crates" / "tools" / "linked_crate").symlink_to(outside_dir)
            errs, _ = cc.scan_workspace_manifests(ws, lock_data)
            codes = {e["code"] for e in errs}
            self.assertIn("ForbiddenTokioDependency", codes)
            self.assertIn("SiblingPathEscape", codes)
            self.assertIn("ForbiddenSymlink", codes)

        # 2. Duplicate blake3 version in Cargo.lock cannot piggyback on pure, and spoofed git host is refused.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-git-blake3-") as td:
            ws = copy_minimal_workspace(Path(td))
            atlas_lock = ws / "crates" / "services" / "atlasd" / "Cargo.lock"
            raw = atlas_lock.read_text(encoding="utf-8")
            spoofed = raw.replace(
                "git+https://github.com/Dicklesworthstone/frankensqlite",
                "git+https://evil.example/attacker/frankensqlite",
                1,
            )
            self.assertNotEqual(spoofed, raw)
            spoofed += '\n[[package]]\nname = "blake3"\nversion = "0.3.8"\ndependencies = [\n "cc",\n]\n'
            atlas_lock.write_text(spoofed, encoding="utf-8")
            errs, _ = cc.check_linked_closure(
                ws / "crates" / "services" / "atlasd" / "Cargo.toml", ws, lock_data
            )
            codes = {e["code"] for e in errs}
            self.assertIn("UntrustedGitSource", codes)
            self.assertIn("CBuildPath", codes)

    def test_runner_strict_json_timeout_canary_and_symlink_controls(self) -> None:
        from unittest import mock

        # Strict JSON decoding rejects duplicate keys, NaN, and non-dict root JSON.
        self.assertEqual(_strict_json_loads('{"ok": true}'), {"ok": True})
        for bad in ('{"a": 1, "a": 2}', '{"x": NaN}', '["list"]'):
            with mock.patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 0, stdout=bad, stderr="")
            ):
                rc, _, _, parsed = run_checker(["--check"])
            self.assertEqual(rc, 0)
            self.assertIsNone(parsed)

        # Timeout yields exit 124 (failed), OSError yields -1 (never unhandled crash).
        with mock.patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 1, output="partial", stderr="")
        ):
            rc_t, out_t, _, parsed_t = run_checker(["--check"])
        self.assertEqual((rc_t, out_t, parsed_t), (124, "partial", None))

        with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
            rc_o, _, err_o, parsed_o = run_checker(["--check"])
        self.assertEqual((rc_o, parsed_o), (-1, None))
        self.assertIn("exec error", err_o)

        # JSON-escaped canary (\u0043...) is detected even without raw substring match.
        tok = "CANARY_GOV03_SECRET"
        escaped = '{"err": "\\u0043ANARY_GOV03_SECRET"}'
        self.assertNotIn(tok, escaped)
        self.assertTrue(_text_contains_canary(escaped, tok))
        self.assertFalse(_text_contains_canary('{"err": "clean"}', tok))

        # Symlink --events output path is refused fail-closed.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-sym-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            real_ev = Path(td) / "real.jsonl"
            real_ev.write_text("", encoding="utf-8")
            sym_ev = Path(td) / "sym.jsonl"
            sym_ev.symlink_to(real_ev)
            self.assertEqual(run_e2e_suite(sym_ev), 1)


# ---------------------------------------------------------------------------
# E2E harness helpers
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_head() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"gov03-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def copy_minimal_workspace(dest: Path) -> Path:
    """Copy the root manifest, every crate manifest and their lock files into a temp workspace."""
    ws = dest / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "Cargo.toml", ws / "Cargo.toml")
    for manifest in sorted([*(ROOT / "crates").rglob("Cargo.toml"), *(ROOT / "crates").rglob("Cargo.lock")]):
        rel = manifest.relative_to(ROOT)
        if "target" in rel.parts:
            continue
        target = ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, target)
    return ws


# How the C compiler gets into atlasd with `plant_stacker`.
STACKER_WAYS = [
    ["atlasd", "fsqlite", "fsqlite-core", "stacker", "psm", "cc"],
    ["atlasd", "fsqlite", "fsqlite-core", "stacker", "cc"],
]


def plant_stacker(ws: Path) -> str:
    """Let FrankenSQLite's core depend on `stacker` again in the workspace copy `ws`."""
    cargo_lock = ws / "crates" / "services" / "atlasd" / "Cargo.lock"
    before = cargo_lock.read_text(encoding="utf-8")
    earlier, core, rest = before.partition('name = "fsqlite-core"\n')
    after = earlier + core + rest.replace("dependencies = [\n", 'dependencies = [\n "stacker",\n', 1)
    assert after != before, "the change must modify Cargo.lock"
    source = "registry+https://github.com/rust-lang/crates.io-index"
    after += (
        f'\n[[package]]\nname = "psm"\nversion = "0.1.28"\nsource = "{source}"\ndependencies = [\n "cc",\n]\n'
        f'\n[[package]]\nname = "stacker"\nversion = "0.1.22"\nsource = "{source}"\ndependencies = [\n "cc",\n "psm",\n]\n'
    )
    cargo_lock.write_text(after, encoding="utf-8")
    return after


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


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


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = _coerce_text(text)
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _obj_contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in s or "\\/" in s:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                s.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def run_checker(args: list[str], env_extra: dict[str, str] | None = None) -> tuple[int, str, str, dict[str, Any] | None]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        return 124, _coerce_text(exc.stdout), _coerce_text(exc.stderr), None
    except OSError as exc:
        return -1, "", f"exec error: {exc}", None
    parsed: dict[str, Any] | None = None
    try:
        obj = _strict_json_loads(proc.stdout)
        if isinstance(obj, dict):
            parsed = obj
    except (ValueError, RecursionError):
        parsed = None
    return proc.returncode, proc.stdout, proc.stderr, parsed


def _error_codes(payload: dict[str, Any] | None) -> list[str]:
    if not isinstance(payload, dict):
        return []
    return [str(e.get("code", "")) for e in payload.get("errors", []) if isinstance(e, dict)]


def run_e2e_suite(events_path: Path | None) -> int:
    if events_path is not None and events_path.is_symlink():
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": "refusing symlink events path",
                },
                indent=2,
            )
        )
        return 1
    if not CHECKER.is_file() or not LOCK_FILE.is_file() or not PLAN_FILE.is_file():
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "reason": "Missing checker, constellation.lock, or COMPREHENSIVE_PLAN_FOR_FRANKENOS.md",
                },
                indent=2,
            )
        )
        return 2

    run_id = f"gov03-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    initial_lock_sha = sha256_bytes(LOCK_FILE.read_bytes())
    scratch = make_scratch_dir()
    canary = f"CANARY_SECRET_{uuid.uuid4().hex[:12]}"
    events: list[dict[str, Any]] = []
    failures: list[str] = []

    def record_case(
        step: int,
        case_id: str,
        fixture_digest: str,
        expected: dict[str, Any],
        observed: dict[str, Any],
        divergence: str | None,
        leaked: bool,
        elapsed_ms: int,
        replay_cmd: str,
    ) -> None:
        ev = {
            "run": run_id,
            "step": step,
            "case": case_id,
            "tree": tree,
            "fixture": fixture_digest,
            "expected": expected,
            "observed": observed,
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay_cmd,
        }
        events.append(ev)
        if divergence is not None or leaked:
            failures.append(f"{case_id}: {divergence or 'canary leaked'}")

    def exec_case(
        step: int,
        case_id: str,
        cli_args: list[str],
        fixture_bytes: bytes,
        expected_exit: int,
        validator: Any,
    ) -> None:
        t0 = time.monotonic()
        rc, stdout, stderr, payload = run_checker(
            cli_args, env_extra={"FOS_GOV03_CANARY_TOKEN": canary}
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (
            _text_contains_canary(stdout, canary)
            or _text_contains_canary(stderr, canary)
            or (payload is not None and _obj_contains_canary(payload, canary))
        )
        codes = [] if leaked else _error_codes(payload)
        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif rc != expected_exit:
            divergence = f"exit code expected {expected_exit}, observed {rc}"
        elif payload is None:
            divergence = f"non-JSON stdout: {stdout[:200]!r}"
        else:
            divergence = validator(payload, codes)

        replay_cmd = " ".join(
            ["python3", "-IB", "scripts/check_constellation.py", *cli_args]
        )
        record_case(
            step=step,
            case_id=case_id,
            fixture_digest=sha256_bytes(fixture_bytes)[:16],
            expected={"exit": expected_exit},
            observed={
                "exit": rc,
                "status": None if leaked else (payload.get("status") if isinstance(payload, dict) else None),
                "error_codes": codes,
            },
            divergence=divergence,
            leaked=leaked,
            elapsed_ms=elapsed_ms,
            replay_cmd=replay_cmd,
        )

    lock_text = LOCK_FILE.read_text(encoding="utf-8")

    # 1. Clean live repo check
    exec_case(
        1,
        "clean-live-repo-check",
        ["--check"],
        lock_text.encode("utf-8"),
        0,
        lambda p, _c: (
            None
            if (
                p.get("status") == "pass"
                and p.get("inventory", {}).get("plan_rows") == 76
                and p.get("inventory", {}).get("projects") == 132
                and p.get("inventory", {}).get("unpublished_repositories") == 13
                and p.get("inventory", {}).get("ucrs") == 42
                and p.get("inventory", {}).get("ucr_issue_urls") == 53
                and p.get("inventory", {}).get("c_census_rows") == 21
                and p.get("workspace_manifests", {}).get("sibling_path_escapes") == 0
                and [closure["manifest"] for closure in p.get("workspace_manifests", {}).get("linked_closures", [])]
                == ["crates/lab/fos-lab-asupersync/Cargo.toml", "crates/services/atlasd/Cargo.toml", "crates/services/ffsd/Cargo.toml"]
            )
            else f"unexpected clean summary: {p.get('inventory')} {p.get('workspace_manifests')}"
        ),
    )

    # 2. UCR-19 convergence ledger report
    def validate_ucr19(p: dict[str, Any], _c: list[str]) -> str | None:
        if p.get("target_asupersync_line") != "0.7.0":
            return "target_asupersync_line != 0.7.0"
        if p.get("target_raptorq_source") != "asupersync-builtin":
            return "target_raptorq_source != asupersync-builtin"
        if p.get("ucr19_open") is not True or p.get("converged") is not False:
            return "UCR-19 must honestly report ucr19_open=true and converged=false at G0"
        if not p.get("ucr19_upstream_trackers", {}).get(
            "producer_only_not_integration_evidence"
        ):
            return "missing producer_only_not_integration_evidence flag"
        br = next((c for c in p.get("consumers", []) if c["id"] == "beads_rust"), None)
        if br is None or br.get("asupersync_line") != "0.6.2+0.5.0-mixed":
            return f"unexpected beads_rust UCR-19 entry: {br}"
        return None

    exec_case(
        2,
        "ucr19-ledger-report",
        ["--report-ucr19"],
        lock_text.encode("utf-8"),
        0,
        validate_ucr19,
    )

    # 3. Missing §28 project rejected
    c3_dir = scratch / "case03"
    c3_dir.mkdir()
    mut_missing = lock_text.replace('id = "frankensqlite"', 'id = "frankensqlite_renamed"', 1)
    c3_lock = c3_dir / "constellation.lock"
    c3_lock.write_text(mut_missing, encoding="utf-8")
    exec_case(
        3,
        "missing-plan-project-rejected",
        ["--check", "--lock", str(c3_lock)],
        mut_missing.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if ("MissingPlanProject" in c and "UnclassifiedProject" in c)
            else f"expected MissingPlanProject + UnclassifiedProject, got {c}"
        ),
    )

    # 4. Unclassified newly discovered project in candidate inventory
    c4_dir = scratch / "case04"
    c4_dir.mkdir()
    c4_probe = c4_dir / "candidate.json"
    c4_payload = json.dumps(
        {
            "projects": [
                {"id": "asupersync", "class": "ADAPT", "owner": "RTM.03"},
                {"id": "franken_mystery_tool", "class": "", "owner": "", "role": ""},
            ]
        },
        indent=2,
    )
    c4_probe.write_text(c4_payload, encoding="utf-8")
    exec_case(
        4,
        "unclassified-candidate-project-rejected",
        ["--check", "--candidate-inventory", str(c4_probe)],
        c4_payload.encode("utf-8"),
        1,
        lambda p, c: (
            None
            if (
                "UnclassifiedProject" in c
                and any(
                    e.get("project") == "franken_mystery_tool"
                    for e in p.get("errors", [])
                )
            )
            else f"expected UnclassifiedProject for franken_mystery_tool, got {c}"
        ),
    )

    # 5. Missing owner/role in candidate inventory rejected with retained pin
    c5_dir = scratch / "case05"
    c5_dir.mkdir()
    c5_probe = c5_dir / "candidate.json"
    c5_payload = json.dumps(
        {"projects": [{"id": "asupersync", "owner": "", "role": ""}]},
        indent=2,
    )
    c5_probe.write_text(c5_payload, encoding="utf-8")
    exec_case(
        5,
        "missing-owner-or-role-rejected",
        ["--check", "--candidate-inventory", str(c5_probe)],
        c5_payload.encode("utf-8"),
        1,
        lambda p, c: (
            None
            if (
                c.count("MissingOwnerOrRole") == 2
                and all("retained_pin" in e for e in p.get("errors", []))
            )
            else f"expected 2 MissingOwnerOrRole with retained_pin, got {c}"
        ),
    )

    # 6. Core fos-wapqj control (via probes): remove a nested crate AND change
    #    one source behind an alias in ONE run -> TWO separate attribution errors
    #    with original pins retained!
    c6_dir = scratch / "case06"
    c6_dir.mkdir()
    c6_nested = c6_dir / "nested_probe.json"
    c6_alias = c6_dir / "alias_probe.json"
    c6_nested_txt = json.dumps(
        {
            "projects": {
                "franken_firmware": {
                    "nested_crates": [
                        "franken-update",
                        "franken-dsp",
                        "franken-clock",
                        "franken-stream",
                        "franken-hal",
                    ]
                }
            }
        },
        indent=2,
    )
    c6_alias_txt = json.dumps(
        {
            "aliases": [
                {
                    "project": "beads_rust",
                    "alias": "asupersync_mcp",
                    "target_crate": "asupersync",
                    "observed_source": "git+https://example.invalid/rogue-asupersync",
                    "observed_version": "0.5.0",
                }
            ]
        },
        indent=2,
    )
    c6_nested.write_text(c6_nested_txt, encoding="utf-8")
    c6_alias.write_text(c6_alias_txt, encoding="utf-8")

    def validate_case6(p: dict[str, Any], c: list[str]) -> str | None:
        if set(c) != {"MissingNestedCrate", "AliasSourceMismatch"}:
            return f"expected exact pair MissingNestedCrate + AliasSourceMismatch, got {c}"
        errs = p.get("errors", [])
        n_err = next(e for e in errs if e["code"] == "MissingNestedCrate")
        a_err = next(e for e in errs if e["code"] == "AliasSourceMismatch")
        if n_err.get("attribution") != "nested_crate":
            return f"wrong nested attribution: {n_err}"
        if n_err.get("retained_pin", {}).get("crate") != "franken-journal":
            return f"original nested pin not retained: {n_err}"
        if a_err.get("attribution") != "alias_source":
            return f"wrong alias attribution: {a_err}"
        if (
            a_err.get("retained_pin", {}).get("pinned_source")
            != "registry+https://github.com/rust-lang/crates.io-index"
            or a_err.get("retained_pin", {}).get("pinned_version") != "0.5.0"
        ):
            return f"original alias pin not retained: {a_err}"
        return None

    exec_case(
        6,
        "removed-nested-crate-and-changed-alias-probe",
        [
            "--check",
            "--nested-probe",
            str(c6_nested),
            "--alias-probe",
            str(c6_alias),
        ],
        (c6_nested_txt + c6_alias_txt).encode("utf-8"),
        1,
        validate_case6,
    )

    # 7. Core fos-wapqj control (via mutated candidate lock vs --baseline-lock):
    #    remove nested crate `fsqlite` from frankensqlite AND change `br` alias source.
    c7_dir = scratch / "case07"
    c7_dir.mkdir()
    c7_lock = c7_dir / "candidate_constellation.lock"
    mut_c7 = lock_text.replace(
        '{ crate = "fsqlite", role = "FrankenSQLite public facade crate", first_gate = "G1" }, ',
        "",
        1,
    ).replace(
        'pinned_source = "git+https://github.com/Dicklesworthstone/beads_rust#0dcfa2bd"',
        'pinned_source = "git+https://example.invalid/forked-beads-rust#deadbeef"',
        1,
    )
    assert mut_c7 != lock_text, "case07 mutation must modify lock"
    c7_lock.write_text(mut_c7, encoding="utf-8")

    def validate_case7(p: dict[str, Any], c: list[str]) -> str | None:
        # atlasd links fsqlite, so without its row the declared link leads nowhere either.
        want = {"MissingNestedCrate", "AliasSourceMismatch", "MissingDeclaredSuiteLink"}
        if set(c) != want:
            return f"expected exactly {sorted(want)}, got {c}"
        errs = p.get("errors", [])
        n_err = next(e for e in errs if e["code"] == "MissingNestedCrate")
        a_err = next(e for e in errs if e["code"] == "AliasSourceMismatch")
        if n_err.get("retained_pin", {}).get("crate") != "fsqlite":
            return f"retained nested pin missing fsqlite: {n_err}"
        if (
            a_err.get("retained_pin", {}).get("pinned_source")
            != "git+https://github.com/Dicklesworthstone/beads_rust#0dcfa2bd"
        ):
            return f"retained alias pin wrong: {a_err}"
        return None

    exec_case(
        7,
        "removed-nested-crate-and-changed-alias-baseline-lock",
        ["--check", "--lock", str(c7_lock), "--baseline-lock", str(LOCK_FILE)],
        mut_c7.encode("utf-8"),
        1,
        validate_case7,
    )

    # 8. Sibling-checkout relative path dependency escape rejected
    c8_dir = scratch / "case08"
    ws8 = copy_minimal_workspace(c8_dir)
    escape_dir = ws8 / "crates" / "fake-escape"
    escape_dir.mkdir(parents=True, exist_ok=True)
    escape_toml = (
        '[package]\nname = "fake-escape"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[dependencies]\nfrankensearch = { path = "../../../frankensearch" }\n'
    )
    (escape_dir / "Cargo.toml").write_text(escape_toml, encoding="utf-8")
    exec_case(
        8,
        "sibling-checkout-path-dep-rejected",
        ["--check", "--workspace-root", str(ws8)],
        escape_toml.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if ("SiblingPathEscape" in c and "UnadmittedSuiteDependency" in c)
            else f"expected SiblingPathEscape + UnadmittedSuiteDependency, got {c}"
        ),
    )

    # 9. [patch.crates-io] sibling checkout smuggling rejected
    c9_dir = scratch / "case09"
    ws9 = copy_minimal_workspace(c9_dir)
    patch_block = '\n[patch.crates-io]\nfrankenfs = { path = "../frankenfs" }\n'
    ws9_root_toml = (ws9 / "Cargo.toml").read_text(encoding="utf-8") + patch_block
    (ws9 / "Cargo.toml").write_text(ws9_root_toml, encoding="utf-8")
    exec_case(
        9,
        "patch-crates-io-sibling-path-rejected",
        ["--check", "--workspace-root", str(ws9)],
        patch_block.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if "SiblingPathEscape" in c
            else f"expected SiblingPathEscape for [patch.crates-io], got {c}"
        ),
    )

    # 10. Unlinked admitted_commit honesty violation rejected (no crate here links frankensearch)
    c10_dir = scratch / "case10"
    c10_dir.mkdir()
    c10_lock = c10_dir / "constellation.lock"
    mut_c10 = lock_text.replace(
        'admitted_commit = ""\nobserved_commit = "a01ca5aefb3d1d872404965070fd9b3f8c968662"',
        'admitted_commit = "a01ca5aefb3d1d872404965070fd9b3f8c968662"\nobserved_commit = "a01ca5aefb3d1d872404965070fd9b3f8c968662"',
        1,
    )
    assert mut_c10 != lock_text, "case10 mutation must modify lock"
    c10_lock.write_text(mut_c10, encoding="utf-8")
    exec_case(
        10,
        "unlinked-admitted-commit-honesty-rejected",
        ["--check", "--lock", str(c10_lock)],
        mut_c10.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if "UnlinkedAdmittedCommit" in c
            else f"expected UnlinkedAdmittedCommit, got {c}"
        ),
    )

    # 11. Unproven UCR closure rejected (producer issue alone != integration evidence)
    c11_dir = scratch / "case11"
    c11_dir.mkdir()
    c11_lock = c11_dir / "constellation.lock"
    mut_c11 = lock_text.replace(
        'id = "UCR-19"\nstate = "open"',
        'id = "UCR-19"\nstate = "closed-with-consumer-evidence"',
        1,
    )
    assert mut_c11 != lock_text, "case11 mutation must modify lock"
    c11_lock.write_text(mut_c11, encoding="utf-8")
    exec_case(
        11,
        "unproven-ucr-closure-rejected",
        ["--check", "--lock", str(c11_lock)],
        mut_c11.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if "UnprovenUcrClosure" in c
            else f"expected UnprovenUcrClosure, got {c}"
        ),
    )

    # 12. Mixed image: duplicate asupersync lines ONLY (independent of RaptorQ)
    c12_dir = scratch / "case12"
    c12_dir.mkdir()
    c12_prof = c12_dir / "image.json"
    c12_txt = json.dumps(
        {
            "image": "g3-mixed-asupersync",
            "asupersync_entries": [
                {"consumer": "atlasd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "br", "version": "0.6.2", "source": "crates-io"},
            ],
            "raptorq_entries": [
                {"consumer": "atlasd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "br", "crate": "asupersync", "source": "asupersync-builtin"},
            ],
        },
        indent=2,
    )
    c12_prof.write_text(c12_txt, encoding="utf-8")
    exec_case(
        12,
        "mixed-image-duplicate-asupersync-only",
        ["--check", "--enforce-image-convergence", "--image-profile", str(c12_prof)],
        c12_txt.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if (
                "MultipleAsupersyncLines" in c
                and "AsupersyncVersionMismatch" in c
                and "MultipleRaptorqSources" not in c
                and "NonTargetRaptorqSource" not in c
            )
            else f"expected asupersync-only rejection, got {c}"
        ),
    )

    # 13. Mixed image: duplicate/external RaptorQ ONLY (independent of asupersync)
    c13_dir = scratch / "case13"
    c13_dir.mkdir()
    c13_prof = c13_dir / "image.json"
    c13_txt = json.dumps(
        {
            "image": "g3-mixed-raptorq",
            "asupersync_entries": [
                {"consumer": "atlasd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "fcp", "version": "0.7.0", "source": "git+asup#48af8f9"},
            ],
            "raptorq_entries": [
                {"consumer": "atlasd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "fcp", "crate": "raptorq", "source": "crates-io-raptorq-2.0"},
            ],
        },
        indent=2,
    )
    c13_prof.write_text(c13_txt, encoding="utf-8")
    exec_case(
        13,
        "mixed-image-external-raptorq-only",
        ["--check", "--enforce-image-convergence", "--image-profile", str(c13_prof)],
        c13_txt.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if (
                "MultipleRaptorqSources" in c
                and "NonTargetRaptorqSource" in c
                and "MultipleAsupersyncLines" not in c
                and "AsupersyncVersionMismatch" not in c
            )
            else f"expected raptorq-only rejection, got {c}"
        ),
    )

    # 14. Converged image positive control
    c14_dir = scratch / "case14"
    c14_dir.mkdir()
    c14_prof = c14_dir / "image.json"
    c14_txt = json.dumps(
        {
            "image": "g3-converged-control",
            "asupersync_entries": [
                {"consumer": "atlasd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "ffsd", "version": "0.7.0", "source": "git+asup#48af8f9"},
                {"consumer": "br", "version": "0.7.0", "source": "git+asup#48af8f9"},
            ],
            "raptorq_entries": [
                {"consumer": "atlasd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "ffsd", "crate": "asupersync", "source": "asupersync-builtin"},
                {"consumer": "br", "crate": "asupersync", "source": "asupersync-builtin"},
            ],
        },
        indent=2,
    )
    c14_prof.write_text(c14_txt, encoding="utf-8")
    exec_case(
        14,
        "converged-image-control",
        ["--check", "--enforce-image-convergence", "--image-profile", str(c14_prof)],
        c14_txt.encode("utf-8"),
        0,
        lambda p, c: (
            None if (p.get("status") == "pass" and not c) else f"expected pass, got {c}"
        ),
    )

    # 15. C/C++ census probe: unclassified lib + forbidden excluded-native on trusted-native
    c15_dir = scratch / "case15"
    c15_dir.mkdir()
    c15_probe = c15_dir / "c_probe.json"
    c15_txt = json.dumps(
        {
            "instances": [
                {"instance": "librogue_c", "surface": "trusted-native"},
                {
                    "id": "C-16",
                    "instance": "`franken_node` tree-sitter and grammar builds",
                    "surface": "trusted-native",
                },
            ]
        },
        indent=2,
    )
    c15_probe.write_text(c15_txt, encoding="utf-8")
    exec_case(
        15,
        "unclassified-and-forbidden-c-instance",
        ["--check", "--c-census-probe", str(c15_probe)],
        c15_txt.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if set(c) == {"UnclassifiedCInstance", "ForbiddenNativeCInstance"}
            else f"expected UnclassifiedCInstance + ForbiddenNativeCInstance, got {c}"
        ),
    )

    # 16. Missing input file yields exit 2 (three-state did-not-run contract)
    missing_lock = scratch / "does-not-exist.lock"
    exec_case(
        16,
        "missing-lock-unavailable-exit-2",
        ["--check", "--lock", str(missing_lock)],
        b"missing-lock",
        2,
        lambda p, c: (
            None
            if (p.get("status") == "did-not-run" and "MissingLockFile" in c)
            else f"expected did-not-run + MissingLockFile, got {p}"
        ),
    )

    # 17. Unproven UCR verification rejected (state="verified" requires producer evidence, commit, lock sha256)
    c17_dir = scratch / "case17"
    c17_dir.mkdir()
    c17_lock = c17_dir / "constellation.lock"
    mut_c17 = lock_text.replace(
        'id = "UCR-19"\nstate = "open"',
        'id = "UCR-19"\nstate = "verified"',
        1,
    )
    assert mut_c17 != lock_text, "case17 mutation must modify lock"
    c17_lock.write_text(mut_c17, encoding="utf-8")
    exec_case(
        17,
        "unproven-ucr-verification-rejected",
        ["--check", "--lock", str(c17_lock)],
        mut_c17.encode("utf-8"),
        1,
        lambda _p, c: (
            None
            if "UnprovenUcrVerification" in c
            else f"expected UnprovenUcrVerification, got {c}"
        ),
    )

    # 18-21. One defect each in what Cargo resolved for atlasd, the crate that links the suite
    registry = "registry+https://github.com/rust-lang/crates.io-index"

    def injected(name: str, version: str) -> Any:
        extra = (
            f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{registry}"\n\n'
            f'[[package]]\nname = "fake-late"\nversion = "1.0.0"\ndependencies = [\n "{name} {version}",\n]\n\n'
        )
        return lambda text: text.replace("[[package]]\n", extra + "[[package]]\n", 1)

    projects = tomllib.loads(lock_text)["project"]
    revision = next(proj["admitted_commit"] for proj in projects if proj["id"] == "frankensqlite")
    for step, case_id, change, expected_codes in (
        (18, "linked-closure-second-asupersync", injected("asupersync", "0.6.2"), {"MultipleAsupersyncLines", "AsupersyncVersionMismatch"}),
        (19, "linked-closure-second-raptorq", injected("raptorq", "2.0.2"), {"MultipleRaptorqSources", "NonTargetRaptorqSource"}),
        (20, "linked-closure-other-revision", lambda text: text.replace(f"#{revision}", "#" + "0" * 40, 1), {"LinkedRevisionMismatch"}),
        (21, "linked-closure-without-lock-file", None, {"UnresolvedLinkedClosure"}),
    ):
        ws = copy_minimal_workspace(scratch / f"case{step}")
        cargo_lock = ws / "crates" / "services" / "atlasd" / "Cargo.lock"
        before = cargo_lock.read_text(encoding="utf-8")
        after = change(before) if change else ""
        assert after != before, f"case{step} mutation must modify Cargo.lock"
        if change:
            cargo_lock.write_text(after, encoding="utf-8")
        else:
            cargo_lock.unlink()
        exec_case(
            step,
            case_id,
            ["--check", "--workspace-root", str(ws)],
            after.encode("utf-8"),
            1,
            lambda _p, c, want=expected_codes: None if set(c) == want else f"expected exactly {want}, got {c}",
        )

    # 22. The stack-growing crate comes back into FrankenSQLite's core, and with it a C compiler
    # (UCR-42). The refusal shows the way there.
    ws = copy_minimal_workspace(scratch / "case22")
    exec_case(
        22,
        "linked-closure-c-compiler-through-stacker",
        ["--check", "--workspace-root", str(ws)],
        plant_stacker(ws).encode("utf-8"),
        1,
        lambda p, c: (
            None
            if set(c) == {"CBuildPath"} and [error["chain"] for error in p["errors"]] == STACKER_WAYS
            else f"expected {STACKER_WAYS}, got {p.get('errors')}"
        ),
    )

    # 23. Without `pure`, BLAKE3's build script compiles C and assembly.
    ws = copy_minimal_workspace(scratch / "case23")
    manifest = ws / "crates" / "services" / "atlasd" / "Cargo.toml"
    before = manifest.read_text(encoding="utf-8")
    after = before.replace('features = ["pure"]', "features = []", 1)
    assert after != before, "case23 mutation must modify Cargo.toml"
    manifest.write_text(after, encoding="utf-8")
    exec_case(
        23,
        "linked-closure-blake3-not-pure",
        ["--check", "--workspace-root", str(ws)],
        after.encode("utf-8"),
        1,
        lambda p, c: (
            None
            if c == ["CBuildPath"] and p["errors"][0]["chain"] == ["atlasd", "blake3", "cc"]
            else f"expected one CBuildPath for blake3, got {p.get('errors')}"
        ),
    )

    # 24. Clean-fixture repeat + repository lock immutability verification
    final_lock_sha = sha256_bytes(LOCK_FILE.read_bytes())
    exec_case(
        24,
        "clean-fixture-repeat",
        ["--check"],
        LOCK_FILE.read_bytes(),
        0,
        lambda p, c: (
            None
            if (
                p.get("status") == "pass"
                and not c
                and final_lock_sha == initial_lock_sha
                and p.get("lock_sha256") == initial_lock_sha
            )
            else f"repeat mismatch or lock mutated: initial={initial_lock_sha} final={final_lock_sha}"
        ),
    )

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    gap = plan_gap([(ev["step"], ev["case"]) for ev in events])
    summary = {
        "run": run_id,
        "tree": tree,
        "status": "failed" if failures else "did-not-run" if gap else "passed",
        "plan_gap": gap,
        "cases_planned": len(PLANNED_CASES),
        "cases_total": len(events),
        "cases_passed": len(events) - len(failures),
        "cases_failed": len(failures),
        "lock_sha256_unchanged": final_lock_sha == initial_lock_sha,
        "lock_sha256": final_lock_sha,
        "events_path": str(out_events),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if failures else 2 if gap else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GOV.03 unit and E2E test runner.")
    parser.add_argument(
        "--unit",
        action="store_true",
        help="Run Python unittest suite instead of full E2E subprocess suite",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="Optional output path for structured JSONL E2E events",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov03UnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1

    return run_e2e_suite(args.events)


if __name__ == "__main__":
    sys.exit(main())
