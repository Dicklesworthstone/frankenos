"""REL.02 integrated unit + end-to-end verification script (fos-glemb).

Prerequisites:
  - Python 3.11+, Git
  - `registries/claims.toml`, `registries/invariants.toml`, `registries/proof_manifest.toml`,
    `registries/unsafe_ledger.toml`, `IMPLEMENTATION_STATUS.md`, `docs/NEGATIVE_EVIDENCE.md`,
    `README.md`, `scripts/render_status.py`

Invocation:
  python3 -IB scripts/test_rel02_e2e.py          # scripted E2E harness
  python3 -IB scripts/test_rel02_e2e.py --unit   # focused unittest controls

Clean setup & teardown:
  Copies fixture files into an isolated scratch directory per case under `$BIG_SCRATCH`
  (or system temp), never modifying repository files. Retains `events.jsonl` and exits 0
  only when every frozen case executed and matched (1 on failure, 2 on unrun).
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render_status as rs
from landing_gate import fixture_git_env, reconcile_static_events, scenario_tree


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/render_status.py"
HEAD_COMMIT = "7a3e27252ee1f84fab9a87cf101aef8a632351e8"
SNAPSHOT_TREE = "5fea176f661271469553052a915c3d4834409934"
OLD_COMMIT = "76cd228000000000000000000000000000000000"

# Frozen case inventory: case_id -> (expected_exit, required_substrings)
CASES = {
    "live-repo-status-check": (0, ("status=passed", "claims=7", "targets=3", "unrun=12", "evidence=historical-fixture")),
    "missing-gate-report": (2, ("status=unavailable", "reason=MissingFile")),
    "valid-fixture-with-gate-report": (0, ("status=passed", "unrun=12")),
    "hosted-presented-as-native": (1, ("status=failed", "group=Claims", "key=CLM-02", "reason=EmbeddingMismatch")),
    "stale-commit-in-ledger-row": (1, ("status=failed", "group=Claims", "key=CLM-01", "reason=StaleCommit")),
    "unrun-lane-propagates-to-status": (0, ("status=rendered", "unrun=12")),
    "omitted-unrun-lane-rejected": (1, ("status=failed", "group=StatusDoc", "key=LAB.02 fresh seeds", "reason=MissingUnrunLane")),
    "claim-without-gate-result": (1, ("status=failed", "group=Claims", "key=CLM-01", "reason=MissingGateResult")),
    "readme-unledgered-measurement": (1, ("status=failed", "group=Readme", "key=Status", "reason=UnledgeredMeasurement")),
    "readme-invented-target": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-wrong-threshold": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-reversed-threshold": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-inclusive-threshold": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-measured-target": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-unledgered-ratio": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-wrong-gate": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-extra-measurement": (1, ("status=failed", "group=Readme", "reason=UnledgeredMeasurement")),
    "readme-status-mismatch": (1, ("status=failed", "group=Readme", "key=Status", "reason=ReadmeStatusMismatch")),
    "invalid-target-marked-measured": (1, ("status=failed", "group=Targets", "key=TGT-01", "reason=InvalidTargetClaim")),
    "release-notes-registry-diff": (0, ("Added (1): CLM-99", "Removed (0): none")),
    "preflight-refuses-dnr-and-missing-input": (1, ("status=failed", "group=Preflight", "key=DNR-001", "reason=DoNotRetryMatched")),
    "missing-claims-file": (2, ("status=unavailable", "reason=MissingFile")),
    "unverified-summary": (1, ("group=GateReport", "reason=UnverifiedReport")),
    "staged-preview": (1, ("group=GateReport", "reason=CommittedReportRequired")),
    "foreign-tree": (1, ("group=GateReport", "reason=StaleTree")),
    "arm-missing": (1, ("key=FRM.03 QEMU aarch64", "reason=MissingGateResult")),
    "fixture-missing-lab": (1, ("group=GateReport", "reason=InvalidHistoricalResults")),
    "arm-unrun": (1, ("key=CLM-07", "reason=MissingGateResult")),
    "arm-failed": (1, ("key=CLM-07", "reason=MissingGateResult")),
    "fixture-promoted": (1, ("group=GateReport", "reason=InvalidHistoricalResults")),
    "readme-guest-scope": (1, ("group=Readme", "reason=ReadmeStatusMismatch")),
    "readme-plan-count": (1, ("group=Readme", "reason=ReadmeStatusMismatch")),
    "readme-suite-convergence": (1, ("group=Readme", "reason=ReadmeStatusMismatch")),
    "readme-lead-scope-mutated": (1, ("group=Readme", "key=LeadScope", "reason=ReadmeStatusMismatch")),
    "readme-inventory-note-mutated": (1, ("group=Readme", "key=InventoryNote", "reason=ReadmeStatusMismatch")),
    "readme-verification-note-mutated": (1, ("group=Readme", "key=VerificationNote", "reason=ReadmeStatusMismatch")),
    "live-controlled-two-target-pass": (2, ("status=incomplete", "evidence=controlled-fixture", "failed=0", "verifier=", "report_sha256=", "renderer_sha256=")),
    "live-refuse-promote-to-newer-tree": (1, ("group=GateReport", "key=commit", "reason=StaleCommit")),
    "live-drop-arm-receipt": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "live-exchange-targets": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "live-same-commit-wrong-tree": (1, ("group=GateReport", "key=tree", "reason=StaleTree")),
    "live-alter-one-receipt-binding": (1, ("group=GateReport", "key=verifier", "reason=VerificationFailed")),
    "live-alter-one-receipt-field": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "live-reuse-staged-preview": (1, ("group=GateReport", "key=mode", "reason=CommittedReportRequired")),
    "live-force-zero-cases": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "live-flip-unrun-in-summary-only": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "live-failed-assertion-in-arm-reported": (1, ("status=failed", "evidence=controlled-fixture", "failed=1")),
    "live-foreign-root-and-historical-as-current-refused": (1, ("group=GateReport", "key=root", "reason=ForeignRoot")),
}


def sha_tree(directory: Path) -> str:
    hasher = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        rel = path.relative_to(directory).as_posix()
        hasher.update(rel.encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def base_gate_report(commit: str = HEAD_COMMIT) -> dict:
    return {
        "commit": commit,
        "tree": SNAPSHOT_TREE,
        "lanes": {
            "controls": {"verdict": "passed", "embedding": "Simulated", "commit": commit},
            "services": {"verdict": "passed", "embedding": "Hosted+Simulated", "commit": commit},
            "registry-check": {"verdict": "passed", "embedding": "Static", "commit": commit},
            "hosted-macos": {"verdict": "did not run", "embedding": "Hosted", "commit": commit},
            "FRM.02 QEMU x86_64": {"verdict": "did not run", "embedding": "Native", "commit": commit},
            "LAB.02 fresh seeds": {"verdict": "did not run", "embedding": "Simulated", "commit": commit},
            "LAB.04 kernel oracles": {"verdict": "did not run", "embedding": "Simulated", "commit": commit},
            "LAB.09 fuzz replay": {"verdict": "did not run", "embedding": "Simulated", "commit": commit},
            "FRM.03 QEMU aarch64": {"verdict": "did not run", "embedding": "Native", "commit": commit},
            "GOV.09 MIR verification": {"verdict": "did not run", "embedding": "Static", "commit": commit},
            "GOV.04 G0 specifications": {"verdict": "did not run", "embedding": "Static", "commit": commit},
            "AGT.01 Nerve surfaces": {"verdict": "did not run", "embedding": "Contract", "commit": commit},
            "Appendix C G0 checkers": {"verdict": "did not run", "embedding": "Static", "commit": commit},
        },
    }


def copy_fixture(dest: Path, *, omit_claims: bool = False) -> None:
    (dest / "registries").mkdir(parents=True)
    (dest / "docs").mkdir(parents=True)
    for name in ("claims.toml", "invariants.toml", "proof_manifest.toml", "unsafe_ledger.toml"):
        if omit_claims and name == "claims.toml":
            continue
        shutil.copy2(ROOT / "registries" / name, dest / "registries" / name)
    shutil.copy2(ROOT / "docs/NEGATIVE_EVIDENCE.md", dest / "docs/NEGATIVE_EVIDENCE.md")
    shutil.copy2(ROOT / "IMPLEMENTATION_STATUS.md", dest / "IMPLEMENTATION_STATUS.md")
    shutil.copy2(ROOT / "README.md", dest / "README.md")
    for name in ("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md", "constellation.lock"):
        shutil.copy2(ROOT / name, dest / name)


class Rel02UnitControls(unittest.TestCase):
    @staticmethod
    def paired_output():
        # Test the judge-to-renderer boundary only. No guest or receipt credit.
        manifest = dict(mode="committed", base=HEAD_COMMIT, tree=SNAPSHOT_TREE, run="control",
                        fixtures={}, commands={}, mir_fixtures={}, isolated={}, subjects={
                            "FRM.02 QEMU x86_64": dict(embedding="Native", checker="frame",
                                                      kind="qemu-x86_64", cases=["x1", "x2"]),
                            "FRM.03 QEMU aarch64": dict(embedding="Native", checker="frame",
                                                       kind="qemu-aarch64", cases=["a1"]),
                        })
        output = (f"tree={SNAPSHOT_TREE} mode=committed run=control\n"
                  "FRM.02 QEMU x86_64 native guests=2 passed=2\n"
                  "FRM.03 QEMU aarch64 native guests=1 passed=1\n"
                  "passed  FRM.02 QEMU x86_64\n"
                  "passed  FRM.03 QEMU aarch64\n"
                  "did not run  fos-mir-gate-test\n"
                  "passed=2  failed=0  did not run=1\n")
        return manifest, output

    def test_both_targets_bind_the_resolved_claim_without_changing_the_registry(self):
        manifest, output = self.paired_output()
        report = rs.verified_lanes(manifest, output, 2)
        self.assertEqual(report["gate_exit"], 2)
        data = rs.load_toml(ROOT / "registries/claims.toml", "Claims")
        boot = next(row for row in data["claims"] if row["id"] == "CLM-07")
        boot.update(state="native", evidence_status="passed", ledger_commit="@report")
        claims = dict(claims=[boot])
        with self.assertRaisesRegex(rs.StatusError, "StaleCommit"):
            rs.validate_claims(claims, report, HEAD_COMMIT, SNAPSHOT_TREE)
        rows, _, missing = rs.validate_claims(claims, report, HEAD_COMMIT, SNAPSHOT_TREE,
                                             verified_subject=True)
        self.assertEqual(rows[0]["ledger_commit"], HEAD_COMMIT)
        self.assertEqual(boot["ledger_commit"], "@report")
        self.assertEqual(missing, ["fos-mir-gate-test"])
        for field, value in (("rung", "V1"), ("gate_lane", "FRM.03 QEMU aarch64")):
            with self.subTest(field=field), self.assertRaisesRegex(rs.StatusError, "InvalidBootTarget"):
                rs.validate_claims({"claims": [dict(rows[0], **{field: value})]}, report,
                                   HEAD_COMMIT, SNAPSHOT_TREE)

    def test_verifier_requires_the_exact_inventory_and_terminal(self):
        manifest, output = self.paired_output()
        for bad, rc in (
            (output, 0), (output, 1), (output, 124), ("", 1),
            (output.replace("passed=2  failed=0", "passed=3  failed=0"), 2),
            (output.replace("mode=committed", "mode=staged"), 2),
            (output.replace(SNAPSHOT_TREE, "b" * 40), 2),
            (output.replace("passed  FRM.03 QEMU aarch64\n", ""), 2),
            (output.replace("passed  FRM.03 QEMU aarch64", "passed  FRM.02 QEMU x86_64"), 2),
            (output.replace("guests=1 passed=1", "guests=0 passed=0"), 2),
            (output.replace("guests=2 passed=2", "guests=1 passed=1"), 2),
            (output.replace("did not run  fos-mir-gate-test", "passed  fos-mir-gate-test"), 2),
        ):
            with self.subTest(code=rc, terminal=bad), self.assertRaises(rs.StatusError):
                rs.verified_lanes(manifest, bad, rc)
        for field, value in (("cases", []), ("kind", "qemu-x86_64"), ("embedding", "Hosted")):
            bad, _ = self.paired_output()
            bad["subjects"]["FRM.03 QEMU aarch64"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(rs.StatusError, "InvalidBootTarget"):
                rs.verified_lanes(bad, output, 2)

    def test_failed_arm_and_unrun_lanes_remain_distinct(self):
        manifest, output = self.paired_output()
        output = output.replace("FRM.03 QEMU aarch64 native guests=1 passed=1\n", "")
        output = output.replace("passed  FRM.03", "failed  FRM.03")
        output = output.replace("passed=2  failed=0", "passed=1  failed=1")
        checked = rs.verified_lanes(manifest, output, 1)
        self.assertEqual(checked["gate_exit"], 1)
        lanes = checked["lanes"]
        data = rs.load_toml(ROOT / "registries/claims.toml", "Claims")
        boot = next(row for row in data["claims"] if row["id"] == "CLM-07")
        report = dict(commit=HEAD_COMMIT, tree=SNAPSHOT_TREE, lanes=lanes)
        rows, targets, unrun = rs.validate_claims({"claims": [boot]}, report, HEAD_COMMIT, SNAPSHOT_TREE)
        self.assertEqual(unrun, ["fos-mir-gate-test"])
        doc = rs.render_implementation_status(rows, targets, unrun, commit=HEAD_COMMIT,
                                              tree=SNAPSHOT_TREE, lanes=lanes, invariant_count=1,
                                              model_count=1, summary="Control")
        self.assertIn("`FRM.03 QEMU aarch64` — `failed`", doc)
        self.assertIn("`FRM.02 QEMU x86_64` — `passed`", doc)
        self.assertIn("`fos-mir-gate-test` — `did not run`", doc)
        self.assertNotIn("`FRM.03 QEMU aarch64` — `did not run`", doc)

    def test_missing_lane_commit_or_stale_report_cannot_support_a_claim(self):
        import tomllib
        data = tomllib.loads((ROOT / "registries/claims.toml").read_text(encoding="utf-8"))
        for field in ("commit", "lane"):
            report = base_gate_report()
            if field == "commit":
                report["commit"] = OLD_COMMIT
            else:
                report["lanes"]["controls"]["commit"] = ""
            with self.assertRaises(rs.StatusError) as ctx:
                rs.validate_claims(data, report, HEAD_COMMIT, SNAPSHOT_TREE)
            self.assertEqual(ctx.exception.reason, "StaleCommit")

    def test_rejects_hosted_as_native_and_stale_commit(self):
        import tomllib

        data = tomllib.loads((ROOT / "registries/claims.toml").read_text(encoding="utf-8"))
        report = base_gate_report()
        # Promote CLM-02 (Hosted) to Native while gate report says Hosted.
        bad_embed = tomllib.loads((ROOT / "registries/claims.toml").read_text(encoding="utf-8"))
        bad_embed["claims"][1]["state"] = "native"
        bad_embed["claims"][1]["embedding"] = "Native"
        with self.assertRaises(rs.StatusError) as ctx:
            rs.validate_claims(bad_embed, report, HEAD_COMMIT, SNAPSHOT_TREE)
        self.assertEqual(ctx.exception.reason, "EmbeddingMismatch")

        # Substitute an old commit in CLM-01.
        stale = tomllib.loads((ROOT / "registries/claims.toml").read_text(encoding="utf-8"))
        stale["claims"][0]["ledger_commit"] = OLD_COMMIT
        with self.assertRaises(rs.StatusError) as ctx:
            rs.validate_claims(stale, report, HEAD_COMMIT, SNAPSHOT_TREE)
        self.assertEqual(ctx.exception.reason, "StaleCommit")

        # Propagate unrun lanes from gate report.
        _, _, unrun = rs.validate_claims(data, report, HEAD_COMMIT, SNAPSHOT_TREE)
        self.assertIn("LAB.02 fresh seeds", unrun)
        self.assertIn("FRM.02 QEMU x86_64", unrun)

    def test_reviewed_suite_census_includes_the_hosted_filesystem(self):
        # Read the actual consumers. A lock entry does not identify the
        # linking service or distinguish a hosted build from a kernel build.
        def dependencies(service):
            path = ROOT / "crates/services" / service / "Cargo.toml"
            deps = tomllib.loads(path.read_text(encoding="utf-8"))["dependencies"]
            return sorted(k for k in deps if k == "asupersync" or k.startswith(("ffs-", "fsqlite")))

        atlas, fs = dependencies("atlasd"), dependencies("ffsd")
        self.assertEqual(atlas, ["fsqlite", "fsqlite-ast", "fsqlite-parser", "fsqlite-types"])
        self.assertEqual(fs, ["asupersync", "ffs-block", "ffs-core", "ffs-error", "ffs-types"])
        names = sorted(fs + atlas)
        lock = tomllib.loads((ROOT / "constellation.lock").read_text(encoding="utf-8"))
        self.assertEqual(lock["convergence"]["workspace_linked_suite_crates"], names)
        status, linked = rs.load_inventory(ROOT)
        self.assertEqual(status, "g0-inventory-unconverged")
        for required in ("atlasd", "fsqlite", "ffsd", "FrankenFS", "asupersync", "trusted workspace"):
            self.assertIn(required, linked)
        for changed in (names[1:], names + ["unknown"], names + names[:1], names[::-1]):
            with self.assertRaisesRegex(rs.StatusError, "ReviewConvergence"):
                rs.review_inventory(dict(meta=lock["meta"], convergence=dict(
                    workspace_linked_suite_crates=changed, ucr19_open=True)))
        with self.assertRaisesRegex(rs.StatusError, "ReviewConvergence"):
            rs.review_inventory(dict(meta=lock["meta"], convergence=dict(
                workspace_linked_suite_crates=names, ucr19_open=False)))

    def test_preflight_blocks_do_not_retry_and_admits_clean(self):
        ne = ROOT / "docs/NEGATIVE_EVIDENCE.md"
        with self.assertRaises(rs.StatusError) as ctx:
            rs.check_preflight(ne, "global-kernel-lock")
        self.assertEqual(ctx.exception.reason, "DoNotRetryMatched")
        rs.check_preflight(ne, "per-core-runqueue-batching")

    def test_live_rendering_avoids_self_hash_while_historical_stays_dated(self):
        manifest, output = self.paired_output()
        checked = rs.verified_lanes(manifest, output, 2)
        data = rs.load_toml(ROOT / "registries/claims.toml", "Claims")
        boot = next(row for row in data["claims"] if row["id"] == "CLM-07")
        boot.update(state="native", evidence_status="passed", ledger_commit="@report")
        rows, targets, unrun = rs.validate_claims({"claims": [boot]}, checked, HEAD_COMMIT, SNAPSHOT_TREE,
                                                  verified_subject=True)
        live_summary = rs.status_summary(ROOT, HEAD_COMMIT, rows, False, embed_subject_hash=False)
        live_doc = rs.render_implementation_status(
            rows, targets, unrun, commit=HEAD_COMMIT, tree=SNAPSHOT_TREE,
            lanes=checked["lanes"], invariant_count=8, model_count=2,
            summary=live_summary, embed_subject_hash=False,
        )
        self.assertNotIn(HEAD_COMMIT, live_doc)
        self.assertNotIn(HEAD_COMMIT[:12], live_summary)
        self.assertNotIn(SNAPSHOT_TREE, live_doc)
        self.assertIn("`@report`", live_doc)
        self.assertIn("offline-verified gate report", live_summary)
        hist_summary = rs.status_summary(ROOT, HEAD_COMMIT, rows, True)
        self.assertIn("Historical fixture from 2026-12-13", hist_summary)
        self.assertIn(HEAD_COMMIT[:12], hist_summary)
        self.assertIn("This fixture gives no current gate credit.", hist_summary)

    def test_swapped_boot_targets_and_overlapping_cases_rejected(self):
        manifest, output = self.paired_output()
        # Swap target scripts / increments / duplicate case IDs across architectures.
        for mutate in (
            lambda m: m["subjects"]["FRM.02 QEMU x86_64"].update(target="scripts/test_frm03_e2e.py"),
            lambda m: m["subjects"]["FRM.03 QEMU aarch64"].update(increment="FRM.02"),
            lambda m: m["subjects"]["FRM.03 QEMU aarch64"].update(cases=["x1"]),
        ):
            bad = json.loads(json.dumps(manifest))
            mutate(bad)
            with self.assertRaisesRegex(rs.StatusError, "InvalidBootTarget"):
                rs.verified_lanes(bad, output, 2)

    def test_readme_outside_status_callouts_checked(self):
        data = rs.load_toml(ROOT / "registries/claims.toml", "Claims")
        report = base_gate_report()
        rows, targets, _ = rs.validate_claims(data, report, HEAD_COMMIT, SNAPSHOT_TREE)
        summary = rs.status_summary(ROOT, HEAD_COMMIT, rows, True)
        with tempfile.TemporaryDirectory(prefix="fos-rel02-unit-") as td:
            readme = Path(td) / "README.md"
            orig = (ROOT / "README.md").read_text(encoding="utf-8")
            for key, old, new in (
                ("LeadScope", "See [status](#status) for the scope of the kernel and QEMU tests",
                 "The kernel and QEMU images are complete"),
                ("InventoryNote", "distinguishes observed revisions from admitted ones",
                 "admits every suite crate today"),
                ("VerificationNote", "scripts/render_status.py --check",
                 "manual inspection"),
            ):
                readme.write_text(orig.replace(old, new, 1), encoding="utf-8")
                with self.subTest(key=key), self.assertRaises(rs.StatusError) as ctx:
                    rs.check_readme_status(readme, rows, targets, summary)
                self.assertEqual(ctx.exception.key, key)
                self.assertEqual(ctx.exception.reason, "ReadmeStatusMismatch")

    def test_controlled_fixture_refuses_root_and_self_hash_inside_root(self):
        with tempfile.TemporaryDirectory(prefix="fos-rel02-ctrl-") as td:
            fake = Path(td) / "r.json"
            payload = {"manifest": {"mode": "committed"}, "receipts": []}
            fake.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(rs.StatusError, "ForeignRoot"):
                rs.verify_current(fake, payload, HEAD_COMMIT, ROOT, controlled_fixture=True)
            with self.assertRaisesRegex(rs.StatusError, "ForeignRoot"):
                rs.verify_current(fake, payload, HEAD_COMMIT, ROOT / "scripts", controlled_fixture=True)

    def test_valid_commit_wrong_tree_and_swapped_embeddings_rejected(self):
        data = rs.load_toml(ROOT / "registries/claims.toml", "Claims")
        wrong_tree = base_gate_report()
        wrong_tree["tree"] = "f" * 40
        with self.assertRaisesRegex(rs.StatusError, "StaleTree"):
            rs.validate_claims(data, wrong_tree, HEAD_COMMIT, SNAPSHOT_TREE)
        swapped = base_gate_report()
        swapped["lanes"]["controls"]["embedding"] = "Hosted+Simulated"
        swapped["lanes"]["services"]["embedding"] = "Simulated"
        with self.assertRaisesRegex(rs.StatusError, "EmbeddingMismatch"):
            rs.validate_claims(data, swapped, HEAD_COMMIT, SNAPSHOT_TREE)


def _signed_rch_log(command: list[str], body: str, manifest_files: dict, worker: str = "trj") -> str:
    cargo = " ".join(f"'{arg}'" if "=" in arg else arg for arg in command[command.index("--") + 1:])
    files_list = [
        {"path": p, "sha256": meta[0], "byte_count": meta[1], "executable": meta[2]}
        for p, meta in sorted(manifest_files.items())
    ]
    source = {
        "schema": "rch.source_content_receipt.v1",
        "root_count": 1,
        "worker_id": worker,
        "command_exit_code": 0,
        "command_sha256": hashlib.sha256(cargo.encode()).hexdigest(),
        "roots": [{"is_primary": True, "file_count": len(files_list), "files": files_list}],
    }
    source["receipt_root"] = hashlib.sha256(
        json.dumps(source, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()
    return f"{body}\n[RCH] remote {worker} (1.0s)\n[RCH] source content receipt: {json.dumps(source)}\n"


def _frame_log_for_arch(manifest: dict, arch: str, efi_sha: str, *, fail_step: int | None = None) -> str:
    import frame_evidence as fe

    prefix = fe.PREFIX[arch]
    run = prefix + "-" + uuid.UUID(manifest["run"]).hex
    lines: list[str] = []
    for step, (case, suffix, machine, cpu, refusal) in enumerate(fe.CASES[arch], 1):
        attempt = f"{prefix}-{suffix}-{run}"
        markers: list[str] = []
        for stage, pattern in fe.stages(arch, machine, cpu, case):
            hdr = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
            if refusal and stage == refusal[0]:
                markers.append(hdr + refusal[1] + " fail")
                break
            concrete = (
                pattern.replace("[12]", "2")
                .replace("[01]", "0")
                .replace(r"frames=([1-9][0-9]{0,5}) restored=\1", "frames=7153 restored=7153")
            )
            if fail_step == step and stage == "ready":
                concrete = concrete.replace("restored=7153", "restored=7152")
            markers.append(hdr + concrete + " ok")
            if stage == "trap":
                markers.extend(fe.component_lines(arch, attempt))
        row = {
            "arch": arch,
            "run": run,
            "tree": manifest["tree"],
            "case": case,
            "step": step,
            "machine": machine,
            "cpu": cpu,
            "attempt": attempt,
            "marker_lines": markers,
            "embedding": "Native",
            "returncode": 1 if fail_step == step else 0,
            "image_sha256": hashlib.sha256(f"{arch}:{step}:{case}".encode()).hexdigest(),
            "efi_sha256": efi_sha,
        }
        lines.append("row=frame " + json.dumps(row, sort_keys=True))
    return "\n".join(lines) + "\n"


def _git_env() -> dict[str, str]:
    env = fixture_git_env()
    env.update({
        "GIT_AUTHOR_NAME": "REL02 Fixture",
        "GIT_AUTHOR_EMAIL": "rel02@example.invalid",
        "GIT_COMMITTER_NAME": "REL02 Fixture",
        "GIT_COMMITTER_EMAIL": "rel02@example.invalid",
    })
    return env


def _build_controlled_fixture(dest: Path, *, clm07_native: bool) -> dict:
    """Create a standalone scratch Git repo (not a linked worktree) with ROOT's exact committed
    check.sh/landing_gate.py, live @report claims, renderer-produced docs without self-hash,
    and a genuine landing_gate manifest + bound two-target receipts."""
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=ROOT, capture_output=True, check=True, timeout=60)
    subprocess.run(["tar", "-xf", "-"], cwd=dest, input=archive.stdout, check=True, timeout=60)
    # Use the render_status.py under test while keeping check.sh and landing_gate.py identical to HEAD.
    shutil.copy2(TOOL, dest / "scripts/render_status.py")

    # Configure claims.toml for controlled two-target evaluation: only CLM-07 is active when clm07_native=True;
    # all other claims remain honestly designed/did not run so we never fabricate passes for unrelated lanes.
    claims_path = dest / "registries/claims.toml"
    claims_text = claims_path.read_text(encoding="utf-8")
    for cid, old_state, old_emb in (
        ("CLM-01", "in the lab", "Simulated"),
        ("CLM-02", "hosted", "Hosted+Simulated"),
        ("CLM-04", "in the lab", "Static"),
    ):
        head, sep, tail = claims_text.partition(f'id = "{cid}"')
        assert sep
        tail = tail.replace(f'state = "{old_state}"', 'state = "designed"', 1)
        tail = tail.replace(f'ledger_commit = "{HEAD_COMMIT}"', 'ledger_commit = ""', 1)
        tail = tail.replace('evidence_status = "passed"', 'evidence_status = "did not run"', 1)
        claims_text = head + sep + tail
    if clm07_native:
        head, sep, tail = claims_text.partition('id = "CLM-07"')
        assert sep
        tail = tail.replace('state = "designed"', 'state = "native"', 1)
        tail = tail.replace('ledger_commit = ""', 'ledger_commit = "@report"', 1)
        tail = tail.replace('evidence_status = "did not run"', 'evidence_status = "passed"', 1)
        claims_text = head + sep + tail
    claims_path.write_text(claims_text, encoding="utf-8")

    # Render README.md (## Status) and IMPLEMENTATION_STATUS.md without embedding self-hash.
    env = _git_env()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=dest, env=env, check=True, timeout=30)
    subprocess.run(["git", "add", "-A"], cwd=dest, env=env, check=True, timeout=60)
    subprocess.run(["git", "commit", "-q", "-m", "controlled fixture seed"], cwd=dest, env=env, check=True, timeout=60)
    seed_commit, seed_tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=dest, env=env, text=True, timeout=15
    ).splitlines()

    def build_manifest_for(commit_sha: str, tree_sha: str, run_uuid: str) -> dict:
        with tempfile.TemporaryDirectory(prefix="fos-rel02-export-") as exp_td:
            exp_arch = subprocess.run(
                ["git", "archive", "--format=tar", tree_sha],
                cwd=dest, env=env, capture_output=True, check=True, timeout=60,
            )
            subprocess.run(["tar", "-xf", "-"], cwd=exp_td, input=exp_arch.stdout, check=True, timeout=60)
            code = (
                "import json, sys; sys.path.insert(0, 'scripts'); import landing_gate as lg; "
                f"remote = ['rch', 'exec', '--require-remote', '--base', {commit_sha!r}, '--clean-overlay', '--source-content-receipt', '--no-overlay', '--', 'cargo']; "
                f"m = lg.build_manifest({commit_sha!r}, {tree_sha!r}, 'committed', {run_uuid!r}, 'aarch64-apple-darwin', remote); "
                "print(json.dumps(m))"
            )
            raw = subprocess.check_output([sys.executable, "-IB", "-c", code], cwd=exp_td, env=env, text=True, timeout=90)
            return json.loads(raw)

    seed_run = str(uuid.uuid4())
    seed_manifest = build_manifest_for(seed_commit, seed_tree, seed_run)

    # Synthesize the lane verdict map matching the controlled two-target run (both QEMU pass if clm07_native,
    # or x86_64 pass + aarch64 fail when testing the failed-assertion-in-arm status doc).
    def compute_docs(manifest: dict, *, arm_failed: bool) -> tuple[str, str]:
        subjects = {**manifest["fixtures"], **manifest["mir_fixtures"], **manifest["subjects"]}
        for pkg in manifest["isolated"].values():
            subjects.update(pkg["fixtures"])
        due = set(subjects) | set(manifest["commands"]) | {"fos-mir-gate-test"}
        lanes = {}
        for name in due:
            subj = subjects.get(name, {})
            if name in ("efi-x86_64", "efi-aarch64", "FRM.02 QEMU x86_64"):
                verdict = "passed"
            elif name == "FRM.03 QEMU aarch64":
                verdict = "failed" if arm_failed else "passed"
            else:
                verdict = "did not run"
            lanes[name] = dict(
                verdict=verdict,
                embedding=subj.get("embedding"),
                commit=manifest["base"],
                tree=manifest["tree"],
                cases=len(subj.get("cases", [])),
            )
        claims_d = rs.load_toml(dest / "registries/claims.toml", "Claims")
        inv_d = rs.load_toml(dest / "registries/invariants.toml", "Invariants")
        proof_d = rs.load_toml(dest / "registries/proof_manifest.toml", "ProofManifest")
        rep = dict(commit=manifest["base"], tree=manifest["tree"], lanes=lanes)
        c_rows, t_rows, unrun = rs.validate_claims(claims_d, rep, manifest["base"], manifest["tree"], verified_subject=True)
        summary = rs.status_summary(dest, manifest["base"], c_rows, False, embed_subject_hash=False)
        doc = rs.render_implementation_status(
            c_rows, t_rows, unrun,
            commit=manifest["base"], tree=manifest["tree"],
            lanes=lanes,
            invariant_count=sum(
                1
                for row in inv_d.get("invariants", [])
                if isinstance(row, dict) and row.get("required_from") == "G0"
            ),
            model_count=sum(
                1
                for row in proof_d.get("models", [])
                if isinstance(row, dict) and row.get("due_gate") == "G0"
            ),
            summary=summary,
            embed_subject_hash=False,
        )
        return summary, doc

    summary_text, status_doc = compute_docs(seed_manifest, arm_failed=not clm07_native)
    readme_path = dest / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8")
    before_status, sep, after_status = readme_text.partition("## Status\n")
    assert sep
    _, next_sep, tail_after = after_status.partition("\n## ")
    assert next_sep
    readme_path.write_text(f"{before_status}## Status\n\n{summary_text}\n{next_sep}{tail_after}", encoding="utf-8")
    (dest / "IMPLEMENTATION_STATUS.md").write_text(status_doc, encoding="utf-8")

    subprocess.run(["git", "add", "README.md", "IMPLEMENTATION_STATUS.md"], cwd=dest, env=env, check=True, timeout=30)
    subprocess.run(["git", "commit", "-q", "-m", "render live docs without self-hash"], cwd=dest, env=env, check=True, timeout=60)
    head, tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=dest, env=env, text=True, timeout=15
    ).splitlines()
    run_id = str(uuid.uuid4())
    manifest = build_manifest_for(head, tree, run_id)

    def make_receipt(target: str, rc: int | None, log: str, m: dict = manifest) -> dict:
        b = hashlib.sha256(json.dumps([m, target, rc, log], sort_keys=True).encode()).hexdigest()
        return {"target": target, "binding": b, "log": log, "exit": rc}

    efi_x86 = "1" * 64
    efi_arm = "2" * 64
    efi_x86_log = _signed_rch_log(
        manifest["commands"]["efi-x86_64"],
        f"    Finished `release` profile [optimized] target(s) in 1.00s\nrow=efi {efi_x86}",
        manifest["files"],
    )
    efi_arm_log = _signed_rch_log(
        manifest["commands"]["efi-aarch64"],
        f"    Finished `release` profile [optimized] target(s) in 1.00s\nrow=efi {efi_arm}",
        manifest["files"],
    )
    frm02_log = _frame_log_for_arch(manifest, "x86_64", efi_x86)
    frm03_log = _frame_log_for_arch(manifest, "aarch64", efi_arm, fail_step=(None if clm07_native else 1))
    frm03_rc = 0 if clm07_native else 1
    report = {
        "manifest": manifest,
        "receipts": [
            make_receipt("efi-x86_64", 0, efi_x86_log),
            make_receipt("efi-aarch64", 0, efi_arm_log),
            make_receipt("FRM.02 QEMU x86_64", 0, frm02_log),
            make_receipt("FRM.03 QEMU aarch64", frm03_rc, frm03_log),
        ],
    }
    return {
        "repo": dest,
        "commit": head,
        "tree": tree,
        "run": run_id,
        "manifest": manifest,
        "report": report,
        "efi_x86": efi_x86,
        "efi_arm": efi_arm,
        "efi_x86_log": efi_x86_log,
        "efi_arm_log": efi_arm_log,
        "frm02_log": frm02_log,
        "frm03_log": frm03_log,
        "make_receipt": make_receipt,
    }


def run_e2e() -> int:
    if not TOOL.is_file():
        print(json.dumps(dict(status="unavailable", error="scripts/render_status.py missing")), file=sys.stderr)
        return 2

    tree = scenario_tree("scripts/test_rel02_e2e.py", "scripts/render_status.py", "registries",
                         "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md", "constellation.lock",
                         "docs/NEGATIVE_EVIDENCE.md", "IMPLEMENTATION_STATUS.md", "README.md")
    run_id = str(uuid.uuid4())
    canary = uuid.uuid4().hex
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-rel02-e2e-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_rel02_e2e.py"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path}", flush=True)

    failed: list[str] = []
    seen: set[str] = set()
    controlled_pass = _build_controlled_fixture(work_dir / "_controlled_pass_repo", clm07_native=True)
    controlled_fail_arm = _build_controlled_fixture(work_dir / "_controlled_fail_arm_repo", clm07_native=False)
    fixture_env = fixture_git_env()

    try:
      with events_path.open("x", encoding="utf-8") as events:
        for step, (case, (expected_rc, required_tokens)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            case_dir = work_dir / case
            case_dir.mkdir()
            extra_ok = True
            report_digest: str | None = None
            verifier_rev: str | None = None

            if case == "live-repo-status-check":
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(ROOT),
                       "--commit", HEAD_COMMIT, "--gate-report", str(report_path)]
            elif case == "missing-gate-report":
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(ROOT), "--commit", HEAD_COMMIT]
            elif case == "valid-fixture-with-gate-report":
                copy_fixture(case_dir)
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                # Render status doc with gate report so unrun lane LAB.02 fresh seeds is propagated.
                subprocess.run(
                    [sys.executable, "-IB", str(TOOL), "--render", "--root", str(case_dir),
                     "--historical-fixture", "--gate-report", str(report_path), "--commit", HEAD_COMMIT],
                    check=True,
                    capture_output=True,
                    timeout=60,
                )
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case == "hosted-presented-as-native":
                copy_fixture(case_dir)
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                claims = case_dir / "registries/claims.toml"
                text = claims.read_text(encoding="utf-8")
                text = text.replace('state = "hosted"\nembedding = "Hosted+Simulated"', f'# canary {canary}\nstate = "native"\nembedding = "Native"', 1)
                claims.write_text(text, encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case == "stale-commit-in-ledger-row":
                copy_fixture(case_dir)
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                claims = case_dir / "registries/claims.toml"
                text = claims.read_text(encoding="utf-8")
                text = text.replace(f'ledger_commit = "{HEAD_COMMIT}"', f'ledger_commit = "{OLD_COMMIT}"', 1)
                claims.write_text(text, encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case == "unrun-lane-propagates-to-status":
                copy_fixture(case_dir)
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                out_md = case_dir / "rendered.md"
                cmd = [sys.executable, "-IB", str(TOOL), "--render", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT, "--out", str(out_md)]
            elif case == "omitted-unrun-lane-rejected":
                copy_fixture(case_dir)
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                status = case_dir / "IMPLEMENTATION_STATUS.md"
                text = status.read_text(encoding="utf-8")
                status.write_text(text.replace("- `LAB.02 fresh seeds` — `did not run`\n", ""), encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case == "claim-without-gate-result":
                copy_fixture(case_dir)
                report = base_gate_report()
                del report["lanes"]["controls"]
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(report), encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case in {"unverified-summary", "staged-preview", "foreign-tree", "arm-missing", "fixture-missing-lab",
                          "arm-unrun", "arm-failed", "fixture-promoted"}:
                copy_fixture(case_dir)
                report = base_gate_report()
                if case == "staged-preview":
                    report = {"manifest": {"mode": "staged"}, "receipts": []}
                elif case == "foreign-tree":
                    report["tree"] = "a" * 40
                elif case == "arm-missing":
                    del report["lanes"]["FRM.03 QEMU aarch64"]
                elif case == "fixture-missing-lab":
                    del report["lanes"]["LAB.02 fresh seeds"]
                elif case != "unverified-summary":
                    claims = case_dir / "registries/claims.toml"
                    prefix, boot = claims.read_text(encoding="utf-8").split('id = "CLM-07"')
                    boot = boot.replace('state = "designed"', 'state = "native"')
                    boot = boot.replace('ledger_commit = ""', f'ledger_commit = "{HEAD_COMMIT}"')
                    boot = boot.replace('evidence_status = "did not run"', 'evidence_status = "passed"')
                    claims.write_text(prefix + 'id = "CLM-07"' + boot, encoding="utf-8")
                    report["lanes"]["FRM.02 QEMU x86_64"]["verdict"] = "passed"
                    report["lanes"]["FRM.03 QEMU aarch64"]["verdict"] = {
                        "arm-failed": "failed", "arm-unrun": "did not run", "fixture-promoted": "passed"
                    }[case]
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(report), encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir),
                       "--gate-report", str(report_path), "--commit", HEAD_COMMIT]
            elif case.startswith("readme-") and case != "readme-status-mismatch":
                copy_fixture(case_dir)
                readme = case_dir / "README.md"
                text = readme.read_text(encoding="utf-8")
                before, after = {
                    "readme-unledgered-measurement": ("## Status\n", f"## Status\n\nMeasured 12.5 ms latency ({canary}).\n"),
                    "readme-invented-target": ("TGT-01 and TGT-02", "TGT-010 and TGT-02"),
                    "readme-wrong-threshold": ("below 30 ms", "below 900 ms"),
                    "readme-reversed-threshold": ("below 30 ms", "above 30 ms"),
                    "readme-inclusive-threshold": ("below 30 ms", "<= 30 ms"),
                    "readme-measured-target": ("below 30 ms", "measured 30 ms"),
                    "readme-unledgered-ratio": ("## Status\n", "## Status\n\nMeasured speedup of 2x.\n"),
                    "readme-wrong-gate": ("G4 comparison cells", "G3 comparison cells"),
                    "readme-extra-measurement": ("TGT-01 and TGT-02.", "TGT-01 and TGT-02. Measured 2 ms."),
                    "readme-guest-scope": ("a fixed linked program", "any external program"),
                    "readme-plan-count": ("892 direct task dependencies", "847 direct task dependencies"),
                    "readme-suite-convergence": ("g0-inventory-unconverged", "fully-admitted"),
                    "readme-lead-scope-mutated": (
                        "See [status](#status) for the scope of the kernel and QEMU tests",
                        "The kernel and QEMU images are complete",
                    ),
                    "readme-inventory-note-mutated": (
                        "distinguishes observed revisions from admitted ones",
                        "admits every suite crate today",
                    ),
                    "readme-verification-note-mutated": (
                        "scripts/render_status.py --check",
                        "manual inspection",
                    ),
                }[case]
                if before not in text:
                    raise ValueError(f"{case} plants nothing: README.md has no {before!r}")
                text = text.replace(before, after, 1)
                readme.write_text(text, encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--commit", HEAD_COMMIT]
            elif case == "readme-status-mismatch":
                copy_fixture(case_dir)
                readme = case_dir / "README.md"
                text = readme.read_text(encoding="utf-8")
                text = text.replace("All performance thresholds are targets.", "Performance is finalized.", 1)
                readme.write_text(text, encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--commit", HEAD_COMMIT]
            elif case == "invalid-target-marked-measured":
                copy_fixture(case_dir)
                claims = case_dir / "registries/claims.toml"
                text = claims.read_text(encoding="utf-8")
                text = text.replace("measured = false", "measured = true", 1)
                claims.write_text(text, encoding="utf-8")
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--commit", HEAD_COMMIT]
            elif case == "release-notes-registry-diff":
                old_dir = case_dir / "old"
                new_dir = case_dir / "new"
                copy_fixture(old_dir)
                copy_fixture(new_dir)
                new_claims = new_dir / "registries/claims.toml"
                new_claims.write_text(
                    new_claims.read_text(encoding="utf-8")
                    + '\n[[claims]]\nid = "CLM-99"\nkind = "capability"\ncapability = "Test"\nstate = "designed"\nembedding = "Static"\nrung = "V0"\ngate_lane = "test"\nledger_commit = ""\nledger_row = ""\nevidence_status = "did not run"\nnote = "diff test"\n',
                    encoding="utf-8",
                )
                cmd = [sys.executable, "-IB", str(TOOL), "--release-notes", str(old_dir), str(new_dir)]
            elif case == "preflight-refuses-dnr-and-missing-input":
                copy_fixture(case_dir)
                cmd = [sys.executable, "-IB", str(TOOL), "--preflight", "global-kernel-lock", "--root", str(case_dir)]
            elif case == "missing-claims-file":
                copy_fixture(case_dir, omit_claims=True)
                cmd = [sys.executable, "-IB", str(TOOL), "--check", "--root", str(case_dir), "--commit", HEAD_COMMIT]
            elif case == "live-controlled-two-target-pass":
                ctx = controlled_pass
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(ctx["report"]), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
                # Also test deterministic second recheck + external artifact --embed-report-identity vs self-hash refusal.
                second = subprocess.run(cmd, env=fixture_env, capture_output=True, text=True, timeout=180)
                ext_out = case_dir / "external-status.md"
                render_ext = subprocess.run(
                    [
                        sys.executable, "-IB", str(TOOL), "--render", "--controlled-verifier-fixture",
                        "--embed-report-identity", "--root", str(ctx["repo"]),
                        "--commit", ctx["commit"], "--gate-report", str(rep_path), "--out", str(ext_out),
                    ],
                    env=fixture_env, capture_output=True, text=True, timeout=180,
                )
                self_hash_refused = subprocess.run(
                    [
                        sys.executable, "-IB", str(TOOL), "--render", "--controlled-verifier-fixture",
                        "--embed-report-identity", "--root", str(ctx["repo"]),
                        "--commit", ctx["commit"], "--gate-report", str(rep_path),
                        "--out", str(ctx["repo"] / "IMPLEMENTATION_STATUS.md"),
                    ],
                    env=fixture_env, capture_output=True, text=True, timeout=180,
                )
                tracked_doc = (ctx["repo"] / "IMPLEMENTATION_STATUS.md").read_text(encoding="utf-8")
                tracked_readme = (ctx["repo"] / "README.md").read_text(encoding="utf-8")
                ext_text = ext_out.read_text(encoding="utf-8") if ext_out.is_file() else ""
                extra_ok = (
                    second.returncode == 2
                    and render_ext.returncode == 2
                    and self_hash_refused.returncode == 1
                    and "SelfHashForbidden" in self_hash_refused.stderr
                    and ctx["commit"] not in tracked_doc
                    and ctx["commit"][:12] not in tracked_readme
                    and ctx["tree"] not in tracked_doc
                    and ctx["commit"] in ext_text
                    and ctx["tree"] in ext_text
                    and "`FRM.02 QEMU x86_64` — `passed`" in tracked_doc
                    and "`FRM.03 QEMU aarch64` — `passed`" in tracked_doc
                )
            elif case == "live-refuse-promote-to-newer-tree":
                ctx = controlled_pass
                promoted_repo = case_dir / "repo"
                shutil.copytree(ctx["repo"], promoted_repo)
                ne = promoted_repo / "docs/NEGATIVE_EVIDENCE.md"
                ne.write_text(ne.read_text(encoding="utf-8") + "\n<!-- promote-check -->\n", encoding="utf-8")
                subprocess.run(["git", "add", "docs/NEGATIVE_EVIDENCE.md"], cwd=promoted_repo, env=_git_env(), check=True, timeout=30)
                subprocess.run(["git", "commit", "-q", "-m", "newer commit"], cwd=promoted_repo, env=_git_env(), check=True, timeout=30)
                newer_commit = subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=promoted_repo, env=fixture_env, text=True, timeout=15,
                ).strip()
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(ctx["report"]), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = newer_commit
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(promoted_repo), "--commit", newer_commit, "--gate-report", str(rep_path),
                ]
            elif case == "live-drop-arm-receipt":
                ctx = controlled_pass
                mutated = {
                    "manifest": ctx["manifest"],
                    "receipts": [r for r in ctx["report"]["receipts"] if r["target"] != "FRM.03 QEMU aarch64"],
                }
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-exchange-targets":
                ctx = controlled_pass
                mutated = {
                    "manifest": ctx["manifest"],
                    "receipts": [
                        ctx["make_receipt"]("efi-x86_64", 0, ctx["efi_x86_log"]),
                        ctx["make_receipt"]("efi-aarch64", 0, ctx["efi_arm_log"]),
                        ctx["make_receipt"]("FRM.02 QEMU x86_64", 0, ctx["frm03_log"]),
                        ctx["make_receipt"]("FRM.03 QEMU aarch64", 0, ctx["frm02_log"]),
                    ],
                }
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-same-commit-wrong-tree":
                ctx = controlled_pass
                bad_manifest = dict(ctx["manifest"], tree="a" * 40)
                mutated = {"manifest": bad_manifest, "receipts": ctx["report"]["receipts"]}
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-alter-one-receipt-binding":
                ctx = controlled_pass
                mutated = json.loads(json.dumps(ctx["report"]))
                for r in mutated["receipts"]:
                    if r["target"] == "FRM.03 QEMU aarch64":
                        r["log"] = r["log"].replace("restored=7153", "restored=7152", 1)
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-alter-one-receipt-field":
                ctx = controlled_pass
                damaged_arm = ctx["frm03_log"].replace("restored=7153", "restored=7152", 1)
                mutated = {
                    "manifest": ctx["manifest"],
                    "receipts": [
                        ctx["make_receipt"]("efi-x86_64", 0, ctx["efi_x86_log"]),
                        ctx["make_receipt"]("efi-aarch64", 0, ctx["efi_arm_log"]),
                        ctx["make_receipt"]("FRM.02 QEMU x86_64", 0, ctx["frm02_log"]),
                        ctx["make_receipt"]("FRM.03 QEMU aarch64", 0, damaged_arm),
                    ],
                }
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-reuse-staged-preview":
                ctx = controlled_pass
                staged_manifest = dict(ctx["manifest"], mode="staged")
                mutated = {"manifest": staged_manifest, "receipts": ctx["report"]["receipts"]}
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-force-zero-cases":
                ctx = controlled_pass
                mutated = {
                    "manifest": ctx["manifest"],
                    "receipts": [
                        ctx["make_receipt"]("efi-x86_64", 0, ctx["efi_x86_log"]),
                        ctx["make_receipt"]("efi-aarch64", 0, ctx["efi_arm_log"]),
                        ctx["make_receipt"]("FRM.02 QEMU x86_64", 0, ""),
                        ctx["make_receipt"]("FRM.03 QEMU aarch64", 0, ctx["frm03_log"]),
                    ],
                }
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-flip-unrun-in-summary-only":
                ctx = controlled_pass
                fake_summary_log = "FRM.03 QEMU aarch64 native guests=39 passed=39\npassed  FRM.03 QEMU aarch64\n"
                mutated = {
                    "manifest": ctx["manifest"],
                    "receipts": [
                        ctx["make_receipt"]("efi-x86_64", 0, ctx["efi_x86_log"]),
                        ctx["make_receipt"]("efi-aarch64", 0, ctx["efi_arm_log"]),
                        ctx["make_receipt"]("FRM.02 QEMU x86_64", 0, ctx["frm02_log"]),
                        ctx["make_receipt"]("FRM.03 QEMU aarch64", 0, fake_summary_log),
                    ],
                }
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(mutated), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                # Also confirm hand-authored "lanes" key alongside manifest/receipts is refused as UnverifiedReport.
                hand_authored_path = case_dir / f"{ctx['run']}-lanes.json"
                hand_authored_path.write_text(
                    json.dumps({**mutated, "lanes": {"FRM.03 QEMU aarch64": {"verdict": "passed"}}}),
                    encoding="utf-8",
                )
                hand_proc = subprocess.run(
                    [
                        sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                        "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(hand_authored_path),
                    ],
                    env=fixture_env, capture_output=True, text=True, timeout=180,
                )
                extra_ok = hand_proc.returncode == 1 and "UnverifiedReport" in hand_proc.stderr
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-failed-assertion-in-arm-reported":
                # (a) Against CLM-07 native, a failed Arm assertion MUST refuse CLM-07!
                ctx_n = controlled_pass
                fail_arm_native = {
                    "manifest": ctx_n["manifest"],
                    "receipts": [
                        ctx_n["make_receipt"]("efi-x86_64", 0, ctx_n["efi_x86_log"]),
                        ctx_n["make_receipt"]("efi-aarch64", 0, ctx_n["efi_arm_log"]),
                        ctx_n["make_receipt"]("FRM.02 QEMU x86_64", 0, ctx_n["frm02_log"]),
                        ctx_n["make_receipt"](
                            "FRM.03 QEMU aarch64", 1,
                            _frame_log_for_arch(ctx_n["manifest"], "aarch64", ctx_n["efi_arm"], fail_step=1),
                        ),
                    ],
                }
                rep_n = case_dir / f"{ctx_n['run']}.json"
                rep_n.write_text(json.dumps(fail_arm_native), encoding="utf-8")
                refuse_native = subprocess.run(
                    [
                        sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                        "--root", str(ctx_n["repo"]), "--commit", ctx_n["commit"], "--gate-report", str(rep_n),
                    ],
                    env=fixture_env, capture_output=True, text=True, timeout=180,
                )
                # (b) Against CLM-07 designed, status check exits 1 (failed=1) and surfaces FRM.03 failed + FRM.02 passed + unrun lanes!
                ctx = controlled_fail_arm
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(ctx["report"]), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                fail_doc = (ctx["repo"] / "IMPLEMENTATION_STATUS.md").read_text(encoding="utf-8")
                extra_ok = (
                    refuse_native.returncode == 1
                    and "key=CLM-07" in refuse_native.stderr
                    and "MissingGateResult" in refuse_native.stderr
                    and "- `FRM.02 QEMU x86_64` — `passed`" in fail_doc
                    and "- `FRM.03 QEMU aarch64` — `failed`" in fail_doc
                    and "## Failed lanes\n\n- `FRM.03 QEMU aarch64` — `failed`" in fail_doc
                    and "## Unrun Lanes (`did not run`)" in fail_doc
                )
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check", "--controlled-verifier-fixture",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            elif case == "live-foreign-root-and-historical-as-current-refused":
                ctx = controlled_pass
                rep_path = case_dir / f"{ctx['run']}.json"
                rep_path.write_text(json.dumps(ctx["report"]), encoding="utf-8")
                report_digest = hashlib.sha256(rep_path.read_bytes()).hexdigest()[:16]
                verifier_rev = ctx["commit"]
                hist_path = case_dir / "historical.json"
                hist_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                hist_as_current = subprocess.run(
                    [
                        sys.executable, "-IB", str(TOOL), "--check", "--root", str(ROOT),
                        "--commit", HEAD_COMMIT, "--gate-report", str(hist_path),
                    ],
                    capture_output=True, text=True, timeout=60,
                )
                extra_ok = hist_as_current.returncode == 1 and "UnverifiedReport" in hist_as_current.stderr
                cmd = [
                    sys.executable, "-IB", str(TOOL), "--check",
                    "--root", str(ctx["repo"]), "--commit", ctx["commit"], "--gate-report", str(rep_path),
                ]
            else:
                raise ValueError(f"unhandled case {case}")

            if case.startswith("readme-") or case == "invalid-target-marked-measured":
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                cmd.extend(["--gate-report", str(report_path)])
            if "--gate-report" in cmd and case not in {"unverified-summary", "staged-preview"} and not case.startswith("live-"):
                cmd.append("--historical-fixture")
            if case == "live-repo-status-check":
                cmd.append("--historical-fixture")
            fixture_digest = sha_tree(case_dir)
            proc = subprocess.run(cmd, env=None if str(ROOT) in cmd else fixture_env,
                                  capture_output=True, text=True, timeout=180)
            combined = proc.stdout + proc.stderr
            if case == "unrun-lane-propagates-to-status":
                rendered_text = (case_dir / "rendered.md").read_text(encoding="utf-8")
                extra_ok = "- `LAB.02 fresh seeds` — `did not run`" in rendered_text
            leaked_canary = canary in combined
            tokens_ok = all(tok in combined for tok in required_tokens)
            matched = (proc.returncode == expected_rc) and tokens_ok and extra_ok and not leaked_canary
            if not matched:
                failed.append(case)
            if case in seen:
                raise RuntimeError(f"duplicate case {case}")
            seen.add(case)
            safe_diag = combined.strip().splitlines()[0] if combined.strip() else ""
            if canary in safe_diag:
                safe_diag = "<redacted-canary-leak>"
            event = {
                "run": run_id,
                "attempt": work_dir.name,
                "case": case,
                "step": step,
                "tree": tree,
                "embedding": "Static",
                "target": "render_status",
                "fixture": fixture_digest,
                "report_digest": report_digest,
                "verifier_revision": verifier_rev,
                "expected": expected_rc,
                "observed": proc.returncode,
                "reason": ",".join(required_tokens),
                "diagnostic": safe_diag,
                "leaked_canary": leaked_canary,
                "matched": matched,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "first_divergence": failed[0] if failed else None,
                "replay_cmd": replay_cmd,
            }
            print(json.dumps(event, sort_keys=True), file=events, flush=True)
            print(
                f"step={step:02d} case={case} expected={expected_rc} observed={proc.returncode} "
                f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                flush=True,
            )
    finally:
        # Clean up large exported scratch repo copies while retaining events.jsonl for offline audit.
        for heavy in (
            work_dir / "_controlled_pass_repo",
            work_dir / "_controlled_fail_arm_repo",
            work_dir / "live-refuse-promote-to-newer-tree" / "repo",
        ):
            if heavy.exists():
                shutil.rmtree(heavy, ignore_errors=True)

    failed, missing = reconcile_static_events(events_path, CASES, run_id, tree, "render_status")
    summary = {
        "run": run_id,
        "tree": tree,
        "embedding": "Static",
        "expected": len(CASES),
        "passed": len(CASES) - len(missing) - len(failed),
        "failed": failed,
        "unrun": missing,
        "events": events_path.name,
        "replay_cmd": replay_cmd,
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 1 if failed else 2 if missing else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--unit"]:
        sys.argv.pop(1)
        unittest.main()
    sys.exit(run_e2e())
