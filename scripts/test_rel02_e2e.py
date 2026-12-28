"""REL.02 integrated unit + end-to-end verification script (fos-glemb, fos-181vd).

Prerequisites:
  - Python 3.11+, Git, and for the end-to-end part a Git checkout of the commit under test

Invocation:
  python3 -IB scripts/test_rel02_e2e.py                   # scripted E2E harness
  python3 -IB scripts/test_rel02_e2e.py --unit            # focused unittest controls
  python3 -IB scripts/test_rel02_e2e.py --report REPORT   # the page in this checkout against a real gate report

The end-to-end part makes a Git repository of its own under `$BIG_SCRATCH` (or system temp) and never
changes a file of this one. It retains `events.jsonl` and exits 0 only when every frozen case executed
and matched (1 on failure, 2 on unrun).
"""
from concurrent.futures import ThreadPoolExecutor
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
COMMIT = "7a3e27252ee1f84fab9a87cf101aef8a632351e8"
TREE = "5fea176f661271469553052a915c3d4834409934"
X86, ARM = rs.BOOT_LANES

# Frozen case inventory: case_id -> (expected_exit, required_substrings)
CASES = {
    "page-in-a-later-commit": (2, ("status=incomplete", "evidence=controlled-fixture", "claims=7", "withdrawn=5",
                                   "failed=0", "report_sha256=", "renderer_sha256=")),
    "registry-of-a-later-commit-does-not-count": (2, ("status=incomplete", "withdrawn=5")),
    "render-beside-the-checkout": (2, ("status=rendered", "withdrawn=5")),
    "another-commit-wanted": (1, ("group=GateReport", "key=commit", "reason=StaleCommit")),
    "commit-outside-the-history": (1, ("group=GateReport", "key=commit", "reason=ForeignCommit")),
    "same-commit-wrong-tree": (1, ("group=GateReport", "key=tree", "reason=StaleTree")),
    "staged-preview": (1, ("group=GateReport", "key=mode", "reason=CommittedReportRequired")),
    "hand-written-lanes": (1, ("group=GateReport", "reason=UnverifiedReport")),
    "missing-gate-report": (2, ("status=unavailable", "reason=MissingFile")),
    "altered-receipt": (1, ("group=GateReport", "key=verifier", "reason=VerificationFailed")),
    "another-renderer": (1, ("group=GateReport", "key=scripts/render_status.py", "reason=ForeignInput")),
    "foreign-root": (1, ("group=GateReport", "key=root", "reason=ForeignRoot")),
    "arm-receipt-dropped": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "targets-exchanged": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "arm-marker-altered": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "no-cases": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "verdict-only-in-the-summary": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "arm-failed-and-page-not-rendered": (1, ("group=Claims", "key=CLM-07", "reason=MissingGateResult")),
    "arm-failed-and-page-rendered": (1, ("status=failed", "withdrawn=6", "failed=1")),
    "page-edited": (1, ("group=StatusDoc", "key=IMPLEMENTATION_STATUS.md", "reason=StatusDrift")),
    "readme-status-edited": (1, ("group=Readme", "key=Status", "reason=ReadmeStatusMismatch")),
    "readme-measurement": (1, ("group=Readme", "key=Status", "reason=UnledgeredMeasurement")),
    "release-notes": (0, ("Added (1): CLM-99", "Removed (0): none")),
    "preflight": (1, ("status=failed", "group=Preflight", "key=DNR-001", "reason=DoNotRetryMatched")),
}


def judged(**verdicts: str) -> dict:
    """What `verify_current` gives for a run in which the lane of every claim passed. `verdicts` go by claim ID.
    A renderer control only: no guest ran and no receipt was judged."""
    lanes = {"some-crate": dict(verdict="did not run", embedding=None, cases=0)}
    for row in rs.load_toml(ROOT / "registries/claims.toml", "Claims")["claims"]:
        if row["state"] != "designed":
            lanes[row["gate_lane"]] = dict(verdict=verdicts.get(row["id"], "passed"), embedding=row["embedding"], cases=2)
    lanes[ARM] = dict(lanes[X86], verdict=verdicts.get("ARM", "passed"))
    return dict(commit=COMMIT, tree=TREE, lanes=lanes, gate_exit=2, run="control")


def page(gate: dict, registry: dict | None = None) -> tuple[list[dict], list[dict], list[str], str, str]:
    registry = registry or rs.load_toml(ROOT / "registries/claims.toml", "Claims")
    claims, targets, unrun = rs.validate_claims(registry, gate)
    summary = rs.summarize(ROOT, gate, claims)
    return claims, targets, unrun, summary, rs.render_page(ROOT, gate, claims, targets, unrun, summary)


class Rel02UnitControls(unittest.TestCase):
    @staticmethod
    def paired_output():
        # Test the judge-to-renderer boundary only. No guest or receipt credit.
        manifest = dict(mode="committed", base=COMMIT, tree=TREE, run="control",
                        fixtures={}, commands={}, mir_fixtures={}, isolated={}, subjects={
                            X86: dict(embedding="Native", checker="frame", kind="qemu-x86_64", cases=["x1", "x2"]),
                            ARM: dict(embedding="Native", checker="frame", kind="qemu-aarch64", cases=["a1"]),
                        })
        output = (f"tree={TREE} mode=committed run=control\n"
                  "FRM.02 QEMU x86_64 native guests=2 passed=2\n"
                  "FRM.03 QEMU aarch64 native guests=1 passed=1\n"
                  "passed  FRM.02 QEMU x86_64\n"
                  "passed  FRM.03 QEMU aarch64\n"
                  "did not run  fos-mir-gate-test\n"
                  "passed=2  failed=0  did not run=1\n")
        return manifest, output

    def refuses(self, key, reason, call, *args, **kwargs):
        with self.assertRaises(rs.StatusError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.key, caught.exception.reason), (key, reason))

    @staticmethod
    def registry():
        return rs.load_toml(ROOT / "registries/claims.toml", "Claims")

    def boot_claim(self):
        return next(row for row in self.registry()["claims"] if row["id"] == "CLM-07")

    def test_the_boot_claim_needs_both_architectures(self):
        manifest, output = self.paired_output()
        report = rs.verified_lanes(manifest, output, 2)
        self.assertEqual(report["gate_exit"], 2)
        boot = self.boot_claim()
        rows, _, missing = rs.validate_claims({"claims": [boot]}, report)
        self.assertEqual((rows[0]["state"], rows[0]["verdict"], rows[0]["commit"]), ("native", "passed", COMMIT))
        self.assertEqual(rows[0]["lanes"], [X86, ARM])
        self.assertEqual(missing, ["fos-mir-gate-test"])
        for field, value in (("rung", "V1"), ("gate_lane", ARM), ("embedding", "Hosted"), ("state", "in the lab")):
            with self.subTest(field=field):
                self.refuses("CLM-07", "InvalidBootTarget", rs.validate_claims,
                             {"claims": [dict(boot, **{field: value})]}, report)
        del report["lanes"][ARM]
        self.refuses(ARM, "MissingGateResult", rs.validate_claims, {"claims": [boot]}, report)

    def test_verifier_requires_the_exact_inventory_and_terminal(self):
        manifest, output = self.paired_output()
        for bad, rc in (
            (output, 0), (output, 1), (output, 124), ("", 1),
            (output.replace("passed=2  failed=0", "passed=3  failed=0"), 2),
            (output.replace("mode=committed", "mode=staged"), 2),
            (output.replace(TREE, "b" * 40), 2),
            (output.replace("passed  FRM.03 QEMU aarch64\n", ""), 2),
            (output.replace("passed  FRM.03 QEMU aarch64", "passed  FRM.02 QEMU x86_64"), 2),
            (output.replace("guests=1 passed=1", "guests=0 passed=0"), 2),
            (output.replace("guests=2 passed=2", "guests=1 passed=1"), 2),
            (output.replace("did not run  fos-mir-gate-test", "passed  fos-mir-gate-test"), 2),
            (output.replace("passed=2  failed=0", "passed  no such lane\npassed=3  failed=0"), 2),
        ):
            with self.subTest(code=rc, terminal=bad), self.assertRaises(rs.StatusError):
                rs.verified_lanes(manifest, bad, rc)
        for field, value in (("cases", []), ("kind", "qemu-x86_64"), ("embedding", "Hosted")):
            bad, _ = self.paired_output()
            bad["subjects"][ARM][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(rs.StatusError, "InvalidBootTarget"):
                rs.verified_lanes(bad, output, 2)
        # Non-list / blank / duplicate `cases` on any subject, duplicate inventory keys,
        # and boot lanes smuggled into `fixtures` instead of `subjects` must fail closed.
        for bad_cases in ("fake-string", ["", "ok"], ["dup", "dup"]):
            bad, out = self.paired_output()
            bad["fixtures"]["extra"] = dict(embedding="Simulated", cases=bad_cases)
            out_extra = out.replace("did not run  fos-mir-gate-test\n",
                                    "passed  extra\ndid not run  fos-mir-gate-test\n", 1)
            out_extra = out_extra.replace("passed=2", "passed=3", 1)
            with self.subTest(bad_cases=bad_cases):
                self.refuses("extra", "InvalidInventory", rs.verified_lanes, bad, out_extra, 2)
        dup_key, out = self.paired_output()
        dup_key["fixtures"][X86] = dict(embedding="Native", cases=["z1"])
        self.refuses("lanes", "InvalidInventory", rs.verified_lanes, dup_key, out, 2)
        smuggled, out = self.paired_output()
        smuggled["fixtures"][ARM] = smuggled["subjects"].pop(ARM)
        self.refuses(ARM, "InvalidBootTarget", rs.verified_lanes, smuggled, out, 2)

    def test_swapped_boot_targets_and_overlapping_cases_rejected(self):
        manifest, output = self.paired_output()
        # Swap target scripts / increments / duplicate case IDs across architectures.
        for mutate in (
            lambda m: m["subjects"][X86].update(target="scripts/test_frm03_e2e.py"),
            lambda m: m["subjects"][ARM].update(increment="FRM.02"),
            lambda m: m["subjects"][ARM].update(cases=["x1"]),
        ):
            bad = json.loads(json.dumps(manifest))
            mutate(bad)
            with self.assertRaisesRegex(rs.StatusError, "InvalidBootTarget"):
                rs.verified_lanes(bad, output, 2)

    def test_a_failed_guest_withdraws_the_claim_and_stays_apart_from_unrun_lanes(self):
        manifest, output = self.paired_output()
        output = output.replace("FRM.03 QEMU aarch64 native guests=1 passed=1\n", "")
        output = output.replace("passed  FRM.03", "failed  FRM.03")
        output = output.replace("passed=2  failed=0", "passed=1  failed=1")
        checked = rs.verified_lanes(manifest, output, 1)
        self.assertEqual(checked["gate_exit"], 1)
        rows, _, unrun, summary, doc = page(checked, {"claims": [self.boot_claim()]})
        self.assertEqual((rows[0]["state"], rows[0]["verdict"], unrun),
                         (rs.WITHDRAWN, "failed", ["fos-mir-gate-test"]))
        self.assertIn("is withdrawn. `FRM.02 QEMU x86_64` and `FRM.03 QEMU aarch64`: failed.", summary)
        self.assertIn("## Failed lanes\n\n- `FRM.03 QEMU aarch64` — `failed`\n", doc)
        self.assertIn("- `FRM.02 QEMU x86_64` — `passed`\n", doc)
        self.assertIn("- `fos-mir-gate-test` — `did not run`\n", doc)
        self.assertNotIn("`FRM.03 QEMU aarch64` — `did not run`", doc)

    def test_a_claim_is_withdrawn_when_its_lane_stops_passing(self):
        good = judged()
        claims, *_, before = page(good)
        claimed = [row for row in claims if row["state"] != "designed"]
        self.assertGreaterEqual(len(claimed), 6)
        for row in claimed:
            for what in ("failed", "did not run", "no cases"):
                worse = judged(**{row["id"]: "passed" if what == "no cases" else what})
                if what == "no cases":
                    worse["lanes"][row["gate_lane"]]["cases"] = 0
                verdict = "did not run" if what == "no cases" else what
                now, _, unrun, summary, after = page(worse)
                with self.subTest(claim=row["id"], what=what):
                    states = {each["id"]: (each["state"], each["verdict"]) for each in now}
                    self.assertEqual(states.pop(row["id"]), (rs.WITHDRAWN, verdict))
                    self.assertEqual(set(states), {each["id"] for each in claims} - {row["id"]})
                    self.assertNotIn(rs.WITHDRAWN, {state for state, _ in states.values()})
                    self.assertIn(f"- **{row['capability']}** is withdrawn.", summary)
                    # The page of the better run still claims it.
                    self.refuses(row["id"], "MissingGateResult", rs.check_page, before, after, now, worse, unrun)
                    rs.check_page(after, after, now, worse, unrun)
        self.assertEqual(rs.claim_verdict([]), "did not run")

    def test_the_page_names_the_judged_commit_and_the_limits_of_each_claim(self):
        claims, _, _, summary, doc = page(judged())
        self.assertIn(f"Evidence snapshot at `{COMMIT}`, tree `{TREE}`.", doc)
        self.assertIn(f"judged commit `{COMMIT[:12]}`: 7 lanes passed, 0 failed and 1 did not run.", summary)
        for row in claims:
            line = next(each for each in doc.splitlines() if each.startswith(f"| `{row['id']}` |"))
            self.assertIn(row["limits"], line)
            if row["state"] == "designed":
                self.assertIn("`did not run` | — |", line)
                self.assertIn(f"- **{row['capability']}** is only designed.", summary)
            else:
                self.assertIn(f"`passed` | `{COMMIT[:12]}` |", line)
                self.assertIn(f"Not covered: {row['limits']}", summary)
                self.assertIn(f"({row['embedding']}, ", summary)
        self.assertIn("## Failed lanes\n\n- None\n", doc)

    def test_no_lane_and_no_edit_can_be_left_out_of_the_page(self):
        gate = judged(ARM="failed")
        claims, _, unrun, _, doc = page(gate)
        rs.check_page(doc, doc, claims, gate, unrun)
        self.refuses("some-crate", "MissingUnrunLane", rs.check_page,
                     doc.replace("- `some-crate` — `did not run`\n", ""), doc, claims, gate, unrun)
        self.refuses(ARM, "MissingFailedLane", rs.check_page,
                     doc.replace(f"- `{ARM}` — `failed`\n", ""), doc, claims, gate, unrun)
        self.refuses("IMPLEMENTATION_STATUS.md", "StatusDrift", rs.check_page, doc + "\n", doc, claims, gate, unrun)

    def test_the_registry_makes_a_claim_and_never_its_evidence(self):
        gate = judged()
        first = self.registry()["claims"][0]
        for changed, reason in (
            (dict(first, evidence_status="passed"), "InvalidFields"),
            (dict(first, ledger_commit=COMMIT), "InvalidFields"),
            ({name: value for name, value in first.items() if name != "limits"}, "InvalidFields"),
            (dict(first, limits=" "), "MissingLimits"),
            (dict(first, state=rs.WITHDRAWN), "InvalidState"),
            (dict(first, gate_lane="no such lane"), "MissingGateResult"),
            (dict(first, kind="performance"), "UnledgeredMeasurement"),
        ):
            with self.subTest(reason=reason, changed=sorted(set(changed) ^ set(first))):
                self.refuses(first["id"], reason, rs.validate_claims, {"claims": [changed]}, gate)
        self.refuses(first["id"], "DuplicateId", rs.validate_claims, {"claims": [first, first]}, gate)
        self.refuses("claims", "EmptyClaims", rs.validate_claims, {"claims": []}, gate)

    def test_evidence_of_one_kind_never_supports_a_claim_of_another(self):
        gate = judged()
        for index, row in enumerate(self.registry()["claims"]):
            if row["state"] == "designed" or row["id"] == "CLM-07":
                continue
            # First the claim has another embedding than its lane, then another state than its embedding allows.
            for state, embedding in (("native", "Native"), ("hosted", "Hosted"), ("in the lab", "Formal"),
                                     *((each, row["embedding"]) for each in ("native", "hosted", "in the lab")
                                       if each != row["state"])):
                data = self.registry()
                data["claims"][index].update(state=state, embedding=embedding)
                with self.subTest(claim=row["id"], state=state, embedding=embedding):
                    self.refuses(row["id"], "EmbeddingMismatch", rs.validate_claims, data, gate)
        # The lane decides, whatever the registry says.
        gate["lanes"]["controls"]["embedding"], gate["lanes"]["services"]["embedding"] = "Hosted+Simulated", "Simulated"
        self.refuses("CLM-01", "EmbeddingMismatch", rs.validate_claims, self.registry(), gate)

    def test_a_target_is_never_a_measurement(self):
        for field, value in (("measured", True), ("label", "Cold boot < 30 ms"), ("gate", "G9"), ("comparison_cell", " ")):
            data = self.registry()
            data["targets"][0][field] = value
            with self.subTest(field=field):
                self.refuses("TGT-01", "InvalidTargetClaim", rs.validate_claims, data, judged())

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
        for blocked in ("global-kernel-lock", "global_kernel_lock", "global kernel lock", "DNR-001"):
            with self.subTest(blocked=blocked):
                self.refuses("DNR-001", "DoNotRetryMatched", rs.check_preflight, ne, blocked)
        for blank in ("", "   "):
            with self.subTest(blank=blank):
                self.refuses("candidate", "EmptyCandidate", rs.check_preflight, ne, blank)
        rs.check_preflight(ne, "per-core-runqueue-batching")

    def test_only_the_status_section_of_the_readme_is_generated(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        before, status, after = rs.split_readme(text)
        self.assertEqual(before + status + after, text)
        self.assertTrue(before.endswith("\n## Status\n") and after.startswith("\n## "))
        for bad in (text.replace("\n## Status\n", "\n## State\n"), text + "\n## Status\n"):
            self.refuses("Status", "ReadmeStatusMismatch", rs.split_readme, bad)

    def test_the_readme_claims_no_more_than_the_page(self):
        claims, targets, _, summary, _ = page(judged())
        before, _, after = rs.split_readme((ROOT / "README.md").read_text(encoding="utf-8"))
        good = f"{before}\n{summary}\n{after}"
        rs.check_readme_status(good, claims, targets, summary)
        unledgered, mismatch = ("Status", "UnledgeredMeasurement"), ("Status", "ReadmeStatusMismatch")
        for old, new, refusal in (
            ("## Status\n", "## Status\n\nMeasured 12.5 ms latency.\n", unledgered),
            ("## Status\n", "## Status\n\nMeasured speedup of 2x.\n", unledgered),
            ("TGT-01 and TGT-02", "TGT-010 and TGT-02", unledgered),
            ("below 30 ms", "below 900 ms", unledgered),
            ("below 30 ms", "above 30 ms", unledgered),
            ("below 30 ms", "<= 30 ms", unledgered),
            ("below 30 ms", "measured 30 ms", unledgered),
            ("G4 comparison cells", "G3 comparison cells", unledgered),
            ("TGT-01 and TGT-02.", "TGT-01 and TGT-02. Measured 2 ms.", unledgered),
            ("All performance thresholds are targets.", "Performance is final.", mismatch),
            ("programs run on one", "programs run on all of them", mismatch),
            ("direct task dependencies", "task dependencies", mismatch),
            ("g0-inventory-unconverged", "fully-admitted", mismatch),
            ("See [status](#status) for the scope of the kernel and QEMU tests",
             "The kernel and QEMU images are complete", ("LeadScope", "ReadmeStatusMismatch")),
            ("distinguishes observed revisions from admitted ones", "admits every suite crate today",
             ("InventoryNote", "ReadmeStatusMismatch")),
            ("scripts/render_status.py --check", "manual inspection", ("VerificationNote", "ReadmeStatusMismatch")),
        ):
            with self.subTest(new=new):
                self.assertIn(old, good)
                self.refuses(*refusal, rs.check_readme_status, good.replace(old, new, 1), claims, targets, summary)

    def test_only_a_repository_of_its_own_can_be_a_fixture(self):
        report = {"manifest": {"mode": "committed", "base": COMMIT}, "receipts": []}
        with tempfile.TemporaryDirectory(prefix="fos-rel02-ctrl-") as td:
            path = Path(td) / "r.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            for root, fixture in ((ROOT, True), (ROOT / "scripts", True), (Path(td), False)):
                with self.subTest(root=root.name):
                    self.refuses("root", "ForeignRoot", rs.verify_current, path, COMMIT, root, Path(td),
                                 controlled_fixture=fixture)
            # Duplicate or missing IDs in release-notes registry diffs must fail closed.
            old_dir, new_dir = Path(td) / "rn_old", Path(td) / "rn_new"
            for side in (old_dir, new_dir):
                (side / "registries").mkdir(parents=True)
                for name in ("claims.toml", "invariants.toml", "proof_manifest.toml", "unsafe_ledger.toml"):
                    shutil.copy2(ROOT / "registries" / name, side / "registries" / name)
            with (new_dir / "registries/claims.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[[claims]]\nid = "CLM-01"\n')
            self.refuses("CLM-01", "DuplicateId", rs.generate_release_notes, old_dir, new_dir)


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


def _git(repo: Path, *args: str, text: str | None = None) -> str:
    return subprocess.run(["git", *args], cwd=repo, env=_git_env(), input=text, check=True, capture_output=True,
                          text=True, timeout=120).stdout.strip()


def _tool(root: Path, mode: str, report: Path | None, *more: str, fixture: bool = True, tool: Path = TOOL,
          scratch: Path | None = None) -> subprocess.CompletedProcess:
    command = [sys.executable, "-IB", str(tool), mode, "--root", str(root), *more]
    if report:
        command += ["--gate-report", str(report)]
    if fixture:
        command.append("--controlled-verifier-fixture")
    env = fixture_git_env()
    if scratch:
        env["BIG_SCRATCH"] = str(scratch)
    return subprocess.run(command, env=env, capture_output=True, text=True, timeout=600)


class Fixture:
    """A repository of its own with two commits. The first one is judged: its manifest comes from the real gate, and
    its two EFI builds and both guest suites have receipts in the form of the gate. They are made up, so this shows
    what the renderer does with a report and nothing about a guest. The second commit holds the page."""

    def __init__(self, repo: Path, committed: bytes) -> None:
        self.repo = repo
        # The gate judges a plain export. In the repository it would count the files below `.git` too.
        export = repo.with_name("export")
        for folder in (repo, export):
            folder.mkdir()
            subprocess.run(["tar", "-xf", "-"], cwd=folder, input=committed, check=True, timeout=120)
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "add", "-A", "-f")
        _git(repo, "commit", "-q", "-m", "judged")
        self.judged = _git(repo, "rev-parse", "HEAD")
        self.run = str(uuid.uuid4())
        code = ("import json, sys; base, tree, run, scripts = sys.argv[1:]; "
                "sys.path.insert(0, scripts); import landing_gate as lg; "
                "remote = ['rch', 'exec', '--require-remote', '--base', base, '--clean-overlay', "
                "'--source-content-receipt', '--no-overlay', '--', 'cargo']; "
                "print(json.dumps(lg.build_manifest(base, tree, 'committed', run, 'aarch64-apple-darwin', remote)))")
        made = subprocess.run([sys.executable, "-IB", "-c", code, self.judged, _git(repo, "rev-parse", "HEAD^{tree}"),
                               self.run, str(export / "scripts")], cwd=repo, env=_git_env(), capture_output=True,
                              timeout=300)
        if made.returncode:
            print(f"did not run: no manifest: {made.stderr.decode(errors='replace').strip()[-300:]}", file=sys.stderr)
            sys.exit(2)
        self.manifest = json.loads(made.stdout)
        self.efi = {"x86_64": "1" * 64, "aarch64": "2" * 64}
        self.logs = {f"efi-{arch}": _signed_rch_log(
            self.manifest["commands"][f"efi-{arch}"],
            f"    Finished `release` profile [optimized] target(s) in 1.00s\nrow=efi {digest}", self.manifest["files"])
            for arch, digest in self.efi.items()}
        self.logs |= {X86: self.guests("x86_64"), ARM: self.guests("aarch64")}

    def guests(self, arch: str, **options) -> str:
        return _frame_log_for_arch(self.manifest, arch, self.efi[arch], **options)

    def report(self, manifest: dict | None = None, codes: dict | None = None, **logs: str | None) -> dict:
        """Receipts as the gate binds them. A log of None leaves its receipt out."""
        manifest, codes, receipts = manifest or self.manifest, codes or {}, []
        for target, log in (self.logs | logs).items():
            if log is not None:
                code = codes.get(target, 0)
                bound = json.dumps([self.manifest, target, code, log], sort_keys=True).encode()
                receipts.append(dict(target=target, binding=hashlib.sha256(bound).hexdigest(), log=log, exit=code))
        return dict(manifest=manifest, receipts=receipts)

    def publish(self, report: Path) -> subprocess.CompletedProcess:
        """Render into the checkout and commit the result, as a person does after a gate run."""
        done = _tool(self.repo, "--render", report)
        if done.returncode in (1, 2) and "status=rendered" in done.stdout:
            _git(self.repo, "commit", "-q", "-m", "page", "--", "README.md", "IMPLEMENTATION_STATUS.md")
        return done

    def copy(self, dest: Path) -> Path:
        shutil.copytree(self.repo, dest, symlinks=True)
        return dest


def run_case(case: str, here: Path, made: Fixture, canary: str) -> tuple[subprocess.CompletedProcess, bool, Path | None]:
    """The case's own call of the tool, whether everything else about it was right, and the report it used."""
    report = here / "report.json"

    def keep(value: dict, path: Path = report) -> Path:
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    if case == "missing-gate-report":
        return _tool(made.repo, "--check", None), True, None
    if case == "preflight":
        return _preflight("global-kernel-lock"), _preflight("per-core-runqueue-batching").returncode == 0, None
    if case == "release-notes":
        old, new = here / "old", here / "new"
        for side in (old, new):
            (side / "registries").mkdir(parents=True)
            for name in ("claims.toml", "invariants.toml", "proof_manifest.toml", "unsafe_ledger.toml"):
                shutil.copy2(ROOT / "registries" / name, side / "registries" / name)
        with (new / "registries/claims.toml").open("a", encoding="utf-8") as claims:
            claims.write('\n[[claims]]\nid = "CLM-99"\n')
        return subprocess.run([sys.executable, "-IB", str(TOOL), "--release-notes", str(old), str(new)],
                              capture_output=True, text=True, timeout=60), True, None

    keep(made.report())
    page_file, readme = made.repo / "IMPLEMENTATION_STATUS.md", made.repo / "README.md"
    if case == "page-in-a-later-commit":
        scratch = here / "scratch"
        scratch.mkdir()
        first, second = (_tool(made.repo, "--check", report, "--commit", made.judged, scratch=scratch) for _ in range(2))
        text, front = page_file.read_text(encoding="utf-8"), readme.read_text(encoding="utf-8")
        before, _, after = rs.split_readme(front)
        old_before, _, old_after = rs.split_readme(_git(made.repo, "show", f"{made.judged}:README.md") + "\n")
        return first, (
            second.stdout == first.stdout and not list(scratch.iterdir())
            and _git(made.repo, "rev-parse", "HEAD~1") == made.judged and not _git(made.repo, "status", "--porcelain")
            and (before, after) == (old_before, old_after)
            and f"`{made.judged}`" in text and f"`{made.judged[:12]}`" in front
            and "| `CLM-07` | The kernel boots in QEMU on x86_64 and aarch64 | `native` |" in text
            and "| `CLM-01` | Reference model and deterministic lab | `withdrawn` |" in text
            and f"- `{X86}` — `passed`" in text and f"- `{ARM}` — `passed`" in text
            and "- `controls` — `did not run`" in text), report
    if case == "registry-of-a-later-commit-does-not-count":
        repo = made.copy(here / "repo")
        claims = repo / "registries/claims.toml"
        text = claims.read_text(encoding="utf-8")
        planted = text.replace('state = "hosted"\nembedding = "Hosted+Simulated"',
                               f'# {canary}\nstate = "native"\nembedding = "Native"')
        claims.write_text(planted, encoding="utf-8")
        _git(repo, "commit", "-q", "-a", "-m", "promise more")
        return _tool(repo, "--check", report), planted != text, report
    if case == "render-beside-the-checkout":
        out = here / "page.md"
        done = _tool(made.repo, "--render", report, "--out", str(out))
        return done, out.read_bytes() == page_file.read_bytes() and not _git(made.repo, "status", "--porcelain"), report
    if case == "another-commit-wanted":
        return _tool(made.repo, "--check", report, "--commit", _git(made.repo, "rev-parse", "HEAD")), True, report
    if case == "commit-outside-the-history":
        beside = _git(made.repo, "commit-tree", f"{made.judged}^{{tree}}", "-m", "beside")
        return _tool(made.repo, "--check", keep(made.report(dict(made.manifest, base=beside)))), True, report
    if case == "same-commit-wrong-tree":
        return _tool(made.repo, "--check", keep(made.report(dict(made.manifest, tree="a" * 40)))), True, report
    if case == "staged-preview":
        return _tool(made.repo, "--check", keep(made.report(dict(made.manifest, mode="staged")))), True, report
    if case == "hand-written-lanes":
        lanes = {"lanes": {ARM: {"verdict": "passed"}}}
        return _tool(made.repo, "--check", keep(made.report() | lanes)), True, report
    if case == "altered-receipt":
        value = made.report()
        value["receipts"][-1]["log"] = value["receipts"][-1]["log"].replace("restored=7153", "restored=7152", 1)
        return _tool(made.repo, "--check", keep(value)), value != made.report(), report
    if case == "another-renderer":
        scripts = here / "scripts"
        scripts.mkdir()
        other = scripts / TOOL.name
        other.write_text(TOOL.read_text(encoding="utf-8") + "# One more line.\n", encoding="utf-8")
        return _tool(made.repo, "--check", report, tool=other), True, report
    if case == "foreign-root":
        return _tool(made.repo, "--check", report, fixture=False), True, report
    if case == "arm-receipt-dropped":
        return _tool(made.repo, "--check", keep(made.report(**{ARM: None}))), True, report
    if case == "targets-exchanged":
        return _tool(made.repo, "--check", keep(made.report(**{X86: made.logs[ARM], ARM: made.logs[X86]}))), True, report
    if case == "arm-marker-altered":
        damaged = made.logs[ARM].replace("restored=7153", "restored=7152", 1)
        return _tool(made.repo, "--check", keep(made.report(**{ARM: damaged}))), damaged != made.logs[ARM], report
    if case == "no-cases":
        return _tool(made.repo, "--check", keep(made.report(**{X86: ""}))), True, report
    if case == "verdict-only-in-the-summary":
        count = len(made.manifest["subjects"][ARM]["cases"])
        boast = f"{ARM} native guests={count} passed={count}\npassed  {ARM}\n"
        return _tool(made.repo, "--check", keep(made.report(**{ARM: boast}))), True, report
    if case.startswith("arm-failed"):
        keep(made.report(codes={ARM: 1}, **{ARM: made.guests("aarch64", fail_step=1)}))
        if case == "arm-failed-and-page-not-rendered":
            return _tool(made.repo, "--check", report), True, report
        again = Fixture.__new__(Fixture)
        again.repo = made.copy(here / "repo")
        published = again.publish(report)
        text = (again.repo / "IMPLEMENTATION_STATUS.md").read_text(encoding="utf-8")
        front = (again.repo / "README.md").read_text(encoding="utf-8")
        return _tool(again.repo, "--check", report), (
            published.returncode == 1 and "status=rendered" in published.stdout
            and "| `CLM-07` | The kernel boots in QEMU on x86_64 and aarch64 | `withdrawn` |" in text
            and f"- `{X86}` — `passed`" in text and f"## Failed lanes\n\n- `{ARM}` — `failed`\n" in text
            and "**The kernel boots in QEMU on x86_64 and aarch64** is withdrawn." in front), report
    edits = {
        "page-edited": ("IMPLEMENTATION_STATUS.md", "The hardware is emulated", "The hardware is real"),
        "readme-status-edited": ("README.md", "All performance thresholds are targets.", "Performance is final."),
        "readme-measurement": ("README.md", "## Status\n", f"## Status\n\nMeasured 12.5 ms latency ({canary}).\n"),
    }
    name, old, new = edits[case]
    repo = made.copy(here / "repo")
    text = (repo / name).read_text(encoding="utf-8")
    (repo / name).write_text(text.replace(old, new), encoding="utf-8")
    return _tool(repo, "--check", report), old in text, report


def _preflight(candidate: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-IB", str(TOOL), "--preflight", candidate, "--root", str(ROOT)],
                          capture_output=True, text=True, timeout=60)


def run_e2e() -> int:
    tree = scenario_tree("scripts/test_rel02_e2e.py", "scripts/render_status.py", "registries",
                         "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md", "constellation.lock",
                         "docs/NEGATIVE_EVIDENCE.md", "IMPLEMENTATION_STATUS.md", "README.md")
    committed = subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=ROOT, capture_output=True, check=True,
                               timeout=120).stdout
    if tree != subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True, timeout=15).strip():
        print("did not run: the index holds something else than HEAD, and the fixture is made of HEAD", file=sys.stderr)
        return 2
    run_id = str(uuid.uuid4())
    canary = uuid.uuid4().hex
    work_dir = Path(tempfile.mkdtemp(prefix="fos-rel02-e2e-", dir=os.getenv("BIG_SCRATCH") or None))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_rel02_e2e.py"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path}", flush=True)

    failed: list[str] = []
    # The copies of the tree go with this folder. The events and the good report stay.
    with tempfile.TemporaryDirectory(prefix="copies-", dir=work_dir) as copies:
        made = Fixture(Path(copies) / "repo", committed)
        good = work_dir / "good.json"
        good.write_text(json.dumps(made.report()), encoding="utf-8")
        published = made.publish(good)
        if published.returncode != 2:
            print(f"the fixture's own page: exit {published.returncode} {published.stdout}{published.stderr}", file=sys.stderr)
            return 1

        def attempt(case: str) -> tuple:
            here, started = Path(copies) / case, time.monotonic()
            here.mkdir()
            done, right, report = run_case(case, here, made, canary)
            return done, right, report, round((time.monotonic() - started) * 1000)

        with events_path.open("x", encoding="utf-8") as events, ThreadPoolExecutor(3) as pool:
            for step, (case, observed) in enumerate(zip(CASES, pool.map(attempt, CASES)), 1):
                done, right, report, elapsed = observed
                expected, tokens = CASES[case]
                said = done.stdout + done.stderr
                leaked = canary in said
                matched = done.returncode == expected and all(token in said for token in tokens) and right and not leaked
                if not matched:
                    failed.append(case)
                first_line = "<redacted-canary-leak>" if leaked else next(iter(said.strip().splitlines()), "")
                print(json.dumps({
                    "run": run_id,
                    "attempt": work_dir.name,
                    "case": case,
                    "step": step,
                    "tree": tree,
                    "embedding": "Static",
                    "target": "render_status",
                    "fixture": hashlib.sha256(report.read_bytes() if report else case.encode()).hexdigest(),
                    "judged": made.judged,
                    "expected": expected,
                    "observed": done.returncode,
                    "reason": ",".join(tokens),
                    "diagnostic": first_line,
                    "leaked_canary": leaked,
                    "matched": matched,
                    "elapsed_ms": elapsed,
                    "first_divergence": failed[0] if failed else None,
                    "replay_cmd": replay_cmd,
                }, sort_keys=True), file=events, flush=True)
                print(f"step={step:02d} case={case} expected={expected} observed={done.returncode} "
                      f"{'matched' if matched else 'DIVERGED'} | {first_line}", flush=True)

    failed, missing = reconcile_static_events(events_path, CASES, run_id, tree, "render_status")
    print(json.dumps({
        "run": run_id,
        "tree": tree,
        "embedding": "Static",
        "expected": len(CASES),
        "passed": len(CASES) - len(missing) - len(failed),
        "failed": failed,
        "unrun": missing,
        "events": events_path.name,
        "replay_cmd": replay_cmd,
    }, sort_keys=True), flush=True)
    return 1 if failed else 2 if missing else 0


def check_real_report(path: Path) -> int:
    """The page in this checkout against the report it was rendered from. A copy of the report without the receipt of
    a guest suite has to be refused: the page still claims what that suite showed."""
    kept = path.read_bytes()
    report = json.loads(kept)
    report["receipts"] = [row for row in report["receipts"] if row["target"] != ARM]
    with tempfile.TemporaryDirectory(prefix="fos-rel02-report-", dir=os.getenv("BIG_SCRATCH")) as scratch:
        real, doctored = Path(scratch) / "real.json", Path(scratch) / "doctored.json"
        real.write_bytes(kept)
        doctored.write_text(json.dumps(report), encoding="utf-8")
        done, refused = (_tool(ROOT, "--check", each, fixture=False) for each in (real, doctored))
    print((done.stdout + done.stderr).strip())
    print(f"without {ARM}: {(refused.stdout + refused.stderr).strip()}", flush=True)
    if refused.returncode != 1 or "key=CLM-07 reason=MissingGateResult" not in refused.stderr:
        return 1
    return done.returncode if "status=" in done.stdout else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--unit"]:
        sys.argv.pop(1)
        unittest.main()
    if sys.argv[1:2] == ["--report"] and len(sys.argv) == 3:
        sys.exit(check_real_report(Path(sys.argv[2]).resolve()))
    if sys.argv[1:]:
        sys.exit("usage: test_rel02_e2e.py [--unit | --report REPORT]")
    sys.exit(run_e2e())
