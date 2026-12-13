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
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render_status as rs
from landing_gate import reconcile_static_events, scenario_tree


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/render_status.py"
HEAD_COMMIT = "7a3e27252ee1f84fab9a87cf101aef8a632351e8"
OLD_COMMIT = "76cd228000000000000000000000000000000000"

# Frozen case inventory: case_id -> (expected_exit, required_substrings)
CASES = {
    "live-repo-status-check": (0, ("status=passed", "claims=7", "targets=3", "unrun=12")),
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


class Rel02UnitControls(unittest.TestCase):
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
                rs.validate_claims(data, report, HEAD_COMMIT)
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
            rs.validate_claims(bad_embed, report, HEAD_COMMIT)
        self.assertEqual(ctx.exception.reason, "EmbeddingMismatch")

        # Substitute an old commit in CLM-01.
        stale = tomllib.loads((ROOT / "registries/claims.toml").read_text(encoding="utf-8"))
        stale["claims"][0]["ledger_commit"] = OLD_COMMIT
        with self.assertRaises(rs.StatusError) as ctx:
            rs.validate_claims(stale, report, HEAD_COMMIT)
        self.assertEqual(ctx.exception.reason, "StaleCommit")

        # Propagate unrun lanes from gate report.
        _, _, unrun = rs.validate_claims(data, report, HEAD_COMMIT)
        self.assertIn("LAB.02 fresh seeds", unrun)
        self.assertIn("FRM.02 QEMU x86_64", unrun)

    def test_preflight_blocks_do_not_retry_and_admits_clean(self):
        ne = ROOT / "docs/NEGATIVE_EVIDENCE.md"
        with self.assertRaises(rs.StatusError) as ctx:
            rs.check_preflight(ne, "global-kernel-lock")
        self.assertEqual(ctx.exception.reason, "DoNotRetryMatched")
        rs.check_preflight(ne, "per-core-runqueue-batching")


def run_e2e() -> int:
    if not TOOL.is_file():
        print(json.dumps(dict(status="unavailable", error="scripts/render_status.py missing")), file=sys.stderr)
        return 2

    tree = scenario_tree("scripts/test_rel02_e2e.py", "scripts/render_status.py", "registries",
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
    with events_path.open("x", encoding="utf-8") as events:
        for step, (case, (expected_rc, required_tokens)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            case_dir = work_dir / case
            case_dir.mkdir()
            extra_ok = True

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
                    [sys.executable, "-IB", str(TOOL), "--render", "--root", str(case_dir), "--gate-report", str(report_path), "--commit", HEAD_COMMIT],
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
                    "readme-wrong-gate": ("G3 comparison cells", "G4 comparison cells"),
                    "readme-extra-measurement": ("TGT-01 and TGT-02.", "TGT-01 and TGT-02. Measured 2 ms."),
                }[case]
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
            else:
                raise ValueError(f"unhandled case {case}")

            if case.startswith("readme-") or case == "invalid-target-marked-measured":
                report_path = case_dir / "gate.json"
                report_path.write_text(json.dumps(base_gate_report()), encoding="utf-8")
                cmd.extend(["--gate-report", str(report_path)])
            fixture_digest = sha_tree(case_dir)
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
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
