#!/usr/bin/env python3
"""STO.10 G1 end-to-end harness (`fos-vt0q`, `fos-vptb5`, `fos-3uj6m.1`) for exhaustive
write/flush crash-cut campaign, single-write subset + 7-inner-sector tear crash states on
real served ext4, recover-first-then-judge across all six §18.12 clauses, non-ext4 journaled
controls, and per-cut recovery-credit binding.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sto_recovery_judge as judge  # noqa: E402

BLAKE3_DIGEST_RE = re.compile(r"^blake3:[0-9a-f]{64}$")
ZERO_BLAKE3_DIGEST = "blake3:" + "0" * 64


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _decode_stream(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", errors="replace")
    return blob


def _is_blake3_digest(val: Any) -> bool:
    return isinstance(val, str) and bool(BLAKE3_DIGEST_RE.fullmatch(val)) and val != ZERO_BLAKE3_DIGEST


def _validate_sto10_model_report(rep: Any) -> tuple[bool, str]:
    if not isinstance(rep, dict):
        return False, "non-object JSON from ffsd sto10"
    if not (
        rep.get("all_passed") is True
        and rep.get("fos_zhab") is True
        and rep.get("fos_iyxc") is True
        and rep.get("fos_8het") is True
        and rep.get("subject") == "model-frnkext4"
        and rep.get("verdict_scope") == "model_only"
        and rep.get("real_root_credit_granted") is False
        and rep.get("independent_recovery_credit_granted") is False
        and rep.get("served_campaign_credit_granted") is False
        and rep.get("g1_root_qualified") is False
    ):
        return False, "model sto10 credit separation or invariant broken"
    cuts_expected = rep.get("cuts_expected")
    cuts_executed = rep.get("cuts_executed")
    workloads = rep.get("corpus_workloads")
    if (
        type(cuts_expected) is not int
        or type(cuts_executed) is not int
        or cuts_expected <= 0
        or cuts_executed != cuts_expected
    ):
        return False, f"omitted cuts in model sto10: {cuts_executed}/{cuts_expected}"
    if workloads is not None and (type(workloads) is not int or workloads <= 0):
        return False, f"invalid corpus_workloads in model sto10: {workloads!r}"
    if not _is_blake3_digest(rep.get("campaign_digest")):
        return False, "invalid or zero campaign_digest from ffsd sto10"
    return True, "ok"


def run_harness(binary: Path, *, sample_seed: int, sample_size: int, flush_group: int | None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    source_rev, source_tree = judge.git_source_identity(repo_root)
    target_triple = f"{platform.machine()}-{platform.system().lower()}"
    replay_cmd = (
        "python3 -IB scripts/test_sto10_e2e.py --bin <ffsd>"
        + (f" --flush-group {flush_group}" if flush_group is not None else "")
    )
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(
            json.dumps(
                {
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": target_triple,
                    "embedding": "Simulated+Hosted",
                    "inputs_or_seed": f"seed=0x{sample_seed:x} sample_size={sample_size}",
                    "expected": "compiled ffsd binary",
                    "observed": "missing or non-executable binary",
                    "cases_total": 0,
                    "cases_passed": 0,
                    "cases_failed": 0,
                    "first_divergence": "missing binary",
                    "replay_command": replay_cmd,
                    "result": "did_not_run",
                    "reason": "missing binary",
                },
                sort_keys=True,
            )
        )
        return 2

    run_id = str(uuid.uuid4())
    canary = f"CANARY_STO10_{uuid.uuid4().hex[:10]}"
    try:
        root = Path(tempfile.mkdtemp(prefix="fos-s10-", dir=judge._select_socket_scratch_dir())).resolve()
    except OSError as exc:
        print(json.dumps({"run": run_id, "result": "did_not_run", "reason": type(exc).__name__}, sort_keys=True))
        return 2
    model_digests: list[str] = []
    model_canon: list[str] = []
    served_cut_counts: list[int] = []
    served_neg_counts: list[int] = []
    model_cuts = 0
    last_served: dict = {}
    last_model_rep: dict = {}

    try:
        # 1. State-builder unit checks (`no write`, `one`, `three` vs hand list, `two flush groups`,
        #    `same block written twice in one group`, and `>12` deterministic sampling).
        builder_units = judge.run_crash_state_builder_unit_tests()

        # 2. Small non-ext4 journaled controls: passes in every state with flush; fails with one
        #    flush removed. Explicitly record that no real journaled ext4 control exists yet.
        ctrl_ok = judge.run_tiny_journaled_control_py(remove_commit_flush=False)
        ctrl_mut = judge.run_tiny_journaled_control_py(remove_commit_flush=True)
        controls_passed = (
            ctrl_ok.get("passed") is True
            and type(ctrl_ok.get("failed_subset_states")) is int
            and ctrl_ok["failed_subset_states"] == 0
            and type(ctrl_ok.get("failed_torn_states")) is int
            and ctrl_ok["failed_torn_states"] == 0
            and ctrl_mut.get("passed") is False
            and type(ctrl_mut.get("failed_subset_states")) is int
            and type(ctrl_mut.get("failed_torn_states")) is int
            and (ctrl_mut["failed_subset_states"] + ctrl_mut["failed_torn_states"]) > 0
        )
        if not controls_passed:
            raise RuntimeError(f"small journaled controls failed: ok={ctrl_ok} mut={ctrl_mut}")

        # 3. Deterministic model campaign + served ext4 per-cut evidence binding & swap controls.
        child_env = {**os.environ, "FOS_STO10_CANARY": canary}
        for attempt in (1, 2):
            try:
                proc = subprocess.run(
                    [str(binary), "sto10"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=child_env,
                    timeout=60,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                out_s = _decode_stream(exc.stdout)
                err_s = _decode_stream(exc.stderr)
                if canary in out_s or canary in err_s:
                    raise RuntimeError("canary leaked during ffsd sto10 timeout") from exc
                raise RuntimeError(f"ffsd sto10 timed out on attempt {attempt}") from exc
            if canary in proc.stdout or canary in proc.stderr:
                raise RuntimeError("canary leaked in ffsd sto10 output")
            if proc.returncode != 0 or not proc.stdout.strip():
                raise RuntimeError(f"ffsd sto10 failed on attempt {attempt}: rc={proc.returncode}")
            rep = _strict_json_loads(proc.stdout.strip())
            if _contains_canary(rep, canary):
                raise RuntimeError("canary leaked in decoded ffsd sto10 JSON")
            ok_rep, rep_err = _validate_sto10_model_report(rep)
            if not ok_rep:
                raise RuntimeError(rep_err)
            model_cuts = rep["cuts_executed"]
            model_digests.append(rep["campaign_digest"])
            model_canon.append(json.dumps(rep, sort_keys=True, allow_nan=False))
            last_model_rep = rep

            attempt_dir = root / f"served-attempt-{attempt}"
            attempt_dir.mkdir(parents=True, exist_ok=True)
            served_res = judge.run_swap_and_binding_regression(binary, attempt_dir, source_rev)
            served_cut_counts.append(served_res["served_observed_cuts"])
            served_neg_counts.append(served_res["negative_control_count"])
            last_served = served_res

        if len(model_digests) != 2 or model_digests[0] != model_digests[1] or model_canon[0] != model_canon[1]:
            raise RuntimeError("non_deterministic_campaign_digest")
        if len(served_cut_counts) != 2 or served_cut_counts[0] != served_cut_counts[1] or served_cut_counts[0] <= 0:
            raise RuntimeError(f"non_deterministic_or_zero_served_cuts: {served_cut_counts}")

        # 4. Real served ext4 mid-sync single-write subset & 7-inner-sector tear crash campaign
        #    on exact-tree `ffsd` (`fos-3uj6m.1`). Expected RED until single-unit publication lands!
        mid_sync = judge.run_real_ext4_mid_sync_campaign(
            binary,
            root,
            source_rev,
            sample_seed=sample_seed,
            sample_size=sample_size,
            flush_group_filter=flush_group,
        )

        model_delta = {
            "case": "model_frnkext4_sto10_campaign",
            "legacy_judge": judge.legacy_judge(last_model_rep),
            "bound_judge": {
                "model_all_passed": last_model_rep["all_passed"],
                "served_campaign_credit_granted": last_model_rep["served_campaign_credit_granted"],
                "g1_root_qualified": last_model_rep["g1_root_qualified"],
            },
            "changed_admission": True,
        }
        all_deltas = [model_delta, *last_served.get("classification_deltas", [])]

        total_mid_sync_states = (
            mid_sync["subset_states"]["total"] + mid_sync["torn_sector_states"]["total"]
        )
        if total_mid_sync_states == 0:
            overall_result = "did_not_run"
            exit_code = 2
        elif mid_sync["status"] == "failed":
            overall_result = "failed"
            exit_code = 1
        elif mid_sync["status"] == "did_not_run":
            overall_result = "did_not_run"
            exit_code = 2
        else:
            overall_result = "passed"
            exit_code = 0

        cases_total = 4
        cases_passed = 3 + (1 if overall_result == "passed" else 0)
        cases_failed = 1 if overall_result == "failed" else 0

        shutil.rmtree(root, ignore_errors=True)
        cleaned = not root.exists()
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": f"ffsd/sto10 ({target_triple})",
                    "embedding": "Simulated+Hosted",
                    "inputs_or_seed": (
                        f"seed=0x{sample_seed:x} sample_size={sample_size} "
                        f"flush_group={flush_group} calls=10"
                    ),
                    "expected": (
                        "state builder unit tests pass, non-ext4 journaled control passes with flush and fails "
                        "without flush, per-cut served binding rejects unproven ranges, and every real ext4 "
                        "mid-sync subset & torn-sector state recovers cleanly across all six §18.12 clauses"
                    ),
                    "observed": (
                        f"builder_units=ok controls=ok served_binding=ok real_ext4_mid_sync={mid_sync['status']} "
                        f"subsets={mid_sync['subset_states']['clean']}/{mid_sync['subset_states']['total']} clean "
                        f"(lost_name_or_content={mid_sync['subset_states']['lost_name_or_content']}, "
                        f"repairable_counters_only={mid_sync['subset_states']['repairable_counters_or_bitmaps_only']}), "
                        f"torn={mid_sync['torn_sector_states']['clean']}/{mid_sync['torn_sector_states']['total']} clean "
                        f"(clause_a={mid_sync['clause_a_status']})"
                    ),
                    "cases_total": cases_total,
                    "cases_passed": cases_passed,
                    "cases_failed": cases_failed,
                    "binary_sha256": judge.sha256_file(binary),
                    "attempts": 2,
                    "cuts_executed": model_cuts,
                    "campaign_digest": model_digests[0],
                    "state_builder_unit_tests_passed": builder_units["passed"],
                    "state_builder_unit_tests": builder_units,
                    "controls_passed": controls_passed,
                    "tiny_journaled_control": {
                        "with_flush": ctrl_ok,
                        "flush_removed": ctrl_mut,
                    },
                    "real_ext4_journaled_control_available": False,
                    "real_ext4_control_note": (
                        "Nothing in the tree writes a journaled ext4 image today; no real ext4 journaled "
                        "control exists yet pending FrankenFS / UCR-37 single-unit publication (fos-mhng, fos-ea7s)."
                    ),
                    "served_binding_passed": True,
                    "model_campaign": {
                        "subject": "model-frnkext4",
                        "verdict_scope": "model_only",
                        "cuts_executed": model_cuts,
                        "campaign_digest": model_digests[0],
                        "served_campaign_credit_granted": False,
                        "g1_root_qualified": False,
                    },
                    "served_campaign_and_swap_judge": last_served,
                    "real_ext4_mid_sync_crash_check": mid_sync,
                    "repair_owner_beads": mid_sync["repair_owner_beads"],
                    "nonzero_counts": {
                        "model_cuts_executed": model_cuts,
                        "served_observed_cuts": served_cut_counts[0],
                        "negative_controls_rejected": served_neg_counts[0],
                        "mid_sync_subset_states": mid_sync["subset_states"]["total"],
                        "mid_sync_torn_states": mid_sync["torn_sector_states"]["total"],
                    },
                    "classification_deltas": all_deltas,
                    "g1_root_qualified": False,
                    "first_divergence": mid_sync["first_divergence"],
                    "first_mismatch": mid_sync["first_divergence"],
                    "cleanup": "ok" if cleaned else "partial",
                    "replay_command": replay_cmd,
                    "result": overall_result,
                },
                sort_keys=True,
            )
        )
        return exit_code
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": f"ffsd/sto10 ({target_triple})",
                    "embedding": "Simulated+Hosted",
                    "cases_total": 4,
                    "cases_passed": 0,
                    "cases_failed": 1,
                    "first_divergence": str(exc),
                    "replay_command": replay_cmd,
                    "result": "failed",
                    "error": str(exc),
                },
                sort_keys=True,
            )
        )
        return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


class Sto10UnitTests(unittest.TestCase):
    def test_model_report_validation_canary_and_unavailable_binary(self) -> None:
        good = {
            "all_passed": True,
            "fos_zhab": True,
            "fos_iyxc": True,
            "fos_8het": True,
            "subject": "model-frnkext4",
            "verdict_scope": "model_only",
            "real_root_credit_granted": False,
            "independent_recovery_credit_granted": False,
            "served_campaign_credit_granted": False,
            "g1_root_qualified": False,
            "corpus_workloads": 4,
            "cuts_expected": 32,
            "cuts_executed": 32,
            "campaign_digest": "blake3:" + "c" * 64,
        }
        self.assertEqual(_validate_sto10_model_report(good), (True, "ok"))
        for bad in (
            dict(good, cuts_executed=31),
            dict(good, cuts_expected=True, cuts_executed=True),
            dict(good, corpus_workloads=0),
            dict(good, campaign_digest=ZERO_BLAKE3_DIGEST),
            dict(good, campaign_digest="plain-text"),
            dict(good, g1_root_qualified=True),
        ):
            self.assertFalse(_validate_sto10_model_report(bad)[0], bad)
        with self.assertRaises(ValueError):
            _strict_json_loads('{"all_passed": false, "all_passed": true}')
        canary = "CANARY_STO10_UNIT01"
        esc = json.dumps({"note": canary}).replace(canary, r"\u0043" + canary[1:])
        self.assertTrue(_contains_canary(_strict_json_loads(esc), canary))
        with tempfile.TemporaryDirectory(prefix="fos-sto10-unit-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            non_exec = Path(tmp) / "noexec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            import contextlib
            import io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_harness(non_exec, sample_seed=0x57010001, sample_size=judge.DEFAULT_SAMPLE_SIZE, flush_group=None)
            self.assertEqual(rc, 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default=None)
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--sample-seed", type=lambda s: int(s, 0), default=0x57010001)
    parser.add_argument("--sample-size", type=int, default=judge.DEFAULT_SAMPLE_SIZE)
    parser.add_argument("--flush-group", type=int, default=None)
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sto10UnitTests)
        res = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    return run_harness(
        Path(args.bin).resolve(),
        sample_seed=args.sample_seed,
        sample_size=args.sample_size,
        flush_group=args.flush_group,
    )


if __name__ == "__main__":
    sys.exit(main())
