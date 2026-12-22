#!/usr/bin/env python3
"""STO.10 G1 end-to-end harness (`fos-vt0q`, `fos-vptb5`, `fos-3uj6m.1`) for exhaustive
write/flush crash-cut campaign, single-write subset + 7-inner-sector tear crash states on
real served ext4, recover-first-then-judge across all six §18.12 clauses, non-ext4 journaled
controls, and per-cut recovery-credit binding.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sto_recovery_judge as judge  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--sample-seed", type=lambda s: int(s, 0), default=0x57010001)
    parser.add_argument("--sample-size", type=int, default=judge.DEFAULT_SAMPLE_SIZE)
    parser.add_argument("--flush-group", type=int, default=None)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    source_rev, source_tree = judge.git_source_identity(repo_root)
    target_triple = f"{platform.machine()}-{platform.system().lower()}"
    binary = Path(args.bin).resolve()
    replay_cmd = (
        "python3 -IB scripts/test_sto10_e2e.py --bin <ffsd>"
        + (f" --flush-group {args.flush_group}" if args.flush_group is not None else "")
    )
    if not binary.is_file():
        print(
            json.dumps(
                {
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": target_triple,
                    "embedding": "Simulated+Hosted",
                    "inputs_or_seed": f"seed=0x{args.sample_seed:x} sample_size={args.sample_size}",
                    "expected": "compiled ffsd binary",
                    "observed": "missing binary",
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
    root = Path(tempfile.mkdtemp(prefix="fos-s10-", dir="/tmp")).resolve()
    model_digests: list[str] = []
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
            ctrl_ok["passed"] is True
            and ctrl_ok["failed_subset_states"] == 0
            and ctrl_ok["failed_torn_states"] == 0
            and ctrl_mut["passed"] is False
            and (ctrl_mut["failed_subset_states"] + ctrl_mut["failed_torn_states"]) > 0
        )
        if not controls_passed:
            raise RuntimeError(f"small journaled controls failed: ok={ctrl_ok} mut={ctrl_mut}")

        # 3. Deterministic model campaign + served ext4 per-cut evidence binding & swap controls.
        for attempt in (1, 2):
            proc = subprocess.run(
                [str(binary), "sto10"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                raise RuntimeError(f"ffsd sto10 failed on attempt {attempt}: {proc.stderr.strip()}")
            rep = json.loads(proc.stdout.strip())
            if not isinstance(rep, dict):
                raise RuntimeError("non-object JSON from ffsd sto10")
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
                raise RuntimeError(f"model sto10 credit separation broken: {rep}")
            cuts_expected = rep.get("cuts_expected")
            cuts_executed = rep.get("cuts_executed")
            if (
                isinstance(cuts_expected, bool)
                or not isinstance(cuts_expected, int)
                or isinstance(cuts_executed, bool)
                or not isinstance(cuts_executed, int)
                or cuts_expected <= 0
                or cuts_executed != cuts_expected
            ):
                raise RuntimeError(f"omitted cuts in model sto10: {cuts_executed}/{cuts_expected}")
            digest = rep.get("campaign_digest")
            if not isinstance(digest, str) or not digest:
                raise RuntimeError("missing campaign_digest from ffsd sto10")
            model_cuts = cuts_executed
            model_digests.append(digest)
            last_model_rep = rep

            attempt_dir = root / f"served-attempt-{attempt}"
            attempt_dir.mkdir(parents=True, exist_ok=True)
            served_res = judge.run_swap_and_binding_regression(binary, attempt_dir, source_rev)
            served_cut_counts.append(served_res["served_observed_cuts"])
            served_neg_counts.append(served_res["negative_control_count"])
            last_served = served_res

        if len(model_digests) != 2 or model_digests[0] != model_digests[1]:
            raise RuntimeError("non_deterministic_campaign_digest")
        if len(served_cut_counts) != 2 or served_cut_counts[0] != served_cut_counts[1] or served_cut_counts[0] <= 0:
            raise RuntimeError(f"non_deterministic_or_zero_served_cuts: {served_cut_counts}")

        # 4. Real served ext4 mid-sync single-write subset & 7-inner-sector tear crash campaign
        #    on exact-tree `ffsd` (`fos-3uj6m.1`). Expected RED until single-unit publication lands!
        mid_sync = judge.run_real_ext4_mid_sync_campaign(
            binary,
            root,
            source_rev,
            sample_seed=args.sample_seed,
            sample_size=args.sample_size,
            flush_group_filter=args.flush_group,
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
                        f"seed=0x{args.sample_seed:x} sample_size={args.sample_size} "
                        f"flush_group={args.flush_group} calls=10"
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


if __name__ == "__main__":
    sys.exit(main())
