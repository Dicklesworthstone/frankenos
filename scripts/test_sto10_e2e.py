#!/usr/bin/env python3
"""STO.10 G1 end-to-end harness (`fos-vt0q`, `fos-vptb5`) for exhaustive write/flush crash-cut
campaign, model-vs-served recovery evidence separation, and cross-process swap/lineage rejection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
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
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": "missing binary"}))
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    source_rev, source_tree = judge.git_source_identity(repo_root)
    run_id = str(uuid.uuid4())
    root = Path(tempfile.mkdtemp(prefix="fos-s10-", dir="/tmp")).resolve()
    model_digests: list[str] = []
    served_cut_counts: list[int] = []
    served_neg_counts: list[int] = []
    model_cuts = 0
    last_served: dict = {}
    last_model_rep: dict = {}

    try:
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
                print(
                    json.dumps(
                        {
                            "run": run_id,
                            "source_revision": source_rev,
                            "source_tree": source_tree,
                            "attempt": attempt,
                            "result": "failed",
                            "stderr": proc.stderr.strip(),
                        }
                    )
                )
                return 1
            try:
                rep = json.loads(proc.stdout.strip())
            except json.JSONDecodeError as exc:
                print(
                    json.dumps(
                        {
                            "run": run_id,
                            "attempt": attempt,
                            "result": "failed",
                            "reason": f"malformed_json: {exc}",
                        }
                    )
                )
                return 1
            if not isinstance(rep, dict):
                print(
                    json.dumps(
                        {"run": run_id, "attempt": attempt, "result": "failed", "reason": "non_object_report"}
                    )
                )
                return 1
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
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "report": rep}))
                return 1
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
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": "omitted_cuts"}))
                return 1
            digest = rep.get("campaign_digest")
            if not isinstance(digest, str) or not digest:
                print(
                    json.dumps(
                        {"run": run_id, "attempt": attempt, "result": "failed", "reason": "missing_campaign_digest"}
                    )
                )
                return 1
            model_cuts = cuts_executed
            model_digests.append(digest)
            last_model_rep = rep

            # Run clean-input served ext4 + cross-process swap/lineage/cut/replica suite on EVERY attempt!
            attempt_dir = root / f"served-attempt-{attempt}"
            attempt_dir.mkdir(parents=True, exist_ok=True)
            served_res = judge.run_swap_and_binding_regression(binary, attempt_dir, source_rev)
            served_cut_counts.append(served_res["served_observed_cuts"])
            served_neg_counts.append(served_res["negative_control_count"])
            last_served = served_res

        if len(model_digests) != 2 or model_digests[0] != model_digests[1]:
            print(
                json.dumps(
                    {"run": run_id, "result": "failed", "reason": "non_deterministic_campaign_digest"}
                )
            )
            return 1
        if len(served_cut_counts) != 2 or served_cut_counts[0] != served_cut_counts[1] or served_cut_counts[0] <= 0:
            print(
                json.dumps(
                    {
                        "run": run_id,
                        "result": "failed",
                        "reason": "non_deterministic_or_zero_served_cuts",
                        "served_cut_counts": served_cut_counts,
                    }
                )
            )
            return 1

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

        shutil.rmtree(root, ignore_errors=True)
        cleaned = not root.exists()
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": "ffsd/sto10",
                    "embedding": "Simulated+Hosted",
                    "binary_sha256": judge.sha256_file(binary),
                    "attempts": 2,
                    "cuts_executed": model_cuts,
                    "campaign_digest": model_digests[0],
                    "model_campaign": {
                        "subject": "model-frnkext4",
                        "verdict_scope": "model_only",
                        "cuts_executed": model_cuts,
                        "campaign_digest": model_digests[0],
                        "served_campaign_credit_granted": False,
                        "g1_root_qualified": False,
                    },
                    "served_campaign_and_swap_judge": last_served,
                    "nonzero_counts": {
                        "model_cuts_executed": model_cuts,
                        "served_observed_cuts": served_cut_counts[0],
                        "negative_controls_rejected": served_neg_counts[0],
                    },
                    "classification_deltas": all_deltas,
                    "g1_root_qualified": False,
                    "first_mismatch": None,
                    "cleanup": "ok" if cleaned else "partial",
                    "replay_command": "python3 -IB scripts/test_sto10_e2e.py --bin <ffsd>",
                    "result": "passed",
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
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
