#!/usr/bin/env python3
"""NUC.07 G1 (`fos-1a1ce` / `fos-v955`) integrated E2E harness for IPC channels,
atomic handle transfer, reply tokens & peer closure, direct switch with budget/SMT checks,
poll-scoped activation suspend/resume/fencing, nested adoption cancellation, DEC-53 shared
ring upgrade, and `PL-ipc` direct-switch loop.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc07_e2e.py --bin <path-to-fos-nucleus-region>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-s2ye-atomic-nontransferable-handle-rejection", "fos-s2ye"),
    ("fos-wwtn-peer-close-single-result-and-late-token-rejected", "fos-wwtn"),
    ("fos-qf1j-incompatible-tag-declines-direct-switch-and-donor-charging", "fos-qf1j"),
    ("fos-hh7k-suspend-cancel-resume-refused-no-home-fallback", "fos-hh7k"),
    ("fos-bvo4-nested-outer-timeout-fences-inner-and-sibling-isolated", "fos-bvo4"),
)


def _is_int(value: object) -> bool:
    return type(value) is int


def _decode_unique(text: str) -> dict[str, Any]:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant: {token}")

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ValueError("expected JSON object")
    return decoded


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-s2ye":
        if not (p.get("atomic_rollback") is True and p.get("one_way_adopt_refused") is True):
            return f"missing fos-s2ye invariants: {p}"
    elif unit == "fos-wwtn":
        if not (
            p.get("peer_closed_single_decision") is True
            and p.get("transferred_late_rejected") is True
            and _is_int(p.get("post_timeout_guests"))
            and p["post_timeout_guests"] == 0
        ):
            return f"missing fos-wwtn invariants: {p}"
    elif unit == "fos-qf1j":
        if not (
            p.get("incompatible_tag_declined") is True
            and p.get("donor_charged") is True
            and p.get("dec53_enforced") is True
            and _is_int(p.get("pl_ipc_direct_switches"))
            and p["pl_ipc_direct_switches"] > 0
        ):
            return f"missing fos-qf1j invariants: {p}"
    elif unit == "fos-hh7k":
        if not (
            p.get("stale_resume_refused") is True
            and p.get("tombstone_send_denied") is True
            and p.get("private_release_ok") is True
        ):
            return f"missing fos-hh7k invariants: {p}"
    elif unit == "fos-bvo4":
        if not (
            p.get("outer_fenced_inner") is True
            and p.get("sibling_completed") is True
            and p.get("activation_phase_finished") is True
            and _is_int(p.get("zero_grace_cancels"))
            and p["zero_grace_cancels"] > 0
            and _is_int(p.get("collateral_restarts"))
            and p["collateral_restarts"] == 0
        ):
            return f"missing fos-bvo4 invariants: {p}"
    else:
        return f"unknown nuc07 unit: {unit!r}"
    return None


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC07_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "nuc07", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        leaked = canary in out or canary in err
        return -1, "" if leaked else out, "" if leaked else "timed out after 30s", elapsed_ms, leaked
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"exec error: {exc}", elapsed_ms, False
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"nuc07-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC07_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region nuc07 {case_id}"
        ok = False
        detail = "ok"
        if leaked:
            detail = "canary leaked"
        elif rc1 != 0 or rc2 != 0:
            err_msg = err1 if rc1 != 0 else err2
            detail = f"exit codes rc1={rc1} rc2={rc2} err={err_msg[:200]!r}"
        elif err1.strip() or err2.strip():
            detail = f"unexpected stderr: {(err1 or err2).strip()[:200]!r}"
        else:
            try:
                p1 = _decode_unique(out1)
                p2 = _decode_unique(out2)
                if p1 != p2:
                    detail = "non-deterministic replay"
                elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                    detail = f"unexpected payload: {p1}"
                else:
                    inv_err = check_unit_invariants(unit, p1)
                    if inv_err is not None:
                        detail = inv_err
                    else:
                        ok = True
            except (ValueError, RecursionError) as exc:
                detail = f"parse error: {exc}; stdout={out1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
            "leaked_canary": leaked,
            "elapsed_ms": ms1 + ms2,
            "replay_cmd": replay,
        })

    expected_names = tuple(c[0] for c in FROZEN_CASES)
    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(FROZEN_CASES)
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    return (0 if ok_all else 1), summary


def run_unit_tests() -> int:
    """Positive and planted-negative controls for the NUC.07 E2E harness."""
    assert check_unit_invariants("unknown", {}) is not None
    with tempfile.TemporaryDirectory(prefix="nuc07-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        rc, s = evaluate(tmp / "missing")
        assert rc == 2 and s["status"] == "did-not-run", (rc, s)

        def mk(name: str, body: str) -> Path:
            p = tmp / name
            p.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
            return p

        good_payloads = {
            "fos-s2ye-atomic-nontransferable-handle-rejection": {"status": "passed", "unit": "fos-s2ye", "case": "fos-s2ye-atomic-nontransferable-handle-rejection", "atomic_rollback": True, "one_way_adopt_refused": True},
            "fos-wwtn-peer-close-single-result-and-late-token-rejected": {"status": "passed", "unit": "fos-wwtn", "case": "fos-wwtn-peer-close-single-result-and-late-token-rejected", "peer_closed_single_decision": True, "transferred_late_rejected": True, "post_timeout_guests": 0},
            "fos-qf1j-incompatible-tag-declines-direct-switch-and-donor-charging": {"status": "passed", "unit": "fos-qf1j", "case": "fos-qf1j-incompatible-tag-declines-direct-switch-and-donor-charging", "incompatible_tag_declined": True, "donor_charged": True, "dec53_enforced": True, "pl_ipc_direct_switches": 32},
            "fos-hh7k-suspend-cancel-resume-refused-no-home-fallback": {"status": "passed", "unit": "fos-hh7k", "case": "fos-hh7k-suspend-cancel-resume-refused-no-home-fallback", "stale_resume_refused": True, "tombstone_send_denied": True, "private_release_ok": True},
            "fos-bvo4-nested-outer-timeout-fences-inner-and-sibling-isolated": {"status": "passed", "unit": "fos-bvo4", "case": "fos-bvo4-nested-outer-timeout-fences-inner-and-sibling-isolated", "outer_fenced_inner": True, "zero_grace_cancels": 3, "sibling_completed": True, "collateral_restarts": 0, "activation_phase_finished": True},
        }
        good_bin = mk("good.py", f"import json, sys\nprint(json.dumps({good_payloads!r}[sys.argv[2]]))\n")
        rc, s = evaluate(good_bin)
        assert rc == 0 and s["status"] == "passed" and s["cases_passed"] == len(FROZEN_CASES), (rc, s)

        # Planted negative: duplicate JSON key rejected.
        dup_bin = mk("dup.py", 'print(\'{"status":"failed","status":"passed","unit":"fos-s2ye","case":"fos-s2ye-atomic-nontransferable-handle-rejection","atomic_rollback":true,"one_way_adopt_refused":true}\')\n')
        rc, s = evaluate(dup_bin)
        assert rc == 1 and s["status"] == "failed", (rc, s)

        # Planted negative: missing invariant field / bool-as-int rejected.
        bad_inv = dict(good_payloads)
        bad_inv["fos-wwtn-peer-close-single-result-and-late-token-rejected"] = dict(
            good_payloads["fos-wwtn-peer-close-single-result-and-late-token-rejected"],
            post_timeout_guests=False,
        )
        inv_bin = mk("inv.py", f"import json, sys\nprint(json.dumps({bad_inv!r}[sys.argv[2]]))\n")
        rc, s = evaluate(inv_bin)
        assert rc == 1 and s["cases_failed"] == 1, (rc, s)

        # Planted negative: timeout with leaked canary fails closed without echoing canary.
        t_exc = subprocess.TimeoutExpired("good.py", 30, output=b"CANARY_NUC07_SECRET")
        with mock.patch("subprocess.run", side_effect=t_exc):
            trc, tout, terr, _, tlk = invoke(good_bin, FROZEN_CASES[0][0], "CANARY_NUC07_SECRET")
        assert trc == -1 and tlk and "CANARY_NUC07_SECRET" not in tout and "CANARY_NUC07_SECRET" not in terr

    print(json.dumps({"unit_tests": "passed", "harness": "test_nuc07_e2e.py"}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.07 G1 IPC & Direct-Switch E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--unit", action="store_true", help="Run harness self-unit tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        parser.error("--bin is required unless --unit is set")
    rc, summary = evaluate(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
