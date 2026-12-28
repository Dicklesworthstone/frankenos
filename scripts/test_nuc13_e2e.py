#!/usr/bin/env python3
"""NUC.13 G1 (`fos-u7st2`: `fos-7lj5`, `fos-mowf`, `fos-2sxk`) integrated E2E
harness for Principals, `Cx`, `CxWire`, monotonic derivation against independent
`fos-reference::cx`, deterministic `fos-lab` multi-seed order/cancellation/
exhaustion/OOM differential checking, stale-generation fencing, `FOS-INV-19`
attribution completeness, and seeded negative controls.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`) and/or compiled
    `fos-refine` binary (`--refine-bin PATH`)

Invocation:
  python3 -IB scripts/test_nuc13_e2e.py --bin <fos-nucleus-region> --refine-bin <fos-refine>
  python3 -IB scripts/test_nuc13_e2e.py --bin <fos-nucleus-region>
  python3 -IB scripts/test_nuc13_e2e.py --refine-bin <fos-refine>

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every selected case passed deterministically with zero leaks)
  1 = failed (any case diverged, leaked canary, or failed negative control)
  2 = did-not-run (missing binary or no runnable lane requested)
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
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parent.parent

NUC_CASES: tuple[tuple[str, str], ...] = (
    ("fos-7lj5-strict-widening-refused", "fos-7lj5"),
    ("fos-7lj5-property-1000-derived-never-exceeds-parent", "fos-7lj5"),
    ("fos-7lj5-delegation-adoption-guest-and-caller-budget", "fos-7lj5"),
    ("fos-mowf-stale-principal-slot-reuse-fenced", "fos-mowf"),
    ("fos-mowf-policy-epoch-and-unattributed-charge-oracle", "fos-mowf"),
)

REFINE_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("nuc13-derive-diff", "fos-7lj5", ("nuc13", "derive-diff", "2000")),
    ("nuc13-stale-forged-diff", "fos-mowf", ("nuc13", "stale-forged-diff")),
    ("nuc13-lab-campaign", "fos-2sxk", ("nuc13", "lab-campaign", "256")),
    ("nuc13-negative-controls", "fos-2sxk", ("nuc13", "negative-controls")),
)

REFINE_FAIL_CLOSED_ARGS: tuple[tuple[str, ...], ...] = (
    ("nuc13", "derive-diff", "0"),
    ("nuc13", "lab-campaign", "0"),
    ("nuc13", "unknown-case"),
    ("nuc13", "negative-controls", "extra"),
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def invoke(
    bin_path: Path, argv: tuple[str, ...], canary: str
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_NUC13_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), *argv],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=60,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = canary in out or canary in err
        if leaked:
            return -1, "", "timed out after 60s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 60s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


def check_case_invariants(case_id: str, p: dict[str, Any]) -> str | None:
    if p.get("case") != case_id:
        return f"case mismatch: expected {case_id!r}, got {p.get('case')!r}"
    if case_id == "fos-7lj5-strict-widening-refused":
        if not (p.get("widening_refused") is True and p.get("matches_reference") is True):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "fos-7lj5-property-1000-derived-never-exceeds-parent":
        if not (_is_int(p.get("iterations")) and p.get("iterations") == 1000):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "fos-7lj5-delegation-adoption-guest-and-caller-budget":
        if not (
            _is_int(p.get("caller_remaining_cost"))
            and p.get("caller_remaining_cost") == 85
            and _is_int(p.get("caller_remaining_cpu"))
            and p.get("caller_remaining_cpu") == 750
            and _is_int(p.get("active_guests"))
            and p.get("active_guests") == 1
            and _is_int(p.get("exited_guests"))
            and p.get("exited_guests") == 0
            and _is_int(p.get("attributed_cost"))
            and p.get("attributed_cost") == 15
            and _is_int(p.get("attributed_cpu"))
            and p.get("attributed_cpu") == 250
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "fos-mowf-stale-principal-slot-reuse-fenced":
        if not (
            p.get("stale_rejected") is True
            and p.get("forged_rejected") is True
            and p.get("ambient_rejected") is True
            and _is_int(p.get("reused_slot"))
            and _is_int(p.get("new_gen"))
            and p.get("new_gen") >= 1
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "fos-mowf-policy-epoch-and-unattributed-charge-oracle":
        if not (
            p.get("policy_epoch_fenced") is True
            and p.get("unattributed_charge_caught") is True
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "nuc13-derive-diff":
        if not (
            _is_int(p.get("seeds"))
            and p.get("seeds") == 2000
            and _is_int(p.get("divergences"))
            and p.get("divergences") == 0
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "nuc13-stale-forged-diff":
        if not (
            p.get("slot_reuse_fenced") is True
            and p.get("replacement_budget_preserved") is True
            and p.get("forged_wire_rejected") is True
            and p.get("noncanonical_tail_rejected") is True
            and p.get("policy_epoch_fenced") is True
            and _is_int(p.get("divergences"))
            and p.get("divergences") == 0
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "nuc13-lab-campaign":
        if not (
            _is_int(p.get("seeds"))
            and p.get("seeds") == 256
            and _is_int(p.get("divergences"))
            and p.get("divergences") == 0
        ):
            return f"missing {case_id} invariants: {p}"
    elif case_id == "nuc13-negative-controls":
        if not (
            _is_int(p.get("controls_passed"))
            and p.get("controls_passed") > 0
            and _is_int(p.get("undetected_faults"))
            and p.get("undetected_faults") == 0
        ):
            return f"missing {case_id} invariants: {p}"
    else:
        return f"unknown nuc13 case: {case_id!r}"
    return None


def run_deterministic_case(
    bin_path: Path,
    bin_label: str,
    argv: tuple[str, ...],
    case_id: str,
    unit: str,
    run_id: str,
    step: int,
    canary: str,
) -> dict[str, Any]:
    rc1, out1, err1, ms1, lk1 = invoke(bin_path, argv, canary)
    rc2, out2, err2, ms2, lk2 = invoke(bin_path, argv, canary)
    leaked = lk1 or lk2
    replay = f"{bin_label} " + " ".join(argv)
    ok = False
    detail = "ok"
    if leaked:
        detail = "canary leaked"
    elif rc1 != 0 or rc2 != 0:
        detail = f"exit codes rc1={rc1} rc2={rc2} err1={err1[:200]!r} err2={err2[:200]!r}"
    elif err1.strip() or err2.strip():
        detail = f"unexpected stderr err1={err1[:200]!r} err2={err2[:200]!r}"
    else:
        try:
            p1 = _decode_unique(out1)
            p2 = _decode_unique(out2)
            if p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_case_invariants(case_id, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except ValueError as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r} stderr={err1[:200]!r}"

    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": unit,
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "first_divergence": "canary leaked" if leaked else (None if ok else detail),
        "leaked_canary": leaked,
        "elapsed_ms": ms1 + ms2,
        "replay_cmd": replay,
    }


def run_refine_fail_closed_control(
    refine_bin: Path, run_id: str, step: int, canary: str
) -> dict[str, Any]:
    case_id = "nuc13-refine-fail-closed-controls"
    replay = "fos-refine nuc13 <invalid/zero-seed args>"
    total_ms = 0
    leaked = False
    detail: str | None = None
    for argv in REFINE_FAIL_CLOSED_ARGS:
        rc, out, err, ms, lk = invoke(refine_bin, argv, canary)
        total_ms += ms
        if lk:
            leaked = True
            detail = "canary leaked"
            break
        if rc != 1 or out.strip() != "":
            detail = (
                f"invalid args {argv!r} did not fail closed: rc={rc} "
                f"stdout={out[:120]!r} stderr={err[:120]!r}"
            )
            break
        try:
            err_obj = _decode_unique(err)
        except ValueError as exc:
            detail = (
                f"invalid args {argv!r} emitted non-JSON stderr ({exc}): "
                f"stderr={err[:120]!r}"
            )
            break
        if (
            err_obj.get("status") != "failed"
            or not isinstance(err_obj.get("error"), str)
            or err_obj["error"].strip() == ""
        ):
            detail = (
                f"invalid args {argv!r} emitted unexpected error payload: {err_obj!r}"
            )
            break
    return {
        "run": run_id,
        "attempt": "attempt-1",
        "step": step,
        "case": case_id,
        "unit": "fos-2sxk",
        "evidence_class": "Simulated",
        "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
        "first_divergence": "canary leaked" if leaked else detail,
        "leaked_canary": leaked,
        "elapsed_ms": total_ms,
        "replay_cmd": replay,
    }


def evaluate(
    nuc_bin: Path | None, refine_bin: Path | None
) -> tuple[int, dict[str, Any]]:
    if nuc_bin is None and refine_bin is None:
        return (
            2,
            {
                "status": "did-not-run",
                "evidence_class": "Simulated",
                "reason": "neither --bin nor --refine-bin provided",
            },
        )

    missing_bins = [
        str(p) for p in (nuc_bin, refine_bin) if p is not None and not p.is_file()
    ]
    if missing_bins:
        return (
            2,
            {
                "status": "did-not-run",
                "evidence_class": "Simulated",
                "reason": f"missing binary: {', '.join(missing_bins)}",
            },
        )

    run_id = f"nuc13-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_NUC13_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    expected_names: list[str] = []

    if nuc_bin is not None:
        for case_id, unit in NUC_CASES:
            expected_names.append(case_id)
            events.append(
                run_deterministic_case(
                    nuc_bin,
                    "fos-nucleus-region",
                    ("nuc13", case_id),
                    case_id,
                    unit,
                    run_id,
                    len(events) + 1,
                    canary,
                )
            )

    if refine_bin is not None:
        for case_id, unit, argv in REFINE_CASES:
            expected_names.append(case_id)
            events.append(
                run_deterministic_case(
                    refine_bin,
                    "fos-refine",
                    argv,
                    case_id,
                    unit,
                    run_id,
                    len(events) + 1,
                    canary,
                )
            )
        expected_names.append("nuc13-refine-fail-closed-controls")
        events.append(
            run_refine_fail_closed_control(refine_bin, run_id, len(events) + 1, canary)
        )

    seen = Counter(e["case"] for e in events)
    passed = sum(
        1 for e in events if e["first_divergence"] is None and not e["leaked_canary"]
    )
    failed = len(events) - passed
    missing = sorted(set(expected_names) - set(seen))
    unexpected = sorted(set(seen) - set(expected_names))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = (
        failed == 0
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(expected_names)
        and len(expected_names) > 0
    )

    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "lanes": {
            "nucleus_unit": nuc_bin is not None,
            "refine_differential": refine_bin is not None,
        },
        "cases_total": len(expected_names),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    return (0 if ok_all else 1), summary


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _nuc_payloads() -> dict[str, dict[str, Any]]:
    return {
        "fos-7lj5-strict-widening-refused": {
            "status": "passed",
            "unit": "fos-7lj5",
            "case": "fos-7lj5-strict-widening-refused",
            "widening_refused": True,
            "matches_reference": True,
        },
        "fos-7lj5-property-1000-derived-never-exceeds-parent": {
            "status": "passed",
            "unit": "fos-7lj5",
            "case": "fos-7lj5-property-1000-derived-never-exceeds-parent",
            "iterations": 1000,
        },
        "fos-7lj5-delegation-adoption-guest-and-caller-budget": {
            "status": "passed",
            "unit": "fos-7lj5",
            "case": "fos-7lj5-delegation-adoption-guest-and-caller-budget",
            "caller_remaining_cost": 85,
            "caller_remaining_cpu": 750,
            "active_guests": 1,
            "exited_guests": 0,
            "attributed_cost": 15,
            "attributed_cpu": 250,
        },
        "fos-mowf-stale-principal-slot-reuse-fenced": {
            "status": "passed",
            "unit": "fos-mowf",
            "case": "fos-mowf-stale-principal-slot-reuse-fenced",
            "reused_slot": 0,
            "new_gen": 2,
            "stale_rejected": True,
            "forged_rejected": True,
            "ambient_rejected": True,
        },
        "fos-mowf-policy-epoch-and-unattributed-charge-oracle": {
            "status": "passed",
            "unit": "fos-mowf",
            "case": "fos-mowf-policy-epoch-and-unattributed-charge-oracle",
            "policy_epoch_fenced": True,
            "unattributed_charge_caught": True,
        },
    }


def _refine_bin_body(extra_hook: str = "") -> str:
    return (
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        f"{extra_hook}\n"
        "if args == ['nuc13', 'derive-diff', '2000']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-7lj5','case':'nuc13-derive-diff','seeds':2000,'divergences':0}))\n"
        "elif args == ['nuc13', 'stale-forged-diff']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-mowf','case':'nuc13-stale-forged-diff','slot_reuse_fenced':True,'replacement_budget_preserved':True,'forged_wire_rejected':True,'noncanonical_tail_rejected':True,'policy_epoch_fenced':True,'divergences':0}))\n"
        "elif args == ['nuc13', 'lab-campaign', '256']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2sxk','case':'nuc13-lab-campaign','seeds':256,'divergences':0}))\n"
        "elif args == ['nuc13', 'negative-controls']:\n"
        "    print(json.dumps({'status':'passed','unit':'fos-2sxk','case':'nuc13-negative-controls','controls_passed':4,'undetected_faults':0}))\n"
        "else:\n"
        "    sys.stderr.write(json.dumps({'status':'failed','error':'bad args'}) + '\\n')\n"
        "    sys.exit(1)\n"
    )


def run_unit_tests() -> int:
    # 1. check_case_invariants rejects cross-case spoofing, bool-as-int, unknown case.
    assert check_case_invariants("unknown", {"case": "unknown"}) is not None
    assert check_case_invariants(
        "fos-7lj5-strict-widening-refused",
        {"case": "fos-7lj5-property-1000-derived-never-exceeds-parent", "widening_refused": True, "matches_reference": True},
    ) is not None
    assert check_case_invariants(
        "nuc13-derive-diff",
        {"case": "nuc13-derive-diff", "seeds": 2000, "divergences": False},
    ) is not None
    assert check_case_invariants(
        "nuc13-negative-controls",
        {"case": "nuc13-negative-controls", "controls_passed": 0, "undetected_faults": 0},
    ) is not None

    # 2. _decode_unique rejects duplicate keys, non-dict, NaN.
    for bad in ('{"a":1,"a":2}', "[1]", '{"x":NaN}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 3. Neither binary or missing binary exits 2.
        rc, summary = evaluate(None, None)
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)
        rc, summary = evaluate(tmp / "missing", None)
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 4. Clean --bin passes 5/5 and clean --refine-bin passes 5/5 (10/10 combined).
        nuc_json = json.dumps(_nuc_payloads())
        clean_nuc = _write_fake_bin(
            tmp / "clean_nuc.py",
            f"import json, sys\nDATA = json.loads({nuc_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
        )
        clean_ref = _write_fake_bin(tmp / "clean_ref.py", _refine_bin_body())
        rc, summary = evaluate(clean_nuc, None)
        assert rc == 0 and summary["cases_passed"] == 5, (rc, summary)
        rc, summary = evaluate(None, clean_ref)
        assert rc == 0 and summary["cases_passed"] == 5, (rc, summary)
        rc, summary = evaluate(clean_nuc, clean_ref)
        assert rc == 0 and summary["cases_passed"] == 10, (rc, summary)

        # 5. Cross-case spoofing with same unit is rejected.
        spoof_nuc = _write_fake_bin(
            tmp / "spoof_nuc.py",
            f"import json, sys\nDATA = json.loads({nuc_json!r})\n"
            "print(json.dumps(DATA['fos-7lj5-strict-widening-refused'] if sys.argv[2].startswith('fos-7lj5') else DATA[sys.argv[2]]))\n",
        )
        rc, summary = evaluate(spoof_nuc, None)
        assert rc == 1 and summary["cases_failed"] == 2, (rc, summary)

        # 6. Fake-substring stderr fail-closed bypass is rejected.
        fake_err_ref = _write_fake_bin(
            tmp / "fake_err_ref.py",
            _refine_bin_body(
                "if args == ['nuc13', 'derive-diff', '0']:\n"
                "    sys.stderr.write('plain text \"status\":\"failed\"\\n')\n"
                "    sys.exit(1)\n"
            ),
        )
        rc, summary = evaluate(None, fake_err_ref)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "non-JSON stderr" in (summary["events"][-1]["first_divergence"] or ""), summary

        # 7. Duplicate key fails closed.
        dup_ref = _write_fake_bin(
            tmp / "dup_ref.py",
            _refine_bin_body(
                "if args == ['nuc13', 'derive-diff', '2000']:\n"
                "    print('{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"nuc13-derive-diff\",\"seeds\":2000,\"divergences\":5,\"divergences\":0}')\n"
                "    sys.exit(0)\n"
            ),
        )
        rc, summary = evaluate(None, dup_ref)
        assert rc == 1 and summary["cases_failed"] == 1, (rc, summary)
        assert "duplicate JSON key" in (summary["events"][0]["first_divergence"] or ""), summary

        # 8. Canary leak is caught and never echoed.
        leak_ref = _write_fake_bin(
            tmp / "leak_ref.py",
            _refine_bin_body(
                "if args == ['nuc13', 'derive-diff', '0']:\n"
                "    sys.stderr.write(os.environ['FOS_NUC13_CANARY'])\n"
                "    sys.exit(1)\n"
            ),
        )
        rc, summary = evaluate(None, leak_ref)
        assert rc == 1 and summary["events"][-1]["leaked_canary"] is True, summary
        assert "CANARY_NUC13_" not in json.dumps(summary), summary

    print(json.dumps({"unit": "test_nuc13_e2e", "status": "passed", "checks": 8}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.13 G1 Principals & Cx E2E harness")
    parser.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    parser.add_argument("--refine-bin", help="Path to compiled fos-refine binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()

    nuc_bin = Path(args.bin).resolve() if args.bin else None
    refine_bin = Path(args.refine_bin).resolve() if args.refine_bin else None
    rc, summary = evaluate(nuc_bin, refine_bin)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
