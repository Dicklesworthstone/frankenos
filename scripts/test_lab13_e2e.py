#!/usr/bin/env python3
"""LAB.13 G1 readiness (`fos-c1u0f` / `fos-pdsa`) unit + integrated E2E harness.

Exercises `fos-h1ux`, `fos-c7e8`, and `fos-qcvc` across 6 frozen cases via
fresh-process invocations of `scripts/check_lab13.py` backed by REAL stock Linux
`6.12.121` dual-arch captures (`registries/lab13_linux_traces.json`),
`registries/linux_abi_layouts.json`, `registries/linux_abi_observations.json`,
`registries/linux_abi_census.json`, `registries/linux_abi.toml`, and
`registries/graft_divergences.toml`.

Verifies:
  - clean-room sentinel-buffer provenance across real `x86_64` & `aarch64` stock
    Linux captures (`clock_gettime`, `pipe2`) plus `epoll_event` packed 12B vs 16B
  - all 7 normalizer symbol classes (`pid`, `tid`, `fd`, `addr`, `time`,
    `inode_dev`, `rand`) across real two-run stock Linux traces
  - refusal preservation (`ENOENT -> EACCES` caught while normalizing nondeterminism)
  - side-effect divergence caught even when syscall return value is identical,
    naming first divergent syscall and retaining normalized trace
  - registered divergence attribution against `registries/graft_divergences.toml`
    cross-checked against `registries/linux_abi.toml`
  - exact tree, run, attempt (1 & 2), case, and ordered step JSONL event logging
    and strict reconciliation (rejecting omitted, duplicate, foreign, or mixed
    attempt/run events)
  - deterministic two-attempt replay equality, canary non-leakage across stdout,
    stderr, replay commands, and JSONL logs, and honest exit-2 on unknown cases

Prerequisites:
  - Python 3.11+
  - `scripts/check_lab13.py`
  - `registries/graft_divergences.toml`
  - `registries/lab13_linux_traces.json`
  - `registries/linux_abi.toml`, `registries/linux_abi_layouts.json`,
    `registries/linux_abi_observations.json`, `registries/linux_abi_census.json`

Invocation:
  python3 -IB scripts/test_lab13_e2e.py --unit --e2e [--events-out PATH]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_lab13.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lab13 as lab13  # noqa: E402

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified", "fos-h1ux"),
    ("fos-h1ux-unpermitted-source-and-stride-mismatch-rejected", "fos-h1ux"),
    ("fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently", "fos-c7e8"),
    ("fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism", "fos-c7e8"),
    ("fos-qcvc-side-effect-divergence-caught-with-identical-return-value", "fos-qcvc"),
    ("fos-qcvc-registered-divergence-distinguished-from-defect", "fos-qcvc"),
)


def current_tree_hash() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD^{tree}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown-tree"


def reconcile_events(
    events: list[dict[str, Any]],
    *,
    expected_cases: tuple[tuple[str, str], ...],
    expected_run: str,
    expected_tree: str,
    required_attempts: tuple[int, ...] = (1, 2),
) -> dict[str, Any]:
    """Reconcile frozen case list against terminal JSONL attempt events (`fos-pdsa`)."""
    expected_ids = {c for c, _ in expected_cases}
    seen_pairs: Counter[tuple[str, int]] = Counter()
    foreign: list[str] = []
    mixed_binding: list[str] = []
    failed_cases: set[str] = set()
    passed_pairs: set[tuple[str, int]] = set()
    first_divergence: str | None = None

    for ev in events:
        if not isinstance(ev, dict):
            foreign.append("malformed_event")
            first_divergence = first_divergence or "foreign_event:malformed_event"
            continue
        cid = ev.get("case")
        att = ev.get("attempt")
        if ev.get("run") != expected_run or ev.get("tree") != expected_tree:
            mixed_binding.append(f"{cid}:run={ev.get('run')}:tree={ev.get('tree')}")
            first_divergence = first_divergence or f"mixed_binding:{cid}"
            continue
        if not isinstance(cid, str) or cid not in expected_ids or type(att) is not int or att not in required_attempts:
            foreign.append(f"{cid}@attempt={att}")
            first_divergence = first_divergence or f"foreign_event:{cid}@attempt={att}"
            continue
        seen_pairs[(cid, att)] += 1
        if ev.get("passed") is True and ev.get("leaked_canary") is False:
            passed_pairs.add((cid, att))
        else:
            failed_cases.add(cid)
            first_divergence = first_divergence or f"failed:{cid}@attempt={att}:{ev.get('reason')}"

    duplicates = sorted(f"{c}@attempt={a}" for (c, a), cnt in seen_pairs.items() if cnt != 1)
    missing = sorted(
        f"{c}@attempt={a}"
        for c in sorted(expected_ids)
        for a in required_attempts
        if seen_pairs[(c, a)] == 0
    )
    if duplicates and first_divergence is None:
        first_divergence = f"duplicate:{duplicates[0]}"
    if missing and first_divergence is None:
        first_divergence = f"missing:{missing[0]}"

    passed_cases = sorted(
        c for c in expected_ids if all((c, a) in passed_pairs for a in required_attempts) and c not in failed_cases
    )
    unrun_cases = sorted(
        c for c in expected_ids if any(seen_pairs[(c, a)] == 0 for a in required_attempts)
    )
    ok = (
        len(passed_cases) == len(expected_ids)
        and not failed_cases
        and not duplicates
        and not foreign
        and not mixed_binding
        and not missing
    )
    return {
        "ok": ok,
        "expected": len(expected_ids),
        "passed": len(passed_cases),
        "failed": len(failed_cases),
        "unrun": len(unrun_cases),
        "duplicates": duplicates,
        "foreign": foreign,
        "mixed_binding": mixed_binding,
        "missing": missing,
        "first_divergence": first_divergence,
    }


class Lab13UnitTests(unittest.TestCase):
    def test_sentinel_buffer_verification_and_clean_room_gate(self) -> None:
        r_ok = lab13.run_frozen_case("fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified")
        r_bad = lab13.run_frozen_case("fos-h1ux-unpermitted-source-and-stride-mismatch-rejected")
        self.assertTrue(r_ok["matched"], r_ok.get("errors"))
        self.assertEqual(len(r_ok["x86_64"]), 2)
        self.assertEqual(len(r_ok["aarch64"]), 2)
        self.assertEqual(r_ok["epoll_event_strides"], {"x86_64": 12, "aarch64": 16})
        self.assertTrue(r_bad["matched"])

    def test_all_7_symbol_classes_and_refusal_preservation(self) -> None:
        r_ok = lab13.run_frozen_case("fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently")
        r_ref = lab13.run_frozen_case("fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism")
        self.assertTrue(r_ok["matched"])
        self.assertEqual(len(r_ok["symbol_classes_bound"]), 7)
        self.assertTrue(all(r_ok["symbol_classes_bound"].values()))
        self.assertTrue(r_ref["matched"])

    def test_side_effect_divergence_and_registered_divergence(self) -> None:
        r_se = lab13.run_frozen_case("fos-qcvc-side-effect-divergence-caught-with-identical-return-value")
        r_reg = lab13.run_frozen_case("fos-qcvc-registered-divergence-distinguished-from-defect")
        self.assertTrue(r_se["matched"])
        self.assertTrue(r_reg["matched"])

        # Bool-as-int spoofing (0 == False) in syscall result and string clean_room_attested="false" must fail closed.
        reg = lab13.load_divergence_registry()
        ref, cand = lab13.sample_pair_all_7_classes("x86_64")
        cand[4]["result"] = False  # reference clock_gettime result is integer 0
        rep_bool = lab13.compare_traces(ref, cand, reg)
        self.assertEqual((rep_bool["verdict"], rep_bool["reason_code"]), ("failed", "RESULT_DIVERGENCE"))

        ok_att, err_att, _ = lab13.verify_sentinel_observation({
            "arch": "x86_64",
            "syscall": "pipe2",
            "source": "probe:lab13-stock-linux-x86_64",
            "clean_room_attested": "false",
            "stride_bytes": 16,
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "00" * 16,
        })
        self.assertFalse(ok_att)
        self.assertEqual(err_att, "missing_clean_room_attestation")

        # Normalizer must not alias bool True with integer 1 in symbol tables!
        n_alias = lab13.normalize_trace([
            {"thread": 1, "sequence": 1, "call": "openat", "arguments": {"fd_a": {"sym": "fd", "val": 1}, "fd_b": {"sym": "fd", "val": True}}, "result": 0},
        ])
        self.assertNotEqual(n_alias[0]["arguments"]["fd_a"], n_alias[0]["arguments"]["fd_b"])

    def test_divergence_registry_rejects_unpermitted_source_and_abi_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fos-lab13-div-") as td:
            bad_src = Path(td) / "bad_src.toml"
            bad_src.write_text(
                'schema_version = 1\n'
                '[[divergence]]\n'
                'id = "DIV-999"\n'
                'syscall = "openat"\n'
                'field = "errno"\n'
                'linux_observed = "ENOENT"\n'
                'graft_expected = "EACCES"\n'
                'source = "linux/fs/open.c"\n'
                'decision = "DEC-16"\n'
                'owner = "GFT.01"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lab13.load_divergence_registry(bad_src)

            bad_abi = Path(td) / "bad_abi.toml"
            bad_abi.write_text(
                'schema_version = 1\n'
                '[[divergence]]\n'
                'id = "DIV-998"\n'
                'syscall = "kexec_load"\n'
                'field = "errno"\n'
                'linux_observed = "EPERM"\n'
                'graft_expected = "EINVAL"\n'
                'source = "plan Appendix B.3; man 2 kexec_load"\n'
                'decision = "DEC-16"\n'
                'owner = "GFT.01"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lab13.load_divergence_registry(bad_abi)

            dup_key = Path(td) / "dup_key.toml"
            dup_key.write_text(
                'schema_version = 1\n'
                '[[divergence]]\n'
                'id = "DIV-997"\n'
                'syscall = "kexec_load"\n'
                'field = "errno"\n'
                'linux_observed = "EPERM"\n'
                'graft_expected = "ENOSYS"\n'
                'source = "plan Appendix B.3; man 2 kexec_load"\n'
                'decision = "DEC-16"\n'
                'owner = "GFT.01"\n'
                '[[divergence]]\n'
                'id = "DIV-996"\n'
                'syscall = "kexec_load"\n'
                'field = "errno"\n'
                'linux_observed = "EPERM"\n'
                'graft_expected = "ENOSYS"\n'
                'source = "plan Appendix B.3; man 2 kexec_load"\n'
                'decision = "DEC-16"\n'
                'owner = "GFT.01"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lab13.load_divergence_registry(dup_key)

    def test_strace_ptrace_parser_captures_nr_name_and_errno(self) -> None:
        sample = (
            "[pid 4242] [257] openat(AT_FDCWD, \"probe.dat\", O_RDWR|O_CREAT, 0600) = 3\n"
            "[  1] write(3, \"hello\", 5) = 5\n"
            "4243  [  56] openat(AT_FDCWD, \"nonexistent_probe_target\", O_RDONLY) = -1 ENOENT (No such file)\n"
            "+++ exited with 0 +++\n"
        )
        evs = lab13.parse_strace_events(sample)
        self.assertEqual(len(evs), 3)
        self.assertEqual((evs[0]["pid"], evs[0]["nr"], evs[0]["name"], evs[0]["errno"]), (4242, 257, "openat", None))
        self.assertEqual((evs[1]["pid"], evs[1]["nr"], evs[1]["name"], evs[1]["errno"]), (None, 1, "write", None))
        self.assertEqual((evs[2]["pid"], evs[2]["nr"], evs[2]["name"], evs[2]["errno"]), (4243, 56, "openat", "ENOENT"))

    def test_standalone_compare_cli_passes_real_runs_and_catches_seeded_mutation(self) -> None:
        ref, cand = lab13.sample_pair_all_7_classes("x86_64")
        with tempfile.TemporaryDirectory(prefix="fos-lab13-cmp-") as td:
            p_ref = Path(td) / "ref.json"
            p_cand = Path(td) / "cand.json"
            p_ref.write_text(json.dumps(ref), encoding="utf-8")
            p_cand.write_text(json.dumps(cand), encoding="utf-8")
            proc_ok = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "--compare", str(p_ref), str(p_cand)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(json.loads(proc_ok.stdout)["verdict"], "passed")

            cand_bad = json.loads(json.dumps(cand))
            cand_bad[2]["side_effects"] = [{"kind": "file_bytes", "path": "probe.dat", "bytes": "corrupt"}]
            p_bad = Path(td) / "cand_bad.json"
            p_bad.write_text(json.dumps(cand_bad), encoding="utf-8")
            proc_bad = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), "--compare", str(p_ref), str(p_bad)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_bad.returncode, 1)
            rep_bad = json.loads(proc_bad.stdout)
            self.assertEqual(rep_bad["reason_code"], "SIDE_EFFECT_DIVERGENCE")
            self.assertEqual(rep_bad["first_divergent_syscall"]["syscall"], "write")

    def test_reconciler_rejects_omitted_duplicate_foreign_and_mixed_attempt_events(self) -> None:
        sample_cases = (("c1", "fos-h1ux"), ("c2", "fos-c7e8"))
        valid = [
            {"run": "r1", "tree": "t1", "attempt": a, "case": c, "passed": True, "leaked_canary": False}
            for c, _ in sample_cases
            for a in (1, 2)
        ]
        self.assertTrue(reconcile_events(valid, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"])
        self.assertFalse(
            reconcile_events(valid[:-1], expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        self.assertFalse(
            reconcile_events(valid + [valid[0]], expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        foreign = valid + [
            {"run": "r1", "tree": "t1", "attempt": 1, "case": "c99", "passed": True, "leaked_canary": False}
        ]
        self.assertFalse(
            reconcile_events(foreign, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        mixed = list(valid)
        mixed[0] = dict(mixed[0], run="r-other")
        self.assertFalse(
            reconcile_events(mixed, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")["ok"]
        )
        bool_att = list(valid)
        bool_att[0] = dict(bool_att[0], attempt=True)
        res_bool = reconcile_events(bool_att, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")
        self.assertFalse(res_bool["ok"])
        self.assertTrue(res_bool["foreign"])
        # Unhashable case id (list/dict) must fail closed in foreign, never raise TypeError!
        unhash_case = list(valid)
        unhash_case[0] = dict(unhash_case[0], case=["c1"])
        res_uh = reconcile_events(unhash_case, expected_cases=sample_cases, expected_run="r1", expected_tree="t1")
        self.assertFalse(res_uh["ok"])
        self.assertTrue(res_uh["foreign"])
        # JSON-escaped canary leak detection & timeout handling in run_case_subprocess.
        canary = "CANARY_LAB13_UNIT01"
        self.assertTrue(_text_contains_canary(r'{"note":"\u0043ANARY_LAB13_UNIT01"}', canary))
        self.assertFalse(_text_contains_canary('{"note":"clean"}', canary))
        self.assertTrue(_obj_contains_canary({"nested": [canary]}, canary))
        from unittest import mock
        with mock.patch.object(
            subprocess, "run",
            side_effect=subprocess.TimeoutExpired(["x"], 30, output=b"", stderr=canary.encode()),
        ):
            rc_t, _, _, _, lk_t = run_case_subprocess("c1", canary)
        self.assertEqual((rc_t, lk_t), (124, True))
        with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
            rc_o, _, _, _, lk_o = run_case_subprocess("c1", canary)
        self.assertEqual((rc_o, lk_o), (None, False))

    def test_literal_symbol_string_cannot_spoof_normalized_symbol_and_malformed_types_rejected(self) -> None:
        reg = lab13.load_divergence_registry()
        ref, cand = lab13.sample_pair_all_7_classes("x86_64")
        # Candidate emits literal string "<rand#1>" instead of real random-tagged bytes -> MUST diverge!
        spoof_str = json.loads(json.dumps(cand))
        spoof_str[5]["buffers_out"]["bytes"] = "<rand#1>"
        rep_str = lab13.compare_traces(ref, spoof_str, reg)
        self.assertEqual((rep_str["verdict"], rep_str["reason_code"]), ("failed", "SIDE_EFFECT_DIVERGENCE"))

        # Candidate emits literal dict {"$sym": "<rand#1>"} -> MUST be escaped and diverge!
        spoof_dict = json.loads(json.dumps(cand))
        spoof_dict[5]["buffers_out"]["bytes"] = {"$sym": "<rand#1>"}
        rep_dict = lab13.compare_traces(ref, spoof_dict, reg)
        self.assertEqual((rep_dict["verdict"], rep_dict["reason_code"]), ("failed", "SIDE_EFFECT_DIVERGENCE"))

        # Malformed types: string signals ("SIGSEGV") and bool sequence (True) must fail MALFORMED_TRACE.
        for bad_mut in (
            lambda t: t[0].__setitem__("signals", "SIGSEGV"),
            lambda t: t[0].__setitem__("sequence", True),
            lambda t: t[0].__setitem__("call", ""),
        ):
            bad_cand = json.loads(json.dumps(cand))
            bad_mut(bad_cand)
            rep_bad = lab13.compare_traces(ref, bad_cand, reg)
            self.assertEqual((rep_bad["verdict"], rep_bad["reason_code"]), ("failed", "MALFORMED_TRACE"))

    def test_divergence_registry_rejects_missing_fields_unknown_field_and_duplicate_id(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fos-lab13-schema-") as td:
            cases = (
                # Missing linux_observed (would previously match None == succeeding syscall!)
                'schema_version = 1\n[[divergence]]\nid = "DIV-1"\nsyscall = "kexec_load"\n'
                'field = "errno"\ngraft_expected = "ENOSYS"\nsource = "man 2 kexec_load"\ndecision = "DEC-16"\n',
                # Unknown field typo ("erno") and empty dotted subfield ("buffers_out.")
                'schema_version = 1\n[[divergence]]\nid = "DIV-2"\nsyscall = "kexec_load"\n'
                'field = "erno"\nlinux_observed = "EPERM"\ngraft_expected = "ENOSYS"\n'
                'source = "man 2 kexec_load"\ndecision = "DEC-16"\n',
                'schema_version = 1\n[[divergence]]\nid = "DIV-2B"\nsyscall = "uname"\n'
                'field = "buffers_out."\nlinux_observed = "Linux"\ngraft_expected = "Linux"\n'
                'source = "man 2 uname"\ndecision = "DEC-16"\n',
                # Duplicate id across distinct (syscall, field) pairs
                'schema_version = 1\n'
                '[[divergence]]\nid = "DIV-DUP"\nsyscall = "kexec_load"\nfield = "errno"\n'
                'linux_observed = "EPERM"\ngraft_expected = "ENOSYS"\nsource = "man 2 kexec_load"\ndecision = "DEC-16"\n'
                '[[divergence]]\nid = "DIV-DUP"\nsyscall = "openat"\nfield = "errno"\n'
                'linux_observed = "ENOENT"\ngraft_expected = "EACCES"\nsource = "man 2 openat"\ndecision = "DEC-16"\n',
                # Missing decision
                'schema_version = 1\n[[divergence]]\nid = "DIV-3"\nsyscall = "kexec_load"\n'
                'field = "errno"\nlinux_observed = "EPERM"\ngraft_expected = "ENOSYS"\nsource = "man 2 kexec_load"\n',
            )
            for idx, body in enumerate(cases):
                p = Path(td) / f"bad_{idx}.toml"
                p.write_text(body, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"case {idx} should fail"):
                    lab13.load_divergence_registry(p)

        # Dotted subfield registration (e.g. buffers_out.release) matches registered key only;
        # an unregistered sibling key in buffers_out still fails SIDE_EFFECT_DIVERGENCE!
        dotted_reg = {
            ("uname", "buffers_out.release"): {
                "id": "DIV-DOTTED",
                "syscall": "uname",
                "field": "buffers_out.release",
                "linux_observed": "6.12.121",
                "graft_expected": "6.12.121-frankenos",
                "decision": "DEC-16",
            }
        }
        ref_u = [{"thread": 1, "sequence": 1, "call": "uname", "result": 0, "buffers_out": {"sysname": "Linux", "release": "6.12.121"}}]
        cand_ok = [{"thread": 2, "sequence": 1, "call": "uname", "result": 0, "buffers_out": {"sysname": "Linux", "release": "6.12.121-frankenos"}}]
        rep_ok = lab13.compare_traces(ref_u, cand_ok, dotted_reg)
        self.assertEqual(rep_ok["verdict"], "registered_divergence")
        self.assertEqual(rep_ok["registered_divergences"][0]["field"], "buffers_out.release")
        cand_bad_sib = [{"thread": 2, "sequence": 1, "call": "uname", "result": 0, "buffers_out": {"sysname": "Other", "release": "6.12.121-frankenos"}}]
        rep_bad_sib = lab13.compare_traces(ref_u, cand_bad_sib, dotted_reg)
        self.assertEqual((rep_bad_sib["verdict"], rep_bad_sib["reason_code"]), ("failed", "SIDE_EFFECT_DIVERGENCE"))


def _obj_contains_canary(obj: Any, canary: str) -> bool:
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
            if _obj_contains_canary(json.loads(text), canary):
                return True
        except (ValueError, RecursionError):
            for line in text.splitlines():
                stripped = line.strip()
                starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
                if not starts:
                    continue
                try:
                    if _obj_contains_canary(json.loads(stripped[min(starts):]), canary):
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


def run_case_subprocess(case_id: str, canary: str) -> tuple[int | None, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_LAB13_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", str(CHECKER), "--case", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        out = _decode_stream(exc.stdout)
        err = _decode_stream(exc.stderr)
        leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
        return 124, "", "canary_leaked" if leaked else "case_timed_out", elapsed_ms, leaked
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return None, "", f"unavailable:{type(exc).__name__}", elapsed_ms, False
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
    return proc.returncode, out, err, elapsed_ms, leaked


def run_e2e(events_out: Path | None = None) -> int:
    required_files = (
        CHECKER,
        lab13.DIVERGENCE_REGISTRY,
        lab13.LINUX_TRACES,
        lab13.ABI_REGISTRY,
        lab13.ABI_LAYOUTS,
        lab13.ABI_OBSERVATIONS,
        lab13.ABI_CENSUS,
    )
    if not all(p.is_file() for p in required_files):
        print(json.dumps({"verdict": "did_not_run", "reason": "missing checker, trace capture, or ABI registries"}))
        return 2

    if events_out is not None and events_out.is_symlink():
        print(json.dumps({"verdict": "failed", "reason": "refusing symlink events_out path"}, sort_keys=True))
        return 1

    tree = current_tree_hash()
    run_id = f"lab13-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_LAB13_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    first_divergence: str | None = None
    step_num = 0
    all_deterministic = True

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = run_case_subprocess(case_id, canary)
        rc2, out2, err2, ms2, lk2 = run_case_subprocess(case_id, canary)
        deterministic = out1 == out2 and rc1 == rc2
        if not deterministic:
            all_deterministic = False
            first_divergence = first_divergence or f"nondeterministic:{case_id}"

        for attempt, (rc, out, err, ms, lk) in (
            (1, (rc1, out1, err1, ms1, lk1)),
            (2, (rc2, out2, err2, ms2, lk2)),
        ):
            step_num += 1
            matched = False
            expected_v = "matched=true"
            observed_v = f"rc={rc}"
            reason = "ok"
            try:
                payload = lab13._strict_json_loads(out)
                if not isinstance(payload, dict):
                    raise ValueError(f"expected JSON object, got {type(payload).__name__}")
                if _obj_contains_canary(payload, canary):
                    lk = True
                expected_v = str(payload.get("expected_verdict", "matched=true"))
                rep = payload.get("report", {})
                if isinstance(rep, dict) and "verdict" in rep:
                    observed_v = f"{rep.get('verdict')}/{rep.get('reason_code')}"
                else:
                    observed_v = "verified" if payload.get("matched") else f"unmatched:{payload.get('errors')}"
                matched = rc == 0 and deterministic and not lk and payload.get("matched") is True
                if lk:
                    reason = "canary_leaked"
                    observed_v = "redacted_canary_leak"
                elif not matched:
                    reason = f"rc={rc} det={deterministic} leaked={lk} err={err[:120]!r}"
            except ValueError as exc:
                reason = "canary_leaked" if lk else f"invalid_json:{exc}"
            if not matched and first_divergence is None:
                first_divergence = f"{case_id}@attempt={attempt}:{reason}"
            events.append({
                "tree": tree,
                "run": run_id,
                "attempt": attempt,
                "step": step_num,
                "case": case_id,
                "unit": unit,
                "embedding": "FixtureReadiness",
                "expected": expected_v,
                "observed": observed_v,
                "passed": matched,
                "deterministic_two_attempts": deterministic,
                "leaked_canary": lk,
                "elapsed_ms": ms,
                "reason": reason,
                "first_divergence": None if matched else f"{case_id}:{reason}",
                "replay_cmd": f"python3 -IB scripts/check_lab13.py --case {case_id}",
            })

    rc_bad, out_bad, err_bad, _, lk_bad = run_case_subprocess("unknown-foreign-lab13-case", canary)
    unknown_exit2 = (
        rc_bad == 2
        and not lk_bad
        and not _text_contains_canary(out_bad, canary)
        and not _text_contains_canary(err_bad, canary)
    )
    if not unknown_exit2 and first_divergence is None:
        first_divergence = f"unknown_case_rc={rc_bad}"

    jsonl_text = "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n"
    log_leaked_canary = _text_contains_canary(jsonl_text, canary)
    if log_leaked_canary and first_divergence is None:
        first_divergence = "canary_leaked_in_events_jsonl"

    if events_out is not None:
        events_out.parent.mkdir(parents=True, exist_ok=True)
        events_out.write_text(jsonl_text, encoding="utf-8")
        retained_events_path: str | None = str(events_out)
    else:
        with tempfile.NamedTemporaryFile(
            prefix="fos-lab13-events-",
            suffix=".jsonl",
            dir=os.environ.get("BIG_SCRATCH") or None,
            delete=True,
        ) as tf:
            tf.write(jsonl_text.encode("utf-8"))
            tf.flush()
            parsed_back = [
                lab13._strict_json_loads(line)
                for line in Path(tf.name).read_text(encoding="utf-8").splitlines()
            ]
            if len(parsed_back) != len(events) and first_divergence is None:
                first_divergence = f"events_roundtrip_count_mismatch:{len(parsed_back)}!={len(events)}"
        retained_events_path = None

    rec = reconcile_events(
        events,
        expected_cases=FROZEN_CASES,
        expected_run=run_id,
        expected_tree=tree,
    )
    fixture_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            [(e["case"], e["attempt"], e["passed"], e["deterministic_two_attempts"], e["observed"]) for e in events],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    traces_sha256 = "sha256:" + hashlib.sha256(lab13.LINUX_TRACES.read_bytes()).hexdigest()

    all_ok = (
        rec["ok"]
        and all_deterministic
        and unknown_exit2
        and not log_leaked_canary
        and first_divergence is None
    )
    summary = {
        "tree": tree,
        "run": run_id,
        "target": "LAB.13 G1 readiness",
        "embedding": "FixtureReadiness",
        "qualifies_graft_product": False,
        "oracle_version": lab13.ORACLE_VERSION,
        "symbol_classes": list(lab13.NORMALIZER_SYMBOL_CLASSES),
        "traces_fixture": str(lab13.LINUX_TRACES.relative_to(ROOT)),
        "traces_sha256": traces_sha256,
        "fixture_digest": fixture_digest,
        "expected": rec["expected"],
        "passed": rec["passed"],
        "failed": rec["failed"],
        "unrun": rec["unrun"],
        "events_logged": len(events),
        "events_out": retained_events_path,
        "duplicates": rec["duplicates"],
        "foreign": rec["foreign"],
        "unknown_case_exit2": unknown_exit2,
        "leaked_canary": log_leaked_canary,
        "first_divergence": first_divergence or rec["first_divergence"],
        "verdict": "passed" if all_ok else "failed",
        "replay_cmd": "python3 -IB scripts/test_lab13_e2e.py --unit --e2e",
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.13 G1 readiness unit + E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run unit tests")
    parser.add_argument("--e2e", action="store_true", help="Run integrated fresh-process E2E")
    parser.add_argument("--events-out", type=Path, default=None, help="Optional path to retain redacted JSONL events")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = parser.parse_args()
    run_u = args.unit or not args.e2e
    run_e = args.e2e or not args.unit

    if run_u:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab13UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if run_e:
        return run_e2e(events_out=args.events_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
