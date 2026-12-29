#!/usr/bin/env python3
"""LAB.05 G1 integrated end-to-end verification harness (`fos-abb` / `fos-atumb`).

Joins all four LAB.05 G1 work units via the real `fos-lab` CLI across fresh processes:
  - `fos-gbe`: Bounded-preemption race discovery (`discover-race` -> witness `[0, 1, 0]`)
  - `fos-z8o`: 10,000-step padded three-event race minimized via `shrink-crashpack` to 3 steps (< 100)
               preserving the exact failing transition and replaying cleanly
  - `fos-4yc`: Crashpack v1 provenance verification rejecting replaced input files (digest mismatch
               BEFORE execution with `executed_steps == 0`), plus Native non-replayable refusal
  - `fos-ngq`: Dual-ISA (`x86_64` and `aarch64`) executable replay reduction reproducing twice +
               from checkpoint, rejecting unrelated same-exit-code failures, and reporting explicit
               replay gaps for unmodeled physical SMP races.

Prerequisites:
  - Python 3.11+
  - Compiled `fos-lab` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build -p fos-lab --locked --offline --bin fos-lab`)

Invocation:
  python3 -IB scripts/test_lab05_e2e.py --bin <path-to-fos-lab>
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, main
from oracle_readiness import Invalid, Unavailable, decode


CRASHPACK_FILES = ("manifest.txt", "config.txt", "schedule.txt", "fault_plan.txt", "trace.txt")
_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_.-]+")


def _contains_canary(obj: Any, canaries: tuple[str, ...] = ()) -> bool:
    """Recursively detect leaked canaries across decoded JSON strings, lists, and dict keys/values."""
    if isinstance(obj, str):
        if any(c and c in obj for c in canaries):
            return True
        return bool(_CANARY_RE.search(obj))
    if isinstance(obj, list):
        return any(_contains_canary(item, canaries) for item in obj)
    if isinstance(obj, dict):
        return any(_contains_canary(k, canaries) or _contains_canary(v, canaries) for k, v in obj.items())
    return False


def copy_crashpack_files(src: Path, dest: Path) -> bool:
    """Copy a complete crashpack directory only if every regular provenance file exists."""
    if (
        src.is_symlink()
        or not src.is_dir()
        or not all((src / name).is_file() and not (src / name).is_symlink() for name in CRASHPACK_FILES)
    ):
        return False
    if dest.is_symlink():
        return False
    dest.mkdir(parents=True, exist_ok=True)
    for name in CRASHPACK_FILES:
        target = dest / name
        if target.is_symlink():
            return False
        target.write_bytes((src / name).read_bytes())
    return True


def validate_non_replayable_refusal(rc: int, stdout: bytes, *, canaries: tuple[str, ...] = ()) -> str | None:
    if type(rc) is not int or rc != 1:
        return f"non-replayable fixture expected exit 1, got {rc!r}"
    if not isinstance(stdout, (bytes, bytearray)):
        return "non-replayable replay stdout must be bytes"
    raw_bytes = bytes(stdout)
    if any(c.encode("utf-8") in raw_bytes for c in canaries if c):
        return "canary leaked in non-replayable replay raw stdout"
    try:
        payload = decode(raw_bytes)
    except (Invalid, Unavailable) as exc:
        return f"non-replayable replay emitted invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return "non-replayable replay did not emit a JSON object"
    if _contains_canary(payload, canaries):
        return "canary leaked in non-replayable refusal payload"
    if (
        payload.get("status") != "faulted"
        or payload.get("evidence_class") != "Simulated"
        or type(payload.get("executed_steps")) is not int
        or payload.get("executed_steps") != 0
        or payload.get("code") != "NON_REPLAYABLE_FIXTURE_NOT_REPLAYABLE"
    ):
        return f"unexpected non-replayable refusal payload: {payload!r}"
    return None


def validate_clean_repeat_emit(
    rc: int, stdout: bytes, cp_dir: Path, *, canaries: tuple[str, ...] = ()
) -> str | None:
    if type(rc) is not int or rc != 0:
        return f"clean repeat emit failed (rc={rc!r})"
    if (
        cp_dir.is_symlink()
        or not cp_dir.is_dir()
        or not all((cp_dir / name).is_file() and not (cp_dir / name).is_symlink() for name in CRASHPACK_FILES)
    ):
        return "clean repeat crashpack missing required provenance files"
    if not isinstance(stdout, (bytes, bytearray)):
        return "clean repeat emit stdout must be bytes"
    raw_bytes = bytes(stdout)
    if any(c.encode("utf-8") in raw_bytes for c in canaries if c):
        return "canary leaked in clean repeat emit raw stdout"
    try:
        payload = decode(raw_bytes)
    except (Invalid, Unavailable) as exc:
        return f"clean repeat emit produced invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return "clean repeat emit did not produce a JSON object"
    if _contains_canary(payload, canaries):
        return "canary leaked in clean repeat emit payload"
    if (
        payload.get("status") != "passed"
        or payload.get("evidence_class") != "Simulated"
        or payload.get("replayable") is not True
        or type(payload.get("schedule_len")) is not int
        or payload.get("schedule_len") != 23
    ):
        return f"unexpected clean repeat emit payload: {payload!r}"
    return None


CASES = (
    "fos-gbe-z8o-discover-three-step-race-witness",
    "fos-4yc-emit-10k-padded-crashpack",
    "fos-4yc-replay-verified-10k-crashpack",
    "fos-z8o-shrink-10k-crashpack-to-3-steps",
    "fos-z8o-replay-minimized-3-step-crashpack",
    "fos-4yc-tampered-schedule-rejected-before-exec",
    "fos-4yc-tampered-fault-plan-rejected-before-exec",
    "fos-4yc-native-fixture-non-replayable-and-not-native",
    "fos-4yc-forged-native-manifest-rejected-before-exec",
    "fos-ngq-reduce-x86_64-boot-order-reject-decoy",
    "fos-ngq-reduce-aarch64-boot-order-reject-decoy",
    "fos-ngq-unmodeled-smp-reports-replay-gap",
    "fos-abb-missing-crashpack-exit-2-and-clean-repeat",
)


def run_suite(run: Cases) -> None:
    scratch = run.scratch
    cp_10k = scratch / "cp_10k"
    cp_min = scratch / "cp_min"
    cp_tamper_sched = scratch / "cp_tamper_sched"
    cp_tamper_fault = scratch / "cp_tamper_fault"
    cp_native = scratch / "cp_native"
    cp_repeat = scratch / "cp_repeat"

    # 1. `fos-gbe` + `fos-z8o`: discover 3-step race witness [0, 1, 0] under preemption bound 1.
    run.case(
        "fos-gbe-z8o-discover-three-step-race-witness",
        ["discover-race"],
        b"discover-race-bound-1",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "witness": [0, 1, 0],
            "preemption_bound": 1,
        },
    )

    # 2. `fos-4yc`: emit 10,000-step padded Simulated crashpack.
    run.case(
        "fos-4yc-emit-10k-padded-crashpack",
        ["crashpack-emit", str(cp_10k), "--padding", "10000"],
        b"emit-10k-crashpack",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "schedule_len": 10003,
            "replayable": True,
            "oracle_fired": "double_fetch_length_oracle_v1",
            "first_bad_transition": "DoubleFetchLengthOverflow",
        },
        lambda _p: None if (cp_10k / "manifest.txt").is_file() else "manifest.txt missing",
    )

    # 3. `fos-4yc`: replay verified 10,003-step crashpack in a fresh process.
    run.case(
        "fos-4yc-replay-verified-10k-crashpack",
        ["replay-crashpack", str(cp_10k)],
        (cp_10k / "manifest.txt").read_bytes() if (cp_10k / "manifest.txt").is_file() else b"missing",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "schedule_len": 10003,
            "oracle": "double_fetch_length_oracle_v1",
            "transition": "DoubleFetchLengthOverflow",
        },
        attempt=2,
    )

    # 4. `fos-z8o`: shrink 10,003-step padded crashpack to exact 3 steps (< 100).
    def check_shrunk(payload: dict[str, Any]) -> str | None:
        if _contains_canary(payload):
            return "canary leaked in shrink-crashpack payload"
        if not (cp_min / "manifest.txt").is_file() or (cp_min / "manifest.txt").is_symlink():
            return "minimized crashpack manifest missing"
        mlen = payload.get("minimized_len")
        if type(mlen) is not int or mlen != 3 or mlen >= 100:
            return f"expected minimized_len == 3 (< 100), got {mlen!r}"
        return None

    run.case(
        "fos-z8o-shrink-10k-crashpack-to-3-steps",
        ["shrink-crashpack", str(cp_10k), str(cp_min)],
        b"shrink-10k-to-3",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "original_len": 10003,
            "minimized_len": 3,
            "oracle": "double_fetch_length_oracle_v1",
            "transition": "DoubleFetchLengthOverflow",
        },
        check_shrunk,
    )

    # 5. `fos-z8o`: replay the minimized 3-step crashpack from a clean process.
    run.case(
        "fos-z8o-replay-minimized-3-step-crashpack",
        ["replay-crashpack", str(cp_min)],
        (cp_min / "manifest.txt").read_bytes() if (cp_min / "manifest.txt").is_file() else b"missing",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "schedule_len": 3,
            "executed_steps": 3,
            "oracle": "double_fetch_length_oracle_v1",
            "transition": "DoubleFetchLengthOverflow",
            "first_bad_step": 2,
        },
        attempt=2,
    )

    # 6. `fos-4yc`: replace schedule.txt WITHOUT changing manifest.txt -> rejected BEFORE execution!
    if copy_crashpack_files(cp_min, cp_tamper_sched):
        (cp_tamper_sched / "schedule.txt").write_text("0:noop:999\n", encoding="utf-8")

    run.case(
        "fos-4yc-tampered-schedule-rejected-before-exec",
        ["replay-crashpack", str(cp_tamper_sched)],
        b"tampered-schedule-no-manifest-change",
        1,
        {
            "status": "faulted",
            "evidence_class": "Simulated",
            "executed_steps": 0,
            "code": "PROVENANCE_DIGEST_MISMATCH",
        },
    )

    # 7. `fos-4yc`: replace fault_plan.txt WITHOUT changing manifest.txt -> rejected BEFORE execution!
    if copy_crashpack_files(cp_min, cp_tamper_fault):
        (cp_tamper_fault / "fault_plan.txt").write_text("fault=tampered\n", encoding="utf-8")

    run.case(
        "fos-4yc-tampered-fault-plan-rejected-before-exec",
        ["replay-crashpack", str(cp_tamper_fault)],
        b"tampered-fault-plan-no-manifest-change",
        1,
        {
            "status": "faulted",
            "evidence_class": "Simulated",
            "executed_steps": 0,
            "code": "PROVENANCE_DIGEST_MISMATCH",
        },
    )

    # 8. `fos-4yc` + `fos-bh532`: `--native` emits typed SimulatedNegativeFixture (NEVER Native!)
    #    and refuses schedule replay before execution; forged `embedding=Native` is also refused!
    def check_native_fixture(payload: dict[str, Any]) -> str | None:
        if _contains_canary(payload):
            return "canary leaked in native fixture emit payload"
        if not all((cp_native / name).is_file() and not (cp_native / name).is_symlink() for name in CRASHPACK_FILES):
            return "native fixture crashpack missing required files"
        inner_canary = f"CANARY_LAB05_{uuid.uuid4().hex}"
        inner_env = {**os.environ, "FOS_LAB05_CANARY_TOKEN": inner_canary}
        try:
            proc = subprocess.run(
                [str(run.binary), "replay-crashpack", str(cp_native)],
                stdin=subprocess.DEVNULL,
                check=False,
                capture_output=True,
                timeout=30,
                env=inner_env,
            )
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            if inner_canary.encode("utf-8") in out_b or inner_canary.encode("utf-8") in err_b:
                return "canary leaked in timed-out native fixture replay"
            return "native fixture replay timed out"
        except OSError as exc:
            return f"native fixture replay failed to launch: {type(exc).__name__}"
        if inner_canary.encode("utf-8") in proc.stdout or inner_canary.encode("utf-8") in proc.stderr:
            return "canary leaked in native fixture replay output"
        return validate_non_replayable_refusal(proc.returncode, proc.stdout, canaries=(inner_canary,))

    run.case(
        "fos-4yc-native-fixture-non-replayable-and-not-native",
        ["crashpack-emit", str(cp_native), "--padding", "4", "--native"],
        b"native-fixture-never-claims-native",
        0,
        {
            "status": "passed",
            "evidence_class": "SimulatedNegativeFixture",
            "provenance_source": "generated_non_replayable_fixture",
            "qualifies_native_provenance": False,
            "replayable": False,
        },
        check_native_fixture,
    )

    cp_forged = scratch / "cp_forged_native"
    if copy_crashpack_files(cp_native, cp_forged):
        orig_txt = (cp_forged / "manifest.txt").read_text(encoding="utf-8")
        forged_txt = orig_txt.replace(
            "embedding=SimulatedNegativeFixture", "embedding=Native", 1
        )
        if forged_txt != orig_txt:
            (cp_forged / "manifest.txt").write_text(forged_txt, encoding="utf-8")

    run.case(
        "fos-4yc-forged-native-manifest-rejected-before-exec",
        ["replay-crashpack", str(cp_forged)],
        b"forged-native-manifest-refused",
        1,
        {
            "status": "faulted",
            "evidence_class": "Simulated",
            "executed_steps": 0,
            "code": "UNVERIFIED_NATIVE_PROVENANCE",
        },
    )

    # 9 & 10. `fos-ngq`: dual-ISA executable replay reduction rejecting unrelated same-exit-code failure!
    for arch in ("x86_64", "aarch64"):
        def check_exec_red(payload: dict[str, Any], expected_arch: str = arch) -> str | None:
            if _contains_canary(payload):
                return "canary leaked in reduce-exec-replay payload"
            orig = payload.get("original_len", 0)
            mini = payload.get("minimized_len", 0)
            if not (type(orig) is int and type(mini) is int and 0 < mini < orig):
                return f"expected 0 < minimized_len < original_len, got {mini}/{orig}"
            if payload.get("violated_transition") != f"BootOrderViolation:{expected_arch}:ready_before_paging":
                return f"wrong violated_transition: {payload.get('violated_transition')!r}"
            return None

        run.case(
            f"fos-ngq-reduce-{arch}-boot-order-reject-decoy",
            ["reduce-exec-replay", arch, "--decoy"],
            f"exec-replay-{arch}-decoy".encode(),
            0,
            {
                "status": "passed",
                "evidence_class": "Simulated",
                "capture_source": "SimulatedFixture",
                "qualifies_native_executable_replay": False,
                "arch": arch,
                "reproduced_twice": True,
                "checkpoint_reproduced": True,
                "rejected_unrelated_same_exit_code": True,
                "lab_regression_extracted": True,
                "replay_gap": None,
            },
            check_exec_red,
        )

    # 11. `fos-ngq`: unmodeled physical SMP failure preserves original observation and reports replay_gap.
    run.case(
        "fos-ngq-unmodeled-smp-reports-replay-gap",
        ["reduce-exec-replay", "aarch64", "--smp-gap"],
        b"exec-replay-aarch64-smp-gap",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "arch": "aarch64",
            "reproduced_twice": True,
            "lab_regression_extracted": False,
            "replay_gap": "physical_smp_concurrency_unmodeled_in_single_vcpu_lab",
        },
    )

    # 12. `fos-abb`: C5 exit-2 unavailable check on missing crashpack + clean repeat from fresh dir.
    def check_clean_repeat(payload: dict[str, Any]) -> str | None:
        if _contains_canary(payload):
            return "canary leaked in missing-crashpack refusal payload"
        inner_canary = f"CANARY_LAB05_{uuid.uuid4().hex}"
        inner_env = {**os.environ, "FOS_LAB05_CANARY_TOKEN": inner_canary}
        try:
            emit_proc = subprocess.run(
                [str(run.binary), "crashpack-emit", str(cp_repeat), "--padding", "20"],
                stdin=subprocess.DEVNULL,
                check=False,
                capture_output=True,
                timeout=30,
                env=inner_env,
            )
        except subprocess.TimeoutExpired as exc:
            out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            if inner_canary.encode("utf-8") in out_b or inner_canary.encode("utf-8") in err_b:
                return "canary leaked in timed-out clean repeat emit"
            return "clean repeat emit timed out"
        except OSError as exc:
            return f"clean repeat emit failed to launch: {type(exc).__name__}"
        if inner_canary.encode("utf-8") in emit_proc.stdout or inner_canary.encode("utf-8") in emit_proc.stderr:
            return "canary leaked in clean repeat emit output"
        return validate_clean_repeat_emit(emit_proc.returncode, emit_proc.stdout, cp_repeat, canaries=(inner_canary,))

    run.case(
        "fos-abb-missing-crashpack-exit-2-and-clean-repeat",
        ["replay-crashpack", str(scratch / "nonexistent_crashpack")],
        b"missing-crashpack-exit-2",
        2,
        {"status": "unavailable", "code": "IO_ERROR"},
        check_clean_repeat,
    )


class Lab05UnitTests(unittest.TestCase):
    def test_non_replayable_refusal_requires_exact_code_and_zero_steps(self) -> None:
        good = (
            b'{"status":"faulted","evidence_class":"Simulated","executed_steps":0,'
            b'"code":"NON_REPLAYABLE_FIXTURE_NOT_REPLAYABLE","detail":"refused"}'
        )
        self.assertIsNone(validate_non_replayable_refusal(1, good))
        self.assertIsNotNone(validate_non_replayable_refusal(0, good))
        bad_refusal: Any = validate_non_replayable_refusal
        self.assertIsNotNone(bad_refusal(True, good))
        self.assertIsNotNone(bad_refusal(1.0, good))
        self.assertIsNotNone(bad_refusal(1, "not bytes"))
        self.assertIsNotNone(validate_non_replayable_refusal(1, b"not json"))
        wrong_code = good.replace(b"NON_REPLAYABLE_FIXTURE_NOT_REPLAYABLE", b"IO_ERROR")
        self.assertIsNotNone(validate_non_replayable_refusal(1, wrong_code))
        bool_steps = good.replace(b'"executed_steps":0', b'"executed_steps":false')
        self.assertIsNotNone(validate_non_replayable_refusal(1, bool_steps))
        nan_payload = good.replace(b'"detail":"refused"', b'"detail":NaN')
        self.assertIsNotNone(validate_non_replayable_refusal(1, nan_payload))
        dup_key = good.replace(b'"detail":"refused"', b'"detail":"a","detail":"b"')
        self.assertIsNotNone(validate_non_replayable_refusal(1, dup_key))
        # Recursive \uXXXX-escaped canary leaks in JSON values or nested keys must fail without echoing secrets.
        escaped_val = good.replace(b'"detail":"refused"', b'"detail":"\\u0043ANARY_LAB05_deadbeef"')
        err_val = validate_non_replayable_refusal(1, escaped_val, canaries=("CANARY_LAB05_deadbeef",))
        self.assertIsNotNone(err_val)
        self.assertNotIn("deadbeef", err_val or "")
        escaped_key = good.replace(b'"detail":"refused"', b'"nested":{"\\u0043ANARY_LAB05_key99":1}')
        err_key = validate_non_replayable_refusal(1, escaped_key, canaries=("CANARY_LAB05_key99",))
        self.assertIsNotNone(err_key)
        self.assertNotIn("key99", err_key or "")

    def test_clean_repeat_emit_and_partial_crashpack_copy_guard(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            src = Path(tmp) / "partial"
            dst = Path(tmp) / "dst"
            src.mkdir()
            (src / "manifest.txt").write_text("m", encoding="utf-8")
            self.assertFalse(copy_crashpack_files(src, dst))
            self.assertFalse(dst.exists())

            full = Path(tmp) / "full"
            full.mkdir()
            for name in CRASHPACK_FILES:
                (full / name).write_text("ok", encoding="utf-8")
            # Symlinked provenance file must be refused by both copy_crashpack_files and validate_clean_repeat_emit.
            sym_dir = Path(tmp) / "sym_cp"
            sym_dir.mkdir()
            for name in CRASHPACK_FILES[:-1]:
                (sym_dir / name).write_text("ok", encoding="utf-8")
            (sym_dir / CRASHPACK_FILES[-1]).symlink_to(full / CRASHPACK_FILES[-1])
            self.assertFalse(copy_crashpack_files(sym_dir, dst))
            self.assertFalse(dst.exists())

            self.assertTrue(copy_crashpack_files(full, dst))
            good = b'{"status":"passed","evidence_class":"Simulated","replayable":true,"schedule_len":23}'
            self.assertIsNone(validate_clean_repeat_emit(0, good, full))
            bad_repeat: Any = validate_clean_repeat_emit
            self.assertIsNotNone(bad_repeat(False, good, full))
            self.assertIsNotNone(bad_repeat(0.0, good, full))
            self.assertIsNotNone(bad_repeat(0, "not bytes", full))
            self.assertIsNotNone(validate_clean_repeat_emit(0, good, sym_dir))
            self.assertIsNotNone(validate_clean_repeat_emit(0, good, src))
            self.assertIsNotNone(validate_clean_repeat_emit(1, good, full))
            self.assertIsNotNone(validate_clean_repeat_emit(0, good.replace(b"23", b"24"), full))
            escaped_canary = good[:-1] + b',"note":"\\u0043ANARY_LAB05_emit77"}'
            err_emit = validate_clean_repeat_emit(0, escaped_canary, full, canaries=("CANARY_LAB05_emit77",))
            self.assertIsNotNone(err_emit)
            self.assertNotIn("emit77", err_emit or "")


if __name__ == "__main__":
    if "--unit" in sys.argv[1:]:
        verbose = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab05UnitTests)
        sys.exit(0 if unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite).wasSuccessful() else 1)
    sys.exit(main("lab05", __file__, "fos-lab", CASES, run_suite))
