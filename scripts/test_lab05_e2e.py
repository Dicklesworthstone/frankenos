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

import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, main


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
        if not (cp_min / "manifest.txt").is_file():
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
    cp_tamper_sched.mkdir(parents=True, exist_ok=True)
    if cp_min.is_dir():
        for name in ("manifest.txt", "config.txt", "schedule.txt", "fault_plan.txt", "trace.txt"):
            (cp_tamper_sched / name).write_bytes((cp_min / name).read_bytes())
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
    cp_tamper_fault.mkdir(parents=True, exist_ok=True)
    if cp_min.is_dir():
        for name in ("manifest.txt", "config.txt", "schedule.txt", "fault_plan.txt", "trace.txt"):
            (cp_tamper_fault / name).write_bytes((cp_min / name).read_bytes())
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
        lambda _p: (
            None
            if subprocess.run(
                [str(run.binary), "replay-crashpack", str(cp_native)],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            ).returncode
            == 1
            else "non-replayable fixture unexpectedly replayed"
        ),
    )

    cp_forged = scratch / "cp_forged_native"
    cp_forged.mkdir(parents=True, exist_ok=True)
    if cp_native.is_dir():
        for name in ("manifest.txt", "config.txt", "schedule.txt", "fault_plan.txt", "trace.txt"):
            (cp_forged / name).write_bytes((cp_native / name).read_bytes())
        forged_txt = (cp_forged / "manifest.txt").read_text(encoding="utf-8").replace(
            "embedding=SimulatedNegativeFixture", "embedding=Native"
        )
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
    emit_proc = subprocess.run(
        [str(run.binary), "crashpack-emit", str(cp_repeat), "--padding", "20"],
        check=False,
        capture_output=True,
        timeout=30,
    )
    run.case(
        "fos-abb-missing-crashpack-exit-2-and-clean-repeat",
        ["replay-crashpack", str(scratch / "nonexistent_crashpack")],
        b"missing-crashpack-exit-2",
        2,
        {"status": "unavailable", "code": "IO_ERROR"},
        lambda _p, rc=emit_proc.returncode: None
        if rc == 0 and (cp_repeat / "manifest.txt").is_file()
        else f"clean repeat emit failed (rc={rc})",
    )


if __name__ == "__main__":
    sys.exit(main("lab05", __file__, "fos-lab", CASES, run_suite))
