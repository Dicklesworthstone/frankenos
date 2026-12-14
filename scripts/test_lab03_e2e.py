#!/usr/bin/env python3
"""LAB.03 G0 integrated end-to-end verification harness (`fos-beg` / `fos-e26jf`).

Joins `fos-8x4` (virtual clock, simultaneous expiry, delayed IRQ, and deterministic
entropy-tape exhaustion without host randomness) and `fos-f7f` (device fault-class
table on both sides of completion + boot missing-completion fault-plan replay).
"""

from __future__ import annotations

import sys
from itertools import zip_longest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, digest as sha256_bytes, main


CASES = (
    "boot-clean-simultaneous-timers-and-entropy", "fos-f7f-fault-class-table-both-sides",
    "fos-8x4-entropy-exhaust-run-a", "fos-8x4-entropy-exhaust-reproducible-b",
    "fos-f7f-drop-boot-response-save-plan", "fos-f7f-replay-saved-fault-plan",
    "fos-f7f-post-completion-torn-write-save-plan", "fos-f7f-replay-post-completion-fault-plan",
    "missing-fault-plan-unavailable-exit-2", "clean-fixture-repeat-boot-clean",
    *(f"fos-8x4-{name}-{i}" for name in ("empty", "delayed") for i in (1, 2)),
    *(f"fos-f7f-{name}-{i}" for name in ("spurious", "jump", "exhaust", "gone", "flush", "flip", "packet")
      for i in (1, 2)),
)


# Each row is exercised on a boot plan as well as checked in the CLI table.
# These cases are defined independently of the simulator's response table.
FAULTS = {
    "lost": ("LostCompletion", "pre-completion", "MissingCompletion"),
    "spurious": ("SpuriousIrq", "pre-completion", "SpuriousInterrupt"),
    "jump": ("ClockJump", "pre-completion", "ClockJumpObserved"),
    "exhaust": ("EntropyExhausted", "pre-completion", "EntropyExhausted"),
    "gone": ("DeviceDisappeared", "pre-completion", "DeviceGone"),
    "delayed": ("DelayedIrq", "post-completion", "DelayedDelivery"),
    "torn": ("TornWrite", "post-completion", "IntegrityMismatch"),
    "flush": ("LostFlush", "post-completion", "DurabilityRegression"),
    "flip": ("BitFlip", "post-completion", "BitFlipDetected"),
    "packet": ("CorruptPacket", "post-completion", "CorruptFrame"),
}


# Independent schedule for the small boot fixture. A replay must satisfy this
# schedule even when the original and replay report the same incorrect result.
def boot_fixture(profile: str) -> tuple[bytes, dict[str, Any]]:
    tape = bytes.fromhex("00112233445566778899aabbccddeeff")
    if profile == "short":
        tape = tape[:8]
    elif profile == "empty":
        tape = b""
    elif profile != "clean" and profile not in FAULTS:
        raise ValueError("unknown boot fixture")
    seed = 0x4C414233
    plan = f"schema=1\nseed={seed}\nentropy_hex={tape.hex()}\ndeadline_tick=20\n"
    events = [f"t=0:boot:start:seed={seed}", "t=5:dev=boot-block:submit:req=1"]
    fault = None
    if profile in FAULTS:
        kind, side, _ = FAULTS[profile]
        delay = {"delayed": 5, "jump": 7}.get(profile, 0)
        plan += f"rule=boot-block|1|{kind}|{side}|{delay}\n"
        if profile == "spurious":
            events.append("t=5:fault:inject:class=SpuriousIrq:vec=0x7f")
        else:
            detail = {"delayed": "delay=5", "jump": "target=12"}.get(profile, f"side={side}")
            events.append(f"t=5:fault:inject:dev=boot-block:req=1:class={kind}:{detail}")
        if profile == "gone":
            fault = "DeviceGone:dev=boot-block:req=1:tick=5"
            events.append(f"t=5:dev=boot-block:quarantined:{fault}")
        elif profile == "exhaust":
            tape = b""
    events.append("t=5:irq:deliver:vec=0x30:prio=5:spurious=false")
    if len(tape) < 16:
        fault = f"EntropyExhausted:tick=5:irq=0x30:req=16:rem={len(tape)}"
        events.append(f"t=5:entropy:refused:{fault}")
    else:
        events.append(f"t=5:entropy:ok:bytes=16:digest={sha256_bytes(tape)[:16]}")
    timers = ["t=10:timer:fire:id=1:vec=0x21", "t=10:timer:fire:id=2:vec=0x22"]
    if profile == "lost":
        fault = "MissingCompletion:dev=boot-block:req=1:deadline=20"
        events.extend([*timers, f"t=20:boot:fault:{fault}"])
    elif profile == "gone":
        events.extend(timers)
    elif profile == "jump":
        fault = "ClockJumpObserved:from=5:to=12"
        events.extend(["t=12:timer:fire:id=1:vec=0x21", "t=12:timer:fire:id=2:vec=0x22",
                       f"t=12:clock:jump:{fault}", "t=12:irq:deliver:vec=0x31:prio=6:spurious=false",
                       "t=12:dev=boot-block:complete:req=1"])
    elif profile == "delayed":
        events.extend([*timers, "t=13:irq:deliver:vec=0x31:prio=6:spurious=false",
                       "t=13:dev=boot-block:complete:req=1", "t=20:boot:ok"])
    else:
        if profile == "spurious":
            events.append("t=6:irq:deliver:vec=0x7f:prio=3:spurious=true")
        events.extend(["t=8:irq:deliver:vec=0x31:prio=6:spurious=false",
                       "t=8:dev=boot-block:complete:req=1"])
        if profile in ("torn", "flush", "flip", "packet"):
            kind, _, code = FAULTS[profile]
            fault = f"{code}:dev=boot-block:req=1:class={kind}:tick=8"
            events.append(f"t=8:post-completion:fault:{fault}")
        events.extend(timers)
        if fault is None:
            events.append("t=20:boot:ok")
    return plan.encode(), {
        "status": "faulted" if fault else "passed", "evidence_class": "Simulated",
        "earliest_fault": fault, "missing_completions": [1] if profile in ("lost", "gone") else [],
        "event_count": len(events), "events": events, "plan_sha256": sha256_bytes(plan.encode()),
        "trace_sha256": sha256_bytes("\n".join(events).encode()),
    }


def first_difference(expected: dict[str, Any], observed: dict[str, Any]) -> str | None:
    if "events" in expected:
        trace = observed.get("events")
        if not isinstance(trace, list):
            return "missing event sequence"
        for step, (want, got) in enumerate(zip_longest(expected["events"], trace, fillvalue=object()), 1):
            if want != got:
                return f"first differing event {step}"
    if "row_count" in expected:
        rows = observed.get("rows")
        if not isinstance(rows, list) or len(rows) != 10 or not all(isinstance(r, dict) for r in rows):
            return "missing fault responses"
        for name, side, code in FAULTS.values():
            if not any(r.get("class") == name and r.get("side") == side
                       and r.get("typed_error") == code
                       and isinstance(r.get("earliest_visible_response"), str)
                       and r["earliest_visible_response"].strip() for r in rows):
                return f"missing or incorrect {name} response"
    return None


def run_suite(run: Cases) -> None:
    scratch = run.scratch

    def boot(case: str, profile: str, args: list[str], saved: Path | None = None, attempt=1) -> None:
        fixture, expected = boot_fixture(profile)

        def verify(payload):
            if saved is not None and (not saved.is_file() or saved.read_bytes() != fixture):
                return "missing or different saved plan"
            return first_difference(expected, payload)

        run.case(case, args, fixture, int(expected["status"] == "faulted"), expected, verify,
                 attempt=attempt)

    boot("boot-clean-simultaneous-timers-and-entropy", "clean", ["boot-clean"])
    table = {"status": "passed", "row_count": 10, "pre_completion": 5, "post_completion": 5}
    run.case("fos-f7f-fault-class-table-both-sides", ["fault-table"], b"fault-table", 0,
             table, lambda payload: first_difference(table, payload))
    boot("fos-8x4-entropy-exhaust-run-a", "short", ["entropy-exhaust"])
    boot("fos-8x4-entropy-exhaust-reproducible-b", "short", ["entropy-exhaust"], attempt=2)

    for profile, command, capture, replay in (
        ("lost", "drop-boot-response", "fos-f7f-drop-boot-response-save-plan",
         "fos-f7f-replay-saved-fault-plan"),
        ("torn", "post-completion-fault", "fos-f7f-post-completion-torn-write-save-plan",
         "fos-f7f-replay-post-completion-fault-plan"),
    ):
        saved = scratch / f"{profile}.txt"
        boot(capture, profile, [command, "--save-plan", str(saved)], saved)
        boot(replay, profile, ["replay-fault-plan", str(saved)], saved, attempt=2)
    run.case("missing-fault-plan-unavailable-exit-2",
             ["replay-fault-plan", str(scratch / "missing.txt")], b"missing-plan", 2,
             {"status": "unavailable", "code": "IO_ERROR"})
    boot("clean-fixture-repeat-boot-clean", "clean", ["boot-clean"], attempt=2)

    # The two built-in fault plans above are captured and replayed by the CLI.
    # Supply the other plans independently and run each in two fresh processes.
    for profile in ("empty", *(name for name in FAULTS if name not in ("lost", "torn"))):
        plan = scratch / f"{profile}.txt"
        plan.write_bytes(boot_fixture(profile)[0])
        for attempt in (1, 2):
            case = "fos-8x4" if profile in ("empty", "delayed") else "fos-f7f"
            boot(f"{case}-{profile}-{attempt}", profile, ["replay-fault-plan", str(plan)], plan, attempt)


if __name__ == "__main__":
    sys.exit(main("lab03", __file__, "fos-simdev", CASES, run_suite))
