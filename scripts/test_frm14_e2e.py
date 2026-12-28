#!/usr/bin/env python3
r"""FRM.14: rest, power off and reset a real guest on both architectures (`fos-uf3v8`, docs/spec/power-and-idle.md).

The guest is judged from the outside. QEMU's own events say who reset or powered off the machine, and
the processor time of the QEMU process, next to that of a process that spins, says whether an idle guest rests:

  idle-off     The guest rests while QEMU uses little processor time, wakes once for its live wake and
               not for the cancelled one, and powers itself off. Once with one processor and once with four.
  reset-loop   One QEMU process. The guest resets the machine itself, again and again, and every boot
               between two resets comes to be ready.

In every boot, as many processors have to start as QEMU was given, and the guest has to say that it rests for as long
as the disk asks it to.

Each check also has to refuse a guest that has the defect it looks for:

  spin         The guest waits in a loop: only the processor time shows it.
  early        The guest takes the cancelled wake for a live one and stops resting too soon.
  no-reset     The guest powers off where a reset was due.
  failed       The guest does not come to be ready. It may not reset, or it would fail for ever.

After that the judge gets the log of the guest with four processors twice more. Once its boot is the one of the guest
with one processor, and once the guest acknowledges another rest than the one asked for. It has to refuse both.
`--unit` runs only the judge's own tests, with made-up logs. They are part of a full run too.

Exit 0: every case ran and passed. 1: a case failed. 2: a case did not run, because a program or an image is missing
or the host was too busy to tell rest from spinning.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402

MACHINES = {
    "x86_64": ("q35", "qemu64,+smep,+smap,+x2apic,+rdrand", b"BOOTX64 EFI"),
    "aarch64": ("virt", "max", b"BOOTAA64EFI"),
}
RESET_METHOD = {"x86_64": "fadt_reset", "aarch64": "psci_system_reset"}
OFF_METHOD = {"x86_64": "acpi_pm1a", "aarch64": "psci_system_off"}
# An idle guest may take this share of one processor.
MAX_IDLE_SHARE = 0.1
# A guest that spins takes all that the host gives it. That was 0.13 on a host with eight times as much to do as it has
# processors, so a process that spins during the same rest shows what there was to take. An idle guest takes less than
# this part of it.
MAX_OF_REFERENCE = 1 / 3
# With less than this for the reference, rest and spinning look alike from here: the case did not run.
MIN_REFERENCE_SHARE = 0.05
HOST_TOO_BUSY = "host_too_busy"
# Spins from the first byte on its input to the end of it, then prints its share of one processor.
REFERENCE = """
import os, select, time
if os.read(0, 1):
    start, used = time.monotonic(), time.process_time()
    while not select.select([0], [], [], 0)[0]:
        for _ in range(100000):
            pass
    print((time.process_time() - used) / (time.monotonic() - start))
"""
# The guest prints its line and the harness polls: an honest rest may look this much shorter from here.
WALL_SLACK_S = 0.25


@dataclass(frozen=True)
class Case:
    name: str
    config: str
    idle_ms: int = 0
    resets: int = 0
    cpus: int = 1
    # The reason for which the judge must refuse this guest. None: it must pass.
    refusal: str | None = None


CASES = (
    Case("idle-off", "idle=4000\npower=off\n", idle_ms=4000),
    Case("idle-off-smp4", "idle=3000\npower=off\n", idle_ms=3000, cpus=4),
    Case("reset-loop", "power=reset\n", resets=3),
    Case("neg-spin", "idle=3000\nidle_defect=spin\npower=off\n", idle_ms=3000, refusal="busy_while_idle"),
    Case("neg-early", "idle=3000\nidle_defect=early\npower=off\n", idle_ms=3000, refusal="woke_early"),
    Case("neg-no-reset", "power=off\n", resets=1, refusal="no_reset"),
    Case("neg-failed", "probe_loaded=trap\npower=reset\n", resets=1, refusal="not_ready"),
)


@dataclass
class Seen:
    """What one QEMU process showed."""
    argv: list[str]
    # BOOT.CFG as it is on the disk that QEMU got.
    config: str = ""
    returncode: int | None = None
    stop: str | None = None
    serial: str = ""
    events: list[dict] = field(default_factory=list)
    # Wall clock and QEMU's processor time, in seconds, while the guest rested.
    rest: list[tuple[float, float]] = field(default_factory=list)
    rested_s: float | None = None
    # The share of one processor that a process got which spun during the rest.
    reference: float | None = None
    elapsed_s: float = 0.0


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def processor_seconds(pid: int) -> float | None:
    """User and system time of a process, to a hundredth of a second. None once it is gone."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
        if len(fields) > 12:
            return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        return None
    except (OSError, ValueError):
        if sys.platform != "darwin":
            return None
    try:
        shown = subprocess.run(
            ["ps", "-o", "time=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.fullmatch(r"\s*(?:(\d+):)?(\d+):(\d+\.\d+)\s*", shown.stdout)
    if match is None:
        return None
    return int(match[1] or 0) * 3600 + int(match[2]) * 60 + float(match[3])


class Control:
    """QEMU's machine protocol, over a socket pair."""

    def __init__(self, sock: socket.socket):
        self.sock, self.rest = sock, b""
        sock.setblocking(False)

    def send(self, command: str, **arguments: object) -> None:
        words = {"execute": command, **({"arguments": arguments} if arguments else {})}
        try:
            self.sock.sendall(json.dumps(words).encode() + b"\n")
        except OSError:
            pass  # QEMU is gone, and its exit status says why.

    def events(self) -> list[dict]:
        while True:
            try:
                more = self.sock.recv(65536)
            except OSError:
                break
            if not more:
                break
            self.rest += more
        *lines, self.rest = self.rest.split(b"\n")
        said: list[dict] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                answer = _strict_json_loads(line.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError) as exc:
                raise RuntimeError(f"QEMU emitted malformed QMP JSON: {exc}") from exc
            if not isinstance(answer, dict):
                raise RuntimeError("QEMU emitted non-object QMP frame")
            said.append(answer)
        for answer in said:
            if "error" in answer:
                raise RuntimeError(f"QEMU refused a command: {answer['error']}")
        return [answer for answer in said if "event" in answer]


def disk_config(argv: list[str]) -> str:
    """BOOT.CFG on the disk that this command line names, found as the partition table and the FAT directory say. Empty
    unless there is exactly one, in one cluster."""
    disks = [word.split("file=", 1)[1] for word in argv if word.startswith("if=virtio,") and "file=" in word]
    if len(disks) != 1:
        return ""
    raw = Path(disks[0]).read_bytes()

    def number(at: int, size: int) -> int:
        return int.from_bytes(raw[at:at + size], "little")

    esp = number(2 * 512 + 32, 8) * 512
    if esp == 0 or raw[esp + 54:esp + 62] != b"FAT16   " or number(esp + 11, 2) != 512:
        return ""
    clusters = esp + (number(esp + 14, 2) + raw[esp + 16] * number(esp + 22, 2)) * 512 + number(esp + 17, 2) * 32
    cluster = raw[esp + 13] * 512
    entries = [found.start() for found in re.finditer(b"BOOT    CFG", raw) if (found.start() - clusters) % 32 == 0]
    if len(entries) != 1 or number(entries[0] + 28, 4) > cluster:
        return ""
    file_size = number(entries[0] + 28, 4)
    start = clusters + (number(entries[0] + 26, 2) - 2) * cluster
    if start < 0 or start + file_size > len(raw):
        return ""
    return raw[start:start + file_size].decode("ascii", "replace")


def launched_processors(argv: list[str]) -> int | None:
    """How many processors this command line gives the guest. None if it does not say so in one plain number."""
    said = [argv[at + 1:at + 2] for at, word in enumerate(argv) if word == "-smp"]
    if not said:
        return 1
    return int(said[0][0]) if len(said) == 1 and said[0] and re.fullmatch("[1-9][0-9]?", said[0][0]) else None


def watch(argv: list[str], case: Case, quiet_s: float, cap_s: float) -> Seen:
    """Run QEMU to its exit. Stop a guest that computes for quiet_s without a word, and a boot that takes cap_s. How long
    a guest is silent says nothing: a busy host may not let it run at all."""
    ours, theirs = socket.socketpair()
    argv = [*argv, "-chardev", f"socket,id=qmp0,fd={theirs.fileno()}", "-mon", "chardev=qmp0,mode=control"]
    seen = Seen(argv, disk_config(argv))
    resets, resting, spent = 0, None, None
    spinner: subprocess.Popen[bytes] | None = None
    child: subprocess.Popen[bytes] | None = None
    with tempfile.TemporaryFile(dir=os.environ.get("BIG_SCRATCH") or None) as serial, ours:
        try:
            if case.idle_ms:
                spinner = subprocess.Popen(
                    [sys.executable, "-IBc", REFERENCE],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    bufsize=0,
                )
            child = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=serial,
                stderr=subprocess.DEVNULL,
                pass_fds=(theirs.fileno(),),
            )
            theirs.close()
            control = Control(ours)
            control.send("qmp_capabilities")

            def text() -> str:
                return lab06.serial_text(os.pread(serial.fileno(), os.fstat(serial.fileno()).st_size, 0))

            start = booted = last = time.monotonic()
            size = 0
            while seen.returncode is None:
                now, grown = time.monotonic(), os.fstat(serial.fileno()).st_size
                if grown != size:
                    size, last, spent = grown, now, None
                if now - last >= quiet_s and (total := processor_seconds(child.pid)) is not None:
                    spent = total if spent is None else spent
                    if total - spent >= quiet_s:
                        seen.stop = "quiet"
                        break
                if now - booted >= cap_s:
                    seen.stop = "cap"
                    break
                for event in control.events():
                    seen.events.append(event)
                    if event["event"] == "RESET":
                        resets, booted = resets + 1, now
                        if resets == case.resets:
                            # The next reset ends the run. The guest is seconds away from it.
                            control.send("set-action", reboot="shutdown")
                used, at = processor_seconds(child.pid) if resting else None, time.monotonic()
                try:
                    seen.returncode = child.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    pass
                # The guest may power off right after its rest, so look once more after the exit.
                if case.idle_ms and seen.rested_s is None:
                    if resting is None and "\nFOS_POWER:rest " in text():
                        resting = time.monotonic()
                        if spinner is not None and spinner.stdin is not None:
                            spinner.stdin.write(b"!")
                    elif resting is not None and "\nFOS_POWER:idle " in text():
                        seen.rested_s = time.monotonic() - resting
                        if spinner is not None and spinner.stdin is not None:
                            spinner.stdin.close()
                    elif used is not None:
                        # The guest still rests after this sample was taken.
                        seen.rest.append((at, used))
            seen.events += control.events()
            seen.elapsed_s = time.monotonic() - start
            seen.serial = text()
        finally:
            try:
                theirs.close()
            except OSError:
                pass
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if spinner is not None:
                if spinner.stdin is not None and not spinner.stdin.closed:
                    try:
                        said, _ = spinner.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        spinner.kill()
                        said, _ = spinner.communicate(timeout=5)
                else:
                    said = spinner.stdout.read() if spinner.stdout is not None else b""
                    if spinner.stdout is not None:
                        spinner.stdout.close()
                    try:
                        spinner.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        spinner.kill()
                        spinner.wait(timeout=5)
                try:
                    val = float(said) if said.strip() else None
                    seen.reference = val if (val is not None and math.isfinite(val)) else None
                except ValueError:
                    seen.reference = None
    return seen


def fields(line: str) -> dict[str, str]:
    """The fields of a guest's line, and its verdict: `malformed` if a field has no value or comes twice."""
    words = line.split(" ")
    pairs = [word.partition("=") for word in words[1:-1]]
    named = {key: value for key, _, value in pairs}
    whole = len(named) == len(pairs) and all(value for _, _, value in pairs)
    return {**named, "verdict": words[-1] if whole else "malformed"}


def processors(boot: list[str], arch: str, attempt: str, cpus: int) -> tuple[str | None, dict[str, object]]:
    """What contradicts that all `cpus` processors started in this boot and did work, or None, and what it said."""
    count = str(cpus)
    wanted = {
        "FOS_TOPO:cpus": {"cpus": count},
        "FOS_SMP:start": {"listed": count, "started": str(cpus - 1), "online": count},
        "FOS_MM:smp": {"cpus": count, "expected_cpus": count},
        "FOS_SCHED:smp": {"cpus": count, "online": count, "offline": "0", "active_cpus": count},
    }
    said: dict[str, object] = {}
    wrong = None
    ready = next((at for at, line in enumerate(boot) if line.startswith("FOS_BOOT:ready ")), 0)
    for name, values in wanted.items():
        at = [at for at, line in enumerate(boot) if line.startswith(f"{name} ")]
        lines = [fields(boot[one]) for one in at]
        said[name] = [{key: line.get(key) for key in (*values, "verdict")} for line in lines]
        if wrong:
            continue
        if len(lines) != 1 or at[0] > ready:
            wrong = f"{name}:{len(lines)}_lines" if len(lines) != 1 else f"{name}:after_ready"
            continue
        expected = {**values, "arch": arch, "attempt": attempt, "verdict": "ok"}
        wrong = next((f"{name}:{key}={lines[0].get(key)}" for key in expected if lines[0].get(key) != expected[key]), None)
    return wrong, said


def acknowledged(boot: list[str], idle_ms: int) -> str | None:
    """What is wrong with the guest's word that it rests for `idle_ms`, or None. It comes once, when the guest is
    ready and before its rest is over."""
    at = {stage: [number for number, line in enumerate(boot) if line.startswith(f"{stage} ")]
          for stage in ("FOS_BOOT:ready", "FOS_POWER:rest", "FOS_POWER:idle")}
    rests = at["FOS_POWER:rest"]
    if len(rests) != 1:
        return f"{len(rests)}_lines"
    said = fields(boot[rests[0]])
    if said["verdict"] != "ok":
        return f"verdict={said['verdict']}"
    if said.get("asked_ms") != str(idle_ms) or set(said) != {"arch", "attempt", "asked_ms", "verdict"}:
        return f"asked_ms={said.get('asked_ms')}/{idle_ms}"
    if not at["FOS_BOOT:ready"] or rests[0] < at["FOS_BOOT:ready"][0]:
        return "before_ready"
    if at["FOS_POWER:idle"] and rests[0] > at["FOS_POWER:idle"][0]:
        return "after_the_rest"
    return None


def guest_events(seen: Seen, name: str) -> list[str]:
    """The reasons of QEMU's events of this name that the guest caused."""
    return [event["data"].get("reason", "?") for event in seen.events
            if event["event"] == name and event["data"].get("guest") is True]


def judge(case: Case, arch: str, attempt: str, seen: Seen) -> tuple[str | None, dict[str, object]]:
    """The first reason to refuse the run, or None, and the facts behind it."""
    lines = [line.removesuffix("\r").strip(" \t") for line in seen.serial.split("\n")]
    power = [line for line in lines if line.startswith("FOS_POWER:")]
    resets, offs = guest_events(seen, "RESET"), guest_events(seen, "SHUTDOWN")
    facts: dict[str, object] = {"resets": len(resets), "shutdowns": offs, "power_lines": power}

    def of(stage: str) -> list[dict[str, str]]:
        return [fields(line) for line in power if line.startswith(f"FOS_POWER:{stage} ")]

    if seen.returncode is None:
        return f"stopped_by_harness:{seen.stop}", facts
    if seen.returncode != 0:
        return f"qemu_exit:{seen.returncode}", facts
    if any(line.get("arch") != arch or line.get("attempt") != attempt for line in map(fields, power)):
        return "foreign_line", facts
    facts.update(cpus_asked=case.cpus, cpus_launched=launched_processors(seen.argv), idle_asked_ms=case.idle_ms)
    if facts["cpus_launched"] != case.cpus:
        return f"launched_with:{facts['cpus_launched']}/{case.cpus}", facts
    if seen.config != f"attempt={attempt}\n{case.config}":
        return "other_config", facts

    # One boot goes from the end of the one before to its own end.
    boots, boot = [], []
    for line in lines:
        boot.append(line)
        if line.startswith("FOS_POWER:end "):
            boots.append("\n".join(boot))
            boot = []
    if any(line.startswith("FOS_BOOT:") for line in boot):
        boots.append("\n".join(boot))
    facts["boots"] = len(boots)
    for number, said in enumerate(boots, 1):
        verdict = lab06.parse_and_judge_markers(said, arch, attempt, frame_profile=True, gicv2_compat=arch == "aarch64")
        if verdict["verdict"] != "passed":
            facts["boot_refused"] = f"{number}:{verdict['error_code']}:{verdict['detail']}"
            return "not_ready", facts
        wrong, cpus_said = processors(said.split("\n"), arch, attempt, case.cpus)
        facts.setdefault("cpus_said", []).append(cpus_said)
        if wrong:
            return f"processors:{number}:{wrong}", facts

    ends = of("end")
    want = "reset" if case.resets else "off"
    if case.resets and not resets:
        return "no_reset", facts
    # The harness turned the last reset into the end of the run.
    method = (RESET_METHOD if case.resets else OFF_METHOD)[arch]
    if len(boots) != (case.resets + 1 if case.resets else 1) or len(resets) != case.resets:
        return f"resets:{len(resets)}/{case.resets}:boots:{len(boots)}", facts
    if offs != ["guest-reset" if case.resets else "guest-shutdown"]:
        return f"end:{offs}", facts
    if len(ends) != len(boots) or any((e.get("want"), e.get("method"), e["verdict"]) != (want, method, "ok") for e in ends):
        return "end_lines", facts

    rests, idles = of("rest"), of("idle")
    if not case.idle_ms:
        return ("unasked_rest" if rests or idles else None), facts
    facts["idle_acknowledged"] = rests
    if wrong := acknowledged(boots[0].split("\n"), case.idle_ms):
        return f"rest:{wrong}", facts
    if len(idles) != 1 or idles[0]["verdict"] != "ok" or not {"method", "idle_us", "halts", "ignored"} <= set(idles[0]):
        return "idle_lines", facts
    idle = idles[0]
    asked_s = case.idle_ms / 1000
    try:
        halts = int(idle["halts"])
        ignored = int(idle["ignored"])
        idle_us = int(idle["idle_us"])
    except ValueError:
        return "idle_lines", facts
    if halts < 0 or ignored < 0 or idle_us < 0:
        return "idle_lines", facts
    facts.update(idle_method=idle["method"], halts=halts, ignored=ignored,
                 guest_idle_s=idle_us / 1e6, wall_idle_s=seen.rested_s)
    if len(seen.rest) >= 2:
        (t0, used0), (t1, used1) = seen.rest[0], seen.rest[-1]
        if t1 > t0 and used1 >= used0:
            facts.update(window_s=round(t1 - t0, 3), host_cpu_ms=round((used1 - used0) * 1000),
                         idle_share=round((used1 - used0) / (t1 - t0), 4), reference_share=seen.reference)
    # From the outside first: the guest's own numbers come last.
    if seen.rested_s is None:
        return "rest_not_seen", facts
    if seen.rested_s < asked_s - WALL_SLACK_S:
        return "woke_early", facts
    if facts.get("window_s", 0) < asked_s / 2 or "idle_share" not in facts:
        return "too_few_samples", facts
    if seen.reference is None or not math.isfinite(seen.reference) or seen.reference < MIN_REFERENCE_SHARE:
        return HOST_TOO_BUSY, facts
    if facts["idle_share"] > min(MAX_IDLE_SHARE, seen.reference * MAX_OF_REFERENCE):
        return "busy_while_idle", facts
    if facts["guest_idle_s"] < asked_s or facts["ignored"] != 1 or facts["halts"] < 2 or idle["method"] != "halt":
        return "idle_facts", facts
    return None, facts


def replay(original: Seen, attempt: str, one: Seen, one_attempt: str) -> dict[str, tuple[str, Seen]]:
    """Two records that no honest guest leaves, made from two that passed, and how each refusal starts. `original` is
    from the guest with four processors and `one` from the guest with one."""
    mark = "FOS_POWER:rest "
    boot = one.serial.partition(mark)[0].replace(one_attempt, attempt)
    other_boot = boot + mark + original.serial.partition(mark)[2]
    asked = " asked_ms=3000 ok"
    if original.serial.count(asked) != 1:
        raise ValueError(f"expected exactly one {asked!r} marker in passing smp4 serial")
    return {
        "other-boot": ("processors:1:", replace(original, serial=other_boot)),
        "other-rest": ("rest:", replace(original, serial=original.serial.replace(asked, " asked_ms=7 fail"))),
    }


def replayed(arch: str, events: list[dict], records: dict, run_id: str) -> list[dict[str, object]]:
    """Judge what `replay` makes of this run's two resting guests. Without both there is nothing to judge."""
    names = ("idle-off-smp4", "idle-off")
    cases = {case.name: case for case in CASES}
    good = all(any(event["status"] == "pass" and event["case_id"] == f"fos-uf3v8-{arch}-{name}" for event in events)
               for name in names)
    made = {}
    if good:
        attempts = [f"frm14-{name}-{run_id}" for name in names]
        made = replay(records[arch, names[0]], attempts[0], records[arch, names[1]], attempts[1])
    results = []
    for name in ("other-boot", "other-rest"):
        event = {"schema": "fos.frm14.e2e.v3", "run_id": run_id, "case_id": f"fos-mtrye-{arch}-replay-{name}",
                 "embedding": "Static", "isa": arch, "expected": "refused", "status": "did_not_run",
                 "observed": "no record that passed", "first_divergence": None}
        if name in made:
            start, seen = made[name]
            reason, _ = judge(cases[names[0]], arch, attempts[0], seen)
            caught = reason is not None and reason.startswith(start)
            event.update(expected=start, observed=reason or "pass", status="pass" if caught else "fail",
                         first_divergence=None if caught else reason or "accepted")
        results.append(event)
    return results


def run_case(case: Case, arch: str, guest: dict, run_id: str, work: Path, args, records: dict) -> dict[str, object]:
    machine, cpu, efi_name = MACHINES[arch]
    attempt = f"frm14-{case.name}-{run_id}"
    base = {"schema": "fos.frm14.e2e.v3", "run_id": run_id, "case_id": f"fos-uf3v8-{arch}-{case.name}", "attempt": attempt,
            "embedding": "Native", "isa": arch, "machine": machine, "expected": case.refusal or "pass"}
    image = work / f"{arch}-{case.name}.img"
    frm02.build_fat16_esp_image(image, guest["efi"], efi_name, f"attempt={attempt}\n{case.config}".encode(),
                                frm02.probe_inputs(arch, guest["wire"], case.name), disk_signature=secrets.randbits(32))
    smp = ["-smp", str(case.cpus)] if case.cpus > 1 else []
    argv = [guest["qemu"], "-machine", machine, "-cpu", cpu, "-m", "128M", "-nographic", "-serial", "stdio",
            "-monitor", "none", *frm02.vector_args(), *frm02.nic_args(attempt, []), *frm02.console_args(image),
            "-drive", f"if=pflash,format=raw,readonly=on,file={guest['firmware']}",
            *frm02.firmware_vars(arch, guest["firmware"], image), "-drive", f"if=virtio,format=raw,file={image}", *smp]
    seen = watch(argv, case, args.quiet, args.cap)
    base["config_sha256"] = hashlib.sha256(seen.config.encode()).hexdigest()
    records[arch, case.name] = seen
    reason, facts = judge(case, arch, attempt, seen)
    passed = reason == case.refusal
    if passed and case.name == "neg-failed":
        # It failed, said so and did not reset: that is the point of this guest.
        said = [line for line in facts["power_lines"] if line.startswith("FOS_POWER:end ")]
        passed = facts["resets"] == 0 and facts["shutdowns"] == ["guest-shutdown"] and [
            line.split(" want=")[-1] for line in said] == ["reset reason=not_quiesced fail"]
    log = work / f"{arch}-{case.name}.serial.txt"
    log.write_text(seen.serial, encoding="utf-8")
    status = "pass" if passed else "did_not_run" if reason == HOST_TOO_BUSY else "fail"
    return {**base, "observed": reason or "pass", "status": status,
            "first_divergence": None if passed else reason or "accepted", "elapsed_ms": round(seen.elapsed_s * 1000),
            "serial": str(log), "replay_argv": shlex.join(seen.argv), **facts}


def missing_image_is_no_pass() -> dict[str, object]:
    """Without an image this script must say that nothing ran."""
    nowhere = "/nonexistent/fos-boot.efi"
    try:
        run = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--x86-efi", nowhere, "--arm-efi", nowhere],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"schema": "fos.frm14.e2e.v3", "case_id": "fos-uf3v8-missing-image", "embedding": "Static",
                "expected": "exit 2", "observed": f"exec_error:{type(exc).__name__}", "status": "fail"}
    said: dict[str, Any] = {}
    if run.stdout.strip():
        try:
            parsed = _strict_json_loads(run.stdout)
            if isinstance(parsed, dict):
                said = parsed
        except (ValueError, RecursionError):
            said = {}
    honest = (
        run.returncode == 2
        and said.get("status") == "did_not_run"
        and type(said.get("passed")) is int
        and said["passed"] == 0
        and type(said.get("unrun")) is int
        and said["unrun"] > 0
        and type(said.get("exit_code")) is int
        and said["exit_code"] == 2
    )
    return {"schema": "fos.frm14.e2e.v3", "case_id": "fos-uf3v8-missing-image", "embedding": "Static",
            "expected": "exit 2", "observed": f"exit {run.returncode}", "status": "pass" if honest else "fail"}


def example(arch: str, case: Case) -> Seen:
    """The record of a guest that did what `case` asks."""
    attempt = "frm14-example"
    extras = {
        "handoff": {"desc": "acpi", "entropy_sources": "2"} if arch == "aarch64" else
                   {"tsc_deadline": "0", "invtsc": "0", "acpi": "1", "entropy_sources": "2"},
        "mmu": {"bootinfo_bytes": "0"},
        "ready": {"frames": "4699", "restored": "4699"},
    }
    old_gic = {"handoff": {"gic": "2"}, "mmu": {"gicr": "0"}, "timer": {"source": "gicv2_generic_timer"}}
    who, cpus = f"arch={arch} attempt={attempt}", case.cpus

    def stage(name: str) -> str:
        said = {**lab06.COMMON_FIELDS.get(name, {}), **lab06.FRAME_FIELDS[arch].get(name, {}), **extras.get(name, {}),
                **(old_gic.get(name, {}) if arch == "aarch64" else {})}
        return f"FOS_BOOT:{name} {who} {' '.join(f'{key}={value}' for key, value in said.items())} ok"

    boot = [
        stage("loader"), f"FOS_TOPO:cpus {who} cpus={cpus} packages=1 cores={cpus} ok", stage("handoff"), stage("mmu"),
        stage("trap"), stage("timer"),
        f"FOS_SMP:start {who} listed={cpus} started={cpus - 1} online={cpus} ok",
        f"FOS_MM:smp {who} cpus={cpus} expected_cpus={cpus} errors=0 ok",
        f"FOS_SCHED:smp {who} cpus={cpus} online={cpus} offline=0 active_cpus={cpus} min_disp=3 ok", stage("ready"),
    ]
    if case.idle_ms:
        boot += [f"FOS_POWER:rest {who} asked_ms={case.idle_ms} ok",
                 f"FOS_POWER:idle {who} method=halt idle_us={case.idle_ms * 1000 + 700} halts=7 ignored=1 ok"]
    want, method = ("reset", RESET_METHOD[arch]) if case.resets else ("off", OFF_METHOD[arch])
    boot += [f"FOS_POWER:end {who} want={want} method={method} ok", ""]
    seen = Seen(["qemu", *(["-smp", str(cpus)] if cpus > 1 else [])], f"attempt={attempt}\n{case.config}", 0)
    seen.serial = "\r\n".join(boot * (case.resets + 1 if case.resets else 1))
    seen.events = [{"event": "RESET", "data": {"guest": True, "reason": "guest-reset"}}] * case.resets + [
        {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-reset" if case.resets else "guest-shutdown"}}]
    if case.idle_ms:
        seen.rested_s = case.idle_ms / 1000 + 0.4
        seen.rest = [(0.0, 1.0), (case.idle_ms / 1000, 1.1)]
        seen.reference = 0.9
    return seen


class Judge(unittest.TestCase):
    """The judge that the guests get, on records that were made up for it."""

    def refusal(self, case: Case, arch: str, seen: Seen) -> str | None:
        return judge(case, arch, "frm14-example", seen)[0]

    def cases(self, *names: str) -> list[tuple[str, Case, Seen]]:
        return [(arch, case, example(arch, case)) for arch in MACHINES for case in CASES if case.name in names]

    def damaged(self, arch: str, case: Case, seen: Seen, old: str, new: str) -> str | None:
        self.assertGreaterEqual(seen.serial.count(old), 1, old)
        return self.refusal(case, arch, replace(seen, serial=seen.serial.replace(old, new, 1)))

    def test_a_guest_that_did_what_was_asked_passes(self) -> None:
        for arch, case, seen in self.cases("idle-off", "idle-off-smp4", "reset-loop"):
            with self.subTest(arch=arch, case=case.name):
                self.assertEqual(self.refusal(case, arch, seen), None)

    def test_every_processor_that_qemu_got_has_to_start_and_work(self) -> None:
        for arch, case, seen in self.cases("idle-off", "idle-off-smp4", "reset-loop"):
            with self.subTest(arch=arch, case=case.name):
                n = case.cpus
                lines = {line.split(" ")[0]: line for line in seen.serial.split("\r\n") if line}
                for name, old, new in (
                    ("FOS_SMP:start", f"listed={n} ", f"listed={n + 1} "),
                    ("FOS_SMP:start", f"started={n - 1} ", f"started={n} "),
                    ("FOS_SMP:start", f"online={n} ok", f"online={n + 1} ok"),
                    ("FOS_SMP:start", f"online={n} ok", f"online={n} fail"),
                    ("FOS_SMP:start", f"online={n} ok", f"online={n} online={n} ok"),
                    ("FOS_SMP:start", "attempt=frm14-example", "attempt=another"),
                    ("FOS_SMP:start", f"arch={arch}", "arch=riscv64"),
                    ("FOS_TOPO:cpus", f" cpus={n} ", f" cpus={n + 1} "),
                    ("FOS_MM:smp", f"expected_cpus={n} ", f"expected_cpus={n + 1} "),
                    ("FOS_SCHED:smp", f" cpus={n} ", f" cpus={n + 1} "),
                    ("FOS_SCHED:smp", f" online={n} ", f" online={n + 1} "),
                    ("FOS_SCHED:smp", "offline=0", "offline=1"),
                    ("FOS_SCHED:smp", f"active_cpus={n} ", f"active_cpus={n - 1} "),
                ):
                    line = lines[name]
                    self.assertEqual(line.count(old), 1, (name, old))
                    refused = self.damaged(arch, case, seen, line, line.replace(old, new))
                    self.assertTrue((refused or "").startswith(f"processors:1:{name}:"), (name, new, refused))
                for name in ("FOS_TOPO:cpus", "FOS_SMP:start", "FOS_MM:smp", "FOS_SCHED:smp"):
                    line = lines[name] + "\r\n"
                    self.assertEqual(self.damaged(arch, case, seen, line, ""), f"processors:1:{name}:0_lines")
                    self.assertEqual(self.damaged(arch, case, seen, line, line * 2), f"processors:1:{name}:2_lines")
                    late = replace(seen, serial=seen.serial.replace(line, "", 1).replace(
                        lines["FOS_BOOT:ready"] + "\r\n", lines["FOS_BOOT:ready"] + "\r\n" + line, 1))
                    self.assertEqual(self.refusal(case, arch, late), f"processors:1:{name}:after_ready")

    def test_each_boot_of_the_loop_is_counted_for_itself(self) -> None:
        for arch, case, seen in self.cases("reset-loop"):
            with self.subTest(arch=arch, case=case.name):
                boots = seen.serial.split("listed=1 ")
                self.assertEqual(len(boots), 5)
                third = "listed=1 ".join(boots[:3]) + "listed=2 " + "listed=1 ".join(boots[3:])
                refused = self.refusal(case, arch, replace(seen, serial=third))
                self.assertEqual(refused, "processors:3:FOS_SMP:start:listed=2")
                twice = replace(seen, serial=seen.serial.replace("online=1 ok", "online=1 ok\r\nFOS_SMP:start x=1 ok", 1))
                self.assertEqual(self.refusal(case, arch, twice), "processors:1:FOS_SMP:start:2_lines")

    def test_the_launch_and_the_disk_have_to_be_those_of_the_case(self) -> None:
        for arch, case, seen in self.cases("idle-off", "idle-off-smp4"):
            with self.subTest(arch=arch, case=case.name):
                for argv in (["-smp", "2"], ["-smp"], ["-smp", "4,maxcpus=8"], ["-smp", "four"], ["-smp", "4", "-smp", "4"],
                             ["-smp", "4"] if case.cpus == 1 else []):
                    refused = self.refusal(case, arch, replace(seen, argv=["qemu", *argv]))
                    self.assertTrue((refused or "").startswith("launched_with:"), (argv, refused))
                for config in ("", seen.config.replace("idle=", "idle=1"), seen.config.replace("example", "another"),
                               seen.config + "idle_defect=spin\n"):
                    self.assertEqual(self.refusal(case, arch, replace(seen, config=config)), "other_config")

    def test_the_guest_has_to_acknowledge_the_rest_that_was_asked_for(self) -> None:
        for arch, case, seen in self.cases("idle-off", "idle-off-smp4"):
            with self.subTest(arch=arch, case=case.name):
                ms = case.idle_ms
                rest = next(line for line in seen.serial.split("\r\n") if line.startswith("FOS_POWER:rest ")) + "\r\n"
                for new, reason in (
                    (rest.replace(f"asked_ms={ms}", "asked_ms=7"), f"rest:asked_ms=7/{ms}"),
                    (rest.replace(" ok", " fail"), "rest:verdict=fail"),
                    (rest.replace(f"asked_ms={ms} ok", "asked_ms=7 fail"), "rest:verdict=fail"),
                    (rest.replace(f"asked_ms={ms} ", ""), f"rest:asked_ms=None/{ms}"),
                    (rest.replace("asked_ms=", "asked_ms=7 asked_ms="), "rest:verdict=malformed"),
                    (rest.replace(" ok", " late=1 ok"), f"rest:asked_ms={ms}/{ms}"),
                    (rest.replace("attempt=frm14-example", "attempt=another"), "foreign_line"),
                    (rest.replace(arch, "riscv64"), "foreign_line"),
                    (rest * 2, "rest:2_lines"),
                    ("", "rest:0_lines"),
                ):
                    self.assertEqual(self.damaged(arch, case, seen, rest, new), reason, new)
                without = seen.serial.replace(rest, "", 1)
                for before, reason in (("FOS_BOOT:ready ", "rest:before_ready"), ("FOS_POWER:end ", "rest:after_the_rest")):
                    moved = replace(seen, serial=without.replace(before, rest + before, 1))
                    self.assertEqual(self.refusal(case, arch, moved), reason)

    def test_the_two_records_of_the_replay_are_refused_and_were_not(self) -> None:
        cases = {case.name: case for case in CASES}
        for arch in MACHINES:
            four, one = example(arch, cases["idle-off-smp4"]), example(arch, cases["idle-off"])
            for name, (start, seen) in replay(four, "frm14-example", one, "frm14-example").items():
                refused = self.refusal(cases["idle-off-smp4"], arch, seen)
                self.assertTrue((refused or "").startswith(start), (arch, name, refused))

    def test_what_was_checked_before_is_still_checked(self) -> None:
        for arch, case, seen in self.cases("idle-off", "idle-off-smp4"):
            with self.subTest(arch=arch, case=case.name):
                used = [(0.0, 1.0), (case.idle_ms / 1000, 1.0 + 0.8 * case.idle_ms / 1000)]
                for change, reason in (
                    ({"rest": used}, "busy_while_idle"), ({"rest": []}, "too_few_samples"),
                    ({"rested_s": 0.5}, "woke_early"), ({"rested_s": None}, "rest_not_seen"),
                    ({"reference": 0.01}, HOST_TOO_BUSY), ({"reference": None}, HOST_TOO_BUSY),
                    ({"returncode": 3}, "qemu_exit:3"), ({"returncode": None, "stop": "cap"}, "stopped_by_harness:cap"),
                    ({"events": []}, "end:[]"),
                ):
                    self.assertEqual(self.refusal(case, arch, replace(seen, **change)), reason)
                self.assertEqual(self.damaged(arch, case, seen, "ignored=1", "ignored=0"), "idle_facts")
                self.assertEqual(self.damaged(arch, case, seen, "halts=7 ", ""), "idle_lines")
                self.assertEqual(self.damaged(arch, case, seen, "want=off", "want=reset"), "end_lines")
        for arch, case, seen in self.cases("reset-loop"):
            with self.subTest(arch=arch, case=case.name):
                self.assertEqual(self.refusal(case, arch, replace(seen, events=seen.events[-1:])), "no_reset")
        for arch, case, seen in self.cases("neg-failed"):
            with self.subTest(arch=arch, case=case.name):
                ready = next(line for line in seen.serial.split("\r\n") if line.startswith("FOS_BOOT:ready "))
                failed = f"FOS_BOOT:ready arch={arch} attempt=frm14-example reason=loaded_refused fail"
                self.assertEqual(self.damaged(arch, case, seen, ready, failed), "not_ready")

    def test_the_config_is_read_from_the_disk_that_qemu_gets(self) -> None:
        # A kernel holds such words too.
        kernel = b"MZ" + b" attempt=".rjust(1022, b"\0") + b"attempt=decoy\n".ljust(512, b"\0")
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as folder:
            for number, config in enumerate(("attempt=a\nidle=3\n", "attempt=a\n")):
                image = Path(folder, f"disk{number}.img")
                drive = ["-drive", f"if=virtio,format=raw,file={image}"]
                frm02.build_fat16_esp_image(image, kernel, b"BOOTX64 EFI", config.encode(), disk_signature=7)
                self.assertEqual(disk_config(["qemu", *drive]), config)
                self.assertEqual(disk_config(["qemu"]), "")
                self.assertEqual(disk_config(["qemu", *drive, *drive]), "")
            whole = image.read_bytes()
            for damaged in (b"", whole[:4096], whole.replace(b"BOOT    CFG", b"BOOT    OLD"),
                            whole.replace(b"FAT16   ", b"FAT32   "),
                            whole.replace(b"..         \x10", b"BOOT    CFG\x20", 1)):
                self.assertNotEqual(damaged, whole)
                image.write_bytes(damaged)
                self.assertEqual(disk_config(["qemu", *drive]), "")

    def test_malformed_idle_fields_zero_window_nan_ref_and_bad_qmp(self) -> None:
        arch, case, seen = self.cases("idle-off")[0]
        self.assertEqual(self.damaged(arch, case, seen, "halts=7", "halts=abc"), "idle_lines")
        self.assertEqual(self.damaged(arch, case, seen, "ignored=1", "ignored=-1"), "idle_lines")
        self.assertEqual(self.refusal(case, arch, replace(seen, rest=[(1.0, 1.0), (1.0, 1.0)])), "too_few_samples")
        self.assertEqual(self.refusal(case, arch, replace(seen, rest=[(1.0, 2.0), (5.0, 1.0)])), "too_few_samples")
        self.assertEqual(self.refusal(case, arch, replace(seen, reference=float("nan"))), HOST_TOO_BUSY)
        a, b = socket.socketpair()
        try:
            ctrl = Control(a)
            b.sendall(b"{not-json\n")
            with self.assertRaises(RuntimeError):
                ctrl.events()
        finally:
            a.close()
            b.close()
        self.assertEqual(missing_image_is_no_pass()["status"], "pass")


def unit_suite() -> dict[str, object]:
    """The judge's own tests, in a process of their own."""
    try:
        run = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), "--unit"], capture_output=True, text=True,
                             timeout=300, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"schema": "fos.frm14.e2e.v3", "case_id": "fos-mtrye-judge-tests", "embedding": "Static",
                "expected": "exit 0", "observed": f"exec_error:{type(exc).__name__}", "status": "fail"}
    ran = re.search(r"^Ran ([1-9][0-9]*) tests? ", run.stderr, re.MULTILINE)
    good = run.returncode == 0 and ran is not None
    return {"schema": "fos.frm14.e2e.v3", "case_id": "fos-mtrye-judge-tests", "embedding": "Static", "expected": "exit 0",
            "observed": f"exit {run.returncode}, {ran[0].strip() if ran else 'no test ran'}",
            "status": "pass" if good else "fail"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    release = "release/fos-boot.efi"
    parser.add_argument("--x86-efi", type=Path, default=ROOT / "target/x86_64-unknown-uefi" / release)
    parser.add_argument("--arm-efi", type=Path, default=ROOT / "target/aarch64-unknown-uefi" / release)
    parser.add_argument("--unit", action="store_true", help="Only test the judge, without a guest")
    parser.add_argument("--only", default="", help="Run the cases whose id contains this text; the run then ends with exit 2")
    parser.add_argument("--jobs", type=int, default=4, help="Guests at a time")
    parser.add_argument("--quiet", type=float, default=30.0, help="Processor seconds without a word after which a guest counts as hung")
    parser.add_argument("--cap", type=float, default=240.0, help="Seconds that one boot may take")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Judge)
        return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1
    if not (math.isfinite(args.quiet) and args.quiet > 0 and math.isfinite(args.cap) and args.cap > 0):
        parser.error("quiet and cap timeouts must be positive finite numbers")

    run_id = uuid.uuid4().hex[:8]
    guests, missing = {}, []
    for arch, image in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
        qemu, firmware = shutil.which(f"qemu-system-{arch}"), lab06.find_edk2_firmware(arch)
        missing += [f"{arch} {what}" for what, there in
                    (("image", image.is_file()), ("qemu", qemu), ("firmware", firmware)) if not there]
        guests[arch] = {"image": image, "qemu": qemu, "firmware": firmware}
    cases = [(case, arch) for arch in MACHINES for case in CASES if args.only in f"{arch}-{case.name}"]
    # Two replays for each architecture, the missing image and the judge's tests.
    total = len(MACHINES) * (len(CASES) + 2) + 2
    summary = {"schema": "fos.frm14.e2e.summary.v3", "run_id": run_id, "tree": frm02.current_git_tree() or "unbound",
               "expected": total}
    if missing or not cases:
        print(json.dumps({**summary, "status": "did_not_run", "missing": missing, "passed": 0, "failed": 0,
                          "unrun": total, "exit_code": 2}, sort_keys=True))
        return 2
    for arch, guest in guests.items():
        info, _, _ = frm01.staging_inputs(arch)
        guest.update(efi=guest["image"].read_bytes(), wire=frm01.encode_boot_info(info))
        summary[f"{arch}_efi_sha256"] = hashlib.sha256(guest["efi"]).hexdigest()

    work = Path(tempfile.mkdtemp(prefix=f"frm14-{run_id}-", dir=os.environ.get("BIG_SCRATCH") or None))
    records: dict[tuple[str, str], Seen] = {}
    with ThreadPoolExecutor(max(args.jobs, 1)) as pool:
        events = list(pool.map(lambda job: run_case(*job, guests[job[1]], run_id, work, args, records), cases))
    if not args.only:
        for arch in MACHINES:
            events += replayed(arch, events, records, run_id)
        events += [missing_image_is_no_pass(), unit_suite()]
    with (work / "events.jsonl").open("w", encoding="utf-8") as out:
        for step, event in enumerate(events, 1):
            out.write(json.dumps({**event, "step": step}, sort_keys=True) + "\n")
    for event in events:
        shown = {key: event[key] for key in ("resets", "boots", "idle_share", "reference_share", "wall_idle_s", "boot_refused") if key in event}
        print(f"{event['status']:4} {event['case_id']}: {event['observed']} {shown}", file=sys.stderr)
    passed = sum(event["status"] == "pass" for event in events)
    failed = sum(event["status"] == "fail" for event in events)
    code = 1 if failed else 0 if passed == total else 2
    print(json.dumps({**summary, "status": {0: "passed", 1: "failed", 2: "incomplete"}[code], "passed": passed,
                      "failed": failed, "unrun": total - passed - failed, "events_path": str(work / "events.jsonl"),
                      "replay_cmd": shlex.join(["python3", "-IB", "scripts/test_frm14_e2e.py", "--x86-efi", str(args.x86_efi),
                                                "--arm-efi", str(args.arm_efi)]), "exit_code": code}, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
