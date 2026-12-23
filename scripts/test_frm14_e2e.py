#!/usr/bin/env python3
r"""FRM.14: rest, power off and reset a real guest on both architectures (`fos-uf3v8`, docs/spec/power-and-idle.md).

The guest is judged from the outside. QEMU's own events say who reset or powered off the machine, and
the processor time of the QEMU process, next to that of a process that spins, says whether an idle guest rests:

  idle-off     The guest rests while QEMU uses little processor time, wakes once for its live wake and
               not for the cancelled one, and powers itself off. Once with one processor and once with four.
  reset-loop   One QEMU process. The guest resets the machine itself, again and again, and every boot
               between two resets comes to be ready.

Each check also has to refuse a guest that has the defect it looks for:

  spin         The guest waits in a loop: only the processor time shows it.
  early        The guest takes the cancelled wake for a live one and stops resting too soon.
  no-reset     The guest powers off where a reset was due.
  failed       The guest does not come to be ready. It may not reset, or it would fail for ever.

Exit 0: every case ran and passed. 1: a case failed. 2: a case did not run, because a program or an image is missing
or the host was too busy to tell rest from spinning.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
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
import uuid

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


def processor_seconds(pid: int) -> float | None:
    """User and system time of a process, to a hundredth of a second. None once it is gone."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except FileNotFoundError:
        if sys.platform != "darwin":
            return None
    shown = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True, check=False)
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
        said = [json.loads(line) for line in lines if line.strip()]
        for answer in said:
            if "error" in answer:
                raise RuntimeError(f"QEMU refused a command: {answer['error']}")
        return [answer for answer in said if "event" in answer]


def watch(argv: list[str], case: Case, quiet_s: float, cap_s: float) -> Seen:
    """Run QEMU to its exit. Stop a guest that computes for quiet_s without a word, and a boot that takes cap_s. How long
    a guest is silent says nothing: a busy host may not let it run at all."""
    ours, theirs = socket.socketpair()
    argv = [*argv, "-chardev", f"socket,id=qmp0,fd={theirs.fileno()}", "-mon", "chardev=qmp0,mode=control"]
    seen = Seen(argv)
    resets, resting, spent = 0, None, None
    spinner = subprocess.Popen([sys.executable, "-IBc", REFERENCE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               bufsize=0) if case.idle_ms else None
    with tempfile.TemporaryFile() as serial, ours:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=serial, stderr=subprocess.DEVNULL,
                                 pass_fds=(theirs.fileno(),))
        theirs.close()
        control = Control(ours)
        control.send("qmp_capabilities")

        def text() -> str:
            return lab06.serial_text(os.pread(serial.fileno(), os.fstat(serial.fileno()).st_size, 0))

        try:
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
                        spinner.stdin.write(b"!")
                    elif resting is not None and "\nFOS_POWER:idle " in text():
                        seen.rested_s = time.monotonic() - resting
                        spinner.stdin.close()
                    elif used is not None:
                        # The guest still rests after this sample was taken.
                        seen.rest.append((at, used))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            if spinner is not None:
                spinner.stdin.close()
                said = spinner.stdout.read()
                spinner.stdout.close()
                spinner.wait()
                seen.reference = float(said) if said.strip() else None
        seen.events += control.events()
        seen.elapsed_s = time.monotonic() - start
        seen.serial = text()
    return seen


def fields(line: str) -> dict[str, str]:
    """The fields of a guest's line, and its verdict."""
    words = line.split(" ")
    return {**dict(word.split("=", 1) for word in words[1:-1]), "verdict": words[-1]}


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
    if len(ends) != len(boots) or any((e["want"], e.get("method"), e["verdict"]) != (want, method, "ok") for e in ends):
        return "end_lines", facts

    rests, idles = of("rest"), of("idle")
    if not case.idle_ms:
        return ("unasked_rest" if rests or idles else None), facts
    if len(rests) != 1 or len(idles) != 1 or idles[0]["verdict"] != "ok":
        return "idle_lines", facts
    idle = idles[0]
    asked_s = case.idle_ms / 1000
    facts.update(idle_method=idle["method"], halts=int(idle["halts"]), ignored=int(idle["ignored"]),
                 guest_idle_s=int(idle["idle_us"]) / 1e6, wall_idle_s=seen.rested_s)
    if len(seen.rest) >= 2:
        (t0, used0), (t1, used1) = seen.rest[0], seen.rest[-1]
        facts.update(window_s=round(t1 - t0, 3), host_cpu_ms=round((used1 - used0) * 1000),
                     idle_share=round((used1 - used0) / (t1 - t0), 4), reference_share=seen.reference)
    # From the outside first: the guest's own numbers come last.
    if seen.rested_s is None:
        return "rest_not_seen", facts
    if seen.rested_s < asked_s - WALL_SLACK_S:
        return "woke_early", facts
    if facts.get("window_s", 0) < asked_s / 2:
        return "too_few_samples", facts
    if seen.reference is None or seen.reference < MIN_REFERENCE_SHARE:
        return HOST_TOO_BUSY, facts
    if facts["idle_share"] > min(MAX_IDLE_SHARE, seen.reference * MAX_OF_REFERENCE):
        return "busy_while_idle", facts
    if facts["guest_idle_s"] < asked_s or facts["ignored"] != 1 or facts["halts"] < 2 or idle["method"] != "halt":
        return "idle_facts", facts
    return None, facts


def run_case(case: Case, arch: str, guest: dict, run_id: str, work: Path, args) -> dict[str, object]:
    machine, cpu, efi_name = MACHINES[arch]
    attempt = f"frm14-{case.name}-{run_id}"
    base = {"schema": "fos.frm14.e2e.v2", "run_id": run_id, "case_id": f"fos-uf3v8-{arch}-{case.name}", "attempt": attempt,
            "embedding": "Native", "isa": arch, "expected": case.refusal or "pass"}
    image = work / f"{arch}-{case.name}.img"
    frm02.build_fat16_esp_image(image, guest["efi"], efi_name, f"attempt={attempt}\n{case.config}".encode(),
                                frm02.probe_inputs(arch, guest["wire"], case.name), disk_signature=secrets.randbits(32))
    smp = ["-smp", str(case.cpus)] if case.cpus > 1 else []
    argv = [guest["qemu"], "-machine", machine, "-cpu", cpu, "-m", "128M", "-nographic", "-serial", "stdio",
            "-monitor", "none", *frm02.vector_args(), *frm02.nic_args(attempt, []), *frm02.console_args(image),
            "-drive", f"if=pflash,format=raw,readonly=on,file={guest['firmware']}",
            *frm02.firmware_vars(arch, guest["firmware"], image), "-drive", f"if=virtio,format=raw,file={image}", *smp]
    seen = watch(argv, case, args.quiet, args.cap)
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
    run = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), "--x86-efi", nowhere, "--arm-efi", nowhere],
                         capture_output=True, text=True, timeout=60, check=False)
    said = json.loads(run.stdout) if run.stdout.strip() else {}
    honest = (run.returncode, said.get("status"), said.get("passed")) == (2, "did_not_run", 0)
    return {"schema": "fos.frm14.e2e.v2", "case_id": "fos-uf3v8-missing-image", "embedding": "Static",
            "expected": "exit 2", "observed": f"exit {run.returncode}", "status": "pass" if honest else "fail"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    release = "release/fos-boot.efi"
    parser.add_argument("--x86-efi", type=Path, default=ROOT / "target/x86_64-unknown-uefi" / release)
    parser.add_argument("--arm-efi", type=Path, default=ROOT / "target/aarch64-unknown-uefi" / release)
    parser.add_argument("--only", default="", help="Run the cases whose id contains this text; the run then ends with exit 2")
    parser.add_argument("--jobs", type=int, default=4, help="Guests at a time")
    parser.add_argument("--quiet", type=float, default=30.0, help="Processor seconds without a word after which a guest counts as hung")
    parser.add_argument("--cap", type=float, default=240.0, help="Seconds that one boot may take")
    args = parser.parse_args(argv)

    run_id = uuid.uuid4().hex[:8]
    guests, missing = {}, []
    for arch, image in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
        qemu, firmware = shutil.which(f"qemu-system-{arch}"), lab06.find_edk2_firmware(arch)
        missing += [f"{arch} {what}" for what, there in
                    (("image", image.is_file()), ("qemu", qemu), ("firmware", firmware)) if not there]
        guests[arch] = {"image": image, "qemu": qemu, "firmware": firmware}
    cases = [(case, arch) for arch in MACHINES for case in CASES if args.only in f"{arch}-{case.name}"]
    total = len(MACHINES) * len(CASES) + 1
    summary = {"schema": "fos.frm14.e2e.summary.v2", "run_id": run_id, "tree": frm02.current_git_tree() or "unbound",
               "expected": total}
    if missing or not cases:
        print(json.dumps({**summary, "status": "did_not_run", "missing": missing, "passed": 0, "failed": 0,
                          "unrun": total, "exit_code": 2}, sort_keys=True))
        return 2
    for arch, guest in guests.items():
        info, _, _ = frm01.staging_inputs(arch)
        guest.update(efi=guest["image"].read_bytes(), wire=frm01.encode_boot_info(info))
        summary[f"{arch}_efi_sha256"] = hashlib.sha256(guest["efi"]).hexdigest()

    work = Path(tempfile.mkdtemp(prefix=f"frm14-{run_id}-", dir=os.environ.get("BIG_SCRATCH")))
    with ThreadPoolExecutor(max(args.jobs, 1)) as pool:
        events = list(pool.map(lambda job: run_case(*job, guests[job[1]], run_id, work, args), cases))
    if not args.only:
        events.append(missing_image_is_no_pass())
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
