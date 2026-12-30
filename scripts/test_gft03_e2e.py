#!/usr/bin/env python3
"""GFT.03 G1 (`fos-lu7j1` / `fos-5tj1`) integrated E2E harness for Tier 0 Linux syscalls:
- `fos-kbxa`: unfiltered call outside every tier -> -ENOSYS + gap record naming ISA & syscall nr
- `fos-6nzp`: exit launch leader while child holds pipe -> report surviving child & keep OFD usable
- `fos-8sgz`: reuse fd number after closing watched endpoint -> zero old readiness on replacement
- `fos-onbj`: dirty then MADV_DONTNEED private anon page -> refaulted zeroes & neighbor untouched
- `fos-tak1`: shell pipeline through fork/exec/wait4 -> each child's exit status reaped exactly once
- `fos-m9w0`: interrupt timed wait with signal -> -EINTR, exact remaining time, saved & restored frame
- `fos-pi9y`: TCGETS & TIOCGWINSZ on console; identical gateway address admits Hybrid only (refuses PureLinux)
- `fos-0wt7`: producer exit after passing locked descriptor -> POSIX vs OFD lock matrix & nested epoll HUP

Use Python 3.11+ and either the compiled region binary or signed guest inputs.
  python3 -IB scripts/test_gft03_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_gft03_e2e.py --image-tool fos-image --efi-x86_64 x.efi --efi-aarch64 a.efi
The signed producer-exit check is separate from the eight simulated cases.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import struct
import sys
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-kbxa-raw-trap-enosys-and-gap-record", "fos-kbxa"),
    ("fos-6nzp-leader-exit-surviving-child-and-pipe-lifetime", "fos-6nzp"),
    ("fos-8sgz-fd-reuse-prevents-stale-watch-readiness", "fos-8sgz"),
    ("fos-onbj-private-anon-madv-dontneed-zero-refault", "fos-onbj"),
    ("fos-tak1-fork-exec-wait4-pipeline-reaped-once", "fos-tak1"),
    ("fos-m9w0-signal-interrupts-timed-wait-eintr-and-sigreturn", "fos-m9w0"),
    ("fos-pi9y-console-ioctls-and-hybrid-only-gateway", "fos-pi9y"),
    ("fos-0wt7-producer-exit-lock-matrix-and-nested-readiness", "fos-0wt7"),
)


def lifetime_program(arch, registry):
    """One supervisor collects fixed-width observations from the producer and its surviving child."""
    import test_tier0_e2e as tier

    t = tier.Table(arch, registry)
    t.row = t.rows["launch"] = ([], [])
    observations = []

    def pipe():
        pair = t.data(size=8)
        t.call("pipe2", pair, 0)
        return t.halves(pair)

    rx, tx = pipe()
    released = pipe()

    def report(label, at, want):
        observations.append((label, want))
        t.call("write", tx, at, len(want))

    def observe(label, want, name, *args):
        call = t.call(name, *args)
        report(label, tier.At(call, tier.RESULT), struct.pack("<q", want))
        return call

    def producer():
        t.close(rx, released[1])
        path = t.text("/dev/shm/lock")
        file = observe("open", 3, "openat", t.AT_FDCWD, path, t.O_RDWR | t.O_CREAT | t.O_EXCL, 0o600)
        copy = observe("dup", 6, "dup", file)
        other = observe("another open", 7, "openat", t.AT_FDCWD, path, t.O_RDWR, 0)
        data, down, up = pipe(), pipe(), pipe()
        inner = observe("create inner", 14, "epoll_create1", 0)
        outer = observe("create outer", 15, "epoll_create1", 0)
        layout = struct.Struct("<IQ" if t.x86 else "<I4xQ")

        def add(label, answer, group, fd, bits, tag):
            event = t.data(layout.pack(bits, tag))
            observe(label, answer, "epoll_ctl", group, t.EPOLL_CTL_ADD, fd, event)

        def wait(label, group, ready, tag=0):
            size = layout.size * 2
            sentinel = b"\xa5" * size
            events = t.data(sentinel)
            observe(label, int(bool(ready)), "epoll_pwait", group, events, 2, 0, 0, 8)
            want = bytearray(sentinel)
            if ready:
                struct.pack_into("<I", want, 0, ready)
                struct.pack_into("<Q", want, layout.size - 8, tag)
            report(label + " bytes", events, bytes(want))

        def request(fd, offset):
            lock = bytearray(t.FLOCK_BYTES)
            struct.pack_into("<h", lock, t.L_TYPE, t.F_WRLCK)
            struct.pack_into("<h", lock, t.L_WHENCE, t.SEEK_SET)
            struct.pack_into("<q", lock, t.L_START, offset)
            struct.pack_into("<q", lock, t.L_LEN, 1)
            cmd = t.F_OFD_SETLK if offset == 1 else t.F_SETLK
            return "fcntl", fd, cmd, t.data(bytes(lock))

        def record(label, fd, offset, want):
            observe(label, want, *request(fd, offset))

        def locks(stage, fd, process, opening):
            record(stage + " POSIX", fd, 0, process)
            record(stage + " OFD", fd, 1, opening)
            observe(stage + " flock", opening, "flock", fd, t.LOCK_EX | t.LOCK_NB)

        def send(pipe, byte):
            t.call("write", pipe[1], t.data(byte), 1)

        def receive(label, pipe, byte):
            buf = t.data(b"\xa5")
            observe(label, len(byte), "read", pipe[0], buf, 1)
            report(label + " byte", buf, byte or b"\xa5")

        add("watch pipe", 0, inner, data[0], t.POLLIN | t.EPOLLET | t.EPOLLONESHOT, 0xdeadbeef12345678)
        add("watch inner", 0, outer, inner, t.POLLIN, 0x1020304050607080)
        add("reject cycle", -t.ELOOP, inner, outer, t.POLLIN, 1)
        locks("acquire", file, 0, 0)

        def child():
            t.close(copy, down[1], up[0], data[1])
            wait("before", outer, 0)
            locks("inherited", other, -t.EAGAIN, -t.EAGAIN)
            send(up, b"1")
            for step in ("close duplicate", "second process lock"):
                reply = t.data(b"\xa5" * 8)
                observe(step + " response", 8, "read", down[0], reply, 8)
                report(step, reply, bytes(8))
            locks("duplicate gone", other, 0, -t.EAGAIN)
            record("parent alive", other, 2, -t.EAGAIN)
            send(up, b"2")
            # EOF on one pipe does not order the final close of another.
            # Wait for the supervisor to reap the producer before sampling
            # its locks and the one-shot data event.
            receive("reaped", released, b"R")
            receive("parent exit", down, b"")
            record("parent gone", other, 2, 0)
            locks("survivor", other, 0, -t.EAGAIN)
            wait("nested", outer, t.POLLIN, 0x1020304050607080)
            wait("inner", inner, t.POLLIN | t.POLLHUP, 0xdeadbeef12345678)
            wait("spent", inner, 0)
            wait("outer drained", outer, 0)
            receive("producer data", data, b"P")
            receive("EOF", data, b"")
            observe("last reader", 0, "close", data[0])
            wait("reader gone", inner, 0)
            observe("close inner", 0, "close", inner)
            wait("inner gone", outer, 0)
            observe("final close", 0, "close", file)
            locks("released", other, 0, 0)

        t.child(child)
        t.close(down[0], up[1])
        t.call("read", up[0], t.spare(1), 1)
        closed = t.call("close", copy)
        locked = t.call(*request(file, 2))
        for rec in (closed, locked):
            t.call("write", down[1], tier.At(rec, tier.RESULT), 8)
        t.call("read", up[0], t.spare(1), 1)
        send(data, b"P")

    parent = t.child(producer)
    t.close(tx, released[0])
    t.reap(parent)
    t.call("write", released[1], t.data(b"R"), 1)
    t.close(released[1])
    for label, want in observations:
        if label in t.rows:
            raise ValueError("duplicate lifetime observation")
        t.row = t.rows[label] = ([], [])
        t.call("read", rx, t.out(len(want), fill=b"\xcc" * len(want)), len(want))
    t.row = t.rows["end"] = ([], [])
    t.call("read", rx, t.out(1, fill=b"\xcc"), 1)
    t.close(rx)
    return tier.emit(t, tier.CODE[arch]), observations


MODEL_ROWS = {
    "fos-kbxa": dict(enosys_returned=True, gap_recorded_x86=True, gap_recorded_arm=True),
    "fos-6nzp": dict(surviving_children=1, pipe_usable_after_leader_exit=True, eof_after_final_close=True),
    "fos-8sgz": dict(fd_reused_exact=True, stale_readiness_blocked=True),
    "fos-onbj": dict(discarded_refaulted_zero=True, neighbor_untouched=True),
    "fos-tak1": dict(stage1_reaped_once=True, stage2_reaped_once=True, second_wait_echild=True),
    "fos-m9w0": dict(eintr_returned=True, remaining_ms=380, frame_restored=True),
    "fos-pi9y": dict(tcgets_ok=True, winsize_ok=True, non_tty_enotty=True,
                    pure_linux_refused=True, hybrid_admitted=True),
    "fos-0wt7": dict(posix_dropped_on_dup_close=True, ofd_survived_dup_close=True,
                    ofd_dropped_on_final_close=True, nested_hup_propagated=True),
}


def model_inputs(case, unit):
    return dict(MODEL_ROWS[unit], case=case, unit=unit, status="passed")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r}")


def model_mismatch(out: bytes, expected: dict[str, Any]) -> str | None:
    from test_tier0_e2e import unique_fields

    try:
        actual = json.loads(
            out.decode("utf-8"),
            object_pairs_hook=unique_fields,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(actual, dict) or actual.keys() != expected.keys():
            return "wrong fields"
        # Compare the JSON types even inside arrays. False and 0 compare
        # equal as Python values, as do 0.0 and 0.
        for name, wanted in expected.items():
            if (
                json.dumps(actual[name], sort_keys=True, allow_nan=False)
                != json.dumps(wanted, sort_keys=True, allow_nan=False)
            ):
                return f"wrong {name}"
    except (ValueError, RecursionError):
        return "invalid JSON"
    return None


def model_attempt(binary: Path, group: str, expected: dict[str, Any], timeout: float) -> dict[str, Any]:
    canary = f"CANARY_{group.upper()}_" + uuid.uuid4().hex
    t0 = time.monotonic()
    status, reason, leaked = "failed", None, False
    try:
        if not binary.is_file():
            raise FileNotFoundError
        proc = subprocess.run(
            [str(binary), group, expected["case"]], cwd=str(ROOT), capture_output=True,
            env={**os.environ, f"FOS_{group.upper()}_CANARY": canary}, check=False, timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        leaked = any(canary.encode() in (part or b"") for part in (error.stdout, error.stderr))
        if leaked:
            reason = "canary leaked"
        else:
            status, reason = "did-not-run", "timeout"
    except OSError:
        status, reason = "did-not-run", "binary unavailable"
    else:
        leaked = canary.encode() in proc.stdout or canary.encode() in proc.stderr
        if leaked:
            reason = "canary leaked"
        elif proc.returncode:
            reason = f"exit {proc.returncode}"
        elif proc.stderr:
            reason = "unexpected stderr"
        else:
            reason = model_mismatch(proc.stdout, expected)
            if reason is None:
                status = "passed"
    return dict(status=status, first_divergence=reason, leaked_canary=leaked,
                elapsed_ms=int((time.monotonic() - t0) * 1000))


def run_models(binary: Path, timeout: float, group, cases, units, inputs) -> int:
    """Run the region CLI twice per fixture. Only return trusted field names and checked values."""
    from test_tier0_e2e import binary_digest, source_tree

    run = f"{group}-{uuid.uuid4().hex[:10]}"
    paths = ("scripts/test_gft03_e2e.py", "crates/nucleus/fos-nucleus-region",
             "registries/linux_abi_constants.json")
    if group != "gft03":
        paths += (f"scripts/test_{group}_e2e.py",)
    tree = source_tree(*paths)
    program = binary_digest(binary)
    events = []
    for step, (case, unit) in enumerate(cases, 1):
        event = dict(run=run, step=step, case=case, unit=unit, evidence_class="Simulated",
                     target="fos-nucleus-region", replay_cmd=f"fos-nucleus-region {group} {case}")
        events.append(event)
        if tree == "unbound" or program is None:
            reason = "missing source binding" if tree == "unbound" else "binary unavailable"
            event.update(status="did-not-run", first_divergence=reason,
                         attempts=[], elapsed_ms=0, leaked_canary=False)
            continue
        try:
            expected = inputs(case, unit)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            event.update(status="did-not-run", first_divergence="unavailable fixture",
                         attempts=[], elapsed_ms=0, leaked_canary=False)
            continue
        attempts = [dict(model_attempt(binary, group, expected, timeout), attempt=n) for n in (1, 2)]
        states = {a["status"] for a in attempts}
        status = "failed" if "failed" in states else "did-not-run" if "did-not-run" in states else "passed"
        reason = next((a["first_divergence"] for a in attempts if a["status"] == status), None)
        if binary_digest(binary) != program:
            status, reason = "failed", "binary changed during replay"
        event.update(status=status, first_divergence=reason, attempts=attempts, expected=expected,
                     fixture=digest(json.dumps(expected, sort_keys=True, allow_nan=False).encode()),
                     elapsed_ms=sum(a["elapsed_ms"] for a in attempts),
                     leaked_canary=any(a["leaked_canary"] for a in attempts))
        if status == "passed":
            event["verified"] = expected
    if tree != "unbound" and source_tree(*paths) != tree:
        for event in events:
            if event["status"] == "passed":
                event.update(status="failed", first_divergence="source changed during replay")
                event.pop("verified")
    counts = Counter(e["status"] for e in events)
    seen = Counter(e["unit"] for e in events)
    names = Counter(e["case"] for e in events)
    missing = sorted(units - seen.keys())
    unexpected = sorted(seen.keys() - units)
    duplicates = sorted(k for rows in (seen, names) for k, n in rows.items() if n > 1)
    exact = bool(units) and not (missing or unexpected or duplicates)
    status = "failed" if not exact or counts["failed"] else "did-not-run" if counts["did-not-run"] else "passed"
    print(json.dumps(dict(run=run, tree=tree, binary_sha256=program,
                          evidence_class="Simulated", status=status, events=events,
                          missing=missing, unexpected=unexpected, duplicates=duplicates,
                          cases_total=len(units), cases_passed=counts["passed"], cases_failed=counts["failed"],
                          cases_missing=counts["did-not-run"] + len(missing)), indent=2, sort_keys=True))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[status]


# Linux 6.12.121-0-virt. SHA-256 of ELF, initial ext4, two raw files,
# decoded answers and PID-normalized bytes. See docs/spec/graft-tier0.md.
LINUX_LIFETIME = {
    "x86_64": (
        "60b31c60b3f1c5a18d91d8629cbaa5fb4989c69e1c6d0d9873585b4c427b4170",
        "4f5967a66032e6556cce951e65d3fea88a64b2671ff865a97916baa0d615c328",
        "20362a99c4931806bb68d5474d252277f84e4bff8b4768bdd7bfc69bfd3e0d3e",
        "32661c49e2727270eb0459f940a4590327ff0f649f7eb6222437fe4d451ae64c",
        "c5aafa725d5cec8801ee0381dee98b591dc1f01709633c6a51cf5112f31746a9",
        "ff55e1eaac3fd48b0b059a53838ba213ffde3524c0fc635ddb26cbf6d5937c4f",
    ),
    "aarch64": (
        "de4c1efe06baa7305e5b9456f1c324e310825608361b969ab16e7d3106e55858",
        "00985439447aecf8d221e58c950f53bba1580ccd5297adb682f79113823e7d8f",
        "2b26d7898a350fda0bc84a725cf00488c453f1a77f58416fa2a068919904fc6b",
        "9e78209c96165dbd1f241dee2118bb0e64afb91c39dad66d7a04c66a3a899381",
        "13acd7560ca5654d8d0533460142c28f7e2c9a6a5aec5be1ada5b34664015d38",
        "2f584408dc569cf8e38913bfe961db5a74d09edb0499edf82317df8d51565478",
    ),
}


class LifetimeMismatch(ValueError):
    """Only runner-owned diagnostics may enter the report."""


class ChangedInputs(LifetimeMismatch):
    """The files are not those of this tree. No slow disk excuses that."""


def answers_digest(answers):
    return digest(json.dumps(answers, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def lifetime_inputs(arch):
    import test_tier0_e2e as tier

    program, fields = lifetime_program(arch, tier.registry())
    expected = {"launch": [[0, 0, 1, 0, 0, 1, 1, 0], [""]]}
    for name, answer in fields:
        expected[name] = [[len(answer)], [answer.rstrip(b"\0").hex()]]
    expected["end"] = [[0, 0], ["cc"]]
    elf, volume, _, _, answers, _ = LINUX_LIFETIME[arch]
    if (digest(program.elf) != elf or answers_digest(expected) != answers or len(fields) != 54
            or list(expected) != list(program.table.rows) or len(expected) != 56):
        raise LifetimeMismatch("changed Linux lifetime fixture")
    return program, expected, dict(program_sha256=elf, volume_sha256=volume)


def check_lifetime_answers(program, expected, raw):
    import test_tier0_e2e as tier

    arch = program.table.arch
    actual = tier.answers(program, raw)
    if (list(actual) != list(expected) or len(actual) != 56
            or answers_digest(expected) != LINUX_LIFETIME[arch][4]):
        raise LifetimeMismatch("missing or changed lifetime rows")
    for name, row in program.table.rows.items():
        if defect := tier.difference(row, expected[name], actual[name]):
            raise LifetimeMismatch(f"{name} {defect.partition(':')[0]}")
    # The only variable bytes are the PID from clone and its return
    # from wait4. Check the relation before normalizing either word.
    fork, reap = (rec for rec in program.table.main if rec.name in ("clone", "wait4"))
    pid = tier.signed(raw, fork.at + tier.RESULT)
    if not 1 < pid <= 0x7fffffff or tier.signed(raw, reap.at + tier.RESULT) != pid:
        raise LifetimeMismatch("invalid producer or wait4 PID")
    normalized = bytearray(raw)
    for rec in (fork, reap):
        struct.pack_into("<Q", normalized, rec.at + tier.RESULT - tier.TABLE_AT, 1)
    if digest(normalized) != LINUX_LIFETIME[arch][5]:
        raise LifetimeMismatch("unexpected change to the lifetime table")
    return dict(answers_sha256=answers_digest(actual), table_sha256=digest(normalized),
                returns=sum(len(r) for r, _ in actual.values()), buffers=sum(len(b) for _, b in actual.values()),
                file_bytes=len(raw), file_sha256=digest(raw))


def lifetime_disk(before, after):
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel

    volume = rel.ext4_place(before)
    entries = rel.ext4_tree(after[volume])
    output = entries.pop("t0.out", None)
    if (entries != rel.ext4_tree(before[volume]) or output is None
            or output.mode != 0o100644 or output.links != 1):
        raise LifetimeMismatch("changed volume or missing lifetime table")
    disk = bytearray(rel.audited(before, ((1, 1, 0, b"t0.out"),)))
    disk[volume] = after[volume]
    wanted = frame.written_image(bytes(disk))
    if after != wanted or len(rel.audit_log(after)) != 1:
        raise LifetimeMismatch("wrong boot journal, audit or non-volume writes")
    return output.data, digest(wanted)


def run_lifetime(tool, efi, event, timeout):
    import test_rel01_e2e as rel
    import test_tier0_e2e as tier

    arch = event["arch"]
    program, expected, plan = lifetime_inputs(arch)
    sample = dict(arch=arch, attempt=event["attempt"], case="dev-linux")
    event.update(builder_sha256=tier.binary_digest(tool), launch=tier.PROGRAM_PATH,
                 linux_raw_sha256=LINUX_LIFETIME[arch][2:4],
                 linux_answers_sha256=LINUX_LIFETIME[arch][4], linux_table_sha256=LINUX_LIFETIME[arch][5])
    if not event["builder_sha256"] or not efi or not efi.is_file():
        raise FileNotFoundError
    try:
        disk = tier.signed_guest(tool, efi, sample, program.elf, timeout, (tier.PROGRAM_PATH, ()),
                                 [], tier.DONE, plan["volume_sha256"])
    finally:
        # The signer and QEMU retain local paths and invocation details.
        # Only the identified inputs and results belong in the transcript.
        for key in ("efi_sha256", "program_sha256", "volume_sha256", "before_sha256", "after_sha256",
                    "stop", "returncode", "firmware_sha256", "vars_template_sha256", "selector_sha256",
                    "host_checks", "held_ms"):
            if key in sample:
                event[key] = sample[key]
    if disk is None:
        raise FileNotFoundError
    before, after, result = disk
    if (digest(before) != event["before_sha256"] or digest(after) != event["after_sha256"]
            or digest(before[rel.ext4_place(before)]) != plan["volume_sha256"]):
        raise LifetimeMismatch("different disk at verification")
    console = tier.program_payload(event, result, rel.program_facts(program.elf), plan, tier.PROGRAM_PATH)
    if console != tier.DONE:
        raise LifetimeMismatch("missing or unexpected console output")
    raw, wanted = lifetime_disk(before, after)
    event.update(console_sha256=digest(console), expected_disk_sha256=wanted, audit_count=1)
    event.update(check_lifetime_answers(program, expected, raw))


def check_lifetime_terminal(arch, event):
    import test_tier0_e2e as tier

    elf, volume, a, b, answers, table = LINUX_LIFETIME[arch]
    for name in ("efi", "builder", "firmware", "vars_template", "selector", "before", "after", "file"):
        value = event.get(name + "_sha256")
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value) or value == "0" * 64:
            raise LifetimeMismatch(f"missing or invalid {name} digest")
    if (event.get("host_checks") != ["reject-missing-pin", "repeat-build", "verify", "reject-wrong-pin",
                                    "reject-changed-esp", "verify-after-shutdown"]
            or event.get("arch") != arch or event.get("launch") != tier.PROGRAM_PATH
            or event.get("program_sha256") != elf or event.get("volume_sha256") != volume
            or event.get("stop") != "exit" or event.get("console_sha256") != digest(tier.DONE)
            or event.get("expected_disk_sha256") != event["after_sha256"]):
        raise LifetimeMismatch("incomplete verified lifetime boot")
    if (tuple(event.get("linux_raw_sha256", ())) != (a, b)
            or event.get("linux_answers_sha256") != answers or event.get("answers_sha256") != answers
            or event.get("linux_table_sha256") != table or event.get("table_sha256") != table):
        raise LifetimeMismatch("missing or conflicting Linux observation")
    for key, want in dict(returncode=0, audit_count=1, file_bytes=21824, returns=64, buffers=56).items():
        if type(event.get(key)) is not int or event[key] != want:
            raise LifetimeMismatch(f"missing or wrong {key}")


def native(tool, images, timeout):
    from test_tier0_e2e import NativeInputs, wrong

    inputs = NativeInputs(tool, images, "scripts/test_gft03_e2e.py")
    tree = inputs.tree
    run = f"gft03-{uuid.uuid4().hex[:10]}"
    events = []
    for arch, efi in images.items():
        replay = f"python3 -IB scripts/test_gft03_e2e.py --image-tool fos-image --efi-{arch} {arch}.efi --timeout {timeout}"
        event = dict(arch=arch, unit="fos-0wt7", case="producer-exit", run=run, step=len(events) + 1,
                     attempt=f"{run}-{arch}-lifetime", evidence_class="Native", target="fos-boot",
                     replay_cmd=replay, status="failed", first_divergence=None)
        events.append(event)
        began, changed = time.monotonic(), False
        try:
            if tree == "unbound":
                raise FileNotFoundError
            run_lifetime(tool, efi, event, timeout)
            check_lifetime_terminal(arch, event)
            if not inputs.matches(arch, event):
                raise ChangedInputs("source, builder or EFI changed during observation")
        except FileNotFoundError:
            event.update(status="did-not-run", first_divergence="missing input or guest")
        except subprocess.TimeoutExpired:
            event.update(status="did-not-run", first_divergence="timeout")
        except LifetimeMismatch as exc:
            event["first_divergence"], changed = str(exc), isinstance(exc, ChangedInputs)
        except (OSError, KeyError, TypeError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            event["first_divergence"] = type(exc).__name__
        else:
            event["status"] = "passed"
        if event["status"] == "failed" and not changed:
            end = wrong(event, event["first_divergence"])
            event.update(status=end["status"], first_divergence=end["detail"])
        event["elapsed_ms"] = int((time.monotonic() - began) * 1000)
    counts = Counter(e["status"] for e in events)
    seen = [e["arch"] for e in events]
    if counts["failed"] or seen != list(images) or len(set(seen)) != len(seen):
        status = "failed"
    else:
        status = "passed" if images and counts["passed"] == len(images) else "did-not-run"
    print(json.dumps(dict(run=run, tree=tree, evidence_class="Native", status=status, events=events,
                          cases_total=len(images), cases_passed=counts["passed"], cases_failed=counts["failed"],
                          cases_missing=counts["did-not-run"]), indent=2, sort_keys=True))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[status]


class Gft03UnitTests(unittest.TestCase):
    def test_model_mismatch_and_lifetime_terminal_controls(self) -> None:
        exp = model_inputs("fos-kbxa-raw-trap-enosys-and-gap-record", "fos-kbxa")
        self.assertIsNone(model_mismatch(json.dumps(exp).encode("utf-8"), exp))
        # Reject duplicate keys, NaN constants, and bool/int type confusion.
        self.assertEqual(model_mismatch(b'{"case":"a","case":"b"}', exp), "invalid JSON")
        self.assertEqual(model_mismatch(b'{"remaining_ms":NaN}', {"remaining_ms": 1}), "invalid JSON")
        self.assertEqual(model_mismatch(json.dumps({"n": True}).encode(), {"n": 1}), "wrong n")
        # Nested dict key order must compare canonically.
        self.assertIsNone(model_mismatch(b'{"m":{"b":2,"a":1}}', {"m": {"a": 1, "b": 2}}))

        # All-zero placeholder digest in check_lifetime_terminal must fail closed.
        import test_tier0_e2e as tier

        elf, volume, a, b, answers, table = LINUX_LIFETIME["x86_64"]
        row = dict(
            arch="x86_64", launch=tier.PROGRAM_PATH, program_sha256=elf, volume_sha256=volume,
            host_checks=["reject-missing-pin", "repeat-build", "verify", "reject-wrong-pin",
                         "reject-changed-esp", "verify-after-shutdown"],
            stop="exit", returncode=0, console_sha256=digest(tier.DONE),
            linux_raw_sha256=(a, b), linux_answers_sha256=answers, answers_sha256=answers,
            linux_table_sha256=table, table_sha256=table,
            file_bytes=21824, audit_count=1, returns=64, buffers=56,
        )
        for name in ("efi", "builder", "firmware", "vars_template", "selector", "before", "after", "file"):
            row[name + "_sha256"] = digest(name.encode())
        row["expected_disk_sha256"] = row["after_sha256"]
        check_lifetime_terminal("x86_64", row)
        bad_zero = {**row, "firmware_sha256": "0" * 64}
        with self.assertRaises(LifetimeMismatch):
            check_lifetime_terminal("x86_64", bad_zero)


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.03 G1 Tier 0 syscall E2E harness")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bin", type=Path, help="Compiled fos-nucleus-region binary (Simulated)")
    mode.add_argument("--image-tool", type=Path, help="Host fos-image for signed guest disks (Native)")
    mode.add_argument("--unit", action="store_true", help="Run offline unit tests")
    parser.add_argument("--efi-x86_64", type=Path)
    parser.add_argument("--efi-aarch64", type=Path)
    parser.add_argument("--timeout", type=float)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "scripts"))
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gft03UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if args.timeout is None:
        args.timeout = 30 if args.bin else 300
    if not 0 < args.timeout < math.inf:
        parser.error("timeout must be positive and finite")
    images = {"x86_64": args.efi_x86_64, "aarch64": args.efi_aarch64}
    selected = {arch: path for arch, path in images.items() if path is not None}
    if args.image_tool:
        return native(args.image_tool.resolve(), selected or images, args.timeout)
    if selected:
        parser.error("--efi options require --image-tool")
    return run_models(args.bin.absolute(), args.timeout, "gft03", FROZEN_CASES, set(MODEL_ROWS), model_inputs)


if __name__ == "__main__":
    sys.exit(main())
