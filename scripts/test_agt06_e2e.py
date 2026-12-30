#!/usr/bin/env python3
"""AGT.06 G1 (`fos-lvb12` / `fos-808v`) integrated E2E harness for Mail and enforced path leases:
- `fos-fz7l`: second path alias to same leased object -> conflicting mutation checks actual object authority
- `fos-iucp`: restart after delivery before ack -> resume cursor without duplicates; reboot requires fresh lease
- `fos-rf41`: contend for lease across clearances -> conflict omits reason & protected metadata; forced revoke fence receipt
- `fos-s37n`: forged sender refused & duplicate delivery yields exact one recipient event + taint propagation

Prerequisites:
  - Python 3.11+
  - Compiled `fos-nucleus-region` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt06_e2e.py --bin <path-to-fos-nucleus-region>
  python3 -IB scripts/test_agt06_e2e.py --unit
  python3 -IB scripts/test_agt06_e2e.py --producer ../mcp_agent_mail_rust
  python3 -IB scripts/test_agt06_e2e.py --transcript-producer ../coding_agent_session_search

The two UCR-32 producer modes run separately on RCH with pinned source
and disposable fixtures. Neither admits dependencies or tests a consumer.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

MAIL_PROJECT = "mcp_agent_mail_rust"
MAIL_CRATES = ("mcp-agent-mail-core", "mcp-agent-mail-db", "mcp-agent-mail-storage")
MAIL_FIXTURE = "crates/mcp-agent-mail-storage/tests/embedded_mailbox.rs"
MAIL_TEST = "embedded_mailbox::consumer_boundary_survives_process_restart_and_rejects_bad_control"
MAIL_CHILD = "embedded_mailbox::consumer_process_fixture"
PRODUCER_TARGET = "x86_64-unknown-linux-gnu"
# The offloader allows a queued request and then an hour of worker time.
# Keep the local reader alive through that budget and receipt collection.
PRODUCER_WAIT_SECONDS = 4500
TRANSCRIPT_PROJECT = "coding_agent_session_search"
TRANSCRIPT_PACKAGE = "coding-agent-search"
TRANSCRIPT_HARNESS = "transcript_ucr32_acceptance"
TRANSCRIPT_CASES = (
    "ucr32_acceptance_1_multi_principal_duplicates_truncated_tail_and_version_drift",
    "ucr32_acceptance_2_oneshot_vs_chunked_split_utf8_provider_transition_and_malformed",
    "ucr32_acceptance_3_public_api_version_validation_and_packet_coordinates",
)

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-fz7l-aliased-path-enforces-actual-object-lease-authority", "fos-fz7l"),
    ("fos-iucp-cursor-resumes-across-restart-and-reboot-invalidates-lease", "fos-iucp"),
    ("fos-rf41-cross-clearance-conflict-omits-reason-and-redacts-metadata", "fos-rf41"),
    ("fos-s37n-forged-sender-refused-and-duplicate-delivery-single-event", "fos-s37n"),
)


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = _decode_stream(text)
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _obj_contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
                    return True
            except (ValueError, RecursionError):
                pass
        if "\\u" in s or "\\/" in s:
            unescaped = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                s.replace("\\/", "/"),
            )
            if canary in unescaped:
                return True
    return False


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_AGT06_CANARY"] = canary
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [str(bin_path), "agt06", case_id],
            cwd=str(ROOT),
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        if leaked:
            return -1, "", "timed out after 30s (canary redacted)", elapsed_ms, True
        return -1, "", "timed out after 30s", elapsed_ms, False
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return -1, "", f"os error: {exc}", elapsed_ms, False

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = _text_contains_canary(out, canary) or _text_contains_canary(err, canary)
    if leaked:
        return proc.returncode, "", "", elapsed_ms, True
    return proc.returncode, out, err, elapsed_ms, False


OBSERVATIONS = {
    "fos-fz7l": ("alias_mutation_refused", "holder_alias_mutation_ok"),
    "fos-iucp": ("resumed_unacked_without_dup", "pre_reboot_token_refused", "fresh_post_reboot_lease_ok"),
    "fos-rf41": ("reason_omitted", "holder_redacted_low_clearance", "revoke_no_live_lease"),
    "fos-s37n": ("forged_sender_refused", "single_recipient_event", "taint_label_raised"),
}


def check_replay(unit: str, case: str, first: str, replay: str) -> str | None:
    """Validate both replies independently. Dictionary equality treats 1 as True."""
    import landing_gate as gate

    if (case, unit) not in FROZEN_CASES or not OBSERVATIONS.get(unit):
        return "unregistered mail case"
    header = {"status": "passed", "unit": unit, "case": case}
    required = OBSERVATIONS[unit]
    for attempt, text in enumerate((first, replay), 1):
        try:
            row = gate.decode(text)
        except (ValueError, RecursionError):
            return f"attempt {attempt} malformed mail result"
        if (not isinstance(row, dict) or set(row) != header.keys() | set(required)
                or any(row[name] != value for name, value in header.items())):
            return f"attempt {attempt} unexpected mail result"
        for name in required:
            if row[name] is not True:
                return f"attempt {attempt} missing {name}"
    return None


class ProducerUnavailable(Exception):
    """A known prerequisite or terminal observation is absent."""


def producer_transitions(log: str) -> list[str]:
    """Check the fixture's actual child observations, including both rejected oracles."""
    import landing_gate as gate

    if "running 0 tests" in log or "test result: ok. 0 passed" in log or "running 1 test" not in log:
        raise ProducerUnavailable("no producer tests")
    # On single-threaded workers libtest can print the name before the
    # captured child's first line. Keep both the name and the final verdict.
    cases = re.findall(r"(?m)^test (\S+) \.\.\. (.*)$", log)
    if Counter(name for name, _ in cases) != {MAIL_TEST: 1, MAIL_CHILD: 10}:
        raise ValueError("mailbox test identities")
    transition_prefixes = ("EMBEDDED_", "send=", "now=", "owner=", "retention_end=")
    for name, first in cases:
        if first != "ok" and not (first == "" if name == MAIL_TEST else first.startswith(transition_prefixes)):
            raise ValueError("mailbox test verdict")
    children = re.split(r"(?m)^running 1 test$", log)[2:]
    log = re.sub(r"(?m)^test \S+ \.\.\. ", "", log)
    # A child runs synchronously. Its observations and its verdict must
    # precede its summary, then the parent can start the next child.
    markers = (["EMBEDDED_MAILBOX_PHASE"] * 2 + ["EMBEDDED_MAILBOX_RECOVERY_PHASE"] * 3
               + ["EMBEDDED_CLOCK_PHASE"] * 5)
    expected_order = ["running 1 test"]
    for i, phase in enumerate(markers):
        if i == 5:
            expected_order.extend(["EMBEDDED_MAILBOX_RECOVERY_RESULT", "EMBEDDED_MAILBOX_RESULT"])
        expected_order.extend(["running 1 test", phase, "ok", "summary"])
    expected_order.extend(["EMBEDDED_MAILBOX_CLOCK_RESULT", "ok", "summary"])
    order = []
    for line in log.splitlines():
        if line.startswith("test result:"):
            if not re.fullmatch(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
                                r"\d+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s", line):
                raise ValueError("parent or child summary")
            order.append("summary")
        elif line.startswith("EMBEDDED_"):
            order.append(line.partition(" ")[0])
        elif line == "ok" or re.fullmatch(r"running \d+ tests?", line) or line.startswith(("FAILED", "ignored")):
            order.append(line)
    if order != expected_order:
        raise ValueError("mailbox transition order")
    # Each captured child prints one phase inside its own libtest result.
    # Counts and relative order alone would accept missing evidence in one
    # process made up by a second copy in the next process.
    events = []
    for child in children:
        body, sep, _ = child.partition("\ntest result:")
        if not sep or re.findall(r"(?m)^test (\S+) \.\.\. ", body) != [MAIL_CHILD]:
            raise ValueError("mailbox child result")
        body = re.sub(r"(?m)^test \S+ \.\.\. ", "", body)
        events.append([line for line in body.splitlines() if line.startswith(transition_prefixes)])
    if (len(events) != 10 or any(len(e) != 1 or e[0].partition(" ")[0] != marker
                                 for e, marker in zip(events[:5], markers[:5], strict=True))):
        raise ValueError("mailbox process boundary")
    outside = [line for line in log.splitlines() if line.startswith(transition_prefixes)
               and not line.startswith(("EMBEDDED_MAILBOX_RECOVERY_RESULT ", "EMBEDDED_MAILBOX_RESULT ",
                                        "EMBEDDED_MAILBOX_CLOCK_RESULT "))]
    if outside != [line for child in events for line in child]:
        raise ValueError("orphan mailbox observation")

    def rows(prefix: str) -> list[str]:
        return [line[len(prefix) + 1:] for line in log.splitlines() if line.startswith(prefix + " ")]

    def expect(prefix: str, expected: list[dict[str, Any]]) -> None:
        observed = [gate.decode(text) for text in rows(prefix)]
        if json.dumps(observed, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError(prefix)

    expect("EMBEDDED_MAILBOX_PHASE", [
        {"phase": phase, "visible_messages": 2, "inbox_deliveries": 1, "ack_replayed": True}
        for phase in ("initialize", "restart")
    ])
    recovery = ["receipt-failure", "receipt-repair", "receipt-restart"]
    if rows("EMBEDDED_MAILBOX_RECOVERY_PHASE") != recovery:
        raise ValueError("receipt recovery sequence")
    expect("EMBEDDED_MAILBOX_RECOVERY_RESULT", [{"passed_phases": 3, "process_restarts": 2, "ack_retries": 0}])
    expect("EMBEDDED_MAILBOX_RESULT", [{"passed_phases": 2, "rejected_controls": 1, "process_restarts": 1}])
    phases = ["clock-write", "clock-restart", "clock-salvage", "clock-archive", "clock-retention"]
    clock = rows("EMBEDDED_CLOCK_PHASE")
    if len(clock) != len(phases):
        raise ValueError("clock phase count")
    # Independent expectations from the pinned fixture's injected clock.
    # The recovered branches fork at the same expiry, not at the last
    # wall-clock time on the worker.
    start = 1_700_000_000_123_456
    expiry = start + 4 + 1_000_000
    retained = start + 86_400_000_000
    times = [expiry - 1, expiry + 1, retained + 1, expiry + 1, retained + 1]
    ids = set()
    for phase, now, line in zip(phases, times, clock, strict=True):
        match = re.fullmatch(f"{phase} now={now} " + r"message=([1-9]\d*) reply=([1-9]\d*) lease=([1-9]\d*) git=[0-9a-f]{12}", line)
        if match is None or match[1] == match[2]:
            raise ValueError(phase)
        ids.add(match.groups())
    if len(ids) != 1:
        raise ValueError("clock replay changed identity")
    owners = re.findall(r"(?m)^owner=([1-9]\d*) lease=([1-9]\d*) deadline=(\d+)$", log)
    if (len(owners) != 5 or owners[0][1:] != (next(iter(ids))[2], str(expiry))
            or owners[0][0] == owners[1][0] or owners[0][1] == owners[1][1]
            or owners[1][2] != str(expiry + 86_400_000_000) or owners[-1] != owners[1]
            or any(row[2] != owners[1][2] for row in owners[2:])):
        raise ValueError("clock lease handoff")
    message, reply, lease = next(iter(ids))
    for phase, now, owner, marker, seen in zip(phases, times, owners, clock, events[5:], strict=True):
        expected = []
        if phase == "clock-write":
            expected.append(f"send=Fresh/Deferred retry=Replayed/Published read={start + 1} "
                            f"ack={start + 2} grant={start + 4} expiry={expiry} before=busy rotated=refused")
        if phase == "clock-restart":
            expected.append(f"now={expiry} lease={lease} receipt=Replayed/NotRequired")
        if phase in ("clock-restart", "clock-salvage"):
            expected.extend([
                f"now={expiry + 1} lease={lease} receipt=Replayed/NotRequired",
                "send=Replayed/Published changed=Conflict/NotRequired ack=Replayed reply=Replayed/Published",
            ])
        expected.append(f"owner={owner[0]} lease={owner[1]} deadline={owner[2]}")
        if phase in ("clock-salvage", "clock-retention"):
            expected.append(f"retention_end={retained} receipt=Replayed/Published")
        if phase in ("clock-salvage", "clock-archive", "clock-retention"):
            fresh = seen[len(expected)] if len(seen) > len(expected) else ""
            match = re.fullmatch(rf"now={now} message=([1-9]\d*) receipt=Fresh/Published", fresh)
            if not match or match[1] in (message, reply):
                raise ValueError(f"{phase} fresh delivery")
            expected.append(fresh)
        if seen != [*expected, "EMBEDDED_CLOCK_PHASE " + marker]:
            raise ValueError(f"{phase} receipt sequence")
    expect("EMBEDDED_MAILBOX_CLOCK_RESULT", [{"passed_phases": 5, "processes": 6, "rejected_controls": 1}])
    return ["initialize", "restart", *recovery, *phases]


def transcript_transitions(log: str) -> list[str]:
    """Match the public API fixture's three in-memory cases, including the exact denominator."""
    starts = re.findall(r"(?m)^running (\d+) tests?$", log)
    summaries = re.findall(r"(?m)^test result: (.*)$", log)
    if not starts or not summaries or "0" in starts or any(s.startswith("ok. 0 passed;") for s in summaries):
        raise ProducerUnavailable("no complete transcript harness")
    total = len(TRANSCRIPT_CASES)
    if (starts != [str(total)] or len(summaries) != 1
            or not re.fullmatch(rf"ok\. {total} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
                                r" finished in [0-9]+(?:\.[0-9]+)?s", summaries[0])):
        raise ValueError("transcript denominator")
    events = re.findall(r"(?m)^(?:running \d+ tests?|test .*)$", log)
    if events[0] != f"running {total} tests" or events[-1] != f"test result: {summaries[0]}":
        raise ValueError("transcript harness order")
    if Counter(events[1:-1]) != Counter(f"test {name} ... ok" for name in TRANSCRIPT_CASES):
        raise ValueError("transcript test identities or outcomes")
    return list(TRANSCRIPT_CASES)


def run_producer(root: Path, *, transcript: bool = False, worker: str | None = None) -> tuple[int, dict[str, Any]]:
    """Exercise one pinned library in isolation. Give no credit for the other producer or any consumer."""
    import check_constellation
    import landing_gate as gate

    if transcript:
        project, issue, owner, due = TRANSCRIPT_PROJECT, "coding_agent_session_search-fos-ucr-32-1my", "AGT.10", "G3"
        fixture, option = f"tests/{TRANSCRIPT_HARNESS}.rs", "--transcript-producer"
        cases = TRANSCRIPT_CASES
        args = ["--no-default-features", "-p", TRANSCRIPT_PACKAGE, "--target", PRODUCER_TARGET,
                "--test", TRANSCRIPT_HARNESS,
                "--", "--test-threads=1"]
    else:
        project, issue, owner, due = MAIL_PROJECT, "br-fos-ucr-32-szo", "AGT.06", "G1"
        fixture, option = MAIL_FIXTURE, "--producer"
        cases = (MAIL_TEST,)
        args = ["-p", MAIL_CRATES[-1], "--target", PRODUCER_TARGET,
                "--test", "it", MAIL_TEST, "--", "--exact", "--nocapture"]
    result: dict[str, Any] = {
        "evidence_class": "Hosted", "producer": project, "issue": issue, "owner": owner, "due": due,
        "target": PRODUCER_TARGET, "features": "no-default-features" if transcript else "default",
        "test": TRANSCRIPT_HARNESS if transcript else MAIL_TEST, "expected": list(cases),
        "cases_total": len(cases), "cases_passed": 0, "qualifies_consumer": False, "qualifies_transcripts": False,
        "replay_cmd": f"python3 -IB scripts/test_agt06_e2e.py {option} <producer-checkout>",
    }
    try:
        target = []
        if worker is not None:
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", worker):
                raise ValueError("invalid RCH worker ID")
            target = ["--worker", worker]
            result.update(requested_worker=worker, replay_cmd=f"{result['replay_cmd']} --worker {worker}")
        lock = tomllib.loads((ROOT / "constellation.lock").read_text(encoding="utf-8"))
        pin, = [p for p in lock["project"] if p["id"] == project]
        commit = pin["observed_commit"]
        if not re.fullmatch("[0-9a-f]{40}", commit):
            raise ValueError("producer commit")
        result["commit"] = commit
        env = {k: v for k, v in gate.fixture_git_env().items() if not k.startswith(("AM_", "CASS_"))}
        env["RCH_NO_SELF_HEALING"] = "1"

        def git(*args: str) -> bytes:
            return subprocess.check_output(["git", *args], cwd=root, env=env,
                                           stderr=subprocess.DEVNULL, timeout=90)

        tree = git("rev-parse", f"{commit}^{{tree}}").decode().strip()
        result["tree"] = tree
        archive = git("archive", "--format=tar", tree)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            files = {m.name: [hashlib.sha256(tar.extractfile(m).read()).hexdigest(), m.size, bool(m.mode & 0o111)]
                     for m in tar if m.isfile()}
            result["lock_sha256"] = files["Cargo.lock"][0]
            result["fixture_sha256"] = files[fixture][0]
            if result["lock_sha256"] != pin["observed_lock_sha256"]:
                raise ValueError("producer Cargo.lock")
            if transcript:
                package = tomllib.loads(tar.extractfile("Cargo.toml").read().decode())["package"]
                source = f"git+https://github.com/Dicklesworthstone/{project}#{commit}"
                if (package["name"] != TRANSCRIPT_PACKAGE or pin["aliases"] != [
                    {"alias": "cass", "target_crate": package["name"], "pinned_source": source,
                     "pinned_version": package["version"]}
                ]):
                    raise ValueError("transcript package identity")
            else:
                for name in MAIL_CRATES:
                    manifest = tomllib.loads(tar.extractfile(f"crates/{name}/Cargo.toml").read().decode())
                    if manifest["package"]["name"] != name:
                        raise ValueError("producer crate identity")
                errors = check_constellation.check_nested_probe({"projects": {MAIL_PROJECT: list(MAIL_CRATES)}}, lock)
                if errors:
                    raise ValueError(errors[0]["code"])
                if (len(pin["nested_crates"]) != len(MAIL_CRATES)
                        or any(row["first_gate"] != "G1" for row in pin["nested_crates"])):
                    raise ValueError("mail storage crate gate")
        if pin["owner"] != owner or pin["first_gate"] != due:
            raise ValueError("producer owner or due gate")

        # This checks correctness on a single worker slot. Mail's dev
        # profile optimizes the entire dependency tree, which consumed the
        # previous local wait before a single fixture ran. CASS deliberately
        # optimizes dependencies for stack bounds and keeps its own setting.
        profile = [] if transcript else ["--config", "profile.test.opt-level=0"]
        result["test_optimization"] = "producer-default" if transcript else "0"
        cmd = ["rch", "exec", "--require-remote", *target, "--base", commit, "--clean-overlay",
               "--source-content-receipt", "--no-overlay", "--", "cargo", "test",
               "--config", "profile.dev.debug=0", "--config", "profile.test.debug=0",
               *profile, "--locked", "-j", "1", *args]
        log, rc, ended = gate.run_rch(cmd, PRODUCER_WAIT_SECONDS, cwd=root, env=env)
        result.update(rch_exit=rc, offload=ended)
        if ended["end"] == "refused":
            result["journal"] = gate.attempt_state(ended["attempt"])
        if gate.COMMAND_FAILED.search(log) or (rc and gate.settled(rc, ended, log)):
            result["compiler_errors"] = sorted(set(re.findall(r"(?m)^error\[(E[0-9]{4})\]:", log)))
            raise ValueError("producer command failed")
        if ended["end"] != "completed":
            raise ProducerUnavailable(f"RCH {ended['end']}")
        if not gate.verify_source(log, cmd, files):
            raise ProducerUnavailable("missing worker receipt")
        marker = "[RCH] source content receipt: "
        receipt = gate.decode(next(line[len(marker):] for line in log.splitlines() if line.startswith(marker)))
        result.update(build_id=receipt["build_id"], worker=receipt["worker_id"], receipt=receipt["receipt_root"])
        if worker is not None and receipt["worker_id"] != worker:
            raise ValueError("unexpected RCH worker")
        phases = transcript_transitions(log) if transcript else producer_transitions(log)
    except ProducerUnavailable as exc:
        return 2, dict(result, status="did-not-run", first_divergence=str(exc))
    except subprocess.TimeoutExpired as exc:
        # A local timeout cannot establish how the worker ended. Do not
        # issue a second request or promote partial terminal output.
        step = "RCH" if exc.cmd[:2] == ["rch", "exec"] else "producer source"
        return 2, dict(result, status="did-not-run", first_divergence=f"{step} timeout",
                       timeout_seconds=exc.timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return 2, dict(result, status="did-not-run", first_divergence=type(exc).__name__)
    except (KeyError, TypeError, tarfile.TarError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        return 1, dict(result, status="failed", first_divergence=type(exc).__name__)
    except ValueError as exc:
        return 1, dict(result, status="failed", first_divergence=str(exc)[:128])
    return 0, dict(result, status="passed", cases_passed=len(cases), phases=phases, first_divergence=None)


class ProducerTests(unittest.TestCase):
    """Simulated log controls. None of these run or qualify a producer or consumer."""

    def test_each_replay_requires_the_exact_typed_mail_observations(self) -> None:
        case, unit = FROZEN_CASES[0]
        sample = ('{"status":"passed","unit":"fos-fz7l","case":"' + case + '",'
                  '"alias_mutation_refused":true,"holder_alias_mutation_ok":true}')
        self.assertIsNone(check_replay(unit, case, sample, sample))
        for wrong in (
            sample.replace("true", '"false"'), sample.replace("true", "1"), sample.replace("true", "false"),
            sample.replace(case, FROZEN_CASES[1][0]), sample.replace(unit, "unknown"),
            sample.replace("{", '{"status":"failed",'), sample.replace("{", '{"extra":true,'),
            sample.replace(',"holder_alias_mutation_ok":true', ''), "[]", "private-fixture-data",
        ):
            for first, replay in ((sample, wrong), (wrong, sample), (wrong, wrong)):
                with self.subTest(first=first, replay=replay):
                    reason = check_replay(unit, case, first, replay)
                    self.assertTrue(reason)
                    self.assertNotIn("private-fixture-data", reason)
        # Escaped canary detection catches \uXXXX leaks in stdout/stderr and timeouts.
        tok = "CANARY_AGT06_SECRET"
        self.assertTrue(_text_contains_canary('{"msg":"\\u0043ANARY_AGT06_SECRET"}', tok))
        self.assertFalse(_text_contains_canary('{"msg":"clean"}', tok))

    def test_transcript_api_requires_every_named_case_inside_one_harness(self) -> None:
        start = "running 3 tests"
        tests = [f"test {name} ... ok" for name in TRANSCRIPT_CASES]
        end = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s"
        for order in (tests, tests[::-1]):
            log = "\n".join([start, *order, "", end])
            self.assertEqual(transcript_transitions(log), list(TRANSCRIPT_CASES))
            with self.assertRaises(ProducerUnavailable):
                producer_transitions(log)
        cases = [
            [end, start, *tests], [*tests, start, end], [tests[0], start, *tests[1:], end],
            [start, *tests, end, end], [start, *tests, end.replace("0 filtered", "1 filtered")],
            [start, *tests, end.replace("0 ignored", "1 ignored")], [start, *tests, end, *tests],
        ]
        for i, test in enumerate(tests):
            for wrong in ("", tests[i - 1], test.replace("ok", "ignored"), f"test {MAIL_TEST} ... ok"):
                cases.append([start, *tests[:i], wrong, *tests[i + 1:], end])
        for i, lines in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ValueError):
                transcript_transitions("\n".join(lines))
        for log in ("", start, "running 0 tests\n", "\n".join([start, *tests, end.replace("3 passed", "0 passed")])):
            with self.assertRaises(ProducerUnavailable):
                transcript_transitions(log)
        with self.assertRaises(ValueError):
            transcript_transitions(self.trace())

    @staticmethod
    def trace(*, inline: bool = False) -> str:
        # The two recovery branches can assign different local row IDs.
        lines = ["running 1 test"]
        if inline:
            lines.append(f"test {MAIL_TEST} ... ")
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 20 filtered out; finished in 0.02s"

        def child(*events: str) -> None:
            if inline:
                lines.extend(["running 1 test", f"test {MAIL_CHILD} ... {events[0]}", *events[1:], "ok", summary])
            else:
                lines.extend(["running 1 test", *events, f"test {MAIL_CHILD} ... ok", summary])

        for phase in ("initialize", "restart"):
            child("EMBEDDED_MAILBOX_PHASE " + json.dumps({
                "visible_messages": 2, "inbox_deliveries": 1, "phase": phase, "ack_replayed": True,
            }))
        for phase in ("receipt-failure", "receipt-repair", "receipt-restart"):
            child("EMBEDDED_MAILBOX_RECOVERY_PHASE " + phase)
        lines.extend([
            'EMBEDDED_MAILBOX_RECOVERY_RESULT {"passed_phases":3,"process_restarts":2,"ack_retries":0}',
            'EMBEDDED_MAILBOX_RESULT {"passed_phases":2,"rejected_controls":1,"process_restarts":1}',
        ])
        for phase, time_us, owner, lease in (
            ("clock-write", 1700000001123459, 3, 5),
            ("clock-restart", 1700000001123461, 4, 6),
            ("clock-salvage", 1700086400123457, 8, 11),
            ("clock-archive", 1700000001123461, 8, 11),
            ("clock-retention", 1700086400123457, 4, 6),
        ):
            events = []
            if phase == "clock-write":
                events.append("send=Fresh/Deferred retry=Replayed/Published read=1700000000123457 "
                              "ack=1700000000123458 grant=1700000000123460 expiry=1700000001123460 "
                              "before=busy rotated=refused")
            if phase == "clock-restart":
                events.append("now=1700000001123460 lease=5 receipt=Replayed/NotRequired")
            if phase in ("clock-restart", "clock-salvage"):
                events.append("now=1700000001123461 lease=5 receipt=Replayed/NotRequired")
                events.append("send=Replayed/Published changed=Conflict/NotRequired ack=Replayed reply=Replayed/Published")
            deadline = 1700000001123460 if phase == "clock-write" else 1700086401123460
            events.append(f"owner={owner} lease={lease} deadline={deadline}")
            if phase in ("clock-salvage", "clock-retention"):
                events.append("retention_end=1700086400123456 receipt=Replayed/Published")
            if phase in ("clock-salvage", "clock-archive", "clock-retention"):
                events.append(f"now={time_us} message=22 receipt=Fresh/Published")
            child(*events, f"EMBEDDED_CLOCK_PHASE {phase} now={time_us} message=20 reply=21 lease=5 git=123456789abc")
        lines.extend([
            'EMBEDDED_MAILBOX_CLOCK_RESULT {"passed_phases":5,"processes":6,"rejected_controls":1}',
            "ok" if inline else f"test {MAIL_TEST} ... ok", summary,
        ])
        return "\n".join(lines)

    def test_each_process_and_control_is_required(self) -> None:
        log = self.trace()
        self.assertEqual(len(producer_transitions(log)), 10)
        # libtest on a single CPU can print the test name before stdout.
        inline = self.trace(inline=True)
        self.assertNotEqual(inline, log)
        self.assertEqual(producer_transitions(inline), producer_transitions(log))
        for line in log.splitlines():
            with self.subTest(missing=line):
                with self.assertRaises(ValueError):
                    producer_transitions(log.replace(line, "", 1))

    def test_a_verdict_belongs_to_its_process_and_follows_its_observations(self) -> None:
        log = self.trace()
        summary = log.splitlines()[-1]
        child = f"test {MAIL_CHILD} ... ok"
        parent = f"test {MAIL_TEST} ... ok"
        end = f"{parent}\n{summary}"
        clock = "EMBEDDED_MAILBOX_CLOCK_RESULT"
        self.assertTrue(log.endswith(end))
        prefix = log.removesuffix(end)
        early = self.trace(inline=True).replace(" ... EMBEDDED_MAILBOX_PHASE",
                                               " ... ok\nEMBEDDED_MAILBOX_PHASE", 1)
        for label, wrong in (
            ("extra failure", log.replace(summary, summary + "; 1 failed", 1)),
            ("child failed", log.replace(child, f"test {MAIL_CHILD} ... FAILED\nok", 1)),
            ("parent failed", log.replace(parent, f"test {MAIL_TEST} ... FAILED\nok", 1)),
            ("parent first", prefix.replace("running 1 test\n", f"running 1 test\n{end}\n", 1)),
            ("late verdict", log.replace(child, f"test {MAIL_CHILD} ... ", 1).replace(summary, summary + "\nok", 1)),
            ("late observation", prefix.replace(clock, f"{end}\n{clock}", 1)),
            ("early verdict", early.replace("\nok\n", "\n", 1)),
        ):
            with self.subTest(label=label):
                self.assertNotEqual(wrong, log)
                with self.assertRaises(ValueError):
                    producer_transitions(wrong)

    def test_identity_replay_expiry_and_receipts(self) -> None:
        log = self.trace()
        for before, after in (
            ('"inbox_deliveries": 1', '"inbox_deliveries": 2'),
            ('"ack_replayed": true', '"ack_replayed": 1'),
            ('"ack_replayed": true', '"ack_replayed": false, "ack_replayed": true'),
            ('"rejected_controls":1', '"rejected_controls":0'),
            ("receipt-repair", "receipt-failure"),
            ("message=20", "message=21"),
            ("reply=21", "reply=19"),
            ("clock-archive now=1700000001123461", "clock-archive now=1700000001123460"),
            ("owner=4 lease=6", "owner=3 lease=6"),
            ("now=1700000001123460 lease=5", "now=1700000001123461 lease=5"),
            ("now=1700000001123461 lease=5", "now=1700000001123461 lease=6"),
            ("receipt=Replayed/NotRequired", "receipt=Fresh/Published"),
            ("retention_end=1700086400123456", "retention_end=1700086400123457"),
            ("message=22 receipt=Fresh/Published", "message=20 receipt=Fresh/Published"),
            ("message=22 receipt=Fresh/Published", "message=21 receipt=Fresh/Published"),
            ("message=22 receipt=Fresh/Published", "message=22 receipt=Replayed/Published"),
            ("rotated=refused", "rotated=accepted"),
            (MAIL_CHILD, MAIL_TEST),
            ("0 failed", "1 failed"),
        ):
            with self.subTest(before=before):
                self.assertIn(before, log)
                with self.assertRaises(ValueError):
                    producer_transitions(log.replace(before, after, 1))

        # Moving the lease evidence to another child changes neither the
        # set of owner rows nor the sequence of phase summaries.
        row = "owner=8 lease=11 deadline=1700086401123460\n"
        moved = log.replace(row, "", 1).replace(row, row * 2, 1)
        with self.assertRaises(ValueError):
            producer_transitions(moved)
        with self.assertRaises(ValueError):
            producer_transitions(log + "\nnow=1700086400123457 message=23 receipt=Fresh/Published")

    def test_zero_coverage_did_not_run(self) -> None:
        for log in ("", "running 0 tests", self.trace() + "\ntest result: ok. 0 passed;"):
            with self.assertRaises(ProducerUnavailable):
                producer_transitions(log)

    def test_bin_mode_handles_clean_stderr_canary_and_oserror(self) -> None:
        valid = {
            case_id: {
                "status": "passed",
                "unit": unit,
                "case": case_id,
                **{obs: True for obs in OBSERVATIONS[unit]},
            }
            for case_id, unit in FROZEN_CASES
        }
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            tmp = Path(td)
            rc, summary = evaluate_bin(tmp / "missing")
            self.assertEqual(rc, 2)
            self.assertEqual(summary["status"], "did-not-run")

            data_json = json.dumps(valid)
            clean_bin = tmp / "clean.py"
            clean_bin.write_text(
                f"#!{sys.executable}\nimport json, sys\nDATA = json.loads({data_json!r})\nprint(json.dumps(DATA[sys.argv[2]]))\n",
                encoding="utf-8",
            )
            clean_bin.chmod(clean_bin.stat().st_mode | stat.S_IXUSR)
            rc, summary = evaluate_bin(clean_bin)
            self.assertEqual(rc, 0)
            self.assertEqual(summary["cases_passed"], len(FROZEN_CASES))

            stderr_bin = tmp / "stderr.py"
            stderr_bin.write_text(
                f"#!{sys.executable}\nimport json, sys\nDATA = json.loads({data_json!r})\n"
                "if sys.argv[2].startswith('fos-fz7l'):\n"
                "    sys.stderr.write('unexpected warning\\n')\n"
                "print(json.dumps(DATA[sys.argv[2]]))\n",
                encoding="utf-8",
            )
            stderr_bin.chmod(stderr_bin.stat().st_mode | stat.S_IXUSR)
            rc, summary = evaluate_bin(stderr_bin)
            self.assertEqual(rc, 1)
            self.assertIn("unexpected stderr", summary["events"][0]["first_divergence"] or "")

            leak_bin = tmp / "leak.py"
            leak_bin.write_text(
                f"#!{sys.executable}\nimport json, os, sys\nDATA = json.loads({data_json!r})\n"
                "if sys.argv[2].startswith('fos-s37n'):\n"
                "    sys.stderr.write(os.environ['FOS_AGT06_CANARY'])\n"
                "print(json.dumps(DATA[sys.argv[2]]))\n",
                encoding="utf-8",
            )
            leak_bin.chmod(leak_bin.stat().st_mode | stat.S_IXUSR)
            rc, summary = evaluate_bin(leak_bin)
            self.assertEqual(rc, 1)
            self.assertTrue(summary["events"][3]["leaked_canary"])
            self.assertNotIn("CANARY_AGT06_", json.dumps(summary))

            no_exec = tmp / "no_exec"
            no_exec.write_text("x", encoding="utf-8")
            no_exec.chmod(0o600)
            rc, summary = evaluate_bin(no_exec)
            self.assertEqual(rc, 1)
            self.assertEqual(summary["cases_failed"], len(FROZEN_CASES))


def evaluate_bin(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "reason": f"missing binary {bin_path}"}

    run_id = f"agt06-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT06_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, err2, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region agt06 {case_id}"
        if leaked:
            detail: str | None = "canary leaked"
        elif rc1 != 0 or rc2 != 0:
            detail = f"exit codes rc1={rc1} rc2={rc2} err1={err1[:200]!r} err2={err2[:200]!r}"
        elif err1.strip() or err2.strip():
            detail = f"unexpected stderr err1={err1[:200]!r} err2={err2[:200]!r}"
        else:
            detail = check_replay(unit, case_id, out1, out2)

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:agt06".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else detail,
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


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.06 G1 mail and leases E2E harness")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    mode.add_argument("--producer", type=Path, help="Run only the pinned UCR-32 mail fixture via RCH (G1)")
    mode.add_argument("--transcript-producer", type=Path,
                      help="Run only the pinned UCR-32 in-memory transcript fixtures via RCH (G3)")
    mode.add_argument("--unit", action="store_true", help="Run only Simulated producer-verifier controls")
    parser.add_argument("--worker", help="Require the named RCH worker for a producer run")
    args = parser.parse_args()
    if args.worker is not None and (args.unit or args.bin is not None):
        parser.error("--worker requires --producer or --transcript-producer")
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ProducerTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful():
            return 1
        return 0 if result.testsRun and not result.skipped else 2
    if args.producer is not None or args.transcript_producer is not None:
        root = args.producer or args.transcript_producer
        rc, result = run_producer(root.resolve(), transcript=args.transcript_producer is not None, worker=args.worker)
        print(json.dumps(result, indent=2, sort_keys=True))
        return rc
    rc, summary = evaluate_bin(Path(args.bin).resolve())
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
