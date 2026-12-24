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
  python3 -IB scripts/test_agt06_e2e.py --producer ../mcp_agent_mail_rust

The latter runs only the pinned UCR-32 producer's disposable mailbox fixture
on an RCH worker. Its default features are observed separately from admission
to maild. It gives no consumer or transcript-normalizer credit.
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
import subprocess
import sys
import tarfile
import time
import tomllib
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

MAIL_PROJECT = "mcp_agent_mail_rust"
MAIL_CRATES = ("mcp-agent-mail-core", "mcp-agent-mail-db", "mcp-agent-mail-storage")
MAIL_FIXTURE = "crates/mcp-agent-mail-storage/tests/embedded_mailbox.rs"
MAIL_TEST = "embedded_mailbox::consumer_boundary_survives_process_restart_and_rejects_bad_control"
MAIL_TARGET = "x86_64-unknown-linux-gnu"

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-fz7l-aliased-path-enforces-actual-object-lease-authority", "fos-fz7l"),
    ("fos-iucp-cursor-resumes-across-restart-and-reboot-invalidates-lease", "fos-iucp"),
    ("fos-rf41-cross-clearance-conflict-omits-reason-and-redacts-metadata", "fos-rf41"),
    ("fos-s37n-forged-sender-refused-and-duplicate-delivery-single-event", "fos-s37n"),
)


def invoke(bin_path: Path, case_id: str, canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_AGT06_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), "agt06", case_id],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = canary in out or canary in err
    return proc.returncode, out, err, elapsed_ms, leaked


def check_unit_invariants(unit: str, p: dict[str, Any]) -> str | None:
    if unit == "fos-fz7l":
        if not (p.get("alias_mutation_refused") and p.get("holder_alias_mutation_ok")):
            return f"missing fos-fz7l invariants: {p}"
    elif unit == "fos-iucp":
        if not (p.get("resumed_unacked_without_dup") and p.get("pre_reboot_token_refused") and p.get("fresh_post_reboot_lease_ok")):
            return f"missing fos-iucp invariants: {p}"
    elif unit == "fos-rf41":
        if not (p.get("reason_omitted") and p.get("holder_redacted_low_clearance") and p.get("revoke_no_live_lease")):
            return f"missing fos-rf41 invariants: {p}"
    elif unit == "fos-s37n":
        if not (p.get("forged_sender_refused") and p.get("single_recipient_event") and p.get("taint_label_raised")):
            return f"missing fos-s37n invariants: {p}"
    return None


def producer_transitions(log: str) -> list[str]:
    """Check the fixture's actual child observations, including both rejected oracles."""
    import landing_gate as gate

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
    ids = set()
    for phase, line in zip(phases, clock):
        match = re.fullmatch(phase + r" now=\d+ message=([1-9]\d*) reply=([1-9]\d*) lease=([1-9]\d*) git=[0-9a-f]{12}", line)
        if match is None or match[1] == match[2]:
            raise ValueError(phase)
        ids.add(match.groups())
    if len(ids) != 1:
        raise ValueError("clock replay changed identity")
    expect("EMBEDDED_MAILBOX_CLOCK_RESULT", [{"passed_phases": 5, "processes": 6, "rejected_controls": 1}])
    # The child processes print their own Cargo summaries. Require the parent too.
    terminal = re.findall(r"(?m)^test (embedded_mailbox::\w+) \.\.\. ok$", log)
    if terminal.count(MAIL_TEST) != 1 or terminal.count("embedded_mailbox::consumer_process_fixture") != 10:
        raise ValueError("mailbox test identities")
    if len(re.findall(r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;", log)) != 11:
        raise ValueError("parent or child summary")
    return ["initialize", "restart", *recovery, *phases]


def run_producer(root: Path) -> tuple[int, dict[str, Any]]:
    """Use a clean export of the locked producer, never the live mailbox or sibling HEAD."""
    import check_constellation
    import landing_gate as gate

    result = {
        "evidence_class": "Hosted", "producer": MAIL_PROJECT, "issue": "br-fos-ucr-32-szo",
        "owner": "AGT.06", "target": MAIL_TARGET, "features": "default", "test": MAIL_TEST,
        "cases_passed": 0, "qualifies_consumer": False, "qualifies_transcripts": False,
        "replay_cmd": "python3 -IB scripts/test_agt06_e2e.py --producer <producer-checkout>",
    }
    try:
        lock = tomllib.loads((ROOT / "constellation.lock").read_text(encoding="utf-8"))
        pin, = [p for p in lock["project"] if p["id"] == MAIL_PROJECT]
        commit = pin["observed_commit"]
        if not re.fullmatch("[0-9a-f]{40}", commit):
            raise ValueError("producer commit")
        result["commit"] = commit
        env = gate.fixture_git_env()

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
            result["fixture_sha256"] = files[MAIL_FIXTURE][0]
            if result["lock_sha256"] != pin["observed_lock_sha256"]:
                raise ValueError("producer Cargo.lock")
            for name in MAIL_CRATES:
                manifest = tomllib.loads(tar.extractfile(f"crates/{name}/Cargo.toml").read().decode())
                if manifest["package"]["name"] != name:
                    raise ValueError("producer crate identity")
        errors = check_constellation.check_nested_probe({"projects": {MAIL_PROJECT: list(MAIL_CRATES)}}, lock)
        if errors:
            raise ValueError(errors[0]["code"])

        cmd = ["rch", "exec", "--require-remote", "--base", commit, "--clean-overlay",
               "--source-content-receipt", "--no-overlay", "--", "cargo", "test",
               "--config", "profile.dev.debug=0", "--config", "profile.test.debug=0",
               "--locked", "-j", "1", "-p", MAIL_CRATES[-1], "--target", MAIL_TARGET,
               "--test", "it", MAIL_TEST, "--", "--exact", "--nocapture"]
        proc = subprocess.run(cmd, cwd=root, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=2400, check=False)
        log = proc.stdout.decode("utf-8", errors="replace")
        result["rch_exit"] = proc.returncode
        if (not gate.RCH_RAN.search(log) or gate.RCH_UNCONFIRMED.search(log)
                or proc.returncode in gate.OFFLOAD_REFUSED):
            raise OSError("unconfirmed remote execution")
        if proc.returncode:
            raise ValueError("producer command failed")
        if not gate.verify_source(log, cmd, files):
            raise OSError("missing worker receipt")
        marker = "[RCH] source content receipt: "
        receipt = gate.decode(next(line[len(marker):] for line in log.splitlines() if line.startswith(marker)))
        result.update(build_id=receipt["build_id"], worker=receipt["worker_id"], receipt=receipt["receipt_root"])
        if "running 0 tests" in log:
            raise OSError("no producer tests")
        phases = producer_transitions(log)
    except (OSError, subprocess.SubprocessError) as exc:
        return 2, dict(result, status="did-not-run", first_divergence=type(exc).__name__)
    except (ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        return 1, dict(result, status="failed", first_divergence=str(exc)[:128])
    return 0, dict(result, status="passed", cases_passed=1, phases=phases, first_divergence=None)


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.06 G1 mail and leases E2E harness")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bin", help="Path to compiled fos-nucleus-region binary")
    mode.add_argument("--producer", type=Path, help="Run only the pinned, isolated UCR-32 producer fixture via RCH")
    args = parser.parse_args()
    if args.producer is not None:
        rc, result = run_producer(args.producer.resolve())
        print(json.dumps(result, indent=2, sort_keys=True))
        return rc
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"agt06-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT06_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []

    for case_id, unit in FROZEN_CASES:
        rc1, out1, err1, ms1, lk1 = invoke(bin_path, case_id, canary)
        rc2, out2, _, ms2, lk2 = invoke(bin_path, case_id, canary)
        leaked = lk1 or lk2
        replay = f"fos-nucleus-region agt06 {case_id}"
        ok = False
        detail = "ok"
        try:
            p1 = json.loads(out1)
            p2 = json.loads(out2)
            if rc1 != 0 or rc2 != 0:
                detail = f"exit codes rc1={rc1} rc2={rc2} err={err1[:200]!r}"
            elif p1 != p2:
                detail = "non-deterministic replay"
            elif p1.get("status") != "passed" or p1.get("unit") != unit or p1.get("case") != case_id:
                detail = f"unexpected payload: {p1}"
            else:
                inv_err = check_unit_invariants(unit, p1)
                if inv_err is not None:
                    detail = inv_err
                else:
                    ok = True
        except Exception as exc:
            detail = f"parse error: {exc}; stdout={out1[:200]!r}; stderr={err1[:200]!r}"

        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "unit": unit,
            "evidence_class": "Simulated",
            "fixture": hashlib.sha256(f"{case_id}:agt06".encode()).hexdigest()[:16],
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
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
