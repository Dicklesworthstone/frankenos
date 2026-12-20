#!/usr/bin/env python3
"""STA.05 G1 and G2 integrated E2E harness for `depotd`.

Runs all 6 Depot contract scenarios across BOTH `Simulated` and `Hosted`
embeddings against the compiled `depotd` binary, keeping `Simulated` and
`Hosted` evidence strictly separated:
  - `tamper-at-seal` (`fos-fxx`, FOS-INV-22): 1-byte post-digest tamper fails
    seal closed and leaves manifest unreachable.
  - `cancel-reclaim-preserve-neighbor` (`fos-ls4`): cancelled install refuses
    late commit, reclaims orphan, and preserves independently rooted neighbor.
  - `restart-live-kernel-pin` (`fos-o51`): restart fences sweep until
    `ReopenDepotPins`, preserves live kernel-pinned sealed executable, refaults
    exact bytes, then reclaims after pin release.
  - `crash-both-sides-provisional-transfer` (`fos-s6s`): crash before owner
    commit preserves unresolved provisional hold until owner abort; crash after
    root commit before WAL drop reconciles to `Transferred` and preserves root.
  - `race-mark-dedup-sweep-restart` (`fos-uuz`): paused mark raced with dedup
    recreate + restart rejects stale sweep generation and preserves fresh object.
  - `domain-isolation` (`§21.1`, `§22.11`): cross-domain lookup returns
    `NotFound` identically to an absent digest (zero existence oracle) and never
    dedup-hits across sharing domains.

Prerequisites:
  - Python 3.11+
  - Compiled `depotd` binary (`--bin PATH`)

Invocation:
  python3 -IB scripts/test_sta05_e2e.py --bin <path-to-depotd>
  python3 -IB scripts/test_sta05_e2e.py --bin <path-to-depotd> --g2

G2 runs each case twice with independent scratch directories. Each hosted
run reopens the durable state. Scratch is retained for inspection.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

SCENARIOS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    (
        "tamper-at-seal",
        "fos-fxx",
        {"seal_rejected_mismatch": True, "manifest_unreachable": True},
    ),
    (
        "cancel-reclaim-preserve-neighbor",
        "fos-ls4",
        {"late_commit_refused": True, "orphan_reclaimed": True, "neighbor_intact": True},
    ),
    (
        "restart-live-kernel-pin",
        "fos-o51",
        {
            "fenced_before_reopen": True,
            "preserved_under_kernel_pin": True,
            "refault_exact": True,
            "reclaimed_after_release": True,
        },
    ),
    (
        "crash-both-sides-provisional-transfer",
        "fos-s6s",
        {
            "side_a_preserved_unresolved": True,
            "side_a_reclaimed_after_abort": True,
            "side_b_reconciled_transferred": True,
            "side_b_preserved_rooted": True,
        },
    ),
    (
        "race-mark-dedup-sweep-restart",
        "fos-uuz",
        {
            "candidate_marked": True,
            "dedup_bumped_gen": True,
            "preserved_in_place": True,
            "stale_gen_rejected": True,
            "new_gen_preserved_after_restart": True,
        },
    ),
    (
        "domain-isolation",
        "fos-fxx",
        {
            "cross_domain_indistinguishable_not_found": True,
            "no_cross_domain_dedup": True,
        },
    ),
)

# Digests computed independently with b3sum over b"abc" and the signed
# manifest encoded per docs/spec/depot.md. No digest comes from depotd.
ABC = "blake3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"


def archive(rows: list[tuple[str, str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, kind, body, mode in rows:
            hdr = tarfile.TarInfo(path)
            hdr.uid, hdr.gid, hdr.mtime, hdr.mode = 17, 23, 123456789, mode
            hdr.type = {"dir": tarfile.DIRTYPE, "file": tarfile.REGTYPE,
                        "symlink": tarfile.SYMTYPE}[kind]
            if kind == "symlink":
                hdr.linkname = body.decode("ascii")
            else:
                hdr.size = len(body)
            tar.addfile(hdr, io.BytesIO(body))
    data = buf.getvalue()
    return hashlib.sha256(data).digest() + len(data).to_bytes(4, "big") + data


def layer_fixture() -> bytes:
    return archive([
        ("etc", "dir", b"", 0o755), ("etc/drop", "file", b"stale", 0o444),
        ("etc/replaced", "file", b"old", 0o444), ("keep", "file", b"base", 0o644),
        ("app", "dir", b"", 0o700), ("app/old", "dir", b"", 0o755),
        ("app/old/hidden", "file", b"hidden", 0o600),
        ("application", "file", b"sibling", 0o600),
    ]) + archive([
        ("app/new", "file", b"fresh", 0o555), ("app/.wh..wh..opq", "file", b"", 0),
        ("app", "dir", b"", 0o750), ("etc/replaced", "file", b"new", 0o640),
        ("etc/.wh.replaced", "file", b"", 0), ("etc/.wh.drop", "file", b"", 0),
        ("link", "symlink", b"app/new", 0o777),
    ])


def reference_entry(path: str, kind: str, mode: int, body: bytes = b"") -> list:
    digest = "" if kind == "dir" else hashlib.sha256(body).hexdigest()
    return [path.encode().hex(), kind, mode, 17, 23, 123456789, digest]


G2_SCENARIOS = (
    ("signed-quarantine", "fos-7iv", {
        "tamper_refused": True, "empty_after_refusal": True, "tx": "tx-app",
        "cut": "root-before-transfer",
        "manifest": "blake3:a0e92af8124923e8a08b86ca396ee892af1e1be5a0f064169f38f8631d64834f",
        "generation": 1, "transferred": True, "live": 2, "reread": ABC,
    }),
    ("immutable-handoff", "fos-247", {
        "kind": "SealedExecutable", "before": ABC, "alias_changed": True,
        "reopen_refused": True, "restart_refused": True, "reread": ABC,
    }),
    ("oci-layers", "fos-3dj", {
        "bad_digest_refused": True, "hidden_until_commit": True, "private": True,
        "aliases": True,
        # Enumerated independently, in bytewise order, without running a merge.
        "entries": [
            reference_entry("app", "dir", 0o750),
            reference_entry("app/new", "file", 0o555, b"fresh"),
            reference_entry("application", "file", 0o600, b"sibling"),
            reference_entry("etc", "dir", 0o755),
            reference_entry("etc/replaced", "file", 0o640, b"new"),
            reference_entry("keep", "file", 0o644, b"base"),
            reference_entry("link", "symlink", 0o777, b"app/new"),
        ],
    }),
)

# Freeze separately from the list of invocations so losing a case fails.
G2_CASES = ("fos-7iv-signed-quarantine", "fos-247-immutable-handoff", "fos-3dj-oci-layers")


def divergence(payload: dict, expected: dict) -> str | None:
    for key, value in expected.items():
        if key not in payload:
            return f"missing {key}"
        if json.dumps(payload[key], sort_keys=True) != json.dumps(value, sort_keys=True):
            return f"mismatch at {key}"
    if payload.keys() != expected.keys():
        return "unexpected field"
    return None


def gaps(frozen: set[str], cases: list[str]) -> tuple[list[str], list[str], list[str]]:
    seen = Counter(cases)
    return (sorted(frozen - set(seen)), sorted(set(seen) - frozen),
            sorted(c for c, n in seen.items() if n > 1))


def controls() -> bool:
    required = set(G2_CASES)
    if gaps(required, list(G2_CASES)) != ([], [], []):
        return False
    wrong = [*G2_CASES[1:], G2_CASES[1], "foreign"]
    if gaps(required, wrong) != ([G2_CASES[0]], ["foreign"], [G2_CASES[1]]):
        return False
    for _, _, expected in G2_SCENARIOS:
        for key in expected:
            fault = {**expected, key: False if expected[key] is True else None}
            if divergence(fault, expected) != f"mismatch at {key}":
                return False
    return True


def make_scratch_dir() -> Path:
    # Atomically reserve a private directory. Never reuse a previous run's
    # root or files, even if another process has guessed the name.
    # RCH can put TMPDIR inside its checkout and the submitter's scratch
    # mount can be absent. Use the system temp directory in that case.
    for candidate in (os.environ.get("BIG_SCRATCH"), tempfile.gettempdir(), "/tmp"):
        if not candidate:
            continue
        try:
            base = Path(candidate).resolve(strict=True)
            if base.is_dir() and base != ROOT and ROOT not in base.parents:
                return Path(tempfile.mkdtemp(prefix="sta05-", dir=base))
        except OSError:
            continue
    raise OSError("no private scratch directory outside the source tree")


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.05 depotd integrated E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled depotd binary")
    parser.add_argument("--g2", action="store_true", help="Exercise G2 signed import and source cases")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

    run_id = f"sta05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_STA05_{uuid.uuid4().hex[:10]}"
    try:
        scratch = make_scratch_dir()
    except (OSError, ValueError):
        print(json.dumps({"status": "did-not-run", "reason": "no private scratch directory"}))
        return 2
    events: list[dict[str, Any]] = []
    by_embedding: dict[str, dict[str, int]] = {
        "Simulated": {"passed": 0, "failed": 0},
        "Hosted": {"passed": 0, "failed": 0},
    }

    scenarios = G2_SCENARIOS if args.g2 else SCENARIOS
    cases = G2_CASES if args.g2 else tuple(f"{u}-{s}" for s, u, _ in SCENARIOS)
    attempts = (1, 2) if args.g2 else (1,)
    lanes = [(a, emb) for a in attempts for emb in by_embedding]
    frozen = {f"{a}-{emb.lower()}-{case}" for a, emb in lanes for case in cases}
    for attempt, emb in lanes:
        for scenario, unit, expected_flags in scenarios:
            case_id = f"{attempt}-{emb.lower()}-{unit}-{scenario}"
            cmd = [str(bin_path), "scenario", scenario]
            fixture = layer_fixture() if scenario == "oci-layers" else b""
            replay = f"depotd scenario {scenario}"
            if emb == "Hosted":
                cmd.extend(["--hosted-dir", f"hosted-{attempt}-{scenario}"])
                replay += " --hosted-dir <tmp>"
            env = os.environ.copy()
            env["FOS_STA05_CANARY"] = canary
            t0 = time.monotonic()
            try:
                proc = subprocess.run(cmd, cwd=scratch, capture_output=True, env=env, input=fixture,
                                      check=False, timeout=30)
            except OSError:
                continue  # Reconciled as unrun below.
            except subprocess.TimeoutExpired as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
                leaked = canary in out_s or canary in err_s
                by_embedding[emb]["failed"] += 1
                expected = {"status": "passed", "embedding": emb, "scenario": scenario,
                            "unit": unit, **expected_flags}
                events.append({
                    "run": run_id,
                    "attempt": f"attempt-{attempt}",
                    "step": len(events) + 1,
                    "case": case_id,
                    "unit": unit,
                    "embedding": emb,
                    "fixture": (hashlib.sha256(fixture).hexdigest() if fixture else
                                ABC if args.g2 else hashlib.sha256(replay.encode()).hexdigest()),
                    "expected": expected,
                    "observed": {},
                    "first_divergence": "canary leaked" if leaked else "subject timed out",
                    "leaked_canary": leaked,
                    "elapsed_ms": elapsed_ms,
                    "replay_cmd": ("python3 -IB scripts/test_sta05_e2e.py --bin <depotd> --g2"
                                   if args.g2 else replay),
                })
                continue
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            out = proc.stdout.decode("utf-8", errors="replace")
            err = proc.stderr.decode("utf-8", errors="replace")
            leaked = canary in out or canary in err

            ok = False
            detail = "ok"
            expected = {"status": "passed", "embedding": emb, "scenario": scenario,
                        "unit": unit, **expected_flags}
            observed = {}
            try:
                payload = json.loads(out)
                if not isinstance(payload, dict):
                    raise ValueError("expected object")
                if not leaked:
                    observed = {k: payload[k] for k in expected if k in payload}
                mismatch = divergence(payload, expected)
                if proc.returncode != 0:
                    detail = f"exit={proc.returncode}"
                elif mismatch:
                    detail = mismatch
                else:
                    ok = True
            except ValueError:
                detail = f"invalid JSON result, exit={proc.returncode}"

            if ok and not leaked:
                by_embedding[emb]["passed"] += 1
            else:
                by_embedding[emb]["failed"] += 1

            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": len(events) + 1,
                "case": case_id,
                "unit": unit,
                "embedding": emb,
                "fixture": (hashlib.sha256(fixture).hexdigest() if fixture else
                            ABC if args.g2 else hashlib.sha256(replay.encode()).hexdigest()),
                "expected": expected,
                "observed": observed,
                "first_divergence": "canary leaked" if leaked else (None if ok else detail),
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": ("python3 -IB scripts/test_sta05_e2e.py --bin <depotd> --g2"
                               if args.g2 else replay),
            })

    missing, unexpected, duplicates = gaps(frozen, [e["case"] for e in events])
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    detected = controls() if args.g2 else True
    ok_all = (
        failed == 0
        and detected
        and not missing
        and not unexpected
        and not duplicates
        and passed == len(frozen) > 0
    )

    summary = {
        "run": run_id,
        "embeddings": by_embedding,
        "target": "depotd",
        "binary_sha256": hashlib.sha256(bin_path.read_bytes()).hexdigest(),
        "cases_total": len(frozen),
        "cases_unrun": len(missing),
        "judge_controls": detected if args.g2 else None,
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else (
            "did-not-run" if missing and not (failed or unexpected or duplicates) and detected else "failed"
        ),
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else (2 if summary["status"] == "did-not-run" else 1)


if __name__ == "__main__":
    sys.exit(main())
