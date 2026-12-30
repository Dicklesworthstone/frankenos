#!/usr/bin/env python3
"""AGT.07 G2 (fos-2a224: fos-nyqv, fos-pth3, fos-q3mj, fos-fytb, fos-qse0) integrated E2E harness.

Runs `ffsd agt07` across two clean independent attempts, verifying:
- isolated sibling forks & zero auto-checkpoints on unchanged branches (fos-nyqv),
- revoked shared-target lease blocking promotion and undo-checkpoint discard (fos-pth3),
- owner-controlled check manifests, revalidation, merge drivers, and switch power cuts (fos-q3mj),
- stalled seal funded custody without premature durability claims (fos-fytb),
- deterministic digests across attempts with zero canary leakage.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"non-object JSON payload: {type(parsed).__name__}")
    return parsed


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


def evaluate(bin_path: Path) -> tuple[int, dict[str, Any]]:
    if not bin_path.is_file():
        return 2, {"status": "did-not-run", "code": "MISSING_FFSD_BIN", "bin": str(bin_path)}

    run_id = f"agt07-{uuid.uuid4().hex[:10]}"
    canary = f"AGT07_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    digests: list[tuple[str, str]] = []

    for attempt in (1, 2):
        env = os.environ.copy()
        env["FOS_AGT07_CANARY"] = canary
        t0 = time.monotonic()
        leaked = False
        ok = False
        detail = "ok"
        payload: dict[str, Any] | None = None
        try:
            proc = subprocess.run(
                [str(bin_path.resolve()), "agt07"],
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            out_txt = proc.stdout.decode("utf-8", errors="replace")
            err_txt = proc.stderr.decode("utf-8", errors="replace")
            leaked = _text_contains_canary(out_txt, canary) or _text_contains_canary(err_txt, canary)
            if leaked:
                detail = "canary leaked"
            elif proc.returncode != 0:
                detail = f"exit={proc.returncode} stderr={err_txt.strip()[:200]}"
            elif err_txt.strip():
                detail = f"unexpected stderr: {err_txt.strip()[:200]}"
            else:
                try:
                    parsed = _decode_unique(out_txt)
                    if _obj_contains_canary(parsed, canary):
                        leaked = True
                        detail = "canary leaked"
                    else:
                        digest = parsed.get("fixture_digest")
                        head_digest = parsed.get("target_head_digest")
                        if not (
                            parsed.get("target") == "ffsd/agt07"
                            and parsed.get("embedding") == "Simulated"
                            and parsed.get("all_passed") is True
                            and parsed.get("fos_nyqv") is True
                            and parsed.get("fos_pth3") is True
                            and parsed.get("fos_q3mj") is True
                            and parsed.get("fos_fytb") is True
                            and isinstance(digest, str)
                            and bool(digest)
                            and isinstance(head_digest, str)
                            and bool(head_digest)
                        ):
                            detail = "one or more AGT.07 controls failed"
                        else:
                            payload = parsed
                            digests.append((digest, head_digest))
                            ok = True
                except ValueError as exc:
                    detail = f"invalid JSON: {exc}"
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
            detail = "canary leaked" if leaked else "timed out after 30s"
        except OSError as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            detail = f"os error: {exc}"

        events.append({
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "fos-qse0-agt07-workspaces-integrated",
            "evidence_class": "Simulated",
            "status": "passed" if ok else "failed",
            "detail": detail,
            "fixture_digest": None if (leaked or payload is None) else payload.get("fixture_digest"),
            "target_head_digest": None if (leaked or payload is None) else payload.get("target_head_digest"),
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
        })

    det_ok = len(digests) == 2 and digests[0] == digests[1]
    all_ok = det_ok and all(e["status"] == "passed" for e in events)
    summary = {
        "run": run_id,
        "evidence_class": "Simulated",
        "status": "passed" if all_ok else "failed",
        "attempts": len(events),
        "deterministic_digests_match": det_ok,
        "events": events,
    }
    return (0 if all_ok else 1), summary


def run_e2e(bin_path: Path) -> int:
    rc, summary = evaluate(bin_path)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def run_unit_tests() -> int:
    valid_payload = {
        "target": "ffsd/agt07",
        "embedding": "Simulated",
        "fos_nyqv": True,
        "fos_pth3": True,
        "fos_q3mj": True,
        "fos_fytb": True,
        "target_head_digest": "head_abc123",
        "fixture_digest": "fix_def456",
        "all_passed": True,
    }
    for bad in ('{"a":1,"a":2}', "[]", '{"x":NaN}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 1. Missing binary exits 2.
        rc, summary = evaluate(tmp / "missing")
        assert rc == 2 and summary["status"] == "did-not-run", (rc, summary)

        # 2. Clean mock passes deterministically across 2 attempts.
        clean_bin = _write_fake_bin(
            tmp / "clean.py",
            f"import json\nprint(json.dumps({valid_payload!r}))\n",
        )
        rc, summary = evaluate(clean_bin)
        assert rc == 0 and summary["deterministic_digests_match"] is True, (rc, summary)

        # 3. Drifting target_head_digest across attempts fails determinism check.
        drift_file = tmp / "cnt"
        drift_bin = _write_fake_bin(
            tmp / "drift.py",
            f"import json, pathlib\nP = dict({valid_payload!r})\n"
            f"f = pathlib.Path({str(drift_file)!r})\n"
            "n = int(f.read_text()) if f.exists() else 0\n"
            "f.write_text(str(n + 1))\n"
            "P['target_head_digest'] = f'head_{n}'\n"
            "print(json.dumps(P))\n",
        )
        rc, summary = evaluate(drift_bin)
        assert rc == 1 and summary["deterministic_digests_match"] is False, (rc, summary)

        # 4. Wrong embedding or duplicate key fails closed.
        dup_bin = _write_fake_bin(
            tmp / "dup.py",
            f"import json\nraw = json.dumps({valid_payload!r})\nprint('{{\"all_passed\":false,' + raw[1:])\n",
        )
        rc, summary = evaluate(dup_bin)
        assert rc == 1 and "duplicate JSON key" in summary["events"][0]["detail"], summary

        # 5. Canary leaked (raw or JSON-escaped) in fixture_digest is caught and redacted from event fields.
        leak_bin = _write_fake_bin(
            tmp / "leak.py",
            f"import json, os\nP = dict({valid_payload!r})\nP['fixture_digest'] = os.environ['FOS_AGT07_CANARY']\nprint(json.dumps(P))\n",
        )
        rc, summary = evaluate(leak_bin)
        assert rc == 1 and summary["events"][0]["leaked_canary"] is True, summary
        assert "AGT07_CANARY_" not in json.dumps(summary), summary

        esc_leak_bin = _write_fake_bin(
            tmp / "esc_leak.py",
            f"import json, os\nP = dict({valid_payload!r})\n"
            "c = os.environ['FOS_AGT07_CANARY']\n"
            "raw = json.dumps(P).replace('fix_def456', '\\\\u0041' + c[1:])\n"
            "print(raw)\n",
        )
        rc_esc, sum_esc = evaluate(esc_leak_bin)
        assert rc_esc == 1 and sum_esc["events"][0]["leaked_canary"] is True, sum_esc
        assert sum_esc["events"][0]["fixture_digest"] is None, sum_esc
        assert "AGT07_CANARY_" not in json.dumps(sum_esc), sum_esc

        # 6. Non-executable binary (OSError) fails cleanly.
        no_exec = tmp / "no_exec"
        no_exec.write_text("x", encoding="utf-8")
        no_exec.chmod(0o600)
        rc, summary = evaluate(no_exec)
        assert rc == 1 and summary["status"] == "failed", (rc, summary)

    print(json.dumps({"unit": "test_agt07_e2e", "status": "passed", "checks": 6}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.07 G2 E2E harness")
    parser.add_argument("--bin", help="Path to compiled ffsd binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if not args.bin:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FFSD_BIN", "reason": "--bin not provided"}))
        return 2
    return run_e2e(Path(args.bin))


if __name__ == "__main__":
    sys.exit(main())
