#!/usr/bin/env python3
"""RUN.02 G3 (fos-81ogv: fos-bzo5, fos-rlps, fos-rviv, fos-3l7v, fos-lhhz) Core Utils E2E harness.

Differentially compares compiled `fos-utils` against live GNU coreutils (`gnu_reference`; a host
without them did not run the suite) (symlink-tree
copy identity, head/tail/sort/uniq/cut/wc/sha256sum boundaries), verifies Appendix D failure
envelopes on malformed robot requests for all 21 utilities, and verifies that `fos-utils ssh`
refuses with `SSH_TRANSPORT_UNAVAILABLE` (exit 15) stating no connection was made while live
transport (`fos-3l7v`) is unimplemented.

Invocation:
  python3 -IB scripts/test_run02_e2e.py --bin <path-to-fos-utils>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any


ALL_UTILITIES = [
    "ls", "cat", "cp", "mv", "rm", "mkdir", "ln", "stat", "head", "tail",
    "wc", "sort", "uniq", "cut", "tr", "find", "grep", "sha256sum", "env", "du", "ssh",
]


def _scratch_dir() -> str | None:
    return os.getenv("BIG_SCRATCH") or None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _decode_partial_bytes(data: bytes | str | None) -> bytes:
    if data is None:
        return b""
    if isinstance(data, str):
        return data.encode("utf-8", errors="replace")
    return data


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def run_cmd(cmd: list[str], stdin_data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, input=stdin_data, capture_output=True, check=False, timeout=15)


def run_cmd_safe(cmd: list[str], stdin_data: bytes | None = None) -> tuple[int, bytes, bytes, str | None]:
    try:
        proc = run_cmd(cmd, stdin_data=stdin_data)
        return proc.returncode, proc.stdout, proc.stderr, None
    except subprocess.TimeoutExpired as exc:
        return -1, _decode_partial_bytes(exc.stdout), _decode_partial_bytes(exc.stderr), f"timeout after {exc.timeout}s"
    except OSError as exc:
        return -1, b"", b"", f"oserror: {exc}"


def validate_malformed_robot_envelope(
    util: str, returncode: int, env_obj: dict[str, Any] | None, stderr_s: str
) -> bool:
    if returncode != 2 or not isinstance(env_obj, dict) or not stderr_s.strip():
        return False
    err_obj = env_obj.get("error")
    return (
        env_obj.get("ok") is False
        and env_obj.get("command") == util
        and env_obj.get("schema_version") == "1.0"
        and isinstance(err_obj, dict)
        and err_obj.get("code") == "USAGE_ERROR"
        and isinstance(err_obj.get("message"), str)
        and bool(err_obj["message"].strip())
    )


def validate_ssh_refusal_envelope(
    returncode: int, env_obj: dict[str, Any] | None, stderr_s: str
) -> bool:
    if returncode != 15 or not isinstance(env_obj, dict):
        return False
    err_obj = env_obj.get("error")
    msg = err_obj.get("message") if isinstance(err_obj, dict) else None
    return (
        env_obj.get("ok") is False
        and env_obj.get("command") == "ssh"
        and env_obj.get("schema_version") == "1.0"
        and isinstance(err_obj, dict)
        and err_obj.get("code") == "SSH_TRANSPORT_UNAVAILABLE"
        and isinstance(msg, str)
        and "no connection was made" in msg
        and "no connection was made" in stderr_s
    )


GNU_REFERENCES = ("cp", "head", "tail", "sort", "cut", "wc", "sha256sum")


def gnu_reference(name: str) -> tuple[str | None, list[str]]:
    """The GNU coreutils program for `name`: `g<name>` or `gnu<name>` where coreutils is installed
    with a prefix, else `<name>` when it is GNU. The host's first `head` is no reference: BSD
    `head -n 0` exits 1 where GNU exits 0. Also returns what each rejected candidate reported."""
    seen: list[str] = []
    for candidate in (f"g{name}", f"gnu{name}", name):
        path = shutil.which(candidate)
        if path is None:
            continue
        try:
            version = run_cmd([path, "--version"]).stdout
        except (OSError, subprocess.TimeoutExpired) as exc:
            seen.append(f"{path}: {type(exc).__name__}")
            continue
        if b"GNU coreutils" in version:
            return path, seen
        seen.append(f"{path}: {version.decode('utf-8', 'replace').partition(chr(10))[0][:80]}")
    return None, seen


class Run02UnitTests(unittest.TestCase):
    def test_valid_robot_and_ssh_refusal_envelopes(self) -> None:
        robot_env = {
            "command": "ls",
            "error": {"code": "USAGE_ERROR", "message": "unrecognized option `--malformed-robot-request`"},
            "ok": False,
            "schema_version": "1.0",
        }
        self.assertTrue(validate_malformed_robot_envelope("ls", 2, robot_env, "fos-utils ls: unrecognized option\n"))

        ssh_env = {
            "command": "ssh",
            "error": {
                "code": "SSH_TRANSPORT_UNAVAILABLE",
                "message": "SSH client transport is not implemented yet; no connection was made",
            },
            "ok": False,
            "schema_version": "1.0",
        }
        self.assertTrue(validate_ssh_refusal_envelope(15, ssh_env, "fos-utils ssh: no connection was made\n"))

    def test_planted_envelope_bypasses_rejected(self) -> None:
        bad_robot = {
            "command": "ls",
            "error": {"code": "OTHER", "message": "oops"},
            "ok": False,
            "schema_version": "1.0",
        }
        self.assertFalse(validate_malformed_robot_envelope("ls", 2, bad_robot, "err\n"))
        self.assertFalse(validate_malformed_robot_envelope("cat", 2, {
            "command": "ls",
            "error": {"code": "USAGE_ERROR", "message": "bad"},
            "ok": False,
            "schema_version": "1.0",
        }, "err\n"))

        non_str_msg = {
            "command": "ssh",
            "error": {"code": "SSH_TRANSPORT_UNAVAILABLE", "message": ["no connection was made"]},
            "ok": False,
            "schema_version": "1.0",
        }
        self.assertFalse(validate_ssh_refusal_envelope(15, non_str_msg, "no connection was made\n"))

    def test_duplicate_keys_nan_oserror_and_missing_bin(self) -> None:
        self.assertIsNone(parse_json_object('{"ok":false,"ok":true}'))
        self.assertIsNone(parse_json_object('{"x": NaN}'))
        self.assertIsNone(parse_json_object('{"x": Infinity}'))
        self.assertIsNone(parse_json_object('["list"]'))

        rc, _, _, err = run_cmd_safe(["/nonexistent/fos-utils", "ls"])
        self.assertEqual(rc, -1)
        self.assertIn("oserror:", err or "")

        with tempfile.TemporaryDirectory(prefix="run02-unit-", dir=_scratch_dir()) as td:
            self.assertEqual(main(["--bin", str(Path(td) / "missing")]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RUN.02 G3 fos-utils differential E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-utils binary")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Run02UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if not args.bin:
        parser.error("the following arguments are required: --bin")
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FOS_UTILS_BIN"}, indent=2))
        return 2
    found = {name: gnu_reference(name) for name in GNU_REFERENCES}
    missing = {name: seen for name, (path, seen) in sorted(found.items()) if path is None}
    if missing:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_GNU_REFERENCE", "missing": missing}, indent=2))
        return 2
    gnu = {name: path for name, (path, _) in found.items()}

    run_id = f"run02-{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step = 0

    with tempfile.TemporaryDirectory(prefix="run02-e2e-", dir=_scratch_dir()) as td:
        root = Path(td)
        # 1. fos-bzo5: symlink tree copy vs live system `cp -RP`
        src = root / "src"
        (src / "sub").mkdir(parents=True)
        (src / "sub" / "payload.txt").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
        os.symlink("sub/payload.txt", src / "sym.txt")

        dst_fos = root / "dst_fos"
        dst_gnu = root / "dst_gnu"
        step += 1
        t0 = time.monotonic()
        fos_rc, _, _, fos_err = run_cmd_safe([str(bin_path), "cp", "-RP", str(src), str(dst_fos)])
        gnu_rc, _, _, gnu_err = run_cmd_safe([gnu["cp"], "-RP", str(src), str(dst_gnu)])
        fos_sym = os.readlink(dst_fos / "sym.txt") if (dst_fos / "sym.txt").is_symlink() else None
        gnu_sym = os.readlink(dst_gnu / "sym.txt") if (dst_gnu / "sym.txt").is_symlink() else None
        fos_payload = dst_fos / "sub" / "payload.txt"
        gnu_payload = dst_gnu / "sub" / "payload.txt"
        div = None
        if fos_err is not None:
            div = f"fos-utils cp failed: {fos_err}"
        elif gnu_err is not None:
            div = f"gnu cp failed: {gnu_err}"
        elif fos_rc != gnu_rc:
            div = f"cp exit mismatch: fos={fos_rc} gnu={gnu_rc}"
        elif fos_sym is None or gnu_sym is None:
            div = "copied symlink lost symlink file type"
        elif fos_sym != gnu_sym:
            div = "symlink target mismatch"
        elif not fos_payload.is_file() or not gnu_payload.is_file():
            div = "copied payload file missing"
        elif fos_payload.read_bytes() != gnu_payload.read_bytes():
            div = "copied file contents mismatch"
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": step,
            "case": "fos-bzo5:cp-symlink-tree",
            "evidence_class": "Hosted",
            "expected": {"exit": gnu_rc, "symlink": gnu_sym},
            "observed": {"exit": fos_rc, "symlink": fos_sym},
            "first_divergence": div,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": "fos-utils cp -RP <src> <dst>",
        })

        # 2. fos-rlps: extended boundary differential cases against live system utilities
        sample_file = root / "sample.txt"
        sample_file.write_text("10\n2\n-5\n2\n100\n", encoding="utf-8")
        colon_file = root / "colon.txt"
        colon_file.write_text("root:x:0:0\nagent:x:1000:1000\n", encoding="utf-8")

        diff_cases: list[tuple[str, list[str], list[str]]] = [
            ("head-n-0", ["head", "-n", "0", str(sample_file)], [gnu["head"], "-n", "0", str(sample_file)]),
            ("tail-n-plus2", ["tail", "-n", "+2", str(sample_file)], [gnu["tail"], "-n", "+2", str(sample_file)]),
            ("sort-nru", ["sort", "-n", "-r", "-u", str(sample_file)], [gnu["sort"], "-n", "-r", "-u", str(sample_file)]),
            ("cut-d-f", ["cut", "-d:", "-f1,3", str(colon_file)], [gnu["cut"], "-d:", "-f1,3", str(colon_file)]),
            ("wc-l", ["wc", "-l", str(sample_file)], [gnu["wc"], "-l", str(sample_file)]),
            ("sha256sum", ["sha256sum", str(sample_file)], [gnu["sha256sum"], str(sample_file)]),
        ]

        for cname, fos_args, ref_args in diff_cases:
            step += 1
            t0 = time.monotonic()
            pf_rc, pf_stdout, _, pf_err = run_cmd_safe([str(bin_path), *fos_args])
            pr_rc, pr_stdout, _, pr_err = run_cmd_safe(ref_args)
            fos_out = pf_stdout.decode("utf-8", "replace").strip() if cname == "wc-l" else pf_stdout.decode("utf-8", "replace")
            ref_out = pr_stdout.decode("utf-8", "replace").strip() if cname == "wc-l" else pr_stdout.decode("utf-8", "replace")
            div = None
            if pf_err is not None:
                div = f"fos-utils {cname} failed: {pf_err}"
            elif pr_err is not None:
                div = f"gnu {cname} failed: {pr_err}"
            elif pf_rc != pr_rc:
                div = f"exit mismatch: fos={pf_rc} ref={pr_rc}"
            elif fos_out != ref_out:
                div = f"stdout mismatch: fos={fos_out!r} ref={ref_out!r}"
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-rlps:{cname}",
                "evidence_class": "Hosted",
                "expected": {"exit": pr_rc, "sha": hashlib.sha256(ref_out.encode()).hexdigest()[:16]},
                "observed": {"exit": pf_rc, "sha": hashlib.sha256(fos_out.encode()).hexdigest()[:16]},
                "first_divergence": div,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": f"fos-utils {' '.join(fos_args[:3])}",
            })

        # 3. fos-rviv: malformed robot request on every utility -> parseable failure envelope on stdout + stderr diagnostics
        step += 1
        t0 = time.monotonic()
        bad_utils = []
        for u in ALL_UTILITIES:
            pf_rc, pf_stdout, pf_stderr, pf_err = run_cmd_safe(
                [str(bin_path), u, "--json", "--malformed-robot-request"], stdin_data=b""
            )
            if pf_err is not None:
                bad_utils.append(f"{u}:{pf_err}")
                continue
            out_s = pf_stdout.decode("utf-8", "replace")
            err_s = pf_stderr.decode("utf-8", "replace")
            env_obj = parse_json_object(out_s)
            if env_obj is None:
                bad_utils.append(f"{u}:unparseable-stdout")
                continue
            if not validate_malformed_robot_envelope(u, pf_rc, env_obj, err_s):
                bad_utils.append(f"{u}:bad-contract")
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": step,
            "case": "fos-rviv:all-utilities-malformed-robot",
            "evidence_class": "Hosted",
            "expected": {"utilities_checked": len(ALL_UTILITIES), "failures": 0},
            "observed": {"utilities_checked": len(ALL_UTILITIES), "failures": len(bad_utils)},
            "first_divergence": bad_utils[0] if bad_utils else None,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": "fos-utils <util> --json --malformed-robot-request",
        })

        # 4. fos-3l7v: `fos-utils ssh` has no live transport yet and must refuse (exit 15) without claiming a connection
        for srv in ("fos-sshd", "openssh"):
            step += 1
            t0 = time.monotonic()
            plain_rc, plain_stdout_b, plain_stderr_b, plain_exec_err = run_cmd_safe(
                [str(bin_path), "ssh", "--server", srv, "--principal", "alice"]
            )
            json_rc, json_stdout_b, json_stderr_b, json_exec_err = run_cmd_safe(
                [str(bin_path), "ssh", "--json", "--server", srv, "--principal", "alice"]
            )
            fwd_rc, fwd_stdout_b, fwd_stderr_b, fwd_exec_err = run_cmd_safe([
                str(bin_path), "ssh", "--json", "--server", srv, "--principal", "alice",
                "-L", "9000", "--allow-forward",
            ])
            div = None
            plain_out = plain_stdout_b.decode("utf-8", "replace")
            plain_err = plain_stderr_b.decode("utf-8", "replace")
            json_out = json_stdout_b.decode("utf-8", "replace")
            json_err = json_stderr_b.decode("utf-8", "replace")
            fwd_out = fwd_stdout_b.decode("utf-8", "replace")
            fwd_err = fwd_stderr_b.decode("utf-8", "replace")
            if plain_exec_err or json_exec_err or fwd_exec_err:
                div = f"ssh execution failed on {srv}: {plain_exec_err or json_exec_err or fwd_exec_err}"
            elif "connected=" in plain_out or "connected=" in json_out or "connected=" in fwd_out:
                div = f"ssh falsely claimed a connection on {srv}"
            elif plain_rc != 15 or plain_out != "" or "no connection was made" not in plain_err:
                div = f"ssh plain refusal mismatch on {srv}: rc={plain_rc} out={plain_out!r} err={plain_err!r}"
            else:
                json_env = parse_json_object(json_out)
                fwd_env = parse_json_object(fwd_out)
                if json_env is None or fwd_env is None:
                    div = f"unparseable ssh json on {srv}"
                else:
                    for label, rc_val, env_obj, err_s in (
                        ("login", json_rc, json_env, json_err),
                        ("forward", fwd_rc, fwd_env, fwd_err),
                    ):
                        if not validate_ssh_refusal_envelope(rc_val, env_obj, err_s):
                            div = f"ssh {label} did not return typed refusal on {srv}: rc={rc_val} env={env_obj!r}"
                            break
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-3l7v:ssh-{srv}-refusal",
                "evidence_class": "Hosted",
                "expected": {"plain_rc": 15, "json_rc": 15, "forward_rc": 15, "claimed_connection": False},
                "observed": {
                    "plain_rc": plain_rc,
                    "json_rc": json_rc,
                    "forward_rc": fwd_rc,
                    "claimed_connection": ("connected=" in plain_out) or ("connected=" in json_out) or ("connected=" in fwd_out),
                },
                "first_divergence": div,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": f"fos-utils ssh --json --server {srv} --principal alice",
            })

    failed = sum(1 for e in events if e["first_divergence"] is not None)
    with tempfile.NamedTemporaryFile(
        prefix="run02-",
        suffix=".jsonl",
        mode="w",
        encoding="utf-8",
        dir=_scratch_dir(),
        delete=False,
    ) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    print(json.dumps({
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted",
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "events_path": events_path,
    }, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
