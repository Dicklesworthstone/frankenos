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
import uuid
from typing import Any


ALL_UTILITIES = [
    "ls", "cat", "cp", "mv", "rm", "mkdir", "ln", "stat", "head", "tail",
    "wc", "sort", "uniq", "cut", "tr", "find", "grep", "sha256sum", "env", "du", "ssh",
]


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def run_cmd(cmd: list[str], stdin_data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, input=stdin_data, capture_output=True, check=False, timeout=15)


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RUN.02 G3 fos-utils differential E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled fos-utils binary")
    args = parser.parse_args(argv)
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

    with tempfile.TemporaryDirectory(prefix="run02-e2e-") as td:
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
        p_fos = run_cmd([str(bin_path), "cp", "-RP", str(src), str(dst_fos)])
        p_gnu = run_cmd([gnu["cp"], "-RP", str(src), str(dst_gnu)])
        div = None
        if p_fos.returncode != p_gnu.returncode:
            div = f"cp exit mismatch: fos={p_fos.returncode} gnu={p_gnu.returncode}"
        elif not (dst_fos / "sym.txt").is_symlink() or not (dst_gnu / "sym.txt").is_symlink():
            div = "copied symlink lost symlink file type"
        elif os.readlink(dst_fos / "sym.txt") != os.readlink(dst_gnu / "sym.txt"):
            div = "symlink target mismatch"
        elif (dst_fos / "sub" / "payload.txt").read_bytes() != (dst_gnu / "sub" / "payload.txt").read_bytes():
            div = "copied file contents mismatch"
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": step,
            "case": "fos-bzo5:cp-symlink-tree",
            "evidence_class": "Hosted",
            "expected": {"exit": p_gnu.returncode, "symlink": os.readlink(dst_gnu / "sym.txt")},
            "observed": {"exit": p_fos.returncode, "symlink": os.readlink(dst_fos / "sym.txt") if (dst_fos / "sym.txt").is_symlink() else None},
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
            pf = run_cmd([str(bin_path), *fos_args])
            pr = run_cmd(ref_args)
            fos_out = pf.stdout.decode("utf-8", "replace").strip() if cname == "wc-l" else pf.stdout.decode("utf-8", "replace")
            ref_out = pr.stdout.decode("utf-8", "replace").strip() if cname == "wc-l" else pr.stdout.decode("utf-8", "replace")
            div = None
            if pf.returncode != pr.returncode:
                div = f"exit mismatch: fos={pf.returncode} ref={pr.returncode}"
            elif fos_out != ref_out:
                div = f"stdout mismatch: fos={fos_out!r} ref={ref_out!r}"
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-rlps:{cname}",
                "evidence_class": "Hosted",
                "expected": {"exit": pr.returncode, "sha": hashlib.sha256(ref_out.encode()).hexdigest()[:16]},
                "observed": {"exit": pf.returncode, "sha": hashlib.sha256(fos_out.encode()).hexdigest()[:16]},
                "first_divergence": div,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": f"fos-utils {' '.join(fos_args[:3])}",
            })

        # 3. fos-rviv: malformed robot request on every utility -> parseable failure envelope on stdout + stderr diagnostics
        step += 1
        t0 = time.monotonic()
        bad_utils = []
        for u in ALL_UTILITIES:
            pf = run_cmd([str(bin_path), u, "--json", "--malformed-robot-request"], stdin_data=b"")
            out_s = pf.stdout.decode("utf-8", "replace")
            err_s = pf.stderr.decode("utf-8", "replace")
            try:
                env_obj = json.loads(out_s)
            except ValueError:
                bad_utils.append(f"{u}:unparseable-stdout")
                continue
            if not isinstance(env_obj, dict) or pf.returncode != 2 or env_obj.get("ok") is not False or not err_s.strip():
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
            p_plain = run_cmd([str(bin_path), "ssh", "--server", srv, "--principal", "alice"])
            p_json = run_cmd([str(bin_path), "ssh", "--json", "--server", srv, "--principal", "alice"])
            p_fwd = run_cmd([
                str(bin_path), "ssh", "--json", "--server", srv, "--principal", "alice",
                "-L", "9000", "--allow-forward",
            ])
            div = None
            plain_out = p_plain.stdout.decode("utf-8", "replace")
            plain_err = p_plain.stderr.decode("utf-8", "replace")
            json_out = p_json.stdout.decode("utf-8", "replace")
            json_err = p_json.stderr.decode("utf-8", "replace")
            fwd_out = p_fwd.stdout.decode("utf-8", "replace")
            fwd_err = p_fwd.stderr.decode("utf-8", "replace")
            if "connected=" in plain_out or "connected=" in json_out or "connected=" in fwd_out:
                div = f"ssh falsely claimed a connection on {srv}"
            elif p_plain.returncode != 15 or plain_out != "" or "no connection was made" not in plain_err:
                div = f"ssh plain refusal mismatch on {srv}: rc={p_plain.returncode} out={plain_out!r} err={plain_err!r}"
            else:
                try:
                    json_env = json.loads(json_out)
                    fwd_env = json.loads(fwd_out)
                except ValueError:
                    json_env, fwd_env = None, None
                    div = f"unparseable ssh json on {srv}"
                if div is None:
                    for label, proc, env_obj, err_s in (
                        ("login", p_json, json_env, json_err),
                        ("forward", p_fwd, fwd_env, fwd_err),
                    ):
                        err_obj = env_obj.get("error") if isinstance(env_obj, dict) else None
                        msg = err_obj.get("message") if isinstance(err_obj, dict) else ""
                        if (
                            not isinstance(env_obj, dict)
                            or proc.returncode != 15
                            or env_obj.get("ok") is not False
                            or not isinstance(err_obj, dict)
                            or err_obj.get("code") != "SSH_TRANSPORT_UNAVAILABLE"
                            or "no connection was made" not in str(msg)
                            or "no connection was made" not in err_s
                        ):
                            div = f"ssh {label} did not return typed refusal on {srv}: rc={proc.returncode} env={env_obj!r}"
                            break
            events.append({
                "run": run_id,
                "attempt": "attempt-1",
                "step": step,
                "case": f"fos-3l7v:ssh-{srv}-refusal",
                "evidence_class": "Hosted",
                "expected": {"plain_rc": 15, "json_rc": 15, "forward_rc": 15, "claimed_connection": False},
                "observed": {
                    "plain_rc": p_plain.returncode,
                    "json_rc": p_json.returncode,
                    "forward_rc": p_fwd.returncode,
                    "claimed_connection": ("connected=" in plain_out) or ("connected=" in json_out) or ("connected=" in fwd_out),
                },
                "first_divergence": div,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "replay_cmd": f"fos-utils ssh --json --server {srv} --principal alice",
            })

    failed = sum(1 for e in events if e["first_divergence"] is not None)
    with tempfile.NamedTemporaryFile(prefix="run02-", suffix=".jsonl", mode="w", delete=False) as fh:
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
