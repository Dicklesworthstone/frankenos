#!/usr/bin/env python3
"""REL.01 G3 (fos-34vy6: fos-dv1w, fos-1ga3, fos-c3vp) Disposable Installer & Double-Build E2E harness.

Invocation:
  python3 -IB scripts/test_rel01_g3_e2e.py --unit
  python3 -IB scripts/test_rel01_g3_e2e.py --bin <path-to-fos-image>
  python3 -IB scripts/test_rel01_g3_e2e.py --bin <path-to-fos-image> \\
      --peer-host <remote-host-label> \\
      --peer-x86_64 <remote-x86_64.img> --peer-aarch64 <remote-aarch64.img> \\
      [--peer-root <remote-build-root>] [--lock <constellation.lock>] \\
      [--efi-x86_64 <x86_64.efi> --efi-aarch64 <aarch64.efi>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

FROZEN_CASES: tuple[tuple[str, int], ...] = (
    ("fos-dv1w", 0),
    ("fos-1ga3", 0),
    ("all", 0),
    ("unknown-rel01-g3-control", 1),
)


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


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _eq_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _decode_partial_bytes(data: bytes | str | None) -> bytes:
    if data is None:
        return b""
    if isinstance(data, str):
        return data.encode("utf-8", errors="replace")
    return data


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def local_host_label() -> str:
    return f"{socket.gethostname()}:{platform.system().lower()}-{platform.machine()}"


_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _bytes_leak_canary(data: bytes, canary: str) -> bool:
    if not canary or not data:
        return False
    if canary.encode("utf-8") in data:
        return True
    if b"\\u" in data:
        text = data.decode("utf-8", errors="replace")
        unescaped = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        if canary in unescaped:
            return True
    return False


def parse_json_dict(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError, RecursionError):
        return None


def validate_rel01_g3_payload(case_id: str, payload: dict[str, Any] | None) -> str | None:
    if payload is None or payload.get("status") != "passed":
        return "rel01-g3 payload failed"
    if case_id == "fos-dv1w":
        cuts = payload.get("cuts_verified")
        refused = payload.get("real_devices_refused")
        if (
            payload.get("unit") != "fos-dv1w"
            or not _is_exact_int(cuts)
            or cuts < 5
            or not _is_exact_int(refused)
            or refused < 6
            or payload.get("complete_install_verified") is not True
            or payload.get("host_provisioning_external") is not True
        ):
            return f"fos-dv1w invariants failed: {payload}"
        return None
    if case_id == "fos-1ga3":
        offset = payload.get("divergence_localized_offset")
        part = payload.get("divergence_partition")
        if (
            payload.get("unit") != "fos-1ga3"
            or not _is_hex64(payload.get("x86_64_sha256"))
            or not _is_hex64(payload.get("aarch64_sha256"))
            or payload.get("byte_for_byte_identical") is not True
            or not _is_exact_int(offset)
            or offset < 0
            or not isinstance(part, str)
            or not part
            or payload.get("divergence_input") != "constellation.lock"
        ):
            return f"fos-1ga3 invariants failed: {payload}"
        return None
    if case_id == "all":
        rows = payload.get("rows")
        if (
            payload.get("suite") != "rel01_g3"
            or not _eq_int(payload.get("cases_passed"), 2)
            or not isinstance(rows, list)
            or len(rows) != 2
            or not all(isinstance(row, dict) for row in rows)
        ):
            return f"all suite invariants failed: {payload}"
        if not all(isinstance(row.get("unit"), str) for row in rows):
            return f"all suite row missing string unit: {payload}"
        row_by_unit = {row["unit"]: row for row in rows}
        if set(row_by_unit.keys()) != {"fos-dv1w", "fos-1ga3"}:
            return f"all suite missing expected units: {payload}"
        return (
            validate_rel01_g3_payload("fos-dv1w", row_by_unit["fos-dv1w"])
            or validate_rel01_g3_payload("fos-1ga3", row_by_unit["fos-1ga3"])
        )
    return f"unknown rel01-g3 case: {case_id}"


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    cwd: str | None = None,
) -> tuple[int, bytes, bytes, str | None]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            env=env,
            check=False,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr, None
    except subprocess.TimeoutExpired as exc:
        return -1, _decode_partial_bytes(exc.stdout), _decode_partial_bytes(exc.stderr), f"timeout after {exc.timeout}s"
    except OSError as exc:
        return -1, b"", b"", f"oserror: {exc}"


def run_cross_host_checks(
    bin_path: Path,
    run_id: str,
    attempt: str,
    canary: str,
    start_step: int,
    *,
    peer_host: str,
    peer_root: str,
    peer_x86: Path,
    peer_arm: Path,
    lock_path: Path | None,
    efi_x86: Path | None,
    efi_arm: Path | None,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    summary: dict[str, Any] = {
        "host_a": local_host_label(),
        "host_b": peer_host,
        "peer_root": peer_root,
        "arches": {},
    }
    step = start_step
    with tempfile.TemporaryDirectory(prefix=f"fos-rel01g3-host-a-{attempt}-", dir=_scratch_dir()) as td:
        root_a = Path(td) / "distinct-build-root-alpha"
        root_a.mkdir(parents=True, exist_ok=True)
        summary["host_a_root"] = str(root_a)

        env = os.environ.copy()
        env["FOS_REL01_G3_CANARY"] = canary
        env["SOURCE_DATE_EPOCH"] = "0"
        env["CARGO_INCREMENTAL"] = "0"
        env["TZ"] = "UTC"

        specs = (
            ("x86_64", peer_x86, efi_x86),
            ("aarch64", peer_arm, efi_arm),
        )
        for arch, peer_img, efi_path in specs:
            out_img = root_a / f"host-a-{arch}.img"
            build_cmd = [str(bin_path), "build", "--arch", arch, "--out", str(out_img)]
            if lock_path is not None:
                build_cmd.extend(["--lock", str(lock_path)])
            if efi_path is not None:
                build_cmd.extend(["--qemu-esp", str(efi_path), "--expected-esp", sha256_file(efi_path)])

            t0 = time.monotonic()
            b_rc, b_out, b_err, b_exec_err = _run_subprocess(build_cmd, env=env, timeout=60, cwd=str(root_a))
            if b_exec_err is None and b_rc == 0:
                c_rc, c_out, c_err, c_exec_err = _run_subprocess(
                    [str(bin_path), "compare-images", "--a", str(out_img), "--b", str(peer_img)],
                    env=env,
                    timeout=60,
                    cwd=str(root_a),
                )
            else:
                c_rc, c_out, c_err, c_exec_err = -1, b"", b"", None
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = (
                _bytes_leak_canary(b_out, canary)
                or _bytes_leak_canary(b_err, canary)
                or _bytes_leak_canary(c_out, canary)
                or _bytes_leak_canary(c_err, canary)
            )
            bjson = None if (leaked or b_exec_err is not None) else parse_json_dict(b_out)
            cjson = None if (leaked or c_exec_err is not None) else parse_json_dict(c_out)

            sha_a = cjson.get("sha256_a") if isinstance(cjson, dict) else None
            sha_b = cjson.get("sha256_b") if isinstance(cjson, dict) else None
            bytes_a = cjson.get("bytes_a") if isinstance(cjson, dict) else None
            bytes_b = cjson.get("bytes_b") if isinstance(cjson, dict) else None

            divergence: str | None = None
            if leaked:
                divergence = "canary leaked"
            elif b_exec_err is not None:
                divergence = f"host-a build {arch} {b_exec_err}"
            elif b_rc != 0 or bjson is None or bjson.get("status") != "passed" or not out_img.is_file():
                divergence = f"host-a build {arch} failed (exit={b_rc})"
            elif c_exec_err is not None:
                divergence = f"compare-images {arch} {c_exec_err}"
            elif c_rc != 0 or cjson is None or cjson.get("identical") is not True:
                divergence = f"cross-host {arch} image diverged: {cjson}"
            else:
                actual_sha_a = sha256_file(out_img)
                actual_sha_b = sha256_file(peer_img)
                actual_size_a = out_img.stat().st_size
                actual_size_b = peer_img.stat().st_size
                if bjson.get("image_sha256") is not None and bjson.get("image_sha256") != actual_sha_a:
                    divergence = f"host-a build {arch} reported digest disagrees with disk file"
                elif (
                    not _is_hex64(sha_a)
                    or not _is_hex64(sha_b)
                    or sha_a != actual_sha_a
                    or sha_b != actual_sha_b
                    or actual_sha_a != actual_sha_b
                    or not _is_exact_int(bytes_a)
                    or bytes_a != actual_size_a
                    or actual_size_a != actual_size_b
                    or (bytes_b is not None and (not _is_exact_int(bytes_b) or bytes_b != actual_size_b))
                ):
                    divergence = f"cross-host {arch} compare-images disagrees with disk files"

            summary["arches"][arch] = {
                "identical": divergence is None,
                "sha256_host_a": sha_a,
                "sha256_host_b": sha_b,
                "bytes": bytes_a if _is_exact_int(bytes_a) else None,
            }
            case_id = f"fos-1ga3-cross-host-{arch}"
            dig = hashlib.sha256(canonical(cjson).encode("utf-8")).hexdigest()[:16] if (cjson and not leaked) else "none"
            digests.append(f"{case_id}:{dig}")
            events.append({
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "evidence_class": "Hosted",
                "qualifies_g3_cross_host_dsr": True,
                "expected": {"exit": 0, "identical": True},
                "observed": {
                    "build_exit": b_rc,
                    "compare_exit": c_rc,
                    "identical": bool(cjson and cjson.get("identical") is True),
                    "sha256": sha_a,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"fos-image compare-images --a host-a-{arch}.img --b peer-{arch}.img",
            })
            step += 1

        # Seeded negative control: flip 1 byte inside PRIMARY-GPT (offset 512) of a copy of peer_x86
        # and verify `fos-image compare-images` exits 1 and localizes offset + partition!
        mutated_img = root_a / "peer-x86_64-mutated.img"
        shutil.copyfile(peer_x86, mutated_img)
        raw = bytearray(mutated_img.read_bytes())
        flip_offset = 512 + 16
        if len(raw) <= flip_offset:
            events.append({
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": "fos-1ga3-cross-host-seeded-byte-flip-control",
                "evidence_class": "Hosted",
                "qualifies_g3_cross_host_dsr": True,
                "expected": {"min_image_bytes": flip_offset + 1},
                "observed": {"image_bytes": len(raw)},
                "first_divergence": f"peer x86_64 image too small ({len(raw)} bytes) for PRIMARY-GPT flip",
                "leaked_canary": False,
                "elapsed_ms": 0,
                "replay_cmd": "fos-image compare-images --a host-a-x86_64.img --b peer-x86_64-mutated.img",
            })
            digests.append("fos-1ga3-cross-host-seeded-byte-flip-control:truncated")
            return events, digests, summary
        raw[flip_offset] ^= 0x5A
        mutated_img.write_bytes(bytes(raw))

        t0 = time.monotonic()
        m_rc, m_out, m_err, m_exec_err = _run_subprocess(
            [str(bin_path), "compare-images", "--a", str(root_a / "host-a-x86_64.img"), "--b", str(mutated_img)],
            env=env,
            timeout=60,
            cwd=str(root_a),
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _bytes_leak_canary(m_out, canary) or _bytes_leak_canary(m_err, canary)
        mjson = None if (leaked or m_exec_err is not None) else parse_json_dict(m_out)
        divergence = None
        if leaked:
            divergence = "canary leaked"
        elif m_exec_err is not None:
            divergence = f"compare-images mutated {m_exec_err}"
        elif m_rc != 1 or mjson is None:
            divergence = f"expected exit 1 on mutated image, got {m_rc}"
        elif (
            mjson.get("identical") is not False
            or not _eq_int(mjson.get("first_diff_offset"), flip_offset)
            or mjson.get("enclosing_partition") != "PRIMARY-GPT"
        ):
            divergence = f"wrong divergence localization: {mjson}"

        case_id = "fos-1ga3-cross-host-seeded-byte-flip-control"
        dig = hashlib.sha256(canonical(mjson).encode("utf-8")).hexdigest()[:16] if (mjson and not leaked) else "none"
        digests.append(f"{case_id}:{dig}")
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "evidence_class": "Hosted",
            "qualifies_g3_cross_host_dsr": True,
            "expected": {
                "exit": 1,
                "identical": False,
                "first_diff_offset": flip_offset,
                "enclosing_partition": "PRIMARY-GPT",
            },
            "observed": {
                "exit": m_rc,
                "identical": mjson.get("identical") if mjson else None,
                "first_diff_offset": mjson.get("first_diff_offset") if mjson else None,
                "enclosing_partition": mjson.get("enclosing_partition") if mjson else None,
            },
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "fos-image compare-images --a host-a-x86_64.img --b peer-x86_64-mutated.img",
        })

    return events, digests, summary


def run_attempt(
    bin_path: Path,
    run_id: str,
    attempt: str,
    canary: str,
    *,
    cross_host: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], str, dict[str, Any] | None]:
    events: list[dict[str, Any]] = []
    digests: list[str] = []
    for step, (case_id, exp_rc) in enumerate(FROZEN_CASES, start=1):
        env = os.environ.copy()
        env["FOS_REL01_G3_CANARY"] = canary
        t0 = time.monotonic()
        rc, stdout_bytes, stderr_bytes, exec_err = _run_subprocess(
            [str(bin_path), "rel01-g3", case_id],
            env=env,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = _bytes_leak_canary(stdout_bytes, canary) or _bytes_leak_canary(stderr_bytes, canary)
        payload = parse_json_dict(stdout_bytes) if (exp_rc == 0 and not leaked and exec_err is None) else None

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif exec_err is not None:
            divergence = exec_err
        elif rc != exp_rc:
            divergence = f"exit expected {exp_rc}, observed {rc}"
        elif exp_rc == 0:
            divergence = validate_rel01_g3_payload(case_id, payload)

        if leaked:
            dig = "canary-leaked"
        elif payload is not None:
            dig = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()[:16]
        else:
            dig = hashlib.sha256(stderr_bytes).hexdigest()[:16]
        digests.append(f"{case_id}:{dig}")
        events.append({
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "evidence_class": "Simulated",
            "qualifies_g3_cross_host_dsr": False,
            "expected": {"exit": exp_rc},
            "observed": {"exit": rc, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": f"fos-image rel01-g3 {case_id}",
        })

    cross_summary: dict[str, Any] | None = None
    if cross_host is not None:
        ch_events, ch_digests, cross_summary = run_cross_host_checks(
            bin_path,
            run_id,
            attempt,
            canary,
            len(events) + 1,
            **cross_host,
        )
        events.extend(ch_events)
        digests.extend(ch_digests)

    return events, hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest(), cross_summary


class Rel01G3UnitTests(unittest.TestCase):
    def _valid_dv1w(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-dv1w",
            "real_devices_refused": 6,
            "cuts_verified": 5,
            "complete_install_verified": True,
            "host_provisioning_external": True,
        }

    def _valid_1ga3(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "unit": "fos-1ga3",
            "x86_64_sha256": "a" * 64,
            "aarch64_sha256": "b" * 64,
            "byte_for_byte_identical": True,
            "divergence_localized_offset": 1024,
            "divergence_partition": "SLOT-A",
            "divergence_input": "constellation.lock",
        }

    def test_missing_binary_returns_did_not_run_exit_2(self) -> None:
        rc = main(["--bin", "/nonexistent/path/to/fos-image"])
        self.assertEqual(rc, 2)

    def test_missing_peer_image_returns_did_not_run_exit_2(self) -> None:
        with tempfile.NamedTemporaryFile(prefix="fake-fos-image-", dir=_scratch_dir()) as fh:
            rc = main([
                "--bin",
                fh.name,
                "--peer-host",
                "hz2:linux-x86_64",
                "--peer-x86_64",
                "/nonexistent/x86.img",
                "--peer-aarch64",
                "/nonexistent/arm.img",
            ])
            self.assertEqual(rc, 2)

    def test_same_host_peer_label_is_rejected_for_cross_host_credit(self) -> None:
        with tempfile.TemporaryDirectory(dir=_scratch_dir()) as td:
            p = Path(td)
            fake_bin = p / "fos-image"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            x86 = p / "x86.img"
            arm = p / "arm.img"
            x86.write_bytes(b"abc")
            arm.write_bytes(b"def")
            for bad_peer in (
                local_host_label(),
                f" {local_host_label()} ",
                local_host_label().upper(),
                "   ",
            ):
                rc = main([
                    "--bin",
                    str(fake_bin),
                    "--peer-host",
                    bad_peer,
                    "--peer-x86_64",
                    str(x86),
                    "--peer-aarch64",
                    str(arm),
                ])
                self.assertEqual(rc, 2)

            # Spoofed compare-images claiming identical=true when disk files diverge must fail closed.
            spoof_bin = p / "spoof-fos-image"
            spoof_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "cmd = sys.argv[1]\n"
                "if cmd == 'build':\n"
                "    out = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])\n"
                "    out.write_bytes(b'X' * 1024)\n"
                "    print(json.dumps({'status': 'passed', 'image_sha256': '0'*64}))\n"
                "elif cmd == 'compare-images':\n"
                "    print(json.dumps({'identical': True, 'sha256_a': 'a'*64, 'sha256_b': 'a'*64, 'bytes_a': 1024}))\n",
                encoding="utf-8",
            )
            spoof_bin.chmod(0o755)
            ch_events, _, ch_summary = run_cross_host_checks(
                spoof_bin,
                "run-unit",
                "attempt-1",
                "CANARY_UNIT_1234",
                1,
                peer_host="other-host:linux-x86_64",
                peer_root="/remote",
                peer_x86=x86,
                peer_arm=arm,
                lock_path=None,
                efi_x86=None,
                efi_arm=None,
            )
            self.assertFalse(ch_summary["arches"]["x86_64"]["identical"])
            self.assertIsNotNone(ch_events[0]["first_divergence"])

    def test_valid_and_planted_payload_invariants(self) -> None:
        dv1w = self._valid_dv1w()
        ga3 = self._valid_1ga3()
        all_ok = {"status": "passed", "suite": "rel01_g3", "cases_passed": 2, "rows": [dv1w, ga3]}
        self.assertIsNone(validate_rel01_g3_payload("fos-dv1w", dv1w))
        self.assertIsNone(validate_rel01_g3_payload("fos-1ga3", ga3))
        self.assertIsNone(validate_rel01_g3_payload("all", all_ok))

        for field, val in (
            ("cuts_verified", 5.0),
            ("cuts_verified", True),
            ("real_devices_refused", 6.0),
            ("complete_install_verified", "true"),
            ("host_provisioning_external", 1),
        ):
            bad = self._valid_dv1w()
            bad[field] = val
            self.assertIsNotNone(validate_rel01_g3_payload("fos-dv1w", bad))

        for field, val in (
            ("x86_64_sha256", "not-hex"),
            ("byte_for_byte_identical", "true"),
            ("divergence_localized_offset", 1024.0),
            ("divergence_localized_offset", False),
            ("divergence_partition", ""),
            ("divergence_input", "other.lock"),
        ):
            bad = self._valid_1ga3()
            bad[field] = val
            self.assertIsNotNone(validate_rel01_g3_payload("fos-1ga3", bad))

        bad_all = {"status": "passed", "suite": "rel01_g3", "cases_passed": 2.0, "rows": [dv1w, ga3]}
        self.assertIsNotNone(validate_rel01_g3_payload("all", bad_all))
        unhashable_all = {
            "status": "passed",
            "suite": "rel01_g3",
            "cases_passed": 2,
            "rows": [{"unit": ["fos-dv1w"]}, ga3],
        }
        self.assertIsNotNone(validate_rel01_g3_payload("all", unhashable_all))
        self.assertIsNotNone(validate_rel01_g3_payload("unknown", {"status": "passed"}))

    def test_duplicate_keys_nan_and_oserror_fail_closed(self) -> None:
        self.assertIsNone(parse_json_dict(b'{"status":"passed","status":"failed"}'))
        self.assertIsNone(parse_json_dict(b'{"cuts_verified": NaN}'))
        self.assertIsNone(parse_json_dict(b'{"cuts_verified": Infinity}'))
        self.assertIsNone(parse_json_dict(b'["list"]'))
        self.assertIsNone(parse_json_dict(b"[" * 2000 + b"]" * 2000))
        canary = "CANARY_REL01G3_abcd1234ef"
        self.assertTrue(_bytes_leak_canary(b'{"err":"\\u0043ANARY_REL01G3_abcd1234ef"}', canary))
        self.assertFalse(_bytes_leak_canary(b'{"err":"clean"}', canary))

        rc, _, _, err = _run_subprocess(["/nonexistent/fos-image"], env=os.environ.copy(), timeout=5)
        self.assertEqual(rc, -1)
        self.assertIsNotNone(err)
        self.assertIn("oserror:", err or "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.01 G3 Installer & Double-Build E2E harness")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", help="Path to compiled fos-image binary")
    parser.add_argument("--peer-host", help="Distinct remote host label for cross-host comparison")
    parser.add_argument("--peer-root", default="/remote-build-root", help="Remote host build root label")
    parser.add_argument("--peer-x86_64", help="Remote host built x86_64 guest/QEMU image path")
    parser.add_argument("--peer-aarch64", help="Remote host built aarch64 guest/QEMU image path")
    parser.add_argument("--lock", help="Optional pinned constellation.lock path")
    parser.add_argument("--efi-x86_64", help="Optional pinned x86_64 fos-boot.efi for QEMU image build")
    parser.add_argument("--efi-aarch64", help="Optional pinned aarch64 fos-boot.efi for QEMU image build")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel01G3UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.bin:
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FOS_IMAGE_BIN"}, indent=2))
        return 2

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MISSING_FOS_IMAGE_BIN"}, indent=2))
        return 2

    cross_host: dict[str, Any] | None = None
    if any((args.peer_host, args.peer_x86_64, args.peer_aarch64)):
        peer_host = args.peer_host.strip() if isinstance(args.peer_host, str) else ""
        if not (peer_host and args.peer_x86_64 and args.peer_aarch64):
            print(json.dumps({"status": "did-not-run", "code": "INCOMPLETE_CROSS_HOST_ARGS"}, indent=2, allow_nan=False))
            return 2
        if peer_host.casefold() == local_host_label().casefold():
            print(json.dumps({"status": "did-not-run", "code": "PEER_HOST_NOT_DISTINCT"}, indent=2, allow_nan=False))
            return 2
        peer_x86 = Path(args.peer_x86_64).resolve()
        peer_arm = Path(args.peer_aarch64).resolve()
        if not (peer_x86.is_file() and peer_arm.is_file()):
            print(json.dumps({"status": "did-not-run", "code": "MISSING_PEER_IMAGES"}, indent=2, allow_nan=False))
            return 2
        if bool(args.efi_x86_64) != bool(args.efi_aarch64):
            print(json.dumps({"status": "did-not-run", "code": "INCOMPLETE_EFI_ARGS"}, indent=2, allow_nan=False))
            return 2
        efi_x86 = Path(args.efi_x86_64).resolve() if args.efi_x86_64 else None
        efi_arm = Path(args.efi_aarch64).resolve() if args.efi_aarch64 else None
        if (efi_x86 and not efi_x86.is_file()) or (efi_arm and not efi_arm.is_file()):
            print(json.dumps({"status": "did-not-run", "code": "MISSING_EFI_INPUT"}, indent=2, allow_nan=False))
            return 2
        lock_path = Path(args.lock).resolve() if args.lock else None
        if lock_path is not None and not lock_path.is_file():
            print(json.dumps({"status": "did-not-run", "code": "MISSING_LOCK_INPUT"}, indent=2, allow_nan=False))
            return 2
        cross_host = {
            "peer_host": peer_host,
            "peer_root": args.peer_root,
            "peer_x86": peer_x86,
            "peer_arm": peer_arm,
            "lock_path": lock_path,
            "efi_x86": efi_x86,
            "efi_arm": efi_arm,
        }

    run_id = f"rel01g3-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL01G3_{uuid.uuid4().hex[:10]}"
    ev1, dig1, ch1 = run_attempt(bin_path, run_id, "attempt-1", canary, cross_host=cross_host)
    ev2, dig2, _ch2 = run_attempt(bin_path, run_id, "attempt-2", canary, cross_host=cross_host)
    events = [*ev1, *ev2]
    failed_events = sum(1 for e in events if e["first_divergence"] is not None)
    deterministic = dig1 == dig2 and failed_events == 0
    failed = failed_events + (0 if dig1 == dig2 else 1)

    with tempfile.NamedTemporaryFile(
        prefix="rel01g3-",
        suffix=".jsonl",
        mode="w",
        encoding="utf-8",
        dir=_scratch_dir(),
        delete=False,
    ) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    qualifies_cross_host = cross_host is not None and failed == 0
    report: dict[str, Any] = {
        "run": run_id,
        "status": "passed" if failed == 0 else "failed",
        "evidence_class": "Hosted" if qualifies_cross_host else "Simulated",
        "qualifies_g3_cross_host_dsr": qualifies_cross_host,
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["first_divergence"] is None),
        "cases_failed": failed,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
    }
    if ch1 is not None:
        report["cross_host"] = ch1

    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
