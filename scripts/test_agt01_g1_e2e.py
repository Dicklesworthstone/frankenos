"""AGT.01 G1 integrated end-to-end verifier (`fos-ofk`, joining `fos-5pe` and `fos-hao`).

Prerequisites:
  - Python 3.11+, Git
  - Compiled `nervec` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/tools/nervec/Cargo.toml --locked --offline --bin nervec`)

Invocation:
  python3 -IB scripts/test_agt01_g1_e2e.py --bin target/debug/nervec

Clean setup & teardown:
  Writes isolated per-case directories under `$BIG_SCRATCH` (or system temp) and binds
  short Unix-domain socket paths under `/tmp` (so `sockaddr_un.sun_path` stays < 104 bytes).
  Never mutates repository files. Emits machine-readable `events.jsonl` plus a reconciled
  summary row. Exit 0 iff all 12 frozen G1 cases executed and matched; exit 1 on any failure
  or undetected fault; exit 2 if any required case did not run or binary is missing.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid


ROOT = Path(__file__).resolve().parents[1]
LEASE_NERVE = ROOT / "nerve/lease.nerve"

REQUIRED_EIGHT_ARTIFACTS = (
    "ipc_binding.rs",
    "mcp_tools.json",
    "cli_surface.json",
    "contract_tests.json",
    "fuzz_grammar.json",
    "confused_deputy.json",
    "reference.md",
    "manifest.json",
)

# Frozen G1 case inventory (`fos-ofk` joining `fos-5pe` and `fos-hao`).
FROZEN_G1_CASES = (
    "clean-eight-artifact-bundle",
    "fos-5pe-drop-ipc-binding",
    "fos-5pe-drop-mcp-tools",
    "fos-5pe-drop-cli-surface",
    "fos-5pe-drop-contract-tests",
    "fos-5pe-drop-fuzz-grammar",
    "fos-5pe-drop-confused-deputy",
    "fos-5pe-drop-reference-md",
    "fos-5pe-drop-manifest-json",
    "fos-5pe-tampered-artifact-digest",
    "fos-hao-lab-hosted-vector-parity-and-opaque-refusal",
    "repeat-clean-bundle-and-parity",
)

DROP_CASE_MAP = {
    "fos-5pe-drop-ipc-binding": "ipc_binding.rs",
    "fos-5pe-drop-mcp-tools": "mcp_tools.json",
    "fos-5pe-drop-cli-surface": "cli_surface.json",
    "fos-5pe-drop-contract-tests": "contract_tests.json",
    "fos-5pe-drop-fuzz-grammar": "fuzz_grammar.json",
    "fos-5pe-drop-confused-deputy": "confused_deputy.json",
    "fos-5pe-drop-reference-md": "reference.md",
    "fos-5pe-drop-manifest-json": "manifest.json",
}


OPAQUE_CANARY = "OPAQUE_CHANNEL_SECRET_BYTES_9911"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _enforce_json_depth(raw: str, max_depth: int = 128) -> None:
    if raw.count("{") + raw.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in raw:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeded {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _walk_contains_secret(obj: Any, secrets_list: tuple[str, ...]) -> bool:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if any(sec in cur for sec in secrets_list):
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _contains_secret(raw: str | bytes, parsed: Any, *secrets_args: str) -> bool:
    """Detect raw OR JSON-escaped (\\uXXXX / \\/) secret disclosure without recursive crashes."""
    active = tuple(s for s in secrets_args if s)
    if not active:
        return False
    if isinstance(raw, bytes):
        if any(s.encode("utf-8") in raw for s in active):
            return True
        raw_text = raw.decode("utf-8", errors="replace")
    else:
        raw_text = raw
    if any(s in raw_text for s in active):
        return True
    if parsed is not None and _walk_contains_secret(parsed, active):
        return True
    if raw_text and ("\\u" in raw_text or "\\U" in raw_text or "\\/" in raw_text or "{" in raw_text or "[" in raw_text):
        try:
            if _walk_contains_secret(json.loads(raw_text), active):
                return True
        except (ValueError, RecursionError):
            for line in io.StringIO(raw_text):
                stripped = line.strip()
                if not stripped:
                    continue
                starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
                if not starts:
                    continue
                try:
                    if _walk_contains_secret(json.loads(stripped[min(starts):]), active):
                        return True
                except (ValueError, RecursionError):
                    pass
    return False


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _decode_unique(raw: str) -> dict[str, Any]:
    _enforce_json_depth(raw)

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
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _is_clean_bundle_payload(payload: dict[str, Any]) -> bool:
    present = payload.get("present")
    return (
        payload.get("status") == "passed"
        and _is_int(payload.get("expected"))
        and payload.get("expected") == 8
        and isinstance(present, list)
        and all(isinstance(name, str) for name in present)
        and sorted(present) == sorted(REQUIRED_EIGHT_ARTIFACTS)
        and payload.get("missing") == []
        and payload.get("digest_mismatches") == []
        and "unexpected_files" in payload
        and payload.get("unexpected_files") == []
        and payload.get("first_mismatch") is None
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_identity() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def copy_bundle_subset(src_dir: Path, dst_dir: Path, *, omit: str | None = None) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED_EIGHT_ARTIFACTS:
        if name == omit:
            continue
        src_path = src_dir / name
        if src_path.is_symlink() or not src_path.is_file():
            raise ValueError(f"missing or symlinked bundle artifact: {name}")
        data = src_path.read_bytes()
        (dst_dir / name).write_bytes(data)


def _bundles_match_bytes(dir_a: Path, dir_b: Path) -> bool:
    for name in REQUIRED_EIGHT_ARTIFACTS:
        pa, pb = dir_a / name, dir_b / name
        if pa.is_symlink() or pb.is_symlink() or not pa.is_file() or not pb.is_file():
            return False
        if pa.read_bytes() != pb.read_bytes():
            return False
    return True


def run_nervec(binary: Path, args: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            [str(binary), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        err_tail = _decode_stream(exc.stderr)
        return -1, _decode_stream(exc.stdout), f"timed out after 60s\n{err_tail}" if err_tail else "timed out after 60s"
    except OSError as exc:
        return -1, "", f"os error: {exc}"


def evaluate(binary: Path, *, quiet: bool = False) -> tuple[int, dict[str, Any]]:
    binary = binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK) or not LEASE_NERVE.is_file():
        err_obj = {"status": "unavailable", "error": "nervec binary missing/non-executable or lease.nerve missing"}
        if not quiet:
            print(json.dumps(err_obj), file=sys.stderr)
        return 2, err_obj

    run_id = str(uuid.uuid4())
    tree = tree_identity()
    fixture_digest = sha256_bytes(LEASE_NERVE.read_bytes())
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-agt01-g1-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_agt01_g1_e2e.py --bin target/debug/nervec"
    attempt = work_dir.name

    # Generate canonical clean 8-artifact bundle once into `base_bundle`.
    base_bundle = work_dir / "_base_bundle"
    gen_rc, gen_out, gen_err = run_nervec(
        binary, ["generate", str(LEASE_NERVE), "--out", str(base_bundle)]
    )
    gen_leaked = _contains_secret(gen_out, None, OPAQUE_CANARY) or _contains_secret(gen_err, None, OPAQUE_CANARY)
    gen_missing = [
        name for name in REQUIRED_EIGHT_ARTIFACTS
        if (base_bundle / name).is_symlink() or not (base_bundle / name).is_file()
    ]
    if gen_rc != 0 or gen_leaked or gen_missing:
        shutil.rmtree(work_dir, ignore_errors=True)
        err_detail = (
            "opaque canary leaked during generate"
            if gen_leaked
            else (
                f"generate omitted or symlinked artifacts: {gen_missing}"
                if gen_missing
                else f"generate failed: {gen_out[:200]} {gen_err[:200]}"
            )
        )
        err_obj = {"status": "failed", "error": err_detail}
        if not quiet:
            print(json.dumps(err_obj), file=sys.stderr)
        return 1, err_obj

    if not quiet:
        print(
            f"run={run_id} tree={tree} embedding=Simulated+Hosted events={events_path.name}",
            flush=True,
        )

    failed: list[str] = []
    seen: list[str] = []
    with tempfile.TemporaryDirectory(prefix="fos-agt01-g1-sock-", dir="/tmp") as sock_root_str:
        sock_root = Path(sock_root_str)
        with events_path.open("x", encoding="utf-8") as events:
            for step, case in enumerate(FROZEN_G1_CASES, 1):
                started = time.monotonic()
                expected_rc = 0
                reason = ""
                matched = False
                observed_rc = 2
                leaked_canary = False
                embedding = "Static"

                if case == "clean-eight-artifact-bundle":
                    expected_rc = 0
                    observed_rc, out, err = run_nervec(
                        binary, ["verify-bundle", "--dir", str(base_bundle)]
                    )
                    try:
                        payload = _decode_unique(out.strip())
                    except ValueError:
                        payload = {}
                    leaked_canary = (
                        _contains_secret(out, payload, OPAQUE_CANARY)
                        or _contains_secret(err, None, OPAQUE_CANARY)
                    )
                    matched = observed_rc == 0 and not leaked_canary and _is_clean_bundle_payload(payload)
                    reason = "status=passed,expected=8,missing=[]"
                elif case in DROP_CASE_MAP:
                    dropped = DROP_CASE_MAP[case]
                    expected_rc = 1
                    case_dir = work_dir / case
                    try:
                        copy_bundle_subset(base_bundle, case_dir, omit=dropped)
                        observed_rc, out, err = run_nervec(
                            binary, ["verify-bundle", "--dir", str(case_dir)]
                        )
                    except (OSError, ValueError):
                        observed_rc, out, err = -1, "", ""
                    try:
                        payload = _decode_unique(out.strip())
                    except ValueError:
                        payload = {}
                    leaked_canary = (
                        _contains_secret(out, payload, OPAQUE_CANARY)
                        or _contains_secret(err, None, OPAQUE_CANARY)
                    )
                    expected_present = sorted(a for a in REQUIRED_EIGHT_ARTIFACTS if a != dropped)
                    present_list = payload.get("present")
                    matched = (
                        observed_rc == 1
                        and not leaked_canary
                        and payload.get("status") == "failed"
                        and _is_int(payload.get("expected"))
                        and payload.get("expected") == 8
                        and isinstance(present_list, list)
                        and all(isinstance(n, str) for n in present_list)
                        and sorted(present_list) == expected_present
                        and payload.get("missing") == [dropped]
                        and payload.get("digest_mismatches") == []
                        and payload.get("first_mismatch") == f"MissingArtifact:{dropped}"
                    )
                    reason = f"MissingArtifact:{dropped}"
                elif case == "fos-5pe-tampered-artifact-digest":
                    expected_rc = 1
                    case_dir = work_dir / case
                    try:
                        copy_bundle_subset(base_bundle, case_dir)
                        (case_dir / "mcp_tools.json").write_text('{"tampered":true}', encoding="utf-8")
                        observed_rc, out, err = run_nervec(
                            binary, ["verify-bundle", "--dir", str(case_dir)]
                        )
                    except (OSError, ValueError):
                        observed_rc, out, err = -1, "", ""
                    try:
                        payload = _decode_unique(out.strip())
                    except ValueError:
                        payload = {}
                    leaked_canary = (
                        _contains_secret(out, payload, OPAQUE_CANARY)
                        or _contains_secret(err, None, OPAQUE_CANARY)
                    )
                    matched = (
                        observed_rc == 1
                        and not leaked_canary
                        and payload.get("status") == "failed"
                        and _is_int(payload.get("expected"))
                        and payload.get("expected") == 8
                        and payload.get("missing") == []
                        and payload.get("digest_mismatches") == ["mcp_tools.json"]
                        and payload.get("first_mismatch") == "DigestMismatch:mcp_tools.json"
                    )
                    reason = "DigestMismatch:mcp_tools.json"
                elif case in (
                    "fos-hao-lab-hosted-vector-parity-and-opaque-refusal",
                    "repeat-clean-bundle-and-parity",
                ):
                    embedding = "Simulated+Hosted"
                    expected_rc = 0
                    sock = sock_root / f"s{step}.sock"
                    observed_rc, out, err = run_nervec(
                        binary, ["verify-parity", "--socket", str(sock)]
                    )
                    try:
                        payload = _decode_unique(out.strip())
                    except ValueError:
                        payload = {}
                    leaked_canary = (
                        _contains_secret(out, payload, OPAQUE_CANARY)
                        or _contains_secret(err, None, OPAQUE_CANARY)
                    )
                    if leaked_canary:
                        payload = {}
                    parity_ok = (
                        observed_rc == 0
                        and not leaked_canary
                        and payload.get("status") == "passed"
                        and _is_int(payload.get("vectors_compared"))
                        and payload.get("vectors_compared") == 6
                        and payload.get("lab_embedding") == "Simulated"
                        and payload.get("hosted_embedding") == "Hosted"
                        and payload.get("opaque_refusal_code") == "OPAQUE_CHANNEL_FORBIDDEN"
                        and payload.get("lab_opaque_delivered_bytes") == "0"
                        and payload.get("hosted_opaque_delivered_bytes") == "0"
                        and _is_int(payload.get("lab_faults_verified"))
                        and payload.get("lab_faults_verified") == 4
                    )
                    if case == "repeat-clean-bundle-and-parity":
                        rep_dir = work_dir / "repeat_bundle"
                        r_rc, r_out, r_err = run_nervec(
                            binary, ["generate", str(LEASE_NERVE), "--out", str(rep_dir)]
                        )
                        v_rc, v_out, v_err = run_nervec(
                            binary, ["verify-bundle", "--dir", str(rep_dir)]
                        )
                        try:
                            v_payload = _decode_unique(v_out.strip())
                        except ValueError:
                            v_payload = {}
                        rep_leak = (
                            _contains_secret(r_out, None, OPAQUE_CANARY)
                            or _contains_secret(r_err, None, OPAQUE_CANARY)
                            or _contains_secret(v_out, v_payload, OPAQUE_CANARY)
                            or _contains_secret(v_err, None, OPAQUE_CANARY)
                        )
                        leaked_canary = leaked_canary or rep_leak
                        source_unchanged = (
                            LEASE_NERVE.is_file()
                            and sha256_bytes(LEASE_NERVE.read_bytes()) == fixture_digest
                        )
                        matched = (
                            parity_ok
                            and not leaked_canary
                            and r_rc == 0
                            and v_rc == 0
                            and _is_clean_bundle_payload(v_payload)
                            and _bundles_match_bytes(base_bundle, rep_dir)
                            and source_unchanged
                        )
                        reason = "repeat-clean-bundle+parity"
                    else:
                        matched = parity_ok
                        reason = "OPAQUE_CHANNEL_FORBIDDEN,opaque_delivered_bytes=0"

                seen.append(case)
                if not matched:
                    failed.append(case)
                row = {
                    "run": run_id,
                    "attempt": attempt,
                    "tree": tree,
                    "case": case,
                    "step": step,
                    "target": "nervec",
                    "embedding": embedding,
                    "fixture": fixture_digest,
                    "expected": expected_rc,
                    "observed": observed_rc,
                    "matched": matched,
                    "leaked_canary": leaked_canary,
                    "reason": reason,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "first_divergence": failed[0] if failed else None,
                    "replay_cmd": replay_cmd,
                }
                events.write(json.dumps(row, sort_keys=True) + "\n")
                if not quiet:
                    print(f"row=agt01-g1 {json.dumps(row, sort_keys=True)}", flush=True)

    unrun = sorted(set(FROZEN_G1_CASES) - set(seen))
    duplicates = sorted(c for c in set(seen) if seen.count(c) > 1)
    foreign = sorted(set(seen) - set(FROZEN_G1_CASES))
    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "embedding": "Simulated+Hosted",
        "events": events_path.name,
        "expected": len(FROZEN_G1_CASES),
        "passed": len(FROZEN_G1_CASES) - len(failed) - len(unrun),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
        "replay_cmd": replay_cmd,
    }
    if not quiet:
        print(f"row=agt01-g1-summary {json.dumps(summary, sort_keys=True)}", flush=True)
    if failed or duplicates or foreign:
        return 1, summary
    if unrun:
        return 2, summary
    return 0, summary


def _write_fake_bin(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _mock_nervec_body(extra_hook: str = "") -> str:
    arts = list(REQUIRED_EIGHT_ARTIFACTS)
    return (
        "import json, pathlib, sys\n"
        f"ARTS = {arts!r}\n"
        "args = sys.argv[1:]\n"
        f"{extra_hook}\n"
        "if args[0] == 'generate':\n"
        "    out = pathlib.Path(args[args.index('--out') + 1])\n"
        "    out.mkdir(parents=True, exist_ok=True)\n"
        "    for a in ARTS:\n"
        "        (out / a).write_text('clean:' + a, encoding='utf-8')\n"
        "    print(json.dumps({'status': 'passed', 'artifact_count': 8}))\n"
        "elif args[0] == 'verify-bundle':\n"
        "    d = pathlib.Path(args[args.index('--dir') + 1])\n"
        "    present = [a for a in ARTS if (d / a).is_file()]\n"
        "    missing = [a for a in ARTS if not (d / a).is_file()]\n"
        "    mismatches = [a for a in present if (d / a).read_text(encoding='utf-8') != 'clean:' + a]\n"
        "    if missing:\n"
        "        print(json.dumps({'status': 'failed', 'expected': 8, 'present': present, 'missing': missing, 'digest_mismatches': mismatches, 'unexpected_files': [], 'first_mismatch': f'MissingArtifact:{missing[0]}'}))\n"
        "        sys.exit(1)\n"
        "    if mismatches:\n"
        "        print(json.dumps({'status': 'failed', 'expected': 8, 'present': present, 'missing': [], 'digest_mismatches': mismatches, 'unexpected_files': [], 'first_mismatch': f'DigestMismatch:{mismatches[0]}'}))\n"
        "        sys.exit(1)\n"
        "    print(json.dumps({'status': 'passed', 'expected': 8, 'present': present, 'missing': [], 'digest_mismatches': [], 'unexpected_files': [], 'first_mismatch': None}))\n"
        "elif args[0] == 'verify-parity':\n"
        "    print(json.dumps({'status': 'passed', 'vectors_compared': 6, 'lab_embedding': 'Simulated', 'hosted_embedding': 'Hosted', 'opaque_refusal_code': 'OPAQUE_CHANNEL_FORBIDDEN', 'lab_opaque_delivered_bytes': '0', 'hosted_opaque_delivered_bytes': '0', 'lab_faults_verified': 4}))\n"
    )


def run_unit_tests() -> int:
    # 1. _is_clean_bundle_payload rejects string `present`, duplicate names, unexpected files, bool expected.
    good = {
        "status": "passed",
        "expected": 8,
        "present": list(REQUIRED_EIGHT_ARTIFACTS),
        "missing": [],
        "digest_mismatches": [],
        "unexpected_files": [],
        "first_mismatch": None,
    }
    assert _is_clean_bundle_payload(good)
    assert not _is_clean_bundle_payload(dict(good, present="12345678"))
    assert not _is_clean_bundle_payload(dict(good, present=["manifest.json"] * 8))
    assert not _is_clean_bundle_payload(dict(good, expected=True))
    assert not _is_clean_bundle_payload(dict(good, unexpected_files=["extra.json"]))
    good_no_unexpected = {k: v for k, v in good.items() if k != "unexpected_files"}
    assert not _is_clean_bundle_payload(good_no_unexpected)

    # 2. _decode_unique rejects duplicate keys, non-dict, NaN, and deep nesting (>128).
    assert _decode_unique('{"s":"' + "{" * 200 + '"}') == {"s": "{" * 200}
    for bad in ('{"status":"failed","status":"passed"}', "[]", '{"x":NaN}', '{"a":' * 200 + '1' + '}' * 200):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        old_scratch = os.environ.get("BIG_SCRATCH")
        os.environ["BIG_SCRATCH"] = str(tmp)
        try:
            # 3. Missing binary exits 2.
            rc, summary = evaluate(tmp / "missing", quiet=True)
            assert rc == 2 and summary["status"] == "unavailable", (rc, summary)

            # 4. Clean mock passes all 12 frozen cases.
            clean_bin = _write_fake_bin(tmp / "clean.py", _mock_nervec_body())
            rc, summary = evaluate(clean_bin, quiet=True)
            assert rc == 0 and summary["passed"] == 12 and not summary["failed"], (rc, summary)

            # 5. Substring-only fake `"status":"passed"` on repeat bundle is rejected.
            fake_rep = _write_fake_bin(
                tmp / "fake_rep.py",
                _mock_nervec_body(
                    "if args[0] == 'verify-bundle' and args[2].endswith('repeat_bundle'):\n"
                    "    print('not json \"status\":\"passed\"')\n"
                    "    sys.exit(0)\n"
                ),
            )
            rc, summary = evaluate(fake_rep, quiet=True)
            assert rc == 1 and summary["failed"] == ["repeat-clean-bundle-and-parity"], (rc, summary)

            # 6. Opaque canary leak fails parity cases (both raw stderr and JSON \uXXXX escaped!).
            leak_bin = _write_fake_bin(
                tmp / "leak.py",
                _mock_nervec_body(
                    "if args[0] == 'verify-parity':\n"
                    "    sys.stderr.write('OPAQUE_CHANNEL_SECRET_BYTES_9911')\n"
                ),
            )
            rc, summary = evaluate(leak_bin, quiet=True)
            assert rc == 1 and len(summary["failed"]) == 2, (rc, summary)

            # 7. Unicode-escaped (\uXXXX) canary in JSON parity output must NOT evade leak check!
            esc_leak_bin = _write_fake_bin(
                tmp / "esc_leak.py",
                _mock_nervec_body(
                    "if args[0] == 'verify-parity':\n"
                    "    sys.stdout.write('{\"status\":\"passed\",\"vectors_compared\":6,\"lab_embedding\":\"Simulated\",\"hosted_embedding\":\"Hosted\",\"opaque_refusal_code\":\"OPAQUE_CHANNEL_FORBIDDEN\",\"lab_opaque_delivered_bytes\":\"0\",\"hosted_opaque_delivered_bytes\":\"0\",\"lab_faults_verified\":4,\"note\":\"\\\\u004fPAQUE_CHANNEL_SECRET_BYTES_9911\"}\\n')\n"
                    "    sys.exit(0)\n"
                ),
            )
            rc, summary = evaluate(esc_leak_bin, quiet=True)
            assert rc == 1 and len(summary["failed"]) == 2, (rc, summary)

            # 8. Non-executable binary returns exit 2 (unavailable), not exit 1!
            nx_bin = tmp / "non_exec_nervec"
            nx_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nx_bin.chmod(0o600)
            rc, summary = evaluate(nx_bin, quiet=True)
            assert rc == 2 and summary["status"] == "unavailable", (rc, summary)

            # 9. Non-deterministic repeat bundle bytes fail repeat-clean-bundle-and-parity!
            drift_bin = _write_fake_bin(
                tmp / "drift.py",
                _mock_nervec_body(
                    "if args[0] == 'generate' and args[args.index('--out') + 1].endswith('repeat_bundle'):\n"
                    "    out = pathlib.Path(args[args.index('--out') + 1])\n"
                    "    out.mkdir(parents=True, exist_ok=True)\n"
                    "    for a in ARTS:\n"
                    "        (out / a).write_text('drifted:' + a, encoding='utf-8')\n"
                    "    print(json.dumps({'status': 'passed', 'artifact_count': 8}))\n"
                    "    sys.exit(0)\n"
                    "if args[0] == 'verify-bundle' and args[args.index('--dir') + 1].endswith('repeat_bundle'):\n"
                    "    print(json.dumps({'status': 'passed', 'expected': 8, 'present': ARTS, 'missing': [], 'digest_mismatches': [], 'unexpected_files': [], 'first_mismatch': None}))\n"
                    "    sys.exit(0)\n"
                ),
            )
            rc, summary = evaluate(drift_bin, quiet=True)
            assert rc == 1 and summary["failed"] == ["repeat-clean-bundle-and-parity"], (rc, summary)

            # 10. Generate exiting 0 while omitting an artifact fails cleanly (no FileNotFoundError crash).
            omit_gen_bin = _write_fake_bin(
                tmp / "omit_gen.py",
                _mock_nervec_body(
                    "if args[0] == 'generate':\n"
                    "    out = pathlib.Path(args[args.index('--out') + 1])\n"
                    "    out.mkdir(parents=True, exist_ok=True)\n"
                    "    for a in ARTS[:-1]:\n"
                    "        (out / a).write_text('clean:' + a, encoding='utf-8')\n"
                    "    print(json.dumps({'status': 'passed', 'artifact_count': 7}))\n"
                    "    sys.exit(0)\n"
                ),
            )
            rc, summary = evaluate(omit_gen_bin, quiet=True)
            assert rc == 1 and summary["status"] == "failed", (rc, summary)
        finally:
            if old_scratch is None:
                os.environ.pop("BIG_SCRATCH", None)
            else:
                os.environ["BIG_SCRATCH"] = old_scratch

    print(json.dumps({"unit": "test_agt01_g1_e2e", "status": "passed", "checks": 10}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.01 G1 integrated E2E verifier (fos-ofk)")
    parser.add_argument("--bin", dest="binary", type=Path, help="Path to nervec binary")
    parser.add_argument("--unit", action="store_true", help="Run harness unit self-tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()
    if args.binary is None:
        print(
            json.dumps({"status": "unavailable", "error": "--bin not provided"}),
            file=sys.stderr,
        )
        return 2
    rc, _ = evaluate(args.binary, quiet=False)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
