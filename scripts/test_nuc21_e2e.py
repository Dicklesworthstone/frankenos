#!/usr/bin/env python3
"""NUC.21 G0 integrated verification harness (`fos-ee4` / `fos-4sup2`).

Exercises `fos-nucleus-collections` across:
  - `--lane cli-controls`: 4 CLI property/OOM/concurrent-radix checks, each compared
    with an exact payload computed here, a negative control (`refusal-check`) whose
    must-refuse operations are judged against a hand-written table, PLUS the static
    infallible-allocation lint audit over `crates/nucleus/fos-nucleus-collections/src/lib.rs`
    (verifying `#![forbid(unsafe_code)]`, `#![no_std]`, zero `vec![` / `Box::new` /
    `Vec::with_capacity` / unguarded allocations).
  - `--lane miri`: runs every `cli-controls` check PLUS live pinned Miri (`cargo miri test
    --test nuc21`) on weak-memory seeds 42 and 1337.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "nucleus" / "fos-nucleus-collections"
LIB_RS = CRATE_DIR / "src" / "lib.rs"
SLOTS_RS = CRATE_DIR / "src" / "slots.rs"
LIB_MODULES: tuple[Path, ...] = (LIB_RS, SLOTS_RS)

FORBIDDEN_INFALLIBLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vec_macro", re.compile(r"\bvec!")),
    ("box_new", re.compile(r"\bBox::new\s*\(")),
    ("vec_with_capacity", re.compile(r"\bVec::with_capacity\s*\(")),
    ("to_vec", re.compile(r"\.to_vec\s*\(")),
    ("to_owned", re.compile(r"\.to_owned\s*\(")),
    ("unsafe_keyword", re.compile(r"\bunsafe\b")),
)

CLI_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-c6l-fallible-vec-model", ["vec-check"], 0),
    ("fos-c6l-fallible-map-btree-model", ["map-check"], 0),
    ("fos-c6l-alloc-failure-rollback-sweep", ["alloc-fail-sweep"], 0),
    ("fos-e6n-radix-concurrent-reclamation", ["radix-check"], 0),
    ("fos-ee4-refusals-negative-control", ["refusal-check"], 0),
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_json_object(raw: str) -> dict[str, object] | None:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _decode_partial(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _json_scalar_kind(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    return "other"


def current_git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def miri_tmpdir() -> str:
    """TMPDIR for `cargo miri`, outside this repository.

    `cargo miri` builds its sysroot in a scratch Cargo project under TMPDIR.
    When TMPDIR sits inside the checkout (RCH workers put it there), the root
    [workspace] claims that project and every Miri case fails before running.
    """
    base = Path(tempfile.gettempdir()).resolve()
    if base == ROOT or ROOT in base.parents:
        base = Path("/tmp")
    return str(base)


def make_scratch_dir() -> Path:
    base_str = os.environ.get("BIG_SCRATCH") or miri_tmpdir()
    base = Path(base_str).resolve()
    if base == ROOT or ROOT in base.parents:
        base = Path("/tmp")
    path = base / f"nuc21-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def strip_comments_and_strings(text: str) -> str:
    """Strip Rust // line comments, /* */ block comments (nested), raw/byte/C string literals, and char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        prev_is_ident = i > 0 and _is_ident_char(text[i - 1])
        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        if not prev_is_ident:
            raw_prefix = 0
            if ch == "r":
                raw_prefix = 1
            elif ch in ("b", "c") and nxt == "r":
                raw_prefix = 2
            if raw_prefix > 0:
                j = i + raw_prefix
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    j += 1
                    out.append(" ")
                    closing = '"' + ("#" * hashes)
                    while j < n:
                        if text.startswith(closing, j):
                            j += len(closing)
                            break
                        if text[j] == "\n":
                            out.append("\n")
                        j += 1
                    i = j
                    continue
        # Byte/C normal string prefixes: b"...", c"..."
        if not prev_is_ident and ch in ("b", "c") and nxt == '"':
            in_str = True
            out.append(" ")
            i += 2
            continue
        # Byte char literal b'...' or char literal '...' (without matching lifetimes like 'a)
        char_start = -1
        if not prev_is_ident and ch == "b" and nxt == "'":
            char_start = i + 1
        elif ch == "'":
            char_start = i
        if char_start >= 0 and char_start + 1 < n:
            if text[char_start + 1] == "\\":
                j = char_start + 2
                if j < n and text[j] != "\n":
                    j += 1
                    while j < n and text[j] not in ("'", "\n") and (j - char_start) <= 12:
                        j += 1
                    if j < n and text[j] == "'":
                        out.append(" ")
                        i = j + 1
                        continue
            elif text[char_start + 1] not in ("'", "\n") and char_start + 2 < n and text[char_start + 2] == "'":
                out.append(" ")
                i = char_start + 3
                continue
        if ch == '"':
            in_str = True
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_infallible_alloc_lint(path: Path, *, require_crate_attrs: bool = True) -> tuple[bool, list[str]]:
    raw = path.read_text(encoding="utf-8")
    code = strip_comments_and_strings(raw)
    violations: list[str] = []
    if require_crate_attrs:
        if "#![no_std]" not in code:
            violations.append(f"missing #![no_std] in {path.name}")
        if "#![forbid(unsafe_code)]" not in code:
            violations.append(f"missing #![forbid(unsafe_code)] in {path.name}")
    for label, pat in FORBIDDEN_INFALLIBLE_PATTERNS:
        if pat.search(code):
            violations.append(f"forbidden pattern `{label}` in {path.name}")
    return not violations, violations


def check_library_infallible_alloc_lint(paths: tuple[Path, ...] = LIB_MODULES) -> tuple[bool, list[str]]:
    violations: list[str] = []
    for idx, mod_path in enumerate(paths):
        _, mod_violations = check_infallible_alloc_lint(mod_path, require_crate_attrs=(idx == 0))
        violations.extend(mod_violations)
    return not violations, violations


def map_check_entries() -> int:
    """Replay `map-check`'s generator over a dict, independent of FallibleMap."""
    mask = (1 << 64) - 1
    state = 0x5EED_CAFE_1234_5678
    model: dict[int, int] = {}
    for _ in range(300):
        state = (state * 6364136223846793005 + 1442695040888963407) & mask
        key = (state >> 32) % 64
        if (state >> 60) % 3 in (0, 1):
            model[key] = state & 0xFFFF_FFFF
        else:
            model.pop(key, None)
    return len(model)


def growth_charges(items: int) -> int:
    """std's Vec grows from 4 slots by doubling; each growth charges the budget once."""
    charges, capacity = 0, 0
    for n in range(1, items + 1):
        if n > capacity:
            capacity = max(4, capacity * 2)
            charges += 1
    return charges


RADIX_KEYS = (*range(8), *range(192, 200))
RADIX_FANOUT = 64

# `refusal-check` (`fos-ee4`): what each operation that must be refused returns,
# written from the contract, not from a run. An accepted refusal fails the row.
REFUSALS = {
    "radix_key_out_of_range": "Err(KeyOutOfRange)",
    "radix_foreign_directory_insert": "Err(DirectoryMismatch)",
    "radix_first_insert": "Ok(None)",
    "radix_foreign_directory_lookup": "Err(DirectoryMismatch)",
    "radix_replace_while_pinned": f"Ok(Some({0x11}))",
    "radix_reclaim_while_pinned": "0",
    "radix_new_key_while_slot_held": "Err(SlotsExhausted)",
    "radix_pinned_lookup": f"Ok(Some({0x12}))",
    "radix_reclaim_after_unpin": "1",
    "radix_new_key_after_reclaim": "Ok(None)",
    "vec_insert_past_end": "Err(Refused { error: IndexOutOfBounds, value: 42 })",
    "vec_push_refused": "Err(Refused { error: AllocFailed, value: 7 })",
    "vec_len_unchanged": "true",
    "map_insert_refused": "Err(Refused { error: AllocFailed, value: (900, 90) })",
}


def expected_payload(case_id: str) -> dict[str, object] | None:
    sweep = growth_charges(40)
    return {
        # 128 pushes and a 3-item extend, less one pop and one swap_remove.
        "fos-c6l-fallible-vec-model": {
            "unit": "fos-c6l", "status": "passed", "len": 128 + 3 - 2,
            "model_equal": True, "oob_refused": True,
        },
        "fos-c6l-fallible-map-btree-model": {
            "unit": "fos-c6l", "status": "passed", "entries": map_check_entries(),
            "btree_model_equal": True,
        },
        "fos-c6l-alloc-failure-rollback-sweep": {
            "unit": "fos-c6l", "status": "passed", "vec_rollbacks": sweep,
            "map_rollbacks": sweep, "update_zero_alloc": True,
        },
        # Reads by the two threads vary by schedule; validate_cli checks them apart.
        "fos-e6n-radix-concurrent-reclamation": {
            "unit": "fos-e6n", "status": "passed", "pending_reclaim": 0,
            "allocated_leaves": len({k // RADIX_FANOUT for k in RADIX_KEYS}),
            "model_equal": True,
        },
        "fos-ee4-refusals-negative-control": {"unit": "fos-ee4", "observed": REFUSALS},
    }.get(case_id)


def first_difference(expected: object, observed: object, path: str = "") -> str | None:
    if isinstance(expected, dict) and isinstance(observed, dict):
        for key in [*expected, *(k for k in observed if k not in expected)]:
            found = first_difference(expected.get(key), observed.get(key), f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(expected, list) and isinstance(observed, list):
        if len(expected) != len(observed):
            return f"{path or '.'}: expected len {len(expected)}, observed len {len(observed)}"
        for idx, (exp_item, obs_item) in enumerate(zip(expected, observed)):
            found = first_difference(exp_item, obs_item, f"{path}[{idx}]")
            if found:
                return found
        return None
    if _json_scalar_kind(expected) == _json_scalar_kind(observed) and expected == observed:
        return None
    return f"{path or '.'}: expected {expected!r}, observed {observed!r}"


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    expected = expected_payload(case_id)
    if expected is None:
        return f"missing validator for {case_id}"
    observed = dict(payload)
    if case_id == "fos-e6n-radix-concurrent-reclamation":
        reads = observed.pop("concurrent_reads", None)
        if not isinstance(reads, int) or isinstance(reads, bool) or reads <= 0:
            return f"no concurrent reads observed: {reads!r}"
    return first_difference(expected, observed)


MIRI_TIMEOUT_S = 180
# Every test in tests/nuc21.rs; a run with fewer passing never counts.
NUC21_TESTS = 6


def miri_available() -> bool:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def run_miri_seed(seed: int, target_dir: Path) -> tuple[bool, int | None, str]:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["MIRIFLAGS"] = f"-Zmiri-preemption-rate=0.2 -Zmiri-seed={seed}"
    try:
        proc = subprocess.run(
            [
                "cargo",
                "miri",
                "test",
                "--manifest-path",
                "Cargo.toml",
                "--test",
                "nuc21",
                "--offline",
                "-j",
                "1",
            ],
            cwd=str(CRATE_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    except OSError as exc:
        return False, None, f"oserror: {exc}"
    combined = proc.stdout + "\n" + proc.stderr
    ok = proc.returncode == 0 and f"{NUC21_TESTS} passed; 0 failed" in combined
    return ok, proc.returncode, combined[-400:]


class Nuc21UnitTests(unittest.TestCase):
    def test_real_lib_rs_passes_infallible_alloc_lint(self) -> None:
        ok, violations = check_library_infallible_alloc_lint(LIB_MODULES)
        self.assertTrue(ok, f"unexpected lint violations: {violations}")
        self.assertEqual(violations, [])
        # Guard against NUC21_TESTS drifting behind tests/nuc21.rs again.
        nuc21_rs = (CRATE_DIR / "tests" / "nuc21.rs").read_text(encoding="utf-8")
        actual_tests = len(re.findall(r"(?m)^\s*#\[test\]\s*$", nuc21_rs))
        self.assertEqual(NUC21_TESTS, actual_tests)

    def test_planted_raw_string_and_char_escape_bypasses_are_caught(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nuc21-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            for name, snippet, expected_tag in (
                ("raw_unsafe.rs", '#![no_std]\n#![forbid(unsafe_code)]\nconst S: &str = r#""#;\nunsafe fn bad() {}\n', "unsafe_keyword"),
                ("byte_raw_vec.rs", '#![no_std]\n#![forbid(unsafe_code)]\nconst B: &[u8] = br##""##;\nfn f() { let _ = vec![1]; }\n', "vec_macro"),
                ("hex_quote_char.rs", "#![no_std]\n#![forbid(unsafe_code)]\nconst Q: char = '\\x22';\nfn f() { let _ = Box::new(1); }\n", "box_new"),
                ("unicode_quote_char.rs", "#![no_std]\n#![forbid(unsafe_code)]\nconst Q: char = '\\u{0022}';\nfn f() { let _ = Vec::with_capacity(4); }\n", "vec_with_capacity"),
            ):
                p = Path(td) / name
                p.write_text(snippet, encoding="utf-8")
                ok, violations = check_infallible_alloc_lint(p)
                self.assertFalse(ok, f"{name} bypassed lint!")
                self.assertTrue(any(expected_tag in v for v in violations), f"{name}: {violations}")

            clean = Path(td) / "clean.rs"
            clean.write_text(
                '//! unsafe vec! Box::new(1)\n'
                '#![no_std]\n'
                '#![forbid(unsafe_code)]\n'
                '/* /* nested unsafe vec! */ */\n'
                'const DOC: &str = r#"unsafe vec![1] Box::new(1)"#;\n'
                "fn life<'a>(x: &'a u8) -> &'a u8 { x }\n",
                encoding="utf-8",
            )
            ok, violations = check_infallible_alloc_lint(clean)
            self.assertTrue(ok, f"clean snippet tripped lint: {violations}")

    def test_validate_cli_positive_and_planted_type_bypasses(self) -> None:
        for case_id, _, _ in CLI_CASES:
            payload = dict(expected_payload(case_id) or {})
            if case_id == "fos-e6n-radix-concurrent-reclamation":
                payload["concurrent_reads"] = 42
            self.assertIsNone(validate_cli(case_id, payload), f"valid {case_id} failed")

        bad_vec = dict(expected_payload("fos-c6l-fallible-vec-model") or {})
        bad_vec["len"] = 129.0
        self.assertIsNotNone(validate_cli("fos-c6l-fallible-vec-model", bad_vec))

        bad_radix = dict(expected_payload("fos-e6n-radix-concurrent-reclamation") or {})
        bad_radix["concurrent_reads"] = True
        self.assertIsNotNone(validate_cli("fos-e6n-radix-concurrent-reclamation", bad_radix))

        bad_radix2 = dict(expected_payload("fos-e6n-radix-concurrent-reclamation") or {})
        bad_radix2["concurrent_reads"] = 10
        bad_radix2["pending_reclaim"] = False
        self.assertIsNotNone(validate_cli("fos-e6n-radix-concurrent-reclamation", bad_radix2))

        self.assertIsNotNone(validate_cli("unknown-case", {}))

    def test_json_duplicate_keys_nan_and_canary_redaction_in_events(self) -> None:
        self.assertIsNone(parse_json_object('{"status":"passed","status":"failed"}'))
        self.assertIsNone(parse_json_object('{"len": NaN}'))
        self.assertIsNone(parse_json_object('{"len": Infinity}'))
        self.assertIsNone(parse_json_object('["list"]'))

        with tempfile.TemporaryDirectory(prefix="nuc21-canary-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            fake_bin = Path(td) / "fake-collections"
            fake_bin.write_text(
                '#!/bin/sh\n'
                'printf \'{"unit":"fos-c6l","status":"passed","leak":"%s"}\\n\' "$FOS_NUC21_CANARY"\n',
                encoding="utf-8",
            )
            fake_bin.chmod(0o755)
            events_file = Path(td) / "events.jsonl"
            rc = main(["--bin", str(fake_bin), "--events", str(events_file)])
            self.assertEqual(rc, 1)
            raw_events = events_file.read_text(encoding="utf-8")
            self.assertNotIn("CANARY_NUC21_", raw_events)

    def test_missing_bin_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nuc21-missing-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            self.assertEqual(main(["--bin", str(Path(td) / "missing")]), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NUC.21 G0 integrated harness (fos-ee4).")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls and exit")
    parser.add_argument("--bin", type=Path, help="Path to compiled fos-nucleus-collections binary")
    parser.add_argument("--lane", choices=("cli-controls", "miri"), default="cli-controls")
    parser.add_argument("--events", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Nuc21UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if args.bin is None:
        parser.error("the following arguments are required: --bin")

    binary = args.bin.resolve()
    if not binary.is_file():
        print(json.dumps({"status": "did-not-run", "error": f"binary not found: {binary}"}))
        return 2

    run_id = f"nuc21-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_NUC21_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    failures: list[str] = []

    step = 0
    for case_id, cli_args, expected_exit in CLI_CASES:
        step += 1
        env = os.environ.copy()
        env["FOS_NUC21_CANARY"] = canary
        t0 = time.monotonic()
        returncode: int | None = None
        stdout_text = ""
        stderr_text = ""
        exec_error: str | None = None
        try:
            proc = subprocess.run(
                [str(binary), *cli_args],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                env=env,
                check=False,
                timeout=30,
            )
            returncode = proc.returncode
            stdout_text = proc.stdout
            stderr_text = proc.stderr
        except subprocess.TimeoutExpired as exc:
            stdout_text = _decode_partial(exc.stdout)
            stderr_text = _decode_partial(exc.stderr)
            exec_error = f"timeout after {exc.timeout}s"
        except OSError as exc:
            exec_error = f"oserror: {exc}"
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in stdout_text) or (canary in stderr_text)
        payload = None if (leaked or exec_error is not None) else parse_json_object(stdout_text)

        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif exec_error is not None:
            divergence = exec_error
        elif returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {returncode}"
        elif payload is None:
            divergence = f"non-JSON stdout: {stdout_text[:200]!r}"
        else:
            divergence = validate_cli(case_id, payload)
        if divergence is not None:
            failures.append(f"{case_id}: {divergence}")
        events.append(
            {
                "run": run_id,
                "step": step,
                "case": case_id,
                "tree": tree,
                "expected": {"exit": expected_exit, "payload": expected_payload(case_id)},
                "observed": {"exit": returncode, "payload": None if leaked else payload},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
            }
        )

    # Static infallible-allocation lint check over lib.rs and submodules (`fos-4sup2`).
    step += 1
    t0 = time.monotonic()
    lint_ok, lint_violations = check_library_infallible_alloc_lint(LIB_MODULES)
    lint_div = None if lint_ok else f"infallible-allocation lint violations: {lint_violations}"
    if lint_div:
        failures.append(f"fos-4sup2-infallible-alloc-lint: {lint_div}")
    events.append(
        {
            "run": run_id,
            "step": step,
            "case": "fos-4sup2-infallible-alloc-lint",
            "tree": tree,
            "expected": {"clean": True},
            "observed": {"clean": lint_ok, "violations": lint_violations},
            "first_divergence": lint_div,
            "leaked_canary": False,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }
    )

    miri_status = "did-not-run"
    missing_lanes: list[str] = []
    if args.lane == "miri":
        if not miri_available():
            missing_lanes.append("live_miri_weak_memory")
        else:
            miri_target = scratch / "miri-target"
            miri_ok = True
            miri_incomplete = False
            for seed in (42, 1337):
                step += 1
                t0 = time.monotonic()
                ok, rc, tail = run_miri_seed(seed, miri_target)
                cid = f"fos-e6n-miri-radix-seed-{seed}"
                if rc is None:
                    miri_incomplete = True
                    missing_lanes.append(cid)
                    div = f"miri seed {seed} did-not-run: {tail}"
                else:
                    div = None if ok else f"miri seed {seed} failed (rc={rc}): {tail}"
                    if div:
                        miri_ok = False
                        failures.append(f"{cid}: {div}")
                events.append(
                    {
                        "run": run_id,
                        "step": step,
                        "case": cid,
                        "tree": tree,
                        "expected": {"exit": 0},
                        "observed": {"exit": rc},
                        "first_divergence": div,
                        "leaked_canary": False,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            if not miri_ok:
                miri_status = "failed"
            elif miri_incomplete:
                miri_status = "did-not-run"
            else:
                miri_status = "passed"

    out_events = args.events or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    seen = Counter(str(e["case"]) for e in events)
    if any(n > 1 for n in seen.values()):
        failures.append("duplicate cases recorded")

    passed = sum(1 for e in events if e["first_divergence"] is None and e["leaked_canary"] is False)
    if failures:
        status = "failed"
        exit_code = 1
    elif missing_lanes:
        status = "did-not-run"
        exit_code = 2
    else:
        status = "passed"
        exit_code = 0

    summary = {
        "run": run_id,
        "tree": tree,
        "lane": args.lane,
        "evidence_class": "Simulated+Static+MiriWeakMemory" if miri_status == "passed" else "Simulated+Static",
        "status": status,
        "infallible_alloc_lint": "clean" if lint_ok else "failed",
        "live_miri_weak_memory": miri_status,
        "missing_lanes": missing_lanes,
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": len(failures),
        "failures": failures,
        "events_path": str(out_events),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
