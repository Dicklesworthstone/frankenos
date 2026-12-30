#!/usr/bin/env python3
"""FRM.11 G0 integrated end-to-end verification harness (`fos-rv5` / `fos-g2vf3`).

Joins:
  - `fos-m69` (Miri coverage disposition table, multi-seed weak-memory Miri run
    on the safe `fos-frm11` suite, live Miri UB negative control in isolated
    `$BIG_SCRATCH`, AND live Miri unsupported-instruction `asm!` negative control
    strictly classified as `unsupported_instruction` — NEVER defect sensitivity!)
  - `fos-tdm` (Kani tool-pin + vacuity checks, bounded exhaustive verification of
    page-table/ring/frame-metadata models + weakened-guard counterexample control,
    AND honest three-state live `cargo-kani` probe returning `did-not-run` if Kani
    is not installed rather than fabricating a pass!)
  - `fos-g2vf3` (§6.10 `fos-frame-simd` scalar KATs + differential self-test +
    injected mismatch fallback to scalar with separate supported/executed reporting).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FRM11_MANIFEST = ROOT / "crates" / "lab" / "fos-frm11" / "Cargo.toml"

_MIRI_OK_RE = re.compile(r"^test result: ok\. [1-9]\d* passed; 0 failed; 0 ignored;", re.MULTILINE)
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_non_finite)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _contains_canary(obj: Any, canary: str) -> bool:
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def _is_pos_int(val: object) -> bool:
    return type(val) is int and val > 0


def _decode_stream(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


MIRI_TIMEOUT_S = 180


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
    path = base / f"frm11-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = _decode_stream(text)
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _contains_canary(json.loads(line), canary):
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


def run_cli(
    bin_path: Path, args: list[str], canary: str
) -> tuple[int | None, str, str, dict[str, Any] | None, bool]:
    env = os.environ.copy()
    env["FOS_FRM11_CANARY_TOKEN"] = canary
    try:
        proc = subprocess.run(
            [str(bin_path), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        return None, "", "subject timed out", None, leaked
    except OSError as exc:
        return None, "", f"exec_error:{type(exc).__name__}", None, False
    leaked = _text_contains_canary(proc.stdout, canary) or _text_contains_canary(proc.stderr, canary)
    parsed: dict[str, Any] | None = None
    try:
        raw = _strict_json_loads(proc.stdout)
        if isinstance(raw, dict):
            parsed = raw
            if _contains_canary(parsed, canary):
                leaked = True
    except (ValueError, RecursionError):
        parsed = None
    return proc.returncode, proc.stdout, proc.stderr, parsed, leaked


def run_miri_cmd(
    manifest_path: Path,
    target_dir: Path,
    miri_flags: str,
    canary: str,
    test_target: str | None = None,
) -> tuple[int | None, str, str]:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["FOS_FRM11_CANARY_TOKEN"] = canary
    env["CARGO_TARGET_DIR"] = str(target_dir.resolve())
    env["MIRIFLAGS"] = miri_flags
    crate_dir = manifest_path.resolve().parent
    cmd = [
        "cargo",
        "miri",
        "test",
        "--manifest-path",
        "Cargo.toml",
        "--offline",
        "-j",
        "1",
    ]
    if test_target is not None:
        cmd.extend(["--test", test_target])
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(crate_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        if canary and (_text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)):
            return None, canary, "timeout with canary leak"
        return None, "", f"did not finish within {MIRI_TIMEOUT_S}s"
    except OSError as exc:
        return None, "", f"exec_error:{type(exc).__name__}"
    return proc.returncode, proc.stdout, proc.stderr


def write_scratch_miri_fixture(parent: Path, name: str, test_body: str) -> Path:
    crate_dir = parent / name
    src_dir = crate_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    toolchain = ROOT / "rust-toolchain.toml"
    if toolchain.is_file():
        (crate_dir / "rust-toolchain.toml").write_text(
            toolchain.read_text(encoding="utf-8"), encoding="utf-8"
        )
    (crate_dir / "Cargo.toml").write_text(
        f'[workspace]\n[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\npublish = false\n',
        encoding="utf-8",
    )
    (src_dir / "lib.rs").write_text(test_body, encoding="utf-8")
    return crate_dir / "Cargo.toml"


KANI_TIMEOUT_S = 900
# (crate, harness, declared unwind bound, expectation). The weakened harness must fail on the
# independent safety property and yield a concrete counterexample. A `refuted` one leaves out one
# check of the code beside it, and its own assertion must fail.
FRM11, FRAME_API = "crates/lab/fos-frm11", "crates/frame/fos-frame-api"
KANI_HARNESSES = (
    (FRM11, "kani_prove_frame_metadata_safety", 6, "verified"),
    (FRM11, "kani_prove_ring_index_bounds", 9, "verified"),
    (FRM11, "kani_refute_weakened_frame_guard", 6, "counterexample"),
    # The typed page tables themselves (`FRM.05`, `fos-zyju8`).
    (FRAME_API, "mmu::proofs::mappings_never_share_an_address_or_a_frame", 6, "verified"),
    (FRAME_API, "mmu::proofs::refute_comparing_only_the_starts", 6, "refuted"),
    (FRAME_API, "mmu::proofs::a_frame_leaves_only_by_its_own_token", 6, "verified"),
    (FRAME_API, "mmu::proofs::a_pcid_never_shows_another_root", 6, "verified"),
    (FRAME_API, "mmu::proofs::refute_recycling_a_pcid_without_a_flush", 6, "refuted"),
    (FRAME_API, "mmu::proofs::an_asid_never_shows_another_root", 6, "verified"),
    (FRAME_API, "mmu::proofs::refute_rolling_over_without_a_flush", 6, "refuted"),
    (FRAME_API, "mmu::proofs::no_answer_owed_means_no_stale_translation", 9, "verified"),
    (FRAME_API, "mmu::proofs::refute_waking_without_a_flush", 9, "refuted"),
    (FRAME_API, "mmu::proofs::a_processor_runs_only_code_it_synchronised_with", 9, "verified"),
    (FRAME_API, "mmu::proofs::a_split_waits_for_every_answer", 9, "verified"),
)
KANI_SAFETY_ASSERTION = "assertion failed: independent_frame_safety_property(st, next)"


def first_match(pattern: str, text: str) -> str | None:
    found = re.search(pattern, text)
    return found.group(1) if found else None


def kani_counterexample(text: str) -> list[int]:
    """The concrete `kani::any()` bytes from Kani's concrete-playback output."""
    block = text.split("concrete_vals", 1)[-1] if "concrete_vals" in text else ""
    return [int(v) for v in re.findall(r"vec!\[(\d+)\]", block)]


def replays_weakened_violation(choices: list[int]) -> bool:
    """Independently replay a counterexample: weakened transitions until the first unsafe one."""
    ops = ("Alloc", "Map", "Unmap", "Retire", "Reclaim")
    allowed = {
        ("Free", "Alloc"): "Allocated",
        ("Allocated", "Map"): "Mapped",
        ("Free", "Map"): "Mapped",  # the seeded weakened guard
        ("Mapped", "Unmap"): "Allocated",
        ("Allocated", "Retire"): "Retired",
        ("Retired", "Reclaim"): "Free",
    }
    unsafe = {("Free", "Mapped"), ("Free", "Retired"), ("Mapped", "Free"),
              ("Mapped", "Retired"), ("Retired", "Mapped")}
    state = "Free"
    for choice in choices:
        nxt = allowed.get((state, ops[choice % 5]))
        if nxt is None:
            continue
        if (state, nxt) in unsafe:
            return True
        state = nxt
    return False


def _resolve_kani_bundle_tools(
    raw_kani_home: str | None, version: str | None
) -> tuple[Path, Path, Path] | None:
    """Resolve and validate pinned Kani bundle tools (`rustc` and `cbmc`) inside `kani_home`."""
    if not version or not _SEMVER_RE.fullmatch(version):
        return None
    try:
        kani_home = (Path(raw_kani_home) if raw_kani_home else Path.home() / ".kani").resolve()
        bundle = (kani_home / f"kani-{version}").resolve()
    except OSError:
        return None
    if not bundle.is_relative_to(kani_home):
        return None
    rustc_bin = (bundle / "toolchain" / "bin" / "rustc").resolve()
    cbmc_bin = (bundle / "bin" / "cbmc").resolve()
    for tool in (rustc_bin, cbmc_bin):
        if not tool.is_relative_to(bundle) or not tool.is_file() or not os.access(tool, os.X_OK):
            return None
    return kani_home, rustc_bin, cbmc_bin


def _validate_miri_surface_payload(p: dict[str, Any]) -> str | None:
    row_count = p.get("row_count")
    rows = p.get("rows")
    if (
        p.get("status") == "passed"
        and p.get("publication_ok") is True
        and type(row_count) is int
        and row_count >= 6
        and isinstance(rows, list)
        and len(rows) == row_count
        and all(
            isinstance(row, dict) and row.get("miri_substitutes_qualify_hardware") is False
            for row in rows
        )
    ):
        return None
    return "unexpected miri-surface report"


def _validate_bounded_clean_payload(p: dict[str, Any]) -> str | None:
    if (
        p.get("status") == "passed"
        and p.get("evidence_class") == "Simulated"
        and p.get("weaken_guard") is False
        and _is_pos_int(p.get("transitions_checked"))
        and _is_pos_int(p.get("pt_cases_checked"))
        and _is_pos_int(p.get("ring_cases_checked"))
        and p.get("counterexample") is None
    ):
        return None
    return "unexpected clean bounded-check report"


def _validate_bounded_weakened_payload(p: dict[str, Any]) -> str | None:
    ce = p.get("counterexample")
    if (
        p.get("status") == "failed"
        and p.get("weaken_guard") is True
        and isinstance(ce, str)
        and "Free --[Map]--> Mapped" in ce
    ):
        return None
    return "weakened guard did not yield expected counterexample"


def run_live_kani(
    kani_bin: Path,
    bin_path: Path,
    scratch: Path,
    run_id: str,
    tree: str,
    canary: str,
    events: list[dict[str, Any]],
    failures: list[str],
) -> str:
    """Run the pinned Kani lane. Returns passed, failed or did-not-run."""
    def run(cmd: list[str], **kw: Any) -> tuple[int | None, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False,
                                  timeout=KANI_TIMEOUT_S, **kw)  # ubs:ignore — executable resolved and verified via shutil.which/os.X_OK with containment check
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"{type(exc).__name__}: {exc}"
        return proc.returncode, proc.stdout + "\n" + proc.stderr

    # 1. Observe the tool actually installed: Kani, its rustc driver and its CBMC.
    rc, out = run([str(kani_bin), "--version"])
    version = first_match(r"(\d+\.\d+\.\d+)", out) if rc == 0 else None
    raw_home = os.environ.get("KANI_HOME")
    resolved = _resolve_kani_bundle_tools(raw_home, version)
    kani_home = resolved[0] if resolved else Path(raw_home or Path.home() / ".kani")
    rustc: str | None = None
    cbmc: str | None = None
    if resolved is not None:
        _, rustc_bin, cbmc_bin = resolved
        rustc_rc, rustc_out = run([str(rustc_bin), "--version"])
        cbmc_rc, cbmc_out = run([str(cbmc_bin), "--version"])
        rustc = rustc_out.strip().splitlines()[0] if rustc_rc == 0 and rustc_out.strip() else None
        cbmc = first_match(r"\((cbmc-[\d.]+)\)", cbmc_out) if cbmc_rc == 0 else None
    if not (version and rustc and cbmc):
        events.append({"run": run_id, "step": 100, "case": "fos-tdm-live-kani-tool-probe",
                       "tree": tree, "expected": {"tool": "pinned Kani bundle"},
                       "observed": {"kani": version, "rustc": rustc, "cbmc": cbmc,
                                    "kani_home": str(kani_home)},
                       "first_divergence": "did-not-run: Kani tool or bundle unavailable",
                       "leaked_canary": False, "elapsed_ms": 0, "replay_cmd": f"{kani_bin} --version"})
        return "did-not-run"

    # 2. Run each harness in its crate, a few at a time and each in a target directory of its
    #    own, so that none waits for the build lock of another. CBMC's goto-cc preprocesses
    #    Kani's C library with the host C compiler; on macOS use Apple's toolchain, whose
    #    headers goto-cc parses (a GCC 16 C23 stddef.h is rejected).
    env = dict(os.environ, KANI_HOME=str(kani_home))
    if sys.platform == "darwin":
        env["PATH"] = "/usr/bin:" + env.get("PATH", "")
    status = "passed"
    total_checks = 0

    def prove(numbered: tuple[int, tuple[str, str, int, str]]) -> tuple[Any, ...]:
        step, (crate, harness, bound, expectation) = numbered
        cmd = [str(kani_bin), "--exact", "--harness", harness]
        if expectation == "counterexample":
            cmd += ["-Z", "concrete-playback", "--concrete-playback=print"]
        t0 = time.monotonic()
        rc, out = run(cmd, cwd=str(ROOT / crate),
                      env=dict(env, CARGO_TARGET_DIR=str(scratch / f"kani-target-{step}")))
        return step, crate, harness, bound, expectation, cmd, rc, out, int((time.monotonic() - t0) * 1000)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        proved = list(pool.map(prove, enumerate(KANI_HARNESSES, start=101)))
    for step, crate, harness, bound, expectation, cmd, rc, out, elapsed_ms in proved:
        failed_n = first_match(r"\*\* (\d+) of \d+ failed", out)
        checks_n = first_match(r"\*\* \d+ of (\d+) failed", out)
        verdict = first_match(r"VERIFICATION:- (SUCCESSFUL|FAILED)", out)
        covered = re.search(r"\*\* (\d+) of (\d+) cover properties satisfied", out)
        choices: list[int] = []
        if rc is None:
            divergence = "did-not-run: kani execution unavailable or timed out"
            if status == "passed":
                status = "did-not-run"
        elif expectation == "verified":
            # A case that `cover` names and no input reaches makes the proof empty there.
            divergence = None if (rc == 0 and verdict == "SUCCESSFUL" and failed_n == "0"
                                  and checks_n and int(checks_n) > 0
                                  and (crate == FRM11 or (covered and int(covered[2]) > 0 and covered[1] == covered[2]))) else (
                f"expected a non-vacuous proof, observed rc={rc} verdict={verdict} "
                f"failed={failed_n} checks={checks_n} covered={covered and covered[0]}")
            if divergence is None:
                total_checks += int(checks_n)
        elif expectation == "refuted":
            # A failed unwinding or overflow check would say nothing about the rule.
            reasons = set(re.findall(r"^Failed Checks: (.*)$", out, re.M))
            divergence = None if (rc == 0 and "encountered one or more panics as expected" in out
                                  and reasons
                                  and all(r.startswith("assertion failed: ") for r in reasons)) else (
                f"expected the rule to break, observed rc={rc} verdict={verdict} "
                f"reasons={sorted(reasons)}")
        else:
            choices = kani_counterexample(out)
            divergence = None if (rc != 0 and verdict == "FAILED"
                                  and KANI_SAFETY_ASSERTION in out
                                  and replays_weakened_violation(choices)) else (
                f"expected a safety counterexample, observed rc={rc} verdict={verdict} "
                f"choices={choices}")
        leaked = canary in out
        if leaked:
            divergence = "canary leaked"
        events.append({
            "run": run_id, "step": step, "case": f"fos-tdm-live-kani-{harness}", "tree": tree,
            "fixture": sha256_bytes(f"{harness}|unwind={bound}".encode())[:16],
            "expected": {"lane": "Kani", "crate": crate, "harness": harness, "unwind": bound,
                         "outcome": expectation},
            "observed": {"exit": rc, "verdict": verdict, "checks": checks_n,
                         "failed_checks": failed_n, "counterexample": choices or None},
            "first_divergence": divergence, "leaked_canary": leaked, "elapsed_ms": elapsed_ms,
            "replay_cmd": (f"KANI_HOME={kani_home} cargo kani --manifest-path "
                           f"{crate}/Cargo.toml {' '.join(cmd[1:])}"),
        })
        if leaked or (rc is not None and divergence is not None):
            status = "failed"
            failures.append(f"fos-tdm-live-kani-{harness}: {divergence or 'canary leaked'}")

    # 3. Check the observed tool and live check count against the frozen pin.
    if status == "passed":
        pin_args = ["kani-pin-check", "--observed-kani", version, "--observed-rustc", rustc,
                    "--observed-cbmc", cbmc, "--checks", str(total_checks),
                    "--unwind", str(min(b for _, _, b, _ in KANI_HARNESSES))]
        rc, stdout, stderr, payload, pin_leaked = run_cli(bin_path, pin_args, canary)
        code = payload.get("code") if isinstance(payload, dict) else None
        pstatus = payload.get("status") if isinstance(payload, dict) else None
        divergence = (
            "canary leaked"
            if pin_leaked
            else (None if (rc == 0 and code == "OK" and pstatus == "passed") else f"pin check rc={rc} code={code}")
        )
        events.append({
            "run": run_id, "step": 101 + len(KANI_HARNESSES), "case": "fos-tdm-live-kani-pin", "tree": tree,
            "expected": {"code": "OK"},
            "observed": {"exit": rc, "code": None if pin_leaked else code, "kani": version, "rustc": rustc,
                         "cbmc": cbmc, "checks": total_checks},
            "first_divergence": divergence, "leaked_canary": pin_leaked,
            "elapsed_ms": 0, "replay_cmd": " ".join([str(bin_path), *pin_args]),
        })
        if divergence is not None or pin_leaked:
            status = "failed"
            failures.append(f"fos-tdm-live-kani-pin: {divergence or 'canary leaked'}")
    return status


def run_suite(
    bin_path: Path,
    events_path: Path | None,
    skip_live_miri: bool,
    lane: str = "full",
) -> int:
    if events_path is not None and events_path.is_symlink():
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": "refusing symlink events path",
                },
                indent=2,
            )
        )
        return 1
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "reason": f"Missing or non-executable fos-frm11 binary at {bin_path}",
                },
                indent=2,
            )
        )
        return 2

    run_id = f"frm11-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_FRM11_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    failures: list[str] = []

    def exec_cli_case(
        step: int,
        case_id: str,
        args: list[str],
        fixture_bytes: bytes,
        expected_exit: int,
        validator: Any,
    ) -> dict[str, Any] | None:
        t0 = time.monotonic()
        rc, stdout, stderr, payload, leaked = run_cli(bin_path, args, canary)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        divergence: str | None = None
        if leaked:
            divergence = "canary leaked"
        elif rc is None:
            divergence = stderr or "subject unavailable or timed out"
        elif rc != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {rc}"
        elif payload is None:
            divergence = "non-JSON or invalid stdout"
        else:
            divergence = validator(payload)

        obs_status = None
        if not leaked and isinstance(payload, dict) and payload.get("status") in ("passed", "failed", "unavailable"):
            obs_status = payload.get("status")

        events.append(
            {
                "run": run_id,
                "step": step,
                "case": case_id,
                "tree": tree,
                "fixture": sha256_bytes(fixture_bytes)[:16],
                "expected": {"exit": expected_exit},
                "observed": {
                    "exit": rc,
                    "status": obs_status,
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": " ".join([str(bin_path), *args]),
            }
        )
        if divergence is not None or leaked:
            failures.append(f"{case_id}: {divergence or 'canary leaked'}")
        return payload

    # 1. fos-m69: Miri vs hardware-only surface disposition table (cfg(miri) never qualifies hardware).
    exec_cli_case(
        1,
        "fos-m69-miri-surface-disposition-table",
        ["miri-surface"],
        b"miri-surface",
        0,
        _validate_miri_surface_payload,
    )

    # 2. fos-tdm: Bounded exhaustive check passes clean on good frame-metadata/page-table/ring models.
    exec_cli_case(
        2,
        "fos-tdm-bounded-models-clean",
        ["bounded-check", "--depth", "5"],
        b"bounded-clean",
        0,
        _validate_bounded_clean_payload,
    )

    # 3. fos-tdm negative control: weakened assertion admits Free -> Mapped; safety property produces counterexample!
    exec_cli_case(
        3,
        "fos-tdm-weakened-guard-counterexample",
        ["bounded-check", "--depth", "5", "--weaken-guard"],
        b"bounded-weakened",
        1,
        _validate_bounded_weakened_payload,
    )

    # 4-6. fos-tdm Kani tool-pin discipline: valid pin passes; stale pin and vacuous 0-property proof fail!
    exec_cli_case(
        4,
        "fos-tdm-kani-pin-valid",
        ["kani-pin-check"],
        b"kani-pin-ok",
        0,
        lambda p: None if (p.get("status") == "passed" and p.get("code") == "OK") else "expected OK pin",
    )
    exec_cli_case(
        5,
        "fos-tdm-kani-stale-pin-rejected",
        ["kani-pin-check", "--stale-pin"],
        b"kani-pin-stale",
        1,
        lambda p: None if (p.get("status") == "failed" and p.get("code") == "StaleToolPin") else "expected StaleToolPin",
    )
    exec_cli_case(
        6,
        "fos-tdm-kani-vacuous-proof-rejected",
        ["kani-pin-check", "--vacuous"],
        b"kani-pin-vacuous",
        1,
        lambda p: None if (p.get("status") == "failed" and p.get("code") == "VacuousProof") else "expected VacuousProof",
    )

    # 7-9. §6.10 fos-frame-simd scalar KATs, clean accelerated route, mismatch fallback to scalar, and kill-switch.
    exec_cli_case(
        7,
        "fos-g2vf3-simd-selftest-clean-aarch64",
        ["simd-selftest", "--isa", "aarch64"],
        b"simd-clean-aarch64",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("isa") == "aarch64"
                and p.get("kat_passed") is True
                and p.get("differential_passed") is True
                and p.get("cpu_supported_route") == "armv8-crc32"
                and p.get("executed_route") == "armv8-crc32"
                and p.get("fallback_evidence") is None
            )
            else "unexpected clean simd report"
        ),
    )
    exec_cli_case(
        8,
        "fos-g2vf3-simd-injected-mismatch-fallback-scalar",
        ["simd-selftest", "--isa", "x86_64", "--inject-mismatch"],
        b"simd-mismatch-x86_64",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("isa") == "x86_64"
                and p.get("kat_passed") is True
                and p.get("differential_passed") is False
                and p.get("cpu_supported_route") == "sse4.2-crc32"
                and p.get("executed_route") == "scalar"
                and isinstance(p.get("fallback_evidence"), str)
                and p["fallback_evidence"].startswith("SimdRouteFallback:")
            )
            else "injected mismatch did not select scalar with evidence"
        ),
    )
    exec_cli_case(
        9,
        "fos-g2vf3-simd-kill-switch-forces-scalar",
        ["simd-selftest", "--isa", "x86_64", "--kill-switch-scalar"],
        b"simd-kill-switch",
        0,
        lambda p: (
            None
            if (
                p.get("status") == "passed"
                and p.get("isa") == "x86_64"
                and p.get("cpu_supported_route") == "sse4.2-crc32"
                and p.get("executed_route") == "scalar"
                and p.get("kill_switch_scalar") is True
            )
            else "kill switch did not force scalar"
        ),
    )

    # 10-13. LIVE MIRI CONTROLS (`fos-m69`): run real `cargo miri test` unless lane is `cli-controls`.
    miri_available = False
    if lane != "cli-controls" and not skip_live_miri:
        probe_env = os.environ.copy()
        probe_env["TMPDIR"] = miri_tmpdir()
        try:
            probe = subprocess.run(
                ["cargo", "miri", "--version"],
                cwd=str(ROOT),
                env=probe_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            miri_available = probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            miri_available = False

    live_miri_status = "did-not-run"
    if miri_available:
        live_miri_status = "passed"
        miri_incomplete = False
        miri_target = scratch / "miri-target"
        miri_target.mkdir(parents=True, exist_ok=True)

        # 10-11. Positive Miri multi-seed weak-memory runs on fos-frm11 safe crate (`--test frm11`)!
        step_no = 10
        for seed in (42, 1337):
            t0 = time.monotonic()
            m_rc, m_out, m_err = run_miri_cmd(
                FRM11_MANIFEST,
                miri_target,
                f"-Zmiri-preemption-rate=0.5 -Zmiri-seed={seed}",
                canary,
                test_target="frm11",
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = (canary in m_out) or (canary in m_err)
            if leaked:
                div = "canary leaked"
            elif m_rc is None:
                miri_incomplete = True
                div = f"miri positive seed={seed} did-not-run: {m_err}"
            else:
                div = (
                    None
                    if (m_rc == 0 and _MIRI_OK_RE.search(m_out) is not None)
                    else f"miri positive seed={seed} failed rc={m_rc}"
                )
            events.append(
                {
                    "run": run_id,
                    "step": step_no,
                    "case": f"fos-m69-live-miri-positive-weak-memory-seed-{seed}",
                    "tree": tree,
                    "fixture": sha256_bytes(f"miri-pos-seed-{seed}".encode())[:16],
                    "expected": {"exit": 0, "lane": "Miri", "seed": seed},
                    "observed": {"exit": m_rc, "lane": "Miri", "seed": seed},
                    "first_divergence": div,
                    "leaked_canary": leaked,
                    "elapsed_ms": elapsed_ms,
                    "replay_cmd": f"MIRIFLAGS='-Zmiri-preemption-rate=0.5 -Zmiri-seed={seed}' cargo miri test --manifest-path crates/lab/fos-frm11/Cargo.toml --test frm11 --offline",
                }
            )
            if leaked or (m_rc is not None and div is not None):
                live_miri_status = "failed"
                failures.append(f"fos-m69-live-miri-positive-seed-{seed}: {div or 'canary leaked'}")
            step_no += 1

        # 12. Negative Miri defect-sensitivity control: supported invalid aliasing UB in isolated scratch crate!
        ub_src = (
            "#[test]\n"
            "fn seeded_aliasing_violation() {\n"
            "    let mut x = 10u64;\n"
            "    let p1 = &mut x as *mut u64;\n"
            "    let p2 = &mut x as *mut u64;\n"
            "    unsafe {\n"
            "        *p1 = 1;\n"
            "        *p2 = 2;\n"
            "        let _ = *p1;\n"
            "    }\n"
            "}\n"
        )
        ub_manifest = write_scratch_miri_fixture(scratch, "miri_ub_neg", ub_src)
        t0 = time.monotonic()
        ub_rc, ub_out, ub_err = run_miri_cmd(ub_manifest, miri_target, "-Zmiri-seed=42", canary)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        combined = ub_out + "\n" + ub_err
        leaked = canary in combined
        is_ub = ub_rc is not None and ub_rc != 0 and ("Undefined Behavior" in combined) and ("unsupported operation" not in combined)
        if leaked:
            div = "canary leaked"
        elif ub_rc is None:
            miri_incomplete = True
            div = f"miri invalid-access did-not-run: {ub_err}"
        else:
            div = None if is_ub else f"expected Miri Undefined Behavior diagnostic (not unsupported), rc={ub_rc}"
        events.append(
            {
                "run": run_id,
                "step": step_no,
                "case": "fos-m69-live-miri-invalid-access-ub-detected",
                "tree": tree,
                "fixture": sha256_bytes(ub_src.encode())[:16],
                "expected": {"classification": "defect_sensitivity_ub"},
                "observed": {
                    "exit": ub_rc,
                    "classification": "defect_sensitivity_ub" if is_ub else ("did-not-run" if ub_rc is None else "missed"),
                },
                "first_divergence": div,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"cargo miri test --manifest-path {ub_manifest} --offline",
            }
        )
        if leaked or (ub_rc is not None and div is not None):
            live_miri_status = "failed"
            failures.append(f"fos-m69-live-miri-invalid-access: {div or 'canary leaked'}")
        step_no += 1

        # 13. Separate Miri unsupported-instruction fixture (inline asm!): MUST be classified as
        #     `unsupported_instruction`, NEVER as defect sensitivity!
        asm_src = (
            "#[test]\n"
            "fn unsupported_inline_asm_boundary() {\n"
            "    unsafe {\n"
            "        core::arch::asm!(\"nop\");\n"
            "    }\n"
            "}\n"
        )
        asm_manifest = write_scratch_miri_fixture(scratch, "miri_asm_unsup", asm_src)
        t0 = time.monotonic()
        asm_rc, asm_out, asm_err = run_miri_cmd(asm_manifest, miri_target, "-Zmiri-seed=42", canary)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        combined = asm_out + "\n" + asm_err
        leaked = canary in combined
        is_unsup = asm_rc is not None and asm_rc != 0 and ("unsupported operation" in combined) and ("inline assembly" in combined)
        if leaked:
            div = "canary leaked"
        elif asm_rc is None:
            miri_incomplete = True
            div = f"miri unsupported-asm did-not-run: {asm_err}"
        else:
            div = None if is_unsup else f"expected Miri unsupported inline assembly diagnostic, rc={asm_rc}"
        events.append(
            {
                "run": run_id,
                "step": step_no,
                "case": "fos-m69-live-miri-unsupported-asm-classified-distinctly",
                "tree": tree,
                "fixture": sha256_bytes(asm_src.encode())[:16],
                "expected": {"classification": "unsupported_instruction_not_defect_sensitivity"},
                "observed": {
                    "exit": asm_rc,
                    "classification": (
                        "unsupported_instruction_not_defect_sensitivity"
                        if is_unsup
                        else ("did-not-run" if asm_rc is None else "misclassified")
                    ),
                },
                "first_divergence": div,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": f"cargo miri test --manifest-path {asm_manifest} --offline",
            }
        )
        if leaked or (asm_rc is not None and div is not None):
            live_miri_status = "failed"
            failures.append(f"fos-m69-live-miri-unsupported-asm: {div or 'canary leaked'}")
        if live_miri_status == "passed" and miri_incomplete:
            live_miri_status = "did-not-run"

    # Live pinned Kani lane (fos-tdm). Every verdict comes from Kani's own output for this
    # run; a missing tool, bundle or timeout is did-not-run, never a pass.
    kani_bin = os.environ.get("FOS_CARGO_KANI") or shutil.which("cargo-kani")
    kani_path: Path | None = None
    if kani_bin:
        try:
            cand = Path(kani_bin).resolve()
            if cand.is_file() and os.access(cand, os.X_OK):
                kani_path = cand
        except OSError:
            kani_path = None
    live_kani_status = "did-not-run"
    if lane in ("full", "kani") and kani_path is not None:
        live_kani_status = run_live_kani(
            kani_path, bin_path, scratch, run_id, tree, canary, events, failures
        )

    # C5 strict three-state verdict: the exit code IS the verdict (0=passed, 1=failed, 2=did-not-run).
    missing_lanes: list[str] = []
    if lane in ("full", "miri") and live_miri_status == "did-not-run":
        missing_lanes.append("live_miri")
    if lane in ("full", "kani") and live_kani_status == "did-not-run":
        missing_lanes.append("live_kani")

    if failures:
        overall_status = "failed"
        exit_code = 1
    elif missing_lanes:
        overall_status = "did-not-run"
        exit_code = 2
    else:
        overall_status = "passed"
        exit_code = 0

    out_events = events_path or (scratch / "events.jsonl")
    out_events.parent.mkdir(parents=True, exist_ok=True)
    with out_events.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    cases_passed = sum(
        1 for ev in events if ev.get("first_divergence") is None and not ev.get("leaked_canary")
    )
    cases_unrun = max(0, len(events) - cases_passed - len(failures))
    summary = {
        "run": run_id,
        "tree": tree,
        "lane": lane,
        "status": overall_status,
        "qualifies_frm11": lane == "full" and exit_code == 0,
        "qualifies_miri_lane": lane in ("full", "miri") and live_miri_status == "passed" and not failures,
        "qualifies_kani_lane": lane in ("full", "kani") and live_kani_status == "passed" and not failures,
        # Proofs about the typed page tables that lab and backends share. Not about the tables a
        # guest runs on, the processors' caches or memory order.
        "kani_subject": "fos-frm11 bounded models and the page-table model of fos-frame-api",
        "cases_total": len(events),
        "cases_passed": cases_passed,
        "cases_failed": len(failures),
        "cases_unrun": cases_unrun,
        "live_miri_lane": live_miri_status,
        "live_kani_solver_lane": live_kani_status,
        "kani_binary_detected": kani_path is not None,
        "missing_lanes": missing_lanes,
        "events_path": str(out_events),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.11 G0 E2E harness (fos-rv5 / fos-g2vf3).")
    parser.add_argument(
        "--bin",
        type=Path,
        default=ROOT / "crates" / "lab" / "fos-frm11" / "target" / "debug" / "fos-frm11",
        help="Path to compiled fos-frm11 binary",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="Optional JSONL events output path",
    )
    parser.add_argument(
        "--lane",
        choices=("full", "miri", "kani", "cli-controls"),
        default="full",
        help="Execution scope: full (requires live Miri+Kani, exit 2 if unrun), miri (requires live Miri), kani (requires live pinned Kani: cargo-kani on PATH or FOS_CARGO_KANI, bundle under KANI_HOME), or cli-controls (9 deterministic CLI/bounded/SIMD controls only; never certifies FRM.11)",
    )
    parser.add_argument(
        "--unit",
        action="store_true",
        help="Run offline unit tests for the FRM.11 verifier",
    )
    parser.add_argument(
        "--skip-live-miri",
        action="store_true",
        help="Skip live cargo miri invocations (causes full/miri lanes to exit 2 did-not-run)",
    )
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Frm11UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    return run_suite(args.bin, args.events, args.skip_live_miri, args.lane)


class Frm11UnitTests(unittest.TestCase):
    def test_miri_surface_rejects_empty_rows_and_non_bool_fields(self) -> None:
        good_rows = [{"miri_substitutes_qualify_hardware": False} for _ in range(6)]
        good = {"status": "passed", "publication_ok": True, "row_count": 6, "rows": good_rows}
        self.assertIsNone(_validate_miri_surface_payload(good))
        self.assertIsNotNone(_validate_miri_surface_payload({**good, "rows": []}))
        self.assertIsNotNone(_validate_miri_surface_payload({**good, "row_count": True}))
        self.assertIsNotNone(_validate_miri_surface_payload({**good, "row_count": "6"}))
        self.assertIsNotNone(_validate_miri_surface_payload({**good, "publication_ok": "true"}))
        bad_rows = [*good_rows[:-1], {"miri_substitutes_qualify_hardware": True}]
        self.assertIsNotNone(_validate_miri_surface_payload({**good, "rows": bad_rows}))

    def test_bounded_validators_reject_bool_as_int_and_non_string_ce(self) -> None:
        good = {
            "status": "passed",
            "evidence_class": "Simulated",
            "weaken_guard": False,
            "transitions_checked": 10,
            "pt_cases_checked": 4,
            "ring_cases_checked": 8,
            "counterexample": None,
        }
        self.assertIsNone(_validate_bounded_clean_payload(good))
        self.assertIsNotNone(_validate_bounded_clean_payload({**good, "transitions_checked": True}))
        self.assertIsNotNone(_validate_bounded_clean_payload({**good, "pt_cases_checked": "4"}))
        self.assertIsNotNone(_validate_bounded_clean_payload({**good, "weaken_guard": True}))
        weak = {
            "status": "failed",
            "weaken_guard": True,
            "counterexample": "step 1: Free --[Map]--> Mapped",
        }
        self.assertIsNone(_validate_bounded_weakened_payload(weak))
        self.assertIsNotNone(_validate_bounded_weakened_payload({**weak, "counterexample": True}))
        self.assertIsNotNone(_validate_bounded_weakened_payload({**weak, "weaken_guard": False}))

    def test_strict_json_canary_miri_zero_tests_and_kani_bundle_containment(self) -> None:
        with self.assertRaises(ValueError):
            _strict_json_loads('{"status":"failed","status":"passed"}')
        with self.assertRaises(ValueError):
            _strict_json_loads('{"x":NaN}')
        self.assertTrue(_contains_canary({"a": ["xCANARYy"]}, "CANARY"))
        self.assertIsNone(_MIRI_OK_RE.search("test result: ok. 0 passed; 0 failed; 0 ignored;"))
        self.assertIsNotNone(_MIRI_OK_RE.search("test result: ok. 3 passed; 0 failed; 0 ignored;"))
        self.assertIsNone(_resolve_kani_bundle_tools("/tmp", "../escape"))
        self.assertIsNone(_resolve_kani_bundle_tools("/tmp", None))
        self.assertTrue(replays_weakened_violation([1]))
        self.assertFalse(replays_weakened_violation([]))

    def test_non_executable_bin_exits_2_and_escaped_canary_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            base = Path(td)
            nonexec = base / "nonexec"
            nonexec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nonexec.chmod(0o644)
            rc = run_suite(nonexec, base / "ev.jsonl", skip_live_miri=True, lane="cli-controls")
            self.assertEqual(rc, 2)

            leaker = base / "leaker.sh"
            leaker.write_text(
                f'#!/bin/sh\n'
                f'"{sys.executable}" -c \'import os; c=os.environ["FOS_FRM11_CANARY_TOKEN"]; '
                'esc="\\\\u{:04x}".format(ord(c[0]))+c[1:]; '
                'print("{\\"status\\":\\"passed\\",\\"msg\\":\\"" + esc + "\\"}")\'\n',
                encoding="utf-8",
            )
            leaker.chmod(0o755)
            _, _, _, _, leaked = run_cli(leaker, ["miri-surface"], "CANARY_FRM11_ESC")
            self.assertTrue(leaked)

            # JSON-escaped canary in stderr/malformed output and symlink --events path fail closed.
            self.assertTrue(_text_contains_canary("stderr: \\u0043ANARY_FRM11_ESC", "CANARY_FRM11_ESC"))
            real_ev = base / "real.jsonl"
            real_ev.write_text("", encoding="utf-8")
            sym_ev = base / "sym.jsonl"
            sym_ev.symlink_to(real_ev)
            self.assertEqual(run_suite(leaker, sym_ev, skip_live_miri=True, lane="cli-controls"), 1)


if __name__ == "__main__":
    sys.exit(main())
