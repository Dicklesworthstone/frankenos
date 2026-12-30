#!/usr/bin/env python3
r"""GOV.02 G1 Plan §6.9 page-size literal lint & dual-granule (4 KiB / 16 KiB) E2E verifier (`fos-gmu0o.13`).

Verifies every acceptance criterion of `fos-gmu0o.13`:
1. `registry-check --check-page-size-literals` passes cleanly on live crates above Frame
   (`crates/nucleus/*`, `crates/graft/*`, `crates/drivers/*`, `crates/services/*`) while
   accepting domain-named non-page constants (block sizes, buffer limits, bitflags, ABI flags).
2. Seeded single-defect negative controls fail closed across ALL 4 layers (`Nucleus`, `Graft`,
   `Driver`, `Service`) and ALL 4 literal spellings (`4096`, `0x1000`, `1 << 12`, `4 * 1024`),
   plus `const PAGE_SIZE = 4096` and block-expression evasion.
3. Positive control confirms harmless named non-page constants (`BLOCK_SIZE = 4096`,
   `BLK_F_MQ = 1 << 12`, `BIG_BUF = 4 * 1024 * 1024`), Frame code (`crates/frame/*`),
   comments, string literals, and `#[cfg(test)]` are accepted.
4. Zero-audited-files / missing-crates-dir control returns strict Doctrine C5 exit `2` (`did-not-run`).
5. Dual-granule Nucleus suite verification (`--mode full`, via RCH remote execution or
   exact-tree RCH receipts; never local `cargo`):
   - Nucleus suite passes at 4 KiB (`PAGE_SIZE == 4096`).
   - Nucleus suite passes at 16 KiB (`--features page-16k`, `PAGE_SIZE == 16384`).
   - Seeded 4 KiB charge literal control (`--features page-16k,lab-seed-4096-charge`)
     FAILS at 16 KiB as required!

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, RCH worker, or tree-matched receipts)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "registry-check"

STATIC_CASES: tuple[str, ...] = (
    "fos-gmu0o.13-live-workspace-page-size-lint-clean",
    "fos-gmu0o.13-pos-harmless-named-consts-and-frame-accepted",
    "fos-gmu0o.13-neg-nucleus-decimal-4096-refused",
    "fos-gmu0o.13-neg-graft-hex-0x1000-refused",
    "fos-gmu0o.13-neg-driver-shift-1-lsh-12-refused",
    "fos-gmu0o.13-neg-service-mul-4-x-1024-refused",
    "fos-gmu0o.13-neg-page-size-const-literal-refused",
    "fos-gmu0o.13-neg-block-evasion-and-cfg-any-test-refused",
    "fos-gmu0o.13-neg-empty-crates-dir-did-not-run",
)

NUCLEUS_CASES: tuple[str, ...] = (
    "fos-gmu0o.13-sim-nucleus-suite-4k",
    "fos-gmu0o.13-sim-nucleus-suite-16k",
    "fos-gmu0o.13-sim-seeded-4096-charge-fails-at-16k",
)

ALL_CASES: tuple[str, ...] = STATIC_CASES + NUCLEUS_CASES


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _loads_strict_dict(raw: str) -> dict[str, object]:
    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        data = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object, got {type(data).__name__}")
    return data


def _exact_int(value: object) -> int | None:
    return value if type(value) is int else None


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    env_scratch = os.getenv("BIG_SCRATCH")
    if env_scratch:
        candidates.append(Path(env_scratch))
    candidates.extend(
        [
            Path("/Volumes/FrankenosScratch/scratch"),
            Path("/Volumes/SANDISK_SSD/scratch"),
            Path(tempfile.gettempdir()),
        ]
    )
    for cand in candidates:
        try:
            p = cand.resolve()
        except OSError:
            continue
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    return Path("/tmp")


def current_git_ids() -> tuple[str, str]:
    def _git(*args: str) -> str:
        try:
            res = subprocess.run(
                ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else ""

    commit = _git("rev-parse", "HEAD") or "unbound"
    tree = _git("rev-parse", "HEAD^{tree}") or "unbound"
    if tree != "unbound":
        try:
            dirty = subprocess.run(
                ["git", "status", "--porcelain", "--untracked-files=no"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if dirty.returncode != 0 or dirty.stdout.strip():
                tree = f"{tree}+dirty"
        except (OSError, subprocess.TimeoutExpired):
            tree = f"{tree}+dirty"
    return commit, tree


def resolve_default_bin(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for cand in (
        DEFAULT_BIN,
        ROOT / "target" / "debug" / "registry-check",
        ROOT / "target" / "release" / "registry-check",
    ):
        if cand.is_file():
            return cand
    return None


def write_fixture(base: Path, rel: str, content: str) -> Path:
    dest = base / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest


def _run_lint_exec(
    binary: Path,
    root: Path,
    json_out: Path,
    *,
    crates_root: Path | None = None,
) -> tuple[int | None, str, str, dict[str, object] | None, str]:
    if json_out.is_symlink():
        return 1, "", "refusing symlink json_out", None, ""
    if json_out.exists():
        json_out.unlink()
    cmd = [
        str(binary),
        "--root",
        str(root),
        "--check-page-size-literals",
        "--page-size-lint-json",
        str(json_out),
    ]
    if crates_root is not None:
        cmd.extend(["--crates-root", str(crates_root)])
    try:
        proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=60, check=False)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, (err + f"\nlint timed out after {exc.timeout}s").strip(), None, ""
    except OSError as exc:
        return None, "", f"failed to invoke registry-check: {exc}", None, ""
    report: dict[str, object] | None = None
    raw_json = ""
    if json_out.is_file() and not json_out.is_symlink():
        try:
            raw_json = json_out.read_text(encoding="utf-8")
            report = _loads_strict_dict(raw_json)
        except (OSError, UnicodeDecodeError, ValueError):
            report = None
    return proc.returncode, proc.stdout, proc.stderr, report, raw_json


def run_lint_cli(
    binary: Path,
    root: Path,
    json_out: Path,
    *,
    crates_root: Path | None = None,
) -> tuple[int, str, dict[str, object] | None]:
    rc, stdout, stderr, report, _raw_json = _run_lint_exec(
        binary, root, json_out, crates_root=crates_root
    )
    diag = (stdout + "\n" + stderr).strip()
    return (2 if rc is None else rc), diag, report


def _lint_tokens_match(stdout: str, stderr: str, want_rc: int, needles: tuple[str, ...]) -> bool:
    if want_rc == 0:
        if not stdout.strip() or stderr.strip():
            return False
        tokens = set(stdout.split())
    else:
        if stdout.strip() or not stderr.strip():
            return False
        tokens = set(stderr.split())
    return all(n in tokens for n in needles)


def emit_event(
    events: list[dict[str, object]],
    *,
    run_id: str,
    attempt: str,
    tree: str,
    case_id: str,
    step: int,
    embedding: str,
    target: str,
    page_size: int | None,
    fixture_digest: str,
    expected: str,
    observed: str,
    status: str,
    reason: str,
    elapsed_ms: int,
    first_divergence: str | None = None,
    extra: dict[str, object] | None = None,
) -> None:
    ev: dict[str, object] = {
        "schema": "fos.gov02.page_size.e2e.v1",
        "run_id": run_id,
        "attempt": attempt,
        "tree": tree,
        "case_id": case_id,
        "step": step,
        "embedding": embedding,
        "target": target,
        "page_size": page_size,
        "fixture_digest": fixture_digest,
        "expected": expected,
        "observed": observed,
        "status": status,
        "reason": reason,
        "elapsed_ms": elapsed_ms,
        "first_divergence": first_divergence,
    }
    if extra:
        ev.update(extra)
    events.append(ev)


def reconcile_events(
    planned: tuple[str, ...],
    events: list[dict[str, object]],
) -> dict[str, object]:
    planned_counts = Counter(planned)
    planned_duplicates = sorted(cid for cid, c in planned_counts.items() if c > 1)
    planned_set = set(planned)
    counts: Counter[str] = Counter()
    malformed = 0
    foreign_extra: list[str] = []
    valid_events: list[tuple[str, dict[str, object]]] = []
    for ev in events:
        if not isinstance(ev, dict):
            malformed += 1
            foreign_extra.append(f"<non-dict:{type(ev).__name__}>")
            continue
        cid = ev.get("case_id")
        if not isinstance(cid, str) or not cid:
            malformed += 1
            foreign_extra.append(f"<bad-case-id:{cid!r}>")
            continue
        counts[cid] += 1
        valid_events.append((cid, ev))
    duplicates = sorted(cid for cid, c in counts.items() if c > 1)
    foreign = sorted([cid for cid in counts if cid not in planned_set] + foreign_extra)
    missing = [cid for cid in planned if cid not in counts]
    valid_statuses = ("pass", "fail", "did-not-run")
    passed = 0
    failed = malformed
    unrun = len(missing)
    invalid_status: list[str] = []
    contradictory: list[str] = []
    for cid, ev in valid_events:
        if cid not in planned_set:
            continue
        st = ev.get("status")
        leaked_bad = "leaked_canary" in ev and ev["leaked_canary"] is not False
        has_div = ev.get("first_divergence") is not None
        if st not in valid_statuses:
            invalid_status.append(cid)
            failed += 1
        elif leaked_bad or (st == "pass" and has_div):
            contradictory.append(cid)
            failed += 1
        elif st == "pass":
            passed += 1
        elif st == "fail":
            failed += 1
        else:
            unrun += 1
    first_div = next(
        (str(ev["first_divergence"]) for _, ev in valid_events if ev.get("first_divergence")),
        None,
    )
    if planned_duplicates:
        first_div = first_div or f"duplicate planned cases: {planned_duplicates}"
    if duplicates:
        first_div = first_div or f"duplicate cases: {duplicates}"
    if foreign:
        first_div = first_div or f"foreign cases: {foreign}"
    if invalid_status:
        first_div = first_div or f"invalid event status for cases: {invalid_status}"
    if contradictory:
        first_div = first_div or f"contradictory pass/canary rows: {contradictory}"
    if missing:
        first_div = first_div or f"missing cases: {missing}"
    if failed > 0 or duplicates or foreign or planned_duplicates:
        status = "failed"
        exit_code = 1
    elif unrun > 0 or len(planned) == 0:
        status = "did-not-run"
        exit_code = 2
    elif passed != len(planned):
        status = "failed"
        exit_code = 1
        first_div = first_div or f"passed count mismatch: {passed}/{len(planned)}"
    else:
        status = "passed"
        exit_code = 0
    return {
        "expected": len(planned),
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
        "missing": missing,
        "first_divergence": first_div,
        "status": status,
        "exit_code": exit_code,
    }


_RUNNING_RE = re.compile(r"^\s*Running\s+(.+?)\s+\(([^)]+)\)\s*$")
_RESULT_OK_RE = re.compile(
    r"^\s*test result: ok\.\s+(\d+)\s+passed;\s+0\s+failed;\s+0\s+ignored;"
)


def _check_chained_cargo_targets(
    output: str, expected_targets: tuple[str, ...]
) -> tuple[bool, str]:
    """Require every expected Cargo test target in chained output to execute >= 1 passing test."""
    if not expected_targets:
        return True, ""
    pending: list[str] = []
    passed_counts: dict[str, int] = {}
    for line in output.splitlines():
        m_run = _RUNNING_RE.match(line)
        if m_run:
            label, bin_path = m_run.group(1), m_run.group(2)
            base = Path(bin_path).name
            stem = base.rsplit("-", 1)[0] if "-" in base else base
            if label.startswith("tests/") and label.endswith(".rs"):
                pending.append(Path(label).stem)
            else:
                pending.append(stem)
            continue
        m_res = _RESULT_OK_RE.match(line)
        if m_res and pending:
            target = pending.pop(0)
            passed_counts[target] = passed_counts.get(target, 0) + int(m_res.group(1))
    missing = [t for t in expected_targets if passed_counts.get(t, 0) < 1]
    if missing:
        return False, f"zero_or_missing_targets:{','.join(missing)}"
    return True, ""


def verify_receipt_file(
    receipt_path: Path,
    expected_tree: str,
    *,
    expect_rc: int,
    required_substrings: tuple[str, ...],
    expected_command: str | None = None,
    expected_targets: tuple[str, ...] = (),
) -> tuple[str, str, str]:
    """Verify a saved RCH execution receipt JSON bound to `expected_tree`."""
    if not expected_tree or expected_tree == "unbound" or expected_tree.endswith("+dirty"):
        return (
            "fail",
            f"cannot bind receipt to unbound or dirty tree: {expected_tree!r}",
            "unbound_or_dirty_tree",
        )
    if not receipt_path.is_file():
        return "did-not-run", f"missing receipt {receipt_path.name}", "missing_receipt"
    try:
        data = _loads_strict_dict(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return "fail", f"malformed receipt {receipt_path.name}: {exc}", "malformed_receipt"
    rec_tree = data.get("tree")
    if not isinstance(rec_tree, str) or not rec_tree.strip():
        return "fail", "receipt missing valid string tree", "missing_tree"
    if rec_tree != expected_tree:
        return (
            "fail",
            f"receipt tree mismatch: expected {expected_tree}, got {rec_tree}",
            f"tree_mismatch:{rec_tree}",
        )
    rc = _exact_int(data.get("returncode"))
    if rc is None:
        return (
            "fail",
            f"receipt returncode must be int, got {type(data.get('returncode')).__name__}",
            "invalid_returncode",
        )
    output = data.get("output")
    if not isinstance(output, str):
        return "fail", "receipt missing string output", "invalid_output"
    job_id = data.get("job_id")
    worker = data.get("worker")
    if (
        not isinstance(job_id, str)
        or not job_id.strip()
        or not isinstance(worker, str)
        or not worker.strip()
    ):
        return "fail", "receipt missing RCH worker or job_id", "missing_rch_provenance"
    if expected_command is not None:
        rec_cmd = data.get("command")
        if not isinstance(rec_cmd, str) or rec_cmd.strip() != expected_command.strip():
            return (
                "fail",
                "receipt command mismatch",
                "command_mismatch",
            )
    if expect_rc == 0:
        if rc != 0:
            return "fail", f"expected rc=0, got rc={rc}", f"rc={rc}"
    else:
        if rc == 0:
            return "fail", f"negative control unexpectedly passed (rc={rc})", f"rc={rc}"
    for needle in required_substrings:
        if needle not in output:
            return (
                "fail",
                f"receipt missing required output marker `{needle}`",
                f"missing_marker:{needle}",
            )
    if expect_rc == 0 and expected_targets:
        targets_ok, target_err = _check_chained_cargo_targets(output, expected_targets)
        if not targets_ok:
            return (
                "fail",
                f"receipt missing passing execution for targets ({target_err})",
                target_err,
            )
    return "pass", f"verified RCH receipt worker={worker} job_id={job_id} rc={rc}", ""


def run_rch_nucleus_command(chain: str, timeout_s: int = 3600) -> tuple[int | None, str, str, str]:
    """Run the Cargo commands of `chain` (`a && b`) one after the other, each as a build of its own.

    rch refuses a shell around several of them (RCH-E301). As in a shell, the first one that does not return 0 is the last.
    `timeout_s` is for each command on its worker. Its time in the queue does not count."""
    rc, outputs, workers, job_ids = None, [], [], []
    for command in chain.split(" && "):
        rc, output, worker, job_id = _run_rch_cargo(command, timeout_s)
        outputs.append(output)
        workers.append(worker)
        job_ids.append(job_id)
        if rc != 0:
            break
    return rc, "\n".join(outputs), ",".join(workers), ",".join(job_ids)


def _run_rch_cargo(command: str, timeout_s: int) -> tuple[int | None, str, str, str]:
    """Run a Cargo test command remotely in a single build slot (never local cargo).

    Without rch's word that the command ended there is no exit status (fos-p0qo6)."""
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import landing_gate as gate
    env = os.environ.copy()
    env["RCH_PRIORITY"] = "high"
    env["RCH_REQUIRE_REMOTE"] = "1"
    env["RCH_BUILD_SLOTS"] = "1"
    # As in the landing gate: by itself rch leaves the queue after 330 seconds.
    queue = int(env.setdefault("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", str(gate.OFFLOAD_QUEUE)))
    env.update(RCH_BUILD_TIMEOUT_SEC=str(timeout_s), RCH_TEST_TIMEOUT_SEC=str(timeout_s))
    limit = queue + 2 * timeout_s
    try:
        log, rc, ended = gate.run_rch(["rch", "exec", "--require-remote", "--", *command.split()],
                                      limit, env, ROOT)
    except subprocess.TimeoutExpired:
        return None, f"no answer from rch in {limit} s", "none", "none"
    except OSError as exc:
        return None, f"failed to invoke rch: {exc}", "none", "none"
    combined = log.strip()
    worker = ""
    job_id = ""
    for line in combined.splitlines():
        if "Selected worker:" in line and not worker:
            tail = line.split("Selected worker:", 1)[1].strip()
            if tail:
                worker = tail.split()[0].strip(",")
        if "Worker:" in line and not worker:
            tail = line.split("Worker:", 1)[1].strip()
            if tail:
                worker = tail.split()[0].strip("|,")
        if "worker=" in line and not worker:
            for tok in line.split():
                if tok.startswith("worker="):
                    worker = tok.split("=", 1)[1].strip(",")
                elif tok.startswith("job_id=") or tok.startswith("id="):
                    job_id = tok.split("=", 1)[1].strip(",")
        if "j-" in line and not job_id:
            for tok in line.split():
                clean = tok.strip("(),.:|")
                if clean.startswith("j-") and clean[2:].isdigit():
                    job_id = clean
                    break
    return rc if gate.settled(rc, ended, log) else None, combined, worker or "rch-remote", job_id or "rch-job"


def run_e2e(args: argparse.Namespace) -> int:
    run_id = f"gov02-pagesz-{uuid.uuid4().hex[:8]}"
    commit, tree = current_git_ids()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    binary = resolve_default_bin(args.bin)
    if binary is None:
        summary = {
            "schema": "fos.gov02.page_size.e2e.summary.v1",
            "run_id": run_id,
            "commit": commit,
            "tree": tree,
            "mode": args.mode,
            "status": "did-not-run",
            "reason": "missing registry-check binary (build via RCH first)",
            "expected": len(STATIC_CASES if args.mode == "static" else ALL_CASES),
            "passed": 0,
            "failed": 0,
            "unrun": len(STATIC_CASES if args.mode == "static" else ALL_CASES),
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True))
        return 2

    bin_sha = sha256_bytes(binary.read_bytes())
    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"
    json_out = work_dir / "lint.json"
    any_canary_leaked = False

    planned = STATIC_CASES if args.mode == "static" else ALL_CASES

    try:
        # 1. Live workspace check
        step += 1
        t0 = time.monotonic()
        rc, stdout, stderr, rep, raw_json = _run_lint_exec(binary, ROOT, json_out)
        diag = (stdout + "\n" + stderr).strip()
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = canary in diag or canary in raw_json
        if leaked:
            any_canary_leaked = True
            diag = "<redacted-canary-leak>"
        violations = _exact_int(rep.get("violations")) if rep is not None else None
        files_scanned = _exact_int(rep.get("files_scanned")) if rep is not None else None
        crates_scanned = _exact_int(rep.get("crates_scanned")) if rep is not None else None
        named_accepted = (
            _exact_int(rep.get("named_non_page_consts_accepted")) if rep is not None else None
        )
        ok = (
            rc == 0
            and not stderr.strip()
            and not leaked
            and rep is not None
            and rep.get("status") == "passed"
            and violations == 0
            and files_scanned is not None
            and files_scanned > 0
            and crates_scanned is not None
            and crates_scanned >= 8
            and named_accepted is not None
            and named_accepted >= 10
        )
        live_status = "did-not-run" if (rc is None and not leaked) else ("pass" if ok else "fail")
        emit_event(
            events,
            run_id=run_id,
            attempt=f"{run_id}-s{step}",
            tree=tree,
            case_id="fos-gmu0o.13-live-workspace-page-size-lint-clean",
            step=step,
            embedding="Static",
            target="workspace-above-frame",
            page_size=None,
            fixture_digest=tree,
            expected="exit=0 violations=0",
            observed=f"exit={rc} violations={violations if violations is not None else 'none'}",
            status=live_status,
            reason="clean" if ok else ("canary_leaked" if leaked else diag[:300]),
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else ("canary_leaked" if leaked else diag[:300]),
            extra={
                "registry_check_sha256": bin_sha,
                "files_scanned": files_scanned if files_scanned is not None else 0,
                "crates_scanned": crates_scanned if crates_scanned is not None else 0,
                "named_non_page_consts_accepted": named_accepted if named_accepted is not None else 0,
            },
        )

        # 2. Positive & negative seeded controls on isolated scratch trees
        seeded_specs: list[tuple[str, dict[str, str], int, tuple[str, ...]]] = [
            (
                "fos-gmu0o.13-pos-harmless-named-consts-and-frame-accepted",
                {
                    "crates/services/ffsd/src/device.rs": (
                        "pub const BLOCK_SIZE: usize = 4096;\n"
                        "pub const MAX_WATCH_CAPACITY: usize = 4_096;\n"
                        "pub const BLK_F_MQ: u64 = 1 << 12;\n"
                        "pub const BIG_BUF: usize = 4 * 1024 * 1024;\n"
                        "// 4096 0x1000 1 << 12 4 * 1024 in comments\n"
                        "pub fn s() -> &'static str { \"4096 0x1000\" }\n"
                        "#[cfg(test)]\nmod tests { fn t() -> u64 { 4096 + 0x1000 } }\n"
                    ),
                    "crates/frame/fos-frame-x86_64/src/paging.rs": (
                        "pub const PAGE_SIZE_4K: u64 = 4096;\n"
                        "pub fn frame_bytes(n: u64) -> u64 { n * 4096 }\n"
                    ),
                },
                0,
                ("status=passed", "named_non_page_consts=3", "violations=0"),
            ),
            (
                "fos-gmu0o.13-neg-nucleus-decimal-4096-refused",
                {
                    "crates/nucleus/fos-nucleus-region/src/containment.rs": (
                        "pub fn charge(pages: u64) -> Option<u64> { pages.checked_mul(4096) }\n"
                    ),
                },
                1,
                ("status=failed", "layer=Nucleus", "spelling=4096", "reason=BarePageSizeLiteral"),
            ),
            (
                "fos-gmu0o.13-neg-graft-hex-0x1000-refused",
                {
                    "crates/graft/fos-graft-core/src/mm.rs": (
                        "pub fn bump(va: u64) -> u64 { va + 0x1000 }\n"
                    ),
                },
                1,
                ("status=failed", "layer=Graft", "spelling=0x1000", "reason=BarePageSizeLiteral"),
            ),
            (
                "fos-gmu0o.13-neg-driver-shift-1-lsh-12-refused",
                {
                    "crates/drivers/fos-drv-virtio/src/ring.rs": (
                        "pub fn ring_bytes(n: usize) -> usize { n * (1 << 12) }\n"
                    ),
                },
                1,
                ("status=failed", "layer=Driver", "spelling=1<<12", "reason=BarePageSizeLiteral"),
            ),
            (
                "fos-gmu0o.13-neg-service-mul-4-x-1024-refused",
                {
                    "crates/services/ffsd/src/cache.rs": (
                        "pub fn cache_bytes(n: usize) -> usize { n * (4 * 1024) }\n"
                    ),
                },
                1,
                ("status=failed", "layer=Service", "spelling=4*1024", "reason=BarePageSizeLiteral"),
            ),
            (
                "fos-gmu0o.13-neg-page-size-const-literal-refused",
                {
                    "crates/services/depotd/src/lib.rs": (
                        "pub const PAGE_SIZE: usize = 4096;\n"
                    ),
                },
                1,
                (
                    "status=failed",
                    "layer=Service",
                    "reason=PageSizeConstLiteral",
                    "const=PAGE_SIZE",
                ),
            ),
            (
                "fos-gmu0o.13-neg-block-evasion-and-cfg-any-test-refused",
                {
                    "crates/nucleus/fos-nucleus-region/src/evasion.rs": (
                        "const SNEAKY: usize = { let p = 4096; p };\n"
                        "#[cfg(any(target_arch = \"x86_64\", test))]\n"
                        "fn hidden(n: u64) -> u64 { n * 0x1000 }\n"
                    ),
                },
                1,
                ("status=failed", "layer=Nucleus", "violations=2"),
            ),
            (
                "fos-gmu0o.13-neg-empty-crates-dir-did-not-run",
                {
                    "crates/frame/fos-frame-api/src/lib.rs": "pub const GRANULE_4K: u64 = 4096;\n",
                },
                2,
                ("status=unavailable", "group=PageSizeLint", "reason=ZeroAuditedFiles"),
            ),
        ]

        for case_id, files_map, want_rc, needles in seeded_specs:
            step += 1
            t0 = time.monotonic()
            case_dir = work_dir / f"case-{step}"
            h = hashlib.sha256()
            for rel, content in sorted(files_map.items()):
                instrumented = f"// {canary}\n{content}"
                write_fixture(case_dir, rel, instrumented)
                h.update(rel.encode("utf-8"))
                h.update(b"\0")
                h.update(instrumented.encode("utf-8"))
            rc, stdout, stderr, _rep, raw_json = _run_lint_exec(binary, case_dir, json_out)
            diag = (stdout + "\n" + stderr).strip()
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = canary in diag or canary in raw_json
            if leaked:
                any_canary_leaked = True
                diag = "<redacted-canary-leak>"
            ok = (
                rc == want_rc
                and not leaked
                and _lint_tokens_match(stdout, stderr, want_rc, needles)
            )
            case_status = "did-not-run" if (rc is None and not leaked) else ("pass" if ok else "fail")
            emit_event(
                events,
                run_id=run_id,
                attempt=f"{run_id}-s{step}",
                tree=tree,
                case_id=case_id,
                step=step,
                embedding="Static",
                target="registry-check",
                page_size=None,
                fixture_digest=h.hexdigest(),
                expected=f"exit={want_rc} markers={list(needles)}",
                observed=f"exit={rc}",
                status=case_status,
                reason="matched" if ok else ("canary_leaked" if leaked else diag[:300]),
                elapsed_ms=elapsed_ms,
                first_divergence=None if ok else ("canary_leaked" if leaked else diag[:300]),
            )

        # 3. Dual-granule (4 KiB + 16 KiB) Nucleus suite & seeded 4096 memory-charge control
        qualifies_dual_granule = False
        if args.mode == "full":
            receipt_dir: Path | None = args.rch_receipt_dir
            rch_bin = shutil.which("rch")
            nuc_specs = [
                (
                    "fos-gmu0o.13-sim-nucleus-suite-4k",
                    4096,
                    "nucleus_4k.json",
                    0,
                    (
                        "test result: ok.",
                        "test fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases ... ok",
                    ),
                    (
                        "fos_nucleus_collections",
                        "nuc01",
                        "nuc05",
                        "nuc03",
                        "nuc02_units",
                        "nuc02",
                        "nuc19_ring_io",
                    ),
                    (
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-collections/Cargo.toml && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-object/Cargo.toml --test nuc01 && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-vm/Cargo.toml --test nuc05 && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-sched/Cargo.toml --test nuc03 && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml --test nuc02_units --test nuc02 --test nuc19_ring_io"
                    ),
                ),
                (
                    "fos-gmu0o.13-sim-nucleus-suite-16k",
                    16384,
                    "nucleus_16k.json",
                    0,
                    (
                        "test result: ok.",
                        "test fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases ... ok",
                    ),
                    (
                        "nuc05",
                        "nuc03",
                        "nuc02_units",
                        "nuc02",
                        "nuc19_ring_io",
                    ),
                    (
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-vm/Cargo.toml --features page-16k --test nuc05 && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-sched/Cargo.toml --features page-16k --test nuc03 && "
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml --features page-16k --test nuc02_units --test nuc02 --test nuc19_ring_io"
                    ),
                ),
                (
                    "fos-gmu0o.13-sim-seeded-4096-charge-fails-at-16k",
                    16384,
                    "nucleus_seeded_16k.json",
                    101,
                    ("ContainmentRuntime::new charged wrong bytes", "FAILED"),
                    (),
                    (
                        "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml "
                        "--features page-16k,lab-seed-4096-charge --test nuc02_units "
                        "fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases"
                    ),
                ),
            ]

            all_nuc_ok = True
            for case_id, pg, rec_name, expect_rc, markers, req_targets, cmd_str in nuc_specs:
                step += 1
                t0 = time.monotonic()
                if receipt_dir is not None:
                    st, msg, fdiv = verify_receipt_file(
                        receipt_dir / rec_name,
                        tree,
                        expect_rc=expect_rc,
                        required_substrings=markers,
                        expected_command=cmd_str,
                        expected_targets=req_targets,
                    )
                    elapsed_ms = int((time.monotonic() - t0) * 1000)
                    if st != "pass":
                        all_nuc_ok = False
                    emit_event(
                        events,
                        run_id=run_id,
                        attempt=f"{run_id}-s{step}",
                        tree=tree,
                        case_id=case_id,
                        step=step,
                        embedding="Simulated",
                        target="nucleus-crates-rch-receipt",
                        page_size=pg,
                        fixture_digest=tree,
                        expected=f"rc={expect_rc}" if expect_rc == 0 else "nonzero_rc_seeded_failure",
                        observed=st,
                        status=st,
                        reason=msg,
                        elapsed_ms=elapsed_ms,
                        first_divergence=fdiv or None,
                    )
                elif rch_bin and args.run_rch:
                    rc, out, worker, job_id = run_rch_nucleus_command(cmd_str)
                    elapsed_ms = int((time.monotonic() - t0) * 1000)
                    rc_ok = (rc == 0) if expect_rc == 0 else (rc not in (0, None))
                    markers_ok = all(m in out for m in markers)
                    targets_ok, target_err = (
                        _check_chained_cargo_targets(out, req_targets)
                        if expect_rc == 0
                        else (True, "")
                    )
                    ok = rc_ok and markers_ok and targets_ok
                    if not ok:
                        all_nuc_ok = False
                    emit_event(
                        events,
                        run_id=run_id,
                        attempt=f"{run_id}-s{step}",
                        tree=tree,
                        case_id=case_id,
                        step=step,
                        embedding="Simulated",
                        target="nucleus-crates-rch-live",
                        page_size=pg,
                        fixture_digest=tree,
                        expected=f"rc={expect_rc}" if expect_rc == 0 else "nonzero_rc_seeded_failure",
                        observed=f"rc={rc}",
                        status="did-not-run" if rc is None else "pass" if ok else "fail",
                        reason=f"worker={worker} job_id={job_id} rc={rc}",
                        elapsed_ms=elapsed_ms,
                        first_divergence=None
                        if ok
                        else (target_err or f"rc={rc} markers_ok={markers_ok}"),
                    )
                else:
                    all_nuc_ok = False
                    emit_event(
                        events,
                        run_id=run_id,
                        attempt=f"{run_id}-s{step}",
                        tree=tree,
                        case_id=case_id,
                        step=step,
                        embedding="Simulated",
                        target="nucleus-crates",
                        page_size=pg,
                        fixture_digest=tree,
                        expected=f"rc={expect_rc}" if expect_rc == 0 else "nonzero_rc_seeded_failure",
                        observed="did-not-run",
                        status="did-not-run",
                        reason="pass --rch-receipt-dir <dir> or --run-rch (never runs local cargo)",
                        elapsed_ms=0,
                        first_divergence="nucleus_suite_unrun",
                    )
            qualifies_dual_granule = all_nuc_ok

        # Write redacted JSONL events & check canary non-leakage
        jsonl_lines = [json.dumps(ev, sort_keys=True, allow_nan=False) for ev in events]
        jsonl_text = "\n".join(jsonl_lines) + "\n"
        if canary in jsonl_text:
            any_canary_leaked = True
            jsonl_text = jsonl_text.replace(canary, "<redacted-canary-leak>")
        events_path.write_text(jsonl_text, encoding="utf-8")

        rec = reconcile_events(planned, events)
        if any_canary_leaked and rec["exit_code"] != 1:
            rec["status"] = "failed"
            rec["exit_code"] = 1
            rec["first_divergence"] = rec["first_divergence"] or "canary_leaked"
        replay_cmd = (
            f"python3 -IB scripts/test_gov02_page_size_e2e.py --bin {binary} --mode {args.mode}"
        )
        if args.rch_receipt_dir is not None:
            replay_cmd += f" --rch-receipt-dir {args.rch_receipt_dir}"
        elif args.run_rch:
            replay_cmd += " --run-rch"

        by_case = {str(ev["case_id"]): ev for ev in events}
        static_passed = (
            len(STATIC_CASES) > 0
            and not any_canary_leaked
            and all(
                cid in by_case and by_case[cid].get("status") == "pass"
                for cid in STATIC_CASES
            )
        )
        summary = {
            "schema": "fos.gov02.page_size.e2e.summary.v1",
            "run_id": run_id,
            "commit": commit,
            "tree": tree,
            "mode": args.mode,
            "embedding": "Static+Simulated" if args.mode == "full" else "Static",
            "qualifies_page_size_lint_static": static_passed,
            "qualifies_dual_granule_nucleus_suite": qualifies_dual_granule and not any_canary_leaked,
            "events_path": str(events_path),
            "replay_command": replay_cmd,
            "canary_leaked": any_canary_leaked,
            **rec,
        }
        print(json.dumps(summary, sort_keys=True, allow_nan=False))
        return int(rec["exit_code"])
    finally:
        if not args.keep_scratch:
            for child in work_dir.iterdir():
                if child != events_path:
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)


class SelfTests(unittest.TestCase):
    def test_reconcile_rejects_missing_duplicate_foreign_unknown_and_zero_cases(self) -> None:
        ev_ok = {
            "case_id": "a",
            "status": "pass",
            "first_divergence": None,
        }
        self.assertEqual(reconcile_events(("a",), [ev_ok])["exit_code"], 0)
        self.assertEqual(reconcile_events(("a", "b"), [ev_ok])["exit_code"], 2)
        self.assertEqual(reconcile_events(("a",), [ev_ok, ev_ok])["exit_code"], 1)
        self.assertEqual(
            reconcile_events(("a",), [ev_ok, {"case_id": "z", "status": "pass"}])["exit_code"],
            1,
        )
        self.assertEqual(reconcile_events((), [])["exit_code"], 2)
        # Planted negative: unrecognized status must NEVER fail open as exit 0.
        for bad_status in ("passed", "error", "timeout", "", None):
            rec = reconcile_events(("a",), [{"case_id": "a", "status": bad_status}])
            self.assertEqual(rec["exit_code"], 1, f"status={bad_status!r}")
            self.assertEqual(rec["status"], "failed")
        # Planted negative: duplicate planned case IDs must fail closed.
        self.assertEqual(reconcile_events(("a", "a"), [ev_ok])["exit_code"], 1)
        # Planted negatives: non-dict event, unhashable case_id, contradictory first_divergence, leaked_canary.
        self.assertEqual(reconcile_events(("a",), ["not-a-dict", ev_ok])["exit_code"], 1)  # type: ignore[list-item]
        self.assertEqual(reconcile_events(("a",), [{"case_id": ["a"], "status": "pass"}])["exit_code"], 1)
        self.assertEqual(
            reconcile_events(("a",), [{"case_id": "a", "status": "pass", "first_divergence": "boom"}])["exit_code"],
            1,
        )
        self.assertEqual(
            reconcile_events(("a",), [{"case_id": "a", "status": "pass", "leaked_canary": True}])["exit_code"],
            1,
        )
        # Lint runner: TimeoutExpired -> 124 (failed, never 2/did-not-run), OSError -> 2, symlink json_out -> 1.
        from unittest import mock

        with tempfile.TemporaryDirectory(dir=safe_scratch_base()) as td:
            out_j = Path(td) / "lint.json"
            with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 60)):
                rc_t, _, _ = run_lint_cli(Path("/bin/true"), Path(td), out_j)
            self.assertEqual(rc_t, 124)
            with mock.patch.object(subprocess, "run", side_effect=OSError("missing")):
                rc_o, _, _ = run_lint_cli(Path("/bin/true"), Path(td), out_j)
            self.assertEqual(rc_o, 2)
            real_j = Path(td) / "real.json"
            real_j.write_text("{}", encoding="utf-8")
            sym_j = Path(td) / "sym.json"
            sym_j.symlink_to(real_j)
            rc_s, diag_s, _ = run_lint_cli(Path("/bin/true"), Path(td), sym_j)
            self.assertEqual(rc_s, 1)
            self.assertIn("symlink", diag_s)

    def test_receipt_verifier_rejects_wrong_tree_coercion_null_provenance_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory(dir=safe_scratch_base()) as td:
            p = Path(td) / "rec.json"
            base = {
                "tree": "deadbeef",
                "worker": "ts1",
                "job_id": "j-1",
                "returncode": 0,
                "output": "test result: ok.",
            }
            p.write_text(json.dumps(base), encoding="utf-8")
            st, _, _ = verify_receipt_file(
                p, "cafebabe", expect_rc=0, required_substrings=("test result: ok.",)
            )
            self.assertEqual(st, "fail")
            st_neg, _, _ = verify_receipt_file(
                p, "deadbeef", expect_rc=101, required_substrings=("FAILED",)
            )
            self.assertEqual(st_neg, "fail")
            st_good, _, _ = verify_receipt_file(
                p, "deadbeef", expect_rc=0, required_substrings=("test result: ok.",)
            )
            self.assertEqual(st_good, "pass")
            # Planted negative: unbound or dirty trees must never validate a receipt.
            for bad_tree in ("", "unbound", "deadbeef+dirty"):
                st_t, _, _ = verify_receipt_file(
                    p, bad_tree, expect_rc=0, required_substrings=("test result: ok.",)
                )
                self.assertEqual(st_t, "fail", f"tree={bad_tree!r}")
            # Planted negative: null/blank worker or job_id (str(None) == 'None' trap).
            for bad_patch in (
                {"worker": None},
                {"job_id": None},
                {"worker": "   "},
                {"job_id": False},
                {"output": 123},
            ):
                p.write_text(json.dumps({**base, **bad_patch}), encoding="utf-8")
                st_p, _, _ = verify_receipt_file(
                    p, "deadbeef", expect_rc=0, required_substrings=("test result: ok.",)
                )
                self.assertEqual(st_p, "fail", f"patch={bad_patch!r}")
            # Planted negative: bool/float/str returncode coercion traps.
            for expect_rc, bad_rc, out in (
                (0, False, "test result: ok."),
                (0, 0.0, "test result: ok."),
                (101, True, "FAILED"),
                (101, "0", "FAILED"),
                (101, [], "FAILED"),
            ):
                p.write_text(
                    json.dumps({**base, "returncode": bad_rc, "output": out}), encoding="utf-8"
                )
                st_r, _, _ = verify_receipt_file(
                    p, "deadbeef", expect_rc=expect_rc, required_substrings=(out,)
                )
                self.assertEqual(st_r, "fail", f"expect={expect_rc} bad_rc={bad_rc!r}")
            # Planted negative: non-dict, duplicate-key, and NaN JSON must fail cleanly.
            for raw in (
                "[]",
                "null",
                '{"tree":"deadbeef","tree":"deadbeef","worker":"ts1","job_id":"j-1","returncode":0,"output":"ok"}',
                '{"tree":"deadbeef","worker":"ts1","job_id":"j-1","returncode":NaN,"output":"ok"}',
            ):
                p.write_text(raw, encoding="utf-8")
                st_j, _, _ = verify_receipt_file(
                    p, "deadbeef", expect_rc=0, required_substrings=("ok",)
                )
                self.assertEqual(st_j, "fail", f"raw={raw!r}")

    def test_each_cargo_command_of_a_chain_is_a_build_of_its_own(self) -> None:
        rows = (
            # What each build returns, and what the chain returns after so many of them.
            ((0, 0), 0, 2),
            ((0, 101), 101, 2),
            ((101, 0), 101, 1),
            ((0, None), None, 2),
            ((None, 0), None, 1),
        )
        for answers, want_rc, want_builds in rows:
            asked: list[str] = []

            def build(command: str, _timeout: int) -> tuple[int | None, str, str, str]:
                asked.append(command)
                n = len(asked)
                return answers[n - 1], f"out{n}", f"w{n}", f"j-{n}"

            with self.subTest(answers=answers), mock.patch(f"{__name__}._run_rch_cargo", side_effect=build):
                got = run_rch_nucleus_command("cargo test --test a && cargo test --test b")
                self.assertEqual(asked, ["cargo test --test a", "cargo test --test b"][:want_builds])
                self.assertEqual(got, (want_rc, "\n".join(["out1", "out2"][:want_builds]),
                                       ",".join(["w1", "w2"][:want_builds]), ",".join(["j-1", "j-2"][:want_builds])))

    def test_lint_token_matcher_rejects_prefix_collisions_and_wrong_stream(self) -> None:
        self.assertTrue(
            _lint_tokens_match(
                "status=passed named_non_page_consts=3 violations=0\n",
                "",
                0,
                ("status=passed", "named_non_page_consts=3", "violations=0"),
            )
        )
        # Prefix collision: named_non_page_consts=30 must NOT satisfy named_non_page_consts=3.
        self.assertFalse(
            _lint_tokens_match(
                "status=passed named_non_page_consts=30 violations=0\n",
                "",
                0,
                ("status=passed", "named_non_page_consts=3", "violations=0"),
            )
        )
        # Unexpected stderr on rc=0 must fail.
        self.assertFalse(
            _lint_tokens_match(
                "status=passed violations=0\n",
                "warning: stray stderr\n",
                0,
                ("status=passed", "violations=0"),
            )
        )
        # Violations on rc=1 must come from stderr and exact-match violations=2 (not violations=20).
        self.assertTrue(
            _lint_tokens_match(
                "",
                "status=failed layer=Nucleus violations=2\n",
                1,
                ("status=failed", "layer=Nucleus", "violations=2"),
            )
        )
        self.assertFalse(
            _lint_tokens_match(
                "",
                "status=failed layer=Nucleus violations=20\n",
                1,
                ("status=failed", "layer=Nucleus", "violations=2"),
            )
        )
        self.assertFalse(
            _lint_tokens_match(
                "status=failed layer=Nucleus violations=2\n",
                "",
                1,
                ("status=failed", "layer=Nucleus", "violations=2"),
            )
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GOV.02 G1 Plan §6.9 page-size literal lint & 4K/16K Nucleus E2E verifier"
    )
    parser.add_argument("--bin", type=Path, default=None, help="Path to registry-check binary")
    parser.add_argument(
        "--mode",
        choices=("full", "static"),
        default="full",
        help="Run static+dual-granule Nucleus suite (full) or static lint controls only (static)",
    )
    parser.add_argument(
        "--rch-receipt-dir",
        type=Path,
        default=None,
        help="Directory holding tree-matched RCH receipts (nucleus_4k.json, nucleus_16k.json, nucleus_seeded_16k.json)",
    )
    parser.add_argument(
        "--run-rch",
        action="store_true",
        help="Execute the 4K/16K/seeded Nucleus suites live via RCH remote execution",
    )
    parser.add_argument("--keep-scratch", action="store_true")
    parser.add_argument("--unit", action="store_true", help="Run offline reconciler self-tests")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    return run_e2e(args)


if __name__ == "__main__":
    raise SystemExit(main())
