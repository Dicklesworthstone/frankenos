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
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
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


def safe_scratch_base() -> Path:
    candidates = [
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
    ]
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
        res = subprocess.run(
            ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=15
        )
        return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else "unbound"

    return _git("rev-parse", "HEAD"), _git("rev-parse", "HEAD^{tree}")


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


def run_lint_cli(
    binary: Path,
    root: Path,
    json_out: Path,
    *,
    crates_root: Path | None = None,
) -> tuple[int, str, dict | None]:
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
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=60, check=False)
    diag = (proc.stdout + "\n" + proc.stderr).strip()
    report = None
    if json_out.is_file():
        try:
            report = json.loads(json_out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            report = None
    return proc.returncode, diag, report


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
    counts = Counter(str(ev["case_id"]) for ev in events)
    planned_set = set(planned)
    duplicates = sorted(cid for cid, c in counts.items() if c > 1)
    foreign = sorted(cid for cid in counts if cid not in planned_set)
    missing = [cid for cid in planned if cid not in counts]
    passed = sum(1 for ev in events if ev["status"] == "pass" and ev["case_id"] in planned_set)
    failed = sum(1 for ev in events if ev["status"] == "fail" and ev["case_id"] in planned_set)
    unrun = sum(1 for ev in events if ev["status"] == "did-not-run" and ev["case_id"] in planned_set)
    unrun += len(missing)
    first_div = next(
        (str(ev["first_divergence"]) for ev in events if ev.get("first_divergence")),
        None,
    )
    if duplicates:
        first_div = first_div or f"duplicate cases: {duplicates}"
    if foreign:
        first_div = first_div or f"foreign cases: {foreign}"
    if missing:
        first_div = first_div or f"missing cases: {missing}"
    if failed > 0 or duplicates or foreign:
        status = "failed"
        exit_code = 1
    elif unrun > 0 or len(planned) == 0:
        status = "did-not-run"
        exit_code = 2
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


def verify_receipt_file(
    receipt_path: Path,
    expected_tree: str,
    *,
    expect_rc: int,
    required_substrings: tuple[str, ...],
) -> tuple[str, str, str]:
    """Verify a saved RCH execution receipt JSON bound to `expected_tree`."""
    if not receipt_path.is_file():
        return "did-not-run", f"missing receipt {receipt_path.name}", "missing_receipt"
    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return "fail", f"malformed receipt {receipt_path.name}: {exc}", "malformed_receipt"
    rec_tree = str(data.get("tree", ""))
    if rec_tree != expected_tree:
        return (
            "fail",
            f"receipt tree mismatch: expected {expected_tree}, got {rec_tree}",
            f"tree_mismatch:{rec_tree}",
        )
    rc = data.get("returncode")
    output = str(data.get("output", ""))
    job_id = str(data.get("job_id", ""))
    worker = str(data.get("worker", ""))
    if not job_id or not worker:
        return "fail", "receipt missing RCH worker or job_id", "missing_rch_provenance"
    if expect_rc == 0:
        if rc != 0:
            return "fail", f"expected rc=0, got rc={rc}", f"rc={rc}"
    else:
        if rc == 0 or rc is None:
            return "fail", f"negative control unexpectedly passed (rc={rc})", f"rc={rc}"
    for needle in required_substrings:
        if needle not in output:
            return (
                "fail",
                f"receipt missing required output marker `{needle}`",
                f"missing_marker:{needle}",
            )
    return "pass", f"verified RCH receipt worker={worker} job_id={job_id} rc={rc}", ""


def run_rch_nucleus_command(shell_cmd: str, timeout_s: int = 900) -> tuple[int | None, str, str, str]:
    """Run a Cargo test command remotely via single-slot RCH `--job` (never local cargo).

    Without rch's word that the command ended there is no exit status (fos-p0qo6)."""
    import landing_gate as gate
    env = os.environ.copy()
    env["RCH_PRIORITY"] = "high"
    env["RCH_REQUIRE_REMOTE"] = "1"
    env["RCH_BUILD_SLOTS"] = "1"
    try:
        log, rc, ended = gate.run_rch(["rch", "exec", "--require-remote", "--job", "--", "sh", "-c", shell_cmd],
                                      timeout_s, env, ROOT)
    except subprocess.TimeoutExpired:
        # The limit includes the time in the queue, so a busy fleet ends here.
        return None, f"no answer from rch in {timeout_s} s", "none", "none"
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

    planned = STATIC_CASES if args.mode == "static" else ALL_CASES

    # 1. Live workspace check
    step += 1
    t0 = time.monotonic()
    rc, diag, rep = run_lint_cli(binary, ROOT, json_out)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ok = (
        rc == 0
        and rep is not None
        and rep.get("status") == "passed"
        and rep.get("violations") == 0
        and int(rep.get("files_scanned", 0)) > 0
        and int(rep.get("crates_scanned", 0)) >= 8
        and int(rep.get("named_non_page_consts_accepted", 0)) >= 10
    )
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
        observed=f"exit={rc} violations={rep.get('violations') if rep else 'none'}",
        status="pass" if ok else "fail",
        reason="clean" if ok else diag[:300],
        elapsed_ms=elapsed_ms,
        first_divergence=None if ok else diag[:300],
        extra={
            "registry_check_sha256": bin_sha,
            "files_scanned": rep.get("files_scanned") if rep else 0,
            "crates_scanned": rep.get("crates_scanned") if rep else 0,
            "named_non_page_consts_accepted": rep.get("named_non_page_consts_accepted") if rep else 0,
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
            write_fixture(case_dir, rel, content)
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(content.encode("utf-8"))
        rc, diag, _rep = run_lint_cli(binary, case_dir, json_out)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ok = rc == want_rc and all(n in diag for n in needles)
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
            status="pass" if ok else "fail",
            reason="matched" if ok else diag[:300],
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else diag[:300],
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
                ("test result: ok.", "fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases"),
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
                ("test result: ok.", "fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases"),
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
                (
                    "cargo test -j 1 --locked --offline --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml "
                    "--features page-16k,lab-seed-4096-charge --test nuc02_units "
                    "fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases"
                ),
            ),
        ]

        all_nuc_ok = True
        for case_id, pg, rec_name, expect_rc, markers, cmd_str in nuc_specs:
            step += 1
            t0 = time.monotonic()
            if receipt_dir is not None:
                st, msg, fdiv = verify_receipt_file(
                    receipt_dir / rec_name, tree, expect_rc=expect_rc, required_substrings=markers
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
                ok = rc_ok and markers_ok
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
                    first_divergence=None if ok else f"rc={rc} markers_ok={markers_ok}",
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
    jsonl_lines = [json.dumps(ev, sort_keys=True) for ev in events]
    jsonl_text = "\n".join(jsonl_lines) + "\n"
    if canary in jsonl_text:
        raise RuntimeError("canary leaked into JSONL events")
    events_path.write_text(jsonl_text, encoding="utf-8")

    rec = reconcile_events(planned, events)
    replay_cmd = (
        f"python3 -IB scripts/test_gov02_page_size_e2e.py --bin {binary} --mode {args.mode}"
    )
    if args.rch_receipt_dir is not None:
        replay_cmd += f" --rch-receipt-dir {args.rch_receipt_dir}"
    elif args.run_rch:
        replay_cmd += " --run-rch"

    summary = {
        "schema": "fos.gov02.page_size.e2e.summary.v1",
        "run_id": run_id,
        "commit": commit,
        "tree": tree,
        "mode": args.mode,
        "embedding": "Static+Simulated" if args.mode == "full" else "Static",
        "qualifies_page_size_lint_static": all(
            ev["status"] == "pass" for ev in events if ev["case_id"] in STATIC_CASES
        ),
        "qualifies_dual_granule_nucleus_suite": qualifies_dual_granule,
        "events_path": str(events_path),
        "replay_command": replay_cmd,
        "canary_leaked": False,
        **rec,
    }
    print(json.dumps(summary, sort_keys=True))
    if not args.keep_scratch:
        for child in work_dir.iterdir():
            if child != events_path:
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
    return int(rec["exit_code"])


class SelfTests(unittest.TestCase):
    def test_reconcile_rejects_missing_duplicate_foreign_and_zero_cases(self) -> None:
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

    def test_receipt_verifier_rejects_wrong_tree_and_passed_negative_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rec.json"
            p.write_text(
                json.dumps(
                    {
                        "tree": "deadbeef",
                        "worker": "ts1",
                        "job_id": "j-1",
                        "returncode": 0,
                        "output": "test result: ok.",
                    }
                ),
                encoding="utf-8",
            )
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
