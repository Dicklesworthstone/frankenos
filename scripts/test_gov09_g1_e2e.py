"""GOV.09 G1 integrated end-to-end verification script (`fos-zw9`, `fos-1w3`, `fos-s65`, `fos-3x0u9`).

Exercises conservative conflict-range export for atomic, UnsafeCell, volatile,
lock, and opaque memory operations plus trace comparison against independent
annotations (`embedding=Static`). G2 GenMC harness generation stays deferred.

Prerequisites:
  - Python 3.11+, pinned nightly `rustc` (matching `rust-toolchain.toml`)
  - Built `fos-mir-gate` binary (pass `--bin PATH`, built via RCH first:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build -j 2 --manifest-path crates/lab/fos-mir-gate/Cargo.toml --locked --offline --bin fos-mir-gate`)

Invocation:
  python3 -IB scripts/test_gov09_g1_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate

Clean setup & teardown:
  Generates isolated fixtures under `$BIG_SCRATCH` (or system temp), never
  mutating the repository tree. Injects a unique canary token into fixture
  sources and asserts zero leakage into stdout, stderr, exported conflict/trace
  JSONL files, or retained event logs. Reconciles terminal JSONL events against
  the frozen case inventory (rejecting missing, duplicate, or foreign results)
  and removes temporary fixtures on exit unless `--keep-artifacts` is set.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]

# Frozen G1 case inventory: case_id -> (expected_exit, required diagnostic tokens, exact row count)
CASES = {
    "g1-clean-atomic-and-unsafecell-control": (
        0,
        ("status=passed", "conflict_ranges=7", "trace_events=7", "receipt="),
        7,
    ),
    "g1-summarized-opaque-ffi-conflict-range": (
        0,
        ("status=passed", "conflict_ranges=1", "trace_events=1", "receipt="),
        1,
    ),
    "g1-summarized-opaque-asm-wildcard-range": (
        0,
        ("status=passed", "conflict_ranges=1", "trace_events=1", "receipt="),
        1,
    ),
    "g1-unresolved-opaque-ffi-emits-conservative-and-fails": (
        1,
        ("status=failed", "rule=UNRESOLVED_OPAQUE_EDGE", "kind=FfiCall", "callee=mmio_kick"),
        1,
    ),
    "g1-seeded-relaxed-load-for-acquire-rejected": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=publish_and_read",
            "expected=AtomicLoad/Acquire/Read/flag",
            "observed=AtomicLoad/Relaxed/Read/flag",
        ),
        7,
    ),
    "g1-seeded-relaxed-store-for-release-rejected": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=publish_and_read",
            "expected=AtomicStore/Release/Write/flag",
            "observed=AtomicStore/Relaxed/Write/flag",
        ),
        7,
    ),
    "g1-seeded-missing-expected-fence-rejected": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=publish_and_read",
            "expected=AtomicFence/SeqCst/ReadWrite/*",
        ),
        6,
    ),
    "g1-seeded-unannotated-volatile-write-rejected": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=publish_and_read",
            "unexpected_observed=VolatileWrite/None/Write/*",
        ),
        8,
    ),
    "g1-seeded-region-under-approximation-rejected": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=kick_device",
            "expected=OpaqueFfi/Opaque/ReadWrite/*",
            "observed=OpaqueFfi/Opaque/Write/narrow_buf",
        ),
        1,
    ),
    "g1-ordering-mutation-invalidates-receipt": (
        1,
        ("status=failed", "rule=STALE_RECEIPT", "target=fos-frame-sync/lib/subject"),
        7,
    ),
    "g1-empty-annotations-rejected": (
        2,
        ("status=unavailable", "reason=InvalidAnnotations"),
        0,
    ),
    "g1-missing-annotations-unavailable": (
        2,
        ("status=unavailable", "reason=MissingAnnotations"),
        0,
    ),
    "g1-malformed-summary-memory-range-rejected": (
        2,
        ("status=unavailable", "reason=InvalidOpaqueSummaries"),
        0,
    ),
    "g1-unresolved-branch-alias-preserves-wildcard": (
        0,
        ("status=passed", "conflict_ranges=2", "trace_events=2", "receipt="),
        2,
    ),
    "g1-multi-defect-trace-reports-earliest-divergence": (
        1,
        (
            "status=failed",
            "rule=TRACE_MISMATCH",
            "owner=publish_two",
            "step=2_",
            "expected=AtomicStore/Release/Write/flag",
            "observed=AtomicStore/Release/Write/other",
        ),
        3,
    ),
    "g1-conflicts-preserve-annotations": (2, ("reason=ConflictWriteFailed",), 0),
    "g1-trace-preserves-annotations": (2, ("reason=TraceWriteFailed",), 0),
    "g1-receipt-preserves-annotations": (2, ("reason=ReceiptWriteFailed",), 0),
    "g1-repeat-clean-determinism-control": (
        0,
        ("status=passed", "conflict_ranges=7", "trace_events=7", "receipt="),
        7,
    ),
}

COLLISIONS = {
    "g1-conflicts-preserve-annotations": "--export-conflicts",
    "g1-trace-preserves-annotations": "--export-trace",
    "g1-receipt-preserves-annotations": "--receipt-out",
}

ALLOWLIST_TOML = """schema = 1

[[crates]]
package = "fos-frame-sync"
target_kind = "lib"
target_name = "subject"
category = "privileged"
reason = "Frame synchronization boundary"

[[crates]]
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
category = "hosted-dev"
reason = "Hosted OS FFI boundary"
"""

SYNC_SUBJECT = """// canary: {canary}
use core::cell::UnsafeCell;
use core::sync::atomic::{{AtomicU64, Ordering, fence}};

pub fn publish_and_read(flag: &AtomicU64, cell: &UnsafeCell<u64>) -> u64 {{
    let v = flag.load(Ordering::{load_ord});
    flag.store(v.wrapping_add(1), Ordering::{store_ord});
    let _old = flag.fetch_add(1, Ordering::AcqRel);
    {fence_line}
    let p = cell.get();
    // SAFETY: SITE-SYNC-001: `p` points into `cell`.
    unsafe {{ core::ptr::write_volatile(p, v) }};
    // SAFETY: SITE-SYNC-002: as above.
    let res = unsafe {{ core::ptr::read_volatile(p) }};
    {extra_line}
    res
}}
"""

SYNC_ANNOTATIONS = """# func\tkind\tordering\taccess\tregion
publish_and_read\tAtomicLoad\tAcquire\tRead\tflag
publish_and_read\tAtomicStore\tRelease\tWrite\tflag
publish_and_read\tAtomicRmw\tAcqRel\tReadWrite\tflag
publish_and_read\tAtomicFence\tSeqCst\tReadWrite\t*
publish_and_read\tUnsafeCellAccess\tNone\tReadWrite\tcell
publish_and_read\tVolatileWrite\tNone\tWrite\t*
publish_and_read\tVolatileRead\tNone\tRead\t*
"""

FFI_SUBJECT = """// canary: {canary}
// SAFETY: SITE-FFI-1: declared for this case.
unsafe extern "C" {{
    fn mmio_kick();
}}

pub fn kick_device() {{
    // SAFETY: SITE-FFI-2: never called.
    unsafe {{ mmio_kick() }};
}}
"""

ASM_SUBJECT = """// canary: {canary}
pub fn barrier_nop() {{
    // SAFETY: SITE-SYNC-001: does nothing.
    unsafe {{ core::arch::asm!("nop") }};
}}
"""

ALIAS_SUBJECT = """// canary: {canary}
use core::sync::atomic::{{AtomicU64, Ordering}};

fn pick_ref<'a>(pick_a: bool, a: &'a AtomicU64, b: &'a AtomicU64) -> &'a AtomicU64 {{
    if pick_a {{ a }} else {{ b }}
}}

pub fn aliased_branch(pick_a: bool, a: &AtomicU64, b: &AtomicU64) {{
    let target = if pick_a {{ a }} else {{ b }};
    target.store(1, Ordering::Release);
}}

pub fn aliased_call(pick_a: bool, a: &AtomicU64, b: &AtomicU64) {{
    let target = pick_ref(pick_a, a, b);
    target.store(1, Ordering::Release);
}}
"""

MULTI_DEFECT_SUBJECT = """// canary: {canary}
use core::sync::atomic::{{AtomicU64, Ordering}};

pub fn publish_two(flag: &AtomicU64, other: &AtomicU64) -> u64 {{
    let v = flag.load(Ordering::Acquire);
    other.store(v, Ordering::Release);
    flag.fetch_add(1, Ordering::Relaxed)
}}
"""


def sha_tree(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(f for f in directory.rglob("*") if f.is_file()):
        h.update(p.relative_to(directory).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def tree_identity() -> str:
    env_src = os.getenv("RCH_BUILD_SOURCE")
    if env_src:
        return env_src
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "snapshot"


G1_EXACT_PREFIXES = (
    "status=",
    "rule=",
    "reason=",
    "conflict_ranges=",
    "trace_events=",
    "owner=",
    "target=",
)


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
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object, got {type(data).__name__}")
    return data


_UNICODE_ESC_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def _canary_leaked(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    needle = canary.lower()
    if needle in text.lower():
        return True

    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1) or match.group(2) or match.group(3), 16)
        return chr(code) if 0 <= code <= 0x10FFFF else match.group(0)

    return needle in _UNICODE_ESC_RE.sub(_repl, text).lower()


def _select_scratch_dir() -> str | None:
    raw = os.getenv("BIG_SCRATCH")
    if not raw:
        return None
    try:
        cand = Path(raw).resolve()
    except OSError:
        return None
    if cand.is_dir() and cand != ROOT and ROOT not in cand.parents:
        return str(cand)
    return None


def _stream_ok(stdout: str, stderr: str, expected_rc: int) -> bool:
    if expected_rc == 0:
        return bool(stdout.strip()) and not stderr.strip()
    return not stdout.strip() and bool(stderr.strip())


def extract_receipt(output: str) -> str:
    receipts = [tok[8:] for tok in output.split() if tok.startswith("receipt=")]
    if len(receipts) == 1 and re.fullmatch("[a-f0-9]{64}", receipts[0]) and receipts[0] != "0" * 64:
        return receipts[0]
    return ""


def g1_tokens_ok(output: str, required: tuple[str, ...], expected_rc: int) -> bool:
    if not isinstance(output, str) or type(expected_rc) is not int or expected_rc not in (0, 1, 2):
        return False
    fields = set(output.split())
    status_tokens = {f for f in fields if f.startswith("status=")}
    expected_status = {0: "status=passed", 1: "status=failed", 2: "status=unavailable"}[expected_rc]
    if status_tokens != {expected_status}:
        return False
    expanded = set(output.replace(" detail=", " ").split())
    detail_vals = [f[len("detail="):] for f in output.split() if f.startswith("detail=")]
    for tok in required:
        if tok == "receipt=":
            if not extract_receipt(output):
                return False
        elif tok.startswith(G1_EXACT_PREFIXES):
            if tok not in fields:
                return False
        elif tok.startswith(("kind=", "callee=")):
            if tok not in expanded:
                return False
        elif tok == "step=2_":
            if not (tok in fields or any(d.startswith("step=2_") for d in detail_vals)):
                return False
        elif tok.startswith(("expected=", "observed=", "unexpected_observed=")):
            pat = (
                r"(?:^|_)"
                + re.escape(tok)
                + r"(?:$|_(?:expected|observed|unexpected_observed)=)"
            )
            if not (tok in fields or any(re.search(pat, d) for d in detail_vals)):
                return False
        elif tok not in expanded:
            return False
    return True


def stale_receipt_diag_ok(joined_lines: str, prior_receipt: str) -> bool:
    if not prior_receipt or prior_receipt == "0" * 64 or not re.fullmatch("[a-f0-9]{64}", prior_receipt):
        return False
    m = re.fullmatch(
        r"fos-mir-gate status=failed rule=STALE_RECEIPT target=fos-frame-sync/lib/subject "
        r"owner=<crate> span=receipt detail=expected=([a-f0-9]{64}) observed=([a-f0-9]{64})",
        joined_lines,
    )
    return bool(m and m.group(1) == prior_receipt and m.group(2) != prior_receipt and m.group(2) != "0" * 64)


def write_sync_ledger(path: Path, sites: int) -> None:
    blocks = ["schema = 1"]
    for idx in range(1, sites + 1):
        blocks.append(
            f'\n[[sites]]\nid = "SITE-SYNC-{idx:03d}"\npackage = "fos-frame-sync"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"'
        )
    path.write_text("\n".join(blocks) + "\n", encoding="utf-8")


def prepare_case(
    case: str,
    case_dir: Path,
    canary: str,
    saved: dict[str, str],
) -> tuple[list[str], Path, Path]:
    allow = case_dir / "unsafe-crates.toml"
    allow.write_text(ALLOWLIST_TOML, encoding="utf-8")
    ledger = case_dir / "unsafe_ledger.toml"
    src = case_dir / "subject.rs"
    conflicts_out = case_dir / "conflicts.jsonl"
    trace_out = case_dir / "trace.jsonl"
    ann = case_dir / "annotations.tsv"

    if case in COLLISIONS or case in (
        "g1-clean-atomic-and-unsafecell-control",
        "g1-repeat-clean-determinism-control",
    ):
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        ann.write_text(SYNC_ANNOTATIONS, encoding="utf-8")
        args = [
            "--source", str(src),
            "--package", "fos-frame-sync",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(ledger),
            "--expected-annotations", str(ann),
        ]
        if case in COLLISIONS:
            args.extend([COLLISIONS[case], str(ann)])
        else:
            args.extend(["--export-conflicts", str(conflicts_out), "--export-trace", str(trace_out)])
        if case == "g1-repeat-clean-determinism-control" and "clean-receipt" in saved:
            args.extend(["--expected-receipt", saved["clean-receipt"]])
        return args, conflicts_out, trace_out

    if case == "g1-summarized-opaque-ffi-conflict-range":
        src.write_text(FFI_SUBJECT.format(canary=canary), encoding="utf-8")
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-FFI-1"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n\n'
            '[[sites]]\nid = "SITE-FFI-2"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        sums = case_dir / "summaries.tsv"
        sums.write_text("FfiCall\tmmio_kick\tmem:mmio_ring:write\n", encoding="utf-8")
        ann.write_text("kick_device\tOpaqueFfi\tOpaque\tWrite\tmmio_ring\n", encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-seam-hosted-ffi",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--summaries-tsv", str(sums),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-summarized-opaque-asm-wildcard-range":
        src.write_text(ASM_SUBJECT.format(canary=canary), encoding="utf-8")
        write_sync_ledger(ledger, 1)
        sums = case_dir / "summaries.tsv"
        sums.write_text("InlineAsm\tinline_asm\tnone\n", encoding="utf-8")
        ann.write_text("barrier_nop\tOpaqueAsm\tOpaque\tReadWrite\t*\n", encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--summaries-tsv", str(sums),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-unresolved-opaque-ffi-emits-conservative-and-fails":
        src.write_text(FFI_SUBJECT.format(canary=canary), encoding="utf-8")
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-FFI-1"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n\n'
            '[[sites]]\nid = "SITE-FFI-2"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        return (
            [
                "--source", str(src),
                "--package", "fos-seam-hosted-ffi",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-seeded-relaxed-load-for-acquire-rejected":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Relaxed",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        ann.write_text(SYNC_ANNOTATIONS, encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-seeded-relaxed-store-for-release-rejected":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Relaxed",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        ann.write_text(SYNC_ANNOTATIONS, encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-seeded-missing-expected-fence-rejected":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Release",
                fence_line="// fence removed",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        ann.write_text(SYNC_ANNOTATIONS, encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-seeded-unannotated-volatile-write-rejected":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// SAFETY: SITE-SYNC-003: as above.\n"
                "    unsafe { core::ptr::write_volatile(p, v.wrapping_add(2)) };",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 3)
        ann.write_text(SYNC_ANNOTATIONS, encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-seeded-region-under-approximation-rejected":
        src.write_text(FFI_SUBJECT.format(canary=canary), encoding="utf-8")
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-FFI-1"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n\n'
            '[[sites]]\nid = "SITE-FFI-2"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        sums = case_dir / "summaries.tsv"
        sums.write_text("FfiCall\tmmio_kick\tmem:narrow_buf:write\n", encoding="utf-8")
        ann.write_text("kick_device\tOpaqueFfi\tOpaque\tReadWrite\t*\n", encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-seam-hosted-ffi",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--summaries-tsv", str(sums),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-ordering-mutation-invalidates-receipt":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Relaxed",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-receipt", saved.get("clean-receipt", ""),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-empty-annotations-rejected":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        ann.write_text("# empty annotations\n", encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(ann),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-missing-annotations-unavailable":
        src.write_text(
            SYNC_SUBJECT.format(
                canary=canary,
                load_ord="Acquire",
                store_ord="Release",
                fence_line="fence(Ordering::SeqCst);",
                extra_line="// no extra write",
            ),
            encoding="utf-8",
        )
        write_sync_ledger(ledger, 2)
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--unsafe-ledger", str(ledger),
                "--expected-annotations", str(case_dir / "absent_annotations.tsv"),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-malformed-summary-memory-range-rejected":
        src.write_text(FFI_SUBJECT.format(canary=canary), encoding="utf-8")
        sums = case_dir / "summaries.tsv"
        sums.write_text("FfiCall\tmmio_kick\tmem:mmio_ring:bogus\n", encoding="utf-8")
        return (
            [
                "--source", str(src),
                "--package", "fos-seam-hosted-ffi",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--summaries-tsv", str(sums),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-unresolved-branch-alias-preserves-wildcard":
        src.write_text(ALIAS_SUBJECT.format(canary=canary), encoding="utf-8")
        ann.write_text(
            "aliased_branch\tAtomicStore\tRelease\tWrite\t*\n"
            "aliased_call\tAtomicStore\tRelease\tWrite\t*\n",
            encoding="utf-8",
        )
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    if case == "g1-multi-defect-trace-reports-earliest-divergence":
        src.write_text(MULTI_DEFECT_SUBJECT.format(canary=canary), encoding="utf-8")
        ann.write_text(
            "publish_two\tAtomicLoad\tAcquire\tRead\tflag\n"
            "publish_two\tAtomicStore\tRelease\tWrite\tflag\n"
            "publish_two\tAtomicRmw\tAcqRel\tReadWrite\tflag\n",
            encoding="utf-8",
        )
        return (
            [
                "--source", str(src),
                "--package", "fos-frame-sync",
                "--target-kind", "lib",
                "--target-name", "subject",
                "--unsafe-crates", str(allow),
                "--expected-annotations", str(ann),
                "--export-conflicts", str(conflicts_out),
                "--export-trace", str(trace_out),
            ],
            conflicts_out,
            trace_out,
        )

    raise ValueError(f"unhandled G1 case: {case}")


def _run_unit_tests() -> int:
    import unittest

    class Gov09G1UnitTests(unittest.TestCase):
        def test_extract_receipt_rejects_zeros_duplicates_and_non_hex(self) -> None:
            good = "a" * 64
            self.assertEqual(extract_receipt(f"status=passed receipt={good}"), good)
            self.assertEqual(extract_receipt("status=passed receipt=" + "0" * 64), "")
            self.assertEqual(extract_receipt(f"receipt={good} receipt={good}"), "")
            self.assertEqual(extract_receipt("receipt=xyz"), "")

        def test_g1_tokens_ok_rejects_prefix_collisions_and_bad_receipts(self) -> None:
            good = "a" * 64
            line = f"fos-mir-gate status=passed conflict_ranges=1 trace_events=1 receipt={good}"
            req = CASES["g1-summarized-opaque-ffi-conflict-range"][1]
            self.assertTrue(g1_tokens_ok(line, req, 0))
            # Prefix collision: conflict_ranges=10 must NOT match conflict_ranges=1.
            self.assertFalse(g1_tokens_ok(line.replace("conflict_ranges=1", "conflict_ranges=10"), req, 0))
            # Bad or missing receipt must fail on passing cases.
            self.assertFalse(g1_tokens_ok(line.replace(good, "0" * 64), req, 0))
            self.assertFalse(g1_tokens_ok(line.replace(good, "bad"), req, 0))
            self.assertFalse(g1_tokens_ok(line + f" receipt={good}", req, 0))
            # Contradictory status=passed on non-zero exit must fail.
            fail_req = CASES["g1-empty-annotations-rejected"][1]
            self.assertFalse(
                g1_tokens_ok("fos-mir-gate status=passed status=unavailable reason=InvalidAnnotations", fail_req, 2)
            )
            self.assertFalse(
                g1_tokens_ok("fos-mir-gate status=unavailable reason=InvalidAnnotationsExtra", fail_req, 2)
            )
            # Multi-defect trace boundary check.
            md_req = CASES["g1-multi-defect-trace-reports-earliest-divergence"][1]
            md_ok = (
                "fos-mir-gate status=failed rule=TRACE_MISMATCH owner=publish_two "
                "detail=step=2_expected=AtomicStore/Release/Write/flag_observed=AtomicStore/Release/Write/other"
            )
            self.assertTrue(g1_tokens_ok(md_ok, md_req, 1))
            self.assertFalse(g1_tokens_ok(md_ok.replace("flag", "flag2"), md_req, 1))
            # Bool expected_rc and contradictory failure/unavailable statuses must fail closed.
            self.assertFalse(g1_tokens_ok(line, req, False))  # type: ignore[arg-type]
            self.assertFalse(g1_tokens_ok(md_ok, md_req, True))  # type: ignore[arg-type]
            self.assertFalse(
                g1_tokens_ok("fos-mir-gate status=failed status=unavailable reason=InvalidAnnotations", fail_req, 2)
            )
            self.assertFalse(
                g1_tokens_ok("fos-mir-gate status=failed reason=ConflictWriteFailed", CASES["g1-conflicts-preserve-annotations"][1], 2)
            )
            self.assertTrue(
                g1_tokens_ok("fos-mir-gate status=unavailable reason=ConflictWriteFailed", CASES["g1-conflicts-preserve-annotations"][1], 2)
            )

        def test_stale_receipt_diag_ok_rejects_missing_or_zero_prior_and_equal_observed(self) -> None:
            prior = "a" * 64
            obs = "b" * 64
            diag = (
                "fos-mir-gate status=failed rule=STALE_RECEIPT target=fos-frame-sync/lib/subject "
                f"owner=<crate> span=receipt detail=expected={prior} observed={obs}"
            )
            self.assertTrue(stale_receipt_diag_ok(diag, prior))
            self.assertFalse(stale_receipt_diag_ok(diag, ""))
            self.assertFalse(stale_receipt_diag_ok(diag, "0" * 64))
            self.assertFalse(stale_receipt_diag_ok(diag, "c" * 64))
            self.assertFalse(stale_receipt_diag_ok(diag.replace(obs, prior), prior))
            self.assertFalse(stale_receipt_diag_ok(diag.replace(obs, "0" * 64), prior))

        def test_strict_json_rejects_duplicate_keys_and_nan(self) -> None:
            self.assertEqual(_loads_strict_dict('{"k": 1}')["k"], 1)
            for bad in ('{"k": 1, "k": 2}', '{"k": NaN}', "[]", "null"):
                with self.assertRaises(ValueError):
                    _loads_strict_dict(bad)
            import unittest.mock as _mock
            with _mock.patch.object(json, "loads", side_effect=RecursionError("depth")):
                with self.assertRaises(ValueError):
                    _loads_strict_dict("{}")
            # Unicode/hex escaped & case-variant canary leaks must be caught.
            sample = "cafebabe" * 8
            self.assertTrue(_canary_leaked(r'{"r":"\u0063afebabe' + "cafebabe" * 7 + '"}', sample))
            self.assertTrue(_canary_leaked(sample.upper(), sample))
            self.assertFalse(_canary_leaked('{"r":"ok"}', sample))

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov09G1UnitTests)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.09 G1 integrated E2E verifier (fos-s65)")
    parser.add_argument("--bin", dest="binary", type=Path, default=None, help="Path to fos-mir-gate binary")
    parser.add_argument("--keep-artifacts", action="store_true", help="Keep isolated temp fixture directory after run")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests for verifier helpers")
    args = parser.parse_args()
    if args.unit:
        return _run_unit_tests()
    if args.binary is None:
        parser.error("--bin is required unless --unit is specified")
    binary = args.binary.resolve()
    if not binary.is_file():
        print(json.dumps(dict(status="unavailable", error="fos-mir-gate binary not found")), file=sys.stderr)
        return 2

    tree = tree_identity()
    run_id = str(uuid.uuid4())
    canary = hashlib.sha256(run_id.encode()).hexdigest()
    scratch_base = _select_scratch_dir()
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov09-g1-e2e-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_gov09_g1_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path.name}", flush=True)

    failed: list[str] = []
    saved: dict[str, str] = {}

    try:
        with events_path.open("x", encoding="utf-8") as events:
            for step, (case, (expected_rc, required_tokens, expected_conflicts)) in enumerate(CASES.items(), 1):
                started = time.monotonic()
                case_dir = work_dir / case
                case_dir.mkdir()
                cli_args, conflicts_path, trace_path = prepare_case(case, case_dir, canary, saved)
                fixture_digest = sha_tree(case_dir)
                try:
                    proc = subprocess.run([str(binary), *cli_args], capture_output=True, text=True, timeout=120, check=False)
                except (subprocess.TimeoutExpired, OSError) as exc:
                    print(
                        json.dumps(
                            dict(status="unavailable", case=case, error=f"fos-mir-gate execution failed: {exc}"),
                            sort_keys=True,
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
                    return 1 if failed else 2
                combined = (proc.stdout + "\n" + proc.stderr).strip()
                canary_bytes = canary.encode("ascii")
                read_ok = True
                if conflicts_path.is_symlink() or trace_path.is_symlink():
                    raw_conflicts_bytes, raw_trace_bytes, read_ok = b"", b"", False
                else:
                    raw_conflicts_bytes = conflicts_path.read_bytes() if conflicts_path.is_file() else b""
                    raw_trace_bytes = trace_path.read_bytes() if trace_path.is_file() else b""
                try:
                    exported_conflicts = raw_conflicts_bytes.decode("utf-8")
                    exported_trace = raw_trace_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    exported_conflicts, exported_trace, read_ok = "", "", False
                leaked_canary = (
                    _canary_leaked(combined, canary)
                    or (canary_bytes in raw_conflicts_bytes)
                    or (canary_bytes in raw_trace_bytes)
                    or _canary_leaked(exported_conflicts, canary)
                    or _canary_leaked(exported_trace, canary)
                )
                joined_lines = " ; ".join(line.strip() for line in combined.splitlines() if line.strip())
                tokens_ok = g1_tokens_ok(joined_lines, required_tokens, expected_rc)
                stream_ok = _stream_ok(proc.stdout, proc.stderr, expected_rc)

                try:
                    conflict_rows = [_loads_strict_dict(ln) for ln in exported_conflicts.splitlines() if ln.strip()]
                    trace_rows = [_loads_strict_dict(ln) for ln in exported_trace.splitlines() if ln.strip()]
                    json_rows_ok = read_ok
                except ValueError:
                    conflict_rows, trace_rows, json_rows_ok = [], [], False
                export_ok = json_rows_ok and (len(conflict_rows) == expected_conflicts) and (len(trace_rows) == expected_conflicts)
                if case in COLLISIONS:
                    export_ok &= sha_tree(case_dir) == fixture_digest
                if case == "g1-unresolved-opaque-ffi-emits-conservative-and-fails" and export_ok and conflict_rows:
                    export_ok &= (
                        conflict_rows[0].get("region") == "*"
                        and conflict_rows[0].get("access") == "ReadWrite"
                        and conflict_rows[0].get("conservative") is True
                    )
                if case == "g1-unresolved-branch-alias-preserves-wildcard" and export_ok:
                    export_ok &= (
                        len(conflict_rows) == 2
                        and all(
                            r.get("region") == "*"
                            and r.get("access") == "Write"
                            and r.get("conservative") is True
                            for r in conflict_rows
                        )
                    )
                if case == "g1-multi-defect-trace-reports-earliest-divergence":
                    export_ok &= ("step=3_" not in joined_lines)
                if case == "g1-ordering-mutation-invalidates-receipt":
                    export_ok &= stale_receipt_diag_ok(joined_lines, saved.get("clean-receipt", ""))
                rcpt = extract_receipt(proc.stdout) if proc.returncode == 0 else ""
                if case == "g1-clean-atomic-and-unsafecell-control":
                    export_ok &= bool(rcpt)
                if case == "g1-repeat-clean-determinism-control":
                    export_ok &= (
                        bool(saved.get("clean-receipt"))
                        and rcpt == saved.get("clean-receipt")
                        and exported_conflicts == saved.get("clean-conflicts", "")
                        and exported_trace == saved.get("clean-trace", "")
                    )

                matched = (
                    (proc.returncode == expected_rc)
                    and tokens_ok
                    and stream_ok
                    and export_ok
                    and not leaked_canary
                )
                if case == "g1-clean-atomic-and-unsafecell-control" and matched:
                    saved["clean-receipt"] = rcpt
                    saved["clean-conflicts"] = exported_conflicts
                    saved["clean-trace"] = exported_trace
                if not matched:
                    failed.append(case)
                safe_diag = "<redacted-canary-leak>" if leaked_canary else joined_lines
                event = {
                    "run": run_id,
                    "attempt": work_dir.name,
                    "case": case,
                    "step": step,
                    "tree": tree,
                    "target": "fos-mir-gate-g1",
                    "embedding": "Static",
                    "fixture": fixture_digest,
                    "expected": expected_rc,
                    "observed": proc.returncode,
                    "reason": ",".join(required_tokens),
                    "diagnostic": safe_diag,
                    "leaked_canary": leaked_canary,
                    "matched": matched,
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "first_divergence": failed[0] if failed else None,
                    "replay_cmd": replay_cmd,
                }
                print(json.dumps(event, sort_keys=True, allow_nan=False), file=events, flush=True)
                print(
                    "row=gov09-g1 " + json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False),
                    flush=True,
                )
                print(
                    f"step={step:02d} case={case} expected={expected_rc} observed={proc.returncode} "
                    f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                    flush=True,
                )

        try:
            recorded = [
                _loads_strict_dict(ln)
                for ln in events_path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(
                json.dumps(dict(status="failed", error=f"corrupt events.jsonl: {exc}"), sort_keys=True),
                file=sys.stderr,
                flush=True,
            )
            return 1
        seen: set[str] = set()
        duplicates: list[str] = []
        foreign: list[str] = []
        passed_count = 0
        for ev in recorded:
            c = ev.get("case")
            if c not in CASES or ev.get("run") != run_id or ev.get("attempt") != work_dir.name:
                foreign.append(str(c))
            elif c in seen:
                duplicates.append(str(c))
            else:
                seen.add(c)
                if ev.get("matched") is True and ev.get("leaked_canary") is False:
                    passed_count += 1

        missing = [c for c in CASES if c not in seen]
        summary = {
            "run": run_id,
            "tree": tree,
            "embedding": "Static",
            "expected": len(CASES),
            "passed": passed_count,
            "failed": failed,
            "unrun": missing,
            "duplicates": duplicates,
            "foreign": foreign,
            "events": events_path.name,
            "replay_cmd": replay_cmd,
        }
        print("row=gov09-g1-summary " + json.dumps(summary, sort_keys=True, allow_nan=False), flush=True)
        if failed or duplicates or foreign or passed_count != len(seen):
            return 1
        if missing or len(CASES) == 0:
            return 2
        return 0
    finally:
        if not args.keep_artifacts:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
