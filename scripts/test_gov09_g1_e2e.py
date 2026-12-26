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
    except OSError:
        pass
    return "snapshot"


def extract_receipt(output: str) -> str:
    for tok in output.split():
        if tok.startswith("receipt="):
            return tok.split("=", 1)[1].strip()
    return ""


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
                "--expected-receipt", saved.get("clean-receipt", "0" * 64),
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


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.09 G1 integrated E2E verifier (fos-s65)")
    parser.add_argument("--bin", dest="binary", type=Path, required=True, help="Path to fos-mir-gate binary")
    parser.add_argument("--keep-artifacts", action="store_true", help="Keep isolated temp fixture directory after run")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        print(json.dumps(dict(status="unavailable", error="fos-mir-gate binary not found")), file=sys.stderr)
        return 2

    tree = tree_identity()
    run_id = str(uuid.uuid4())
    canary = hashlib.sha256(run_id.encode()).hexdigest()
    scratch_base = os.getenv("BIG_SCRATCH") or None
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
                proc = subprocess.run([str(binary), *cli_args], capture_output=True, text=True, timeout=120)
                combined = (proc.stdout + "\n" + proc.stderr).strip()
                exported_conflicts = conflicts_path.read_text(encoding="utf-8") if conflicts_path.is_file() else ""
                exported_trace = trace_path.read_text(encoding="utf-8") if trace_path.is_file() else ""
                leaked_canary = (
                    (canary in combined)
                    or (canary in exported_conflicts)
                    or (canary in exported_trace)
                )
                joined_lines = " ; ".join(line.strip() for line in combined.splitlines() if line.strip())
                tokens_ok = all(tok in joined_lines for tok in required_tokens)
                stream_ok = (bool(proc.stdout.strip()) == (expected_rc == 0))

                try:
                    conflict_rows = [json.loads(ln) for ln in exported_conflicts.splitlines() if ln.strip()]
                    trace_rows = [json.loads(ln) for ln in exported_trace.splitlines() if ln.strip()]
                    json_rows_ok = all(isinstance(r, dict) for r in conflict_rows) and all(
                        isinstance(r, dict) for r in trace_rows
                    )
                except json.JSONDecodeError:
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
                if case == "g1-clean-atomic-and-unsafecell-control" and proc.returncode == 0:
                    rcpt = extract_receipt(proc.stdout)
                    export_ok &= len(rcpt) == 64 and all(c in "0123456789abcdef" for c in rcpt)
                    if export_ok:
                        saved["clean-receipt"] = rcpt
                    saved["clean-conflicts"] = exported_conflicts
                    saved["clean-trace"] = exported_trace
                if case == "g1-repeat-clean-determinism-control":
                    export_ok &= (
                        bool(saved.get("clean-receipt"))
                        and extract_receipt(proc.stdout) == saved.get("clean-receipt")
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
                print(json.dumps(event, sort_keys=True), file=events, flush=True)
                print("row=gov09-g1 " + json.dumps(event, sort_keys=True, separators=(",", ":")), flush=True)
                print(
                    f"step={step:02d} case={case} expected={expected_rc} observed={proc.returncode} "
                    f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                    flush=True,
                )

        recorded = [json.loads(ln) for ln in events_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        seen: set[str] = set()
        duplicates: list[str] = []
        foreign: list[str] = []
        passed_count = 0
        for ev in recorded:
            c = ev.get("case")
            if c not in CASES:
                foreign.append(str(c))
            elif c in seen:
                duplicates.append(str(c))
            else:
                seen.add(c)
                if ev.get("matched") is True:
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
        print("row=gov09-g1-summary " + json.dumps(summary, sort_keys=True), flush=True)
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
