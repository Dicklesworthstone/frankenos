"""GOV.09 integrated end-to-end verification script (fos-3j8, fos-rasa7).

Prerequisites:
  - Python 3.11+, pinned nightly `rustc` (matching `rust-toolchain.toml`)
  - Built `fos-mir-gate` binary (pass `--bin PATH`, built via RCH first:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/lab/fos-mir-gate/Cargo.toml --locked --offline --bin fos-mir-gate`)

Invocation:
  python3 -IB scripts/test_gov09_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate

Clean setup & teardown:
  Generates isolated single-defect and positive-control Rust fixtures under
  `$BIG_SCRATCH` (or system temp), never mutating the repository tree.
  Injects a unique canary string into fixture sources and asserts zero leak
  into stdout, stderr, or retained event logs. Emits machine-readable JSONL
  events and reconciles the frozen case inventory. Exit 0 only when every
  frozen case ran and matched; exit 1 on any failure or unexpected negative-control
  success; exit 2 if the binary is unavailable or any case did not run.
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

# Frozen case inventory: case_id -> (expected_exit, required diagnostic tokens)
CASES = {
    "safe-control": (0, ("status=passed", "unsafe_sites=0", "lock_edges=1", "receipt=")),
    "ffp-hidden-macro-unsafe": (
        1,
        (
            "status=failed",
            "rule=HIDDEN_UNSAFE",
            "owner=clean_looking_caller",
            "macro=stealth_read!",
            "ledger=disallowed_target",
        ),
    ),
    "ffp-unledgered-admitted-target": (
        1,
        (
            "status=failed",
            "rule=HIDDEN_UNSAFE",
            "target=fos-frame-mm/lib/subject",
            "ledger=missing_row",
        ),
    ),
    "ffp-ledgered-macro-unsafe-control": (
        0,
        ("status=passed", "unsafe_sites=1", "receipt="),
    ),
    "ffp-changed-expanded-body-invalidates-receipt": (
        1,
        ("status=failed", "rule=STALE_RECEIPT", "target=fos-frame-mm/lib/subject"),
    ),
    "xql-generic-hosted-escape": (
        1,
        (
            "status=failed",
            "rule=HOSTED_API_ESCAPE",
            "portable_service_entry->dispatch<sneaky_fs_helper>->sneaky_fs_helper",
            "std::fs::read",
        ),
    ),
    "xql-hosted-seam-exception-control": (
        0,
        ("status=passed", "unsafe_sites=0", "receipt="),
    ),
    "xql-generic-irq-allocation": (
        1,
        (
            "status=failed",
            "rule=IRQ_ALLOCATION",
            "irq_handler->dispatch<sneaky_alloc_helper>->sneaky_alloc_helper",
        ),
    ),
    "xql-dual-generic-hosted-and-irq": (
        1,
        (
            "rule=HOSTED_API_ESCAPE",
            "portable_service_entry->dispatch<sneaky_fs_helper>->sneaky_fs_helper",
            "rule=IRQ_ALLOCATION",
            "irq_handler->dispatch<sneaky_alloc_helper>->sneaky_alloc_helper",
        ),
    ),
    "xql-preallocated-irq-control": (
        0,
        ("status=passed", "unsafe_sites=0", "receipt="),
    ),
    "xql-unresolved-indirect-fails-closed": (
        1,
        ("status=failed", "rule=UNRESOLVED_OPAQUE_EDGE", "kind=IndirectCall"),
    ),
    "xql-unresolved-ffi-fails-closed": (
        1,
        ("status=failed", "rule=UNRESOLVED_OPAQUE_EDGE", "kind=FfiCall", "callee=foreign_symbol"),
    ),
    "xql-unresolved-asm-fails-closed": (
        1,
        ("status=failed", "rule=UNRESOLVED_OPAQUE_EDGE", "kind=InlineAsm"),
    ),
    "xql-explicit-summary-admits-ffi": (
        0,
        ("status=passed", "unsafe_sites=2", "receipt="),
    ),
    "xql-summary-with-alloc-still-rejected-in-irq": (
        1,
        ("status=failed", "rule=IRQ_ALLOCATION", "via_summary=FfiCall"),
    ),
    "2d8-callback-lock-order-inversion": (
        1,
        (
            "status=failed",
            "rule=LOCK_ORDER_INVERSION",
            "path_ba_via_callback->with_lock_b->path_ba_via_callback::{closure#0}",
            "LockA@",
            ">LockB@",
            "LockB@",
            ">LockA@",
        ),
    ),
    "2d8-error-path-lock-inversion": (
        1,
        ("status=failed", "rule=LOCK_ORDER_INVERSION", "LockA@", ">LockB@", "LockB@", ">LockA@"),
    ),
    "2d8-leaked-lock-guard": (
        1,
        ("status=failed", "rule=LOCK_NOT_RELEASED", "lock=LockA", "owner=leaks_guard"),
    ),
    "2d8-disjoint-locks-after-drop-control": (
        0,
        ("status=passed", "lock_edges=1", "receipt="),
    ),
    "gov05-changed-compiler-digest-invalidates-receipt": (
        1,
        ("status=failed", "rule=STALE_RECEIPT", "target=fos-service-demo/lib/subject"),
    ),
    "missing-source-unavailable": (
        2,
        ("status=unavailable", "reason=MissingSourceFile"),
    ),
    "repeat-safe-control": (
        0,
        ("status=passed", "unsafe_sites=0", "lock_edges=1", "receipt="),
    ),
}

ALLOWLIST_TOML = """schema = 1

[[crates]]
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
category = "privileged"
reason = "Frame physical memory boundary"

[[crates]]
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
category = "hosted-dev"
reason = "Hosted OS FFI boundary"
"""

EMPTY_LEDGER_TOML = "schema = 1\n"

SAFE_SUBJECT = """// canary: {canary}
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {{
    fn drop(&mut self) {{}}
}}
impl LockA {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}
impl LockB {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}

macro_rules! safe_double {{
    ($v:expr) => {{ $v.wrapping_mul(2) }};
}}

pub fn safe_entry(a: &LockA, b: &LockB, x: u32) -> u32 {{
    let _ga = a.lock();
    let _gb = b.lock();
    safe_double!(x)
}}

pub fn disjoint_order(a: &LockA, b: &LockB) {{
    let gb = b.lock();
    drop(gb);
    let _ga = a.lock();
}}

pub fn irq_preallocated(slot: &mut [u8; 4], v: u8) {{
    slot[0] = v;
}}
"""

MACRO_UNSAFE_SUBJECT = """// canary: {canary}
macro_rules! stealth_read {{
    ($p:expr) => {{
        // SAFETY: SITE-MM-001: `$p` comes from a reference.
        unsafe {{ core::ptr::read_volatile($p){body_suffix} }}
    }};
}}

pub fn clean_looking_caller(x: &u8) -> u8 {{
    let ptr: *const u8 = x;
    stealth_read!(ptr)
}}
"""

GENERIC_DUAL_SUBJECT = """// canary: {canary}
fn dispatch<F: FnOnce()>(f: F) {{
    f();
}}

fn sneaky_fs_helper() {{
    let _ = std::fs::read("fixture.dat");
}}

fn sneaky_alloc_helper() {{
    let mut v = Vec::new();
    v.push(7u8);
}}

pub fn portable_service_entry() {{
    dispatch(sneaky_fs_helper);
}}

pub fn irq_handler() {{
    dispatch(sneaky_alloc_helper);
}}
"""

GENERIC_HOSTED_ONLY = """// canary: {canary}
fn dispatch<F: FnOnce()>(f: F) {{
    f();
}}

fn sneaky_fs_helper() {{
    let _ = std::fs::read("fixture.dat");
}}

pub fn portable_service_entry() {{
    dispatch(sneaky_fs_helper);
}}
"""

GENERIC_IRQ_ONLY = """// canary: {canary}
fn dispatch<F: FnOnce()>(f: F) {{
    f();
}}

fn sneaky_alloc_helper() {{
    let mut v = Vec::new();
    v.push(7u8);
}}

pub fn irq_handler() {{
    dispatch(sneaky_alloc_helper);
}}
"""

HOSTED_SEAM_SUBJECT = """// canary: {canary}
pub fn mediated_read(path: &str) -> std::io::Result<Vec<u8>> {{
    std::fs::read(path)
}}
"""

PREALLOC_IRQ_SUBJECT = """// canary: {canary}
pub fn irq_handler(ring: &mut [u8; 16], v: u8) {{
    ring[0] = v;
}}
"""

INDIRECT_SUBJECT = """// canary: {canary}
pub fn indirect_entry(cb: fn()) {{
    cb();
}}
"""

FFI_SUBJECT = """// canary: {canary}
// SAFETY: SITE-FFI-001: declared for this case.
unsafe extern "C" {{
    fn foreign_symbol();
}}

pub fn irq_ffi_entry() {{
    // SAFETY: SITE-FFI-002: never called.
    unsafe {{ foreign_symbol() }};
}}
"""

ASM_SUBJECT = """// canary: {canary}
pub fn asm_entry() {{
    // SAFETY: SITE-ASM-001: does nothing.
    unsafe {{ core::arch::asm!("nop") }};
}}
"""

CALLBACK_LOCK_SUBJECT = """// canary: {canary}
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {{
    fn drop(&mut self) {{}}
}}
impl LockA {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}
impl LockB {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}

pub fn with_lock_b(b: &LockB, f: impl FnOnce()) {{
    let _gb = b.lock();
    f();
}}

pub fn path_ab(a: &LockA, b: &LockB) {{
    let _ga = a.lock();
    let _gb = b.lock();
}}

pub fn path_ba_via_callback(a: &LockA, b: &LockB) {{
    with_lock_b(b, || {{
        let _ga = a.lock();
    }});
}}
"""

ERROR_PATH_LOCK_SUBJECT = """// canary: {canary}
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {{
    fn drop(&mut self) {{}}
}}
impl LockA {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}
impl LockB {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}

pub fn path_ab(a: &LockA, b: &LockB) {{
    let _ga = a.lock();
    let _gb = b.lock();
}}

pub fn error_branch_ba(a: &LockA, b: &LockB, err_flag: bool) -> Result<(), u8> {{
    let _gb = b.lock();
    if err_flag {{
        let _ga = a.lock();
        return Err(1);
    }}
    Ok(())
}}
"""

LEAKED_LOCK_SUBJECT = """// canary: {canary}
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {{
    fn drop(&mut self) {{}}
}}
impl LockA {{ pub fn lock(&self) -> Guard<'_, Self> {{ Guard(self) }} }}

pub fn leaks_guard(a: &LockA) {{
    let g = a.lock();
    core::mem::forget(g);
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


def contains_diagnostics(output: str, required: tuple[str, ...]) -> bool:
    if not isinstance(output, str):
        return False
    fields = set(output.replace(" detail=", " ").split())
    status_tokens = {tok for tok in fields if tok.startswith("status=")}
    if len(status_tokens) > 1:
        return False
    for token in required:
        if token == "receipt=":
            if not extract_receipt(output):
                return False
        elif "=" in token:
            if token not in fields:
                return False
        elif token not in output:
            return False
    return True


def fixture_digests(run: str) -> dict[str, str]:
    """Materialize just the inputs, before launching Cargo and on offline replay."""
    with tempfile.TemporaryDirectory(prefix="fos-mir-inputs-", dir=_select_scratch_dir()) as tmp:
        result = {}
        for case in CASES:
            path = Path(tmp) / case
            path.mkdir()
            prepare_case(case, path, hashlib.sha256(run.encode()).hexdigest(), {})
            result[case] = sha_tree(path)
        return result


def prepare_case(
    case: str,
    case_dir: Path,
    canary: str,
    saved_receipts: dict[str, str],
) -> list[str]:
    allow = case_dir / "unsafe-crates.toml"
    allow.write_text(ALLOWLIST_TOML, encoding="utf-8")
    empty_ledger = case_dir / "unsafe_ledger.toml"
    empty_ledger.write_text(EMPTY_LEDGER_TOML, encoding="utf-8")
    src = case_dir / "subject.rs"

    if case in ("safe-control", "repeat-safe-control", "2d8-disjoint-locks-after-drop-control"):
        src.write_text(SAFE_SUBJECT.format(canary=canary), encoding="utf-8")
        args = [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
            "--irq-entry", "irq_preallocated",
        ]
        if case == "repeat-safe-control" and "safe-control" in saved_receipts:
            args.extend(["--expected-receipt", saved_receipts["safe-control"]])
        return args

    if case == "ffp-hidden-macro-unsafe":
        src.write_text(MACRO_UNSAFE_SUBJECT.format(canary=canary, body_suffix=""), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "ffp-unledgered-admitted-target":
        src.write_text(MACRO_UNSAFE_SUBJECT.format(canary=canary, body_suffix=""), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-frame-mm",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "ffp-ledgered-macro-unsafe-control":
        src.write_text(MACRO_UNSAFE_SUBJECT.format(canary=canary, body_suffix=""), encoding="utf-8")
        ledger = case_dir / "unsafe_ledger.toml"
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-MM-001"\npackage = "fos-frame-mm"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        return [
            "--source", str(src),
            "--package", "fos-frame-mm",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(ledger),
        ]

    if case == "ffp-changed-expanded-body-invalidates-receipt":
        src.write_text(
            MACRO_UNSAFE_SUBJECT.format(canary=canary, body_suffix=".wrapping_add(1)"),
            encoding="utf-8",
        )
        ledger = case_dir / "unsafe_ledger.toml"
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-MM-001"\npackage = "fos-frame-mm"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        return [
            "--source", str(src),
            "--package", "fos-frame-mm",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(ledger),
            "--expected-receipt", saved_receipts.get("ffp-ledgered-macro-unsafe-control", ""),
        ]

    if case == "xql-generic-hosted-escape":
        src.write_text(GENERIC_HOSTED_ONLY.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "xql-hosted-seam-exception-control":
        src.write_text(HOSTED_SEAM_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-seam-hosted",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "xql-generic-irq-allocation":
        src.write_text(GENERIC_IRQ_ONLY.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--irq-entry", "irq_handler",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "xql-dual-generic-hosted-and-irq":
        src.write_text(GENERIC_DUAL_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--irq-entry", "irq_handler",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "xql-preallocated-irq-control":
        src.write_text(PREALLOC_IRQ_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--irq-entry", "irq_handler",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "xql-unresolved-indirect-fails-closed":
        src.write_text(INDIRECT_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case in (
        "xql-unresolved-ffi-fails-closed",
        "xql-explicit-summary-admits-ffi",
        "xql-summary-with-alloc-still-rejected-in-irq",
    ):
        src.write_text(FFI_SUBJECT.format(canary=canary), encoding="utf-8")
        ledger = case_dir / "unsafe_ledger.toml"
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-FFI-001"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n\n'
            '[[sites]]\nid = "SITE-FFI-002"\npackage = "fos-seam-hosted-ffi"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        args = [
            "--source", str(src),
            "--package", "fos-seam-hosted-ffi",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(ledger),
        ]
        if case == "xql-explicit-summary-admits-ffi":
            sums = case_dir / "summaries.tsv"
            sums.write_text("FfiCall\tforeign_symbol\tnone\n", encoding="utf-8")
            args.extend(["--summaries-tsv", str(sums)])
        elif case == "xql-summary-with-alloc-still-rejected-in-irq":
            sums = case_dir / "summaries.tsv"
            sums.write_text("FfiCall\tforeign_symbol\talloc\n", encoding="utf-8")
            args.extend(["--summaries-tsv", str(sums), "--irq-entry", "irq_ffi_entry"])
        return args

    if case == "xql-unresolved-asm-fails-closed":
        src.write_text(ASM_SUBJECT.format(canary=canary), encoding="utf-8")
        ledger = case_dir / "unsafe_ledger.toml"
        ledger.write_text(
            'schema = 1\n\n[[sites]]\nid = "SITE-ASM-001"\npackage = "fos-frame-mm"\n'
            'target_kind = "lib"\ntarget_name = "subject"\npath = "subject.rs"\n',
            encoding="utf-8",
        )
        return [
            "--source", str(src),
            "--package", "fos-frame-mm",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(ledger),
        ]

    if case == "2d8-callback-lock-order-inversion":
        src.write_text(CALLBACK_LOCK_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-nucleus-lock",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "2d8-error-path-lock-inversion":
        src.write_text(ERROR_PATH_LOCK_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-nucleus-lock",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "2d8-leaked-lock-guard":
        src.write_text(LEAKED_LOCK_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-nucleus-lock",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
        ]

    if case == "gov05-changed-compiler-digest-invalidates-receipt":
        src.write_text(SAFE_SUBJECT.format(canary=canary), encoding="utf-8")
        return [
            "--source", str(src),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
            "--unsafe-crates", str(allow),
            "--unsafe-ledger", str(empty_ledger),
            "--irq-entry", "irq_preallocated",
            "--compiler-tag", "mutated-compiler-digest-v2",
            "--expected-receipt", saved_receipts.get("safe-control", ""),
        ]

    if case == "missing-source-unavailable":
        return [
            "--source", str(case_dir / "absent.rs"),
            "--package", "fos-service-demo",
            "--target-kind", "lib",
            "--target-name", "subject",
        ]

    raise ValueError(f"unhandled case: {case}")


def _run_unit_tests() -> int:
    import unittest

    class Gov09UnitTests(unittest.TestCase):
        def test_extract_receipt_rejects_zeros_duplicates_and_bad_hex(self) -> None:
            valid = "a" * 64
            self.assertEqual(extract_receipt(f"fos-mir-gate status=passed receipt={valid}"), valid)
            self.assertEqual(extract_receipt("fos-mir-gate status=passed receipt=" + "0" * 64), "")
            self.assertEqual(extract_receipt(f"receipt={valid} receipt={valid}"), "")
            self.assertEqual(extract_receipt("receipt=" + "g" * 64), "")
            self.assertEqual(extract_receipt("receipt=" + "a" * 63), "")
            # Contradictory status tokens must fail closed in contains_diagnostics.
            self.assertTrue(contains_diagnostics("fos-mir-gate status=failed rule=HIDDEN_UNSAFE", ("status=failed", "rule=HIDDEN_UNSAFE")))
            self.assertFalse(contains_diagnostics("fos-mir-gate status=passed status=failed rule=HIDDEN_UNSAFE", ("status=failed", "rule=HIDDEN_UNSAFE")))
            # Canary detector catches exact, uppercase, JSON \uXXXX, Rust \u{XX}, and \xXX escapes.
            sample = "deadbeef" * 8
            self.assertTrue(_canary_leaked(f"msg {sample}", sample))
            self.assertTrue(_canary_leaked(f"msg {sample.upper()}", sample))
            self.assertTrue(_canary_leaked(r"msg \u0064eadbeef" + "deadbeef" * 7, sample))
            self.assertTrue(_canary_leaked(r"msg \u{64}eadbeef" + "deadbeef" * 7, sample))
            self.assertTrue(_canary_leaked(r"msg \x64eadbeef" + "deadbeef" * 7, sample))
            self.assertFalse(_canary_leaked("clean diagnostic line", sample))

        def test_stream_ok_enforces_clean_stderr_on_success(self) -> None:
            self.assertTrue(_stream_ok("fos-mir-gate status=passed\n", "", 0))
            self.assertFalse(_stream_ok("fos-mir-gate status=passed\n", "warning\n", 0))
            self.assertFalse(_stream_ok("", "", 0))
            self.assertTrue(_stream_ok("", "fos-mir-gate status=failed\n", 1))
            self.assertFalse(_stream_ok("stray\n", "fos-mir-gate status=failed\n", 1))

        def test_strict_json_and_scratch_dir_validation(self) -> None:
            self.assertEqual(_loads_strict_dict('{"a": 1}')["a"], 1)
            for bad in ('{"a": 1, "a": 2}', '{"a": NaN}', "[]", "null"):
                with self.assertRaises(ValueError):
                    _loads_strict_dict(bad)
            import unittest.mock as _mock
            with _mock.patch.object(json, "loads", side_effect=RecursionError("depth")):
                with self.assertRaises(ValueError):
                    _loads_strict_dict("{}")
            old = os.environ.get("BIG_SCRATCH")
            try:
                os.environ["BIG_SCRATCH"] = str(ROOT)
                self.assertIsNone(_select_scratch_dir())
                os.environ["BIG_SCRATCH"] = str(ROOT / "nonexistent_dir_gov09")
                self.assertIsNone(_select_scratch_dir())
                os.environ["BIG_SCRATCH"] = ""
                self.assertIsNone(_select_scratch_dir())
            finally:
                if old is None:
                    os.environ.pop("BIG_SCRATCH", None)
                else:
                    os.environ["BIG_SCRATCH"] = old

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov09UnitTests)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.09 integrated E2E verifier (fos-3j8)")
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
    env_run = os.environ.get("FOS_MIR_RUN")
    try:
        run_id = str(uuid.UUID(env_run)) if env_run else str(uuid.uuid4())
    except ValueError:
        print(json.dumps(dict(status="unavailable", error="invalid FOS_MIR_RUN UUID")), file=sys.stderr)
        return 2
    canary = hashlib.sha256(run_id.encode()).hexdigest()
    scratch_base = _select_scratch_dir()
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov09-e2e-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_gov09_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path.name}", flush=True)

    failed: list[str] = []
    saved_receipts: dict[str, str] = {}

    try:
        with events_path.open("x", encoding="utf-8") as events:
            for step, (case, (expected_rc, required_tokens)) in enumerate(CASES.items(), 1):
                started = time.monotonic()
                case_dir = work_dir / case
                case_dir.mkdir()
                cli_args = prepare_case(case, case_dir, canary, saved_receipts)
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
                leaked_canary = _canary_leaked(combined, canary)
                joined_lines = " ; ".join(line.strip() for line in combined.splitlines() if line.strip())
                tokens_ok = contains_diagnostics(joined_lines, required_tokens)
                expected_status = {0: "status=passed", 1: "status=failed", 2: "status=unavailable"}[expected_rc]
                status_ok = expected_status in set(joined_lines.split())
                stream_ok = _stream_ok(proc.stdout, proc.stderr, expected_rc)
                matched = (
                    (proc.returncode == expected_rc)
                    and tokens_ok
                    and status_ok
                    and stream_ok
                    and not leaked_canary
                )
                if proc.returncode == 0:
                    rcpt = extract_receipt(proc.stdout)
                    matched &= bool(rcpt)
                    if case == "repeat-safe-control":
                        matched &= rcpt == saved_receipts.get("safe-control")
                    if matched:
                        saved_receipts[case] = rcpt
                if "--expected-receipt" in cli_args:
                    prior = cli_args[cli_args.index("--expected-receipt") + 1]
                    matched &= bool(prior) and prior != "0" * 64
                    if expected_rc == 1:
                        mismatch = re.fullmatch(
                            r"fos-mir-gate status=failed rule=STALE_RECEIPT target=\S+ "
                            r"owner=<crate> span=receipt detail=expected=([a-f0-9]{64}) "
                            r"observed=([a-f0-9]{64})", joined_lines)
                        matched &= bool(
                            mismatch
                            and mismatch[1] == prior
                            and mismatch[2] != prior
                            and mismatch[2] != "0" * 64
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
                    "target": "fos-mir-gate",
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
                    "row=gov09 " + json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False),
                    flush=True,
                )
                print(
                    f"step={step:02d} case={case} expected={expected_rc} observed={proc.returncode} "
                    f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                    flush=True,
                )

        # Reconcile terminal JSONL events against frozen case inventory (rejecting duplicate/foreign/missing).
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
            "attempt": work_dir.name,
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
        print("row=gov09-summary " + json.dumps(summary, sort_keys=True, allow_nan=False), flush=True)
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
