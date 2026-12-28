#!/usr/bin/env python3
"""FRM.18 G0 integrated verification harness (`fos-xvq` / `fos-4moud`).

Exercises `fos-frame-sync` across:
  - `--lane cli-controls`: 17 positive & negative CLI controls covering Release/Acquire
    publication (`fos-3s1`), lock-free `MpscInbox`
    conservation (`fos-3s1`), epoch reclamation oracle with paused reader (`fos-tv9`),
    `docs/spec/locking.md` lock-order/IRQ/NMI/wait/leaked-guard controls (`fos-e4g`),
    the spec's lock graph with exact refused edges and unchanged state (`fos-d00`),
    and priority inheritance / allocation failure / cancellation controls (`fos-pkf`).
  - `--lane miri`: runs all 17 CLI controls PLUS live pinned Miri (`cargo miri test
    --test frm18`) under Miri's weak-memory emulation on seeds 42 and 1337, PLUS, per
    seed, the real `PubCell` (`fos-lmq`): its Release/Acquire pair must never expose a
    stale payload and each seeded Relaxed half must, as the first diagnostic.
    A Relaxed publication cannot be refused on the host: hardware rarely shows the
    stale read, so only Miri's weak-memory model judges the ordering mutants.
    The lock that owns plain data (`fos-8jmrg`) is judged in the same way: copies
    of the crate that free it too weakly, take it too weakly or let two in must
    each end its test as undefined behaviour, for the reason that belongs to it.
  - `--lane genmc` (`fos-3s1`, needs `FOS_GENMC`): an RC11 model of `PubCell` whose
    orderings are read from its source, explored exhaustively by GenMC over two
    publishers and one reader. No execution may be stale or torn, and weakening the
    publish store, the consume load or the claim gate must each admit one.
  - `--lane full`: exits `2` (`did-not-run`) because bare-metal ARM64/x86_64 SMP stress
    belongs to hardware-in-the-loop qualification (`LAB.12`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any, Callable
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "frame" / "fos-frame-sync"
TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"
INSTALLED_GENMC_DIR = Path.home() / ".local" / "share" / "frankenos" / "genmc"

CLI_CASES: tuple[tuple[str, list[str], int], ...] = (
    ("fos-3s1-pub-release-acquire-valid", ["pub-check"], 0),
    ("fos-3s1-mpsc-inbox-conservation", ["inbox-check", "--producers", "4", "--items", "64"], 0),
    ("fos-tv9-epoch-paused-reader-safe", ["epoch-check"], 0),
    ("fos-tv9-epoch-use-after-reclaim-caught", ["epoch-check", "--seed-uaf"], 1),
    ("fos-e4g-lock-hierarchy-valid", ["lock-order-check", "--case", "valid"], 0),
    ("fos-tv9-lock-inversion-refused", ["lock-order-check", "--case", "inversion"], 1),
    ("fos-tv9-reclaim-leaf-refused", ["lock-order-check", "--case", "reclaim-leaf"], 1),
    ("fos-e4g-irq-nested-release-refused", ["lock-order-check", "--case", "irq-nested"], 1),
    ("fos-e4g-nmi-lock-refused", ["lock-order-check", "--case", "nmi-refused"], 1),
    ("fos-e4g-leaked-guard-caught", ["lock-order-check", "--case", "leaked-guard"], 1),
    ("fos-e4g-wait-while-pinned-refused", ["lock-order-check", "--case", "wait-pinned"], 1),
    ("fos-d00-lock-graph-legal-nested", ["lock-graph-check", "--case", "legal-nested"], 0),
    ("fos-d00-lock-graph-reversed-pair-refused", ["lock-graph-check", "--case", "reversed-pair"], 1),
    ("fos-d00-lock-graph-ipi-under-spin-refused", ["lock-graph-check", "--case", "ipi-under-spin"], 1),
    ("fos-pkf-pi-donate-and-grant", ["pi-check", "--case", "donate-and-grant"], 0),
    ("fos-pkf-pi-cancel-exact-once", ["pi-check", "--case", "cancel-once"], 1),
    ("fos-pkf-pi-alloc-fail-rollback", ["pi-check", "--case", "alloc-fail"], 1),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown"


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if raw := os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(raw))
    candidates.extend(
        [
            Path("/Volumes/FrankenosScratch/scratch"),
            Path("/Volumes/SANDISK_SSD/scratch"),
            Path(tempfile.gettempdir()),
            Path("/tmp"),
        ]
    )
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if (
            resolved.is_dir()
            and resolved != ROOT
            and ROOT not in resolved.parents
            and os.access(resolved, os.W_OK | os.X_OK)
        ):
            return resolved
    return Path("/tmp")


def make_scratch_dir() -> Path:
    path = safe_scratch_base() / f"frm18-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def strict_json_loads(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _exact_value(actual: object, expected: object) -> bool:
    if isinstance(expected, bool):
        return isinstance(actual, bool) and actual is expected
    if isinstance(expected, int):
        return isinstance(actual, int) and not isinstance(actual, bool) and actual == expected
    if isinstance(expected, float):
        return isinstance(actual, float) and actual == expected
    if isinstance(expected, str):
        return isinstance(actual, str) and actual == expected
    if expected is None:
        return actual is None
    return isinstance(actual, type(expected)) and actual == expected


def _exact_dict(actual: dict[str, object], expected: dict[str, object]) -> bool:
    if actual.keys() != expected.keys():
        return False
    return all(_exact_value(actual[k], v) for k, v in expected.items())


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    def e4g(case: str, error: str) -> Callable[[dict[str, object]], bool]:
        return lambda p: _exact_dict(p, {"unit": "fos-e4g", "status": "failed", "case": case, "error": error})

    def pkf(case: str, error: str) -> Callable[[dict[str, object]], bool]:
        return lambda p: _exact_dict(p, {"unit": "fos-pkf", "status": "failed", "case": case, "error": error})

    # Every row is judged with exact Python types (preventing bool-as-int / int-as-bool / float-as-int).
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        "fos-3s1-pub-release-acquire-valid": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-3s1",
                "status": "passed",
                "ordering": "release_acquire",
                "payload_matched": True,
                "double_publish_refused": True,
                "yield_points": 2,
            },
        ),
        "fos-3s1-mpsc-inbox-conservation": lambda p: (
            isinstance(p.get("yield_points"), int)
            and not isinstance(p.get("yield_points"), bool)
            and int(p["yield_points"]) >= 512
            and _exact_dict(
                {k: v for k, v in p.items() if k != "yield_points"},
                {
                    "unit": "fos-3s1",
                    "status": "passed",
                    "producers": 4,
                    "items_total": 256,
                    "conservation_exact": True,
                },
            )
        ),
        "fos-tv9-epoch-paused-reader-safe": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-tv9",
                "status": "passed",
                "reclaimed_while_pinned": 0,
                "reclaimed_after_unpin": 1,
                "generation_advanced": True,
                "stale_read_caught": True,
            },
        ),
        "fos-tv9-epoch-use-after-reclaim-caught": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-tv9",
                "status": "failed",
                "error_code": "UseAfterReclaim",
                "oracle_caught": True,
            },
        ),
        "fos-e4g-lock-hierarchy-valid": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-e4g",
                "status": "passed",
                "case": "valid",
                "detail": "valid_hierarchy_complete",
            },
        ),
        "fos-tv9-lock-inversion-refused": e4g(
            "inversion", "LockOrderViolation { held: PageTable(5), requested: PageTable(2) }"
        ),
        "fos-tv9-reclaim-leaf-refused": e4g(
            "reclaim-leaf", "LockOrderViolation { held: PageTable(2), requested: PageTable(5) }"
        ),
        "fos-e4g-irq-nested-release-refused": e4g(
            "irq-nested", "ReleaseWrongFrame { guard_frame: 0, current_frame: 1 }"
        ),
        "fos-e4g-nmi-lock-refused": e4g("nmi-refused", "LockContextRefused(IrqShared(1))"),
        "fos-e4g-leaked-guard-caught": e4g("leaked-guard", "LeakedGuard(MaskIrq)"),
        "fos-e4g-wait-while-pinned-refused": e4g(
            "wait-pinned", "WouldBlock { wait: Ipi, blocker: Some(PageTable(2)) }"
        ),
        "fos-d00-lock-graph-legal-nested": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-d00",
                "case": "legal-nested",
                "status": "passed",
                "holds_before": 3,
                "holds_after": 0,
                "preempt_before": 3,
                "preempt_after": 0,
            },
        ),
        "fos-d00-lock-graph-reversed-pair-refused": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-d00",
                "case": "reversed-pair",
                "status": "failed",
                "state_unchanged": True,
                "error": "LockOrderViolation { held: PageTable(5), requested: PageTable(2) }",
                "holds_before": 1,
                "holds_after": 1,
                "preempt_before": 1,
                "preempt_after": 1,
            },
        ),
        "fos-d00-lock-graph-ipi-under-spin-refused": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-d00",
                "case": "ipi-under-spin",
                "status": "failed",
                "state_unchanged": True,
                "error": "WouldBlock { wait: Ipi, blocker: Some(IrqShared(9)) }",
                "holds_before": 2,
                "holds_after": 2,
                "preempt_before": 1,
                "preempt_after": 1,
            },
        ),
        "fos-pkf-pi-donate-and-grant": lambda p: _exact_dict(
            p,
            {
                "unit": "fos-pkf",
                "status": "passed",
                "case": "donate-and-grant",
                "detail": "pi_donated_and_granted",
            },
        ),
        "fos-pkf-pi-cancel-exact-once": pkf("cancel-once", "NotWaiting(2)"),
        "fos-pkf-pi-alloc-fail-rollback": pkf("alloc-fail", "AllocFailed"),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"missing validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}"


def miri_available() -> bool:
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def miri_tmpdir() -> str:
    """TMPDIR for `cargo miri`, outside this repository."""
    return str(safe_scratch_base())


MIRI_TIMEOUT_S = 180
MIRI_SEEDS = (42, 1337)
FRM18_TESTS = 13

OWNER_TEST = "fos_8jmrg_an_owning_lock_lends_its_data_to_one_at_a_time"
SLOT_TEST = "fos_twuo4_a_slot_is_filled_once_and_read_by_all"
SET_TEST = "fos_twuo4_a_set_lends_what_its_locks_protect_until_it_frees_them"
OWNER_DEFECTS = {
    "freed-relaxed": (
        "self.lock.held.store(false, Ordering::Release);",
        "self.lock.held.store(false, Ordering::Relaxed);",
        ("data-race",),
    ),
    "taken-relaxed": (
        ".compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)",
        ".compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)",
        ("data-race",),
    ),
    "two-inside": (
        "        !self.held.load(Ordering::Relaxed)\n",
        "        true || !self.held.load(Ordering::Relaxed)\n",
        ("data-race", "second-borrow"),
    ),
    "slot-filled-relaxed": (
        "unsafe { *self.value.get() = Some(value) };\n        self.state.store(PUB_READY, Ordering::Release);",
        "unsafe { *self.value.get() = Some(value) };\n        self.state.store(PUB_READY, Ordering::Relaxed);",
        ("data-race",),
    ),
    "slot-read-relaxed": (
        "pub fn get(&self) -> Option<&T> {\n        if self.state.load(Ordering::Acquire) != PUB_READY {",
        "pub fn get(&self) -> Option<&T> {\n        if self.state.load(Ordering::Relaxed) != PUB_READY {",
        ("data-race",),
    ),
    "set-free-at-once": (
        "let guard = ManuallyDrop::new(mutex.lock.lock(self.cpu_id, self.mask, hook));",
        "let guard = mutex.lock.lock(self.cpu_id, self.mask, hook);",
        ("data-race", "second-borrow"),
    ),
}
OWNER_DIAGNOSES = {
    "error: Undefined Behavior: Data race detected": "data-race",
    "error: Undefined Behavior: not granting access to tag": "second-borrow",
}

PUBCELL_EXPECTED = {
    "release_acquire": "ok",
    "relaxed_publish_mutant": "stale",
    "relaxed_consume_mutant": "stale",
}
PUBCELL_FIXTURE = """//! fos-lmq: the real `PubCell` under Miri's weak-memory model.
#![cfg(test)]
use std::sync::Arc;
use std::thread;

use fos_frame_sync::{NoopYield, PubCell};

const ROUNDS: u64 = 16;

fn rounds(relaxed_publish: bool, relaxed_consume: bool) {
    for round in 0..ROUNDS {
        let cell = Arc::new(PubCell::new());
        let (payload, tag) = (0xA5A5_0000_0000_0001 + round, 0x100 + round);
        let writer = {
            let cell = Arc::clone(&cell);
            thread::spawn(move || {
                if relaxed_publish {
                    cell.publish_relaxed_mutant(payload, tag)
                } else {
                    cell.publish(payload, tag, &NoopYield)
                }
            })
        };
        let observed = loop {
            let got = if relaxed_consume {
                cell.try_consume_relaxed_mutant()
            } else {
                cell.try_consume(&NoopYield)
            };
            if let Some(pair) = got {
                break pair;
            }
            thread::yield_now();
        };
        writer.join().expect("writer").expect("publish");
        assert!(
            observed == (payload, tag),
            "STALE round={round} observed={observed:x?} expected={:x?}",
            (payload, tag)
        );
    }
}

#[test]
fn release_acquire() {
    rounds(false, false);
}

#[test]
fn relaxed_publish_mutant() {
    rounds(true, false);
}

#[test]
fn relaxed_consume_mutant() {
    rounds(false, true);
}
"""


def judge_miri_frm18_output(returncode: int, combined: str) -> bool:
    if returncode != 0:
        return False
    matches = re.findall(
        rf"(?m)^test result: ok\. {FRM18_TESTS} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
        combined,
    )
    return len(matches) == 1


def run_miri_weak_memory_seed(seed: int, target_dir: Path) -> tuple[bool, int | None, str]:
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
                "frm18",
                "--offline",
                "-j",
                "1",
            ],
            cwd=str(CRATE_DIR),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    except OSError as exc:
        return False, None, f"exec error: {exc.strerror or type(exc).__name__}"
    combined = proc.stdout + "\n" + proc.stderr
    ok = judge_miri_frm18_output(proc.returncode, combined)
    return ok, proc.returncode, combined[-400:]


def write_pubcell_fixture(scratch: Path) -> Path:
    """The fos-lmq fixture crate: a path dependency on this checkout's `fos-frame-sync`."""
    crate_dir = scratch / "miri-pubcell"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    if TOOLCHAIN_FILE.is_file():
        shutil.copy2(TOOLCHAIN_FILE, crate_dir / "rust-toolchain.toml")
    (crate_dir / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "miri-pubcell"\nversion = "0.1.0"\nedition = "2024"\n\n'
        f"[dependencies]\nfos-frame-sync = {{ path = {json.dumps(str(CRATE_DIR))} }}\n",
        encoding="utf-8",
    )
    (crate_dir / "src" / "lib.rs").write_text(PUBCELL_FIXTURE, encoding="utf-8")
    return crate_dir


def judge_pubcell_output(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Each fixture test's outcome (ok, stale, failed, duplicate or missing) and its first STALE line."""
    lines = text.splitlines()
    outcome: dict[str, str] = {}
    for line in lines:
        parts = line.split()
        if len(parts) == 4 and parts[0] == "test" and parts[2] == "..." and parts[1] in PUBCELL_EXPECTED:
            if parts[1] in outcome:
                outcome[parts[1]] = "duplicate"
            else:
                outcome[parts[1]] = "ok" if parts[3] == "ok" else "failed"
    first: dict[str, str] = {}
    section = ""
    for line in lines:
        if line.startswith("---- ") and line.endswith(" stdout ----"):
            section = line[len("---- ") : -len(" stdout ----")]
        elif line == "failures:" or line.startswith("test result:"):
            section = ""
        elif section in PUBCELL_EXPECTED and section not in first and line.startswith("STALE "):
            first[section] = line
    for name in PUBCELL_EXPECTED:
        if name not in outcome:
            outcome[name] = "missing"
        elif outcome[name] == "failed" and name in first:
            outcome[name] = "stale"
    return outcome, first


def run_miri_pubcell_seed(
    seed: int, crate_dir: Path, target_dir: Path
) -> tuple[dict[str, str] | None, dict[str, str], int | None, str]:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["MIRIFLAGS"] = f"-Zmiri-preemption-rate=0.2 -Zmiri-seed={seed}"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--manifest-path", "Cargo.toml", "--offline", "-j", "1"],
            cwd=str(crate_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return None, {}, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    except OSError as exc:
        return None, {}, None, f"exec error: {exc.strerror or type(exc).__name__}"
    combined = proc.stdout + "\n" + proc.stderr
    (crate_dir / f"miri-seed-{seed}.log").write_text(combined, encoding="utf-8")
    outcome, first = judge_pubcell_output(combined)
    return outcome, first, proc.returncode, combined[-400:]


def run_miri_owner_defect(
    seed: int, defect: str, scratch: Path, target_dir: Path
) -> tuple[str | None, int | None, str]:
    """What ends the test of the owner, the slot or the set in a copy with this defect: a diagnosis, passed or other."""
    test = {"slot": SLOT_TEST, "set": SET_TEST}.get(defect.split("-")[0], OWNER_TEST)
    crate_dir = scratch / f"miri-owner-{defect}"
    if not crate_dir.exists():
        old, new, _ = OWNER_DEFECTS[defect]
        text = (CRATE_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
        if text.count(old) != 1:
            return "no-place-for-the-defect", 1, f"{text.count(old)} places have {old!r}"
        shutil.copytree(CRATE_DIR, crate_dir, ignore=shutil.ignore_patterns("target"))
        if TOOLCHAIN_FILE.is_file():
            shutil.copy2(TOOLCHAIN_FILE, crate_dir / "rust-toolchain.toml")
        (crate_dir / "src" / "lib.rs").write_text(text.replace(old, new), encoding="utf-8")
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
                "frm18",
                "--offline",
                "-j",
                "1",
                "--",
                "--exact",
                test,
            ],
            cwd=str(crate_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return None, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    except OSError as exc:
        return None, None, f"exec error: {exc.strerror or type(exc).__name__}"
    combined = proc.stdout + "\n" + proc.stderr
    first = next((line for line in combined.splitlines() if line.startswith("error: Undefined Behavior: ")), "")
    if proc.returncode == 0 and re.search(r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;", combined):
        outcome = "passed"
    else:
        outcome = next((name for start, name in OWNER_DIAGNOSES.items() if first.startswith(start)), "other")
    return outcome, proc.returncode, first or combined[-400:]


GENMC_DEV_SHA256 = "f89035bd12d600e7b6e108bd00c320d36a9fb57dfc321d811ad083f2c5061cc0"
GENMC_VERSION = (
    "GenMC (https://plv.mpi-sws.org/genmc):\n"
    "  GenMC v0.20.0 (commit #fab5bba)\n"
    "  Built with LLVM 21.1.8 (Release)\n"
)
GENMC_EXECUTIONS = 12
LLVM_ORDER = {
    "Relaxed": "monotonic",
    "Acquire": "acquire",
    "Release": "release",
    "AcqRel": "acq_rel",
    "SeqCst": "seq_cst",
}
PUBCELL_SHAPE = {
    "publish": ["state.compare_exchange", "payload.store", "tag.store", "state.store"],
    "try_consume": ["state.load", "payload.load", "tag.load"],
}
PUBCELL_STATES = ("const PUB_EMPTY: u8 = 0;", "const PUB_CLAIMING: u8 = 1;", "const PUB_READY: u8 = 2;")
GENMC_CASES: tuple[tuple[str, dict[str, str], bool, bool], ...] = (
    ("fos-3s1-genmc-pubcell-source", {}, True, False),
    ("fos-3s1-genmc-publish-release-weakened", {"publish:state.store": "monotonic"}, True, True),
    ("fos-3s1-genmc-consume-acquire-weakened", {"try_consume:state.load": "monotonic"}, True, True),
    ("fos-3s1-genmc-ungated-publishers-tear", {}, False, True),
)


def pubcell_orderings(source: str) -> dict[str, str]:
    """PubCell::publish and ::try_consume orderings, refusing any change of shape."""
    for const_line in PUBCELL_STATES:
        if not re.search(rf"(?m)^{re.escape(const_line)}$", source):
            raise ValueError("PubCell state constants changed")
    impl_marker = "impl PubCell {"
    if impl_marker not in source:
        raise ValueError("impl PubCell block missing")
    impl_start = source.index(impl_marker)
    impl_end = source.find("\n}\n", impl_start)
    if impl_end < 0:
        raise ValueError("impl PubCell block unterminated")
    impl = source[impl_start : impl_end + 3]
    found: dict[str, str] = {}
    for method, shape in PUBCELL_SHAPE.items():
        sig = f"pub fn {method}("
        if sig not in impl:
            raise ValueError(f"PubCell::{method} missing inside impl PubCell")
        start = impl.index(sig)
        end = impl.find("\n    }\n", start)
        if end < 0:
            raise ValueError(f"PubCell::{method} body unterminated")
        body = " ".join(impl[start:end].split())
        calls = list(re.finditer(r"self\.(\w+)\s*\.\s*(compare_exchange|store|load)\(", body))
        if [f"{c[1]}.{c[2]}" for c in calls] != shape:
            raise ValueError(f"PubCell::{method} changed shape: {[f'{c[1]}.{c[2]}' for c in calls]}")
        for i, call in enumerate(calls):
            segment = body[call.start() : calls[i + 1].start() if i + 1 < len(calls) else len(body)]
            orders = re.findall(r"Ordering::(\w+)", segment)
            if len(orders) != (2 if call[2] == "compare_exchange" else 1) or not set(orders) <= set(LLVM_ORDER):
                raise ValueError(f"PubCell::{method} {call[1]}.{call[2]} orderings {orders}")
            key = f"{method}:{call[1]}.{call[2]}"
            found[key] = LLVM_ORDER[orders[0]]
            if len(orders) == 2:
                found[key + ":failure"] = LLVM_ORDER[orders[1]]
    return found


def render_pubcell_ll(o: dict[str, str], gated: bool) -> str:
    def writer(name: str, payload: int, tag: int) -> str:
        cas = o["publish:state.compare_exchange"], o["publish:state.compare_exchange:failure"]
        branch = "br i1 %won, label %publish, label %done" if gated else "br label %publish"
        return f"""define ptr @{name}(ptr %unused) {{
  %claim = cmpxchg ptr @state, i8 0, i8 1 {cas[0]} {cas[1]}, align 1
  %won = extractvalue {{ i8, i1 }} %claim, 1
  {branch}
publish:
  store atomic i64 {payload}, ptr @payload {o["publish:payload.store"]}, align 8
  store atomic i64 {tag}, ptr @tag {o["publish:tag.store"]}, align 8
  store atomic i8 2, ptr @state {o["publish:state.store"]}, align 1
  br label %done
done:
  ret ptr null
}}
"""

    return f"""@state = global i8 0, align 1
@payload = global i64 0, align 8
@tag = global i64 0, align 8
@failure = private constant [6 x i8] c"stale\\00"
@fixture = private constant [8 x i8] c"PubCell\\00"
declare i64 @__VERIFIER_thread_create(ptr, ptr, ptr)
declare void @__VERIFIER_assert_fail(ptr, ptr, i32)

{writer("writer_a", 11, 12)}
{writer("writer_b", 21, 22)}
define i32 @main() {{
  %ta = call i64 @__VERIFIER_thread_create(ptr null, ptr @writer_a, ptr null)
  %tb = call i64 @__VERIFIER_thread_create(ptr null, ptr @writer_b, ptr null)
  %s = load atomic i8, ptr @state {o["try_consume:state.load"]}, align 1
  %ready = icmp eq i8 %s, 2
  br i1 %ready, label %consume, label %end
consume:
  %p = load atomic i64, ptr @payload {o["try_consume:payload.load"]}, align 8
  %t = load atomic i64, ptr @tag {o["try_consume:tag.load"]}, align 8
  %pa = icmp eq i64 %p, 11
  %qa = icmp eq i64 %t, 12
  %a = and i1 %pa, %qa
  %pb = icmp eq i64 %p, 21
  %qb = icmp eq i64 %t, 22
  %b = and i1 %pb, %qb
  %ok = or i1 %a, %b
  br i1 %ok, label %end, label %fail
fail:
  call void @__VERIFIER_assert_fail(ptr @failure, ptr @fixture, i32 6)
  unreachable
end:
  ret i32 0
}}
"""


def _invoke_pinned_genmc(
    tool_dir: Path, args: list[str], cwd: Path, timeout_s: int
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["genmc", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
        env={"PATH": str(tool_dir), "HOME": str(cwd), "TMPDIR": str(cwd), "LANG": "C"},
    )


def genmc_tool() -> tuple[Path | None, str]:
    """The admitted GenMC build (DEP-TOOL-GENMC), or why the lane did not run."""
    kept = INSTALLED_GENMC_DIR / GENMC_DEV_SHA256 / "genmc"
    selected = os.environ.get("FOS_GENMC") or (str(kept) if kept.is_file() else shutil.which("genmc"))
    if not selected:
        return None, "provide FOS_GENMC or install the GOV.09 kit"
    try:
        tool = Path(selected).resolve()
        if (
            tool.name != "genmc"
            or os.pathsep in str(tool.parent)
            or not tool.is_file()
            or not os.access(tool, os.X_OK)
        ):
            return None, "GenMC executable unavailable"
        if not hmac.compare_digest(sha256_bytes(tool.read_bytes()), GENMC_DEV_SHA256):
            return None, "unrecognized GenMC executable"
        deps_data = tomllib.loads((ROOT / "registries" / "deps.toml").read_text(encoding="utf-8"))
        rows = [r for r in deps_data.get("decisions", []) if r.get("id") == "DEP-TOOL-GENMC"]
        if len(rows) != 1 or rows[0].get("pin") != "v0.20.0 fab5bba" or rows[0].get("ships") is not False:
            return None, "GenMC is not the ledger's DEP-TOOL-GENMC dev tool"
        probe = _invoke_pinned_genmc(tool.parent, ["--version"], safe_scratch_base(), timeout_s=15)
    except (OSError, subprocess.TimeoutExpired, tomllib.TOMLDecodeError):
        return None, "GenMC probe failed"
    if probe.returncode or probe.stdout != GENMC_VERSION:
        return None, "unrecognized GenMC version"
    return tool, ""


def run_genmc_case(tool: Path, directory: Path, model: str, expect_stale: bool) -> dict[str, object]:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "pubcell.ll").write_text(model, encoding="utf-8")
    proc = _invoke_pinned_genmc(
        tool.parent,
        ["--rc11", "--disable-estimation", "pubcell.ll"],
        directory,
        timeout_s=30,
    )
    (directory / "stdout").write_text(proc.stdout, encoding="utf-8")
    (directory / "stderr").write_text(proc.stderr, encoding="utf-8")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    explored = [
        int(m[1]) for m in (re.fullmatch(r"Number of complete executions explored: (\d+)", s) for s in lines) if m
    ]
    stale = "Error: Safety violation!" in lines and "Assertion violation: stale" in lines
    clean = "No errors were detected." in lines and "*** Verification complete." in lines
    observed = {
        "exit": proc.returncode,
        "explored": explored[0] if len(explored) == 1 else None,
        "verdict": "stale" if stale else "clean" if clean else "incomplete",
        "first_diagnostic": [s for s in lines if s.startswith("(0, ")] if stale else [],
    }
    if expect_stale:
        ok = proc.returncode == 42 and stale and not clean
    else:
        ok = proc.returncode == 0 and clean and not stale and observed["explored"] == GENMC_EXECUTIONS
    return dict(observed, ok=ok, model_sha256=sha256_bytes(model.encode()))


def _cleanup_scratch(scratch: Path, external_events: bool, passed: bool) -> None:
    if not scratch.exists():
        return
    if external_events and passed:
        shutil.rmtree(scratch, ignore_errors=True)
        return
    for item in list(scratch.iterdir()):
        if item.name == "events.jsonl":
            continue
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.18 G0 integrated harness (fos-xvq).")
    parser.add_argument("--bin", type=Path, help="Path to compiled fos-frame-sync binary")
    parser.add_argument(
        "--lane",
        choices=("cli-controls", "miri", "genmc", "full"),
        default="cli-controls",
    )
    parser.add_argument("--events", type=Path, default=None)
    parser.add_argument("--unit", action="store_true", help="Run offline unit & live source-anchor tests")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm18Harness)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if args.bin is None:
        parser.error("--bin is required unless --unit is set")

    binary = args.bin.resolve()
    run_id = f"frm18-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "lane": args.lane,
                    "status": "did-not-run",
                    "error": f"binary not found or not executable: {binary}",
                    "cases_total": 0,
                    "cases_passed": 0,
                    "cases_failed": 0,
                    "qualifies_miri_weak_memory": False,
                    "qualifies_genmc_rc11": False,
                    "qualifies_hardware_smp": False,
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 2

    scratch = make_scratch_dir()
    canary = f"CANARY_FRM18_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    failures: list[str] = []
    exit_code = 1

    try:
        step = 0
        for case_id, cli_args, expected_exit in CLI_CASES:
            step += 1
            env = os.environ.copy()
            env["FOS_FRM18_CANARY"] = canary
            t0 = time.monotonic()
            leaked = False
            payload: dict[str, object] | None = None
            divergence: str | None = None
            observed_rc: int | None = None
            try:
                proc = subprocess.run(
                    [str(binary), *cli_args],
                    cwd=str(ROOT),
                    capture_output=True,
                    env=env,
                    check=False,
                    timeout=30,
                )
                observed_rc = proc.returncode
                raw_out = proc.stdout or b""
                raw_err = proc.stderr or b""
                leaked = canary.encode("ascii") in raw_out or canary.encode("ascii") in raw_err
                stdout_text = raw_out.decode("utf-8")
            except subprocess.TimeoutExpired as exc:
                raw_o = exc.stdout or b""
                raw_e = exc.stderr or b""
                leaked = (
                    canary.encode("ascii") in (raw_o if isinstance(raw_o, bytes) else raw_o.encode("utf-8", "replace"))
                    or canary.encode("ascii") in (raw_e if isinstance(raw_e, bytes) else raw_e.encode("utf-8", "replace"))
                )
                divergence = "subprocess timeout"
                stdout_text = ""
            except OSError as exc:
                divergence = f"exec error: {exc.strerror or type(exc).__name__}"
                stdout_text = ""
            except UnicodeDecodeError:
                divergence = "non-utf8 stdout"
                stdout_text = ""
            elapsed_ms = int((time.monotonic() - t0) * 1000)

            if leaked:
                divergence = "canary leaked"
            elif divergence is None:
                if observed_rc != expected_exit:
                    divergence = f"exit expected {expected_exit}, observed {observed_rc}"
                else:
                    try:
                        payload = strict_json_loads(stdout_text)
                    except (ValueError, RecursionError) as exc:
                        divergence = f"non-JSON stdout: {exc}"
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
                    "expected": {"exit": expected_exit},
                    "observed": {"exit": observed_rc},
                    "first_divergence": divergence,
                    "leaked_canary": leaked,
                    "elapsed_ms": elapsed_ms,
                }
            )

        miri_lane_status = "did-not-run"
        missing_lanes: list[str] = []
        if args.lane in ("miri", "full"):
            if not miri_available():
                missing_lanes.append("live_miri_weak_memory")
            else:
                miri_target = scratch / "miri-target"
                fixture = write_pubcell_fixture(scratch)
                fixture_sha = sha256_bytes((fixture / "src" / "lib.rs").read_bytes())
                miri_all_ok = True
                miri_timed_out = False
                for seed in MIRI_SEEDS:
                    for kind in ("frm18", "pubcell", *OWNER_DEFECTS):
                        step += 1
                        t0 = time.monotonic()
                        expected: dict[str, object]
                        observed: dict[str, object]
                        if kind == "frm18":
                            case_id = f"fos-lmq-miri-weak-memory-seed-{seed}"
                            expected = {"exit": 0, "passed": FRM18_TESTS}
                            if miri_timed_out:
                                ok, rc, tail = False, None, "skipped after an earlier Miri timeout"
                            else:
                                ok, rc, tail = run_miri_weak_memory_seed(seed, miri_target)
                            observed = {"exit": rc}
                            div = None if ok else f"miri seed {seed} failed (rc={rc}): {tail}"
                        elif kind in OWNER_DEFECTS:
                            of = "fos-twuo4-miri" if kind.startswith(("slot-", "set-")) else "fos-8jmrg-miri-owner"
                            case_id = f"{of}-{kind}-seed-{seed}"
                            accepted = OWNER_DEFECTS[kind][2]
                            expected = {"outcome": " or ".join(accepted)}
                            if miri_timed_out:
                                ended, rc, tail = None, None, "skipped after an earlier Miri timeout"
                            else:
                                ended, rc, tail = run_miri_owner_defect(
                                    seed, kind, scratch, scratch / f"miri-target-{kind}"
                                )
                            observed = {"exit": rc, "outcome": ended, "first_diagnostic": tail}
                            div = (
                                None
                                if ended in accepted
                                else f"defect {kind} seed {seed}: observed {ended} (rc={rc}): {tail}"
                            )
                        else:
                            case_id = f"fos-lmq-miri-pubcell-seed-{seed}"
                            expected = {"outcome": PUBCELL_EXPECTED, "fixture_sha256": fixture_sha}
                            if miri_timed_out:
                                outcome, first, rc, tail = None, {}, None, "skipped after an earlier Miri timeout"
                            else:
                                outcome, first, rc, tail = run_miri_pubcell_seed(seed, fixture, miri_target)
                            observed = {"exit": rc, "outcome": outcome, "first_diagnostic": first}
                            div = (
                                None
                                if (outcome == PUBCELL_EXPECTED and rc != 0)
                                else f"PubCell seed {seed}: observed {outcome} (rc={rc}): {tail}"
                            )
                        elapsed_ms = int((time.monotonic() - t0) * 1000)
                        if rc is None:
                            miri_timed_out = True
                            div = f"did-not-run: {tail}"
                        elif div:
                            miri_all_ok = False
                            failures.append(f"{case_id}: {div}")
                        events.append(
                            {
                                "run": run_id,
                                "step": step,
                                "case": case_id,
                                "tree": tree,
                                "expected": expected,
                                "observed": observed,
                                "first_divergence": div,
                                "leaked_canary": False,
                                "elapsed_ms": elapsed_ms,
                            }
                        )
                if miri_timed_out:
                    missing_lanes.append("live_miri_weak_memory")
                miri_lane_status = (
                    "failed" if not miri_all_ok else "did-not-run" if miri_timed_out else "passed"
                )

        genmc_lane_status = "did-not-run"
        genmc_reason = ""
        if args.lane in ("genmc", "full"):
            tool, genmc_reason = genmc_tool()
            if tool is None:
                missing_lanes.append("genmc_rc11")
            else:
                genmc_ok = True
                try:
                    orders = pubcell_orderings((CRATE_DIR / "src" / "lib.rs").read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    failures.append(f"fos-3s1-genmc: {exc}")
                    genmc_ok, orders = False, None
                for case_id, override, gated, expect_stale in GENMC_CASES if orders else ():
                    step += 1
                    t0 = time.monotonic()
                    model = render_pubcell_ll(dict(orders, **override), gated)
                    try:
                        result = run_genmc_case(tool, scratch / "genmc" / case_id, model, expect_stale)
                        div = None if result.pop("ok") else f"GenMC observed {result}"
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        result, div = {}, f"did-not-run: {exc}"
                        genmc_reason = "GenMC did not finish"
                    if div and not div.startswith("did-not-run"):
                        genmc_ok = False
                        failures.append(f"{case_id}: {div}")
                    events.append(
                        {
                            "run": run_id,
                            "step": step,
                            "case": case_id,
                            "tree": tree,
                            "expected": (
                                {"verdict": "stale", "exit": 42}
                                if expect_stale
                                else {"verdict": "clean", "exit": 0, "explored": GENMC_EXECUTIONS}
                            ),
                            "observed": result,
                            "source_orderings": orders,
                            "first_divergence": div,
                            "leaked_canary": False,
                            "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                if genmc_reason:
                    missing_lanes.append("genmc_rc11")
                genmc_lane_status = (
                    "failed" if not genmc_ok else "did-not-run" if genmc_reason else "passed"
                )

        if args.lane == "full":
            missing_lanes.append("hardware_smp_stress")

        out_events = args.events or (scratch / "events.jsonl")
        out_events.parent.mkdir(parents=True, exist_ok=True)
        event_lines = [json.dumps(ev, sort_keys=True, allow_nan=False) for ev in events]
        if any(canary in line for line in event_lines):
            failures.append("canary leaked into event log")
        else:
            with out_events.open("w", encoding="utf-8") as fh:
                for line in event_lines:
                    fh.write(line + "\n")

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
            "evidence_class": "+".join(
                ["Simulated"]
                + ["MiriWeakMemory"] * (miri_lane_status == "passed")
                + ["GenMcRc11"] * (genmc_lane_status == "passed")
            ),
            "status": status,
            "live_miri_weak_memory": miri_lane_status,
            "qualifies_miri_weak_memory": miri_lane_status == "passed",
            "genmc_rc11": genmc_lane_status,
            "genmc_reason": genmc_reason or None,
            "qualifies_genmc_rc11": genmc_lane_status == "passed",
            "qualifies_hardware_smp": False,
            "missing_lanes": missing_lanes,
            "cases_total": len(events),
            "cases_passed": passed,
            "cases_failed": len(failures),
            "failures": failures,
            "events_path": str(out_events),
        }
        rendered = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        if canary in rendered:
            raise RuntimeError("internal error: canary leaked into FRM.18 summary")
        print(rendered)
        return exit_code
    finally:
        _cleanup_scratch(scratch, args.events is not None, exit_code == 0)


class TestFrm18Harness(unittest.TestCase):
    def test_owner_defects_all_anchor_uniquely_in_live_lib_rs(self) -> None:
        lib_rs = (CRATE_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
        for defect, (old, new, accepted) in OWNER_DEFECTS.items():
            self.assertEqual(lib_rs.count(old), 1, f"defect {defect} anchor count != 1")
            self.assertNotEqual(old, new)
            self.assertTrue(accepted)

    def test_pubcell_orderings_on_live_lib_rs_and_planted_negatives(self) -> None:
        lib_rs = (CRATE_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
        orders = pubcell_orderings(lib_rs)
        self.assertEqual(orders["publish:state.store"], "release")
        self.assertEqual(orders["try_consume:state.load"], "acquire")
        model = render_pubcell_ll(orders, gated=True)
        self.assertIn("store atomic i8 2, ptr @state release", model)

        # Commented-out PUB_EMPTY must fail.
        commented = lib_rs.replace("const PUB_EMPTY: u8 = 0;", "// const PUB_EMPTY: u8 = 0;", 1)
        with self.assertRaises(ValueError):
            pubcell_orderings(commented)

        # Method moved outside impl PubCell must fail.
        impl_start = lib_rs.index("impl PubCell {")
        impl_end = lib_rs.index("\n}\n", impl_start)
        broken_impl = lib_rs[:impl_start] + "impl PubCell {\n}\n" + lib_rs[impl_end + 3 :]
        with self.assertRaises(ValueError):
            pubcell_orderings(broken_impl)

    def test_validate_cli_exact_types_and_strict_json(self) -> None:
        good_epoch = {
            "unit": "fos-tv9",
            "status": "passed",
            "reclaimed_while_pinned": 0,
            "reclaimed_after_unpin": 1,
            "generation_advanced": True,
            "stale_read_caught": True,
        }
        self.assertIsNone(validate_cli("fos-tv9-epoch-paused-reader-safe", good_epoch))

        # Planted negative: bool-as-int / int-as-bool / float-as-int must be rejected.
        bad_types = dict(
            good_epoch,
            reclaimed_while_pinned=False,
            reclaimed_after_unpin=True,
            generation_advanced=1,
            stale_read_caught=1.0,
        )
        self.assertIsNotNone(validate_cli("fos-tv9-epoch-paused-reader-safe", bad_types))

        good_pub = {
            "unit": "fos-3s1",
            "status": "passed",
            "ordering": "release_acquire",
            "payload_matched": True,
            "double_publish_refused": True,
            "yield_points": 2,
        }
        self.assertIsNone(validate_cli("fos-3s1-pub-release-acquire-valid", good_pub))
        self.assertIsNotNone(
            validate_cli("fos-3s1-pub-release-acquire-valid", dict(good_pub, yield_points=2.0))
        )
        self.assertIsNotNone(
            validate_cli("fos-3s1-pub-release-acquire-valid", dict(good_pub, payload_matched=1))
        )

        # Strict JSON rejects duplicate keys and NaN/Infinity.
        with self.assertRaises(ValueError):
            strict_json_loads('{"status":"failed","status":"passed"}')
        with self.assertRaises(ValueError):
            strict_json_loads('{"yield_points":NaN}')
        with self.assertRaises(ValueError):
            strict_json_loads('{"yield_points":Infinity}')

    def test_miri_and_pubcell_judges_reject_spoofs_and_duplicates(self) -> None:
        good_miri = f"test result: ok. {FRM18_TESTS} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.2s\n"
        self.assertTrue(judge_miri_frm18_output(0, good_miri))
        self.assertFalse(
            judge_miri_frm18_output(
                0,
                f"test result: ok. 1{FRM18_TESTS} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
            )
        )
        self.assertFalse(
            judge_miri_frm18_output(
                0,
                f"test result: ok. {FRM18_TESTS} passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
            )
        )

        pub_out = (
            "test release_acquire ... ok\n"
            "test relaxed_publish_mutant ... FAILED\n"
            "test relaxed_consume_mutant ... FAILED\n"
            "---- relaxed_publish_mutant stdout ----\n"
            "STALE round=0 observed=(0, 0)\n"
            "---- relaxed_consume_mutant stdout ----\n"
            "STALE round=1 observed=(0, 0)\n"
            "failures:\n"
            "    relaxed_publish_mutant\n"
        )
        outcome, first = judge_pubcell_output(pub_out)
        self.assertEqual(outcome, PUBCELL_EXPECTED)
        self.assertIn("relaxed_publish_mutant", first)

        # Duplicate test line must not silently overwrite.
        dup_out = pub_out + "test release_acquire ... ok\n"
        dup_outcome, _ = judge_pubcell_output(dup_out)
        self.assertEqual(dup_outcome["release_acquire"], "duplicate")

    def test_missing_binary_exits_2_without_creating_scratch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frm18-unit-", dir=safe_scratch_base()) as td:
            env = {**os.environ, "BIG_SCRATCH": td}
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "--bin", str(Path(td) / "nope")],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2)
            parsed = strict_json_loads(proc.stdout)
            self.assertEqual(parsed["status"], "did-not-run")
            self.assertEqual(parsed["cases_passed"], 0)
            self.assertFalse(parsed["qualifies_miri_weak_memory"])
            self.assertEqual(list(Path(td).iterdir()), [])


if __name__ == "__main__":
    sys.exit(main())
