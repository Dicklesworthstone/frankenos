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
import uuid
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "frame" / "fos-frame-sync"
TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"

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
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def make_scratch_dir() -> Path:
    base = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    path = Path(base) / f"frm18-e2e-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def validate_cli(case_id: str, payload: dict[str, object]) -> str | None:
    def e4g(case: str, error: str) -> Callable[[dict[str, object]], bool]:
        return lambda p: p == {"unit": "fos-e4g", "status": "failed", "case": case, "error": error}

    def pkf(case: str, error: str) -> Callable[[dict[str, object]], bool]:
        return lambda p: p == {"unit": "fos-pkf", "status": "failed", "case": case, "error": error}

    # Every row is judged exactly. The refused edge, frame, guard or waiter
    # follows from the case setup and docs/spec/locking.md, not from the binary.
    checks: dict[str, Callable[[dict[str, object]], bool]] = {
        # One yield point before the Release store, one after the Acquire load.
        "fos-3s1-pub-release-acquire-valid": lambda p: p == {
            "unit": "fos-3s1", "status": "passed", "ordering": "release_acquire",
            "payload_matched": True, "double_publish_refused": True, "yield_points": 2},
        # Each of the 256 items yields once per push attempt (at least one) and once
        # at its pop commit; only contention retries vary the total above 512.
        "fos-3s1-mpsc-inbox-conservation": lambda p: type(p.get("yield_points")) is int
            and p["yield_points"] >= 512 and {k: v for k, v in p.items() if k != "yield_points"} == {
                "unit": "fos-3s1", "status": "passed", "producers": 4, "items_total": 256,
                "conservation_exact": True},
        "fos-tv9-epoch-paused-reader-safe": lambda p: p == {
            "unit": "fos-tv9", "status": "passed", "reclaimed_while_pinned": 0,
            "reclaimed_after_unpin": 1, "generation_advanced": True, "stale_read_caught": True},
        "fos-tv9-epoch-use-after-reclaim-caught": lambda p: p == {
            "unit": "fos-tv9", "status": "failed", "error_code": "UseAfterReclaim", "oracle_caught": True},
        "fos-e4g-lock-hierarchy-valid": lambda p: p == {
            "unit": "fos-e4g", "status": "passed", "case": "valid", "detail": "valid_hierarchy_complete"},
        "fos-tv9-lock-inversion-refused": e4g(
            "inversion", "LockOrderViolation { held: PageTable(5), requested: PageTable(2) }"),
        # Refused at the leaf the first reverse try left, not at the list lock.
        "fos-tv9-reclaim-leaf-refused": e4g(
            "reclaim-leaf", "LockOrderViolation { held: PageTable(2), requested: PageTable(5) }"),
        "fos-e4g-irq-nested-release-refused": e4g(
            "irq-nested", "ReleaseWrongFrame { guard_frame: 0, current_frame: 1 }"),
        "fos-e4g-nmi-lock-refused": e4g("nmi-refused", "LockContextRefused(IrqShared(1))"),
        "fos-e4g-leaked-guard-caught": e4g("leaked-guard", "LeakedGuard(MaskIrq)"),
        "fos-e4g-wait-while-pinned-refused": e4g(
            "wait-pinned", "WouldBlock { wait: Ipi, blocker: Some(PageTable(2)) }"),
        # Edges and depths fixed by docs/spec/locking.md (keys 2 and 5, list 7), not by the binary.
        "fos-d00-lock-graph-legal-nested": lambda p: p == {
            "unit": "fos-d00", "case": "legal-nested", "status": "passed",
            "holds_before": 3, "holds_after": 0, "preempt_before": 3, "preempt_after": 0},
        "fos-d00-lock-graph-reversed-pair-refused": lambda p: p == {
            "unit": "fos-d00", "case": "reversed-pair", "status": "failed", "state_unchanged": True,
            "error": "LockOrderViolation { held: PageTable(5), requested: PageTable(2) }",
            "holds_before": 1, "holds_after": 1, "preempt_before": 1, "preempt_after": 1},
        "fos-d00-lock-graph-ipi-under-spin-refused": lambda p: p == {
            "unit": "fos-d00", "case": "ipi-under-spin", "status": "failed", "state_unchanged": True,
            "error": "WouldBlock { wait: Ipi, blocker: Some(IrqShared(9)) }",
            "holds_before": 2, "holds_after": 2, "preempt_before": 1, "preempt_after": 1},
        "fos-pkf-pi-donate-and-grant": lambda p: p == {
            "unit": "fos-pkf", "status": "passed", "case": "donate-and-grant", "detail": "pi_donated_and_granted"},
        # The second cancel of waiter 2 finds it already removed.
        "fos-pkf-pi-cancel-exact-once": pkf("cancel-once", "NotWaiting(2)"),
        "fos-pkf-pi-alloc-fail-rollback": pkf("alloc-fail", "AllocFailed"),
    }
    fn = checks.get(case_id)
    if fn is None:
        return f"missing validator for {case_id}"
    return None if fn(payload) else f"payload mismatch for {case_id}: {payload}"


def miri_available() -> bool:
    proc = subprocess.run(
        ["cargo", "miri", "--version"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.returncode == 0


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


# A cold Miri sysroot build can outlast this budget. A case that does not
# finish did not run: it is never counted as passed or as a subject failure.
MIRI_TIMEOUT_S = 180
MIRI_SEEDS = (42, 1337)
# The frozen `tests/frm18.rs` inventory (`CASES["frm18"]` in scripts/landing_gate.py).
FRM18_TESTS = 13

# fos-8jmrg: one defect each in a copy of the crate, and how Miri must end the
# test in it. Two inside at once are a race, or a borrow of what the other one
# has borrowed exclusively, whichever comes first.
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
    # fos-twuo4: the cell that is filled once, without one half of its order.
    "slot-filled-relaxed": (
        "unsafe { *self.value.get() = Some(value) };\n        self.state.store(PUB_READY, Ordering::Release);",
        "unsafe { *self.value.get() = Some(value) };\n        self.state.store(PUB_READY, Ordering::Relaxed);",
        ("data-race",),
    ),
    "slot-read-relaxed": (
        "if self.state.load(Ordering::Acquire) != PUB_READY {\n            return None;\n        }\n        // SAFETY: the cell is ready",
        "if self.state.load(Ordering::Relaxed) != PUB_READY {\n            return None;\n        }\n        // SAFETY: the cell is ready",
        ("data-race",),
    ),
    # fos-twuo4: the set of locks whose guard frees each one at once.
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

# fos-lmq: the real `PubCell`, not a stand-in. Each pinned seed must judge it
# exactly so: the Release/Acquire pair passes, and each seeded Relaxed half
# fails with a stale payload as its first diagnostic. A missed mutant, a
# different failure, an unsupported operation or an empty run is a divergence.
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
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    combined = proc.stdout + "\n" + proc.stderr
    ok = proc.returncode == 0 and f"{FRM18_TESTS} passed; 0 failed" in combined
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
    """Each fixture test's outcome (ok, stale, failed or missing) and its first STALE line."""
    lines = text.splitlines()
    outcome: dict[str, str] = {}
    for line in lines:
        parts = line.split()
        if len(parts) == 4 and parts[0] == "test" and parts[2] == "..." and parts[1] in PUBCELL_EXPECTED:
            outcome[parts[1]] = "ok" if parts[3] == "ok" else "failed"
    first: dict[str, str] = {}
    section = ""
    for line in lines:
        if line.startswith("---- ") and line.endswith(" stdout ----"):
            section = line[len("---- "):-len(" stdout ----")]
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
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return None, {}, None, f"did not finish within {MIRI_TIMEOUT_S}s"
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
        shutil.copy2(TOOLCHAIN_FILE, crate_dir / "rust-toolchain.toml")
        (crate_dir / "src" / "lib.rs").write_text(text.replace(old, new), encoding="utf-8")
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["MIRIFLAGS"] = f"-Zmiri-preemption-rate=0.2 -Zmiri-seed={seed}"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--manifest-path", "Cargo.toml", "--test", "frm18",
             "--offline", "-j", "1", "--", "--exact",
             test],
            cwd=str(crate_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return None, None, f"did not finish within {MIRI_TIMEOUT_S}s"
    combined = proc.stdout + "\n" + proc.stderr
    first = next((line for line in combined.splitlines()
                  if line.startswith("error: Undefined Behavior: ")), "")
    if proc.returncode == 0 and "1 passed; 0 failed" in combined:
        outcome = "passed"
    else:
        outcome = next((name for start, name in OWNER_DIAGNOSES.items()
                        if first.startswith(start)), "other")
    return outcome, proc.returncode, first or combined[-400:]


# fos-3s1: an RC11 model of PubCell, bounded to two publishers and one reader,
# one attempt each. Its atomic orderings are read from PubCell's source, so a
# weaker ordering in the Rust code is a weaker checked model. GenMC explores the
# bound exhaustively: 2 winners x 2 values the loser's claim reads x 3 values the
# reader's state load reads = 12 complete executions, none stale or torn.
GENMC_DEV_SHA256 = "f89035bd12d600e7b6e108bd00c320d36a9fb57dfc321d811ad083f2c5061cc0"
GENMC_VERSION = (
    "GenMC (https://plv.mpi-sws.org/genmc):\n"
    "  GenMC v0.20.0 (commit #fab5bba)\n"
    "  Built with LLVM 21.1.8 (Release)\n"
)
GENMC_EXECUTIONS = 12
LLVM_ORDER = {"Relaxed": "monotonic", "Acquire": "acquire", "Release": "release",
              "AcqRel": "acq_rel", "SeqCst": "seq_cst"}
PUBCELL_SHAPE = {
    "publish": ["state.compare_exchange", "payload.store", "tag.store", "state.store"],
    "try_consume": ["state.load", "payload.load", "tag.load"],
}
PUBCELL_STATES = ("const PUB_EMPTY: u8 = 0;", "const PUB_CLAIMING: u8 = 1;", "const PUB_READY: u8 = 2;")
# Each weakening must admit a counterexample; the source rendering must admit none.
GENMC_CASES: tuple[tuple[str, dict[str, str], bool, bool], ...] = (
    ("fos-3s1-genmc-pubcell-source", {}, True, False),
    ("fos-3s1-genmc-publish-release-weakened", {"publish:state.store": "monotonic"}, True, True),
    ("fos-3s1-genmc-consume-acquire-weakened", {"try_consume:state.load": "monotonic"}, True, True),
    ("fos-3s1-genmc-ungated-publishers-tear", {}, False, True),
)


def pubcell_orderings(source: str) -> dict[str, str]:
    """PubCell::publish and ::try_consume orderings, refusing any change of shape."""
    if not all(line in source for line in PUBCELL_STATES):
        raise ValueError("PubCell state constants changed")
    impl = source[source.index("impl PubCell {"):]
    found: dict[str, str] = {}
    for method, shape in PUBCELL_SHAPE.items():
        start = impl.index(f"pub fn {method}(")
        body = " ".join(impl[start:impl.index("\n    }\n", start)].split())
        calls = list(re.finditer(r"self\.(\w+)\s*\.\s*(compare_exchange|store|load)\(", body))
        if [f"{c[1]}.{c[2]}" for c in calls] != shape:
            raise ValueError(f"PubCell::{method} changed shape: {[f'{c[1]}.{c[2]}' for c in calls]}")
        for i, call in enumerate(calls):
            segment = body[call.start():calls[i + 1].start() if i + 1 < len(calls) else len(body)]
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


def genmc_tool() -> tuple[Path | None, str]:
    """The admitted GenMC build (DEP-TOOL-GENMC), or why the lane did not run."""
    selected = os.environ.get("FOS_GENMC") or shutil.which("genmc")
    if not selected:
        return None, "provide FOS_GENMC"
    tool = Path(selected).resolve()
    if tool.name != "genmc" or not tool.is_file() or not os.access(tool, os.X_OK):
        return None, "GenMC executable unavailable"
    if sha256_bytes(tool.read_bytes()) != os.environ.get("FOS_GENMC_SHA256", GENMC_DEV_SHA256):
        return None, "unrecognized GenMC executable"
    probe = subprocess.run([str(tool), "--version"], capture_output=True, text=True, timeout=15,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C"}, check=False)
    if probe.returncode or probe.stdout != GENMC_VERSION:
        return None, "unrecognized GenMC version"
    rows = [r for r in tomllib.loads((ROOT / "registries" / "deps.toml").read_text(encoding="utf-8"))["decisions"]
            if r.get("id") == "DEP-TOOL-GENMC"]
    if len(rows) != 1 or rows[0].get("pin") != "v0.20.0 fab5bba" or rows[0].get("ships") is not False:
        return None, "GenMC is not the ledger's DEP-TOOL-GENMC dev tool"
    return tool, ""


def run_genmc_case(tool: Path, directory: Path, model: str, expect_stale: bool) -> dict[str, object]:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "pubcell.ll").write_text(model, encoding="utf-8")
    proc = subprocess.run([str(tool), "--rc11", "--disable-estimation", "pubcell.ll"], cwd=str(directory),
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(directory), "TMPDIR": str(directory), "LANG": "C"})
    (directory / "stdout").write_text(proc.stdout, encoding="utf-8")
    (directory / "stderr").write_text(proc.stderr, encoding="utf-8")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    explored = [int(m[1]) for m in (re.fullmatch(r"Number of complete executions explored: (\d+)", s) for s in lines) if m]
    stale = "Error: Safety violation!" in lines and "Assertion violation: stale" in lines
    clean = "No errors were detected." in lines and "*** Verification complete." in lines
    observed = {"exit": proc.returncode, "explored": explored[0] if len(explored) == 1 else None,
                "verdict": "stale" if stale else "clean" if clean else "incomplete",
                # The reader is thread 0: its events name the first stale observation.
                "first_diagnostic": [s for s in lines if s.startswith("(0, ")] if stale else []}
    if expect_stale:
        ok = proc.returncode == 42 and stale and not clean
    else:
        ok = proc.returncode == 0 and clean and not stale and observed["explored"] == GENMC_EXECUTIONS
    return dict(observed, ok=ok, model_sha256=sha256_bytes(model.encode()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.18 G0 integrated harness (fos-xvq).")
    parser.add_argument("--bin", type=Path, required=True, help="Path to compiled fos-frame-sync binary")
    parser.add_argument(
        "--lane",
        choices=("cli-controls", "miri", "genmc", "full"),
        default="cli-controls",
    )
    parser.add_argument("--events", type=Path, default=None)
    args = parser.parse_args(argv)

    binary = args.bin.resolve()
    if not binary.is_file():
        print(json.dumps({"status": "did-not-run", "error": f"binary not found: {binary}"}))
        return 2

    run_id = f"frm18-{uuid.uuid4().hex[:8]}"
    tree = current_git_head()
    scratch = make_scratch_dir()
    canary = f"CANARY_FRM18_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, object]] = []
    failures: list[str] = []

    step = 0
    for case_id, cli_args, expected_exit in CLI_CASES:
        step += 1
        env = os.environ.copy()
        env["FOS_FRM18_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(binary), *cli_args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        leaked = (canary in proc.stdout) or (canary in proc.stderr)
        payload: dict[str, object] | None = None
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

        divergence: str | None = None
        if proc.returncode != expected_exit:
            divergence = f"exit expected {expected_exit}, observed {proc.returncode}"
        elif payload is None:
            divergence = f"non-JSON stdout: {proc.stdout[:200]!r}"
        else:
            divergence = validate_cli(case_id, payload)
        if leaked:
            divergence = "canary leaked"
        if divergence is not None:
            failures.append(f"{case_id}: {divergence}")

        events.append(
            {
                "run": run_id,
                "step": step,
                "case": case_id,
                "tree": tree,
                "expected": {"exit": expected_exit},
                "observed": {"exit": proc.returncode},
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
            miri_timed_out = False  # once Miri cannot finish, the rest of the lane did not run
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
                                seed, kind, scratch, scratch / f"miri-target-{kind}")
                        observed = {"exit": rc, "outcome": ended, "first_diagnostic": tail}
                        div = (None if ended in accepted
                               else f"defect {kind} seed {seed}: observed {ended} (rc={rc}): {tail}")
                    else:
                        case_id = f"fos-lmq-miri-pubcell-seed-{seed}"
                        expected = {"outcome": PUBCELL_EXPECTED, "fixture_sha256": fixture_sha}
                        if miri_timed_out:
                            outcome, first, rc, tail = None, {}, None, "skipped after an earlier Miri timeout"
                        else:
                            outcome, first, rc, tail = run_miri_pubcell_seed(seed, fixture, miri_target)
                        observed = {"exit": rc, "outcome": outcome, "first_diagnostic": first}
                        div = (None if outcome == PUBCELL_EXPECTED
                               else f"PubCell seed {seed}: observed {outcome} (rc={rc}): {tail}")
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
            miri_lane_status = ("failed" if not miri_all_ok
                                else "did-not-run" if miri_timed_out else "passed")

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
            except ValueError as exc:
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
                        "expected": ({"verdict": "stale", "exit": 42} if expect_stale
                                     else {"verdict": "clean", "exit": 0, "explored": GENMC_EXECUTIONS}),
                        "observed": result,
                        "source_orderings": orders,
                        "first_divergence": div,
                        "leaked_canary": False,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            if genmc_reason:
                missing_lanes.append("genmc_rc11")
            genmc_lane_status = ("failed" if not genmc_ok
                                 else "did-not-run" if genmc_reason else "passed")

    if args.lane == "full":
        missing_lanes.append("hardware_smp_stress")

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
        "evidence_class": "+".join(["Simulated"]
                                   + ["MiriWeakMemory"] * (miri_lane_status == "passed")
                                   + ["GenMcRc11"] * (genmc_lane_status == "passed")),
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
    print(json.dumps(summary, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
