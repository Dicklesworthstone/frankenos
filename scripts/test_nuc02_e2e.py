#!/usr/bin/env python3
"""E2E, static hygiene, live Miri and differential runner for NUC.02 + fos-refine (fos-wcev).

Prerequisites: the `fos-nucleus-region` CLI and, for `--scope all`, the `fos-refine` CLI,
built by `cargo build --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml` and
`cargo build --manifest-path crates/lab/fos-refine/Cargo.toml` (or pass `--region-bin` and
`--refine-bin`); the miri lane also needs the pinned nightly with Miri. Invocation:
`python3 scripts/test_nuc02_e2e.py --lane simulated|miri|full [--scope all|region]`.
`--scope region` runs only the rows driven by the region CLI, so the region crate's own test
can run it without the fos-refine binary; the refine rows are then not part of the frozen
list. Each run writes `events.jsonl` to a fresh directory under BIG_SCRATCH (never the
checkout) and keeps it for replay; there is nothing else to tear down.

Every CLI case carries its replay command. Step rows are compared step by step with tables
written here from the funding rules; every expected `Err(...)` step is a negative control,
and an unexpected success fails the run. Other rows are judged field by field. The frozen
case list is reconciled with the terminal events: a missing, duplicate or foreign result
never passes, and a run with no negative controls fails.

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every required case in the requested lane passed)
  1 = failed (at least one case failed)
  2 = did-not-run (missing binary, toolchain, or unrun G1 NUC.20 forced-finalization/scheduler lane)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
REGION_CRATE = ROOT / "crates" / "nucleus" / "fos-nucleus-region"
REFINE_CRATE = ROOT / "crates" / "lab" / "fos-refine"
DEFAULT_REGION_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-nucleus-region"
DEFAULT_REFINE_BIN = ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-refine"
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


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(os.environ["BIG_SCRATCH"]))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(miri_tmpdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")

FORBIDDEN_ALLOC_PATTERNS = (
    (re.compile(r"\bvec!\s*[\[\(\{]"), "vec! macro"),
    (re.compile(r"\bBox::new\s*\("), "Box::new"),
    (re.compile(r"\bVec::with_capacity\s*\("), "Vec::with_capacity"),
    (re.compile(r"\.push\s*\("), "infallible .push("),
    (re.compile(r"\.reserve\s*\("), "infallible .reserve("),
    (re.compile(r"\.reserve_exact\s*\("), "infallible .reserve_exact("),
)


def strip_rust_comments_and_literals(source: str) -> str:
    """Strip // comments, nested /* */ comments, string literals, and char literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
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
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch in ("r", "b") and (
            (ch == "r" and (nxt == '"' or nxt == "#"))
            or (ch == "b" and nxt == "r" and i + 2 < n and source[i + 2] in ('"', "#"))
        ):
            start = i + (2 if ch == "b" else 1)
            hashes = 0
            while start + hashes < n and source[start + hashes] == "#":
                hashes += 1
            if start + hashes < n and source[start + hashes] == '"':
                out.append('""')
                i = start + hashes + 1
                closing = '"' + "#" * hashes
                end = source.find(closing, i)
                if end == -1:
                    out.extend("\n" for c in source[i:] if c == "\n")
                    break
                out.extend("\n" for c in source[i:end] if c == "\n")
                i = end + len(closing)
                continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and source[i + 1] == "\\":
                end = source.find("'", i + 2)
                if end != -1 and end - i <= 8:
                    out.append("' '")
                    i = end + 1
                    continue
            elif i + 2 < n and source[i + 2] == "'":
                out.append("' '")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


# Check Cargo's dependency kinds and source paths, independent of whether
# they are written as inline tables, dotted keys or separate TOML tables.
# Only fos-refine's FRM.16 tests use the facade and the separate user walker.
LOCAL_EDGES = {
    "fos-nucleus-region": {
        "dependencies": {
            "fos-frame-sync": "../../frame/fos-frame-sync",
            "fos-nucleus-collections": "../fos-nucleus-collections",
            "fos-nucleus-object": "../fos-nucleus-object",
        },
    },
    "fos-refine": {
        "dependencies": {
            "fos-frame-sync": "../../frame/fos-frame-sync",
            "fos-nucleus-object": "../../nucleus/fos-nucleus-object",
            "fos-nucleus-region": "../../nucleus/fos-nucleus-region",
            "fos-reference": "../fos-reference",
            "fos-lab": "../fos-lab",
        },
        "dev-dependencies": {
            "fos-frame-api": "../../frame/fos-frame-api",
            "fos-frame-unwind": "../../sys/fos-frame-unwind",
        },
    },
}


def dependency_errors(crate: str, source: str) -> list[str]:
    label = f"{crate}/Cargo.toml"
    try:
        manifest = tomllib.loads(source)
    except tomllib.TOMLDecodeError as exc:
        return [f"{label}: invalid TOML ({exc})"]
    errors = []
    for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
        paths = LOCAL_EDGES[crate].get(kind, {})
        actual = manifest.get(kind, {})
        if not isinstance(actual, dict):
            errors.append(f"{label}: invalid {kind} (§32.1)")
            continue
        for name in sorted(actual.keys() | paths.keys()):
            if name not in paths or actual.get(name) != {"path": paths[name]}:
                errors.append(f"{label}: missing or unexpected {kind}.{name} or source (§32.1)")
    for key in ("target", "patch", "replace", "dev_dependencies", "build_dependencies"):
        if manifest.get(key):
            errors.append(f"{label}: unexpected [{key}] outside the local dependency graph (§32.1)")
    return errors


def check_static_hygiene(region_crate: Path = REGION_CRATE, refine_crate: Path = REFINE_CRATE) -> list[str]:
    errors: list[str] = []
    reg_lib = (region_crate / "src" / "lib.rs").read_text(encoding="utf-8")
    cleaned = strip_rust_comments_and_literals(reg_lib)
    if "#![no_std]" not in cleaned:
        errors.append("fos-nucleus-region/src/lib.rs missing #![no_std]")
    if "#![forbid(unsafe_code)]" not in cleaned:
        errors.append("fos-nucleus-region/src/lib.rs missing #![forbid(unsafe_code)]")
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for pat, label in FORBIDDEN_ALLOC_PATTERNS:
            if pat.search(line):
                errors.append(
                    f"fos-nucleus-region/src/lib.rs:{lineno}: forbidden infallible allocation ({label})"
                )

    ref_lib = strip_rust_comments_and_literals((refine_crate / "src" / "lib.rs").read_text(encoding="utf-8"))
    if "#![forbid(unsafe_code)]" not in ref_lib:
        errors.append("fos-refine/src/lib.rs missing #![forbid(unsafe_code)]")
    for crate, key in ((region_crate, "fos-nucleus-region"), (refine_crate, "fos-refine")):
        errors.extend(dependency_errors(key, (crate / "Cargo.toml").read_text(encoding="utf-8")))
    return errors


def git_tree_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
        # The fixture and binary digests pin the exact inputs; mark a tree with
        # uncommitted changes to this unit so HEAD is never mistaken for it.
        dirty = subprocess.run(
            ["git", "diff", "--quiet", "HEAD", "--", str(REGION_CRATE), str(REFINE_CRATE),
             str(Path(__file__).resolve())],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode
        return out[:12] + ("-dirty" if dirty else "")
    except Exception:
        return "unbound"


def _decode_unique(text: str) -> dict:
    def _unique(pairs: list[tuple[str, object]]) -> dict:
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    def _reject_constant(token: str) -> object:
        raise ValueError(f"non-standard JSON constant: {token}")

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ValueError("expected JSON object")
    return decoded


def bal(phase: str, free: int, cpu: int, reserve: int, mem: int, io_bytes: int, io_ops: int) -> str:
    return f"{phase} free={free} cpu={cpu} reserve={reserve} mem={mem} io={io_bytes}/{io_ops}"


# fos-7t7q, from the funding rules: a funded region withholds 1 CPU unit of its own
# grant as its close reserve, a carve takes the child's whole grant (cost, CPU,
# traffic, memory guarantee) from the parent, and each closure consumes its region's
# reserve once. Root: cost 12, CPU 6, guarantee 8, traffic 100/10. p: cost 6, CPU 5,
# guarantee 2, traffic 10/1. c (under p): cost 1, CPU 4, traffic 10/1.
CLOSE_RESERVE_STEPS = [
    ("root", bal("Open", 12, 6 - 1, 1, 8, 100, 10)),
    ("carve p", "Ok(Child(1))"),
    ("root after p", bal("Open", 12 - 6, 5 - 5, 1, 8 - 2, 90, 9)),
    ("p", bal("Open", 6, 5 - 1, 1, 2, 10, 1)),
    ("carve c", "Ok(Child(2))"),
    ("p after c", bal("Open", 6 - 1, 4 - 4, 1, 2, 0, 0)),
    ("c", bal("Open", 1, 4 - 1, 1, 0, 10, 1)),
    # p has 5 ordinary units but no CPU: it cannot pay a child's CPU, and a child
    # granted none cannot set aside its own close reserve.
    ("carve cpu 1 from p", "Err(Exhausted)"),
    ("carve cpu 0 from p", "Err(Exhausted)"),
    ("carve guarantee 1 from p", "Err(Exhausted)"),
    ("carve with grace from p", "Err(Exhausted)"),
    ("carve cost 1 from p", "Err(Exhausted)"),
    ("tree unchanged", "true"),
    ("cancel p", "Ok(Done)"),
    ("carve from closing c", "Err(Closing)"),
    ("carve from closing p", "Err(Closing)"),
    ("tree unchanged while closing", "true"),
    ("drain p", "Ok(Done)"),
    ("finalize p, c open", "Err(Busy)"),
    ("drain c", "Ok(Done)"),
    ("finalize p, c draining", "Err(Busy)"),
    ("finalize c", "Ok(Done)"),
    ("finalize p, c finalizing", "Err(Busy)"),
    ("close c", "Ok(Done)"),
    ("finalize p", "Ok(Done)"),
    ("close p", "Ok(Done)"),
    ("root after close", bal("Open", 12, 5 - 2, 1, 8, 100, 10)),
    ("p closed", bal("Closed", 0, 0, 0, 0, 0, 0)),
    ("c closed", bal("Closed", 0, 0, 0, 0, 0, 0)),
    ("invariants", "Ok(())"),
]


def terms(free: int, escrow: int, spent: int, carved: int) -> str:
    return f"free={free} escrow={escrow} spent={spent} carved={carved}"


# fos-u2qg, unfunded root of 12: carved, reserved (escrow), free and spent are
# separate terms and an open region's grant is their sum. A ticket settles once;
# an abort returns its amount to free, a commit moves it to spent. Closing a child
# returns its free units to the parent and reports its spend in the parent's total.
CARVE_SPEND_STEPS = [
    ("root", terms(12, 0, 0, 0)),
    ("carve 5 of 12", "Ok(Child(1))"),
    ("root after carve", terms(12 - 5, 0, 0, 5)),
    ("carve 8", "Err(Exhausted)"),
    ("root after refusal", terms(7, 0, 0, 5)),
    ("carve 2 from c", "Ok(Child(2))"),
    ("c", terms(5 - 2, 0, 0, 2)),
    ("g", terms(2, 0, 0, 0)),
    ("reserve 2", "Ok(Permit(0))"),
    ("c reserved", terms(3 - 2, 2, 0, 2)),
    ("reserve 2 more", "Err(Exhausted)"),
    ("c after refusal", terms(1, 2, 0, 2)),
    ("abort", "Ok(Done)"),
    ("c aborted", terms(1 + 2, 0, 0, 2)),
    ("abort again", "Err(Settled)"),
    ("commit aborted", "Err(Settled)"),
    ("c after duplicates", terms(3, 0, 0, 2)),
    ("commit", "Ok(Done)"),
    ("c committed", terms(3 - 1, 0, 1, 2)),
    ("commit again", "Err(Settled)"),
    ("abort committed", "Err(Settled)"),
    ("c after duplicates 2", terms(2, 0, 1, 2)),
    ("spend 1", "Ok(Done)"),
    ("spend 2 of 1", "Err(Exhausted)"),
    ("spend last 1", "Ok(Done)"),
    ("c exhausted", terms(0, 0, 1 + 1 + 1, 2)),
    ("spend past exhaustion", "Err(Exhausted)"),
    ("spend g 1", "Ok(Done)"),
    ("g partly spent", terms(2 - 1 - 1, 1, 1, 0)),
    ("cancel c", "Ok(Done)"),
    ("g first cancel", "Some(ParentCancelled)"),
    ("drain g", "Ok(Done)"),
    ("finalize g, ticket live", "Err(Busy)"),
    ("abort g ticket", "Ok(Done)"),
    ("g after abort", terms(1, 0, 1, 0)),
    ("finalize g", "Ok(Done)"),
    ("close g", "Ok(Done)"),
    ("c after g closed", terms(0 + 1, 0, 3 + 1, 0)),
    ("drain c", "Ok(Done)"),
    ("finalize c", "Ok(Done)"),
    ("close c", "Ok(Done)"),
    ("abort g ticket again", "Err(Settled)"),
    ("root after close", terms(7 + 1, 0, 4, 0)),
    ("invariants", "Ok(())"),
]


def closing(phase: str, cleanup: str, free: int, escrow: int, cpu: int, reserve: int, grace, cpu_spent: int) -> str:
    return (
        f"{phase} {cleanup} free={free} escrow={escrow} cpu={cpu} reserve={reserve} "
        f"grace={grace} cpu_spent={cpu_spent}"
    )


# fos-8s40. c: cost 8, CPU 8 with grace 2 under a funded root (cost 20, CPU 12). c
# withholds 1 close-reserve unit and the 2 grace units, leaving 5 CPU. An object and
# its entry, the ticket and the guest each fund 1 teardown unit from c's free CPU into
# its reserve. Cleanup spends grace. Close consumes the reserve (close 1, object 1,
# entry 1) and returns the rest; the ticket's and guest's units were refunded when
# they settled.
HELD_GUEST_CLOSE_STEPS = [
    ("carve c with grace 2", "Ok(Child(1))"),
    ("c", closing("Open", "Untimed", 8, 0, 8 - 1 - 2, 1, 2, 0)),
    ("create in c", "Ok(Handle(HandleValue { slot: 0, generation: SlotGeneration(1) }))"),
    ("enter guest", "Ok(Entered(GuestId(0)))"),
    ("c with object, ticket and guest", closing("Open", "Untimed", 8 - 1, 1, 5 - 2 - 1 - 1, 1 + 2 + 1 + 1, 2, 0)),
    ("cancel c", "Ok(Done)"),
    ("drain without deadline", "Err(WrongPhase)"),
    ("drain until 50", "Ok(Done)"),
    ("carve from draining c", "Err(Closing)"),
    ("cleanup read", "Ok(Value(41))"),
    ("cleanup write", "Ok(Done)"),
    ("cleanup read again", "Ok(Value(42))"),
    ("reserve in draining c", "Err(Closing)"),
    ("commit in draining c", "Err(Closing)"),
    ("spend cleanup 1", "Ok(Done)"),
    ("c draining", closing("Draining", "PendingUntil(50)", 7, 1, 1, 5, 2 - 1, 1)),
    ("finalize, cleanup pending", "Err(Busy)"),
    ("finish cleanup, ticket live", "Err(Busy)"),
    ("cleanup revoke", "Ok(Done)"),
    ("read revoked", "Err(Revoked)"),
    ("abort during drain", "Ok(Done)"),
    ("finish cleanup", "Ok(Done)"),
    # The ticket's amount and teardown unit come back; the guest keeps cleanup open.
    ("c cleanup finished", closing("Draining", "GuestsUntil(50)", 7 + 1, 0, 1 + 1, 5 - 1, 1, 1)),
    ("finalize, guest held", "Err(Busy)"),
    ("leave guest", "Ok(Done)"),
    ("finalize", "Ok(Done)"),
    ("abort again", "Err(Settled)"),
    ("close", "Ok(Done)"),
    ("read after close", "Err(Stale)"),
    ("carve from closed c", "Err(Closing)"),
    ("c closed", closing("Closed", "Finished", 0, 0, 0, 0, "none", 1 + 3)),
    # Root: CPU 12 - 1 reserve - 8 carved = 3, plus c's 3 free and 1 unused grace.
    ("root", closing("Open", "Untimed", 12 + 8, 0, 3 + 3 + 1, 1, "none", 4)),
    ("invariants", "Ok(())"),
]


def census(live: int, tombstones: int, reserved: int, leaked: int, handles: int) -> str:
    return (
        f"RegionCensus {{ live_regions: {live}, closed_tombstones: {tombstones}, active_guests: 0, "
        f"reserved_obligations: {reserved}, leaked_obligations: {leaked}, live_handles: {handles}, "
        "active_consumers_on_revoked: 0 }"
    )


# fos-5f7m, unfunded root of 30 with child a (6). a holds a live ticket of 2, an
# object h it keeps, and an object it transferred to root (a new handle; the old one
# goes stale). Member exit with the ticket live reports the leak and returns its
# amount; home close removes a's entries and revokes a's objects for other holders.
# After the close every resurrection attempt is refused and nothing changes.
RESURRECTION_STEPS = [
    ("transfer a's object to root", "Ok(Handle(HandleValue { slot: 2, generation: SlotGeneration(1) }))"),
    ("root reads a's object", "Ok(Value(7))"),
    # Root and a live; the ticket reserved; h, the transferred handle and root's own.
    ("census before close", census(2, 0, 1, 0, 3)),
    ("cancel a", "Ok(Done)"),
    ("drain a until 10", "Ok(Done)"),
    ("finish cleanup, ticket live", "Err(Busy)"),
    ("member exits with the ticket live", "Ok(Exited { leaked: 1 })"),
    ("finalize a", "Ok(Done)"),
    ("close a", "Ok(Done)"),
    ("tombstone outcome", "Some(Cancelled(User))"),
    ("tombstone leaks", "Some(1)"),
    ("tombstone cost spent", "Some(0)"),
    ("census after close", census(1, 1, 0, 1, 3 - 1)),
    ("root reads a's revoked object", "Err(Revoked)"),
    ("read stale handle", "Err(Stale)"),
    ("write stale handle", "Err(Stale)"),
    ("abort settled ticket", "Err(Settled)"),
    ("commit settled ticket", "Err(Settled)"),
    ("carve from closed a", "Err(Closing)"),
    ("reserve in closed a", "Err(Closing)"),
    ("spend in closed a", "Err(Closing)"),
    ("create in closed a", "Err(Closing)"),
    ("guest into closed a", "Err(Closing)"),
    ("cancel closed a", "Err(Closing)"),
    ("drain closed a", "Err(WrongPhase)"),
    ("close closed a", "Err(WrongPhase)"),
    ("transfer into closed a", "Err(Closing)"),
    ("source keeps its handle", "Ok(Value(9))"),
    ("tree unchanged", "true"),
    ("census unchanged", "true"),
    # a returned all 6: nothing was spent, and the leaked ticket's 2 came back at exit.
    ("root", terms(30, 0, 0, 0)),
    ("invariants", "Ok(())"),
]

# fos-we21, funded root (30, cpu 30). a (4, cpu 6), r (8, cpu 12) with child c (4, cpu 6),
# and u (4, cpu 6). A nested guest must enter a child of the region it is in, so
# a in r may enter c but not the sibling u. A member away as a guest cannot spend at
# home. Cancelling r cancels c as ParentCancelled and both refuse new guests, while
# the guests already inside keep their way out: they leave innermost first (an outer
# leave while the inner frame is live is Busy) and exactly once (a second leave is
# Stale). c cannot finalize with a inside. Closing r and c leaves a and u open with
# their homes, each having spent 1 after returning.
GUEST_TRANSITIONS_STEPS = [
    ("a visits r", "Ok(Entered(GuestId(0)))"),
    ("a visits u while in r", "Err(Denied)"),
    ("a visits c inside r", "Ok(Entered(GuestId(1)))"),
    ("u visits r", "Ok(Entered(GuestId(2)))"),
    ("a spends at home while away", "Err(Busy)"),
    ("active guests", "3"),
    ("cancel r", "Ok(Done)"),
    ("c first cancel", "Some(ParentCancelled)"),
    ("new guest into closing c", "Err(Closing)"),
    ("new guest into closing r", "Err(Closing)"),
    ("drain c until 10", "Ok(Done)"),
    # c's own member leaves; a stays as an adopted guest and still blocks finalization.
    ("c's last member exits with a inside", "Ok(Exited { leaked: 0 })"),
    ("finalize c with a inside", "Err(Busy)"),
    ("outer guest leaves first", "Err(Busy)"),
    ("inner guest leaves", "Ok(Done)"),
    ("inner guest leaves again", "Err(Stale)"),
    ("outer guest leaves", "Ok(Done)"),
    ("outer guest leaves again", "Err(Stale)"),
    ("u leaves r", "Ok(Done)"),
    ("active guests after leaving", "0"),
    ("a spends at home", "Ok(Done)"),
    ("u spends at home", "Ok(Done)"),
    ("finalize c", "Ok(Done)"),
    ("close c", "Ok(Done)"),
    ("drain r", "Ok(Done)"),
    ("finalize r", "Ok(Done)"),
    ("close r", "Ok(Done)"),
    ("a", terms(4 - 1, 0, 1, 0)),
    ("u", terms(4 - 1, 0, 1, 0)),
    ("a and u open", "(Open, Open)"),
    ("invariants", "Ok(())"),
]

# fos-r8g6, unfunded root of 12 with child a (6). t0 (2) and t1 (3) move 5 to escrow.
# Abort then commit on t0, commit then abort on t1: the first settlement wins and the
# second is Settled. t0 returns 2 to free, t1 moves 3 to spent. t2 (1) is left
# outstanding when the member exits: the reply counts one leak, the leak record names
# t2, a's sole member, region a and the amount, t2 is Leaked (an abort is Settled),
# and its 1 returns to free. Closing a rolls 3 spent into root and returns a's 3.
SETTLE_ONCE_STEPS = [
    ("a with two tickets", terms(6 - 5, 5, 0, 0)),
    ("abort t0", "Ok(Done)"),
    ("commit t0 after abort", "Err(Settled)"),
    ("commit t1", "Ok(Done)"),
    ("abort t1 after commit", "Err(Settled)"),
    ("a settled", terms(1 + 2, 0, 3, 0)),
    ("a with t2 outstanding", terms(3 - 1, 1, 3, 0)),
    ("cancel a", "Ok(Done)"),
    ("drain a until 10", "Ok(Done)"),
    ("member exits with t2 outstanding", "Ok(Exited { leaked: 1 })"),
    ("leak records", "[ObligationLeakRecord { ticket: 2, kind: SemaphorePermit, holder: SoleMember(1), region: 1, amount: 1 }]"),
    ("t2 decision", "Some(Leaked)"),
    ("abort leaked t2", "Err(Settled)"),
    ("finalize a", "Ok(Done)"),
    ("close a", "Ok(Done)"),
    ("root", terms(12 - 3, 0, 3, 0)),
    ("invariants", "Ok(())"),
]

EXPECTED_STEPS: dict[str, list[tuple[str, str]]] = {
    "fos_we21_guest_transitions": GUEST_TRANSITIONS_STEPS,
    "fos_r8g6_settle_once": SETTLE_ONCE_STEPS,
    "fos_5f7m_resurrection": RESURRECTION_STEPS,
    "fos_8s40_held_guest_close": HELD_GUEST_CLOSE_STEPS,
    "fos_7t7q_close_reserve": CLOSE_RESERVE_STEPS,
    "fos_u2qg_carve_spend": CARVE_SPEND_STEPS,
}


REGION_CASES: list[tuple[str, list[str]]] = [
    ("fos_7t7q_close_reserve", ["nuc02", "close-reserve"]),
    ("fos_u2qg_carve_spend", ["nuc02", "carve-spend"]),
    ("fos_8s40_held_guest_close", ["nuc02", "held-guest-close"]),
    ("fos_5f7m_resurrection", ["nuc02", "resurrection"]),
    ("fos_we21_guest_transitions", ["nuc02", "guest-transitions"]),
    ("fos_r8g6_settle_once", ["nuc02", "settle-once"]),
    ("fos_vn5h_two_granule_hand_worked", ["hand-worked"]),
    ("fos_wcev_integrated_scenario", ["scenario"]),
    ("fos_r8g6_120_order_permit_matrix", ["permit-matrix"]),
]

# Focused unit tests behind each case, as "<test file stem>::<name>". The permit
# matrix has no test of its own; the tests named for it check the same rules
# (first settlement wins, exit leaks are recorded) on single orders.
UNIT_TEST_FILES = {
    "nuc02_units": REGION_CRATE / "tests" / "nuc02_units.rs",
    "nuc02": REGION_CRATE / "tests" / "nuc02.rs",
    "refine": REFINE_CRATE / "tests" / "refine.rs",
}
UNIT_TESTS: dict[str, list[str]] = {
    "static_no_std_no_unsafe_fallible_alloc_and_dep_edges": [
        "nuc02::fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback",
    ],
    "fos_7t7q_close_reserve": [
        "nuc02_units::fos_7t7q_close_reserve_precedes_publication_and_children_count_until_closed",
        "nuc02::fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback",
    ],
    "fos_u2qg_carve_spend": [
        "nuc02_units::fos_u2qg_terms_stay_separate_and_each_ticket_settles_once",
        "nuc02::fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback",
    ],
    "fos_8s40_held_guest_close": [
        "nuc02::fos_8s40_5f7m_cooperative_close_cancellation_and_resurrection_refusal",
        "refine::fos_8s40_close_with_held_guest_agrees_with_reference_at_both_granules",
    ],
    "fos_5f7m_resurrection": [
        "nuc02_units::fos_5f7m_leaks_are_reported_and_a_closed_region_stays_closed",
        "nuc02::fos_8s40_5f7m_cooperative_close_cancellation_and_resurrection_refusal",
    ],
    "fos_we21_guest_transitions": [
        "nuc02_units::fos_we21_closing_refuses_new_guests_and_keeps_each_way_out",
        "nuc02::fos_we21_r8g6_guests_obligations_and_injected_leaks",
        "refine::fos_we21_guest_transitions_agree_with_reference_and_forged_zeros_are_caught",
    ],
    "fos_r8g6_settle_once": [
        "nuc02_units::fos_r8g6_first_settlement_wins_and_an_exit_leak_names_its_custodian",
        "nuc02::fos_we21_r8g6_guests_obligations_and_injected_leaks",
    ],
    "fos_vn5h_two_granule_hand_worked": [
        "nuc02::fos_vn5h_two_granule_hand_worked_12_unit_cost_trace",
        "refine::nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04",
    ],
    "fos_wcev_integrated_scenario": [
        "nuc02::fos_we21_r8g6_guests_obligations_and_injected_leaks",
        "nuc02::fos_8s40_5f7m_cooperative_close_cancellation_and_resurrection_refusal",
    ],
    "fos_r8g6_120_order_permit_matrix": [
        "nuc02_units::fos_r8g6_first_settlement_wins_and_an_exit_leak_names_its_custodian",
        "nuc02::fos_we21_r8g6_guests_obligations_and_injected_leaks",
    ],
    "refine_hand_worked_and_seeded_faults": [
        "refine::nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04",
    ],
    "refine_funded_guests_grace_and_leak_oracle": [
        "refine::nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04",
    ],
    "refine_objects_v1": [
        "refine::nuc01_nuc02_objects_v1_differential_campaign_matches_reference_and_passes_lab04",
        "refine::fos_93u_minimizer_returns_a_one_minimal_failing_input",
    ],
    "live_miri_fos_nucleus_region": [
        "nuc02::fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback",
    ],
    "live_miri_fos_refine": [
        "refine::nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04",
    ],
}


def unit_tests_for(case: str) -> list[str] | None:
    if case.startswith("refine_objects_v1_"):
        case = "refine_objects_v1"
    return UNIT_TESTS.get(case)


def unit_test_gaps(cases: list[str]) -> list[str]:
    gate = (ROOT / "scripts" / "landing_gate.py").read_text(encoding="utf-8")
    sources = {
        stem: strip_rust_comments_and_literals(path.read_text(encoding="utf-8"))
        for stem, path in UNIT_TEST_FILES.items()
    }
    gaps = []
    for case in cases:
        for entry in unit_tests_for(case) or []:
            stem, name = entry.split("::")
            if not re.search(rf"#\[test\]\s*(?:#\[[^\]]*\]\s*)*fn\s+{re.escape(name)}\s*\(", sources[stem]):
                gaps.append(f"{case}: unit test {name} not in tests/{stem}.rs")
            elif f'"{name}"' not in gate:
                gaps.append(f"{case}: unit test {name} not frozen in landing_gate.py")
    return gaps


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def first_step_divergence(expected: list[tuple[str, str]], payload: object) -> str | None:
    steps = payload.get("steps") if isinstance(payload, dict) else None
    if not isinstance(steps, list):
        return f"no steps in payload: {payload!r}"
    observed = [tuple(step) if isinstance(step, list) else step for step in steps]
    for index in range(max(len(expected), len(observed))):
        want = expected[index] if index < len(expected) else None
        got = observed[index] if index < len(observed) else None
        if want != got:
            return f"step {index}: expected {want!r}, observed {got!r}"
    return None

def _eq_exact_int(value: object, want: int) -> bool:
    return type(value) is int and value == want


def _eq_exact_int_list(value: object, want: list[int]) -> bool:
    return isinstance(value, list) and len(value) == len(want) and all(
        type(got) is int and got == exp for got, exp in zip(value, want)
    )


def validate_cli_payload(name: str, payload: dict, expected_seeds: int) -> str | None:
    if name in EXPECTED_STEPS:
        return first_step_divergence(EXPECTED_STEPS[name], payload)
    if name == "fos_vn5h_two_granule_hand_worked":
        if (
            payload.get("check") != "hand-worked"
            or payload.get("status") != "passed"
            or not _eq_exact_int_list(payload.get("page_sizes"), [4096, 16384])
            or not _eq_exact_int(payload.get("root_free"), 10)
            or not _eq_exact_int(payload.get("root_spent"), 2)
            or not _eq_exact_int(payload.get("tombstones"), 1)
            or payload.get("cost_trace_equal") is not True
            or not _eq_exact_int(payload.get("replayed_profiles"), 2)
        ):
            return f"unexpected hand-worked region payload: {payload}"
    elif name == "fos_wcev_integrated_scenario":
        if (
            payload.get("check") != "scenario"
            or payload.get("status") != "passed"
            or payload.get("c1_closed_tombstone") is not True
            or payload.get("resurrection_refused") is not True
            or payload.get("c2_forced_finalization_required") is not True
        ):
            return f"unexpected scenario payload: {payload}"
    elif name == "fos_r8g6_120_order_permit_matrix":
        if (
            payload.get("check") != "permit-matrix"
            or payload.get("status") != "passed"
            or not _eq_exact_int(payload.get("orders"), 120)
            or not _eq_exact_int(payload.get("commits"), 24)
            or not _eq_exact_int(payload.get("aborts"), 34)
            or not _eq_exact_int(payload.get("leaks"), 15)
            or not _eq_exact_int(payload.get("cutoff_reserved"), 47)
        ):
            return f"unexpected permit-matrix payload: {payload}"
    elif name == "refine_hand_worked_and_seeded_faults":
        expected_faults = [
            "RefusalMutated",
            "Rights",
            "Settlement",
            "Budget",
            "Quiescence",
            "Ownership",
            "Authority",
            "WrongGranule",
        ]
        if (
            payload.get("check") != "hand-worked-diff"
            or payload.get("status") != "passed"
            or not _eq_exact_int_list(payload.get("page_sizes"), [4096, 16384])
            or not _eq_exact_int(payload.get("buffer_requests_per_profile"), 8)
            or not _eq_exact_int_list(payload.get("registered_slots"), [3, 5])
            or payload.get("empty_rights_intersection_verified") is not True
            or payload.get("seeded_faults_caught") != expected_faults
        ):
            return f"unexpected refine hand-worked payload: {payload}"
    elif name == "refine_funded_guests_grace_and_leak_oracle":
        if (
            payload.get("check") != "funded-guests-grace-diff"
            or payload.get("status") != "passed"
            or payload.get("oracle_obligation_leaked_verified") is not True
        ):
            return f"unexpected funded-guests-grace payload: {payload}"
    elif name.startswith("refine_objects_v1_"):
        want_page = 16384 if name.endswith("_16k") else 4096
        want_seeds = 256 if name.endswith("_16k") else expected_seeds
        want_steps = want_seeds * 64
        int_fields = (
            "page_size",
            "seeds",
            "total_steps",
            "commits",
            "aborts",
            "home_first_revoked",
            "receiver_first_stale",
            "divergences",
            "oracle_faults",
        )
        if (
            payload.get("check") != "objects-v1-diff"
            or payload.get("status") != "passed"
            or any(type(payload.get(k)) is not int for k in int_fields)
            or payload["page_size"] != want_page
            or payload["seeds"] != want_seeds
            or payload["total_steps"] != want_steps
            or payload["divergences"] != 0
            or payload["oracle_faults"] != 0
            or payload["commits"] <= 0
            or payload["aborts"] <= 0
            or payload["home_first_revoked"] <= 0
            or payload["receiver_first_stale"] <= 0
            or payload["commits"] + payload["aborts"] != want_seeds
            or payload["home_first_revoked"] + payload["receiver_first_stale"] != want_seeds
        ):
            return f"unexpected objects-v1 payload: {payload}"
    return None


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if canary in cur:
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and canary in k:
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _text_contains_canary(text: str | bytes | None, canary: str) -> bool:
    if not canary or not text:
        return False
    s = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    if canary in s:
        return True
    if "\\" in s:
        try:
            if _obj_contains_canary(json.loads(s), canary):
                return True
        except (ValueError, RecursionError):
            pass
        for line in s.splitlines():
            if "\\" not in line:
                continue
            try:
                if _obj_contains_canary(json.loads(line), canary):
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


def run_cli_case(
    binary: Path,
    name: str,
    args: list[str],
    timeout_s: int = 180,
    expected_seeds: int = 16384,
    canary: str = "",
) -> dict:
    env = os.environ.copy()
    env["FOS_NUC02_CANARY"] = canary
    started = time.monotonic()
    judged = "steps" if name in EXPECTED_STEPS else "fields"
    try:
        proc = subprocess.run(
            [str(binary), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _text_contains_canary(exc.stdout, canary) or _text_contains_canary(exc.stderr, canary)
        return {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "judged": judged,
            "status": "failed",
            "reason": "canary leaked" if leaked else f"did not finish within {timeout_s}s",
            "returncode": None,
            "payload": None,
            "stderr": "" if leaked else f"did not finish within {timeout_s}s",
        }
    except OSError as exc:
        return {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "judged": judged,
            "status": "failed",
            "reason": f"exec error: {exc}",
            "returncode": None,
            "payload": None,
            "stderr": str(exc),
        }
    leaked = _text_contains_canary(proc.stdout, canary) or _text_contains_canary(proc.stderr, canary)
    if leaked:
        event = {
            "case": name,
            "command": [str(binary), *args],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "judged": judged,
            "status": "failed",
            "reason": "canary leaked",
            "returncode": proc.returncode,
            "payload": None,
            "stderr": "",
            "first_divergence": "canary leaked",
        }
        if judged == "steps":
            event["expected_steps"] = EXPECTED_STEPS[name]
        return event
    ok = proc.returncode == 0
    payload = None
    validation_error = None
    if ok:
        raw = proc.stdout.strip()
        if not raw:
            ok = False
            validation_error = "empty stdout"
        else:
            try:
                # Require a single JSON object on stdout; preceding error/garbage lines fail closed.
                payload = _decode_unique(raw)
                if _obj_contains_canary(payload, canary):
                    event = {
                        "case": name,
                        "command": [str(binary), *args],
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "judged": judged,
                        "status": "failed",
                        "reason": "canary leaked",
                        "returncode": proc.returncode,
                        "payload": None,
                        "stderr": "",
                        "first_divergence": "canary leaked",
                    }
                    if judged == "steps":
                        event["expected_steps"] = EXPECTED_STEPS[name]
                    return event
                validation_error = validate_cli_payload(name, payload, expected_seeds)
                if validation_error is not None:
                    ok = False
            except (ValueError, RecursionError) as exc:
                ok = False
                validation_error = f"parse error: {exc}"
                payload = {"parse_error": str(exc), "stdout": raw[:200]}
    stderr_out = proc.stderr.strip()
    if validation_error:
        stderr_out = f"{stderr_out}\n{validation_error}".strip()
    event = {
        "case": name,
        "command": [str(binary), *args],
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "judged": judged,
        "status": "passed" if ok else "failed",
        "reason": "command failed" if proc.returncode else None,
        "returncode": proc.returncode,
        "payload": payload,
        "stderr": stderr_out,
        "first_divergence": validation_error,
    }
    if judged == "steps":
        event["expected_steps"] = EXPECTED_STEPS[name]
    return event


def miri_available() -> bool:
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    try:
        proc = subprocess.run(
            ["cargo", "miri", "--version"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def run_live_miri(crate_dir: Path, name: str, target_dir: Path) -> dict:
    if not miri_available():
        return {
            "case": name,
            "status": "did-not-run",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": "cargo miri is not available",
        }
    env = os.environ.copy()
    env["TMPDIR"] = miri_tmpdir()
    env["CARGO_TARGET_DIR"] = str(target_dir.resolve())
    env["MIRIFLAGS"] = "-Zmiri-preemption-rate=0.2 -Zmiri-seed=42"
    try:
        proc = subprocess.run(
            ["cargo", "miri", "test", "--locked", "--offline", "-j", "1"],
            cwd=crate_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=MIRI_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {
            "case": name,
            "status": "failed",
            "returncode": None,
            "stdout_tail": "",
            "stderr_tail": f"did not finish within {MIRI_TIMEOUT_S}s",
        }
    ok = (
        proc.returncode == 0
        and re.search(r"test result: ok\. [1-9]\d* passed; 0 failed;", proc.stdout) is not None
        and "test result: FAILED." not in proc.stdout
    )
    return {
        "case": name,
        "status": "passed" if ok else "failed",
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-12:]),
    }


def run_unit_tests() -> int:
    """Positive and planted-negative controls for NUC.02 harness parsers, hygiene & CLI."""
    # 1. Strict JSON decoder rejects duplicate keys, non-dict, NaN.
    assert _decode_unique('{"check": "scenario"}') == {"check": "scenario"}
    for bad in ('{"a": 1, "a": 2}', '[]', '{"x": Infinity}', "not-json"):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")

    # 2. Bool-is-int rejection in `validate_cli_payload`.
    good_hw = {
        "check": "hand-worked",
        "status": "passed",
        "page_sizes": [4096, 16384],
        "root_free": 10,
        "root_spent": 2,
        "tombstones": 1,
        "cost_trace_equal": True,
        "replayed_profiles": 2,
    }
    assert validate_cli_payload("fos_vn5h_two_granule_hand_worked", good_hw, 16) is None
    bad_hw = dict(good_hw, tombstones=True)
    assert validate_cli_payload("fos_vn5h_two_granule_hand_worked", bad_hw, 16) is not None

    # 3. Hygiene checks clean on real crates and reject commented #![no_std].
    assert not check_static_hygiene(REGION_CRATE, REFINE_CRATE)
    assert not unit_test_gaps([name for name, _ in REGION_CASES])
    with tempfile.TemporaryDirectory(prefix="nuc02-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        fake_reg = tmp / "reg"
        (fake_reg / "src").mkdir(parents=True)
        (fake_reg / "Cargo.toml").write_text((REGION_CRATE / "Cargo.toml").read_text(encoding="utf-8"), encoding="utf-8")
        (fake_reg / "src" / "lib.rs").write_text("// #![no_std]\n#![forbid(unsafe_code)]\n", encoding="utf-8")
        errs = check_static_hygiene(fake_reg, REFINE_CRATE)
        assert any("missing #![no_std]" in e for e in errs), errs

        # 4. Canary leak redacts payload & stderr completely.
        leak_bin = tmp / "leak.py"
        leak_bin.write_text('#!/usr/bin/env python3\nimport json, os\nprint(json.dumps({"leak": os.environ["FOS_NUC02_CANARY"]}))\n', encoding="utf-8")
        leak_bin.chmod(leak_bin.stat().st_mode | stat.S_IXUSR)
        ev = run_cli_case(leak_bin, "fos_wcev_integrated_scenario", ["scenario"], canary="CANARY_NUC02_UNIT")
        assert ev["status"] == "failed" and ev["reason"] == "canary leaked", ev
        assert "CANARY_NUC02_UNIT" not in json.dumps(ev), ev

        esc_leak_bin = tmp / "esc_leak.py"
        esc_leak_bin.write_text(
            '#!/usr/bin/env python3\nimport os\nc = os.environ["FOS_NUC02_CANARY"]\nprint(\'{"leak":"\\\\u0043\' + c[1:] + \'"}\')\n',
            encoding="utf-8",
        )
        esc_leak_bin.chmod(esc_leak_bin.stat().st_mode | stat.S_IXUSR)
        ev_esc = run_cli_case(esc_leak_bin, "fos_wcev_integrated_scenario", ["scenario"], canary="CANARY_NUC02_ESC")
        assert ev_esc["status"] == "failed" and ev_esc["reason"] == "canary leaked" and ev_esc["payload"] is None, ev_esc
        assert "CANARY_NUC02_ESC" not in json.dumps(ev_esc), ev_esc

        # 5. Non-positive --seeds fails closed (exit 1).
        proc = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), "--seeds", "0", "--scope", "all"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc.returncode == 1 and '"status": "failed"' in proc.stdout, (proc.returncode, proc.stdout)

    print(json.dumps({"unit_tests": "passed", "harness": "test_nuc02_e2e.py"}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NUC.02 + fos-refine E2E verification harness")
    parser.add_argument("--lane", choices=("simulated", "miri", "full"), default="simulated")
    parser.add_argument("--region-bin", type=Path, default=DEFAULT_REGION_BIN)
    parser.add_argument("--refine-bin", type=Path, default=DEFAULT_REFINE_BIN)
    parser.add_argument("--seeds", type=int, default=16384)
    parser.add_argument("--scope", choices=("all", "region"), default="all")
    parser.add_argument("--unit", action="store_true", help="Run harness self-unit tests")
    args = parser.parse_args()
    if args.unit:
        return run_unit_tests()

    run_id = f"nuc02-{uuid.uuid4().hex[:8]}"
    if args.seeds <= 0:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "lane": args.lane,
                    "scope": args.scope,
                    "error": f"--seeds must be positive, got {args.seeds}",
                    "run": run_id,
                },
                indent=2,
            )
        )
        return 1

    out_dir = safe_scratch_base() / f"nuc02-e2e-{hashlib.sha256(run_id.encode()).hexdigest()[:10]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"

    used_bins = [args.region_bin] if args.scope == "region" else [args.region_bin, args.refine_bin]
    missing_bins = [str(p) for p in used_bins if not p.is_file()]
    if missing_bins:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "lane": args.lane,
                    "scope": args.scope,
                    "error": f"binary not found: {', '.join(missing_bins)}",
                    "run": run_id,
                },
                indent=2,
            )
        )
        return 2

    events: list[dict] = []
    hygiene_errors = check_static_hygiene()
    events.append(
        {
            "case": "static_no_std_no_unsafe_fallible_alloc_and_dep_edges",
            "status": "passed" if not hygiene_errors else "failed",
            "errors": hygiene_errors,
        }
    )

    canary = f"nuc02-canary-{uuid.uuid4().hex}"
    events.extend(run_cli_case(args.region_bin, name, cli_args, canary=canary) for name, cli_args in REGION_CASES)
    refine_cases: list[str] = []
    if args.scope == "all":
        refine_events = [
            run_cli_case(args.refine_bin, "refine_hand_worked_and_seeded_faults", ["hand-worked"], canary=canary),
            run_cli_case(
                args.refine_bin,
                "refine_funded_guests_grace_and_leak_oracle",
                ["funded-guests-grace"],
                canary=canary,
            ),
            run_cli_case(
                args.refine_bin,
                f"refine_objects_v1_{args.seeds}_seeds_4k",
                ["objects-v1", str(args.seeds), "4096"],
                timeout_s=300,
                expected_seeds=args.seeds,
                canary=canary,
            ),
            run_cli_case(
                args.refine_bin,
                "refine_objects_v1_256_seeds_16k",
                ["objects-v1", "256", "16384"],
                timeout_s=180,
                expected_seeds=args.seeds,
                canary=canary,
            ),
        ]
        refine_cases = [ev["case"] for ev in refine_events]
        events.extend(refine_events)

    miri_status = "did-not-run"
    if args.lane in ("miri", "full"):
        miri_target = out_dir / "miri-target"
        miri_target.mkdir(parents=True, exist_ok=True)
        m1 = run_live_miri(REGION_CRATE, "live_miri_fos_nucleus_region", miri_target)
        m2 = run_live_miri(REFINE_CRATE, "live_miri_fos_refine", miri_target)
        events.extend([m1, m2])
        if m1["status"] == "failed" or m2["status"] == "failed":
            miri_status = "failed"
        elif m1["status"] == "passed" and m2["status"] == "passed":
            miri_status = "passed"
        else:
            miri_status = "did-not-run"

    # Reconcile the frozen case list with the terminal events.
    frozen = [
        "static_no_std_no_unsafe_fallible_alloc_and_dep_edges",
        *(name for name, _ in REGION_CASES),
        *refine_cases,
    ]
    if args.lane in ("miri", "full"):
        frozen.append("live_miri_fos_nucleus_region")
        frozen.append("live_miri_fos_refine")
    seen = Counter(ev["case"] for ev in events)
    gaps = [f"missing result: {case}" for case in frozen if seen[case] == 0]
    gaps += [f"duplicate result: {case}" for case in frozen if seen[case] > 1]
    gaps += [f"foreign result: {case}" for case in seen if case not in frozen]
    negative_controls = sum(
        1
        for case in frozen
        for _, observed in EXPECTED_STEPS.get(case, [])
        if observed.startswith("Err(")
    )
    if negative_controls == 0:
        gaps.append("no negative controls")
    gaps += [f"unmapped case: {case}" for case in frozen if unit_tests_for(case) is None]
    gaps += unit_test_gaps(frozen)
    for step, ev in enumerate(events, start=1):
        ev.update({"run": run_id, "attempt": 1, "step": step, "unit_tests": unit_tests_for(ev["case"]) or []})

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    failures = [ev["case"] for ev in events if ev["status"] == "failed"]
    failures += [gap for gap in gaps if not gap.startswith("missing result")]
    unrun = [ev["case"] for ev in events if ev["status"] == "did-not-run"]
    unrun += [gap.removeprefix("missing result: ") for gap in gaps if gap.startswith("missing result")]
    missing_lanes: list[str] = list(unrun)
    if args.lane == "full":
        missing_lanes.extend(["g1_nuc20_forced_finalization", "g1_nuc03_scheduler_integration"])

    if failures:
        status = "failed"
        rc = 1
    elif missing_lanes:
        status = "did-not-run"
        rc = 2
    else:
        status = "passed"
        rc = 0

    # Only the refine rows compare with fos-reference; region scope runs none of them.
    differential = args.scope == "all"
    evidence_class = "Simulated+Static" + ("+Differential" if differential else "") + (
        "+MiriWeakMemory" if miri_status == "passed" else ""
    )
    fixtures = [REGION_CRATE / "src" / "main.rs", REGION_CRATE / "src" / "nuc02_steps.rs"]
    if args.scope == "all":
        fixtures += [REFINE_CRATE / "src" / "main.rs", REFINE_CRATE / "src" / "lib.rs"]
    summary = {
        "binary_sha256": {str(path.name): sha256_file(path) for path in used_bins},
        "cases_expected": len(frozen),
        "cases_failed": len(failures),
        "cases_passed": sum(1 for ev in events if ev["status"] == "passed"),
        "cases_total": len(events),
        "cases_unrun": len(unrun),
        "embedding": "Simulated",
        "fixture_sha256": {str(path.relative_to(ROOT)): sha256_file(path) for path in fixtures},
        "gaps": gaps,
        "negative_controls": negative_controls,
        "scope": args.scope,
        "target": f"{platform.machine()}-{platform.system().lower()}",
        "differential_seeds_4k": args.seeds if differential else 0,
        "differential_steps_4k": args.seeds * 64 if differential else 0,
        "events_path": str(events_path),
        "evidence_class": evidence_class,
        "failures": failures,
        "infallible_alloc_lint": "clean" if not hygiene_errors else "failed",
        "lane": args.lane,
        "live_miri_weak_memory": miri_status,
        "missing_lanes": missing_lanes,
        "qualifies_g1_forced_finalization": False,
        "qualifies_g1_scheduler": False,
        "qualifies_miri_weak_memory": miri_status == "passed",
        "run": run_id,
        "status": status,
        "tree": git_tree_short(),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
