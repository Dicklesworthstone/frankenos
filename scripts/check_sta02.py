#!/usr/bin/env python3
"""STA.02 G1 (`fos-j1wvk`; plan §§20.2, 29.6): FrankenSQLite qualification for Atlas.

Every case runs `atlasd sta02 …`, a binary linked with the FrankenSQLite revision that
`constellation.lock` pins, and judges its report here against stock SQLite (Python's `sqlite3`,
an oracle that never ships), a model in plain Python, and hashes computed here. No case can pass
without that binary: a missing one is `did_not_run`, exit 2. No case runs at all while GOV.03 refuses
what Cargo resolved for `atlasd`, for example a crate that needs a C compiler (`UCR-42`).

  fos-q8ii  the pin, the manifest and the lock file agree; every setting reads back; an unknown
            `PRAGMA` is refused (`UCR-31`).
  fos-hjhv  SQL (check 2): the frozen records and a generated Witness, each statement of the
            projector, the catalogue and generated queries, row for row against stock SQLite.
  fos-jg5o  Writers (check 1): writers that start from the same prefix; only one takes effect.
  fos-71rx  Crashes (check 3): the power is cut after every disk operation, and operations fail,
            on a simulated disk behind the engine's own storage interface (`UCR-06`).
  fos-mx60  The memory profile: cancellation at every statement, readers beside the projector
            (check 4), rebuilds with other batches (check 5), and the choice of the profile.

The six verdicts of §20.2 are about Atlas's durable file on its intended storage, which does not
exist at G1. Passing here on memory or on a simulated disk grants none of them, so Atlas starts
on the memory profile.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import re
import sqlite3
import struct
import subprocess
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CONSTELLATION_LOCK = ROOT / "constellation.lock"
ATLASD = ROOT / "crates" / "services" / "atlasd"
ORACLE_VERSION = "sta02-frankensqlite-qual-v2"
# On Linux with both C libraries: hybrid services link musl (DEC-38).
TARGETS = (
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
)
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# The build scripts of these graphs, all from crates.io. Each was searched, in this version, for what it tells Cargo
# and which programs it starts. None names a library to link. Three can bring C into the program, and only with a
# package of `C_BUILD_TOOLS`: `blake3` without `pure`, and `io-uring` and `signal-hook` with a feature. For x86-64 the
# script of `blake3` also tries out the C compiler, if there is one, even with `pure`. It links nothing of that.
KNOWN_BUILD_SCRIPTS = frozenset({
    "anyhow 1.0.104", "asupersync 0.7.0", "bincode-next 3.2.0", "blake3 1.8.7", "crc32c 0.6.9", "crc32fast 1.5.5",
    "crossbeam-deque 0.8.8", "crossbeam-epoch 0.9.21", "crossbeam-utils 0.8.23", "curve25519-dalek 4.1.3",
    "generic-array 0.14.7", "getrandom 0.4.3", "io-uring 0.7.16", "libc 0.2.191", "memoffset 0.9.1", "nix 0.31.4",
    "nix 0.32.0", "num-traits 0.2.19", "objc2 0.6.5", "parking_lot_core 0.9.12", "portable-atomic 1.15.0",
    "proc-macro2 1.0.107", "quote 1.0.47", "rustix 1.1.6", "rustversion 1.0.23", "serde 1.0.229",
    "serde_core 1.0.229", "serde_json 1.0.157", "signal-hook 0.4.6", "thiserror 2.0.21", "zerocopy 0.8.64",
    "zmij 1.0.23",
})

sys.path.insert(0, str(ROOT / "scripts"))
from check_constellation import C_BUILD_TOOLS, check_linked_closure  # noqa: E402

Record = dict[str, Any]
Rows = list[tuple[Any, ...]]

FROZEN_WITNESS_EVENTS: tuple[Record, ...] = (
    {"seq": 1, "kind": "principal.upsert", "id": "p-alpha", "pkind": "agent", "name": "alpha", "state": "active"},
    {"seq": 2, "kind": "principal.upsert", "id": "p-beta", "pkind": "agent", "name": "beta", "state": "active"},
    {"seq": 3, "kind": "lease.grant", "id": "l-1", "path": "crates/sched/src/lib.rs", "holder": "p-alpha", "fence_token": 1},
    {"seq": 4, "kind": "lease.revoke", "id": "l-1"},
    {"seq": 5, "kind": "lease.grant", "id": "l-2", "path": "crates/sched/src/lib.rs", "holder": "p-beta", "fence_token": 2},
)

CATALOGUE: dict[str, str] = {
    "meta": "SELECT applied_seq, chain_hash, schema_version FROM witness_meta",
    "active_principals": "SELECT id, kind, name, state FROM principals WHERE valid_to_seq IS NULL ORDER BY id",
    "live_leases_now": "SELECT id, path, holder, fence_token FROM leases WHERE valid_to_seq IS NULL ORDER BY id",
    "leases_as_of_seq3": "SELECT id, holder, fence_token FROM leases WHERE valid_from_seq <= 3 "
    "AND (valid_to_seq IS NULL OR valid_to_seq > 3) ORDER BY id",
    "lease_count_by_holder": "SELECT holder, COUNT(*) FROM leases GROUP BY holder ORDER BY holder",
}

# One row in which half a batch would show: the newest row may not be newer than the prefix.
SUMMARY = (
    "SELECT applied_seq, chain_hash, (SELECT COUNT(*) FROM principals), (SELECT COUNT(*) FROM leases), "
    "(SELECT COUNT(*) FROM leases WHERE valid_to_seq IS NULL), "
    "(SELECT COALESCE(MAX(valid_from_seq), 0) FROM principals), "
    "(SELECT COALESCE(MAX(valid_from_seq), 0) FROM leases), "
    "(SELECT COALESCE(SUM(fence_token), 0) FROM leases) FROM witness_meta"
)

REQUIRED_STA02_UCRS: tuple[str, ...] = ("UCR-06", "UCR-07", "UCR-31", "UCR-42")
ALLOWED_UCR_STATES: frozenset[str] = frozenset({"open", "verified", "closed-with-consumer-evidence"})
ALLOWED_CHECK_VERDICTS: frozenset[str] = frozenset({"passed", "failed", "did_not_run", "blocked_upstream_ucr"})


class UnknownCaseError(ValueError):
    """Raised when CLI --case names an unrecognized STA.02 case ID."""


class EngineMissingError(RuntimeError):
    """There is no `atlasd` to run, so nothing was checked."""


class GraphMissingError(RuntimeError):
    """Cargo could not say what it would build, so nothing was checked."""


MAX_JSON_DEPTH = 128


def _check_json_depth(root: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(node, dict):
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _strict_json_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly, rejecting duplicate keys, non-finite constants, and excessive nesting."""
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, TypeError) as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc
    _check_json_depth(parsed)
    return parsed


def _is_cut(obj: Any) -> bool:
    return isinstance(obj, list) and len(obj) == 2 and type(obj[0]) is int and isinstance(obj[1], str)


# --- The pin ------------------------------------------------------------------------------------


def load_frankensqlite_pin(lock_path: Path = CONSTELLATION_LOCK) -> dict[str, Any]:
    """Read the pinned `frankensqlite` entry and its UCR rows from `constellation.lock` (`fos-q8ii`)."""
    if lock_path.is_symlink():
        raise ValueError(f"symlinked constellation.lock refused: {lock_path}")
    if not lock_path.is_file():
        raise FileNotFoundError(f"missing constellation.lock at {lock_path}")
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    proj = None
    for p in data.get("project", []):
        if isinstance(p, dict) and p.get("id") == "frankensqlite":
            proj = p
            break
    if proj is None:
        raise ValueError("frankensqlite entry missing from constellation.lock")
    ucr_states: dict[str, str] = {}
    ucr_details: dict[str, dict[str, str]] = {}
    for u in data.get("ucr", []):
        if not isinstance(u, dict):
            raise ValueError("malformed [[ucr]] entry in constellation.lock")
        uid = u.get("id")
        if uid in REQUIRED_STA02_UCRS:
            if uid in ucr_states:
                raise ValueError(f"duplicate {uid} entry in constellation.lock")
            state = u.get("state")
            if not isinstance(state, str) or state not in ALLOWED_UCR_STATES:
                raise ValueError(f"invalid state {state!r} for {uid} in constellation.lock")
            for key in ("producer_commit", "producer_lock_sha256", "producer_evidence"):
                field_val = u.get(key, "")
                if not isinstance(field_val, str):
                    raise ValueError(f"invalid {key} {field_val!r} for {uid} in constellation.lock")
            ucr_states[uid] = state
            ucr_details[uid] = {
                "state": state,
                "producer_commit": u.get("producer_commit", ""),
                "producer_lock_sha256": u.get("producer_lock_sha256", ""),
                "producer_evidence": u.get("producer_evidence", ""),
            }
    missing_ucrs = [uid for uid in REQUIRED_STA02_UCRS if uid not in ucr_states]
    if missing_ucrs:
        raise ValueError(f"missing required frankensqlite UCR rows in constellation.lock: {missing_ucrs}")
    observed_commit = proj.get("observed_commit", "")
    observed_lock = proj.get("observed_lock_sha256", "")
    if not isinstance(observed_commit, str) or not isinstance(observed_lock, str):
        raise ValueError("frankensqlite observed_commit and observed_lock_sha256 must be strings")
    return {
        "id": proj["id"],
        "observed_commit": observed_commit,
        "observed_lock_sha256": observed_lock,
        "asupersync_line": proj.get("asupersync_line", ""),
        "open_ucrs": list(proj.get("open_ucrs", [])),
        "ucr_states": ucr_states,
        "ucr_details": ucr_details,
        "nested_crates": [c["crate"] for c in proj.get("nested_crates", [])],
    }


def linked_revisions(manifest: str, lock: str) -> dict[str, set[str]]:
    """The FrankenSQLite revisions that `atlasd` names, and those that Cargo resolved."""
    manifest_doc = tomllib.loads(manifest)
    dep_tables: list[dict[str, Any]] = []
    for section in ("dependencies", "build-dependencies", "dev-dependencies"):
        tbl = manifest_doc.get(section)
        if isinstance(tbl, dict):
            dep_tables.append(tbl)
    target_tbl = manifest_doc.get("target")
    if isinstance(target_tbl, dict):
        for cfg_val in target_tbl.values():
            if not isinstance(cfg_val, dict):
                continue
            for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                tbl = cfg_val.get(section)
                if isinstance(tbl, dict):
                    dep_tables.append(tbl)

    named: set[str] = set()
    for tbl in dep_tables:
        for name, spec in tbl.items():
            pkg_name = spec.get("package", name) if isinstance(spec, dict) and isinstance(spec.get("package"), str) else name
            if name.startswith("fsqlite") or pkg_name.startswith("fsqlite"):
                rev = spec.get("rev", "") if isinstance(spec, dict) and isinstance(spec.get("rev"), str) else ""
                named.add(rev)

    lock_doc = tomllib.loads(lock)
    packages = lock_doc.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock [[package]] must be a list")
    resolved: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        pname = package.get("name")
        if isinstance(pname, str) and pname.startswith("fsqlite"):
            src = package.get("source")
            rev = src.rpartition("#")[2] if isinstance(src, str) and src.startswith("git+") and "#" in src else ""
            resolved.add(rev)
    return {"named": named, "resolved": resolved}


def verified_elsewhere(pin: dict[str, Any]) -> list[str]:
    """The requests that count as verified, but not with evidence from exactly the pinned revision."""
    return [
        uid
        for uid, detail in sorted(pin["ucr_details"].items())
        if detail["state"] == "verified"
        and not (
            detail["producer_evidence"].strip()
            and detail["producer_commit"] == pin["observed_commit"]
            and detail["producer_lock_sha256"] == pin["observed_lock_sha256"]
        )
    ]


def pin_agrees(pin: dict[str, Any], linked: dict[str, set[str]]) -> bool:
    """One full revision everywhere, and every verified request verified at exactly that one."""
    commit = pin["observed_commit"]
    return (
        re.fullmatch(r"[0-9a-f]{40}", commit) is not None
        and re.fullmatch(r"[0-9a-f]{64}", pin["observed_lock_sha256"]) is not None
        and linked["named"] == {commit}
        and linked["resolved"] == {commit}
        and not verified_elsewhere(pin)
    )


def admitted_closure() -> dict[str, Any]:
    """What Cargo resolved for `atlasd`, as GOV.03 admits it (`fos-y2bn3`). Otherwise the error names the crates."""
    if CONSTELLATION_LOCK.is_symlink():
        raise ValueError(f"symlinked constellation.lock refused: {CONSTELLATION_LOCK}")
    for candidate in (ATLASD / "Cargo.toml", ATLASD / "Cargo.lock"):
        if candidate.is_symlink():
            raise ValueError(f"symlinked atlasd manifest/lock refused: {candidate}")
    lock = tomllib.loads(CONSTELLATION_LOCK.read_text(encoding="utf-8"))
    errors, closure = check_linked_closure(ATLASD / "Cargo.toml", ROOT, lock)
    if errors:
        raise ValueError("; ".join(f"{error['code']}: {error['message']}" for error in errors))
    return closure


def judge_graph(metadata: dict[str, Any], commit: str) -> tuple[list[str], dict[str, Any]]:
    """What is wrong with the packages that Cargo would build for `atlasd` on one target (`fos-y2bn3`).

    The lock file lists what any target or feature could need. This graph has the features in force, and also those
    that only the tests ask for.
    """
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    # So `pure` counts only if `atlasd` itself always asks a crate of this name for it.
    pure = any(dep["name"] == "blake3" and dep["kind"] is dep["target"] is None and not dep["optional"]
               and "pure" in dep["features"] for dep in packages[root]["dependencies"])
    ways = {root: packages[root]["name"]}
    built = [root]
    problems = []
    for one in built:
        package, features = packages[one], nodes[one]["features"]
        name, source = package["name"], package["source"] or "path"
        if name == "tokio" or name.startswith("tokio-"):
            problems.append(f"forbidden tokio dependency, {name}: {ways[one]}")
        if package["links"]:
            problems.append(f"links the library {package['links']}: {ways[one]}")
        # A build script can compile and link whatever it likes, with a tool that no list of ours has.
        script = f"{name} {package['version']}"
        known = source == CRATES_IO and script in KNOWN_BUILD_SCRIPTS
        if any("custom-build" in target["kind"] for target in package["targets"]) and not known:
            problems.append(f"has a build script that is not known, {script} ({source}): {ways[one]}")
        if name.startswith("fsqlite") and not (source.startswith("git+") and source.endswith(f"#{commit}")):
            problems.append(f"another FrankenSQLite, {source}: {ways[one]}")
        for dep in nodes[one]["deps"]:
            dep_kinds = dep.get("dep_kinds") or []
            if dep_kinds and all(kind.get("kind") == "dev" for kind in dep_kinds):
                continue
            tool = packages[dep["pkg"]]["name"]
            way = f"{ways[one]} -> {tool}"
            # With `pure` the build script of BLAKE3 links nothing that it compiled.
            if tool in C_BUILD_TOOLS and not (name == "blake3" and "pure" in features and pure):
                problems.append(f"needs a C compiler: {way}")
            if dep["pkg"] not in ways:
                ways[dep["pkg"]] = way
                built.append(dep["pkg"])
    listed = sorted([packages[i]["name"], packages[i]["version"], packages[i]["source"], nodes[i]["features"]] for i in built)
    return problems, {
        "packages": len(built),
        "sha256": hashlib.sha256(json.dumps(listed).encode()).hexdigest(),
        "frankensqlite_features": {name: features for name, _, _, features in listed if name.startswith("fsqlite")},
    }


def resolved_graphs(atlasd: Path = ATLASD) -> dict[str, Any]:
    """The graph for each target. Raises if one is refused, and names the way to each crate that is to blame."""
    commit = load_frankensqlite_pin(CONSTELLATION_LOCK)["observed_commit"]
    if re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        raise ValueError(f"invalid frankensqlite commit in constellation.lock: {commit!r}")
    for candidate in (atlasd / "Cargo.toml", atlasd / "Cargo.lock"):
        if candidate.is_symlink():
            raise ValueError(f"symlinked atlasd manifest/lock refused: {candidate}")

    def graph(target: str) -> tuple[list[str], dict[str, Any]]:
        command = ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", target]
        try:
            done = subprocess.run(
                [*command, "--manifest-path", str(atlasd / "Cargo.toml")], capture_output=True, check=False, timeout=240
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise GraphMissingError(f"cargo metadata for {target}: {exc}") from exc
        if done.returncode != 0:
            why = done.stderr.decode("utf-8", errors="replace")[-600:]
            if "because --locked was passed" in why:
                raise ValueError(f"Cargo.lock does not fit the manifests: {why}")
            raise GraphMissingError(f"cargo metadata for {target} ended with {done.returncode}: {why}")
        metadata = _strict_json_loads(done.stdout)
        if not isinstance(metadata, dict):
            raise ValueError(f"cargo metadata for {target} emitted non-object JSON")
        return judge_graph(metadata, commit)

    with ThreadPoolExecutor(max_workers=len(TARGETS)) as pool:
        judged = dict(zip(TARGETS, pool.map(graph, TARGETS)))
    if refused := [f"{target}: {problem}" for target, (problems, _) in judged.items() for problem in problems]:
        raise ValueError("; ".join(refused))
    return {target: summary for target, (_, summary) in judged.items()}


def durable_ucr_check_verdict(ucr_state: str, consumer_linked_passed: bool = False) -> str:
    """Map upstream UCR state to a consumer durable check verdict under C5.

    A verified upstream producer never grants consumer-side durable pass credit:
    while the UCR is open the verdict is `blocked_upstream_ucr`; once verified,
    it remains `did_not_run` until a linked consumer run actually executes.
    """
    if ucr_state == "open":
        return "blocked_upstream_ucr"
    if ucr_state == "verified":
        return "passed" if consumer_linked_passed is True else "did_not_run"
    return "did_not_run"


# --- The engine and the oracle --------------------------------------------------------------------


def engine(run: str, **payload: Any) -> dict[str, Any]:
    """One run of `atlasd`, on the real FrankenSQLite."""
    path = os.environ.get("FOS_ATLASD", "")
    try:
        done = subprocess.run(
            [path, "sta02", run],
            input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            capture_output=True,
            check=False,
            timeout=240,
        )
    except OSError as exc:
        raise EngineMissingError(f"FOS_ATLASD names no program that runs here: {path!r}: {exc}") from exc
    if done.returncode != 0:
        why = done.stderr.decode("utf-8", errors="replace")[-600:]
        raise ValueError(f"atlasd sta02 {run} ended with {done.returncode}: {why}")
    parsed = _strict_json_loads(done.stdout)
    if not isinstance(parsed, dict):
        raise ValueError(f"atlasd sta02 {run} emitted non-object JSON: {type(parsed).__name__}")
    return parsed


def compute_witness_chain_hash(events: list[Record] | tuple[Record, ...]) -> str:
    h = "0" * 64
    for ev in events:
        text = json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        h = hashlib.sha256(f"FOS-STA02-W1\0{h}\0{text}".encode("utf-8")).hexdigest()
    return "sha256:" + h


def stock(statements: list[Any], upto: int | None = None) -> sqlite3.Connection:
    """Stock SQLite after the same statements, as far as the prefix `upto` if one is given."""
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.executescript((ATLASD / "src" / "schema.sql").read_text(encoding="utf-8"))
    genesis = "sha256:" + "0" * 64
    conn.execute("INSERT INTO witness_meta VALUES (1, 0, ?, 1)", (genesis,))
    for sql, params in statements if upto != 0 else []:
        conn.execute(sql, params)
        if upto is not None and "witness_meta" in sql and params[0] == upto:
            break
    return conn


def value(cell: Any) -> Any:
    """A value of a report: fractions and bytes come as hexadecimal."""
    if isinstance(cell, dict):
        if set(cell) == {"real"} and isinstance(cell["real"], str):
            raw = bytes.fromhex(cell["real"])
            if len(raw) != 8:
                raise ValueError(f"malformed real hex cell length {len(raw)}")
            return struct.unpack(">d", raw)[0]
        if set(cell) == {"blob"} and isinstance(cell["blob"], str):
            return bytes.fromhex(cell["blob"])
        raise ValueError(f"malformed typed cell: {cell!r}")
    return cell


def table(answer: Any) -> Rows:
    """The rows of an answer. An error becomes a row that no query gives."""
    if isinstance(answer, dict):
        return [("engine error", answer.get("error", answer))]
    if not isinstance(answer, list):
        return [("engine error", f"malformed answer: {answer!r}")]
    rows: Rows = []
    for row in answer:
        if not isinstance(row, (list, tuple)):
            return [("engine error", f"malformed row: {row!r}")]
        rows.append(tuple(value(cell) for cell in row))
    return rows


def typed(rows: Rows) -> list[Any]:
    """Rows that differ if the types do: 1 and 1.0 are equal in Python and not in SQL."""
    return [[(type(cell).__name__, cell) for cell in row] for row in rows]


def digest(conn: sqlite3.Connection) -> str:
    """The digest of `Store::digest` in `atlasd`, from stock SQLite."""
    h = hashlib.sha256()
    for name, key in (("witness_meta", "singleton"), ("principals", "id, valid_from_seq"), ("leases", "id, valid_from_seq")):
        h.update(f"{name}\n".encode())
        for row in conn.execute(f"SELECT * FROM {name} ORDER BY {key}"):
            for cell in row:
                kind, data = {
                    type(None): lambda _: ("n", b""),
                    int: lambda c: ("i", str(c).encode()),
                    float: lambda c: ("r", struct.pack(">d", c).hex().encode()),
                    str: lambda c: ("t", c.encode()),
                    bytes: lambda c: ("b", c),
                }[type(cell)](cell)
                h.update(f"{kind}{len(data)}:".encode() + data)
            h.update(b"\n")
    return "sha256:" + h.hexdigest()


def first_difference(queries: list[str], conn: sqlite3.Connection, answers: list[Any]) -> str | None:
    """The first query that the engine and stock SQLite answer differently."""
    if len(queries) != len(answers):
        return f"{len(answers)} answers to {len(queries)} queries"
    for sql, answer in zip(queries, answers):
        want, got = conn.execute(sql).fetchall(), table(answer)
        if "ORDER BY" not in sql:
            want, got = sorted(want, key=repr), sorted(got, key=repr)
        if typed(want) != typed(got):
            return f"{sql}: stock {want[:3]!r}, FrankenSQLite {got[:3]!r}"
    return None


def reference(events: list[Record] | tuple[Record, ...]) -> dict[str, Rows]:
    """The catalogue from a model without any SQL."""
    principals: list[Record] = []
    leases: list[Record] = []
    for ev in events:
        seq = ev["seq"]
        rows = principals if ev["kind"] == "principal.upsert" else leases
        for row in rows:
            if row["id"] == ev["id"] and row["to"] is None:
                row["to"] = seq
        if ev["kind"] != "lease.revoke":
            rows.append(dict(ev, **{"from": seq, "to": None}))
    counts: dict[str, int] = {}
    for row in leases:
        counts[row["holder"]] = counts.get(row["holder"], 0) + 1
    now = [row for row in leases if row["to"] is None]
    then = [row for row in leases if row["from"] <= 3 and (row["to"] is None or row["to"] > 3)]
    by_id = lambda row: row["id"].encode()  # noqa: E731
    return {
        "meta": [(len(events), compute_witness_chain_hash(events), 1)],
        "active_principals": [
            (p["id"], p["pkind"], p["name"], p["state"]) for p in sorted(principals, key=by_id) if p["to"] is None
        ],
        "live_leases_now": [(l["id"], l["path"], l["holder"], l["fence_token"]) for l in sorted(now, key=by_id)],
        "leases_as_of_seq3": [(l["id"], l["holder"], l["fence_token"]) for l in sorted(then, key=by_id)],
        "lease_count_by_holder": sorted(counts.items(), key=lambda item: item[0].encode()),
    }


# --- Generated input ------------------------------------------------------------------------------

NAMES = ("alpha", "Beta", "gamma'); --", 'say "hi"', "100% sure_", "naïve Δοκιμή", "🦀 crab", "", " padded ", "x" * 300, "0", "1e3")
STATES = ("active", "suspended", "ACTIVE", "retired")
PATHS = ("crates/sched/src/lib.rs", "crates/a_b/%.rs", "docs/ÜBER.md", "", "a/b/c")


def generated_events(seed: int, count: int) -> list[Record]:
    """A Witness of `count` records. Identifiers come back often, so that rows get replaced."""
    rng = random.Random(seed)
    events: list[Record] = []
    for seq in range(1, count + 1):
        kind = rng.choice(("principal.upsert", "lease.grant", "lease.grant", "lease.revoke"))
        ev: Record = {"seq": seq, "kind": kind}
        if kind == "principal.upsert":
            ev.update(id=f"p-{rng.randrange(12)}", pkind=rng.choice(("agent", "human", "service")))
            ev.update(name=rng.choice(NAMES), state=rng.choice(STATES))
        else:
            ev["id"] = f"l-{rng.randrange(20)}"
        if kind == "lease.grant":
            ev.update(path=rng.choice(PATHS), holder=f"p-{rng.randrange(12)}")
            ev["fence_token"] = rng.choice((0, 1, seq, -seq, 2**31, 2**53 + 1, -(2**53)))
        events.append(ev)
    return events


def generated_queries(seed: int, count: int, head: int) -> list[str]:
    """Queries from the part of SQL that Atlas admits: one SELECT over its own tables."""
    rng = random.Random(seed)
    columns = {
        "principals": (("id", "kind", "name", "state"), ("valid_from_seq", "valid_to_seq")),
        "leases": (("id", "path", "holder", "state"), ("fence_token", "valid_from_seq", "valid_to_seq")),
    }

    def literal(text: str) -> str:
        return "'" + text.replace("'", "''") + "'"

    def predicate(name: str, table_name: str, depth: int = 0) -> str:
        texts, numbers = columns[table_name]
        t, n = f"{name}.{rng.choice(texts)}", f"{name}.{rng.choice(numbers)}"
        seq = rng.randrange(-2, head + 3)
        forms = [
            f"{n} {rng.choice(('<', '<=', '=', '<>', '>=', '>'))} {seq}",
            f"{n} IS {rng.choice(('', 'NOT '))}NULL",
            f"{n} {rng.choice(('', 'NOT '))}BETWEEN {seq} AND {seq + rng.randrange(40)}",
            f"{t} = {literal(rng.choice(NAMES + STATES + PATHS))}",
            f"{t} LIKE {literal(rng.choice(('%a%', 'a%', '%_e%', '%', '', 'ACT%', 'p-1_', '%ü%', '%🦀%')))}",
            f"{t} IN ({', '.join(literal(rng.choice(NAMES + STATES)) for _ in range(rng.randrange(1, 4)))})",
            f"length({t}) % 3 = {rng.randrange(3)}",
            f"{name}.id IN (SELECT holder FROM leases WHERE fence_token > {seq})",
            f"EXISTS (SELECT 1 FROM principals AS e WHERE e.id = {name}.id AND e.valid_to_seq IS NULL)",
        ]
        text = rng.choice(forms)
        if depth < 2 and rng.random() < 0.5:
            text = f"({text} {rng.choice(('AND', 'OR'))} {predicate(name, table_name, depth + 1)})"
        return f"NOT ({text})" if rng.random() < 0.15 else text

    queries = []
    for _ in range(count):
        table_name = rng.choice(tuple(columns))
        texts, numbers = columns[table_name]
        where = predicate("a", table_name)
        t, n = f"a.{rng.choice(texts)}", f"a.{rng.choice(numbers)}"
        shape = rng.randrange(7)
        if shape == 0:
            fields = ", ".join(f"a.{c}" for c in rng.sample(texts + numbers, 3))
            queries.append(f"SELECT {fields} FROM {table_name} AS a WHERE {where} ORDER BY a.id, a.valid_from_seq LIMIT {rng.randrange(1, 40)} OFFSET {rng.randrange(4)}")
        elif shape == 1:
            queries.append(f"SELECT {t}, COUNT(*), COUNT({n}), MIN({n}), MAX({n}), AVG(a.valid_from_seq) FROM {table_name} AS a WHERE {where} GROUP BY {t} HAVING COUNT(*) > {rng.randrange(3)} ORDER BY {t}")
        elif shape == 2:
            join = rng.choice(("JOIN", "LEFT JOIN"))
            queries.append(f"SELECT a.id, a.valid_from_seq, p.name, p.valid_from_seq FROM leases AS a {join} principals AS p ON p.id = a.holder AND p.valid_to_seq IS NULL WHERE {predicate('a', 'leases')} ORDER BY a.id, a.valid_from_seq")
        elif shape == 3:
            queries.append(f"SELECT DISTINCT {t}, {n} IS NULL FROM {table_name} AS a WHERE {where}")
        elif shape == 4:
            queries.append(f"SELECT a.id FROM principals AS a WHERE {predicate('a', 'principals')} {rng.choice(('UNION', 'UNION ALL', 'EXCEPT', 'INTERSECT'))} SELECT a.holder FROM leases AS a WHERE {predicate('a', 'leases')}")
        elif shape == 5:
            queries.append(f"WITH live AS (SELECT * FROM leases WHERE valid_to_seq IS NULL) SELECT upper(a.id) || '/' || coalesce(a.holder, '-'), CASE WHEN a.fence_token < 0 THEN 'low' WHEN a.fence_token = 0 THEN 'none' ELSE typeof(a.fence_token) END FROM live AS a WHERE {predicate('a', 'leases')}")
        else:
            queries.append(f"SELECT {t}, a.valid_from_seq, ROW_NUMBER() OVER (PARTITION BY {t} ORDER BY a.valid_from_seq) FROM {table_name} AS a WHERE {where}")
    return queries


# --- The choice of the profile --------------------------------------------------------------------


def select_storage_profile(verdicts: dict[str, str], memory_profile_passed: bool) -> dict[str, Any]:
    """Select Atlas storage profile strictly per §20.2.

    Durable file storage requires ALL SIX checks == 'passed'. Otherwise, if the
    tested memory profile passes, select `memory_fallback_checkpoint_replay`;
    if neither passes, fail closed (`unqualified_refused`).

    A failed check rejects both profiles, except the crash campaign: only a
    file can be left behind by a crash, so its failure rejects only the file.
    """
    crash_check = "check_3_crash_campaign_ucr06"
    required_checks = (
        "check_1_ucr07_lost_update",
        "check_2_sql_differential",
        crash_check,
        "check_4_single_writer_concurrent_readers",
        "check_5_rebuild_digest_equality",
        "check_6_pl_atlas_thresholds",
    )
    if not isinstance(verdicts, dict) or type(memory_profile_passed) is not bool:
        return {
            "selected_profile": "unqualified_refused",
            "durable_file_admitted": False,
            "reason": "MALFORMED_VERDICTS",
        }
    missing = [k for k in required_checks if k not in verdicts]
    if missing:
        return {
            "selected_profile": "unqualified_refused",
            "durable_file_admitted": False,
            "reason": f"MISSING_VERDICT:{missing[0]}",
        }
    extra = [k for k in verdicts if k not in required_checks]
    if extra:
        return {
            "selected_profile": "unqualified_refused",
            "durable_file_admitted": False,
            "reason": f"UNEXPECTED_VERDICT:{extra[0]}",
        }
    for k in required_checks:
        val = verdicts[k]
        if not isinstance(val, str) or val not in ALLOWED_CHECK_VERDICTS:
            return {
                "selected_profile": "unqualified_refused",
                "durable_file_admitted": False,
                "reason": f"INVALID_VERDICT:{k}",
            }
    failed = [k for k in required_checks if verdicts[k] == "failed" and k != crash_check]
    if failed:
        return {
            "selected_profile": "unqualified_refused",
            "durable_file_admitted": False,
            "reason": f"DURABLE_CHECK_FAILED:{failed[0]}",
        }
    if not memory_profile_passed:
        return {
            "selected_profile": "unqualified_refused",
            "durable_file_admitted": False,
            "reason": "MEMORY_PROFILE_FAILED",
        }
    if all(verdicts[k] == "passed" for k in required_checks):
        return {
            "selected_profile": "durable_frankensqlite_file",
            "durable_file_admitted": True,
            "reason": "ALL_SIX_DURABLE_CHECKS_PASSED",
        }
    lost = verdicts[crash_check] == "failed"
    return {
        "selected_profile": "memory_fallback_checkpoint_replay",
        "durable_file_admitted": False,
        "reason": ("CRASH_CAMPAIGN_FAILED" if lost else "DURABLE_UCRS_OPEN") + "_USING_TESTED_MEMORY_PROFILE",
    }


# --- The judges: each returns what is wrong, or None ----------------------------------------------


def judge_settings(report: dict[str, Any]) -> str | None:
    settings = report.get("settings")
    if not isinstance(settings, dict) or not settings:
        return f"settings missing or empty: {settings!r}"
    wrong = {
        name: pair
        for name, pair in settings.items()
        if not (
            isinstance(pair, list)
            and len(pair) == 2
            and type(pair[0]) is type(pair[1])
            and pair[0] == pair[1]
        )
    }
    if wrong:
        return f"settings do not read back: {wrong}"
    unknown = report.get("unknown")
    if not isinstance(unknown, str) or "nonexistent_magic_pragma" not in unknown:
        return f"an unknown PRAGMA was not refused: {unknown!r}"
    return None


def judge_replay(events: list[Record] | tuple[Record, ...], queries: list[str], report: dict[str, Any]) -> str | None:
    cut = report.get("cut")
    if not _is_cut(cut) or cut != [len(events), compute_witness_chain_hash(events)]:
        return f"the copy ends at {cut}"
    if report.get("integrity") != "ok":
        return f"FrankenSQLite's integrity check: {report.get('integrity')}"
    conn = stock(report["statements"])
    try:
        if report.get("digest") != digest(conn):
            return f"digest {report.get('digest')}, stock SQLite has {digest(conn)}"
        return first_difference(queries, conn, report["answers"])
    finally:
        conn.close()


def judge_writers(prefix: list[Record], rivals: list[list[Record]], report: dict[str, Any], wanted: list[str]) -> str | None:
    """Only the first writer takes effect; the others are told, and change nothing."""
    outcomes = report.get("outcomes")
    if not isinstance(outcomes, list) or not all(isinstance(o, dict) for o in outcomes):
        return f"malformed outcomes: {outcomes!r}"
    if [o.get("outcome") for o in outcomes] != ["applied"] + ["gap"] * (len(rivals) - 1):
        return f"outcomes {[o.get('outcome') for o in outcomes]}"
    first = prefix + rivals[0]
    head = [len(first), compute_witness_chain_hash(first)]
    for outcome in outcomes:
        cut = outcome.get("cut")
        if not _is_cut(cut) or cut != head or outcome.get("digest") != wanted[0]:
            return f"after the first writer the copy changed to {cut}"
    return None


def judge_crashes(statements: list[Any], cuts: dict[int, str], report: dict[str, Any]) -> str | None:
    """Every copy that a crash left opens, is sound, and is the projection of the prefix it names."""
    wanted = {}
    for seq in cuts:
        conn = stock(statements, upto=seq)
        wanted[seq] = digest(conn)
        conn.close()
    head = max(cuts)

    def fault(found: dict[str, Any]) -> str | None:
        if not isinstance(found, dict):
            return f"malformed crash run: {found!r}"
        failures = found.get("failures")
        copies = found.get("copies")
        ends_list = found.get("ends")
        if not isinstance(failures, list) or not isinstance(copies, list) or not isinstance(ends_list, list):
            return "malformed crash run arrays"
        if failures:
            return f"{len(failures)} copies could not be used, first after {failures[0]}"
        for entry in copies + ends_list:
            if not isinstance(entry, list) or len(entry) != 3:
                return f"malformed crash copy entry: {entry!r}"
            cut_pair, content, times = entry
            if not _is_cut(cut_pair) or type(times) is not int or times < 1:
                return f"a copy has malformed cut or count: {entry!r}"
            seq, chain = cut_pair
            if cuts.get(seq) != chain or wanted[seq] != content:
                return f"a copy says it holds {seq} and does not"
        if not ends_list or any(
            not (isinstance(entry, list) and len(entry) == 3 and _is_cut(entry[0]) and entry[0][0] == head)
            for entry in ends_list
        ):
            return "a copy did not get to the end from where it was"
        return None

    runs = report.get("runs")
    if not isinstance(runs, dict) or set(runs) != {"lost", "kept", "torn", "lying", "failing"}:
        return f"runs {sorted(runs) if isinstance(runs, dict) else runs!r}"
    for name in ("lost", "kept", "torn", "failing"):
        if problem := fault(runs[name]):
            return f"{name}: {problem}"
        if len(runs[name]["copies"]) < 3:
            return f"{name}: only {len(runs[name]['copies'])} different prefixes were left, too few to say anything"
    # Without a power cut, or if everything reached the disk, no batch may be missing.
    for name in ("kept", "failing"):
        short = runs[name].get("short")
        if type(short) is not int or short != 0:
            return f"{name}: {short!r} copies lack a batch that was reported as applied"
    refused = runs["failing"].get("refused")
    if type(refused) is not int or refused <= 0:
        return "no failed disk operation was reported to the projector"
    if fault(runs["lying"]) is None:
        return "a disk that ignores syncs went unnoticed, so this campaign finds nothing"
    return None


def judge_interrupt(statements: list[Any], events: list[Record], batch: int, report: dict[str, Any]) -> str | None:
    """Wherever the batch was cancelled the copy is as before, and says that it lacks the head."""
    before = (len(events) - 1) // batch * batch
    cut = [before, compute_witness_chain_hash(events[:before])]
    old, new = stock(statements, upto=before), stock(statements)
    want_old, want_new = digest(old), digest(new)
    old.close()
    new.close()
    if not _is_cut(report.get("from")) or report["from"] != cut or report.get("before") != want_old:
        return f"the last batch starts at {report.get('from')}, not {cut}"
    # The statements after the record of the prefix before it, and BEGIN and COMMIT.
    records = [n for n, (sql, _) in enumerate(statements) if "witness_meta" in sql]
    due = len(statements) - (records[-2] + 1 if before else 0) + 2
    stops = report.get("stops")
    if not isinstance(stops, list) or len(stops) != due:
        return f"{len(stops) if isinstance(stops, list) else stops!r} statements of {due} were interrupted"
    expected_stop = {"sent": True, "outcome": "cancelled", "cut": cut, "digest": want_old, "head": "behind"}
    for n, stop in enumerate(stops):
        if (
            not isinstance(stop, dict)
            or stop.get("sent") is not True
            or not _is_cut(stop.get("cut"))
            or stop != expected_stop
        ):
            return f"cancelled at statement {n}: {stop}"
    if (
        not _is_cut(report.get("cut"))
        or report["cut"] != [len(events), compute_witness_chain_hash(events)]
        or report.get("digest") != want_new
    ):
        return f"the finished copy holds {report.get('cut')}"
    return None


def judge_readers(statements: list[Any], cuts: dict[int, str], report: dict[str, Any]) -> str | None:
    """Every answer is that of the prefix the reader asked for, or an error."""
    seen_list = report.get("seen")
    if not isinstance(seen_list, list):
        return f"malformed readers report: {seen_list!r}"
    answered = set()
    for seen in seen_list:
        if not isinstance(seen, dict) or not _is_cut(seen.get("cut")):
            return f"malformed reader entry: {seen!r}"
        seq, chain = seen["cut"]
        if cuts.get(seq) != chain:
            return f"a reader was offered the prefix {seq}, which does not end a batch"
        if seen.get("answer") is None:
            continue
        conn = stock(statements, upto=seq)
        want = conn.execute(SUMMARY).fetchall()
        conn.close()
        if typed(want) != typed(table(seen["answer"])):
            return f"at {seq} a reader saw {table(seen['answer'])}, not {want}"
        answered.add(seq)
    if max(cuts) not in answered:
        return "no reader saw the end"
    if len(answered) < 3:
        return f"readers got answers at {len(answered)} prefixes, too few to say anything"
    return None


# --- The cases ------------------------------------------------------------------------------------


def replay(events: list[Record] | tuple[Record, ...], batch: int, queries: list[str]) -> dict[str, Any]:
    return engine("project", records=list(events), batch=batch, queries=queries)


def ends(events: list[Record], batch: int) -> dict[int, str]:
    """The prefixes that end with a batch, and their chain hashes."""
    seqs = sorted({0, len(events), *range(0, len(events), batch)})
    return {seq: compute_witness_chain_hash(events[:seq]) for seq in seqs}


def case_pin() -> dict[str, Any]:
    pin = load_frankensqlite_pin()
    for candidate in (ATLASD / "Cargo.toml", ATLASD / "Cargo.lock"):
        if candidate.is_symlink():
            raise ValueError(f"symlinked atlasd manifest/lock refused: {candidate}")
    linked = linked_revisions(
        (ATLASD / "Cargo.toml").read_text(encoding="utf-8"), (ATLASD / "Cargo.lock").read_text(encoding="utf-8")
    )
    other = {"named": linked["named"], "resolved": {"0" * 40}}
    report = engine("settings")
    problem = judge_settings(report)
    if problem is None and not pin_agrees(pin, linked):
        problem = (
            f"constellation.lock pins {pin['observed_commit']}, atlasd links {linked}, "
            f"verified at another revision: {verified_elsewhere(pin)}"
        )
    silent = dict(report, unknown=None)
    return {
        "unit": "fos-q8ii",
        "embedding": "Hosted",
        "problem": problem,
        "controls": {"another_revision": not pin_agrees(pin, other), "silent_pragma": judge_settings(silent) is not None},
        "pin": pin,
        "settings": report["settings"],
        "refusal": report["unknown"],
    }


def case_sql() -> dict[str, Any]:
    catalogue = list(CATALOGUE.values())
    frozen = replay(FROZEN_WITNESS_EVENTS, 2, catalogue)
    problem = judge_replay(FROZEN_WITNESS_EVENTS, catalogue, frozen)
    if problem is None:
        got = dict(zip(CATALOGUE, map(table, frozen["answers"])))
        want = reference(FROZEN_WITNESS_EVENTS)
        problem = None if got == want else f"the model gives {want}, FrankenSQLite {got}"
    events = generated_events(seed=20261222, count=600)
    queries = catalogue + generated_queries(seed=20261222, count=400, head=len(events))
    long = replay(events, 16, queries)
    if problem is None:
        problem = judge_replay(events, queries, long)
    got = dict(zip(CATALOGUE, map(table, long["answers"])))
    if problem is None and got != reference(events):
        problem = "the model disagrees with FrankenSQLite on the generated Witness"
    wrong_row = dict(frozen, answers=[*frozen["answers"][:2], [["l-2", "crates/sched/src/lib.rs", "p-beta", 999]], *frozen["answers"][3:]])
    lost = dict(frozen, statements=frozen["statements"][:1] + frozen["statements"][2:])
    return {
        "unit": "fos-hjhv",
        "embedding": "Hosted",
        "problem": problem,
        "controls": {
            "wrong_row": judge_replay(FROZEN_WITNESS_EVENTS, catalogue, wrong_row) is not None,
            "lost_statement": judge_replay(FROZEN_WITNESS_EVENTS, catalogue, lost) is not None,
        },
        "records": [len(FROZEN_WITNESS_EVENTS), len(events)],
        "queries": len(catalogue) + len(queries),
        "queries_with_rows": sum(bool(table(answer)) for answer in long["answers"]),
        "digests": [frozen["digest"], long["digest"]],
    }


def case_writers() -> dict[str, Any]:
    prefix = generated_events(seed=7, count=20)
    rivals = []
    for seed in (8, 9, 10):
        # Another history of the same length after the same prefix.
        rivals.append(generated_events(seed=seed, count=26)[20:])
    report = engine("writers", records=prefix, rivals=rivals)
    alone = [replay(prefix + rival, 64, [])["digest"] for rival in rivals]
    problem = judge_writers(prefix, rivals, report, alone)
    # The same writers on a database that nobody fences: the later one adds its rows to the first's.
    conn = stock([])
    for rival in rivals[:2]:
        for sql, params in replay(prefix + rival, 64, [])["statements"]:
            conn.execute(sql.replace("INSERT INTO", "INSERT OR REPLACE INTO"), params)
    unfenced = digest(conn)
    conn.close()
    broken = dict(report, outcomes=[dict(o, outcome="applied") for o in report["outcomes"]])
    return {
        "unit": "fos-jg5o",
        "embedding": "Hosted",
        "problem": problem,
        "controls": {
            "without_the_fence_the_result_is_no_ones": unfenced not in alone and len(set(alone)) == 3,
            "a_second_writer_that_takes_effect": judge_writers(prefix, rivals, broken, alone) is not None,
        },
        "outcomes": [o["outcome"] for o in report["outcomes"]],
        "digest": report["outcomes"][-1]["digest"],
    }


def crash_campaign() -> tuple[list[Any], dict[int, str], dict[str, Any]]:
    events = generated_events(seed=11, count=60)
    batch = 3
    report = engine("crash", records=events, batch=batch, faults=48)
    return replay(events, batch, [])["statements"], ends(events, batch), report


def case_crashes() -> dict[str, Any]:
    statements, cuts, report = crash_campaign()
    problem = judge_crashes(statements, cuts, report)
    blind = copy.deepcopy(report)
    blind["runs"]["lying"] = blind["runs"]["kept"]
    wrong = copy.deepcopy(report)
    wrong["runs"]["torn"]["copies"][-1][1] = "sha256:" + "0" * 64
    return {
        "unit": "fos-71rx",
        "embedding": "Simulated",
        "problem": problem,
        "controls": {
            "a_disk_that_ignores_syncs": judge_crashes(statements, cuts, blind) is not None,
            "a_copy_with_other_rows": judge_crashes(statements, cuts, wrong) is not None,
        },
        "operations": report["operations"],
        # Every crash, so also those that left no copy to use.
        "crashes": {name: sum(times for _, _, times in run["copies"]) + len(run["failures"])
                    for name, run in report["runs"].items()},
        "prefixes_left": {name: len(run["copies"]) for name, run in report["runs"].items()},
        "failures": {name: len(run["failures"]) for name, run in report["runs"].items()},
        "first_failures_on_a_lying_disk": report["runs"]["lying"]["failures"][:2],
    }


def case_memory_profile() -> dict[str, Any]:
    pin = load_frankensqlite_pin()
    events = generated_events(seed=13, count=400)
    problems: dict[str, str | None] = {}
    whole = replay(events, 1, [SUMMARY])
    problems["sql"] = judge_replay(events, [SUMMARY], whole)

    # Check 5: other batches, and a second start from nothing, give the same copy.
    rebuilt = {batch: replay(events, batch, [])["digest"] for batch in (1, 7, 64, len(events))}
    different = {batch: d for batch, d in rebuilt.items() if d != whole["digest"]}
    problems["rebuild"] = f"another digest with batches of {sorted(different)}" if different else None

    # A restore that is cancelled anywhere leaves a copy that does not answer for the head.
    short = events[:43]
    batch = 10
    statements = replay(short, batch, [])["statements"]
    stopped = engine("interrupt", records=short, batch=batch)
    problems["interrupted_restore"] = judge_interrupt(statements, short, batch, stopped)

    # Check 4, on threads, so that the order differs from run to run.
    sampled = []
    readers = None
    for copies, count, size in ((1, 4, 2), (2, 8, 5), (3, 6, 9), (4, 4, 23)):
        report = engine("readers", records=events, batch=size, copies=copies, readers=count, queries=[SUMMARY])
        by_batch = replay(events, size, [])["statements"]
        readers = readers or judge_readers(by_batch, ends(events, size), report)
        answers = sum(seen["times"] for seen in report["seen"] if seen["answer"] is not None)
        refusals = sum(seen["times"] for seen in report["seen"] if seen["answer"] is None)
        sampled.append({"copies": copies, "readers": count, "answers": answers, "refusals": refusals})
        last = (by_batch, ends(events, size), report)
    problems["readers"] = readers

    half = copy.deepcopy(last[2])
    for seen in half["seen"]:
        if seen["answer"]:
            seen["answer"][0][6] += 1
    leftover = copy.deepcopy(stopped)
    leftover["stops"][-1]["digest"] = leftover["digest"]

    memory_ok = not any(problems.values())
    # A campaign that finds something settles check 3. One that finds nothing does not: its disk is
    # simulated, and the check is about the storage that Atlas will use.
    crashes = judge_crashes(*crash_campaign())
    verdicts = {
        "check_1_ucr07_lost_update": durable_ucr_check_verdict(pin["ucr_states"]["UCR-07"]),
        "check_2_sql_differential": "did_not_run",
        "check_3_crash_campaign_ucr06": "failed" if crashes else durable_ucr_check_verdict(pin["ucr_states"]["UCR-06"]),
        "check_4_single_writer_concurrent_readers": "did_not_run",
        "check_5_rebuild_digest_equality": "did_not_run",
        "check_6_pl_atlas_thresholds": "did_not_run",
    }
    selection = select_storage_profile(verdicts, memory_profile_passed=memory_ok)
    lacking = {name: verdict for name, verdict in verdicts.items() if "check_6" not in name}
    return {
        "unit": "fos-mx60",
        "embedding": "Hosted",
        "problem": next((f"{name}: {why}" for name, why in problems.items() if why), None),
        "controls": {
            "half_a_batch": judge_readers(last[0], last[1], half) is not None,
            "a_cancelled_batch_that_stays": judge_interrupt(statements, short, batch, leftover) is not None,
            "a_missing_verdict": select_storage_profile(lacking, True)["selected_profile"] == "unqualified_refused",
        },
        "memory_profile": {name: "failed" if why else "passed" for name, why in problems.items()},
        "digest": whole["digest"],
        "interrupted_at": len(stopped["stops"]),
        "six_durable_verdicts": verdicts,
        "crash_campaign": crashes,
        "profile_selection": selection,
        "sampled": sampled,
    }


CASES = {
    "fos-q8ii-pin-closure-and-pragma-readback": case_pin,
    "fos-hjhv-sql-differential-and-corruption-detection": case_sql,
    "fos-jg5o-lost-update-reproduced-vs-single-writer-fenced": case_writers,
    "fos-71rx-pager-vfs-fault-and-ahead-of-witness-rebuild": case_crashes,
    "fos-mx60-memory-profile-interrupted-restore-and-profile-selection": case_memory_profile,
}


def run_frozen_case(case_id: str) -> dict[str, Any]:
    """A case matches if nothing is wrong and every planted fault was noticed."""
    if case_id not in CASES:
        raise UnknownCaseError(f"unknown STA.02 frozen case `{case_id}`")
    closure = admitted_closure()
    result = CASES[case_id]()
    matched = result["problem"] is None and all(result["controls"].values()) and bool(result["controls"])
    return {"case": case_id, "matched": matched, "closure": closure, **result}


def main() -> int:
    parser = argparse.ArgumentParser(description="STA.02 G1 FrankenSQLite qualification lane")
    parser.add_argument("--case", required=True, help="Frozen STA.02 case ID to execute")
    parser.add_argument("--atlasd", help="The atlasd binary; the variable FOS_ATLASD does the same")
    args = parser.parse_args()
    if args.atlasd:
        os.environ["FOS_ATLASD"] = args.atlasd
    try:
        out = run_frozen_case(args.case)
    except (UnknownCaseError, EngineMissingError, GraphMissingError, FileNotFoundError) as exc:
        print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}))
        return 2
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        RecursionError,
        sqlite3.Error,
        subprocess.TimeoutExpired,
        OSError,
    ) as exc:
        print(json.dumps({"verdict": "failed", "reason": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0 if out["matched"] else 1


if __name__ == "__main__":
    sys.exit(main())
