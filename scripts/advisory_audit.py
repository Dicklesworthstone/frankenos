#!/usr/bin/env python3
"""GOV.05 G2 (`fos-accut`): nightly RustSec security advisory audit across tracked Cargo.lock files.

Compares every git-tracked `Cargo.lock` against a local checkout of the RustSec advisory database
using `cargo-audit --no-fetch --json`. Designed to run inside the nightly job (`scripts/gate_runs.py`),
not in the per-commit landing gate, because advisory databases advance over time independently of a
commit's tree.

Exit codes (C5 three-state contract):
  0  passed       — every tracked Cargo.lock audited, zero unexcused findings, zero stale/invalid exceptions
  1  failed       — one or more unexcused findings, invalid exceptions, or stale exceptions
  2  did not run  — missing tool, zero tracked locks, failed fetch, missing/invalid DB, or DB older than 7 days

Yanked and unmaintained crates are always reported clearly without failing the run.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from typing import Any

PASS, FAIL, MISSING = "passed", "failed", "did not run"
EXIT = {PASS: 0, FAIL: 1, MISSING: 2}

DEFAULT_ADVISORY_DB_URL = "https://github.com/rustsec/advisory-db.git"
MAX_DB_AGE_DAYS = 7

ADVISORY_ID_RE = re.compile(r"^RUSTSEC-\d{4}-\d{4,}$")
BEAD_ID_RE = re.compile(r"^fos-[a-z0-9]+(?:\.[a-z0-9]+)*$")
CRATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
PLACEHOLDER_REASONS = frozenset({"", "todo", "tbd", "pending", "none", "n/a", "fixme", "unknown", "placeholder"})


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = val
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r}")


def _parse_json_object(text: str) -> dict[str, Any]:
    try:
        data = json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


def _norm_crate(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(f"{path.name}.{os.getpid()}.part")
    part.write_text(json.dumps(value, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(part, path)


def _git_head_info(db_dir: Path, timeout_s: int = 30) -> tuple[dict[str, Any] | None, str | None]:
    """Read HEAD commit SHA and UTC commit date from the advisory-db git checkout."""
    if not db_dir.is_dir():
        return None, f"advisory database directory does not exist: {db_dir}"
    if not (db_dir / ".git").exists():
        return None, f"advisory database is not a git checkout: {db_dir}"
    if not (db_dir / "crates").is_dir():
        return None, f"advisory database is missing crates/ directory: {db_dir}"
    try:
        proc = subprocess.run(
            ["git", "-C", str(db_dir), "log", "-1", "--format=%H%n%ct%n%cI"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"failed to inspect advisory database git history: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:300]
        return None, f"advisory database git log failed (exit {proc.returncode}): {detail}"
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != 3:
        return None, f"unexpected git log output from advisory database: {proc.stdout[:200]!r}"
    commit, epoch_s, iso_ts = lines
    if not HEX40_RE.fullmatch(commit):
        return None, f"invalid advisory database commit hash: {commit!r}"
    try:
        epoch = int(epoch_s)
        commit_dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.UTC)
    except (ValueError, OSError, OverflowError) as exc:
        return None, f"invalid advisory database commit timestamp {epoch_s!r}: {exc}"
    return (
        {
            "commit": commit,
            "commit_epoch": epoch,
            "commit_iso": iso_ts,
            "commit_date": commit_dt.date().isoformat(),
        },
        None,
    )


def inspect_advisory_db(
    db_dir: Path,
    today: datetime.date,
    max_age_days: int = MAX_DB_AGE_DAYS,
) -> tuple[dict[str, Any] | None, str | None]:
    """Verify the advisory database exists, has a valid git commit, and is at most `max_age_days` old."""
    info, err = _git_head_info(db_dir)
    if err is not None or info is None:
        return None, err or "advisory database inspection failed"
    commit_date = datetime.date.fromisoformat(info["commit_date"])
    age_days = (today - commit_date).days
    info["age_days"] = age_days
    if age_days > max_age_days:
        return (
            info,
            f"advisory database commit {info['commit'][:12]} ({info['commit_date']}) is "
            f"{age_days} days old, exceeding the {max_age_days}-day limit",
        )
    return info, None


def fetch_advisory_db_once(
    db_dir: Path,
    db_url: str,
    today: datetime.date,
    stamp_path: Path | None = None,
    timeout_s: int = 300,
) -> tuple[dict[str, Any] | None, str | None]:
    """Fetch the RustSec advisory-db once per UTC day without destructive git resets."""
    if not db_url or not db_url.strip():
        return None, "advisory database URL is empty"
    if stamp_path is not None and stamp_path.is_file():
        try:
            kept = _parse_json_object(stamp_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            kept = {}
        if kept.get("date") == today.isoformat() and kept.get("db_url") == db_url:
            info, err = _git_head_info(db_dir)
            if err is None and info is not None and info["commit"] == kept.get("commit"):
                return {**info, "fetched": False, "reused_today": True}, None

    try:
        if (db_dir / ".git").exists():
            # Fetch from explicit URL so URL overrides (and local test origins) always apply cleanly.
            fetch = subprocess.run(
                ["git", "-C", str(db_dir), "fetch", "--quiet", "--depth=1", db_url, "HEAD"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout_s,
            )
            if fetch.returncode != 0:
                detail = (fetch.stderr or fetch.stdout).strip()[:300]
                return None, f"failed to fetch advisory database from {db_url}: {detail}"
            checkout = subprocess.run(
                ["git", "-C", str(db_dir), "checkout", "--quiet", "--detach", "FETCH_HEAD"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout_s,
            )
            if checkout.returncode != 0:
                detail = (checkout.stderr or checkout.stdout).strip()[:300]
                return None, f"failed to update advisory database checkout: {detail}"
        else:
            if db_dir.exists() and any(db_dir.iterdir()):
                return None, f"advisory database path exists and is not a git checkout: {db_dir}"
            db_dir.parent.mkdir(parents=True, exist_ok=True)
            clone = subprocess.run(
                ["git", "clone", "--quiet", "--depth=1", db_url, str(db_dir)],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout_s,
            )
            if clone.returncode != 0:
                detail = (clone.stderr or clone.stdout).strip()[:300]
                return None, f"failed to clone advisory database from {db_url}: {detail}"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"advisory database fetch error: {exc}"

    info, err = _git_head_info(db_dir)
    if err is not None or info is None:
        return None, err or "advisory database unreadable after fetch"
    if stamp_path is not None:
        _write_json_atomic(
            stamp_path,
            {
                "date": today.isoformat(),
                "db_url": db_url,
                "commit": info["commit"],
                "commit_date": info["commit_date"],
            },
        )
    return {**info, "fetched": True, "reused_today": False}, None


def tracked_lockfiles(repo: Path, timeout_s: int = 60) -> tuple[list[str] | None, str | None]:
    """Return every git-tracked Cargo.lock relative path in sorted order."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-z", "--", "Cargo.lock", "*/Cargo.lock"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"failed to list tracked Cargo.lock files: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip()[:300]
        return None, f"git ls-files failed for {repo} (exit {proc.returncode}): {detail}"
    raw_items = [item.decode("utf-8", errors="surrogateescape") for item in proc.stdout.split(b"\0") if item]
    tracked = sorted({rel for rel in raw_items if Path(rel).name == "Cargo.lock"})
    if not tracked:
        return None, "zero tracked Cargo.lock files found in repository"
    symlinks = [rel for rel in tracked if (repo / rel).is_symlink()]
    if symlinks:
        return None, f"tracked Cargo.lock file(s) are symlinks: {', '.join(symlinks)}"
    missing = [rel for rel in tracked if not (repo / rel).is_file()]
    if missing:
        return None, f"tracked Cargo.lock file(s) missing on disk: {', '.join(missing)}"
    return tracked, None


def _is_placeholder_reason(reason: str) -> bool:
    cleaned = reason.strip().lower()
    if cleaned in PLACEHOLDER_REASONS:
        return True
    return any(cleaned.startswith(prefix) for prefix in ("todo", "tbd", "pending", "fixme"))


def _validate_exception_row(
    row: Any,
    *,
    source: str,
    location: str,
    project_id: str | None = None,
    project_crates: frozenset[str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate one exception table from `registries/deps.toml` or `constellation.lock`."""
    if not isinstance(row, dict):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "message": f"{location} must be a table",
        }
    advisory_id = row.get("id")
    reason = row.get("reason")
    bead = row.get("bead")
    crate = row.get("crate")
    lock = row.get("lock")
    expires_raw = row.get("expires")

    if not isinstance(advisory_id, str) or not ADVISORY_ID_RE.fullmatch(advisory_id.strip()):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "message": f"{location} has invalid advisory id {advisory_id!r} (expected RUSTSEC-YYYY-NNNN)",
        }
    if not isinstance(reason, str) or _is_placeholder_reason(reason):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "id": advisory_id,
            "message": f"{location} ({advisory_id}) must include a concrete non-placeholder reason explaining why the vulnerable code is not reached",
        }
    if not isinstance(bead, str) or not BEAD_ID_RE.fullmatch(bead.strip()):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "id": advisory_id,
            "message": f"{location} ({advisory_id}) must name a valid tracking bead (got {bead!r})",
        }
    if crate is not None and (not isinstance(crate, str) or not CRATE_NAME_RE.fullmatch(crate.strip())):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "id": advisory_id,
            "message": f"{location} ({advisory_id}) has invalid crate name {crate!r}",
        }
    if lock is not None and (
        not isinstance(lock, str)
        or not lock.strip()
        or lock.startswith("/")
        or ".." in Path(lock).parts
        or Path(lock).name != "Cargo.lock"
    ):
        return None, {
            "code": "InvalidException",
            "source": source,
            "location": location,
            "id": advisory_id,
            "message": f"{location} ({advisory_id}) has invalid lock path {lock!r}",
        }

    expires: str | None = None
    if expires_raw is not None:
        if not isinstance(expires_raw, str):
            return None, {
                "code": "InvalidException",
                "source": source,
                "location": location,
                "id": advisory_id,
                "message": f"{location} ({advisory_id}) has non-string expires {expires_raw!r} (expected YYYY-MM-DD)",
            }
        try:
            expires = datetime.date.fromisoformat(expires_raw.strip()).isoformat()
        except ValueError:
            return None, {
                "code": "InvalidException",
                "source": source,
                "location": location,
                "id": advisory_id,
                "message": f"{location} ({advisory_id}) has invalid expires date {expires_raw!r} (expected YYYY-MM-DD)",
            }

    return (
        {
            "id": advisory_id.strip(),
            "crate": crate.strip() if isinstance(crate, str) else None,
            "lock": lock.strip() if isinstance(lock, str) else None,
            "expires": expires,
            "reason": reason.strip(),
            "bead": bead.strip(),
            "source": source,
            "location": location,
            "project": project_id,
            "project_crates": sorted(project_crates) if project_crates is not None else None,
        },
        None,
    )


def _project_crate_names(proj: dict[str, Any]) -> frozenset[str]:
    names: set[str] = set()
    pid = proj.get("id")
    if isinstance(pid, str) and pid.strip():
        names.add(_norm_crate(pid))
    for item in proj.get("nested_crates", []) or []:
        if isinstance(item, dict) and isinstance(item.get("crate"), str) and item["crate"].strip():
            names.add(_norm_crate(item["crate"]))
    for item in proj.get("aliases", []) or []:
        if not isinstance(item, dict):
            continue
        for key in ("alias", "target_crate"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                names.add(_norm_crate(val))
    return frozenset(names)


def load_exceptions(
    repo: Path,
    deps_toml: Path | None = None,
    constellation_lock: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load advisory exceptions from `registries/deps.toml` and `constellation.lock`."""
    deps_path = deps_toml if deps_toml is not None else repo / "registries" / "deps.toml"
    const_path = constellation_lock if constellation_lock is not None else repo / "constellation.lock"

    valid: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str | None, str, str | None, str | None]] = set()

    def register(exc: dict[str, Any]) -> None:
        norm_crate = _norm_crate(exc["crate"]) if exc["crate"] is not None else None
        key = (exc["source"], exc["project"], exc["id"], norm_crate, exc["lock"])
        if key in seen_keys:
            invalid.append(
                {
                    "code": "DuplicateException",
                    "source": exc["source"],
                    "location": exc["location"],
                    "id": exc["id"],
                    "message": f"duplicate advisory exception for {exc['id']} at {exc['location']}",
                }
            )
            return
        seen_keys.add(key)
        valid.append(exc)

    if deps_path.is_symlink():
        invalid.append(
            {
                "code": "MalformedExceptionsFile",
                "source": "registries/deps.toml",
                "location": str(deps_path),
                "message": f"symlink exceptions file not permitted: {deps_path}",
            }
        )
    elif deps_toml is not None and not deps_path.is_file():
        invalid.append(
            {
                "code": "MissingExceptionsFile",
                "source": "registries/deps.toml",
                "location": str(deps_path),
                "message": f"explicit deps_toml path not found: {deps_path}",
            }
        )
    elif deps_path.is_file():
        try:
            deps_data = tomllib.loads(deps_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            invalid.append(
                {
                    "code": "MalformedExceptionsFile",
                    "source": "registries/deps.toml",
                    "location": str(deps_path),
                    "message": f"failed to parse {deps_path}: {exc}",
                }
            )
        else:
            raw_list = deps_data.get("advisory_exceptions", [])
            if not isinstance(raw_list, list):
                invalid.append(
                    {
                        "code": "InvalidException",
                        "source": "registries/deps.toml",
                        "location": "registries/deps.toml:advisory_exceptions",
                        "message": "advisory_exceptions must be an array of tables",
                    }
                )
            else:
                for idx, row in enumerate(raw_list, 1):
                    parsed, err = _validate_exception_row(
                        row,
                        source="registries/deps.toml",
                        location=f"registries/deps.toml:advisory_exceptions[{idx}]",
                    )
                    if err is not None:
                        invalid.append(err)
                    elif parsed is not None:
                        register(parsed)

    if const_path.is_symlink():
        invalid.append(
            {
                "code": "MalformedExceptionsFile",
                "source": "constellation.lock",
                "location": str(const_path),
                "message": f"symlink constellation.lock not permitted: {const_path}",
            }
        )
    elif constellation_lock is not None and not const_path.is_file():
        invalid.append(
            {
                "code": "MissingExceptionsFile",
                "source": "constellation.lock",
                "location": str(const_path),
                "message": f"explicit constellation_lock path not found: {const_path}",
            }
        )
    elif const_path.is_file():
        try:
            const_data = tomllib.loads(const_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            invalid.append(
                {
                    "code": "MalformedExceptionsFile",
                    "source": "constellation.lock",
                    "location": str(const_path),
                    "message": f"failed to parse {const_path}: {exc}",
                }
            )
        else:
            raw_projects = const_data.get("project", [])
            if not isinstance(raw_projects, list):
                invalid.append(
                    {
                        "code": "InvalidException",
                        "source": "constellation.lock",
                        "location": "constellation.lock:project",
                        "message": "project must be an array of tables",
                    }
                )
            else:
                for p_idx, proj in enumerate(raw_projects, 1):
                    if not isinstance(proj, dict):
                        invalid.append(
                            {
                                "code": "InvalidException",
                                "source": "constellation.lock",
                                "location": f"constellation.lock:project[{p_idx}]",
                                "message": f"project[{p_idx}] must be a table",
                            }
                        )
                        continue
                    raw_exc = proj.get("advisory_exceptions")
                    if raw_exc is None:
                        continue
                    pid = str(proj.get("id", "<unknown>"))
                    if not isinstance(raw_exc, list):
                        invalid.append(
                            {
                                "code": "InvalidException",
                                "source": "constellation.lock",
                                "location": f"constellation.lock:project[{pid}].advisory_exceptions",
                                "message": f"project {pid!r} advisory_exceptions must be a list",
                            }
                        )
                        continue
                    proj_crates = _project_crate_names(proj)
                    for idx, row in enumerate(raw_exc, 1):
                        parsed, err = _validate_exception_row(
                            row,
                            source="constellation.lock",
                            location=f"constellation.lock:project[{pid}].advisory_exceptions[{idx}]",
                            project_id=pid,
                            project_crates=proj_crates,
                        )
                        if err is not None:
                            invalid.append(err)
                        elif parsed is not None:
                            register(parsed)

    return valid, invalid


def _lock_package_graph(
    lock_path: Path,
) -> tuple[
    dict[str, set[tuple[str, str]]] | None,
    dict[tuple[str, str], set[tuple[str, str]]] | None,
    str | None,
]:
    try:
        parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return None, None, f"failed to parse lockfile {lock_path}: {exc}"
    packages = parsed.get("package", [])
    if not isinstance(packages, list):
        return None, None, f"lockfile {lock_path} has non-list [[package]] table"
    nodes_by_name: dict[str, set[tuple[str, str]]] = {}
    raw_entries: list[tuple[tuple[str, str], list[str]]] = []
    for pkg in packages:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        norm = _norm_crate(pkg["name"])
        ver = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        node = (norm, ver)
        nodes_by_name.setdefault(norm, set()).add(node)
        raw_deps = pkg.get("dependencies")
        dep_strs = [d.strip() for d in raw_deps if isinstance(d, str) and d.strip()] if isinstance(raw_deps, list) else []
        raw_entries.append((node, dep_strs))

    deps_graph: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for node, dep_strs in raw_entries:
        edges = deps_graph.setdefault(node, set())
        for dep in dep_strs:
            parts = dep.split()
            dep_name = _norm_crate(parts[0])
            candidates = nodes_by_name.get(dep_name, set())
            if len(parts) >= 2:
                dep_ver = parts[1]
                exact = (dep_name, dep_ver)
                if exact in candidates:
                    edges.add(exact)
                    continue
            edges.update(candidates)
    return nodes_by_name, deps_graph, None


def _reachable_from(
    roots: set[tuple[str, str]],
    deps_graph: dict[tuple[str, str], set[tuple[str, str]]],
) -> set[tuple[str, str]]:
    visited: set[tuple[str, str]] = set(roots)
    stack = list(roots)
    while stack:
        cur = stack.pop()
        for nxt in deps_graph.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
    return visited


def resolve_cargo_audit(explicit: str | None = None) -> tuple[list[str] | None, str | None]:
    """Locate the `cargo-audit` executable without silently falling back."""
    if explicit:
        path = Path(explicit)
        if path.is_file() and os.access(path, os.X_OK):
            return [str(path), "audit"], None
        found = shutil.which(explicit)
        if found:
            return [found, "audit"], None
        return None, f"requested cargo-audit binary not found: {explicit}"
    direct = shutil.which("cargo-audit")
    if direct:
        return [direct, "audit"], None
    return None, "missing required tool: cargo-audit is not on PATH"


def run_cargo_audit_on_lock(
    audit_cmd: list[str],
    db_dir: Path,
    lock_path: Path,
    timeout_s: int = 120,
) -> tuple[dict[str, Any] | None, str | None]:
    """Run `cargo-audit audit --no-fetch --db <db_dir> -f <lock> --json` and parse stdout cleanly."""
    cmd = [*audit_cmd, "--no-fetch", "--db", str(db_dir), "-f", str(lock_path), "--json"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"cargo-audit failed on {lock_path}: {exc}"
    # cargo-audit exits 0 (clean) or 1 (vulnerabilities found); any other exit code is a tool error.
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout).strip()[:400]
        return None, f"cargo-audit exited {proc.returncode} on {lock_path}: {detail}"
    if not proc.stdout.strip():
        detail = proc.stderr.strip()[:400]
        return None, f"cargo-audit produced empty JSON output on {lock_path}: {detail}"
    try:
        data = _parse_json_object(proc.stdout)
    except ValueError as exc:
        detail = proc.stderr.strip()[:300]
        return None, f"invalid JSON from cargo-audit on {lock_path}: {exc} (stderr={detail!r})"
    vuln_tbl = data.get("vulnerabilities")
    if not isinstance(vuln_tbl, dict) or not isinstance(vuln_tbl.get("list"), list):
        return None, f"cargo-audit JSON missing vulnerabilities.list on {lock_path}"
    vuln_list = vuln_tbl["list"]
    if not all(isinstance(item, dict) for item in vuln_list):
        return None, f"cargo-audit JSON has non-object entry in vulnerabilities.list on {lock_path}"
    for item in vuln_list:
        adv = item.get("advisory")
        pkg = item.get("package")
        versions = item.get("versions")
        if not isinstance(adv, dict) or not isinstance(adv.get("id"), str) or not adv["id"].strip():
            return None, f"cargo-audit JSON vulnerability missing string advisory.id on {lock_path}"
        if pkg is not None and not isinstance(pkg, dict):
            return None, f"cargo-audit JSON vulnerability has non-object package on {lock_path}"
        pkg_name = (pkg or {}).get("name", adv.get("package"))
        if not isinstance(pkg_name, str) or not pkg_name.strip():
            return None, f"cargo-audit JSON vulnerability missing string package name on {lock_path}"
        if versions is not None:
            if not isinstance(versions, dict):
                return None, f"cargo-audit JSON vulnerability has non-object versions on {lock_path}"
            patched = versions.get("patched")
            if patched is not None and not isinstance(patched, list):
                return None, f"cargo-audit JSON vulnerability has non-list versions.patched on {lock_path}"
    if "found" in vuln_tbl and (
        not isinstance(vuln_tbl["found"], bool) or vuln_tbl["found"] != bool(vuln_list)
    ):
        return None, f"cargo-audit JSON vulnerabilities.found disagrees with list on {lock_path}"
    if "count" in vuln_tbl and (
        type(vuln_tbl["count"]) is not int or vuln_tbl["count"] != len(vuln_list)
    ):
        return None, f"cargo-audit JSON vulnerabilities.count disagrees with list on {lock_path}"
    raw_warnings = data.get("warnings")
    if raw_warnings is not None:
        if not isinstance(raw_warnings, dict):
            return None, f"cargo-audit JSON warnings must be an object on {lock_path}"
        for kind, entries in raw_warnings.items():
            if entries is not None and (
                not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries)
            ):
                return None, f"cargo-audit JSON warnings.{kind} must be a list of objects on {lock_path}"
            for entry in entries or ():
                if entry.get("package") is not None and not isinstance(entry.get("package"), dict):
                    return None, f"cargo-audit JSON warnings.{kind} has non-object package on {lock_path}"
                if entry.get("advisory") is not None and not isinstance(entry.get("advisory"), dict):
                    return None, f"cargo-audit JSON warnings.{kind} has non-object advisory on {lock_path}"
                if entry.get("versions") is not None:
                    if not isinstance(entry.get("versions"), dict):
                        return None, f"cargo-audit JSON warnings.{kind} has non-object versions on {lock_path}"
                    patched = entry["versions"].get("patched")
                    if patched is not None and not isinstance(patched, list):
                        return None, f"cargo-audit JSON warnings.{kind} has non-list versions.patched on {lock_path}"
    has_unsound = isinstance(raw_warnings, dict) and any(
        isinstance(e.get("advisory"), dict)
        and isinstance(e["advisory"].get("id"), str)
        and bool(e["advisory"]["id"].strip())
        for e in (raw_warnings.get("unsound") or [])
    )
    if proc.returncode == 1 and not vuln_list and not has_unsound:
        return None, f"cargo-audit exited 1 with zero reported findings on {lock_path}"
    return data, None


def _exception_matches(
    exc: dict[str, Any],
    finding: dict[str, Any],
    lock_nodes_by_name: dict[str, set[tuple[str, str]]],
    lock_deps: dict[tuple[str, str], set[tuple[str, str]]],
) -> bool:
    if exc["id"] != finding["id"]:
        return False
    finding_pkg = _norm_crate(finding["package"])
    if exc["crate"] is not None and _norm_crate(exc["crate"]) != finding_pkg:
        return False
    if exc["lock"] is not None and exc["lock"] != finding["lock"]:
        return False
    if exc["project_crates"] is not None:
        # A suite-project exception only covers findings actually reachable from that suite project
        # in this Cargo.lock's version-aware dependency graph (never unrelated versions or crates).
        present_roots: set[tuple[str, str]] = set()
        for root_name in exc["project_crates"]:
            present_roots.update(lock_nodes_by_name.get(root_name, set()))
        if not present_roots:
            return False
        reachable = _reachable_from(present_roots, lock_deps)
        finding_ver = str(finding.get("version") or "")
        if finding_ver:
            if (finding_pkg, finding_ver) not in reachable:
                return False
        elif not any(pkg_name == finding_pkg for pkg_name, _ in reachable):
            return False
    return True


def audit_repository(
    repo: Path,
    db_dir: Path,
    today: datetime.date,
    *,
    fetch: bool = False,
    db_url: str = DEFAULT_ADVISORY_DB_URL,
    stamp_path: Path | None = None,
    max_age_days: int = MAX_DB_AGE_DAYS,
    deps_toml: Path | None = None,
    constellation_lock: Path | None = None,
    cargo_audit: str | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    """Audit every git-tracked `Cargo.lock` in `repo` and return a structured C5 verdict report."""
    repo = repo.resolve()
    db_dir = db_dir.resolve()
    base_report: dict[str, Any] = {
        "schema": 1,
        "date": today.isoformat(),
        "repo": str(repo),
        "db_dir": str(db_dir),
        "db_commit": None,
        "db_commit_date": None,
        "db_age_days": None,
        "db_fetched": False,
        "db_reused_today": False,
        "locks_scanned": 0,
        "locks": [],
        "unexcused_findings": [],
        "excused_findings": [],
        "stale_exceptions": [],
        "invalid_exceptions": [],
        "warnings": [],
        "verdict": MISSING,
        "why": "",
    }

    audit_cmd, tool_err = resolve_cargo_audit(cargo_audit)
    if tool_err is not None or audit_cmd is None:
        base_report["why"] = tool_err or "missing cargo-audit"
        return base_report

    locks, locks_err = tracked_lockfiles(repo)
    if locks_err is not None or not locks:
        base_report["why"] = locks_err or "zero tracked Cargo.lock files"
        return base_report

    if fetch:
        fetched_info, fetch_err = fetch_advisory_db_once(
            db_dir, db_url, today, stamp_path=stamp_path, timeout_s=max(timeout_s, 300)
        )
        if fetch_err is not None or fetched_info is None:
            base_report["why"] = fetch_err or "advisory database fetch failed"
            return base_report
        base_report["db_fetched"] = bool(fetched_info.get("fetched"))
        base_report["db_reused_today"] = bool(fetched_info.get("reused_today"))

    db_info, db_err = inspect_advisory_db(db_dir, today, max_age_days=max_age_days)
    if db_info is not None:
        base_report["db_commit"] = db_info["commit"]
        base_report["db_commit_date"] = db_info["commit_date"]
        base_report["db_age_days"] = db_info["age_days"]
    if db_err is not None:
        base_report["why"] = db_err
        return base_report

    exceptions, invalid_exceptions = load_exceptions(
        repo, deps_toml=deps_toml, constellation_lock=constellation_lock
    )
    active_exceptions: list[dict[str, Any]] = []
    for exc in exceptions:
        exp_str = exc.get("expires")
        if exp_str is not None and today > datetime.date.fromisoformat(exp_str):
            invalid_exceptions.append(
                {
                    "code": "ExpiredException",
                    "source": exc["source"],
                    "location": exc["location"],
                    "id": exc["id"],
                    "bead": exc["bead"],
                    "expires": exp_str,
                    "message": f"exception {exc['id']} at {exc['location']} expired on {exp_str} (today={today.isoformat()})",
                }
            )
        else:
            active_exceptions.append(exc)
    exceptions = active_exceptions
    matched_exception_indices: set[int] = set()
    unexcused_findings: list[dict[str, Any]] = []
    excused_findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    lock_summaries: list[dict[str, Any]] = []
    lock_errors: list[str] = []

    for rel_lock in locks:
        lock_path = repo / rel_lock
        lock_pkgs, lock_deps, pkg_err = _lock_package_graph(lock_path)
        if pkg_err is not None or lock_pkgs is None or lock_deps is None:
            lock_errors.append(pkg_err or f"unreadable lockfile {rel_lock}")
            continue

        raw, audit_err = run_cargo_audit_on_lock(audit_cmd, db_dir, lock_path, timeout_s=timeout_s)
        if audit_err is not None or raw is None:
            lock_errors.append(audit_err or f"cargo-audit failed on {rel_lock}")
            continue

        lockfile_tbl = raw.get("lockfile")
        raw_dep_count = lockfile_tbl.get("dependency-count") if isinstance(lockfile_tbl, dict) else None
        dep_count = (
            raw_dep_count
            if type(raw_dep_count) is int
            else sum(len(v) for v in lock_pkgs.values())
        )
        lock_findings: list[dict[str, Any]] = []
        for vuln in raw["vulnerabilities"]["list"]:
            adv = vuln.get("advisory") or {}
            pkg = vuln.get("package") or {}
            versions = vuln.get("versions") or {}
            lock_findings.append(
                {
                    "lock": rel_lock,
                    "kind": "vulnerability",
                    "id": str(adv.get("id", "")),
                    "package": str(pkg.get("name", adv.get("package", ""))),
                    "version": str(pkg.get("version", "")),
                    "title": str(adv.get("title", "")),
                    "date": str(adv.get("date", "")),
                    "patched": list(versions.get("patched") or []),
                }
            )

        raw_warnings = raw.get("warnings") or {}
        if isinstance(raw_warnings, dict):
            for kind in sorted(raw_warnings.keys()):
                entries = raw_warnings.get(kind) or []
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    pkg = entry.get("package") or {}
                    adv = entry.get("advisory") or {}
                    if (
                        kind == "unsound"
                        and isinstance(adv, dict)
                        and isinstance(adv.get("id"), str)
                        and adv["id"].strip()
                    ):
                        lock_findings.append(
                            {
                                "lock": rel_lock,
                                "kind": "unsound",
                                "id": adv["id"].strip(),
                                "package": str(pkg.get("name", adv.get("package", ""))),
                                "version": str(pkg.get("version", "")),
                                "title": str(adv.get("title", "")),
                                "date": str(adv.get("date", "")),
                                "patched": list((entry.get("versions") or {}).get("patched") or []),
                            }
                        )
                    else:
                        warnings.append(
                            {
                                "lock": rel_lock,
                                "kind": str(entry.get("kind", kind)),
                                "package": str(pkg.get("name", "")),
                                "version": str(pkg.get("version", "")),
                                "id": str(adv.get("id")) if isinstance(adv, dict) and adv.get("id") else None,
                                "title": str(adv.get("title")) if isinstance(adv, dict) and adv.get("title") else None,
                            }
                        )

        lock_unexcused = 0
        lock_excused = 0
        for finding in lock_findings:
            matching = [
                (idx, exc)
                for idx, exc in enumerate(exceptions)
                if _exception_matches(exc, finding, lock_pkgs, lock_deps)
            ]
            if matching:
                for idx, _ in matching:
                    matched_exception_indices.add(idx)
                exc_meta = [
                    {
                        "source": exc["source"],
                        "location": exc["location"],
                        "bead": exc["bead"],
                        "reason": exc["reason"],
                    }
                    for _, exc in matching
                ]
                excused_findings.append({**finding, "exceptions": exc_meta})
                lock_excused += 1
            else:
                unexcused_findings.append(finding)
                lock_unexcused += 1

        lock_summaries.append(
            {
                "lock": rel_lock,
                "dependencies": dep_count,
                "unexcused": lock_unexcused,
                "excused": lock_excused,
            }
        )

    stale_exceptions = (
        []
        if lock_errors
        else [
            {
                "code": "StaleException",
                "id": exc["id"],
                "crate": exc["crate"],
                "lock": exc["lock"],
                "project": exc["project"],
                "bead": exc["bead"],
                "source": exc["source"],
                "location": exc["location"],
                "message": f"exception {exc['id']} at {exc['location']} did not match any finding in any tracked Cargo.lock",
            }
            for idx, exc in enumerate(exceptions)
            if idx not in matched_exception_indices
        ]
    )

    unexcused_findings.sort(key=lambda f: (f["lock"], f["id"], f["package"], f["version"]))
    excused_findings.sort(key=lambda f: (f["lock"], f["id"], f["package"], f["version"]))
    warnings.sort(key=lambda w: (w["lock"], w["kind"], w["package"], w["version"], w["id"] or ""))

    base_report.update(
        locks_scanned=len(lock_summaries),
        locks=lock_summaries,
        unexcused_findings=unexcused_findings,
        excused_findings=excused_findings,
        stale_exceptions=stale_exceptions,
        invalid_exceptions=invalid_exceptions,
        warnings=warnings,
    )

    fail_parts: list[str] = []
    if unexcused_findings:
        ids = ", ".join(sorted({f"{f['id']}({f['package']} {f['version']})" for f in unexcused_findings}))
        fail_parts.append(f"{len(unexcused_findings)} unexcused finding(s): {ids}")
    if invalid_exceptions:
        fail_parts.append(f"{len(invalid_exceptions)} invalid exception(s)")
    if stale_exceptions:
        ids = ", ".join(sorted({s["id"] for s in stale_exceptions}))
        fail_parts.append(f"{len(stale_exceptions)} stale exception(s): {ids}")

    if fail_parts:
        if lock_errors:
            fail_parts.extend(lock_errors)
        base_report["verdict"] = FAIL
        base_report["why"] = "; ".join(fail_parts)
    elif lock_errors:
        base_report["verdict"] = MISSING
        base_report["why"] = "; ".join(lock_errors)
    else:
        base_report["verdict"] = PASS
        warn_counts: dict[str, int] = {}
        for w in warnings:
            warn_counts[w["kind"]] = warn_counts.get(w["kind"], 0) + 1
        warn_text = (
            ", ".join(f"{k}={v}" for k, v in sorted(warn_counts.items()))
            if warn_counts
            else "warnings=0"
        )
        base_report["why"] = (
            f"db={base_report['db_commit'][:12]} ({base_report['db_commit_date']}) "
            f"locks={len(locks)} excused={len(excused_findings)} {warn_text}"
        )
    return base_report


def format_report_lines(report: dict[str, Any]) -> list[str]:
    """Render concise human-readable summary lines (findings, stale exceptions, yanked/unmaintained)."""
    lines = [f"advisories  {report['verdict']}  {report['why']}"]
    for f in report.get("unexcused_findings", []):
        lines.append(
            f"  FAIL  {f['lock']}  {f['id']}  {f['package']} {f['version']}  {f['title']}"
        )
    for exc in report.get("invalid_exceptions", []):
        lines.append(f"  FAIL  {exc['location']}  {exc['code']}  {exc['message']}")
    for stale in report.get("stale_exceptions", []):
        lines.append(f"  FAIL  {stale['location']}  StaleException  {stale['id']} ({stale['bead']})")
    for f in report.get("excused_findings", []):
        beads = ",".join(e["bead"] for e in f.get("exceptions", []))
        lines.append(
            f"  EXCUSED  {f['lock']}  {f['id']}  {f['package']} {f['version']}  [{beads}]"
        )
    for w in report.get("warnings", []):
        extra = f" ({w['id']}: {w['title']})" if w.get("id") else ""
        lines.append(f"  WARN[{w['kind']}]  {w['lock']}  {w['package']} {w['version']}{extra}")
    return lines


# ---------------------------------------------------------------------------
# Focused unit controls (`--unit`)
# ---------------------------------------------------------------------------

CURVE25519_ADVISORY_MD = """```toml
[advisory]
id = "RUSTSEC-2026-0620"
package = "curve25519-dalek"
date = "2026-11-29"
url = "https://github.com/dalek-cryptography/curve25519-dalek/issues/934"
categories = ["crypto-failure"]

[affected]
arch = ["x86_64"]

[versions]
patched = [">= 5.1.0"]
unaffected = ["< 1.1.0"]
```

# Scalar Multiplication Arithmetic Bug in AVX-512 Backend
"""

CHRONO_UNMAINTAINED_MD = """```toml
[advisory]
id = "RUSTSEC-2026-0543"
package = "chrono"
date = "2026-09-14"
informational = "unmaintained"

[versions]
patched = []
```

# chrono is unmaintained
"""

CLEAN_LOCK = """version = 4

[[package]]
name = "demo"
version = "0.1.0"
"""

VULNERABLE_CURVE_LOCK = """version = 4

[[package]]
name = "asupersync"
version = "0.7.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "curve25519-dalek",
]

[[package]]
name = "curve25519-dalek"
version = "4.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "chrono"
version = "0.4.45"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""


def make_fixture_advisory_db(
    dest: Path,
    commit_iso: str = "2026-12-27T12:00:00Z",
    *,
    extra_advisories: dict[str, str] | None = None,
) -> str:
    """Create a real local git RustSec advisory-db checkout for tests. Returns HEAD SHA."""
    dest.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "audit-test",
        "GIT_AUTHOR_EMAIL": "audit@example.invalid",
        "GIT_COMMITTER_NAME": "audit-test",
        "GIT_COMMITTER_EMAIL": "audit@example.invalid",
        "GIT_AUTHOR_DATE": commit_iso,
        "GIT_COMMITTER_DATE": commit_iso,
    }
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
        env.pop(key, None)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=dest,
            env=env,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout.strip()

    if not (dest / ".git").exists():
        git("init", "-q", "-b", "main")
    files = {
        "crates/curve25519-dalek/RUSTSEC-2026-0620.md": CURVE25519_ADVISORY_MD,
        "crates/chrono/RUSTSEC-2026-0543.md": CHRONO_UNMAINTAINED_MD,
        **(extra_advisories or {}),
    }
    for rel, content in files.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", f"advisory-db snapshot {commit_iso}")
    return git("rev-parse", "HEAD")


class AdvisoryAuditUnitTests(unittest.TestCase):
    """Focused unit & real-cargo-audit controls for `fos-accut`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            prefix="fos-advisory-unit-", dir=os.getenv("BIG_SCRATCH")
        )
        self.addCleanup(self._tmp.cleanup)
        self.at = Path(self._tmp.name).resolve()
        self.repo = self.at / "repo"
        self.repo.mkdir()
        self.git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "audit-test",
            "GIT_AUTHOR_EMAIL": "audit@example.invalid",
            "GIT_COMMITTER_NAME": "audit-test",
            "GIT_COMMITTER_EMAIL": "audit@example.invalid",
        }
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
            self.git_env.pop(key, None)
        self._git("init", "-q", "-b", "main")

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=self.repo,
            env=self.git_env,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout.strip()

    def _commit_files(self, files: dict[str, str]) -> str:
        for rel, content in files.items():
            target = self.repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", "fixture")
        return self._git("rev-parse", "HEAD")

    def test_planted_curve25519_fails_then_passes_with_deps_or_constellation_exception(self) -> None:
        if not shutil.which("cargo-audit"):
            self.skipTest("did not run: cargo-audit not installed")
        db = self.at / "db"
        db_commit = make_fixture_advisory_db(db, "2026-12-27T12:00:00Z")
        today = datetime.date(2026, 12, 28)

        # 1. Planted vulnerable lockfile fails and reports unmaintained chrono without failing on chrono.
        self._commit_files({"Cargo.lock": VULNERABLE_CURVE_LOCK})
        r_fail = audit_repository(self.repo, db, today)
        self.assertEqual(r_fail["verdict"], FAIL, r_fail)
        self.assertEqual(r_fail["db_commit"], db_commit)
        self.assertEqual([f["id"] for f in r_fail["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertTrue(
            any(w["kind"] == "unmaintained" and w["package"] == "chrono" for w in r_fail["warnings"]),
            r_fail["warnings"],
        )

        # 2. Same lock with a valid exception in registries/deps.toml passes and still shows warnings.
        self._commit_files(
            {
                "registries/deps.toml": (
                    'schema = 1\n\n[[advisory_exceptions]]\n'
                    'id = "RUSTSEC-2026-0620"\n'
                    'crate = "curve25519-dalek"\n'
                    'reason = "ed25519 signing path is not called by this service"\n'
                    'bead = "fos-h114l"\n'
                )
            }
        )
        r_pass_deps = audit_repository(self.repo, db, today)
        self.assertEqual(r_pass_deps["verdict"], PASS, r_pass_deps)
        self.assertEqual([f["id"] for f in r_pass_deps["excused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertTrue(
            any(w["kind"] == "unmaintained" and w["package"] == "chrono" for w in r_pass_deps["warnings"])
        )

        # 3. Same lock with exception on the suite project row in constellation.lock passes,
        #    while an exception on an unrelated suite project row fails (both unexcused AND stale).
        self._commit_files(
            {
                "registries/deps.toml": "schema = 1\n",
                "constellation.lock": (
                    '[[project]]\nid = "asupersync"\n'
                    'advisory_exceptions = [{ id = "RUSTSEC-2026-0620", crate = "curve25519-dalek", '
                    'reason = "asupersync signing module is unreferenced", bead = "fos-h114l" }]\n'
                ),
            }
        )
        r_pass_const = audit_repository(self.repo, db, today)
        self.assertEqual(r_pass_const["verdict"], PASS, r_pass_const)

        self._commit_files(
            {
                "constellation.lock": (
                    '[[project]]\nid = "unrelated_project"\n'
                    'advisory_exceptions = [{ id = "RUSTSEC-2026-0620", crate = "curve25519-dalek", '
                    'reason = "wrong project cannot excuse asupersync lock", bead = "fos-h114l" }]\n'
                ),
            }
        )
        r_wrong_proj = audit_repository(self.repo, db, today)
        self.assertEqual(r_wrong_proj["verdict"], FAIL, r_wrong_proj)
        self.assertEqual([f["id"] for f in r_wrong_proj["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertEqual([s["id"] for s in r_wrong_proj["stale_exceptions"]], ["RUSTSEC-2026-0620"])

        # 4. Graph containment: if asupersync is in Cargo.lock WITHOUT depending on curve25519-dalek,
        #    while an unrelated crate depends on curve25519-dalek, asupersync's exception MUST NOT excuse it!
        disconnected_lock = (
            'version = 4\n\n'
            '[[package]]\nname = "asupersync"\nversion = "0.7.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "unrelated-consumer"\nversion = "0.1.0"\n'
            'dependencies = [\n "curve25519-dalek",\n]\n\n'
            '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self._commit_files(
            {
                "Cargo.lock": disconnected_lock,
                "constellation.lock": (
                    '[[project]]\nid = "asupersync"\n'
                    'advisory_exceptions = [{ id = "RUSTSEC-2026-0620", crate = "curve25519-dalek", '
                    'reason = "asupersync signing module is unreferenced", bead = "fos-h114l" }]\n'
                ),
            }
        )
        r_disconnected = audit_repository(self.repo, db, today)
        self.assertEqual(r_disconnected["verdict"], FAIL, r_disconnected)
        self.assertEqual([f["id"] for f in r_disconnected["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertEqual([s["id"] for s in r_disconnected["stale_exceptions"]], ["RUSTSEC-2026-0620"])

        # 5. Version-aware graph containment: if asupersync depends on helper 2.0.0 (clean) while an
        #    unrelated consumer depends on helper 1.0.0 -> curve25519-dalek 4.1.3, asupersync's
        #    exception MUST NOT bridge across versions of helper to excuse the unrelated finding!
        multiversion_lock = (
            'version = 4\n\n'
            '[[package]]\nname = "asupersync"\nversion = "0.7.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = [\n "helper 2.0.0",\n]\n\n'
            '[[package]]\nname = "helper"\nversion = "2.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "unrelated-consumer"\nversion = "0.1.0"\n'
            'dependencies = [\n "helper 1.0.0",\n]\n\n'
            '[[package]]\nname = "helper"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = [\n "curve25519-dalek",\n]\n\n'
            '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self._commit_files({"Cargo.lock": multiversion_lock})
        r_multiver = audit_repository(self.repo, db, today)
        self.assertEqual(r_multiver["verdict"], FAIL, r_multiver)
        self.assertEqual([f["id"] for f in r_multiver["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertEqual([s["id"] for s in r_multiver["stale_exceptions"]], ["RUSTSEC-2026-0620"])

        # 6. Explicit missing or symlinked exception files fail closed (never silently ignored).
        r_missing_deps = audit_repository(
            self.repo, db, today, deps_toml=self.at / "nonexistent-deps.toml"
        )
        self.assertEqual(r_missing_deps["verdict"], FAIL, r_missing_deps)
        self.assertIn("MissingExceptionsFile", {e["code"] for e in r_missing_deps["invalid_exceptions"]})

        sym_deps = self.at / "symlink-deps.toml"
        sym_deps.symlink_to(self.repo / "registries" / "deps.toml")
        r_sym_deps = audit_repository(self.repo, db, today, deps_toml=sym_deps)
        self.assertEqual(r_sym_deps["verdict"], FAIL, r_sym_deps)
        self.assertIn("MalformedExceptionsFile", {e["code"] for e in r_sym_deps["invalid_exceptions"]})

    def test_stale_and_invalid_exceptions_fail(self) -> None:
        if not shutil.which("cargo-audit"):
            self.skipTest("did not run: cargo-audit not installed")
        db = self.at / "db"
        make_fixture_advisory_db(db, "2026-12-27T12:00:00Z")
        today = datetime.date(2026, 12, 28)

        # Clean lock + exception for absent advisory -> stale exception MUST fail.
        self._commit_files(
            {
                "Cargo.lock": CLEAN_LOCK,
                "registries/deps.toml": (
                    'schema = 1\n\n[[advisory_exceptions]]\n'
                    'id = "RUSTSEC-2026-0620"\n'
                    'reason = "no longer present after upgrade"\n'
                    'bead = "fos-h114l"\n'
                ),
            }
        )
        r_stale = audit_repository(self.repo, db, today)
        self.assertEqual(r_stale["verdict"], FAIL, r_stale)
        self.assertEqual([s["id"] for s in r_stale["stale_exceptions"]], ["RUSTSEC-2026-0620"])

        # Placeholder reason, bad bead, or malformed expires -> invalid exception MUST fail.
        for bad_row in (
            'id = "RUSTSEC-2026-0620"\nreason = "TODO"\nbead = "fos-h114l"\n',
            'id = "RUSTSEC-2026-0620"\nreason = "not reached by caller"\nbead = "not-a-bead"\n',
            'id = "RUSTSEC-2026-0620"\nreason = "not reached by caller"\nbead = "fos-h114l"\nexpires = "2026-02-31"\n',
        ):
            self._commit_files(
                {
                    "Cargo.lock": VULNERABLE_CURVE_LOCK,
                    "registries/deps.toml": f"schema = 1\n\n[[advisory_exceptions]]\n{bad_row}",
                }
            )
            r_bad = audit_repository(self.repo, db, today)
            self.assertEqual(r_bad["verdict"], FAIL, r_bad)
            self.assertTrue(r_bad["invalid_exceptions"], r_bad)

        # Future expires passes today, but past expires fails closed with ExpiredException + unexcused finding.
        self._commit_files(
            {
                "Cargo.lock": VULNERABLE_CURVE_LOCK,
                "registries/deps.toml": (
                    'schema = 1\n\n[[advisory_exceptions]]\n'
                    'id = "RUSTSEC-2026-0620"\n'
                    'crate = "curve25519-dalek"\n'
                    'reason = "not reached by caller"\n'
                    'bead = "fos-h114l"\n'
                    'expires = "2027-01-28"\n'
                ),
            }
        )
        r_valid_exp = audit_repository(self.repo, db, today)
        self.assertEqual(r_valid_exp["verdict"], PASS, r_valid_exp)
        self.assertEqual([f["id"] for f in r_valid_exp["excused_findings"]], ["RUSTSEC-2026-0620"])

        self._commit_files(
            {
                "Cargo.lock": VULNERABLE_CURVE_LOCK,
                "registries/deps.toml": (
                    'schema = 1\n\n[[advisory_exceptions]]\n'
                    'id = "RUSTSEC-2026-0620"\n'
                    'crate = "curve25519-dalek"\n'
                    'reason = "not reached by caller"\n'
                    'bead = "fos-h114l"\n'
                    'expires = "2026-12-27"\n'
                ),
            }
        )
        r_expired = audit_repository(self.repo, db, today)
        self.assertEqual(r_expired["verdict"], FAIL, r_expired)
        self.assertEqual([e["code"] for e in r_expired["invalid_exceptions"]], ["ExpiredException"])
        self.assertEqual([f["id"] for f in r_expired["unexcused_findings"]], ["RUSTSEC-2026-0620"])

        # Crate-name dash/underscore normalization catches duplicate exceptions, and non-list constellation project fails.
        self._commit_files(
            {
                "Cargo.lock": VULNERABLE_CURVE_LOCK,
                "registries/deps.toml": (
                    'schema = 1\n\n'
                    '[[advisory_exceptions]]\nid = "RUSTSEC-2026-0620"\ncrate = "curve25519-dalek"\n'
                    'reason = "first copy"\nbead = "fos-h114l"\n\n'
                    '[[advisory_exceptions]]\nid = "RUSTSEC-2026-0620"\ncrate = "curve25519_dalek"\n'
                    'reason = "underscore duplicate"\nbead = "fos-h114l"\n'
                ),
                "constellation.lock": 'project = "not-a-list"\n',
            }
        )
        r_dup_norm = audit_repository(self.repo, db, today)
        self.assertEqual(r_dup_norm["verdict"], FAIL, r_dup_norm)
        inv_codes = {e["code"] for e in r_dup_norm["invalid_exceptions"]}
        self.assertIn("DuplicateException", inv_codes)
        self.assertIn("InvalidException", inv_codes)

    def test_missing_old_unfetched_db_zero_locks_and_missing_tool_return_did_not_run(self) -> None:
        today = datetime.date(2026, 12, 28)
        fresh_db = self.at / "fresh-db"
        make_fixture_advisory_db(fresh_db, "2026-12-21T00:00:00Z")  # exactly 7 days old -> allowed
        stale_db = self.at / "stale-db"
        make_fixture_advisory_db(stale_db, "2026-12-20T23:59:59Z")  # 8 days old -> did not run

        # 1. Zero tracked Cargo.lock files -> did not run.
        self._commit_files({"README.md": "no lock\n"})
        r_zero = audit_repository(self.repo, fresh_db, today)
        self.assertEqual(r_zero["verdict"], MISSING, r_zero)
        self.assertIn("zero tracked Cargo.lock", r_zero["why"])

        # Add clean lockfile for remaining checks.
        self._commit_files({"Cargo.lock": CLEAN_LOCK})

        # 2. Missing tool -> did not run.
        r_tool = audit_repository(self.repo, fresh_db, today, cargo_audit="/nonexistent/cargo-audit")
        self.assertEqual(r_tool["verdict"], MISSING, r_tool)

        if not shutil.which("cargo-audit"):
            self.skipTest("did not run: cargo-audit not installed")

        # 3. Missing DB -> did not run.
        r_missing = audit_repository(self.repo, self.at / "no-such-db", today)
        self.assertEqual(r_missing["verdict"], MISSING, r_missing)

        # 4. DB > 7 days old -> did not run; DB == 7 days old -> passes.
        r_old = audit_repository(self.repo, stale_db, today)
        self.assertEqual(r_old["verdict"], MISSING, r_old)
        self.assertIn("8 days old", r_old["why"])
        r_edge = audit_repository(self.repo, fresh_db, today)
        self.assertEqual(r_edge["verdict"], PASS, r_edge)

        # 5. Failed fetch -> did not run.
        r_fetch_fail = audit_repository(
            self.repo,
            self.at / "cloned-bad",
            today,
            fetch=True,
            db_url=str(self.at / "nonexistent-origin.git"),
        )
        self.assertEqual(r_fetch_fail["verdict"], MISSING, r_fetch_fail)

        # 6. Tracked Cargo.lock missing on disk must NOT be silently skipped when another lockfile exists.
        self._commit_files({"Cargo.lock": CLEAN_LOCK, "sub/Cargo.lock": CLEAN_LOCK})
        (self.repo / "sub/Cargo.lock").unlink()
        r_missing_lock = audit_repository(self.repo, fresh_db, today)
        self.assertEqual(r_missing_lock["verdict"], MISSING, r_missing_lock)
        self.assertIn("missing on disk", r_missing_lock["why"])
        self._commit_files({"sub/Cargo.lock": CLEAN_LOCK})

        # 7. Exit 1 with zero findings, inconsistent found/count, malformed nested entries, or malformed warnings must fail closed (did not run).
        for idx, (rc_val, payload) in enumerate(
            (
                (1, {"vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": {}}),
                (0, {"vulnerabilities": {"found": True, "count": 0, "list": []}, "warnings": {}}),
                (0, {"vulnerabilities": {"found": False, "count": 1, "list": []}, "warnings": {}}),
                (0, {"vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": "bad"}),
                (1, {"vulnerabilities": {"found": True, "count": 1, "list": [{"advisory": "bad", "package": {"name": "demo"}}]}}),
                (1, {"vulnerabilities": {"found": True, "count": 1, "list": [{"advisory": {"id": "   "}, "package": {"name": "demo"}}]}}),
                (1, {"vulnerabilities": {"found": True, "count": 1, "list": [{"advisory": {"id": "RUSTSEC-2026-0620"}, "package": {"name": "demo"}, "versions": {"patched": "1.0"}}]}}),
                (0, {"vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": {"yanked": [{"package": "bad"}]}}),
            )
        ):
            bad_bin = self.at / f"bad-audit-{idx}"
            bad_bin.write_text(
                f"#!{sys.executable}\nimport json, sys\nprint(json.dumps({payload!r}))\nsys.exit({rc_val})\n",
                encoding="utf-8",
            )
            bad_bin.chmod(0o755)
            r_bad_tool = audit_repository(self.repo, fresh_db, today, cargo_audit=str(bad_bin))
            self.assertEqual(r_bad_tool["verdict"], MISSING, (idx, r_bad_tool))

        # 8. Confirmed unexcused finding on lock #1 MUST NOT be downgraded to did-not-run if lock #2 is unreadable!
        self._commit_files({"Cargo.lock": VULNERABLE_CURVE_LOCK, "sub/Cargo.lock": "not valid toml = [[["})
        r_partial_fail = audit_repository(self.repo, fresh_db, today)
        self.assertEqual(r_partial_fail["verdict"], FAIL, r_partial_fail)
        self.assertEqual([f["id"] for f in r_partial_fail["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertEqual(r_partial_fail["locks_scanned"], 1)
        self.assertEqual(r_partial_fail["stale_exceptions"], [])
        self._commit_files({"Cargo.lock": CLEAN_LOCK, "sub/Cargo.lock": CLEAN_LOCK})

    def test_fetch_runs_once_per_night_and_yanked_warnings_are_shown_without_failing(self) -> None:
        origin = self.at / "origin-db"
        c1 = make_fixture_advisory_db(origin, "2026-12-27T10:00:00Z")
        local_db = self.at / "cached-db"
        stamp = self.at / "fetched.json"
        self._commit_files({"Cargo.lock": CLEAN_LOCK})

        # Fake cargo-audit that emits yanked + unmaintained warnings and 0 vulnerabilities.
        fake_audit = self.at / "fake-cargo-audit"
        fake_audit.write_text(
            f"#!{sys.executable}\n"
            "import json\n"
            "print(json.dumps({\n"
            "  'database': {'advisory-count': 2},\n"
            "  'lockfile': {'dependency-count': 3},\n"
            "  'vulnerabilities': {'found': False, 'count': 0, 'list': []},\n"
            "  'warnings': {\n"
            "    'yanked': [{'kind': 'yanked', 'package': {'name': 'serde', 'version': '1.0.229'}, 'advisory': None}],\n"
            "    'unmaintained': [{'kind': 'unmaintained', 'package': {'name': 'chrono', 'version': '0.4.45'}, "
            "'advisory': {'id': 'RUSTSEC-2026-0543', 'title': 'chrono is unmaintained'}}],\n"
            "  },\n"
            "}))\n",
            encoding="utf-8",
        )
        fake_audit.chmod(0o755)

        day1 = datetime.date(2026, 12, 28)
        r1 = audit_repository(
            self.repo, local_db, day1, fetch=True, db_url=str(origin), stamp_path=stamp, cargo_audit=str(fake_audit)
        )
        self.assertEqual(r1["verdict"], PASS, r1)
        self.assertEqual(r1["db_commit"], c1)
        self.assertTrue(r1["db_fetched"])
        self.assertFalse(r1["db_reused_today"])
        kinds = {(w["kind"], w["package"]) for w in r1["warnings"]}
        self.assertEqual(kinds, {("yanked", "serde"), ("unmaintained", "chrono")})
        rendered = "\n".join(format_report_lines(r1))
        self.assertIn("WARN[yanked]", rendered)
        self.assertIn("WARN[unmaintained]", rendered)

        # Advance origin, re-run on SAME day -> reuses cached DB without re-fetching.
        c2 = make_fixture_advisory_db(
            origin,
            "2026-12-28T10:00:00Z",
            extra_advisories={"crates/demo/RUSTSEC-2026-9999.md": CHRONO_UNMAINTAINED_MD.replace("0543", "9999")},
        )
        r_same_day = audit_repository(
            self.repo, local_db, day1, fetch=True, db_url=str(origin), stamp_path=stamp, cargo_audit=str(fake_audit)
        )
        self.assertEqual(r_same_day["verdict"], PASS, r_same_day)
        self.assertEqual(r_same_day["db_commit"], c1)
        self.assertFalse(r_same_day["db_fetched"])
        self.assertTrue(r_same_day["db_reused_today"])

        # Next night -> fetches new commit c2.
        day2 = datetime.date(2026, 12, 29)
        r_next_day = audit_repository(
            self.repo, local_db, day2, fetch=True, db_url=str(origin), stamp_path=stamp, cargo_audit=str(fake_audit)
        )
        self.assertEqual(r_next_day["verdict"], PASS, r_next_day)
        self.assertEqual(r_next_day["db_commit"], c2)
        self.assertTrue(r_next_day["db_fetched"])
        self.assertFalse(r_next_day["db_reused_today"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--unit", action="store_true", help="Run focused unit tests and exit")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--db", type=Path, default=Path.home() / ".cargo" / "advisory-db")
    parser.add_argument("--fetch", action="store_true", help="Fetch advisory-db once per UTC day before auditing")
    parser.add_argument("--db-url", default=DEFAULT_ADVISORY_DB_URL)
    parser.add_argument("--stamp", type=Path, default=None, help="JSON marker file for once-per-night fetch caching")
    parser.add_argument("--today", type=datetime.date.fromisoformat, default=None)
    parser.add_argument("--max-age-days", type=int, default=MAX_DB_AGE_DAYS)
    parser.add_argument("--deps-toml", type=Path, default=None)
    parser.add_argument("--constellation-lock", type=Path, default=None)
    parser.add_argument("--cargo-audit", default=None)
    parser.add_argument("--json", action="store_true", dest="emit_json")
    args, rest = parser.parse_known_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(AdvisoryAuditUnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful():
            return 1
        if result.testsRun == 0 or result.skipped:
            return 2
        return 0
    if rest:
        parser.error(f"unrecognized arguments: {' '.join(rest)}")
    today = args.today or datetime.datetime.now(datetime.UTC).date()
    report = audit_repository(
        args.repo,
        args.db,
        today,
        fetch=args.fetch,
        db_url=args.db_url,
        stamp_path=args.stamp,
        max_age_days=args.max_age_days,
        deps_toml=args.deps_toml,
        constellation_lock=args.constellation_lock,
        cargo_audit=args.cargo_audit,
    )
    if args.emit_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for line in format_report_lines(report):
            print(line)
    return EXIT[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
