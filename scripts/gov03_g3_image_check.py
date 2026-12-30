#!/usr/bin/env python3
"""GOV.03 G3 (`fos-6pihh`): Whole-image mixed-version and mixed-source rejection verifier.

Enforces DEC-29 and UCR-19 across every binary in a FrankenOS system image, independently
per architecture (`x86_64` and `aarch64` are never merged):
  1. One `asupersync` version line and source across the entire image (rejects multiple
     versions, multiple sources for the same version, or drift from `constellation.lock`).
  2. One RaptorQ source across the entire image (rejects any independently sourced external
     `raptorq` crate alongside or instead of `asupersync`'s built-in codec).
  3. One version/source per shared suite crate across all binaries in the image (rejects
     mixed-version or mixed-source suite crates split across separate workspaces).
  4. Fail-closed lock immutability and three-state C5 verdict discipline: missing manifest,
     missing `Cargo.lock`, unavailable Cargo resolution, or mid-run lock drift yields
     `did-not-run` (exit 2), never `passed` (exit 0) and distinct from `failed` (exit 1).

Invocation:
  python3 -IB scripts/gov03_g3_image_check.py --unit [-v]
  python3 -IB scripts/gov03_g3_image_check.py --check [--workspace-root DIR] [--image-manifest PATH]
  python3 -IB scripts/gov03_g3_image_check.py --e2e [--events PATH] [--reproducer-dir DIR]

Exit codes:
  0  passed       — every architecture and image member resolved cleanly with one runtime line,
                    one RaptorQ source, and zero mixed suite-crate sources
  1  failed       — mixed runtime line/source, independent RaptorQ codec, mixed suite crate,
                    or E2E assertion/reconciliation failure
  2  did-not-run  — missing input, unavailable Cargo closure, lock drift, or incomplete cases
"""

from __future__ import annotations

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
import tomllib
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import cargo_inventory as ci  # noqa: E402
import gov03_g2_closure as g2  # noqa: E402

SCHEMA_CHECK = "gov03-g3-image-check-v1"
SCHEMA_EVENT = "gov03-g3-e2e-event-v1"

PLANNED_CASES: tuple[str, ...] = (
    "g3-live-repo-image-convergence-clean",
    "g3-notes-single-source-control-accepted",
    "g3-notes-extra-runtime-line-rejected",
    "g3-notes-extra-runtime-source-same-version-rejected",
    "g3-notes-independent-raptorq-codec-rejected",
    "g3-aarch64-only-mixed-runtime-rejected",
    "g3-mixed-suite-crate-version-rejected",
    "g3-missing-member-lock-did-not-run",
    "g3-repeat-single-source-determinism-control",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_tree_rev(repo: Path = ROOT) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown-tree"


def redact_text(text: str, *, canary: str | None = None, roots: tuple[Path, ...] = ()) -> str:
    out = text
    if canary:
        out = out.replace(canary, "[REDACTED_CANARY]")
    for root in roots:
        out = out.replace(str(root), "<WORKSPACE>")
        try:
            out = out.replace(str(root.resolve()), "<WORKSPACE>")
        except OSError:
            pass
    return out


def load_constellation_policy(lock_path: Path) -> tuple[str, set[str]]:
    """Read target asupersync line and known suite crate names from `constellation.lock`."""
    raw = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    conv = raw.get("convergence", {})
    if not isinstance(conv, dict):
        raise ValueError("constellation.lock convergence section must be a table")
    raw_asup = conv.get("target_asupersync_line", "")
    if not isinstance(raw_asup, str) or not raw_asup.strip():
        raise ValueError("constellation.lock missing convergence.target_asupersync_line")
    target_asup = raw_asup.strip()

    projects = raw.get("project", [])
    if not isinstance(projects, list):
        raise ValueError("constellation.lock project section must be a list of tables")
    suite_crates: set[str] = {"asupersync", "franken_kernel", "franken_evidence", "franken_decision"}
    for proj in projects:
        if not isinstance(proj, dict):
            continue
        pid = proj.get("id")
        if isinstance(pid, str) and pid.strip():
            suite_crates.add(pid.strip())
            suite_crates.add(pid.strip().replace("_", "-"))
            suite_crates.add(pid.strip().replace("-", "_"))
        nested_rows = proj.get("nested_crates", [])
        if not isinstance(nested_rows, list):
            raise ValueError("constellation.lock nested_crates must be a list")
        for nested in nested_rows:
            if isinstance(nested, dict) and isinstance(nested.get("crate"), str):
                cname = nested["crate"].strip()
                if cname:
                    suite_crates.add(cname)
                    suite_crates.add(cname.replace("_", "-"))
                    suite_crates.add(cname.replace("-", "_"))
    return target_asup, suite_crates


def default_image_members() -> list[dict[str, Any]]:
    """Default G3 system image member list derived from shipped G2 loader/service/driver/tool surfaces."""
    members: list[dict[str, Any]] = []
    for spec in g2.G2_CONSUMERS:
        members.append(
            {
                "id": spec["id"],
                "manifest": spec["manifest"],
                "package": spec["package"],
                "surface": spec["surface"],
                "targets": list(spec["targets"]),
            }
        )
    return members


def _arch_bucket(target: str) -> str:
    if target.startswith("x86_64-"):
        return "x86_64"
    if target.startswith("aarch64-"):
        return "aarch64"
    return target


def _pkg_identity(pkg: dict[str, Any]) -> tuple[str, str, str, str | None]:
    return (
        str(pkg["package"]),
        str(pkg["version"]),
        str(pkg["source_sha256"]),
        pkg.get("checksum"),
    )


def evaluate_image_closures(
    *,
    per_arch_closures: dict[str, list[dict[str, Any]]],
    target_asupersync_version: str,
    suite_crates: set[str],
    require_at_least_one_runtime: bool = True,
) -> dict[str, Any]:
    """Evaluate whole-image convergence independently per architecture.

    `per_arch_closures` maps architecture name (e.g. `"x86_64"`, `"aarch64"`) to a list of
    `{"member_id": str, "target": str, "closure": dict | None, "error": str | None}` entries.
    """
    if not per_arch_closures:
        return {
            "schema": SCHEMA_CHECK,
            "evidence": "Static",
            "status": "did-not-run",
            "architectures": {},
            "passed_architectures": [],
            "failed_architectures": [],
            "unavailable_architectures": [],
            "conflicts": [],
            "unavailable": [{"code": "EmptyImageManifest", "detail": "no architectures supplied"}],
            "first_divergence": "EmptyImageManifest",
        }

    arch_reports: dict[str, Any] = {}
    all_conflicts: list[dict[str, Any]] = []
    all_unavailable: list[dict[str, Any]] = []
    passed_arches: list[str] = []
    failed_arches: list[str] = []
    unavailable_arches: list[str] = []

    for arch in sorted(per_arch_closures):
        entries = per_arch_closures[arch]
        arch_conflicts: list[dict[str, Any]] = []
        arch_unavailable: list[dict[str, Any]] = []
        if not isinstance(entries, list) or not entries:
            arch_unavailable.append(
                {
                    "code": "EmptyArchMembers",
                    "arch": arch,
                    "detail": f"{arch}: no image members supplied (cannot pass vacuously)",
                }
            )
            entries = []

        # Track every observed runtime (`asupersync`), external `raptorq` codec, and shared suite crate.
        runtime_obs: dict[tuple[str, str, str, str | None], list[dict[str, Any]]] = {}
        raptorq_obs: dict[tuple[str, str, str, str | None], list[dict[str, Any]]] = {}
        suite_obs: dict[str, dict[tuple[str, str, str, str | None], list[dict[str, Any]]]] = {}
        member_digests: list[list[str]] = []
        reported_member_conflicts: list[dict[str, Any]] = []

        for entry in entries:
            mid = str(entry["member_id"])
            tgt = str(entry["target"])
            cl = entry.get("closure")
            if not isinstance(cl, dict) or cl.get("status") not in ("observed", "conflict"):
                err = {
                    "code": "UnavailableMemberClosure",
                    "arch": arch,
                    "target": tgt,
                    "member": mid,
                    "detail": entry.get("error") or "member Cargo closure could not be resolved",
                }
                arch_unavailable.append(err)
                continue

            if cl.get("status") == "conflict" or cl.get("conflicts"):
                reported_member_conflicts.append(
                    {
                        "member": mid,
                        "target": tgt,
                        "conflicts": list(cl.get("conflicts", [])),
                    }
                )

            member_digests.append([mid, tgt, str(cl.get("closure_sha256", ""))])

            for rt in cl.get("runtimes", []):
                key = _pkg_identity(rt)
                runtime_obs.setdefault(key, []).append(
                    {
                        "member": mid,
                        "target": tgt,
                        "version": rt["version"],
                        "source": rt["source"],
                        "source_sha256": rt["source_sha256"],
                        "route": rt["route"],
                    }
                )

            for codec in cl.get("external_codecs", []):
                key = _pkg_identity(codec)
                raptorq_obs.setdefault(key, []).append(
                    {
                        "member": mid,
                        "target": tgt,
                        "version": codec["version"],
                        "source": codec["source"],
                        "source_sha256": codec["source_sha256"],
                        "route": codec["route"],
                    }
                )

            for pkg in cl.get("packages", []):
                pname = str(pkg["package"])
                if pname in ("asupersync", "raptorq"):
                    continue
                if pname in suite_crates or pname.startswith(("fsqlite", "ffs-", "ffs_", "ftui")):
                    key = _pkg_identity(pkg)
                    suite_obs.setdefault(pname, {}).setdefault(key, []).append(
                        {
                            "member": mid,
                            "target": tgt,
                            "version": pkg["version"],
                            "source": pkg["source"],
                            "source_sha256": pkg["source_sha256"],
                            "route": pkg["route"],
                        }
                    )

        # 1. Runtime (`asupersync`) convergence checks
        runtime_versions = sorted({k[1] for k in runtime_obs})
        if len(runtime_obs) > 1:
            if len(runtime_versions) > 1:
                arch_conflicts.append(
                    {
                        "code": "MixedRuntimeLine",
                        "arch": arch,
                        "crate": "asupersync",
                        "versions": runtime_versions,
                        "observations": [row for rows in runtime_obs.values() for row in rows],
                        "detail": f"{arch}: multiple asupersync version lines in one image: {runtime_versions}",
                    }
                )
            else:
                arch_conflicts.append(
                    {
                        "code": "MixedRuntimeSource",
                        "arch": arch,
                        "crate": "asupersync",
                        "versions": runtime_versions,
                        "source_sha256s": sorted({k[2] for k in runtime_obs}),
                        "observations": [row for rows in runtime_obs.values() for row in rows],
                        "detail": f"{arch}: asupersync {runtime_versions[0]} resolved from multiple distinct sources in one image",
                    }
                )

        mismatched_target_ver = [
            row
            for key, rows in runtime_obs.items()
            if key[1] != target_asupersync_version
            for row in rows
        ]
        if mismatched_target_ver:
            arch_conflicts.append(
                {
                    "code": "AsupersyncVersionMismatch",
                    "arch": arch,
                    "crate": "asupersync",
                    "expected_version": target_asupersync_version,
                    "observed_versions": sorted({r["version"] for r in mismatched_target_ver}),
                    "observations": mismatched_target_ver,
                    "detail": (
                        f"{arch}: asupersync version(s) {sorted({r['version'] for r in mismatched_target_ver})} "
                        f"do not match constellation.lock target {target_asupersync_version}"
                    ),
                }
            )

        if require_at_least_one_runtime and not runtime_obs and not arch_unavailable:
            arch_unavailable.append(
                {
                    "code": "NoRuntimeObserved",
                    "arch": arch,
                    "detail": f"{arch}: no image member resolved asupersync (incomplete coverage)",
                }
            )

        # 2. RaptorQ codec single-source check
        if raptorq_obs:
            arch_conflicts.append(
                {
                    "code": "IndependentRaptorqCodec",
                    "arch": arch,
                    "crate": "raptorq",
                    "observations": [row for rows in raptorq_obs.values() for row in rows],
                    "detail": f"{arch}: independently sourced external raptorq crate forbidden under DEC-29 / UCR-19",
                }
            )
            if runtime_obs or len(raptorq_obs) > 1:
                arch_conflicts.append(
                    {
                        "code": "MultipleRaptorqSources",
                        "arch": arch,
                        "crate": "raptorq",
                        "observations": [row for rows in raptorq_obs.values() for row in rows],
                        "detail": f"{arch}: multiple RaptorQ sources active in one image",
                    }
                )

        # 3. Shared suite crate cross-member consistency check
        for pname, variants in sorted(suite_obs.items()):
            if len(variants) > 1:
                versions = sorted({k[1] for k in variants})
                arch_conflicts.append(
                    {
                        "code": "MixedSuiteCrateSource",
                        "arch": arch,
                        "crate": pname,
                        "versions": versions,
                        "source_sha256s": sorted({k[2] for k in variants}),
                        "observations": [row for rows in variants.values() for row in rows],
                        "detail": f"{arch}: suite crate `{pname}` resolved to {len(variants)} distinct version/source identities",
                    }
                )

        # 4. Never silently pass a member closure that explicitly flagged status="conflict".
        if not arch_conflicts and reported_member_conflicts:
            for mc in reported_member_conflicts:
                arch_conflicts.append(
                    {
                        "code": "MemberClosureConflict",
                        "arch": arch,
                        "member": mc["member"],
                        "target": mc["target"],
                        "member_conflicts": mc["conflicts"],
                        "detail": f"{arch}: member `{mc['member']}` reported closure conflict {mc['conflicts']}",
                    }
                )

        arch_status = (
            "failed"
            if arch_conflicts
            else "did-not-run"
            if arch_unavailable
            else "passed"
        )
        if arch_status == "passed":
            passed_arches.append(arch)
        elif arch_status == "failed":
            failed_arches.append(arch)
        else:
            unavailable_arches.append(arch)

        arch_digest = sha256_bytes(
            json.dumps(sorted(member_digests), separators=(",", ":")).encode("utf-8")
        )
        arch_reports[arch] = {
            "status": arch_status,
            "members_expected": len(entries),
            "members_observed": len(entries) - len(arch_unavailable),
            "runtime_identities": len(runtime_obs),
            "external_raptorq_identities": len(raptorq_obs),
            "arch_digest": arch_digest,
            "conflicts": arch_conflicts,
            "unavailable": arch_unavailable,
        }
        all_conflicts.extend(arch_conflicts)
        all_unavailable.extend(arch_unavailable)

    overall = (
        "failed"
        if all_conflicts
        else "did-not-run"
        if all_unavailable
        else "passed"
    )
    first_div = (
        f"{all_conflicts[0]['arch']}:{all_conflicts[0]['code']}"
        if all_conflicts
        else f"{all_unavailable[0].get('arch', 'image')}:{all_unavailable[0]['code']}"
        if all_unavailable
        else None
    )
    image_digest = sha256_bytes(
        json.dumps(
            {a: arch_reports[a]["arch_digest"] for a in sorted(arch_reports)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )
    return {
        "schema": SCHEMA_CHECK,
        "evidence": "Static",
        "status": overall,
        "target_asupersync_version": target_asupersync_version,
        "image_digest": image_digest,
        "architectures": arch_reports,
        "passed_architectures": passed_arches,
        "failed_architectures": failed_arches,
        "unavailable_architectures": unavailable_arches,
        "conflicts": all_conflicts,
        "unavailable": all_unavailable,
        "first_divergence": first_div,
    }


def _loads_strict_json(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)


def check_workspace_image(
    workspace_root: Path,
    *,
    constellation_lock: Path | None = None,
    image_manifest: Path | None = None,
) -> dict[str, Any]:
    """Resolve every member of an image across all declared targets via real `cargo metadata`."""
    lock_path = constellation_lock or (workspace_root / "constellation.lock")
    if lock_path.is_symlink() or not lock_path.is_file():
        return {
            "schema": SCHEMA_CHECK,
            "evidence": "Static",
            "status": "did-not-run",
            "architectures": {},
            "passed_architectures": [],
            "failed_architectures": [],
            "unavailable_architectures": [],
            "conflicts": [],
            "unavailable": [{"code": "MissingConstellationLock", "detail": "constellation.lock missing or symlinked"}],
            "first_divergence": "image:MissingConstellationLock",
        }
    try:
        target_asup, suite_crates = load_constellation_policy(lock_path)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return {
            "schema": SCHEMA_CHECK,
            "evidence": "Static",
            "status": "did-not-run",
            "architectures": {},
            "passed_architectures": [],
            "failed_architectures": [],
            "unavailable_architectures": [],
            "conflicts": [],
            "unavailable": [{"code": "MalformedConstellationLock", "detail": str(exc)}],
            "first_divergence": "image:MalformedConstellationLock",
        }

    workspace_resolved = workspace_root.resolve()
    if image_manifest is not None:
        if image_manifest.is_symlink() or not image_manifest.is_file():
            return {
                "schema": SCHEMA_CHECK,
                "evidence": "Static",
                "status": "did-not-run",
                "architectures": {},
                "passed_architectures": [],
                "failed_architectures": [],
                "unavailable_architectures": [],
                "conflicts": [],
                "unavailable": [{"code": "MissingImageManifest", "detail": "image manifest missing or symlinked"}],
                "first_divergence": "image:MissingImageManifest",
            }
        try:
            manifest_data = _loads_strict_json(image_manifest.read_text(encoding="utf-8"))
            if not isinstance(manifest_data, dict):
                raise ValueError("image manifest must be a JSON object")
            raw_members = manifest_data.get("members")
            if not isinstance(raw_members, list) or not raw_members:
                raise ValueError("image manifest must contain a non-empty members list")
            members = []
            seen_member_ids: set[str] = set()
            for idx, m in enumerate(raw_members):
                if not isinstance(m, dict):
                    raise ValueError(f"image manifest member[{idx}] must be an object")
                for req_k in ("id", "manifest", "package"):
                    v = m.get(req_k)
                    if not isinstance(v, str) or not v.strip():
                        raise ValueError(f"image manifest member[{idx}] missing non-empty `{req_k}`")
                mid_clean = m["id"].strip()
                if mid_clean in seen_member_ids:
                    raise ValueError(f"image manifest duplicate member id `{mid_clean}`")
                seen_member_ids.add(mid_clean)
                raw_targets = m.get("targets", list(g2.LINUX_MUSL_TARGETS))
                if (
                    not isinstance(raw_targets, list)
                    or not raw_targets
                    or any(not isinstance(t, str) or not t.strip() for t in raw_targets)
                    or len(raw_targets) != len(set(raw_targets))
                ):
                    raise ValueError(f"image manifest member[{idx}] targets must be a non-empty list of unique strings")
                mrel = Path(m["manifest"])
                if mrel.is_absolute():
                    raise ValueError(f"image manifest member[{idx}] manifest path must be relative")
                cand_path = (workspace_resolved / mrel).resolve()
                if workspace_resolved != cand_path and workspace_resolved not in cand_path.parents:
                    raise ValueError(f"image manifest member[{idx}] manifest path escapes workspace root")
                members.append(
                    {
                        "id": m["id"].strip(),
                        "manifest": m["manifest"].strip(),
                        "package": m["package"].strip(),
                        "targets": [t.strip() for t in raw_targets],
                    }
                )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return {
                "schema": SCHEMA_CHECK,
                "evidence": "Static",
                "status": "did-not-run",
                "architectures": {},
                "passed_architectures": [],
                "failed_architectures": [],
                "unavailable_architectures": [],
                "conflicts": [],
                "unavailable": [{"code": "MalformedImageManifest", "detail": str(exc)}],
                "first_divergence": "image:MalformedImageManifest",
            }
    else:
        members = default_image_members()

    per_arch: dict[str, list[dict[str, Any]]] = {}
    lock_snapshots: list[tuple[Path, str, str, str, str]] = []

    for member in members:
        mid = str(member["id"])
        manifest_rel = str(member["manifest"])
        pkg = str(member["package"])
        targets = list(member.get("targets", g2.LINUX_MUSL_TARGETS))
        mpath = workspace_resolved / manifest_rel
        for tgt in targets:
            arch = _arch_bucket(tgt)
            if mpath.is_symlink() or not mpath.is_file():
                per_arch.setdefault(arch, []).append(
                    {
                        "member_id": mid,
                        "target": tgt,
                        "closure": None,
                        "error": f"missing or symlinked manifest {manifest_rel}",
                    }
                )
                continue
            lock_file = _locate_workspace_lock(mpath, workspace_resolved)
            if lock_file is None or lock_file.is_symlink():
                per_arch.setdefault(arch, []).append(
                    {
                        "member_id": mid,
                        "target": tgt,
                        "closure": None,
                        "error": f"missing or symlinked Cargo.lock within workspace for {manifest_rel}",
                    }
                )
                continue
            try:
                closure = ci.resolve_target_closure(mpath, pkg, tgt)
                lock_snapshots.append((lock_file, closure["lock_sha256"], arch, mid, tgt))
                per_arch.setdefault(arch, []).append(
                    {
                        "member_id": mid,
                        "target": tgt,
                        "closure": closure,
                        "error": None,
                    }
                )
            except ci.PROBE_ERRORS as exc:
                per_arch.setdefault(arch, []).append(
                    {
                        "member_id": mid,
                        "target": tgt,
                        "closure": None,
                        "error": str(exc),
                    }
                )

    # Re-verify every resolved Cargo.lock did not drift while other members resolved.
    for lock_file, expected_sha, arch, mid, tgt in lock_snapshots:
        try:
            current_sha = sha256_bytes(lock_file.read_bytes())
        except OSError:
            current_sha = ""
        if current_sha != expected_sha:
            for entry in per_arch.get(arch, []):
                if entry["member_id"] == mid and entry["target"] == tgt:
                    entry["closure"] = None
                    entry["error"] = "LockDigestDrift: Cargo.lock changed during image resolution"

    return evaluate_image_closures(
        per_arch_closures=per_arch,
        target_asupersync_version=target_asup,
        suite_crates=suite_crates,
        require_at_least_one_runtime=True,
    )


def _locate_workspace_lock(manifest_path: Path, workspace_root: Path | None = None) -> Path | None:
    cur = manifest_path.resolve().parent
    bound = workspace_root.resolve() if workspace_root is not None else None
    for _ in range(12):
        if bound is not None and cur != bound and bound not in cur.parents:
            return None
        candidate = cur / "Cargo.lock"
        if candidate.is_symlink():
            return candidate
        if candidate.is_file():
            return candidate
        if cur == bound or cur.parent == cur:
            break
        cur = cur.parent
    return None


# ---------------------------------------------------------------------------
# Matched self-contained multi-member Cargo image fixture builder (offline!)
# ---------------------------------------------------------------------------


def _write_crate(path: Path, name: str, version: str, deps_toml: str = "") -> None:
    src = path / "src"
    src.mkdir(parents=True, exist_ok=True)
    cargo = f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n\n[dependencies]\n{deps_toml}'
    (path / "Cargo.toml").write_text(cargo, encoding="utf-8")
    (src / "lib.rs").write_text("pub fn marker() -> u32 { 1 }\n", encoding="utf-8")


def _generate_offline_lock(crate_dir: Path) -> None:
    subprocess.run(
        [
            "cargo",
            "generate-lockfile",
            "--offline",
            "--manifest-path",
            str(crate_dir / "Cargo.toml"),
        ],
        cwd=str(crate_dir),
        capture_output=True,
        check=True,
        timeout=60,
    )


def build_matched_image_fixture(
    root: Path,
    *,
    defect: str = "none",
    target_asup_version: str = "0.7.0",
) -> tuple[Path, Path, str]:
    """Build a real self-contained 2-binary Cargo image fixture with zero network access.

    Supported `defect` modes (strictly one defect per fixture):
      - "none"                   : single-source control (both svc_a and svc_b link vendor/asup_primary 0.7.0)
      - "extra-runtime-line"     : svc_b links vendor/asup_alt 0.6.2 (extra runtime version line)
      - "extra-runtime-source"   : svc_b links vendor/asup_alt_src 0.7.0 (same version, different source!)
      - "independent-raptorq"    : svc_b also links vendor/raptorq_ext 2.0.0 (independent RaptorQ codec)
      - "aarch64-only-runtime"   : svc_b links vendor/asup_alt 0.6.2 ONLY on cfg(target_arch = "aarch64")
      - "mixed-suite-crate"      : svc_a links franken_kernel 0.7.0, svc_b links franken_kernel 0.6.9
      - "missing-lock"           : svc_b has no Cargo.lock (triggers did-not-run exit 2)
    """
    root.mkdir(parents=True, exist_ok=True)
    vendor = root / "vendor"
    _write_crate(vendor / "asup_primary", "asupersync", target_asup_version)
    _write_crate(vendor / "fk_primary", "franken_kernel", "0.7.0")

    # Binary A (standalone workspace svc_a) — ALWAYS clean baseline
    svc_a = root / "bins" / "svc_a"
    _write_crate(
        svc_a,
        "svc_a",
        "0.1.0",
        'asupersync = { path = "../../vendor/asup_primary" }\n'
        'franken_kernel = { path = "../../vendor/fk_primary" }\n',
    )
    _generate_offline_lock(svc_a)

    # Binary B (standalone workspace svc_b) — clean or exact single defect
    svc_b = root / "bins" / "svc_b"
    b_deps = (
        'asupersync = { path = "../../vendor/asup_primary" }\n'
        'franken_kernel = { path = "../../vendor/fk_primary" }\n'
    )

    if defect == "none":
        pass
    elif defect == "extra-runtime-line":
        _write_crate(vendor / "asup_alt", "asupersync", "0.6.2")
        b_deps = (
            'asupersync = { path = "../../vendor/asup_alt" }\n'
            'franken_kernel = { path = "../../vendor/fk_primary" }\n'
        )
    elif defect == "extra-runtime-source":
        _write_crate(vendor / "asup_alt_src", "asupersync", target_asup_version)
        b_deps = (
            'asupersync = { path = "../../vendor/asup_alt_src" }\n'
            'franken_kernel = { path = "../../vendor/fk_primary" }\n'
        )
    elif defect == "independent-raptorq":
        _write_crate(vendor / "raptorq_ext", "raptorq", "2.0.0")
        b_deps = (
            'asupersync = { path = "../../vendor/asup_primary" }\n'
            'franken_kernel = { path = "../../vendor/fk_primary" }\n'
            'raptorq = { path = "../../vendor/raptorq_ext" }\n'
        )
    elif defect == "aarch64-only-runtime":
        _write_crate(vendor / "asup_alt", "asupersync", "0.6.2")
        b_deps = (
            'asupersync = { path = "../../vendor/asup_primary" }\n'
            'franken_kernel = { path = "../../vendor/fk_primary" }\n\n'
            '[target.\'cfg(target_arch = "aarch64")\'.dependencies]\n'
            'asupersync_arm = { package = "asupersync", path = "../../vendor/asup_alt" }\n'
        )
    elif defect == "mixed-suite-crate":
        _write_crate(vendor / "fk_alt", "franken_kernel", "0.6.9")
        b_deps = (
            'asupersync = { path = "../../vendor/asup_primary" }\n'
            'franken_kernel = { path = "../../vendor/fk_alt" }\n'
        )
    elif defect == "missing-lock":
        pass
    else:
        raise ValueError(f"unknown fixture defect mode: {defect!r}")

    _write_crate(svc_b, "svc_b", "0.1.0", b_deps)
    if defect != "missing-lock":
        _generate_offline_lock(svc_b)

    constellation_txt = (
        '[meta]\n'
        'schema = 1\n\n'
        '[convergence]\n'
        f'target_asupersync_line = "{target_asup_version}"\n'
        'target_raptorq_source = "asupersync-builtin"\n\n'
        '[[project]]\n'
        'id = "asupersync"\n'
        'nested_crates = [{ crate = "franken_kernel" }]\n'
    )
    (root / "constellation.lock").write_text(constellation_txt, encoding="utf-8")

    manifest_payload = {
        "schema": "gov03-g3-image-manifest-v1",
        "members": [
            {
                "id": "svc_a",
                "manifest": "bins/svc_a/Cargo.toml",
                "package": "svc_a",
                "surface": "fixture-service",
                "targets": list(g2.LINUX_MUSL_TARGETS),
            },
            {
                "id": "svc_b",
                "manifest": "bins/svc_b/Cargo.toml",
                "package": "svc_b",
                "surface": "fixture-service",
                "targets": list(g2.LINUX_MUSL_TARGETS),
            },
        ],
    }
    manifest_path = root / "image_manifest.json"
    manifest_txt = json.dumps(manifest_payload, indent=2, sort_keys=True)
    manifest_path.write_text(manifest_txt, encoding="utf-8")

    digest_src = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            digest_src.update(str(p.relative_to(root)).encode("utf-8"))
            digest_src.update(b"\0")
            digest_src.update(p.read_bytes())
    return root, manifest_path, digest_src.hexdigest()


# ---------------------------------------------------------------------------
# E2E reconciliation & runner
# ---------------------------------------------------------------------------


def plan_gap(
    events: list[dict[str, Any]],
    expected_run: str,
    expected_attempt: int,
    planned: tuple[str, ...] = PLANNED_CASES,
) -> str | None:
    """Reconcile terminal E2E outcomes against `planned`; reject zero/missing/dup/mixed runs."""
    if not events:
        return "zero terminal cases recorded"
    bad_meta = [
        ev.get("case") if isinstance(ev, dict) else f"non-dict:{type(ev).__name__}"
        for ev in events
        if (
            not isinstance(ev, dict)
            or ev.get("run") != expected_run
            or type(ev.get("attempt")) is not int
            or ev.get("attempt") != expected_attempt
        )
    ]
    if bad_meta:
        return f"mixed run/attempt metadata on cases {bad_meta}"
    ended = [(ev.get("step"), ev.get("case")) for ev in events]
    expected = list(enumerate(planned, start=1))
    if ended == expected:
        return None
    missing = [pair for pair in expected if pair not in ended]
    foreign = [pair for pair in ended if pair not in expected]
    twice = sorted({pair for pair in ended if ended.count(pair) > 1})
    return f"{len(expected)} planned, {len(ended)} ended; missing={missing}, foreign={foreign}, twice={twice}"


def _run_cli(
    args: list[str],
    *,
    canary: str,
) -> tuple[int, dict[str, Any], str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_GOV03_G3_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-IB", str(Path(__file__).resolve()), *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    leaked = (canary in proc.stdout) or (canary in proc.stderr)
    payload: dict[str, Any] = {}
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = {"parse_error": "invalid JSON stdout"}
    return proc.returncode, payload, proc.stdout, proc.stderr, elapsed_ms, leaked


def run_e2e_suite(events_path: Path | None, reproducer_dir: Path | None) -> int:
    run_id = f"gov03-g3-{uuid.uuid4().hex[:10]}"
    attempt = 1
    tree = git_tree_rev(ROOT)
    canary = f"CANARY_GOV03_G3_{uuid.uuid4().hex[:12]}"
    scratch_base = os.getenv("BIG_SCRATCH") or None
    scratch = Path(tempfile.mkdtemp(prefix="fos-gov03-g3-e2e-", dir=scratch_base))
    repro_root = reproducer_dir or (scratch / "reproducers")
    repro_root.mkdir(parents=True, exist_ok=True)
    events: list[dict[str, Any]] = []
    failures: list[str] = []
    did_not_run = False
    control_digest_first: str | None = None

    try:
        def record_case(
            step: int,
            case_id: str,
            cli_args: list[str],
            fixture_digest: str,
            expected_rc: int,
            expected_summary: str,
            validate: Any,
            *,
            roots: tuple[Path, ...] = (),
        ) -> dict[str, Any]:
            nonlocal did_not_run
            rc, payload, out, err, dur_ms, leaked = _run_cli(cli_args, canary=canary)
            conflict_codes = sorted({c.get("code", "") for c in payload.get("conflicts", [])})
            unavail_codes = sorted({u.get("code", "") for u in payload.get("unavailable", [])})
            err_msg: str | None = None
            if leaked:
                err_msg = "secret canary leaked into CLI output"
            elif rc != expected_rc:
                err_msg = f"expected rc={expected_rc}, got rc={rc} status={payload.get('status')} conflicts={conflict_codes} unavail={unavail_codes}"
            else:
                err_msg = validate(payload, conflict_codes, unavail_codes)

            outcome = "passed" if err_msg is None else "failed"
            if err_msg is not None:
                if rc == 2 and expected_rc != 2:
                    did_not_run = True
                    outcome = "did-not-run"
                else:
                    failures.append(f"{case_id}: {err_msg}")

            replay_cmd = redact_text(
                " ".join(["python3", "-IB", "scripts/gov03_g3_image_check.py", *cli_args]),
                canary=canary,
                roots=(scratch, *roots),
            )
            repro_file = repro_root / f"{step:02d}_{case_id}.json"
            repro_payload = {
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "tree": tree,
                "embedding": "Static",
                "fixture_digest": fixture_digest,
                "replay_cmd": replay_cmd,
                "expected_rc": expected_rc,
                "observed_rc": rc,
                "status": payload.get("status"),
                "conflicts": conflict_codes,
                "unavailable": unavail_codes,
                "first_divergence": payload.get("first_divergence"),
                "stderr_redacted": redact_text(err, canary=canary, roots=(scratch, *roots))[:500],
            }
            repro_file.write_text(json.dumps(repro_payload, indent=2, sort_keys=True), encoding="utf-8")

            ev = {
                "schema": SCHEMA_EVENT,
                "run": run_id,
                "attempt": attempt,
                "step": step,
                "case": case_id,
                "duration_ms": dur_ms,
                "tree": tree,
                "target": "x86_64+aarch64",
                "embedding": "Static",
                "inputs": redact_text(" ".join(cli_args), canary=canary, roots=(scratch, *roots)),
                "fixture_digest": fixture_digest,
                "expected": expected_summary,
                "observed": {
                    "rc": rc,
                    "status": payload.get("status"),
                    "conflicts": conflict_codes,
                    "unavailable": unavail_codes,
                    "passed_architectures": payload.get("passed_architectures", []),
                    "failed_architectures": payload.get("failed_architectures", []),
                },
                "counts": {
                    "conflicts": len(payload.get("conflicts", [])),
                    "unavailable": len(payload.get("unavailable", [])),
                },
                "first_divergence": err_msg or payload.get("first_divergence"),
                "outcome": outcome,
                "reason": "ok" if err_msg is None else redact_text(err_msg, canary=canary, roots=(scratch, *roots)),
                "replay_cmd": replay_cmd,
                "reproducer": redact_text(str(repro_file), canary=canary, roots=(scratch,)),
            }
            events.append(ev)
            return payload

        # 1. Live repository whole-image convergence check across all 11 shipped binaries on x86_64 + aarch64
        live_lock_sha = sha256_bytes((ROOT / "constellation.lock").read_bytes())
        record_case(
            1,
            "g3-live-repo-image-convergence-clean",
            ["--check", "--workspace-root", str(ROOT)],
            live_lock_sha,
            0,
            "rc=0 passed on both x86_64 and aarch64 with 0 conflicts",
            lambda p, c, u: (
                None
                if p.get("status") == "passed"
                and set(p.get("passed_architectures", [])) == {"x86_64", "aarch64"}
                and not c
                and not u
                else f"unexpected live repo result: status={p.get('status')} conflicts={c} unavail={u}"
            ),
            roots=(ROOT,),
        )

        # 2. Notes single-source control fixture
        f_ctrl, m_ctrl, d_ctrl = build_matched_image_fixture(scratch / "fx_control", defect="none")
        p_ctrl = record_case(
            2,
            "g3-notes-single-source-control-accepted",
            ["--check", "--workspace-root", str(f_ctrl), "--image-manifest", str(m_ctrl)],
            d_ctrl,
            0,
            "rc=0 passed single-source control on x86_64 + aarch64",
            lambda p, c, u: (
                None
                if p.get("status") == "passed"
                and set(p.get("passed_architectures", [])) == {"x86_64", "aarch64"}
                and not c
                and not u
                else f"control did not pass cleanly: {p.get('status')} c={c} u={u}"
            ),
        )
        control_digest_first = p_ctrl.get("image_digest")

        # 3. Notes defect 1: extra runtime version line (0.6.2 alongside 0.7.0)
        f_rt, m_rt, d_rt = build_matched_image_fixture(scratch / "fx_extra_rt", defect="extra-runtime-line")
        record_case(
            3,
            "g3-notes-extra-runtime-line-rejected",
            ["--check", "--workspace-root", str(f_rt), "--image-manifest", str(m_rt)],
            d_rt,
            1,
            "rc=1 MixedRuntimeLine + AsupersyncVersionMismatch only (no RaptorQ false positives)",
            lambda p, c, _u: (
                None
                if set(c) == {"MixedRuntimeLine", "AsupersyncVersionMismatch"}
                and set(p.get("failed_architectures", [])) == {"x86_64", "aarch64"}
                else f"expected MixedRuntimeLine + AsupersyncVersionMismatch on both arches, got {c}"
            ),
        )

        # 4. Same runtime version (0.7.0) resolved from two distinct sources
        f_rts, m_rts, d_rts = build_matched_image_fixture(scratch / "fx_extra_rt_src", defect="extra-runtime-source")
        record_case(
            4,
            "g3-notes-extra-runtime-source-same-version-rejected",
            ["--check", "--workspace-root", str(f_rts), "--image-manifest", str(m_rts)],
            d_rts,
            1,
            "rc=1 MixedRuntimeSource only (same version, distinct source)",
            lambda p, c, _u: (
                None
                if c == ["MixedRuntimeSource"]
                and set(p.get("failed_architectures", [])) == {"x86_64", "aarch64"}
                else f"expected exactly ['MixedRuntimeSource'], got {c}"
            ),
        )

        # 5. Notes defect 2: independently sourced external RaptorQ codec
        f_rq, m_rq, d_rq = build_matched_image_fixture(scratch / "fx_indep_rq", defect="independent-raptorq")
        record_case(
            5,
            "g3-notes-independent-raptorq-codec-rejected",
            ["--check", "--workspace-root", str(f_rq), "--image-manifest", str(m_rq)],
            d_rq,
            1,
            "rc=1 IndependentRaptorqCodec + MultipleRaptorqSources only (no runtime false positives)",
            lambda p, c, _u: (
                None
                if set(c) == {"IndependentRaptorqCodec", "MultipleRaptorqSources"}
                and set(p.get("failed_architectures", [])) == {"x86_64", "aarch64"}
                else f"expected IndependentRaptorqCodec + MultipleRaptorqSources, got {c}"
            ),
        )

        # 6. Dual-arch isolation: aarch64-only mixed runtime leaves x86_64 passed
        f_arm, m_arm, d_arm = build_matched_image_fixture(scratch / "fx_arm_only", defect="aarch64-only-runtime")
        record_case(
            6,
            "g3-aarch64-only-mixed-runtime-rejected",
            ["--check", "--workspace-root", str(f_arm), "--image-manifest", str(m_arm)],
            d_arm,
            1,
            "rc=1 fails ONLY aarch64 (MixedRuntimeLine) while x86_64 stays passed",
            lambda p, c, _u: (
                None
                if set(c) == {"MixedRuntimeLine", "AsupersyncVersionMismatch"}
                and p.get("passed_architectures") == ["x86_64"]
                and p.get("failed_architectures") == ["aarch64"]
                else f"expected x86_64 passed + aarch64 failed, got passed={p.get('passed_architectures')} failed={p.get('failed_architectures')} c={c}"
            ),
        )

        # 7. Mixed suite crate version across two binaries in one image
        f_sc, m_sc, d_sc = build_matched_image_fixture(scratch / "fx_mixed_suite", defect="mixed-suite-crate")
        record_case(
            7,
            "g3-mixed-suite-crate-version-rejected",
            ["--check", "--workspace-root", str(f_sc), "--image-manifest", str(m_sc)],
            d_sc,
            1,
            "rc=1 MixedSuiteCrateSource on franken_kernel only",
            lambda p, c, _u: (
                None
                if c == ["MixedSuiteCrateSource"]
                and all(row.get("crate") == "franken_kernel" for row in p.get("conflicts", []))
                else f"expected MixedSuiteCrateSource on franken_kernel, got c={c}"
            ),
        )

        # 8. Missing member Cargo.lock yields did-not-run (exit 2), distinct from failed (exit 1)
        f_ml, m_ml, d_ml = build_matched_image_fixture(scratch / "fx_missing_lock", defect="missing-lock")
        record_case(
            8,
            "g3-missing-member-lock-did-not-run",
            ["--check", "--workspace-root", str(f_ml), "--image-manifest", str(m_ml)],
            d_ml,
            2,
            "rc=2 did-not-run with UnavailableMemberClosure",
            lambda p, c, u: (
                None
                if p.get("status") == "did-not-run"
                and not c
                and "UnavailableMemberClosure" in u
                else f"expected did-not-run + UnavailableMemberClosure, got status={p.get('status')} c={c} u={u}"
            ),
        )

        # 9. Repeat single-source control determinism check
        record_case(
            9,
            "g3-repeat-single-source-determinism-control",
            ["--check", "--workspace-root", str(f_ctrl), "--image-manifest", str(m_ctrl)],
            d_ctrl,
            0,
            "rc=0 identical image_digest across repeat run",
            lambda p, c, u: (
                None
                if p.get("status") == "passed"
                and not c
                and not u
                and p.get("image_digest") == control_digest_first
                else f"repeat digest mismatch: {p.get('image_digest')} != {control_digest_first}"
            ),
        )

        gap = plan_gap(events, expected_run=run_id, expected_attempt=attempt)
        out_events = events_path or (scratch / "events.jsonl")
        out_events.parent.mkdir(parents=True, exist_ok=True)
        with out_events.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

        status = "failed" if failures else "did-not-run" if (did_not_run or gap) else "passed"
        summary = {
            "schema": "gov03-g3-e2e-summary-v1",
            "run": run_id,
            "attempt": attempt,
            "tree": tree,
            "embedding": "Static",
            "status": status,
            "plan_gap": gap,
            "cases_planned": len(PLANNED_CASES),
            "cases_total": len(events),
            "cases_passed": sum(1 for e in events if e["outcome"] == "passed"),
            "cases_failed": len(failures),
            "events_path": str(out_events) if events_path else "<SCRATCH>/events.jsonl",
            "failures": failures,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 1 if failures else 2 if (did_not_run or gap) else 0
    finally:
        if reproducer_dir is None:
            shutil.rmtree(scratch, ignore_errors=True)
        else:
            # Remove scratch fixtures while keeping caller-requested reproducer_dir intact.
            shutil.rmtree(scratch, ignore_errors=True)


# ---------------------------------------------------------------------------
# Focused unit tests (`--unit`)
# ---------------------------------------------------------------------------


class Gov03G3ImageCheckUnitTests(unittest.TestCase):
    def _mk_closure(
        self,
        member: str,
        target: str,
        *,
        runtimes: list[dict[str, Any]],
        codecs: list[dict[str, Any]] | None = None,
        packages: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "member_id": member,
            "target": target,
            "error": None,
            "closure": {
                "status": "observed",
                "closure_sha256": sha256_bytes(f"{member}:{target}:{len(runtimes)}".encode()),
                "runtimes": runtimes,
                "external_codecs": codecs or [],
                "packages": packages or [],
            },
        }

    def test_single_defect_isolation_extra_runtime_vs_independent_raptorq(self) -> None:
        rt_ok = {
            "package": "asupersync",
            "version": "0.7.0",
            "source": "registry+crates.io",
            "source_sha256": "a" * 64,
            "checksum": "1" * 64,
            "route": ["svc_a", "asupersync"],
        }
        rt_old = {
            "package": "asupersync",
            "version": "0.6.2",
            "source": "registry+crates.io",
            "source_sha256": "a" * 64,
            "checksum": "2" * 64,
            "route": ["svc_b", "asupersync"],
        }
        rt_other_src = {
            "package": "asupersync",
            "version": "0.7.0",
            "source": "git+https://example.invalid/asupersync#deadbeef",
            "source_sha256": "b" * 64,
            "checksum": None,
            "route": ["svc_b", "asupersync"],
        }
        rq_ext = {
            "package": "raptorq",
            "version": "2.0.0",
            "source": "registry+crates.io",
            "source_sha256": "c" * 64,
            "checksum": "3" * 64,
            "route": ["svc_b", "raptorq"],
        }

        # Control passes cleanly.
        ctrl = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                    self._mk_closure("svc_b", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync", "franken_kernel"},
        )
        self.assertEqual(ctrl["status"], "passed")
        self.assertEqual(ctrl["conflicts"], [])

        # Extra runtime line fails ONLY on runtime codes.
        res_ver = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                    self._mk_closure("svc_b", "x86_64-unknown-linux-musl", runtimes=[rt_old]),
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync", "franken_kernel"},
        )
        self.assertEqual(res_ver["status"], "failed")
        self.assertEqual({c["code"] for c in res_ver["conflicts"]}, {"MixedRuntimeLine", "AsupersyncVersionMismatch"})

        # Same version from distinct source fails with MixedRuntimeSource only.
        res_src = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                    self._mk_closure("svc_b", "x86_64-unknown-linux-musl", runtimes=[rt_other_src]),
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync", "franken_kernel"},
        )
        self.assertEqual(res_src["status"], "failed")
        self.assertEqual([c["code"] for c in res_src["conflicts"]], ["MixedRuntimeSource"])

        # Independent RaptorQ codec fails ONLY on RaptorQ codes.
        res_rq = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                    self._mk_closure("svc_b", "x86_64-unknown-linux-musl", runtimes=[rt_ok], codecs=[rq_ext]),
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync", "franken_kernel"},
        )
        self.assertEqual(res_rq["status"], "failed")
        self.assertEqual({c["code"] for c in res_rq["conflicts"]}, {"IndependentRaptorqCodec", "MultipleRaptorqSources"})

    def test_dual_arch_isolation_and_did_not_run_separation(self) -> None:
        rt_ok = {
            "package": "asupersync",
            "version": "0.7.0",
            "source": "registry+crates.io",
            "source_sha256": "a" * 64,
            "checksum": "1" * 64,
            "route": ["svc_a", "asupersync"],
        }
        rt_bad = dict(rt_ok, version="0.6.2", route=["svc_b", "asupersync"])
        res = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok])],
                "aarch64": [
                    self._mk_closure("svc_a", "aarch64-unknown-linux-musl", runtimes=[rt_ok]),
                    self._mk_closure("svc_b", "aarch64-unknown-linux-musl", runtimes=[rt_bad]),
                ],
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync"},
        )
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["passed_architectures"], ["x86_64"])
        self.assertEqual(res["failed_architectures"], ["aarch64"])

        # Unavailable member without conflicts yields did-not-run, NOT passed or failed.
        res_unavail = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    self._mk_closure("svc_a", "x86_64-unknown-linux-musl", runtimes=[rt_ok]),
                    {"member_id": "svc_b", "target": "x86_64-unknown-linux-musl", "closure": None, "error": "missing lock"},
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync"},
        )
        self.assertEqual(res_unavail["status"], "did-not-run")
        self.assertEqual(res_unavail["conflicts"], [])
        self.assertEqual(res_unavail["unavailable_architectures"], ["x86_64"])

        # Empty architecture entry list and unknown closure status MUST fail closed as did-not-run.
        res_empty_arch = evaluate_image_closures(
            per_arch_closures={"x86_64": []},
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync"},
            require_at_least_one_runtime=False,
        )
        self.assertEqual(res_empty_arch["status"], "did-not-run")
        res_bad_status = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    {
                        "member_id": "svc_a",
                        "target": "x86_64-unknown-linux-musl",
                        "error": None,
                        "closure": {"status": "error", "runtimes": [rt_ok], "external_codecs": [], "packages": []},
                    }
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync"},
        )
        self.assertEqual(res_bad_status["status"], "did-not-run")

        # Member closure with status="conflict" MUST NEVER pass even if runtimes list has 1 entry.
        res_member_conflict = evaluate_image_closures(
            per_arch_closures={
                "x86_64": [
                    {
                        "member_id": "svc_a",
                        "target": "x86_64-unknown-linux-musl",
                        "error": None,
                        "closure": {
                            "status": "conflict",
                            "conflicts": ["multiple_asupersync_packages"],
                            "closure_sha256": "a" * 64,
                            "runtimes": [rt_ok],
                            "external_codecs": [],
                            "packages": [],
                        },
                    }
                ]
            },
            target_asupersync_version="0.7.0",
            suite_crates={"asupersync"},
        )
        self.assertEqual(res_member_conflict["status"], "failed")
        self.assertEqual([c["code"] for c in res_member_conflict["conflicts"]], ["MemberClosureConflict"])

        # Malformed image manifests (array JSON, empty targets, duplicate member ids, path traversal, symlinks) fail closed.
        with tempfile.TemporaryDirectory(prefix="fos-gov03-g3-malformed-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            td_path = Path(td)
            f_ok, m_ok, _ = build_matched_image_fixture(td_path / "ws", defect="none")
            for name, payload in (
                ("array.json", []),
                (
                    "empty_targets.json",
                    {"members": [{"id": "svc_a", "manifest": "bins/svc_a/Cargo.toml", "package": "svc_a", "targets": []}]},
                ),
                (
                    "dup_member.json",
                    {
                        "members": [
                            {"id": "svc_a", "manifest": "bins/svc_a/Cargo.toml", "package": "svc_a"},
                            {"id": "svc_a", "manifest": "bins/svc_b/Cargo.toml", "package": "svc_b"},
                        ]
                    },
                ),
                (
                    "traversal.json",
                    {"members": [{"id": "svc_a", "manifest": "../../Cargo.toml", "package": "svc_a"}]},
                ),
            ):
                mp = td_path / name
                mp.write_text(json.dumps(payload), encoding="utf-8")
                bad_rep = check_workspace_image(f_ok, image_manifest=mp)
                self.assertEqual(bad_rep["status"], "did-not-run", (name, bad_rep))
                self.assertEqual(bad_rep["first_divergence"], "image:MalformedImageManifest", (name, bad_rep))
            sym_manifest = td_path / "sym_manifest.json"
            sym_manifest.symlink_to(m_ok)
            sym_rep = check_workspace_image(f_ok, image_manifest=sym_manifest)
            self.assertEqual(sym_rep["status"], "did-not-run", sym_rep)
            self.assertEqual(sym_rep["first_divergence"], "image:MissingImageManifest", sym_rep)

            # Duplicate JSON keys and NaN in image manifest fail closed.
            for fname, raw_json in (
                ("dup_key.json", '{"members":[],"members":[]}'),
                ("nan_manifest.json", '{"members":NaN}'),
            ):
                p = td_path / fname
                p.write_text(raw_json, encoding="utf-8")
                bad_j = check_workspace_image(f_ok, image_manifest=p)
                self.assertEqual(bad_j["status"], "did-not-run", (fname, bad_j))
                self.assertEqual(bad_j["first_divergence"], "image:MalformedImageManifest", (fname, bad_j))

            # _locate_workspace_lock must NEVER escape workspace_root to an ancestor Cargo.lock,
            # and symlinked member Cargo.lock must be refused.
            outer_ws = td_path / "outer_with_lock"
            inner_ws = outer_ws / "inner_no_lock"
            (inner_ws / "pkg").mkdir(parents=True)
            (outer_ws / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            (inner_ws / "pkg" / "Cargo.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\n', encoding="utf-8")
            self.assertIsNone(_locate_workspace_lock(inner_ws / "pkg" / "Cargo.toml", inner_ws))
            (inner_ws / "pkg" / "Cargo.lock").symlink_to(outer_ws / "Cargo.lock")
            self.assertTrue(_locate_workspace_lock(inner_ws / "pkg" / "Cargo.toml", inner_ws).is_symlink())

    def test_matched_cargo_fixtures_control_and_both_notes_defects(self) -> None:
        base_dir = os.getenv("BIG_SCRATCH") or None
        with tempfile.TemporaryDirectory(prefix="fos-gov03-g3-unit-", dir=base_dir) as td:
            td_path = Path(td)
            f_ok, m_ok, _ = build_matched_image_fixture(td_path / "ok", defect="none")
            rep_ok = check_workspace_image(f_ok, image_manifest=m_ok)
            self.assertEqual(rep_ok["status"], "passed", rep_ok)

            f_rt, m_rt, _ = build_matched_image_fixture(td_path / "rt", defect="extra-runtime-line")
            rep_rt = check_workspace_image(f_rt, image_manifest=m_rt)
            self.assertEqual(rep_rt["status"], "failed", rep_rt)
            self.assertEqual({c["code"] for c in rep_rt["conflicts"]}, {"MixedRuntimeLine", "AsupersyncVersionMismatch"})

            f_rq, m_rq, _ = build_matched_image_fixture(td_path / "rq", defect="independent-raptorq")
            rep_rq = check_workspace_image(f_rq, image_manifest=m_rq)
            self.assertEqual(rep_rq["status"], "failed", rep_rq)
            self.assertEqual({c["code"] for c in rep_rq["conflicts"]}, {"IndependentRaptorqCodec", "MultipleRaptorqSources"})

    def test_plan_gap_rejects_zero_missing_duplicate_and_mixed_attempts(self) -> None:
        sample = ("c1", "c2")
        good = [
            {"run": "r1", "attempt": 1, "step": 1, "case": "c1"},
            {"run": "r1", "attempt": 1, "step": 2, "case": "c2"},
        ]
        self.assertIsNone(plan_gap(good, "r1", 1, sample))
        self.assertIsNotNone(plan_gap([], "r1", 1, sample))
        self.assertIsNotNone(plan_gap(good[:1], "r1", 1, sample))
        self.assertIsNotNone(plan_gap([good[0], good[0]], "r1", 1, sample))
        self.assertIsNotNone(plan_gap([good[0], dict(good[1], attempt=2)], "r1", 1, sample))
        self.assertIsNotNone(plan_gap([good[0], dict(good[1], run="r-other")], "r1", 1, sample))
        self.assertIsNotNone(plan_gap([good[0], dict(good[1], attempt=True)], "r1", 1, sample))
        self.assertIsNotNone(plan_gap([good[0], "non-dict"], "r1", 1, sample))  # type: ignore[list-item]

    def test_redact_text_strips_canary_and_workspace_paths(self) -> None:
        raw = "secret=CANARY_123 path=/tmp/fake-ws/bins/svc_b/Cargo.toml"
        red = redact_text(raw, canary="CANARY_123", roots=(Path("/tmp/fake-ws"),))
        self.assertNotIn("CANARY_123", red)
        self.assertNotIn("/tmp/fake-ws", red)
        self.assertIn("[REDACTED_CANARY]", red)
        self.assertIn("<WORKSPACE>", red)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GOV.03 G3 whole-image convergence verifier (fos-6pihh).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--unit", action="store_true", help="Run focused unit tests")
    group.add_argument("--check", action="store_true", help="Check a workspace or image manifest")
    group.add_argument("--e2e", action="store_true", help="Run full scripted E2E suite")
    parser.add_argument("--workspace-root", type=Path, default=ROOT)
    parser.add_argument("--constellation-lock", type=Path, default=None)
    parser.add_argument("--image-manifest", type=Path, default=None)
    parser.add_argument("--events", type=Path, default=None)
    parser.add_argument("--reproducer-dir", type=Path, default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov03G3ImageCheckUnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1

    if args.check:
        report = check_workspace_image(
            args.workspace_root,
            constellation_lock=args.constellation_lock,
            image_manifest=args.image_manifest,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return {"passed": 0, "failed": 1, "did-not-run": 2}[report["status"]]

    return run_e2e_suite(args.events, args.reproducer_dir)


if __name__ == "__main__":
    sys.exit(main())
