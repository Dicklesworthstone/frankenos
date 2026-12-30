#!/usr/bin/env python3
"""GOV.03 G2 (`fos-2c5ed`): Dual-architecture loader and native image closure verifier.

Resolves and checks the locked Cargo dependency closures of:
  1. The native UEFI loader & kernel boot image (`fos-boot`) on BOTH `x86_64-unknown-uefi`
     and `aarch64-unknown-uefi`.
  2. All shipped G2 services, drivers, runtime unwinder, and tools (`atlasd`, `ffsd`,
     `depotd`, `hosted-plane`, `fos-image`, `fos-sh`, `fos-utils`, `nervec`,
     `fos-drv-virtio`, `fos-frame-unwind`) on BOTH `x86_64-unknown-linux-musl` and
     `aarch64-unknown-linux-musl`.
  3. Optional `LBC.01` standalone loader / libc closure on both `x86_64` and `aarch64`
     (honestly reporting `constellation.lock` `frankenlibc` admission status while UCR-10 is open).

Never merges architectures. When compared against a baseline (or when a policy violation
appears on one architecture only), identifies the exact changed target, expected vs observed
closure digest (`closure_sha256`), and exact dependency path (`root -> ... -> crate`), even
when the other architecture is completely unchanged.

Invocation:
  python3 -IB scripts/gov03_g2_closure.py --unit
  python3 -IB scripts/gov03_g2_closure.py --check [--workspace-root DIR] [--baseline PATH]
  python3 -IB scripts/gov03_g2_closure.py --e2e [--events PATH] [--reproducer-dir DIR]

Exit codes (C5 three-state contract):
  0  passed       — every planned dual-arch closure resolved and matched policy/baseline
  1  failed       — policy violation, architecture drift, or assertion failure
  2  did-not-run  — missing input, unavailable Cargo resolution, or incomplete/mismatched cases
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

UEFI_TARGETS: tuple[str, str] = ("x86_64-unknown-uefi", "aarch64-unknown-uefi")
LINUX_MUSL_TARGETS: tuple[str, str] = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
LINUX_GNU_TARGETS: tuple[str, str] = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")

# Cargo `links = "..."` crates audited to emit ZERO native library links (pure Cargo singleton-version guard).
# Permitted ONLY on non-loader consumers when (package, version, links, source) AND build.rs SHA-256 all match.
# rayon-core 1.13.0 build.rs (4 lines): emits only `cargo:rerun-if-changed=build.rs`.
KNOWN_SINGLETON_CARGO_LINKS: dict[tuple[str, str, str, str], str] = {
    (
        "rayon-core",
        "1.13.0",
        "rayon-core",
        "registry+https://github.com/rust-lang/crates.io-index",
    ): "fa31cb198b772600d100a7c403ddedccef637d2e6b2da431fa7f02ca41307fc6",
}

# Shipped G2 loader and native image consumers.
G2_CONSUMERS: tuple[dict[str, Any], ...] = (
    {
        "id": "fos-boot",
        "manifest": "crates/frame/fos-boot/Cargo.toml",
        "package": "fos-boot",
        "surface": "loader-native",
        "targets": UEFI_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": True,
    },
    {
        "id": "atlasd",
        "manifest": "crates/services/atlasd/Cargo.toml",
        "package": "atlasd",
        "surface": "shipped-service",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": True,
        "allow_custom_build": True,
        "forbid_lab_features": False,
    },
    {
        "id": "ffsd",
        "manifest": "crates/services/ffsd/Cargo.toml",
        "package": "ffsd",
        "surface": "shipped-service",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": True,
        "allow_custom_build": True,
        "forbid_lab_features": False,
    },
    {
        "id": "depotd",
        "manifest": "crates/services/depotd/Cargo.toml",
        "package": "depotd",
        "surface": "shipped-native-service",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "hosted-plane",
        "manifest": "crates/services/hosted-plane/Cargo.toml",
        "package": "hosted-plane",
        "surface": "shipped-native-service",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "fos-drv-virtio",
        "manifest": "crates/drivers/fos-drv-virtio/Cargo.toml",
        "package": "fos-drv-virtio",
        "surface": "shipped-driver",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "fos-frame-unwind",
        "manifest": "crates/sys/fos-frame-unwind/Cargo.toml",
        "package": "fos-frame-unwind",
        "surface": "shipped-user-runtime",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "fos-image",
        "manifest": "crates/tools/fos-image/Cargo.toml",
        "package": "fos-image",
        "surface": "shipped-tool",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "fos-sh",
        "manifest": "crates/tools/fos-sh/Cargo.toml",
        "package": "fos-sh",
        "surface": "shipped-tool",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "fos-utils",
        "manifest": "crates/tools/fos-utils/Cargo.toml",
        "package": "fos-utils",
        "surface": "shipped-tool",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
    {
        "id": "nervec",
        "manifest": "crates/tools/nervec/Cargo.toml",
        "package": "nervec",
        "surface": "shipped-tool",
        "targets": LINUX_MUSL_TARGETS,
        "allow_external": False,
        "allow_custom_build": False,
        "forbid_lab_features": False,
    },
)

PLANNED_CASES: tuple[str, ...] = (
    "g2-live-loader-and-image-closures-clean",
    "g2-notes-aarch64-only-feature-change-on-fos-boot",
    "g2-notes-aarch64-only-feature-change-on-lbc-loader-fixture",
    "g2-aarch64-only-c-compiler-in-service-rejected",
    "g2-loader-external-crate-rejected",
    "g2-service-ring-in-native-closure-rejected",
    "g2-missing-lock-returns-did-not-run",
    "g2-missing-manifest-returns-did-not-run",
    "g2-repeat-clean-determinism-control",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def redact_text(text: str, *, canary: str | None = None, roots: tuple[Path, ...] = ()) -> str:
    out = text
    if canary:
        out = out.replace(canary, "[REDACTED_CANARY]")
    for root in roots:
        out = out.replace(str(root), "<WORKSPACE>")
        out = out.replace(str(root.resolve()), "<WORKSPACE>")
    return out


def plan_gap(
    events: list[dict[str, Any]],
    expected_run: str,
    expected_attempt: int,
    planned: tuple[str, ...] = PLANNED_CASES,
) -> str | None:
    """Reconcile terminal outcomes against `planned`, refusing omissions, duplicates, reorders, or mixed attempts."""
    if not events:
        return "zero terminal cases recorded"
    bad_meta = [
        (ev.get("step"), ev.get("case"), ev.get("run"), ev.get("attempt"))
        if isinstance(ev, dict)
        else ("non-dict", type(ev).__name__, None, None)
        for ev in events
        if (
            not isinstance(ev, dict)
            or ev.get("run") != expected_run
            or type(ev.get("attempt")) is not int
            or ev.get("attempt") != expected_attempt
        )
    ]
    if bad_meta:
        return f"mixed or mismatched run/attempt metadata: {bad_meta}"
    ended = [(ev.get("step"), ev.get("case")) for ev in events]
    expected_pairs = list(enumerate(planned, start=1))
    if ended == expected_pairs:
        return None
    missing = [p for p in expected_pairs if p not in ended]
    foreign = [p for p in ended if p not in expected_pairs]
    twice = sorted({p for p in ended if ended.count(p) > 1})
    return (
        f"{len(expected_pairs)} planned, {len(ended)} ended; "
        f"missing={missing}, foreign={foreign}, duplicates={twice}"
    )


def _load_constellation_admissions(lock_path: Path) -> tuple[dict[str, str], dict[str, Any]] | tuple[None, None]:
    if lock_path.is_symlink() or not lock_path.is_file():
        return None, None
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None, None
    projects = data.get("project", [])
    if not isinstance(projects, list):
        return None, None
    admitted: dict[str, str] = {}
    lbc_row: dict[str, Any] = {"id": "frankenlibc", "admitted_commit": "", "status": "missing-row"}
    for proj in projects:
        if not isinstance(proj, dict):
            continue
        pid = proj.get("id")
        if isinstance(pid, str) and pid.strip():
            raw_commit = proj.get("admitted_commit", "")
            commit = raw_commit.strip() if isinstance(raw_commit, str) else ""
            if commit:
                admitted[pid] = commit
            if pid == "frankenlibc":
                raw_obs = proj.get("observed_commit", "")
                raw_ucrs = proj.get("open_ucrs", [])
                lbc_row = {
                    "id": pid,
                    "admitted_commit": commit,
                    "observed_commit": raw_obs.strip() if isinstance(raw_obs, str) else "",
                    "open_ucrs": list(raw_ucrs) if isinstance(raw_ucrs, list) else [],
                    "status": "admitted" if commit else "pending-ucr-10",
                }
    return admitted, lbc_row


def evaluate_target_policy(
    consumer_spec: dict[str, Any],
    closure: dict[str, Any],
    admitted_commits: dict[str, str],
) -> list[dict[str, Any]]:
    """Enforce GOV.03 G2 per-target closure invariants without merging architectures."""
    errors: list[dict[str, Any]] = []
    cid = consumer_spec["id"]
    target = closure["target"]
    digest = closure["closure_sha256"]
    audit = closure["build_audit"]

    def err(code: str, message: str, route: list[str], **extra: Any) -> None:
        errors.append(
            {
                "code": code,
                "consumer": cid,
                "surface": consumer_spec["surface"],
                "target": target,
                "closure_sha256": digest,
                "dependency_path": route,
                "dependency_path_str": " -> ".join(route),
                "message": message,
                **extra,
            }
        )

    for c_row in audit["c_build_paths"]:
        err(
            "CBuildPath",
            f"{cid} ({target}) reaches C build tool {c_row['tool']!r} via {' -> '.join(c_row['route'])}",
            c_row["route"],
            tool=c_row["tool"],
        )

    is_loader = consumer_spec["surface"].startswith("loader")
    for link_row in audit["native_links"]:
        if not is_loader:
            key = (
                link_row.get("package", ""),
                link_row.get("version", ""),
                link_row.get("links", ""),
                link_row.get("source", ""),
            )
            expected_hash = KNOWN_SINGLETON_CARGO_LINKS.get(key)
            hashes = link_row.get("build_script_sha256s", [])
            if (
                expected_hash is not None
                and isinstance(hashes, list)
                and hashes
                and all(isinstance(h, str) and h == expected_hash for h in hashes)
            ):
                continue
        err(
            "NativeLibraryLink",
            f"{cid} ({target}) links native library {link_row['links']!r} via {' -> '.join(link_row['route'])}",
            link_row["route"],
            links=link_row["links"],
        )

    for ring_row in audit["ring_paths"]:
        err(
            "ForbiddenRingDependency",
            f"{cid} ({target}) reaches forbidden crate 'ring' (DEC-23/UCR-05) via {' -> '.join(ring_row['route'])}",
            ring_row["route"],
        )

    for tokio_row in audit["tokio_paths"]:
        err(
            "ForbiddenTokioDependency",
            f"{cid} ({target}) reaches forbidden Tokio crate {tokio_row['package']!r} via {' -> '.join(tokio_row['route'])}",
            tokio_row["route"],
            package=tokio_row["package"],
        )

    if not consumer_spec.get("allow_external", False):
        for ext in audit["external_crates"]:
            err(
                "ForbiddenExternalCrate",
                f"{cid} ({target}) on {consumer_spec['surface']} surface pulls external crate "
                f"{ext['package']} {ext['version']} via {' -> '.join(ext['route'])}",
                ext["route"],
                package=ext["package"],
                version=ext["version"],
            )

    if not consumer_spec.get("allow_custom_build", False):
        for cb in audit["custom_builds"]:
            err(
                "ForbiddenBuildScript",
                f"{cid} ({target}) on {consumer_spec['surface']} surface includes build script in "
                f"{cb['package']} {cb['version']} via {' -> '.join(cb['route'])}",
                cb["route"],
                package=cb["package"],
            )

    if consumer_spec.get("forbid_host_libc", False):
        for pkg in closure.get("packages", []):
            if pkg["package"] in ("libc", "cty", "glibc"):
                err(
                    "HostLibcDependency",
                    f"{cid} ({target}) standalone loader reaches host libc crate {pkg['package']!r} via {' -> '.join(pkg['route'])}",
                    pkg["route"],
                    package=pkg["package"],
                )

    if consumer_spec.get("forbid_lab_features", False):
        for pkg in closure.get("packages", []):
            lab_feats = [f for f in pkg["features"] if f.startswith("lab-")]
            if lab_feats:
                err(
                    "ForbiddenLabFeatureInLoader",
                    f"{cid} ({target}) enables fault-injection feature(s) {lab_feats} on "
                    f"{pkg['package']} via {' -> '.join(pkg['route'])}",
                    pkg["route"],
                    package=pkg["package"],
                    features=lab_feats,
                )

    for conflict in closure.get("conflicts", []):
        err(
            "Ucr19ClosureConflict",
            f"{cid} ({target}) has UCR-19 convergence conflict: {conflict}",
            [cid],
            conflict=conflict,
        )

    for bad_git in audit.get("untrusted_git_sources", []):
        err(
            "UntrustedGitSource",
            f"{cid} ({target}) resolves {bad_git['package']!r} from untrusted git repository for project {bad_git['project']!r}",
            bad_git["route"],
            project=bad_git["project"],
            package=bad_git["package"],
            source_sha256=bad_git["source_sha256"],
        )

    for project, revs in sorted(audit.get("git_revisions", {}).items()):
        expected_rev = admitted_commits.get(project)
        if not expected_rev or revs != [expected_rev]:
            sample_route = next(
                (p["route"] for p in closure.get("packages", []) if p.get("git_project") == project),
                [cid, project],
            )
            err(
                "UnadmittedGitRevision",
                f"{cid} ({target}) resolves git project {project!r} to {revs}, constellation.lock admits {expected_rev!r}",
                sample_route,
                project=project,
                observed_revisions=revs,
                admitted_commit=expected_rev,
            )

    return errors


def check_g2_closures(
    workspace_root: Path,
    *,
    constellation_lock: Path | None = None,
    consumers: tuple[dict[str, Any], ...] = G2_CONSUMERS,
    target_features_by_consumer: dict[str, dict[str, str]] | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve and verify every G2 consumer closure independently on both x86_64 and aarch64."""
    workspace_root = workspace_root.resolve()
    lock_path = constellation_lock if constellation_lock is not None else workspace_root / "constellation.lock"
    admitted, lbc_status = _load_constellation_admissions(lock_path)
    if admitted is None or lbc_status is None:
        return {
            "schema": "gov03-g2-closure-v1",
            "evidence": "Static",
            "status": "did-not-run",
            "reason": f"missing constellation.lock at {lock_path}",
            "consumers": {},
            "errors": [],
            "divergences": [],
        }
    if not consumers:
        return {
            "schema": "gov03-g2-closure-v1",
            "evidence": "Static",
            "status": "did-not-run",
            "reason": "zero consumers configured (cannot pass vacuously)",
            "consumers": {},
            "errors": [],
            "divergences": [],
        }

    if baseline is not None and (not isinstance(baseline, dict) or not isinstance(baseline.get("consumers"), dict)):
        return {
            "schema": "gov03-g2-closure-v1",
            "evidence": "Static",
            "status": "did-not-run",
            "reason": "malformed baseline snapshot (expected object with consumers map)",
            "consumers": {},
            "errors": [],
            "divergences": [],
        }

    feat_overrides = target_features_by_consumer or {}
    consumer_reports: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    unavailable_reasons: list[str] = []
    divergences: list[dict[str, Any]] = []
    unchanged_by_consumer: dict[str, list[str]] = {}

    # Track cross-service runtime convergence per architecture (never merging architectures).
    runtimes_by_target: dict[str, dict[tuple[str, str, str | None], list[str]]] = {}
    codecs_by_target: dict[str, dict[tuple[str, str, str | None], list[str]]] = {}

    for spec in consumers:
        cid = spec["id"]
        manifest = Path(spec["manifest"])
        if not manifest.is_absolute():
            manifest = workspace_root / manifest
        if manifest.is_symlink() or not manifest.is_file():
            unavailable_reasons.append(f"{cid}: missing or symlinked manifest {spec['manifest']}")
            consumer_reports[cid] = {"status": "unavailable", "reason": "missing or symlinked manifest"}
            continue
        lock_file = manifest.parent / "Cargo.lock"
        root_lock = workspace_root / "Cargo.lock"
        if lock_file.is_symlink() or (not lock_file.is_file() and (root_lock.is_symlink() or not root_lock.is_file())):
            unavailable_reasons.append(f"{cid}: missing or symlinked Cargo.lock")
            consumer_reports[cid] = {"status": "unavailable", "reason": "missing or symlinked Cargo.lock"}
            continue

        targets = list(spec.get("targets", ()))
        if len(targets) < 2 or len(targets) != len(set(targets)):
            unavailable_reasons.append(f"{cid}: invalid target list {targets!r}")
            consumer_reports[cid] = {"status": "unavailable", "reason": "invalid target list"}
            continue

        dual = ci.resolve_dual_arch_closures(
            manifest,
            spec["package"],
            targets,
            target_features=feat_overrides.get(cid),
        )
        consumer_reports[cid] = dual
        if dual["unavailable"]:
            unavailable_reasons.append(f"{cid}: unavailable targets {dual['unavailable']}")

        for target, closure in dual["closures"].items():
            if not isinstance(closure, dict) or closure.get("status") not in ("observed", "conflict"):
                continue
            errors.extend(evaluate_target_policy(spec, closure, admitted))
            for rt in closure.get("runtimes", []):
                key = (rt["version"], rt["source_sha256"], rt["checksum"])
                runtimes_by_target.setdefault(target, {}).setdefault(key, []).append(cid)
            for codec in closure.get("external_codecs", []):
                key = (codec["version"], codec["source_sha256"], codec["checksum"])
                codecs_by_target.setdefault(target, {}).setdefault(key, []).append(cid)

        if baseline is not None and not dual["unavailable"]:
            base_dual = baseline.get("consumers", {}).get(cid)
            if base_dual is None:
                unavailable_reasons.append(f"{cid}: missing from baseline snapshot")
            else:
                diff = ci.diff_dual_arch_closures(base_dual, dual)
                unchanged_by_consumer[cid] = diff["unchanged_targets"]
                if diff["missing_targets"]:
                    unavailable_reasons.append(f"{cid}: baseline target mismatch {diff['missing_targets']}")
                for div in diff["divergences"]:
                    if div["code"] == "ArchClosureDrift":
                        enriched = {"consumer": cid, **div}
                        divergences.append(enriched)
                        first_path = (
                            div["changed_nodes"][0]["dependency_path"]
                            if div["changed_nodes"]
                            else [cid]
                        )
                        errors.append(
                            {
                                "code": "ArchClosureDrift",
                                "consumer": cid,
                                "surface": spec["surface"],
                                "target": div["target"],
                                "expected_digest": div["expected_digest"],
                                "observed_digest": div["observed_digest"],
                                "unchanged_targets": diff["unchanged_targets"],
                                "dependency_path": first_path,
                                "dependency_path_str": " -> ".join(first_path),
                                "changed_nodes": div["changed_nodes"],
                                "message": (
                                    f"{cid} closure drifted on {div['target']} "
                                    f"({div['expected_digest'][:12]} -> {div['observed_digest'][:12]}) "
                                    f"via {' -> '.join(first_path)}; unchanged={diff['unchanged_targets']}"
                                ),
                            }
                        )

    # Cross-service UCR-19 convergence per target architecture.
    for target, rt_map in sorted(runtimes_by_target.items()):
        if len(rt_map) > 1:
            errors.append(
                {
                    "code": "CrossServiceAsupersyncDivergence",
                    "consumer": "image",
                    "surface": "shipped-service",
                    "target": target,
                    "dependency_path": ["image", "asupersync"],
                    "dependency_path_str": "image -> asupersync",
                    "identities": [
                        {"version": v, "source_sha256": s, "consumers": sorted(cs)}
                        for (v, s, _), cs in sorted(rt_map.items())
                    ],
                    "message": f"shipped G2 services on {target} resolve {len(rt_map)} distinct asupersync identities",
                }
            )
    for target, codec_map in sorted(codecs_by_target.items()):
        if codec_map:
            errors.append(
                {
                    "code": "CrossServiceExternalRaptorq",
                    "consumer": "image",
                    "surface": "shipped-service",
                    "target": target,
                    "dependency_path": ["image", "raptorq"],
                    "dependency_path_str": "image -> raptorq",
                    "message": f"shipped G2 services on {target} pull external raptorq crate(s)",
                }
            )

    total_targets = sum(len(spec["targets"]) for spec in consumers)
    resolved_targets = sum(
        sum(
            1
            for cl in rep.get("closures", {}).values()
            if isinstance(cl, dict) and cl.get("status") in ("observed", "conflict")
        )
        for rep in consumer_reports.values()
        if isinstance(rep, dict)
    )

    if errors:
        status = "fail"
        reason = errors[0]["message"]
    elif unavailable_reasons:
        status = "did-not-run"
        reason = "; ".join(unavailable_reasons)
    else:
        status = "pass"
        reason = f"resolved {resolved_targets}/{total_targets} dual-arch G2 closures cleanly"

    return {
        "schema": "gov03-g2-closure-v1",
        "evidence": "Static",
        "status": status,
        "reason": reason,
        "counts": {
            "consumers": len(consumers),
            "targets_expected": total_targets,
            "targets_resolved": resolved_targets,
            "errors": len(errors),
            "divergences": len(divergences),
        },
        "lbc01_constellation": lbc_status,
        "unchanged_targets": unchanged_by_consumer,
        "consumers": consumer_reports,
        "divergences": divergences,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Fixture helpers for single-defect & Notes controls
# ---------------------------------------------------------------------------


def _write_rust_crate(root: Path, name: str, toml_body: str, lib_rs: str = "pub fn ok() {}\n") -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(toml_body, encoding="utf-8")
    (root / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")


def _generate_offline_lock(manifest: Path) -> None:
    proc = subprocess.run(
        ["cargo", "metadata", "--offline", "--format-version", "1", "--manifest-path", str(manifest)],
        cwd=manifest.parent,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to generate offline lock for {manifest}: {proc.stderr[:400]}")


def create_lbc_loader_fixture(base: Path, *, aarch64_extra_feature: bool = False) -> Path:
    """Create a 3-crate standalone LBC.01 loader workspace (`lbc-loader -> lbc-runtime -> lbc-abi`)."""
    ws = base / ("lbc-mutated" if aarch64_extra_feature else "lbc-clean")
    ws.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "constellation.lock", ws / "constellation.lock")

    _write_rust_crate(
        ws / "lbc-abi",
        "lbc-abi",
        '[package]\nname = "lbc-abi"\nversion = "0.1.0"\nedition = "2024"\n\n'
        "[features]\ndefault = []\naarch64-bti-reloc = []\n",
    )
    runtime_extra = (
        '\n[target.\'cfg(target_arch = "aarch64")\'.dependencies]\n'
        'lbc-abi = { path = "../lbc-abi", features = ["aarch64-bti-reloc"] }\n'
        if aarch64_extra_feature
        else ""
    )
    _write_rust_crate(
        ws / "lbc-runtime",
        "lbc-runtime",
        '[package]\nname = "lbc-runtime"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[dependencies]\nlbc-abi = { path = "../lbc-abi" }\n'
        + runtime_extra,
    )
    _write_rust_crate(
        ws / "lbc-loader",
        "lbc-loader",
        "[workspace]\n\n"
        '[package]\nname = "lbc-loader"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[dependencies]\nlbc-runtime = { path = "../lbc-runtime" }\n',
    )
    _generate_offline_lock(ws / "lbc-loader" / "Cargo.toml")
    return ws


def create_fos_boot_scratch_copy(base: Path, *, mutate_aarch64_feature: bool = False) -> Path:
    """Create an isolated copy of `crates/frame/fos-boot` (symlinking sibling crates read-only)."""
    ws = base / ("boot-mutated" if mutate_aarch64_feature else "boot-clean")
    (ws / "crates" / "frame").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "constellation.lock", ws / "constellation.lock")
    for sub in ("lab", "nucleus"):
        (ws / "crates" / sub).symlink_to(ROOT / "crates" / sub)
    for child in (ROOT / "crates" / "frame").iterdir():
        if child.name == "fos-boot":
            continue
        (ws / "crates" / "frame" / child.name).symlink_to(child)
    boot_dst = ws / "crates" / "frame" / "fos-boot"
    shutil.copytree(ROOT / "crates" / "frame" / "fos-boot", boot_dst, ignore=shutil.ignore_patterns("target"))
    if mutate_aarch64_feature:
        manifest = boot_dst / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        # Enable a feature ONLY on aarch64 while keeping x86_64 completely unchanged!
        mutated = text + (
            '\n[target.\'cfg(target_arch = "aarch64")\'.dependencies]\n'
            'fos-frame-aarch64 = { path = "../fos-frame-aarch64", features = ["lab-clock-skew"] }\n'
        )
        manifest.write_text(mutated, encoding="utf-8")
    return ws


def create_single_defect_service_fixture(base: Path, defect: str) -> Path:
    """Create an isolated mini workspace with one planted defect (`aarch64-cc`, `ring`, `external-loader`)."""
    ws = base / f"defect-{defect}"
    ws.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "constellation.lock", ws / "constellation.lock")

    if defect == "aarch64-cc":
        _write_rust_crate(
            ws / "cc",
            "cc",
            '[package]\nname = "cc"\nversion = "1.0.0"\nedition = "2024"\n',
        )
        _write_rust_crate(
            ws / "helper",
            "helper",
            '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[target.\'cfg(target_arch = "aarch64")\'.build-dependencies]\n'
            'cc = { path = "../cc" }\n',
        )
        _write_rust_crate(
            ws / "svc",
            "svc",
            "[workspace]\n\n"
            '[package]\nname = "svc"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[dependencies]\nhelper = { path = "../helper" }\n',
        )
        _generate_offline_lock(ws / "svc" / "Cargo.toml")
        return ws

    if defect == "ring":
        _write_rust_crate(
            ws / "ring",
            "ring",
            '[package]\nname = "ring"\nversion = "0.17.0"\nedition = "2024"\n',
        )
        _write_rust_crate(
            ws / "tls-shim",
            "tls-shim",
            '[package]\nname = "tls-shim"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[dependencies]\nring = { path = "../ring" }\n',
        )
        _write_rust_crate(
            ws / "svc",
            "svc",
            "[workspace]\n\n"
            '[package]\nname = "svc"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[dependencies]\ntls-shim = { path = "../tls-shim" }\n',
        )
        _generate_offline_lock(ws / "svc" / "Cargo.toml")
        return ws

    if defect == "external-loader":
        # Reuse cached crates.io `cfg-if` or construct a synthetic closure check via a real build-script crate.
        _write_rust_crate(
            ws / "helper-build",
            "helper-build",
            '[package]\nname = "helper-build"\nversion = "0.1.0"\nedition = "2024"\nlinks = "rogue_c"\n',
        )
        (ws / "helper-build" / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
        _write_rust_crate(
            ws / "loader",
            "loader",
            "[workspace]\n\n"
            '[package]\nname = "loader"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[dependencies]\nhelper-build = { path = "../helper-build" }\n',
        )
        _generate_offline_lock(ws / "loader" / "Cargo.toml")
        return ws

    raise ValueError(f"unknown defect {defect!r}")


# ---------------------------------------------------------------------------
# Focused unit controls (`--unit`)
# ---------------------------------------------------------------------------


class Gov03G2UnitTests(unittest.TestCase):
    """Focused unit controls for `fos-2c5ed` dual-arch loader & image closure resolution."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            prefix="fos-gov03-g2-unit-", dir=os.getenv("BIG_SCRATCH")
        )
        self.addCleanup(self._tmp.cleanup)
        self.at = Path(self._tmp.name).resolve()

    def test_notes_aarch64_only_feature_change_identifies_target_digest_and_dependency_path(self) -> None:
        """Exact Notes case: change enabled features ONLY on aarch64; x86_64 stays unchanged."""
        clean_ws = create_lbc_loader_fixture(self.at, aarch64_extra_feature=False)
        mut_ws = create_lbc_loader_fixture(self.at, aarch64_extra_feature=True)
        spec = (
            {
                "id": "lbc-loader",
                "manifest": "lbc-loader/Cargo.toml",
                "package": "lbc-loader",
                "surface": "loader-standalone",
                "targets": LINUX_GNU_TARGETS,
                "allow_external": False,
                "allow_custom_build": False,
                "forbid_host_libc": True,
                "forbid_lab_features": False,
            },
        )
        base = check_g2_closures(clean_ws, consumers=spec)
        self.assertEqual(base["status"], "pass", base)

        obs = check_g2_closures(mut_ws, consumers=spec, baseline=base)
        self.assertEqual(obs["status"], "fail", obs)
        self.assertEqual(obs["unchanged_targets"]["lbc-loader"], ["x86_64-unknown-linux-gnu"])
        self.assertEqual(len(obs["divergences"]), 1)
        div = obs["divergences"][0]
        self.assertEqual(div["target"], "aarch64-unknown-linux-gnu")
        self.assertNotEqual(div["expected_digest"], div["observed_digest"])
        self.assertEqual(
            base["consumers"]["lbc-loader"]["closures"]["x86_64-unknown-linux-gnu"]["closure_sha256"],
            obs["consumers"]["lbc-loader"]["closures"]["x86_64-unknown-linux-gnu"]["closure_sha256"],
        )
        self.assertEqual(len(div["changed_nodes"]), 1)
        node = div["changed_nodes"][0]
        self.assertEqual(node["package"], "lbc-abi")
        self.assertEqual(node["change_kind"], "feature_set_changed")
        self.assertEqual(node["dependency_path"], ["lbc-loader", "lbc_runtime", "lbc_abi"])
        self.assertEqual(node["added_features"], ["aarch64-bti-reloc"])
        self.assertEqual(node["removed_features"], [])

    def test_dual_arch_policy_rejects_aarch64_only_c_tool_and_ring_and_loader_links(self) -> None:
        ws_cc = create_single_defect_service_fixture(self.at, "aarch64-cc")
        svc_spec = (
            {
                "id": "svc",
                "manifest": "svc/Cargo.toml",
                "package": "svc",
                "surface": "shipped-service",
                "targets": LINUX_MUSL_TARGETS,
                "allow_external": True,
                "allow_custom_build": True,
            },
        )
        res_cc = check_g2_closures(ws_cc, consumers=svc_spec)
        self.assertEqual(res_cc["status"], "fail")
        self.assertEqual([e["code"] for e in res_cc["errors"]], ["CBuildPath"])
        self.assertEqual(res_cc["errors"][0]["target"], "aarch64-unknown-linux-musl")
        self.assertEqual(res_cc["errors"][0]["dependency_path"], ["svc", "helper", "cc"])

        ws_ring = create_single_defect_service_fixture(self.at, "ring")
        res_ring = check_g2_closures(ws_ring, consumers=svc_spec)
        self.assertEqual(res_ring["status"], "fail")
        self.assertEqual({e["target"] for e in res_ring["errors"]}, set(LINUX_MUSL_TARGETS))
        self.assertTrue(all(e["code"] == "ForbiddenRingDependency" for e in res_ring["errors"]))
        self.assertEqual(res_ring["errors"][0]["dependency_path"], ["svc", "tls-shim", "ring"])

        # Regression: aarch64-only pure-Rust build-dependency change MUST change aarch64 closure_sha256
        # (keeping x86_64 unchanged) AND attribute the exact build-dep path in changed_nodes.
        bd_base_ws = self.at / "bd-base"
        bd_mut_ws = self.at / "bd-mut"
        for ws_dir, with_bdep in ((bd_base_ws, False), (bd_mut_ws, True)):
            ws_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "constellation.lock", ws_dir / "constellation.lock")
            _write_rust_crate(
                ws_dir / "build-helper",
                "build-helper",
                '[package]\nname = "build-helper"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            extra_bd = (
                '\n[target.\'cfg(target_arch = "aarch64")\'.build-dependencies]\n'
                'build-helper = { path = "../build-helper" }\n'
                if with_bdep
                else ""
            )
            _write_rust_crate(
                ws_dir / "helper",
                "helper",
                '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2024"\n' + extra_bd,
            )
            _write_rust_crate(
                ws_dir / "svc",
                "svc",
                '[workspace]\n\n[package]\nname = "svc"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[dependencies]\nhelper = { path = "../helper" }\n',
            )
            _generate_offline_lock(ws_dir / "svc" / "Cargo.toml")
        bd_base = check_g2_closures(bd_base_ws, consumers=svc_spec)
        self.assertEqual(bd_base["status"], "pass", bd_base)
        bd_obs = check_g2_closures(bd_mut_ws, consumers=svc_spec, baseline=bd_base)
        self.assertEqual(bd_obs["status"], "fail", bd_obs)
        self.assertEqual(bd_obs["unchanged_targets"]["svc"], ["x86_64-unknown-linux-musl"])
        self.assertEqual(len(bd_obs["divergences"]), 1)
        bd_div = bd_obs["divergences"][0]
        self.assertEqual(bd_div["target"], "aarch64-unknown-linux-musl")
        self.assertEqual(len(bd_div["changed_nodes"]), 1)
        self.assertEqual(bd_div["changed_nodes"][0]["package"], "build-helper")
        self.assertEqual(bd_div["changed_nodes"][0]["change_kind"], "build_or_proc_package_added")
        self.assertEqual(bd_div["changed_nodes"][0]["dependency_path"], ["svc", "helper", "build-helper"])

        # Regression: cross-consumer RaptorQ / asupersync checks apply to shipped-native-service too.
        native_rq_ws = self.at / "native-rq"
        native_rq_ws.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "constellation.lock", native_rq_ws / "constellation.lock")
        _write_rust_crate(
            native_rq_ws / "raptorq",
            "raptorq",
            '[package]\nname = "raptorq"\nversion = "2.0.0"\nedition = "2024"\n',
        )
        _write_rust_crate(
            native_rq_ws / "native-svc",
            "native-svc",
            '[workspace]\n\n[package]\nname = "native-svc"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[dependencies]\nraptorq = { path = "../raptorq" }\n',
        )
        _generate_offline_lock(native_rq_ws / "native-svc" / "Cargo.toml")
        native_spec = (
            {
                "id": "native-svc",
                "manifest": "native-svc/Cargo.toml",
                "package": "native-svc",
                "surface": "shipped-native-service",
                "targets": LINUX_MUSL_TARGETS,
                "allow_external": False,
                "allow_custom_build": False,
            },
        )
        native_res = check_g2_closures(native_rq_ws, consumers=native_spec)
        self.assertEqual(native_res["status"], "fail")
        self.assertIn("CrossServiceExternalRaptorq", {e["code"] for e in native_res["errors"]})

    def test_missing_inputs_and_empty_consumers_return_did_not_run(self) -> None:
        empty = check_g2_closures(ROOT, consumers=())
        self.assertEqual(empty["status"], "did-not-run")

        no_lock = check_g2_closures(self.at, consumers=G2_CONSUMERS[:1])
        self.assertEqual(no_lock["status"], "did-not-run")

        missing_manifest_spec = (
            {
                "id": "missing",
                "manifest": "crates/does-not-exist/Cargo.toml",
                "package": "missing",
                "surface": "loader-native",
                "targets": UEFI_TARGETS,
            },
        )
        missing_m = check_g2_closures(ROOT, consumers=missing_manifest_spec)
        self.assertEqual(missing_m["status"], "did-not-run")

        # Malformed constellation.lock and malformed baseline fail closed as did-not-run (never crash).
        bad_lock = self.at / "bad_constellation.lock"
        bad_lock.write_text("not = [valid toml\n", encoding="utf-8")
        self.assertEqual(
            check_g2_closures(ROOT, constellation_lock=bad_lock, consumers=G2_CONSUMERS[:1])["status"],
            "did-not-run",
        )
        self.assertEqual(
            check_g2_closures(ROOT, consumers=G2_CONSUMERS[:1], baseline=["not-a-dict"])["status"],  # type: ignore[arg-type]
            "did-not-run",
        )

        # Confirmed policy violation on one consumer MUST stay `fail` even when another consumer is unavailable.
        ws_ring = create_single_defect_service_fixture(self.at, "ring")
        mixed_spec = (
            {
                "id": "svc",
                "manifest": "svc/Cargo.toml",
                "package": "svc",
                "surface": "shipped-service",
                "targets": LINUX_MUSL_TARGETS,
                "allow_external": True,
                "allow_custom_build": True,
            },
            {
                "id": "absent",
                "manifest": "absent/Cargo.toml",
                "package": "absent",
                "surface": "loader-native",
                "targets": UEFI_TARGETS,
            },
        )
        mixed_res = check_g2_closures(ws_ring, consumers=mixed_spec)
        self.assertEqual(mixed_res["status"], "fail", mixed_res)
        self.assertTrue(any(e["code"] == "ForbiddenRingDependency" for e in mixed_res["errors"]))

    def test_planned_case_reconciliation_refuses_omissions_duplicates_reorders_and_mixed_attempts(self) -> None:
        good = [{"run": "r1", "attempt": 1, "step": i, "case": c} for i, c in enumerate(PLANNED_CASES, 1)]
        self.assertIsNone(plan_gap(good, "r1", 1))
        self.assertIsNotNone(plan_gap([], "r1", 1))
        self.assertIsNotNone(plan_gap(good[:-1], "r1", 1))
        self.assertIsNotNone(plan_gap(good + [good[-1]], "r1", 1))
        self.assertIsNotNone(plan_gap([good[1], good[0], *good[2:]], "r1", 1))
        mixed = [*good[:-1], {**good[-1], "attempt": 2}]
        self.assertIsNotNone(plan_gap(mixed, "r1", 1))
        # Boolean True MUST NOT spoof integer attempt 1, and non-dict rows must not crash.
        bool_attempt = [*good[:-1], {**good[-1], "attempt": True}]
        self.assertIsNotNone(plan_gap(bool_attempt, "r1", 1))
        self.assertIsNotNone(plan_gap([*good[:-1], "not-a-dict"], "r1", 1))  # type: ignore[list-item]

    def test_singleton_cargo_links_require_exact_hash_and_never_apply_to_loaders(self) -> None:
        pinned_hash = "fa31cb198b772600d100a7c403ddedccef637d2e6b2da431fa7f02ca41307fc6"
        base_audit = {
            "c_build_paths": [],
            "custom_builds": [],
            "ring_paths": [],
            "tokio_paths": [],
            "external_crates": [],
            "git_revisions": {},
        }
        good_link = {
            "package": "rayon-core",
            "version": "1.13.0",
            "links": "rayon-core",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "build_script_sha256s": [pinned_hash],
            "route": ["ffsd", "ffs-core", "rayon", "rayon-core"],
        }
        closure_ok = {
            "target": "x86_64-unknown-linux-musl",
            "closure_sha256": "0" * 64,
            "packages": [],
            "build_audit": {**base_audit, "native_links": [good_link]},
        }
        svc_spec = {
            "id": "ffsd",
            "surface": "shipped-service",
            "allow_external": True,
            "allow_custom_build": True,
        }
        loader_spec = {
            "id": "fos-boot",
            "surface": "loader-native",
            "allow_external": True,
            "allow_custom_build": True,
        }
        self.assertEqual(evaluate_target_policy(svc_spec, closure_ok, {}), [])
        # Tampered build.rs digest MUST still fail with NativeLibraryLink.
        tampered = {
            **closure_ok,
            "build_audit": {**base_audit, "native_links": [{**good_link, "build_script_sha256s": ["f" * 64]}]},
        }
        self.assertEqual([e["code"] for e in evaluate_target_policy(svc_spec, tampered, {})], ["NativeLibraryLink"])
        # Loaders MUST NEVER admit Cargo links, even with an audited singleton hash.
        self.assertEqual([e["code"] for e in evaluate_target_policy(loader_spec, closure_ok, {})], ["NativeLibraryLink"])

        # Untrusted git repository origin MUST fail with UntrustedGitSource even if revision matches admitted_commit.
        spoofed_git = {
            **closure_ok,
            "build_audit": {
                **base_audit,
                "native_links": [],
                "git_revisions": {"frankensqlite": ["cc14415eca53e100e6b66348020397706d486112"]},
                "untrusted_git_sources": [
                    {
                        "package": "fsqlite",
                        "version": "0.1.0",
                        "project": "frankensqlite",
                        "source_sha256": "e" * 64,
                        "route": ["atlasd", "fsqlite"],
                    }
                ],
            },
        }
        self.assertEqual(
            [
                e["code"]
                for e in evaluate_target_policy(
                    svc_spec,
                    spoofed_git,
                    {"frankensqlite": "cc14415eca53e100e6b66348020397706d486112"},
                )
            ],
            ["UntrustedGitSource"],
        )

        # Symlinked constellation.lock, Cargo.toml, or Cargo.lock MUST fail closed as did-not-run.
        sym_lock = self.at / "sym_constellation.lock"
        sym_lock.symlink_to(ROOT / "constellation.lock")
        self.assertEqual(
            check_g2_closures(ROOT, constellation_lock=sym_lock, consumers=G2_CONSUMERS[:1])["status"],
            "did-not-run",
        )
        sym_ws = self.at / "sym-consumer-ws"
        sym_ws.mkdir()
        shutil.copy2(ROOT / "constellation.lock", sym_ws / "constellation.lock")
        (sym_ws / "svc").mkdir()
        (sym_ws / "svc" / "Cargo.toml").symlink_to(ROOT / "crates" / "tools" / "fos-utils" / "Cargo.toml")
        (sym_ws / "svc" / "Cargo.lock").symlink_to(ROOT / "crates" / "tools" / "fos-utils" / "Cargo.lock")
        self.assertEqual(
            check_g2_closures(
                sym_ws,
                consumers=(
                    {
                        "id": "svc",
                        "manifest": "svc/Cargo.toml",
                        "package": "fos-utils",
                        "surface": "shipped-tool",
                        "targets": LINUX_MUSL_TARGETS,
                    },
                ),
            )["status"],
            "did-not-run",
        )

    def test_redaction_strips_canary_and_workspace_paths(self) -> None:
        canary = "SECRET_CANARY_991122"
        raw = f"error at {ROOT}/crates/frame/fos-boot token={canary}"
        cleaned = redact_text(raw, canary=canary, roots=(ROOT,))
        self.assertNotIn(canary, cleaned)
        self.assertNotIn(str(ROOT), cleaned)
        self.assertIn("[REDACTED_CANARY]", cleaned)
        self.assertIn("<WORKSPACE>", cleaned)


# ---------------------------------------------------------------------------
# Scripted E2E harness (`--e2e`)
# ---------------------------------------------------------------------------


def current_git_tree() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "archive-export"


def run_e2e(events_path: Path | None, reproducer_dir: Path | None) -> int:
    if not (ROOT / "constellation.lock").is_file():
        print(json.dumps({"status": "did-not-run", "reason": "missing constellation.lock"}, indent=2))
        return 2

    run_id = f"gov03-g2-{uuid.uuid4().hex[:8]}"
    attempt = 1
    tree = current_git_tree()
    canary = f"CANARY_GOV03_G2_{uuid.uuid4().hex[:12]}"
    base_scratch = os.environ.get("BIG_SCRATCH") or tempfile.gettempdir()
    scratch_obj = tempfile.TemporaryDirectory(prefix="fos-gov03-g2-e2e-", dir=base_scratch)
    scratch = Path(scratch_obj.name).resolve()
    events: list[dict[str, Any]] = []
    failures: list[str] = []
    did_not_run = False

    def save_reproducer(case_id: str, payload: dict[str, Any]) -> str | None:
        if reproducer_dir is None:
            return None
        reproducer_dir.mkdir(parents=True, exist_ok=True)
        out_path = reproducer_dir / f"{case_id}.json"
        redacted = redact_text(
            json.dumps(payload, indent=2, sort_keys=True),
            canary=canary,
            roots=(ROOT, scratch),
        )
        out_path.write_text(redacted + "\n", encoding="utf-8")
        return str(out_path)

    def record(
        step: int,
        case_id: str,
        target_label: str,
        inputs: dict[str, Any],
        fixture_digest: str,
        expected: dict[str, Any],
        observed: dict[str, Any],
        counts: dict[str, Any],
        divergence: str | None,
        duration_ms: int,
        reason: str,
        replay_cmd: str,
        raw_text_for_canary: str,
    ) -> None:
        nonlocal did_not_run
        leaked = canary in raw_text_for_canary
        if leaked:
            divergence = f"{divergence}; canary leaked" if divergence else "canary leaked"
        if divergence is not None:
            if observed.get("status") == "did-not-run" and expected.get("status") != "did-not-run":
                did_not_run = True
            failures.append(f"{case_id}: {divergence}")
        ev = {
            "run": run_id,
            "attempt": attempt,
            "step": step,
            "case": case_id,
            "tree": tree,
            "target": target_label,
            "embedding": "Static",
            "inputs": inputs,
            "fixture_digest": fixture_digest,
            "expected": expected,
            "observed": observed,
            "counts": counts,
            "first_divergence": divergence,
            "duration_ms": duration_ms,
            "reason": redact_text(reason, canary=canary, roots=(ROOT, scratch)),
            "replay_cmd": replay_cmd,
            "leaked_canary": leaked,
        }
        events.append(ev)

    try:
        # Step 1: Clean live workspace — all 11 G2 consumers across both x86_64 and aarch64.
        t0 = time.monotonic()
        live_report = check_g2_closures(ROOT)
        ms = int((time.monotonic() - t0) * 1000)
        div1 = None
        if live_report["status"] != "pass":
            div1 = f"expected pass, observed {live_report['status']}: {live_report['reason']}"
        elif live_report["counts"]["targets_resolved"] != 2 * len(G2_CONSUMERS):
            div1 = f"expected {2 * len(G2_CONSUMERS)} resolved targets, got {live_report['counts']}"
        record(
            1,
            "g2-live-loader-and-image-closures-clean",
            "x86_64+aarch64 (uefi+linux-musl)",
            {"consumers": [c["id"] for c in G2_CONSUMERS], "lbc01_constellation": live_report["lbc01_constellation"]},
            sha256_bytes((ROOT / "constellation.lock").read_bytes())[:16],
            {"status": "pass", "targets_resolved": 2 * len(G2_CONSUMERS)},
            {"status": live_report["status"], "errors": [e["code"] for e in live_report["errors"]]},
            live_report["counts"],
            div1,
            ms,
            live_report["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --check",
            json.dumps(live_report, sort_keys=True),
        )

        # Step 2: EXACT Notes case on real fos-boot copy — mutate feature ONLY on aarch64-unknown-uefi!
        t0 = time.monotonic()
        boot_spec = (G2_CONSUMERS[0],)
        boot_clean_ws = create_fos_boot_scratch_copy(scratch, mutate_aarch64_feature=False)
        boot_mut_ws = create_fos_boot_scratch_copy(scratch, mutate_aarch64_feature=True)
        boot_base = check_g2_closures(boot_clean_ws, consumers=boot_spec)
        boot_obs = check_g2_closures(boot_mut_ws, consumers=boot_spec, baseline=boot_base)
        ms = int((time.monotonic() - t0) * 1000)
        div2 = None
        if boot_base["status"] != "pass":
            div2 = f"clean fos-boot copy failed: {boot_base['reason']}"
        elif boot_obs["status"] != "fail":
            div2 = f"mutated fos-boot copy expected fail, got {boot_obs['status']}"
        else:
            x86_same = (
                boot_base["consumers"]["fos-boot"]["closures"]["x86_64-unknown-uefi"]["closure_sha256"]
                == boot_obs["consumers"]["fos-boot"]["closures"]["x86_64-unknown-uefi"]["closure_sha256"]
            )
            arm_diff = (
                boot_base["consumers"]["fos-boot"]["closures"]["aarch64-unknown-uefi"]["closure_sha256"]
                != boot_obs["consumers"]["fos-boot"]["closures"]["aarch64-unknown-uefi"]["closure_sha256"]
            )
            drift_errs = [e for e in boot_obs["errors"] if e["code"] == "ArchClosureDrift"]
            lab_errs = [e for e in boot_obs["errors"] if e["code"] == "ForbiddenLabFeatureInLoader"]
            if not (x86_same and arm_diff):
                div2 = f"expected x86_same=True arm_diff=True, got x86_same={x86_same} arm_diff={arm_diff}"
            elif not drift_errs or drift_errs[0]["target"] != "aarch64-unknown-uefi":
                div2 = f"missing aarch64 ArchClosureDrift: {boot_obs['errors']}"
            elif drift_errs[0]["dependency_path"] != ["fos-boot", "fos_frame_aarch64"]:
                div2 = f"unexpected dependency path: {drift_errs[0]['dependency_path']}"
            elif not lab_errs or lab_errs[0]["target"] != "aarch64-unknown-uefi":
                div2 = f"missing aarch64 ForbiddenLabFeatureInLoader: {boot_obs['errors']}"
        repro2 = save_reproducer("g2-notes-aarch64-only-feature-change-on-fos-boot", boot_obs)
        record(
            2,
            "g2-notes-aarch64-only-feature-change-on-fos-boot",
            "aarch64-unknown-uefi (x86_64-unknown-uefi unchanged)",
            {"mutation": "target.cfg(target_arch='aarch64').fos-frame-aarch64 += lab-clock-skew", "reproducer": repro2},
            sha256_bytes((boot_mut_ws / "crates/frame/fos-boot/Cargo.toml").read_bytes())[:16],
            {"status": "fail", "changed_target": "aarch64-unknown-uefi", "unchanged_target": "x86_64-unknown-uefi"},
            {
                "status": boot_obs["status"],
                "unchanged_targets": boot_obs["unchanged_targets"].get("fos-boot"),
                "divergences": boot_obs["divergences"],
                "error_codes": [e["code"] for e in boot_obs["errors"]],
            },
            boot_obs["counts"],
            div2,
            ms,
            boot_obs["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(boot_obs, sort_keys=True),
        )

        # Step 3: EXACT Notes case on standalone LBC.01 loader fixture (`lbc-loader -> lbc-runtime -> lbc-abi`).
        t0 = time.monotonic()
        lbc_spec = (
            {
                "id": "lbc-loader",
                "manifest": "lbc-loader/Cargo.toml",
                "package": "lbc-loader",
                "surface": "loader-standalone",
                "targets": LINUX_GNU_TARGETS,
                "allow_external": False,
                "allow_custom_build": False,
                "forbid_host_libc": True,
                "forbid_lab_features": False,
            },
        )
        lbc_clean = create_lbc_loader_fixture(scratch, aarch64_extra_feature=False)
        lbc_mut = create_lbc_loader_fixture(scratch, aarch64_extra_feature=True)
        lbc_base = check_g2_closures(lbc_clean, consumers=lbc_spec)
        lbc_obs = check_g2_closures(lbc_mut, consumers=lbc_spec, baseline=lbc_base)
        ms = int((time.monotonic() - t0) * 1000)
        div3 = None
        if lbc_base["status"] != "pass" or lbc_obs["status"] != "fail":
            div3 = f"expected base=pass obs=fail, got base={lbc_base['status']} obs={lbc_obs['status']}"
        elif lbc_obs["unchanged_targets"].get("lbc-loader") != ["x86_64-unknown-linux-gnu"]:
            div3 = f"expected x86_64 unchanged, got {lbc_obs['unchanged_targets']}"
        elif len(lbc_obs["divergences"]) != 1 or lbc_obs["divergences"][0]["target"] != "aarch64-unknown-linux-gnu":
            div3 = f"unexpected divergences: {lbc_obs['divergences']}"
        else:
            node = lbc_obs["divergences"][0]["changed_nodes"][0]
            if node["dependency_path"] != ["lbc-loader", "lbc_runtime", "lbc_abi"] or node["added_features"] != ["aarch64-bti-reloc"]:
                div3 = f"unexpected changed node attribution: {node}"
        repro3 = save_reproducer("g2-notes-aarch64-only-feature-change-on-lbc-loader-fixture", lbc_obs)
        record(
            3,
            "g2-notes-aarch64-only-feature-change-on-lbc-loader-fixture",
            "aarch64-unknown-linux-gnu (x86_64-unknown-linux-gnu unchanged)",
            {"mutation": "lbc-runtime aarch64 dep lbc-abi += aarch64-bti-reloc", "reproducer": repro3},
            sha256_bytes((lbc_mut / "lbc-runtime/Cargo.toml").read_bytes())[:16],
            {"status": "fail", "changed_target": "aarch64-unknown-linux-gnu", "path": "lbc-loader -> lbc_runtime -> lbc_abi"},
            {
                "status": lbc_obs["status"],
                "unchanged_targets": lbc_obs["unchanged_targets"].get("lbc-loader"),
                "divergences": lbc_obs["divergences"],
            },
            lbc_obs["counts"],
            div3,
            ms,
            lbc_obs["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --unit",
            json.dumps(lbc_obs, sort_keys=True),
        )

        # Step 4: aarch64-only C compiler (`cc`) in service rejected while x86_64 stays clean.
        t0 = time.monotonic()
        ws_cc = create_single_defect_service_fixture(scratch, "aarch64-cc")
        svc_spec = (
            {
                "id": "svc",
                "manifest": "svc/Cargo.toml",
                "package": "svc",
                "surface": "shipped-service",
                "targets": LINUX_MUSL_TARGETS,
                "allow_external": True,
                "allow_custom_build": True,
            },
        )
        res_cc = check_g2_closures(ws_cc, consumers=svc_spec)
        ms = int((time.monotonic() - t0) * 1000)
        div4 = None
        if res_cc["status"] != "fail" or [(e["code"], e["target"], e["dependency_path"]) for e in res_cc["errors"]] != [
            ("CBuildPath", "aarch64-unknown-linux-musl", ["svc", "helper", "cc"])
        ]:
            div4 = f"unexpected CBuildPath attribution: {res_cc['errors']}"
        record(
            4,
            "g2-aarch64-only-c-compiler-in-service-rejected",
            "aarch64-unknown-linux-musl",
            {"defect": "aarch64-only build-dep cc"},
            sha256_bytes((ws_cc / "helper/Cargo.toml").read_bytes())[:16],
            {"status": "fail", "code": "CBuildPath", "target": "aarch64-unknown-linux-musl"},
            {"status": res_cc["status"], "errors": res_cc["errors"]},
            res_cc["counts"],
            div4,
            ms,
            res_cc["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(res_cc, sort_keys=True),
        )

        # Step 5: Native loader crate with build script + links rejected on both UEFI targets.
        t0 = time.monotonic()
        ws_ext = create_single_defect_service_fixture(scratch, "external-loader")
        loader_spec = (
            {
                "id": "loader",
                "manifest": "loader/Cargo.toml",
                "package": "loader",
                "surface": "loader-native",
                "targets": UEFI_TARGETS,
                "allow_external": False,
                "allow_custom_build": False,
            },
        )
        res_ext = check_g2_closures(ws_ext, consumers=loader_spec)
        ms = int((time.monotonic() - t0) * 1000)
        codes5 = {e["code"] for e in res_ext["errors"]}
        div5 = None
        if res_ext["status"] != "fail" or not ({"NativeLibraryLink", "ForbiddenBuildScript"} <= codes5):
            div5 = f"expected NativeLibraryLink + ForbiddenBuildScript, got {res_ext['errors']}"
        record(
            5,
            "g2-loader-external-crate-rejected",
            "x86_64+aarch64 (uefi)",
            {"defect": "loader links=rogue_c + build.rs"},
            sha256_bytes((ws_ext / "helper-build/Cargo.toml").read_bytes())[:16],
            {"status": "fail", "codes": ["ForbiddenBuildScript", "NativeLibraryLink"]},
            {"status": res_ext["status"], "error_codes": sorted(codes5)},
            res_ext["counts"],
            div5,
            ms,
            res_ext["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(res_ext, sort_keys=True),
        )

        # Step 6: Forbidden `ring` in native service closure rejected on both architectures.
        t0 = time.monotonic()
        ws_ring = create_single_defect_service_fixture(scratch, "ring")
        res_ring = check_g2_closures(ws_ring, consumers=svc_spec)
        ms = int((time.monotonic() - t0) * 1000)
        div6 = None
        if res_ring["status"] != "fail" or {e["target"] for e in res_ring["errors"]} != set(LINUX_MUSL_TARGETS) or any(
            e["code"] != "ForbiddenRingDependency" for e in res_ring["errors"]
        ):
            div6 = f"expected ForbiddenRingDependency on both targets, got {res_ring['errors']}"
        record(
            6,
            "g2-service-ring-in-native-closure-rejected",
            "x86_64+aarch64 (linux-musl)",
            {"defect": "ring transitive dep via tls-shim"},
            sha256_bytes((ws_ring / "tls-shim/Cargo.toml").read_bytes())[:16],
            {"status": "fail", "code": "ForbiddenRingDependency"},
            {"status": res_ring["status"], "errors": res_ring["errors"]},
            res_ring["counts"],
            div6,
            ms,
            res_ring["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(res_ring, sort_keys=True),
        )

        # Step 7: Missing Cargo.lock -> did-not-run (exit 2), never pass or crash.
        t0 = time.monotonic()
        no_lock_ws = scratch / "missing-lock"
        no_lock_ws.mkdir()
        shutil.copy2(ROOT / "constellation.lock", no_lock_ws / "constellation.lock")
        _write_rust_crate(
            no_lock_ws / "lone",
            "lone",
            "[workspace]\n\n[package]\nname = \"lone\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        res_nolock = check_g2_closures(
            no_lock_ws,
            consumers=({"id": "lone", "manifest": "lone/Cargo.toml", "package": "lone", "surface": "loader-native", "targets": UEFI_TARGETS},),
        )
        ms = int((time.monotonic() - t0) * 1000)
        div7 = None if res_nolock["status"] == "did-not-run" else f"expected did-not-run, got {res_nolock['status']}"
        record(
            7,
            "g2-missing-lock-returns-did-not-run",
            "x86_64+aarch64 (uefi)",
            {"defect": "missing Cargo.lock"},
            sha256_bytes(b"missing-lock")[:16],
            {"status": "did-not-run"},
            {"status": res_nolock["status"]},
            res_nolock["counts"],
            div7,
            ms,
            res_nolock["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(res_nolock, sort_keys=True),
        )

        # Step 8: Missing manifest -> did-not-run (exit 2).
        t0 = time.monotonic()
        res_noman = check_g2_closures(
            ROOT,
            consumers=({"id": "absent", "manifest": "crates/absent/Cargo.toml", "package": "absent", "surface": "loader-native", "targets": UEFI_TARGETS},),
        )
        ms = int((time.monotonic() - t0) * 1000)
        div8 = None if res_noman["status"] == "did-not-run" else f"expected did-not-run, got {res_noman['status']}"
        record(
            8,
            "g2-missing-manifest-returns-did-not-run",
            "x86_64+aarch64 (uefi)",
            {"defect": "missing Cargo.toml"},
            sha256_bytes(b"missing-manifest")[:16],
            {"status": "did-not-run"},
            {"status": res_noman["status"]},
            res_noman["counts"],
            div8,
            ms,
            res_noman["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --e2e",
            json.dumps(res_noman, sort_keys=True),
        )

        # Step 9: Repeat clean live run — prove bit-for-bit identical closure digests across runs.
        t0 = time.monotonic()
        repeat_report = check_g2_closures(ROOT, baseline=live_report)
        ms = int((time.monotonic() - t0) * 1000)
        div9 = None
        if repeat_report["status"] != "pass" or repeat_report["divergences"]:
            div9 = f"repeat clean run diverged: {repeat_report['reason']}"
        record(
            9,
            "g2-repeat-clean-determinism-control",
            "x86_64+aarch64 (uefi+linux-musl)",
            {"consumers": [c["id"] for c in G2_CONSUMERS]},
            sha256_bytes((ROOT / "constellation.lock").read_bytes())[:16],
            {"status": "pass", "divergences": 0},
            {"status": repeat_report["status"], "divergences": len(repeat_report["divergences"])},
            repeat_report["counts"],
            div9,
            ms,
            repeat_report["reason"],
            "python3 -IB scripts/gov03_g2_closure.py --check",
            json.dumps(repeat_report, sort_keys=True),
        )
    finally:
        scratch_obj.cleanup()

    gap = plan_gap(events, run_id, attempt)
    if events_path is not None:
        events_path.parent.mkdir(parents=True, exist_ok=True)
        events_path.write_text(
            "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n",
            encoding="utf-8",
        )

    passed = sum(1 for ev in events if ev["first_divergence"] is None and not ev["leaked_canary"])
    failed = len(failures)
    summary = {
        "schema": "gov03-g2-e2e-summary-v1",
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "embedding": "Static",
        "planned": len(PLANNED_CASES),
        "executed": len(events),
        "passed": passed,
        "failed": failed,
        "plan_gap": gap,
        "status": "did-not-run" if (gap is not None or did_not_run) else "fail" if failed else "pass",
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    if gap is not None or did_not_run:
        return 2
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--unit", action="store_true", help="Run focused unit tests and exit")
    parser.add_argument("--check", action="store_true", help="Check live G2 dual-arch closures and print JSON")
    parser.add_argument("--e2e", action="store_true", help="Run scripted E2E suite (default if no mode flag)")
    parser.add_argument("--workspace-root", type=Path, default=ROOT)
    parser.add_argument("--constellation-lock", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=None, help="Baseline JSON from --check for drift detection")
    parser.add_argument("--events", type=Path, default=None, help="Write per-case JSONL events to PATH")
    parser.add_argument("--reproducer-dir", type=Path, default=None, help="Retain redacted reproducer JSONs in DIR")
    args, rest = parser.parse_known_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov03G2UnitTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    if rest:
        parser.error(f"unrecognized arguments: {' '.join(rest)}")
    if args.check:
        baseline = None
        if args.baseline is not None:
            if args.baseline.is_symlink() or not args.baseline.is_file():
                print(json.dumps({"status": "did-not-run", "reason": f"missing or symlinked baseline {args.baseline}"}))
                return 2
            def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for k, v in pairs:
                    if k in out:
                        raise ValueError(f"duplicate JSON key {k!r}")
                    out[k] = v
                return out
            def _reject_const(tok: str) -> Any:
                raise ValueError(f"non-finite JSON constant {tok!r}")
            try:
                baseline = json.loads(
                    args.baseline.read_text(encoding="utf-8"),
                    object_pairs_hook=_unique_pairs,
                    parse_constant=_reject_const,
                )
            except (OSError, ValueError, RecursionError) as exc:
                print(json.dumps({"status": "did-not-run", "reason": f"invalid baseline {args.baseline}: {exc}"}))
                return 2
        report = check_g2_closures(
            args.workspace_root,
            constellation_lock=args.constellation_lock,
            baseline=baseline,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return {"pass": 0, "fail": 1, "did-not-run": 2}[report["status"]]
    return run_e2e(args.events, args.reproducer_dir)


if __name__ == "__main__":
    sys.exit(main())
