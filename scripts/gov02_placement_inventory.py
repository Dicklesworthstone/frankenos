"""GOV.02 G1 compiled/source placement & reachability inventory driver (fos-i265b, fos-yo1j3).

Discovers actual locked Cargo dependency closures across Native guest targets
(`x86_64-unknown-uefi`, `aarch64-unknown-uefi`), Hosted services/tools, and
Simulated/Lab crates, feeds them into `registry-check --placement-targets-tsv`,
and emits a deterministic before/after reachability inventory JSON report.

Invocation:
  python3 -IB scripts/gov02_placement_inventory.py \\
    --bin target/aarch64-apple-darwin/debug/registry-check \\
    [--inventory-only] [--json OUT.json] [--profile all|native|hosted|lab]

Exit codes:
  0: passed with zero placement violations (or --inventory-only succeeded)
  1: one or more placement boundary violations detected
  2: unavailable (missing binary, cargo metadata error, or unreadable manifest)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# Independent profile roots: (manifest_rel, package, embedding, target_triple)
NATIVE_GUEST_SPECS = (
    ("crates/frame/fos-boot/Cargo.toml", "fos-boot", "Native", "x86_64-unknown-uefi"),
    ("crates/frame/fos-boot/Cargo.toml", "fos-boot", "Native", "aarch64-unknown-uefi"),
)

HOSTED_SERVICE_MANIFESTS = (
    ("crates/services/atlasd/Cargo.toml", "Hosted", "host"),
    ("crates/services/hosted-plane/Cargo.toml", "Hosted", "host"),
    ("crates/services/depotd/Cargo.toml", "Hosted", "host"),
    ("crates/services/ffsd/Cargo.toml", "Hosted", "host"),
    ("crates/sys/fos-frame-unwind/Cargo.toml", "Hosted", "host"),
    ("crates/tools/fos-image/Cargo.toml", "Hosted", "host"),
    ("crates/tools/fos-sh/Cargo.toml", "Hosted", "host"),
    ("crates/tools/fos-utils/Cargo.toml", "Hosted", "host"),
    ("crates/tools/nervec/Cargo.toml", "Hosted", "host"),
    ("crates/tools/registry-check/Cargo.toml", "Static", "host"),
)

LAB_MANIFESTS = (
    ("Cargo.toml", "Simulated", "host"),
    ("crates/nucleus/fos-nucleus-vm/Cargo.toml", "Simulated", "host"),
    ("crates/drivers/fos-drv-virtio/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-fuzz/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-refine/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-mir-gate/Cargo.toml", "Static", "host"),
    ("crates/lab/fos-frm11/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-lab-asupersync/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-simdev/Cargo.toml", "Simulated", "host"),
    ("crates/lab/fos-oracle-readiness/Cargo.toml", "Simulated", "host"),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_tree_digest(root: Path) -> str:
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else "unbound"


def _strict_json_loads(raw: str) -> object:
    def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> object:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)


def cargo_metadata(manifest: Path, target_triple: str | None = None) -> dict:
    cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--offline",
        "--manifest-path",
        str(manifest),
    ]
    if target_triple and target_triple != "host":
        cmd.extend(["--filter-platform", target_triple])
    res = subprocess.run(cmd, cwd=manifest.parent, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(
            f"cargo metadata failed for {manifest} ({target_triple or 'host'}): {res.stderr.strip()}"
        )
    parsed = _strict_json_loads(res.stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"cargo metadata emitted non-object JSON for {manifest}")
    return parsed


def extract_closure_rows(
    root: Path,
    manifest_rel: str,
    embedding: str,
    target_triple: str,
    root_package: str | None = None,
    include_non_production: bool = False,
) -> tuple[list[tuple[str, str, str, str, str, str, str, str, str]], dict]:
    raw_manifest = root / manifest_rel
    if raw_manifest.is_symlink():
        raise RuntimeError(f"symlinked manifest refused: {manifest_rel}")
    manifest = raw_manifest.resolve()
    if not manifest.is_file():
        return [], {"manifest": manifest_rel, "status": "missing"}
    data = cargo_metadata(manifest, target_triple if target_triple != "host" else None)
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    members = set(data["workspace_members"])

    if root_package is not None:
        start_ids = [pid for pid in members if packages[pid]["name"] == root_package]
    else:
        start_ids = sorted(members)

    # Traverse resolved normal and build dependencies from start_ids
    reachable: set[str] = set()
    stack = list(start_ids)
    while stack:
        pid = stack.pop()
        if pid in reachable or pid not in packages:
            continue
        reachable.add(pid)
        node = nodes.get(pid)
        if not node:
            continue
        for dep in node.get("deps", []):
            dep_kinds = dep.get("dep_kinds") or []
            if not dep_kinds or any(k.get("kind") in (None, "build") for k in dep_kinds):
                stack.append(dep["pkg"])

    rows: list[tuple[str, str, str, str, str, str, str, str, str]] = []
    closure_summary: list[dict] = []
    root_resolved = root.resolve()

    for pid in sorted(reachable, key=lambda x: packages[x]["name"]):
        pkg = packages[pid]
        if pkg.get("source") is not None:
            continue
        node = nodes[pid]
        direct_normal_deps_set: set[str] = set()
        direct_all_deps_set: set[str] = set()
        for d in node.get("deps", []):
            if d["pkg"] not in packages:
                continue
            pkg_ident = packages[d["pkg"]]["name"].replace("-", "_")
            ext_ident = d.get("name")
            direct_all_deps_set.add(pkg_ident)
            if isinstance(ext_ident, str) and ext_ident:
                direct_all_deps_set.add(ext_ident)
            dep_kinds = d.get("dep_kinds") or []
            if not dep_kinds or any(k.get("kind") in (None, "build") for k in dep_kinds):
                direct_normal_deps_set.add(pkg_ident)
                if isinstance(ext_ident, str) and ext_ident:
                    direct_normal_deps_set.add(ext_ident)
        direct_normal_deps = sorted(direct_normal_deps_set)
        direct_all_deps = sorted(direct_all_deps_set)
        closure_summary.append(
            {
                "package": pkg["name"],
                "direct_normal_deps": direct_normal_deps,
            }
        )

        for tgt in pkg["targets"]:
            kinds = tgt.get("kind", [])
            if any(k in kinds for k in ("lib", "rlib", "proc-macro", "cdylib", "dylib", "staticlib")):
                tkind = "lib"
            elif "custom-build" in kinds:
                tkind = "custom-build"
            elif "bin" in kinds:
                tkind = "bin"
            elif include_non_production and "test" in kinds:
                tkind = "test"
            else:
                continue

            # For Native guest closures, skip host-only test/harness binaries on transitive library deps
            # (e.g., fos-nucleus-region's own CLI harness `bin/fos-nucleus-region` is not linked into EFI!).
            if (
                root_package is not None
                and pkg["name"] != root_package
                and tkind not in ("lib", "custom-build")
            ):
                continue

            raw_src_path = Path(tgt["src_path"])
            if raw_src_path.is_symlink():
                raise RuntimeError(
                    f"symlinked target source file refused for {pkg['name']}: {raw_src_path}"
                )
            src_abs = raw_src_path.resolve()
            try:
                src_rel = src_abs.relative_to(root_resolved).as_posix()
            except ValueError as exc:
                raise RuntimeError(
                    f"out-of-tree local path dependency target {pkg['name']} at {src_abs} escapes {root_resolved}"
                ) from exc

            deps_for_target = direct_all_deps if tkind == "test" else direct_normal_deps
            deps_csv = ",".join(deps_for_target) if deps_for_target else "-"
            rows.append(
                (
                    pkg["name"],
                    tkind,
                    tgt["name"],
                    embedding,
                    target_triple,
                    "0",
                    deps_csv,
                    "crate",
                    src_rel,
                )
            )

    return rows, {
        "manifest": manifest_rel,
        "root_package": root_package,
        "embedding": embedding,
        "target_triple": target_triple,
        "packages": closure_summary,
    }


def collect_workspace_placement_rows(
    root: Path, profile: str
) -> tuple[list[tuple[str, str, str, str, str, str, str, str, str]], list[dict]]:
    rows_by_key: dict[tuple[str, str, str, str, str, str], tuple[str, str, str, str, str, str, str, str, str]] = {}
    closures: list[dict] = []

    def add_rows(rows: list[tuple[str, str, str, str, str, str, str, str, str]]) -> None:
        for r in rows:
            key = (r[0], r[1], r[2], r[3], r[4], r[8])
            if key not in rows_by_key:
                rows_by_key[key] = r
            else:
                prev = rows_by_key[key]
                prev_deps = set() if prev[6] == "-" else {d for d in prev[6].split(",") if d}
                new_deps = set() if r[6] == "-" else {d for d in r[6].split(",") if d}
                merged = sorted(prev_deps | new_deps)
                merged_csv = ",".join(merged) if merged else "-"
                rows_by_key[key] = (prev[0], prev[1], prev[2], prev[3], prev[4], prev[5], merged_csv, prev[7], prev[8])

    if profile in ("all", "native"):
        for manifest_rel, pkg, emb, triple in NATIVE_GUEST_SPECS:
            rows, meta = extract_closure_rows(root, manifest_rel, emb, triple, root_package=pkg)
            add_rows(rows)
            closures.append(meta)

    if profile in ("all", "hosted"):
        for manifest_rel, emb, triple in HOSTED_SERVICE_MANIFESTS:
            rows, meta = extract_closure_rows(root, manifest_rel, emb, triple)
            add_rows(rows)
            closures.append(meta)

    if profile in ("all", "lab"):
        for manifest_rel, emb, triple in LAB_MANIFESTS:
            rows, meta = extract_closure_rows(
                root, manifest_rel, emb, triple, include_non_production=False
            )
            add_rows(rows)
            closures.append(meta)

    all_rows = sorted(rows_by_key.values())
    return all_rows, closures


REQUIRED_EMBEDDING_TRIPLES: dict[str, tuple[tuple[str, str], ...]] = {
    "native": (
        ("Native", "x86_64-unknown-uefi"),
        ("Native", "aarch64-unknown-uefi"),
    ),
    "hosted": (("Hosted", "host"),),
    "lab": (("Simulated", "host"),),
    "all": (
        ("Native", "x86_64-unknown-uefi"),
        ("Native", "aarch64-unknown-uefi"),
        ("Hosted", "host"),
        ("Simulated", "host"),
    ),
}


def load_tsv_rows(tsv_path: Path) -> list[tuple[str, str, str, str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str, str, str, str]] = []
    for idx, line in enumerate(tsv_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("\t")
        if len(parts) != 9:
            raise ValueError(f"malformed placement TSV row {idx}: expected 9 fields, got {len(parts)}")
        rows.append(tuple(p.strip() for p in parts))  # type: ignore[arg-type]
    return rows


def check_profile_coverage(
    root: Path,
    rows: list[tuple[str, str, str, str, str, str, str, str, str]],
    profile: str,
    *,
    require_expanded: bool = False,
) -> tuple[bool, str | None, dict]:
    if not rows:
        return (
            False,
            "EmptyTargets",
            {
                "missing_profiles": [f"{e}:{t}" for e, t in REQUIRED_EMBEDDING_TRIPLES.get(profile, ())],
                "target_triples": [],
                "embeddings": [],
                "expanded_targets_count": 0,
                "expanded_input_hashes": {},
            },
        )
    observed_pairs = {(r[3], r[4]) for r in rows}
    required_pairs = REQUIRED_EMBEDDING_TRIPLES.get(profile, ())
    missing_profiles = [
        f"{emb}:{triple}" for emb, triple in required_pairs if (emb, triple) not in observed_pairs
    ]
    expanded_hashes: dict[str, str] = {}
    expanded_pairs: set[tuple[str, str]] = set()
    for r in rows:
        if r[5] in ("1", "true"):
            src = Path(r[8])
            resolved = src if src.is_absolute() else (root / src)
            if resolved.is_symlink() or not resolved.is_file():
                return (
                    False,
                    "SymlinkExpandedSource" if resolved.is_symlink() else "MissingExpandedSource",
                    {
                        "missing_profiles": missing_profiles,
                        "missing_expanded_source": r[8],
                        "target_triples": sorted({x[4] for x in rows}),
                        "embeddings": sorted({x[3] for x in rows}),
                        "expanded_targets_count": len(expanded_hashes),
                        "expanded_input_hashes": expanded_hashes,
                    },
                )
            expanded_hashes[f"{r[0]}/{r[1]}:{r[4]}:{r[8]}"] = sha256_file(resolved)
            expanded_pairs.add((r[3], r[4]))

    meta = {
        "missing_profiles": missing_profiles,
        "target_triples": sorted({r[4] for r in rows}),
        "embeddings": sorted({r[3] for r in rows}),
        "expanded_targets_count": len(expanded_hashes),
        "expanded_input_hashes": expanded_hashes,
    }
    if missing_profiles:
        return False, "MissingExpectedProfile", meta
    if require_expanded:
        missing_expanded = [
            f"{emb}:{triple}" for emb, triple in required_pairs if (emb, triple) not in expanded_pairs
        ]
        meta["missing_expanded_profiles"] = missing_expanded
        if missing_expanded or not expanded_hashes:
            return False, "MissingExpandedCoverage", meta
    return True, None, meta


def run_inventory_rows(
    root: Path,
    binary: Path,
    rows: list[tuple[str, str, str, str, str, str, str, str, str]],
    closures: list[dict],
    profile: str,
    manifest_path: Path | None,
    inventory_only: bool,
    *,
    require_expanded: bool = False,
    source_commit_override: str | None = None,
    boot_inventory_path: Path | None = None,
    allow_open_boot_items: bool = False,
    boot_inventory_required: bool = True,
) -> tuple[int, dict, str]:
    """Judge `rows`. A tree with fos-boot needs its boot item inventory. Only a caller that judges the
    placement of a fixture tree without one passes `boot_inventory_required=False`; no option of this
    script does."""
    if not binary.is_file():
        return (
            2,
            {"status": "unavailable", "reason": "MissingBinary", "error": f"registry-check binary not found: {binary}"},
            "registry-check status=unavailable reason=MissingBinary",
        )

    cov_ok, cov_reason, cov_meta = check_profile_coverage(
        root, rows, profile, require_expanded=require_expanded
    )
    if not cov_ok:
        return (
            2,
            {
                "status": "unavailable",
                "checker_verdict": "unavailable",
                "reason": cov_reason,
                "profile": profile,
                "source_commit": source_commit_override or git_tree_digest(root),
                "checker_sha256": sha256_file(binary),
                "inventory_driver_sha256": sha256_file(Path(__file__).resolve()),
                **cov_meta,
            },
            f"registry-check status=unavailable reason={cov_reason}",
        )

    scratch_base = Path(os.environ.get("BIG_SCRATCH", tempfile.gettempdir()))
    scratch_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gov02-placement-", dir=scratch_base) as td:
        tmp = Path(td)
        tsv_path = tmp / "placement_targets.tsv"
        json_out = tmp / "placement_report.json"
        boot_json_out = tmp / "boot_item_inventory_report.json"
        tsv_lines = ["\t".join(r) for r in rows]
        tsv_text = "\n".join(tsv_lines) + "\n"
        tsv_path.write_text(tsv_text, encoding="utf-8")
        profile_tsv_sha = hashlib.sha256(tsv_text.encode("utf-8")).hexdigest()

        if manifest_path is not None and manifest_path.is_symlink():
            return (
                2,
                {
                    "status": "unavailable",
                    "checker_verdict": "unavailable",
                    "reason": "SymlinkManifest",
                    "error": f"symlinked placement manifest refused: {manifest_path}",
                    "profile": profile,
                    "closures": closures,
                },
                "registry-check status=unavailable reason=SymlinkManifest",
            )
        if boot_inventory_path is not None and boot_inventory_path.is_symlink():
            return (
                2,
                {
                    "status": "unavailable",
                    "checker_verdict": "unavailable",
                    "reason": "SymlinkBootItemInventory",
                    "error": f"symlinked boot item inventory refused: {boot_inventory_path}",
                    "profile": profile,
                    "closures": closures,
                },
                "registry-check status=unavailable reason=SymlinkBootItemInventory",
            )
        has_fos_boot = any(r[0] == "fos-boot" for r in rows)
        effective_boot_inv: Path | None = boot_inventory_path
        if effective_boot_inv is None and has_fos_boot and boot_inventory_required:
            cand = root / "registries" / "fos_boot_item_inventory.toml"
            if cand.is_symlink() or not cand.is_file():
                return (
                    2,
                    {
                        "status": "unavailable",
                        "checker_verdict": "unavailable",
                        "reason": "MissingBootItemInventory",
                        "error": f"required boot item inventory missing or symlink: {cand}",
                        "profile": profile,
                        "closures": closures,
                    },
                    "registry-check status=unavailable reason=MissingBootItemInventory",
                )
            effective_boot_inv = cand

        cmd = [
            str(binary),
            "--root",
            str(root),
            "--placement-targets-tsv",
            str(tsv_path),
            "--placement-json",
            str(json_out),
        ]
        if manifest_path is not None:
            cmd.extend(["--placement-manifest", str(manifest_path)])
        if inventory_only:
            cmd.append("--placement-inventory-only")
        if effective_boot_inv is not None:
            cmd.extend(
                [
                    "--boot-item-inventory",
                    str(effective_boot_inv),
                    "--boot-inventory-json",
                    str(boot_json_out),
                ]
            )
            if allow_open_boot_items:
                cmd.append("--allow-open-boot-items")

        proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=120, check=False)
        combined = (proc.stdout + proc.stderr).strip()
        if not json_out.is_file():
            if proc.returncode == 1:
                return (
                    1,
                    {"status": "failed", "checker_verdict": "failed", "diagnostic": combined},
                    combined,
                )
            return (
                2,
                {"status": "unavailable", "checker_verdict": "unavailable", "diagnostic": combined},
                combined,
            )
        try:
            report = _strict_json_loads(json_out.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            fail_rc = 1 if proc.returncode == 1 else 2
            fail_status = "failed" if fail_rc == 1 else "unavailable"
            return (
                fail_rc,
                {
                    "status": fail_status,
                    "checker_verdict": fail_status,
                    "reason": "MalformedPlacementReport",
                    "diagnostic": combined,
                },
                combined,
            )
        if not isinstance(report, dict) or not isinstance(report.get("status"), str):
            fail_rc = 1 if proc.returncode == 1 else 2
            fail_status = "failed" if fail_rc == 1 else "unavailable"
            return (
                fail_rc,
                {
                    "status": fail_status,
                    "checker_verdict": fail_status,
                    "reason": "MalformedPlacementReport",
                    "diagnostic": combined,
                },
                combined,
            )
        boot_item_report = None
        if effective_boot_inv is not None:
            if not boot_json_out.is_file():
                fail_rc = 1 if proc.returncode == 1 else 2
                fail_status = "failed" if fail_rc == 1 else "unavailable"
                return (
                    fail_rc,
                    {
                        "status": fail_status,
                        "checker_verdict": fail_status,
                        "reason": "MissingBootInventoryReport",
                        "diagnostic": combined,
                    },
                    combined,
                )
            try:
                boot_item_report = _strict_json_loads(boot_json_out.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError, RecursionError):
                fail_rc = 1 if proc.returncode == 1 else 2
                fail_status = "failed" if fail_rc == 1 else "unavailable"
                return (
                    fail_rc,
                    {
                        "status": fail_status,
                        "checker_verdict": fail_status,
                        "reason": "MalformedBootInventoryReport",
                        "diagnostic": combined,
                    },
                    combined,
                )
            if (
                not isinstance(boot_item_report, dict)
                or type(boot_item_report.get("blocking_violations")) is not int
                or type(boot_item_report.get("tree_is_clean")) is not bool
            ):
                fail_rc = 1 if proc.returncode == 1 else 2
                fail_status = "failed" if fail_rc == 1 else "unavailable"
                return (
                    fail_rc,
                    {
                        "status": fail_status,
                        "checker_verdict": fail_status,
                        "reason": "MalformedBootInventoryReport",
                        "diagnostic": combined,
                    },
                    combined,
                )

        # Compute per-module reachability matrix grouped by (package, embedding, target_triple)
        by_profile: dict[str, dict] = {}
        for rec in report.get("inventory", []):
            pkey = f"{rec['embedding']}:{rec['target_triple']}:{rec['package']}/{rec['target_kind']}"
            bucket = by_profile.setdefault(
                pkey,
                {
                    "embedding": rec["embedding"],
                    "target_triple": rec["target_triple"],
                    "package": rec["package"],
                    "target_kind": rec["target_kind"],
                    "authorized_edges": [],
                    "violating_edges": [],
                },
            )
            entry = {
                "kind": rec["kind"],
                "edge": rec["edge"],
                "owner": rec["owner"],
                "file": rec["file"],
                "line": rec["line"],
                "cfg_gate": rec["cfg_gate"],
                "violation": rec["violation"],
            }
            if rec["violation"] is None:
                bucket["authorized_edges"].append(entry)
            else:
                bucket["violating_edges"].append(entry)

        boot_blocking = (
            boot_item_report.get("blocking_violations", 0)
            if isinstance(boot_item_report, dict)
            else 0
        )
        boot_tree_clean = (
            boot_item_report.get("tree_is_clean", True)
            if isinstance(boot_item_report, dict)
            else True
        )
        effective_verdict = (
            "failed"
            if (report["status"] != "passed" or boot_blocking > 0 or not boot_tree_clean)
            else "passed"
        )
        if boot_blocking > 0:
            effective_status = "failed"
        elif inventory_only:
            effective_status = "inventory"
        elif report["status"] != "passed":
            effective_status = report["status"]
        elif not boot_tree_clean:
            effective_status = "open_findings" if allow_open_boot_items else "failed"
        else:
            effective_status = "passed"

        envelope = {
            "status": effective_status,
            "checker_verdict": effective_verdict,
            "profile": profile,
            "source_commit": source_commit_override or git_tree_digest(root),
            "checker_sha256": sha256_file(binary),
            "inventory_driver_sha256": sha256_file(Path(__file__).resolve()),
            "profile_tsv_sha256": profile_tsv_sha,
            "target_triples": cov_meta["target_triples"],
            "embeddings": cov_meta["embeddings"],
            "expanded_targets_count": cov_meta["expanded_targets_count"],
            "expanded_input_hashes": cov_meta["expanded_input_hashes"],
            "targets_scanned": report["targets_scanned"],
            "files_scanned": report["files_scanned"],
            "edges_observed": report["edges_observed"],
            "authorized_mechanism_modules": report["authorized_mechanism_modules"],
            "misplaced_service_modules": report["misplaced_service_modules"],
            "misplaced_graft_modules": report["misplaced_graft_modules"],
            "misplaced_lab_modules": report["misplaced_lab_modules"],
            "violations_count": report["violations_count"],
            "first_prohibited_edge": report["findings"][0] if report["findings"] else None,
            "closures": closures,
            "reachability_by_target": by_profile,
            "findings": report["findings"],
            "boot_item_inventory": boot_item_report,
            "repro_cmd": (
                f"python3 -IB scripts/gov02_placement_inventory.py --bin {binary} "
                f"--profile {profile}"
                + (" --require-expanded" if require_expanded else "")
                + (" --inventory-only" if inventory_only else "")
                + (f" --boot-item-inventory {boot_inventory_path}" if boot_inventory_path else "")
                + (" --allow-open-boot-items" if allow_open_boot_items else "")
            ),
        }
        effective_rc = (
            1
            if effective_status == "failed"
            else (2 if effective_status == "unavailable" else proc.returncode)
        )
        return effective_rc, envelope, combined


def run_inventory(
    root: Path,
    binary: Path,
    profile: str,
    manifest_path: Path | None,
    inventory_only: bool,
    *,
    expanded_tsv: Path | None = None,
    require_expanded: bool = False,
    boot_inventory_path: Path | None = None,
    allow_open_boot_items: bool = False,
) -> tuple[int, dict, str]:
    rows, closures = collect_workspace_placement_rows(root, profile)
    missing_manifests = [
        c["manifest"]
        for c in closures
        if c.get("status") == "missing" or not c.get("packages")
    ]
    if missing_manifests:
        return (
            2,
            {
                "status": "unavailable",
                "checker_verdict": "unavailable",
                "reason": "MissingManifest",
                "missing_manifests": missing_manifests,
                "profile": profile,
                "closures": closures,
            },
            f"registry-check status=unavailable reason=MissingManifest missing={','.join(missing_manifests)}",
        )
    if expanded_tsv is not None:
        if expanded_tsv.is_symlink() or not expanded_tsv.is_file():
            return (
                2,
                {
                    "status": "unavailable",
                    "checker_verdict": "unavailable",
                    "reason": "SymlinkExpandedTsv" if expanded_tsv.is_symlink() else "MissingExpandedTsv",
                    "error": f"expanded TSV missing or symlink: {expanded_tsv}",
                },
                "registry-check status=unavailable reason="
                + ("SymlinkExpandedTsv" if expanded_tsv.is_symlink() else "MissingExpandedTsv"),
            )
        rows = sorted(set(rows) | set(load_tsv_rows(expanded_tsv)))
    return run_inventory_rows(
        root,
        binary,
        rows,
        closures,
        profile,
        manifest_path,
        inventory_only,
        require_expanded=require_expanded,
        boot_inventory_path=boot_inventory_path,
        allow_open_boot_items=allow_open_boot_items,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.02 G1 placement & reachability inventory")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--bin", dest="binary", type=Path, required=True)
    parser.add_argument(
        "--profile", choices=("all", "native", "hosted", "lab"), default="all"
    )
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--expanded-tsv", type=Path, default=None)
    parser.add_argument("--require-expanded", action="store_true")
    parser.add_argument("--inventory-only", action="store_true")
    parser.add_argument("--boot-item-inventory", type=Path, default=None)
    parser.add_argument("--allow-open-boot-items", action="store_true")
    parser.add_argument("--json", dest="json_out", type=Path, default=None)
    args = parser.parse_args()

    try:
        rc, envelope, diag = run_inventory(
            args.root.resolve(),
            args.binary.resolve(),
            args.profile,
            args.manifest.resolve() if args.manifest else None,
            args.inventory_only,
            expanded_tsv=args.expanded_tsv.resolve() if args.expanded_tsv else None,
            require_expanded=args.require_expanded,
            boot_inventory_path=args.boot_item_inventory.resolve() if args.boot_item_inventory else None,
            allow_open_boot_items=args.allow_open_boot_items,
        )
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps({"status": "unavailable", "error": str(exc)}, indent=2),
            file=sys.stderr,
        )
        return 2

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = {
        "status": envelope.get("status"),
        "checker_verdict": envelope.get("checker_verdict"),
        "reason": envelope.get("reason"),
        "profile": envelope.get("profile"),
        "source_commit": envelope.get("source_commit"),
        "checker_sha256": envelope.get("checker_sha256"),
        "profile_tsv_sha256": envelope.get("profile_tsv_sha256"),
        "target_triples": envelope.get("target_triples"),
        "expanded_targets_count": envelope.get("expanded_targets_count"),
        "targets_scanned": envelope.get("targets_scanned"),
        "files_scanned": envelope.get("files_scanned"),
        "edges_observed": envelope.get("edges_observed"),
        "authorized_mechanism_modules": envelope.get("authorized_mechanism_modules"),
        "misplaced_service_modules": envelope.get("misplaced_service_modules"),
        "misplaced_graft_modules": envelope.get("misplaced_graft_modules"),
        "misplaced_lab_modules": envelope.get("misplaced_lab_modules"),
        "violations_count": envelope.get("violations_count"),
        "first_prohibited_edge": envelope.get("first_prohibited_edge"),
        "boot_item_inventory": (
            {
                "status": bi.get("status"),
                "tree_is_clean": bi.get("tree_is_clean"),
                "gate_usable": bi.get("gate_usable"),
                "target_triples": bi.get("target_triples"),
                "files_scanned": bi.get("files_scanned"),
                "items_observed": bi.get("items_observed"),
                "inventory_entries": bi.get("inventory_entries"),
                "permitted_mechanism_items": bi.get("permitted_mechanism_items"),
                "permitted_boot_test_items": bi.get("permitted_boot_test_items"),
                "open_misplaced_items": bi.get("open_misplaced_items"),
                "unclassified_items": bi.get("unclassified_items"),
                "stale_entries": bi.get("stale_entries"),
                "invalid_entries": bi.get("invalid_entries"),
                "blocking_violations": bi.get("blocking_violations"),
                "open_findings_by_owner": bi.get("open_findings_by_owner"),
                "first_divergence": bi.get("first_divergence"),
            }
            if isinstance((bi := envelope.get("boot_item_inventory")), dict)
            else None
        ),
        "diagnostic": diag,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
