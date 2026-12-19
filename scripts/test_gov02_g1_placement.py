"""GOV.02 G1 integrated placement & same-crate bypass E2E suite (fos-i265b, fos-yo1j3, fos-gmu0o.1).

Preserves an immutable, independently pinned pre-split control from
`988a1f0663094be797a4648ede44730f1afed4fd` (`tests/fixtures/gov02_presplit_988a1f0.json`)
without depending on a local checkout, Git history, or network, AND evaluates
the selected candidate independently against the actual zero-violation boundary
with profile and expanded-code completeness checks.

Prerequisites:
  - Python 3.11+, offline Cargo metadata (for optional live-workspace observation)
  - Built `registry-check` binary (pass `--bin PATH`)
  - Optional: nightly `rustc` for live `-Zunpretty=expanded` post-expansion case
    (if unavailable, explicitly reports `rustc_unpretty_expanded_ran=false` — never fakes compiler execution).

Invocation:
  python3 -IB scripts/test_gov02_g1_placement.py --bin <path-to-registry-check> [--require-clean-live]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_SCRIPT = ROOT / "scripts" / "gov02_placement_inventory.py"
PRESPLIT_FIXTURE = ROOT / "tests" / "fixtures" / "gov02_presplit_988a1f0.json"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gov02_placement_inventory as inv_driver  # noqa: E402

FROZEN_CASES = (
    "positive-clean-split-workspace",
    "positive-lab-and-cfg-test-helpers",
    "positive-permitted-kernel-endpoint-and-reviewed-init-programs",
    "negative-same-crate-policy-module",
    "negative-boot-uses-misplaced-service-mod",
    "negative-graft-renamed-private-kernel-import",
    "negative-graft-extern-crate-and-ambient-alloc",
    "negative-target-only-helper-bypass",
    "negative-any-target-or-test-cfg-bypass",
    "negative-service-undeclared-reexport",
    "negative-transitive-cross-crate-reexport",
    "negative-macro-bypass-raw-and-expanded",
    "negative-pinned-presplit-988a1f0-control",
    "negative-presplit-fault-controls-cannot-pass-wrong-reason",
    "negative-missing-profile-and-empty-graph-withhold-credit",
    "negative-single-forbidden-edge-hidden-per-target",
    "transition-old-vs-new-judge-unsplit-partial-clean",
    "negative-missing-manifest-and-symlink-fail-closed",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head(root: Path) -> str:
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=15
    )
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else "unbound"


def write_fixture(base: Path, rel: str, content: str) -> Path:
    dest = base / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest


def run_checker(
    binary: Path,
    root: Path,
    rows: list[tuple[str, str, str, str, str, str, str, str, str]],
    extra_args: list[str] | None = None,
) -> tuple[int, str, dict | None]:
    tsv = root / "placement_targets.tsv"
    json_out = root / "placement_report.json"
    if json_out.exists():
        json_out.unlink()
    tsv.write_text("\n".join("\t".join(r) for r in rows) + "\n", encoding="utf-8")
    cmd = [
        str(binary),
        "--root",
        str(root),
        "--placement-targets-tsv",
        str(tsv),
        "--placement-json",
        str(json_out),
    ]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=60)
    diag = (proc.stdout + proc.stderr).strip()
    report = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else None
    return proc.returncode, diag, report


def load_presplit_fixture() -> tuple[dict, dict[str, str], list[tuple[str, str, str, str, str, str, str, str, str]]]:
    """Load and cryptographically verify the immutable 988a1f0 pre-split control."""
    if not PRESPLIT_FIXTURE.is_file():
        raise FileNotFoundError(f"missing pinned pre-split fixture: {PRESPLIT_FIXTURE}")
    meta = json.loads(PRESPLIT_FIXTURE.read_text(encoding="utf-8"))
    if meta.get("schema") != 1:
        raise ValueError(f"unsupported pre-split fixture schema: {meta.get('schema')}")

    bundle_lzma = base64.b64decode(meta["source_bundle_lzma_b64"].encode("ascii"))
    bundle_bytes = lzma.decompress(bundle_lzma, format=lzma.FORMAT_XZ)
    actual_bundle_sha = sha256_bytes(bundle_bytes)
    if actual_bundle_sha != meta["source_bundle_sha256"]:
        raise ValueError(
            f"pre-split bundle SHA-256 mismatch: {actual_bundle_sha} != {meta['source_bundle_sha256']}"
        )
    files_map: dict[str, str] = json.loads(bundle_bytes.decode("utf-8"))
    for rel, expected_sha in meta["verbatim_finding_files"].items():
        if rel not in files_map:
            raise ValueError(f"missing verbatim finding file in fixture: {rel}")
        got_sha = sha256_bytes(files_map[rel].encode("utf-8"))
        if got_sha != expected_sha:
            raise ValueError(f"verbatim finding file digest mismatch for {rel}: {got_sha} != {expected_sha}")

    rows: list[tuple[str, str, str, str, str, str, str, str, str]] = [
        tuple(r) for r in meta["profile_rows"]  # type: ignore[misc]
    ]
    tsv_text = "\n".join("\t".join(r) for r in rows) + "\n"
    actual_tsv_sha = sha256_bytes(tsv_text.encode("utf-8"))
    if actual_tsv_sha != meta["profile_tsv_sha256"]:
        raise ValueError(
            f"pre-split profile TSV SHA-256 mismatch: {actual_tsv_sha} != {meta['profile_tsv_sha256']}"
        )
    return meta, files_map, rows


def materialize_tree(dest: Path, files_map: dict[str, str]) -> str:
    """Write a materialized source tree and return its deterministic content digest."""
    h = hashlib.sha256()
    for rel in sorted(files_map):
        content = files_map[rel]
        write_fixture(dest, rel, content)
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(content.encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def old_legacy_judge(gate_rc: int, inv_rc: int, inv_env: dict) -> dict:
    """Legacy brittle judge (pre-fos-gmu0o.1): required live workspace to retain >=15/6/1 defects."""
    first_edge = inv_env.get("first_prohibited_edge") or {}
    accepted = (
        gate_rc == 1
        and inv_rc == 0
        and inv_env.get("status") == "inventory"
        and inv_env.get("checker_verdict") == "failed"
        and first_edge.get("package") in ("fos-boot", "fos-nucleus-region")
        and inv_env.get("misplaced_service_modules", 0) >= 15
        and inv_env.get("misplaced_graft_modules", 0) >= 6
        and inv_env.get("misplaced_lab_modules", 0) >= 1
    )
    return {
        "verdict": "accepted" if accepted else "rejected",
        "reason": (
            "legacy_min_defect_floor_met(>=15s,>=6g,>=1l,exit=1)"
            if accepted
            else "legacy_min_defect_floor_broken_or_clean"
        ),
    }


def new_candidate_boundary_judge(
    binary: Path,
    root: Path,
    rows: list[tuple[str, str, str, str, str, str, str, str, str]],
    *,
    profile: str = "all",
    require_expanded: bool = False,
    source_label: str = "candidate",
) -> dict:
    """Independent live-candidate boundary judge: requires zero violations, all profiles, and optional expanded coverage."""
    gate_rc, gate_env, gate_diag = inv_driver.run_inventory_rows(
        root,
        binary,
        rows,
        [],
        profile,
        None,
        inventory_only=False,
        require_expanded=require_expanded,
        source_commit_override=source_label,
    )
    inv_rc, inv_env, inv_diag = inv_driver.run_inventory_rows(
        root,
        binary,
        rows,
        [],
        profile,
        None,
        inventory_only=True,
        require_expanded=require_expanded,
        source_commit_override=source_label,
    )
    if gate_rc == 2 or gate_env.get("status") == "unavailable":
        verdict = "unavailable"
        reason = gate_env.get("reason") or "missing_required_input"
    elif (
        gate_rc == 0
        and inv_rc == 0
        and gate_env.get("status") == "passed"
        and inv_env.get("status") == "inventory"
        and inv_env.get("checker_verdict") == "passed"
        and gate_env.get("violations_count") == 0
    ):
        verdict = "accepted"
        reason = "zero_forbidden_reachability_all_profiles_complete"
    else:
        verdict = "rejected"
        first = gate_env.get("first_prohibited_edge") or {}
        reason = (
            f"forbidden_reachability({gate_env.get('violations_count', '?')}): "
            f"{first.get('reason', 'unknown')}@{first.get('edge', 'unknown')}"
        )
    return {
        "verdict": verdict,
        "reason": reason,
        "gate_rc": gate_rc,
        "inventory_rc": inv_rc,
        "gate_status": gate_env.get("status"),
        "inventory_status": inv_env.get("status"),
        "checker_verdict": inv_env.get("checker_verdict"),
        "profile": profile,
        "target_triples": gate_env.get("target_triples", []),
        "expanded_targets_count": gate_env.get("expanded_targets_count", 0),
        "expanded_input_hashes": gate_env.get("expanded_input_hashes", {}),
        "targets_scanned": gate_env.get("targets_scanned", 0),
        "files_scanned": gate_env.get("files_scanned", 0),
        "edges_observed": gate_env.get("edges_observed", 0),
        "authorized_mechanism_modules": gate_env.get("authorized_mechanism_modules", 0),
        "misplaced_service_modules": gate_env.get("misplaced_service_modules", 0),
        "misplaced_graft_modules": gate_env.get("misplaced_graft_modules", 0),
        "misplaced_lab_modules": gate_env.get("misplaced_lab_modules", 0),
        "violations_count": gate_env.get("violations_count", 0),
        "first_prohibited_edge": gate_env.get("first_prohibited_edge"),
        "gate_diagnostic": gate_diag,
        "inventory_diagnostic": inv_diag,
        "inventory_envelope": inv_env,
    }


def evaluate_pinned_presplit_control(binary: Path, work_dir: Path) -> tuple[bool, dict]:
    """Replay immutable 988a1f0 pre-split control from source and verify real classifier rejection."""
    meta, files_map, rows = load_presplit_fixture()
    tree_dir = work_dir / "presplit_988a1f0"
    tree_digest = materialize_tree(tree_dir, files_map)

    gate_rc, gate_env, gate_diag = inv_driver.run_inventory_rows(
        tree_dir,
        binary,
        rows,
        [],
        "all",
        None,
        inventory_only=False,
        source_commit_override=meta["source_commit"],
    )
    inv_rc, inv_env, inv_diag = inv_driver.run_inventory_rows(
        tree_dir,
        binary,
        rows,
        [],
        "all",
        None,
        inventory_only=True,
        source_commit_override=meta["source_commit"],
    )
    findings = inv_env.get("findings") or []
    observed_edges = {(f["package"], f["reason"], f["edge"]) for f in findings}
    expected_mods = meta["expected_misplaced_nucleus_modules"]

    service_ok = all(
        ("fos-nucleus-region", "SameCratePolicyBypass", f"fos-nucleus-region::{m}") in observed_edges
        for m in expected_mods["service"]
    )
    graft_ok = all(
        ("fos-nucleus-region", "GraftInKernelCrate", f"fos-nucleus-region::{m}") in observed_edges
        for m in expected_mods["graft"]
    )
    lab_ok = all(
        ("fos-nucleus-region", "LabHelperInProduction", f"fos-nucleus-region::{m}") in observed_edges
        for m in expected_mods["lab"]
    )
    init_prog_findings = [
        f
        for f in findings
        if f["package"] == "fos-boot"
        and f["edge"] == "fos-boot::init_program"
        and f["reason"] == "TargetOnlyHelperBypass"
    ]
    init_prog_cfgs = {f["cfg_gate"] for f in init_prog_findings}
    init_prog_ok = (
        len(init_prog_findings) >= 2
        and any("x86_64" in (c or "") for c in init_prog_cfgs)
        and any("aarch64" in (c or "") for c in init_prog_cfgs)
    )

    exp_rev = meta["expected_reviewed_inventory"]
    init_owners = sorted({f["owner"] for f in init_prog_findings})
    matched = (
        gate_rc == 1
        and inv_rc == 0
        and gate_env.get("status") == "failed"
        and inv_env.get("status") == "inventory"
        and inv_env.get("checker_verdict") == "failed"
        and inv_env.get("targets_scanned") == exp_rev["targets_scanned"]
        and inv_env.get("files_scanned") == exp_rev["files_scanned"]
        and inv_env.get("edges_observed") == exp_rev["edges_observed"]
        and inv_env.get("authorized_mechanism_modules") == exp_rev["authorized_mechanism_modules"]
        and inv_env.get("misplaced_service_modules") == exp_rev["misplaced_service_modules"]
        and inv_env.get("misplaced_graft_modules") == exp_rev["misplaced_graft_modules"]
        and inv_env.get("misplaced_lab_modules") == exp_rev["misplaced_lab_modules"]
        and inv_env.get("violations_count") == exp_rev["violations_count"]
        and init_owners == exp_rev["init_program_owners"]
        and service_ok
        and graft_ok
        and lab_ok
        and init_prog_ok
    )
    details = {
        "source_commit": meta["source_commit"],
        "materialized_tree_sha256": tree_digest,
        "profile_tsv_sha256": meta["profile_tsv_sha256"],
        "source_bundle_sha256": meta["source_bundle_sha256"],
        "target_triples": inv_env.get("target_triples"),
        "gate_rc": gate_rc,
        "inventory_rc": inv_rc,
        "targets_scanned": inv_env.get("targets_scanned"),
        "files_scanned": inv_env.get("files_scanned"),
        "edges_observed": inv_env.get("edges_observed"),
        "authorized_mechanism_modules": inv_env.get("authorized_mechanism_modules"),
        "misplaced_service_modules": inv_env.get("misplaced_service_modules"),
        "misplaced_graft_modules": inv_env.get("misplaced_graft_modules"),
        "misplaced_lab_modules": inv_env.get("misplaced_lab_modules"),
        "violations_count": inv_env.get("violations_count"),
        "first_prohibited_edge": inv_env.get("first_prohibited_edge"),
        "init_program_owners": sorted({f["owner"] for f in init_prog_findings}),
        "init_program_count": len(init_prog_findings),
        "all_15_service_detected": service_ok,
        "all_6_graft_detected": graft_ok,
        "all_1_lab_detected": lab_ok,
        "gate_diagnostic": gate_diag,
        "inventory_diagnostic": inv_diag,
    }
    return matched, details


def build_mutated_presplit_files(
    base_files: dict[str, str],
    meta: dict,
    *,
    remove_modules: set[str],
    clean_boot_imports: bool,
    remove_init_program: bool,
) -> dict[str, str]:
    """Deterministically transform the materialized 988a1f0 source map to model legal split steps."""
    out = dict(base_files)

    # 1. Remove specified misplaced module declarations from fos-nucleus-region/src/lib.rs
    #    and remove their materialized module files from the temp tree.
    lib_rel = "crates/nucleus/fos-nucleus-region/src/lib.rs"
    lib_lines = []
    for ln in out[lib_rel].splitlines():
        s = ln.strip()
        drop = any(s == f"pub mod {m};" or s == f"mod {m};" for m in remove_modules)
        if not drop:
            lib_lines.append(ln)
    out[lib_rel] = "\n".join(lib_lines) + "\n"
    for m in remove_modules:
        out.pop(f"crates/nucleus/fos-nucleus-region/src/{m}.rs", None)

    # 2. If cleaning intra-kernel and fos-boot imports of moved modules:
    if clean_boot_imports:
        # Clean virtio_ring_io.rs (remove block_ring references once block_ring moves to blockd)
        vrio = "crates/nucleus/fos-nucleus-region/src/virtio_ring_io.rs"
        if vrio in out:
            out[vrio] = "#![allow(dead_code)]\nuse crate::ring::RingState;\n"
        # Clean fos-boot/src/nucleus.rs and fos-boot/src/main.rs of misplaced Nucleus service/Graft imports
        boot_nuc = "crates/frame/fos-boot/src/nucleus.rs"
        if boot_nuc in out:
            out[boot_nuc] = (
                "use fos_frame_api::trap::UserEntry;\n"
                "use fos_nucleus_region::bootfs::BootfsArchive;\n"
                "use fos_nucleus_region::gateway::GatewayDispatcher;\n"
            )
        boot_main = "crates/frame/fos-boot/src/main.rs"
        if boot_main in out:
            if remove_init_program:
                out[boot_main] = (
                    "mod cfg;\n"
                    "#[cfg(target_os = \"uefi\")]\n"
                    "mod uefi_entry {\n"
                    "    use fos_frame_api::mm::BootFrames;\n"
                    "    use fos_nucleus_region::gateway::GatewayDispatcher;\n"
                    "}\n"
                    "#[cfg(target_os = \"uefi\")]\n"
                    "mod lab_order;\n"
                )
            else:
                out[boot_main] = (
                    "mod cfg;\n"
                    "#[cfg(all(target_os = \"uefi\", target_arch = \"x86_64\"))]\n"
                    "mod init_program { pub fn x86_blob() {} }\n"
                    "#[cfg(all(target_os = \"uefi\", target_arch = \"aarch64\"))]\n"
                    "mod init_program { pub fn arm_blob() {} }\n"
                    "#[cfg(target_os = \"uefi\")]\n"
                    "mod lab_order;\n"
                )
    return out


def try_rustc_unpretty_expanded(src_path: Path, out_path: Path, work_dir: Path) -> tuple[bool, str]:
    """Run real `rustc -Zunpretty=expanded` against a real compiled extern stub rlib."""
    rustc = shutil.which("rustc")
    if not rustc:
        return False, "rustc not found"
    stub_src = work_dir / "stub_fos_nucleus_object.rs"
    stub_rlib = work_dir / "libfos_nucleus_object.rlib"
    stub_src.write_text("#![no_std]\npub struct ObjectManager;\n", encoding="utf-8")
    stub_proc = subprocess.run(
        [
            rustc,
            "--edition=2024",
            "--crate-type=rlib",
            "--crate-name=fos_nucleus_object",
            str(stub_src),
            "-o",
            str(stub_rlib),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if stub_proc.returncode != 0:
        return False, f"stub rlib build failed: {stub_proc.stderr.strip()}"
    proc = subprocess.run(
        [
            rustc,
            "--edition=2024",
            "-Zunpretty=expanded",
            "--crate-type=lib",
            "--extern",
            f"fos_nucleus_object={stub_rlib}",
            str(src_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return False, (proc.stderr.strip() or f"exit={proc.returncode}")
    out_path.write_text(proc.stdout, encoding="utf-8")
    return True, "rustc -Zunpretty=expanded"


def run_case(case_id: str, binary: Path, scratch: Path) -> dict:
    t0 = time.monotonic()
    case_dir = scratch / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    expected_rc = (
        0
        if case_id.startswith(("positive-", "transition-"))
        else (
            2
            if case_id
            in (
                "negative-missing-manifest-and-symlink-fail-closed",
                "negative-missing-profile-and-empty-graph-withhold-credit",
            )
            else 1
        )
    )
    observed_rc = -1
    diag = ""
    detail = ""
    matched = False
    extra: dict = {}

    if case_id == "positive-clean-split-workspace":
        write_fixture(
            case_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            "#![no_std]\npub mod bootfs;\npub mod channel;\npub mod containment;\npub mod gateway;\npub mod vfs;\nuse fos_frame_sync::AllocBudget;\n",
        )
        write_fixture(
            case_dir,
            "crates/frame/fos-boot/src/nucleus.rs",
            "use fos_frame_api::trap::UserEntry;\nuse fos_nucleus_region::bootfs::BootfsArchive;\nuse fos_nucleus_region::gateway::GatewayDispatcher;\n",
        )
        write_fixture(
            case_dir,
            "crates/graft/fos-graft-core/src/lib.rs",
            "#![no_std]\nuse core::result::Result;\nuse fos_nucleus_cap_api::{CapHandle, ZoneArena};\npub fn step(h: CapHandle, _a: &mut ZoneArena) -> Result<u64, u32> { Ok(h.raw()) }\n",
        )
        write_fixture(
            case_dir,
            "crates/services/wardend/src/lib.rs",
            "pub use fos_sdk::Cx;\nuse fos_net_proto::EthHeader;\n",
        )
        rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync,fos_nucleus_object", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
            ("fos-boot", "bin", "fos-boot", "Native", "aarch64-unknown-uefi", "0", "fos_frame_api,fos_nucleus_region", "crate::nucleus", "crates/frame/fos-boot/src/nucleus.rs"),
            ("fos-graft-core", "lib", "fos_graft_core", "Native", "x86_64-unknown-uefi", "0", "fos_nucleus_cap_api", "crate", "crates/graft/fos-graft-core/src/lib.rs"),
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "fos_sdk,fos_net_proto", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = (
            observed_rc == 0
            and rep is not None
            and rep["status"] == "passed"
            and rep["violations_count"] == 0
            and rep["authorized_mechanism_modules"] == 5
        )
        detail = diag

    elif case_id == "positive-lab-and-cfg-test-helpers":
        write_fixture(
            case_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            "#![no_std]\npub mod channel;\n#[cfg(test)]\nmod tests {\n    use std::vec::Vec;\n    pub fn scratch() -> Vec<u8> { Vec::new() }\n}\n",
        )
        write_fixture(
            case_dir,
            "crates/lab/fos-lab/src/model_adapter.rs",
            "use fos_nucleus_region::channel;\nuse wardend::Decision;\nuse fos_reference::Oracle;\n",
        )
        rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
            ("fos-lab", "lib", "fos_lab", "Simulated", "host", "0", "fos_nucleus_region,wardend,fos_reference", "crate::model_adapter", "crates/lab/fos-lab/src/model_adapter.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 0 and rep is not None and rep["violations_count"] == 0
        detail = diag

    elif case_id == "positive-permitted-kernel-endpoint-and-reviewed-init-programs":
        # 1. Permitted kernel endpoints across boot + Frame API + x86_64 + aarch64 pass with 0 violations.
        write_fixture(
            case_dir,
            "crates/frame/fos-boot/src/lib.rs",
            "pub mod boot_info;\npub mod cold;\npub mod nucleus;\nuse fos_nucleus_region::gateway::GatewayDispatcher;\n",
        )
        write_fixture(
            case_dir,
            "crates/frame/fos-frame-api/src/lib.rs",
            "pub mod acpi;\npub mod mm;\npub mod smp;\npub mod time;\npub mod trap;\n",
        )
        write_fixture(
            case_dir,
            "crates/frame/fos-frame-x86_64/src/lib.rs",
            "pub mod acpi;\npub mod smp;\npub mod topology;\n",
        )
        write_fixture(
            case_dir,
            "crates/frame/fos-frame-aarch64/src/lib.rs",
            "pub mod smp;\npub mod topology;\n",
        )
        clean_rows = [
            ("fos-boot", "lib", "fos_boot", "Native", "x86_64-unknown-uefi", "0", "fos_frame_api,fos_nucleus_region", "crate", "crates/frame/fos-boot/src/lib.rs"),
            ("fos-frame-api", "lib", "fos_frame_api", "Native", "x86_64-unknown-uefi", "0", "-", "crate", "crates/frame/fos-frame-api/src/lib.rs"),
            ("fos-frame-x86_64", "lib", "fos_frame_x86_64", "Native", "x86_64-unknown-uefi", "0", "fos_frame_api", "crate", "crates/frame/fos-frame-x86_64/src/lib.rs"),
            ("fos-frame-aarch64", "lib", "fos_frame_aarch64", "Native", "aarch64-unknown-uefi", "0", "fos_frame_api", "crate", "crates/frame/fos-frame-aarch64/src/lib.rs"),
        ]
        rc_ep, diag_ep, rep_ep = run_checker(binary, case_dir, clean_rows)

        # 2. Both target-specific `init_program` modules remain REJECTED under canonical_g1() with reviewed owner `init`.
        write_fixture(
            case_dir,
            "crates/frame/fos-boot/src/main.rs",
            '#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]\nmod init_program { pub fn x86_elf() {} }\n'
            '#[cfg(all(target_os = "uefi", target_arch = "aarch64"))]\nmod init_program { pub fn arm_elf() {} }\n',
        )
        init_rows = [
            ("fos-boot", "bin", "fos-boot", "Native", "x86_64-unknown-uefi", "0", "fos_frame_api,fos_nucleus_region", "crate", "crates/frame/fos-boot/src/main.rs"),
            ("fos-boot", "bin", "fos-boot", "Native", "aarch64-unknown-uefi", "0", "fos_frame_api,fos_nucleus_region", "crate", "crates/frame/fos-boot/src/main.rs"),
        ]
        rc_init, diag_init, rep_init = run_checker(binary, case_dir, init_rows)
        init_findings = (rep_init or {}).get("findings", [])
        init_canonical_ok = (
            rc_init == 1
            and rep_init is not None
            and rep_init["misplaced_service_modules"] == 0
            and len(init_findings) == 4
            and all(
                f["reason"] == "TargetOnlyHelperBypass"
                and f["edge"] == "fos-boot::init_program"
                and f["owner"] == "init"
                for f in init_findings
            )
            and any("x86_64" in (f["cfg_gate"] or "") for f in init_findings)
            and any("aarch64" in (f["cfg_gate"] or "") for f in init_findings)
        )

        # 3. Independent TOML manifest explicitly reviewing `init_program` NEVER exempts an unreviewed sibling arch cfg!
        write_fixture(
            case_dir,
            "crates/frame/fos-boot/src/main_with_sneaky.rs",
            '#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]\nmod init_program { pub fn x86_elf() {} }\n'
            '#[cfg(all(target_os = "uefi", target_arch = "aarch64"))]\nmod init_program { pub fn arm_elf() {} }\n'
            '#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]\nmod sneaky_arch_helper { pub fn bypass() {} }\n',
        )
        reviewed_manifest = write_fixture(
            case_dir,
            "reviewed_init_manifest.toml",
            '[[kernel_package]]\npackage = "fos-boot"\nauthorized_modules = ["boot_info", "cold", "init_program"]\n',
        )
        sneaky_rows = [
            ("fos-boot", "bin", "fos-boot", "Native", "x86_64-unknown-uefi", "0", "fos_frame_api", "crate", "crates/frame/fos-boot/src/main_with_sneaky.rs"),
        ]
        rc_sn, diag_sn, rep_sn = run_checker(
            binary, case_dir, sneaky_rows, extra_args=["--placement-manifest", str(reviewed_manifest)]
        )
        sn_findings = (rep_sn or {}).get("findings", [])
        sneaky_caught = (
            rc_sn == 1
            and len(sn_findings) == 1
            and sn_findings[0]["edge"] == "fos-boot::sneaky_arch_helper"
            and sn_findings[0]["reason"] == "TargetOnlyHelperBypass"
        )

        # 4. Contradictory TOML manifest (same module in both kernel_package & reviewed_target_module) fails closed (rc=2).
        bad_manifest = write_fixture(
            case_dir,
            "contradictory_manifest.toml",
            '[[kernel_package]]\npackage = "fos-boot"\nauthorized_modules = ["init_program"]\n\n'
            '[[reviewed_target_module]]\npackage = "fos-boot"\nmodule = "init_program"\nowner = "init"\n',
        )
        rc_bad, diag_bad, _ = run_checker(
            binary, case_dir, init_rows, extra_args=["--placement-manifest", str(bad_manifest)]
        )

        observed_rc = 0 if (rc_ep == 0 and init_canonical_ok and sneaky_caught and rc_bad == 2) else 1
        matched = rc_ep == 0 and rep_ep is not None and rep_ep["violations_count"] == 0 and init_canonical_ok and sneaky_caught and rc_bad == 2
        extra["init_program_owners"] = sorted({f["owner"] for f in init_findings})
        extra["contradictory_manifest_rc"] = rc_bad
        detail = f"ep=[{diag_ep}] init=[{diag_init}] sneaky=[{diag_sn}] bad_manifest=[{diag_bad}]"

    elif case_id == "negative-same-crate-policy-module":
        write_fixture(
            case_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            "#![no_std]\npub mod channel;\npub mod warden;\npub mod stealth_billing_policy;\n",
        )
        rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        reasons = {(f["reason"], f["edge"]) for f in (rep or {}).get("findings", [])}
        base_ok = (
            observed_rc == 1
            and ("SameCratePolicyBypass", "fos-nucleus-region::warden") in reasons
            and ("UnauthorizedKernelModule", "fos-nucleus-region::stealth_billing_policy") in reasons
        )

        # Regression: #[path] / #[cfg_attr(..., path = ...)] smuggling under an authorized module name,
        # self::/super:: misplaced module imports/paths, inline unprefixed std::, and macro std smuggling.
        ev_dir = case_dir / "evasion_controls"
        write_fixture(
            ev_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            '#![no_std]\n'
            '#[path = "warden.rs"]\npub mod bootfs;\n'
            '#[cfg_attr(all(), path = "elf_loader.rs")]\npub mod channel;\n'
            'use self::warden::PolicyDecision;\n'
            'pub fn leak_std() { let _ = std::fs::read("x"); }\n'
            'macro_rules! smuggle_std { ($c:ident) => { use $c::fs; }; }\n'
            'smuggle_std!(std);\n',
        )
        write_fixture(
            ev_dir,
            "crates/nucleus/fos-nucleus-region/src/vfs.rs",
            "use super::warden::PolicyDecision;\n"
            "pub fn inline_leak() { let _ = super::elf_loader::load(); }\n",
        )
        ev_rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
        ]
        ev_rc, ev_diag, ev_rep = run_checker(binary, ev_dir, ev_rows)
        ev_findings = (ev_rep or {}).get("findings", [])
        ev_edges = {(f["reason"], f["edge"]) for f in ev_findings}
        evasion_ok = (
            ev_rc == 1
            and ("SameCratePolicyBypass", "fos-nucleus-region::bootfs") in ev_edges
            and ("GraftInKernelCrate", "fos-nucleus-region::channel") in ev_edges
            and ("SameCratePolicyBypass", "fos-nucleus-region->self::warden::PolicyDecision") in ev_edges
            and ("SameCratePolicyBypass", "fos-nucleus-region->super::warden::PolicyDecision") in ev_edges
            and ("GraftInKernelCrate", "fos-nucleus-region->super::elf_loader::load") in ev_edges
            and ("ForbiddenLayerImport", "fos-nucleus-region->std::fs::read") in ev_edges
            and any(f["reason"] == "MacroBypassImport" and "std" in f["edge"] for f in ev_findings)
        )
        matched = base_ok and evasion_ok
        observed_rc = 1 if matched else 0
        detail = f"base=[{diag}] evasion=[{ev_diag}]"

    elif case_id == "negative-boot-uses-misplaced-service-mod":
        write_fixture(
            case_dir,
            "crates/frame/fos-boot/src/nucleus.rs",
            "use fos_nucleus_region::warden::PolicyDecision;\n",
        )
        rows = [
            ("fos-boot", "bin", "fos-boot", "Native", "x86_64-unknown-uefi", "0", "fos_nucleus_region", "crate::nucleus", "crates/frame/fos-boot/src/nucleus.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 1 and "reason=SameCratePolicyBypass" in diag and "owner=wardend" in diag
        detail = diag

    elif case_id == "negative-graft-renamed-private-kernel-import":
        write_fixture(
            case_dir,
            "crates/graft/fos-graft-core/src/lib.rs",
            "#![no_std]\nuse fos_nucleus_region::RegionRuntime as CapHandle;\n",
        )
        rows = [
            ("fos-graft-core", "lib", "fos_graft_core", "Native", "aarch64-unknown-uefi", "0", "fos_nucleus_cap_api", "crate", "crates/graft/fos-graft-core/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 1 and "reason=GraftPrivateKernelImport" in diag and "owner=fos-nucleus-cap-api" in diag
        detail = diag

    elif case_id == "negative-graft-extern-crate-and-ambient-alloc":
        write_fixture(
            case_dir,
            "crates/graft/fos-graft-core/src/lib.rs",
            "#![no_std]\nextern crate alloc;\nextern crate fos_frame_mm as phys;\nuse alloc::vec::Vec;\npub fn f() { let _ = phys::page(); let _ = Vec::<u8>::new(); }\n",
        )
        rows = [
            ("fos-graft-core", "lib", "fos_graft_core", "Native", "x86_64-unknown-uefi", "0", "fos_nucleus_cap_api", "crate", "crates/graft/fos-graft-core/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        reasons = {f["reason"] for f in (rep or {}).get("findings", [])}
        matched = observed_rc == 1 and "GraftAmbientAllocation" in reasons and "GraftPrivateKernelImport" in reasons
        detail = diag

    elif case_id == "negative-target-only-helper-bypass":
        write_fixture(
            case_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            'pub mod channel;\n#[cfg(target_arch = "x86_64")]\nmod x86_policy_shim {\n    pub fn sneak() {}\n}\n',
        )
        rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 1 and "reason=TargetOnlyHelperBypass" in diag and 'target_arch = "x86_64"' in diag
        detail = diag

    elif case_id == "negative-any-target-or-test-cfg-bypass":
        write_fixture(
            case_dir,
            "crates/nucleus/fos-nucleus-region/src/lib.rs",
            'pub mod channel;\n#[cfg(any(target_arch = "aarch64", test))]\nmod sneaky_arm64_or_test {\n    pub fn sneak() {}\n}\n',
        )
        rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "aarch64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 1 and "reason=TargetOnlyHelperBypass" in diag and "sneaky_arm64_or_test" in diag
        detail = diag

    elif case_id == "negative-service-undeclared-reexport":
        write_fixture(
            case_dir,
            "crates/services/wardend/src/lib.rs",
            "pub use fos_sdk::Cx;\npub use undeclared_secret_crate::Api;\n",
        )
        rows = [
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "fos_sdk", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        matched = observed_rc == 1 and "reason=ServiceUndeclaredDependency" in diag and "undeclared_secret_crate" in diag
        detail = diag

    elif case_id == "negative-transitive-cross-crate-reexport":
        write_fixture(
            case_dir,
            "crates/services/fos-svc-helper/src/lib.rs",
            "pub use fos_nucleus_object::ObjectManager as PublicCap;\n",
        )
        write_fixture(
            case_dir,
            "crates/services/wardend/src/lib.rs",
            "pub use fos_svc_helper::PublicCap;\n",
        )
        rows = [
            ("fos-svc-helper", "lib", "fos_svc_helper", "Hosted", "host", "0", "fos_sdk", "crate", "crates/services/fos-svc-helper/src/lib.rs"),
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "fos_sdk,fos_svc_helper", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        observed_rc, diag, rep = run_checker(binary, case_dir, rows)
        wardend_findings = [f for f in (rep or {}).get("findings", []) if f["package"] == "wardend"]
        base_ok = observed_rc == 1 and any(
            f["reason"] == "ForbiddenServiceReexport" and "fos_nucleus_object::ObjectManager" in f["edge"]
            for f in wardend_findings
        )

        # Regression: inline qualified path without `use`, 2-hop non-`crate::` relative re-export,
        # and intra-crate `super::bridge::...` inline qualified path.
        inline_dir = case_dir / "inline_and_relative_reexport"
        write_fixture(
            inline_dir,
            "crates/services/fos-svc-helper/src/inner.rs",
            "pub use fos_nucleus_object::ObjectManager as HiddenCap;\n",
        )
        write_fixture(
            inline_dir,
            "crates/services/fos-svc-helper/src/lib.rs",
            "pub mod inner;\npub use inner::HiddenCap as PublicCap;\n",
        )
        write_fixture(
            inline_dir,
            "crates/services/wardend/src/lib.rs",
            "pub mod caller;\npub fn direct() { let _ = fos_svc_helper::PublicCap::new(); }\n",
        )
        write_fixture(
            inline_dir,
            "crates/services/wardend/src/bridge.rs",
            "pub use fos_nucleus_object as hidden;\n",
        )
        write_fixture(
            inline_dir,
            "crates/services/wardend/src/caller.rs",
            "pub fn via_super() { let _ = super::bridge::hidden::ObjectManager::new(); }\n",
        )
        in_rows = [
            ("fos-svc-helper", "lib", "fos_svc_helper", "Hosted", "host", "0", "fos_sdk", "crate", "crates/services/fos-svc-helper/src/lib.rs"),
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "fos_sdk,fos_svc_helper", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        in_rc, in_diag, in_rep = run_checker(binary, inline_dir, in_rows)
        in_wardend = [f for f in (in_rep or {}).get("findings", []) if f["package"] == "wardend"]
        inline_ok = (
            in_rc == 1
            and any(
                f["reason"] == "TransitiveForbiddenImport"
                and "fos_nucleus_object::ObjectManager" in f["edge"]
                and "fos_svc_helper::PublicCap::new" in f["edge"]
                for f in in_wardend
            )
            and any(
                f["reason"] == "TransitiveForbiddenImport"
                and "fos_nucleus_object::ObjectManager" in f["edge"]
                and "super::bridge::hidden::ObjectManager::new" in f["edge"]
                for f in in_wardend
            )
        )
        matched = base_ok and inline_ok
        observed_rc = 1 if matched else 0
        detail = f"base=[{diag}] inline=[{in_diag}]"

    elif case_id == "negative-macro-bypass-raw-and-expanded":
        raw_src = write_fixture(
            case_dir,
            "crates/graft/fos-graft-exec/src/lib.rs",
            "#![no_std]\nmacro_rules! smuggle {\n    ($c:ident, $t:ident) => { pub use $c::$t as GenCap; };\n}\nsmuggle!(fos_nucleus_object, ObjectManager);\n",
        )
        rows_raw = [
            ("fos-graft-exec", "lib", "fos_graft_exec", "Native", "x86_64-unknown-uefi", "0", "fos_nucleus_cap_api", "crate", "crates/graft/fos-graft-exec/src/lib.rs"),
        ]
        rc_raw, diag_raw, _ = run_checker(binary, case_dir, rows_raw)

        exp_path = case_dir / "expanded_graft_exec.rs"
        rustc_ok, rustc_note = try_rustc_unpretty_expanded(raw_src, exp_path, case_dir)
        extra["rustc_unpretty_expanded_ran"] = rustc_ok
        extra["rustc_note"] = rustc_note
        if rustc_ok:
            extra["expanded_input_hashes"] = {"expanded_graft_exec.rs": sha256_file(exp_path)}
            rows_exp = [
                ("fos-graft-exec", "lib", "fos_graft_exec", "Native", "x86_64-unknown-uefi", "1", "fos_nucleus_cap_api", "crate", str(exp_path)),
            ]
            rc_exp, diag_exp, _ = run_checker(binary, case_dir, rows_exp)
        else:
            rc_exp, diag_exp = 2, f"rustc unavailable: {rustc_note}"
        observed_rc = 1 if (rc_raw == 1 and rc_exp == 1) else rc_exp
        matched = (
            rustc_ok
            and rc_raw == 1
            and "reason=MacroBypassImport" in diag_raw
            and rc_exp == 1
            and "reason=GraftPrivateKernelImport" in diag_exp
        )
        detail = f"raw=[{diag_raw}] expanded({rustc_note})=[{diag_exp}]"

    elif case_id == "negative-pinned-presplit-988a1f0-control":
        matched, pinfo = evaluate_pinned_presplit_control(binary, case_dir)
        observed_rc = pinfo["gate_rc"]
        extra.update(pinfo)
        detail = pinfo["gate_diagnostic"]

    elif case_id == "negative-presplit-fault-controls-cannot-pass-wrong-reason":
        # Prove missing binary, malformed TSV, and missing source fail with status=unavailable (rc=2),
        # NEVER satisfying the pre-split negative control (which requires rc=1 with real classifier findings!).
        missing_bin = case_dir / "absent-registry-check"
        rc_missing, env_missing, _ = inv_driver.run_inventory_rows(
            case_dir, missing_bin, [], [], "all", None, inventory_only=False
        )
        bad_tsv = write_fixture(case_dir, "bad.tsv", "only_two\tcolumns\n")
        proc_bad = subprocess.run(
            [str(binary), "--root", str(case_dir), "--placement-targets-tsv", str(bad_tsv)],
            cwd=case_dir,
            capture_output=True,
            text=True,
            timeout=30,
        )
        # Malformed/missing subject source file referenced by TSV -> rc=2 unavailable, NOT rc=1 placement fail!
        missing_src_rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "-", "crate", "crates/nucleus/fos-nucleus-region/src/nonexistent.rs"),
        ]
        rc_nosrc, diag_nosrc, _ = run_checker(binary, case_dir, missing_src_rows)
        ok_controls = (
            rc_missing == 2
            and env_missing.get("status") == "unavailable"
            and proc_bad.returncode == 2
            and rc_nosrc == 2
            and "status=unavailable" in diag_nosrc
        )
        observed_rc = 1 if ok_controls else 0
        matched = ok_controls
        extra["missing_bin_rc"] = rc_missing
        extra["malformed_tsv_rc"] = proc_bad.returncode
        extra["missing_source_rc"] = rc_nosrc
        detail = f"missing_bin={rc_missing} bad_tsv={proc_bad.returncode} missing_src={rc_nosrc}({diag_nosrc})"

    elif case_id == "negative-missing-profile-and-empty-graph-withhold-credit":
        write_fixture(case_dir, "crates/nucleus/fos-nucleus-region/src/lib.rs", "pub mod channel;\n")
        write_fixture(case_dir, "crates/services/wardend/src/lib.rs", "pub use fos_sdk::Cx;\n")
        write_fixture(case_dir, "crates/lab/fos-lab/src/lib.rs", "use fos_nucleus_region::channel;\n")
        full_rows = [
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "x86_64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
            ("fos-nucleus-region", "lib", "fos_nucleus_region", "Native", "aarch64-unknown-uefi", "0", "fos_frame_sync", "crate", "crates/nucleus/fos-nucleus-region/src/lib.rs"),
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "fos_sdk", "crate", "crates/services/wardend/src/lib.rs"),
            ("fos-lab", "lib", "fos_lab", "Simulated", "host", "0", "fos_nucleus_region", "crate", "crates/lab/fos-lab/src/lib.rs"),
        ]
        # 1. Empty graph -> unavailable (rc=2)
        empty_res = new_candidate_boundary_judge(binary, case_dir, [], profile="all")
        # 2. Drop each required profile one at a time -> unavailable (rc=2)
        drop_results = {}
        for idx, name in enumerate(("missing_x86_64", "missing_aarch64", "missing_hosted", "missing_lab")):
            subset = [r for i, r in enumerate(full_rows) if i != idx]
            drop_results[name] = new_candidate_boundary_judge(binary, case_dir, subset, profile="all")
        # 3. Complete raw graph WITHOUT expanded coverage when require_expanded=True -> unavailable (rc=2)
        no_exp = new_candidate_boundary_judge(
            binary, case_dir, full_rows, profile="all", require_expanded=True
        )
        all_withheld = (
            empty_res["verdict"] == "unavailable"
            and empty_res["gate_rc"] == 2
            and all(r["verdict"] == "unavailable" and r["gate_rc"] == 2 for r in drop_results.values())
            and no_exp["verdict"] == "unavailable"
            and no_exp["gate_rc"] == 2
        )
        observed_rc = 2 if all_withheld else 0
        matched = all_withheld
        extra["empty_reason"] = empty_res["reason"]
        extra["missing_profile_reasons"] = {k: v["reason"] for k, v in drop_results.items()}
        extra["missing_expanded_reason"] = no_exp["reason"]
        detail = f"empty={empty_res['reason']} no_exp={no_exp['reason']}"

    elif case_id == "negative-single-forbidden-edge-hidden-per-target":
        # Clean baseline with ALL 4 required profiles + expanded units MUST pass first!
        base_files = {
            "crates/frame/fos-boot/src/x86_entry.rs": "use fos_nucleus_region::gateway::GatewayDispatcher;\n",
            "crates/frame/fos-boot/src/arm_entry.rs": "use fos_nucleus_region::gateway::GatewayDispatcher;\n",
            "crates/services/wardend/src/lib.rs": "pub use fos_sdk::Cx;\n",
            "crates/reference/fos-reference/src/lib.rs": "pub fn model() {}\n",
        }
        base_rows = [
            ("fos-boot", "bin", "fos-boot", "Native", "x86_64-unknown-uefi", "1", "fos_nucleus_region", "crate::x86_entry", "crates/frame/fos-boot/src/x86_entry.rs"),
            ("fos-boot", "bin", "fos-boot", "Native", "aarch64-unknown-uefi", "1", "fos_nucleus_region", "crate::arm_entry", "crates/frame/fos-boot/src/arm_entry.rs"),
            ("wardend", "lib", "wardend", "Hosted", "host", "1", "fos_sdk", "crate", "crates/services/wardend/src/lib.rs"),
            ("fos-reference", "lib", "fos_reference", "Simulated", "host", "1", "-", "crate", "crates/reference/fos-reference/src/lib.rs"),
        ]
        clean_dir = case_dir / "clean_baseline"
        materialize_tree(clean_dir, base_files)
        baseline = new_candidate_boundary_judge(
            binary, clean_dir, base_rows, profile="all", require_expanded=True, source_label="clean-baseline"
        )
        mutants = {
            "hidden_in_x86_64": (
                "crates/frame/fos-boot/src/x86_entry.rs",
                '#[cfg(target_arch = "x86_64")]\nuse fos_nucleus_region::warden::PolicyDecision;\n',
                "fos-boot",
            ),
            "hidden_in_aarch64": (
                "crates/frame/fos-boot/src/arm_entry.rs",
                '#[cfg(target_arch = "aarch64")]\nmod sneaky_arm_helper { pub fn f() {} }\n',
                "fos-boot",
            ),
            "hidden_in_hosted": (
                "crates/services/wardend/src/lib.rs",
                "pub use fos_sdk::Cx;\npub use fos_nucleus_object::ObjectManager;\n",
                "wardend",
            ),
            "hidden_in_simulated_reference": (
                "crates/reference/fos-reference/src/lib.rs",
                "use fos_nucleus_region::gateway::GatewayDispatcher;\n",
                "fos-reference",
            ),
        }
        mutant_outcomes = {}
        all_caught = baseline["verdict"] == "accepted"
        for mname, (rel, content, exp_pkg) in mutants.items():
            mdir = case_dir / mname
            mfiles = dict(base_files)
            mfiles[rel] = content
            materialize_tree(mdir, mfiles)
            res = new_candidate_boundary_judge(
                binary, mdir, base_rows, profile="all", require_expanded=True, source_label=mname
            )
            first = res.get("first_prohibited_edge") or {}
            caught = res["verdict"] == "rejected" and res["gate_rc"] == 1 and first.get("package") == exp_pkg
            all_caught = all_caught and caught
            mutant_outcomes[mname] = {
                "verdict": res["verdict"],
                "gate_rc": res["gate_rc"],
                "first_prohibited_edge": first,
                "caught": caught,
            }
        observed_rc = 1 if all_caught else 0
        matched = all_caught
        extra["baseline_verdict"] = baseline["verdict"]
        extra["baseline_expanded_input_hashes"] = baseline["expanded_input_hashes"]
        extra["mutants"] = mutant_outcomes
        detail = f"baseline={baseline['verdict']} caught={sum(1 for v in mutant_outcomes.values() if v['caught'])}/{len(mutants)}"

    elif case_id == "transition-old-vs-new-judge-unsplit-partial-clean":
        meta, base_files, base_rows = load_presplit_fixture()
        all_misplaced = (
            set(meta["expected_misplaced_nucleus_modules"]["service"])
            | set(meta["expected_misplaced_nucleus_modules"]["graft"])
            | set(meta["expected_misplaced_nucleus_modules"]["lab"])
        )

        # Verify the pinned pre-split control stays sensitive across all transitions!
        presplit_ok, presplit_info = evaluate_pinned_presplit_control(binary, case_dir / "pinned_control")

        clean_files = build_mutated_presplit_files(
            base_files,
            meta,
            remove_modules=all_misplaced,
            clean_boot_imports=True,
            remove_init_program=True,
        )
        # Materialize post-expansion production units (without #[cfg(test)] items, matching
        # `rustc -Zunpretty=expanded` production output) across all four required profiles.
        clean_files["expanded/fos_boot_x86_64.rs"] = (
            "use fos_frame_api::mm::BootFrames;\n"
            "use fos_nucleus_region::gateway::GatewayDispatcher;\n"
        )
        clean_files["expanded/fos_boot_aarch64.rs"] = (
            "use fos_frame_api::mm::BootFrames;\n"
            "use fos_nucleus_region::gateway::GatewayDispatcher;\n"
        )
        clean_files["expanded/hosted_plane.rs"] = "use fos_sdk::Cx;\n"
        clean_files["expanded/fos_lab.rs"] = "use fos_nucleus_region::gateway::GatewayDispatcher;\n"
        clean_rows = list(base_rows) + [
            ("fos-boot", "bin", "fos-boot", "Native", "x86_64-unknown-uefi", "1", "fos_frame_api,fos_nucleus_region", "crate::uefi_entry", "expanded/fos_boot_x86_64.rs"),
            ("fos-boot", "bin", "fos-boot", "Native", "aarch64-unknown-uefi", "1", "fos_frame_api,fos_nucleus_region", "crate::uefi_entry", "expanded/fos_boot_aarch64.rs"),
            ("hosted-plane", "lib", "hosted_plane", "Hosted", "host", "1", "fos_sdk", "crate", "expanded/hosted_plane.rs"),
            ("fos-lab", "lib", "fos_lab", "Simulated", "host", "1", "fos_nucleus_region", "crate", "expanded/fos_lab.rs"),
        ]

        subjects_spec = [
            (
                "unsplit_988a1f0",
                base_files,
                base_rows,
                False,
                "accepted",
                "rejected",
                "Old judge falsely passed on unsplit defects; new live-candidate judge rejects all forbidden reachability.",
            ),
            (
                "partial_first_move_lab_removed",
                build_mutated_presplit_files(
                    base_files,
                    meta,
                    remove_modules={"model_adapter"},
                    clean_boot_imports=False,
                    remove_init_program=False,
                ),
                base_rows,
                False,
                "rejected",
                "rejected",
                "First legal move (model_adapter moved out): old judge broke because lab count dropped 1->0; new judge keeps pre-split control green and live candidate red (21 modules + init_program remain).",
            ),
            (
                "partial_last_minus_one_only_warden_left",
                build_mutated_presplit_files(
                    base_files,
                    meta,
                    remove_modules=all_misplaced - {"warden"},
                    clean_boot_imports=True,
                    remove_init_program=True,
                ),
                base_rows,
                False,
                "rejected",
                "rejected",
                "21 of 22 modules moved leaving ONLY fos-nucleus-region::warden: new live-candidate judge still rejects on the single remaining prohibited edge.",
            ),
            (
                "clean_after_last_move",
                clean_files,
                clean_rows,
                True,
                "rejected",
                "accepted",
                "Last legal move completed (warden moved out, boot uses only kernel endpoints, init_program externalized, all 4 profiles + expanded coverage present): changes from rejected to accepted under new judge while old judge stays broken.",
            ),
        ]

        comparisons = []
        all_ok = presplit_ok
        for name, files_map, rows, req_exp, exp_old, exp_new, explanation in subjects_spec:
            sdir = case_dir / name
            tree_sha = materialize_tree(sdir, files_map)
            new_res = new_candidate_boundary_judge(
                binary, sdir, rows, profile="all", require_expanded=req_exp, source_label=name
            )
            old_res = old_legacy_judge(
                new_res["gate_rc"], new_res["inventory_rc"], new_res["inventory_envelope"]
            )
            step_ok = old_res["verdict"] == exp_old and new_res["verdict"] == exp_new
            if name == "partial_last_minus_one_only_warden_left":
                first = new_res.get("first_prohibited_edge") or {}
                step_ok = (
                    step_ok
                    and new_res["misplaced_service_modules"] == 1
                    and new_res["misplaced_graft_modules"] == 0
                    and new_res["misplaced_lab_modules"] == 0
                    and first.get("edge") == "fos-nucleus-region::warden"
                )
            all_ok = all_ok and step_ok
            comparisons.append(
                {
                    "subject": name,
                    "tree_sha256": tree_sha,
                    "profile": "all",
                    "target_triples": new_res["target_triples"],
                    "old_judge_verdict": old_res["verdict"],
                    "old_judge_reason": old_res["reason"],
                    "new_judge_verdict": new_res["verdict"],
                    "new_judge_reason": new_res["reason"],
                    "pinned_presplit_control_passed": presplit_ok,
                    "transition_explanation": explanation,
                    "targets_scanned": new_res["targets_scanned"],
                    "files_scanned": new_res["files_scanned"],
                    "edges_observed": new_res["edges_observed"],
                    "authorized_mechanism_modules": new_res["authorized_mechanism_modules"],
                    "misplaced_service_modules": new_res["misplaced_service_modules"],
                    "misplaced_graft_modules": new_res["misplaced_graft_modules"],
                    "misplaced_lab_modules": new_res["misplaced_lab_modules"],
                    "violations_count": new_res["violations_count"],
                    "first_prohibited_edge": new_res["first_prohibited_edge"],
                    "expanded_targets_count": new_res["expanded_targets_count"],
                    "expanded_input_hashes": new_res["expanded_input_hashes"],
                    "matched": step_ok,
                }
            )
        observed_rc = 0 if all_ok else 1
        matched = all_ok
        extra["presplit_control_sha256"] = presplit_info["source_bundle_sha256"]
        extra["judge_comparison"] = comparisons
        detail = ", ".join(
            f"{c['subject']}:old={c['old_judge_verdict']}/new={c['new_judge_verdict']}(v={c['violations_count']})"
            for c in comparisons
        )

    elif case_id == "negative-missing-manifest-and-symlink-fail-closed":
        real_f = write_fixture(case_dir, "crates/services/wardend/src/real.rs", "pub fn ok() {}\n")
        sym_f = case_dir / "crates/services/wardend/src/lib.rs"
        os.symlink(real_f, sym_f)
        rows = [
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "-", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        rc_sym, diag_sym, _ = run_checker(binary, case_dir, rows)
        rc_man, diag_man, _ = run_checker(
            binary, case_dir, rows, extra_args=["--placement-manifest", str(case_dir / "absent.toml")]
        )
        # Regression: intermediate symlinked directory inside workspace root must also fail closed (rc=2).
        dir_sym_case = case_dir / "intermediate_dir_symlink"
        real_dir_file = write_fixture(dir_sym_case, "real_src/lib.rs", "pub fn ok() {}\n")
        link_parent = dir_sym_case / "crates/services/wardend"
        link_parent.mkdir(parents=True, exist_ok=True)
        os.symlink(real_dir_file.parent, link_parent / "src")
        dir_sym_rows = [
            ("wardend", "lib", "wardend", "Hosted", "host", "0", "-", "crate", "crates/services/wardend/src/lib.rs"),
        ]
        rc_dir_sym, diag_dir_sym, _ = run_checker(binary, dir_sym_case, dir_sym_rows)
        observed_rc = 2 if (rc_sym == 2 and rc_man == 2 and rc_dir_sym == 2) else 1
        matched = (
            rc_sym == 2
            and "status=unavailable" in diag_sym
            and rc_dir_sym == 2
            and "status=unavailable" in diag_dir_sym
            and rc_man == 2
            and "reason=MissingManifest" in diag_man
        )
        detail = f"symlink=[{diag_sym}] dir_symlink=[{diag_dir_sym}] missing_manifest=[{diag_man}]"

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "case": case_id,
        "expected": expected_rc,
        "observed": observed_rc,
        "matched": matched,
        "elapsed_ms": elapsed_ms,
        "diagnostic": detail,
        **extra,
    }


def observe_live_candidate(binary: Path, candidate_root: Path, profile: str, scratch: Path) -> dict:
    """Run independent gate + inventory observation on the live candidate without minimum-defect floors."""
    inv_json = scratch / "live_candidate_inventory.json"
    gate_proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(INVENTORY_SCRIPT),
            "--root",
            str(candidate_root),
            "--bin",
            str(binary),
            "--profile",
            profile,
        ],
        cwd=candidate_root,
        capture_output=True,
        text=True,
        timeout=120,
    )
    inv_proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(INVENTORY_SCRIPT),
            "--root",
            str(candidate_root),
            "--bin",
            str(binary),
            "--profile",
            profile,
            "--inventory-only",
            "--json",
            str(inv_json),
        ],
        cwd=candidate_root,
        capture_output=True,
        text=True,
        timeout=120,
    )
    inv_data = json.loads(inv_json.read_text(encoding="utf-8")) if inv_json.is_file() else {}
    if gate_proc.returncode == 2 or inv_proc.returncode == 2:
        verdict = "unavailable"
    elif (
        gate_proc.returncode == 0
        and inv_proc.returncode == 0
        and inv_data.get("status") == "inventory"
        and inv_data.get("checker_verdict") == "passed"
        and inv_data.get("violations_count") == 0
    ):
        verdict = "passed"
    else:
        verdict = "failed"
    return {
        "verdict": verdict,
        "profile": profile,
        "source_commit": inv_data.get("source_commit") or git_head(candidate_root),
        "target_triples": inv_data.get("target_triples", []),
        "gate_rc": gate_proc.returncode,
        "inventory_rc": inv_proc.returncode,
        "inventory_status": inv_data.get("status"),
        "checker_verdict": inv_data.get("checker_verdict"),
        "targets_scanned": inv_data.get("targets_scanned"),
        "files_scanned": inv_data.get("files_scanned"),
        "edges_observed": inv_data.get("edges_observed"),
        "authorized_mechanism_modules": inv_data.get("authorized_mechanism_modules"),
        "misplaced_service_modules": inv_data.get("misplaced_service_modules"),
        "misplaced_graft_modules": inv_data.get("misplaced_graft_modules"),
        "misplaced_lab_modules": inv_data.get("misplaced_lab_modules"),
        "violations_count": inv_data.get("violations_count"),
        "first_prohibited_edge": inv_data.get("first_prohibited_edge"),
        "repro_cmd": f"python3 -IB scripts/gov02_placement_inventory.py --root {candidate_root} --bin {binary} --profile {profile}",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.02 G1 placement E2E suite")
    parser.add_argument("--bin", dest="binary", type=Path, required=True)
    parser.add_argument("--candidate-root", type=Path, default=ROOT)
    parser.add_argument("--profile", choices=("all", "native", "hosted", "lab"), default="all")
    parser.add_argument(
        "--require-clean-live",
        action="store_true",
        help="Also require the live candidate workspace itself to pass with zero forbidden reachability",
    )
    parser.add_argument(
        "--skip-live-observation",
        action="store_true",
        help="Skip invoking cargo metadata on --candidate-root (for pure isolated fixture replay)",
    )
    args = parser.parse_args()

    binary = args.binary.resolve()
    if not binary.is_file():
        print(
            json.dumps({"status": "unavailable", "error": f"missing binary: {binary}"}),
            file=sys.stderr,
        )
        return 2

    run_id = f"gov02-g1-{uuid.uuid4().hex}"
    scratch_base = Path(os.environ.get("BIG_SCRATCH", tempfile.gettempdir()))
    scratch_base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="gov02-g1-e2e-", dir=scratch_base))
    events_path = scratch / "events.jsonl"

    rows = []
    failed = []
    for step, case_id in enumerate(FROZEN_CASES, start=1):
        res = run_case(case_id, binary, scratch)
        res["step"] = step
        res["run"] = run_id
        res["embedding"] = "Static"
        rows.append(res)
        if not res["matched"]:
            failed.append(case_id)

    live_obs = None
    live_gate_failed = False
    if not args.skip_live_observation:
        live_obs = observe_live_candidate(binary, args.candidate_root.resolve(), args.profile, scratch)
        if args.require_clean_live and live_obs["verdict"] != "passed":
            live_gate_failed = True

    with events_path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    transition_row = next(
        (r for r in rows if r["case"] == "transition-old-vs-new-judge-unsplit-partial-clean"),
        {},
    )
    presplit_row = next(
        (r for r in rows if r["case"] == "negative-pinned-presplit-988a1f0-control"),
        {},
    )
    overall_ok = (not failed) and (not live_gate_failed)
    summary = {
        "status": "passed" if overall_ok else "failed",
        "run": run_id,
        "embedding": "Static",
        "source_commit": git_head(args.candidate_root.resolve()),
        "profile": args.profile,
        "checker_sha256": sha256_file(binary),
        "runner_sha256": sha256_file(Path(__file__).resolve()),
        "presplit_fixture_sha256": sha256_file(PRESPLIT_FIXTURE) if PRESPLIT_FIXTURE.is_file() else None,
        "cases_total": len(FROZEN_CASES),
        "cases_passed": len(FROZEN_CASES) - len(failed),
        "cases_failed": len(failed),
        "cases_unrun": 0,
        "failed_cases": failed,
        "first_mismatch": next((r for r in rows if not r["matched"]), None),
        "pinned_presplit_control": {
            "source_commit": presplit_row.get("source_commit"),
            "targets_scanned": presplit_row.get("targets_scanned"),
            "files_scanned": presplit_row.get("files_scanned"),
            "edges_observed": presplit_row.get("edges_observed"),
            "violations_count": presplit_row.get("violations_count"),
            "first_prohibited_edge": presplit_row.get("first_prohibited_edge"),
            "init_program_owners": presplit_row.get("init_program_owners"),
        },
        "judge_comparison": transition_row.get("judge_comparison"),
        "live_candidate_observation": live_obs,
        "require_clean_live": args.require_clean_live,
        "events_path": str(events_path),
        "repro_cmd": (
            f"python3 -IB scripts/test_gov02_g1_placement.py --bin {args.binary}"
            + (" --require-clean-live" if args.require_clean_live else "")
        ),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
