"""GOV.02 G1 integrated placement & same-crate bypass E2E suite (fos-i265b, fos-yo1j3).

Prerequisites:
  - Python 3.11+, Git, offline Cargo metadata
  - Built `registry-check` binary (pass `--bin PATH`)
  - Optional: nightly `rustc` for live `-Zunpretty=expanded` post-expansion case
    (if unavailable, runs the real expanded-source control AND explicitly reports
    whether live `rustc -Zunpretty=expanded` ran — never fakes compiler execution).

Invocation:
  python3 -IB scripts/test_gov02_g1_placement.py --bin target/aarch64-apple-darwin/debug/registry-check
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
import uuid

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_SCRIPT = ROOT / "scripts" / "gov02_placement_inventory.py"

FROZEN_CASES = (
    "positive-clean-split-workspace",
    "positive-lab-and-cfg-test-helpers",
    "negative-same-crate-policy-module",
    "negative-boot-uses-misplaced-service-mod",
    "negative-graft-renamed-private-kernel-import",
    "negative-graft-extern-crate-and-ambient-alloc",
    "negative-target-only-helper-bypass",
    "negative-any-target-or-test-cfg-bypass",
    "negative-service-undeclared-reexport",
    "negative-transitive-cross-crate-reexport",
    "negative-macro-bypass-raw-and-expanded",
    "negative-live-workspace-before-split-detected",
    "negative-missing-manifest-and-symlink-fail-closed",
)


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
    expected_rc = 0 if case_id.startswith("positive-") else (
        2 if case_id == "negative-missing-manifest-and-symlink-fail-closed" else 1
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
        matched = (
            observed_rc == 1
            and ("SameCratePolicyBypass", "fos-nucleus-region::warden") in reasons
            and ("UnauthorizedKernelModule", "fos-nucleus-region::stealth_billing_policy") in reasons
        )
        detail = diag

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
        matched = (
            observed_rc == 1
            and "reason=SameCratePolicyBypass" in diag
            and "owner=wardend" in diag
        )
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
        matched = (
            observed_rc == 1
            and "reason=GraftPrivateKernelImport" in diag
            and "owner=fos-nucleus-cap-api" in diag
        )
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
        matched = (
            observed_rc == 1
            and "GraftAmbientAllocation" in reasons
            and "GraftPrivateKernelImport" in reasons
        )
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
        matched = (
            observed_rc == 1
            and "reason=TargetOnlyHelperBypass" in diag
            and 'target_arch = "x86_64"' in diag
        )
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
        matched = (
            observed_rc == 1
            and "reason=TargetOnlyHelperBypass" in diag
            and "sneaky_arm64_or_test" in diag
        )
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
        matched = (
            observed_rc == 1
            and "reason=ServiceUndeclaredDependency" in diag
            and "undeclared_secret_crate" in diag
        )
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
        wardend_findings = [
            f for f in (rep or {}).get("findings", []) if f["package"] == "wardend"
        ]
        matched = (
            observed_rc == 1
            and any(
                f["reason"] == "ForbiddenServiceReexport"
                and "fos_nucleus_object::ObjectManager" in f["edge"]
                for f in wardend_findings
            )
        )
        detail = diag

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

        # Exercise REAL `rustc -Zunpretty=expanded` post-expansion!
        exp_path = case_dir / "expanded_graft_exec.rs"
        rustc_ok, rustc_note = try_rustc_unpretty_expanded(raw_src, exp_path, case_dir)
        extra["rustc_unpretty_expanded_ran"] = rustc_ok
        extra["rustc_note"] = rustc_note
        if rustc_ok:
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

    elif case_id == "negative-live-workspace-before-split-detected":
        inv_json = case_dir / "live_before_inventory.json"
        # 1. Gate mode MUST fail (exit 1) on unsplit workspace (fos-nucleus-region still hosts service/Graft/lab mods)
        gate_proc = subprocess.run(
            [sys.executable, "-IB", str(INVENTORY_SCRIPT), "--bin", str(binary), "--profile", "all"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        # 2. Inventory-only mode MUST exit 0 with explicit status="inventory" and full counts
        inv_proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(INVENTORY_SCRIPT),
                "--bin",
                str(binary),
                "--profile",
                "all",
                "--inventory-only",
                "--json",
                str(inv_json),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        observed_rc = gate_proc.returncode
        inv_data = json.loads(inv_json.read_text(encoding="utf-8")) if inv_json.is_file() else {}
        extra["live_targets_scanned"] = inv_data.get("targets_scanned")
        extra["live_misplaced_service"] = inv_data.get("misplaced_service_modules")
        extra["live_misplaced_graft"] = inv_data.get("misplaced_graft_modules")
        extra["live_misplaced_lab"] = inv_data.get("misplaced_lab_modules")
        extra["live_violations"] = inv_data.get("violations_count")
        first_edge = inv_data.get("first_prohibited_edge") or {}
        matched = (
            gate_proc.returncode == 1
            and inv_proc.returncode == 0
            and inv_data.get("status") == "inventory"
            and inv_data.get("checker_verdict") == "failed"
            and first_edge.get("package") in ("fos-boot", "fos-nucleus-region")
            and inv_data.get("misplaced_service_modules", 0) >= 15
            and inv_data.get("misplaced_graft_modules", 0) >= 6
            and inv_data.get("misplaced_lab_modules", 0) >= 1
        )
        detail = inv_data.get("diagnostic") or (gate_proc.stdout + gate_proc.stderr).strip()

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
        observed_rc = 2 if (rc_sym == 2 and rc_man == 2) else 1
        matched = (
            rc_sym == 2
            and "status=unavailable" in diag_sym
            and rc_man == 2
            and "reason=MissingManifest" in diag_man
        )
        detail = f"symlink=[{diag_sym}] missing_manifest=[{diag_man}]"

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


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.02 G1 placement E2E suite")
    parser.add_argument("--bin", dest="binary", type=Path, required=True)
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

    with events_path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    summary = {
        "status": "passed" if not failed else "failed",
        "run": run_id,
        "embedding": "Static",
        "source_commit": git_head(ROOT),
        "checker_sha256": sha256_file(binary),
        "runner_sha256": sha256_file(Path(__file__).resolve()),
        "cases_total": len(FROZEN_CASES),
        "cases_passed": len(FROZEN_CASES) - len(failed),
        "cases_failed": len(failed),
        "cases_unrun": 0,
        "failed_cases": failed,
        "first_mismatch": next((r for r in rows if not r["matched"]), None),
        "events_path": str(events_path),
        "repro_cmd": f"python3 -IB scripts/test_gov02_g1_placement.py --bin {args.binary}",
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
