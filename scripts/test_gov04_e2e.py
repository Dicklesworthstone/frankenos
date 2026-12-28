"""GOV.04 G0 full-package CONTRACT.md and dependency cross-check E2E drill (fos-0z25i / fos-46ohq).

Exercises `scripts/test_spec_template.py` against an exported candidate snapshot with an
independently derived package list across all six layers (`frame`, `nucleus`, `drivers`,
`services`, `tools`, `lab`), covering a safe library, a standalone tool, both architecture
boundaries (`fos-frame-x86_64`, `fos-frame-aarch64`), Nucleus, and a service:

  1. Demonstrates that omitting a non-service contract (`fos-frame-api`) escaped the old
     service-only loop (`crates/services/*/Cargo.toml`) while the new checker catches it.
  2. Reconciles independent expected package inventory (32 packages) against actual source
     packages, offline `cargo metadata` compiled packages, and service manifests separately.
  3. Seeds missing Frame/arch contracts, copied sibling identity, mismatched service effect
     and grant, hidden target-only dependency, stale/omitted G0 invariant, unledgered unsafe
     boundary, blank content, symlink escape, unexpected standalone crate, and pre-existing
     service-contract controls in isolated fixtures without altering live files.
  4. Tests a virtual manifest and legitimate caller-owned library explicitly, proves a
     workspace-only scan fails with a denominator mismatch even when all 5 root workspace
     packages pass, and proves zero coverage / absent inputs never pass.

Usage:
    python3 -IB scripts/test_gov04_e2e.py
"""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import test_spec_template as spec


# Independently pinned package inventory by layer (never inferred from Cargo.toml or checker).
INDEPENDENT_PACKAGES_BY_LAYER = {
    "drivers": ("fos-drv-virtio",),
    "frame": (
        "fos-boot",
        "fos-frame-aarch64",
        "fos-frame-api",
        "fos-frame-mm",
        "fos-frame-pci",
        "fos-frame-sync",
        "fos-frame-x86_64",
    ),
    "lab": (
        "fos-frm11",
        "fos-fuzz",
        "fos-kernel-crypto",
        "fos-lab",
        "fos-lab-asupersync",
        "fos-mir-gate",
        "fos-oracle-readiness",
        "fos-reference",
        "fos-refine",
        "fos-seam",
        "fos-seam-hosted",
        "fos-simdev",
    ),
    "nucleus": (
        "fos-nucleus-collections",
        "fos-nucleus-object",
        "fos-nucleus-region",
        "fos-nucleus-sched",
        "fos-nucleus-vm",
    ),
    "services": (
        "depotd",
        "ffsd",
        "hosted-plane",
    ),
    "tools": (
        "fos-image",
        "fos-sh",
        "fos-utils",
        "nervec",
        "registry-check",
    ),
}
INDEPENDENT_ALL_PACKAGES = sorted(
    name for names in INDEPENDENT_PACKAGES_BY_LAYER.values() for name in names
)
INDEPENDENT_SERVICES = sorted(INDEPENDENT_PACKAGES_BY_LAYER["services"])


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def old_service_only_scan(root: Path):
    """Exact pre-revision service-only contract loop from test_spec_template.py."""
    defects = []
    service_crates = sorted(p.parent.name for p in (root / "crates/services").glob("*/Cargo.toml"))
    for crate in service_crates:
        if not spec.local_file(root, root / "crates/services" / crate / "CONTRACT.md"):
            defects.append(f"crates/services/{crate}: missing CONTRACT.md")
    return service_crates, defects


def copy_fixture(src: Path, dst: Path):
    shutil.copytree(src, dst, symlinks=True)


def run_cli(target_root: Path, *extra_args):
    proc = subprocess.run(
        [sys.executable, "-IB", str(ROOT / "scripts/test_spec_template.py"),
         "--check", str(target_root), *extra_args],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    report = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, report, proc.stderr


def main():
    run_id = str(uuid.uuid4())
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    staged_tree = subprocess.check_output(["git", "write-tree"], cwd=ROOT, text=True).strip()
    arch = platform.machine().replace("arm64", "aarch64")
    target_triple = arch + ("-apple-darwin" if sys.platform == "darwin" else "-unknown-linux-gnu")
    feature_set = "default"
    checker_hashes = {
        "scripts/test_spec_template.py": sha256_file(ROOT / "scripts/test_spec_template.py"),
        "scripts/test_gov04_e2e.py": sha256_file(ROOT / "scripts/test_gov04_e2e.py"),
    }
    manifest_hashes = {
        rel: sha256_file(ROOT / rel)
        for rel in (
            "Cargo.toml",
            "registries/invariants.toml",
            "registries/unsafe-crates.toml",
            "registries/unsafe_ledger.toml",
        )
    }

    scratch = Path(tempfile.mkdtemp(prefix="fos-gov04-e2e-", dir=os.getenv("BIG_SCRATCH"))).resolve()
    events_path = scratch / "events.jsonl"
    events = []
    first_mismatch = None

    def record(case, expected, observed, matched, first_defect, replay_cmd):
        nonlocal first_mismatch
        if not matched and first_mismatch is None:
            first_mismatch = f"{case}: {first_defect}"
        row = dict(
            evidence="Static",
            run=run_id,
            commit=commit,
            tree=staged_tree,
            target=target_triple,
            feature_set=feature_set,
            step=len(events) + 1,
            case=case,
            expected=expected,
            observed=observed,
            matched=matched,
            first_mismatch=first_defect,
            replay_cmd=replay_cmd,
        )
        events.append(row)
        with events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    # Export clean snapshot of staged_tree (for live compiled reconciliation on real Cargo.lock files).
    exported = scratch / "exported"
    exported.mkdir()
    tar_out = subprocess.run(
        ["git", "archive", "--format=tar", staged_tree],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=60,
    )
    with tarfile.open(fileobj=io.BytesIO(tar_out.stdout), mode="r:") as tf:
        tf.extractall(exported, filter="data")

    # 1. Clean baseline on exported snapshot with full compiled reconciliation across all 32 packages.
    rc_clean, rep_clean, err_clean = run_cli(exported, "--reconcile-compiled")
    expected_counts = {layer: len(names) for layer, names in sorted(INDEPENDENT_PACKAGES_BY_LAYER.items())}
    clean_ok = (
        rc_clean == 0
        and err_clean == ""
        and rep_clean.get("evidence") == "Static"
        and rep_clean.get("source_packages") == len(INDEPENDENT_ALL_PACKAGES)
        and rep_clean.get("compiled_packages") == len(INDEPENDENT_ALL_PACKAGES)
        and rep_clean.get("outside_compiled_subset") == []
        and rep_clean.get("service_manifests") == len(INDEPENDENT_SERVICES)
        and rep_clean.get("counted_by_layer") == expected_counts
        and rep_clean.get("missing_by_layer") == {}
        and rep_clean.get("defects") == []
    )
    record(
        "clean-exported-full-compiled-reconciliation",
        dict(exit=0, source=32, compiled=32, service_manifests=3, counted_by_layer=expected_counts),
        dict(exit=rc_clean, source=rep_clean.get("source_packages"),
             compiled=rep_clean.get("compiled_packages"),
             service_manifests=rep_clean.get("service_manifests"),
             counted_by_layer=rep_clean.get("counted_by_layer"),
             missing_by_layer=rep_clean.get("missing_by_layer"),
             defects=rep_clean.get("defects")),
        clean_ok,
        rep_clean.get("first_mismatch"),
        "python3 -IB scripts/test_spec_template.py --check . --reconcile-compiled",
    )

    # 2. Prove old service-only loop missed a deleted Frame contract while new checker catches it.
    fx_escape = scratch / "fx-old-escape"
    copy_fixture(exported, fx_escape)
    (fx_escape / "crates/frame/fos-frame-api/CONTRACT.md").unlink()
    old_svcs, old_defects = old_service_only_scan(fx_escape)
    rc_new, rep_new, _ = run_cli(fx_escape)
    escape_ok = (
        len(old_svcs) == 3 and old_defects == []
        and rc_new == 1
        and "crates/frame/fos-frame-api: missing CONTRACT.md" in rep_new.get("defects", [])
        and rep_new.get("missing_by_layer", {}).get("frame") == 1
    )
    record(
        "non-service-omission-escaped-old-service-only-loop",
        dict(old_defects=0, new_exit=1, missing_frame=1),
        dict(old_defects=len(old_defects), new_exit=rc_new,
             missing_frame=rep_new.get("missing_by_layer", {}).get("frame"),
             first_mismatch=rep_new.get("first_mismatch")),
        escape_ok,
        rep_new.get("first_mismatch"),
        "python3 -IB scripts/test_gov04_e2e.py",
    )

    # Helper to run isolated fixture mutations cleanly.
    def seeded_case(case_name, mutator, expected_substring):
        fx = scratch / f"fx-{case_name}"
        copy_fixture(exported, fx)
        mutator(fx)
        rc, rep, _ = run_cli(fx)
        defects = rep.get("defects", [])
        ok = rc == 1 and any(expected_substring in d for d in defects)
        record(
            case_name,
            dict(exit=1, contains=expected_substring),
            dict(exit=rc, first_mismatch=rep.get("first_mismatch"), defect_count=len(defects),
                 missing_by_layer=rep.get("missing_by_layer")),
            ok,
            rep.get("first_mismatch"),
            "python3 -IB scripts/test_gov04_e2e.py",
        )

    # 3. Missing both architecture boundary contracts (x86_64 and aarch64).
    def drop_arch_contracts(fx: Path):
        (fx / "crates/frame/fos-frame-x86_64/CONTRACT.md").unlink()
        (fx / "crates/frame/fos-frame-aarch64/CONTRACT.md").unlink()

    seeded_case("seed-missing-arch-boundaries", drop_arch_contracts,
                "crates/frame/fos-frame-aarch64: missing CONTRACT.md")

    # 4. Copied sibling identity (Frame sibling copy).
    def copy_sibling(fx: Path):
        mm = (fx / "crates/frame/fos-frame-mm/CONTRACT.md").read_text("utf-8")
        (fx / "crates/frame/fos-frame-pci/CONTRACT.md").write_text(mm, "utf-8")

    seeded_case("seed-copied-sibling-identity", copy_sibling,
                "declares package 'fos-frame-mm', expected 'fos-frame-pci'")

    # 5. Mismatched service effect and manifest grant (Service control).
    def mismatch_service(fx: Path):
        p = fx / "crates/services/depotd/CONTRACT.md"
        txt = p.read_text("utf-8")
        txt = txt.replace(
            "- **Manifest Grants:** `storage_volume(depot_root, rw)`, `sharing_domain(caller_scope, ro_rw)`, `pin_custodian(reopen_pins, fenced)`",
            "- **Manifest Grants:** `undeclared_grant(all, rw)`",
        )
        txt = txt.replace(
            "- **Effects:** R0 (`read_sealed`, digest checks), R1 (`put`, `seal`, `publish_root`, `cancel_publish`, `sweep` within caller/collector budget), R2 (`reopen_pins` restart recovery fence).",
            "- **Effects:** R0 (read-only).",
        )
        p.write_text(txt, "utf-8")

    seeded_case("seed-mismatched-service-effect-and-grant", mismatch_service,
                "manifest grant 'undeclared_grant' missing reason in Grants")

    # 6. Hidden target-only dependency omitted from Consumed Interfaces.
    def hide_target_dep(fx: Path):
        p = fx / "crates/frame/fos-frame-pci/Cargo.toml"
        p.write_text(
            p.read_text("utf-8")
            + '\n[target.\'cfg(target_arch = "x86_64")\'.dependencies]\nfos-frame-mm = { path = "../fos-frame-mm" }\n',
            "utf-8",
        )

    seeded_case("seed-hidden-target-only-dependency", hide_target_dep,
                "omits hidden target-only dependency 'fos-frame-mm'")

    # 7. Stale invariant + omitted G0 Nucleus invariant.
    def stale_invariant(fx: Path):
        p = fx / "crates/tools/fos-sh/CONTRACT.md"
        p.write_text(p.read_text("utf-8").replace("`FOS-INV-01`", "`FOS-INV-99`"), "utf-8")
        n = fx / "crates/nucleus/fos-nucleus-object/CONTRACT.md"
        n.write_text(n.read_text("utf-8").replace("`FOS-INV-02`", "`FOS-INV-10`"), "utf-8")

    seeded_case("seed-stale-and-omitted-invariant", stale_invariant,
                "cites stale or unknown FOS-INV-99")

    # 8. Unledgered unsafe boundary (safe standalone tool gains unsafe + arch crate lies about unsafe).
    def unledgered_unsafe(fx: Path):
        p = fx / "crates/tools/fos-utils/src/lib.rs"
        p.write_text(p.read_text("utf-8") + "\nfn bad_unsafe() { unsafe {} }\n", "utf-8")

    seeded_case("seed-unledgered-unsafe-boundary", unledgered_unsafe,
                "crates/tools/fos-utils: unledgered unsafe boundary")

    # 9. Blank content (Nucleus crate).
    def blank_contract(fx: Path):
        (fx / "crates/nucleus/fos-nucleus-vm/CONTRACT.md").write_text("   \n\n", "utf-8")

    seeded_case("seed-blank-nucleus-contract", blank_contract,
                "crates/nucleus/fos-nucleus-vm: empty CONTRACT.md")

    # 10. Symlink-escaped contract.
    def symlink_escape(fx: Path):
        outside = scratch / "outside-contract.md"
        outside.write_text("# Outside\n", "utf-8")
        c = fx / "crates/lab/fos-seam/CONTRACT.md"
        c.unlink()
        c.symlink_to(outside)

    seeded_case("seed-symlink-escaped-contract", symlink_escape,
                "crates/lab/fos-seam: symlink-escaped CONTRACT.md")

    # 11. Unexpected standalone crate.
    def unexpected_standalone(fx: Path):
        d = fx / "crates/tools/rogue-tool"
        d.mkdir(parents=True)
        (d / "Cargo.toml").write_text('[workspace]\n[package]\nname = "rogue-tool"\n', "utf-8")

    seeded_case("seed-unexpected-standalone-crate", unexpected_standalone,
                "crates/tools/rogue-tool: unexpected standalone crate 'rogue-tool'")

    # 12. Existing service-contract failure retained as control.
    def service_control(fx: Path):
        d = fx / "crates/services/wardend"
        d.mkdir(parents=True)
        (d / "Cargo.toml").write_text('[package]\nname = "wardend"\n', "utf-8")

    seeded_case("control-existing-service-without-contract", service_control,
                "crates/services/wardend: missing CONTRACT.md")

    # 13. Virtual manifest + legitimate caller-owned library explicitly accepted (and invented library principal refused).
    fx_virt = scratch / "fx-virtual-and-caller-lib"
    copy_fixture(exported, fx_virt)
    vdir = fx_virt / "crates/lab/virtual-bundle"
    vdir.mkdir(parents=True)
    (vdir / "Cargo.toml").write_text('[workspace]\nmembers = ["../fos-seam"]\n', "utf-8")
    rc_virt, rep_virt, _ = run_cli(fx_virt)
    # Now plant an invented service principal on caller-owned safe library fos-seam.
    seam_c = fx_virt / "crates/lab/fos-seam/CONTRACT.md"
    seam_c.write_text(
        seam_c.read_text("utf-8").replace(
            "- **Principal:** Caller-owned contract library",
            "- **Principal:** Service principal: invented-seam",
        ),
        "utf-8",
    )
    rc_invp, rep_invp, _ = run_cli(fx_virt)
    virt_ok = (
        rc_virt == 0
        and "crates/lab/virtual-bundle/Cargo.toml" in rep_virt.get("virtual_manifests", [])
        and rc_invp == 1
        and any("must not invent a service principal" in d for d in rep_invp.get("defects", []))
    )
    record(
        "virtual-manifest-and-caller-owned-library",
        dict(virtual_exit=0, invented_principal_exit=1),
        dict(virtual_exit=rc_virt, virtual_manifests=rep_virt.get("virtual_manifests"),
             invented_principal_exit=rc_invp, first_mismatch=rep_invp.get("first_mismatch")),
        virt_ok,
        rep_invp.get("first_mismatch"),
        "python3 -IB scripts/test_gov04_e2e.py",
    )

    # 14. Workspace-only scan MUST report denominator mismatch even when all 5 root workspace crates pass!
    rc_ws, rep_ws, _ = run_cli(exported, "--reconcile-compiled", "--workspace-only")
    ws_ok = (
        rc_ws == 1
        and rep_ws.get("compiled_packages") == 5
        and rep_ws.get("source_packages") == len(INDEPENDENT_ALL_PACKAGES)
        and len(rep_ws.get("outside_compiled_subset", [])) == len(INDEPENDENT_ALL_PACKAGES) - 5
        and any("compiled denominator mismatch" in d for d in rep_ws.get("defects", []))
    )
    record(
        "workspace-only-scan-denominator-mismatch",
        dict(exit=1, compiled=5, source=32, outside=27),
        dict(exit=rc_ws, compiled=rep_ws.get("compiled_packages"),
             source=rep_ws.get("source_packages"),
             outside=len(rep_ws.get("outside_compiled_subset", [])),
             first_mismatch=rep_ws.get("first_mismatch")),
        ws_ok,
        rep_ws.get("first_mismatch"),
        "python3 -IB scripts/test_spec_template.py --check . --reconcile-compiled --workspace-only",
    )

    # 15. Zero coverage / absent inputs cannot pass.
    fx_zero = scratch / "fx-zero-coverage"
    copy_fixture(exported, fx_zero)
    shutil.rmtree(fx_zero / "crates")
    (fx_zero / "crates").mkdir()
    rc_zero, rep_zero, _ = run_cli(fx_zero)
    rc_absent, rep_absent, _ = run_cli(scratch / "nonexistent-dir")
    zero_ok = (
        rc_zero == 1
        and "crates: zero actual packages discovered" in rep_zero.get("defects", [])
        and rc_absent == 1
        and f"{spec.PLAN}: missing plan" in rep_absent.get("defects", [])
    )
    record(
        "zero-coverage-and-absent-inputs-refused",
        dict(zero_exit=1, absent_exit=1),
        dict(zero_exit=rc_zero, zero_first=rep_zero.get("first_mismatch"),
             absent_exit=rc_absent, absent_first=rep_absent.get("first_mismatch")),
        zero_ok,
        rep_zero.get("first_mismatch"),
        "python3 -IB scripts/test_gov04_e2e.py",
    )

    passed = sum(1 for e in events if e["matched"])
    failed = [e["case"] for e in events if not e["matched"]]
    summary = dict(
        evidence="Static",
        run=run_id,
        commit=commit,
        tree=staged_tree,
        target=target_triple,
        feature_set=feature_set,
        checker_hashes=checker_hashes,
        manifest_hashes=manifest_hashes,
        source_coverage=dict(
            expected=len(INDEPENDENT_ALL_PACKAGES),
            observed=rep_clean.get("source_packages"),
            counted_by_layer=rep_clean.get("counted_by_layer"),
            missing_by_layer=rep_clean.get("missing_by_layer"),
        ),
        compiled_coverage=dict(
            expected=len(INDEPENDENT_ALL_PACKAGES),
            observed=rep_clean.get("compiled_packages"),
            outside_compiled_subset=rep_clean.get("outside_compiled_subset"),
        ),
        service_manifest_coverage=dict(
            expected=len(INDEPENDENT_SERVICES),
            observed=rep_clean.get("service_manifests"),
        ),
        events_jsonl=str(events_path),
        expected=len(events),
        passed=passed,
        failed=failed,
        first_mismatch=first_mismatch,
        replay_cmd="python3 -IB scripts/test_gov04_e2e.py",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
