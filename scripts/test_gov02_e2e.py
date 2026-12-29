"""GOV.02 integrated end-to-end verification script (fos-r32).

Prerequisites:
  - Python 3.11+, Git, offline Cargo metadata (`scripts/cargo_inventory.py`)
  - Built `registry-check` binary (pass `--bin PATH`, or build via RCH first:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --locked --offline -p registry-check --bin registry-check`)

Invocation:
  python3 -IB scripts/test_gov02_e2e.py --bin target/debug/registry-check

Clean setup & teardown:
  Copies only `registries/` into an isolated scratch directory under `$BIG_SCRATCH`
  (or the system temp directory) per case, never mutating the repository tree.
  Retains `events.jsonl` and prints the reconciled case summary. Exit 0 only when
  every frozen case executed and matched; exit 1 on any failure or unexpected
  success of a negative control; exit 2 if any required case did not run.
"""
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
import uuid


ROOT = Path(__file__).resolve().parents[1]
REGISTRIES = (
    "invariants.toml",
    "unsafe-crates.toml",
    "unsafe_ledger.toml",
    "proof_manifest.toml",
    "linux_abi.toml",
    "linux_abi_observations.json",
    "linux_abi_layouts.json",
    "linux_abi_constants.json",
    "linux_abi_census.json",
)

# Frozen case inventory: case_id -> (expected_exit, required diagnostic fields)
CASES = {
    "clean-live-workspace-scan": (0, ("status=passed", "invariants=57", "models=22", "abi_paths=4", "ledger_sites=257", "unsafe_sites=257")),
    "clean-workspace": (0, ("status=passed", "invariants=57", "models=22", "abi_paths=4")),
    "wct-duplicate-id": (1, ("group=Invariants", "row=58", "key=FOS-INV-01", "reason=DuplicateId")),
    "wct-missing-referenced-invariant": (
        1,
        ("group=ProofManifest", "row=1", "key=M1:FOS-INV-04", "reason=MissingInvariantRef"),
    ),
    "wct-invalid-stage": (1, ("status=failed", "group=Invariants", "reason=InvalidStage")),
    "wct-deferred": (1, ("group=Invariants", "row=1", "key=FOS-INV-01", "reason=InvalidStage")),
    "wct-owner": (1, ("group=Invariants", "row=3", "key=FOS-INV-03", "reason=WrongOwner")),
    "wct-checker": (1, ("group=Invariants", "row=3", "key=FOS-INV-03", "reason=UnknownChecker")),
    "wct-swapped": (1, ("group=Invariants", "row=3", "key=FOS-INV-03", "reason=WrongChecker")),
    "wct-promoted": (1, ("group=Invariants", "row=2", "key=FOS-INV-02", "reason=EmbeddingMismatch")),
    "wct-wrong-probe": (1, ("group=LinuxAbi", "key=status:x86_64", "reason=UnsupportedAbiSource")),
    "wct-unsupported-fact": (1, ("group=LinuxAbi", "row=488", "key=flags:x86_64", "reason=MissingAbiSource")),
    "fn3-unreviewed-boundary": (1, ("group=UnsafeCrates", "reason=ForbiddenAllowlistEntry")),
    "fn3-sibling-admission": (1, ("group=UnsafeCrates", "reason=ForbiddenAllowlistEntry")),
    "7nn-removed-model-link": (1, ("group=ProofManifest", "key=M1:FOS-INV-06", "reason=MissingInvariantRef")),
    "7nn-empty-edges": (2, ("status=unavailable", "group=Edges")),
    "wct-omitted-abi-source": (1, ("row=1", "group=LinuxAbi", "key=limits:aarch64", "reason=MissingAbiSource")),
    "wct-unsupported-abi-source": (
        1,
        ("status=failed", "group=LinuxAbi", "key=statm:aarch64", "reason=UnsupportedAbiSource"),
    ),
    "wct-implemented-no-run": (1, ("group=LinuxAbi", "row=1", "key=syscalls", "reason=MissingGateResult")),
    "wct-partial-no-run": (1, ("group=LinuxAbi", "row=1", "key=syscalls", "reason=MissingGateResult")),
    "fn3-admitted-boundary-control": (0, ("status=passed", "ledger_sites=1", "unsafe_sites=1")),
    "fn3-disallowed-target": (
        1,
        ("status=failed", "group=Targets", "key=fos-frame-api/lib/fos_frame_api", "reason=DisallowedUnsafeTarget"),
    ),
    "fn3-missing-ledger-site": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=2",
            "key=SITE-MM-099:crates/frame/fos-frame-mm/src/lib.rs",
            "reason=UnledgeredUnsafeSite",
        ),
    ),
    "fn3-second-target-unlisted-unsafe": (
        1,
        ("status=failed", "group=Targets", "key=fos-frame-mm/bin/helper", "reason=DisallowedUnsafeTarget"),
    ),
    "fn3-second-target-source-scan": (
        1,
        ("status=failed", "group=Targets", "key=fos-frame-mm/bin/helper", "reason=DisallowedUnsafeTarget"),
    ),
    "fn3-compiled-unsafe-control": (
        0,
        ("status=passed", "ledger_sites=2", "unsafe_sites=2"),
    ),
    "fn3-omitted-compiled-unsafe-site": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=2",
            "key=SITE-MM-002:crates/frame/fos-frame-mm/src/lib.rs",
            "reason=UnledgeredUnsafeSite",
        ),
    ),
    "fn3-site-without-id": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=2",
            "key=crates/frame/fos-frame-mm/src/lib.rs:14",
            "reason=MissingSiteId",
        ),
    ),
    "fn3-site-with-copied-id": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=2",
            "key=SITE-MM-001:crates/frame/fos-frame-mm/src/lib.rs:14",
            "reason=DuplicateId",
        ),
    ),
    "fn3-freestanding-dropped-site": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=216",
            "key=SITE-X86-028:crates/frame/fos-frame-x86_64/src/hw.rs",
            "reason=UnledgeredUnsafeSite",
        ),
    ),
    "fn3-freestanding-orphan-ledger-row": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=258",
            "key=SITE-ARM-ORPHAN",
            "reason=StaleLedgerRow",
        ),
    ),
    "fn3-freestanding-inserted-line": (0, ("status=passed", "ledger_sites=257", "unsafe_sites=257")),
    "fn3-freestanding-moved-site": (
        1,
        (
            "status=failed",
            "group=UnsafeLedger",
            "row=257",
            "key=SITE-X86-028:moved_here",
            "reason=MovedUnsafeSite",
        ),
    ),
    "fn3-forbidden-allowlist-facade": (
        1,
        ("status=failed", "group=UnsafeCrates", "key=fos-frame-api", "reason=ForbiddenAllowlistEntry"),
    ),
    "7nn-valid-graft-cap-control": (0, ("status=passed",)),
    "7nn-shipped-to-lab-edge": (
        1,
        ("status=failed", "group=Edges", "key=fos-seam-hosted->fos-lab:normal", "reason=ForbiddenCargoEdge"),
    ),
    "7nn-graft-to-nucleus-internal": (
        1,
        ("status=failed", "group=Edges", "key=fos-graft-core->fos-nucleus-object:normal", "reason=ForbiddenCargoEdge"),
    ),
    "7nn-missing-model-subject": (
        1,
        ("status=failed", "group=ProofManifest", "key=M2/NUC.01/G0", "reason=MissingModelSubject"),
    ),
    "7nn-missing-model-owner-m1": (
        1,
        ("status=failed", "group=ProofManifest", "key=M1", "reason=MissingModelOwner"),
    ),
    "7nn-missing-model-owner-m2": (
        1,
        ("status=failed", "group=ProofManifest", "key=M2", "reason=MissingModelOwner"),
    ),
    "7nn-late-gate-receipt": (
        1,
        ("status=failed", "group=ProofManifest", "key=M1", "reason=LateGateReceipt"),
    ),
    "missing-required-registry": (
        2,
        ("status=unavailable", "group=UnsafeCrates", "reason=MissingFile"),
    ),
    "fn3-duplicate-site": (
        1,
        (
            "group=UnsafeLedger",
            "row=2",
            "key=SITE-MM-001:crates/frame/fos-frame-mm/src/lib.rs:42",
            "reason=DuplicateId",
        ),
    ),
    "fn3-no-targets": (2, ("group=Targets", "reason=MissingInventory")),
    "fn3-missing-source": (2, ("group=Targets", "reason=ScanError")),
    "7nn-no-edges": (2, ("group=Edges", "reason=MissingInventory")),
    "7nn-forged-proof": (1, ("group=ProofManifest", "row=1", "key=M1", "reason=ParseError")),
    "g1-invariants-gate-g0-unchanged": (
        0,
        ("status=passed", "group=Invariants", "gate=G0", "registered=57", "due=8", "live=8", "missing=0"),
    ),
    "g1-invariants-gate-did-not-run-missing": (
        2,
        (
            "status=did-not-run",
            "group=Invariants",
            "gate=G1",
            "registered=57",
            "due=32",
            "live=29",
            "missing=3",
            "missing_by_owner=AGT.02:FOS-INV-21:fos-im684,AGT.02:FOS-INV-38:fos-im684,STO.10:FOS-INV-17:fos-3uj6m",
        ),
    ),
    "g1-invariants-dropped-row": (
        1,
        ("status=failed", "group=Invariants", "key=FOS-INV-19", "reason=MissingRequiredInvariant"),
    ),
    "g1-invariants-wrong-gate": (
        1,
        ("status=failed", "group=Invariants", "key=FOS-INV-19", "reason=InvalidStage"),
    ),
    "g1-invariants-renamed-checker": (
        1,
        ("status=failed", "group=Invariants", "key=FOS-INV-19", "reason=UnknownChecker"),
    ),
    "g1-invariants-seeded-violation-passed-not-live": (
        1,
        ("status=failed", "group=Invariants", "key=FOS-INV-19", "reason=CheckerNotLive"),
    ),
    "g1-scripts-disposition-clean": (
        0,
        (
            "status=passed",
            "group=ScriptDispositions",
            "total=170",
            "gated=128",
            "scheduled=34",
            "superseded=8",
            "overdue=0",
        ),
    ),
    "g1-scripts-planted-unreferenced": (
        1,
        (
            "status=failed",
            "group=ScriptDispositions",
            "row=1",
            "key=scripts/check_aaa_planted_orphan.py",
            "reason=MissingScriptDisposition",
        ),
    ),
    "g1-scripts-comment-only-not-reachable": (
        1,
        (
            "status=failed",
            "group=ScriptDispositions",
            "row=1",
            "key=scripts/test_comment_only.py",
            "reason=UnreachableGatedScript",
        ),
    ),
    "g1-scripts-scheduled-overdue-did-not-run": (
        2,
        (
            "status=did-not-run",
            "group=ScriptDispositions",
            "total=1",
            "gated=0",
            "scheduled=1",
            "superseded=0",
            "overdue=1",
            "overdue_scripts=scripts/test_overdue_fixture.py:00000000:2026-12-01",
        ),
    ),
    "repeat-clean-control": (0, ("status=passed", "invariants=57", "models=22", "abi_paths=4")),
}


def sha_tree(directory: Path) -> str:
    hasher = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        rel = path.relative_to(directory).as_posix()
        hasher.update(rel.encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def live_edges() -> str:
    result = subprocess.run(
        [sys.executable, "-IB", str(ROOT / "scripts/cargo_inventory.py"), "--scaffold-edges"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0 or not result.stdout.strip():
        raise RuntimeError(f"failed to collect live Cargo edges: rc={result.returncode}")
    return result.stdout


def discover_manifests() -> list[str | None]:
    """Discover the root workspace plus every non-target Cargo.toml under crates/ and web/engine/."""
    manifests: list[str | None] = [None]
    for sub in ("crates", "web/engine"):
        base = ROOT / sub
        if not base.exists():
            continue
        for manifest in sorted(base.rglob("Cargo.toml")):
            if "target" in manifest.parts:
                continue
            manifests.append(manifest.relative_to(ROOT).as_posix())
    return manifests


def live_targets() -> str:
    manifests = discover_manifests()
    rows_set: set[str] = set()
    for manifest in manifests:
        cmd = ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]
        if manifest is not None:
            cmd.extend(["--manifest-path", manifest])
        result = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise RuntimeError(f"failed to collect live Cargo targets ({manifest}): rc={result.returncode}")
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError("invalid Cargo metadata JSON") from exc
        for pkg in data["packages"]:
            for tgt in pkg["targets"]:
                kind = tgt["kind"][0]
                src = Path(tgt["src_path"]).resolve().relative_to(ROOT).as_posix()
                rows_set.add(f"{pkg['name']}\t{kind}\t{tgt['name']}\t{src}")
    rows = sorted(rows_set)
    if not rows:
        raise RuntimeError("empty Cargo target inventory")
    return "\n".join(rows) + "\n"


def copy_clean_fixture(
    dest: Path,
    base_edges: str,
    omit: set[str] | None = None,
    *,
    live_ledger: bool = False,
) -> tuple[Path, Path]:
    reg_dir = dest / "registries"
    reg_dir.mkdir(parents=True)
    for name in REGISTRIES:
        if omit and name in omit:
            continue
        if name == "unsafe_ledger.toml" and not live_ledger:
            # Preserve synthetic host-only fixture gates with zero baseline unsafe sites.
            (reg_dir / name).write_text("schema = 1\n", encoding="utf-8")
        else:
            shutil.copy2(ROOT / "registries" / name, reg_dir / name)
    edges_file = dest / "edges.tsv"
    edges_file.write_text(base_edges, encoding="utf-8")
    sites_file = dest / "unsafe_sites.tsv"
    sites_file.write_text("", encoding="utf-8")
    return edges_file, sites_file


COMPILED_CASES = frozenset({"fn3-compiled-unsafe-control", "fn3-omitted-compiled-unsafe-site"})

COMPILED_MM_SOURCE = """// canary {canary}
#![no_std]
#![deny(unsafe_code)]

pub fn read_mm_slot(ptr: *const u64) -> u64 {{
    // SAFETY: SITE-MM-001: Caller guarantees ptr is aligned and valid for reads.
    #[allow(unsafe_code)]
    unsafe {{ core::ptr::read_volatile(ptr) }}
}}

pub fn write_mm_slot(ptr: *mut u64, val: u64) {{
    // SAFETY: SITE-MM-002: Caller guarantees ptr is aligned and exclusively owned for writes.
    #[allow(unsafe_code)]
    unsafe {{ core::ptr::write_volatile(ptr, val) }}
}}
"""

COMPILED_LEDGER_ROW_1 = """
[[sites]]
id = "SITE-MM-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "fos_frame_mm"
path = "crates/frame/fos-frame-mm/src/lib.rs"
item = "read_mm_slot"
invariant = "FOS-INV-01"
safety_invariant = "Caller guarantees ptr is aligned and valid for reads"
evidence = "unit:frame_mm_read_slot"
fallback = "none (MMIO/page-table volatile read)"
no_claim = "Does not verify hardware TLB shootdown timing"
"""

COMPILED_LEDGER_ROW_2 = """
[[sites]]
id = "SITE-MM-002"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "fos_frame_mm"
path = "crates/frame/fos-frame-mm/src/lib.rs"
item = "write_mm_slot"
invariant = "FOS-INV-01"
safety_invariant = "Caller guarantees ptr is aligned and exclusively owned for writes"
evidence = "unit:frame_mm_write_slot"
fallback = "none (MMIO/page-table volatile write)"
no_claim = "Does not verify hardware TLB shootdown timing"
"""


def compile_fixture(case_dir: Path, compile_dir: Path) -> bool:
    """Compile the admitted boundary library fixture with rustc outside case_dir."""
    if not shutil.which("rustup"):
        return False
    with (ROOT / "rust-toolchain.toml").open("rb") as pin:
        channel = tomllib.load(pin)["toolchain"]["channel"]
    src = case_dir / "crates/frame/fos-frame-mm/src/lib.rs"
    compile_dir.mkdir(parents=True, exist_ok=True)
    out_rlib = compile_dir / "libfos_frame_mm.rlib"
    proc = subprocess.run(
        [
            "rustup",
            "run",
            channel,
            "rustc",
            "--edition=2024",
            "--crate-type=lib",
            "--crate-name=fos_frame_mm",
            "-o",
            str(out_rlib),
            str(src),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode == 0 and out_rlib.is_file() and out_rlib.stat().st_size > 0


def fixture_digests(run: str) -> dict[str, str]:
    """Materialize just the inputs, before launching Cargo and on offline replay."""
    base_edges = live_edges()
    base_targets = live_targets()
    canary = hashlib.sha256(run.encode()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="fos-gov02-inputs-") as tmp:
        result = {}
        for case in CASES:
            path = Path(tmp) / case
            path.mkdir()
            prepare_case(case, path, base_edges, base_targets, canary)
            result[case] = sha_tree(path)
        return result


ADMITTED_LEDGER_ROW = """
[[sites]]
id = "SITE-MM-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "fos_frame_mm"
path = "crates/frame/fos-frame-mm/src/lib.rs"
item = "map_page"
invariant = "FOS-INV-01"
safety_invariant = "Caller holds exclusive FrameTable lock and verified physical range"
evidence = "unit:frame_mm_bounds"
fallback = "none (MMU root write)"
no_claim = "Does not verify hardware TLB shootdown timing"
"""

ADMITTED_SITE = "fos-frame-mm\tlib\tfos_frame_mm\tcrates/frame/fos-frame-mm/src/lib.rs\t42\tSITE-MM-001\tmap_page\n"

# A site as it stands in its function. One case moves it into another one.
SITE_X86_028 = """    // SAFETY: SITE-X86-028: Mask IRQs after timer verification completes.
    unsafe {
        asm!("cli", options(nostack));
    }
"""


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise RuntimeError(f"mutation did not apply: {path.name}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def prepare_case(
    case: str, case_dir: Path, base_edges: str, base_targets: str, canary: str
) -> list[str]:
    if case == "clean-live-workspace-scan":
        edges_file = case_dir / "edges.tsv"
        edges_file.write_text(base_edges, encoding="utf-8")
        targets_file = case_dir / "targets.tsv"
        targets_file.write_text(base_targets, encoding="utf-8")
        return [
            "--root",
            str(ROOT),
            "--edges-tsv",
            str(edges_file),
            "--scan-targets-tsv",
            str(targets_file),
        ]

    omit = {"unsafe-crates.toml"} if case == "missing-required-registry" else None
    use_live_ledger = case.startswith("fn3-freestanding-")
    edges_file, sites_file = copy_clean_fixture(
        case_dir, base_edges, omit=omit, live_ledger=use_live_ledger
    )
    reg = case_dir / "registries"
    extra_args: list[str] = []

    changes = {
        "wct-deferred": ("invariants", 'required_from = "G0"', 'required_from = "G1"'),
        "wct-owner": ("invariants", 'id = "FOS-INV-03"\nclass = "safety"\nowner = "NUC.01"',
                      'id = "FOS-INV-03"\nclass = "safety"\nowner = "NUC.02"'),
        "wct-checker": ("invariants", "Fault::Rights", f"Fault::{canary}"),
        "wct-swapped": ("invariants", "Fault::Rights", "Fault::Quiescence"),
        "wct-promoted": ("invariants", 'embedding = "Simulated"', 'embedding = "Native"'),
        "wct-wrong-probe": ("linux_abi", "graft.rs#proc_status", "graft.rs#proc_limits"),
        "fn3-unreviewed-boundary": ("unsafe-crates", 'package = "fos-frame-mm"', 'package = "fos-nucleus-vm"'),
        "fn3-sibling-admission": ("unsafe-crates", 'target_name = "fos_frame_mm"', 'target_name = "helper"'),
        "7nn-removed-model-link": ("proof_manifest", ', "FOS-INV-06"', ''),
        "7nn-forged-proof": ("proof_manifest", 'receipt_status = "pending"', 'receipt_status = "passed"'),
    }
    if case in ("wct-implemented-no-run", "wct-partial-no-run"):
        status = "implemented" if case == "wct-implemented-no-run" else "partial"
        # Real numbers on both ISAs and an observed Linux call. Neither the
        # host trace nor the candidate's own probe labels are a guest run.
        changes[case] = (
            "linux_abi", 'name = "getpid"\nstatus = "absent"',
            f'name = "getpid"\nstatus = "{status}"\ntier = 0\nhandler = "graft::getpid"\n'
            'x86_64_probe = "probe:getpid-x86_64"\naarch64_probe = "probe:getpid-aarch64"',
        )
    if case in changes:
        name, old, new = changes[case]
        path = reg / f"{name}.toml"
        original = path.read_text(encoding="utf-8")
        changed = original.replace(old, new, 1)
        if changed == original:
            raise RuntimeError(f"mutation did not apply: {case}")
        path.write_text(changed, encoding="utf-8")
    elif case == "7nn-no-edges":
        return ["--root", str(case_dir), "--unsafe-sites-tsv", str(sites_file)]
    elif case == "fn3-no-targets":
        return ["--root", str(case_dir), "--edges-tsv", str(edges_file)]
    elif case == "fn3-missing-source":
        targets = case_dir / "targets.tsv"
        targets.write_text("fos-frame-mm\tlib\tfos_frame_mm\tmissing.rs\n", encoding="utf-8")
        extra_args.extend(["--scan-targets-tsv", str(targets)])
    elif case == "7nn-empty-edges":
        edges_file.write_text("", encoding="utf-8")
    elif case == "wct-unsupported-fact":
        path = reg / "linux_abi.toml"
        with path.open("a", encoding="utf-8") as stream:
            stream.write('\n[[flags]]\ngroup = "probe"\nname = "fixture"\nx86_64_value = 1\n')
    elif case in ("clean-workspace", "repeat-clean-control", "missing-required-registry"):
        pass
    elif case == "wct-duplicate-id":
        path = reg / "invariants.toml"
        text = path.read_text(encoding="utf-8")
        dup = f"\n# canary {canary}\n[[invariants]]" + text.split("[[invariants]]", 2)[1]
        path.write_text(text + dup, encoding="utf-8")
    elif case == "wct-missing-referenced-invariant":
        path = reg / "invariants.toml"
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        out = []
        skip = False
        for line in lines:
            if line.strip() == "[[invariants]]":
                skip = False
            if 'id = "FOS-INV-04"' in line:
                if out and out[-1].strip() == "[[invariants]]":
                    out.pop()
                skip = True
                continue
            if not skip:
                out.append(line)
        path.write_text("".join(out), encoding="utf-8")
    elif case == "wct-invalid-stage":
        path = reg / "invariants.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('required_from = "G0"', 'required_from = "G9"', 1), encoding="utf-8")
    elif case == "wct-omitted-abi-source":
        path = reg / "linux_abi.toml"
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        out = [l for l in lines if 'aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_limits"' not in l]
        path.write_text("".join(out), encoding="utf-8")
    elif case == "wct-unsupported-abi-source":
        path = reg / "linux_abi.toml"
        text = path.read_text(encoding="utf-8")
        bad = f'aarch64 = "linux/arch/arm64/include/uapi/asm/unistd.h#{canary}"'
        replaced = text.replace(
            'aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_statm"',
            bad,
            1,
        )
        assert replaced != text, "mutation did not apply"
        path.write_text(replaced, encoding="utf-8")
    elif case in ("fn3-admitted-boundary-control", "fn3-duplicate-site"):
        ledger = reg / "unsafe_ledger.toml"
        ledger.write_text(ledger.read_text(encoding="utf-8") + ADMITTED_LEDGER_ROW, encoding="utf-8")
        sites_file.write_text(
            ADMITTED_SITE * (2 if case == "fn3-duplicate-site" else 1),
            encoding="utf-8",
        )
    elif case == "fn3-disallowed-target":
        sites_file.write_text(
            "fos-frame-api\tlib\tfos_frame_api\tcrates/frame/fos-frame-api/src/lib.rs\t17\tSITE-API-001\tmap_page\n",
            encoding="utf-8",
        )
    elif case == "fn3-missing-ledger-site":
        ledger = reg / "unsafe_ledger.toml"
        ledger.write_text(ledger.read_text(encoding="utf-8") + ADMITTED_LEDGER_ROW, encoding="utf-8")
        sites_file.write_text(
            ADMITTED_SITE
            + "fos-frame-mm\tlib\tfos_frame_mm\tcrates/frame/fos-frame-mm/src/lib.rs\t99\tSITE-MM-099\tunmap_page\n",
            encoding="utf-8",
        )
    elif case == "fn3-second-target-unlisted-unsafe":
        ledger = reg / "unsafe_ledger.toml"
        ledger.write_text(ledger.read_text(encoding="utf-8") + ADMITTED_LEDGER_ROW, encoding="utf-8")
        sites_file.write_text(
            ADMITTED_SITE
            + "fos-frame-mm\tbin\thelper\tcrates/frame/fos-frame-mm/src/bin/helper.rs\t12\tSITE-MM-012\tmain\n",
            encoding="utf-8",
        )
    elif case == "fn3-second-target-source-scan":
        helper_src = case_dir / "crates/frame/fos-frame-mm/src/bin/helper.rs"
        helper_src.parent.mkdir(parents=True)
        helper_src.write_text(
            f"// canary {canary}\nfn main() {{\n    unsafe {{ core::hint::unreachable_unchecked() }}\n}}\n",
            encoding="utf-8",
        )
        targets_file = case_dir / "targets.tsv"
        targets_file.write_text(
            "fos-frame-mm\tbin\thelper\tcrates/frame/fos-frame-mm/src/bin/helper.rs\n",
            encoding="utf-8",
        )
        extra_args.extend(["--scan-targets-tsv", str(targets_file)])
    elif case in COMPILED_CASES or case in ("fn3-site-without-id", "fn3-site-with-copied-id"):
        mm_src = case_dir / "crates/frame/fos-frame-mm/src/lib.rs"
        mm_src.parent.mkdir(parents=True)
        mm_src.write_text(COMPILED_MM_SOURCE.format(canary=canary), encoding="utf-8")
        if case == "fn3-site-without-id":
            replace_once(mm_src, "SITE-MM-002: ", "")
        elif case == "fn3-site-with-copied-id":
            replace_once(mm_src, "SITE-MM-002: ", "SITE-MM-001: ")
        ledger = reg / "unsafe_ledger.toml"
        rows = COMPILED_LEDGER_ROW_1
        if case != "fn3-omitted-compiled-unsafe-site":
            rows += COMPILED_LEDGER_ROW_2
        ledger.write_text(ledger.read_text(encoding="utf-8") + rows, encoding="utf-8")
        targets_file = case_dir / "targets.tsv"
        targets_file.write_text(
            "fos-frame-mm\tlib\tfos_frame_mm\tcrates/frame/fos-frame-mm/src/lib.rs\n",
            encoding="utf-8",
        )
        return [
            "--root",
            str(case_dir),
            "--edges-tsv",
            str(edges_file),
            "--scan-targets-tsv",
            str(targets_file),
        ]
    elif use_live_ledger:
        for rel_dir in (
            "crates/frame/fos-boot/src",
            "crates/frame/fos-frame-aarch64/src",
            "crates/frame/fos-frame-sync/src",
            "crates/frame/fos-frame-x86_64/src",
        ):
            shutil.copytree(ROOT / rel_dir, case_dir / rel_dir)
        ledger = reg / "unsafe_ledger.toml"
        text = ledger.read_text(encoding="utf-8")
        hw = case_dir / "crates/frame/fos-frame-x86_64/src/hw.rs"
        if case == "fn3-freestanding-inserted-line":
            hw.write_text(f"// {canary}\n" + hw.read_text(encoding="utf-8"), encoding="utf-8")
        elif case == "fn3-freestanding-moved-site":
            replace_once(hw, SITE_X86_028, "")
            moved = f"\n// {canary}\nfn moved_here() {{\n{SITE_X86_028}}}\n"
            hw.write_text(hw.read_text(encoding="utf-8") + moved, encoding="utf-8")
        elif case == "fn3-freestanding-dropped-site":
            marker = '\n[[sites]]\nid = "SITE-X86-028"\n'
            idx = text.index(marker)
            next_idx = text.find("\n[[sites]]", idx + len(marker))
            mutated = text[:idx] + (text[next_idx:] if next_idx != -1 else "\n")
            ledger.write_text(mutated, encoding="utf-8")
        else:
            orphan = (
                "\n[[sites]]\n"
                'id = "SITE-ARM-ORPHAN"\n'
                'package = "fos-frame-aarch64"\n'
                'target_kind = "lib"\n'
                'target_name = "fos_frame_aarch64"\n'
                'path = "crates/frame/fos-frame-aarch64/src/hw.rs"\n'
                'item = "nowhere"\n'
                'invariant = "FOS-INV-01"\n'
                f'safety_invariant = "orphan row control {canary}"\n'
                'evidence = "negative-control:orphan"\n'
                'fallback = "none"\n'
                'no_claim = "Synthetic orphan site"\n'
            )
            ledger.write_text(text + orphan, encoding="utf-8")
        targets_file = case_dir / "targets.tsv"
        targets_file.write_text(
            "fos-boot\tbin\tfos-boot\tcrates/frame/fos-boot/src/main.rs\n"
            "fos-frame-aarch64\tlib\tfos_frame_aarch64\tcrates/frame/fos-frame-aarch64/src/lib.rs\n"
            "fos-frame-sync\tlib\tfos_frame_sync\tcrates/frame/fos-frame-sync/src/lib.rs\n"
            "fos-frame-x86_64\tlib\tfos_frame_x86_64\tcrates/frame/fos-frame-x86_64/src/lib.rs\n",
            encoding="utf-8",
        )
        return [
            "--root",
            str(case_dir),
            "--edges-tsv",
            str(edges_file),
            "--scan-targets-tsv",
            str(targets_file),
        ]
    elif case == "fn3-forbidden-allowlist-facade":
        allow = reg / "unsafe-crates.toml"
        row = (
            "\n[[crates]]\n"
            'package = "fos-frame-api"\n'
            'target_kind = "lib"\n'
            'target_name = "fos_frame_api"\n'
            'category = "privileged"\n'
            f'reason = "forbidden facade attempt {canary}"\n'
        )
        allow.write_text(allow.read_text(encoding="utf-8") + row, encoding="utf-8")
    elif case == "7nn-valid-graft-cap-control":
        edges_file.write_text(
            edges_file.read_text(encoding="utf-8") + "fos-graft-core\tfos-nucleus-cap-api\tnormal\n",
            encoding="utf-8",
        )
    elif case == "7nn-shipped-to-lab-edge":
        edges_file.write_text(
            edges_file.read_text(encoding="utf-8") + "fos-seam-hosted\tfos-lab\tnormal\n",
            encoding="utf-8",
        )
    elif case == "7nn-graft-to-nucleus-internal":
        edges_file.write_text(
            edges_file.read_text(encoding="utf-8")
            + "fos-graft-core\tfos-nucleus-cap-api\tnormal\n"
            + "fos-graft-core\tfos-nucleus-object\tnormal\n",
            encoding="utf-8",
        )
    elif case == "7nn-missing-model-subject":
        path = reg / "proof_manifest.toml"
        text = path.read_text(encoding="utf-8")
        marker = '\n[[models]]\nid = "M2"'
        cut = text.index(marker)
        nxt = text.find("\n[[models]]", cut + len(marker))
        path.write_text(text[:cut] + (text[nxt:] if nxt != -1 else "\n"), encoding="utf-8")
    elif case == "7nn-missing-model-owner-m1":
        path = reg / "proof_manifest.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('owner = "NUC.02"', 'owner = ""', 1), encoding="utf-8")
    elif case == "7nn-missing-model-owner-m2":
        path = reg / "proof_manifest.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('owner = "NUC.01"', 'owner = ""', 1), encoding="utf-8")
    elif case == "7nn-late-gate-receipt":
        path = reg / "proof_manifest.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('receipt_gate = "G0"', 'receipt_gate = "G1"', 1), encoding="utf-8")
    elif case == "g1-invariants-gate-g0-unchanged":
        return ["--root", str(ROOT), "--gate", "G0"]
    elif case == "g1-invariants-gate-did-not-run-missing":
        return ["--root", str(ROOT), "--gate", "G1"]
    elif case in (
        "g1-invariants-dropped-row",
        "g1-invariants-wrong-gate",
        "g1-invariants-renamed-checker",
        "g1-invariants-seeded-violation-passed-not-live",
    ):
        path = reg / "invariants.toml"
        text = path.read_text(encoding="utf-8")
        if case == "g1-invariants-dropped-row":
            marker = '\n[[invariants]]\nid = "FOS-INV-19"'
            cut = text.index(marker)
            nxt = text.find("\n[[invariants]]", cut + len(marker))
            mutated = text[:cut] + (text[nxt:] if nxt != -1 else "\n")
        elif case == "g1-invariants-wrong-gate":
            mutated = text.replace(
                'id = "FOS-INV-19"\nclass = "safety"\nowner = "NUC.13"\nextended_by = []\nrequired_from = "G1"',
                'id = "FOS-INV-19"\nclass = "safety"\nowner = "NUC.13"\nextended_by = []\nrequired_from = "G2"',
                1,
            )
        elif case == "g1-invariants-renamed-checker":
            mutated = text.replace(
                "CxManager::verify_attribution_completeness",
                f"CxManager::verify_renamed_{canary}",
                1,
            )
        else:
            mutated = text.replace(
                'seeded_violation = "scripts/test_nuc13_e2e.py#nuc13-negative-controls"\nseeded_violation_pass = false',
                'seeded_violation = "scripts/test_nuc13_e2e.py#nuc13-negative-controls"\nseeded_violation_pass = true',
                1,
            )
        if mutated == text:
            raise RuntimeError(f"mutation did not apply: {case}")
        path.write_text(mutated, encoding="utf-8")
        return [
            "--root",
            str(case_dir),
            "--source-root",
            str(ROOT),
            "--plan",
            str(ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"),
            "--gate",
            "G1",
        ]
    elif case == "g1-scripts-disposition-clean":
        return [
            "--root",
            str(ROOT),
            "--check-scripts",
            "--as-of-date",
            "2026-12-22",
        ]
    elif case == "g1-scripts-planted-unreferenced":
        shutil.copy2(
            ROOT / "registries" / "script_dispositions.toml",
            reg / "script_dispositions.toml",
        )
        sdir = case_dir / "scripts"
        sdir.mkdir(parents=True)
        for p in sorted((ROOT / "scripts").iterdir()):
            if p.is_file() and p.suffix in (".py", ".sh"):
                shutil.copy2(p, sdir / p.name)
        (sdir / "check_aaa_planted_orphan.py").write_text(
            f"# planted orphan canary {canary}\nprint('orphan')\n",
            encoding="utf-8",
        )
        return [
            "--root",
            str(case_dir),
            "--crates-root",
            str(ROOT / "crates"),
            "--check-scripts",
            "--as-of-date",
            "2026-12-21",
        ]
    elif case == "g1-scripts-comment-only-not-reachable":
        sdir = case_dir / "scripts"
        sdir.mkdir(parents=True)
        (sdir / "landing_gate.py").write_text(
            f"# canary {canary}\n# scripts/test_comment_only.py\n",
            encoding="utf-8",
        )
        (sdir / "test_comment_only.py").write_text("print('never reached')\n", encoding="utf-8")
        (reg / "script_dispositions.toml").write_text(
            'schema = 1\n\n[[scripts]]\npath = "scripts/test_comment_only.py"\n'
            'disposition = "gated"\nowner = "GOV.05"\nentry = "scripts/landing_gate.py"\n',
            encoding="utf-8",
        )
        return [
            "--root",
            str(case_dir),
            "--check-scripts",
            "--as-of-date",
            "2026-12-21",
        ]
    elif case == "g1-scripts-scheduled-overdue-did-not-run":
        sdir = case_dir / "scripts"
        sdir.mkdir(parents=True)
        (sdir / "test_overdue_fixture.py").write_text(
            f"# canary {canary}\nprint('scheduled')\n",
            encoding="utf-8",
        )
        (reg / "script_dispositions.toml").write_text(
            'schema = 1\n\n[[scripts]]\npath = "scripts/test_overdue_fixture.py"\n'
            'disposition = "scheduled"\nowner = "LAB.10"\ncadence_days = 7\n'
            'last_pass_commit = "0000000000000000000000000000000000000001"\n'
            'last_pass_date = "2026-12-01"\nreason = "Overdue control."\n',
            encoding="utf-8",
        )
        return [
            "--root",
            str(case_dir),
            "--check-scripts",
            "--as-of-date",
            "2026-12-21",
        ]
    else:
        raise ValueError(f"unhandled case {case}")

    return [
        "--root",
        str(case_dir),
        "--edges-tsv",
        str(edges_file),
        "--unsafe-sites-tsv",
        str(sites_file),
        *extra_args,
    ]


def tree_identity() -> str:
    env_src = os.getenv("RCH_BUILD_SOURCE")
    if env_src:
        return env_src
    hasher = hashlib.sha256()
    for name in REGISTRIES:
        hasher.update(name.encode())
        hasher.update(b"\0")
        hasher.update((ROOT / "registries" / name).read_bytes())
        hasher.update(b"\0")
    return "registries:" + hasher.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.02 integrated E2E verifier (fos-r32)")
    parser.add_argument("--bin", dest="binary", type=Path, required=True, help="Path to registry-check binary")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        print(json.dumps(dict(status="unavailable", error="registry-check binary not found")), file=sys.stderr)
        return 2

    tree = tree_identity()
    base_edges = live_edges()
    base_targets = live_targets()
    raw_run = os.getenv("FOS_GOV02_RUN")
    run_id = str(uuid.UUID(raw_run)) if raw_run else str(uuid.uuid4())
    # A run-bound synthetic sentinel keeps each campaign's single-defect copies replayable.
    canary = hashlib.sha256(run_id.encode()).hexdigest()
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov02-e2e-", dir=scratch_base))
    compile_root = work_dir / "_compiled"
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_gov02_e2e.py --bin target/debug/registry-check"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path.name}", flush=True)

    failed: list[str] = []
    seen: set[str] = set()
    with events_path.open("x", encoding="utf-8") as events:
        for step, (case, (expected_rc, required_tokens)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            case_dir = work_dir / case
            case_dir.mkdir()
            cli_args = prepare_case(case, case_dir, base_edges, base_targets, canary)
            fixture_digest = sha_tree(case_dir)
            compiled = False
            if case in COMPILED_CASES:
                compiled = compile_fixture(case_dir, compile_root / case)
            proc = subprocess.run([str(binary), *cli_args], capture_output=True, text=True, timeout=60)
            combined = proc.stdout + proc.stderr
            leaked_canary = canary in combined
            allowed_statuses = (
                ("passed",),
                ("failed",),
                ("unavailable", "did-not-run"),
            )[expected_rc]
            tokens_ok = (len(combined.splitlines()) == 1
                         and any(combined.startswith(f"registry-check status={s} ") for s in allowed_statuses)
                         and set(required_tokens) <= set(combined.split())
                         and bool(proc.stdout) == (expected_rc == 0))
            compile_ok = compiled if case in COMPILED_CASES else not compiled
            matched = (proc.returncode == expected_rc) and tokens_ok and compile_ok and not leaked_canary
            if not matched:
                failed.append(case)
            if case in seen:
                raise RuntimeError(f"duplicate case execution: {case}")
            seen.add(case)
            safe_diag = combined.strip() if matched else "<unexpected diagnostic withheld>"
            event = {
                "run": run_id,
                "attempt": work_dir.name,
                "case": case,
                "step": step,
                "tree": tree,
                "target": "registry-check",
                "embedding": "Static",
                "fixture": fixture_digest,
                "compiled": compiled,
                "expected": expected_rc,
                "observed": proc.returncode,
                "reason": ",".join(required_tokens),
                "diagnostic": safe_diag,
                "leaked_canary": leaked_canary,
                "matched": matched,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "first_divergence": failed[0] if failed else None,
                "replay_cmd": replay_cmd,
            }
            print(json.dumps(event, sort_keys=True), file=events, flush=True)
            print("row=gov02 " + json.dumps(event, sort_keys=True, separators=(",", ":")), flush=True)
            print(
                f"step={step:02d} case={case} expected={expected_rc} observed={proc.returncode} "
                f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                flush=True,
            )

    missing = sorted(set(CASES) - seen)
    summary = {
        "run": run_id,
        "attempt": work_dir.name,
        "tree": tree,
        "embedding": "Static",
        "expected": len(CASES),
        "passed": len(seen) - len(failed),
        "failed": failed,
        "unrun": missing,
        "duplicates": [],
        "foreign": [],
        "events": events_path.name,
        "replay_cmd": replay_cmd,
    }
    print("row=gov02-summary " + json.dumps(summary, sort_keys=True), flush=True)
    return 1 if failed else 2 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
