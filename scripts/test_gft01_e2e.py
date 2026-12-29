"""GFT.01 integrated unit + end-to-end verification script (fos-2zrp / fos-iltoj).

Joins the linked GFT.01 G0 unit rows (`fos-bju3` and `fos-sa9y`) with passing controls,
dual-architecture Rust compilation (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`),
live Rust execution of the generated decoders / Tier 4 refusals / LAB.09 fuzz descriptors /
Appendix B coverage tables / §14.2 Nucleus interface requirements, `FOS-INV-10` dependency-edge
enforcement (accepting `fos-graft-core -> fos-nucleus-cap-api` and rejecting a seeded
`fos-graft-core -> fos-nucleus-object` edge), clean-room consumer checks, and clean-fixture replay.

Prerequisites:
  - Python 3.11+, Git, rustc (from pinned `rust-toolchain.toml`) with
    `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` targets installed
  - Optional: `--registry-check-bin <path>` to also drive the compiled `registry-check` binary
    for the `FOS-INV-10` edge gate (falls back to running `registry-check` from `target/debug`
    if present, or `rustc --test` on `registry-check` source for host-independent edge proof)

Invocation:
  python3 -IB scripts/test_gft01_e2e.py          # scripted 12-case integrated E2E run
  python3 -IB scripts/test_gft01_e2e.py --unit   # focused unit controls for GFT.01 rows

Clean setup & teardown:
  Copies fixture registries into an isolated scratch directory under `$BIG_SCRATCH` (or system
  temp), never modifying repository files. Retains `events.jsonl` keyed by `run`, `attempt`,
  `case`, and ordered `step`, redacts sensitive canaries, reconciles every frozen case against
  terminal events, and exits 0 only when all 12 cases execute and match (1 on failure, 2 on unrun).
"""
import argparse
import copy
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_linux_abi as gen
import g0_spec_evidence as g0_spec
import test_graft_spec as graft_spec
from landing_gate import reconcile_static_events, scenario_tree


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts/gen_linux_abi.py"
RUST_TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}

# Frozen integrated case inventory for fos-2zrp / fos-iltoj:
# case_id -> (expected_rc, reason_tokens)
CASES: dict[str, tuple[int, tuple[str, ...]]] = {
    "gft01-clean-live-generate-and-compile": (0, ("generate_both_arches", "compile_both_targets")),
    "gft01-consumer-sync-and-no-bypass": (0, ("consumer_sync", "zero_bypasses")),
    "gft01-bju3-untraceable-layout-offset": (1, ("fos-bju3", "UntraceableLayout")),
    "gft01-bju3-cross-isa-probe-source": (1, ("fos-bju3", "UnsupportedAbiSource")),
    "gft01-sa9y-omit-arm-number": (1, ("fos-sa9y", "MissingSyscallNumber")),
    "gft01-sa9y-mutate-arm-census-number": (1, ("fos-sa9y", "UntraceableCensus")),
    "gft01-sa9y-duplicate-syscall-number": (1, ("fos-sa9y", "DuplicateOrWrongSyscallNumber")),
    "gft01-sa9y-tier-boundary-and-args": (1, ("fos-sa9y", "InvalidTier", "InvalidArgs")),
    "gft01-sa9y-runtime-decoder-and-coverage": (0, ("fos-sa9y", "decode_after_filter", "coverage_and_reqs")),
    "gft01-inv10-forbidden-graft-edge": (1, ("FOS-INV-10", "ForbiddenCargoEdge")),
    "gft01-spec-and-clean-room-procedure": (0, ("graft_spec", "clean_room_32_7")),
    "gft01-repeat-clean-fixture": (0, ("clean_repeat", "byte_identical_digests")),
}

RUNTIME_HARNESS_RS = r'''
#![forbid(unsafe_code)]
extern crate fos_gft01_host_x86_64 as x86;
extern crate fos_gft01_host_aarch64 as arm;

fn main() {
    // 1. Per-ISA dispatch counts and number-space divergence.
    assert_eq!(x86::SYSCALLS.len(), 379);
    assert_eq!(arm::SYSCALLS.len(), 379);
    assert_eq!(x86::FUZZ_DESCRIPTIONS.len(), 379);
    assert_eq!(arm::FUZZ_DESCRIPTIONS.len(), 322);
    assert_eq!(x86::SYS_READ, 0);
    assert_eq!(arm::SYS_READ, 63);
    assert_eq!(x86::SYS_OPENAT, 257);
    assert_eq!(arm::SYS_OPENAT, 56);

    // 2. Tier 4 permanent refusals (Appendix B.3): EPERM vs ENOSYS, plus x86_64-only iopl.
    match x86::decode_after_filter(x86::SYS_BPF, [5, 0x1000, 64, 0, 0, 0]) {
        x86::DecodeOutcome::Refused { entry, errno, argc, args } => {
            assert_eq!(entry.name, "bpf");
            assert_eq!(entry.tier, Some(4));
            assert_eq!(errno, "EPERM");
            assert_eq!(argc, 3);
            assert_eq!(args[0], Some(x86::DecodedArg::Cmd(5)));
            assert_eq!(args[1], Some(x86::DecodedArg::Ptr(0x1000)));
            assert_eq!(args[2], Some(x86::DecodedArg::Size(64)));
            assert_eq!(args[3], None);
        }
        other => panic!("expected x86 bpf Refused, got {other:?}"),
    }
    match arm::decode_after_filter(arm::SYS_BPF, [5, 0x2000, 32, 0, 0, 0]) {
        arm::DecodeOutcome::Refused { entry, errno, argc, args } => {
            assert_eq!(entry.name, "bpf");
            assert_eq!(entry.tier, Some(4));
            assert_eq!(errno, "EPERM");
            assert_eq!(argc, 3);
            assert_eq!(args[0], Some(arm::DecodedArg::Cmd(5)));
            assert_eq!(args[1], Some(arm::DecodedArg::Ptr(0x2000)));
            assert_eq!(args[2], Some(arm::DecodedArg::Size(32)));
        }
        other => panic!("expected arm bpf Refused, got {other:?}"),
    }
    match arm::decode_after_filter(arm::SYS_INIT_MODULE, [0x3000, 128, 0x4000, 0, 0, 0]) {
        arm::DecodeOutcome::Refused { entry, errno, argc, .. } => {
            assert_eq!(entry.name, "init_module");
            assert_eq!(errno, "ENOSYS");
            assert_eq!(argc, 3);
        }
        other => panic!("expected arm init_module Refused, got {other:?}"),
    }
    match x86::decode_after_filter(x86::SYS_IOPL, [3, 0, 0, 0, 0, 0]) {
        x86::DecodeOutcome::Refused { entry, errno, argc, args } => {
            assert_eq!(entry.name, "iopl");
            assert_eq!(errno, "EPERM");
            assert_eq!(argc, 1);
            assert_eq!(args[0], Some(x86::DecodedArg::Int(3)));
        }
        other => panic!("expected x86 iopl Refused, got {other:?}"),
    }
    let arm_iopl = arm::SYSCALLS.iter().find(|e| e.name == "iopl").expect("iopl row on aarch64");
    assert_eq!(arm_iopl.number, None);
    assert_eq!(arm_iopl.tier, Some(4));
    assert_eq!(arm_iopl.refusal_errno, Some("EPERM"));

    // 3. Registered absent call decodes typed arguments and preserves Absent status (no G0 credit).
    match arm::decode_after_filter(arm::SYS_OPENAT, [(-100i32) as u64, 0x5000, 0x80000, 0o644, 0, 0]) {
        arm::DecodeOutcome::Absent { entry, argc, args } => {
            assert_eq!(entry.name, "openat");
            assert_eq!(entry.tier, None);
            assert_eq!(entry.target_tier, Some(0));
            assert_eq!(argc, 4);
            assert_eq!(args[0], Some(arm::DecodedArg::DirFd(-100)));
            assert_eq!(args[1], Some(arm::DecodedArg::CStr(0x5000)));
            assert_eq!(args[2], Some(arm::DecodedArg::Flags(0x80000)));
            assert_eq!(args[3], Some(arm::DecodedArg::Mode(0o644)));
            assert_eq!(args[4], None);
        }
        other => panic!("expected arm openat Absent, got {other:?}"),
    }

    // 4. Unregistered syscall number -> Unknown (distinct from Absent and Refused).
    assert_eq!(
        x86::decode_after_filter(99_999, [0; 6]),
        x86::DecodeOutcome::Unknown { number: 99_999 }
    );
    assert_eq!(
        arm::decode_after_filter(99_999, [0; 6]),
        arm::DecodeOutcome::Unknown { number: 99_999 }
    );

    // 5. Coverage tables reconcile cleanly across all 379 rows and 30 groups.
    let x86_total: usize = x86::COVERAGE_TIERS.iter().map(|r| r.total_registered).sum();
    let x86_present: usize = x86::COVERAGE_TIERS.iter().map(|r| r.present_on_isa).sum();
    let arm_present: usize = arm::COVERAGE_TIERS.iter().map(|r| r.present_on_isa).sum();
    let x86_refused: usize = x86::COVERAGE_TIERS.iter().map(|r| r.refused).sum();
    let x86_absent: usize = x86::COVERAGE_TIERS.iter().map(|r| r.absent).sum();
    let x86_impl: usize = x86::COVERAGE_TIERS.iter().map(|r| r.implemented).sum();
    assert_eq!(x86_total, 379);
    assert_eq!(x86_present, 379);
    assert_eq!(arm_present, 322);
    assert_eq!(x86_refused, 21);
    assert_eq!(x86_absent, 358);
    assert_eq!(x86_impl, 0);
    assert_eq!(x86::COVERAGE_GROUPS.len(), 30);
    assert_eq!(arm::COVERAGE_GROUPS.len(), 30);

    // 6. All 12 §14.2 Nucleus interface requirements reference valid registered groups.
    assert_eq!(x86::NUCLEUS_INTERFACE_REQUIREMENTS.len(), 12);
    assert_eq!(arm::NUCLEUS_INTERFACE_REQUIREMENTS.len(), 12);
    for req in x86::NUCLEUS_INTERFACE_REQUIREMENTS {
        assert!(!req.groups.is_empty());
        for &g in req.groups {
            assert!(
                x86::COVERAGE_GROUPS.iter().any(|cg| cg.group == g),
                "unknown group {g} in {}",
                req.id
            );
        }
    }
    println!(
        "gft01-runtime status=passed x86_present={} arm_present={} refused={} absent={} reqs={}",
        x86_present, arm_present, x86_refused, x86_absent, x86::NUCLEUS_INTERFACE_REQUIREMENTS.len()
    );
}
'''


def sha_tree(directory: Path) -> str:
    hasher = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink forbidden in fixture tree: {path}")
        if not path.is_file():
            continue
        rel = path.relative_to(directory).as_posix()
        hasher.update(rel.encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def _dir_has_files(directory: Path) -> bool:
    return directory.exists() and any(directory.rglob("*"))


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        out = _coerce_text(exc.stdout)
        err = _coerce_text(exc.stderr)
        note = f"command timed out after {timeout}s"
        err = f"{err}\n{note}".strip() if err else note
        return subprocess.CompletedProcess(cmd, -1, out, err)
    except OSError as exc:
        return subprocess.CompletedProcess(cmd, -1, "", f"failed to execute command: {exc}")


def _require_mutation(mutated: str, original: str, label: str) -> None:
    if mutated == original:
        raise RuntimeError(f"mutation anchor did not match for {label}")


def compile_generated_target(out_dir: Path, arch: str, build_dir: Path) -> tuple[bool, str]:
    triple = RUST_TARGETS.get(arch)
    if triple is None:
        return False, f"unsupported target {arch}"
    src = out_dir / f"{arch}.rs"
    if not src.is_file():
        return False, f"missing {arch}.rs"
    out_rlib = build_dir / f"libfos_gft01_{arch}.rlib"
    proc = _run_cmd(
        [
            "rustc", "--edition", "2024", "--target", triple, "--crate-type", "lib",
            "--crate-name", f"fos_gft01_{arch}", "-D", "warnings", str(src), "-o", str(out_rlib),
        ],
        cwd=ROOT,
        env={**os.environ, "TMPDIR": str(build_dir)},
        timeout=60,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else ""
        suffix = f" ({detail})" if "timed out" in detail or "failed to execute" in detail else ""
        return False, f"rustc({triple}) rc={proc.returncode}{suffix}"
    return True, f"compiled {arch}.rs ({triple})"


def run_generator(reg_path: Path, out_dir: Path, target: str = "both") -> subprocess.CompletedProcess[str]:
    return _run_cmd(
        [
            sys.executable, "-IB", str(GENERATOR),
            "--registry", str(reg_path),
            "--out-dir", str(out_dir),
            "--target", target,
            "--check-agents", str(ROOT / "AGENTS.md"),
        ],
        cwd=ROOT,
        timeout=60,
    )


def build_or_find_registry_check(explicit_bin: Path | None, build_dir: Path) -> Path:
    """Return a runnable host `registry-check` binary (explicit or fresh std-only rustc build)."""
    if explicit_bin is not None:
        resolved = explicit_bin.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"missing --registry-check-bin {explicit_bin}")
        if not os.access(resolved, os.X_OK):
            raise PermissionError(f"non-executable --registry-check-bin {explicit_bin}")
        return resolved
    # Always build natively for the current host (`registry-check` is std-only, <1s) so a foreign
    # ELF binary left in target/debug from remote RCH builds is never executed by mistake.
    rlib = build_dir / "libregistry_check.rlib"
    bin_path = build_dir / "registry-check"
    rc_dir = ROOT / "crates/tools/registry-check/src"
    build_env = {**os.environ, "TMPDIR": str(build_dir)}
    p_lib = _run_cmd(
        [
            "rustc", "--edition", "2024", "--crate-type", "lib", "--crate-name", "registry_check",
            "-D", "warnings", str(rc_dir / "lib.rs"), "-o", str(rlib),
        ],
        cwd=ROOT,
        env=build_env,
        timeout=60,
    )
    if p_lib.returncode != 0:
        raise RuntimeError(f"failed to compile registry_check lib: {p_lib.stderr.splitlines()[:4]}")
    p_bin = _run_cmd(
        [
            "rustc", "--edition", "2024", "--crate-type", "bin", "--crate-name", "registry_check_bin",
            "-D", "warnings", "--extern", f"registry_check={rlib}",
            str(rc_dir / "main.rs"), "-o", str(bin_path),
        ],
        cwd=ROOT,
        env=build_env,
        timeout=60,
    )
    if p_bin.returncode != 0:
        raise RuntimeError(f"failed to compile registry-check bin: {p_bin.stderr.splitlines()[:4]}")
    return bin_path


def copy_clean_registry_sandbox(dst_root: Path) -> None:
    reg_dir = dst_root / "registries"
    reg_dir.mkdir(parents=True, exist_ok=True)
    for name in (
        "invariants.toml",
        "unsafe-crates.toml",
        "unsafe_ledger.toml",
        "proof_manifest.toml",
        "linux_abi.toml",
        "linux_abi_observations.json",
        "linux_abi_layouts.json",
        "linux_abi_constants.json",
        "linux_abi_census.json",
    ):
        shutil.copy2(ROOT / "registries" / name, reg_dir / name)
    # Empty ledger matches empty sites.tsv so edge gate tests isolate FOS-INV-10 cleanly.
    ledger = reg_dir / "unsafe_ledger.toml"
    header = ledger.read_text(encoding="utf-8").split("\n[[sites]]")[0]
    ledger.write_text(header.rstrip("\n") + "\n", encoding="utf-8")


class Gft01UnitControls(unittest.TestCase):
    """Focused unit controls mapping directly to fos-bju3 and fos-sa9y rows."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows, cls.digest = gen.load_toml_strict(ROOT / "registries/linux_abi.toml")

    def test_bju3_untraceable_offset_rejected_until_isa_and_source_agree(self) -> None:
        bad = copy.deepcopy(self.rows)
        st_mode = next(r for r in bad["layouts"] if r["name"] == "stat" and r["field"] == "st_mode")
        st_mode["aarch64_offset"] = st_mode["x86_64_offset"]
        with self.assertRaisesRegex(gen.ValidationError, "layouts.stat.st_mode .*UntraceableLayout"):
            gen.validate_and_extract(bad, "aarch64")
        # x86_64 remains unaffected until its own row is disturbed.
        self.assertEqual(len(gen.validate_and_extract(bad, "x86_64")["layouts"]), 56)

    def test_sa9y_omit_arm_number_fails_coverage_even_when_x86_passes(self) -> None:
        bad = copy.deepcopy(self.rows)
        row = next(r for r in bad["syscalls"] if r["name"] == "getpid")
        del row["aarch64_nr"]
        self.assertEqual(len(gen.validate_and_extract(bad, "x86_64")["syscalls"]), 379)
        with self.assertRaisesRegex(gen.ValidationError, "syscalls.getpid .*MissingSyscallNumber"):
            gen.validate_and_extract(bad, "aarch64")

    def test_sa9y_refusal_vs_absent_vs_unknown_and_interface_reqs(self) -> None:
        x86 = gen.validate_and_extract(self.rows, "x86_64")
        arm = gen.validate_and_extract(self.rows, "aarch64")
        self.assertEqual(sum(1 for r in x86["syscalls"] if r[3] is not None), 379)
        self.assertEqual(sum(1 for r in arm["syscalls"] if r[3] is not None), 322)
        self.assertEqual(sum(1 for r in x86["syscalls"] if r[2] == "refused"), 21)
        self.assertEqual(sum(1 for r in x86["syscalls"] if r[2] == "absent"), 358)
        self.assertEqual(len(gen.NUCLEUS_INTERFACE_REQUIREMENTS), 12)

    def test_compile_timeout_mutation_and_canary_fail_closed(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="fos-gft01-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            out_dir = Path(td) / "gen"
            build_dir = Path(td) / "build"
            out_dir.mkdir()
            build_dir.mkdir()
            (out_dir / "x86_64.rs").write_text("#![no_std]\n", encoding="utf-8")

            # Positive control: _run_cmd success and _require_mutation on changed text.
            with mock.patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess(["rustc"], 0, "", "")
            ):
                ok, note = compile_generated_target(out_dir, "x86_64", build_dir)
            self.assertTrue(ok)
            self.assertIn("compiled x86_64.rs", note)
            _require_mutation("changed", "original", "sample")

            # Planted-negative controls: timeout preserves partial canary output; OSError fails closed.
            with mock.patch.object(
                subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["rustc"], timeout=60, output=b"line1\nCANARY_G1", stderr=b""),
            ):
                res = _run_cmd(["rustc"], timeout=60)
            self.assertEqual(res.returncode, -1)
            self.assertIn("CANARY_G1", res.stdout)
            self.assertIn("timed out", res.stderr)

            with mock.patch.object(subprocess, "run", side_effect=OSError("missing rustc")):
                ok_os, note_os = compile_generated_target(out_dir, "x86_64", build_dir)
            self.assertFalse(ok_os)
            self.assertIn("failed to execute", note_os)

            with self.assertRaises(RuntimeError):
                _require_mutation("same", "same", "noop")

            ok_arch, note_arch = compile_generated_target(out_dir, "riscv64", build_dir)
            self.assertFalse(ok_arch)
            self.assertIn("unsupported target riscv64", note_arch)

            non_exec = Path(td) / "not_executable"
            non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
            non_exec.chmod(0o644)
            with self.assertRaises(PermissionError):
                build_or_find_registry_check(non_exec, build_dir)

            sym_dir = Path(td) / "sym_tree"
            sym_dir.mkdir()
            (sym_dir / "escape").symlink_to(out_dir / "x86_64.rs")
            with self.assertRaises(ValueError):
                sha_tree(sym_dir)
            self.assertTrue(_dir_has_files(out_dir))
            self.assertFalse(_dir_has_files(Path(td) / "no_dir"))

            # Reconciler agrees with first_divergence == failed[0] on a failed row.
            ev_path = Path(td) / "events.jsonl"
            case_name = next(iter(CASES))
            exp_rc, tokens = CASES[case_name]
            ev_path.write_text(
                json.dumps({
                    "run": "r1",
                    "attempt": Path(td).name,
                    "tree": "t1",
                    "case": case_name,
                    "step": 1,
                    "target": "gft01",
                    "embedding": "Static",
                    "fixture": "a" * 64,
                    "expected": exp_rc,
                    "observed": 1,
                    "reason": ",".join(tokens),
                    "matched": False,
                    "leaked_canary": False,
                    "elapsed_ms": 1,
                    "first_divergence": case_name,
                    "replay_cmd": "python3 -IB scripts/test_gft01_e2e.py",
                }) + "\n",
                encoding="utf-8",
            )
            rec_failed, rec_missing = reconcile_static_events(ev_path, {case_name: CASES[case_name]}, "r1", "t1", "gft01")
            self.assertEqual(rec_failed, [case_name])
            self.assertEqual(rec_missing, [])


def run_e2e(registry_check_bin: Path | None) -> int:
    if not GENERATOR.is_file():
        print(json.dumps(dict(status="unavailable", error="scripts/gen_linux_abi.py missing")), file=sys.stderr)
        return 2

    tree = scenario_tree(
        "scripts/test_gft01_e2e.py",
        "scripts/gen_linux_abi.py",
        "scripts/test_graft_spec.py",
        "scripts/probe_linux_abi.py",
        "scripts/probe_linux_layouts.py",
        "scripts/probe_linux_stat_raw.c",
        "scripts/probe_linux_constants.py",
        "scripts/probe_linux_census.py",
        "registries/linux_abi.toml",
        "registries/linux_abi_observations.json",
        "registries/linux_abi_layouts.json",
        "registries/linux_abi_constants.json",
        "registries/linux_abi_census.json",
        "docs/spec/graft.md",
        "AGENTS.md",
        "rust-toolchain.toml",
    )
    run_id = str(uuid.uuid4())
    canary = uuid.uuid4().hex
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gft01-e2e-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_gft01_e2e.py"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path}", flush=True)

    with tempfile.TemporaryDirectory(
        prefix="fos-gft01-build-", dir=os.getenv("RCH_TARGET_BASE") or scratch_base
    ) as build_dir_str:
        build_dir = Path(build_dir_str)
        try:
            rc_bin = build_or_find_registry_check(registry_check_bin, build_dir)
        except (OSError, RuntimeError) as exc:
            print(json.dumps(dict(status="unavailable", error=str(exc))), file=sys.stderr)
            return 2

        live_toml = (ROOT / "registries/linux_abi.toml").read_text(encoding="utf-8")
        first_clean_digests: dict[str, str] = {}
        failed: list[str] = []
        seen: set[str] = set()

        with events_path.open("x", encoding="utf-8") as events:
            for step, (case, (expected_rc, desc)) in enumerate(CASES.items(), 1):
                started = time.monotonic()
                case_dir = work_dir / case
                out_dir = case_dir / "gen"
                case_dir.mkdir()
                reg_path = case_dir / "linux_abi.toml"
                observed_rc = 2
                diag = ""
                raw_output = ""
                case_divergence: str | None = None
                compiled: list[str] = []

                if case in ("gft01-clean-live-generate-and-compile", "gft01-repeat-clean-fixture"):
                    reg_path.write_text(live_toml, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    proc = run_generator(reg_path, out_dir, "both")
                    raw_output = proc.stdout + proc.stderr
                    observed_rc = proc.returncode
                    notes = []
                    if proc.returncode == 0:
                        for arch in ("x86_64", "aarch64"):
                            ok, note = compile_generated_target(out_dir, arch, build_dir)
                            notes.append(note)
                            if ok:
                                compiled.append(arch)
                            else:
                                observed_rc = 1
                                case_divergence = case_divergence or note
                        if observed_rc == 0:
                            digests = {
                                arch: hashlib.sha256((out_dir / f"{arch}.rs").read_bytes()).hexdigest()
                                for arch in ("x86_64", "aarch64")
                            }
                            if case == "gft01-clean-live-generate-and-compile":
                                first_clean_digests = digests
                            elif digests != first_clean_digests:
                                observed_rc = 1
                                case_divergence = "repeat_digest_mismatch"
                    else:
                        err_lines = (proc.stderr or proc.stdout).strip().splitlines()
                        case_divergence = err_lines[0] if err_lines else f"generator_rc={proc.returncode}"
                    first_line = raw_output.strip().splitlines()[0] if raw_output.strip() else ""
                    diag = f"{first_line} [{', '.join(notes)}]"

                elif case == "gft01-consumer-sync-and-no-bypass":
                    reg_path.write_text(live_toml, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    try:
                        rows, digest = gen.load_toml_strict(ROOT / "registries/linux_abi.toml")
                        extracted = {isa: gen.validate_and_extract(rows, isa) for isa in ("x86_64", "aarch64")}
                        expected_consumer = gen.render_consumer_module(extracted, digest)
                        actual_consumer = graft_spec.CONSUMER.read_text(encoding="utf-8")
                        tier0_hits = graft_spec.consumer_bypasses(graft_spec.TIER0.read_text(encoding="utf-8"))
                        boot_hits = graft_spec.boot_consumer_bypasses()
                        if actual_consumer != expected_consumer:
                            observed_rc = 1
                            case_divergence = "consumer_module_stale"
                            diag = "consumer_module_stale"
                        elif tier0_hits or boot_hits:
                            observed_rc = 1
                            case_divergence = (tier0_hits + boot_hits)[0]
                            diag = f"bypasses={tier0_hits + boot_hits}"
                        else:
                            graft_spec.check_consumer(actual_consumer, rows)
                            observed_rc = 0
                            diag = f"consumer_sha256={hashlib.sha256(actual_consumer.encode()).hexdigest()[:16]} tier0_bypasses=0 boot_bypasses=0"
                    except (gen.ValidationError, ValueError, OSError) as exc:
                        observed_rc = 1
                        case_divergence = f"consumer_check_failed:{exc}"
                        diag = str(exc)

                elif case == "gft01-bju3-untraceable-layout-offset":
                    mutated = live_toml.replace(
                        'name = "stat"\nfield = "st_mode"\nx86_64_offset = 24\nx86_64_stride = 144\nx86_64_align = 8\nx86_64_source = "probe:sentinel-v1-x86_64"\naarch64_offset = 16\n',
                        f'# canary {canary}\nname = "stat"\nfield = "st_mode"\nx86_64_offset = 24\nx86_64_stride = 144\nx86_64_align = 8\nx86_64_source = "probe:sentinel-v1-x86_64"\naarch64_offset = 24\n',
                        1,
                    )
                    _require_mutation(mutated, live_toml, case)
                    reg_path.write_text(mutated, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    p_arm = run_generator(reg_path, out_dir / "arm", "aarch64")
                    p_x86 = run_generator(reg_path, out_dir / "x86", "x86_64")
                    comb = p_arm.stdout + p_arm.stderr
                    raw_output = comb + p_x86.stdout + p_x86.stderr
                    if (
                        p_arm.returncode == 1
                        and "row=layouts.stat.st_mode" in comb
                        and "reason=UntraceableLayout" in comb
                        and not _dir_has_files(out_dir / "arm")
                        and p_x86.returncode == 0
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"arm_rc={p_arm.returncode} x86_rc={p_x86.returncode}"
                    diag = comb.strip().splitlines()[0] if comb.strip() else ""

                elif case == "gft01-bju3-cross-isa-probe-source":
                    mutated = live_toml.replace(
                        'aarch64_source = "probe:sentinel-v1-aarch64"',
                        'aarch64_source = "probe:sentinel-v1-x86_64"',
                        1,
                    )
                    _require_mutation(mutated, live_toml, case)
                    reg_path.write_text(mutated, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    p_arm = run_generator(reg_path, out_dir / "arm", "aarch64")
                    p_x86 = run_generator(reg_path, out_dir / "x86", "x86_64")
                    comb = p_arm.stdout + p_arm.stderr
                    raw_output = comb + p_x86.stdout + p_x86.stderr
                    if (
                        p_arm.returncode == 1
                        and "reason=UnsupportedAbiSource" in comb
                        and not _dir_has_files(out_dir / "arm")
                        and p_x86.returncode == 0
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"arm_rc={p_arm.returncode} x86_rc={p_x86.returncode}"
                    diag = comb.strip().splitlines()[0] if comb.strip() else ""

                elif case == "gft01-sa9y-omit-arm-number":
                    mutated = live_toml.replace("aarch64_nr = 172\n", f"# canary {canary}\n", 1)
                    _require_mutation(mutated, live_toml, case)
                    reg_path.write_text(mutated, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    p_x86 = run_generator(reg_path, out_dir / "x86", "x86_64")
                    ok_x86, _ = compile_generated_target(out_dir / "x86", "x86_64", build_dir) if p_x86.returncode == 0 else (False, "")
                    if ok_x86:
                        compiled.append("x86_64")
                    p_arm = run_generator(reg_path, out_dir / "arm", "aarch64")
                    comb = p_arm.stdout + p_arm.stderr
                    raw_output = comb + p_x86.stdout + p_x86.stderr
                    if ok_x86 and p_arm.returncode == 1 and "row=syscalls.getpid" in comb and "reason=MissingSyscallNumber" in comb and not _dir_has_files(out_dir / "arm"):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"x86_ok={ok_x86} arm_rc={p_arm.returncode}"
                    diag = comb.strip().splitlines()[0] if comb.strip() else ""

                elif case == "gft01-sa9y-mutate-arm-census-number":
                    mutated = live_toml.replace(
                        'name = "bpf"\ntier = 4\nstatus = "refused"\nrefusal_errno = "EPERM"\ngroup = "refused_by_design"\ntarget_tier = 4\nargs = ["Cmd", "Ptr", "Size"]\nx86_64_nr = 321\nx86_64_source = "probe:census-v1-x86_64"\naarch64_nr = 280\n',
                        'name = "bpf"\ntier = 4\nstatus = "refused"\nrefusal_errno = "EPERM"\ngroup = "refused_by_design"\ntarget_tier = 4\nargs = ["Cmd", "Ptr", "Size"]\nx86_64_nr = 321\nx86_64_source = "probe:census-v1-x86_64"\naarch64_nr = 498\n',
                        1,
                    )
                    _require_mutation(mutated, live_toml, case)
                    reg_path.write_text(mutated, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    p_x86 = run_generator(reg_path, out_dir / "x86", "x86_64")
                    p_arm = run_generator(reg_path, out_dir / "arm", "aarch64")
                    comb = p_arm.stdout + p_arm.stderr
                    raw_output = comb + p_x86.stdout + p_x86.stderr
                    if (
                        p_x86.returncode == 0
                        and p_arm.returncode == 1
                        and "row=syscalls.bpf" in comb
                        and "reason=UntraceableCensus" in comb
                        and not _dir_has_files(out_dir / "arm")
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"x86_rc={p_x86.returncode} arm_rc={p_arm.returncode}"
                    diag = comb.strip().splitlines()[0] if comb.strip() else ""

                elif case == "gft01-sa9y-duplicate-syscall-number":
                    mutated = live_toml.replace("aarch64_nr = 173\n", "aarch64_nr = 172\n", 1)
                    _require_mutation(mutated, live_toml, case)
                    reg_path.write_text(mutated, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    p_arm = run_generator(reg_path, out_dir / "arm", "aarch64")
                    comb = p_arm.stdout + p_arm.stderr
                    raw_output = comb
                    if (
                        p_arm.returncode == 1
                        and ("DuplicateSyscallNumber" in comb or "WrongSyscallNumber" in comb)
                        and not _dir_has_files(out_dir / "arm")
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"arm_rc={p_arm.returncode}"
                    diag = comb.strip().splitlines()[0] if comb.strip() else ""

                elif case == "gft01-sa9y-tier-boundary-and-args":
                    m1 = live_toml.replace(
                        'name = "bpf"\ntier = 4\nstatus = "refused"\n',
                        'name = "bpf"\ntier = 0\nstatus = "refused"\n',
                        1,
                    )
                    m2 = live_toml.replace('args = ["Cmd", "Ptr", "Size"]', 'args = ["InvalidKind"]', 1)
                    _require_mutation(m1, live_toml, f"{case}:tier")
                    _require_mutation(m2, live_toml, f"{case}:args")
                    p1_path, p2_path = case_dir / "bad_tier.toml", case_dir / "bad_arg.toml"
                    p1_path.write_text(m1, encoding="utf-8")
                    p2_path.write_text(m2, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    r1 = run_generator(p1_path, out_dir / "t1", "x86_64")
                    r2 = run_generator(p2_path, out_dir / "t2", "aarch64")
                    c1, c2 = r1.stdout + r1.stderr, r2.stdout + r2.stderr
                    raw_output = c1 + c2
                    if (
                        r1.returncode == 1
                        and "reason=InvalidTier" in c1
                        and not _dir_has_files(out_dir / "t1")
                        and r2.returncode == 1
                        and "reason=InvalidArgs" in c2
                        and not _dir_has_files(out_dir / "t2")
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"r1={r1.returncode} r2={r2.returncode}"
                    diag = f"tier={c1.strip().splitlines()[0] if c1.strip() else ''} args={c2.strip().splitlines()[0] if c2.strip() else ''}"

                elif case == "gft01-sa9y-runtime-decoder-and-coverage":
                    reg_path.write_text(live_toml, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    proc = run_generator(reg_path, out_dir, "both")
                    raw_output = proc.stdout + proc.stderr
                    if proc.returncode != 0:
                        observed_rc = 1
                        case_divergence = "generator_failed"
                        diag = raw_output.strip()
                    else:
                        harness_src = out_dir / "harness.rs"
                        harness_bin = build_dir / "gft01_runtime_harness"
                        x86_rlib = build_dir / "libfos_gft01_host_x86_64.rlib"
                        arm_rlib = build_dir / "libfos_gft01_host_aarch64.rlib"
                        harness_src.write_text(RUNTIME_HARNESS_RS, encoding="utf-8")
                        build_env = {**os.environ, "TMPDIR": str(build_dir)}
                        comp_x86 = _run_cmd(
                            [
                                "rustc", "--edition", "2024", "--crate-type", "lib",
                                "--crate-name", "fos_gft01_host_x86_64", "-D", "warnings",
                                str(out_dir / "x86_64.rs"), "-o", str(x86_rlib),
                            ],
                            cwd=ROOT, env=build_env, timeout=60,
                        )
                        comp_arm = _run_cmd(
                            [
                                "rustc", "--edition", "2024", "--crate-type", "lib",
                                "--crate-name", "fos_gft01_host_aarch64", "-D", "warnings",
                                str(out_dir / "aarch64.rs"), "-o", str(arm_rlib),
                            ],
                            cwd=ROOT, env=build_env, timeout=60,
                        )
                        comp = _run_cmd(
                            [
                                "rustc", "--edition", "2024", "--crate-type", "bin",
                                "-D", "warnings",
                                "--extern", f"fos_gft01_host_x86_64={x86_rlib}",
                                "--extern", f"fos_gft01_host_aarch64={arm_rlib}",
                                str(harness_src), "-o", str(harness_bin),
                            ],
                            cwd=ROOT,
                            env=build_env,
                            timeout=60,
                        ) if comp_x86.returncode == 0 and comp_arm.returncode == 0 else (
                            comp_x86 if comp_x86.returncode != 0 else comp_arm
                        )
                        raw_output += comp_x86.stdout + comp_x86.stderr + comp_arm.stdout + comp_arm.stderr + comp.stdout + comp.stderr
                        if comp.returncode != 0:
                            observed_rc = 1
                            case_divergence = "harness_compile_failed"
                            diag = comp.stderr.strip().splitlines()[0] if comp.stderr.strip() else "compile failed"
                        else:
                            run_h = _run_cmd([str(harness_bin)], timeout=30)
                            raw_output += run_h.stdout + run_h.stderr
                            observed_rc = run_h.returncode
                            compiled.append("host-runtime")
                            diag = (run_h.stdout + run_h.stderr).strip().splitlines()[0] if (run_h.stdout + run_h.stderr).strip() else ""
                            if run_h.returncode != 0 or "gft01-runtime status=passed" not in run_h.stdout:
                                observed_rc = 1
                                case_divergence = "harness_assertion_failed"

                elif case == "gft01-inv10-forbidden-graft-edge":
                    copy_clean_registry_sandbox(case_dir)
                    sites_tsv = case_dir / "sites.tsv"
                    sites_tsv.write_text("", encoding="utf-8")
                    good_edges = case_dir / "good_edges.tsv"
                    good_edges.write_text(
                        "fos-lab\tfos-reference\tnormal\n"
                        "fos-lab\tfos-seam\tnormal\n"
                        "fos-seam-hosted\tfos-lab\tdev\n"
                        "fos-seam-hosted\tfos-seam\tnormal\n"
                        "fos-graft-core\tfos-nucleus-cap-api\tnormal\n"
                        "fos-graft-core\tfos-graft-abi-aarch64\tnormal\n",
                        encoding="utf-8",
                    )
                    bad_edges = case_dir / "bad_edges.tsv"
                    bad_edges.write_text(
                        good_edges.read_text(encoding="utf-8")
                        + "fos-graft-core\tfos-nucleus-object\tnormal\n",
                        encoding="utf-8",
                    )
                    fixture_digest = sha_tree(case_dir)
                    p_good = _run_cmd(
                        [str(rc_bin), "--root", str(case_dir), "--unsafe-sites-tsv", str(sites_tsv), "--edges-tsv", str(good_edges)],
                        timeout=30,
                    )
                    p_bad = _run_cmd(
                        [str(rc_bin), "--root", str(case_dir), "--unsafe-sites-tsv", str(sites_tsv), "--edges-tsv", str(bad_edges)],
                        timeout=30,
                    )
                    comb_bad = p_bad.stdout + p_bad.stderr
                    raw_output = p_good.stdout + p_good.stderr + comb_bad
                    if (
                        p_good.returncode == 0
                        and p_bad.returncode == 1
                        and "group=Edges" in comb_bad
                        and "key=fos-graft-core->fos-nucleus-object:normal" in comb_bad
                        and "reason=ForbiddenCargoEdge" in comb_bad
                    ):
                        observed_rc = 1
                    else:
                        observed_rc = 0
                        case_divergence = f"good_rc={p_good.returncode} bad_rc={p_bad.returncode}"
                    diag = comb_bad.strip().splitlines()[0] if comb_bad.strip() else ""

                elif case == "gft01-spec-and-clean-room-procedure":
                    reg_path.write_text(live_toml, encoding="utf-8")
                    fixture_digest = sha_tree(case_dir)
                    try:
                        spec_defects = g0_spec.check_single_spec(ROOT, "graft.md") + g0_spec.check_gft01_tables(ROOT)
                        c_violations = graft_spec.compiled_probe_violations(graft_spec.PROBE_C.read_text(encoding="utf-8"))
                        gen.check_agents_procedure(ROOT / "AGENTS.md")
                        if spec_defects or c_violations:
                            observed_rc = 1
                            case_divergence = (spec_defects + c_violations)[0]
                            diag = f"defects={spec_defects + c_violations}"
                        else:
                            observed_rc = 0
                            diag = "spec=graft.md sections=7/7 clean_room_c_probe=ok agents_32_7=ok"
                    except (gen.ValidationError, ValueError, OSError) as exc:
                        observed_rc = 1
                        case_divergence = f"spec_check_failed:{exc}"
                        diag = str(exc)
                else:
                    raise ValueError(f"unhandled case {case}")

                canary_low = canary.lower()
                leaked = (canary_low in raw_output.lower()) or (canary_low in diag.lower())
                if out_dir.exists():
                    for generated_file in sorted(p for p in out_dir.rglob("*") if p.is_file()):
                        if canary_low in generated_file.read_text(encoding="utf-8", errors="replace").lower():
                            leaked = True
                matched = (observed_rc == expected_rc) and (case_divergence is None) and not leaked
                if not matched:
                    failed.append(case)
                if case in seen:
                    raise RuntimeError(f"duplicate case {case}")
                seen.add(case)
                if leaked:
                    diag = "<redacted-canary-leak>"
                event = {
                    "run": run_id,
                    "attempt": work_dir.name,
                    "case": case,
                    "step": step,
                    "tree": tree,
                    "embedding": "Static",
                    "target": "gft01",
                    "compiled": compiled,
                    "fixture": fixture_digest,
                    "expected": expected_rc,
                    "observed": observed_rc,
                    "reason": ",".join(desc),
                    "matched": matched,
                    "leaked_canary": leaked,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "first_divergence": failed[0] if failed else None,
                    "diagnostic": diag,
                    "replay_cmd": replay_cmd,
                }
                events.write(json.dumps(event, sort_keys=True) + "\n")
                print(
                    f"step={step:02d} case={case} expected={expected_rc} observed={observed_rc} "
                    f"matched={matched} compiled={','.join(compiled) or 'none'} diag={diag}",
                    flush=True,
                )

    reconciled_failed, missing = reconcile_static_events(events_path, CASES, run_id, tree, "gft01")
    summary = {
        "run": run_id,
        "tree": tree,
        "embedding": "Static",
        "expected": len(CASES),
        "passed": len(CASES) - len(missing) - len(reconciled_failed),
        "failed": reconciled_failed,
        "unrun": missing,
        "events": events_path.name,
        "replay_cmd": replay_cmd,
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 1 if reconciled_failed else 2 if missing else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="GFT.01 integrated unit + E2E verification (fos-2zrp)")
    parser.add_argument("--unit", action="store_true", help="Run focused unit controls only")
    parser.add_argument("--registry-check-bin", type=Path, help="Optional prebuilt registry-check binary")
    args, remaining = parser.parse_known_args()
    if args.unit:
        if remaining and not all(tok in ("-v", "--verbose", "-q", "--quiet") for tok in remaining):
            print(json.dumps(dict(status="unavailable", error=f"unexpected arguments: {remaining}")), file=sys.stderr)
            return 2
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gft01UnitControls)
        verbosity = 0 if any(tok in ("-q", "--quiet") for tok in remaining) else 2
        result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
        return 0 if result.wasSuccessful() else 1
    if remaining:
        print(json.dumps(dict(status="unavailable", error=f"unexpected arguments: {remaining}")), file=sys.stderr)
        return 2
    return run_e2e(args.registry_check_bin)


if __name__ == "__main__":
    sys.exit(main())
