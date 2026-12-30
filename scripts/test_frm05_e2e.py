#!/usr/bin/env python3
r"""FRM.05 G1 page-table interface and TLB shootdown integrated dual-ISA E2E verifier (`fos-s73e`).

Joins every linked FRM.05 unit row (`fos-b8s5`, `fos-5oti`, `fos-lpmw`, `fos-0pmt`,
`fos-okdo`, `fos-hmyw`) under `fos-zyju8`:
1. Simulated / Static checks (compiled & executed via standalone `rustc --edition=2024`
   against `crates/frame/fos-frame-api` + `tests/frm05_frm17.rs`, plus compile-fail probes):
   - `fos-b8s5`: compile-time W^X `Perm` (`E0599`) & private-field `TableEntry` (`E0451`)
     enforcement, 4 KiB & 16 KiB typed transitions, forbidden `FrameKind` refusal with
     unchanged ownership, and stale `RetirementToken` refusal on wrong mapping generation.
   - `fos-5oti`: x86_64 PCID ownership/LRU rollover flush and seeded omitted-flush sentinel trap.
   - `fos-lpmw`: Arm ASID isolation, pinned-active rollover, Break-Before-Make, and
     seeded omitted-rollover-flush cross-root secret leak trap.
   - `fos-0pmt`: parked/offline CPU departure to safe root and wake stale-tag retirement.
   - `fos-okdo`: separate `sync_icache_for_exec` instruction publication across cores.
   - `fos-hmyw`: 4 KiB & 16 KiB huge-page BBM splits with delayed ACK and parked subpage-500 reader.
2. Live Native dual-ISA QEMU boots (`x86_64` q35 + `aarch64` virt):
   - Verifies full `lab06.judge_serial(..., frame_profile=True)` + hardware page-table W^X
     enforcement (`wx=enforced`, `smep=1`/`smap=1` on x86_64, `wxn=1`/`pan=1` on aarch64),
     unmapped stack guard (`guard=unmapped`, `guards=2`), read-only bootinfo (`bootinfo_ro=1`),
     read-only handoff write-fault protection (`protected=4`, `info_write_fault=1`,
     `info_unchanged=1`), isolated userspace (`isolated=1`, `retired=1`), and
     fresh-attempt repeats with ephemeral ESP teardown.
3. Live probe on four CPUs (`fos-zyju8`, `FOS_MMU:probe`): each CPU caches a
   translation, the boot CPU changes it, and after every acknowledgement no CPU
   reads the old frame; then no CPU runs instructions that were written over. x86
   CPUs drop the translation themselves when told through shared memory, not by
   an interrupt; Arm uses the broadcast TLBI. QEMU never keeps stale
   instructions, so their control runs in the model only (`frm05_frm17`).
   `--x86-stale-efi` and `--arm-stale-efi` name images built with
   `--features lab-probe-no-invalidate`, which must be caught. Without them
   those two cases did not run, and the script exits 2.
4. Live-captured negative controls & inventory reconciliation:
   - W^X breach (`wx=relaxed`), missing guard unmap (`guards=1`), missing write-fault
     protection (`info_write_fault=0`), a stale CPU in the probe's line, and
     missing EFI prerequisite (exit 2).

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, rustc, or QEMU runner)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import test_frm02_e2e as frm02  # noqa: E402
import test_frm06_cross_cpu_e2e as xcpu  # noqa: E402

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

FRAME_API_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "src" / "lib.rs"
FRM05_TESTS_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "tests" / "frm05_frm17.rs"

SIMULATED_TEST_SPECS: tuple[tuple[str, str], ...] = (
    (
        "fos-b8s5-sim-typed-transitions-and-stale-token",
        "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k",
    ),
    (
        "fos-5oti-sim-x86-pcid-rollover-and-sentinel-guard",
        "fos_5oti_x86_pcid_ownership_lru_rollover_and_sentinel_guard",
    ),
    (
        "fos-lpmw-sim-arm-asid-pinning-bbm-and-secret-guard",
        "fos_lpmw_arm_asid_rollover_pinning_bbm_and_secret_guard",
    ),
    (
        "fos-0pmt-sim-parked-and-offline-cpu-wake-retirement",
        "fos_0pmt_parked_and_offline_cpu_retirement_on_wake",
    ),
    (
        "fos-okdo-sim-separate-icache-publication",
        "fos_okdo_separate_icache_publication_across_cores",
    ),
    (
        "fos-hmyw-sim-huge-split-delayed-ack-and-subpage-500",
        "fos_hmyw_huge_page_split_bbm_delayed_ack_and_parked_reader",
    ),
)
SIMULATED_TEST_FNS: dict[str, str] = dict(SIMULATED_TEST_SPECS)
SIMULATED_CASES: tuple[str, ...] = tuple(cid for cid, _fn in SIMULATED_TEST_SPECS)

NATIVE_CASES: tuple[str, ...] = (
    "fos-s73e-x86-live-wx-guards-and-ro-handoff",
    "fos-s73e-aarch64-live-wx-guards-and-ro-handoff",
    "fos-s73e-x86-repeat-fresh-attempt",
    "fos-s73e-aarch64-repeat-fresh-attempt",
    "fos-s73e-neg-wx-breach-detected",
    "fos-s73e-neg-guard-page-missing-detected",
    "fos-s73e-neg-ro-handoff-write-not-faulted",
    "fos-s73e-neg-missing-efi-did-not-run",
)

PROBE_CPUS = 4
PROBE_LIVE = {
    "x86_64": "fos-zyju8-x86-live-no-stale-translation-or-instruction",
    "aarch64": "fos-zyju8-aarch64-live-no-stale-translation-or-instruction",
}
PROBE_CONTROL = {
    "x86_64": "fos-zyju8-x86-live-omitted-invalidation-detected",
    "aarch64": "fos-zyju8-aarch64-live-omitted-invalidation-detected",
}
# A changed line of the live run, and what the judge must name.
PROBE_MUTATIONS = (
    ("fos-zyju8-neg-stale-translation-refused", "aarch64", "fresh=4", "fresh=3"),
    ("fos-zyju8-neg-stale-instruction-refused", "aarch64", "code_fresh=4", "code_fresh=3"),
    ("fos-zyju8-neg-nothing-was-cached-refused", "x86_64", "cached=3", "cached=0"),
)
PROBE_CASES = (*PROBE_LIVE.values(), *PROBE_CONTROL.values(), *(m[0] for m in PROBE_MUTATIONS))

ALL_CASES: tuple[str, ...] = SIMULATED_CASES + NATIVE_CASES + PROBE_CASES

EXACT_TEST_FOOTER_RE = re.compile(
    r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def strict_json_loads(raw: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None or not canary:
        return False
    if isinstance(data, bytes):
        return canary.encode("utf-8") in data
    return canary in data


def _redact_canary(obj: object, canary: str) -> object:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<redacted-canary>")
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_canary(v, canary) for k, v in obj.items()}
    return obj


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if (
            p.is_dir()
            and p != ROOT
            and ROOT not in p.parents
            and os.access(p, os.W_OK | os.X_OK)
        ):
            return p
    return Path("/tmp")


def _cleanup_work_dir(work_dir: Path, *, keep: bool, preserve_events: bool) -> None:
    if keep or not work_dir.exists():
        return
    if not preserve_events:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for item in work_dir.iterdir():
        if item.name == "events.jsonl":
            continue
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def current_git_tree() -> str:
    try:
        tree = frm02.current_git_tree("scripts/test_frm05_e2e.py")
    except (OSError, subprocess.SubprocessError):
        return "unbound"
    return tree if tree else "unbound"


def parse_stage_kv_strict(
    serial: str, stage: str, arch: str, attempt: str
) -> tuple[dict[str, str] | None, str | None]:
    """Parse a single strict LF/CRLF single-space `FOS_BOOT:<stage>` line."""
    exact_tag = f"FOS_BOOT:{stage}"
    prefix = f"{exact_tag} "
    matched: list[dict[str, str]] = []
    for raw in serial.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != exact_tag and not line.startswith(prefix):
            continue
        if line == exact_tag:
            return None, f"empty {exact_tag} line"
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return None, f"non-single-space framing on {exact_tag}"
        tail = tokens[-1]
        if tail not in ("ok", "fail"):
            return None, f"missing terminal ok/fail on {exact_tag}"
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return None, f"malformed token {tok!r} on {exact_tag}"
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok":
                return None, f"invalid key/value {tok!r} on {exact_tag}"
            if k in kv:
                return None, f"duplicate key {k!r} on {exact_tag}"
            kv[k] = v
        kv["_ok"] = "1" if tail == "ok" else "0"
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            matched.append(kv)
        elif tail == "fail":
            return None, f"foreign failing {exact_tag} line"
    if not matched:
        return None, f"missing {exact_tag} for arch={arch} attempt={attempt}"
    if len(matched) != 1:
        return None, f"duplicate {exact_tag} lines ({len(matched)}) for arch={arch} attempt={attempt}"
    return matched[0], None


def parse_stage_kv(serial: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    kv, err = parse_stage_kv_strict(serial, stage, arch, attempt)
    return kv if err is None else None


def judge_native_mmu_markers(serial: str, arch: str, attempt: str) -> tuple[bool, str, dict[str, str]]:
    mmu, mmu_err = parse_stage_kv_strict(serial, "mmu", arch, attempt)
    if mmu is None:
        return False, mmu_err or f"missing FOS_BOOT:mmu for arch={arch} attempt={attempt}", {}
    trap, trap_err = parse_stage_kv_strict(serial, "trap", arch, attempt)
    if trap is None:
        return False, trap_err or f"missing FOS_BOOT:trap for arch={arch} attempt={attempt}", {}
    ready, ready_err = parse_stage_kv_strict(serial, "ready", arch, attempt)
    if ready is None:
        return False, ready_err or f"missing FOS_BOOT:ready for arch={arch} attempt={attempt}", {}
    checks = [
        (mmu.get("_ok") == "1", f"mmu not ok: {mmu}"),
        (mmu.get("wx") == "enforced", f"wx!=enforced: {mmu.get('wx')}"),
        (mmu.get("guard") == "unmapped", f"guard!=unmapped: {mmu.get('guard')}"),
        (mmu.get("bootinfo_ro") == "1", f"bootinfo_ro!=1: {mmu.get('bootinfo_ro')}"),
        (mmu.get("granule") == "4096", f"granule!=4096: {mmu.get('granule')}"),
        (trap.get("_ok") == "1", f"trap not ok: {trap}"),
        (trap.get("info_write_fault") == "1", f"info_write_fault!=1: {trap.get('info_write_fault')}"),
        (trap.get("info_unchanged") == "1", f"info_unchanged!=1: {trap.get('info_unchanged')}"),
        (trap.get("protected") == "4", f"protected!=4: {trap.get('protected')}"),
        (ready.get("_ok") == "1", f"ready not ok: {ready}"),
        (ready.get("guards") == "2", f"guards!=2: {ready.get('guards')}"),
        (ready.get("isolated") == "1", f"isolated!=1: {ready.get('isolated')}"),
        (ready.get("retired") == "1", f"retired!=1: {ready.get('retired')}"),
    ]
    if arch == "x86_64":
        checks.extend(
            [
                (mmu.get("smep") == "1", f"smep!=1: {mmu.get('smep')}"),
                (mmu.get("smap") == "1", f"smap!=1: {mmu.get('smap')}"),
            ]
        )
    elif arch == "aarch64":
        checks.extend(
            [
                (mmu.get("wxn") == "1", f"wxn!=1: {mmu.get('wxn')}"),
                (mmu.get("pan") == "1", f"pan!=1: {mmu.get('pan')}"),
            ]
        )
    else:
        return False, f"unsupported arch: {arch}", {}
    for ok, msg in checks:
        if not ok:
            return False, msg, {"mmu": str(mmu), "trap": str(trap), "ready": str(ready)}
    return True, "ok", {
        "granule": mmu["granule"],
        "wx": mmu["wx"],
        "guard": mmu["guard"],
        "bootinfo_ro": mmu["bootinfo_ro"],
        "guards": ready["guards"],
        "protected": trap["protected"],
        "info_write_fault": trap["info_write_fault"],
        "isolated": ready["isolated"],
        "retired": ready["retired"],
    }


def probe_divergence(serial: str, arch: str, attempt: str, cpus: int, stale: bool = False) -> str | None:
    """The first field of the guest's `FOS_MMU:probe` line that is not what `cpus`
    processors give, or None. `stale`: the image whose other processors keep the
    old translation, so that only the boot processor reads the new frame."""
    lines = []
    for raw in serial.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line == "FOS_MMU:probe" or line.startswith("FOS_MMU:probe "):
            lines.append(line)
    if len(lines) != 1:
        return f"{len(lines)} FOS_MMU:probe lines"
    if "\t" in lines[0]:
        return "tab in FOS_MMU:probe line"
    code = 0 if stale else cpus
    want = (
        f"FOS_MMU:probe arch={arch} attempt={attempt} cpus={cpus} expected_cpus={cpus} first={cpus} "
        f"cached={cpus - 1 if arch == 'x86_64' else 'none'} fresh={1 if stale else cpus} "
        f"code_first={code} code_fresh={code} retired=1 {'fail' if stale else 'ok'}"
    ).split(" ")
    got = lines[0].split(" ")
    for place, value in enumerate(want):
        seen = got[place] if place < len(got) else "nothing"
        if seen != value:
            return f"{seen} instead of {value}"
    return None if len(got) == len(want) else f"{got[len(want)]} after the end"


def parse_exact_rust_test_output(stdout: str, fn_name: str) -> tuple[bool, str]:
    """Verify libtest ran exactly one test (`fn_name`) with 1 passed, 0 failed, 0 ignored."""
    lines = [ln.rstrip("\r") for ln in stdout.split("\n")]
    expected_line = f"test {fn_name} ... ok"
    if lines.count(expected_line) != 1:
        return False, f"expected 1 `{expected_line}` line, saw {lines.count(expected_line)}"
    footers = EXACT_TEST_FOOTER_RE.findall(stdout)
    if len(footers) != 1:
        return False, f"expected 1 exact single-test ok footer, saw {len(footers)}"
    return True, f"executed `{fn_name}` (1 passed; 0 failed; 0 ignored)"


def run_simulated_rust_controls(
    work_dir: Path, rustc_bin: str, canary: str
) -> tuple[dict[str, tuple[bool, str]], bool]:
    """Compile and execute real `fos-frame-api` FRM.05 tests and W^X/TableEntry compile-fail probes."""
    results: dict[str, tuple[bool, str]] = {}
    leaked = False
    if not FRAME_API_SRC.is_file() or not FRM05_TESTS_SRC.is_file():
        msg = "missing fos-frame-api lib.rs or tests/frm05_frm17.rs"
        return {cid: (False, msg) for cid in SIMULATED_CASES}, False

    env = {**os.environ, "FOS_FRM05_CANARY": canary}
    sim_dir = work_dir / "sim_rust"
    sim_dir.mkdir(parents=True, exist_ok=True)
    rlib = sim_dir / "libfos_frame_api.rlib"
    test_bin = sim_dir / "frm05_tests"

    try:
        lib_proc = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=fos_frame_api",
                str(FRAME_API_SRC),
                "-o",
                str(rlib),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return {cid: (False, "rustc build of fos-frame-api timed out") for cid in SIMULATED_CASES}, leaked
    except OSError as exc:
        return {cid: (False, f"rustc exec error: {exc.strerror or type(exc).__name__}") for cid in SIMULATED_CASES}, False

    if _raw_contains_canary(lib_proc.stdout, canary) or _raw_contains_canary(lib_proc.stderr, canary):
        leaked = True
    if lib_proc.returncode != 0 or not rlib.is_file():
        msg = f"fos-frame-api build failed (rc={lib_proc.returncode}): {lib_proc.stderr.strip()[:200]}"
        return {cid: (False, msg) for cid in SIMULATED_CASES}, leaked

    try:
        tst_proc = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--test",
                str(FRM05_TESTS_SRC),
                "--extern",
                f"fos_frame_api={rlib}",
                "-o",
                str(test_bin),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return {cid: (False, "rustc build of frm05_frm17 tests timed out") for cid in SIMULATED_CASES}, leaked
    except OSError as exc:
        return {cid: (False, f"rustc test-build exec error: {exc.strerror or type(exc).__name__}") for cid in SIMULATED_CASES}, leaked

    if _raw_contains_canary(tst_proc.stdout, canary) or _raw_contains_canary(tst_proc.stderr, canary):
        leaked = True
    if tst_proc.returncode != 0 or not test_bin.is_file() or test_bin.is_symlink():
        msg = f"frm05_frm17 test build failed (rc={tst_proc.returncode}): {tst_proc.stderr.strip()[:200]}"
        return {cid: (False, msg) for cid in SIMULATED_CASES}, leaked

    # Compile-fail probes for fos-b8s5 (Perm::ReadWriteExec & forged TableEntry).
    compile_fail_probes = (
        (
            "perm_rwx",
            "E0599",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::mmu::Perm;\n"
                "pub fn bad() { let _ = Perm::ReadWriteExec; }\n"
            ),
        ),
        (
            "forged_entry",
            "E0451",
            (
                "#![no_std]\n"
                "#![forbid(unsafe_code)]\n"
                "extern crate fos_frame_api;\n"
                "use fos_frame_api::mmu::{Granule, MappingFrameKind, Perm, TableEntry};\n"
                "pub fn bad() -> TableEntry {\n"
                "    TableEntry { paddr: 0x1000, perm: Perm::ReadWrite, granule: Granule::Page4K,\n"
                "        huge: false, kind: MappingFrameKind::UserAnon, mapping_gen: 1, exec_gen: 0 }\n"
                "}\n"
            ),
        ),
    )
    cf_errors: list[str] = []
    for probe_name, want_err, src in compile_fail_probes:
        probe_rs = sim_dir / f"cf_{probe_name}.rs"
        probe_out = sim_dir / f"libcf_{probe_name}.rlib"
        probe_rs.write_text(src, encoding="utf-8")
        try:
            cf_proc = subprocess.run(
                [
                    rustc_bin,
                    "--edition=2024",
                    "--crate-type=lib",
                    "--extern",
                    f"fos_frame_api={rlib}",
                    str(probe_rs),
                    "-o",
                    str(probe_out),
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            cf_errors.append(f"{probe_name}:timeout")
            continue
        except OSError as exc:
            cf_errors.append(f"{probe_name}:{exc.strerror or type(exc).__name__}")
            continue
        if _raw_contains_canary(cf_proc.stdout, canary) or _raw_contains_canary(cf_proc.stderr, canary):
            leaked = True
        if cf_proc.returncode == 0 or f"error[{want_err}]" not in cf_proc.stderr:
            cf_errors.append(f"{probe_name}:expected rc!=0 and error[{want_err}], got rc={cf_proc.returncode}")

    for case_id, fn_name in SIMULATED_TEST_FNS.items():
        try:
            run_proc = subprocess.run(
                ["./frm05_tests", "--exact", fn_name, "--test-threads=1", "--color=never"],
                cwd=sim_dir,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
            results[case_id] = (False, f"test `{fn_name}` timed out")
            continue
        except OSError as exc:
            results[case_id] = (False, f"test `{fn_name}` exec error: {exc.strerror or type(exc).__name__}")
            continue
        if _raw_contains_canary(run_proc.stdout, canary) or _raw_contains_canary(run_proc.stderr, canary):
            leaked = True
        if run_proc.returncode != 0:
            results[case_id] = (
                False,
                f"test `{fn_name}` exited {run_proc.returncode}: {run_proc.stdout[-200:]}",
            )
            continue
        ok, msg = parse_exact_rust_test_output(run_proc.stdout, fn_name)
        if ok and case_id == "fos-b8s5-sim-typed-transitions-and-stale-token":
            if cf_errors:
                ok = False
                msg = f"compile-fail probe failure: {'; '.join(cf_errors)}"
            else:
                msg = f"{msg} + compile-fail E0599/E0451 verified"
        results[case_id] = (ok, msg)
    return results, leaked


def run_live_boot(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path | str,
    qemu_bin: str,
    case_id: str,
    attempt: str,
    work_dir: Path,
    timeout: int,
) -> tuple[str, str, str]:
    """Run one live QEMU boot; returns (status: 'pass'|'fail'|'unrun', reason, serial)."""
    efi_name = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    machine = "q35" if arch == "x86_64" else "virt"
    cpu_arg = X86_CPU_ARGS if arch == "x86_64" else ARM_CPU_ARGS
    cfg_bytes = f"attempt={attempt}\nprobe_boot_info=1\n".encode("utf-8")
    with tempfile.TemporaryDirectory(prefix=f"{case_id}-", dir=str(work_dir)) as ephem_td:
        img = frm02.build_fat16_esp_image(
            Path(ephem_td) / f"{case_id}.img",
            efi_bytes,
            efi_name,
            cfg_bytes,
            frm02.probe_inputs(arch, wire, case_id),
            disk_signature=secrets.randbits(32),
        )
        res = frm02.run_qemu_case(
            arch,
            machine,
            qemu_bin,
            str(fw),
            img,
            cpu_arg,
            [],
            attempt,
            timeout_s=float(timeout),
            cap_s=float(max(120, timeout * 3)),
        )
    marker_lines = res.get("marker_lines")
    serial = "\n".join(marker_lines) if isinstance(marker_lines, list) else ""
    if res.get("unreached"):
        return "unrun", "firmware never reached image", serial
    if res.get("timed_out"):
        return "fail", f"qemu_timed_out:rc={res.get('returncode')}", serial
    if res.get("returncode") != 0:
        return "fail", f"qemu_exit:{res.get('returncode')}", serial
    judged = res.get("judged")
    if not isinstance(judged, dict) or judged.get("verdict") != "passed":
        code = judged.get("error_code") if isinstance(judged, dict) else "missing_judge"
        detail = judged.get("detail") if isinstance(judged, dict) else "no judged dict"
        return "fail", f"lab06:{code}:{detail}", serial
    ok, reason, _meta = judge_native_mmu_markers(serial, arch, attempt)
    if not ok:
        return "fail", f"rc={res.get('returncode')}: {reason}", serial
    return "pass", "ok", serial


def emit_event(
    events: list[dict[str, object]],
    *,
    run_id: str,
    attempt: str,
    case_id: str,
    step: int,
    embedding: str,
    isa: str,
    expected: str,
    observed: str,
    status: str,
    reason: str,
    elapsed_ms: int,
    first_divergence: str | None = None,
    extra: dict[str, object] | None = None,
) -> None:
    ev: dict[str, object] = {
        "schema": "fos.frm05.e2e.v1",
        "run_id": run_id,
        "attempt": attempt,
        "case_id": case_id,
        "step": step,
        "embedding": embedding,
        "isa": isa,
        "expected": expected,
        "observed": observed,
        "status": status,
        "reason": reason,
        "elapsed_ms": elapsed_ms,
        "first_divergence": first_divergence,
    }
    if extra:
        ev.update(extra)
    events.append(ev)


def _mutate_stage_line(serial: str, stage: str, old: str, new: str) -> str:
    prefix = f"FOS_BOOT:{stage} "
    lines = serial.split("\n")
    replaced = False
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r").strip(" \t")
        if not stripped.startswith(prefix):
            continue
        tokens = stripped.split(" ")
        if tokens.count(old) == 1:
            pos = tokens.index(old)
            tokens[pos] = new
            lines[idx] = " ".join(tokens)
            replaced = True
            break
    return "\n".join(lines) if replaced else serial


def _run_noefi_control(work_dir: Path, canary: str) -> tuple[bool, int | None, dict[str, object], str, bool]:
    bogus_x = work_dir / "nonexistent-x86-fos-boot.efi"
    bogus_a = work_dir / "nonexistent-arm-fos-boot.efi"
    env = {**os.environ, "FOS_FRM05_CANARY": canary}
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--x86-efi",
                str(bogus_x),
                "--arm-efi",
                str(bogus_a),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, None, {}, "timeout", leaked
    except OSError as exc:
        return False, -1, {}, f"exec error: {exc.strerror or type(exc).__name__}", False

    leaked = _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary)
    try:
        payload = strict_json_loads(proc.stdout)
    except ValueError as exc:
        return False, proc.returncode, {}, str(exc), leaked

    missing_list = payload.get("missing")
    missing_has_efis = (
        isinstance(missing_list, list)
        and any(str(bogus_x) in str(item) for item in missing_list)
        and any(str(bogus_a) in str(item) for item in missing_list)
    )
    ok = (
        not leaked
        and proc.returncode == 2
        and payload.get("status") == "did_not_run"
        and _is_exact_int(payload.get("passed"))
        and payload.get("passed") == 0
        and _is_exact_int(payload.get("unrun"))
        and payload.get("unrun") == len(ALL_CASES)
        and _is_exact_int(payload.get("exit_code"))
        and payload.get("exit_code") == 2
        and missing_has_efis
    )
    detail = "ok" if ok else f"rc={proc.returncode} payload={proc.stdout[:160]}"
    return ok, proc.returncode, payload, detail, leaked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.05 dual-ISA page-table & shootdown E2E verifier")
    parser.add_argument("--unit", action="store_true", help="run offline pure-Python parser/judge unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument(
        "--x86-stale-efi",
        type=Path,
        help="image built with --features lab-probe-no-invalidate",
    )
    parser.add_argument(
        "--arm-stale-efi",
        type=Path,
        help="image built with --features lab-probe-no-invalidate",
    )
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm05Harness)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if args.timeout <= 0:
        parser.error("--timeout must be a positive integer")

    run_id = f"frm05-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    # Prerequisite check BEFORE creating scratch dir (Doctrine C5: missing prereqs => exit 2).
    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
    rustc_bin = shutil.which("rustc")
    ovmf = lab06.find_edk2_firmware("x86_64")
    aavmf = lab06.find_edk2_firmware("aarch64")

    missing: list[str] = []
    if not args.x86_efi.is_file():
        missing.append(f"missing x86_64 EFI: {args.x86_efi}")
    if not args.arm_efi.is_file():
        missing.append(f"missing aarch64 EFI: {args.arm_efi}")
    for control in (args.x86_stale_efi, args.arm_stale_efi):
        if control is not None and not control.is_file():
            missing.append(f"missing control EFI: {control}")
    if not rustc_bin:
        missing.append("missing rustc")
    if not x86_qemu:
        missing.append("missing qemu-system-x86_64")
    if not arm_qemu:
        missing.append("missing qemu-system-aarch64")
    if not ovmf:
        missing.append("missing OVMF firmware")
    if not aavmf:
        missing.append("missing AAVMF firmware")

    if missing:
        summary = {
            "schema": "fos.frm05.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": "did_not_run",
            "missing": missing,
            "expected": len(ALL_CASES),
            "passed": 0,
            "failed": 0,
            "unrun": len(ALL_CASES),
            "exit_code": 2,
        }
        print(json.dumps(summary, sort_keys=True, allow_nan=False))
        return 2

    if rustc_bin is None or x86_qemu is None or arm_qemu is None or ovmf is None or aavmf is None:
        raise RuntimeError("missing prerequisite escaped preflight check")

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"
    canary_leaked = False

    try:
        x86_efi_bytes = args.x86_efi.read_bytes()
        arm_efi_bytes = args.arm_efi.read_bytes()
        x86_sha = sha256_bytes(x86_efi_bytes)
        arm_sha = sha256_bytes(arm_efi_bytes)
        x86_info, _, _ = frm01.staging_inputs("x86_64")
        x86_wire = frm01.encode_boot_info(x86_info)
        frm01.decode_and_validate_boot_info(x86_wire)
        arm_info, _, _ = frm01.staging_inputs("aarch64")
        arm_wire = frm01.encode_boot_info(arm_info)
        frm01.decode_and_validate_boot_info(arm_wire)

        # 1. Real compiled & executed Rust Simulated/Static controls
        t0 = time.monotonic()
        sim_results, sim_leaked = run_simulated_rust_controls(work_dir, rustc_bin, canary)
        sim_ms = int((time.monotonic() - t0) * 1000)
        canary_leaked = canary_leaked or sim_leaked
        for case_id in SIMULATED_CASES:
            step += 1
            ok, msg = sim_results[case_id]
            if sim_leaked:
                ok = False
                msg = "canary leaked during simulated Rust control"
            emit_event(
                events,
                run_id=run_id,
                attempt=f"{run_id}-sim",
                case_id=case_id,
                step=step,
                embedding="Simulated",
                isa="host-sim",
                expected="pass",
                observed="pass" if ok else "fail",
                status="pass" if ok else "fail",
                reason=msg,
                elapsed_ms=sim_ms,
                first_divergence=None if ok else msg,
            )

        # 2. Live Native dual-ISA QEMU boots + fresh-attempt repeats
        captured_serial: dict[str, tuple[str, str]] = {}
        boot_status_by_arch: dict[str, str] = {}
        boot_specs = [
            ("fos-s73e-x86-live-wx-guards-and-ro-handoff", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu),
            ("fos-s73e-aarch64-live-wx-guards-and-ro-handoff", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu),
            ("fos-s73e-x86-repeat-fresh-attempt", "x86_64", x86_efi_bytes, x86_wire, ovmf, x86_qemu),
            ("fos-s73e-aarch64-repeat-fresh-attempt", "aarch64", arm_efi_bytes, arm_wire, aavmf, arm_qemu),
        ]
        for case_id, arch, efi_bytes, wire, fw, qbin in boot_specs:
            step += 1
            attempt = f"frm05-{arch[:3]}-s{step}-{run_id}"
            t_start = time.monotonic()
            st, reason, serial = run_live_boot(
                arch, efi_bytes, wire, fw, qbin, case_id, attempt, work_dir, args.timeout
            )
            elapsed_ms = int((time.monotonic() - t_start) * 1000)
            if st == "pass" and arch not in captured_serial:
                captured_serial[arch] = (attempt, serial)
            if arch not in boot_status_by_arch or st == "pass":
                boot_status_by_arch[arch] = st
            emit_event(
                events,
                run_id=run_id,
                attempt=attempt,
                case_id=case_id,
                step=step,
                embedding="Native",
                isa=arch,
                expected="mmu_wx_ok_guards_2_ro_handoff_4_isolated_1",
                observed=st,
                status=st,
                reason=reason,
                elapsed_ms=elapsed_ms,
                first_divergence=reason if st == "fail" else None,
                extra={"efi_sha256": x86_sha if arch == "x86_64" else arm_sha, "granule": 4096},
            )

        # 3. Live multi-CPU probe, and the images that skip its invalidation
        probe_serial: dict[str, tuple[str, str]] = {}
        probe_live_status: dict[str, str] = {}
        machines = {
            "x86_64": (args.x86_efi, args.x86_stale_efi, x86_wire, ovmf, x86_qemu),
            "aarch64": (args.arm_efi, args.arm_stale_efi, arm_wire, aavmf, arm_qemu),
        }
        for arch, (efi, stale_efi, wire, fw, qbin) in machines.items():
            for case_id, image, stale in ((PROBE_LIVE[arch], efi, False), (PROBE_CONTROL[arch], stale_efi, True)):
                step += 1
                attempt = f"frm05-{arch[:3]}-s{step}-{run_id}"
                serial, elapsed_ms, reason = "", 0, "no control image was given"
                status = "unrun"
                img_sha: str | None = None
                if image is not None:
                    img_bytes = image.read_bytes()
                    img_sha = sha256_bytes(img_bytes)
                    serial, rc, elapsed_ms = xcpu.run_guest(
                        arch,
                        img_bytes,
                        wire,
                        Path(fw),
                        qbin,
                        attempt,
                        ["-smp", str(PROBE_CPUS)],
                        work_dir,
                        args.timeout,
                    )
                    if frm02.unreached(rc is None, serial, None) or frm02.never_began(rc, serial.encode(), None):
                        reason = "the firmware never started the image"
                        status = "unrun"
                    else:
                        divergence = probe_divergence(serial, arch, attempt, PROBE_CPUS, stale)
                        if divergence is None and rc != 0:
                            divergence = f"qemu_exit:{rc}"
                        if divergence is None and not stale:
                            fine, why, _meta = judge_native_mmu_markers(serial, arch, attempt)
                            if not fine:
                                divergence = why
                            else:
                                judged = lab06.judge_serial(
                                    arch,
                                    attempt,
                                    serial.encode("utf-8"),
                                    timed_out=(rc is None),
                                    frame_profile=True,
                                    returncode=rc if rc is not None else -1,
                                )
                                if judged.get("verdict") != "passed":
                                    divergence = f"lab06:{judged.get('error_code')}:{judged.get('detail')}"
                        if divergence is None:
                            status, reason = "pass", "ok"
                            if not stale:
                                probe_serial[arch] = (attempt, serial)
                        else:
                            status, reason = "fail", divergence
                if not stale:
                    probe_live_status[arch] = status
                emit_event(
                    events,
                    run_id=run_id,
                    attempt=attempt,
                    case_id=case_id,
                    step=step,
                    embedding="Native",
                    isa=arch,
                    expected="stale_translation_detected" if stale else "no_stale_translation_or_instruction",
                    observed=status,
                    status=status,
                    reason=reason,
                    elapsed_ms=elapsed_ms,
                    first_divergence=reason if status == "fail" else None,
                    extra={
                        "efi_sha256": img_sha,
                        "cpus": PROBE_CPUS,
                        "granule": 4096,
                        "marker": [ln.strip() for ln in serial.splitlines() if "FOS_MMU:probe" in ln],
                    },
                )

        for case_id, arch, old, new in PROBE_MUTATIONS:
            step += 1
            if arch not in probe_serial:
                st = "unrun" if probe_live_status.get(arch) == "unrun" else "fail"
                why = "live probe unrun" if st == "unrun" else "live probe failed; no clean capture"
                emit_event(
                    events,
                    run_id=run_id,
                    attempt=f"neg-s{step}",
                    case_id=case_id,
                    step=step,
                    embedding="Static",
                    isa=arch,
                    expected=f"refused:{new} instead of {old}",
                    observed="missing_capture",
                    status=st,
                    reason=why,
                    elapsed_ms=0,
                    first_divergence=None if st == "unrun" else why,
                )
                continue
            attempt, serial = probe_serial[arch]
            mutated = serial.replace(f" {old} ", f" {new} ", 1)
            found = probe_divergence(mutated, arch, attempt, PROBE_CPUS)
            caught = mutated != serial and found == f"{new} instead of {old}"
            emit_event(
                events,
                run_id=run_id,
                attempt=f"{attempt}-neg",
                case_id=case_id,
                step=step,
                embedding="Static",
                isa=arch,
                expected=f"refused:{new} instead of {old}",
                observed=f"refused:{found}" if found else "unexpected_accept",
                status="pass" if caught else "fail",
                reason="negative control caught"
                if caught
                else ("mutation was a no-op" if mutated == serial else f"{found}"),
                elapsed_ms=0,
                first_divergence=None if caught else ("mutation_noop" if mutated == serial else f"{found}"),
            )

        # 4. Live-captured negative controls (offline mutations => Static embedding)
        def run_serial_mutation(case_id: str, arch: str, stage: str, old: str, new: str, expect_substr: str) -> None:
            nonlocal step
            step += 1
            t_start = time.monotonic()
            if arch not in captured_serial:
                st = "unrun" if boot_status_by_arch.get(arch) == "unrun" else "fail"
                emit_event(
                    events,
                    run_id=run_id,
                    attempt=f"neg-s{step}",
                    case_id=case_id,
                    step=step,
                    embedding="Static",
                    isa=arch,
                    expected=f"refused:{expect_substr}",
                    observed="missing_capture",
                    status=st,
                    reason=f"no captured {arch} serial available",
                    elapsed_ms=0,
                    first_divergence=None if st == "unrun" else "missing_capture",
                )
                return
            att, serial = captured_serial[arch]
            mutated = _mutate_stage_line(serial, stage, old, new)
            ok, reason, _ = judge_native_mmu_markers(mutated, arch, att)
            caught = mutated != serial and (not ok) and (expect_substr in reason)
            emit_event(
                events,
                run_id=run_id,
                attempt=f"{att}-neg",
                case_id=case_id,
                step=step,
                embedding="Static",
                isa=arch,
                expected=f"refused:{expect_substr}",
                observed=f"refused:{reason}" if not ok else "unexpected_accept",
                status="pass" if caught else "fail",
                reason="negative control caught"
                if caught
                else (
                    "mutation was a no-op"
                    if mutated == serial
                    else f"unexpected outcome: ok={ok} reason={reason}"
                ),
                elapsed_ms=int((time.monotonic() - t_start) * 1000),
                first_divergence=None if caught else f"expected refusal containing {expect_substr}",
            )

        run_serial_mutation(
            "fos-s73e-neg-wx-breach-detected", "x86_64", "mmu", "wx=enforced", "wx=relaxed", "wx!=enforced"
        )
        run_serial_mutation(
            "fos-s73e-neg-guard-page-missing-detected", "aarch64", "ready", "guards=2", "guards=1", "guards!=2"
        )
        run_serial_mutation(
            "fos-s73e-neg-ro-handoff-write-not-faulted",
            "x86_64",
            "trap",
            "info_write_fault=1",
            "info_write_fault=0",
            "info_write_fault!=1",
        )

        # Missing EFI exit-2 control (actually invoke script in subprocess with missing EFI)
        step += 1
        t_noefi = time.monotonic()
        missing_rc_ok, noefi_rc, noefi_json, noefi_detail, noefi_leaked = _run_noefi_control(work_dir, canary)
        canary_leaked = canary_leaked or noefi_leaked
        emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id="fos-s73e-neg-missing-efi-did-not-run",
            step=step,
            embedding="Static",
            isa="both",
            expected="did_not_run_rc_2",
            observed=f"rc={noefi_rc},status={noefi_json.get('status')}",
            status="pass" if missing_rc_ok else "fail",
            reason="subprocess with missing EFI returned exit 2 did_not_run"
            if missing_rc_ok
            else f"unexpected: {noefi_detail}",
            elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
            first_divergence=None if missing_rc_ok else f"exit={noefi_rc}",
        )

        # Reconcile frozen inventory (reject duplicate, missing, foreign)
        seen = Counter(str(e["case_id"]) for e in events)
        expected_set = set(ALL_CASES)
        missing_cases = sorted(expected_set - set(seen))
        foreign_cases = sorted(set(seen) - expected_set)
        dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

        passed = sum(1 for e in events if e["case_id"] in expected_set and e["status"] == "pass")
        unrun = sorted(str(e["case_id"]) for e in events if e["case_id"] in expected_set and e["status"] == "unrun")
        failed = sum(1 for e in events if e["status"] not in ("pass", "unrun"))
        if missing_cases or foreign_cases or dup_cases:
            failed += 1

        # Verify canary never leaked anywhere (explicit fail-closed check, never assert).
        serialized_lines: list[str] = []
        for ev in events:
            line = json.dumps(ev, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(ev, canary), sort_keys=True, allow_nan=False)
            serialized_lines.append(line)

        replay_cmd = (
            f"python3 -IB scripts/test_frm05_e2e.py --x86-efi {args.x86_efi.name} "
            f"--arm-efi {args.arm_efi.name} --timeout {args.timeout}"
        ) + "".join(
            f" {name} {image.name}"
            for name, image in (
                ("--x86-stale-efi", args.x86_stale_efi),
                ("--arm-stale-efi", args.arm_stale_efi),
            )
            if image is not None
        )
        if canary in replay_cmd:
            canary_leaked = True
            replay_cmd = replay_cmd.replace(canary, "<redacted-canary>")

        if canary_leaked:
            failed += 1

        with events_path.open("w", encoding="utf-8") as fh:
            for line in serialized_lines:
                fh.write(f"{line}\n")

        if failed:
            overall_rc = 1
            overall_status = "failed"
        elif passed == len(ALL_CASES) and not missing_cases and not unrun:
            overall_rc = 0
            overall_status = "passed"
        else:
            overall_rc = 2
            overall_status = "did_not_run"

        summary = {
            "schema": "fos.frm05.e2e.summary.v1",
            "run_id": run_id,
            "tree": tree,
            "status": overall_status,
            "x86_efi_sha256": x86_sha,
            "arm_efi_sha256": arm_sha,
            "expected": len(ALL_CASES),
            "passed": passed,
            "failed": failed,
            "unrun": len(missing_cases) + len(unrun),
            "unrun_cases": unrun,
            "missing_cases": missing_cases,
            "foreign_cases": foreign_cases,
            "duplicate_cases": dup_cases,
            "leaked_canary": canary_leaked,
            "qualifies_frm05_sim_and_qemu_wx_guards": overall_rc == 0,
            "qualifies_live_smp_ipi_shootdown_hw": False,
            "events_path": str(events_path),
            "replay_cmd": replay_cmd,
            "exit_code": overall_rc,
        }
        out_summary = json.dumps(summary, sort_keys=True, allow_nan=False)
        if canary in out_summary:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            overall_rc = 1
            out_summary = json.dumps(summary, sort_keys=True, allow_nan=False)
        print(out_summary)
        return overall_rc
    finally:
        _cleanup_work_dir(work_dir, keep=args.keep_scratch, preserve_events=events_path.is_file())


class TestFrm05Harness(unittest.TestCase):
    def _valid_serial(self, arch: str, attempt: str = "a1") -> str:
        if arch == "x86_64":
            mmu = f"FOS_BOOT:mmu arch=x86_64 attempt={attempt} granule=4096 wx=enforced guard=unmapped bootinfo_ro=1 smep=1 smap=1 ok"
        else:
            mmu = f"FOS_BOOT:mmu arch=aarch64 attempt={attempt} granule=4096 wx=enforced guard=unmapped bootinfo_ro=1 wxn=1 pan=1 ok"
        return "\n".join(
            [
                mmu,
                f"FOS_BOOT:trap arch={arch} attempt={attempt} info_write_fault=1 info_unchanged=1 protected=4 ok",
                f"FOS_BOOT:ready arch={arch} attempt={attempt} guards=2 isolated=1 retired=1 ok",
            ]
        )

    def test_valid_native_mmu_markers_and_isa_protections(self) -> None:
        for arch in ("x86_64", "aarch64"):
            ok, reason, meta = judge_native_mmu_markers(self._valid_serial(arch), arch, "a1")
            self.assertTrue(ok, reason)
            self.assertEqual(meta["wx"], "enforced")

        # Planted negative: missing aarch64 wxn/pan or x86 smep/smap must fail.
        arm_no_wxn = self._valid_serial("aarch64").replace("wxn=1", "wxn=0")
        ok, reason, _ = judge_native_mmu_markers(arm_no_wxn, "aarch64", "a1")
        self.assertFalse(ok)
        self.assertIn("wxn!=1", reason)

        x86_no_smap = self._valid_serial("x86_64").replace("smap=1", "smap=0")
        ok, reason, _ = judge_native_mmu_markers(x86_no_smap, "x86_64", "a1")
        self.assertFalse(ok)
        self.assertIn("smap!=1", reason)

    def test_parse_stage_kv_rejects_spoofs_duplicates_and_fail_tail(self) -> None:
        # Both ok and fail tokens present.
        spoof = self._valid_serial("x86_64").replace("smap=1 ok", "ok smap=1 fail")
        ok, reason, _ = judge_native_mmu_markers(spoof, "x86_64", "a1")
        self.assertFalse(ok)
        self.assertIn("malformed token", reason)

        # Duplicate key override (wx=broken wx=enforced).
        dup = self._valid_serial("x86_64").replace("wx=enforced", "wx=broken wx=enforced")
        ok, reason, _ = judge_native_mmu_markers(dup, "x86_64", "a1")
        self.assertFalse(ok)
        self.assertIn("duplicate key", reason)

        # Duplicate stage lines.
        serial = self._valid_serial("x86_64")
        dbl = serial + "\n" + serial.splitlines()[0]
        ok, reason, _ = judge_native_mmu_markers(dbl, "x86_64", "a1")
        self.assertFalse(ok)
        self.assertIn("duplicate FOS_BOOT:mmu", reason)

        # Double-space framing rejected.
        spaced = self._valid_serial("x86_64").replace("wx=enforced ", "wx=enforced  ")
        ok, reason, _ = judge_native_mmu_markers(spaced, "x86_64", "a1")
        self.assertFalse(ok)
        self.assertIn("non-single-space", reason)

    def test_probe_divergence_positive_and_planted_negatives(self) -> None:
        good_x86 = (
            "FOS_MMU:probe arch=x86_64 attempt=a1 cpus=4 expected_cpus=4 first=4 "
            "cached=3 fresh=4 code_first=4 code_fresh=4 retired=1 ok"
        )
        self.assertIsNone(probe_divergence(good_x86, "x86_64", "a1", 4, stale=False))

        stale_arm = (
            "FOS_MMU:probe arch=aarch64 attempt=a1 cpus=4 expected_cpus=4 first=4 "
            "cached=none fresh=1 code_first=0 code_fresh=0 retired=1 fail"
        )
        self.assertIsNone(probe_divergence(stale_arm, "aarch64", "a1", 4, stale=True))

        # Tab framing rejected.
        self.assertIsNotNone(probe_divergence(good_x86.replace(" ", "\t", 1), "x86_64", "a1", 4))
        # Extra trailing token rejected.
        self.assertEqual(probe_divergence(good_x86 + " extra", "x86_64", "a1", 4), "extra after the end")
        # Duplicate probe lines rejected.
        self.assertEqual(probe_divergence(good_x86 + "\n" + good_x86, "x86_64", "a1", 4), "2 FOS_MMU:probe lines")

    def test_exact_rust_test_output_parser(self) -> None:
        good = (
            "running 1 test\n"
            "test fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 15 filtered out; finished in 0.01s\n"
        )
        ok, _ = parse_exact_rust_test_output(good, "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k")
        self.assertTrue(ok)

        # Spoofed 11 passed or 1 ignored rejected.
        bad_11 = good.replace("1 passed", "11 passed")
        self.assertFalse(
            parse_exact_rust_test_output(bad_11, "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k")[0]
        )
        bad_ign = good.replace("0 ignored", "1 ignored")
        self.assertFalse(
            parse_exact_rust_test_output(bad_ign, "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k")[0]
        )

    def test_strict_json_and_missing_efi_subprocess_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            strict_json_loads('{"passed": 0, "passed": 1}')
        with self.assertRaises(ValueError):
            strict_json_loads('{"passed": NaN}')
        self.assertFalse(_is_exact_int(False))
        self.assertTrue(_is_exact_int(0))

        with tempfile.TemporaryDirectory(prefix="frm05-unit-", dir=safe_scratch_base()) as td:
            ok, rc, payload, detail, leaked = _run_noefi_control(Path(td), "UNIT-CANARY-FRM05")
            self.assertTrue(ok, detail)
            self.assertEqual(rc, 2)
            self.assertFalse(leaked)
            self.assertEqual(payload["status"], "did_not_run")


if __name__ == "__main__":
    raise SystemExit(main())
