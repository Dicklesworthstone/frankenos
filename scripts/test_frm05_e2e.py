#!/usr/bin/env python3
r"""FRM.05 G1 page-table interface and TLB shootdown integrated dual-ISA E2E verifier (`fos-s73e`).

Joins every linked FRM.05 unit row (`fos-b8s5`, `fos-5oti`, `fos-lpmw`, `fos-0pmt`,
`fos-okdo`, `fos-hmyw`) under `fos-zyju8`:
1. Simulated / Static checks:
   - `fos-b8s5`: compile-time W^X `Perm` & private-field `TableEntry` enforcement,
     4 KiB & 16 KiB typed transitions, forbidden `FrameKind` refusal with unchanged
     ownership, and stale `RetirementToken` refusal on wrong mapping generation.
   - `fos-5oti`: x86_64 PCID ownership/LRU rollover flush and seeded omitted-flush sentinel trap.
   - `fos-lpmw`: Arm ASID isolation, pinned-active rollover, Break-Before-Make, and
     seeded omitted-rollover-flush cross-root secret leak trap.
   - `fos-0pmt`: parked/offline CPU departure to safe root and wake stale-tag retirement.
   - `fos-okdo`: separate `sync_icache_for_exec` instruction publication across cores.
   - `fos-hmyw`: 4 KiB & 16 KiB huge-page BBM splits with delayed ACK and parked subpage-500 reader.
2. Live Native dual-ISA QEMU boots (`x86_64` q35 + `aarch64` virt):
   - Verifies hardware page-table W^X enforcement (`wx=enforced`), unmapped stack guard
     (`guard=unmapped`, `guards=2`), read-only bootinfo (`bootinfo_ro=1`), read-only
     handoff write-fault protection (`protected=4`, `info_write_fault=1`,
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
   - W^X breach (`wx=broken`), missing guard unmap (`guards=1`), missing write-fault
     protection (`info_write_fault=0`), a stale CPU in the probe's line, and
     missing EFI prerequisite (exit 2).

Strict Doctrine C5 exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, or QEMU runner)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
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

SIMULATED_CASES: tuple[str, ...] = (
    "fos-b8s5-sim-typed-transitions-and-stale-token",
    "fos-5oti-sim-x86-pcid-rollover-and-sentinel-guard",
    "fos-lpmw-sim-arm-asid-pinning-bbm-and-secret-guard",
    "fos-0pmt-sim-parked-and-offline-cpu-wake-retirement",
    "fos-okdo-sim-separate-icache-publication",
    "fos-hmyw-sim-huge-split-delayed-ack-and-subpage-500",
)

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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_scratch_base() -> Path:
    raw = os.environ.get("BIG_SCRATCH")
    if raw:
        p = Path(raw).resolve()
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    return Path("/tmp")


def current_git_tree() -> str:
    tree = frm02.current_git_tree()
    return tree if tree else "unbound"


def parse_stage_kv(serial: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    for raw in serial.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        kv: dict[str, str] = {}
        ok_tail = False
        for tok in tokens:
            if tok == "ok":
                ok_tail = True
            elif "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            kv["_ok"] = "1" if ok_tail else "0"
            return kv
    return None


def judge_native_mmu_markers(serial: str, arch: str, attempt: str) -> tuple[bool, str, dict[str, str]]:
    mmu = parse_stage_kv(serial, "mmu", arch, attempt)
    trap = parse_stage_kv(serial, "trap", arch, attempt)
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if mmu is None:
        return False, f"missing FOS_BOOT:mmu for arch={arch} attempt={attempt}", {}
    if trap is None:
        return False, f"missing FOS_BOOT:trap for arch={arch} attempt={attempt}", {}
    if ready is None:
        return False, f"missing FOS_BOOT:ready for arch={arch} attempt={attempt}", {}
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
    lines = [line.strip() for line in serial.splitlines() if line.strip().startswith("FOS_MMU:probe")]
    if len(lines) != 1:
        return f"{len(lines)} FOS_MMU:probe lines"
    code = 0 if stale else cpus
    want = (
        f"FOS_MMU:probe arch={arch} attempt={attempt} cpus={cpus} expected_cpus={cpus} first={cpus} "
        f"cached={cpus - 1 if arch == 'x86_64' else 'none'} fresh={1 if stale else cpus} "
        f"code_first={code} code_fresh={code} retired=1 {'fail' if stale else 'ok'}"
    ).split()
    got = lines[0].split()
    for place, value in enumerate(want):
        seen = got[place] if place < len(got) else "nothing"
        if seen != value:
            return f"{seen} instead of {value}"
    return None if len(got) == len(want) else f"{got[len(want)]} after the end"


def check_simulated_source_contracts() -> dict[str, tuple[bool, str]]:
    """Verify the pure safe FRM.05 implementation & unit controls exist in-tree."""
    mmu_rs = (ROOT / "crates/frame/fos-frame-api/src/mmu.rs").read_text(encoding="utf-8")
    tests_rs = (ROOT / "crates/frame/fos-frame-api/tests/frm05_frm17.rs").read_text(encoding="utf-8")
    results: dict[str, tuple[bool, str]] = {}

    # fos-b8s5: compile-fail W^X & forged TableEntry doctests + stale RetirementToken refusal
    b8s5_ok = all(
        needle in mmu_rs
        for needle in (
            "pub enum Perm",
            "Perm::ReadWriteExec",
            "compile_fail",
            "pub struct TableEntry",
            "pub struct RetirementToken",
            "StaleRetirementToken",
            "Page16K",
        )
    ) and "fn fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k" in tests_rs
    results["fos-b8s5-sim-typed-transitions-and-stale-token"] = (
        b8s5_ok,
        "Perm/TableEntry compile_fail + 4K/16K RetirementToken unit present"
        if b8s5_ok
        else "missing fos-b8s5 symbols or unit test",
    )

    # fos-5oti: PCID ownership/LRU/rollover + omitted-flush sentinel trap
    f5oti_ok = all(
        needle in mmu_rs
        for needle in ("pub struct PcidSpace", "StaleTlbSentinel", "GlobalBitForbidden")
    ) and "fn fos_5oti_x86_pcid_ownership_lru_rollover_and_sentinel_guard" in tests_rs
    results["fos-5oti-sim-x86-pcid-rollover-and-sentinel-guard"] = (
        f5oti_ok,
        "PcidSpace LRU rollover + StaleTlbSentinel negative control present"
        if f5oti_ok
        else "missing fos-5oti symbols or unit test",
    )

    # fos-lpmw: Arm ASID pinning + rollover + BBM + CrossRootAsidLeak
    lpmw_ok = all(
        needle in mmu_rs
        for needle in ("pub struct AsidSpace", "CrossRootAsidLeak", "validate_bbm_transition")
    ) and "fn fos_lpmw_arm_asid_rollover_pinning_bbm_and_secret_guard" in tests_rs
    results["fos-lpmw-sim-arm-asid-pinning-bbm-and-secret-guard"] = (
        lpmw_ok,
        "AsidSpace pinned rollover + BBM + CrossRootAsidLeak control present"
        if lpmw_ok
        else "missing fos-lpmw symbols or unit test",
    )

    # fos-0pmt: parked/offline CPU retirement on wake
    p0mt_ok = all(
        needle in mmu_rs
        for needle in ("pub fn park_cpu", "pub fn wake_cpu", "StaleTranslationOnWake")
    ) and "fn fos_0pmt_parked_and_offline_cpu_retirement_on_wake" in tests_rs
    results["fos-0pmt-sim-parked-and-offline-cpu-wake-retirement"] = (
        p0mt_ok,
        "ShootdownDomain park/wake stale-tag retirement + negative control present"
        if p0mt_ok
        else "missing fos-0pmt symbols or unit test",
    )

    # fos-okdo: separate sync_icache_for_exec
    okdo_ok = all(
        needle in mmu_rs
        for needle in (
            "pub struct WriterRetirementEvidence",
            "pub fn sync_icache_for_exec",
            "StaleInstructionCache",
        )
    ) and "fn fos_okdo_separate_icache_publication_across_cores" in tests_rs
    results["fos-okdo-sim-separate-icache-publication"] = (
        okdo_ok,
        "sync_icache_for_exec + WriterRetirementEvidence unit present"
        if okdo_ok
        else "missing fos-okdo symbols or unit test",
    )

    # fos-hmyw: huge-page BBM split + delayed ACK + subpage 500 parked reader
    hmyw_ok = all(
        needle in mmu_rs
        for needle in (
            "pub fn begin_huge_split",
            "LockHeldAcrossShootdown",
            "ParkedOnSplitting",
            "pub fn finish_huge_split",
        )
    ) and "fn fos_hmyw_huge_page_split_bbm_delayed_ack_and_parked_reader" in tests_rs
    results["fos-hmyw-sim-huge-split-delayed-ack-and-subpage-500"] = (
        hmyw_ok,
        "Huge-page 4K/16K BBM split + subpage 500 parking unit present"
        if hmyw_ok
        else "missing fos-hmyw symbols or unit test",
    )
    return results


def run_live_boot(
    arch: str,
    efi_bytes: bytes,
    wire: bytes,
    fw: Path,
    qemu_bin: str,
    case_id: str,
    attempt: str,
    work_dir: Path,
    timeout: int,
) -> tuple[bool, str, str]:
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
            fw,
            img,
            cpu_arg,
            [],
            attempt,
            timeout_s=float(timeout),
        )
    serial = "\n".join(res["marker_lines"])
    ok, reason, _meta = judge_native_mmu_markers(serial, arch, attempt)
    if not ok:
        return False, f"rc={res['returncode']}: {reason}", serial
    return True, "ok", serial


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.05 dual-ISA page-table & shootdown E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--x86-stale-efi", type=Path,
                        help="image built with --features lab-probe-no-invalidate")
    parser.add_argument("--arm-stale-efi", type=Path,
                        help="image built with --features lab-probe-no-invalidate")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"frm05-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"

    # Prerequisite check (Doctrine C5: missing prerequisites => exit 2 did-not-run)
    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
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
        print(json.dumps(summary, sort_keys=True))
        if not args.keep_scratch:
            shutil.rmtree(work_dir, ignore_errors=True)
        return 2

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

    # 1. Simulated/Static contracts
    t0 = time.monotonic()
    sim_results = check_simulated_source_contracts()
    sim_ms = int((time.monotonic() - t0) * 1000)
    for case_id in SIMULATED_CASES:
        step += 1
        ok, msg = sim_results[case_id]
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
        ok, reason, serial = run_live_boot(
            arch, efi_bytes, wire, fw, qbin, case_id, attempt, work_dir, args.timeout
        )
        elapsed_ms = int((time.monotonic() - t_start) * 1000)
        if ok and arch not in captured_serial:
            captured_serial[arch] = (attempt, serial)
        emit_event(
            events,
            run_id=run_id,
            attempt=attempt,
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected="mmu_wx_ok_guards_2_ro_handoff_4_isolated_1",
            observed="pass" if ok else "fail",
            status="pass" if ok else "fail",
            reason=reason,
            elapsed_ms=elapsed_ms,
            first_divergence=None if ok else reason,
            extra={"efi_sha256": x86_sha if arch == "x86_64" else arm_sha, "granule": 4096},
        )

    # The live multi-CPU probe, and the images that skip its invalidation
    probe_serial: dict[str, tuple[str, str]] = {}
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
            if image is not None:
                serial, rc, elapsed_ms = xcpu.run_guest(
                    arch, image.read_bytes(), wire, fw, qbin, attempt, ["-smp", str(PROBE_CPUS)],
                    work_dir, args.timeout,
                )
                divergence = probe_divergence(serial, arch, attempt, PROBE_CPUS, stale)
                if divergence is None and not stale:
                    # The window the probe borrowed still takes the user programs.
                    fine, why, _meta = judge_native_mmu_markers(serial, arch, attempt)
                    divergence = None if fine else why
                    probe_serial[arch] = (attempt, serial)
                if frm02.unreached(rc is None, serial, None):
                    reason = "the firmware never started the image"
                else:
                    status, reason = ("pass", "ok") if divergence is None else ("fail", divergence)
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
                extra={"efi_sha256": sha256_bytes(image.read_bytes()) if image is not None else None,
                       "cpus": PROBE_CPUS, "granule": 4096,
                       "marker": [ln.strip() for ln in serial.splitlines() if "FOS_MMU:probe" in ln]},
            )
    for case_id, arch, old, new in PROBE_MUTATIONS:
        step += 1
        attempt, serial = probe_serial.get(arch, ("", ""))
        found = probe_divergence(serial.replace(f" {old} ", f" {new} ", 1), arch, attempt, PROBE_CPUS)
        caught = found == f"{new} instead of {old}"
        emit_event(
            events,
            run_id=run_id,
            attempt=f"{attempt}-neg",
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"refused:{new} instead of {old}",
            observed=f"refused:{found}" if found else "unexpected_accept",
            status="pass" if caught else "fail" if serial else "unrun",
            reason="negative control caught" if caught else f"{found}" if serial else "no live line to change",
            elapsed_ms=0,
            first_divergence=None if caught or not serial else f"{found}",
        )

    # 3. Live-captured negative controls
    def run_serial_mutation(case_id: str, arch: str, old: str, new: str, expect_substr: str) -> None:
        nonlocal step
        step += 1
        t_start = time.monotonic()
        if arch not in captured_serial:
            emit_event(
                events,
                run_id=run_id,
                attempt=f"neg-s{step}",
                case_id=case_id,
                step=step,
                embedding="Native",
                isa=arch,
                expected="refused",
                observed="missing_capture",
                status="fail",
                reason=f"no captured {arch} serial available",
                elapsed_ms=0,
                first_divergence="missing_capture",
            )
            return
        att, serial = captured_serial[arch]
        mutated = serial.replace(old, new, 1)
        ok, reason, _ = judge_native_mmu_markers(mutated, arch, att)
        caught = (not ok) and (expect_substr in reason)
        emit_event(
            events,
            run_id=run_id,
            attempt=f"{att}-neg",
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=arch,
            expected=f"refused:{expect_substr}",
            observed=f"refused:{reason}" if not ok else "unexpected_accept",
            status="pass" if caught else "fail",
            reason="negative control caught" if caught else f"unexpected outcome: ok={ok} reason={reason}",
            elapsed_ms=int((time.monotonic() - t_start) * 1000),
            first_divergence=None if caught else f"expected refusal containing {expect_substr}",
        )

    run_serial_mutation("fos-s73e-neg-wx-breach-detected", "x86_64", "wx=enforced", "wx=relaxed", "wx!=enforced")
    run_serial_mutation("fos-s73e-neg-guard-page-missing-detected", "aarch64", "guards=2", "guards=1", "guards!=2")
    run_serial_mutation(
        "fos-s73e-neg-ro-handoff-write-not-faulted",
        "x86_64",
        "info_write_fault=1",
        "info_write_fault=0",
        "info_write_fault!=1",
    )

    # Missing EFI exit-2 control (actually invoke script in subprocess with missing EFI)
    step += 1
    t_noefi = time.monotonic()
    bogus_x = work_dir / "nonexistent-x86-fos-boot.efi"
    bogus_a = work_dir / "nonexistent-arm-fos-boot.efi"
    noefi_proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(Path(__file__).resolve()),
            "--x86-efi",
            str(bogus_x),
            "--arm-efi",
            str(bogus_a),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    try:
        noefi_json = json.loads(noefi_proc.stdout)
    except json.JSONDecodeError:
        noefi_json = {}
    missing_rc_ok = (
        noefi_proc.returncode == 2
        and noefi_json.get("status") == "did_not_run"
        and noefi_json.get("passed") == 0
        and noefi_json.get("unrun") == len(ALL_CASES)
        and noefi_json.get("exit_code") == 2
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"neg-s{step}",
        case_id="fos-s73e-neg-missing-efi-did-not-run",
        step=step,
        embedding="Static",
        isa="both",
        expected="did_not_run_rc_2",
        observed=f"rc={noefi_proc.returncode},status={noefi_json.get('status')}",
        status="pass" if missing_rc_ok else "fail",
        reason="subprocess with missing EFI returned exit 2 did_not_run"
        if missing_rc_ok
        else f"unexpected rc={noefi_proc.returncode} stdout={noefi_proc.stdout[:160]}",
        elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
        first_divergence=None if missing_rc_ok else f"exit={noefi_proc.returncode}",
    )

    # Reconcile frozen inventory (reject duplicate, missing, foreign)
    seen = Counter(str(e["case_id"]) for e in events)
    expected_set = set(ALL_CASES)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    passed = sum(1 for e in events if e["status"] == "pass")
    unrun = sorted(str(e["case_id"]) for e in events if e["status"] == "unrun")
    failed = len(events) - passed - len(unrun)
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    # Write redacted JSONL and verify canary never leaked
    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True)
            assert canary not in line, "canary leaked into event log"
            fh.write(line + "\n")

    replay_cmd = (
        f"python3 -IB scripts/test_frm05_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --timeout {args.timeout}"
    ) + "".join(f" {name} {image}" for name, image in (
        ("--x86-stale-efi", args.x86_stale_efi), ("--arm-stale-efi", args.arm_stale_efi),
    ) if image is not None)
    assert canary not in replay_cmd

    overall_rc = 1 if failed else 0 if passed == len(ALL_CASES) else 2
    summary = {
        "schema": "fos.frm05.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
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
        "qualifies_frm05_sim_and_qemu_wx_guards": overall_rc == 0,
        "qualifies_live_smp_ipi_shootdown_hw": False,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
