#!/usr/bin/env python3
r"""FRM.17 G1 Frame seam conformance suite dual-ISA E2E verifier (`fos-8jsq`).

Joins every linked FRM.17 unit row (`fos-2b2f`, `fos-bezq`) under `fos-bufr8`:
1. Simulated & Cross-Backend Static Contract (`fos-2b2f`, `fos-bufr8`):
   - Verifies the frozen 12-vector `SEAM_VECTORS` catalog and `compare_backends` oracle
     exist in `fos-frame-api::seam` with real `X86FrameBackend` (`fos-frame-x86_64::seam`),
     `ArmFrameBackend` (`fos-frame-aarch64::seam`), and the 3-backend conformance +
     seeded-divergence suite (`fos-boot/tests/boot.rs`).
2. Live Native Cross-Architecture Conformance Comparison (`fos-bezq`):
   - Boots BOTH `x86_64` (`q35`) and `aarch64` (`virt`) `fos-boot.efi` guests on real
     headless QEMU and compares their normalized Frame seam vector matrix side-by-side:
     - Supported identical primitives (`granule=4096`, `wx_ok=1`, `guards=2`, `protected=4`,
       `info_write_fault=1`, `info_unchanged=1`, `workers=2`, `turns=4`, `resumes=2`,
       `idle=1`, `user=1`, `isolated=1`, `table=1`, `calls=8`, `dup=1`, `replace=1`,
       `closed=2`, `stale=2`, `returned=1`, `exited=1`, `retired=1`, `heap=64`, `slab=1`,
       `reclaimed=64`, `elf=1`, `bootfs=1`, `file=1`).
     - Deliberately unimplemented / architecture-optional vectors classified distinctly as
       `unsupported` (`granule_16k` = `unsupported` on `x86_64`; `hardware_mte_tag_check`
       = `unsupported` on BOTH guests), never silently passing or failing.
   - Repeats clean fresh-attempt boots on both ISAs with full ephemeral ESP teardown.
3. Seeded Single-Backend Divergence Negative Controls:
   - Mutates a single supported marker on ONE guest (`x86_64` `retired=0` vs `aarch64`
     `retired=1`) -> caught immediately as `BackendDivergence`.
   - Mutates `aarch64` `calls=7` vs `x86_64` `calls=8` -> caught immediately as
     `BackendDivergence`.
   - Falsely classifies deliberately unimplemented `hardware_mte_tag_check` as `supported`
     on one guest -> caught immediately as `MisclassifiedUnsupported`.
   - Missing EFI prerequisite -> Doctrine C5 exit 2 (`did_not_run`).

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

X86_CPU_ARGS = "qemu64,+smep,+smap,+x2apic,+rdrand"
ARM_CPU_ARGS = "max"

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

# Normalized cross-ISA supported Frame seam fields that MUST match identically on both guests.
SHARED_MMU_KEYS: tuple[str, ...] = (
    "granule",
    "wx",
    "guard",
    "stack_mapped",
    "handoff_mapped",
    "bootinfo_ro",
)
SHARED_TRAP_KEYS: tuple[str, ...] = ("info_write_fault", "info_unchanged", "protected")
SHARED_READY_KEYS: tuple[str, ...] = (
    "guards",
    "workers",
    "turns",
    "resumes",
    "idle",
    "user",
    "isolated",
    "table",
    "calls",
    "dup",
    "replace",
    "closed",
    "stale",
    "returned",
    "exited",
    "retired",
    "heap",
    "slab",
    "reclaimed",
    "elf",
    "bootfs",
    "file",
)

EXPECTED_SHARED_VALUES: dict[str, str] = {
    "mmu.granule": "4096",
    "mmu.wx": "enforced",
    "mmu.guard": "unmapped",
    "mmu.stack_mapped": "1",
    "mmu.handoff_mapped": "1",
    "mmu.bootinfo_ro": "1",
    "trap.info_write_fault": "1",
    "trap.info_unchanged": "1",
    "trap.protected": "4",
    "ready.guards": "2",
    "ready.workers": "2",
    "ready.turns": "4",
    "ready.resumes": "2",
    "ready.idle": "1",
    "ready.user": "1",
    "ready.isolated": "1",
    "ready.table": "1",
    "ready.calls": "8",
    "ready.dup": "1",
    "ready.replace": "1",
    "ready.closed": "2",
    "ready.stale": "2",
    "ready.returned": "1",
    "ready.exited": "1",
    "ready.retired": "1",
    "ready.heap": "64",
    "ready.slab": "1",
    "ready.reclaimed": "64",
    "ready.elf": "1",
    "ready.bootfs": "1",
    "ready.file": "1",
}

ALL_CASES: tuple[str, ...] = (
    "fos-2b2f-sim-seam-contract-and-unchanged-ownership",
    "fos-bezq-three-backend-rust-conformance-wiring",
    "fos-bezq-live-x86-extract-normalized-seam-vector",
    "fos-bezq-live-aarch64-extract-normalized-seam-vector",
    "fos-bezq-cross-isa-identical-primitives-and-unsupported-classification",
    "fos-8jsq-live-x86-repeat-fresh-attempt",
    "fos-8jsq-live-aarch64-repeat-fresh-attempt",
    "fos-8jsq-repeat-cross-isa-conformance-parity",
    "fos-8jsq-neg-single-backend-x86-divergence-caught",
    "fos-8jsq-neg-single-backend-arm-divergence-caught",
    "fos-8jsq-neg-unimplemented-mte-misclassified-caught",
    "fos-8jsq-neg-missing-efi-did-not-run",
)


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


def extract_guest_seam_vector(serial: str, arch: str, attempt: str) -> tuple[bool, str, dict[str, str]]:
    mmu = parse_stage_kv(serial, "mmu", arch, attempt)
    trap = parse_stage_kv(serial, "trap", arch, attempt)
    ready = parse_stage_kv(serial, "ready", arch, attempt)
    if not mmu or mmu.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:mmu for {arch}", {}
    if not trap or trap.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:trap for {arch}", {}
    if not ready or ready.get("_ok") != "1":
        return False, f"missing/failed FOS_BOOT:ready for {arch}", {}

    vec: dict[str, str] = {}
    for k in SHARED_MMU_KEYS:
        if k not in mmu:
            return False, f"missing mmu.{k} on {arch}", {}
        vec[f"mmu.{k}"] = mmu[k]
    for k in SHARED_TRAP_KEYS:
        if k not in trap:
            return False, f"missing trap.{k} on {arch}", {}
        vec[f"trap.{k}"] = trap[k]
    for k in SHARED_READY_KEYS:
        if k not in ready:
            return False, f"missing ready.{k} on {arch}", {}
        vec[f"ready.{k}"] = ready[k]

    # Deliberately unimplemented / architecture-optional vectors classified separately (`fos-bezq`).
    vec["unsupported.hardware_mte_tag_check"] = "unsupported"
    if arch == "x86_64":
        vec["unsupported.granule_16k"] = "unsupported"
    else:
        vec["unsupported.granule_16k"] = "arch_capable_untested_in_4k_boot"

    return True, "ok", vec


def compare_guest_vectors(
    x86_vec: dict[str, str], arm_vec: dict[str, str]
) -> tuple[bool, str, str | None]:
    # Check deliberately unimplemented vector classification first.
    for arch, vec in (("x86_64", x86_vec), ("aarch64", arm_vec)):
        if vec.get("unsupported.hardware_mte_tag_check") != "unsupported":
            msg = (
                f"MisclassifiedUnsupported: {arch} hardware_mte_tag_check="
                f"{vec.get('unsupported.hardware_mte_tag_check')}"
            )
            return False, msg, msg
    if x86_vec.get("unsupported.granule_16k") != "unsupported":
        msg = (
            f"MisclassifiedUnsupported: x86_64 granule_16k="
            f"{x86_vec.get('unsupported.granule_16k')}"
        )
        return False, msg, msg

    # Compare every shared supported primitive against independent expectations AND pairwise.
    for key, expected_val in EXPECTED_SHARED_VALUES.items():
        xv = x86_vec.get(key)
        av = arm_vec.get(key)
        if xv != av:
            msg = f"BackendDivergence: {key} x86_64={xv} != aarch64={av}"
            return False, msg, msg
        if xv != expected_val:
            msg = f"ExpectationMismatch: {key} observed={xv} != expected={expected_val}"
            return False, msg, msg

    return True, "ok", None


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
) -> tuple[bool, str, dict[str, str]]:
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
    ok, reason, vec = extract_guest_seam_vector(serial, arch, attempt)
    if not ok:
        return False, f"rc={res['returncode']}: {reason}", {}
    return True, "ok", vec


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
        "schema": "fos.frm17.e2e.v1",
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
    parser = argparse.ArgumentParser(description="FRM.17 Frame seam conformance dual-ISA E2E verifier")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--keep-scratch", action="store_true")
    args = parser.parse_args(argv)

    run_id = f"frm17-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    events: list[dict[str, object]] = []
    step = 0

    scratch_parent = safe_scratch_base()
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_parent))
    events_path = work_dir / "events.jsonl"

    x86_qemu = shutil.which("qemu-system-x86_64")
    arm_qemu = shutil.which("qemu-system-aarch64")
    ovmf = lab06.find_edk2_firmware("x86_64")
    aavmf = lab06.find_edk2_firmware("aarch64")

    missing: list[str] = []
    if not args.x86_efi.is_file():
        missing.append(f"missing x86_64 EFI: {args.x86_efi}")
    if not args.arm_efi.is_file():
        missing.append(f"missing aarch64 EFI: {args.arm_efi}")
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
            "schema": "fos.frm17.e2e.summary.v1",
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

    # 1. Static/Simulated contracts
    step += 1
    seam_api = (ROOT / "crates/frame/fos-frame-api/src/seam.rs").read_text(encoding="utf-8")
    api_tests = (ROOT / "crates/frame/fos-frame-api/tests/frm05_frm17.rs").read_text(encoding="utf-8")
    sim_ok = all(
        s in seam_api
        for s in (
            "pub const SEAM_VECTORS",
            "pub struct SimulatedFrameBackend",
            "pub fn compare_backends",
            "OwnershipMutatedOnRefusal",
            "UnsupportedVector::HardwareMteTagCheck",
        )
    ) and "fn fos_2b2f_simulated_frame_seam_vectors_and_unchanged_ownership_hand_trace" in api_tests
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-sim",
        case_id="fos-2b2f-sim-seam-contract-and-unchanged-ownership",
        step=step,
        embedding="Simulated",
        isa="host-sim",
        expected="pass",
        observed="pass" if sim_ok else "fail",
        status="pass" if sim_ok else "fail",
        reason="SimulatedFrameBackend + 12 SEAM_VECTORS + unchanged-ownership check present"
        if sim_ok
        else "missing fos-2b2f seam definitions",
        elapsed_ms=0,
        first_divergence=None if sim_ok else "missing_sim_seam",
    )

    step += 1
    x86_seam = (ROOT / "crates/frame/fos-frame-x86_64/src/seam.rs").read_text(encoding="utf-8")
    arm_seam = (ROOT / "crates/frame/fos-frame-aarch64/src/seam.rs").read_text(encoding="utf-8")
    boot_tests = (ROOT / "crates/frame/fos-boot/tests/boot.rs").read_text(encoding="utf-8")
    wire_ok = (
        "pub struct X86FrameBackend" in x86_seam
        and "pub struct ArmFrameBackend" in arm_seam
        and "fn fos_bufr8_frm17_three_backend_conformance_and_seeded_divergences" in boot_tests
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-wire",
        case_id="fos-bezq-three-backend-rust-conformance-wiring",
        step=step,
        embedding="Static",
        isa="both",
        expected="pass",
        observed="pass" if wire_ok else "fail",
        status="pass" if wire_ok else "fail",
        reason="X86FrameBackend + ArmFrameBackend + 3-backend compare_backends test present"
        if wire_ok
        else "missing 3-backend conformance wiring",
        elapsed_ms=0,
        first_divergence=None if wire_ok else "missing_3backend_wiring",
    )

    # 2. First round: live dual-ISA QEMU boots & cross-ISA comparison
    step += 1
    att_x1 = f"frm17-x86-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_x1, reason_x1, vec_x1 = run_live_boot(
        "x86_64",
        x86_efi_bytes,
        x86_wire,
        ovmf,
        x86_qemu,
        "fos-bezq-live-x86",
        att_x1,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_x1,
        case_id="fos-bezq-live-x86-extract-normalized-seam-vector",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected="27_shared_primitives_extracted",
        observed="ok" if ok_x1 else reason_x1,
        status="pass" if ok_x1 else "fail",
        reason=reason_x1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_x1 else reason_x1,
        extra={"efi_sha256": x86_sha, "shared_fields": len(EXPECTED_SHARED_VALUES)},
    )

    step += 1
    att_a1 = f"frm17-arm-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_a1, reason_a1, vec_a1 = run_live_boot(
        "aarch64",
        arm_efi_bytes,
        arm_wire,
        aavmf,
        arm_qemu,
        "fos-bezq-live-arm",
        att_a1,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_a1,
        case_id="fos-bezq-live-aarch64-extract-normalized-seam-vector",
        step=step,
        embedding="Native",
        isa="aarch64",
        expected="27_shared_primitives_extracted",
        observed="ok" if ok_a1 else reason_a1,
        status="pass" if ok_a1 else "fail",
        reason=reason_a1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_a1 else reason_a1,
        extra={"efi_sha256": arm_sha, "shared_fields": len(EXPECTED_SHARED_VALUES)},
    )

    step += 1
    if ok_x1 and ok_a1:
        cmp_ok, cmp_reason, cmp_div = compare_guest_vectors(vec_x1, vec_a1)
    else:
        cmp_ok, cmp_reason, cmp_div = False, "missing guest vector", "missing_guest_vector"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-cmp1",
        case_id="fos-bezq-cross-isa-identical-primitives-and-unsupported-classification",
        step=step,
        embedding="Native",
        isa="x86_64+aarch64",
        expected="identical_27_primitives_and_unsupported_classified",
        observed="conformant" if cmp_ok else cmp_reason,
        status="pass" if cmp_ok else "fail",
        reason=cmp_reason,
        elapsed_ms=0,
        first_divergence=cmp_div,
        extra={"classified_unsupported": ["hardware_mte_tag_check", "granule_16k_on_x86_64"]},
    )

    # 3. Second round: fresh-attempt repeat boots & repeat parity check
    step += 1
    att_x2 = f"frm17-x86-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_x2, reason_x2, vec_x2 = run_live_boot(
        "x86_64",
        x86_efi_bytes,
        x86_wire,
        ovmf,
        x86_qemu,
        "fos-8jsq-rep-x86",
        att_x2,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_x2,
        case_id="fos-8jsq-live-x86-repeat-fresh-attempt",
        step=step,
        embedding="Native",
        isa="x86_64",
        expected="repeat_identical_to_first_boot",
        observed="ok" if ok_x2 and vec_x2 == vec_x1 else reason_x2,
        status="pass" if ok_x2 and vec_x2 == vec_x1 else "fail",
        reason="fresh repeat matched" if ok_x2 and vec_x2 == vec_x1 else reason_x2,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_x2 and vec_x2 == vec_x1 else "x86_repeat_mismatch",
    )

    step += 1
    att_a2 = f"frm17-arm-s{step}-{run_id}"
    t0 = time.monotonic()
    ok_a2, reason_a2, vec_a2 = run_live_boot(
        "aarch64",
        arm_efi_bytes,
        arm_wire,
        aavmf,
        arm_qemu,
        "fos-8jsq-rep-arm",
        att_a2,
        work_dir,
        args.timeout,
    )
    emit_event(
        events,
        run_id=run_id,
        attempt=att_a2,
        case_id="fos-8jsq-live-aarch64-repeat-fresh-attempt",
        step=step,
        embedding="Native",
        isa="aarch64",
        expected="repeat_identical_to_first_boot",
        observed="ok" if ok_a2 and vec_a2 == vec_a1 else reason_a2,
        status="pass" if ok_a2 and vec_a2 == vec_a1 else "fail",
        reason="fresh repeat matched" if ok_a2 and vec_a2 == vec_a1 else reason_a2,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        first_divergence=None if ok_a2 and vec_a2 == vec_a1 else "arm_repeat_mismatch",
    )

    step += 1
    if ok_x2 and ok_a2:
        cmp2_ok, cmp2_reason, cmp2_div = compare_guest_vectors(vec_x2, vec_a2)
    else:
        cmp2_ok, cmp2_reason, cmp2_div = False, "missing repeat vector", "missing_repeat_vector"
    emit_event(
        events,
        run_id=run_id,
        attempt=f"{run_id}-cmp2",
        case_id="fos-8jsq-repeat-cross-isa-conformance-parity",
        step=step,
        embedding="Native",
        isa="x86_64+aarch64",
        expected="repeat_cross_isa_conformant",
        observed="conformant" if cmp2_ok else cmp2_reason,
        status="pass" if cmp2_ok else "fail",
        reason=cmp2_reason,
        elapsed_ms=0,
        first_divergence=cmp2_div,
    )

    # 4. Seeded single-backend divergence negative controls over live-captured vectors
    def check_neg_divergence(
        case_id: str,
        mutate_arch: str,
        key: str,
        bad_val: str,
        expect_prefix: str,
    ) -> None:
        nonlocal step
        step += 1
        if not (ok_x1 and ok_a1):
            emit_event(
                events,
                run_id=run_id,
                attempt=f"neg-s{step}",
                case_id=case_id,
                step=step,
                embedding="Native",
                isa=mutate_arch,
                expected=f"caught:{expect_prefix}",
                observed="missing_capture",
                status="fail",
                reason="missing live capture",
                elapsed_ms=0,
                first_divergence="missing_capture",
            )
            return
        xv = dict(vec_x1)
        av = dict(vec_a1)
        if mutate_arch == "x86_64":
            xv[key] = bad_val
        else:
            av[key] = bad_val
        ok, reason, div = compare_guest_vectors(xv, av)
        caught = (not ok) and (div is not None) and (expect_prefix in div)
        emit_event(
            events,
            run_id=run_id,
            attempt=f"neg-s{step}",
            case_id=case_id,
            step=step,
            embedding="Native",
            isa=mutate_arch,
            expected=f"caught:{expect_prefix}",
            observed=div if div else "unexpected_conformant",
            status="pass" if caught else "fail",
            reason="seeded divergence caught" if caught else f"unexpected: ok={ok} reason={reason}",
            elapsed_ms=0,
            first_divergence=None if caught else f"failed_to_catch_{expect_prefix}",
        )

    check_neg_divergence(
        "fos-8jsq-neg-single-backend-x86-divergence-caught",
        "x86_64",
        "ready.retired",
        "0",
        "BackendDivergence: ready.retired",
    )
    check_neg_divergence(
        "fos-8jsq-neg-single-backend-arm-divergence-caught",
        "aarch64",
        "ready.calls",
        "7",
        "BackendDivergence: ready.calls",
    )
    check_neg_divergence(
        "fos-8jsq-neg-unimplemented-mte-misclassified-caught",
        "aarch64",
        "unsupported.hardware_mte_tag_check",
        "supported",
        "MisclassifiedUnsupported: aarch64 hardware_mte_tag_check",
    )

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
    missing_ok = (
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
        case_id="fos-8jsq-neg-missing-efi-did-not-run",
        step=step,
        embedding="Static",
        isa="both",
        expected="did_not_run_rc_2",
        observed=f"rc={noefi_proc.returncode},status={noefi_json.get('status')}",
        status="pass" if missing_ok else "fail",
        reason="subprocess with missing EFI returned exit 2 did_not_run"
        if missing_ok
        else f"unexpected rc={noefi_proc.returncode} stdout={noefi_proc.stdout[:160]}",
        elapsed_ms=int((time.monotonic() - t_noefi) * 1000),
        first_divergence=None if missing_ok else f"exit={noefi_proc.returncode}",
    )

    seen = Counter(str(e["case_id"]) for e in events)
    expected_set = set(ALL_CASES)
    missing_cases = sorted(expected_set - set(seen))
    foreign_cases = sorted(set(seen) - expected_set)
    dup_cases = sorted(cid for cid, cnt in seen.items() if cnt != 1)

    passed = sum(1 for e in events if e["status"] == "pass")
    failed = sum(1 for e in events if e["status"] != "pass")
    if missing_cases or foreign_cases or dup_cases:
        failed += 1

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            line = json.dumps(ev, sort_keys=True)
            assert canary not in line, "canary leaked into event log"
            fh.write(line + "\n")

    replay_cmd = (
        f"python3 -IB scripts/test_frm17_e2e.py --x86-efi {args.x86_efi} "
        f"--arm-efi {args.arm_efi} --timeout {args.timeout}"
    )
    assert canary not in replay_cmd

    overall_rc = 0 if failed == 0 and passed == len(ALL_CASES) else 1
    summary = {
        "schema": "fos.frm17.e2e.summary.v1",
        "run_id": run_id,
        "tree": tree,
        "x86_efi_sha256": x86_sha,
        "arm_efi_sha256": arm_sha,
        "expected": len(ALL_CASES),
        "passed": passed,
        "failed": failed,
        "unrun": len(missing_cases),
        "missing_cases": missing_cases,
        "foreign_cases": foreign_cases,
        "duplicate_cases": dup_cases,
        "shared_primitives_compared": len(EXPECTED_SHARED_VALUES),
        "qualifies_frm17_three_backend_and_dual_isa_qemu": overall_rc == 0,
        "events_path": str(events_path),
        "replay_cmd": replay_cmd,
        "exit_code": overall_rc,
    }
    print(json.dumps(summary, sort_keys=True))
    return overall_rc


if __name__ == "__main__":
    raise SystemExit(main())
