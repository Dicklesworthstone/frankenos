#!/usr/bin/env python3
r"""FRM.03 G0 live QEMU aarch64 early bring-up verification harness (`fos-whf6d`: `fos-typ`, `fos-hoi`, `fos-91l`).

Builds a pure-Python FAT16 EFI System Partition image containing the freestanding
`fos-boot.efi` (`aarch64-unknown-uefi`) binary and `\EFI\FOS\BOOT.CFG`,
boots REAL headless `qemu-system-aarch64 -machine virt` under EDK2 UEFI firmware
across BOTH ACPI and Device-Tree (`acpi=off`) discovery, GICv3 and default virt,
named `neoverse-n1` + `max` lanes, Armv8.0 `cortex-a53` refusal, unsupported granule
refusal, and disabled-entropy refusal — judged by `LAB.06` (`scripts/check_lab06.py`).

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every frozen live QEMU + negative control case passed)
  1 = failed (at least one case failed or guest hung)
  2 = did-not-run (missing QEMU, missing EDK2 firmware, or missing compiled `fos-boot.efi`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402
from test_frm02_e2e import build_fat16_esp_image, current_git_tree, safe_scratch_base  # noqa: E402

DEFAULT_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"


def run_qemu_arm_case(
    qemu_bin: str,
    firmware_path: str,
    img_path: Path,
    machine_arg: str,
    cpu_arg: str,
    extra_args: list[str],
    attempt: str,
    timeout_s: float = 20.0,
) -> dict[str, object]:
    argv = [
        qemu_bin,
        "-machine",
        machine_arg,
        "-cpu",
        cpu_arg,
        "-m",
        "128M",
        "-nographic",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={firmware_path}",
        "-drive",
        f"if=virtio,format=raw,readonly=on,file={img_path}",
        *extra_args,
    ]
    t0 = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        raw_out = proc.stdout.decode("utf-8", errors="replace")
        rc: int | None = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_bytes = exc.stdout if isinstance(exc.stdout, bytes) else b""
        raw_out = raw_bytes.decode("utf-8", errors="replace")
        rc = None
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    clean_out = lab06.ANSI_CSI_RE.sub("", raw_out).replace("\r\n", "\n").replace("\r", "\n")
    marker_lines = [ln.strip() for ln in clean_out.splitlines() if ln.strip().startswith("FOS_BOOT:")]
    judged = lab06.parse_and_judge_markers("\n".join(marker_lines), "aarch64", attempt)
    return {
        "timed_out": timed_out,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "marker_lines": marker_lines,
        "judged": judged,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FRM.03 live QEMU aarch64 E2E harness (fos-whf6d).")
    parser.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    run_id = f"frm03-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    qemu_bin = shutil.which("qemu-system-aarch64")
    firmware_path = lab06.find_edk2_firmware("aarch64")

    if qemu_bin is None or firmware_path is None or not args.efi.is_file():
        missing = []
        if qemu_bin is None:
            missing.append("qemu-system-aarch64")
        if firmware_path is None:
            missing.append("edk2-aarch64-code.fd")
        if not args.efi.is_file():
            missing.append(str(args.efi))
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "evidence_class": "Native",
                    "qualifies_frm03_qemu_aarch64": False,
                    "qualifies_apple_virtualization_framework": False,
                    "missing_prerequisites": missing,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    efi_bytes = args.efi.read_bytes()
    efi_sha = hashlib.sha256(efi_bytes).hexdigest()
    scratch = safe_scratch_base() / f"frm03-e2e-{uuid.uuid4().hex[:10]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = scratch / "events.jsonl"

    cases = [
        (
            "fos-typ-hoi-acpi-gicv3-max",
            "frm03-acpi-max",
            "virt,gic-version=3",
            "max",
            [],
            "attempt=frm03-acpi-max\n",
            "pass",
            ("desc=acpi", "gic=3", "wx=enforced", "wxn=1", "brk_ec=0x3c", "abort_ec=0x25", "far_matched=1", "source=gicv3_generic_timer", "deferred_while_masked=1"),
        ),
        (
            "fos-typ-hoi-dtb-gicv3-max",
            "frm03-dtb-max",
            "virt,gic-version=3,acpi=off",
            "max",
            [],
            "attempt=frm03-dtb-max\n",
            "pass",
            ("desc=dtb", "gic=3", "wx=enforced", "wxn=1", "brk_ec=0x3c", "abort_ec=0x25", "source=gicv3_generic_timer", "ppi=30"),
        ),
        (
            "fos-typ-neoverse-n1-efi-rng",
            "frm03-n1-rng",
            "virt,gic-version=3",
            "neoverse-n1",
            ["-device", "virtio-rng-pci"],
            "attempt=frm03-n1-rng\n",
            "pass",
            ("pan=1", "lse=1", "entropy_sources=1", "source=gicv3_generic_timer"),
        ),
        (
            "fos-typ-armv80-cortex-a53-refused",
            "frm03-a53-refuse",
            "virt,gic-version=3",
            "cortex-a53",
            [],
            "attempt=frm03-a53-refuse\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=pan", "fail"),
        ),
        (
            "fos-typ-unsupported-granule-refused",
            "frm03-bad-granule",
            "virt,gic-version=3",
            "max",
            [],
            "attempt=frm03-bad-granule\ngranule=65536\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=unsupported_granule", "fail"),
        ),
        (
            "fos-typ-no-entropy-refused",
            "frm03-no-rng",
            "virt,gic-version=3",
            "neoverse-n1",
            [],
            "attempt=frm03-no-rng\n",
            "refuse",
            ("FOS_BOOT:handoff", "reason=no_entropy_source", "fail"),
        ),
        (
            "fos-91l-default-lab06-virt-compat",
            "frm03-default-virt",
            "virt",
            "max",
            [],
            "attempt=frm03-default-virt\n",
            "pass",
            ("brk_count=1", "abort_count=1", "deferred_while_masked=1"),
        ),
    ]

    events: list[dict[str, object]] = []
    failures: list[str] = []
    acpi_markers: list[str] = []

    for step, (cid, attempt, mach, cpu_arg, extra_args, cfg_text, mode, req_tokens) in enumerate(cases, 1):
        img = build_fat16_esp_image(
            scratch / f"{cid}.img",
            efi_bytes,
            b"BOOTAA64EFI",
            cfg_text.encode("utf-8"),
        )
        res = run_qemu_arm_case(
            qemu_bin, firmware_path, img, mach, cpu_arg, extra_args, attempt, timeout_s=args.timeout
        )
        markers: list[str] = res["marker_lines"]  # type: ignore[assignment]
        joined = "\n".join(markers)
        judged: dict[str, object] = res["judged"]  # type: ignore[assignment]
        div: str | None = None
        if res["timed_out"]:
            div = f"guest hung past {args.timeout}s (markers={markers})"
        elif mode == "pass":
            if judged.get("verdict") != "passed":
                div = f"expected LAB.06 pass, got {judged} (markers={markers})"
            else:
                for tok in req_tokens:
                    if tok not in joined:
                        div = f"missing required marker token {tok!r} in {markers}"
                        break
            if cid == "fos-typ-hoi-acpi-gicv3-max" and div is None:
                acpi_markers = list(markers)
        else:
            if judged.get("verdict") == "passed":
                div = f"refusal case unexpectedly passed LAB.06 judge (markers={markers})"
            elif any("FOS_BOOT:ready" in m for m in markers):
                div = f"refusal case emitted ready marker (markers={markers})"
            else:
                for tok in req_tokens:
                    if tok not in joined:
                        div = f"missing refusal token {tok!r} in {markers}"
                        break
        if div is not None:
            failures.append(f"{cid}: {div}")
        events.append(
            {
                "run": run_id,
                "step": step,
                "case": cid,
                "tree": tree,
                "arch": "aarch64",
                "machine": mach,
                "cpu": cpu_arg,
                "attempt": attempt,
                "efi_sha256": efi_sha[:16],
                "mode": mode,
                "judged_verdict": judged.get("verdict"),
                "stages_passed": judged.get("stages_passed"),
                "marker_lines": markers,
                "elapsed_ms": res["elapsed_ms"],
                "first_divergence": div,
            }
        )

    # Step 8-10: Negative controls on LAB.06 judge (`fos-hoi`/`fos-91l`):
    #   - suppressing `timer` marker from real captured output MUST fail,
    #   - stale/foreign attempt ID MUST fail,
    #   - silent exit (empty stream) MUST fail.
    corrupt_stream = "\n".join(
        m for m in acpi_markers if not m.startswith("FOS_BOOT:timer")
    )
    corrupt_judged = lab06.parse_and_judge_markers(corrupt_stream, "aarch64", "frm03-acpi-max")
    corrupt_div = (
        None
        if (acpi_markers and corrupt_judged.get("verdict") == "failed")
        else f"judge failed to reject suppressed timer marker: {corrupt_judged}"
    )
    if corrupt_div is not None:
        failures.append(f"fos-hoi-judge-rejects-suppressed-timer: {corrupt_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 1,
            "case": "fos-hoi-judge-rejects-suppressed-timer",
            "tree": tree,
            "arch": "aarch64",
            "judged_verdict": corrupt_judged.get("verdict"),
            "error_code": corrupt_judged.get("error_code"),
            "first_divergence": corrupt_div,
        }
    )

    stale_judged = lab06.parse_and_judge_markers(
        "\n".join(acpi_markers), "aarch64", "frm03-foreign-attempt"
    )
    stale_div = (
        None
        if (
            acpi_markers
            and stale_judged.get("verdict") == "failed"
            and stale_judged.get("error_code") == "ForeignAttemptMarker"
        )
        else f"judge failed to reject stale/foreign attempt stream: {stale_judged}"
    )
    if stale_div is not None:
        failures.append(f"fos-91l-judge-rejects-stale-attempt: {stale_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 2,
            "case": "fos-91l-judge-rejects-stale-attempt",
            "tree": tree,
            "arch": "aarch64",
            "judged_verdict": stale_judged.get("verdict"),
            "error_code": stale_judged.get("error_code"),
            "first_divergence": stale_div,
        }
    )

    silent_judged = lab06.parse_and_judge_markers("", "aarch64", "frm03-silent-exit")
    silent_div = (
        None
        if (
            silent_judged.get("verdict") == "failed"
            and silent_judged.get("error_code") == "MissingMandatoryStages"
        )
        else f"judge failed to reject silent exit stream: {silent_judged}"
    )
    if silent_div is not None:
        failures.append(f"fos-91l-judge-rejects-silent-exit: {silent_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 3,
            "case": "fos-91l-judge-rejects-silent-exit",
            "tree": tree,
            "arch": "aarch64",
            "judged_verdict": silent_judged.get("verdict"),
            "error_code": silent_judged.get("error_code"),
            "first_divergence": silent_div,
        }
    )

    with events_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    passed = len(events) - len(failures)
    status = "passed" if not failures else "failed"
    summary = {
        "run": run_id,
        "tree": tree,
        "arch": "aarch64",
        "evidence_class": "Native",
        "efi_sha256": efi_sha,
        "firmware_path": firmware_path,
        "qemu_bin": qemu_bin,
        "status": status,
        "qualifies_frm03_qemu_aarch64": not failures,
        "qualifies_apple_virtualization_framework": False,
        "cases_total": len(events),
        "cases_passed": passed,
        "cases_failed": len(failures),
        "failures": failures,
        "events_path": str(events_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
