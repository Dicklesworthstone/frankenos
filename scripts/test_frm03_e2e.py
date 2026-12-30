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
  2 = did-not-run (missing QEMU, missing EDK2 firmware, or missing compiled `fos-boot.efi`;
      or, with no case failed, a case whose deadline passed before the firmware handed over)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
from pathlib import Path
import shutil
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402
import frame_evidence  # noqa: E402
from test_frm02_e2e import (  # noqa: E402
    LOADED, PAIR_MODES, SUPERVISED_MODES, build_fat16_esp_image, case_divergence, cleanup_case_artifacts,
    cleanup_suite_scratch, current_git_tree, disk_facts, finish_suite,
    StillDisk, image_divergence, run_qemu_case, safe_scratch_base, spoiled, suite_run, suite_status, probe_inputs, REFUSALS, VIRTIO_CONSOLE, VIRTIO_NET,
    VIRTIO_RNG, case_inventory, VIRT_NUMA_ARGS, VIRT_SMP_ARGS,
)

DEFAULT_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
# QEMU virt as this harness starts it, under ACPI or the device tree: the
# generic host bridge, the network function, the console and the boot disk.
# Identity and class only.
VIRT_INVENTORY = ("1b36:0008 060000", VIRTIO_NET, VIRTIO_CONSOLE, "1af4:1001 010000")


EXPECTED = (
    "fos-typ-hoi-acpi-gicv3-max", "fos-typ-hoi-dtb-gicv3-max", "fos-typ-neoverse-n1-efi-rng",
    "fos-typ-armv80-cortex-a53-refused", "fos-typ-unsupported-granule-refused",
    "fos-typ-no-entropy-refused", "fos-typ-unmapped-vectors", "fos-91l-default-lab06-virt-compat",
    "fos-w4qs-aarch64-smp-acpi", "fos-w4qs-aarch64-smp-dtb",
    "fos-m65l-aarch64-numa-acpi", "fos-m65l-aarch64-numa-dtb",
    "fos-n2tl3-dumpable-transfer", "fos-n2tl3-foreign-isa",
    "fos-bx7y4-aarch64-loaded-wx", "fos-bx7y4-aarch64-loaded-entry", "fos-bx7y4-aarch64-loaded-trap",
    "fos-bx7y4-aarch64-loaded-status", "fos-gmu0o.3.3-aarch64-loaded-kernel",
    "fos-lbmwn-aarch64-kill-restart", "fos-lsuqz-aarch64-linux-restart",
    "fos-w6o81-aarch64-disk-stands-still",
    "fos-nfxov-aarch64-service", "fos-nfxov-aarch64-service-received", "fos-nfxov-aarch64-service-dispatched",
    "fos-nfxov-aarch64-service-suspended",
    "fos-n2tl3-aarch64-kernel", "fos-n2tl3-aarch64-bootfs", "fos-n2tl3-aarch64-manifest",
    "fos-n2tl3-aarch64-signature", "fos-n2tl3-aarch64-handoff", "fos-n2tl3-aarch64-unsigned",
    "fos-n2tl3-aarch64-certificate", "fos-n2tl3-aarch64-release", "fos-n2tl3-aarch64-other-slot",
    "fos-n2tl3-aarch64-rollback", "fos-n2tl3-aarch64-unselected", "fos-n2tl3-aarch64-cross-isa",
    "fos-n2tl3-aarch64-no-chain", "fos-n2tl3-aarch64-oversize",
    "fos-n2tl3-aarch64-journal-mac", "fos-n2tl3-aarch64-no-journal", "fos-n2tl3-aarch64-journal-gen",
    "fos-n2tl3-aarch64-journal-floor", "fos-n2tl3-aarch64-journal-image", "fos-n2tl3-aarch64-journal-trial",
    "fos-hoi-judge-rejects-suppressed-timer", "fos-91l-judge-rejects-stale-attempt",
    "fos-91l-judge-rejects-silent-exit",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="FRM.03 live QEMU aarch64 E2E harness (fos-whf6d).")
    parser.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    parser.add_argument("--events", type=Path, default=None, help="Optional JSONL events output path")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="Longest a guest's serial output may stay silent, in seconds; 120 s caps each boot")
    args = parser.parse_args()

    run_id = suite_run("frm03")
    tree = current_git_tree()
    qemu_bin = shutil.which("qemu-system-aarch64")
    firmware_path = lab06.find_edk2_firmware("aarch64")

    # fos-uamkm: the check of a kernel thread's stack needs the names of the image.
    names = unnamed = None
    if args.efi.is_file():
        try:
            names = frame_evidence.image_names(args.efi)
        except (OSError, ValueError) as err:
            unnamed = f"{args.efi.with_name('fos_boot.pdb')}: {err}"

    if qemu_bin is None or firmware_path is None or names is None or tree == "unbound":
        missing = []
        if tree == "unbound":
            missing.append("matching index snapshot for Frame and scripts")
        if qemu_bin is None:
            missing.append("qemu-system-aarch64")
        if firmware_path is None:
            missing.append("edk2-aarch64-code.fd")
        if not args.efi.is_file():
            missing.append(str(args.efi))
        elif names is None:
            missing.append(unnamed)
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "cases_total": len(EXPECTED), "cases_passed": 0, "cases_failed": 0,
                    "cases_unrun": len(EXPECTED), "missing": EXPECTED,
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
    # fos-tk1b9: an image that may overrun EDK2's 128 KiB DXE stack fails before any boot, since
    # the overrun would hang the guest with no marker.
    budget = frame_evidence.STACK_BUDGET
    try:
        depth, chain = frame_evidence.stack_depth(efi_bytes)
        stack_problem = None if depth <= budget else f"static stack depth {depth} exceeds {budget}"
    except ValueError as err:
        depth, chain, stack_problem = None, [], f"static stack depth not bounded: {err}"
    stack = {"stack_depth": depth, "stack_budget": budget,
             "stack_chain": [f"{rva:#x}:{size}" for rva, size in chain]}
    # fos-uamkm: a thread that uses up its stack stops the machine, and only if an interrupt comes at its deepest point.
    threads, thread_problem = frame_evidence.thread_stack_record(efi_bytes, names)
    stack |= threads
    # fos-ourhk: the probe's files beside the loader take less than 64 KiB.
    room_problem = lab06.esp_room_problem([len(efi_bytes), 1 << 16])
    problems = [problem for problem in (stack_problem, thread_problem, room_problem) if problem]
    if problems:
        print(json.dumps({"run": run_id, "tree": tree, "arch": "aarch64", "evidence_class": "Native",
                          "efi_sha256": efi_sha, "status": "failed", "qualifies_frm03_qemu_aarch64": False,
                          "qualifies_apple_virtualization_framework": False, **stack,
                          "cases_total": len(EXPECTED), "cases_passed": 0, "cases_failed": 0,
                          "cases_unrun": len(EXPECTED), "failures": problems}, indent=2, sort_keys=True))
        return 1
    scratch = safe_scratch_base() / f"frm03-e2e-{uuid.uuid4().hex[:10]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = args.events if args.events is not None else (scratch / "events.jsonl")
    events_path.parent.mkdir(parents=True, exist_ok=True)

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
            "attempt=frm03-no-rng\ndisable_fw_rng=1\ndisable_hw_rng=1\n",
            "refuse",
            ("FOS_BOOT:handoff", "reason=no_entropy_source", "fail"),
        ),
        (
            "fos-typ-unmapped-vectors",
            "frm03-bad-vectors",
            "virt,gic-version=3",
            "max",
            [],
            "attempt=frm03-bad-vectors\nprobe_unmapped_vectors=1\n",
            "refuse",
            ("FOS_BOOT:trap", "reason=vector_mapping_invalid", "fail"),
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
        # FRM.07: four processors, listed by the ACPI tables and by the device tree.
        (
            "fos-w4qs-aarch64-smp-acpi",
            "frm03-smp-acpi",
            "virt,gic-version=3",
            "max",
            list(VIRT_SMP_ARGS),
            "attempt=frm03-smp-acpi\n",
            "pass",
            ("desc=acpi",),
        ),
        (
            "fos-w4qs-aarch64-smp-dtb",
            "frm03-smp-dtb",
            "virt,gic-version=3,acpi=off",
            "max",
            list(VIRT_SMP_ARGS),
            "attempt=frm03-smp-dtb\n",
            "pass",
            ("desc=dtb",),
        ),
        # FRM.07: two sockets of two cores of two threads over two NUMA nodes, placed by the PPTT,
        # SRAT and SLIT and by the device tree's cpu-map, numa-node-id and distance map.
        (
            "fos-m65l-aarch64-numa-acpi",
            "frm03-numa-acpi",
            "virt,gic-version=3",
            "max",
            list(VIRT_NUMA_ARGS),
            "attempt=frm03-numa-acpi\n",
            "pass",
            ("desc=acpi",),
        ),
        (
            "fos-m65l-aarch64-numa-dtb",
            "frm03-numa-dtb",
            "virt,gic-version=3,acpi=off",
            "max",
            list(VIRT_NUMA_ARGS),
            "attempt=frm03-numa-dtb\n",
            "pass",
            ("desc=dtb",),
        ),
        (
            "fos-n2tl3-dumpable-transfer", "frm03-dumpable", "virt,gic-version=3", "max",
            [], "attempt=frm03-dumpable\n", "refuse", ("FOS_BOOT:loader", "reason=unprotected_transfer", "fail"),
        ),
        (
            "fos-n2tl3-foreign-isa", "frm03-foreign-isa", "virt,gic-version=3", "max",
            [], "attempt=frm03-foreign-isa\n", "refuse", ("FOS_BOOT:loader", "reason=boot_info_isa", "fail"),
        ),
    ]
    for key, (reason, facts) in LOADED.items():
        cases.append((f"fos-bx7y4-aarch64-loaded-{key}", f"frm03-loaded-{key}", "virt,gic-version=3", "max", [],
                      f"attempt=frm03-loaded-{key}\nprobe_loaded={key}\n", "loaded", (f"reason={reason}", facts)))
    # fos-gmu0o.3.3: the program reads the serial port, which only the kernel's root has. If the processor
    # found the page and refused it, the program was not on its own root, and the reason is loaded_foreign_page.
    cases.append(("fos-gmu0o.3.3-aarch64-loaded-kernel", "frm03-loaded-kernel", "virt,gic-version=3", "max", [],
                  "attempt=frm03-loaded-kernel\nprobe_loaded=kernel\n", "loaded", ("reason=loaded_refused", None)))
    cases.append(("fos-lbmwn-aarch64-kill-restart", "frm03-restart", "virt,gic-version=3", "max", [],
                  "attempt=frm03-restart\nsupervise=restart\n", "restart", ("desc=acpi",)))
    cases.append(("fos-lsuqz-aarch64-linux-restart", "frm03-linux", "virt,gic-version=3", "max", [],
                  "attempt=frm03-linux\nsupervise=restart\npersonality=linux\n", "linux", ("desc=acpi",)))
    cases.append(("fos-w6o81-aarch64-disk-stands-still", "frm03-still", "virt,gic-version=3", "max", [],
                  "attempt=frm03-still\n", "pass", ("desc=acpi",)))
    # fos-nfxov: the linked client and its supervised console service, as on x86_64.
    for mode, (value, _) in PAIR_MODES.items():
        cases.append((f"fos-nfxov-aarch64-{mode}", f"frm03-{mode}", "virt,gic-version=3", "max", [],
                      f"attempt=frm03-{mode}\nservice={value}\n", mode, ("desc=acpi",)))

    for name, reason in REFUSALS.items():
        cases.append((f"fos-n2tl3-aarch64-{name}", f"frm03-{name}", "virt,gic-version=3", "max",
                      [], f"attempt=frm03-{name}\n", "refuse", ("FOS_BOOT:loader", f"reason={reason}", "fail")))

    info, _, _ = frm01.staging_inputs("aarch64")
    wire = frm01.encode_boot_info(info)
    frm01.decode_and_validate_boot_info(wire)
    exposed = tuple(e._replace(flags=0) if e.kind == frm01.KIND_LOADER_TRANSFER else e
                    for e in info.extents)
    bad_wires = {
        "fos-n2tl3-dumpable-transfer": frm01.encode_boot_info(info._replace(extents=exposed)),
        "fos-n2tl3-foreign-isa": frm01.encode_boot_info(frm01.make_valid_boot_info("x86_64")),
    }
    events: list[dict[str, object]] = []
    acpi_markers: list[str] = []

    for step, (cid, attempt, mach, cpu_arg, extra_args, cfg_text, mode, req_tokens) in enumerate(cases, 1):
        cfg_text = cfg_text.replace(f"attempt={attempt}\n", f"attempt={attempt}-{run_id}\n", 1)
        attempt += "-" + run_id
        img = build_fat16_esp_image(
            scratch / f"{cid}.img",
            efi_bytes,
            b"BOOTAA64EFI",
            (cfg_text + "probe_boot_info=1\n").encode("utf-8"),
            probe_inputs("aarch64", bad_wires.get(cid, wire), cid),
            disk_signature=secrets.randbits(32),
        )
        before = img.read_bytes()
        res = run_qemu_case(
            "aarch64", mach, qemu_bin, firmware_path, img, cpu_arg, extra_args, attempt, timeout_s=args.timeout,
            supervised=mode in SUPERVISED_MODES,
            still=StillDisk() if cid.endswith("-disk-stands-still") else None,
        )
        markers: list[str] = res["marker_lines"]  # type: ignore[assignment]
        judged: dict[str, object] = res["judged"]  # type: ignore[assignment]
        inventory = (case_inventory(VIRT_INVENTORY, extra_args) if mode in ("pass", *SUPERVISED_MODES, *PAIR_MODES)
                     else None)
        div = (image_divergence(before, img.read_bytes(), "unreached") if res["unreached"] else
               case_divergence(res, "aarch64", attempt, mode, req_tokens, inventory, disk_facts(img))
               or frame_evidence.component_divergence(res["component_trace"], "aarch64", attempt)
               or image_divergence(before, img.read_bytes(), mode))
        if cid == "fos-typ-hoi-acpi-gicv3-max" and div is None and not res["unreached"]:
            acpi_markers = list(markers)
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
                "efi_sha256": efi_sha,
                "image_sha256": hashlib.sha256(img.read_bytes()).hexdigest(),
                "replay_argv": res["argv"], "returncode": res["returncode"],
                "expected": req_tokens, "error_code": judged.get("error_code"),
                "mode": mode,
                "judged_verdict": judged.get("verdict"),
                "stages_passed": judged.get("stages_passed"),
                "marker_lines": res["component_trace"] if div is None else [],
                "pci_lines": res["pci_lines"] if div is None else [],
                "proc_lines": res["proc_lines"] if div is None else [],
                "svc_lines": res["svc_lines"] if div is None else [],
                "route_lines": res["route_lines"] if div is None else [],
                "refused_lines": res["refused_lines"] if div is None else [],
                "timer_lines": res["timer_lines"] if div is None else [],
                "threads_lines": res["threads_lines"] if div is None else [],
                "programs_lines": res["programs_lines"] if div is None else [],
                "console_sha256": (None if res["console"] is None
                                   else hashlib.sha256(res["console"]).hexdigest()),
                "elapsed_ms": res["elapsed_ms"],
                "unreached": res["unreached"], "qemu_said": res["qemu_said"],
                "held_ms": res["held_ms"], "spoiled": spoiled(before, img.read_bytes(), mode),
                "first_divergence": div,
            }
        )
        if div is None and not res["unreached"]:
            cleanup_case_artifacts(img)

    counts = finish_suite(events_path, events, EXPECTED, run_id, tree, "aarch64",
                          "frm03-acpi-max-" + run_id, acpi_markers, "timer")
    status, code = suite_status(counts)
    cleanup_suite_scratch(scratch, events_path, code, remove_all=bool(os.environ.get("FOS_FRAME_RUN")))
    summary = {
        "run": run_id,
        "tree": tree,
        "arch": "aarch64",
        "evidence_class": "Native",
        "efi_sha256": efi_sha,
        "firmware_path": firmware_path,
        "qemu_bin": qemu_bin,
        "status": status,
        "qualifies_frm03_qemu_aarch64": code == 0,
        "qualifies_apple_virtualization_framework": False,
        **stack,
        **counts,
        "events_path": str(events_path) if events_path.is_file() else None,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
