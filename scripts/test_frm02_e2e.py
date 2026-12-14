#!/usr/bin/env python3
r"""FRM.02 G0 live QEMU x86_64 early bring-up verification harness (`fos-2u1kb`: `fos-64e`, `fos-721`, `fos-how`).

Builds a pure-Python FAT16 EFI System Partition image containing the freestanding
`fos-boot.efi` (`x86_64-unknown-uefi`) binary and `\EFI\FOS\BOOT.CFG`,
boots REAL headless `qemu-system-x86_64` under EDK2 UEFI firmware, and judges the
captured COM1 `FOS_BOOT:` marker stream using `LAB.06` (`scripts/check_lab06.py`).

Strict Doctrine C5 three-state verdict contract:
  0 = passed (every frozen live QEMU + negative control case passed)
  1 = failed (at least one case failed or guest hung)
  2 = did-not-run (missing QEMU, missing EDK2 firmware, or missing compiled `fos-boot.efi`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"


def safe_scratch_base() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BIG_SCRATCH"):
        candidates.append(Path(os.environ["BIG_SCRATCH"]))
    candidates.append(Path("/Volumes/SANDISK_SSD/scratch"))
    candidates.append(Path(tempfile.gettempdir()))
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved != ROOT and ROOT not in resolved.parents:
            return resolved
    return Path("/tmp")


def current_git_tree() -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.stdout.strip()[:12] if proc.returncode == 0 else "unbound"


def build_fat16_esp_image(
    dest: Path,
    efi_bytes: bytes,
    efi_filename_83: bytes,
    boot_cfg_bytes: bytes,
) -> Path:
    """Create a 4 MiB MBR + FAT16 EFI System Partition disk image in pure Python."""
    assert len(efi_filename_83) == 11, "8.3 filename must be 11 ASCII bytes"
    sector_size = 512
    part_start_lba = 2048
    part_sectors = 6144  # 3 MiB -> 6063 data clusters (valid FAT16 range 4085..65524)
    total_sectors = part_start_lba + part_sectors
    rsvd_sectors = 1
    num_fats = 2
    fat_sectors = 24
    root_entries = 512
    root_sectors = (root_entries * 32) // sector_size  # 32
    data_start_rel = rsvd_sectors + num_fats * fat_sectors + root_sectors  # 81

    img = bytearray(total_sectors * sector_size)

    # 1. MBR partition table with 1 EFI System Partition (type 0xEF).
    mbr_entry = struct.pack(
        "<BBBBBBBBII",
        0x00,
        0xFE,
        0xFF,
        0xFF,
        0xEF,
        0xFE,
        0xFF,
        0xFF,
        part_start_lba,
        part_sectors,
    )
    img[446 : 446 + 16] = mbr_entry
    img[510] = 0x55
    img[511] = 0xAA

    p_off = part_start_lba * sector_size

    # 2. FAT16 BIOS Parameter Block.
    bpb = bytearray(sector_size)
    bpb[0:3] = b"\xEB\x3C\x90"
    bpb[3:11] = b"FRANKEN "
    struct.pack_into("<H", bpb, 11, sector_size)
    bpb[13] = 1  # sectors per cluster
    struct.pack_into("<H", bpb, 14, rsvd_sectors)
    bpb[16] = num_fats
    struct.pack_into("<H", bpb, 17, root_entries)
    struct.pack_into("<H", bpb, 19, part_sectors)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, fat_sectors)
    struct.pack_into("<H", bpb, 24, 63)
    struct.pack_into("<H", bpb, 26, 255)
    struct.pack_into("<I", bpb, 28, part_start_lba)
    bpb[36] = 0x80
    bpb[38] = 0x29
    struct.pack_into("<I", bpb, 39, 0x464F5302)
    bpb[43:54] = b"FRANKENOS  "
    bpb[54:62] = b"FAT16   "
    bpb[510] = 0x55
    bpb[511] = 0xAA
    img[p_off : p_off + sector_size] = bpb

    # 3. Cluster allocator + FAT table.
    fat = [0] * (fat_sectors * sector_size // 2)
    fat[0] = 0xFFF8
    fat[1] = 0xFFFF
    next_cluster = 2

    def alloc_chain(payload: bytes) -> int:
        nonlocal next_cluster
        n_clus = max(1, (len(payload) + sector_size - 1) // sector_size)
        first = next_cluster
        for i in range(n_clus):
            c = first + i
            fat[c] = (c + 1) if i + 1 < n_clus else 0xFFFF
            lba = part_start_lba + data_start_rel + (c - 2)
            chunk = payload[i * sector_size : (i + 1) * sector_size]
            img[lba * sector_size : lba * sector_size + len(chunk)] = chunk
        next_cluster += n_clus
        return first

    def dir_entry(name83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
        entry = bytearray(32)
        entry[0:11] = name83
        entry[11] = attr
        struct.pack_into("<H", entry, 26, first_cluster)
        struct.pack_into("<I", entry, 28, size)
        return bytes(entry)

    # Reserve directory clusters: 2 = /EFI, 3 = /EFI/BOOT, 4 = /EFI/FOS.
    efi_dir_c = next_cluster
    fat[efi_dir_c] = 0xFFFF
    next_cluster += 1
    boot_dir_c = next_cluster
    fat[boot_dir_c] = 0xFFFF
    next_cluster += 1
    fos_dir_c = next_cluster
    fat[fos_dir_c] = 0xFFFF
    next_cluster += 1

    efi_file_c = alloc_chain(efi_bytes)
    cfg_file_c = alloc_chain(boot_cfg_bytes)

    def write_cluster(c: int, data: bytes) -> None:
        lba = part_start_lba + data_start_rel + (c - 2)
        img[lba * sector_size : lba * sector_size + len(data)] = data

    # Root directory -> EFI
    root_off = (part_start_lba + rsvd_sectors + num_fats * fat_sectors) * sector_size
    img[root_off : root_off + 32] = dir_entry(b"EFI        ", 0x10, efi_dir_c, 0)

    # /EFI -> ., .., BOOT, FOS (strict 8.3 short directory names)
    efi_dir = (
        dir_entry(b".          ", 0x10, efi_dir_c, 0)
        + dir_entry(b"..         ", 0x10, 0, 0)
        + dir_entry(b"BOOT       ", 0x10, boot_dir_c, 0)
        + dir_entry(b"FOS        ", 0x10, fos_dir_c, 0)
    )
    write_cluster(efi_dir_c, efi_dir)

    # /EFI/BOOT -> ., .., BOOTX64.EFI
    boot_dir = (
        dir_entry(b".          ", 0x10, boot_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(efi_filename_83, 0x20, efi_file_c, len(efi_bytes))
    )
    write_cluster(boot_dir_c, boot_dir)

    # /EFI/FOS -> ., .., BOOT.CFG
    fos_dir = (
        dir_entry(b".          ", 0x10, fos_dir_c, 0)
        + dir_entry(b"..         ", 0x10, efi_dir_c, 0)
        + dir_entry(b"BOOT    CFG", 0x20, cfg_file_c, len(boot_cfg_bytes))
    )
    write_cluster(fos_dir_c, fos_dir)

    # Serialize both FAT copies.
    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    for copy_idx in range(num_fats):
        f_off = (part_start_lba + rsvd_sectors + copy_idx * fat_sectors) * sector_size
        img[f_off : f_off + len(fat_bytes)] = fat_bytes

    dest.write_bytes(img)
    return dest


def run_qemu_x86_case(
    qemu_bin: str,
    firmware_path: str,
    img_path: Path,
    cpu_arg: str,
    extra_args: list[str],
    attempt: str,
    timeout_s: float = 20.0,
) -> dict[str, object]:
    argv = [
        qemu_bin,
        "-machine",
        "q35",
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
    judged = lab06.parse_and_judge_markers("\n".join(marker_lines), "x86_64", attempt)
    return {
        "timed_out": timed_out,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "marker_lines": marker_lines,
        "judged": judged,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FRM.02 live QEMU x86_64 E2E harness (fos-2u1kb).")
    parser.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    run_id = f"frm02-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    qemu_bin = shutil.which("qemu-system-x86_64")
    firmware_path = lab06.find_edk2_firmware("x86_64")

    if qemu_bin is None or firmware_path is None or not args.efi.is_file():
        missing = []
        if qemu_bin is None:
            missing.append("qemu-system-x86_64")
        if firmware_path is None:
            missing.append("edk2-x86_64-code.fd")
        if not args.efi.is_file():
            missing.append(str(args.efi))
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "evidence_class": "Native",
                    "qualifies_frm02_qemu_x86_64": False,
                    "missing_prerequisites": missing,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    efi_bytes = args.efi.read_bytes()
    efi_sha = hashlib.sha256(efi_bytes).hexdigest()
    scratch = safe_scratch_base() / f"frm02-e2e-{uuid.uuid4().hex[:10]}"
    scratch.mkdir(parents=True, exist_ok=True)
    events_path = scratch / "events.jsonl"

    cases = [
        (
            "fos-64e-721-clean-boot-rdrand",
            "frm02-clean-1",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-clean-1\n",
            "pass",
            ("wx=enforced", "bp_vector=3", "bp_count=1", "pf_vector=14", "pf_count=1", "cr2_matched=1", "source=x2apic_oneshot"),
        ),
        (
            "fos-64e-masked-smap-refused",
            "frm02-no-smap",
            "qemu64,+smep,-smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-no-smap\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=smap", "fail"),
        ),
        (
            "fos-64e-masked-nx-refused",
            "frm02-no-nx",
            "qemu64,-nx,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-no-nx\n",
            "refuse",
            ("FOS_BOOT:handoff", "missing=nx", "fail"),
        ),
        (
            "fos-64e-no-entropy-refused",
            "frm02-no-rng",
            "qemu64,+smep,+smap,+x2apic,-rdrand,-rdseed",
            [],
            "attempt=frm02-no-rng\n",
            "refuse",
            ("FOS_BOOT:handoff", "reason=no_entropy_source", "fail"),
        ),
        (
            "fos-64e-efi-virtio-rng-without-rdrand",
            "frm02-efi-rng",
            "qemu64,+smep,+smap,+x2apic,-rdrand,-rdseed",
            ["-device", "virtio-rng-pci"],
            "attempt=frm02-efi-rng\n",
            "pass",
            ("entropy_sources=1", "bp_count=1", "pf_count=1"),
        ),
        (
            "fos-how-clean-repeat-fresh-attempt",
            "frm02-repeat-2",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-repeat-2\n",
            "pass",
            ("attempt=frm02-repeat-2", "bp_count=1", "pf_count=1"),
        ),
    ]

    events: list[dict[str, object]] = []
    failures: list[str] = []
    clean_markers_for_corrupt_check: list[str] = []

    for step, (cid, attempt, cpu_arg, extra_args, cfg_text, mode, req_tokens) in enumerate(cases, 1):
        img = build_fat16_esp_image(
            scratch / f"{cid}.img",
            efi_bytes,
            b"BOOTX64 EFI",
            cfg_text.encode("utf-8"),
        )
        res = run_qemu_x86_case(
            qemu_bin, firmware_path, img, cpu_arg, extra_args, attempt, timeout_s=args.timeout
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
            if cid == "fos-64e-721-clean-boot-rdrand" and div is None:
                clean_markers_for_corrupt_check = list(markers)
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
                "arch": "x86_64",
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

    # Step 7: Negative controls on LAB.06 judge (`fos-721`):
    #   - dropping `trap` from real captured output MUST fail,
    #   - foreign/repeated old attempt ID MUST fail,
    #   - silent exit (empty stream) MUST fail.
    corrupt_stream = "\n".join(
        m for m in clean_markers_for_corrupt_check if not m.startswith("FOS_BOOT:trap")
    )
    corrupt_judged = lab06.parse_and_judge_markers(corrupt_stream, "x86_64", "frm02-clean-1")
    corrupt_div = (
        None
        if (clean_markers_for_corrupt_check and corrupt_judged.get("verdict") == "failed")
        else f"judge failed to reject dropped trap marker: {corrupt_judged}"
    )
    if corrupt_div is not None:
        failures.append(f"fos-721-judge-rejects-dropped-trap: {corrupt_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 1,
            "case": "fos-721-judge-rejects-dropped-trap",
            "tree": tree,
            "arch": "x86_64",
            "judged_verdict": corrupt_judged.get("verdict"),
            "error_code": corrupt_judged.get("error_code"),
            "first_divergence": corrupt_div,
        }
    )

    stale_judged = lab06.parse_and_judge_markers(
        "\n".join(clean_markers_for_corrupt_check), "x86_64", "frm02-fresh-new-attempt"
    )
    stale_div = (
        None
        if (
            clean_markers_for_corrupt_check
            and stale_judged.get("verdict") == "failed"
            and stale_judged.get("error_code") == "ForeignAttemptMarker"
        )
        else f"judge failed to reject stale/foreign attempt stream: {stale_judged}"
    )
    if stale_div is not None:
        failures.append(f"fos-721-judge-rejects-stale-attempt: {stale_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 2,
            "case": "fos-721-judge-rejects-stale-attempt",
            "tree": tree,
            "arch": "x86_64",
            "judged_verdict": stale_judged.get("verdict"),
            "error_code": stale_judged.get("error_code"),
            "first_divergence": stale_div,
        }
    )

    silent_judged = lab06.parse_and_judge_markers("", "x86_64", "frm02-silent-exit")
    silent_div = (
        None
        if (
            silent_judged.get("verdict") == "failed"
            and silent_judged.get("error_code") == "MissingMandatoryStages"
        )
        else f"judge failed to reject silent exit stream: {silent_judged}"
    )
    if silent_div is not None:
        failures.append(f"fos-721-judge-rejects-silent-exit: {silent_div}")
    events.append(
        {
            "run": run_id,
            "step": len(cases) + 3,
            "case": "fos-721-judge-rejects-silent-exit",
            "tree": tree,
            "arch": "x86_64",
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
        "arch": "x86_64",
        "evidence_class": "Native",
        "efi_sha256": efi_sha,
        "firmware_path": firmware_path,
        "qemu_bin": qemu_bin,
        "status": status,
        "qualifies_frm02_qemu_x86_64": not failures,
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
