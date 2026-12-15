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
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_frm01 as frm01  # noqa: E402
import check_lab06 as lab06  # noqa: E402

DEFAULT_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
EXPECTED = (
    "fos-64e-721-clean-boot-rdrand", "fos-64e-masked-smap-refused", "fos-64e-masked-nx-refused",
    "fos-64e-no-entropy-refused", "fos-64e-efi-virtio-rng-without-rdrand",
    "fos-how-clean-repeat-fresh-attempt", "fos-64e-truncated-boot-info", "fos-n2tl3-usable-overlaps-kernel",
    "fos-n2tl3-x86_64-granule", "fos-n2tl3-x86_64-kernel", "fos-n2tl3-x86_64-bootfs",
    "fos-n2tl3-x86_64-manifest", "fos-n2tl3-x86_64-signature", "fos-n2tl3-x86_64-handoff",
    "fos-n2tl3-x86_64-unsigned",
    "fos-n2tl3-x86_64-certificate", "fos-n2tl3-x86_64-release", "fos-n2tl3-x86_64-other-slot",
    "fos-n2tl3-x86_64-rollback", "fos-n2tl3-x86_64-unselected", "fos-n2tl3-x86_64-cross-isa",
    "fos-n2tl3-x86_64-no-chain", "fos-n2tl3-x86_64-oversize",
    "fos-n2tl3-x86_64-journal-mac", "fos-n2tl3-x86_64-no-journal", "fos-n2tl3-x86_64-journal-gen",
    "fos-n2tl3-x86_64-journal-floor", "fos-n2tl3-x86_64-journal-image", "fos-n2tl3-x86_64-journal-trial",
    "fos-721-judge-rejects-dropped-trap", "fos-721-judge-rejects-stale-attempt",
    "fos-721-judge-rejects-silent-exit",
)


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
    # check.sh runs in a git-archive export. The parent verifies all exported
    # files against the worker receipt independently of this correlation tag.
    if not (ROOT / ".git").exists() and os.environ.get("FOS_FRAME_RUN"):
        return os.environ.get("FOS_SOURCE_TREE", "unbound")
    # The EFI is a separate input identified by its full digest. Only
    # attribute the runner and its sources to a matching index snapshot.
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode:
        return "unbound"
    tree = proc.stdout.strip()
    paths = ["crates/frame", "scripts/check_lab06.py", "scripts/check_frm01.py",
             "scripts/test_frm02_e2e.py", "scripts/test_frm03_e2e.py"]
    matches = subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", tree, "--", *paths],
                             capture_output=True, timeout=15)
    return tree if matches.returncode == 0 else "unbound"


def suite_run(prefix: str) -> str:
    landing = os.environ.get("FOS_FRAME_RUN")
    return prefix + "-" + (uuid.UUID(landing).hex if landing else uuid.uuid4().hex[:8])


STAGING_TAMPERS = {
    "kernel": ("KERNEL  ELF", -1, "kernel_digest"),
    "bootfs": ("BOOTFS  BIN", -1, "bootfs_digest"),
    "manifest": ("BOOT    SIG", 16, "probe_signature_invalid"),
    "signature": ("BOOT    SIG", 239, "probe_signature_invalid"),
    "handoff": ("BOOTINFOBIN", 120, "boot_info_digest"),
    "unsigned": ("BOOT    SIG", None, "missing_probe_file"),
    "certificate": ("BOOT    SIG", 312, "certificate_signature"),
    "release": ("BOOT    SIG", 511, "release_signature"),
}
JOURNAL_TAMPERS = {
    "journal-mac": ("COLD    BIN", 511, "journal_mac"),
    "no-journal": ("COLD    BIN", None, "missing_probe_file"),
}
TAMPERS = {**STAGING_TAMPERS, **JOURNAL_TAMPERS}
# Preserve the boot sequence in the receipt, regardless of mutation technique.
REFUSALS = {
    **{name: reason for name, (_, _, reason) in STAGING_TAMPERS.items()},
    "other-slot": "release_slot", "rollback": "release_rollback", "unselected": "release_selection",
    "cross-isa": "release_isa", "no-chain": "release_framing", "oversize": "release_framing",
    **{name: reason for name, (_, _, reason) in JOURNAL_TAMPERS.items()},
    "journal-gen": "journal_generation", "journal-floor": "journal_floor",
    "journal-image": "journal_payload", "journal-trial": "journal_state",
}


def probe_inputs(arch, wire, case):
    variant = case.removeprefix(f"fos-n2tl3-{arch}-")
    signed_variant = variant if variant in ("other-slot", "rollback", "unselected") else "selected"
    files = frm01.staging_files(arch, signed_variant)
    files["BOOTINFOBIN"] = wire
    signed = files["BOOT    SIG"]
    if variant == "cross-isa":
        other = frm01.staging_files("aarch64" if arch == "x86_64" else "x86_64")
        files["BOOT    SIG"] = signed[:240] + other["BOOT    SIG"][240:]
    elif variant == "no-chain":
        files["BOOT    SIG"] = signed[:240]
    elif variant == "oversize":
        files["BOOT    SIG"] = signed + b"\0"
    elif variant in ("journal-gen", "journal-floor", "journal-image", "journal-trial"):
        files["COLD    BIN"] = frm01.cold_segment(files["KERNEL  ELF"], files["BOOTFS  BIN"], variant)
    elif variant in TAMPERS:
        filename, offset, _ = TAMPERS[variant]
        if offset is None:
            files.pop(filename)
        else:
            altered = bytearray(files[filename])
            altered[offset] ^= 1
            files[filename] = bytes(altered)
    return files


def build_fat16_esp_image(
    dest: Path,
    efi_bytes: bytes,
    efi_filename_83: bytes,
    boot_cfg_bytes: bytes,
    probe: dict[str, bytes] | None = None,
) -> Path:
    """Create a 4 MiB MBR + FAT16 EFI System Partition disk image in pure Python."""
    if efi_filename_83 not in (b"BOOTX64 EFI", b"BOOTAA64EFI"):
        raise ValueError("wrong EFI boot filename")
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
        if first + n_clus > part_sectors - data_start_rel + 2:
            raise ValueError("ESP payload exceeds FAT data area")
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
    info_entry = b""
    for name, data in (probe or {}).items():
        if name not in ("BOOTINFOBIN", "BOOTFS  BIN", "KERNEL  ELF", "BOOT    SIG", "COLD    BIN"):
            raise ValueError("unsupported probe file")
        info_entry += dir_entry(name.encode("ascii"), 0x20, alloc_chain(data), len(data))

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
        + info_entry
    )
    write_cluster(fos_dir_c, fos_dir)

    # Serialize both FAT copies.
    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    for copy_idx in range(num_fats):
        f_off = (part_start_lba + rsvd_sectors + copy_idx * fat_sectors) * sector_size
        img[f_off : f_off + len(fat_bytes)] = fat_bytes

    with dest.open("xb") as f:
        f.write(img)
    return dest


def run_qemu_case(
    arch: str,
    machine: str,
    qemu_bin: str,
    firmware_path: str,
    img_path: Path,
    cpu_arg: str,
    extra_args: list[str],
    attempt: str,
    timeout_s: float = 20.0,
) -> dict[str, object]:
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("expected a positive finite timeout")
    if any(ch in str(img_path) for ch in ",\n\r"):
        raise ValueError("invalid QEMU drive filename")
    argv = [
        qemu_bin,
        "-machine",
        machine,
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
        "-nic",
        "none",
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
        raw_out = proc.stdout
        rc: int | None = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_out = exc.stdout if isinstance(exc.stdout, bytes) else b""
        rc = None
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    clean_out = lab06.serial_text(raw_out)
    # Judge the original framing, before filtering firmware noise for the log.
    judged = lab06.parse_and_judge_markers(clean_out, arch, attempt, frame_profile=True,
                                           gicv2_compat=arch == "aarch64" and machine == "virt")
    marker_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                    if ln.lstrip(" \t").startswith("FOS_BOOT:")]
    pci_lines = [ln.removesuffix("\r").strip(" \t") for ln in clean_out.split("\n")
                 if ln.lstrip(" \t").startswith("FOS_PCI:")]
    return {
        "argv": argv,
        "timed_out": timed_out,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "marker_lines": marker_lines,
        "pci_lines": pci_lines,
        "judged": judged,
    }


# QEMU q35 as this harness starts it: host bridge, VGA, the boot disk and the
# ICH9 LPC, AHCI and SMBus functions. Identity and class only; QEMU picks the
# slots.
Q35_INVENTORY = ("8086:29c0 060000", "1234:1111 030000", "1af4:1001 010000",
                 "8086:2918 060100", "8086:2922 010601", "8086:2930 0c0500")
VIRTIO_RNG = "1af4:1005 00ff00"
PCI_FUNCTION = re.compile(r"at=0000:00:([01][0-9a-f])\.([0-7]) id=([0-9a-f]{4}:[0-9a-f]{4}) class=([0-9a-f]{6}) ok")


def inventory_divergence(lines: list[str], arch: str, attempt: str, expected: tuple[str, ...]) -> str | None:
    """The guest names each PCI function once, in address order, and exactly the machine's."""
    head = f"arch={arch} attempt={attempt} "
    *functions, last = lines or ["missing"]
    if last != f"FOS_PCI:inventory {head}windows=1 functions={len(functions)} ok":
        return "PCI inventory missing, refused or miscounted"
    found = []
    for line in functions:
        match = PCI_FUNCTION.fullmatch(line.removeprefix(f"FOS_PCI:function {head}"))
        if match is None:
            return "malformed PCI function line"
        found.append(((int(match[1], 16), int(match[2])), f"{match[3]} {match[4]}"))
    addresses = [at for at, _ in found]
    if addresses != sorted(set(addresses)):
        return "PCI functions repeated or out of order"
    if sorted(ident for _, ident in found) != sorted(expected):
        return "PCI inventory differs from the machine"
    return None


def case_divergence(res: dict, arch: str, attempt: str, mode: str, required: tuple[str, ...],
                    inventory: tuple[str, ...] | None = None) -> str | None:
    if res["timed_out"]:
        return "guest shutdown timed out"
    if res["returncode"] != 0:
        return f"QEMU exit {res['returncode']}"
    judged = res["judged"]
    lines = res["marker_lines"]
    validation = {"bootinfo_validated=1", "probe_signature=1", "probe_chain=1", "probe_journal=1"}
    if judged["stages_passed"] and not validation <= set(lines[0].split(" ")):
        return "loader did not validate the signed BootInfo fixture"
    if "mmu" in judged["stages_passed"] and "bootinfo_bytes=296" not in lines[2].split(" "):
        return "expected all 296 BootInfo fixture bytes preserved at mmu"
    if mode == "pass":
        if judged["verdict"] != "passed":
            return f"{judged['error_code']} at line {judged['first_bad_line']}"
        for token in required:
            # General Frame observations were checked at their own stages.
            # These additional case-specific constraints belong to handoff.
            if token.startswith(("desc=", "entropy_sources=")):
                present = token in lines[1].split(" ")
            else:
                present = any(token in line.split(" ") for line in lines)
            if not present:
                return f"missing {token}"
        if inventory is not None:
            return inventory_divergence(res.get("pci_lines", []), arch, attempt, inventory)
        return None
    if mode != "refuse" or len(required) != 3:
        return "invalid expectation"
    prefix, reason, verdict = required
    stage = prefix.removeprefix("FOS_BOOT:")
    previous = list(lab06.REQUIRED_STAGES[:lab06.REQUIRED_STAGES.index(stage)])
    expected = f"{prefix} arch={arch} attempt={attempt} {reason} fail"
    if (verdict != "fail" or judged["error_code"] != "BootStageFailed"
            or judged["stages_passed"] != previous or len(lines) != len(previous) + 1
            or lines[-1] != expected):
        return f"expected only {previous} followed by {expected}, got {judged['error_code']}"
    return None


def reconcile(expected: tuple[str, ...], events: list[dict], run: str, tree: str) -> dict:
    """Require exactly one ordered terminal observation for each frozen case."""
    counts = Counter(ev["case"] for ev in events)
    missing = [cid for cid in expected if not counts[cid]]
    errors = []
    if not expected or len(set(expected)) != len(expected):
        errors.append("empty or duplicate case roster")
    if [ev["case"] for ev in events] != list(expected):
        errors.append("missing, reordered, duplicate or foreign case")
    if tree == "unbound":
        errors.append("runner source tree is unbound")
    passed = 0
    for step, ev in enumerate(events, 1):
        cid = ev["case"]
        if (type(ev.get("step")) is not int or (ev["run"], ev["tree"], ev["step"]) != (run, tree, step)
                or counts[cid] != 1 or step > len(expected) or cid != expected[step - 1]
                or not ev["attempt"].endswith("-" + run)):
            errors.append(f"unexpected event {step} for {cid}")
        elif ev["first_divergence"] is not None:
            errors.append(f"{cid}: {ev['first_divergence']}")
        elif ev["judged_verdict"] != ("passed" if ev.get("mode") == "pass" else "failed"):
            errors.append(f"unexpected terminal verdict for {cid}")
        elif "mode" not in ev and ev["error_code"] != ev["expected"]:
            errors.append(f"wrong negative control for {cid}")
        else:
            passed += 1
    return dict(cases_total=len(expected), cases_passed=passed, cases_failed=len(expected) - passed - len(missing),
                cases_unrun=len(missing), missing=missing, failures=errors)


def finish_suite(path: Path, events: list[dict], expected: tuple[str, ...], run: str, tree: str,
                 arch: str, clean_id: str, markers: list[str], omitted: str) -> dict:
    """Mutate only the accepted capture. Keep replay controls distinct from guest boots."""
    for event in events:
        event["embedding"] = "Native"
    controls = (
        (clean_id, [line for line in markers if not line.startswith(f"FOS_BOOT:{omitted} ")], "StageOutOfOrder"),
        ("foreign-" + run, markers, "ForeignAttemptMarker"),
        ("silent-" + run, [], "MissingMandatoryStages"),
    )
    for cid, (attempt, lines, error) in zip(expected[-3:], controls, strict=True):
        stream = "\n".join(lines)
        start = time.monotonic_ns()
        result = lab06.parse_and_judge_markers(stream, arch, attempt, frame_profile=True)
        elapsed = (time.monotonic_ns() - start) / 1_000_000
        matched = result["verdict"] == "failed" and result["error_code"] == error
        if error != "MissingMandatoryStages" and not markers:
            matched = False
        events.append(dict(run=run, tree=tree, step=len(events) + 1, case=cid, arch=arch,
                           attempt=attempt, embedding="Simulated", expected=error,
                           marker_lines=lines, fixture_sha256=hashlib.sha256(stream.encode()).hexdigest(),
                           judged_verdict=result["verdict"], error_code=result["error_code"],
                           first_bad_line=result["first_bad_line"], elapsed_ms=elapsed,
                           first_divergence=None if matched else f"expected {error} from captured stream"))
    encoded = b"".join((json.dumps(ev, sort_keys=True) + "\n").encode() for ev in events)
    with path.open("xb") as fh:
        fh.write(encoded)
    counts = reconcile(expected, events, run, tree)
    if path.read_bytes() != encoded:
        counts["failures"].append("saved event log differs from observed results")
    if current_git_tree() != tree:
        counts["failures"].append("index snapshot changed during execution")
    if os.environ.get("FOS_FRAME_RUN"):
        keys = ("run", "tree", "arch", "case", "step", "attempt", "machine", "cpu",
                "efi_sha256", "image_sha256", "returncode", "marker_lines", "embedding")
        for event in events:
            if event["embedding"] == "Native":
                print("row=frame " + json.dumps({k: event[k] for k in keys}, sort_keys=True))
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description="FRM.02 live QEMU x86_64 E2E harness (fos-2u1kb).")
    parser.add_argument("--efi", type=Path, default=DEFAULT_EFI)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    run_id = suite_run("frm02")
    tree = current_git_tree()
    qemu_bin = shutil.which("qemu-system-x86_64")
    firmware_path = lab06.find_edk2_firmware("x86_64")

    if qemu_bin is None or firmware_path is None or not args.efi.is_file() or tree == "unbound":
        missing = []
        if tree == "unbound":
            missing.append("matching index snapshot for Frame and scripts")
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
                    "cases_total": len(EXPECTED), "cases_passed": 0, "cases_failed": 0,
                    "cases_unrun": len(EXPECTED), "missing": EXPECTED,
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
            "attempt=frm02-no-rng\ndisable_fw_rng=1\ndisable_hw_rng=1\n",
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
            (f"attempt=frm02-repeat-2-{run_id}", "bp_count=1", "pf_count=1"),
        ),
        (
            "fos-64e-truncated-boot-info",
            "frm02-bad-info",
            "qemu64,+smep,+smap,+x2apic,+rdrand",
            [],
            "attempt=frm02-bad-info\n",
            "refuse",
            ("FOS_BOOT:loader", "reason=invalid_boot_info_probe", "fail"),
        ),
        (
            "fos-n2tl3-usable-overlaps-kernel", "frm02-overlap",
            "qemu64,+smep,+smap,+x2apic,+rdrand", [], "attempt=frm02-overlap\n",
            "refuse", ("FOS_BOOT:loader", "reason=extent_overlap", "fail"),
        ),
        ("fos-n2tl3-x86_64-granule", "frm02-bad-page", "qemu64,+smep,+smap,+x2apic,+rdrand", [],
         "attempt=frm02-bad-page\ngranule=16384\n", "refuse",
         ("FOS_BOOT:loader", "reason=unsupported_granule", "fail")),
    ]
    for name, reason in REFUSALS.items():
        cases.append((f"fos-n2tl3-x86_64-{name}", f"frm02-{name}", "qemu64,+smep,+smap,+x2apic,+rdrand",
                      [], f"attempt=frm02-{name}\n", "refuse", ("FOS_BOOT:loader", f"reason={reason}", "fail")))

    events: list[dict[str, object]] = []
    clean_markers_for_corrupt_check: list[str] = []
    info, _, _ = frm01.staging_inputs("x86_64")
    wire = frm01.encode_boot_info(info)
    frm01.decode_and_validate_boot_info(wire)
    overlap = tuple(e._replace(base=info.kernel_base) if e.kind == frm01.KIND_USABLE else e
                    for e in info.extents)
    bad_wires = {
        "fos-64e-truncated-boot-info": wire[:-1],
        "fos-n2tl3-usable-overlaps-kernel": frm01.encode_boot_info(info._replace(extents=overlap)),
    }

    for step, (cid, attempt, cpu_arg, extra_args, cfg_text, mode, req_tokens) in enumerate(cases, 1):
        cfg_text = cfg_text.replace(f"attempt={attempt}\n", f"attempt={attempt}-{run_id}\n", 1)
        attempt += "-" + run_id
        img = build_fat16_esp_image(
            scratch / f"{cid}.img",
            efi_bytes,
            b"BOOTX64 EFI",
            (cfg_text + "probe_boot_info=1\n").encode("utf-8"),
            probe_inputs("x86_64", bad_wires.get(cid, wire), cid),
        )
        res = run_qemu_case(
            "x86_64", "q35", qemu_bin, firmware_path, img, cpu_arg, extra_args, attempt, timeout_s=args.timeout
        )
        markers: list[str] = res["marker_lines"]  # type: ignore[assignment]
        judged: dict[str, object] = res["judged"]  # type: ignore[assignment]
        inventory = Q35_INVENTORY + (VIRTIO_RNG,) * extra_args.count("virtio-rng-pci") if mode == "pass" else None
        div = case_divergence(res, "x86_64", attempt, mode, req_tokens, inventory)
        if cid == "fos-64e-721-clean-boot-rdrand" and div is None:
            clean_markers_for_corrupt_check = list(markers)
        events.append(
            {
                "run": run_id,
                "step": step,
                "case": cid,
                "tree": tree,
                "arch": "x86_64",
                "cpu": cpu_arg,
                "machine": "q35",
                "attempt": attempt,
                "efi_sha256": efi_sha,
                "image_sha256": hashlib.sha256(img.read_bytes()).hexdigest(),
                "replay_argv": res["argv"], "returncode": res["returncode"],
                "expected": req_tokens, "error_code": judged.get("error_code"),
                "mode": mode,
                "judged_verdict": judged.get("verdict"),
                "stages_passed": judged.get("stages_passed"),
                "marker_lines": markers if div is None else [],
                "pci_lines": res["pci_lines"] if div is None else [],
                "elapsed_ms": res["elapsed_ms"],
                "first_divergence": div,
            }
        )

    counts = finish_suite(events_path, events, EXPECTED, run_id, tree, "x86_64",
                          "frm02-clean-1-" + run_id, clean_markers_for_corrupt_check, "trap")
    failures = counts["failures"]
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
        **counts,
        "events_path": str(events_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
