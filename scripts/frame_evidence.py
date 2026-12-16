"""Offline GOV.05 expectations for the native Frame guests, independent of their runners."""
import re
import uuid


LANES = {"FRM.02 QEMU x86_64": "x86_64", "FRM.03 QEMU aarch64": "aarch64"}
BUILDS = {"efi-" + arch: arch for arch in LANES.values()}
PREFIX = {"x86_64": "frm02", "aarch64": "frm03"}
Q35 = "qemu64,+smep,+smap,+x2apic,+rdrand"
NO_HW_RNG = "qemu64,+smep,+smap,+x2apic,-rdrand,-rdseed"
VIRT = "virt,gic-version=3"
SIGNED_REFUSALS = (
    ("kernel", "kernel_digest"), ("bootfs", "bootfs_digest"), ("manifest", "probe_signature_invalid"),
    ("signature", "probe_signature_invalid"), ("handoff", "boot_info_digest"), ("unsigned", "missing_probe_file"),
    ("certificate", "certificate_signature"), ("release", "release_signature"),
    ("other-slot", "release_slot"), ("rollback", "release_rollback"), ("unselected", "release_selection"),
    ("cross-isa", "release_isa"), ("no-chain", "release_framing"), ("oversize", "release_framing"),
    ("journal-mac", "journal_mac"), ("no-journal", "missing_probe_file"),
    ("journal-gen", "journal_generation"), ("journal-floor", "journal_floor"),
    ("journal-image", "journal_payload"), ("journal-trial", "journal_state"),
)
# Case, attempt suffix, machine, CPU, expected terminal refusal (otherwise ready).
CASES = {
    "x86_64": (
        ("fos-64e-721-clean-boot-rdrand", "clean-1", "q35", Q35, None),
        ("fos-64e-masked-smap-refused", "no-smap", "q35",
         "qemu64,+smep,-smap,+x2apic,+rdrand", ("handoff", "missing=smap")),
        ("fos-64e-masked-nx-refused", "no-nx", "q35",
         "qemu64,-nx,+smep,+smap,+x2apic,+rdrand", ("handoff", "missing=nx")),
        ("fos-64e-no-entropy-refused", "no-rng", "q35", NO_HW_RNG, ("handoff", "reason=no_entropy_source")),
        ("fos-64e-efi-virtio-rng-without-rdrand", "efi-rng", "q35", NO_HW_RNG, None),
        ("fos-how-clean-repeat-fresh-attempt", "repeat-2", "q35", Q35, None),
        ("fos-m65l-q35-two-sockets-numa", "numa", "q35", Q35, None),
        ("fos-64e-truncated-boot-info", "bad-info", "q35", Q35, ("loader", "reason=invalid_boot_info_probe")),
        ("fos-n2tl3-usable-overlaps-kernel", "overlap", "q35", Q35, ("loader", "reason=extent_overlap")),
        ("fos-n2tl3-x86_64-granule", "bad-page", "q35", Q35, ("loader", "reason=unsupported_granule")),
        *((f"fos-n2tl3-x86_64-{key}", key, "q35", Q35, ("loader", "reason=" + reason))
          for key, reason in SIGNED_REFUSALS),
    ),
    "aarch64": (
        ("fos-typ-hoi-acpi-gicv3-max", "acpi-max", VIRT, "max", None),
        ("fos-typ-hoi-dtb-gicv3-max", "dtb-max", VIRT + ",acpi=off", "max", None),
        ("fos-typ-neoverse-n1-efi-rng", "n1-rng", VIRT, "neoverse-n1", None),
        ("fos-typ-armv80-cortex-a53-refused", "a53-refuse", VIRT, "cortex-a53", ("handoff", "missing=pan")),
        ("fos-typ-unsupported-granule-refused", "bad-granule", VIRT, "max", ("handoff", "missing=unsupported_granule")),
        ("fos-typ-no-entropy-refused", "no-rng", VIRT, "neoverse-n1", ("handoff", "reason=no_entropy_source")),
        ("fos-typ-unmapped-vectors", "bad-vectors", VIRT, "max", ("trap", "reason=vector_mapping_invalid")),
        ("fos-91l-default-lab06-virt-compat", "default-virt", "virt", "max", None),
        ("fos-w4qs-aarch64-smp-acpi", "smp-acpi", VIRT, "max", None),
        ("fos-w4qs-aarch64-smp-dtb", "smp-dtb", VIRT + ",acpi=off", "max", None),
        ("fos-m65l-aarch64-numa-acpi", "numa-acpi", VIRT, "max", None),
        ("fos-m65l-aarch64-numa-dtb", "numa-dtb", VIRT + ",acpi=off", "max", None),
        ("fos-n2tl3-dumpable-transfer", "dumpable", VIRT, "max", ("loader", "reason=unprotected_transfer")),
        ("fos-n2tl3-foreign-isa", "foreign-isa", VIRT, "max", ("loader", "reason=boot_info_isa")),
        *((f"fos-n2tl3-aarch64-{key}", key, VIRT, "max", ("loader", "reason=" + reason))
          for key, reason in SIGNED_REFUSALS),
    ),
}
# The guests boot with 128 MiB; the Arm NUMA cases add a second node of 16 MiB.
MEBIBYTES = {"fos-m65l-aarch64-numa-acpi": 144, "fos-m65l-aarch64-numa-dtb": 144}


def product(arch):
    return f"target-frame-{arch}/{arch}-unknown-uefi/release/fos-boot.efi"


def script(arch):
    return f"scripts/test_{PREFIX[arch]}_e2e.py"


def stages(arch, machine, cpu):
    yield "loader", ("slot=0 trial=0 exit_boot_services=1 bootinfo_validated=1 "
                     "probe_signature=1 probe_chain=1 probe_journal=1")
    if arch == "x86_64":
        entropy = "1" if cpu == NO_HW_RNG else "[12]"
        yield "handoff", ("granule=4096 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline=[01] invtsc=[01] "
                          f"entropy_sources={entropy} acpi=1 transfer_wiped=1")
        yield "mmu", ("granule=4096 levels=4 wx=enforced smep=1 smap=1 guard=unmapped "
                      "stack_mapped=1 handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1")
        yield "trap", ("bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 "
                       "info_write_fault=1 info_err=3 info_unchanged=1 protected=4")
        yield "timer", "source=x2apic_oneshot irqs=1 deferred_while_masked=1 tsc_monotonic=1"
    else:
        desc = "dtb" if machine.endswith(",acpi=off") else "acpi"
        gic, redistributor = (2, "0") if machine == "virt" else (3, "80a0000")
        entropy = "1" if cpu == "neoverse-n1" else "[12]"
        yield "handoff", (f"el=1 granule=4096 desc={desc} pan=1 lse=1 gic={gic} "
                          f"entropy_sources={entropy} transfer_wiped=1")
        yield "mmu", ("granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped "
                      f"pl011=9000000 gicd=8000000 gicr={redistributor} hvc=1 "
                      "stack_mapped=1 handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1")
        yield "trap", ("vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25 "
                       "abort_count=1 dfsc=7 far_matched=1 info_write_fault=1 info_dfsc=15 info_unchanged=1 protected=4")
        yield "timer", f"source=gicv{gic}_generic_timer ppi=30 irqs=1 deferred_while_masked=1"
    yield "ready", (r"granule=4096 status=brought_up frames=([1-9][0-9]{0,5}) restored=\1 passes=2 "
                    r"elf=1 bootfs=1 file=1 root=1 workers=2 turns=4 resumes=2 idle=1 "
                    r"user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 "
                    r"heap=64 slab=1 reclaimed=64 ticks=4 guards=2")


def observation(row, manifest, arch, step):
    """Accept only the fixed public fields. Errors identify the first mismatch without echoing guest bytes."""
    if not isinstance(row, dict) or not 1 <= step <= len(CASES[arch]):
        raise ValueError("unexpected row")
    case, suffix, machine, cpu, refusal = CASES[arch][step - 1]
    run = PREFIX[arch] + "-" + uuid.UUID(manifest["run"]).hex
    attempt = f"{PREFIX[arch]}-{suffix}-{run}"
    expected = dict(arch=arch, run=run, tree=manifest["tree"], case=case, step=step,
                    machine=machine, cpu=cpu, attempt=attempt, embedding="Native", returncode=0)
    if set(row) != expected.keys() | {"marker_lines", "efi_sha256", "image_sha256"}:
        raise ValueError("row schema")
    for key, value in expected.items():
        if type(row[key]) is not type(value) or row[key] != value:
            raise ValueError(key)
    for key in ("efi_sha256", "image_sha256"):
        digest = row[key]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest == "0" * 64:
            raise ValueError(key)
    lines = row["marker_lines"]
    if not isinstance(lines, list):
        raise ValueError("marker stream")
    for i, (stage, fields) in enumerate(stages(arch, machine, cpu)):
        prefix = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
        if i >= len(lines) or not isinstance(lines[i], str) or not lines[i].startswith(prefix):
            raise ValueError(stage + " identity")
        if refusal and stage == refusal[0]:
            if lines[i] != prefix + refusal[1] + " fail" or len(lines) != i + 1:
                raise ValueError(stage + " refusal")
            return
        match = re.fullmatch(fields + " ok", lines[i][len(prefix):])
        if not match:
            raise ValueError(stage + " fields")
        # Firmware and the loader occupy part of the guest's RAM, so a
        # completely free machine is impossible. Nucleus must retain free
        # pages beyond its 64-page heap loan.
        ram = MEBIBYTES.get(case, 128) * 1024 * 1024
        if stage == "ready" and not 64 < int(match[1]) < ram // 4096:
            raise ValueError("impossible frame count")
    if refusal or len(lines) != 6:
        raise ValueError("terminal stage")
