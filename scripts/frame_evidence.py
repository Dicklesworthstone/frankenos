"""Offline GOV.05 expectations for the native Frame guests, independent of their runners."""
import bisect
import re
import struct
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
# fos-bx7y4: BOOT.CFG probe_loaded, and the reason ready fails with.
LOADED_DEFECTS = (("wx", "loaded_elf"), ("entry", "loaded_elf"), ("trap", "loaded_refused"),
                  ("status", "loaded_status"))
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
        *((f"fos-bx7y4-x86_64-loaded-{key}", "loaded-" + key, "q35", Q35, ("ready", "reason=" + reason))
          for key, reason in LOADED_DEFECTS),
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
        *((f"fos-bx7y4-aarch64-loaded-{key}", "loaded-" + key, VIRT, "max", ("ready", "reason=" + reason))
          for key, reason in LOADED_DEFECTS),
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


# fos-tk1b9: the aarch64 loader runs on EDK2's 128 KiB DXE stack, with a guard page below it. An
# overrun hangs the guest before its loader line, so FRM.03 bounds the loader's own static worst
# case below the PE entry point. The remaining 32 KiB is for the firmware services it calls and
# the indirect calls (BLR) this bound does not follow.
STACK_BUDGET = 96 * 1024


def _sext(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def stack_depth(efi):
    """The worst-case static stack depth in bytes below an ARM64 PE32+ image's entry point, and
    the chain of (function RVA, frame bytes) that reaches it.

    Functions are the entry, every BL target, and every B target outside the branching function
    (a tail call, counted as a call). A frame is its prologue's pushes before the first call or
    branch out: pre-indexed STP/STR to SP, SUB SP, SP, #imm, and the __chkstk-sized
    SUB SP, SP, X15, UXTX #4 with X15 from MOVZ/MOVK. Raises ValueError for anything this cannot
    bound: another image, recursion, or a register-sized SP adjustment in a reachable prologue."""
    def get(at, fmt):
        try:
            return struct.unpack_from("<" + fmt, efi, at)[0]
        except struct.error:
            raise ValueError("truncated PE image") from None

    pe = get(0x3C, "I")
    if efi[pe:pe + 4] != b"PE\0\0" or get(pe + 4, "H") != 0xAA64 or get(pe + 24, "H") != 0x20B:
        raise ValueError("not an ARM64 PE32+ image")
    opt, entry, words = pe + 24, get(pe + 40, "I"), {}
    for i in range(get(pe + 6, "H")):
        sh = opt + get(pe + 20, "H") + 40 * i
        if get(sh + 36, "I") & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            rva, raw = get(sh + 12, "I"), get(sh + 20, "I")
            for off in range(0, min(get(sh + 8, "I"), get(sh + 16, "I")) & ~3, 4):
                words[rva + off] = get(raw + off, "I")
    if entry not in words:
        raise ValueError("entry point outside code")
    addrs = sorted(words)

    def branch(pc, w):
        return pc + 4 * _sext(w & 0x3FFFFFF, 26)

    def is_bl(w):
        return w & 0xFC000000 == 0x94000000

    def is_b(w):
        return w & 0xFC000000 == 0x14000000

    starts = {entry} | {branch(pc, w) for pc, w in words.items() if is_bl(w)}
    while True:
        ordered = sorted(starts)
        found = set()
        for pc, w in words.items():
            if is_b(w):
                target = branch(pc, w)
                k = bisect.bisect_right(ordered, pc) - 1
                lo = ordered[k] if k >= 0 else 0
                hi = ordered[k + 1] if k + 1 < len(ordered) else 1 << 64
                if not lo <= target < hi:
                    found.add(target)
        if found <= starts:
            break
        starts |= found
    ordered = sorted(starts)
    frames, calls, odd = {}, {}, {}
    for n, start in enumerate(ordered):
        end = ordered[n + 1] if n + 1 < len(ordered) else 1 << 64
        size, x15, prologue, targets = 0, 0, True, set()
        i = bisect.bisect_left(addrs, start)
        while i < len(addrs) and addrs[i] < end:
            pc, w = addrs[i], words[addrs[i]]
            i += 1
            if w & 0xFF80001F == 0xD280000F:  # MOVZ X15
                x15 = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            elif w & 0xFF80001F == 0xF280000F:  # MOVK X15
                x15 |= ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            chkstk = prologue and x15 != 0  # a BL here is the __chkstk probe, not a call
            if prologue and (w >> 5) & 31 == 31:
                if w & 0x3BC00000 == 0x29800000:  # STP pre-index: imm7 scaled by the pair size
                    scale = 4 << (w >> 30) if (w >> 26) & 1 else 4 << (w >> 31)
                    size += max(0, -_sext((w >> 15) & 0x7F, 7) * scale)
                elif w & 0x3B200C00 == 0x38000C00 and ((w >> 22) & 3 == 0 or w & 0x04C00000 == 0x04800000):
                    size += max(0, -_sext((w >> 12) & 0x1FF, 9))  # STR pre-index: imm9 in bytes
                elif w & 0xFF80001F == 0xD100001F:  # SUB SP, SP, #imm{, LSL #12}
                    size += ((w >> 10) & 0xFFF) << (12 * ((w >> 22) & 1))
                elif w == 0xCB2F73FF:  # SUB SP, SP, X15, UXTX #4
                    size += x15 * 16
                    x15 = 0
                elif w & 0x7F20001F == 0x4B20001F:
                    odd.setdefault(start, pc)  # SP less another register
            if prologue and w & 0x7F80001F == 0x1100001F and (w >> 5) & 31 != 31:
                odd.setdefault(start, pc)  # MOV SP, Xn
            if (is_bl(w) and not chkstk) or (is_b(w) and branch(pc, w) in starts and branch(pc, w) != start):
                targets.add(branch(pc, w))
            if w & 0xFFFFFC1F == 0xD65F0000 or is_b(w) or (is_bl(w) and not chkstk):
                prologue = False
        frames[start], calls[start] = size, targets
    depth, via = {}, {}

    def visit(f, active):
        if f in active:
            raise ValueError(f"recursion through {f:#x}")
        if f in depth:
            return depth[f]
        if f in odd:
            raise ValueError(f"register-sized stack adjustment at {odd[f]:#x}")
        active.add(f)
        best = max(((visit(t, active), t) for t in calls[f]), default=(0, None))
        active.discard(f)
        depth[f], via[f] = frames[f] + best[0], best[1]
        return depth[f]

    import sys
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(limit, 10 * len(ordered) + 1000))
    try:
        total = visit(entry, set())
    finally:
        sys.setrecursionlimit(limit)
    chain, f = [], entry
    while f is not None:
        chain.append((f, frames[f]))
        f = via[f]
    return total, chain
