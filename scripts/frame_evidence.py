"""Offline GOV.05 expectations for the native Frame guests, independent of their runners."""
import bisect
from pathlib import Path
import re
import struct
import uuid


LANES = {"FRM.02 QEMU x86_64": "x86_64", "FRM.03 QEMU aarch64": "aarch64"}
BUILDS = {"efi-" + arch: arch for arch in LANES.values()}
# fos-a5chj: the ordinary Linux program that the REL.01 disks run from the guest's ext4 volume.
PROGRAMS = {"linux-program-" + arch: arch for arch in LANES.values()}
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
# fos-nfxov: the modes of the scripts' `service=` cases; its replacement needs no back-off.
PAIR_MODES = ("service", "service-received", "service-dispatched", "service-suspended")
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
        # fos-yyv4z: a divide error in ring 3.
        ("fos-yyv4z-x86_64-loaded-divide", "loaded-divide", "q35", Q35, ("ready", "reason=loaded_refused")),
        # fos-gmu0o.3.3: a program reads what only the kernel's root has.
        ("fos-gmu0o.3.3-x86_64-loaded-kernel", "loaded-kernel", "q35", Q35, ("ready", "reason=loaded_refused")),
        # fos-lbmwn: BOOT.CFG supervise=restart, with the usual ready record.
        ("fos-lbmwn-x86_64-kill-restart", "restart", "q35", Q35, None),
        # fos-lsuqz: the same with personality=linux.
        ("fos-lsuqz-x86_64-linux-restart", "linux", "q35", Q35, None),
        # fos-w6o81: the host holds the disk still for eight seconds.
        ("fos-w6o81-x86_64-disk-stands-still", "still", "q35", Q35, None),
        # fos-nfxov: BOOT.CFG service=, a linked client of a supervised console service.
        *((f"fos-nfxov-x86_64-{mode}", mode, "q35", Q35, None) for mode in PAIR_MODES),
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
        ("fos-gmu0o.3.3-aarch64-loaded-kernel", "loaded-kernel", VIRT, "max", ("ready", "reason=loaded_refused")),
        ("fos-lbmwn-aarch64-kill-restart", "restart", VIRT, "max", None),
        ("fos-lsuqz-aarch64-linux-restart", "linux", VIRT, "max", None),
        ("fos-w6o81-aarch64-disk-stands-still", "still", VIRT, "max", None),
        *((f"fos-nfxov-aarch64-{mode}", mode, VIRT, "max", None) for mode in PAIR_MODES),
        *((f"fos-n2tl3-aarch64-{key}", key, VIRT, "max", ("loader", "reason=" + reason))
          for key, reason in SIGNED_REFUSALS),
    ),
}
# The guests boot with 128 MiB; the Arm NUMA cases add a second node of 16 MiB.
MEBIBYTES = {"fos-m65l-aarch64-numa-acpi": 144, "fos-m65l-aarch64-numa-dtb": 144}


def product(arch):
    return f"target-frame-{arch}/{arch}-unknown-uefi/release/fos-boot.efi"


def efi_build(arch):
    return ["build", "-j", "1", "--manifest-path", "crates/frame/fos-boot/Cargo.toml",
            "--target", arch + "-unknown-uefi", "--release", "-Zbuild-std=core,alloc,compiler_builtins",
            "-Zbuild-std-features=compiler-builtins-mem", "--config", "unstable.build-dir-new-layout=false"]


def program(arch):
    return f"target-program-{arch}/{arch}-unknown-linux-musl/release/examples/linux_hello"


def program_build(arch):
    """The cargo arguments that link it, with the toolchain's own linker and libc, at the fixed address
    where GNU ld links a static program (fos-2kcsk). Frame's own program is the static PIE."""
    target = arch + "-unknown-linux-musl"
    fixed = ["-Crelocation-model=static", "-Clink-arg=--image-base=0x400000"]
    return ["build", "-j", "2", "--locked", "--manifest-path", "crates/frame/fos-boot/Cargo.toml",
            "--example", "linux_hello", "--target", target, "--release",
            "--config", f'target.{target}.linker="rust-lld"', "--config", "profile.release.strip=true",
            "--config", f"target.{target}.rustflags={fixed}",
            "--config", "unstable.build-dir-new-layout=false"]


def script(arch):
    return f"scripts/test_{PREFIX[arch]}_e2e.py"


# fos-u1uu5: a supervised restart waits out its back-off on one more timer delivery.
SUPERVISED = {"fos-lbmwn-x86_64-kill-restart", "fos-lbmwn-aarch64-kill-restart",
              "fos-lsuqz-x86_64-linux-restart", "fos-lsuqz-aarch64-linux-restart"}


def stages(arch, machine, cpu, case=None):
    ticks = 5 if case in SUPERVISED else 4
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
                    rf"heap=64 slab=1 reclaimed=64 ticks={ticks} guards=2")


COMPONENT_CASES = ("clean", "entry", "body", "pivot", "core", "return", "guard", "private", "foreign")
COMPONENT_PREFIX = "FOS_COMPONENT:"


def component_lines(arch, attempt):
    """Independent answer for a word saved on stack, a callback and a private arena read."""
    mask = (1 << 64) - 1
    nonce = 1
    for byte in attempt.encode("ascii"):
        nonce = (((nonce << 5) & mask) | (nonce >> 59)) ^ byte
    lines = []
    for generation, case in enumerate(COMPONENT_CASES, 1):
        word = nonce ^ generation
        rotated = ((word << 7) & mask) | (word >> 57)
        resume = case in ("clean", "foreign")
        result = ((word - 1 - rotated) & mask) ^ rotated if resume else 0
        callback = resume or case in ("core", "return")
        banks = 2 if case == "foreign" else 1
        lines.append(
            f"FOS_COMPONENT:pivot arch={arch} attempt={attempt} generation={generation} case={case} "
            f"callbacks={int(callback)} resumes={int(resume)} deferred={int(case == 'core')} "
            f"releases={banks * 2} scrubs={banks} result={result:016x} ok"
        )
    return lines


def component_divergence(lines, arch, attempt):
    """Check the crossing inside its original boot. Never repeat foreign text."""
    traps = [i for i, line in enumerate(lines)
             if line.startswith("FOS_BOOT:trap ") and line.endswith(" ok")]
    samples = [line for line in lines if line.startswith(COMPONENT_PREFIX)]
    if not traps:
        return "component_boundary" if samples else None
    if len(samples) != len(COMPONENT_CASES):
        return "component_count"
    for name, expected, actual in zip(COMPONENT_CASES, component_lines(arch, attempt), samples, strict=True):
        if actual != expected:
            return f"component_{name}"
    start = traps[0] + 1
    end = start + len(samples)
    if (len(traps) != 1 or lines[start:end] != samples or end >= len(lines)
            or not lines[end].startswith(f"FOS_BOOT:timer arch={arch} attempt={attempt} ")):
        return "component_boundary"
    return None


def observation(row, manifest, arch, step, *, interrupted=False):
    """Accept only the fixed public fields. Errors identify the first mismatch without echoing guest bytes."""
    if not isinstance(row, dict) or not 1 <= step <= len(CASES[arch]):
        raise ValueError("unexpected row")
    case, suffix, machine, cpu, refusal = CASES[arch][step - 1]
    run = PREFIX[arch] + "-" + uuid.UUID(manifest["run"]).hex
    attempt = f"{PREFIX[arch]}-{suffix}-{run}"
    expected = dict(arch=arch, run=run, tree=manifest["tree"], case=case, step=step,
                    machine=machine, cpu=cpu, attempt=attempt, embedding="Native", returncode=0)
    if interrupted and row.get("unreached") is True:
        expected.update(returncode=None, unreached=True)
    if set(row) != expected.keys() | {"marker_lines", "efi_sha256", "image_sha256"}:
        raise ValueError("row schema")
    for key, value in expected.items():
        if type(row[key]) is not type(value) or row[key] != value:
            raise ValueError(key)
    for key in ("efi_sha256", "image_sha256"):
        digest = row[key]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest == "0" * 64:
            raise ValueError(key)
    stream = row["marker_lines"]
    if "unreached" in expected:
        if stream != []:
            raise ValueError("unreached guest emitted markers")
        return
    if not isinstance(stream, list) or not all(isinstance(line, str) for line in stream):
        raise ValueError("marker stream")
    boot = [line for line in stream if not line.startswith(COMPONENT_PREFIX)]
    marker_stream(boot, arch, machine, cpu, attempt, refusal, MEBIBYTES.get(case, 128), case)
    if error := component_divergence(stream, arch, attempt):
        raise ValueError(error)


def marker_stream(lines, arch, machine, cpu, attempt, refusal, mebibytes, case=None):
    """Every stage in order, each line exactly its fields, ending at ready or the planned refusal."""
    if not isinstance(lines, list):
        raise ValueError("marker stream")
    for i, (stage, fields) in enumerate(stages(arch, machine, cpu, case)):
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
        if stage == "ready" and not 64 < int(match[1]) < mebibytes * 1024 * 1024 // 4096:
            raise ValueError("impossible frame count")
    if refusal or len(lines) != 6:
        raise ValueError("terminal stage")


# fos-5cdmi, fos-hkqeg: the guest's in-kernel TCP/IP stack against live host servers over SLIRP,
# booted from the same verified EFI as FRM.02/FRM.03.
NIC_SCRIPT = "scripts/test_guest_nic_tcp_http.py"
NIC_LANES = {"NET.01 QEMU TCP/HTTP x86_64": "x86_64", "NET.01 QEMU TCP/HTTP aarch64": "aarch64"}
# The served /os-release body is fixed text, the ISA name and a 16-hex per-run nonce.
NIC_BODY_BYTES = {"x86_64": 109, "aarch64": 110}
NIC_ECHO_BYTES = len(b"frankenos-nic-echo-v1")


def nic_observation(row, manifest, arch):
    """One closing row for this run: the echo and the GET of a fresh body answered, the closed port refused."""
    if not isinstance(row, dict):
        raise ValueError("unexpected row")
    expected = dict(arch=arch, run="nic-" + uuid.UUID(manifest["run"]).hex, tree=manifest["tree"],
                    embedding="Native", status="passed", rst_tcp="err:net_tcp")
    measured = {"efi_sha256", "tcp", "http", "expected_http", "host_echo_hits", "host_http_hits"}
    if set(row) != expected.keys() | measured:
        raise ValueError("row schema")
    for key, value in expected.items():
        if type(row[key]) is not str or row[key] != value:
            raise ValueError(key)
    digest = row["efi_sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest == "0" * 64:
        raise ValueError("efi_sha256")
    tcp = row["tcp"]
    frames = re.fullmatch(rf"ok:{NIC_ECHO_BYTES}:(\d{{1,4}})/(\d{{1,4}})", tcp) if isinstance(tcp, str) else None
    if not frames or int(frames[1]) < 3 or int(frames[2]) < 2:
        raise ValueError("tcp")
    http = row["expected_http"]
    if (not isinstance(http, str) or row["http"] != http
            or not re.fullmatch(rf"ok:200:{NIC_BODY_BYTES[arch]}:[0-9a-f]{{16}}", http)):
        raise ValueError("http")
    for key in ("host_echo_hits", "host_http_hits"):
        if type(row[key]) is not int or row[key] < 1:
            raise ValueError(key)


# fos-gmu0o.3.2: threads of the kernel do their work on every processor of the verified EFI, and each
# mistake planted in them is noticed by the guest itself.
THREADS_SCRIPT = "scripts/test_nuc03_smp_e2e.py"
THREADS_LANES = {"NUC.03 QEMU threads x86_64": "x86_64", "NUC.03 QEMU threads aarch64": "aarch64"}
THREADS_EFI = {"x86_64": "--x86-efi", "aarch64": "--arm-efi"}
THREADS_CASES = {
    "x86_64": (
        "x86-1cpu-live", "x86-2cpu-live", "x86-4cpu-live", "x86-12cpu-numa-live", "x86-12cpu-numa-memory",
        "x86-planted-call", "x86-planted-deaf", "x86-planted-count", "x86-planted-twice", "x86-planted-letter",
        "x86-planted-mask", "x86-planted-record", "x86-planted-deep", "x86-planted-wide",
        "x86-planted-whole", "x86-planted-unpaid", "x86-planted-unhanded", "x86-planted-early",
        "x86-programs-flush", "x86-programs-write", "x86-programs-clear", "x86-programs-copy", "x86-programs-root",
        "neg-dropped-wake-detected", "neg-unlocked-counter-detected", "neg-reg-corruption-detected",
        "neg-idle-secondary-detected", "neg-missing-efi-did-not-run"),
    "aarch64": (
        "aarch64-1cpu-live", "aarch64-2cpu-live", "aarch64-4cpu-live", "aarch64-4cpu-gicv2-live",
        "aarch64-8cpu-numa-live", "aarch64-4cpu-gap-live",
        "aarch64-planted-call", "aarch64-planted-deaf", "aarch64-planted-count", "aarch64-planted-twice",
        "aarch64-planted-letter", "aarch64-planted-mask", "aarch64-planted-record", "aarch64-planted-deep",
        "aarch64-planted-wide", "aarch64-planted-whole", "aarch64-planted-unpaid", "aarch64-planted-unhanded",
        "aarch64-planted-early",
        "aarch64-programs-flush", "aarch64-programs-write", "aarch64-programs-clear", "aarch64-programs-copy",
        "aarch64-programs-root",
        "neg-double-queued-detected", "neg-shared-queue-lock-detected", "neg-linearizability-break-detected",
        "neg-missing-efi-did-not-run"),
}


def threads_observation(row, manifest, arch):
    """One closing row for this run: every guest of the architecture did what its case asks."""
    if not isinstance(row, dict):
        raise ValueError("unexpected row")
    expected = dict(arch=arch, run="threads-" + uuid.UUID(manifest["run"]).hex, tree=manifest["tree"],
                    embedding="Native", status="passed")
    if set(row) != expected.keys() | {"efi_sha256", "workload", "cases"}:
        raise ValueError("row schema")
    for key, value in expected.items():
        if type(row[key]) is not str or row[key] != value:
            raise ValueError(key)
    digest = row["efi_sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest == "0" * 64:
        raise ValueError("efi_sha256")
    if type(row["workload"]) is not int or not 0 <= row["workload"] < 1 << 32:
        raise ValueError("workload")
    if row["cases"] != dict.fromkeys(THREADS_CASES[arch], "pass"):
        raise ValueError("cases")


# fos-pi7oj: one program makes every call of the frozen Tier 0 list in the guest, and each answer is
# compared with a recorded run on stock Linux.
TIER0_SCRIPT = "scripts/test_tier0_e2e.py"
TIER0_LANES = {"GFT.03 QEMU Tier 0 x86_64": "x86_64", "GFT.03 QEMU Tier 0 aarch64": "aarch64"}


def child_cpu(times, hz):
    """fos-1sq19. Elapsed nanoseconds and the two CPU times in microseconds.
    A half-second alarm bounds the loop from below in wall time. Allow for
    delivery and ticks, but require a quarter second in the loop itself.
    The parent's getrusage and times must agree with both wait results."""
    widths = dict(sleep=3, compute=3, before=2, after=2, reaped=2, ticks=4)
    if not isinstance(times, dict) or times.keys() != widths.keys():
        raise ValueError("child records")
    if type(hz) is not int or hz <= 0 or 1_000_000 % hz:
        raise ValueError("child clock ticks")
    for name, width in widths.items():
        row = times[name]
        if (not isinstance(row, list) or len(row) != width or
                any(type(n) is not int or not 0 <= n < 1 << 64 for n in row)):
            raise ValueError("child time fields")
    for name, elapsed_min in (("sleep", 1_000_000_000), ("compute", 500_000_000)):
        elapsed, user, system = times[name]
        used = (user + system) * 1000
        if elapsed < elapsed_min or used > elapsed:
            raise ValueError("child time outside elapsed interval")
        if not system:
            raise ValueError("missing kernel time")
        if name == "sleep" and (user + system >= 250_000 or elapsed - used < elapsed_min):
            raise ValueError("sleep charged as CPU")
        if name == "compute" and (user < 250_000 or used < elapsed_min):
            raise ValueError("missing user time")
    # The two wait results each left out a fraction of a microsecond.
    # Adding before truncating can carry at most one into each total.
    for i, total in enumerate(times["reaped"]):
        summed = times["sleep"][i + 1] + times["compute"][i + 1]
        if total not in (summed, summed + 1):
            raise ValueError("wrong reaped total")
        if times["ticks"][i + 2] != total * hz // 1_000_000:
            raise ValueError("wrong child ticks")
        before, after = times["before"][i], times["after"][i]
        if before > after or not before * hz // 1_000_000 <= times["ticks"][i] <= after * hz // 1_000_000:
            raise ValueError("wrong parent ticks")
    if not times["before"][1]:
        raise ValueError("missing parent kernel time")


def tier0_observation(row, manifest, arch, planned):
    """One closing row for this run. `planned` is what the committed Linux record and its list of open
    rows leave: a call that breaks and an open one that starts to work both miss it."""
    if not isinstance(row, dict):
        raise ValueError("unexpected row")
    expected = dict(planned, arch=arch, run="tier0-" + uuid.UUID(manifest["run"]).hex, tree=manifest["tree"],
                    embedding="Native", status="passed", changed=[])
    digests = {"efi_sha256", "builder_sha256"}
    if set(row) != expected.keys() | digests | {"child_usages"}:
        raise ValueError("row schema")
    child_cpu(row["child_usages"], planned["child_hz"])
    for key, value in expected.items():
        if type(row[key]) is not type(value) or row[key] != value:
            raise ValueError(key)
    for key in sorted(digests):
        if not isinstance(row[key], str) or not re.fullmatch("[0-9a-f]{64}", row[key]) or row[key] == "0" * 64:
            raise ValueError(key)


# fos-h47gg.1: REL.01's generated validation disks, built by this run's fos-image around the EFI
# this run verified, then booted as FRM.02/FRM.03 boot it.
REL_SCRIPT = "scripts/test_rel01_e2e.py"
REL_LANES = {"REL.01 QEMU disks x86_64": "x86_64", "REL.01 QEMU disks aarch64": "aarch64"}
REL_PROFILE = {"x86_64": ("q35", Q35), "aarch64": (VIRT, "max")}
# Case, then the stage and reason a planned refusal ends at; a clean disk reaches ready.
REL_CASES = (
    ("clean-1", None), ("clean-2", None), ("journal-mac", ("loader", "reason=journal_mac")),
    ("raw-missing", ("ready", "reason=raw_missing")), ("raw-selector", ("ready", "reason=raw_selector")),
    ("raw-journal", ("ready", "reason=raw_mac")), ("raw-payload", ("ready", "reason=raw_digest")),
    # fos-n2tl3: a certificate from the public fixture key or any other non-root is refused before
    # firmware exit. A clean disk seals /sbin/init and, under the fixtures, runs none of it.
    ("fixture-root", ("loader", "reason=raw_authority")), ("impostor-root", ("loader", "reason=raw_authority")),
)
# Planned only while the loader embeds the owner's dev root: its certificate grants execution, the
# sealed init runs and exits 0, and a sealed init with its first data byte inverted exits 6.
# fos-nfxov: the next two seal a console service beside its client, intact and with its first data byte
# inverted, which the client hears as a refused request.
# fos-a5chj: the other slots pin a Linux program on the unsigned data volume in place of an init.
# Intact it runs; with one code byte inverted, or cut in half, it is refused; ungranted, it is left alone.
# fos-9xdjs.3: two guests share what it does, because one has a single silence of 20 seconds for it.
# fos-9xdjs.1: it also runs on a disk that fails its writes to two files.
# fos-gmu0o.17: and on one that logs them, so that each can be the last before a power cut.
# fos-wzf29: one more guest makes directories in each other and removes them through their descriptors.
# fos-sqciw: one runs it under signed limits that refuse all it wants to change or send, and starts twice from
# its disk. One more kills a child on an open connection.
# fos-no9pa: one looks a name up and exchanges datagrams with a network that the harness plays.
# fos-7tr81.1: it is also refused on a volume with ext4 features that the kernel does not implement.
REL_DEV_CASES = (("dev-root", None), ("dev-root-init", ("ready", "reason=loaded_status")),
                 ("dev-served", None), ("dev-served-bad", ("ready", "reason=loaded_status")),
                 ("dev-linux", None), ("dev-linux-files", None), ("dev-linux-lost", None),
                 ("dev-linux-cut", None), ("dev-linux-tree", None), ("dev-linux-limited", None),
                 ("dev-linux-killed", None), ("dev-linux-udp", None),
                 ("dev-linux-code", ("ready", "reason=loaded_digest")),
                 ("dev-linux-short", ("ready", "reason=loaded_elf")),
                 ("dev-linux-recover", ("ready", "reason=ext4_needs_recovery")),
                 ("dev-linux-64bit", ("ready", "reason=ext4_64bit")), ("linux-withheld", None))
REL_PROGRAM = {"dev-linux", "dev-linux-files", "dev-linux-lost", "dev-linux-cut", "dev-linux-tree",
               "dev-linux-limited", "dev-linux-killed", "dev-linux-udp", "dev-linux-code", "dev-linux-short",
               "dev-linux-recover", "dev-linux-64bit", "linux-withheld"}
REL_SERVED = {"dev-served", "dev-served-bad"}
REL_DIGESTS = ("efi_sha256", "loader_sha256", "image_sha256", "builder_sha256", "firmware_sha256", "policy_sha256",
               "init_sha256")
# Where all goes that such a machine sends, by QEMU's own dump of its wire. The other programs have nobody to send to.
REL_SENT = {"dev-linux": ["arp", "tcp 10.0.2.2:7", "tcp 10.0.2.2:8"], "dev-linux-killed": ["arp", "tcp 10.0.2.2:7"],
            "dev-linux-udp": ["arp", "tcp 10.0.2.2:7", "tcp 10.0.2.2:8", "tcp 10.0.2.2:9",
                              "udp 10.0.2.2:7", "udp 10.0.2.2:8", "udp 10.0.2.2:9",
                              "udp 10.0.2.3:53"]}
REL_PROC = {"clean-1": "pages=335 yields=2 status=0 ok", "clean-2": "pages=335 yields=2 status=0 ok",
            "dev-root": "pages=335 yields=2 status=0 ok", "dev-root-init": "pages=335 yields=0 status=6 ok",
            "dev-served": "pages=35 yields=4 status=0 ok", "dev-served-bad": "pages=35 yields=2 status=6 ok",
            # The harness derives the exact count from the file's segments.
            "dev-linux": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-files": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-lost": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-cut": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-tree": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-limited": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-killed": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "dev-linux-udp": "pages=[1-9][0-9]{1,3} yields=0 status=0 personality=linux ok",
            "linux-withheld": "pages=335 yields=2 status=0 ok"}
DEV_ROOT_SOURCE = "crates/frame/fos-boot/src/cold.rs"


def dev_root(source):
    """The owner's dev root that the loader in `source` embeds (fos-boot's QEMU_DEV_ROOT), as 32
    bytes, or None. Any other spelling of the constant is refused rather than guessed."""
    text = (Path(source) / DEV_ROOT_SOURCE).read_text(encoding="utf-8")
    found = re.findall(r"^pub const QEMU_DEV_ROOT: Option<\[u8; 32\]> = (None|Some\(\[([^\]]*)\]\));$",
                       text, re.M)
    if len(found) != 1:
        raise ValueError("QEMU_DEV_ROOT is not one recognizable constant")
    if found[0][0] == "None":
        return None
    words = [w.strip() for w in found[0][1].replace("\n", " ").split(",") if w.strip()]
    if len(words) != 32 or not all(re.fullmatch("0x[0-9a-f]{2}", w) for w in words):
        raise ValueError("QEMU_DEV_ROOT is not 32 bytes")
    return bytes(int(w, 16) for w in words)


def rel_cases(source):
    """The REL.01 disks due for the loader in `source`."""
    return REL_CASES + (REL_DEV_CASES if dev_root(source) is not None else ())


def rel_sent(case):
    """What the wire of this case has to show, or None where nobody writes it down."""
    return REL_SENT.get(case, ["arp"] if case.startswith("dev-linux") and case in REL_PROC else None)


def verify_tcp_echoes(echoes):
    """Each of two distinct requests returned the right bytes once on its own connection."""
    if not isinstance(echoes, list) or len(echoes) != 2:
        raise ValueError("tcp_echoes")
    clients, challenges = set(), set()
    for port, entry in zip((8, 9), echoes):
        if not isinstance(entry, dict) or set(entry) != {"server", "client", "challenge_sha256", "echo_sha256"}:
            raise ValueError("tcp_echoes")
        client, challenge = entry["client"], entry["challenge_sha256"]
        if (type(entry["server"]) is not int or entry["server"] != port
                or type(client) is not int or not 0 < client < 65536 or client in clients
                or not isinstance(challenge, str) or not re.fullmatch("[0-9a-f]{64}", challenge)
                or challenge == "0" * 64 or challenge in challenges or entry["echo_sha256"] != challenge):
            raise ValueError("tcp_echoes")
        clients.add(client)
        challenges.add(challenge)


def rel_observation(row, manifest, arch, step, cases=REL_CASES):
    """One planned disk of this run: its ESP loader is the EFI byte for byte and within the stack
    budget, it boots under the named firmware, and it reaches ready or its own refusal."""
    if not isinstance(row, dict) or not 1 <= step <= len(cases):
        raise ValueError("unexpected row")
    case, refusal = cases[step - 1]
    machine, cpu = REL_PROFILE[arch]
    run = "rel01-" + uuid.UUID(manifest["run"]).hex
    attempt = f"{run}-{arch}-{case}"
    expected = dict(run=run, tree=manifest["tree"], arch=arch, case=case, step=step, attempt=attempt,
                    embedding="Native", status="passed", machine=machine, cpu=cpu,
                    first_stage="loader", stop="exit", returncode=0)
    measured = {*REL_DIGESTS, "service_sha256", "program_sha256", "vars_template_sha256", "stack_depth", "marker_lines", "slot_lines",
                "proc_lines", "sent"}
    if case == "dev-linux-udp":
        measured.add("tcp_echoes")
    if set(row) != expected.keys() | measured:
        raise ValueError("row schema")
    for key, value in expected.items():
        if type(row[key]) is not type(value) or row[key] != value:
            raise ValueError(key)
    # Arm boots without a variable store only when no REL.01 selection is provisioned in one.
    stores = ("vars_template_sha256",) if arch == "x86_64" or case != "raw-missing" else ()
    if not stores and row["vars_template_sha256"] is not None:
        raise ValueError("vars_template_sha256")
    # A slot seals an init or pins a program, never both.
    absent, present = (("init_sha256", "program_sha256") if case in REL_PROGRAM
                       else ("program_sha256", "init_sha256"))
    if row[absent] is not None:
        raise ValueError(absent)
    service = ("service_sha256",) if case in REL_SERVED else ()
    if not service and row["service_sha256"] is not None:
        raise ValueError("service_sha256")
    for key in (*(digest for digest in REL_DIGESTS if digest != absent), present, *service, *stores):
        digest = row[key]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest == "0" * 64:
            raise ValueError(key)
    if row["loader_sha256"] != row["efi_sha256"]:
        raise ValueError("loader_sha256")
    if row["sent"] != rel_sent(case):
        raise ValueError("sent")
    if case == "dev-linux-udp":
        verify_tcp_echoes(row["tcp_echoes"])
    depth = row["stack_depth"]
    if type(depth) is not int or not 0 < depth <= STACK_BUDGET:
        raise ValueError("stack_depth")
    marker_stream(row["marker_lines"], arch, machine, cpu, attempt, refusal, 128)
    # The slot line names what the selection granted; only a verified slot reports it.
    if row["slot_lines"] != rel_slot_lines(case, arch, attempt, row["program_sha256"]):
        raise ValueError("slot_lines")
    lines = row["proc_lines"]
    if not isinstance(lines, list) or len(lines) != int(case in REL_PROC):
        raise ValueError("proc_lines")
    prefix = f"FOS_PROC:exit arch={arch} attempt={attempt} "
    if lines and not (isinstance(lines[0], str) and lines[0].startswith(prefix)
                      and re.fullmatch(REL_PROC[case], lines[0].removeprefix(prefix))):
        raise ValueError("proc_lines")


def rel_slot_lines(case, arch, attempt, program):
    """What the guest says of the slot it verified, and of the file that slot pins."""
    if case not in REL_PROC and case not in REL_PROGRAM:
        return []
    start = f"arch={arch} attempt={attempt}"
    grant = ("authority=validate init=withheld" if not case.startswith("dev-") else
             "authority=execute init=pinned" if case in REL_PROGRAM else
             "authority=execute init=sealed" + (" service=sealed" if case in REL_SERVED else ""))
    lines = [f"FOS_SLOT:verified {start} slot=1 generation=1 bootfs=1 file=1 {grant} ok"]
    if case in REL_PROGRAM and case.startswith("dev-"):
        lines.append(f"FOS_SLOT:program {start} path=bin/hello sha256={program} ok")
    return lines


# fos-tk1b9, fos-i12zh: each loader runs on EDK2's 128 KiB DXE stack, with a guard page below it.
# An overrun hangs the guest before its loader line, so FRM.02 and FRM.03 bound the loader's own
# static worst case below the PE entry point. The remaining 32 KiB is for the firmware services
# it calls and the indirect calls (BLR, CALL through a register) this bound does not follow.
STACK_BUDGET = 96 * 1024


def _sext(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def stack_depth(efi):
    """The worst-case static stack depth in bytes below an ARM64 PE32+ image's entry point, and
    the chain of (function RVA, frame bytes) that reaches it.

    Functions are the entry, every BL target, and every B target outside the branching function
    (a tail call, counted as a call). One ends at the next, or at the first RET, B, BRK or UDF that
    no branch of its own leads past: what follows is a function that only a pointer reaches, and
    not part of the one in front of it. After a BR, whose targets are not in the code, only the
    next function ends it. A frame is its prologue's pushes before the first call or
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

    def cond_branch(pc, w):
        if w & 0xFF000010 == 0x54000000 or w & 0x7E000000 == 0x34000000:
            return pc + 4 * _sext((w >> 5) & 0x7FFFF, 19)  # B.cond / CBZ / CBNZ
        if w & 0x7E000000 == 0x36000000:
            return pc + 4 * _sext((w >> 5) & 0x3FFF, 14)  # TBZ / TBNZ
        return None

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
        size, x15, prologue, fp, targets, farthest, table = 0, 0, True, False, set(), start, False
        i = bisect.bisect_left(addrs, start)
        while i < len(addrs) and addrs[i] < end:
            pc, w = addrs[i], words[addrs[i]]
            i += 1
            ct = cond_branch(pc, w)
            if ct is not None and start <= ct < end and ct > farthest:
                farthest = ct
            elif is_b(w):
                bt = branch(pc, w)
                if start <= bt < end and bt > farthest:
                    farthest = bt
            if w & 0xFF80001F == 0xD280000F:  # MOVZ X15
                x15 = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            elif w & 0xFF80001F == 0xF280000F:  # MOVK X15
                x15 |= ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            # A BL is the __chkstk probe only when X15 is loaded and the next word subtracts it.
            chkstk = prologue and is_bl(w) and x15 != 0 and words.get(pc + 4) == 0xCB2F73FF
            if prologue and (w >> 5) & 31 == 31:
                if w & 0xFF8003FF == 0x910003FD:  # ADD X29, SP, #imm / MOV X29, SP
                    fp = True
                elif w & 0x3BC00000 == 0x29800000:  # STP pre-index: imm7 scaled by the pair size
                    scale = 4 << (w >> 30) if (w >> 26) & 1 else 4 << (w >> 31)
                    size += max(0, -_sext((w >> 15) & 0x7F, 7) * scale)
                elif w & 0x3B200C00 == 0x38000C00 and ((w >> 22) & 3 == 0 or w & 0x04C00000 == 0x04800000):
                    size += max(0, -_sext((w >> 12) & 0x1FF, 9))  # STR pre-index: imm9 in bytes
                elif w & 0xFF80001F == 0xD100001F:  # SUB SP, SP, #imm{, LSL #12}
                    size += ((w >> 10) & 0xFFF) << (12 * ((w >> 22) & 1))
                elif w == 0xCB2F73FF:  # SUB SP, SP, X15, UXTX #4
                    size += x15 * 16
                    x15 = 0
                elif w & 0x7F20001F in (0x4B20001F, 0x0B20001F):
                    odd.setdefault(start, pc)  # SP +/- another register
            if prologue and w & 0x7F80001F in (0x1100001F, 0x5100001F):
                rn = (w >> 5) & 31
                if rn != 31 and not (fp and rn == 29 and (w >> 31) == 1):
                    odd.setdefault(start, pc)  # MOV/ADD/SUB SP, Xn (except frame-pointer restore)
            if (is_bl(w) and not chkstk) or (is_b(w) and branch(pc, w) in starts and branch(pc, w) != start):
                targets.add(branch(pc, w))
            if is_bl(w) and not chkstk:
                prologue = False
            elif (w & 0xFFFFFC1F == 0xD65F0000 or is_b(w)) and (size > 0 or pc >= farthest):
                prologue = False
            table |= w & 0xFFFFFC1F == 0xD61F0000  # BR
            ends = is_b(w) or w & 0xFFFFFC1F == 0xD65F0000 or w & 0xFFE0001F == 0xD4200000 or w >> 16 == 0
            if ends and not table and pc >= farthest:
                break
        frames[start], calls[start] = size, targets
    depth, via = {}, {}

    def visit(f, active):
        if f not in words:
            raise ValueError(f"code at {f:#x} outside the image's code")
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


# One-byte opcodes, 64-bit mode.
_X86_MODRM = frozenset(
    [r + c for r in range(0, 0x40, 8) for c in range(4)]
    + [0x63, 0x69, 0x6B, 0x80, 0x81, 0x83, *range(0x84, 0x90), 0xC0, 0xC1, 0xC6, 0xC7]
    + [*range(0xD0, 0xD4), *range(0xD8, 0xE0), 0xF6, 0xF7, 0xFE, 0xFF]
)
_X86_IMM8 = frozenset(
    [r + 4 for r in range(0, 0x40, 8)]
    + [0x6A, 0x6B, *range(0x70, 0x80), 0x80, 0x83, 0xA8, *range(0xB0, 0xB8), 0xC0, 0xC1, 0xC6]
    + [0xCD, *range(0xE0, 0xE8), 0xEB]
)
_X86_IMMZ = frozenset([r + 5 for r in range(0, 0x40, 8)] + [0x68, 0x69, 0x81, 0xA9, 0xC7])
_X86_INVALID = frozenset(
    [0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61, 0x62, 0x82]
    + [0x9A, 0xC4, 0xC5, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA]
)
# Two-byte (0F xx) opcodes.
_X86_0F_PLAIN = frozenset(
    [0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, *range(0x30, 0x36), 0x37, 0x77]
    + [0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA, *range(0xC8, 0xD0)]
)
_X86_0F_IMM8 = frozenset([0x0F, *range(0x70, 0x74), 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6])
_X86_0F_INVALID = frozenset([0x04, 0x0A, 0x0C, *range(0x24, 0x28), 0x36, 0x39, *range(0x3B, 0x40), 0xA6, 0xA7])
_X86_PREFIXES = frozenset([0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67])


class _X86Insn:
    """One decoded instruction: its length, opcode (0x0Fxx for the two-byte map, 0x0F38xx and
    0x0F3Axx for the three-byte maps), REX bits, ModRM fields, immediate and branch target."""

    __slots__ = ("length", "op", "rex", "osize", "mod", "reg", "rm", "base", "disp", "imm", "target")


def _x86_decode(code, at):
    """Decode the x86_64 instruction at `at` in `code`. Raises ValueError for an encoding this
    does not know (VEX, EVEX, an opcode invalid in 64-bit mode) or one cut short."""
    i, osize, asize, rex = at, False, False, 0

    def byte(k):
        if k >= len(code):
            raise ValueError(f"instruction at {at:#x} cut short")
        return code[k]

    while byte(i) in _X86_PREFIXES:
        osize |= code[i] == 0x66
        asize |= code[i] == 0x67
        i += 1
    if byte(i) & 0xF0 == 0x40:
        rex = code[i]
        i += 1
    op = byte(i)
    i += 1
    modrm, imm = False, 0
    if op == 0x0F:
        op2 = byte(i)
        i += 1
        if op2 in (0x38, 0x3A):
            op = (0x0F00 | op2) << 8 | byte(i)
            i += 1
            modrm, imm = True, 1 if op2 == 0x3A else 0
        elif op2 in _X86_0F_INVALID:
            raise ValueError(f"unknown opcode 0f {op2:02x} at {at:#x}")
        else:
            op = 0x0F00 | op2
            if 0x80 <= op2 <= 0x8F:
                imm = 4
            elif op2 not in _X86_0F_PLAIN:
                modrm, imm = True, 1 if op2 in _X86_0F_IMM8 else 0
    elif op in _X86_INVALID:
        raise ValueError(f"unknown opcode {op:02x} at {at:#x}")
    else:
        modrm = op in _X86_MODRM
        if op in _X86_IMM8:
            imm = 1
        elif op in _X86_IMMZ:
            imm = 2 if osize and not rex & 8 else 4
        elif op in (0xE8, 0xE9):
            if osize:
                raise ValueError(f"16-bit branch at {at:#x}")
            imm = 4
        elif 0xB8 <= op <= 0xBF:
            imm = 8 if rex & 8 else 2 if osize else 4
        elif op in (0xC2, 0xCA):
            imm = 2
        elif op == 0xC8:
            imm = 3
        elif 0xA0 <= op <= 0xA3:
            imm = 4 if asize else 8
    insn = _X86Insn()
    insn.mod = insn.reg = insn.rm = insn.base = None
    insn.disp = 0
    if modrm:
        m = byte(i)
        i += 1
        insn.mod, insn.reg, insn.rm = m >> 6, (m >> 3) & 7, m & 7
        if insn.mod != 3:
            base, width = insn.rm | (rex & 1) << 3, 1 if insn.mod == 1 else 4 if insn.mod == 2 else 0
            if insn.rm == 4:
                sib = byte(i)
                i += 1
                base = sib & 7 | (rex & 1) << 3 if (sib >> 3) & 7 | (rex & 2) << 2 == 4 else None
                if insn.mod == 0 and sib & 7 == 5:
                    base, width = None, 4
            elif insn.mod == 0 and insn.rm == 5:
                base, width = None, 4  # RIP-relative
            raw = bytes(byte(k) for k in range(i, i + width))
            insn.base, insn.disp = base, int.from_bytes(raw, "little", signed=True)
            i += width
        if op in (0xF6, 0xF7) and insn.reg in (0, 1):
            imm = 1 if op == 0xF6 else 2 if osize and not rex & 8 else 4
    raw = bytes(byte(k) for k in range(i, i + imm))
    i += imm
    if i - at > 15:
        raise ValueError(f"instruction at {at:#x} longer than 15 bytes")
    insn.length, insn.op, insn.rex, insn.osize = i - at, op, rex, osize
    insn.imm = int.from_bytes(raw, "little", signed=True) if imm in (1, 2, 4, 8) else 0
    rel = op in (0xE8, 0xE9, 0xEB) or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3 or 0x0F80 <= op <= 0x0F8F
    insn.target = i + insn.imm if rel else None
    return insn


def _x86_is_jmp(n):
    return n.op in (0xE9, 0xEB) or (n.op == 0xFF and n.reg in (4, 5))


def _x86_ends_block(n):
    """RET, IRET, JMP or UD2: the next instruction is reached only by a branch."""
    return n.op in (0xC2, 0xC3, 0xCA, 0xCB, 0xCF, 0x0F0B) or _x86_is_jmp(n)


_X86_SP, _X86_BP = 4, 5
_X86_ALU_NO_WRITE = frozenset([0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D])


def _x86_writes(n):
    """The general-purpose registers (0-15) an instruction writes, apart from RSP by a push, pop,
    call or return."""
    b, r = (n.rex & 1) << 3, (n.rex & 4) << 1
    rm = n.rm | b if n.mod == 3 else None
    reg = n.reg | r if n.reg is not None else None
    op = n.op
    if op < 0x40 and op not in _X86_ALU_NO_WRITE:
        out = {rm} if op & 7 in (0, 1) else {reg} if op & 7 in (2, 3) else {0}
    elif op in (0x88, 0x89, 0x8F, 0xC0, 0xC1, *range(0xD0, 0xD4)) or (op in (0xC6, 0xC7) and n.reg == 0):
        out = {rm}
    elif op in (0x8A, 0x8B, 0x8D, 0x63, 0x69, 0x6B):
        out = {reg}
    elif op in (0x86, 0x87, 0x0FC0, 0x0FC1):
        out = {rm, reg}
    elif op in (0x80, 0x81, 0x83):
        out = set() if n.reg == 7 else {rm}
    elif op in (0xF6, 0xF7):
        out = {rm} if n.reg in (2, 3) else {0, 2} if n.reg >= 4 else set()
    elif op in (0xFE, 0xFF):
        out = {rm} if n.reg in (0, 1) else set()
    elif 0x58 <= op <= 0x5F:
        out = {op - 0x58 | b}
    elif 0x91 <= op <= 0x97:
        out = {0, op - 0x90 | b}
    elif 0xB0 <= op <= 0xBF:
        out = {op & 7 | b}
    elif op in (0x98, 0x99, 0x0F31, 0x0F32):
        out = {0, 2}
    elif op in (0x9F, 0xA0, 0xA1, 0xAC, 0xAD, 0xD7, 0xE4, 0xE5, 0xEC, 0xED):
        out = {0}
    elif op in (*range(0xA4, 0xA8), *range(0xAA, 0xB0), *range(0x6C, 0x70)):
        out = {1, 6, 7}  # string instructions: RSI, RDI and, repeated, RCX
    elif op == 0xC8 or op == 0xC9:
        out = {_X86_SP, _X86_BP}  # ENTER, LEAVE
    elif op == 0x0FA2:
        out = {0, 1, 2, 3}
    elif op == 0x0F05:
        out = {1, 11}
    elif 0x0F40 <= op <= 0x0F4F or op in (0x0FAF, 0x0FB6, 0x0FB7, 0x0FBE, 0x0FBF, 0x0FBC, 0x0FBD, 0x0FB8, 0x0F02, 0x0F03):
        out = {reg}
    elif 0x0F90 <= op <= 0x0F9F or op in (0x0FA4, 0x0FA5, 0x0FAC, 0x0FAD, 0x0FAB, 0x0FB3, 0x0FBB, 0x0F20, 0x0F21):
        out = {rm}
    elif op == 0x0FBA:
        out = {rm} if n.reg >= 5 else set()
    elif op in (0x0FB0, 0x0FB1):
        out = {rm, 0}
    elif op == 0x0FC7:
        out = {rm} if n.reg in (6, 7) else {0, 2}
    elif 0x0FC8 <= op <= 0x0FCF:
        out = {op & 7 | b}
    else:
        out = set()
    out.discard(None)
    return out


def _x86_frame(insns):
    """The most a function's own code moves RSP below its entry value, return address included,
    and the first write to RSP this cannot bound (or None). `insns` is its (pc, Insn) list in
    address order. Blocks are followed in that order; the block after a RET, JMP or UD2 starts
    from the deepest point so far, since only a branch from the body reaches it."""
    cur = peak = 8
    bp = body_bp = None  # how far below the entry RSP RBP points, while known
    for k, (pc, n) in enumerate(insns):
        nxt = insns[k + 1][1] if k + 1 < len(insns) else None
        prev = insns[k - 1][1] if k > 0 else None
        wide = n.rex & 8 and not n.rex & 1
        sp_rm = n.mod == 3 and n.rm == _X86_SP and wide
        writes = _x86_writes(n)
        if 0x50 <= n.op <= 0x57 or n.op in (0x68, 0x6A, 0x9C, 0x0FA0, 0x0FA8) or (n.op == 0xFF and n.reg == 6):
            cur += 8
        elif ((0x58 <= n.op <= 0x5F and n.op - 0x58 | (n.rex & 1) << 3 != _X86_SP)
              or n.op in (0x9D, 0x0FA1, 0x0FA9)
              or (n.op == 0x8F and n.reg == 0 and not (n.mod == 3 and (n.rm | (n.rex & 1) << 3) == _X86_SP))):
            cur -= 8
            if _X86_BP in writes:
                bp = None
        elif n.op in (0x81, 0x83) and sp_rm and n.reg == 5:
            cur += n.imm  # SUB RSP, imm
        elif n.op in (0x81, 0x83) and sp_rm and n.reg == 0:
            cur -= n.imm  # ADD RSP, imm
        elif n.op in (0x81, 0x83) and sp_rm and n.reg == 4 and n.imm < 0 and -n.imm & (-n.imm - 1) == 0:
            cur += -n.imm - 8  # AND RSP, -align: at most align - 8 lower
        elif n.mod == 3 and wide and n.rex & 4 == 0 and ((n.op == 0x29 and n.reg == 0 and n.rm == _X86_SP) or (n.op == 0x2B and n.reg == _X86_SP and n.rm == 0)) and (
            prev is not None and prev.op == 0xE8 and k >= 2 and insns[k - 2][1].op == 0xB8 and not insns[k - 2][1].rex & 9
        ):
            cur += insns[k - 2][1].imm & 0xFFFFFFFF  # MOV EAX, n; CALL __chkstk; SUB RSP, RAX
        elif n.op == 0x8D and n.reg == _X86_SP and n.rex & 0xC == 8 and n.base == _X86_SP:
            cur -= n.disp  # LEA RSP, [RSP + d]
        elif n.op == 0x8D and n.reg == _X86_SP and n.rex & 0xC == 8 and n.base == _X86_BP and bp is not None:
            cur = bp - n.disp  # LEA RSP, [RBP + d]
        elif n.mod == 3 and wide and n.rex & 4 == 0 and ((n.op == 0x89 and n.reg == _X86_BP and n.rm == _X86_SP) or (n.op == 0x8B and n.reg == _X86_SP and n.rm == _X86_BP)) and bp is not None:
            cur = bp  # MOV RSP, RBP
        elif n.op == 0xC9 and bp is not None:
            cur, bp = bp - 8, None  # LEAVE
        elif _X86_SP in writes or n.op in (0xC8, 0xC9):
            return peak, pc
        elif n.op == 0x8D and n.reg == _X86_BP and n.rex & 0xC == 8 and n.base == _X86_SP:
            bp = body_bp = cur - n.disp  # LEA RBP, [RSP + d]
        elif n.mod == 3 and wide and n.rex & 4 == 0 and ((n.op == 0x89 and n.reg == _X86_SP and n.rm == _X86_BP) or (n.op == 0x8B and n.reg == _X86_BP and n.rm == _X86_SP)):
            bp = body_bp = cur  # MOV RBP, RSP
        elif _X86_BP in writes:
            bp = None
        peak = max(peak, cur)
        if _x86_ends_block(n):
            cur, bp = peak, body_bp
    return peak, None


def stack_depth_x86(efi):
    """The worst-case static stack depth in bytes below an x86_64 PE32+ image's entry point, and
    the chain of (function RVA, frame bytes) that reaches it.

    Functions are the entry and, from there, every direct CALL target and every JMP or Jcc target
    outside the branching function (a tail call, counted as a call). A function runs from its
    first byte to the next function or the first INT3 between instructions, which the linker puts
    between functions; code that runs on into the next function calls it. A frame is the most its
    own code moves RSP (see `_x86_frame`). Raises ValueError for anything this cannot bound: another
    image, an encoding it does not know in reachable code, recursion, or a write to RSP that is
    not a push, a pop, an immediate adjustment, the __chkstk sequence or a frame-pointer restore."""
    def get(at, fmt):
        try:
            return struct.unpack_from("<" + fmt, efi, at)[0]
        except struct.error:
            raise ValueError("truncated PE image") from None

    pe = get(0x3C, "I")
    if efi[pe:pe + 4] != b"PE\0\0" or get(pe + 4, "H") != 0x8664 or get(pe + 24, "H") != 0x20B:
        raise ValueError("not an x86_64 PE32+ image")
    opt, entry, sections = pe + 24, get(pe + 40, "I"), []
    for i in range(get(pe + 6, "H")):
        sh = opt + get(pe + 20, "H") + 40 * i
        if get(sh + 36, "I") & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            rva, raw, size = get(sh + 12, "I"), get(sh + 20, "I"), min(get(sh + 8, "I"), get(sh + 16, "I"))
            if raw + size > len(efi):
                raise ValueError("truncated PE image")
            sections.append((rva, efi[raw:raw + size]))

    def section(rva):
        for base, code in sections:
            if base <= rva < base + len(code):
                return base, code
        raise ValueError(f"code at {rva:#x} outside the image's code")

    section(entry)
    cache = {}

    def scan(start, end):
        """Decode one function: its frame, the first unbounded RSP write, its direct calls and
        branches out, and whether it runs on into `end`."""
        if (start, end) not in cache:
            base, code = section(start)
            end = min(end, base + len(code))
            pc, insns, out = start, [], set()
            farthest, indirect_jmp = start, False
            while pc < end and code[pc - base] != 0xCC:
                n = _x86_decode(code, pc - base)
                if pc + n.length > end:
                    raise ValueError(f"instruction at {pc:#x} runs into the function at {end:#x}")
                insns.append((pc, n))
                target = n.target + base if n.target is not None else None
                probe = n.op == 0xE8 and pc + n.length < end and code[pc + n.length - base:pc + n.length - base + 3] in (b"\x48\x29\xc4", b"\x48\x2b\xe0")
                if target is not None:
                    if n.op == 0xE8:
                        if not probe:
                            out.add(target)
                    elif not start <= target < end:
                        out.add(target)
                    elif target > farthest:
                        farthest = target
                if n.op == 0xFF and n.reg == 4:
                    indirect_jmp = True
                pc += n.length
                # A 16-byte-aligned function ending in RET/JMP/UD2 leaves zero INT3 padding
                # before the next function in .text; stop once no interior branch or indirect
                # jump can reach past the terminator.
                if _x86_ends_block(n) and not indirect_jmp and pc > farthest:
                    break
            through = pc >= end and bool(insns) and not _x86_ends_block(insns[-1][1])
            cache[start, end] = (*_x86_frame(insns), out, through)
        return cache[start, end]

    def bounds(starts):
        ordered = sorted(starts)
        for k, f in enumerate(ordered):
            yield f, ordered[k + 1] if k + 1 < len(ordered) else 1 << 64

    starts = {entry}
    while True:
        found = set()
        for f, end in bounds(starts):
            _, _, out, through = scan(f, end)
            found |= out | ({end} if through else set())
        if found <= starts:
            break
        starts |= found
    frames, edges, odds = {}, {}, {}
    for f, end in bounds(starts):
        frames[f], odd, out, through = scan(f, end)
        edges[f] = out | ({end} if through else set())
        if odd is not None:
            odds[f] = odd
    depth, via = {}, {}

    def visit(f, active):
        if f in active:
            raise ValueError(f"recursion through {f:#x}")
        if f in depth:
            return depth[f]
        if f in odds:
            raise ValueError(f"unbounded stack adjustment at {odds[f]:#x}")
        active.add(f)
        best = max(((visit(t, active), t) for t in sorted(edges[f])), default=(0, None))
        active.discard(f)
        depth[f], via[f] = frames[f] + best[0], best[1]
        return depth[f]

    import sys
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(limit, 10 * len(starts) + 1000))
    try:
        total = visit(entry, set())
    finally:
        sys.setrecursionlimit(limit)
    chain, f = [], entry
    while f is not None:
        chain.append((f, frames[f]))
        f = via[f]
    return total, chain
