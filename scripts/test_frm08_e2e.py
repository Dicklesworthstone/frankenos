#!/usr/bin/env python3
r"""FRM.08 G1 context switch, user entry/exit, and trap paths dual-ISA E2E verifier (`fos-91zi`).

Exercises:
1. Independent simulated canonicality/RFLAGS/SPSR validation (`fos-10ij`) and inventory
   reconciliation controls (`Simulated`).
2. Real headless dual-ISA QEMU execution of `fos-boot.efi` (`Native`) verifying:
   - `x86_64` `FOS_BOOT:trap` (`bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 cr2_matched=1
     info_write_fault=1 info_unchanged=1 protected=4`).
   - `aarch64` `FOS_BOOT:trap` (`vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25
     abort_count=1 dfsc=7 far_matched=1 info_write_fault=1 info_unchanged=1 protected=4`).
   - Both ISAs `FOS_BOOT:ready` (`workers=2 turns=4 resumes=2 idle=1 user=1 isolated=1
     table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 guards=2`).
   - Teardown and fresh-attempt repeat boots on both architectures.
   - Both ISAs `FOS_TRAP:return` (`fos-10ij`): the check refuses each of some sixty contexts with
     one wrong value, and a return that the processor itself refuses, made without the check, ends
     as a typed trap. `FOS_TRAP:migrate` comes after it, so programs still run.
   - Both ISAs `FOS_TRAP:call` (`fos-91zi`): a program makes a call from a page of its own. What
     the kernel takes it for is asked with the call gateway at every place around that page: at
     the first byte of a call's stub it is that call, and anywhere else it is refused.
   - Both ISAs `FOS_TRAP:migrate` on one and on four processors (`fos-zpsb`): two tasks that
     live in registers alone visit every processor and lose nothing. Then the guest gives one
     of them a single kind of the other's registers, kind by kind, and the task has to name it.
   - `aarch64` `FOS_TRAP:keys` (`fos-vggb`): the installation of one task's pointer keys ends after
     each number of words, the other task goes on and signs with its own five keys alone. It has
     to notice every single word that is not its own. A processor without such keys has none.
   - `x86_64` `FOS_TRAP:nmi` (`fos-n1sn`, `fos-yr6x`), with `probe_nmi` in BOOT.CFG: each of two
     processors enters a program and copies from its page while the other sends it NMIs, which
     have to come in at every place where the GS bases, AC or the stack are not the kernel's
     usual ones. Then a watchdog's NMI ends each of two components that hang. Emulation looks for
     an NMI only between blocks of code, so QEMU makes every instruction a block. `--kvm` runs
     these guests on the host's processor instead: an AMD one showed `fos-dvffv`, which the
     emulated one does not have.
   - The same probe in two images with a wrong NMI entry: one leaves AC set (feature
     `lab-nmi-keep-ac`), one forgets an NMI that comes at the end of another
     (`lab-nmi-forget-last`). Without these images their cases do not run, and the exit is 2.
3. Seeded negative controls over real captured serial logs (failed user isolation, unretired
   user, handle-table leak, insufficient worker switches, a register left behind, a seeded loss
   not noticed, a return not caught, a key left behind or not missed, a call outside the gateway let through or one in it refused, a place without an NMI,
   an NMI not taken, a hung component not ended, missing trap marker, missing EFI exit 2).

Strict Doctrine C5 three-state exit contract:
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
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"

UNIT_CASES: tuple[str, ...] = (
    "fos-10ij-sim-canonical-rflags-spsr",
    "fos-91zi-reconcile-missing-duplicate-foreign",
)

NATIVE_CASES: tuple[str, ...] = (
    "fos-10ij-zpsb-x86-live-trap-and-user-lifecycle",
    "fos-10ij-vggb-aarch64-live-trap-and-user-lifecycle",
    "fos-91zi-x86-repeat-fresh-attempt",
    "fos-91zi-aarch64-repeat-fresh-attempt",
    "fos-10ij-x86-refused-returns",
    "fos-10ij-aarch64-refused-returns",
    "fos-10ij-neg-spoiled-context-let-through",
    "fos-10ij-neg-refused-return-not-caught",
    "fos-91zi-x86-call-outside-the-gateway",
    "fos-91zi-aarch64-call-outside-the-gateway",
    "fos-91zi-neg-stray-call-let-through",
    "fos-91zi-neg-gateway-call-refused",
    "fos-zpsb-x86-two-tasks-on-one-processor",
    "fos-zpsb-aarch64-two-tasks-on-one-processor",
    "fos-zpsb-x86-two-tasks-on-four-processors",
    "fos-zpsb-aarch64-two-tasks-on-four-processors",
    "fos-vggb-aarch64-keys-after-a-cut-installation",
    "fos-vggb-aarch64-processor-without-keys",
    "fos-vggb-neg-key-left-behind",
    "fos-vggb-neg-changed-key-not-noticed",
    "fos-n1sn-x86-nmi-at-every-place",
    "fos-n1sn-x86-kept-ac-detected",
    "fos-n1sn-x86-forgotten-nmi-detected",
    "fos-n1sn-neg-place-without-an-nmi",
    "fos-n1sn-neg-nmi-not-taken",
    "fos-yr6x-neg-hung-component-not-ended",
    "fos-10ij-neg-user-isolation-failed",
    "fos-10ij-neg-unretired-user",
    "fos-10ij-neg-handle-table-leak",
    "fos-zpsb-neg-insufficient-worker-switches",
    "fos-zpsb-neg-register-left-behind",
    "fos-zpsb-neg-seeded-loss-not-noticed",
    "fos-91zi-neg-missing-trap-marker",
    "fos-91zi-neg-missing-efi-did-not-run",
)

ALL_CASES: tuple[str, ...] = UNIT_CASES + NATIVE_CASES

# The fields of a `FOS_TRAP:nmi` line that count where NMIs came in. Each has to have some.
NMI_PLACES = ("user", "entry", "swapped", "leave", "copy", "copy_swapped", "kernel", "nested", "last")
# So many that chance leaves no place out: of the rarest, 25 or more are to be expected.
NMI_COUNT = {"tcg": 12_000, "kvm": 500_000}
NMI_ACCEL = {"tcg": ["-accel", "tcg,one-insn-per-tb=on"], "kvm": ["-accel", "kvm"]}
# The case, the option with its image, and the fault that the guest has to name.
NMI_CONTROLS = (
    ("fos-n1sn-x86-kept-ac-detected", "x86_nmi_keep_ac_efi", "flags"),
    ("fos-n1sn-x86-forgotten-nmi-detected", "x86_nmi_forget_efi", "lost"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def safe_scratch_base() -> Path:
    raw = os.environ.get("BIG_SCRATCH")
    if raw:
        p = Path(raw).resolve()
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    for cand in (Path("/Volumes/SANDISK_SSD/scratch"), Path(tempfile.gettempdir())):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if p.is_dir() and p != ROOT and ROOT not in p.parents:
            return p
    return Path("/tmp")


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return os.environ.get("FOS_SOURCE_TREE", "unbound")
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    prefix = f"FOS_BOOT:{stage} "
    for raw in serial_text.splitlines():
        line = raw.strip()
        if not line.startswith(prefix):
            continue
        tokens = line[len(prefix) :].split()
        if not tokens or tokens[-1] != "ok":
            continue
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            return kv
    return None


def damaged_marker(serial_text: str, stage: str, old: str, new: str) -> str:
    """The log with `old` changed to `new` in the one line of `stage`. Other lines may print the same field."""
    lines = serial_text.split("\n")
    hits = [i for i, line in enumerate(lines) if line.startswith(f"FOS_BOOT:{stage} ") and line.split().count(old) == 1]
    if len(hits) != 1:
        raise ValueError(f"{len(hits)} lines of {stage} have {old} once")
    lines[hits[0]] = lines[hits[0]].replace(f" {old}", f" {new}", 1)
    return "\n".join(lines)


def validate_trap_user_trace(arch: str, attempt: str, serial_text: str) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.08 trap, worker-switch, and user-lifecycle validator over captured serial output."""
    judged = lab06.judge_serial(
        arch, attempt, serial_text.encode("utf-8"), timed_out=False, frame_profile=True, returncode=0
    )
    trap = parse_kv_marker(serial_text, "trap", arch, attempt)
    ready = parse_kv_marker(serial_text, "ready", arch, attempt)
    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "trap": trap,
        "ready": ready,
    }
    if trap is None:
        return False, "MissingTrapMarker", obs
    if ready is None:
        return False, "MissingReadyMarker", obs

    if arch == "x86_64":
        req_trap = {
            "bp_vector": "3",
            "bp_count": "1",
            "pf_vector": "14",
            "pf_count": "1",
            "cr2_matched": "1",
            "info_write_fault": "1",
            "info_unchanged": "1",
            "protected": "4",
        }
    elif arch == "aarch64":
        req_trap = {
            "vectors_mapped": "1",
            "brk_ec": "0x3c",
            "brk_count": "1",
            "abort_ec": "0x25",
            "abort_count": "1",
            "dfsc": "7",
            "far_matched": "1",
            "info_write_fault": "1",
            "info_unchanged": "1",
            "protected": "4",
        }
    else:
        return False, "UnsupportedArch", obs

    for k, v in req_trap.items():
        if trap.get(k) != v:
            return False, f"TrapFieldMismatch:{k}", obs

    if ready.get("isolated") != "1":
        return False, "UserIsolationFailed", obs
    if ready.get("table") != "1":
        return False, "HandleTableIsolationFailed", obs
    if ready.get("retired") != "1":
        return False, "UserNotRetired", obs
    if ready.get("workers") != "2" or ready.get("turns") != "4" or ready.get("resumes") != "2":
        return False, "InsufficientContextSwitches", obs
    for k, v in (
        ("idle", "1"),
        ("user", "1"),
        ("calls", "8"),
        ("dup", "1"),
        ("replace", "1"),
        ("closed", "2"),
        ("stale", "2"),
        ("returned", "1"),
        ("exited", "1"),
        ("guards", "2"),
    ):
        if ready.get(k) != v:
            return False, f"UserLifecycleMismatch:{k}", obs

    if judged.get("verdict") != "passed":
        return False, f"Lab06Rejected:{judged.get('error_code', 'unknown')}", obs
    return True, "ok", obs


# The kinds of register the guest seeds a loss of: AArch64 has no x87.
SEEDED = {"x86_64": 6, "aarch64": 5}


# How many contexts with one wrong value the guest gives the check, and how many broken returns the
# processor (`spoiled` and `BROKEN_RETURNS` in the Frame crates).
RETURNS = {"x86_64": (67, 10), "aarch64": (66, 12)}


def first_difference(want: str, got: str) -> str | None:
    """The first word of `got` that is not the one in `want`, or None."""
    expected, seen = want.split(), got.split()
    for i, value in enumerate(expected):
        word = seen[i] if i < len(seen) else "nothing"
        if word != value:
            return f"{word} instead of {value}"
    return None if len(seen) == len(expected) else f"{seen[len(expected)]} after the end"


def return_divergence(arch: str, attempt: str, serial_text: str) -> str | None:
    """The first field of the guest's `FOS_TRAP:return` line that is not what it prints if
    nothing got through, or None. The line comes before the two tasks run."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.strip().startswith("FOS_TRAP:")]
    if [ln.split()[0] for ln in lines[:2]] != ["FOS_TRAP:return", "FOS_TRAP:migrate"]:
        return f"the FOS_TRAP lines are {[ln.split()[0] for ln in lines]}"
    checked, tried = RETURNS[arch]
    return first_difference(
        f"FOS_TRAP:return arch={arch} attempt={attempt} checked={checked} refused={checked} "
        f"tried={tried} caught={tried} first=none ok",
        lines[0],
    )


def call_divergence(arch: str, attempt: str, serial_text: str) -> str | None:
    """The first field of the guest's `FOS_TRAP:call` line that is not what it prints if a call is
    one only at its own stub, or None. The gateway lies at 4098 places, 12 of them with a stub at
    the call."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.strip().startswith("FOS_TRAP:call ")]
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:call lines"
    return first_difference(
        f"FOS_TRAP:call arch={arch} attempt={attempt} strays=4086 refused=4086 stubs=12 called=12 first=none ok",
        lines[0],
    )


def migrate_divergence(arch: str, attempt: str, serial_text: str, cpus: int) -> tuple[str | None, dict[str, object]]:
    """The first field of the guest's `FOS_TRAP:migrate` line that is not what two tasks give
    that lose nothing on `cpus` processors, or None, and what the line says was lost where."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.strip().startswith("FOS_TRAP:migrate ")]
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:migrate lines", {}
    turns = 4 if cpus == 1 else 2 * cpus
    want = (
        f"FOS_TRAP:migrate arch={arch} attempt={attempt} tasks=2 cpus={cpus} turns={turns} "
        f"expected_turns={turns} lost=none seeded={SEEDED[arch]} caught={SEEDED[arch]} retired=1 ok"
    )
    fields = dict(tok.split("=", 1) for tok in lines[0].split() if "=" in tok)
    kind, _, place = fields.get("lost", "").partition(":")
    obs: dict[str, object] = {"line": lines[0], "first_differing_step": None, "register_class": None}
    if kind != "none":
        obs.update(first_differing_step=fields.get("turns"), register_class=kind, processor=place)
    return first_difference(want, lines[0]), obs


def keys_divergence(attempt: str, serial_text: str, signs: bool) -> tuple[str | None, str | None]:
    """The first field of the guest's `FOS_TRAP:keys` line that is not what two tasks give that
    keep their ten key words after a cut at every place and miss each of them, or None, and the
    line. A processor that does not sign has nothing to count."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.strip().startswith("FOS_TRAP:keys ")]
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:keys lines", None
    cuts, words = (22, 10) if signs else (0, 0)
    want = (
        f"FOS_TRAP:keys arch=aarch64 attempt={attempt} signs={int(signs)} cuts={cuts} kept={cuts} "
        f"changed={words} caught={words} first=none ok"
    )
    return first_difference(want, lines[0]), lines[0]


def nmi_divergence(attempt: str, serial_text: str, count: int, fault: str = "none") -> tuple[str | None, list[str]]:
    """The first thing in the guest's two `FOS_TRAP:nmi` lines that is not what `count` NMIs to
    each processor and two watchdogs give, or None, and the lines. With a `fault`, the first
    processor has to show it, and the second one gets no NMI."""
    lines = [ln.strip() for ln in serial_text.splitlines() if ln.strip().startswith("FOS_TRAP:nmi ")]
    if len(lines) != 2:
        return f"{len(lines)} FOS_TRAP:nmi lines", lines
    names = ["arch", "attempt", "ranges", "cpu", "sent", "taken", *NMI_PLACES, "abandoned", "fault"]
    for line, cpu in zip(lines, (1, 0)):
        *tokens, verdict = line.split()[1:]
        got = dict(tok.split("=", 1) for tok in tokens if "=" in tok)
        if len(tokens) != len(names) or list(got) != names:
            return f"cpu {cpu}: the fields are {list(got)}", lines
        want = {"arch": "x86_64", "attempt": attempt, "ranges": "ok", "cpu": str(cpu)}
        if fault == "none":
            want |= {"sent": str(count + 2), "taken": str(count + 2), "abandoned": "2", "fault": "none"}
        elif cpu == 1:
            want |= {"abandoned": "0", "fault": fault}
        else:
            want |= {"sent": "0", "taken": "0", "abandoned": "0", "fault": "none"}
        for name, value in want.items():
            if got[name] != value:
                return f"cpu {cpu}: {name}={got[name]} instead of {value}", lines
        for name in NMI_PLACES if fault == "none" else ():
            if not got[name].isdigit() or int(got[name]) == 0:
                return f"cpu {cpu}: {name}={got[name]}, so no NMI came there", lines
        if verdict != ("ok" if fault == "none" else "fail"):
            return f"cpu {cpu}: the line ends with {verdict}", lines
    return None, lines


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    counts = Counter(str(r["case"]) for r in rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected)
    unrun = [name for name in expected if name not in counts]
    failed = [str(r["case"]) for r in rows if r.get("status") != "passed"]
    passed = [str(r["case"]) for r in rows if r.get("status") == "passed" and r["case"] in expected]
    ok = (
        len(expected) > 0
        and not duplicates
        and not foreign
        and not unrun
        and not failed
        and len(passed) == len(expected)
    )
    return {
        "ok": ok,
        "expected": len(expected),
        "passed": len(passed),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
    }


def boot_qemu_capture_serial(
    work_dir: Path,
    arch: str,
    efi_path: Path,
    attempt: str,
    *,
    timeout_sec: float = 45.0,
    smp_cpus: int | None = None,
    nmis: int = 0,
    accel: str | None = None,
    cpu: str | None = None,
) -> tuple[int, str, str, str]:
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    assert qemu_bin is not None and fw_path is not None
    efi_bytes = efi_path.read_bytes()
    efi_sha = sha256_bytes(efi_bytes)
    efi_name_83 = b"BOOTX64 EFI" if arch == "x86_64" else b"BOOTAA64EFI"
    cfg_bytes = f"attempt={attempt}\n".encode("ascii")
    if nmis:
        cfg_bytes += f"probe_nmi={nmis}\n".encode("ascii")
    disk_sig = int.from_bytes(hashlib.sha256(f"frm08|{arch}|{attempt}".encode()).digest()[:4], "little")
    img_path = work_dir / f"{attempt}.img"
    lab06.build_lab05_esp_image(img_path, efi_bytes, efi_name_83, cfg_bytes, None, disk_signature=disk_sig)
    img_sha = sha256_file(img_path)
    cpu = "host" if accel == "kvm" else cpu
    argv = lab06.build_qemu_argv(arch, qemu_bin, fw_path, str(img_path.resolve()), cpu, smp_cpus=smp_cpus)
    if accel is not None:
        argv += NMI_ACCEL[accel]
    rc, raw = lab06.capture_qemu_serial(argv, timeout_sec)
    return rc if rc is not None else -1, lab06.serial_text(raw), img_sha, efi_sha


def run_simulated_controls(run_id: str, tree: str, replay_base: str) -> tuple[list[dict[str, object]], int]:
    rows: list[dict[str, object]] = []
    step = 1

    # 1. fos-10ij canonicality + RFLAGS/SPSR reserved bit check
    t0 = time.monotonic()
    la48_limit = 1 << 47
    la57_limit = 1 << 56
    noncanon_48 = 0x0000_8000_0000_0000
    rflags_reserved = ((1 << 64) - 1) ^ ((1 << 22) - 1)
    spsr_forbidden = (1 << 20) | (1 << 21) | (1 << 22)
    sim1_ok = (
        noncanon_48 >= la48_limit
        and noncanon_48 < la57_limit
        and ((1 << 32) & rflags_reserved) != 0
        and ((1 << 20) & spsr_forbidden) != 0
        and ((1 << 22) & spsr_forbidden) != 0
    )
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-10ij-sim-canonical-rflags-spsr",
            "unit": "fos-10ij",
            "step": step,
            "embedding": "Simulated",
            "isa": "x86_64+aarch64",
            "cpu_feature_mask": "la48+la57+el0t",
            "granule": 4096,
            "boot_id": "sim-10ij",
            "fixture_digest": sha256_bytes(b"la48|la57|rflags_reserved|spsr_il_ss_pan"),
            "expected": {"noncanon_48_rejected": True, "canon_57_allowed": True, "reserved_bits_rejected": True},
            "observed": {"sim_ok": sim1_ok, "register_class": "UserContext(RFLAGS+SPSR_EL1)"},
            "first_mismatch": None if sim1_ok else "canonical_or_flags_mismatch",
            "status": "passed" if sim1_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1

    # 2. fos-91zi reconciler control
    t0 = time.monotonic()
    frozen = ("x", "y")
    r_m = reconcile_events(frozen, [{"case": "x", "status": "passed"}])
    r_d = reconcile_events(frozen, [{"case": "x", "status": "passed"}, {"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}])
    r_f = reconcile_events(frozen, [{"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}, {"case": "w", "status": "passed"}])
    r_ok = reconcile_events(frozen, [{"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}])
    rec_ok = (not r_m["ok"]) and (not r_d["ok"]) and (not r_f["ok"]) and bool(r_ok["ok"])
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-91zi-reconcile-missing-duplicate-foreign",
            "unit": "fos-91zi",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-python",
            "cpu_feature_mask": "inventory-reconciler",
            "granule": 0,
            "boot_id": "none",
            "fixture_digest": sha256_bytes(b"fos-91zi-reconcile-v1"),
            "expected": {"missing_rejected": True, "dup_rejected": True, "foreign_rejected": True},
            "observed": {"missing_unrun": r_m["unrun"], "duplicates": r_d["duplicates"], "foreign": r_f["foreign"], "clean_ok": r_ok["ok"]},
            "first_mismatch": None if rec_ok else "reconciler_accepted_invalid_inventory",
            "status": "passed" if rec_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1
    return rows, step


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.08 G1 trap & user entry dual-ISA E2E verifier (`fos-91zi`)")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--x86-nmi-keep-ac-efi", type=Path, help="image built with --features lab-nmi-keep-ac")
    parser.add_argument("--x86-nmi-forget-efi", type=Path, help="image built with --features lab-nmi-forget-last")
    parser.add_argument("--kvm", action="store_true", help="run the guests that take NMIs on this host's processor")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--unit-only", action="store_true")
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    run_id = f"frm08-{uuid.uuid4().hex[:8]}"
    tree = current_git_tree()
    replay_base = (
        "python3 -IB scripts/test_frm08_e2e.py"
        + (" --unit-only" if args.unit_only else f" --x86-efi {args.x86_efi} --arm-efi {args.arm_efi}")
        + "".join(f" --{name.replace('_', '-')} {getattr(args, name)}" for _, name, _ in NMI_CONTROLS if getattr(args, name))
        + (" --kvm" if args.kvm else "")
    )

    missing_prereqs: list[str] = []
    if not args.unit_only:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(str(efi_path))
        for _, name, _ in NMI_CONTROLS:
            control = getattr(args, name)
            if control is not None and not control.is_file():
                missing_prereqs.append(str(control))
        if args.kvm and not os.access("/dev/kvm", os.R_OK | os.W_OK):
            missing_prereqs.append("/dev/kvm")
    if missing_prereqs:
        print(
            json.dumps(
                {
                    "status": "did-not-run",
                    "exit_code": 2,
                    "run": run_id,
                    "tree": tree,
                    "missing_prerequisites": missing_prereqs,
                    "qualifies_arbitrary_userspace_or_smp": False,
                    "qualifies_live_nmi_injection": False,
                    "replay_cmd": replay_base,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    accel = "kvm" if args.kvm else "tcg"
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(safe_scratch_base())))
    events_path = args.events_out or (work_dir / "events.jsonl")
    rows: list[dict[str, object]] = []
    try:
        s_rows, step = run_simulated_controls(run_id, tree, replay_base)
        rows.extend(s_rows)

        if not args.unit_only:
            captures: dict[str, tuple[str, str]] = {}
            for arch, efi_path, case_name, unit, reg_cls in (
                ("x86_64", args.x86_efi, "fos-10ij-zpsb-x86-live-trap-and-user-lifecycle", "fos-10ij+fos-zpsb", "IDT+CR2+RING3-IRETQ"),
                ("aarch64", args.arm_efi, "fos-10ij-vggb-aarch64-live-trap-and-user-lifecycle", "fos-10ij+fos-vggb", "VBAR_EL1+ESR_EL1+FAR_EL1+EL0t"),
            ):
                att = f"frm08-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att, timeout_sec=args.timeout
                )
                ok, reason, obs = validate_trap_user_trace(arch, att, serial)
                ok = ok and rc == 0
                captures[arch] = (att, serial)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": unit,
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": "default-qemu-profile",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {"rc": 0, "workers": 2, "turns": 4, "calls": 8, "isolated": 1, "table": 1, "retired": 1},
                        "observed": dict(obs, rc=rc, reason=reason, register_class=reg_cls),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            for arch, efi_path, case_name in (
                ("x86_64", args.x86_efi, "fos-91zi-x86-repeat-fresh-attempt"),
                ("aarch64", args.arm_efi, "fos-91zi-aarch64-repeat-fresh-attempt"),
            ):
                att = f"frm08-rep-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att, timeout_sec=args.timeout
                )
                ok, reason, obs = validate_trap_user_trace(arch, att, serial)
                ok = ok and rc == 0
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-91zi",
                        "step": step,
                        "embedding": "Native",
                        "isa": arch,
                        "cpu_feature_mask": "default-qemu-profile",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {"rc": 0, "fresh_repeat": True},
                        "observed": dict(obs, rc=rc, reason=reason),
                        "first_mismatch": None if ok else reason,
                        "status": "passed" if ok else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # Returns (`fos-10ij`) and calls (`fos-91zi`) that must not happen, in the runs above,
            # and the same lines with one that did.
            for case_name, arch, efi_path, old, new in (
                ("fos-10ij-x86-refused-returns", "x86_64", args.x86_efi, "", ""),
                ("fos-10ij-aarch64-refused-returns", "aarch64", args.arm_efi, "", ""),
                ("fos-10ij-neg-spoiled-context-let-through", "x86_64", args.x86_efi, "refused=67", "refused=66"),
                ("fos-10ij-neg-refused-return-not-caught", "aarch64", args.arm_efi, "caught=12", "caught=11"),
                ("fos-91zi-x86-call-outside-the-gateway", "x86_64", args.x86_efi, "", ""),
                ("fos-91zi-aarch64-call-outside-the-gateway", "aarch64", args.arm_efi, "", ""),
                ("fos-91zi-neg-stray-call-let-through", "x86_64", args.x86_efi, "refused=4086", "refused=4085"),
                ("fos-91zi-neg-gateway-call-refused", "aarch64", args.arm_efi, "called=12", "called=11"),
            ):
                unit = case_name[:8]
                marker, judge = {
                    "fos-10ij": ("FOS_TRAP:return ", return_divergence),
                    "fos-91zi": ("FOS_TRAP:call ", call_divergence),
                }[unit]
                att, serial = captures[arch]
                judged = "\n".join(
                    ln.replace(f" {old} ", f" {new} ", 1) if old and ln.startswith(marker) else ln
                    for ln in serial.split("\n")
                )
                found = judge(arch, att, judged)
                want = f"{new} instead of {old}" if old else None
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": unit,
                        "step": step,
                        "embedding": "Static" if old else "Native",
                        "isa": arch,
                        "cpu_feature_mask": f"seeded-fault:{new}" if old else "default-qemu-profile",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(judged.encode("utf-8")),
                        "efi_sha256": sha256_file(efi_path),
                        "expected": {"divergence": want},
                        "observed": {
                            "divergence": found,
                            "line": next((ln.strip() for ln in judged.splitlines() if marker in ln), None),
                        },
                        "first_mismatch": None if found == want else f"{found}",
                        "status": "passed" if found == want else "failed",
                        "elapsed_ms": 0,
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # The two tasks (`fos-zpsb`), on the one processor of the runs above and on four.
            four: dict[str, tuple[str, str]] = {}
            for arch, efi_path, short in (("x86_64", args.x86_efi, "x86"), ("aarch64", args.arm_efi, "aarch64")):
                for cpus, name in ((1, "one-processor"), (4, "four-processors")):
                    t0 = time.monotonic()
                    att, serial = captures[arch]
                    rc = 0
                    if cpus > 1:
                        att = f"frm08-smp-{arch[:3]}-{secrets.token_hex(3)}"
                        rc, serial, _, _ = boot_qemu_capture_serial(
                            work_dir, arch, efi_path, att, timeout_sec=args.timeout, smp_cpus=cpus
                        )
                        four[arch] = (att, serial)
                    divergence, obs = migrate_divergence(arch, att, serial, cpus)
                    if divergence is None and cpus > 1:
                        # The other processors ran user code, and the boot goes on as ever.
                        fine, why, _ = validate_trap_user_trace(arch, att, serial)
                        divergence = None if fine and rc == 0 else f"rc={rc} {why}"
                    rows.append(
                        {
                            "run": run_id,
                            "attempt": att,
                            "case": f"fos-zpsb-{short}-two-tasks-on-{name}",
                            "unit": "fos-zpsb",
                            "step": step,
                            "embedding": "Native",
                            "isa": arch,
                            "cpu_feature_mask": "default-qemu-profile",
                            "granule": 4096,
                            "boot_id": att,
                            "fixture_digest": sha256_bytes(serial.encode("utf-8")),
                            "efi_sha256": sha256_file(efi_path),
                            "expected": {"cpus": cpus, "lost": "none", "seeded": SEEDED[arch], "caught": SEEDED[arch]},
                            "observed": dict(obs, rc=rc),
                            "first_mismatch": divergence,
                            "status": "passed" if divergence is None else "failed",
                            "elapsed_ms": int((time.monotonic() - t0) * 1000),
                            "replay_cmd": replay_base,
                            "tree": tree,
                        }
                    )
                    step += 1

            for case_name, arch, old, new in (
                ("fos-zpsb-neg-register-left-behind", "x86_64", "lost=none", "lost=vector:cpu2"),
                ("fos-zpsb-neg-seeded-loss-not-noticed", "aarch64", "caught=5", "caught=4"),
            ):
                att, serial = four[arch]
                mutated = "\n".join(
                    ln.replace(f" {old} ", f" {new} ", 1) if ln.startswith("FOS_TRAP:migrate ") else ln
                    for ln in serial.split("\n")
                )
                found, obs = migrate_divergence(arch, att, mutated, 4)
                matched = mutated != serial and found == f"{new} instead of {old}"
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-zpsb",
                        "step": step,
                        "embedding": "Static",
                        "isa": arch,
                        "cpu_feature_mask": f"seeded-fault:{new}",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(mutated.encode("utf-8")),
                        "expected": {"valid": False, "reason": f"{new} instead of {old}"},
                        "observed": dict(obs, reason=found),
                        "first_mismatch": None if matched else f"{found}",
                        "status": "passed" if matched else "failed",
                        "elapsed_ms": 0,
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # The keys that sign a program's pointers (`fos-vggb`): on four processors, on one
            # that has none, and the first line again with a key that was not the task's.
            for case_name, cpu, old, new in (
                ("fos-vggb-aarch64-keys-after-a-cut-installation", None, "", ""),
                ("fos-vggb-aarch64-processor-without-keys", "max,pauth=off", "", ""),
                ("fos-vggb-neg-key-left-behind", None, "kept=22", "kept=21"),
                ("fos-vggb-neg-changed-key-not-noticed", None, "caught=10", "caught=9"),
            ):
                t0 = time.monotonic()
                att, serial = four["aarch64"]
                cpus, trace = 4, "ok"
                if cpu is not None:
                    att, cpus = f"frm08-cpu-{secrets.token_hex(3)}", 1
                    rc, serial, _, _ = boot_qemu_capture_serial(
                        work_dir, "aarch64", args.arm_efi, att, timeout_sec=args.timeout, cpu=cpu
                    )
                    # The tasks move and the boot goes on as ever.
                    lost, _ = migrate_divergence("aarch64", att, serial, cpus)
                    fine, why, _ = validate_trap_user_trace("aarch64", att, serial)
                    trace = "ok" if fine and rc == 0 and lost is None else f"rc={rc} {why} {lost}"
                judged = "\n".join(
                    ln.replace(f" {old} ", f" {new} ", 1) if old and ln.startswith("FOS_TRAP:keys ") else ln
                    for ln in serial.split("\n")
                )
                found, line = keys_divergence(att, judged, signs=cpu is None)
                if found is None and trace != "ok":
                    found = trace
                want = f"{new} instead of {old}" if old else None
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-vggb",
                        "step": step,
                        "embedding": "Static" if old else "Native",
                        "isa": "aarch64",
                        "cpu_feature_mask": f"seeded-fault:{new}" if old else cpu or "default-qemu-profile",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(judged.encode("utf-8")),
                        "efi_sha256": sha256_file(args.arm_efi),
                        "expected": {"cpus": cpus, "divergence": want},
                        "observed": {"divergence": found, "line": line},
                        "first_mismatch": None if found == want else f"{found}",
                        "status": "passed" if found == want else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # NMIs at every place, and two watchdogs (`fos-n1sn`, `fos-yr6x`).
            count = NMI_COUNT[accel]
            sound_att, sound = "", ""
            for case_name, efi_path, fault in (
                ("fos-n1sn-x86-nmi-at-every-place", args.x86_efi, "none"),
                *((name, getattr(args, option), fault) for name, option, fault in NMI_CONTROLS),
            ):
                if efi_path is None:
                    continue
                att = f"frm08-nmi-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, "x86_64", efi_path, att, timeout_sec=6 * args.timeout, smp_cpus=2, nmis=count, accel=accel
                )
                divergence, lines = nmi_divergence(att, serial, count, fault)
                if fault == "none":
                    sound_att, sound = att, serial
                    if divergence is None:
                        # The boot goes on as ever.
                        fine, why, _ = validate_trap_user_trace("x86_64", att, serial)
                        divergence = None if fine and rc == 0 else f"rc={rc} {why}"
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": "fos-n1sn+fos-yr6x",
                        "step": step,
                        "embedding": "Native",
                        "isa": "x86_64",
                        "cpu_feature_mask": "host" if args.kvm else "default-qemu-profile",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": img_sha,
                        "efi_sha256": efi_sha,
                        "expected": {"cpus": 2, "nmis_per_cpu": count, "fault": fault},
                        # The end of the log tells a guest that hangs from one that was slow.
                        "observed": {"rc": rc, "lines": lines, "accelerator": accel}
                        | ({} if lines else {"last_output": serial.splitlines()[-3:]}),
                        "first_mismatch": divergence,
                        "status": "passed" if divergence is None else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1
            for case_name, field, value, reason in (
                ("fos-n1sn-neg-place-without-an-nmi", "leave", "0", "cpu 1: leave=0, so no NMI came there"),
                ("fos-n1sn-neg-nmi-not-taken", "taken", str(count + 1), f"cpu 1: taken={count + 1} instead of {count + 2}"),
                ("fos-yr6x-neg-hung-component-not-ended", "abandoned", "1", "cpu 1: abandoned=1 instead of 2"),
            ):
                mutated = re.sub(rf"(FOS_TRAP:nmi [^\n]*? {field}=)\d+", rf"\g<1>{value}", sound, count=1)
                found, _ = nmi_divergence(sound_att, mutated, count)
                matched = mutated != sound and found == reason
                rows.append(
                    {
                        "run": run_id,
                        "attempt": sound_att,
                        "case": case_name,
                        "unit": "fos-n1sn+fos-yr6x",
                        "step": step,
                        "embedding": "Static",
                        "isa": "x86_64",
                        "cpu_feature_mask": f"seeded-fault:{field}={value}",
                        "granule": 4096,
                        "boot_id": sound_att,
                        "fixture_digest": sha256_bytes(mutated.encode("utf-8")),
                        "expected": {"valid": False, "reason": reason},
                        "observed": {"reason": found},
                        "first_mismatch": None if matched else f"{found}",
                        "status": "passed" if matched else "failed",
                        "elapsed_ms": 0,
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            att_x86, serial_x86 = captures["x86_64"]
            att_arm, serial_arm = captures["aarch64"]
            neg_specs: list[tuple[str, str, str, str, str, str]] = [
                (
                    "fos-10ij-neg-user-isolation-failed",
                    "fos-10ij",
                    "x86_64",
                    att_x86,
                    damaged_marker(serial_x86, "ready", "isolated=1", "isolated=0"),
                    "UserIsolationFailed",
                ),
                (
                    "fos-10ij-neg-unretired-user",
                    "fos-10ij",
                    "aarch64",
                    att_arm,
                    damaged_marker(serial_arm, "ready", "retired=1", "retired=0"),
                    "UserNotRetired",
                ),
                (
                    "fos-10ij-neg-handle-table-leak",
                    "fos-10ij",
                    "aarch64",
                    att_arm,
                    damaged_marker(serial_arm, "ready", "table=1", "table=0"),
                    "HandleTableIsolationFailed",
                ),
                (
                    "fos-zpsb-neg-insufficient-worker-switches",
                    "fos-zpsb",
                    "x86_64",
                    att_x86,
                    damaged_marker(serial_x86, "ready", "turns=4", "turns=2"),
                    "InsufficientContextSwitches",
                ),
                (
                    "fos-91zi-neg-missing-trap-marker",
                    "fos-91zi",
                    "x86_64",
                    att_x86,
                    "\n".join(ln for ln in serial_x86.splitlines() if not ln.startswith("FOS_BOOT:trap ")) + "\n",
                    "MissingTrapMarker",
                ),
            ]
            for case_name, unit, arch, att, mutated, exp_reason in neg_specs:
                t0 = time.monotonic()
                ok_t, reason, _ = validate_trap_user_trace(arch, att, mutated)
                matched = (not ok_t) and (reason == exp_reason)
                rows.append(
                    {
                        "run": run_id,
                        "attempt": att,
                        "case": case_name,
                        "unit": unit,
                        "step": step,
                        "embedding": "Static",
                        "isa": arch,
                        "cpu_feature_mask": f"seeded-fault:{exp_reason}",
                        "granule": 4096,
                        "boot_id": att,
                        "fixture_digest": sha256_bytes(mutated.encode("utf-8")),
                        "expected": {"valid": False, "reason": exp_reason},
                        "observed": {"valid": ok_t, "reason": reason},
                        "first_mismatch": None if matched else f"expected {exp_reason}, got valid={ok_t} reason={reason}",
                        "status": "passed" if matched else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            t0 = time.monotonic()
            dnr = lab06.run_qemu_boot_attempt(
                "aarch64", "frm08-missing-img", image_path=str(work_dir / "missing.img"), timeout_sec=5.0, require_image=True
            )
            dnr_ok = dnr.get("verdict") == "did-not-run" and dnr.get("exit_code") == 2
            rows.append(
                {
                    "run": run_id,
                    "attempt": "frm08-missing-img",
                    "case": "fos-91zi-neg-missing-efi-did-not-run",
                    "unit": "fos-91zi",
                    "step": step,
                    "embedding": "Static",
                    "isa": "aarch64",
                    "cpu_feature_mask": "missing-boot-image",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"missing-boot-image"),
                    "expected": {"verdict": "did-not-run", "exit_code": 2},
                    "observed": {"verdict": dnr.get("verdict"), "exit_code": dnr.get("exit_code"), "error_code": dnr.get("error_code")},
                    "first_mismatch": None if dnr_ok else f"unexpected outcome: {dnr}",
                    "status": "passed" if dnr_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

        events_path.parent.mkdir(parents=True, exist_ok=True)
        with events_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")

        expected_cases = UNIT_CASES if args.unit_only else ALL_CASES
        rec = reconcile_events(expected_cases, rows)
        # 2: nothing went wrong, but a case did not run.
        wrong = rec["failed"] or rec["duplicates"] or rec["foreign"] or not rec["unrun"]
        code = 0 if rec["ok"] else 1 if wrong else 2
        summary = {
            "status": ("passed", "failed", "did-not-run")[code],
            "exit_code": code,
            "run": run_id,
            "tree": tree,
            "mode": "unit-only" if args.unit_only else "full-dual-isa",
            "embeddings_exercised": sorted({str(r["embedding"]) for r in rows}),
            "cases_expected": rec["expected"],
            "cases_passed": rec["passed"],
            "cases_failed": len(rec["failed"]),
            "cases_unrun": len(rec["unrun"]),
            "failed_cases": rec["failed"],
            "unrun_cases": rec["unrun"],
            "duplicates": rec["duplicates"],
            "foreign": rec["foreign"],
            "events_jsonl": str(events_path),
            "qualifies_arbitrary_userspace_or_smp": False,
            "qualifies_live_nmi_injection": code == 0 and not args.unit_only,
            "nmi_accelerator": None if args.unit_only else accel,
            "qualifies_cet": False,
            "non_claim_boundary": (
                "NMIs come from another processor and into the probe's own program and copy. None from a device, none "
                "before a processor has its IDT, no shadow stacks (CET). Arbitrary userspace awaits GFT.02"
            ),
            "replay_cmd": replay_base,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return code
    finally:
        for item in work_dir.iterdir():
            if item.resolve() == events_path.resolve():
                continue
            if item.is_file():
                item.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
