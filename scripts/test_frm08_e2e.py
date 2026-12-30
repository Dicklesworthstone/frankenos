#!/usr/bin/env python3
r"""FRM.08 G1 context switch, user entry/exit, and trap paths dual-ISA E2E verifier (`fos-91zi`).

Exercises:
1. Real compiled & executed `fos-frame-api` Rust unit tests (`tests/frm04_frm08.rs` via
   standalone `rustc --edition=2024`) covering canonicality/RFLAGS/SPSR validation and
   off-gateway trap refusal (`fos-10ij`, `fos-91zi`), plus inventory reconciliation (`Simulated`).
2. Real headless dual-ISA QEMU execution of `fos-boot.efi` (`Native`) verifying:
   - `x86_64` `FOS_BOOT:trap` (`bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 cr2_matched=1
     info_write_fault=1 info_unchanged=1 protected=4`).
   - `aarch64` `FOS_BOOT:trap` (`vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25
     abort_count=1 dfsc=7 far_matched=1 info_write_fault=1 info_unchanged=1 protected=4`).
   - Both ISAs `FOS_BOOT:ready` (`workers=2 turns=4 resumes=2 idle=1 user=1 isolated=1
     table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 guards=2`).
   - Teardown and fresh-attempt repeat boots on both architectures.
   - Both ISAs `FOS_TRAP:return` (`fos-10ij`), `FOS_TRAP:call` (`fos-91zi`),
     `FOS_TRAP:migrate` on 1 and 4 CPUs (`fos-zpsb`), `aarch64` `FOS_TRAP:keys` (`fos-vggb`),
     and `x86_64` `FOS_TRAP:nmi` (`fos-n1sn`, `fos-yr6x`).
3. Seeded negative controls over real captured serial logs and missing-EFI subprocess exit 2.

Strict Doctrine C5 three-state exit contract:
  0 = passed
  1 = failed
  2 = did-not-run (missing prerequisite binary, firmware, rustc, or QEMU runner)
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_X86_EFI = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi"
DEFAULT_ARM_EFI = ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi"
FRAME_API_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "src" / "lib.rs"
FRM08_TESTS_SRC = ROOT / "crates" / "frame" / "fos-frame-api" / "tests" / "frm04_frm08.rs"

FRM08_RUST_TESTS: tuple[str, ...] = (
    "fos_10ij_reject_noncanonical_return_state_and_off_gateway_traps",
    "fos_10ij_one_wrong_value_is_enough_to_refuse_a_return",
    "fos_10ij_return_line_names_the_first_miss",
    "fos_91zi_a_native_call_counts_only_at_its_own_stub",
)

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

NMI_PLACES = ("user", "entry", "swapped", "leave", "copy", "copy_swapped", "kernel", "nested", "last")
NMI_COUNT = {"tcg": 12_000, "kvm": 500_000}
NMI_ACCEL = {"tcg": ["-accel", "tcg,one-insn-per-tb=on"], "kvm": ["-accel", "kvm"]}
NMI_CONTROLS = (
    ("fos-n1sn-x86-kept-ac-detected", "x86_nmi_keep_ac_efi", "flags"),
    ("fos-n1sn-x86-forgotten-nmi-detected", "x86_nmi_forget_efi", "lost"),
)

UNSIGNED_DEC_RE = re.compile(r"^[0-9]+$")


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


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def strict_json_loads(raw: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _raw_contains_canary(data: bytes | str | None, canary: str) -> bool:
    if data is None or not canary:
        return False
    if isinstance(data, bytes):
        return canary.encode("utf-8") in data
    return canary in data


def _redact_canary(obj: object, canary: str) -> object:
    if not canary:
        return obj
    if isinstance(obj, str):
        return obj.replace(canary, "<redacted-canary>")
    if isinstance(obj, list):
        return [_redact_canary(item, canary) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_canary(v, canary) for k, v in obj.items()}
    return obj


def redact_path(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(ROOT.resolve()))
    except (OSError, ValueError):
        return f"<external>/{p.name}"


def safe_scratch_base() -> Path:
    for cand in (
        Path("/Volumes/FrankenosScratch/scratch"),
        Path("/Volumes/SANDISK_SSD/scratch"),
        Path(tempfile.gettempdir()),
        Path("/tmp"),
    ):
        try:
            p = cand.resolve()
        except OSError:
            continue
        if (
            p.is_dir()
            and p != ROOT
            and ROOT not in p.parents
            and os.access(p, os.W_OK | os.X_OK)
        ):
            return p
    return Path("/tmp")


def _cleanup_work_dir(work_dir: Path, events_path: Path) -> None:
    if not work_dir.exists():
        return
    try:
        events_resolved = events_path.resolve()
        work_resolved = work_dir.resolve()
    except OSError:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    events_inside = work_resolved in events_resolved.parents and events_path.is_file()
    if not events_inside:
        shutil.rmtree(work_dir, ignore_errors=True)
        return
    for item in work_dir.iterdir():
        try:
            if item.resolve() == events_resolved:
                continue
        except OSError:
            pass
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            try:
                item.unlink()
            except OSError:
                pass


def current_git_tree() -> str:
    if not (ROOT / ".git").exists():
        return "unbound"
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "write-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        tree = proc.stdout.strip() if proc.returncode == 0 else ""
        if not tree:
            return "unbound"
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet"],
            capture_output=True,
            check=False,
            timeout=15,
        )
        return f"{tree}-dirty" if dirty.returncode != 0 else tree
    except (OSError, subprocess.TimeoutExpired):
        return "unbound"


def parse_kv_marker(serial_text: str, stage: str, arch: str, attempt: str) -> dict[str, str] | None:
    tag = f"FOS_BOOT:{stage}"
    prefix = f"{tag} "
    matched: list[dict[str, str]] = []
    for raw in serial_text.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line != tag and not line.startswith(prefix):
            continue
        if line == tag:
            return None
        tokens = line[len(prefix) :].split(" ")
        if not tokens or any(tok == "" or "\t" in tok for tok in tokens):
            return None
        if tokens[-1] != "ok":
            return None
        kv: dict[str, str] = {}
        for tok in tokens[:-1]:
            if "=" not in tok:
                return None
            k, v = tok.split("=", 1)
            if not k or not v or k == "_ok" or k in kv:
                return None
            kv[k] = v
        if kv.get("arch") == arch and kv.get("attempt") == attempt:
            matched.append(kv)
        else:
            return None
    return matched[0] if len(matched) == 1 else None


def damaged_marker(serial_text: str, stage: str, old: str, new: str) -> str:
    """The log with exact token `old` changed to `new` in the unique line of `stage`."""
    prefix = f"FOS_BOOT:{stage} "
    lines = serial_text.split("\n")
    hits: list[int] = []
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r").strip(" \t")
        if stripped.startswith(prefix) and stripped.split(" ").count(old) == 1:
            hits.append(idx)
    if len(hits) != 1:
        raise ValueError(f"{len(hits)} lines of {stage} have {old} once")
    hit = hits[0]
    stripped = lines[hit].rstrip("\r").strip(" \t")
    tokens = stripped.split(" ")
    tokens[tokens.index(old)] = new
    lines[hit] = " ".join(tokens)
    return "\n".join(lines)


def validate_trap_user_trace(
    arch: str,
    attempt: str,
    serial_text: str,
    *,
    timed_out: bool = False,
    returncode: int = 0,
) -> tuple[bool, str, dict[str, object]]:
    """Independent FRM.08 trap, worker-switch, and user-lifecycle validator over captured serial output."""
    judged = lab06.judge_serial(
        arch,
        attempt,
        serial_text.encode("utf-8"),
        timed_out=timed_out,
        frame_profile=True,
        returncode=returncode,
    )
    trap = parse_kv_marker(serial_text, "trap", arch, attempt)
    ready = parse_kv_marker(serial_text, "ready", arch, attempt)
    obs: dict[str, object] = {
        "lab06_verdict": judged.get("verdict"),
        "trap": trap,
        "ready": ready,
    }
    if timed_out:
        return False, "QemuTimedOut", obs
    if returncode != 0:
        return False, f"QemuExit:{returncode}", obs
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


SEEDED = {"x86_64": 6, "aarch64": 5}
RETURNS = {"x86_64": (67, 10), "aarch64": (66, 12)}


def first_difference(want: str, got: str) -> str | None:
    """The first single-space-delimited word of `got` that is not the one in `want`, or None."""
    if "\t" in got:
        return "tab in marker line"
    expected, seen = want.split(" "), got.split(" ")
    for i, value in enumerate(expected):
        word = seen[i] if i < len(seen) else "nothing"
        if word != value:
            return f"{word} instead of {value}"
    return None if len(seen) == len(expected) else f"{seen[len(expected)]} after the end"


def _trap_lines(serial_text: str, prefix: str) -> list[str]:
    out: list[str] = []
    for raw in serial_text.split("\n"):
        line = raw.rstrip("\r").strip(" \t")
        if line.startswith(prefix):
            out.append(line)
    return out


def return_divergence(arch: str, attempt: str, serial_text: str) -> str | None:
    """The first field of the guest's unique `FOS_TRAP:return` line before `FOS_TRAP:migrate`."""
    lines = _trap_lines(serial_text, "FOS_TRAP:")
    tags = [ln.split(" ", 1)[0] for ln in lines]
    if tags[:2] != ["FOS_TRAP:return", "FOS_TRAP:migrate"]:
        return f"the FOS_TRAP lines are {tags}"
    if tags.count("FOS_TRAP:return") != 1:
        return f"{tags.count('FOS_TRAP:return')} FOS_TRAP:return lines"
    checked, tried = RETURNS[arch]
    return first_difference(
        f"FOS_TRAP:return arch={arch} attempt={attempt} checked={checked} refused={checked} "
        f"tried={tried} caught={tried} first=none ok",
        lines[0],
    )


def call_divergence(arch: str, attempt: str, serial_text: str) -> str | None:
    lines = _trap_lines(serial_text, "FOS_TRAP:call ")
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:call lines"
    return first_difference(
        f"FOS_TRAP:call arch={arch} attempt={attempt} strays=4086 refused=4086 stubs=12 called=12 first=none ok",
        lines[0],
    )


def migrate_divergence(arch: str, attempt: str, serial_text: str, cpus: int) -> tuple[str | None, dict[str, object]]:
    lines = _trap_lines(serial_text, "FOS_TRAP:migrate ")
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:migrate lines", {}
    turns = 4 if cpus == 1 else 2 * cpus
    want = (
        f"FOS_TRAP:migrate arch={arch} attempt={attempt} tasks=2 cpus={cpus} turns={turns} "
        f"expected_turns={turns} lost=none seeded={SEEDED[arch]} caught={SEEDED[arch]} retired=1 ok"
    )
    fields = dict(tok.split("=", 1) for tok in lines[0].split(" ") if "=" in tok)
    kind, _, place = fields.get("lost", "").partition(":")
    obs: dict[str, object] = {"line": lines[0], "first_differing_step": None, "register_class": None}
    if kind != "none":
        obs.update(first_differing_step=fields.get("turns"), register_class=kind, processor=place)
    return first_difference(want, lines[0]), obs


def keys_divergence(attempt: str, serial_text: str, signs: bool) -> tuple[str | None, str | None]:
    lines = _trap_lines(serial_text, "FOS_TRAP:keys ")
    if len(lines) != 1:
        return f"{len(lines)} FOS_TRAP:keys lines", None
    cuts, words = (22, 10) if signs else (0, 0)
    want = (
        f"FOS_TRAP:keys arch=aarch64 attempt={attempt} signs={int(signs)} cuts={cuts} kept={cuts} "
        f"changed={words} caught={words} first=none ok"
    )
    return first_difference(want, lines[0]), lines[0]


def nmi_divergence(attempt: str, serial_text: str, count: int, fault: str = "none") -> tuple[str | None, list[str]]:
    lines = _trap_lines(serial_text, "FOS_TRAP:nmi ")
    if len(lines) != 2:
        return f"{len(lines)} FOS_TRAP:nmi lines", lines
    names = ["arch", "attempt", "ranges", "cpu", "sent", "taken", *NMI_PLACES, "abandoned", "fault"]
    for line, cpu in zip(lines, (1, 0)):
        if "\t" in line:
            return f"cpu {cpu}: tab in FOS_TRAP:nmi line", lines
        parts = line.split(" ")[1:]
        if len(parts) < 2:
            return f"cpu {cpu}: truncated FOS_TRAP:nmi line", lines
        *tokens, verdict = parts
        got: dict[str, str] = {}
        for tok in tokens:
            if "=" not in tok:
                return f"cpu {cpu}: bare token {tok!r}", lines
            k, v = tok.split("=", 1)
            if k in got:
                return f"cpu {cpu}: duplicate key {k!r}", lines
            got[k] = v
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
        if fault != "none" and cpu == 1:
            if UNSIGNED_DEC_RE.fullmatch(got["sent"]) is None or int(got["sent"]) < 1:
                return f"cpu {cpu}: sent={got['sent']} must be >= 1 on fault={fault}", lines
        for name in NMI_PLACES if fault == "none" else ():
            if UNSIGNED_DEC_RE.fullmatch(got[name]) is None or int(got[name]) == 0:
                return f"cpu {cpu}: {name}={got[name]}, so no NMI came there", lines
        if verdict != ("ok" if fault == "none" else "fail"):
            return f"cpu {cpu}: the line ends with {verdict}", lines
    return None, lines


def reconcile_events(expected: tuple[str, ...], rows: list[dict[str, object]]) -> dict[str, object]:
    expected_unique = len(set(expected)) == len(expected)
    expected_set = set(expected)
    valid_rows: list[tuple[str, dict[str, object]]] = []
    malformed = 0
    for r in rows:
        if not isinstance(r, dict):
            malformed += 1
            continue
        cid = r.get("case")
        if not isinstance(cid, str) or not cid:
            malformed += 1
            continue
        valid_rows.append((cid, r))
    counts = Counter(cid for cid, _ in valid_rows)
    duplicates = sorted(name for name, c in counts.items() if c > 1)
    foreign = sorted(name for name in counts if name not in expected_set)
    unrun = [name for name in expected if name not in counts] + [
        cid for cid, r in valid_rows if r.get("status") == "did-not-run" and cid in expected_set
    ]
    failed: list[str] = []
    passed: list[str] = []
    for cid, r in valid_rows:
        st = r.get("status")
        leaked_bad = "leaked_canary" in r and r["leaked_canary"] is not False
        has_div = r.get("first_divergence") is not None or r.get("first_mismatch") is not None
        if st not in ("passed", "did-not-run") or leaked_bad or (st == "passed" and has_div):
            failed.append(cid)
        elif st == "passed" and cid in expected_set:
            passed.append(cid)
    if malformed:
        failed.append(f"<malformed-rows:{malformed}>")
    if not expected_unique:
        failed.append("<duplicate-expected-inventory>")
    ok = (
        expected_unique
        and len(expected) > 0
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
) -> tuple[int | None, str, str, str]:
    qemu_bin = shutil.which(lab06.QEMU_BINARIES[arch])
    fw_path = lab06.find_edk2_firmware(arch)
    if qemu_bin is None or fw_path is None:
        raise RuntimeError(f"missing QEMU/firmware prerequisite for {arch}")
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
    return rc, lab06.serial_text(raw), img_sha, efi_sha


def run_rust_frm08_tests(work_dir: Path, rustc_bin: str, canary: str) -> tuple[bool, str, bool]:
    """Compile `fos-frame-api` + `tests/frm04_frm08.rs` and run real FRM.08 canonical/trap Rust tests."""
    sim_dir = work_dir / "sim_rust"
    sim_dir.mkdir(parents=True, exist_ok=True)
    rlib = sim_dir / "libfos_frame_api.rlib"
    test_bin = sim_dir / "frm08_tests"
    env = {**os.environ, "FOS_FRM08_CANARY": canary}
    leaked = False

    try:
        lib_p = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=fos_frame_api",
                str(FRAME_API_SRC),
                "-o",
                str(rlib),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, "rustc build of fos-frame-api timed out", leaked
    except OSError as exc:
        return False, f"rustc exec error: {exc.strerror or type(exc).__name__}", False

    if _raw_contains_canary(lib_p.stdout, canary) or _raw_contains_canary(lib_p.stderr, canary):
        leaked = True
    if lib_p.returncode != 0 or not rlib.is_file():
        return False, f"fos-frame-api build failed (rc={lib_p.returncode}): {lib_p.stderr.strip()[:200]}", leaked

    try:
        tst_p = subprocess.run(
            [
                rustc_bin,
                "--edition=2024",
                "--test",
                str(FRM08_TESTS_SRC),
                "--extern",
                f"fos_frame_api={rlib}",
                "-o",
                str(test_bin),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, "rustc build of frm04_frm08 tests timed out", leaked
    except OSError as exc:
        return False, f"rustc test-build exec error: {exc.strerror or type(exc).__name__}", leaked

    if _raw_contains_canary(tst_p.stdout, canary) or _raw_contains_canary(tst_p.stderr, canary):
        leaked = True
    if tst_p.returncode != 0 or not test_bin.is_file() or test_bin.is_symlink():
        return False, f"frm04_frm08 build failed (rc={tst_p.returncode}): {tst_p.stderr.strip()[:200]}", leaked

    try:
        proc = subprocess.run(
            ["./frm08_tests", "--exact", *FRM08_RUST_TESTS, "--test-threads=1", "--color=never"],
            cwd=sim_dir,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = leaked or _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, "frm08_tests execution timed out", leaked
    except OSError as exc:
        return False, f"frm08_tests exec error: {exc.strerror or type(exc).__name__}", leaked

    if _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary):
        leaked = True
    lines = [ln.rstrip("\r") for ln in proc.stdout.split("\n")]
    want_footer = re.compile(
        rf"(?m)^test result: ok\. {len(FRM08_RUST_TESTS)} passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;"
    )
    ok = (
        not leaked
        and proc.returncode == 0
        and all(lines.count(f"test {fn} ... ok") == 1 for fn in FRM08_RUST_TESTS)
        and len(want_footer.findall(proc.stdout)) == 1
    )
    msg = (
        f"executed {len(FRM08_RUST_TESTS)} real fos-frame-api trap/return/call tests"
        if ok
        else f"rust tests failed (rc={proc.returncode}): {proc.stdout[-200:]}"
    )
    return ok, msg, leaked


def run_simulated_controls(
    work_dir: Path, rustc_bin: str, run_id: str, tree: str, replay_base: str, canary: str
) -> tuple[list[dict[str, object]], int, bool]:
    rows: list[dict[str, object]] = []
    step = 1

    # 1. Real compiled fos-frame-api canonicality / RFLAGS / SPSR / gateway trap Rust unit tests
    t0 = time.monotonic()
    sim1_ok, sim1_msg, leaked = run_rust_frm08_tests(work_dir, rustc_bin, canary)
    rows.append(
        {
            "run": run_id,
            "attempt": f"{run_id}-sim",
            "case": "fos-10ij-sim-canonical-rflags-spsr",
            "unit": "fos-10ij",
            "step": step,
            "embedding": "Simulated",
            "isa": "host-compiled-fos-frame-api",
            "cpu_feature_mask": "la48+la57+el0t+gateway-stubs",
            "granule": 4096,
            "boot_id": "sim-10ij",
            "fixture_digest": sha256_file(FRM08_TESTS_SRC),
            "expected": {"rust_tests": list(FRM08_RUST_TESTS), "passed": len(FRM08_RUST_TESTS), "failed": 0},
            "observed": {"detail": sim1_msg, "register_class": "UserContext(RFLAGS+SPSR_EL1)"},
            "first_mismatch": None if sim1_ok else sim1_msg,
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
    r_d = reconcile_events(
        frozen, [{"case": "x", "status": "passed"}, {"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}]
    )
    r_f = reconcile_events(
        frozen, [{"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}, {"case": "w", "status": "passed"}]
    )
    r_ok = reconcile_events(frozen, [{"case": "x", "status": "passed"}, {"case": "y", "status": "passed"}])
    r_dup_exp = reconcile_events(("x", "x"), [{"case": "x", "status": "passed"}])
    rec_ok = (not r_m["ok"]) and (not r_d["ok"]) and (not r_f["ok"]) and (not r_dup_exp["ok"]) and bool(r_ok["ok"])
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
            "fixture_digest": sha256_bytes(b"fos-91zi-reconcile-v2"),
            "expected": {"missing_rejected": True, "dup_rejected": True, "foreign_rejected": True},
            "observed": {
                "missing_unrun": r_m["unrun"],
                "duplicates": r_d["duplicates"],
                "foreign": r_f["foreign"],
                "clean_ok": r_ok["ok"],
            },
            "first_mismatch": None if rec_ok else "reconciler_accepted_invalid_inventory",
            "status": "passed" if rec_ok else "failed",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "replay_cmd": replay_base,
            "tree": tree,
        }
    )
    step += 1
    return rows, step, leaked


def _run_missing_efi_subprocess(work_dir: Path, canary: str) -> tuple[bool, int | None, dict[str, object], str, bool]:
    bogus_x = work_dir / "nonexistent-x86-fos-boot.efi"
    bogus_a = work_dir / "nonexistent-arm-fos-boot.efi"
    env = {**os.environ, "FOS_FRM08_CANARY": canary}
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).resolve()),
                "--x86-efi",
                str(bogus_x),
                "--arm-efi",
                str(bogus_a),
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        leaked = _raw_contains_canary(exc.stdout, canary) or _raw_contains_canary(exc.stderr, canary)
        return False, None, {}, "timeout", leaked
    except OSError as exc:
        return False, -1, {}, f"exec error: {exc.strerror or type(exc).__name__}", False

    leaked = _raw_contains_canary(proc.stdout, canary) or _raw_contains_canary(proc.stderr, canary)
    try:
        payload = strict_json_loads(proc.stdout)
    except ValueError as exc:
        return False, proc.returncode, {}, str(exc), leaked

    prereqs = payload.get("missing_prerequisites")
    has_both = (
        isinstance(prereqs, list)
        and any(bogus_x.name in str(item) for item in prereqs)
        and any(bogus_a.name in str(item) for item in prereqs)
    )
    ok = (
        not leaked
        and proc.returncode == 2
        and payload.get("status") == "did-not-run"
        and _is_exact_int(payload.get("exit_code"))
        and payload.get("exit_code") == 2
        and has_both
    )
    return ok, proc.returncode, payload, ("ok" if ok else f"rc={proc.returncode} stdout={proc.stdout[:160]}"), leaked


def _replace_marker_token(serial: str, marker: str, old: str, new: str) -> str:
    if not old:
        return serial
    lines = serial.split("\n")
    for idx, raw in enumerate(lines):
        stripped = raw.rstrip("\r").strip(" \t")
        if stripped.startswith(marker):
            tokens = stripped.split(" ")
            if tokens.count(old) == 1:
                tokens[tokens.index(old)] = new
                lines[idx] = " ".join(tokens)
                return "\n".join(lines)
    return serial


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FRM.08 G1 trap & user entry dual-ISA E2E verifier (`fos-91zi`)")
    parser.add_argument("--unit", action="store_true", help="Run offline pure-Python parser/judge unit tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--x86-efi", type=Path, default=DEFAULT_X86_EFI)
    parser.add_argument("--arm-efi", type=Path, default=DEFAULT_ARM_EFI)
    parser.add_argument("--x86-nmi-keep-ac-efi", type=Path, help="image built with --features lab-nmi-keep-ac")
    parser.add_argument("--x86-nmi-forget-efi", type=Path, help="image built with --features lab-nmi-forget-last")
    parser.add_argument("--kvm", action="store_true", help="run the guests that take NMIs on this host's processor")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--unit-only", action="store_true")
    parser.add_argument("--events-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFrm08Harness)
        return 0 if unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite).wasSuccessful() else 1

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    run_id = f"frm08-{uuid.uuid4().hex[:8]}"
    canary = f"SECRET-CANARY-{secrets.token_hex(8)}"
    tree = current_git_tree()
    replay_base = (
        "python3 -IB scripts/test_frm08_e2e.py"
        + (
            " --unit-only"
            if args.unit_only
            else f" --x86-efi {redact_path(args.x86_efi)} --arm-efi {redact_path(args.arm_efi)}"
        )
        + "".join(
            f" --{name.replace('_', '-')} {redact_path(getattr(args, name))}"
            for _, name, _ in NMI_CONTROLS
            if getattr(args, name)
        )
        + (" --kvm" if args.kvm else "")
    )

    missing_prereqs: list[str] = []
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        missing_prereqs.append("rustc")
    if not FRAME_API_SRC.is_file():
        missing_prereqs.append(redact_path(FRAME_API_SRC))
    if not FRM08_TESTS_SRC.is_file():
        missing_prereqs.append(redact_path(FRM08_TESTS_SRC))
    if not args.unit_only:
        for arch, efi_path in (("x86_64", args.x86_efi), ("aarch64", args.arm_efi)):
            if shutil.which(lab06.QEMU_BINARIES[arch]) is None:
                missing_prereqs.append(lab06.QEMU_BINARIES[arch])
            if lab06.find_edk2_firmware(arch) is None:
                missing_prereqs.append(f"edk2-{arch}-code.fd")
            if not efi_path.is_file():
                missing_prereqs.append(redact_path(efi_path))
        for _, name, _ in NMI_CONTROLS:
            control = getattr(args, name)
            if control is not None and not control.is_file():
                missing_prereqs.append(redact_path(control))
        if args.kvm:
            if platform.machine() != "x86_64":
                missing_prereqs.append(f"x86_64 host (saw {platform.machine()})")
            if not os.access("/dev/kvm", os.R_OK | os.W_OK):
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
                allow_nan=False,
            )
        )
        return 2

    if rustc_bin is None:
        raise RuntimeError("missing rustc escaped preflight")

    accel = "kvm" if args.kvm else "tcg"
    work_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(safe_scratch_base())))
    events_path = args.events_out or (work_dir / "events.jsonl")
    rows: list[dict[str, object]] = []
    canary_leaked = False
    try:
        s_rows, step, sim_leaked = run_simulated_controls(work_dir, rustc_bin, run_id, tree, replay_base, canary)
        canary_leaked = canary_leaked or sim_leaked
        rows.extend(s_rows)

        if not args.unit_only:
            # (att, serial, ok, rc, reason)
            captures: dict[str, tuple[str, str, bool, int | None, str]] = {}
            for arch, efi_path, case_name, unit, reg_cls in (
                ("x86_64", args.x86_efi, "fos-10ij-zpsb-x86-live-trap-and-user-lifecycle", "fos-10ij+fos-zpsb", "IDT+CR2+RING3-IRETQ"),
                ("aarch64", args.arm_efi, "fos-10ij-vggb-aarch64-live-trap-and-user-lifecycle", "fos-10ij+fos-vggb", "VBAR_EL1+ESR_EL1+FAR_EL1+EL0t"),
            ):
                att = f"frm08-{arch[:3]}-{secrets.token_hex(3)}"
                t0 = time.monotonic()
                rc, serial, img_sha, efi_sha = boot_qemu_capture_serial(
                    work_dir, arch, efi_path, att, timeout_sec=args.timeout
                )
                ok, reason, obs = validate_trap_user_trace(
                    arch,
                    att,
                    serial,
                    timed_out=(rc is None),
                    returncode=rc if rc is not None else -1,
                )
                captures[arch] = (att, serial, ok, rc, reason)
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
                ok, reason, obs = validate_trap_user_trace(
                    arch,
                    att,
                    serial,
                    timed_out=(rc is None),
                    returncode=rc if rc is not None else -1,
                )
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

            # Returns (`fos-10ij`) and calls (`fos-91zi`) in the runs above, and planted negatives.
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
                att, serial, base_ok, base_rc, base_reason = captures[arch]
                judged_text = _replace_marker_token(serial, marker, old, new)
                want = f"{new} instead of {old}" if old else None
                if not base_ok:
                    found: str | None = f"BaselineBootFailed:rc={base_rc}:{base_reason}"
                    passed_row = False
                elif old and judged_text == serial:
                    found = "MutationNoOp"
                    passed_row = False
                else:
                    found = judge(arch, att, judged_text)
                    passed_row = found == want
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
                        "fixture_digest": sha256_bytes(judged_text.encode("utf-8")),
                        "efi_sha256": sha256_file(efi_path),
                        "expected": {"divergence": want},
                        "observed": {
                            "divergence": found,
                            "line": next((ln.strip() for ln in judged_text.splitlines() if marker in ln), None),
                        },
                        "first_mismatch": None if passed_row else f"{found}",
                        "status": "passed" if passed_row else "failed",
                        "elapsed_ms": 0,
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # The two tasks (`fos-zpsb`), on 1 CPU (reused) and on 4 CPUs.
            four: dict[str, tuple[str, str, bool, int | None, str]] = {}
            for arch, efi_path, short in (("x86_64", args.x86_efi, "x86"), ("aarch64", args.arm_efi, "aarch64")):
                for cpus, name in ((1, "one-processor"), (4, "four-processors")):
                    t0 = time.monotonic()
                    if cpus == 1:
                        att, serial, trace_ok, rc, trace_reason = captures[arch]
                    else:
                        att = f"frm08-smp-{arch[:3]}-{secrets.token_hex(3)}"
                        rc, serial, _, _ = boot_qemu_capture_serial(
                            work_dir, arch, efi_path, att, timeout_sec=args.timeout, smp_cpus=cpus
                        )
                        trace_ok, trace_reason, _ = validate_trap_user_trace(
                            arch,
                            att,
                            serial,
                            timed_out=(rc is None),
                            returncode=rc if rc is not None else -1,
                        )
                        four[arch] = (att, serial, trace_ok, rc, trace_reason)
                    divergence, obs = migrate_divergence(arch, att, serial, cpus)
                    if divergence is None and not trace_ok:
                        divergence = f"rc={rc} {trace_reason}"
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
                att, serial, four_ok, _four_rc, four_reason = four[arch]
                mutated = _replace_marker_token(serial, "FOS_TRAP:migrate ", old, new)
                if not four_ok:
                    found, obs, matched = f"BaselineBootFailed:{four_reason}", {}, False
                elif mutated == serial:
                    found, obs, matched = "MutationNoOp", {}, False
                else:
                    found, obs = migrate_divergence(arch, att, mutated, 4)
                    matched = found == f"{new} instead of {old}"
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

            # Pointer-authentication keys (`fos-vggb`)
            for case_name, cpu, old, new in (
                ("fos-vggb-aarch64-keys-after-a-cut-installation", None, "", ""),
                ("fos-vggb-aarch64-processor-without-keys", "max,pauth=off", "", ""),
                ("fos-vggb-neg-key-left-behind", None, "kept=22", "kept=21"),
                ("fos-vggb-neg-changed-key-not-noticed", None, "caught=10", "caught=9"),
            ):
                t0 = time.monotonic()
                att, serial, base_ok, base_rc, base_reason = four["aarch64"]
                cpus = 4
                trace = "ok" if base_ok else f"rc={base_rc} {base_reason}"
                if cpu is not None:
                    att, cpus = f"frm08-cpu-{secrets.token_hex(3)}", 1
                    rc, serial, _, _ = boot_qemu_capture_serial(
                        work_dir, "aarch64", args.arm_efi, att, timeout_sec=args.timeout, cpu=cpu
                    )
                    lost, _ = migrate_divergence("aarch64", att, serial, cpus)
                    fine, why, _ = validate_trap_user_trace(
                        "aarch64",
                        att,
                        serial,
                        timed_out=(rc is None),
                        returncode=rc if rc is not None else -1,
                    )
                    base_ok = fine and lost is None
                    trace = "ok" if base_ok else f"rc={rc} {why} {lost}"
                judged_text = _replace_marker_token(serial, "FOS_TRAP:keys ", old, new)
                want = f"{new} instead of {old}" if old else None
                if old and not base_ok:
                    found, line, passed_row = f"BaselineBootFailed:{trace}", None, False
                elif old and judged_text == serial:
                    found, line, passed_row = "MutationNoOp", None, False
                else:
                    found, line = keys_divergence(att, judged_text, signs=cpu is None)
                    if not old and found is None and trace != "ok":
                        found = trace
                    passed_row = found == want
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
                        "fixture_digest": sha256_bytes(judged_text.encode("utf-8")),
                        "efi_sha256": sha256_file(args.arm_efi),
                        "expected": {"cpus": cpus, "divergence": want},
                        "observed": {"divergence": found, "line": line},
                        "first_mismatch": None if passed_row else f"{found}",
                        "status": "passed" if passed_row else "failed",
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "replay_cmd": replay_base,
                        "tree": tree,
                    }
                )
                step += 1

            # NMIs at every place, and two watchdogs (`fos-n1sn`, `fos-yr6x`).
            count = NMI_COUNT[accel]
            sound_att, sound, sound_ok = "", "", False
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
                        fine, why, _ = validate_trap_user_trace(
                            "x86_64",
                            att,
                            serial,
                            timed_out=(rc is None),
                            returncode=rc if rc is not None else -1,
                        )
                        divergence = None if fine else f"rc={rc} {why}"
                    sound_ok = divergence is None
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
                if not sound_ok:
                    found, matched = "BaselineNmiBootFailed", False
                elif mutated == sound:
                    found, matched = "MutationNoOp", False
                else:
                    found, _ = nmi_divergence(sound_att, mutated, count)
                    matched = found == reason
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

            att_x86, serial_x86, ok_x86, _rc_x, reason_x = captures["x86_64"]
            att_arm, serial_arm, ok_arm, _rc_a, reason_a = captures["aarch64"]
            neg_specs: list[tuple[str, str, str, str, bool, str, str, str | None, str | None, str]] = [
                ("fos-10ij-neg-user-isolation-failed", "fos-10ij", "x86_64", att_x86, ok_x86, reason_x, serial_x86, "ready", "isolated=1", "isolated=0"),
                ("fos-10ij-neg-unretired-user", "fos-10ij", "aarch64", att_arm, ok_arm, reason_a, serial_arm, "ready", "retired=1", "retired=0"),
                ("fos-10ij-neg-handle-table-leak", "fos-10ij", "aarch64", att_arm, ok_arm, reason_a, serial_arm, "ready", "table=1", "table=0"),
                ("fos-zpsb-neg-insufficient-worker-switches", "fos-zpsb", "x86_64", att_x86, ok_x86, reason_x, serial_x86, "ready", "turns=4", "turns=2"),
                ("fos-91zi-neg-missing-trap-marker", "fos-91zi", "x86_64", att_x86, ok_x86, reason_x, serial_x86, None, None, "MissingTrapMarker"),
            ]
            exp_reasons = {
                "fos-10ij-neg-user-isolation-failed": "UserIsolationFailed",
                "fos-10ij-neg-unretired-user": "UserNotRetired",
                "fos-10ij-neg-handle-table-leak": "HandleTableIsolationFailed",
                "fos-zpsb-neg-insufficient-worker-switches": "InsufficientContextSwitches",
                "fos-91zi-neg-missing-trap-marker": "MissingTrapMarker",
            }
            for case_name, unit, arch, att, base_ok, base_why, base_serial, stage, old_tok, new_tok in neg_specs:
                t0 = time.monotonic()
                exp_reason = exp_reasons[case_name]
                mutated = base_serial
                if not base_ok:
                    matched, ok_t, reason = False, False, f"BaselineBootFailed:{base_why}"
                else:
                    try:
                        if stage is not None and old_tok is not None:
                            mutated = damaged_marker(base_serial, stage, old_tok, new_tok)
                        else:
                            mutated = "\n".join(
                                ln
                                for ln in base_serial.split("\n")
                                if not ln.rstrip("\r").strip(" \t").startswith("FOS_BOOT:trap ")
                            )
                    except ValueError as exc:
                        matched, ok_t, reason = False, False, f"DamageMarkerError:{exc}"
                    else:
                        if mutated == base_serial:
                            matched, ok_t, reason = False, False, "MutationNoOp"
                        else:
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

            # Real subprocess missing-EFI exit-2 control
            t0 = time.monotonic()
            dnr_ok, dnr_rc, dnr_payload, dnr_detail, dnr_leaked = _run_missing_efi_subprocess(work_dir, canary)
            canary_leaked = canary_leaked or dnr_leaked
            rows.append(
                {
                    "run": run_id,
                    "attempt": "frm08-missing-img",
                    "case": "fos-91zi-neg-missing-efi-did-not-run",
                    "unit": "fos-91zi",
                    "step": step,
                    "embedding": "Static",
                    "isa": "both",
                    "cpu_feature_mask": "missing-boot-image",
                    "granule": 4096,
                    "boot_id": "none",
                    "fixture_digest": sha256_bytes(b"missing-boot-image"),
                    "expected": {"status": "did-not-run", "exit_code": 2},
                    "observed": {
                        "status": dnr_payload.get("status"),
                        "exit_code": dnr_rc,
                        "detail": dnr_detail,
                    },
                    "first_mismatch": None if dnr_ok else f"unexpected outcome: {dnr_detail}",
                    "status": "passed" if dnr_ok else "failed",
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "replay_cmd": replay_base,
                    "tree": tree,
                }
            )
            step += 1

        events_path.parent.mkdir(parents=True, exist_ok=True)
        serialized: list[str] = []
        for row in rows:
            line = json.dumps(row, sort_keys=True, allow_nan=False)
            if canary in line:
                canary_leaked = True
                line = json.dumps(_redact_canary(row, canary), sort_keys=True, allow_nan=False)
            serialized.append(line)
        with events_path.open("w", encoding="utf-8") as fh:
            for line in serialized:
                fh.write(f"{line}\n")

        expected_cases = UNIT_CASES if args.unit_only else ALL_CASES
        rec = reconcile_events(expected_cases, rows)
        wrong = bool(rec["failed"] or rec["duplicates"] or rec["foreign"] or canary_leaked or not rec["unrun"])
        code = 0 if (rec["ok"] and not canary_leaked) else (1 if wrong else 2)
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
            "leaked_canary": canary_leaked,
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
        out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        if canary in out_json:
            summary = _redact_canary(summary, canary)  # type: ignore[assignment]
            summary["status"] = "failed"
            summary["exit_code"] = 1
            summary["leaked_canary"] = True
            code = 1
            out_json = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        print(out_json)
        return code
    finally:
        _cleanup_work_dir(work_dir, events_path)


class TestFrm08Harness(unittest.TestCase):
    def _nmi_lines(self, attempt: str = "a1", count: int = 100, fault: str = "none") -> str:
        places = " ".join(f"{p}=5" for p in NMI_PLACES)
        if fault == "none":
            return (
                f"FOS_TRAP:nmi arch=x86_64 attempt={attempt} ranges=ok cpu=1 sent={count + 2} taken={count + 2} {places} abandoned=2 fault=none ok\n"
                f"FOS_TRAP:nmi arch=x86_64 attempt={attempt} ranges=ok cpu=0 sent={count + 2} taken={count + 2} {places} abandoned=2 fault=none ok\n"
            )
        return (
            f"FOS_TRAP:nmi arch=x86_64 attempt={attempt} ranges=ok cpu=1 sent=10 taken=10 {places} abandoned=0 fault={fault} fail\n"
            f"FOS_TRAP:nmi arch=x86_64 attempt={attempt} ranges=ok cpu=0 sent=0 taken=0 {places} abandoned=0 fault=none fail\n"
        )

    def test_return_call_migrate_keys_and_duplicate_return_refusal(self) -> None:
        ret = "FOS_TRAP:return arch=x86_64 attempt=a1 checked=67 refused=67 tried=10 caught=10 first=none ok"
        mig = "FOS_TRAP:migrate arch=x86_64 attempt=a1 tasks=2 cpus=1 turns=4 expected_turns=4 lost=none seeded=6 caught=6 retired=1 ok"
        self.assertIsNone(return_divergence("x86_64", "a1", f"{ret}\n{mig}\n"))

        # Planted negative: extra failing FOS_TRAP:return after FOS_TRAP:migrate MUST be refused!
        dup_ret = f"{ret}\n{mig}\n{ret.replace('refused=67', 'refused=0').replace(' ok', ' fail')}\n"
        self.assertIsNotNone(return_divergence("x86_64", "a1", dup_ret))

        call = "FOS_TRAP:call arch=x86_64 attempt=a1 strays=4086 refused=4086 stubs=12 called=12 first=none ok"
        self.assertIsNone(call_divergence("x86_64", "a1", call))
        self.assertIsNotNone(call_divergence("x86_64", "a1", call.replace(" ", "\t", 1)))

        keys_ok = "FOS_TRAP:keys arch=aarch64 attempt=a1 signs=1 cuts=22 kept=22 changed=10 caught=10 first=none ok"
        self.assertIsNone(keys_divergence("a1", keys_ok, signs=True)[0])
        keys_none = "FOS_TRAP:keys arch=aarch64 attempt=a1 signs=0 cuts=0 kept=0 changed=0 caught=0 first=none ok"
        self.assertIsNone(keys_divergence("a1", keys_none, signs=False)[0])

    def test_nmi_divergence_rejects_unicode_digits_and_zero_sent_on_fault(self) -> None:
        self.assertIsNone(nmi_divergence("a1", self._nmi_lines("a1", 100), 100)[0])
        self.assertIsNone(nmi_divergence("a1", self._nmi_lines("a1", 100, "flags"), 100, "flags")[0])

        # Unicode superscript '²' must NOT crash with ValueError; must return clean divergence string!
        bad_uni = self._nmi_lines("a1", 100).replace("user=5", "user=\u00b2", 1)
        div, _ = nmi_divergence("a1", bad_uni, 100)
        self.assertIsNotNone(div)
        self.assertIn("user=", div or "")

        # Fault mode with sent=0 on CPU 1 must be refused!
        bad_fault = self._nmi_lines("a1", 100, "flags").replace("sent=10", "sent=0", 1)
        div_f, _ = nmi_divergence("a1", bad_fault, 100, "flags")
        self.assertIsNotNone(div_f)
        self.assertIn("sent=0", div_f or "")

    def test_damaged_marker_exact_token_and_missing_stage(self) -> None:
        # Prefix collision: `table=10` must NOT be corrupted when mutating `table=1`!
        line = "  FOS_BOOT:ready arch=x86_64 attempt=a1 table=10 table=1 isolated=1 ok"
        out = damaged_marker(line, "ready", "table=1", "table=0")
        self.assertEqual(out, "FOS_BOOT:ready arch=x86_64 attempt=a1 table=10 table=0 isolated=1 ok")

        with self.assertRaises(ValueError):
            damaged_marker("no ready line here", "ready", "isolated=1", "isolated=0")

    def test_timeout_validation_and_missing_efi_exit_2(self) -> None:
        for bad_t in ("nan", "0", "-5"):
            with self.assertRaises(SystemExit) as cm:
                main(["--timeout", bad_t, "--unit-only"])
            self.assertEqual(cm.exception.code, 2)

        with tempfile.TemporaryDirectory(prefix="frm08-unit-", dir=safe_scratch_base()) as td:
            ok, rc, payload, detail, leaked = _run_missing_efi_subprocess(Path(td), "UNIT-CANARY-FRM08")
            self.assertTrue(ok, detail)
            self.assertEqual(rc, 2)
            self.assertFalse(leaked)
            self.assertEqual(payload["status"], "did-not-run")
        # Reconciler fails closed on unhashable case, leaked_canary, and contradictory divergence.
        self.assertFalse(reconcile_events(("a",), [{"case": ["a"], "status": "passed"}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "leaked_canary": True}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "leaked_canary": "no"}])["ok"])
        self.assertFalse(reconcile_events(("a",), [{"case": "a", "status": "passed", "first_divergence": "bad"}])["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
