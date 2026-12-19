#!/usr/bin/env python3
"""LAB.05 / LAB.06 G1 dual-ISA QEMU TCG boot-order capture & minimization drill (`fos-bh532`, `fos-qqqcg`).

Implements plan §29.2 end-to-end on BOTH `x86_64` and `aarch64` over real file-backed QEMU TCG
`-icount` guests:
  1. Clean control using the normal `fos-boot.efi` image on both architectures.
  2. Controlled boot-protocol ordering fault capture using the dedicated feature-gated
     `fos-boot --features lab-boot-order` image (never enabled on normal guests; never authorized
     by the public validation key).
  3. Real cold-boot reproduction twice + real QMP mid-boot checkpoint restore (`ckpt_after_loader`)
     strictly before the earliest diverging transition.
  4. Real `ddmin` workload minimization by re-recording each candidate under pinned QEMU TCG,
     requiring independent observer agreement (`check_lab06.py` + `fos-lab verify-qemu-minimization`)
     on the exact earliest diverging transition while rejecting a real same-exit-code decoy.
  5. Separate `Simulated` lab regression verification + real-artifact negative controls:
     generated-event substitution, modified disk, modified checkpoint, input sequence gap,
     wrong architecture, unauthorized disclosure, unredacted canary, public-fixture-key external
     executable refusal, stale guest binary, changed oracle (`v3` rejects old `v2` defect while
     preserving the full positive/negative split), and unmodeled physical SMP replay-gap retention.

Strict Doctrine C5 three-state verdict:
  0 = passed (every frozen dual-ISA positive, minimization, and negative control passed)
  1 = failed (a control failed, diverged, or accepted a decoy/tampered artifact)
  2 = did-not-run (missing QEMU, qemu-img, EDK2 firmware, `fos-lab` binary, or UEFI images)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_lab06 as lab06  # noqa: E402

DEFAULT_CLEAN_EFI = {
    "x86_64": ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot.efi",
    "aarch64": ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot.efi",
}
DEFAULT_FAULT_EFI = {
    "x86_64": ROOT / "target" / "x86_64-unknown-uefi" / "release" / "fos-boot-lab-order.efi",
    "aarch64": ROOT / "target" / "aarch64-unknown-uefi" / "release" / "fos-boot-lab-order.efi",
}
DEFAULT_FOS_LAB = (
    ROOT / "target" / "aarch64-apple-darwin" / "debug" / "fos-lab"
    if sys.platform == "darwin"
    else ROOT / "target" / "debug" / "fos-lab"
)

WORKLOAD_TO_INPUT: dict[str, tuple[str, str]] = {
    "nop=pad0": ("workload_nop", "pad0"),
    "nop=pad1": ("workload_nop", "pad1"),
    "checkpoint=after_loader": ("workload_checkpoint", "after_loader"),
    "order_fault=ready_before_handoff": ("workload_order_fault", "ready_before_handoff"),
    "decoy_refusal=decoy_same_exit": ("workload_decoy_refusal", "decoy_same_exit"),
}

INITIAL_WORKLOAD: tuple[str, ...] = (
    "nop=pad0",
    "nop=pad1",
    "checkpoint=after_loader",
    "order_fault=ready_before_handoff",
    "decoy_refusal=decoy_same_exit",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_tree_sha() -> str:
    env_tree = os.environ.get("FOS_SOURCE_TREE", "")
    if len(env_tree) == 40 and all(c in "0123456789abcdef" for c in env_tree):
        return env_tree
    if (ROOT / ".git").exists():
        p = subprocess.run(
            ["git", "-C", str(ROOT), "write-tree"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if p.returncode == 0 and len(p.stdout.strip()) == 40:
            return p.stdout.strip()
    return "0" * 40


def make_scratch_dir() -> Path:
    for cand in (os.environ.get("BIG_SCRATCH"), "/Volumes/SANDISK_SSD/scratch", tempfile.gettempdir()):
        if cand:
            p = Path(cand)
            if p.is_dir():
                out = p / f"lab05-qemu-{uuid.uuid4().hex[:10]}"
                out.mkdir(parents=True, exist_ok=True)
                return out
    out = Path(tempfile.mkdtemp(prefix="lab05-qemu-"))
    return out


def run_fos_lab(fos_lab_bin: Path, args: list[str], timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [str(fos_lab_bin), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    payload: dict[str, Any] = {}
    for line in reversed(proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    return proc.returncode, payload


def copy_capture_dir(src: Path, dst: Path) -> Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def rewrite_manifest_field(capture_dir: Path, key: str, value: str) -> None:
    mf = capture_dir / "capture_manifest.txt"
    lines = mf.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    replaced = False
    for line in lines:
        if line.startswith(f"{key}="):
            out.append(f"{key}={value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(f"{key}={value}")
    mf.write_text("\n".join(out) + "\n", encoding="utf-8")


def workload_to_permitted_inputs(attempt_id: str, workload: list[str]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = [("boot_cfg", f"attempt={attempt_id}")]
    for line in workload:
        items.append(WORKLOAD_TO_INPUT[line])
    return items


def ddmin_qemu_workload(
    arch: str,
    fault_efi: Path,
    fos_lab_bin: Path,
    base_dir: Path,
    attempt_prefix: str,
    tree: str,
    run_id: str,
    initial_workload: list[str],
    expected_transition: str,
    timeout_sec: float,
) -> dict[str, Any]:
    """Minimize permitted workload by RE-RECORDING each candidate under real QEMU TCG (`fos-bh532`)."""
    current = list(initial_workload)
    n = 2
    candidate_seq = 0
    re_recorded_candidates = 0
    rejected_decoys = 0
    rejected_clean = 0
    cache: dict[tuple[str, ...], bool] = {}

    def test_candidate(cand: list[str]) -> bool:
        nonlocal candidate_seq, re_recorded_candidates, rejected_decoys, rejected_clean
        key = tuple(cand)
        if key in cache:
            return cache[key]
        candidate_seq += 1
        re_recorded_candidates += 1
        c_attempt = f"{attempt_prefix}-cand-{candidate_seq}"
        c_dir = base_dir / f"cand_{candidate_seq:02d}"
        rec = lab06.record_qemu_tcg_capture(
            c_dir,
            arch,
            fault_efi,
            c_attempt,
            candidate_tree=tree,
            run_id=run_id,
            seed=77,
            fault_policy="lab_boot_order_v1",
            workload_lines=cand,
            permitted_inputs=workload_to_permitted_inputs(c_attempt, cand),
            clearance="Operator",
            timeout_sec=timeout_sec,
        )
        if rec.get("exit_code") != 0:
            cache[key] = False
            return False
        rc, verified = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-capture", str(c_dir), "--arch", arch, "--tree", tree, "--allow-pass"],
        )
        if rc != 0:
            cache[key] = False
            return False
        violated = verified.get("violated_transition")
        matched = violated == expected_transition
        if not matched:
            if verified.get("guest_verdict") == "passed":
                rejected_clean += 1
            else:
                rejected_decoys += 1
        cache[key] = matched
        return matched

    while len(current) >= 2:
        length = len(current)
        chunk_size = (length + n - 1) // n
        reduced = False

        start = 0
        while start < length:
            end = min(start + chunk_size, length)
            sub = current[start:end]
            if sub and len(sub) < length and test_candidate(sub):
                current = sub
                n = 2
                reduced = True
                break
            start = end
        if reduced:
            continue

        start = 0
        while start < length:
            end = min(start + chunk_size, length)
            comp = current[:start] + current[end:]
            if comp and len(comp) < length and test_candidate(comp):
                current = comp
                n = max(n - 1, 2)
                reduced = True
                break
            start = end
        if reduced:
            continue

        if n >= length:
            break
        n = min(n * 2, length)

    return {
        "minimized_workload": current,
        "re_recorded_candidates": re_recorded_candidates,
        "rejected_decoys": rejected_decoys,
        "rejected_clean": rejected_clean,
    }


def run_arch_drill(
    arch: str,
    clean_efi: Path,
    fault_efi: Path,
    fos_lab_bin: Path,
    scratch: Path,
    tree: str,
    run_id: str,
    timeout_sec: float,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    arch_dir = scratch / arch
    arch_dir.mkdir(parents=True, exist_ok=True)
    expected_transition = f"StageOutOfOrder:{arch}:expected_handoff_got_ready"
    actual_replays = 0
    failed_cases: list[str] = []

    def record_event(
        case_name: str,
        attempt: str,
        expected: dict[str, Any],
        observed: dict[str, Any],
        ok: bool,
        elapsed_ms: int,
        replay_cmd: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        if not ok:
            failed_cases.append(case_name)
        row: dict[str, Any] = {
            "run": run_id,
            "tree": tree,
            "arch": arch,
            "attempt": attempt,
            "case": case_name,
            "status": "passed" if ok else "failed",
            "expected": expected,
            "observed": observed,
            "oracle_version": lab06.ORACLE_V2,
            "oracle_coverage_limit": lab06.ORACLE_COVERAGE_LIMIT,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay_cmd,
        }
        if extra:
            row.update(extra)
        events.append(row)

    # 1. Clean control on normal fos-boot.efi
    t0 = time.monotonic()
    clean_attempt = f"lab05-clean-{arch}"
    clean_dir = arch_dir / "clean_control"
    clean_rec = lab06.record_qemu_tcg_capture(
        clean_dir, arch, clean_efi, clean_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="none",
        timeout_sec=timeout_sec,
    )
    clean_ok = False
    clean_obs: dict[str, Any] = {"record_status": clean_rec.get("status")}
    if clean_rec.get("exit_code") == 0:
        actual_replays += 2  # cold repeat + checkpoint restore
        rc, ver = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-capture", str(clean_dir), "--arch", arch, "--tree", tree, "--allow-pass"],
        )
        clean_obs = {
            "verify_rc": rc,
            "guest_verdict": ver.get("guest_verdict"),
            "reproduced_twice": ver.get("reproduced_twice"),
            "checkpoint_reproduced": ver.get("checkpoint_reproduced"),
            "checkpoint_icount": ver.get("checkpoint_icount"),
        }
        clean_ok = (
            rc == 0
            and ver.get("guest_verdict") == "passed"
            and ver.get("reproduced_twice") is True
            and ver.get("checkpoint_reproduced") is True
            and type(ver.get("checkpoint_icount")) is int
            and ver["checkpoint_icount"] > 0
        )
    record_event(
        f"lab05-{arch}-clean-control",
        clean_attempt,
        {"verify_rc": 0, "guest_verdict": "passed", "reproduced_twice": True, "checkpoint_reproduced": True},
        clean_obs,
        clean_ok,
        int((time.monotonic() - t0) * 1000),
        f"{fos_lab_bin} verify-qemu-capture {clean_dir} --arch {arch} --tree {tree} --allow-pass",
        extra={"digests": {"manifest_sha256": clean_rec.get("manifest_sha256"), "guest_binary_sha256": clean_rec.get("guest_binary_sha256")}},
    )

    # 2. Controlled guest boot-order fault capture (cold x2 + checkpoint restore)
    t0 = time.monotonic()
    orig_attempt = f"lab05-order-{arch}"
    orig_dir = arch_dir / "orig_fault"
    orig_workload = list(INITIAL_WORKLOAD)
    orig_rec = lab06.record_qemu_tcg_capture(
        orig_dir, arch, fault_efi, orig_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=orig_workload,
        permitted_inputs=workload_to_permitted_inputs(orig_attempt, orig_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    orig_ok = False
    orig_ver: dict[str, Any] = {}
    if orig_rec.get("exit_code") == 0:
        actual_replays += 2
        rc, orig_ver = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-capture", str(orig_dir), "--arch", arch, "--tree", tree],
        )
        orig_ok = (
            rc == 0
            and orig_ver.get("guest_verdict") == "failed_observed"
            and orig_ver.get("violated_transition") == expected_transition
            and orig_ver.get("reproduced_twice") is True
            and orig_ver.get("checkpoint_reproduced") is True
            and type(orig_ver.get("checkpoint_icount")) is int
            and orig_ver["checkpoint_icount"] > 0
            and orig_rec.get("cold_error_code") == "StageOutOfOrder"
        )
    record_event(
        f"lab05-{arch}-orig-boot-order-capture",
        orig_attempt,
        {"guest_verdict": "failed_observed", "violated_transition": expected_transition, "reproduced_twice": True, "checkpoint_reproduced": True},
        orig_ver or {"record_error": orig_rec},
        orig_ok,
        int((time.monotonic() - t0) * 1000),
        f"{fos_lab_bin} verify-qemu-capture {orig_dir} --arch {arch} --tree {tree}",
        extra={
            "checkpoint_icount": orig_rec.get("checkpoint_icount"),
            "first_bad_event_index": orig_ver.get("first_bad_event_index"),
            "digests": {
                "manifest_sha256": orig_rec.get("manifest_sha256"),
                "guest_binary_sha256": orig_rec.get("guest_binary_sha256"),
                "initial_disk_sha256": orig_rec.get("initial_disk_sha256"),
                "snapshot_disk_sha256": orig_rec.get("snapshot_disk_sha256"),
                "rr_log_sha256": orig_rec.get("rr_log_sha256"),
            },
        },
    )

    # 3. Same-exit-code decoy executed in REAL QEMU TCG and rejected by independent observer!
    t0 = time.monotonic()
    decoy_attempt = orig_attempt
    decoy_dir = arch_dir / "real_decoy"
    decoy_workload = ["decoy_refusal=decoy_same_exit"]
    decoy_rec = lab06.record_qemu_tcg_capture(
        decoy_dir, arch, fault_efi, decoy_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=decoy_workload,
        permitted_inputs=workload_to_permitted_inputs(decoy_attempt, decoy_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    decoy_ok = False
    decoy_obs: dict[str, Any] = {}
    if decoy_rec.get("exit_code") == 0 and orig_ok:
        actual_replays += 2
        rc_dv, dv = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-capture", str(decoy_dir), "--arch", arch, "--tree", tree],
        )
        rc_dm, dm = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-minimization", str(orig_dir), str(decoy_dir), "--arch", arch, "--tree", tree],
        )
        decoy_obs = {
            "decoy_verify_rc": rc_dv,
            "decoy_transition": dv.get("violated_transition"),
            "min_check_rc": rc_dm,
            "min_check_code": dm.get("code"),
        }
        decoy_ok = (
            rc_dv == 0
            and dv.get("violated_transition") == f"BootStageFailed:{arch}:handoff:decoy_same_exit"
            and rc_dm == 1
            and dm.get("code") == "DIVERGENCE_MISMATCH"
        )
    record_event(
        f"lab05-{arch}-real-same-exit-decoy-rejected",
        decoy_attempt,
        {"decoy_transition": f"BootStageFailed:{arch}:handoff:decoy_same_exit", "min_check_rc": 1, "min_check_code": "DIVERGENCE_MISMATCH"},
        decoy_obs,
        decoy_ok,
        int((time.monotonic() - t0) * 1000),
        f"{fos_lab_bin} verify-qemu-minimization {orig_dir} {decoy_dir} --arch {arch} --tree {tree}",
    )

    # 4. Real ddmin workload minimization by RE-RECORDING each candidate under QEMU TCG!
    t0 = time.monotonic()
    min_attempt = orig_attempt
    min_dir = arch_dir / "minimized_fault"
    dd = ddmin_qemu_workload(
        arch, fault_efi, fos_lab_bin, arch_dir / "ddmin_candidates",
        f"lab05-dd-{arch}", tree, run_id, orig_workload, expected_transition, timeout_sec,
    )
    actual_replays += dd["re_recorded_candidates"] * 2
    min_workload = dd["minimized_workload"]
    # Re-run & record the final minimized executable independently!
    min_rec = lab06.record_qemu_tcg_capture(
        min_dir, arch, fault_efi, min_attempt,
        candidate_tree=tree, run_id=run_id, seed=77, fault_policy="lab_boot_order_v1",
        workload_lines=min_workload,
        permitted_inputs=workload_to_permitted_inputs(min_attempt, min_workload),
        clearance="Operator",
        timeout_sec=timeout_sec,
    )
    min_ok = False
    min_ver: dict[str, Any] = {}
    if min_rec.get("exit_code") == 0 and orig_ok:
        actual_replays += 2
        rc_m, min_ver = run_fos_lab(
            fos_lab_bin,
            ["verify-qemu-minimization", str(orig_dir), str(min_dir), "--arch", arch, "--tree", tree],
        )
        min_ok = (
            rc_m == 0
            and min_ver.get("violated_transition") == expected_transition
            and min_ver.get("original_input_count") == 6
            and min_ver.get("minimized_input_count") == 2
            and min_ver.get("reproduced_twice") is True
            and min_ver.get("checkpoint_reproduced") is True
            and min_ver.get("simulated_regression_extracted") is True
            and min_ver.get("replay_gap") is None
            and dd["re_recorded_candidates"] > 0
        )
    record_event(
        f"lab05-{arch}-minimized-executable-and-simulated-regression",
        min_attempt,
        {
            "violated_transition": expected_transition,
            "original_input_count": 6,
            "minimized_input_count": 2,
            "reproduced_twice": True,
            "checkpoint_reproduced": True,
            "simulated_regression_extracted": True,
        },
        {**min_ver, "re_recorded_candidates": dd["re_recorded_candidates"], "rejected_decoys": dd["rejected_decoys"], "rejected_clean": dd["rejected_clean"]},
        min_ok,
        int((time.monotonic() - t0) * 1000),
        f"{fos_lab_bin} verify-qemu-minimization {orig_dir} {min_dir} --arch {arch} --tree {tree}",
        extra={"checkpoint_icount": min_rec.get("checkpoint_icount")},
    )

    # 5. Real-artifact negative & tamper controls on copies of `<orig_dir>` and `<min_dir>`!
    neg_dir = arch_dir / "negatives"
    neg_dir.mkdir(parents=True, exist_ok=True)
    other_arch = "aarch64" if arch == "x86_64" else "x86_64"

    def run_neg(name: str, setup_fn, cli_args_fn, expected_rc: int, expected_code: str | None = None, extra_check=None) -> None:
        t_n = time.monotonic()
        copy_d = copy_capture_dir(orig_dir, neg_dir / name)
        setup_fn(copy_d)
        args = cli_args_fn(copy_d)
        rc_n, pay_n = run_fos_lab(fos_lab_bin, args)
        ok_n = rc_n == expected_rc and (expected_code is None or pay_n.get("code") == expected_code)
        if ok_n and extra_check is not None:
            ok_n = bool(extra_check(pay_n))
        record_event(
            f"lab05-{arch}-neg-{name}",
            f"{orig_attempt}-{name}",
            {"rc": expected_rc, "code": expected_code},
            {"rc": rc_n, "code": pay_n.get("code"), "simulated_regression_extracted": pay_n.get("simulated_regression_extracted"), "replay_gap": pay_n.get("replay_gap")},
            ok_n,
            int((time.monotonic() - t_n) * 1000),
            f"{fos_lab_bin} {' '.join(args)}",
        )

    # 5a. Generated-event substitution
    run_neg(
        "generated-event-substitution",
        lambda d: rewrite_manifest_field(d, "capture_origin", "generated_fixture"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "GENERATED_EVENT_SUBSTITUTION",
    )
    # 5b. One modified disk byte
    def flip_file_byte(path: Path) -> None:
        b = bytearray(path.read_bytes())
        b[0] ^= 0xFF
        path.write_bytes(bytes(b))

    run_neg(
        "modified-disk",
        lambda d: flip_file_byte(d / "initial_disk.raw"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "PROVENANCE_DIGEST_MISMATCH",
    )
    # 5c. One modified checkpoint snapshot byte
    run_neg(
        "modified-checkpoint",
        lambda d: flip_file_byte(d / "snapshot_disk.qcow2"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "PROVENANCE_DIGEST_MISMATCH",
    )
    # 5d. Input sequence gap (updating inputs_sha256 to prove sequence-gap checker fires independently!)
    def inject_input_gap(d: Path) -> None:
        in_p = d / "inputs.txt"
        gapped = "\n".join(l for l in in_p.read_text(encoding="utf-8").splitlines() if not l.startswith("seq=2|")) + "\n"
        in_p.write_text(gapped, encoding="utf-8")
        rewrite_manifest_field(d, "inputs_sha256", sha256_bytes(gapped.encode("utf-8")))

    run_neg(
        "input-sequence-gap",
        inject_input_gap,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "INPUT_SEQUENCE_GAP",
    )
    # 5e. Wrong architecture
    run_neg(
        "wrong-architecture",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", other_arch, "--tree", tree],
        1, "ARCH_MISMATCH",
    )
    # 5f. Unauthorized disclosure (Public caller reading Operator capture)
    run_neg(
        "unauthorized-disclosure",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree, "--clearance", "Public"],
        1, "ACCESS_REFUSED",
    )
    # 5g. Unredacted canary leak
    def inject_canary(d: Path) -> None:
        s_p = d / "serial_cold.txt"
        leaky = s_p.read_text(encoding="utf-8") + "CANARY_SECRET_DISCLOSURE\n"
        s_p.write_text(leaky, encoding="utf-8")
        rewrite_manifest_field(d, "serial_cold_sha256", sha256_bytes(leaky.encode("utf-8")))

    run_neg(
        "unredacted-canary",
        inject_canary,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "UNREDACTED_SECRET",
    )
    # 5h. Public fixture key external executable refusal
    run_neg(
        "public-fixture-key-external-exec",
        lambda d: rewrite_manifest_field(d, "guest_signing_authority", "public_fixture_key_external_exec"),
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree],
        1, "UNAUTHORIZED_EXTERNAL_EXECUTABLE",
    )
    # 5i. Stale guest binary refusal
    run_neg(
        "stale-guest-binary",
        lambda _d: None,
        lambda d: ["verify-qemu-capture", str(d), "--arch", arch, "--tree", tree, "--guest-sha256", "a" * 64],
        1, "STALE_GUEST_BINARY",
    )
    # 5j. Changed oracle (`v3` strict guard) rejects old `v2` defect capture!
    run_neg(
        "changed-oracle-rejects-old-defect",
        lambda _d: None,
        lambda d: [
            "verify-qemu-minimization", str(d), str(min_dir), "--arch", arch, "--tree", tree,
            "--oracle-version", lab06.ORACLE_V3_STRICT_GUARD,
        ],
        1, "ORACLE_VERSION_MISMATCH",
    )
    # 5k. SMP-only failure preserved as explicit replay_gap without claiming Simulated extraction!
    run_neg(
        "smp-only-replay-gap-preserved",
        lambda d: rewrite_manifest_field(d, "replay_gap", "physical_smp_concurrency_unmodeled_in_single_vcpu_lab"),
        lambda d: ["verify-qemu-minimization", str(d), str(min_dir), "--arch", arch, "--tree", tree],
        0, None,
        extra_check=lambda p: (
            p.get("simulated_regression_extracted") is False
            and p.get("replay_gap") == "physical_smp_concurrency_unmodeled_in_single_vcpu_lab"
            and p.get("original_manifest_sha256") == p.get("minimized_manifest_sha256")
        ),
    )

    return {
        "arch": arch,
        "actual_replay_count": actual_replays,
        "original_inputs": 6,
        "minimized_inputs": len(min_workload) + 1,
        "re_recorded_candidates": dd["re_recorded_candidates"],
        "rejected_decoys": dd["rejected_decoys"],
        "rejected_clean": dd["rejected_clean"],
        "violated_transition": expected_transition,
        "failed_cases": failed_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.05/LAB.06 G1 dual-ISA QEMU TCG capture & reduction drill.")
    parser.add_argument("--fos-lab", type=Path, default=DEFAULT_FOS_LAB)
    parser.add_argument("--x86-clean-efi", type=Path, default=DEFAULT_CLEAN_EFI["x86_64"])
    parser.add_argument("--arm-clean-efi", type=Path, default=DEFAULT_CLEAN_EFI["aarch64"])
    parser.add_argument("--x86-fault-efi", type=Path, default=DEFAULT_FAULT_EFI["x86_64"])
    parser.add_argument("--arm-fault-efi", type=Path, default=DEFAULT_FAULT_EFI["aarch64"])
    parser.add_argument("--timeout", type=float, default=35.0)
    args = parser.parse_args(argv)

    run_id = f"lab05-qemu-{uuid.uuid4().hex[:8]}"
    tree = current_tree_sha()

    # Check ALL prerequisites fail-closed (missing emulator/target/binary -> exit 2 did-not-run!).
    missing: list[str] = []
    for arch in ("x86_64", "aarch64"):
        if not lab06.probe_host_qemu(arch).get("available"):
            missing.append(lab06.QEMU_BINARIES[arch])
        if lab06.find_edk2_firmware(arch) is None:
            missing.append(f"edk2-{arch}-code.fd")
    if shutil.which("qemu-img") is None:
        missing.append("qemu-img")
    for label, p in (
        ("fos-lab", args.fos_lab),
        ("x86_64-clean-efi", args.x86_clean_efi),
        ("aarch64-clean-efi", args.arm_clean_efi),
        ("x86_64-fault-efi", args.x86_fault_efi),
        ("aarch64-fault-efi", args.arm_fault_efi),
    ):
        if not p.is_file():
            missing.append(f"{label}:{p}")

    if missing:
        print(
            json.dumps(
                {
                    "run": run_id,
                    "tree": tree,
                    "status": "did-not-run",
                    "exit_code": 2,
                    "evidence_class": "NativeQemuTcg",
                    "missing_prerequisites": missing,
                    "qualifies_hardware_or_unmodeled_smp": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    scratch = make_scratch_dir()
    events: list[dict[str, Any]] = []
    per_arch: dict[str, Any] = {}
    all_failed: list[str] = []

    # Also retain and run the existing LAB.05 Simulated regression harness (`test_lab05_e2e.py`)!
    t_old = time.monotonic()
    old_proc = subprocess.run(
        [sys.executable, "-IB", str(ROOT / "scripts" / "test_lab05_e2e.py"), "--bin", str(args.fos_lab)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0, check=False,
    )
    old_data: dict[str, Any] = {}
    if old_proc.stdout.strip():
        try:
            parsed_old = json.loads(old_proc.stdout)
            if isinstance(parsed_old, dict):
                old_data = parsed_old
        except json.JSONDecodeError:
            old_data = {}
    old_ok = (
        old_proc.returncode == 0
        and old_data.get("status") == "passed"
        and type(old_data.get("cases_passed")) is int
        and old_data["cases_passed"] == 13
        and type(old_data.get("cases_failed")) is int
        and old_data["cases_failed"] == 0
    )
    if not old_ok:
        all_failed.append("old-lab05-simulated-regression")
    events.append({
        "run": run_id,
        "tree": tree,
        "arch": "host-simulated",
        "attempt": "old-regression",
        "case": "old-lab05-simulated-regression",
        "status": "passed" if old_ok else "failed",
        "elapsed_ms": int((time.monotonic() - t_old) * 1000),
        "replay_cmd": f"python3 -IB scripts/test_lab05_e2e.py --bin {args.fos_lab}",
    })

    for arch, c_efi, f_efi in (
        ("x86_64", args.x86_clean_efi, args.x86_fault_efi),
        ("aarch64", args.arm_clean_efi, args.arm_fault_efi),
    ):
        res = run_arch_drill(arch, c_efi, f_efi, args.fos_lab, scratch, tree, run_id, args.timeout, events)
        per_arch[arch] = res
        all_failed.extend(res["failed_cases"])

    events_path = scratch / "events.jsonl"
    events_path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf-8")

    passed_count = sum(1 for e in events if e["status"] == "passed")
    failed_count = len(all_failed)
    verdict = "passed" if failed_count == 0 and all(per_arch[a]["actual_replay_count"] > 0 for a in ("x86_64", "aarch64")) else "failed"
    summary = {
        "run": run_id,
        "tree": tree,
        "status": verdict,
        "evidence_class": "NativeQemuTcg+Simulated",
        "oracle_version": lab06.ORACLE_V2,
        "oracle_coverage_limit": lab06.ORACLE_COVERAGE_LIMIT,
        "cases_total": len(events),
        "cases_passed": passed_count,
        "cases_failed": failed_count,
        "failed_cases": all_failed,
        "old_regression_passed": old_ok,
        "per_arch": per_arch,
        "events_jsonl": str(events_path),
        "qualifies_hardware_or_unmodeled_smp": False,
        "replay_cmd": (
            f"python3 -IB scripts/lab05_qemu_replay.py --fos-lab {args.fos_lab} "
            f"--x86-clean-efi {args.x86_clean_efi} --arm-clean-efi {args.arm_clean_efi} "
            f"--x86-fault-efi {args.x86_fault_efi} --arm-fault-efi {args.arm_fault_efi}"
        ),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if verdict == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
