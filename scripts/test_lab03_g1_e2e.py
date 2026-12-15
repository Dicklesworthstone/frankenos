#!/usr/bin/env python3
"""LAB.03 G1 integrated end-to-end verification harness (`fos-pci` / `fos-f3t9u`).

Joins `fos-mmz` (torn last unflushed block, reordered uncommitted write, dropped write
and flush completions, bit-flip, device disappearance, independent durable-prefix model)
and `fos-uwx` (packet reorder, delayed IRQ, drop, duplicate, corruption, link flap,
deterministic cross-process replay parity, and single-event perturbation detection).

Prerequisites:
  - Python 3.11+
  - Compiled `fos-simdev` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/lab/fos-simdev/Cargo.toml --locked --offline --bin fos-simdev`)

Invocation:
  python3 -IB scripts/test_lab03_g1_e2e.py --bin <path-to-fos-simdev>
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, main


CASES = (
    "fos-mmz-storage-torn-reorder-drop-save-plan",
    "fos-mmz-storage-replay-saved-plan-fresh-process",
    "fos-mmz-storage-seeded-bad-recovery-caught",
    "fos-mmz-storage-device-disappeared-fails-closed",
    "fos-mmz-missing-storage-plan-unavailable-exit-2",
    "fos-uwx-net-reorder-delayed-irq-save-plan",
    "fos-uwx-net-replay-saved-plan-fresh-process",
    "fos-uwx-net-seeded-perturbed-delivery-caught",
    "fos-uwx-missing-net-plan-unavailable-exit-2",
    "fos-pci-storage-clean-repeat-fresh-fixture",
    "fos-pci-net-clean-repeat-fresh-fixture",
    "fos-pci-independent-plan-bitflip-and-recovery-check",
)


def independent_durable_prefix_sha256(block_size: int = 128) -> str:
    """Independently compute the expected SHA-256 over committed epoch-1 durable blocks (LBAs 0 & 1)."""
    cap = block_size - 28
    b0 = bytes([0x11]) * cap
    b1 = bytes([0x22]) * cap
    h = hashlib.sha256()
    for lba, data in ((0, b0), (1, b1)):
        h.update(struct.pack("<QQ", lba, len(data)))
        h.update(data)
    return h.hexdigest()


def independent_net_expected() -> dict[str, Any]:
    """Hand-computed independent delivery schedule for the G1 network fault plan.

    Packets:
      seq=1 sent=10 reorder_pair=(1,2) -> deliver=14, irq=14
      seq=2 sent=10 reorder_pair=(1,2), delay_irq=+6 -> deliver=11, irq=17
      seq=3 sent=11 dropped
      seq=4 sent=12 duplicated -> (deliver=13, irq=13) and (deliver=14, irq=14)
      seq=5 sent=13 corrupted -> deliver=14, irq=14, accepted=False
      seq=6 sent=22 inside flap [20,25) -> refused
    Sorted by (irq_tick, deliver_tick, seq):
      (13,13,4), (14,14,1), (14,14,4), (14,14,5), (17,11,2)
    """
    return {
        "status": "passed",
        "evidence_class": "Simulated",
        "delivery_order_seqs": [4, 1, 4, 5, 2],
        "flap_refused_seqs": [6],
        "wire_reordered": True,
        "irq_delay_shifted_order": True,
        "observation_count": 5,
    }


def run_suite(run: Cases) -> None:
    scratch = run.scratch
    expected_durable_sha = independent_durable_prefix_sha256(128)
    saved_storage_plan = scratch / "storage_g1.plan"
    saved_net_plan = scratch / "net_g1.plan"
    storage_capture: dict[str, str] = {}
    net_capture: dict[str, str] = {}

    storage_expected = {
        "status": "passed",
        "evidence_class": "Simulated",
        "committed_epoch": 1,
        "device_disappeared": False,
        "oracle_match": True,
        "first_mismatch": None,
        "recovered_sha256": expected_durable_sha,
        "expected_durable_sha256": expected_durable_sha,
        "dropped_flush_epochs": [2],
        "raw_corrupted_lbas": [0, 2],
    }

    def check_storage_capture(payload: dict[str, Any]) -> str | None:
        if not saved_storage_plan.is_file():
            return "saved storage plan missing"
        if 4 not in payload.get("dropped_write_completions", []):
            return "torn last unflushed write seq=4 completion not dropped"
        storage_capture["trace_sha256"] = str(payload.get("trace_sha256", ""))
        storage_capture["plan_sha256"] = str(payload.get("plan_sha256", ""))
        return None

    run.case(
        "fos-mmz-storage-torn-reorder-drop-save-plan",
        ["storage-fault-replay", "--save-plan", str(saved_storage_plan)],
        b"storage-g1-default",
        0,
        storage_expected,
        check_storage_capture,
    )

    def check_storage_replay(payload: dict[str, Any]) -> str | None:
        if payload.get("trace_sha256") != storage_capture.get("trace_sha256"):
            return "replayed storage trace_sha256 diverged from original run"
        if payload.get("plan_sha256") != storage_capture.get("plan_sha256"):
            return "replayed storage plan_sha256 diverged from original run"
        return None

    run.case(
        "fos-mmz-storage-replay-saved-plan-fresh-process",
        ["replay-storage-plan", str(saved_storage_plan)],
        saved_storage_plan.read_bytes() if saved_storage_plan.is_file() else b"missing",
        0,
        storage_expected,
        check_storage_replay,
        attempt=2,
    )

    def check_bad_storage(payload: dict[str, Any]) -> str | None:
        fm = payload.get("first_mismatch")
        if not isinstance(fm, str) or "durable_prefix_length_mismatch" not in fm:
            return f"unexpected first_mismatch: {fm!r}"
        return None

    run.case(
        "fos-mmz-storage-seeded-bad-recovery-caught",
        ["storage-fault-replay", "--seed-bad-recovery"],
        b"storage-g1-seed-bad-recovery",
        1,
        {
            "status": "faulted",
            "evidence_class": "Simulated",
            "oracle_match": False,
        },
        check_bad_storage,
    )

    run.case(
        "fos-mmz-storage-device-disappeared-fails-closed",
        ["storage-fault-replay", "--disappear"],
        b"storage-g1-disappear",
        1,
        {
            "status": "faulted",
            "evidence_class": "Simulated",
            "device_disappeared": True,
            "committed_epoch": 0,
            "oracle_match": True,
        },
    )

    run.case(
        "fos-mmz-missing-storage-plan-unavailable-exit-2",
        ["replay-storage-plan", str(scratch / "missing_storage.plan")],
        b"missing-storage-plan",
        2,
        {"status": "unavailable", "code": "IO_ERROR"},
    )

    net_expected = independent_net_expected()

    def check_net_capture(payload: dict[str, Any]) -> str | None:
        if not saved_net_plan.is_file():
            return "saved net plan missing"
        obs = payload.get("observations")
        if not isinstance(obs, list) or len(obs) != 5:
            return "expected 5 network observations"
        corrupt_rows = [o for o in obs if o.get("seq") == 5]
        if len(corrupt_rows) != 1 or corrupt_rows[0].get("accepted") is not False:
            return "corrupted packet seq=5 was not rejected"
        net_capture["observations_sha256"] = str(payload.get("observations_sha256", ""))
        net_capture["plan_sha256"] = str(payload.get("plan_sha256", ""))
        return None

    run.case(
        "fos-uwx-net-reorder-delayed-irq-save-plan",
        ["net-fault-replay", "--save-plan", str(saved_net_plan)],
        b"net-g1-default",
        0,
        net_expected,
        check_net_capture,
    )

    def check_net_replay(payload: dict[str, Any]) -> str | None:
        if payload.get("observations_sha256") != net_capture.get("observations_sha256"):
            return "replayed net observations_sha256 diverged from original run"
        if payload.get("plan_sha256") != net_capture.get("plan_sha256"):
            return "replayed net plan_sha256 diverged from original run"
        return None

    run.case(
        "fos-uwx-net-replay-saved-plan-fresh-process",
        ["replay-net-plan", str(saved_net_plan)],
        saved_net_plan.read_bytes() if saved_net_plan.is_file() else b"missing",
        0,
        net_expected,
        check_net_replay,
        attempt=2,
    )

    def check_perturbed_net(payload: dict[str, Any]) -> str | None:
        got_seqs = payload.get("delivery_order_seqs")
        if got_seqs == net_expected["delivery_order_seqs"]:
            return "perturbed delivery order unexpectedly matched clean sequence"
        if payload.get("observations_sha256") == net_capture.get("observations_sha256"):
            return "perturbed observations_sha256 unexpectedly matched clean digest"
        return None

    run.case(
        "fos-uwx-net-seeded-perturbed-delivery-caught",
        ["net-fault-replay", "--perturb-swap"],
        b"net-g1-perturb-swap",
        1,
        {"status": "faulted", "evidence_class": "Simulated"},
        check_perturbed_net,
    )

    run.case(
        "fos-uwx-missing-net-plan-unavailable-exit-2",
        ["replay-net-plan", str(scratch / "missing_net.plan")],
        b"missing-net-plan",
        2,
        {"status": "unavailable", "code": "IO_ERROR"},
    )

    # Repeat both storage and net scenarios from clean fixtures (`fos-pci`).
    run.case(
        "fos-pci-storage-clean-repeat-fresh-fixture",
        ["storage-fault-replay"],
        b"storage-g1-clean-repeat",
        0,
        storage_expected,
        check_storage_replay,
        attempt=3,
    )
    run.case(
        "fos-pci-net-clean-repeat-fresh-fixture",
        ["net-fault-replay"],
        b"net-g1-clean-repeat",
        0,
        net_expected,
        check_net_replay,
        attempt=3,
    )

    # Hand-authored independent storage plan with larger 256-byte sectors & bit-flip on LBA 1.
    custom_plan = scratch / "custom_storage_256.plan"
    custom_text = (
        "kind=storage-g1\n"
        "schema=1\n"
        "seed=99991\n"
        "sector_count=4\n"
        "block_size=256\n"
        "tear_last_unflushed_at=72\n"
        "reorder_unflushed_writes=true\n"
        "drop_next_flush_completion=true\n"
        "bit_flip=1,48,255\n"
        "disappear_after_writes=none\n"
        "seed_bad_recovery=false\n"
    ).encode()
    custom_plan.write_bytes(custom_text)
    custom_sha = independent_durable_prefix_sha256(256)
    run.case(
        "fos-pci-independent-plan-bitflip-and-recovery-check",
        ["replay-storage-plan", str(custom_plan)],
        custom_text,
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "committed_epoch": 1,
            "oracle_match": True,
            "first_mismatch": None,
            "recovered_sha256": custom_sha,
            "expected_durable_sha256": custom_sha,
            "raw_corrupted_lbas": [1, 2],
        },
    )


if __name__ == "__main__":
    sys.exit(main("lab03_g1", __file__, "fos-simdev", CASES, run_suite))
