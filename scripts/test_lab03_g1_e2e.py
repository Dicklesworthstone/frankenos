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
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import Cases, main


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_RE.fullmatch(value)) and value != "0" * 64


def validate_storage_capture(
    payload: dict[str, Any], saved_storage_plan: Path, storage_capture: dict[str, str]
) -> str | None:
    if not saved_storage_plan.is_file():
        return "saved storage plan missing"
    dropped = payload.get("dropped_write_completions")
    if not isinstance(dropped, list) or not any(type(x) is int and x == 4 for x in dropped):
        return "torn last unflushed write seq=4 completion not dropped"
    trace_sha = payload.get("trace_sha256")
    plan_sha = payload.get("plan_sha256")
    if not is_valid_sha256(trace_sha):
        return "missing or invalid storage trace_sha256"
    if not is_valid_sha256(plan_sha):
        return "missing or invalid storage plan_sha256"
    expected_plan_sha = hashlib.sha256(saved_storage_plan.read_bytes()).hexdigest()
    if plan_sha != expected_plan_sha:
        return "storage plan_sha256 does not match saved plan"
    storage_capture["trace_sha256"] = trace_sha
    storage_capture["plan_sha256"] = plan_sha
    return None


def validate_storage_replay(payload: dict[str, Any], storage_capture: dict[str, str]) -> str | None:
    want_trace = storage_capture.get("trace_sha256")
    want_plan = storage_capture.get("plan_sha256")
    if not is_valid_sha256(want_trace) or not is_valid_sha256(want_plan):
        return "storage baseline capture did not record valid digests"
    if payload.get("trace_sha256") != want_trace:
        return "replayed storage trace_sha256 diverged from original run"
    if payload.get("plan_sha256") != want_plan:
        return "replayed storage plan_sha256 diverged from original run"
    return None


def validate_net_capture(
    payload: dict[str, Any], saved_net_plan: Path, net_capture: dict[str, str]
) -> str | None:
    if not saved_net_plan.is_file():
        return "saved net plan missing"
    obs = payload.get("observations")
    if not isinstance(obs, list) or len(obs) != 5 or not all(isinstance(o, dict) for o in obs):
        return "expected 5 network observation objects"
    corrupt_rows = [o for o in obs if type(o.get("seq")) is int and o.get("seq") == 5]
    if len(corrupt_rows) != 1 or corrupt_rows[0].get("accepted") is not False:
        return "corrupted packet seq=5 was not rejected"
    obs_sha = payload.get("observations_sha256")
    plan_sha = payload.get("plan_sha256")
    if not is_valid_sha256(obs_sha):
        return "missing or invalid net observations_sha256"
    if not is_valid_sha256(plan_sha):
        return "missing or invalid net plan_sha256"
    expected_plan_sha = hashlib.sha256(saved_net_plan.read_bytes()).hexdigest()
    if plan_sha != expected_plan_sha:
        return "net plan_sha256 does not match saved plan"
    net_capture["observations_sha256"] = obs_sha
    net_capture["plan_sha256"] = plan_sha
    return None


def validate_net_replay(payload: dict[str, Any], net_capture: dict[str, str]) -> str | None:
    want_obs = net_capture.get("observations_sha256")
    want_plan = net_capture.get("plan_sha256")
    if not is_valid_sha256(want_obs) or not is_valid_sha256(want_plan):
        return "net baseline capture did not record valid digests"
    if payload.get("observations_sha256") != want_obs:
        return "replayed net observations_sha256 diverged from original run"
    if payload.get("plan_sha256") != want_plan:
        return "replayed net plan_sha256 diverged from original run"
    return None


def validate_perturbed_net(
    payload: dict[str, Any], net_expected: dict[str, Any], net_capture: dict[str, str]
) -> str | None:
    clean_seqs = net_expected["delivery_order_seqs"]
    got_seqs = payload.get("delivery_order_seqs")
    if (
        not isinstance(got_seqs, list)
        or len(got_seqs) != len(clean_seqs)
        or not all(type(x) is int for x in got_seqs)
    ):
        return "missing or malformed perturbed delivery_order_seqs"
    if got_seqs == clean_seqs:
        return "perturbed delivery order unexpectedly matched clean sequence"
    want_obs = net_capture.get("observations_sha256")
    got_obs = payload.get("observations_sha256")
    if not is_valid_sha256(want_obs):
        return "net baseline capture did not record observations_sha256"
    if not is_valid_sha256(got_obs):
        return "missing or invalid perturbed observations_sha256"
    if got_obs == want_obs:
        return "perturbed observations_sha256 unexpectedly matched clean digest"
    return None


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
        return validate_storage_capture(payload, saved_storage_plan, storage_capture)

    run.case(
        "fos-mmz-storage-torn-reorder-drop-save-plan",
        ["storage-fault-replay", "--save-plan", str(saved_storage_plan)],
        b"storage-g1-default",
        0,
        storage_expected,
        check_storage_capture,
    )

    def check_storage_replay(payload: dict[str, Any]) -> str | None:
        return validate_storage_replay(payload, storage_capture)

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
        return validate_net_capture(payload, saved_net_plan, net_capture)

    run.case(
        "fos-uwx-net-reorder-delayed-irq-save-plan",
        ["net-fault-replay", "--save-plan", str(saved_net_plan)],
        b"net-g1-default",
        0,
        net_expected,
        check_net_capture,
    )

    def check_net_replay(payload: dict[str, Any]) -> str | None:
        return validate_net_replay(payload, net_capture)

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
        return validate_perturbed_net(payload, net_expected, net_capture)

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


class Lab03G1UnitTests(unittest.TestCase):
    def test_storage_capture_and_replay_reject_non_list_and_empty_digests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "storage.plan"
            plan.write_bytes(b"kind=storage-g1\n")
            plan_sha = hashlib.sha256(plan.read_bytes()).hexdigest()
            trace_sha = "a" * 64
            capture: dict[str, str] = {}

            good = {
                "dropped_write_completions": [4],
                "trace_sha256": trace_sha,
                "plan_sha256": plan_sha,
            }
            self.assertIsNone(validate_storage_capture(good, plan, capture))
            self.assertIsNone(validate_storage_replay(good, capture))

            # Replay must fail if baseline capture is empty (missing baseline must not match missing replay).
            self.assertIsNotNone(validate_storage_replay({}, {}))
            # Non-list dropped_write_completions and float 4.0 must fail without crashing.
            self.assertIsNotNone(validate_storage_capture(dict(good, dropped_write_completions="4"), plan, {}))
            self.assertIsNotNone(validate_storage_capture(dict(good, dropped_write_completions=[4.0]), plan, {}))
            # Missing / all-zero / mismatched plan digests must fail.
            self.assertIsNotNone(validate_storage_capture(dict(good, trace_sha256=""), plan, {}))
            self.assertIsNotNone(validate_storage_capture(dict(good, trace_sha256="0" * 64), plan, {}))
            self.assertIsNotNone(validate_storage_capture(dict(good, plan_sha256="b" * 64), plan, {}))

    def test_net_capture_replay_and_perturbed_reject_malformed_rows_and_empty_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "net.plan"
            plan.write_bytes(b"kind=net-g1\n")
            plan_sha = hashlib.sha256(plan.read_bytes()).hexdigest()
            obs_sha = "c" * 64
            net_exp = independent_net_expected()
            capture: dict[str, str] = {}

            obs = [
                {"seq": 4, "accepted": True},
                {"seq": 1, "accepted": True},
                {"seq": 4, "accepted": True},
                {"seq": 5, "accepted": False},
                {"seq": 2, "accepted": True},
            ]
            good = {"observations": obs, "observations_sha256": obs_sha, "plan_sha256": plan_sha}
            self.assertIsNone(validate_net_capture(good, plan, capture))
            self.assertIsNone(validate_net_replay(good, capture))

            # Non-dict observation element must return error string instead of AttributeError.
            bad_obs = [*obs[:4], "not-a-dict"]
            self.assertIsNotNone(validate_net_capture(dict(good, observations=bad_obs), plan, {}))
            # Empty baseline must reject empty replay.
            self.assertIsNotNone(validate_net_replay({}, {}))

            # Valid perturbation passes; missing fields must NEVER pass perturbed check!
            pert_good = {"delivery_order_seqs": [1, 4, 4, 5, 2], "observations_sha256": "d" * 64}
            self.assertIsNone(validate_perturbed_net(pert_good, net_exp, capture))
            self.assertIsNotNone(validate_perturbed_net({}, net_exp, capture))
            self.assertIsNotNone(validate_perturbed_net(dict(pert_good, observations_sha256="0" * 64), net_exp, capture))
            self.assertIsNotNone(validate_perturbed_net(dict(pert_good, delivery_order_seqs=[True, 4, 4, 5, 2]), net_exp, capture))


if __name__ == "__main__":
    if "--unit" in sys.argv[1:]:
        verbose = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Lab03G1UnitTests)
        sys.exit(0 if unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite).wasSuccessful() else 1)
    sys.exit(main("lab03_g1", __file__, "fos-simdev", CASES, run_suite))
