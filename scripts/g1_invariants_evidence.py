"""Replay the cumulative Appendix C checks from one landing export (fos-im684).

A Rust harness emits observations with --show-output. Only its named test can
supply them. The checked-in expectations here are independent of the code under
test. The caller judges the worker source receipt and the complete harness first.
"""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib


PASS, FAIL, MISSING = "passed", "failed", "did not run"
G0 = frozenset((1, 2, 3, 4, 5, 6, 7, 9))
G1 = frozenset((8, 10, 11, 13, 14, 15, 16, 17, 19, 21, 24, 25, 27, 28, 29, 31,
                32, 33, 34, 37, 38, 48, 50, 57))
PLAN = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md"
REGISTRY = "registries/invariants.toml"
TRACKER = ".beads/issues.jsonl"
# The storage campaign and the qualification of all served interfaces. Do
# not follow the old, closed cut-harness or hosted-sample issues by analogy.
QUALIFICATION = {17: "fos-3uj6m", 21: "fos-im684", 38: "fos-im684"}
PREFIX = "row=g1-observation "
HEADER = re.compile(r"---- ([\w:]+) stdout ----")


def number(n):
    return f"FOS-INV-{n:02}"


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("duplicate tracker field")
    return dict(pairs)


def _reject_constant(token):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _loads_strict(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc


def _local_file(root: Path, rel: object) -> bool:
    if not isinstance(rel, str) or not rel.strip():
        return False
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        return False
    base = Path(root).resolve()
    cur = base
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    return cur.is_file() and cur.resolve().is_relative_to(base)


def inventory(plan, registry, tracker):
    """Read all three from the same export. Never open the disposable br database."""
    expected = {}
    for line in plan.splitlines():
        if not re.match(r"^\| FOS-INV-\d+ \|", line):
            continue
        _, name, kind, _, _, _, tasks, due, _ = (s.strip() for s in line.split("|"))
        if name in expected or not re.match(r"G[0-5]\b", due):
            raise ValueError(f"invalid Appendix C entry {name}")
        owner, *extended = tasks.split(", ")
        expected[name] = dict(owner=owner, extended_by=extended, required_from=due[:2],
                              **{"class": kind})
    if set(expected) != {number(n) for n in range(1, 58)}:
        raise ValueError("incomplete Appendix C inventory")
    for gate, ids in (("G0", G0), ("G1", G1)):
        if {key for key, row in expected.items() if row["required_from"] == gate} != set(map(number, ids)):
            raise ValueError(f"wrong Appendix C {gate} denominator")
    entries = registry["invariants"]
    rows = {row["id"]: row for row in entries}
    if len(entries) != len(rows) or rows.keys() != expected.keys():
        raise ValueError("duplicate, foreign or absent invariant")
    for key, meta in expected.items():
        if any(rows[key].get(k) != v for k, v in meta.items()):
            raise ValueError(f"registry disagrees with Appendix C for {key}")

    issues = {}
    for line in tracker.splitlines():
        task = _loads_strict(line)
        if type(task) is not dict or "id" not in task:
            raise ValueError("malformed tracker issue")
        if task["id"] in issues:
            raise ValueError("duplicate tracker issue")
        issues[task["id"]] = task
    pending, blocks = ["fos-gmu0o"], set()
    while pending:
        key = pending.pop()
        if key in blocks:
            continue
        blocks.add(key)
        pending.extend(edge["depends_on_id"] for edge in issues.get(key, {}).get("dependencies", [])
                       if edge["type"] == "blocks")

    errors = {}
    for n in sorted(G1):
        row = rows[number(n)]
        checker = row.get("checker")
        if checker != "missing":
            src = row.get("checker_source")
            seed = row.get("seeded_violation")
            seed_path, sep, seed_sym = seed.partition("#") if isinstance(seed, str) else ("", "", "")
            if (not isinstance(checker, str) or not checker.strip()
                    or row.get("seeded_violation_pass") is not False
                    or not isinstance(src, str) or not src.strip()
                    or not sep or not seed_path.strip() or not seed_sym.strip()):
                errors[n] = "unbound declaration"
            continue
        owner = row.get("bead")
        task = issues.get(owner, {})
        if not owner or not task:
            errors[n] = "missing owner"
        elif task["status"] not in ("open", "in_progress"):
            errors[n] = "inactive owner"
        elif owner != QUALIFICATION.get(n) or "G1" not in task.get("labels", []) or owner not in blocks:
            errors[n] = "unrelated owner"
    return rows, errors


@dataclass(frozen=True)
class Probe:
    target: str
    fixture: str
    case: str
    # Each value gives the subject count, first divergence (zero on clean
    # traces), and the observed response. No pass/fail bit comes from Rust.
    observations: dict
    # Exact registry reference, including seeds selected by a CLI inside a Rust test.
    seed: str | None = None
    embedding: str = "Simulated"


def lab(samples):
    return Probe("fos-oracle-readiness-test", "lab04_lab11",
                 "fos_ofj_quiescence_and_obligation_linearity_controls", samples)


def witness(case, samples):
    return Probe("fos-nucleus-region-test", "sta01_mmr", case, samples)


def scenario(group, seed, samples):
    return Probe("fos-nucleus-region-test", "nuc02_e2e", "nuc02_e2e_harness_passes_controls",
                 samples, f"scripts/test_{group}_e2e.py#{seed}")


# The integration test runs these commands against its own Cargo binary.
# Each field is an observation in order. An optional fault field names the
# first response to compare with the undisturbed result, independently of
# the expected response below. No scenario's top-level status grants credit.
REGION = {
    "denial": ("sec03", "fos-vtzj-denied-proposal-replay-bit-identical-no-sampling-leak",
               "decision sampling_unchanged bit_identical_replay permits", ("decision", "Allow")),
    "withheld": ("sec03", "fos-vnws-withheld-witness-sync-zero-external-releases-to-deadline",
                 "before_sync after_expiry receiver_dispatches receipts", ("before_sync", "Confirmed")),
    "spend": ("sec03", "fos-bzti-lost-reply-unknown-and-conflicting-retry-rejected",
              "receipt identical_retry_spent_once conflicting second_spend receiver_dispatches receipts",
              ("second_spend", "Confirmed")),
    "alias": ("nuc09", "fos-unu8-remount-reused-object-reject-stale-pager-reply",
              "mount_gen old_fill new_fill fresh_byte", ("old_fill", "Accepted")),
    "cx": ("nuc13", "fos-7lj5-delegation-adoption-guest-and-caller-budget",
           "active_guests exited_guests attributed_cost attributed_cpu caller_remaining_cost caller_remaining_cpu", None),
    "ring": ("nuc08", "fos-hfgw-pre-consumption-cancel-and-stale-gen-refusal",
             "admitted pre_cancelled dispatched_target future_error stale_error self_status trailing_status",
             ("dispatched_target", True)),
    "join": ("sta03", "fos-ho0r-scope-precedes-join-and-aggregate-excludes-hidden-duplicate",
             "visible scoped_join_count mutant_leaked_count", ("mutant_leaked_count", 1)),
    "scope": ("sta03", "fos-nwc7-hidden-rows-do-not-alter-budget-cost-or-trigger-errors",
              "plain_cost hidden_cost plain_sum hidden_sum non_select_refused", None),
    "projection": ("sta03", "fos-0n0w-mid-batch-crash-restart-matches-clean-replay-digest",
                   "prior_seq unpublished_seq stopped_seq committed_seq rolled_back_on_cut "
                   "digest_matches_clean_replay first_difference fork_refused damaged_seq kept_view "
                   "restart_seq interrupted_rebuilds allocation_refused recovered_head_matches prior_sum restart_sum",
                   ("first_difference", 0)),
    "rebuild": ("sta03", "fos-gcl9-isolated-replicas-match-genesis-rebuild-digest-and-queries",
                "cut visible sum join_pairs cost replica_digests_equal genesis_digest_equal authorized_queries_equal", None),
    "lag": ("sta03", "fos-8m3d-cancel-lagging-replica-preserves-cut-and-real-lag",
            "cut visible sum real_lag prior_seq_preserved zero_partial_rows", None),
    "authority": ("sta03", "fos-75i1-stalled-projection-conflicting-batches-and-appender-takeover",
                  "generation durable_commits lost_reply_reconciled stale_second_rejected "
                  "old_appender_fenced changed_precondition_rejected changed_payload_rejected "
                  "stale_takeover_rejected delayed_writer_fenced active_appender",
                  ("changed_precondition_rejected", False)),
    "mandatory": ("sta03", "fos-ac8w-unknown-never-skippable-authority-record-halts-projector",
                  "applied_seq_stopped halted_before_unknown forged_optional_rejected",
                  ("forged_optional_rejected", False)),
    "recycle": ("sto04", "fos-9zk6-recycled-staging-slot-rejects-predecessor-prepared",
                "predecessor active_unsettled lsn reply", ("predecessor", "Accepted")),
    "cancel": ("sto04", "fos-az9f-rename-paused-around-commit-cas-forced-close",
               "before_cas_aborted_zero_lsn late_mutation_refused lsn applied duplicate_refused",
               ("late_mutation_refused", False)),
}
TEARDOWN = "fos-5danj-region-teardown-completes-with-consumer-stopped"


def project_region(name, payload):
    _, case, fields, control = REGION[name]
    if (type(payload) is not dict or payload.get("status") != "passed"
            or payload.get("case") != case or payload.get("unit") != "-".join(case.split("-")[:2])):
        raise ValueError("foreign region case")
    step, out = 0, []
    for position, field in enumerate(fields.split(), 1):
        if field not in payload:
            # Preserve both sides of a gap. A later second dispatch or an
            # earlier wrong receipt must survive an incomplete observation.
            out.append("?")
            continue
        value = payload[field]
        if type(value) is bool:
            text = str(value).lower()
        elif type(value) is int and 0 <= value < 1 << 64:
            text = str(value)
        elif type(value) is str and value in {
            "Allow", "Deny", "Confirmed", "Unknown", "Accepted", "IntentNotDurable",
            "PermitExpiredOrRevoked", "ConflictingRetry", "PermitAlreadySpent",
            "StalePagerGeneration", "FutureSequenceRejected", "StaleRingGeneration",
            "InvalidOperand", "Ok", "StaleSlotGeneration",
        }:
            text = value
        else:
            raise ValueError("invalid region field")
        if (control and field == control[0]
                and (type(value) is not type(control[1]) or value != control[1])):
            step = position
        out.append(text)
    return len(out) - out.count("?"), step, ",".join(out)


def teardown_samples(payload):
    from test_nuc12_e2e import FOS_5DANJ_STEPS

    if type(payload) is not dict or payload.get("check") != "fos-5danj":
        raise ValueError("foreign teardown")
    steps = payload.get("steps", [])
    if not isinstance(steps, list) or not all(
        isinstance(item, list) and len(item) == 2 and all(isinstance(x, str) for x in item)
        for item in steps
    ):
        raise ValueError("malformed teardown steps")
    if not steps:
        return {}

    def judge(trace):
        for pos, (name, result) in enumerate(FOS_5DANJ_STEPS):
            if pos >= len(trace) or trace[pos] != [name, result]:
                return len(trace), pos + 1, "mismatch"
        if len(trace) != len(FOS_5DANJ_STEPS):
            return len(trace), len(FOS_5DANJ_STEPS) + 1, "extra"
        return len(trace), 0, "clean"

    samples = {"reserve": judge(steps)}
    # Start from the observed trace. Drop the gap before recording it, or
    # withhold the final protected unit from one of the closed regions.
    for key, index, old, new in (("permit", 17, "Err(AuditDegraded)", "Ok(())"),
                                 ("protected", 9, "protected=0", "protected=1")):
        if len(steps) > index:
            label, result = steps[index]
            damaged = steps[:index] + [[label, result.replace(old, new)]] + steps[index + 1:]
            samples[key] = judge(damaged)
    return samples


def cargo_region(directory, subject):
    """The open executable belongs to the Cargo parent. Reject a different installation."""
    binary = directory / "fos-nucleus-region"
    if (binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK)
            or not os.path.samestat(binary.stat(), os.fstat(subject.fileno()))):
        raise ValueError("region executable does not match the Cargo subject")
    return binary


def run_region(binary, run):
    """Measure only the Cargo test binary selected by nuc02_e2e."""
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", run):
        raise ValueError("invalid run")
    before = hashlib.sha256(binary.read_bytes()).digest()
    cases = [(name, group, case) for name, (group, case, _, _) in REGION.items()]
    cases.append(("teardown", "nuc12", TEARDOWN))
    for name, group, case in cases:
        outputs = []
        for _ in range(2):
            try:
                p = subprocess.run([str(binary), group, case], cwd=Path(__file__).resolve().parents[1],
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
            except subprocess.TimeoutExpired:
                break
            if p.returncode or p.stderr:
                raise ValueError(f"failed {group} {case}")
            outputs.append(p.stdout)
        if not outputs:
            continue
        if len(outputs) == 2 and outputs[0] != outputs[1]:
            raise ValueError(f"unstable {group} {case}")
        row = _loads_strict(outputs[0])
        samples = teardown_samples(row) if name == "teardown" else {name: project_region(name, row)}
        for key, fields in samples.items():
            label = "region-" + key
            # One clean delivery cannot establish replay. A second dispatch
            # already seen in the first delivery still disproves the claim.
            # Use the offline comparator, including its partial-field rules.
            if len(outputs) == 1 and not any(
                check_probe(probe, {label: fields}, [], MISSING, None)["first_difference"] == label
                for group_probes in PROBES.values() for probe in group_probes if label in probe.observations
            ):
                continue
            print(PREFIX + run, label, *fields, flush=True)
    if before != hashlib.sha256(binary.read_bytes()).digest():
        raise ValueError("region binary changed during observation")


PHASES = ("EnteringComponent", "InComponent", "PivotingToCore", "InCoreCall", "ReturningToComponent")
PAGES = (4096, 16384)
RETIRE = {
    **{f"retire-{page}-{phase}-intact": (6, 0, "clean") for page in PAGES for phase in PHASES},
    **{f"retire-{page}-{phase}-corrupt-{step}": (6, step + 1, "mismatch")
       for page in PAGES for phase in PHASES for step in range(6)},
}
# The client retains its acknowledged hashes independently of Witness. Each
# first tear is followed by another on the opposite slot, then a lost group.
# These receipts exercise one shared obligation of INV-17 and INV-37.
SYNC_RECOVERY = witness("fos_im684_sync_survives_successive_torn_slot_repairs", {
    "sync-repair-1-1": (1, 0, "1-2-true-Ok(())"),
    "sync-repair-1-2": (2, 0, "2-4-true-Ok(())"),
    "sync-lost-1": (3, 3, "2-Some(IntegrityRepairRequired)-Some(IntegrityRepairRequired)"),
    "sync-repair-2-1": (2, 0, "2-3-true-Ok(())"),
    "sync-repair-2-2": (3, 0, "3-5-true-Ok(())"),
    "sync-lost-2": (4, 4, "3-Some(IntegrityRepairRequired)-Some(IntegrityRepairRequired)"),
    "sync-repair-3-1": (3, 0, "3-4-true-Ok(())"),
    "sync-repair-3-2": (4, 0, "4-6-true-Ok(())"),
    "sync-lost-3": (5, 5, "4-Some(IntegrityRepairRequired)-Some(IntegrityRepairRequired)"),
})
WITNESS_VIEWS = witness("fos_im684_witness_reads_wait_for_publication", {
    "witness-views": (4, 3, "0-1-2-2-3-Err(BootJournalMismatch)"),
})
WITNESS_DAMAGE = witness("fos_im684_witness_reads_verify_hidden_records_and_the_warm_head", {
    "witness-read-damage": (4, 1, "4-4-0"),
})
DEVICE_RECOVERY = (
    Probe("fos-refine-test", "sta01_device",
          "fos_im684_every_barrier_cut_recovers_the_protected_decision", {
              "device-cuts": (16, 16, "15-1-6"),
          }),
    Probe("fos-refine-test", "sta01_device",
          "fos_im684_independent_redo_recovers_all_primary_persistence_masks", {
              "device-masks": (32, 3, "1-15-16"),
          }),
    Probe("fos-refine-test", "sta01_device",
          "fos_im684_torn_and_reordered_sectors_preserve_the_last_protected_cut", {
              # 511 interior offsets per sector. Only the primary head
              # may tear. Two data writes per disk can reorder on a cut.
              "device-tears": (4599, 2, "2555-2044-2044"),
          }),
    Probe("fos-refine-test", "sta01_device",
          "fos_im684_protected_records_must_precede_their_commit", {
              "device-order": (8, 4, "Err(ProtectionBehind)-2"),
          }),
    Probe("fos-refine-test", "sta01_device",
          "fos_im684_missing_independence_or_proof_never_earns_recovery", {
              "device-damage": (9, 1, "4-Err(SharedDomain)-Err(Device(DeviceDisappeared))"),
          }),
)
SYNC_PUBLICATION = (
    WITNESS_VIEWS,
    WITNESS_DAMAGE,
    witness("fos_im684_an_upgraded_stream_cannot_discard_its_sync_proof", {
        "sync-downgrade": (1, 1, "Err(InvalidConfig)-true-true"),
    }),
    witness("fos_im684_a_broken_prefix_cannot_advance_or_be_reclaimed", {
        "sync-corrupt-cut": (1, 1, "true-true-true-true"),
    }),
    witness("fos_im684_a_flushed_receipt_cannot_settle_a_checkpointed_intent", {
        "sync-intent": (2, 2, "1-1-777-0-0"),
    }),
)
CHECKPOINT_LIMIT = witness("fos_im684_checkpoint_overflow_never_returns_a_partial_intent_list", {
    "sync-overflow": (19, 18, "Err(CheckpointCapacityExceeded)-Err(InvalidSequence)-16-true"),
})
WITNESS_CHAIN = witness("fos_gmu0o_5_witness_store_frontier_ordering_recovery_recompute_and_legacy_no_root", {
    "witness-stable": (5, 0, "root-true"),
    "witness-chain": (5, 2, "broken-link-ack-refused-true"),
})
SWAPPED_LEAF = "fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root"
MMR_INCLUSION = Probe("fos-nucleus-region-test", "sta01_mmr", SWAPPED_LEAF, {
    "mmr-inclusion": (11, 0, "Ok(())"), "mmr-swap": (11, 3, "Err(MmrRootMismatch)"),
}, seed="crates/nucleus/fos-nucleus-region/tests/sta01_mmr.rs#" + SWAPPED_LEAF)
EMPTY_VIEW = "fos_b327_isolated_witness_depot_and_empty_atlas_rebuild"
ATLAS_LIVE = Probe("hosted-plane-test", "hst02", EMPTY_VIEW, {
    # Live sequence, starting bytes, rebuilt sequence, roots, equal digest,
    # byte-identical saved view and untouched Witness.
    "atlas-live": (5, 0, "5-0-5-1-true-true-true"),
    "atlas-tail": (5, 5, "4-4-true"),
    # Refusal and preservation of both the damaged log and last good view.
    "atlas-payload": (5, 2, "true-true-true"),
    "atlas-extra": (5, 1, "true-true-true"),
    "atlas-crlf": (5, 1, "true-true-true"),
}, seed="crates/services/hosted-plane/tests/hst02.rs#" + EMPTY_VIEW, embedding="Hosted")
ATLAS_CUT = Probe("hosted-plane-test", "sta01_hosted_mmr", "fos_im684_atlas_rebuild_uses_only_the_verified_mmr_cut", {
    "atlas-cut": (2, 0, "1-2-2"),
    "atlas-unsettled": (2, 2, "true-true"),
    "atlas-short": (2, 2, "true-true"),
}, embedding="Hosted")
ATLAS_REPLAY = Probe("fos-nucleus-region-test", "nuc02_e2e", "nuc02_e2e_harness_passes_controls", {
    "region-projection": (16, 7, "2,2,2,4,true,true,3,true,3,true,4,5,true,true,110,115"),
    "region-rebuild": (8, 0, "4,2,45,4,2,true,true,true"),
    "region-lag": (6, 0, "1,1,100,3,true,true"),
    "region-authority": (10, 6, "2,1,true,true,true,true,true,true,true,2"),
    "region-mandatory": (3, 3, "1,true,true"),
})
# DEC-55. Ten simultaneous closes, 500 us each, beside an always-ready
# thread of priority six. Each start is 5 ms apart on the floor (first
# dispatch at t=10 ns), or ceil(500000 * 5 / 3) ns apart at the ceiling.
# The thread gets the remainder. A second close spends no extra ticket.
FINALIZER_PROBES = (
    Probe("fos-nucleus-sched-test", "nuc03", "fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit", {
        f"cleanup-{scheduler}-{priority}": (
            10, 0, f"{elapsed},5000000,{elapsed - 5_000_000},10,FinalizerOvercommitted"
        )
        for scheduler in ("Whole", "Shared")
        for priority, elapsed in ((2, 45_499_990), (6, 8_000_006), (7, 8_000_006))
    }),
    Probe("fos-nucleus-sched-test", "finalizers",
          "fos_lwt2_only_the_group_that_asks_for_too_much_is_refused", {
        "cleanup-admission": (4, 0, "FinalizerOvercommitted,FinalizerOvercommitted,true,FinalizerOvercommitted"),
        # Three weights, each with three oversized requests and an exact fill.
        "cleanup-wide": (9, 0, "3"),
    }),
    Probe("fos-nucleus-sched-test", "finalizers",
          "fos_lwt2_work_done_early_still_costs_the_part_of_its_group", {
        # Three long repayments. A refused weight change preserves the old
        # fraction. An accepted change starts at zero under the new divisor.
        "cleanup-credit": (
            3, 0, "FinalizerOvercommitted,FinalizerOvercommitted,true,FinalizerOvercommitted,FinalizerOvercommitted,true"
        ),
    }),
    Probe("fos-nucleus-sched-test", "finalizers", "fos_lwt2_the_order_and_the_rests_of_one_lane", {
        "cleanup-priority": (4, 0, "false,InvalidPriority,false,true,90000"),
    }),
    Probe("fos-nucleus-sched-test", "finalizers", "fos_lwt2_storms_catch_each_planted_mistake", {
        "storm-Sleepy": (1, 1, "late"),
        "storm-Long": (1, 1, "ceiling"),
        "storm-Lazy": (2, 2, "idle"),
        "storm-Early": (1, 1, "late"),
    }),
)
PROBES = {
    8: [lab({
        "fos-1t1z-valid-cancel-bound": (8, 0, "clean-4096"),
        "fos-1t1z-fault-cancel-budget-overrun": (3, 3, "CancelBound-4096"),
        "fos-1t1z-fault-cancel-lane-starved": (4, 4, "CancelBound-4096"),
    })],
    11: [Probe("fos-nucleus-vm-test", "nuc05", "nuc05_wx_rules_and_per_page_census", {
        "wx-sealed": (3, 0, "clean"), "wx-alias": (3, 1, "WritableExecutable"),
    })],
    13: [scenario("sec03", REGION["denial"][1], {
        "region-denial": (4, 1, "Deny,true,true,0"),
        "region-withheld": (4, 1, "IntentNotDurable,PermitExpiredOrRevoked,0,0"),
    })],
    14: [MMR_INCLUSION, WITNESS_CHAIN, WITNESS_VIEWS, WITNESS_DAMAGE, ATLAS_REPLAY, ATLAS_CUT],
    15: [ATLAS_LIVE, ATLAS_CUT, ATLAS_REPLAY],
    16: [lab({
        "fos-1t1z-valid-epoch-order": (4, 0, "clean-4096"),
        "fos-1t1z-fault-epoch-order-violation": (3, 3, "EpochOrder-4096"),
    }), scenario("nuc09", REGION["alias"][1], {
        "region-alias": (4, 2, "2,StalePagerGeneration,StalePagerGeneration,66"),
    })],
    17: [SYNC_RECOVERY, *SYNC_PUBLICATION, CHECKPOINT_LIMIT, *DEVICE_RECOVERY],
    19: [Probe("fos-refine-test", "refine_e2e", "refine_e2e_harness_passes_controls", {
        "cx-uncharged": (5, 3, "attribution-0-5-0-50"),
    }, "scripts/test_nuc13_e2e.py#nuc13-negative-controls"),
         scenario("nuc13", "nuc13-negative-controls", {"region-cx": (6, 0, "1,0,15,250,85,750")})],
    24: [lab({
        "fos-xrf8-valid-immediate-poll": (4, 0, "clean-4096"),
        "fos-xrf8-valid-coalesced-irq": (10, 0, "clean-4096"),
        "fos-xrf8-fault-missed-irq-wake": (4, 4, "MissedProgress-4096"),
        "fos-xrf8-fault-stale-dma-recycle": (3, 2, "DmaOwnershipViolation-4096"),
    })],
    25: [
        Probe("fos-fuzz-test", "nuc03_smp_lab", "fos_8jmrg_lab_judge_catches_each_planted_defect", {
            "cancel-Whole-served": (3, 0, "clean"), "cancel-Whole-bypassed": (3, 3, "Starvation-0"),
            "cancel-Shared-served": (3, 0, "clean"), "cancel-Shared-bypassed": (3, 3, "Starvation-0"),
        }),
        Probe("fos-fuzz-test", "nuc03_smp_lab",
              "fos_8jmrg_lab_campaign_judges_order_starvation_and_budgets", {
            # 96 churn seeds, 8 cancellation floods and 48 where turns are cut
            # short. A run must exercise every common class and each
            # scheduler's own inbox cases.
            "lanes-Whole": (152, 0, "33"), "lanes-Shared": (152, 0, "35"),
        }),
        *FINALIZER_PROBES,
    ],
    27: [Probe("fos-frame-api-test", "frm05_frm17",
               "fos_b8s5_typed_transitions_and_retirement_tokens_4k_and_16k", {
        **{f"retire-acked-{page}": (1, 0, "reclaimed-true") for page in PAGES},
        **{f"retire-early-{page}": (1, 2, "pending") for page in PAGES},
    })],
    28: [scenario("nuc08", REGION["ring"][1], {
        "region-ring": (7, 3, "2,1,false,FutureSequenceRejected,StaleRingGeneration,InvalidOperand,Ok"),
    })],
    29: [scenario("sec03", REGION["spend"][1], {
        "region-spend": (6, 4, "Unknown,true,ConflictingRetry,PermitAlreadySpent,1,1"),
    })],
    31: [lab({
        "fos-1t1z-valid-dirty-census-4k": (7, 0, "clean-4096"),
        "fos-1t1z-valid-dirty-census-16k": (7, 0, "clean-16384"),
        "fos-1t1z-fault-stale-ticket-clears-new-gen-4k": (4, 4, "DirtyPageCensus-4096"),
        "fos-1t1z-fault-stale-ticket-clears-new-gen-16k": (4, 4, "DirtyPageCensus-16384"),
        "fos-1t1z-fault-sync-crosses-coverage-gap": (5, 5, "DirtyPageCensus-4096"),
        "fos-1t1z-fault-retained-charge-lost": (2, 2, "DirtyPageCensus-4096"),
    })],
    32: [scenario("sta03", REGION["join"][1], {
        "region-join": (3, 3, "1,1,2"), "region-scope": (5, 0, "3,3,18,18,true"),
    })],
    33: [scenario("nuc12", TEARDOWN, {
        "region-reserve": (22, 0, "clean"), "region-protected": (22, 10, "mismatch"),
        "region-permit": (22, 18, "mismatch"),
    })],
    34: [Probe("fos-nucleus-sched-test", "nuc03",
               "fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt", {
        "donation-cost": (1, 0, "50,7,1500000,1500000"),
        "donation": (2, 0, "true,false,0,500000,1500000,true"),
        "donation-throttle": (3, 3, "Err(DonatedBudgetThrottled(50))"),
    })],
    37: [witness(WITNESS_CHAIN.case, {
        **WITNESS_CHAIN.observations,
        "witness-unflushed": (5, 4, "Err(FrontierNotFlushed)"),
        "witness-proof": (5, 5, "Err(IntegrityRepairRequired)-Err(IntegrityRepairRequired)"),
        "witness-corrupt": (5, 5, "Some(IntegrityRepairRequired)"),
    }), SYNC_RECOVERY, *SYNC_PUBLICATION, *DEVICE_RECOVERY],
    48: [
        Probe("fos-frame-api-test", "frm16_unwind",
              "fos_3ujm_interrupt_stack_pivot_at_every_ownership_change", {
            **{f"active-{phase}": (2, 0, "Ok(())") for phase in PHASES},
            **{f"stale-{phase}": (2, 1, "Err(RetiredStackCannotReturn)") for phase in PHASES},
        }),
        Probe("fos-refine-test", "refine", "fos_3ujm_component_retirement_across_two_lab_cpus", RETIRE),
    ],
    50: [scenario("sto04", REGION["recycle"][1], {
        "region-recycle": (4, 1, "StaleSlotGeneration,true,1,0"),
        "region-cancel": (5, 2, "true,true,1,1,true"),
    })],
}
# Additional requirements for a first subject. Do not grant the invariant
# on a narrower experiment (in particular, a simulator does not run TLC).
REMAINING = {
    8: "M1 and NUC.20 hung activation",
    11: "M17 alias model",
    13: "M5 permit ordering and observed durable release",
    16: "NUC.09 coherent read and M4",
    17: "STO.10 filesystem and STA.01 Witness protected crash profiles",
    21: "all served Nerve methods and preview mutation control",
    24: "NUC.19 guard and M19 descriptor control",
    27: "M17 CPU retirement",
    28: "M3, NUC.07 and region close census",
    31: "NUC.09 sticky writeback faults on every holder, M4",
    37: "STA.01 device persistence faults and independent recovery under §18.12",
    38: "caller-visible hostile text, labels and disclosure",
    50: "M20 and STO.05 publication",
}


def attach(manifest):
    """Add trace collection only for a G1 run. Bind it into the usual command receipts."""
    targets = {p.target for group in PROBES.values() for p in group}
    for target in sorted(targets):
        command = manifest["commands"][target]
        command.extend(["--config", f'env.FOS_G1_RUN="{manifest["run"]}"', "--", "--show-output"])
    manifest["g1_invariants"] = dict(schema=1, targets=sorted(targets))


def observed(index, run, isolated):
    """Tie stdout to the ordinal Cargo banner, even when stderr arrives last."""
    expected = {name: (p.target, p.fixture, p.case) for group in PROBES.values() for p in group
                for name in p.observations}
    seen = {}
    for target, receipt in index.items():
        if PREFIX not in receipt["log"]:
            continue
        harnesses = isolated.get(target.removesuffix("-test"), {}).get("harnesses", {})
        lines = receipt["log"].splitlines()
        fixtures = []
        for raw in lines:
            line = raw.strip()
            if line.startswith("Doc-tests "):
                fixtures.append(harnesses.get(line))
            elif line.startswith("Running "):
                match = re.fullmatch(r"Running (.+) \(.*/([\w-]+)-[0-9a-f]+\)", line)
                fixtures.append(harnesses.get(" ".join(match.groups())) if match else None)
        ordinal = -1
        inside = False
        case = None
        for line in lines:
            if re.fullmatch(r"running \d+ tests?", line):
                ordinal += 1
                inside, case = True, None
            elif line.startswith("test result:"):
                inside, case = False, None
            elif header := HEADER.fullmatch(line):
                case = header[1]
            elif line.startswith(PREFIX):
                fields = line[len(PREFIX):].split()
                if len(fields) != 5:
                    raise ValueError("malformed G1 observation")
                attempt, name, count, step, value = fields
                identity = expected.get(name)
                # With a truncated stderr stream the harness cannot pass.
                # Keep any counterexample even when its banner never arrived.
                if (not inside or attempt != run or name in seen or not identity
                        or (target, case) != (identity[0], identity[2])
                        or (ordinal < len(fixtures) and fixtures[ordinal] != identity[1])):
                    raise ValueError("foreign, stale or repeated G1 observation")
                if not re.fullmatch(r"(?:0|[1-9]\d*)", count) or not re.fullmatch(r"(?:0|[1-9]\d*)", step):
                    raise ValueError("invalid G1 counts")
                seen[name] = int(count), int(step), value
    return seen


def verdict(states):
    if not states:
        return MISSING
    if any(s not in (PASS, FAIL, MISSING) for s in states):
        raise ValueError("invalid verdict state")
    return FAIL if FAIL in states else MISSING if MISSING in states else PASS


def check_probe(probe, seen, terminal, suite, binding):
    differences = []
    ran = 0
    for name, expected in probe.observations.items():
        got = seen.get(name)
        if not got:
            continue
        if name.removeprefix("region-") in REGION and "?" in got[2]:
            count, step, text = got
            values = text.split(",")
            want = expected[2].split(",")
            if (len(values) != len(want) or count != len(values) - values.count("?")
                    or any(v not in ("?", w) for v, w in zip(values, want))
                    or step != (expected[1] if expected[1] and values[expected[1]-1] != "?" else 0)):
                differences.append(name)
            continue
        if not got[0]:
            if got[1] not in (0, expected[1]) or got[2] != expected[2]:
                differences.append(name)
            continue
        ran += 1
        if expected != got:
            differences.append(name)
    if differences or suite == FAIL or any(t != "ok" for t in terminal) or len(terminal) > 1:
        state = FAIL
    elif suite != PASS or terminal != ["ok"] or not binding or not ran or ran != len(probe.observations):
        state = MISSING
    else:
        state = PASS
    samples = {name: seen[name] for name in probe.observations if name in seen}
    digest = hashlib.sha256(json.dumps(samples, sort_keys=True).encode()).hexdigest() if samples else None
    return dict(target=probe.target, fixture=probe.fixture, case=probe.case, binding=binding,
                embedding=probe.embedding,
                observations_sha256=digest,
                expected=len(probe.observations), observed=ran, verdict=state,
                first_difference=next(iter(differences), None))


def audit(root: Path, manifest, index, results, g0, terminal):
    """Called after the ordinary landing replay has verified inputs and all receipts."""
    files = manifest["files"]
    digests, inputs = {}, {}
    for path in (PLAN, REGISTRY, TRACKER):
        content = (root / path).read_bytes()
        digests[path] = hashlib.sha256(content).hexdigest()
        if digests[path] != files[path][0]:
            raise ValueError(f"foreign invariant input: {path}")
        inputs[path] = content.decode("utf-8")
    rows, errors = inventory(inputs[PLAN], tomllib.loads(inputs[REGISTRY]), inputs[TRACKER])
    seen = observed(index, manifest["run"], manifest["isolated"])
    decisions = {entry["invariant"]: entry["new_disposition"] for entry in g0["rows"]}
    if set(decisions) != set(map(number, G0)) or len(g0["rows"]) != len(G0):
        raise ValueError("incomplete G0 execution audit")
    joined = {}
    for n in sorted(G1):
        key, checks = number(n), []
        row = rows[key]
        for probe in PROBES.get(n, ()):
            rec = index.get(probe.target, {})
            crate = manifest["isolated"][probe.target.removesuffix("-test")]
            suite = crate["fixtures"][probe.fixture]
            if probe.case not in suite["cases"]:
                raise ValueError(f"unlisted test for {key}")
            raw = terminal(rec.get("log", ""), crate["harnesses"], probe.fixture)
            state = verdict([results.get(k, MISSING) for k in (probe.fixture, probe.target)])
            checks.append(check_probe(probe, seen, raw.get(probe.case, []), state, rec.get("binding")))
        states = [check["verdict"] for check in checks]
        owner_error = errors.get(n)
        if row.get("checker") != "missing" and owner_error is None and not _local_file(root, row.get("checker_source")):
            owner_error = "missing checker source"
        if owner_error is not None:
            states.append(FAIL)
        if n in REMAINING or row["checker"] == "missing":
            states.append(MISSING)
        if checks and row["checker"] != "missing":
            if row["embedding"] != checks[0]["embedding"]:
                raise ValueError(f"wrong embedding for {key}")
            seeds = {p.seed for p in PROBES[n] if p.seed}
            if seeds and seeds != {row["seeded_violation"]}:
                raise ValueError(f"other seed for {key}")
            if not seeds and n not in REMAINING and not row["seeded_violation"].endswith("#" + checks[0]["case"]):
                raise ValueError(f"other seed for {key}")
        decisions[key] = verdict(states)
        joined[key] = dict(owner=row["owner"], issue=row.get("bead"), checker=row["checker"],
                           embedding=row["embedding"], subject=row["first_subject"], checks=checks,
                           owner_error=owner_error, remaining=REMAINING.get(n) or
                           ("no observed checker" if not checks else None))
    counts = Counter(decisions.values())
    overall = verdict([*decisions.values(), g0["overall_verdict"]])
    deferred = {key: row["required_from"] for key, row in rows.items() if key not in decisions}
    return dict(tree=manifest["tree"], run=manifest["run"], mode=manifest["mode"],
                inputs=digests, decisions=decisions, joined=joined, later=deferred,
                expected=len(decisions), passed=counts[PASS], failed=counts[FAIL],
                did_not_run=counts[MISSING], verdict=overall,
                promotion_credit=overall == PASS and manifest["mode"] == "committed",
                replay=f'bash scripts/check.sh {"--staged " if manifest["mode"] == "staged" else ""}'
                       f'--g1-invariants --verify {manifest["run"]}.json')


def _run_self_test() -> int:
    import unittest

    root = Path(__file__).resolve().parents[1]

    class G1InvariantsUnitTests(unittest.TestCase):
        def test_verdict_rejects_unknown_states_and_preserves_precedence(self):
            self.assertEqual(verdict([PASS, PASS]), PASS)
            self.assertEqual(verdict([PASS, MISSING]), MISSING)
            self.assertEqual(verdict([PASS, MISSING, FAIL]), FAIL)
            self.assertEqual(verdict([]), MISSING)
            for bad in ("withheld", "error", "", None, True):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        verdict([PASS, bad])

        def test_check_probe_retains_zero_count_counterexamples_and_compat_missing(self):
            # Counterexample with count=0 and wrong step or value must FAIL (never downgraded to MISSING).
            res_wx = check_probe(PROBES[11][0], {"wx-sealed": (0, 1, "WritableExecutable")}, [], MISSING, None)
            self.assertEqual((res_wx["verdict"], res_wx["first_difference"]), (FAIL, "wx-sealed"))
            res_spend = check_probe(
                PROBES[29][0],
                {"region-spend": (0, 0, "Confirmed,true,ConflictingRetry,PermitAlreadySpent,2,1")},
                [],
                MISSING,
                None,
            )
            self.assertEqual((res_spend["verdict"], res_spend["first_difference"]), (FAIL, "region-spend"))
            # Compatible zero-count unrun observations (matching expected value and step in (0, expected_step)) stay MISSING.
            res_unrun = check_probe(PROBES[11][0], {"wx-alias": (0, 1, "WritableExecutable")}, [], MISSING, None)
            self.assertEqual((res_unrun["verdict"], res_unrun["first_difference"]), (MISSING, None))

        def test_inventory_strict_declarations_local_file_and_teardown_validation(self):
            plan = (root / PLAN).read_text("utf-8")
            reg = tomllib.loads((root / REGISTRY).read_text("utf-8"))
            tracker = (root / TRACKER).read_text("utf-8")
            _, clean_errors = inventory(plan, reg, tracker)
            self.assertEqual(clean_errors, {})

            # Non-finite JSON constant in tracker rejected.
            with self.assertRaises(ValueError):
                inventory(plan, reg, tracker + '\n{"id":"fos-nan","score":NaN}')

            # Empty checker / whitespace checker_source / empty seeded_violation halves fail closed.
            for field, bad_val in (("checker", ""), ("checker_source", "   "), ("seeded_violation", "#")):
                with self.subTest(field=field, bad_val=bad_val):
                    mut_reg = tomllib.loads((root / REGISTRY).read_text("utf-8"))
                    for r in mut_reg["invariants"]:
                        if r["id"] == "FOS-INV-08":
                            r[field] = bad_val
                            break
                    _, errs = inventory(plan, mut_reg, tracker)
                    self.assertEqual(errs.get(8), "unbound declaration")

            # _local_file accepts real repo files and rejects missing or escaping paths.
            self.assertTrue(_local_file(root, REGISTRY))
            self.assertFalse(_local_file(root, "crates/nonexistent/phantom.rs"))
            self.assertFalse(_local_file(root, "../outside.rs"))

            # teardown_samples rejects malformed steps cleanly with ValueError.
            with self.assertRaises(ValueError):
                teardown_samples({"check": "fos-5danj", "steps": "not-a-list"})
            with self.assertRaises(ValueError):
                teardown_samples({"check": "fos-5danj", "steps": [["only-one"]]})

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(G1InvariantsUnitTests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        sys.exit(_run_self_test())
    if sys.argv[1:] != ["--region"]:
        raise SystemExit("run the nuc02_e2e Cargo test with FOS_G1_RUN set")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    run_region(cargo_region(Path.cwd(), sys.stdin), os.environ["FOS_G1_RUN"])
    cargo_region(Path.cwd(), sys.stdin)
